#!/usr/bin/env python3
"""Check declared Net Lattice boundaries, not only the active build graph."""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
CORE = "net-lattice-core"
IP = "net-lattice-ip"
MODEL = "net-lattice-model"
PLATFORM = "net-lattice-platform"
ASYNC = "net-lattice-async"
FACADE = "net-lattice"
RUNTIME = "async-lattice"
BACKENDS = {
    "net-lattice-backend-linux": "linux",
    "net-lattice-backend-windows": "windows",
    "net-lattice-backend-darwin": "macos",
}


def target(os):
    return f'cfg(target_os = "{os}")'


# (package name, target predicate, optional). All listed edges are normal;
# new build dependencies require an explicit policy review.
def edge(name, os=None, optional=False):
    return (name, target(os) if os else None, optional)


POLICY = {
    CORE: set(),
    IP: set(),
    MODEL: {edge(CORE), edge(IP), edge("link-lattice-model")},
    PLATFORM: {edge(CORE), edge("bitflags"), edge(RUNTIME, optional=True)},
    ASYNC: {edge(CORE), edge(PLATFORM), edge(RUNTIME), edge("futures-core")},
    FACADE: {
        edge(CORE), edge(IP), edge(MODEL), edge(PLATFORM),
        edge(ASYNC, optional=True),
        edge(RUNTIME, "linux", True), edge(RUNTIME, "macos", True),
        *(edge(name, os) for name, os in BACKENDS.items()),
    },
    **{
        name: {edge(dep, os) for dep in (CORE, IP, MODEL, PLATFORM)}
        for name, os in BACKENDS.items()
    },
}
POLICY["net-lattice-backend-linux"].update(
    edge(dep, "linux") for dep in ("rtnetlink", "netlink-sys", "libc", "nftnl", "mnl")
)
POLICY["net-lattice-backend-linux"].add(edge(RUNTIME, "linux", True))
POLICY["net-lattice-backend-windows"].update(
    edge(dep, "windows") for dep in ("windows", "link-lattice-backend-windows")
)
POLICY["net-lattice-backend-darwin"].update(
    edge(dep, "macos") for dep in ("libc", "link-lattice-backend-darwin")
)
POLICY["net-lattice-backend-darwin"].add(edge(RUNTIME, "macos", True))


def selector_edges(name, os):
    if name == PLATFORM:
        return {f"{RUNTIME}?/{os}"}
    if name == ASYNC:
        return {f"{RUNTIME}/{os}", f"{PLATFORM}/{os}"}
    if name == FACADE:
        return {f"{PLATFORM}/{os}", f"{ASYNC}?/{os}"}
    return set()


def violations(metadata):
    members = set(metadata["workspace_members"])
    packages = [p for p in metadata["packages"] if p["id"] in members]
    by_name = {p["name"]: p for p in packages}
    errors = []
    if len(by_name) != len(packages) or len(packages) != len(members):
        errors.append("workspace package identities are missing or ambiguous")
    for name in sorted(set(POLICY) - by_name.keys()):
        errors.append(f"{name}: expected workspace member missing")
    for name in sorted(by_name.keys() - POLICY.keys()):
        errors.append(f"{name}: new workspace member needs a boundary policy")
    for name, package in sorted(by_name.items()):
        if name not in POLICY:
            continue
        for dep in package["dependencies"]:
            if dep["kind"] == "dev":
                continue  # Existing runtime test-graph checks cover dev dependencies.
            key = (dep["name"], dep["target"], dep["optional"])
            if dep["kind"] not in (None, "normal") or key not in POLICY[name]:
                errors.append(f"{name}: forbidden {dep['kind'] or 'normal'} edge {key!r}")
            if dep["name"] in by_name:
                expected = Path(by_name[dep["name"]]["manifest_path"]).parent
                actual = dep.get("path")
                if actual is None or Path(actual).resolve() != expected.resolve():
                    errors.append(f"{name}: {dep['name']} must refer to its workspace member")
        for os in BACKENDS.values():
            expected = selector_edges(name, os)
            actual = set(package["features"].get(os, []))
            if actual != expected:
                errors.append(
                    f"{name}: {os} selector must forward {sorted(expected)!r}, "
                    f"found {sorted(actual)!r}"
                )
    return errors


def fixture():
    packages = []
    for name, edges in POLICY.items():
        packages.append({
            "name": name, "id": name,
            "manifest_path": str(ROOT / "crates" / name / "Cargo.toml"),
            "dependencies": [
                {"name": dep, "target": cfg, "optional": opt, "kind": None,
                 "path": str(ROOT / "crates" / dep) if dep in POLICY else None}
                for dep, cfg, opt in sorted(edges, key=repr)
            ],
            "features": {os: sorted(selector_edges(name, os)) for os in BACKENDS.values()},
        })
    return {"workspace_members": list(POLICY), "packages": packages}


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.data = fixture()

    def package(self, name):
        return next(p for p in self.data["packages"] if p["name"] == name)

    def test_allowed(self):
        self.assertEqual(violations(self.data), [])

    def test_optional_renamed_reverse_edge(self):
        self.package(PLATFORM)["dependencies"].append({
            "name": MODEL, "rename": "hidden", "target": None,
            "optional": True, "kind": None,
            "path": str(ROOT / "crates" / MODEL),
        })
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_native_target_leak(self):
        dep = next(d for d in self.package(FACADE)["dependencies"]
                   if d["name"] == "net-lattice-backend-linux")
        dep["target"] = None
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_build_dependency(self):
        self.package(CORE)["dependencies"].append({
            "name": "libc", "kind": "build", "target": None, "optional": False,
        })
        self.assertTrue(any("forbidden build" in e for e in violations(self.data)))

    def test_selector_activates_optional_dependency(self):
        self.package(PLATFORM)["features"]["linux"] = [f"{RUNTIME}/linux"]
        self.assertTrue(any("selector" in e for e in violations(self.data)))

    def test_external_shadow_of_internal_package(self):
        dep = next(d for d in self.package(MODEL)["dependencies"] if d["name"] == CORE)
        dep["path"] = None
        self.assertTrue(any("workspace member" in e for e in violations(self.data)))

    def test_unknown_member(self):
        package = copy.deepcopy(self.package(CORE))
        package.update(name="extra", id="extra")
        self.data["packages"].append(package)
        self.data["workspace_members"].append("extra")
        self.assertTrue(any("new workspace member" in e for e in violations(self.data)))

    def test_dev_edge_not_a_production_edge(self):
        self.package(CORE)["dependencies"].append({
            "name": FACADE, "kind": "dev", "target": None, "optional": False,
        })
        self.assertEqual(violations(self.data), [])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(BoundaryTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=ROOT, text=True,
    ))
    errors = violations(metadata)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Architecture boundaries verified for {len(POLICY)} workspace crates.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
