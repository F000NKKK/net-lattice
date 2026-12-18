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
REGISTRY_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
FOUNDATIONS = {RUNTIME: "0.5.0", "mem-materia": "0.5.0", "cap-potentia": "0.1.0"}
REQUIRED_FOUNDATIONS = {RUNTIME, "async-lattice-core", "mem-materia-core",
                        "cap-potentia-core"}
BACKENDS = {
    "net-lattice-backend-linux": "linux",
    "net-lattice-backend-windows": "windows",
    "net-lattice-backend-darwin": "macos",
}


def foundation_version(name):
    for family, version in FOUNDATIONS.items():
        if name == family or name.startswith(family + "-"):
            return version
    return None


def resolved_violations(metadata):
    """Verify one canonical published identity per resolved foundation package."""
    errors = []
    by_name = {}
    link_sources = set()
    for package in metadata["packages"]:
        name = package["name"]
        expected = foundation_version(name)
        if name == "link-lattice" or name.startswith("link-lattice-"):
            link_sources.add(package["source"])
            by_name.setdefault(name, []).append(package)
        if expected is None:
            continue
        by_name.setdefault(name, []).append(package)
        if package["version"] != expected or package["source"] != REGISTRY_SOURCE:
            errors.append(f"{name}: expected registry {expected}, got {package['id']}")
    for name in sorted(REQUIRED_FOUNDATIONS - by_name.keys()):
        errors.append(f"{name}: missing resolved foundation")
    for name, packages in sorted(by_name.items()):
        if len(packages) != 1:
            errors.append(f"{name}: multiple resolved identities")
    if "link-lattice-model" not in by_name or len(link_sources) != 1 or any(
        not source or not source.startswith("git+https://github.com/F000NKKK/link-lattice?rev=")
        for source in link_sources
    ):
        errors.append("Link Lattice must resolve to one pinned canonical Git revision")
    return errors


def resolved_fixture():
    packages = [
        {"name": name, "version": foundation_version(name), "source": REGISTRY_SOURCE,
         "id": name + "@" + foundation_version(name)}
        for name in sorted(REQUIRED_FOUNDATIONS)
    ]
    packages.append({"name": "link-lattice-model", "version": "0.1.0",
                     "source": "git+https://github.com/F000NKKK/link-lattice?rev=abc#abc",
                     "id": "link-lattice-model@0.1.0"})
    return {"packages": packages}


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
    PLATFORM: {edge(CORE), edge("cap-potentia-core"), edge(RUNTIME, optional=True)},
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


# Review new public feature names and their edges together. Empty default
# is equivalent to absent default; no default feature may activate async.
def feature_policy(name):
    result = {
        os: selector_edges(name, os)
        for os in BACKENDS.values()
        if selector_edges(name, os)
    }
    if name == PLATFORM:
        result["async"] = {f"dep:{RUNTIME}"}
    elif name == FACADE:
        result["async"] = {
            f"dep:{RUNTIME}", f"dep:{ASYNC}", f"{PLATFORM}/async",
            *(f"{backend}/async" for backend in BACKENDS),
        }
    elif name in BACKENDS:
        result["async"] = {f"{PLATFORM}/async"}
        if BACKENDS[name] != "windows":
            result["async"].add(f"dep:{RUNTIME}")
    return result


def requested_features(name, dep):
    # Only Net/Async contract edges are covered here, not third-party
    # library configuration or transitive resolved feature unification.
    if name == ASYNC and dep["name"] == PLATFORM:
        return {"async"}
    if dep["name"] == RUNTIME and dep["target"] is not None:
        return {
            os for os in BACKENDS.values() if dep["target"] == target(os)
        }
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
            version = foundation_version(dep["name"])
            if version is not None and (
                dep.get("source") != REGISTRY_SOURCE
                or dep.get("req") != f"={version}"
                or dep.get("path") is not None
            ):
                errors.append(f"{name}: {dep['name']} must be published crates.io {version}")
            if dep["kind"] == "dev":
                continue  # Existing runtime test-graph checks cover dev dependencies.
            key = (dep["name"], dep["target"], dep["optional"])
            if dep["kind"] not in (None, "normal") or key not in POLICY[name]:
                errors.append(f"{name}: forbidden {dep['kind'] or 'normal'} edge {key!r}")
            if dep["name"] == "cap-potentia-core" and (
                dep.get("uses_default_features") is not False
            ):
                errors.append(f"{name}: Cap Potentia Core must disable default features")
            if dep["name"] in by_name:
                expected = Path(by_name[dep["name"]]["manifest_path"]).parent
                actual = dep.get("path")
                if actual is None or Path(actual).resolve() != expected.resolve():
                    errors.append(f"{name}: {dep['name']} must refer to its workspace member")
            if dep["name"] in POLICY or dep["name"] == RUNTIME:
                expected = requested_features(name, dep)
                actual = set(dep["features"])
                if actual != expected:
                    errors.append(
                        f"{name}: {dep['name']} dependency features must be "
                        f"{sorted(expected)!r}, found {sorted(actual)!r}"
                    )
        expected_features = feature_policy(name)
        actual_features = {key: set(value) for key, value in package["features"].items()}
        if not actual_features.get("default"):
            actual_features.pop("default", None)
        for feature in sorted(expected_features.keys() | actual_features.keys()):
            expected = expected_features.get(feature)
            actual = actual_features.get(feature)
            if actual != expected:
                errors.append(
                    f"{name}: feature {feature!r} declaration must be "
                    f"{sorted(expected) if expected is not None else 'absent'}, "
                    f"found {sorted(actual) if actual is not None else 'absent'}"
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
                 "features": sorted(requested_features(name, {"name": dep, "target": cfg})),
                 "path": str(ROOT / "crates" / dep) if dep in POLICY else None,
                 "source": REGISTRY_SOURCE if foundation_version(dep) else None,
                 "req": f"={foundation_version(dep)}" if foundation_version(dep) else None,
                 "uses_default_features": dep != "cap-potentia-core"}
                for dep, cfg, opt in sorted(edges, key=repr)
            ],
            "features": {key: sorted(value) for key, value in feature_policy(name).items()},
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
            "optional": True, "kind": None, "features": [],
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
        self.assertTrue(any("feature 'linux'" in e for e in violations(self.data)))

    def test_empty_default_allowed(self):
        self.package(FACADE)["features"]["default"] = []
        self.assertEqual(violations(self.data), [])

    def test_default_async_rejected(self):
        self.package(FACADE)["features"]["default"] = ["async"]
        self.assertTrue(any("feature 'default'" in e for e in violations(self.data)))

    def test_new_feature_alias_requires_review(self):
        self.package(FACADE)["features"]["native"] = ["async"]
        self.assertTrue(any("feature 'native'" in e for e in violations(self.data)))

    def test_missing_async_forwarding(self):
        self.package(FACADE)["features"]["async"].remove(f"{PLATFORM}/async")
        self.assertTrue(any("feature 'async'" in e for e in violations(self.data)))

    def test_dependency_enables_async_unconditionally(self):
        dep = next(d for d in self.package(FACADE)["dependencies"] if d["name"] == PLATFORM)
        dep["features"] = ["async"]
        self.assertTrue(any("dependency features" in e for e in violations(self.data)))

    def test_wrong_native_runtime_feature(self):
        dep = next(d for d in self.package("net-lattice-backend-linux")["dependencies"]
                   if d["name"] == RUNTIME)
        dep["features"] = ["macos"]
        self.assertTrue(any("dependency features" in e for e in violations(self.data)))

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

    def test_foundation_declaration_version_and_source(self):
        dep = next(d for d in self.package(ASYNC)["dependencies"] if d["name"] == RUNTIME)
        for source, req in ((None, "=0.5.0"), (REGISTRY_SOURCE, "=0.3.0"),
                            (REGISTRY_SOURCE, "^0.5.0")):
            with self.subTest(source=source, req=req):
                dep.update(source=source, req=req)
                self.assertTrue(any("published crates.io" in e for e in violations(self.data)))

    def test_dev_foundation_must_also_use_canonical_version(self):
        self.package(CORE)["dependencies"].append({
            "name": RUNTIME, "kind": "dev", "target": None, "optional": False,
            "source": REGISTRY_SOURCE, "req": "=0.3.0",
        })
        self.assertTrue(any("published crates.io" in e for e in violations(self.data)))

    def test_resolved_foundations(self):
        self.assertEqual(resolved_violations(resolved_fixture()), [])
        for name in REQUIRED_FOUNDATIONS:
            with self.subTest(name=name):
                data = resolved_fixture()
                package = next(p for p in data["packages"] if p["name"] == name)
                package["source"] = None
                self.assertTrue(any("expected registry" in e for e in resolved_violations(data)))

    def test_resolved_duplicate_and_missing_foundation(self):
        data = resolved_fixture()
        data["packages"].append(dict(data["packages"][0], version="0.3.0"))
        self.assertTrue(any("multiple resolved identities" in e for e in resolved_violations(data)))
        data["packages"] = [p for p in data["packages"] if p["name"] != RUNTIME]
        self.assertTrue(any("missing resolved foundation" in e for e in resolved_violations(data)))

    def test_resolved_link_revision_split(self):
        data = resolved_fixture()
        data["packages"].append({"name": "link-lattice-platform", "version": "0.1.0",
                                 "source": "git+https://github.com/F000NKKK/link-lattice?rev=def#def",
                                 "id": "link-lattice-platform@0.1.0"})
        self.assertTrue(any("one pinned canonical Git revision" in e for e in resolved_violations(data)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--resolved", action="store_true",
                        help="check the resolved all-features foundation identities")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(BoundaryTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    flags = ["--all-features"] if args.resolved else ["--no-deps"]
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", *flags, "--format-version", "1"],
        cwd=ROOT, text=True,
    ))
    errors = resolved_violations(metadata) if args.resolved else violations(metadata)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    if args.resolved:
        print("Resolved foundation identities verified.")
    else:
        print(f"Architecture boundaries verified for {len(POLICY)} workspace crates.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
