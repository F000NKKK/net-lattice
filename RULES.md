# Shared engineering rules — Lattice and Materia

## Architecture

- Follow domain-driven design and Ports & Adapters. Keep domain types,
  invariants and pure algorithms independent of OS, runtime and infrastructure.
- Use core/model for primitives and domain logic, platform for provider
  contracts, backend-* for implementations, and facades for composition.
  Introduce a crate only when its responsibility and dependency boundary
  justify it; protocol-specific layers are valid.
- Dependencies point toward stable contracts. No cyclic dependencies, hidden
  runtimes, implicit background tasks or silent degraded platform fallbacks.
- Materia owns generic memory primitives; Async owns scheduling and I/O
  contracts. Protocols must not duplicate shared memory or runtime primitives.
- Preserve existing public contracts and platform semantics. Document deliberate
  architecture decisions before changing public APIs. Use explicit capabilities.

## Ownership and performance

- Prefer borrowing to consuming: use &self for read-only access, &mut self for
  mutation, .iter() or .iter_mut() for collections. Use .into_iter() only when
  ownership transfer is intentional and necessary (e.g. moving an owned result,
  draining a queue, transferring a buffer lease). Never replace an ownership
  transfer with cloning just to use .iter(). Avoid needless collect, clone,
  to_vec, temporary String and heap allocations.
- Retain the original storage owner across protocol and asynchronous boundaries.
  Parse borrowed ranges; move whole leases; share only when independent
  lifetimes require it. Message boundaries are independent of storage boundaries.
- Keep the exclusive, contiguous hot path allocation-free and free of atomic
  reference counting wherever possible. Use segmented views, bounded reusable
  pools and scatter/gather I/O where appropriate; do not flatten unchanged bytes.
- Keep cancellation, backpressure, partial I/O, alignment, initialized ranges,
  and exactly-once reclamation explicit. Isolate unsafe code and document its
  invariants. Distinguish mandatory transformations/copies from avoidable ones.
- Measure allocations, copied bytes, throughput, latency and retained memory.
  Do not advertise performance or zero-copy guarantees beyond measured or
  demonstrated paths.

## Development and verification

- Inspect existing source, tests, manifests, architecture and active task before
  editing. Research -> architecture -> implementation -> independent review.
  Preserve repository-specific workflow and issue/ADR conventions.
- Prefer small, reviewable changes. Preserve unrelated work. Never rewrite
  Git history or publish releases without authorization. Coordinate git pins
  across the full dependency graph and standalone integration/benchmark crates.
- Use rustfmt, clippy, tests, rustdoc and package checks appropriate to the
  supported feature matrix. Keep portable tests deterministic and privileged
  tests opt-in, isolated and restorative. Verify native platforms separately.
- Test ownership, pointer identity, bounds, errors, partial progress,
  cancellation and resource release as applicable. Benchmark against a
  reproducible baseline; record environment, command, revision and results.
- Respect SemVer, MSRV and existing licensing. Do not silently bump versions,
  weaken lints or claim unrun tests passed.

## Documentation and presentation

- Maintain English and Russian project README/architecture counterparts.
  Use the Net Lattice visual style: centered title, meaningful subtitle, honest
  badges, language navigation, overview, capabilities, platforms, installation,
  quick start, architecture, examples, limitations and contribution links.
  Include only sections relevant to the crate; preserve existing useful content.
- Every published crate should have a standalone README with real examples
  and absolute links where repository-relative paths would break on crates.io.
  Public APIs require rustdoc. Keep examples, manifests, feature names,
  CHANGELOG, SUPPORT, SECURITY and CONTRIBUTING consistent with actual behavior.
- Do not invent supported platforms, releases, benchmark results or tracker IDs.
  Keep internal task references out of public-facing documentation.

Repository-specific rules remain applicable; reconcile conflicts explicitly
rather than silently overriding established contracts.
