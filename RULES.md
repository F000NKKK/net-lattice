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

## Crate partitioning and dependency boundaries

Use the repository's domain prefix consistently: `<domain>-core`,
`<domain>-model`, `<domain>-platform`, `<domain>-backend-<provider>`,
and `<domain>` for the public facade. These are roles, not a mandatory
crate checklist. Protocol, algorithm and adapter crates may have descriptive
domain names when their independent boundary is justified.

| Role | Responsibility | Dependency constraints |
| --- | --- | --- |
| core | Foundational types, errors, IDs and domain-neutral primitives | No model, platform, backend or facade dependency; no OS or runtime coupling |
| model | Domain objects, value types, invariants and pure domain operations | Core and relevant portable domain foundations only |
| platform | Provider ports, capabilities and contracts | Core and necessary portable contracts; never concrete backends or facade |
| backend-* | Concrete OS, runtime or library adapters | Implement ports using portable types; isolate provider dependencies and unsafe boundaries |
| protocol / algorithm | Independently reusable codecs, parsers or algorithms | Portable foundations and explicit ports as required; no facade dependency |
| facade | Re-exports, feature selection and explicit composition | Public component crates and selected target backends; never depended on by its own components |

Prefer model and platform as sibling layers with generic or associated
provider types where that expresses the contract naturally (Net Lattice's
pattern). Do not impose a new abstraction or duplicate a model just to
force this shape. A necessary dependency on portable domain types must be
explicit and must not reverse the dependency direction. Core-only designs
such as Materia and Async do not need an empty model crate. SDK composition
does not require another copy of lower-layer models or provider contracts.

### Crate or module?

- Default to a cohesive module inside its owning crate. Extract a crate
  only for a demonstrated independent reuse/publication or versioning
  boundary, a meaningful feature/dependency isolation boundary (including
  OS, runtime, crypto or no_std), or a separately useful protocol/algorithm.
  Size, number of structs, DDD terminology and directory symmetry alone
  are not reasons to split.
- Keep entities, value objects, invariants and related domain operations
  together. Do not introduce a crate per entity, trait, file or platform
  function. Prefer domain-specific modules over generic dumping grounds
  named utils, common, manager or service.
- Keep one canonical owner for each public type and invariant; compose or
  re-export it rather than replicating it or introducing conversion-only
  wrappers. Keep networking in Lattice, memory ownership in Materia, and
  scheduling/I/O contracts in Async.
- Backend variants correspond to real provider boundaries, not speculative
  support. Platform capabilities are explicit; target-specific dependencies
  belong to the relevant backend or composition layer. Keep optional
  features additive and do not silently enable unrelated implementations.
- Before a split, document the role, independent consumer or isolation
  requirement, before/after dependency graph, feature/MSRV impact, public
  type ownership, publication order and migration plan. Preserve existing
  public paths via re-exports when compatible. Follow repository ADR rules.
- Centralize workspace dependency declarations with inherited member
  dependencies. Keep per-crate versions where the established release
  policy requires them. Do not synchronize versions or MSRV merely for
  visual consistency.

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

## Iterator and collection contracts

Borrowing is the default for traversal; consumption is an explicit ownership
decision, not a preferred spelling of a loop.

| Intent | Preferred API |
| --- | --- |
| Inspect elements without consuming the collection | `iter(&self)`, `&collection`, or a domain-named borrowed view |
| Mutate elements without transferring their ownership | `iter_mut(&mut self)` or `&mut collection`, only if invariants permit |
| Transfer owned elements or dismantle an owner | `into_iter(self)`, `IntoIterator` for an owned value, or an explicit `into_*` method |
| Remove elements from a retained collection | `drain`, `pop`, `remove`, or domain-specific extraction with documented semantics |

- Public read-only traversal borrows `&self` and returns borrowed elements
  or a lazy projection. Prefer `impl Iterator<Item = &T> + '_` (or a named
  iterator when callers need the type) to allocating a temporary collection.
  Use slices for genuinely contiguous data and iterators/chunks for segmented
  data. Do not flatten segmented storage to provide a slice.
- Use `&mut self` for mutation, but expose mutable references only when
  arbitrary element mutation cannot invalidate domain invariants. Otherwise
  offer explicit validated mutation methods. Never consume a collection just
  to search, filter, inspect, count, or compute an aggregate.
- Use `for item in &items` or `items.iter()` according to clarity;
  `for item in items` may consume the collection, just like explicit
  `into_iter()`. Review ownership semantics, not just method names.
  Never introduce `clone()`, `cloned()`, `to_vec()` or temporary ownership
  to avoid legitimate consumption. `copied()` is appropriate for small
  Copy values when a value result is actually needed.
- Implement `IntoIterator` for borrowed collection views when conventional
  traversal is useful. Implement the owned variant only when transferring
  elements is a meaningful supported operation. Document each Item type
  and ownership contract. Do not force one iterator form onto every type.
- Prefer lazy adapters, short-circuiting operations (`find`, `any`, `all`,
  `try_fold`) or a straightforward loop. Do not mandate chains over loops.
  Materialize with `collect` only when a consumer needs ownership, random
  access, sorting, stable snapshots, or another documented boundary;
  account for allocation and boundedness. Avoid unbounded collection of
  streams or external input.
- Avoid boxed iterators and per-element dynamic dispatch on hot paths unless
  required by a real interface boundary. Expose `ExactSizeIterator`,
  `DoubleEndedIterator` or `FusedIterator` only where their contracts hold;
  do not rely on an arbitrary size hint for correctness or unsafe writes.
- Document ordering, lifetime, mutation, errors, and ownership/reclamation
  for public traversal. Test early termination, empty/boundary cases,
  repeated borrowed traversal, invalidation constraints and exactly-once
  release where applicable. For performance claims measure allocation,
  copies and retained ownership; do not assume an iterator is faster than
  an equivalent loop or that every consuming iterator allocates.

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
