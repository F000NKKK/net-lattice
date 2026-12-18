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
- Cap Potentia owns capability sets, provider traits, requirement evaluation
  and capability errors. Keep domain flags and operation semantics in their
  owning domain; reuse Cap Potentia rather than implementing a second generic
  capability engine. Discovery does not grant authorization or guarantee
  readiness; never merge unrelated domain scopes or force a capability
  dependency into a pure codec.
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

## Public API and module boundaries

- Design from the caller's use case and domain invariants, not from the
  current fields or implementation. Use validated constructors and private
  fields for invariant-bearing types. Public fields are appropriate for
  transparent configuration or records whose fields need no coupled
  validation. Separate observed state, desired intent and operation results
  when their semantics differ.
- Use the narrowest visibility that serves the consumer: private by default,
  then pub(super) or pub(crate), and pub only for intentional contracts.
  Keep lib.rs as the crate entry point and module/re-export map; group
  implementation by cohesive responsibility. Split files when that improves
  navigation or review, not merely to satisfy symmetry. Respect existing
  repository-specific size limits.
- Give stable public paths to canonical types using re-exports. Avoid
  accidental public API from broad glob re-exports; an intentional facade
  re-export of an established component is valid. Do not expose implementation
  details, feature-disabled internals or backend types through portable APIs.
- Name functions by effect and ownership: as_* borrows a view, to_* usually
  constructs a representation, into_* consumes the receiver; try_* indicates
  a fallible conversion where appropriate. Follow established Rust conventions
  and existing API semantics rather than mechanically renaming public items.
- Use standard traits and types when their semantics fit. Newtypes express
  real invariants, units or identity; aliases share an existing type. Do not
  add wrapper or conversion types merely to make a local namespace uniform.
  Document lifetime, order, effects, complexity where material, failure,
  cancellation and resource ownership in public rustdoc.
- Review SemVer before changing signatures, fields, variants, trait bounds,
  required methods, feature gates, re-export paths or auto-trait behavior.
  Consider #[non_exhaustive] for new intentionally extensible types, not as
  a retroactive compatibility fix. Existing published contracts and ADRs
  take precedence over stylistic normalization.

## Traits, generics and dispatch

- Define a trait for a meaningful behavioral contract, provider port or
  replaceable implementation, not for every concrete struct. Separate
  inspection, mutation and optional capabilities where consumers or
  permissions differ. Document required invariants and conformance tests.
- Use associated types for implementation-selected types that are fixed for
  that trait implementation (e.g. observed Route or owned Storage). Use a
  generic trait parameter for a genuinely caller-selectable relationship
  where multiple implementations per type are useful. Use method generics
  for operation-specific variability. Do not introduce a type parameter or
  trait bound that the contract does not need.
- Prefer concrete values for closed semantics and static dispatch (generics
  or impl Trait) for portable providers and hot paths. Use enums for a
  finite, domain-relevant set of alternatives. Use dyn Trait when runtime
  substitution, heterogeneous storage or an explicit erasure boundary
  requires it; borrowing &dyn Trait does not itself allocate.
- Decide whether a trait needs dyn compatibility before publishing it.
  Return-position impl Trait in traits or async methods may be appropriate
  for static dispatch; if dynamic dispatch is required, design an explicit
  compatible adapter or future representation. Do not box every future or
  iterator by default. Assess monomorphization, code size and compile cost
  alongside dispatch and allocation overhead.
- Add Send, Sync, 'static, Clone, Copy, Default or Unpin bounds only where
  the actual operation or concurrency contract requires them. Use independent
  lifetimes for unrelated inputs and tie returned views to their real owner.
  Do not force 'static by copying input when a scoped borrow is sufficient.
- A provider default method must implement valid semantics for all intended
  implementations. Do not silently report success, invent capabilities or
  route an async operation through blocking I/O. Distinguish unsupported
  operations from unavailable capabilities and transient errors.

## Storage and shared ownership decisions

| Representation | Appropriate use |
| --- | --- |
| &T, &[T], &str | Borrowed inspection or contiguous views |
| &mut T, &mut [T] | Exclusive validated mutation |
| T, small Copy values | Transfer of ownership or inexpensive value semantics |
| Vec<T>, String | Owned growable storage |
| Box<T>, Box<[T]>, Box<str> | Exclusive heap ownership or fixed-size owned data |
| Cow<'a, T> | Genuine borrowed-or-owned path, with explicit promotion cost |
| Rc<T> | Shared ownership confined to one thread |
| Arc<T> | Independent shared lifetimes, potentially across threads |
| dyn Trait / Box<dyn Trait> | Runtime polymorphism; box only when ownership/representation requires it |

- Do not use Arc as a default substitute for lifetimes or move semantics.
  Its reference counting and retained backing storage have a cost. Arc
  does not make arbitrary interior mutation thread-safe. Add a lock only
  for a real synchronization invariant; keep critical sections bounded.
- Prefer exclusive ownership for buffers and leases. Share immutable storage
  when independent lifetimes require it; do not copy payload bytes just to
  satisfy a layer boundary. Use Arc::clone explicitly for shared handles
  when it clarifies the cost; do not ban semantic Clone implementations.
- Size buffers, queues and caches by explicit resource limits. Reuse storage
  when meaningful; distinguish visible length, allocated capacity and
  retained backing memory. Do not promise allocation-free behavior for
  constructors or conversions merely because steady-state traversal borrows.
- Do not hold a synchronous lock guard across await or invoke arbitrary
  external callbacks while holding an internal lock unless a reviewed
  contract explicitly requires it and establishes safety/progress. Prefer
  ownership transfer or short-lived access; document cancellation and
  final reclamation.

## Error and failure contracts

- Choose typed errors at the layer that owns the failure semantics. Keep
  validation, malformed input, unsupported capability, transient I/O,
  permission, cancellation, timeout, EOF and partial completion distinct
  where the caller must act differently. Option models ordinary absence
  only when the contract does not need a reason.
- Keep portable domain errors independent of OS types. At provider
  boundaries normalize native failures into the established error contract
  while retaining platform-tagged codes or sources for diagnostics where
  supported. Standard io::Error is appropriate for established I/O contracts;
  do not impose one universal ecosystem error enum or new wrapper per call.
- Preserve meaningful error sources across adapters and avoid string
  matching for control flow. Use Display/Error and From only where the
  mapping is semantically correct. Avoid lossy generic conversion solely
  to shorten propagation with ?.
- Treat invalid external input and expected operational failure as Result
  or another explicit outcome, not panic. Assertions/expect are reserved
  for documented internal invariants or explicit panicking APIs; unsafe
  preconditions cannot depend on debug-only assertions.
- Define ownership on failure, including whether inputs are returned,
  consumed or partially committed. Prefer returning reusable ownership
  when practical; document exceptions. Never silently retry a non-idempotent
  effect, discard a partial result or promise rollback that is not provided.
- Document retryability, cancellation and progress at I/O/transaction
  boundaries. Test error mapping, invalid input, unchanged state on rejected
  validation, and cleanup or compensation after partial effects where applicable.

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
