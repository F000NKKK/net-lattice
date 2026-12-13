# Lattice protocol ownership and migration contract

Status: accepted ecosystem-wide architecture-first release policy; implementation pending.
The six new public repositories are separate workspaces, with one crate per
protocol and a shared model only where there is a real cross-protocol concept.

## Canonical ownership

| Owner | Common primitives |
| --- | --- |
| [Link Lattice](https://github.com/F000NKKK/link-lattice) | MAC address, EtherType, Ethernet frame, VLAN, ARP |
| [IP Lattice](https://github.com/F000NKKK/ip-lattice) | IPv4/IPv6 addresses, canonical prefixes and networks, IP packet views, ICMPv4/v6, NDP |
| [Transport Lattice](https://github.com/F000NKKK/transport-lattice) | TCP/UDP/SCTP, endpoints and port ranges, socket contracts, native OS adapters |
| [TLS Lattice](https://github.com/F000NKKK/tls-lattice) | TLS/DTLS sessions and TLS configuration, verified cryptographic backends |
| [QUIC Lattice](https://github.com/F000NKKK/quic-lattice) | QUIC packets, connections, streams, loss/congestion control |
| [HTTP Lattice](https://github.com/F000NKKK/http-lattice) | URI/URL semantics, request/response, HTTP/1.1, HTTP/2, HTTP/3, HPACK/QPACK |
| [Async Lattice](https://github.com/F000NKKK/async-lattice) | Generic I/O, timers, scheduling, queues and cancellation |

Use std/core primitives directly when sufficient. Domain-name syntax and shared
domain match predicates need a lightweight protocol-neutral owner: settle that
boundary explicitly before migration, not in Ethernet or IP merely because
domains eventually resolve to IP. DNS wire names (including non-hostname
labels), DNSSEC canonicalization and DNS-specific precedence remain DNS concerns.

## Common workspace and backend architecture

Net Lattice's model/platform/backend separation is the reference design for
all Lattice workspaces. Apply it where the responsibility exists, rather
than manufacturing empty crates or platform wrappers for pure algorithms.

- `<layer>-lattice-core`: minimal shared errors and foundational contracts.
- `<layer>-lattice-model`: canonical protocol-neutral value types for that
  layer, with no platform or runtime dependencies.
- `<layer>-lattice-<protocol>`: one independently usable crate per protocol;
  wire parsing, encoding and protocol state machines, independent of OS I/O.
- `<layer>-lattice-platform`: small provider traits, associated types,
  capability contracts and asynchronous I/O boundaries. Follow Net Lattice's
  separation of contract from concrete model wherever practical. Do not
  introduce a second copy of Async Lattice's I/O or scheduling traits.
- `<layer>-lattice-backend-linux`, `-windows`, `-darwin`: native platform
  adapters only where OS-specific mechanisms are required. No cross-platform
  backend crate may silently shell out, block an executor or select a
  weaker implementation without the caller's consent.
- `<layer>-lattice-backend-<engine>`: optional alternative implementations,
  such as a verified TLS provider, QUIC engine or userspace packet stack.
  These are distinct from native OS adapters; their names identify the engine.
- `<layer>-lattice`: public facade, canonical model integration, explicit
  backend injection and feature/target-gated default backend selection.

Provider traits use associated types and generic dispatch by default.
Use dynamic dispatch only at deliberate heterogeneous/plugin boundaries.
Document buffer ownership, cancellation, deadlines, readiness, concurrency,
error behavior and task ownership as part of each contract. Keep native
capabilities explicit (query, do not assume); a weaker opt-in alternative
must not advertise itself as native support. Expose a typed unsupported
error rather than silently degrading.

| Layer | Pure protocol crates | Backend boundary |
| --- | --- | --- |
| Link | Ethernet, VLAN, ARP | Frame I/O, native link access |
| IP | IPv4, IPv6, ICMPv4/v6, NDP | Raw packet I/O and optional userspace IP processing |
| Transport | TCP, UDP, SCTP | Native sockets or userspace transport engines |
| TLS | TLS, DTLS contracts and model | Verified cryptographic/session engines |
| QUIC | QUIC wire/state/stream contracts | QUIC engine over an injected UDP provider |
| HTTP | HTTP/1.1, HTTP/2, HTTP/3, HPACK, QPACK | Stream or QUIC providers; optional HTTP engines |

Pure protocol crates do not need three OS-specific counterparts. TLS, QUIC
and HTTP should reuse lower-layer transport backends rather than reimplement
Linux/Windows/Darwin socket handling. Net Lattice owns OS network
configuration; Tunnel Lattice owns native tunnel device management. Do not
duplicate those responsibilities in the new protocol workspaces.

Every backend implements the same applicable contract test suite. Run it
on each supported native target; verify capability reporting and unsupported
operations, cancellation, resource lifetime and buffer ownership. Keep
protocol tests independent of real sockets where possible, and add loopback
and native integration tests to verify the adapter boundary. The facade
must permit replacement of the backend without changes to protocol logic.

## Initial inventory

| Existing location | Migration destination |
| --- | --- |
| net-lattice-ip: Ipv4Address, Ipv6Address, Ipv4Network, Ipv6Network, Ipv4PrefixLength, Ipv6PrefixLength | IP Lattice |
| net-lattice-model/address.rs: IpAddress, Network | IP Lattice, preserve family-safe semantics |
| net-lattice-model/mac.rs: MacAddress | Link Lattice |
| net-lattice-model/firewall.rs: reusable Protocol and PortRange | Transport Lattice, after semantic audit |
| flow-lattice/src/lib.rs: IpPrefix | IP Lattice, preserve normalization and matching |
| flow-lattice/src/lib.rs: DomainMatch | Shared domain predicates, after semantic audit |
| dns-lattice-model/matcher.rs: DomainPattern, DomainMatcher | Evaluate shared domain representation; retain DNS precedence and DNS-specific behavior |
| DNS transport and TLS adapters | Transport, TLS, QUIC, HTTP according to responsibility |

Net Lattice retains interface/route/neighbor/firewall observed and desired OS
state, mutation planning and native management. Flow retains ordered policy
evaluation and application/routing decisions. DNS retains wire records,
messages, DNSSEC, split-DNS, cache and upstream selection. Tunnel retains
device lifecycle and TUN/TAP-specific policy and metadata. A generic selector
or predicate can move; a domain-specific policy must not migrate wholesale
into a lower-layer crate.

## Migration order

1. Initialize the new public workspaces on main, use MPL-2.0 and the existing
   Rust 1.100 / edition 2024 baseline. Preserve upstream copyright and license.
2. Move MAC and IP value types with their existing behavior and tests.
   Add borrowed, mutable and owned packet views in the protocol-specific crates.
3. Switch all consumers directly to the new canonical types and protocol APIs.
   Remove obsolete implementations, redundant crates and legacy import paths
   once their replacements are verified. No compatibility-only crates, aliases,
   conversion layers, feature flags or deprecation transition period.
4. Classify each affected crate's release by its actual public API changes.
   A breaking change requires a major release for stable crates; compatible
   architectural changes receive a minor release. For pre-1.0 crates, use a
   minor bump for breaking changes and document the instability boundary.
   Upgrade the ecosystem together, in dependency order, after release gates pass.
   No version or tag is changed by this documentation commit.
5. Extract generic socket and TLS providers, QUIC and HTTP transport.
   DNS consumes these libraries rather than implementing a second network stack.
6. Resume Tunnel 0.7/1.0 and Flow integration in the agreed priority order.

## Non-negotiable gates

- No cyclic dependencies. Pure protocol parsing must not require OS backends.
- Borrow packet data; transfer owned buffers instead of unnecessary clones.
  Small value types may remain Copy where this is useful and semantically safe.
- Sans-I/O protocol state and Async Lattice execution contracts; no hidden
  runtime or blocking work on an async execution path.
- Keep packet parsing bounds, fragmentation, checksums and wire-format
  invariants explicit. Test intended protocol behavior and document deliberate
  semantic changes; do not preserve legacy behavior merely for compatibility.
- Cross-platform CI (Linux, Windows, macOS), no-default-features and selected
  feature builds, rustfmt, clippy, rustdoc and dependency-tree checks.
- No production Tokio dependency in migrated protocol libraries. Do not
  substitute an unchecked custom cryptographic implementation.
- Direct main commits, no development branches or force-pushes.

## Release policy

Architecture takes precedence over legacy compatibility. A source-incompatible
change in a public re-export, trait implementation, exposed dependency type,
feature contract, documented behavior or wire/storage format is a breaking
change even when the facade name remains unchanged. Internal dependency
replacement alone does not require a major bump when the public contract
remains compatible.

Maintain one implementation and one canonical type identity per concept.
Do not retain obsolete APIs just to avoid a major release. Provide a migration
guide mapping removed crates and symbols to their replacements rather than
compatibility code. Coordinate manifests, tests and documentation across all
twelve repositories; publish in topological dependency order. Do not remove
code before its replacement and consuming migrations are ready. Previously
published crate versions remain available for users pinned to older releases.

This policy supersedes the earlier compatibility-re-export plan. The
net-lattice-ip notice identifies a crate scheduled for retirement, not a
promise of a permanent shim.
