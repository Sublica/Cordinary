# Cordinary Protocol

[简体中文](README.zh-CN.md)

Cordinary Protocol is LicoLand's implementation-neutral **Protocol Layer**. It
owns protocol meaning: closed schemas and registries, deterministic wire
representations, security and lifecycle rules, definition-level conformance
corpora, content-addressed Protocol Line artifacts, and federation governance.

Products and implementations may execute an exact pinned definition or submit
proposals, but they cannot redefine it. Publication, implementation,
interoperability execution, audit, deployment, support, and operation remain
separate downstream concerns.

## Core Domain Model

This section is the sole authority for Cordinary's three domain entities.

| Entity | Definition | Authority boundary |
| --- | --- | --- |
| **Endpoint** | A user-controlled origin or destination of protected communication. Every independently key-holding device or isolated runtime is a separate Endpoint. | Sole runtime authority for its own keys, sessions, plaintext, protected state, peer acceptance, local approval, effects, and authenticated confirmations. |
| **Station** | An independently operated intermediary that transports opaque endpoint-protected data. | Untrusted by Endpoints. It has no user or device roster and only the transport authority explicitly granted by the pinned Protocol Line. |
| **Network** | A federation interoperability context whose participants recognize communication under one pinned Protocol Line. | Provides recognition and transport context; it is not a trust root, identity authority, plaintext authority, or endpoint security authority. |

```text
Endpoint A ── endpoint-protected Cordinary exchange ──▶
    Network { one or more untrusted Stations } ──▶ Endpoint B
```

Every independently key-holding device or isolated runtime is a distinct
Endpoint. A Group is a protected collaboration object whose members are
Endpoints, not a fourth entity.

## Current Definition

The tracked source graph defines `cordinary.protocol-line.v1` as:

| Property | Value |
| --- | --- |
| Lifecycle | `Candidate` |
| Definition status | `COMPLETE` |
| New-session eligibility | `true` |
| Publication eligibility | `false` |
| Protocol generation | `1` (Generation 1) |
| Mandatory capabilities | 8, all `COMPLETE` |
| Active Protection Profile | `stable-core`, `COMPLETE` |

The eight mandatory capabilities are Protocol Foundation, Identity, Pairwise
Protection, Generic Messaging, Reliable Exchange, Mailbox Transport, Group
Collaboration, and Federation Governance.

Identity defines a user-authorized authority chain for multiple independent
Endpoint devices and recovery. Each device keeps its own Endpoint keys and
sessions. Pairwise transcripts bind both Endpoint-state digests and their
sibling user-authority-state digests without creating a digest cycle. An exact
protected Endpoint confirmation, rather than a Station signal, advances
reliable finality. User/device authorization and local peer trust remain
separate decisions.

`stable-core` is an indivisible hybrid construction with paired X25519 and
ML-KEM-768 one-time prekeys, dual Ed25519 and ML-DSA-65 authentication,
fixed transcript-bound admission and confirmation, and a bounded X25519 Double
Ratchet. Profile and Protocol Line identities are computed from named,
non-circular semantic projections. Proof admission, security accounting, and
the complete declared conformance corpus are part of definition admission.

`sessionEligible: true` means the Candidate definition permits authenticated
sessions under the fixed V1 definition (Generation 1). It does not mean Published,
implemented, interoperable, audited, deployed, supported, or operational.

`publicationEligible: false` means this Candidate is ineligible for Protocol-Line
publication. Repository source, license, and documentation may still be published
as repository material under Apache-2.0.

Canonical current facts are in [`spec/v1/manifest.json`](spec/v1/manifest.json),
[`spec/protocol-lines.json`](spec/protocol-lines.json),
[`spec/protection-profiles.json`](spec/protection-profiles.json), and
[`docs/STATUS.md`](docs/STATUS.md).

## Documentation

The public English [documentation site](https://cordinary.org/) is an orientation
layer; the repository sources below remain authoritative.

- [Architecture](ARCHITECTURE.md)
- [Domain vocabulary](CONTEXT.md)
- [Current status](docs/STATUS.md)
- [Protocol documents](docs/protocols/)
- [Blind Room Wire & Crypto Contract (`cordinary.room.v1`)](docs/protocols/blind-room-v1.md)
- [Definition verification](docs/conformance/verification.md)
- [Canonical Field Registry](spec/FIELD-REGISTRY.md)
- [Formal documentation index](docs/README.md)

## Rust Two-Layer Workspace

This repository includes a two-crate Rust workspace (`edition = "2024"`,
`rust-version = "1.95"`, `#![forbid(unsafe_code)]`):

- **`crates/cordinary`** (zero-I/O protocol kernel): implements the
  `stable-core` hybrid post-quantum AKE (`ML-KEM-768` + `X25519` + `Ed25519` /
  `ML-DSA-65` / `ML-DSA-87`), classic Double Ratchet, multi-party Group Epoch
  Key Tree with per-event independent `DEK` and selective single-event
  disclosure, MPC Shamir GF(256) secret sharing and `t`-of-`n` quorum helpers,
  epoch blind write-token derivation, `cordinary.mailbox.v1` /
  `cordinary.room.v1` deterministic-CBOR wire codecs, and the `Pactium` v1
  light-client proof verifier (`JCS`, deterministic CBOR, RFC 6962 Merkle
  inclusion/consistency proofs, Hash-DAG split-view fork detection, and
  `SnapshotProof` verification). It has zero dependency on `cordinary-client`,
  `tokio`, network sockets, or filesystem crates.
- **`crates/cordinary-client`** (async endpoint client, one-way dependency on
  `cordinary`): implements the `tokio` + `rustls` multiplexed TLS 1.3 WebSocket
  carriers for `cordinary.mailbox.v1` and `cordinary.room.v1`, sliding-window
  pipelined batching, local blind-room Hash-DAG sync and encrypted snapshot
  compaction, durable obligation spool, caller-owned custody/storage ports, and
  the `cordinary-client` CLI binary.

Run both the definition-integrity suite and the Rust workspace verification:

```sh
npm run verify
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

License: Apache-2.0.
