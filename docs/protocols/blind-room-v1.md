# Cordinary Blind Room Protocol & Client Contract (`cordinary.room.v1`)

This document describes the implemented blind-room cryptographic primitives,
deterministic-CBOR wire frames, Pactium v1 light-client verification, and
endpoint snapshot compaction in `crates/cordinary` and `crates/cordinary-client`.

## 1. Two-Layer Crate Boundary

- **`crates/cordinary`** (`#![forbid(unsafe_code)]`, zero I/O):
  - `cordinary::provider::PqSignatureProvider`: FIPS 204 ML-DSA-87 (`2,592`-byte public key, `4,627`-byte signature).
  - `cordinary::blind_room`: Multi-party Group Epoch Key Tree (`X25519 + ML-KEM-768` per-member epoch wrapping, forward/post-compromise epoch rotation), per-event independent `DEK` (`ChaCha20-Poly1305`), hybrid selective single-event disclosure (`EventDisclosureGrant`), encrypted snapshot folding (`SealedRoomSnapshot`), and `cordinary.room.v1` deterministic-CBOR frame codec.
  - `cordinary::threshold`: Shamir GF(256) (`0x11b`) secret sharing with verifiable share commitments, `t`-of-`n` + required-role ML-DSA-87 quorum receipt verification, and epoch blind write-token derivation/verification.
  - `cordinary::pactium`: RFC 8785 JCS + Unicode NFC canonicalizer, RFC 8949 deterministic CBOR codec, RFC 6962 transparency-log Merkle inclusion & consistency proof verifier, ML-DSA-87 `SignedEnvelope` / `SignedReceipt` verifier, Hash-DAG parent linkage & equivocation/split-view fork detector, and `(prevStateRoot, deltaMerkleRoot, nextStateRoot)` snapshot consistency verifier.
- **`crates/cordinary-client`** (`#![forbid(unsafe_code)]`, depends one-way on `cordinary`):
  - `cordinary_client::room::BlindRoomClient`: Multiplexed async `tokio` + `rustls` WebSocket carrier over `cordinary.room.v1` with bounded sliding-window concurrency (`append_batch`, `append_event`, `request_sync`, `commit_snapshot`, `next_event`, `ack`).
  - `cordinary_client::room::BlindRoomCompactor`: Local Hash-DAG verifier and encrypted snapshot compactor that folds decrypted room/component deltas into a fresh `SealedRoomSnapshot` and `SnapshotConsistencyProof` and verifies remote snapshots fail-closed before decryption.

## 2. Wire Framing (`cordinary.room.v1`)

- Endpoint path: `GET /v1/rooms/<room_id_64_lowercase_hex>`
- WebSocket subprotocol: `Sec-WebSocket-Protocol: cordinary.room.v1`
- Framing: closed deterministic-CBOR maps with unsigned integer label `0` as the frame type. Unknown keys, non-canonical integers, oversized payloads, or trailing bytes fail closed.

### Client-to-Station Frames

| Type (`0`) | Name | Fields |
| --- | --- | --- |
| `32` | `ROOM_HELLO` | `1: room_id(32B)`, `2: epoch(u64)`, `3: state_root(32B)`, `4: blind_token(32B)` |
| `33` | `ROOM_APPEND` | `1: request_id(u32)`, `2: epoch(u64)`, `3: blind_token(32B)`, `4: parent_hashes([32B..<=16])`, `5: payload_cid(32B)`, `6: encrypted_event(1..524288B)`, `7?: pactium_envelope_json(bytes)` |
| `34` | `ROOM_SYNC_REQ` | `1: request_id(u32)`, `2: known_heads([32B..<=16])`, `3: from_epoch(u64)`, `4: limit(u32)` |
| `35` | `ROOM_SNAPSHOT_COMMIT` | `1: request_id(u32)`, `2: epoch(u64)`, `3: blind_token(32B)`, `4: prev_state_root(32B)`, `5: delta_merkle_root(32B)`, `6: next_state_root(32B)`, `7: snapshot_cid(32B)`, `8: encrypted_snapshot(1..2097152B)`, `9: pactium_proof_json(bytes)` |
| `36` | `ROOM_ACK` | `1: delivery_sequence(u64)` |

### Station-to-Client Frames

| Type (`0`) | Name | Fields |
| --- | --- | --- |
| `48` | `ROOM_READY` | `1: room_id(32B)`, `2: epoch(u64)`, `3: head_hashes([32B..<=16])`, `4: state_root(32B)` |
| `49` | `ROOM_RESULT` | `1: request_id(u32)`, `2: outcome(0=Accepted,1=Rejected,2=Transient)`, `3?: event_hash(32B)`, `4?: state_root(32B)`, `5?: failure_class(0..6)`, `6?: retry_after_ms(u32)` |
| `50` | `ROOM_EVENT` | `1: delivery_sequence(u64)`, `2: event_hash(32B)`, `3: epoch(u64)`, `4: parent_hashes([32B..<=16])`, `5: payload_cid(32B)`, `6: encrypted_event`, `7: state_root(32B)`, `8?: pactium_envelope_json` |
| `51` | `ROOM_SNAPSHOT` | `1: epoch(u64)`, `2: prev_state_root(32B)`, `3: delta_merkle_root(32B)`, `4: next_state_root(32B)`, `5: snapshot_cid(32B)`, `6: encrypted_snapshot`, `7: pactium_proof_json` |
| `52` | `ROOM_SYNC_DONE` | `1: request_id(u32)`, `2: head_hashes([32B..<=16])`, `3: state_root(32B)` |

## 3. Selective Single-Event Disclosure

Each sealed event uses an independent 32-byte `DEK` wrapped under the room epoch's `dek_wrap_key`. A room member can extract a single event's `DEK` and seal an `EventDisclosureGrant` to a summoned recipient's `(X25519, ML-KEM-768)` public keys. The recipient can decrypt only the granted event and cannot decrypt sibling events or recover the room's epoch root secret.
