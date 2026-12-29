#![cfg(test)]
//! End-to-end async `cordinary.room.v1` blind-room sync, sliding-window
//! pipelining, encrypted snapshot compaction, zero-plaintext server verification,
//! and malicious server fork/tamper rejection tests.

use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

use cordinary::blind_room::{
    EpochTreeState, ROOM_SUBPROTOCOL, RoomClientFrame, RoomMemberKey, RoomOutcome,
    RoomStationFrame, SealedRoomEvent, SealedRoomSnapshot, seal_room_event,
};
use cordinary::group::MemberRole;
use cordinary::pactium::{ForkReason, SnapshotConsistencyProof, compute_dag_event_hash};
use cordinary::provider::{AgreementProvider, PqSignatureProvider, RustCryptoProvider};
use cordinary_client::{
    BlindRoomClient, BlindRoomCompactor, PendingRoomAppend, RoomError, RoomInbound,
    RoomTransportConfig,
};

struct Party {
    endpoint_id: [u8; 32],
    x25519_secret: [u8; 32],
    ml_kem_seed: [u8; 64],
    ml_dsa_seed: [u8; 32],
    key: RoomMemberKey,
}

fn make_party(marker: u8, role: MemberRole) -> Party {
    let endpoint_id = [marker; 32];
    let x25519_secret = [marker + 10; 32];
    let ml_kem_seed = [marker + 20; 64];
    let ml_dsa_seed = [marker + 30; 32];
    let key = RoomMemberKey {
        endpoint_id,
        role,
        x25519_public: RustCryptoProvider.x25519_public(&x25519_secret),
        ml_kem_768_public: RustCryptoProvider.ml_kem_768_public(&ml_kem_seed),
        ml_dsa_87_public: RustCryptoProvider.ml_dsa_87_public(&ml_dsa_seed),
    };
    Party {
        endpoint_id,
        x25519_secret,
        ml_kem_seed,
        ml_dsa_seed,
        key,
    }
}

#[derive(Clone)]
struct StoredRoomEvent {
    seq: u64,
    ev_hash: [u8; 32],
    epoch: u64,
    parents: Vec<[u8; 32]>,
    cid: [u8; 32],
    blob: Vec<u8>,
    state_root: [u8; 32],
}

#[derive(Clone)]
struct StoredRoomSnapshot {
    epoch: u64,
    prev: [u8; 32],
    delta: [u8; 32],
    next: [u8; 32],
    cid: [u8; 32],
    blob: Vec<u8>,
    proof: Vec<u8>,
}

#[derive(Default)]
struct BlindStationStorage {
    raw_event_blobs: Vec<Vec<u8>>,
    raw_snapshot_blobs: Vec<Vec<u8>>,
    events: Vec<StoredRoomEvent>,
    snapshots: Vec<StoredRoomSnapshot>,
    acked_sequences: Vec<u64>,
}

async fn spawn_blind_room_station(
    room_id: [u8; 32],
    storage: Arc<Mutex<BlindStationStorage>>,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let store = Arc::clone(&storage);
            tokio::spawn(async move {
                let cb = |req: &Request, mut resp: Response| {
                    let proto = req
                        .headers()
                        .get("sec-websocket-protocol")
                        .and_then(|v| v.to_str().ok());
                    if proto == Some(ROOM_SUBPROTOCOL) {
                        resp.headers_mut()
                            .insert("sec-websocket-protocol", ROOM_SUBPROTOCOL.parse().unwrap());
                    }
                    Ok(resp)
                };
                let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(stream, cb).await else {
                    return;
                };
                // Expect ROOM_HELLO
                let Some(Ok(Message::Binary(hello_bytes))) = ws.next().await else {
                    return;
                };
                let Ok(RoomClientFrame::Hello { epoch, .. }) =
                    RoomClientFrame::decode(&hello_bytes)
                else {
                    return;
                };
                let ready = RoomStationFrame::Ready {
                    room_id,
                    epoch,
                    head_hashes: Vec::new(),
                    state_root: [0; 32],
                }
                .encode()
                .unwrap();
                if ws.send(Message::Binary(ready.into())).await.is_err() {
                    return;
                }

                while let Some(Ok(msg)) = ws.next().await {
                    let bytes = match msg {
                        Message::Binary(b) => b,
                        Message::Ping(p) => {
                            if ws.send(Message::Pong(p)).await.is_err() {
                                return;
                            }
                            continue;
                        }
                        Message::Pong(_) => continue,
                        Message::Close(_) => break,
                        _ => break,
                    };
                    match RoomClientFrame::decode(&bytes) {
                        Ok(RoomClientFrame::Append {
                            request_id,
                            epoch,
                            parent_hashes,
                            payload_cid,
                            encrypted_event,
                            ..
                        }) => {
                            let (seq, ev_hash, new_root) = {
                                let mut guard = store.lock().unwrap();
                                guard.raw_event_blobs.push(encrypted_event.clone());
                                let seq = guard.events.len() as u64;
                                let ev_hash = compute_dag_event_hash(
                                    epoch,
                                    seq,
                                    &parent_hashes,
                                    &payload_cid,
                                );
                                let new_root = ev_hash;
                                guard.events.push(StoredRoomEvent {
                                    seq,
                                    ev_hash,
                                    epoch,
                                    parents: parent_hashes,
                                    cid: payload_cid,
                                    blob: encrypted_event,
                                    state_root: new_root,
                                });
                                (seq, ev_hash, new_root)
                            };
                            let res = RoomStationFrame::Result {
                                request_id,
                                outcome: RoomOutcome::Accepted,
                                event_hash: Some(ev_hash),
                                state_root: Some(new_root),
                                failure_class: None,
                                retry_after_ms: None,
                                delivery_sequence: Some(seq),
                            }
                            .encode()
                            .unwrap();
                            if ws.send(Message::Binary(res.into())).await.is_err() {
                                return;
                            }
                        }
                        Ok(RoomClientFrame::SyncReq {
                            request_id,
                            known_heads,
                            from_epoch,
                            limit,
                        }) => {
                            let (events, snapshots) = {
                                let guard = store.lock().unwrap();
                                (guard.events.clone(), guard.snapshots.clone())
                            };
                            let mut known = std::collections::HashSet::new();
                            let by_hash: std::collections::HashMap<[u8; 32], &StoredRoomEvent> =
                                events.iter().map(|e| (e.ev_hash, e)).collect();
                            let mut walk: Vec<[u8; 32]> = known_heads.clone();
                            while let Some(h) = walk.pop() {
                                if !known.insert(h) {
                                    continue;
                                }
                                if let Some(node) = by_hash.get(&h) {
                                    for p in &node.parents {
                                        if !known.contains(p) {
                                            walk.push(*p);
                                        }
                                    }
                                }
                            }
                            let missing: Vec<&StoredRoomEvent> = events
                                .iter()
                                .filter(|e| e.epoch >= from_epoch && !known.contains(&e.ev_hash))
                                .collect();
                            let page_limit = (limit as usize).min(256);
                            let has_more = missing.len() > page_limit;
                            let delivered = if has_more {
                                &missing[..page_limit]
                            } else {
                                &missing[..]
                            };
                            let mut frontier: std::collections::BTreeSet<[u8; 32]> =
                                known_heads.into_iter().collect();
                            let mut last_root = [0_u8; 32];
                            for ev in delivered {
                                for p in &ev.parents {
                                    frontier.remove(p);
                                }
                                frontier.insert(ev.ev_hash);
                                last_root = ev.state_root;
                                let frame = RoomStationFrame::Event {
                                    delivery_sequence: ev.seq,
                                    event_hash: ev.ev_hash,
                                    epoch: ev.epoch,
                                    parent_hashes: ev.parents.clone(),
                                    payload_cid: ev.cid,
                                    encrypted_event: ev.blob.clone(),
                                    state_root: ev.state_root,
                                    pactium_envelope_json: None,
                                }
                                .encode()
                                .unwrap();
                                if ws.send(Message::Binary(frame.into())).await.is_err() {
                                    return;
                                }
                            }
                            for snap in snapshots {
                                last_root = snap.next;
                                let frame = RoomStationFrame::Snapshot {
                                    epoch: snap.epoch,
                                    prev_state_root: snap.prev,
                                    delta_merkle_root: snap.delta,
                                    next_state_root: snap.next,
                                    snapshot_cid: snap.cid,
                                    encrypted_snapshot: snap.blob,
                                    pactium_proof_json: snap.proof,
                                }
                                .encode()
                                .unwrap();
                                if ws.send(Message::Binary(frame.into())).await.is_err() {
                                    return;
                                }
                            }
                            let heads: Vec<[u8; 32]> = frontier.into_iter().collect();
                            let done = RoomStationFrame::SyncDone {
                                request_id,
                                head_hashes: heads,
                                state_root: last_root,
                                has_more,
                            }
                            .encode()
                            .unwrap();
                            if ws.send(Message::Binary(done.into())).await.is_err() {
                                return;
                            }
                        }
                        Ok(RoomClientFrame::SnapshotCommit {
                            request_id,
                            epoch,
                            prev_state_root,
                            delta_merkle_root,
                            next_state_root,
                            snapshot_cid,
                            encrypted_snapshot,
                            pactium_proof_json,
                            ..
                        }) => {
                            {
                                let mut guard = store.lock().unwrap();
                                guard.raw_snapshot_blobs.push(encrypted_snapshot.clone());
                                guard.snapshots.push(StoredRoomSnapshot {
                                    epoch,
                                    prev: prev_state_root,
                                    delta: delta_merkle_root,
                                    next: next_state_root,
                                    cid: snapshot_cid,
                                    blob: encrypted_snapshot,
                                    proof: pactium_proof_json,
                                });
                            }
                            let res = RoomStationFrame::Result {
                                request_id,
                                outcome: RoomOutcome::Accepted,
                                event_hash: Some(snapshot_cid),
                                state_root: Some(next_state_root),
                                failure_class: None,
                                retry_after_ms: None,
                                delivery_sequence: None,
                            }
                            .encode()
                            .unwrap();
                            if ws.send(Message::Binary(res.into())).await.is_err() {
                                return;
                            }
                        }
                        Ok(RoomClientFrame::Ack { delivery_sequence }) => {
                            store
                                .lock()
                                .unwrap()
                                .acked_sequences
                                .push(delivery_sequence);
                        }
                        _ => break,
                    }
                }
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blind_room_pipelined_sync_compaction_zero_plaintext_and_fork_rejection() {
    let alice = make_party(1, MemberRole::StateAuthority);
    let bob = make_party(2, MemberRole::Member);
    let charlie = make_party(3, MemberRole::Member);
    let members = vec![alice.key.clone(), bob.key.clone(), charlie.key.clone()];
    let room_id = [0x99; 32];
    let canary_phrase = b"CANARY-ZERO-PLAINTEXT-VISUAL-CARD-SECRET-987654";

    let (alice_epoch, wrapped) =
        EpochTreeState::create_genesis(room_id, members.clone(), &[0x55; 32]).unwrap();
    let bob_epoch = EpochTreeState::join_from_wrapped(
        room_id,
        0,
        members,
        &bob.x25519_secret,
        &bob.ml_kem_seed,
        wrapped
            .iter()
            .find(|w| w.recipient_endpoint == bob.endpoint_id)
            .unwrap(),
    )
    .unwrap();

    let storage = Arc::new(Mutex::new(BlindStationStorage::default()));
    let port = spawn_blind_room_station(room_id, Arc::clone(&storage)).await;

    let mut cfg = RoomTransportConfig::new(format!("ws://127.0.0.1:{port}"), "test-bearer-token");
    cfg.allow_insecure_loopback = true;
    cfg.max_inflight = 8;

    let alice_client = BlindRoomClient::connect(&cfg, &alice_epoch, [0; 32])
        .await
        .expect("alice connect");

    // 1. Concurrent sliding-window append_batch pipelining (12 events)
    let mut batch = Vec::new();
    for i in 0_u8..12 {
        let mut payload = canary_phrase.to_vec();
        payload.push(b'-');
        payload.push(b'0' + (i % 10));
        let sealed = seal_room_event(
            &alice_epoch,
            [i + 1; 16],
            &[],
            &payload,
            &[i + 100; 32],
            [i + 1; 12],
            [i + 50; 12],
        )
        .unwrap();
        let blind_token = alice_epoch.derive_write_token(&[0; 32]);
        batch.push(PendingRoomAppend {
            epoch: 0,
            blind_token,
            parent_hashes: Vec::new(),
            payload_cid: sealed.payload_cid,
            encrypted_event: sealed.encode().unwrap(),
            pactium_envelope_json: None,
        });
    }
    let results = alice_client.append_batch(batch).await;
    assert_eq!(results.len(), 12);
    for res in results {
        assert!(res.is_ok(), "pipelined append failed: {res:?}");
    }

    // 2. Build a causal 3-event Hash-DAG chain locally and compact into an encrypted snapshot
    let mut alice_compactor = BlindRoomCompactor::new(alice_epoch.clone(), [0; 32]);
    let mut bob_compactor = BlindRoomCompactor::new(bob_epoch.clone(), [0; 32]);

    let ev0 = seal_room_event(
        &alice_epoch,
        [10; 16],
        &[],
        canary_phrase,
        &[0x11; 32],
        [1; 12],
        [2; 12],
    )
    .unwrap();
    let h0 = compute_dag_event_hash(0, 0, &[], &ev0.payload_cid);
    assert_eq!(
        alice_compactor
            .admit_and_open_event(h0, 0, &ev0, h0, true)
            .unwrap(),
        canary_phrase
    );
    assert_eq!(
        bob_compactor
            .admit_and_open_event(h0, 0, &ev0, h0, true)
            .unwrap(),
        canary_phrase
    );

    let ev1 = seal_room_event(
        &alice_epoch,
        [11; 16],
        &[h0],
        b"delta-1: visual card moved to review",
        &[0x22; 32],
        [3; 12],
        [4; 12],
    )
    .unwrap();
    let h1 = compute_dag_event_hash(0, 1, &[h0], &ev1.payload_cid);
    alice_compactor
        .admit_and_open_event(h1, 1, &ev1, h1, true)
        .unwrap();
    bob_compactor
        .admit_and_open_event(h1, 1, &ev1, h1, true)
        .unwrap();

    // Malicious server split-view fork at same (epoch=0, seq=1) MUST be rejected deterministically!
    let evil_ev1 = seal_room_event(
        &alice_epoch,
        [99; 16],
        &[h0],
        b"evil-fork-event",
        &[0x33; 32],
        [5; 12],
        [6; 12],
    )
    .unwrap();
    let evil_h1 = compute_dag_event_hash(0, 1, &[h0], &evil_ev1.payload_cid);
    let fork_err = bob_compactor
        .admit_and_open_event(evil_h1, 1, &evil_ev1, evil_h1, true)
        .expect_err("split-view fork MUST be rejected");
    assert!(matches!(
        fork_err,
        RoomError::ForkDetected {
            reason: ForkReason::ConflictingSequence,
            ..
        }
    ));

    // Fold decrypted visual-card deltas into a fresh encrypted snapshot + ML-DSA-87 consistency proof
    let folded_state = format!(
        "{{\"folded\":true,\"secret\":\"{}\"}}",
        std::str::from_utf8(canary_phrase).unwrap()
    );
    let (snapshot, proof) = alice_compactor
        .compact_snapshot(
            [77; 16],
            folded_state.as_bytes(),
            &[("alice", &alice.ml_dsa_seed), ("bob", &bob.ml_dsa_seed)],
            &[0x44; 32],
            [7; 12],
            [8; 12],
        )
        .expect("compact snapshot");

    // Commit encrypted snapshot to station and sync it on Bob's client
    alice_client
        .commit_snapshot(&alice_epoch, &snapshot, &proof)
        .await
        .expect("commit snapshot");

    let mut bob_client = BlindRoomClient::connect(&cfg, &bob_epoch, [0; 32])
        .await
        .expect("bob connect");
    let sync = bob_client
        .request_sync(Vec::new(), 0, 100)
        .await
        .expect("bob sync");
    assert_eq!(sync.state_root, snapshot.next_state_root);

    let mut received_snapshot = None;
    for _ in 0..13 {
        match bob_client.next_event().await.unwrap() {
            RoomInbound::Event(ev) => {
                let decoded = SealedRoomEvent::decode(&ev.encrypted_event).unwrap();
                assert_eq!(decoded.payload_cid, ev.payload_cid);
                bob_client.ack(ev.delivery_sequence).await.unwrap();
            }
            RoomInbound::Snapshot(s) => {
                received_snapshot = Some(s);
            }
        }
    }
    let remote_snap = received_snapshot.expect("bob must receive compacted snapshot");
    let decoded_snap = SealedRoomSnapshot::decode(&remote_snap.encrypted_snapshot).unwrap();
    let decoded_proof: SnapshotConsistencyProof =
        serde_json::from_slice(&remote_snap.pactium_proof_json).unwrap();

    let resolver = |key_id: &str| match key_id {
        "alice" => Some(alice.key.ml_dsa_87_public.clone()),
        "bob" => Some(bob.key.ml_dsa_87_public.clone()),
        _ => None,
    };

    // Tampered snapshot root MUST fail closed before decrypting!
    let mut tampered_proof = decoded_proof.clone();
    tampered_proof.next_state_root[0] ^= 0xff;
    assert!(
        bob_compactor
            .verify_and_apply_remote_snapshot(&decoded_snap, &tampered_proof, Some(&resolver), 2)
            .is_err()
    );

    // Honest snapshot with 2-of-2 ML-DSA-87 quorum proof verifies & opens cleanly!
    let opened = bob_compactor
        .verify_and_apply_remote_snapshot(&decoded_snap, &decoded_proof, Some(&resolver), 2)
        .expect("bob must verify and open honest snapshot");
    assert_eq!(opened, folded_state.as_bytes());
    assert_eq!(bob_compactor.current_state_root(), snapshot.next_state_root);

    // 3. Prove 0% plaintext leakage on the server: canary phrase absent from ALL station blobs!
    let guard = storage.lock().unwrap();
    assert_eq!(guard.raw_event_blobs.len(), 12);
    assert_eq!(guard.raw_snapshot_blobs.len(), 1);
    for blob in guard
        .raw_event_blobs
        .iter()
        .chain(guard.raw_snapshot_blobs.iter())
    {
        assert!(
            !blob
                .windows(canary_phrase.len())
                .any(|w| w == canary_phrase),
            "ZERO plaintext allowed in blind room station storage!"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blind_room_sync_all_drains_over_256_backlog_and_never_acks_before_verify_and_persist() {
    let alice = make_party(11, MemberRole::StateAuthority);
    let bob = make_party(12, MemberRole::Member);
    let members = vec![alice.key.clone(), bob.key.clone()];
    let room_id = [0x42; 32];

    let (alice_epoch, wrapped) =
        EpochTreeState::create_genesis(room_id, members.clone(), &[0x77; 32]).unwrap();
    let bob_epoch = EpochTreeState::join_from_wrapped(
        room_id,
        0,
        members,
        &bob.x25519_secret,
        &bob.ml_kem_seed,
        wrapped
            .iter()
            .find(|w| w.recipient_endpoint == bob.endpoint_id)
            .unwrap(),
    )
    .unwrap();

    let storage = Arc::new(Mutex::new(BlindStationStorage::default()));
    let port = spawn_blind_room_station(room_id, Arc::clone(&storage)).await;
    let mut cfg = RoomTransportConfig::new(format!("ws://127.0.0.1:{port}"), "test-bearer-token");
    cfg.allow_insecure_loopback = true;

    let alice_client = BlindRoomClient::connect(&cfg, &alice_epoch, [0; 32])
        .await
        .expect("alice connect");

    // Append a 300-event causal Hash-DAG chain (>256 single-page ceiling).
    let total_events: usize = 300;
    let mut parent_hashes: Vec<[u8; 32]> = Vec::new();
    for i in 0..total_events {
        let mut msg_id = [0_u8; 16];
        msg_id[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let mut dek_entropy = [0_u8; 32];
        dek_entropy[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
        let mut wrap_nonce = [0_u8; 12];
        wrap_nonce[..8].copy_from_slice(&(i as u64 + 1000).to_be_bytes());
        let mut content_nonce = [0_u8; 12];
        content_nonce[..8].copy_from_slice(&(i as u64 + 2000).to_be_bytes());
        let payload = format!("causal-msg-{i}");
        let sealed = seal_room_event(
            &alice_epoch,
            msg_id,
            &parent_hashes,
            payload.as_bytes(),
            &dek_entropy,
            wrap_nonce,
            content_nonce,
        )
        .unwrap();
        let receipt = alice_client
            .append_event(&alice_epoch, &sealed, &[0; 32], None)
            .await
            .expect("append event");
        parent_hashes = vec![receipt.event_hash.expect("event hash")];
    }

    // Bob syncs the entire 300-event backlog across 2 pages (256 + 44).
    let mut bob_client = BlindRoomClient::connect(&cfg, &bob_epoch, [0; 32])
        .await
        .expect("bob connect");
    let batch = bob_client
        .sync_all(Vec::new(), 0, 256)
        .await
        .expect("multi-page sync_all");
    assert_eq!(batch.pages_fetched, 2);
    assert_eq!(batch.events.len(), total_events);
    assert_eq!(batch.head_hashes, parent_hashes);

    // P1-5: sync_all MUST NOT auto-ACK any frame before verification & persistence!
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    assert!(
        storage.lock().unwrap().acked_sequences.is_empty(),
        "BlindRoomClient must never auto-ACK unverified frames"
    );

    let mut bob_compactor = BlindRoomCompactor::new(bob_epoch, [0; 32]);

    // A tampered frame MUST fail verification and MUST NOT be ACKed.
    let mut tampered = batch.events[0].clone();
    tampered.encrypted_event[0] ^= 0xff;
    assert!(
        bob_client
            .verify_and_ack_event(&tampered, &mut bob_compactor, true)
            .await
            .is_err()
    );

    // A frame whose local persistence fails MUST NOT be ACKed.
    let mut persisted_count = 0usize;
    assert!(
        bob_client
            .verify_persist_and_ack_event(&batch.events[0], &mut bob_compactor, true, |_| {
                Err(RoomError::Io(std::io::Error::other("disk full")))
            })
            .await
            .is_err()
    );
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    assert!(
        storage.lock().unwrap().acked_sequences.is_empty(),
        "failed verification or persistence must not send ROOM_ACK"
    );

    // Verify, persist, and ACK all 300 ancestor events in topological order.
    for (idx, ev) in batch.events.iter().enumerate() {
        let expected = format!("causal-msg-{idx}");
        let plaintext = bob_client
            .verify_persist_and_ack_event(ev, &mut bob_compactor, true, |pt| {
                assert_eq!(pt, expected.as_bytes());
                persisted_count += 1;
                Ok(())
            })
            .await
            .expect("verify, persist, and ack honest event");
        assert_eq!(plaintext, expected.as_bytes());
    }
    assert_eq!(persisted_count, total_events);

    // Confirm all 300 verified sequences landed as ROOM_ACK on the station.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let len = storage.lock().unwrap().acked_sequences.len();
        if len == total_events {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected {total_events} ACKs, got {len}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[test]
fn prepare_snapshot_does_not_mutate_until_committed_and_supports_header_chain_and_idempotency() {
    use cordinary::pactium::{SnapshotApplyStatus, SnapshotTransitionHeader};
    use cordinary_client::RoomInboundSnapshot;

    let alice = make_party(21, MemberRole::StateAuthority);
    let bob = make_party(22, MemberRole::Member);
    let members = vec![alice.key.clone(), bob.key.clone()];
    let room_id = [0x7e; 32];

    let (alice_epoch, wrapped) =
        EpochTreeState::create_genesis(room_id, members.clone(), &[0x31; 32]).unwrap();
    let bob_epoch = EpochTreeState::join_from_wrapped(
        room_id,
        0,
        members,
        &bob.x25519_secret,
        &bob.ml_kem_seed,
        wrapped
            .iter()
            .find(|w| w.recipient_endpoint == bob.endpoint_id)
            .unwrap(),
    )
    .unwrap();

    let mut alice_compactor = BlindRoomCompactor::new(alice_epoch.clone(), [0; 32]);
    let mut bob_compactor = BlindRoomCompactor::new(bob_epoch, [0; 32]);

    let ev0 = seal_room_event(
        &alice_epoch,
        [1; 16],
        &[],
        b"delta-0",
        &[0x11; 32],
        [1; 12],
        [2; 12],
    )
    .unwrap();
    let h0 = compute_dag_event_hash(0, 0, &[], &ev0.payload_cid);
    alice_compactor
        .admit_and_open_event(h0, 0, &ev0, h0, true)
        .unwrap();

    // A-P0-06: prepare_snapshot MUST NOT mutate current_state_root or pending_delta_cids!
    let prep1 = alice_compactor
        .prepare_snapshot(
            [10; 16],
            b"{\"v\":1}",
            &[("alice", &alice.ml_dsa_seed)],
            &[0x41; 32],
            [3; 12],
            [4; 12],
        )
        .unwrap();
    assert_eq!(alice_compactor.current_state_root(), [0; 32]);
    assert_eq!(alice_compactor.pending_delta_cids(), &[ev0.payload_cid]);

    // Commit phase 2 advances root and clears ONLY covered deltas.
    alice_compactor.commit_prepared_snapshot(&prep1).unwrap();
    assert_eq!(
        alice_compactor.current_state_root(),
        prep1.snapshot.next_state_root
    );
    assert!(alice_compactor.pending_delta_cids().is_empty());

    // Second compaction S2 (R_1 -> R_2) while Bob is still offline at R_0.
    let ev1 = seal_room_event(
        &alice_epoch,
        [2; 16],
        &[prep1.snapshot.snapshot_cid],
        b"delta-1",
        &[0x22; 32],
        [5; 12],
        [6; 12],
    )
    .unwrap();
    let h1 = compute_dag_event_hash(0, 1, &[prep1.snapshot.snapshot_cid], &ev1.payload_cid);
    alice_compactor
        .admit_and_open_event(h1, 1, &ev1, h1, true)
        .unwrap();
    let prep2 = alice_compactor
        .prepare_snapshot(
            [11; 16],
            b"{\"v\":2}",
            &[("alice", &alice.ml_dsa_seed)],
            &[0x42; 32],
            [7; 12],
            [8; 12],
        )
        .unwrap();
    alice_compactor.commit_prepared_snapshot(&prep2).unwrap();

    let resolver = |kid: &str| {
        if kid == "alice" {
            Some(alice.key.ml_dsa_87_public.clone())
        } else {
            None
        }
    };

    // Build wire RoomInboundSnapshot for S2 carrying headerChain = [H1].
    let hdr1 = SnapshotTransitionHeader {
        epoch: prep1.snapshot.epoch,
        prev_state_root: prep1.snapshot.prev_state_root,
        delta_merkle_root: prep1.snapshot.delta_merkle_root,
        next_state_root: prep1.snapshot.next_state_root,
        snapshot_cid: prep1.snapshot.snapshot_cid,
        delta_cids: prep1.proof.delta_cids.clone(),
        compacted_parent_hashes: Vec::new(),
        envelope: prep1.proof.envelope.clone(),
    };
    let mut proof_json_val = serde_json::to_value(&prep2.proof).unwrap();
    proof_json_val["headerChain"] = serde_json::to_value(&[hdr1]).unwrap();
    let inbound_s2 = RoomInboundSnapshot {
        epoch: prep2.snapshot.epoch,
        prev_state_root: prep2.snapshot.prev_state_root,
        delta_merkle_root: prep2.snapshot.delta_merkle_root,
        next_state_root: prep2.snapshot.next_state_root,
        snapshot_cid: prep2.snapshot.snapshot_cid,
        encrypted_snapshot: prep2.snapshot.encode().unwrap(),
        pactium_proof_json: serde_json::to_vec(&proof_json_val).unwrap(),
    };

    // Bob (at R_0, 2 compactions behind) advances cleanly to R_2 via headerChain!
    let (plain, status) = bob_compactor
        .verify_and_apply_inbound_snapshot(&inbound_s2, Some(&resolver), 1)
        .expect("bob catches up 2 snapshots via header chain");
    assert_eq!(plain, b"{\"v\":2}");
    assert_eq!(status, SnapshotApplyStatus::Advance { steps_verified: 2 });
    assert_eq!(
        bob_compactor.current_state_root(),
        prep2.snapshot.next_state_root
    );

    // Replaying S2 again is idempotent (AlreadyApplied, never StateRollback).
    let (plain_again, status_again) = bob_compactor
        .verify_and_apply_inbound_snapshot(&inbound_s2, Some(&resolver), 1)
        .expect("replaying S2 must be idempotent");
    assert_eq!(plain_again, b"{\"v\":2}");
    assert_eq!(status_again, SnapshotApplyStatus::AlreadyApplied);
}

#[test]
fn spool_two_phase_peek_preserves_packet_until_ack() {
    use cordinary_client::{HandleToken, PacketSink, Spool, Verdict};

    let tmp =
        std::env::temp_dir().join(format!("cordinary-spool-two-phase-{}", std::process::id()));
    if let Err(error) = std::fs::remove_dir_all(&tmp)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("cleanup: {}", error.kind());
    }
    let mut spool = Spool::open(&tmp).expect("open spool");
    let handle = HandleToken::from_bytes([0x5a; 32]);
    assert_eq!(spool.accept(7, handle, b"opaque-packet"), Verdict::Done);

    let stored = spool.stored(handle).expect("list stored");
    assert_eq!(stored.len(), 1);
    let path = &stored[0].1;

    // Phase 1: peek reads without removing the file.
    let bytes = spool.peek(path).expect("peek");
    assert_eq!(bytes, b"opaque-packet");
    assert!(
        path.exists(),
        "peek MUST NOT delete spool file before persist"
    );

    // Phase 2: ack deletes after persist succeeds.
    spool.ack(path, false).expect("ack");
    assert!(!path.exists(), "ack MUST delete spool file after persist");
    if let Err(error) = std::fs::remove_dir_all(&tmp)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("cleanup: {}", error.kind());
    }
}

#[test]
fn concurrent_event_recovers_across_snapshot_compaction_and_receipt_commit_is_strict() {
    use cordinary::pactium::{SnapshotApplyStatus, encode_hex};
    use cordinary_client::{AppendReceipt, RoomInboundSnapshot};

    let alice = make_party(31, MemberRole::StateAuthority);
    let bob = make_party(32, MemberRole::Member);
    let members = vec![alice.key.clone(), bob.key.clone()];
    let room_id = [0x8c; 32];

    let (alice_epoch, wrapped) =
        EpochTreeState::create_genesis(room_id, members.clone(), &[0x41; 32]).unwrap();
    let bob_epoch = EpochTreeState::join_from_wrapped(
        room_id,
        0,
        members,
        &bob.x25519_secret,
        &bob.ml_kem_seed,
        wrapped
            .iter()
            .find(|w| w.recipient_endpoint == bob.endpoint_id)
            .unwrap(),
    )
    .unwrap();

    let mut alice_compactor = BlindRoomCompactor::new(alice_epoch.clone(), [0; 32]);
    let mut bob_compactor = BlindRoomCompactor::new(bob_epoch, [0; 32]);

    // Event 1 compacted into Snapshot 1; concurrent Event 2 references Event 1 as parent!
    let ev1 = seal_room_event(
        &alice_epoch,
        [1; 16],
        &[],
        b"event-1-compacted",
        &[0x11; 32],
        [1; 12],
        [2; 12],
    )
    .unwrap();
    let h1 = compute_dag_event_hash(0, 1, &[], &ev1.payload_cid);
    alice_compactor
        .admit_and_open_event(h1, 1, &ev1, h1, true)
        .unwrap();

    let prep1 = alice_compactor
        .prepare_snapshot(
            [10; 16],
            b"{\"snap\":1}",
            &[("alice", &alice.ml_dsa_seed)],
            &[0x51; 32],
            [3; 12],
            [4; 12],
        )
        .unwrap();

    // R2A-P0-07: commit_snapshot_receipt MUST reject empty/mismatched receipts!
    let empty_receipt = AppendReceipt {
        event_hash: None,
        state_root: None,
        delivery_sequence: None,
    };
    assert!(
        alice_compactor
            .commit_snapshot_receipt(&prep1.snapshot, &prep1.covered_delta_cids, &empty_receipt)
            .is_err(),
        "empty station receipt MUST NOT advance compactor state"
    );
    let valid_receipt = AppendReceipt {
        event_hash: Some(prep1.snapshot.snapshot_cid),
        state_root: Some(prep1.snapshot.next_state_root),
        delivery_sequence: Some(2),
    };
    alice_compactor
        .commit_snapshot_receipt(&prep1.snapshot, &prep1.covered_delta_cids, &valid_receipt)
        .expect("matched station receipt must advance compactor");

    // R2B-P0-04: Bob syncs Snapshot 1 carrying compactedParentHashes = [h1], then receives concurrent ev2 (parent h1)!
    let mut proof_val = serde_json::to_value(&prep1.proof).unwrap();
    proof_val["compactedParentHashes"] = serde_json::json!([encode_hex(&h1)]);
    let inbound_s1 = RoomInboundSnapshot {
        epoch: prep1.snapshot.epoch,
        prev_state_root: prep1.snapshot.prev_state_root,
        delta_merkle_root: prep1.snapshot.delta_merkle_root,
        next_state_root: prep1.snapshot.next_state_root,
        snapshot_cid: prep1.snapshot.snapshot_cid,
        encrypted_snapshot: prep1.snapshot.encode().unwrap(),
        pactium_proof_json: serde_json::to_vec(&proof_val).unwrap(),
    };
    let resolver = |kid: &str| {
        if kid == "alice" {
            Some(alice.key.ml_dsa_87_public.clone())
        } else {
            None
        }
    };
    let (plain, status) = bob_compactor
        .verify_and_apply_inbound_snapshot(&inbound_s1, Some(&resolver), 1)
        .expect("bob installs snapshot 1 with compactedParentHashes");
    assert_eq!(plain, b"{\"snap\":1}");
    assert_eq!(status, SnapshotApplyStatus::Advance { steps_verified: 1 });

    // Concurrent ev2 whose parent is pruned h1 MUST be accepted cleanly (never MissingParents)!
    let ev2 = seal_room_event(
        &alice_epoch,
        [2; 16],
        &[h1],
        b"event-2-concurrent-survivor",
        &[0x22; 32],
        [5; 12],
        [6; 12],
    )
    .unwrap();
    let h2 = compute_dag_event_hash(0, 2, &[h1], &ev2.payload_cid);
    let opened_ev2 = bob_compactor
        .admit_and_open_event(h2, 2, &ev2, prep1.snapshot.next_state_root, true)
        .expect("concurrent event referencing compacted parent anchor must verify");
    assert_eq!(opened_ev2, b"event-2-concurrent-survivor");

    // Bogus unknown parent MUST still fail closed with MissingParents!
    let ev_bad = seal_room_event(
        &alice_epoch,
        [3; 16],
        &[[0xde; 32]],
        b"orphan",
        &[0x33; 32],
        [7; 12],
        [8; 12],
    )
    .unwrap();
    let h_bad = compute_dag_event_hash(0, 3, &[[0xde; 32]], &ev_bad.payload_cid);
    assert!(matches!(
        bob_compactor.admit_and_open_event(h_bad, 3, &ev_bad, prep1.snapshot.next_state_root, true),
        Err(RoomError::MissingParents(_))
    ));
}

#[test]
fn blind_room_anchor_external_checkpoint_admits_post_snapshot_events() {
    let alice = make_party(11, MemberRole::StateAuthority);
    let bob = make_party(22, MemberRole::Member);
    let room_id = [0x9a; 32];
    let (epoch0, _) =
        EpochTreeState::create_genesis(room_id, vec![alice.key, bob.key], &[0x44; 32]).unwrap();

    let snapshot_cid = [0xab; 32];
    let snap_state_root = [0xcd; 32];
    let mut compactor = BlindRoomCompactor::new(epoch0.clone(), [0; 32]);
    compactor.anchor_external_checkpoint(snapshot_cid, snap_state_root, 0, 0);
    assert_eq!(compactor.current_state_root(), snap_state_root);

    let ev_after = seal_room_event(
        &epoch0,
        [5; 16],
        &[snapshot_cid],
        b"post-snapshot-epoch-0",
        &[0x55; 32],
        [1; 12],
        [2; 12],
    )
    .unwrap();
    let h_after = compute_dag_event_hash(0, 1, &[snapshot_cid], &ev_after.payload_cid);
    let opened = compactor
        .admit_and_open_event(h_after, 1, &ev_after, snap_state_root, true)
        .expect("event referencing anchored external snapshot_cid must verify");
    assert_eq!(opened, b"post-snapshot-epoch-0");

    let ev_orphan = seal_room_event(
        &epoch0,
        [6; 16],
        &[[0xef; 32]],
        b"orphan-event",
        &[0x66; 32],
        [3; 12],
        [4; 12],
    )
    .unwrap();
    let h_orphan = compute_dag_event_hash(0, 2, &[[0xef; 32]], &ev_orphan.payload_cid);
    assert!(matches!(
        compactor.admit_and_open_event(h_orphan, 2, &ev_orphan, snap_state_root, true),
        Err(RoomError::MissingParents(_))
    ));
}

#[test]
fn r4_p0_01_epoch_transition_rejects_secret_fields_on_outer_wrapper() {
    use cordinary::pactium::{
        EpochTransitionPayload, hash_write_token_key, sign_epoch_transition_envelope,
        verify_epoch_transition_envelope,
    };
    let alice = make_party(41, MemberRole::StateAuthority);
    let room_id = [0x55; 32];
    let payload = EpochTransitionPayload {
        room_id: cordinary::pactium::encode_hex(&room_id),
        prev_epoch: 0,
        next_epoch: 1,
        next_write_token_key_hash: hash_write_token_key(&[0x77; 32]),
        next_tree_root_hex: None,
        next_quorum_policy: None,
        key_bundle_cid: None,
        payload_cid: None,
        parent_hashes: None,
    };
    let env = sign_epoch_transition_envelope(&payload, &[("alice", &alice.ml_dsa_seed)]).unwrap();
    let resolver = |kid: &str| {
        if kid == "alice" {
            Some(alice.key.ml_dsa_87_public.clone())
        } else {
            None
        }
    };
    let clean_val = serde_json::to_value(&env).unwrap();
    assert!(verify_epoch_transition_envelope(&clean_val, &room_id, 0, &resolver, 1).is_ok());

    let mut smuggled = clean_val.clone();
    smuggled["nextWriteTokenKeyHex"] =
        serde_json::json!(cordinary::pactium::encode_hex(&[0x77; 32]));
    assert!(
        verify_epoch_transition_envelope(&smuggled, &room_id, 0, &resolver, 1).is_err(),
        "outer wrapper carrying nextWriteTokenKeyHex must fail closed"
    );

    let mut smuggled_extra = clean_val;
    smuggled_extra["extraField"] = serde_json::json!("unexpected");
    assert!(
        verify_epoch_transition_envelope(&smuggled_extra, &room_id, 0, &resolver, 1).is_err(),
        "SignedEnvelope with unknown outer field must fail closed"
    );
}

#[test]
fn r4_p0_03_inbound_snapshot_rejects_forged_compacted_parent_anchors() {
    use cordinary::pactium::encode_hex;
    use cordinary_client::RoomInboundSnapshot;
    let alice = make_party(51, MemberRole::StateAuthority);
    let bob = make_party(61, MemberRole::Member);
    let room_id = [0x9b; 32];
    let (epoch0, _) = EpochTreeState::create_genesis(
        room_id,
        vec![alice.key.clone(), bob.key.clone()],
        &[0x45; 32],
    )
    .unwrap();
    let mut alice_compactor = BlindRoomCompactor::new(epoch0.clone(), [0; 32]);
    let mut bob_compactor = BlindRoomCompactor::new(epoch0.clone(), [0; 32]);

    let ev1 =
        seal_room_event(&epoch0, [1; 16], &[], b"ev1", &[0x12; 32], [1; 12], [2; 12]).unwrap();
    let h1 = compute_dag_event_hash(0, 1, &[], &ev1.payload_cid);
    alice_compactor
        .admit_and_open_event(h1, 1, &ev1, h1, true)
        .unwrap();

    let prep = alice_compactor
        .prepare_snapshot(
            [11; 16],
            b"{\"snap\":1}",
            &[("alice", &alice.ml_dsa_seed)],
            &[0x52; 32],
            [3; 12],
            [4; 12],
        )
        .unwrap();
    let resolver = |kid: &str| {
        if kid == "alice" {
            Some(alice.key.ml_dsa_87_public.clone())
        } else {
            None
        }
    };

    // Forged anchor not committed by the signed envelope MUST fail closed!
    let forged = [0xfe; 32];
    let mut proof_val = serde_json::to_value(&prep.proof).unwrap();
    proof_val["compactedParentHashes"] = serde_json::json!([encode_hex(&h1), encode_hex(&forged)]);
    let inbound_forged = RoomInboundSnapshot {
        epoch: prep.snapshot.epoch,
        prev_state_root: prep.snapshot.prev_state_root,
        delta_merkle_root: prep.snapshot.delta_merkle_root,
        next_state_root: prep.snapshot.next_state_root,
        snapshot_cid: prep.snapshot.snapshot_cid,
        encrypted_snapshot: prep.snapshot.encode().unwrap(),
        pactium_proof_json: serde_json::to_vec(&proof_val).unwrap(),
    };
    let err = bob_compactor
        .verify_and_apply_inbound_snapshot(&inbound_forged, Some(&resolver), 1)
        .expect_err("forged compactedParentHashes must fail closed");
    assert!(matches!(err, RoomError::InvalidSnapshotProof(_)));
    assert_eq!(bob_compactor.current_state_root(), [0; 32]);
}

#[test]
fn r4_p0_03_rejects_unsigned_anchors_and_verifies_historical_epoch_policies() {
    use cordinary::pactium::{
        ENVELOPE_DOMAIN_SNAPSHOT, SnapshotApplyStatus, SnapshotConsistencyProof,
        SnapshotEpochPolicy, SnapshotTransitionHeader, compute_merkle_root, encode_hex,
        sign_envelope, verify_snapshot_compacted_anchors,
    };
    use cordinary_client::RoomInboundSnapshot;
    use std::collections::BTreeMap;

    let alice_e0 = make_party(71, MemberRole::StateAuthority);
    let bob_e0 = make_party(72, MemberRole::Member);
    let carol_e1 = make_party(73, MemberRole::StateAuthority);
    let room_id = [0x9c; 32];
    let (epoch0, _) = EpochTreeState::create_genesis(
        room_id,
        vec![alice_e0.key.clone(), bob_e0.key.clone()],
        &[0x46; 32],
    )
    .unwrap();
    let (epoch1, _) = EpochTreeState::create_genesis(
        room_id,
        vec![carol_e1.key.clone(), bob_e0.key.clone()],
        &[0x47; 32],
    )
    .unwrap();
    let mut epoch1_at_1 = epoch1;
    epoch1_at_1.epoch = 1;

    // 1. Unsigned compactedParentHashes must fail closed even if caller passes min_signers = 0.
    let ev1 =
        seal_room_event(&epoch0, [1; 16], &[], b"ev1", &[0x13; 32], [1; 12], [2; 12]).unwrap();
    let h1 = compute_dag_event_hash(0, 1, &[], &ev1.payload_cid);
    let mut c0 = BlindRoomCompactor::new(epoch0.clone(), [0; 32]);
    c0.admit_and_open_event(h1, 1, &ev1, h1, true).unwrap();
    let snap0 = c0
        .prepare_snapshot(
            [20; 16],
            b"{\"snap\":0}",
            &[("alice-e0", &alice_e0.ml_dsa_seed)],
            &[0x53; 32],
            [3; 12],
            [4; 12],
        )
        .unwrap();
    let unsigned_proof = SnapshotConsistencyProof {
        envelope: None,
        ..snap0.proof.clone()
    };
    let mut unsigned_val = serde_json::to_value(&unsigned_proof).unwrap();
    unsigned_val["compactedParentHashes"] = serde_json::json!([encode_hex(&h1)]);
    let unsigned_json = serde_json::to_vec(&unsigned_val).unwrap();
    let resolver_e0 = |kid: &str| {
        if kid == "alice-e0" {
            Some(alice_e0.key.ml_dsa_87_public.clone())
        } else {
            None
        }
    };
    assert!(
        verify_snapshot_compacted_anchors(
            &unsigned_json,
            &unsigned_proof,
            &[],
            Some(&resolver_e0),
            0
        )
        .is_err(),
        "min_signers = 0 with missing envelope must NOT accept unsigned compactedParentHashes"
    );
    assert!(
        verify_snapshot_compacted_anchors(&unsigned_json, &unsigned_proof, &[], None, 0).is_err(),
        "absent resolver with unsigned compactedParentHashes must fail closed"
    );

    // 2. Historical epoch-0 header signed by alice-e0 + epoch-1 snapshot signed by carol-e1
    //    MUST verify cleanly via per-epoch policy resolver.
    let e0_env = sign_envelope(
        ENVELOPE_DOMAIN_SNAPSHOT,
        serde_json::json!({
            "epoch": 0,
            "prevStateRoot": encode_hex(&snap0.snapshot.prev_state_root),
            "deltaMerkleRoot": encode_hex(&snap0.snapshot.delta_merkle_root),
            "nextStateRoot": encode_hex(&snap0.snapshot.next_state_root),
            "snapshotCid": encode_hex(&snap0.snapshot.snapshot_cid),
            "compactedParentHashes": [encode_hex(&h1)],
        }),
        &[("alice-e0", &alice_e0.ml_dsa_seed)],
    )
    .unwrap();
    let header_e0 = SnapshotTransitionHeader {
        epoch: 0,
        prev_state_root: snap0.snapshot.prev_state_root,
        delta_merkle_root: snap0.snapshot.delta_merkle_root,
        next_state_root: snap0.snapshot.next_state_root,
        snapshot_cid: snap0.snapshot.snapshot_cid,
        delta_cids: vec![],
        compacted_parent_hashes: vec![h1],
        envelope: Some(e0_env),
    };

    let mut c1 = BlindRoomCompactor::new(epoch1_at_1.clone(), snap0.snapshot.next_state_root);
    c1.anchor_external_checkpoint(
        snap0.snapshot.snapshot_cid,
        snap0.snapshot.next_state_root,
        0,
        0,
    );
    let ev2 = seal_room_event(
        &epoch1_at_1,
        [2; 16],
        &[snap0.snapshot.snapshot_cid],
        b"ev2",
        &[0x14; 32],
        [5; 12],
        [6; 12],
    )
    .unwrap();
    let h2 = compute_dag_event_hash(1, 2, &[snap0.snapshot.snapshot_cid], &ev2.payload_cid);
    c1.admit_and_open_event(h2, 2, &ev2, snap0.snapshot.next_state_root, true)
        .unwrap();
    let snap1 = c1
        .prepare_snapshot(
            [21; 16],
            b"{\"snap\":1}",
            &[("carol-e1", &carol_e1.ml_dsa_seed)],
            &[0x54; 32],
            [7; 12],
            [8; 12],
        )
        .unwrap();
    let e1_env = sign_envelope(
        ENVELOPE_DOMAIN_SNAPSHOT,
        serde_json::json!({
            "epoch": 1,
            "prevStateRoot": encode_hex(&snap1.snapshot.prev_state_root),
            "deltaMerkleRoot": encode_hex(&snap1.snapshot.delta_merkle_root),
            "nextStateRoot": encode_hex(&snap1.snapshot.next_state_root),
            "snapshotCid": encode_hex(&snap1.snapshot.snapshot_cid),
            "compactedParentHashes": [encode_hex(&h2)],
        }),
        &[("carol-e1", &carol_e1.ml_dsa_seed)],
    )
    .unwrap();
    let proof_e1 = SnapshotConsistencyProof {
        prev_state_root: snap1.snapshot.prev_state_root,
        delta_merkle_root: compute_merkle_root(&snap1.covered_delta_cids),
        next_state_root: snap1.snapshot.next_state_root,
        snapshot_cid: snap1.snapshot.snapshot_cid,
        delta_cids: snap1.covered_delta_cids.clone(),
        envelope: Some(e1_env),
    };
    let mut val_e1 = serde_json::to_value(&proof_e1).unwrap();
    val_e1["headerChain"] = serde_json::to_value(&[header_e0]).unwrap();
    val_e1["compactedParentHashes"] = serde_json::json!([encode_hex(&h1), encode_hex(&h2)]);
    let inbound_e1 = RoomInboundSnapshot {
        epoch: 1,
        prev_state_root: snap1.snapshot.prev_state_root,
        delta_merkle_root: snap1.snapshot.delta_merkle_root,
        next_state_root: snap1.snapshot.next_state_root,
        snapshot_cid: snap1.snapshot.snapshot_cid,
        encrypted_snapshot: snap1.snapshot.encode().unwrap(),
        pactium_proof_json: serde_json::to_vec(&val_e1).unwrap(),
    };

    let mut e0_signers = BTreeMap::new();
    e0_signers.insert(
        "alice-e0".to_string(),
        alice_e0.key.ml_dsa_87_public.clone(),
    );
    let mut e1_signers = BTreeMap::new();
    e1_signers.insert(
        "carol-e1".to_string(),
        carol_e1.key.ml_dsa_87_public.clone(),
    );
    let policy_by_epoch = |epoch: u64| match epoch {
        0 => Some(SnapshotEpochPolicy::new(e0_signers.clone(), 1)),
        1 => Some(SnapshotEpochPolicy::new(e1_signers.clone(), 1)),
        _ => None,
    };

    let mut bob = BlindRoomCompactor::new(epoch1_at_1.clone(), [0; 32]);
    let (plain, status) = bob
        .verify_and_apply_inbound_snapshot_with_epoch_policy(&inbound_e1, &policy_by_epoch)
        .expect("historical epoch-0 header + epoch-1 snapshot must verify with per-epoch policy");
    assert_eq!(plain, b"{\"snap\":1}");
    assert_eq!(status, SnapshotApplyStatus::Advance { steps_verified: 2 });

    // Missing epoch-0 policy MUST fail closed.
    let only_e1 = |epoch: u64| match epoch {
        1 => Some(SnapshotEpochPolicy::new(e1_signers.clone(), 1)),
        _ => None,
    };
    let mut bob_missing = BlindRoomCompactor::new(epoch1_at_1.clone(), [0; 32]);
    assert!(
        bob_missing
            .verify_and_apply_inbound_snapshot_with_epoch_policy(&inbound_e1, &only_e1)
            .is_err(),
        "missing historical epoch policy must fail closed"
    );

    // R6 Item #1: Snapshot ciphertext A paired with valid proof for snapshot B
    // MUST be rejected before anchor verification, decryption, or state advance.
    let mut swapped_inbound = inbound_e1.clone();
    swapped_inbound.epoch = 0;
    swapped_inbound.prev_state_root = snap0.snapshot.prev_state_root;
    swapped_inbound.delta_merkle_root = snap0.snapshot.delta_merkle_root;
    swapped_inbound.next_state_root = snap0.snapshot.next_state_root;
    swapped_inbound.snapshot_cid = snap0.snapshot.snapshot_cid;
    swapped_inbound.encrypted_snapshot = snap0.snapshot.encode().unwrap();
    let mut bob_swapped = BlindRoomCompactor::new(epoch0.clone(), [0; 32]);
    assert!(
        bob_swapped
            .verify_and_apply_inbound_snapshot_with_epoch_policy(&swapped_inbound, &policy_by_epoch)
            .is_err(),
        "snapshot ciphertext diverging from proof roots MUST be rejected"
    );
    assert_eq!(bob_swapped.current_state_root(), [0; 32]);

    // R6 Item #2: Header claiming epoch 0 whose signed envelope signs epoch 1
    // (or omits epoch) MUST fail closed so it cannot pick a weaker historical policy.
    let forged_epoch_env = sign_envelope(
        ENVELOPE_DOMAIN_SNAPSHOT,
        serde_json::json!({
            "epoch": 1,
            "prevStateRoot": encode_hex(&snap0.snapshot.prev_state_root),
            "deltaMerkleRoot": encode_hex(&snap0.snapshot.delta_merkle_root),
            "nextStateRoot": encode_hex(&snap0.snapshot.next_state_root),
            "snapshotCid": encode_hex(&snap0.snapshot.snapshot_cid),
            "compactedParentHashes": [encode_hex(&h1)],
        }),
        &[("alice-e0", &alice_e0.ml_dsa_seed)],
    )
    .unwrap();
    let forged_epoch_header = SnapshotTransitionHeader {
        epoch: 0,
        prev_state_root: snap0.snapshot.prev_state_root,
        delta_merkle_root: snap0.snapshot.delta_merkle_root,
        next_state_root: snap0.snapshot.next_state_root,
        snapshot_cid: snap0.snapshot.snapshot_cid,
        delta_cids: vec![],
        compacted_parent_hashes: vec![h1],
        envelope: Some(forged_epoch_env),
    };
    let mut val_forged = serde_json::to_value(&proof_e1).unwrap();
    val_forged["headerChain"] = serde_json::to_value(&[forged_epoch_header]).unwrap();
    val_forged["compactedParentHashes"] = serde_json::json!([encode_hex(&h1), encode_hex(&h2)]);
    let inbound_forged_epoch = RoomInboundSnapshot {
        pactium_proof_json: serde_json::to_vec(&val_forged).unwrap(),
        ..inbound_e1.clone()
    };
    let mut bob_forged_epoch = BlindRoomCompactor::new(epoch1_at_1.clone(), [0; 32]);
    assert!(
        bob_forged_epoch
            .verify_and_apply_inbound_snapshot_with_epoch_policy(
                &inbound_forged_epoch,
                &policy_by_epoch
            )
            .is_err(),
        "header with mismatched signed epoch MUST be rejected"
    );

    let omitted_epoch_env = sign_envelope(
        ENVELOPE_DOMAIN_SNAPSHOT,
        serde_json::json!({
            "prevStateRoot": encode_hex(&snap0.snapshot.prev_state_root),
            "deltaMerkleRoot": encode_hex(&snap0.snapshot.delta_merkle_root),
            "nextStateRoot": encode_hex(&snap0.snapshot.next_state_root),
            "snapshotCid": encode_hex(&snap0.snapshot.snapshot_cid),
            "compactedParentHashes": [encode_hex(&h1)],
        }),
        &[("alice-e0", &alice_e0.ml_dsa_seed)],
    )
    .unwrap();
    let omitted_epoch_header = SnapshotTransitionHeader {
        epoch: 0,
        prev_state_root: snap0.snapshot.prev_state_root,
        delta_merkle_root: snap0.snapshot.delta_merkle_root,
        next_state_root: snap0.snapshot.next_state_root,
        snapshot_cid: snap0.snapshot.snapshot_cid,
        delta_cids: vec![],
        compacted_parent_hashes: vec![h1],
        envelope: Some(omitted_epoch_env),
    };
    let mut val_omitted = serde_json::to_value(&proof_e1).unwrap();
    val_omitted["headerChain"] = serde_json::to_value(&[omitted_epoch_header]).unwrap();
    val_omitted["compactedParentHashes"] = serde_json::json!([encode_hex(&h1), encode_hex(&h2)]);
    let inbound_omitted_epoch = RoomInboundSnapshot {
        pactium_proof_json: serde_json::to_vec(&val_omitted).unwrap(),
        ..inbound_e1
    };
    let mut bob_omitted_epoch = BlindRoomCompactor::new(epoch1_at_1, [0; 32]);
    assert!(
        bob_omitted_epoch
            .verify_and_apply_inbound_snapshot_with_epoch_policy(
                &inbound_omitted_epoch,
                &policy_by_epoch
            )
            .is_err(),
        "header with omitted signed epoch MUST be rejected"
    );
}
