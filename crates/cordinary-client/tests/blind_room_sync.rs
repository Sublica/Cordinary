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
                let _ = ws.send(Message::Binary(ready.into())).await;

                while let Some(Ok(msg)) = ws.next().await {
                    let bytes = match msg {
                        Message::Binary(b) => b,
                        Message::Ping(p) => {
                            let _ = ws.send(Message::Pong(p)).await;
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
                            let _ = seq;
                            let res = RoomStationFrame::Result {
                                request_id,
                                outcome: RoomOutcome::Accepted,
                                event_hash: Some(ev_hash),
                                state_root: Some(new_root),
                                failure_class: None,
                                retry_after_ms: None,
                            }
                            .encode()
                            .unwrap();
                            let _ = ws.send(Message::Binary(res.into())).await;
                        }
                        Ok(RoomClientFrame::SyncReq { request_id, .. }) => {
                            let (events, snapshots) = {
                                let guard = store.lock().unwrap();
                                (guard.events.clone(), guard.snapshots.clone())
                            };
                            let mut last_root = [0_u8; 32];
                            let mut heads = Vec::new();
                            for ev in events {
                                last_root = ev.state_root;
                                heads = vec![ev.ev_hash];
                                let frame = RoomStationFrame::Event {
                                    delivery_sequence: ev.seq,
                                    event_hash: ev.ev_hash,
                                    epoch: ev.epoch,
                                    parent_hashes: ev.parents,
                                    payload_cid: ev.cid,
                                    encrypted_event: ev.blob,
                                    state_root: ev.state_root,
                                    pactium_envelope_json: None,
                                }
                                .encode()
                                .unwrap();
                                let _ = ws.send(Message::Binary(frame.into())).await;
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
                                let _ = ws.send(Message::Binary(frame.into())).await;
                            }
                            let done = RoomStationFrame::SyncDone {
                                request_id,
                                head_hashes: heads,
                                state_root: last_root,
                            }
                            .encode()
                            .unwrap();
                            let _ = ws.send(Message::Binary(done.into())).await;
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
                            }
                            .encode()
                            .unwrap();
                            let _ = ws.send(Message::Binary(res.into())).await;
                        }
                        Ok(RoomClientFrame::Ack { .. }) => {}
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
