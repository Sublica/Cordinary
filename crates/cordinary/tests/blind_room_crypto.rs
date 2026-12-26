//! Tests for Multi-Party Group Epoch Key Tree, per-event independent DEK (`D-03-92`),
//! selective single-event disclosure, encrypted snapshots, and `cordinary.room.v1`
//! deterministic-CBOR frames.

use cordinary::blind_room::{
    EpochTreeState, RoomClientFrame, RoomFailureClass, RoomMemberKey, RoomOutcome,
    RoomStationFrame, SealedRoomEvent, SealedRoomSnapshot, open_event_with_disclosure,
    open_room_event, open_room_snapshot, seal_disclosure_grant, seal_room_event,
    seal_room_snapshot,
};
use cordinary::group::MemberRole;
use cordinary::provider::{AgreementProvider, PqSignatureProvider, RustCryptoProvider};

struct TestMember {
    endpoint_id: [u8; 32],
    x25519_secret: [u8; 32],
    ml_kem_seed: [u8; 64],
    key: RoomMemberKey,
}

fn make_member(marker: u8, role: MemberRole) -> TestMember {
    let endpoint_id = [marker; 32];
    let x25519_secret = [marker.wrapping_add(10); 32];
    let ml_kem_seed = [marker.wrapping_add(20); 64];
    let ml_dsa_seed = [marker.wrapping_add(30); 32];
    let key = RoomMemberKey {
        endpoint_id,
        role,
        x25519_public: RustCryptoProvider.x25519_public(&x25519_secret),
        ml_kem_768_public: RustCryptoProvider.ml_kem_768_public(&ml_kem_seed),
        ml_dsa_87_public: RustCryptoProvider.ml_dsa_87_public(&ml_dsa_seed),
    };
    TestMember {
        endpoint_id,
        x25519_secret,
        ml_kem_seed,
        key,
    }
}

#[test]
fn multi_party_epoch_tree_and_selective_single_event_disclosure() {
    let alice = make_member(1, MemberRole::StateAuthority);
    let bob = make_member(2, MemberRole::Member);
    let charlie = make_member(3, MemberRole::Member);
    let summoned_agent = make_member(99, MemberRole::Member);

    let room_id = [0x42_u8; 32];
    let members = vec![alice.key.clone(), bob.key.clone(), charlie.key.clone()];
    let (alice_epoch0, wrapped) =
        EpochTreeState::create_genesis(room_id, members.clone(), &[0x11; 32])
            .expect("create genesis epoch");
    assert_eq!(wrapped.len(), 3);

    // Bob and Charlie join epoch 0 by unwrapping their hybrid X25519 + ML-KEM-768 keys.
    let bob_wrapped = wrapped
        .iter()
        .find(|w| w.recipient_endpoint == bob.endpoint_id)
        .unwrap();
    let bob_epoch0 = EpochTreeState::join_from_wrapped(
        room_id,
        0,
        members.clone(),
        &bob.x25519_secret,
        &bob.ml_kem_seed,
        bob_wrapped,
    )
    .expect("bob join epoch 0");
    assert_eq!(alice_epoch0.tree_root_digest, bob_epoch0.tree_root_digest);
    assert_eq!(
        alice_epoch0.derive_write_token(&[0xaa; 32]),
        bob_epoch0.derive_write_token(&[0xaa; 32])
    );

    // Alice seals two separate events in epoch 0 with independent per-event DEKs (D-03-92).
    let event1_plain = b"CONFIDENTIAL-EVENT-1: Prism workcard task brief";
    let event2_plain = b"TOP-SECRET-EVENT-2: Private human discussion NOT disclosed to agent";
    let event1 = seal_room_event(
        &alice_epoch0,
        [1; 16],
        &[],
        event1_plain,
        &[0xA1; 32],
        [1; 12],
        [2; 12],
    )
    .expect("seal event1");
    let event2 = seal_room_event(
        &alice_epoch0,
        [2; 16],
        &[event1.payload_cid],
        event2_plain,
        &[0xB2; 32],
        [3; 12],
        [4; 12],
    )
    .expect("seal event2");

    // Both events encode/decode deterministically and hide plaintext in Debug & ciphertext.
    let event1_wire = event1.encode().unwrap();
    assert!(!event1_wire.windows(12).any(|w| w == b"CONFIDENTIAL"));
    assert_eq!(SealedRoomEvent::decode(&event1_wire).unwrap(), event1);
    assert!(!format!("{event1:?}").contains("CONFIDENTIAL"));

    // Bob (room member) decrypts both events cleanly.
    assert_eq!(open_room_event(&bob_epoch0, &event1).unwrap(), event1_plain);
    assert_eq!(open_room_event(&bob_epoch0, &event2).unwrap(), event2_plain);

    // Selective single-event disclosure to summoned external agent:
    // grant ONLY event1's DEK — agent decrypts event1, FAILS CLOSED on event2!
    let grant = seal_disclosure_grant(
        &alice_epoch0,
        &event1,
        &summoned_agent.key.x25519_public,
        &summoned_agent.key.ml_kem_768_public,
        &[0x77; 32],
    )
    .expect("seal selective disclosure grant");
    let disclosed = open_event_with_disclosure(
        &event1,
        &grant,
        &summoned_agent.x25519_secret,
        &summoned_agent.ml_kem_seed,
    )
    .expect("summoned agent must open disclosed event1");
    assert_eq!(disclosed, event1_plain);

    // Attempting to reuse event1's grant on event2 MUST fail closed!
    assert!(
        open_event_with_disclosure(
            &event2,
            &grant,
            &summoned_agent.x25519_secret,
            &summoned_agent.ml_kem_seed,
        )
        .is_err()
    );

    // Epoch rotation removing Charlie: Charlie cannot open epoch 1 events (forward/PCS secrecy).
    let epoch1_members = vec![alice.key.clone(), bob.key.clone()];
    let (alice_epoch1, wrapped1) = alice_epoch0
        .rotate_epoch(epoch1_members.clone(), &[0x99; 32])
        .expect("rotate to epoch 1");
    assert_eq!(alice_epoch1.epoch, 1);
    assert_eq!(wrapped1.len(), 2);

    let event3 = seal_room_event(
        &alice_epoch1,
        [3; 16],
        &[event2.payload_cid],
        b"EPOCH-1-SECRET-AFTER-REMOVAL",
        &[0xC3; 32],
        [5; 12],
        [6; 12],
    )
    .unwrap();
    // Old epoch 0 state MUST fail closed on epoch 1 event!
    assert!(open_room_event(&bob_epoch0, &event3).is_err());

    // Bob joins epoch 1 and opens event3 cleanly.
    let bob_w1 = wrapped1
        .iter()
        .find(|w| w.recipient_endpoint == bob.endpoint_id)
        .unwrap();
    let bob_epoch1 = EpochTreeState::join_from_wrapped(
        room_id,
        1,
        epoch1_members,
        &bob.x25519_secret,
        &bob.ml_kem_seed,
        bob_w1,
    )
    .unwrap();
    assert_eq!(
        open_room_event(&bob_epoch1, &event3).unwrap(),
        b"EPOCH-1-SECRET-AFTER-REMOVAL"
    );

    // Encrypted snapshot roundtrip & tamper detection.
    let snap = seal_room_snapshot(
        &alice_epoch1,
        [9; 16],
        [0x10; 32],
        &[event1.payload_cid, event2.payload_cid, event3.payload_cid],
        b"{\"cards\":[{\"id\":\"c1\",\"status\":\"done\"}]}",
        &[0xD4; 32],
        [7; 12],
        [8; 12],
    )
    .expect("seal snapshot");
    let snap_wire = snap.encode().unwrap();
    assert_eq!(SealedRoomSnapshot::decode(&snap_wire).unwrap(), snap);
    assert_eq!(
        open_room_snapshot(&bob_epoch1, &snap).unwrap(),
        b"{\"cards\":[{\"id\":\"c1\",\"status\":\"done\"}]}"
    );
    let mut tampered_snap = snap.clone();
    tampered_snap.next_state_root[0] ^= 0xff;
    assert!(open_room_snapshot(&bob_epoch1, &tampered_snap).is_err());
}

#[test]
fn cordinary_room_v1_wire_frames_roundtrip_and_reject_malformed() {
    let client_frames = vec![
        RoomClientFrame::Hello {
            room_id: [1; 32],
            epoch: 2,
            state_root: [2; 32],
            blind_token: [3; 32],
        },
        RoomClientFrame::Append {
            request_id: 7,
            epoch: 2,
            blind_token: [4; 32],
            parent_hashes: vec![[5; 32], [6; 32]],
            payload_cid: [7; 32],
            encrypted_event: vec![0xaa, 0xbb, 0xcc],
            pactium_envelope_json: Some(br#"{"v":1}"#.to_vec()),
        },
        RoomClientFrame::SyncReq {
            request_id: 8,
            known_heads: vec![[9; 32]],
            from_epoch: 1,
            limit: 64,
        },
        RoomClientFrame::SnapshotCommit {
            request_id: 9,
            epoch: 2,
            blind_token: [10; 32],
            prev_state_root: [11; 32],
            delta_merkle_root: [12; 32],
            next_state_root: [13; 32],
            snapshot_cid: [14; 32],
            encrypted_snapshot: vec![0x01, 0x02, 0x03],
            pactium_proof_json: br#"{"kind":"pactium.snapshot-proof"}"#.to_vec(),
        },
        RoomClientFrame::Ack {
            delivery_sequence: 42,
        },
    ];
    for frame in client_frames {
        let wire = frame.encode().expect("encode client frame");
        assert_eq!(
            RoomClientFrame::decode(&wire).expect("decode client frame"),
            frame
        );
    }

    let station_frames = vec![
        RoomStationFrame::Ready {
            room_id: [1; 32],
            epoch: 2,
            head_hashes: vec![[2; 32]],
            state_root: [3; 32],
        },
        RoomStationFrame::Result {
            request_id: 7,
            outcome: RoomOutcome::Accepted,
            event_hash: Some([4; 32]),
            state_root: Some([5; 32]),
            failure_class: None,
            retry_after_ms: None,
        },
        RoomStationFrame::Result {
            request_id: 8,
            outcome: RoomOutcome::Rejected,
            event_hash: None,
            state_root: None,
            failure_class: Some(RoomFailureClass::InvalidBlindToken),
            retry_after_ms: None,
        },
        RoomStationFrame::Event {
            delivery_sequence: 1,
            event_hash: [6; 32],
            epoch: 2,
            parent_hashes: vec![[7; 32]],
            payload_cid: [8; 32],
            encrypted_event: vec![9, 10, 11],
            state_root: [12; 32],
            pactium_envelope_json: None,
        },
        RoomStationFrame::Snapshot {
            epoch: 2,
            prev_state_root: [1; 32],
            delta_merkle_root: [2; 32],
            next_state_root: [3; 32],
            snapshot_cid: [4; 32],
            encrypted_snapshot: vec![5, 6, 7],
            pactium_proof_json: br#"{}"#.to_vec(),
        },
        RoomStationFrame::SyncDone {
            request_id: 8,
            head_hashes: vec![[13; 32]],
            state_root: [14; 32],
        },
    ];
    for frame in station_frames {
        let wire = frame.encode().expect("encode station frame");
        assert_eq!(
            RoomStationFrame::decode(&wire).expect("decode station frame"),
            frame
        );
    }

    // Trailing byte must be rejected
    let mut bad = RoomClientFrame::Ack {
        delivery_sequence: 1,
    }
    .encode()
    .unwrap();
    bad.push(0x00);
    assert!(RoomClientFrame::decode(&bad).is_err());
}
