//! Tests for MPC Shamir GF(256), t-of-n HITL quorum helpers, and epoch blind write tokens.

use cordinary::provider::{PqSignatureProvider, RustCryptoProvider};
use cordinary::threshold::{
    QuorumMember, QuorumPolicy, QuorumReceipt, combine_shares, derive_epoch_blind_token,
    sign_quorum_receipt, split_secret_seeded, verify_epoch_blind_token, verify_quorum_receipt,
    verify_share_commitment,
};

#[test]
fn shamir_gf256_split_commit_reconstruct_and_tamper_rejection() {
    let secret = b"cordinary-mpc-room-master-capability-key-32b!";
    let (shares, commitment) =
        split_secret_seeded(secret, 3, 5, &[0x3c; 32]).expect("3-of-5 split");
    assert_eq!(shares.len(), 5);
    for share in &shares {
        verify_share_commitment(share, &commitment).expect("share commitment valid");
        assert!(!format!("{share:?}").contains("cordinary-mpc"));
    }

    // Any 3 shares reconstruct identically
    assert_eq!(
        combine_shares(
            &[shares[0].clone(), shares[2].clone(), shares[4].clone()],
            Some(&commitment)
        )
        .unwrap(),
        secret
    );
    assert_eq!(
        combine_shares(
            &[shares[1].clone(), shares[3].clone(), shares[4].clone()],
            Some(&commitment)
        )
        .unwrap(),
        secret
    );

    // 2 shares (< threshold 3) rejected when commitment supplied
    assert!(combine_shares(&shares[..2], Some(&commitment)).is_err());

    // Tampered share byte rejected
    let mut bad_share = shares[0].clone();
    bad_share.value[0] ^= 0x01;
    assert!(verify_share_commitment(&bad_share, &commitment).is_err());
    assert!(
        combine_shares(
            &[bad_share, shares[1].clone(), shares[2].clone()],
            Some(&commitment)
        )
        .is_err()
    );
}

#[test]
fn hitl_quorum_t_of_n_and_required_roles() {
    let seed_a = [0x11; 32];
    let seed_b = [0x22; 32];
    let seed_c = [0x33; 32];

    let policy = QuorumPolicy {
        min_signers: 2,
        required_roles: vec!["human-approver".to_owned()],
        eligible_signers: vec![
            QuorumMember {
                key_id: "alice".to_owned(),
                role: "human-approver".to_owned(),
                ml_dsa_87_public_key: RustCryptoProvider.ml_dsa_87_public(&seed_a),
            },
            QuorumMember {
                key_id: "bob".to_owned(),
                role: "reviewer".to_owned(),
                ml_dsa_87_public_key: RustCryptoProvider.ml_dsa_87_public(&seed_b),
            },
            QuorumMember {
                key_id: "charlie".to_owned(),
                role: "reviewer".to_owned(),
                ml_dsa_87_public_key: RustCryptoProvider.ml_dsa_87_public(&seed_c),
            },
        ],
    };

    let mut receipt = QuorumReceipt {
        domain: "cordinary.hitl.v1".to_owned(),
        subject: "room:deploy-prod".to_owned(),
        action_digest: [0xab; 32],
        epoch: 4,
        issued_at_ms: 1_000,
        expires_at_ms: 2_000,
        signatures: Vec::new(),
    };
    let sig_a = sign_quorum_receipt(&seed_a, "alice", &receipt).unwrap();
    let sig_b = sign_quorum_receipt(&seed_b, "bob", &receipt).unwrap();
    let sig_c = sign_quorum_receipt(&seed_c, "charlie", &receipt).unwrap();

    // Missing required role (bob + charlie without human-approver) MUST fail
    receipt.signatures = vec![sig_b.clone(), sig_c];
    assert!(verify_quorum_receipt(&policy, &receipt, 1_500).is_err());

    // Valid 2-of-3 with human-approver MUST pass
    receipt.signatures = vec![sig_a.clone(), sig_b.clone()];
    let verdict = verify_quorum_receipt(&policy, &receipt, 1_500).expect("quorum must pass");
    assert_eq!(verdict.verified_signers.len(), 2);

    // Duplicate signer stuffing MUST fail
    receipt.signatures = vec![sig_a.clone(), sig_a];
    assert!(verify_quorum_receipt(&policy, &receipt, 1_500).is_err());

    // Expired receipt MUST fail
    receipt.signatures = vec![
        sign_quorum_receipt(&seed_a, "alice", &receipt).unwrap(),
        sig_b,
    ];
    assert!(verify_quorum_receipt(&policy, &receipt, 2_500).is_err());
}

#[test]
fn epoch_blind_write_token_derivation_and_verification() {
    let key = [0x5a; 32];
    let root = [0x7b; 32];
    let token = derive_epoch_blind_token(&key, "room-alpha", 5, &root);
    verify_epoch_blind_token(&key, "room-alpha", 5, &root, &token).expect("valid token");
    assert!(verify_epoch_blind_token(&key, "room-alpha", 6, &root, &token).is_err());
    let mut bad = token;
    bad[31] ^= 1;
    assert!(verify_epoch_blind_token(&key, "room-alpha", 5, &root, &bad).is_err());
}
