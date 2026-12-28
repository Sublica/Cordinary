#![cfg(test)]
//! Cross-language byte-for-byte golden vector verification against
//! `Pactium/vectors/v1/*.json`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cordinary::pactium::{
    PactiumBlindCommit, PactiumBlindWriteToken, PactiumCborValue, PactiumQuorumMode,
    PactiumShamirShare, PactiumSnapshotDelta, PactiumTrustedSigner, canonicalize_jcs,
    compute_blind_commit_hash, compute_blind_commit_id, compute_pactium_delta_merkle_root,
    decode_base64, decode_hex, decode_pactium_cbor, derive_pactium_blind_token,
    derive_pactium_epoch_auth_key, empty_tree_hash, encode_hex, encode_pactium_cbor,
    envelope_signing_input, parse_strict_jcs_json, verify_pactium_blind_token,
    verify_pactium_dag_consistency, verify_pactium_flat_envelope, verify_pactium_flat_receipt,
    verify_pactium_secret_commitment, verify_pactium_shamir_share, verify_pactium_snapshot_proof,
};
use cordinary::provider::{DigestProvider, PqSignatureProvider, RustCryptoProvider};
use cordinary::threshold::{SecretShare, combine_shares, share_commitment};
use serde_json::Value;

fn vectors_dir() -> PathBuf {
    if let Some(env_dir) = std::env::var_os("PACTIUM_VECTORS_DIR") {
        return PathBuf::from(env_dir);
    }
    let sibling = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../../Meshrix-Platform/Pactium/vectors/v1");
    if sibling.is_dir() {
        return sibling;
    }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pactium-v1")
}

fn load_vector(name: &str) -> Value {
    let path = vectors_dir().join(name);
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read Pactium vector {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("vector json must parse")
}

#[test]
fn pactium_v1_canonical_jcs_vectors_byte_exact() {
    let doc = load_vector("canonical-jcs.json");
    for case in doc["cases"].as_array().expect("cases array") {
        let name = case["name"].as_str().unwrap();
        let value = if let Some(raw_json) = case.get("rawJson").and_then(Value::as_str) {
            parse_strict_jcs_json(raw_json.as_bytes())
                .unwrap_or_else(|e| panic!("case {name}: strict parse failed: {e}"))
        } else {
            case["input"].clone()
        };
        let canonical = canonicalize_jcs(&value)
            .unwrap_or_else(|e| panic!("case {name}: canonicalize_jcs failed: {e}"));
        assert_eq!(
            canonical,
            case["expectedCanonical"].as_str().unwrap(),
            "case {name}: canonical string mismatch"
        );
        assert_eq!(
            encode_hex(canonical.as_bytes()),
            case["expectedUtf8Hex"].as_str().unwrap(),
            "case {name}: utf8 hex mismatch"
        );
        let sha = encode_hex(&RustCryptoProvider.sha256(canonical.as_bytes()));
        assert_eq!(
            sha,
            case["expectedSha256"].as_str().unwrap(),
            "case {name}: sha256 mismatch"
        );
    }

    for invalid in doc["invalidRawJsonCases"]
        .as_array()
        .expect("invalidRawJsonCases array")
    {
        let name = invalid["name"].as_str().unwrap();
        let raw_json = invalid["rawJson"].as_str().unwrap();
        assert!(
            parse_strict_jcs_json(raw_json.as_bytes()).is_err(),
            "invalid raw JSON case `{name}` MUST be rejected"
        );
    }
}

#[test]
fn pactium_v1_canonical_cbor_vectors_byte_exact() {
    let doc = load_vector("canonical-cbor.json");
    for case in doc["cases"].as_array().expect("cases array") {
        let name = case["name"].as_str().unwrap();
        let expected_hex = case["encodedHex"].as_str().unwrap();
        let value = if let Some(json_val) = case.get("jsonValue") {
            PactiumCborValue::from_json(json_val).expect("convert json to cbor")
        } else {
            let bytes = decode_hex(case["bytesFieldHex"].as_str().unwrap()).unwrap();
            let label = case["label"].as_str().unwrap().to_owned();
            let mut map = BTreeMap::new();
            map.insert("bytes".to_owned(), PactiumCborValue::Bytes(bytes));
            map.insert("label".to_owned(), PactiumCborValue::Text(label));
            PactiumCborValue::Map(map)
        };
        let encoded = encode_pactium_cbor(&value)
            .unwrap_or_else(|e| panic!("case {name}: encode failed: {e}"));
        assert_eq!(
            encode_hex(&encoded),
            expected_hex,
            "case {name}: deterministic CBOR bytes mismatch"
        );
        let decoded = decode_pactium_cbor(&encoded)
            .unwrap_or_else(|e| panic!("case {name}: decode failed: {e}"));
        assert_eq!(decoded, value, "case {name}: CBOR roundtrip mismatch");
    }

    for invalid in doc["invalidHexCases"]
        .as_array()
        .expect("invalidHexCases array")
    {
        let name = invalid["name"].as_str().unwrap();
        let bytes = decode_hex(invalid["hex"].as_str().unwrap()).unwrap();
        assert!(
            decode_pactium_cbor(&bytes).is_err(),
            "invalid CBOR hex case `{name}` MUST be rejected"
        );
    }
}

fn load_trusted_signers(doc: &Value) -> Vec<PactiumTrustedSigner> {
    doc["signers"]
        .as_array()
        .expect("signers array")
        .iter()
        .map(|s| {
            let seed_bytes = decode_hex(s["seedHex"].as_str().unwrap()).unwrap();
            let seed: [u8; 32] = seed_bytes.try_into().unwrap();
            let derived_pub = RustCryptoProvider.ml_dsa_87_public(&seed);
            let vector_pub = decode_base64(s["pubkeyBase64"].as_str().unwrap()).unwrap();
            // Byte-for-byte cross-language FIPS 204 ML-DSA-87 public key check!
            assert_eq!(
                derived_pub,
                vector_pub,
                "ML-DSA-87 public key derived from seed must match @noble/post-quantum byte-for-byte for {}",
                s["keyId"].as_str().unwrap()
            );
            PactiumTrustedSigner {
                key_id: s["keyId"].as_str().unwrap().to_owned(),
                roles: s["roles"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| r.as_str().unwrap().to_owned())
                    .collect(),
                pubkey_raw: vector_pub,
                valid_from: s["validFrom"].as_str().map(str::to_owned),
                valid_to: s["validTo"].as_str().map(str::to_owned),
            }
        })
        .collect()
}

#[test]
fn pactium_v1_signed_envelope_and_receipt_vectors_byte_exact() {
    let doc = load_vector("signed-envelope.json");
    let signers = load_trusted_signers(&doc);

    // 1. Single envelope
    let single = &doc["singleEnvelope"];
    let domain = single["domain"].as_str().unwrap();
    let mut core = single["envelope"].as_object().unwrap().clone();
    core.remove("signatures");
    let signing_input = envelope_signing_input(domain, &Value::Object(core)).unwrap();
    assert_eq!(
        encode_hex(&signing_input),
        single["signingInputHex"].as_str().unwrap()
    );
    let verified = verify_pactium_flat_envelope(
        &single["envelope"],
        domain,
        &signers,
        &PactiumQuorumMode::Single,
        Some("2026-06-15T12:00:00.000Z"),
    )
    .expect("singleEnvelope must verify");
    assert_eq!(verified, vec!["signer-alpha".to_owned()]);

    // Tampered core must fail
    let mut tampered = single["envelope"].clone();
    tampered["epoch"] = Value::Number(99.into());
    assert!(
        verify_pactium_flat_envelope(
            &tampered,
            domain,
            &signers,
            &PactiumQuorumMode::Single,
            Some("2026-06-15T12:00:00.000Z"),
        )
        .is_err()
    );

    // 2. Quorum envelope (roles + 2-of-3 threshold)
    let quorum = &doc["quorumEnvelope"];
    let q_domain = quorum["domain"].as_str().unwrap();
    let roles_mode = PactiumQuorumMode::Roles {
        min_signers: 2,
        required_roles: vec!["coordinator".to_owned(), "reviewer".to_owned()],
    };
    let verified_roles = verify_pactium_flat_envelope(
        &quorum["envelope"],
        q_domain,
        &signers,
        &roles_mode,
        Some("2026-06-15T12:05:00.000Z"),
    )
    .expect("quorumEnvelope roles policy must verify");
    assert_eq!(verified_roles.len(), 2);

    let threshold_mode = PactiumQuorumMode::Threshold { min_signers: 2 };
    verify_pactium_flat_envelope(
        &quorum["envelope"],
        q_domain,
        &signers,
        &threshold_mode,
        Some("2026-06-15T12:05:00.000Z"),
    )
    .expect("quorumEnvelope 2-of-3 threshold policy must verify");

    // 3-of-3 threshold must reject 2 signatures
    assert!(
        verify_pactium_flat_envelope(
            &quorum["envelope"],
            q_domain,
            &signers,
            &PactiumQuorumMode::Threshold { min_signers: 3 },
            Some("2026-06-15T12:05:00.000Z"),
        )
        .is_err()
    );

    // 3. SignedReceipt (valid vs expired)
    let receipt_vec = &doc["signedReceipt"];
    verify_pactium_flat_receipt(
        &receipt_vec["receipt"],
        &signers,
        &PactiumQuorumMode::Single,
        receipt_vec["verifyNow"].as_str().unwrap(),
    )
    .expect("signedReceipt must verify within validity window");
    assert!(
        verify_pactium_flat_receipt(
            &receipt_vec["receipt"],
            &signers,
            &PactiumQuorumMode::Single,
            receipt_vec["expiredNow"].as_str().unwrap(),
        )
        .is_err(),
        "expired SignedReceipt must be rejected"
    );
}

#[test]
fn pactium_v1_mpc_shamir_and_blind_token_vectors_byte_exact() {
    let doc = load_vector("mpc-shamir-and-blind-token.json");

    // 1. Shamir GF(256) 2-of-3 and 3-of-5
    for case_key in ["case2of3", "case3of5"] {
        let case = &doc["shamir"][case_key];
        let expected_secret = decode_hex(case["secretHex"].as_str().unwrap()).unwrap();
        let split = &case["split"];
        let commitment_root = split["commitmentRoot"].as_str().unwrap();
        let secret_commitment = split["secretCommitment"].as_str().unwrap();
        let secret_salt = split["secretSaltBase64"].as_str().unwrap();
        let threshold = split["threshold"].as_u64().unwrap() as usize;

        let shares: Vec<PactiumShamirShare> =
            serde_json::from_value(split["shares"].clone()).expect("parse PactiumShamirShare");
        for share in &shares {
            verify_pactium_shamir_share(share, commitment_root)
                .unwrap_or_else(|e| panic!("{case_key} share {} failed: {e}", share.index));
        }

        // Convert to cordinary::threshold::SecretShare and reconstruct from first `threshold` and last `threshold` shares
        let to_local = |s: &PactiumShamirShare| {
            let val = decode_base64(&s.value_base64).unwrap();
            let c = share_commitment(s.index, &val);
            SecretShare {
                index: s.index,
                value: val,
                commitment: c,
            }
        };
        let first_subset: Vec<SecretShare> = shares[..threshold].iter().map(to_local).collect();
        let last_subset: Vec<SecretShare> = shares[shares.len() - threshold..]
            .iter()
            .map(to_local)
            .collect();

        let rec1 = combine_shares(&first_subset, None).expect("reconstruct first subset");
        let rec2 = combine_shares(&last_subset, None).expect("reconstruct last subset");
        assert_eq!(rec1, expected_secret, "{case_key}: first subset mismatch");
        assert_eq!(rec2, expected_secret, "{case_key}: last subset mismatch");
        verify_pactium_secret_commitment(&rec1, secret_salt, secret_commitment)
            .expect("secretCommitment must verify");
    }

    // 2. Epoch blind write token (HKDF + HMAC-SHA256)
    let bt = &doc["blindWriteToken"];
    let epoch_secret = decode_hex(bt["epochSecretHex"].as_str().unwrap()).unwrap();
    let ledger_id = bt["ledgerId"].as_str().unwrap();
    let epoch = bt["epoch"].as_u64().unwrap();
    let auth_key = derive_pactium_epoch_auth_key(&epoch_secret, ledger_id, epoch).unwrap();
    assert_eq!(
        encode_hex(&auth_key),
        bt["epochAuthKeyHex"].as_str().unwrap(),
        "epochAuthKey must match Pactium vector byte-for-byte"
    );

    let derived = derive_pactium_blind_token(
        &auth_key,
        ledger_id,
        epoch,
        bt["stateRoot"].as_str().unwrap(),
        bt["payloadCid"].as_str().unwrap(),
        bt["nonce"].as_str().unwrap(),
    )
    .unwrap();
    let expected_token: PactiumBlindWriteToken =
        serde_json::from_value(bt["token"].clone()).unwrap();
    assert_eq!(
        derived, expected_token,
        "BlindWriteToken must match Pactium vector byte-for-byte"
    );
    verify_pactium_blind_token(
        &expected_token,
        &auth_key,
        ledger_id,
        epoch,
        Some(bt["stateRoot"].as_str().unwrap()),
        Some(bt["payloadCid"].as_str().unwrap()),
    )
    .expect("blind write token must verify");
}

#[test]
fn pactium_v1_hash_dag_and_split_view_vectors_byte_exact() {
    let doc = load_vector("hash-dag-and-blind-commit.json");
    let epoch0_secret = decode_hex(doc["epoch0SecretHex"].as_str().unwrap()).unwrap();
    let ledger_id = doc["ledgerId"].as_str().unwrap();
    let auth_key = derive_pactium_epoch_auth_key(&epoch0_secret, ledger_id, 0).unwrap();
    assert_eq!(
        encode_hex(&auth_key),
        doc["epoch0AuthKeyHex"].as_str().unwrap()
    );

    let commits_obj = doc["commits"].as_object().unwrap();
    let mut all_commits: Vec<PactiumBlindCommit> = Vec::new();
    let mut by_hash: BTreeMap<String, PactiumBlindCommit> = BTreeMap::new();
    for key in ["genesis", "branchA", "branchB", "mergeCommit"] {
        let commit: PactiumBlindCommit = serde_json::from_value(commits_obj[key].clone()).unwrap();
        let recomputed_hash = compute_blind_commit_hash(&commit).unwrap();
        assert_eq!(recomputed_hash, commit.commit_hash, "{key} commitHash");
        assert_eq!(
            compute_blind_commit_id(&recomputed_hash),
            commit.commit_id,
            "{key} commitId"
        );
        verify_pactium_blind_token(
            commit.blind_token.as_ref().unwrap(),
            &auth_key,
            ledger_id,
            commit.epoch,
            Some(&commit.state_root),
            Some(&commit.payload_cid),
        )
        .unwrap_or_else(|e| panic!("{key} blindToken verify failed: {e}"));
        by_hash.insert(commit.commit_hash.clone(), commit.clone());
        all_commits.push(commit);
    }

    let expected_heads: Vec<String> = doc["expectedHeads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let heads = verify_pactium_dag_consistency(&all_commits, &[])
        .expect("honest multi-parent Hash-DAG must verify");
    assert_eq!(heads, expected_heads);

    // Split-view attack vector MUST be detected as `dag_split_view_detected`
    let attack = &doc["splitViewAttack"];
    let trusted_heads: Vec<String> = attack["trustedHeadHashes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let malicious_view: Vec<PactiumBlindCommit> = attack["maliciousCommits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| by_hash[h.as_str().unwrap()].clone())
        .collect();
    let findings = verify_pactium_dag_consistency(&malicious_view, &trusted_heads)
        .expect_err("split-view attack MUST fail verification");
    let expected_code = attack["expectedFindingCode"].as_str().unwrap();
    assert!(
        findings.iter().any(|f| f.code == expected_code),
        "expected finding `{expected_code}`, got {findings:?}"
    );
}

#[test]
fn pactium_v1_snapshot_proof_vectors_byte_exact() {
    let env_doc = load_vector("signed-envelope.json");
    let signers = load_trusted_signers(&env_doc);
    let doc = load_vector("snapshot-proof.json");

    assert_eq!(empty_tree_hash(), doc["emptyTreeHash"].as_str().unwrap());

    let deltas: Vec<PactiumSnapshotDelta> =
        serde_json::from_value(doc["deltas"].clone()).expect("parse deltas");
    let expected_prev = doc["expectedPrevStateRoot"].as_str().unwrap();
    let proof = &doc["snapshotProof"];

    let computed_delta_root = compute_pactium_delta_merkle_root(&deltas).unwrap();
    assert_eq!(
        computed_delta_root,
        proof["checkpoint"]["deltaMerkleRoot"].as_str().unwrap()
    );

    let mode = PactiumQuorumMode::Threshold { min_signers: 2 };
    verify_pactium_snapshot_proof(proof, Some(expected_prev), Some(&deltas), &signers, &mode)
        .expect("honest SnapshotProof must verify");

    // Negative 1: tampered nextStateRoot
    let mut bad_next = proof.clone();
    bad_next["checkpoint"]["nextStateRoot"] = Value::String(
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
    );
    assert!(
        verify_pactium_snapshot_proof(
            &bad_next,
            Some(expected_prev),
            Some(&deltas),
            &signers,
            &mode
        )
        .is_err(),
        "tampered nextStateRoot MUST be rejected"
    );

    // Negative 2: wrong expectedPrevStateRoot
    assert!(
        verify_pactium_snapshot_proof(
            proof,
            Some("sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            Some(&deltas),
            &signers,
            &mode
        )
        .is_err(),
        "wrong expectedPrevStateRoot MUST be rejected"
    );

    // Negative 3: corrupted ledgerConsistencyProof
    let mut bad_consistency = proof.clone();
    bad_consistency["ledgerConsistencyProof"]["consistencyPath"][0] = Value::String(
        "sha256:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
    );
    assert!(
        verify_pactium_snapshot_proof(
            &bad_consistency,
            Some(expected_prev),
            Some(&deltas),
            &signers,
            &mode
        )
        .is_err(),
        "corrupted ledgerConsistencyProof MUST be rejected"
    );

    // Positive + Negative 4 (R2B-P0-03): 15-field ledger-anchored SnapshotProof
    // matching Pactium `createSnapshotProof` (including prevLedgerSize/RootHash
    // and nextLedgerSize/RootHash inside transitionHash and signed checkpoint).
    let prev_size = proof["prevLedgerHead"]["size"].as_u64().unwrap();
    let prev_root_hash = proof["prevLedgerHead"]["rootHash"].as_str().unwrap();
    let next_size = proof["nextLedgerHead"]["size"].as_u64().unwrap();
    let next_root_hash = proof["nextLedgerHead"]["rootHash"].as_str().unwrap();
    let mut anchored_proof = proof.clone();
    let cp_obj = anchored_proof["checkpoint"].as_object_mut().unwrap();
    cp_obj.insert("prevLedgerSize".to_owned(), Value::Number(prev_size.into()));
    cp_obj.insert(
        "prevLedgerRootHash".to_owned(),
        Value::String(prev_root_hash.to_owned()),
    );
    cp_obj.insert("nextLedgerSize".to_owned(), Value::Number(next_size.into()));
    cp_obj.insert(
        "nextLedgerRootHash".to_owned(),
        Value::String(next_root_hash.to_owned()),
    );
    let anchored_transition = cordinary::pactium::protocol_hash(
        "snapshot.transition",
        &serde_json::json!({
            "deltaCount": cp_obj["deltaCount"],
            "deltaMerkleRoot": cp_obj["deltaMerkleRoot"],
            "epoch": cp_obj["epoch"],
            "fromSeq": cp_obj["fromSeq"],
            "ledgerId": cp_obj["ledgerId"],
            "nextLedgerRootHash": next_root_hash,
            "nextLedgerSize": next_size,
            "nextStateRoot": cp_obj["nextStateRoot"],
            "parentHeadHashes": cp_obj["parentHeadHashes"],
            "prevLedgerRootHash": prev_root_hash,
            "prevLedgerSize": prev_size,
            "prevStateRoot": cp_obj["prevStateRoot"],
            "snapshotBytes": cp_obj["snapshotBytes"],
            "snapshotCid": cp_obj["snapshotCid"],
            "toSeq": cp_obj["toSeq"],
        }),
    )
    .unwrap();
    cp_obj.insert(
        "transitionHash".to_owned(),
        Value::String(anchored_transition),
    );
    cp_obj.remove("signatures");
    let signing_input = envelope_signing_input(
        cordinary::pactium::ENVELOPE_DOMAIN_SNAPSHOT,
        &Value::Object(cp_obj.clone()),
    )
    .unwrap();
    let raw_signers = env_doc["signers"].as_array().unwrap();
    let mut flat_sigs = Vec::new();
    for s in raw_signers.iter().take(2) {
        let seed_bytes = decode_hex(s["seedHex"].as_str().unwrap()).unwrap();
        let seed: [u8; 32] = seed_bytes.try_into().unwrap();
        let sig = RustCryptoProvider.ml_dsa_87_sign(&seed, &signing_input);
        flat_sigs.push(serde_json::json!({
            "alg": "ml-dsa-87",
            "keyId": s["keyId"].as_str().unwrap(),
            "pubkey": s["pubkeyBase64"].as_str().unwrap(),
            "sig": cordinary::pactium::encode_standard_base64(&sig),
        }));
    }
    cp_obj.insert("signatures".to_owned(), Value::Array(flat_sigs));

    verify_pactium_snapshot_proof(
        &anchored_proof,
        Some(expected_prev),
        Some(&deltas),
        &signers,
        &mode,
    )
    .expect("15-field ledger-anchored SnapshotProof must verify");

    let mut tampered_head = anchored_proof.clone();
    tampered_head["nextLedgerHead"]["size"] = Value::Number((next_size + 1).into());
    assert!(
        verify_pactium_snapshot_proof(
            &tampered_head,
            Some(expected_prev),
            Some(&deltas),
            &signers,
            &mode,
        )
        .is_err(),
        "tampered nextLedgerHead disagreeing with signed checkpoint MUST be rejected"
    );
}

#[test]
fn pactium_v1_snapshot_proof_ledger_anchored_vector_byte_exact() {
    let doc = load_vector("snapshot-proof-ledger-anchored.json");
    let env_doc = load_vector("signed-envelope.json");
    let signers = load_trusted_signers(&env_doc);
    let proof = &doc["snapshotProof"];
    let expected_prev = doc["expectedPrevStateRoot"].as_str().unwrap();
    assert_eq!(
        proof["checkpoint"]["transitionHash"].as_str().unwrap(),
        "sha256:1662a2c5862e7333d8f77a3997ef09f8a061a1831ff514eede023cd8d8ef8de4",
        "golden vector transitionHash must match Pactium 11dc120"
    );
    let deltas: Vec<PactiumSnapshotDelta> =
        serde_json::from_value(doc["deltas"].clone()).expect("parse deltas");
    let mode = PactiumQuorumMode::Threshold { min_signers: 2 };
    verify_pactium_snapshot_proof(proof, Some(expected_prev), Some(&deltas), &signers, &mode)
        .expect("golden 15-field ledger-anchored SnapshotProof must verify");

    for partial_field in [
        "prevLedgerSize",
        "prevLedgerRootHash",
        "nextLedgerSize",
        "nextLedgerRootHash",
    ] {
        let mut partial = proof.clone();
        partial["checkpoint"]
            .as_object_mut()
            .unwrap()
            .remove(partial_field);
        assert!(
            verify_pactium_snapshot_proof(
                &partial,
                Some(expected_prev),
                Some(&deltas),
                &signers,
                &mode,
            )
            .is_err(),
            "partial ledger-head checkpoint missing {partial_field} MUST fail closed"
        );
    }
}
