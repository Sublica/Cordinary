//! Zero-I/O MPC Shamir GF(256) secret sharing, t-of-n HITL quorum helpers,
//! and epoch blind write-token derivation.

use core::fmt;
use std::collections::BTreeSet;

use zeroize::Zeroize;

use crate::{
    encoding::{self, CborValue},
    error::{Error, ErrorCode, Stage},
    provider::{DigestProvider, KdfProvider, PqSignatureProvider, RustCryptoProvider},
};

pub const MAX_SHAMIR_SECRET_BYTES: usize = 65_536;
pub const MAX_QUORUM_SIGNERS: usize = 64;
pub const QUORUM_ALG_ML_DSA_87: &str = "ml-dsa-87";

const D_SHAMIR_SECRET: &[u8] = b"CORDINARY-V1/SHAMIR/SECRET\0";
const D_SHAMIR_SHARE: &[u8] = b"CORDINARY-V1/SHAMIR/SHARE\0";
const D_SHAMIR_COEFF: &[u8] = b"CORDINARY-V1/SHAMIR/COEFF\0";
const D_EPOCH_BLIND_TOKEN: &[u8] = b"CORDINARY-V1/EPOCH/BLIND-TOKEN\0";

/// One Shamir GF(256) secret share with its SHA-256 commitment digest.
///
/// The raw share bytes are redacted in `Debug` output and zeroized on drop.
#[derive(Clone, Eq, PartialEq)]
pub struct SecretShare {
    pub index: u8,
    pub value: Vec<u8>,
    pub commitment: [u8; 32],
}

impl fmt::Debug for SecretShare {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretShare")
            .field("index", &self.index)
            .field("len", &self.value.len())
            .field("value", &"[REDACTED]")
            .finish()
    }
}

impl Drop for SecretShare {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// Public commitment bundle verifying Shamir shares and reconstructed secret
/// integrity without revealing any share bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SplitCommitment {
    pub threshold: u8,
    pub total_shares: u8,
    pub secret_digest: [u8; 32],
    pub share_commitments: Vec<(u8, [u8; 32])>,
}

/// Computes the canonical commitment digest for a single share `(index, value)`.
#[must_use]
pub fn share_commitment(index: u8, value: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(D_SHAMIR_SHARE.len() + 1 + value.len());
    input.extend_from_slice(D_SHAMIR_SHARE);
    input.push(index);
    input.extend_from_slice(value);
    RustCryptoProvider.sha256(&input)
}

/// Computes the canonical digest committed to the original secret.
#[must_use]
pub fn secret_commitment(secret: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(D_SHAMIR_SECRET.len() + secret.len());
    input.extend_from_slice(D_SHAMIR_SECRET);
    input.extend_from_slice(secret);
    RustCryptoProvider.sha256(&input)
}

/// Splits `secret` into `total_shares` Shamir GF(256) shares with threshold
/// `threshold`, using caller-supplied `randomness` of length at least
/// `secret.len() * (threshold - 1)`.
pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    total_shares: u8,
    randomness: &[u8],
) -> Result<(Vec<SecretShare>, SplitCommitment), Error> {
    if secret.is_empty() || secret.len() > MAX_SHAMIR_SECRET_BYTES {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    if threshold == 0 || total_shares == 0 || threshold > total_shares {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    let degree = usize::from(threshold - 1);
    let required_random = secret
        .len()
        .checked_mul(degree)
        .ok_or_else(|| validation(ErrorCode::BoundExceeded))?;
    if randomness.len() < required_random {
        return Err(validation(ErrorCode::BoundExceeded));
    }

    let mut shares = Vec::with_capacity(usize::from(total_shares));
    let mut share_commitments = Vec::with_capacity(usize::from(total_shares));

    for share_idx in 1..=total_shares {
        let mut value = vec![0_u8; secret.len()];
        for (byte_pos, out_byte) in value.iter_mut().enumerate() {
            // Horner's method: f(x) = a_0 + a_1*x + ... + a_{t-1}*x^{t-1}
            let mut acc = 0_u8;
            for coeff_pos in (0..degree).rev() {
                let coeff = randomness[byte_pos * degree + coeff_pos];
                acc = gf_mul(acc, share_idx) ^ coeff;
            }
            acc = gf_mul(acc, share_idx) ^ secret[byte_pos];
            *out_byte = acc;
        }
        let commitment = share_commitment(share_idx, &value);
        share_commitments.push((share_idx, commitment));
        shares.push(SecretShare {
            index: share_idx,
            value,
            commitment,
        });
    }

    let split_commitment = SplitCommitment {
        threshold,
        total_shares,
        secret_digest: secret_commitment(secret),
        share_commitments,
    };

    Ok((shares, split_commitment))
}

/// Deterministic HKDF-expanded convenience wrapper around [`split_secret`].
pub fn split_secret_seeded(
    secret: &[u8],
    threshold: u8,
    total_shares: u8,
    seed: &[u8; 32],
) -> Result<(Vec<SecretShare>, SplitCommitment), Error> {
    if secret.is_empty() || secret.len() > MAX_SHAMIR_SECRET_BYTES {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    if threshold == 0 || total_shares == 0 || threshold > total_shares {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    let degree = usize::from(threshold - 1);
    let needed = secret
        .len()
        .checked_mul(degree)
        .ok_or_else(|| validation(ErrorCode::BoundExceeded))?;

    let mut randomness = vec![0_u8; needed];
    if needed > 0 {
        let mut offset = 0_usize;
        let mut counter = 0_u32;
        while offset < needed {
            let chunk_len = (needed - offset).min(32);
            let mut info = Vec::with_capacity(D_SHAMIR_COEFF.len() + 6);
            info.extend_from_slice(D_SHAMIR_COEFF);
            info.push(threshold);
            info.push(total_shares);
            info.extend_from_slice(&counter.to_be_bytes());
            let mut block = [0_u8; 32];
            RustCryptoProvider.hkdf_sha256(&[], seed, &info, &mut block)?;
            randomness[offset..offset + chunk_len].copy_from_slice(&block[..chunk_len]);
            block.zeroize();
            offset += chunk_len;
            counter = counter
                .checked_add(1)
                .ok_or_else(|| validation(ErrorCode::CounterOverflow))?;
        }
    }

    let result = split_secret(secret, threshold, total_shares, &randomness);
    randomness.zeroize();
    result
}

/// Verifies that a share matches its public [`SplitCommitment`] digest.
pub fn verify_share_commitment(
    share: &SecretShare,
    commitment: &SplitCommitment,
) -> Result<(), Error> {
    if share.index == 0 || share.index > commitment.total_shares || share.value.is_empty() {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    let expected = commitment
        .share_commitments
        .iter()
        .find(|(idx, _)| *idx == share.index)
        .map(|(_, digest)| *digest)
        .ok_or_else(|| validation(ErrorCode::DigestMismatch))?;
    let recomputed = share_commitment(share.index, &share.value);
    if !ct_eq_32(&recomputed, &expected) || !ct_eq_32(&share.commitment, &expected) {
        return Err(Error::terminal(
            ErrorCode::AuthenticationFailed,
            Stage::Validation,
        ));
    }
    Ok(())
}

/// Reconstructs the original secret from at least `threshold` shares via
/// Lagrange interpolation at `x = 0` over GF(256).
pub fn combine_shares(
    shares: &[SecretShare],
    commitment: Option<&SplitCommitment>,
) -> Result<Vec<u8>, Error> {
    if shares.is_empty() {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    let secret_len = shares[0].value.len();
    if secret_len == 0 || secret_len > MAX_SHAMIR_SECRET_BYTES {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    if let Some(commit) = commitment
        && shares.len() < usize::from(commit.threshold)
    {
        return Err(validation(ErrorCode::AuthorizationFailed));
    }

    let mut seen = BTreeSet::new();
    for share in shares {
        if share.index == 0 || share.value.len() != secret_len || !seen.insert(share.index) {
            return Err(validation(ErrorCode::InvalidRepresentation));
        }
        if let Some(commit) = commitment {
            verify_share_commitment(share, commit)?;
        }
    }

    // Precompute Lagrange basis coefficients L_i(0) for each share.
    let mut basis = Vec::with_capacity(shares.len());
    for (i, share_i) in shares.iter().enumerate() {
        let xi = share_i.index;
        let mut num = 1_u8;
        let mut den = 1_u8;
        for (j, share_j) in shares.iter().enumerate() {
            if i == j {
                continue;
            }
            let xj = share_j.index;
            // In GF(2^8), 0 - x_j == x_j and x_i - x_j == x_i ^ x_j.
            num = gf_mul(num, xj);
            den = gf_mul(den, xi ^ xj);
        }
        let inv_den = gf_inv(den)?;
        basis.push(gf_mul(num, inv_den));
    }

    let mut secret = vec![0_u8; secret_len];
    for (byte_pos, out_byte) in secret.iter_mut().enumerate() {
        let mut acc = 0_u8;
        for (share, &lambda) in shares.iter().zip(basis.iter()) {
            acc ^= gf_mul(share.value[byte_pos], lambda);
        }
        *out_byte = acc;
    }

    if let Some(commit) = commitment {
        let digest = secret_commitment(&secret);
        if !ct_eq_32(&digest, &commit.secret_digest) {
            secret.zeroize();
            return Err(Error::terminal(
                ErrorCode::DigestMismatch,
                Stage::Validation,
            ));
        }
    }

    Ok(secret)
}

/// Eligible signer entry in a t-of-n HITL quorum policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuorumMember {
    pub key_id: String,
    pub role: String,
    pub ml_dsa_87_public_key: Vec<u8>,
}

/// Policy defining t-of-n threshold and required role conjunctions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuorumPolicy {
    pub min_signers: usize,
    pub required_roles: Vec<String>,
    pub eligible_signers: Vec<QuorumMember>,
}

/// One ML-DSA-87 signature attached to a [`QuorumReceipt`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuorumSignature {
    pub key_id: String,
    pub alg: String,
    pub signature: Vec<u8>,
}

/// Threshold HITL approval or state-transition receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuorumReceipt {
    pub domain: String,
    pub subject: String,
    pub action_digest: [u8; 32],
    pub epoch: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub signatures: Vec<QuorumSignature>,
}

/// Verified outcome of a [`QuorumReceipt`] check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuorumVerification {
    pub verified_signers: Vec<String>,
    pub satisfied_roles: Vec<String>,
}

/// Computes canonical domain-separated bytes signed by every quorum member.
pub fn quorum_signing_input(
    domain: &str,
    subject: &str,
    action_digest: &[u8; 32],
    epoch: u64,
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> Result<Vec<u8>, Error> {
    if domain.is_empty() || subject.is_empty() || expires_at_ms < issued_at_ms {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    let body = CborValue::Map(std::collections::BTreeMap::from([
        (0, CborValue::Text(subject.to_owned())),
        (1, CborValue::Bytes(action_digest.to_vec())),
        (2, CborValue::Unsigned(epoch)),
        (3, CborValue::Unsigned(issued_at_ms)),
        (4, CborValue::Unsigned(expires_at_ms)),
    ]));
    let encoded = encoding::encode(&body)?;
    let mut input = Vec::with_capacity(domain.len() + 1 + encoded.len());
    input.extend_from_slice(domain.as_bytes());
    input.push(0);
    input.extend_from_slice(&encoded);
    Ok(input)
}

/// Produces one ML-DSA-87 [`QuorumSignature`] for a [`QuorumReceipt`].
pub fn sign_quorum_receipt(
    seed: &[u8; 32],
    key_id: &str,
    receipt: &QuorumReceipt,
) -> Result<QuorumSignature, Error> {
    if key_id.is_empty() {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    let message = quorum_signing_input(
        &receipt.domain,
        &receipt.subject,
        &receipt.action_digest,
        receipt.epoch,
        receipt.issued_at_ms,
        receipt.expires_at_ms,
    )?;
    let signature = RustCryptoProvider.ml_dsa_87_sign(seed, &message);
    Ok(QuorumSignature {
        key_id: key_id.to_owned(),
        alg: QUORUM_ALG_ML_DSA_87.to_owned(),
        signature,
    })
}

/// Verifies a [`QuorumReceipt`] against a t-of-n + required-roles [`QuorumPolicy`].
pub fn verify_quorum_receipt(
    policy: &QuorumPolicy,
    receipt: &QuorumReceipt,
    now_ms: u64,
) -> Result<QuorumVerification, Error> {
    if policy.min_signers == 0
        || policy.eligible_signers.is_empty()
        || policy.eligible_signers.len() > MAX_QUORUM_SIGNERS
        || receipt.signatures.is_empty()
        || receipt.signatures.len() > MAX_QUORUM_SIGNERS
    {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    if now_ms < receipt.issued_at_ms || now_ms > receipt.expires_at_ms {
        return Err(Error::terminal(
            ErrorCode::AuthorizationFailed,
            Stage::Validation,
        ));
    }
    let message = quorum_signing_input(
        &receipt.domain,
        &receipt.subject,
        &receipt.action_digest,
        receipt.epoch,
        receipt.issued_at_ms,
        receipt.expires_at_ms,
    )?;

    let mut seen_pairs = BTreeSet::new();
    let mut verified_signers = Vec::new();
    let mut satisfied_roles = BTreeSet::new();

    for sig in &receipt.signatures {
        if sig.alg != QUORUM_ALG_ML_DSA_87 {
            return Err(validation(ErrorCode::UnknownProfile));
        }
        if !seen_pairs.insert((sig.alg.as_str(), sig.key_id.as_str())) {
            return Err(validation(ErrorCode::Replay));
        }
        let Some(member) = policy
            .eligible_signers
            .iter()
            .find(|m| m.key_id == sig.key_id)
        else {
            return Err(Error::terminal(
                ErrorCode::AuthorizationFailed,
                Stage::Validation,
            ));
        };
        RustCryptoProvider.ml_dsa_87_verify(
            &member.ml_dsa_87_public_key,
            &message,
            &sig.signature,
        )?;
        verified_signers.push(member.key_id.clone());
        satisfied_roles.insert(member.role.clone());
    }

    if verified_signers.len() < policy.min_signers {
        return Err(Error::terminal(
            ErrorCode::AuthorizationFailed,
            Stage::Validation,
        ));
    }
    for required in &policy.required_roles {
        if !satisfied_roles.contains(required) {
            return Err(Error::terminal(
                ErrorCode::AuthorizationFailed,
                Stage::Validation,
            ));
        }
    }

    Ok(QuorumVerification {
        verified_signers,
        satisfied_roles: satisfied_roles.into_iter().collect(),
    })
}

/// Derives an epoch-bound blind membership write token bound to
/// `(ledger_id, epoch, state_root)`.
///
/// The station verifies this token at the edge to reject non-member spam
/// without learning which member authored the event.
#[must_use]
pub fn derive_epoch_blind_token(
    epoch_key: &[u8; 32],
    ledger_id: &str,
    epoch: u64,
    state_root: &[u8; 32],
) -> [u8; 32] {
    let input = blind_token_input(ledger_id, epoch, state_root);
    use hmac::{Hmac, Mac, digest::KeyInit};
    // HMAC pads short keys to the hash block size. Use the infallible fixed-block API.
    let mut block = hmac::digest::Key::<Hmac<sha2::Sha256>>::default();
    block[..32].copy_from_slice(epoch_key);
    let mut mac = Hmac::<sha2::Sha256>::new(&block);
    block.as_mut_slice().zeroize();
    mac.update(&input);
    mac.finalize().into_bytes().into()
}

/// Constant-time verification of an epoch blind write token.
pub fn verify_epoch_blind_token(
    epoch_key: &[u8; 32],
    ledger_id: &str,
    epoch: u64,
    state_root: &[u8; 32],
    candidate: &[u8; 32],
) -> Result<(), Error> {
    let input = blind_token_input(ledger_id, epoch, state_root);
    RustCryptoProvider.hmac_sha256_verify(epoch_key, &input, candidate)
}

fn blind_token_input(ledger_id: &str, epoch: u64, state_root: &[u8; 32]) -> Vec<u8> {
    let mut input =
        Vec::with_capacity(D_EPOCH_BLIND_TOKEN.len() + ledger_id.len() + 1 + 8 + state_root.len());
    input.extend_from_slice(D_EPOCH_BLIND_TOKEN);
    input.extend_from_slice(ledger_id.as_bytes());
    input.push(0);
    input.extend_from_slice(&epoch.to_be_bytes());
    input.extend_from_slice(state_root);
    input
}

/// Constant-time GF(256) multiplication modulo `x^8 + x^4 + x^3 + x + 1` (`0x11B`).
#[inline]
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0_u8;
    let mut i = 0_u8;
    while i < 8 {
        let mask = 0_u8.wrapping_sub(b & 1);
        p ^= a & mask;
        let hi_bit = a & 0x80;
        a <<= 1;
        let red_mask = 0_u8.wrapping_sub(hi_bit >> 7);
        a ^= 0x1B & red_mask;
        b >>= 1;
        i += 1;
    }
    p
}

/// Constant-time multiplicative inverse in GF(256) via `a^254`.
const fn gf_inv(a: u8) -> Result<u8, Error> {
    if a == 0 {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    // 254 = 0b1111_1110
    let mut result = 1_u8;
    let mut base = a;
    let mut exp = 254_u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    Ok(result)
}

fn ct_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut diff = 0_u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

const fn validation(code: ErrorCode) -> Error {
    Error::terminal(code, Stage::Validation)
}
