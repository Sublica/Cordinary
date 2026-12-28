//! Multi-party Group Epoch Key Tree, per-event independent DEK (`D-03-92`),
//! selective single-event disclosure, encrypted snapshot folding, and
//! `cordinary.room.v1` deterministic-CBOR wire frames.
//!
//! Zero I/O: all randomness is explicitly supplied by the caller so this module
//! stays deterministic, testable, and free of OS/network/filesystem coupling.

use core::fmt;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::{
    encoding::{self, CborValue, Limits},
    error::{Error, ErrorCode, Stage},
    group::MemberRole,
    pactium::{
        PactiumBlindWriteToken, compute_merkle_root, compute_next_state_root, decode_base64,
        decode_hex_32, derive_pactium_blind_token, derive_pactium_epoch_auth_key, encode_hex,
        encode_standard_base64,
    },
    provider::{
        AeadProvider, AgreementProvider, DigestProvider, KdfProvider, ML_DSA_87_PUBLIC_KEY_BYTES,
        ML_KEM_768_CIPHERTEXT_BYTES, ML_KEM_768_PUBLIC_KEY_BYTES, RustCryptoProvider,
    },
    threshold::derive_epoch_blind_token,
};

pub const ROOM_SUBPROTOCOL: &str = "cordinary.room.v1";
pub const MAX_ROOM_MEMBERS: usize = 64;
pub const MAX_ROOM_PARENTS: usize = 16;
pub const MAX_ROOM_EVENT_BYTES: usize = 524_288;
pub const MAX_ROOM_ENVELOPE_BYTES: usize = 1_048_576;
pub const MAX_ROOM_SNAPSHOT_BYTES: usize = 2_097_152;
pub const MAX_ROOM_FRAME_BYTES: usize = MAX_ROOM_SNAPSHOT_BYTES + MAX_ROOM_ENVELOPE_BYTES + 16_384;
pub const MAX_ROOM_REQUEST_ID: u64 = 4_294_967_295;
pub const MAX_ROOM_RETRY_AFTER_MS: u64 = 60_000;

pub const ROOM_FRAME_HELLO: u64 = 32;
pub const ROOM_FRAME_APPEND: u64 = 33;
pub const ROOM_FRAME_SYNC_REQ: u64 = 34;
pub const ROOM_FRAME_SNAPSHOT_COMMIT: u64 = 35;
pub const ROOM_FRAME_ACK: u64 = 36;

pub const ROOM_FRAME_READY: u64 = 48;
pub const ROOM_FRAME_RESULT: u64 = 49;
pub const ROOM_FRAME_EVENT: u64 = 50;
pub const ROOM_FRAME_SNAPSHOT: u64 = 51;
pub const ROOM_FRAME_SYNC_DONE: u64 = 52;

const D_EPOCH_LEAF: &[u8] = b"CORDINARY-V1/ROOM/EPOCH-LEAF\0";
const D_EPOCH_WRAP_KEY: &[u8] = b"CORDINARY-V1/ROOM/EPOCH-WRAP-KEY\0";
const D_EPOCH_WRAP_AAD: &[u8] = b"CORDINARY-V1/ROOM/EPOCH-WRAP-AAD\0";
const D_EPOCH_DEK_WRAP: &[u8] = b"CORDINARY-V1/ROOM/DEK-WRAP-KEY\0";
const D_EPOCH_WRITE_KEY: &[u8] = b"CORDINARY-V1/ROOM/WRITE-TOKEN-KEY\0";
const D_EPOCH_ROTATE: &[u8] = b"CORDINARY-V1/ROOM/EPOCH-ROTATE\0";
const D_EVENT_DEK_AAD: &[u8] = b"CORDINARY-V1/ROOM/EVENT-DEK-AAD\0";
const D_EVENT_BODY_AAD: &[u8] = b"CORDINARY-V1/ROOM/EVENT-BODY-AAD\0";
const D_DISCLOSURE_KEY: &[u8] = b"CORDINARY-V1/ROOM/DISCLOSURE-KEY\0";
const D_DISCLOSURE_AAD: &[u8] = b"CORDINARY-V1/ROOM/DISCLOSURE-AAD\0";
const D_SNAPSHOT_DEK_AAD: &[u8] = b"CORDINARY-V1/ROOM/SNAPSHOT-DEK-AAD\0";
const D_SNAPSHOT_BODY_AAD: &[u8] = b"CORDINARY-V1/ROOM/SNAPSHOT-BODY-AAD\0";

const ROOM_WIRE_LIMITS: Limits = Limits {
    depth: 6,
    collection_items: 64,
    encoded_bytes: MAX_ROOM_FRAME_BYTES,
    raw_bytes: MAX_ROOM_SNAPSHOT_BYTES,
    text_bytes: 0,
};

#[derive(Clone, Eq, PartialEq)]
struct Secret32([u8; 32]);

impl Secret32 {
    const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for Secret32 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secret32([REDACTED])")
    }
}

impl Drop for Secret32 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Public cryptographic key bundle for one blind-room member.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoomMemberKey {
    pub endpoint_id: [u8; 32],
    pub role: MemberRole,
    pub x25519_public: [u8; 32],
    pub ml_kem_768_public: Vec<u8>,
    pub ml_dsa_87_public: Vec<u8>,
}

impl RoomMemberKey {
    pub fn validate(&self) -> Result<(), Error> {
        if self.ml_kem_768_public.len() != ML_KEM_768_PUBLIC_KEY_BYTES
            || self.ml_dsa_87_public.len() != ML_DSA_87_PUBLIC_KEY_BYTES
        {
            return Err(validation(ErrorCode::InvalidRepresentation));
        }
        Ok(())
    }

    fn leaf_digest(&self) -> [u8; 32] {
        let mut input = Vec::with_capacity(
            D_EPOCH_LEAF.len()
                + 32
                + 1
                + 32
                + self.ml_kem_768_public.len()
                + self.ml_dsa_87_public.len(),
        );
        input.extend_from_slice(D_EPOCH_LEAF);
        input.extend_from_slice(&self.endpoint_id);
        input.push(match self.role {
            MemberRole::Member => 0,
            MemberRole::StateAuthority => 1,
        });
        input.extend_from_slice(&self.x25519_public);
        input.extend_from_slice(&self.ml_kem_768_public);
        input.extend_from_slice(&self.ml_dsa_87_public);
        RustCryptoProvider.sha256(&input)
    }
}

/// Hybrid post-quantum (`X25519 + ML-KEM-768`) wrapped epoch root secret for
/// one room member.
#[derive(Clone, Eq, PartialEq)]
pub struct WrappedEpochKey {
    pub recipient_endpoint: [u8; 32],
    pub sender_x25519_public: [u8; 32],
    pub ml_kem_ciphertext: Vec<u8>,
    pub nonce: [u8; 12],
    pub wrapped_epoch_secret: Vec<u8>,
}

impl fmt::Debug for WrappedEpochKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WrappedEpochKey")
            .field("recipient_endpoint", &encode_hex(&self.recipient_endpoint))
            .field("wrapped_epoch_secret", &"[REDACTED]")
            .finish()
    }
}

/// JSON-serializable wire representation of a [`WrappedEpochKey`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WrappedEpochKeyWire {
    pub recipient_endpoint_hex: String,
    pub sender_x25519_public_hex: String,
    pub ml_kem_ciphertext_b64: String,
    pub nonce_hex: String,
    pub wrapped_epoch_secret_b64: String,
}

impl WrappedEpochKey {
    #[must_use]
    pub fn to_wire(&self) -> WrappedEpochKeyWire {
        WrappedEpochKeyWire {
            recipient_endpoint_hex: encode_hex(&self.recipient_endpoint),
            sender_x25519_public_hex: encode_hex(&self.sender_x25519_public),
            ml_kem_ciphertext_b64: encode_standard_base64(&self.ml_kem_ciphertext),
            nonce_hex: encode_hex(&self.nonce),
            wrapped_epoch_secret_b64: encode_standard_base64(&self.wrapped_epoch_secret),
        }
    }

    pub fn from_wire(wire: &WrappedEpochKeyWire) -> Result<Self, Error> {
        let nonce_bytes = crate::pactium::decode_hex(&wire.nonce_hex)?;
        let nonce: [u8; 12] = nonce_bytes
            .try_into()
            .map_err(|_| validation(ErrorCode::InvalidRepresentation))?;
        Ok(Self {
            recipient_endpoint: decode_hex_32(&wire.recipient_endpoint_hex)?,
            sender_x25519_public: decode_hex_32(&wire.sender_x25519_public_hex)?,
            ml_kem_ciphertext: decode_base64(&wire.ml_kem_ciphertext_b64)?,
            nonce,
            wrapped_epoch_secret: decode_base64(&wire.wrapped_epoch_secret_b64)?,
        })
    }
}

/// Serializable member public key descriptor inside an [`EpochKeyBundle`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EpochBundleMemberWire {
    pub endpoint_id_hex: String,
    pub role: String,
    pub x25519_public_hex: String,
    pub ml_kem_768_public_b64: String,
    pub ml_dsa_87_public_b64: String,
}

impl EpochBundleMemberWire {
    #[must_use]
    pub fn from_member(member: &RoomMemberKey) -> Self {
        Self {
            endpoint_id_hex: encode_hex(&member.endpoint_id),
            role: match member.role {
                MemberRole::StateAuthority => "state_authority".to_owned(),
                MemberRole::Member => "member".to_owned(),
            },
            x25519_public_hex: encode_hex(&member.x25519_public),
            ml_kem_768_public_b64: encode_standard_base64(&member.ml_kem_768_public),
            ml_dsa_87_public_b64: encode_standard_base64(&member.ml_dsa_87_public),
        }
    }

    pub fn to_member(&self) -> Result<RoomMemberKey, Error> {
        let role = match self.role.as_str() {
            "state_authority" | "owner" | "authority" => MemberRole::StateAuthority,
            _ => MemberRole::Member,
        };
        let member = RoomMemberKey {
            endpoint_id: decode_hex_32(&self.endpoint_id_hex)?,
            role,
            x25519_public: decode_hex_32(&self.x25519_public_hex)?,
            ml_kem_768_public: decode_base64(&self.ml_kem_768_public_b64)?,
            ml_dsa_87_public: decode_base64(&self.ml_dsa_87_public_b64)?,
        };
        member.validate()?;
        Ok(member)
    }
}

/// Multi-member epoch key distribution bundle carrying [`WrappedEpochKey`]s for
/// every active member of an epoch (emitted during join/revoke rotation so no
/// active peer is stranded across epoch transitions).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EpochKeyBundle {
    pub room_id_hex: String,
    pub epoch: u64,
    pub tree_root_digest_hex: String,
    pub members: Vec<EpochBundleMemberWire>,
    pub wrapped_keys: Vec<WrappedEpochKeyWire>,
}

impl EpochKeyBundle {
    #[must_use]
    pub fn from_epoch_state(state: &EpochTreeState, wrapped: &[WrappedEpochKey]) -> Self {
        Self {
            room_id_hex: encode_hex(&state.room_id),
            epoch: state.epoch,
            tree_root_digest_hex: encode_hex(&state.tree_root_digest),
            members: state
                .members
                .iter()
                .map(EpochBundleMemberWire::from_member)
                .collect(),
            wrapped_keys: wrapped.iter().map(WrappedEpochKey::to_wire).collect(),
        }
    }

    /// Unwraps this bundle for `recipient_endpoint`, verifying that the member
    /// set matches `tree_root_digest_hex` before returning [`EpochTreeState`].
    pub fn unwrap_for_recipient(
        &self,
        recipient_endpoint: &[u8; 32],
        recipient_x25519_secret: &[u8; 32],
        recipient_ml_kem_seed: &[u8; 64],
    ) -> Result<EpochTreeState, Error> {
        let room_id = decode_hex_32(&self.room_id_hex)?;
        let expected_tree_root = decode_hex_32(&self.tree_root_digest_hex)?;
        let mut members = Vec::with_capacity(self.members.len());
        for m in &self.members {
            members.push(m.to_member()?);
        }
        let recipient_hex = encode_hex(recipient_endpoint);
        let wrapped_wire = self
            .wrapped_keys
            .iter()
            .find(|w| w.recipient_endpoint_hex == recipient_hex)
            .ok_or_else(|| Error::terminal(ErrorCode::AuthorizationFailed, Stage::Validation))?;
        let wrapped = WrappedEpochKey::from_wire(wrapped_wire)?;
        let state = EpochTreeState::join_from_wrapped(
            room_id,
            self.epoch,
            members,
            recipient_x25519_secret,
            recipient_ml_kem_seed,
            &wrapped,
        )?;
        if state.tree_root_digest != expected_tree_root {
            return Err(validation(ErrorCode::DigestMismatch));
        }
        Ok(state)
    }
}

/// Active epoch state of a multi-party Group Epoch Key Tree.
#[derive(Clone, Eq, PartialEq)]
pub struct EpochTreeState {
    pub room_id: [u8; 32],
    pub epoch: u64,
    pub tree_root_digest: [u8; 32],
    pub members: Vec<RoomMemberKey>,
    epoch_root_secret: Secret32,
    dek_wrap_key: Secret32,
    write_token_key: Secret32,
}

impl fmt::Debug for EpochTreeState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EpochTreeState")
            .field("room_id", &encode_hex(&self.room_id))
            .field("epoch", &self.epoch)
            .field("member_count", &self.members.len())
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

impl EpochTreeState {
    /// Creates epoch `0` of a multi-party blind room and wraps the epoch secret
    /// to every member using hybrid `X25519 + ML-KEM-768`.
    ///
    /// `entropy` provides caller-supplied randomness (`[u8; 32]` base seed).
    pub fn create_genesis(
        room_id: [u8; 32],
        mut members: Vec<RoomMemberKey>,
        entropy: &[u8; 32],
    ) -> Result<(Self, Vec<WrappedEpochKey>), Error> {
        validate_and_sort_members(&mut members)?;
        let tree_root_digest = compute_epoch_tree_root(&members);
        let mut epoch_secret = [0_u8; 32];
        RustCryptoProvider.hkdf_sha256(
            &room_id,
            entropy,
            b"CORDINARY-V1/ROOM/GENESIS\0",
            &mut epoch_secret,
        )?;
        let state = Self::from_raw_secret(room_id, 0, tree_root_digest, members, epoch_secret)?;
        epoch_secret.zeroize();
        let wrapped = state.wrap_for_members(entropy)?;
        Ok((state, wrapped))
    }

    /// Rotates the room to `epoch + 1` with `next_members`, deriving a fresh
    /// forward-secure and post-compromise-secure epoch secret and wrapping it
    /// to every member in `next_members`.
    pub fn rotate_epoch(
        &self,
        mut next_members: Vec<RoomMemberKey>,
        fresh_entropy: &[u8; 32],
    ) -> Result<(Self, Vec<WrappedEpochKey>), Error> {
        validate_and_sort_members(&mut next_members)?;
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| validation(ErrorCode::CounterOverflow))?;
        let tree_root_digest = compute_epoch_tree_root(&next_members);

        let mut ikm = [0_u8; 64];
        ikm[..32].copy_from_slice(self.epoch_root_secret.as_bytes());
        ikm[32..].copy_from_slice(fresh_entropy);
        let mut info = Vec::with_capacity(D_EPOCH_ROTATE.len() + 32 + 8 + 32);
        info.extend_from_slice(D_EPOCH_ROTATE);
        info.extend_from_slice(&self.room_id);
        info.extend_from_slice(&next_epoch.to_be_bytes());
        info.extend_from_slice(&tree_root_digest);
        let mut next_secret = [0_u8; 32];
        RustCryptoProvider.hkdf_sha256(&self.tree_root_digest, &ikm, &info, &mut next_secret)?;
        ikm.zeroize();

        let state = Self::from_raw_secret(
            self.room_id,
            next_epoch,
            tree_root_digest,
            next_members,
            next_secret,
        )?;
        next_secret.zeroize();
        let wrapped = state.wrap_for_members(fresh_entropy)?;
        Ok((state, wrapped))
    }

    /// Joins an existing room epoch by unwrapping a recipient's hybrid
    /// `X25519 + ML-KEM-768` [`WrappedEpochKey`].
    pub fn join_from_wrapped(
        room_id: [u8; 32],
        epoch: u64,
        mut members: Vec<RoomMemberKey>,
        recipient_x25519_secret: &[u8; 32],
        recipient_ml_kem_seed: &[u8; 64],
        wrapped: &WrappedEpochKey,
    ) -> Result<Self, Error> {
        validate_and_sort_members(&mut members)?;
        if wrapped.ml_kem_ciphertext.len() != ML_KEM_768_CIPHERTEXT_BYTES {
            return Err(validation(ErrorCode::InvalidRepresentation));
        }
        let tree_root_digest = compute_epoch_tree_root(&members);
        let mut x25519_shared =
            RustCryptoProvider.x25519(recipient_x25519_secret, &wrapped.sender_x25519_public)?;
        let mut ml_kem_shared = RustCryptoProvider
            .ml_kem_768_decapsulate(recipient_ml_kem_seed, &wrapped.ml_kem_ciphertext)?;
        let wrap_key = derive_hybrid_wrap_key(
            &x25519_shared,
            &ml_kem_shared,
            &room_id,
            epoch,
            &wrapped.recipient_endpoint,
            D_EPOCH_WRAP_KEY,
        )?;
        x25519_shared.zeroize();
        ml_kem_shared.zeroize();

        let aad = epoch_wrap_aad(
            &room_id,
            epoch,
            &tree_root_digest,
            &wrapped.recipient_endpoint,
        );
        let mut opened = RustCryptoProvider.open(
            wrap_key.as_bytes(),
            &wrapped.nonce,
            &aad,
            &wrapped.wrapped_epoch_secret,
        )?;
        if opened.len() != 32 {
            opened.zeroize();
            return Err(Error::terminal(
                ErrorCode::AuthenticationFailed,
                Stage::Validation,
            ));
        }
        let mut epoch_secret = [0_u8; 32];
        epoch_secret.copy_from_slice(&opened);
        opened.zeroize();

        let state = Self::from_raw_secret(room_id, epoch, tree_root_digest, members, epoch_secret)?;
        epoch_secret.zeroize();
        Ok(state)
    }

    /// Derives the epoch blind write token bound to `(room_id_hex, epoch, state_root)`.
    #[must_use]
    pub fn derive_write_token(&self, state_root: &[u8; 32]) -> [u8; 32] {
        let ledger_id = encode_hex(&self.room_id);
        derive_epoch_blind_token(
            self.write_token_key.as_bytes(),
            &ledger_id,
            self.epoch,
            state_root,
        )
    }

    /// Derives the Pactium v1 `epochAuthKey` (`HKDF-SHA256`) for this epoch,
    /// matching `Pactium`'s `deriveEpochAuthKey` byte-for-byte.
    pub fn pactium_epoch_auth_key(&self) -> Result<[u8; 32], Error> {
        let ledger_id = encode_hex(&self.room_id);
        derive_pactium_epoch_auth_key(self.epoch_root_secret.as_bytes(), &ledger_id, self.epoch)
    }

    /// Derives a Pactium v1 [`PactiumBlindWriteToken`] bound to
    /// `(room_id_hex, epoch, state_root, payload_cid, nonce)`.
    pub fn derive_pactium_write_token(
        &self,
        state_root: &str,
        payload_cid: &str,
        nonce: &str,
    ) -> Result<PactiumBlindWriteToken, Error> {
        let ledger_id = encode_hex(&self.room_id);
        let auth_key = self.pactium_epoch_auth_key()?;
        derive_pactium_blind_token(
            &auth_key,
            &ledger_id,
            self.epoch,
            state_root,
            payload_cid,
            nonce,
        )
    }

    /// Returns the derived epoch write-token HMAC key for station edge verification.
    #[must_use]
    pub const fn write_token_key(&self) -> &[u8; 32] {
        self.write_token_key.as_bytes()
    }

    fn from_raw_secret(
        room_id: [u8; 32],
        epoch: u64,
        tree_root_digest: [u8; 32],
        members: Vec<RoomMemberKey>,
        epoch_secret: [u8; 32],
    ) -> Result<Self, Error> {
        let mut context = Vec::with_capacity(32 + 8 + 32);
        context.extend_from_slice(&room_id);
        context.extend_from_slice(&epoch.to_be_bytes());
        context.extend_from_slice(&tree_root_digest);

        let mut dek_info = Vec::with_capacity(D_EPOCH_DEK_WRAP.len() + context.len());
        dek_info.extend_from_slice(D_EPOCH_DEK_WRAP);
        dek_info.extend_from_slice(&context);
        let mut dek_wrap_key = [0_u8; 32];
        RustCryptoProvider.hkdf_sha256(
            &tree_root_digest,
            &epoch_secret,
            &dek_info,
            &mut dek_wrap_key,
        )?;

        let mut write_info = Vec::with_capacity(D_EPOCH_WRITE_KEY.len() + context.len());
        write_info.extend_from_slice(D_EPOCH_WRITE_KEY);
        write_info.extend_from_slice(&context);
        let mut write_token_key = [0_u8; 32];
        RustCryptoProvider.hkdf_sha256(
            &tree_root_digest,
            &epoch_secret,
            &write_info,
            &mut write_token_key,
        )?;

        Ok(Self {
            room_id,
            epoch,
            tree_root_digest,
            members,
            epoch_root_secret: Secret32::new(epoch_secret),
            dek_wrap_key: Secret32::new(dek_wrap_key),
            write_token_key: Secret32::new(write_token_key),
        })
    }

    fn wrap_for_members(&self, seed: &[u8; 32]) -> Result<Vec<WrappedEpochKey>, Error> {
        let mut wrapped = Vec::with_capacity(self.members.len());
        for member in &self.members {
            let mut per_member = [0_u8; 76];
            let mut info = Vec::with_capacity(64);
            info.extend_from_slice(b"CORDINARY-V1/ROOM/WRAP-MATERIAL\0");
            info.extend_from_slice(&self.epoch.to_be_bytes());
            info.extend_from_slice(&member.endpoint_id);
            RustCryptoProvider.hkdf_sha256(&self.room_id, seed, &info, &mut per_member)?;

            let mut eph_x25519 = [0_u8; 32];
            eph_x25519.copy_from_slice(&per_member[0..32]);
            let mut kem_entropy = [0_u8; 32];
            kem_entropy.copy_from_slice(&per_member[32..64]);
            let mut nonce = [0_u8; 12];
            nonce.copy_from_slice(&per_member[64..76]);
            per_member.zeroize();

            let sender_x25519_public = RustCryptoProvider.x25519_public(&eph_x25519);
            let mut x25519_shared =
                RustCryptoProvider.x25519(&eph_x25519, &member.x25519_public)?;
            let (ml_kem_ciphertext, mut ml_kem_shared) = RustCryptoProvider
                .ml_kem_768_encapsulate(&member.ml_kem_768_public, &kem_entropy)?;
            eph_x25519.zeroize();
            kem_entropy.zeroize();

            let wrap_key = derive_hybrid_wrap_key(
                &x25519_shared,
                &ml_kem_shared,
                &self.room_id,
                self.epoch,
                &member.endpoint_id,
                D_EPOCH_WRAP_KEY,
            )?;
            x25519_shared.zeroize();
            ml_kem_shared.zeroize();

            let aad = epoch_wrap_aad(
                &self.room_id,
                self.epoch,
                &self.tree_root_digest,
                &member.endpoint_id,
            );
            let wrapped_epoch_secret = RustCryptoProvider.seal(
                wrap_key.as_bytes(),
                &nonce,
                &aad,
                self.epoch_root_secret.as_bytes(),
            )?;

            wrapped.push(WrappedEpochKey {
                recipient_endpoint: member.endpoint_id,
                sender_x25519_public,
                ml_kem_ciphertext,
                nonce,
                wrapped_epoch_secret,
            });
        }
        Ok(wrapped)
    }
}

/// Per-event independent Data Encryption Key (`D-03-92`).
///
/// Disclosing an [`EventDek`] grants read access to exactly ONE event without
/// leaking the room's epoch secret or any sibling event.
#[derive(Clone, Eq, PartialEq)]
pub struct EventDek(Secret32);

impl EventDek {
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for EventDek {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EventDek([REDACTED])")
    }
}

/// One E2EE blind-room event encrypted with an independent per-event `DEK`.
#[derive(Clone, Eq, PartialEq)]
pub struct SealedRoomEvent {
    pub room_id: [u8; 32],
    pub epoch: u64,
    pub event_id: [u8; 16],
    pub parent_hashes: Vec<[u8; 32]>,
    pub payload_cid: [u8; 32],
    pub dek_wrap_nonce: [u8; 12],
    pub wrapped_dek: Vec<u8>,
    pub content_nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for SealedRoomEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealedRoomEvent")
            .field("room_id", &encode_hex(&self.room_id))
            .field("epoch", &self.epoch)
            .field("event_id", &encode_hex(&self.event_id))
            .field("payload_cid", &encode_hex(&self.payload_cid))
            .field("ciphertext", &"[REDACTED]")
            .finish()
    }
}

impl SealedRoomEvent {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.parent_hashes.len() > MAX_ROOM_PARENTS
            || self.ciphertext.is_empty()
            || self.ciphertext.len() > MAX_ROOM_EVENT_BYTES
        {
            return Err(validation(ErrorCode::BoundExceeded));
        }
        let map = BTreeMap::from([
            (0, CborValue::Bytes(self.room_id.to_vec())),
            (1, CborValue::Unsigned(self.epoch)),
            (2, CborValue::Bytes(self.event_id.to_vec())),
            (
                3,
                CborValue::Array(
                    self.parent_hashes
                        .iter()
                        .map(|h| CborValue::Bytes(h.to_vec()))
                        .collect(),
                ),
            ),
            (4, CborValue::Bytes(self.payload_cid.to_vec())),
            (5, CborValue::Bytes(self.dek_wrap_nonce.to_vec())),
            (6, CborValue::Bytes(self.wrapped_dek.clone())),
            (7, CborValue::Bytes(self.content_nonce.to_vec())),
            (8, CborValue::Bytes(self.ciphertext.clone())),
        ]);
        encoding::encode_at(&CborValue::Map(map), &ROOM_WIRE_LIMITS)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let map = decode_map_with_limits(bytes, ROOM_WIRE_LIMITS)?;
        require_keys(&map, &[0, 1, 2, 3, 4, 5, 6, 7, 8])?;
        let parent_hashes = hash32_array(&map, 3, MAX_ROOM_PARENTS)?;
        let ciphertext = bytes_value(&map, 8)?;
        if ciphertext.is_empty() || ciphertext.len() > MAX_ROOM_EVENT_BYTES {
            return Err(validation(ErrorCode::BoundExceeded));
        }
        Ok(Self {
            room_id: fixed_bytes(&map, 0, 32)?,
            epoch: unsigned_value(&map, 1)?,
            event_id: fixed_bytes(&map, 2, 16)?,
            parent_hashes,
            payload_cid: fixed_bytes(&map, 4, 32)?,
            dek_wrap_nonce: fixed_bytes(&map, 5, 12)?,
            wrapped_dek: bytes_value(&map, 6)?,
            content_nonce: fixed_bytes(&map, 7, 12)?,
            ciphertext,
        })
    }
}

/// Hybrid post-quantum grant disclosing ONLY one event's `DEK` to a summoned
/// agent or external verifier without leaking the epoch key.
#[derive(Clone, Eq, PartialEq)]
pub struct EventDisclosureGrant {
    pub room_id: [u8; 32],
    pub epoch: u64,
    pub event_id: [u8; 16],
    pub payload_cid: [u8; 32],
    pub sender_x25519_public: [u8; 32],
    pub ml_kem_ciphertext: Vec<u8>,
    pub nonce: [u8; 12],
    pub wrapped_dek: Vec<u8>,
}

impl fmt::Debug for EventDisclosureGrant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EventDisclosureGrant")
            .field("event_id", &encode_hex(&self.event_id))
            .field("payload_cid", &encode_hex(&self.payload_cid))
            .field("wrapped_dek", &"[REDACTED]")
            .finish()
    }
}

/// Seals one blind-room event under a per-event independent `DEK` (`D-03-92`).
pub fn seal_room_event(
    epoch_state: &EpochTreeState,
    event_id: [u8; 16],
    parent_hashes: &[[u8; 32]],
    plaintext: &[u8],
    dek_entropy: &[u8; 32],
    dek_wrap_nonce: [u8; 12],
    content_nonce: [u8; 12],
) -> Result<SealedRoomEvent, Error> {
    if parent_hashes.len() > MAX_ROOM_PARENTS || plaintext.len() + 16 > MAX_ROOM_EVENT_BYTES {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    let mut canonical_parents = parent_hashes.to_vec();
    canonical_parents.sort_unstable();
    canonical_parents.dedup();
    let body_aad = event_body_aad(
        &epoch_state.room_id,
        epoch_state.epoch,
        &event_id,
        &canonical_parents,
    );
    let ciphertext = RustCryptoProvider.seal(dek_entropy, &content_nonce, &body_aad, plaintext)?;
    let payload_cid = RustCryptoProvider.sha256(&ciphertext);

    let wrap_aad = event_dek_aad(
        &epoch_state.room_id,
        epoch_state.epoch,
        &event_id,
        &payload_cid,
    );
    let wrapped_dek = RustCryptoProvider.seal(
        epoch_state.dek_wrap_key.as_bytes(),
        &dek_wrap_nonce,
        &wrap_aad,
        dek_entropy,
    )?;

    Ok(SealedRoomEvent {
        room_id: epoch_state.room_id,
        epoch: epoch_state.epoch,
        event_id,
        parent_hashes: canonical_parents,
        payload_cid,
        dek_wrap_nonce,
        wrapped_dek,
        content_nonce,
        ciphertext,
    })
}

/// Unwraps the per-event `DEK` of `sealed` using the room's active [`EpochTreeState`].
pub fn extract_event_dek(
    epoch_state: &EpochTreeState,
    sealed: &SealedRoomEvent,
) -> Result<EventDek, Error> {
    if sealed.room_id != epoch_state.room_id || sealed.epoch != epoch_state.epoch {
        return Err(Error::terminal(
            ErrorCode::AuthenticationFailed,
            Stage::Validation,
        ));
    }
    if RustCryptoProvider.sha256(&sealed.ciphertext) != sealed.payload_cid {
        return Err(validation(ErrorCode::DigestMismatch));
    }
    let wrap_aad = event_dek_aad(
        &sealed.room_id,
        sealed.epoch,
        &sealed.event_id,
        &sealed.payload_cid,
    );
    let mut dek_bytes = RustCryptoProvider.open(
        epoch_state.dek_wrap_key.as_bytes(),
        &sealed.dek_wrap_nonce,
        &wrap_aad,
        &sealed.wrapped_dek,
    )?;
    if dek_bytes.len() != 32 {
        dek_bytes.zeroize();
        return Err(Error::terminal(
            ErrorCode::AuthenticationFailed,
            Stage::Validation,
        ));
    }
    let mut dek = [0_u8; 32];
    dek.copy_from_slice(&dek_bytes);
    dek_bytes.zeroize();
    Ok(EventDek(Secret32::new(dek)))
}

/// Opens a [`SealedRoomEvent`] using the room's [`EpochTreeState`].
pub fn open_room_event(
    epoch_state: &EpochTreeState,
    sealed: &SealedRoomEvent,
) -> Result<Vec<u8>, Error> {
    let dek = extract_event_dek(epoch_state, sealed)?;
    open_room_event_with_dek(sealed, &dek)
}

/// Opens a [`SealedRoomEvent`] given only its single-event [`EventDek`].
pub fn open_room_event_with_dek(
    sealed: &SealedRoomEvent,
    dek: &EventDek,
) -> Result<Vec<u8>, Error> {
    if RustCryptoProvider.sha256(&sealed.ciphertext) != sealed.payload_cid {
        return Err(validation(ErrorCode::DigestMismatch));
    }
    let body_aad = event_body_aad(
        &sealed.room_id,
        sealed.epoch,
        &sealed.event_id,
        &sealed.parent_hashes,
    );
    RustCryptoProvider.open(
        dek.as_bytes(),
        &sealed.content_nonce,
        &body_aad,
        &sealed.ciphertext,
    )
}

/// Creates a hybrid post-quantum [`EventDisclosureGrant`] allowing a summoned
/// agent to decrypt ONLY `sealed` without receiving any epoch secret.
pub fn seal_disclosure_grant(
    epoch_state: &EpochTreeState,
    sealed: &SealedRoomEvent,
    recipient_x25519_public: &[u8; 32],
    recipient_ml_kem_public: &[u8],
    entropy: &[u8; 32],
) -> Result<EventDisclosureGrant, Error> {
    let dek = extract_event_dek(epoch_state, sealed)?;
    if recipient_ml_kem_public.len() != ML_KEM_768_PUBLIC_KEY_BYTES {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }

    let mut material = [0_u8; 76];
    let mut info = Vec::with_capacity(64);
    info.extend_from_slice(b"CORDINARY-V1/ROOM/DISCLOSURE-MAT\0");
    info.extend_from_slice(&sealed.event_id);
    info.extend_from_slice(&sealed.payload_cid);
    RustCryptoProvider.hkdf_sha256(&sealed.room_id, entropy, &info, &mut material)?;

    let mut eph_x25519 = [0_u8; 32];
    eph_x25519.copy_from_slice(&material[0..32]);
    let mut kem_entropy = [0_u8; 32];
    kem_entropy.copy_from_slice(&material[32..64]);
    let mut nonce = [0_u8; 12];
    nonce.copy_from_slice(&material[64..76]);
    material.zeroize();

    let sender_x25519_public = RustCryptoProvider.x25519_public(&eph_x25519);
    let mut x25519_shared = RustCryptoProvider.x25519(&eph_x25519, recipient_x25519_public)?;
    let (ml_kem_ciphertext, mut ml_kem_shared) =
        RustCryptoProvider.ml_kem_768_encapsulate(recipient_ml_kem_public, &kem_entropy)?;
    eph_x25519.zeroize();
    kem_entropy.zeroize();

    let wrap_key = derive_hybrid_wrap_key(
        &x25519_shared,
        &ml_kem_shared,
        &sealed.room_id,
        sealed.epoch,
        &sealed.payload_cid,
        D_DISCLOSURE_KEY,
    )?;
    x25519_shared.zeroize();
    ml_kem_shared.zeroize();

    let aad = disclosure_aad(
        &sealed.room_id,
        sealed.epoch,
        &sealed.event_id,
        &sealed.payload_cid,
    );
    let wrapped_dek = RustCryptoProvider.seal(wrap_key.as_bytes(), &nonce, &aad, dek.as_bytes())?;

    Ok(EventDisclosureGrant {
        room_id: sealed.room_id,
        epoch: sealed.epoch,
        event_id: sealed.event_id,
        payload_cid: sealed.payload_cid,
        sender_x25519_public,
        ml_kem_ciphertext,
        nonce,
        wrapped_dek,
    })
}

/// Decrypts a single [`SealedRoomEvent`] using a recipient-bound
/// [`EventDisclosureGrant`]. Fails closed if applied to any other event.
pub fn open_event_with_disclosure(
    sealed: &SealedRoomEvent,
    grant: &EventDisclosureGrant,
    recipient_x25519_secret: &[u8; 32],
    recipient_ml_kem_seed: &[u8; 64],
) -> Result<Vec<u8>, Error> {
    if grant.room_id != sealed.room_id
        || grant.epoch != sealed.epoch
        || grant.event_id != sealed.event_id
        || grant.payload_cid != sealed.payload_cid
    {
        return Err(Error::terminal(
            ErrorCode::AuthenticationFailed,
            Stage::Validation,
        ));
    }
    if grant.ml_kem_ciphertext.len() != ML_KEM_768_CIPHERTEXT_BYTES {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }

    let mut x25519_shared =
        RustCryptoProvider.x25519(recipient_x25519_secret, &grant.sender_x25519_public)?;
    let mut ml_kem_shared = RustCryptoProvider
        .ml_kem_768_decapsulate(recipient_ml_kem_seed, &grant.ml_kem_ciphertext)?;
    let wrap_key = derive_hybrid_wrap_key(
        &x25519_shared,
        &ml_kem_shared,
        &grant.room_id,
        grant.epoch,
        &grant.payload_cid,
        D_DISCLOSURE_KEY,
    )?;
    x25519_shared.zeroize();
    ml_kem_shared.zeroize();

    let aad = disclosure_aad(
        &grant.room_id,
        grant.epoch,
        &grant.event_id,
        &grant.payload_cid,
    );
    let mut dek_bytes =
        RustCryptoProvider.open(wrap_key.as_bytes(), &grant.nonce, &aad, &grant.wrapped_dek)?;
    if dek_bytes.len() != 32 {
        dek_bytes.zeroize();
        return Err(Error::terminal(
            ErrorCode::AuthenticationFailed,
            Stage::Validation,
        ));
    }
    let mut dek = [0_u8; 32];
    dek.copy_from_slice(&dek_bytes);
    dek_bytes.zeroize();

    open_room_event_with_dek(sealed, &EventDek(Secret32::new(dek)))
}

/// Encrypted compacted snapshot folding room / visual-component deltas into one
/// opaque ciphertext bound to `(prev_state_root, delta_merkle_root, next_state_root)`.
#[derive(Clone, Eq, PartialEq)]
pub struct SealedRoomSnapshot {
    pub room_id: [u8; 32],
    pub epoch: u64,
    pub snapshot_id: [u8; 16],
    pub prev_state_root: [u8; 32],
    pub delta_merkle_root: [u8; 32],
    pub next_state_root: [u8; 32],
    pub snapshot_cid: [u8; 32],
    pub folded_event_count: u64,
    pub dek_wrap_nonce: [u8; 12],
    pub wrapped_dek: Vec<u8>,
    pub content_nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for SealedRoomSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealedRoomSnapshot")
            .field("room_id", &encode_hex(&self.room_id))
            .field("epoch", &self.epoch)
            .field("next_state_root", &encode_hex(&self.next_state_root))
            .field("ciphertext", &"[REDACTED]")
            .finish()
    }
}

impl SealedRoomSnapshot {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.ciphertext.is_empty() || self.ciphertext.len() > MAX_ROOM_SNAPSHOT_BYTES {
            return Err(validation(ErrorCode::BoundExceeded));
        }
        let map = BTreeMap::from([
            (0, CborValue::Bytes(self.room_id.to_vec())),
            (1, CborValue::Unsigned(self.epoch)),
            (2, CborValue::Bytes(self.snapshot_id.to_vec())),
            (3, CborValue::Bytes(self.prev_state_root.to_vec())),
            (4, CborValue::Bytes(self.delta_merkle_root.to_vec())),
            (5, CborValue::Bytes(self.next_state_root.to_vec())),
            (6, CborValue::Bytes(self.snapshot_cid.to_vec())),
            (7, CborValue::Unsigned(self.folded_event_count)),
            (8, CborValue::Bytes(self.dek_wrap_nonce.to_vec())),
            (9, CborValue::Bytes(self.wrapped_dek.clone())),
            (10, CborValue::Bytes(self.content_nonce.to_vec())),
            (11, CborValue::Bytes(self.ciphertext.clone())),
        ]);
        encoding::encode_at(&CborValue::Map(map), &ROOM_WIRE_LIMITS)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let map = decode_map_with_limits(bytes, ROOM_WIRE_LIMITS)?;
        require_keys(&map, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])?;
        let ciphertext = bytes_value(&map, 11)?;
        if ciphertext.is_empty() || ciphertext.len() > MAX_ROOM_SNAPSHOT_BYTES {
            return Err(validation(ErrorCode::BoundExceeded));
        }
        Ok(Self {
            room_id: fixed_bytes(&map, 0, 32)?,
            epoch: unsigned_value(&map, 1)?,
            snapshot_id: fixed_bytes(&map, 2, 16)?,
            prev_state_root: fixed_bytes(&map, 3, 32)?,
            delta_merkle_root: fixed_bytes(&map, 4, 32)?,
            next_state_root: fixed_bytes(&map, 5, 32)?,
            snapshot_cid: fixed_bytes(&map, 6, 32)?,
            folded_event_count: unsigned_value(&map, 7)?,
            dek_wrap_nonce: fixed_bytes(&map, 8, 12)?,
            wrapped_dek: bytes_value(&map, 9)?,
            content_nonce: fixed_bytes(&map, 10, 12)?,
            ciphertext,
        })
    }
}

/// Seals a folded room snapshot with a fresh per-snapshot DEK and derives its
/// `(prev_state_root, delta_merkle_root, next_state_root)` commitment.
#[allow(clippy::too_many_arguments)]
pub fn seal_room_snapshot(
    epoch_state: &EpochTreeState,
    snapshot_id: [u8; 16],
    prev_state_root: [u8; 32],
    folded_event_cids: &[[u8; 32]],
    snapshot_plaintext: &[u8],
    dek_entropy: &[u8; 32],
    dek_wrap_nonce: [u8; 12],
    content_nonce: [u8; 12],
) -> Result<SealedRoomSnapshot, Error> {
    if snapshot_plaintext.len() + 16 > MAX_ROOM_SNAPSHOT_BYTES {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    let delta_merkle_root = compute_merkle_root(folded_event_cids);
    let body_aad = snapshot_body_aad(
        &epoch_state.room_id,
        epoch_state.epoch,
        &snapshot_id,
        &prev_state_root,
        &delta_merkle_root,
    );
    let ciphertext =
        RustCryptoProvider.seal(dek_entropy, &content_nonce, &body_aad, snapshot_plaintext)?;
    let snapshot_cid = RustCryptoProvider.sha256(&ciphertext);
    let next_state_root =
        compute_next_state_root(&prev_state_root, &delta_merkle_root, &snapshot_cid);

    let wrap_aad = snapshot_dek_aad(
        &epoch_state.room_id,
        epoch_state.epoch,
        &snapshot_id,
        &next_state_root,
    );
    let wrapped_dek = RustCryptoProvider.seal(
        epoch_state.dek_wrap_key.as_bytes(),
        &dek_wrap_nonce,
        &wrap_aad,
        dek_entropy,
    )?;

    Ok(SealedRoomSnapshot {
        room_id: epoch_state.room_id,
        epoch: epoch_state.epoch,
        snapshot_id,
        prev_state_root,
        delta_merkle_root,
        next_state_root,
        snapshot_cid,
        folded_event_count: folded_event_cids.len() as u64,
        dek_wrap_nonce,
        wrapped_dek,
        content_nonce,
        ciphertext,
    })
}

/// Opens and verifies a [`SealedRoomSnapshot`] against `epoch_state`.
pub fn open_room_snapshot(
    epoch_state: &EpochTreeState,
    snapshot: &SealedRoomSnapshot,
) -> Result<Vec<u8>, Error> {
    if snapshot.room_id != epoch_state.room_id || snapshot.epoch != epoch_state.epoch {
        return Err(Error::terminal(
            ErrorCode::AuthenticationFailed,
            Stage::Validation,
        ));
    }
    if RustCryptoProvider.sha256(&snapshot.ciphertext) != snapshot.snapshot_cid {
        return Err(validation(ErrorCode::DigestMismatch));
    }
    let expected_next = compute_next_state_root(
        &snapshot.prev_state_root,
        &snapshot.delta_merkle_root,
        &snapshot.snapshot_cid,
    );
    if expected_next != snapshot.next_state_root {
        return Err(validation(ErrorCode::DigestMismatch));
    }
    let wrap_aad = snapshot_dek_aad(
        &snapshot.room_id,
        snapshot.epoch,
        &snapshot.snapshot_id,
        &snapshot.next_state_root,
    );
    let mut dek_bytes = RustCryptoProvider.open(
        epoch_state.dek_wrap_key.as_bytes(),
        &snapshot.dek_wrap_nonce,
        &wrap_aad,
        &snapshot.wrapped_dek,
    )?;
    if dek_bytes.len() != 32 {
        dek_bytes.zeroize();
        return Err(Error::terminal(
            ErrorCode::AuthenticationFailed,
            Stage::Validation,
        ));
    }
    let mut dek = [0_u8; 32];
    dek.copy_from_slice(&dek_bytes);
    dek_bytes.zeroize();

    let body_aad = snapshot_body_aad(
        &snapshot.room_id,
        snapshot.epoch,
        &snapshot.snapshot_id,
        &snapshot.prev_state_root,
        &snapshot.delta_merkle_root,
    );
    let plaintext = RustCryptoProvider.open(
        &dek,
        &snapshot.content_nonce,
        &body_aad,
        &snapshot.ciphertext,
    );
    dek.zeroize();
    plaintext
}

/// Outcome codes for `cordinary.room.v1` `ROOM_RESULT` frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoomOutcome {
    Accepted,
    Rejected,
    Transient,
}

impl RoomOutcome {
    const fn as_u64(self) -> u64 {
        match self {
            Self::Accepted => 0,
            Self::Rejected => 1,
            Self::Transient => 2,
        }
    }

    const fn from_u64(v: u64) -> Result<Self, Error> {
        match v {
            0 => Ok(Self::Accepted),
            1 => Ok(Self::Rejected),
            2 => Ok(Self::Transient),
            _ => Err(validation(ErrorCode::UnknownField)),
        }
    }
}

/// Failure classes for `cordinary.room.v1` `ROOM_RESULT` frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoomFailureClass {
    InvalidRequest,
    InvalidBlindToken,
    EpochMismatch,
    ForkOrParentConflict,
    InvalidProof,
    PayloadTooLarge,
    InternalUnavailable,
}

impl RoomFailureClass {
    const fn as_u64(self) -> u64 {
        match self {
            Self::InvalidRequest => 0,
            Self::InvalidBlindToken => 1,
            Self::EpochMismatch => 2,
            Self::ForkOrParentConflict => 3,
            Self::InvalidProof => 4,
            Self::PayloadTooLarge => 5,
            Self::InternalUnavailable => 6,
        }
    }

    const fn from_u64(v: u64) -> Result<Self, Error> {
        match v {
            0 => Ok(Self::InvalidRequest),
            1 => Ok(Self::InvalidBlindToken),
            2 => Ok(Self::EpochMismatch),
            3 => Ok(Self::ForkOrParentConflict),
            4 => Ok(Self::InvalidProof),
            5 => Ok(Self::PayloadTooLarge),
            6 => Ok(Self::InternalUnavailable),
            _ => Err(validation(ErrorCode::UnknownField)),
        }
    }
}

/// Client-to-station deterministic-CBOR frames for `cordinary.room.v1`.
#[derive(Clone, Eq, PartialEq)]
pub enum RoomClientFrame {
    Hello {
        room_id: [u8; 32],
        epoch: u64,
        state_root: [u8; 32],
        blind_token: [u8; 32],
    },
    Append {
        request_id: u32,
        epoch: u64,
        blind_token: [u8; 32],
        parent_hashes: Vec<[u8; 32]>,
        payload_cid: [u8; 32],
        encrypted_event: Vec<u8>,
        pactium_envelope_json: Option<Vec<u8>>,
    },
    SyncReq {
        request_id: u32,
        known_heads: Vec<[u8; 32]>,
        from_epoch: u64,
        limit: u32,
    },
    SnapshotCommit {
        request_id: u32,
        epoch: u64,
        blind_token: [u8; 32],
        prev_state_root: [u8; 32],
        delta_merkle_root: [u8; 32],
        next_state_root: [u8; 32],
        snapshot_cid: [u8; 32],
        encrypted_snapshot: Vec<u8>,
        pactium_proof_json: Vec<u8>,
    },
    Ack {
        delivery_sequence: u64,
    },
}

impl fmt::Debug for RoomClientFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RoomClientFrame([REDACTED])")
    }
}

/// Station-to-client deterministic-CBOR frames for `cordinary.room.v1`.
#[derive(Clone, Eq, PartialEq)]
pub enum RoomStationFrame {
    Ready {
        room_id: [u8; 32],
        epoch: u64,
        head_hashes: Vec<[u8; 32]>,
        state_root: [u8; 32],
    },
    Result {
        request_id: u32,
        outcome: RoomOutcome,
        event_hash: Option<[u8; 32]>,
        state_root: Option<[u8; 32]>,
        failure_class: Option<RoomFailureClass>,
        retry_after_ms: Option<u32>,
        delivery_sequence: Option<u64>,
    },
    Event {
        delivery_sequence: u64,
        event_hash: [u8; 32],
        epoch: u64,
        parent_hashes: Vec<[u8; 32]>,
        payload_cid: [u8; 32],
        encrypted_event: Vec<u8>,
        state_root: [u8; 32],
        pactium_envelope_json: Option<Vec<u8>>,
    },
    Snapshot {
        epoch: u64,
        prev_state_root: [u8; 32],
        delta_merkle_root: [u8; 32],
        next_state_root: [u8; 32],
        snapshot_cid: [u8; 32],
        encrypted_snapshot: Vec<u8>,
        pactium_proof_json: Vec<u8>,
    },
    SyncDone {
        request_id: u32,
        head_hashes: Vec<[u8; 32]>,
        state_root: [u8; 32],
        has_more: bool,
    },
}

impl fmt::Debug for RoomStationFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RoomStationFrame([REDACTED])")
    }
}

impl RoomClientFrame {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut map = BTreeMap::new();
        match self {
            Self::Hello {
                room_id,
                epoch,
                state_root,
                blind_token,
            } => {
                map.insert(0, CborValue::Unsigned(ROOM_FRAME_HELLO));
                map.insert(1, CborValue::Bytes(room_id.to_vec()));
                map.insert(2, CborValue::Unsigned(*epoch));
                map.insert(3, CborValue::Bytes(state_root.to_vec()));
                map.insert(4, CborValue::Bytes(blind_token.to_vec()));
            }
            Self::Append {
                request_id,
                epoch,
                blind_token,
                parent_hashes,
                payload_cid,
                encrypted_event,
                pactium_envelope_json,
            } => {
                if parent_hashes.len() > MAX_ROOM_PARENTS
                    || encrypted_event.is_empty()
                    || encrypted_event.len() > MAX_ROOM_EVENT_BYTES
                {
                    return Err(validation(ErrorCode::BoundExceeded));
                }
                map.insert(0, CborValue::Unsigned(ROOM_FRAME_APPEND));
                map.insert(1, CborValue::Unsigned(u64::from(*request_id)));
                map.insert(2, CborValue::Unsigned(*epoch));
                map.insert(3, CborValue::Bytes(blind_token.to_vec()));
                map.insert(
                    4,
                    CborValue::Array(
                        parent_hashes
                            .iter()
                            .map(|h| CborValue::Bytes(h.to_vec()))
                            .collect(),
                    ),
                );
                map.insert(5, CborValue::Bytes(payload_cid.to_vec()));
                map.insert(6, CborValue::Bytes(encrypted_event.clone()));
                if let Some(env) = pactium_envelope_json {
                    if env.is_empty() || env.len() > MAX_ROOM_ENVELOPE_BYTES {
                        return Err(validation(ErrorCode::BoundExceeded));
                    }
                    map.insert(7, CborValue::Bytes(env.clone()));
                }
            }
            Self::SyncReq {
                request_id,
                known_heads,
                from_epoch,
                limit,
            } => {
                if known_heads.len() > MAX_ROOM_PARENTS {
                    return Err(validation(ErrorCode::BoundExceeded));
                }
                map.insert(0, CborValue::Unsigned(ROOM_FRAME_SYNC_REQ));
                map.insert(1, CborValue::Unsigned(u64::from(*request_id)));
                map.insert(
                    2,
                    CborValue::Array(
                        known_heads
                            .iter()
                            .map(|h| CborValue::Bytes(h.to_vec()))
                            .collect(),
                    ),
                );
                map.insert(3, CborValue::Unsigned(*from_epoch));
                map.insert(4, CborValue::Unsigned(u64::from(*limit)));
            }
            Self::SnapshotCommit {
                request_id,
                epoch,
                blind_token,
                prev_state_root,
                delta_merkle_root,
                next_state_root,
                snapshot_cid,
                encrypted_snapshot,
                pactium_proof_json,
            } => {
                if encrypted_snapshot.is_empty()
                    || encrypted_snapshot.len() > MAX_ROOM_SNAPSHOT_BYTES
                    || pactium_proof_json.is_empty()
                    || pactium_proof_json.len() > MAX_ROOM_ENVELOPE_BYTES
                {
                    return Err(validation(ErrorCode::BoundExceeded));
                }
                map.insert(0, CborValue::Unsigned(ROOM_FRAME_SNAPSHOT_COMMIT));
                map.insert(1, CborValue::Unsigned(u64::from(*request_id)));
                map.insert(2, CborValue::Unsigned(*epoch));
                map.insert(3, CborValue::Bytes(blind_token.to_vec()));
                map.insert(4, CborValue::Bytes(prev_state_root.to_vec()));
                map.insert(5, CborValue::Bytes(delta_merkle_root.to_vec()));
                map.insert(6, CborValue::Bytes(next_state_root.to_vec()));
                map.insert(7, CborValue::Bytes(snapshot_cid.to_vec()));
                map.insert(8, CborValue::Bytes(encrypted_snapshot.clone()));
                map.insert(9, CborValue::Bytes(pactium_proof_json.clone()));
            }
            Self::Ack { delivery_sequence } => {
                map.insert(0, CborValue::Unsigned(ROOM_FRAME_ACK));
                map.insert(1, CborValue::Unsigned(*delivery_sequence));
            }
        }
        encoding::encode_at(&CborValue::Map(map), &ROOM_WIRE_LIMITS)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let map = decode_map_with_limits(bytes, ROOM_WIRE_LIMITS)?;
        match unsigned_value(&map, 0)? {
            ROOM_FRAME_HELLO => {
                require_keys(&map, &[0, 1, 2, 3, 4])?;
                Ok(Self::Hello {
                    room_id: fixed_bytes(&map, 1, 32)?,
                    epoch: unsigned_value(&map, 2)?,
                    state_root: fixed_bytes(&map, 3, 32)?,
                    blind_token: fixed_bytes(&map, 4, 32)?,
                })
            }
            ROOM_FRAME_APPEND => {
                require_allowed_keys(&map, &[0, 1, 2, 3, 4, 5, 6, 7])?;
                let request_id = bounded_unsigned(&map, 1, MAX_ROOM_REQUEST_ID)? as u32;
                let encrypted_event = bytes_value(&map, 6)?;
                if encrypted_event.is_empty() || encrypted_event.len() > MAX_ROOM_EVENT_BYTES {
                    return Err(validation(ErrorCode::BoundExceeded));
                }
                let pactium_envelope_json = if map.contains_key(&7) {
                    let env = bytes_value(&map, 7)?;
                    if env.is_empty() || env.len() > MAX_ROOM_ENVELOPE_BYTES {
                        return Err(validation(ErrorCode::BoundExceeded));
                    }
                    Some(env)
                } else {
                    None
                };
                Ok(Self::Append {
                    request_id,
                    epoch: unsigned_value(&map, 2)?,
                    blind_token: fixed_bytes(&map, 3, 32)?,
                    parent_hashes: hash32_array(&map, 4, MAX_ROOM_PARENTS)?,
                    payload_cid: fixed_bytes(&map, 5, 32)?,
                    encrypted_event,
                    pactium_envelope_json,
                })
            }
            ROOM_FRAME_SYNC_REQ => {
                require_keys(&map, &[0, 1, 2, 3, 4])?;
                Ok(Self::SyncReq {
                    request_id: bounded_unsigned(&map, 1, MAX_ROOM_REQUEST_ID)? as u32,
                    known_heads: hash32_array(&map, 2, MAX_ROOM_PARENTS)?,
                    from_epoch: unsigned_value(&map, 3)?,
                    limit: bounded_unsigned(&map, 4, MAX_ROOM_REQUEST_ID)? as u32,
                })
            }
            ROOM_FRAME_SNAPSHOT_COMMIT => {
                require_keys(&map, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9])?;
                let encrypted_snapshot = bytes_value(&map, 8)?;
                let pactium_proof_json = bytes_value(&map, 9)?;
                if encrypted_snapshot.is_empty()
                    || encrypted_snapshot.len() > MAX_ROOM_SNAPSHOT_BYTES
                    || pactium_proof_json.is_empty()
                    || pactium_proof_json.len() > MAX_ROOM_ENVELOPE_BYTES
                {
                    return Err(validation(ErrorCode::BoundExceeded));
                }
                Ok(Self::SnapshotCommit {
                    request_id: bounded_unsigned(&map, 1, MAX_ROOM_REQUEST_ID)? as u32,
                    epoch: unsigned_value(&map, 2)?,
                    blind_token: fixed_bytes(&map, 3, 32)?,
                    prev_state_root: fixed_bytes(&map, 4, 32)?,
                    delta_merkle_root: fixed_bytes(&map, 5, 32)?,
                    next_state_root: fixed_bytes(&map, 6, 32)?,
                    snapshot_cid: fixed_bytes(&map, 7, 32)?,
                    encrypted_snapshot,
                    pactium_proof_json,
                })
            }
            ROOM_FRAME_ACK => {
                require_keys(&map, &[0, 1])?;
                Ok(Self::Ack {
                    delivery_sequence: unsigned_value(&map, 1)?,
                })
            }
            _ => Err(validation(ErrorCode::UnknownField)),
        }
    }
}

impl RoomStationFrame {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut map = BTreeMap::new();
        match self {
            Self::Ready {
                room_id,
                epoch,
                head_hashes,
                state_root,
            } => {
                if head_hashes.len() > MAX_ROOM_PARENTS {
                    return Err(validation(ErrorCode::BoundExceeded));
                }
                map.insert(0, CborValue::Unsigned(ROOM_FRAME_READY));
                map.insert(1, CborValue::Bytes(room_id.to_vec()));
                map.insert(2, CborValue::Unsigned(*epoch));
                map.insert(
                    3,
                    CborValue::Array(
                        head_hashes
                            .iter()
                            .map(|h| CborValue::Bytes(h.to_vec()))
                            .collect(),
                    ),
                );
                map.insert(4, CborValue::Bytes(state_root.to_vec()));
            }
            Self::Result {
                request_id,
                outcome,
                event_hash,
                state_root,
                failure_class,
                retry_after_ms,
                delivery_sequence,
            } => {
                map.insert(0, CborValue::Unsigned(ROOM_FRAME_RESULT));
                map.insert(1, CborValue::Unsigned(u64::from(*request_id)));
                map.insert(2, CborValue::Unsigned(outcome.as_u64()));
                if let Some(h) = event_hash {
                    map.insert(3, CborValue::Bytes(h.to_vec()));
                }
                if let Some(r) = state_root {
                    map.insert(4, CborValue::Bytes(r.to_vec()));
                }
                if let Some(f) = failure_class {
                    map.insert(5, CborValue::Unsigned(f.as_u64()));
                }
                if let Some(ms) = retry_after_ms {
                    map.insert(6, CborValue::Unsigned(u64::from(*ms)));
                }
                if let Some(seq) = delivery_sequence {
                    map.insert(7, CborValue::Unsigned(*seq));
                }
            }
            Self::Event {
                delivery_sequence,
                event_hash,
                epoch,
                parent_hashes,
                payload_cid,
                encrypted_event,
                state_root,
                pactium_envelope_json,
            } => {
                if parent_hashes.len() > MAX_ROOM_PARENTS
                    || encrypted_event.is_empty()
                    || encrypted_event.len() > MAX_ROOM_EVENT_BYTES
                {
                    return Err(validation(ErrorCode::BoundExceeded));
                }
                map.insert(0, CborValue::Unsigned(ROOM_FRAME_EVENT));
                map.insert(1, CborValue::Unsigned(*delivery_sequence));
                map.insert(2, CborValue::Bytes(event_hash.to_vec()));
                map.insert(3, CborValue::Unsigned(*epoch));
                map.insert(
                    4,
                    CborValue::Array(
                        parent_hashes
                            .iter()
                            .map(|h| CborValue::Bytes(h.to_vec()))
                            .collect(),
                    ),
                );
                map.insert(5, CborValue::Bytes(payload_cid.to_vec()));
                map.insert(6, CborValue::Bytes(encrypted_event.clone()));
                map.insert(7, CborValue::Bytes(state_root.to_vec()));
                if let Some(env) = pactium_envelope_json {
                    if env.is_empty() || env.len() > MAX_ROOM_ENVELOPE_BYTES {
                        return Err(validation(ErrorCode::BoundExceeded));
                    }
                    map.insert(8, CborValue::Bytes(env.clone()));
                }
            }
            Self::Snapshot {
                epoch,
                prev_state_root,
                delta_merkle_root,
                next_state_root,
                snapshot_cid,
                encrypted_snapshot,
                pactium_proof_json,
            } => {
                if encrypted_snapshot.is_empty()
                    || encrypted_snapshot.len() > MAX_ROOM_SNAPSHOT_BYTES
                    || pactium_proof_json.is_empty()
                    || pactium_proof_json.len() > MAX_ROOM_ENVELOPE_BYTES
                {
                    return Err(validation(ErrorCode::BoundExceeded));
                }
                map.insert(0, CborValue::Unsigned(ROOM_FRAME_SNAPSHOT));
                map.insert(1, CborValue::Unsigned(*epoch));
                map.insert(2, CborValue::Bytes(prev_state_root.to_vec()));
                map.insert(3, CborValue::Bytes(delta_merkle_root.to_vec()));
                map.insert(4, CborValue::Bytes(next_state_root.to_vec()));
                map.insert(5, CborValue::Bytes(snapshot_cid.to_vec()));
                map.insert(6, CborValue::Bytes(encrypted_snapshot.clone()));
                map.insert(7, CborValue::Bytes(pactium_proof_json.clone()));
            }
            Self::SyncDone {
                request_id,
                head_hashes,
                state_root,
                has_more,
            } => {
                if head_hashes.len() > MAX_ROOM_PARENTS {
                    return Err(validation(ErrorCode::BoundExceeded));
                }
                map.insert(0, CborValue::Unsigned(ROOM_FRAME_SYNC_DONE));
                map.insert(1, CborValue::Unsigned(u64::from(*request_id)));
                map.insert(
                    2,
                    CborValue::Array(
                        head_hashes
                            .iter()
                            .map(|h| CborValue::Bytes(h.to_vec()))
                            .collect(),
                    ),
                );
                map.insert(3, CborValue::Bytes(state_root.to_vec()));
                map.insert(4, CborValue::Unsigned(u64::from(*has_more)));
            }
        }
        encoding::encode_at(&CborValue::Map(map), &ROOM_WIRE_LIMITS)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let map = decode_map_with_limits(bytes, ROOM_WIRE_LIMITS)?;
        match unsigned_value(&map, 0)? {
            ROOM_FRAME_READY => {
                require_keys(&map, &[0, 1, 2, 3, 4])?;
                Ok(Self::Ready {
                    room_id: fixed_bytes(&map, 1, 32)?,
                    epoch: unsigned_value(&map, 2)?,
                    head_hashes: hash32_array(&map, 3, MAX_ROOM_PARENTS)?,
                    state_root: fixed_bytes(&map, 4, 32)?,
                })
            }
            ROOM_FRAME_RESULT => {
                require_allowed_keys(&map, &[0, 1, 2, 3, 4, 5, 6, 7])?;
                let request_id = bounded_unsigned(&map, 1, MAX_ROOM_REQUEST_ID)? as u32;
                let outcome = RoomOutcome::from_u64(unsigned_value(&map, 2)?)?;
                let event_hash = if map.contains_key(&3) {
                    Some(fixed_bytes(&map, 3, 32)?)
                } else {
                    None
                };
                let state_root = if map.contains_key(&4) {
                    Some(fixed_bytes(&map, 4, 32)?)
                } else {
                    None
                };
                let failure_class = if map.contains_key(&5) {
                    Some(RoomFailureClass::from_u64(unsigned_value(&map, 5)?)?)
                } else {
                    None
                };
                let retry_after_ms = if map.contains_key(&6) {
                    Some(bounded_unsigned(&map, 6, MAX_ROOM_RETRY_AFTER_MS)? as u32)
                } else {
                    None
                };
                let delivery_sequence = if map.contains_key(&7) {
                    Some(unsigned_value(&map, 7)?)
                } else {
                    None
                };
                Ok(Self::Result {
                    request_id,
                    outcome,
                    event_hash,
                    state_root,
                    failure_class,
                    retry_after_ms,
                    delivery_sequence,
                })
            }
            ROOM_FRAME_EVENT => {
                require_allowed_keys(&map, &[0, 1, 2, 3, 4, 5, 6, 7, 8])?;
                let encrypted_event = bytes_value(&map, 6)?;
                if encrypted_event.is_empty() || encrypted_event.len() > MAX_ROOM_EVENT_BYTES {
                    return Err(validation(ErrorCode::BoundExceeded));
                }
                let pactium_envelope_json = if map.contains_key(&8) {
                    let env = bytes_value(&map, 8)?;
                    if env.is_empty() || env.len() > MAX_ROOM_ENVELOPE_BYTES {
                        return Err(validation(ErrorCode::BoundExceeded));
                    }
                    Some(env)
                } else {
                    None
                };
                Ok(Self::Event {
                    delivery_sequence: unsigned_value(&map, 1)?,
                    event_hash: fixed_bytes(&map, 2, 32)?,
                    epoch: unsigned_value(&map, 3)?,
                    parent_hashes: hash32_array(&map, 4, MAX_ROOM_PARENTS)?,
                    payload_cid: fixed_bytes(&map, 5, 32)?,
                    encrypted_event,
                    state_root: fixed_bytes(&map, 7, 32)?,
                    pactium_envelope_json,
                })
            }
            ROOM_FRAME_SNAPSHOT => {
                require_keys(&map, &[0, 1, 2, 3, 4, 5, 6, 7])?;
                let encrypted_snapshot = bytes_value(&map, 6)?;
                let pactium_proof_json = bytes_value(&map, 7)?;
                if encrypted_snapshot.is_empty()
                    || encrypted_snapshot.len() > MAX_ROOM_SNAPSHOT_BYTES
                    || pactium_proof_json.is_empty()
                    || pactium_proof_json.len() > MAX_ROOM_ENVELOPE_BYTES
                {
                    return Err(validation(ErrorCode::BoundExceeded));
                }
                Ok(Self::Snapshot {
                    epoch: unsigned_value(&map, 1)?,
                    prev_state_root: fixed_bytes(&map, 2, 32)?,
                    delta_merkle_root: fixed_bytes(&map, 3, 32)?,
                    next_state_root: fixed_bytes(&map, 4, 32)?,
                    snapshot_cid: fixed_bytes(&map, 5, 32)?,
                    encrypted_snapshot,
                    pactium_proof_json,
                })
            }
            ROOM_FRAME_SYNC_DONE => {
                require_allowed_keys(&map, &[0, 1, 2, 3, 4])?;
                let has_more = if map.contains_key(&4) {
                    bounded_unsigned(&map, 4, 1)? == 1
                } else {
                    false
                };
                Ok(Self::SyncDone {
                    request_id: bounded_unsigned(&map, 1, MAX_ROOM_REQUEST_ID)? as u32,
                    head_hashes: hash32_array(&map, 2, MAX_ROOM_PARENTS)?,
                    state_root: fixed_bytes(&map, 3, 32)?,
                    has_more,
                })
            }
            _ => Err(validation(ErrorCode::UnknownField)),
        }
    }
}

fn validate_and_sort_members(members: &mut [RoomMemberKey]) -> Result<(), Error> {
    if members.is_empty() || members.len() > MAX_ROOM_MEMBERS {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    for member in members.iter() {
        member.validate()?;
    }
    members.sort_by_key(|m| m.endpoint_id);
    if members
        .windows(2)
        .any(|pair| pair[0].endpoint_id == pair[1].endpoint_id)
    {
        return Err(validation(ErrorCode::InvalidTransition));
    }
    if !members.iter().any(|m| m.role == MemberRole::StateAuthority) {
        return Err(validation(ErrorCode::InvalidTransition));
    }
    Ok(())
}

fn compute_epoch_tree_root(sorted_members: &[RoomMemberKey]) -> [u8; 32] {
    let leaves: Vec<[u8; 32]> = sorted_members
        .iter()
        .map(RoomMemberKey::leaf_digest)
        .collect();
    compute_merkle_root(&leaves)
}

fn derive_hybrid_wrap_key(
    x25519_shared: &[u8; 32],
    ml_kem_shared: &[u8; 32],
    room_id: &[u8; 32],
    epoch: u64,
    binding: &[u8; 32],
    domain: &[u8],
) -> Result<Secret32, Error> {
    let mut ikm = [0_u8; 64];
    ikm[..32].copy_from_slice(x25519_shared);
    ikm[32..].copy_from_slice(ml_kem_shared);
    let mut info = Vec::with_capacity(domain.len() + 32 + 8 + 32);
    info.extend_from_slice(domain);
    info.extend_from_slice(room_id);
    info.extend_from_slice(&epoch.to_be_bytes());
    info.extend_from_slice(binding);
    let mut out = [0_u8; 32];
    RustCryptoProvider.hkdf_sha256(room_id, &ikm, &info, &mut out)?;
    ikm.zeroize();
    Ok(Secret32::new(out))
}

fn epoch_wrap_aad(
    room_id: &[u8; 32],
    epoch: u64,
    tree_root: &[u8; 32],
    recipient: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(D_EPOCH_WRAP_AAD.len() + 32 + 8 + 32 + 32);
    aad.extend_from_slice(D_EPOCH_WRAP_AAD);
    aad.extend_from_slice(room_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(tree_root);
    aad.extend_from_slice(recipient);
    aad
}

fn event_dek_aad(
    room_id: &[u8; 32],
    epoch: u64,
    event_id: &[u8; 16],
    payload_cid: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(D_EVENT_DEK_AAD.len() + 32 + 8 + 16 + 32);
    aad.extend_from_slice(D_EVENT_DEK_AAD);
    aad.extend_from_slice(room_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(event_id);
    aad.extend_from_slice(payload_cid);
    aad
}

fn event_body_aad(
    room_id: &[u8; 32],
    epoch: u64,
    event_id: &[u8; 16],
    parent_hashes: &[[u8; 32]],
) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(D_EVENT_BODY_AAD.len() + 32 + 8 + 16 + 4 + parent_hashes.len() * 32);
    aad.extend_from_slice(D_EVENT_BODY_AAD);
    aad.extend_from_slice(room_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(event_id);
    aad.extend_from_slice(&(parent_hashes.len() as u32).to_be_bytes());
    for parent in parent_hashes {
        aad.extend_from_slice(parent);
    }
    aad
}

fn disclosure_aad(
    room_id: &[u8; 32],
    epoch: u64,
    event_id: &[u8; 16],
    payload_cid: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(D_DISCLOSURE_AAD.len() + 32 + 8 + 16 + 32);
    aad.extend_from_slice(D_DISCLOSURE_AAD);
    aad.extend_from_slice(room_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(event_id);
    aad.extend_from_slice(payload_cid);
    aad
}

fn snapshot_dek_aad(
    room_id: &[u8; 32],
    epoch: u64,
    snapshot_id: &[u8; 16],
    next_state_root: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(D_SNAPSHOT_DEK_AAD.len() + 32 + 8 + 16 + 32);
    aad.extend_from_slice(D_SNAPSHOT_DEK_AAD);
    aad.extend_from_slice(room_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(snapshot_id);
    aad.extend_from_slice(next_state_root);
    aad
}

fn snapshot_body_aad(
    room_id: &[u8; 32],
    epoch: u64,
    snapshot_id: &[u8; 16],
    prev_state_root: &[u8; 32],
    delta_merkle_root: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(D_SNAPSHOT_BODY_AAD.len() + 32 + 8 + 16 + 32 + 32);
    aad.extend_from_slice(D_SNAPSHOT_BODY_AAD);
    aad.extend_from_slice(room_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(snapshot_id);
    aad.extend_from_slice(prev_state_root);
    aad.extend_from_slice(delta_merkle_root);
    aad
}

fn decode_map_with_limits(bytes: &[u8], limits: Limits) -> Result<BTreeMap<u64, CborValue>, Error> {
    match encoding::decode_at(bytes, &limits)? {
        CborValue::Map(map) => Ok(map),
        _ => Err(validation(ErrorCode::InvalidRepresentation)),
    }
}

fn require_keys(map: &BTreeMap<u64, CborValue>, keys: &[u64]) -> Result<(), Error> {
    if map.len() != keys.len() || !keys.iter().all(|k| map.contains_key(k)) {
        return Err(validation(ErrorCode::UnknownField));
    }
    Ok(())
}

fn require_allowed_keys(map: &BTreeMap<u64, CborValue>, allowed: &[u64]) -> Result<(), Error> {
    if !map.keys().all(|k| allowed.contains(k)) {
        return Err(validation(ErrorCode::UnknownField));
    }
    Ok(())
}

fn unsigned_value(map: &BTreeMap<u64, CborValue>, key: u64) -> Result<u64, Error> {
    match map.get(&key) {
        Some(CborValue::Unsigned(v)) => Ok(*v),
        _ => Err(validation(ErrorCode::InvalidRepresentation)),
    }
}

fn bounded_unsigned(map: &BTreeMap<u64, CborValue>, key: u64, max: u64) -> Result<u64, Error> {
    let v = unsigned_value(map, key)?;
    if v > max {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    Ok(v)
}

fn bytes_value(map: &BTreeMap<u64, CborValue>, key: u64) -> Result<Vec<u8>, Error> {
    match map.get(&key) {
        Some(CborValue::Bytes(v)) => Ok(v.clone()),
        _ => Err(validation(ErrorCode::InvalidRepresentation)),
    }
}

fn fixed_bytes<const N: usize>(
    map: &BTreeMap<u64, CborValue>,
    key: u64,
    expected: usize,
) -> Result<[u8; N], Error> {
    let bytes = bytes_value(map, key)?;
    if bytes.len() != expected {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    bytes
        .try_into()
        .map_err(|_| validation(ErrorCode::InvalidRepresentation))
}

fn hash32_array(
    map: &BTreeMap<u64, CborValue>,
    key: u64,
    max_items: usize,
) -> Result<Vec<[u8; 32]>, Error> {
    let Some(CborValue::Array(items)) = map.get(&key) else {
        return Err(validation(ErrorCode::InvalidRepresentation));
    };
    if items.len() > max_items {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let CborValue::Bytes(raw) = item else {
            return Err(validation(ErrorCode::InvalidRepresentation));
        };
        let fixed: [u8; 32] = raw
            .clone()
            .try_into()
            .map_err(|_| validation(ErrorCode::BoundExceeded))?;
        out.push(fixed);
    }
    Ok(out)
}

const fn validation(code: ErrorCode) -> Error {
    Error::terminal(code, Stage::Validation)
}
