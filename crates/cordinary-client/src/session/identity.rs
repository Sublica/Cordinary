//! A locally minted identity: two custody-held signing keys and their public
//! descriptor.
//!
//! [`LocalIdentity`] is the standalone deployment's caller-owned identity. It
//! mints an Ed25519 and an ML-DSA-65 signing key inside [`FileCustody`], keeps
//! only their custody tokens, and derives a stable [`IdentityPublic`]. The
//! persisted form is `identity.json`: public material plus the opaque custody
//! tokens that re-resolve the private keys — never the private keys
//! themselves.
//!
//! `state_digest` and the two `key_id`s are caller-owned labels. This
//! derivation binds them deterministically to the key material, which keeps a
//! standalone responder's identity stable across restarts. A consumer that
//! derives digests from its own authority state passes the same
//! `IdentityPublic` shape in.

use std::fs;
use std::io;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

use cordinary::endpoint::{IdentityPublic, IdentitySigningHandles};
use cordinary::provider::{Provider, fixed_sha256};
use cordinary::state::SecretHandle;
use serde::{Deserialize, Serialize};

use crate::ports::{CustodyPurpose, KeyCustody, PortFailure};
use crate::providers::{CustodyRefusal, FileCustody};

/// Why an identity could not be minted.
#[derive(Debug)]
pub enum MintRefusal {
    /// Custody refused to hold the fresh secrets.
    Custody(CustodyRefusal),
    /// A public key could not be read back for the descriptor.
    Readback(PortFailure),
}

impl std::fmt::Display for MintRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Custody(refusal) => refusal.fmt(formatter),
            Self::Readback(failure) => write!(formatter, "custody readback failed: {failure}"),
        }
    }
}

impl std::error::Error for MintRefusal {}

/// What this process proves ownership of during a handshake.
#[derive(Clone)]
pub struct LocalIdentity {
    public: IdentityPublic,
    ed25519: u128,
    ml_dsa_65: u128,
}

impl Drop for LocalIdentity {
    fn drop(&mut self) {
        self.ed25519.zeroize();
        self.ml_dsa_65.zeroize();
    }
}

impl std::fmt::Debug for LocalIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LocalIdentity")
            .field("public", &self.public)
            .field("ed25519", &"[REDACTED]")
            .field("ml_dsa_65", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl LocalIdentity {
    /// Mints a fresh identity inside `custody`.
    ///
    /// Both signing keys enter custody adopted. The returned value holds only
    /// public material and the two custody tokens; the private keys never
    /// leave the custody backend.
    ///
    /// # Errors
    ///
    /// Returns `MintRefusal::Custody` when key generation fails and
    /// `MintRefusal::Readback` when a fresh public key cannot be read back.
    pub fn mint<P: Provider>(custody: &mut FileCustody<P>) -> Result<Self, MintRefusal> {
        let ed25519 = custody
            .adopt(CustodyPurpose::Ed25519Signing)
            .map_err(MintRefusal::Custody)?;
        let ml_dsa_65 = custody
            .adopt(CustodyPurpose::MlDsa65Signing)
            .map_err(MintRefusal::Custody)?;
        let ed25519_public = custody
            .ed25519_public(ed25519)
            .map_err(MintRefusal::Readback)?;
        let ml_dsa_65_public = custody
            .ml_dsa_65_public(ml_dsa_65)
            .map_err(MintRefusal::Readback)?;
        let ed25519_key_id = key_id(b"ed25519", &ed25519_public);
        let ml_dsa_65_key_id = key_id(b"ml-dsa-65", &ml_dsa_65_public);
        let state_digest = state_digest(
            ed25519_key_id,
            ml_dsa_65_key_id,
            &ed25519_public,
            &ml_dsa_65_public,
        );
        Ok(Self {
            public: IdentityPublic {
                state_digest,
                ed25519_key_id,
                ed25519_public,
                ml_dsa_65_key_id,
                ml_dsa_65_public,
            },
            ed25519: ed25519.custody_token(),
            ml_dsa_65: ml_dsa_65.custody_token(),
        })
    }

    /// The public descriptor presented to peers.
    #[must_use]
    pub const fn public(&self) -> &IdentityPublic {
        &self.public
    }

    /// The custody handles the SDK uses when this identity must sign.
    #[must_use]
    pub fn signing_handles(&self) -> IdentitySigningHandles {
        IdentitySigningHandles {
            ed25519: SecretHandle::from_custody_token(self.ed25519),
            ml_dsa_65: SecretHandle::from_custody_token(self.ml_dsa_65),
        }
    }

    /// Persists `identity.json` under `dir` (private to the owner, `0600`).
    ///
    /// # Errors
    ///
    /// Returns the filesystem or serialization error verbatim.
    pub fn persist(&self, dir: &Path) -> io::Result<()> {
        let file = IdentityFile {
            state_digest: hex(&self.public.state_digest),
            ed25519_key_id: hex(&self.public.ed25519_key_id),
            ed25519_public: hex(&self.public.ed25519_public),
            ml_dsa_65_key_id: hex(&self.public.ml_dsa_65_key_id),
            ml_dsa_65_public: hex(&self.public.ml_dsa_65_public),
            ed25519_token: hex(&self.ed25519.to_le_bytes()),
            ml_dsa_65_token: hex(&self.ml_dsa_65.to_le_bytes()),
        };
        let body = Zeroizing::new(
            serde_json::to_vec_pretty(&file)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
        );
        crate::providers::fs::write_atomic(&dir.join("identity.json"), &body)
    }

    /// Loads a previously persisted identity from `dir`.
    ///
    /// Loading does not touch custody — the referenced keys must still exist
    /// under the same tokens in the deployment's own custody backend.
    ///
    /// # Errors
    ///
    /// Returns the filesystem or deserialization error verbatim.
    pub fn load(dir: &Path) -> io::Result<Self> {
        let body = Zeroizing::new(fs::read(dir.join("identity.json"))?);
        let file: IdentityFile = serde_json::from_slice(&body)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "identity.json shape");
        let state_digest = decode_hex_array::<32>(&file.state_digest).ok_or_else(invalid)?;
        let ed25519_key_id = decode_hex_array::<32>(&file.ed25519_key_id).ok_or_else(invalid)?;
        let ed25519_public = decode_hex_array::<32>(&file.ed25519_public).ok_or_else(invalid)?;
        let ml_dsa_65_key_id =
            decode_hex_array::<32>(&file.ml_dsa_65_key_id).ok_or_else(invalid)?;
        let ml_dsa_65_public = unhex(&file.ml_dsa_65_public).ok_or_else(invalid)?;
        if ml_dsa_65_public.len() != cordinary::provider::ML_DSA_65_PUBLIC_KEY_BYTES {
            return Err(invalid());
        }
        let ed25519 = decode_hex_secret_array::<16>(&file.ed25519_token).ok_or_else(invalid)?;
        let ml_dsa_65 = decode_hex_secret_array::<16>(&file.ml_dsa_65_token).ok_or_else(invalid)?;
        Ok(Self {
            public: IdentityPublic {
                state_digest,
                ed25519_key_id,
                ed25519_public,
                ml_dsa_65_key_id,
                ml_dsa_65_public,
            },
            ed25519: u128::from_le_bytes(*ed25519),
            ml_dsa_65: u128::from_le_bytes(*ml_dsa_65),
        })
    }

    /// Publishes `peer-identity.json` under `dir`: the public descriptor only,
    /// safe to hand to a peer. The private custody tokens stay in
    /// `identity.json`.
    ///
    /// # Errors
    ///
    /// Returns the filesystem or serialization error verbatim.
    pub fn persist_peer(&self, dir: &Path) -> io::Result<()> {
        let body = serde_json::to_vec_pretty(&PeerIdentityFile::of(&self.public))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        fs::write(dir.join("peer-identity.json"), body)
    }
}

/// Loads one peer's published identity from an explicit path.
///
/// The file carries only public material; trusting it is the caller's own
/// boundary (out-of-band verification, a directory, a signed roster).
///
/// # Errors
///
/// Returns the filesystem or deserialization error verbatim.
pub fn load_peer_identity(path: &Path) -> io::Result<IdentityPublic> {
    let body = fs::read(path)?;
    let file: PeerIdentityFile = serde_json::from_slice(&body)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "peer identity shape");
    let state_digest = decode_hex_array::<32>(&file.state_digest).ok_or_else(invalid)?;
    let ed25519_key_id = decode_hex_array::<32>(&file.ed25519_key_id).ok_or_else(invalid)?;
    let ed25519_public = decode_hex_array::<32>(&file.ed25519_public).ok_or_else(invalid)?;
    let ml_dsa_65_key_id = decode_hex_array::<32>(&file.ml_dsa_65_key_id).ok_or_else(invalid)?;
    let ml_dsa_65_public = unhex(&file.ml_dsa_65_public).ok_or_else(invalid)?;
    if ml_dsa_65_public.len() != cordinary::provider::ML_DSA_65_PUBLIC_KEY_BYTES {
        return Err(invalid());
    }
    Ok(IdentityPublic {
        state_digest,
        ed25519_key_id,
        ed25519_public,
        ml_dsa_65_key_id,
        ml_dsa_65_public,
    })
}

/// The shareable form of an [`IdentityPublic`]; every field is lowercase hex.
#[derive(Serialize, Deserialize)]
struct PeerIdentityFile {
    state_digest: String,
    ed25519_key_id: String,
    ed25519_public: String,
    ml_dsa_65_key_id: String,
    ml_dsa_65_public: String,
}

impl PeerIdentityFile {
    fn of(public: &IdentityPublic) -> Self {
        Self {
            state_digest: hex(&public.state_digest),
            ed25519_key_id: hex(&public.ed25519_key_id),
            ed25519_public: hex(&public.ed25519_public),
            ml_dsa_65_key_id: hex(&public.ml_dsa_65_key_id),
            ml_dsa_65_public: hex(&public.ml_dsa_65_public),
        }
    }
}

/// A caller-owned key label: deterministic and domain-separated per purpose.
fn key_id(purpose: &[u8], public: &[u8]) -> [u8; 32] {
    let mut preimage = b"cordinary-client.identity-key.v1\0".to_vec();
    preimage.extend_from_slice(purpose);
    preimage.push(0);
    preimage.extend_from_slice(public);
    fixed_sha256(&preimage)
}

/// A caller-owned identity label binding all four public facts.
fn state_digest(
    ed25519_key_id: [u8; 32],
    ml_dsa_65_key_id: [u8; 32],
    ed25519_public: &[u8; 32],
    ml_dsa_65_public: &[u8],
) -> [u8; 32] {
    let mut preimage = b"cordinary-client.identity-state.v1\0".to_vec();
    preimage.extend_from_slice(&ed25519_key_id);
    preimage.extend_from_slice(&ml_dsa_65_key_id);
    preimage.extend_from_slice(ed25519_public);
    preimage.extend_from_slice(ml_dsa_65_public);
    fixed_sha256(&preimage)
}

/// The persisted form; every field is lowercase hex.
#[derive(Serialize, Deserialize)]
struct IdentityFile {
    state_digest: String,
    ed25519_key_id: String,
    ed25519_public: String,
    ml_dsa_65_key_id: String,
    ml_dsa_65_public: String,
    ed25519_token: String,
    ml_dsa_65_token: String,
}

impl Drop for IdentityFile {
    fn drop(&mut self) {
        self.ed25519_token.zeroize();
        self.ml_dsa_65_token.zeroize();
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        if let (Some(&hi), Some(&lo)) = (
            DIGITS.get(usize::from(byte >> 4)),
            DIGITS.get(usize::from(byte & 0x0f)),
        ) {
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    out
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let (chunks, remainder) = text.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    chunks
        .iter()
        .map(|&[hi, lo]| Some((hex_nibble(hi)? << 4) | hex_nibble(lo)?))
        .collect()
}

fn decode_hex_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    let bytes = unhex(text)?;
    <[u8; N]>::try_from(bytes.as_slice()).ok()
}

fn decode_hex_secret_array<const N: usize>(text: &str) -> Option<Zeroizing<[u8; N]>> {
    let (chunks, remainder) = text.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() || chunks.len() != N {
        return None;
    }
    let mut out = Zeroizing::new([0_u8; N]);
    for (dst, &[hi, lo]) in out.iter_mut().zip(chunks.iter()) {
        *dst = (hex_nibble(hi)? << 4) | hex_nibble(lo)?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use cordinary::provider::fixed_provider;

    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            if let Err(error) = fs::remove_dir_all(&self.0)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                eprintln!("test cleanup: {}", error.kind());
            }
        }
    }

    fn temp() -> TempDir {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cordinary-client-identity-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    #[test]
    fn a_minted_identity_resolves_back_through_custody() {
        let dir = temp();
        let mut custody = FileCustody::open(dir.path(), fixed_provider()).unwrap();
        let identity = LocalIdentity::mint(&mut custody).unwrap();

        // The handles resolve to the same public keys the descriptor carries.
        let signing = identity.signing_handles();
        let handle = crate::CustodyHandle::adopted(
            signing.ed25519.custody_token(),
            CustodyPurpose::Ed25519Signing,
        );
        assert_eq!(
            custody.ed25519_public(handle).unwrap(),
            identity.public().ed25519_public
        );
        let mldsa_handle = crate::CustodyHandle::adopted(
            signing.ml_dsa_65.custody_token(),
            CustodyPurpose::MlDsa65Signing,
        );
        assert_eq!(
            custody.ml_dsa_65_public(mldsa_handle).unwrap(),
            identity.public().ml_dsa_65_public
        );

        // Two mints differ; one mint's descriptors are stable and bound.
        let other = LocalIdentity::mint(&mut custody).unwrap();
        assert_ne!(identity.public().state_digest, other.public().state_digest);
    }

    #[test]
    fn a_persisted_identity_reloads_exactly() {
        let dir = temp();
        let mut custody = FileCustody::open(dir.path(), fixed_provider()).unwrap();
        let identity = LocalIdentity::mint(&mut custody).unwrap();
        identity.persist(dir.path()).unwrap();

        let loaded = LocalIdentity::load(dir.path()).unwrap();
        assert_eq!(loaded.public(), identity.public());
        assert_eq!(loaded.ed25519, identity.ed25519);
        assert_eq!(loaded.ml_dsa_65, identity.ml_dsa_65);

        // The reloaded handles still reach custody.
        let signing = loaded.signing_handles();
        let handle = crate::CustodyHandle::adopted(
            signing.ed25519.custody_token(),
            CustodyPurpose::Ed25519Signing,
        );
        assert_eq!(
            custody.ed25519_public(handle).unwrap(),
            identity.public().ed25519_public
        );
    }
    #[test]
    fn debug_redacts_private_custody_tokens() {
        let dir = temp();
        let mut custody = FileCustody::open(dir.path(), fixed_provider()).unwrap();
        let identity = LocalIdentity::mint(&mut custody).unwrap();
        let rendered = format!("{identity:?}");
        assert!(!rendered.contains(&identity.ed25519.to_string()));
        assert!(!rendered.contains(&identity.ml_dsa_65.to_string()));
        assert!(!rendered.contains(&hex(&identity.ed25519.to_le_bytes())));
        assert!(!rendered.contains(&hex(&identity.ml_dsa_65.to_le_bytes())));
        assert!(rendered.contains("REDACTED"));
        assert!(rendered.contains(".."));
    }

    #[test]
    fn malformed_identity_files_return_invalid_data_without_panicking() {
        let dir = temp();
        let mut custody = FileCustody::open(dir.path(), fixed_provider()).unwrap();
        let identity = LocalIdentity::mint(&mut custody).unwrap();
        identity.persist(dir.path()).unwrap();
        identity.persist_peer(dir.path()).unwrap();

        let original_id = fs::read_to_string(dir.path().join("identity.json")).unwrap();
        let original_peer = fs::read_to_string(dir.path().join("peer-identity.json")).unwrap();

        let set_field = |raw: &str, key: &str, value: String| -> Vec<u8> {
            let mut parsed: serde_json::Value = serde_json::from_str(raw).unwrap();
            parsed
                .as_object_mut()
                .unwrap()
                .insert(key.to_owned(), serde_json::Value::String(value));
            serde_json::to_vec(&parsed).unwrap()
        };

        // Non-ASCII UTF-8 bytes with even byte length would previously panic on slicing.
        fs::write(
            dir.path().join("identity.json"),
            set_field(&original_id, "state_digest", "é".repeat(32)),
        )
        .unwrap();
        let err = LocalIdentity::load(dir.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Wrong-length valid hex would previously panic in copy_from_slice.
        fs::write(
            dir.path().join("identity.json"),
            set_field(&original_id, "ed25519_token", "00".repeat(8)),
        )
        .unwrap();
        let err = LocalIdentity::load(dir.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Odd-length hex is rejected.
        fs::write(
            dir.path().join("identity.json"),
            set_field(&original_id, "ed25519_key_id", "abc".to_owned()),
        )
        .unwrap();
        let err = LocalIdentity::load(dir.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Peer identity rejects non-ASCII and wrong-length fields too.
        let peer_path = dir.path().join("peer-identity.json");
        fs::write(
            &peer_path,
            set_field(&original_peer, "ed25519_public", "éé".to_owned()),
        )
        .unwrap();
        assert_eq!(
            load_peer_identity(&peer_path).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        fs::write(
            &peer_path,
            set_field(&original_peer, "ml_dsa_65_key_id", "aa".repeat(16)),
        )
        .unwrap();
        assert_eq!(
            load_peer_identity(&peer_path).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
