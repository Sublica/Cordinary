//! Async `cordinary.room.v1` blind-room carrier, Hash-DAG sync verifier,
//! and local encrypted snapshot compactor for BadTower stations.

use core::fmt;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;

use cordinary::blind_room::{
    EpochTreeState, ROOM_SUBPROTOCOL, RoomClientFrame, RoomFailureClass, RoomOutcome,
    RoomStationFrame, SealedRoomEvent, SealedRoomSnapshot, open_room_event, open_room_snapshot,
    seal_room_snapshot,
};
use cordinary::pactium::{
    DagNode, DagVerdict, ENVELOPE_DOMAIN_SNAPSHOT, ForkReason, HashDagVerifier, KeyResolver,
    SnapshotApplyStatus, SnapshotConsistencyProof, SnapshotEpochPolicy, SnapshotTransitionHeader,
    compute_merkle_root, encode_hex, parse_snapshot_proof_with_chain, sign_envelope,
    verify_snapshot_compacted_anchors, verify_snapshot_compacted_anchors_with_epoch_policy,
    verify_snapshot_consistency, verify_snapshot_header_chain,
    verify_snapshot_header_chain_with_epoch_policy,
};

const DEFAULT_MAX_INFLIGHT: usize = 16;
const DEFAULT_KEEPALIVE_MS: u64 = 30_000;
const SNAPSHOT_ENVELOPE_DOMAIN: &str = ENVELOPE_DOMAIN_SNAPSHOT;
const OUTBOUND_CHANNEL_CAPACITY: usize = 256;
const INBOUND_CHANNEL_CAPACITY: usize = 4096;
const MAX_SYNC_PAGE_LIMIT: u32 = 256;
const MAX_SYNC_PAGES: usize = 1024;
const MAX_SYNC_ALL_EVENTS: usize = 16_384;
const MAX_SYNC_ALL_BYTES: usize = 64 * 1024 * 1024;

/// Transport configuration for connecting [`BlindRoomClient`] to a BadTower
/// station's `cordinary.room.v1` endpoint.
#[derive(Clone)]
pub struct RoomTransportConfig {
    pub station_url: String,
    pub bearer_token: String,
    pub extra_roots: Vec<PathBuf>,
    pub max_inflight: usize,
    pub keepalive: Duration,
    /// Must remain `false` in production (strict TLS 1.3). Only loopback
    /// `ws://127.0.0.1` / `ws://localhost` local test harnesses may opt in.
    pub allow_insecure_loopback: bool,
}

impl fmt::Debug for RoomTransportConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RoomTransportConfig")
            .field("station_url", &self.station_url)
            .field("bearer_token", &"[REDACTED]")
            .field("extra_roots", &self.extra_roots)
            .field("max_inflight", &self.max_inflight)
            .field("keepalive", &self.keepalive)
            .field("allow_insecure_loopback", &self.allow_insecure_loopback)
            .finish()
    }
}

impl RoomTransportConfig {
    #[must_use]
    pub fn new(station_url: impl Into<String>, bearer_token: impl Into<String>) -> Self {
        Self {
            station_url: station_url.into(),
            bearer_token: bearer_token.into(),
            extra_roots: Vec::new(),
            max_inflight: DEFAULT_MAX_INFLIGHT,
            keepalive: Duration::from_millis(DEFAULT_KEEPALIVE_MS),
            allow_insecure_loopback: false,
        }
    }
}

/// Errors produced by [`BlindRoomClient`] or [`BlindRoomCompactor`].
#[derive(Debug)]
pub enum RoomError {
    Rejected {
        failure: RoomFailureClass,
    },
    Transient {
        failure: RoomFailureClass,
        retry_after: Option<u32>,
    },
    ForkDetected {
        existing: [u8; 32],
        conflicting: [u8; 32],
        reason: ForkReason,
    },
    MissingParents(Vec<[u8; 32]>),
    InvalidCommitment,
    InvalidSnapshotProof(cordinary::Error),
    Crypto(cordinary::Error),
    Refused,
    Protocol,
    Ambiguous,
    Io(std::io::Error),
}

impl std::fmt::Display for RoomError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected { failure } => write!(formatter, "room rejected: {failure:?}"),
            Self::Transient { failure, .. } => write!(formatter, "room transient: {failure:?}"),
            Self::ForkDetected { reason, .. } => {
                write!(formatter, "blind room fork detected: {reason:?}")
            }
            Self::MissingParents(p) => write!(formatter, "missing {} parent hashes", p.len()),
            Self::InvalidCommitment => write!(formatter, "invalid Hash-DAG event commitment"),
            Self::InvalidSnapshotProof(e) => write!(formatter, "invalid snapshot proof: {e}"),
            Self::Crypto(e) => write!(formatter, "room crypto error: {e}"),
            Self::Refused => write!(formatter, "station refused room upgrade"),
            Self::Protocol => write!(formatter, "station violated cordinary.room.v1 contract"),
            Self::Ambiguous => write!(formatter, "room request outcome ambiguous"),
            Self::Io(e) => write!(formatter, "room transport I/O: {e}"),
        }
    }
}

impl std::error::Error for RoomError {}

impl Clone for RoomError {
    fn clone(&self) -> Self {
        match self {
            Self::Rejected { failure } => Self::Rejected { failure: *failure },
            Self::Transient {
                failure,
                retry_after,
            } => Self::Transient {
                failure: *failure,
                retry_after: *retry_after,
            },
            Self::ForkDetected {
                existing,
                conflicting,
                reason,
            } => Self::ForkDetected {
                existing: *existing,
                conflicting: *conflicting,
                reason: *reason,
            },
            Self::MissingParents(p) => Self::MissingParents(p.clone()),
            Self::InvalidCommitment => Self::InvalidCommitment,
            Self::InvalidSnapshotProof(e) => Self::InvalidSnapshotProof(*e),
            Self::Crypto(e) => Self::Crypto(*e),
            Self::Refused => Self::Refused,
            Self::Protocol => Self::Protocol,
            Self::Ambiguous => Self::Ambiguous,
            Self::Io(e) => Self::Io(std::io::Error::new(e.kind(), e.to_string())),
        }
    }
}

/// Receipt returned by the station when an append or snapshot commit succeeds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppendReceipt {
    pub event_hash: Option<[u8; 32]>,
    pub state_root: Option<[u8; 32]>,
    pub delivery_sequence: Option<u64>,
}

/// Receipt returned by `ROOM_SYNC_DONE`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncReceipt {
    pub head_hashes: Vec<[u8; 32]>,
    pub state_root: [u8; 32],
    pub has_more: bool,
}

/// Unacknowledged batch of events and snapshots collected across one or more
/// `ROOM_SYNC_REQ` pages. Callers MUST verify and persist every item before
/// calling [`BlindRoomClient::ack`] (or use [`BlindRoomClient::verify_and_ack_event`]
/// / [`BlindRoomClient::verify_persist_and_ack_event`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncedRoomBatch {
    pub events: Vec<RoomInboundEvent>,
    pub snapshots: Vec<RoomInboundSnapshot>,
    pub head_hashes: Vec<[u8; 32]>,
    pub state_root: [u8; 32],
    pub pages_fetched: usize,
    pub has_more: bool,
}

/// Prepared snapshot proposal produced by [`BlindRoomCompactor::prepare_snapshot`].
///
/// Local compactor state is NOT mutated until the station accepts the snapshot
/// and the caller invokes [`BlindRoomCompactor::commit_prepared_snapshot`] or
/// [`BlindRoomCompactor::commit_snapshot_receipt`].
#[derive(Clone, Eq, PartialEq)]
pub struct PreparedRoomSnapshot {
    pub snapshot: SealedRoomSnapshot,
    pub proof: SnapshotConsistencyProof,
    pub covered_delta_cids: Vec<[u8; 32]>,
}

impl fmt::Debug for PreparedRoomSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedRoomSnapshot")
            .field("snapshot", &self.snapshot)
            .field("covered_delta_count", &self.covered_delta_cids.len())
            .finish()
    }
}

/// One inbound encrypted room event delivered by the station.
#[derive(Clone, Eq, PartialEq)]
pub struct RoomInboundEvent {
    pub delivery_sequence: u64,
    pub event_hash: [u8; 32],
    pub epoch: u64,
    pub parent_hashes: Vec<[u8; 32]>,
    pub payload_cid: [u8; 32],
    pub encrypted_event: Vec<u8>,
    pub state_root: [u8; 32],
    pub pactium_envelope_json: Option<Vec<u8>>,
}

impl fmt::Debug for RoomInboundEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RoomInboundEvent")
            .field("delivery_sequence", &self.delivery_sequence)
            .field("event_hash", &encode_hex(&self.event_hash))
            .field("epoch", &self.epoch)
            .field("payload_cid", &encode_hex(&self.payload_cid))
            .field("encrypted_event", &"[REDACTED]")
            .finish()
    }
}

/// One inbound encrypted room snapshot delivered by the station.
#[derive(Clone, Eq, PartialEq)]
pub struct RoomInboundSnapshot {
    pub epoch: u64,
    pub prev_state_root: [u8; 32],
    pub delta_merkle_root: [u8; 32],
    pub next_state_root: [u8; 32],
    pub snapshot_cid: [u8; 32],
    pub encrypted_snapshot: Vec<u8>,
    pub pactium_proof_json: Vec<u8>,
}

impl fmt::Debug for RoomInboundSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RoomInboundSnapshot")
            .field("epoch", &self.epoch)
            .field("next_state_root", &encode_hex(&self.next_state_root))
            .field("snapshot_cid", &encode_hex(&self.snapshot_cid))
            .field("encrypted_snapshot", &"[REDACTED]")
            .finish()
    }
}

/// Inbound stream items emitted by [`BlindRoomClient::next_event`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RoomInbound {
    Event(RoomInboundEvent),
    Snapshot(RoomInboundSnapshot),
}

/// One batch entry for concurrent sliding-window [`BlindRoomClient::append_batch`].
#[derive(Clone)]
pub struct PendingRoomAppend {
    pub epoch: u64,
    pub blind_token: [u8; 32],
    pub parent_hashes: Vec<[u8; 32]>,
    pub payload_cid: [u8; 32],
    pub encrypted_event: Vec<u8>,
    pub pactium_envelope_json: Option<Vec<u8>>,
}

impl fmt::Debug for PendingRoomAppend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingRoomAppend")
            .field("epoch", &self.epoch)
            .field("blind_token", &"[REDACTED]")
            .field("payload_cid", &encode_hex(&self.payload_cid))
            .field("encrypted_event", &"[REDACTED]")
            .finish()
    }
}

enum PendingOutcome {
    Append(oneshot::Sender<Result<AppendReceipt, RoomError>>),
    Sync(oneshot::Sender<Result<(SyncReceipt, u64), RoomError>>),
}

// None fences all registrations before teardown notifies the old waiters.
type PendingMap = Mutex<Option<HashMap<u32, PendingOutcome>>>;

struct PendingGuard {
    pending: Arc<PendingMap>,
    request_id: u32,
    armed: bool,
}

impl PendingGuard {
    fn new(pending: Arc<PendingMap>, request_id: u32) -> Self {
        Self {
            pending,
            request_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if self.armed
            && let Some(table) = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_mut()
        {
            table.remove(&self.request_id);
        }
    }
}

enum RoomWs {
    Tls(Box<tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>>),
    PlainLoopback(Box<tokio_tungstenite::WebSocketStream<TcpStream>>),
}

impl RoomWs {
    async fn send_msg(&mut self, msg: Message) -> Result<(), RoomError> {
        let res = match self {
            Self::Tls(ws) => ws.send(msg).await,
            Self::PlainLoopback(ws) => ws.send(msg).await,
        };
        res.map_err(|e| RoomError::Io(std::io::Error::other(e.to_string())))
    }

    async fn next_msg(&mut self) -> Option<Result<Message, tokio_tungstenite::tungstenite::Error>> {
        match self {
            Self::Tls(ws) => ws.next().await,
            Self::PlainLoopback(ws) => ws.next().await,
        }
    }

    async fn close_graceful(&mut self) {
        match self {
            Self::Tls(ws) => {
                if tokio_tungstenite::WebSocketStream::close(ws.as_mut(), None)
                    .await
                    .is_err()
                { /* peer already disconnected */ }
            }
            Self::PlainLoopback(ws) => {
                if tokio_tungstenite::WebSocketStream::close(ws.as_mut(), None)
                    .await
                    .is_err()
                { /* peer already disconnected */ }
            }
        }
    }
}

/// High-performance multiplexed async client for `cordinary.room.v1` blind rooms.
pub struct BlindRoomClient {
    outbound: mpsc::Sender<Message>,
    inbound: mpsc::Receiver<Result<RoomInbound, RoomError>>,
    received: u64,
    pending: Arc<PendingMap>,
    slots: Arc<Semaphore>,
    next_request: std::sync::atomic::AtomicU32,
    room_id: [u8; 32],
    initial_epoch: u64,
    initial_heads: Vec<[u8; 32]>,
    initial_state_root: [u8; 32],
}

impl BlindRoomClient {
    /// Connects to `/v1/rooms/{room_id_hex}` using `cordinary.room.v1`,
    /// completes `ROOM_HELLO -> ROOM_READY`, and spawns the multiplexed I/O task.
    pub async fn connect(
        config: &RoomTransportConfig,
        epoch_state: &EpochTreeState,
        state_root: [u8; 32],
    ) -> Result<Self, RoomError> {
        if config.keepalive.is_zero() || config.max_inflight > Semaphore::MAX_PERMITS {
            return Err(RoomError::Protocol);
        }
        let url = url::Url::parse(&config.station_url).map_err(|_| RoomError::Protocol)?;
        let use_tls = match url.scheme() {
            "https" | "wss" => true,
            "http" | "ws" if config.allow_insecure_loopback && is_loopback(&url) => false,
            _ => return Err(RoomError::Protocol),
        };
        let host = url.host_str().ok_or(RoomError::Protocol)?.to_string();
        let port = url.port_or_known_default().ok_or(RoomError::Protocol)?;

        let room_hex = encode_hex(&epoch_state.room_id);
        let request = build_room_upgrade_request(&url, &room_hex, &config.bearer_token, use_tls)?;
        let socket = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(RoomError::Io)?;

        let (mut ws, response) = if use_tls {
            let connector = room_tls_connector(&config.extra_roots)?;
            let server_name =
                rustls::pki_types::ServerName::try_from(host).map_err(|_| RoomError::Protocol)?;
            let tls = connector
                .connect(server_name, socket)
                .await
                .map_err(RoomError::Io)?;
            let (stream, resp) = tokio_tungstenite::client_async(request, tls)
                .await
                .map_err(map_ws_handshake_err)?;
            (RoomWs::Tls(Box::new(stream)), resp)
        } else {
            let (stream, resp) = tokio_tungstenite::client_async(request, socket)
                .await
                .map_err(map_ws_handshake_err)?;
            (RoomWs::PlainLoopback(Box::new(stream)), resp)
        };

        let negotiated = response
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok());
        if negotiated != Some(ROOM_SUBPROTOCOL) {
            return Err(RoomError::Protocol);
        }

        let blind_token = epoch_state.derive_write_token(&state_root);
        let hello = RoomClientFrame::Hello {
            room_id: epoch_state.room_id,
            epoch: epoch_state.epoch,
            state_root,
            blind_token,
        }
        .encode()
        .map_err(RoomError::Crypto)?;
        ws.send_msg(Message::Binary(hello.into())).await?;

        let ready = read_room_frame(&mut ws).await?;
        let (room_id, initial_epoch, initial_heads, initial_state_root) = match ready {
            RoomStationFrame::Ready {
                room_id,
                epoch,
                head_hashes,
                state_root,
            } if room_id == epoch_state.room_id => (room_id, epoch, head_hashes, state_root),
            _ => return Err(RoomError::Protocol),
        };

        let (outbound, outbound_rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_CHANNEL_CAPACITY);
        let pending: Arc<PendingMap> = Arc::new(Mutex::new(Some(HashMap::new())));
        let io_pending = Arc::clone(&pending);
        tokio::spawn(room_io_loop(
            ws,
            outbound_rx,
            inbound_tx,
            io_pending,
            config.keepalive,
        ));

        let inflight = config.max_inflight.max(1);
        Ok(Self {
            outbound,
            inbound: inbound_rx,
            received: 0,
            pending,
            slots: Arc::new(Semaphore::new(inflight)),
            next_request: std::sync::atomic::AtomicU32::new(1),
            room_id,
            initial_epoch,
            initial_heads,
            initial_state_root,
        })
    }

    #[must_use]
    pub const fn room_id(&self) -> [u8; 32] {
        self.room_id
    }

    #[must_use]
    pub const fn initial_epoch(&self) -> u64 {
        self.initial_epoch
    }

    #[must_use]
    pub fn initial_heads(&self) -> &[[u8; 32]] {
        &self.initial_heads
    }

    #[must_use]
    pub const fn initial_state_root(&self) -> [u8; 32] {
        self.initial_state_root
    }

    /// Appends one encrypted [`SealedRoomEvent`] to the blind room with an
    /// epoch blind write token bound to `state_root`.
    pub async fn append_event(
        &self,
        epoch_state: &EpochTreeState,
        sealed: &SealedRoomEvent,
        state_root: &[u8; 32],
        pactium_envelope_json: Option<Vec<u8>>,
    ) -> Result<AppendReceipt, RoomError> {
        let encrypted_event = sealed.encode().map_err(RoomError::Crypto)?;
        let blind_token = epoch_state.derive_write_token(state_root);
        self.append_raw(PendingRoomAppend {
            epoch: sealed.epoch,
            blind_token,
            parent_hashes: sealed.parent_hashes.clone(),
            payload_cid: sealed.payload_cid,
            encrypted_event,
            pactium_envelope_json,
        })
        .await
    }

    /// Sends one raw `ROOM_APPEND` frame within the sliding-window semaphore.
    pub async fn append_raw(&self, item: PendingRoomAppend) -> Result<AppendReceipt, RoomError> {
        let permit = self
            .slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| RoomError::Ambiguous)?;
        let request_id = self.next_request_id();
        let mut parent_hashes = item.parent_hashes;
        parent_hashes.sort_unstable();
        parent_hashes.dedup();
        let encoded = RoomClientFrame::Append {
            request_id,
            epoch: item.epoch,
            blind_token: item.blind_token,
            parent_hashes,
            payload_cid: item.payload_cid,
            encrypted_event: item.encrypted_event,
            pactium_envelope_json: item.pactium_envelope_json,
        }
        .encode()
        .map_err(RoomError::Crypto)?;

        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .map_err(|_| RoomError::Protocol)?
            .as_mut()
            .ok_or(RoomError::Ambiguous)?
            .insert(request_id, PendingOutcome::Append(tx));
        let mut guard = PendingGuard::new(Arc::clone(&self.pending), request_id);

        if self
            .outbound
            .send(Message::Binary(encoded.into()))
            .await
            .is_err()
        {
            return Err(RoomError::Ambiguous);
        }

        let outcome = rx.await;
        guard.disarm();
        drop(permit);
        match outcome {
            Ok(result) => result,
            Err(_) => Err(RoomError::Ambiguous),
        }
    }

    /// Pipelined sliding-window concurrent append batch across up to
    /// `max_inflight` simultaneous requests without head-of-line blocking.
    pub async fn append_batch(
        &self,
        items: Vec<PendingRoomAppend>,
    ) -> Vec<Result<AppendReceipt, RoomError>> {
        let futures: Vec<_> = items
            .into_iter()
            .map(|item| self.append_raw(item))
            .collect();
        futures_util::future::join_all(futures).await
    }

    /// Requests missing Hash-DAG events since `known_heads`.
    pub async fn request_sync(
        &self,
        known_heads: Vec<[u8; 32]>,
        from_epoch: u64,
        limit: u32,
    ) -> Result<SyncReceipt, RoomError> {
        self.start_sync(known_heads, from_epoch, limit)
            .await
            .map(|(receipt, _)| receipt)
    }

    fn start_sync(
        &self,
        known_heads: Vec<[u8; 32]>,
        from_epoch: u64,
        limit: u32,
    ) -> impl std::future::Future<Output = Result<(SyncReceipt, u64), RoomError>> + use<> {
        let request_id = self.next_request_id();
        let slots = Arc::clone(&self.slots);
        let pending = Arc::clone(&self.pending);
        let outbound = self.outbound.clone();
        async move {
            let permit = slots
                .acquire_owned()
                .await
                .map_err(|_| RoomError::Ambiguous)?;
            let encoded = RoomClientFrame::SyncReq {
                request_id,
                known_heads,
                from_epoch,
                limit,
            }
            .encode()
            .map_err(RoomError::Crypto)?;

            let (tx, rx) = oneshot::channel();
            pending
                .lock()
                .map_err(|_| RoomError::Protocol)?
                .as_mut()
                .ok_or(RoomError::Ambiguous)?
                .insert(request_id, PendingOutcome::Sync(tx));
            let mut guard = PendingGuard::new(Arc::clone(&pending), request_id);

            if outbound
                .send(Message::Binary(encoded.into()))
                .await
                .is_err()
            {
                return Err(RoomError::Ambiguous);
            }

            let outcome = rx.await;
            guard.disarm();
            drop(permit);
            match outcome {
                Ok(result) => result,
                Err(_) => Err(RoomError::Ambiguous),
            }
        }
    }
    /// Commits a compacted encrypted snapshot + Pactium consistency proof to the station.
    pub async fn commit_snapshot(
        &self,
        epoch_state: &EpochTreeState,
        snapshot: &SealedRoomSnapshot,
        proof: &SnapshotConsistencyProof,
    ) -> Result<AppendReceipt, RoomError> {
        let permit = self
            .slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| RoomError::Ambiguous)?;
        let request_id = self.next_request_id();

        let encrypted_snapshot = snapshot.encode().map_err(RoomError::Crypto)?;
        let pactium_proof_json = serde_json::to_vec(proof).map_err(|_| RoomError::Protocol)?;
        let blind_token = epoch_state.derive_write_token(&snapshot.prev_state_root);

        let encoded = RoomClientFrame::SnapshotCommit {
            request_id,
            epoch: snapshot.epoch,
            blind_token,
            prev_state_root: snapshot.prev_state_root,
            delta_merkle_root: snapshot.delta_merkle_root,
            next_state_root: snapshot.next_state_root,
            snapshot_cid: snapshot.snapshot_cid,
            encrypted_snapshot,
            pactium_proof_json,
        }
        .encode()
        .map_err(RoomError::Crypto)?;

        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .map_err(|_| RoomError::Protocol)?
            .as_mut()
            .ok_or(RoomError::Ambiguous)?
            .insert(request_id, PendingOutcome::Append(tx));
        let mut guard = PendingGuard::new(Arc::clone(&self.pending), request_id);

        if self
            .outbound
            .send(Message::Binary(encoded.into()))
            .await
            .is_err()
        {
            return Err(RoomError::Ambiguous);
        }

        let outcome = rx.await;
        guard.disarm();
        drop(permit);
        match outcome {
            Ok(result) => result,
            Err(_) => Err(RoomError::Ambiguous),
        }
    }

    /// Two-phase snapshot compaction: prepares the snapshot without mutating
    /// `compactor`, submits it to the station, and advances `compactor` ONLY
    /// after the station acknowledges the commit.
    #[allow(clippy::too_many_arguments)]
    pub async fn compact_and_commit_snapshot(
        &self,
        compactor: &mut BlindRoomCompactor,
        snapshot_id: [u8; 16],
        folded_plaintext: &[u8],
        signer_seeds: &[(&str, &[u8; 32])],
        dek_entropy: &[u8; 32],
        dek_wrap_nonce: [u8; 12],
        content_nonce: [u8; 12],
    ) -> Result<(PreparedRoomSnapshot, AppendReceipt), RoomError> {
        let prepared = compactor.prepare_snapshot(
            snapshot_id,
            folded_plaintext,
            signer_seeds,
            dek_entropy,
            dek_wrap_nonce,
            content_nonce,
        )?;
        let receipt = self
            .commit_snapshot(compactor.epoch_state(), &prepared.snapshot, &prepared.proof)
            .await?;
        compactor.commit_snapshot_receipt(
            &prepared.snapshot,
            &prepared.covered_delta_cids,
            &receipt,
        )?;
        Ok((prepared, receipt))
    }

    /// Receives the next inbound room event or snapshot frame without sending
    /// any automatic `ROOM_ACK`.
    pub async fn next_event(&mut self) -> Result<RoomInbound, RoomError> {
        match self.inbound.recv().await {
            Some(Ok(item)) => {
                self.received += 1;
                Ok(item)
            }
            Some(Err(err)) => Err(err),
            None => Err(RoomError::Ambiguous),
        }
    }

    /// Non-blocking drain of one already-buffered inbound room frame without
    /// sending any automatic `ROOM_ACK`.
    pub fn try_next_event(&mut self) -> Result<Option<RoomInbound>, RoomError> {
        match self.inbound.try_recv() {
            Ok(Ok(item)) => {
                self.received += 1;
                Ok(Some(item))
            }
            Ok(Err(err)) => Err(err),
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => Err(RoomError::Ambiguous),
        }
    }

    /// Fetches one bounded `ROOM_SYNC_REQ` page and drains all frames emitted
    /// before `ROOM_SYNC_DONE` without auto-ACKing any unverified frame.
    pub async fn sync_page(
        &mut self,
        known_heads: Vec<[u8; 32]>,
        from_epoch: u64,
        limit: u32,
    ) -> Result<SyncedRoomBatch, RoomError> {
        // Drain while sending and waiting. The I/O task reports the exact number
        // of frames preceding SYNC_DONE, so later live traffic stays queued.
        let request = self.start_sync(known_heads, from_epoch, limit);
        tokio::pin!(request);
        let mut events = Vec::new();
        let mut snapshots = Vec::new();
        let mut bytes = 0usize;
        let mut done = None;
        let receipt = loop {
            if let Some((_, end)) = &done
                && self.received >= *end
            {
                let (receipt, _) = done.take().ok_or(RoomError::Protocol)?;
                break receipt;
            }
            let item = tokio::select! {
                biased;
                result = &mut request, if done.is_none() => {
                    done = Some(result?);
                    continue;
                }
                frame = self.next_event() => frame?,
            };
            match item {
                RoomInbound::Event(ev) => {
                    bytes = bytes
                        .saturating_add(ev.encrypted_event.len())
                        .saturating_add(ev.pactium_envelope_json.as_ref().map_or(0, Vec::len));
                    events.push(ev);
                }
                RoomInbound::Snapshot(snap) => {
                    bytes = bytes
                        .saturating_add(snap.encrypted_snapshot.len())
                        .saturating_add(snap.pactium_proof_json.len());
                    snapshots.push(snap);
                }
            }
            if bytes > MAX_SYNC_ALL_BYTES || events.len() + snapshots.len() > MAX_SYNC_ALL_EVENTS {
                return Err(RoomError::Protocol);
            }
        };
        Ok(SyncedRoomBatch {
            events,
            snapshots,
            head_hashes: receipt.head_hashes,
            state_root: receipt.state_root,
            pages_fetched: 1,
            has_more: receipt.has_more,
        })
    }

    /// Multi-page sync loop that drains >256-event room backlogs by advancing
    /// `known_heads` to each page's returned frontier until `has_more` is false
    /// and fewer than `page_limit` events are returned, or the memory budget is
    /// reached (in which case `SyncedRoomBatch::has_more` is `true`).
    ///
    /// Never auto-ACKs any frame; callers must cryptographically verify and
    /// persist each event before ACKing.
    pub async fn sync_all(
        &mut self,
        initial_known_heads: Vec<[u8; 32]>,
        from_epoch: u64,
        page_limit: u32,
    ) -> Result<SyncedRoomBatch, RoomError> {
        let effective_limit = page_limit.clamp(1, MAX_SYNC_PAGE_LIMIT);
        let mut current_heads = normalize_heads(initial_known_heads);
        let mut all_events = Vec::new();
        let mut all_snapshots = Vec::new();
        let mut seen_hashes = HashSet::new();
        let mut last_state_root = self.initial_state_root;
        let mut pages_fetched = 0usize;
        let mut buffered_bytes = 0usize;
        let mut remaining_more = false;

        for page_idx in 0..MAX_SYNC_PAGES {
            let page = self
                .sync_page(current_heads.clone(), from_epoch, effective_limit)
                .await?;
            pages_fetched += 1;
            let page_event_count = page.events.len();
            let mut new_in_page = 0usize;
            for ev in page.events {
                if seen_hashes.insert(ev.event_hash) {
                    buffered_bytes = buffered_bytes
                        .saturating_add(ev.encrypted_event.len())
                        .saturating_add(ev.pactium_envelope_json.as_ref().map_or(0, Vec::len));
                    all_events.push(ev);
                    new_in_page += 1;
                }
            }
            for snap in page.snapshots {
                buffered_bytes = buffered_bytes
                    .saturating_add(snap.encrypted_snapshot.len())
                    .saturating_add(snap.pactium_proof_json.len());
                all_snapshots.push(snap);
            }
            last_state_root = page.state_root;
            let next_heads = normalize_heads(page.head_hashes);

            let budget_hit =
                all_events.len() >= MAX_SYNC_ALL_EVENTS || buffered_bytes >= MAX_SYNC_ALL_BYTES;
            let no_progress = new_in_page == 0 && next_heads == current_heads;
            current_heads = next_heads;
            if page.has_more && no_progress {
                // Station reported more pages exist but made zero frontier progress:
                // stop looping while signaling `has_more = true` so callers do not
                // falsely treat sync as converged (`R2B-P1-08`).
                remaining_more = true;
                break;
            }
            let done = !page.has_more
                && (page_event_count < effective_limit as usize
                    || current_heads.is_empty()
                    || no_progress);
            if done {
                remaining_more = false;
                break;
            }
            if budget_hit || page_idx + 1 == MAX_SYNC_PAGES {
                remaining_more = true;
                break;
            }
        }

        Ok(SyncedRoomBatch {
            events: all_events,
            snapshots: all_snapshots,
            head_hashes: current_heads,
            state_root: last_state_root,
            pages_fetched,
            has_more: remaining_more,
        })
    }

    /// Decodes, cryptographically verifies (Hash-DAG parent linkage, fork-freedom,
    /// event hash, and AEAD decryption) via `compactor`, and ONLY THEN sends
    /// `ROOM_ACK` for `event.delivery_sequence`.
    pub async fn verify_and_ack_event(
        &self,
        event: &RoomInboundEvent,
        compactor: &mut BlindRoomCompactor,
        enforce_event_hash: bool,
    ) -> Result<Vec<u8>, RoomError> {
        self.verify_persist_and_ack_event(event, compactor, enforce_event_hash, |_| Ok(()))
            .await
    }

    /// Decodes, cryptographically verifies via `compactor`, runs caller
    /// persistence `persist(&plaintext)`, and ONLY sends `ROOM_ACK` if both
    /// verification and persistence succeed.
    pub async fn verify_persist_and_ack_event<F>(
        &self,
        event: &RoomInboundEvent,
        compactor: &mut BlindRoomCompactor,
        enforce_event_hash: bool,
        persist: F,
    ) -> Result<Vec<u8>, RoomError>
    where
        F: FnOnce(&[u8]) -> Result<(), RoomError>,
    {
        let sealed = SealedRoomEvent::decode(&event.encrypted_event).map_err(RoomError::Crypto)?;
        let sealed_parents = normalize_heads(sealed.parent_hashes.clone());
        let event_parents = normalize_heads(event.parent_hashes.clone());
        if sealed.payload_cid != event.payload_cid
            || sealed.epoch != event.epoch
            || sealed_parents != event_parents
        {
            return Err(RoomError::InvalidCommitment);
        }
        let plaintext = compactor.admit_and_open_event(
            event.event_hash,
            event.delivery_sequence,
            &sealed,
            event.state_root,
            enforce_event_hash,
        )?;
        persist(&plaintext)?;
        self.ack(event.delivery_sequence).await?;
        Ok(plaintext)
    }

    /// Acknowledges one room delivery sequence so the station can advance cursor.
    /// Callers MUST only invoke this after decoding, verifying, and durably
    /// persisting the corresponding event.
    pub async fn ack(&self, delivery_sequence: u64) -> Result<(), RoomError> {
        let encoded = RoomClientFrame::Ack { delivery_sequence }
            .encode()
            .map_err(RoomError::Crypto)?;
        self.outbound
            .send(Message::Binary(encoded.into()))
            .await
            .map_err(|_| RoomError::Ambiguous)
    }

    fn next_request_id(&self) -> u32 {
        let id = self
            .next_request
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            % u32::MAX;
        if id == 0 { 1 } else { id }
    }
}

/// Local blind-room Hash-DAG verifier and encrypted snapshot compactor.
///
/// Folds decrypted room / visual-component deltas into a fresh encrypted
/// snapshot paired with a Pactium `(prevStateRoot, deltaMerkleRoot, nextStateRoot)`
/// consistency proof commitment, and verifies remote snapshots fail-closed.
pub struct BlindRoomCompactor {
    epoch_state: EpochTreeState,
    current_state_root: [u8; 32],
    pending_delta_cids: Vec<[u8; 32]>,
    dag: HashDagVerifier,
}

impl BlindRoomCompactor {
    #[must_use]
    pub fn new(epoch_state: EpochTreeState, initial_state_root: [u8; 32]) -> Self {
        Self {
            epoch_state,
            current_state_root: initial_state_root,
            pending_delta_cids: Vec::new(),
            dag: HashDagVerifier::new(initial_state_root),
        }
    }

    #[must_use]
    pub const fn epoch_state(&self) -> &EpochTreeState {
        &self.epoch_state
    }

    #[must_use]
    pub const fn current_state_root(&self) -> [u8; 32] {
        self.current_state_root
    }

    #[must_use]
    pub fn pending_delta_cids(&self) -> &[[u8; 32]] {
        &self.pending_delta_cids
    }

    #[must_use]
    pub fn heads(&self) -> Vec<[u8; 32]> {
        self.dag.heads()
    }

    /// Registers authenticated compacted parent boundary hashes so concurrent
    /// uncompacted events referencing pruned ancestors verify cleanly (`R2B-P0-04`).
    pub fn add_compacted_anchors(&mut self, anchors: &[[u8; 32]]) {
        self.dag.add_compacted_anchors(anchors);
    }

    /// Anchors an externally verified (e.g., prior-epoch undisclosed) snapshot
    /// checkpoint in the local Hash-DAG without decrypting it, so post-snapshot
    /// events referencing `snapshot_cid` as parent verify cleanly (`R2-CARBON-P0-3`).
    pub fn anchor_external_checkpoint(
        &mut self,
        snapshot_cid: [u8; 32],
        state_root: [u8; 32],
        epoch: u64,
        sequence: u64,
    ) {
        self.current_state_root = state_root;
        self.dag
            .anchor_checkpoint(snapshot_cid, state_root, epoch, sequence);
    }

    /// Replaces the active epoch state after an epoch key-tree rotation.
    pub fn advance_epoch(&mut self, next_epoch_state: EpochTreeState) {
        self.epoch_state = next_epoch_state;
    }

    /// Verifies Hash-DAG parent linkage and fork-freedom for one inbound room
    /// event, then decrypts its per-event `DEK` ciphertext and records its
    /// `payload_cid` for the next compaction checkpoint.
    pub fn admit_and_open_event(
        &mut self,
        event_hash: [u8; 32],
        sequence: u64,
        sealed: &SealedRoomEvent,
        claimed_state_root: [u8; 32],
        enforce_event_hash: bool,
    ) -> Result<Vec<u8>, RoomError> {
        let node = DagNode {
            event_hash,
            epoch: sealed.epoch,
            sequence,
            parent_hashes: sealed.parent_hashes.clone(),
            payload_cid: sealed.payload_cid,
            state_root: claimed_state_root,
        };
        match self.dag.admit(node, enforce_event_hash) {
            DagVerdict::Accepted => {}
            DagVerdict::AlreadyAccepted => {
                return open_room_event(&self.epoch_state, sealed).map_err(RoomError::Crypto);
            }
            DagVerdict::MissingParents(missing) => return Err(RoomError::MissingParents(missing)),
            DagVerdict::EquivocationFork {
                existing,
                conflicting,
                reason,
            } => {
                return Err(RoomError::ForkDetected {
                    existing,
                    conflicting,
                    reason,
                });
            }
            DagVerdict::InvalidCommitment => return Err(RoomError::InvalidCommitment),
        }

        let plaintext = open_room_event(&self.epoch_state, sealed).map_err(RoomError::Crypto)?;
        self.pending_delta_cids.push(sealed.payload_cid);
        Ok(plaintext)
    }

    /// Phase 1 of two-phase snapshot compaction: folds all pending decrypted
    /// deltas into a fresh encrypted [`SealedRoomSnapshot`] and its Pactium
    /// [`SnapshotConsistencyProof`] **without mutating** `current_state_root`,
    /// `pending_delta_cids`, or the local Hash-DAG.
    ///
    /// Call [`Self::commit_prepared_snapshot`] or
    /// [`Self::commit_snapshot_receipt`] only after the station acknowledges
    /// the snapshot commit.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_snapshot(
        &self,
        snapshot_id: [u8; 16],
        folded_plaintext: &[u8],
        signer_seeds: &[(&str, &[u8; 32])],
        dek_entropy: &[u8; 32],
        dek_wrap_nonce: [u8; 12],
        content_nonce: [u8; 12],
    ) -> Result<PreparedRoomSnapshot, RoomError> {
        let covered_delta_cids = self.pending_delta_cids.clone();
        let snapshot = seal_room_snapshot(
            &self.epoch_state,
            snapshot_id,
            self.current_state_root,
            &covered_delta_cids,
            folded_plaintext,
            dek_entropy,
            dek_wrap_nonce,
            content_nonce,
        )
        .map_err(RoomError::Crypto)?;

        let compacted_parent_hashes = self.dag.event_hashes_for_payload_cids(&covered_delta_cids);
        let envelope = if signer_seeds.is_empty() {
            None
        } else {
            let anchor_hexes: Vec<String> = compacted_parent_hashes
                .iter()
                .map(|h| encode_hex(h))
                .collect();
            let core = serde_json::json!({
                "roomId": encode_hex(&snapshot.room_id),
                "epoch": snapshot.epoch,
                "prevStateRoot": encode_hex(&snapshot.prev_state_root),
                "deltaMerkleRoot": encode_hex(&snapshot.delta_merkle_root),
                "nextStateRoot": encode_hex(&snapshot.next_state_root),
                "snapshotCid": encode_hex(&snapshot.snapshot_cid),
                "foldedEventCount": snapshot.folded_event_count,
                "compactedParentHashes": anchor_hexes,
            });
            Some(
                sign_envelope(SNAPSHOT_ENVELOPE_DOMAIN, core, signer_seeds)
                    .map_err(RoomError::Crypto)?,
            )
        };

        let proof = SnapshotConsistencyProof {
            prev_state_root: snapshot.prev_state_root,
            delta_merkle_root: snapshot.delta_merkle_root,
            next_state_root: snapshot.next_state_root,
            snapshot_cid: snapshot.snapshot_cid,
            delta_cids: covered_delta_cids.clone(),
            envelope,
        };

        Ok(PreparedRoomSnapshot {
            snapshot,
            proof,
            covered_delta_cids,
        })
    }

    /// Phase 2 of two-phase snapshot compaction (offline/local commit):
    /// verifies `prepared.proof` consistency against `prepared.snapshot`,
    /// advances `current_state_root`, prunes only `covered_delta_cids`, and
    /// anchors the Hash-DAG checkpoint while retaining compacted parent anchors.
    pub fn commit_prepared_snapshot(
        &mut self,
        prepared: &PreparedRoomSnapshot,
    ) -> Result<(), RoomError> {
        if prepared.snapshot.prev_state_root != prepared.proof.prev_state_root
            || prepared.snapshot.delta_merkle_root != prepared.proof.delta_merkle_root
            || prepared.snapshot.next_state_root != prepared.proof.next_state_root
            || prepared.snapshot.snapshot_cid != prepared.proof.snapshot_cid
        {
            return Err(RoomError::InvalidCommitment);
        }
        verify_snapshot_consistency(&prepared.proof, &self.current_state_root, None, 0)
            .map_err(RoomError::InvalidSnapshotProof)?;
        let compacted_anchors = self
            .dag
            .event_hashes_for_payload_cids(&prepared.covered_delta_cids);
        self.commit_snapshot_internal(
            &prepared.snapshot,
            &prepared.covered_delta_cids,
            0,
            &compacted_anchors,
        )
    }

    /// Phase 2 of two-phase snapshot compaction given a station [`AppendReceipt`].
    ///
    /// Fails closed unless the station receipt explicitly echoes BOTH
    /// `state_root == Some(snapshot.next_state_root)` AND
    /// `event_hash == Some(snapshot.snapshot_cid)` (`R2A-P0-07`).
    pub fn commit_snapshot_receipt(
        &mut self,
        snapshot: &SealedRoomSnapshot,
        covered_delta_cids: &[[u8; 32]],
        receipt: &AppendReceipt,
    ) -> Result<(), RoomError> {
        if receipt.state_root != Some(snapshot.next_state_root)
            || receipt.event_hash != Some(snapshot.snapshot_cid)
        {
            return Err(RoomError::InvalidCommitment);
        }
        let compacted_anchors = self.dag.event_hashes_for_payload_cids(covered_delta_cids);
        self.commit_snapshot_internal(
            snapshot,
            covered_delta_cids,
            receipt.delivery_sequence.unwrap_or(0),
            &compacted_anchors,
        )
    }

    fn commit_snapshot_internal(
        &mut self,
        snapshot: &SealedRoomSnapshot,
        covered_delta_cids: &[[u8; 32]],
        checkpoint_seq: u64,
        compacted_anchors: &[[u8; 32]],
    ) -> Result<(), RoomError> {
        if compute_merkle_root(covered_delta_cids) != snapshot.delta_merkle_root {
            return Err(RoomError::InvalidCommitment);
        }
        if self.current_state_root == snapshot.next_state_root {
            if !compacted_anchors.is_empty() {
                self.dag.add_compacted_anchors(compacted_anchors);
            }
            return Ok(());
        }
        if self.current_state_root != snapshot.prev_state_root {
            return Err(RoomError::InvalidSnapshotProof(cordinary::Error::terminal(
                cordinary::ErrorCode::StateRollback,
                cordinary::Stage::Validation,
            )));
        }
        self.current_state_root = snapshot.next_state_root;
        prune_covered_deltas(&mut self.pending_delta_cids, covered_delta_cids);
        self.dag.anchor_checkpoint_with_anchors(
            snapshot.snapshot_cid,
            snapshot.next_state_root,
            snapshot.epoch,
            checkpoint_seq,
            compacted_anchors,
        );
        Ok(())
    }

    /// Prepares a fresh encrypted [`SealedRoomSnapshot`] and its Pactium
    /// [`SnapshotConsistencyProof`] (optionally signed with ML-DSA-87 signers).
    ///
    /// Does NOT mutate `current_state_root` or clear `pending_delta_cids`;
    /// call [`Self::commit_snapshot_receipt`] (or
    /// [`BlindRoomClient::compact_and_commit_snapshot`]) once the station
    /// accepts the snapshot.
    #[allow(clippy::too_many_arguments)]
    pub fn compact_snapshot(
        &mut self,
        snapshot_id: [u8; 16],
        folded_plaintext: &[u8],
        signer_seeds: &[(&str, &[u8; 32])],
        dek_entropy: &[u8; 32],
        dek_wrap_nonce: [u8; 12],
        content_nonce: [u8; 12],
    ) -> Result<(SealedRoomSnapshot, SnapshotConsistencyProof), RoomError> {
        let prepared = self.prepare_snapshot(
            snapshot_id,
            folded_plaintext,
            signer_seeds,
            dek_entropy,
            dek_wrap_nonce,
            content_nonce,
        )?;
        Ok((prepared.snapshot, prepared.proof))
    }

    /// Verifies a remote [`SealedRoomSnapshot`] and its Pactium
    /// [`SnapshotConsistencyProof`] fail-closed BEFORE decrypting, then opens
    /// the snapshot and advances local state.
    ///
    /// Idempotently opens and returns plaintext without rollback or state wipe
    /// when `snapshot.next_state_root == self.current_state_root`.
    pub fn verify_and_apply_remote_snapshot(
        &mut self,
        snapshot: &SealedRoomSnapshot,
        proof: &SnapshotConsistencyProof,
        key_resolver: Option<&KeyResolver<'_>>,
        min_signers: usize,
    ) -> Result<Vec<u8>, RoomError> {
        if snapshot.prev_state_root != proof.prev_state_root
            || snapshot.delta_merkle_root != proof.delta_merkle_root
            || snapshot.next_state_root != proof.next_state_root
            || snapshot.snapshot_cid != proof.snapshot_cid
        {
            return Err(RoomError::InvalidCommitment);
        }
        verify_snapshot_consistency(proof, &self.current_state_root, key_resolver, min_signers)
            .map_err(RoomError::InvalidSnapshotProof)?;
        let plaintext =
            open_room_snapshot(&self.epoch_state, snapshot).map_err(RoomError::Crypto)?;
        if self.current_state_root != snapshot.next_state_root {
            self.current_state_root = snapshot.next_state_root;
            prune_covered_deltas(&mut self.pending_delta_cids, &proof.delta_cids);
            self.dag.anchor_checkpoint(
                snapshot.snapshot_cid,
                snapshot.next_state_root,
                snapshot.epoch,
                0,
            );
        }
        Ok(plaintext)
    }

    /// Verifies a remote [`SealedRoomSnapshot`] against either a direct
    /// transition, an idempotent replay, or a signed
    /// [`SnapshotTransitionHeader`] chain (`R_0 -> R_1 -> ... -> R_k`) before
    /// decrypting and advancing local state.
    pub fn verify_and_apply_remote_snapshot_with_chain(
        &mut self,
        snapshot: &SealedRoomSnapshot,
        proof: &SnapshotConsistencyProof,
        header_chain: &[SnapshotTransitionHeader],
        key_resolver: Option<&KeyResolver<'_>>,
        min_signers: usize,
    ) -> Result<(Vec<u8>, SnapshotApplyStatus), RoomError> {
        if snapshot.prev_state_root != proof.prev_state_root
            || snapshot.delta_merkle_root != proof.delta_merkle_root
            || snapshot.next_state_root != proof.next_state_root
            || snapshot.snapshot_cid != proof.snapshot_cid
        {
            return Err(RoomError::InvalidCommitment);
        }
        let status = verify_snapshot_header_chain(
            header_chain,
            proof,
            &self.current_state_root,
            key_resolver,
            min_signers,
        )
        .map_err(RoomError::InvalidSnapshotProof)?;
        let plaintext =
            open_room_snapshot(&self.epoch_state, snapshot).map_err(RoomError::Crypto)?;
        if matches!(status, SnapshotApplyStatus::Advance { .. }) {
            self.current_state_root = snapshot.next_state_root;
            prune_covered_deltas(&mut self.pending_delta_cids, &proof.delta_cids);
            self.dag.anchor_checkpoint(
                snapshot.snapshot_cid,
                snapshot.next_state_root,
                snapshot.epoch,
                0,
            );
        }
        Ok((plaintext, status))
    }

    /// Decodes a wire [`RoomInboundSnapshot`] (including any optional
    /// `"headerChain"` embedded in `pactium_proof_json`), verifies the proof or
    /// header chain fail-closed, opens the snapshot, and advances local state.
    pub fn verify_and_apply_inbound_snapshot(
        &mut self,
        inbound: &RoomInboundSnapshot,
        key_resolver: Option<&KeyResolver<'_>>,
        min_signers: usize,
    ) -> Result<(Vec<u8>, SnapshotApplyStatus), RoomError> {
        let snapshot =
            SealedRoomSnapshot::decode(&inbound.encrypted_snapshot).map_err(RoomError::Crypto)?;
        if snapshot.epoch != inbound.epoch
            || snapshot.prev_state_root != inbound.prev_state_root
            || snapshot.delta_merkle_root != inbound.delta_merkle_root
            || snapshot.next_state_root != inbound.next_state_root
            || snapshot.snapshot_cid != inbound.snapshot_cid
        {
            return Err(RoomError::InvalidCommitment);
        }
        let (proof, chain) = parse_snapshot_proof_with_chain(&inbound.pactium_proof_json)
            .map_err(RoomError::InvalidSnapshotProof)?;
        let compacted_anchors = verify_snapshot_compacted_anchors(
            &inbound.pactium_proof_json,
            &proof,
            &chain,
            key_resolver,
            min_signers,
        )
        .map_err(RoomError::InvalidSnapshotProof)?;
        let result = self.verify_and_apply_remote_snapshot_with_chain(
            &snapshot,
            &proof,
            &chain,
            key_resolver,
            min_signers,
        )?;
        if !compacted_anchors.is_empty() {
            self.dag.add_compacted_anchors(&compacted_anchors);
        }
        Ok(result)
    }

    /// Decodes a wire [`RoomInboundSnapshot`] and verifies the proof,
    /// `headerChain`, and `compactedParentHashes` using per-epoch
    /// authoritative quorum policies (`R4-P0-03`).
    pub fn verify_and_apply_inbound_snapshot_with_epoch_policy(
        &mut self,
        inbound: &RoomInboundSnapshot,
        resolve_epoch_policy: &dyn Fn(u64) -> Option<SnapshotEpochPolicy>,
    ) -> Result<(Vec<u8>, SnapshotApplyStatus), RoomError> {
        let snapshot =
            SealedRoomSnapshot::decode(&inbound.encrypted_snapshot).map_err(RoomError::Crypto)?;
        if snapshot.epoch != inbound.epoch
            || snapshot.prev_state_root != inbound.prev_state_root
            || snapshot.delta_merkle_root != inbound.delta_merkle_root
            || snapshot.next_state_root != inbound.next_state_root
            || snapshot.snapshot_cid != inbound.snapshot_cid
        {
            return Err(RoomError::InvalidCommitment);
        }
        let (proof, chain) = parse_snapshot_proof_with_chain(&inbound.pactium_proof_json)
            .map_err(RoomError::InvalidSnapshotProof)?;
        if snapshot.prev_state_root != proof.prev_state_root
            || snapshot.delta_merkle_root != proof.delta_merkle_root
            || snapshot.next_state_root != proof.next_state_root
            || snapshot.snapshot_cid != proof.snapshot_cid
        {
            return Err(RoomError::InvalidCommitment);
        }
        let compacted_anchors = verify_snapshot_compacted_anchors_with_epoch_policy(
            &inbound.pactium_proof_json,
            &proof,
            &chain,
            inbound.epoch,
            resolve_epoch_policy,
        )
        .map_err(RoomError::InvalidSnapshotProof)?;
        let status = verify_snapshot_header_chain_with_epoch_policy(
            &chain,
            &proof,
            inbound.epoch,
            &self.current_state_root,
            resolve_epoch_policy,
        )
        .map_err(RoomError::InvalidSnapshotProof)?;
        let plaintext =
            open_room_snapshot(&self.epoch_state, &snapshot).map_err(RoomError::Crypto)?;
        if matches!(status, SnapshotApplyStatus::Advance { .. }) {
            self.current_state_root = snapshot.next_state_root;
            prune_covered_deltas(&mut self.pending_delta_cids, &proof.delta_cids);
            self.dag.anchor_checkpoint(
                snapshot.snapshot_cid,
                snapshot.next_state_root,
                snapshot.epoch,
                0,
            );
        }
        if !compacted_anchors.is_empty() {
            self.dag.add_compacted_anchors(&compacted_anchors);
        }
        Ok((plaintext, status))
    }
}

fn prune_covered_deltas(pending: &mut Vec<[u8; 32]>, covered: &[[u8; 32]]) {
    if covered.is_empty() {
        return;
    }
    let covered_set: HashSet<[u8; 32]> = covered.iter().copied().collect();
    pending.retain(|cid| !covered_set.contains(cid));
}

async fn read_room_frame(ws: &mut RoomWs) -> Result<RoomStationFrame, RoomError> {
    loop {
        match ws.next_msg().await {
            Some(Ok(Message::Binary(bytes))) => {
                return RoomStationFrame::decode(&bytes).map_err(|_| RoomError::Protocol);
            }
            Some(Ok(Message::Close(_))) => return Err(RoomError::Ambiguous),
            Some(Ok(_)) => continue,
            _ => return Err(RoomError::Ambiguous),
        }
    }
}

async fn room_io_loop(
    mut ws: RoomWs,
    mut outbound: mpsc::Receiver<Message>,
    inbound: mpsc::Sender<Result<RoomInbound, RoomError>>,
    pending: Arc<PendingMap>,
    keepalive: Duration,
) {
    let mut keepalive_tick =
        tokio::time::interval_at(tokio::time::Instant::now() + keepalive, keepalive);
    let mut delivered = 0u64;
    let mut awaiting_pong = false;
    let fatal = loop {
        tokio::select! {
            msg = ws.next_msg() => {
                match msg {
                    Some(Ok(Message::Binary(bytes))) => match RoomStationFrame::decode(&bytes) {
                        Ok(RoomStationFrame::Result {
                            request_id,
                            outcome,
                            event_hash,
                            state_root,
                            failure_class,
                            retry_after_ms,
                            delivery_sequence,
                        }) => {
                            let slot = match pending.lock() {
                                Ok(mut state) => state.as_mut().and_then(|t| t.remove(&request_id)),
                                Err(_) => break RoomError::Protocol,
                            };
                            let result = match outcome {
                                RoomOutcome::Accepted => Ok(AppendReceipt {
                                    event_hash,
                                    state_root,
                                    delivery_sequence,
                                }),
                                RoomOutcome::Rejected => Err(RoomError::Rejected {
                                    failure: failure_class.unwrap_or(RoomFailureClass::InvalidRequest),
                                }),
                                RoomOutcome::Transient => Err(RoomError::Transient {
                                    failure: failure_class.unwrap_or(RoomFailureClass::InternalUnavailable),
                                    retry_after: retry_after_ms,
                                }),
                            };
                            if let Some(PendingOutcome::Append(tx)) = slot && tx.send(result).is_err() { continue; }
                        }
                        Ok(RoomStationFrame::SyncDone {
                            request_id,
                            head_hashes,
                            state_root,
                            has_more,
                        }) => {
                            let slot = match pending.lock() {
                                Ok(mut state) => state.as_mut().and_then(|t| t.remove(&request_id)),
                                Err(_) => break RoomError::Protocol,
                            };
                            if let Some(PendingOutcome::Sync(tx)) = slot && tx.send(Ok((SyncReceipt {
                                    head_hashes,
                                    state_root,
                                    has_more,
                                }, delivered))).is_err() { continue; }
                        }
                        Ok(RoomStationFrame::Event {
                            delivery_sequence,
                            event_hash,
                            epoch,
                            parent_hashes,
                            payload_cid,
                            encrypted_event,
                            state_root,
                            pactium_envelope_json,
                        }) => {
                            if inbound
                                .send(Ok(RoomInbound::Event(RoomInboundEvent {
                                    delivery_sequence,
                                    event_hash,
                                    epoch,
                                    parent_hashes,
                                    payload_cid,
                                    encrypted_event,
                                    state_root,
                                    pactium_envelope_json,
                                })))
                                .await
                                .is_err()
                            {
                                break RoomError::Ambiguous;
                            }
                            delivered += 1;
                        }
                        Ok(RoomStationFrame::Snapshot {
                            epoch,
                            prev_state_root,
                            delta_merkle_root,
                            next_state_root,
                            snapshot_cid,
                            encrypted_snapshot,
                            pactium_proof_json,
                        }) => {
                            if inbound
                                .send(Ok(RoomInbound::Snapshot(RoomInboundSnapshot {
                                    epoch,
                                    prev_state_root,
                                    delta_merkle_root,
                                    next_state_root,
                                    snapshot_cid,
                                    encrypted_snapshot,
                                    pactium_proof_json,
                                })))
                                .await
                                .is_err()
                            {
                                break RoomError::Ambiguous;
                            }
                            delivered += 1;
                        }
                        _ => break RoomError::Protocol,
                    },
                    Some(Ok(Message::Pong(_))) => awaiting_pong = false,
                    Some(Ok(Message::Close(_))) => break RoomError::Ambiguous,
                    Some(Ok(_)) => continue,
                    _ => break RoomError::Ambiguous,
                }
            }
            out = outbound.recv() => {
                match out {
                    Some(msg) => {
                        if ws.send_msg(msg).await.is_err() {
                            break RoomError::Ambiguous;
                        }
                    }
                    None => {
                        ws.close_graceful().await;
                        break RoomError::Ambiguous;
                    }
                }
            }
            _ = keepalive_tick.tick() => {
                if awaiting_pong {
                    break RoomError::Ambiguous;
                }
                if ws.send_msg(Message::Ping(Vec::new().into())).await.is_err() {
                    break RoomError::Ambiguous;
                }
                awaiting_pong = true;
            }
        }
    };
    let detached = pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some(table) = detached {
        for slot in table.into_values() {
            match slot {
                PendingOutcome::Append(tx) => {
                    if tx.send(Err(fatal.clone())).is_err() {
                        continue;
                    }
                }
                PendingOutcome::Sync(tx) => {
                    if tx.send(Err(fatal.clone())).is_err() {
                        continue;
                    }
                }
            }
        }
    }
    // All request waiters have already settled. Closing the sender after
    // a full buffer lets the receiver drain it and observe disconnection.
    match inbound.try_send(Err(fatal)) {
        Ok(()) | Err(mpsc::error::TrySendError::Closed(_) | mpsc::error::TrySendError::Full(_)) => {
        }
    }
}

fn normalize_heads(mut heads: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
    heads.sort_unstable();
    heads.dedup();
    heads
}

fn is_loopback(url: &url::Url) -> bool {
    matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "::1"))
}

fn build_room_upgrade_request(
    url: &url::Url,
    room_hex: &str,
    token: &str,
    use_tls: bool,
) -> Result<tokio_tungstenite::tungstenite::http::Request<()>, RoomError> {
    let host = url.host_str().ok_or(RoomError::Protocol)?;
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => match url.port_or_known_default() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        },
    };
    let mut ws_url = url.clone();
    ws_url
        .set_scheme(if use_tls { "wss" } else { "ws" })
        .map_err(|_| RoomError::Protocol)?;
    ws_url.set_path(&format!("/v1/rooms/{room_hex}"));
    tokio_tungstenite::tungstenite::http::Request::builder()
        .method("GET")
        .uri(ws_url.as_str())
        .header("host", authority)
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-key", generate_key())
        .header("sec-websocket-version", "13")
        .header("sec-websocket-protocol", ROOM_SUBPROTOCOL)
        .header("authorization", format!("Bearer {token}"))
        .body(())
        .map_err(|_| RoomError::Protocol)
}

fn map_ws_handshake_err(err: tokio_tungstenite::tungstenite::Error) -> RoomError {
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => match resp.status().as_u16() {
            401 | 403 => RoomError::Refused,
            _ => RoomError::Io(std::io::Error::other(format!("http {}", resp.status()))),
        },
        tokio_tungstenite::tungstenite::Error::Protocol(_) => RoomError::Protocol,
        other => RoomError::Io(std::io::Error::other(other.to_string())),
    }
}

fn room_tls_connector(extra_roots: &[PathBuf]) -> Result<TlsConnector, RoomError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for path in extra_roots {
        let pem = std::fs::read(path).map_err(RoomError::Io)?;
        let mut added = 0_u32;
        for cert in CertificateDer::pem_slice_iter(&pem[..]).flatten() {
            roots.add(cert).map_err(|_| RoomError::Protocol)?;
            added += 1;
        }
        if added == 0 {
            return Err(RoomError::Io(std::io::Error::other(format!(
                "{}: no certificates",
                path.display()
            ))));
        }
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| RoomError::Protocol)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

#[cfg(test)]
mod sync_tests {
    use super::*;

    #[tokio::test]
    async fn sync_drains_before_done_and_stops_at_the_page_boundary() {
        let (outbound, mut requests) = mpsc::channel(1);
        let (frames, inbound) = mpsc::channel(1);
        let pending = Arc::new(Mutex::new(Some(HashMap::new())));
        let mut client = BlindRoomClient {
            outbound,
            inbound,
            received: 0,
            pending: Arc::clone(&pending),
            slots: Arc::new(Semaphore::new(1)),
            next_request: 1.into(),
            room_id: [0; 32],
            initial_epoch: 0,
            initial_heads: vec![],
            initial_state_root: [0; 32],
        };
        let producer = async {
            requests.recv().await.unwrap();
            for sequence in 1..=4 {
                frames
                    .send(Ok(RoomInbound::Event(RoomInboundEvent {
                        delivery_sequence: sequence,
                        epoch: 0,
                        event_hash: [0; 32],
                        parent_hashes: vec![],
                        payload_cid: [0; 32],
                        encrypted_event: vec![1],
                        state_root: [0; 32],
                        pactium_envelope_json: None,
                    })))
                    .await
                    .unwrap();
                if sequence == 3 {
                    let mut pending = pending.lock().unwrap();
                    let (_, PendingOutcome::Sync(tx)) =
                        pending.as_mut().unwrap().drain().next().unwrap()
                    else {
                        panic!("missing sync")
                    };
                    tx.send(Ok((
                        SyncReceipt {
                            head_hashes: vec![],
                            state_root: [0; 32],
                            has_more: false,
                        },
                        sequence,
                    )))
                    .unwrap();
                }
            }
        };
        let (page, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(client.sync_page(vec![], 0, 3), producer)
        })
        .await
        .unwrap();
        assert_eq!(page.unwrap().events.len(), 3);
        assert!(
            matches!(client.next_event().await.unwrap(), RoomInbound::Event(ev) if ev.delivery_sequence == 4)
        );
        assert!(requests.try_recv().is_err());
    }
}
