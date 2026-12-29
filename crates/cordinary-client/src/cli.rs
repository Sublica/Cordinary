//! The standalone `cordinary-client` command line.
//!
//! This slice exposes the carrier directly — the minimal loop two
//! processes can close over one Station without an endpoint session.
//!
//! Commands drive both the endpoint lifecycle and the mailbox transport:
//!
//! ```text
//! cordinary-client enroll --station URL --invitation-file PATH --credentials FILE [--ca PATH]
//! cordinary-client handle --credentials FILE
//! cordinary-client send --credentials FILE --handle TOKEN [--file PATH|-] [--ca PATH]
//! cordinary-client receive --credentials FILE --spool DIR [--follow] [--ca PATH] [--reconnect-initial-ms N] [--reconnect-multiplier N] [--reconnect-cap-ms N]
//! cordinary-client init --dir DIR --authority BUNDLE
//! cordinary-client offer --dir DIR --authority BUNDLE --handle TOKEN --sequence N [--from T] [--until T] --authority-digest HEX64 [--out FILE|-]
//! cordinary-client begin --dir DIR --authority BUNDLE --offer FILE|- --reply-handle TOKEN --authority-digest HEX64 [--out FILE|-]
//! cordinary-client accept --dir DIR --authority BUNDLE --peer FILE --authority-digest HEX64 --session-handle TOKEN [--in FILE|-] [--out FILE|-]
//! cordinary-client finish --dir DIR --authority BUNDLE [--in FILE|-]
//! cordinary-client dispatch --dir DIR --role responder|initiator --authority BUNDLE --credentials FILE --handle TOKEN [--out DIR] [--ca PATH]
//! cordinary-client record-send --dir DIR --role responder|initiator --authority BUNDLE --credentials FILE --handle TOKEN [--file PATH|-] [--ca PATH]
//! cordinary-client record-read --dir DIR --role responder|initiator --authority BUNDLE --spool DIR --handle TOKEN --out DIR
//! ```
//!
//! One `--dir` is one endpoint in one role: `custody.index`,
//! `identity.json`, the shareable `peer-identity.json`, and the sealed
//! `endpoint.checkpoint` live there, so every command resumes exactly where
//! the last one committed.
//!
//! `--ca PATH` adds one trust root (PEM) for locally operated Stations with
//! development certificates; production listeners validate against the
//! system verifier.
//!
use cordinary::provider::{DigestProvider, RustCryptoProvider};
use cordinary::state::PlaintextReceiver;
use std::io::Read;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::adapters::PacketCarrierAdapter;
use crate::carrier::{Credentials, Event, HandleToken, MailboxClient, StationError, SubmitCarrier};
use crate::inbound::EndpointConsumer;
use crate::ports::Clock;
use crate::providers::FileCustody;
use crate::runtime::{
    LoopExit, PacketSink, ReconnectPolicy, Spool, Verdict, drain_pending, receive_loop,
};
use crate::session::{
    InitiatorDrive, LocalIdentity, PairingOffer, ResponderDrive, StaticTrust, SystemClock,
    load_peer_identity,
};
use crate::{AuthorityInput, Error};

mod private_output;

/// The process exit code the caller sees.
pub struct Exit(pub i32);

impl Exit {
    const USAGE: Self = Self(2);
    const FAILURE: Self = Self(1);
}

/// One invocation: parse, run, render.
pub fn run(arguments: &[String], out: &mut impl Write, err: &mut impl Write) -> Exit {
    let Some(command) = arguments.get(1) else {
        return usage(err);
    };
    if matches!(command.as_str(), "-h" | "--help" | "help") {
        return usage(err);
    }
    let options = match Options::parse(&arguments[2..]) {
        Ok(options) => options,
        Err(message) => {
            if writeln!(err, "cordinary-client: {message}").is_err() {
                return Exit::FAILURE;
            }
            return usage(err);
        }
    };
    if options.flag("help") {
        return usage(err);
    }
    if let Err(message) = private_output::validate(command, &options) {
        if writeln!(err, "cordinary-client: {message}").is_err() {
            return Exit::FAILURE;
        }
        return Exit::FAILURE;
    }
    // Multi-thread so the spawned mailbox io_loop keeps advancing while the
    // protocol thread blocks inside SubmitCarrier's private runtime.
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            if writeln!(err, "cordinary-client: tokio runtime: {error}").is_err() {
                return Exit::FAILURE;
            }
            return Exit::FAILURE;
        }
    };
    let result = dispatch(command.as_str(), &options, &runtime, out);
    match result {
        Ok(()) => Exit(0),
        Err(message) => {
            if writeln!(err, "cordinary-client: {message}").is_err() {
                return Exit::FAILURE;
            }
            Exit::FAILURE
        }
    }
}

fn usage(err: &mut impl Write) -> Exit {
    if err.write_all(
        b"usage:\n  cordinary-client enroll --station URL --invitation-file PATH --credentials FILE [--ca PATH]\n  cordinary-client handle --credentials FILE\n  cordinary-client send --credentials FILE --handle TOKEN [--file PATH|-] [--ca PATH]\n  cordinary-client receive --credentials FILE --spool DIR [--follow] [--ca PATH] [--reconnect-initial-ms N] [--reconnect-multiplier N] [--reconnect-cap-ms N]\n  cordinary-client init --dir DIR --authority BUNDLE\n  cordinary-client offer --dir DIR --authority BUNDLE --handle TOKEN --sequence N [--from T] [--until T] --authority-digest HEX64 [--out FILE|-]\n  cordinary-client begin --dir DIR --authority BUNDLE --offer FILE|- --reply-handle TOKEN --authority-digest HEX64 [--out FILE|-]\n  cordinary-client accept --dir DIR --authority BUNDLE --peer FILE --authority-digest HEX64 --session-handle TOKEN [--in FILE|-] [--out FILE|-]\n  cordinary-client finish --dir DIR --authority BUNDLE [--in FILE|-]\n  cordinary-client dispatch --dir DIR --role responder|initiator --authority BUNDLE --credentials FILE --handle TOKEN [--out DIR] [--ca PATH]\n  cordinary-client record-send --dir DIR --role responder|initiator --authority BUNDLE --credentials FILE --handle TOKEN [--file PATH|-] [--ca PATH]\n  cordinary-client record-read --dir DIR --role responder|initiator --authority BUNDLE --spool DIR --handle TOKEN --out DIR\n",
    ).is_err() { return Exit::FAILURE; }
    Exit::USAGE
}

struct Options {
    values: std::collections::BTreeMap<String, String>,
    flags: std::collections::BTreeSet<String>,
}

impl Options {
    fn parse(arguments: &[String]) -> Result<Self, String> {
        let mut options = Self {
            values: std::collections::BTreeMap::new(),
            flags: std::collections::BTreeSet::new(),
        };
        let mut index = 0;
        while index < arguments.len() {
            let argument = &arguments[index];
            let Some(name) = argument.strip_prefix("--") else {
                return Err(format!("unexpected argument: {argument}"));
            };
            if index + 1 < arguments.len() && !arguments[index + 1].starts_with("--") {
                options
                    .values
                    .insert(name.to_owned(), arguments[index + 1].clone());
                index += 2;
            } else {
                options.flags.insert(name.to_owned());
                index += 1;
            }
        }
        Ok(options)
    }

    fn require(&self, name: &str) -> Result<String, String> {
        self.values
            .get(name)
            .cloned()
            .ok_or_else(|| format!("--{name} is required"))
    }

    fn optional(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.contains(name)
    }
}

/// The operator's reconnect cadence for `receive --follow`: optional
/// `--reconnect-initial-ms`, `--reconnect-multiplier` and
/// `--reconnect-cap-ms` values layered over the library defaults.
fn reconnect_policy(options: &Options) -> Result<ReconnectPolicy, String> {
    let mut policy = ReconnectPolicy::default();
    for (name, slot) in [
        ("reconnect-initial-ms", &mut policy.initial),
        ("reconnect-cap-ms", &mut policy.cap),
    ] {
        if let Some(value) = options.optional(name) {
            let millis: u64 = value
                .parse()
                .ok()
                .filter(|millis| *millis > 0)
                .ok_or_else(|| format!("--{name} must be a positive integer of milliseconds"))?;
            *slot = Duration::from_millis(millis);
        }
    }
    if let Some(value) = options.optional("reconnect-multiplier") {
        policy.multiplier = value
            .parse::<u32>()
            .ok()
            .filter(|multiplier| *multiplier >= 1)
            .ok_or_else(|| "--reconnect-multiplier must be an integer ≥ 1".to_owned())?;
    }
    Ok(policy)
}

fn credentials_path(options: &Options) -> Result<PathBuf, String> {
    Ok(PathBuf::from(options.require("credentials")?))
}

fn credentials(options: &Options) -> Result<Credentials, String> {
    let path = credentials_path(options)?;
    Credentials::load(&path).map_err(|error| format!("--credentials: {error}"))
}

fn extra_roots(options: &Options) -> Result<Vec<PathBuf>, String> {
    Ok(match options.optional("ca") {
        Some(path) => vec![PathBuf::from(path)],
        None => vec![],
    })
}

/// Connects one mailbox client from `--credentials` (and optional `--ca`).
fn connect(options: &Options, rt: &tokio::runtime::Runtime) -> Result<Arc<MailboxClient>, String> {
    let credentials = credentials(options)?;
    let roots = extra_roots(options)?;
    rt.block_on(MailboxClient::connect(&credentials, &roots))
        .map(Arc::new)
        .map_err(station_error)
}

fn handle(options: &Options) -> Result<HandleToken, String> {
    HandleToken::parse(&options.require("handle")?)
        .map_err(|_| "invalid --handle (expected the 43-character handle token)".to_owned())
}

fn hex32(text: &str) -> Result<[u8; 32], String> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return Err(format!("expected 64 hex characters, got {}", bytes.len()));
    }
    let mut out = [0_u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(
            std::str::from_utf8(&bytes[index * 2..index * 2 + 2])
                .map_err(|_| "invalid hex".to_owned())?,
            16,
        )
        .map_err(|_| "invalid hex".to_owned())?;
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut acc, byte| {
            acc.push(DIGITS[(byte >> 4) as usize] as char);
            acc.push(DIGITS[(byte & 0xf) as usize] as char);
            acc
        })
}

fn station_error(error: StationError) -> String {
    error.to_string()
}

/// The dispatch stays synchronous: every carrier leaf call drives the
/// runtime itself, which keeps the SDK's synchronous boundary — and
/// [`SubmitCarrier`]'s private `block_on` — out of any runtime context.
fn dispatch(
    command: &str,
    options: &Options,
    rt: &tokio::runtime::Runtime,
    out: &mut impl Write,
) -> Result<(), String> {
    match command {
        "enroll" => {
            let invitation_path = options.require("invitation-file")?;
            let token = std::fs::read_to_string(&invitation_path)
                .map_err(|error| format!("--invitation-file {invitation_path}: {error}"))?
                .trim()
                .to_owned();
            let path = credentials_path(options)?;
            let credentials = Credentials::mint(options.require("station")?, token, path.clone())
                .map_err(|error| format!("credentials: {error}"))?;
            let roots = extra_roots(options)?;
            let client = rt
                .block_on(MailboxClient::connect(&credentials, &roots))
                .map_err(station_error)?;
            let mut credentials = credentials;
            credentials
                .bind_mailbox(client.mailbox_id())
                .map_err(|error| format!("credentials: {error}"))?;
            let handle = credentials
                .mailbox_id()
                .ok_or_else(|| "station did not bind a mailbox".to_owned())
                .and_then(|id| HandleToken::mint(id).map_err(|error| error.to_string()))?;
            writeln!(out, "{{\"handle\":\"{}\"}}", handle.as_text())
                .map_err(|error| error.to_string())
        }
        "handle" => {
            let credentials = credentials(options)?;
            let handle = credentials
                .mailbox_id()
                .ok_or_else(|| "credentials have no bound mailbox yet".to_owned())
                .and_then(|id| HandleToken::mint(id).map_err(|error| error.to_string()))?;
            writeln!(out, "{{\"handle\":\"{}\"}}", handle.as_text())
                .map_err(|error| error.to_string())
        }
        "send" => {
            let client = connect(options, rt)?;
            let packet = read_packet(options)?;
            rt.block_on(client.send(handle(options)?, &packet))
                .map_err(station_error)?;
            writeln!(out, "{{\"submitted\":true}}").map_err(|error| error.to_string())
        }
        "receive" => receive(options, rt, out),
        "init" => init(options, out),
        "offer" => offer(options, out),
        "begin" => begin(options, out),
        "accept" => accept(options, out),
        "finish" => finish(options, out),
        "dispatch" => flush_pending(options, rt, out),
        "record-send" => record_send(options, rt, out),
        "record-read" => record_read(options, out),
        other => Err(format!("unknown command {other}")),
    }
}

fn read_packet(options: &Options) -> Result<Vec<u8>, String> {
    match options.optional("file").unwrap_or("-") {
        "-" => {
            let mut packet = Vec::new();
            std::io::stdin()
                .read_to_end(&mut packet)
                .map_err(|error| format!("stdin: {error}"))?;
            Ok(packet)
        }
        path => std::fs::read(path).map_err(|error| format!("--file {path}: {error}")),
    }
}

/// Optional `--out`: absent means plaintexts go to the command's own writer.
fn optional_sink_dir(options: &Options) -> Option<PathBuf> {
    match options.optional("out").unwrap_or("-") {
        "-" => None,
        path => Some(PathBuf::from(path)),
    }
}

/// Receives deliveries into the local spool. Without `--follow` it drains
/// until the Station reports the mailbox empty; with `--follow` it keeps
/// the lane until SIGINT or a terminal error.
fn receive(
    options: &Options,
    rt: &tokio::runtime::Runtime,
    out: &mut impl Write,
) -> Result<(), String> {
    let credentials = credentials(options)?;
    let roots = extra_roots(options)?;
    let mut spool = Spool::open(&PathBuf::from(options.require("spool")?))
        .map_err(|error| format!("spool: {error}"))?;
    if options.flag("follow") {
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        std::thread::spawn(move || {
            let mut byte = [0_u8; 1];
            // EOF, read failure and an explicit byte all request shutdown.
            if std::io::stdin().read(&mut byte).is_err() {
                eprintln!("cordinary-client: stop input unavailable");
            }
            stop_tx.send_replace(true);
        });
        match rt.block_on(receive_loop(
            &credentials,
            &roots,
            &mut spool,
            stop_rx,
            reconnect_policy(options)?,
        )) {
            LoopExit::Stopped => {
                writeln!(out, "{{\"stopped\":true}}").map_err(|error| error.to_string())
            }
            LoopExit::Failed(error) => Err(station_error(error)),
        }
    } else {
        let mut client = rt
            .block_on(MailboxClient::connect(&credentials, &roots))
            .map_err(station_error)?;
        let mut delivered = 0_u64;
        loop {
            match rt.block_on(client.next()) {
                Ok(Event::Deliver {
                    sequence,
                    handle,
                    packet,
                }) => {
                    if spool.accept(sequence, handle, &packet) != Verdict::Done {
                        return Err("spool refused a delivery".to_owned());
                    }
                    rt.block_on(client.ack(sequence)).map_err(station_error)?;
                    delivered += 1;
                }
                Ok(Event::Drained) => break,
                Err(error) => return Err(station_error(error)),
            }
        }
        writeln!(out, "{{\"delivered\":{delivered}}}").map_err(|error| error.to_string())
    }
}

// ---------------------------------------------------------------------------
// Endpoint-session commands
// ---------------------------------------------------------------------------

fn dir_path(options: &Options) -> Result<PathBuf, String> {
    Ok(PathBuf::from(options.require("dir")?))
}

fn authority(options: &Options) -> Result<crate::VerifiedProtocolLine, String> {
    let path = options.require("authority")?;
    let bytes = std::fs::read(&path).map_err(|error| format!("--authority {path}: {error}"))?;
    AuthorityInput::new(&bytes)
        .admit()
        .map_err(|refusal| format!("authority bundle refused: {refusal}"))
}

fn authority_digest(options: &Options) -> Result<[u8; 32], String> {
    hex32(&options.require("authority-digest")?)
}

fn peer_identity(options: &Options) -> Result<cordinary::endpoint::IdentityPublic, String> {
    let path = options.require("peer")?;
    load_peer_identity(Path::new(&path)).map_err(|error| format!("--peer {path}: {error}"))
}

fn read_input(options: &Options) -> Result<Vec<u8>, String> {
    match options.optional("in").unwrap_or("-") {
        "-" => {
            let mut bytes = Vec::new();
            std::io::stdin()
                .read_to_end(&mut bytes)
                .map_err(|error| format!("stdin: {error}"))?;
            Ok(bytes)
        }
        path => std::fs::read(path).map_err(|error| format!("--in {path}: {error}")),
    }
}

fn write_output(options: &Options, bytes: &[u8], out: &mut impl Write) -> Result<(), String> {
    match options.optional("out").unwrap_or("-") {
        "-" => out.write_all(bytes).map_err(|error| error.to_string()),
        path => std::fs::write(path, bytes).map_err(|error| format!("--out {path}: {error}")),
    }
}

fn custody(dir: &Path) -> Result<FileCustody<RustCryptoProvider>, String> {
    FileCustody::open(dir, RustCryptoProvider).map_err(|refusal| format!("custody: {refusal}"))
}

fn responder_drive(options: &Options) -> Result<ResponderDrive<RustCryptoProvider>, String> {
    let line = authority(options)?;
    let dir = dir_path(options)?;
    let custody = custody(&dir)?;
    ResponderDrive::open(&dir, line, custody, RustCryptoProvider)
        .map_err(|refusal| format!("endpoint: {refusal}"))
}

fn initiator_drive(options: &Options) -> Result<InitiatorDrive<RustCryptoProvider>, String> {
    let line = authority(options)?;
    let dir = dir_path(options)?;
    let custody = custody(&dir)?;
    InitiatorDrive::open(&dir, line, custody, RustCryptoProvider)
        .map_err(|refusal| format!("endpoint: {refusal}"))
}

/// One endpoint directory's own identity; `identity.json` is private to the
/// owner and `peer-identity.json` is the shareable public descriptor.
fn init(options: &Options, out: &mut impl Write) -> Result<(), String> {
    let dir = dir_path(options)?;
    std::fs::create_dir_all(&dir).map_err(|error| format!("--dir: {error}"))?;
    #[cfg(unix)]
    {
        // Owner-only, like the credentials and spool directories.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("--dir: {error}"))?;
    }
    let mut custody = custody(&dir)?;
    let identity = match LocalIdentity::load(&dir) {
        Ok(identity) => identity,
        Err(_) => {
            let identity =
                LocalIdentity::mint(&mut custody).map_err(|error| format!("mint: {error}"))?;
            identity
                .persist(&dir)
                .map_err(|error| format!("identity.json: {error}"))?;
            identity
        }
    };
    identity
        .persist_peer(&dir)
        .map_err(|error| format!("peer-identity.json: {error}"))?;
    writeln!(
        out,
        "{{\"stateDigest\":\"{}\"}}",
        hex(&identity.public().state_digest)
    )
    .map_err(|error| error.to_string())
}

/// Responder: admit one prekey and emit the [`PairingOffer`] the initiator
/// answers. The caller publishes the bytes itself — `send` to the initiator's
/// bootstrap handle, or an out-of-band channel.
fn offer(options: &Options, out: &mut impl Write) -> Result<(), String> {
    let mut drive = responder_drive(options)?;
    let identity =
        LocalIdentity::load(&dir_path(options)?).map_err(|error| format!("identity: {error}"))?;
    let handle = handle(options)?;
    let sequence = options.optional("sequence").map_or(Ok(1_u64), |text| {
        text.parse::<u64>()
            .map_err(|_| "invalid --sequence".to_owned())
    })?;
    let now = SystemClock
        .now_unix_seconds()
        .map_err(|_| "clock unavailable".to_owned())?;
    let from = options.optional("from").map_or(Ok(now), |text| {
        text.parse::<u64>().map_err(|_| "invalid --from".to_owned())
    })?;
    let until = options.optional("until").map_or(Ok(now + 86_400), |text| {
        text.parse::<u64>()
            .map_err(|_| "invalid --until".to_owned())
    })?;
    let offer = drive
        .issue_offer(
            &identity,
            authority_digest(options)?,
            handle,
            sequence,
            from,
            until,
        )
        .map_err(|refusal| format!("offer: {refusal}"))?;
    let bytes = offer
        .encode()
        .map_err(|_| "offer encode failed".to_owned())?;
    write_output(options, &bytes, out)
}

/// Initiator: answer the offer with a [`PairingSubmission`] bound to the
/// caller's own reply handle.
fn begin(options: &Options, out: &mut impl Write) -> Result<(), String> {
    let mut drive = initiator_drive(options)?;
    let identity =
        LocalIdentity::load(&dir_path(options)?).map_err(|error| format!("identity: {error}"))?;
    let offer_bytes = match options.optional("offer").unwrap_or("-") {
        "-" => {
            let mut bytes = Vec::new();
            std::io::stdin()
                .read_to_end(&mut bytes)
                .map_err(|error| format!("stdin: {error}"))?;
            bytes
        }
        path => std::fs::read(path).map_err(|error| format!("--offer {path}: {error}"))?,
    };
    let offer =
        PairingOffer::decode(&offer_bytes).map_err(|_| "invalid pairing offer".to_owned())?;
    let reply_handle = HandleToken::parse(&options.require("reply-handle")?)
        .map_err(|_| "invalid --reply-handle".to_owned())?;
    let bytes = drive
        .begin(
            &EndpointConsumer::new(),
            &identity,
            authority_digest(options)?,
            &offer,
            reply_handle,
            &StaticTrust::for_identity(&offer.identity),
            &SystemClock,
        )
        .map_err(|refusal| format!("begin: {refusal}"))?;
    write_output(options, &bytes, out)
}

/// Responder: authenticate one claimed submission against the peer's
/// published identity and emit the [`crate::PairingReply`].
fn accept(options: &Options, out: &mut impl Write) -> Result<(), String> {
    let mut drive = responder_drive(options)?;
    let identity =
        LocalIdentity::load(&dir_path(options)?).map_err(|error| format!("identity: {error}"))?;
    let peer = peer_identity(options)?;
    let submission = read_input(options)?;
    let session_handle = HandleToken::parse(&options.require("session-handle")?)
        .map_err(|_| "invalid --session-handle".to_owned())?;
    let mut trust = StaticTrust::new();
    trust.register(peer.clone());
    let (reply, _session, _facts) = drive
        .accept(
            &EndpointConsumer::new(),
            peer,
            &identity,
            authority_digest(options)?,
            &trust,
            session_handle,
            &submission,
            &SystemClock,
        )
        .map_err(|refusal| format!("accept: {refusal}"))?;
    let bytes = reply
        .encode()
        .map_err(|_| "reply encode failed".to_owned())?;
    write_output(options, &bytes, out)
}

/// Initiator: verify the reply and report the established session handle.
fn finish(options: &Options, out: &mut impl Write) -> Result<(), String> {
    let mut drive = initiator_drive(options)?;
    let reply = read_input(options)?;
    let (accept, session_handle) = drive
        .finish(&reply)
        .map_err(|refusal| format!("finish: {refusal}"))?;
    writeln!(
        out,
        "{{\"sessionHandle\":\"{}\",\"pairSequence\":{},\"transcriptDigest\":\"{}\"}}",
        session_handle.as_text(),
        accept.pair_sequence,
        hex(&accept.transcript_digest)
    )
    .map_err(|error| error.to_string())
}

/// No-op sink passed to `EndpointSink::with_deferred_release()` during spool
/// reading; real delivery runs only after pending plaintexts are checkpointed (`P0-07`).
/// The caller's plaintext receiver: each released record lands in
/// `dir/<digest>.record`, or raw on the command's writer.
struct PlaintextSink<'a> {
    dir: Option<PathBuf>,
    out: &'a mut dyn Write,
}

impl PlaintextReceiver for PlaintextSink<'_> {
    fn release(&mut self, plaintext: &[u8]) -> Result<(), Error> {
        let failed = || Error::terminal(crate::ErrorCode::ProviderFailure, crate::Stage::Provider);
        match &self.dir {
            Some(dir) => {
                std::fs::create_dir_all(dir).map_err(|_| failed())?;
                let digest = cordinary::provider::fixed_provider().sha256(plaintext);
                crate::providers::fs::write_atomic(
                    &dir.join(format!("{}.record", hex(&digest))),
                    plaintext,
                )
                .map_err(|_| failed())
            }
            None => {
                self.out.write_all(plaintext).map_err(|_| failed())?;
                self.out.flush().map_err(|_| failed())
            }
        }
    }
}

/// Effects the standalone CLI cannot express are refused; session traffic is
/// packet-shaped here.
struct NoEffects;

impl cordinary::state::ApplicationEffects for NoEffects {
    fn apply(&mut self, _effect: &[u8]) -> Result<(), Error> {
        Err(Error::terminal(
            crate::ErrorCode::ProviderFailure,
            crate::Stage::Provider,
        ))
    }
}

/// `dispatch --dir DIR --role responder|initiator --authority FILE
/// --station URL --handle TOKEN [--out DIR]`
///
/// Drains the endpoint's durable pending ledger through the carrier: packets
/// and effects are submitted to the given handle and settled on acceptance,
/// plaintexts are released to `--out` when one is supplied. Pairing envelopes
/// written by `begin`/`accept` stay pending until this (or an embedded
/// dispatch) settles them — the ledger, not the transport, owns the retry.
fn flush_pending(
    options: &Options,
    rt: &tokio::runtime::Runtime,
    out: &mut impl Write,
) -> Result<(), String> {
    let client = connect(options, rt)?;
    let handle = handle(options)?;
    let mut carrier = PacketCarrierAdapter::new(
        SubmitCarrier::new(client, handle).map_err(|failure| format!("transport: {failure}"))?,
    );
    let mut plaintext = PlaintextSink {
        dir: optional_sink_dir(options),
        out,
    };
    let report = match options.require("role")?.as_str() {
        "responder" => {
            let mut drive = responder_drive(options)?;
            let report = drain_pending(
                drive
                    .endpoint()
                    .map_err(|refusal| format!("endpoint: {refusal}"))?,
                &mut carrier,
                &mut NoEffects,
                &mut plaintext,
            )
            .map_err(|error| format!("drain: {error:?}"))?;
            drive
                .persist()
                .map_err(|refusal| format!("persist: {refusal}"))?;
            report
        }
        "initiator" => {
            let mut drive = initiator_drive(options)?;
            let report = drain_pending(
                drive
                    .endpoint()
                    .map_err(|refusal| format!("endpoint: {refusal}"))?,
                &mut carrier,
                &mut NoEffects,
                &mut plaintext,
            )
            .map_err(|error| format!("drain: {error:?}"))?;
            drive
                .persist()
                .map_err(|refusal| format!("persist: {refusal}"))?;
            report
        }
        other => return Err(format!("unknown --role {other}")),
    };
    writeln!(
        out,
        "{{\"settled\":{},\"released\":{},\"failed\":{}}}",
        report.settled.len(),
        report.released.len(),
        report.failed.len()
    )
    .map_err(|error| error.to_string())
}

/// The responder's first send needs a fresh staged X25519 for the DH
/// ratchet step — `send_record` reports `InvalidTransition` without it, so
/// stage through the drive's custody (the same `Rc`-shared index the
/// endpoint resolves) and retry once.
fn send_record_maybe_bootstrap<R, C, S>(
    endpoint: &mut cordinary::endpoint::Endpoint<R, RustCryptoProvider, C, S>,
    mut custody: FileCustody<RustCryptoProvider>,
    plaintext: &[u8],
) -> Result<cordinary::state::PendingId, String>
where
    R: cordinary::endpoint::Role,
    C: cordinary::state::KeyCustody,
    S: cordinary::state::AtomicState<cordinary::endpoint::EndpointState>,
{
    match endpoint.send_record(plaintext, None) {
        Err(error) if error.code == crate::ErrorCode::InvalidTransition => {
            let staged = custody
                .stage(crate::ports::CustodyPurpose::X25519Private)
                .map_err(|refusal| format!("custody: {refusal}"))?;
            endpoint
                .send_record(
                    plaintext,
                    Some(cordinary::state::StagedSecretHandle::<
                        cordinary::state::X25519Private,
                    >::from_custody_token(
                        staged.custody_token()
                    )),
                )
                .map_err(|error| format!("send: {error:?}"))
        }
        other => other.map_err(|error| format!("send: {error:?}")),
    }
}

/// Sends one plaintext as a protected record to the session handle.
fn record_send(
    options: &Options,
    rt: &tokio::runtime::Runtime,
    out: &mut impl Write,
) -> Result<(), String> {
    let plaintext = read_packet(options)?;
    let client = connect(options, rt)?;
    let handle = handle(options)?;
    match options.require("role")?.as_str() {
        "responder" => {
            let mut drive = responder_drive(options)?;
            let custody = drive.custody_mut().clone();
            let pending = send_record_maybe_bootstrap(
                drive
                    .endpoint()
                    .map_err(|refusal| format!("endpoint: {refusal}"))?,
                custody,
                &plaintext,
            )?;
            drive
                .persist()
                .map_err(|refusal| format!("persist: {refusal}"))?;
            let mut carrier = PacketCarrierAdapter::new(
                SubmitCarrier::new(client, handle)
                    .map_err(|failure| format!("transport: {failure}"))?,
            );
            drive
                .endpoint()
                .map_err(|refusal| format!("endpoint: {refusal}"))?
                .dispatch_pending(pending, &mut carrier, &mut NoEffects)
                .map_err(|error| format!("dispatch: {error:?}"))?;
            drive
                .persist()
                .map_err(|refusal| format!("persist: {refusal}"))
        }
        "initiator" => {
            let mut drive = initiator_drive(options)?;
            let custody = drive.custody_mut().clone();
            let pending = send_record_maybe_bootstrap(
                drive
                    .endpoint()
                    .map_err(|refusal| format!("endpoint: {refusal}"))?,
                custody,
                &plaintext,
            )?;
            drive
                .persist()
                .map_err(|refusal| format!("persist: {refusal}"))?;
            let mut carrier = PacketCarrierAdapter::new(
                SubmitCarrier::new(client, handle)
                    .map_err(|failure| format!("transport: {failure}"))?,
            );
            drive
                .endpoint()
                .map_err(|refusal| format!("endpoint: {refusal}"))?
                .dispatch_pending(pending, &mut carrier, &mut NoEffects)
                .map_err(|error| format!("dispatch: {error:?}"))?;
            drive
                .persist()
                .map_err(|refusal| format!("persist: {refusal}"))
        }
        other => return Err(format!("unknown --role {other}")),
    }?;
    writeln!(out, "{{\"submitted\":true}}").map_err(|error| error.to_string())
}

/// Reads one handle's spool files through the resumed endpoint — the local
/// half of `receive`, with no Station traffic of its own. Committed packets
/// are deleted, permanently refused ones move to `refused/`.
fn record_read(options: &Options, out: &mut impl Write) -> Result<(), String> {
    let spool = Spool::open(&PathBuf::from(options.require("spool")?))
        .map_err(|error| format!("spool: {error}"))?;
    let handle = handle(options)?;
    let stored = spool
        .stored(handle)
        .map_err(|error| format!("spool: {error}"))?;
    let sink_dir = match options.require("out")?.as_str() {
        "-" => None,
        path => Some(PathBuf::from(path)),
    };
    match options.require("role")?.as_str() {
        "responder" => {
            let mut drive = responder_drive(options)?;
            let (received, refused) =
                process_spool_batch(&mut drive, &spool, &stored, sink_dir, out)?;
            report(out, received, refused)
        }
        "initiator" => {
            let mut drive = initiator_drive(options)?;
            let (received, refused) =
                process_spool_batch(&mut drive, &spool, &stored, sink_dir, out)?;
            report(out, received, refused)
        }
        other => Err(format!("unknown --role {other}")),
    }
}

fn report(out: &mut impl Write, received: usize, refused: usize) -> Result<(), String> {
    writeln!(out, "{{\"received\":{received},\"refused\":{refused}}}")
        .map_err(|error| error.to_string())
}

/// Processes each spool packet through the complete durable lifecycle before
/// advancing to the next packet (`R4-P0-07`):
/// `receive -> persist pending checkpoint -> write & flush output -> release/settle -> persist settled checkpoint -> ack spool`.
///
/// Processing one packet at a time guarantees `PendingKind::Plaintext(_)` from
/// packet #1 is released and settled before packet #2 enters `receive_record`,
/// preventing deterministic refusal of multi-packet spool batches.
trait DriveOps {
    fn persist_checkpoint(&self) -> Result<(), String>;
    fn pending_plaintext_ids(&mut self) -> Result<Vec<cordinary::state::PendingId>, String>;
    fn receive_one(
        &mut self,
        packet: &[u8],
        fresh: Option<cordinary::state::StagedSecretHandle<cordinary::state::X25519Private>>,
    ) -> Result<cordinary::state::PendingId, cordinary::error::Error>;
    fn release_one(
        &mut self,
        pending: cordinary::state::PendingId,
        sink: &mut PlaintextSink<'_>,
    ) -> Result<(), String>;
    fn custody_clone(&self) -> FileCustody<RustCryptoProvider>;
}

impl DriveOps for crate::session::ResponderDrive<RustCryptoProvider> {
    fn persist_checkpoint(&self) -> Result<(), String> {
        self.persist()
            .map_err(|refusal| format!("persist: {refusal}"))
    }
    fn pending_plaintext_ids(&mut self) -> Result<Vec<cordinary::state::PendingId>, String> {
        Ok(self
            .endpoint()
            .map_err(|refusal| format!("endpoint: {refusal}"))?
            .pending_items()
            .map_err(|error| format!("pending_items: {error:?}"))?
            .into_iter()
            .filter(|item| matches!(item.kind(), cordinary::state::PendingKind::Plaintext(_)))
            .map(|item| item.id())
            .collect())
    }
    fn receive_one(
        &mut self,
        packet: &[u8],
        fresh: Option<cordinary::state::StagedSecretHandle<cordinary::state::X25519Private>>,
    ) -> Result<cordinary::state::PendingId, cordinary::error::Error> {
        self.endpoint()
            .map_err(|_| {
                cordinary::error::Error::terminal(
                    crate::ErrorCode::ProviderFailure,
                    crate::Stage::Provider,
                )
            })?
            .receive_record(packet, fresh)
    }
    fn release_one(
        &mut self,
        pending: cordinary::state::PendingId,
        sink: &mut PlaintextSink<'_>,
    ) -> Result<(), String> {
        self.endpoint()
            .map_err(|refusal| format!("endpoint: {refusal}"))?
            .release_pending_plaintext(pending, sink)
            .map_err(|error| format!("plaintext output: {error}"))
    }
    fn custody_clone(&self) -> FileCustody<RustCryptoProvider> {
        self.custody().clone()
    }
}

impl DriveOps for crate::session::InitiatorDrive<RustCryptoProvider> {
    fn persist_checkpoint(&self) -> Result<(), String> {
        self.persist()
            .map_err(|refusal| format!("persist: {refusal}"))
    }
    fn pending_plaintext_ids(&mut self) -> Result<Vec<cordinary::state::PendingId>, String> {
        Ok(self
            .endpoint()
            .map_err(|refusal| format!("endpoint: {refusal}"))?
            .pending_items()
            .map_err(|error| format!("pending_items: {error:?}"))?
            .into_iter()
            .filter(|item| matches!(item.kind(), cordinary::state::PendingKind::Plaintext(_)))
            .map(|item| item.id())
            .collect())
    }
    fn receive_one(
        &mut self,
        packet: &[u8],
        fresh: Option<cordinary::state::StagedSecretHandle<cordinary::state::X25519Private>>,
    ) -> Result<cordinary::state::PendingId, cordinary::error::Error> {
        self.endpoint()
            .map_err(|_| {
                cordinary::error::Error::terminal(
                    crate::ErrorCode::ProviderFailure,
                    crate::Stage::Provider,
                )
            })?
            .receive_record(packet, fresh)
    }
    fn release_one(
        &mut self,
        pending: cordinary::state::PendingId,
        sink: &mut PlaintextSink<'_>,
    ) -> Result<(), String> {
        self.endpoint()
            .map_err(|refusal| format!("endpoint: {refusal}"))?
            .release_pending_plaintext(pending, sink)
            .map_err(|error| format!("plaintext output: {error}"))
    }
    fn custody_clone(&self) -> FileCustody<RustCryptoProvider> {
        self.custody().clone()
    }
}

fn is_transient_or_pending_error(error: &cordinary::error::Error) -> bool {
    error.retryable
        || matches!(
            error.code,
            crate::ErrorCode::ProviderFailure
                | crate::ErrorCode::InvalidTransition
                | crate::ErrorCode::Conflict
        )
        || matches!(error.stage, crate::Stage::Provider | crate::Stage::Commit)
}

fn process_spool_batch<D: DriveOps>(
    drive: &mut D,
    spool: &Spool,
    stored: &[(u64, PathBuf)],
    sink_dir: Option<PathBuf>,
    out: &mut dyn Write,
) -> Result<(usize, usize), String> {
    let mut received = 0_usize;
    let mut refused = 0_usize;
    // R4-P1-07: Before reading any new spool packets, drain, write/flush,
    // settle, and persist any restored `PendingKind::Plaintext(_)` left over
    // from a prior mid-delivery crash.
    for pending in drive.pending_plaintext_ids()? {
        let mut sink = PlaintextSink {
            dir: sink_dir.clone(),
            out,
        };
        drive.release_one(pending, &mut sink)?;
        drive.persist_checkpoint()?;
        received += 1;
    }
    for (_seq, path) in stored {
        let packet = spool
            .peek(path)
            .map_err(|error| format!("{path:?}: {error}"))?;
        let mut custody = drive.custody_clone();
        let fresh = custody
            .stage(crate::ports::CustodyPurpose::X25519Private)
            .ok()
            .map(|handle| {
                cordinary::state::StagedSecretHandle::<cordinary::state::X25519Private>::from_custody_token(
                    handle.custody_token(),
                )
            });
        let outcome = drive.receive_one(&packet, fresh);
        match outcome {
            Ok(pending) => {
                // 1. Persist pending plaintext + updated ratchet checkpoint BEFORE
                //    releasing plaintext or deleting the replaced private key.
                drive.persist_checkpoint()?;
                // 2. Write & flush plaintext and settle the pending item.
                let mut sink = PlaintextSink {
                    dir: sink_dir.clone(),
                    out,
                };
                drive.release_one(pending, &mut sink)?;
                // 3. Persist settled checkpoint BEFORE acknowledging the spool file.
                drive.persist_checkpoint()?;
                spool
                    .ack(path, false)
                    .map_err(|error| format!("spool: {error}"))?;
                received += 1;
            }
            Err(error) if is_transient_or_pending_error(&error) => {
                // R4-P1-07: Keep spool entry in place on transient I/O,
                // provider, or pending-state errors so a retry preserves order.
                return Err(format!("deferred: {error}"));
            }
            Err(_) => {
                spool
                    .ack(path, true)
                    .map_err(|error| format!("spool: {error}"))?;
                refused += 1;
            }
        }
    }
    Ok((received, refused))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cordinary::artifact::AuthorityBundle;
    use cordinary::state::{ApplicationEffects, PacketCarrier};

    struct VecCarrier(Vec<Vec<u8>>);
    impl PacketCarrier for VecCarrier {
        fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
            self.0.push(packet.to_vec());
            Ok(())
        }
    }
    struct IgnoreEffects;
    impl ApplicationEffects for IgnoreEffects {
        fn apply(&mut self, _effect: &[u8]) -> Result<(), Error> {
            Ok(())
        }
    }

    #[test]
    fn r4_p0_07_multi_packet_spool_batch_delivers_all_three_with_zero_refused() {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "cordinary-cli-spool-r4-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let responder_dir = root.join("responder");
        let initiator_dir = root.join("initiator");
        let spool_dir = root.join("spool");
        let out_dir = root.join("out");
        for d in [&responder_dir, &initiator_dir, &spool_dir, &out_dir] {
            std::fs::create_dir_all(d).unwrap();
        }

        let bundle_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../artifacts/v1/cordinary.bundle.json");
        let bundle_bytes = std::fs::read(&bundle_path).expect("cordinary.bundle.json exists");
        let line = AuthorityBundle::new(&bundle_bytes)
            .admit()
            .expect("bundle verifies");

        let consumer = EndpointConsumer::new();
        let clock = SystemClock;
        let responder_authority = [81; 32];
        let initiator_authority = [82; 32];
        let mut r_custody = FileCustody::open(&responder_dir, RustCryptoProvider).unwrap();
        let mut i_custody = FileCustody::open(&initiator_dir, RustCryptoProvider).unwrap();
        let r_id = LocalIdentity::mint(&mut r_custody).unwrap();
        let i_id = LocalIdentity::mint(&mut i_custody).unwrap();
        let mut responder =
            ResponderDrive::open(&responder_dir, line.clone(), r_custody, RustCryptoProvider)
                .unwrap();
        let mut initiator =
            InitiatorDrive::open(&initiator_dir, line, i_custody, RustCryptoProvider).unwrap();

        let now = clock.now_unix_seconds().unwrap();
        let offer = responder
            .issue_offer(
                &r_id,
                responder_authority,
                HandleToken::from_bytes([0x11; 32]),
                1,
                now - 60,
                now + 3_600,
            )
            .unwrap();
        let offer = PairingOffer::decode(&offer.encode().unwrap()).unwrap();
        let submission = initiator
            .begin(
                &consumer,
                &i_id,
                initiator_authority,
                &offer,
                HandleToken::from_bytes([0x22; 32]),
                &StaticTrust::for_identity(&offer.identity),
                &clock,
            )
            .unwrap();
        let mut r_trust = StaticTrust::new();
        r_trust.register(i_id.public().clone());
        let session_handle = HandleToken::from_bytes([0x33; 32]);
        let (reply, _session, _facts) = responder
            .accept(
                &consumer,
                i_id.public().clone(),
                &r_id,
                responder_authority,
                &r_trust,
                session_handle,
                &submission,
                &clock,
            )
            .unwrap();
        let (_accept, _handle) = initiator.finish(&reply.encode().unwrap()).unwrap();

        let payloads: [&[u8]; 3] = [b"pkt-one", b"pkt-two", b"pkt-three"];
        let mut carrier = VecCarrier(Vec::new());
        for payload in payloads {
            let pending = initiator
                .endpoint()
                .unwrap()
                .send_record(payload, None)
                .unwrap();
            initiator
                .endpoint()
                .unwrap()
                .dispatch_pending(pending, &mut carrier, &mut IgnoreEffects)
                .unwrap();
            initiator.persist().unwrap();
        }
        assert_eq!(carrier.0.len(), 3);

        let mut spool = Spool::open(&spool_dir).unwrap();
        for (idx, packet) in carrier.0.iter().enumerate() {
            assert!(matches!(
                spool.accept((idx + 1) as u64, session_handle, packet),
                Verdict::Done
            ));
        }
        let stored = spool.stored(session_handle).unwrap();
        assert_eq!(stored.len(), 3);

        let mut stdout = Vec::new();
        let (received, refused) = process_spool_batch(
            &mut responder,
            &spool,
            &stored,
            Some(out_dir.clone()),
            &mut stdout,
        )
        .expect("3-packet spool batch must succeed");
        assert_eq!(received, 3);
        assert_eq!(refused, 0);

        let mut got_payloads: Vec<Vec<u8>> = std::fs::read_dir(&out_dir)
            .unwrap()
            .map(|e| std::fs::read(e.unwrap().path()).unwrap())
            .collect();
        got_payloads.sort();
        assert_eq!(
            got_payloads,
            vec![
                b"pkt-one".to_vec(),
                b"pkt-three".to_vec(),
                b"pkt-two".to_vec()
            ]
        );

        assert!(spool.stored(session_handle).unwrap().is_empty());
        let refused_dir = spool_dir.join(session_handle.as_text()).join("refused");
        let refused_count = if refused_dir.is_dir() {
            std::fs::read_dir(refused_dir).unwrap().count()
        } else {
            0
        };
        assert_eq!(refused_count, 0, "refused/ must contain 0 files");

        if let Err(error) = std::fs::remove_dir_all(&root)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("test cleanup: {}", error.kind());
        }
    }

    #[test]
    fn r4_p1_07_drains_restored_pending_plaintext_before_new_spool_packet_and_preserves_transient_errors()
     {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(100);
        let root = std::env::temp_dir().join(format!(
            "cordinary-cli-spool-r4-p1-07-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let responder_dir = root.join("responder");
        let initiator_dir = root.join("initiator");
        let spool_dir = root.join("spool");
        let out_dir = root.join("out");
        for d in [&responder_dir, &initiator_dir, &spool_dir, &out_dir] {
            std::fs::create_dir_all(d).unwrap();
        }

        let bundle_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../artifacts/v1/cordinary.bundle.json");
        let bundle_bytes = std::fs::read(&bundle_path).expect("cordinary.bundle.json exists");
        let line = AuthorityBundle::new(&bundle_bytes)
            .admit()
            .expect("bundle verifies");

        let consumer = EndpointConsumer::new();
        let clock = SystemClock;
        let r_custody = FileCustody::open(&responder_dir, RustCryptoProvider).unwrap();
        let mut i_custody = FileCustody::open(&initiator_dir, RustCryptoProvider).unwrap();
        let mut r_custody_mut = r_custody.clone();
        let r_id = LocalIdentity::mint(&mut r_custody_mut).unwrap();
        let i_id = LocalIdentity::mint(&mut i_custody).unwrap();
        let mut responder =
            ResponderDrive::open(&responder_dir, line.clone(), r_custody, RustCryptoProvider)
                .unwrap();
        let mut initiator =
            InitiatorDrive::open(&initiator_dir, line.clone(), i_custody, RustCryptoProvider)
                .unwrap();

        let now = clock.now_unix_seconds().unwrap();
        let offer = responder
            .issue_offer(
                &r_id,
                [91; 32],
                HandleToken::from_bytes([0x41; 32]),
                1,
                now - 60,
                now + 3_600,
            )
            .unwrap();
        let offer = PairingOffer::decode(&offer.encode().unwrap()).unwrap();
        let submission = initiator
            .begin(
                &consumer,
                &i_id,
                [92; 32],
                &offer,
                HandleToken::from_bytes([0x42; 32]),
                &StaticTrust::for_identity(&offer.identity),
                &clock,
            )
            .unwrap();
        let mut r_trust = StaticTrust::new();
        r_trust.register(i_id.public().clone());
        let session_handle = HandleToken::from_bytes([0x43; 32]);
        let (reply, _, _) = responder
            .accept(
                &consumer,
                i_id.public().clone(),
                &r_id,
                [91; 32],
                &r_trust,
                session_handle,
                &submission,
                &clock,
            )
            .unwrap();
        initiator.finish(&reply.encode().unwrap()).unwrap();

        let mut carrier = VecCarrier(Vec::new());
        for payload in [b"before-crash".as_slice(), b"after-restart".as_slice()] {
            let pending = initiator
                .endpoint()
                .unwrap()
                .send_record(payload, None)
                .unwrap();
            initiator
                .endpoint()
                .unwrap()
                .dispatch_pending(pending, &mut carrier, &mut IgnoreEffects)
                .unwrap();
            initiator.persist().unwrap();
        }
        assert_eq!(carrier.0.len(), 2);

        // Simulate crash AFTER receive_record + persist_checkpoint, BEFORE release_one:
        let _pending_id = responder
            .endpoint()
            .unwrap()
            .receive_record(&carrier.0[0], None)
            .unwrap();
        responder.persist().unwrap();
        drop(responder);

        // Reopen responder from disk: restored state carries PendingKind::Plaintext(_).
        let reopened_custody = FileCustody::open(&responder_dir, RustCryptoProvider).unwrap();
        let mut reopened =
            ResponderDrive::open(&responder_dir, line, reopened_custody, RustCryptoProvider)
                .unwrap();

        let mut spool = Spool::open(&spool_dir).unwrap();
        assert!(matches!(
            spool.accept(2, session_handle, &carrier.0[1]),
            Verdict::Done
        ));
        let stored = spool.stored(session_handle).unwrap();
        assert_eq!(stored.len(), 1);

        let mut stdout = Vec::new();
        let (received, refused) = process_spool_batch(
            &mut reopened,
            &spool,
            &stored,
            Some(out_dir.clone()),
            &mut stdout,
        )
        .expect("restart must drain restored pending plaintext before processing packet #2");
        assert_eq!(received, 2);
        assert_eq!(refused, 0);
        assert!(spool.stored(session_handle).unwrap().is_empty());

        let mut got_payloads: Vec<Vec<u8>> = std::fs::read_dir(&out_dir)
            .unwrap()
            .map(|e| std::fs::read(e.unwrap().path()).unwrap())
            .collect();
        got_payloads.sort();
        assert_eq!(
            got_payloads,
            vec![b"after-restart".to_vec(), b"before-crash".to_vec()]
        );

        // Verify transient/provider/pending-state error preserves spool file in place.
        struct TransientDrive {
            custody: FileCustody<RustCryptoProvider>,
        }
        impl DriveOps for TransientDrive {
            fn persist_checkpoint(&self) -> Result<(), String> {
                Ok(())
            }
            fn pending_plaintext_ids(
                &mut self,
            ) -> Result<Vec<cordinary::state::PendingId>, String> {
                Ok(vec![])
            }
            fn receive_one(
                &mut self,
                _packet: &[u8],
                _fresh: Option<
                    cordinary::state::StagedSecretHandle<cordinary::state::X25519Private>,
                >,
            ) -> Result<cordinary::state::PendingId, cordinary::error::Error> {
                Err(cordinary::error::Error::terminal(
                    crate::ErrorCode::ProviderFailure,
                    crate::Stage::Provider,
                ))
            }
            fn release_one(
                &mut self,
                _pending: cordinary::state::PendingId,
                _sink: &mut PlaintextSink<'_>,
            ) -> Result<(), String> {
                Ok(())
            }
            fn custody_clone(&self) -> FileCustody<RustCryptoProvider> {
                self.custody.clone()
            }
        }
        assert!(matches!(
            spool.accept(3, session_handle, b"transient-packet"),
            Verdict::Done
        ));
        let stored_transient = spool.stored(session_handle).unwrap();
        let mut tdrive = TransientDrive {
            custody: FileCustody::open(&responder_dir, RustCryptoProvider).unwrap(),
        };
        assert!(
            process_spool_batch(&mut tdrive, &spool, &stored_transient, None, &mut stdout).is_err()
        );
        assert_eq!(
            spool.stored(session_handle).unwrap().len(),
            1,
            "transient provider error MUST keep spool entry in place"
        );
        let refused_dir = spool_dir.join(session_handle.as_text()).join("refused");
        let refused_count = if refused_dir.is_dir() {
            std::fs::read_dir(refused_dir).unwrap().count()
        } else {
            0
        };
        assert_eq!(
            refused_count, 0,
            "transient error must not move packet to refused/"
        );

        if let Err(error) = std::fs::remove_dir_all(&root)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("test cleanup: {}", error.kind());
        }
    }

    #[test]
    fn p1_04_file_custody_refuses_low_order_dh_packet_and_delivers_next_valid_packet() {
        let root = std::env::temp_dir().join(format!(
            "cordinary-p1-04-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let responder_dir = root.join("responder");
        let initiator_dir = root.join("initiator");
        let spool_dir = root.join("spool");
        let out_dir = root.join("out");
        std::fs::create_dir_all(&responder_dir).unwrap();
        std::fs::create_dir_all(&initiator_dir).unwrap();
        std::fs::create_dir_all(&spool_dir).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();

        let bundle_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../artifacts/v1/cordinary.bundle.json");
        let bundle_bytes = std::fs::read(&bundle_path).expect("cordinary.bundle.json exists");
        let line = AuthorityBundle::new(&bundle_bytes)
            .admit()
            .expect("bundle verifies");
        let clock = SystemClock;
        let consumer = EndpointConsumer::new();
        let r_custody = FileCustody::open(&responder_dir, RustCryptoProvider).unwrap();
        let mut i_custody = FileCustody::open(&initiator_dir, RustCryptoProvider).unwrap();
        let mut r_custody_mut = r_custody.clone();
        let r_id = LocalIdentity::mint(&mut r_custody_mut).unwrap();
        let i_id = LocalIdentity::mint(&mut i_custody).unwrap();
        let mut responder =
            ResponderDrive::open(&responder_dir, line.clone(), r_custody, RustCryptoProvider)
                .unwrap();
        let mut initiator =
            InitiatorDrive::open(&initiator_dir, line, i_custody, RustCryptoProvider).unwrap();

        let now = clock.now_unix_seconds().unwrap();
        let offer = responder
            .issue_offer(
                &r_id,
                [93; 32],
                HandleToken::from_bytes([0x51; 32]),
                1,
                now - 60,
                now + 3_600,
            )
            .unwrap();
        let offer = PairingOffer::decode(&offer.encode().unwrap()).unwrap();
        let submission = initiator
            .begin(
                &consumer,
                &i_id,
                [94; 32],
                &offer,
                HandleToken::from_bytes([0x52; 32]),
                &StaticTrust::for_identity(&offer.identity),
                &clock,
            )
            .unwrap();
        let mut r_trust = StaticTrust::new();
        r_trust.register(i_id.public().clone());
        let session_handle = HandleToken::from_bytes([0x53; 32]);
        let (reply, _, _) = responder
            .accept(
                &consumer,
                i_id.public().clone(),
                &r_id,
                [93; 32],
                &r_trust,
                session_handle,
                &submission,
                &clock,
            )
            .unwrap();
        initiator.finish(&reply.encode().unwrap()).unwrap();

        let mut carrier = VecCarrier(Vec::new());
        let pending = initiator
            .endpoint()
            .unwrap()
            .send_record(b"valid-after-bad-dh", None)
            .unwrap();
        initiator
            .endpoint()
            .unwrap()
            .dispatch_pending(pending, &mut carrier, &mut IgnoreEffects)
            .unwrap();
        initiator.persist().unwrap();
        let valid_packet = carrier.0.remove(0);

        // Craft a packet with a low-order all-zero X25519 peer DH public key:
        // header format is CBOR map { 1: bstr(32), 2: uint(pn), 3: uint(n) }.
        // Replacing the 32-byte DH key in the valid packet triggers permanent
        // AuthenticationFailed inside FileCustody::x25519 (NOT Unavailable).
        let mut bad_dh_packet = valid_packet.clone();
        let mut replaced = false;
        if let Some(pos) = bad_dh_packet.windows(2).position(|w| w == [0x58, 0x20]) {
            bad_dh_packet[pos + 2..pos + 34].fill(0);
            replaced = true;
        }
        assert!(replaced, "expected 32-byte X25519 DH key in ratchet header");

        let mut spool = Spool::open(&spool_dir).unwrap();
        assert!(matches!(
            spool.accept(1, session_handle, &bad_dh_packet),
            Verdict::Done
        ));
        assert!(matches!(
            spool.accept(2, session_handle, &valid_packet),
            Verdict::Done
        ));
        let stored = spool.stored(session_handle).unwrap();
        assert_eq!(stored.len(), 2);

        let mut stdout = Vec::new();
        let (received, refused) = process_spool_batch(
            &mut responder,
            &spool,
            &stored,
            Some(out_dir.clone()),
            &mut stdout,
        )
        .expect("low-order DH packet must be refused without stalling ordered spool");
        assert_eq!(received, 1);
        assert_eq!(refused, 1);
        assert!(spool.stored(session_handle).unwrap().is_empty());

        let refused_dir = spool_dir.join(session_handle.as_text()).join("refused");
        assert_eq!(std::fs::read_dir(refused_dir).unwrap().count(), 1);
        let got: Vec<Vec<u8>> = std::fs::read_dir(&out_dir)
            .unwrap()
            .map(|e| std::fs::read(e.unwrap().path()).unwrap())
            .collect();
        assert_eq!(got, vec![b"valid-after-bad-dh".to_vec()]);

        if let Err(error) = std::fs::remove_dir_all(&root)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("test cleanup: {}", error.kind());
        }
    }
}
