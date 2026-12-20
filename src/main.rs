use std::env;
use std::error::Error;
use std::io::Write;

use arti_client::config::CfgPath;
use arti_client::{StreamPrefs, TorClient, TorClientConfig};
use crossterm::event::{Event, EventStream, KeyCode, KeyEventKind};
use futures::StreamExt;
use safelog::DisplayRedacted;
use tor_cell::relaycell::msg::Connected;
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::handle_rend_requests;
use tor_rtcompat::PreferredRuntime;

use tor_hsservice::status::State;

mod cli;
mod files;
mod fingerprint;
mod launcher;
mod noise_peer;
mod paths;
mod progress;
mod prefs;
mod storage;
mod transports;
mod tui;

use crossterm::{
    cursor::MoveTo,
    execute,
    terminal::{Clear, ClearType},
};
use noise_peer::NoisePeer;
use std::path::PathBuf;
use std::process;
use std::sync::OnceLock;
use storage::{MessageDirection, Storage, clear_history};
use zeroize::Zeroize;
use chrono::Local;

const PATTERN: &str = "Noise_NN_25519_ChaChaPoly_BLAKE2s";
const CONNECT_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(10);
// Onion connections normally complete in seconds; past this, a fresh
// attempt usually gets there faster than continuing to wait.
const CONNECT_ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);
// Shows "away" to the peer after this long without input.
const IDLE_AWAY: std::time::Duration = std::time::Duration::from_secs(5 * 60);
// Each connection allows one password guess, so after a failed attempt the
// listener waits before accepting the next one: 2s, 4s, 8s, ... up to 5 min.
const AUTH_BACKOFF_MAX_SECS: u64 = 300;

/// How Tor was started, for /status.
#[derive(Clone, Copy)]
struct TorInfo {
    bootstrap_secs: f64,
    bridges: usize,
}

struct StatusContext {
    tor: TorInfo,
    identity_persist: bool,
    onion_addr: Option<String>,
    history_saving: bool,
    peer_version: Option<(u8, u8, u8)>,
}
// The temporary Tor state directory of a session without --persist, so the
// panic wipe can remove it: exiting from the wipe skips the TempDir's cleanup.
static EPHEMERAL_TOR_DIR: OnceLock<PathBuf> = OnceLock::new();

fn build_tor_config(
    profile: Option<&str>,
    bridges: &[String],
    keep_tor_cache: bool,
) -> Result<(TorClientConfig, Option<tempfile::TempDir>), Box<dyn Error>> {
    let mut builder = TorClientConfig::builder();
    let mut tmp_dir = None;

    // Tor's cache records the bridges it uses, so with bridges a session
    // keeps its cache to itself instead of using the shared one.
    let (state_dir, cache_dir) = if let Some(name) = profile {
        progress::say(format!("profile: {} ({})", name, paths::profile_dir(name)?.display()));
        let cache = if bridges.is_empty() {
            paths::shared_tor_cache()?
        } else {
            paths::profile_tor_cache_dir(name)?
        };
        (paths::profile_tor_state_dir(name)?, cache)
    } else {
        // Arti falls back to its own default directories if none are set, so
        // point it at a temporary directory that is removed on exit.
        progress::say("temporary session: new onion address, no history".to_string());
        let tmp = tempfile::tempdir()?;
        let _ = EPHEMERAL_TOR_DIR.set(tmp.path().to_path_buf());
        let cache = if keep_tor_cache && bridges.is_empty() {
            progress::say("using the kept list of tor relays".to_string());
            paths::shared_tor_cache()?
        } else {
            if keep_tor_cache {
                progress::say("bridges in use: tor's relay list is not kept, since it would record them".to_string());
            }
            tmp.path().join("cache")
        };
        let dirs = (tmp.path().join("state"), cache);
        tmp_dir = Some(tmp);
        dirs
    };
    builder.storage().state_dir(CfgPath::new_literal(state_dir));
    builder.storage().cache_dir(CfgPath::new_literal(cache_dir));

    for line in bridges {
        let bridge: arti_client::config::BridgeConfigBuilder = line.parse()?;
        builder.bridges().bridges().push(bridge);
    }

    // Each program providing a transport the bridges use, with the
    // transports it is used for.
    let mut programs: Vec<(PathBuf, Vec<String>)> = Vec::new();
    for transport in bridges.iter().filter_map(|b| transports::transport_of(b)) {
        let path = transports::find(transport).ok_or_else(|| transports::missing(transport))?;
        match programs.iter_mut().find(|(p, _)| *p == path) {
            Some((_, names)) if names.iter().any(|n| n == transport) => {}
            Some((_, names)) => names.push(transport.to_string()),
            None => programs.push((path, vec![transport.to_string()])),
        }
    }
    for (path, names) in programs {
        progress::say(format!("{} bridges: using {}", names.join(", "), path.display()));
        let mut transport = arti_client::config::pt::TransportConfigBuilder::default();
        transport
            .protocols(names.iter().map(|n| n.parse()).collect::<Result<_, _>>()?)
            .path(CfgPath::new_literal(path))
            .run_on_startup(false);
        builder.bridges().transports().push(transport);
    }

    Ok((builder.build()?, tmp_dir))
}

fn perform_panic_and_exit(storage: Option<Storage>) -> Result<(), Box<dyn Error>> {
    use std::io::Write;

    if let Some(s) = storage {
        s.wipe();
    }

    let mut dirs: Vec<PathBuf> = Vec::new();
    dirs.extend(paths::data_dir().ok());
    dirs.extend(paths::tor_cache_dir().ok());
    dirs.extend(paths::files_dir().ok());
    dirs.extend(EPHEMERAL_TOR_DIR.get().cloned());
    for dir in dirs.iter().filter(|d| d.exists()) {
        zero_directory_contents(dir);
        let _ = std::fs::remove_dir_all(dir);
    }

    // Files from circuitchat before 2.1, kept next to the executable.
    for item in paths::legacy_items(true) {
        if item.is_dir() {
            zero_directory_contents(&item);
            let _ = std::fs::remove_dir_all(&item);
        } else {
            let _ = storage::zero_and_delete_file(&item);
        }
    }

    let _ = ratatui::restore();
    let _ = execute!(std::io::stdout(), Clear(ClearType::All), MoveTo(0, 0));
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    process::exit(1);
}

fn zero_directory_contents(dir: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            zero_directory_contents(&path);
        } else if path.is_file() {
            let _ = crate::storage::zero_and_delete_file(&path);
        }
    }
}

async fn chat_loop<T>(
    mut np: NoisePeer<T>,
    storage: &mut Option<Storage>,
    initial_status: &str,
    status_ctx: &mut StatusContext,
    session_timeout_mins: u64,
) -> Result<(), Box<dyn Error>>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sized + 'static,
{
    let mut terminal = ratatui::init();
    let initial_settings = storage
        .as_ref()
        .map(|s| prefs::Prefs::load(s).settings)
        .unwrap_or_default();
    let mut app = tui::App::new(initial_status, initial_settings);
    app.session_fingerprint = Some(np.session_fingerprint.clone());

    let session_deadline_tokio = if session_timeout_mins > 0 {
        Some(
            tokio::time::Instant::now() + std::time::Duration::from_secs(session_timeout_mins * 60),
        )
    } else {
        None
    };
    let session_deadline_std = if session_timeout_mins > 0 {
        Some(std::time::Instant::now() + std::time::Duration::from_secs(session_timeout_mins * 60))
    } else {
        None
    };
    app.session_deadline = session_deadline_std;

    if let Some(ref s) = *storage {
        if let Ok(messages) = s.load_history() {
            for msg in messages {
                app.add_plain_message(
                    msg.direction,
                    String::from_utf8_lossy(&msg.content).to_string(),
                    tui::format_timestamp(msg.timestamp),
                );
            }
        }
    }
    terminal.draw(|f| app.draw(f))?;
    app.scroll_to_bottom();
    let _ = np.send(&files::encode_version_negotiate()).await;
    if let Ok(Ok(msg)) =
        tokio::time::timeout(std::time::Duration::from_millis(250), np.recv()).await
    {
        if let files::ParsedMessage::VersionNegotiate {
            major,
            minor,
            patch,
        } = files::parse_message(&msg)
        {
            status_ctx.peer_version = Some((major, minor, patch));
            let (our_major, our_minor, our_patch) = files::protocol_version();
            if major != our_major || minor != our_minor || patch != our_patch {
                let mut warn = format!(
                    "warning: peer protocol {}.{}.{} differs from local {}.{}.{}",
                    major, minor, patch, our_major, our_minor, our_patch
                );
                if major != our_major {
                    warn = format!("INCOMPATIBLE MAJOR VERSION - {}", warn);
                }
                app.add_plain_message(
                    MessageDirection::System,
                    warn,
                    tui::now_timestamp(),
                );
            }
        }
    }
    let mut events = EventStream::new();
    let mut incoming_file: Option<files::IncomingFile> = None;
    let mut outgoing_file: Option<files::OutgoingFile> = None;
    let mut pending_offer: Option<files::OutgoingFile> = None;
    let mut last_input_empty = true;

    let mut last_activity = tokio::time::Instant::now();
    let mut is_away = false;
    let idle_away_duration = Some(IDLE_AWAY);

    let mut ping_interval = tokio::time::interval(std::time::Duration::from_secs(15));
    ping_interval.reset();
    let mut session_tick = tokio::time::interval(std::time::Duration::from_secs(1));
    session_tick.reset();
    let mut last_pong = tokio::time::Instant::now();
    let ping_timeout = std::time::Duration::from_secs(45);
    let mut peer_responding = true;
    let mut awaiting_ping_response = false;
    app.add_plain_message(
            MessageDirection::System,
            "compare the fingerprint at the bottom with your peer's. if it is the same, the connection is secure.".to_string(),
            tui::now_timestamp(),
        );
    loop {
        terminal.draw(|f| app.draw(f))?;

        // file mode
        if outgoing_file.is_some() {
            let cancelled = tokio::select! {
                biased;
                event = events.next() => {
                    matches!(
                        event,
                        Some(Ok(Event::Key(crossterm::event::KeyEvent {
                            code: KeyCode::Esc,
                            kind: KeyEventKind::Press,
                            ..
                        })))
                    )
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(1)) => false,
            };

            if cancelled {
                let _ = np.send(&files::encode_cancel()).await;
                let out = outgoing_file.take().unwrap();
                app.add_plain_message(
                    MessageDirection::Sent,
                    format!("[file] cancelled sending {}", out.name),
                    tui::now_timestamp(),
                );
                app.clear_send_progress();
                continue;
            }

            let result = outgoing_file.as_mut().unwrap().read_next_chunk();
            match result {
                Ok(Some(data)) => {
                    if let Err(e) = np.send(&files::encode_chunk(&data)).await {
                        app.add_plain_message(
                            MessageDirection::Sent,
                            format!("[file] send error: {}", e),
                            tui::now_timestamp(),
                        );
                        app.clear_send_progress();
                        outgoing_file = None;
                    } else {
                        let sent = outgoing_file.as_ref().unwrap().sent;
                        app.update_send_progress(sent);
                    }
                }
                Ok(None) => {
                    let _ = np.send(&files::encode_done()).await;
                    let out = outgoing_file.take().unwrap();
                    app.add_plain_message(
                        MessageDirection::Sent,
                        format!(
                            "[file] sent {} ({})",
                            out.name,
                            files::format_size(out.size)
                        ),
                        tui::now_timestamp(),
                    );
                    app.clear_send_progress();
                }
                Err(e) => {
                    app.add_plain_message(
                        MessageDirection::Sent,
                        format!("[file] read error: {}", e),
                        tui::now_timestamp(),
                    );
                    app.clear_send_progress();
                    outgoing_file = None;
                }
            }
            continue;
        }
        // normal mode
        tokio::select! {
            _ = session_tick.tick() => {
                if let Some(idle_dur) = idle_away_duration {
                    if !is_away && last_activity.elapsed() >= idle_dur {
                        is_away = true;
                        let _ = np.send(&files::encode_away()).await;
                    }
                }
                terminal.draw(|f| app.draw(f))?;
            }
            _ = ping_interval.tick() => {
                if last_pong.elapsed() > ping_timeout {
                    if peer_responding {
                        peer_responding = false;
                        let base = app.status.replace(" | peer not responding", "");
                        app.status = format!("{} | peer not responding", base);
                    }
                }
                awaiting_ping_response = false;
                let _ = np.send(&files::encode_ping()).await;
            }
            _ = async {
                if let Some(deadline) = session_deadline_tokio {
                    tokio::time::sleep_until(deadline).await
                } else {
                    std::future::pending().await
                }
            } => {
                ratatui::restore();
                let owned_storage = storage.take();
                if let Err(e) = perform_panic_and_exit(owned_storage) {
                    eprintln!("session timeout cleanup failed: {}", e);
                }
            }
            result = np.recv() => {
                match result {
                    Ok(msg) => {
                        last_pong = tokio::time::Instant::now();
                        if !peer_responding {
                            peer_responding = true;
                            app.status = app.status.replace(" | peer not responding", "");
                        }
                        match files::parse_message(&msg) {
                            files::ParsedMessage::VersionNegotiate { major, minor, patch } => {
                                status_ctx.peer_version = Some((major, minor, patch));
                                let (our_major, our_minor, our_patch) = files::protocol_version();

                                if major != our_major || minor != our_minor || patch != our_patch {
                                    let mut warn = format!("warning: peer protocol {}.{}.{} differs from local {}.{}.{}", major, minor, patch, our_major, our_minor, our_patch);
                                    if major != our_major {
                                        warn = format!("INCOMPATIBLE MAJOR VERSION - {}", warn);
                                    }
                                    app.add_plain_message(
                                        MessageDirection::System,
                                        warn,
                                        tui::now_timestamp(),
                                    );
                                }
                            }

                            files::ParsedMessage::Text(content) => {
                                let spans = if content.contains("@peer") {
                                    tui::highlighted(&content, "@peer")
                                } else {
                                    tui::plain(&content)
                                };
                                app.add_message(
                                    MessageDirection::Received,
                                    spans,
                                    tui::now_timestamp(),
                                );
                                if let Some(ref s) = *storage {
                                    if let Err(e) = s.save_message(MessageDirection::Received, &msg) {
                                        app.status = format!("save error: {}", e);
                                    }
                                }
                                if app.settings.read_receipts {
                                    let _ = np.send(&files::encode_delivered()).await;
                                }
                                if app.settings.typing_indicators {
                                    app.peer_typing = false;
                                    app.status = app.status.replace(" | peer is typing...", "");
                                }
                                if app.peer_away {
                                    app.peer_away = false;
                                    app.status = app.status.replace(" | peer is away", "");
                                }
                            }
                            files::ParsedMessage::FileOffer { name, size, checksum } => {
                                let size_str = files::format_size(size);
                                app.add_plain_message(
                                    MessageDirection::Received,
                                    format!(
                                        "[file] peer wants to send {} ({}) - type /accept or /reject",
                                        name, size_str
                                    ),
                                    tui::now_timestamp(),
                                );
                                app.pending_incoming_offer = Some((name, size, checksum));
                            }
                            files::ParsedMessage::FileChunk(data) => {
                                if let Some(ref mut inc) = incoming_file {
                                    if let Err(e) = inc.write_chunk(&data) {
                                        app.status = format!("file write error: {}", e);
                                        app.clear_recv_progress();
                                        incoming_file = None;
                                    } else {
                                        app.update_recv_progress(inc.received);
                                    }
                                }
                            }
                            files::ParsedMessage::FileDone => {
                                if let Some(inc) = incoming_file.take() {
                                    let name = inc.name.clone();
                                    let size = inc.size;
                                    match inc.finish() {
                                        Ok(path) => {
                                            app.add_plain_message(
                                                MessageDirection::Received,
                                                format!(
                                                    "[file] saved {} ({}) -> {}",
                                                    name,
                                                    files::format_size(size),
                                                    path.display()
                                                ),
                                                tui::now_timestamp(),
                                            );
                                            app.status = "file received".to_string();
                                            app.clear_recv_progress();
                                        }
                                        Err(e) => {
                                            app.status = format!("file save error: {}", e);
                                            app.clear_recv_progress();
                                        }
                                    }
                                }
                            }
                            files::ParsedMessage::FileCancel => {
                                if let Some(inc) = incoming_file.take() {
                                    inc.cancel();
                                        app.add_plain_message(
                                        MessageDirection::Received,
                                        "[file] peer cancelled the transfer".to_string(),
                                        tui::now_timestamp(),
                                    );
                                    app.status = "transfer cancelled by peer".to_string();
                                    app.clear_recv_progress();
                                }
                            }
                            files::ParsedMessage::FileAccept(offset) => {
                                if let Some(mut out) = pending_offer.take() {
                                    if let Err(e) = out.seek_to(offset) {
                                        app.status = format!("file seek error: {}", e);
                                    } else {
                                        app.add_plain_message(
                                            MessageDirection::Received,
                                            format!("[file] peer accepted {}", out.name),
                                            tui::now_timestamp(),
                                        );
                                        app.set_send_progress(out.name.clone(), out.size);
                                        app.update_send_progress(out.sent);
                                        outgoing_file = Some(out);
                                    }
                                }
                            }
                            files::ParsedMessage::FileReject => {
                                if let Some(out) = pending_offer.take() {
                                    app.add_plain_message(
                                        MessageDirection::Received,
                                        format!("[file] peer rejected {}", out.name),
                                        tui::now_timestamp(),
                                    );
                                }
                            }
                            files::ParsedMessage::TypingStart => {
                                if app.settings.typing_indicators {
                                    app.peer_typing = true;
                                    let current = app.status.trim_end_matches(" | peer is typing...").to_string();
                                    app.status = format!("{} | peer is typing...", current);
                                }
                            }
                            files::ParsedMessage::TypingStop => {
                                if app.settings.typing_indicators {
                                    app.peer_typing = false;
                                    app.status = app.status.replace(" | peer is typing...", "");
                                }
                            }
                            files::ParsedMessage::Delivered => {
                                if app.settings.read_receipts && app.pending_delivery > 0 {
                                    app.pending_delivery -= 1;
                                    app.mark_last_sent_delivered();
                                }
                            }
                            files::ParsedMessage::Ping => {
                                let _ = np.send(&files::encode_pong()).await;
                            }
                            files::ParsedMessage::Pong => {
                                if awaiting_ping_response {
                                    app.add_plain_message(
                                        MessageDirection::Received,
                                        "Pong!".to_string(),
                                        tui::now_timestamp(),
                                    );
                                }
                                awaiting_ping_response = false;
                            }
                            files::ParsedMessage::Away => {
                                app.peer_away = true;
                                if !app.status.contains("| peer is away") {
                                    let base = app.status.replace(" | peer is away", "");
                                    app.status = format!("{} | peer is away", base);
                                }
                            }
                            files::ParsedMessage::Back => {
                                app.peer_away = false;
                                app.status = app.status.replace(" | peer is away", "");
                            }
                        }
                    }
                    Err(_) => {
                        app.status = "peer disconnected".to_string();
                        terminal.draw(|f| app.draw(f))?;
                        break;
                    }
                }
            }
            event = events.next() => {
                match event {
                    Some(Ok(Event::Key(key))) => {
                        last_activity = tokio::time::Instant::now();
                        if is_away {
                            is_away = false;
                            let _ = np.send(&files::encode_back()).await;
                        }
                        let settings_before = app.settings;
                        let submitted = app.handle_key(key);
                        if settings_before.typing_indicators && !app.settings.typing_indicators {
                            // Don't leave the peer showing us as typing forever.
                            if !last_input_empty {
                                let _ = np.send(&files::encode_typing_stop()).await;
                            }
                            last_input_empty = true;
                            app.peer_typing = false;
                            app.status = app.status.replace(" | peer is typing...", "");
                        }
                        if settings_before.read_receipts && !app.settings.read_receipts {
                            app.pending_delivery = 0;
                        }
                        if app.settings != settings_before {
                            if let Some(ref s) = *storage {
                                let mut saved = prefs::Prefs::load(s);
                                saved.settings = app.settings;
                                if let Err(e) = saved.save(s) {
                                    app.status = format!("could not save settings: {}", e);
                                }
                            }
                        }
                        if app.settings.typing_indicators {
                                let now_empty = app.input.is_empty();
                                if last_input_empty && !now_empty {
                                    let _ = np.send(&files::encode_typing_start()).await;
                                } else if !last_input_empty && now_empty {
                                    let _ = np.send(&files::encode_typing_stop()).await;
                                }
                                last_input_empty = now_empty;
                            }
                            if let Some(text) = submitted {
                            if text.starts_with("/send ") {
                                let path = text[6..].trim();
                                match files::OutgoingFile::open(path) {
                                    Ok(mut out) => {
                                        out.name = files::randomize_filename_preserve_ext(&out.name);
                                        if let Err(e) = np.send(
                                            &files::encode_offer_with_checksum(&out.name, out.size, Some(&out.checksum)),
                                        ).await {
                                            app.status = format!("send failed: {}", e);
                                        } else {
                                            app.add_plain_message(
                                                MessageDirection::Sent,
                                                format!(
                                                    "[file] offered {} ({}) - waiting for peer to accept",
                                                    out.name,
                                                    files::format_size(out.size)
                                                ),
                                                tui::now_timestamp(),
                                            );
                                            pending_offer = Some(out);
                                        }
                                    }
                                    Err(e) => {
                                        app.status = format!("cannot open file: {}", e);
                                    }
                                }
                            } else if text == "/cancel" {
                                if let Some(inc) = incoming_file.take() {
                                    inc.cancel();
                                        app.add_plain_message(
                                            MessageDirection::Sent,
                                            "[file] cancelled receiving".to_string(),
                                            tui::now_timestamp(),
                                        );
                                    app.status = "cancelled incoming transfer".to_string();
                                    app.clear_recv_progress();
                                } else {
                                    app.status = "no active incoming transfer".to_string();
                                }
                            } else if text == "/accept" {
                                if incoming_file.is_some() {
                                    app.status = "transfer already in progress".to_string();
                                } else if let Some(ref offer) = app.pending_incoming_offer {
                                    let name = offer.0.clone();
                                    let size = offer.1;
                                    let checksum = offer.2.as_ref();
                                    let existing = match files::existing_download_size(&name) {
                                        Ok(n) => n,
                                        Err(_) => 0,
                                    };

                                    if existing == size && checksum.is_some() {
                                        if let Ok(path) = files::download_path(&name) {
                                                if let Ok(sum) = files::file_xxh3(&path) {
                                                if &sum == checksum.unwrap() {
                                                    app.add_plain_message(
                                                        MessageDirection::Received,
                                                        format!("[file] already downloaded {}", name),
                                                        tui::now_timestamp(),
                                                    );
                                                    app.pending_incoming_offer = None;
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                    if let Err(e) = np
                                        .send(&files::encode_accept_with_offset(existing))
                                        .await
                                    {
                                        app.status = format!("send failed: {}", e);
                                    } else {
                                        match files::IncomingFile::begin(&name, size, offer.2.as_deref()) {
                                            Ok(inc) => {
                                                app.set_recv_progress(name.clone(), size);
                                                incoming_file = Some(inc);
                                                app.pending_incoming_offer = None;
                                                app.add_plain_message(
                                                    MessageDirection::Sent,
                                                    format!("[file] accepted {}", name),
                                                    tui::now_timestamp(),
                                                );
                                            }
                                            Err(e) => {
                                                app.status = format!("file receive error: {}", e);
                                            }
                                        }
                                    }
                                } else {
                                    app.status = "no pending file offer".to_string();
                                }
                            } else if text == "/reject" {
                                if let Some(ref offer) = app.pending_incoming_offer {
                                    let name = offer.0.clone();
                                    let _ = np.send(&files::encode_reject()).await;
                                    app.pending_incoming_offer = None;
                                    app.add_plain_message(
                                        MessageDirection::Sent,
                                        format!("[file] rejected {}", name),
                                        tui::now_timestamp(),
                                    );
                                } else {
                                    app.status = "no pending file offer".to_string();
                                }
                            } else if text == "/cleardb" {
                                let owned_storage = storage.take();
                                if let Err(e) = clear_history(owned_storage) {
                                    eprintln!("failed to clear database: {}", e);
                                }
                                app.messages.clear();
                                app.add_plain_message(
                                    MessageDirection::System,
                                    "database cleared".to_string(),
                                    tui::now_timestamp()
                                );
                            } else if text == "/clear" {
                                app.messages.clear();
                            } else if text == "/panic" || text == "/wipe" {
                                let owned_storage = storage.take();
                                if let Err(e) = perform_panic_and_exit(owned_storage) {
                                    eprintln!("panic cleanup failed: {}", e);
                                }
                                process::exit(1);
                            } else if text == "/help" {
                                app.add_plain_message(
                                    MessageDirection::System,
                                    "[help] available commands: /clear, /help, /status, /send, /ping, /panic, /wipe, /find".to_string(),
                                    tui::now_timestamp(),
                                );
                            } else if text == "/status" {
                                let ts = tui::now_timestamp();
                                let bs_line = format!(
                                    "[status] tor: connected ({:.1}s bootstrap)",
                                    status_ctx.tor.bootstrap_secs
                                );
                                let bridges_line = match status_ctx.tor.bridges {
                                    0 => "[status] bridges: not used".to_string(),
                                    n => format!("[status] bridges: in use ({} configured)", n),
                                };
                                if let Some(ref addr) = status_ctx.onion_addr {
                                    app.add_plain_message(
                                        MessageDirection::System,
                                        format!("[status] your address: {}", addr),
                                        ts.clone(),
                                    );
                                }
                                let peer_version_str = if let Some((maj, min, pat)) = status_ctx.peer_version {
                                    format!("{}.{}.{}", maj, min, pat)
                                } else {
                                    "unknown".to_string()
                                };
                                app.add_plain_message(
                                    MessageDirection::System,
                                    format!("[status] peer protocol version: {}", peer_version_str),
                                    tui::now_timestamp(),
                                );
                                let (our_major, our_minor, our_patch) = files::protocol_version();
                                app.add_plain_message(
                                    MessageDirection::System,
                                    format!("[status] protocol version: {}.{}.{}", our_major, our_minor, our_patch),
                                    tui::now_timestamp(),
                                );
                                let identity_line = if status_ctx.identity_persist {
                                    "[status] identity: persistent".to_string()
                                } else {
                                    "[status] identity: ephemeral".to_string()
                                };

                                let history_line = if status_ctx.history_saving {
                                    "[status] history: saving (encrypted)".to_string()
                                } else {
                                    "[status] history: disabled".to_string()
                                };

                                app.add_plain_message(
                                    MessageDirection::System,
                                    bs_line,
                                    ts.clone(),
                                );
                                app.add_plain_message(
                                    MessageDirection::System,
                                    bridges_line,
                                    ts.clone(),
                                );
                                app.add_plain_message(
                                    MessageDirection::System,
                                    identity_line,
                                    ts.clone(),
                                );
                                app.add_plain_message(
                                    MessageDirection::System,
                                    history_line,
                                    ts,
                                );
                            } else if text == "/ping" {
                                awaiting_ping_response = true;
                                app.add_plain_message(
                                    MessageDirection::Sent,
                                    "Ping?".to_string(),
                                    tui::now_timestamp(),
                                );
                                let _ = np.send(&files::encode_ping()).await;
                            } else if text == "/exportchat" {
                                let dir = match files::exports_dir() {
                                    Ok(d) => d,
                                    Err(e) => {
                                        app.status = format!("export failed: {}", e);
                                        continue;
                                    }
                                };
                                if let Err(e) = std::fs::create_dir_all(&dir) {
                                    app.status = format!("export failed: {}", e);
                                    continue;
                                }

                                let now = Local::now();
                                let now_formatted = now.format("%Y-%m-%d_%H-%M-%S");
                                let filename = format!("chat_export_{}.txt", now_formatted);
                                let path = dir.join(&filename);

                                match std::fs::File::create(&path) {
                                    Ok(mut f) => {
                                        // from storage if available
                                        let res = if let Some(ref s) = *storage {
                                            match s.load_history() {
                                                Ok(messages) => {
                                                    for msg in messages {
                                                        let prefix = match msg.direction {
                                                            MessageDirection::Sent => "you",
                                                            MessageDirection::Received => "peer",
                                                            MessageDirection::System => "system",
                                                        };
                                                        let time = tui::format_timestamp(msg.timestamp);
                                                        let text = String::from_utf8_lossy(&msg.content);
                                                        if let Err(e) = writeln!(f, "[{}] {}: {}", time, prefix, text)
                                                        {
                                                            return Err(Box::new(e));
                                                        }
                                                    }
                                                    Ok(())
                                                }
                                                Err(e) => Err(e),
                                            }
                                        } else {
                                            // export from in memory messages
                                            for m in &app.messages {
                                                let prefix = match m.direction {
                                                    MessageDirection::Sent => "you",
                                                    MessageDirection::Received => "peer",
                                                    MessageDirection::System => "system",
                                                };
                                                let text: String = m.content.iter().map(|(s, _)| s.as_str()).collect();
                                                if let Err(e) = writeln!(f, "[{}] {}: {}", m.timestamp, prefix, text) {
                                                    return Err(Box::new(e));
                                                }
                                            }
                                            Ok(())
                                        };

                                        match res {
                                            Ok(()) => {
                                                app.add_plain_message(
                                                    MessageDirection::System,
                                                    format!("[export] saved chat to {}", path.display()),
                                                    tui::now_timestamp(),
                                                );
                                            }
                                            Err(e) => {
                                                app.status = format!("export failed: {}", e);
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        app.status = format!("export failed: {}", e);
                                    }
                                }
                            } else if text.starts_with("/find") {
                                let ts = tui::now_timestamp();
                                let term = text[6..].trim();
                                if term.is_empty() {
                                    app.add_plain_message(MessageDirection::System, "[find] usage: /find <term>".to_string(), ts);
                                } else if let Some(s) = storage {
                                    match s.search_history(term) {
                                        Ok(results) if results.is_empty() => {
                                            app.add_plain_message(MessageDirection::System, format!("[find] no results for '{}'", term), ts);
                                        }
                                        Ok(results) => {
                                            app.add_plain_message(MessageDirection::System, format!("[find] {} result(s) for '{}':", results.len(), term), ts.clone());
                                            for msg in results {
                                                let text = String::from_utf8_lossy(&msg.content).to_string();
                                                let prefix = match msg.direction {
                                                    MessageDirection::Sent => "you",
                                                    MessageDirection::Received => "peer",
                                                    MessageDirection::System => "system",
                                                };
                                                let spans = tui::highlighted(&format!("[{}] {}", prefix, text), term);
                                                app.add_message(
                                                    MessageDirection::System,
                                                    spans,
                                                    tui::format_timestamp(msg.timestamp),
                                                );
                                            }
                                        }
                                        Err(e) => {
                                            app.add_plain_message(MessageDirection::System, format!("[find] error: {}", e), ts);
                                        }
                                    }
                                } else {
                                    app.add_plain_message(MessageDirection::System, "[find] no storage available".to_string(), ts);
                                }
                            } else {
                                let bytes = text.as_bytes().to_vec();
                                if let Err(e) = np.send(&bytes).await {
                                    app.status = format!("send failed: {}", e);
                                    terminal.draw(|f| app.draw(f))?;
                                    break;
                                }
                                app.add_plain_message(
                                    MessageDirection::Sent,
                                    text,
                                    tui::now_timestamp(),
                                );
                                if app.settings.typing_indicators {
                                    let _ = np.send(&files::encode_typing_stop()).await;
                                    last_input_empty = true;
                                }
                                if app.settings.read_receipts {
                                    app.pending_delivery += 1;
                                }
                                if let Some(ref s) = *storage {
                                    if let Err(e) = s.save_message(MessageDirection::Sent, &bytes) {
                                        app.status = format!("save error: {}", e);
                                    }
                                }
                            }
                        }
                        if app.should_quit {
                            break;
                        }
                    }
                    Some(Ok(Event::Resize(_, _))) => {}
                    Some(Err(_)) | None => break,
                    _ => {}
                }
            }
        }
    }

    ratatui::restore();
    Ok(())
}

async fn run_initiator(
    tor: &TorClient<PreferredRuntime>,
    tor_info: TorInfo,
    peer_onion: &str,
    mut storage: Option<Storage>,
    auth_enabled: bool,
    password: String,
    session_timeout_mins: u64,
) -> Result<(), Box<dyn Error>> {
    let mut prefs = StreamPrefs::new();
    prefs.connect_to_onion_services(arti_client::config::BoolOrAuto::Explicit(true));

    let start = std::time::Instant::now();
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        if attempt == 1 {
            progress::say(format!("connecting to {}...", peer_onion));
        } else {
            progress::say(format!(
                "[{:.1}s] retrying (attempt {})... peer may still be publishing its descriptor",
                start.elapsed().as_secs_f64(),
                attempt
            ));
        }

        let attempt_result = match tokio::time::timeout(
            CONNECT_ATTEMPT_TIMEOUT,
            tor.connect_with_prefs((peer_onion, 9999u16), &prefs),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => {
                progress::warn(format!(
                    "[{:.1}s] attempt {} timed out after {}s",
                    start.elapsed().as_secs_f64(),
                    attempt,
                    CONNECT_ATTEMPT_TIMEOUT.as_secs()
                ));
                continue;
            }
        };

        match attempt_result {
            Ok(stream) => {
                progress::say(format!("connected in {:.1}s", start.elapsed().as_secs_f64()));
                let mut np = NoisePeer::connect(stream, PATTERN).await.map_err(|e| {
                    progress::warn(format!("initiator handshake failed: {}", e));
                    e
                })?;
                let auth_pw = if auth_enabled {
                    Some(password.clone())
                } else {
                    None
                };
                np.auth_initiator(auth_pw.as_deref()).await?;
                let mut status_ctx = StatusContext {
                    tor: tor_info,
                    identity_persist: storage.is_some(),
                    onion_addr: None,
                    history_saving: storage.is_some(),
                    peer_version: None,
                };
                let mut password_owned = password;
                password_owned.zeroize();
                let initial_status = "connected";

                progress::pause_screen().await;
                return chat_loop(np, &mut storage, &initial_status, &mut status_ctx, session_timeout_mins)
                .await;
            }
            Err(e) => {
                progress::warn(format!(
                    "[{:.1}s] attempt {} failed: {}",
                    start.elapsed().as_secs_f64(),
                    attempt,
                    e
                ));
                tokio::time::sleep(CONNECT_RETRY_DELAY).await;
            }
        }
    }
}

async fn run_responder(
    tor: &TorClient<PreferredRuntime>,
    tor_info: TorInfo,
    mut storage: Option<Storage>,
    auth_enabled: bool,
    password: String,
    session_timeout_mins: u64,
) -> Result<(), Box<dyn Error>> {
    let config = OnionServiceConfigBuilder::default()
        .nickname("circuitchat".to_owned().try_into()?)
        .build()?;

    let (service, rend_requests) = tor
        .launch_onion_service(config)?
        .ok_or("onion services disabled in config")?;

    let onion_addr = loop {
        if let Some(addr) = service.onion_address() {
            break addr;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    };

    let addr_str = format!("{}", onion_addr.display_unredacted());
    progress::show_address(&addr_str);
    progress::say(format!("publishing descriptor to the tor network..."));

    let start = std::time::Instant::now();
    let mut status_events = service.status_events();
    let mut last_state = None;

    loop {
        if service.status().state().is_fully_reachable() {
            break;
        }

        match tokio::time::timeout(std::time::Duration::from_secs(10), status_events.next()).await {
            Ok(Some(status)) => {
                let state = status.state();
                match state {
                    State::Running | State::DegradedReachable => break,
                    State::Broken => {
                        return Err(format!(
                            "onion service broken: {:?}",
                            status.current_problem()
                        )
                        .into());
                    }
                    other => {
                        if last_state != Some(other) {
                            progress::say(format!(
                                "[{:.1}s] service state: {:?}",
                                start.elapsed().as_secs_f64(),
                                other
                            ));
                            last_state = Some(other);
                        }
                    }
                }
            }
            Ok(None) => return Err("status stream ended unexpectedly".into()),
            Err(_) => {
                progress::say(format!(
                    "[{:.1}s] still waiting for descriptor publication...",
                    start.elapsed().as_secs_f64()
                ));
            }
        }
    }

    progress::say(format!(
        "descriptor published in {:.1}s, service is reachable",
        start.elapsed().as_secs_f64()
    ));
    progress::say(format!("share your address with your peer. waiting for connection..."));

    let mut stream_requests = handle_rend_requests(rend_requests);
    let mut failed_auths: u32 = 0;

    while let Some(stream_request) = stream_requests.next().await {
        let data_stream = match stream_request.accept(Connected::new_empty()).await {
            Ok(s) => s,
            Err(e) => {
                progress::warn(format!("failed to accept incoming connection: {}", e));
                continue;
            }
        };

        let mut np = match NoisePeer::accept(data_stream, PATTERN).await {
            Ok(n) => n,
            Err(e) => {
                progress::warn(format!("responder handshake failed: {}", e));
                continue;
            }
        };
        let mut auth_pw = if auth_enabled {
            Some(password.clone())
        } else {
            None
        };
        if let Err(e) = np.auth_responder(auth_pw.as_deref()).await {
            if let Some(ref mut p) = auth_pw {
                p.zeroize();
            }
            failed_auths += 1;
            let delay = 2u64
                .saturating_pow(failed_auths)
                .min(AUTH_BACKOFF_MAX_SECS);
            progress::warn(format!(
                "authentication failed: {} (waiting {}s before accepting another connection)",
                e, delay
            ));
            tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
            continue;
        }
        if let Some(ref mut p) = auth_pw {
            p.zeroize();
        }
        let status = "connected".to_string();

        let mut status_ctx = StatusContext {
            tor: tor_info,
            identity_persist: storage.is_some(),
            onion_addr: Some(addr_str.clone()),
            history_saving: storage.is_some(),
            peer_version: None,
        };

        progress::pause_screen().await;
        let ended = chat_loop(np, &mut storage, &status, &mut status_ctx, session_timeout_mins).await;
        progress::resume_screen();
        if let Err(e) = ended {
            progress::warn(format!("chat loop ended with error: {}", e));
        } else {
            progress::say(format!("peer disconnected, waiting for next connection..."));
        }
    }

    Ok(())
}

/// --reset --profile <name>: deletes that profile. --reset alone: deletes
/// every profile, Tor's cache, and files left next to the executable by
/// circuitchat before 2.1. Received files are kept either way.
fn reset(profile: Option<&str>) -> Result<(), Box<dyn Error>> {
    if let Some(name) = profile {
        let dir = paths::profile_dir(name)?;
        if !dir.exists() {
            return Err(format!("no profile named '{}'", name).into());
        }
        std::fs::remove_dir_all(&dir)?;
        println!("deleted profile {} ({})", name, dir.display());
        return Ok(());
    }
    for dir in [paths::data_dir()?, paths::tor_cache_dir()?] {
        if dir.exists() {
            std::fs::remove_dir_all(&dir)?;
            println!("deleted {}", dir.display());
        }
    }
    for item in paths::legacy_items(false) {
        if item.is_dir() {
            std::fs::remove_dir_all(&item)?;
        } else {
            std::fs::remove_file(&item)?;
        }
        println!("deleted {}", item.display());
    }
    Ok(())
}

fn warn_about_legacy_files() {
    let Some(dir) = paths::legacy_dir() else {
        return;
    };
    let data = paths::profile_dir(paths::DEFAULT_PROFILE)
        .map(|d| d.display().to_string())
        .unwrap_or_else(|_| "the default profile's folder".to_string());
    eprintln!("note: found files from circuitchat 2.0 or older in {}", dir.display());
    eprintln!("  circuitchat.toml is no longer used, and may contain a password in plain text.");
    eprintln!("  to keep a saved onion address and history, move circuitchat.db and state into {}", data);
    eprintln!("  (that is the profile --persist uses).");
    eprintln!("  or run `circuitchat --reset` to delete the old files.");
}

fn prompt_secret(prompt: &str, confirm: bool) -> Result<String, Box<dyn Error>> {
    let secret = rpassword::prompt_password(format!("{}: ", prompt))?;
    if secret.is_empty() {
        return Err(format!("{} cannot be empty", prompt).into());
    }
    if confirm && rpassword::prompt_password(format!("confirm {}: ", prompt))? != secret {
        return Err(format!("{}s do not match", prompt).into());
    }
    Ok(secret)
}

/// The profiles on disk, for the start screen.
struct DiskProfiles;

impl launcher::Profiles for DiskProfiles {
    type Store = Storage;

    fn list(&self) -> Vec<String> {
        paths::list_profiles().unwrap_or_default()
    }

    fn open(&self, name: &str, passphrase: &str) -> Result<(Storage, launcher::Saved), String> {
        let db = paths::profile_db_path(name).map_err(|e| e.to_string())?;
        let storage = Storage::open(db, passphrase).map_err(|e| e.to_string())?;
        let prefs = prefs::Prefs::load(&storage);
        let saved = launcher::Saved {
            peer: prefs.peer,
            bridges: prefs.bridges,
        };
        Ok((storage, saved))
    }

    fn delete(&self, name: &str) -> Result<(), String> {
        let dir = paths::profile_dir(name).map_err(|e| e.to_string())?;
        std::fs::remove_dir_all(dir).map_err(|e| e.to_string())
    }
}

/// What a session needs, from the command line or the start screen.
struct Session {
    mode: cli::Mode,
    profile: Option<String>,
    storage: Option<Storage>,
    /// None to chat without a session password.
    password: Option<String>,
    bridges: Vec<String>,
    no_bridges: bool,
    timeout_mins: u64,
    keep_tor_cache: bool,
}

fn session_from_flags(opts: cli::Options) -> Result<Session, Box<dyn Error>> {
    let storage = if let Some(ref name) = opts.profile {
        let db = paths::profile_db_path(name)?;
        let first_run = !db.exists();
        if first_run {
            println!("creating profile '{}'", name);
        }
        let mut passphrase = prompt_secret(&format!("passphrase for profile '{}'", name), first_run)?;
        let opened = Storage::open(db, &passphrase);
        passphrase.zeroize();
        Some(opened?)
    } else {
        None
    };

    let password = if opts.auth {
        Some(prompt_secret("session password", false).map_err(|e| {
            format!("{} (use --no-auth to chat without a password)", e)
        })?)
    } else {
        None
    };

    Ok(Session {
        mode: opts.mode,
        profile: opts.profile,
        storage,
        password,
        bridges: opts.bridges,
        no_bridges: opts.no_bridges,
        timeout_mins: opts.timeout_mins,
        keep_tor_cache: opts.keep_tor_cache,
    })
}

fn session_from_start_screen(start: launcher::Start<Storage>) -> Session {
    let (profile, storage) = match start.profile {
        Some(opened) => (Some(opened.name), Some(opened.store)),
        None => (None, None),
    };
    // The start screen showed the profile's saved bridges for editing, so
    // its list replaces them, even when it is now empty.
    Session {
        mode: start.mode,
        profile,
        storage,
        password: start.password,
        no_bridges: start.bridges.is_empty(),
        bridges: start.bridges,
        timeout_mins: start.timeout_mins,
        keep_tor_cache: start.keep_tor_cache,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let command = match cli::parse(&args) {
        Ok(cli::Command::Help) => {
            println!("{}", cli::USAGE);
            return Ok(());
        }
        Ok(cli::Command::Version) => {
            println!("circuitchat v{}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Ok(cli::Command::ListProfiles) => {
            let names = paths::list_profiles()?;
            if names.is_empty() {
                println!("no profiles yet: create one with --profile <name>, or run circuitchat without arguments");
            }
            for name in names {
                println!("{}", name);
            }
            return Ok(());
        }
        Ok(cli::Command::Reset { profile }) => {
            if let Err(e) = reset(profile.as_deref()) {
                eprintln!("reset failed: {}", e);
                process::exit(1);
            }
            println!("reset complete");
            return Ok(());
        }
        Ok(command) => command,
        Err(e) => {
            eprintln!("{}\n\n{}", e, cli::USAGE);
            process::exit(2);
        }
    };

    println!("circuitchat v{}", env!("CARGO_PKG_VERSION"));
    warn_about_legacy_files();
    match paths::migrate_2_1_layout() {
        Ok(Some(dir)) => println!("moved your saved identity and history to the default profile: {}", dir.display()),
        Ok(None) => {}
        Err(e) => eprintln!("warning: could not move 2.1 data into the default profile: {}", e),
    }

    let session = match command {
        cli::Command::Run(opts) => session_from_flags(opts)?,
        _ => match launcher::run(DiskProfiles)? {
            Some(start) => {
                let session = session_from_start_screen(start);
                progress::start_screen(match session.profile {
                    Some(ref name) => format!("profile {}", name),
                    None => "temporary session".to_string(),
                }.as_str());
                session
            }
            None => return Ok(()),
        },
    };

    let result = run_session(session).await;
    progress::close(result.is_err()).await;
    result
}

/// Q on the startup screen, before any chat: leave without the temporary
/// Tor state, which process::exit would otherwise skip removing.
pub(crate) fn quit_before_chat() -> ! {
    if let Some(dir) = EPHEMERAL_TOR_DIR.get() {
        let _ = std::fs::remove_dir_all(dir);
    }
    process::exit(0);
}

async fn run_session(session: Session) -> Result<(), Box<dyn Error>> {
    // With a profile, bridges given on the command line replace the saved
    // ones, --no-bridges forgets them, and otherwise the saved ones are used.
    // The address it connects to is remembered for the start screen.
    let bridges = match session.storage {
        Some(ref s) => {
            let mut saved = prefs::Prefs::load(s);
            let mut changed = false;
            if !session.bridges.is_empty() || session.no_bridges {
                if saved.bridges != session.bridges {
                    saved.bridges = session.bridges.clone();
                    changed = true;
                }
            } else if !saved.bridges.is_empty() {
                progress::say(format!("using saved bridges (--no-bridges to stop)"));
            }
            if let cli::Mode::Initiate(ref peer) = session.mode {
                if saved.peer.as_deref() != Some(peer.as_str()) {
                    saved.peer = Some(peer.clone());
                    changed = true;
                }
            }
            if changed {
                saved.save(s)?;
            }
            saved.bridges
        }
        None => session.bridges.clone(),
    };

    let (tor_config, _ephemeral_dir) =
        build_tor_config(session.profile.as_deref(), &bridges, session.keep_tor_cache)?;

    progress::say(format!("bootstrapping tor..."));
    if bridges.is_empty() {
        progress::say(format!("bridges: not configured"));
    } else {
        progress::say(format!("bridges: active ({} configured)", bridges.len()));
    }
    let start = std::time::Instant::now();
    let tor = TorClient::<PreferredRuntime>::create_bootstrapped(tor_config).await?;
    let elapsed = start.elapsed();
    progress::say(format!("tor bootstrapped in {:.1}s", elapsed.as_secs_f64()));

    if elapsed.as_secs() < 2 {
        progress::say(format!("(note: tor bootstrap was fast, probably using cached tor state)"));
    }

    let tor_info = TorInfo {
        bootstrap_secs: elapsed.as_secs_f64(),
        bridges: bridges.len(),
    };
    let auth_enabled = session.password.is_some();
    let password = session.password.unwrap_or_default();
    match session.mode {
        cli::Mode::Initiate(ref peer) => {
            run_initiator(&tor, tor_info, peer, session.storage, auth_enabled, password, session.timeout_mins).await?;
        }
        cli::Mode::Listen => {
            run_responder(&tor, tor_info, session.storage, auth_enabled, password, session.timeout_mins).await?;
        }
    }

    Ok(())
}
