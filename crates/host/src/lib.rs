//! Veyndesk host agent core: used by the CLI (`veyndesk-host`) and the Tauri desktop app.

pub mod config;
pub mod desktop;
pub mod files;
pub mod history;
pub mod input;
pub mod ipc;
pub mod video;
pub mod p2p;
#[cfg(windows)]
pub mod winsec;

use config::HostConfig;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio_tungstenite::tungstenite::Message;
use tracing::{info, warn};
use veyndesk_protocol::*;
use video::{Shared, SourceFactory, VideoCmd};

pub use input::InputCmd;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Messages queued for the server by any thread.
pub enum Outgoing {
    Text(String),
    Binary(Vec<u8>),
}

/// Status updates for a UI (CLI prints them, Tauri forwards them to the webview).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiEvent {
    Connecting { url: String },
    Registered { id: String },
    Disconnected { reason: String },
    Incoming { sid: u32, ip: String },
    SessionStarted {
        sid: u32,
        ip: String,
        #[serde(default)]
        perms: Permissions,
    },
    /// The local user changed what a session's viewer may do.
    SessionPermissions { sid: u32, perms: Permissions },
    /// A chat message from a session's viewer.
    Chat { sid: u32, text: String },
    /// A viewer sent a file; it is saved at `path`.
    FileReceived { sid: u32, name: String, path: String },
    SessionEnded { sid: u32 },
    AuthFailed { sid: u32, ip: String },
    /// Correct one-time password; the local user must accept or deny (AnyDesk-style).
    ApprovalRequest { sid: u32, ip: String },
    Error { message: String },
}

/// Commands a UI can send to a running host.
#[derive(Debug, Clone)]
pub enum HostCommand {
    DisconnectAll,
    /// Drop the server connection and reconnect (e.g. after the server URL changed).
    Reconnect,
    /// Answer to an [`UiEvent::ApprovalRequest`]; `perms` applies if accepted.
    Respond { sid: u32, accept: bool, perms: Permissions },
    /// Change what a running session's viewer may do (e.g. switch to view-only).
    SetPermissions { sid: u32, perms: Permissions },
    /// Send a chat message to a session's viewer.
    Chat { sid: u32, text: String },
}

/// Which passwords are currently accepted. All share one salt so a single challenge works.
#[derive(Clone, Debug)]
pub struct AuthConfig {
    pub salt: String,
    /// `(secret, is_permanent)`
    pub secrets: Vec<(String, bool)>,
    /// Ask the local user to accept sessions opened with the one-time password.
    /// Permanent-password (unattended) sessions never ask.
    pub ask_on_one_time: bool,
}

impl AuthConfig {
    /// Accepts the permanent password (if set) and/or the given one-time password.
    pub fn build(cfg: &HostConfig, one_time: Option<&str>) -> Self {
        let salt = cfg.permanent.as_ref().map(|p| p.salt.clone()).unwrap_or_else(|| random_token(12));
        let mut secrets = vec![];
        if let Some(p) = &cfg.permanent {
            secrets.push((p.secret.clone(), true));
        }
        if let Some(otp) = one_time {
            secrets.push((password_secret(&salt, otp), false));
        }
        Self { salt, secrets, ask_on_one_time: false }
    }
    /// `Some(is_permanent)` if the proof matches any accepted password.
    fn verify(&self, nonce: &str, proof: &str) -> Option<bool> {
        self.secrets.iter().find(|(s, _)| ct_eq(&auth_proof(s, nonce), proof)).map(|(_, p)| *p)
    }
}

/// Call once at startup (makes Windows report real pixels so mouse coordinates match capture).
pub fn init_platform() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::UI::HiDpi::{SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2};
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

pub fn default_source() -> SourceFactory {
    if std::env::var("VEYNDESK_TEST_PATTERN").map(|v| v == "1").unwrap_or(false) {
        Box::new(|| Box::new(video::TestPattern::new()))
    } else {
        Box::new(|| Box::new(video::XcapSource::new()))
    }
}

struct Ctx {
    cfg: Arc<Mutex<HostConfig>>,
    auth: Arc<Mutex<AuthConfig>>,
    ui: UnboundedSender<UiEvent>,
    video: std::sync::mpsc::Sender<VideoCmd>,
    input: std::sync::mpsc::Sender<InputCmd>,
    shared: Arc<Shared>,
    active: Arc<Mutex<HashSet<u32>>>,
    /// What each active session may do (enforced here and in the input thread).
    perms: HashMap<u32, Permissions>,
    /// Active sessions allowed to sync the clipboard (read by the input thread).
    clipboard: Arc<Mutex<HashSet<u32>>>,
    /// Active sessions that asked for pointer updates (read by the input thread).
    cursor: Arc<Mutex<HashSet<u32>>>,
    /// Files being received from viewers.
    transfers: files::Transfers,
    pending: HashMap<u32, (String, String)>, // sid -> (nonce, ip)
    ips: HashMap<u32, (String, Instant)>, // active sid -> (ip, since), for the history
    awaiting: HashMap<u32, (String, Instant)>, // sid -> (ip, since): waiting for local approval
    failures: Vec<Instant>,
}

/// Runs forever, reconnecting with backoff.
pub async fn run(
    cfg: Arc<Mutex<HostConfig>>,
    auth: Arc<Mutex<AuthConfig>>,
    ui: UnboundedSender<UiEvent>,
    mut commands: UnboundedReceiver<HostCommand>,
    source: SourceFactory,
) {
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Outgoing>();
    let shared = Arc::new(Shared::default());
    let active = Arc::new(Mutex::new(HashSet::new()));
    let video = video::spawn_video(source, out_tx.clone(), shared.clone());
    let clipboard = Arc::new(Mutex::new(HashSet::new()));
    let cursor = Arc::new(Mutex::new(HashSet::new()));
    let input = input::spawn_input(shared.clone(), out_tx.clone(), clipboard.clone(), cursor.clone());

    let mut ctx = Ctx {
        cfg,
        auth,
        ui,
        video,
        input,
        shared,
        active,
        perms: HashMap::new(),
        clipboard,
        cursor,
        transfers: files::Transfers::default(),
        pending: HashMap::new(),
        ips: HashMap::new(),
        awaiting: HashMap::new(),
        failures: vec![],
    };

    let mut backoff = 1u64;
    loop {
        if ctx.cfg.lock().unwrap().server.trim().is_empty() {
            let _ = ctx.ui.send(UiEvent::Disconnected { reason: "No server set — open Settings".into() });
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                _ = commands.recv() => {}
            }
            continue;
        }
        let url = ctx.cfg.lock().unwrap().ws_url();
        let _ = ctx.ui.send(UiEvent::Connecting { url: url.clone() });
        let reason = match tokio_tungstenite::connect_async(url.as_str()).await {
            Ok((ws, _)) => {
                backoff = 1;
                while out_rx.try_recv().is_ok() {} // drop anything queued for a dead connection
                connection(&mut ctx, ws, &mut out_rx, &mut commands).await
            }
            Err(e) => format!("cannot reach server: {e}"),
        };
        warn!("disconnected: {reason}");
        let _ = ctx.ui.send(UiEvent::Disconnected { reason });
        end_all_sessions(&mut ctx);
        tokio::time::sleep(Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(15);
    }
}

fn end_all_sessions(ctx: &mut Ctx) {
    ctx.pending.clear();
    ctx.awaiting.clear();
    let sids: Vec<u32> = ctx.active.lock().unwrap().drain().collect();
    for sid in sids {
        end_session(ctx, sid);
    }
}

fn end_session(ctx: &mut Ctx, sid: u32) {
    ctx.active.lock().unwrap().remove(&sid);
    ctx.perms.remove(&sid);
    ctx.clipboard.lock().unwrap().remove(&sid);
    ctx.cursor.lock().unwrap().remove(&sid);
    ctx.transfers.end_session(sid);
    if let Some((ip, since)) = ctx.ips.remove(&sid) {
        history::record(&ip, history::Kind::Ended { sid, secs: since.elapsed().as_secs() });
    }
    let _ = ctx.video.send(VideoCmd::Remove(sid));
    let _ = ctx.input.send(InputCmd::SessionEnded(sid));
    let _ = ctx.ui.send(UiEvent::SessionEnded { sid });
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

fn text<T: Serialize>(v: &T) -> Message {
    Message::Text(serde_json::to_string(v).unwrap().into())
}

async fn connection(
    ctx: &mut Ctx,
    ws: Ws,
    out_rx: &mut UnboundedReceiver<Outgoing>,
    commands: &mut UnboundedReceiver<HostCommand>,
) -> String {
    let (mut sink, mut stream) = ws.split();
    let register = {
        let c = ctx.cfg.lock().unwrap();
        HostToServer::Register {
            id: c.id.clone(),
            key: c.key.clone(),
            name: c.name.clone(),
            os: config::os_name(),
            version: VERSION.into(),
        }
    };
    if let Err(e) = sink.send(text(&register)).await {
        return e.to_string();
    }
    let mut ping = tokio::time::interval(Duration::from_secs(20));

    loop {
        tokio::select! {
            m = out_rx.recv() => {
                let Some(m) = m else { return "internal channel closed".into() };
                let msg = match m {
                    Outgoing::Text(t) => Message::Text(t.into()),
                    Outgoing::Binary(b) => Message::Binary(b.into()),
                };
                if let Err(e) = sink.send(msg).await { return e.to_string(); }
            }
            m = stream.next() => {
                let msg = match m {
                    Some(Ok(m)) => m,
                    Some(Err(e)) => return e.to_string(),
                    None => return "connection closed".into(),
                };
                match msg {
                    Message::Text(t) => {
                        match serde_json::from_str::<ServerToHost>(t.as_str()) {
                            Ok(m) => {
                                for reply in handle(ctx, m) {
                                    if let Err(e) = sink.send(reply).await { return e.to_string(); }
                                }
                            }
                            Err(e) => warn!("bad server message: {e}"),
                        }
                    }
                    Message::Close(_) => return "server closed connection".into(),
                    _ => {}
                }
            }
            c = commands.recv() => match c {
                Some(HostCommand::DisconnectAll) => {
                    let sids: Vec<u32> = ctx.active.lock().unwrap().iter().copied().collect();
                    for sid in sids {
                        let _ = sink.send(text(&HostToServer::Close { sid, reason: "Host ended the session".into() })).await;
                        end_session(ctx, sid);
                    }
                }
                Some(HostCommand::Respond { sid, accept, perms }) => {
                    if let Some((ip, _)) = ctx.awaiting.remove(&sid) {
                        let replies = if accept {
                            accept_session(ctx, sid, ip, perms, false)
                        } else {
                            history::record(&ip, history::Kind::Denied);
                            vec![text(&HostToServer::Reject { sid, reason: "The remote user declined the connection.".into() })]
                        };
                        for r in replies {
                            if let Err(e) = sink.send(r).await { return e.to_string(); }
                        }
                    }
                }
                Some(HostCommand::SetPermissions { sid, perms }) => {
                    if ctx.active.lock().unwrap().contains(&sid) {
                        set_permissions(ctx, sid, perms);
                        let m = HostToServer::ToViewer { sid, msg: perms.event() };
                        if let Err(e) = sink.send(text(&m)).await { return e.to_string(); }
                    }
                }
                Some(HostCommand::Chat { sid, text: msg }) => {
                    let active = ctx.active.lock().unwrap().contains(&sid);
                    if let (true, Some(msg)) = (active, clean_chat(&msg)) {
                        let m = HostToServer::ToViewer { sid, msg: HostEvent::Chat { text: msg } };
                        if let Err(e) = sink.send(text(&m)).await { return e.to_string(); }
                    }
                }
                Some(HostCommand::Reconnect) => {
                    let _ = sink.close().await;
                    return "reconnecting".into();
                }
                None => {}
            },
            _ = ping.tick() => {
                // The server drops unauthenticated viewers after 60 s; give up before that.
                let expired: Vec<u32> = ctx.awaiting.iter()
                    .filter(|(_, (_, t))| t.elapsed() > Duration::from_secs(45)).map(|(s, _)| *s).collect();
                for sid in expired {
                    if let Some((ip, _)) = ctx.awaiting.remove(&sid) {
                        history::record(&ip, history::Kind::NoAnswer);
                    }
                    let _ = ctx.ui.send(UiEvent::SessionEnded { sid });
                    let _ = sink.send(text(&HostToServer::Reject { sid, reason: "No one accepted the connection.".into() })).await;
                }
                if let Err(e) = sink.send(text(&HostToServer::Ping)).await { return e.to_string(); }
            }
        }
    }
}

fn accept_session(ctx: &mut Ctx, sid: u32, ip: String, perms: Permissions, unattended: bool) -> Vec<Message> {
    ctx.active.lock().unwrap().insert(sid);
    history::record(&ip, history::Kind::Connected { sid, unattended, perms });
    ctx.ips.insert(sid, (ip.clone(), Instant::now()));
    set_permissions(ctx, sid, perms);
    let (w, h) = *ctx.shared.size.lock().unwrap();
    let name = ctx.cfg.lock().unwrap().name.clone();
    let _ = ctx.video.send(VideoCmd::Add(sid));
    let _ = ctx.ui.send(UiEvent::SessionStarted { sid, ip, perms });
    vec![
        text(&HostToServer::Accept { sid, width: w, height: h, name, os: config::os_name() }),
        // Older viewers ignore it; older servers drop it (logged), the host still enforces.
        text(&HostToServer::ToViewer { sid, msg: perms.event() }),
    ]
}

/// A file transfer message from viewer `sid`; replies with progress, the result or an error.
fn file_msg(ctx: &mut Ctx, sid: u32, msg: ViewerInput) -> Vec<Message> {
    let allowed = ctx.perms.get(&sid).is_some_and(|p| p.files);
    let reply = |msg: HostEvent| vec![text(&HostToServer::ToViewer { sid, msg })];
    let refused = |id: u32| reply(HostEvent::FileError { id, reason: "files_not_allowed".into() });
    match msg {
        ViewerInput::FileStart { id, name, size } => {
            if !allowed {
                return refused(id);
            }
            match ctx.transfers.start(sid, id, &name, size) {
                Ok(received) => reply(HostEvent::FileAck { id, received }),
                Err(reason) => reply(HostEvent::FileError { id, reason }),
            }
        }
        ViewerInput::FileChunk { id, offset, data } => {
            if !allowed {
                return refused(id);
            }
            match ctx.transfers.chunk(sid, id, offset, &data) {
                Ok(received) => reply(HostEvent::FileAck { id, received }),
                Err(reason) => reply(HostEvent::FileError { id, reason }),
            }
        }
        ViewerInput::FileEnd { id } => {
            if !allowed {
                return refused(id);
            }
            match ctx.transfers.end(sid, id) {
                Ok(saved) => {
                    info!(sid, name = %saved.name, "file received");
                    let path = saved.path.display().to_string();
                    let _ = ctx.ui.send(UiEvent::FileReceived { sid, name: saved.name.clone(), path });
                    reply(HostEvent::FileDone { id, name: saved.name })
                }
                Err(reason) => reply(HostEvent::FileError { id, reason }),
            }
        }
        ViewerInput::FileCancel { id } => {
            ctx.transfers.cancel(sid, id);
            vec![]
        }
        _ => vec![],
    }
}

fn set_permissions(ctx: &mut Ctx, sid: u32, perms: Permissions) {
    let had_control = ctx.perms.get(&sid).is_some_and(|p| p.control);
    ctx.perms.insert(sid, perms);
    {
        let mut clip = ctx.clipboard.lock().unwrap();
        if perms.clipboard {
            clip.insert(sid);
        } else {
            clip.remove(&sid);
        }
    }
    if had_control && !perms.control {
        // Release whatever this viewer was holding down.
        let _ = ctx.input.send(InputCmd::SessionEnded(sid));
    }
    if !perms.files {
        ctx.transfers.end_session(sid);
    }
    let _ = ctx.ui.send(UiEvent::SessionPermissions { sid, perms });
}

fn handle(ctx: &mut Ctx, m: ServerToHost) -> Vec<Message> {
    match m {
        ServerToHost::Registered { id } => {
            info!("registered as {id}");
            {
                let mut c = ctx.cfg.lock().unwrap();
                if c.id.as_deref() != Some(&id) {
                    c.id = Some(id.clone());
                    if let Err(e) = c.save() {
                        warn!("could not save config: {e}");
                    }
                }
            }
            let _ = ctx.ui.send(UiEvent::Registered { id });
            vec![]
        }
        ServerToHost::Error { message } => {
            let _ = ctx.ui.send(UiEvent::Error { message });
            vec![]
        }
        ServerToHost::Incoming { sid, ip } => {
            ctx.failures.retain(|t| t.elapsed() < Duration::from_secs(300));
            if ctx.failures.len() >= 8 {
                history::record(&ip, history::Kind::TooManyAttempts);
                return vec![text(&HostToServer::Reject {
                    sid,
                    reason: "Too many wrong passwords. Try again in a few minutes.".into(),
                })];
            }
            let auth = ctx.auth.lock().unwrap().clone();
            if auth.secrets.is_empty() {
                return vec![text(&HostToServer::Reject { sid, reason: "Remote access is disabled on this device.".into() })];
            }
            let nonce = random_token(16);
            ctx.pending.insert(sid, (nonce.clone(), ip.clone()));
            let _ = ctx.ui.send(UiEvent::Incoming { sid, ip });
            vec![text(&HostToServer::Challenge { sid, salt: auth.salt, nonce })]
        }
        ServerToHost::Auth { sid, proof } => {
            let Some((nonce, ip)) = ctx.pending.remove(&sid) else { return vec![] };
            let (result, ask) = {
                let a = ctx.auth.lock().unwrap();
                (a.verify(&nonce, &proof), a.ask_on_one_time)
            };
            if let Some(permanent) = result {
                if !permanent && ask {
                    ctx.awaiting.insert(sid, (ip.clone(), Instant::now()));
                    let _ = ctx.ui.send(UiEvent::ApprovalRequest { sid, ip });
                    return vec![];
                }
                accept_session(ctx, sid, ip, Permissions::default(), true)
            } else {
                ctx.failures.push(Instant::now());
                history::record(&ip, history::Kind::WrongPassword);
                let _ = ctx.ui.send(UiEvent::AuthFailed { sid, ip });
                vec![text(&HostToServer::Reject { sid, reason: "Wrong password".into() })]
            }
        }
        ServerToHost::FromViewer { sid, msg } => {
            if !ctx.active.lock().unwrap().contains(&sid) {
                return vec![];
            }
            match msg {
                ViewerInput::Ack { seq } => {
                    let _ = ctx.video.send(VideoCmd::Ack(sid, seq));
                }
                ViewerInput::Refresh => {
                    let _ = ctx.video.send(VideoCmd::Refresh(sid));
                }
                ViewerInput::SelectMonitor { index } => {
                    let _ = ctx.video.send(VideoCmd::SelectMonitor(index));
                }
                ViewerInput::Chat { text } => {
                    if let Some(text) = clean_chat(&text) {
                        let _ = ctx.ui.send(UiEvent::Chat { sid, text });
                    }
                }
                // Seeing the pointer is part of seeing the screen: allowed in view-only too.
                ViewerInput::CursorUpdates { on } => {
                    let mut c = ctx.cursor.lock().unwrap();
                    if on { c.insert(sid); } else { c.remove(&sid); }
                }
                ViewerInput::FileStart { .. }
                | ViewerInput::FileChunk { .. }
                | ViewerInput::FileEnd { .. }
                | ViewerInput::FileCancel { .. } => return file_msg(ctx, sid, msg),
                other => {
                    let perms = ctx.perms.get(&sid).copied().unwrap_or_default();
                    let allowed = match &other {
                        ViewerInput::Clipboard { .. } => perms.clipboard,
                        _ => perms.control,
                    };
                    if allowed {
                        let _ = ctx.input.send(InputCmd::Event(sid, other));
                    } else {
                        tracing::debug!(sid, "input dropped: not allowed for this session");
                    }
                }
            }
            vec![]
        }
        ServerToHost::ViewerLeft { sid } => {
            ctx.pending.remove(&sid);
            if ctx.awaiting.remove(&sid).is_some() {
                let _ = ctx.ui.send(UiEvent::SessionEnded { sid });
            }
            if ctx.active.lock().unwrap().contains(&sid) {
                end_session(ctx, sid);
            }
            vec![]
        }
        ServerToHost::Pong => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> (Ctx, std::sync::mpsc::Receiver<InputCmd>, std::sync::mpsc::Receiver<VideoCmd>) {
        ctx_with_ui(mpsc::unbounded_channel().0)
    }

    fn ctx_with_ui(
        ui: UnboundedSender<UiEvent>,
    ) -> (Ctx, std::sync::mpsc::Receiver<InputCmd>, std::sync::mpsc::Receiver<VideoCmd>) {
        let (input, input_rx) = std::sync::mpsc::channel();
        let (video, video_rx) = std::sync::mpsc::channel();
        let cfg = HostConfig {
            server: String::new(),
            id: None,
            key: "k".into(),
            name: "test".into(),
            permanent: None,
            ask_to_accept: true,
            run_server: false,
            internet: false,
            team_code: None,
        };
        let ctx = Ctx {
            auth: Arc::new(Mutex::new(AuthConfig::build(&cfg, Some("pw")))),
            cfg: Arc::new(Mutex::new(cfg)),
            ui,
            video,
            input,
            shared: Arc::new(Shared::default()),
            active: Arc::new(Mutex::new(HashSet::new())),
            perms: HashMap::new(),
            clipboard: Arc::new(Mutex::new(HashSet::new())),
            cursor: Arc::new(Mutex::new(HashSet::new())),
            transfers: files::Transfers::default(),
            pending: HashMap::new(),
            ips: HashMap::new(),
            awaiting: HashMap::new(),
            failures: vec![],
        };
        (ctx, input_rx, video_rx)
    }

    fn from_viewer(ctx: &mut Ctx, msg: ViewerInput) {
        handle(ctx, ServerToHost::FromViewer { sid: 1, msg });
    }

    fn events(rx: &std::sync::mpsc::Receiver<InputCmd>) -> Vec<String> {
        rx.try_iter()
            .map(|c| match c {
                InputCmd::Event(_, e) => format!("{e:?}"),
                InputCmd::SessionEnded(_) => "release".into(),
            })
            .collect()
    }

    #[test]
    fn view_only_is_enforced_by_the_host() {
        let (mut ctx, input, video) = ctx();
        let replies = accept_session(&mut ctx, 1, "1.2.3.4".into(), Permissions::VIEW_ONLY, false);
        // The viewer is told, right after Accept.
        assert!(replies[1].to_text().unwrap().contains(r#""t":"permissions","control":false"#));
        assert!(!ctx.clipboard.lock().unwrap().contains(&1));

        from_viewer(&mut ctx, ViewerInput::MouseMove { x: 1, y: 1 });
        from_viewer(&mut ctx, ViewerInput::Key { code: "KeyA".into(), key: "a".into(), down: true });
        from_viewer(&mut ctx, ViewerInput::Text { text: "x".into() });
        from_viewer(&mut ctx, ViewerInput::SpecialKey { name: "ctrl_alt_del".into() });
        from_viewer(&mut ctx, ViewerInput::Clipboard { text: "x".into() });
        assert_eq!(events(&input), Vec::<String>::new());
        // Watching still works.
        from_viewer(&mut ctx, ViewerInput::SelectMonitor { index: 1 });
        assert!(video.try_iter().any(|c| matches!(c, VideoCmd::SelectMonitor(1))));

        // Clipboard only.
        set_permissions(&mut ctx, 1, Permissions { control: false, clipboard: true, files: false });
        from_viewer(&mut ctx, ViewerInput::MouseMove { x: 1, y: 1 });
        from_viewer(&mut ctx, ViewerInput::Clipboard { text: "x".into() });
        assert_eq!(events(&input), vec![r#"Clipboard { text: "x" }"#]);
        assert!(ctx.clipboard.lock().unwrap().contains(&1));

        // Full control, then taken away again: what the viewer held down is released.
        set_permissions(&mut ctx, 1, Permissions::default());
        from_viewer(&mut ctx, ViewerInput::MouseMove { x: 1, y: 1 });
        assert_eq!(events(&input), vec!["MouseMove { x: 1, y: 1 }"]);
        set_permissions(&mut ctx, 1, Permissions::VIEW_ONLY);
        assert_eq!(events(&input), vec!["release"]);
    }

    #[test]
    fn chat_reaches_the_ui_even_when_view_only() {
        let (ui_tx, mut ui_rx) = mpsc::unbounded_channel();
        let (mut ctx, input, _video) = ctx_with_ui(ui_tx);
        accept_session(&mut ctx, 1, "1.2.3.4".into(), Permissions::VIEW_ONLY, false);
        from_viewer(&mut ctx, ViewerInput::Chat { text: "  hello  ".into() });
        from_viewer(&mut ctx, ViewerInput::Chat { text: "   ".into() });
        let chats: Vec<_> = std::iter::from_fn(|| ui_rx.try_recv().ok())
            .filter_map(|e| match e {
                UiEvent::Chat { sid, text } => Some((sid, text)),
                _ => None,
            })
            .collect();
        assert_eq!(chats, vec![(1, "hello".to_string())]);
        assert_eq!(events(&input), Vec::<String>::new());
    }
}
