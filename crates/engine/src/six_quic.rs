use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use concord_common::sync::lock;
use concord_common::{ConnRecord, HostResolver, Initiator, IpVersion, SockOpts, SocketFactory};
use concord_net::Sockets;
use concord_tunnel::ConnTable;
use rand::RngExt;
use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::{Notify, broadcast, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const WATCHDOG_GRACE: Duration = Duration::from_secs(20);
const CONTROL_QUEUE_SIZE: usize = 256;
const EVENT_QUEUE_SIZE: usize = 512;
const BROADCAST_CAPACITY: usize = 512;
const BACKOFF_BASE: Duration = Duration::from_millis(500);
const BACKOFF_MAX: Duration = Duration::from_secs(6);
const BACKOFF_JITTER_MS: u64 = 500;
const WRITE_TIMEOUT: Duration = Duration::from_secs(3);
const READ_LINE_LIMIT: usize = 256 * 1024;
const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const KEEP_ALIVE_PERIOD: Duration = Duration::from_secs(2);
const INITIAL_MTU: u16 = 1200;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);
const MIN_TELEMETRY_INTERVAL_MS: u64 = 1000;
const MAX_TELEMETRY_INTERVAL_MS: u64 = 60_000;
const FALLBACK_SERVER: &str = "quic.six6.me";
const ALPN_PROTO: &[u8] = b"six-quic";

pub type StopVpnFn = Arc<dyn Fn(String) + Send + Sync>;

#[derive(Clone, Debug)]
struct ControlEvent {
    event: String,
    body: Vec<u8>,
}

struct State {
    addr: String,
    token: String,
    connected: bool,
    vpn_active: bool,
    dns_trace_enabled: bool,
    telemetry_interval: Duration,
    watchdog_gen: u64,
    watchdog_task: Option<JoinHandle<()>>,
    cancel: Option<CancellationToken>,
    event_tx: Option<mpsc::Sender<Vec<u8>>>,
    control_events: VecDeque<ControlEvent>,
    active_ids: HashMap<String, bool>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            addr: String::new(),
            token: String::new(),
            connected: false,
            vpn_active: false,
            dns_trace_enabled: true,
            telemetry_interval: Duration::from_secs(1),
            watchdog_gen: 0,
            watchdog_task: None,
            cancel: None,
            event_tx: None,
            control_events: VecDeque::with_capacity(CONTROL_QUEUE_SIZE),
            active_ids: HashMap::new(),
        }
    }
}

pub struct SixQuicManager {
    state: Mutex<State>,
    sockets: Arc<Sockets>,
    table: Arc<ConnTable>,
    dns: Arc<dyn HostResolver>,
    android: bool,
    home: Mutex<Option<PathBuf>>,
    label_cache: Mutex<Option<(SystemTime, HashMap<String, String>)>>,
    outbound_tx: broadcast::Sender<Value>,
    telemetry_reset: Arc<Notify>,
    stop_vpn: OnceLock<StopVpnFn>,
    heartbeat_started: OnceLock<()>,
    runtime_handle: OnceLock<tokio::runtime::Handle>,
}

impl SixQuicManager {
    pub fn new(
        sockets: Arc<Sockets>,
        table: Arc<ConnTable>,
        dns: Arc<dyn HostResolver>,
        android: bool,
    ) -> Arc<Self> {
        let (outbound_tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Arc::new(Self {
            state: Mutex::new(State::default()),
            sockets,
            table,
            dns,
            android,
            home: Mutex::new(None),
            label_cache: Mutex::new(None),
            outbound_tx,
            telemetry_reset: Arc::new(Notify::new()),
            stop_vpn: OnceLock::new(),
            heartbeat_started: OnceLock::new(),
            runtime_handle: OnceLock::new(),
        })
    }

    pub fn set_stop_vpn_handler(&self, handler: StopVpnFn) {
        let _ = self.stop_vpn.set(handler);
    }

    pub fn set_home(&self, home: PathBuf) {
        *lock(&self.home) = Some(home);
        *lock(&self.label_cache) = None;
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Value> {
        self.outbound_tx.subscribe()
    }

    fn emit(&self, msg: Value) {
        let _ = self.outbound_tx.send(msg);
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, State> {
        lock(&self.state)
    }

    pub fn ensure_heartbeat(self: &Arc<Self>) {
        if self.heartbeat_started.set(()).is_err() {
            return;
        }
        let handle = self
            .runtime_handle
            .get()
            .cloned()
            .or_else(|| tokio::runtime::Handle::try_current().ok());
        let Some(handle) = handle else {
            return;
        };
        let weak = Arc::downgrade(self);
        handle.spawn(async move {
            let mut ticker = tokio::time::interval(HEARTBEAT_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                let Some(mgr) = weak.upgrade() else {
                    break;
                };
                let (ids, closed) = mgr.collect_active_connections();
                for id in closed {
                    mgr.send_event(json!({
                        "event": "connection_close",
                        "data": { "id": id }
                    }));
                }
                if mgr.is_connected() {
                    mgr.send_event(json!({
                        "event": "connection_heartbeat",
                        "data": { "ids": ids }
                    }));
                }
            }
        });
    }

    fn collect_active_connections(&self) -> (Vec<String>, Vec<String>) {
        let mut state = self.lock_state();
        let mut ids = Vec::with_capacity(state.active_ids.len());
        let mut closed = Vec::new();
        for (id, seen) in &mut state.active_ids {
            if self.table.is_open(id) {
                *seen = true;
                ids.push(id.clone());
            } else if *seen {
                closed.push(id.clone());
            }
        }
        for id in &closed {
            state.active_ids.remove(id);
        }
        (ids, closed)
    }

    pub fn is_connected(&self) -> bool {
        self.lock_state().connected
    }

    pub fn is_vpn_active(&self) -> bool {
        self.lock_state().vpn_active
    }

    pub fn connect(self: &Arc<Self>, url: String, token: String) -> Result<(), &'static str> {
        if url.is_empty() || token.is_empty() {
            return Err("url and token must not be empty");
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let _ = self.runtime_handle.set(handle);
        }
        self.ensure_heartbeat();

        let (same_connected, cancel, event_tx, event_rx) = {
            let mut state = self.lock_state();
            if state.addr == url && state.token == token && state.cancel.is_some() {
                let connected = state.connected;
                if connected {
                    Self::stop_watchdog_locked(&mut state);
                } else if state.vpn_active {
                    self.start_watchdog_locked(&mut state);
                }
                (Some(connected), None, None, None)
            } else {
                self.stop_locked(&mut state);
                let cancel = CancellationToken::new();
                let (event_tx, event_rx) = mpsc::channel(EVENT_QUEUE_SIZE);
                state.addr = url;
                state.token = token;
                state.cancel = Some(cancel.clone());
                state.event_tx = Some(event_tx.clone());
                if state.vpn_active {
                    Self::queue_control_event_locked(&mut state, "vpn_on");
                }
                (None, Some(cancel), Some(event_tx), Some(event_rx))
            }
        };

        if let Some(connected) = same_connected {
            let event = if connected { "connected" } else { "connecting" };
            self.emit(json!({ "event": event }));
            return Ok(());
        }

        if let (Some(cancel), Some(_tx), Some(rx)) = (cancel, event_tx, event_rx) {
            let mgr_loop = Arc::clone(self);
            let cancel_loop = cancel.clone();
            tokio::spawn(async move {
                mgr_loop.run_loop(cancel_loop, rx).await;
            });

            let mgr_tel = Arc::clone(self);
            let cancel_tel = cancel;
            tokio::spawn(async move {
                mgr_tel.speed_telemetry_loop(cancel_tel).await;
            });
        }
        Ok(())
    }

    pub fn disconnect(self: &Arc<Self>) {
        let mut state = self.lock_state();
        self.stop_locked(&mut state);
    }

    pub fn shutdown(self: &Arc<Self>) {
        let mut state = self.lock_state();
        state.vpn_active = false;
        Self::stop_watchdog_locked(&mut state);
        self.stop_locked(&mut state);
    }

    fn stop_locked(self: &Arc<Self>, state: &mut State) {
        if let Some(cancel) = state.cancel.take() {
            cancel.cancel();
        }
        state.event_tx = None;
        state.control_events.clear();
        state.connected = false;
        state.addr.clear();
        state.token.clear();
        if state.vpn_active {
            self.start_watchdog_locked(state);
        }
    }

    fn start_watchdog_locked(self: &Arc<Self>, state: &mut State) {
        if state.watchdog_task.is_some() {
            return;
        }
        state.watchdog_gen = state.watchdog_gen.wrapping_add(1);
        let watchdog_gen = state.watchdog_gen;
        let weak = Arc::downgrade(self);
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let task = handle.spawn(async move {
            tokio::time::sleep(WATCHDOG_GRACE).await;
            let Some(mgr) = weak.upgrade() else {
                return;
            };
            let should_stop = {
                let mut state = mgr.lock_state();
                if state.watchdog_gen != watchdog_gen {
                    return;
                }
                state.watchdog_task = None;
                if !state.vpn_active || state.connected {
                    false
                } else {
                    state.vpn_active = false;
                    true
                }
            };
            if should_stop {
                tracing::warn!(
                    "[QUIC Disconnect Watchdog] {WATCHDOG_GRACE:?} grace expired while VPN active; terminating TUN"
                );
                if let Some(stop) = mgr.stop_vpn.get() {
                    stop("connection_lost".to_string());
                }
                mgr.emit(json!({
                    "event": "vpn_connection_lost",
                    "reason": "connection_lost",
                }));
            }
        });
        state.watchdog_task = Some(task);
    }

    fn stop_watchdog_locked(state: &mut State) {
        state.watchdog_gen = state.watchdog_gen.wrapping_add(1);
        if let Some(task) = state.watchdog_task.take() {
            task.abort();
        }
    }

    pub fn set_vpn_active(self: &Arc<Self>, active: bool) {
        let changed = {
            let mut state = self.lock_state();
            let changed = state.vpn_active != active;
            state.vpn_active = active;
            if !active {
                Self::stop_watchdog_locked(&mut state);
            } else if !state.connected {
                self.start_watchdog_locked(&mut state);
            }
            changed
        };
        if changed {
            let event = if active { "vpn_on" } else { "vpn_off" };
            self.send_event(json!({ "event": event }));
        }
    }

    pub fn send_event(&self, payload: Value) -> bool {
        let event_name = payload
            .get("event")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match event_name {
            "set_dns_trace" => {
                if let Some(enabled) = payload.get("enabled").and_then(Value::as_bool) {
                    self.lock_state().dns_trace_enabled = enabled;
                    return true;
                }
                return false;
            }
            "set_telemetry_interval" => {
                if let Some(interval) = parse_telemetry_interval(payload.get("interval_ms")) {
                    self.lock_state().telemetry_interval = interval;
                    self.telemetry_reset.notify_one();
                    return true;
                }
                return false;
            }
            _ => {}
        }

        let Ok(mut body) = serde_json::to_vec(&payload) else {
            return false;
        };
        body.push(b'\n');

        let mut state = self.lock_state();
        if state.connected
            && let Some(tx) = &state.event_tx
        {
            if tx.try_send(body).is_ok() {
                return true;
            }
            tracing::warn!("[QUIC] event buffer full, dropped event");
            return false;
        }
        if !is_control_event(event_name) {
            return false;
        }
        Self::enqueue_control_event_locked(&mut state, event_name, body);
        true
    }

    fn enqueue_control_event_locked(state: &mut State, event: &str, body: Vec<u8>) {
        if event == "vpn_on" || event == "vpn_off" {
            state
                .control_events
                .retain(|queued| queued.event != "vpn_on" && queued.event != "vpn_off");
        }
        if state.control_events.len() >= CONTROL_QUEUE_SIZE {
            state.control_events.pop_front();
        }
        state.control_events.push_back(ControlEvent {
            event: event.to_string(),
            body,
        });
    }

    fn queue_control_event_locked(state: &mut State, event: &str) {
        if let Ok(mut body) = serde_json::to_vec(&json!({ "event": event })) {
            body.push(b'\n');
            Self::enqueue_control_event_locked(state, event, body);
        }
    }

    fn flush_control_events_locked(state: &mut State) {
        let Some(tx) = state.event_tx.clone() else {
            state.control_events.clear();
            return;
        };
        while let Some(queued) = state.control_events.pop_front() {
            if tx.try_send(queued.body).is_err() {
                tracing::warn!("[QUIC] event buffer full while flushing control events");
            }
        }
    }

    fn credentials(&self) -> (String, String) {
        let state = self.lock_state();
        (state.addr.clone(), state.token.clone())
    }

    fn server_name(addr: &str) -> String {
        if let Ok(sock) = addr.parse::<SocketAddr>() {
            return sock.ip().to_string();
        }
        if let Some((host, _)) = addr.rsplit_once(':')
            && !host.is_empty()
        {
            return host.trim_matches(['[', ']']).to_string();
        }
        if !addr.is_empty() {
            return addr.to_string();
        }
        FALLBACK_SERVER.to_string()
    }

    fn mark_disconnected(self: &Arc<Self>) {
        let was_connected = {
            let mut state = self.lock_state();
            let was = state.connected;
            state.connected = false;
            if state.vpn_active {
                self.start_watchdog_locked(&mut state);
            }
            was
        };
        if was_connected {
            self.emit(json!({ "event": "disconnected" }));
        }
    }

    fn handle_server_event(self: &Arc<Self>, msg: &Value) {
        let event = msg.get("event").and_then(Value::as_str).unwrap_or_default();
        let can_play = msg
            .get("can_play")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let blocked = event == "vpn_session_blocked"
            || (event == "vpn_session_state" && !can_play)
            || event == "logout";
        if !blocked {
            return;
        }
        let was_active = {
            let mut state = self.lock_state();
            let was = state.vpn_active;
            if was {
                state.vpn_active = false;
                Self::stop_watchdog_locked(&mut state);
            }
            if event == "logout" {
                self.stop_locked(&mut state);
            }
            was
        };
        if was_active {
            tracing::warn!(
                "[QUIC Autonomous Guard] VPN session blocked (event={event}, can_play={can_play}); terminating TUN"
            );
            if let Some(stop) = self.stop_vpn.get() {
                let reason = event.to_string();
                let stop = Arc::clone(stop);
                tokio::spawn(async move {
                    stop(reason);
                });
            }
        }
    }

    async fn run_loop(
        self: Arc<Self>,
        cancel: CancellationToken,
        mut event_rx: mpsc::Receiver<Vec<u8>>,
    ) {
        let mut attempt = 0u32;
        loop {
            if cancel.is_cancelled() {
                return;
            }
            self.emit(json!({ "event": "connecting" }));
            let established = self.connect_once(&cancel, &mut event_rx).await;
            if cancel.is_cancelled() {
                return;
            }
            if established {
                attempt = 0;
            } else {
                attempt = attempt.saturating_add(1);
            }
            self.mark_disconnected();
            let wait = next_backoff(attempt);
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(wait) => {}
            }
        }
    }

    async fn connect_once(
        self: &Arc<Self>,
        cancel: &CancellationToken,
        event_rx: &mut mpsc::Receiver<Vec<u8>>,
    ) -> bool {
        let (addr, token) = self.credentials();
        if addr.is_empty() || token.is_empty() {
            return false;
        }
        let remote = match self.resolve_remote(&addr).await {
            Some(a) => a,
            None => {
                tracing::warn!("[QUIC] resolve {addr}: no address");
                return false;
            }
        };
        let udp = match self.sockets.bind_udp(remote.ip(), &SockOpts::default()) {
            Ok(s) => s,
            Err(err) => {
                tracing::warn!("[QUIC] bind udp: {err}");
                return false;
            }
        };
        let std_udp = match udp.into_std() {
            Ok(s) => s,
            Err(err) => {
                tracing::warn!("[QUIC] udp into_std: {err}");
                return false;
            }
        };
        let mut endpoint = match quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            std_udp,
            Arc::new(quinn::TokioRuntime),
        ) {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!("[QUIC] endpoint: {err}");
                return false;
            }
        };
        endpoint.set_default_client_config(build_client_config());
        let server_name = Self::server_name(&addr);
        let connecting = match endpoint.connect(remote, &server_name) {
            Ok(c) => c,
            Err(err) => {
                tracing::warn!("[QUIC] dial {server_name}: {err}");
                return false;
            }
        };
        let conn = tokio::select! {
            () = cancel.cancelled() => return false,
            res = connecting => match res {
                Ok(c) => c,
                Err(err) => {
                    tracing::warn!("[QUIC] connect {server_name}: {err}");
                    return false;
                }
            }
        };
        let (mut send, recv) = tokio::select! {
            () = cancel.cancelled() => {
                conn.close(0u32.into(), b"cancelled");
                return false;
            }
            res = conn.open_bi() => match res {
                Ok(pair) => pair,
                Err(err) => {
                    conn.close(1u32.into(), b"stream error");
                    tracing::warn!("[QUIC] open stream: {err}");
                    return false;
                }
            }
        };

        let mut auth = match serde_json::to_vec(&json!({ "token": token })) {
            Ok(b) => b,
            Err(_) => return false,
        };
        auth.push(b'\n');
        if let Err(err) = tokio::time::timeout(WRITE_TIMEOUT, send.write_all(&auth)).await {
            tracing::warn!("[QUIC] auth write timeout: {err}");
            conn.close(1u32.into(), b"auth timeout");
            return false;
        }

        {
            let mut state = self.lock_state();
            state.connected = true;
            Self::stop_watchdog_locked(&mut state);
            Self::flush_control_events_locked(&mut state);
        }
        self.emit(json!({ "event": "connected" }));

        let mut reader = BufReader::with_capacity(READ_LINE_LIMIT, recv);
        let mut line = String::new();
        loop {
            line.clear();
            tokio::select! {
                () = cancel.cancelled() => {
                    conn.close(0u32.into(), b"cancelled");
                    return true;
                }
                maybe_body = event_rx.recv() => {
                    if let Some(body) = maybe_body {
                        let _ = tokio::time::timeout(WRITE_TIMEOUT, send.write_all(&body)).await;
                    }
                }
                res = reader.read_line(&mut line) => match res {
                    Ok(0) => {
                        return true;
                    }
                    Ok(n) if n > READ_LINE_LIMIT => {
                        continue;
                    }
                    Ok(_) => {
                        if let Ok(msg) = serde_json::from_str::<Value>(line.trim()) {
                            self.emit(msg.clone());
                            self.handle_server_event(&msg);
                        }
                    }
                    Err(err) => {
                        let text = err.to_string();
                        if text.contains("invalid session") || text.contains("session_terminated") {
                            let logout = json!({
                                "event": "logout",
                                "reason": "invalid_session",
                            });
                            self.emit(logout.clone());
                            self.handle_server_event(&logout);
                        }
                        return true;
                    }
                }
            }
        }
    }

    async fn speed_telemetry_loop(self: Arc<Self>, cancel: CancellationToken) {
        let mut last_up = 0u64;
        let mut last_down = 0u64;
        loop {
            let interval = self.lock_state().telemetry_interval;
            tokio::select! {
                () = cancel.cancelled() => return,
                () = self.telemetry_reset.notified() => continue,
                () = tokio::time::sleep(interval) => {}
            }
            let active = {
                let state = self.lock_state();
                state.vpn_active && state.connected
            };
            if active {
                let (up_bps, down_bps) = self.table.now(false);
                let (total_up, total_down) = self.table.total(false);
                let (delta_up, delta_down) = if last_up > 0 || last_down > 0 {
                    (
                        total_up.saturating_sub(last_up),
                        total_down.saturating_sub(last_down),
                    )
                } else {
                    (0, 0)
                };
                last_up = total_up;
                last_down = total_down;
                self.send_event(json!({
                    "event": "network_speed",
                    "data": { "up_bps": up_bps, "down_bps": down_bps }
                }));
                self.send_event(json!({
                    "event": "bandwidth_usage",
                    "data": { "up_bytes": delta_up, "down_bytes": delta_down }
                }));
            } else {
                last_up = 0;
                last_down = 0;
            }
        }
    }

    pub fn on_connection_start(&self, record: &ConnRecord) {
        let (app_name, package_name) = self.resolve_friendly_app_name(record);
        let host = if !record.meta.host.is_empty() {
            record.meta.host.to_string()
        } else {
            record
                .meta
                .dst_ip
                .map(|ip| ip.to_string())
                .unwrap_or_default()
        };
        let dns_trace = {
            let mut state = self.lock_state();
            if !record.id.is_empty() {
                state.active_ids.insert(record.id.clone(), false);
            }
            state.dns_trace_enabled
        };
        if dns_trace {
            let ts = time::OffsetDateTime::from(record.start)
                .format(&Rfc3339)
                .unwrap_or_default();
            self.send_event(json!({
                "event": "dns_record",
                "data": {
                    "app_name": app_name,
                    "package_name": package_name,
                    "host": host,
                    "time": ts,
                }
            }));
        }
        let dest = record
            .meta
            .dst_ip
            .map(|ip| ip.to_string())
            .unwrap_or_default();
        self.send_event(json!({
            "event": "connection_start",
            "data": {
                "id": record.id,
                "app_name": app_name,
                "package_name": package_name,
                "dest": dest,
            }
        }));
    }

    pub fn on_connection_close(&self, record: &ConnRecord) {
        let removed = self.lock_state().active_ids.remove(&record.id).is_some();
        if removed {
            self.send_event(json!({
                "event": "connection_close",
                "data": { "id": record.id }
            }));
        }
    }

    fn resolve_friendly_app_name(&self, record: &ConnRecord) -> (String, String) {
        let package_name = record.meta.process.clone();
        let mut app_name = package_name.clone();
        if self.android
            && !package_name.is_empty()
            && let Some(label) = self.android_package_label(&package_name)
        {
            app_name = label;
        }
        if app_name.is_empty() {
            app_name = process_basename(&record.meta.process_path).to_string();
        }
        #[cfg(windows)]
        if let Some(stem) = app_name
            .strip_suffix(".exe")
            .or_else(|| app_name.strip_suffix(".EXE"))
        {
            app_name = stem.to_string();
        }
        if app_name.is_empty() && !record.meta.host.is_empty() {
            app_name = record.meta.host.to_string();
        }
        if app_name.is_empty()
            && let Some(ip) = record.meta.dst_ip
        {
            app_name = ip.to_string();
        }
        (app_name, package_name)
    }

    async fn resolve_remote(&self, addr: &str) -> Option<SocketAddr> {
        if let Ok(sock) = addr.parse::<SocketAddr>() {
            return Some(sock);
        }
        let (host, port_str) = addr.rsplit_once(':')?;
        let host = host.trim_matches(['[', ']']);
        let port: u16 = port_str.parse().ok()?;
        match self
            .dns
            .lookup(host, IpVersion::Dual, Initiator::Other)
            .await
        {
            Ok(ips) => {
                let ip = ips.first(IpVersion::Dual)?;
                Some(SocketAddr::new(ip, port))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotConnected => {
                lookup_pre_config(host, port).await
            }
            Err(_) => None,
        }
    }

    fn android_package_label(&self, package_name: &str) -> Option<String> {
        let path = lock(&self.home).as_ref()?.join("package_labels.json");
        let modified = std::fs::metadata(&path).ok()?.modified().ok()?;
        let mut cache = lock(&self.label_cache);
        if cache.as_ref().is_none_or(|(ts, _)| *ts != modified) {
            let bytes = std::fs::read(&path).ok()?;
            let map: HashMap<String, String> = serde_json::from_slice(&bytes).ok()?;
            *cache = Some((modified, map));
        }
        cache
            .as_ref()
            .and_then(|(_, map)| map.get(package_name).cloned())
    }
}

fn process_basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

#[allow(
    clippy::disallowed_methods,
    reason = "only called when live_dns reports NotConnected before any TUN/config runtime exists"
)]
async fn lookup_pre_config(host: &str, port: u16) -> Option<SocketAddr> {
    tokio::net::lookup_host((host, port)).await.ok()?.next()
}

pub fn is_control_event(event: &str) -> bool {
    matches!(
        event,
        "vpn_on" | "vpn_off" | "vpn_session_state_request" | "app_update_check"
    )
}

pub fn parse_telemetry_interval(value: Option<&Value>) -> Option<Duration> {
    let ms = match value {
        None | Some(Value::Null) => MIN_TELEMETRY_INTERVAL_MS,
        Some(Value::Number(n)) => {
            if let Some(u) = n.as_u64() {
                u
            } else if let Some(i) = n.as_i64() {
                i.max(0) as u64
            } else {
                let f = n.as_f64()?;
                if !f.is_finite() {
                    return None;
                }
                f.max(0.0) as u64
            }
        }
        _ => return None,
    };
    Some(Duration::from_millis(
        ms.clamp(MIN_TELEMETRY_INTERVAL_MS, MAX_TELEMETRY_INTERVAL_MS),
    ))
}

pub fn next_backoff(attempt: u32) -> Duration {
    let mut delay = BACKOFF_BASE;
    for _ in 0..attempt {
        delay = (delay * 2).min(BACKOFF_MAX);
        if delay == BACKOFF_MAX {
            break;
        }
    }
    let jitter = rand::rng().random_range(0..BACKOFF_JITTER_MS);
    delay + Duration::from_millis(jitter)
}

#[derive(Debug)]
struct AcceptAnyCert;

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
        ]
    }
}

fn build_client_config() -> quinn::ClientConfig {
    let mut tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN_PROTO.to_vec()];
    let mut transport = quinn::TransportConfig::default();
    if let Ok(idle) = MAX_IDLE_TIMEOUT.try_into() {
        transport.max_idle_timeout(Some(idle));
    }
    transport.keep_alive_interval(Some(KEEP_ALIVE_PERIOD));
    transport.initial_mtu(INITIAL_MTU);
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .expect("rustls ClientConfig supports TLS 1.3");
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_and_caps_with_jitter() {
        let b0 = next_backoff(0);
        assert!(b0 >= BACKOFF_BASE && b0 < BACKOFF_BASE + Duration::from_millis(BACKOFF_JITTER_MS));
        let b10 = next_backoff(10);
        assert!(b10 >= BACKOFF_MAX && b10 < BACKOFF_MAX + Duration::from_millis(BACKOFF_JITTER_MS));
    }

    #[test]
    fn telemetry_interval_clamps_and_rejects_bad_types() {
        assert_eq!(parse_telemetry_interval(None), Some(Duration::from_secs(1)));
        assert_eq!(
            parse_telemetry_interval(Some(&json!(250))),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            parse_telemetry_interval(Some(&json!(120_000))),
            Some(Duration::from_secs(60))
        );
        assert_eq!(parse_telemetry_interval(Some(&json!("fast"))), None);
    }

    #[test]
    fn control_queue_supersedes_vpn_transitions() {
        let mut state = State::default();
        SixQuicManager::enqueue_control_event_locked(&mut state, "vpn_on", b"on1\n".to_vec());
        SixQuicManager::enqueue_control_event_locked(
            &mut state,
            "app_update_check",
            b"upd\n".to_vec(),
        );
        SixQuicManager::enqueue_control_event_locked(&mut state, "vpn_off", b"off\n".to_vec());
        let events: Vec<&str> = state
            .control_events
            .iter()
            .map(|e| e.event.as_str())
            .collect();
        assert_eq!(events, vec!["app_update_check", "vpn_off"]);
    }

    #[test]
    fn server_name_strips_port_and_brackets() {
        assert_eq!(
            SixQuicManager::server_name("quic.beta.six6.me:4243"),
            "quic.beta.six6.me"
        );
        assert_eq!(SixQuicManager::server_name("[::1]:4242"), "::1");
        assert_eq!(SixQuicManager::server_name(""), FALLBACK_SERVER);
    }
}
