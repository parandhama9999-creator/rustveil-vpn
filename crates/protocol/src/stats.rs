use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LOG_ENTRIES: usize = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ConnectionState {
    Disconnected = 0,
    Connecting = 1,
    Connected = 2,
    Reconnecting = 3,
    KillSwitchBlocked = 4,
}

impl ConnectionState {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Connecting,
            2 => Self::Connected,
            3 => Self::Reconnecting,
            4 => Self::KillSwitchBlocked,
            _ => Self::Disconnected,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Reconnecting => "reconnecting",
            Self::KillSwitchBlocked => "kill_switch_blocked",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts_secs: u64,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatsSnapshot {
    pub state: String,
    pub active_profile_id: String,
    pub active_profile_name: String,
    pub server_addr: String,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub active_streams: u64,
    pub total_streams: u64,
    pub failed_streams: u64,
    pub blocked_by_kill_switch: u64,
    pub doh_queries: u64,
    pub doh_failures: u64,
    pub last_latency_ms: u64,
    pub uptime_secs: u64,
    pub kill_switch_enabled: bool,
    pub doh_enabled: bool,
    pub tunnel_healthy: bool,
    pub last_error: String,
}

/// Lock-free runtime statistics shared between the tunnel engine, Web UI, CLI, and JNI.
pub struct TrafficStats {
    started_at_secs: AtomicU64,
    state: AtomicU8,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    active_streams: AtomicU64,
    total_streams: AtomicU64,
    failed_streams: AtomicU64,
    blocked_by_kill_switch: AtomicU64,
    doh_queries: AtomicU64,
    doh_failures: AtomicU64,
    last_latency_ms: AtomicU64,
    kill_switch_enabled: AtomicBool,
    doh_enabled: AtomicBool,
    tunnel_healthy: AtomicBool,
    meta: RwLock<StatsMeta>,
    logs: RwLock<VecDeque<LogEntry>>,
}

struct StatsMeta {
    active_profile_id: String,
    active_profile_name: String,
    server_addr: String,
    last_error: String,
}

impl Default for TrafficStats {
    fn default() -> Self {
        Self::new(true, true)
    }
}

impl TrafficStats {
    pub fn new(kill_switch_enabled: bool, doh_enabled: bool) -> Self {
        Self {
            started_at_secs: AtomicU64::new(now_secs()),
            state: AtomicU8::new(ConnectionState::Disconnected as u8),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            active_streams: AtomicU64::new(0),
            total_streams: AtomicU64::new(0),
            failed_streams: AtomicU64::new(0),
            blocked_by_kill_switch: AtomicU64::new(0),
            doh_queries: AtomicU64::new(0),
            doh_failures: AtomicU64::new(0),
            last_latency_ms: AtomicU64::new(0),
            kill_switch_enabled: AtomicBool::new(kill_switch_enabled),
            doh_enabled: AtomicBool::new(doh_enabled),
            tunnel_healthy: AtomicBool::new(false),
            meta: RwLock::new(StatsMeta {
                active_profile_id: String::new(),
                active_profile_name: String::new(),
                server_addr: String::new(),
                last_error: String::new(),
            }),
            logs: RwLock::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)),
        }
    }

    pub fn set_state(&self, state: ConnectionState) {
        self.state.store(state as u8, Ordering::Relaxed);
    }

    pub fn get_state(&self) -> ConnectionState {
        ConnectionState::from_u8(self.state.load(Ordering::Relaxed))
    }

    pub fn set_active_profile(&self, id: &str, name: &str, server_addr: &str) {
        let mut meta = self.meta.write().unwrap_or_else(|e| e.into_inner());
        meta.active_profile_id = id.to_string();
        meta.active_profile_name = name.to_string();
        meta.server_addr = server_addr.to_string();
    }

    pub fn set_last_error(&self, err: impl Into<String>) {
        let msg = err.into();
        let mut meta = self.meta.write().unwrap_or_else(|e| e.into_inner());
        meta.last_error = msg.clone();
        drop(meta);
        if !msg.is_empty() {
            self.push_log("ERROR", msg);
        }
    }

    pub fn clear_last_error(&self) {
        let mut meta = self.meta.write().unwrap_or_else(|e| e.into_inner());
        meta.last_error.clear();
    }

    pub fn push_log(&self, level: &str, message: impl Into<String>) {
        let mut logs = self.logs.write().unwrap_or_else(|e| e.into_inner());
        if logs.len() >= MAX_LOG_ENTRIES {
            logs.pop_front();
        }
        logs.push_back(LogEntry {
            ts_secs: now_secs(),
            level: level.to_string(),
            message: message.into(),
        });
    }

    pub fn recent_logs(&self) -> Vec<LogEntry> {
        let logs = self.logs.read().unwrap_or_else(|e| e.into_inner());
        logs.iter().cloned().collect()
    }

    pub fn add_tx(&self, bytes: u64) {
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_rx(&self, bytes: u64) {
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn stream_opened(&self) {
        self.active_streams.fetch_add(1, Ordering::Relaxed);
        self.total_streams.fetch_add(1, Ordering::Relaxed);
    }

    pub fn stream_closed(&self) {
        let prev = self.active_streams.load(Ordering::Relaxed);
        if prev > 0 {
            self.active_streams.fetch_sub(1, Ordering::Relaxed);
        }
    }

    pub fn inc_failed_streams(&self) {
        self.failed_streams.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_kill_switch_blocked(&self) {
        self.blocked_by_kill_switch.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_doh_query(&self) {
        self.doh_queries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_doh_failure(&self) {
        self.doh_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_latency_ms(&self, ms: u64) {
        self.last_latency_ms.store(ms, Ordering::Relaxed);
    }

    pub fn set_kill_switch(&self, enabled: bool) {
        self.kill_switch_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn kill_switch_enabled(&self) -> bool {
        self.kill_switch_enabled.load(Ordering::Relaxed)
    }

    pub fn set_doh_enabled(&self, enabled: bool) {
        self.doh_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn doh_enabled(&self) -> bool {
        self.doh_enabled.load(Ordering::Relaxed)
    }

    pub fn set_tunnel_healthy(&self, healthy: bool) {
        self.tunnel_healthy.store(healthy, Ordering::Relaxed);
    }

    pub fn tunnel_healthy(&self) -> bool {
        self.tunnel_healthy.load(Ordering::Relaxed)
    }

    pub fn reset_uptime(&self) {
        self.started_at_secs.store(now_secs(), Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        let meta = self.meta.read().unwrap_or_else(|e| e.into_inner());
        let started = self.started_at_secs.load(Ordering::Relaxed);
        StatsSnapshot {
            state: self.get_state().as_str().to_string(),
            active_profile_id: meta.active_profile_id.clone(),
            active_profile_name: meta.active_profile_name.clone(),
            server_addr: meta.server_addr.clone(),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            active_streams: self.active_streams.load(Ordering::Relaxed),
            total_streams: self.total_streams.load(Ordering::Relaxed),
            failed_streams: self.failed_streams.load(Ordering::Relaxed),
            blocked_by_kill_switch: self.blocked_by_kill_switch.load(Ordering::Relaxed),
            doh_queries: self.doh_queries.load(Ordering::Relaxed),
            doh_failures: self.doh_failures.load(Ordering::Relaxed),
            last_latency_ms: self.last_latency_ms.load(Ordering::Relaxed),
            uptime_secs: now_secs().saturating_sub(started),
            kill_switch_enabled: self.kill_switch_enabled(),
            doh_enabled: self.doh_enabled(),
            tunnel_healthy: self.tunnel_healthy(),
            last_error: meta.last_error.clone(),
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
