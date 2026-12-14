//! Transport-agnostic traits decoupling `imsg-core` from `imsg-server`'s TLS push hub,
//! built-in relay server, and TOML config so the exact same engine runs on a Linux VPS
//! and natively inside Android (`libimsg_core.so` on Sonim XP3800).

use crate::media::MediaStore;
use anyhow::Result;
use async_trait::async_trait;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{broadcast, watch};

/// An encoded `AppBody` arriving from a phone client (either remote over TLS or local JNI).
#[derive(Debug)]
pub struct IncomingClientMsg {
    pub client_id: String,
    pub seq: u64,
    pub body: Vec<u8>,
}

/// Live status of the Apple validation-data relay (built-in `RelayHub` on server, or external
/// relay URL when running Direct iMessage on-device).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayStatus {
    pub provider_connected: bool,
    pub provider_code: Option<String>,
    pub last_answered_ms: Option<u64>,
}

/// Abstracts the downstream client transport (`Hub` on server, `LocalSink` on Android).
#[async_trait]
pub trait MessageSink: Send + Sync {
    async fn deliver(&self, client_id: &str, body: Vec<u8>) -> Result<()>;
    async fn deliver_all(&self, body: Vec<u8>) -> Result<()>;
    async fn deliver_connected(&self, body: Vec<u8>);
    fn subscribe_connects(&self) -> broadcast::Receiver<String>;
    fn connected_client_ids(&self) -> Vec<String>;
    fn media(&self) -> &Arc<MediaStore>;
}

/// Abstracts Apple validation-data relay status reporting.
pub trait RelayStatusSource: Send + Sync {
    fn status(&self) -> RelayStatus;
    fn subscribe_status(&self) -> watch::Receiver<RelayStatus>;
}

/// Simple status source for Direct on-device iMessage pointing at an external validation relay.
pub struct StaticRelaySource {
    tx: watch::Sender<RelayStatus>,
}

impl StaticRelaySource {
    pub fn new(connected: bool) -> Self {
        let (tx, _) = watch::channel(RelayStatus {
            provider_connected: connected,
            provider_code: None,
            last_answered_ms: None,
        });
        Self { tx }
    }

    pub fn set_connected(&self, connected: bool) {
        let _ = self.tx.send(RelayStatus {
            provider_connected: connected,
            provider_code: self.tx.borrow().provider_code.clone(),
            last_answered_ms: self.tx.borrow().last_answered_ms,
        });
    }
}

impl RelayStatusSource for StaticRelaySource {
    fn status(&self) -> RelayStatus {
        self.tx.borrow().clone()
    }

    fn subscribe_status(&self) -> watch::Receiver<RelayStatus> {
        self.tx.subscribe()
    }
}

/// Sleep-aware wakeup / wakelock hooks for mobile battery efficiency.
/// On Android, backed by `AlarmManager.setExactAndAllowWhileIdle` + brief partial `WakeLock`s
/// so the CPU enters deep sleep between APNs keepalives and screen-off RCS `PullMessages` ticks.
pub trait WakeupDriver: Send + Sync {
    fn schedule_wakeup(&self, key: &str, delay_ms: u64);
    fn cancel_wakeup(&self, key: &str);
    fn acquire_wakelock(&self, holder: &str, max_ms: u64);
    fn release_wakelock(&self, holder: &str);
}

/// No-op wakeup driver for always-on servers.
pub struct NoopWakeupDriver;

impl WakeupDriver for NoopWakeupDriver {
    fn schedule_wakeup(&self, _key: &str, _delay_ms: u64) {}
    fn cancel_wakeup(&self, _key: &str) {}
    fn acquire_wakelock(&self, _holder: &str, _max_ms: u64) {}
    fn release_wakelock(&self, _holder: &str) {}
}

/// How Apple APNs keepalive pings and `SetState` (0x14) intervals are managed.
#[derive(Debug, Clone, Copy)]
pub enum ApnsKeepAlivePolicy {
    /// Server default: internal tokio timer, fixed interval (default 60s), `SetState` `0x7FFFFFFF`.
    ServerFixed { interval_secs: u64 },
    /// Mobile battery-saving mode: suppresses rustpush's 60s timer, negotiates `SetState` (0x14)
    /// interval with Apple's courier, adapts from `initial_secs` (e.g. 300s) up to `max_secs`
    /// (e.g. 1500s / 25 min), and drives pings via `WakeupDriver` (`AlarmManager`).
    MobileAdaptive { initial_secs: u32, max_secs: u32 },
}

impl Default for ApnsKeepAlivePolicy {
    fn default() -> Self {
        Self::ServerFixed { interval_secs: 60 }
    }
}

/// Runtime control events pushed from the Android host into the Apple iMessage loop.
#[derive(Debug, Clone)]
pub enum AppleControlEvent {
    /// Fired when Android's `AlarmManager` triggers the `"apns"` keepalive wakeup.
    KeepAliveTick,
    /// Fired when the screen turns on (`true`) or off (`false`) so `SetState` updates active/background state.
    ScreenInteractive(bool),
}

/// Transport-independent configuration for the Apple iMessage backend.
#[derive(Clone)]
pub struct AppleCoreConfig {
    pub apple_dir: PathBuf,
    pub state_dir: PathBuf,
    pub renewal_lead_days: u64,
    pub preferred_handle: Option<String>,
    pub apns_keepalive: ApnsKeepAlivePolicy,
    pub wakeup: Arc<dyn WakeupDriver>,
}

/// Power management strategy for Google RCS Tachygram receive.
#[derive(Debug, Clone, Copy)]
pub enum RcsPowerMode {
    /// Always hold open the `Messaging/ReceiveMessages` HTTP/2 stream (server default).
    AlwaysStream,
    /// Mobile battery-saving mode: hold open `ReceiveMessages` while screen is on / active
    /// (or briefly after sending), and close it during screen-off Doze, using `WakeupDriver`
    /// (`AlarmManager`) every `sleep_poll_secs` to run a fast `PullMessages` + `AckMessages`.
    PowerAware { sleep_poll_secs: u64 },
}

impl Default for RcsPowerMode {
    fn default() -> Self {
        Self::AlwaysStream
    }
}

/// Transport-independent configuration for the Google RCS (Tachygram) backend.
#[derive(Clone)]
pub struct RcsCoreConfig {
    pub rcs_dir: PathBuf,
    pub strip_media_metadata: bool,
    pub sanitize_filenames: bool,
    pub send_delivery_receipts: bool,
    pub power_mode: RcsPowerMode,
    pub wakeup: Arc<dyn WakeupDriver>,
}

/// Restricts file/directory permissions to owner-only on Unix; no-op on Windows.
#[cfg(unix)]
pub fn restrict_permissions(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        let mode = if meta.is_dir() { 0o700 } else { 0o600 };
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
}

#[cfg(not(unix))]
pub fn restrict_permissions(_path: &std::path::Path) {}
