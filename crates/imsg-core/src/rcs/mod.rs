//! Google RCS (Tachygram) provider backend for `imsg-server`.
//!
//! Speaks Tachygram HTTP/2 gRPC (`instantmessaging-pa-*.googleapis.com:443`) + Copper HTTP FT
//! (`rcs-copper-optimized-us.googleapis.com`) and translates seamlessly to/from `imsg-server`'s
//! standard `AppBody` + `MediaStore` pipeline.
//!
//! RCS message IDs and group GUIDs are namespaced with the `"rcs:"` prefix so Apple iMessage
//! and Google RCS can coexist in the same `imsg-server` and phone database with zero collisions.

pub mod copper;
pub mod cpim;
pub mod creds;
pub mod e2ee;
pub mod grpc;
pub mod mls;
pub mod mls_kds;
pub mod privacy;
pub mod wire;

use crate::body::{
    AppBody, InAttachment, OutAttachment, GROUP_PARTICIPANTS, GROUP_RENAMED, REG_STATE_FAILED,
    REG_STATE_NEEDS_PHONE, REG_STATE_OK,
};
use crate::rcs::copper::UploadPrivacy;
use crate::rcs::cpim::{DecodedRcsContent, MIME_E2EE};
use crate::rcs::creds::{normalize_e164, now_epoch_ms, RcsCredentials};
use crate::rcs::e2ee::E2eeStore;
use crate::rcs::grpc::{grpc_unary, GrpcStream};
use crate::rcs::mls::{MlsEngine, MlsIncomingResult};
use crate::rcs::privacy::redact_phone;
use crate::rcs::wire::{
    decode_create_group_resp, decode_get_group_info_resp, decode_get_online_status_resp,
    decode_get_prekey_batch_resp, decode_group_message, decode_lookup_registered_resp,
    decode_pull_messages_resp, decode_receive_event, encode_ack_messages_req,
    encode_add_group_users_req, encode_change_group_profile_req, encode_create_group_req,
    encode_get_group_info_req, encode_get_online_status_req, encode_get_prekey_batch_req,
    encode_kick_group_users_req, encode_lookup_registered_req, encode_pull_messages_req,
    encode_receive_messages_req, encode_revoke_messages_req, encode_send_message_req,
    encode_set_prekeys_req, unwrap_inbox_tachygram, GroupNotification, InboxMessage,
    PeerPreKeyBundle, ReceiveEvent, TachygramMessage, TachyonId, MSG_CLASS_EPHEMERAL,
    MSG_CLASS_USER, MSG_TYPE_GROUP, ONLINE_STATUS_OFFLINE, ONLINE_STATUS_ONLINE,
};
use crate::sink::{MessageSink, RcsCoreConfig, RcsPowerMode, WakeupDriver};
use anyhow::{anyhow, bail, Result};
use base64::Engine as _;
use log::{debug, info, warn};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, RwLock};
use uuid::Uuid;

pub const RCS_PREFIX: &str = "rcs:";
const CAP_TTL_MS: u64 = 12 * 3600 * 1000;
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(35);

const PATH_LOOKUP: &str =
    "/google.internal.communications.instantmessaging.v1.Registration/LookupRegistered";
const PATH_GET_PREKEY_BATCH: &str =
    "/google.internal.communications.instantmessaging.v1.Registration/GetPreKeyBatch";
const PATH_SET_PREKEYS: &str =
    "/google.internal.communications.instantmessaging.v1.Registration/SetPreKeys";
const PATH_GET_ONLINE_STATUS: &str =
    "/google.internal.communications.instantmessaging.v1.UserData/GetOnlineStatus";
const PATH_RECEIVE: &str =
    "/google.internal.communications.instantmessaging.v1.Messaging/ReceiveMessages";
const PATH_PULL: &str =
    "/google.internal.communications.instantmessaging.v1.Messaging/PullMessages";
const PATH_ACK: &str =
    "/google.internal.communications.instantmessaging.v1.Messaging/AckMessages";
const PATH_SEND: &str =
    "/google.internal.communications.instantmessaging.v1.Messaging/SendMessage";
const PATH_REVOKE: &str =
    "/google.internal.communications.instantmessaging.v1.Messaging/RevokeMessagesById";
const PATH_CREATE_GROUP: &str =
    "/google.internal.communications.instantmessaging.v1.Group/CreateGroup";
const PATH_GET_GROUP_INFO: &str =
    "/google.internal.communications.instantmessaging.v1.Group/GetGroupInfo";
const PATH_ADD_GROUP_USERS: &str =
    "/google.internal.communications.instantmessaging.v1.Group/AddGroupUsers";
const PATH_KICK_GROUP_USERS: &str =
    "/google.internal.communications.instantmessaging.v1.Group/KickGroupUsers";
const PATH_CHANGE_GROUP_PROFILE: &str =
    "/google.internal.communications.instantmessaging.v1.Group/ChangeGroupProfile";

pub fn is_rcs_id(id: &str) -> bool {
    id.starts_with(RCS_PREFIX)
}

pub fn to_rcs_id(raw: &str) -> String {
    if raw.starts_with(RCS_PREFIX) {
        raw.to_string()
    } else {
        format!("{}{}", RCS_PREFIX, raw)
    }
}

pub fn strip_rcs_id(id: &str) -> &str {
    id.strip_prefix(RCS_PREFIX).unwrap_or(id)
}

pub fn to_tel_handle(e164: &str) -> String {
    let norm = normalize_e164(e164);
    if norm.starts_with("tel:") {
        norm
    } else {
        format!("tel:{}", norm)
    }
}

pub fn strip_tel_handle(target: &str) -> Option<String> {
    let trimmed = target.trim();
    if trimmed.starts_with("mailto:") || trimmed.contains('@') {
        return None;
    }
    let e164 = normalize_e164(trimmed);
    if e164.starts_with('+') && e164.len() >= 7 {
        Some(e164)
    } else {
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct GroupStore {
    /// Tachygram `group_id` -> member E.164 list + optional display name.
    groups: HashMap<String, StoredGroup>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoredGroup {
    members: Vec<String>,
    name: String,
}

impl GroupStore {
    fn load(dir: &Path) -> Self {
        let p = dir.join("groups.json");
        std::fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save(&self, dir: &Path) {
        let _ = std::fs::create_dir_all(dir);
        let p = dir.join("groups.json");
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(&p, json);
        }
    }

    fn find_by_members(&self, sorted_members: &[String]) -> Option<String> {
        for (gid, g) in &self.groups {
            let mut m = g.members.clone();
            m.sort();
            m.dedup();
            if m == sorted_members {
                return Some(gid.clone());
            }
        }
        None
    }
}

#[derive(Debug, Clone)]
pub struct RcsStatusSnapshot {
    pub connected: bool,
    pub msisdn: String,
    pub expires_at_ms: u64,
    pub state: u8,
    pub detail: String,
}

impl RcsStatusSnapshot {
    pub fn to_body(&self) -> AppBody {
        AppBody::RcsStatus {
            connected: self.connected,
            msisdn: self.msisdn.clone(),
            expires_at_ms: self.expires_at_ms,
            state: self.state,
            detail: self.detail.clone(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct PeerCap {
    registered: bool,
    has_etouffee: bool,
    registration_ids: Vec<String>,
    updated_ms: u64,
}

/// Cloneable handle used by `router.rs` to call into the running RCS backend.
#[derive(Clone)]
pub struct RcsHandle {
    rcs_dir: PathBuf,
    hub: Arc<dyn MessageSink>,
    creds: Arc<RwLock<Option<RcsCredentials>>>,
    e2ee: Arc<tokio::sync::Mutex<E2eeStore>>,
    mls: Arc<tokio::sync::Mutex<MlsEngine>>,
    groups: Arc<RwLock<GroupStore>>,
    cap_cache: Arc<RwLock<HashMap<String, PeerCap>>>,
    status: Arc<RwLock<RcsStatusSnapshot>>,
    reload_tx: mpsc::Sender<()>,
    strip_media_metadata: bool,
    sanitize_filenames: bool,
    send_delivery_receipts: bool,
    power_mode: RcsPowerMode,
    wakeup: Arc<dyn WakeupDriver>,
    screen_interactive: Arc<AtomicBool>,
    active_boost_until_ms: Arc<AtomicU64>,
}

impl RcsHandle {
    pub fn new(cfg: &RcsCoreConfig, hub: Arc<dyn MessageSink>) -> Result<(Self, mpsc::Receiver<()>)> {
        let rcs_dir = cfg.rcs_dir.clone();
        std::fs::create_dir_all(&rcs_dir)?;
        let initial_creds = RcsCredentials::load(&rcs_dir)?;
        let e2ee_store = E2eeStore::load(&rcs_dir).unwrap_or_default();
        let mls_engine = MlsEngine::load(&rcs_dir)?;
        let groups = GroupStore::load(&rcs_dir);
        let initial_status = match &initial_creds {
            Some(c) => RcsStatusSnapshot {
                connected: false,
                msisdn: c.msisdn.clone(),
                expires_at_ms: c.valid_until_ms,
                state: if c.is_expired() { REG_STATE_NEEDS_PHONE } else { REG_STATE_OK },
                detail: if c.is_expired() {
                    "RCS credentials expired; refresh on phone".into()
                } else {
                    "Connecting...".into()
                },
            },
            None => RcsStatusSnapshot {
                connected: false,
                msisdn: String::new(),
                expires_at_ms: 0,
                state: REG_STATE_NEEDS_PHONE,
                detail: "Waiting for RCS credentials".into(),
            },
        };
        let (reload_tx, reload_rx) = mpsc::channel(16);
        Ok((
            Self {
                rcs_dir,
                hub,
                creds: Arc::new(RwLock::new(initial_creds)),
                e2ee: Arc::new(tokio::sync::Mutex::new(e2ee_store)),
                mls: Arc::new(tokio::sync::Mutex::new(mls_engine)),
                groups: Arc::new(RwLock::new(groups)),
                cap_cache: Arc::new(RwLock::new(HashMap::new())),
                status: Arc::new(RwLock::new(initial_status)),
                reload_tx,
                strip_media_metadata: cfg.strip_media_metadata,
                sanitize_filenames: cfg.sanitize_filenames,
                send_delivery_receipts: cfg.send_delivery_receipts,
                power_mode: cfg.power_mode,
                wakeup: Arc::clone(&cfg.wakeup),
                screen_interactive: Arc::new(AtomicBool::new(true)),
                active_boost_until_ms: Arc::new(AtomicU64::new(0)),
            },
            reload_rx,
        ))
    }

    /// Updates screen interactivity for `RcsPowerMode::PowerAware`: switches between live
    /// `ReceiveMessages` streaming (screen on) and `AlarmManager`-driven `PullMessages` (screen off).
    pub fn set_screen_interactive(&self, interactive: bool) {
        let prev = self.screen_interactive.swap(interactive, Ordering::SeqCst);
        if prev != interactive {
            info!("[rcs] screen interactive={} (power_mode={:?})", interactive, self.power_mode);
            let _ = self.reload_tx.try_send(());
        }
    }

    /// Triggers an immediate `PullMessages` check (called when Android's `AlarmManager` fires
    /// the `"rcs_poll"` wakeup during screen-off Doze).
    pub fn trigger_pull_now(&self) {
        let _ = self.reload_tx.try_send(());
    }

    /// Extends live streaming for 60s after an outgoing send so immediate replies arrive instantly.
    pub fn note_outgoing_activity(&self) {
        if matches!(self.power_mode, RcsPowerMode::PowerAware { .. }) {
            self.active_boost_until_ms
                .store(now_epoch_ms().saturating_add(60_000), Ordering::SeqCst);
            let _ = self.reload_tx.try_send(());
        }
    }

    fn should_stream(&self) -> bool {
        match self.power_mode {
            RcsPowerMode::AlwaysStream => true,
            RcsPowerMode::PowerAware { .. } => {
                if self.screen_interactive.load(Ordering::SeqCst) {
                    true
                } else {
                    now_epoch_ms() < self.active_boost_until_ms.load(Ordering::SeqCst)
                }
            }
        }
    }

    pub async fn status(&self) -> RcsStatusSnapshot {
        self.status.read().await.clone()
    }

    pub async fn handle_e164(&self) -> Option<String> {
        self.creds.read().await.as_ref().map(|c| c.msisdn.clone())
    }

    pub async fn is_ready(&self) -> bool {
        let g = self.creds.read().await;
        matches!(g.as_ref(), Some(c) if !c.is_expired())
    }

    /// Updates RCS credentials from a JSON payload pushed by the phone (`BODY_RCS_CREDS`).
    /// Passing `{"clear":true}` deregisters/disconnects RCS cleanly and removes stored credentials.
    pub async fn update_credentials(&self, raw_json: &str) -> Result<RcsStatusSnapshot> {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw_json) {
            if v.get("clear").and_then(|x| x.as_bool()).unwrap_or(false)
                || v.get("deregister").and_then(|x| x.as_bool()).unwrap_or(false)
            {
                return self.clear_credentials().await;
            }
        }
        let new_creds = RcsCredentials::from_json_or_rcs_config(raw_json)?;
        new_creds.save(&self.rcs_dir)?;
        info!(
            "[rcs] updated credentials for {} (valid until {} ms)",
            redact_phone(&new_creds.msisdn),
            new_creds.valid_until_ms
        );
        {
            let mut g = self.creds.write().await;
            *g = Some(new_creds.clone());
        }
        {
            let mut st = self.status.write().await;
            st.msisdn = new_creds.msisdn.clone();
            st.expires_at_ms = new_creds.valid_until_ms;
            st.state = REG_STATE_OK;
            st.detail = "Credentials updated; connecting...".into();
        }
        let _ = self.reload_tx.try_send(());
        let snap = self.status().await;
        if let Ok(enc) = snap.to_body().encode() {
            self.hub.deliver_connected(enc).await;
        }
        Ok(snap)
    }

    /// Removes persisted RCS credentials, clears cached peer capabilities, and stops the active
    /// Tachygram receive stream.
    pub async fn clear_credentials(&self) -> Result<RcsStatusSnapshot> {
        RcsCredentials::delete(&self.rcs_dir)?;
        {
            let mut g = self.creds.write().await;
            *g = None;
        }
        self.cap_cache.write().await.clear();
        {
            let mut st = self.status.write().await;
            st.connected = false;
            st.msisdn.clear();
            st.expires_at_ms = 0;
            st.state = REG_STATE_NEEDS_PHONE;
            st.detail = "Not set up".into();
        }
        info!("[rcs] cleared RCS credentials (disconnected)");
        let _ = self.reload_tx.try_send(());
        let snap = self.status().await;
        if let Ok(enc) = snap.to_body().encode() {
            self.hub.deliver_connected(enc).await;
        }
        Ok(snap)
    }

    /// Checks RCS reachability for a batch of normalized targets (`tel:+1...`).
    /// Returns `(rcs_registered, not_registered)`.
    pub async fn check_targets(&self, targets: &[String]) -> (Vec<String>, Vec<String>) {
        let Some(creds) = self.creds.read().await.clone() else {
            return (Vec::new(), targets.to_vec());
        };
        if creds.is_expired() {
            return (Vec::new(), targets.to_vec());
        }
        let now = now_epoch_ms();
        let mut reg = Vec::new();
        let mut unreg = Vec::new();
        let mut to_query: Vec<(String, String)> = Vec::new(); // (orig_target, e164)

        {
            let cache = self.cap_cache.read().await;
            for t in targets {
                let Some(e164) = strip_tel_handle(t) else {
                    unreg.push(t.clone());
                    continue;
                };
                if let Some(cap) = cache.get(&e164) {
                    if now.saturating_sub(cap.updated_ms) < CAP_TTL_MS {
                        if cap.registered {
                            reg.push(t.clone());
                        } else {
                            unreg.push(t.clone());
                        }
                        continue;
                    }
                }
                to_query.push((t.clone(), e164));
            }
        }

        if to_query.is_empty() {
            return (reg, unreg);
        }

        let phones: Vec<String> = to_query.iter().map(|(_, e)| e.clone()).collect();
        let mut map: HashMap<String, PeerCap> = HashMap::new();
        match self.lookup_registered_live(&creds, &phones).await {
            Ok(results) => {
                for u in results {
                    map.insert(
                        normalize_e164(&u.phone),
                        PeerCap {
                            registered: u.registered,
                            has_etouffee: u.has_etouffee,
                            registration_ids: u.registration_ids,
                            updated_ms: now,
                        },
                    );
                }
            }
            Err(e) => {
                warn!("[rcs] LookupRegistered failed: {:#}", e);
            }
        }

        // For any number not registered directly on Tachygram (e.g. iOS 18+ iPhones or
        // carrier-federated RCS hubs), fall back to UserData/GetOnlineStatus:
        // ONLINE (2) or OFFLINE (1) means federated RCS-capable; NOT_RCS (3) means SMS-only.
        for (_, e164) in &to_query {
            if map.get(e164).map(|c| c.registered).unwrap_or(false) {
                continue;
            }
            match self.get_online_status_live(&creds, e164).await {
                Ok(status) => {
                    if status == ONLINE_STATUS_ONLINE || status == ONLINE_STATUS_OFFLINE {
                        debug!("[rcs] federated RCS detected via GetOnlineStatus (status={})", status);
                        map.insert(
                            e164.clone(),
                            PeerCap {
                                registered: true,
                                has_etouffee: false,
                                registration_ids: Vec::new(),
                                updated_ms: now,
                            },
                        );
                    }
                }
                Err(e) => {
                    warn!("[rcs] GetOnlineStatus failed for {}: {:#}", redact_phone(e164), e);
                }
            }
        }

        let mut cache = self.cap_cache.write().await;
        for (orig, e164) in to_query {
            let cap = map.remove(&e164).unwrap_or(PeerCap {
                registered: false,
                has_etouffee: false,
                registration_ids: Vec::new(),
                updated_ms: now,
            });
            let ok = cap.registered;
            cache.insert(e164, cap);
            if ok {
                reg.push(orig);
            } else {
                unreg.push(orig);
            }
        }
        (reg, unreg)
    }

    async fn get_peer_cap(&self, creds: &RcsCredentials, e164: &str) -> PeerCap {
        let now = now_epoch_ms();
        {
            let cache = self.cap_cache.read().await;
            if let Some(c) = cache.get(e164) {
                if now.saturating_sub(c.updated_ms) < CAP_TTL_MS {
                    return c.clone();
                }
            }
        }
        if let Ok(results) = self.lookup_registered_live(creds, &[e164.to_string()]).await {
            if let Some(u) = results.into_iter().next() {
                let cap = PeerCap {
                    registered: u.registered,
                    has_etouffee: u.has_etouffee,
                    registration_ids: u.registration_ids,
                    updated_ms: now,
                };
                self.cap_cache
                    .write()
                    .await
                    .insert(e164.to_string(), cap.clone());
                return cap;
            }
        }
        PeerCap::default()
    }

    async fn fetch_prekey_bundle(
        &self,
        tok: &[u8],
        host: &str,
        port: u16,
        phone: &str,
        reg_ids: &[String],
    ) -> Result<Option<PeerPreKeyBundle>> {
        let req = encode_get_prekey_batch_req(tok, &[(phone, reg_ids)]);
        let resp = grpc_unary(host, port, PATH_GET_PREKEY_BATCH, &req).await?;
        let bundles = decode_get_prekey_batch_resp(&resp)?;
        Ok(bundles.into_iter().next())
    }

    /// Attempts to encrypt an outgoing message using GSMA UP 3.0 / RFC 9420 MLS first
    /// (cross-platform iPhone & modern Android), then Google Scytale / Etouffee (older Android),
    /// and finally falls back to standard UP 2.7/3.0 CPIM if the peer supports neither.
    async fn maybe_encrypt_outbound(
        &self,
        creds: &RcsCredentials,
        tok: &[u8],
        host: &str,
        port: u16,
        single_peer: Option<&str>,
        dest: &TachyonId,
        group_id_opt: Option<&TachyonId>,
        msg_id: &str,
        plain_tm: TachygramMessage,
    ) -> TachygramMessage {
        let conv_key = if let Some(g) = group_id_opt {
            format!("group:{}", g.id)
        } else if let Some(p) = single_peer {
            p.to_string()
        } else {
            dest.id.clone()
        };

        // 1. GSMA UP 3.0 / RFC 9420 MLS
        let now_secs = now_epoch_ms() / 1000;
        let (has_mls_group, has_kds_cert) = {
            let m = self.mls.lock().await;
            (m.has_group_for_conv(&conv_key), m.has_valid_kds_cert(now_secs))
        };

        let mls_ready = if has_mls_group {
            true
        } else if has_kds_cert {
            if let (Some(peer), Ok((kds_host, kds_port))) = (single_peer, creds.kds_host_and_port()) {
                match mls_kds::kds_claim_key_packages(&kds_host, kds_port, tok, &[peer], 1).await {
                    Ok(claimed) if !claimed.is_empty() && !claimed[0].key_packages.is_empty() => {
                        let peer_kp = claimed[0].key_packages[0].clone();
                        let created = {
                            let m = self.mls.lock().await;
                            let r = m.create_group_with_peers(&creds.msisdn, &conv_key, &[peer_kp]);
                            if r.is_ok() {
                                let _ = m.save(&self.rcs_dir);
                            }
                            r
                        };
                        match created {
                            Ok((_gid, commit_bytes, welcome_bytes)) => {
                                let ctrl_mid = Uuid::new_v4().to_string();
                                if let Err(e) = mls_kds::mls_create_conversation(
                                    host,
                                    port,
                                    tok,
                                    dest,
                                    &ctrl_mid,
                                    &commit_bytes,
                                )
                                .await
                                {
                                    warn!("[rcs] CreateMlsConversation failed: {:#}", e);
                                }
                                // Deliver RFC 9420 Welcome message to peer
                                let welcome_tm = TachygramMessage {
                                    contents: vec![wire::TachygramContent {
                                        mime_type: cpim::MIME_MLS.into(),
                                        content: welcome_bytes,
                                    }],
                                    headers: Vec::new(),
                                };
                                let w_mid = Uuid::new_v4().to_string();
                                let w_req = encode_send_message_req(
                                    tok,
                                    dest,
                                    &TachyonId::phone(&creds.msisdn),
                                    group_id_opt,
                                    &w_mid,
                                    MSG_CLASS_USER,
                                    &welcome_tm,
                                );
                                if let Err(e) = grpc_unary(host, port, PATH_SEND, &w_req).await {
                                    warn!("[rcs] MLS Welcome send failed: {:#}", e);
                                    false
                                } else {
                                    info!("[rcs] established RFC 9420 MLS E2EE session with {}", redact_phone(peer));
                                    true
                                }
                            }
                            Err(e) => {
                                warn!("[rcs] MLS create_group failed: {:#}", e);
                                false
                            }
                        }
                    }
                    _ => false,
                }
            } else {
                false
            }
        } else {
            false
        };

        if mls_ready {
            let from_uri = format!("tel:{}", creds.msisdn);
            let to_uri = if let Some(p) = single_peer {
                format!("tel:{}", p)
            } else {
                format!("sip:{}@rcs.google.com", dest.id)
            };
            let iso = format_utc_now(now_secs);
            let cpim_bytes = cpim::wrap_cpim_bytes(&from_uri, &to_uri, msg_id, &iso, &plain_tm);
            let enc_res = {
                let m = self.mls.lock().await;
                let r = m.encrypt_application_message(&creds.msisdn, &conv_key, &cpim_bytes);
                if r.is_ok() {
                    let _ = m.save(&self.rcs_dir);
                }
                r
            };
            match enc_res {
                Ok(mls_wire) => {
                    debug!("[rcs] encrypted outbound message with GSMA UP 3.0 MLS");
                    return TachygramMessage {
                        contents: vec![wire::TachygramContent {
                            mime_type: cpim::MIME_MLS.into(),
                            content: mls_wire,
                        }],
                        headers: Vec::new(),
                    };
                }
                Err(e) => warn!("[rcs] MLS encrypt failed: {:#}; trying Scytale/fallback", e),
            }
        }

        // 2. Scytale / Etouffee (Signal v3) for Android Google Messages peers
        self.maybe_encrypt_scytale(creds, tok, host, port, single_peer, plain_tm)
            .await
    }

    /// Bootstraps KDS X.509 certificate & RFC 9420 KeyPackages when ACS MLS config is present.
    async fn bootstrap_mls_if_configured(&self, creds: &RcsCredentials, tok: &[u8]) {
        let now_ms = now_epoch_ms();
        let now_secs = now_ms / 1000;
        let Ok((kds_host, kds_port)) = creds.kds_host_and_port() else {
            return;
        };

        let need_cert = { !self.mls.lock().await.has_valid_kds_cert(now_secs) };
        if need_cert {
            if let Some(ref proof_b64) = creds.mls_signed_identity_proof_b64 {
                if let Ok(proof_bytes) = base64::engine::general_purpose::STANDARD.decode(proof_b64.trim()) {
                    let req_res = {
                        let m = self.mls.lock().await;
                        let r = m.build_kds_create_cert_req(
                            tok,
                            &creds.msisdn,
                            &proof_bytes,
                            creds.mls_signed_identity_expiry_secs,
                            now_secs,
                        );
                        let _ = m.save(&self.rcs_dir);
                        r
                    };
                    if let Ok(req_bytes) = req_res {
                        match grpc_unary(&kds_host, kds_port, mls_kds::PATH_KDS_CREATE_CERT, &req_bytes).await {
                            Ok(resp_bytes) => {
                                match mls_kds::decode_create_certificate_resp(&resp_bytes) {
                                    Ok(cert_resp) => {
                                        let m = self.mls.lock().await;
                                        if m.install_kds_cert_chain(
                                            cert_resp.leaf_cert_der,
                                            cert_resp.cert_chain_der,
                                            now_secs + 29 * 86_400,
                                        )
                                        .is_ok()
                                        {
                                            let _ = m.save(&self.rcs_dir);
                                            info!("[rcs] obtained GSMA UP 3.0 KDS X.509 certificate chain");
                                        }
                                    }
                                    Err(e) => warn!("[rcs] KDS CreateCertificate decode failed: {:#}", e),
                                }
                            }
                            Err(e) => warn!("[rcs] KDS CreateCertificate failed: {:#}", e),
                        }
                    }
                }
            }
        }

        let (has_cert, need_kps) = {
            let m = self.mls.lock().await;
            (m.has_valid_kds_cert(now_secs), m.needs_key_package_upload(now_ms))
        };
        if has_cert && need_kps {
            let gen = {
                let m = self.mls.lock().await;
                let r = m.generate_key_packages(&creds.msisdn, 25);
                if r.is_ok() {
                    let _ = m.save(&self.rcs_dir);
                }
                r
            };
            if let Ok((kps, lr)) = gen {
                match mls_kds::kds_upload_key_packages(&kds_host, kds_port, tok, &kps, Some(&lr)).await {
                    Ok(()) => {
                        let m = self.mls.lock().await;
                        m.mark_key_packages_uploaded(now_ms);
                        let _ = m.save(&self.rcs_dir);
                        info!("[rcs] uploaded {} RFC 9420 MLS KeyPackages + last-resort KP to KDS", kps.len());
                    }
                    Err(e) => warn!("[rcs] KDS UploadKeyPackages failed: {:#}", e),
                }
            }
        }
    }

    /// Attempts to encrypt an outgoing 1:1 `TachygramMessage` via Scytale / Etouffee when both
    /// local Signal keys are imported and the peer advertises Etouffee capability.
    /// Falls back to the original message cleanly for federated / non-Etouffee peers.
    async fn maybe_encrypt_scytale(
        &self,
        creds: &RcsCredentials,
        tok: &[u8],
        host: &str,
        port: u16,
        peer_e164: Option<&str>,
        tm: TachygramMessage,
    ) -> TachygramMessage {
        let Some(peer) = peer_e164 else { return tm; };
        let configured = { self.e2ee.lock().await.is_configured() };
        if !configured {
            return tm;
        }
        let cap = self.get_peer_cap(creds, peer).await;
        if !cap.has_etouffee || cap.registration_ids.is_empty() {
            return tm;
        }
        let target_reg_id = cap.registration_ids[0].clone();
        let has_sess = { self.e2ee.lock().await.has_session(&target_reg_id) };
        let bundle = if has_sess {
            None
        } else {
            match self
                .fetch_prekey_bundle(tok, host, port, peer, &cap.registration_ids)
                .await
            {
                Ok(b) => b,
                Err(e) => {
                    warn!("[rcs] GetPreKeyBatch({}) failed: {:#}", redact_phone(peer), e);
                    return tm;
                }
            }
        };
        let mut e2ee = self.e2ee.lock().await;
        match e2ee.encrypt_rcs_message(&target_reg_id, bundle.as_ref(), &tm) {
            Ok(enc_tm) => {
                let _ = e2ee.save(&self.rcs_dir);
                debug!("[rcs] encrypted outbound 1:1 message with Scytale E2EE for {}", redact_phone(peer));
                enc_tm
            }
            Err(e) => {
                warn!("[rcs] Scytale encrypt failed for {}: {:#}; falling back", redact_phone(peer), e);
                tm
            }
        }
    }

    /// Replenishes one-time Scytale prekeys via `Registration/SetPreKeys` if local count drops low.
    async fn maybe_replenish_opks(&self, tok: &[u8], host: &str, port: u16) {
        let upload_data = {
            let mut e2ee = self.e2ee.lock().await;
            if !e2ee.needs_opk_replenishment() {
                return;
            }
            let Some(spk) = e2ee.active_signed_prekey_wire() else {
                return;
            };
            match e2ee.generate_opk_batch(50) {
                Ok(opks) => {
                    let _ = e2ee.save(&self.rcs_dir);
                    Some((spk, opks))
                }
                Err(e) => {
                    warn!("[rcs] OPK batch generation failed: {:#}", e);
                    None
                }
            }
        };
        if let Some(((spk_id, spk_pub, spk_sig), opks)) = upload_data {
            let opk_refs: Vec<(u32, &[u8])> = opks.iter().map(|(id, k)| (*id, k.as_slice())).collect();
            let req = encode_set_prekeys_req(tok, (spk_id, &spk_pub, &spk_sig), &opk_refs);
            match grpc_unary(host, port, PATH_SET_PREKEYS, &req).await {
                Ok(_) => info!("[rcs] replenished {} Scytale one-time prekeys", opks.len()),
                Err(e) => warn!("[rcs] SetPreKeys replenishment failed: {:#}", e),
            }
        }
    }

    async fn lookup_registered_live(
        &self,
        creds: &RcsCredentials,
        phones: &[String],
    ) -> Result<Vec<wire::LookupUser>> {
        let tok = creds.active_auth_token()?;
        let (host, port) = creds.host_and_port()?;
        let req = encode_lookup_registered_req(&tok, phones);
        let resp = grpc_unary(&host, port, PATH_LOOKUP, &req).await?;
        decode_lookup_registered_resp(&resp)
    }

    async fn get_online_status_live(&self, creds: &RcsCredentials, phone: &str) -> Result<u64> {
        let tok = creds.active_auth_token()?;
        let (host, port) = creds.host_and_port()?;
        let req = encode_get_online_status_req(&tok, phone);
        let resp = grpc_unary(&host, port, PATH_GET_ONLINE_STATUS, &req).await?;
        decode_get_online_status_resp(&resp)
    }

    /// Sends a 1:1 or group RCS message (text and/or attachments via Copper HTTP FT).
    /// Returns `(rcs_msg_id_prefixed, optional_group_guid_prefixed)`.
    pub async fn send_message(
        &self,
        participants: &[String],
        sender_guid: Option<&str>,
        text: &str,
        attachments: &[OutAttachment],
    ) -> Result<(String, Option<String>)> {
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("RCS not configured"))?;
        if creds.is_expired() {
            bail!("RCS credentials expired");
        }
        self.note_outgoing_activity();
        let tok = creds.active_auth_token()?;
        let (host, port) = creds.host_and_port()?;
        let self_id = TachyonId::phone(&creds.msisdn);

        // Normalize peer list (excluding self)
        let mut peers: Vec<String> = participants
            .iter()
            .filter_map(|p| strip_tel_handle(p))
            .filter(|e| e != &creds.msisdn)
            .collect();
        peers.sort();
        peers.dedup();
        if peers.is_empty() {
            // Self-chat test
            peers.push(creds.msisdn.clone());
        }

        let is_group = peers.len() > 1 || sender_guid.map(is_rcs_id).unwrap_or(false);
        let (dest, group_id_opt, out_guid) = if is_group {
            let gid = self
                .ensure_group(&creds, &tok, &host, port, sender_guid, &peers)
                .await?;
            let g_tid = TachyonId::group(&gid);
            (g_tid.clone(), Some(g_tid), Some(to_rcs_id(&gid)))
        } else {
            (TachyonId::phone(&peers[0]), None, None)
        };

        let mut last_msg_id = String::new();

        // 1. Send attachments first via Copper HTTP FT (if any)
        let single_peer = if !is_group {
            peers.first().map(|s| s.as_str())
        } else {
            None
        };
        let priv_opts = UploadPrivacy {
            strip_metadata: self.strip_media_metadata,
            sanitize_filename: self.sanitize_filenames,
        };
        for (idx, att) in attachments.iter().enumerate() {
            let prepared = self
                .hub
                .media()
                .prepare_outgoing(&att.upload_id, &att.name, &att.mime, false)
                .await?;
            let clean_audio = if self.strip_media_metadata {
                self.hub
                    .media()
                    .strip_passthrough_audio_metadata(&prepared.path, &prepared.mime)
                    .await
            } else {
                None
            };
            let upload_path = clean_audio.as_deref().unwrap_or(&prepared.path);
            let thumb = self
                .hub
                .media()
                .make_thumbnail_jpeg(upload_path, &prepared.mime)
                .await;

            // Check if peer supports Scytale E2EE so we encrypt the file blob before uploading!
            let use_scytale_ft = if let Some(p) = single_peer {
                let configured = { self.e2ee.lock().await.is_configured() };
                configured && self.get_peer_cap(&creds, p).await.has_etouffee
            } else {
                false
            };

            let ft_xml = if use_scytale_ft {
                let raw_data = tokio::fs::read(upload_path).await?;
                let clean_data = if self.strip_media_metadata {
                    crate::rcs::privacy::strip_image_metadata(&raw_data, &prepared.mime)
                } else {
                    raw_data
                };
                let wire_name = if self.sanitize_filenames {
                    crate::rcs::privacy::sanitize_upload_filename(&prepared.name, &prepared.mime)
                } else {
                    prepared.name.clone()
                };
                let (ct, key_mat, digest) = crate::rcs::e2ee::encrypt_scytale_media(&clean_data)?;
                let uploaded = copper::upload_encrypted_bytes(&creds.ft_url, &tok, ct, None).await?;
                if let Some(ref cp) = clean_audio {
                    let _ = std::fs::remove_file(cp);
                }
                self.hub.media().remove_upload(&att.upload_id);

                let ft_meta = crate::rcs::e2ee::ScytaleFtMeta {
                    key_material: key_mat,
                    digest,
                    file_name: wire_name,
                    mime_type: prepared.mime.clone(),
                };
                let meta_pb = crate::rcs::e2ee::encode_scytale_ft_meta(&ft_meta);
                let p = single_peer.unwrap();
                let cap = self.get_peer_cap(&creds, p).await;
                let target_reg = cap.registration_ids.first().cloned().unwrap_or_default();
                let has_sess = { self.e2ee.lock().await.has_session(&target_reg) };
                let bundle = if has_sess || target_reg.is_empty() {
                    None
                } else {
                    self.fetch_prekey_bundle(&tok, &host, port, p, &cap.registration_ids)
                        .await
                        .ok()
                        .flatten()
                };
                let enc_b64 = {
                    let mut e2ee = self.e2ee.lock().await;
                    let raw_lczmk = e2ee.encrypt_raw_lczmk(&target_reg, bundle.as_ref(), &meta_pb)?;
                    let _ = e2ee.save(&self.rcs_dir);
                    base64::engine::general_purpose::STANDARD.encode(&raw_lczmk)
                };
                copper::build_encrypted_ft_http_xml(&uploaded, &enc_b64)
            } else {
                let upload_res = copper::upload_file(
                    &creds.ft_url,
                    &tok,
                    upload_path,
                    &prepared.name,
                    &prepared.mime,
                    thumb.as_deref(),
                    priv_opts,
                )
                .await;
                if let Some(ref cp) = clean_audio {
                    let _ = std::fs::remove_file(cp);
                }
                let uploaded = upload_res?;
                self.hub.media().remove_upload(&att.upload_id);
                copper::build_ft_http_xml(&uploaded)
            };

            let caption = if idx + 1 == attachments.len() && !text.is_empty() {
                Some(text)
            } else {
                None
            };
            let tm = cpim::build_ft_message(&ft_xml, caption);
            let mid = Uuid::new_v4().to_string();
            let req = encode_send_message_req(
                &tok,
                &dest,
                &self_id,
                group_id_opt.as_ref(),
                &mid,
                MSG_CLASS_USER,
                &tm,
            );
            if let Err(e) = grpc_unary(&host, port, PATH_SEND, &req).await {
                self.handle_send_error(&format!("{:#}", e), single_peer).await;
                return Err(e);
            }
            last_msg_id = mid;
        }

        // 2. Send text-only message if there were no attachments
        if attachments.is_empty() {
            let plain_tm = cpim::build_text_message(text, None);
            let mid = Uuid::new_v4().to_string();
            let tm = self
                .maybe_encrypt_outbound(
                    &creds,
                    &tok,
                    &host,
                    port,
                    single_peer,
                    &dest,
                    group_id_opt.as_ref(),
                    &mid,
                    plain_tm,
                )
                .await;
            let req = encode_send_message_req(
                &tok,
                &dest,
                &self_id,
                group_id_opt.as_ref(),
                &mid,
                MSG_CLASS_USER,
                &tm,
            );
            if let Err(e) = grpc_unary(&host, port, PATH_SEND, &req).await {
                self.handle_send_error(&format!("{:#}", e), single_peer).await;
                return Err(e);
            }
            last_msg_id = mid;
        }

        Ok((to_rcs_id(&last_msg_id), out_guid))
    }

    pub async fn send_reaction(
        &self,
        participants: &[String],
        sender_guid: Option<&str>,
        target_id: &str,
        reaction: u8,
        emoji: Option<&str>,
        enable: bool,
    ) -> Result<String> {
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("RCS not configured"))?;
        let tok = creds.active_auth_token()?;
        let (host, port) = creds.host_and_port()?;
        let self_id = TachyonId::phone(&creds.msisdn);
        let (dest, group_id_opt) = self
            .resolve_dest(&creds, &tok, &host, port, participants, sender_guid)
            .await?;
        let plain_tm = cpim::build_reaction_message(strip_rcs_id(target_id), reaction, emoji, enable);
        let single_peer = if group_id_opt.is_none() { Some(dest.id.as_str()) } else { None };
        let mid = Uuid::new_v4().to_string();
        let tm = self
            .maybe_encrypt_outbound(
                &creds,
                &tok,
                &host,
                port,
                single_peer,
                &dest,
                group_id_opt.as_ref(),
                &mid,
                plain_tm,
            )
            .await;
        let req = encode_send_message_req(
            &tok,
            &dest,
            &self_id,
            group_id_opt.as_ref(),
            &mid,
            MSG_CLASS_USER,
            &tm,
        );
        grpc_unary(&host, port, PATH_SEND, &req).await?;
        Ok(to_rcs_id(&mid))
    }

    pub async fn send_edit(
        &self,
        participants: &[String],
        sender_guid: Option<&str>,
        target_id: &str,
        new_text: &str,
    ) -> Result<String> {
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("RCS not configured"))?;
        let tok = creds.active_auth_token()?;
        let (host, port) = creds.host_and_port()?;
        let self_id = TachyonId::phone(&creds.msisdn);
        let (dest, group_id_opt) = self
            .resolve_dest(&creds, &tok, &host, port, participants, sender_guid)
            .await?;
        let plain_tm = cpim::build_edit_message(strip_rcs_id(target_id), new_text, now_epoch_ms());
        let single_peer = if group_id_opt.is_none() { Some(dest.id.as_str()) } else { None };
        let mid = Uuid::new_v4().to_string();
        let tm = self
            .maybe_encrypt_outbound(
                &creds,
                &tok,
                &host,
                port,
                single_peer,
                &dest,
                group_id_opt.as_ref(),
                &mid,
                plain_tm,
            )
            .await;
        let req = encode_send_message_req(
            &tok,
            &dest,
            &self_id,
            group_id_opt.as_ref(),
            &mid,
            MSG_CLASS_USER,
            &tm,
        );
        grpc_unary(&host, port, PATH_SEND, &req).await?;
        Ok(to_rcs_id(&mid))
    }

    pub async fn send_unsend(
        &self,
        participants: &[String],
        sender_guid: Option<&str>,
        target_id: &str,
    ) -> Result<String> {
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("RCS not configured"))?;
        let tok = creds.active_auth_token()?;
        let (host, port) = creds.host_and_port()?;
        let self_id = TachyonId::phone(&creds.msisdn);
        let (dest, group_id_opt) = self
            .resolve_dest(&creds, &tok, &host, port, participants, sender_guid)
            .await?;
        let raw_tid = strip_rcs_id(target_id);
        let mid = Uuid::new_v4().to_string();
        // 1. Send GSMA UP 2.7/3.0 Delete message (works on iOS 18+ and modern Android)
        let plain_del = cpim::build_delete_message(raw_tid);
        let single_peer = if group_id_opt.is_none() { Some(dest.id.as_str()) } else { None };
        let del_tm = self
            .maybe_encrypt_outbound(
                &creds,
                &tok,
                &host,
                port,
                single_peer,
                &dest,
                group_id_opt.as_ref(),
                &mid,
                plain_del,
            )
            .await;
        let del_req = encode_send_message_req(
            &tok,
            &dest,
            &self_id,
            group_id_opt.as_ref(),
            &mid,
            MSG_CLASS_USER,
            &del_tm,
        );
        let del_res = grpc_unary(&host, port, PATH_SEND, &del_req).await;
        // 2. Also invoke Tachygram RevokeMessagesById (best-effort for queued/legacy messages)
        let rev_req = encode_revoke_messages_req(&tok, &dest, &[raw_tid]);
        let rev_res = grpc_unary(&host, port, PATH_REVOKE, &rev_req).await;
        if del_res.is_err() && rev_res.is_err() {
            del_res?;
        }
        Ok(to_rcs_id(&mid))
    }

    async fn handle_send_error(&self, err_str: &str, single_peer: Option<&str>) {
        if err_str.contains("DESTINATION_NON_RCS") {
            if let Some(e164) = single_peer {
                let mut cache = self.cap_cache.write().await;
                cache.insert(
                    e164.to_string(),
                    PeerCap {
                        registered: false,
                        has_etouffee: false,
                        registration_ids: Vec::new(),
                        updated_ms: now_epoch_ms(),
                    },
                );
                warn!("[rcs] evicted {} from RCS cap_cache after DESTINATION_NON_RCS", redact_phone(e164));
            }
        } else if err_str.contains("NEEDS_TACHYGRAM_REGISTER")
            || err_str.contains("REGISTRATION_UNAUTHENTICATED")
        {
            self.set_status(
                false,
                REG_STATE_NEEDS_PHONE,
                "RCS registration expired or needs refresh on phone",
            )
            .await;
        }
    }

    #[allow(dead_code)]
    pub async fn add_group_users(&self, sender_guid: &str, members: &[String]) -> Result<()> {
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("RCS not configured"))?;
        let tok = creds.active_auth_token()?;
        let (host, port) = creds.host_and_port()?;
        let gid = strip_rcs_id(sender_guid);
        let e164s: Vec<String> = members.iter().filter_map(|m| strip_tel_handle(m)).collect();
        if e164s.is_empty() {
            return Ok(());
        }
        let req = encode_add_group_users_req(&tok, gid, &e164s);
        grpc_unary(&host, port, PATH_ADD_GROUP_USERS, &req).await?;
        let mut store = self.groups.write().await;
        let entry = store.groups.entry(gid.to_string()).or_default();
        for m in e164s {
            if !entry.members.contains(&m) {
                entry.members.push(m);
            }
        }
        store.save(&self.rcs_dir);
        Ok(())
    }

    #[allow(dead_code)]
    pub async fn kick_group_users(&self, sender_guid: &str, members: &[String]) -> Result<()> {
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("RCS not configured"))?;
        let tok = creds.active_auth_token()?;
        let (host, port) = creds.host_and_port()?;
        let gid = strip_rcs_id(sender_guid);
        let e164s: Vec<String> = members.iter().filter_map(|m| strip_tel_handle(m)).collect();
        if e164s.is_empty() {
            return Ok(());
        }
        let req = encode_kick_group_users_req(&tok, gid, &e164s);
        grpc_unary(&host, port, PATH_KICK_GROUP_USERS, &req).await?;
        let mut store = self.groups.write().await;
        if let Some(entry) = store.groups.get_mut(gid) {
            entry.members.retain(|m| !e164s.contains(m));
            store.save(&self.rcs_dir);
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub async fn rename_group(&self, sender_guid: &str, new_name: &str) -> Result<()> {
        let creds = self
            .creds
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("RCS not configured"))?;
        let tok = creds.active_auth_token()?;
        let (host, port) = creds.host_and_port()?;
        let gid = strip_rcs_id(sender_guid);
        let req = encode_change_group_profile_req(&tok, gid, new_name);
        grpc_unary(&host, port, PATH_CHANGE_GROUP_PROFILE, &req).await?;
        let mut store = self.groups.write().await;
        let entry = store.groups.entry(gid.to_string()).or_default();
        entry.name = new_name.to_string();
        store.save(&self.rcs_dir);
        Ok(())
    }

    async fn resolve_dest(
        &self,
        creds: &RcsCredentials,
        tok: &[u8],
        host: &str,
        port: u16,
        participants: &[String],
        sender_guid: Option<&str>,
    ) -> Result<(TachyonId, Option<TachyonId>)> {
        if let Some(guid) = sender_guid {
            if is_rcs_id(guid) {
                let g = TachyonId::group(strip_rcs_id(guid));
                return Ok((g.clone(), Some(g)));
            }
        }
        let mut peers: Vec<String> = participants
            .iter()
            .filter_map(|p| strip_tel_handle(p))
            .filter(|e| e != &creds.msisdn)
            .collect();
        peers.sort();
        peers.dedup();
        if peers.len() > 1 {
            let gid = self.ensure_group(creds, tok, host, port, None, &peers).await?;
            let g = TachyonId::group(&gid);
            return Ok((g.clone(), Some(g)));
        }
        let target = peers
            .into_iter()
            .next()
            .unwrap_or_else(|| creds.msisdn.clone());
        Ok((TachyonId::phone(&target), None))
    }

    async fn ensure_group(
        &self,
        creds: &RcsCredentials,
        tok: &[u8],
        host: &str,
        port: u16,
        sender_guid: Option<&str>,
        peers: &[String],
    ) -> Result<String> {
        if let Some(guid) = sender_guid {
            if is_rcs_id(guid) {
                return Ok(strip_rcs_id(guid).to_string());
            }
        }
        let mut all_members = peers.to_vec();
        all_members.push(creds.msisdn.clone());
        all_members.sort();
        all_members.dedup();
        {
            let store = self.groups.read().await;
            if let Some(existing) = store.find_by_members(&all_members) {
                return Ok(existing);
            }
        }
        let new_gid = Uuid::new_v4().to_string();
        let req = encode_create_group_req(tok, &new_gid, None, &all_members);
        let resp = grpc_unary(host, port, PATH_CREATE_GROUP, &req).await?;
        let created = decode_create_group_resp(&resp).unwrap_or_default();
        let final_gid = if !created.group_id.is_empty() {
            created.group_id
        } else {
            new_gid
        };
        {
            let mut store = self.groups.write().await;
            store.groups.insert(
                final_gid.clone(),
                StoredGroup {
                    members: all_members,
                    name: created.name,
                },
            );
            store.save(&self.rcs_dir);
        }
        info!("[rcs] created Tachygram group {}", final_gid);
        Ok(final_gid)
    }

    async fn fetch_or_get_group_members(
        &self,
        _creds: &RcsCredentials,
        tok: &[u8],
        host: &str,
        port: u16,
        group_id: &str,
        refresh: bool,
    ) -> Vec<String> {
        if !refresh {
            let store = self.groups.read().await;
            if let Some(g) = store.groups.get(group_id) {
                if !g.members.is_empty() {
                    return g.members.clone();
                }
            }
        }
        let req = encode_get_group_info_req(tok, group_id);
        match grpc_unary(host, port, PATH_GET_GROUP_INFO, &req).await {
            Ok(resp) => {
                if let Ok(info) = decode_get_group_info_resp(&resp) {
                    if !info.members.is_empty() {
                        let mut store = self.groups.write().await;
                        store.groups.insert(
                            group_id.to_string(),
                            StoredGroup {
                                members: info.members.clone(),
                                name: info.name,
                            },
                        );
                        store.save(&self.rcs_dir);
                        return info.members;
                    }
                }
            }
            Err(e) => warn!("[rcs] GetGroupInfo({}) failed: {:#}", group_id, e),
        }
        Vec::new()
    }

    async fn handle_inbox_message(
        &self,
        creds: &RcsCredentials,
        tok: &[u8],
        host: &str,
        port: u16,
        msg: InboxMessage,
    ) {
        let sender_e164 = msg
            .sender_id
            .as_ref()
            .map(|id| normalize_e164(&id.id))
            .unwrap_or_default();
        let sender_handle = to_tel_handle(&sender_e164);
        let ts_ms = if msg.timestamp_us > 0 {
            msg.timestamp_us / 1000
        } else {
            now_epoch_ms()
        };
        let rcs_msg_id = to_rcs_id(&msg.message_id);

        // Determine group membership & sender_guid
        let (participants, sender_guid) = if let Some(ref gid) = msg.group_id {
            let members = self
                .fetch_or_get_group_members(creds, tok, host, port, &gid.id, false)
                .await;
            let mut handles: Vec<String> = members.iter().map(|m| to_tel_handle(m)).collect();
            if !handles.contains(&sender_handle) && !sender_e164.is_empty() {
                handles.push(sender_handle.clone());
            }
            let me_handle = to_tel_handle(&creds.msisdn);
            if !handles.contains(&me_handle) {
                handles.push(me_handle);
            }
            (handles, Some(to_rcs_id(&gid.id)))
        } else {
            let mut handles = vec![sender_handle.clone()];
            let me_handle = to_tel_handle(&creds.msisdn);
            if !handles.contains(&me_handle) {
                handles.push(me_handle);
            }
            (handles, None)
        };

        // 1. Group management notification (message_type = GROUP)
        if msg.message_type == MSG_TYPE_GROUP {
            if let Ok(notif) = decode_group_message(&msg.payload) {
                match notif {
                    GroupNotification::Renamed { group_id, sender, new_name } => {
                        let old_members = self
                            .fetch_or_get_group_members(creds, tok, host, port, &group_id, false)
                            .await;
                        let body = AppBody::GroupEvent {
                            apple_msg_id: rcs_msg_id,
                            sender: to_tel_handle(&sender),
                            participants: old_members.iter().map(|m| to_tel_handle(m)).collect(),
                            sender_guid: Some(to_rcs_id(&group_id)),
                            timestamp_ms: ts_ms,
                            event: GROUP_RENAMED,
                            name: new_name,
                            new_participants: Vec::new(),
                        };
                        self.deliver_all(body).await;
                    }
                    GroupNotification::MembersChanged { group_id, sender } => {
                        let old_members = self
                            .fetch_or_get_group_members(creds, tok, host, port, &group_id, false)
                            .await;
                        let new_members = self
                            .fetch_or_get_group_members(creds, tok, host, port, &group_id, true)
                            .await;
                        let body = AppBody::GroupEvent {
                            apple_msg_id: rcs_msg_id,
                            sender: to_tel_handle(&sender),
                            participants: old_members.iter().map(|m| to_tel_handle(m)).collect(),
                            sender_guid: Some(to_rcs_id(&group_id)),
                            timestamp_ms: ts_ms,
                            event: GROUP_PARTICIPANTS,
                            name: String::new(),
                            new_participants: new_members.iter().map(|m| to_tel_handle(m)).collect(),
                        };
                        self.deliver_all(body).await;
                    }
                    GroupNotification::Other { .. } => {}
                }
            }
            self.ack_message(creds, tok, host, port, &msg.message_id).await;
            return;
        }

        // 2. Tachygram / RCS content message (with automatic Scytale E2EE decryption if encrypted)
        let mut tm = match unwrap_inbox_tachygram(&msg) {
            Ok(Some(t)) => t,
            Ok(None) => {
                debug!("[rcs] ignoring non-content inbox msg type={} id={}", msg.message_type, msg.message_id);
                self.ack_message(creds, tok, host, port, &msg.message_id).await;
                return;
            }
            Err(e) => {
                warn!("[rcs] failed to parse inbox msg {}: {:#}", msg.message_id, e);
                self.ack_message(creds, tok, host, port, &msg.message_id).await;
                return;
            }
        };

        if let Some(enc_part) = tm.contents.iter().find(|c| {
            c.mime_type
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case(MIME_E2EE)
        }) {
            let peer_key = if !msg.sender_reg_id.is_empty() {
                msg.sender_reg_id.as_str()
            } else {
                sender_e164.as_str()
            };
            let dec_res = {
                let mut e2ee = self.e2ee.lock().await;
                let r = e2ee.decrypt_rcs_encrypted(peer_key, &enc_part.content);
                if r.is_ok() {
                    let _ = e2ee.save(&self.rcs_dir);
                }
                r
            };
            match dec_res {
                Ok(mut decrypted_tm) => {
                    decrypted_tm.headers.extend(tm.headers.clone());
                    tm = decrypted_tm;
                }
                Err(e) => {
                    warn!("[rcs] Scytale E2EE decrypt failed for msg {}: {:#}", msg.message_id, e);
                }
            }
        }

        // 2b. GSMA UP 3.0 / RFC 9420 MLS decryption (unwrap message/mls before CPIM decoding!)
        let conv_key = if let Some(ref gid) = msg.group_id {
            format!("group:{}", gid.id)
        } else {
            sender_e164.clone()
        };
        if let Some(mls_part) = tm.contents.iter().find(|c| {
            let m = c.mime_type.split(';').next().unwrap_or("").trim();
            m.eq_ignore_ascii_case(cpim::MIME_MLS) || m.eq_ignore_ascii_case(cpim::MIME_MLS_RCS_SERVER)
        }) {
            let mls_res = {
                let m = self.mls.lock().await;
                let r = m.process_incoming_mls(&creds.msisdn, &conv_key, &mls_part.content);
                if r.is_ok() {
                    let _ = m.save(&self.rcs_dir);
                }
                r
            };
            match mls_res {
                Ok(MlsIncomingResult::Joined { .. }) => {
                    info!("[rcs] joined incoming RFC 9420 MLS E2EE group from {}", redact_phone(&sender_e164));
                    self.ack_message(creds, tok, host, port, &msg.message_id).await;
                    return;
                }
                Ok(MlsIncomingResult::ControlProcessed { .. }) => {
                    debug!("[rcs] processed RFC 9420 MLS control/commit frame from {}", redact_phone(&sender_e164));
                    self.ack_message(creds, tok, host, port, &msg.message_id).await;
                    return;
                }
                Ok(MlsIncomingResult::ApplicationData { plaintext, .. }) => {
                    let mut inner_tm = cpim::unwrap_cpim_bytes(&plaintext).unwrap_or_else(|| {
                        TachygramMessage {
                            contents: vec![wire::TachygramContent {
                                mime_type: cpim::MIME_TEXT_PLAIN.into(),
                                content: plaintext,
                            }],
                            headers: Vec::new(),
                        }
                    });
                    inner_tm.headers.extend(tm.headers.clone());
                    tm = inner_tm;
                }
                Err(e) => {
                    warn!("[rcs] MLS E2EE decrypt failed for msg {}: {:#}", msg.message_id, e);
                }
            }
        }

        let decoded = cpim::decode_tachygram_message(&tm);
        let mut send_delivery_receipt = false;

        match decoded {
            DecodedRcsContent::Text { text, reply_to } => {
                send_delivery_receipt = msg.message_class == MSG_CLASS_USER;
                let body = AppBody::IncomingMessage {
                    apple_msg_id: rcs_msg_id,
                    sender: sender_handle,
                    participants,
                    sender_guid,
                    timestamp_ms: ts_ms,
                    text,
                    reply_to: reply_to.map(|r| to_rcs_id(&r)),
                    attachments: Vec::new(),
                };
                self.deliver_all(body).await;
            }
            DecodedRcsContent::FileTransfer { mut ft, caption, reply_to } => {
                send_delivery_receipt = msg.message_class == MSG_CLASS_USER;
                // If the FT XML carried a Scytale <encrypted-data> extension, decrypt its key/name/mime!
                if let Some(ref enc_b64) = ft.encrypted_data_b64 {
                    if let Ok(raw_lczmk) = base64::engine::general_purpose::STANDARD.decode(enc_b64.trim()) {
                        let peer_key = if !msg.sender_reg_id.is_empty() {
                            msg.sender_reg_id.as_str()
                        } else {
                            sender_e164.as_str()
                        };
                        let dec_meta = {
                            let mut e2ee = self.e2ee.lock().await;
                            let r = e2ee
                                .decrypt_raw_lczmk(peer_key, &raw_lczmk)
                                .and_then(|pt| crate::rcs::e2ee::decode_scytale_ft_meta(&pt));
                            if r.is_ok() {
                                let _ = e2ee.save(&self.rcs_dir);
                            }
                            r
                        };
                        match dec_meta {
                            Ok(meta) => {
                                ft.encryption_key = Some(meta.key_material);
                                if !meta.digest.is_empty() {
                                    ft.encryption_digest = Some(meta.digest);
                                }
                                if !meta.file_name.is_empty() {
                                    ft.file_name = meta.file_name;
                                }
                                if !meta.mime_type.is_empty() {
                                    ft.mime_type = meta.mime_type;
                                }
                            }
                            Err(e) => warn!("[rcs] failed to decrypt Scytale FT <encrypted-data>: {:#}", e),
                        }
                    }
                }
                let mut attachments: Vec<InAttachment> = Vec::new();
                let mut text = caption;
                let tmp_dir = std::env::temp_dir().join(format!("rcs-dl-{}", Uuid::new_v4()));
                let _ = std::fs::create_dir_all(&tmp_dir);
                let tmp_file = tmp_dir.join("blob");
                match copper::download_file(&ft.download_url, tok, &tmp_file).await {
                    Ok(_) => {
                        // Decrypt E2EE media blob if key material was carried inside the encrypted FT descriptor
                        let mut final_file = tmp_file.clone();
                        let mut decrypt_ok = true;
                        if let Some(ref key_mat) = ft.encryption_key {
                            match std::fs::read(&tmp_file).and_then(|ct| {
                                let digest = ft.encryption_digest.as_deref().unwrap_or(&[]);
                                crate::rcs::e2ee::decrypt_scytale_media(&ct, key_mat, digest)
                                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
                            }) {
                                Ok(pt) => {
                                    let dec_path = tmp_dir.join("decrypted");
                                    if std::fs::write(&dec_path, &pt).is_ok() {
                                        final_file = dec_path;
                                    } else {
                                        decrypt_ok = false;
                                    }
                                }
                                Err(e) => {
                                    warn!("[rcs] E2EE media decrypt failed for {}: {:#}", ft.file_name, e);
                                    decrypt_ok = false;
                                    if text.is_empty() {
                                        text = format!("[Encrypted attachment: {} (decrypt failed)]", ft.file_name);
                                    }
                                }
                            }
                        }
                        if decrypt_ok {
                            match self.hub.media().register_local(&final_file, &ft.file_name, &ft.mime_type) {
                                Ok(att) => attachments.push(att),
                                Err(e) => {
                                    warn!("[rcs] MediaStore register_local failed for {}: {:#}", ft.file_name, e);
                                    if text.is_empty() {
                                        text = format!("[Attachment: {}]", ft.file_name);
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        warn!("[rcs] Copper FT download failed for {}: {:#}", ft.file_name, e);
                        if text.is_empty() {
                            text = format!("[Attachment: {} (couldn't download)]", ft.file_name);
                        }
                    }
                }
                let _ = std::fs::remove_dir_all(&tmp_dir);

                let body = AppBody::IncomingMessage {
                    apple_msg_id: rcs_msg_id,
                    sender: sender_handle,
                    participants,
                    sender_guid,
                    timestamp_ms: ts_ms,
                    text,
                    reply_to: reply_to.map(|r| to_rcs_id(&r)),
                    attachments,
                };
                self.deliver_all(body).await;
            }
            DecodedRcsContent::VCard { name, data, reply_to } => {
                send_delivery_receipt = msg.message_class == MSG_CLASS_USER;
                let mut attachments: Vec<InAttachment> = Vec::new();
                let mut text = String::new();
                let tmp_dir = std::env::temp_dir().join(format!("rcs-vcf-{}", Uuid::new_v4()));
                let _ = std::fs::create_dir_all(&tmp_dir);
                let tmp_file = tmp_dir.join(&name);
                if std::fs::write(&tmp_file, &data).is_ok() {
                    match self.hub.media().register_local(&tmp_file, &name, "text/vcard") {
                        Ok(att) => attachments.push(att),
                        Err(e) => {
                            warn!("[rcs] MediaStore register_local failed for vCard {}: {:#}", name, e);
                            text = format!("[Contact: {}]", name);
                        }
                    }
                }
                let _ = std::fs::remove_dir_all(&tmp_dir);
                let body = AppBody::IncomingMessage {
                    apple_msg_id: rcs_msg_id,
                    sender: sender_handle,
                    participants,
                    sender_guid,
                    timestamp_ms: ts_ms,
                    text,
                    reply_to: reply_to.map(|r| to_rcs_id(&r)),
                    attachments,
                };
                self.deliver_all(body).await;
            }
            DecodedRcsContent::Location { lat, lon, label, reply_to } => {
                send_delivery_receipt = msg.message_class == MSG_CLASS_USER;
                let text = if label.is_empty() {
                    format!("Location: https://maps.google.com/?q={:.6},{:.6}", lat, lon)
                } else {
                    format!("{}\nhttps://maps.google.com/?q={:.6},{:.6}", label, lat, lon)
                };
                let body = AppBody::IncomingMessage {
                    apple_msg_id: rcs_msg_id,
                    sender: sender_handle,
                    participants,
                    sender_guid,
                    timestamp_ms: ts_ms,
                    text,
                    reply_to: reply_to.map(|r| to_rcs_id(&r)),
                    attachments: Vec::new(),
                };
                self.deliver_all(body).await;
            }
            DecodedRcsContent::DeliveryReceipt { message_id, status } => {
                debug!("[rcs] IMDN receipt for {} status={}", message_id, status);
            }
            DecodedRcsContent::FtdReset { .. } => {
                let peer_key = if !msg.sender_reg_id.is_empty() {
                    msg.sender_reg_id.as_str()
                } else {
                    sender_e164.as_str()
                };
                let mut e2ee = self.e2ee.lock().await;
                if e2ee.reset_session(peer_key) {
                    let _ = e2ee.save(&self.rcs_dir);
                    info!("[rcs] reset Scytale E2EE session after FTD from {}", redact_phone(&sender_e164));
                }
            }
            DecodedRcsContent::MlsPayload { mime_type, payload } => {
                debug!("[rcs] received MLS payload mime={} len={} from {}", mime_type, payload.len(), redact_phone(&sender_e164));
                send_delivery_receipt = msg.message_class == MSG_CLASS_USER;
                let body = AppBody::IncomingMessage {
                    apple_msg_id: rcs_msg_id,
                    sender: sender_handle,
                    participants,
                    sender_guid,
                    timestamp_ms: ts_ms,
                    text: "[Encrypted MLS RCS message]".into(),
                    reply_to: None,
                    attachments: Vec::new(),
                };
                self.deliver_all(body).await;
            }
            DecodedRcsContent::Reaction { target_id, reaction, emoji, enable } => {
                send_delivery_receipt = msg.message_class == MSG_CLASS_USER;
                let body = AppBody::Reaction {
                    apple_msg_id: rcs_msg_id,
                    sender: sender_handle,
                    participants,
                    sender_guid,
                    timestamp_ms: ts_ms,
                    target_id: to_rcs_id(&target_id),
                    reaction,
                    emoji,
                    enable,
                };
                self.deliver_all(body).await;
            }
            DecodedRcsContent::Edit { target_id, new_text } => {
                send_delivery_receipt = msg.message_class == MSG_CLASS_USER;
                let body = AppBody::Edit {
                    apple_msg_id: rcs_msg_id,
                    sender: sender_handle,
                    timestamp_ms: ts_ms,
                    target_id: to_rcs_id(&target_id),
                    text: new_text,
                };
                self.deliver_all(body).await;
            }
            DecodedRcsContent::Unsend { target_id } => {
                let body = AppBody::Unsend {
                    apple_msg_id: rcs_msg_id,
                    sender: sender_handle,
                    timestamp_ms: ts_ms,
                    target_id: to_rcs_id(&target_id),
                };
                self.deliver_all(body).await;
            }
            DecodedRcsContent::EncryptedPlaceholder => {
                send_delivery_receipt = msg.message_class == MSG_CLASS_USER;
                let body = AppBody::IncomingMessage {
                    apple_msg_id: rcs_msg_id,
                    sender: sender_handle,
                    participants,
                    sender_guid,
                    timestamp_ms: ts_ms,
                    text: "[Encrypted RCS message]".into(),
                    reply_to: None,
                    attachments: Vec::new(),
                };
                self.deliver_all(body).await;
            }
            DecodedRcsContent::Control => {}
        }

        // Send IMDN delivery receipt only when enabled (NEVER send read/displayed receipts!)
        if self.send_delivery_receipts
            && send_delivery_receipt
            && !sender_e164.is_empty()
            && sender_e164 != creds.msisdn
        {
            let dest = msg
                .group_id
                .clone()
                .unwrap_or_else(|| TachyonId::phone(&sender_e164));
            let self_id = TachyonId::phone(&creds.msisdn);
            let now_secs = now_epoch_ms() / 1000;
            let iso = format_utc_now(now_secs);
            let imdn = cpim::build_delivery_imdn(&msg.message_id, &iso);
            let imdn_id = Uuid::new_v4().to_string();
            let req = encode_send_message_req(
                tok,
                &dest,
                &self_id,
                msg.group_id.as_ref(),
                &imdn_id,
                MSG_CLASS_EPHEMERAL,
                &imdn,
            );
            if let Err(e) = grpc_unary(host, port, PATH_SEND, &req).await {
                debug!("[rcs] IMDN delivery receipt send failed: {:#}", e);
            }
        }

        // Always ACK after persisting to Hub's durable outbox
        self.ack_message(creds, tok, host, port, &msg.message_id).await;
    }

    async fn ack_message(
        &self,
        creds: &RcsCredentials,
        tok: &[u8],
        host: &str,
        port: u16,
        message_id: &str,
    ) {
        if message_id.is_empty() {
            return;
        }
        let self_id = TachyonId::phone(&creds.msisdn);
        let req = encode_ack_messages_req(tok, &[(message_id, &self_id)]);
        if let Err(e) = grpc_unary(host, port, PATH_ACK, &req).await {
            warn!("[rcs] AckMessages({}) failed: {:#}", message_id, e);
        }
    }

    async fn deliver_all(&self, body: AppBody) {
        match body.encode() {
            Ok(encoded) => {
                if let Err(e) = self.hub.deliver_all(encoded).await {
                    warn!("[rcs] failed to deliver to hub: {:#}", e);
                }
            }
            Err(e) => warn!("[rcs] failed to encode AppBody: {:#}", e),
        }
    }

    async fn set_status(&self, connected: bool, state: u8, detail: impl Into<String>) {
        let detail = detail.into();
        let changed = {
            let mut st = self.status.write().await;
            let c = st.connected != connected || st.state != state || st.detail != detail;
            st.connected = connected;
            st.state = state;
            st.detail = detail;
            c
        };
        if changed {
            let snap = self.status().await;
            if let Ok(enc) = snap.to_body().encode() {
                self.hub.deliver_connected(enc).await;
            }
        }
    }
}

/// Long-running Google RCS Tachygram receive loop (`PullMessages` + `ReceiveMessages` stream).
pub async fn run_rcs(handle: RcsHandle, mut reload_rx: mpsc::Receiver<()>) -> Result<()> {
    let mut backoff = Duration::from_secs(2);
    loop {
        let maybe_creds = handle.creds.read().await.clone();
        let Some(creds) = maybe_creds else {
            handle
                .set_status(false, REG_STATE_NEEDS_PHONE, "Waiting for RCS credentials")
                .await;
            info!("[rcs] no credentials yet; run `imsg-server rcs-import` or sync from phone");
            if reload_rx.recv().await.is_none() {
                return Ok(());
            }
            backoff = Duration::from_secs(2);
            continue;
        };

        if creds.is_expired() {
            handle
                .set_status(false, REG_STATE_NEEDS_PHONE, "RCS credentials expired; refresh on phone")
                .await;
            warn!("[rcs] credentials for {} expired; waiting for refresh", redact_phone(&creds.msisdn));
            tokio::select! {
                r = reload_rx.recv() => {
                    if r.is_none() { return Ok(()); }
                    backoff = Duration::from_secs(2);
                }
                _ = tokio::time::sleep(Duration::from_secs(300)) => {}
            }
            continue;
        }

        let (host, port) = match creds.host_and_port() {
            Ok(hp) => hp,
            Err(e) => {
                handle.set_status(false, REG_STATE_FAILED, format!("{:#}", e)).await;
                tokio::time::sleep(Duration::from_secs(30)).await;
                continue;
            }
        };
        let tok = match creds.active_auth_token() {
            Ok(t) => t,
            Err(e) => {
                handle.set_status(false, REG_STATE_FAILED, format!("{:#}", e)).await;
                tokio::time::sleep(Duration::from_secs(30)).await;
                continue;
            }
        };

        // 1. Pull any messages queued while offline
        let is_power_aware = matches!(handle.power_mode, RcsPowerMode::PowerAware { .. });
        if is_power_aware {
            handle.wakeup.acquire_wakelock("rcs_poll", 15_000);
        }
        let pull_req = encode_pull_messages_req(&tok);
        let pull_res = grpc_unary(&host, port, PATH_PULL, &pull_req).await;
        match pull_res {
            Ok(resp) => {
                if let Ok((msgs, _)) = decode_pull_messages_resp(&resp) {
                    if !msgs.is_empty() {
                        info!("[rcs] pulled {} pending message(s) for {}", msgs.len(), redact_phone(&creds.msisdn));
                    }
                    for m in msgs {
                        handle.handle_inbox_message(&creds, &tok, &host, port, m).await;
                    }
                }
            }
            Err(e) => {
                warn!("[rcs] PullMessages failed: {:#}", e);
                let msg = format!("{:#}", e);
                let is_auth = msg.contains("UNAUTHENTICATED")
                    || msg.contains("grpc-status=16")
                    || msg.contains("status 16");
                handle
                    .set_status(
                        false,
                        if is_auth { REG_STATE_NEEDS_PHONE } else { REG_STATE_FAILED },
                        if is_auth {
                            "RCS token expired; refreshing on phone".into()
                        } else {
                            format!("Connect failed: {}", e)
                        },
                    )
                    .await;
                if is_power_aware {
                    handle.wakeup.schedule_wakeup("rcs_poll", backoff.as_millis() as u64);
                    handle.wakeup.release_wakelock("rcs_poll");
                }
                tokio::select! {
                    r = reload_rx.recv() => {
                        if r.is_none() { return Ok(()); }
                        backoff = Duration::from_secs(2);
                    }
                    _ = tokio::time::sleep(backoff) => {
                        backoff = (backoff * 2).min(Duration::from_secs(60));
                    }
                }
                continue;
            }
        }

        // In mobile PowerAware mode when screen is off and no recent send boost is active,
        // skip opening the 10s-Pong ReceiveMessages stream; schedule an AlarmManager wakeup
        // for the next PullMessages check and let the CPU enter deep sleep.
        if let RcsPowerMode::PowerAware { sleep_poll_secs } = handle.power_mode {
            if !handle.should_stream() {
                backoff = Duration::from_secs(2);
                let state = if creds.needs_refresh() {
                    REG_STATE_NEEDS_PHONE
                } else {
                    REG_STATE_OK
                };
                handle.set_status(true, state, "Connected (battery saver)").await;
                let poll_s = sleep_poll_secs.max(30);
                handle.wakeup.schedule_wakeup("rcs_poll", poll_s * 1000);
                handle.wakeup.release_wakelock("rcs_poll");
                tokio::select! {
                    r = reload_rx.recv() => {
                        if r.is_none() { return Ok(()); }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(poll_s)) => {}
                }
                continue;
            }
            handle.wakeup.cancel_wakeup("rcs_poll");
            handle.wakeup.release_wakelock("rcs_poll");
        }

        // 2. Open ReceiveMessages persistent server-streaming RPC
        let recv_req = encode_receive_messages_req(&tok);
        info!(
            "[rcs] opening ReceiveMessages stream to {}:{} for {}",
            host,
            port,
            redact_phone(&creds.msisdn)
        );
        let mut stream = match GrpcStream::open(&host, port, PATH_RECEIVE, &recv_req).await {
            Ok(s) => s,
            Err(e) => {
                warn!("[rcs] ReceiveMessages open failed: {:#}", e);
                let msg = format!("{:#}", e);
                let is_auth = msg.contains("UNAUTHENTICATED")
                    || msg.contains("grpc-status=16")
                    || msg.contains("status 16");
                handle
                    .set_status(
                        false,
                        if is_auth { REG_STATE_NEEDS_PHONE } else { REG_STATE_FAILED },
                        if is_auth {
                            "RCS token expired; refreshing on phone".into()
                        } else {
                            format!("Stream failed: {}", e)
                        },
                    )
                    .await;
                tokio::select! {
                    r = reload_rx.recv() => {
                        if r.is_none() { return Ok(()); }
                        backoff = Duration::from_secs(2);
                    }
                    _ = tokio::time::sleep(backoff) => {
                        backoff = (backoff * 2).min(Duration::from_secs(60));
                    }
                }
                continue;
            }
        };

        backoff = Duration::from_secs(2);
        let state = if creds.needs_refresh() {
            REG_STATE_NEEDS_PHONE
        } else {
            REG_STATE_OK
        };
        handle.set_status(true, state, "Connected").await;
        info!("[rcs] connected to Google RCS Tachygram as {}", redact_phone(&creds.msisdn));
        handle.maybe_replenish_opks(&tok, &host, port).await;
        handle.bootstrap_mls_if_configured(&creds, &tok).await;

        loop {
            let boost_sleep = async {
                if matches!(handle.power_mode, RcsPowerMode::PowerAware { .. })
                    && !handle.screen_interactive.load(Ordering::SeqCst)
                {
                    let until = handle.active_boost_until_ms.load(Ordering::SeqCst);
                    let rem = until.saturating_sub(now_epoch_ms());
                    tokio::time::sleep(Duration::from_millis(rem.max(500))).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                _ = boost_sleep => {
                    info!("[rcs] post-send active window elapsed while screen off; switching to battery-saver polling");
                    break;
                }
                r = reload_rx.recv() => {
                    if r.is_none() { return Ok(()); }
                    if !handle.should_stream() {
                        info!("[rcs] screen off; closing ReceiveMessages stream to preserve battery");
                    } else {
                        info!("[rcs] credentials/state updated; reconnecting ReceiveMessages stream");
                    }
                    break;
                }
                frame = stream.next_message(STREAM_IDLE_TIMEOUT) => {
                    match frame {
                        Ok(Some(raw)) => {
                            match decode_receive_event(&raw) {
                                Ok(ReceiveEvent::Pong) => debug!("[rcs] PONG"),
                                Ok(ReceiveEvent::InboxMessage(m)) => {
                                    info!(
                                        "[rcs] incoming msg id={} type={} from={}",
                                        m.message_id,
                                        m.message_type,
                                        m.sender_id
                                            .as_ref()
                                            .map(|i| redact_phone(&i.id))
                                            .unwrap_or_else(|| "unknown".into())
                                    );
                                    handle.handle_inbox_message(&creds, &tok, &host, port, m).await;
                                }
                                Ok(ev) => debug!("[rcs] stream event: {:?}", ev),
                                Err(e) => warn!("[rcs] failed to decode stream event: {:#}", e),
                            }
                        }
                        Ok(None) => {
                            info!("[rcs] ReceiveMessages stream closed cleanly; reconnecting");
                            break;
                        }
                        Err(e) => {
                            warn!("[rcs] ReceiveMessages stream error: {:#}; reconnecting", e);
                            break;
                        }
                    }
                }
            }
        }
        handle.set_status(false, REG_STATE_OK, "Reconnecting...").await;
    }
}

fn format_utc_now(epoch_secs: u64) -> String {
    let z = (epoch_secs / 86400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let rem = epoch_secs % 86400;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}
