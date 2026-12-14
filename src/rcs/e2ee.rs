//! Scytale / Signal Protocol v3 End-to-End Encryption (E2EE) for Google RCS.
//!
//! Implements:
//! - Signal Protocol v3 X3DH key agreement (`PreKeySignalMessage`) and Double Ratchet
//!   (`SignalMessage`) over Curve25519 (X25519), HKDF-SHA256, HMAC-SHA256, and AES-256-CBC
//!   using `openssl`, `hmac`, `sha2`, and `subtle` (zero extra dependencies).
//! - Google Scytale outer envelope (`application/vnd.google.rcs.encrypted`, `Lczmk`) +
//!   `scytale.SecureMessageEnvelope` + inner `ChatMessageContent` (`Lczmq`).
//! - Encrypted Copper FT attachment decryption (`Lczmi` / `Lczmg` / `MediaEncryptionKey` +
//!   `MediaEncryptionIv` AES-256-CTR + SHA-256 digest verification).
//! - Local `e2ee_state.json` persistence in `rcs_dir` (mode `0600`) for Signal identity keys,
//!   prekeys imported from `bugle_db`, and per-device Double Ratchet sessions.

use crate::config::restrict_permissions;
use crate::rcs::wire::{
    PeerPreKeyBundle, ProtoReader, ProtoWriter, TachygramContent, TachygramHeader,
    TachygramMessage, WireVal,
};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use hmac::{Hmac, Mac};
use openssl::derive::Deriver;
use openssl::pkey::{Id, PKey};
use openssl::symm::{Cipher, Crypter, Mode};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const SIGNAL_VERSION_BYTE: u8 = 0x33; // v3 current | v3 supported
const SIGNAL_MAC_LEN: usize = 8;
const MAX_SKIPPED_KEYS: usize = 100;

/// Curve25519 keypair in Signal wire format (`pub33` has `0x05` prefix + 32B raw X25519 pubkey).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalKeyPair {
    pub pub33_b64: String,
    pub priv32_b64: String,
}

impl SignalKeyPair {
    pub fn generate() -> Result<Self> {
        let pkey = PKey::generate_x25519().context("failed to generate X25519 keypair")?;
        let priv32 = pkey.raw_private_key()?;
        let pub32 = pkey.raw_public_key()?;
        let mut pub33 = Vec::with_capacity(33);
        pub33.push(0x05);
        pub33.extend_from_slice(&pub32);
        let b64 = base64::engine::general_purpose::STANDARD;
        Ok(Self {
            pub33_b64: b64.encode(&pub33),
            priv32_b64: b64.encode(&priv32),
        })
    }

    pub fn from_raw(pub33: &[u8], priv32: &[u8]) -> Result<Self> {
        if pub33.len() != 33 || pub33[0] != 0x05 {
            bail!("invalid Signal 33-byte public key (len={})", pub33.len());
        }
        if priv32.len() != 32 {
            bail!("invalid Signal 32-byte private key (len={})", priv32.len());
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        Ok(Self {
            pub33_b64: b64.encode(pub33),
            priv32_b64: b64.encode(priv32),
        })
    }

    pub fn pub33(&self) -> Result<[u8; 33]> {
        decode_arr::<33>(&self.pub33_b64)
    }

    pub fn pub32(&self) -> Result<[u8; 32]> {
        let p = self.pub33()?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&p[1..33]);
        Ok(out)
    }

    pub fn priv32(&self) -> Result<[u8; 32]> {
        decode_arr::<32>(&self.priv32_b64)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreKeyEntry {
    pub key_id: u32,
    pub key_pair: SignalKeyPair,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPreKeyEntry {
    pub key_id: u32,
    pub key_pair: SignalKeyPair,
    #[serde(default)]
    pub signature_b64: String,
}

/// JSON import schema (exported from `bugle_db` settings `key='2'` + `scytale_*_prekeys`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeKeyBundleImport {
    pub registration_id: String,
    pub identity: SignalKeyPair,
    pub signed_prekey: SignedPreKeyEntry,
    #[serde(default)]
    pub one_time_prekeys: Vec<PreKeyEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RatchetSession {
    remote_identity_b64: String,
    root_key_b64: String,
    dh_self: SignalKeyPair,
    dh_remote_b64: Option<String>,
    send_chain_key_b64: Option<String>,
    recv_chain_key_b64: Option<String>,
    send_count: u32,
    recv_count: u32,
    prev_send_count: u32,
    /// Skipped message keys: `"{remote_ratchet_b64}:{counter}" -> mk_seed_b64`
    #[serde(default)]
    skipped: HashMap<String, String>,
}

/// Persistent Scytale E2EE key & Double Ratchet session store (`e2ee_state.json`).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct E2eeStore {
    pub registration_id: String,
    pub identity: Option<SignalKeyPair>,
    pub signed_prekeys: HashMap<u32, SignedPreKeyEntry>,
    pub one_time_prekeys: HashMap<u32, PreKeyEntry>,
    /// Keyed by peer registration ID (or normalized phone number fallback).
    sessions: HashMap<String, RatchetSession>,
}

impl E2eeStore {
    pub fn load(rcs_dir: &Path) -> Result<Self> {
        let p = rcs_dir.join("e2ee_state.json");
        if !p.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(&p)
            .with_context(|| format!("failed to read {}", p.display()))?;
        serde_json::from_str(&raw).with_context(|| format!("failed to parse {}", p.display()))
    }

    pub fn save(&self, rcs_dir: &Path) -> Result<()> {
        std::fs::create_dir_all(rcs_dir)?;
        let p = rcs_dir.join("e2ee_state.json");
        let tmp = rcs_dir.join("e2ee_state.json.tmp");
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(&tmp, json)?;
        restrict_permissions(&tmp);
        std::fs::rename(&tmp, &p)?;
        restrict_permissions(&p);
        Ok(())
    }

    pub fn is_configured(&self) -> bool {
        self.identity.is_some() && !self.signed_prekeys.is_empty()
    }

    pub fn has_session(&self, peer_id: &str) -> bool {
        self.sessions.contains_key(peer_id)
    }

    pub fn reset_session(&mut self, peer_id: &str) -> bool {
        self.sessions.remove(peer_id).is_some()
    }

    pub fn needs_opk_replenishment(&self) -> bool {
        self.is_configured() && self.one_time_prekeys.len() < 20
    }

    /// Generates `count` fresh one-time Curve25519 prekeys, stores them locally, and returns
    /// `(key_id, pub33)` tuples ready for `Registration/SetPreKeys`.
    pub fn generate_opk_batch(&mut self, count: usize) -> Result<Vec<(u32, Vec<u8>)>> {
        let mut next_id = self
            .one_time_prekeys
            .keys()
            .copied()
            .max()
            .unwrap_or(1000)
            .wrapping_add(1);
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            if next_id == 0 {
                next_id = 1;
            }
            let kp = SignalKeyPair::generate()?;
            let pub33 = kp.pub33()?.to_vec();
            self.one_time_prekeys.insert(
                next_id,
                PreKeyEntry {
                    key_id: next_id,
                    key_pair: kp,
                },
            );
            out.push((next_id, pub33));
            next_id = next_id.wrapping_add(1);
        }
        Ok(out)
    }

    /// Returns the active signed prekey `(key_id, pub33, signature)` for `SetPreKeys`.
    pub fn active_signed_prekey_wire(&self) -> Option<(u32, Vec<u8>, Vec<u8>)> {
        let spk = self.signed_prekeys.values().max_by_key(|s| s.key_id)?;
        let pub33 = spk.key_pair.pub33().ok()?.to_vec();
        let sig = base64::engine::general_purpose::STANDARD
            .decode(spk.signature_b64.trim())
            .unwrap_or_default();
        Some((spk.key_id, pub33, sig))
    }

    /// Encrypts an outgoing `TachygramMessage` for `peer_id` using Scytale (`Lczmq` -> Signal v3
    /// -> `SecureMessageEnvelope` -> `Lczmk` `application/vnd.google.rcs.encrypted`).
    ///
    /// Uses an existing Double Ratchet session if present, or initiates a new X3DH session using
    /// `bundle` (fetched from `Registration/GetPreKeyBatch`).
    pub fn encrypt_rcs_message(
        &mut self,
        peer_id: &str,
        bundle: Option<&PeerPreKeyBundle>,
        tm: &TachygramMessage,
    ) -> Result<TachygramMessage> {
        let (mime, content): (&str, &[u8]) = tm
            .contents
            .first()
            .map(|c| (c.mime_type.as_str(), c.content.as_slice()))
            .unwrap_or(("text/plain", b""));
        let plaintext = encode_chat_message_content(mime, content, &tm.headers);
        let lczmk = self.encrypt_raw_lczmk(peer_id, bundle, &plaintext)?;
        Ok(TachygramMessage {
            contents: vec![TachygramContent {
                mime_type: "application/vnd.google.rcs.encrypted".into(),
                content: lczmk,
            }],
            headers: Vec::new(),
        })
    }

    /// Encrypts arbitrary inner plaintext bytes into a Scytale outer `Lczmk` envelope.
    pub fn encrypt_raw_lczmk(
        &mut self,
        peer_id: &str,
        bundle: Option<&PeerPreKeyBundle>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        if !self.is_configured() {
            bail!("Scytale E2EE keys not imported");
        }
        let signal_wire = if self.sessions.contains_key(peer_id) {
            self.encrypt_ratchet_message(peer_id, plaintext)?
        } else {
            let b = bundle.ok_or_else(|| {
                anyhow!("no Signal session and no PeerPreKeyBundle for peer")
            })?;
            let opk = b
                .one_time_prekey
                .as_ref()
                .map(|(id, k)| (*id, k.as_slice()));
            self.encrypt_prekey_message(
                peer_id,
                &b.identity_key,
                b.signed_prekey_id,
                &b.signed_prekey_pub,
                opk,
                plaintext,
            )?
        };
        let mut sme = ProtoWriter::new();
        sme.varint(1, 2); // Signal v3 envelope type
        sme.bytes(2, &signal_wire);
        let mut lczmk = ProtoWriter::new();
        lczmk.bytes(1, &sme.into_bytes());
        if !self.registration_id.is_empty() {
            lczmk.string(2, &self.registration_id);
        }
        lczmk.varint(3, 0);
        Ok(lczmk.into_bytes())
    }

    /// Decrypts a raw Scytale `Lczmk` envelope and returns the raw inner plaintext bytes
    /// (used for `<encrypted-data>` inside Scytale encrypted file transfers).
    pub fn decrypt_raw_lczmk(&mut self, peer_id: &str, encrypted_payload: &[u8]) -> Result<Vec<u8>> {
        if !self.is_configured() {
            bail!("Scytale E2EE keys not imported");
        }
        let outer = parse_encrypted_envelope(encrypted_payload)?;
        let signal_bytes = extract_signal_wire_bytes(&outer.ciphertext)
            .ok_or_else(|| anyhow!("no Signal v3 payload found in SecureMessageEnvelope"))?;
        self.decrypt_signal_auto(peer_id, signal_bytes)
    }

    /// Imports Signal identity + signed prekey + one-time prekeys (exported from `bugle_db`).
    pub fn import_bundle(&mut self, bundle: E2eeKeyBundleImport) -> Result<()> {
        // Validate key lengths before accepting
        let _ = bundle.identity.pub33()?;
        let _ = bundle.identity.priv32()?;
        let _ = bundle.signed_prekey.key_pair.pub33()?;
        let _ = bundle.signed_prekey.key_pair.priv32()?;

        self.registration_id = bundle.registration_id;
        self.identity = Some(bundle.identity);
        self.signed_prekeys
            .insert(bundle.signed_prekey.key_id, bundle.signed_prekey);
        for opk in bundle.one_time_prekeys {
            if opk.key_pair.pub33().is_ok() && opk.key_pair.priv32().is_ok() {
                self.one_time_prekeys.insert(opk.key_id, opk);
            }
        }
        Ok(())
    }

    /// Decrypts an incoming `application/vnd.google.rcs.encrypted` payload (`Lczmk` protobuf)
    /// into a `TachygramMessage` ready for `cpim::decode_tachygram_message`.
    pub fn decrypt_rcs_encrypted(
        &mut self,
        peer_id: &str,
        encrypted_payload: &[u8],
    ) -> Result<TachygramMessage> {
        if !self.is_configured() {
            bail!("Scytale E2EE keys not imported");
        }
        let outer = parse_encrypted_envelope(encrypted_payload)?;
        if outer.is_receipt {
            bail!("encrypted payload is a Scytale receipt");
        }
        let signal_bytes = extract_signal_wire_bytes(&outer.ciphertext)
            .ok_or_else(|| anyhow!("no Signal v3 payload found in SecureMessageEnvelope"))?;

        let plaintext = self.decrypt_signal_auto(peer_id, signal_bytes)?;
        decode_chat_message_content(&plaintext)
    }

    /// Decrypts either a `PreKeySignalMessage` (X3DH) or a regular `SignalMessage` (Double Ratchet).
    pub fn decrypt_signal_auto(&mut self, peer_id: &str, raw: &[u8]) -> Result<Vec<u8>> {
        if raw.len() < 2 || raw[0] != SIGNAL_VERSION_BYTE {
            bail!("unsupported Signal wire version byte");
        }
        // Try parsing as PreKeySignalMessage first (has field 2=base_key(33), 3=identity_key(33), 4=message)
        if let Ok(pk_msg) = parse_prekey_signal_message(&raw[1..]) {
            return self.decrypt_prekey_message(peer_id, &pk_msg);
        }
        self.decrypt_ratchet_message(peer_id, raw)
    }

    fn decrypt_prekey_message(&mut self, peer_id: &str, pk: &PreKeySignalMessage) -> Result<Vec<u8>> {
        let my_id = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow!("missing local Signal identity"))?
            .clone();
        let spk = self
            .signed_prekeys
            .get(&pk.signed_pre_key_id)
            .or_else(|| self.signed_prekeys.values().next())
            .ok_or_else(|| anyhow!("unknown signed prekey id {}", pk.signed_pre_key_id))?
            .clone();

        let my_ik_priv = my_id.priv32()?;
        let spk_priv = spk.key_pair.priv32()?;
        let peer_ik32 = strip_05_prefix(&pk.identity_key)?;
        let peer_ek32 = strip_05_prefix(&pk.base_key)?;

        // X3DH responder secret: 0xFF*32 || DH(SPK_B, IK_A) || DH(IK_B, EK_A) || DH(SPK_B, EK_A) [|| DH(OPK_B, EK_A)]
        let mut ikm = Vec::with_capacity(32 * 5);
        ikm.extend_from_slice(&[0xFFu8; 32]);
        ikm.extend_from_slice(&x25519_dh(&spk_priv, &peer_ik32)?);
        ikm.extend_from_slice(&x25519_dh(&my_ik_priv, &peer_ek32)?);
        ikm.extend_from_slice(&x25519_dh(&spk_priv, &peer_ek32)?);

        let mut consumed_opk: Option<u32> = None;
        if let Some(opk_id) = pk.pre_key_id {
            if let Some(opk) = self.one_time_prekeys.get(&opk_id) {
                let opk_priv = opk.key_pair.priv32()?;
                ikm.extend_from_slice(&x25519_dh(&opk_priv, &peer_ek32)?);
                consumed_opk = Some(opk_id);
            } else {
                bail!("one-time prekey {} not found locally", opk_id);
            }
        }

        let derived = hkdf_sha256(&ikm, &[0u8; 32], b"WhisperText", 64);
        let root_key: [u8; 32] = derived[0..32].try_into().unwrap();
        let recv_ck: [u8; 32] = derived[32..64].try_into().unwrap();

        let b64 = base64::engine::general_purpose::STANDARD;
        let session = RatchetSession {
            remote_identity_b64: b64.encode(&pk.identity_key),
            root_key_b64: b64.encode(&root_key),
            dh_self: spk.key_pair,
            dh_remote_b64: None,
            send_chain_key_b64: None,
            recv_chain_key_b64: Some(b64.encode(&recv_ck)),
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            skipped: HashMap::new(),
        };
        self.sessions.insert(peer_id.to_string(), session);

        let pt = self.decrypt_ratchet_message(peer_id, &pk.message)?;
        if let Some(id) = consumed_opk {
            self.one_time_prekeys.remove(&id);
        }
        Ok(pt)
    }

    fn decrypt_ratchet_message(&mut self, peer_id: &str, raw: &[u8]) -> Result<Vec<u8>> {
        if raw.len() < 1 + SIGNAL_MAC_LEN || raw[0] != SIGNAL_VERSION_BYTE {
            bail!("invalid SignalMessage framing");
        }
        let my_id_pub33 = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow!("missing local identity"))?
            .pub33()?;
        let body_end = raw.len() - SIGNAL_MAC_LEN;
        let msg_mac = &raw[body_end..];
        let body = &raw[1..body_end];
        let parsed = parse_signal_message(body)?;

        let sess = self
            .sessions
            .get_mut(peer_id)
            .ok_or_else(|| anyhow!("no Signal session for peer"))?;
        let remote_id_pub33 = decode_arr::<33>(&sess.remote_identity_b64)?;
        let b64 = base64::engine::general_purpose::STANDARD;
        let ratchet_b64 = b64.encode(&parsed.ratchet_key);
        let skip_key = format!("{}:{}", ratchet_b64, parsed.counter);

        // 1. Check skipped message keys (out-of-order delivery)
        if let Some(mk_b64) = sess.skipped.remove(&skip_key) {
            let mk_seed = decode_arr::<32>(&mk_b64)?;
            return verify_and_decrypt_signal(
                &mk_seed,
                &remote_id_pub33,
                &my_id_pub33,
                &raw[..body_end],
                msg_mac,
                &parsed.ciphertext,
            );
        }

        // 2. If peer's ratchet key changed, perform a DH ratchet step
        let need_dh_step = sess.dh_remote_b64.as_deref() != Some(ratchet_b64.as_str());
        if need_dh_step {
            // Save any remaining skipped keys from the old receiving chain
            if let (Some(old_r), Some(old_ck_b64)) = (sess.dh_remote_b64.clone(), sess.recv_chain_key_b64.clone()) {
                let mut ck = decode_arr::<32>(&old_ck_b64)?;
                let target = parsed.prev_counter.min(sess.recv_count.saturating_add(50));
                while sess.recv_count < target && sess.skipped.len() < MAX_SKIPPED_KEYS {
                    let (mk, next_ck) = kdf_ck(&ck);
                    sess.skipped.insert(format!("{}:{}", old_r, sess.recv_count), b64.encode(&mk));
                    ck = next_ck;
                    sess.recv_count += 1;
                }
            }

            let mut root_key = decode_arr::<32>(&sess.root_key_b64)?;
            let remote_dh32 = strip_05_prefix(&parsed.ratchet_key)?;
            let dh1 = x25519_dh(&sess.dh_self.priv32()?, &remote_dh32)?;
            let (rk1, recv_ck) = kdf_rk(&root_key, &dh1);
            root_key = rk1;

            // Prepare fresh sending DH ratchet keypair
            let new_dh = SignalKeyPair::generate()?;
            let dh2 = x25519_dh(&new_dh.priv32()?, &remote_dh32)?;
            let (rk2, send_ck) = kdf_rk(&root_key, &dh2);

            sess.prev_send_count = sess.send_count;
            sess.send_count = 0;
            sess.recv_count = 0;
            sess.dh_remote_b64 = Some(ratchet_b64.clone());
            sess.dh_self = new_dh;
            sess.root_key_b64 = b64.encode(&rk2);
            sess.recv_chain_key_b64 = Some(b64.encode(&recv_ck));
            sess.send_chain_key_b64 = Some(b64.encode(&send_ck));
        }

        let mut recv_ck = decode_arr::<32>(
            sess.recv_chain_key_b64
                .as_deref()
                .ok_or_else(|| anyhow!("missing recv chain key"))?,
        )?;
        if parsed.counter < sess.recv_count {
            bail!("replayed or stale Signal message counter {}", parsed.counter);
        }
        if parsed.counter - sess.recv_count > MAX_SKIPPED_KEYS as u32 {
            bail!("too many skipped Signal messages ({})", parsed.counter - sess.recv_count);
        }
        while sess.recv_count < parsed.counter {
            let (mk, next_ck) = kdf_ck(&recv_ck);
            if sess.skipped.len() < MAX_SKIPPED_KEYS {
                sess.skipped
                    .insert(format!("{}:{}", ratchet_b64, sess.recv_count), b64.encode(&mk));
            }
            recv_ck = next_ck;
            sess.recv_count += 1;
        }
        let (mk_seed, next_ck) = kdf_ck(&recv_ck);
        let plaintext = verify_and_decrypt_signal(
            &mk_seed,
            &remote_id_pub33,
            &my_id_pub33,
            &raw[..body_end],
            msg_mac,
            &parsed.ciphertext,
        )?;
        sess.recv_chain_key_b64 = Some(b64.encode(&next_ck));
        sess.recv_count += 1;
        Ok(plaintext)
    }

    /// Initiates a Signal Protocol v3 X3DH session to a peer's prekey bundle and encrypts `plaintext`
    /// as a `PreKeySignalMessage`.
    #[allow(dead_code)]
    pub fn encrypt_prekey_message(
        &mut self,
        peer_id: &str,
        peer_identity_pub33: &[u8],
        peer_signed_prekey_id: u32,
        peer_signed_prekey_pub33: &[u8],
        peer_one_time_prekey: Option<(u32, &[u8])>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let my_id = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow!("missing local Signal identity"))?
            .clone();
        let eph = SignalKeyPair::generate()?;
        let peer_ik32 = strip_05_prefix(peer_identity_pub33)?;
        let peer_spk32 = strip_05_prefix(peer_signed_prekey_pub33)?;

        // X3DH initiator secret: 0xFF*32 || DH(IK_A, SPK_B) || DH(EK_A, IK_B) || DH(EK_A, SPK_B) [|| DH(EK_A, OPK_B)]
        let mut ikm = Vec::with_capacity(32 * 5);
        ikm.extend_from_slice(&[0xFFu8; 32]);
        ikm.extend_from_slice(&x25519_dh(&my_id.priv32()?, &peer_spk32)?);
        ikm.extend_from_slice(&x25519_dh(&eph.priv32()?, &peer_ik32)?);
        ikm.extend_from_slice(&x25519_dh(&eph.priv32()?, &peer_spk32)?);
        if let Some((_, opk_pub33)) = peer_one_time_prekey {
            ikm.extend_from_slice(&x25519_dh(&eph.priv32()?, &strip_05_prefix(opk_pub33)?)?);
        }

        let derived = hkdf_sha256(&ikm, &[0u8; 32], b"WhisperText", 64);
        let root_key: [u8; 32] = derived[0..32].try_into().unwrap();
        let dh_self = SignalKeyPair::generate()?;
        let dh_send = x25519_dh(&dh_self.priv32()?, &peer_spk32)?;
        let (rk1, send_ck) = kdf_rk(&root_key, &dh_send);

        let b64 = base64::engine::general_purpose::STANDARD;
        let session = RatchetSession {
            remote_identity_b64: b64.encode(peer_identity_pub33),
            root_key_b64: b64.encode(&rk1),
            dh_self,
            dh_remote_b64: Some(b64.encode(peer_signed_prekey_pub33)),
            send_chain_key_b64: Some(b64.encode(&send_ck)),
            recv_chain_key_b64: None,
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            skipped: HashMap::new(),
        };
        self.sessions.insert(peer_id.to_string(), session);

        let inner_signal = self.encrypt_ratchet_message(peer_id, plaintext)?;

        let mut w = ProtoWriter::new();
        if let Some((opk_id, _)) = peer_one_time_prekey {
            w.varint(1, opk_id as u64);
        }
        w.bytes(2, &eph.pub33()?);
        w.bytes(3, &my_id.pub33()?);
        w.bytes(4, &inner_signal);
        w.varint(5, 0);
        w.varint(6, peer_signed_prekey_id as u64);

        let mut out = Vec::with_capacity(1 + 128 + inner_signal.len());
        out.push(SIGNAL_VERSION_BYTE);
        out.extend_from_slice(&w.into_bytes());
        Ok(out)
    }

    /// Encrypts `plaintext` over an established Double Ratchet session (`SignalMessage`).
    #[allow(dead_code)]
    pub fn encrypt_ratchet_message(&mut self, peer_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let my_id_pub33 = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow!("missing local identity"))?
            .pub33()?;
        let sess = self
            .sessions
            .get_mut(peer_id)
            .ok_or_else(|| anyhow!("no Signal session for peer"))?;
        let remote_id_pub33 = decode_arr::<33>(&sess.remote_identity_b64)?;
        let send_ck = decode_arr::<32>(
            sess.send_chain_key_b64
                .as_deref()
                .ok_or_else(|| anyhow!("missing send chain key"))?,
        )?;
        let (mk_seed, next_ck) = kdf_ck(&send_ck);
        let (cipher_key, mac_key, iv) = derive_message_keys(&mk_seed);
        let ct = aes256_cbc_encrypt(&cipher_key, &iv, plaintext)?;

        let mut w = ProtoWriter::new();
        w.bytes(1, &sess.dh_self.pub33()?);
        w.varint(2, sess.send_count as u64);
        w.varint(3, sess.prev_send_count as u64);
        w.bytes(4, &ct);
        let body = w.into_bytes();

        let mut out = Vec::with_capacity(1 + body.len() + SIGNAL_MAC_LEN);
        out.push(SIGNAL_VERSION_BYTE);
        out.extend_from_slice(&body);
        let mac = compute_signal_mac(&mac_key, &my_id_pub33, &remote_id_pub33, &out);
        out.extend_from_slice(&mac);

        let b64 = base64::engine::general_purpose::STANDARD;
        sess.send_chain_key_b64 = Some(b64.encode(&next_ck));
        sess.send_count += 1;
        Ok(out)
    }
}

// -----------------------------------------------------------------------------
// Google Scytale wire envelopes (Lczmk, Lczmq, MediaEncryptor)

struct OuterEncryptedEnvelope {
    ciphertext: Vec<u8>,
    is_receipt: bool,
}

fn parse_encrypted_envelope(data: &[u8]) -> Result<OuterEncryptedEnvelope> {
    // Lczmk: 1=ciphertext bytes, 2=opaque_data string, 3=is_receipt bool
    // Also tolerate raw Signal bytes starting with 0x33 directly.
    if data.first() == Some(&SIGNAL_VERSION_BYTE) && data.len() > 20 {
        return Ok(OuterEncryptedEnvelope {
            ciphertext: data.to_vec(),
            is_receipt: false,
        });
    }
    let mut r = ProtoReader::new(data);
    let mut ciphertext = Vec::new();
    let mut is_receipt = false;
    while let Some((f, v)) = r.next_field()? {
        match (f, v) {
            (1, WireVal::Bytes(b)) => ciphertext = b.to_vec(),
            (3, WireVal::Varint(n)) => is_receipt = n != 0,
            _ => {}
        }
    }
    if ciphertext.is_empty() {
        bail!("Lczmk envelope missing ciphertext field");
    }
    Ok(OuterEncryptedEnvelope {
        ciphertext,
        is_receipt,
    })
}

/// Extracts the raw Signal v3 (`0x33 ...`) payload from either direct Signal bytes
/// or a `scytale.SecureMessageEnvelope` protobuf wrapper.
fn extract_signal_wire_bytes(buf: &[u8]) -> Option<&[u8]> {
    if buf.first() == Some(&SIGNAL_VERSION_BYTE) && buf.len() > 16 {
        return Some(buf);
    }
    let mut r = ProtoReader::new(buf);
    while let Ok(Some((_, v))) = r.next_field() {
        if let WireVal::Bytes(b) = v {
            if b.first() == Some(&SIGNAL_VERSION_BYTE) && b.len() > 16 {
                return Some(b);
            }
        }
    }
    None
}

/// Encodes a `ChatMessageContent` (`Lczmq`) protobuf.
#[allow(dead_code)]
pub fn encode_chat_message_content(
    content_type: &str,
    content: &[u8],
    headers: &[TachygramHeader],
) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.string(1, content_type);
    w.bytes(3, content);
    if !headers.is_empty() {
        w.message(4, |hw| {
            for h in headers {
                hw.message(1, |e| {
                    e.string(1, &h.namespace);
                    e.string(2, &h.name);
                    e.string(3, &h.value);
                });
            }
        });
    }
    w.into_bytes()
}

/// Decodes a decrypted Scytale `PlaintextMessage` (`Lczmq`: `1=content_type, 2=opaque, 3=content, 4=custom_headers`).
pub fn decode_chat_message_content(data: &[u8]) -> Result<TachygramMessage> {
    let mut r = ProtoReader::new(data);
    let mut mime = String::new();
    let mut content = Vec::new();
    let mut headers = Vec::new();
    while let Some((f, v)) = r.next_field()? {
        match (f, v) {
            (1, WireVal::Bytes(b)) => mime = String::from_utf8_lossy(b).into_owned(),
            (3, WireVal::Bytes(b)) => content = b.to_vec(),
            (4, WireVal::Bytes(hb)) => {
                // Parse custom headers list (1=repeated Header{1=ns, 2=name, 3=value})
                let mut hr = ProtoReader::new(hb);
                while let Ok(Some((_, WireVal::Bytes(entry)))) = hr.next_field() {
                    let mut er = ProtoReader::new(entry);
                    let (mut ns, mut name, mut val) = (String::new(), String::new(), String::new());
                    while let Ok(Some((ef, ev))) = er.next_field() {
                        if let WireVal::Bytes(s) = ev {
                            match ef {
                                1 => ns = String::from_utf8_lossy(s).into_owned(),
                                2 => name = String::from_utf8_lossy(s).into_owned(),
                                3 => val = String::from_utf8_lossy(s).into_owned(),
                                _ => {}
                            }
                        }
                    }
                    if !name.is_empty() {
                        headers.push(TachygramHeader {
                            namespace: ns,
                            name,
                            value: val,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    if mime.is_empty() && !content.is_empty() {
        mime = "text/plain".to_string();
    }
    if mime.is_empty() && content.is_empty() {
        // Fallback: if decrypted bytes are directly UTF-8 text or CPIM
        if let Ok(s) = std::str::from_utf8(data) {
            return Ok(TachygramMessage {
                contents: vec![TachygramContent {
                    mime_type: if s.contains("\r\n\r\n") && s.contains("Content-Type:") {
                        "message/cpim".into()
                    } else {
                        "text/plain".into()
                    },
                    content: data.to_vec(),
                }],
                headers,
            });
        }
        bail!("empty Lczmq ChatMessageContent");
    }
    Ok(TachygramMessage {
        contents: vec![TachygramContent {
            mime_type: mime,
            content,
        }],
        headers,
    })
}

/// Decrypts a Scytale-encrypted Copper FT media blob using `key_material` (80B or 48B)
/// and verifies its optional SHA-256 `digest`.
///
/// Scytale's `MediaEncryptor` derives AES-256-CTR key (`"MediaEncryptionKey"`, 32B) and
/// IV (`"MediaEncryptionIv"`, 16B) via HKDF-SHA256 from `key_material` (or uses direct
/// 32B key + 16B IV when `version == 0`), and appends an HMAC/digest check.
#[derive(Debug, Clone, Default)]
pub struct ScytaleFtMeta {
    pub key_material: Vec<u8>,
    pub digest: Vec<u8>,
    pub file_name: String,
    pub mime_type: String,
}

/// Encodes Scytale encrypted file transfer metadata protobuf (`EncryptedFileTransferDetails`).
pub fn encode_scytale_ft_meta(meta: &ScytaleFtMeta) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.message(1, |fi| {
        fi.bytes(1, &meta.key_material);
        fi.bytes(2, &meta.digest);
        fi.varint(3, 1); // version 1 (HKDF MediaEncryptionKey/Iv)
        if !meta.file_name.is_empty() {
            fi.string(4, &meta.file_name);
        }
        if !meta.mime_type.is_empty() {
            fi.string(5, &meta.mime_type);
        }
    });
    w.into_bytes()
}

/// Decodes Scytale encrypted file transfer metadata protobuf (`EncryptedFileTransferDetails`).
pub fn decode_scytale_ft_meta(data: &[u8]) -> Result<ScytaleFtMeta> {
    let mut r = ProtoReader::new(data);
    let mut out = ScytaleFtMeta::default();
    while let Some((f, v)) = r.next_field()? {
        match (f, v) {
            (1, WireVal::Bytes(b)) => {
                // Nested file_info or direct key_material
                if b.len() == 32 || b.len() == 48 || b.len() == 80 {
                    out.key_material = b.to_vec();
                } else {
                    let mut sr = ProtoReader::new(b);
                    while let Ok(Some((sf, sv))) = sr.next_field() {
                        match (sf, sv) {
                            (1, WireVal::Bytes(k)) => out.key_material = k.to_vec(),
                            (2, WireVal::Bytes(d)) => out.digest = d.to_vec(),
                            (4, WireVal::Bytes(n)) => {
                                out.file_name = String::from_utf8_lossy(n).into_owned();
                            }
                            (5, WireVal::Bytes(m)) => {
                                out.mime_type = String::from_utf8_lossy(m).into_owned();
                            }
                            _ => {}
                        }
                    }
                }
            }
            (2, WireVal::Bytes(d)) if out.digest.is_empty() => out.digest = d.to_vec(),
            (4, WireVal::Bytes(n)) if out.file_name.is_empty() => {
                out.file_name = String::from_utf8_lossy(n).into_owned();
            }
            (5, WireVal::Bytes(m)) if out.mime_type.is_empty() => {
                out.mime_type = String::from_utf8_lossy(m).into_owned();
            }
            _ => {}
        }
    }
    if out.key_material.is_empty() {
        bail!("Scytale FT metadata missing key_material");
    }
    Ok(out)
}

pub fn decrypt_scytale_media(
    ciphertext: &[u8],
    key_material: &[u8],
    expected_digest: &[u8],
) -> Result<Vec<u8>> {
    if !expected_digest.is_empty() {
        let actual = Sha256::digest(ciphertext);
        if actual.as_slice().ct_eq(expected_digest).unwrap_u8() != 1 {
            bail!("Scytale media SHA-256 digest mismatch");
        }
    }
    let key = hkdf_sha256(key_material, &[], b"MediaEncryptionKey", 32);
    let iv = hkdf_sha256(key_material, &[], b"MediaEncryptionIv", 16);
    aes256_ctr_crypt(&key, &iv, ciphertext)
}

#[allow(dead_code)]
pub fn encrypt_scytale_media(plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let mut key_material = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut key_material);
    let key = hkdf_sha256(&key_material, &[], b"MediaEncryptionKey", 32);
    let iv = hkdf_sha256(&key_material, &[], b"MediaEncryptionIv", 16);
    let ct = aes256_ctr_crypt(&key, &iv, plaintext)?;
    let digest = Sha256::digest(&ct).to_vec();
    Ok((ct, key_material, digest))
}

// -----------------------------------------------------------------------------
// Low-level Signal v3 wire parsers & cryptographic primitives

struct PreKeySignalMessage {
    pre_key_id: Option<u32>,
    base_key: Vec<u8>,
    identity_key: Vec<u8>,
    message: Vec<u8>,
    signed_pre_key_id: u32,
}

fn parse_prekey_signal_message(data: &[u8]) -> Result<PreKeySignalMessage> {
    let mut r = ProtoReader::new(data);
    let mut pre_key_id = None;
    let mut base_key = Vec::new();
    let mut identity_key = Vec::new();
    let mut message = Vec::new();
    let mut signed_pre_key_id = 0u32;
    while let Some((f, v)) = r.next_field()? {
        match (f, v) {
            (1, WireVal::Varint(n)) => pre_key_id = Some(n as u32),
            (2, WireVal::Bytes(b)) => base_key = b.to_vec(),
            (3, WireVal::Bytes(b)) => identity_key = b.to_vec(),
            (4, WireVal::Bytes(b)) => message = b.to_vec(),
            (6, WireVal::Varint(n)) => signed_pre_key_id = n as u32,
            _ => {}
        }
    }
    if base_key.len() != 33 || identity_key.len() != 33 || message.len() < 10 {
        bail!("not a PreKeySignalMessage");
    }
    Ok(PreKeySignalMessage {
        pre_key_id,
        base_key,
        identity_key,
        message,
        signed_pre_key_id,
    })
}

struct ParsedSignalMessage {
    ratchet_key: Vec<u8>,
    counter: u32,
    prev_counter: u32,
    ciphertext: Vec<u8>,
}

fn parse_signal_message(data: &[u8]) -> Result<ParsedSignalMessage> {
    let mut r = ProtoReader::new(data);
    let mut ratchet_key = Vec::new();
    let mut counter = 0u32;
    let mut prev_counter = 0u32;
    let mut ciphertext = Vec::new();
    while let Some((f, v)) = r.next_field()? {
        match (f, v) {
            (1, WireVal::Bytes(b)) => ratchet_key = b.to_vec(),
            (2, WireVal::Varint(n)) => counter = n as u32,
            (3, WireVal::Varint(n)) => prev_counter = n as u32,
            (4, WireVal::Bytes(b)) => ciphertext = b.to_vec(),
            _ => {}
        }
    }
    if ratchet_key.len() != 33 || ciphertext.is_empty() {
        bail!("invalid SignalMessage protobuf");
    }
    Ok(ParsedSignalMessage {
        ratchet_key,
        counter,
        prev_counter,
        ciphertext,
    })
}

fn x25519_dh(priv32: &[u8; 32], pub32: &[u8; 32]) -> Result<[u8; 32]> {
    let priv_key = PKey::private_key_from_raw_bytes(priv32, Id::X25519)
        .context("invalid X25519 private key")?;
    let pub_key =
        PKey::public_key_from_raw_bytes(pub32, Id::X25519).context("invalid X25519 public key")?;
    let mut deriver = Deriver::new(&priv_key)?;
    deriver.set_peer(&pub_key)?;
    let shared = deriver.derive_to_vec()?;
    if shared.len() != 32 {
        bail!("unexpected X25519 shared secret length {}", shared.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&shared);
    Ok(out)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

/// RFC 5869 HKDF-SHA256 (Signal v3 uses counter starting at 1).
fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let actual_salt = if salt.is_empty() { &[0u8; 32][..] } else { salt };
    let prk = hmac_sha256(actual_salt, ikm);
    let mut okm = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while okm.len() < out_len {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&prk).expect("HMAC key");
        mac.update(&prev);
        mac.update(info);
        mac.update(&[counter]);
        prev = mac.finalize().into_bytes().to_vec();
        let take = (out_len - okm.len()).min(prev.len());
        okm.extend_from_slice(&prev[..take]);
        counter = counter.wrapping_add(1);
    }
    okm
}

fn kdf_rk(root_key: &[u8; 32], dh_out: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let out = hkdf_sha256(dh_out, root_key, b"WhisperRatchet", 64);
    (out[0..32].try_into().unwrap(), out[32..64].try_into().unwrap())
}

fn kdf_ck(chain_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mk_seed = hmac_sha256(chain_key, &[0x01]);
    let next_ck = hmac_sha256(chain_key, &[0x02]);
    (mk_seed, next_ck)
}

fn derive_message_keys(mk_seed: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 16]) {
    let out = hkdf_sha256(mk_seed, &[0u8; 32], b"WhisperMessageKeys", 80);
    (
        out[0..32].try_into().unwrap(),
        out[32..64].try_into().unwrap(),
        out[64..80].try_into().unwrap(),
    )
}

fn compute_signal_mac(
    mac_key: &[u8; 32],
    sender_ik33: &[u8; 33],
    receiver_ik33: &[u8; 33],
    serialized_msg: &[u8],
) -> [u8; SIGNAL_MAC_LEN] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(mac_key).expect("HMAC key");
    mac.update(sender_ik33);
    mac.update(receiver_ik33);
    mac.update(serialized_msg);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; SIGNAL_MAC_LEN];
    out.copy_from_slice(&full[..SIGNAL_MAC_LEN]);
    out
}

fn verify_and_decrypt_signal(
    mk_seed: &[u8; 32],
    sender_ik33: &[u8; 33],
    receiver_ik33: &[u8; 33],
    serialized_without_mac: &[u8],
    msg_mac: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let (cipher_key, mac_key, iv) = derive_message_keys(mk_seed);
    let expected = compute_signal_mac(&mac_key, sender_ik33, receiver_ik33, serialized_without_mac);
    if expected.ct_eq(msg_mac).unwrap_u8() != 1 {
        bail!("SignalMessage HMAC verification failed");
    }
    aes256_cbc_decrypt(&cipher_key, &iv, ciphertext)
}

fn aes256_cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut c = Crypter::new(Cipher::aes_256_cbc(), Mode::Encrypt, key, Some(iv))?;
    c.pad(true);
    let mut out = vec![0u8; plaintext.len() + 16];
    let mut n = c.update(plaintext, &mut out)?;
    n += c.finalize(&mut out[n..])?;
    out.truncate(n);
    Ok(out)
}

fn aes256_cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let mut c = Crypter::new(Cipher::aes_256_cbc(), Mode::Decrypt, key, Some(iv))?;
    c.pad(true);
    let mut out = vec![0u8; ciphertext.len() + 16];
    let mut n = c.update(ciphertext, &mut out)?;
    n += c.finalize(&mut out[n..])?;
    out.truncate(n);
    Ok(out)
}

fn aes256_ctr_crypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut c = Crypter::new(Cipher::aes_256_ctr(), Mode::Encrypt, key, Some(iv))?;
    let mut out = vec![0u8; data.len() + 16];
    let mut n = c.update(data, &mut out)?;
    n += c.finalize(&mut out[n..])?;
    out.truncate(n);
    Ok(out)
}

fn strip_05_prefix(pub33: &[u8]) -> Result<[u8; 32]> {
    if pub33.len() == 33 && pub33[0] == 0x05 {
        let mut out = [0u8; 32];
        out.copy_from_slice(&pub33[1..33]);
        Ok(out)
    } else if pub33.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(pub33);
        Ok(out)
    } else {
        bail!("invalid Curve25519 public key length {}", pub33.len());
    }
}

fn decode_arr<const N: usize>(b64: &str) -> Result<[u8; N]> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .context("invalid base64 key material")?;
    if raw.len() != N {
        bail!("expected {} bytes, got {}", N, raw.len());
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_store(reg_id: &str) -> (E2eeStore, SignedPreKeyEntry, PreKeyEntry) {
        let mut s = E2eeStore::default();
        let id = SignalKeyPair::generate().unwrap();
        let spk = SignedPreKeyEntry {
            key_id: 101,
            key_pair: SignalKeyPair::generate().unwrap(),
            signature_b64: String::new(),
        };
        let opk = PreKeyEntry {
            key_id: 7,
            key_pair: SignalKeyPair::generate().unwrap(),
        };
        s.import_bundle(E2eeKeyBundleImport {
            registration_id: reg_id.into(),
            identity: id,
            signed_prekey: spk.clone(),
            one_time_prekeys: vec![opk.clone()],
        })
        .unwrap();
        (s, spk, opk)
    }

    #[test]
    fn x3dh_and_bidirectional_double_ratchet_roundtrip() {
        let (mut alice, _, _) = make_store("alice-dev");
        let (mut bob, bob_spk, bob_opk) = make_store("bob-dev");
        let bob_id_pub = bob.identity.as_ref().unwrap().pub33().unwrap();
        let bob_spk_pub = bob_spk.key_pair.pub33().unwrap();
        let bob_opk_pub = bob_opk.key_pair.pub33().unwrap();

        // 1. Alice sends initial PreKeySignalMessage to Bob
        let m1_wire = alice
            .encrypt_prekey_message(
                "bob-dev",
                &bob_id_pub,
                bob_spk.key_id,
                &bob_spk_pub,
                Some((bob_opk.key_id, &bob_opk_pub)),
                b"Hello Bob via X3DH!",
            )
            .unwrap();
        let m1_pt = bob.decrypt_signal_auto("alice-dev", &m1_wire).unwrap();
        assert_eq!(m1_pt, b"Hello Bob via X3DH!");
        // One-time prekey must be consumed after decryption
        assert!(!bob.one_time_prekeys.contains_key(&7));

        // 2. Alice sends two more messages; deliver them out of order to Bob!
        let m2_wire = alice.encrypt_ratchet_message("bob-dev", b"Second msg").unwrap();
        let m3_wire = alice.encrypt_ratchet_message("bob-dev", b"Third msg").unwrap();
        assert_eq!(bob.decrypt_signal_auto("alice-dev", &m3_wire).unwrap(), b"Third msg");
        assert_eq!(bob.decrypt_signal_auto("alice-dev", &m2_wire).unwrap(), b"Second msg");

        // 3. Bob replies (triggers DH ratchet turn back to Alice!)
        let r1_wire = bob.encrypt_ratchet_message("alice-dev", b"Reply from Bob!").unwrap();
        assert_eq!(alice.decrypt_signal_auto("bob-dev", &r1_wire).unwrap(), b"Reply from Bob!");

        // 4. Alice replies again (second DH ratchet turn!)
        let a4_wire = alice.encrypt_ratchet_message("bob-dev", b"Ratchet turn 2").unwrap();
        assert_eq!(bob.decrypt_signal_auto("alice-dev", &a4_wire).unwrap(), b"Ratchet turn 2");
    }

    #[test]
    fn scytale_lczmk_and_lczmq_envelope_roundtrip() {
        let (mut alice, _, _) = make_store("alice-dev");
        let (mut bob, bob_spk, _) = make_store("bob-dev");
        let bob_id_pub = bob.identity.as_ref().unwrap().pub33().unwrap();
        let bob_spk_pub = bob_spk.key_pair.pub33().unwrap();

        let inner_lczmq = encode_chat_message_content(
            "text/plain",
            b"Secret E2EE RCS text",
            &[TachygramHeader {
                namespace: "urn:rcs:message:replies:".into(),
                name: "In-Reply-To-Message-Id".into(),
                value: "orig-1".into(),
            }],
        );
        let signal_wire = alice
            .encrypt_prekey_message(
                "bob-dev",
                &bob_id_pub,
                bob_spk.key_id,
                &bob_spk_pub,
                None,
                &inner_lczmq,
            )
            .unwrap();

        // Wrap in SecureMessageEnvelope + Lczmk outer envelope
        let mut sme = ProtoWriter::new();
        sme.varint(1, 2);
        sme.bytes(2, &signal_wire);
        let mut lczmk = ProtoWriter::new();
        lczmk.bytes(1, &sme.into_bytes());
        lczmk.string(2, "alice-dev");
        lczmk.varint(3, 0);

        let decoded_tm = bob
            .decrypt_rcs_encrypted("alice-dev", &lczmk.into_bytes())
            .unwrap();
        assert_eq!(decoded_tm.contents.len(), 1);
        assert_eq!(decoded_tm.contents[0].mime_type, "text/plain");
        assert_eq!(decoded_tm.contents[0].content, b"Secret E2EE RCS text");
        assert_eq!(decoded_tm.header("In-Reply-To-Message-Id"), Some("orig-1"));
    }

    #[test]
    fn scytale_media_encrypt_decrypt_and_digest_check() {
        let orig = b"fake jpeg photo bytes 1234567890";
        let (ct, km, digest) = encrypt_scytale_media(orig).unwrap();
        assert_ne!(ct, orig);
        let pt = decrypt_scytale_media(&ct, &km, &digest).unwrap();
        assert_eq!(pt, orig);
        // Corrupted ciphertext must fail digest verification
        let mut bad = ct.clone();
        bad[0] ^= 0xFF;
        assert!(decrypt_scytale_media(&bad, &km, &digest).is_err());

        // Scytale FT metadata roundtrip
        let meta = ScytaleFtMeta {
            key_material: km.clone(),
            digest: digest.clone(),
            file_name: "photo.jpg".into(),
            mime_type: "image/jpeg".into(),
        };
        let enc_meta = encode_scytale_ft_meta(&meta);
        let dec_meta = decode_scytale_ft_meta(&enc_meta).unwrap();
        assert_eq!(dec_meta.key_material, km);
        assert_eq!(dec_meta.digest, digest);
        assert_eq!(dec_meta.file_name, "photo.jpg");
        assert_eq!(dec_meta.mime_type, "image/jpeg");
    }

    #[test]
    fn high_level_encrypt_and_decrypt_rcs_message() {
        let (mut alice, _, _) = make_store("alice-reg");
        let (mut bob, bob_spk, bob_opk) = make_store("bob-reg");
        let bundle = PeerPreKeyBundle {
            phone: "+16025550101".into(),
            version: 3,
            registration_id: "bob-reg".into(),
            identity_key: bob.identity.as_ref().unwrap().pub33().unwrap().to_vec(),
            signed_prekey_id: bob_spk.key_id,
            signed_prekey_pub: bob_spk.key_pair.pub33().unwrap().to_vec(),
            signed_prekey_sig: Vec::new(),
            one_time_prekey: Some((bob_opk.key_id, bob_opk.key_pair.pub33().unwrap().to_vec())),
        };
        let plain_tm = crate::rcs::cpim::build_text_message("End-to-end encrypted!", Some("prev-1"));
        let wire_tm = alice
            .encrypt_rcs_message("bob-reg", Some(&bundle), &plain_tm)
            .unwrap();
        assert_eq!(wire_tm.contents[0].mime_type, "application/vnd.google.rcs.encrypted");
        let dec_tm = bob
            .decrypt_rcs_encrypted("alice-reg", &wire_tm.contents[0].content)
            .unwrap();
        assert_eq!(dec_tm.contents[0].content, b"End-to-end encrypted!");
        assert_eq!(dec_tm.header("Reference-ID"), Some("prev-1"));

        // Second message uses established ratchet session (bundle = None)
        let plain2 = crate::rcs::cpim::build_text_message("Second ratchet message", None);
        let wire2 = alice.encrypt_rcs_message("bob-reg", None, &plain2).unwrap();
        let dec2 = bob
            .decrypt_rcs_encrypted("alice-reg", &wire2.contents[0].content)
            .unwrap();
        assert_eq!(dec2.contents[0].content, b"Second ratchet message");
    }
}
