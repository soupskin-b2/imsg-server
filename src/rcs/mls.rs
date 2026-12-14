//! GSMA RCS Universal Profile 3.0 / IETF MLS (RFC 9420) End-to-End Encryption Engine.
//!
//! Uses `mls-rs` + `mls-rs-crypto-rustcrypto` with ciphersuite
//! `MLS_128_DHKEMP256_AES128GCM_SHA256_P256` (`CipherSuite::P256_AES128`, ID 2),
//! the exact ciphersuite mandated by GSMA UP 3.0 for cross-platform E2EE between
//! Android Google Messages and Apple iOS 18+/26+ Messages.
//!
//! State is persisted atomically to `<rcs_dir>/mls_state.json` (mode `0600`).

use crate::config::restrict_permissions;
use crate::rcs::mls_kds::{
    build_tbs_participant_info_der, encode_create_certificate_req, CreateCertParams,
    GOOGLE_VENDOR_ID,
};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use mls_rs::crypto::{SignaturePublicKey, SignatureSecretKey};
use mls_rs::error::IntoAnyError;
use mls_rs::extension::ExtensionType;
use mls_rs::group::ReceivedMessage;
use mls_rs::identity::basic::BasicCredential;
use mls_rs::identity::x509::{CertificateChain, DerCertificate};
use mls_rs::identity::{Credential, CredentialType, SigningIdentity};
use mls_rs::mls_rs_codec::{MlsDecode, MlsEncode};
use mls_rs::mls_rules::DefaultMlsRules;
use mls_rs::time::MlsTime;
use mls_rs::{
    CipherSuite, Client, Extension, ExtensionList, GroupStateStorage, IdentityProvider,
    KeyPackageStorage, MlsMessage, WireFormat,
};
use mls_rs_core::group::{EpochRecord, GroupState};
use mls_rs_core::identity::MemberValidationContext;
use mls_rs_core::key_package::KeyPackageData;
use mls_rs_crypto_rustcrypto::RustCryptoProvider;
use openssl::symm::{decrypt_aead, encrypt_aead, Cipher};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::{EncodePublicKey, LineEnding};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const GSMA_MLS_CIPHERSUITE: CipherSuite = CipherSuite::P256_AES128;

// -----------------------------------------------------------------------------
// Custom GSMA UP 3.0 IdentityProvider (supports X.509 KDS chains + Basic fallback)

#[derive(Debug, Clone)]
pub struct GsmaIdentityProvider;

#[derive(Debug)]
pub struct GsmaIdentityError(String);

impl std::fmt::Display for GsmaIdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for GsmaIdentityError {}
impl IntoAnyError for GsmaIdentityError {}

impl IdentityProvider for GsmaIdentityProvider {
    type Error = GsmaIdentityError;

    fn validate_member(
        &self,
        signing_identity: &SigningIdentity,
        _timestamp: Option<MlsTime>,
        _context: MemberValidationContext<'_>,
    ) -> std::result::Result<(), Self::Error> {
        match &signing_identity.credential {
            Credential::X509(chain) => {
                if chain.leaf().is_none() {
                    return Err(GsmaIdentityError("empty X.509 certificate chain".into()));
                }
                Ok(())
            }
            Credential::Basic(b) => {
                if b.identifier.is_empty() {
                    return Err(GsmaIdentityError("empty Basic credential".into()));
                }
                Ok(())
            }
            _ => Err(GsmaIdentityError("unsupported MLS credential type".into())),
        }
    }

    fn validate_external_sender(
        &self,
        signing_identity: &SigningIdentity,
        timestamp: Option<MlsTime>,
        _extensions: Option<&ExtensionList>,
    ) -> std::result::Result<(), Self::Error> {
        self.validate_member(signing_identity, timestamp, MemberValidationContext::None)
    }

    fn identity(
        &self,
        signing_identity: &SigningIdentity,
        _extensions: &ExtensionList,
    ) -> std::result::Result<Vec<u8>, Self::Error> {
        match &signing_identity.credential {
            Credential::X509(chain) => {
                let leaf = chain
                    .leaf()
                    .ok_or_else(|| GsmaIdentityError("empty X.509 chain".into()))?;
                // Extract `tel:+...` URI from DER SAN if present; otherwise hash the leaf cert.
                if let Some(tel) = extract_tel_uri_from_der(leaf.as_ref()) {
                    Ok(tel.into_bytes())
                } else {
                    Ok(Sha256::digest(leaf.as_ref()).to_vec())
                }
            }
            Credential::Basic(b) => Ok(b.identifier.clone()),
            _ => Err(GsmaIdentityError("unsupported MLS credential type".into())),
        }
    }

    fn valid_successor(
        &self,
        predecessor: &SigningIdentity,
        successor: &SigningIdentity,
        extensions: &ExtensionList,
    ) -> std::result::Result<bool, Self::Error> {
        let a = self.identity(predecessor, extensions)?;
        let b = self.identity(successor, extensions)?;
        Ok(a == b)
    }

    fn supported_types(&self) -> Vec<CredentialType> {
        vec![CredentialType::X509, CredentialType::BASIC]
    }
}

fn extract_tel_uri_from_der(der: &[u8]) -> Option<String> {
    let idx = der.windows(4).position(|w| w == b"tel:")?;
    let mut end = idx + 4;
    while end < der.len() {
        let b = der[end];
        if b.is_ascii_digit() || b == b'+' || b == b'-' {
            end += 1;
        } else {
            break;
        }
    }
    if end > idx + 6 {
        std::str::from_utf8(&der[idx..end]).ok().map(|s| s.to_string())
    } else {
        None
    }
}

// -----------------------------------------------------------------------------
// Persistent JSON-backed GroupStateStorage & KeyPackageStorage

#[derive(Debug)]
pub struct JsonStorageError(String);

impl std::fmt::Display for JsonStorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for JsonStorageError {}
impl IntoAnyError for JsonStorageError {}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MlsPersistedState {
    pub msisdn: String,
    /// Raw 32-byte P-256 private scalar (base64) for MLS leaf signing & KDS PoP.
    pub device_priv32_b64: String,
    /// Raw 32-byte P-256 private scalar (base64) for participant intermediate KDS TBS signing.
    pub participant_priv32_b64: String,
    /// X.509 DER certificate chain returned by `KdsCertificate/CreateCertificate` (leaf first).
    #[serde(default)]
    pub kds_cert_chain_b64: Vec<String>,
    /// Expiry of the KDS certificate chain (epoch seconds).
    #[serde(default)]
    pub kds_cert_valid_until_secs: u64,
    /// Timestamp (epoch ms) of the last successful `KeyDelivery/UploadKeyPackages`.
    #[serde(default)]
    pub key_packages_uploaded_at_ms: u64,
    /// MLS KeyPackageStorage: base64(kp_id) -> base64(mls_encode(KeyPackageData)).
    #[serde(default)]
    pub key_packages: HashMap<String, String>,
    /// MLS GroupStateStorage: base64(group_id) -> base64(state_bytes).
    #[serde(default)]
    pub group_states: HashMap<String, String>,
    /// MLS prior epochs: base64(group_id) -> map(epoch_id -> base64(epoch_bytes)).
    #[serde(default)]
    pub group_epochs: HashMap<String, HashMap<u64, String>>,
    /// Conversation key (`+15550100002` or `group:<gid>`) -> base64(mls_group_id).
    #[serde(default)]
    pub conv_to_group_id: HashMap<String, String>,
}

#[derive(Clone)]
struct SharedMlsStorage {
    state: Arc<Mutex<MlsPersistedState>>,
}

impl KeyPackageStorage for SharedMlsStorage {
    type Error = JsonStorageError;

    fn delete(&mut self, id: &[u8]) -> std::result::Result<(), Self::Error> {
        let key = base64::engine::general_purpose::STANDARD.encode(id);
        let mut st = self
            .state
            .lock()
            .map_err(|e| JsonStorageError(e.to_string()))?;
        st.key_packages.remove(&key);
        Ok(())
    }

    fn insert(&mut self, id: Vec<u8>, pkg: KeyPackageData) -> std::result::Result<(), Self::Error> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let encoded = pkg
            .mls_encode_to_vec()
            .map_err(|e| JsonStorageError(e.to_string()))?;
        let mut st = self
            .state
            .lock()
            .map_err(|e| JsonStorageError(e.to_string()))?;
        st.key_packages.insert(b64.encode(&id), b64.encode(&encoded));
        Ok(())
    }

    fn get(&self, id: &[u8]) -> std::result::Result<Option<KeyPackageData>, Self::Error> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let st = self
            .state
            .lock()
            .map_err(|e| JsonStorageError(e.to_string()))?;
        let Some(val) = st.key_packages.get(&b64.encode(id)) else {
            return Ok(None);
        };
        let raw = b64
            .decode(val.trim())
            .map_err(|e| JsonStorageError(e.to_string()))?;
        let pkg = KeyPackageData::mls_decode(&mut raw.as_slice())
            .map_err(|e| JsonStorageError(e.to_string()))?;
        Ok(Some(pkg))
    }
}

impl GroupStateStorage for SharedMlsStorage {
    type Error = JsonStorageError;

    fn state(
        &self,
        group_id: &[u8],
    ) -> std::result::Result<Option<Zeroizing<Vec<u8>>>, Self::Error> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let st = self
            .state
            .lock()
            .map_err(|e| JsonStorageError(e.to_string()))?;
        let Some(val) = st.group_states.get(&b64.encode(group_id)) else {
            return Ok(None);
        };
        let raw = b64
            .decode(val.trim())
            .map_err(|e| JsonStorageError(e.to_string()))?;
        Ok(Some(Zeroizing::new(raw)))
    }

    fn epoch(
        &self,
        group_id: &[u8],
        epoch_id: u64,
    ) -> std::result::Result<Option<Zeroizing<Vec<u8>>>, Self::Error> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let st = self
            .state
            .lock()
            .map_err(|e| JsonStorageError(e.to_string()))?;
        let Some(epochs) = st.group_epochs.get(&b64.encode(group_id)) else {
            return Ok(None);
        };
        let Some(val) = epochs.get(&epoch_id) else {
            return Ok(None);
        };
        let raw = b64
            .decode(val.trim())
            .map_err(|e| JsonStorageError(e.to_string()))?;
        Ok(Some(Zeroizing::new(raw)))
    }

    fn write(
        &mut self,
        state: GroupState,
        epoch_inserts: Vec<EpochRecord>,
        epoch_updates: Vec<EpochRecord>,
    ) -> std::result::Result<(), Self::Error> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let gid = b64.encode(&state.id);
        let mut st = self
            .state
            .lock()
            .map_err(|e| JsonStorageError(e.to_string()))?;
        st.group_states.insert(gid.clone(), b64.encode(&*state.data));
        let ep_map = st.group_epochs.entry(gid).or_default();
        for rec in epoch_inserts.into_iter().chain(epoch_updates.into_iter()) {
            ep_map.insert(rec.id, b64.encode(&*rec.data));
        }
        Ok(())
    }

    fn max_epoch_id(&self, group_id: &[u8]) -> std::result::Result<Option<u64>, Self::Error> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let st = self
            .state
            .lock()
            .map_err(|e| JsonStorageError(e.to_string()))?;
        Ok(st
            .group_epochs
            .get(&b64.encode(group_id))
            .and_then(|m| m.keys().copied().max()))
    }
}

// -----------------------------------------------------------------------------
// High-level MlsEngine

#[derive(Debug, Clone)]
pub enum MlsIncomingResult {
    Joined { group_id: Vec<u8> },
    ApplicationData { group_id: Vec<u8>, plaintext: Vec<u8> },
    ControlProcessed { group_id: Vec<u8> },
}

pub struct MlsEngine {
    storage: SharedMlsStorage,
}

impl MlsEngine {
    pub fn load(rcs_dir: &Path) -> Result<Self> {
        let p = rcs_dir.join("mls_state.json");
        let st = if p.exists() {
            let raw = std::fs::read_to_string(&p)
                .with_context(|| format!("failed to read {}", p.display()))?;
            serde_json::from_str::<MlsPersistedState>(&raw)
                .with_context(|| format!("failed to parse {}", p.display()))?
        } else {
            MlsPersistedState::default()
        };
        Ok(Self {
            storage: SharedMlsStorage {
                state: Arc::new(Mutex::new(st)),
            },
        })
    }

    pub fn save(&self, rcs_dir: &Path) -> Result<()> {
        std::fs::create_dir_all(rcs_dir)?;
        let p = rcs_dir.join("mls_state.json");
        let tmp = rcs_dir.join("mls_state.json.tmp");
        let json = {
            let st = self
                .storage
                .state
                .lock()
                .map_err(|e| anyhow!("mls state lock poisoned: {}", e))?;
            serde_json::to_string_pretty(&*st)?
        };
        std::fs::write(&tmp, json)?;
        restrict_permissions(&tmp);
        std::fs::rename(&tmp, &p)?;
        restrict_permissions(&p);
        Ok(())
    }

    /// Ensures P-256 device & participant signing keys exist for `msisdn`.
    pub fn ensure_keys(&self, msisdn: &str) -> Result<()> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut st = self
            .storage
            .state
            .lock()
            .map_err(|e| anyhow!("mls lock: {}", e))?;
        if !msisdn.is_empty() {
            st.msisdn = msisdn.to_string();
        }
        if st.device_priv32_b64.is_empty() {
            let sk = SigningKey::random(&mut rand::thread_rng());
            st.device_priv32_b64 = b64.encode(sk.to_bytes());
        }
        if st.participant_priv32_b64.is_empty() {
            let sk = SigningKey::random(&mut rand::thread_rng());
            st.participant_priv32_b64 = b64.encode(sk.to_bytes());
        }
        Ok(())
    }

    pub fn has_valid_kds_cert(&self, now_secs: u64) -> bool {
        let Ok(st) = self.storage.state.lock() else {
            return false;
        };
        !st.kds_cert_chain_b64.is_empty() && st.kds_cert_valid_until_secs > now_secs + 3600
    }

    pub fn needs_key_package_upload(&self, now_ms: u64) -> bool {
        let Ok(st) = self.storage.state.lock() else {
            return false;
        };
        st.key_packages.len() < 10
            || now_ms.saturating_sub(st.key_packages_uploaded_at_ms) > 7 * 86_400_000
    }

    pub fn mark_key_packages_uploaded(&self, now_ms: u64) {
        if let Ok(mut st) = self.storage.state.lock() {
            st.key_packages_uploaded_at_ms = now_ms;
        }
    }

    pub fn install_kds_cert_chain(
        &self,
        leaf_der: Vec<u8>,
        mut chain_der: Vec<Vec<u8>>,
        valid_until_secs: u64,
    ) -> Result<()> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut full = Vec::new();
        if !leaf_der.is_empty() {
            full.push(b64.encode(&leaf_der));
        }
        for c in chain_der.drain(..) {
            if !c.is_empty() {
                let enc = b64.encode(&c);
                if !full.contains(&enc) {
                    full.push(enc);
                }
            }
        }
        if full.is_empty() {
            bail!("empty KDS certificate chain");
        }
        let mut st = self
            .storage
            .state
            .lock()
            .map_err(|e| anyhow!("mls lock: {}", e))?;
        st.kds_cert_chain_b64 = full;
        st.kds_cert_valid_until_secs = valid_until_secs;
        Ok(())
    }

    /// Builds and signs a `KdsCertificate/CreateCertificate` protobuf request (`Lhjit`) using
    /// our P-256 device & participant signing keys + ACS MLS identity proof.
    pub fn build_kds_create_cert_req(
        &self,
        auth_token: &[u8],
        msisdn: &str,
        acs_signed_proof: &[u8],
        acs_expiry_secs: u64,
        now_secs: u64,
    ) -> Result<Vec<u8>> {
        self.ensure_keys(msisdn)?;
        let (dev_sk, part_sk) = self.load_p256_keys()?;
        let dev_spki = dev_sk
            .verifying_key()
            .to_public_key_der()
            .map_err(|e| anyhow!("SPKI encode failed: {}", e))?
            .into_vec();
        let part_spki = part_sk
            .verifying_key()
            .to_public_key_der()
            .map_err(|e| anyhow!("participant SPKI encode failed: {}", e))?
            .into_vec();

        let not_before = now_secs.saturating_sub(3600);
        let not_after = now_secs.saturating_add(30 * 86_400);
        let tel_uri = if msisdn.starts_with("tel:") {
            msisdn.to_string()
        } else {
            format!("tel:{}", msisdn)
        };
        let issuer_cn = "Google";
        let tbs_der = build_tbs_participant_info_der(
            &tel_uri,
            issuer_cn,
            not_before,
            not_after,
            GOOGLE_VENDOR_ID,
            &dev_spki,
        );
        let tbs_sig: DerSignature = part_sk.sign(&tbs_der);
        let auth_sig: DerSignature = dev_sk.sign(auth_token);

        Ok(encode_create_certificate_req(&CreateCertParams {
            auth_token,
            msisdn,
            issuer_cn,
            not_before_secs: not_before,
            not_after_secs: not_after,
            participant_spki_der: &part_spki,
            tbs_der: &tbs_der,
            tbs_signature_der: tbs_sig.as_bytes(),
            device_spki_der: &dev_spki,
            auth_token_signature_der: auth_sig.as_bytes(),
            acs_signed_proof,
            acs_expiry_secs,
        }))
    }

    pub fn has_group_for_conv(&self, conv_key: &str) -> bool {
        self.storage
            .state
            .lock()
            .map(|st| st.conv_to_group_id.contains_key(conv_key))
            .unwrap_or(false)
    }

    fn load_p256_keys(&self) -> Result<(SigningKey, SigningKey)> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let st = self
            .storage
            .state
            .lock()
            .map_err(|e| anyhow!("mls lock: {}", e))?;
        let dev_bytes = b64.decode(st.device_priv32_b64.trim())?;
        let part_bytes = b64.decode(st.participant_priv32_b64.trim())?;
        let dev = SigningKey::from_slice(&dev_bytes)
            .map_err(|e| anyhow!("invalid P-256 device key: {}", e))?;
        let part = SigningKey::from_slice(&part_bytes)
            .map_err(|e| anyhow!("invalid P-256 participant key: {}", e))?;
        Ok((dev, part))
    }

    fn build_client(&self, msisdn: &str) -> Result<Client<impl mls_rs::client_builder::MlsConfig + Clone>> {
        self.ensure_keys(msisdn)?;
        let (dev_sk, _) = self.load_p256_keys()?;
        let priv_raw = dev_sk.to_bytes().to_vec();
        let pub_uncompressed = dev_sk
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let _ = LineEnding::LF;

        let credential = {
            let b64 = base64::engine::general_purpose::STANDARD;
            let st = self
                .storage
                .state
                .lock()
                .map_err(|e| anyhow!("mls lock: {}", e))?;
            if !st.kds_cert_chain_b64.is_empty() {
                let chain_vecs: Vec<Vec<u8>> = st
                    .kds_cert_chain_b64
                    .iter()
                    .filter_map(|c| b64.decode(c.trim()).ok())
                    .collect();
                if !chain_vecs.is_empty() {
                    Credential::X509(CertificateChain::from_iter(
                        chain_vecs.into_iter().map(DerCertificate::from),
                    ))
                } else {
                    Credential::Basic(BasicCredential::new(format!("tel:{}", msisdn).into_bytes()))
                }
            } else {
                Credential::Basic(BasicCredential::new(format!("tel:{}", msisdn).into_bytes()))
            }
        };

        let signing_identity =
            SigningIdentity::new(credential, SignaturePublicKey::from(pub_uncompressed));
        let signer = SignatureSecretKey::from(priv_raw);

        let rules = DefaultMlsRules::new().with_commit_options(
            mls_rs::mls_rules::CommitOptions::new().with_ratchet_tree_extension(true),
        );

        let client = Client::builder()
            .identity_provider(GsmaIdentityProvider)
            .crypto_provider(RustCryptoProvider::default())
            .mls_rules(rules)
            .key_package_repo(self.storage.clone())
            .group_state_storage(self.storage.clone())
            .signing_identity(signing_identity, signer, GSMA_MLS_CIPHERSUITE)
            .build();
        Ok(client)
    }

    /// Generates `count` standard RFC 9420 `KeyPackage` messages plus 1 `last_resort` KeyPackage
    /// (carrying RFC 9420 `LastResortExt`), ready for `KeyDelivery/UploadKeyPackages`.
    pub fn generate_key_packages(&self, msisdn: &str, count: usize) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
        let client = self.build_client(msisdn)?;
        let mut kps = Vec::with_capacity(count);
        for _ in 0..count {
            let msg = client
                .generate_key_package_message(ExtensionList::default(), ExtensionList::default(), None)
                .map_err(|e| anyhow!("MLS KeyPackage generation failed: {}", e))?;
            kps.push(
                msg.to_bytes()
                    .map_err(|e| anyhow!("MLS KeyPackage encode failed: {}", e))?,
            );
        }
        // RFC 9420 §17.3: last_resort extension type = 0x000A
        let mut lr_exts = ExtensionList::new();
        lr_exts.set(Extension::new(ExtensionType::from(0x000A), Vec::new()));
        let lr_msg = client
            .generate_key_package_message(lr_exts, ExtensionList::default(), None)
            .map_err(|e| anyhow!("MLS last-resort KeyPackage failed: {}", e))?;
        let lr_bytes = lr_msg
            .to_bytes()
            .map_err(|e| anyhow!("MLS last-resort encode failed: {}", e))?;
        Ok((kps, lr_bytes))
    }

    /// Creates a new RFC 9420 MLS group for `conv_key`, adds all peer `KeyPackage`s, commits,
    /// persists state, and returns `(group_id, commit_bytes, welcome_bytes)`.
    pub fn create_group_with_peers(
        &self,
        msisdn: &str,
        conv_key: &str,
        peer_kp_bytes: &[Vec<u8>],
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        if peer_kp_bytes.is_empty() {
            bail!("cannot create MLS group with zero peer KeyPackages");
        }
        let client = self.build_client(msisdn)?;
        let mut group = client
            .create_group(ExtensionList::default(), ExtensionList::default(), None)
            .map_err(|e| anyhow!("MLS create_group failed: {}", e))?;

        let mut builder = group.commit_builder();
        for raw_kp in peer_kp_bytes {
            let kp_msg = MlsMessage::from_bytes(raw_kp)
                .map_err(|e| anyhow!("invalid peer MLS KeyPackage bytes: {}", e))?;
            builder = builder
                .add_member(kp_msg)
                .map_err(|e| anyhow!("MLS add_member failed: {}", e))?;
        }
        let commit_out = builder
            .build()
            .map_err(|e| anyhow!("MLS commit build failed: {}", e))?;
        group
            .apply_pending_commit()
            .map_err(|e| anyhow!("MLS apply_pending_commit failed: {}", e))?;
        let group_id = group.group_id().to_vec();
        group
            .write_to_storage()
            .map_err(|e| anyhow!("MLS write_to_storage failed: {}", e))?;

        let commit_bytes = commit_out
            .commit_message
            .to_bytes()
            .map_err(|e| anyhow!("MLS commit encode failed: {}", e))?;
        let welcome_bytes = commit_out
            .welcome_messages
            .first()
            .ok_or_else(|| anyhow!("MLS commit produced no Welcome message"))?
            .to_bytes()
            .map_err(|e| anyhow!("MLS welcome encode failed: {}", e))?;

        let b64 = base64::engine::general_purpose::STANDARD;
        if let Ok(mut st) = self.storage.state.lock() {
            st.conv_to_group_id
                .insert(conv_key.to_string(), b64.encode(&group_id));
        }
        Ok((group_id, commit_bytes, welcome_bytes))
    }

    /// Encrypts `plaintext` (RFC 3862 CPIM bytes) into an RFC 9420 `MlsMessage` (`PrivateMessage`)
    /// for an existing MLS conversation `conv_key`.
    pub fn encrypt_application_message(
        &self,
        msisdn: &str,
        conv_key: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let group_id = self
            .group_id_for_conv(conv_key)
            .ok_or_else(|| anyhow!("no MLS group for conversation"))?;
        let client = self.build_client(msisdn)?;
        let mut group = client
            .load_group(&group_id)
            .map_err(|e| anyhow!("MLS load_group failed: {}", e))?;
        let msg = group
            .encrypt_application_message(plaintext, Vec::new())
            .map_err(|e| anyhow!("MLS encrypt_application_message failed: {}", e))?;
        group
            .write_to_storage()
            .map_err(|e| anyhow!("MLS write_to_storage failed: {}", e))?;
        msg.to_bytes()
            .map_err(|e| anyhow!("MLS PrivateMessage encode failed: {}", e))
    }

    /// Processes any incoming `message/mls` RFC 9420 frame (`Welcome`, `Commit`, `Proposal`,
    /// or `ApplicationMessage`) and updates persisted group state.
    pub fn process_incoming_mls(
        &self,
        msisdn: &str,
        conv_key: &str,
        mls_bytes: &[u8],
    ) -> Result<MlsIncomingResult> {
        let msg = MlsMessage::from_bytes(mls_bytes)
            .map_err(|e| anyhow!("failed to decode RFC 9420 MlsMessage: {}", e))?;
        let client = self.build_client(msisdn)?;

        // 1. If this is a Welcome message, join the MLS group!
        if msg.wire_format() == WireFormat::Welcome {
            let (mut group, _info) = client
                .join_group(None, &msg, None)
                .map_err(|e| anyhow!("MLS join_group from Welcome failed: {}", e))?;
            let group_id = group.group_id().to_vec();
            group
                .write_to_storage()
                .map_err(|e| anyhow!("MLS write_to_storage after join failed: {}", e))?;
            let b64 = base64::engine::general_purpose::STANDARD;
            if let Ok(mut st) = self.storage.state.lock() {
                st.conv_to_group_id
                    .insert(conv_key.to_string(), b64.encode(&group_id));
            }
            return Ok(MlsIncomingResult::Joined { group_id });
        }

        // 2. Otherwise determine group_id from message wire header or conv_key mapping
        let group_id = msg
            .group_id()
            .map(|g| g.to_vec())
            .or_else(|| self.group_id_for_conv(conv_key))
            .ok_or_else(|| anyhow!("unknown MLS group_id for incoming message"))?;

        let mut group = client
            .load_group(&group_id)
            .map_err(|e| anyhow!("MLS load_group failed: {}", e))?;
        let received = group
            .process_incoming_message(msg)
            .map_err(|e| anyhow!("MLS process_incoming_message failed: {}", e))?;
        group
            .write_to_storage()
            .map_err(|e| anyhow!("MLS write_to_storage failed: {}", e))?;

        let b64 = base64::engine::general_purpose::STANDARD;
        if let Ok(mut st) = self.storage.state.lock() {
            st.conv_to_group_id
                .insert(conv_key.to_string(), b64.encode(&group_id));
        }

        match received {
            ReceivedMessage::ApplicationMessage(app) => Ok(MlsIncomingResult::ApplicationData {
                group_id,
                plaintext: app.data().to_vec(),
            }),
            _ => Ok(MlsIncomingResult::ControlProcessed { group_id }),
        }
    }

    fn group_id_for_conv(&self, conv_key: &str) -> Option<Vec<u8>> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let st = self.storage.state.lock().ok()?;
        let val = st.conv_to_group_id.get(conv_key)?;
        b64.decode(val.trim()).ok()
    }
}

// -----------------------------------------------------------------------------
// GSMA UP 3.0 MLS Encrypted File Transfer (`message/mls-ft`) AES-128-GCM helpers

/// Encrypts a file blob with AES-128-GCM (tag appended) for GSMA UP 3.0 `message/mls-ft`.
/// Returns `(ciphertext_with_16b_tag, key_16b, nonce_12b, sha256_digest)`.
pub fn encrypt_mls_media(plaintext: &[u8]) -> Result<(Vec<u8>, [u8; 16], [u8; 12], [u8; 32])> {
    let mut key = [0u8; 16];
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut key);
    rand::thread_rng().fill_bytes(&mut nonce);
    let mut tag = [0u8; 16];
    let mut ct = encrypt_aead(Cipher::aes_128_gcm(), &key, Some(&nonce), &[], plaintext, &mut tag)
        .context("AES-128-GCM MLS media encrypt failed")?;
    ct.extend_from_slice(&tag);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&Sha256::digest(&ct));
    Ok((ct, key, nonce, digest))
}

/// Decrypts an AES-128-GCM `message/mls-ft` blob (16B GCM tag appended) and verifies SHA-256 digest.
pub fn decrypt_mls_media(
    ciphertext_with_tag: &[u8],
    key: &[u8],
    nonce: &[u8],
    expected_digest: &[u8],
) -> Result<Vec<u8>> {
    if ciphertext_with_tag.len() < 16 {
        bail!("MLS encrypted media too short for GCM tag");
    }
    if !expected_digest.is_empty() {
        let actual = Sha256::digest(ciphertext_with_tag);
        if actual.as_slice().ct_eq(expected_digest).unwrap_u8() != 1 {
            bail!("MLS media SHA-256 digest mismatch");
        }
    }
    let split = ciphertext_with_tag.len() - 16;
    let ct = &ciphertext_with_tag[..split];
    let tag = &ciphertext_with_tag[split..];
    let cipher = match key.len() {
        16 => Cipher::aes_128_gcm(),
        32 => Cipher::aes_256_gcm(),
        n => bail!("unsupported MLS media AES-GCM key length {}", n),
    };
    decrypt_aead(cipher, key, Some(nonce), &[], ct, tag)
        .context("AES-GCM MLS media decrypt/auth failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rcs::cpim;

    #[test]
    fn rfc9420_p256_mls_end_to_end_and_persistence() {
        let tmp_a = std::env::temp_dir().join(format!("mls-test-a-{}", uuid::Uuid::new_v4()));
        let tmp_b = std::env::temp_dir().join(format!("mls-test-b-{}", uuid::Uuid::new_v4()));

        let alice = MlsEngine::load(&tmp_a).unwrap();
        let bob = MlsEngine::load(&tmp_b).unwrap();

        // 1. Bob generates RFC 9420 P256_AES128 KeyPackages + last-resort KP
        let (bob_kps, bob_lr) = bob.generate_key_packages("+15550100002", 2).unwrap();
        assert_eq!(bob_kps.len(), 2);
        assert!(!bob_lr.is_empty());
        bob.save(&tmp_b).unwrap();

        // 2. Alice creates MLS group with Bob's KeyPackage -> Commit + Welcome
        let (gid, commit, welcome) = alice
            .create_group_with_peers("+15550100001", "+15550100002", &[bob_kps[0].clone()])
            .unwrap();
        assert!(!gid.is_empty());
        assert!(!commit.is_empty());
        assert!(!welcome.is_empty());
        alice.save(&tmp_a).unwrap();

        // 3. Reload Bob from disk (verifies KeyPackage secret persistence!) and join via Welcome
        let bob_reloaded = MlsEngine::load(&tmp_b).unwrap();
        match bob_reloaded
            .process_incoming_mls("+15550100002", "+15550100001", &welcome)
            .unwrap()
        {
            MlsIncomingResult::Joined { group_id } => assert_eq!(group_id, gid),
            other => panic!("expected Joined, got {:?}", other),
        }
        bob_reloaded.save(&tmp_b).unwrap();

        // 4. Reload Alice from disk and encrypt a CPIM text message into RFC 9420 message/mls
        let alice_reloaded = MlsEngine::load(&tmp_a).unwrap();
        let cpim_msg = cpim::wrap_cpim_bytes(
            "tel:+15550100001",
            "tel:+15550100002",
            "mls-msg-1",
            "2026-12-13T09:00:00Z",
            &cpim::build_text_message("Hello iPhone via RFC 9420 MLS!", None),
        );
        let wire_mls = alice_reloaded
            .encrypt_application_message("+15550100001", "+15550100002", &cpim_msg)
            .unwrap();

        // 5. Bob decrypts Alice's message/mls and unwraps CPIM!
        match bob_reloaded
            .process_incoming_mls("+15550100002", "+15550100001", &wire_mls)
            .unwrap()
        {
            MlsIncomingResult::ApplicationData { plaintext, .. } => {
                let tm = cpim::unwrap_cpim_bytes(&plaintext).unwrap();
                assert_eq!(
                    cpim::decode_tachygram_message(&tm),
                    cpim::DecodedRcsContent::Text {
                        text: "Hello iPhone via RFC 9420 MLS!".into(),
                        reply_to: None,
                    }
                );
            }
            other => panic!("expected ApplicationData, got {:?}", other),
        }

        // 6. Bob replies back to Alice via MLS!
        let reply_wire = bob_reloaded
            .encrypt_application_message("+15550100002", "+15550100001", b"Reply from Bob!")
            .unwrap();
        match alice_reloaded
            .process_incoming_mls("+15550100001", "+15550100002", &reply_wire)
            .unwrap()
        {
            MlsIncomingResult::ApplicationData { plaintext, .. } => {
                assert_eq!(plaintext, b"Reply from Bob!");
            }
            other => panic!("expected ApplicationData, got {:?}", other),
        }

        let _ = std::fs::remove_dir_all(&tmp_a);
        let _ = std::fs::remove_dir_all(&tmp_b);
    }

    #[test]
    fn mls_media_aes_gcm_roundtrip_and_tamper_check() {
        let orig = b"secret photo encrypted with GSMA UP 3.0 MLS-FT";
        let (ct, key, nonce, digest) = encrypt_mls_media(orig).unwrap();
        assert_ne!(&ct[..orig.len()], orig);
        let pt = decrypt_mls_media(&ct, &key, &nonce, &digest).unwrap();
        assert_eq!(pt, orig);

        let mut bad = ct.clone();
        bad[0] ^= 0x01;
        assert!(decrypt_mls_media(&bad, &key, &nonce, &digest).is_err());
    }

    #[test]
    fn kds_create_cert_req_builds_with_p256_signatures() {
        let tmp = std::env::temp_dir().join(format!("mls-kds-test-{}", uuid::Uuid::new_v4()));
        let engine = MlsEngine::load(&tmp).unwrap();
        let req = engine
            .build_kds_create_cert_req(
                b"dummy-tachyon-token",
                "+15550100001",
                b"dummy-acs-proof",
                1_800_000_000,
                1_797_000_000,
            )
            .unwrap();
        assert!(req.len() > 200);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
