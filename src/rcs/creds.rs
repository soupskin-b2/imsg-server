//! Persistent Google RCS (Tachygram) credentials store and XML/JSON importer.
//!
//! Stores `<rcs_dir>/credentials.json` with mode 0600 on Unix.
//! Supports importing directly from Google Messages' `provisioning_engine_state_cache_*.xml`
//! (or `bugle.xml`) and live updates pushed from the paired phone via `BODY_RCS_CREDS`.

use crate::config::restrict_permissions;
use crate::rcs::wire::decode_auth_token_payload;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RcsCredentials {
    /// Provisioned E.164 phone number, e.g. `+15550100001`.
    pub msisdn: String,
    /// Tachygram gRPC endpoint `host:port`, e.g. `instantmessaging-pa-jms-us.googleapis.com:443`.
    pub tachyon_url: String,
    /// Copper HTTP File Transfer base URL, e.g. `https://rcs-copper-optimized-us.googleapis.com`.
    pub ft_url: String,
    /// Raw decoded bytes (standard base64 here) of the 4-day `mTachyonAuthToken` payload.
    pub prov_auth_token_b64: String,
    /// Optional 2-hour phone registration token (standard base64).
    #[serde(default)]
    pub phone_auth_token_b64: Option<String>,
    /// Expiry of `phone_auth_token_b64` in epoch ms.
    #[serde(default)]
    pub phone_token_expires_ms: u64,
    /// Expiry of the provisioned Jibe config (`mLastUpdateSecs + mValiditySecs`) in epoch ms.
    pub valid_until_ms: u64,
    /// Last provisioning config update timestamp in epoch seconds (for deduplicating syncs).
    #[serde(default)]
    pub last_update_secs: u64,
    /// Optional phone registration UUID (from `bugle_db` settings `key='2'`).
    #[serde(default)]
    pub reg_id: Option<String>,
    /// Optional Curve25519 identity keys (base64) for future E2EE / refresh.
    #[serde(default)]
    pub pub_key_b64: Option<String>,
    #[serde(default)]
    pub priv_key_b64: Option<String>,
    /// Optional GSMA UP 3.0 / Google KDS endpoint (`prod-rcs-us-keydelivery-pa.googleapis.com:443`).
    #[serde(default)]
    pub kds_url: Option<String>,
    /// Optional ACS-signed MLS encryption identity proof (base64, `MlsConfiguration.signedEncryptionIdentityProof`).
    #[serde(default)]
    pub mls_signed_identity_proof_b64: Option<String>,
    /// Expiry of `mls_signed_identity_proof_b64` in epoch seconds (`signedEncryptionIdentityExpirySeconds`).
    #[serde(default)]
    pub mls_signed_identity_expiry_secs: u64,
    /// Optional ACS public identity key (base64, `MlsConfiguration.acsPublicIdentityKey`).
    #[serde(default)]
    pub mls_acs_public_identity_key_b64: Option<String>,
}

impl RcsCredentials {
    pub fn file_path(rcs_dir: &Path) -> PathBuf {
        rcs_dir.join("credentials.json")
    }

    pub fn load(rcs_dir: &Path) -> Result<Option<Self>> {
        let p = Self::file_path(rcs_dir);
        if !p.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&p)
            .with_context(|| format!("failed to read {}", p.display()))?;
        let creds: Self = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse {}", p.display()))?;
        Ok(Some(creds))
    }

    pub fn save(&self, rcs_dir: &Path) -> Result<()> {
        fs::create_dir_all(rcs_dir)?;
        let p = Self::file_path(rcs_dir);
        let tmp = rcs_dir.join("credentials.json.tmp");
        let json = serde_json::to_string_pretty(self)?;
        fs::write(&tmp, json.as_bytes())?;
        restrict_permissions(&tmp);
        fs::rename(&tmp, &p)?;
        restrict_permissions(&p);
        Ok(())
    }

    pub fn delete(rcs_dir: &Path) -> Result<()> {
        let p = Self::file_path(rcs_dir);
        if p.exists() {
            fs::remove_file(&p)
                .with_context(|| format!("failed to remove {}", p.display()))?;
        }
        Ok(())
    }

    pub fn host_and_port(&self) -> Result<(String, u16)> {
        parse_host_port(&self.tachyon_url)
    }

    pub fn kds_host_and_port(&self) -> Result<(String, u16)> {
        let raw = self
            .kds_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("prod-rcs-us-keydelivery-pa.googleapis.com:443");
        let stripped = raw
            .trim()
            .strip_prefix("https://")
            .unwrap_or(raw.trim())
            .split('/')
            .next()
            .unwrap_or(raw.trim());
        parse_host_port(stripped)
    }

    /// Returns the best currently-valid Tachyon auth token bytes (prefers fresh phone token,
    /// falls back to the 4-day provisioned `mTachyonAuthToken` which works on all RPCs + Copper).
    pub fn active_auth_token(&self) -> Result<Vec<u8>> {
        let now_ms = now_epoch_ms();
        if let Some(ref pt) = self.phone_auth_token_b64 {
            if !pt.is_empty() && self.phone_token_expires_ms > now_ms + 60_000 {
                if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(pt.trim()) {
                    if !bytes.is_empty() {
                        return Ok(bytes);
                    }
                }
            }
        }
        base64::engine::general_purpose::STANDARD
            .decode(self.prov_auth_token_b64.trim())
            .context("invalid base64 in prov_auth_token_b64")
    }

    pub fn is_expired(&self) -> bool {
        self.valid_until_ms > 0 && now_epoch_ms() >= self.valid_until_ms
    }

    pub fn needs_refresh(&self) -> bool {
        const REFRESH_LEAD_MS: u64 = 24 * 3600 * 1000;
        self.valid_until_ms > 0 && now_epoch_ms().saturating_add(REFRESH_LEAD_MS) >= self.valid_until_ms
    }

    /// Parses either our serialized `RcsCredentials` JSON OR a raw Google Messages
    /// `provisioning_engine_rcs_configuration` JSON object (as pushed by the phone).
    pub fn from_json_or_rcs_config(raw: &str) -> Result<Self> {
        if let Ok(creds) = serde_json::from_str::<RcsCredentials>(raw) {
            if !creds.msisdn.is_empty() && !creds.prov_auth_token_b64.is_empty() {
                return Ok(creds);
            }
        }
        parse_rcs_config_json(raw, None)
    }

    /// Imports from Google Messages' `provisioning_engine_state_cache_*.xml` or `bugle.xml`.
    pub fn import_from_xml(xml_path: &Path) -> Result<Self> {
        let xml = fs::read_to_string(xml_path)
            .with_context(|| format!("failed to read {}", xml_path.display()))?;
        let msisdn_hint = extract_xml_string(&xml, "provisioning_engine_msisdn_key")
            .or_else(|| extract_xml_string(&xml, "rcs_msisdn"));
        let cfg_raw = extract_xml_string_prefix(&xml, "provisioning_engine_rcs_configuration")
            .ok_or_else(|| anyhow!("no provisioning_engine_rcs_configuration found in {}", xml_path.display()))?;
        let unescaped = xml_unescape(&cfg_raw);
        parse_rcs_config_json(&unescaped, msisdn_hint.as_deref())
    }
}

fn parse_rcs_config_json(json_str: &str, msisdn_hint: Option<&str>) -> Result<RcsCredentials> {
    let v: serde_json::Value = serde_json::from_str(json_str)
        .context("failed to parse RCS provisioning JSON")?;

    let msisdn = msisdn_hint
        .map(|s| s.to_string())
        .or_else(|| v.get("msisdn").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string()))
        .or_else(|| v.pointer("/mImsConfiguration/mUserName").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string()))
        .or_else(|| v.pointer("/mInstantMessageConfiguration/mFtHttpContentServerUser").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string()))
        .ok_or_else(|| anyhow!("missing msisdn in RCS configuration"))?;

    let tachyon_url = v
        .get("tachyonUrl")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("instantmessaging-pa-jms-us.googleapis.com:443")
        .to_string();

    let ft_url = v
        .pointer("/mInstantMessageConfiguration/mFtHttpContentServerUri")
        .or_else(|| v.get("ftUrl"))
        .or_else(|| v.get("mFtHttpContentServerUri"))
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("https://rcs-copper-optimized-us.googleapis.com")
        .to_string();

    let mt_b64 = v
        .get("mTachyonAuthToken")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("missing mTachyonAuthToken in RCS configuration"))?;
    let mt_raw = decode_b64_flexible(mt_b64)?;
    let tok_bytes = decode_auth_token_payload(&mt_raw)?;
    if tok_bytes.is_empty() {
        bail!("mTachyonAuthToken decoded to empty bytes");
    }

    let last_update = v.get("mLastUpdateSecs").and_then(|x| x.as_u64()).unwrap_or(0);
    let validity = v.get("mValiditySecs").and_then(|x| x.as_u64()).unwrap_or(345_600);
    let valid_until_ms = if last_update > 0 {
        last_update.saturating_add(validity).saturating_mul(1000)
    } else {
        now_epoch_ms().saturating_add(validity.saturating_mul(1000))
    };

    let mls_node = v
        .get("mMlsConfiguration")
        .or_else(|| v.get("mlsConfiguration"));
    let kds_url = mls_node
        .and_then(|m| m.get("kdsUrl").or_else(|| m.get("mKdsUrl")))
        .or_else(|| v.get("kdsUrl"))
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let mls_signed_identity_proof_b64 = mls_node
        .and_then(|m| m.get("signedEncryptionIdentityProof"))
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let mls_signed_identity_expiry_secs = mls_node
        .and_then(|m| m.get("signedEncryptionIdentityExpirySeconds"))
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let mls_acs_public_identity_key_b64 = mls_node
        .and_then(|m| m.get("acsPublicIdentityKey"))
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    Ok(RcsCredentials {
        msisdn: normalize_e164(&msisdn),
        tachyon_url,
        ft_url,
        prov_auth_token_b64: base64::engine::general_purpose::STANDARD.encode(&tok_bytes),
        phone_auth_token_b64: None,
        phone_token_expires_ms: 0,
        valid_until_ms,
        last_update_secs: last_update,
        reg_id: None,
        pub_key_b64: None,
        priv_key_b64: None,
        kds_url,
        mls_signed_identity_proof_b64,
        mls_signed_identity_expiry_secs,
        mls_acs_public_identity_key_b64,
    })
}

fn parse_host_port(raw: &str) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        let port: u16 = p
            .parse()
            .with_context(|| format!("bad port in '{}'", trimmed))?;
        return Ok((h.to_string(), port));
    }
    Ok((trimmed.to_string(), 443))
}

pub fn normalize_e164(raw: &str) -> String {
    let s = raw.trim();
    let s = s.strip_prefix("tel:").unwrap_or(s);
    let s = s.strip_prefix("TEL:").unwrap_or(s);
    if s.starts_with('+') {
        let mut out = String::from("+");
        for c in s[1..].chars() {
            if c.is_ascii_digit() {
                out.push(c);
            }
        }
        return out;
    }
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() == 10 {
        format!("+1{}", digits)
    } else if digits.len() == 11 && digits.starts_with('1') {
        format!("+{}", digits)
    } else if !digits.is_empty() {
        format!("+{}", digits)
    } else {
        s.to_string()
    }
}

fn decode_b64_flexible(s: &str) -> Result<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if let Ok(b) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&clean) {
        return Ok(b);
    }
    if let Ok(b) = base64::engine::general_purpose::URL_SAFE.decode(&clean) {
        return Ok(b);
    }
    if let Ok(b) = base64::engine::general_purpose::STANDARD_NO_PAD.decode(&clean) {
        return Ok(b);
    }
    base64::engine::general_purpose::STANDARD
        .decode(&clean)
        .context("failed to base64-decode mTachyonAuthToken")
}

fn extract_xml_string(xml: &str, name: &str) -> Option<String> {
    let needle = format!("<string name=\"{}\">", name);
    let start = xml.find(&needle)? + needle.len();
    let end = xml[start..].find("</string>")?;
    Some(xml[start..start + end].trim().to_string())
}

fn extract_xml_string_prefix(xml: &str, prefix: &str) -> Option<String> {
    let needle = format!("<string name=\"{}", prefix);
    let idx = xml.find(&needle)?;
    let gt = xml[idx..].find('>')? + idx + 1;
    let end = xml[gt..].find("</string>")?;
    Some(xml[gt..gt + end].trim().to_string())
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&apos;", "'")
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_scrubbed_https_json_with_mls_and_delete() {
        // Synthetic protobuf-wrapped auth token: field 1 (len-delimited) = b"test_tachyon_tok"
        let mut proto = vec![0x0a, 16];
        proto.extend_from_slice(b"test_tachyon_tok");
        let mt_b64 = base64::engine::general_purpose::STANDARD.encode(&proto);
        let json = format!(
            r#"{{
                "msisdn": "+15550100001",
                "tachyonUrl": "instantmessaging-pa-jms-us.googleapis.com:443",
                "mTachyonAuthToken": "{}",
                "mLastUpdateSecs": 2000000000,
                "mValiditySecs": 345600,
                "mInstantMessageConfiguration": {{
                    "mFtHttpContentServerUri": "https://rcs-copper-optimized-us.googleapis.com",
                    "mFtHttpContentServerUser": "+15550100001"
                }},
                "mMlsConfiguration": {{
                    "kdsUrl": "prod-rcs-us-keydelivery-pa.googleapis.com:443"
                }}
            }}"#,
            mt_b64
        );
        let creds = RcsCredentials::from_json_or_rcs_config(&json).expect("parse scrubbed json");
        assert_eq!(creds.msisdn, "+15550100001");
        assert_eq!(creds.kds_url.as_deref(), Some("prod-rcs-us-keydelivery-pa.googleapis.com:443"));
        assert_eq!(creds.active_auth_token().unwrap(), b"test_tachyon_tok");

        let dir = std::env::temp_dir().join(format!("rcs-creds-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        creds.save(&dir).unwrap();
        assert!(RcsCredentials::load(&dir).unwrap().is_some());
        RcsCredentials::delete(&dir).unwrap();
        assert!(RcsCredentials::load(&dir).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
