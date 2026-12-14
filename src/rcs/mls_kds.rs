//! Google Key Delivery Service (KDS) & MLS Delivery Service wire codec and RPC client.
//!
//! Matches GSMA RCS Universal Profile 3.0 / Google Messages 2026 (`messages.android_20261203_04_RC03`):
//! - KDS host: `prod-rcs-us-keydelivery-pa.googleapis.com:443`
//!   - `/google.internal.communications.mls.KdsCertificate/CreateCertificate` (`Lhjit` -> `Lhjiv`)
//!   - `/google.internal.communications.mls.KeyDelivery/UploadKeyPackages` (`Lhjjn` -> `Lhjjp`)
//!   - `/google.internal.communications.mls.KeyDelivery/ClaimKeyPackages` (`Lhjip` -> `Lhjir`)
//! - MLS Delivery Service host: `instantmessaging-pa-jms-us.googleapis.com:443`
//!   - `/google.internal.communications.instantmessaging.v1.Mls/CreateMlsConversation` (`Lhige` -> `Lhigg`)
//!   - `/google.internal.communications.instantmessaging.v1.Mls/ApplyMlsControlMessage` (`Lhifs` -> `Lhifu`)
//!   - `/google.internal.communications.instantmessaging.v1.Mls/GetMlsGroupInfo` (`Lhigm` -> `Lhigo`)

use crate::rcs::grpc::grpc_unary;
use crate::rcs::wire::{
    write_request_header, ProtoReader, ProtoWriter, TachyonId, WireVal,
};
use anyhow::{bail, Result};

pub const PATH_KDS_CREATE_CERT: &str =
    "/google.internal.communications.mls.KdsCertificate/CreateCertificate";
pub const PATH_KDS_UPLOAD_KP: &str =
    "/google.internal.communications.mls.KeyDelivery/UploadKeyPackages";
pub const PATH_KDS_CLAIM_KP: &str =
    "/google.internal.communications.mls.KeyDelivery/ClaimKeyPackages";

pub const PATH_MLS_CREATE_CONV: &str =
    "/google.internal.communications.instantmessaging.v1.Mls/CreateMlsConversation";
pub const PATH_MLS_APPLY_CTRL: &str =
    "/google.internal.communications.instantmessaging.v1.Mls/ApplyMlsControlMessage";
pub const PATH_MLS_GET_GROUP_INFO: &str =
    "/google.internal.communications.instantmessaging.v1.Mls/GetMlsGroupInfo";

/// GSMA UP 3.0 ciphersuite ID in Google KDS protos (`Lgtpj.c` = `CIPHER_SUITE_P256_AES128`).
pub const KDS_CIPHER_SUITE_P256_AES128: u64 = 2;
/// ECDSA P-256 signature algorithm ID in KDS `PublicKey` (`Lhjjh.f1 = 3`).
pub const KDS_PUBKEY_ALG_ECDSA_P256: u64 = 3;
/// Google vendor ID in GSMA RCC.71 `TbsParticipantInfo` (`GOOGLE_VENDOR_ID = 2`).
pub const GOOGLE_VENDOR_ID: u64 = 2;

// -----------------------------------------------------------------------------
// GSMA RCC.71 TbsParticipantInfo ASN.1 DER encoder (matches `Lgzrw.c`)

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        let raw = n.to_be_bytes();
        let first_nz = raw.iter().position(|&b| b != 0).unwrap_or(raw.len() - 1);
        let bytes = &raw[first_nz..];
        let mut out = Vec::with_capacity(1 + bytes.len());
        out.push(0x80 | (bytes.len() as u8));
        out.extend_from_slice(bytes);
        out
    }
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + val.len());
    out.push(tag);
    out.extend_from_slice(&der_len(val.len()));
    out.extend_from_slice(val);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for it in items {
        body.extend_from_slice(it);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for it in items {
        body.extend_from_slice(it);
    }
    der_tlv(0x31, &body)
}

fn der_int(v: u64) -> Vec<u8> {
    if v == 0 {
        return der_tlv(0x02, &[0]);
    }
    let raw = v.to_be_bytes();
    let first_nz = raw.iter().position(|&b| b != 0).unwrap_or(7);
    let mut bytes = raw[first_nz..].to_vec();
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    der_tlv(0x02, &bytes)
}

fn der_utctime(epoch_secs: u64) -> Vec<u8> {
    let z = (epoch_secs / 86400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) % 100;
    let rem = epoch_secs % 86400;
    let s = format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        year,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    );
    der_tlv(0x17, s.as_bytes())
}

/// Builds the GSMA RCC.71 / UP 3.0 `TbsParticipantInfo` ASN.1 `DERSequence` matching `Lgzrw.c`:
/// `SEQUENCE { X500Name(CN=issuer_cn), INTEGER(vendor_id), SEQUENCE{Time, Time}, SPKI, GeneralNames([6] uri) }`.
pub fn build_tbs_participant_info_der(
    tel_uri: &str,
    issuer_cn: &str,
    not_before_secs: u64,
    not_after_secs: u64,
    vendor_id: u64,
    leaf_spki_der: &[u8],
) -> Vec<u8> {
    let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]); // 2.5.4.3 commonName
    let cn_val = der_tlv(0x13, issuer_cn.as_bytes()); // PrintableString
    let atv = der_seq(&[&oid_cn, &cn_val]);
    let rdn = der_set(&[&atv]);
    let issuer = der_seq(&[&rdn]);

    let vendor = der_int(vendor_id);
    let nb = der_utctime(not_before_secs);
    let na = der_utctime(not_after_secs);
    let validity = der_seq(&[&nb, &na]);

    let uri_gn = der_tlv(0x86, tel_uri.as_bytes()); // [6] IMPLICIT IA5String uniformResourceIdentifier
    let san = der_seq(&[&uri_gn]);

    der_seq(&[&issuer, &vendor, &validity, leaf_spki_der, &san])
}

// -----------------------------------------------------------------------------
// KDS RPC encoders & decoders

pub struct CreateCertParams<'a> {
    pub auth_token: &'a [u8],
    pub msisdn: &'a str,
    pub issuer_cn: &'a str,
    pub not_before_secs: u64,
    pub not_after_secs: u64,
    pub participant_spki_der: &'a [u8],
    pub tbs_der: &'a [u8],
    pub tbs_signature_der: &'a [u8],
    pub device_spki_der: &'a [u8],
    pub auth_token_signature_der: &'a [u8],
    pub acs_signed_proof: &'a [u8],
    pub acs_expiry_secs: u64,
}

#[derive(Debug, Clone)]
pub struct CreateCertResponse {
    pub leaf_cert_der: Vec<u8>,
    pub cert_chain_der: Vec<Vec<u8>>,
}

/// Encodes `/google.internal.communications.mls.KdsCertificate/CreateCertificate` (`Lhjit`).
pub fn encode_create_certificate_req(p: &CreateCertParams<'_>) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, p.auth_token));
    // f3 = Lhjjd (TBS)
    w.message(3, |tbs| {
        tbs.message(1, |pk| {
            pk.varint(1, KDS_PUBKEY_ALG_ECDSA_P256);
            pk.bytes(2, p.participant_spki_der);
        });
        tbs.bytes(2, p.tbs_signature_der);
        tbs.message(4, |val| {
            val.message(1, |ts| ts.varint(1, p.not_before_secs));
            val.message(2, |ts| ts.varint(1, p.not_after_secs));
        });
        tbs.message(5, |subj| {
            subj.string(1, p.msisdn);
            subj.string(2, p.issuer_cn);
            subj.varint(3, GOOGLE_VENDOR_ID);
            subj.bytes(4, p.tbs_der);
        });
    });
    // f4 = Lhjjl (ProofOfPossession)
    w.message(4, |pop| {
        pop.message(3, |pk| {
            pk.varint(1, KDS_PUBKEY_ALG_ECDSA_P256);
            pk.bytes(2, p.device_spki_der);
        });
        pop.bytes(4, p.auth_token_signature_der);
    });
    // f5 = Lhjin (ACS signed proof)
    if !p.acs_signed_proof.is_empty() {
        w.message(5, |auth| {
            auth.bytes(1, p.acs_signed_proof);
            auth.varint(2, p.acs_expiry_secs);
        });
    }
    w.into_bytes()
}

pub fn decode_create_certificate_resp(data: &[u8]) -> Result<CreateCertResponse> {
    // Lhjiv: f1=ResponseHeader, f3=leaf_cert_bytes, f4=repeated chain_cert_bytes
    let mut r = ProtoReader::new(data);
    let mut leaf = Vec::new();
    let mut chain = Vec::new();
    while let Some((f, v)) = r.next_field()? {
        match (f, v) {
            (3, WireVal::Bytes(b)) => leaf = b.to_vec(),
            (4, WireVal::Bytes(b)) => chain.push(b.to_vec()),
            _ => {}
        }
    }
    if leaf.is_empty() && chain.is_empty() {
        bail!("KDS CreateCertificate response contained no certificates");
    }
    Ok(CreateCertResponse {
        leaf_cert_der: leaf,
        cert_chain_der: chain,
    })
}

/// Encodes `/google.internal.communications.mls.KeyDelivery/UploadKeyPackages` (`Lhjjn`).
pub fn encode_upload_key_packages_req(
    auth_token: &[u8],
    key_packages: &[Vec<u8>],
    last_resort_kp: Option<&[u8]>,
) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    for kp in key_packages {
        w.message(2, |entry| entry.bytes(1, kp));
    }
    if let Some(lr) = last_resort_kp {
        w.message(3, |entry| entry.bytes(1, lr));
    }
    w.into_bytes()
}

/// Encodes `/google.internal.communications.mls.KeyDelivery/ClaimKeyPackages` (`Lhjip`).
pub fn encode_claim_key_packages_req(
    auth_token: &[u8],
    peers_e164: &[&str],
    count_per_peer: u32,
) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    w.varint(3, KDS_CIPHER_SUITE_P256_AES128);
    w.varint(4, 1); // purpose = 1 (standard MLS messaging)
    for phone in peers_e164 {
        w.message(5, |u| {
            u.message(1, |tid| TachyonId::phone(phone).write(tid));
            u.varint(2, count_per_peer as u64);
        });
    }
    w.into_bytes()
}

#[derive(Debug, Clone)]
pub struct ClaimedPeerKeyPackages {
    pub phone: String,
    pub key_packages: Vec<Vec<u8>>,
}

/// Decodes `/google.internal.communications.mls.KeyDelivery/ClaimKeyPackages` response (`Lhjir`).
pub fn decode_claim_key_packages_resp(data: &[u8]) -> Result<Vec<ClaimedPeerKeyPackages>> {
    let mut r = ProtoReader::new(data);
    let mut out = Vec::new();
    while let Some((f, v)) = r.next_field()? {
        if f == 2 {
            if let WireVal::Bytes(entry) = v {
                let mut er = ProtoReader::new(entry);
                let mut phone = String::new();
                let mut kps = Vec::new();
                while let Some((ef, ev)) = er.next_field()? {
                    match (ef, ev) {
                        (1, WireVal::Bytes(tid)) => phone = TachyonId::parse(tid)?.id,
                        (2, WireVal::Bytes(kp_wrap)) => {
                            let mut kr = ProtoReader::new(kp_wrap);
                            while let Some((kf, kv)) = kr.next_field()? {
                                if kf == 1 {
                                    if let WireVal::Bytes(raw) = kv {
                                        if !raw.is_empty() {
                                            kps.push(raw.to_vec());
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if !phone.is_empty() && !kps.is_empty() {
                    out.push(ClaimedPeerKeyPackages {
                        phone,
                        key_packages: kps,
                    });
                }
            }
        }
    }
    Ok(out)
}

// -----------------------------------------------------------------------------
// MLS Delivery Service RPC encoders (on instantmessaging-pa-jms-us.googleapis.com:443)

/// Encodes `Mls/CreateMlsConversation` (`Lhige`).
pub fn encode_create_mls_conversation_req(
    auth_token: &[u8],
    dest: &TachyonId,
    msg_id: &str,
    mls_commit_bytes: &[u8],
    era_group_info: Option<&[u8]>,
) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    w.message(3, |d| dest.write(d));
    w.message(6, |ctrl| {
        ctrl.string(1, msg_id);
        ctrl.message(2, |body| {
            body.bytes(1, mls_commit_bytes);
        });
        if let Some(gi) = era_group_info {
            ctrl.bytes(3, gi);
        }
    });
    w.into_bytes()
}

/// Encodes `Mls/ApplyMlsControlMessage` (`Lhifs`).
#[allow(dead_code)]
pub fn encode_apply_mls_control_req(
    auth_token: &[u8],
    dest: &TachyonId,
    msg_id: &str,
    mls_control_bytes: &[u8],
) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    w.message(2, |d| dest.write(d));
    w.message(3, |ctrl| {
        ctrl.string(1, msg_id);
        ctrl.message(2, |body| {
            body.bytes(1, mls_control_bytes);
        });
    });
    w.into_bytes()
}

/// Encodes `Mls/GetMlsGroupInfo` (`Lhigm`).
#[allow(dead_code)]
pub fn encode_get_mls_group_info_req(
    auth_token: &[u8],
    dest: &TachyonId,
    epoch: u32,
    era_id: u64,
    group_id: &[u8],
) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    w.message(2, |d| dest.write(d));
    w.message(3, |era| {
        era.varint(1, epoch as u64);
        era.varint(2, era_id);
        era.bytes(3, group_id);
    });
    w.into_bytes()
}

// -----------------------------------------------------------------------------
// Live async RPC callers (all host-validated to *.googleapis.com via grpc_unary)

pub async fn kds_create_certificate(
    kds_host: &str,
    kds_port: u16,
    params: &CreateCertParams<'_>,
) -> Result<CreateCertResponse> {
    let req = encode_create_certificate_req(params);
    let resp = grpc_unary(kds_host, kds_port, PATH_KDS_CREATE_CERT, &req).await?;
    decode_create_certificate_resp(&resp)
}

pub async fn kds_upload_key_packages(
    kds_host: &str,
    kds_port: u16,
    auth_token: &[u8],
    key_packages: &[Vec<u8>],
    last_resort_kp: Option<&[u8]>,
) -> Result<()> {
    let req = encode_upload_key_packages_req(auth_token, key_packages, last_resort_kp);
    let _ = grpc_unary(kds_host, kds_port, PATH_KDS_UPLOAD_KP, &req).await?;
    Ok(())
}

pub async fn kds_claim_key_packages(
    kds_host: &str,
    kds_port: u16,
    auth_token: &[u8],
    peers_e164: &[&str],
    count_per_peer: u32,
) -> Result<Vec<ClaimedPeerKeyPackages>> {
    let req = encode_claim_key_packages_req(auth_token, peers_e164, count_per_peer);
    let resp = grpc_unary(kds_host, kds_port, PATH_KDS_CLAIM_KP, &req).await?;
    decode_claim_key_packages_resp(&resp)
}

pub async fn mls_create_conversation(
    tachyon_host: &str,
    tachyon_port: u16,
    auth_token: &[u8],
    dest: &TachyonId,
    msg_id: &str,
    mls_commit_bytes: &[u8],
) -> Result<Vec<u8>> {
    let req = encode_create_mls_conversation_req(auth_token, dest, msg_id, mls_commit_bytes, None);
    grpc_unary(tachyon_host, tachyon_port, PATH_MLS_CREATE_CONV, &req).await
}

#[allow(dead_code)]
pub async fn mls_apply_control_message(
    tachyon_host: &str,
    tachyon_port: u16,
    auth_token: &[u8],
    dest: &TachyonId,
    msg_id: &str,
    mls_control_bytes: &[u8],
) -> Result<Vec<u8>> {
    let req = encode_apply_mls_control_req(auth_token, dest, msg_id, mls_control_bytes);
    grpc_unary(tachyon_host, tachyon_port, PATH_MLS_APPLY_CTRL, &req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tbs_participant_info_der_is_valid_sequence() {
        let dummy_spki = &[0x30, 0x05, 0x05, 0x00, 0x03, 0x01, 0x00];
        let der = build_tbs_participant_info_der(
            "tel:+15550100001",
            "Google",
            1_700_000_000,
            1_702_592_000,
            GOOGLE_VENDOR_ID,
            dummy_spki,
        );
        assert_eq!(der[0], 0x30); // ASN.1 SEQUENCE
        assert!(der.windows(16).any(|w| w == b"tel:+15550100001"));
        assert!(der.windows(6).any(|w| w == b"Google"));
    }

    #[test]
    fn claim_key_packages_decode_roundtrip() {
        let mut resp = ProtoWriter::new();
        resp.message(2, |entry| {
            entry.message(1, |tid| TachyonId::phone("+15550100002").write(tid));
            entry.message(2, |kp| kp.bytes(1, b"fake-kp-bytes-1"));
            entry.message(2, |kp| kp.bytes(1, b"fake-kp-bytes-2"));
        });
        let parsed = decode_claim_key_packages_resp(&resp.into_bytes()).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].phone, "+15550100002");
        assert_eq!(parsed[0].key_packages.len(), 2);
        assert_eq!(parsed[0].key_packages[0], b"fake-kp-bytes-1");
    }
}
