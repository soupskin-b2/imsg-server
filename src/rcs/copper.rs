//! Copper HTTP File Transfer client (`https://rcs-copper-optimized-us.googleapis.com`)
//! using Google Scotty resumable uploads (`Authorization: Bearer <base64(token)>`, `Upload-Type: TG`)
//! and GSMA `application/vnd.gsma.rcs-ft-http+xml` metadata.
//!
//! Privacy protections:
//! - Losslessly strips EXIF/GPS/XMP/IPTC/comment metadata from outgoing JPEGs & PNGs.
//! - Sanitizes outgoing filenames so local paths, timestamps, or device names are never sent.
//! - Restricts `Authorization: Bearer` tokens strictly to `*.googleapis.com` HTTPS hosts.

use crate::rcs::privacy;
use crate::rcs::wire::{ProtoReader, ProtoWriter, WireVal};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use std::path::Path;
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct UploadedFileInfo {
    pub file_name: String,
    pub file_size: u64,
    pub mime_type: String,
    pub download_url: String,
    pub valid_until_secs: u64,
    pub thumbnail: Option<UploadedThumbInfo>,
}

#[derive(Debug, Clone)]
pub struct UploadedThumbInfo {
    pub file_size: u64,
    pub mime_type: String,
    pub download_url: String,
    pub valid_until_secs: u64,
}

#[derive(Debug, Clone)]
pub struct ParsedFtInfo {
    pub file_name: String,
    pub file_size: u64,
    pub mime_type: String,
    pub download_url: String,
    /// Optional E2EE media encryption key (Scytale/MLS).
    pub encryption_key: Option<Vec<u8>>,
    /// Optional SHA-256 digest of encrypted blob.
    pub encryption_digest: Option<Vec<u8>>,
    /// Optional base64-encoded `<encrypted-data>` Scytale metadata block.
    pub encrypted_data_b64: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct UploadPrivacy {
    pub strip_metadata: bool,
    pub sanitize_filename: bool,
}

impl Default for UploadPrivacy {
    fn default() -> Self {
        Self {
            strip_metadata: true,
            sanitize_filename: true,
        }
    }
}

fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(180))
        .connect_timeout(Duration::from_secs(20))
        .user_agent("RCS-FT/1.0")
        .build()
        .context("failed to build HTTP client for Copper FT")
}

/// Uploads a local file (and optional thumbnail bytes) to Google's Copper HTTP FT server
/// via Scotty resumable upload, applying metadata stripping & filename sanitization.
pub async fn upload_file(
    ft_url: &str,
    auth_token: &[u8],
    path: &Path,
    file_name: &str,
    mime_type: &str,
    thumb_jpeg: Option<&[u8]>,
    priv_opts: UploadPrivacy,
) -> Result<UploadedFileInfo> {
    if !privacy::is_google_https_url(ft_url) {
        bail!("refusing to send Google RCS auth token to non-Google FT URL: {}", ft_url);
    }
    let raw_data = tokio::fs::read(path)
        .await
        .with_context(|| format!("failed to read upload file {}", path.display()))?;
    let data = if priv_opts.strip_metadata {
        privacy::strip_image_metadata(&raw_data, mime_type)
    } else {
        raw_data
    };
    let wire_name = if priv_opts.sanitize_filename {
        privacy::sanitize_upload_filename(file_name, mime_type)
    } else {
        file_name.to_string()
    };

    let client = http_client()?;
    let auth_hdr = format!(
        "Bearer {}",
        base64::engine::general_purpose::STANDARD.encode(auth_token)
    );
    let file_id = Uuid::new_v4().to_string();

    // Optional step 0: upload EXIF-stripped thumbnail (Ldccp field 2 = 1 THUMBNAIL)
    let mut thumb_handle: Option<String> = None;
    if let Some(tb) = thumb_jpeg {
        let clean_tb = if priv_opts.strip_metadata {
            privacy::strip_image_metadata(tb, "image/jpeg")
        } else {
            tb.to_vec()
        };
        if !clean_tb.is_empty() {
            let mut tmeta = ProtoWriter::new();
            tmeta.varint(2, 1); // THUMBNAIL
            tmeta.string(4, &file_id);
            if let Ok(resp_pb) = scotty_upload(
                &client,
                ft_url,
                &auth_hdr,
                &tmeta.into_bytes(),
                "thumbnail.jpg",
                "image/jpeg",
                clean_tb,
            )
            .await
            {
                thumb_handle = parse_thumb_handle(&resp_pb);
            }
        }
    }

    // Ldccp metadata protobuf: field 2 = 2 (FILE), field 3 = optional thumbnail handle, field 4 = file_id
    let mut meta = ProtoWriter::new();
    meta.varint(2, 2);
    if let Some(ref th) = thumb_handle {
        meta.string(3, th);
    }
    meta.string(4, &file_id);

    let resp_bytes = scotty_upload(
        &client,
        ft_url,
        &auth_hdr,
        &meta.into_bytes(),
        &wire_name,
        mime_type,
        data.clone(),
    )
    .await?;
    parse_copper_upload_resp(&resp_bytes, &wire_name, data.len() as u64, mime_type)
}

/// Uploads pre-encrypted raw bytes to Copper HTTP FT (used for Scytale & MLS encrypted attachments).
/// Because the payload is already ciphertext, metadata stripping is skipped and a generic filename
/// (`file.bin`) + `application/octet-stream` content-type are sent on the wire for maximum privacy.
pub async fn upload_encrypted_bytes(
    ft_url: &str,
    auth_token: &[u8],
    ciphertext: Vec<u8>,
    thumb_ciphertext: Option<Vec<u8>>,
) -> Result<UploadedFileInfo> {
    if !privacy::is_google_https_url(ft_url) {
        bail!("refusing to send Google RCS auth token to non-Google FT URL: {}", ft_url);
    }
    let client = http_client()?;
    let auth_hdr = format!(
        "Bearer {}",
        base64::engine::general_purpose::STANDARD.encode(auth_token)
    );
    let file_id = Uuid::new_v4().to_string();

    let mut thumb_handle: Option<String> = None;
    if let Some(tb) = thumb_ciphertext {
        if !tb.is_empty() {
            let mut tmeta = ProtoWriter::new();
            tmeta.varint(2, 1); // THUMBNAIL
            tmeta.string(4, &file_id);
            if let Ok(resp_pb) = scotty_upload(
                &client,
                ft_url,
                &auth_hdr,
                &tmeta.into_bytes(),
                "thumbnail.bin",
                "application/octet-stream",
                tb,
            )
            .await
            {
                thumb_handle = parse_thumb_handle(&resp_pb);
            }
        }
    }

    let mut meta = ProtoWriter::new();
    meta.varint(2, 2); // FILE
    if let Some(ref th) = thumb_handle {
        meta.string(3, th);
    }
    meta.string(4, &file_id);

    let len = ciphertext.len() as u64;
    let resp_bytes = scotty_upload(
        &client,
        ft_url,
        &auth_hdr,
        &meta.into_bytes(),
        "file.bin",
        "application/octet-stream",
        ciphertext,
    )
    .await?;
    parse_copper_upload_resp(&resp_bytes, "file.bin", len, "application/octet-stream")
}

async fn scotty_upload(
    client: &reqwest::Client,
    ft_url: &str,
    auth_hdr: &str,
    meta_pb: &[u8],
    wire_name: &str,
    mime_type: &str,
    data: Vec<u8>,
) -> Result<Vec<u8>> {
    let meta_b64 = base64::engine::general_purpose::STANDARD.encode(meta_pb);

    // Step 1: Scotty start
    let start_resp = client
        .post(ft_url)
        .header("X-Goog-Upload-Protocol", "resumable")
        .header("X-Goog-Upload-Command", "start")
        .header("X-Goog-Upload-Header-Content-Length", data.len().to_string())
        .header("X-Goog-Upload-Header-Content-Type", mime_type)
        .header("X-Goog-Upload-File-Name", wire_name)
        .header("Authorization", auth_hdr)
        .header("Upload-Type", "TG")
        .header("Content-Type", "application/x-www-form-urlencoded;charset=UTF-8")
        .body(meta_b64)
        .send()
        .await
        .context("Copper FT start request failed")?;
    if !start_resp.status().is_success() {
        let code = start_resp.status();
        let body = start_resp.text().await.unwrap_or_default();
        bail!("Copper FT start HTTP {}: {}", code, &body[..body.len().min(200)]);
    }
    let upload_url = start_resp
        .headers()
        .get("X-Goog-Upload-URL")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| anyhow!("Copper FT start missing X-Goog-Upload-URL"))?
        .to_string();

    // Step 2: Scotty upload + finalize
    let put_resp = client
        .put(&upload_url)
        .header("X-Goog-Upload-Command", "upload, finalize")
        .header("X-Goog-Upload-Offset", "0")
        .header("Content-Type", "application/octet-stream")
        .body(data)
        .send()
        .await
        .context("Copper FT finalize upload failed")?;
    if !put_resp.status().is_success() {
        let code = put_resp.status();
        let body = put_resp.text().await.unwrap_or_default();
        bail!("Copper FT upload HTTP {}: {}", code, &body[..body.len().min(200)]);
    }
    Ok(put_resp.bytes().await.context("Copper FT response read failed")?.to_vec())
}

fn parse_thumb_handle(raw: &[u8]) -> Option<String> {
    let mut r = ProtoReader::new(raw);
    while let Ok(Some((f, v))) = r.next_field() {
        if f == 1 {
            if let WireVal::Bytes(b) = v {
                let s = String::from_utf8_lossy(b).trim().to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn parse_file_entry(b: &[u8]) -> Result<(String, u64, String, String, u64)> {
    let mut fr = ProtoReader::new(b);
    let mut name = String::new();
    let mut size = 0u64;
    let mut mime = String::new();
    let mut url = String::new();
    let mut valid_until = 0u64;
    while let Some((ff, fv)) = fr.next_field()? {
        match (ff, fv) {
            (1, WireVal::Bytes(s)) => name = String::from_utf8_lossy(s).into_owned(),
            (2, WireVal::Varint(n)) => size = n,
            (3, WireVal::Bytes(ct)) => {
                let mut ctr = ProtoReader::new(ct);
                let (mut t, mut st) = (String::new(), String::new());
                while let Some((cf, cv)) = ctr.next_field()? {
                    match (cf, cv) {
                        (1, WireVal::Bytes(x)) => t = String::from_utf8_lossy(x).into_owned(),
                        (2, WireVal::Bytes(x)) => st = String::from_utf8_lossy(x).into_owned(),
                        _ => {}
                    }
                }
                if !t.is_empty() && !st.is_empty() {
                    mime = format!("{}/{}", t, st);
                }
            }
            (4, WireVal::Bytes(s)) => url = String::from_utf8_lossy(s).into_owned(),
            (5, WireVal::Bytes(ts)) => {
                let mut tr = ProtoReader::new(ts);
                if let Some((1, WireVal::Varint(secs))) = tr.next_field()? {
                    valid_until = secs;
                }
            }
            _ => {}
        }
    }
    Ok((name, size, mime, url, valid_until))
}

fn parse_copper_upload_resp(
    raw: &[u8],
    fallback_name: &str,
    fallback_size: u64,
    fallback_mime: &str,
) -> Result<UploadedFileInfo> {
    // Ldccr: field 1 = file Ldccn, field 2 = optional thumbnail Ldccn
    let mut r = ProtoReader::new(raw);
    let mut name = fallback_name.to_string();
    let mut size = fallback_size;
    let mut mime = fallback_mime.to_string();
    let mut url = String::new();
    let mut valid_until = 0u64;
    let mut thumbnail: Option<UploadedThumbInfo> = None;

    while let Some((f, v)) = r.next_field()? {
        match (f, v) {
            (1, WireVal::Bytes(b)) => {
                let (n, s, m, u, vu) = parse_file_entry(b)?;
                if !n.is_empty() { name = n; }
                if s > 0 { size = s; }
                if !m.is_empty() { mime = m; }
                url = u;
                valid_until = vu;
            }
            (2, WireVal::Bytes(b)) => {
                if let Ok((_, s, m, u, vu)) = parse_file_entry(b) {
                    if !u.is_empty() {
                        thumbnail = Some(UploadedThumbInfo {
                            file_size: s,
                            mime_type: if m.is_empty() { "image/jpeg".into() } else { m },
                            download_url: u,
                            valid_until_secs: vu,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    if url.is_empty() {
        bail!("Copper FT upload response contained no download URL");
    }
    Ok(UploadedFileInfo {
        file_name: name,
        file_size: size,
        mime_type: mime,
        download_url: url,
        valid_until_secs: valid_until,
        thumbnail,
    })
}

/// Downloads an RCS FT blob to `dest_path`.
/// Privacy: sends `Authorization: Bearer <token>` ONLY when downloading from `*.googleapis.com` HTTPS hosts.
pub async fn download_file(url: &str, auth_token: &[u8], dest_path: &Path) -> Result<u64> {
    if !url.starts_with("https://") {
        bail!("refusing non-HTTPS RCS attachment URL");
    }
    let client = http_client()?;
    let mut req = client.get(url);
    if privacy::is_google_https_url(url) {
        let auth_hdr = format!(
            "Bearer {}",
            base64::engine::general_purpose::STANDARD.encode(auth_token)
        );
        req = req.header("Authorization", auth_hdr);
    }
    let resp = req
        .send()
        .await
        .context("RCS FT download request failed")?;
    if !resp.status().is_success() {
        bail!("RCS FT download HTTP {}", resp.status());
    }
    let bytes = resp.bytes().await?;
    tokio::fs::write(dest_path, &bytes).await?;
    Ok(bytes.len() as u64)
}

/// Builds standard GSMA `application/vnd.gsma.rcs-ft-http+xml` payload for an uploaded file
/// (including `<file-info type="thumbnail">` when a thumbnail was uploaded).
pub fn build_ft_http_xml(info: &UploadedFileInfo) -> String {
    let until = format_iso8601_utc(info.valid_until_secs);
    let thumb_xml = if let Some(ref th) = info.thumbnail {
        let t_until = format_iso8601_utc(if th.valid_until_secs > 0 {
            th.valid_until_secs
        } else {
            info.valid_until_secs
        });
        format!(
            "<file-info type=\"thumbnail\">\
<file-size>{}</file-size>\
<content-type>{}</content-type>\
<data url=\"{}\" until=\"{}\"/>\
</file-info>",
            th.file_size,
            xml_escape(&th.mime_type),
            xml_escape(&th.download_url),
            xml_escape(&t_until),
        )
    } else {
        String::new()
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<file xmlns=\"urn:gsma:params:xml:ns:rcs:rcs:fthttp\">\
{}\
<file-info type=\"file\">\
<file-size>{}</file-size>\
<file-name>{}</file-name>\
<content-type>{}</content-type>\
<data url=\"{}\" until=\"{}\"/>\
</file-info>\
</file>",
        thumb_xml,
        info.file_size,
        xml_escape(&info.file_name),
        xml_escape(&info.mime_type),
        xml_escape(&info.download_url),
        xml_escape(&until),
    )
}

/// Builds GSMA `application/vnd.gsma.rcs-ft-http+xml` with Google's Scytale `<encrypted-data>` extension.
pub fn build_encrypted_ft_http_xml(info: &UploadedFileInfo, encrypted_data_b64: &str) -> String {
    let base = build_ft_http_xml(info);
    let ext = format!(
        "<am:encrypted-data xmlns:am=\"urn:google:am-ftpush-xml-encryption\">{}</am:encrypted-data></file>",
        encrypted_data_b64
    );
    base.replacen("</file>", &ext, 1)
}

/// Parses GSMA `application/vnd.gsma.rcs-ft-http+xml` extracting the primary `type="file"` entry.
pub fn parse_ft_http_xml(xml: &str) -> Result<ParsedFtInfo> {
    let section = if let Some(idx) = xml.find("type=\"file\"") {
        let rest = &xml[idx..];
        rest.split("</file-info>").next().unwrap_or(rest)
    } else if let Some(idx) = xml.find("type='file'") {
        let rest = &xml[idx..];
        rest.split("</file-info>").next().unwrap_or(rest)
    } else {
        xml
    };

    let url = extract_attr(section, "url")
        .ok_or_else(|| anyhow!("rcs-ft-http+xml missing data url attribute"))?;
    let file_name = extract_tag(section, "file-name").unwrap_or_else(|| "attachment".to_string());
    let mime_type =
        extract_tag(section, "content-type").unwrap_or_else(|| "application/octet-stream".to_string());
    let file_size = extract_tag(section, "file-size")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);

    let encrypted_data_b64 = extract_encrypted_data_tag(xml);

    Ok(ParsedFtInfo {
        file_name: xml_unescape(&file_name),
        file_size,
        mime_type: xml_unescape(&mime_type),
        download_url: xml_unescape(&url),
        encryption_key: None,
        encryption_digest: None,
        encrypted_data_b64,
    })
}

fn extract_encrypted_data_tag(xml: &str) -> Option<String> {
    // Matches <encrypted-data ...>BASE64</encrypted-data> or <am:encrypted-data ...>BASE64</am:encrypted-data>
    let start_idx = xml.find("encrypted-data")?;
    let gt = xml[start_idx..].find('>')? + start_idx + 1;
    let end = xml[gt..].find('<')? + gt;
    let val = xml[gt..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn extract_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].trim().to_string())
}

fn extract_attr(xml: &str, attr: &str) -> Option<String> {
    for quote in ['"', '\''] {
        let needle = format!("{}={}", attr, quote);
        if let Some(idx) = xml.find(&needle) {
            let rest = &xml[idx + needle.len()..];
            if let Some(end) = rest.find(quote) {
                return Some(rest[..end].to_string());
            }
        }
    }
    None
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&apos;", "'")
}

fn format_iso8601_utc(epoch_secs: u64) -> String {
    let secs = if epoch_secs == 0 { 1_800_000_000 } else { epoch_secs };
    let z = (secs / 86400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let rem = secs % 86400;
    let h = rem / 3600;
    let min = (rem % 3600) / 60;
    let s = rem % 60;
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", year, m, d, h, min, s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ft_xml_roundtrip_with_thumbnail() {
        let info = UploadedFileInfo {
            file_name: "photo.jpg".into(),
            file_size: 12345,
            mime_type: "image/jpeg".into(),
            download_url: "https://rcs-copper-us.googleapis.com/blob/abc?x=1&y=2".into(),
            valid_until_secs: 1_800_000_000,
            thumbnail: Some(UploadedThumbInfo {
                file_size: 987,
                mime_type: "image/jpeg".into(),
                download_url: "https://rcs-copper-us.googleapis.com/blob/thumb".into(),
                valid_until_secs: 1_800_000_000,
            }),
        };
        let xml = build_ft_http_xml(&info);
        assert!(xml.contains("type=\"thumbnail\""));
        let parsed = parse_ft_http_xml(&xml).unwrap();
        assert_eq!(parsed.file_name, info.file_name);
        assert_eq!(parsed.file_size, info.file_size);
        assert_eq!(parsed.mime_type, info.mime_type);
        assert_eq!(parsed.download_url, info.download_url);
    }
}
