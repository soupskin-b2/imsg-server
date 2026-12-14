//! Tachygram / CPIM (RFC 3862) & GSMA Universal Profile 2.7 / 3.0 message codec.
//!
//! Handles:
//! - Plain text (`text/plain`), including RFC 3862 `message/cpim` unwrapping (iOS 18+ & carrier RCS)
//! - File transfers (`application/vnd.gsma.rcs-ft-http+xml`)
//! - Geolocation push (`application/vnd.gsma.rcspushlocation+xml`)
//! - Contact cards (`text/vcard` / `text/x-vcard`)
//! - Reactions (`urn:rcs:message:reactions:`, GSMA `Reference-Type`, & `application/vnd.gsma.rcsreaction+xml`)
//! - Inline replies (`http://www.gsma.com` `Reference-Type: Reply` + `urn:rcs:message:replies:`)
//! - Message edits (`http://www.gsma.com` `Reference-Type: Edit` + `urn:rcs:message:edit:` + `rcsedit+xml`)
//! - Message deletes / recalls (`http://www.gsma.com` `Reference-Type: Delete`/`Recall` + `Revoked-Message-Id`)
//! - Delivery receipts (`message/imdn+xml`, `delivered` ONLY — read/displayed receipts are NEVER sent!)
//! - E2EE payloads: Google Scytale (`application/vnd.google.rcs.encrypted`, `application/vnd.google.rcs.ftd`)
//!   and GSMA UP 3.0 MLS (`message/mls`, `message/mls-ft`, `message/mls-rcs-server`)

use crate::body::{
    REACT_DISLIKE, REACT_EMOJI, REACT_EMPHASIZE, REACT_HEART, REACT_LAUGH, REACT_LIKE,
    REACT_QUESTION,
};
use crate::rcs::copper::{self, ParsedFtInfo};
use crate::rcs::wire::{TachygramContent, TachygramHeader, TachygramMessage};

pub const NS_GSMA: &str = "http://www.gsma.com";
pub const NS_MLS: &str = "http://www.gsma.com/rcs/mls";
pub const NS_REACTIONS: &str = "urn:rcs:message:reactions:";
pub const NS_REPLIES: &str = "urn:rcs:message:replies:";
pub const NS_EDIT: &str = "urn:rcs:message:edit:";
pub const NS_GOOGLE: &str = "urn:rcs:google:";
pub const NS_ETOUFFEE: &str = "urn:rcs:message:etouffee:";

pub const MIME_TEXT_PLAIN: &str = "text/plain";
pub const MIME_CPIM: &str = "message/cpim";
pub const MIME_FT_HTTP: &str = "application/vnd.gsma.rcs-ft-http+xml";
pub const MIME_GEO_PUSH: &str = "application/vnd.gsma.rcspushlocation+xml";
pub const MIME_VCARD: &str = "text/vcard";
pub const MIME_X_VCARD: &str = "text/x-vcard";
pub const MIME_REACTION_XML: &str = "application/vnd.gsma.rcsreaction+xml";
pub const MIME_EDIT_XML: &str = "application/vnd.gsma.rcsedit+xml";
pub const MIME_IMDN: &str = "message/imdn+xml";
pub const MIME_ISCOMPOSING: &str = "application/im-iscomposing+xml";
pub const MIME_E2EE: &str = "application/vnd.google.rcs.encrypted";
pub const MIME_FTD: &str = "application/vnd.google.rcs.ftd";
pub const MIME_SCYTALE_RECEIPT: &str = "application/vnd.google.rcs.success";
pub const MIME_MLS: &str = "message/mls";
pub const MIME_MLS_FT: &str = "message/mls-ft";
pub const MIME_MLS_RCS_SERVER: &str = "message/mls-rcs-server";

#[derive(Debug, Clone, PartialEq)]
pub enum DecodedRcsContent {
    Text {
        text: String,
        reply_to: Option<String>,
    },
    FileTransfer {
        ft: ParsedFtInfo,
        caption: String,
        reply_to: Option<String>,
    },
    VCard {
        name: String,
        data: Vec<u8>,
        reply_to: Option<String>,
    },
    Location {
        lat: f64,
        lon: f64,
        label: String,
        reply_to: Option<String>,
    },
    Reaction {
        target_id: String,
        reaction: u8,
        emoji: Option<String>,
        enable: bool,
    },
    Edit {
        target_id: String,
        new_text: String,
    },
    Unsend {
        target_id: String,
    },
    DeliveryReceipt {
        message_id: String,
        status: String,
    },
    /// Scytale Failed-To-Decrypt (FTD) signal requesting session reset.
    FtdReset {
        raw: Vec<u8>,
    },
    /// GSMA UP 3.0 MLS encrypted message or server notification (`message/mls*`).
    MlsPayload {
        mime_type: String,
        payload: Vec<u8>,
    },
    /// Typing indicator or non-user control message (no inbox item to show).
    Control,
    /// E2EE payload when session decryption isn't available yet.
    EncryptedPlaceholder,
}

impl PartialEq for ParsedFtInfo {
    fn eq(&self, other: &Self) -> bool {
        self.file_name == other.file_name
            && self.file_size == other.file_size
            && self.mime_type == other.mime_type
            && self.download_url == other.download_url
            && self.encryption_key == other.encryption_key
            && self.encryption_digest == other.encryption_digest
    }
}
impl Eq for ParsedFtInfo {}

/// Unwraps an RFC 3862 `message/cpim` blob into a `TachygramMessage` (headers + inner content).
pub fn unwrap_cpim_bytes(raw: &[u8]) -> Option<TachygramMessage> {
    // Find header/body split on raw bytes so binary inner bodies (e.g. message/mls) survive intact!
    let (outer_bytes, rest_bytes) = split_header_body_bytes(raw)?;
    let outer_hdrs = std::str::from_utf8(outer_bytes).ok()?;
    let mut headers = Vec::new();
    let mut ns_map: Vec<(String, String)> = Vec::new();
    for line in outer_hdrs.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("NS") {
                // Format: NS: prefix <urn:...> or NS: <urn:...>
                if let Some((pfx, urn)) = v.split_once('<') {
                    ns_map.push((pfx.trim().to_string(), urn.trim_end_matches('>').to_string()));
                }
            } else if let Some((pfx, hname)) = k.split_once('.') {
                let ns = ns_map
                    .iter()
                    .find(|(p, _)| p == pfx)
                    .map(|(_, u)| u.clone())
                    .unwrap_or_else(|| pfx.to_string());
                headers.push(TachygramHeader {
                    namespace: ns,
                    name: hname.to_string(),
                    value: v.to_string(),
                });
            } else {
                headers.push(TachygramHeader {
                    namespace: String::new(),
                    name: k.to_string(),
                    value: v.to_string(),
                });
            }
        }
    }

    // Inner MIME entity (headers + possibly binary body)
    let (inner_hdr_bytes, body_bytes) =
        split_header_body_bytes(rest_bytes).unwrap_or((b"", rest_bytes));
    let mut mime = MIME_TEXT_PLAIN.to_string();
    if let Ok(inner_hdrs) = std::str::from_utf8(inner_hdr_bytes) {
        for line in inner_hdrs.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("Content-Type") {
                    mime = v.trim().to_string();
                }
            }
        }
    }
    Some(TachygramMessage {
        contents: vec![TachygramContent {
            mime_type: mime,
            content: body_bytes.to_vec(),
        }],
        headers,
    })
}

/// Wraps a `TachygramMessage` into standard RFC 3862 `message/cpim` bytes (needed for MLS inner
/// application messages where the CPIM envelope itself is encrypted end-to-end).
pub fn wrap_cpim_bytes(
    from_uri: &str,
    to_uri: &str,
    msg_id: &str,
    datetime_iso: &str,
    tm: &TachygramMessage,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut ns_prefixes: Vec<(String, String)> = Vec::new();
    for h in &tm.headers {
        if !h.namespace.is_empty() && !ns_prefixes.iter().any(|(_, u)| u == &h.namespace) {
            let pfx = if h.namespace == NS_GSMA {
                "gsma".to_string()
            } else if h.namespace == NS_REPLIES {
                "rep".to_string()
            } else if h.namespace == NS_REACTIONS {
                "rct".to_string()
            } else if h.namespace == NS_EDIT {
                "edt".to_string()
            } else {
                format!("ns{}", ns_prefixes.len())
            };
            ns_prefixes.push((pfx, h.namespace.clone()));
        }
    }
    let mut hdr = String::new();
    hdr.push_str(&format!("From: <{}>\r\n", from_uri));
    hdr.push_str(&format!("To: <{}>\r\n", to_uri));
    hdr.push_str(&format!("DateTime: {}\r\n", datetime_iso));
    hdr.push_str("NS: imdn <urn:ietf:params:imdn>\r\n");
    hdr.push_str(&format!("imdn.Message-ID: {}\r\n", msg_id));
    for (pfx, urn) in &ns_prefixes {
        hdr.push_str(&format!("NS: {} <{}>\r\n", pfx, urn));
    }
    for h in &tm.headers {
        if h.namespace.is_empty() {
            hdr.push_str(&format!("{}: {}\r\n", h.name, h.value));
        } else if let Some((pfx, _)) = ns_prefixes.iter().find(|(_, u)| u == &h.namespace) {
            hdr.push_str(&format!("{}.{}: {}\r\n", pfx, h.name, h.value));
        }
    }
    hdr.push_str("\r\n");
    let (mime, body): (&str, &[u8]) = tm
        .contents
        .first()
        .map(|c| (c.mime_type.as_str(), c.content.as_slice()))
        .unwrap_or((MIME_TEXT_PLAIN, b""));
    hdr.push_str(&format!("Content-Type: {}\r\n", mime));
    hdr.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(body);
    out
}

fn split_header_body_bytes(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((&raw[..i], &raw[i + 4..]));
    }
    if let Some(i) = raw.windows(2).position(|w| w == b"\n\n") {
        return Some((&raw[..i], &raw[i + 2..]));
    }
    None
}

/// Decodes a `TachygramMessage` into a high-level RCS event.
pub fn decode_tachygram_message(tm: &TachygramMessage) -> DecodedRcsContent {
    decode_tachygram_inner(tm, 0)
}

fn decode_tachygram_inner(tm: &TachygramMessage, depth: u8) -> DecodedRcsContent {
    // If wrapped in RFC 3862 `message/cpim`, unwrap first and merge headers!
    if depth < 3
        && tm.contents.len() == 1
        && tm.contents[0]
            .mime_type
            .to_ascii_lowercase()
            .starts_with(MIME_CPIM)
    {
        if let Some(mut inner) = unwrap_cpim_bytes(&tm.contents[0].content) {
            inner.headers.extend(tm.headers.clone());
            return decode_tachygram_inner(&inner, depth + 1);
        }
    }

    // Check GSMA UP 2.7/3.0 Reference-ID + Reference-Type headers alongside Google headers
    let ref_id = tm.header("Reference-ID").map(|s| s.to_string());
    let ref_type = tm.header("Reference-Type").unwrap_or("").to_ascii_lowercase();

    let mut reply_target = tm.header("In-Reply-To-Message-Id").map(|s| s.to_string());
    let reply_type = tm.header("Message-Reply-Type").unwrap_or("");
    let mut edit_target = tm
        .header("Edited-Message-Id")
        .or_else(|| tm.header("Edited-Fallback-Message-Id"))
        .or_else(|| tm.header("X-Edited-Message-Id"))
        .map(|s| s.to_string());
    let mut revoke_target = tm
        .header("Revoked-Message-Id")
        .or_else(|| tm.header("Message-Revoke-Id"))
        .map(|s| s.to_string());
    let mut gsma_reaction: Option<(String, bool)> = None;

    if let Some(ref rid) = ref_id {
        match ref_type.as_str() {
            "delete" | "recall" => {
                if revoke_target.is_none() {
                    revoke_target = Some(rid.clone());
                }
            }
            "edit" => {
                if edit_target.is_none() {
                    edit_target = Some(rid.clone());
                }
            }
            "reply" => {
                if reply_target.is_none() {
                    reply_target = Some(rid.clone());
                }
            }
            "reaction" | "addreaction" => {
                gsma_reaction = Some((rid.clone(), true));
            }
            "removereaction" => {
                gsma_reaction = Some((rid.clone(), false));
            }
            _ => {}
        }
    }

    if let Some(tid) = revoke_target {
        return DecodedRcsContent::Unsend { target_id: tid };
    }

    let mut text_parts = Vec::new();
    let mut ft_info: Option<ParsedFtInfo> = None;
    let mut vcard: Option<(String, Vec<u8>)> = None;
    let mut location: Option<(f64, f64, String)> = None;
    let mut imdn_receipt: Option<(String, String)> = None;
    let mut is_encrypted = false;
    let mut is_control_only = !tm.contents.is_empty();

    for c in &tm.contents {
        let mime = c
            .mime_type
            .split(';')
            .next()
            .unwrap_or(&c.mime_type)
            .trim()
            .to_ascii_lowercase();
        match mime.as_str() {
            MIME_MLS | MIME_MLS_FT | MIME_MLS_RCS_SERVER => {
                return DecodedRcsContent::MlsPayload {
                    mime_type: mime,
                    payload: c.content.clone(),
                };
            }
            MIME_FTD => {
                return DecodedRcsContent::FtdReset {
                    raw: c.content.clone(),
                };
            }
            MIME_IMDN => {
                let xml = String::from_utf8_lossy(&c.content);
                if let Some((mid, st)) = parse_imdn_xml(&xml) {
                    imdn_receipt = Some((mid, st));
                }
            }
            MIME_ISCOMPOSING | MIME_SCYTALE_RECEIPT => {}
            MIME_E2EE => {
                is_control_only = false;
                is_encrypted = true;
            }
            MIME_FT_HTTP => {
                is_control_only = false;
                let xml = String::from_utf8_lossy(&c.content);
                if let Ok(parsed) = copper::parse_ft_http_xml(&xml) {
                    ft_info = Some(parsed);
                }
            }
            MIME_GEO_PUSH => {
                is_control_only = false;
                let xml = String::from_utf8_lossy(&c.content);
                if let Some(loc) = parse_gsma_location_xml(&xml) {
                    location = Some(loc);
                }
            }
            MIME_VCARD | MIME_X_VCARD => {
                is_control_only = false;
                let vname = extract_vcard_filename(&c.content);
                vcard = Some((vname, c.content.clone()));
            }
            MIME_REACTION_XML => {
                let xml = String::from_utf8_lossy(&c.content);
                if let Some(ev) = parse_gsma_reaction_xml(&xml) {
                    return ev;
                }
            }
            MIME_EDIT_XML => {
                let xml = String::from_utf8_lossy(&c.content);
                if let Some(ev) = parse_gsma_edit_xml(&xml) {
                    return ev;
                }
            }
            MIME_TEXT_PLAIN | "text/utf-8" => {
                is_control_only = false;
                let s = String::from_utf8_lossy(&c.content).into_owned();
                if !s.is_empty() {
                    text_parts.push(s);
                }
            }
            _ => {
                is_control_only = false;
                if let Ok(s) = std::str::from_utf8(&c.content) {
                    if s.contains("rcs:fthttp") {
                        if let Ok(parsed) = copper::parse_ft_http_xml(s) {
                            ft_info = Some(parsed);
                        }
                    } else if s.contains("rcspushlocation") {
                        if let Some(loc) = parse_gsma_location_xml(s) {
                            location = Some(loc);
                        }
                    } else if mime.starts_with("text/") && !s.is_empty() {
                        text_parts.push(s.to_string());
                    }
                }
            }
        }
    }

    if is_control_only {
        if let Some((mid, status)) = imdn_receipt {
            return DecodedRcsContent::DeliveryReceipt {
                message_id: mid,
                status,
            };
        }
        return DecodedRcsContent::Control;
    }

    let text = text_parts.join("\n");

    // 1. Reaction (GSMA Reference-Type or Google reaction headers/namespace)
    if let Some((tid, enable)) = gsma_reaction {
        let (kind, emoji) = emoji_to_tapback(text.trim());
        return DecodedRcsContent::Reaction {
            target_id: tid,
            reaction: kind,
            emoji,
            enable,
        };
    }
    if let Some(ref tid) = reply_target {
        let rt_low = reply_type.to_ascii_lowercase();
        let has_react_ns = tm.headers.iter().any(|h| h.namespace.contains("reactions"));
        if rt_low.contains("reaction") || has_react_ns {
            let enable = !rt_low.contains("remove");
            let (kind, emoji) = emoji_to_tapback(text.trim());
            return DecodedRcsContent::Reaction {
                target_id: tid.clone(),
                reaction: kind,
                emoji,
                enable,
            };
        }
    }

    // 2. Edit
    if let Some(tid) = edit_target {
        return DecodedRcsContent::Edit {
            target_id: tid,
            new_text: text,
        };
    }

    // 3. Geolocation push
    if let Some((lat, lon, label)) = location {
        return DecodedRcsContent::Location {
            lat,
            lon,
            label,
            reply_to: reply_target,
        };
    }

    // 4. Contact card (vCard)
    if let Some((name, data)) = vcard {
        return DecodedRcsContent::VCard {
            name,
            data,
            reply_to: reply_target,
        };
    }

    // 5. File Transfer
    if let Some(ft) = ft_info {
        return DecodedRcsContent::FileTransfer {
            ft,
            caption: text,
            reply_to: reply_target,
        };
    }

    // 6. Plain text
    if !text.is_empty() {
        return DecodedRcsContent::Text {
            text,
            reply_to: reply_target,
        };
    }

    if is_encrypted {
        return DecodedRcsContent::EncryptedPlaceholder;
    }

    if let Some((mid, status)) = imdn_receipt {
        return DecodedRcsContent::DeliveryReceipt {
            message_id: mid,
            status,
        };
    }

    DecodedRcsContent::Control
}

fn parse_imdn_xml(xml: &str) -> Option<(String, String)> {
    let mid = xml_tag_val(xml, "message-id")?;
    let low = xml.to_ascii_lowercase();
    let status = if low.contains("delivered") {
        "delivered"
    } else if low.contains("displayed") {
        "displayed"
    } else if low.contains("failed") || low.contains("error") {
        "failed"
    } else {
        "unknown"
    };
    Some((mid, status.to_string()))
}

fn parse_gsma_location_xml(xml: &str) -> Option<(f64, f64, String)> {
    let pos = xml_tag_val(xml, "gml:pos").or_else(|| xml_tag_val(xml, "pos"))?;
    let mut parts = pos.split_whitespace();
    let lat: f64 = parts.next()?.parse().ok()?;
    let lon: f64 = parts.next()?.parse().ok()?;
    let label = xml_attr_val(xml, "label").unwrap_or_default();
    Some((lat, lon, label))
}

fn extract_vcard_filename(data: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(data) {
        for line in s.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed
                .strip_prefix("FN:")
                .or_else(|| trimmed.strip_prefix("fn:"))
            {
                let clean: String = rest
                    .trim()
                    .chars()
                    .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-' || *c == '_')
                    .take(40)
                    .collect();
                let clean = clean.trim();
                if !clean.is_empty() {
                    return format!("{}.vcf", clean);
                }
            }
        }
    }
    "contact.vcf".to_string()
}

fn parse_gsma_reaction_xml(xml: &str) -> Option<DecodedRcsContent> {
    let tid = xml_tag_val(xml, "message-id").or_else(|| xml_attr_val(xml, "id"))?;
    let glyph = xml_tag_val(xml, "emoji")
        .or_else(|| xml_tag_val(xml, "reaction"))
        .unwrap_or_default();
    let enable = !xml.to_ascii_lowercase().contains("remove");
    let (kind, emoji) = emoji_to_tapback(glyph.trim());
    Some(DecodedRcsContent::Reaction {
        target_id: tid,
        reaction: kind,
        emoji,
        enable,
    })
}

fn parse_gsma_edit_xml(xml: &str) -> Option<DecodedRcsContent> {
    let tid = xml_tag_val(xml, "message-id").or_else(|| xml_attr_val(xml, "id"))?;
    let new_text = xml_tag_val(xml, "text")
        .or_else(|| xml_tag_val(xml, "body"))
        .unwrap_or_default();
    Some(DecodedRcsContent::Edit {
        target_id: tid,
        new_text,
    })
}

fn xml_tag_val(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let s = xml.find(&open)? + open.len();
    let e = xml[s..].find(&close)?;
    Some(xml[s..s + e].trim().to_string())
}

fn xml_attr_val(xml: &str, attr: &str) -> Option<String> {
    for q in ['"', '\''] {
        let needle = format!("{}={}", attr, q);
        if let Some(i) = xml.find(&needle) {
            let rest = &xml[i + needle.len()..];
            if let Some(e) = rest.find(q) {
                return Some(rest[..e].to_string());
            }
        }
    }
    None
}

pub fn build_text_message(text: &str, reply_to: Option<&str>) -> TachygramMessage {
    let mut headers = Vec::new();
    if let Some(rid) = reply_to {
        // GSMA UP 2.7/3.0 standard reply headers (interoperates with iOS 18+ and modern Android)
        headers.push(TachygramHeader {
            namespace: NS_GSMA.into(),
            name: "Reference-ID".into(),
            value: rid.into(),
        });
        headers.push(TachygramHeader {
            namespace: NS_GSMA.into(),
            name: "Reference-Type".into(),
            value: "Reply".into(),
        });
        // Legacy Google Messages reply headers
        headers.push(TachygramHeader {
            namespace: NS_REPLIES.into(),
            name: "In-Reply-To-Message-Id".into(),
            value: rid.into(),
        });
        headers.push(TachygramHeader {
            namespace: NS_REPLIES.into(),
            name: "Message-Reply-Type".into(),
            value: "message-reply".into(),
        });
    }
    TachygramMessage {
        contents: vec![TachygramContent {
            mime_type: MIME_TEXT_PLAIN.into(),
            content: text.as_bytes().to_vec(),
        }],
        headers,
    }
}

pub fn build_ft_message(ft_xml: &str, caption: Option<&str>) -> TachygramMessage {
    let mut contents = vec![TachygramContent {
        mime_type: MIME_FT_HTTP.into(),
        content: ft_xml.as_bytes().to_vec(),
    }];
    if let Some(cap) = caption {
        if !cap.is_empty() {
            contents.push(TachygramContent {
                mime_type: MIME_TEXT_PLAIN.into(),
                content: cap.as_bytes().to_vec(),
            });
        }
    }
    TachygramMessage {
        contents,
        headers: Vec::new(),
    }
}

pub fn build_reaction_message(
    target_rcs_id: &str,
    reaction: u8,
    emoji: Option<&str>,
    enable: bool,
) -> TachygramMessage {
    let glyph = tapback_to_emoji(reaction, emoji);
    let rtype = if enable {
        "message-reaction-add"
    } else {
        "message-reaction-remove"
    };
    TachygramMessage {
        contents: vec![TachygramContent {
            mime_type: MIME_TEXT_PLAIN.into(),
            content: glyph.as_bytes().to_vec(),
        }],
        headers: vec![
            TachygramHeader {
                namespace: NS_REACTIONS.into(),
                name: "In-Reply-To-Message-Id".into(),
                value: target_rcs_id.into(),
            },
            TachygramHeader {
                namespace: NS_REACTIONS.into(),
                name: "Message-Reply-Type".into(),
                value: rtype.into(),
            },
        ],
    }
}

/// Builds a dual GSMA UP 2.7/3.0 + Google Messages Edit message matching Google Messages 2026 (`Lblzo`).
pub fn build_edit_message(
    target_rcs_id: &str,
    new_text: &str,
    edited_at_ms: u64,
) -> TachygramMessage {
    let mut headers = vec![
        TachygramHeader {
            namespace: NS_GSMA.into(),
            name: "Reference-Type".into(),
            value: "Edit".into(),
        },
        TachygramHeader {
            namespace: NS_GSMA.into(),
            name: "Reference-ID".into(),
            value: target_rcs_id.into(),
        },
        TachygramHeader {
            namespace: NS_EDIT.into(),
            name: "Edited-Message-Id".into(),
            value: target_rcs_id.into(),
        },
    ];
    if edited_at_ms > 0 {
        headers.push(TachygramHeader {
            namespace: NS_EDIT.into(),
            name: "Edited-At-Timestamp-Ms".into(),
            value: edited_at_ms.to_string(),
        });
    }
    TachygramMessage {
        contents: vec![TachygramContent {
            mime_type: MIME_TEXT_PLAIN.into(),
            content: new_text.as_bytes().to_vec(),
        }],
        headers,
    }
}

/// Builds a GSMA UP 2.7/3.0 Delete/Recall message (`http://www.gsma.com` `Reference-Type: Delete`).
pub fn build_delete_message(target_rcs_id: &str) -> TachygramMessage {
    TachygramMessage {
        contents: vec![TachygramContent {
            mime_type: MIME_TEXT_PLAIN.into(),
            content: Vec::new(),
        }],
        headers: vec![
            TachygramHeader {
                namespace: NS_GSMA.into(),
                name: "Reference-Type".into(),
                value: "Delete".into(),
            },
            TachygramHeader {
                namespace: NS_GSMA.into(),
                name: "Reference-ID".into(),
                value: target_rcs_id.into(),
            },
        ],
    }
}

/// Builds an RFC 5438 `message/imdn+xml` **delivery** receipt (NEVER a read/displayed receipt!).
pub fn build_delivery_imdn(original_msg_id: &str, timestamp_iso: &str) -> TachygramMessage {
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<imdn xmlns=\"urn:ietf:params:xml:ns:imdn\">\
<message-id>{}</message-id>\
<datetime>{}</datetime>\
<delivery-notification><status><delivered/></status></delivery-notification>\
</imdn>",
        original_msg_id, timestamp_iso
    );
    TachygramMessage {
        contents: vec![TachygramContent {
            mime_type: MIME_IMDN.into(),
            content: xml.into_bytes(),
        }],
        headers: Vec::new(),
    }
}

pub fn tapback_to_emoji(reaction: u8, emoji: Option<&str>) -> String {
    match reaction {
        REACT_HEART => "❤️".into(),
        REACT_LIKE => "👍".into(),
        REACT_DISLIKE => "👎".into(),
        REACT_LAUGH => "😂".into(),
        REACT_EMPHASIZE => "‼️".into(),
        REACT_QUESTION => "❓".into(),
        REACT_EMOJI => emoji.unwrap_or("👍").to_string(),
        _ => emoji.unwrap_or("👍").to_string(),
    }
}

pub fn emoji_to_tapback(glyph: &str) -> (u8, Option<String>) {
    match glyph {
        "❤️" | "❤" | "♥" | "♥️" | "😍" => (REACT_HEART, None),
        "👍" | "👍🏻" | "👍🏼" | "👍🏽" | "👍🏾" | "👍🏿" => (REACT_LIKE, None),
        "👎" | "👎🏻" | "👎🏼" | "👎🏽" | "👎🏾" | "👎🏿" => (REACT_DISLIKE, None),
        "😂" | "🤣" | "😆" => (REACT_LAUGH, None),
        "‼️" | "‼" | "❗" | "😮" | "😲" => (REACT_EMPHASIZE, None),
        "❓" | "❔" | "?" => (REACT_QUESTION, None),
        other if !other.is_empty() => (REACT_EMOJI, Some(other.to_string())),
        _ => (REACT_LIKE, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpim_envelope_unwraps_replies_and_text() {
        let cpim = concat!(
            "NS: gsma <http://www.gsma.com>\r\n",
            "gsma.Reference-ID: msg-orig-1\r\n",
            "gsma.Reference-Type: Reply\r\n",
            "\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "Sounds good!"
        );
        let tm = TachygramMessage {
            contents: vec![TachygramContent {
                mime_type: "message/cpim".into(),
                content: cpim.as_bytes().to_vec(),
            }],
            headers: vec![],
        };
        assert_eq!(
            decode_tachygram_message(&tm),
            DecodedRcsContent::Text {
                text: "Sounds good!".into(),
                reply_to: Some("msg-orig-1".into()),
            }
        );
    }

    #[test]
    fn reaction_roundtrip() {
        let tm = build_reaction_message("orig-42", REACT_HEART, None, true);
        assert_eq!(
            decode_tachygram_message(&tm),
            DecodedRcsContent::Reaction {
                target_id: "orig-42".into(),
                reaction: REACT_HEART,
                emoji: None,
                enable: true,
            }
        );
    }

    #[test]
    fn edit_and_delete_gsma_roundtrip() {
        let edit_tm = build_edit_message("orig-99", "Corrected text", 1700000000000);
        assert_eq!(edit_tm.header("Reference-Type"), Some("Edit"));
        assert_eq!(edit_tm.header("Reference-ID"), Some("orig-99"));
        assert_eq!(edit_tm.header("Edited-Message-Id"), Some("orig-99"));
        assert_eq!(
            decode_tachygram_message(&edit_tm),
            DecodedRcsContent::Edit {
                target_id: "orig-99".into(),
                new_text: "Corrected text".into(),
            }
        );

        let del_tm = build_delete_message("orig-100");
        assert_eq!(
            decode_tachygram_message(&del_tm),
            DecodedRcsContent::Unsend {
                target_id: "orig-100".into(),
            }
        );
    }

    #[test]
    fn geolocation_and_vcard_and_imdn_decode() {
        let geo = r#"<?xml version="1.0" encoding="UTF-8"?>
<rcspushlocation id="123" label="Coffee Shop" xmlns="urn:gsma:params:xml:ns:rcs:rcs:geolocation">
  <gml:Point><gml:pos>33.4484 -112.0740</gml:pos></gml:Point>
</rcspushlocation>"#;
        let tm_geo = TachygramMessage {
            contents: vec![TachygramContent {
                mime_type: MIME_GEO_PUSH.into(),
                content: geo.as_bytes().to_vec(),
            }],
            headers: vec![],
        };
        assert_eq!(
            decode_tachygram_message(&tm_geo),
            DecodedRcsContent::Location {
                lat: 33.4484,
                lon: -112.074,
                label: "Coffee Shop".into(),
                reply_to: None,
            }
        );

        let vcf = b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Jane Doe\r\nTEL:+16025551234\r\nEND:VCARD\r\n";
        let tm_vcf = TachygramMessage {
            contents: vec![TachygramContent {
                mime_type: MIME_VCARD.into(),
                content: vcf.to_vec(),
            }],
            headers: vec![],
        };
        assert_eq!(
            decode_tachygram_message(&tm_vcf),
            DecodedRcsContent::VCard {
                name: "Jane Doe.vcf".into(),
                data: vcf.to_vec(),
                reply_to: None,
            }
        );

        let imdn = build_delivery_imdn("m-1", "2026-12-13T00:00:00Z");
        let xml = String::from_utf8_lossy(&imdn.contents[0].content);
        assert!(xml.contains("<delivered/>"));
        assert!(!xml.contains("display"));
        assert_eq!(
            decode_tachygram_message(&imdn),
            DecodedRcsContent::DeliveryReceipt {
                message_id: "m-1".into(),
                status: "delivered".into(),
            }
        );
    }

    #[test]
    fn mls_mime_dispatches_binary_payload_intact() {
        let bin = vec![0x00, 0x01, 0xFE, 0xFF, 0x42];
        let tm = TachygramMessage {
            contents: vec![TachygramContent {
                mime_type: MIME_MLS.into(),
                content: bin.clone(),
            }],
            headers: vec![],
        };
        assert_eq!(
            decode_tachygram_message(&tm),
            DecodedRcsContent::MlsPayload {
                mime_type: MIME_MLS.into(),
                payload: bin,
            }
        );
    }

    #[test]
    fn wrap_and_unwrap_cpim_roundtrip() {
        let inner = build_text_message("Hello MLS CPIM!", Some("prev-99"));
        let cpim = wrap_cpim_bytes(
            "tel:+15550100001",
            "tel:+15550100002",
            "msg-42",
            "2026-12-13T09:00:00Z",
            &inner,
        );
        let unwrapped = unwrap_cpim_bytes(&cpim).unwrap();
        assert_eq!(
            decode_tachygram_message(&unwrapped),
            DecodedRcsContent::Text {
                text: "Hello MLS CPIM!".into(),
                reply_to: Some("prev-99".into()),
            }
        );
    }
}
