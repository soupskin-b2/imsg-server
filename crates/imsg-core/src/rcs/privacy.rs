//! Privacy-hardening helpers for RCS provider communications.
//!
//! Ensures ONLY the minimum data required for message delivery is ever sent to
//! Google Tachygram / Copper HTTP FT servers:
//! - Losslessly strips ALL EXIF, GPS, XMP, IPTC, ICC, camera serial, thumbnail,
//!   and comment metadata from outgoing JPEG and PNG images in pure Rust.
//! - Sanitizes outgoing filenames so local timestamps, device names, or paths
//!   are never leaked to third-party servers.
//! - Restricts Google `Authorization: Bearer` tokens strictly to `*.googleapis.com`
//!   HTTPS hosts when downloading incoming RCS attachments.

use std::path::Path;

/// Returns true ONLY when `url` is an HTTPS URL on a `*.googleapis.com` host.
/// Prevents leaking the user's Google Tachyon auth token to carrier/third-party FT servers.
pub fn is_google_https_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority.split(':').next().unwrap_or("").to_ascii_lowercase();
    host == "googleapis.com" || host.ends_with(".googleapis.com")
}

/// Replaces revealing filenames (e.g. `IMG_20261213_001522_XP3800.jpg`) with a
/// generic extension-matched name (`photo.jpg`, `video.mp4`, `audio.m4a`, etc.).
pub fn sanitize_upload_filename(orig_name: &str, mime_type: &str) -> String {
    let mime = mime_type
        .split(';')
        .next()
        .unwrap_or(mime_type)
        .trim()
        .to_ascii_lowercase();
    match mime.as_str() {
        "image/jpeg" | "image/jpg" => "photo.jpg".into(),
        "image/png" => "image.png".into(),
        "image/gif" => "image.gif".into(),
        "image/webp" => "image.webp".into(),
        "video/mp4" => "video.mp4".into(),
        "video/3gpp" => "video.3gp".into(),
        "video/quicktime" => "video.mov".into(),
        "audio/mp4" | "audio/m4a" | "audio/aac" => "audio.m4a".into(),
        "audio/mpeg" => "audio.mp3".into(),
        "audio/ogg" | "application/ogg" => "audio.ogg".into(),
        "audio/amr" => "audio.amr".into(),
        "text/vcard" | "text/x-vcard" => "contact.vcf".into(),
        "application/pdf" => "document.pdf".into(),
        _ => {
            let ext = Path::new(orig_name)
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| {
                    e.chars()
                        .filter(|c| c.is_ascii_alphanumeric())
                        .take(8)
                        .collect::<String>()
                        .to_ascii_lowercase()
                })
                .unwrap_or_default();
            if ext.is_empty() {
                "file.bin".into()
            } else {
                format!("file.{}", ext)
            }
        }
    }
}

/// Losslessly strips EXIF/GPS/XMP/IPTC/comment metadata from JPEG or PNG bytes.
/// Returns original bytes untouched for non-JPEG/PNG formats or malformed input.
pub fn strip_image_metadata(data: &[u8], mime_type: &str) -> Vec<u8> {
    let mime = mime_type
        .split(';')
        .next()
        .unwrap_or(mime_type)
        .trim()
        .to_ascii_lowercase();
    if mime == "image/jpeg" || mime == "image/jpg" || data.starts_with(&[0xFF, 0xD8]) {
        if let Some(clean) = strip_jpeg_metadata(data) {
            return clean;
        }
    }
    if mime == "image/png" || data.starts_with(b"\x89PNG\r\n\x1a\n") {
        if let Some(clean) = strip_png_metadata(data) {
            return clean;
        }
    }
    data.to_vec()
}

/// Strips all `APP1..APP15` (EXIF, GPS, XMP, ICC, Adobe, thumbnails) and `COM` (comments)
/// from a JPEG byte stream while preserving image quality losslessly.
pub fn strip_jpeg_metadata(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&[0xFF, 0xD8]); // SOI
    let mut i = 2;

    while i + 1 < data.len() {
        // Skip fill 0xFF bytes
        if data[i] != 0xFF {
            return None;
        }
        while i < data.len() && data[i] == 0xFF {
            i += 1;
        }
        if i >= data.len() {
            break;
        }
        let marker = data[i];
        i += 1;

        // EOI
        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            return Some(out);
        }
        // Standalone markers without length (RST0..RST7, TEM)
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            out.extend_from_slice(&[0xFF, marker]);
            continue;
        }
        if i + 2 > data.len() {
            return None;
        }
        let seg_len = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > data.len() {
            return None;
        }
        let seg_end = i + seg_len;

        // SOS (0xDA): copy header + remaining entropy-coded scan data through EOI
        if marker == 0xDA {
            out.extend_from_slice(&[0xFF, 0xDA]);
            out.extend_from_slice(&data[i..]);
            return Some(out);
        }

        // Drop APP1..APP15 (0xE1..=0xEF: EXIF/GPS/XMP/IPTC/ICC) and COM (0xFE).
        // Keep APP0 (JFIF) and all quantization/Huffman/frame markers.
        let drop = (0xE1..=0xEF).contains(&marker) || marker == 0xFE;
        if !drop {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&data[i..seg_end]);
        }
        i = seg_end;
    }
    Some(out)
}

/// Strips all ancillary metadata chunks (`tEXt`, `zTXt`, `iTXt`, `eXIf`, `tIME`, `pHYs`, etc.)
/// from a PNG stream, preserving only critical chunks (`IHDR`, `PLTE`, `IDAT`, `IEND`) and `tRNS`.
pub fn strip_png_metadata(data: &[u8]) -> Option<Vec<u8>> {
    const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if data.len() < 8 || &data[..8] != SIG {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(SIG);
    let mut i = 8;
    let mut saw_iend = false;

    while i + 12 <= data.len() {
        let len = u32::from_be_bytes(data[i..i + 4].try_into().ok()?) as usize;
        let ctype = &data[i + 4..i + 8];
        let total = 12usize.checked_add(len)?;
        if i + total > data.len() {
            return None;
        }
        let keep = matches!(ctype, b"IHDR" | b"PLTE" | b"IDAT" | b"IEND" | b"tRNS");
        if keep {
            out.extend_from_slice(&data[i..i + total]);
        }
        i += total;
        if ctype == b"IEND" {
            saw_iend = true;
            break;
        }
    }
    if saw_iend {
        Some(out)
    } else {
        None
    }
}

/// Redacts an E.164 phone number for log lines (keeps only last 4 digits, e.g. `***0199`).
pub fn redact_phone(phone: &str) -> String {
    let trimmed = phone.trim();
    if trimmed.len() <= 4 {
        return "***".into();
    }
    format!("***{}", &trimmed[trimmed.len() - 4..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn google_url_check_blocks_third_party_token_leak() {
        assert!(is_google_https_url("https://rcs-copper-us.googleapis.com/blob/123"));
        assert!(is_google_https_url("https://rcs-copper-optimized-us.googleapis.com:443/x"));
        assert!(!is_google_https_url("http://rcs-copper-us.googleapis.com/blob/123"));
        assert!(!is_google_https_url("https://evil.googleapis.com.attacker.test/x"));
        assert!(!is_google_https_url("https://ft.carrier.example.net/blob/123"));
    }

    #[test]
    fn jpeg_exif_and_com_are_stripped_losslessly() {
        let mut jpg = Vec::new();
        jpg.extend_from_slice(&[0xFF, 0xD8]); // SOI
        // APP1 EXIF with fake GPS string
        let exif = b"Exif\0\0GPS_LAT_33.4484_LON_-112.0740";
        jpg.extend_from_slice(&[0xFF, 0xE1]);
        jpg.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
        jpg.extend_from_slice(exif);
        // COM comment
        let com = b"Sonim XP3800 Secret";
        jpg.extend_from_slice(&[0xFF, 0xFE]);
        jpg.extend_from_slice(&((com.len() + 2) as u16).to_be_bytes());
        jpg.extend_from_slice(com);
        // DQT (must keep)
        jpg.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x04, 0x01, 0x02]);
        // SOS + scan data + EOI
        jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x03, 0x00, 0x11, 0x22, 0xFF, 0xD9]);

        let clean = strip_jpeg_metadata(&jpg).unwrap();
        assert!(!clean.windows(3).any(|w| w == b"GPS"));
        assert!(!clean.windows(5).any(|w| w == b"Sonim"));
        // DQT + SOS + EOI preserved
        assert!(clean.windows(2).any(|w| w == [0xFF, 0xDB]));
        assert!(clean.windows(2).any(|w| w == [0xFF, 0xDA]));
        assert!(clean.ends_with(&[0xFF, 0xD9]));
    }

    #[test]
    fn png_text_and_exif_chunks_are_stripped() {
        fn chunk(ctype: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            v.extend_from_slice(ctype);
            v.extend_from_slice(payload);
            v.extend_from_slice(&[0, 0, 0, 0]); // dummy crc
            v
        }
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&chunk(b"IHDR", &[0; 13]));
        png.extend_from_slice(&chunk(b"tEXt", b"Author\0SecretUser"));
        png.extend_from_slice(&chunk(b"eXIf", b"GPS_COORDS"));
        png.extend_from_slice(&chunk(b"IDAT", b"pixels"));
        png.extend_from_slice(&chunk(b"IEND", b""));

        let clean = strip_png_metadata(&png).unwrap();
        assert!(!clean.windows(6).any(|w| w == b"Secret"));
        assert!(!clean.windows(3).any(|w| w == b"GPS"));
        assert!(clean.windows(4).any(|w| w == b"IHDR"));
        assert!(clean.windows(6).any(|w| w == b"pixels"));
        assert!(clean.windows(4).any(|w| w == b"IEND"));
    }

    #[test]
    fn filename_sanitization() {
        assert_eq!(sanitize_upload_filename("IMG_20261213_001522_XP3800.JPG", "image/jpeg"), "photo.jpg");
        assert_eq!(sanitize_upload_filename("VID_home_address.mp4", "video/mp4"), "video.mp4");
        assert_eq!(sanitize_upload_filename("secret_tax_2026.pdf", "application/pdf"), "document.pdf");
    }
}
