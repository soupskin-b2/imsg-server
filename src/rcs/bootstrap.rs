//! Authenticated HTTPS delivery & SHA-256 verification of temporary RCS bootstrap APKs.
//!
//! A clean XP3800 running Messages Improved (`WaveRcsProvisioner`) does not need any Google
//! packages pre-installed or manually pushed via ADB. When the user runs `Set up RCS`, the
//! phone downloads `gsf.apk`, `gms.apk`, and `bugle_bootstrap.apk` on demand from its paired
//! `imsg-server` over authenticated TLS (`GET /rcs-bootstrap/<name>`, `Authorization: Bearer`),
//! verifies SHA-256, runs headless registration under the OS-side `GmsCompatShim`, and then
//! removes both the temporary Google apps and the downloaded APKs.

use crate::push::Hub;
use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use futures_util::stream;
use hyper::{header, Body, Response, StatusCode};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::AsyncReadExt;

pub struct BootstrapApkSpec {
    pub filename: &'static str,
    pub package: &'static str,
    pub version_hint: &'static str,
    pub expected_sha256: &'static str,
    pub alt_filenames: &'static [&'static str],
}

/// Verified genuine Google-signed ARM32 (armeabi-v7a) APKs tested on Sonim XP3800 (Android 8.1).
pub const BOOTSTRAP_SPECS: &[BootstrapApkSpec] = &[
    BootstrapApkSpec {
        filename: "gsf.apk",
        package: "com.google.android.gsf",
        version_hint: "8.0.0 (API 26/27)",
        expected_sha256: "20a2ce3c44305a20c6d6c2d6805152083a15b15c5b1defc81dd64d4167806e69",
        alt_filenames: &["gsf.apk", "GoogleServicesFramework.apk"],
    },
    BootstrapApkSpec {
        filename: "gms.apk",
        package: "com.google.android.gms",
        version_hint: "26.49.31 (040400, armeabi-v7a)",
        expected_sha256: "85a10559364093015b65fd7664c09bfed3a1295c3f76050356dc6c0e927d4f4c",
        alt_filenames: &["gms.apk", "gms26.apk", "GmsCore.apk"],
    },
    BootstrapApkSpec {
        filename: "bugle_bootstrap.apk",
        package: "com.google.android.apps.messaging",
        version_hint: "messages.android_20230529_03_RC01 (armeabi-v7a)",
        expected_sha256: "a3a63f77f74f4674da77ac279151452ee30ba43e1de767457047373879ea7b9d",
        alt_filenames: &["bugle_bootstrap.apk", "bugle23.apk", "bugle.apk"],
    },
];

pub fn lookup_spec(filename: &str) -> Option<&'static BootstrapApkSpec> {
    BOOTSTRAP_SPECS.iter().find(|s| s.filename == filename)
}

pub fn sha256_file(path: &Path) -> Result<(u64, String)> {
    let mut f = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    let mut first4 = [0u8; 4];
    let mut got_first = 0usize;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if got_first < 4 {
            let take = (4 - got_first).min(n);
            first4[got_first..got_first + take].copy_from_slice(&buf[..take]);
            got_first += take;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    if got_first < 4 || &first4 != b"PK\x03\x04" {
        bail!("{} is not a valid APK/ZIP archive", path.display());
    }
    Ok((total, hex::encode(hasher.finalize())))
}

#[derive(Debug, Clone, Serialize)]
pub struct ManifestEntry {
    pub filename: String,
    pub package: String,
    pub version_hint: String,
    pub expected_sha256: String,
    pub present: bool,
    pub size: u64,
    pub sha256: String,
    pub pinned_match: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BootstrapManifest {
    pub ready: bool,
    pub files: Vec<ManifestEntry>,
}

pub fn inspect_bootstrap_dir(dir: &Path) -> BootstrapManifest {
    let mut files = Vec::with_capacity(BOOTSTRAP_SPECS.len());
    let mut all_present = true;
    for spec in BOOTSTRAP_SPECS {
        let p = dir.join(spec.filename);
        let entry = match sha256_file(&p) {
            Ok((size, sha256)) => {
                let pinned_match = sha256.eq_ignore_ascii_case(spec.expected_sha256);
                ManifestEntry {
                    filename: spec.filename.to_string(),
                    package: spec.package.to_string(),
                    version_hint: spec.version_hint.to_string(),
                    expected_sha256: spec.expected_sha256.to_string(),
                    present: true,
                    size,
                    sha256,
                    pinned_match,
                }
            }
            Err(_) => {
                all_present = false;
                ManifestEntry {
                    filename: spec.filename.to_string(),
                    package: spec.package.to_string(),
                    version_hint: spec.version_hint.to_string(),
                    expected_sha256: spec.expected_sha256.to_string(),
                    present: false,
                    size: 0,
                    sha256: String::new(),
                    pinned_match: false,
                }
            }
        };
        files.push(entry);
    }
    BootstrapManifest {
        ready: all_present,
        files,
    }
}

pub fn stage_single_apk(
    bootstrap_dir: &Path,
    spec: &BootstrapApkSpec,
    src: &Path,
    allow_unpinned: bool,
) -> Result<(u64, String)> {
    let (size, sha256) = sha256_file(src)?;
    if !allow_unpinned && !sha256.eq_ignore_ascii_case(spec.expected_sha256) {
        bail!(
            "{}: SHA-256 mismatch!\n  got:      {}\n  expected: {}\n(pass --allow-unpinned only if you intentionally supplied a different verified Google APK build)",
            spec.filename,
            sha256,
            spec.expected_sha256
        );
    }
    fs::create_dir_all(bootstrap_dir)
        .with_context(|| format!("failed to create {}", bootstrap_dir.display()))?;
    let dest = bootstrap_dir.join(spec.filename);
    let tmp = bootstrap_dir.join(format!(".{}.tmp", spec.filename));
    fs::copy(src, &tmp).with_context(|| format!("failed to copy {} -> {}", src.display(), tmp.display()))?;
    fs::rename(&tmp, &dest)
        .with_context(|| format!("failed to place {}", dest.display()))?;
    Ok((size, sha256))
}

pub fn stage_from_dir(bootstrap_dir: &Path, src_dir: &Path, allow_unpinned: bool) -> Result<()> {
    for spec in BOOTSTRAP_SPECS {
        let found = spec
            .alt_filenames
            .iter()
            .map(|n| src_dir.join(n))
            .find(|p| p.is_file());
        let Some(src) = found else {
            bail!(
                "missing {} in {} (looked for: {})",
                spec.filename,
                src_dir.display(),
                spec.alt_filenames.join(", ")
            );
        };
        let (size, sha) = stage_single_apk(bootstrap_dir, spec, &src, allow_unpinned)?;
        println!(
            "  OK  {:20} {:>11} bytes  sha256={}  ({})",
            spec.filename,
            size,
            &sha[..16],
            if sha.eq_ignore_ascii_case(spec.expected_sha256) {
                "pinned"
            } else {
                "unpinned"
            }
        );
    }
    Ok(())
}

pub async fn fetch_from_base_url(
    bootstrap_dir: &Path,
    base_url: &str,
    allow_unpinned: bool,
) -> Result<()> {
    let base = base_url.trim_end_matches('/');
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(300))
        .build()?;
    fs::create_dir_all(bootstrap_dir)?;
    for spec in BOOTSTRAP_SPECS {
        let url = format!("{}/{}", base, spec.filename);
        println!("Downloading {} ...", url);
        let mut resp = client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {} failed", url))?;
        if !resp.status().is_success() {
            bail!("GET {} returned HTTP {}", url, resp.status());
        }
        let tmp = bootstrap_dir.join(format!(".{}.dl.tmp", spec.filename));
        let mut out = File::create(&tmp)?;
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        while let Some(chunk) = resp.chunk().await? {
            out.write_all(&chunk)?;
            hasher.update(&chunk);
            total += chunk.len() as u64;
        }
        out.flush()?;
        drop(out);
        let sha = hex::encode(hasher.finalize());
        if !allow_unpinned && !sha.eq_ignore_ascii_case(spec.expected_sha256) {
            let _ = fs::remove_file(&tmp);
            bail!(
                "{}: downloaded SHA-256 mismatch!\n  got:      {}\n  expected: {}",
                spec.filename,
                sha,
                spec.expected_sha256
            );
        }
        let dest = bootstrap_dir.join(spec.filename);
        fs::rename(&tmp, &dest)?;
        println!(
            "  OK  {:20} {:>11} bytes  sha256={}",
            spec.filename,
            total,
            &sha[..16]
        );
    }
    Ok(())
}

/// Handles `GET /rcs-bootstrap/manifest.json` and `GET /rcs-bootstrap/<name>` over the
/// existing authenticated HTTPS port 443 listener.
pub async fn handle_http_get(
    path: &str,
    bearer: Option<&str>,
    hub: &Arc<Hub>,
    bootstrap_dir: Option<&PathBuf>,
) -> Response<Body> {
    let Some(token) = bearer else {
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .body(Body::empty())
            .unwrap();
    };
    if hub.authenticate(token.as_bytes()).is_none() {
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .body(Body::empty())
            .unwrap();
    }
    let Some(dir) = bootstrap_dir else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("RCS is not enabled on this server\n"))
            .unwrap();
    };

    let sub = path.strip_prefix("/rcs-bootstrap/").unwrap_or("");
    if sub == "manifest.json" {
        let dir_owned = dir.clone();
        let manifest = tokio::task::spawn_blocking(move || inspect_bootstrap_dir(&dir_owned))
            .await
            .unwrap_or_else(|_| BootstrapManifest {
                ready: false,
                files: Vec::new(),
            });
        let body = serde_json::to_vec(&manifest).unwrap_or_else(|_| b"{}".to_vec());
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_LENGTH, body.len().to_string())
            .body(Body::from(body))
            .unwrap();
    }

    // Strict allowlist — no path traversal possible.
    let Some(spec) = lookup_spec(sub) else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap();
    };

    let file_path = dir.join(spec.filename);
    let file_path_hash = file_path.clone();
    let Ok(Ok((size, sha256))) =
        tokio::task::spawn_blocking(move || sha256_file(&file_path_hash)).await
    else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from(format!(
                "{} is not staged on the server (run `imsg-server rcs-bootstrap`)\n",
                spec.filename
            )))
            .unwrap();
    };

    let Ok(file) = tokio::fs::File::open(&file_path).await else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap();
    };

    let byte_stream = stream::unfold(file, |mut f| async move {
        let mut buf = vec![0u8; 65536];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<Bytes, std::io::Error>(Bytes::from(buf)), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/vnd.android.package-archive")
        .header(header::CONTENT_LENGTH, size.to_string())
        .header("X-Content-SHA256", sha256)
        .body(Body::wrap_stream(byte_stream))
        .unwrap()
}

pub fn print_status(bootstrap_dir: &Path) -> Result<()> {
    let manifest = inspect_bootstrap_dir(bootstrap_dir);
    println!("RCS bootstrap directory: {}", bootstrap_dir.display());
    for e in &manifest.files {
        if e.present {
            println!(
                "  [OK]      {:20} {:>11} bytes  sha256={}  ({})",
                e.filename,
                e.size,
                &e.sha256[..16],
                if e.pinned_match {
                    "matches pinned hash"
                } else {
                    "custom/unpinned hash"
                }
            );
        } else {
            println!(
                "  [MISSING] {:20} ({} {})\n            expected sha256: {}",
                e.filename, e.package, e.version_hint, e.expected_sha256
            );
        }
    }
    if manifest.ready {
        println!("\nReady: paired phones will automatically download these APKs during RCS setup.");
    } else {
        println!(
            "\nNot ready: stage the 3 genuine Google ARM32 APKs with:\n  imsg-server rcs-bootstrap import --dir <folder-with-apks>\n  (or `imsg-server rcs-bootstrap fetch --base-url <https://your-mirror/...>`)"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppleConfig, ClientConfig, Config, MediaConfig, RcsConfig, RenewalConfig};
    use hyper::body::to_bytes;

    fn test_hub(dir: &Path, token_hex: &str) -> Arc<Hub> {
        let token_sha256 = hex::encode(Sha256::digest(token_hex.as_bytes()));
        let cfg = Config {
            server_name: "localhost".into(),
            listen_addrs: vec!["127.0.0.1:0".into()],
            cert_path: dir.join("cert.pem"),
            key_path: dir.join("key.pem"),
            state_dir: dir.join("state"),
            apple_dir: dir.join("apple"),
            apple: AppleConfig { enabled: false },
            rcs: RcsConfig {
                enabled: true,
                rcs_dir: Some(dir.join("rcs")),
                bootstrap_dir: Some(dir.join("bootstrap")),
                ..Default::default()
            },
            tls12_fallback: true,
            preferred_handle: None,
            wakeup: None,
            relay: None,
            renewal: RenewalConfig::default(),
            media: MediaConfig::default(),
            clients: vec![ClientConfig {
                id: "xp3800".into(),
                token_sha256,
            }],
            path: dir.join("config.toml"),
        };
        Arc::new(Hub::new(&cfg).expect("hub"))
    }

    #[tokio::test]
    async fn bootstrap_http_auth_allowlist_and_streaming() {
        let tmp = std::env::temp_dir().join(format!("imsg_boot_test_{}", uuid::Uuid::new_v4()));
        let bdir = tmp.join("bootstrap");
        fs::create_dir_all(&bdir).unwrap();
        let fake_apk = b"PK\x03\x04dummy-apk-payload-for-test";
        fs::write(bdir.join("gsf.apk"), fake_apk).unwrap();

        let token = "0123456789abcdef0123456789abcdef";
        let hub = test_hub(&tmp, token);

        // Unauthorized without token
        let r_unauth = handle_http_get("/rcs-bootstrap/gsf.apk", None, &hub, Some(&bdir)).await;
        assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);

        // Unauthorized with bad token
        let r_bad = handle_http_get("/rcs-bootstrap/gsf.apk", Some("deadbeef"), &hub, Some(&bdir)).await;
        assert_eq!(r_bad.status(), StatusCode::UNAUTHORIZED);

        // Path traversal rejected (404)
        let r_trav = handle_http_get("/rcs-bootstrap/../config.toml", Some(token), &hub, Some(&bdir)).await;
        assert_eq!(r_trav.status(), StatusCode::NOT_FOUND);

        // Manifest reports gsf.apk present and ready=false (other 2 missing)
        let r_man = handle_http_get("/rcs-bootstrap/manifest.json", Some(token), &hub, Some(&bdir)).await;
        assert_eq!(r_man.status(), StatusCode::OK);
        let man_bytes = to_bytes(r_man.into_body()).await.unwrap();
        let man_json: serde_json::Value = serde_json::from_slice(&man_bytes).unwrap();
        assert_eq!(man_json["ready"], false);
        assert_eq!(man_json["files"][0]["filename"], "gsf.apk");
        assert_eq!(man_json["files"][0]["present"], true);

        // Streaming APK download returns exact bytes + SHA-256 header
        let r_apk = handle_http_get("/rcs-bootstrap/gsf.apk", Some(token), &hub, Some(&bdir)).await;
        assert_eq!(r_apk.status(), StatusCode::OK);
        let expected_sha = hex::encode(Sha256::digest(fake_apk));
        assert_eq!(
            r_apk.headers().get("X-Content-SHA256").unwrap().to_str().unwrap(),
            expected_sha
        );
        let body = to_bytes(r_apk.into_body()).await.unwrap();
        assert_eq!(body.as_ref(), fake_apk);

        let _ = fs::remove_dir_all(&tmp);
    }
}
