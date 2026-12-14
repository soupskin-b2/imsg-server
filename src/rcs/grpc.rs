//! Async HTTP/2 gRPC transport for Google's Tachygram backend (`instantmessaging-pa-*.googleapis.com:443`).
//!
//! Uses `h2` + `tokio-rustls` + `webpki-roots` directly (all already in Cargo.lock), supporting both
//! unary RPCs and the long-lived `Messaging/ReceiveMessages` server-streaming RPC.

use crate::rcs::{privacy, wire};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use bytes::{BufMut, Bytes, BytesMut};
use http::{HeaderValue, Method, Request, Uri};
use rustls::pki_types::{ServerName, TrustAnchor};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const BUGLE_API_KEY: &str = "AIzaSyCB5sc4sgRVObMraVTM-ymBkANcjiQXcV0";
const BUGLE_ORIGIN: &str = "android-app://com.google.android.apps.messaging";
const BUGLE_UA: &str = "Bugle/20230529_03_RC01 (ANDROID_CHANNEL)";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const UNARY_TIMEOUT: Duration = Duration::from_secs(25);

fn tls_connector() -> Arc<TlsConnector> {
    let mut roots = rustls::RootCertStore::empty();
    let anchors = webpki_roots::TLS_SERVER_ROOTS.iter().map(|ta| TrustAnchor {
        subject: ta.subject.into(),
        subject_public_key_info: ta.spki.into(),
        name_constraints: ta.name_constraints.map(|nc| nc.into()),
    });
    roots.extend(anchors);
    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(TlsConnector::from(Arc::new(cfg)))
}

async fn connect_h2(
    host: &str,
    port: u16,
) -> Result<(
    h2::client::SendRequest<Bytes>,
    tokio::task::JoinHandle<()>,
)> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .with_context(|| format!("TCP connect timeout to {}:{}", host, port))?
        .with_context(|| format!("TCP connect failed to {}:{}", host, port))?;
    let _ = tcp.set_nodelay(true);

    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("invalid TLS server name '{}'", host))?;
    let tls = tokio::time::timeout(CONNECT_TIMEOUT, tls_connector().connect(server_name, tcp))
        .await
        .with_context(|| format!("TLS handshake timeout to {}", host))?
        .with_context(|| format!("TLS handshake failed to {}", host))?;

    let (send_req, conn) = h2::client::handshake(tls)
        .await
        .context("HTTP/2 handshake failed")?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let ready = send_req.ready().await.context("HTTP/2 client not ready")?;
    Ok((ready, driver))
}

fn build_grpc_request(host: &str, path: &str) -> Result<Request<()>> {
    let url = format!("https://{}{}", host, path);
    if !privacy::is_google_https_url(&url) {
        bail!("refusing to send Google RCS gRPC credentials to non-Google host '{}'", host);
    }
    let uri: Uri = url
        .parse()
        .with_context(|| format!("invalid gRPC URI https://{}{}", host, path))?;
    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("content-type", HeaderValue::from_static("application/grpc"))
        .header("te", HeaderValue::from_static("trailers"))
        .header("user-agent", HeaderValue::from_static(BUGLE_UA))
        .header("x-goog-api-key", HeaderValue::from_static(BUGLE_API_KEY))
        .header("sec-x-google-grpc", HeaderValue::from_static("1"))
        .header("origin", HeaderValue::from_static(BUGLE_ORIGIN))
        .body(())?;
    Ok(req)
}

fn frame_grpc(payload: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(5 + payload.len());
    b.put_u8(0); // uncompressed
    b.put_u32(payload.len() as u32);
    b.put_slice(payload);
    b.freeze()
}

/// Sends a single unary gRPC request and returns the raw response protobuf bytes.
pub async fn grpc_unary(host: &str, port: u16, path: &str, payload: &[u8]) -> Result<Vec<u8>> {
    tokio::time::timeout(UNARY_TIMEOUT, grpc_unary_inner(host, port, path, payload))
        .await
        .with_context(|| format!("gRPC unary timeout on {}", path))?
}

async fn grpc_unary_inner(host: &str, port: u16, path: &str, payload: &[u8]) -> Result<Vec<u8>> {
    let (mut client, driver) = connect_h2(host, port).await?;
    let req = build_grpc_request(host, path)?;
    let (resp_fut, mut send_stream) = client
        .send_request(req, false)
        .context("failed to send gRPC request headers")?;
    send_stream
        .send_data(frame_grpc(payload), true)
        .context("failed to send gRPC request body")?;

    let resp = resp_fut.await.context("failed waiting for gRPC response headers")?;
    let http_status = resp.status();
    let hdr_grpc_status = resp
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let hdr_grpc_msg = resp
        .headers()
        .get("grpc-message")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let hdr_grpc_details = resp
        .headers()
        .get("grpc-status-details-bin")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let mut body_stream = resp.into_body();
    let mut raw = BytesMut::new();
    while let Some(chunk) = body_stream.data().await {
        let chunk = chunk.context("error reading gRPC response data")?;
        let _ = body_stream.flow_control().release_capacity(chunk.len());
        raw.extend_from_slice(&chunk);
    }

    let trailers = body_stream.trailers().await.ok().flatten();
    let grpc_status = trailers
        .as_ref()
        .and_then(|t| t.get("grpc-status"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or(hdr_grpc_status)
        .unwrap_or_default();
    let grpc_msg = trailers
        .as_ref()
        .and_then(|t| t.get("grpc-message"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or(hdr_grpc_msg)
        .unwrap_or_default();
    let grpc_details = trailers
        .as_ref()
        .and_then(|t| t.get("grpc-status-details-bin"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or(hdr_grpc_details);

    driver.abort();

    if !http_status.is_success() {
        bail!("gRPC {} HTTP {}", path, http_status);
    }
    if !grpc_status.is_empty() && grpc_status != "0" {
        if let Some(te) = grpc_details.as_deref().and_then(decode_tachyon_error) {
            bail!(
                "gRPC {} failed: status={} tachyon_error={} message={:?}",
                path,
                grpc_status,
                te,
                grpc_msg
            );
        }
        bail!("gRPC {} failed: status={} message={:?}", path, grpc_status, grpc_msg);
    }
    if raw.len() < 5 {
        return Ok(Vec::new());
    }
    let comp = raw[0];
    let len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
    if comp != 0 {
        bail!("gRPC {} returned compressed frame (flag={})", path, comp);
    }
    if raw.len() < 5 + len {
        bail!("gRPC {} truncated frame: got {} of {}", path, raw.len() - 5, len);
    }
    Ok(raw[5..5 + len].to_vec())
}

/// Active server-streaming gRPC handle (used for `Messaging/ReceiveMessages`).
pub struct GrpcStream {
    body: h2::RecvStream,
    buf: BytesMut,
    driver: tokio::task::JoinHandle<()>,
}

impl GrpcStream {
    pub async fn open(host: &str, port: u16, path: &str, payload: &[u8]) -> Result<Self> {
        let (mut client, driver) = connect_h2(host, port).await?;
        let req = build_grpc_request(host, path)?;
        let (resp_fut, mut send_stream) = client
            .send_request(req, false)
            .context("failed to send streaming gRPC headers")?;
        send_stream
            .send_data(frame_grpc(payload), true)
            .context("failed to send streaming gRPC request")?;

        // Google's ReceiveMessages sends ResponseHeaders alongside the first frame (~10s PONG
        // if idle), so give header wait a 25s timeout.
        let resp = tokio::time::timeout(Duration::from_secs(25), resp_fut)
            .await
            .context("timeout waiting for ReceiveMessages headers")?
            .context("ReceiveMessages response error")?;
        if !resp.status().is_success() {
            driver.abort();
            bail!("ReceiveMessages HTTP {}", resp.status());
        }
        if let Some(st) = resp.headers().get("grpc-status").and_then(|v| v.to_str().ok()) {
            if st != "0" {
                let msg = resp
                    .headers()
                    .get("grpc-message")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                driver.abort();
                bail!("ReceiveMessages rejected: grpc-status={} msg={:?}", st, msg);
            }
        }
        Ok(Self {
            body: resp.into_body(),
            buf: BytesMut::new(),
            driver,
        })
    }

    /// Reads the next protobuf message frame from the stream, or `Ok(None)` on clean EOF.
    pub async fn next_message(&mut self, idle_timeout: Duration) -> Result<Option<Vec<u8>>> {
        loop {
            if self.buf.len() >= 5 {
                let comp = self.buf[0];
                let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
                if self.buf.len() >= 5 + len {
                    if comp != 0 {
                        bail!("compressed gRPC stream frame (flag={}) unsupported", comp);
                    }
                    let _ = self.buf.split_to(5);
                    let msg = self.buf.split_to(len).to_vec();
                    return Ok(Some(msg));
                }
            }
            let chunk = tokio::time::timeout(idle_timeout, self.body.data())
                .await
                .context("ReceiveMessages stream idle timeout (missed PONG)")?;
            match chunk {
                Some(Ok(data)) => {
                    let _ = self.body.flow_control().release_capacity(data.len());
                    self.buf.extend_from_slice(&data);
                }
                Some(Err(e)) => bail!("ReceiveMessages stream error: {}", e),
                None => {
                    if let Ok(Some(tr)) = self.body.trailers().await {
                        if let Some(st) = tr.get("grpc-status").and_then(|v| v.to_str().ok()) {
                            if st != "0" {
                                let msg = tr
                                    .get("grpc-message")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("");
                                bail!("ReceiveMessages closed with grpc-status={} msg={:?}", st, msg);
                            }
                        }
                    }
                    return Ok(None);
                }
            }
        }
    }
}

impl Drop for GrpcStream {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// Decodes a `TachyonError` enum code from a base64 `grpc-status-details-bin` header.
fn decode_tachyon_error(b64: &str) -> Option<String> {
    let raw = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(b64.trim().trim_end_matches('='))
        .ok()?;
    let mut r = wire::ProtoReader::new(&raw);
    while let Ok(Some((fnum, val))) = r.next_field() {
        if let (3, wire::WireVal::Bytes(any_bytes)) = (fnum, val) {
            let mut ar = wire::ProtoReader::new(any_bytes);
            let mut is_tachyon = false;
            let mut inner: Option<&[u8]> = None;
            while let Ok(Some((af, aval))) = ar.next_field() {
                match (af, aval) {
                    (1, wire::WireVal::Bytes(b)) => {
                        if std::str::from_utf8(b)
                            .map(|s| s.ends_with("TachyonError"))
                            .unwrap_or(false)
                        {
                            is_tachyon = true;
                        }
                    }
                    (2, wire::WireVal::Bytes(b)) => inner = Some(b),
                    _ => {}
                }
            }
            if is_tachyon {
                if let Some(payload) = inner {
                    let mut er = wire::ProtoReader::new(payload);
                    while let Ok(Some((ef, eval))) = er.next_field() {
                        if let (1, wire::WireVal::Varint(code)) = (ef, eval) {
                            let name = match code {
                                1 => "UNSPECIFIED",
                                2 => "PREKEY_EXHAUSTED",
                                3 => "INVALID_PHONE_NUMBER",
                                4 => "REGISTRATION_NOT_FOUND",
                                5 => "REGISTRATION_UNAUTHENTICATED",
                                12 => "DESTINATION_NOT_FOUND",
                                29 => "DESTINATION_REGISTRATION_NOT_FOUND",
                                34 => "NEEDS_RCS_REPROVISION",
                                35 => "GROUP_NOT_FOUND",
                                39 => "NEEDS_TACHYGRAM_REGISTER",
                                40 => "DESTINATION_NON_RCS",
                                _ => "OTHER",
                            };
                            return Some(format!("{}({})", name, code));
                        }
                    }
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_tachyon_error_from_status_details() {
        // Real google.rpc.Status containing TachyonError(39 = NEEDS_TACHYGRAM_REGISTER)
        let status_bytes = b"\x08\x03\x12%Request contains an invalid argument.\x1aY\nStype.googleapis.com/google.internal.communications.instantmessaging.v1.TachyonError\x12\x02\x08'";
        let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(status_bytes);
        assert_eq!(
            decode_tachyon_error(&b64).as_deref(),
            Some("NEEDS_TACHYGRAM_REGISTER(39)")
        );
    }
}
