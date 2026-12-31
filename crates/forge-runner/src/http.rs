//! One HTTP/1.1 request written exactly as given: a client library would normalise the path, and that is
//! what some scenarios are about. TLS accepts any certificate (lab devices sign their own; the TLS test
//! reports on it); the address is the one in the signed order, the name is never resolved here.

use anyhow::{Context, Result};
use forge_core::ares::Target;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);
impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> { Ok(ServerCertVerified::assertion()) }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> { rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms) }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> { rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms) }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> { self.0.signature_verification_algorithms.supported_schemes() }
}

pub fn tls_config(versions: &[&'static rustls::SupportedProtocolVersion]) -> rustls::ClientConfig {
    let p = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(p.clone()).with_protocol_versions(versions).expect("ring supports them")
        .dangerous().with_custom_certificate_verifier(Arc::new(AnyCert(p))).with_no_client_auth()
}

pub async fn connect(t: &Target, src: Option<IpAddr>) -> Result<TcpStream> {
    let to = SocketAddr::new(t.ip, t.port);
    let s = if t.ip.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    if let Some(ip) = src { s.bind(SocketAddr::new(ip, 0)).with_context(|| format!("source address {ip}"))?; }
    let c = tokio::time::timeout(Duration::from_secs(5), s.connect(to)).await.context("connection timed out")??;
    c.set_nodelay(true)?;
    Ok(c)
}

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub async fn open(t: &Target, src: Option<IpAddr>, cfg: &Arc<rustls::ClientConfig>) -> Result<Box<dyn Io>> {
    let c = connect(t, src).await?;
    if t.scheme != "https" { return Ok(Box::new(c)); }
    let name = ServerName::try_from(t.host.clone()).context("host name")?;
    Ok(Box::new(tokio::time::timeout(Duration::from_secs(5), tokio_rustls::TlsConnector::from(cfg.clone()).connect(name, c)).await.context("TLS timed out")??))
}

#[derive(Debug, Default)]
pub struct Answer { pub sent: bool, pub code: u16, pub ms: f64, pub error: String, pub body: String }

pub fn authority(t: &Target) -> String {
    let host = if t.host.contains(':') { format!("[{}]", t.host) } else { t.host.clone() };
    if (t.scheme == "https" && t.port == 443) || (t.scheme == "http" && t.port == 80) { host } else { format!("{host}:{}", t.port) }
}

/// `uri` = path and query, byte for byte.
pub async fn send(t: &Target, src: Option<IpAddr>, method: &str, uri: &str, headers: &[(&str, &str)], body: &str) -> Answer {
    let t0 = Instant::now();
    let mut a = Answer::default();
    let r = tokio::time::timeout(Duration::from_secs(12), async {
        let cfg = Arc::new(tls_config(rustls::ALL_VERSIONS));
        let mut c = open(t, src, &cfg).await?;
        let mut head = format!("{method} {uri} HTTP/1.1\r\nHost: {}\r\n", authority(t));
        for (k, v) in headers.iter().filter(|(_, v)| !v.is_empty()) { head += &format!("{k}: {v}\r\n"); }
        if !body.is_empty() { head += &format!("Content-Length: {}\r\n", body.len()); }
        head += "Connection: close\r\n\r\n";
        c.write_all(head.as_bytes()).await?;
        c.write_all(body.as_bytes()).await?;
        c.flush().await?;
        a.sent = true;
        let (mut buf, mut chunk) = (Vec::new(), [0u8; 8192]);
        // A device that closes without answering, or resets in the middle, is an answer too.
        while buf.len() < 65_536 {
            match c.read(&mut chunk).await { Ok(0) => break, Ok(n) => buf.extend_from_slice(&chunk[..n]), Err(e) if buf.is_empty() => return Err(e.into()), Err(_) => break }
        }
        let txt = String::from_utf8_lossy(&buf);
        a.code = txt.split(' ').nth(1).and_then(|c| c.get(..3)).and_then(|c| c.parse().ok()).unwrap_or(0);
        a.body = txt.split_once("\r\n\r\n").map_or(String::new(), |x| x.1.to_string());
        if a.code == 0 { anyhow::bail!("closed without an HTTP answer"); }
        Ok::<_, anyhow::Error>(())
    }).await;
    a.error = match r { Ok(Ok(())) => String::new(), Ok(Err(e)) => format!("{e:#}"), Err(_) => "no answer in 12 seconds".into() };
    a.ms = t0.elapsed().as_secs_f64() * 1000.0;
    a
}
