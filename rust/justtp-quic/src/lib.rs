//! Native, mutually authenticated carrier for opaque JustTP envelopes.
//! TLS peer proof and delivery are not application or consequence authority.
//! A trusted host must bind the returned certificate fingerprint to its
//! existing recipient policy and return a durable, matching receipt.
use std::{error::Error, io::BufReader, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use quinn::{crypto::rustls::{QuicClientConfig, QuicServerConfig}, ClientConfig, Connection,
    Endpoint, ServerConfig, TransportConfig};
use rustls::{pki_types::{CertificateDer, PrivateKeyDer}, RootCertStore};
use sha2::{Digest, Sha256};

pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
pub const MAX_WIRE: usize = 12 * 1024 * 1024;
pub const MAX_ACK: usize = 65536;
const ALPN: &[u8] = b"justtp/1";
const TIMEOUT: Duration = Duration::from_secs(20);

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let mut reader = BufReader::new(std::fs::File::open(path)?);
    let certs = rustls_pemfile::certs(&mut reader).collect::<std::result::Result<Vec<_>, _>>()?;
    if certs.is_empty() { return Err("missing certificates".into()); }
    Ok(certs)
}
fn private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    rustls_pemfile::private_key(&mut BufReader::new(std::fs::File::open(path)?))?
        .ok_or_else(|| "missing private key".into())
}
fn roots(path: &Path) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in certificates(path)? { roots.add(cert)?; }
    Ok(roots)
}
/// Explicit transport profiles. No change to congestion-window authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile { Stock, StreamCredit, PromptAck }
impl Profile {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "stock" => Ok(Self::Stock),
            "stream-credit" => Ok(Self::StreamCredit),
            "prompt-ack" => Ok(Self::PromptAck),
            _ => Err("unknown QUIC profile".into()),
        }
    }
}
fn transport(profile: Profile) -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    // Only one application request is processed at a time by the bridge.
    // Additional transport credit avoids waiting for the prior stream's
    // final ACK. Bound aggregate advertised receive credit independently.
    config.max_concurrent_bidi_streams(if profile == Profile::Stock {1u32} else {4u32}.into());
    if profile != Profile::Stock {
        config.receive_window((MAX_WIRE as u32).into());
    }
    if profile == Profile::PromptAck {
        let mut ack = quinn::AckFrequencyConfig::default();
        ack.ack_eliciting_threshold(1u32.into())
            .max_ack_delay(Some(Duration::from_millis(5)));
        config.ack_frequency_config(Some(ack));
    }
    config.max_concurrent_uni_streams(0u32.into());
    config.max_idle_timeout(Some(TIMEOUT.try_into().expect("bounded idle timeout")));
    Arc::new(config)
}
pub fn server_config(ca: &Path, cert: &Path, key: &Path) -> Result<ServerConfig> {
    server_config_profile(ca, cert, key, Profile::Stock)
}
pub fn server_config_profile(ca: &Path, cert: &Path, key: &Path, profile: Profile) -> Result<ServerConfig> {
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots(ca)?)).build()?;
    let mut tls = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates(cert)?, private_key(key)?)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.max_early_data_size = 0;
    tls.send_tls13_tickets = 0;
    let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.transport = transport(profile);
    Ok(config)
}
pub fn client_config(ca: &Path, cert: &Path, key: &Path) -> Result<ClientConfig> {
    client_config_profile(ca, cert, key, Profile::Stock)
}
pub fn client_config_profile(ca: &Path, cert: &Path, key: &Path, profile: Profile) -> Result<ClientConfig> {
    let mut tls = rustls::ClientConfig::builder().with_root_certificates(roots(ca)?)
        .with_client_auth_cert(certificates(cert)?, private_key(key)?)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.enable_early_data = false;
    tls.resumption = rustls::client::Resumption::disabled();
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(transport(profile));
    Ok(config)
}
pub fn peer_certificate(connection: &Connection) -> Result<Vec<u8>> {
    let identity = connection.peer_identity().ok_or("missing authenticated peer identity")?;
    let certs = identity.downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| "unexpected peer identity format")?;
    let leaf = certs.first().ok_or("missing peer leaf certificate")?;
    Ok(leaf.as_ref().to_vec())
}
pub fn peer_fingerprint(connection: &Connection) -> Result<[u8; 32]> {
    Ok(Sha256::digest(peer_certificate(connection)?).into())
}
pub async fn connect(endpoint: &Endpoint, addr: SocketAddr, name: &str) -> Result<Connection> {
    let connection = tokio::time::timeout(TIMEOUT, endpoint.connect(addr, name)?).await??;
    peer_fingerprint(&connection)?;
    Ok(connection)
}
/// A single request per bidirectional stream. No automatic retry or reconnect.
pub async fn exchange(connection: &Connection, body: &[u8]) -> Result<Vec<u8>> {
    if body.is_empty() || body.len() > MAX_WIRE { return Err("request size".into()); }
    let result: Result<Vec<u8>> = tokio::time::timeout(TIMEOUT, async {
        let (mut send, mut receive) = connection.open_bi().await?;
        send.write_all(body).await?;
        send.finish()?;
        let ack = receive.read_to_end(MAX_ACK).await?;
        if ack.is_empty() { return Err("empty acknowledgement".into()); }
        Ok(ack)
    }).await.unwrap_or_else(|_| Err("delivery deadline exceeded".into()));
    if result.is_err() { connection.close(1u32.into(), b"delivery uncertain"); }
    result
}
/// Receive bytes and return the verified transport peer fingerprint. The
/// application owns all envelope validation, policy and durable acceptance.
pub async fn receive(connection: &Connection) -> Result<Request> {
    let fingerprint = peer_fingerprint(connection)?;
    let result: Result<Request> = tokio::time::timeout(TIMEOUT, async {
        let (send, mut stream) = connection.accept_bi().await?;
        let body = stream.read_to_end(MAX_WIRE).await?;
        if body.is_empty() { return Err("empty request".into()); }
        Ok(Request { fingerprint, body, send, connection: connection.clone() })
    }).await.unwrap_or_else(|_| Err("receive deadline exceeded".into()));
    if result.is_err() { connection.close(1u32.into(), b"receive failed"); }
    result
}
pub struct Request {
    pub fingerprint: [u8; 32],
    pub body: Vec<u8>,
    send: quinn::SendStream,
    connection: Connection,
}
impl Request {
    pub async fn reply(mut self, ack: &[u8]) -> Result<()> {
        let result: Result<()> = tokio::time::timeout(TIMEOUT, async {
            if ack.is_empty() || ack.len() > MAX_ACK { return Err("ack size".into()); }
            self.send.write_all(ack).await?;
            self.send.finish()?;
            Ok(())
        }).await.unwrap_or_else(|_| Err("reply deadline exceeded".into()));
        if result.is_err() { self.connection.close(1u32.into(), b"reply failed"); }
        result
    }
}
