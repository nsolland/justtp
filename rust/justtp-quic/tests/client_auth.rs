use std::{path::{Path, PathBuf}, process::Command, sync::Arc, time::{Duration, SystemTime, UNIX_EPOCH}};
use quinn::{crypto::rustls::QuicClientConfig, ClientConfig, Endpoint};
use rustls::RootCertStore;
use justtp_quic::server_config;

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}
fn openssl(dir: &Path, args: &[&str]) {
    let output = Command::new("openssl").current_dir(dir).args(args).output().unwrap();
    assert!(output.status.success(), "openssl test fixture failed");
}
fn fixture() -> Fixture {
    use std::os::unix::fs::DirBuilderExt;
    let root = std::env::temp_dir().join(format!("justtp-native-test-{}-{}", std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let result = Fixture(root);
    openssl(&result.0, &["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=test CA",
        "-keyout","ca.key","-out","ca.pem"]);
    openssl(&result.0, &["req","-newkey","rsa:2048","-nodes","-subj","/CN=localhost",
        "-keyout","server.key","-out","server.csr"]);
    std::fs::write(result.0.join("server.ext"), "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n").unwrap();
    openssl(&result.0, &["x509","-req","-in","server.csr","-CA","ca.pem","-CAkey","ca.key",
        "-CAcreateserial","-days","1","-extfile","server.ext","-out","server.pem"]);
    result
}
#[tokio::test]
async fn server_requires_client_certificate_in_tls_handshake() {
    let f = fixture();
    let server = Endpoint::server(server_config(&f.0.join("ca.pem"), &f.0.join("server.pem"),
        &f.0.join("server.key")).unwrap(), "127.0.0.1:0".parse().unwrap()).unwrap();
    let mut roots = RootCertStore::empty();
    let mut pem = std::io::BufReader::new(std::fs::File::open(f.0.join("ca.pem")).unwrap());
    for cert in rustls_pemfile::certs(&mut pem) { roots.add(cert.unwrap()).unwrap(); }
    let mut tls = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    tls.alpn_protocols = vec![b"justtp/1".to_vec()];
    let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap())));
    let server_attempt = async { server.accept().await.unwrap().await };
    let client_attempt = async { client.connect(server.local_addr().unwrap(), "localhost").unwrap().await };
    let (received, _sent) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(server_attempt, client_attempt)
    }).await.expect("handshake timeout");
    assert!(received.is_err(), "server accepted an absent client certificate");
    server.close(0u32.into(), b"test complete");
    client.close(0u32.into(), b"test complete");
}
