//! Finite, one-connection IPC reference bridge for an existing trusted host.
//! It is not a standalone production receiver or policy engine.
use std::{net::SocketAddr, path::Path, time::Duration};
use justtp_quic::{client_config_profile, connect, exchange, peer_certificate, receive,
    server_config_profile, Profile, Result, MAX_ACK, MAX_WIRE};
use quinn::Endpoint;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
const LIMIT: Duration = Duration::from_secs(30);
const CERT_LIMIT: usize = 65536;

async fn read_frame<R: AsyncRead + Unpin>(input: &mut R, max: usize) -> Result<Option<Vec<u8>>> {
    let mut first = [0u8; 1];
    if input.read(&mut first).await? == 0 { return Ok(None); }
    let mut tail = [0u8; 3];
    input.read_exact(&mut tail).await?;
    let n = u32::from_be_bytes([first[0], tail[0], tail[1], tail[2]]) as usize;
    if n == 0 || n > max { return Err("IPC frame size".into()); }
    let mut body = vec![0; n];
    input.read_exact(&mut body).await?;
    Ok(Some(body))
}
async fn write_frame<W: AsyncWrite + Unpin>(out: &mut W, body: &[u8]) -> Result<()> {
    out.write_u32(u32::try_from(body.len())?).await?;
    out.write_all(body).await?;
    out.flush().await?;
    Ok(())
}
#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 6 { return Err("usage: justtp-quic server ADDR CA CERT KEY | client ADDR CA CERT KEY NAME".into()); }
    let addr: SocketAddr = args[2].parse()?;
    let ca = Path::new(&args[3]);
    let cert = Path::new(&args[4]);
    let key = Path::new(&args[5]);
    let profile = Profile::parse(&std::env::var("JUSTTP_QUIC_PROFILE").unwrap_or_else(|_| "stock".to_owned()))?;
    let report = std::env::var("JUSTTP_QUIC_METRICS").as_deref() == Ok("1");
    let mut input = tokio::io::stdin();
    let mut out = tokio::io::stdout();
    match args[1].as_str() {
        "server" if args.len() == 6 => {
            if addr.ip().is_unspecified() { return Err("specific bind address required".into()); }
            let endpoint = Endpoint::server(server_config_profile(ca, cert, key, profile)?, addr)?;
            eprintln!("READY {}", endpoint.local_addr()?);
            let incoming = tokio::time::timeout(LIMIT, endpoint.accept()).await?.ok_or("endpoint closed")?;
            let connection = tokio::time::timeout(LIMIT, incoming).await??;
            let peer = peer_certificate(&connection)?;
            if peer.is_empty() || peer.len() > CERT_LIMIT { return Err("peer certificate size".into()); }
            for _ in 0..128 {
                let request = match receive(&connection).await {
                    Ok(v) => v,
                    Err(e) => {
                        if connection.close_reason().is_some_and(|r| matches!(r, quinn::ConnectionError::ApplicationClosed(ref c) if c.error_code == 0u32.into())) { break; }
                        return Err(e);
                    }
                };
                tokio::time::timeout(LIMIT, async {
                    write_frame(&mut out, &peer).await?;
                    write_frame(&mut out, &request.body).await
                }).await??;
                let ack = tokio::time::timeout(LIMIT, read_frame(&mut input, MAX_ACK)).await??.ok_or("host closed before receipt")?;
                request.reply(&ack).await?;
            }
            if report { metrics(&connection); }
            endpoint.wait_idle().await;
        }
        "client" if args.len() == 7 => {
            let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
            let mut endpoint = Endpoint::client(bind.parse()?)?;
            endpoint.set_default_client_config(client_config_profile(ca, cert, key, profile)?);
            let connection = connect(&endpoint, addr, &args[6]).await?;
            eprintln!("READY");
            for _ in 0..128 {
                let Some(body) = tokio::time::timeout(LIMIT, read_frame(&mut input, MAX_WIRE)).await?? else { break; };
                let ack = exchange(&connection, &body).await?;
                tokio::time::timeout(LIMIT, write_frame(&mut out, &ack)).await??;
            }
            if report { metrics(&connection); }
            connection.close(0u32.into(), b"complete");
            endpoint.wait_idle().await;
        }
        _ => return Err("invalid bridge arguments".into())
    }
    Ok(())
}

// Exactly one final, bounded metrics line. No identities, payloads or secrets.
fn metrics(connection: &quinn::Connection) {
    let s = connection.stats();
    eprintln!("METRICS rtt_us={} min_rtt_us={} sent={} lost={} tx_bytes={} rx_bytes={} congestion={} blocked_bidi={} blocked_data={} ack_frames={} mtu={}",
        s.path.rtt.as_micros(), s.path.min_rtt.as_micros(), s.path.sent_packets,
        s.path.lost_packets, s.udp_tx.bytes, s.udp_rx.bytes, s.path.congestion_events,
        s.frame_tx.streams_blocked_bidi, s.frame_tx.stream_data_blocked,
        s.frame_tx.acks, s.path.current_mtu);
}
