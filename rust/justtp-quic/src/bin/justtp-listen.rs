//! Bounded, multi-connection receive bridge for a trusted existing host.
//! No inference, package activation, identity issuance or authority.
use std::{collections::BTreeSet, net::{IpAddr, SocketAddr}, path::Path, time::Duration};
use justtp_quic::{peer_certificate, peer_fingerprint, receive, server_config, Result, MAX_ACK, MAX_WIRE};
use quinn::Endpoint;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const IO: Duration = Duration::from_secs(30);
const LIFE: Duration = Duration::from_secs(300);

fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_loopback() || v.is_private() ||
            (v.octets()[0] == 100 && (64..128).contains(&v.octets()[1])),
        IpAddr::V6(v) => v.is_loopback() || v.is_unique_local(),
    }
}

fn allowed() -> Result<BTreeSet<String>> {
    let raw = std::env::var("JUSTTP_LISTENER_PEERS")?;
    if raw.len() > 65*64 { return Err("peer set size".into()); }
    let mut peers = BTreeSet::new();
    for p in raw.split(',') {
        if p.len()!=64 || !p.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !peers.insert(p.to_owned()) { return Err("invalid peer fingerprint set".into()); }
    }
    if peers.is_empty() || peers.len()>64 { return Err("peer count".into()); }
    Ok(peers)
}
async fn read_frame<R: AsyncRead + Unpin>(input:&mut R,max:usize)->Result<Vec<u8>> {
    let n=input.read_u32().await? as usize;
    if n==0 || n>max { return Err("IPC frame size".into()); }
    let mut b=vec![0;n]; input.read_exact(&mut b).await?; Ok(b)
}
async fn write_frame<W: AsyncWrite+Unpin>(out:&mut W,b:&[u8])->Result<()> {
    out.write_u32(u32::try_from(b.len())?).await?;
    out.write_all(b).await?; out.flush().await?; Ok(())
}

#[tokio::main]
async fn main()->Result<()> {
    let args:Vec<_>=std::env::args().collect();
    if args.len()!=6 || args[1]!="server" { return Err("usage: justtp-listen server PRIVATE_ADDR CA CERT KEY".into()); }
    let addr:SocketAddr=args[2].parse()?;
    if !private(addr.ip()) { return Err("specific private bind required".into()); }
    if std::env::var("JUSTTP_QUIC_PROFILE").unwrap_or_else(|_|"stock".into())!="stock" {
        return Err("listener supports stock transport only".into());
    }
    let peers=allowed()?;
    let mut cfg=server_config(Path::new(&args[3]),Path::new(&args[4]),Path::new(&args[5]))?;
    cfg.max_incoming(16);
    let endpoint=Endpoint::server(cfg,addr)?;
    eprintln!("READY-LISTENER {}",endpoint.local_addr()?);
    let mut input=tokio::io::stdin();
    let mut output=tokio::io::stdout();
    // Sequential connections; one host request outstanding. Network errors
    // affect only that peer. An uncertain IPC result is fatal, never replayed.
    let result:Result<()> = match tokio::time::timeout(LIFE,async {
        let mut total=0u32;
        for _ in 0..128 {
            let Some(incoming)=endpoint.accept().await else { break; };
            let conn=match tokio::time::timeout(IO,incoming).await {
                Ok(Ok(c))=>c,_=>continue,
            };
            let Ok(fingerprint)=peer_fingerprint(&conn) else {
                conn.close(1u32.into(),b"peer proof"); continue;
            };
            let fingerprint=fingerprint.iter().map(|b|format!("{b:02x}")).collect::<String>();
            if !peers.contains(&fingerprint) {
                conn.close(1u32.into(),b"peer not admitted"); continue;
            }
            let cert=peer_certificate(&conn)?;
            if cert.is_empty() || cert.len()>65536 {
                conn.close(1u32.into(),b"certificate size"); continue;
            }
            for _ in 0..128 {
                let req=match receive(&conn).await { Ok(r)=>r,Err(_)=>break };
                if req.body.len()>MAX_WIRE { conn.close(1u32.into(),b"wire limit"); break; }
                // IPC is authoritative only for a matching application receipt.
                // If the host is gone or an ACK is incomplete, stop the bridge.
                tokio::time::timeout(IO,async {
                    write_frame(&mut output,&cert).await?;
                    write_frame(&mut output,&req.body).await
                }).await??;
                let ack=tokio::time::timeout(IO,read_frame(&mut input,MAX_ACK)).await??;
                total+=1;
                if req.reply(&ack).await.is_err() { break; }
                if total>=512 { break; }
            }
            // Let the client receive the last receipt before closing.
            let _=tokio::time::timeout(Duration::from_secs(2),conn.closed()).await;
            conn.close(0u32.into(),b"session ended");
            if total>=512 { break; }
        }
        Ok(())
    }).await {Ok(r)=>r,Err(_)=>Err("listener lifetime exhausted".into())};
    endpoint.close(0u32.into(),b"listener stopped");
    let _=tokio::time::timeout(Duration::from_secs(2),endpoint.wait_idle()).await;
    result
}
