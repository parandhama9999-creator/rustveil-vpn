use anyhow::{bail, Context, Result};
use rustveil_protocol::config::ServerConfig;
use rustveil_protocol::crypto::{handshake_server, Psk, ReplayGuard};
use rustveil_protocol::doh::DohResolver;
use rustveil_protocol::obfs::{FrameType, ObfsReader, ObfsWriter, MAX_PAYLOAD_LEN};
use rustveil_protocol::socks5::{decode_tunnel_udp, encode_tunnel_udp, TargetAddr};
use rustveil_protocol::stats::{ConnectionState, TrafficStats};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

struct ServerState {
    config: ServerConfig,
    psk: Psk,
    replay_guard: ReplayGuard,
    doh: DohResolver,
    stats: TrafficStats,
    conn_limit: Arc<Semaphore>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--generate-psk") {
        let psk = Psk::generate()?;
        println!("{}", psk.to_base64());
        return Ok(());
    }

    let config_path = parse_flag(&args, "--config").unwrap_or_else(|| "config/server.json".into());
    let config = ServerConfig::load(&config_path)?;
    let psk = config.validate()?;
    let doh = DohResolver::new()?;
    let stats = TrafficStats::new(false, true);
    stats.set_state(ConnectionState::Connected);
    stats.set_active_profile("server", "RustVeil Exit Node", &config.listen_addr);

    let max_conns = config.max_connections;
    let listen_addr = config.listen_addr.clone();
    let metrics_addr = config.metrics_addr.clone();

    let state = Arc::new(ServerState {
        config,
        psk,
        replay_guard: ReplayGuard::new(),
        doh,
        stats,
        conn_limit: Arc::new(Semaphore::new(max_conns)),
    });

    if let Some(m_addr) = metrics_addr {
        let m_state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(e) = run_metrics_server(&m_addr, m_state).await {
                eprintln!("[metrics] error: {e:#}");
            }
        });
    }

    let listener = TcpListener::bind(&listen_addr)
        .await
        .with_context(|| format!("failed to bind server on {listen_addr}"))?;
    println!("[rustveil-server] listening on {listen_addr} (max_conns={max_conns})");

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\n[rustveil-server] shutting down gracefully");
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("[accept] error: {e}");
                        continue;
                    }
                };
                let permit = match Arc::clone(&state.conn_limit).try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        drop(stream);
                        continue;
                    }
                };
                let s = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = stream.set_nodelay(true);
                    if let Err(e) = handle_client(stream, peer, s).await {
                        // Avoid noisy logs for active probes/disconnects.
                        if std::env::var("RUSTVEIL_DEBUG").is_ok() {
                            eprintln!("[conn] {peer}: {e:#}");
                        }
                    }
                });
            }
        }
    }

    Ok(())
}

async fn handle_client(
    mut stream: TcpStream,
    _peer: SocketAddr,
    state: Arc<ServerState>,
) -> Result<()> {
    let keys = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        handshake_server(&mut stream, &state.psk, &state.replay_guard),
    )
    .await
    .context("handshake timeout")??;

    let (read_half, write_half) = stream.into_split();
    let mut reader = ObfsReader::new(read_half, keys.recv);
    let mut writer = ObfsWriter::new(write_half, keys.send, state.config.obfs_padding_max);

    state.stats.stream_opened();
    let result = serve_session(&mut reader, &mut writer, &state).await;
    state.stats.stream_closed();
    if result.is_err() {
        state.stats.inc_failed_streams();
    }
    result
}

async fn serve_session<R, W>(
    reader: &mut ObfsReader<R>,
    writer: &mut ObfsWriter<W>,
    state: &Arc<ServerState>,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let first = tokio::time::timeout(HANDSHAKE_TIMEOUT, reader.read_frame())
        .await
        .context("first frame timeout")??;
    let Some(frame) = first else {
        return Ok(());
    };

    match frame.frame_type {
        FrameType::Ping => {
            writer.write_frame(FrameType::Pong, &frame.payload).await?;
            Ok(())
        }
        FrameType::DohQuery => {
            state.stats.inc_doh_query();
            let resp = resolve_doh_with_fallback(state, &frame.payload).await;
            match resp {
                Ok(wire) => {
                    writer.write_frame(FrameType::DohResponse, &wire).await?;
                    Ok(())
                }
                Err(e) => {
                    state.stats.inc_doh_failure();
                    Err(e)
                }
            }
        }
        FrameType::OpenTcp => {
            let target = TargetAddr::decode(&frame.payload)?;
            let resolved_addr = resolve_and_check_target(&target, state.config.allow_private_targets).await?;
            let remote = match tokio::time::timeout(
                CONNECT_TIMEOUT,
                TcpStream::connect(resolved_addr),
            )
            .await
            {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    s
                }
                Ok(Err(e)) => {
                    let _ = writer.write_frame(FrameType::Close, &[0x05]).await;
                    return Err(e.into());
                }
                Err(_) => {
                    let _ = writer.write_frame(FrameType::Close, &[0x04]).await;
                    bail!("upstream connect timeout");
                }
            };

            writer.write_frame(FrameType::OpenAck, &[]).await?;
            relay_bidirectional(reader, writer, remote, state).await
        }
        FrameType::OpenUdp => {
            let udp_v4 = UdpSocket::bind("0.0.0.0:0")
                .await
                .context("failed to bind outbound IPv4 UDP relay socket")?;
            // Optional IPv6 UDP relay socket (works cleanly on dual-stack VPS without failing on IPv4-only hosts).
            let udp_v6 = UdpSocket::bind("[::]:0").await.ok();
            writer.write_frame(FrameType::OpenAck, &[]).await?;
            relay_udp_bidirectional(reader, writer, udp_v4, udp_v6, state).await
        }
        other => bail!("unexpected initial frame: {other:?}"),
    }
}

async fn resolve_and_check_target(target: &TargetAddr, allow_private: bool) -> Result<SocketAddr> {
    if !allow_private && target.is_private_ip() {
        bail!("blocked connection to private target");
    }
    let addrs: Vec<SocketAddr> = match target {
        TargetAddr::Ipv4(ip, port) => vec![SocketAddr::from((*ip, *port))],
        TargetAddr::Ipv6(ip, port) => vec![SocketAddr::from((*ip, *port))],
        TargetAddr::Domain(host, port) => lookup_host((host.as_str(), *port))
            .await
            .context("DNS resolution failed for target")?
            .collect(),
    };
    for addr in addrs {
        if allow_private || !TargetAddr::is_ip_addr_private(addr.ip()) {
            return Ok(addr);
        }
    }
    bail!("no permitted destination IP resolved");
}

async fn relay_bidirectional<R, W>(
    reader: &mut ObfsReader<R>,
    writer: &mut ObfsWriter<W>,
    remote: TcpStream,
    state: &Arc<ServerState>,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let (mut rem_read, mut rem_write) = remote.into_split();
    let mut rem_buf = vec![0u8; MAX_PAYLOAD_LEN];

    loop {
        tokio::select! {
            c_frame = tokio::time::timeout(STREAM_IDLE_TIMEOUT, reader.read_frame()) => {
                match c_frame {
                    Ok(Ok(Some(f))) => match f.frame_type {
                        FrameType::Data => {
                            if !f.payload.is_empty() {
                                state.stats.add_rx(f.payload.len() as u64);
                                rem_write.write_all(&f.payload).await?;
                            }
                        }
                        FrameType::Ping => {
                            writer.write_frame(FrameType::Pong, &f.payload).await?;
                        }
                        FrameType::DohQuery => {
                            state.stats.inc_doh_query();
                            if let Ok(wire) = resolve_doh_with_fallback(state, &f.payload).await {
                                writer.write_frame(FrameType::DohResponse, &wire).await?;
                            } else {
                                state.stats.inc_doh_failure();
                            }
                        }
                        FrameType::Close => {
                            let _ = rem_write.shutdown().await;
                            break;
                        }
                        _ => {}
                    },
                    Ok(Ok(None)) => {
                        let _ = rem_write.shutdown().await;
                        break;
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        let _ = rem_write.shutdown().await;
                        break;
                    }
                }
            }
            r_bytes = tokio::time::timeout(STREAM_IDLE_TIMEOUT, rem_read.read(&mut rem_buf)) => {
                match r_bytes {
                    Ok(Ok(0)) => {
                        let _ = writer.write_frame(FrameType::Close, &[]).await;
                        break;
                    }
                    Ok(Ok(n)) => {
                        state.stats.add_tx(n as u64);
                        writer.write_frame(FrameType::Data, &rem_buf[..n]).await?;
                    }
                    Ok(Err(e)) => {
                        let _ = writer.write_frame(FrameType::Close, &[]).await;
                        return Err(e.into());
                    }
                    Err(_) => {
                        let _ = writer.write_frame(FrameType::Close, &[]).await;
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}

async fn recv_udp_opt(
    sock: Option<&UdpSocket>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

async fn relay_udp_bidirectional<R, W>(
    reader: &mut ObfsReader<R>,
    writer: &mut ObfsWriter<W>,
    udp_v4: UdpSocket,
    udp_v6: Option<UdpSocket>,
    state: &Arc<ServerState>,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut recv_buf_v4 = vec![0u8; MAX_PAYLOAD_LEN];
    let mut recv_buf_v6 = vec![0u8; MAX_PAYLOAD_LEN];

    loop {
        tokio::select! {
            c_frame = tokio::time::timeout(STREAM_IDLE_TIMEOUT, reader.read_frame()) => {
                match c_frame {
                    Ok(Ok(Some(f))) => match f.frame_type {
                        FrameType::UdpPacket => {
                            let Ok((target, data)) = decode_tunnel_udp(&f.payload) else {
                                continue;
                            };
                            // Route UDP port 53 DNS through DoH to prevent DNS tampering/leaks.
                            if target.port() == 53 && data.len() >= 12 {
                                state.stats.inc_doh_query();
                                if let Ok(dns_resp) = resolve_doh_with_fallback(state, data).await {
                                    if let Ok(enc) = encode_tunnel_udp(&target, &dns_resp) {
                                        if enc.len() <= MAX_PAYLOAD_LEN {
                                            state.stats.add_tx(dns_resp.len() as u64);
                                            writer.write_frame(FrameType::UdpPacket, &enc).await?;
                                        }
                                    }
                                    continue;
                                }
                                state.stats.inc_doh_failure();
                            }
                            if let Ok(dst) = resolve_and_check_target(&target, state.config.allow_private_targets).await {
                                state.stats.add_rx(data.len() as u64);
                                match dst {
                                    SocketAddr::V4(_) => {
                                        let _ = udp_v4.send_to(data, dst).await;
                                    }
                                    SocketAddr::V6(_) => {
                                        if let Some(ref s6) = udp_v6 {
                                            let _ = s6.send_to(data, dst).await;
                                        }
                                    }
                                }
                            }
                        }
                        FrameType::Ping => {
                            writer.write_frame(FrameType::Pong, &f.payload).await?;
                        }
                        FrameType::Close => break,
                        _ => {}
                    },
                    Ok(Ok(None)) | Err(_) => break,
                    Ok(Err(e)) => return Err(e),
                }
            }
            u4 = tokio::time::timeout(STREAM_IDLE_TIMEOUT, udp_v4.recv_from(&mut recv_buf_v4)) => {
                match u4 {
                    Ok(Ok((n, src))) => {
                        let target = match src {
                            SocketAddr::V4(v4) => TargetAddr::Ipv4(*v4.ip(), v4.port()),
                            SocketAddr::V6(v6) => TargetAddr::Ipv6(*v6.ip(), v6.port()),
                        };
                        if let Ok(enc) = encode_tunnel_udp(&target, &recv_buf_v4[..n]) {
                            if enc.len() <= MAX_PAYLOAD_LEN {
                                state.stats.add_tx(n as u64);
                                writer.write_frame(FrameType::UdpPacket, &enc).await?;
                            }
                        }
                    }
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => break,
                }
            }
            u6 = tokio::time::timeout(STREAM_IDLE_TIMEOUT, recv_udp_opt(udp_v6.as_ref(), &mut recv_buf_v6)) => {
                match u6 {
                    Ok(Ok((n, src))) => {
                        let target = match src {
                            SocketAddr::V4(v4) => TargetAddr::Ipv4(*v4.ip(), v4.port()),
                            SocketAddr::V6(v6) => TargetAddr::Ipv6(*v6.ip(), v6.port()),
                        };
                        if let Ok(enc) = encode_tunnel_udp(&target, &recv_buf_v6[..n]) {
                            if enc.len() <= MAX_PAYLOAD_LEN {
                                state.stats.add_tx(n as u64);
                                writer.write_frame(FrameType::UdpPacket, &enc).await?;
                            }
                        }
                    }
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => break,
                }
            }
        }
    }
    Ok(())
}

async fn resolve_doh_with_fallback(state: &ServerState, query: &[u8]) -> Result<Vec<u8>> {
    match state.doh.resolve_wire(&state.config.doh_url, query).await {
        Ok(ans) => Ok(ans),
        Err(doh_err) => {
            if state.config.fallback_dns.trim().is_empty() {
                return Err(doh_err);
            }
            let bind_addr = if state.config.fallback_dns.starts_with('[') {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let sock = UdpSocket::bind(bind_addr).await?;
            sock.send_to(query, &state.config.fallback_dns).await?;
            let mut buf = [0u8; 4096];
            let (n, _) = tokio::time::timeout(Duration::from_secs(4), sock.recv_from(&mut buf))
                .await
                .context("fallback UDP DNS timeout")??;
            Ok(buf[..n].to_vec())
        }
    }
}

async fn run_metrics_server(addr: &str, state: Arc<ServerState>) -> Result<()> {
    let listener = TcpListener::bind(addr).await?;
    println!("[metrics] listening on http://{addr}/stats");
    loop {
        let (mut sock, _) = listener.accept().await?;
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let body = serde_json::to_string_pretty(&st.stats.snapshot()).unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
    }
}

fn parse_flag(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}
