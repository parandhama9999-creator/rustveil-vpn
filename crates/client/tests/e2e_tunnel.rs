use rustveil_client::TunnelEngine;
use rustveil_protocol::config::{ClientConfig, ServerProfile};
use rustveil_protocol::crypto::{handshake_server, Psk, ReplayGuard};
use rustveil_protocol::obfs::{FrameType, ObfsReader, ObfsWriter, MAX_PAYLOAD_LEN};
use rustveil_protocol::socks5::{decode_tunnel_udp, encode_tunnel_udp, encode_udp_datagram, decode_udp_datagram, TargetAddr};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

async fn spawn_echo_server() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_mock_rustveil_server(psk: Psk) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let replay = Arc::new(ReplayGuard::new());

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let psk = psk.clone();
            let replay = Arc::clone(&replay);
            tokio::spawn(async move {
                let Ok(keys) = handshake_server(&mut sock, &psk, &replay).await else {
                    return;
                };
                let (r, w) = sock.into_split();
                let mut reader = ObfsReader::new(r, keys.recv);
                let mut writer = ObfsWriter::new(w, keys.send, 32);

                let Ok(Some(frame)) = reader.read_frame().await else {
                    return;
                };
                match frame.frame_type {
                    FrameType::Ping => {
                        let _ = writer.write_frame(FrameType::Pong, &frame.payload).await;
                    }
                    FrameType::OpenUdp => {
                        let Ok(udp) = UdpSocket::bind("127.0.0.1:0").await else {
                            let _ = writer.write_frame(FrameType::Close, &[0x05]).await;
                            return;
                        };
                        let _ = writer.write_frame(FrameType::OpenAck, &[]).await;
                        let mut buf = vec![0u8; MAX_PAYLOAD_LEN];
                        loop {
                            tokio::select! {
                                f = reader.read_frame() => match f {
                                    Ok(Some(fr)) if fr.frame_type == FrameType::UdpPacket => {
                                        if let Ok((target, data)) = decode_tunnel_udp(&fr.payload) {
                                            let _ = udp.send_to(data, target.to_connect_string()).await;
                                        }
                                    }
                                    _ => break,
                                },
                                r = udp.recv_from(&mut buf) => match r {
                                    Ok((n, src)) => {
                                        let t = match src {
                                            SocketAddr::V4(v4) => TargetAddr::Ipv4(*v4.ip(), v4.port()),
                                            SocketAddr::V6(v6) => TargetAddr::Ipv6(*v6.ip(), v6.port()),
                                        };
                                        if let Ok(enc) = encode_tunnel_udp(&t, &buf[..n]) {
                                            if writer.write_frame(FrameType::UdpPacket, &enc).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                    FrameType::OpenTcp => {
                        let Ok(target) = TargetAddr::decode(&frame.payload) else {
                            return;
                        };
                        let Ok(remote) = TcpStream::connect(target.to_connect_string()).await else {
                            let _ = writer.write_frame(FrameType::Close, &[0x05]).await;
                            return;
                        };
                        let _ = writer.write_frame(FrameType::OpenAck, &[]).await;
                        let (mut rr, mut rw) = remote.into_split();
                        let mut buf = vec![0u8; MAX_PAYLOAD_LEN];
                        loop {
                            tokio::select! {
                                f = reader.read_frame() => match f {
                                    Ok(Some(fr)) if fr.frame_type == FrameType::Data => {
                                        if rw.write_all(&fr.payload).await.is_err() { break; }
                                    }
                                    _ => break,
                                },
                                n = rr.read(&mut buf) => match n {
                                    Ok(0) | Err(_) => {
                                        let _ = writer.write_frame(FrameType::Close, &[]).await;
                                        break;
                                    }
                                    Ok(sz) => {
                                        if writer.write_frame(FrameType::Data, &buf[..sz]).await.is_err() { break; }
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn end_to_end_socks5_obfuscated_tunnel_and_kill_switch() {
    let psk = Psk::generate().unwrap();
    let echo_addr = spawn_echo_server().await;
    let srv_addr = spawn_mock_rustveil_server(psk.clone()).await;

    // Pick a free local port for SOCKS5.
    let socks_port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();

    let cfg = ClientConfig {
        local_socks_addr: socks_port.to_string(),
        local_dns_addr: None,
        web_ui_addr: None,
        kill_switch: true,
        doh_enabled: true,
        auto_reconnect: true,
        connect_timeout_secs: 5,
        active_profile_id: "live".into(),
        profiles: vec![
            ServerProfile {
                id: "live".into(),
                name: "Local Test Server".into(),
                region: "TEST".into(),
                server_addr: srv_addr.to_string(),
                psk: psk.to_base64(),
                doh_url: "https://1.1.1.1/dns-query".into(),
                obfs_padding_max: 32,
                enabled: true,
            },
            ServerProfile {
                id: "dead".into(),
                name: "Unreachable Profile".into(),
                region: "DEAD".into(),
                server_addr: "127.0.0.1:1".into(),
                psk: psk.to_base64(),
                doh_url: "https://1.1.1.1/dns-query".into(),
                obfs_padding_max: 32,
                enabled: true,
            },
        ],
    };

    let engine = TunnelEngine::new(cfg).unwrap();
    let run_engine = Arc::clone(&engine);
    tokio::spawn(async move {
        let _ = run_engine.run().await;
    });

    // Wait briefly for listener to start.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    // Connect through local SOCKS5 to echo server over encrypted obfuscated tunnel.
    let mut cli = TcpStream::connect(socks_port).await.unwrap();
    cli.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greet_resp = [0u8; 2];
    cli.read_exact(&mut greet_resp).await.unwrap();
    assert_eq!(greet_resp, [0x05, 0x00]);

    let ip = match echo_addr.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        _ => panic!("expected ipv4"),
    };
    let port = echo_addr.port().to_be_bytes();
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip);
    req.extend_from_slice(&port);
    cli.write_all(&req).await.unwrap();

    let mut reply = [0u8; 10];
    cli.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0x00, "SOCKS5 CONNECT should succeed");

    let msg = b"RustVeil encrypted tunnel works!";
    cli.write_all(msg).await.unwrap();
    let mut echoed = vec![0u8; msg.len()];
    cli.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, msg);

    let snap = engine.stats.snapshot();
    assert!(snap.tx_bytes >= msg.len() as u64);
    assert!(snap.rx_bytes >= msg.len() as u64);
    assert!(snap.tunnel_healthy);

    // Switch to unreachable profile -> kill switch must block new connections!
    engine.switch_profile("dead").unwrap();
    let mut cli2 = TcpStream::connect(socks_port).await.unwrap();
    cli2.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    cli2.read_exact(&mut greet_resp).await.unwrap();
    cli2.write_all(&req).await.unwrap();
    cli2.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0x02, "Kill switch must block connection when tunnel unhealthy");

    assert!(engine.stats.snapshot().blocked_by_kill_switch >= 1);
    engine.shutdown();
}

#[tokio::test]
async fn end_to_end_socks5_udp_associate_tunnel() {
    let psk = Psk::generate().unwrap();
    let srv_addr = spawn_mock_rustveil_server(psk.clone()).await;

    // Spawn local UDP echo server.
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, src)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], src).await;
        }
    });

    let socks_port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();

    let cfg = ClientConfig {
        local_socks_addr: socks_port.to_string(),
        local_dns_addr: None,
        web_ui_addr: None,
        kill_switch: true,
        doh_enabled: true,
        auto_reconnect: true,
        connect_timeout_secs: 5,
        active_profile_id: "live".into(),
        profiles: vec![ServerProfile {
            id: "live".into(),
            name: "Local Test Server".into(),
            region: "TEST".into(),
            server_addr: srv_addr.to_string(),
            psk: psk.to_base64(),
            doh_url: "https://1.1.1.1/dns-query".into(),
            obfs_padding_max: 24,
            enabled: true,
        }],
    };

    let engine = TunnelEngine::new(cfg).unwrap();
    let run_engine = Arc::clone(&engine);
    tokio::spawn(async move {
        let _ = run_engine.run().await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    let mut ctrl = TcpStream::connect(socks_port).await.unwrap();
    ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greet = [0u8; 2];
    ctrl.read_exact(&mut greet).await.unwrap();
    assert_eq!(greet, [0x05, 0x00]);

    // SOCKS5 UDP ASSOCIATE (0x03) with 0.0.0.0:0.
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    ctrl.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0x00, "UDP ASSOCIATE should succeed");
    let relay_ip = std::net::Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let relay_port = u16::from_be_bytes([reply[8], reply[9]]);
    let relay_addr = SocketAddr::from((relay_ip, relay_port));

    let app_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dst_target = match udp_echo_addr {
        SocketAddr::V4(v4) => TargetAddr::Ipv4(*v4.ip(), v4.port()),
        SocketAddr::V6(v6) => TargetAddr::Ipv6(*v6.ip(), v6.port()),
    };
    let payload = b"udp-over-rustveil-works";
    let pkt = encode_udp_datagram(&dst_target, payload).unwrap();
    app_udp.send_to(&pkt, relay_addr).await.unwrap();

    let mut resp_buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        app_udp.recv_from(&mut resp_buf),
    )
    .await
    .unwrap()
    .unwrap();
    let (_, data) = decode_udp_datagram(&resp_buf[..n]).unwrap().unwrap();
    assert_eq!(data, payload);

    engine.shutdown();
}
