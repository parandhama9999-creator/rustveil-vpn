#[cfg(feature = "android")]
pub mod jni_bridge;
pub mod web_ui;

use anyhow::{bail, Context, Result};
use rustveil_protocol::config::{ClientConfig, ServerProfile};
use rustveil_protocol::crypto::{handshake_client, Psk};
use rustveil_protocol::doh::DohResolver;
use rustveil_protocol::obfs::{FrameType, ObfsReader, ObfsWriter, MAX_PAYLOAD_LEN};
use rustveil_protocol::socks5::{
    accept_socks5_request, decode_tunnel_udp, decode_udp_datagram, encode_tunnel_udp,
    encode_udp_datagram, send_socks5_reply, send_socks5_reply_addr, Socks5Request, TargetAddr,
};
use rustveil_protocol::stats::{ConnectionState, TrafficStats};
use serde::Serialize;
use std::os::unix::io::AsRawFd;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

/// Optional callback invoked on outbound tunnel sockets (Android `VpnService.protect(fd)`).
pub type ProtectSocketFn = Arc<dyn Fn(i32) -> bool + Send + Sync>;

const HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(10);
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Serialize)]
pub struct PublicProfile {
    pub id: String,
    pub name: String,
    pub region: String,
    pub server_addr: String,
    pub doh_url: String,
    pub obfs_padding_max: u8,
    pub enabled: bool,
}

pub struct TunnelEngine {
    config: RwLock<ClientConfig>,
    pub stats: Arc<TrafficStats>,
    doh: DohResolver,
    protect_cb: RwLock<Option<ProtectSocketFn>>,
    epoch_tx: watch::Sender<u64>,
    epoch_rx: watch::Receiver<u64>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

impl TunnelEngine {
    pub fn new(config: ClientConfig) -> Result<Arc<Self>> {
        config.validate()?;
        let stats = Arc::new(TrafficStats::new(config.kill_switch, config.doh_enabled));
        if let Some(p) = config.active_profile() {
            stats.set_active_profile(&p.id, &p.name, &p.server_addr);
        }
        let (epoch_tx, epoch_rx) = watch::channel(0u64);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Ok(Arc::new(Self {
            config: RwLock::new(config),
            stats,
            doh: DohResolver::new()?,
            protect_cb: RwLock::new(None),
            epoch_tx,
            epoch_rx,
            shutdown_tx,
            shutdown_rx,
        }))
    }

    pub fn set_protect_callback(&self, cb: Option<ProtectSocketFn>) {
        let mut guard = self.protect_cb.write().unwrap_or_else(|e| e.into_inner());
        *guard = cb;
    }

    pub fn active_profile(&self) -> Result<(ServerProfile, Psk, Duration)> {
        let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
        let profile = cfg
            .active_profile()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no active profile selected"))?;
        let psk = profile.validate()?;
        let timeout = Duration::from_secs(cfg.connect_timeout_secs.max(3));
        Ok((profile, psk, timeout))
    }

    pub fn list_profiles_public(&self) -> Vec<PublicProfile> {
        let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
        cfg.profiles
            .iter()
            .map(|p| PublicProfile {
                id: p.id.clone(),
                name: p.name.clone(),
                region: p.region.clone(),
                server_addr: p.server_addr.clone(),
                doh_url: p.doh_url.clone(),
                obfs_padding_max: p.obfs_padding_max,
                enabled: p.enabled,
            })
            .collect()
    }

    pub fn switch_profile(&self, profile_id: &str) -> Result<()> {
        let mut cfg = self.config.write().unwrap_or_else(|e| e.into_inner());
        let target = cfg
            .profiles
            .iter()
            .find(|p| p.id == profile_id && p.enabled)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("profile '{profile_id}' not found or disabled"))?;
        target.validate()?;
        cfg.active_profile_id = target.id.clone();
        drop(cfg);

        self.stats
            .set_active_profile(&target.id, &target.name, &target.server_addr);
        self.stats.set_tunnel_healthy(false);
        self.stats.set_state(ConnectionState::Reconnecting);
        self.stats
            .push_log("INFO", format!("Switched profile to '{}' ({})", target.name, target.server_addr));

        // Bump epoch so active streams abort cleanly on profile switch.
        let next = self.epoch_tx.borrow().wrapping_add(1);
        let _ = self.epoch_tx.send(next);
        Ok(())
    }

    pub fn set_kill_switch(&self, enabled: bool) {
        self.stats.set_kill_switch(enabled);
        let mut cfg = self.config.write().unwrap_or_else(|e| e.into_inner());
        cfg.kill_switch = enabled;
        drop(cfg);
        self.stats.push_log(
            "INFO",
            format!("Kill switch {}", if enabled { "ENABLED" } else { "DISABLED" }),
        );
        if enabled && !self.stats.tunnel_healthy() {
            self.stats.set_state(ConnectionState::KillSwitchBlocked);
            let next = self.epoch_tx.borrow().wrapping_add(1);
            let _ = self.epoch_tx.send(next);
        }
    }

    pub fn set_doh_enabled(&self, enabled: bool) {
        self.stats.set_doh_enabled(enabled);
        let mut cfg = self.config.write().unwrap_or_else(|e| e.into_inner());
        cfg.doh_enabled = enabled;
        drop(cfg);
        self.stats.push_log(
            "INFO",
            format!("DoH DNS leak shield {}", if enabled { "ENABLED" } else { "DISABLED" }),
        );
    }

    pub fn shutdown(&self) {
        self.stats.set_tunnel_healthy(false);
        self.stats.set_state(ConnectionState::Disconnected);
        let _ = self.shutdown_tx.send(true);
        let next = self.epoch_tx.borrow().wrapping_add(1);
        let _ = self.epoch_tx.send(next);
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_rx.clone()
    }

    /// Starts the local SOCKS5 proxy, optional UDP DNS->DoH listener, health monitor, and optional Web UI.
    pub async fn run(self: Arc<Self>) -> Result<()> {
        let (socks_addr, dns_addr, web_addr) = {
            let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
            (
                cfg.local_socks_addr.clone(),
                cfg.local_dns_addr.clone(),
                cfg.web_ui_addr.clone(),
            )
        };

        self.stats.reset_uptime();
        self.stats.set_state(ConnectionState::Connecting);
        self.stats
            .push_log("INFO", format!("RustVeil starting SOCKS5 proxy on {socks_addr}"));

        // Initial tunnel health check.
        let _ = self.probe_tunnel().await;

        let health_eng = Arc::clone(&self);
        let health_shutdown = self.subscribe_shutdown();
        tokio::spawn(async move {
            health_eng.run_health_monitor(health_shutdown).await;
        });

        if let Some(d_addr) = dns_addr {
            let dns_eng = Arc::clone(&self);
            let dns_stats = Arc::clone(&self.stats);
            let dns_shutdown = self.subscribe_shutdown();
            tokio::spawn(async move {
                if let Err(e) = dns_eng.run_local_dns_server(&d_addr, dns_shutdown).await {
                    dns_stats.set_last_error(format!("local DNS server error: {e:#}"));
                }
            });
        }

        if let Some(w_addr) = web_addr {
            let web_eng = Arc::clone(&self);
            let web_shutdown = self.subscribe_shutdown();
            tokio::spawn(async move {
                if let Err(e) = web_ui::run_web_ui(w_addr, web_eng, web_shutdown).await {
                    eprintln!("[web-ui] error: {e:#}");
                }
            });
        }

        let listener = TcpListener::bind(&socks_addr)
            .await
            .with_context(|| format!("failed to bind SOCKS5 listener on {socks_addr}"))?;
        let mut shutdown_rx = self.subscribe_shutdown();

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        self.stats.push_log("INFO", "SOCKS5 listener stopped");
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (stream, _peer) = match accepted {
                        Ok(v) => v,
                        Err(e) => {
                            self.stats.set_last_error(format!("SOCKS5 accept error: {e}"));
                            continue;
                        }
                    };
                    let eng = Arc::clone(&self);
                    tokio::spawn(async move {
                        let _ = stream.set_nodelay(true);
                        if let Err(e) = eng.handle_socks5_conn(stream).await {
                            eng.stats.inc_failed_streams();
                            if std::env::var("RUSTVEIL_DEBUG").is_ok() {
                                eprintln!("[socks5] {e:#}");
                            }
                        }
                    });
                }
            }
        }

        Ok(())
    }

    async fn connect_tunnel_socket(&self, server_addr: &str, timeout: Duration) -> Result<TcpStream> {
        let stream = tokio::time::timeout(timeout, TcpStream::connect(server_addr))
            .await
            .with_context(|| format!("timeout connecting to server {server_addr}"))??;
        let _ = stream.set_nodelay(true);

        let cb = self.protect_cb.read().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(protect) = cb {
            let fd = stream.as_raw_fd();
            if !protect(fd) {
                bail!("Android VpnService.protect(fd) failed for tunnel socket");
            }
        }
        Ok(stream)
    }

    /// Sends an encrypted Ping probe to verify tunnel reachability and measure RTT.
    pub async fn probe_tunnel(&self) -> Result<u64> {
        let (profile, psk, timeout) = self.active_profile()?;
        let start = Instant::now();
        let res: Result<u64> = async {
            let mut stream = self.connect_tunnel_socket(&profile.server_addr, timeout).await?;
            let keys = tokio::time::timeout(timeout, handshake_client(&mut stream, &psk)).await??;
            let (read_half, write_half) = stream.into_split();
            let mut reader = ObfsReader::new(read_half, keys.recv);
            let mut writer = ObfsWriter::new(write_half, keys.send, profile.obfs_padding_max);

            writer.write_frame(FrameType::Ping, b"rv-hc").await?;
            match tokio::time::timeout(timeout, reader.read_frame()).await?? {
                Some(f) if f.frame_type == FrameType::Pong => Ok(start.elapsed().as_millis() as u64),
                _ => bail!("invalid health-check pong response"),
            }
        }
        .await;

        match res {
            Ok(ms) => {
                self.stats.set_latency_ms(ms);
                self.stats.set_tunnel_healthy(true);
                self.stats.set_state(ConnectionState::Connected);
                self.stats.clear_last_error();
                Ok(ms)
            }
            Err(e) => {
                self.stats.set_tunnel_healthy(false);
                if self.stats.kill_switch_enabled() {
                    self.stats.set_state(ConnectionState::KillSwitchBlocked);
                } else {
                    self.stats.set_state(ConnectionState::Reconnecting);
                }
                self.stats.set_last_error(format!("tunnel probe failed: {e:#}"));
                Err(e)
            }
        }
    }

    async fn run_health_monitor(self: Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        let mut epoch_rx = self.epoch_rx.clone();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = epoch_rx.changed() => {
                    let _ = self.probe_tunnel().await;
                }
                _ = tokio::time::sleep(HEALTH_CHECK_INTERVAL) => {
                    let _ = self.probe_tunnel().await;
                }
            }
        }
    }

    async fn handle_socks5_conn(&self, mut client: TcpStream) -> Result<()> {
        let req = accept_socks5_request(&mut client).await?;
        match req {
            Socks5Request::Connect(target) => self.handle_socks5_tcp(client, target).await,
            Socks5Request::UdpAssociate(_) => self.handle_socks5_udp(client).await,
        }
    }

    async fn handle_socks5_tcp(&self, mut client: TcpStream, target: TargetAddr) -> Result<()> {
        // Kill switch blocks connections immediately when tunnel is unhealthy.
        if self.stats.kill_switch_enabled() && !self.stats.tunnel_healthy() {
            self.stats.inc_kill_switch_blocked();
            send_socks5_reply(&mut client, 0x02).await.ok();
            bail!("blocked by kill switch (tunnel unhealthy)");
        }

        let (profile, psk, timeout) = self.active_profile()?;
        let mut epoch_rx = self.epoch_rx.clone();
        let start_epoch = *epoch_rx.borrow();

        let tunnel_res: Result<TcpStream> = self
            .connect_tunnel_socket(&profile.server_addr, timeout)
            .await;
        let mut tunnel = match tunnel_res {
            Ok(s) => s,
            Err(e) => {
                self.stats.set_tunnel_healthy(false);
                if self.stats.kill_switch_enabled() {
                    self.stats.set_state(ConnectionState::KillSwitchBlocked);
                    self.stats.inc_kill_switch_blocked();
                }
                self.stats.set_last_error(format!("server unreachable: {e:#}"));
                send_socks5_reply(&mut client, 0x05).await.ok();
                return Err(e);
            }
        };

        let keys = match tokio::time::timeout(timeout, handshake_client(&mut tunnel, &psk)).await {
            Ok(Ok(k)) => k,
            Ok(Err(e)) => {
                self.stats.set_tunnel_healthy(false);
                self.stats.set_last_error(format!("handshake failed: {e:#}"));
                send_socks5_reply(&mut client, 0x05).await.ok();
                return Err(e);
            }
            Err(_) => {
                self.stats.set_tunnel_healthy(false);
                send_socks5_reply(&mut client, 0x04).await.ok();
                bail!("handshake timeout");
            }
        };

        self.stats.set_tunnel_healthy(true);
        self.stats.set_state(ConnectionState::Connected);

        let (tun_read, tun_write) = tunnel.into_split();
        let mut reader = ObfsReader::new(tun_read, keys.recv);
        let mut writer = ObfsWriter::new(tun_write, keys.send, profile.obfs_padding_max);

        // Domain names stay inside the encrypted tunnel (DoH/remote DNS) — never resolved locally.
        let encoded_target = target.encode()?;
        writer.write_frame(FrameType::OpenTcp, &encoded_target).await?;

        match tokio::time::timeout(timeout, reader.read_frame()).await {
            Ok(Ok(Some(f))) if f.frame_type == FrameType::OpenAck => {
                send_socks5_reply(&mut client, 0x00).await?;
            }
            _ => {
                send_socks5_reply(&mut client, 0x05).await.ok();
                bail!("remote rejected target {}", target.to_connect_string());
            }
        }

        self.stats.stream_opened();
        let res = self
            .relay_socks5_stream(client, &mut reader, &mut writer, &mut epoch_rx, start_epoch)
            .await;
        self.stats.stream_closed();
        res
    }

    async fn handle_socks5_udp(&self, mut ctrl: TcpStream) -> Result<()> {
        if self.stats.kill_switch_enabled() && !self.stats.tunnel_healthy() {
            self.stats.inc_kill_switch_blocked();
            send_socks5_reply(&mut ctrl, 0x02).await.ok();
            bail!("UDP associate blocked by kill switch");
        }

        let (profile, psk, timeout) = self.active_profile()?;
        let mut epoch_rx = self.epoch_rx.clone();
        let start_epoch = *epoch_rx.borrow();

        let local_udp = UdpSocket::bind("127.0.0.1:0").await?;
        let local_udp_addr = local_udp.local_addr()?;

        let mut tunnel = match self.connect_tunnel_socket(&profile.server_addr, timeout).await {
            Ok(s) => s,
            Err(e) => {
                self.stats.set_tunnel_healthy(false);
                if self.stats.kill_switch_enabled() {
                    self.stats.set_state(ConnectionState::KillSwitchBlocked);
                    self.stats.inc_kill_switch_blocked();
                }
                send_socks5_reply(&mut ctrl, 0x05).await.ok();
                return Err(e);
            }
        };

        let keys = tokio::time::timeout(timeout, handshake_client(&mut tunnel, &psk)).await??;
        let (tun_read, tun_write) = tunnel.into_split();
        let mut reader = ObfsReader::new(tun_read, keys.recv);
        let mut writer = ObfsWriter::new(tun_write, keys.send, profile.obfs_padding_max);

        writer.write_frame(FrameType::OpenUdp, &[]).await?;
        match tokio::time::timeout(timeout, reader.read_frame()).await {
            Ok(Ok(Some(f))) if f.frame_type == FrameType::OpenAck => {
                send_socks5_reply_addr(&mut ctrl, 0x00, local_udp_addr).await?;
            }
            _ => {
                send_socks5_reply(&mut ctrl, 0x05).await.ok();
                bail!("server rejected UDP associate");
            }
        }

        self.stats.set_tunnel_healthy(true);
        self.stats.set_state(ConnectionState::Connected);
        self.stats.stream_opened();

        let mut udp_buf = vec![0u8; MAX_PAYLOAD_LEN];
        let mut ctrl_buf = [0u8; 16];
        let mut app_peer: Option<std::net::SocketAddr> = None;

        let res: Result<()> = loop {
            tokio::select! {
                _ = epoch_rx.changed() => {
                    if *epoch_rx.borrow() != start_epoch {
                        let _ = writer.write_frame(FrameType::Close, &[]).await;
                        break Ok(());
                    }
                }
                ctrl_res = ctrl.read(&mut ctrl_buf) => {
                    // RFC 1928: UDP association terminates when control TCP connection closes.
                    match ctrl_res {
                        Ok(0) | Err(_) => {
                            let _ = writer.write_frame(FrameType::Close, &[]).await;
                            break Ok(());
                        }
                        Ok(_) => {}
                    }
                }
                u_res = tokio::time::timeout(STREAM_IDLE_TIMEOUT, local_udp.recv_from(&mut udp_buf)) => {
                    match u_res {
                        Ok(Ok((n, src))) => {
                            app_peer = Some(src);
                            if let Ok(Some((target, payload))) = decode_udp_datagram(&udp_buf[..n]) {
                                if let Ok(enc) = encode_tunnel_udp(&target, payload) {
                                    if enc.len() <= MAX_PAYLOAD_LEN {
                                        self.stats.add_tx(payload.len() as u64);
                                        if let Err(e) = writer.write_frame(FrameType::UdpPacket, &enc).await {
                                            break Err(e);
                                        }
                                    }
                                }
                            }
                        }
                        Ok(Err(e)) => break Err(e.into()),
                        Err(_) => {
                            let _ = writer.write_frame(FrameType::Close, &[]).await;
                            break Ok(());
                        }
                    }
                }
                s_frame = tokio::time::timeout(STREAM_IDLE_TIMEOUT, reader.read_frame()) => {
                    match s_frame {
                        Ok(Ok(Some(f))) if f.frame_type == FrameType::UdpPacket => {
                            if let Some(peer) = app_peer {
                                if let Ok((target, data)) = decode_tunnel_udp(&f.payload) {
                                    if let Ok(pkt) = encode_udp_datagram(&target, data) {
                                        self.stats.add_rx(data.len() as u64);
                                        let _ = local_udp.send_to(&pkt, peer).await;
                                    }
                                }
                            }
                        }
                        Ok(Ok(Some(f))) if f.frame_type == FrameType::Close => break Ok(()),
                        Ok(Ok(None)) | Err(_) => break Ok(()),
                        Ok(Err(e)) => break Err(e),
                        _ => {}
                    }
                }
            }
        };

        self.stats.stream_closed();
        res
    }

    async fn relay_socks5_stream<R, W>(
        &self,
        client: TcpStream,
        reader: &mut ObfsReader<R>,
        writer: &mut ObfsWriter<W>,
        epoch_rx: &mut watch::Receiver<u64>,
        start_epoch: u64,
    ) -> Result<()>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        let (mut cli_read, mut cli_write) = client.into_split();
        let mut cli_buf = vec![0u8; MAX_PAYLOAD_LEN];

        loop {
            tokio::select! {
                _ = epoch_rx.changed() => {
                    if *epoch_rx.borrow() != start_epoch {
                        let _ = writer.write_frame(FrameType::Close, &[]).await;
                        break;
                    }
                }
                c_bytes = tokio::time::timeout(STREAM_IDLE_TIMEOUT, cli_read.read(&mut cli_buf)) => {
                    match c_bytes {
                        Ok(Ok(0)) => {
                            let _ = writer.write_frame(FrameType::Close, &[]).await;
                            break;
                        }
                        Ok(Ok(n)) => {
                            self.stats.add_tx(n as u64);
                            writer.write_frame(FrameType::Data, &cli_buf[..n]).await?;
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
                s_frame = tokio::time::timeout(STREAM_IDLE_TIMEOUT, reader.read_frame()) => {
                    match s_frame {
                        Ok(Ok(Some(f))) => match f.frame_type {
                            FrameType::Data => {
                                if !f.payload.is_empty() {
                                    self.stats.add_rx(f.payload.len() as u64);
                                    cli_write.write_all(&f.payload).await?;
                                }
                            }
                            FrameType::Close => {
                                let _ = cli_write.shutdown().await;
                                break;
                            }
                            _ => {}
                        },
                        Ok(Ok(None)) => {
                            let _ = cli_write.shutdown().await;
                            break;
                        }
                        Ok(Err(e)) => return Err(e),
                        Err(_) => {
                            let _ = cli_write.shutdown().await;
                            break;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    async fn run_local_dns_server(
        self: Arc<Self>,
        addr: &str,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<()> {
        let sock = Arc::new(UdpSocket::bind(addr).await?);
        self.stats
            .push_log("INFO", format!("Local DNS-over-HTTPS proxy listening on udp://{addr}"));
        let mut buf = [0u8; 4096];

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                recv = sock.recv_from(&mut buf) => {
                    let Ok((n, peer)) = recv else { continue; };
                    let query = buf[..n].to_vec();
                    let eng = Arc::clone(&self);
                    let sock_clone = Arc::clone(&sock);
                    tokio::spawn(async move {
                        if let Ok(resp) = eng.resolve_dns_via_tunnel(&query).await {
                            let _ = sock_clone.send_to(&resp, peer).await;
                        }
                    });
                }
            }
        }
        Ok(())
    }

    /// Resolves a DNS wire-format query inside the encrypted tunnel (server performs DoH).
    pub async fn resolve_dns_via_tunnel(&self, dns_query: &[u8]) -> Result<Vec<u8>> {
        self.stats.inc_doh_query();
        if self.stats.kill_switch_enabled() && !self.stats.tunnel_healthy() {
            self.stats.inc_kill_switch_blocked();
            self.stats.inc_doh_failure();
            bail!("DNS query blocked by kill switch");
        }

        let (profile, psk, timeout) = self.active_profile()?;
        let res: Result<Vec<u8>> = async {
            let mut stream = self.connect_tunnel_socket(&profile.server_addr, timeout).await?;
            let keys = tokio::time::timeout(timeout, handshake_client(&mut stream, &psk)).await??;
            let (read_half, write_half) = stream.into_split();
            let mut reader = ObfsReader::new(read_half, keys.recv);
            let mut writer = ObfsWriter::new(write_half, keys.send, profile.obfs_padding_max);

            writer.write_frame(FrameType::DohQuery, dns_query).await?;
            match tokio::time::timeout(timeout, reader.read_frame()).await?? {
                Some(f) if f.frame_type == FrameType::DohResponse => Ok(f.payload),
                _ => bail!("missing DoH response from server"),
            }
        }
        .await;

        match res {
            Ok(ans) => Ok(ans),
            Err(e) => {
                // Only fall back to direct DoH if kill switch is explicitly OFF.
                if !self.stats.kill_switch_enabled() && self.stats.doh_enabled() {
                    if let Ok(ans) = self.doh.resolve_wire(&profile.doh_url, dns_query).await {
                        return Ok(ans);
                    }
                }
                self.stats.inc_doh_failure();
                Err(e)
            }
        }
    }
}

/// Validates a target address helper re-exported for tests/callers.
pub fn parse_target_addr(host_port: &str) -> Result<TargetAddr> {
    let (host, port_str) = host_port
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("expected host:port"))?;
    let port: u16 = port_str.parse()?;
    let clean = host.trim_matches(['[', ']']);
    if let Ok(ip) = clean.parse::<std::net::Ipv4Addr>() {
        Ok(TargetAddr::Ipv4(ip, port))
    } else if let Ok(ip) = clean.parse::<std::net::Ipv6Addr>() {
        Ok(TargetAddr::Ipv6(ip, port))
    } else {
        Ok(TargetAddr::Domain(clean.to_string(), port))
    }
}
