# RustVeil VPN

Full device-wide **Rust obfuscated encrypted VPN (TCP + UDP + DoH)** with:
- **Android `VpnService` App** (`librustveil_client.so` + `hev-socks5-tunnel` for transparent routing of ALL apps)
- **VPS Exit Server** (`rustveil-server`)
- **CLI Client + Live Web UI Dashboard** (`http://127.0.0.1:9090`)

## Features
- **Obfuscated AEAD Tunnel**: Ephemeral **X25519** key exchange + **PSK HMAC-SHA256**, masked handshake headers, random padding, anti-replay salt cache, and **ChaCha20-Poly1305** encrypted length headers & padded frame bodies.
- **Full TCP + UDP Support**:
  - RFC 1928 SOCKS5 `CONNECT` (TCP) & `UDP ASSOCIATE` (UDP — voice/video calls, QUIC/HTTP3, gaming, etc.).
  - `hev-socks5-tunnel` bridges Android's Layer-3 TUN interface directly into RustVeil's local SOCKS5 TCP+UDP proxy (`127.0.0.1:1080`).
- **DNS-over-HTTPS (DoH) Leak Protection**:
  - Domain names stay encrypted inside the tunnel.
  - UDP port `53` DNS traffic inside the tunnel is automatically intercepted on the exit server and resolved over **HTTPS DoH** (`https://1.1.1.1/dns-query`, `https://dns.quad9.net/dns-query`, etc.).
- **Kill Switch**: Rejects all TCP, UDP, and DNS traffic whenever the server is unreachable; keeps Android TUN routes active to prevent unencrypted leaks.
- **Multiple Server Profiles**: Hot-switch between VPS regions from the Android app, CLI, or Web UI.
- **Live Status & Traffic Stats**: TX/RX bytes, RTT latency, active/total streams, DoH query stats, kill-switch blocked counter, and recent logs.

## Deploy VPS Server
Download `rustveil-server` and `deploy/install-server.sh` from the GitHub Actions release artifact, upload to your Ubuntu/Debian VPS, and run:
```bash
sudo bash install-server.sh 8443
```
Copy the printed `PSK` and your VPS IP:port (`your-vps-ip:8443`) into the Android app (**Add / Edit Server Profile**) or `config/profiles.json`.

## Build Android APK
Every push to `main` runs [`.github/workflows/build-apk.yml`](.github/workflows/build-apk.yml), which:
1. Compiles `librustveil_client.so` (Rust JNI) for `arm64-v8a`, `armeabi-v7a`, and `x86_64`.
2. Compiles `libhev-socks5-tunnel.so` (TUN→SOCKS5 TCP+UDP bridge) for all 3 ABIs.
3. Builds `app-debug.apk` and the Linux `rustveil-server` binary as downloadable artifacts.
