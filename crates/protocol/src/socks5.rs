use anyhow::{bail, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const SOCKS5_VERSION: u8 = 0x05;
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5Request {
    Connect(TargetAddr),
    UdpAssociate(TargetAddr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Ipv4(Ipv4Addr, u16),
    Ipv6(Ipv6Addr, u16),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            Self::Ipv4(_, p) | Self::Ipv6(_, p) | Self::Domain(_, p) => *p,
        }
    }

    pub fn to_connect_string(&self) -> String {
        match self {
            Self::Ipv4(ip, port) => format!("{ip}:{port}"),
            Self::Ipv6(ip, port) => format!("[{ip}]:{port}"),
            Self::Domain(host, port) => format!("{host}:{port}"),
        }
    }

    /// Returns true if this IP literal points to a private/loopback/link-local range.
    pub fn is_private_ip(&self) -> bool {
        match self {
            Self::Ipv4(ip, _) => {
                ip.is_private()
                    || ip.is_loopback()
                    || ip.is_link_local()
                    || ip.is_unspecified()
                    || ip.is_multicast()
            }
            Self::Ipv6(ip, _) => {
                ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || ip.is_unique_local()
            }
            Self::Domain(_, _) => false,
        }
    }

    pub fn is_ip_addr_private(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => Self::Ipv4(v4, 0).is_private_ip(),
            IpAddr::V6(v6) => Self::Ipv6(v6, 0).is_private_ip(),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(32);
        match self {
            Self::Ipv4(ip, port) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Ipv6(ip, port) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Domain(host, port) => {
                if host.is_empty() || host.len() > 255 {
                    bail!("invalid domain length: {}", host.len());
                }
                out.push(ATYP_DOMAIN);
                out.push(host.len() as u8);
                out.extend_from_slice(host.as_bytes());
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.is_empty() {
            bail!("empty target address");
        }
        match data[0] {
            ATYP_IPV4 => {
                if data.len() != 1 + 4 + 2 {
                    bail!("invalid IPv4 address length");
                }
                let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
                let port = u16::from_be_bytes([data[5], data[6]]);
                Ok(Self::Ipv4(ip, port))
            }
            ATYP_IPV6 => {
                if data.len() != 1 + 16 + 2 {
                    bail!("invalid IPv6 address length");
                }
                let octets: [u8; 16] = data[1..17].try_into().unwrap();
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([data[17], data[18]]);
                Ok(Self::Ipv6(ip, port))
            }
            ATYP_DOMAIN => {
                if data.len() < 4 {
                    bail!("truncated domain address");
                }
                let len = data[1] as usize;
                if data.len() != 2 + len + 2 {
                    bail!("invalid domain address length");
                }
                let host = std::str::from_utf8(&data[2..2 + len])?.to_string();
                let port = u16::from_be_bytes([data[2 + len], data[2 + len + 1]]);
                Ok(Self::Domain(host, port))
            }
            other => bail!("unsupported SOCKS5 ATYP: 0x{other:02x}"),
        }
    }
}

/// Completes the RFC 1928 SOCKS5 greeting + request read (`CONNECT` or `UDP ASSOCIATE`).
/// Caller sends the final reply after setting up the remote tunnel or local UDP relay socket.
pub async fn accept_socks5_request<S>(stream: &mut S) -> Result<Socks5Request>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != SOCKS5_VERSION {
        bail!("unsupported SOCKS version: {}", header[0]);
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    if !methods.contains(&0x00) {
        stream.write_all(&[SOCKS5_VERSION, 0xFF]).await?;
        bail!("client does not support SOCKS5 no-auth");
    }
    stream.write_all(&[SOCKS5_VERSION, 0x00]).await?;
    stream.flush().await?;

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != SOCKS5_VERSION {
        bail!("invalid SOCKS5 request version");
    }
    let cmd = req[1];
    if cmd != CMD_CONNECT && cmd != CMD_UDP_ASSOCIATE {
        send_socks5_reply(stream, 0x07).await.ok();
        bail!("unsupported SOCKS5 command: 0x{cmd:02x}");
    }

    let target = match req[3] {
        ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            stream.read_exact(&mut buf).await?;
            TargetAddr::Ipv4(
                Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]),
                u16::from_be_bytes([buf[4], buf[5]]),
            )
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            stream.read_exact(&mut buf).await?;
            let octets: [u8; 16] = buf[..16].try_into().unwrap();
            TargetAddr::Ipv6(
                Ipv6Addr::from(octets),
                u16::from_be_bytes([buf[16], buf[17]]),
            )
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let len = len_buf[0] as usize;
            let mut buf = vec![0u8; len + 2];
            stream.read_exact(&mut buf).await?;
            let host = std::str::from_utf8(&buf[..len])?.to_string();
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            TargetAddr::Domain(host, port)
        }
        other => {
            send_socks5_reply(stream, 0x08).await.ok();
            bail!("unsupported SOCKS5 address type: 0x{other:02x}");
        }
    };

    if cmd == CMD_UDP_ASSOCIATE {
        Ok(Socks5Request::UdpAssociate(target))
    } else {
        Ok(Socks5Request::Connect(target))
    }
}

/// Backward-compatible helper expecting SOCKS5 `CONNECT`.
pub async fn accept_socks5_connect<S>(stream: &mut S) -> Result<TargetAddr>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match accept_socks5_request(stream).await? {
        Socks5Request::Connect(t) => Ok(t),
        Socks5Request::UdpAssociate(_) => {
            send_socks5_reply(stream, 0x07).await.ok();
            bail!("expected CONNECT, got UDP ASSOCIATE");
        }
    }
}

/// Sends a standard SOCKS5 reply code (`0x00` = succeeded, `0x02` = blocked, `0x05` = refused).
pub async fn send_socks5_reply<S>(stream: &mut S, reply_code: u8) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    send_socks5_reply_addr(stream, reply_code, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await
}

/// Sends a SOCKS5 reply including a bind address (used for `UDP ASSOCIATE`).
pub async fn send_socks5_reply_addr<S>(
    stream: &mut S,
    reply_code: u8,
    bind: SocketAddr,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut resp = Vec::with_capacity(22);
    resp.push(SOCKS5_VERSION);
    resp.push(reply_code);
    resp.push(0x00);
    match bind {
        SocketAddr::V4(v4) => {
            resp.push(ATYP_IPV4);
            resp.extend_from_slice(&v4.ip().octets());
            resp.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            resp.push(ATYP_IPV6);
            resp.extend_from_slice(&v6.ip().octets());
            resp.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    stream.write_all(&resp).await?;
    stream.flush().await?;
    Ok(())
}

/// Encodes an RFC 1928 SOCKS5 UDP datagram header + payload.
pub fn encode_udp_datagram(target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
    let addr = target.encode()?;
    let mut out = Vec::with_capacity(3 + addr.len() + data.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2), FRAG(0)
    out.extend_from_slice(&addr);
    out.extend_from_slice(data);
    Ok(out)
}

/// Decodes an unfragmented RFC 1928 SOCKS5 UDP datagram. Returns `None` for fragmented packets.
pub fn decode_udp_datagram(pkt: &[u8]) -> Result<Option<(TargetAddr, &[u8])>> {
    if pkt.len() < 4 {
        bail!("truncated SOCKS5 UDP datagram");
    }
    if pkt[2] != 0x00 {
        // Fragmented UDP is intentionally dropped per lightweight tunnel design.
        return Ok(None);
    }
    let body = &pkt[3..];
    let header_len = match body[0] {
        ATYP_IPV4 => 1 + 4 + 2,
        ATYP_IPV6 => 1 + 16 + 2,
        ATYP_DOMAIN => {
            if body.len() < 2 {
                bail!("truncated UDP domain header");
            }
            2 + body[1] as usize + 2
        }
        other => bail!("unsupported UDP ATYP: 0x{other:02x}"),
    };
    if body.len() < header_len {
        bail!("truncated UDP address payload");
    }
    let target = TargetAddr::decode(&body[..header_len])?;
    Ok(Some((target, &body[header_len..])))
}

/// Encodes a UDP packet for encrypted tunnel transport: `[addr_len(2 BE) | encoded_target | payload]`.
pub fn encode_tunnel_udp(target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
    let addr = target.encode()?;
    let mut out = Vec::with_capacity(2 + addr.len() + data.len());
    out.extend_from_slice(&(addr.len() as u16).to_be_bytes());
    out.extend_from_slice(&addr);
    out.extend_from_slice(data);
    Ok(out)
}

/// Decodes a UDP packet received from encrypted tunnel transport.
pub fn decode_tunnel_udp(frame_payload: &[u8]) -> Result<(TargetAddr, &[u8])> {
    if frame_payload.len() < 2 {
        bail!("truncated tunnel UDP frame");
    }
    let addr_len = u16::from_be_bytes([frame_payload[0], frame_payload[1]]) as usize;
    if frame_payload.len() < 2 + addr_len {
        bail!("truncated tunnel UDP address");
    }
    let target = TargetAddr::decode(&frame_payload[2..2 + addr_len])?;
    Ok((target, &frame_payload[2 + addr_len..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_addr_roundtrip() {
        let cases = vec![
            TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 443),
            TargetAddr::Ipv6(Ipv6Addr::LOCALHOST, 8080),
            TargetAddr::Domain("example.com".to_string(), 443),
        ];
        for case in cases {
            let enc = case.encode().unwrap();
            let dec = TargetAddr::decode(&enc).unwrap();
            assert_eq!(dec, case);
        }
    }
}
