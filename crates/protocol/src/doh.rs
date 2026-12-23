use anyhow::{bail, Context, Result};
use rustls_pki_types::ServerName;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::{rustls::ClientConfig, rustls::RootCertStore, TlsConnector};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DohEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl DohEndpoint {
    pub fn parse(url: &str) -> Result<Self> {
        let rest = url
            .trim()
            .strip_prefix("https://")
            .ok_or_else(|| anyhow::anyhow!("DoH URL must use https://"))?;
        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, "/dns-query".to_string()),
        };
        let (host, port) = if host_port.starts_with('[') {
            let end = host_port
                .find(']')
                .ok_or_else(|| anyhow::anyhow!("invalid IPv6 DoH host"))?;
            let h = host_port[1..end].to_string();
            let p = if host_port.len() > end + 2 && host_port.as_bytes()[end + 1] == b':' {
                host_port[end + 2..].parse::<u16>()?
            } else {
                443
            };
            (h, p)
        } else if let Some((h, p)) = host_port.rsplit_once(':') {
            (h.to_string(), p.parse::<u16>()?)
        } else {
            (host_port.to_string(), 443)
        };
        if host.is_empty() {
            bail!("empty DoH host");
        }
        Ok(Self { host, port, path })
    }
}

/// Reusable pure-Rust TLS DoH resolver (RFC 8484 POST `application/dns-message`).
pub struct DohResolver {
    connector: TlsConnector,
}

impl DohResolver {
    pub fn new() -> Result<Self> {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS versions")?
        .with_root_certificates(root_store)
        .with_no_client_auth();
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
        })
    }

    pub async fn resolve_wire(&self, doh_url: &str, dns_query: &[u8]) -> Result<Vec<u8>> {
        if dns_query.len() < 12 || dns_query.len() > 4096 {
            bail!("invalid DNS query size: {}", dns_query.len());
        }
        let ep = DohEndpoint::parse(doh_url)?;
        let connect_addr = format!("{}:{}", ep.host, ep.port);

        let tcp = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(&connect_addr))
            .await
            .context("DoH TCP connect timeout")??;
        let _ = tcp.set_nodelay(true);

        let server_name = ServerName::try_from(ep.host.clone())
            .map_err(|_| anyhow::anyhow!("invalid DoH TLS server name: {}", ep.host))?;
        let mut tls = tokio::time::timeout(
            Duration::from_secs(6),
            self.connector.connect(server_name, tcp),
        )
        .await
        .context("DoH TLS handshake timeout")??;

        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            ep.path,
            ep.host,
            dns_query.len()
        );
        tls.write_all(req.as_bytes()).await?;
        tls.write_all(dns_query).await?;
        tls.flush().await?;

        let mut resp = Vec::with_capacity(2048);
        tokio::time::timeout(Duration::from_secs(6), tls.read_to_end(&mut resp))
            .await
            .context("DoH read timeout")??;

        parse_http_dns_body(&resp)
    }
}

fn parse_http_dns_body(resp: &[u8]) -> Result<Vec<u8>> {
    let sep = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response from DoH server"))?;
    let headers = std::str::from_utf8(&resp[..sep])?;
    let status_line = headers.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") && !status_line.ends_with(" 200") {
        bail!("DoH server returned non-200 status: {status_line}");
    }
    let body = &resp[sep + 4..];

    let is_chunked = headers.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    if is_chunked {
        decode_chunked(body)
    } else {
        let content_len = headers.lines().find_map(|line| {
            let lower = line.to_ascii_lowercase();
            lower
                .strip_prefix("content-length:")
                .and_then(|v| v.trim().parse::<usize>().ok())
        });
        match content_len {
            Some(n) if body.len() >= n => Ok(body[..n].to_vec()),
            Some(_) => bail!("truncated DoH response body"),
            None => Ok(body.to_vec()),
        }
    }
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow::anyhow!("malformed chunked DoH body"))?;
        let size_str = std::str::from_utf8(&data[..line_end])?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| anyhow::anyhow!("invalid chunk size"))?;
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            bail!("truncated chunked DoH payload");
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_doh_urls() {
        let ep = DohEndpoint::parse("https://1.1.1.1/dns-query").unwrap();
        assert_eq!(ep.host, "1.1.1.1");
        assert_eq!(ep.port, 443);
        assert_eq!(ep.path, "/dns-query");

        let ep2 = DohEndpoint::parse("https://dns.quad9.net:443/dns-query").unwrap();
        assert_eq!(ep2.host, "dns.quad9.net");
        assert_eq!(ep2.port, 443);
    }

    #[test]
    fn parse_http_chunked_and_fixed() {
        let fixed = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nABCD";
        assert_eq!(parse_http_dns_body(fixed).unwrap(), b"ABCD");

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nAB\r\n2\r\nCD\r\n0\r\n\r\n";
        assert_eq!(parse_http_dns_body(chunked).unwrap(), b"ABCD");
    }
}
