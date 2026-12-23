use crate::crypto::DirectionKeys;
use anyhow::{bail, Result};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const AEAD_TAG_LEN: usize = 16;
pub const LEN_HEADER_CIPHER_LEN: usize = 2 + AEAD_TAG_LEN;
pub const MAX_PAYLOAD_LEN: usize = 16_384;
pub const MAX_PAD_LIMIT: u8 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    OpenTcp = 0x01,
    OpenAck = 0x02,
    Data = 0x03,
    Close = 0x04,
    Ping = 0x05,
    Pong = 0x06,
    DohQuery = 0x07,
    DohResponse = 0x08,
    OpenUdp = 0x09,
    UdpPacket = 0x0A,
}

impl FrameType {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x01 => Ok(Self::OpenTcp),
            0x02 => Ok(Self::OpenAck),
            0x03 => Ok(Self::Data),
            0x04 => Ok(Self::Close),
            0x05 => Ok(Self::Ping),
            0x06 => Ok(Self::Pong),
            0x07 => Ok(Self::DohQuery),
            0x08 => Ok(Self::DohResponse),
            0x09 => Ok(Self::OpenUdp),
            0x0A => Ok(Self::UdpPacket),
            other => bail!("unknown frame type: 0x{other:02x}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Frame {
    pub frame_type: FrameType,
    pub payload: Vec<u8>,
}

/// Encrypted, padded, length-hidden frame writer.
pub struct ObfsWriter<W> {
    inner: W,
    keys: DirectionKeys,
    seq: u64,
    max_pad: u8,
    rng: SystemRandom,
}

impl<W: AsyncWrite + Unpin> ObfsWriter<W> {
    pub fn new(inner: W, keys: DirectionKeys, max_pad: u8) -> Self {
        Self {
            inner,
            keys,
            seq: 0,
            max_pad: max_pad.min(MAX_PAD_LIMIT),
            rng: SystemRandom::new(),
        }
    }

    pub async fn write_frame(&mut self, frame_type: FrameType, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_PAYLOAD_LEN {
            bail!("payload too large: {} bytes", payload.len());
        }

        let pad_len = if self.max_pad > 0 {
            let mut b = [0u8; 1];
            self.rng
                .fill(&mut b)
                .map_err(|_| anyhow::anyhow!("CSPRNG failed"))?;
            (b[0] as usize) % (self.max_pad as usize + 1)
        } else {
            0
        };

        let plain_body_len = 2 + payload.len() + pad_len;
        let cipher_body_len = plain_body_len + AEAD_TAG_LEN;
        if cipher_body_len > u16::MAX as usize {
            bail!("frame exceeds maximum encrypted length");
        }

        let mut body = Vec::with_capacity(cipher_body_len);
        body.push(frame_type as u8);
        body.push(pad_len as u8);
        body.extend_from_slice(payload);
        if pad_len > 0 {
            let start = body.len();
            body.resize(start + pad_len, 0);
            self.rng
                .fill(&mut body[start..])
                .map_err(|_| anyhow::anyhow!("CSPRNG failed"))?;
        }

        let len_hdr = self.keys.seal_len(self.seq, cipher_body_len as u16)?;
        self.keys.seal_body(self.seq, &mut body)?;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("frame sequence exhausted"))?;

        self.inner.write_all(&len_hdr).await?;
        self.inner.write_all(&body).await?;
        self.inner.flush().await?;
        Ok(())
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        self.inner.shutdown().await?;
        Ok(())
    }
}

/// Encrypted, padded, length-hidden frame reader.
pub struct ObfsReader<R> {
    inner: R,
    keys: DirectionKeys,
    seq: u64,
}

impl<R: AsyncRead + Unpin> ObfsReader<R> {
    pub fn new(inner: R, keys: DirectionKeys) -> Self {
        Self {
            inner,
            keys,
            seq: 0,
        }
    }

    /// Reads the next authenticated frame, or returns `Ok(None)` on clean EOF before a frame.
    pub async fn read_frame(&mut self) -> Result<Option<Frame>> {
        let mut len_buf = [0u8; LEN_HEADER_CIPHER_LEN];
        match self.inner.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e.into()),
        }

        let cipher_body_len = self.keys.open_len(self.seq, &mut len_buf)? as usize;
        if cipher_body_len < 2 + AEAD_TAG_LEN {
            bail!("invalid encrypted frame length: {cipher_body_len}");
        }

        let mut body_buf = vec![0u8; cipher_body_len];
        self.inner.read_exact(&mut body_buf).await?;

        let plain = self.keys.open_body(self.seq, &mut body_buf)?;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("frame sequence exhausted"))?;

        let frame_type = FrameType::from_u8(plain[0])?;
        let pad_len = plain[1] as usize;
        if 2 + pad_len > plain.len() {
            bail!("invalid frame padding length");
        }
        let payload_end = plain.len() - pad_len;
        let payload = plain[2..payload_end].to_vec();

        Ok(Some(Frame {
            frame_type,
            payload,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{handshake_client, handshake_server, Psk, ReplayGuard};
    use tokio::io::{duplex, split};

    #[tokio::test]
    async fn obfuscated_frames_roundtrip_with_padding() {
        let psk = Psk::generate().unwrap();
        let replay = ReplayGuard::new();
        let (mut c, mut s) = duplex(8192);
        let (c_res, s_res) = tokio::join!(
            handshake_client(&mut c, &psk),
            handshake_server(&mut s, &psk, &replay)
        );
        let ck = c_res.unwrap();
        let sk = s_res.unwrap();

        let (_cr, cw) = split(c);
        let (sr, _sw) = split(s);
        let mut writer = ObfsWriter::new(cw, ck.send, 64);
        let mut reader = ObfsReader::new(sr, sk.recv);

        writer
            .write_frame(FrameType::Data, b"secret-vpn-payload")
            .await
            .unwrap();
        writer.write_frame(FrameType::Ping, b"1234").await.unwrap();

        let f1 = reader.read_frame().await.unwrap().unwrap();
        assert_eq!(f1.frame_type, FrameType::Data);
        assert_eq!(f1.payload, b"secret-vpn-payload");

        let f2 = reader.read_frame().await.unwrap().unwrap();
        assert_eq!(f2.frame_type, FrameType::Ping);
        assert_eq!(f2.payload, b"1234");
    }
}
