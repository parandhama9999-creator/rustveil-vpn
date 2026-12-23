use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PSK_LEN: usize = 32;
pub const PUBKEY_LEN: usize = 32;
pub const CLIENT_SALT_LEN: usize = 16;
pub const MAC_LEN: usize = 32;
pub const CLIENT_META_LEN: usize = 8 + CLIENT_SALT_LEN + 2; // timestamp(8) + salt(16) + pad_len(2)
pub const MIN_PAD_LEN: usize = 16;
pub const MAX_CLIENT_HANDSHAKE_PAD: usize = 200;
pub const MAX_SERVER_HANDSHAKE_PAD: usize = 160;
pub const HANDSHAKE_MAX_SKEW_SECS: i64 = 120;
const REPLAY_CACHE_WINDOW_SECS: u64 = 240;
const REPLAY_CACHE_MAX_ENTRIES: usize = 16_384;

const C2S_MAC_DOMAIN: &[u8] = b"rustveil-c2s-v1";
const S2C_MAC_DOMAIN: &[u8] = b"rustveil-s2c-v1";
const HDR_MASK_DOMAIN: &[u8] = b"rustveil-hdr-mask-v1";
const SRV_MASK_DOMAIN: &[u8] = b"rustveil-srv-mask-v1";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid PSK length or base64 encoding")]
    InvalidPsk,
    #[error("handshake authentication failed")]
    AuthFailed,
    #[error("handshake timestamp outside allowed skew window")]
    TimestampSkew,
    #[error("replayed handshake detected")]
    ReplayDetected,
    #[error("malformed handshake packet")]
    MalformedHandshake,
    #[error("nonce counter exhausted")]
    NonceExhausted,
    #[error("AEAD encryption/decryption failed")]
    AeadFailure,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Psk([u8; PSK_LEN]);

impl Psk {
    pub fn from_bytes(bytes: [u8; PSK_LEN]) -> Self {
        Self(bytes)
    }

    pub fn from_base64(encoded: &str) -> Result<Self> {
        let raw = B64
            .decode(encoded.trim())
            .map_err(|_| CryptoError::InvalidPsk)?;
        if raw.len() != PSK_LEN {
            return Err(CryptoError::InvalidPsk.into());
        }
        let mut arr = [0u8; PSK_LEN];
        arr.copy_from_slice(&raw);
        Ok(Self(arr))
    }

    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let mut arr = [0u8; PSK_LEN];
        rng.fill(&mut arr)
            .map_err(|_| anyhow::anyhow!("CSPRNG failed"))?;
        Ok(Self(arr))
    }

    pub fn to_base64(&self) -> String {
        B64.encode(self.0)
    }

    pub fn as_bytes(&self) -> &[u8; PSK_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for Psk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Psk([REDACTED])")
    }
}

struct ReplayState {
    seen: HashMap<[u8; CLIENT_SALT_LEN], u64>,
    order: VecDeque<([u8; CLIENT_SALT_LEN], u64)>,
}

/// Bounded anti-replay cache for client handshake salts.
pub struct ReplayGuard {
    state: Mutex<ReplayState>,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayGuard {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(ReplayState {
                seen: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    pub fn check_and_insert(&self, salt: [u8; CLIENT_SALT_LEN]) -> bool {
        let now = unix_secs_u64();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());

        while let Some((old_salt, ts)) = state.order.front().copied() {
            if now.saturating_sub(ts) > REPLAY_CACHE_WINDOW_SECS
                || state.order.len() >= REPLAY_CACHE_MAX_ENTRIES
            {
                state.order.pop_front();
                state.seen.remove(&old_salt);
            } else {
                break;
            }
        }

        if state.seen.contains_key(&salt) {
            return false;
        }
        state.seen.insert(salt, now);
        state.order.push_back((salt, now));
        true
    }
}

struct FixedKeyLen(usize);

impl KeyType for FixedKeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Directional AEAD keys with separate keys for frame length headers and bodies.
pub struct DirectionKeys {
    len_key: LessSafeKey,
    data_key: LessSafeKey,
    iv_prefix: [u8; 4],
}

impl DirectionKeys {
    fn new(len_key_bytes: [u8; 32], data_key_bytes: [u8; 32], iv_prefix: [u8; 4]) -> Result<Self> {
        let len_key = LessSafeKey::new(
            UnboundKey::new(&CHACHA20_POLY1305, &len_key_bytes)
                .map_err(|_| CryptoError::AeadFailure)?,
        );
        let data_key = LessSafeKey::new(
            UnboundKey::new(&CHACHA20_POLY1305, &data_key_bytes)
                .map_err(|_| CryptoError::AeadFailure)?,
        );
        Ok(Self {
            len_key,
            data_key,
            iv_prefix,
        })
    }

    pub fn seal_len(&self, seq: u64, plain_len: u16) -> Result<Vec<u8>> {
        let nonce = make_nonce(self.iv_prefix, seq.checked_mul(2).ok_or(CryptoError::NonceExhausted)?)?;
        let mut buf = plain_len.to_be_bytes().to_vec();
        self.len_key
            .seal_in_place_append_tag(nonce, Aad::empty(), &mut buf)
            .map_err(|_| CryptoError::AeadFailure)?;
        Ok(buf)
    }

    pub fn open_len(&self, seq: u64, sealed: &mut [u8]) -> Result<u16> {
        let nonce = make_nonce(self.iv_prefix, seq.checked_mul(2).ok_or(CryptoError::NonceExhausted)?)?;
        let plain = self
            .len_key
            .open_in_place(nonce, Aad::empty(), sealed)
            .map_err(|_| CryptoError::AeadFailure)?;
        if plain.len() != 2 {
            return Err(CryptoError::AeadFailure.into());
        }
        Ok(u16::from_be_bytes([plain[0], plain[1]]))
    }

    pub fn seal_body(&self, seq: u64, in_out: &mut Vec<u8>) -> Result<()> {
        let counter = seq
            .checked_mul(2)
            .and_then(|v| v.checked_add(1))
            .ok_or(CryptoError::NonceExhausted)?;
        let nonce = make_nonce(self.iv_prefix, counter)?;
        self.data_key
            .seal_in_place_append_tag(nonce, Aad::empty(), in_out)
            .map_err(|_| CryptoError::AeadFailure)?;
        Ok(())
    }

    pub fn open_body<'a>(&self, seq: u64, in_out: &'a mut [u8]) -> Result<&'a [u8]> {
        let counter = seq
            .checked_mul(2)
            .and_then(|v| v.checked_add(1))
            .ok_or(CryptoError::NonceExhausted)?;
        let nonce = make_nonce(self.iv_prefix, counter)?;
        let plain = self
            .data_key
            .open_in_place(nonce, Aad::empty(), in_out)
            .map_err(|_| CryptoError::AeadFailure)?;
        Ok(plain)
    }
}

pub struct SessionKeys {
    pub send: DirectionKeys,
    pub recv: DirectionKeys,
}

fn make_nonce(prefix: [u8; 4], counter: u64) -> Result<Nonce> {
    let mut raw = [0u8; 12];
    raw[..4].copy_from_slice(&prefix);
    raw[4..].copy_from_slice(&counter.to_be_bytes());
    Ok(Nonce::assume_unique_for_key(raw))
}

fn derive_session_keys(
    shared_secret: &[u8],
    psk: &Psk,
    client_salt: &[u8; CLIENT_SALT_LEN],
    client_pub: &[u8],
    server_pub: &[u8],
    is_client: bool,
) -> Result<SessionKeys> {
    let mut ikm = Vec::with_capacity(shared_secret.len() + PSK_LEN);
    ikm.extend_from_slice(shared_secret);
    ikm.extend_from_slice(psk.as_bytes());

    let mut salt_buf = Vec::with_capacity(CLIENT_SALT_LEN + client_pub.len() + server_pub.len());
    salt_buf.extend_from_slice(client_salt);
    salt_buf.extend_from_slice(client_pub);
    salt_buf.extend_from_slice(server_pub);

    let prk = Salt::new(HKDF_SHA256, &salt_buf).extract(&ikm);
    ikm.zeroize();

    let mut out = [0u8; 32 * 4 + 8];
    let info = [b"rustveil-session-v1".as_slice()];
    prk.expand(&info, FixedKeyLen(out.len()))
        .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?
        .fill(&mut out)
        .map_err(|_| anyhow::anyhow!("HKDF fill failed"))?;

    let mut c2s_len = [0u8; 32];
    let mut c2s_data = [0u8; 32];
    let mut s2c_len = [0u8; 32];
    let mut s2c_data = [0u8; 32];
    let mut c2s_iv = [0u8; 4];
    let mut s2c_iv = [0u8; 4];

    c2s_len.copy_from_slice(&out[0..32]);
    c2s_data.copy_from_slice(&out[32..64]);
    s2c_len.copy_from_slice(&out[64..96]);
    s2c_data.copy_from_slice(&out[96..128]);
    c2s_iv.copy_from_slice(&out[128..132]);
    s2c_iv.copy_from_slice(&out[132..136]);
    out.zeroize();

    let c2s = DirectionKeys::new(c2s_len, c2s_data, c2s_iv)?;
    let s2c = DirectionKeys::new(s2c_len, s2c_data, s2c_iv)?;
    c2s_len.zeroize();
    c2s_data.zeroize();
    s2c_len.zeroize();
    s2c_data.zeroize();

    if is_client {
        Ok(SessionKeys {
            send: c2s,
            recv: s2c,
        })
    } else {
        Ok(SessionKeys {
            send: s2c,
            recv: c2s,
        })
    }
}

fn xor_mask_client_meta(psk: &Psk, client_pub: &[u8], buf: &mut [u8; CLIENT_META_LEN]) {
    let key = hmac::Key::new(hmac::HMAC_SHA256, psk.as_bytes());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(client_pub);
    ctx.update(HDR_MASK_DOMAIN);
    let tag = ctx.sign();
    for (b, m) in buf.iter_mut().zip(tag.as_ref().iter()) {
        *b ^= *m;
    }
}

fn xor_mask_server_pad_len(psk: &Psk, client_pub: &[u8], server_pub: &[u8], buf: &mut [u8; 2]) {
    let key = hmac::Key::new(hmac::HMAC_SHA256, psk.as_bytes());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(client_pub);
    ctx.update(server_pub);
    ctx.update(SRV_MASK_DOMAIN);
    let tag = ctx.sign();
    buf[0] ^= tag.as_ref()[0];
    buf[1] ^= tag.as_ref()[1];
}

fn random_pad_len(rng: &SystemRandom, max_pad: usize) -> Result<usize> {
    let hi = max_pad.max(MIN_PAD_LEN);
    let mut b = [0u8; 2];
    rng.fill(&mut b)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed"))?;
    let val = u16::from_be_bytes(b) as usize;
    Ok(MIN_PAD_LEN + (val % (hi - MIN_PAD_LEN + 1)))
}

fn unix_secs_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn unix_secs_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Client-side obfuscated X25519 + HMAC-SHA256 handshake.
pub async fn handshake_client<S>(stream: &mut S, psk: &Psk) -> Result<SessionKeys>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let rng = SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| anyhow::anyhow!("X25519 keygen failed"))?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| anyhow::anyhow!("X25519 pubkey failed"))?;
    let client_pub = eph_pub.as_ref();

    let mut client_salt = [0u8; CLIENT_SALT_LEN];
    rng.fill(&mut client_salt)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed"))?;
    let pad_len = random_pad_len(&rng, MAX_CLIENT_HANDSHAKE_PAD)?;
    let mut padding = vec![0u8; pad_len];
    rng.fill(&mut padding)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed"))?;

    let ts = unix_secs_i64();
    let mut meta = [0u8; CLIENT_META_LEN];
    meta[0..8].copy_from_slice(&ts.to_be_bytes());
    meta[8..24].copy_from_slice(&client_salt);
    meta[24..26].copy_from_slice(&(pad_len as u16).to_be_bytes());
    let mut masked_meta = meta;
    xor_mask_client_meta(psk, client_pub, &mut masked_meta);

    let key = hmac::Key::new(hmac::HMAC_SHA256, psk.as_bytes());
    let mut mac_ctx = hmac::Context::with_key(&key);
    mac_ctx.update(C2S_MAC_DOMAIN);
    mac_ctx.update(client_pub);
    mac_ctx.update(&masked_meta);
    mac_ctx.update(&padding);
    let mac = mac_ctx.sign();

    let mut packet = Vec::with_capacity(PUBKEY_LEN + CLIENT_META_LEN + pad_len + MAC_LEN);
    packet.extend_from_slice(client_pub);
    packet.extend_from_slice(&masked_meta);
    packet.extend_from_slice(&padding);
    packet.extend_from_slice(mac.as_ref());

    stream
        .write_all(&packet)
        .await
        .context("failed to send client handshake")?;
    stream.flush().await?;

    // Read server response: [srv_pub(32)][masked_pad_len(2)][padding][mac(32)]
    let mut srv_pub = [0u8; PUBKEY_LEN];
    stream
        .read_exact(&mut srv_pub)
        .await
        .context("failed to read server public key")?;
    let mut masked_srv_pad = [0u8; 2];
    stream
        .read_exact(&mut masked_srv_pad)
        .await
        .context("failed to read server pad len")?;
    let mut srv_pad_bytes = masked_srv_pad;
    xor_mask_server_pad_len(psk, client_pub, &srv_pub, &mut srv_pad_bytes);
    let srv_pad_len = u16::from_be_bytes(srv_pad_bytes) as usize;
    if !(MIN_PAD_LEN..=MAX_SERVER_HANDSHAKE_PAD).contains(&srv_pad_len) {
        bail!(CryptoError::MalformedHandshake);
    }

    let mut srv_padding = vec![0u8; srv_pad_len];
    stream
        .read_exact(&mut srv_padding)
        .await
        .context("failed to read server padding")?;
    let mut srv_mac = [0u8; MAC_LEN];
    stream
        .read_exact(&mut srv_mac)
        .await
        .context("failed to read server mac")?;

    let mut mac_data = Vec::with_capacity(
        S2C_MAC_DOMAIN.len() + client_pub.len() + srv_pub.len() + masked_srv_pad.len() + srv_padding.len(),
    );
    mac_data.extend_from_slice(S2C_MAC_DOMAIN);
    mac_data.extend_from_slice(client_pub);
    mac_data.extend_from_slice(&srv_pub);
    mac_data.extend_from_slice(&masked_srv_pad);
    mac_data.extend_from_slice(&srv_padding);
    hmac::verify(&key, &mac_data, &srv_mac).map_err(|_| CryptoError::AuthFailed)?;

    let peer_pub = UnparsedPublicKey::new(&X25519, &srv_pub);
    let client_pub_copy = client_pub.to_vec();
    agree_ephemeral(eph_priv, &peer_pub, |shared| {
        derive_session_keys(shared, psk, &client_salt, &client_pub_copy, &srv_pub, true)
    })
    .map_err(|_| anyhow::anyhow!("X25519 agreement failed"))?
}

/// Server-side obfuscated X25519 + HMAC-SHA256 handshake with anti-replay.
pub async fn handshake_server<S>(
    stream: &mut S,
    psk: &Psk,
    replay_guard: &ReplayGuard,
) -> Result<SessionKeys>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut client_pub = [0u8; PUBKEY_LEN];
    stream.read_exact(&mut client_pub).await?;
    let mut masked_meta = [0u8; CLIENT_META_LEN];
    stream.read_exact(&mut masked_meta).await?;

    let mut meta = masked_meta;
    xor_mask_client_meta(psk, &client_pub, &mut meta);

    let ts = i64::from_be_bytes(meta[0..8].try_into().unwrap());
    let mut client_salt = [0u8; CLIENT_SALT_LEN];
    client_salt.copy_from_slice(&meta[8..24]);
    let pad_len = u16::from_be_bytes(meta[24..26].try_into().unwrap()) as usize;

    // Validate pad length before allocating to prevent memory DoS.
    if !(MIN_PAD_LEN..=MAX_CLIENT_HANDSHAKE_PAD).contains(&pad_len) {
        bail!(CryptoError::MalformedHandshake);
    }

    let mut padding = vec![0u8; pad_len];
    stream.read_exact(&mut padding).await?;
    let mut client_mac = [0u8; MAC_LEN];
    stream.read_exact(&mut client_mac).await?;

    // Verify HMAC in constant time.
    let key = hmac::Key::new(hmac::HMAC_SHA256, psk.as_bytes());
    let mut mac_data = Vec::with_capacity(
        C2S_MAC_DOMAIN.len() + client_pub.len() + masked_meta.len() + padding.len(),
    );
    mac_data.extend_from_slice(C2S_MAC_DOMAIN);
    mac_data.extend_from_slice(&client_pub);
    mac_data.extend_from_slice(&masked_meta);
    mac_data.extend_from_slice(&padding);
    hmac::verify(&key, &mac_data, &client_mac).map_err(|_| CryptoError::AuthFailed)?;

    let now = unix_secs_i64();
    if (now - ts).abs() > HANDSHAKE_MAX_SKEW_SECS {
        bail!(CryptoError::TimestampSkew);
    }
    if !replay_guard.check_and_insert(client_salt) {
        bail!(CryptoError::ReplayDetected);
    }

    let rng = SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| anyhow::anyhow!("X25519 keygen failed"))?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| anyhow::anyhow!("X25519 pubkey failed"))?;
    let srv_pub = eph_pub.as_ref();

    let srv_pad_len = random_pad_len(&rng, MAX_SERVER_HANDSHAKE_PAD)?;
    let mut srv_padding = vec![0u8; srv_pad_len];
    rng.fill(&mut srv_padding)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed"))?;

    let mut masked_srv_pad = (srv_pad_len as u16).to_be_bytes();
    xor_mask_server_pad_len(psk, &client_pub, srv_pub, &mut masked_srv_pad);

    let mut srv_mac_ctx = hmac::Context::with_key(&key);
    srv_mac_ctx.update(S2C_MAC_DOMAIN);
    srv_mac_ctx.update(&client_pub);
    srv_mac_ctx.update(srv_pub);
    srv_mac_ctx.update(&masked_srv_pad);
    srv_mac_ctx.update(&srv_padding);
    let srv_mac = srv_mac_ctx.sign();

    let mut resp = Vec::with_capacity(PUBKEY_LEN + 2 + srv_pad_len + MAC_LEN);
    resp.extend_from_slice(srv_pub);
    resp.extend_from_slice(&masked_srv_pad);
    resp.extend_from_slice(&srv_padding);
    resp.extend_from_slice(srv_mac.as_ref());

    stream.write_all(&resp).await?;
    stream.flush().await?;

    let srv_pub_copy = srv_pub.to_vec();
    let peer_pub = UnparsedPublicKey::new(&X25519, &client_pub);
    agree_ephemeral(eph_priv, &peer_pub, |shared| {
        derive_session_keys(shared, psk, &client_salt, &client_pub, &srv_pub_copy, false)
    })
    .map_err(|_| anyhow::anyhow!("X25519 agreement failed"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn handshake_and_aead_roundtrip() {
        let psk = Psk::generate().unwrap();
        let replay = ReplayGuard::new();
        let (mut c, mut s) = duplex(4096);

        let psk_c = psk.clone();
        let psk_s = psk.clone();
        let (c_res, s_res) = tokio::join!(
            handshake_client(&mut c, &psk_c),
            handshake_server(&mut s, &psk_s, &replay)
        );
        let ck = c_res.unwrap();
        let sk = s_res.unwrap();

        let sealed_len = ck.send.seal_len(0, 42).unwrap();
        let mut recv_len = sealed_len;
        assert_eq!(sk.recv.open_len(0, &mut recv_len).unwrap(), 42);

        let mut body = b"hello obfuscated world".to_vec();
        ck.send.seal_body(0, &mut body).unwrap();
        let opened = sk.recv.open_body(0, &mut body).unwrap();
        assert_eq!(opened, b"hello obfuscated world");
    }

    #[tokio::test]
    async fn wrong_psk_rejected() {
        let psk1 = Psk::generate().unwrap();
        let psk2 = Psk::generate().unwrap();
        let replay = ReplayGuard::new();
        let (mut c, mut s) = duplex(4096);

        let (_, s_res) = tokio::join!(
            async {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(300),
                    handshake_client(&mut c, &psk1),
                )
                .await;
            },
            tokio::time::timeout(
                std::time::Duration::from_millis(300),
                handshake_server(&mut s, &psk2, &replay),
            )
        );
        // Server must either reject immediately (invalid pad_len / MAC) or time out waiting on masked length.
        assert!(!matches!(s_res, Ok(Ok(_))));
    }

    #[test]
    fn replay_guard_blocks_duplicate_salt() {
        let guard = ReplayGuard::new();
        let salt = [7u8; CLIENT_SALT_LEN];
        assert!(guard.check_and_insert(salt));
        assert!(!guard.check_and_insert(salt));
    }
}
