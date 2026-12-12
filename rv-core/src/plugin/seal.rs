use std::sync::OnceLock;

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

const MAGIC: &[u8; 4] = b"RNS1";

static KEY: OnceLock<LessSafeKey> = OnceLock::new();

pub fn set_key(hex: &str) -> Result<(), String> {
    let hex = hex.trim();
    if hex.len() != 64 {
        return Err("plugin key: need 32 bytes in hex".into());
    }
    let mut raw = [0u8; 32];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| "plugin key: not hex".to_string())?;
    }
    let key = UnboundKey::new(&CHACHA20_POLY1305, &raw).map_err(|_| "plugin key".to_string())?;
    let _ = KEY.set(LessSafeKey::new(key));
    Ok(())
}

pub fn sealing() -> bool {
    KEY.get().is_some()
}

pub fn seal(plain: &[u8]) -> Vec<u8> {
    let Some(key) = KEY.get() else { return plain.to_vec() };
    let mut nonce = [0u8; NONCE_LEN];
    if SystemRandom::new().fill(&mut nonce).is_err() {
        return plain.to_vec();
    }
    let mut buf = plain.to_vec();
    if key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(MAGIC), &mut buf).is_err() {
        return plain.to_vec();
    }
    let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + buf.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&buf);
    out
}

pub fn open(data: &[u8]) -> Option<Vec<u8>> {
    let Some(rest) = data.strip_prefix(MAGIC.as_slice()) else { return Some(data.to_vec()) };
    let key = KEY.get()?;
    if rest.len() < NONCE_LEN {
        return None;
    }
    let (n, ct) = rest.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(n).ok()?;
    let mut buf = ct.to_vec();
    let plain = key.open_in_place(nonce, Aad::from(MAGIC), &mut buf).ok()?;
    Some(plain.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_data_round_trips_and_plain_files_still_open() {
        set_key(&"42".repeat(32)).unwrap();
        let s = seal(b"{\"token\":\"abc\"}");
        assert!(s.starts_with(MAGIC));
        assert!(!s.windows(3).any(|w| w == b"abc"));
        assert_eq!(open(&s).unwrap(), b"{\"token\":\"abc\"}");
        assert_eq!(open(b"{}").unwrap(), b"{}");
        let mut bad = s.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(open(&bad).is_none());
    }
}
