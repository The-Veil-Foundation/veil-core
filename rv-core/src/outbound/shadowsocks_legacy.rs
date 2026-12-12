use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use md5::Digest;
use ring::rand::{SecureRandom, SystemRandom};
use rv_vless::Address;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::parse_addr;
use super::put_addr;
use crate::BoxStream;

pub(super) const IV: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Cfb,
    Rc4Md5,
}

pub(super) fn method(name: &str) -> Option<(Kind, usize)> {
    Some(match name {
        "aes-128-cfb" => (Kind::Cfb, 16),
        "aes-192-cfb" => (Kind::Cfb, 24),
        "aes-256-cfb" => (Kind::Cfb, 32),
        "rc4-md5" => (Kind::Rc4Md5, 16),
        _ => return None,
    })
}

pub(super) enum Aes {
    A128(aes::Aes128),
    A192(aes::Aes192),
    A256(aes::Aes256),
}

impl Aes {
    fn new(key: &[u8]) -> Self {
        use aes::cipher::KeyInit;
        match key.len() {
            16 => Aes::A128(aes::Aes128::new_from_slice(key).expect("aes-128 key")),
            24 => Aes::A192(aes::Aes192::new_from_slice(key).expect("aes-192 key")),
            _ => Aes::A256(aes::Aes256::new_from_slice(key).expect("aes-256 key")),
        }
    }

    fn encrypt(&self, b: &mut [u8; 16]) {
        use aes::cipher::BlockCipherEncrypt;
        let mut blk = aes::Block::from(*b);
        match self {
            Aes::A128(c) => c.encrypt_block(&mut blk),
            Aes::A192(c) => c.encrypt_block(&mut blk),
            Aes::A256(c) => c.encrypt_block(&mut blk),
        }
        b.copy_from_slice(&blk);
    }
}

pub(super) enum Crypt {
    Cfb { aes: Box<Aes>, reg: [u8; 16], ks: [u8; 16], pos: usize },
    Rc4 { s: Box<[u8; 256]>, i: u8, j: u8 },
}

impl Crypt {
    pub(super) fn new(kind: Kind, key: &[u8], iv: &[u8]) -> Self {
        match kind {
            Kind::Cfb => Crypt::Cfb { aes: Box::new(Aes::new(key)), reg: iv[..16].try_into().expect("iv"), ks: [0; 16], pos: 0 },
            Kind::Rc4Md5 => {
                let mut h = md5::Md5::new();
                h.update(key);
                h.update(iv);
                let k = h.finalize();
                let mut s = Box::new([0u8; 256]);
                for (i, v) in s.iter_mut().enumerate() {
                    *v = i as u8;
                }
                let mut j = 0u8;
                for i in 0..256 {
                    j = j.wrapping_add(s[i]).wrapping_add(k[i % k.len()]);
                    s.swap(i, j as usize);
                }
                Crypt::Rc4 { s, i: 0, j: 0 }
            }
        }
    }

    pub(super) fn apply(&mut self, data: &mut [u8], encrypt: bool) {
        match self {
            Crypt::Cfb { aes, reg, ks, pos } => {
                for b in data.iter_mut() {
                    if *pos == 0 {
                        *ks = *reg;
                        aes.encrypt(ks);
                    }
                    let c = if encrypt {
                        *b ^= ks[*pos];
                        *b
                    } else {
                        let c = *b;
                        *b ^= ks[*pos];
                        c
                    };
                    reg[*pos] = c;
                    *pos = (*pos + 1) % 16;
                }
            }
            Crypt::Rc4 { s, i, j } => {
                for b in data.iter_mut() {
                    *i = i.wrapping_add(1);
                    *j = j.wrapping_add(s[*i as usize]);
                    s.swap(*i as usize, *j as usize);
                    *b ^= s[s[*i as usize].wrapping_add(s[*j as usize]) as usize];
                }
            }
        }
    }
}

fn random_iv() -> io::Result<[u8; IV]> {
    let mut iv = [0u8; IV];
    SystemRandom::new().fill(&mut iv).map_err(|_| io::Error::other("rng"))?;
    Ok(iv)
}

pub(super) fn seal_udp(kind: Kind, key: &[u8], dst: SocketAddr, data: &[u8]) -> io::Result<Vec<u8>> {
    let iv = random_iv()?;
    let mut out = Vec::with_capacity(IV + 19 + data.len());
    out.extend_from_slice(&iv);
    put_addr(&mut out, &Address::from_ip(dst.ip()), dst.port());
    out.extend_from_slice(data);
    Crypt::new(kind, key, &iv).apply(&mut out[IV..], true);
    Ok(out)
}

pub(super) fn open_udp<'b>(kind: Kind, key: &[u8], b: &'b mut [u8]) -> Option<(SocketAddr, &'b [u8])> {
    if b.len() <= IV {
        return None;
    }
    let (iv, body) = b.split_at_mut(IV);
    Crypt::new(kind, key, iv).apply(body, false);
    let (from, used) = parse_addr(body)?;
    Some((from, &body[used..]))
}

pub(super) struct LegacyStream {
    inner: BoxStream,
    kind: Kind,
    key: Vec<u8>,
    enc: Crypt,
    head: Option<Vec<u8>>,
    out: Vec<u8>,
    written: usize,
    iv: [u8; IV],
    iv_got: usize,
    dec: Option<Crypt>,
}

impl LegacyStream {
    pub(super) fn new(inner: BoxStream, kind: Kind, key: &[u8], addr: Vec<u8>) -> io::Result<Self> {
        let iv = random_iv()?;
        let mut head = iv.to_vec();
        head.extend_from_slice(&addr);
        Ok(Self {
            inner,
            kind,
            key: key.to_vec(),
            enc: Crypt::new(kind, key, &iv),
            head: Some(head),
            out: Vec::new(),
            written: 0,
            iv: [0; IV],
            iv_got: 0,
            dec: None,
        })
    }

    fn stage(&mut self, data: &[u8]) {
        self.out.clear();
        self.written = 0;
        let from = match self.head.take() {
            Some(h) => {
                self.out.extend_from_slice(&h);
                IV
            }
            None => 0,
        };
        self.out.extend_from_slice(data);
        let enc = &mut self.enc;
        enc.apply(&mut self.out[from..], true);
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.out.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.out[self.written..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += n;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for LegacyStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.dec.is_none() {
            let mut rb = ReadBuf::new(&mut this.iv[this.iv_got..]);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                return if this.iv_got == 0 { Poll::Ready(Ok(())) } else { Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())) };
            }
            this.iv_got += n;
            if this.iv_got == IV {
                this.dec = Some(Crypt::new(this.kind, &this.key, &this.iv));
            }
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        if let Some(dec) = this.dec.as_mut() {
            dec.apply(&mut buf.filled_mut()[before..], false);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for LegacyStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        let n = data.len().min(64 * 1024);
        this.stage(&data[..n]);
        match this.poll_drain(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            _ => Poll::Ready(Ok(n)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.head.is_some() && this.written >= this.out.len() {
            this.stage(&[]);
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn aes_128_cfb_matches_nist_vector() {
        let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
        let iv = hex("000102030405060708090a0b0c0d0e0f");
        let mut data = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        Crypt::new(Kind::Cfb, &key, &iv).apply(&mut data, true);
        assert_eq!(data, hex("3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b"));
        let mut c = Crypt::new(Kind::Cfb, &key, &iv);
        let (a, b) = data.split_at_mut(7);
        c.apply(a, false);
        c.apply(b, false);
        assert_eq!(data, hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"));
    }

    #[test]
    fn rc4_matches_known_keystream() {
        let mut s = Crypt::Rc4 { s: Box::new([0; 256]), i: 0, j: 0 };
        if let Crypt::Rc4 { s: st, .. } = &mut s {
            for (i, v) in st.iter_mut().enumerate() {
                *v = i as u8;
            }
            let k = b"Key";
            let mut j = 0u8;
            for i in 0..256 {
                j = j.wrapping_add(st[i]).wrapping_add(k[i % k.len()]);
                st.swap(i, j as usize);
            }
        }
        let mut data = b"Plaintext".to_vec();
        s.apply(&mut data, true);
        assert_eq!(data, hex("bbf316e8d940af0ad3"));
    }

    #[test]
    fn udp_round_trip() {
        let key = super::super::password_key("secret", 32);
        let dst: SocketAddr = "1.2.3.4:53".parse().unwrap();
        for kind in [Kind::Cfb, Kind::Rc4Md5] {
            let k = if kind == Kind::Cfb { &key[..] } else { &key[..16] };
            let mut p = seal_udp(kind, k, dst, b"hello").unwrap();
            let (from, data) = open_udp(kind, k, &mut p).unwrap();
            assert_eq!((from, data), (dst, &b"hello"[..]));
        }
    }

    #[tokio::test]
    async fn tcp_round_trip_through_a_mirror_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let key = super::super::password_key("secret", 16);
        let (client, mut server) = tokio::io::duplex(4096);
        let mut s = LegacyStream::new(Box::new(client), Kind::Rc4Md5, &key, vec![1, 9, 9, 9, 9, 0, 80]).unwrap();
        s.write_all(b"ping").await.unwrap();
        s.flush().await.unwrap();
        let mut got = vec![0u8; IV + 7 + 4];
        server.read_exact(&mut got).await.unwrap();
        let (iv, body) = got.split_at_mut(IV);
        Crypt::new(Kind::Rc4Md5, &key, iv).apply(body, false);
        assert_eq!(body, &[1, 9, 9, 9, 9, 0, 80, b'p', b'i', b'n', b'g'][..]);
        let riv = [7u8; IV];
        let mut reply = b"pong".to_vec();
        Crypt::new(Kind::Rc4Md5, &key, &riv).apply(&mut reply, true);
        server.write_all(&riv).await.unwrap();
        server.write_all(&reply).await.unwrap();
        let mut back = [0u8; 4];
        s.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"pong");
    }
}
