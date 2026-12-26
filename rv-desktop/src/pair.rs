use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};

use crate::emit;

const PATH: &str = "/tv";
const MAX_BODY: usize = 256 * 1024;
const LIFE: Duration = Duration::from_secs(10 * 60);
const PAGE: &str = include_str!("pair.html");

static SESSION: AtomicU64 = AtomicU64::new(0);
static ACTIVE: Mutex<()> = Mutex::new(());

pub fn stop() {
    SESSION.fetch_add(1, Ordering::SeqCst);
}

pub fn start(host: &str) -> Result<String, String> {
    let ip: Ipv4Addr = host.parse().map_err(|_| "no lan address".to_string())?;
    if !(ip.is_private() || ip.is_link_local()) {
        return Err("no lan address".into());
    }
    let id = SESSION.fetch_add(1, Ordering::SeqCst) + 1;
    let mut key = [0u8; 32];
    SystemRandom::new().fill(&mut key).map_err(|_| "random".to_string())?;
    let listener = TcpListener::bind((ip, 0)).map_err(|e| e.to_string())?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    std::thread::spawn(move || {
        let _one = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        let until = Instant::now() + LIFE;
        while SESSION.load(Ordering::SeqCst) == id && Instant::now() < until {
            match listener.accept() {
                Ok((s, _)) => {
                    if let Some(got) = serve(s, &key) {
                        emit(got);
                        return;
                    }
                }
                Err(_) => std::thread::sleep(Duration::from_millis(120)),
            }
        }
        if SESSION.load(Ordering::SeqCst) == id {
            emit(json!({ "ev": "paired", "expired": true }));
        }
    });
    Ok(format!("http://{ip}:{port}{PATH}#{}", URL_SAFE_NO_PAD.encode(key)))
}

fn reply(s: &mut TcpStream, code: u16, kind: &str, body: &str) {
    let status = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        _ => "Payload Too Large",
    };
    let _ = s.write_all(
        format!(
            "HTTP/1.1 {code} {status}\r\nContent-Type: {kind}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    );
    let _ = s.flush();
}

fn serve(mut s: TcpStream, key: &[u8; 32]) -> Option<Value> {
    s.set_nonblocking(false).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    s.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
    let until = Instant::now() + Duration::from_secs(10);
    let mut head = Vec::new();
    let mut buf = [0u8; 2048];
    let split = loop {
        if let Some(at) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        if head.len() > 8192 || Instant::now() > until {
            return None;
        }
        match s.read(&mut buf) {
            Ok(n) if n > 0 => head.extend_from_slice(&buf[..n]),
            _ => return None,
        }
    };
    let mut body = head.split_off(split + 4);
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut first = text.lines().next()?.split(' ');
    let (method, path) = (first.next()?, first.next()?);
    if path.split('?').next() != Some(PATH) {
        reply(&mut s, 404, "text/plain", "Not found");
        return None;
    }
    if method == "GET" {
        reply(&mut s, 200, "text/html", PAGE);
        return None;
    }
    if method != "POST" {
        reply(&mut s, 405, "text/plain", "Method not allowed");
        return None;
    }
    let length = text
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok());
    let Some(length) = length else {
        reply(&mut s, 411, "text/plain", "Length required");
        return None;
    };
    if !(1..=MAX_BODY).contains(&length) {
        reply(&mut s, 413, "text/plain", "Too large");
        return None;
    }
    while body.len() < length && Instant::now() < until {
        match s.read(&mut buf) {
            Ok(n) if n > 0 => body.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    body.truncate(length);
    match open(key, &body).as_deref().and_then(payload) {
        Some(p) => {
            reply(&mut s, 200, "text/plain", "ok");
            Some(p)
        }
        None => {
            reply(&mut s, 400, "text/plain", "Bad request");
            None
        }
    }
}

fn open(key: &[u8; 32], body: &[u8]) -> Option<Vec<u8>> {
    let mut raw = URL_SAFE_NO_PAD.decode(body.trim_ascii()).ok()?;
    if raw.len() < 12 + 16 {
        return None;
    }
    let mut sealed = raw.split_off(12);
    let k = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).ok()?);
    let n = k.open_in_place(Nonce::try_assume_unique_for_key(&raw).ok()?, Aad::empty(), &mut sealed).ok()?.len();
    sealed.truncate(n);
    Some(sealed)
}

fn payload(plain: &[u8]) -> Option<Value> {
    let v: Value = serde_json::from_slice(plain).ok()?;
    let subs: Vec<&str> = v
        .get("subs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|u| u.to_ascii_lowercase().starts_with("http://") || u.to_ascii_lowercase().starts_with("https://"))
        .collect();
    let servers = v.get("servers").and_then(Value::as_str).filter(|s| !s.trim().is_empty());
    let hwid = v.get("hwid").and_then(Value::as_str).map(str::trim).filter(|h| !h.is_empty() && h.len() <= 128);
    (!subs.is_empty() || servers.is_some()).then(|| json!({ "ev": "paired", "subs": subs, "servers": servers, "hwid": hwid }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seal(key: &[u8; 32], text: &str) -> String {
        let nonce = [7u8; 12];
        let k = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).unwrap());
        let mut data = text.as_bytes().to_vec();
        k.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut data).unwrap();
        URL_SAFE_NO_PAD.encode([nonce.to_vec(), data].concat())
    }

    fn talk(key: &[u8; 32], request: String) -> (String, Option<Value>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let mut c = TcpStream::connect(at).unwrap();
            c.write_all(request.as_bytes()).unwrap();
            let mut out = String::new();
            let _ = c.read_to_string(&mut out);
            out
        });
        let got = serve(l.accept().unwrap().0, key);
        (client.join().unwrap(), got)
    }

    fn post(body: &str) -> String {
        format!("POST /tv HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n{body}", body.len())
    }

    #[test]
    fn phone_payload_is_accepted_only_with_the_key_from_the_code() {
        let key = [3u8; 32];
        let body = seal(&key, r#"{"v":1,"subs":["https://a.example/s","ftp://no"],"hwid":"abc"}"#);
        let (answer, got) = talk(&key, post(&body));
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert_eq!(got.unwrap(), json!({"ev":"paired","subs":["https://a.example/s"],"servers":null,"hwid":"abc"}));
        let (answer, got) = talk(&[4u8; 32], post(&body));
        assert!(answer.starts_with("HTTP/1.1 400") && got.is_none());
    }

    #[test]
    fn page_opens_and_other_paths_do_not() {
        let key = [3u8; 32];
        assert!(talk(&key, "GET /tv HTTP/1.1\r\n\r\n".into()).0.contains("rynet://tv?h="));
        assert!(talk(&key, "GET / HTTP/1.1\r\n\r\n".into()).0.starts_with("HTTP/1.1 404"));
        assert!(talk(&key, format!("POST /tv HTTP/1.1\r\nContent-Length: {}\r\n\r\n", MAX_BODY + 1)).0.starts_with("HTTP/1.1 413"));
    }

    #[test]
    fn only_private_addresses_are_served() {
        assert!(start("8.8.8.8").is_err());
        assert!(start("nope").is_err());
    }
}
