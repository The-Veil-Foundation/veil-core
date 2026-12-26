use rv_core::Proxy;
use rv_vless::Address;
use serde_json::{Value, json};
use std::{
    fs, io,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ID: &str = "9205c503-358f-4d8d-a081-20c98eddf64a";

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp(name: &str) -> Temp {
    let dir = std::env::temp_dir().join(format!("rynet-{name}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    Temp(dir)
}

fn outbound(port: u16, stream: Value) -> Value {
    json!({"tag": "proxy", "protocol": "vless", "settings": {"address": "127.0.0.1", "port": port, "id": ID, "encryption": "none"}, "streamSettings": stream})
}

fn item(v: Value) -> (&'static str, Value) {
    ("tcp", json!({"clients": [[v]]}))
}

fn verdict_cases() -> Vec<(&'static str, Value)> {
    let doc = |rand: i32| json!({"delay": 0, "rand": rand, "randRange": "0-255", "type": "", "packet": []});
    let udp_doc = |rand: i32| json!({"rand": rand, "randRange": "0-255", "type": "", "packet": []});
    let op = |name: &str, args: Value| item(json!({"transform": {"op": name, "args": args}}));
    let mut out = vec![
        ("tcp", json!({"clients": [[doc(0)]], "servers": [[doc(0)]], "errors": [[doc(0)]]})),
        ("tcp", json!({"clients": [[doc(4)]], "servers": [[doc(4)]], "errors": [[doc(4)]]})),
        ("udp", json!({"client": [udp_doc(0)], "server": [udp_doc(0)]})),
        ("udp", json!({"client": [udp_doc(4)], "server": [udp_doc(4)]})),
        ("tcp", json!({})),
        ("tcp", Value::Null),
        ("tcp", json!([])),
        ("tcp", json!({"clients": null, "servers": [null, [null]]})),
        ("tcp", json!({"clients": {}})),
        ("tcp", json!({"clients": [{}]})),
        ("tcp", json!({"errors": [[{"capture": "a"}]]})),
        ("tcp", json!({"CLIENTS": [[{"RAND": 2, "Packet": []}]]})),
        ("udp", json!({"mode": "prefix"})),
        ("udp", json!({"mode": "standalone", "client": [{"rand": 1}]})),
        ("udp", json!({"mode": "Standalone"})),
        ("udp", json!({"mode": null})),
        ("udp", json!({"mode": 1})),
        ("udp", json!({"client": [{"rand": 1, "delay": "junk"}]})),
        ("udp", json!({"client": [{"reuse": "a"}]})),
        ("udp", json!({"server": [{"packet": "zz", "type": "hex"}]})),
    ];
    for v in [
        json!({"packet": []}),
        json!({"packet": [1, 255]}),
        json!({"packet": [256]}),
        json!({"packet": [-1]}),
        json!({"packet": [1.5]}),
        json!({"packet": [null, 1]}),
        json!({"packet": ["1"]}),
        json!({"packet": "AQI="}),
        json!({"packet": "AQI"}),
        json!({"packet": "AQJ="}),
        json!({"packet": ""}),
        json!({"packet": 7}),
        json!({"packet": {}}),
        json!({"packet": null}),
        json!({"packet": null, "rand": 4}),
        json!({"packet": "x", "type": "str"}),
        json!({"packet": "x", "type": "STR"}),
        json!({"packet": null, "type": "str"}),
        json!({"packet": [1], "type": "str"}),
        json!({"packet": "0aFF", "type": "hex"}),
        json!({"packet": "0x0a", "type": "hex"}),
        json!({"packet": "0a0", "type": "hex"}),
        json!({"packet": "", "type": "hex"}),
        json!({"packet": "AQI=\n", "type": "base64"}),
        json!({"packet": "AQI", "type": "base64"}),
        json!({"packet": "AQJ=", "type": "base64"}),
        json!({"packet": "_-==", "type": "base64"}),
        json!({"packet": "x", "type": "raw"}),
        json!({"packet": "x", "type": 1}),
        json!({"rand": 4}),
        json!({"rand": 4, "type": "array"}),
        json!({"rand": 4, "type": "hex"}),
        json!({"type": "str"}),
        json!({"type": "nope"}),
        json!({"rand": 0}),
        json!({"rand": -3}),
        json!({"rand": -3, "packet": [1]}),
        json!({"rand": null}),
        json!({"rand": "4"}),
        json!({"rand": 1.0}),
        json!({"rand": 4294967296u64}),
        json!({"rand": 4, "randRange": "10-5"}),
        json!({"rand": 4, "randRange": 7}),
        json!({"rand": 4, "randRange": null}),
        json!({"rand": 4, "randRange": ""}),
        json!({"rand": 4, "randRange": "0-256"}),
        json!({"rand": 4, "randRange": "-1-5"}),
        json!({"rand": 4, "randRange": "1 - 5"}),
        json!({"rand": 4, "randRange": true}),
        json!({"packet": [1], "randRange": "0-256"}),
        json!({"rand": 4, "delay": "5-10"}),
        json!({"rand": 4, "delay": 5}),
        json!({"rand": 4, "delay": -5}),
        json!({"rand": 4, "delay": "-9--3"}),
        json!({"rand": 4, "delay": "+5"}),
        json!({"rand": 4, "delay": null}),
        json!({"rand": 4, "delay": "5ms"}),
        json!({"rand": 4, "delay": 1.5}),
        json!({"rand": 4, "capture": "a_1"}),
        json!({"rand": 4, "capture": "1a"}),
        json!({"rand": 4, "capture": "a-b"}),
        json!({"rand": 4, "capture": "а"}),
        json!({"rand": 4, "capture": 1}),
        json!({"capture": "a"}),
        json!({"packet": [], "capture": "a"}),
        json!({"reuse": "a"}),
        json!({"reuse": "a b"}),
        json!({"reuse": "a", "rand": 1}),
        json!({"reuse": "a", "packet": []}),
        json!({"transform": null}),
        json!({"transform": "x"}),
        json!({"transform": {}}),
        json!({"transform": {"op": "be16"}}),
        json!({"transform": {"op": "be16", "args": [{"u64": 1}]}, "rand": 1}),
        json!({"unknown": 1}),
        json!(1),
        json!([]),
    ] {
        out.push(item(v));
    }
    out.extend([
        op("be16", json!([{"u64": 1}])),
        op("be16", json!([{"u64": u64::MAX}])),
        op("be16", json!([{"u64": -1}])),
        op("be16", json!([{"u64": "1"}])),
        op("be16", json!([{"u64": null}])),
        op("be16", json!([{}])),
        op("be16", json!([null])),
        op("be16", json!([{"u64": 1, "reuse": "a"}])),
        op("be16", json!([{"metadata": "local_port"}])),
        op("be16", json!([{"metadata": "nope"}])),
        op("be16", json!([])),
        op("be16", json!([{"u64": 1}, {"u64": 1}])),
        op("nope", json!([{"u64": 1}])),
        op("", json!([{"u64": 1}])),
        op("add", json!([{"u64": 1}, {"u64": 2}])),
        op("concat", json!([{"bytes": [1]}, {"bytes": "aa", "type": "hex"}, {"bytes": null}, {"reuse": "a"}])),
        op("concat", json!([{"bytes": [256]}])),
        op("concat", json!([{"bytes": "a", "type": "nope"}])),
        op("concat", json!([{"reuse": "a", "type": "nope"}])),
        op("concat", json!([{"reuse": "a-b"}])),
        op("concat", json!([{"transform": {"op": "le32", "args": [{"transform": {"op": "xor32", "args": [{"u64": 5}, {"metadata": "remote_port"}]}}]}}])),
        op("concat", json!([{"transform": {"op": "le32", "args": []}}])),
    ]);
    out
}

#[test]
#[ignore = "requires PARITY_XRAY"]
fn the_parser_accepts_what_xray_accepts() {
    let bin = std::env::var("PARITY_XRAY").expect("set PARITY_XRAY");
    let dir = temp("custom-verdicts");
    let mut wrong = Vec::new();
    let mut counts = [0, 0];
    for (n, (key, settings)) in verdict_cases().into_iter().enumerate() {
        for kind in ["header-custom", "Header-Custom"].into_iter().take(if n == 0 { 2 } else { 1 }) {
            let config =
                json!({"outbounds": [outbound(443, json!({"finalmask": {key: [{"type": kind, "settings": settings}]}}))]}).to_string();
            let path = dir.0.join(format!("{n}.json"));
            fs::write(&path, &config).unwrap();
            let r = Command::new(&bin).args(["run", "-test", "-c"]).arg(&path).output().unwrap();
            let ob = rv_config::parse_subscription(&config).unwrap().remove(0).outbounds.remove(0);
            let ours = match &ob.kind {
                rv_config::OutboundKind::Unsupported { reason, .. } => Err(reason.clone()),
                _ => Ok(()),
            };
            counts[usize::from(ours.is_ok())] += 1;
            if r.status.success() != ours.is_ok() {
                wrong.push(format!(
                    "{key} {settings}: ours {ours:?}, xray {}",
                    String::from_utf8_lossy(&r.stdout).lines().last().unwrap_or_default()
                ));
            }
        }
    }
    eprintln!("refused {} accepted {}", counts[0], counts[1]);
    assert!(counts[0] > 20 && counts[1] > 20 && wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
#[ignore = "requires PARITY_XRAY; all endpoints are loopback"]
fn a_wrong_header_is_told_from_a_dead_server() {
    let bin = std::env::var("PARITY_XRAY").expect("set PARITY_XRAY");
    let dir = temp("custom-mismatch");
    let run = async {
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = echo.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let lease = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = lease.local_addr().unwrap().port();
        let mask = |c: &str, s: &str| {
            json!({"finalmask": {"tcp": [{"type": "header-custom", "settings": {
                "clients": [[{"packet": c, "type": "str"}, {"rand": 4}]], "servers": [[{"packet": s, "type": "str"}]],
                "errors": [[{"packet": "BAD!!", "type": "str"}]]}}]}})
        };
        let config = json!({"log": {"loglevel": "warning"}, "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": {"clients": [{"id": ID}], "decryption": "none"}, "streamSettings": mask("HELLO", "READY")}],
            "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}]});
        let path = dir.0.join("server.json");
        fs::write(&path, config.to_string()).unwrap();
        drop(lease);
        let _server =
            Server(Command::new(&bin).args(["run", "-c"]).arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
        for _ in 0..500 {
            if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        for (client, server, want) in [
            ("HELLO", "READY", ""),
            ("HELLO", "OTHER", "Маска не подошла"),
            ("WRONG", "READY", "Маска не подошла"),
            ("HELLO", "READY and more", "Таймаут"),
        ] {
            let text = json!({"outbounds": [outbound(port, mask(client, server))]}).to_string();
            let p = Proxy::build(&rv_config::parse_subscription(&text).unwrap().remove(0), "proxy", None).unwrap();
            let r = tokio::time::timeout(Duration::from_secs(20), async {
                let mut s = Box::pin(p.connect(Address::from_ip(dst.ip()), dst.port())).await?;
                s.write_all(b"ping").await?;
                s.flush().await?;
                let mut b = [0; 4];
                s.read_exact(&mut b).await?;
                if b == *b"ping" { Ok(()) } else { Err(rv_core::Error::from(io::Error::other("echo mismatch"))) }
            })
            .await
            .expect("the connection must not hang");
            let said = r.err().map(|e| rv_core::explain::explain(&e)).unwrap_or_default();
            eprintln!("{client} / {server}: {said}");
            assert!(said.starts_with(want) && said.is_empty() == want.is_empty(), "{client} {server}: {said}");
        }
    };
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(tokio::task::LocalSet::new().run_until(run));
}
