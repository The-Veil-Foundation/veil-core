use base64::Engine;
use serde_json::{Map, Value};

pub const MAX_LEN: usize = 64 * 1024;
const MAX_NODES: usize = 1024;
const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tcp {
    pub clients: Vec<Vec<Item>>,
    pub servers: Vec<Vec<Item>>,
    pub vars: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Udp {
    pub standalone: bool,
    pub client: Vec<Item>,
    pub server: Vec<Item>,
    pub vars: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub delay: (i32, i32),
    pub save: Option<usize>,
    pub body: Body,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Rand { len: usize, min: u8, max: u8 },
    Bytes(Vec<u8>),
    Var(usize),
    Expr(Expr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expr {
    pub op: Op,
    pub args: Vec<Arg>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arg {
    Bytes(Vec<u8>),
    Num(u64),
    Var(usize),
    Meta(Meta),
    Expr(Expr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Concat,
    Slice,
    Truncate,
    Pad,
    Be16,
    Be32,
    Le16,
    Le32,
    Le64,
    Xor16,
    Xor32,
    Add,
    Sub,
    And,
    Or,
    Shl,
    Shr,
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Meta {
    LocalPort,
    RemotePort,
    LocalIp4,
    RemoteIp4,
    Unknown(String),
}

type Object = Map<String, Value>;

#[derive(Default)]
struct Parser<'a> {
    names: Vec<&'a str>,
    nodes: usize,
    bytes: usize,
}

fn field<'a>(o: &'a Object, k: &str) -> Option<&'a Value> {
    o.get(k).or_else(|| o.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v))
}

fn set<'a>(o: &'a Object, k: &str) -> Option<&'a Value> {
    field(o, k).filter(|v| !v.is_null())
}

fn object(v: &Value) -> Result<Option<&Object>, String> {
    match v {
        Value::Null => Ok(None),
        Value::Object(o) => Ok(Some(o)),
        v => Err(format!("expected an object, got {v}")),
    }
}

fn text<'a>(o: &'a Object, k: &str) -> Result<&'a str, String> {
    set(o, k).map_or(Ok(""), |v| v.as_str().ok_or_else(|| format!("{k} must be a string")))
}

fn list<'a>(o: &'a Object, k: &str) -> Result<&'a [Value], String> {
    set(o, k).map_or(Ok(&[]), |v| items(v).map_err(|_| format!("{k} must be a list")))
}

fn items(v: &Value) -> Result<&[Value], String> {
    match v {
        Value::Null => Ok(&[]),
        Value::Array(a) => Ok(a),
        v => Err(format!("expected a list, got {v}")),
    }
}

fn int(v: &Value) -> Option<i32> {
    v.as_i64()?.try_into().ok()
}

fn range(v: &Value) -> Result<(i32, i32), String> {
    let r = match v {
        Value::Null => Some((0, 0)),
        Value::String(s) if s.is_empty() => Some((0, 0)),
        Value::String(s) => match s.parse::<i64>() {
            Ok(n) => Some((n, n)),
            Err(_) => s
                .char_indices()
                .skip(1)
                .find(|(_, c)| *c == '-')
                .and_then(|(at, _)| Some((s[..at].parse().ok()?, s[at + 1..].parse().ok()?))),
        }
        .map(|(a, b): (i64, i64)| (a as i32, b as i32)),
        v => int(v).map(|n| (n, n)),
    };
    let (a, b) = r.ok_or_else(|| format!("bad range {v}"))?;
    Ok((a.min(b), a.max(b)))
}

fn base64(s: &str) -> Result<Vec<u8>, String> {
    use base64::engine::{GeneralPurpose, GeneralPurposeConfig};
    const GO: GeneralPurpose =
        GeneralPurpose::new(&base64::alphabet::STANDARD, GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true));
    GO.decode(s.replace(['\r', '\n'], "")).map_err(|e| format!("base64: {e}"))
}

fn bytes(v: Option<&Value>, kind: &str) -> Result<Vec<u8>, String> {
    let kind = kind.to_lowercase();
    if matches!(kind.as_str(), "" | "array") {
        return match v {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::String(s)) => base64(s),
            Some(v) => items(v)?
                .iter()
                .map(|b| if b.is_null() { Some(0) } else { b.as_u64()?.try_into().ok() })
                .collect::<Option<_>>()
                .ok_or_else(|| "bytes must be numbers from 0 to 255".into()),
        };
    }
    let s = match v {
        Some(Value::Null) => "",
        v => v.and_then(Value::as_str).ok_or("packet must be a string")?,
    };
    match kind.as_str() {
        "str" => Ok(s.as_bytes().to_vec()),
        "hex" => hex::decode(s).map_err(|e| format!("hex: {e}")),
        "base64" => base64(s),
        _ => Err(format!("unknown type `{kind}`")),
    }
}

impl<'a> Parser<'a> {
    fn var(&mut self, name: &'a str) -> Result<Option<usize>, String> {
        if name.is_empty() {
            return Ok(None);
        }
        if name.starts_with(|c: char| c.is_ascii_digit()) || !name.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric()) {
            return Err(format!("invalid variable name `{name}`"));
        }
        Ok(Some(self.names.iter().position(|n| *n == name).unwrap_or_else(|| {
            self.names.push(name);
            self.names.len() - 1
        })))
    }

    fn grow(&mut self, bytes: usize) -> Result<(), String> {
        self.nodes += 1;
        self.bytes = self.bytes.saturating_add(bytes);
        if self.nodes > MAX_NODES || self.bytes > MAX_LEN { Err("the header is too big".into()) } else { Ok(()) }
    }

    fn sequences(&mut self, o: &'a Object, k: &str) -> Result<Vec<Vec<Item>>, String> {
        list(o, k)?.iter().map(|s| self.sequence(items(s)?, true)).collect()
    }

    fn sequence(&mut self, s: &'a [Value], delay: bool) -> Result<Vec<Item>, String> {
        s.iter().map(|v| self.item(v, delay)).collect()
    }

    fn item(&mut self, v: &'a Value, delay: bool) -> Result<Item, String> {
        let Some(o) = object(v)? else {
            self.grow(0)?;
            return Ok(Item { delay: (0, 0), save: None, body: Body::Bytes(Vec::new()) });
        };
        let (packet, kind) = (field(o, "packet"), text(o, "type")?);
        let rand = set(o, "rand").map_or(Some(0), int).ok_or("rand must be a number")?;
        let save = self.var(text(o, "capture")?)?;
        let reuse = self.var(text(o, "reuse")?)?;
        let transform = set(o, "transform");
        let kinds = [packet.is_some(), rand > 0, reuse.is_some(), transform.is_some()].into_iter().filter(|k| *k).count();
        if kinds > 1 || kinds == 0 && save.is_some() {
            return Err("exactly one of packet, rand, reuse and transform must be set".into());
        }
        let (min, max) = set(o, "randRange").map_or(Ok((0, 255)), range)?;
        let (Ok(min), Ok(max)) = (u8::try_from(min), u8::try_from(max)) else { return Err("invalid randRange".into()) };
        let packet = bytes(packet, kind)?;
        let expr = transform.map(|t| self.expr(t, 0)).transpose()?;
        let body = match (expr, reuse) {
            (Some(e), _) => Body::Expr(e),
            (_, Some(v)) => Body::Var(v),
            _ if rand > 0 => Body::Rand { len: rand as usize, min, max },
            _ => Body::Bytes(packet),
        };
        self.grow(match &body {
            Body::Rand { len, .. } => *len,
            Body::Bytes(b) => b.len(),
            _ => 0,
        })?;
        Ok(Item { delay: field(o, "delay").filter(|_| delay).map_or(Ok((0, 0)), range)?, save, body })
    }

    fn expr(&mut self, v: &'a Value, depth: usize) -> Result<Expr, String> {
        if depth >= MAX_DEPTH {
            return Err("transform is nested too deep".into());
        }
        let o = object(v)?.ok_or("transform must be an object")?;
        let op = match text(o, "op")? {
            "" => return Err("transform op is required".into()),
            "concat" => Op::Concat,
            "slice" => Op::Slice,
            "truncate" => Op::Truncate,
            "pad" => Op::Pad,
            "be16" => Op::Be16,
            "be32" => Op::Be32,
            "le16" => Op::Le16,
            "le32" => Op::Le32,
            "le64" => Op::Le64,
            "xor16" => Op::Xor16,
            "xor32" => Op::Xor32,
            "add" => Op::Add,
            "sub" => Op::Sub,
            "and" => Op::And,
            "or" => Op::Or,
            "shl" => Op::Shl,
            "shr" => Op::Shr,
            other => Op::Unknown(other.into()),
        };
        let args = list(o, "args")?;
        if args.is_empty() {
            return Err("transform args are required".into());
        }
        Ok(Expr { op, args: args.iter().map(|a| self.arg(a, depth + 1)).collect::<Result<_, _>>()? })
    }

    fn arg(&mut self, v: &'a Value, depth: usize) -> Result<Arg, String> {
        let one = "a transform arg must set exactly one value";
        let o = object(v)?.ok_or(one)?;
        let (raw, kind) = (field(o, "bytes"), text(o, "type")?);
        let num = set(o, "u64").map(|n| n.as_u64().ok_or("u64 must be a number")).transpose()?;
        let (reuse, meta) = (text(o, "reuse")?, text(o, "metadata")?);
        let transform = set(o, "transform");
        if [raw.is_some(), num.is_some(), !reuse.is_empty(), !meta.is_empty(), transform.is_some()].into_iter().filter(|k| *k).count() != 1
        {
            return Err(one.into());
        }
        self.grow(0)?;
        Ok(if raw.is_some() {
            let b = bytes(raw, kind)?;
            self.grow(b.len())?;
            Arg::Bytes(b)
        } else if let Some(n) = num {
            Arg::Num(n)
        } else if let Some(v) = self.var(reuse)? {
            Arg::Var(v)
        } else if let Some(t) = transform {
            Arg::Expr(self.expr(t, depth)?)
        } else {
            Arg::Meta(match meta {
                "local_port" | "dst_port_u16" => Meta::LocalPort,
                "remote_port" | "src_port_u16" => Meta::RemotePort,
                "local_ip4_u32" | "dst_ip4_u32" => Meta::LocalIp4,
                "remote_ip4_u32" | "src_ip4_u32" => Meta::RemoteIp4,
                other => Meta::Unknown(other.into()),
            })
        })
    }
}

impl Tcp {
    pub fn parse(v: &Value) -> Result<Self, String> {
        let mut p = Parser::default();
        let mut run = || {
            let Some(o) = object(v)? else { return Ok(Self::default()) };
            let (clients, servers) = (p.sequences(o, "clients")?, p.sequences(o, "servers")?);
            p.sequences(o, "errors")?;
            Ok(Self { clients, servers, vars: p.names.len() })
        };
        run().map_err(|e: String| format!("header-custom: {e}"))
    }
}

impl Udp {
    pub fn parse(v: &Value) -> Result<Self, String> {
        let mut p = Parser::default();
        let mut run = || {
            let Some(o) = object(v)? else { return Ok(Self::default()) };
            let standalone = match text(o, "mode")? {
                "" | "prefix" => false,
                "standalone" => true,
                other => return Err(format!("unknown udp mode `{other}`")),
            };
            let (client, server) = (p.sequence(list(o, "client")?, false)?, p.sequence(list(o, "server")?, false)?);
            Ok(Self { standalone, client, server, vars: p.names.len() })
        };
        run().map_err(|e: String| format!("header-custom: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn one(item: Value) -> Result<Item, String> {
        Tcp::parse(&json!({"clients": [[item]]})).map(|mut t| t.clients.remove(0).remove(0))
    }

    #[test]
    fn packets_of_every_kind() {
        for (item, want) in [
            (json!({"packet": [1, 2, 255]}), &[1u8, 2, 255][..]),
            (json!({"packet": "AQI=", "type": "ARRAY"}), &[1, 2]),
            (json!({"packet": "GET /", "type": "Str"}), b"GET /"),
            (json!({"Packet": "00fF", "type": "hex"}), &[0, 255]),
            (json!({"packet": "AP8=\n", "type": "base64"}), &[0, 255]),
            (json!({"packet": null, "type": "hex"}), b""),
            (json!({"packet": []}), b""),
            (json!({}), b""),
            (Value::Null, b""),
        ] {
            assert_eq!(one(item.clone()).unwrap().body, Body::Bytes(want.to_vec()), "{item}");
        }
    }

    #[test]
    fn broken_items_are_refused() {
        for item in [
            json!({"packet": [], "rand": 4}),
            json!({"rand": 4, "reuse": "a"}),
            json!({"capture": "a"}),
            json!({"rand": 1, "capture": "1a"}),
            json!({"rand": 1, "randRange": "0-256"}),
            json!({"rand": 1, "randRange": -1}),
            json!({"rand": "1"}),
            json!({"rand": 4, "type": "hex"}),
            json!({"packet": [256]}),
            json!({"packet": "0xff", "type": "hex"}),
            json!({"packet": "x", "type": "utf8"}),
            json!({"transform": {"op": "", "args": [{"u64": 1}]}}),
            json!({"transform": {"op": "be16", "args": []}}),
            json!({"transform": {"op": "be16", "args": [{"u64": 1, "reuse": "a"}]}}),
            json!({"transform": {"op": "be16", "args": [{"u64": -1}]}}),
            json!({"packet": [1], "delay": "a"}),
            json!([1]),
        ] {
            let e = one(item.clone()).expect_err(&item.to_string());
            assert!(e.starts_with("header-custom: "), "{e}");
        }
        assert!(Udp::parse(&json!({"mode": "Prefix"})).is_err());
        assert!(Tcp::parse(&json!({"errors": [[{"capture": "a"}]]})).is_err());
    }

    #[test]
    fn ranges_and_names() {
        let t = Tcp::parse(&json!({
            "clients": [[{"rand": 4, "randRange": "9-5", "capture": "a", "delay": "20-10"}, {"reuse": "b"}], null],
            "servers": [[{"reuse": "a"}, {"transform": {"op": "nope", "args": [{"metadata": "x"}]}}]],
        }))
        .unwrap();
        assert_eq!(t.clients[0][0], Item { delay: (10, 20), save: Some(0), body: Body::Rand { len: 4, min: 5, max: 9 } });
        assert_eq!((&t.clients[0][1].body, t.clients[1].len(), t.vars), (&Body::Var(1), 0, 2));
        assert_eq!(t.servers[0][0].body, Body::Var(0));
        assert!(matches!(&t.servers[0][1].body, Body::Expr(e) if e.op == Op::Unknown("nope".into())));
        assert_eq!([json!("-5-10"), json!("-9--3"), json!(""), json!(7)].map(|v| range(&v).unwrap()), [(-5, 10), (-9, -3), (0, 0), (7, 7)]);
    }

    #[test]
    fn junk_sizes_are_refused() {
        let deep = (0..40).fold(json!({"u64": 1}), |v, _| json!({"transform": {"op": "add", "args": [v, {"u64": 0}]}}));
        for v in [
            json!({"clients": [[{"rand": i32::MAX}]]}),
            json!({"clients": vec![vec![json!({"rand": 60000}); 2]; 1]}),
            json!({"clients": vec![vec![json!({}); 64]; 64]}),
            json!({"clients": [[{"transform": {"op": "be16", "args": [deep]}}]]}),
        ] {
            assert!(Tcp::parse(&v).is_err());
        }
    }
}
