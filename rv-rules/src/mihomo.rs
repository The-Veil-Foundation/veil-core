use ring::digest::{SHA256, digest};
use serde_json::{Map, Value, json};
use std::{collections::HashSet, net::IpAddr, str::FromStr};

#[derive(Clone, Debug)]
pub struct Targets {
    pub direct: String,
    pub reject: String,
    pub proxy: String,
    pub known: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSetRef {
    pub url: String,
    pub behavior: Option<String>,
    pub key: String,
}

#[derive(Clone, Debug, Default)]
pub struct Translated {
    pub rules: Vec<Value>,
    pub bypass_apps: Vec<String>,
    pub rule_sets: Vec<RuleSetRef>,
    pub warnings: Vec<String>,
}

pub fn rule_set_key(url: &str) -> String {
    let d = digest(&SHA256, url.as_bytes());
    let hex: String = d.as_ref()[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("ruleset-{hex}")
}

fn ascii(domain: &str) -> String {
    if domain.is_ascii() {
        return domain.to_ascii_lowercase();
    }
    let label = |l: &str| if l.is_ascii() { l.to_ascii_lowercase() } else { format!("xn--{}", punycode(&l.to_lowercase())) };
    domain.split('.').map(label).collect::<Vec<_>>().join(".")
}

fn regex_value(rule: &str) -> Option<&str> {
    let (kind, value) = rule.split_once(',')?;
    kind.trim().eq_ignore_ascii_case("DOMAIN-REGEX").then_some(value.trim())
}

fn punycode(label: &str) -> String {
    let digit = |d: u32| char::from(if d < 26 { b'a' + d as u8 } else { b'0' + (d - 26) as u8 });
    let mut out: String = label.chars().filter(char::is_ascii).collect();
    let basic = out.len() as u32;
    if basic > 0 {
        out.push('-');
    }
    let (mut n, mut delta, mut bias, mut done) = (128u32, 0u32, 72u32, basic);
    while let Some(next) = label.chars().map(u32::from).filter(|&c| c >= n).min() {
        delta = delta.saturating_add((next - n).saturating_mul(done + 1));
        n = next;
        for c in label.chars().map(u32::from) {
            if c < n {
                delta = delta.saturating_add(1);
            }
            if c != n {
                continue;
            }
            let (mut q, mut k) = (delta, 36u32);
            loop {
                let t = k.saturating_sub(bias).clamp(1, 26);
                if q < t {
                    break;
                }
                out.push(digit(t + (q - t) % (36 - t)));
                q = (q - t) / (36 - t);
                k += 36;
            }
            out.push(digit(q));
            delta /= if done == basic { 700 } else { 2 };
            done += 1;
            delta += delta / done;
            bias = 0;
            while delta > 455 {
                delta /= 35;
                bias += 36;
            }
            bias += 36 * delta / (delta + 38);
            delta = 0;
        }
        delta = delta.saturating_add(1);
        n += 1;
    }
    out
}

type Cond = (&'static str, Value);

#[derive(Default)]
struct Block {
    tag: Option<String>,
    except: Vec<Value>,
}

#[derive(Default)]
struct Run {
    tag: String,
    lists: [Option<usize>; 4],
}

struct Ctx<'a> {
    targets: &'a Targets,
    unknown: HashSet<String>,
    out: Translated,
    block: Block,
    run: Run,
}

fn list_of(conds: &[Cond]) -> Option<usize> {
    let [(kind, Value::Array(a))] = conds else { return None };
    match *kind {
        "domain" => Some(0),
        "ip" if a.iter().all(|v| v.as_str().is_some_and(|s| s.starts_with("geoip:"))) => Some(1),
        "ip" => Some(2),
        "processName" => Some(3),
        _ => None,
    }
}

fn append(rule: &mut Value, (kind, value): Cond) {
    if let (Some(Value::Array(to)), Value::Array(more)) = (rule.get_mut(kind), value) {
        to.extend(more);
    }
}

fn excepts(all: Vec<Vec<Cond>>) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let mut lists = [None; 4];
    for mut conds in all {
        let list = list_of(&conds);
        match list.and_then(|l| lists[l]) {
            Some(at) => append(&mut out[at], conds.remove(0)),
            None => {
                if let Some(l) = list {
                    lists[l] = Some(out.len());
                }
                out.push(Value::Object(conds.into_iter().map(|(k, v)| (k.to_string(), v)).collect()));
            }
        }
    }
    out
}

impl Ctx<'_> {
    fn target(&mut self, target: Option<&&str>) -> Result<String, String> {
        match target.filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("no-resolve")) {
            Some(t) => Ok(self.tag(t)),
            None => self.block.tag.clone().ok_or_else(|| "no target".into()),
        }
    }

    fn known(&self, target: &str) -> bool {
        ["DIRECT", "REJECT", "REJECT-DROP", "PROXY", "GLOBAL"].iter().any(|t| target.eq_ignore_ascii_case(t))
            || self.targets.known.iter().any(|t| t == target)
    }

    fn push(&mut self, mut conds: Vec<Cond>, except: Vec<Value>, tag: &str) {
        if self.run.tag != tag {
            self.run = Run { tag: tag.into(), ..Run::default() };
        }
        let list = list_of(&conds).filter(|_| except.is_empty());
        if let Some(at) = list.and_then(|l| self.run.lists[l]) {
            return append(&mut self.out.rules[at], conds.remove(0));
        }
        if let Some(l) = list {
            self.run.lists[l] = Some(self.out.rules.len());
        }
        let mut made = rule(conds, tag);
        let except: Vec<Value> = self.block.except.iter().cloned().chain(except).collect();
        if !except.is_empty() {
            made["except"] = Value::Array(except);
        }
        self.out.rules.push(made);
    }

    fn tag(&mut self, target: &str) -> String {
        match target.to_ascii_uppercase().as_str() {
            "DIRECT" => self.targets.direct.clone(),
            "REJECT" | "REJECT-DROP" => self.targets.reject.clone(),
            "PROXY" | "GLOBAL" => self.targets.proxy.clone(),
            _ if self.targets.known.iter().any(|t| t == target) => target.to_string(),
            _ => {
                if self.unknown.insert(target.to_string()) {
                    self.out.warnings.push(format!("unknown target {target:?} → proxy"));
                }
                self.targets.proxy.clone()
            }
        }
    }
}

fn condition(kind: &str, value: &str) -> Result<Vec<Cond>, String> {
    let list = |s: String| json!([s]);
    Ok(match kind {
        "DOMAIN" => vec![("domain", list(format!("full:{}", ascii(value))))],
        "DOMAIN-SUFFIX" => vec![("domain", list(format!("domain:{}", ascii(value.trim_start_matches('.')))))],
        "DOMAIN-KEYWORD" => vec![("domain", list(format!("keyword:{}", value.to_ascii_lowercase())))],
        "DOMAIN-REGEX" => vec![("domain", list(format!("regexp:{value}")))],
        "GEOSITE" => vec![("domain", list(format!("geosite:{}", value.to_ascii_lowercase())))],
        "IP-SUFFIX" => return Err("IP-SUFFIX is not supported".into()),
        "IP-CIDR" | "IP-CIDR6" => {
            validate_cidr(value)?;
            vec![("ip", list(value.to_string()))]
        }
        "PROCESS-NAME" => vec![("processName", list(value.to_string()))],
        "GEOIP" => vec![("ip", list(format!("geoip:{}", value.to_ascii_lowercase())))],
        "DST-PORT" => vec![("port", json!(value.replace('/', ",")))],
        "SRC-PORT" => vec![("sourcePort", json!(value.replace('/', ",")))],
        "NETWORK" => {
            let v = value.to_ascii_lowercase();
            if v != "tcp" && v != "udp" {
                return Err(format!("NETWORK must be tcp or udp, got {value:?}"));
            }
            vec![("network", json!(v))]
        }
        "IP-ASN" => return Err("IP-ASN is not supported".into()),
        other => return Err(format!("unsupported rule type {other}")),
    })
}

fn validate_cidr(s: &str) -> Result<(), String> {
    let (ip, len) = s.split_once('/').unwrap_or((s, ""));
    let ip = IpAddr::from_str(ip).map_err(|_| format!("bad IP {s:?}"))?;
    if !len.is_empty() {
        let n: u8 = len.parse().map_err(|_| format!("bad prefix {s:?}"))?;
        if n > if ip.is_ipv4() { 32 } else { 128 } {
            return Err(format!("bad prefix {s:?}"));
        }
    }
    Ok(())
}

fn rule(conds: Vec<Cond>, tag: &str) -> Value {
    let mut m = Map::new();
    m.insert("type".into(), json!("field"));
    for (k, v) in conds {
        m.insert(k.into(), v);
    }
    m.insert("outboundTag".into(), json!(tag));
    Value::Object(m)
}

fn sub_rules(s: &str) -> Result<Vec<String>, String> {
    let inner = s.trim().strip_prefix('(').and_then(|x| x.strip_suffix(')')).ok_or("expected ((…),(…))")?;
    let parts = split_top(inner);
    parts
        .into_iter()
        .map(|p| {
            let p = p.trim();
            p.strip_prefix('(').and_then(|x| x.strip_suffix(')')).map(str::to_string).ok_or_else(|| format!("bad sub-rule {p:?}"))
        })
        .collect()
}

fn both(all: Vec<Vec<Cond>>) -> Result<Vec<Cond>, String> {
    let mut merged: Vec<Cond> = Vec::new();
    for (k, v) in all.into_iter().flatten() {
        if merged.iter().any(|(mk, _)| *mk == k) {
            return Err(format!("AND with two {k} conditions (same field) cannot be expressed in xray"));
        }
        merged.push((k, v));
    }
    Ok(merged)
}

fn sub_conditions(body: &str) -> Result<(Vec<Vec<Cond>>, Vec<Value>), String> {
    let (mut all, mut not) = (Vec::new(), Vec::new());
    for sub in sub_rules(body)? {
        let sp = split_top(&sub);
        let kind = sp.first().map(|k| k.trim().to_ascii_uppercase()).unwrap_or_default();
        let value = regex_value(&sub).or(sp.get(1).map(|v| v.trim())).unwrap_or_default();
        if kind == "NOT" {
            let (inner, nested) = sub_conditions(value)?;
            if inner.len() != 1 || !nested.is_empty() {
                return Err("NOT takes one plain condition".into());
            }
            not.extend(inner);
        } else if kind == "AND" {
            let (inner, nested) = sub_conditions(value)?;
            if !nested.is_empty() {
                return Err("NOT inside a nested AND is not supported".into());
            }
            all.push(both(inner)?);
        } else {
            all.push(condition(&kind, value)?);
        }
    }
    Ok((all, excepts(not)))
}

fn translate_line(line: &str, cx: &mut Ctx<'_>) -> Result<(), String> {
    let parts = split_top(line);
    let parts: Vec<&str> = match regex_value(line).map(|r| (r, r.rsplit_once(','))) {
        Some((_, Some((value, target)))) if cx.block.tag.is_none() || cx.known(target.trim()) => {
            vec!["DOMAIN-REGEX", value.trim(), target.trim()]
        }
        Some((value, _)) => vec!["DOMAIN-REGEX", value],
        None => parts.iter().map(|p| p.trim()).collect(),
    };
    let kind = parts.first().map(|k| k.to_ascii_uppercase()).unwrap_or_default();
    match kind.as_str() {
        "ROUTE" => {
            cx.block = Block::default();
            cx.run = Run::default();
            let Some(target) = parts.get(1).filter(|t| !t.is_empty()) else { return Ok(()) };
            cx.block.tag = Some(cx.tag(target));
            if let Some(body) = parts.get(2) {
                let (all, not) = sub_conditions(body)?;
                if !not.is_empty() {
                    return Err("NOT inside an exception is not supported".into());
                }
                cx.block.except = excepts(all);
            }
        }
        "MATCH" | "FINAL" => {
            let tag = cx.target(parts.get(1)).map_err(|_| "MATCH needs a target")?;
            cx.push(vec![("network", json!("tcp,udp"))], Vec::new(), &tag);
        }
        "PROCESS-NAME-REGEX" | "PROCESS-PATH" => return Err(format!("{kind} is not supported, use PROCESS-NAME with a package name")),
        "RULE-SET" => {
            let url = parts.get(1).ok_or("no url")?;
            let behavior = parts.get(3).map(|b| b.to_ascii_lowercase()).filter(|b| b != "no-resolve");
            let key = rule_set_key(url);
            let tag = cx.target(parts.get(2))?;
            if behavior.as_deref() != Some("ipcidr") {
                cx.push(vec![("domain", json!([format!("geosite:{key}")]))], Vec::new(), &tag);
            }
            if behavior.as_deref() != Some("domain") {
                cx.push(vec![("ip", json!([format!("geoip:{key}")]))], Vec::new(), &tag);
            }
            cx.out.rule_sets.push(RuleSetRef { url: url.to_string(), behavior, key });
        }
        "AND" | "OR" | "NOT" => {
            let body = parts.get(1).ok_or("no sub-rules")?;
            let (all, not) = if kind == "NOT" {
                (vec![vec![("network", json!("tcp,udp"))]], sub_conditions(&format!("((NOT,{body}))"))?.1)
            } else {
                sub_conditions(body)?
            };
            let tag = cx.target(parts.get(2))?;
            if kind == "OR" {
                if !not.is_empty() {
                    return Err("NOT inside OR is not supported".into());
                }
                for conds in all {
                    cx.push(conds, Vec::new(), &tag);
                }
                return Ok(());
            }
            let mut merged = both(all)?;
            if merged.is_empty() {
                merged.push(("network", json!("tcp,udp")));
            }
            cx.push(merged, not, &tag);
        }
        _ => {
            let value = parts.get(1).ok_or("expected TYPE,value,TARGET")?;
            let conds = condition(&kind, value)?;
            let tag = cx.target(parts.get(2))?;
            if kind == "PROCESS-NAME" && cx.block.except.is_empty() && parts.get(2).is_some_and(|t| t.eq_ignore_ascii_case("DIRECT")) {
                cx.out.bypass_apps.push(value.to_string());
            }
            cx.push(conds, Vec::new(), &tag);
        }
    }
    Ok(())
}

pub fn translate(text: &str, targets: &Targets) -> Translated {
    let mut cx = Ctx { targets, unknown: HashSet::new(), out: Translated::default(), block: Block::default(), run: Run::default() };
    let mut bad: Vec<(String, Vec<String>)> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let mut s = line.trim();
        if let Some(x) = s.strip_prefix("- ") {
            s = x.trim();
        }
        let s = s.split(" #").next().unwrap_or("").trim().trim_matches(['\'', '"']);
        if s.is_empty() || s.starts_with('#') || s == "rules:" {
            continue;
        }
        if let Err(e) = translate_line(s, &mut cx) {
            match bad.iter_mut().find(|(known, _)| *known == e) {
                Some((_, lines)) => lines.push((i + 1).to_string()),
                None => bad.push((e, vec![(i + 1).to_string()])),
            }
        }
    }
    cx.out.warnings.extend(bad.into_iter().map(|(e, lines)| format!("line {}: {e}", lines.join(", "))));
    cx.out
}

fn split_top(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0i32, 0usize);
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(s[start..i].trim().to_owned());
                start = i + 1
            }
            _ => {}
        }
    }
    out.push(s[start..].trim().to_owned());
    out
}

pub fn parse_rule_set(text: &str, behavior: Option<&str>) -> (Vec<String>, Vec<(IpAddr, u8)>) {
    let mut lines = Vec::new();
    for l in text.lines() {
        let mut s = l.trim();
        if s.starts_with("payload:") {
            continue;
        }
        if let Some(x) = s.strip_prefix("- ") {
            s = x.trim()
        }
        s = s.trim_matches(['\'', '\"']);
        if !s.is_empty() && !s.starts_with('#') {
            lines.push(s.to_owned())
        }
    }
    let beh = behavior.map(str::to_ascii_lowercase).unwrap_or_else(|| {
        let classical = lines
            .iter()
            .filter(|l| {
                let p = split_top(l);
                p.len() >= 2
                    && matches!(
                        p[0].to_ascii_uppercase().as_str(),
                        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-REGEX" | "IP-CIDR" | "IP-CIDR6"
                    )
            })
            .count();
        if classical * 2 >= lines.len().max(1) {
            "classical".into()
        } else if lines.iter().all(|l| validate_cidr(l).is_ok()) {
            "ipcidr".into()
        } else {
            "domain".into()
        }
    });
    let (mut domains, mut ips) = (Vec::new(), Vec::new());
    for s in lines {
        match beh.as_str() {
            "ipcidr" => {
                if validate_cidr(&s).is_ok() {
                    let (ip, p) = s.split_once('/').unwrap_or((&s, ""));
                    let addr = IpAddr::from_str(ip).ok();
                    let max = if addr.is_some_and(|x| x.is_ipv4()) { 32 } else { 128 };
                    if let Some(a) = addr {
                        ips.push((a, p.parse().unwrap_or(max)))
                    }
                }
            }
            "classical" => {
                let p = split_top(&s);
                if p.len() < 2 {
                    continue;
                }
                let x = regex_value(&s).unwrap_or(&p[1]);
                match p[0].to_ascii_uppercase().as_str() {
                    "DOMAIN" => domains.push(format!("full:{}", ascii(x))),
                    "DOMAIN-SUFFIX" => domains.push(format!("domain:{}", ascii(x))),
                    "DOMAIN-KEYWORD" => domains.push(format!("keyword:{x}")),
                    "DOMAIN-REGEX" => domains.push(format!("regexp:{x}")),
                    "IP-CIDR" | "IP-CIDR6" if validate_cidr(x).is_ok() => {
                        let (a, b) = x.split_once('/').unwrap_or((x, ""));
                        if let Ok(addr) = IpAddr::from_str(a) {
                            let max = if addr.is_ipv4() { 32 } else { 128 };
                            ips.push((addr, b.parse().unwrap_or(max)))
                        }
                    }
                    _ => {}
                }
            }
            _ => {
                if let Some(x) = s.strip_prefix("+.").or_else(|| s.strip_prefix("*.")).or_else(|| s.strip_prefix('.')) {
                    domains.push(format!("domain:{}", ascii(x)))
                } else {
                    domains.push(format!("full:{}", ascii(&s)))
                }
            }
        }
    }
    (domains, ips)
}

#[cfg(kani)]
#[path = "proofs/mihomo.rs"]
mod proofs;
