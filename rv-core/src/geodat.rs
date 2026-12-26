use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::IpAddr;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::engine::{Options, RoutingMode, covers, smart_rules_json};
use crate::geo::{self, GeoData};
use crate::lang::t;
use rv_rules::SiteBuilder;

pub const MAX_DAT: u64 = 256 << 20;
const KINDS: [(&str, &str); 2] = [("geosite", "geositeurl"), ("geoip", "geoipurl")];
const PRIVATE: (&str, &str) = ("geoip", "private");
const MAX_REFS: usize = 256;
const MAX_TEXT: u64 = 64 << 10;

fn bad() -> String {
    t("Это не файл .dat с категориями geosite или geoip", "This isn't a .dat file with geosite or geoip categories").into()
}

pub fn too_big() -> String {
    t("Файл слишком большой", "The file is too big").into()
}

fn hash(url: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, url.as_bytes());
    crate::hex(&d.as_ref()[..4])
}

pub fn tag(url: &str) -> String {
    format!("d{}", hash(url))
}

pub fn source_tag(url: &str) -> String {
    format!("s{}", hash(url))
}

fn is_tag(tag: &str, first: &[u8]) -> bool {
    let b = tag.as_bytes();
    b.len() == 9 && first.contains(&b[0]) && b[1..].iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

fn is_own(name: &str) -> bool {
    name.get(..9).is_some_and(|t| is_tag(t, b"ds")) && name[9..].starts_with('-')
}

pub(crate) fn is_source(list: &str) -> bool {
    KINDS.iter().any(|(k, _)| list.strip_prefix(k).and_then(|n| n.strip_prefix('-')).is_some_and(|n| is_own(n) && n.starts_with('s')))
}

pub fn source(url: &str) -> Value {
    let mut url = url.trim().to_string();
    let path = url.split_once("://").map_or("", |(_, p)| p).to_string();
    let mut parts = path.split('/');
    let host = parts.next().unwrap_or_default();
    let owner = match host {
        "github.com" | "raw.githubusercontent.com" => parts.next(),
        "cdn.jsdelivr.net" => parts.nth(1),
        _ => None,
    };
    if host == "github.com" {
        url = url.replacen("/blob/", "/raw/", 1);
    }
    let host = host.rsplit('@').next().unwrap_or(host);
    json!({ "id": source_tag(&url), "name": owner.filter(|o| !o.is_empty()).unwrap_or(host), "url": url })
}

fn is_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.starts_with('.')
        && !name.contains("..")
        && name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"!@._-".contains(&c))
}

fn file(dir: &Path, kind: &str, name: &str) -> PathBuf {
    dir.join(format!("{kind}-{name}.list"))
}

fn part(dir: &Path, tag: &str, ext: &str) -> PathBuf {
    dir.join(format!("src-{tag}.{ext}"))
}

fn modified(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

fn save(path: &Path, write: impl FnOnce(&mut BufWriter<File>) -> Result<(), String>) -> Result<(), String> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let tmp = path.with_extension(format!("{}-{}.tmp", std::process::id(), NEXT.fetch_add(1, Relaxed)));
    let r = File::create(&tmp).map_err(|e| e.to_string()).and_then(|f| {
        let mut w = BufWriter::new(f);
        write(&mut w)?;
        w.flush().and_then(|_| std::fs::rename(&tmp, path)).map_err(|e| e.to_string())
    });
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

enum Field {
    Int(u64),
    Bytes(u64),
}

struct Dat {
    r: BufReader<File>,
    at: u64,
    len: u64,
}

impl Dat {
    fn open(path: &Path) -> Result<Dat, String> {
        let f = File::open(path).map_err(|e| e.to_string())?;
        let len = f.metadata().map_err(|e| e.to_string())?.len();
        Ok(Dat { r: BufReader::with_capacity(64 << 10, f), at: 0, len })
    }

    fn peek(&mut self) -> Result<u8, String> {
        self.r.fill_buf().map_err(|e| e.to_string())?.first().copied().ok_or_else(bad)
    }

    fn seek(&mut self, to: u64) -> Result<(), String> {
        self.r.seek_relative(to as i64 - self.at as i64).map_err(|e| e.to_string())?;
        self.at = to;
        Ok(())
    }

    fn varint(&mut self) -> Result<u64, String> {
        let mut r = 0u64;
        for shift in (0..64).step_by(7) {
            let x = self.peek()?;
            self.r.consume(1);
            self.at += 1;
            r |= u64::from(x & 0x7f) << shift;
            if x & 0x80 == 0 {
                return Ok(r);
            }
        }
        Err(bad())
    }

    fn next(&mut self, end: u64) -> Result<Option<(u64, Field)>, String> {
        while self.at < end {
            let key = self.varint()?;
            let size = match key & 7 {
                0 => {
                    let v = self.varint()?;
                    return if key >> 3 == 0 || self.at > end { Err(bad()) } else { Ok(Some((key >> 3, Field::Int(v)))) };
                }
                1 => 8,
                2 => self.varint()?,
                5 => 4,
                _ => return Err(bad()),
            };
            let to = self.at.checked_add(size).filter(|&to| to <= end && key >> 3 != 0).ok_or_else(bad)?;
            if key & 7 == 2 {
                return Ok(Some((key >> 3, Field::Bytes(to))));
            }
            self.seek(to)?;
        }
        if self.at == end { Ok(None) } else { Err(bad()) }
    }

    fn read(&mut self, to: u64, buf: &mut Vec<u8>) -> Result<(), String> {
        let n = to - self.at;
        if n > MAX_TEXT {
            return Err(bad());
        }
        buf.clear();
        buf.resize(n as usize, 0);
        self.r.read_exact(buf).map_err(|e| e.to_string())?;
        self.at = to;
        Ok(())
    }

    fn name(&mut self, to: u64) -> Result<String, String> {
        let mut b = Vec::new();
        self.read(to, &mut b)?;
        Ok(String::from_utf8_lossy(&b).to_ascii_lowercase())
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
struct Entry {
    name: String,
    at: u64,
    count: u64,
}

fn scan(path: &Path) -> Result<(&'static str, Vec<Entry>), String> {
    let mut d = Dat::open(path)?;
    let (mut kind, mut out, mut seen) = (None, Vec::new(), HashSet::new());
    loop {
        let at = d.at;
        let end = match d.next(d.len)? {
            Some((1, Field::Bytes(end))) => end,
            Some((_, Field::Bytes(end))) => {
                d.seek(end)?;
                continue;
            }
            Some(_) => continue,
            None => break,
        };
        let (mut e, mut inverse) = (Entry { at, ..Default::default() }, false);
        while let Some((f, v)) = d.next(end)? {
            match (f, v) {
                (1, Field::Bytes(to)) => e.name = d.name(to)?,
                (2, Field::Bytes(to)) => {
                    if kind.is_none() && to > d.at {
                        kind = Some(match d.peek()? {
                            0x08 | 0x12 => "geosite",
                            0x0a | 0x10 => "geoip",
                            _ => return Err(bad()),
                        });
                    }
                    e.count += 1;
                    d.seek(to)?;
                }
                (3, Field::Int(v)) => inverse = v != 0,
                (_, Field::Bytes(to)) => d.seek(to)?,
                _ => {}
            }
        }
        if !inverse && is_name(&e.name) && seen.insert(e.name.clone()) {
            out.push(e);
        }
    }
    kind.filter(|_| !out.is_empty()).map(|k| (k, out)).ok_or_else(bad)
}

fn spec<'a>(kind: &str, name: &'a str) -> (&'a str, Option<&'a str>, bool) {
    match name.split_once('@').filter(|_| kind == "geosite") {
        Some((base, a)) if !a.is_empty() => (base, Some(a.trim_start_matches('!')), a.starts_with('!')),
        Some((base, _)) => (base, None, false),
        None => (name, None, false),
    }
}

fn write_list(d: &mut Dat, kind: &str, e: &Entry, name: &str, path: &Path) -> Result<(), String> {
    let (_, attr, not) = spec(kind, name);
    d.seek(e.at)?;
    let Some((1, Field::Bytes(end))) = d.next(d.len)? else { return Err(bad()) };
    save(path, |w| {
        let (mut buf, mut key) = (Vec::new(), Vec::new());
        while let Some((f, v)) = d.next(end)? {
            match (f, v) {
                (1, Field::Bytes(to)) if d.name(to)? != e.name => return Err(bad()),
                (2, Field::Bytes(to)) if kind == "geoip" => {
                    let mut prefix = None;
                    buf.clear();
                    while let Some(x) = d.next(to)? {
                        match x {
                            (1, Field::Bytes(to)) => d.read(to, &mut buf)?,
                            (2, Field::Int(p)) => prefix = Some(p),
                            (_, Field::Bytes(to)) => d.seek(to)?,
                            _ => {}
                        }
                    }
                    let ip = <[u8; 4]>::try_from(&buf[..]).map(IpAddr::from).or_else(|_| <[u8; 16]>::try_from(&buf[..]).map(IpAddr::from));
                    if let Ok(ip) = ip {
                        writeln!(w, "{ip}/{}", prefix.unwrap_or(0)).map_err(|e| e.to_string())?;
                    }
                }
                (2, Field::Bytes(to)) => {
                    let (mut ty, mut has) = (0, false);
                    buf.clear();
                    while let Some(x) = d.next(to)? {
                        match x {
                            (1, Field::Int(v)) => ty = v,
                            (2, Field::Bytes(to)) => d.read(to, &mut buf)?,
                            (3, Field::Bytes(to)) => {
                                while let Some(x) = d.next(to)? {
                                    if let (f, Field::Bytes(to)) = x {
                                        d.read(to, &mut key)?;
                                        has |= f == 1 && attr.is_some_and(|a| a.as_bytes().eq_ignore_ascii_case(&key));
                                    }
                                }
                            }
                            (_, Field::Bytes(to)) => d.seek(to)?,
                            _ => {}
                        }
                    }
                    let kind = ["keyword", "regexp", "domain", "full"].get(ty as usize);
                    if let Some(kind) = kind.filter(|_| (attr.is_none() || has != not) && !buf.contains(&b'\n')) {
                        writeln!(w, "{kind}:{}", String::from_utf8_lossy(&buf)).map_err(|e| e.to_string())?;
                    }
                }
                (_, Field::Bytes(to)) => d.seek(to)?,
                _ => {}
            }
        }
        Ok(())
    })
}

pub fn put(dir: &Path, tag: &str, from: &Path) -> Result<Value, String> {
    if !is_tag(tag, b"s") {
        return Err(bad());
    }
    let (kind, all) = scan(from)?;
    let idx = part(dir, tag, "idx");
    let last = modified(&idx);
    std::fs::rename(from, part(dir, tag, "dat")).map_err(|e| e.to_string())?;
    save(&idx, |w| {
        writeln!(w, "{kind}").map_err(|e| e.to_string())?;
        all.iter().try_for_each(|e| writeln!(w, "{} {} {}", e.at, e.count, e.name)).map_err(|e| e.to_string())
    })?;
    for p in lists(dir, tag).filter(|p| modified(p) < last) {
        let _ = std::fs::remove_file(p);
    }
    Ok(info(dir, tag))
}

pub fn remove(dir: &Path, tag: &str) {
    if is_tag(tag, b"s") {
        for p in lists(dir, tag).chain(["dat", "idx", "etag", "tmp"].map(|x| part(dir, tag, x))) {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn lists(dir: &Path, tag: &str) -> impl Iterator<Item = PathBuf> {
    let own = KINDS.map(|(kind, _)| format!("{kind}-{tag}-"));
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(move |e| e.file_name().to_str().is_some_and(|n| own.iter().any(|o| n.starts_with(o)) && n.ends_with(".list")))
        .map(|e| e.path())
}

pub fn apply(opts: &mut Options, sources: &Value, dir: &Path) -> GeoData {
    let own = Own::new(dir, sources);
    let mut geo = geo::load_dir(dir);
    opts.user_rules = own.rules(&opts.user_rules);
    own.load(&mut geo, &opts.user_rules);
    if opts.routing == RoutingMode::Smart {
        own.load(&mut geo, &smart_rules_json().to_string());
    }
    opts.sub_routing = opts.sub_routing.take().map(|r| localize_json(&r, dir));
    geo
}

fn index(dir: &Path, tag: &str) -> Option<(&'static str, Vec<Entry>)> {
    let text = std::fs::read_to_string(part(dir, tag, "idx")).ok()?;
    let mut lines = text.lines();
    let first = lines.next()?;
    let kind = KINDS.iter().find(|(k, _)| *k == first)?.0;
    let entry = |l: &str| {
        let mut p = l.splitn(3, ' ');
        Some(Entry { at: p.next()?.parse().ok()?, count: p.next()?.parse().ok()?, name: p.next()?.to_string() })
    };
    Some((kind, lines.filter_map(entry).collect()))
}

pub fn info(dir: &Path, tag: &str) -> Value {
    let Some((kind, all)) = index(dir, tag) else { return Value::Null };
    let at = modified(&part(dir, tag, "etag")).max(modified(&part(dir, tag, "idx")));
    let ms = at.and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis() as u64);
    let size = std::fs::metadata(part(dir, tag, "dat")).map_or(0, |m| m.len());
    json!({ "kind": kind, "count": all.len(), "size": size, "updated": ms })
}

pub fn tags(sources: &Value) -> Vec<String> {
    let id = |x: &Value| x.as_str().or_else(|| x["id"].as_str()).filter(|t| is_tag(t, b"s")).map(str::to_string);
    sources.as_array().into_iter().flatten().filter_map(id).collect()
}

struct Source {
    tag: String,
    kind: &'static str,
    all: Vec<Entry>,
}

pub struct Own {
    dir: PathBuf,
    all: Vec<Source>,
}

impl Own {
    pub fn new(dir: &Path, sources: &Value) -> Own {
        let load = |tag: String| index(dir, &tag).map(|(kind, all)| Source { tag, kind, all });
        Own { dir: dir.into(), all: tags(sources).into_iter().filter_map(load).collect() }
    }

    fn find(&self, kind: &str, name: &str) -> Option<String> {
        let name = name.to_ascii_lowercase();
        if (kind, name.as_str()) == PRIVATE || !is_name(&name) {
            return None;
        }
        let base = spec(kind, &name).0;
        self.all.iter().filter(|s| s.kind == kind).find_map(|s| {
            let e = s.all.iter().find(|e| e.name == base)?;
            let own = format!("{}-{name}", s.tag);
            let path = file(&self.dir, kind, &own);
            if modified(&path).is_none_or(|m| Some(m) < modified(&part(&self.dir, &s.tag, "idx")))
                && let Err(e) = Dat::open(&part(&self.dir, &s.tag, "dat")).and_then(|mut d| write_list(&mut d, kind, e, &name, &path))
            {
                tracing::warn!("geo {kind}:{name} from {}: {e}", s.tag);
                return None;
            }
            Some(own)
        })
    }

    pub fn rules(&self, text: &str) -> String {
        if self.all.is_empty() {
            return text.to_string();
        }
        rewrite(text, |kind, name| self.find(kind, name))
    }

    pub fn load(&self, geo: &mut GeoData, text: &str) {
        if self.all.is_empty() {
            return;
        }
        each(text, |kind, r| {
            let name = text[r].to_ascii_lowercase();
            if if kind == "geoip" { geo.geoip.contains_key(&name) } else { geo.has_site(&name) } {
                return;
            }
            let Some(own) = Some(name.clone()).filter(|n| is_own(n)).or_else(|| self.find(kind, &name)) else { return };
            let path = file(&self.dir, kind, &own);
            let r = if kind == "geoip" {
                let mut nets = Vec::new();
                rows(&path, |l| nets.extend(geo::net(l))).map(|_| drop(geo.geoip.insert(name, nets))).map_err(|e| e.to_string())
            } else {
                let mut site = SiteBuilder::new(&name);
                rows(&path, |l| site.push(&geo::domain(l), geo))
                    .map_err(|e| e.to_string())
                    .and_then(|_| geo.add_site(&name, site).map_err(|e| e.to_string()))
            };
            if let Err(e) = r {
                tracing::warn!("geo {kind}:{own}: {e}");
            }
        });
    }

    fn list(&self, kind: &str, name: &str, user: bool) -> Option<PathBuf> {
        let own = || self.find(kind, name).map(|n| file(&self.dir, kind, &n));
        let plain = || {
            Some(file(&self.dir, kind, name)).filter(|p| p.is_file()).or_else(|| {
                std::fs::read_dir(&self.dir).ok()?.flatten().map(|e| e.path()).find(|p| {
                    let n = p.file_stem().and_then(|n| n.to_str()).and_then(|n| n.strip_prefix(kind)?.strip_prefix("-d"));
                    p.extension().is_some_and(|x| x == "list") && n.is_some_and(|n| n.get(8..) == Some(&format!("-{name}")))
                })
            })
        };
        if !is_name(name) {
            None
        } else if user {
            own().or_else(plain)
        } else {
            plain().or_else(own)
        }
    }

    pub fn has(&self, kind: &str, name: &str, values: &[&str], user: bool) -> Vec<bool> {
        let Some(path) = self.list(kind, name, user) else { return Vec::new() };
        let mut hit = vec![false; values.len()];
        let nets: Vec<_> = values.iter().map(|v| geo::net(v)).collect();
        let mut tails: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, v) in values.iter().enumerate() {
            for at in std::iter::once(0).chain(v.match_indices('.').map(|(at, _)| at + 1)) {
                tails.entry(&v[at..]).or_default().push(i);
            }
        }
        let read = rows(&path, |l| {
            if kind == "geoip" {
                if let Some(o) = geo::net(l) {
                    hit.iter_mut().zip(&nets).for_each(|(h, n)| *h |= n.is_some_and(|n| covers(o, n)));
                }
                return;
            }
            let l = &l.to_ascii_lowercase()[..];
            match l.split_once(':').or_else(|| l.split_once('.').filter(|p| p.0 == "+" || p.0 == "*")).unwrap_or(("full", l)) {
                ("domain" | "+" | "*", v) => tails.get(v).into_iter().flatten().for_each(|&i| hit[i] = true),
                ("full", v) => hit.iter_mut().zip(values).for_each(|(h, x)| *h |= *x == v),
                ("keyword", v) => hit.iter_mut().zip(values).for_each(|(h, x)| *h |= x.contains(v)),
                _ => {}
            }
        });
        if read.is_err() { Vec::new() } else { hit }
    }

    pub fn count(&self, kind: &str, name: &str, user: bool) -> i64 {
        let mut n = 0;
        let read = self.list(kind, &name.to_ascii_lowercase(), user).map(|p| rows(&p, |_| n += 1));
        if matches!(read, Some(Ok(()))) { n } else { -1 }
    }

    pub fn names(&self, kind: &str) -> Vec<(&str, u64)> {
        let mut out: Vec<_> = self.all.iter().filter(|s| s.kind == kind).flat_map(|s| &s.all).map(|e| (e.name.as_str(), e.count)).collect();
        out.sort_by(|a, b| a.0.cmp(b.0));
        out.dedup_by(|a, b| a.0 == b.0);
        out
    }
}

fn names<'a>(mut own: Vec<(&'a str, u64)>, kind: &str) -> Vec<(&'a str, u64)> {
    if kind == "geosite" {
        let seen: HashSet<&str> = own.iter().map(|n| n.0).collect();
        let more: Vec<_> = include_str!("geosite.txt").lines().filter(|n| !seen.contains(n)).map(|n| (n, 0)).collect();
        own.extend(more);
        own.sort_by_key(|n| n.0);
    }
    own
}

fn rows(path: &Path, mut f: impl FnMut(&str)) -> std::io::Result<()> {
    let mut r = BufReader::with_capacity(64 << 10, File::open(path)?);
    let mut line = String::new();
    while r.read_line(&mut line)? > 0 {
        let l = line.trim();
        if !l.is_empty() && !l.starts_with('#') {
            f(l);
        }
        line.clear();
    }
    Ok(())
}

fn each(text: &str, mut f: impl FnMut(&'static str, Range<usize>)) {
    let low = text.to_ascii_lowercase();
    let b = low.as_bytes();
    let skip = |mut p: usize| {
        while b.get(p).is_some_and(|c| matches!(c, b' ' | b'\t')) {
            p += 1;
        }
        p
    };
    let mut at = 0;
    while let Some(i) = low[at..].find("geo").map(|i| at + i) {
        at = i + 3;
        let Some((kind, _)) = KINDS.into_iter().find(|(k, _)| low[i..].starts_with(k)) else { continue };
        let j = i + kind.len();
        let json = b.get(j) == Some(&b':') && i > 0 && b[i - 1] == b'"';
        let mut from = j + 1;
        if !json {
            let line = &low[low[..i].rfind('\n').map_or(0, |n| n + 1)..i];
            let before = line.trim_end();
            let item = before.ends_with('-') && before.len() < line.len();
            let comma = skip(j);
            if b.get(comma) != Some(&b',') || !(before.is_empty() || before.ends_with(['(', '"', '\'']) || item) {
                continue;
            }
            from = skip(comma + 1);
        }
        from += (b.get(from) == Some(&b'!')) as usize;
        let to = from + b[from..].iter().take_while(|c| c.is_ascii_alphanumeric() || b"._@!-".contains(c)).count();
        let end = b.get(to).is_none_or(|c| if json { *c == b'"' } else { b", \t\r\n)\"'".contains(c) });
        if to > from && end {
            f(kind, from..to);
        }
        at = to;
    }
}

fn rewrite(text: &str, mut to: impl FnMut(&str, &str) -> Option<String>) -> String {
    let (mut out, mut done) = (String::with_capacity(text.len()), 0);
    each(text, |kind, r| {
        if let Some(own) = to(kind, &text[r.clone()]) {
            out.push_str(&text[done..r.start]);
            out.push_str(&own);
            done = r.end;
        }
    });
    out.push_str(&text[done..]);
    out
}

fn urls(text: &str, key: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let pat = format!("\"{key}\"");
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = lower[from..].find(&pat) {
        from += i + pat.len();
        let rest = text[from..].trim_start();
        let Some(rest) = rest.strip_prefix(':').map(str::trim_start).and_then(|r| r.strip_prefix('"')) else { continue };
        let Some(end) = rest.find('"') else { continue };
        let u = rest[..end].trim().replace("\\/", "/");
        if (u.starts_with("https://") || u.starts_with("http://")) && !out.contains(&u) {
            out.push(u);
        }
    }
    out
}

pub fn localize(routing: &str, dir: &Path) -> String {
    let tags: Vec<(&str, String)> = KINDS.iter().filter_map(|(kind, key)| urls(routing, key).first().map(|u| (*kind, tag(u)))).collect();
    if tags.is_empty() {
        return routing.to_string();
    }
    rewrite(routing, |kind, name| {
        let own = format!("{}-{}", tags.iter().find(|(k, _)| *k == kind)?.1, name.to_ascii_lowercase());
        (!is_own(name) && file(dir, kind, &own).exists()).then_some(own)
    })
}

pub fn localize_json(routing: &Value, dir: &Path) -> Value {
    serde_json::from_str(&localize(&routing.to_string(), dir)).unwrap_or_else(|_| routing.clone())
}

#[derive(Debug, PartialEq)]
pub struct Want {
    pub kind: &'static str,
    pub url: String,
    pub tag: String,
    pub names: Vec<String>,
    pub ready: bool,
}

pub fn refs(text: &str) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&str, String)> = Vec::new();
    each(text, |kind, r| {
        let x = (kind, text[r].to_ascii_lowercase());
        if out.len() < MAX_REFS && is_name(&x.1) && !is_own(&x.1) && (x.0, x.1.as_str()) != PRIVATE && !out.contains(&x) {
            out.push(x);
        }
    });
    out
}

pub fn wants(text: &str, dir: &Path) -> Vec<Want> {
    let refs = refs(text);
    let mut out: Vec<Want> = Vec::new();
    for (kind, key) in KINDS {
        let names: Vec<String> = refs.iter().filter(|(k, _)| *k == kind).map(|(_, n)| n.clone()).collect();
        for url in urls(text, key).into_iter().filter(|_| !names.is_empty()) {
            let tag = tag(&url);
            let ready = names.iter().all(|n| file(dir, kind, &format!("{tag}-{n}")).exists());
            out.push(Want { kind, url, tag, names: names.clone(), ready });
        }
    }
    out
}

pub fn extract(dir: &Path, kind: &str, tag: &str, names: &[String], from: &Path) -> Result<usize, String> {
    let (got, all) = scan(from)?;
    if got != kind || !is_tag(tag, b"d") {
        return Err(bad());
    }
    let mut d = Dat::open(from)?;
    let mut n = 0;
    for name in names.iter().filter(|n| is_name(n)) {
        let base = spec(kind, name).0;
        if let Some(e) = all.iter().find(|e| e.name == base) {
            write_list(&mut d, kind, e, name, &file(dir, kind, &format!("{tag}-{name}")))?;
            n += 1;
        }
    }
    Ok(n)
}

pub fn call(dir: &Path, op: &str, arg: &Value) -> Result<Value, String> {
    let s = |k: &str| arg[k].as_str().unwrap_or_default();
    let own = || Own::new(dir, &arg["geo"]);
    Ok(match op {
        "source" => source(s("url")),
        "put" => put(dir, s("tag"), Path::new(s("file")))?,
        "remove" => {
            remove(dir, s("tag"));
            Value::Null
        }
        "info" => tags(&arg["geo"]).iter().map(|t| info(dir, t)).collect(),
        "names" => json!(names(own().names(s("kind")), s("kind"))),
        "rules" => json!(own().rules(s("text"))),
        "cover" => crate::cover::find(dir, arg),
        "counts" => {
            let own = own();
            let count = |i: &Value| {
                let text = |k: &str| i[k].as_str().unwrap_or_default();
                json!(own.count(text("kind"), text("name"), i["user"] == true))
            };
            arg["items"].as_array().into_iter().flatten().map(count).collect()
        }
        "localize" => json!(localize(s("text"), dir)),
        "wants" => wants(s("text"), dir)
            .iter()
            .map(|w| json!({ "kind": w.kind, "url": w.url, "tag": w.tag, "names": w.names, "ready": w.ready }))
            .collect(),
        "extract" => {
            let names: Vec<String> = arg["names"].as_array().into_iter().flatten().filter_map(|n| n.as_str().map(str::to_string)).collect();
            json!(extract(dir, s("kind"), s("tag"), &names, Path::new(s("file")))?)
        }
        _ => return Err(format!("unknown geo operation {op}")),
    })
}

fn read_sites(d: &mut Dat, e: &Entry, name: &str) -> Result<Vec<String>, String> {
    let (_, attr, not) = spec("geosite", name);
    d.seek(e.at)?;
    let Some((1, Field::Bytes(end))) = d.next(d.len)? else { return Err(bad()) };
    let (mut out, mut buf, mut key) = (Vec::new(), Vec::new(), Vec::new());
    while let Some((f, v)) = d.next(end)? {
        match (f, v) {
            (1, Field::Bytes(to)) if d.name(to)? != e.name => return Err(bad()),
            (2, Field::Bytes(to)) => {
                let (mut ty, mut has) = (0, false);
                buf.clear();
                while let Some(x) = d.next(to)? {
                    match x {
                        (1, Field::Int(v)) => ty = v,
                        (2, Field::Bytes(to)) => d.read(to, &mut buf)?,
                        (3, Field::Bytes(to)) => {
                            while let Some(x) = d.next(to)? {
                                if let (f, Field::Bytes(to)) = x {
                                    d.read(to, &mut key)?;
                                    has |= f == 1 && attr.is_some_and(|a| a.as_bytes().eq_ignore_ascii_case(&key));
                                }
                            }
                        }
                        (_, Field::Bytes(to)) => d.seek(to)?,
                        _ => {}
                    }
                }
                let kind = ["keyword", "regexp", "domain", "full"].get(ty as usize);
                if let Some(kind) = kind.filter(|_| (attr.is_none() || has != not) && !buf.contains(&b'\n')) {
                    out.push(format!("{kind}:{}", String::from_utf8_lossy(&buf)));
                }
            }
            (_, Field::Bytes(to)) => d.seek(to)?,
            _ => {}
        }
    }
    Ok(out)
}

fn read_ips(d: &mut Dat, e: &Entry) -> Result<Vec<(IpAddr, u8)>, String> {
    d.seek(e.at)?;
    let Some((1, Field::Bytes(end))) = d.next(d.len)? else { return Err(bad()) };
    let (mut out, mut buf) = (Vec::new(), Vec::new());
    while let Some((f, v)) = d.next(end)? {
        match (f, v) {
            (1, Field::Bytes(to)) if d.name(to)? != e.name => return Err(bad()),
            (2, Field::Bytes(to)) => {
                let mut prefix = None;
                buf.clear();
                while let Some(x) = d.next(to)? {
                    match x {
                        (1, Field::Bytes(to)) => d.read(to, &mut buf)?,
                        (2, Field::Int(p)) => prefix = Some(p),
                        (_, Field::Bytes(to)) => d.seek(to)?,
                        _ => {}
                    }
                }
                let ip = <[u8; 4]>::try_from(&buf[..]).map(IpAddr::from).or_else(|_| <[u8; 16]>::try_from(&buf[..]).map(IpAddr::from));
                if let Ok(ip) = ip {
                    let max = if ip.is_ipv4() { 32 } else { 128 };
                    let p = prefix.unwrap_or(0).min(max) as u8;
                    out.push((ip, p));
                }
            }
            (_, Field::Bytes(to)) => d.seek(to)?,
            _ => {}
        }
    }
    Ok(out)
}

/// Loads `geosite.dat` and `geoip.dat` (plus any `.list` files) from `dir`,
/// streaming only the category/country tags actually referenced by `user_rules`
/// and `profile_json`. Keeps startup fast and memory usage minimal.
pub fn load_dat_dir(dir: &Path, user_rules: &str, profile_json: &str) -> GeoData {
    let mut geo = geo::load_dir(dir);
    let mut wanted_sites: HashSet<String> = HashSet::new();
    let mut wanted_ips: HashSet<String> = HashSet::new();

    for line in user_rules.lines() {
        let mut parts = line.split(',').map(str::trim);
        let Some(kind) = parts.next() else { continue };
        let Some(tag) = parts.next().filter(|s| !s.is_empty()) else { continue };
        let tag = tag.trim_start_matches('!').to_ascii_lowercase();
        if kind.eq_ignore_ascii_case("GEOSITE") {
            wanted_sites.insert(tag);
        } else if kind.eq_ignore_ascii_case("GEOIP") && tag != "private" {
            wanted_ips.insert(tag);
        }
    }
    for (kind, name) in refs(profile_json) {
        if kind == "geosite" {
            wanted_sites.insert(name);
        } else if kind == "geoip" && name != "private" {
            wanted_ips.insert(name);
        }
    }

    if !wanted_sites.is_empty() {
        let path = dir.join("geosite.dat");
        if path.is_file() {
            match scan(&path).and_then(|(kind, entries)| {
                if kind != "geosite" {
                    return Err(bad());
                }
                let mut d = Dat::open(&path)?;
                let mut out = Vec::new();
                for name in &wanted_sites {
                    let base = spec("geosite", name).0;
                    if let Some(e) = entries.iter().find(|e| e.name == base) {
                        out.push((name.clone(), read_sites(&mut d, e, name)?));
                    }
                }
                Ok(out)
            }) {
                Ok(list) => {
                    for (tag, items) in list {
                        geo.geosite.insert(tag, items);
                    }
                }
                Err(e) => tracing::warn!("geosite.dat parse error: {e}"),
            }
        }
    }

    if !wanted_ips.is_empty() {
        let path = dir.join("geoip.dat");
        if path.is_file() {
            match scan(&path).and_then(|(kind, entries)| {
                if kind != "geoip" {
                    return Err(bad());
                }
                let mut d = Dat::open(&path)?;
                let mut out = Vec::new();
                for name in &wanted_ips {
                    if let Some(e) = entries.iter().find(|e| e.name == *name) {
                        out.push((name.clone(), read_ips(&mut d, e)?));
                    }
                }
                Ok(out)
            }) {
                Ok(list) => {
                    for (tag, cidrs) in list {
                        geo.geoip.insert(tag, cidrs);
                    }
                }
                Err(e) => tracing::warn!("geoip.dat parse error: {e}"),
            }
        }
    }

    geo
}

#[cfg(test)]
#[path = "geodat_tests.rs"]
mod tests;
