use std::path::Path;

use serde_json::{Value, json};

use crate::engine::covers;
use crate::geo::net;
use crate::geodat::Own;

fn text<'a>(o: &'a Value, key: &str) -> &'a str {
    o[key].as_str().unwrap_or_default().trim()
}

fn hits(own: &Own, kind: &str, src: &Value, values: &[&str]) -> Vec<bool> {
    let (k, v) = (text(src, "k"), text(src, "v").to_ascii_lowercase());
    let each = |f: &dyn Fn(&str) -> bool| values.iter().map(|x| f(x)).collect();
    match (kind, k) {
        ("domain", "suffix") => each(&|x| x.strip_suffix(v.as_str()).is_some_and(|p| p.is_empty() || p.ends_with('.'))),
        ("domain", "full") => each(&|x| x == v),
        ("domain", "keyword") if !v.is_empty() => each(&|x| x.contains(&v)),
        ("ip", "cidr") => net(&v).map_or_else(Vec::new, |o| each(&|x| net(x).is_some_and(|n| covers(o, n)))),
        ("domain", "geosite") | ("ip", "geoip") => own.has(k, &v, values, src["user"] == true),
        ("app", "app") => each(&|x| x.eq_ignore_ascii_case(&v)),
        _ => Vec::new(),
    }
}

pub fn find(dir: &Path, req: &Value) -> Value {
    let kind = text(req, "kind");
    let own = Own::new(dir, &req["geo"]);
    let list = |key: &str| req[key].as_array().map(Vec::as_slice).unwrap_or_default();
    let values: Vec<String> = list("values").iter().map(|v| v.as_str().unwrap_or_default().trim().to_ascii_lowercase()).collect();
    let mut left: Vec<usize> =
        (0..values.len()).filter(|&i| !values[i].is_empty() && !(kind == "domain" && values[i].contains(':'))).collect();
    let mut out = vec![-1i64; values.len()];
    for (at, src) in list("sources").iter().enumerate() {
        if left.is_empty() {
            break;
        }
        let ask: Vec<&str> = left.iter().map(|&i| values[i].as_str()).collect();
        let mut hit = hits(&own, kind, src, &ask);
        for not in src["not"].as_array().into_iter().flatten() {
            if !hit.contains(&true) {
                break;
            }
            hit.iter_mut().zip(hits(&own, kind, not, &ask)).for_each(|(h, no)| *h &= !no);
        }
        let mut hit = hit.into_iter();
        left.retain(|&i| {
            let hit = hit.next() == Some(true);
            if hit {
                out[i] = at as i64;
            }
            !hit
        });
    }
    json!(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_first_source_in_order() {
        let d = std::env::temp_dir().join(format!("rynet-cover-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("geosite-test.list"), "# c\n+.example.org\nexact.net\nkeyword:tube\n").unwrap();
        std::fs::write(d.join("geoip-dabcdef01-nets.list"), "10.1.0.0/16\n2001:db8::/32\n").unwrap();
        let req = json!({"kind": "domain", "values": ["a.example.org", "exact.net", "x.exact.net", "youtube.com", "vk.com", "other.io", "notvk.com", "geosite:you"],
            "sources": [{"k": "geosite", "v": "test"}, {"k": "suffix", "v": "vk.com"}, {"k": "keyword", "v": "you"}, {"k": "geosite", "v": "none"}]});
        assert_eq!(find(&d, &req), json!([0, 0, -1, 0, 1, -1, -1, -1]));
        let req = json!({"kind": "domain", "values": ["a.example.org", "b.example.org", "c.net"],
            "sources": [{"k": "geosite", "v": "test", "not": [{"k": "suffix", "v": "a.example.org"}, {"k": "app", "v": "x"}]}, {"k": "suffix", "v": "org"}]});
        assert_eq!(find(&d, &req), json!([1, 0, -1]));
        let req = json!({"kind": "ip", "values": ["10.1.2.0/24", "10.0.0.0/8", "192.168.1.1", "2001:db8:1::1", ""],
            "sources": [{"k": "geoip", "v": "nets"}, {"k": "cidr", "v": "192.168.0.0/16"}]});
        assert_eq!(find(&d, &req), json!([0, -1, 1, 0, -1]));
        let req = json!({"kind": "app", "values": ["Firefox.exe"], "sources": [{"k": "suffix", "v": "firefox.exe"}, {"k": "app", "v": "firefox.exe"}]});
        assert_eq!(find(&d, &req), json!([1]));
        let _ = std::fs::remove_dir_all(&d);
    }
}
