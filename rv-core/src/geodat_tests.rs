use super::*;

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
    out
}

fn bytes(field: u64, v: &[u8]) -> Vec<u8> {
    [varint((field << 3) | 2), varint(v.len() as u64), v.to_vec()].concat()
}

fn int(field: u64, v: u64) -> Vec<u8> {
    [varint(field << 3), varint(v)].concat()
}

fn domain(ty: u64, value: &str, attr: Option<&str>) -> Vec<u8> {
    let attr = attr.map_or(Vec::new(), |a| bytes(3, &[bytes(1, a.as_bytes()), int(2, 1)].concat()));
    bytes(2, &[int(1, ty), bytes(2, value.as_bytes()), attr].concat())
}

fn cidr(ip: &[u8], prefix: u64) -> Vec<u8> {
    bytes(2, &[bytes(1, ip), int(2, prefix)].concat())
}

fn entry(code: &str, items: &[Vec<u8>]) -> Vec<u8> {
    bytes(1, &[bytes(1, code.as_bytes()), items.concat()].concat())
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("rynet-geodat-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    fn tmp(&self, dat: &[u8]) -> PathBuf {
        let p = self.0.join("in.tmp");
        std::fs::write(&p, dat).unwrap();
        p
    }

    fn put(&self, tag: &str, dat: &[u8]) -> Result<Value, String> {
        put(&self.0, tag, &self.tmp(dat))
    }

    fn list(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join(format!("{name}.list"))).unwrap_or_default()
    }

    fn own(&self, tags: &[&str]) -> Own {
        Own::new(&self.0, &json!(tags))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const A: &str = "saaaaaaaa";
const B: &str = "sbbbbbbbb";

fn sites() -> Vec<u8> {
    [
        entry(
            "CHATGPT",
            &[
                domain(2, "openai.com", None),
                domain(3, "chatgpt.com", Some("ads")),
                domain(0, "oaistatic", None),
                domain(1, "^a\\.b$", None),
                domain(9, "unknown", None),
            ],
        ),
        entry("ru-blocked", &[domain(2, "example.com", None)]),
        entry("chatgpt", &[domain(2, "second.example", None)]),
        entry("../evil", &[domain(2, "evil.example", None)]),
    ]
    .concat()
}

fn nets() -> Vec<u8> {
    let v6 = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let inverse = bytes(1, &[bytes(1, b"notru"), cidr(&[1, 1, 1, 1], 32), int(3, 1)].concat());
    [entry("RU", &[cidr(&[10, 0, 0, 0], 8), cidr(&v6, 32), cidr(&[1, 2], 8)]), inverse].concat()
}

#[test]
fn kind_names_and_counts_come_from_the_file() {
    let d = Dir::new("kind");
    let got = d.put(A, &sites()).unwrap();
    assert_eq!((got["kind"].as_str(), got["count"].as_u64()), (Some("geosite"), Some(2)));
    assert!(got["updated"].as_u64().unwrap() > 0);
    assert_eq!(d.put(B, &nets()).unwrap()["kind"], "geoip");
    let own = d.own(&[A, B]);
    assert_eq!(own.names("geosite"), [("chatgpt", 5), ("ru-blocked", 1)]);
    assert_eq!(own.names("geoip"), [("ru", 3)]);
    assert!(info(&d.0, "scccccccc").is_null());
}

#[test]
fn categories_are_extracted_with_attributes() {
    let d = Dir::new("extract");
    let names = ["chatgpt", "chatgpt@ads", "chatgpt@!ads", "missing", "../evil"].map(String::from);
    assert_eq!(extract(&d.0, "geosite", "d00000000", &names, &d.tmp(&sites())), Ok(3));
    assert_eq!(d.list("geosite-d00000000-chatgpt"), "domain:openai.com\nfull:chatgpt.com\nkeyword:oaistatic\nregexp:^a\\.b$\n");
    assert_eq!(d.list("geosite-d00000000-chatgpt@ads"), "full:chatgpt.com\n");
    assert_eq!(d.list("geosite-d00000000-chatgpt@!ads"), "domain:openai.com\nkeyword:oaistatic\nregexp:^a\\.b$\n");
    let names = ["ru", "notru"].map(String::from);
    assert_eq!(extract(&d.0, "geoip", "d00000000", &names, &d.tmp(&nets())), Ok(1));
    assert_eq!(d.list("geoip-d00000000-ru"), "10.0.0.0/8\n2001:db8::/32\n");
    assert!(extract(&d.0, "geosite", "d00000000", &names, &d.tmp(&nets())).is_err());
}

#[test]
fn broken_files_are_errors_and_keep_the_old_data() {
    let d = Dir::new("broken");
    d.put(A, &sites()).unwrap();
    let whole = sites();
    let text = b"<!DOCTYPE html><html><body>404</body></html>\n".to_vec();
    let json = br#"{"version":1,"rules":[]}"#.to_vec();
    for bad in
        [vec![], vec![0x0a, 0x7f, 1, 2], vec![0x0a, 0xff], whole[..whole.len() - 3].to_vec(), text, json, vec![0; 64], vec![0xff; 64]]
    {
        assert!(d.put(A, &bad).is_err());
    }
    assert_eq!(info(&d.0, A)["count"], 2);
    assert_eq!(d.own(&[A]).rules("GEOSITE,chatgpt,PROXY"), format!("GEOSITE,{A}-chatgpt,PROXY"));
    assert!(d.put("../x", &sites()).is_err());
}

#[test]
fn own_sources_go_in_order_then_the_standard_set() {
    let d = Dir::new("order");
    d.put(A, &entry("both", &[domain(2, "a.example", None)])).unwrap();
    d.put(B, &[entry("both", &[domain(2, "b.example", None)]), entry("only-b", &[domain(2, "c.example", None)])].concat()).unwrap();
    d.put("scccccccc", &nets()).unwrap();
    let tags = [A, B, "scccccccc"];
    let text = "GEOSITE,Both,PROXY\n- geosite , only-b,DIRECT\nGEOSITE,youtube,PROXY\nGEOIP,RU,DIRECT,no-resolve\nGEOIP,private,DIRECT\n\
        AND,((GEOSITE,!both),(GEOIP,ru)),REJECT\nDOMAIN-KEYWORD,geosite,PROXY\nDOMAIN-SUFFIX,both,PROXY\nSRC-GEOIP,ru,DIRECT\n# GEOSITE,both,PROXY";
    let want = format!(
        "GEOSITE,{A}-both,PROXY\n- geosite , {B}-only-b,DIRECT\nGEOSITE,youtube,PROXY\nGEOIP,scccccccc-ru,DIRECT,no-resolve\nGEOIP,private,DIRECT\n\
        AND,((GEOSITE,!{A}-both),(GEOIP,scccccccc-ru)),REJECT\nDOMAIN-KEYWORD,geosite,PROXY\nDOMAIN-SUFFIX,both,PROXY\nSRC-GEOIP,ru,DIRECT\n# GEOSITE,both,PROXY"
    );
    assert_eq!(d.own(&tags).rules(text), want);
    assert_eq!(d.own(&tags).rules(&want), want);
    assert_eq!(d.list(&format!("geosite-{A}-both")), "domain:a.example\n");
    assert!(d.own(&[B, A]).rules(text).starts_with(&format!("GEOSITE,{B}-both,")));
    assert_eq!(d.own(&[]).rules(text), text);
    let xray = r#"{"rules":[{"domain":["geosite:Both","geosite:!only-b","geosite:youtube","domain:both"],"ip":["geoip:ru"]}]}"#;
    let want = format!(
        r#"{{"rules":[{{"domain":["geosite:{A}-both","geosite:!{B}-only-b","geosite:youtube","domain:both"],"ip":["geoip:scccccccc-ru"]}}]}}"#
    );
    assert_eq!(d.own(&tags).rules(xray), want);
    assert_eq!(refs(&d.own(&tags).rules(text)), [("geosite", "youtube".to_string())]);
}

#[test]
fn the_engine_gets_own_lists_only_when_rules_need_them() {
    let d = Dir::new("apply");
    d.put(A, &[sites(), entry("category-ru", &[domain(2, "own.example", None)])].concat()).unwrap();
    d.own(&[A]).rules("GEOSITE,ru-blocked,PROXY");
    std::fs::write(d.0.join("geosite-youtube.list"), "+.youtube.com\n").unwrap();
    let mut opts = Options { user_rules: "GEOSITE,chatgpt,PROXY\nGEOSITE,youtube,PROXY".into(), ..Default::default() };
    let geo = apply(&mut opts, &json!([{ "id": A, "name": "x", "url": "" }]), &d.0);
    assert_eq!(opts.user_rules, format!("GEOSITE,{A}-chatgpt,PROXY\nGEOSITE,youtube,PROXY"));
    let own = |cat: &str| geo.has_site(&format!("{A}-{cat}"));
    assert!(own("chatgpt") && !own("ru-blocked") && geo.has_site("youtube") && !geo.has_site("category-ru"));
    opts.routing = RoutingMode::Smart;
    let geo = apply(&mut opts, &json!([A]), &d.0);
    let rules = json!({ "rules": [{ "domain": ["geosite:category-ru"], "outboundTag": "direct" }, { "domain": [format!("geosite:{A}-chatgpt")], "outboundTag": "proxy" }] });
    let router = rv_rules::Router::new(&rules, &geo).unwrap();
    let to = |d: &str| router.route(&rv_rules::RouteCtx::new(Some(d), None, 443, rv_rules::Network::Tcp));
    let out = |t: &str| rv_rules::Decision::Outbound(t.into());
    assert_eq!(to("www.OWN.example"), out("direct"));
    for d in ["api.openai.com", "chatgpt.com", "x.oaistatic.net", "a.b"] {
        assert_eq!(to(d), out("proxy"), "{d}");
    }
    for d in ["www.chatgpt.com", "notopenai.com", "example.com"] {
        assert_eq!(to(d), rv_rules::Decision::Default, "{d}");
    }
}

#[test]
fn a_new_file_replaces_the_lists_and_removal_leaves_nothing() {
    let d = Dir::new("update");
    let one = |s: &str| [entry("used", &[domain(2, s, None)]), entry("unused", &[domain(2, s, None)])].concat();
    d.put(A, &one("old.example")).unwrap();
    d.own(&[A]).rules("GEOSITE,used,PROXY\nGEOSITE,unused,PROXY");
    let pause = || std::thread::sleep(std::time::Duration::from_millis(20));
    pause();
    d.put(A, &one("new.example")).unwrap();
    pause();
    d.own(&[A]).rules("GEOSITE,used,PROXY");
    assert_eq!(d.list(&format!("geosite-{A}-used")), "domain:new.example\n");
    pause();
    d.put(A, &one("last.example")).unwrap();
    assert_eq!(d.list(&format!("geosite-{A}-unused")), "");
    std::fs::write(d.0.join("geosite-youtube.list"), "x\n").unwrap();
    remove(&d.0, A);
    remove(&d.0, "../x");
    let left: Vec<_> = std::fs::read_dir(&d.0).unwrap().flatten().map(|e| e.file_name()).collect();
    assert_eq!(left, ["geosite-youtube.list"]);
}

#[test]
fn counts_and_names_see_own_lists() {
    let d = Dir::new("counts");
    d.put(A, &sites()).unwrap();
    std::fs::write(d.0.join("geosite-chatgpt.list"), "one.example\n# note\n").unwrap();
    let items = json!([{ "kind": "geosite", "name": "ChatGPT", "user": true }, { "kind": "geosite", "name": "chatgpt" }, { "kind": "geoip", "name": "ru" }]);
    assert_eq!(call(&d.0, "counts", &json!({ "geo": [A], "items": items })), Ok(json!([4, 1, -1])));
    let req = json!({ "kind": "domain", "values": ["api.openai.com", "one.example"], "geo": [A],
        "sources": [{ "k": "geosite", "v": "chatgpt", "user": true }, { "k": "geosite", "v": "chatgpt" }] });
    assert_eq!(call(&d.0, "cover", &req), Ok(json!([0, 1])));
    let all = call(&d.0, "names", &json!({ "geo": [A], "kind": "geosite" })).unwrap();
    let count = |name: &str| all.as_array().unwrap().iter().filter(|n| n[0] == name).map(|n| n[1].as_u64().unwrap()).collect::<Vec<_>>();
    assert_eq!((count("chatgpt"), count("ru-blocked"), count("youtube"), count("missing")), (vec![5], vec![1], vec![0], vec![]));
}

#[test]
fn subscription_rules_use_their_own_files() {
    let d = Dir::new("sub");
    let u = "https://example.com/geosite.dat";
    let t = tag(u);
    std::fs::write(file(&d.0, "geosite", &format!("{t}-chatgpt")), "domain:openai.com\n").unwrap();
    let routing = json!({ "GeoSiteUrl": u, "ProxySites": ["geosite:ChatGPT", "geosite:!chatgpt", "geosite:youtube", "domain:x"], "DirectIp": ["geoip:ru"] });
    let got = localize_json(&routing, &d.0);
    assert_eq!(got["ProxySites"], json!([format!("geosite:{t}-chatgpt"), format!("geosite:!{t}-chatgpt"), "geosite:youtube", "domain:x"]));
    assert_eq!(got["DirectIp"], json!(["geoip:ru"]));
    let plain = json!({ "ProxySites": ["geosite:chatgpt"] });
    assert_eq!(localize_json(&plain, &d.0), plain);

    let text = format!(
        "vless://a@b:1#x\n{{\n  \"GeoSiteUrl\" : \"{}\",\n  \"geoipurl\":\"ftp://no\"\n}}\n[\"geosite:chatgpt\",\"GEOSITE:!CN@ads\",\"geoip:ru\",\"geosite:x y\"]",
        u.replace('/', "\\/")
    );
    let got = wants(&text, &d.0);
    assert_eq!(got, [Want { kind: "geosite", url: u.into(), tag: t, names: vec!["chatgpt".into(), "cn@ads".into()], ready: false }]);
}

#[test]
fn names_come_from_the_link() {
    let name = |u: &str| source(u)["name"].as_str().unwrap().to_string();
    assert_eq!(name("https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/geosite.dat"), "runetfreedom");
    assert_eq!(name("https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat"), "Loyalsoldier");
    assert_eq!(name("http://192.0.2.1:8080/geo.dat"), "192.0.2.1:8080");
    let s = source(" https://github.com/a/b/blob/main/geosite.dat ");
    assert_eq!(s["url"], "https://github.com/a/b/raw/main/geosite.dat");
    assert!(is_tag(s["id"].as_str().unwrap(), b"s"));
    assert!(is_source("geosite-s12345678-x") && !is_source("geosite-d12345678-x") && !is_source("geosite-s1234-x"));
}

#[test]
fn load_dat_dir_decodes_only_referenced_categories() {
    let d = Dir::new("load_dat");
    std::fs::write(d.0.join("geosite.dat"), sites()).unwrap();
    std::fs::write(d.0.join("geoip.dat"), nets()).unwrap();

    let geo = load_dat_dir(&d.0, "GEOSITE,chatgpt@ads,PROXY\nGEOIP,ru,DIRECT", r#"{"domain":["geosite:ru-blocked"]}"#);
    assert_eq!(geo.geosite.get("chatgpt@ads").map(Vec::as_slice), Some(&["full:chatgpt.com".to_string()][..]));
    assert_eq!(geo.geosite.get("ru-blocked").map(Vec::as_slice), Some(&["domain:example.com".to_string()][..]));
    assert!(!geo.geosite.contains_key("chatgpt"));
    let ru = geo.geoip.get("ru").expect("ru geoip loaded");
    assert_eq!(ru.len(), 2);
    assert!(ru.contains(&("10.0.0.0".parse().unwrap(), 8)));
}
