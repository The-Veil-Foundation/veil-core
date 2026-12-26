use rv_rules::mihomo::{Targets, parse_rule_set, translate};
use rv_rules::{Decision, GeoData, Network, RouteCtx, Router};
use serde_json::{Value, json};
use std::net::IpAddr;

fn targets() -> Targets {
    Targets { direct: "direct".into(), reject: "block".into(), proxy: "proxy".into(), known: Vec::new() }
}
#[test]
fn common_mappings_and_targets() {
    let t = translate(
        "DOMAIN, a.test , DIRECT\nDOMAIN-SUFFIX,b.test,REJECT\nDOMAIN-KEYWORD,c,PROXY\nDOMAIN-REGEX,^d,GLOBAL\nGEOSITE,cn,unknown\nIP-CIDR,10.0.0.0/8,PROXY,no-resolve\nGEOIP,US,DIRECT\nDST-PORT,80/443,PROXY\nSRC-PORT,12,PROXY\nNETWORK,udp,DIRECT\nMATCH,REJECT\nIP-ASN,123,PROXY",
        &targets(),
    );
    assert_eq!(t.rules[0]["domain"], json!(["full:a.test"]));
    assert_eq!(t.rules[1]["domain"], json!(["domain:b.test"]));
    assert_eq!(t.rules[2]["domain"], json!(["keyword:c", "regexp:^d", "geosite:cn"]));
    assert_eq!(t.rules[3]["ip"], json!(["10.0.0.0/8"]));
    assert_eq!(t.rules[5]["port"], "80,443");
    assert_eq!(t.rules[6]["sourcePort"], "12");
    assert_eq!(t.rules[7]["network"], "udp");
    assert_eq!(t.rules[8]["outboundTag"], "block");
    assert!(!t.warnings.iter().any(|w| w.contains("sourcePort")));
    assert!(t.warnings.iter().any(|w| w.contains("IP-ASN")));
    assert_eq!(t.warnings.iter().filter(|w| w.contains("unknown target")).count(), 1)
}
#[test]
fn pasted_yaml_russian_domains_and_one_line_per_mistake() {
    let t = translate(
        "rules:\n  - 'DOMAIN-SUFFIX,РФ,DIRECT'\n  - \"DOMAIN,Пример.рф,DIRECT\"\nDOMAIN-SUFFIX,münchen.example,PROXY\nyoutube.com\n8.8.8.8\nyandex.ru",
        &targets(),
    );
    let domains: Vec<_> = t.rules.iter().flat_map(|r| r["domain"].as_array().unwrap()).map(|d| d.as_str().unwrap()).collect();
    assert_eq!(domains, ["domain:xn--p1ai", "full:xn--e1afmkfd.xn--p1ai", "domain:xn--mnchen-3ya.example"]);
    assert_eq!(t.warnings, ["line 5, 6, 7: expected TYPE,value,TARGET"]);
}

#[test]
fn commas_and_brackets_inside_a_regex_stay_in_it() {
    let t = translate(
        r"DOMAIN-REGEX,^ad\d{1,3}\.example$,REJECT
AND,((DOMAIN-REGEX,^x{1,2}\.),(NETWORK,udp)),DIRECT
DOMAIN-REGEX,^a\)b,DIRECT",
        &targets(),
    );
    assert!(t.warnings.is_empty(), "{:?}", t.warnings);
    assert_eq!(t.rules[0], json!({"type":"field","outboundTag":"block","domain":[r"regexp:^ad\d{1,3}\.example$"]}));
    assert_eq!(t.rules[1]["domain"], json!([r"regexp:^x{1,2}\."]));
    assert_eq!(t.rules[2], json!({"type":"field","outboundTag":"direct","domain":[r"regexp:^a\)b"]}));
    let (domains, _) = parse_rule_set("DOMAIN-REGEX,^b{1,3}$\nDOMAIN-SUFFIX,РФ", Some("classical"));
    assert_eq!(domains, ["regexp:^b{1,3}$", "domain:xn--p1ai"]);
}

#[test]
fn nested_rules_bypass_and_rule_set() {
    let t = translate(
        "PROCESS-NAME,com.app,DIRECT\nPROCESS-NAME-REGEX,^foo,PROXY\nAND,((DOMAIN-SUFFIX,a.test),(NETWORK,tcp)),DIRECT\nOR,((DOMAIN,b.test),(DOMAIN,c.test)),PROXY\nRULE-SET,https://example/rules,PROXY\nRULE-SET,u,DIRECT,domain\nAND,((DOMAIN,a),(DOMAIN,b)),PROXY",
        &targets(),
    );
    assert_eq!(t.bypass_apps, vec!["com.app"]);
    assert_eq!(t.rules[0], json!({"type":"field","outboundTag":"direct","processName":["com.app"]}));
    let t = rv_rules::mihomo::Translated { rules: t.rules[1..].to_vec(), ..t };
    assert_eq!(t.rules[0], json!({"type":"field","outboundTag":"direct","domain":["domain:a.test"],"network":"tcp"}));
    assert_eq!(t.rules[1]["domain"].as_array().unwrap()[..2], [json!("full:b.test"), json!("full:c.test")]);
    assert!(t.rules[1]["domain"][2].as_str().unwrap().starts_with("geosite:ruleset-"));
    assert!(t.rules[2]["ip"][0].as_str().unwrap().starts_with("geoip:ruleset-"));
    assert_eq!(t.rule_sets.len(), 2);
    assert_eq!(t.rule_sets[0].key.len(), 24);
    assert_eq!(t.rule_sets[0].key, t.rule_sets[0].key);
    assert!(t.warnings.iter().any(|w| w.contains("same field")));
    assert!(t.warnings.iter().any(|w| w.contains("PROCESS-NAME-REGEX")))
}

#[test]
fn process_name_proxy_and_block_are_rules() {
    let t = translate("PROCESS-NAME,org.telegram.messenger,PROXY\nPROCESS-NAME,com.ads,REJECT\nMATCH,DIRECT", &targets());
    assert!(t.bypass_apps.is_empty());
    let config = json!({ "rules": t.rules });
    let router = Router::new(&config, &GeoData::default()).unwrap();
    assert!(router.uses_process());
    let ctx = |process| RouteCtx { process, ..RouteCtx::new(None, Some("93.184.216.34".parse::<IpAddr>().unwrap()), 443, Network::Tcp) };
    assert_eq!(router.route(&ctx(Some("org.telegram.messenger"))), Decision::Outbound("proxy".into()));
    assert_eq!(router.route(&ctx(Some("com.ads"))), Decision::Outbound("block".into()));
    assert_eq!(router.route(&ctx(Some("other.app"))), Decision::Outbound("direct".into()));
    assert_eq!(router.route(&ctx(None)), Decision::Outbound("direct".into()));
}

#[test]
fn translated_rules_precede_subscription_and_final_catches_remaining() {
    let translated = translate("DOMAIN,api.vk.com,REJECT\nMATCH,PROXY", &targets());
    let mut config: Value = serde_json::from_str(include_str!("fixtures/tests_routing_fi.json")).unwrap();
    let rules = config["rules"].as_array_mut().unwrap();
    rules.splice(0..0, translated.rules);
    let router = Router::new(&config, &GeoData::default()).unwrap();
    let ctx = |domain| RouteCtx {
        domain,
        ip: Some("93.184.216.34".parse::<IpAddr>().unwrap()),
        port: 443,
        source_port: None,
        network: Network::Tcp,
        protocol: None,
        inbound_tag: None,
        process: None,
    };
    assert_eq!(router.route(&ctx(Some("api.vk.com"))), Decision::Outbound("block".into()));
    assert_eq!(router.route(&ctx(Some("unlisted.test"))), Decision::Outbound("proxy".into()));
    let mut after = config.clone();
    let rules = after["rules"].as_array_mut().unwrap();
    let final_rule = rules.remove(1);
    rules.push(final_rule);
    let reordered = Router::new(&after, &GeoData::default()).unwrap();
    assert_eq!(reordered.route(&ctx(Some("api.vk.com"))), Decision::Outbound("block".into()));
    assert_eq!(reordered.route(&ctx(Some("unlisted.test"))), Decision::Outbound("proxy".into()));
}
#[test]
fn rule_set_formats_and_detection() {
    let (d, i) = parse_rule_set("+.example.com\n*.wild.test\n.example.org\nplain.test", Some("domain"));
    assert_eq!(d, vec!["domain:example.com", "domain:wild.test", "domain:example.org", "full:plain.test"]);
    assert!(i.is_empty());
    let (d, i) = parse_rule_set("192.0.2.1\n2001:db8::/32", Some("ipcidr"));
    assert!(d.is_empty());
    assert_eq!(i.len(), 2);
    assert_eq!(i[0].1, 32);
    let (d, i) = parse_rule_set("DOMAIN,a.test\nDOMAIN-SUFFIX,b.test\nIP-CIDR,10.0.0.0/8,no-resolve\nMATCH,x", Some("classical"));
    assert_eq!(d, vec!["full:a.test", "domain:b.test"]);
    assert_eq!(i.len(), 1);
    let (d, _) = parse_rule_set("payload:\n  - '+.yaml.test'\n  - plain.test", None);
    assert_eq!(d, vec!["domain:yaml.test", "full:plain.test"]);
    let (d, _) = parse_rule_set("DOMAIN,c.test\nDOMAIN-SUFFIX,d.test", None);
    assert_eq!(d.len(), 2);
    let (d, i) = parse_rule_set("10.2.0.0/16\n192.0.2.1", None);
    assert!(d.is_empty());
    assert_eq!(i.len(), 2)
}

#[test]
fn src_port_lists_and_ranges_respect_rule_order() {
    let t = translate("AND,((SRC-PORT,12/40-42),(DST-PORT,443)),REJECT\nSRC-PORT,40-42,DIRECT\nMATCH,PROXY", &targets());
    assert!(t.warnings.is_empty(), "{:?}", t.warnings);
    let router = Router::new(&json!({"rules": t.rules}), &GeoData::default()).unwrap();
    let route = |source_port, port| {
        router.route(&RouteCtx {
            source_port,
            ..RouteCtx::new(None, None, port, Network::Udp)
        })
    };
    assert_eq!(route(Some(12), 443), Decision::Outbound("block".into()));
    assert_eq!(route(Some(40), 443), Decision::Outbound("block".into()));
    assert_eq!(route(Some(42), 80), Decision::Outbound("direct".into()));
    assert_eq!(route(Some(443), 42), Decision::Outbound("proxy".into()));
    assert_eq!(route(None, 443), Decision::Outbound("proxy".into()));
}

fn went(router: &Router, domain: Option<&str>, ip: &str, port: u16, network: Network, process: Option<&str>) -> String {
    match router.route(&RouteCtx { process, ..RouteCtx::new(domain, Some(ip.parse().unwrap()), port, network) }) {
        Decision::Outbound(t) => t,
        _ => "-".into(),
    }
}

#[test]
fn a_route_block_gives_its_lines_a_target_and_exceptions() {
    let t = translate(
        "ROUTE,DIRECT,((DOMAIN-SUFFIX,ozon.test),(DOMAIN,b.a.test),(PROCESS-NAME,com.browser),(AND,((NETWORK,udp),(DST-PORT,53))))
DOMAIN-SUFFIX,test
DOMAIN-REGEX,^x{1,2}$
IP-CIDR,10.0.0.0/8,no-resolve
IP-CIDR,192.0.2.0/24,REJECT
ROUTE
DOMAIN-SUFFIX,ozon.test,REJECT
MATCH,PROXY",
        &targets(),
    );
    assert!(t.warnings.is_empty(), "{:?}", t.warnings);
    assert_eq!(t.rules.len(), 5, "{:?}", t.rules);
    assert_eq!(t.rules[0]["except"], json!([{ "domain": ["domain:ozon.test", "full:b.a.test"] }, { "processName": ["com.browser"] }, { "network": "udp", "port": "53" }]));
    let r = Router::new(&json!({ "rules": t.rules }), &GeoData::default()).unwrap();
    assert!(r.warnings().is_empty() && r.uses_process() && r.needs_domain());
    let tcp = |d, ip, app| went(&r, d, ip, 443, Network::Tcp, app);
    assert_eq!(tcp(Some("a.test"), "203.0.113.1", None), "direct");
    assert_eq!(tcp(Some("xx"), "203.0.113.1", None), "direct");
    assert_eq!(tcp(Some("b.a.test"), "203.0.113.1", None), "proxy");
    assert_eq!(tcp(Some("www.ozon.test"), "203.0.113.1", None), "block");
    assert_eq!(tcp(Some("a.test"), "203.0.113.1", Some("com.browser")), "proxy");
    assert_eq!(tcp(None, "10.1.2.3", None), "direct");
    assert_eq!(went(&r, None, "10.1.2.3", 53, Network::Udp, None), "proxy");
    assert_eq!(went(&r, None, "10.1.2.3", 53, Network::Tcp, None), "direct");
    assert_eq!(tcp(Some("www.ozon.test"), "10.1.2.3", None), "block");
    assert_eq!(tcp(None, "192.0.2.1", None), "block");
    assert!(r.direct_nets(|t| t == "direct").is_empty());
}

#[test]
fn neighbours_with_one_target_become_one_rule_and_keep_the_order() {
    let lines: Vec<String> = (0..500).map(|i| format!("DOMAIN-SUFFIX,s{i}.test,DIRECT\nPROCESS-NAME,com.app{i},DIRECT\nIP-CIDR,10.{}.{}.0/24,DIRECT", i / 256, i % 256)).collect();
    let t = translate(&format!("{}\nDOMAIN-SUFFIX,s1.test,REJECT\nDOMAIN-SUFFIX,late.test,DIRECT\nGEOIP,ru,DIRECT\nIP-CIDR,11.0.0.0/8,DIRECT", lines.join("\n")), &targets());
    assert_eq!(t.rules.len(), 7);
    assert_eq!(t.rules[0]["domain"].as_array().unwrap().len(), 500);
    let r = Router::new(&json!({ "rules": t.rules }), &GeoData::default()).unwrap();
    assert_eq!(went(&r, Some("s1.test"), "203.0.113.1", 443, Network::Tcp, None), "direct");
    assert_eq!(went(&r, Some("late.test"), "203.0.113.1", 443, Network::Tcp, None), "direct");
    assert_eq!(r.direct_nets(|t| t == "direct").len(), 500);
    let nets = translate("IP-CIDR,10.0.0.0/8,DIRECT\nIP-CIDR,11.0.0.0/8,DIRECT\nGEOIP,ru,DIRECT", &targets());
    let r = Router::new(&json!({ "rules": nets.rules }), &GeoData::default()).unwrap();
    assert_eq!(r.direct_nets(|t| t == "direct").len(), 2);
}

#[test]
fn not_and_ports_with_a_protocol() {
    let t = translate(
        "AND,((DOMAIN-SUFFIX,test),(NOT,((DOMAIN,b.test)))),DIRECT
AND,((NETWORK,udp),(DST-PORT,27000-27100)),REJECT
AND,((PROCESS-NAME,com.game),(DST-PORT,80/443)),DIRECT
NOT,((NETWORK,tcp)),DIRECT",
        &targets(),
    );
    assert!(t.warnings.is_empty(), "{:?}", t.warnings);
    let r = Router::new(&json!({ "rules": t.rules }), &GeoData::default()).unwrap();
    assert_eq!(went(&r, Some("a.test"), "203.0.113.1", 1, Network::Tcp, None), "direct");
    assert_eq!(went(&r, Some("b.test"), "203.0.113.1", 1, Network::Tcp, None), "-");
    assert_eq!(went(&r, None, "203.0.113.1", 27015, Network::Udp, None), "block");
    assert_eq!(went(&r, None, "203.0.113.1", 27015, Network::Tcp, None), "-");
    assert_eq!(went(&r, None, "203.0.113.1", 443, Network::Tcp, Some("com.game")), "direct");
    assert_eq!(went(&r, None, "203.0.113.1", 53, Network::Udp, None), "direct");
}
