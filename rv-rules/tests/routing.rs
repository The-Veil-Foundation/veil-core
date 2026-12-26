use std::{net::IpAddr, str::FromStr};

use rv_rules::{Decision, GeoData, Network, RouteCtx, Router};
use serde_json::{Value, json};

fn router(file: &str, geo: &GeoData) -> Router {
    let value: Value = serde_json::from_str(file).unwrap();
    Router::new(&value, geo).unwrap()
}
fn ctx<'a>(domain: Option<&'a str>, ip: &str, port: u16, protocol: Option<&'a str>, inbound: Option<&'a str>) -> RouteCtx<'a> {
    RouteCtx {
        domain,
        ip: Some(IpAddr::from_str(ip).unwrap()),
        port,
        source_port: None,
        network: Network::Tcp,
        protocol,
        inbound_tag: inbound,
        process: None,
    }
}

#[test]
fn supplied_fi_and_auto_profiles_route_as_expected() {
    let fi = router(include_str!("fixtures/tests_routing_fi.json"), &GeoData::default());
    assert_eq!(fi.route(&ctx(None, "93.184.216.34", 443, Some("bittorrent"), None)), Decision::Outbound("direct".into()));
    assert_eq!(fi.route(&ctx(None, "192.168.1.1", 443, None, None)), Decision::Outbound("direct".into()));
    assert_eq!(fi.route(&ctx(Some("api.vk.com"), "93.184.216.34", 443, None, None)), Decision::Outbound("direct".into()));
    assert_eq!(fi.route(&ctx(Some("x.api.vk.com.evil"), "93.184.216.34", 443, None, None)), Decision::Outbound("direct".into()));
    for d in ["1c.ru", "www.1c.ru"] {
        assert_eq!(fi.route(&ctx(Some(d), "93.184.216.34", 443, None, None)), Decision::Outbound("direct".into()));
    }
    assert_eq!(fi.route(&ctx(Some("1c.ru.com"), "93.184.216.34", 443, None, None)), Decision::Default);
    for port in [5223, 2197] {
        assert_eq!(fi.route(&ctx(None, "93.184.216.34", port, None, None)), Decision::Outbound("direct".into()));
    }
    assert_eq!(fi.route(&ctx(None, "17.1.2.3", 443, None, None)), Decision::Outbound("direct".into()));
    assert_eq!(fi.route(&ctx(Some("example.com"), "93.184.216.34", 443, None, None)), Decision::Default);

    let auto = router(include_str!("fixtures/tests_routing_auto.json"), &GeoData::default());
    assert_eq!(auto.route(&ctx(None, "93.184.216.34", 443, None, None)), Decision::Balancer("main-auto".into()));
    assert_eq!(auto.route(&ctx(None, "93.184.216.34", 443, None, Some("fallback-to-reserve"))), Decision::Balancer("reserve-auto".into()));
    assert_eq!(
        auto.route(&ctx(None, "93.184.216.34", 443, None, Some("fallback-to-whitelist"))),
        Decision::Balancer("whitelist-auto".into())
    );
}

#[test]
fn geo_expansion_missing_data_and_matcher_kinds() {
    let mut geo = GeoData::default();
    geo.geoip.insert("RU".into(), vec![(IpAddr::from_str("77.88.0.0").unwrap(), 18)]);
    geo.geosite.insert("category-ru".into(), vec!["domain:yandex.ru".into(), "full:ya.ru".into(), "keyword:sberbank".into()]);
    let config = json!({"rules":[{"type":"field","ip":["geoip:ru"],"outboundTag":"direct"},{"type":"field","domain":["geosite:category-ru"],"outboundTag":"direct"},{"type":"field","ip":["2001:db8::/32"],"outboundTag":"v6"}]});
    let r = Router::new(&config, &geo).unwrap();
    assert_eq!(r.route(&ctx(None, "77.88.8.8", 443, None, None)), Decision::Outbound("direct".into()));
    for d in ["yandex.ru", "a.yandex.ru", "ya.ru", "sberbank-online.ru"] {
        assert_eq!(r.route(&ctx(Some(d), "93.184.216.34", 443, None, None)), Decision::Outbound("direct".into()));
    }
    assert_eq!(r.route(&ctx(None, "2001:db8::1", 443, None, None)), Decision::Outbound("v6".into()));
    assert!(r.warnings().is_empty());
    assert_eq!(r.route(&ctx(Some("example.com"), "93.184.216.34", 443, None, None)), Decision::Default);
    let missing = Router::new(&json!({"rules":[{"type":"field","ip":["geoip:ru"],"outboundTag":"direct"}]}), &GeoData::default()).unwrap();
    assert!(!missing.warnings().is_empty());
    assert_eq!(missing.route(&ctx(None, "77.88.8.8", 443, None, None)), Decision::Default);
}

#[test]
fn geo_codes_match_in_any_case() {
    let mut geo = GeoData::default();
    geo.geoip.insert("ru".into(), vec![(IpAddr::from_str("77.88.0.0").unwrap(), 18)]);
    geo.geosite.insert("category-ru".into(), vec!["domain:yandex.ru".into()]);
    let r = Router::new(
        &json!({"rules":[
            {"type":"field","ip":["geoip:RU"],"outboundTag":"ip"},
            {"type":"field","domain":["geosite:CATEGORY-RU"],"outboundTag":"site"}
        ]}),
        &geo,
    )
    .unwrap();
    assert!(r.warnings().is_empty(), "{:?}", r.warnings());
    assert_eq!(r.route(&ctx(None, "77.88.8.8", 443, None, None)), Decision::Outbound("ip".into()));
    assert_eq!(r.route(&ctx(Some("a.yandex.ru"), "93.184.216.34", 443, None, None)), Decision::Outbound("site".into()));
}

#[test]
fn domain_alone_helper_and_suffix_full_semantics() {
    let r = Router::new(
        &json!({"rules":[{"type":"field","domain":["full:exact.test","domain:tree.test","keyword:part"],"outboundTag":"direct"}]}),
        &GeoData::default(),
    )
    .unwrap();
    assert!(r.needs_domain());
    assert!(r.domain_goes_to("exact.test", "direct"));
    assert!(!r.domain_goes_to("x.exact.test", "direct"));
    assert!(r.domain_goes_to("x.tree.test", "direct"));
    assert!(r.domain_goes_to("xpartx.test", "direct"));
}

#[test]
fn array_entries_keep_commas_like_xray() {
    let r = Router::new(
        &json!({"rules": [{"domain": ["regexp:^speed\\.(coe|open)\\.ad\\.[a-z]{2,3}$"], "outboundTag": "block"}]}),
        &GeoData::default(),
    )
    .unwrap();
    assert_eq!(r.route(&ctx(Some("speed.open.ad.xyz"), "1.1.1.1", 443, None, None)), Decision::Outbound("block".into()));
    assert_ne!(r.route(&ctx(Some("speed.open.ad.abcd"), "1.1.1.1", 443, None, None)), Decision::Outbound("block".into()));
    let s =
        Router::new(&json!({"rules": [{"domain": "domain:a.test,domain:b.test", "outboundTag": "direct"}]}), &GeoData::default()).unwrap();
    assert_eq!(s.route(&ctx(Some("b.test"), "1.1.1.1", 443, None, None)), Decision::Outbound("direct".into()));
}

#[test]
fn regex_domains_are_lowercased_and_invalid_patterns_skipped() {
    let r = Router::new(&json!({"rules": [{"domain": ["regexp:^api\\.test$"], "outboundTag": "direct"}]}), &GeoData::default()).unwrap();
    assert!(r.domain_goes_to("API.TEST", "direct"));
    let r = Router::new(
        &json!({"rules": [
            {"domain": ["regexp:["], "outboundTag": "bad"},
            {"domain": ["regexp:(", "domain:good.test"], "outboundTag": "direct"}
        ]}),
        &GeoData::default(),
    )
    .unwrap();
    assert_eq!(r.warnings().len(), 2);
    assert!(r.domain_goes_to("good.test", "direct"));
    assert_eq!(r.route(&ctx(Some("["), "192.0.2.1", 443, None, None)), Decision::Default);
}

#[test]
fn xray_spellings_of_negation_and_dotless() {
    let mut geo = GeoData::default();
    geo.geoip.insert("ru".into(), vec![("203.0.113.0".parse().unwrap(), 24)]);
    let r = router(
        r#"{"rules":[
            {"ip":["geoip:!ru"],"port":"1","outboundTag":"out"},
            {"ip":["!geoip:ru"],"port":"2","outboundTag":"out"},
            {"ip":["!geoip:!ru"],"port":"3","outboundTag":"out"},
            {"domain":["dotless:"],"port":"4","outboundTag":"out"},
            {"domain":["dotless:nas"],"port":"5","outboundTag":"out"},
            {"network":"icmp","outboundTag":"never"}
        ]}"#,
        &geo,
    );
    assert_eq!(r.warnings().len(), 1, "{:?}", r.warnings());
    let hit = |domain, ip, port| r.route(&ctx(domain, ip, port, None, None)) == Decision::Outbound("out".into());
    for port in [1, 2] {
        assert!(hit(None, "192.0.2.1", port) && !hit(None, "203.0.113.7", port), "{port}");
    }
    assert!(!hit(None, "192.0.2.1", 3) && hit(None, "203.0.113.7", 3));
    assert!(hit(Some("router"), "192.0.2.1", 4) && !hit(Some("router.lan"), "192.0.2.1", 4));
    assert!(hit(Some("my-nas"), "192.0.2.1", 5) && !hit(Some("router"), "192.0.2.1", 5));
    assert_eq!(r.route(&ctx(None, "192.0.2.1", 443, None, None)), Decision::Default);
}

#[test]
fn rule_without_type_is_field() {
    let r = Router::new(&json!({"rules":[{"domain":["domain:example.test"],"outboundTag":"direct"}]}), &GeoData::default()).unwrap();
    assert!(r.warnings().is_empty(), "{:?}", r.warnings());
    assert!(r.domain_goes_to("a.example.test", "direct"));
}

#[test]
fn empty_domain_and_ip_lists_do_not_disable_other_conditions() {
    let r = Router::new(
        &serde_json::json!({"rules": [{"domain": [], "ip": [], "network": "tcp", "outboundTag": "direct"}]}),
        &GeoData::default(),
    )
    .unwrap();
    assert_eq!(r.route(&ctx(None, "192.0.2.1", 443, None, None)), Decision::Outbound("direct".into()));
}

#[test]
fn numeric_and_overlapping_ports() {
    let r = router(
        r#"{"rules":[
            {"port":443,"outboundTag":"a"},
            {"port":"1000-9000,8443","outboundTag":"b"},
            {"port":[53,"5000-5001"],"outboundTag":"c"},
            {"port":"junk","outboundTag":"never"},
            {"domain":["full:Exact.example","domain:Suffix.example"],"outboundTag":"d"},
            {"domain":["regexp:^ads\\d+\\.example\\.org$","regexp:(^|\\.)track\\.net$"],"outboundTag":"re"}
        ]}"#,
        &GeoData::default(),
    );
    let at = |port| r.route(&ctx(None, "93.184.216.34", port, None, None));
    assert_eq!(at(443), Decision::Outbound("a".into()));
    assert_eq!(at(80), Decision::Default);
    assert_eq!(at(8443), Decision::Outbound("b".into()));
    assert_eq!(at(1000), Decision::Outbound("b".into()));
    assert_eq!(at(53), Decision::Outbound("c".into()));
    assert_eq!(at(9999), Decision::Default);
    let d = |name| r.route(&ctx(Some(name), "93.184.216.34", 80, None, None));
    assert_eq!(d("exact.EXAMPLE"), Decision::Outbound("d".into()));
    assert_eq!(d("www.exact.example"), Decision::Default);
    assert_eq!(d("a.b.suffix.example"), Decision::Outbound("d".into()));
    assert_eq!(d("suffix.example"), Decision::Outbound("d".into()));
    assert_eq!(d("notsuffix.example"), Decision::Default);
    assert_eq!(d("ads42.example.org"), Decision::Outbound("re".into()));
    assert_eq!(d("x.track.net"), Decision::Outbound("re".into()));
    assert_eq!(d("adsx.example.org"), Decision::Default);
}

#[test]
fn unevaluable_conditions_do_not_widen_rules() {
    let r = router(
        &r#"{"rules":[
            {"user":["a@b"],"outboundTag":"never"},
            {"sourceIP":["10.0.0.0/8"],"outboundTag":"never"},
            {"localOS":["plan9"],"outboundTag":"never"},
            {"localOS":["plan9","this"],"port":"444","outboundTag":"os"}
        ]}"#
        .replace("this", if cfg!(target_os = "macos") { "darwin" } else { std::env::consts::OS }),
        &GeoData::default(),
    );
    assert_eq!(r.route(&ctx(None, "93.184.216.34", 443, None, None)), Decision::Default);
    assert_eq!(r.route(&ctx(None, "93.184.216.34", 444, None, None)), Decision::Outbound("os".into()));
}

#[test]
fn source_port_matches_only_known_client_ports_and_combines_with_destination() {
    let rules = json!({"rules": [
        {"sourcePort": [123, "1200-1300", "1250-1400", 65535], "port": "443", "network": "tcp", "outboundTag": "special"},
        {"sourcePort": "123,1200-1400", "balancerTag": "pool"},
        {"port": "443", "outboundTag": "web"}
    ]});
    let router = Router::new(&rules, &GeoData::default()).unwrap();
    assert!(router.warnings().is_empty());
    let mut c = ctx(None, "192.0.2.1", 443, None, None);
    for port in [123, 1200, 1300, 1400, 65535] {
        c.source_port = Some(port);
        assert_eq!(router.route(&c), Decision::Outbound("special".into()));
    }
    for source in [None, Some(443), Some(1199), Some(1401)] {
        c.source_port = source;
        assert_eq!(router.route(&c), Decision::Outbound("web".into()));
    }
    c.source_port = Some(123);
    c.port = 80;
    assert_eq!(router.route(&c), Decision::Balancer("pool".into()));
    c.port = 443;
    c.network = Network::Udp;
    assert_eq!(router.route(&c), Decision::Balancer("pool".into()));
}

#[test]
fn source_port_is_retained_across_dns_resolution() {
    let rules = json!({"domainStrategy": "IPOnDemand", "rules": [
        {"sourcePort": "1000-1100", "ip": ["192.0.2.0/24"], "outboundTag": "proxy"},
        {"network": "tcp", "outboundTag": "direct"}
    ]});
    let router = Router::new(&rules, &GeoData::default()).unwrap();
    let mut c = ctx(Some("example.org"), "192.0.2.1", 443, None, None);
    let ips = [c.ip.take().unwrap()];
    for source in [None, Some(999)] {
        c.source_port = source;
        assert!(!router.needs_ip_lookup(&c));
        assert_eq!(router.route_resolved(&c, &ips), Decision::Outbound("direct".into()));
    }
    c.source_port = Some(1100);
    assert!(router.needs_ip_lookup(&c));
    assert_eq!(router.route_resolved(&c, &ips), Decision::Outbound("proxy".into()));
}

#[test]
fn unreadable_source_port_does_not_turn_into_a_catch_all() {
    let rules = json!({"rules": [
        {"sourcePort": "65536", "network": "tcp", "outboundTag": "direct"},
        {"sourcePort": "200-100", "outboundTag": "block"}
    ]});
    let router = Router::new(&rules, &GeoData::default()).unwrap();
    assert_eq!(router.warnings().iter().filter(|w| w.contains("unreadable sourcePort")).count(), 2);
    assert_eq!(router.route(&ctx(None, "192.0.2.1", 443, None, None)), Decision::Default);
}
