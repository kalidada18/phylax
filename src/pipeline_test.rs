use std::net::IpAddr;
use std::time::Duration;

use crate::config::{CrsConfig, ResponseConfig};
use crate::engine::WebEngine;
use crate::event::{EventSink, Severity};
use crate::http::{validate_request, HttpLimits, HttpRequest};
use crate::packet::{parse_frame, FlowKey};
use crate::response::{NftBackend, ResponseOrchestrator};
use crate::stream::{ConnectionTracker, MessageResult, TrackedMessage};

const SRC: [u8; 4] = [10, 0, 0, 1];
const DST: [u8; 4] = [10, 0, 0, 2];
const SPORT: u16 = 40000;
const DPORT: u16 = 80;
const SQLI_URI: &str = "/item?id=1'%20OR%20'1'='1";

/// Synthetic Ethernet/IPv4/TCP frame (checksums left zero; parse_frame does not validate them).
fn eth_ipv4_tcp(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = vec![0u8; 14];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    let total_len = 20 + 20 + payload.len() as u16;
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    frame.extend_from_slice(&ip);

    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&sport.to_be_bytes());
    tcp[2..4].copy_from_slice(&dport.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = flags;
    frame.extend_from_slice(&tcp);

    frame.extend_from_slice(payload);
    frame
}

fn http_req_bytes(
    method: &str,
    uri: &str,
    host: &str,
    extra_headers: &str,
    body: &str,
) -> Vec<u8> {
    let mut s = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", method, uri, host);
    if !extra_headers.is_empty() {
        s.push_str(extra_headers);
        if !extra_headers.ends_with("\r\n") {
            s.push_str("\r\n");
        }
    }
    if !body.is_empty() {
        s.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    s.push_str("\r\n");
    s.push_str(body);
    s.into_bytes()
}

fn tracker() -> ConnectionTracker {
    ConnectionTracker::new(HttpLimits::default(), 1 << 20, Duration::from_secs(60))
}

fn key_for(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> FlowKey {
    FlowKey {
        src: IpAddr::V4(std::net::Ipv4Addr::from(src)),
        dst: IpAddr::V4(std::net::Ipv4Addr::from(dst)),
        sport,
        dport,
        proto: 6,
    }
}

fn feed_frame(t: &mut ConnectionTracker, frame: &[u8]) -> Vec<TrackedMessage> {
    let pkt = parse_frame(frame).expect("frame should parse");
    let seq = pkt.tcp_seq.expect("TCP frame should have seq");
    t.feed(&pkt.key, seq, pkt.tcp_flags, pkt.payload)
}

/// Feed a single complete HTTP request (SYN then one data frame) through the real frame/tracker path.
fn parse_one(raw: &[u8]) -> (FlowKey, HttpRequest) {
    let mut t = tracker();
    let syn = eth_ipv4_tcp(SRC, DST, SPORT, DPORT, 999, 0x02, &[]);
    assert!(feed_frame(&mut t, &syn).is_empty());
    let data = eth_ipv4_tcp(SRC, DST, SPORT, DPORT, 1000, 0x18, raw);
    let mut out = feed_frame(&mut t, &data);
    assert_eq!(out.len(), 1, "expected exactly one tracked message");
    let msg = out.remove(0);
    match msg.result {
        MessageResult::Request(req) => (msg.key, req),
        MessageResult::Invalid(issue) => panic!("expected request, got issue {}", issue.id),
        MessageResult::Tls(_) => panic!("expected request, got TLS"),
        MessageResult::Response { .. } => panic!("expected request, got response"),
    }
}

#[test]
fn http_sqli_frame_flags_web_attack() {
    let raw = http_req_bytes("GET", SQLI_URI, "example.com", "", "");
    let (a, b) = raw.split_at(raw.len() / 2);

    let mut t = tracker();
    let syn = eth_ipv4_tcp(SRC, DST, SPORT, DPORT, 999, 0x02, &[]);
    assert!(feed_frame(&mut t, &syn).is_empty());

    let first = eth_ipv4_tcp(SRC, DST, SPORT, DPORT, 1000, 0x18, a);
    assert!(feed_frame(&mut t, &first).is_empty());

    let second = eth_ipv4_tcp(
        SRC,
        DST,
        SPORT,
        DPORT,
        1000 + a.len() as u32,
        0x18,
        b,
    );
    let out = feed_frame(&mut t, &second);
    assert_eq!(out.len(), 1);
    let req = match &out[0].result {
        MessageResult::Request(r) => r.clone(),
        MessageResult::Invalid(issue) => panic!("expected request, got issue {}", issue.id),
        MessageResult::Tls(_) => panic!("expected request, got TLS"),
        MessageResult::Response { .. } => panic!("expected request, got response"),
    };

    let verdict = WebEngine::new().inspect(&req);
    assert!(verdict.attack);
    assert!(verdict.matches.iter().any(|m| m.rule_id == 942100));
}

#[test]
fn benign_request_has_no_attack() {
    let raw = http_req_bytes(
        "GET",
        "/index.html?q=hello",
        "example.com",
        "User-Agent: Mozilla/5.0\r\n",
        "",
    );
    let (_, req) = parse_one(&raw);
    let issues = validate_request(&req, &HttpLimits::default(), &["GET", "POST"]);
    assert!(issues.is_empty(), "unexpected issues: {:?}", issues);
    let verdict = WebEngine::new().inspect(&req);
    assert!(!verdict.attack);
}

#[test]
fn protocol_abuse_duplicate_content_length() {
    let raw = b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n";
    let mut t = tracker();
    let frame = eth_ipv4_tcp(SRC, DST, SPORT, DPORT, 1000, 0x18, raw);
    let out = feed_frame(&mut t, &frame);
    assert_eq!(out.len(), 1);
    match &out[0].result {
        MessageResult::Invalid(issue) => assert_eq!(issue.id, 920150),
        MessageResult::Request(_) => panic!("expected Invalid(920150), got Request"),
        MessageResult::Tls(_) => panic!("expected Invalid(920150), got TLS"),
        MessageResult::Response { .. } => panic!("expected Invalid(920150), got response"),
    }
}

#[test]
fn response_block_pipeline() {
    let raw = http_req_bytes("GET", SQLI_URI, "example.com", "", "");
    let (key, req) = parse_one(&raw);
    let verdict = WebEngine::new().inspect(&req);
    assert!(verdict.attack);
    assert!(verdict
        .matches
        .iter()
        .any(|m| m.rule_id == 942100 && m.severity == Severity::Critical));

    let cfg = ResponseConfig {
        dry_run: true,
        ..Default::default()
    };
    let mut orch = ResponseOrchestrator::new(cfg, vec![], Box::new(NftBackend::new(true)));
    let mut sink = EventSink::new(
        Duration::from_secs(60),
        "test-host".into(),
        "0.1.0".into(),
        "rp-test".into(),
    );

    assert!(orch.on_event(&key, Severity::Critical, "web_attack", &mut sink));
    assert_eq!(orch.active_blocks(), 1);

    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    assert!(orch.is_protected(loopback));
    let loop_key = FlowKey {
        src: loopback,
        ..key
    };
    assert!(!orch.on_event(&loop_key, Severity::Critical, "web_attack", &mut sink));
    assert_eq!(orch.active_blocks(), 1);
}

#[test]
fn pipelined_requests_both_parsed() {
    let sqli = http_req_bytes("GET", SQLI_URI, "example.com", "", "");
    let benign = http_req_bytes("GET", "/index.html?q=hello", "example.com", "", "");
    let mut payload = sqli.clone();
    payload.extend_from_slice(&benign);

    let mut t = tracker();
    let frame = eth_ipv4_tcp(SRC, DST, SPORT, DPORT, 1000, 0x18, &payload);
    let out = feed_frame(&mut t, &frame);
    assert_eq!(out.len(), 2, "expected two pipelined requests");

    let engine = WebEngine::new();
    let mut attacks = Vec::new();
    for msg in &out {
        match &msg.result {
            MessageResult::Request(r) => attacks.push(engine.inspect(r).attack),
            MessageResult::Invalid(issue) => panic!("unexpected issue {}", issue.id),
            MessageResult::Tls(_) => panic!("unexpected TLS message"),
            MessageResult::Response { .. } => panic!("unexpected response message"),
        }
    }
    assert_eq!(attacks, vec![true, false]);
}

#[test]
fn crs_conf_pack_matches_custom_rule() {
    let dir = std::env::temp_dir().join(format!(
        "phylax-pipeline-{}-crs-conf",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("rules.conf");
    std::fs::write(
        &path,
        "SecRule ARGS \"@contains evilword\" \"id:990123,msg:'custom',severity:'CRITICAL'\"\n",
    )
    .unwrap();

    let cfg = CrsConfig {
        rule_pack: path.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let engine = WebEngine::from_config(&cfg).unwrap();

    let raw = http_req_bytes("GET", "/x?q=evilword", "example.com", "", "");
    let (_, req) = parse_one(&raw);
    let verdict = engine.inspect(&req);
    assert!(verdict.attack);
    assert!(verdict.matches.iter().any(|m| m.rule_id == 990123));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vlan_and_ipv6_frames_parse() {
    // VLAN-tagged TCP frame carrying the SQLi request still reaches the engine.
    let raw = http_req_bytes("GET", SQLI_URI, "example.com", "", "");
    let base = eth_ipv4_tcp(SRC, DST, SPORT, DPORT, 1000, 0x18, &raw);
    let mut tagged = base[..12].to_vec();
    tagged.extend_from_slice(&0x8100u16.to_be_bytes());
    tagged.extend_from_slice(&[0, 1]);
    tagged.extend_from_slice(&base[12..]);

    let pkt = parse_frame(&tagged).expect("VLAN frame should parse");
    assert_eq!(pkt.key, key_for(SRC, DST, SPORT, DPORT));
    assert_eq!(pkt.payload, raw.as_slice());

    let mut t = tracker();
    let out = feed_frame(&mut t, &tagged);
    assert_eq!(out.len(), 1);
    match &out[0].result {
        MessageResult::Request(r) => assert!(WebEngine::new().inspect(r).attack),
        MessageResult::Invalid(issue) => panic!("expected request, got issue {}", issue.id),
        MessageResult::Tls(_) => panic!("expected request, got TLS"),
        MessageResult::Response { .. } => panic!("expected request, got response"),
    }

    // IPv6/UDP frame.
    let mut ip = vec![0u8; 40];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&11u16.to_be_bytes());
    ip[6] = 17;
    ip[7] = 64;
    ip[8] = 0x20;
    ip[24] = 0x20;
    ip[39] = 1;
    let mut udp = vec![0u8; 8];
    udp[0..2].copy_from_slice(&5353u16.to_be_bytes());
    udp[2..4].copy_from_slice(&53u16.to_be_bytes());
    udp[4..6].copy_from_slice(&11u16.to_be_bytes());
    ip.extend_from_slice(&udp);
    ip.extend_from_slice(b"abc");

    let mut frame = vec![0u8; 12];
    frame.extend_from_slice(&0x86Ddu16.to_be_bytes());
    frame.extend_from_slice(&ip);

    let pkt = parse_frame(&frame).expect("IPv6/UDP frame should parse");
    assert_eq!(pkt.key.proto, 17);
    assert_eq!(pkt.key.sport, 5353);
    assert_eq!(pkt.key.dport, 53);
    assert_eq!(pkt.tcp_seq, None);
    assert_eq!(pkt.payload, b"abc");
}
