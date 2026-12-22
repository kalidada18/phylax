use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use sha1::{Digest, Sha1};

use crate::event::Severity;
use crate::packet::FlowKey;

const CORRELATION_WINDOW: Duration = Duration::from_secs(60);
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const ALLOWED_CATEGORIES: &[&str] = &[
    "web_attack",
    "sigma",
    "ioc",
    "payload",
    "anomaly",
    "protocol_abuse",
];

/// Suricata/Slim-compatible Community ID v1: "1:" + standard base64 (with '=' padding) of
/// SHA1(seed_u16_be + addrA + addrB + proto_u8 + portA_u16_be + portB_u16_be)
/// with seed 0; endpoints ordered so the lower IP (byte-wise) comes first (if IPs equal, lower port first).
/// IPv4 addresses encoded as 4 bytes, IPv6 as 16 bytes.
pub fn community_id(key: &FlowKey) -> String {
    let src_bytes = ip_bytes(key.src);
    let dst_bytes = ip_bytes(key.dst);
    let swap = match src_bytes.cmp(&dst_bytes) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => key.sport > key.dport,
    };
    let (addr_a, port_a, addr_b, port_b) = if swap {
        (&dst_bytes, key.dport, &src_bytes, key.sport)
    } else {
        (&src_bytes, key.sport, &dst_bytes, key.dport)
    };

    let mut buf = Vec::with_capacity(2 + addr_a.len() + addr_b.len() + 1 + 2 + 2);
    buf.extend_from_slice(&0u16.to_be_bytes()); // seed 0
    buf.extend_from_slice(addr_a);
    buf.extend_from_slice(addr_b);
    buf.push(key.proto);
    buf.extend_from_slice(&port_a.to_be_bytes());
    buf.extend_from_slice(&port_b.to_be_bytes());

    let mut h = Sha1::new();
    h.update(&buf[..]);
    let digest = h.finalize();

    let mut out = String::with_capacity(2 + 28);
    out.push_str("1:");
    out.push_str(&base64_encode(digest.as_slice()));
    out
}

/// Deterministic 64-bit flow id derived from the community id string and protocol (stable for a 5-tuple).
pub fn flow_id(key: &FlowKey) -> u64 {
    let cid = community_id(key);
    let mut h = Sha1::new();
    h.update(cid.as_bytes());
    h.update(&[key.proto][..]);
    let d = h.finalize();
    let bytes = d.as_slice();
    u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// Standard base64 (RFC 4648 alphabet, '=' padding).
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncidentHit {
    pub src: IpAddr,
    pub engines: Vec<String>, // sorted distinct engine names observed in the window
    pub score: i32,
}

struct SrcState {
    window_start: Instant,
    last_seen: Instant,
    engines: BTreeSet<String>,
    score: i32,
    fired: bool,
}

/// Cross-signal correlator: accumulates alerts per source IP in a 60s window; fires an IncidentHit
/// once when >= 2 distinct engines hit the same source within the window.
pub struct Correlator {
    max_entries: usize,
    entries: HashMap<IpAddr, SrcState>,
}

impl Correlator {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            entries: HashMap::new(),
        }
    }

    pub fn observe(
        &mut self,
        src: IpAddr,
        engine: &str,
        category: &str,
        severity: Severity,
    ) -> Option<IncidentHit> {
        if !ALLOWED_CATEGORIES.contains(&category) || engine.is_empty() || self.max_entries == 0 {
            return None;
        }
        let now = Instant::now();
        if !self.entries.contains_key(&src) && self.entries.len() >= self.max_entries {
            // ponytail: O(n) scan for oldest last_seen on eviction; heap/LRU if this shows up in profile.
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(ip, e)| (e.last_seen, **ip))
                .map(|(ip, _)| *ip);
            if let Some(oldest) = oldest {
                self.entries.remove(&oldest);
            }
        }
        let e = self.entries.entry(src).or_insert_with(|| SrcState {
            window_start: now,
            last_seen: now,
            engines: BTreeSet::new(),
            score: 0,
            fired: false,
        });
        if now.duration_since(e.window_start) >= CORRELATION_WINDOW {
            e.window_start = now;
            e.engines.clear();
            e.score = 0;
            e.fired = false;
        }
        e.last_seen = now;
        e.engines.insert(engine.to_string());
        e.score = e.score.saturating_add(severity_score(severity));
        if e.engines.len() >= 2 && !e.fired {
            e.fired = true;
            Some(IncidentHit {
                src,
                engines: e.engines.iter().cloned().collect(),
                score: e.score,
            })
        } else {
            None
        }
    }

    pub fn evict_idle(&mut self) {
        self.entries.retain(|_, e| e.last_seen.elapsed() < IDLE_TIMEOUT);
    }

    pub fn tracked_sources(&self) -> usize {
        self.entries.len()
    }
}

fn severity_score(severity: Severity) -> i32 {
    match severity {
        Severity::Critical => 10,
        Severity::High => 7,
        Severity::Medium => 4,
        Severity::Low => 2,
        Severity::Info => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(src: &str, sport: u16, dst: &str, dport: u16, proto: u8) -> FlowKey {
        FlowKey {
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            sport,
            dport,
            proto,
        }
    }

    #[test]
    fn community_id_format() {
        let cid = community_id(&key("10.0.0.1", 12345, "10.0.0.2", 80, 6));
        assert!(cid.starts_with("1:"), "{cid}");
        let b64 = &cid[2..];
        assert_eq!(b64.len(), 28, "{cid}");
        assert!(b64.ends_with('='), "{cid}");
        assert!(b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='));
    }

    #[test]
    fn community_id_known_v1_vector() {
        // Community ID v1 reference vector (seed 0): 128.232.110.120:34855 -> 66.35.250.204:80 TCP
        let cid = community_id(&key("128.232.110.120", 34855, "66.35.250.204", 80, 6));
        assert_eq!(cid, "1:YA9555NhvbeQyirFhRB5LM8QIJA=");
    }

    #[test]
    fn community_id_direction_symmetric() {
        let a = community_id(&key("10.0.0.1", 12345, "10.0.0.2", 80, 6));
        let b = community_id(&key("10.0.0.2", 80, "10.0.0.1", 12345, 6));
        assert_eq!(a, b);
    }

    #[test]
    fn community_id_varies_with_port_and_proto() {
        let base = community_id(&key("10.0.0.1", 12345, "10.0.0.2", 80, 6));
        let other_port = community_id(&key("10.0.0.1", 12345, "10.0.0.2", 81, 6));
        let other_proto = community_id(&key("10.0.0.1", 12345, "10.0.0.2", 80, 17));
        assert_ne!(base, other_port);
        assert_ne!(base, other_proto);
    }

    #[test]
    fn community_id_ipv6() {
        let a = community_id(&key("2001:db8::1", 12345, "2001:db8::2", 443, 6));
        let b = community_id(&key("2001:db8::2", 443, "2001:db8::1", 12345, 6));
        assert!(a.starts_with("1:"), "{a}");
        assert_eq!(a.len(), 30, "{a}");
        assert_eq!(a, b);
        assert_ne!(
            a,
            community_id(&key("2001:db8::1", 12345, "2001:db8::2", 80, 6))
        );
    }

    #[test]
    fn flow_id_stable_and_distinct() {
        let k = key("10.0.0.1", 12345, "10.0.0.2", 80, 6);
        let id = flow_id(&k);
        assert_eq!(id, flow_id(&k));
        let rev = key("10.0.0.2", 80, "10.0.0.1", 12345, 6);
        assert_eq!(id, flow_id(&rev));
        let other = key("10.0.0.1", 12345, "10.0.0.2", 81, 6);
        assert_ne!(id, flow_id(&other));
        let v6 = key("2001:db8::1", 12345, "2001:db8::2", 80, 6);
        assert_ne!(id, flow_id(&v6));
    }

    #[test]
    fn correlator_single_engine_never_fires() {
        let mut c = Correlator::new(16);
        let src: IpAddr = "10.0.0.9".parse().unwrap();
        assert!(c.observe(src, "crs", "web_attack", Severity::High).is_none());
        assert!(c.observe(src, "crs", "web_attack", Severity::High).is_none());
        assert!(c.observe(src, "crs", "sigma", Severity::Low).is_none());
        assert_eq!(c.tracked_sources(), 1);
    }

    #[test]
    fn correlator_two_engines_fires_once_sorted_with_score() {
        let mut c = Correlator::new(16);
        let src: IpAddr = "10.0.0.9".parse().unwrap();
        assert!(c.observe(src, "zeta", "web_attack", Severity::High).is_none());
        let hit = c
            .observe(src, "alpha", "sigma", Severity::Critical)
            .expect("second distinct engine should fire");
        assert_eq!(hit.src, src);
        assert_eq!(hit.engines, vec!["alpha".to_string(), "zeta".to_string()]);
        assert_eq!(hit.score, 17);
        assert!(c.observe(src, "beta", "ioc", Severity::Medium).is_none());
        assert_eq!(c.tracked_sources(), 1);
    }

    #[test]
    fn correlator_sources_independent() {
        let mut c = Correlator::new(16);
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        assert!(c.observe(a, "crs", "web_attack", Severity::High).is_none());
        assert!(c.observe(b, "crs", "web_attack", Severity::High).is_none());
        let hit = c.observe(b, "sigma", "sigma", Severity::Low).unwrap();
        assert_eq!(hit.src, b);
        assert_eq!(hit.engines, vec!["crs".to_string(), "sigma".to_string()]);
        assert_eq!(hit.score, 9);
        assert_eq!(c.tracked_sources(), 2);
    }

    #[test]
    fn correlator_ignores_unlisted_category_and_empty_engine() {
        let mut c = Correlator::new(16);
        let src: IpAddr = "10.0.0.9".parse().unwrap();
        assert!(c.observe(src, "crs", "response", Severity::High).is_none());
        assert!(c.observe(src, "crs", "incident", Severity::High).is_none());
        assert!(c.observe(src, "sigma", "response", Severity::High).is_none());
        assert!(c.observe(src, "", "web_attack", Severity::High).is_none());
        assert_eq!(c.tracked_sources(), 0);
        // protocol_abuse is allowed
        assert!(c.observe(src, "proto", "protocol_abuse", Severity::Low).is_none());
        assert!(c.observe(src, "crs", "web_attack", Severity::Low).is_some());
    }

    #[test]
    fn correlator_max_entries_eviction() {
        let mut c = Correlator::new(1);
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        assert!(c.observe(a, "crs", "web_attack", Severity::High).is_none());
        assert!(c.observe(b, "crs", "web_attack", Severity::High).is_none());
        assert_eq!(c.tracked_sources(), 1);
        // a was evicted; its second engine does not correlate with stale state
        assert!(c.observe(a, "sigma", "sigma", Severity::High).is_none());
        assert_eq!(c.tracked_sources(), 1);
    }

    #[test]
    fn correlator_evict_idle_keeps_fresh() {
        let mut c = Correlator::new(16);
        let src: IpAddr = "10.0.0.9".parse().unwrap();
        let _ = c.observe(src, "crs", "web_attack", Severity::High);
        c.evict_idle();
        assert_eq!(c.tracked_sources(), 1);
    }
}
