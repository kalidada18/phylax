use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use sha1::{Digest, Sha1};

use crate::behavior::{
    SIG_BEACON, SIG_DGA, SIG_EXFIL, SIG_FANOUT, SIG_JA3_FANOUT, SIG_NEW_DESTINATION,
    SIG_NEW_JA3, SIG_NEW_SERVICE,
};
use crate::config::CorrelationConfig;
use crate::event::Severity;
use crate::packet::FlowKey;

const ALLOWED_CATEGORIES: &[&str] = &[
    "web_attack",
    "sigma",
    "ioc",
    "payload",
    "anomaly",
    "behavior",
    "protocol_abuse",
];

pub const TACTIC_INITIAL_ACCESS: &str = "initial-access";
pub const TACTIC_DISCOVERY: &str = "discovery";
pub const TACTIC_COMMAND_AND_CONTROL: &str = "command-and-control";
pub const TACTIC_LATERAL_MOVEMENT: &str = "lateral-movement";
pub const TACTIC_EXFILTRATION: &str = "exfiltration";
pub const TACTIC_UNKNOWN: &str = "unknown";

pub const INCIDENT_MULTI_SIGNAL: &str = "incident.multi_signal";
pub const INCIDENT_KILL_CHAIN: &str = "incident.kill_chain";
pub const INCIDENT_FANOUT_ATTACK: &str = "incident.fanout_attack";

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

/// ATT&CK tactic a detection belongs to, used for kill-chain chaining.
pub fn tactic_for(category: &str, signature_id: &str) -> &'static str {
    match signature_id {
        SIG_BEACON | SIG_DGA | SIG_NEW_JA3 | SIG_JA3_FANOUT => TACTIC_COMMAND_AND_CONTROL,
        "behavior.dns_nxdomain" | "behavior.dns_fast_flux" | "behavior.dns_no_lookup" => {
            TACTIC_COMMAND_AND_CONTROL
        }
        SIG_FANOUT | SIG_NEW_DESTINATION => TACTIC_DISCOVERY,
        SIG_NEW_SERVICE => TACTIC_LATERAL_MOVEMENT,
        "identity.account_hop" | "identity.new_service_access" => TACTIC_LATERAL_MOVEMENT,
        "identity.spray"
        | "identity.bruteforce"
        | "kerberos.rc4_downgrade"
        | "kerberos.ticket_lifetime" => TACTIC_INITIAL_ACCESS,
        SIG_EXFIL => TACTIC_EXFILTRATION,
        _ => match category {
            "web_attack" | "payload" | "ioc" => TACTIC_INITIAL_ACCESS,
            "anomaly" => TACTIC_DISCOVERY,
            _ => TACTIC_UNKNOWN,
        },
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncidentHit {
    /// Host the incident is attributed to (the source for multi-signal and
    /// kill-chain incidents, the target for fan-out incidents).
    pub entity: IpAddr,
    pub kind: &'static str,
    pub engines: Vec<String>,     // sorted distinct engine names observed in the window
    pub tactics: Vec<&'static str>, // sorted distinct ATT&CK tactics observed in the window
    pub score: i32,
    /// Distinct sources that hit the target (fan-out incidents only).
    pub sources: usize,
}

struct SrcState {
    window_start: Instant,
    last_seen: Instant,
    engines: BTreeSet<String>,
    tactics: BTreeSet<&'static str>,
    score: i32,
    multi_fired: bool,
    chain_fired: bool,
}

/// Destination-side state: who is hitting this host.
struct TargetState {
    window_start: Instant,
    last_seen: Instant,
    sources: BTreeSet<IpAddr>,
    score: i32,
    fired: bool,
}

/// Cross-signal correlator.
///
/// Source axis: accumulates alerts per source IP in a window and reports a
/// multi-signal incident once enough engines agree, or a kill-chain incident
/// once the detections span enough ATT&CK tactics.
///
/// Destination axis: accumulates distinct attacking sources per destination and
/// reports a fan-out incident when a single host is hit by many sources.
pub struct Correlator {
    cfg: CorrelationConfig,
    window: Duration,
    entries: HashMap<IpAddr, SrcState>,
    targets: HashMap<IpAddr, TargetState>,
}

impl Correlator {
    pub fn new(cfg: CorrelationConfig) -> Self {
        Self {
            window: Duration::from_secs(cfg.window_s),
            cfg,
            entries: HashMap::new(),
            targets: HashMap::new(),
        }
    }

    pub fn observe(
        &mut self,
        src: IpAddr,
        dst: IpAddr,
        engine: &str,
        category: &str,
        severity: Severity,
        tactic: &'static str,
    ) -> Vec<IncidentHit> {
        if !self.cfg.enabled
            || !ALLOWED_CATEGORIES.contains(&category)
            || engine.is_empty()
            || self.cfg.max_entries == 0
        {
            return Vec::new();
        }
        let now = Instant::now();
        let mut hits = Vec::new();

        let multi_fired = {
            let cap = self.cfg.max_entries;
            if !self.entries.contains_key(&src) && self.entries.len() >= cap {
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
                tactics: BTreeSet::new(),
                score: 0,
                multi_fired: false,
                chain_fired: false,
            });
            if now.duration_since(e.window_start) >= self.window {
                e.window_start = now;
                e.engines.clear();
                e.tactics.clear();
                e.score = 0;
                e.multi_fired = false;
                e.chain_fired = false;
            }
            e.last_seen = now;
            e.engines.insert(engine.to_string());
            e.tactics.insert(tactic);
            e.score = e.score.saturating_add(severity_score(severity));

            let multi = e.engines.len() >= self.cfg.min_engines && !e.multi_fired;
            if multi {
                e.multi_fired = true;
            }
            let chain = e.tactics.len() >= self.cfg.min_tactics && !e.chain_fired;
            if chain {
                e.chain_fired = true;
            }

            if multi {
                hits.push(IncidentHit {
                    entity: src,
                    kind: INCIDENT_MULTI_SIGNAL,
                    engines: e.engines.iter().cloned().collect(),
                    tactics: e.tactics.iter().copied().collect(),
                    score: e.score,
                    sources: 1,
                });
            }
            if chain {
                hits.push(IncidentHit {
                    entity: src,
                    kind: INCIDENT_KILL_CHAIN,
                    engines: e.engines.iter().cloned().collect(),
                    tactics: e.tactics.iter().copied().collect(),
                    score: e.score,
                    sources: 1,
                });
            }
            multi
        };
        let _ = multi_fired;

        // Destination axis: many distinct sources hitting one host.
        let fanout = {
            let cap = self.cfg.max_entries;
            if !self.targets.contains_key(&dst) && self.targets.len() >= cap {
                let oldest = self
                    .targets
                    .iter()
                    .min_by_key(|(ip, t)| (t.last_seen, **ip))
                    .map(|(ip, _)| *ip);
                if let Some(oldest) = oldest {
                    self.targets.remove(&oldest);
                }
            }
            let t = self.targets.entry(dst).or_insert_with(|| TargetState {
                window_start: now,
                last_seen: now,
                sources: BTreeSet::new(),
                score: 0,
                fired: false,
            });
            if now.duration_since(t.window_start) >= self.window {
                t.window_start = now;
                t.sources.clear();
                t.score = 0;
                t.fired = false;
            }
            t.last_seen = now;
            t.sources.insert(src);
            t.score = t.score.saturating_add(severity_score(severity));
            let fanout = t.sources.len() >= self.cfg.min_distinct_sources && !t.fired;
            if fanout {
                t.fired = true;
                hits.push(IncidentHit {
                    entity: dst,
                    kind: INCIDENT_FANOUT_ATTACK,
                    engines: Vec::new(),
                    tactics: vec![TACTIC_INITIAL_ACCESS],
                    score: t.score,
                    sources: t.sources.len(),
                });
            }
            fanout
        };
        let _ = fanout;
        hits
    }

    pub fn evict_idle(&mut self) {
        self.entries.retain(|_, e| e.last_seen.elapsed() < self.window);
        self.targets.retain(|_, t| t.last_seen.elapsed() < self.window);
    }

    pub fn tracked_sources(&self) -> usize {
        self.entries.len()
    }

    pub fn tracked_targets(&self) -> usize {
        self.targets.len()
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

    fn cfg() -> CorrelationConfig {
        CorrelationConfig::default()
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
        let mut c = Correlator::new(cfg());
        let src: IpAddr = "10.0.0.9".parse().unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        assert!(c
            .observe(src, dst, "crs", "web_attack", Severity::High, TACTIC_INITIAL_ACCESS)
            .is_empty());
        assert!(c
            .observe(src, dst, "crs", "web_attack", Severity::High, TACTIC_INITIAL_ACCESS)
            .is_empty());
        assert_eq!(c.tracked_sources(), 1);
    }

    #[test]
    fn correlator_two_engines_fires_once_sorted_with_score() {
        let mut c = Correlator::new(cfg());
        let src: IpAddr = "10.0.0.9".parse().unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        assert!(c
            .observe(src, dst, "zeta", "web_attack", Severity::High, TACTIC_INITIAL_ACCESS)
            .is_empty());
        let hits = c.observe(
            src,
            dst,
            "alpha",
            "sigma",
            Severity::Critical,
            TACTIC_INITIAL_ACCESS,
        );
        let multi = hits
            .iter()
            .find(|h| h.kind == INCIDENT_MULTI_SIGNAL)
            .expect("multi-signal incident expected");
        assert_eq!(multi.entity, src);
        assert_eq!(multi.engines, vec!["alpha".to_string(), "zeta".to_string()]);
        assert_eq!(multi.score, 17);
        assert!(c
            .observe(src, dst, "beta", "ioc", Severity::Medium, TACTIC_INITIAL_ACCESS)
            .is_empty());
        assert_eq!(c.tracked_sources(), 1);
    }

    #[test]
    fn kill_chain_fires_when_tactics_chain() {
        let mut c = Correlator::new(cfg());
        let src: IpAddr = "10.0.0.9".parse().unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        c.observe(src, dst, "crs", "web_attack", Severity::High, TACTIC_INITIAL_ACCESS);
        c.observe(src, dst, "behavior", "behavior", Severity::High, TACTIC_DISCOVERY);
        let hits = c.observe(
            src,
            dst,
            "behavior",
            "behavior",
            Severity::High,
            TACTIC_COMMAND_AND_CONTROL,
        );
        let chain = hits
            .iter()
            .find(|h| h.kind == INCIDENT_KILL_CHAIN)
            .expect("kill-chain incident expected");
        assert_eq!(chain.entity, src);
        assert_eq!(chain.tactics.len(), 3);
        assert!(chain.tactics.contains(&TACTIC_INITIAL_ACCESS));
        assert!(chain.tactics.contains(&TACTIC_COMMAND_AND_CONTROL));
    }

    #[test]
    fn fanout_attack_fires_on_destination_axis() {
        let mut c = Correlator::new(cfg());
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let mut fired = false;
        for i in 0..10 {
            let src: IpAddr = format!("192.0.2.{}", i).parse().unwrap();
            let hits = c.observe(
                src,
                dst,
                "crs",
                "web_attack",
                Severity::High,
                TACTIC_INITIAL_ACCESS,
            );
            if hits.iter().any(|h| h.kind == INCIDENT_FANOUT_ATTACK) {
                fired = true;
                let fanout = hits
                    .iter()
                    .find(|h| h.kind == INCIDENT_FANOUT_ATTACK)
                    .unwrap();
                assert_eq!(fanout.entity, dst);
                assert!(fanout.sources >= 5);
            }
        }
        assert!(fired, "fan-out incident expected");
        assert_eq!(c.tracked_targets(), 1);
    }

    #[test]
    fn correlator_sources_independent() {
        let mut c = Correlator::new(cfg());
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let dst: IpAddr = "10.0.0.3".parse().unwrap();
        assert!(c
            .observe(a, dst, "crs", "web_attack", Severity::High, TACTIC_INITIAL_ACCESS)
            .is_empty());
        assert!(c
            .observe(b, dst, "crs", "web_attack", Severity::High, TACTIC_INITIAL_ACCESS)
            .is_empty());
        let hits = c.observe(
            b,
            dst,
            "sigma",
            "sigma",
            Severity::Low,
            TACTIC_INITIAL_ACCESS,
        );
        let multi = hits
            .iter()
            .find(|h| h.kind == INCIDENT_MULTI_SIGNAL)
            .unwrap();
        assert_eq!(multi.entity, b);
        assert_eq!(multi.engines, vec!["crs".to_string(), "sigma".to_string()]);
        assert_eq!(multi.score, 9);
        assert_eq!(c.tracked_sources(), 2);
    }

    #[test]
    fn correlator_ignores_unlisted_category_and_empty_engine() {
        let mut c = Correlator::new(cfg());
        let src: IpAddr = "10.0.0.9".parse().unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        assert!(c
            .observe(src, dst, "crs", "response", Severity::High, TACTIC_UNKNOWN)
            .is_empty());
        assert!(c
            .observe(src, dst, "crs", "incident", Severity::High, TACTIC_UNKNOWN)
            .is_empty());
        assert!(c
            .observe(src, dst, "sigma", "response", Severity::High, TACTIC_UNKNOWN)
            .is_empty());
        assert!(c
            .observe(src, dst, "", "web_attack", Severity::High, TACTIC_UNKNOWN)
            .is_empty());
        assert_eq!(c.tracked_sources(), 0);
        // protocol_abuse is allowed
        assert!(c
            .observe(src, dst, "proto", "protocol_abuse", Severity::Low, TACTIC_UNKNOWN)
            .is_empty());
        assert!(!c
            .observe(src, dst, "crs", "web_attack", Severity::Low, TACTIC_INITIAL_ACCESS)
            .is_empty());
    }

    #[test]
    fn correlator_max_entries_eviction() {
        let mut c = Correlator::new(CorrelationConfig { max_entries: 1, ..cfg() });
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let dst: IpAddr = "10.0.0.3".parse().unwrap();
        assert!(c
            .observe(a, dst, "crs", "web_attack", Severity::High, TACTIC_INITIAL_ACCESS)
            .is_empty());
        assert!(c
            .observe(b, dst, "crs", "web_attack", Severity::High, TACTIC_INITIAL_ACCESS)
            .is_empty());
        assert_eq!(c.tracked_sources(), 1);
        assert_eq!(c.tracked_targets(), 1);
    }

    #[test]
    fn correlator_evict_idle_keeps_fresh() {
        let mut c = Correlator::new(cfg());
        let src: IpAddr = "10.0.0.9".parse().unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let _ = c.observe(src, dst, "crs", "web_attack", Severity::High, TACTIC_INITIAL_ACCESS);
        c.evict_idle();
        assert_eq!(c.tracked_sources(), 1);
    }

    #[test]
    fn tactic_mapping_covers_behavior_signatures() {
        assert_eq!(
            tactic_for("behavior", SIG_BEACON),
            TACTIC_COMMAND_AND_CONTROL
        );
        assert_eq!(tactic_for("behavior", SIG_DGA), TACTIC_COMMAND_AND_CONTROL);
        assert_eq!(tactic_for("behavior", SIG_FANOUT), TACTIC_DISCOVERY);
        assert_eq!(
            tactic_for("behavior", SIG_NEW_DESTINATION),
            TACTIC_DISCOVERY
        );
        assert_eq!(
            tactic_for("behavior", SIG_NEW_SERVICE),
            TACTIC_LATERAL_MOVEMENT
        );
        assert_eq!(tactic_for("behavior", SIG_EXFIL), TACTIC_EXFILTRATION);
        assert_eq!(tactic_for("behavior", SIG_NEW_JA3), TACTIC_COMMAND_AND_CONTROL);
        assert_eq!(
            tactic_for("behavior", SIG_JA3_FANOUT),
            TACTIC_COMMAND_AND_CONTROL
        );
        assert_eq!(tactic_for("web_attack", "942100"), TACTIC_INITIAL_ACCESS);
        assert_eq!(tactic_for("anomaly", "anomaly.web_scan"), TACTIC_DISCOVERY);
        assert_eq!(tactic_for("behavior", "identity.spray"), TACTIC_INITIAL_ACCESS);
        assert_eq!(tactic_for("behavior", "identity.account_hop"), TACTIC_LATERAL_MOVEMENT);
        assert_eq!(tactic_for("behavior", "kerberos.rc4_downgrade"), TACTIC_INITIAL_ACCESS);
    }
}
