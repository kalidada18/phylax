//! Analyst suppression rules evaluated before correlation and response actions.

use std::net::IpAddr;

use crate::config::SuppressionConfig;
use crate::event::Event;
use crate::response::ResponseOrchestrator;

enum SigMatch {
    Exact(String),
    Prefix(String),
    Any,
}

struct CompiledSuppression {
    sig: SigMatch,
    src: Option<(IpAddr, u8)>,
    dst: Option<(IpAddr, u8)>,
    port: Option<u16>,
    pub log: bool,
}

pub struct SuppressionEngine {
    rules: Vec<CompiledSuppression>,
}

fn cidr_contains(net: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            if prefix > 32 {
                return false;
            }
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            u32::from(n) & mask == u32::from(a) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            if prefix > 128 {
                return false;
            }
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            u128::from(n) & mask == u128::from(a) & mask
        }
        _ => false,
    }
}

impl SuppressionEngine {
    pub fn new(cfgs: &[SuppressionConfig]) -> Self {
        let mut rules = Vec::new();
        for c in cfgs {
            let s = c.signature_id.trim().to_string();
            let sig = if s.is_empty() {
                if c.src_cidr.is_none() && c.dst_cidr.is_none() && c.port.is_none() {
                    eprintln!("phylax: ignoring empty suppression rule (no signature, CIDR or port)");
                    continue;
                }
                SigMatch::Any
            } else if let Some(prefix) = s.strip_suffix('*') {
                SigMatch::Prefix(prefix.to_string())
            } else {
                SigMatch::Exact(s)
            };
            let src = c.src_cidr.as_deref().and_then(ResponseOrchestrator::parse_cidr);
            let dst = c.dst_cidr.as_deref().and_then(ResponseOrchestrator::parse_cidr);
            rules.push(CompiledSuppression { sig, src, dst, port: c.port, log: c.log });
        }
        Self { rules }
    }

    /// Returns Some(true) when the event should still be logged (tagged), or
    /// Some(false) when it should be dropped silently.
    pub fn matches(&self, ev: &Event) -> Option<bool> {
        for r in &self.rules {
            let sig_ok = match &r.sig {
                SigMatch::Any => true,
                SigMatch::Exact(s) => ev.signature_id == *s,
                SigMatch::Prefix(p) => ev.signature_id.starts_with(p.as_str()),
            };
            if !sig_ok {
                continue;
            }
            if let Some((net, plen)) = r.src {
                if !cidr_contains(net, plen, ev.src) {
                    continue;
                }
            }
            if let Some((net, plen)) = r.dst {
                if !cidr_contains(net, plen, ev.dst) {
                    continue;
                }
            }
            if let Some(p) = r.port {
                if ev.sport != p && ev.dport != p {
                    continue;
                }
            }
            return Some(r.log);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Severity;

    fn ev(sig: &str, src: &str, dst: &str, dport: u16) -> Event {
        Event {
            ts: 0,
            event_id: 0,
            severity: Severity::High,
            category: "web_attack".into(),
            source_engine: "crs-lite".into(),
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            sport: 40000,
            dport,
            proto: 6,
            flow_id: None,
            community_id: None,
            http_method: None,
            http_uri: None,
            http_status: None,
            signature_id: sig.into(),
            signature_name: "test".into(),
            mitre_technique: None,
            host_id: String::new(),
            sensor_version: String::new(),
            rule_pack_version: String::new(),
        }
    }

    #[test]
    fn suppressions_match_exact_prefix_cidr_port_and_log() {
        let eng = SuppressionEngine::new(&[
            SuppressionConfig { signature_id: "920100".into(), src_cidr: Some("10.0.0.0/8".into()), log: false, ..Default::default() },
            SuppressionConfig { signature_id: "evasion.*".into(), port: Some(53), log: true, ..Default::default() },
        ]);
        assert_eq!(eng.matches(&ev("920100", "10.1.2.3", "192.0.2.1", 80)), Some(false));
        assert_eq!(eng.matches(&ev("920100", "8.8.8.8", "192.0.2.1", 80)), None);
        assert_eq!(eng.matches(&ev("evasion.tunnel", "1.2.3.4", "8.8.8.8", 53)), Some(true));
        assert_eq!(eng.matches(&ev("evasion.tunnel", "1.2.3.4", "8.8.8.8", 443)), None);
    }
}
