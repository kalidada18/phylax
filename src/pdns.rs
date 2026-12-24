//! Passive DNS cache and DNS-based C2 / domain-generation analytics.
//!
//! Built entirely from DNS traffic Phylax already sees (port 53 UDP payloads).
//! All state is bounded with explicit caps and oldest-first eviction; TTLs are
//! clamped so cache entries expire on a predictable schedule.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::config::PdnsConfig;
use crate::dns::DnsMessage;
use crate::event::Severity;

pub const SIG_DNS_NXDOMAIN: &str = "behavior.dns_nxdomain";
pub const SIG_DNS_FAST_FLUX: &str = "behavior.dns_fast_flux";
pub const SIG_DNS_NO_LOOKUP: &str = "behavior.dns_no_lookup";

#[derive(Clone, Debug)]
pub struct PdnsSignal {
    pub client: IpAddr,
    pub signature_id: &'static str,
    pub signature_name: String,
    pub severity: Severity,
    pub mitre: &'static str,
    pub risk_weight: f64,
}

/// True for addresses that are internal/local/reserved (never treated as remote C2 IPs).
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking 198.18.0.0/15
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let mapped4 = if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0
                && seg[4] == 0 && seg[5] == 0xffff
            {
                Some(IpAddr::V4(std::net::Ipv4Addr::from(v6.octets()[12..16].try_into().unwrap_or([0; 4]))))
            } else {
                None
            };
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || mapped4.map(is_non_public_ip).unwrap_or(false)
        }
    }
}

struct IpNames {
    names: Vec<(String, Instant)>,
    last_seen: Instant,
}

struct ClientStats {
    window_start: Instant,
    last_seen: Instant,
    total: u64,
    nx: u64,
    alerted: bool,
}

struct DomainIps {
    window_start: Instant,
    last_seen: Instant,
    ips: HashSet<IpAddr>,
    alerted: bool,
}

pub struct PassiveDns {
    cfg: PdnsConfig,
    ip_names: HashMap<IpAddr, IpNames>,
    clients: HashMap<IpAddr, ClientStats>,
    domain_ips: HashMap<String, DomainIps>,
    reported_pairs: HashSet<(IpAddr, IpAddr)>,
    reported_order: VecDeque<(IpAddr, IpAddr)>,
}

impl PassiveDns {
    pub fn new(cfg: &PdnsConfig) -> Self {
        Self {
            cfg: cfg.clone(),
            ip_names: HashMap::new(),
            clients: HashMap::new(),
            domain_ips: HashMap::new(),
            reported_pairs: HashSet::new(),
            reported_order: VecDeque::new(),
        }
    }

    pub fn tracked_ips(&self) -> usize {
        self.ip_names.len()
    }

    pub fn tracked_clients(&self) -> usize {
        self.clients.len()
    }

    /// Unexpired domain names resolving to `ip` (used for flow enrichment).
    pub fn names_for_ip(&self, ip: IpAddr) -> Vec<String> {
        let now = Instant::now();
        match self.ip_names.get(&ip) {
            Some(e) => e
                .names
                .iter()
                .filter(|(_, exp)| *exp > now)
                .map(|(n, _)| n.clone())
                .collect(),
            None => Vec::new(),
        }
    }

    fn cache_answer(&mut self, ip: IpAddr, domain: &str, ttl: u32, now: Instant) {
        let min_ttl = self.cfg.min_ttl_s;
        let max_ttl = self.cfg.max_ttl_s.max(min_ttl);
        let ttl_s = (ttl as u64).clamp(min_ttl, max_ttl);
        let expires = now + Duration::from_secs(ttl_s);
        let max_names = self.cfg.max_names_per_ip.max(1);

        let max_entries = self.cfg.max_entries.max(1);
        if !self.ip_names.contains_key(&ip) && self.ip_names.len() >= max_entries {
            let oldest = self
                .ip_names
                .iter()
                .min_by_key(|(_, e)| e.last_seen)
                .map(|(k, _)| *k);
            if let Some(oldest) = oldest {
                self.ip_names.remove(&oldest);
            }
        }
        let entry = self.ip_names.entry(ip).or_insert_with(|| IpNames {
            names: Vec::new(),
            last_seen: now,
        });
        entry.last_seen = now;
        entry.names.retain(|(_, exp)| *exp > now);
        if let Some(slot) = entry.names.iter_mut().find(|(n, _)| n == domain) {
            slot.1 = expires;
        } else if entry.names.len() < max_names {
            entry.names.push((domain.to_string(), expires));
        }
    }

    fn evict_client_oldest(&mut self) {
        let cap = self.cfg.max_clients.max(1);
        if self.clients.len() >= cap {
            let oldest = self
                .clients
                .iter()
                .min_by_key(|(_, c)| c.last_seen)
                .map(|(k, _)| *k);
            if let Some(oldest) = oldest {
                self.clients.remove(&oldest);
            }
        }
    }

    fn evict_domain_oldest(&mut self) {
        let cap = self.cfg.max_domains.max(1);
        if self.domain_ips.len() >= cap {
            let oldest = self
                .domain_ips
                .iter()
                .min_by_key(|(_, d)| d.last_seen)
                .map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                self.domain_ips.remove(&oldest);
            }
        }
    }

    /// Process a parsed DNS message from the perspective of `client`
    /// (the query sender for queries, the resolver's peer for responses).
    pub fn observe(&mut self, client: IpAddr, msg: &DnsMessage) -> Vec<PdnsSignal> {
        self.observe_at(client, msg, Instant::now())
    }

    fn observe_at(&mut self, client: IpAddr, msg: &DnsMessage, now: Instant) -> Vec<PdnsSignal> {
        if !self.cfg.enabled {
            return Vec::new();
        }
        let mut out = Vec::new();

        if msg.is_response {
            let mut public_ips: Vec<IpAddr> = Vec::new();
            for a in &msg.answers {
                if let Some(ip) = a.ip {
                    self.cache_answer(ip, &a.name, a.ttl, now);
                    if !is_non_public_ip(ip) {
                        public_ips.push(ip);
                    }
                }
            }

            if (msg.qtype == 1 || msg.qtype == 28) && !msg.qname.ends_with(".arpa") {
                let win = Duration::from_secs(self.cfg.nxdomain_window_s.max(1));
                let min_q = self.cfg.nxdomain_min_queries;
                let ratio_gate = self.cfg.nxdomain_ratio;

                if !self.clients.contains_key(&client) {
                    self.evict_client_oldest();
                    self.clients.insert(client, ClientStats {
                        window_start: now,
                        last_seen: now,
                        total: 0,
                        nx: 0,
                        alerted: false,
                    });
                }
                if let Some(st) = self.clients.get_mut(&client) {
                    if now.duration_since(st.window_start) >= win {
                        st.window_start = now;
                        st.total = 0;
                        st.nx = 0;
                        st.alerted = false;
                    }
                    st.last_seen = now;
                    st.total = st.total.saturating_add(1);
                    if msg.rcode == 3 {
                        st.nx = st.nx.saturating_add(1);
                    }
                    let fire = !st.alerted
                        && st.total >= min_q
                        && (st.nx as f64 / st.total as f64) >= ratio_gate;
                    if fire {
                        st.alerted = true;
                    }
                    if fire {
                        out.push(PdnsSignal {
                            client,
                            signature_id: SIG_DNS_NXDOMAIN,
                            signature_name: format!(
                                "High NXDOMAIN ratio from {}: {}/{} queries failed ({:.0}%) in window (possible DGA)",
                                client,
                                st.nx,
                                st.total,
                                100.0 * st.nx as f64 / st.total.max(1) as f64
                            ),
                            severity: Severity::Medium,
                            mitre: "T1568",
                            risk_weight: 15.0,
                        });
                    }
                }

                if !public_ips.is_empty() {
                    let fwin = Duration::from_secs(self.cfg.fast_flux_window_s.max(1));
                    let fmin = self.cfg.fast_flux_min_ips;
                    if !self.domain_ips.contains_key(&msg.qname) {
                        self.evict_domain_oldest();
                        self.domain_ips.insert(msg.qname.clone(), DomainIps {
                            window_start: now,
                            last_seen: now,
                            ips: HashSet::new(),
                            alerted: false,
                        });
                    }
                    if let Some(d) = self.domain_ips.get_mut(&msg.qname) {
                        if now.duration_since(d.window_start) >= fwin {
                            d.window_start = now;
                            d.ips.clear();
                            d.alerted = false;
                        }
                        d.last_seen = now;
                        for ip in public_ips {
                            if d.ips.len() < 256 {
                                d.ips.insert(ip);
                            }
                        }
                        if !d.alerted && d.ips.len() >= fmin {
                            d.alerted = true;
                            out.push(PdnsSignal {
                                client,
                                signature_id: SIG_DNS_FAST_FLUX,
                                signature_name: format!(
                                    "Fast-flux DNS for {}: {} distinct public IPs in {}s",
                                    msg.qname,
                                    d.ips.len(),
                                    self.cfg.fast_flux_window_s
                                ),
                                severity: Severity::Medium,
                                mitre: "T1071",
                                risk_weight: 15.0,
                            });
                        }
                    }
                }
            }
        }
        out
    }

    /// Flow-start hook: optional "connected to public IP never seen in DNS" signal.
    pub fn on_flow(&mut self, src: IpAddr, dst: IpAddr, dport: u16, tcp_initiator: bool) -> Vec<PdnsSignal> {
        self.on_flow_at(src, dst, dport, tcp_initiator, Instant::now())
    }

    fn on_flow_at(
        &mut self,
        src: IpAddr,
        dst: IpAddr,
        dport: u16,
        tcp_initiator: bool,
        now: Instant,
    ) -> Vec<PdnsSignal> {
        if !self.cfg.enabled || !self.cfg.no_dns_lookup || !tcp_initiator || dport == 53 {
            return Vec::new();
        }
        if is_non_public_ip(dst) || is_non_public_ip(src) {
            return Vec::new();
        }
        if self
            .ip_names
            .get(&dst)
            .map(|e| e.names.iter().any(|(_, exp)| *exp > now))
            .unwrap_or(false)
        {
            return Vec::new();
        }
        let pair = (src, dst);
        if self.reported_pairs.contains(&pair) {
            return Vec::new();
        }
        let max_pairs = self.cfg.max_reported_pairs.max(1);
        while self.reported_pairs.len() >= max_pairs {
            match self.reported_order.pop_front() {
                Some(old) => {
                    self.reported_pairs.remove(&old);
                }
                None => break,
            }
        }
        self.reported_pairs.insert(pair);
        self.reported_order.push_back(pair);

        vec![PdnsSignal {
            client: src,
            signature_id: SIG_DNS_NO_LOOKUP,
            signature_name: format!(
                "{} connected to {}:{} without a prior DNS resolution for that IP",
                src, dst, dport
            ),
            severity: Severity::Medium,
            mitre: "T1071",
            risk_weight: 10.0,
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::DnsAnswer;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn resp(qname: &str, qtype: u16, rcode: u8, ips: &[&str]) -> DnsMessage {
        DnsMessage {
            qname: qname.to_string(),
            qtype,
            txid: 1,
            is_response: true,
            rcode,
            answers: ips
                .iter()
                .map(|s| {
                    let addr = ip(s);
                    DnsAnswer {
                        name: qname.to_string(),
                        rtype: if addr.is_ipv4() { 1 } else { 28 },
                        ttl: 60,
                        cname: None,
                        ip: Some(addr),
                    }
                })
                .collect(),
        }
    }

    fn q() -> PdnsConfig {
        PdnsConfig {
            nxdomain_min_queries: 10,
            nxdomain_ratio: 0.5,
            fast_flux_min_ips: 4,
            ..Default::default()
        }
    }

    #[test]
    fn caches_and_expires_names_by_ttl() {
        let mut cfg = q();
        cfg.min_ttl_s = 1;
        cfg.max_ttl_s = 3600;
        let mut p = PassiveDns::new(&cfg);
        let mut m = resp("example.com", 1, 0, &["93.184.216.34"]);
        m.answers[0].ttl = 1;
        assert!(p.observe(ip("10.0.0.5"), &m).is_empty());
        assert_eq!(p.names_for_ip(ip("93.184.216.34")), vec!["example.com"]);

        // Force expiry via a short max_ttl and observe_at
        cfg.min_ttl_s = 0;
        cfg.max_ttl_s = 1;
        p = PassiveDns::new(&cfg);
        let t0 = Instant::now();
        p.observe_at(ip("10.0.0.5"), &m, t0);
        assert_eq!(p.names_for_ip(ip("93.184.216.34")).len(), 1);
        std::thread::sleep(Duration::from_millis(1100));
        assert!(p.names_for_ip(ip("93.184.216.34")).is_empty());
    }

    #[test]
    fn nxdomain_burst_fires_once_per_window_and_resets() {
        let mut p = PassiveDns::new(&q());
        let client = ip("10.0.0.10");
        let mut hits = 0;
        let t0 = Instant::now();
        for i in 0..12u64 {
            let m = if i % 4 == 3 {
                resp("google.com", 1, 0, &["8.8.8.8"])
            } else {
                resp(&format!("nonexistent{}.example.org", i), 1, 3, &[])
            };
            let out = p.observe_at(client, &m, t0);
            if out.iter().any(|s| s.signature_id == SIG_DNS_NXDOMAIN) {
                hits += 1;
            }
        }
        // 9 NXDOMAIN out of 12 (75% >= 50%, crosses at query 10)
        assert_eq!(hits, 1);

        // Same window: more NXDOMAINs must NOT fire again
        let more = p.observe_at(client, &resp("abc.example.org", 1, 3, &[]), t0);
        assert!(more.iter().all(|s| s.signature_id != SIG_DNS_NXDOMAIN));

        // Next window (using a fresh timestamp beyond window_s): must fire again
        let later = t0 + Duration::from_secs(p.cfg.nxdomain_window_s + 1);
        let mut second = 0;
        for i in 0..10 {
            let out = p.observe_at(client, &resp(&format!("rand{}.bad", i), 1, 3, &[]), later);
            second += out.iter().filter(|s| s.signature_id == SIG_DNS_NXDOMAIN).count();
        }
        assert_eq!(second, 1);
    }

    #[test]
    fn low_nxdomain_ratio_does_not_fire() {
        let mut p = PassiveDns::new(&q());
        let client = ip("10.0.0.10");
        let mut fired = 0;
        for i in 0..20 {
            let m = if i % 5 == 0 {
                resp("missing.example.org", 1, 3, &[])
            } else {
                resp("example.com", 1, 0, &["1.2.3.4"])
            };
            fired += p.observe(client, &m).len();
        }
        assert_eq!(fired, 0);
    }

    #[test]
    fn fast_flux_counts_public_ips_and_ignores_private_round_robin() {
        let mut p = PassiveDns::new(&q());
        let client = ip("10.0.0.10");
        let ips = ["8.1.1.1", "8.1.1.2", "8.1.1.3", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"];
        // 3 public + 4 private: private must not push count to fast_flux_min_ips (4)
        let out1 = p.observe(client, &resp("flux.example.com", 1, 0, &ips));
        assert!(out1.iter().all(|s| s.signature_id != SIG_DNS_FAST_FLUX));

        let out2 = p.observe(client, &resp("flux.example.com", 1, 0, &["8.1.1.4", "8.1.1.5"]));
        assert_eq!(out2.iter().filter(|s| s.signature_id == SIG_DNS_FAST_FLUX).count(), 1);
        // Once per window
        let out3 = p.observe(client, &resp("flux.example.com", 1, 0, &["8.1.1.9"]));
        assert!(out3.is_empty());
    }

    #[test]
    fn no_dns_lookup_is_opt_in_skips_private_and_rate_limits() {
        let mut cfg = q();
        assert!(!cfg.no_dns_lookup);
        cfg.no_dns_lookup = true;
        let mut p = PassiveDns::new(&cfg);
        let src = ip("10.0.0.50");
        let dst = ip("45.67.89.10");
        assert_eq!(p.on_flow(src, dst, 443, true).len(), 1);
        // Repeat to same pair suppressed
        assert!(p.on_flow(src, dst, 443, true).is_empty());
        // Private IP and UDP (non-initiator) never fire
        assert!(p.on_flow(src, ip("192.168.1.20"), 445, true).is_empty());
        assert!(p.on_flow(src, ip("45.67.89.11"), 53, false).is_empty());
        // After DNS resolution cached, lookup succeeds -> no signal
        p.observe(src, &resp("resolved.example.com", 1, 0, &["45.67.89.12"]));
        assert!(p.on_flow(src, ip("45.67.89.12"), 443, true).is_empty());
    }

    #[test]
    fn caps_bound_state() {
        let mut cfg = q();
        cfg.max_clients = 3;
        cfg.max_entries = 4;
        cfg.max_domains = 2;
        let mut p = PassiveDns::new(&cfg);
        for i in 0..10u8 {
            let c = ip(&format!("10.0.0.{}", i + 1));
            p.observe(c, &resp(&format!("d{}.example", i), 1, 3, &[]));
            let ip_str = format!("8.8.{}.{}", i, i);
            p.observe(c, &resp(&format!("d{}.example", i), 1, 0, &[ip_str.as_str()]));
        }
        assert!(p.tracked_clients() <= 3);
        assert!(p.tracked_ips() <= 4);
        assert!(p.domain_ips.len() <= 2);
    }
}
