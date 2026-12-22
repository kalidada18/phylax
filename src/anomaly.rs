use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::config::AnomalyConfig;
use crate::dns::DnsEvent;
use crate::event::Severity;
use crate::http::HttpRequest;
use crate::packet::FlowKey;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnomalyHit {
    pub signature_id: &'static str, // "anomaly.web_scan" or "anomaly.flow"
    pub signature_name: String,
    pub severity: Severity,
}

// ponytail: fixed heuristics; tune from --learn data instead of making these config knobs.
const WINDOW: Duration = Duration::from_secs(60);
const MIN_REQUESTS: u32 = 120;
const MIN_DISTINCT_PATHS: usize = 80;
const MIN_ENTROPY_LEN: usize = 12;
const ENTROPY_THRESHOLD: f64 = 3.5;

const MIN_BASELINE_SAMPLES: u64 = 30;
const Z_THRESHOLD: f64 = 4.0;
const STD_FLOOR: f64 = 0.5;

const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

// ponytail: fixed DNS tunneling heuristic; tune from --learn/traffic.
const DNS_MIN_QNAME_LEN: usize = 40;
const DNS_ENTROPY_THRESHOLD: f64 = 3.5;
const DNS_MIN_LONG_HIGH_ENTROPY: u32 = 5;
const DNS_MIN_DISTINCT_LONG: usize = 10;

struct WebState {
    window_start: Instant,
    requests: u32,
    high_entropy: u32,
    distinct_paths: HashSet<u64>,
    n404_plus_403: u32,
    alerted: bool,
    last_seen: Instant,
}

impl WebState {
    fn new(now: Instant) -> Self {
        WebState {
            window_start: now,
            requests: 0,
            high_entropy: 0,
            distinct_paths: HashSet::new(),
            n404_plus_403: 0,
            alerted: false,
            last_seen: now,
        }
    }

    fn reset(&mut self, now: Instant) {
        self.window_start = now;
        self.requests = 0;
        self.high_entropy = 0;
        self.distinct_paths.clear();
        self.n404_plus_403 = 0;
        self.alerted = false;
    }
}

struct ConsecState {
    consecutive: u32,
    last_seen: Instant,
}

struct DnsState {
    window_start: Instant,
    queries: u32,
    long_high_entropy: u32,
    distinct_long: HashSet<u64>,
    alerted: bool,
    last_seen: Instant,
}

impl DnsState {
    fn new(now: Instant) -> Self {
        DnsState {
            window_start: now,
            queries: 0,
            long_high_entropy: 0,
            distinct_long: HashSet::new(),
            alerted: false,
            last_seen: now,
        }
    }
}

#[derive(Default)]
struct Welford {
    count: u64,
    mean: f64,
    m2: f64,
}

impl Welford {
    fn update(&mut self, x: f64) {
        self.count += 1;
        let delta = x - self.mean;
        self.mean += delta / self.count as f64;
        let delta2 = x - self.mean;
        self.m2 += delta * delta2;
    }
}

pub struct AnomalyEngine {
    enabled: bool,
    sample_every_n_flows: u64,
    max_entries: usize,
    warmup_hours: u64,
    alert_consecutive_windows: u32,
    web_scan_detector: bool,
    web: HashMap<IpAddr, WebState>,
    flow: HashMap<IpAddr, ConsecState>,
    dns: HashMap<IpAddr, DnsState>,
    baseline: Welford,
    calls: u64,
    started: Instant,
}

impl AnomalyEngine {
    pub fn new(cfg: &AnomalyConfig) -> Self {
        AnomalyEngine {
            enabled: cfg.enabled,
            sample_every_n_flows: cfg.sample_every_n_flows,
            max_entries: cfg.max_entries,
            warmup_hours: cfg.warmup_hours,
            alert_consecutive_windows: cfg.alert_consecutive_windows,
            web_scan_detector: cfg.web_scan_detector,
            web: HashMap::new(),
            flow: HashMap::new(),
            dns: HashMap::new(),
            baseline: Welford::default(),
            calls: 0,
            started: Instant::now(),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Per-request web scanning/fuzzing detector (60s rolling window per source IP).
    pub fn on_request(&mut self, src: IpAddr, req: &HttpRequest) -> Option<AnomalyHit> {
        if !self.enabled || !self.web_scan_detector {
            return None;
        }
        let now = Instant::now();
        let state = self.web_state_mut(src, now);
        if now.saturating_duration_since(state.window_start) >= WINDOW {
            state.reset(now);
        }
        state.last_seen = now;
        state.requests += 1;

        let target = format!("{}?{}", req.path, req.query);
        if target.len() >= MIN_ENTROPY_LEN
            && shannon_entropy(target.as_bytes()) > ENTROPY_THRESHOLD
        {
            state.high_entropy += 1;
        }
        let mut hasher = DefaultHasher::new();
        target.hash(&mut hasher);
        state.distinct_paths.insert(hasher.finish());

        if state.alerted {
            return None;
        }
        if state.requests >= MIN_REQUESTS
            && (state.distinct_paths.len() >= MIN_DISTINCT_PATHS
                || state.high_entropy * 2 >= state.requests
                || state.n404_plus_403 * 2 >= state.requests)
        {
            state.alerted = true;
            return Some(AnomalyHit {
                signature_id: "anomaly.web_scan",
                signature_name: format!(
                    "Possible web scanner: {} requests, {} distinct paths, {} 404/403 in {}s from {}",
                    state.requests,
                    state.distinct_paths.len(),
                    state.n404_plus_403,
                    WINDOW.as_secs(),
                    src
                ),
                severity: Severity::Medium,
            });
        }
        None
    }

    /// Optional response status feed for 404/403 ratios (only if main sniffs statuses; harmless if never called).
    pub fn on_response_status(&mut self, src: IpAddr, status: u16) {
        if !self.enabled || !self.web_scan_detector || (status != 404 && status != 403) {
            return;
        }
        let now = Instant::now();
        let state = self.web_state_mut(src, now);
        if now.saturating_duration_since(state.window_start) >= WINDOW {
            state.reset(now);
        }
        state.last_seen = now;
        state.n404_plus_403 += 1;
    }

    /// Sampled flow-level anomaly scoring. Called on flow expiry/eviction with aggregated stats.
    pub fn on_flow(
        &mut self,
        key: &FlowKey,
        bytes: u64,
        packets: u64,
        duration_ms: u128,
    ) -> Option<AnomalyHit> {
        let _ = (packets, duration_ms);
        if !self.enabled {
            return None;
        }
        self.calls += 1;
        let n = self.sample_every_n_flows.max(1);
        if (self.calls - 1) % n != 0 {
            return None;
        }

        let x = (bytes as f64 + 1.0).log2();
        let mut hit = None;
        if self.baseline.count >= MIN_BASELINE_SAMPLES {
            let mut std = (self.baseline.m2 / (self.baseline.count - 1) as f64).sqrt();
            if !(std > 0.01) {
                std = STD_FLOOR;
            }
            let z = (x - self.baseline.mean) / std;
            let now = Instant::now();
            let warm = self.warmup_complete();
            let threshold = self.alert_consecutive_windows;
            if z > Z_THRESHOLD {
                let state = self.flow_state_mut(key.src, now);
                state.consecutive = state.consecutive.saturating_add(1);
                state.last_seen = now;
                if warm && state.consecutive >= threshold {
                    state.consecutive = 0;
                    hit = Some(AnomalyHit {
                        signature_id: "anomaly.flow",
                        signature_name: format!(
                            "Flow size anomaly: {} bytes (z={:.1}) from {} -> {}",
                            bytes, z, key.src, key.dst
                        ),
                        severity: Severity::Medium,
                    });
                }
            } else if let Some(state) = self.flow.get_mut(&key.src) {
                state.consecutive = 0;
                state.last_seen = now;
            }
        }
        // Update after scoring so outliers are gradually absorbed into the baseline.
        self.baseline.update(x);
        hit
    }

    /// Per-source DNS tunneling heuristic (60s window): long high-entropy qnames or many distinct long subdomains.
    pub fn on_dns(&mut self, src: IpAddr, ev: &DnsEvent) -> Option<AnomalyHit> {
        if !self.enabled || ev.is_response {
            return None;
        }
        let now = Instant::now();
        let state = self.dns_state_mut(src, now);
        if now.saturating_duration_since(state.window_start) >= WINDOW {
            *state = DnsState::new(now);
        }
        state.last_seen = now;
        state.queries += 1;
        if ev.qname.len() >= DNS_MIN_QNAME_LEN
            && shannon_entropy(ev.qname.as_bytes()) >= DNS_ENTROPY_THRESHOLD
        {
            state.long_high_entropy += 1;
            let mut hasher = DefaultHasher::new();
            ev.qname.hash(&mut hasher);
            state.distinct_long.insert(hasher.finish());
        }
        if state.alerted {
            return None;
        }
        if state.long_high_entropy >= DNS_MIN_LONG_HIGH_ENTROPY
            || state.distinct_long.len() >= DNS_MIN_DISTINCT_LONG
        {
            state.alerted = true;
            return Some(AnomalyHit {
                signature_id: "anomaly.dns_tunnel",
                signature_name: format!(
                    "Possible DNS tunneling: {} queries, {} long/high-entropy, {} distinct in {}s from {}",
                    state.queries,
                    state.long_high_entropy,
                    state.distinct_long.len(),
                    WINDOW.as_secs(),
                    src
                ),
                severity: Severity::Medium,
            });
        }
        None
    }

    /// Drop idle state (call periodically).
    pub fn evict_idle(&mut self) {
        let now = Instant::now();
        self.web
            .retain(|_, s| now.saturating_duration_since(s.last_seen) < IDLE_TIMEOUT);
        self.flow
            .retain(|_, s| now.saturating_duration_since(s.last_seen) < IDLE_TIMEOUT);
        self.dns
            .retain(|_, s| now.saturating_duration_since(s.last_seen) < IDLE_TIMEOUT);
    }

    /// True once global warm-up elapsed (or warmup_hours == 0).
    pub fn warmup_complete(&self) -> bool {
        self.warmup_hours == 0
            || self.started.elapsed()
                >= Duration::from_secs(self.warmup_hours.saturating_mul(3600))
    }

    // ponytail: O(n) evict-oldest at cap; heap/LRU if this shows up in a profile.
    fn web_state_mut(&mut self, src: IpAddr, now: Instant) -> &mut WebState {
        let cap = self.max_entries.max(1);
        if !self.web.contains_key(&src) && self.web.len() >= cap {
            if let Some(oldest) = self
                .web
                .iter()
                .min_by_key(|(_, s)| s.last_seen)
                .map(|(k, _)| *k)
            {
                self.web.remove(&oldest);
            }
        }
        self.web.entry(src).or_insert_with(|| WebState::new(now))
    }

    fn flow_state_mut(&mut self, src: IpAddr, now: Instant) -> &mut ConsecState {
        let cap = self.max_entries.max(1);
        if !self.flow.contains_key(&src) && self.flow.len() >= cap {
            if let Some(oldest) = self
                .flow
                .iter()
                .min_by_key(|(_, s)| s.last_seen)
                .map(|(k, _)| *k)
            {
                self.flow.remove(&oldest);
            }
        }
        self.flow
            .entry(src)
            .or_insert_with(|| ConsecState { consecutive: 0, last_seen: now })
    }

    // ponytail: O(n) evict-oldest at cap; heap/LRU if this shows up in a profile.
    fn dns_state_mut(&mut self, src: IpAddr, now: Instant) -> &mut DnsState {
        let cap = self.max_entries.max(1);
        if !self.dns.contains_key(&src) && self.dns.len() >= cap {
            if let Some(oldest) = self
                .dns
                .iter()
                .min_by_key(|(_, s)| s.last_seen)
                .map(|(k, _)| *k)
            {
                self.dns.remove(&oldest);
            }
        }
        self.dns
            .entry(src)
            .or_insert_with(|| DnsState::new(now))
    }
}

/// Shannon entropy in bits/byte using byte frequencies.
fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(path: &str, query: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".to_string(),
            uri: if query.is_empty() {
                path.to_string()
            } else {
                format!("{}?{}", path, query)
            },
            path: path.to_string(),
            query: query.to_string(),
            version: "HTTP/1.1".to_string(),
            headers: vec![("Host".to_string(), "example.com".to_string())],
            body: Vec::new(),
            body_truncated: false,
        }
    }

    fn flow_key(src: &str, dst: &str) -> FlowKey {
        FlowKey {
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            sport: 12345,
            dport: 80,
            proto: 6,
        }
    }

    #[test]
    fn disabled_engine_returns_none() {
        let mut cfg = AnomalyConfig::default();
        cfg.enabled = false;
        let mut eng = AnomalyEngine::new(&cfg);
        assert!(!eng.enabled());
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        for i in 0..200u64 {
            let path = format!("/scan/{:016x}", i.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            assert!(eng.on_request(src, &req(&path, "")).is_none());
        }
        let key = flow_key("10.0.0.1", "10.0.0.2");
        assert!(eng.on_flow(&key, 1_000_000, 100, 2000).is_none());
    }

    #[test]
    fn benign_requests_do_not_trigger() {
        let cfg = AnomalyConfig::default();
        let mut eng = AnomalyEngine::new(&cfg);
        let src: IpAddr = "10.0.0.5".parse().unwrap();
        for _ in 0..5 {
            assert!(eng.on_request(src, &req("/index.html", "a=1")).is_none());
        }
    }

    #[test]
    fn scan_triggers_once_per_window() {
        let cfg = AnomalyConfig::default();
        let mut eng = AnomalyEngine::new(&cfg);
        let src: IpAddr = "10.0.0.9".parse().unwrap();
        let mut hits = 0;
        for i in 0..130u64 {
            let path = format!("/scan/{:016x}", i.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            if let Some(hit) = eng.on_request(src, &req(&path, "")) {
                assert_eq!(hit.signature_id, "anomaly.web_scan");
                assert_eq!(hit.severity, Severity::Medium);
                assert!(hit.signature_name.starts_with("Possible web scanner:"));
                hits += 1;
            }
        }
        assert_eq!(hits, 1);
    }

    #[test]
    fn entropy_helper_sanity() {
        assert!(shannon_entropy(b"aaaaaaaaaaaa") < 0.01);
        assert!(shannon_entropy(b"a1b2c3d4e5f6g7h8") > 3.5);
        assert_eq!(shannon_entropy(b""), 0.0);
    }

    #[test]
    fn flow_anomaly_alerts_on_consecutive_outliers() {
        let mut cfg = AnomalyConfig::default();
        cfg.warmup_hours = 0;
        cfg.sample_every_n_flows = 1;
        cfg.alert_consecutive_windows = 3;
        let mut eng = AnomalyEngine::new(&cfg);
        assert!(eng.warmup_complete());
        let key = flow_key("10.0.0.1", "10.0.0.2");
        for _ in 0..40 {
            assert!(eng.on_flow(&key, 1000, 10, 1000).is_none());
        }
        assert!(eng.on_flow(&key, 1_000_000, 100, 2000).is_none());
        assert!(eng.on_flow(&key, 1_000_000, 100, 2000).is_none());
        let hit = eng
            .on_flow(&key, 1_000_000, 100, 2000)
            .expect("hit on 3rd consecutive outlier");
        assert_eq!(hit.signature_id, "anomaly.flow");
        assert_eq!(hit.severity, Severity::Medium);
        assert!(hit.signature_name.starts_with("Flow size anomaly: 1000000 bytes (z="));
        assert!(eng.on_flow(&key, 1000, 10, 1000).is_none());
    }

    #[test]
    fn sampling_considers_only_every_nth_call() {
        let mut cfg = AnomalyConfig::default();
        cfg.warmup_hours = 0;
        cfg.sample_every_n_flows = 2;
        cfg.alert_consecutive_windows = 1;
        let mut eng = AnomalyEngine::new(&cfg);
        let key = flow_key("10.0.0.1", "10.0.0.2");
        // 60 calls => 30 sampled samples (calls 1, 3, ..., 59).
        for _ in 0..60 {
            assert!(eng.on_flow(&key, 1000, 10, 1000).is_none());
        }
        // 61st call is sampled -> outlier triggers immediately (threshold 1).
        let hit = eng
            .on_flow(&key, 1_000_000, 100, 2000)
            .expect("61st call is sampled");
        assert_eq!(hit.signature_id, "anomaly.flow");
        // 62nd call is skipped, so even an outlier returns None.
        assert!(eng.on_flow(&key, 1_000_000, 100, 2000).is_none());
    }

    fn dns_query(qname: &str) -> DnsEvent {
        DnsEvent {
            qname: qname.to_string(),
            qtype: 1,
            qclass: 1,
            txid: 0,
            is_response: false,
            rcode: 0,
        }
    }

    fn long_qname(i: usize) -> String {
        let hex = b"0123456789abcdef";
        let label: String = (0..40).map(|j| hex[(j + i * 7) % 16] as char).collect();
        format!("{}.tunnel.example", label)
    }

    #[test]
    fn dns_disabled_returns_none() {
        let mut cfg = AnomalyConfig::default();
        cfg.enabled = false;
        let mut eng = AnomalyEngine::new(&cfg);
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        for i in 0..20 {
            assert!(eng.on_dns(src, &dns_query(&long_qname(i))).is_none());
        }
    }

    #[test]
    fn dns_benign_queries_do_not_trigger() {
        let cfg = AnomalyConfig::default();
        let mut eng = AnomalyEngine::new(&cfg);
        let src: IpAddr = "10.0.0.5".parse().unwrap();
        for _ in 0..3 {
            assert!(eng.on_dns(src, &dns_query("www.example.com")).is_none());
        }
        // Responses are ignored.
        for i in 0..20 {
            let mut ev = dns_query(&long_qname(i));
            ev.is_response = true;
            assert!(eng.on_dns(src, &ev).is_none());
        }
        eng.evict_idle();
    }

    #[test]
    fn dns_tunnel_triggers_once_per_window() {
        let cfg = AnomalyConfig::default();
        let mut eng = AnomalyEngine::new(&cfg);
        let src: IpAddr = "10.0.0.9".parse().unwrap();
        let mut hits = 0;
        for i in 0..8 {
            if let Some(hit) = eng.on_dns(src, &dns_query(&long_qname(i))) {
                assert_eq!(hit.signature_id, "anomaly.dns_tunnel");
                assert_eq!(hit.severity, Severity::Medium);
                assert!(hit.signature_name.starts_with("Possible DNS tunneling:"));
                assert!(hit.signature_name.contains("5 long/high-entropy"));
                hits += 1;
            }
        }
        assert_eq!(hits, 1);
    }
}
