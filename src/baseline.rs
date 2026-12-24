//! Robust hour-of-week traffic baselines (median + MAD over a bounded 32-sample
//! reservoir per bucket) and /24 or /64 peer-group comparison.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::config::BehaviorConfig;
use crate::event::Severity;

const HOURS_IN_WEEK: usize = 168;
const RESERVOIR_CAP: usize = 32;
const MAX_HOSTS: usize = 4096;
const MAX_PEERS: usize = 4096;

pub fn hour_of_week(ts_ms: u64) -> usize {
    let secs = ts_ms / 1000;
    let days = secs / 86_400;
    let weekday_mon0 = (days + 3) % 7;
    (weekday_mon0 * 24 + (secs % 86_400) / 3600) as usize
}

pub fn median(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut v = values.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        0.5 * (v[n / 2 - 1] + v[n / 2])
    }
}

pub fn median_and_mad(values: &[f64]) -> (f64, f64) {
    let m = median(values);
    let devs: Vec<f64> = values.iter().map(|x| (x - m).abs()).collect();
    (m, median(&devs))
}

pub fn is_mad_outlier(value: f64, samples: &[f64], min_samples: u64, k: f64) -> bool {
    if (samples.len() as u64) < min_samples || min_samples == 0 {
        return false;
    }
    let (m, mad) = median_and_mad(samples);
    let threshold = if mad > 1e-9 {
        m + k * 1.4826 * mad
    } else {
        m * 2.0 + 1.0
    };
    value > threshold && value > m
}

struct Bucket {
    samples: Vec<f64>,
    pos: usize,
}

impl Bucket {
    fn new() -> Self {
        Self { samples: Vec::with_capacity(RESERVOIR_CAP), pos: 0 }
    }

    fn push(&mut self, v: f64) {
        if self.samples.len() < RESERVOIR_CAP {
            self.samples.push(v);
        } else {
            self.samples[self.pos % RESERVOIR_CAP] = v;
        }
        self.pos = self.pos.wrapping_add(1);
    }
}

struct HostBaseline {
    buckets: Vec<Bucket>,
    last_seen_ms: u64,
}

impl HostBaseline {
    fn new(now_ms: u64) -> Self {
        Self {
            buckets: (0..HOURS_IN_WEEK).map(|_| Bucket::new()).collect(),
            last_seen_ms: now_ms,
        }
    }
}

struct PeerBucket {
    bucket: Bucket,
    last_seen_ms: u64,
}

#[derive(Hash, PartialEq, Eq, Clone, Copy, Debug)]
pub struct PeerKey {
    pub prefix: u64,
    pub is_v6: bool,
    pub dport: u16,
}

pub fn peer_key_for(src: IpAddr, dport: u16) -> PeerKey {
    match src {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            PeerKey { prefix: ((o[0] as u64) << 16) | ((o[1] as u64) << 8) | o[2] as u64, is_v6: false, dport }
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            PeerKey {
                prefix: ((seg[0] as u64) << 48) | ((seg[1] as u64) << 32) | ((seg[2] as u64) << 16) | seg[3] as u64,
                is_v6: true,
                dport,
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct BaselineHit {
    pub signature_id: &'static str,
    pub signature_name: String,
    pub severity: Severity,
    pub entity: IpAddr,
}

pub struct RobustBaseline {
    hosts: HashMap<IpAddr, HostBaseline>,
    peers: HashMap<PeerKey, PeerBucket>,
}

impl Default for RobustBaseline {
    fn default() -> Self {
        Self::new()
    }
}

impl RobustBaseline {
    pub fn new() -> Self {
        Self { hosts: HashMap::new(), peers: HashMap::new() }
    }

    /// Observes flow bytes initiated by `client` toward `dport` at `ts_ms`.
    /// Host hour-of-week deviation emits `behavior.baseline_spike`; when enabled,
    /// peer-group deviation emits `behavior.peer_outlier`.
    pub fn observe(&mut self, client: IpAddr, dport: u16, bytes: u64, ts_ms: u64, cfg: &BehaviorConfig) -> Vec<BaselineHit> {
        let mut hits = Vec::new();
        if bytes == 0 {
            return hits;
        }
        let val = bytes as f64;
        let how = hour_of_week(ts_ms);

        if !self.hosts.contains_key(&client) && self.hosts.len() >= MAX_HOSTS {
            if let Some(oldest) = self.hosts.iter().min_by_key(|(_, h)| h.last_seen_ms).map(|(k, _)| *k) {
                self.hosts.remove(&oldest);
            }
        }
        let host = self.hosts.entry(client).or_insert_with(|| HostBaseline::new(ts_ms));
        host.last_seen_ms = ts_ms;
        let bucket = &mut host.buckets[how];
        if is_mad_outlier(val, &bucket.samples, cfg.robust_baseline_min_samples, cfg.robust_baseline_k) {
            let (m, mad) = median_and_mad(&bucket.samples);
            hits.push(BaselineHit {
                signature_id: "behavior.baseline_spike",
                signature_name: format!(
                    "Flow volume {:.0}B deviates from {} hour-of-week baseline (median {:.0}B, MAD {:.1}, bucket {})",
                    val, client, m, mad, how
                ),
                severity: if val > m * 5.0 { Severity::High } else { Severity::Medium },
                entity: client,
            });
        }
        host.buckets[how].push(val);

        if cfg.peer_rarity_enabled {
            let pk = peer_key_for(client, dport);
            let is_outlier = self.peers.get(&pk).map(|pb| {
                is_mad_outlier(val, &pb.bucket.samples, cfg.robust_baseline_min_samples, cfg.robust_baseline_k)
            }).unwrap_or(false);
            if is_outlier {
                hits.push(BaselineHit {
                    signature_id: "behavior.peer_outlier",
                    signature_name: format!("Flow volume {:.0}B is an outlier among /24 (or /64) peers on port {}", val, dport),
                    severity: Severity::Medium,
                    entity: client,
                });
            }
            if !self.peers.contains_key(&pk) && self.peers.len() >= MAX_PEERS {
                if let Some(oldest) = self.peers.iter().min_by_key(|(_, p)| p.last_seen_ms).map(|(k, _)| *k) {
                    self.peers.remove(&oldest);
                }
            }
            let pb = self.peers.entry(pk).or_insert_with(|| PeerBucket { bucket: Bucket::new(), last_seen_ms: ts_ms });
            pb.last_seen_ms = ts_ms;
            pb.bucket.push(val);
        }

        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hour_of_week_covers_168_buckets() {
        assert_eq!(hour_of_week(0), 3 * 24); // Thursday 1970-01-01 00:00 UTC
        assert_eq!(hour_of_week(7 * 86_400_000), 3 * 24);
        assert_eq!(hour_of_week(86_400_000), 4 * 24);
    }

    #[test]
    fn median_mad_ignores_single_spikes_and_flags_outlier_after_warmup() {
        let base: Vec<f64> = vec![100.0, 110.0, 90.0, 105.0, 95.0];
        assert!(!is_mad_outlier(300.0, &base, 16, 4.0));
        let mut trained = Vec::new();
        for i in 0..20 {
            trained.push(10_000.0 + (i % 5) as f64 * 100.0);
        }
        // median 10200, MAD 100 -> threshold = 10200 + 4*1.4826*100 = 10793.04
        assert!(!is_mad_outlier(10_500.0, &trained, 16, 4.0));
        assert!(is_mad_outlier(11_000.0, &trained, 16, 4.0));
        assert!(is_mad_outlier(500_000.0, &trained, 16, 4.0));
        let (m, mad) = median_and_mad(&[1.0, 2.0, 3.0, 4.0, 1000.0]);
        assert_eq!(m, 3.0);
        assert!(mad <= 1.5);
    }

    #[test]
    fn robust_baseline_warms_up_per_bucket_and_peer_model_opt_in() {
        let mut rb = RobustBaseline::new();
        let mut cfg = BehaviorConfig { robust_baseline_min_samples: 4, robust_baseline_k: 4.0, peer_rarity_enabled: false, ..Default::default() };
        let ip: IpAddr = "10.0.0.5".parse().unwrap();
        let t0: u64 = 100 * 3_600_000;
        let mut fired = 0;
        let week_ms: u64 = 7 * 86_400_000;
        for i in 0..8u64 {
            fired += rb.observe(ip, 443, 1_000_000 + (i % 2) * 50_000, t0 + i * week_ms, &cfg).len();
        }
        assert_eq!(fired, 0, "warmup period must not alert");
        let spike = rb.observe(ip, 443, 50_000_000, t0 + 8 * week_ms, &cfg);
        assert_eq!(spike.len(), 1);
        assert_eq!(spike[0].signature_id, "behavior.baseline_spike");

        cfg.peer_rarity_enabled = true;
        let p0: IpAddr = "10.0.1.10".parse().unwrap();
        for i in 0..6u64 {
            rb.observe(p0, 8443, 10_000, t0 + i * 1000, &cfg);
        }
        let p1: IpAddr = "10.0.1.20".parse().unwrap();
        let phits = rb.observe(p1, 8443, 5_000_000, t0 + 7000, &cfg);
        assert!(phits.iter().any(|h| h.signature_id == "behavior.peer_outlier"), "got {:?}", phits);
    }
}
