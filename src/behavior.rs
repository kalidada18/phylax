//! Behavioral NDR layer.
//!
//! The signature engines (CRS, Sigma, IOC, YARA) answer "does this match a known
//! bad pattern". This module answers the questions enterprise NDR is built on:
//! which hosts talk to whom, what is normal for each host, and what just changed.
//!
//! Every signal is derived from telemetry Phylax already produces (flow starts,
//! flow byte counts, TLS handshakes, DNS queries), so no new protocol parsing is
//! needed. All attacker-influenced state is bounded with an explicit cap and
//! oldest-first eviction, matching the invariant of the other engines.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::config::BehaviorConfig;
use crate::event::Severity;

pub const SIG_BEACON: &str = "behavior.beacon";
pub const SIG_NEW_DESTINATION: &str = "behavior.new_destination";
pub const SIG_NEW_SERVICE: &str = "behavior.new_service";
pub const SIG_FANOUT: &str = "behavior.fanout";
pub const SIG_EXFIL: &str = "behavior.exfil";
pub const SIG_DGA: &str = "behavior.dga";
pub const SIG_NEW_JA3: &str = "behavior.new_ja3";
pub const SIG_JA3_FANOUT: &str = "behavior.ja3_fanout";
pub const SIG_ENTITY_RISK: &str = "behavior.entity_risk";

const RISK_BEACON: f64 = 25.0;
const RISK_DGA: f64 = 20.0;
const RISK_EXFIL: f64 = 30.0;
const RISK_FANOUT: f64 = 12.0;
const RISK_NEW_DESTINATION: f64 = 8.0;
const RISK_NEW_SERVICE: f64 = 6.0;
const RISK_NEW_JA3: f64 = 10.0;
const RISK_JA3_FANOUT: f64 = 15.0;

/// Number of inter-arrival samples kept per pair for periodicity analysis.
const BEACON_MAX_SAMPLES: usize = 32;

/// Idle time after which entity/pair state is dropped.
const IDLE_TIMEOUT: Duration = Duration::from_secs(900);

/// Signals that are informational once per host and rate limited separately
/// from the high-signal detections.
const RARITY_SIGNALS: &[&str] = &[
    SIG_NEW_DESTINATION,
    SIG_NEW_SERVICE,
    SIG_NEW_JA3,
];

#[derive(Clone, Debug)]
pub struct BehaviorHit {
    pub signature_id: &'static str,
    pub signature_name: String,
    pub severity: Severity,
    pub mitre_technique: Option<&'static str>,
    pub entity_risk: f64,
}

/// Insertion-ordered set with a hard cap; oldest entry evicted when full.
struct BoundedSet<T: Eq + Hash + Clone> {
    set: HashSet<T>,
    order: VecDeque<T>,
    cap: usize,
}

impl<T: Eq + Hash + Clone> BoundedSet<T> {
    fn new(cap: usize) -> Self {
        BoundedSet { set: HashSet::new(), order: VecDeque::new(), cap: cap.max(1) }
    }

    /// Returns true when the value was not already present.
    fn insert(&mut self, value: T) -> bool {
        if !self.set.insert(value.clone()) {
            return false;
        }
        self.order.push_back(value);
        while self.set.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }

    fn contains(&self, value: &T) -> bool {
        self.set.contains(value)
    }

    fn len(&self) -> usize {
        self.set.len()
    }
}

/// Streaming mean/variance (Welford) used for per-host egress baselines.
#[derive(Default, Clone, Copy)]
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

    /// z-score of `x` against the current baseline, None until two samples exist.
    fn z(&self, x: f64) -> Option<f64> {
        if self.count < 2 {
            return None;
        }
        let std = (self.m2 / (self.count - 1) as f64).sqrt();
        // Relative floor: a host whose transfers are all similar must not be
        // flagged by float noise alone.
        let std = std.max(self.mean * 0.1).max(1.0);
        Some((x - self.mean) / std)
    }
}

/// Per-source host profile.
struct EntityState {
    first_seen: Instant,
    last_seen: Instant,
    /// Destinations this host has connected to.
    peers: BoundedSet<IpAddr>,
    /// (peer, port) services this host has used.
    services: BoundedSet<(IpAddr, u16)>,
    /// TLS client fingerprints this host has presented.
    ja3s: BoundedSet<String>,
    /// Peers seen inside the current fan-out window.
    window_peers: BoundedSet<IpAddr>,
    window_start: Instant,
    /// Set once the fan-out alert fired in the current window.
    fanout_alerted: bool,
    /// Rarity alerts raised in the current window.
    window_alerts: u32,
    /// Baseline of per-connection bytes sent.
    egress: Welford,
    risk: f64,
    risk_ts: Instant,
    /// Set once the risk threshold has been reported, cleared when risk decays.
    risk_reported: bool,
}

/// Per (initiator, peer) connection history.
struct PairState {
    first_seen: Instant,
    last_seen: Instant,
    conns: u32,
    bytes_out: u64,
    last_conn: Option<Instant>,
    /// Inter-arrival times between connection starts, in ms.
    intervals: VecDeque<u64>,
    beacon_alerted: bool,
}

/// Servers reached by one TLS client fingerprint.
struct Ja3Entry {
    servers: BoundedSet<IpAddr>,
    last_seen: Instant,
    fanout_alerted: bool,
}

pub struct BehaviorEngine {
    cfg: BehaviorConfig,
    entities: HashMap<IpAddr, EntityState>,
    pairs: HashMap<(IpAddr, IpAddr), PairState>,
    /// Servers reached per TLS client fingerprint.
    ja3_servers: HashMap<String, Ja3Entry>,
}

impl BehaviorEngine {
    pub fn new(cfg: &BehaviorConfig) -> Self {
        Self {
            cfg: cfg.clone(),
            entities: HashMap::new(),
            pairs: HashMap::new(),
            ja3_servers: HashMap::new(),
        }
    }

    pub fn enabled(&self) -> bool {
        self.cfg.enabled
    }

    pub fn entity_count(&self) -> usize {
        self.entities.len()
    }

    pub fn pair_count(&self) -> usize {
        self.pairs.len()
    }

    /// Current (decayed) risk score for a host.
    pub fn risk(&self, ip: &IpAddr) -> f64 {
        match self.entities.get(ip) {
            Some(e) => decayed_risk(e.risk, e.risk_ts, self.cfg.risk_decay_per_min),
            None => 0.0,
        }
    }

    /// Adds risk weight from an external signal (e.g. passive DNS analytics).
    /// Returns the `SIG_ENTITY_RISK` hit only when the score crosses the threshold.
    pub fn add_risk(&mut self, entity: IpAddr, weight: f64) -> Option<BehaviorHit> {
        if !self.cfg.enabled {
            return None;
        }
        let (score, crossed) = self.apply_risk(entity, weight);
        if crossed {
            Some(BehaviorHit {
                signature_id: SIG_ENTITY_RISK,
                signature_name: format!(
                    "Elevated risk for {}: score {:.0}",
                    entity, score
                ),
                severity: Severity::High,
                mitre_technique: None,
                entity_risk: score,
            })
        } else {
            None
        }
    }

    /// A TCP connection was opened by `initiator` toward `peer`.
    pub fn on_connection(
        &mut self,
        initiator: IpAddr,
        peer: IpAddr,
        dport: u16,
    ) -> Vec<BehaviorHit> {
        if !self.cfg.enabled {
            return Vec::new();
        }
        let now = Instant::now();
        let mut hits = Vec::new();

        let peer_cap = self.cfg.max_peers_per_entity;
        let service_cap = self.cfg.max_services_per_entity;
        let rarity_min_peers = self.cfg.rarity_min_peers;
        let rarity_min_services = self.cfg.rarity_min_services;
        let fanout_window = Duration::from_secs(self.cfg.fanout_window_s);
        let fanout_min_peers = self.cfg.fanout_min_peers;
        let window_s = self.cfg.fanout_window_s;
        let beacon_min_conns = self.cfg.beacon_min_conns;
        let (beacon_min_intervals, beacon_min_ms, beacon_max_ms, beacon_max_cv) = (
            self.cfg.beacon_min_intervals,
            self.cfg.beacon_min_interval_ms,
            self.cfg.beacon_max_interval_ms,
            self.cfg.beacon_max_cv,
        );

        // Entity state is mutated through one short borrow; alerts are raised
        // after it ends, because `raise` needs `&mut self` too.
        let (new_peer, new_service, prior_peers, prior_services, window_peers, fanout_now) = {
            let entity = self.entity_mut(initiator, now, peer_cap, service_cap);
            entity.last_seen = now;

            // Roll the window before recording the current connection.
            if now.saturating_duration_since(entity.window_start) >= fanout_window {
                entity.window_start = now;
                entity.window_peers = BoundedSet::new(peer_cap);
                entity.window_alerts = 0;
                entity.fanout_alerted = false;
            }

            let prior_peers = entity.peers.len();
            let prior_services = entity.services.len();
            let new_peer = entity.peers.insert(peer);
            let new_service = entity.services.insert((peer, dport));
            entity.window_peers.insert(peer);
            // One fan-out alert per window per host: a scan touching 500
            // destinations is one incident, not 500.
            let fanout_now =
                entity.window_peers.len() >= fanout_min_peers && !entity.fanout_alerted;
            if fanout_now {
                entity.fanout_alerted = true;
            }
            (
                new_peer,
                new_service,
                prior_peers,
                prior_services,
                entity.window_peers.len(),
                fanout_now,
            )
        };

        if new_peer && prior_peers >= rarity_min_peers {
            self.raise(
                initiator,
                SIG_NEW_DESTINATION,
                format!(
                    "First-seen destination {} from {} ({} previously known peers)",
                    peer, initiator, prior_peers
                ),
                Severity::Low,
                Some("T1071"),
                RISK_NEW_DESTINATION,
                &mut hits,
            );
        }
        if new_service && prior_services >= rarity_min_services {
            self.raise(
                initiator,
                SIG_NEW_SERVICE,
                format!("First-seen service {}:{} from {}", peer, dport, initiator),
                Severity::Low,
                Some("T1571"),
                RISK_NEW_SERVICE,
                &mut hits,
            );
        }
        if fanout_now {
            self.raise(
                initiator,
                SIG_FANOUT,
                format!(
                    "Recon fan-out: {} contacted {} distinct destinations in {}s",
                    initiator, window_peers, window_s
                ),
                Severity::Medium,
                Some("T1046"),
                RISK_FANOUT,
                &mut hits,
            );
        }

        // Beaconing analysis over the (initiator, peer) connection series.
        let beacon = {
            let pair = self.pair_mut(initiator, peer, now);
            pair.last_seen = now;
            pair.conns = pair.conns.saturating_add(1);
            if let Some(last) = pair.last_conn {
                let dt = now.saturating_duration_since(last).as_millis() as u64;
                pair.intervals.push_back(dt);
                while pair.intervals.len() > BEACON_MAX_SAMPLES {
                    pair.intervals.pop_front();
                }
            }
            pair.last_conn = Some(now);
            if pair.conns < beacon_min_conns || pair.beacon_alerted {
                None
            } else {
                periodic(
                    &pair.intervals,
                    beacon_min_intervals,
                    beacon_min_ms,
                    beacon_max_ms,
                    beacon_max_cv,
                )
                .map(|(mean_ms, cv)| (pair.conns, mean_ms, cv))
            }
        };
        if let Some((conns, mean_ms, cv)) = beacon {
            self.pair_mut(initiator, peer, now).beacon_alerted = true;
            self.raise(
                initiator,
                SIG_BEACON,
                format!(
                    "Beaconing: {} connected to {} {} times, ~every {}s (jitter cv {:.2})",
                    initiator,
                    peer,
                    conns,
                    mean_ms / 1000,
                    cv
                ),
                Severity::High,
                Some("T1071"),
                RISK_BEACON,
                &mut hits,
            );
        }
        hits
    }

    /// Bytes were sent by `sender` toward `receiver` on a finished flow.
    pub fn on_flow_bytes(
        &mut self,
        sender: IpAddr,
        receiver: IpAddr,
        bytes: u64,
    ) -> Vec<BehaviorHit> {
        if !self.cfg.enabled {
            return Vec::new();
        }
        let now = Instant::now();
        let mut hits = Vec::new();

        let peer_bytes = {
            let pair = self.pair_mut(sender, receiver, now);
            pair.last_seen = now;
            pair.bytes_out = pair.bytes_out.saturating_add(bytes);
            pair.bytes_out
        };

        // Score against the host baseline before absorbing the sample, so a
        // single large transfer does not immediately become the new normal.
        let z_score = {
            let entity = self.entity_mut(
                sender,
                now,
                self.cfg.max_peers_per_entity,
                self.cfg.max_services_per_entity,
            );
            entity.last_seen = now;
            let z = entity.egress.z(bytes as f64);
            entity.egress.update(bytes as f64);
            z
        };
        let min_samples = self.cfg.exfil_min_samples;
        let min_bytes = self.cfg.exfil_min_bytes;
        let z_threshold = self.cfg.exfil_z_threshold;
        let sample_count = self
            .entities
            .get(&sender)
            .map(|e| e.egress.count)
            .unwrap_or(0);

        if let Some(z) = z_score {
            if sample_count >= min_samples && bytes >= min_bytes && z >= z_threshold {
                self.raise(
                    sender,
                    SIG_EXFIL,
                    format!(
                        "Possible data exfiltration: {} sent {} bytes to {} (z={:.1}, {} bytes total to this peer)",
                        sender, bytes, receiver, z, peer_bytes
                    ),
                    Severity::High,
                    Some("T1048"),
                    RISK_EXFIL,
                    &mut hits,
                );
            }
        }
        hits
    }

    /// TLS handshake metadata observed from `client` toward `server`.
    pub fn on_tls(
        &mut self,
        client: IpAddr,
        server: IpAddr,
        sni: Option<&str>,
        ja3: Option<&str>,
    ) -> Vec<BehaviorHit> {
        if !self.cfg.enabled {
            return Vec::new();
        }
        let now = Instant::now();
        let mut hits = Vec::new();

        if let Some(name) = sni {
            if let Some(reason) = dga_reason(name, &self.cfg) {
                self.raise(
                    client,
                    SIG_DGA,
                    format!("Possible DGA domain in SNI: {} ({})", name, reason),
                    Severity::Medium,
                    Some("T1568.002"),
                    RISK_DGA,
                    &mut hits,
                );
            }
        }

        let Some(fingerprint) = ja3 else {
            return hits;
        };

        let max_servers = self.cfg.max_servers_per_ja3;
        let max_fingerprints = self.cfg.max_ja3_fingerprints;
        let fanout_min = self.cfg.ja3_fanout_min_servers;
        let rarity_min_peers = self.cfg.rarity_min_peers;

        let fanout_hosts = {
            if self.ja3_servers.len() >= max_fingerprints.max(1)
                && !self.ja3_servers.contains_key(fingerprint)
            {
                // ponytail: O(n) evict-oldest at cap.
                let oldest = self
                    .ja3_servers
                    .iter()
                    .min_by_key(|(_, e)| e.last_seen)
                    .map(|(k, _)| k.clone());
                if let Some(oldest) = oldest {
                    self.ja3_servers.remove(&oldest);
                }
            }
            let entry = self
                .ja3_servers
                .entry(fingerprint.to_string())
                .or_insert_with(|| Ja3Entry {
                    servers: BoundedSet::new(max_servers),
                    last_seen: now,
                    fanout_alerted: false,
                });
            entry.last_seen = now;
            entry.servers.insert(server);
            (entry.servers.len(), entry.fanout_alerted)
        };
        let (fanout_hosts, already_flagged) = fanout_hosts;

        let (first_seen, established) = {
            let entity = self.entity_mut(
                client,
                now,
                self.cfg.max_peers_per_entity,
                self.cfg.max_services_per_entity,
            );
            entity.last_seen = now;
            let first = entity.ja3s.insert(fingerprint.to_string());
            (first, entity.peers.len() >= rarity_min_peers)
        };

        if first_seen && established {
            self.raise(
                client,
                SIG_NEW_JA3,
                format!("First-seen TLS fingerprint {} from {}", fingerprint, client),
                Severity::Low,
                Some("T1071"),
                RISK_NEW_JA3,
                &mut hits,
            );
        }

        if fanout_hosts >= fanout_min && !already_flagged {
            if let Some(entry) = self.ja3_servers.get_mut(fingerprint) {
                entry.fanout_alerted = true;
            }
            self.raise(
                client,
                SIG_JA3_FANOUT,
                format!(
                    "TLS fingerprint {} used to reach {} distinct servers",
                    fingerprint, fanout_hosts
                ),
                Severity::Medium,
                Some("T1071"),
                RISK_JA3_FANOUT,
                &mut hits,
            );
        }
        hits
    }

    /// DNS query name observed from `client`.
    pub fn on_dns(&mut self, client: IpAddr, qname: &str) -> Vec<BehaviorHit> {
        if !self.cfg.enabled {
            return Vec::new();
        }
        let now = Instant::now();
        {
            let entity = self.entity_mut(
                client,
                now,
                self.cfg.max_peers_per_entity,
                self.cfg.max_services_per_entity,
            );
            entity.last_seen = now;
        }
        let mut hits = Vec::new();
        if let Some(reason) = dga_reason(qname, &self.cfg) {
            self.raise(
                client,
                SIG_DGA,
                format!("Possible DGA domain in DNS query: {} ({})", qname, reason),
                Severity::Medium,
                Some("T1568.002"),
                RISK_DGA,
                &mut hits,
            );
        }
        hits
    }

    /// Drop idle entity, pair and fingerprint state.
    pub fn evict_idle(&mut self) {
        let now = Instant::now();
        self.entities
            .retain(|_, e| now.saturating_duration_since(e.last_seen) < IDLE_TIMEOUT);
        self.pairs
            .retain(|_, p| now.saturating_duration_since(p.last_seen) < IDLE_TIMEOUT);
        self.ja3_servers
            .retain(|_, e| now.saturating_duration_since(e.last_seen) < IDLE_TIMEOUT);
    }

    /// Record a detection, apply its risk weight and append the resulting hits.
    fn raise(
        &mut self,
        entity: IpAddr,
        signature_id: &'static str,
        signature_name: String,
        severity: Severity,
        mitre: Option<&'static str>,
        weight: f64,
        out: &mut Vec<BehaviorHit>,
    ) {
        if RARITY_SIGNALS.contains(&signature_id) && !self.allow_rarity_alert(entity) {
            return;
        }
        let (score, crossed) = self.apply_risk(entity, weight);
        out.push(BehaviorHit {
            signature_id,
            signature_name,
            severity,
            mitre_technique: mitre,
            entity_risk: score,
        });
        if crossed {
            out.push(BehaviorHit {
                signature_id: SIG_ENTITY_RISK,
                signature_name: format!(
                    "Elevated risk for {}: score {:.0} after {}",
                    entity, score, signature_id
                ),
                severity: Severity::High,
                mitre_technique: None,
                entity_risk: score,
            });
        }
    }

    /// Rate limit for low-signal rarity detections (one burst per window).
    fn allow_rarity_alert(&mut self, entity: IpAddr) -> bool {
        let cap = self.cfg.rarity_alerts_per_window;
        let now = Instant::now();
        let window = Duration::from_secs(self.cfg.fanout_window_s);
        let peer_cap = self.cfg.max_peers_per_entity;
        let service_cap = self.cfg.max_services_per_entity;
        let state = self.entity_mut(entity, now, peer_cap, service_cap);
        if now.saturating_duration_since(state.window_start) >= window {
            state.window_start = now;
            state.window_peers = BoundedSet::new(peer_cap);
            state.window_alerts = 0;
            state.fanout_alerted = false;
        }
        if state.window_alerts >= cap {
            return false;
        }
        state.window_alerts += 1;
        true
    }

    /// Add `weight` to the host risk score; returns (score, threshold crossed).
    fn apply_risk(&mut self, entity: IpAddr, weight: f64) -> (f64, bool) {
        let now = Instant::now();
        let decay = self.cfg.risk_decay_per_min;
        let threshold = self.cfg.risk_alert_threshold;
        let state = self.entity_mut(
            entity,
            now,
            self.cfg.max_peers_per_entity,
            self.cfg.max_services_per_entity,
        );
        let current = decayed_risk(state.risk, state.risk_ts, decay);
        state.risk = current + weight;
        state.risk_ts = now;
        let score = state.risk;
        let crossed = !state.risk_reported && score >= threshold;
        if crossed {
            state.risk_reported = true;
        } else if score < threshold * 0.5 {
            state.risk_reported = false;
        }
        (score, crossed)
    }

    fn entity_mut(
        &mut self,
        ip: IpAddr,
        now: Instant,
        peer_cap: usize,
        service_cap: usize,
    ) -> &mut EntityState {
        let cap = self.cfg.max_entities.max(1);
        if !self.entities.contains_key(&ip) && self.entities.len() >= cap {
            // ponytail: O(n) evict-oldest at cap; heap/LRU if this shows up in a profile.
            let oldest = self
                .entities
                .iter()
                .min_by_key(|(_, e)| e.last_seen)
                .map(|(k, _)| *k);
            if let Some(oldest) = oldest {
                self.entities.remove(&oldest);
            }
        }
        let ja3_cap = self.cfg.max_ja3_per_entity;
        self.entities.entry(ip).or_insert_with(|| EntityState {
            first_seen: now,
            last_seen: now,
            peers: BoundedSet::new(peer_cap),
            services: BoundedSet::new(service_cap),
            ja3s: BoundedSet::new(ja3_cap),
            window_peers: BoundedSet::new(peer_cap),
            window_start: now,
            fanout_alerted: false,
            window_alerts: 0,
            egress: Welford::default(),
            risk: 0.0,
            risk_ts: now,
            risk_reported: false,
        })
    }

    fn pair_mut(&mut self, initiator: IpAddr, peer: IpAddr, now: Instant) -> &mut PairState {
        let cap = self.cfg.max_pairs.max(1);
        let key = (initiator, peer);
        if !self.pairs.contains_key(&key) && self.pairs.len() >= cap {
            // ponytail: O(n) evict-oldest at cap.
            let oldest = self
                .pairs
                .iter()
                .min_by_key(|(_, p)| p.last_seen)
                .map(|(k, _)| *k);
            if let Some(oldest) = oldest {
                self.pairs.remove(&oldest);
            }
        }
        self.pairs.entry(key).or_insert_with(|| PairState {
            first_seen: now,
            last_seen: now,
            conns: 0,
            bytes_out: 0,
            last_conn: None,
            intervals: VecDeque::new(),
            beacon_alerted: false,
        })
    }
}

/// Exponential decay of a risk score over elapsed minutes.
fn decayed_risk(risk: f64, risk_ts: Instant, decay_per_min: f64) -> f64 {
    let mins = risk_ts.elapsed().as_secs_f64() / 60.0;
    let decayed = risk * (-decay_per_min * mins).exp();
    if decayed < 0.0 {
        0.0
    } else {
        decayed
    }
}

/// Coefficient of variation of the interval series, with mean/period sanity gates.
fn periodic(
    intervals: &VecDeque<u64>,
    min_intervals: u32,
    min_ms: u64,
    max_ms: u64,
    max_cv: f64,
) -> Option<(u64, f64)> {
    if intervals.len() < min_intervals as usize {
        return None;
    }
    let n = intervals.len() as f64;
    let mean = intervals.iter().map(|&v| v as f64).sum::<f64>() / n;
    if mean < min_ms as f64 || mean > max_ms as f64 {
        return None;
    }
    let var = intervals.iter().map(|&v| (v as f64 - mean).powi(2)).sum::<f64>() / n;
    let cv = var.sqrt() / mean;
    if cv > max_cv {
        return None;
    }
    Some((mean as u64, cv))
}

/// Heuristic DGA verdict: returns a human-readable reason when the name looks generated.
fn dga_reason(name: &str, cfg: &BehaviorConfig) -> Option<String> {
    let host = name.trim_end_matches('.').to_ascii_lowercase();
    let label = host.split('.').next()?;
    if label.len() < cfg.dga_min_label_len {
        return None;
    }
    let bytes = label.as_bytes();
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    if entropy < cfg.dga_entropy_threshold {
        return None;
    }
    let digits = bytes.iter().filter(|&&b| b.is_ascii_digit()).count() as f64 / len;
    let consonants = bytes
        .iter()
        .filter(|&&b| b.is_ascii_alphabetic() && !matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
        .count() as f64 / len;
    if digits >= cfg.dga_min_digit_ratio {
        return Some(format!("entropy {:.2}, digit ratio {:.2}", entropy, digits));
    }
    if consonants >= cfg.dga_min_consonant_ratio {
        return Some(format!("entropy {:.2}, consonant ratio {:.2}", entropy, consonants));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(s: &str) -> IpAddr {
        IpAddr::V4(s.parse::<Ipv4Addr>().unwrap())
    }

    fn cfg() -> BehaviorConfig {
        BehaviorConfig::default()
    }

    fn engine() -> BehaviorEngine {
        BehaviorEngine::new(&cfg())
    }

    #[test]
    fn disabled_engine_emits_nothing() {
        let mut c = cfg();
        c.enabled = false;
        let mut e = BehaviorEngine::new(&c);
        assert!(e.on_connection(ip("10.0.0.1"), ip("10.0.0.2"), 443).is_empty());
        assert!(e.on_flow_bytes(ip("10.0.0.1"), ip("10.0.0.2"), 1_000_000).is_empty());
        assert!(e.on_tls(ip("10.0.0.1"), ip("10.0.0.2"), Some("a.com"), Some("abc")).is_empty());
        assert!(e.on_dns(ip("10.0.0.1"), "a.com").is_empty());
    }

    /// Seed a pair with a fixed connection history so the periodicity gates are
    /// exercised without depending on wall-clock timing.
    fn seed_pair(e: &mut BehaviorEngine, src: IpAddr, dst: IpAddr, conns: u32, intervals: &[u64]) {
        let pair = e.pair_mut(src, dst, Instant::now());
        pair.conns = conns;
        pair.last_conn = None;
        for &iv in intervals {
            pair.intervals.push_back(iv);
        }
    }

    #[test]
    fn beaconing_is_detected_on_regular_intervals() {
        let mut c = cfg();
        c.beacon_min_conns = 3;
        c.beacon_min_intervals = 3;
        c.beacon_min_interval_ms = 1_000;
        c.beacon_max_interval_ms = 60_000;
        c.beacon_max_cv = 0.2;
        let mut e = BehaviorEngine::new(&c);
        let src = ip("10.0.0.1");
        let dst = ip("203.0.113.9");
        seed_pair(&mut e, src, dst, 6, &[30_000; 6]);
        let hits = e.on_connection(src, dst, 443);
        let beacon = hits
            .iter()
            .find(|h| h.signature_id == SIG_BEACON)
            .expect("beacon expected");
        assert_eq!(beacon.severity, Severity::High);
        assert_eq!(beacon.mitre_technique, Some("T1071"));
        assert!(beacon.signature_name.contains("Beaconing"));
    }

    #[test]
    fn irregular_intervals_are_not_beaconing() {
        let mut c = cfg();
        c.beacon_min_conns = 3;
        c.beacon_min_intervals = 3;
        c.beacon_min_interval_ms = 1_000;
        c.beacon_max_interval_ms = 100_000;
        c.beacon_max_cv = 0.05;
        let mut e = BehaviorEngine::new(&c);
        let src = ip("10.0.0.1");
        let dst = ip("203.0.113.9");
        seed_pair(
            &mut e,
            src,
            dst,
            8,
            &[1_000, 90_000, 2_000, 80_000, 1_500, 95_000],
        );
        let mut hits = Vec::new();
        for _ in 0..4 {
            hits.extend(e.on_connection(src, dst, 443));
        }
        assert!(
            !hits.iter().any(|h| h.signature_id == SIG_BEACON),
            "irregular traffic must not be flagged: {:?}",
            hits.iter().map(|h| h.signature_id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn first_seen_destination_requires_established_profile() {
        let mut c = cfg();
        c.rarity_min_peers = 3;
        let mut e = BehaviorEngine::new(&c);
        let src = ip("10.0.0.1");
        let mut hits = Vec::new();
        // Cold host: no rarity alerts while the profile is still forming.
        for i in 0..3 {
            hits.extend(e.on_connection(src, ip(&format!("10.1.0.{}", i)), 443));
        }
        assert!(
            !hits.iter().any(|h| h.signature_id == SIG_NEW_DESTINATION),
            "cold start must not flag rarity"
        );
        hits.extend(e.on_connection(src, ip("10.9.9.9"), 443));
        assert!(
            hits.iter().any(|h| h.signature_id == SIG_NEW_DESTINATION),
            "established host should flag a new destination"
        );
    }

    #[test]
    fn fanout_fires_once_per_window() {
        let mut c = cfg();
        c.fanout_min_peers = 3;
        c.fanout_window_s = 60;
        let mut e = BehaviorEngine::new(&c);
        let src = ip("10.0.0.1");
        let mut hits = Vec::new();
        for i in 0..10 {
            hits.extend(e.on_connection(src, ip(&format!("10.2.0.{}", i)), 445));
        }
        let fanouts = hits.iter().filter(|h| h.signature_id == SIG_FANOUT).count();
        assert_eq!(fanouts, 1, "fan-out must fire once per window, not per connection");
    }

    #[test]
    fn exfil_requires_samples_and_size_floor() {
        let mut c = cfg();
        c.exfil_min_samples = 10;
        c.exfil_min_bytes = 1000;
        c.exfil_z_threshold = 3.0;
        let mut e = BehaviorEngine::new(&c);
        let src = ip("10.0.0.1");
        let dst = ip("203.0.113.5");
        let mut hits = Vec::new();
        for _ in 0..12 {
            hits.extend(e.on_flow_bytes(src, dst, 10_000));
        }
        assert!(
            !hits.iter().any(|h| h.signature_id == SIG_EXFIL),
            "steady transfer is not exfiltration"
        );
        hits.extend(e.on_flow_bytes(src, dst, 5_000_000));
        assert!(
            hits.iter().any(|h| h.signature_id == SIG_EXFIL),
            "large spike should be flagged: {:?}",
            hits.iter().map(|h| h.signature_id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn dga_detection_separates_generated_from_legitimate_names() {
        let c = cfg();
        assert!(dga_reason("www.google.com", &c).is_none());
        assert!(dga_reason("api.cloudfront.net", &c).is_none());
        assert!(dga_reason("login.microsoftonline.com", &c).is_none());
        let generated = "3h7k2mqz9x4b8v1c6w5r0t2y9z7.example.com";
        assert!(dga_reason(generated, &c).is_some(), "{generated}");
        let hex = "0123456789abcdef0123456789abcdef.example.com";
        assert!(dga_reason(hex, &c).is_some(), "{hex}");
        assert!(dga_reason("a.com", &c).is_none());
    }

    #[test]
    fn dga_fires_for_dns_queries() {
        let mut e = engine();
        let hits = e.on_dns(
            ip("10.0.0.1"),
            "kjhgfdsapoiwertyxcvbnmqw.example.com",
        );
        assert!(
            hits.iter().any(|h| h.signature_id == SIG_DGA),
            "{:?}",
            hits.iter().map(|h| h.signature_id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn ja3_fanout_is_flagged_once() {
        let mut c = cfg();
        c.ja3_fanout_min_servers = 3;
        let mut e = BehaviorEngine::new(&c);
        let client = ip("10.0.0.1");
        let mut hits = Vec::new();
        for i in 0..6 {
            hits.extend(e.on_tls(
                client,
                ip(&format!("203.0.113.{}", i)),
                None,
                Some("deadbeef"),
            ));
        }
        let fanouts = hits.iter().filter(|h| h.signature_id == SIG_JA3_FANOUT).count();
        assert_eq!(fanouts, 1, "JA3 fan-out must be reported once per fingerprint");
    }

    #[test]
    fn risk_score_accumulates_and_triggers_entity_alert() {
        let mut c = cfg();
        c.risk_alert_threshold = 40.0;
        c.rarity_alerts_per_window = 100;
        c.beacon_min_conns = 2;
        c.beacon_min_intervals = 1;
        c.beacon_min_interval_ms = 1_000;
        c.beacon_max_interval_ms = 600_000;
        c.beacon_max_cv = 0.2;
        let mut e = BehaviorEngine::new(&c);
        let src = ip("10.0.0.1");
        let dst = ip("203.0.113.7");
        // Beacon is 25 points and DGA is 20; neither crosses 40 alone, the
        // second one trips the entity risk alert.
        seed_pair(&mut e, src, dst, 4, &[30_000; 4]);
        let mut hits = e.on_connection(src, dst, 443);
        assert!(hits.iter().any(|h| h.signature_id == SIG_BEACON));
        assert!(
            !hits.iter().any(|h| h.signature_id == SIG_ENTITY_RISK),
            "one signal must not cross the threshold"
        );
        hits.extend(e.on_dns(src, "kjhgfdsapoiwertyxcvbnmqw.example.com"));
        assert!(
            hits.iter().any(|h| h.signature_id == SIG_ENTITY_RISK),
            "accumulated risk should produce an entity risk alert: {:?}",
            hits.iter().map(|h| h.signature_id).collect::<Vec<_>>()
        );
        assert!(e.risk(&src) >= 40.0, "risk score should be elevated");
    }

    #[test]
    fn state_is_bounded_by_caps() {
        let mut c = cfg();
        c.max_entities = 4;
        c.max_pairs = 4;
        let mut e = BehaviorEngine::new(&c);
        for i in 0..50 {
            e.on_connection(ip("10.0.0.1"), ip(&format!("10.3.0.{}", i)), 443);
            e.on_connection(ip(&format!("10.4.0.{}", i)), ip("10.0.0.9"), 443);
        }
        assert!(e.entity_count() <= 4, "entity cap breached: {}", e.entity_count());
        assert!(e.pair_count() <= 4, "pair cap breached: {}", e.pair_count());
    }
}
