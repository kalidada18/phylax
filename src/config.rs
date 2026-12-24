use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub capture: CaptureConfig,
    pub flow: FlowConfig,
    pub http: HttpConfig,
    pub web: WebConfig,
    pub response: ResponseConfig,
    pub anomaly: AnomalyConfig,
    pub behavior: BehaviorConfig,
    pub correlation: CorrelationConfig,
    pub yara: YaraConfig,
    pub admin: AdminConfig,
    pub ioc: IocConfig,
    pub sigma: SigmaConfig,
    pub output: OutputConfig,
    pub forensics: ForensicsConfig,
    pub pdns: PdnsConfig,
    pub identity: IdentityConfig,
    pub network: NetworkConfig,
    pub threat_feeds: ThreatFeedsConfig,
    pub integrity: IntegrityConfig,
    #[serde(default)]
    pub suppressions: Vec<SuppressionConfig>,
    #[serde(default)]
    pub thresholds: Vec<ThresholdConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    /// Master switch for fragment reassembly, tunnel decapsulation and overlap signals.
    pub enabled: bool,
    /// Max concurrent incomplete fragmented datagrams in cache (oldest evicted at cap).
    pub max_fragments: usize,
    /// Max L4 payload bytes buffered per datagram.
    pub max_frag_bytes: usize,
    /// Seconds before an incomplete datagram is discarded.
    pub frag_ttl_s: u64,
    /// Tunnel decapsulation recursion budget (0..=2).
    pub tunnel_budget: usize,
    /// Fragment overlap evasion alerts allowed globally per minute.
    pub overlap_alerts_per_min: u32,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_fragments: 4096,
            max_frag_bytes: 65_535,
            frag_ttl_s: 30,
            tunnel_budget: 2,
            overlap_alerts_per_min: 30,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SuppressionConfig {
    /// Exact signature id, or a prefix ending with '*'.
    pub signature_id: String,
    pub src_cidr: Option<String>,
    pub dst_cidr: Option<String>,
    pub port: Option<u16>,
    /// When true, emit the event tagged [suppressed] instead of dropping it.
    pub log: bool,
}

impl Default for SuppressionConfig {
    fn default() -> Self {
        Self {
            signature_id: String::new(),
            src_cidr: None,
            dst_cidr: None,
            port: None,
            log: false,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ThreatFeedsConfig {
    pub enabled: bool,
    pub interval_s: u64,
    pub default_ttl_s: u64,
    pub min_confidence: u8,
    pub max_entries: usize,
    pub feeds: Vec<ThreatFeedSource>,
}

impl Default for ThreatFeedsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_s: 900,
            default_ttl_s: 86_400,
            min_confidence: 50,
            max_entries: 50_000,
            feeds: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ThreatFeedSource {
    pub name: String,
    /// "stix" (STIX 2.1 JSON bundle), "taxii" (TAXII 2.1 envelope) or "misp".
    pub kind: String,
    pub url: String,
    pub api_key: String,
}

impl Default for ThreatFeedSource {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: "stix".to_string(),
            url: String::new(),
            api_key: String::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IntegrityConfig {
    /// Verify SHA-256 rule manifest before loading or reloading rule packs.
    pub enabled: bool,
    /// sha256sum-style manifest file (`<hex>  <path>` lines). Required when enabled.
    pub manifest_path: String,
}

impl Default for IntegrityConfig {
    fn default() -> Self {
        Self { enabled: false, manifest_path: String::new() }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ThresholdConfig {
    pub signature_id: String,
    /// "by_src" | "by_dst" | "global"
    pub track: String,
    pub limit: u32,
    pub seconds: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CaptureConfig {
    pub interface: String,
    pub workers: usize,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        CaptureConfig { interface: "eth0".to_string(), workers: 2 }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ForensicsConfig {
    /// Capture pre/post-trigger pcaps for emitted alerts.
    pub enabled: bool,
    /// Directory where forensic pcap files are written.
    pub dir: String,
    /// In-memory ring budget in MiB.
    pub ring_mb: u64,
    /// Seconds of buffered traffic to include before the alert.
    pub pre_seconds: u64,
    /// Seconds to keep recording the flow after the alert.
    pub post_seconds: u64,
    /// Maximum number of pcap files to keep in `dir` (oldest closed ones pruned).
    pub max_files: usize,
    /// Minimum severity to capture: "medium", "high", or "critical".
    pub min_severity: String,
}

impl Default for ForensicsConfig {
    fn default() -> Self {
        ForensicsConfig {
            enabled: false,
            dir: "/var/log/phylax/pcaps".to_string(),
            ring_mb: 64,
            pre_seconds: 10,
            post_seconds: 10,
            max_files: 256,
            min_severity: "high".to_string(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PdnsConfig {
    /// Passive DNS caching + DNS analytics.
    pub enabled: bool,
    /// Max distinct resolved IPs cached (evict-oldest at cap).
    pub max_entries: usize,
    /// Max domains remembered per IP.
    pub max_names_per_ip: usize,
    /// Max client IPs tracked for NXDOMAIN ratios.
    pub max_clients: usize,
    /// Max domains tracked for fast-flux.
    pub max_domains: usize,
    /// TTL floor in seconds applied to cached records.
    pub min_ttl_s: u64,
    /// TTL ceiling in seconds applied to cached records.
    pub max_ttl_s: u64,
    /// Sliding window for NXDOMAIN ratio per client.
    pub nxdomain_window_s: u64,
    /// Minimum DNS responses in window before NXDOMAIN verdict.
    pub nxdomain_min_queries: u64,
    /// NXDOMAIN fraction (0..1) required for verdict.
    pub nxdomain_ratio: f64,
    /// Window for distinct public IPs per domain.
    pub fast_flux_window_s: u64,
    /// Distinct public IPs in window that indicate fast-flux.
    pub fast_flux_min_ips: usize,
    /// Opt-in: flag outbound TCP connections to public IPs absent from passive DNS.
    /// High signal on client VLANs, noisy on servers with hardcoded IPs — test with --learn.
    pub no_dns_lookup: bool,
    /// Max (client, IP) pairs remembered as already reported by `no_dns_lookup`.
    pub max_reported_pairs: usize,
}

impl Default for PdnsConfig {
    fn default() -> Self {
        PdnsConfig {
            enabled: true,
            max_entries: 100_000,
            max_names_per_ip: 32,
            max_clients: 50_000,
            max_domains: 50_000,
            min_ttl_s: 10,
            max_ttl_s: 3600,
            nxdomain_window_s: 300,
            nxdomain_min_queries: 50,
            nxdomain_ratio: 0.5,
            fast_flux_window_s: 300,
            fast_flux_min_ips: 20,
            no_dns_lookup: false,
            max_reported_pairs: 100_000,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IdentityConfig {
    pub enabled: bool,
    pub window_s: u64,
    pub max_accounts: usize,
    pub max_sources: usize,
    pub max_account_peers: usize,
    pub spray_min_accounts: usize,
    pub bruteforce_min_failures: u64,
    pub hop_min_sources: usize,
    pub new_service_min_baseline: usize,
    pub allow_rc4: bool,
    pub max_ticket_lifetime_hours: u64,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        IdentityConfig {
            enabled: true,
            window_s: 300,
            max_accounts: 50_000,
            max_sources: 50_000,
            max_account_peers: 64,
            spray_min_accounts: 8,
            bruteforce_min_failures: 12,
            hop_min_sources: 5,
            new_service_min_baseline: 3,
            allow_rc4: false,
            max_ticket_lifetime_hours: 12,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FlowConfig {
    pub max_concurrent_flows: usize,
    pub timeout_established_s: u64,
    pub max_stream_bytes: usize,
}

impl Default for FlowConfig {
    fn default() -> Self {
        FlowConfig { max_concurrent_flows: 100_000, timeout_established_s: 300, max_stream_bytes: 256 * 1024 }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfig {
    pub max_header_count: usize,
    pub max_header_size_bytes: usize,
    pub max_uri_length_bytes: usize,
    pub max_body_inspect_bytes: usize,
    pub max_decompression_ratio: usize,
    pub max_decompressed_bytes: usize,
}

impl Default for HttpConfig {
    fn default() -> Self {
        HttpConfig {
            max_header_count: 100,
            max_header_size_bytes: 8192,
            max_uri_length_bytes: 8192,
            max_body_inspect_bytes: 131_072,
            max_decompression_ratio: 100,
            max_decompressed_bytes: 1_048_576,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct WebConfig {
    pub crs: CrsConfig,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CrsConfig {
    pub enabled: bool,
    pub paranoia_level: u8,
    pub inbound_threshold: i32,
    pub outbound_threshold: i32,
    pub rule_pack: String,
    pub shadow_pack: String,
    pub mode: String,
    pub per_rule_rate_limit_per_min: u32,
}

impl Default for CrsConfig {
    fn default() -> Self {
        CrsConfig {
            enabled: true,
            paranoia_level: 1,
            inbound_threshold: 5,
            outbound_threshold: 4,
            rule_pack: String::new(),
            shadow_pack: String::new(),
            mode: "scoring".to_string(),
            per_rule_rate_limit_per_min: 100,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResponseConfig {
    pub enabled: bool,
    pub dry_run: bool,
    pub block_ttl_low_s: u64,
    pub block_ttl_high_s: u64,
    pub max_block_ttl_s: u64,
    pub max_active_blocks: usize,
    pub never_block_cidrs: Vec<String>,
    /// Allow behavioral detections (beaconing, exfiltration, ...) to trigger a block.
    pub block_on_behavior: bool,
    /// Send TCP RSTs for High/Critical web_attack/ioc/sigma detections on TCP flows.
    pub reject_enabled: bool,
    /// Max RSTs per source IP per minute.
    pub reject_per_source_per_min: u32,
    /// Max RSTs per 5-tuple flow.
    pub reject_per_flow_max: u32,
    /// Global RST token bucket refill rate per second.
    pub reject_global_per_sec: u32,
}

impl Default for ResponseConfig {
    fn default() -> Self {
        ResponseConfig {
            enabled: true,
            dry_run: false,
            block_ttl_low_s: 300,
            block_ttl_high_s: 3600,
            max_block_ttl_s: 86_400,
            max_active_blocks: 10_000,
            never_block_cidrs: Vec::new(),
            block_on_behavior: false,
            reject_enabled: false,
            reject_per_source_per_min: 30,
            reject_per_flow_max: 4,
            reject_global_per_sec: 100,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AnomalyConfig {
    pub enabled: bool,
    pub sample_every_n_flows: u64,
    pub max_entries: usize,
    pub warmup_hours: u64,
    pub alert_consecutive_windows: u32,
    pub web_scan_detector: bool,
}

impl Default for AnomalyConfig {
    fn default() -> Self {
        AnomalyConfig {
            enabled: true,
            sample_every_n_flows: 10,
            max_entries: 50_000,
            warmup_hours: 24,
            alert_consecutive_windows: 3,
            web_scan_detector: true,
        }
    }
}

/// Cross-engine incident correlation: multi-signal, kill-chain and fan-out.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CorrelationConfig {
    pub enabled: bool,
    /// Sliding window in which signals are accumulated.
    pub window_s: u64,
    /// Distinct engines on one host before a multi-signal incident fires.
    pub min_engines: usize,
    /// Distinct ATT&CK tactics on one host before a kill-chain incident fires.
    pub min_tactics: usize,
    /// Distinct sources on one destination before a fan-out incident fires.
    pub min_distinct_sources: usize,
    /// Cap on tracked hosts (sources and destinations).
    pub max_entries: usize,
}

impl Default for CorrelationConfig {
    fn default() -> Self {
        CorrelationConfig {
            enabled: true,
            window_s: 60,
            min_engines: 2,
            min_tactics: 3,
            min_distinct_sources: 5,
            max_entries: 50_000,
        }
    }
}

/// Behavioral NDR layer: entity profiles, rarity, beaconing and egress baselines.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BehaviorConfig {
    pub enabled: bool,
    /// Cap on tracked source hosts.
    pub max_entities: usize,
    /// Cap on tracked (source, destination) pairs.
    pub max_pairs: usize,
    /// Cap on remembered destinations per host.
    pub max_peers_per_entity: usize,
    /// Cap on remembered (peer, port) services per host.
    pub max_services_per_entity: usize,
    /// Cap on remembered TLS fingerprints per host.
    pub max_ja3_per_entity: usize,
    /// Cap on globally tracked TLS fingerprints.
    pub max_ja3_fingerprints: usize,
    /// Cap on servers remembered per TLS fingerprint.
    pub max_servers_per_ja3: usize,
    /// Window for recon fan-out and rarity rate limiting.
    pub fanout_window_s: u64,
    /// Distinct destinations inside the window that indicate recon.
    pub fanout_min_peers: usize,
    /// Prior peers required before a new destination is notable.
    pub rarity_min_peers: usize,
    /// Prior services required before a new service is notable.
    pub rarity_min_services: usize,
    /// Rarity alerts allowed per host per window.
    pub rarity_alerts_per_window: u32,
    /// Connections to one peer before periodicity is evaluated.
    pub beacon_min_conns: u32,
    /// Inter-arrival samples required before periodicity is evaluated.
    pub beacon_min_intervals: u32,
    /// Maximum coefficient of variation (jitter) for beaconing.
    pub beacon_max_cv: f64,
    /// Shortest plausible beacon interval.
    pub beacon_min_interval_ms: u64,
    /// Longest plausible beacon interval.
    pub beacon_max_interval_ms: u64,
    /// Egress samples required before an exfiltration verdict.
    pub exfil_min_samples: u64,
    /// z-score required to flag an egress volume spike.
    pub exfil_z_threshold: f64,
    /// Smallest transfer that may be flagged as exfiltration.
    pub exfil_min_bytes: u64,
    /// Shortest first label considered for DGA analysis.
    pub dga_min_label_len: usize,
    /// Shannon entropy required for a DGA verdict.
    pub dga_entropy_threshold: f64,
    /// Digit ratio required for a DGA verdict.
    pub dga_min_digit_ratio: f64,
    /// Consonant ratio required for a DGA verdict.
    pub dga_min_consonant_ratio: f64,
    /// Servers reached by one fingerprint before it is flagged.
    pub ja3_fanout_min_servers: usize,
    /// Risk points lost per minute of inactivity.
    pub risk_decay_per_min: f64,
    /// Host risk score that raises an entity risk alert.
    pub risk_alert_threshold: f64,
    /// Minimum samples in the current hour-of-week bucket before median/MAD scoring.
    pub robust_baseline_min_samples: u64,
    /// Median/MAD multiplier k: outlier when value > median + k*1.4826*MAD.
    pub robust_baseline_k: f64,
    /// Online half-space-tree flow outlier detection (behavior.ml_outlier).
    pub ml_outlier_enabled: bool,
    /// Half-space tree score in [0,1] required to count as an anomalous flow.
    pub ml_score_threshold: f64,
    /// Anomalous flows within window required before emitting behavior.ml_outlier.
    pub ml_sustained_min: u64,
    /// Group rarity (subnet /24 or /64 + role) enabled. Context-dependent: opt-in.
    pub peer_rarity_enabled: bool,
}

impl Default for BehaviorConfig {
    fn default() -> Self {
        BehaviorConfig {
            enabled: true,
            max_entities: 50_000,
            max_pairs: 100_000,
            max_peers_per_entity: 512,
            max_services_per_entity: 1_024,
            max_ja3_per_entity: 64,
            max_ja3_fingerprints: 4_096,
            max_servers_per_ja3: 512,
            fanout_window_s: 60,
            fanout_min_peers: 25,
            rarity_min_peers: 20,
            rarity_min_services: 50,
            rarity_alerts_per_window: 3,
            beacon_min_conns: 8,
            beacon_min_intervals: 6,
            beacon_max_cv: 0.2,
            beacon_min_interval_ms: 5_000,
            beacon_max_interval_ms: 86_400_000,
            exfil_min_samples: 20,
            exfil_z_threshold: 4.0,
            exfil_min_bytes: 1_048_576,
            dga_min_label_len: 12,
            dga_entropy_threshold: 3.5,
            dga_min_digit_ratio: 0.3,
            dga_min_consonant_ratio: 0.7,
            ja3_fanout_min_servers: 20,
            risk_decay_per_min: 0.05,
            risk_alert_threshold: 60.0,
            robust_baseline_min_samples: 16,
            robust_baseline_k: 4.0,
            ml_outlier_enabled: true,
            ml_score_threshold: 0.85,
            ml_sustained_min: 3,
            peer_rarity_enabled: false,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct YaraConfig {    pub enabled: bool,
    pub mode: String,
    pub rules_dir: String,
    pub max_scan_bytes: usize,
}

impl Default for YaraConfig {
    fn default() -> Self {
        YaraConfig {
            enabled: true,
            mode: "escalation_only".to_string(),
            rules_dir: "/etc/phylax/yara".to_string(),
            max_scan_bytes: 131_072,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdminConfig {
    pub enabled: bool,
    pub listen: String,
}

impl Default for AdminConfig {
    fn default() -> Self {
        AdminConfig { enabled: true, listen: "127.0.0.1:9090".to_string() }
    }
}

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct IocConfig {
    pub path: String,
    pub paths: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SigmaConfig {
    pub enabled: bool,
    pub rules_dir: String,
    pub per_rule_rate_limit_per_min: u32,
    pub max_state_entries: usize,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OutputConfig {
    /// Suricata fast.log-style alert file. Empty string disables it.
    pub alert_log: String,
    /// Rotating JSONL event file (in addition to stdout). Empty string disables it.
    pub event_log: String,
    /// Rotate event_log after this many MiB (0 = never rotate).
    pub rotate_mb: u64,
    /// Number of compressed rotated event files to keep.
    pub keep: usize,
    /// UDP syslog target "host:port" for RFC 5424 alerts. Empty string disables it.
    pub syslog: String,
}

impl Default for OutputConfig {
    fn default() -> Self {
        OutputConfig {
            alert_log: "/var/log/phylax/alerts.log".to_string(),
            event_log: String::new(),
            rotate_mb: 0,
            keep: 4,
            syslog: String::new(),
        }
    }
}

impl Default for SigmaConfig {
    fn default() -> Self {
        SigmaConfig {
            enabled: true,
            rules_dir: "/etc/phylax/sigma".to_string(),
            per_rule_rate_limit_per_min: 100,
            max_state_entries: 20_000,
        }
    }
}

impl Config {
    /// Load and validate a TOML config file.
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
        let cfg: Config = toml::from_str(&text).map_err(|e| format!("{}: {}", path.display(), e))?;
        let errors = cfg.validate();
        if errors.is_empty() {
            Ok(cfg)
        } else {
            Err(errors.join("; "))
        }
    }

    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.capture.interface.is_empty() {
            errors.push("capture.interface must not be empty".to_string());
        }
        if self.capture.workers == 0 {
            errors.push("capture.workers must be >= 1".to_string());
        }
        if self.capture.workers > 64 {
            errors.push("capture.workers must be <= 64".to_string());
        }
        if self.flow.max_concurrent_flows == 0 {
            errors.push("flow.max_concurrent_flows must be >= 1".to_string());
        }
        if self.flow.max_stream_bytes < 1024 {
            errors.push("flow.max_stream_bytes must be >= 1024".to_string());
        }
        if self.http.max_decompression_ratio == 0 {
            errors.push("http.max_decompression_ratio must be >= 1".to_string());
        }
        if self.http.max_decompressed_bytes == 0 {
            errors.push("http.max_decompressed_bytes must be >= 1".to_string());
        }
        if !(1..=4).contains(&self.web.crs.paranoia_level) {
            errors.push("web.crs.paranoia_level must be 1..=4".to_string());
        }
        if !matches!(self.web.crs.mode.as_str(), "scoring" | "blocking") {
            errors.push("web.crs.mode must be 'scoring' or 'blocking'".to_string());
        }
        if self.web.crs.inbound_threshold < 1 {
            errors.push("web.crs.inbound_threshold must be >= 1".to_string());
        }
        if self.response.block_ttl_low_s > self.response.block_ttl_high_s {
            errors.push("response.block_ttl_low_s must be <= block_ttl_high_s".to_string());
        }
        if self.response.block_ttl_high_s > self.response.max_block_ttl_s {
            errors.push("response.block_ttl_high_s must be <= max_block_ttl_s".to_string());
        }
        if !matches!(self.yara.mode.as_str(), "escalation_only" | "flow_end_subset" | "all_http") {
            errors.push("yara.mode must be escalation_only, flow_end_subset, or all_http".to_string());
        }
        if self.anomaly.sample_every_n_flows == 0 {
            errors.push("anomaly.sample_every_n_flows must be >= 1".to_string());
        }
        if self.behavior.max_entities == 0 {
            errors.push("behavior.max_entities must be >= 1".to_string());
        }
        if self.behavior.max_pairs == 0 {
            errors.push("behavior.max_pairs must be >= 1".to_string());
        }
        if self.behavior.max_peers_per_entity == 0 {
            errors.push("behavior.max_peers_per_entity must be >= 1".to_string());
        }
        if self.behavior.beacon_max_cv <= 0.0 {
            errors.push("behavior.beacon_max_cv must be > 0".to_string());
        }
        if self.behavior.beacon_min_interval_ms >= self.behavior.beacon_max_interval_ms {
            errors.push(
                "behavior.beacon_min_interval_ms must be < beacon_max_interval_ms".to_string(),
            );
        }
        if self.behavior.exfil_z_threshold <= 0.0 {
            errors.push("behavior.exfil_z_threshold must be > 0".to_string());
        }
        if self.behavior.dga_entropy_threshold <= 0.0 {
            errors.push("behavior.dga_entropy_threshold must be > 0".to_string());
        }
        if self.behavior.risk_alert_threshold <= 0.0 {
            errors.push("behavior.risk_alert_threshold must be > 0".to_string());
        }
        if self.correlation.window_s == 0 {
            errors.push("correlation.window_s must be >= 1".to_string());
        }
        if self.correlation.min_engines == 0 {
            errors.push("correlation.min_engines must be >= 1".to_string());
        }
        if self.correlation.min_tactics == 0 {
            errors.push("correlation.min_tactics must be >= 1".to_string());
        }
        if self.correlation.min_distinct_sources < 2 {
            errors.push("correlation.min_distinct_sources must be >= 2".to_string());
        }
        if self.correlation.max_entries == 0 {
            errors.push("correlation.max_entries must be >= 1".to_string());
        }
        if self.admin.enabled && self.admin.listen.parse::<std::net::SocketAddr>().is_err() {
            errors.push("admin.listen must be a valid socket address".to_string());
        }
        if self.sigma.max_state_entries == 0 {
            errors.push("sigma.max_state_entries must be >= 1".to_string());
        }
        if self.forensics.enabled && self.forensics.dir.trim().is_empty() {
            errors.push("forensics.dir must not be empty when forensics.enabled = true".to_string());
        }
        if self.forensics.ring_mb == 0 || self.forensics.ring_mb > 4096 {
            errors.push("forensics.ring_mb must be 1..=4096".to_string());
        }
        if self.forensics.max_files == 0 {
            errors.push("forensics.max_files must be >= 1".to_string());
        }
        if self.forensics.pre_seconds > 3600 || self.forensics.post_seconds > 3600 {
            errors.push("forensics.pre_seconds and post_seconds must be <= 3600".to_string());
        }
        if !matches!(self.forensics.min_severity.as_str(), "medium" | "high" | "critical") {
            errors.push("forensics.min_severity must be medium, high, or critical".to_string());
        }
        if self.pdns.max_entries == 0 || self.pdns.max_names_per_ip == 0 {
            errors.push("pdns.max_entries and pdns.max_names_per_ip must be >= 1".to_string());
        }
        if self.pdns.max_clients == 0 || self.pdns.max_domains == 0 {
            errors.push("pdns.max_clients and pdns.max_domains must be >= 1".to_string());
        }
        if self.pdns.min_ttl_s > self.pdns.max_ttl_s {
            errors.push("pdns.min_ttl_s must be <= pdns.max_ttl_s".to_string());
        }
        if self.pdns.nxdomain_window_s == 0 || self.pdns.nxdomain_min_queries == 0 {
            errors.push("pdns.nxdomain_window_s and pdns.nxdomain_min_queries must be >= 1".to_string());
        }
        if !(0.05..=1.0).contains(&self.pdns.nxdomain_ratio) {
            errors.push("pdns.nxdomain_ratio must be in 0.05..=1.0".to_string());
        }
        if self.pdns.fast_flux_window_s == 0 || self.pdns.fast_flux_min_ips < 2 {
            errors.push("pdns.fast_flux_window_s must be >= 1 and pdns.fast_flux_min_ips >= 2".to_string());
        }
        if self.pdns.max_reported_pairs == 0 {
            errors.push("pdns.max_reported_pairs must be >= 1".to_string());
        }
        if self.identity.window_s == 0 {
            errors.push("identity.window_s must be >= 1".to_string());
        }
        if self.identity.max_accounts == 0
            || self.identity.max_sources == 0
            || self.identity.max_account_peers == 0
        {
            errors.push("identity.max_accounts, max_sources and max_account_peers must be >= 1".to_string());
        }
        if self.identity.spray_min_accounts == 0
            || self.identity.bruteforce_min_failures == 0
            || self.identity.hop_min_sources == 0
        {
            errors.push("identity spray/bruteforce/hop thresholds must be >= 1".to_string());
        }
        if self.identity.max_ticket_lifetime_hours == 0 {
            errors.push("identity.max_ticket_lifetime_hours must be >= 1".to_string());
        }
        if self.network.max_fragments == 0 || self.network.max_frag_bytes < 68 {
            errors.push("network.max_fragments must be >= 1 and max_frag_bytes >= 68".to_string());
        }
        if self.network.frag_ttl_s == 0 || self.network.tunnel_budget > 2 {
            errors.push("network.frag_ttl_s must be >= 1 and tunnel_budget <= 2".to_string());
        }
        if self.response.reject_per_source_per_min == 0
            || self.response.reject_per_flow_max == 0
            || self.response.reject_global_per_sec == 0
        {
            errors.push("response.reject rate limits must be >= 1".to_string());
        }
        if !(self.behavior.robust_baseline_k > 0.0)
            || !(0.5..=1.0).contains(&self.behavior.ml_score_threshold)
            || self.behavior.ml_sustained_min == 0
            || self.behavior.robust_baseline_min_samples < 4
        {
            errors.push("behavior robust baseline / ml_outlier parameters invalid".to_string());
        }
        for s in &self.suppressions {
            if s.signature_id.trim().is_empty() {
                errors.push("suppressions.signature_id must not be empty".to_string());
            }
            for cidr in [&s.src_cidr, &s.dst_cidr].into_iter().flatten() {
                if !is_valid_cidr_str(cidr) {
                    errors.push(format!("suppressions: invalid CIDR '{}'", cidr));
                }
            }
        }
        if self.threat_feeds.enabled {
            if self.threat_feeds.interval_s == 0
                || self.threat_feeds.default_ttl_s == 0
                || self.threat_feeds.max_entries == 0
            {
                errors.push("threat_feeds interval_s, default_ttl_s, max_entries must be >= 1".to_string());
            }
            for f in &self.threat_feeds.feeds {
                if !matches!(f.kind.as_str(), "stix" | "taxii" | "misp")
                    || (!f.url.starts_with("http://") && !f.url.starts_with("https://"))
                {
                    errors.push(format!("threat_feeds feed '{}' needs kind stix|taxii|misp and http(s) url", f.name));
                }
            }
        }
        if self.integrity.enabled && self.integrity.manifest_path.trim().is_empty() {
            errors.push("integrity.manifest_path is required when integrity.enabled = true".to_string());
        }
        for t in &self.thresholds {
            if !matches!(t.track.as_str(), "by_src" | "by_dst" | "global") {
                errors.push(format!("threshold {}: track must be by_src, by_dst, or global", t.signature_id));
            }
            if t.limit == 0 || t.seconds == 0 {
                errors.push(format!("threshold {}: limit and seconds must be >= 1", t.signature_id));
            }
        }
        errors
    }
}

fn is_valid_cidr_str(s: &str) -> bool {
    let s = s.trim();
    if let Some((ip_s, p)) = s.split_once('/') {
        match (ip_s.trim().parse::<std::net::IpAddr>(), p.trim().parse::<u8>()) {
            (Ok(std::net::IpAddr::V4(_)), Ok(n)) => n <= 32,
            (Ok(std::net::IpAddr::V6(_)), Ok(n)) => n <= 128,
            _ => false,
        }
    } else {
        s.parse::<std::net::IpAddr>().is_ok()
    }
}

/// Pick a host profile from available parallelism (design.md §7.1).
pub fn detect_profile() -> &'static str {
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    match cores {
        0..=1 => "minimal",
        2..=4 => "balanced",
        5..=8 => "throughput",
        _ => "max",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let cfg = Config::default();
        assert!(cfg.validate().is_empty());
        assert_eq!(cfg.web.crs.paranoia_level, 1);
        assert_eq!(cfg.http.max_body_inspect_bytes, 131_072);
        assert_eq!(cfg.flow.max_concurrent_flows, 100_000);
    }

    #[test]
    fn parses_partial_toml_and_defaults_rest() {
        let cfg: Config = toml::from_str(
            r#"
            [capture]
            interface = "eth1"
            workers = 4

            [web.crs]
            paranoia_level = 2
            rule_pack = "/etc/phylax/crs.conf"

            [response]
            never_block_cidrs = ["10.0.0.0/8"]
            "#,
        )
        .unwrap();
        assert_eq!(cfg.capture.interface, "eth1");
        assert_eq!(cfg.capture.workers, 4);
        assert_eq!(cfg.web.crs.paranoia_level, 2);
        assert_eq!(cfg.web.crs.inbound_threshold, 5);
        assert_eq!(cfg.response.never_block_cidrs, vec!["10.0.0.0/8"]);
        assert!(cfg.validate().is_empty());
    }

    #[test]
    fn unknown_keys_are_errors() {
        let err = toml::from_str::<Config>("[capture]\nbogus_key = 1\n").unwrap_err();
        assert!(err.to_string().contains("bogus_key"), "{}", err);
    }

    #[test]
    fn validate_catches_bad_values() {
        let mut cfg = Config::default();
        cfg.capture.workers = 0;
        cfg.web.crs.paranoia_level = 9;
        cfg.response.block_ttl_low_s = 9999;
        cfg.yara.mode = "nope".to_string();
        let errs = cfg.validate();
        assert!(errs.iter().any(|e| e.contains("workers")));
        assert!(errs.iter().any(|e| e.contains("paranoia_level")));
        assert!(errs.iter().any(|e| e.contains("block_ttl_low_s")));
        assert!(errs.iter().any(|e| e.contains("yara.mode")));
    }
}
