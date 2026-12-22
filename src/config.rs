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
    pub yara: YaraConfig,
    pub admin: AdminConfig,
    pub ioc: IocConfig,
    pub sigma: SigmaConfig,
    pub output: OutputConfig,
    #[serde(default)]
    pub thresholds: Vec<ThresholdConfig>,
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

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct YaraConfig {
    pub enabled: bool,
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
        if self.admin.enabled && self.admin.listen.parse::<std::net::SocketAddr>().is_err() {
            errors.push("admin.listen must be a valid socket address".to_string());
        }
        if self.sigma.max_state_entries == 0 {
            errors.push("sigma.max_state_entries must be >= 1".to_string());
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
