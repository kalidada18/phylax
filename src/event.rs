use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::net::{IpAddr, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone, Debug)]
pub struct Event {
    pub ts: u64, // unix epoch ms; 0 => sink fills with now_ms()
    pub event_id: u64, // always overwritten by sink with a monotonic id starting at 1
    pub severity: Severity,
    pub category: String,       // e.g. "web_attack", "protocol_abuse", "ioc", "flow"
    pub source_engine: String,  // e.g. "crs-lite", "http", "ioc", "flow"
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub proto: u8, // IP protocol number (6 TCP, 17 UDP)
    pub flow_id: Option<u64>,
    pub community_id: Option<String>,
    pub http_method: Option<String>,
    pub http_uri: Option<String>,
    pub http_status: Option<u16>,
    pub signature_id: String,
    pub signature_name: String,
    pub mitre_technique: Option<String>,
    pub host_id: String,           // filled if empty by sink
    pub sensor_version: String,    // filled if empty by sink
    pub rule_pack_version: String, // filled if empty by sink
}

fn json_str(s: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt(s: &Option<String>) -> String {
    match s {
        Some(v) => json_str(v),
        None => "null".to_string(),
    }
}

impl Event {
    pub fn to_json(&self) -> String {
        let http_status = self
            .http_status
            .map_or_else(|| "null".to_string(), |v| v.to_string());
        let flow_id = self
            .flow_id
            .map_or_else(|| "null".to_string(), |v| v.to_string());
        format!(
            concat!(
                "{{",
                "\"ts\":{},\"event_id\":{},\"severity\":\"{}\",\"category\":{},\"source_engine\":{},",
                "\"src\":\"{}\",\"dst\":\"{}\",\"sport\":{},\"dport\":{},\"proto\":{},",
                "\"flow_id\":{},\"community_id\":{},",
                "\"http_method\":{},\"http_uri\":{},\"http_status\":{},",
                "\"signature_id\":{},\"signature_name\":{},\"mitre_technique\":{},",
                "\"host_id\":{},\"sensor_version\":{},\"rule_pack_version\":{},",
                "\"event_type\":\"alert\",\"alert\":{{\"action\":\"alert\",\"gid\":1,\"signature_id\":{},",
                "\"signature\":{},\"category\":{},\"severity\":{},\"mitre_technique\":{}}}",
                "}}"
            ),
            self.ts,
            self.event_id,
            self.severity.as_str(),
            json_str(&self.category),
            json_str(&self.source_engine),
            self.src,
            self.dst,
            self.sport,
            self.dport,
            self.proto,
            flow_id,
            json_opt(&self.community_id),
            json_opt(&self.http_method),
            json_opt(&self.http_uri),
            http_status,
            json_str(&self.signature_id),
            json_str(&self.signature_name),
            json_opt(&self.mitre_technique),
            json_str(&self.host_id),
            json_str(&self.sensor_version),
            json_str(&self.rule_pack_version),
            json_str(&self.signature_id),
            json_str(&self.signature_name),
            json_str(classification(&self.category)),
            priority(self.severity),
            json_opt(&self.mitre_technique),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThresholdTrack {
    BySrc,
    ByDst,
    Global,
}

#[derive(Clone, Debug)]
pub struct ThresholdRule {
    pub signature_id: String,
    pub track: ThresholdTrack,
    pub limit: u32,
    pub seconds: u64,
}

struct FileSink {
    path: PathBuf,
    writer: BufWriter<File>,
    rotate_bytes: u64,
    keep: usize,
    written: u64,
}

pub struct EventSink {
    dedupe_window: Duration,
    host_id: String,
    sensor_version: String,
    rule_pack_version: String,
    last_emit: HashMap<(String, IpAddr, IpAddr, u8), Instant>,
    suppressed: u64,
    next_id: u64,
    alert_log: Option<BufWriter<File>>,
    threshold_rules: Vec<ThresholdRule>,
    threshold_windows: HashMap<(String, String), (Instant, u32)>,
    file_sink: Option<FileSink>,
    syslog: Option<UdpSocket>,
}

impl EventSink {
    pub fn new(
        dedupe_window: Duration,
        host_id: String,
        sensor_version: String,
        rule_pack_version: String,
    ) -> Self {
        Self {
            dedupe_window,
            host_id,
            sensor_version,
            rule_pack_version,
            last_emit: HashMap::new(),
            suppressed: 0,
            next_id: 0,
            alert_log: None,
            threshold_rules: Vec::new(),
            threshold_windows: HashMap::new(),
            file_sink: None,
            syslog: None,
        }
    }

    pub fn set_thresholds(&mut self, rules: Vec<ThresholdRule>) {
        self.threshold_rules = rules;
    }

    /// Open (append) a JSONL event file with optional gzip rotation.
    pub fn set_file_sink(&mut self, path: &Path, rotate_mb: u64, keep: usize) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let written = file.metadata().map(|m| m.len()).unwrap_or(0);
        self.file_sink = Some(FileSink {
            path: path.to_path_buf(),
            writer: BufWriter::new(file),
            rotate_bytes: rotate_mb * 1024 * 1024,
            keep,
            written,
        });
        Ok(())
    }

    /// Send RFC 5424-ish alert lines over UDP. Resolves `target` ("host:port").
    pub fn set_syslog(&mut self, target: &str) -> std::io::Result<()> {
        let addr = target
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no address"))?;
        let sock = UdpSocket::bind("0.0.0.0:0")?;
        sock.connect(addr)?;
        self.syslog = Some(sock);
        Ok(())
    }

    /// Open (append) a Suricata fast.log-style alert file. Creates parent directories.
    pub fn set_alert_log(&mut self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        self.alert_log = Some(BufWriter::new(file));
        Ok(())
    }

    /// Fill defaults (ts, event_id, host_id, sensor_version, rule_pack_version if empty/0),
    /// dedupe by (signature_id, src, dst, proto) within dedupe_window,
    /// print JSON line to stdout if not a duplicate. Returns true if printed, false if suppressed.
    pub fn emit(&mut self, mut ev: Event) -> bool {
        if ev.ts == 0 {
            ev.ts = now_ms();
        }
        if ev.host_id.is_empty() {
            ev.host_id = self.host_id.clone();
        }
        if ev.sensor_version.is_empty() {
            ev.sensor_version = self.sensor_version.clone();
        }
        if ev.rule_pack_version.is_empty() {
            ev.rule_pack_version = self.rule_pack_version.clone();
        }
        self.next_id += 1;
        ev.event_id = self.next_id;

        // Threshold rules override default dedupe for matching signatures.
        let threshold = self
            .threshold_rules
            .iter()
            .find(|r| r.signature_id == ev.signature_id)
            .map(|r| (r.track, r.limit, r.seconds));
        if let Some((track, limit, seconds)) = threshold {
            let tracked = match track {
                ThresholdTrack::BySrc => ev.src.to_string(),
                ThresholdTrack::ByDst => ev.dst.to_string(),
                ThresholdTrack::Global => String::new(),
            };
            let key = (ev.signature_id.clone(), tracked);
            let now = Instant::now();
            let (start, count) = match self.threshold_windows.get(&key) {
                Some(&(start, count)) if start.elapsed() < Duration::from_secs(seconds) => {
                    (start, count)
                }
                _ => (now, 0),
            };
            if count >= limit {
                self.threshold_windows.insert(key, (start, count));
                self.suppressed += 1;
                return false;
            }
            self.threshold_windows.insert(key, (start, count + 1));
            // ponytail: linear retain only when map grows past 50k; per-rule scan is fine at this size.
            if self.threshold_windows.len() > 50_000 {
                let rules = &self.threshold_rules;
                self.threshold_windows.retain(|k, (start, _)| {
                    rules
                        .iter()
                        .find(|r| r.signature_id == k.0)
                        .map_or(false, |r| start.elapsed() < Duration::from_secs(r.seconds))
                });
            }
        } else {
            // ponytail: O(n) prune per emit, fine while the dedupe table is small; cap/LRU if it grows.
            self.last_emit
                .retain(|_, t| t.elapsed() < self.dedupe_window);

            let key = (ev.signature_id.clone(), ev.src, ev.dst, ev.proto);
            if self.last_emit.contains_key(&key) {
                self.suppressed += 1;
                return false;
            }
            self.last_emit.insert(key, Instant::now());
        }

        let json = ev.to_json();
        println!("{}", json);
        let mut need_rotate = false;
        if let Some(sink) = self.file_sink.as_mut() {
            let mut line = json;
            line.push('\n');
            if sink.writer.write_all(line.as_bytes()).is_ok() {
                let _ = sink.writer.flush();
                sink.written += line.len() as u64;
            }
            need_rotate = sink.rotate_bytes > 0 && sink.written >= sink.rotate_bytes;
        }
        if need_rotate {
            if let Some(s) = self.file_sink.take() {
                self.file_sink = rotate_file(s);
            }
        }
        if !ev.category.starts_with("response") {
            if let Some(w) = self.alert_log.as_mut() {
                let line = suricata_fast_line(&ev);
                if writeln!(w, "{}", line).is_ok() {
                    let _ = w.flush();
                }
            }
            if let Some(sock) = self.syslog.as_ref() {
                let line = syslog_line(&ev);
                let _ = sock.send(line.as_bytes());
            }
        }
        true
    }

    pub fn deduped_count(&self) -> u64 {
        self.suppressed
    }
}

/// Suricata fast.log-compatible single alert line:
/// `MM/DD/YYYY-HH:MM:SS.ffffff  [**] [1:<sid>:1] <msg> [**] [Classification: <cat>] [Priority: <p>] {TCP} src:port -> dst:port`
pub fn suricata_fast_line(ev: &Event) -> String {
    format!(
        "{}  [**] [1:{}:1] {} [**] [Classification: {}] [Priority: {}] {{{}}} {}:{} -> {}:{}",
        fast_timestamp(ev.ts),
        suricata_sid(&ev.signature_id),
        ev.signature_name,
        classification(&ev.category),
        priority(ev.severity),
        proto_name(ev.proto),
        ev.src,
        ev.sport,
        ev.dst,
        ev.dport
    )
}

fn rotated_path(path: &Path, i: usize) -> PathBuf {
    PathBuf::from(format!("{}.{}.gz", path.display(), i))
}

/// Compress current file to `{path}.1.gz`, shift older generations, reopen fresh.
fn rotate_file(s: FileSink) -> Option<FileSink> {
    let FileSink { path, mut writer, rotate_bytes, keep, .. } = s;
    let _ = writer.flush();
    drop(writer);
    if keep > 0 {
        // ponytail: reads the whole log into memory during rotation; fine at MiB scale.
        let compressed = std::fs::read(&path).and_then(|bytes| {
            use flate2::write::GzEncoder;
            use flate2::Compression;
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&bytes)?;
            enc.finish()
        });
        match compressed {
            Ok(gz) => {
                let oldest = rotated_path(&path, keep);
                if oldest.exists() {
                    let _ = std::fs::remove_file(&oldest);
                }
                for i in (1..keep).rev() {
                    let from = rotated_path(&path, i);
                    if from.exists() {
                        let _ = std::fs::rename(&from, rotated_path(&path, i + 1));
                    }
                }
                if let Err(e) = std::fs::write(rotated_path(&path, 1), gz) {
                    eprintln!("phylax: event log rotation write failed: {}", e);
                }
                if let Err(e) = std::fs::remove_file(&path) {
                    eprintln!("phylax: event log rotation remove failed: {}", e);
                }
            }
            Err(e) => eprintln!("phylax: event log rotation compress failed: {}", e),
        }
    }
    match OpenOptions::new().create(true).write(true).truncate(true).open(&path) {
        Ok(f) => Some(FileSink {
            path,
            writer: BufWriter::new(f),
            rotate_bytes,
            keep,
            written: 0,
        }),
        Err(e) => {
            eprintln!("phylax: event log reopen failed: {}", e);
            None
        }
    }
}

fn single_line(s: &str) -> String {
    s.chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect()
}

/// RFC 5424-ish syslog line for a UDP collector.
pub fn syslog_line(ev: &Event) -> String {
    let host = if ev.host_id.is_empty() {
        "-".to_string()
    } else {
        single_line(&ev.host_id)
    };
    format!(
        "<134>1 {} {} phylax {} {} - {}",
        iso8601(ev.ts),
        host,
        std::process::id(),
        single_line(&ev.signature_id),
        single_line(&suricata_fast_line(ev))
    )
}

/// UTC ISO8601 timestamp `YYYY-MM-DDTHH:MM:SS.mmmZ`.
fn iso8601(ts_ms: u64) -> String {
    let secs = (ts_ms / 1000) as i64;
    let millis = ts_ms % 1000;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y,
        m,
        d,
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60,
        millis
    )
}

fn priority(s: Severity) -> u8 {
    match s {
        Severity::Critical | Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low | Severity::Info => 3,
    }
}

fn proto_name(proto: u8) -> &'static str {
    match proto {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        _ => "IP",
    }
}

fn classification(category: &str) -> &'static str {
    match category {
        "web_attack" => "Web Application Attack",
        "web_shadow" => "Shadow Rule Match",
        "protocol_abuse" => "Protocol Abuse",
        "sigma" => "Sigma Rule Match",
        "ioc" => "Threat Intel Match",
        "payload" => "Payload Signature",
        "anomaly" => "Behavioral Anomaly",
        "behavior" => "Network Behavioral Detection",
        "response" => "Response Action",
        _ => "Misc Activity",
    }
}

fn suricata_sid(signature_id: &str) -> u32 {
    if let Ok(n) = signature_id.parse::<u32>() {
        return n;
    }
    let mut h: u32 = 2166136261;
    for b in signature_id.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    0x4000_0000 | (h & 0x3fff_ffff)
}

/// UTC fast.log timestamp `MM/DD/YYYY-HH:MM:SS.ffffff`.
fn fast_timestamp(ts_ms: u64) -> String {
    let secs = (ts_ms / 1000) as i64;
    let micros = (ts_ms % 1000) * 1000;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    format!(
        "{:02}/{:02}/{:04}-{:02}:{:02}:{:02}.{:06}",
        m, d, y, hh, mm, ss, micros
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Event {
        Event {
            ts: 1_700_000_000_000,
            event_id: 0,
            severity: Severity::High,
            category: "web_attack".to_string(),
            source_engine: "crs-lite".to_string(),
            src: "1.2.3.4".parse().unwrap(),
            dst: "10.0.0.1".parse().unwrap(),
            sport: 12345,
            dport: 80,
            proto: 6,
            flow_id: None,
            community_id: None,
            http_method: Some("GET".to_string()),
            http_uri: Some("/x".to_string()),
            http_status: Some(404),
            signature_id: "942100".to_string(),
            signature_name: "SQLi".to_string(),
            mitre_technique: None,
            host_id: String::new(),
            sensor_version: String::new(),
            rule_pack_version: String::new(),
        }
    }

    #[test]
    fn severity_order_and_names() {
        let all = [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ];
        let names = ["info", "low", "medium", "high", "critical"];
        for (s, n) in all.iter().zip(names) {
            assert_eq!(s.as_str(), n);
        }
        assert!(all.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn to_json_fields_and_escaping() {
        let mut ev = sample();
        ev.signature_name = "a\"b\nc\\d".to_string();
        let j = ev.to_json();
        for key in [
            "\"ts\":1700000000000",
            "\"event_id\":0",
            "\"severity\":\"high\"",
            "\"src\":\"1.2.3.4\"",
            "\"http_method\":\"GET\"",
            "\"http_status\":404",
            "\"mitre_technique\":null",
            "\"host_id\":\"\"",
        ] {
            assert!(j.contains(key), "missing {key} in {j}");
        }
        assert!(j.contains(r#""signature_name":"a\"b\nc\\d""#), "{j}");
        assert!(j.starts_with('{') && j.ends_with('}'));
        assert!(!j.contains('\n'));
    }

    #[test]
    fn suricata_fast_line_format() {
        let ev = sample();
        let line = suricata_fast_line(&ev);
        assert!(line.starts_with("11/14/2023-22:13:20.000000  [**] [1:942100:1] SQLi"), "{}", line);
        assert!(line.contains("[Classification: Web Application Attack]"), "{}", line);
        assert!(line.contains("[Priority: 1]"), "{}", line);
        assert!(line.ends_with("{TCP} 1.2.3.4:12345 -> 10.0.0.1:80"), "{}", line);

        let mut sigma = sample();
        sigma.category = "sigma".to_string();
        sigma.signature_id = "phylax-demo-scanner".to_string();
        sigma.severity = Severity::Medium;
        sigma.proto = 17;
        let line = suricata_fast_line(&sigma);
        assert!(line.contains("[Classification: Sigma Rule Match]"), "{}", line);
        assert!(line.contains("[Priority: 2]"), "{}", line);
        assert!(line.contains("{UDP}"), "{}", line);
        let sid_part = line.split("[1:").nth(1).unwrap().split(':').next().unwrap();
        assert!(sid_part.parse::<u32>().unwrap() >= 0x4000_0000, "{}", line);
    }

    #[test]
    fn alert_log_file_written_for_alerts_not_responses() {
        let dir = std::env::temp_dir().join(format!("phylax-alertlog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("alerts.log");
        let mut sink = EventSink::new(
            Duration::from_secs(60),
            "host".into(),
            "0.1.0".into(),
            "rp".into(),
        );
        sink.set_alert_log(&path).unwrap();
        assert!(sink.emit(sample()));
        let mut resp = sample();
        resp.category = "response".to_string();
        resp.signature_id = "response.block".to_string();
        resp.src = "9.9.9.9".parse().unwrap();
        assert!(sink.emit(resp));
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("[1:942100:1] SQLi"), "{}", content);
        assert_eq!(content.lines().count(), 1, "{}", content);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sink_dedupes_within_window() {
        let mut sink = EventSink::new(
            Duration::from_secs(60),
            "host-1".into(),
            "0.1.0".into(),
            "rp-1".into(),
        );
        let ev = sample();
        assert!(sink.emit(ev.clone()));
        assert!(!sink.emit(ev.clone()));
        assert_eq!(sink.deduped_count(), 1);
        let mut other = ev.clone();
        other.src = "9.9.9.9".parse().unwrap();
        assert!(sink.emit(other));
        assert_eq!(sink.deduped_count(), 1);
    }

    #[test]
    fn to_json_includes_eve_alert_fields() {
        let mut ev = sample();
        ev.flow_id = Some(42);
        ev.community_id = Some("1:abc".to_string());
        let j = ev.to_json();
        for key in [
            "\"event_type\":\"alert\"",
            "\"flow_id\":42",
            "\"community_id\":\"1:abc\"",
            "\"alert\":{\"action\":\"alert\",\"gid\":1,\"signature_id\":\"942100\",\"signature\":\"SQLi\",\"category\":\"Web Application Attack\",\"severity\":1,\"mitre_technique\":null}",
        ] {
            assert!(j.contains(key), "missing {key} in {j}");
        }
        let ev2 = sample();
        let j2 = ev2.to_json();
        assert!(j2.contains("\"flow_id\":null"), "{j2}");
        assert!(j2.contains("\"community_id\":null"), "{j2}");
    }

    #[test]
    fn threshold_rule_limits_and_tracks() {
        let mut sink = EventSink::new(
            Duration::from_secs(60),
            "host".into(),
            "0.1.0".into(),
            "rp".into(),
        );
        sink.set_thresholds(vec![ThresholdRule {
            signature_id: "942100".into(),
            track: ThresholdTrack::BySrc,
            limit: 2,
            seconds: 60,
        }]);
        let ev = sample();
        assert!(sink.emit(ev.clone()));
        assert!(sink.emit(ev.clone()));
        assert!(!sink.emit(ev.clone()));
        assert_eq!(sink.deduped_count(), 1);
        let mut other = ev.clone();
        other.src = "5.5.5.5".parse().unwrap();
        assert!(sink.emit(other));
        // Signature without a threshold rule keeps default dedupe.
        let mut unruled = sample();
        unruled.signature_id = "900000".into();
        assert!(sink.emit(unruled.clone()));
        assert!(!sink.emit(unruled));
    }

    #[test]
    fn file_sink_writes_json_lines() {
        let dir = std::env::temp_dir().join(format!("phylax-filesink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("events.jsonl");
        let mut sink = EventSink::new(
            Duration::from_secs(60),
            "host".into(),
            "0.1.0".into(),
            "rp".into(),
        );
        sink.set_file_sink(&path, 0, 2).unwrap();
        assert!(sink.emit(sample()));
        let mut second = sample();
        second.src = "8.8.8.8".parse().unwrap();
        assert!(sink.emit(second));
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content.lines().count(), 2, "{}", content);
        assert!(content.contains("\"signature_name\":\"SQLi\""), "{}", content);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_sink_rotates_and_gzips() {
        use flate2::read::GzDecoder;
        use std::io::Read as _;
        let dir = std::env::temp_dir().join(format!("phylax-rotate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("events.jsonl");
        let mut sink = EventSink::new(
            Duration::from_secs(60),
            "host".into(),
            "0.1.0".into(),
            "rp".into(),
        );
        sink.set_file_sink(&path, 1, 2).unwrap();
        let mut ev = sample();
        ev.signature_name = "x".repeat(300_000);
        assert!(sink.emit(ev.clone()));
        ev.src = "8.8.8.8".parse().unwrap();
        assert!(sink.emit(ev));
        let gz_path = dir.join("events.jsonl.1.gz");
        assert!(gz_path.exists(), "rotated file missing");
        assert!(path.exists(), "new active file missing");
        let mut gz = GzDecoder::new(std::fs::File::open(&gz_path).unwrap());
        let mut out = String::new();
        gz.read_to_string(&mut out).unwrap();
        assert!(out.contains(&"x".repeat(100)), "gunzipped content missing payload");
        assert_eq!(out.lines().count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn syslog_line_format() {
        let ev = sample();
        let line = syslog_line(&ev);
        assert!(line.starts_with("<134>1 "), "{}", line);
        assert!(line.contains("2023-11-14T22:13:20.000Z"), "{}", line);
        assert!(line.contains(" 942100 - "), "{}", line);
        assert!(line.contains("[1:942100:1] SQLi"), "{}", line);
        assert!(!line.contains('\n'));
    }

    #[test]
    fn syslog_udp_roundtrip_skips_responses() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let mut sink = EventSink::new(
            Duration::from_secs(60),
            "host".into(),
            "0.1.0".into(),
            "rp".into(),
        );
        sink.set_syslog(&addr.to_string()).unwrap();
        assert!(sink.emit(sample()));
        sock.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let mut buf = [0u8; 2048];
        let (n, _) = sock.recv_from(&mut buf).unwrap();
        let got = String::from_utf8_lossy(&buf[..n]);
        assert!(got.contains("[1:942100:1]"), "{}", got);

        let mut resp = sample();
        resp.category = "response".into();
        resp.signature_id = "response.block".into();
        resp.src = "9.9.9.9".parse().unwrap();
        assert!(sink.emit(resp));
        assert!(sock.recv_from(&mut buf).is_err(), "response event should not be sent");
    }
}
