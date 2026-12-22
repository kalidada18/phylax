use std::collections::HashMap;
use std::net::IpAddr;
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
        format!(
            concat!(
                "{{",
                "\"ts\":{},\"event_id\":{},\"severity\":\"{}\",\"category\":{},\"source_engine\":{},",
                "\"src\":\"{}\",\"dst\":\"{}\",\"sport\":{},\"dport\":{},\"proto\":{},",
                "\"http_method\":{},\"http_uri\":{},\"http_status\":{},",
                "\"signature_id\":{},\"signature_name\":{},\"mitre_technique\":{},",
                "\"host_id\":{},\"sensor_version\":{},\"rule_pack_version\":{}",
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
            json_opt(&self.http_method),
            json_opt(&self.http_uri),
            http_status,
            json_str(&self.signature_id),
            json_str(&self.signature_name),
            json_opt(&self.mitre_technique),
            json_str(&self.host_id),
            json_str(&self.sensor_version),
            json_str(&self.rule_pack_version),
        )
    }
}

pub struct EventSink {
    dedupe_window: Duration,
    host_id: String,
    sensor_version: String,
    rule_pack_version: String,
    last_emit: HashMap<(String, IpAddr, IpAddr, u8), Instant>,
    suppressed: u64,
    next_id: u64,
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
        }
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

        // ponytail: O(n) prune per emit, fine while the dedupe table is small; cap/LRU if it grows.
        self.last_emit
            .retain(|_, t| t.elapsed() < self.dedupe_window);

        let key = (ev.signature_id.clone(), ev.src, ev.dst, ev.proto);
        if self.last_emit.contains_key(&key) {
            self.suppressed += 1;
            return false;
        }
        self.last_emit.insert(key, Instant::now());
        println!("{}", ev.to_json());
        true
    }

    pub fn deduped_count(&self) -> u64 {
        self.suppressed
    }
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
            assert_eq!(s.as_str(), *n);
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
}
