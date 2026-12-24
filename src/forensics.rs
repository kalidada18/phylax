use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::config::ForensicsConfig;
use crate::event::{now_ms, Severity};
use crate::packet::FlowKey;
use crate::pcap::PcapWriter;

const MAX_ACTIVE_CAPTURES: usize = 64;

fn same_flow_bidi(a: &FlowKey, b: &FlowKey) -> bool {
    a.proto == b.proto
        && ((a.src == b.src && a.dst == b.dst && a.sport == b.sport && a.dport == b.dport)
            || (a.src == b.dst && a.dst == b.src && a.sport == b.dport && a.dport == b.sport))
}

fn severity_rank(s: &str) -> Severity {
    match s {
        "medium" => Severity::Medium,
        "critical" => Severity::Critical,
        _ => Severity::High,
    }
}

fn safe_token(s: &str, max_len: usize) -> String {
    let out: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
        .take(max_len)
        .collect();
    if out.is_empty() { "event".to_string() } else { out }
}

struct RingEntry {
    ts_ms: u64,
    key: FlowKey,
    frame: Vec<u8>,
}

struct ActiveCapture {
    flow: FlowKey,
    writer: PcapWriter,
    until: Instant,
    path: PathBuf,
}

/// Bounded packet ring + alert-triggered pcap capture.
///
/// Keeps `ring_mb` of recent frames in RAM. On `trigger`, writes pre-trigger
/// frames for that flow (both directions) to a pcap file and keeps appending
/// post-trigger frames for `post_seconds`.
pub struct ForensicRing {
    cfg: ForensicsConfig,
    min_severity: Severity,
    ring_bytes_cap: usize,
    ring: VecDeque<RingEntry>,
    ring_bytes: usize,
    active: Vec<ActiveCapture>,
    created: VecDeque<PathBuf>,
}

impl ForensicRing {
    pub fn new(cfg: &ForensicsConfig) -> Self {
        let ring_mb = cfg.ring_mb.clamp(1, 4096);
        Self {
            min_severity: severity_rank(&cfg.min_severity),
            ring_bytes_cap: (ring_mb as usize).saturating_mul(1024 * 1024),
            cfg: cfg.clone(),
            ring: VecDeque::new(),
            ring_bytes: 0,
            active: Vec::new(),
            created: VecDeque::new(),
        }
    }

    pub fn enabled(&self) -> bool {
        self.cfg.enabled
    }

    pub fn severity_enabled(&self, sev: Severity) -> bool {
        self.cfg.enabled && sev >= self.min_severity
    }

    pub fn on_packet(&mut self, key: &FlowKey, frame: &[u8]) {
        self.on_packet_at(key, now_ms(), frame, Instant::now());
    }

    fn on_packet_at(&mut self, key: &FlowKey, ts_ms: u64, frame: &[u8], now: Instant) {
        if !self.cfg.enabled || frame.is_empty() {
            return;
        }
        self.close_expired(now);

        self.ring.push_back(RingEntry {
            ts_ms,
            key: *key,
            frame: frame.to_vec(),
        });
        self.ring_bytes += frame.len();
        while self.ring_bytes > self.ring_bytes_cap {
            match self.ring.pop_front() {
                Some(old) => self.ring_bytes = self.ring_bytes.saturating_sub(old.frame.len()),
                None => break,
            }
        }

        for cap in self.active.iter_mut() {
            if same_flow_bidi(&cap.flow, key) {
                if cap.writer.write_packet(ts_ms, frame).is_err() {
                    cap.until = now; // close on next sweep
                }
            }
        }
    }

    /// Capture pre-trigger evidence and start post-trigger capture. Returns the file path.
    pub fn trigger(&mut self, key: &FlowKey, signature_id: &str) -> Option<PathBuf> {
        self.trigger_at(key, signature_id, Instant::now(), now_ms())
    }

    fn trigger_at(
        &mut self,
        key: &FlowKey,
        signature_id: &str,
        now: Instant,
        wall_ms: u64,
    ) -> Option<PathBuf> {
        if !self.cfg.enabled {
            return None;
        }
        let dir = PathBuf::from(&self.cfg.dir);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            eprintln!("phylax: forensics mkdir {}: {} (forensic capture skipped)", dir.display(), e);
            return None;
        }

        self.close_expired(now);
        let cutoff_ms = wall_ms.saturating_sub(self.cfg.pre_seconds.saturating_mul(1000));
        let file_name = format!(
            "phylax-{}-{}-{}.pcap",
            wall_ms,
            safe_token(signature_id, 80),
            key.src
        );
        let path = dir.join(file_name);

        let mut writer = match PcapWriter::create(&path) {
            Ok(w) => w,
            Err(e) => {
                eprintln!("phylax: forensics create {}: {} (skipped)", path.display(), e);
                return None;
            }
        };
        for entry in self.ring.iter() {
            if entry.ts_ms >= cutoff_ms && same_flow_bidi(&entry.key, key) {
                if writer.write_packet(entry.ts_ms, &entry.frame).is_err() {
                    eprintln!("phylax: forensics write {} failed; stopping pre-trigger dump", path.display());
                    break;
                }
            }
        }
        if let Err(e) = writer.flush() {
            eprintln!("phylax: forensics flush {}: {}", path.display(), e);
            return None;
        }

        let until = now + Duration::from_secs(self.cfg.post_seconds.max(1));
        if self.active.len() < MAX_ACTIVE_CAPTURES {
            self.active.push(ActiveCapture {
                flow: *key,
                writer,
                until,
                path: path.clone(),
            });
        }

        self.created.push_back(path.clone());
        let max_files = self.cfg.max_files.max(1);
        let mut idx = 0;
        while self.created.len() > max_files && idx < self.created.len() {
            let p = &self.created[idx];
            if self.active.iter().any(|c| &c.path == p) {
                idx += 1;
                continue;
            }
            if let Some(old) = self.created.remove(idx) {
                let _ = std::fs::remove_file(&old);
            }
        }
        Some(path)
    }

    fn close_expired(&mut self, now: Instant) {
        let mut i = 0;
        while i < self.active.len() {
            if self.active[i].until <= now {
                let mut cap = self.active.swap_remove(i);
                let _ = cap.writer.flush();
            } else {
                i += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::PcapReader;
    use std::net::{IpAddr, Ipv4Addr};

    fn cfg(dir: &std::path::Path) -> ForensicsConfig {
        ForensicsConfig {
            enabled: true,
            dir: dir.to_string_lossy().into_owned(),
            ring_mb: 1,
            pre_seconds: 10,
            post_seconds: 10,
            max_files: 10,
            min_severity: "high".to_string(),
        }
    }

    fn key(a: u8, b: u8, sa: u16, da: u16) -> FlowKey {
        FlowKey {
            src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, a)),
            dst: IpAddr::V4(Ipv4Addr::new(10, 0, 0, b)),
            sport: sa,
            dport: da,
            proto: 6,
        }
    }

    #[test]
    fn captures_pre_and_post_trigger_packets_in_both_directions() {
        let dir = std::env::temp_dir().join(format!("phylax-fx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let t0 = Instant::now();
        let mut r = ForensicRing::new(&cfg(&dir));

        let fwd = key(1, 2, 12345, 443);
        let rev = key(2, 1, 443, 12345);
        let other = key(9, 2, 5555, 443);

        r.on_packet_at(&fwd, 1_000, &[1; 64], t0);
        r.on_packet_at(&rev, 1_500, &[2; 64], t0 + Duration::from_millis(500));
        r.on_packet_at(&other, 1_600, &[3; 64], t0 + Duration::from_millis(600));

        let path = r.trigger_at(&fwd, "crs/942100 x", t0 + Duration::from_secs(1), 1_800).unwrap();
        assert!(path.file_name().unwrap().to_string_lossy().contains("crs_942100_x"));

        // Post-trigger packets (both directions, plus an unrelated flow)
        r.on_packet_at(&rev, 2_000, &[4; 64], t0 + Duration::from_secs(2));
        r.on_packet_at(&other, 2_100, &[5; 64], t0 + Duration::from_secs(2));
        // Expire active capture, then send one more matching packet -> must NOT be written
        r.on_packet_at(&fwd, 3_000, &[6; 64], t0 + Duration::from_secs(20));

        let mut reader = PcapReader::open(&path).unwrap();
        let mut sizes = Vec::new();
        while let Some((_ts, data)) = reader.next_packet().unwrap() {
            sizes.push(data[0]);
        }
        assert_eq!(sizes, vec![1, 2, 4], "only matching packets before expiry");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn prunes_oldest_files_and_respects_severity_and_disabled() {
        let dir = std::env::temp_dir().join(format!("phylax-fx-prune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut c = cfg(&dir);
        c.max_files = 2;
        c.post_seconds = 1;
        let mut r = ForensicRing::new(&c);
        let k = key(1, 2, 1234, 80);
        r.on_packet(&k, &[0u8; 32]);

        assert!(r.severity_enabled(Severity::High));
        assert!(r.severity_enabled(Severity::Critical));
        assert!(!r.severity_enabled(Severity::Medium));

        let t0 = Instant::now();
        for i in 0..6u64 {
            // Distinct source IPs so filenames never collide within one millisecond
            let ki = key(10 + i as u8, 2, 1234, 80);
            r.trigger_at(&ki, "sig", t0 + Duration::from_secs(2 * i), 10_000 + i).unwrap();
        }
        let remaining = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(remaining, 2, "expected max_files=2 files in dir, found {}", remaining);

        let mut off = ForensicRing::new(&ForensicsConfig { enabled: false, ..c });
        assert!(off.trigger(&k, "sig").is_none());
        assert!(!off.severity_enabled(Severity::Critical));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ring_drops_oldest_bytes_over_budget() {
        let dir = std::env::temp_dir().join(format!("phylax-fx-ring-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut r = ForensicRing::new(&cfg(&dir));
        let k = key(1, 2, 1234, 80);
        let big = vec![7u8; 600 * 1024];
        r.on_packet(&k, &big);
        r.on_packet(&k, &big);
        assert!(r.ring_bytes <= r.ring_bytes_cap);
        assert!(r.ring.len() < 3);
        let _ = std::fs::remove_dir_all(dir);
    }
}
