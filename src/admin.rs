use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Default)]
pub struct Counters {
    packets: AtomicU64,
    flows: AtomicU64,
    stored_flows: AtomicU64,
    events_emitted: AtomicU64,
    events_deduped: AtomicU64,
    events_suppressed: AtomicU64,
    rejects: AtomicU64,
    crs_hits: AtomicU64,
    sigma_hits: AtomicU64,
    shadow_hits: AtomicU64,
    ioc_hits: AtomicU64,
    blocks: AtomicU64,
    blocks_refused: AtomicU64,
    yara_hits: AtomicU64,
    yara_skips: AtomicU64,
    anomaly_hits: AtomicU64,
    behavior_hits: AtomicU64,
    rule_reloads: AtomicU64,
    ring_drops: AtomicU64,
    kernel_drops: AtomicU64,
    incidents: AtomicU64,
    event_drops: AtomicU64,
    ioc_entries: AtomicU64,
    active_blocks: AtomicU64,
    behavior_entities: AtomicU64,
    behavior_pairs: AtomicU64,
}

impl Counters {
    pub fn new() -> Arc<Counters> {
        Arc::new(Counters::default())
    }

    fn bump(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_packets(&self) {
        Self::bump(&self.packets);
    }
    pub fn inc_flows(&self, n: u64) {
        self.flows.fetch_add(n, Ordering::Relaxed);
    }
    pub fn set_stored_flows(&self, n: u64) {
        self.stored_flows.store(n, Ordering::Relaxed);
    }
    pub fn inc_events_emitted(&self) {
        Self::bump(&self.events_emitted);
    }
    pub fn inc_events_deduped(&self) {
        Self::bump(&self.events_deduped);
    }
    pub fn inc_events_suppressed(&self) {
        Self::bump(&self.events_suppressed);
    }
    pub fn rejects_counter(&self) -> &AtomicU64 {
        &self.rejects
    }
    pub fn inc_rejects(&self) {
        Self::bump(&self.rejects);
    }
    pub fn inc_crs_hits(&self) {
        Self::bump(&self.crs_hits);
    }
    pub fn inc_shadow_hits(&self) {
        Self::bump(&self.shadow_hits);
    }
    pub fn inc_sigma_hits(&self) {
        Self::bump(&self.sigma_hits);
    }
    pub fn inc_ioc_hits(&self) {
        Self::bump(&self.ioc_hits);
    }
    pub fn inc_blocks(&self) {
        Self::bump(&self.blocks);
    }
    pub fn inc_blocks_refused(&self) {
        Self::bump(&self.blocks_refused);
    }
    pub fn inc_yara_hits(&self) {
        Self::bump(&self.yara_hits);
    }
    pub fn inc_yara_skips(&self) {
        Self::bump(&self.yara_skips);
    }
    pub fn inc_anomaly_hits(&self) {
        Self::bump(&self.anomaly_hits);
    }
    pub fn inc_behavior_hits(&self) {
        Self::bump(&self.behavior_hits);
    }
    pub fn set_behavior_entities(&self, n: u64) {
        self.behavior_entities.store(n, Ordering::Relaxed);
    }
    pub fn set_behavior_pairs(&self, n: u64) {
        self.behavior_pairs.store(n, Ordering::Relaxed);
    }
    pub fn inc_rule_reloads(&self) {
        Self::bump(&self.rule_reloads);
    }
    pub fn inc_ring_drops(&self) {
        Self::bump(&self.ring_drops);
    }
    pub fn inc_kernel_drops(&self, n: u64) {
        self.kernel_drops.fetch_add(n, Ordering::Relaxed);
    }
    pub fn inc_incidents(&self) {
        Self::bump(&self.incidents);
    }
    pub fn inc_event_drops(&self) {
        Self::bump(&self.event_drops);
    }
    pub fn set_ioc_entries(&self, n: u64) {
        self.ioc_entries.store(n, Ordering::Relaxed);
    }
    pub fn set_active_blocks(&self, n: u64) {
        self.active_blocks.store(n, Ordering::Relaxed);
    }

    pub fn get_packets(&self) -> u64 {
        self.packets.load(Ordering::Relaxed)
    }
    pub fn get_flows(&self) -> u64 {
        self.flows.load(Ordering::Relaxed)
    }
    pub fn get_events_emitted(&self) -> u64 {
        self.events_emitted.load(Ordering::Relaxed)
    }
    pub fn get_events_deduped(&self) -> u64 {
        self.events_deduped.load(Ordering::Relaxed)
    }
    pub fn get_incidents(&self) -> u64 {
        self.incidents.load(Ordering::Relaxed)
    }
    pub fn get_event_drops(&self) -> u64 {
        self.event_drops.load(Ordering::Relaxed)
    }
    pub fn get_ioc_entries(&self) -> u64 {
        self.ioc_entries.load(Ordering::Relaxed)
    }
    pub fn get_active_blocks(&self) -> u64 {
        self.active_blocks.load(Ordering::Relaxed)
    }

    pub fn render_prometheus(&self) -> String {
        let r = Ordering::Relaxed;
        let mut out = String::new();
        let mut m = |name: &str, help: &str, kind: &str, value: u64| {
            push_metric(&mut out, name, help, kind, value);
        };
        m("phylax_packets_total", "Packets seen", "counter", self.packets.load(r));
        m("phylax_flows_total", "New flows created", "counter", self.flows.load(r));
        m("phylax_events_emitted_total", "Events emitted", "counter", self.events_emitted.load(r));
        m("phylax_events_deduped_total", "Events suppressed by dedupe", "counter", self.events_deduped.load(r));
        m("phylax_events_suppressed_total", "Events suppressed by suppression rules", "counter", self.events_suppressed.load(r));
        m("phylax_rejects_total", "TCP RST reject responses sent", "counter", self.rejects.load(r));
        m("phylax_crs_hits_total", "CRS rule hits", "counter", self.crs_hits.load(r));
        m("phylax_sigma_hits_total", "Sigma rule hits", "counter", self.sigma_hits.load(r));
        m("phylax_shadow_hits_total", "Shadow rule hits", "counter", self.shadow_hits.load(r));
        m("phylax_ioc_hits_total", "IOC hits", "counter", self.ioc_hits.load(r));
        m("phylax_blocks_total", "Response blocks applied", "counter", self.blocks.load(r));
        m("phylax_blocks_refused_total", "Response blocks refused", "counter", self.blocks_refused.load(r));
        m("phylax_yara_hits_total", "YARA rule hits", "counter", self.yara_hits.load(r));
        m("phylax_yara_skips_total", "YARA scans skipped", "counter", self.yara_skips.load(r));
        m("phylax_anomaly_hits_total", "Anomaly alerts", "counter", self.anomaly_hits.load(r));
        m("phylax_behavior_hits_total", "Behavioral NDR detections", "counter", self.behavior_hits.load(r));
        m("phylax_rule_reloads_total", "Rule reloads", "counter", self.rule_reloads.load(r));
        m("phylax_ring_drops_total", "Capture ring drops", "counter", self.ring_drops.load(r));
        m("phylax_kernel_drops_total", "Packets dropped by the kernel AF_PACKET socket", "counter", self.kernel_drops.load(r));
        m("phylax_incidents_total", "Incidents recorded", "counter", self.incidents.load(r));
        m("phylax_event_drops_total", "Events dropped", "counter", self.event_drops.load(r));
        m("phylax_ioc_entries", "Current IOC entries", "gauge", self.ioc_entries.load(r));
        m("phylax_active_blocks", "Current active blocks", "gauge", self.active_blocks.load(r));
        m("phylax_stored_flows", "Current stored flows", "gauge", self.stored_flows.load(r));
        m("phylax_behavior_entities", "Tracked behavioral entities", "gauge", self.behavior_entities.load(r));
        m("phylax_behavior_pairs", "Tracked behavioral pairs", "gauge", self.behavior_pairs.load(r));
        out
    }
}

fn push_metric(out: &mut String, name: &str, help: &str, kind: &str, value: u64) {
    use std::fmt::Write as _;
    let _ = writeln!(out, "# HELP {} {}", name, help);
    let _ = writeln!(out, "# TYPE {} {}", name, kind);
    let _ = writeln!(out, "{} {}", name, value);
}

/// Pure request handler (testable): returns (status_code, content_type, body).
/// Supports GET (and HEAD as GET) for:
/// - "/health" -> 200 text/plain "ok version=<ver>\n"
/// - "/ready"  -> 200 "ready\n" if ready.load(Ordering::Relaxed) else 503 "warming up\n"
/// - "/metrics" -> 200 text/plain; version=0.0.4 Prometheus body from counters.render_prometheus()
/// - anything else -> 404 text/plain "not found\n"
pub fn handle_request(path: &str, counters: &Counters, ready: &AtomicBool) -> (u16, &'static str, String) {
    let path = path.split('?').next().unwrap_or(path);
    match path {
        "/health" => (
            200,
            "text/plain",
            format!("ok version={}\n", env!("CARGO_PKG_VERSION")),
        ),
        "/ready" => {
            if ready.load(Ordering::Relaxed) {
                (200, "text/plain", "ready\n".to_string())
            } else {
                (503, "text/plain", "warming up\n".to_string())
            }
        }
        "/metrics" => (200, "text/plain; version=0.0.4", counters.render_prometheus()),
        _ => (404, "text/plain", "not found\n".to_string()),
    }
}

/// Bind `listen` and serve in a background thread. Sets a 1s read timeout per connection,
/// reads up to 2048 bytes, parses "METHOD /path HTTP/1.x" from first line, responds with
/// HTTP/1.1 <code> <reason>\r\nContent-Type: ...\r\nContent-Length: N\r\nConnection: close\r\n\r\n<body>.
/// Never panics on malformed input. Returns io::Result<JoinHandle<()>>; thread runs until process exit.
pub fn serve(listen: SocketAddr, counters: Arc<Counters>, ready: Arc<AtomicBool>) -> io::Result<JoinHandle<()>> {
    let listener = TcpListener::bind(listen)?;
    let handle = thread::spawn(move || {
        // ponytail: one connection at a time; fine for localhost admin. Thread-per-conn if a slow client blocks it.
        for conn in listener.incoming() {
            let mut stream = match conn {
                Ok(s) => s,
                Err(_) => continue,
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
            let mut buf = [0u8; 2048];
            let mut n = 0usize;
            loop {
                match stream.read(&mut buf[n..]) {
                    Ok(0) => break,
                    Ok(k) => {
                        n += k;
                        if buf[..n].contains(&b'\n') || n == buf.len() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let (code, content_type, body) = parse_and_handle(&buf[..n], &counters, &ready);
            let reason = match code {
                200 => "OK",
                400 => "Bad Request",
                404 => "Not Found",
                405 => "Method Not Allowed",
                503 => "Service Unavailable",
                _ => "OK",
            };
            let resp = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                code,
                reason,
                content_type,
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    Ok(handle)
}

fn parse_and_handle(req: &[u8], counters: &Counters, ready: &AtomicBool) -> (u16, &'static str, String) {
    let text = String::from_utf8_lossy(req);
    let first = text.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if method.is_empty() || target.is_empty() {
        return (400, "text/plain", "bad request\n".to_string());
    }
    if method != "GET" && method != "HEAD" {
        return (405, "text/plain", "method not allowed\n".to_string());
    }
    handle_request(target, counters, ready)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prometheus_renders_counters() {
        let c = Counters::new();
        c.inc_packets();
        c.inc_packets();
        c.inc_flows(3);
        c.set_stored_flows(7);
        c.inc_blocks();
        c.inc_ring_drops();
        c.inc_kernel_drops(3);
        c.inc_incidents();
        c.inc_incidents();
        c.inc_event_drops();
        c.set_ioc_entries(42);
        c.set_active_blocks(5);
        let body = c.render_prometheus();
        for line in [
            "# HELP phylax_packets_total Packets seen",
            "# TYPE phylax_packets_total counter",
            "phylax_packets_total 2",
            "phylax_flows_total 3",
            "phylax_stored_flows 7",
            "# TYPE phylax_stored_flows gauge",
            "phylax_blocks_total 1",
            "phylax_ring_drops_total 1",
            "phylax_kernel_drops_total 3",
            "phylax_yara_skips_total 0",
            "phylax_incidents_total 2",
            "# TYPE phylax_incidents_total counter",
            "phylax_event_drops_total 1",
            "# TYPE phylax_event_drops_total counter",
            "phylax_ioc_entries 42",
            "# TYPE phylax_ioc_entries gauge",
            "phylax_active_blocks 5",
            "# TYPE phylax_active_blocks gauge",
        ] {
            assert!(body.contains(line), "missing {line:?} in:\n{body}");
        }
        assert_eq!(c.get_packets(), 2);
        assert_eq!(c.get_incidents(), 2);
        assert_eq!(c.get_event_drops(), 1);
        assert_eq!(c.get_ioc_entries(), 42);
        assert_eq!(c.get_active_blocks(), 5);
    }

    #[test]
    fn routes_health_ready_metrics_404() {
        let c = Counters::new();
        let ready = AtomicBool::new(false);
        let (code, ct, body) = handle_request("/health", &c, &ready);
        assert_eq!(code, 200);
        assert_eq!(ct, "text/plain");
        assert_eq!(body, format!("ok version={}\n", env!("CARGO_PKG_VERSION")));

        let (code, _, body) = handle_request("/ready", &c, &ready);
        assert_eq!(code, 503);
        assert_eq!(body, "warming up\n");
        ready.store(true, Ordering::Relaxed);
        let (code, _, body) = handle_request("/ready", &c, &ready);
        assert_eq!(code, 200);
        assert_eq!(body, "ready\n");

        let (code, ct, body) = handle_request("/metrics", &c, &ready);
        assert_eq!(code, 200);
        assert_eq!(ct, "text/plain; version=0.0.4");
        assert!(body.contains("phylax_packets_total 0"));

        assert_eq!(handle_request("/nope", &c, &ready).0, 404);
        assert_eq!(handle_request("/health?x=1", &c, &ready).0, 200);
    }

    #[test]
    fn malformed_requests_do_not_panic() {
        let c = Counters::new();
        let ready = AtomicBool::new(true);
        assert_eq!(parse_and_handle(b"", &c, &ready).0, 400);
        assert_eq!(parse_and_handle(b"\xff\xfe\r\n", &c, &ready).0, 400);
        assert_eq!(parse_and_handle(b"GET\r\n", &c, &ready).0, 400);
        assert_eq!(parse_and_handle(b"POST /metrics HTTP/1.1\r\n", &c, &ready).0, 405);
        assert_eq!(parse_and_handle(b"GET /metrics HTTP/1.1\r\n", &c, &ready).0, 200);
        assert_eq!(parse_and_handle(b"HEAD /health HTTP/1.1\r\n", &c, &ready).0, 200);
    }
}
