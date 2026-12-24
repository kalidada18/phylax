use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::config::ResponseConfig;
use crate::event::{Event, EventSink, Severity};
use crate::packet::FlowKey;

pub trait BlockBackend: Send {
    fn ensure(&mut self) -> Result<(), String>;
    fn block(&mut self, ip: IpAddr, ttl_s: u64) -> Result<(), String>;
    fn unblock(&mut self, ip: IpAddr) -> Result<(), String>;
}

pub struct NftBackend {
    dry_run: bool,
}

impl NftBackend {
    /// dry_run: true logs intended commands to stderr instead of executing `nft`.
    pub fn new(dry_run: bool) -> Self {
        NftBackend { dry_run }
    }

    fn run(&self, cmd: &str, ignore_failure: bool) -> Result<(), String> {
        if self.dry_run {
            eprintln!("phylax: nft (dry-run): nft {}", cmd);
            return Ok(());
        }
        let output = Command::new("nft").arg(cmd).output().map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                "nft binary not found".to_string()
            } else {
                format!("nft spawn failed: {}", e)
            }
        })?;
        if output.status.success() || ignore_failure {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let snippet: String = stderr.trim().chars().take(200).collect();
            Err(format!("nft {} failed: {}", cmd, snippet))
        }
    }

    fn set_for(ip: IpAddr) -> &'static str {
        match ip {
            IpAddr::V4(_) => "block_v4",
            IpAddr::V6(_) => "block_v6",
        }
    }
}

impl BlockBackend for NftBackend {
    fn ensure(&mut self) -> Result<(), String> {
        // ponytail: "add" exits nonzero on repeated runs (File exists); only spawn failure is fatal.
        for cmd in [
            "add table inet phylax",
            "add chain inet phylax input { type filter hook input priority -150; policy accept; }",
            "add set inet phylax block_v4 { type ipv4_addr; flags timeout; }",
            "add set inet phylax block_v6 { type ipv6_addr; flags timeout; }",
            "add rule inet phylax input ip saddr @block_v4 drop",
            "add rule inet phylax input ip6 saddr @block_v6 drop",
        ] {
            self.run(cmd, true)?;
        }
        Ok(())
    }

    fn block(&mut self, ip: IpAddr, ttl_s: u64) -> Result<(), String> {
        let cmd = format!("add element inet phylax {} {{ {} timeout {}s }}", Self::set_for(ip), ip, ttl_s);
        self.run(&cmd, false)
    }

    fn unblock(&mut self, ip: IpAddr) -> Result<(), String> {
        let cmd = format!("delete element inet phylax {} {{ {} }}", Self::set_for(ip), ip);
        self.run(&cmd, false)
    }
}

struct ActiveBlock {
    expires_at: Instant,
    ttl_s: u64,
}

pub struct ResponseOrchestrator {
    cfg: ResponseConfig,
    protected: Vec<(IpAddr, u8)>,
    backend: Box<dyn BlockBackend>,
    active: HashMap<IpAddr, ActiveBlock>,
}

impl ResponseOrchestrator {
    /// protected_cidrs: extra CIDRs that must never be blocked (e.g. from response.never_block_cidrs,
    /// parsed by caller or pass raw strings — choose: `protected: Vec<(IpAddr, u8)>` and parse helper `pub fn parse_cidr(s: &str) -> Option<(IpAddr, u8)>`).
    /// Calls backend.ensure() best-effort: on error, eprintln! warning and keep going (block attempts will fail and emit audit events).
    pub fn new(cfg: ResponseConfig, protected: Vec<(IpAddr, u8)>, backend: Box<dyn BlockBackend>) -> Self {
        let mut prot = protected;
        // Safety rail: also enforce response.never_block_cidrs from config, even if the caller forgot.
        for raw in &cfg.never_block_cidrs {
            match Self::parse_cidr(raw) {
                Some(p) => prot.push(p),
                None => eprintln!("phylax: response: ignoring invalid never_block_cidrs entry {:?}", raw),
            }
        }
        let mut backend = backend;
        if let Err(e) = backend.ensure() {
            eprintln!("phylax: response: backend ensure failed: {} (blocks will likely fail)", e);
        }
        ResponseOrchestrator { cfg, protected: prot, backend, active: HashMap::new() }
    }

    /// Accepts "10.0.0.0/8", "2001:db8::/32", or a plain IP (=> /32 or /128).
    pub fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
        let s = s.trim();
        if s.is_empty() {
            return None;
        }
        if let Some((ip_s, prefix_s)) = s.split_once('/') {
            let ip: IpAddr = ip_s.trim().parse().ok()?;
            let prefix: u8 = prefix_s.trim().parse().ok()?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            if prefix > max {
                return None;
            }
            Some((ip, prefix))
        } else {
            let ip: IpAddr = s.parse().ok()?;
            let prefix = if ip.is_ipv4() { 32 } else { 128 };
            Some((ip, prefix))
        }
    }

    pub fn is_protected(&self, ip: IpAddr) -> bool {
        is_reserved(ip) || self.protected.iter().any(|&(net, prefix)| cidr_contains(net, prefix, ip))
    }

    /// Policy: only categories "web_attack" and "ioc" trigger blocks.
    ///   severity >= High => block_ttl_high_s; severity == Medium => block_ttl_low_s; Low/Info => alert only.
    ///   (web_attack Medium = low TTL; ioc High = high TTL). TTL clamped to max_block_ttl_s.
    /// Safety rails enforced here:
    ///   - cfg.enabled false => no-op false
    ///   - never block protected IPs: loopback, unspecified (0.0.0.0/::), link-local (169.254.0.0/16, fe80::/10),
    ///     multicast (224.0.0.0/4, ff00::/8), broadcast 255.255.255.255, or inside configured protected CIDRs
    ///     => emit audit event signature_id "response.refuse_protected" (severity Medium) and return false.
    ///   - if ip already active-blocked => return false (no event; dedupe naturally).
    ///   - if active blocks >= cfg.max_active_blocks => emit event "response.refuse_cap" (High) and return false.
    /// On block: backend.block(ip, ttl) ; on Ok => record active {expires_at: Instant, ttl} and emit event
    ///   signature_id "response.block", category "response", source_engine "response", severity High,
    ///   signature_name format!("Blocked {} for {}s ({}/{:?})", ip, ttl, category, severity), return true.
    /// on Err(e) => emit "response.block_failed" severity High with error in signature_name, return false.
    pub fn on_event(&mut self, key: &FlowKey, severity: Severity, category: &str, sink: &mut EventSink) -> bool {
        if !self.cfg.enabled {
            return false;
        }
        if !matches!(category, "web_attack" | "ioc" | "sigma")
            && !(self.cfg.block_on_behavior && category == "behavior")
        {
            return false;
        }
        let ttl = match severity {
            Severity::High | Severity::Critical => self.cfg.block_ttl_high_s,
            Severity::Medium => self.cfg.block_ttl_low_s,
            Severity::Low | Severity::Info => return false,
        };
        let ttl = ttl.min(self.cfg.max_block_ttl_s);
        let ip = key.src;
        if self.is_protected(ip) {
            sink.emit(response_event(
                ip,
                Severity::Medium,
                "response.refuse_protected",
                format!("Refused to block protected IP {}", ip),
            ));
            return false;
        }
        if self.active.contains_key(&ip) {
            return false;
        }
        if self.active.len() >= self.cfg.max_active_blocks {
            sink.emit(response_event(
                ip,
                Severity::High,
                "response.refuse_cap",
                format!("Refused to block {}: active block cap {} reached", ip, self.cfg.max_active_blocks),
            ));
            return false;
        }
        match self.backend.block(ip, ttl) {
            Ok(()) => {
                self.active
                    .insert(ip, ActiveBlock { expires_at: Instant::now() + Duration::from_secs(ttl), ttl_s: ttl });
                sink.emit(response_event(
                    ip,
                    Severity::High,
                    "response.block",
                    format!("Blocked {} for {}s ({}/{:?})", ip, ttl, category, severity),
                ));
                true
            }
            Err(e) => {
                sink.emit(response_event(
                    ip,
                    Severity::High,
                    "response.block_failed",
                    format!("Failed to block {}: {}", ip, e),
                ));
                false
            }
        }
    }

    /// Remove locally expired blocks (nft timeout handles kernel side); emit "response.expire" audit events.
    pub fn sweep(&mut self, sink: &mut EventSink) {
        let now = Instant::now();
        let expired: Vec<(IpAddr, u64)> = self
            .active
            .iter()
            .filter(|(_, b)| b.expires_at <= now)
            .map(|(ip, b)| (*ip, b.ttl_s))
            .collect();
        for (ip, ttl_s) in expired {
            self.active.remove(&ip);
            sink.emit(response_event(
                ip,
                Severity::Low,
                "response.expire",
                format!("Block expired for {} (ttl {}s)", ip, ttl_s),
            ));
        }
    }

    /// Manual unblock path: backend.unblock + remove local entry + emit "response.unblock" audit event.
    pub fn unblock(&mut self, ip: IpAddr, sink: &mut EventSink) -> bool {
        match self.backend.unblock(ip) {
            Ok(()) => {
                self.active.remove(&ip);
                sink.emit(response_event(ip, Severity::Medium, "response.unblock", format!("Unblocked {}", ip)));
                true
            }
            Err(e) => {
                sink.emit(response_event(
                    ip,
                    Severity::High,
                    "response.unblock_failed",
                    format!("Failed to unblock {}: {}", ip, e),
                ));
                false
            }
        }
    }

    pub fn active_blocks(&self) -> usize {
        self.active.len()
    }
}

fn response_event(ip: IpAddr, severity: Severity, signature_id: &str, signature_name: String) -> Event {
    Event {
        ts: 0,
        event_id: 0,
        severity,
        category: "response".to_string(),
        source_engine: "response".to_string(),
        src: ip,
        dst: ip,
        sport: 0,
        dport: 0,
        proto: 0,
        flow_id: None,
        community_id: None,
        http_method: None,
        http_uri: None,
        http_status: None,
        signature_id: signature_id.to_string(),
        signature_name,
        mitre_technique: None,
        host_id: String::new(),
        sensor_version: String::new(),
        rule_pack_version: String::new(),
    }
}

fn is_reserved(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn cidr_contains(net: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            if prefix > 32 {
                return false;
            }
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            u32::from(n) & mask == u32::from(a) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            if prefix > 128 {
                return false;
            }
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            u128::from(n) & mask == u128::from(a) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct RecordingBackend {
        blocks: Arc<Mutex<Vec<(IpAddr, u64)>>>,
        unblocks: Arc<Mutex<Vec<IpAddr>>>,
        fail_block: bool,
    }

    impl Default for RecordingBackend {
        fn default() -> Self {
            RecordingBackend {
                blocks: Arc::new(Mutex::new(Vec::new())),
                unblocks: Arc::new(Mutex::new(Vec::new())),
                fail_block: false,
            }
        }
    }

    impl BlockBackend for RecordingBackend {
        fn ensure(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn block(&mut self, ip: IpAddr, ttl_s: u64) -> Result<(), String> {
            if self.fail_block {
                return Err("injected failure".to_string());
            }
            self.blocks.lock().unwrap().push((ip, ttl_s));
            Ok(())
        }
        fn unblock(&mut self, ip: IpAddr) -> Result<(), String> {
            self.unblocks.lock().unwrap().push(ip);
            Ok(())
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn key(src: &str) -> FlowKey {
        FlowKey { src: ip(src), dst: ip("192.0.2.2"), sport: 40000, dport: 80, proto: 6 }
    }

    fn sink() -> EventSink {
        EventSink::new(Duration::from_secs(60), "host".into(), "0.1.0".into(), "rp".into())
    }

    fn setup(
        cfg: ResponseConfig,
        protected: Vec<(IpAddr, u8)>,
    ) -> (ResponseOrchestrator, Arc<Mutex<Vec<(IpAddr, u64)>>>, Arc<Mutex<Vec<IpAddr>>>) {
        let rec = RecordingBackend::default();
        let blocks = rec.blocks.clone();
        let unblocks = rec.unblocks.clone();
        (ResponseOrchestrator::new(cfg, protected, Box::new(rec)), blocks, unblocks)
    }

    #[test]
    fn parse_cidr_and_protection() {
        assert_eq!(ResponseOrchestrator::parse_cidr("10.0.0.0/8"), Some((ip("10.0.0.0"), 8)));
        assert_eq!(ResponseOrchestrator::parse_cidr("192.168.1.5"), Some((ip("192.168.1.5"), 32)));
        assert_eq!(ResponseOrchestrator::parse_cidr("2001:db8::/32"), Some((ip("2001:db8::"), 32)));
        assert_eq!(ResponseOrchestrator::parse_cidr("::1"), Some((ip("::1"), 128)));
        assert_eq!(ResponseOrchestrator::parse_cidr("nope"), None);
        assert_eq!(ResponseOrchestrator::parse_cidr("10.0.0.0/33"), None);

        let (orch, _, _) = setup(ResponseConfig::default(), vec![(ip("10.0.0.0"), 8)]);
        for p in [
            "127.0.0.1",
            "10.1.2.3",
            "0.0.0.0",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(orch.is_protected(ip(p)), "{p} should be protected");
        }
        assert!(!orch.is_protected(ip("8.8.8.8")));
        assert!(!orch.is_protected(ip("2001:4860:4860::8888")));
    }

    #[test]
    fn high_blocks_with_high_ttl_and_medium_with_low_ttl() {
        let (mut orch, blocks, _) = setup(ResponseConfig::default(), vec![]);
        let mut s = sink();
        assert!(orch.on_event(&key("8.8.8.8"), Severity::High, "web_attack", &mut s));
        assert_eq!(orch.active_blocks(), 1);
        assert_eq!(*blocks.lock().unwrap(), vec![(ip("8.8.8.8"), 3600)]);
        assert!(orch.on_event(&key("1.1.1.1"), Severity::Medium, "ioc", &mut s));
        assert_eq!(*blocks.lock().unwrap(), vec![(ip("8.8.8.8"), 3600), (ip("1.1.1.1"), 300)]);
        assert!(!orch.on_event(&key("9.9.9.9"), Severity::Low, "web_attack", &mut s));
        assert!(!orch.on_event(&key("9.9.9.10"), Severity::High, "protocol_abuse", &mut s));
        assert_eq!(orch.active_blocks(), 2);
    }

    #[test]
    fn ttl_clamped_and_disabled_is_noop() {
        let cfg = ResponseConfig { max_block_ttl_s: 100, ..Default::default() };
        let (mut orch, blocks, _) = setup(cfg, vec![]);
        let mut s = sink();
        assert!(orch.on_event(&key("8.8.8.8"), Severity::High, "ioc", &mut s));
        assert_eq!(*blocks.lock().unwrap(), vec![(ip("8.8.8.8"), 100)]);

        let cfg = ResponseConfig { enabled: false, ..Default::default() };
        let (mut orch, blocks, _) = setup(cfg, vec![]);
        assert!(!orch.on_event(&key("8.8.8.8"), Severity::High, "ioc", &mut s));
        assert!(blocks.lock().unwrap().is_empty());
    }

    #[test]
    fn protected_ips_refused() {
        let (mut orch, blocks, _) = setup(ResponseConfig::default(), vec![(ip("10.0.0.0"), 8)]);
        let mut s = sink();
        assert!(!orch.on_event(&key("127.0.0.1"), Severity::High, "web_attack", &mut s));
        assert!(!orch.on_event(&key("10.1.2.3"), Severity::High, "ioc", &mut s));
        assert!(blocks.lock().unwrap().is_empty());
        assert_eq!(orch.active_blocks(), 0);
    }

    #[test]
    fn cap_refusal_and_double_block_noop() {
        let cfg = ResponseConfig { max_active_blocks: 1, ..Default::default() };
        let (mut orch, blocks, _) = setup(cfg, vec![]);
        let mut s = sink();
        assert!(orch.on_event(&key("8.8.8.8"), Severity::High, "web_attack", &mut s));
        assert!(!orch.on_event(&key("8.8.8.8"), Severity::High, "web_attack", &mut s));
        assert_eq!(blocks.lock().unwrap().len(), 1);
        assert!(!orch.on_event(&key("1.1.1.1"), Severity::High, "web_attack", &mut s));
        assert_eq!(orch.active_blocks(), 1);
        assert_eq!(blocks.lock().unwrap().len(), 1);
    }

    #[test]
    fn unblock_removes_entry() {
        let (mut orch, _, unblocks) = setup(ResponseConfig::default(), vec![]);
        let mut s = sink();
        assert!(orch.on_event(&key("8.8.8.8"), Severity::High, "ioc", &mut s));
        assert!(orch.unblock(ip("8.8.8.8"), &mut s));
        assert_eq!(orch.active_blocks(), 0);
        assert_eq!(*unblocks.lock().unwrap(), vec![ip("8.8.8.8")]);
    }

    #[test]
    fn sweep_expires_entry() {
        let cfg = ResponseConfig { block_ttl_low_s: 1, ..Default::default() };
        let (mut orch, _, _) = setup(cfg, vec![]);
        let mut s = sink();
        assert!(orch.on_event(&key("8.8.8.8"), Severity::Medium, "web_attack", &mut s));
        assert_eq!(orch.active_blocks(), 1);
        orch.sweep(&mut s);
        assert_eq!(orch.active_blocks(), 1);
        std::thread::sleep(Duration::from_millis(1100));
        orch.sweep(&mut s);
        assert_eq!(orch.active_blocks(), 0);
    }

    #[test]
    fn backend_failure_emits_and_returns_false() {
        let rec = RecordingBackend { fail_block: true, ..Default::default() };
        let mut orch = ResponseOrchestrator::new(ResponseConfig::default(), vec![], Box::new(rec));
        let mut s = sink();
        assert!(!orch.on_event(&key("8.8.8.8"), Severity::High, "web_attack", &mut s));
        assert_eq!(orch.active_blocks(), 0);
    }

    #[test]
    fn nft_backend_dry_run_ok() {
        let mut b = NftBackend::new(true);
        assert!(b.ensure().is_ok());
        assert!(b.block(ip("8.8.8.8"), 300).is_ok());
        assert!(b.block(ip("2001:4860:4860::8888"), 300).is_ok());
        assert!(b.unblock(ip("8.8.8.8")).is_ok());
    }
}

pub trait RejectBackend: Send {
    fn send_rst(&mut self, src: IpAddr, dst: IpAddr, sport: u16, dport: u16, seq: u32, ack: u32, flags: u8) -> Result<(), String>;
}

pub struct RawRejectBackend {
    dry_run: bool,
    fd: Option<i32>,
}

impl RawRejectBackend {
    pub fn new(dry_run: bool) -> Self {
        Self { dry_run, fd: None }
    }

    fn socket_fd(&mut self) -> Result<i32, String> {
        if let Some(fd) = self.fd {
            return Ok(fd);
        }
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW | libc::SOCK_NONBLOCK, libc::IPPROTO_RAW) };
        if fd < 0 {
            return Err(format!("raw socket failed: {}", io::Error::last_os_error()));
        }
        self.fd = Some(fd);
        Ok(fd)
    }
}

impl Drop for RawRejectBackend {
    fn drop(&mut self) {
        if let Some(fd) = self.fd {
            unsafe { libc::close(fd) };
        }
    }
}

impl RejectBackend for RawRejectBackend {
    fn send_rst(&mut self, src: IpAddr, dst: IpAddr, sport: u16, dport: u16, seq: u32, ack: u32, flags: u8) -> Result<(), String> {
        let (IpAddr::V4(src4), IpAddr::V4(dst4)) = (src, dst) else {
            return Ok(());
        };
        let pkt = build_tcp_rst(src4, dst4, sport, dport, seq, ack, flags);
        if self.dry_run {
            eprintln!("phylax: reject (dry-run): RST {}:{} -> {}:{}", src, sport, dst, dport);
            return Ok(());
        }
        let fd = self.socket_fd()?;
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = dport.to_be();
        sa.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(dst4.octets()) };
        let n = unsafe {
            libc::sendto(
                fd,
                pkt.as_ptr() as *const libc::c_void,
                pkt.len(),
                0,
                &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if n == pkt.len() as isize {
            Ok(())
        } else {
            Err(format!("sendto RST failed: {}", io::Error::last_os_error()))
        }
    }
}

fn checksum(buf: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in buf.chunks(2) {
        let w = if chunk.len() == 2 { u16::from_be_bytes([chunk[0], chunk[1]]) } else { (chunk[0] as u16) << 8 };
        sum += w as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a 20-byte IPv4 + 20-byte TCP header RST segment (no L2 header).
pub fn build_tcp_rst(src: std::net::Ipv4Addr, dst: std::net::Ipv4Addr, sport: u16, dport: u16, seq: u32, ack: u32, flags: u8) -> [u8; 40] {
    let mut p = [0u8; 40];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&40u16.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let ip_ck = checksum(&p[..20]);
    p[10..12].copy_from_slice(&ip_ck.to_be_bytes());

    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&ack.to_be_bytes());
    p[32] = 0x50;
    p[33] = flags;

    let mut pseudo = Vec::with_capacity(32);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, 6, 0, 20]);
    pseudo.extend_from_slice(&p[20..40]);
    let tcp_ck = checksum(&pseudo);
    p[36..38].copy_from_slice(&tcp_ck.to_be_bytes());
    p
}

pub struct RejectController {
    cfg: ResponseConfig,
    backend: Box<dyn RejectBackend>,
    per_source: HashMap<IpAddr, (Instant, u32)>,
    per_flow: HashMap<FlowKey, (Instant, u32)>,
    global_tokens: f64,
    global_last: Instant,
}

impl RejectController {
    pub fn new(cfg: ResponseConfig, backend: Box<dyn RejectBackend>) -> Self {
        let initial_tokens = cfg.reject_global_per_sec as f64;
        Self {
            cfg,
            backend,
            per_source: HashMap::new(),
            per_flow: HashMap::new(),
            global_tokens: initial_tokens,
            global_last: Instant::now(),
        }
    }

    fn allow_window_ip(map: &mut HashMap<IpAddr, (Instant, u32)>, ip: IpAddr, limit: u32, now: Instant) -> bool {
        if limit == 0 {
            return false;
        }
        if let Some((start, count)) = map.get_mut(&ip) {
            if now.duration_since(*start) < Duration::from_secs(60) {
                if *count >= limit {
                    return false;
                }
                *count += 1;
                return true;
            }
        }
        if map.len() >= 4096 {
            map.retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
        }
        map.insert(ip, (now, 1));
        true
    }

    fn allow_window_flow(map: &mut HashMap<FlowKey, (Instant, u32)>, k: FlowKey, limit: u32, now: Instant) -> bool {
        if limit == 0 {
            return false;
        }
        if let Some((start, count)) = map.get_mut(&k) {
            if now.duration_since(*start) < Duration::from_secs(60) {
                if *count >= limit {
                    return false;
                }
                *count += 1;
                return true;
            }
        }
        if map.len() >= 4096 {
            map.retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
        }
        map.insert(k, (now, 1));
        true
    }

    /// Sends TCP RST toward both ends of an attack TCP connection. Strictly
    /// limited to High/Critical web_attack/ioc/sigma events, never behavioral,
    /// protocol-abuse or low-severity alerts, and never to reserved addresses.
    pub fn on_event(
        &mut self,
        key: &FlowKey,
        severity: Severity,
        category: &str,
        next_seq_fwd: Option<u32>,
        next_seq_rev: Option<u32>,
        sink: &mut EventSink,
        refused: &std::sync::atomic::AtomicU64,
    ) -> bool {
        if !self.cfg.reject_enabled || key.proto != 6 {
            return false;
        }
        if !matches!(category, "web_attack" | "ioc" | "sigma") {
            return false;
        }
        if !matches!(severity, Severity::High | Severity::Critical) {
            return false;
        }
        if is_reserved(key.src) || is_reserved(key.dst) {
            return false;
        }
        let now = Instant::now();
        if !Self::allow_window_ip(&mut self.per_source, key.src, self.cfg.reject_per_source_per_min, now)
            || !Self::allow_window_flow(&mut self.per_flow, *key, self.cfg.reject_per_flow_max, now)
        {
            refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return false;
        }
        let rate = self.cfg.reject_global_per_sec as f64;
        let elapsed = now.duration_since(self.global_last).as_secs_f64();
        self.global_last = now;
        self.global_tokens = (self.global_tokens + elapsed * rate).min(rate.max(1.0));
        if rate <= 0.0 || self.global_tokens < 1.0 {
            refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return false;
        }
        self.global_tokens -= 1.0;

        let mut sent = 0usize;
        if let (Some(seq), Some(ack)) = (next_seq_rev, next_seq_fwd) {
            if self.backend.send_rst(key.dst, key.src, key.dport, key.sport, seq, ack, 0x14).is_ok() {
                sent += 1;
            }
        }
        if let (Some(seq), Some(ack)) = (next_seq_fwd, next_seq_rev) {
            if self.backend.send_rst(key.src, key.dst, key.sport, key.dport, seq, ack, 0x14).is_ok() {
                sent += 1;
            }
        }
        if sent == 0 {
            return false;
        }
        let mut ev = response_event(key.src, Severity::High, "response.reject", format!("Sent TCP RST for flow {}:{} -> {}:{} ({}/{:?})", key.src, key.sport, key.dst, key.dport, category, severity));
        ev.dst = key.dst;
        ev.sport = key.sport;
        ev.dport = key.dport;
        ev.proto = 6;
        sink.emit(ev);
        true
    }
}

#[cfg(test)]
mod reject_tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct MockReject {
        calls: Arc<Mutex<Vec<(IpAddr, IpAddr, u16, u16)>>>,
    }
    impl RejectBackend for MockReject {
        fn send_rst(&mut self, src: IpAddr, dst: IpAddr, sport: u16, dport: u16, _seq: u32, _ack: u32, _flags: u8) -> Result<(), String> {
            self.calls.lock().unwrap().push((src, dst, sport, dport));
            Ok(())
        }
    }

    fn tcp_key(src_last: u8, dport: u16) -> FlowKey {
        FlowKey {
            src: IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, src_last)),
            dst: IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 5)),
            sport: 45000,
            dport,
            proto: 6,
        }
    }

    #[test]
    fn rst_packet_checksums_and_headers_valid() {
        let src = std::net::Ipv4Addr::new(10, 0, 0, 5);
        let dst = std::net::Ipv4Addr::new(203, 0, 113, 9);
        let p = build_tcp_rst(src, dst, 443, 51234, 0x11223344, 0x55667788, 0x14);
        assert_eq!(p.len(), 40);
        assert_eq!(p[0], 0x45);
        assert_eq!(u16::from_be_bytes([p[2], p[3]]), 40);
        assert_eq!(p[9], 6);
        assert_eq!(p[20..22], 443u16.to_be_bytes());
        assert_eq!(p[22..24], 51234u16.to_be_bytes());
        assert_eq!(p[32], 0x50);
        assert_eq!(p[33], 0x14);
        assert_eq!(checksum(&p[..20]), 0);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&p[12..20]);
        pseudo.extend_from_slice(&[0, 6, 0, 20]);
        pseudo.extend_from_slice(&p[20..40]);
        assert_eq!(checksum(&pseudo), 0);
    }

    #[test]
    fn reject_respects_severity_category_and_rails() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let cfg = ResponseConfig {
            reject_enabled: true,
            reject_per_source_per_min: 1,
            reject_per_flow_max: 4,
            reject_global_per_sec: 100,
            ..Default::default()
        };
        let mut rc = RejectController::new(cfg.clone(), Box::new(MockReject { calls: calls.clone() }));
        let refused = std::sync::atomic::AtomicU64::new(0);
        let mut sink = EventSink::new(Duration::from_millis(100), "h".into(), "v".into(), "p".into());
        let k = tcp_key(9, 443);
        assert!(rc.on_event(&k, Severity::High, "web_attack", Some(10), Some(20), &mut sink, &refused));
        assert_eq!(calls.lock().unwrap().len(), 2);
        assert!(!rc.on_event(&k, Severity::Medium, "web_attack", Some(10), Some(20), &mut sink, &refused));
        assert!(!rc.on_event(&k, Severity::Critical, "behavior", Some(10), Some(20), &mut sink, &refused));
        assert!(!rc.on_event(&k, Severity::Critical, "protocol_abuse", Some(10), Some(20), &mut sink, &refused));
        assert!(!rc.on_event(&k, Severity::High, "ioc", Some(10), Some(20), &mut sink, &refused));
        assert_eq!(refused.load(std::sync::atomic::Ordering::Relaxed), 1);

        let cfg_off = ResponseConfig { reject_enabled: false, ..cfg };
        let mut rc_off = RejectController::new(cfg_off, Box::new(MockReject { calls: calls.clone() }));
        assert!(!rc_off.on_event(&k, Severity::Critical, "web_attack", Some(1), Some(1), &mut sink, &refused));
    }
}
