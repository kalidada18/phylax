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
