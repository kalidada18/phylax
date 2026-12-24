//! Identity & lateral-movement correlation across SMB, Kerberos and RDP metadata.
//! All state is bounded (`max_accounts`, `max_sources`, `max_account_peers`) with
//! oldest-first eviction. Emits non-blocking behavioral signals by default.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::config::IdentityConfig;
use crate::event::Severity;
use crate::kerberos::{is_auth_failure_error, KerberosMeta};

pub const SIG_ID_SPRAY: &str = "identity.spray";
pub const SIG_ID_BRUTEFORCE: &str = "identity.bruteforce";
pub const SIG_ID_HOP: &str = "identity.account_hop";
pub const SIG_ID_NEW_SERVICE: &str = "identity.new_service_access";
pub const SIG_KRB_RC4: &str = "kerberos.rc4_downgrade";
pub const SIG_KRB_TICKET_LIFETIME: &str = "kerberos.ticket_lifetime";

#[derive(Clone, Debug)]
pub struct AuthEvent {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub protocol: &'static str,
    pub account: String,
    pub success: Option<bool>,
    pub service: Option<String>,
}

#[derive(Clone, Debug)]
pub struct IdentitySignal {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub dst_port: u16,
    pub signature_id: &'static str,
    pub signature_name: String,
    pub severity: Severity,
    pub mitre: &'static str,
    pub risk_weight: f64,
}

struct SrcStats {
    window_start: Instant,
    last_seen: Instant,
    failed: HashMap<String, u64>,
    spray_alerted: bool,
    brute_alerted: HashSet<String>,
}

struct AcctSources {
    window_start: Instant,
    last_seen: Instant,
    ips: HashSet<IpAddr>,
    alerted: bool,
}

struct AcctServices {
    window_start: Instant,
    last_seen: Instant,
    services: HashSet<String>,
    alerted: bool,
}

pub struct IdentityEngine {
    cfg: IdentityConfig,
    src_stats: HashMap<IpAddr, SrcStats>,
    acct_sources: HashMap<String, AcctSources>,
    acct_services: HashMap<String, AcctServices>,
    cooldowns: HashMap<(IpAddr, &'static str), Instant>,
}

fn norm_account(account: &str) -> Option<String> {
    let t = account.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("anonymous logon") {
        return None;
    }
    Some(t.to_lowercase().chars().take(128).collect())
}

fn clean_service(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("IPC$") {
        None
    } else {
        Some(t.chars().take(192).collect())
    }
}

impl IdentityEngine {
    pub fn new(cfg: &IdentityConfig) -> Self {
        IdentityEngine {
            cfg: cfg.clone(),
            src_stats: HashMap::new(),
            acct_sources: HashMap::new(),
            acct_services: HashMap::new(),
            cooldowns: HashMap::new(),
        }
    }

    fn cooldown_ok(&mut self, src: IpAddr, sig: &'static str, now: Instant, window: Duration) -> bool {
        if let Some(prev) = self.cooldowns.get(&(src, sig)) {
            if now.duration_since(*prev) < window {
                return false;
            }
        }
        let cap = self.cfg.max_sources.max(1);
        if self.cooldowns.len() >= cap {
            if let Some(oldest) = self.cooldowns.iter().min_by_key(|(_, t)| **t).map(|(k, _)| *k) {
                self.cooldowns.remove(&oldest);
            }
        }
        self.cooldowns.insert((src, sig), now);
        true
    }

    pub fn observe_kerberos(
        &mut self,
        src: IpAddr,
        dst: IpAddr,
        dport: u16,
        m: &KerberosMeta,
    ) -> Vec<IdentitySignal> {
        self.observe_kerberos_at(src, dst, dport, m, Instant::now())
    }

    pub fn observe_kerberos_at(
        &mut self,
        src: IpAddr,
        dst: IpAddr,
        dport: u16,
        m: &KerberosMeta,
        now: Instant,
    ) -> Vec<IdentitySignal> {
        if !self.cfg.enabled {
            return Vec::new();
        }
        let win = Duration::from_secs(self.cfg.window_s.max(1));
        let mut out = Vec::new();

        if m.rc4_only && !self.cfg.allow_rc4 && self.cooldown_ok(src, SIG_KRB_RC4, now, win) {
            out.push(IdentitySignal {
                src,
                dst,
                dst_port: dport,
                signature_id: SIG_KRB_RC4,
                signature_name: format!(
                    "Kerberos RC4-HMAC (etype 23) requested without AES by {} for user {} (roasting/downgrade indicator)",
                    src,
                    m.user.as_deref().unwrap_or("unknown")
                ),
                severity: Severity::Medium,
                mitre: "T1558.004",
                risk_weight: 15.0,
            });
        }

        if let Some(life) = m.ticket_lifetime_s {
            if life > self.cfg.max_ticket_lifetime_hours.saturating_mul(3600)
                && self.cooldown_ok(src, SIG_KRB_TICKET_LIFETIME, now, win)
            {
                out.push(IdentitySignal {
                    src,
                    dst,
                    dst_port: dport,
                    signature_id: SIG_KRB_TICKET_LIFETIME,
                    signature_name: format!(
                        "Long Kerberos ticket lifetime {}h requested by {} for {} (limit {}h, possible golden ticket)",
                        life / 3600,
                        src,
                        m.user.as_deref().unwrap_or("unknown"),
                        self.cfg.max_ticket_lifetime_hours
                    ),
                    severity: Severity::Medium,
                    mitre: "T1558.001",
                    risk_weight: 20.0,
                });
            }
        }

        if m.msg_type == 30 {
            if let Some(code) = m.error_code {
                if is_auth_failure_error(code) {
                    if let Some(user) = m.user.as_deref() {
                        if let Some(ev) = self.auth_from_kerb(src, dst, dport, user, m.service.clone()) {
                            out.extend(self.observe_at(&ev, now));
                        }
                    }
                }
            }
        }
        out
    }

    fn auth_from_kerb(
        &self,
        src: IpAddr,
        dst: IpAddr,
        dport: u16,
        user: &str,
        service: Option<String>,
    ) -> Option<AuthEvent> {
        Some(AuthEvent {
            src_ip: src,
            dst_ip: dst,
            dst_port: dport,
            protocol: "kerberos",
            account: user.to_string(),
            success: Some(false),
            service,
        })
    }

    pub fn observe(&mut self, ev: &AuthEvent) -> Vec<IdentitySignal> {
        self.observe_at(ev, Instant::now())
    }

    pub fn observe_at(&mut self, ev: &AuthEvent, now: Instant) -> Vec<IdentitySignal> {
        if !self.cfg.enabled {
            return Vec::new();
        }
        let mut out = Vec::new();
        let win = Duration::from_secs(self.cfg.window_s.max(1));
        let acct_key = norm_account(&ev.account);

        if ev.success == Some(false) {
            if let Some(ref key) = acct_key {
                let max_sources = self.cfg.max_sources.max(1);
                if !self.src_stats.contains_key(&ev.src_ip) {
                    if self.src_stats.len() >= max_sources {
                        if let Some(oldest) = self
                            .src_stats
                            .iter()
                            .min_by_key(|(_, s)| s.last_seen)
                            .map(|(k, _)| *k)
                        {
                            self.src_stats.remove(&oldest);
                        }
                    }
                    self.src_stats.insert(ev.src_ip, SrcStats {
                        window_start: now,
                        last_seen: now,
                        failed: HashMap::new(),
                        spray_alerted: false,
                        brute_alerted: HashSet::new(),
                    });
                }
                let max_peers = self.cfg.max_account_peers.max(1);
                if let Some(st) = self.src_stats.get_mut(&ev.src_ip) {
                    if now.duration_since(st.window_start) >= win {
                        st.window_start = now;
                        st.failed.clear();
                        st.spray_alerted = false;
                        st.brute_alerted.clear();
                    }
                    st.last_seen = now;
                    let cnt = st.failed.get(key).copied().unwrap_or(0);
                    if cnt > 0 || st.failed.len() < max_peers {
                        st.failed.insert(key.clone(), cnt + 1);
                    }
                    let attempts = st.failed.get(key).copied().unwrap_or(0);

                    if !st.spray_alerted
                        && st.failed.len() >= self.cfg.spray_min_accounts.max(1)
                    {
                        st.spray_alerted = true;
                        out.push(IdentitySignal {
                            src: ev.src_ip,
                            dst: ev.dst_ip,
                            dst_port: ev.dst_port,
                            signature_id: SIG_ID_SPRAY,
                            signature_name: format!(
                                "Password spraying ({}) from {}: {} distinct failed accounts in {}s window",
                                ev.protocol,
                                ev.src_ip,
                                st.failed.len(),
                                self.cfg.window_s
                            ),
                            severity: Severity::High,
                            mitre: "T1110.003",
                            risk_weight: 20.0,
                        });
                    }

                    if attempts >= self.cfg.bruteforce_min_failures.max(1)
                        && st.brute_alerted.len() < max_peers
                        && st.brute_alerted.insert(key.clone())
                    {
                        out.push(IdentitySignal {
                            src: ev.src_ip,
                            dst: ev.dst_ip,
                            dst_port: ev.dst_port,
                            signature_id: SIG_ID_BRUTEFORCE,
                            signature_name: format!(
                                "Password brute force ({}) from {} against account '{}': {} failures in {}s",
                                ev.protocol, ev.src_ip, key, attempts, self.cfg.window_s
                            ),
                            severity: Severity::High,
                            mitre: "T1110.001",
                            risk_weight: 20.0,
                        });
                    }
                }
            }
        }

        if ev.success == Some(true) {
            if let Some(ref key) = acct_key {
                let max_accounts = self.cfg.max_accounts.max(1);
                if !self.acct_sources.contains_key(key) {
                    if self.acct_sources.len() >= max_accounts {
                        if let Some(oldest) = self
                            .acct_sources
                            .iter()
                            .min_by_key(|(_, s)| s.last_seen)
                            .map(|(k, _)| k.clone())
                        {
                            self.acct_sources.remove(&oldest);
                        }
                    }
                    self.acct_sources.insert(key.clone(), AcctSources {
                        window_start: now,
                        last_seen: now,
                        ips: HashSet::new(),
                        alerted: false,
                    });
                }
                if let Some(st) = self.acct_sources.get_mut(key) {
                    if now.duration_since(st.window_start) >= win {
                        st.window_start = now;
                        st.ips.clear();
                        st.alerted = false;
                    }
                    st.last_seen = now;
                    if st.ips.len() < self.cfg.max_account_peers.max(1) {
                        st.ips.insert(ev.src_ip);
                    }
                    if !st.alerted && st.ips.len() >= self.cfg.hop_min_sources.max(1) {
                        st.alerted = true;
                        out.push(IdentitySignal {
                            src: ev.src_ip,
                            dst: ev.dst_ip,
                            dst_port: ev.dst_port,
                            signature_id: SIG_ID_HOP,
                            signature_name: format!(
                                "Account '{}' authenticated successfully from {} distinct sources in {}s (latest {})",
                                key,
                                st.ips.len(),
                                self.cfg.window_s,
                                ev.src_ip
                            ),
                            severity: Severity::High,
                            mitre: "T1078",
                            risk_weight: 25.0,
                        });
                    }
                }
            }
        }

        if let (Some(ref key), Some(svc_raw)) = (&acct_key, &ev.service) {
            if let Some(svc) = clean_service(svc_raw) {
                let max_accounts = self.cfg.max_accounts.max(1);
                if !self.acct_services.contains_key(key) {
                    if self.acct_services.len() >= max_accounts {
                        if let Some(oldest) = self
                            .acct_services
                            .iter()
                            .min_by_key(|(_, s)| s.last_seen)
                            .map(|(k, _)| k.clone())
                        {
                            self.acct_services.remove(&oldest);
                        }
                    }
                    self.acct_services.insert(key.clone(), AcctServices {
                        window_start: now,
                        last_seen: now,
                        services: HashSet::new(),
                        alerted: false,
                    });
                }
                if let Some(st) = self.acct_services.get_mut(key) {
                    if now.duration_since(st.window_start) >= win {
                        st.window_start = now;
                        st.alerted = false;
                    }
                    st.last_seen = now;
                    let is_new = !st.services.contains(&svc);
                    if st.services.len() < 64 {
                        st.services.insert(svc.clone());
                    }
                    if is_new
                        && !st.alerted
                        && st.services.len() > self.cfg.new_service_min_baseline
                        && self.cfg.new_service_min_baseline > 0
                    {
                        st.alerted = true;
                        out.push(IdentitySignal {
                            src: ev.src_ip,
                            dst: ev.dst_ip,
                            dst_port: ev.dst_port,
                            signature_id: SIG_ID_NEW_SERVICE,
                            signature_name: format!(
                                "Account '{}' accessed new service/share '{}' on {} ({} known services) via {}",
                                key, svc, ev.dst_ip, st.services.len(), ev.protocol
                            ),
                            severity: Severity::Medium,
                            mitre: "T1021",
                            risk_weight: 12.0,
                        });
                    }
                }
            }
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn cfg() -> IdentityConfig {
        IdentityConfig::default()
    }

    fn fail(src: &str, user: &str) -> AuthEvent {
        AuthEvent {
            src_ip: ip(src),
            dst_ip: ip("10.0.0.10"),
            dst_port: 445,
            protocol: "smb",
            account: user.to_string(),
            success: Some(false),
            service: None,
        }
    }

    fn ok(src: &str, user: &str, service: &str) -> AuthEvent {
        AuthEvent {
            src_ip: ip(src),
            dst_ip: ip("10.0.0.10"),
            dst_port: 445,
            protocol: "smb",
            account: user.to_string(),
            success: Some(true),
            service: Some(service.to_string()),
        }
    }

    fn count(hits: &[IdentitySignal], sig: &str) -> usize {
        hits.iter().filter(|h| h.signature_id == sig).count()
    }

    #[test]
    fn spray_and_bruteforce_fire_once_per_window() {
        let mut eng = IdentityEngine::new(&cfg());
        let t0 = Instant::now();
        let mut sprays = 0;
        for i in 0..10 {
            let u = format!("user{}", i);
            sprays += count(&eng.observe_at(&fail("10.0.0.5", &u), t0), SIG_ID_SPRAY);
        }
        assert_eq!(sprays, 1);

        let mut eng2 = IdentityEngine::new(&cfg());
        let mut bf = 0;
        for _ in 0..15 {
            bf += count(&eng2.observe_at(&fail("10.0.0.6", "admin"), t0), SIG_ID_BRUTEFORCE);
        }
        assert_eq!(bf, 1);
        // Case-insensitive account key
        let later = t0 + Duration::from_secs(301);
        let mut bf2 = 0;
        for i in 0..12 {
            let u = if i % 2 == 0 { "Admin" } else { "ADMIN" };
            bf2 += count(&eng2.observe_at(&fail("10.0.0.6", u), later), SIG_ID_BRUTEFORCE);
        }
        assert_eq!(bf2, 1);
    }

    #[test]
    fn account_hop_and_new_service_access() {
        let mut cfg = cfg();
        cfg.new_service_min_baseline = 2;
        let mut eng = IdentityEngine::new(&cfg);
        let t0 = Instant::now();
        let mut hops = 0;
        for i in 1..=6u8 {
            let src = format!("10.0.1.{}", i);
            hops += count(&eng.observe_at(&ok(&src, "svc_user", "C$"), t0), SIG_ID_HOP);
        }
        assert_eq!(hops, 1);

        let mut eng2 = IdentityEngine::new(&cfg);
        assert_eq!(count(&eng2.observe_at(&ok("10.0.0.2", "bob", "C$"), t0), SIG_ID_NEW_SERVICE), 0);
        assert_eq!(count(&eng2.observe_at(&ok("10.0.0.2", "bob", "D$"), t0), SIG_ID_NEW_SERVICE), 0);
        assert_eq!(count(&eng2.observe_at(&ok("10.0.0.2", "bob", "E$"), t0), SIG_ID_NEW_SERVICE), 1);
        assert_eq!(count(&eng2.observe_at(&ok("10.0.0.2", "bob", "F$"), t0), SIG_ID_NEW_SERVICE), 0);
        // IPC$ never counts as a novel service
        assert_eq!(count(&eng2.observe_at(&ok("10.0.0.2", "bob", "IPC$"), t0), SIG_ID_NEW_SERVICE), 0);
    }

    #[test]
    fn kerberos_rc4_and_ticket_lifetime_and_error_spray() {
        let mut eng = IdentityEngine::new(&cfg());
        let m = KerberosMeta {
            msg_type: 10,
            msg_name: "AS-REQ",
            user: Some("alice".to_string()),
            realm: Some("CORP".to_string()),
            etypes: vec![23],
            rc4_only: true,
            ticket_lifetime_s: Some(48 * 3600),
            ..Default::default()
        };
        let out = eng.observe_kerberos(ip("10.0.0.5"), ip("10.0.0.53"), 88, &m);
        assert_eq!(count(&out, SIG_KRB_RC4), 1);
        assert_eq!(count(&out, SIG_KRB_TICKET_LIFETIME), 1);
        // Cooldown prevents immediate repeat
        assert!(eng.observe_kerberos(ip("10.0.0.5"), ip("10.0.0.53"), 88, &m).is_empty());

        // Preauth-required (24) must not count as failure
        let preauth = KerberosMeta {
            msg_type: 30,
            msg_name: "KRB-ERROR",
            user: Some("u1".to_string()),
            error_code: Some(24),
            ..Default::default()
        };
        assert!(eng.observe_kerberos(ip("10.0.0.9"), ip("10.0.0.53"), 88, &preauth).is_empty());
    }

    #[test]
    fn state_caps_hold() {
        let mut cfg = cfg();
        cfg.max_accounts = 10;
        cfg.max_sources = 5;
        let mut eng = IdentityEngine::new(&cfg);
        for i in 0..50 {
            let src = format!("10.1.{}.{}", i / 250, i % 250);
            let u = format!("u{}", i);
            eng.observe(&fail(&src, &u));
            eng.observe(&ok(&src, &u, "C$"));
        }
        assert!(eng.acct_sources.len() <= 10);
        assert!(eng.acct_services.len() <= 10);
        assert!(eng.src_stats.len() <= 5);
    }
}
