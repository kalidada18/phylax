use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IocEntry {
    pub technique: Option<String>, // optional MITRE technique from the feed line
    pub category: Option<String>,  // optional feed category (e.g. Suricata rule msg)
    pub confidence: u8,            // 0-100; 100 for manual IOC files
    pub source: Option<String>,    // feed source name or None for local manual files
    pub expires_at_ms: Option<u64>, // None = non-expiring (manual IOCs always win)
}

impl Default for IocEntry {
    fn default() -> Self {
        Self { technique: None, category: None, confidence: 100, source: None, expires_at_ms: None }
    }
}

fn now_ms() -> u64 {
    crate::now_ms()
}

fn is_expired(e: &IocEntry, now: u64) -> bool {
    e.expires_at_ms.map(|t| t <= now).unwrap_or(false)
}

pub struct IocSet {
    v4_exact: HashMap<u32, IocEntry>,
    v4_cidrs: Vec<(u32, u32, IocEntry)>, // (net, mask, entry)
    v6_exact: HashMap<u128, IocEntry>,
    v6_cidrs: Vec<(u128, u128, IocEntry)>, // (net, mask, entry)
    domains: Vec<(String, IocEntry)>,      // lowercase, no trailing dot, no "*." prefix
}

impl IocSet {
    /// Load indicators from a text file. Format per line:
    ///   `1.2.3.4`  or `1.2.3.0/24` or `2001:db8::/32` or `evil.com` / `*.evil.com`,
    ///   optionally `,T1071` technique suffix.
    /// '#' starts a comment; blank lines ignored; malformed lines skipped silently.
    pub fn load(path: &Path) -> std::io::Result<Self> {
        let mut set = Self::empty();
        set.extend_from_path(path)?;
        Ok(set)
    }

    /// Read another feed file into this set (plain IP/CIDR/domain lines or Suricata ip rules).
    pub fn extend_from_path(&mut self, path: &Path) -> std::io::Result<()> {
        let text = fs::read_to_string(path)?;
        for line in text.lines() {
            self.insert_line(line);
        }
        Ok(())
    }

    /// Exact IP match first, then longest-prefix (or any-prefix) CIDR match.
    pub fn lookup(&self, ip: IpAddr) -> Option<&IocEntry> {
        let now = now_ms();
        match ip {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                if let Some(e) = self.v4_exact.get(&bits).filter(|e| !is_expired(e, now)) {
                    return Some(e);
                }
                self.v4_cidrs
                    .iter()
                    .find(|(net, mask, e)| (bits & *mask) == *net && !is_expired(e, now))
                    .map(|(_, _, e)| e)
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                if let Some(e) = self.v6_exact.get(&bits).filter(|e| !is_expired(e, now)) {
                    return Some(e);
                }
                self.v6_cidrs
                    .iter()
                    .find(|(net, mask, e)| (bits & *mask) == *net && !is_expired(e, now))
                    .map(|(_, _, e)| e)
            }
        }
    }

    /// Domain match: exact name or any subdomain (query ends with ".<domain>").
    /// Plain and `*.`-prefixed feed entries are stored identically, so both match
    /// subdomains and the exact name.
    pub fn lookup_domain(&self, name: &str) -> Option<&IocEntry> {
        let q = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if q.is_empty() {
            return None;
        }
        // ponytail: linear domain scan; sort/trie if the domain feed grows.
        let now = now_ms();
        self.domains
            .iter()
            .find(|(dom, e)| {
                !is_expired(e, now)
                    && (q == *dom
                        || (q.len() > dom.len()
                            && q.ends_with(dom.as_str())
                            && q.as_bytes()[q.len() - dom.len() - 1] == b'.'))
            })
            .map(|(_, e)| e)
    }

    pub fn len(&self) -> usize {
        let now = now_ms();
        self.v4_exact.values().filter(|e| !is_expired(e, now)).count()
            + self.v4_cidrs.iter().filter(|(_, _, e)| !is_expired(e, now)).count()
            + self.v6_exact.values().filter(|e| !is_expired(e, now)).count()
            + self.v6_cidrs.iter().filter(|(_, _, e)| !is_expired(e, now)).count()
            + self.domains.iter().filter(|(_, e)| !is_expired(e, now)).count()
    }
}

/// Also expose a pure constructor for tests and future inline feeds:
impl IocSet {
    pub fn empty() -> Self {
        Self {
            v4_exact: HashMap::new(),
            v4_cidrs: Vec::new(),
            v6_exact: HashMap::new(),
            v6_cidrs: Vec::new(),
            domains: Vec::new(),
        }
    }

    pub fn insert_line(&mut self, line: &str) {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            return;
        }
        if let Some((ip, category)) = parse_suricata_ip_rule(line) {
            let entry = IocEntry { category, ..Default::default() };
            self.upsert_ip(ip, entry);
            return;
        }
        let mut parts = line.split(',');
        let indicator = parts.next().unwrap_or("").trim();
        let technique = parts
            .next()
            .map(|t| t.trim().to_uppercase())
            .filter(|t| !t.is_empty());
        if indicator.is_empty() {
            return;
        }
        let entry = IocEntry { technique, category: None, ..Default::default() };
        self.insert_indicator(indicator, entry);
    }

    /// Inserts an IP, CIDR or domain string with the supplied metadata.
    /// Idempotent for CIDRs/domains/IPs, and never overwrites a non-expiring
    /// manual entry with an expiring feed entry.
    pub fn insert_indicator(&mut self, indicator: &str, entry: IocEntry) {
        if let Some((addr, prefix)) = indicator.split_once('/') {
            let Ok(ip) = addr.trim().parse::<IpAddr>() else {
                return;
            };
            let Ok(prefix) = prefix.trim().parse::<u8>() else {
                return;
            };
            match ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return;
                    }
                    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
                    self.upsert_cidr4(u32::from(v4) & mask, mask, entry);
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return;
                    }
                    let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
                    self.upsert_cidr6(u128::from(v6) & mask, mask, entry);
                }
            }
            return;
        }
        if let Ok(ip) = indicator.trim().parse::<IpAddr>() {
            self.upsert_ip(ip, entry);
        } else if let Some(domain) = parse_domain(indicator.trim()) {
            self.upsert_domain(domain, entry);
        }
    }

    /// Removes expired feed entries from storage and returns how many were pruned.
    pub fn prune_expired(&mut self) -> usize {
        let now = now_ms();
        let before = self.v4_exact.len() + self.v4_cidrs.len() + self.v6_exact.len() + self.v6_cidrs.len() + self.domains.len();
        self.v4_exact.retain(|_, e| !is_expired(e, now));
        self.v6_exact.retain(|_, e| !is_expired(e, now));
        self.v4_cidrs.retain(|(_, _, e)| !is_expired(e, now));
        self.v6_cidrs.retain(|(_, _, e)| !is_expired(e, now));
        self.domains.retain(|(_, e)| !is_expired(e, now));
        before - (self.v4_exact.len() + self.v4_cidrs.len() + self.v6_exact.len() + self.v6_cidrs.len() + self.domains.len())
    }

    fn prefer_existing(existing: &IocEntry, incoming: &IocEntry) -> bool {
        // Manual (non-expiring) entries win over expiring feed entries.
        existing.expires_at_ms.is_none() && incoming.expires_at_ms.is_some()
    }

    fn upsert_ip(&mut self, ip: IpAddr, entry: IocEntry) {
        match ip {
            IpAddr::V4(v4) => {
                let k = u32::from(v4);
                if !self.v4_exact.get(&k).map(|e| Self::prefer_existing(e, &entry)).unwrap_or(false) {
                    self.v4_exact.insert(k, entry);
                }
            }
            IpAddr::V6(v6) => {
                let k = u128::from(v6);
                if !self.v6_exact.get(&k).map(|e| Self::prefer_existing(e, &entry)).unwrap_or(false) {
                    self.v6_exact.insert(k, entry);
                }
            }
        }
    }

    fn upsert_cidr4(&mut self, net: u32, mask: u32, entry: IocEntry) {
        if let Some((_, _, e)) = self.v4_cidrs.iter_mut().find(|(n, m, _)| *n == net && *m == mask) {
            if !Self::prefer_existing(e, &entry) {
                *e = entry;
            }
        } else {
            self.v4_cidrs.push((net, mask, entry));
        }
    }

    fn upsert_cidr6(&mut self, net: u128, mask: u128, entry: IocEntry) {
        if let Some((_, _, e)) = self.v6_cidrs.iter_mut().find(|(n, m, _)| *n == net && *m == mask) {
            if !Self::prefer_existing(e, &entry) {
                *e = entry;
            }
        } else {
            self.v6_cidrs.push((net, mask, entry));
        }
    }

    fn upsert_domain(&mut self, domain: String, entry: IocEntry) {
        if let Some((_, e)) = self.domains.iter_mut().find(|(d, _)| *d == domain) {
            if !Self::prefer_existing(e, &entry) {
                *e = entry;
            }
        } else {
            self.domains.push((domain, entry));
        }
    }
}

/// Suricata/Snort ip rule line, e.g.
/// `drop ip 1.2.3.4 any -> any any (msg:"Threatbase Malicious|Scanner"; sid:50000000; rev:1;)`
fn parse_suricata_ip_rule(line: &str) -> Option<(IpAddr, Option<String>)> {
    let mut it = line.split_whitespace();
    let action = it.next()?;
    if !matches!(action, "drop" | "alert" | "reject") {
        return None;
    }
    if it.next()? != "ip" {
        return None;
    }
    let ip: IpAddr = it.next()?.parse().ok()?;
    if !line.contains('(') || !line.contains("msg:") {
        return None;
    }
    let category = line
        .split("msg:\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .map(|m| m.trim())
        .map(|m| m.strip_prefix("Threatbase ").or_else(|| m.strip_prefix("Phylax ")).unwrap_or(m).to_string())
        .filter(|s| !s.is_empty());
    Some((ip, category))
}

/// Hostname-ish indicator: optional `*.` wildcard, lowercase, no trailing dot.
/// Returns None if not a plausible domain (no dot, bad label, whitespace, etc.).
fn parse_domain(indicator: &str) -> Option<String> {
    if indicator.contains(char::is_whitespace) {
        return None;
    }
    let s = indicator.strip_prefix("*.").unwrap_or(indicator);
    let s = s.trim_end_matches('.');
    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return None;
    }
    for label in s.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
    }
    Some(s.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_lookup() {
        let mut s = IocSet::empty();
        s.insert_line("1.2.3.4");
        s.insert_line("10.0.0.0/24,T1071");
        s.insert_line("2001:db8::1");
        s.insert_line(" 2001:db8:abcd::/64 , t1059 # inline comment");
        s.insert_line("# full comment");
        s.insert_line("");
        s.insert_line("not-an-ip");
        s.insert_line("10.0.0.0/33");
        s.insert_line("2001:db8::/129");
        assert_eq!(s.len(), 4);

        let hit = s.lookup("1.2.3.4".parse().unwrap()).unwrap();
        assert_eq!(hit.technique, None);
        assert!(s.lookup("1.2.3.5".parse().unwrap()).is_none());

        let hit = s.lookup("10.0.0.77".parse().unwrap()).unwrap();
        assert_eq!(hit.technique.as_deref(), Some("T1071"));
        assert!(s.lookup("10.0.1.77".parse().unwrap()).is_none());

        assert!(s.lookup("2001:db8::1".parse().unwrap()).is_some());
        let hit = s.lookup("2001:db8:abcd::99".parse().unwrap()).unwrap();
        assert_eq!(hit.technique.as_deref(), Some("T1059"));
        assert!(s.lookup("2001:db8:abce::1".parse().unwrap()).is_none());
    }

    #[test]
    fn zero_and_full_prefixes() {
        let mut s = IocSet::empty();
        s.insert_line("0.0.0.0/0");
        s.insert_line("9.9.9.9/32");
        s.insert_line("2001:db8::/128");
        assert_eq!(s.len(), 3);
        assert!(s.lookup("8.8.8.8".parse().unwrap()).is_some());
        assert!(s.lookup("9.9.9.9".parse().unwrap()).is_some());
        assert!(s.lookup("2001:db8::".parse().unwrap()).is_some());
        assert!(s.lookup("2001:db8::1".parse().unwrap()).is_none());

        let mut any6 = IocSet::empty();
        any6.insert_line("::/0,T0000");
        assert!(any6.lookup("2001:db8::1".parse().unwrap()).is_some());
        assert!(any6.lookup("1.2.3.4".parse().unwrap()).is_none());
    }

    #[test]
    fn domain_indicators() {
        let mut s = IocSet::empty();
        s.insert_line("evil.com,T1071");
        s.insert_line("*.Phish.Example");
        s.insert_line("not-an-ip");
        s.insert_line("10.0.0.0/33");
        s.insert_line("2001:db8::/129");
        assert_eq!(s.len(), 2);

        let hit = s.lookup_domain("evil.com").unwrap();
        assert_eq!(hit.technique.as_deref(), Some("T1071"));
        assert_eq!(
            s.lookup_domain("a.b.evil.com").unwrap().technique.as_deref(),
            Some("T1071")
        );
        assert!(s.lookup_domain("notevil.com").is_none());
        assert!(s.lookup_domain("evil.com.").is_some());
        assert!(s.lookup_domain("EVIL.COM").is_some());
        assert!(s.lookup_domain("A.Evil.Com.").is_some());

        assert!(s.lookup_domain("sub.phish.example").is_some());
        assert!(s.lookup_domain("phish.example").is_some());
        assert!(s.lookup_domain("notphish.example").is_none());
    }
    #[test]
    fn suricata_ip_rules_and_categories() {
        let mut s = IocSet::empty();
        s.insert_line("drop ip 1.2.3.4 any -> any any (msg:\"Threatbase Malicious|Scanner\"; sid:50000000; rev:1;)");
        s.insert_line("alert ip 2001:db8::5 any -> any any (msg:\"Threatbase C2\"; sid:50000001; rev:1;)");
        s.insert_line("drop ip not-an-ip any -> any any (msg:\"Threatbase Bad\"; sid:1;)");
        s.insert_line("5.6.7.8");
        assert_eq!(s.len(), 3);
        let hit = s.lookup("1.2.3.4".parse().unwrap()).unwrap();
        assert_eq!(hit.category.as_deref(), Some("Malicious|Scanner"));
        assert_eq!(hit.technique, None);
        let hit = s.lookup("2001:db8::5".parse().unwrap()).unwrap();
        assert_eq!(hit.category.as_deref(), Some("C2"));
        let hit = s.lookup("5.6.7.8".parse().unwrap()).unwrap();
        assert_eq!(hit.category, None);
    }

}

#[cfg(test)]
mod expiry_tests {
    use super::*;

    #[test]
    fn expiring_feed_entries_filter_and_prune_and_manual_wins() {
        let now = now_ms();
        let mut s = IocSet::empty();
        s.insert_indicator("10.0.0.0/8", IocEntry {
            confidence: 80,
            source: Some("feedA".into()),
            expires_at_ms: Some(now + 60_000),
            ..Default::default()
        });
        s.insert_indicator("10.0.0.0/8", IocEntry {
            confidence: 70,
            source: Some("feedB".into()),
            expires_at_ms: Some(now + 120_000),
            ..Default::default()
        });
        assert_eq!(s.v4_cidrs.len(), 1, "duplicate CIDRs must deduplicate");
        assert_eq!(s.lookup("10.1.2.3".parse().unwrap()).unwrap().confidence, 70);

        s.insert_line("10.0.0.0/8,T1059");
        s.insert_indicator("10.0.0.0/8", IocEntry {
            confidence: 99,
            expires_at_ms: Some(now + 999_999),
            ..Default::default()
        });
        let e = s.lookup("10.1.2.3".parse().unwrap()).unwrap();
        assert_eq!(e.expires_at_ms, None, "manual non-expiring entry must not be overwritten by feed");
        assert_eq!(e.technique.as_deref(), Some("T1059"));

        s.insert_indicator("5.6.7.8", IocEntry {
            expires_at_ms: Some(now - 1),
            ..Default::default()
        });
        assert!(s.lookup("5.6.7.8".parse().unwrap()).is_none(), "expired exact IP must not match");
        assert!(s.prune_expired() >= 1);
        assert_eq!(s.lookup("10.1.2.3".parse().unwrap()).unwrap().technique.as_deref(), Some("T1059"));
    }
}
