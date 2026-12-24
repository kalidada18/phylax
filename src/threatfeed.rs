//! Threat intelligence feed ingestion (STIX 2.x / TAXII envelope, MISP JSON,
//! plain text) with bounded HTTP/TLS fetching and an expiring IOC cache poller.
//! API keys are passed via argv or socket headers and are never logged.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::process::Command;
use std::sync::{Arc, OnceLock, Weak};
use std::thread;
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::Value;

use crate::config::{ThreatFeedSource, ThreatFeedsConfig};
use crate::ioc::{IocEntry, IocSet};
use crate::Shared;

const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedIoc {
    pub indicator: String,
    pub confidence: Option<u8>,
    pub category: Option<String>,
    pub technique: Option<String>,
    pub expires_at_ms: Option<u64>,
}

/// Civil date (UTC) to days since 1970-01-01 (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn parse_rfc3339_ms(s: &str) -> Option<u64> {
    let b = s.trim().as_bytes();
    if b.len() < 20 {
        return None;
    }
    if b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') || b.get(10).map(|c| !matches!(c, b'T' | b't' | b' ')).unwrap_or(true) || b.get(13) != Some(&b':') || b.get(16) != Some(&b':') {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let part = std::str::from_utf8(b.get(r)?).ok()?;
        if !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse::<i64>().ok()
    };
    let year = num(0..4)?;
    let month = num(5..7)?;
    let day = num(8..10)?;
    let hour = num(11..13)?;
    let minute = num(14..16)?;
    let second = num(17..19)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut pos = 19usize;
    let mut millis: i64 = 0;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let start = pos;
        let mut digits = 0;
        while pos < b.len() && b[pos].is_ascii_digit() {
            if digits < 3 {
                millis = millis * 10 + (b[pos] - b'0') as i64;
                digits += 1;
            }
            pos += 1;
        }
        if pos == start {
            return None;
        }
        while digits < 3 {
            millis *= 10;
            digits += 1;
        }
    }
    let tz_off_sec: i64 = match b.get(pos) {
        Some(b'Z' | b'z') if pos + 1 == b.len() => 0,
        Some(sign @ (b'+' | b'-')) if pos + 6 == b.len() && b.get(pos + 3) == Some(&b':') => {
            let th = b.get(pos + 1..pos + 3).and_then(|s| std::str::from_utf8(s).ok()).and_then(|s| s.parse::<i64>().ok())?;
            let tm = b.get(pos + 4..pos + 6).and_then(|s| std::str::from_utf8(s).ok()).and_then(|s| s.parse::<i64>().ok())?;
            if th > 23 || tm > 59 {
                return None;
            }
            let off = th * 3600 + tm * 60;
            if *sign == b'+' { off } else { -off }
        }
        _ => return None,
    };
    let days = days_from_civil(year, month, day);
    let total_ms = (days * 86_400 + hour * 3600 + minute * 60 + second - tz_off_sec) * 1000 + millis;
    if total_ms < 0 { None } else { Some(total_ms as u64) }
}

fn host_from_url(raw: &str) -> Option<String> {
    let rest = raw.split_once("://").map(|(_, r)| r).unwrap_or(raw);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        let h = &host_port[1..end];
        return h.parse::<IpAddr>().ok().map(|ip| ip.to_string());
    }
    let host = host_port.split(':').next().unwrap_or(host_port).trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.contains(char::is_whitespace) {
        return None;
    }
    Some(host)
}

fn clean_domain(raw: &str) -> Option<String> {
    let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let s = s.strip_prefix("*.").unwrap_or(&s);
    if s.is_empty() || !s.contains('.') || s.contains('/') || s.contains(':') || s.contains(char::is_whitespace) {
        return None;
    }
    Some(s.to_string())
}

fn normalize_indicator(kind_hint: &str, raw: &str) -> Vec<String> {
    let v = raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if v.is_empty() || v.len() > 512 {
        return Vec::new();
    }
    match kind_hint {
        "domain" | "domain-name" | "hostname" => clean_domain(v).into_iter().collect(),
        "url" => host_from_url(v).into_iter().collect(),
        _ => {
            if let Ok(ip) = v.parse::<IpAddr>() {
                return vec![ip.to_string()];
            }
            if let Some((addr, p)) = v.split_once('/') {
                if let (Ok(ip), Ok(plen)) = (addr.trim().parse::<IpAddr>(), p.trim().parse::<u8>()) {
                    let max = if ip.is_ipv4() { 32 } else { 128 };
                    if plen <= max {
                        return vec![format!("{}/{}", ip, plen)];
                    }
                }
            }
            Vec::new()
        }
    }
}

fn stix_pattern_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(ipv4-addr|ipv6-addr|domain-name|url):value\s*=\s*['"]([^'"]+)['"]"#).unwrap())
}

pub fn parse_stix_indicators(body: &str, default_ttl_s: u64, now_ms: u64) -> Result<Vec<FeedIoc>, String> {
    let root: Value = serde_json::from_str(body).map_err(|e| format!("invalid STIX JSON: {}", e))?;
    let objects: Vec<&Value> = if let Some(arr) = root.get("objects").and_then(|v| v.as_array()) {
        arr.iter().collect()
    } else if root.get("type").and_then(|v| v.as_str()) == Some("indicator") {
        vec![&root]
    } else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    let ttl_ms = default_ttl_s.saturating_mul(1000);
    for obj in objects {
        if obj.get("type").and_then(|v| v.as_str()) != Some("indicator") {
            continue;
        }
        if obj.get("revoked").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        if let Some(vf) = obj.get("valid_from").and_then(|v| v.as_str()).and_then(parse_rfc3339_ms) {
            if vf > now_ms + 60_000 {
                continue;
            }
        }
        let expires_at_ms = obj
            .get("valid_until")
            .and_then(|v| v.as_str())
            .and_then(parse_rfc3339_ms)
            .or_else(|| Some(now_ms.saturating_add(ttl_ms)));
        if let Some(exp) = expires_at_ms {
            if exp <= now_ms {
                continue;
            }
        }
        let confidence = obj.get("confidence").and_then(|v| v.as_u64()).map(|c| c.min(100) as u8);
        let category = obj.get("labels").and_then(|v| v.as_array()).and_then(|arr| {
            arr.iter().filter_map(|v| v.as_str()).find(|s| *s != "malicious-activity" && *s != "unknown").map(|s| s.to_string())
        });
        let technique = obj.get("external_references").and_then(|v| v.as_array()).and_then(|arr| {
            arr.iter().filter_map(|r| r.get("external_id").and_then(|id| id.as_str())).find(|id| id.starts_with('T') && id.len() >= 5).map(|s| s.to_string())
        });
        if let Some(pattern) = obj.get("pattern").and_then(|v| v.as_str()) {
            for cap in stix_pattern_re().captures_iter(pattern) {
                let kind = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                let raw = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                for ind in normalize_indicator(kind, raw) {
                    out.push(FeedIoc {
                        indicator: ind,
                        confidence,
                        category: category.clone(),
                        technique: technique.clone(),
                        expires_at_ms,
                    });
                }
            }
        }
    }
    Ok(out)
}

fn collect_misp_attribute_lists<'a>(val: &'a Value, depth: usize, out: &mut Vec<&'a Value>) {
    if depth > 8 {
        return;
    }
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_misp_attribute_lists(item, depth + 1, out);
            }
        }
        Value::Object(map) => {
            if let Some(attrs) = map.get("Attribute").and_then(|v| v.as_array()) {
                out.push(val);
                let _ = attrs;
            }
            for (k, v) in map {
                if k != "Attribute" && (k == "response" || k == "Event" || k == "events" || v.is_array() || v.is_object()) {
                    collect_misp_attribute_lists(v, depth + 1, out);
                }
            }
        }
        _ => {}
    }
}

pub fn parse_misp_indicators(body: &str, default_ttl_s: u64, now_ms: u64) -> Result<Vec<FeedIoc>, String> {
    let root: Value = serde_json::from_str(body).map_err(|e| format!("invalid MISP JSON: {}", e))?;
    let mut holders = Vec::new();
    collect_misp_attribute_lists(&root, 0, &mut holders);

    let mut out = Vec::new();
    let ttl_ms = default_ttl_s.saturating_mul(1000);
    for holder in holders {
        let empty_attrs = Vec::new();
        let attrs = holder.get("Attribute").and_then(|v| v.as_array()).unwrap_or(&empty_attrs);
        for a in attrs {
            if a.get("to_ids").map(|v| v == &Value::Bool(false) || v == &Value::String("0".into())).unwrap_or(false) {
                continue;
            }
            if a.get("expired").map(|v| v == &Value::Bool(true) || v == &Value::String("1".into())).unwrap_or(false) {
                continue;
            }
            let atype = a.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let value = a.get("value").and_then(|v| v.as_str()).unwrap_or("");
            let kind = match atype {
                "ip-src" | "ip-dst" | "ip" | "cidr" => "ip",
                "domain" | "hostname" => "domain",
                "domain|ip" => {
                    for part in value.split('|') {
                        let p = part.trim();
                        if p.parse::<IpAddr>().is_ok() {
                            for ind in normalize_indicator("ip", p) {
                                out.push(FeedIoc {
                                    indicator: ind,
                                    confidence: None,
                                    category: a.get("category").and_then(|v| v.as_str()).map(|s| s.to_string()),
                                    technique: None,
                                    expires_at_ms: Some(now_ms.saturating_add(ttl_ms)),
                                });
                            }
                        } else if let Some(d) = clean_domain(p) {
                            out.push(FeedIoc {
                                indicator: d,
                                confidence: None,
                                category: a.get("category").and_then(|v| v.as_str()).map(|s| s.to_string()),
                                technique: None,
                                expires_at_ms: Some(now_ms.saturating_add(ttl_ms)),
                            });
                        }
                    }
                    continue;
                }
                "url" => "url",
                _ => continue,
            };
            for token in value.split('|') {
                for ind in normalize_indicator(kind, token) {
                    out.push(FeedIoc {
                        indicator: ind,
                        confidence: None,
                        category: a.get("category").and_then(|v| v.as_str()).map(|s| s.to_string()),
                        technique: None,
                        expires_at_ms: Some(now_ms.saturating_add(ttl_ms)),
                    });
                }
            }
        }
    }
    Ok(out)
}

pub fn parse_plain_indicators(body: &str, default_ttl_s: u64, now_ms: u64) -> Vec<FeedIoc> {
    let mut out = Vec::new();
    let ttl_ms = default_ttl_s.saturating_mul(1000);
    for line in body.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let first = line.split(',').next().unwrap_or(line).split_whitespace().next().unwrap_or("");
        for ind in normalize_indicator("ip", first).into_iter().chain(clean_domain(first)) {
            out.push(FeedIoc {
                indicator: ind,
                confidence: None,
                category: None,
                technique: None,
                expires_at_ms: Some(now_ms.saturating_add(ttl_ms)),
            });
        }
    }
    out
}

pub fn parse_feed(kind: &str, body: &str, default_ttl_s: u64, now_ms: u64) -> Result<Vec<FeedIoc>, String> {
    match kind {
        "misp" => parse_misp_indicators(body, default_ttl_s, now_ms),
        "plain" => Ok(parse_plain_indicators(body, default_ttl_s, now_ms)),
        _ => parse_stix_indicators(body, default_ttl_s, now_ms),
    }
}

fn decode_chunked(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rem = raw.get(pos..).ok_or("chunk offset out of bounds")?;
        let nl = rem.windows(2).position(|w| w == b"\r\n").ok_or("truncated chunk size line")?;
        let line = std::str::from_utf8(&rem[..nl]).map_err(|_| "non-utf8 chunk size")?;
        let hex_part = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16).map_err(|_| "invalid chunk hex size")?;
        pos += nl + 2;
        if size == 0 {
            return Ok(out);
        }
        if pos.saturating_add(size + 2) > raw.len() || out.len().saturating_add(size) > MAX_BODY_BYTES {
            return Err("chunk extends past body or exceeds cap".to_string());
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size + 2;
    }
}

pub fn parse_http_response(raw: &[u8]) -> Result<Vec<u8>, String> {
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("HTTP response missing header terminator")?;
    let head = std::str::from_utf8(&raw[..sep]).map_err(|_| "non-UTF8 HTTP headers")?;
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let code: u16 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or("malformed HTTP status line")?;
    if !(200..300).contains(&code) {
        return Err(format!("HTTP status {}", code));
    }
    let mut chunked = false;
    let mut gzip = false;
    for l in lines {
        let l = l.to_ascii_lowercase();
        if let Some((k, v)) = l.split_once(':') {
            if k.trim() == "transfer-encoding" && v.contains("chunked") {
                chunked = true;
            }
            if k.trim() == "content-encoding" && v.contains("gzip") {
                gzip = true;
            }
        }
    }
    let body = &raw[sep + 4..];
    let mut decoded = if chunked { decode_chunked(body)? } else { body.to_vec() };
    if gzip {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(&decoded[..]).take(MAX_BODY_BYTES as u64).read_to_end(&mut out).map_err(|e| format!("gzip decode failed: {}", e))?;
        decoded = out;
    }
    if decoded.len() > MAX_BODY_BYTES {
        decoded.truncate(MAX_BODY_BYTES);
    }
    String::from_utf8(decoded).map_err(|_| "feed body is not UTF-8".to_string()).map(|s| s.into_bytes())
}

fn fetch_http(url: &str, auth_header: Option<&str>, timeout_s: u64) -> Result<String, String> {
    let rest = url.strip_prefix("http://").ok_or("only http:// or https:// URLs allowed")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("invalid URL authority".to_string());
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']').ok_or("unclosed IPv6 bracket")?;
        let h = &authority[1..end];
        let p = authority[end + 1..].strip_prefix(':').map(|s| s.parse::<u16>().ok()).flatten().unwrap_or(80);
        (h.to_string(), p)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h.to_string(), p.parse::<u16>().map_err(|_| "invalid port")?)
    } else {
        (authority.to_string(), 80)
    };

    let addrs: Vec<std::net::SocketAddr> = (host.as_str(), port).to_socket_addrs().map_err(|_| "DNS resolution failed".to_string())?.take(4).collect();
    let mut last_err = String::from("no socket addresses");
    for sa in addrs {
        match TcpStream::connect_timeout(&sa, Duration::from_secs(timeout_s.max(1))) {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(timeout_s.max(1))));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(timeout_s.max(1))));
                let auth_line = auth_header.map(|h| format!("{}\r\n", h)).unwrap_or_default();
                let req = format!(
                    "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: phylax-threatfeed/1.0\r\nAccept: application/json, text/plain\r\nAccept-Encoding: identity\r\n{}Connection: close\r\n\r\n",
                    if path.is_empty() { "/" } else { path }, authority, auth_line
                );
                if let Err(e) = stream.write_all(req.as_bytes()) {
                    last_err = format!("write failed: {}", e);
                    continue;
                }
                let mut buf = Vec::new();
                match stream.take((MAX_BODY_BYTES + 65536) as u64).read_to_end(&mut buf) {
                    Ok(_) => return parse_http_response(&buf).map(|b| String::from_utf8_lossy(&b).into_owned()),
                    Err(e) => last_err = format!("read failed: {}", e),
                }
            }
            Err(e) => last_err = format!("connect failed: {}", e),
        }
    }
    Err(last_err)
}

fn fetch_https(url: &str, auth_header: Option<&str>, timeout_s: u64) -> Result<String, String> {
    if !url.starts_with("https://") {
        return Err("invalid https URL".to_string());
    }
    let t = timeout_s.max(1).to_string();
    let mut args: Vec<String> = vec![
        "-sS".into(),
        "-L".into(),
        "--max-time".into(),
        t,
        "--max-filesize".into(),
        MAX_BODY_BYTES.to_string(),
        "-H".into(),
        "Accept: application/json, text/plain".into(),
        "-H".into(),
        "Accept-Encoding: identity".into(),
    ];
    if let Some(h) = auth_header {
        args.push("-H".into());
        args.push(h.to_string());
    }
    args.push("--url".into());
    args.push(url.to_string());
    let output = Command::new("curl").args(&args).output().map_err(|e| format!("curl spawn failed: {}", e))?;
    if !output.status.success() {
        return Err(format!("curl failed with status {}", output.status.code().unwrap_or(-1)));
    }
    if output.stdout.len() > MAX_BODY_BYTES {
        return Err("feed response exceeds size limit".to_string());
    }
    String::from_utf8(output.stdout).map_err(|_| "feed body is not UTF-8".to_string())
}

pub fn fetch_feed(src: &ThreatFeedSource, timeout_s: u64) -> Result<String, String> {
    if src.api_key.is_empty() {
        if src.url.starts_with("https://") {
            return fetch_https(&src.url, None, timeout_s);
        }
        return fetch_http(&src.url, None, timeout_s);
    }
    let auth = if src.kind == "misp" {
        format!("Authorization: {}", src.api_key)
    } else if src.api_key.contains(' ') {
        format!("Authorization: {}", src.api_key)
    } else {
        format!("Authorization: Bearer {}", src.api_key)
    };
    if src.url.starts_with("https://") {
        fetch_https(&src.url, Some(&auth), timeout_s)
    } else if src.url.starts_with("http://") {
        fetch_http(&src.url, Some(&auth), timeout_s)
    } else {
        Err("feed URL must start with http:// or https://".to_string())
    }
}

/// Starts the background feed poller. Keeps per-feed cached entries on transient
/// fetch failures, merges them with manual IOCs (which always win), and swaps
/// `shared.ioc` atomically after each cycle.
pub fn spawn_poller(weak: Weak<Shared>, cfg: ThreatFeedsConfig) {
    if !cfg.enabled || cfg.feeds.is_empty() {
        return;
    }
    let interval = cfg.interval_s.max(60);
    thread::spawn(move || {
        let mut cache: HashMap<String, Vec<FeedIoc>> = HashMap::new();
        loop {
            if weak.upgrade().is_none() {
                return;
            }
            let now = crate::now_ms();
            for feed in &cfg.feeds {
                if feed.url.is_empty() {
                    continue;
                }
                match fetch_feed(feed, 20).and_then(|body| parse_feed(&feed.kind, &body, cfg.default_ttl_s, now)) {
                    Ok(items) => {
                        let accepted: Vec<FeedIoc> = items
                            .into_iter()
                            .filter(|it| it.confidence.unwrap_or(100) >= cfg.min_confidence)
                            .take(cfg.max_entries)
                            .collect();
                        eprintln!("phylax: threat feed '{}' refreshed: {} IOCs accepted", feed.name, accepted.len());
                        cache.insert(feed.url.clone(), accepted);
                    }
                    Err(e) => {
                        eprintln!("phylax: threat feed '{}' fetch/parse failed (keeping cached IOCs): {}", feed.name, e);
                    }
                }
            }

            if let Some(shared) = weak.upgrade() {
                let mut set = IocSet::empty();
                for p in crate::ioc_paths_for(&shared.cfg) {
                    let _ = set.extend_from_path(std::path::Path::new(&p));
                }
                for items in cache.values() {
                    for it in items {
                        if it.expires_at_ms.map(|exp| exp <= now).unwrap_or(false) {
                            continue;
                        }
                        set.insert_indicator(&it.indicator, IocEntry {
                            technique: it.technique.clone(),
                            category: it.category.clone(),
                            confidence: it.confidence.unwrap_or(100),
                            source: None,
                            expires_at_ms: it.expires_at_ms,
                        });
                    }
                }
                set.prune_expired();
                let count = set.len();
                shared.counters.set_ioc_entries(count as u64);
                *shared.ioc.write().unwrap() = Arc::new(set);
            } else {
                return;
            }

            let deadline = Instant::now() + Duration::from_secs(interval);
            while Instant::now() < deadline {
                thread::sleep(Duration::from_secs(1));
                if weak.upgrade().is_none() {
                    return;
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_timestamps_parse_utc_and_offsets() {
        assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339_ms("2024-01-01T00:00:00Z"), Some(1_704_067_200_000));
        assert_eq!(parse_rfc3339_ms("2024-01-01T01:00:00+01:00"), Some(1_704_067_200_000));
        assert_eq!(parse_rfc3339_ms("2024-01-01T00:00:00.500Z"), Some(1_704_067_200_500));
        assert_eq!(parse_rfc3339_ms("not-a-date"), None);
        assert_eq!(parse_rfc3339_ms("2024-13-01T00:00:00Z"), None);
    }

    #[test]
    fn stix_bundle_extracts_indicators_confidence_expiry_and_technique() {
        let body = r#"{
          "type": "bundle",
          "objects": [
            {
              "type": "indicator",
              "id": "indicator--1",
              "pattern": "[ipv4-addr:value = '203.0.113.77'] OR [domain-name:value = 'Evil.Example']",
              "confidence": 85,
              "valid_until": "2099-01-01T00:00:00Z",
              "labels": ["c2"],
              "external_references": [{"source_name": "mitre-attack", "external_id": "T1071"}]
            },
            {
              "type": "indicator",
              "pattern": "[ipv4-addr:value = '198.51.100.9']",
              "confidence": 10,
              "valid_until": "2099-01-01T00:00:00Z"
            },
            {
              "type": "indicator",
              "pattern": "[ipv4-addr:value = '192.0.2.9']",
              "valid_until": "2000-01-01T00:00:00Z"
            }
          ]
        }"#;
        let items = parse_stix_indicators(body, 3600, 1_700_000_000_000).unwrap();
        assert_eq!(items.len(), 3, "expired indicator should be skipped, got {:?}", items);
        let low = items.iter().find(|i| i.indicator == "198.51.100.9").unwrap();
        assert_eq!(low.confidence, Some(10), "low-confidence IOC parsed with confidence for poller min_confidence filter");
        let ip = items.iter().find(|i| i.indicator == "203.0.113.77").unwrap();
        assert_eq!(ip.confidence, Some(85));
        assert_eq!(ip.technique.as_deref(), Some("T1071"));
        assert_eq!(ip.category.as_deref(), Some("c2"));
        assert!(items.iter().any(|i| i.indicator == "evil.example"));
    }

    #[test]
    fn misp_variants_split_composite_and_respect_to_ids_and_expired() {
        let body = r#"{
          "response": [
            {"Event": {"Attribute": [
              {"type": "ip-dst", "value": "203.0.113.9", "to_ids": true},
              {"type": "domain|ip", "value": "bad.example|198.51.100.4", "to_ids": "1"},
              {"type": "domain", "value": "noids.example", "to_ids": false},
              {"type": "ip-src", "value": "192.0.2.1", "expired": true}
            ]}},
            {"Attribute": [{"type": "hostname", "value": "other.example"}]}
          ]
        }"#;
        let items = parse_misp_indicators(body, 600, 1_700_000_000_000).unwrap();
        let mut names: Vec<&str> = items.iter().map(|i| i.indicator.as_str()).collect();
        names.sort();
        assert_eq!(names, vec!["198.51.100.4", "203.0.113.9", "bad.example", "other.example"]);
    }

    #[test]
    fn chunked_and_http_response_decoding_and_truncation_safety() {
        let chunked_body = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(chunked_body).unwrap(), b"hello world");
        let mut http = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        http.extend_from_slice(chunked_body);
        assert_eq!(parse_http_response(&http).unwrap(), b"hello world");
        assert!(parse_http_response(b"HTTP/1.1 403 Forbidden\r\n\r\n").is_err());
        for cut in 0..http.len() {
            let _ = parse_http_response(&http[..cut]);
        }
        for cut in 0..chunked_body.len() {
            let _ = decode_chunked(&chunked_body[..cut]);
        }
    }
}
