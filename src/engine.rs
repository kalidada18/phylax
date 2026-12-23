use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::config::CrsConfig;
use crate::event::Severity;
use crate::http::{HttpRequest, HttpResponse};
use crate::rules::{LoadStats, RuleSet};

const DEFAULT_THRESHOLD: i32 = 5;
const DEFAULT_OUTBOUND_THRESHOLD: i32 = 4;
const DEFAULT_PER_RULE_RATE_LIMIT: u32 = 100;
const RATE_WINDOW: Duration = Duration::from_secs(60);

struct RateWindow {
    window_start: Instant,
    count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleMatch {
    pub rule_id: u32,
    pub message: String,
    pub severity: Severity,
    pub score: i32,
    // "REQUEST_URI", "ARGS", "REQUEST_COOKIES", "FILES", "REQUEST_HEADERS",
    // "REQUEST_BODY", "REQUEST_METHOD", "REQUEST_LINE", "RESPONSE_HEADERS",
    // "RESPONSE_BODY", "RESPONSE_STATUS", or "<VAR>:<name>" with a selector.
    pub target: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub matches: Vec<RuleMatch>,
    pub score: i32,
    pub threshold: i32,
    pub attack: bool, // score >= threshold
}

#[derive(Clone, Debug)]
pub(crate) struct Target {
    pub(crate) label: &'static str,
    pub(crate) name: Option<String>,
    pub(crate) raw: String,
    #[allow(dead_code)]
    pub(crate) normalized: String,
}

pub struct WebEngine {
    rules: RuleSet,
    shadow: Option<RuleSet>,
    stats: LoadStats,
    shadow_stats: Option<LoadStats>,
    threshold: i32,
    outbound_threshold: i32,
    paranoia_level: u8,
    rate_limit_per_min: u32,
    rate_state: Mutex<HashMap<u32, RateWindow>>,
    suppressed: AtomicU64,
}

impl WebEngine {
    pub fn new() -> Self {
        Self::with_threshold(DEFAULT_THRESHOLD)
    }

    pub fn with_threshold(threshold: i32) -> Self {
        let rules = RuleSet::builtin();
        let stats = LoadStats {
            loaded: rules.len(),
            skipped: 0,
            actions: 0,
        };
        WebEngine {
            rules,
            shadow: None,
            stats,
            shadow_stats: None,
            threshold,
            outbound_threshold: DEFAULT_OUTBOUND_THRESHOLD,
            paranoia_level: 1,
            rate_limit_per_min: DEFAULT_PER_RULE_RATE_LIMIT,
            rate_state: Mutex::new(HashMap::new()),
            suppressed: AtomicU64::new(0),
        }
    }

    /// Build from config: empty rule_pack => builtin pack; otherwise load a
    /// .conf file or directory. Non-empty shadow_pack loads a second RuleSet
    /// reported only via `inspect_shadow`. Err only when an explicitly
    /// configured path cannot be read/loaded; bad individual rules are skipped.
    pub fn from_config(cfg: &CrsConfig) -> Result<Self, String> {
        let paranoia_level = cfg.paranoia_level.clamp(1, 4);
        let threshold = cfg.inbound_threshold;
        let outbound_threshold = cfg.outbound_threshold;

        let (rules, stats) = if cfg.rule_pack.trim().is_empty() {
            let rs = RuleSet::builtin();
            let st = LoadStats {
                loaded: rs.len(),
                skipped: 0,
                actions: 0,
            };
            (rs, st)
        } else {
            let (rs, stats) = RuleSet::load_path(Path::new(&cfg.rule_pack), paranoia_level)?;
            if stats.skipped > 0 {
                eprintln!(
                    "phylax: rule_pack loaded {} rules, skipped {}",
                    stats.loaded, stats.skipped
                );
            }
            (rs, stats)
        };

        let (shadow, shadow_stats) = if cfg.shadow_pack.trim().is_empty() {
            (None, None)
        } else {
            let (rs, stats) = RuleSet::load_path(Path::new(&cfg.shadow_pack), paranoia_level)?;
            if stats.skipped > 0 {
                eprintln!(
                    "phylax: shadow_pack loaded {} rules, skipped {}",
                    stats.loaded, stats.skipped
                );
            }
            (Some(rs), Some(stats))
        };

        Ok(WebEngine {
            rules,
            shadow,
            stats,
            shadow_stats,
            threshold,
            outbound_threshold,
            paranoia_level,
            rate_limit_per_min: cfg.per_rule_rate_limit_per_min,
            rate_state: Mutex::new(HashMap::new()),
            suppressed: AtomicU64::new(0),
        })
    }

    fn apply_rate_limit(&self, matches: Vec<RuleMatch>) -> Vec<RuleMatch> {
        if self.rate_limit_per_min == 0 {
            return matches;
        }
        let mut state = match self.rate_state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();
        let limit = self.rate_limit_per_min;
        let mut kept = Vec::with_capacity(matches.len());
        for m in matches {
            let entry = state.entry(m.rule_id).or_insert(RateWindow {
                window_start: now,
                count: 0,
            });
            if now.saturating_duration_since(entry.window_start) >= RATE_WINDOW {
                entry.window_start = now;
                entry.count = 0;
            }
            if entry.count >= limit {
                self.suppressed.fetch_add(1, Ordering::Relaxed);
            } else {
                entry.count += 1;
                kept.push(m);
            }
        }
        // ponytail: fixed-window map grows with distinct rule_ids; prune expired
        // entries once it passes 10k (bounded by rule count in practice).
        if state.len() > 10_000 {
            state.retain(|_, w| now.saturating_duration_since(w.window_start) < RATE_WINDOW);
        }
        kept
    }

    pub fn inspect(&self, req: &HttpRequest) -> Verdict {
        let matches = self.apply_rate_limit(self.rules.inspect(req));
        let score: i32 = matches.iter().map(|m| m.score).sum();
        Verdict {
            matches,
            score,
            threshold: self.threshold,
            attack: score >= self.threshold,
        }
    }

    pub fn inspect_response(&self, req: &HttpRequest, resp: &HttpResponse) -> Verdict {
        let matches = self.apply_rate_limit(self.rules.inspect_outbound(req, resp));
        let score: i32 = matches.iter().map(|m| m.score).sum();
        Verdict {
            matches,
            score,
            threshold: self.outbound_threshold,
            attack: score >= self.outbound_threshold,
        }
    }

    pub fn inspect_shadow(&self, req: &HttpRequest) -> Vec<RuleMatch> {
        self.shadow
            .as_ref()
            .map(|s| s.inspect(req))
            .unwrap_or_default()
    }

    pub fn paranoia_level(&self) -> u8 {
        self.paranoia_level
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn load_stats(&self) -> &LoadStats {
        &self.stats
    }

    pub fn shadow_load_stats(&self) -> Option<&LoadStats> {
        self.shadow_stats.as_ref()
    }

    pub fn shadow_rule_count(&self) -> usize {
        self.shadow.as_ref().map(|s| s.len()).unwrap_or(0)
    }

    pub fn suppressed_count(&self) -> u64 {
        self.suppressed.load(Ordering::Relaxed)
    }

    pub fn rate_limit_per_min(&self) -> u32 {
        self.rate_limit_per_min
    }
}

pub(crate) fn build_targets(req: &HttpRequest) -> Vec<Target> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    push_target(&mut out, &mut seen, "REQUEST_URI", None, req.uri.clone());
    push_target(&mut out, &mut seen, "REQUEST_URI_RAW", None, req.uri.clone());
    push_target(&mut out, &mut seen, "REQUEST_PATH", None, req.path.clone());
    push_target(&mut out, &mut seen, "QUERY_STRING", None, req.query.clone());
    push_target(&mut out, &mut seen, "REQUEST_PROTOCOL", None, req.version.clone());
    push_target(
        &mut out,
        &mut seen,
        "REQUEST_METHOD",
        None,
        req.method.clone(),
    );
    let request_line = format!("{} {} {}", req.method, req.uri, req.version);
    push_target(&mut out, &mut seen, "REQUEST_LINE", None, request_line);

    // ModSecurity: REQUEST_FILENAME is the path portion of the URI
    // ("/dir/index.php"), REQUEST_BASENAME the last segment with its
    // extension ("index.php"). The CRS matches restricted file paths and
    // restricted extensions against them.
    let filename = req.path.clone();
    push_target(&mut out, &mut seen, "REQUEST_FILENAME", None, filename);
    let basename = filename
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string();
    push_target(&mut out, &mut seen, "REQUEST_BASENAME", None, basename);

    let query = req.query.strip_prefix('?').unwrap_or(req.query.as_str());
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = url_decode(k);
        // Key targets carry no param name so ARGS:<name> selectors only hit values.
        push_target(&mut out, &mut seen, "ARGS", None, key.clone());
        push_target(&mut out, &mut seen, "ARGS_NAMES", None, key.clone());
        push_target(&mut out, &mut seen, "ARGS", Some(key), url_decode(v));
    }

    for (name, value) in &req.headers {
        push_target(
            &mut out,
            &mut seen,
            "REQUEST_HEADERS",
            Some(name.clone()),
            value.clone(),
        );
        push_target(
            &mut out,
            &mut seen,
            "REQUEST_HEADERS_NAMES",
            None,
            name.clone(),
        );
    }

    if !req.body.is_empty() {
        let body = String::from_utf8_lossy(&req.body).into_owned();
        push_target(&mut out, &mut seen, "REQUEST_BODY", None, body.clone());
        push_target(
            &mut out,
            &mut seen,
            "REQUEST_BODY_LENGTH",
            None,
            req.body.len().to_string(),
        );
        push_target(
            &mut out,
            &mut seen,
            "REQBODY_PROCESSOR",
            None,
            body_processor(req, &body).to_string(),
        );
        if is_xml_body(req, &body) {
            for (xpath, value) in crate::rules::xml_targets(&body) {
                push_target(&mut out, &mut seen, "XML", Some(xpath), value);
            }
        }
    }

    // Body-derived targets: form/JSON ARGS, REQUEST_COOKIES, multipart FILES.
    for f in crate::body::extract_fields(req) {
        let label = f.label;
        let name = f.name.clone();
        let raw = f.raw;
        push_target(&mut out, &mut seen, label, f.name, raw.clone());
        match label {
            "REQUEST_COOKIES" => {
                if let Some(n) = name {
                    push_target(&mut out, &mut seen, "REQUEST_COOKIES_NAMES", None, n);
                }
            }
            "FILES" => {
                push_target(&mut out, &mut seen, "FILES_NAMES", None, raw);
            }
            _ => {}
        }
    }

    out
}

/// True when the request body should be inspected as XML.
fn is_xml_body(req: &HttpRequest, body: &str) -> bool {
    if body.trim_start().starts_with('<') {
        return true;
    }
    req.headers
        .iter()
        .any(|(n, v)| n.eq_ignore_ascii_case("content-type") && v.to_ascii_lowercase().contains("xml"))
}

/// ModSecurity's `REQBODY_PROCESSOR`: how the request body is decoded.
fn body_processor(req: &HttpRequest, body: &str) -> &'static str {
    let ctype = req
        .headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.to_ascii_lowercase())
        .unwrap_or_default();
    if ctype.contains("multipart/form-data") {
        "MULTIPART"
    } else if ctype.contains("application/json") || ctype.contains("text/json") {
        "JSON"
    } else if ctype.contains("xml") {
        "XML"
    } else if ctype.contains("application/x-www-form-urlencoded") {
        "URLENCODED"
    } else if body.trim_start().starts_with('{') || body.trim_start().starts_with('[') {
        "JSON"
    } else if body.trim_start().starts_with('<') {
        "XML"
    } else {
        "UNDEF"
    }
}

pub(crate) fn build_response_targets(resp: &HttpResponse) -> Vec<Target> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (name, value) in &resp.headers {
        push_target(
            &mut out,
            &mut seen,
            "RESPONSE_HEADERS",
            Some(name.clone()),
            value.clone(),
        );
    }
    if !resp.body.is_empty() {
        push_target(
            &mut out,
            &mut seen,
            "RESPONSE_BODY",
            None,
            String::from_utf8_lossy(&resp.body).into_owned(),
        );
    }
    push_target(
        &mut out,
        &mut seen,
        "RESPONSE_STATUS",
        None,
        resp.status.to_string(),
    );
    out
}

fn push_target(
    out: &mut Vec<Target>,
    seen: &mut HashSet<(&'static str, Option<String>, String)>,
    label: &'static str,
    name: Option<String>,
    raw: String,
) {
    if raw.is_empty() || !seen.insert((label, name.clone(), raw.clone())) {
        return;
    }
    let normalized = normalize(&raw);
    out.push(Target {
        label,
        name,
        raw,
        normalized,
    });
}

fn normalize(input: &str) -> String {
    let decoded = url_decode(&url_decode(input));
    let entities = html_entity_decode(&decoded);
    let no_nulls = remove_nulls(&entities);
    let lower = no_nulls.to_lowercase();
    compress_whitespace(&lower)
}

pub(crate) fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((h << 4) | l);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn html_entity_decode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let entity = &after[..semi];
            let decoded = match entity {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => decode_numeric_entity(entity),
            };
            if let Some(c) = decoded {
                out.push(c);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn decode_numeric_entity(entity: &str) -> Option<char> {
    let num = entity.strip_prefix('#')?;
    let value = if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
        u32::from_str_radix(hex, 16).ok()?
    } else {
        num.parse::<u32>().ok()?
    };
    if value <= 0x7f {
        char::from_u32(value)
    } else {
        None
    }
}

pub(crate) fn remove_nulls(input: &str) -> String {
    input.chars().filter(|&c| c != '\0').collect()
}

pub(crate) fn compress_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pending_space = false;
    for c in input.chars() {
        if c.is_ascii_whitespace() {
            pending_space = !out.is_empty();
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(uri: &str, query: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".to_string(),
            uri: uri.to_string(),
            path: uri.split('?').next().unwrap_or(uri).to_string(),
            query: query.to_string(),
            version: "HTTP/1.1".to_string(),
            headers: vec![("Host".to_string(), "example.com".to_string())],
            body: Vec::new(),
            body_truncated: false,
        }
    }

    fn has_rule(v: &Verdict, id: u32) -> bool {
        v.matches.iter().any(|m| m.rule_id == id)
    }

    fn temp_conf(name: &str, content: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "phylax-engine-{}-{}",
            std::process::id(),
            name
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules.conf");
        std::fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn url_decode_handles_hex_plus_and_invalid() {
        assert_eq!(url_decode("%2e%2e%2f"), "../");
        assert_eq!(url_decode("a+b"), "a b");
        assert_eq!(url_decode("100%"), "100%");
        assert_eq!(url_decode("%zz"), "%zz");
        assert_eq!(url_decode(&url_decode("%252e%252e%252f")), "../");
    }

    #[test]
    fn html_entities_decode_once() {
        assert_eq!(html_entity_decode("&lt;script&gt;"), "<script>");
        assert_eq!(
            html_entity_decode("&quot;x&quot; &#39;y&#39; &apos;z&apos;"),
            "\"x\" 'y' 'z'"
        );
        assert_eq!(html_entity_decode("&#60;&#x3e;"), "<>");
        assert_eq!(html_entity_decode("&amp;lt;"), "&lt;");
        assert_eq!(html_entity_decode("&#x2603;"), "&#x2603;");
        assert_eq!(html_entity_decode("a & b"), "a & b");
    }

    #[test]
    fn nulls_and_whitespace() {
        assert_eq!(remove_nulls("a\0b\0"), "ab");
        assert_eq!(compress_whitespace("  a \t\n b  "), "a b");
        assert_eq!(compress_whitespace("\t\n"), "");
    }

    #[test]
    fn normalize_double_decodes_and_entities() {
        assert_eq!(normalize("  %253cSCRIPT%253e  "), "<script>");
        assert_eq!(normalize("a%00b\t\tc"), "ab c");
        assert_eq!(normalize("&lt;script&gt;"), "<script>");
    }

    #[test]
    fn detects_sqli_in_query() {
        let req = get("/item?id=1' OR '1'='1", "id=1' OR '1'='1");
        let v = WebEngine::new().inspect(&req);
        assert!(v.attack);
        assert!(has_rule(&v, 942100));
        assert!(v
            .matches
            .iter()
            .any(|m| m.rule_id == 942100 && m.severity == Severity::Critical && m.target == "ARGS"));
    }

    #[test]
    fn detects_xss_in_query() {
        let req = get("/search?q=<script>alert(1)</script>", "q=<script>alert(1)</script>");
        let v = WebEngine::new().inspect(&req);
        assert!(v.attack);
        assert!(has_rule(&v, 941100));
    }

    #[test]
    fn detects_encoded_xss_after_normalization() {
        let req = get(
            "/search?q=%26lt%3Bscript%26gt%3Balert(1)%26lt%3B%2Fscript%26gt%3B",
            "q=%26lt%3Bscript%26gt%3Balert(1)%26lt%3B%2Fscript%26gt%3B",
        );
        let v = WebEngine::new().inspect(&req);
        assert!(v.attack);
        assert!(has_rule(&v, 941100));
    }

    #[test]
    fn detects_path_traversal() {
        let req = get("/../../etc/passwd", "");
        let v = WebEngine::new().inspect(&req);
        assert!(v.attack);
        assert!(has_rule(&v, 930100));

        let encoded = get("/%252e%252e%252fetc%252fpasswd", "");
        let v2 = WebEngine::new().inspect(&encoded);
        assert!(v2.attack);
        assert!(has_rule(&v2, 930100));
    }

    #[test]
    fn detects_command_injection() {
        let req = get("/ping?host=127.0.0.1;cat /etc/passwd", "host=127.0.0.1;cat /etc/passwd");
        let v = WebEngine::new().inspect(&req);
        assert!(v.attack);
        assert!(has_rule(&v, 932100));
    }

    #[test]
    fn detects_log4shell_in_header() {
        let req = HttpRequest {
            method: "GET".to_string(),
            uri: "/".to_string(),
            path: "/".to_string(),
            query: String::new(),
            version: "HTTP/1.1".to_string(),
            headers: vec![("User-Agent".to_string(), "${jndi:ldap://x/a}".to_string())],
            body: Vec::new(),
            body_truncated: false,
        };
        let v = WebEngine::new().inspect(&req);
        assert!(has_rule(&v, 944150));
        assert!(v.attack);
        let m = v.matches.iter().find(|m| m.rule_id == 944150).unwrap();
        assert_eq!(m.severity, Severity::Critical);
        assert!(m.score >= 4);
        assert_eq!(m.target, "REQUEST_HEADERS");
    }

    #[test]
    fn benign_request_is_clean() {
        let req = HttpRequest {
            method: "GET".to_string(),
            uri: "/index.html?q=hello+world".to_string(),
            path: "/index.html".to_string(),
            query: "q=hello+world".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("User-Agent".to_string(), "Mozilla/5.0 (X11; Linux x86_64)".to_string()),
                ("Accept".to_string(), "text/html,application/xhtml+xml".to_string()),
            ],
            body: b"ok".to_vec(),
            body_truncated: false,
        };
        let v = WebEngine::new().inspect(&req);
        assert!(!v.attack);
        assert!(v.matches.is_empty(), "unexpected matches: {:?}", v.matches);
    }

    #[test]
    fn detects_sqli_in_form_body() {
        let req = HttpRequest {
            method: "POST".to_string(),
            uri: "/item".to_string(),
            path: "/item".to_string(),
            query: String::new(),
            version: "HTTP/1.1".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                (
                    "Content-Type".to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                ),
            ],
            body: b"id=1' OR '1'='1".to_vec(),
            body_truncated: false,
        };
        let v = WebEngine::new().inspect(&req);
        assert!(v.attack);
        assert!(v
            .matches
            .iter()
            .any(|m| m.rule_id == 942100 && m.target == "REQUEST_BODY"));
        assert!(v
            .matches
            .iter()
            .any(|m| m.rule_id == 942100 && m.target == "ARGS"));
    }

    #[test]
    fn new_engine_has_builtin_pack_defaults() {
        let engine = WebEngine::new();
        assert_eq!(engine.paranoia_level(), 1);
        assert_eq!(engine.rule_count(), 9);
        assert!(engine.inspect_shadow(&get("/", "")).is_empty());
        assert_eq!(WebEngine::with_threshold(3).inspect(&get("/", "")).threshold, 3);
    }

    #[test]
    fn from_config_empty_pack_uses_builtin() {
        let cfg = CrsConfig::default();
        let engine = WebEngine::from_config(&cfg).unwrap();
        assert_eq!(engine.paranoia_level(), 1);
        assert_eq!(engine.rule_count(), 9);
        let req = get("/item?id=1' OR '1'='1", "id=1' OR '1'='1");
        let v = engine.inspect(&req);
        assert!(v.attack);
        assert!(has_rule(&v, 942100));
    }

    #[test]
    fn from_config_loads_conf_pack() {
        let path = temp_conf(
            "pack",
            "SecRule ARGS \"@contains evil\" \"id:990001,msg:'custom evil',severity:'ERROR'\"\n",
        );
        let mut cfg = CrsConfig::default();
        cfg.rule_pack = path.to_string_lossy().into_owned();
        cfg.inbound_threshold = 4;
        let engine = WebEngine::from_config(&cfg).unwrap();
        assert_eq!(engine.rule_count(), 1);
        let v = engine.inspect(&get("/?q=evil", "q=evil"));
        assert!(v.attack);
        assert_eq!(v.threshold, 4);
        assert_eq!(v.score, 4);
        assert_eq!(v.matches.len(), 1);
        let m = &v.matches[0];
        assert_eq!(m.rule_id, 990001);
        assert_eq!(m.message, "custom evil");
        assert_eq!(m.severity, Severity::High);
        assert_eq!(m.target, "ARGS");
        let clean = engine.inspect(&get("/index.html", ""));
        assert!(!clean.attack);
        assert!(clean.matches.is_empty());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn from_config_shadow_pack_only_reported_by_inspect_shadow() {
        let path = temp_conf(
            "shadow",
            "SecRule ARGS \"@contains hello\" \"id:990002,msg:'shadow hit',severity:'WARNING'\"\n",
        );
        let mut cfg = CrsConfig::default();
        cfg.shadow_pack = path.to_string_lossy().into_owned();
        let engine = WebEngine::from_config(&cfg).unwrap();
        assert_eq!(engine.rule_count(), 9);

        let req = get("/?q=hello", "q=hello");
        let v = engine.inspect(&req);
        assert!(!v.attack);
        assert!(v.matches.is_empty());
        let shadow = engine.inspect_shadow(&req);
        assert_eq!(shadow.len(), 1);
        assert_eq!(shadow[0].rule_id, 990002);
        assert_eq!(shadow[0].target, "ARGS");

        let sql = get("/item?id=1' OR '1'='1", "id=1' OR '1'='1");
        let v2 = engine.inspect(&sql);
        assert!(v2.attack);
        assert!(engine.inspect_shadow(&sql).is_empty());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    fn resp(status: u16, headers: &[(&str, &str)], body: &[u8]) -> HttpResponse {
        HttpResponse {
            version: "HTTP/1.1".to_string(),
            status,
            reason: "OK".to_string(),
            headers: headers
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
            body: body.to_vec(),
            body_truncated: false,
        }
    }

    #[test]
    fn json_body_sqli_rule_matches() {
        let path = temp_conf(
            "json",
            "SecRule ARGS \"@detectSQLi\" \"id:950001,msg:'json sqli',severity:'CRITICAL'\"\n",
        );
        let mut cfg = CrsConfig::default();
        cfg.rule_pack = path.to_string_lossy().into_owned();
        let engine = WebEngine::from_config(&cfg).unwrap();
        let req = HttpRequest {
            method: "POST".to_string(),
            uri: "/api".to_string(),
            path: "/api".to_string(),
            query: String::new(),
            version: "HTTP/1.1".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Content-Type".to_string(), "application/json".to_string()),
            ],
            body: br#"{"id":"1' OR '1'='1"}"#.to_vec(),
            body_truncated: false,
        };
        let v = engine.inspect(&req);
        assert!(v.attack, "matches: {:?}", v.matches);
        assert!(has_rule(&v, 950001));
        let clean = HttpRequest {
            body: br#"{"id":"42"}"#.to_vec(),
            ..req
        };
        let v = engine.inspect(&clean);
        assert!(!v.attack, "matches: {:?}", v.matches);
        assert!(v.matches.is_empty());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn cookie_rule_matches_cookie_header() {
        let path = temp_conf(
            "cookie",
            "SecRule REQUEST_COOKIES \"@contains evil\" \"id:950002,msg:'evil cookie',severity:'CRITICAL'\"\n",
        );
        let mut cfg = CrsConfig::default();
        cfg.rule_pack = path.to_string_lossy().into_owned();
        let engine = WebEngine::from_config(&cfg).unwrap();
        let mut req = get("/", "");
        req.headers
            .push(("Cookie".to_string(), "session=evil".to_string()));
        let v = engine.inspect(&req);
        assert!(v.attack, "matches: {:?}", v.matches);
        assert!(has_rule(&v, 950002));
        let mut clean = get("/", "");
        clean
            .headers
            .push(("Cookie".to_string(), "session=good".to_string()));
        assert!(!engine.inspect(&clean).attack);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn response_rules_match_by_phase_and_target() {
        let conf = r#"
SecRule RESPONSE_BODY "@contains leak" "id:960001,msg:'resp leak',severity:'CRITICAL',phase:4"
SecRule RESPONSE_HEADERS:x-test "@contains secret" "id:960002,msg:'resp hdr',severity:'CRITICAL',phase:3"
SecRule RESPONSE_STATUS "@eq 500" "id:960003,msg:'resp 500',severity:'WARNING',phase:4"
SecRule RESPONSE_BODY "@contains leak" "id:960004,msg:'default phase leak',severity:'CRITICAL'"
SecRule ARGS "@contains leak" "id:960005,msg:'req phase',severity:'CRITICAL',phase:2"
SecRule ARGS "@contains leak" "id:960006,msg:'outbound args',severity:'CRITICAL',phase:4"
"#;
        let path = temp_conf("response", conf);
        let mut cfg = CrsConfig::default();
        cfg.rule_pack = path.to_string_lossy().into_owned();
        let engine = WebEngine::from_config(&cfg).unwrap();

        let req = get("/?q=leak", "q=leak");
        let r = resp(500, &[("X-Test", "top secret")], b"password leak");

        let v = engine.inspect_response(&req, &r);
        assert!(has_rule(&v, 960001));
        assert!(has_rule(&v, 960002));
        assert!(has_rule(&v, 960003));
        assert!(has_rule(&v, 960006));
        assert!(!has_rule(&v, 960004), "phase 2 rule must not fire outbound");
        assert!(!has_rule(&v, 960005), "phase 2 rule must not fire outbound");
        assert_eq!(v.threshold, 4);
        assert!(v.attack);
        let body = v.matches.iter().find(|m| m.rule_id == 960001).unwrap();
        assert_eq!(body.target, "RESPONSE_BODY");
        let hdr = v.matches.iter().find(|m| m.rule_id == 960002).unwrap();
        assert_eq!(hdr.target, "RESPONSE_HEADERS:X-Test");
        let status = v.matches.iter().find(|m| m.rule_id == 960003).unwrap();
        assert_eq!(status.target, "RESPONSE_STATUS");

        // Inbound inspect excludes phase 3/4 rules.
        let inbound = engine.inspect(&req);
        assert!(has_rule(&inbound, 960005));
        assert!(!has_rule(&inbound, 960006));

        // Case-insensitive header selector: lowercase header name matches x-test.
        let r2 = resp(200, &[("x-test", "top secret")], b"clean");
        let v2 = engine.inspect_response(&req, &r2);
        assert!(has_rule(&v2, 960002));

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn outbound_attack_requires_outbound_threshold() {
        let path = temp_conf(
            "outbound-threshold",
            "SecRule RESPONSE_BODY \"@contains leak\" \"id:961001,msg:'warn leak',severity:'WARNING',phase:4\"\n",
        );
        let mut cfg = CrsConfig::default();
        cfg.rule_pack = path.to_string_lossy().into_owned();
        let engine = WebEngine::from_config(&cfg).unwrap();
        let v = engine.inspect_response(&get("/", ""), &resp(200, &[], b"leak"));
        assert!(has_rule(&v, 961001));
        assert_eq!(v.score, 3);
        assert_eq!(v.threshold, 4);
        assert!(!v.attack);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn from_config_missing_packs_error() {
        let mut cfg = CrsConfig::default();
        cfg.rule_pack = "/definitely/not/here/phylax-pack.conf".to_string();
        assert!(WebEngine::from_config(&cfg).is_err());

        let mut cfg2 = CrsConfig::default();
        cfg2.shadow_pack = "/definitely/not/here/phylax-shadow.conf".to_string();
        assert!(WebEngine::from_config(&cfg2).is_err());
    }

    #[test]
    fn per_rule_rate_limit_suppresses_repeats() {
        let path = temp_conf(
            "rate-limit",
            "SecRule ARGS \"@contains spam\" \"id:970001,msg:'spam',severity:'CRITICAL'\"\n\
             SecRule ARGS \"@contains eggs\" \"id:970002,msg:'eggs',severity:'CRITICAL'\"\n",
        );
        let cfg = CrsConfig {
            rule_pack: path.to_string_lossy().into_owned(),
            per_rule_rate_limit_per_min: 1,
            ..Default::default()
        };
        let engine = WebEngine::from_config(&cfg).unwrap();

        let spam = get("/?q=spam", "q=spam");
        let first = engine.inspect(&spam);
        assert!(first.attack);
        assert_eq!(first.matches.len(), 1);
        assert!(has_rule(&first, 970001));

        let second = engine.inspect(&spam);
        assert!(!second.attack);
        assert!(second.matches.is_empty());
        assert_eq!(engine.suppressed_count(), 1);

        // A different rule id has its own window.
        let eggs = get("/?q=eggs", "q=eggs");
        let eggs_first = engine.inspect(&eggs);
        assert!(eggs_first.attack);
        assert!(has_rule(&eggs_first, 970002));
        let eggs_second = engine.inspect(&eggs);
        assert!(!eggs_second.attack);
        assert!(eggs_second.matches.is_empty());
        assert_eq!(engine.suppressed_count(), 2);

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn rate_limit_applies_to_responses() {
        let path = temp_conf(
            "rate-limit-resp",
            "SecRule RESPONSE_BODY \"@contains leak\" \"id:970003,msg:'resp leak',severity:'CRITICAL',phase:4\"\n",
        );
        let cfg = CrsConfig {
            rule_pack: path.to_string_lossy().into_owned(),
            per_rule_rate_limit_per_min: 1,
            ..Default::default()
        };
        let engine = WebEngine::from_config(&cfg).unwrap();
        let req = get("/", "");
        let r = resp(200, &[], b"password leak");

        let first = engine.inspect_response(&req, &r);
        assert!(first.attack);
        assert!(has_rule(&first, 970003));

        let second = engine.inspect_response(&req, &r);
        assert!(!second.attack);
        assert!(second.matches.is_empty());
        assert_eq!(engine.suppressed_count(), 1);

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
