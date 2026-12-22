//! CRS-subset `.conf` rule loader and evaluator.
//!
//! ponytail: supports the ModSecurity/CRS subset that maps onto the existing
//! target model: SecRule with @rx/@contains/@eq/@within/@beginsWith/@endsWith/
//! @pm/@detectSQLi/@detectXSS/@unconditionalMatch, transforms, chains, PL
//! tags, setvars (tx.* runtime vars), and chains. Phases 1/2 run inbound
//! (`inspect`), phases 3/4 run outbound (`inspect_outbound`); phase 5 is
//! ignored. Captures/collections beyond the listed targets are unsupported
//! and their rules are skipped with a warning.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use regex::{Regex, RegexBuilder};

use crate::engine::{
    build_response_targets, build_targets, compress_whitespace, hex_val, html_entity_decode,
    remove_nulls, url_decode, RuleMatch, Target,
};
use crate::event::Severity;
use crate::http::{HttpRequest, HttpResponse};

const REGEX_SIZE_LIMIT: usize = 4 * 1024 * 1024;

// Built-in detection patterns, reused by both the builtin pack and
// @detectSQLi / @detectXSS (approximation of libinjection).
const SQLI_PATTERN: &str = r#"\bunion\s+(?:all\s+)?select\b|\bselect\s+(?:\*|[\w.`"]+(?:\s*,\s*[\w.`"]+)*)\s+from\b|\binsert\s+into\b|\bupdate\s+[\w.`"]+\s+set\b|\bdelete\s+from\b|\bdrop\s+(?:table|database)\b|\bsleep\s*\(|\bbenchmark\s*\(|\binformation_schema\b|\bxp_cmdshell\b|\bload_file\s*\(|(?:'|")\s*or\s+(?:'[^']*'?|"[^"]*"?|\d+)\s*=\s*(?:'[^']*'?|"[^"]*"?|\d+)|\bwaitfor\s+delay\b"#;
const SQLI_COMMENT_PATTERN: &str = r#"--(?:\s|$)|^#|/\*![\s\S]*?\*/|;\s*(?:select|insert|update|delete|drop)\b"#;
const XSS_PATTERN: &str = r#"<\s*script\b|javascript\s*:|<\s*(?:svg|img|iframe|body|details)\b[^>]*\b(?:on\w+\s*=|src\s*=\s*["']?\s*javascript\s*:)|<\s*(?:object|embed|marquee)\b"#;
const XSS_HANDLER_PATTERN: &str = r#"\bon\w+\s*=\s*["']?[^"'>]*(?:alert|prompt|confirm|document\.cookie|window\.location)"#;
const TRAVERSAL_PATTERN: &str = r#"\.\.[/\\]|/etc/(?:passwd|shadow)\b|\b(?:c|win)\.ini\b|\bboot\.ini\b|/proc/self/environ\b"#;
const CMD_PATTERN: &str = r#"(?:;|\||`|\$\()\s*(?:cat|ls|id|whoami|uname|curl|wget|nc|netcat|bash|sh|python|perl|php|rm)\b|`[^`]*(?:cat|ls|id|whoami|uname|curl|wget|nc|netcat|bash|sh|python|perl|php|rm)\b[^`]*`|\$ifs\b|/bin/sh\b|\bcmd\.exe\b|\bpowershell\b"#;
const JNDI_PATTERN: &str = r#"\$\{\s*jndi\s*:"#;
const SSTI_PATTERN: &str = r#"\{\{[^}]*\b(?:config|__class__|__mro__|self|popen|system)\b|\$\{\s*7\s*\*\s*7\s*\}|\$\{\s*(?:java|env:|sys:)[^}]*\}|#\{[^}]*\}|<%="#;
const LDAP_PATTERN: &str = r#"\)\s*\(\s*(?:[\w-]+\s*=|[*&|!(])|\*\)\(|\[@[\w-]+\s*="#;

#[derive(Clone, Debug, Default)]
pub struct LoadStats {
    pub loaded: usize,
    pub skipped: usize,
}

pub struct RuleSet {
    rules: Vec<Rule>,
}

pub struct Rule {
    id: u32,
    msg: String,
    severity: Severity,
    score: i32,
    phase: u8,
    conds: Vec<RuleCond>,
    setvars: Vec<SetVar>,
}

#[derive(Clone, Debug)]
enum SetVar {
    Set { name: String, value: String },
    Add { name: String, delta: i64 },
}

pub struct RuleCond {
    vars: Vec<VarSpec>,
    op: Operator,
    negated: bool,
    transforms: Vec<Transform>,
    // Builtin rules preserve the old engine's `raw_lower || normalized` check.
    match_raw_lower: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Var {
    Args,
    RequestCookies,
    RequestUri,
    RequestHeaders,
    RequestBody,
    RequestMethod,
    RequestLine,
    ResponseHeaders,
    ResponseBody,
    ResponseStatus,
    Tx,
}

impl Var {
    fn label(self) -> &'static str {
        match self {
            Var::Args => "ARGS",
            Var::RequestCookies => "REQUEST_COOKIES",
            Var::RequestUri => "REQUEST_URI",
            Var::RequestHeaders => "REQUEST_HEADERS",
            Var::RequestBody => "REQUEST_BODY",
            Var::RequestMethod => "REQUEST_METHOD",
            Var::RequestLine => "REQUEST_LINE",
            Var::ResponseHeaders => "RESPONSE_HEADERS",
            Var::ResponseBody => "RESPONSE_BODY",
            Var::ResponseStatus => "RESPONSE_STATUS",
            Var::Tx => "TX",
        }
    }
}

#[derive(Clone, Debug)]
pub struct VarSpec {
    var: Var,
    selector: Option<String>,
    exclude: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transform {
    UrlDecode,
    UrlDecodeUni,
    HtmlEntityDecode,
    Lowercase,
    RemoveNulls,
    CompressWhitespace,
    Trim,
    JsDecode,
    CssDecode,
    Base64Decode,
    Utf8ToUnicode,
    EscapeSeqDecode,
    NormalizePath,
}

impl Transform {
    fn apply(&self, s: &str) -> String {
        match self {
            Transform::UrlDecode => url_decode(s),
            Transform::UrlDecodeUni => url_decode_uni(s),
            Transform::HtmlEntityDecode => html_entity_decode(s),
            Transform::Lowercase => s.to_lowercase(),
            Transform::RemoveNulls => remove_nulls(s),
            Transform::CompressWhitespace => compress_whitespace(s),
            Transform::Trim => s.trim().to_string(),
            Transform::JsDecode => js_decode(s),
            Transform::CssDecode => css_decode(s),
            Transform::Base64Decode => base64_decode(s),
            Transform::Utf8ToUnicode => utf8_to_unicode(s),
            Transform::EscapeSeqDecode => escape_seq_decode(s),
            Transform::NormalizePath => normalize_path(s),
        }
    }
}

pub enum Operator {
    Rx(Regex),
    FancyRx(fancy_regex::Regex),
    Contains(String),
    Eq(String),
    Within(String),
    BeginsWith(String),
    EndsWith(String),
    Pm(Vec<String>),
    DetectSqli(Regex),
    DetectXss(Regex),
    Unconditional,
}

impl Operator {
    fn matches(&self, val: &str) -> bool {
        match self {
            Operator::Rx(re) | Operator::DetectSqli(re) | Operator::DetectXss(re) => {
                re.is_match(val)
            }
            Operator::FancyRx(re) => re.is_match(val).unwrap_or(false),
            Operator::Contains(s) => val.to_lowercase().contains(s),
            Operator::Eq(s) => val.to_lowercase() == *s,
            Operator::Within(s) => s.contains(&val.to_lowercase()),
            Operator::BeginsWith(s) => val.to_lowercase().starts_with(s),
            Operator::EndsWith(s) => val.to_lowercase().ends_with(s),
            Operator::Pm(phrases) => {
                let lower = val.to_lowercase();
                phrases.iter().any(|p| lower.contains(p))
            }
            Operator::Unconditional => true,
        }
    }
}

impl VarSpec {
    fn matches(&self, t: &Target) -> bool {
        if t.label != self.var.label() {
            return false;
        }
        match &self.selector {
            None => true,
            Some(sel) => match &t.name {
                // HTTP header names are case-insensitive; ARGS names are exact.
                Some(n)
                    if matches!(
                        self.var,
                        Var::RequestHeaders | Var::ResponseHeaders | Var::Tx
                    ) =>
                {
                    n.eq_ignore_ascii_case(sel)
                }
                Some(n) => n == sel,
                None => false,
            },
        }
    }
}

fn vars_match(vars: &[VarSpec], t: &Target) -> bool {
    let mut included = false;
    for v in vars {
        if v.matches(t) {
            if v.exclude {
                return false;
            }
            included = true;
        }
    }
    included
}

impl RuleCond {
    fn match_target(&self, t: &Target) -> Option<String> {
        if !vars_match(&self.vars, t) {
            return None;
        }
        let mut val = t.raw.clone();
        for tr in &self.transforms {
            val = tr.apply(&val);
        }
        let mut hit = self.op.matches(&val);
        if !hit && self.match_raw_lower {
            hit = self.op.matches(&t.raw.to_lowercase());
        }
        if self.negated {
            hit = !hit;
        }
        if !hit {
            return None;
        }
        let mut label = t.label.to_string();
        for v in &self.vars {
            if !v.exclude && v.selector.is_some() && v.matches(t) {
                if let Some(name) = &t.name {
                    label = format!("{}:{}", t.label, name);
                }
                break;
            }
        }
        Some(label)
    }
}

impl Rule {
    fn matched_targets(&self, targets: &[Target]) -> Vec<String> {
        if self.conds.len() == 1 {
            let cond = &self.conds[0];
            let mut labels = Vec::new();
            for t in targets {
                if let Some(label) = cond.match_target(t) {
                    if !labels.contains(&label) {
                        labels.push(label);
                    }
                }
            }
            return labels;
        }
        // Chain: every link must match; emit one match using the first link's target.
        let mut first = None;
        for (i, cond) in self.conds.iter().enumerate() {
            let mut found = None;
            for t in targets {
                if let Some(label) = cond.match_target(t) {
                    found = Some(label);
                    break;
                }
            }
            match found {
                Some(label) => {
                    if i == 0 {
                        first = Some(label);
                    }
                }
                None => return Vec::new(),
            }
        }
        first.into_iter().collect()
    }
}

impl RuleSet {
    pub fn builtin() -> Self {
        let rules = vec![
            builtin_rule(
                942100,
                "SQL injection attack detected",
                Severity::Critical,
                5,
                SQLI_PATTERN,
            ),
            builtin_rule(
                942430,
                "SQL comment or stacked query syntax probe",
                Severity::Low,
                2,
                SQLI_COMMENT_PATTERN,
            ),
            builtin_rule(
                941100,
                "Cross-site scripting attack detected",
                Severity::Critical,
                5,
                XSS_PATTERN,
            ),
            builtin_rule(
                941330,
                "Cross-site scripting event handler probe",
                Severity::Medium,
                3,
                XSS_HANDLER_PATTERN,
            ),
            builtin_rule(
                930100,
                "Path traversal or local file inclusion attempt",
                Severity::Critical,
                5,
                TRAVERSAL_PATTERN,
            ),
            builtin_rule(
                932100,
                "OS command injection attempt",
                Severity::Critical,
                5,
                CMD_PATTERN,
            ),
            builtin_rule(
                944150,
                "Log4Shell / JNDI lookup injection attempt",
                Severity::Critical,
                5,
                JNDI_PATTERN,
            ),
            builtin_rule(
                944100,
                "Server-side template injection attempt",
                Severity::High,
                4,
                SSTI_PATTERN,
            ),
            builtin_rule(
                943100,
                "LDAP or XPath injection probe",
                Severity::Medium,
                3,
                LDAP_PATTERN,
            ),
        ];
        RuleSet { rules }
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Load a `.conf` file or a directory of `.conf` files (recursive, sorted
    /// by path for determinism). Only unreadable paths are fatal.
    pub fn load_path(path: &Path, paranoia_level: u8) -> Result<(RuleSet, LoadStats), String> {
        let mut files = Vec::new();
        if path.is_dir() {
            collect_files(path, &mut files)?;
        } else {
            files.push(path.to_path_buf());
        }
        let mut rules = Vec::new();
        let mut updates = Vec::new();
        let mut stats = LoadStats::default();
        for file in files {
            let text = fs::read_to_string(&file)
                .map_err(|e| format!("{}: {}", file.display(), e))?;
            let label = file.display().to_string();
            parse_into(&text, &label, paranoia_level, &mut stats, &mut rules, &mut updates);
        }
        apply_target_updates(&mut rules, &updates);
        stats.loaded = rules.len();
        Ok((RuleSet { rules }, stats))
    }

    /// Inbound rules only: phases 1 and 2.
    pub fn inspect(&self, req: &HttpRequest) -> Vec<RuleMatch> {
        let targets = build_targets(req);
        self.match_rules(&targets, |phase| phase <= 2)
    }

    /// Outbound rules only: phases 3 and 4. Request targets are included so
    /// rules can still reference REQUEST_URI/ARGS alongside response targets.
    pub fn inspect_outbound(&self, req: &HttpRequest, resp: &HttpResponse) -> Vec<RuleMatch> {
        let mut targets = build_targets(req);
        targets.extend(build_response_targets(resp));
        self.match_rules(&targets, |phase| phase == 3 || phase == 4)
    }

    fn match_rules<F: Fn(u8) -> bool>(&self, targets: &[Target], include: F) -> Vec<RuleMatch> {
        let mut matches = Vec::new();
        let mut seen: HashSet<(u32, String)> = HashSet::new();
        let mut tx: HashMap<String, String> = HashMap::new();
        for rule in &self.rules {
            if !include(rule.phase) {
                continue;
            }
            // TX entries are exposed as targets so rules see values set by
            // earlier rules in this pass.
            let combined: Option<Vec<Target>> = if tx.is_empty() {
                None
            } else {
                let mut all = targets.to_vec();
                let mut entries: Vec<(&String, &String)> = tx.iter().collect();
                entries.sort_by(|a, b| a.0.cmp(b.0));
                for (k, v) in entries {
                    all.push(Target {
                        label: "TX",
                        name: Some(k.clone()),
                        raw: v.clone(),
                        normalized: normalize_tx(v),
                    });
                }
                Some(all)
            };
            let eval_targets: &[Target] = combined.as_deref().unwrap_or(targets);
            let hits = rule.matched_targets(eval_targets);
            for target in &hits {
                if seen.insert((rule.id, target.clone())) {
                    matches.push(RuleMatch {
                        rule_id: rule.id,
                        message: rule.msg.clone(),
                        severity: rule.severity,
                        score: rule.score,
                        target: target.clone(),
                    });
                }
            }
            if !hits.is_empty() {
                for sv in &rule.setvars {
                    apply_setvar(&mut tx, sv);
                }
            }
        }
        matches
    }
}

// ponytail: engine::normalize is private; same pipeline, TX values only.
fn normalize_tx(input: &str) -> String {
    let decoded = url_decode(&url_decode(input));
    let entities = html_entity_decode(&decoded);
    let no_nulls = remove_nulls(&entities);
    compress_whitespace(&no_nulls.to_lowercase())
}

fn apply_setvar(tx: &mut HashMap<String, String>, sv: &SetVar) {
    match sv {
        SetVar::Set { name, value } => {
            let expanded = expand_tx_macros(value, tx);
            tx.insert(name.clone(), expanded);
        }
        SetVar::Add { name, delta } => {
            let current = tx
                .get(name)
                .and_then(|v| v.trim().parse::<i64>().ok())
                .unwrap_or(0);
            tx.insert(name.clone(), (current + delta).to_string());
        }
    }
}

fn expand_tx_macros(value: &str, tx: &HashMap<String, String>) -> String {
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(rel_end) = value[i + 2..].find('}') {
                let inner = value[i + 2..i + 2 + rel_end].trim().to_ascii_lowercase();
                if let Some(name) = inner.strip_prefix("tx.") {
                    let resolved = match name {
                        "critical_anomaly_score" => "5",
                        "error_anomaly_score" => "4",
                        "warning_anomaly_score" => "3",
                        "notice_anomaly_score" => "2",
                        "info_anomaly_score" => "1",
                        other => tx.get(other).map(|s| s.as_str()).unwrap_or(""),
                    };
                    out.push_str(resolved);
                }
                i += 2 + rel_end + 1;
                continue;
            }
        }
        let ch = value[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

struct TargetUpdate {
    id: u32,
    spec: String,
}

fn apply_target_updates(rules: &mut [Rule], updates: &[TargetUpdate]) {
    for upd in updates {
        let specs = match parse_vars(&upd.spec) {
            Ok(v) => v,
            Err(_) => continue,
        };
        for rule in rules.iter_mut() {
            if rule.id != upd.id {
                continue;
            }
            for cond in &mut rule.conds {
                cond.vars.extend(specs.iter().cloned());
            }
        }
    }
}

fn builtin_rule(id: u32, msg: &str, severity: Severity, score: i32, pattern: &str) -> Rule {
    let op = Operator::Rx(
        compile_regex(pattern)
            .unwrap_or_else(|e| panic!("phylax: invalid built-in rule {} regex: {}", id, e)),
    );
    let cond = RuleCond {
        vars: vec![
            VarSpec { var: Var::Args, selector: None, exclude: false },
            VarSpec { var: Var::RequestUri, selector: None, exclude: false },
            VarSpec { var: Var::RequestHeaders, selector: None, exclude: false },
            VarSpec { var: Var::RequestBody, selector: None, exclude: false },
        ],
        op,
        negated: false,
        transforms: vec![
            Transform::UrlDecode,
            Transform::UrlDecode,
            Transform::HtmlEntityDecode,
            Transform::RemoveNulls,
            Transform::Lowercase,
            Transform::CompressWhitespace,
        ],
        match_raw_lower: true,
    };
    Rule {
        id,
        msg: msg.to_string(),
        severity,
        score,
        phase: 2,
        conds: vec![cond],
        setvars: Vec::new(),
    }
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("{}: {}", dir.display(), e))?;
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| format!("{}: {}", dir.display(), e))?;
        entries.push(entry.path());
    }
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect_files(&p, out)?;
        } else if p.is_file() {
            out.push(p);
        }
    }
    Ok(())
}

fn compile_regex(pattern: &str) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| format!("regex compile: {}", e))
}

fn compile_rx(pattern: &str) -> Result<Operator, String> {
    if let Ok(re) = RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
    {
        return Ok(Operator::Rx(re));
    }
    match fancy_regex::Regex::new(&format!("(?i){}", pattern)) {
        Ok(re) => Ok(Operator::FancyRx(re)),
        Err(e) => Err(format!("regex compile: {}", e)),
    }
}

fn url_decode_uni(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 5 < bytes.len()
            && bytes[i] == b'%'
            && (bytes[i + 1] == b'u' || bytes[i + 1] == b'U')
        {
            if let (Some(a), Some(b), Some(c), Some(d)) = (
                hex_val(bytes[i + 2]),
                hex_val(bytes[i + 3]),
                hex_val(bytes[i + 4]),
                hex_val(bytes[i + 5]),
            ) {
                let code =
                    ((a as u32) << 12) | ((b as u32) << 8) | ((c as u32) << 4) | (d as u32);
                if let Some(ch) = char::from_u32(code) {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    i += 6;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    url_decode(&String::from_utf8_lossy(&out))
}

fn parse_hex4(slice: &[u8]) -> Option<u32> {
    if slice.len() < 4 {
        return None;
    }
    let mut v = 0u32;
    for &c in &slice[..4] {
        v = (v << 4) | (hex_val(c)? as u32);
    }
    Some(v)
}

fn js_decode(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' || i + 1 >= b.len() {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let next = b[i + 1];
        match next {
            b'x' if i + 3 < b.len() => {
                if let (Some(h), Some(l)) = (hex_val(b[i + 2]), hex_val(b[i + 3])) {
                    if let Some(ch) = char::from_u32(((h as u32) << 4) | l as u32) {
                        out.push(ch);
                        i += 4;
                        continue;
                    }
                }
            }
            b'u' if i + 5 < b.len() => {
                if let Some(hi) = parse_hex4(&b[i + 2..i + 6]) {
                    if (0xD800..=0xDBFF).contains(&hi) {
                        if i + 11 < b.len() && b[i + 6] == b'\\' && b[i + 7] == b'u' {
                            if let Some(lo) = parse_hex4(&b[i + 8..i + 12]) {
                                if (0xDC00..=0xDFFF).contains(&lo) {
                                    let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                    if let Some(ch) = char::from_u32(cp) {
                                        out.push(ch);
                                        i += 12;
                                        continue;
                                    }
                                }
                            }
                        }
                    } else if let Some(ch) = char::from_u32(hi) {
                        out.push(ch);
                        i += 6;
                        continue;
                    }
                }
            }
            b'\'' => { out.push('\''); i += 2; continue; }
            b'"' => { out.push('"'); i += 2; continue; }
            b'\\' => { out.push('\\'); i += 2; continue; }
            b'n' => { out.push('\n'); i += 2; continue; }
            b'r' => { out.push('\r'); i += 2; continue; }
            b't' => { out.push('\t'); i += 2; continue; }
            b'b' => { out.push('\u{0008}'); i += 2; continue; }
            b'f' => { out.push('\u{000C}'); i += 2; continue; }
            b'v' => { out.push('\u{000B}'); i += 2; continue; }
            b'0' => { out.push('\0'); i += 2; continue; }
            _ => {}
        }
        // Invalid or truncated escape: leave the backslash literal.
        out.push('\\');
        i += 1;
    }
    out
}

fn css_decode(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if i + 1 >= b.len() {
            out.push('\\');
            i += 1;
            continue;
        }
        let mut j = i + 1;
        let mut code = 0u32;
        let mut count = 0;
        while j < b.len() && count < 6 {
            match hex_val(b[j]) {
                Some(h) => {
                    code = (code << 4) | h as u32;
                    j += 1;
                    count += 1;
                }
                None => break,
            }
        }
        if count > 0 {
            if j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
            i = j;
            continue;
        }
        let ch = input[i + 1..].chars().next().unwrap();
        out.push(ch);
        i += 1 + ch.len_utf8();
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode(input: &str) -> String {
    let mut vals: Vec<u8> = Vec::new();
    let mut saw_pad = false;
    let mut pad = 0;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            saw_pad = true;
            pad += 1;
            continue;
        }
        if saw_pad {
            return input.to_string();
        }
        match b64_val(b) {
            Some(v) => vals.push(v),
            None => return input.to_string(),
        }
    }
    if pad > 2 || (pad > 0 && vals.is_empty()) || vals.len() % 4 == 1 {
        return input.to_string();
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    let mut i = 0;
    while i + 4 <= vals.len() {
        let n = ((vals[i] as u32) << 18)
            | ((vals[i + 1] as u32) << 12)
            | ((vals[i + 2] as u32) << 6)
            | vals[i + 3] as u32;
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
        i += 4;
    }
    match vals.len() - i {
        2 => {
            let n = ((vals[i] as u32) << 18) | ((vals[i + 1] as u32) << 12);
            out.push((n >> 16) as u8);
        }
        3 => {
            let n = ((vals[i] as u32) << 18)
                | ((vals[i + 1] as u32) << 12)
                | ((vals[i + 2] as u32) << 6);
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
        }
        _ => {}
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ponytail: approximation of ModSecurity's utf8toUnicode (per-char escape,
// no locale/codepage handling).
fn utf8_to_unicode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let c = ch as u32;
        if c <= 0x7F {
            out.push(ch);
        } else if c <= 0xFFFF {
            out.push_str(&format!("\\u{:04x}", c));
        } else {
            out.push_str(&format!("\\U{:08x}", c));
        }
    }
    out
}

fn escape_seq_decode(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' || i + 1 >= b.len() {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let next = b[i + 1];
        match next {
            b'x' if i + 3 < b.len() => {
                if let (Some(h), Some(l)) = (hex_val(b[i + 2]), hex_val(b[i + 3])) {
                    if let Some(ch) = char::from_u32(((h as u32) << 4) | l as u32) {
                        out.push(ch);
                        i += 4;
                        continue;
                    }
                }
            }
            b'u' if i + 5 < b.len() => {
                if let Some(code) = parse_hex4(&b[i + 2..i + 6]) {
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                        i += 6;
                        continue;
                    }
                }
            }
            b'0'..=b'7' => {
                let mut j = i + 1;
                let mut code = 0u32;
                let mut count = 0;
                while j < b.len() && count < 3 && (b'0'..=b'7').contains(&b[j]) {
                    code = code * 8 + (b[j] - b'0') as u32;
                    j += 1;
                    count += 1;
                }
                out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                i = j;
                continue;
            }
            b'n' => { out.push('\n'); i += 2; continue; }
            b'r' => { out.push('\r'); i += 2; continue; }
            b't' => { out.push('\t'); i += 2; continue; }
            b'b' => { out.push('\u{0008}'); i += 2; continue; }
            b'f' => { out.push('\u{000C}'); i += 2; continue; }
            b'v' => { out.push('\u{000B}'); i += 2; continue; }
            b'\\' => { out.push('\\'); i += 2; continue; }
            b'\'' => { out.push('\''); i += 2; continue; }
            b'"' => { out.push('"'); i += 2; continue; }
            _ => {}
        }
        out.push('\\');
        i += 1;
    }
    out
}

fn normalize_path(input: &str) -> String {
    let (path, query) = match input.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (input, None),
    };
    let path = path.replace('\\', "/");
    let leading = path.starts_with('/');
    let mut segs: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            s => segs.push(s),
        }
    }
    let mut out = String::new();
    if leading {
        out.push('/');
    }
    out.push_str(&segs.join("/"));
    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    out
}

// --- line joining / tokenizing / quoting helpers ---

fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start_line = 0usize;
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim_end_matches('\r');
        let lineno = idx + 1;
        let piece = if buf.is_empty() {
            start_line = lineno;
            line
        } else {
            line.trim_start()
        };
        if let Some(stripped) = piece.trim_end().strip_suffix('\\') {
            buf.push_str(stripped);
            continue;
        }
        buf.push_str(piece);
        let trimmed = buf.trim().to_string();
        if !trimmed.is_empty() {
            out.push((start_line, trimmed));
        }
        buf.clear();
    }
    if !buf.trim().is_empty() {
        out.push((start_line, buf.trim().to_string()));
    }
    out
}

/// Whitespace splitter that keeps quote characters in the tokens and ignores
/// whitespace inside `"..."` / `'...'`.
fn split_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                cur.push(c);
                if c == '\\' {
                    if let Some(&n) = chars.peek() {
                        if n == q || n == '\\' {
                            cur.push(n);
                            chars.next();
                        }
                    }
                } else if c == q {
                    quote = None;
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                    cur.push(c);
                } else if c.is_whitespace() {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                } else {
                    cur.push(c);
                }
            }
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// If the whole string is wrapped in one matching quote pair, strip it and
/// unescape `\<quote>` (and collapse `\\`? no: keep `\\` for regexes).
fn strip_outer_quotes(s: &str) -> Option<String> {
    let s = s.trim();
    let mut chars = s.chars();
    let q = chars.next()?;
    if q != '"' && q != '\'' {
        return None;
    }
    let inner = &s[q.len_utf8()..];
    let mut out = String::with_capacity(inner.len());
    let mut it = inner.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\\' {
            if let Some(&n) = it.peek() {
                if n == q {
                    out.push(q);
                    it.next();
                    continue;
                }
                if n == '\\' {
                    out.push('\\');
                    out.push('\\');
                    it.next();
                    continue;
                }
            }
            out.push('\\');
        } else if c == q {
            if it.peek().is_none() {
                return Some(out);
            }
            return None;
        } else {
            out.push(c);
        }
    }
    None
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    strip_outer_quotes(t).unwrap_or_else(|| t.to_string())
}

fn split_actions(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                cur.push(c);
                if c == '\\' {
                    if let Some(&n) = chars.peek() {
                        if n == q || n == '\\' {
                            cur.push(n);
                            chars.next();
                        }
                    }
                } else if c == q {
                    quote = None;
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                    cur.push(c);
                } else if c == ',' {
                    parts.push(std::mem::take(&mut cur));
                } else {
                    cur.push(c);
                }
            }
        }
    }
    parts.push(cur);
    parts
}

fn is_bare_action(t: &str) -> bool {
    let u = unquote(t).to_ascii_lowercase();
    matches!(
        u.as_str(),
        "chain" | "deny" | "block" | "pass" | "log" | "nolog" | "capture" | "multimatch"
    )
}

// --- parsing ---

fn parse_vars(spec: &str) -> Result<Vec<VarSpec>, String> {
    let mut out = Vec::new();
    for raw in spec.split('|') {
        let item = raw.trim();
        if item.is_empty() {
            continue;
        }
        let (exclude, rest) = match item.strip_prefix('!') {
            Some(r) => (true, r.trim()),
            None => (false, item),
        };
        let (name_part, selector) = match rest.split_once(':') {
            Some((n, s)) => (n.trim(), Some(s.trim().to_string())),
            None => (rest, None),
        };
        let var = match name_part.to_ascii_uppercase().as_str() {
            "ARGS" | "ARGS_GET" | "ARGS_POST" => Var::Args,
            "REQUEST_COOKIES" => Var::RequestCookies,
            "REQUEST_URI" => Var::RequestUri,
            "REQUEST_HEADERS" => Var::RequestHeaders,
            "REQUEST_BODY" => Var::RequestBody,
            "REQUEST_METHOD" => Var::RequestMethod,
            "REQUEST_LINE" => Var::RequestLine,
            "RESPONSE_HEADERS" => Var::ResponseHeaders,
            "RESPONSE_BODY" => Var::ResponseBody,
            "RESPONSE_STATUS" => Var::ResponseStatus,
            "TX" => Var::Tx,
            other => return Err(format!("unsupported variable {}", other)),
        };
        if let Some(sel) = &selector {
            if !matches!(
                var,
                Var::Args
                    | Var::RequestCookies
                    | Var::RequestHeaders
                    | Var::ResponseHeaders
                    | Var::Tx
            ) {
                return Err(format!("selector not supported for {}", name_part));
            }
            if sel.is_empty() {
                return Err("empty variable selector".to_string());
            }
        }
        out.push(VarSpec { var, selector, exclude });
    }
    if out.is_empty() {
        return Err("empty variable list".to_string());
    }
    Ok(out)
}

fn parse_operator(tokens: &[String], idx: usize) -> Result<(Operator, bool, usize), String> {
    let raw_tok = tokens[idx].trim();
    let mut s = match strip_outer_quotes(raw_tok) {
        Some(inner) => inner,
        None => raw_tok.to_string(),
    };
    let mut negated = false;
    if let Some(rest) = s.strip_prefix('!') {
        negated = true;
        s = rest.trim_start().to_string();
    }
    let mut next = idx + 1;
    let (opcode, inline_arg) = if s.starts_with('@') {
        let mut parts = s.splitn(2, |c: char| c.is_whitespace());
        let op = parts.next().unwrap_or("").to_string();
        let arg = parts
            .next()
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty());
        (op, arg)
    } else {
        ("@rx".to_string(), Some(s.clone()))
    };
    let opcode_l = opcode.to_ascii_lowercase();
    let needs_arg = matches!(
        opcode_l.as_str(),
        "@rx" | "@contains" | "@eq" | "@within" | "@beginswith" | "@endswith" | "@pm"
    );
    let mut arg_tokens: Vec<String> = Vec::new();
    if needs_arg {
        match inline_arg {
            Some(a) => arg_tokens.push(a),
            None => {
                if idx + 1 >= tokens.len() {
                    return Err(format!("operator {} missing argument", opcode));
                }
                if opcode_l == "@pm" {
                    while next < tokens.len() {
                        let t = &tokens[next];
                        if t.contains(':') || is_bare_action(t) {
                            break;
                        }
                        arg_tokens.push(unquote(t));
                        next += 1;
                    }
                    if arg_tokens.is_empty() {
                        return Err("@pm missing phrases".to_string());
                    }
                } else {
                    arg_tokens.push(unquote(&tokens[idx + 1]));
                    next = idx + 2;
                }
            }
        }
    }
    let arg = arg_tokens.join(" ");
    let op = match opcode_l.as_str() {
        "@rx" => compile_rx(&arg)?,
        "@contains" => Operator::Contains(arg.to_lowercase()),
        "@eq" => Operator::Eq(arg.to_lowercase()),
        "@within" => Operator::Within(arg.to_lowercase()),
        "@beginswith" => Operator::BeginsWith(arg.to_lowercase()),
        "@endswith" => Operator::EndsWith(arg.to_lowercase()),
        "@pm" => {
            let phrases: Vec<String> = arg
                .split_whitespace()
                .map(|p| p.to_lowercase())
                .collect();
            if phrases.is_empty() {
                return Err("@pm missing phrases".to_string());
            }
            Operator::Pm(phrases)
        }
        "@detectsqli" => Operator::DetectSqli(compile_regex(SQLI_PATTERN)?),
        "@detectxss" => Operator::DetectXss(compile_regex(XSS_PATTERN)?),
        "@unconditionalmatch" | "@alwaysmatch" => Operator::Unconditional,
        other => return Err(format!("unsupported operator {}", other)),
    };
    Ok((op, negated, next))
}

struct ParsedActions {
    id: Option<u32>,
    msg: Option<String>,
    severity: Option<Severity>,
    score_override: Option<i32>,
    transforms: Vec<Transform>,
    setvars: Vec<SetVar>,
    chain: bool,
    skip_pl: bool,
    phase: u8,
}

fn parse_actions(raw: &str, paranoia_level: u8) -> Result<ParsedActions, String> {
    let mut out = ParsedActions {
        id: None,
        msg: None,
        severity: None,
        score_override: None,
        transforms: Vec::new(),
        setvars: Vec::new(),
        chain: false,
        skip_pl: false,
        phase: 2,
    };
    let whole = strip_outer_quotes(raw.trim()).unwrap_or_else(|| raw.trim().to_string());
    for part in split_actions(&whole) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (key_raw, val_raw) = match part.split_once(':') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (part, ""),
        };
        let key = key_raw.to_ascii_lowercase();
        let val = unquote(val_raw);
        match key.as_str() {
            "id" => {
                let id: u32 = val.parse().map_err(|_| format!("invalid id {:?}", val))?;
                out.id = Some(id);
            }
            "msg" => out.msg = Some(val),
            "severity" => {
                let sev = severity_from_str(&val)
                    .ok_or_else(|| format!("invalid severity {:?}", val))?;
                out.severity = Some(sev);
            }
            "setvar" => {
                if let Some(v) = parse_anomaly_setvar(&val) {
                    out.score_override = Some(out.score_override.unwrap_or(0) + v);
                    out.setvars.push(SetVar::Add {
                        name: "anomaly_score".to_string(),
                        delta: v as i64,
                    });
                } else if let Some(sv) = parse_setvar_clause(&val) {
                    out.setvars.push(sv);
                }
            }
            "t" => {
                let tr = transform_from_str(&val)
                    .ok_or_else(|| format!("unsupported transform {:?}", val))?;
                out.transforms.push(tr);
            }
            "chain" => out.chain = true,
            "phase" => {
                out.phase = val
                    .trim()
                    .parse::<u8>()
                    .ok()
                    .map(|p| p.clamp(1, 5))
                    .unwrap_or(2);
            }
            "paranoia-level" => {
                if let Ok(n) = val.parse::<u8>() {
                    if (1..=4).contains(&n) && n > paranoia_level {
                        out.skip_pl = true;
                    }
                }
            }
            "tag" => {
                if let Some(pl) = parse_tag_paranoia(&val) {
                    if pl > paranoia_level {
                        out.skip_pl = true;
                    }
                }
            }
            // deny, block, pass, log, nolog, status, capture, multiMatch, rev,
            // ver, accuracy, maturity, ctl, expirevar, initcol and unknown
            // actions are accepted and ignored.
            _ => {}
        }
    }
    Ok(out)
}

fn severity_from_str(s: &str) -> Option<Severity> {
    match s.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Some(Severity::Critical),
        "ERROR" => Some(Severity::High),
        "WARNING" => Some(Severity::Medium),
        "NOTICE" => Some(Severity::Low),
        "INFO" => Some(Severity::Info),
        _ => None,
    }
}

fn severity_score(s: Severity) -> i32 {
    match s {
        Severity::Critical => 5,
        Severity::High => 4,
        Severity::Medium => 3,
        Severity::Low => 2,
        Severity::Info => 1,
    }
}

fn transform_from_str(s: &str) -> Option<Transform> {
    let key = s.trim();
    if key.eq_ignore_ascii_case("urlDecode") {
        Some(Transform::UrlDecode)
    } else if key.eq_ignore_ascii_case("urlDecodeUni") {
        Some(Transform::UrlDecodeUni)
    } else if key.eq_ignore_ascii_case("htmlEntityDecode") {
        Some(Transform::HtmlEntityDecode)
    } else if key.eq_ignore_ascii_case("lowercase") {
        Some(Transform::Lowercase)
    } else if key.eq_ignore_ascii_case("removeNulls") {
        Some(Transform::RemoveNulls)
    } else if key.eq_ignore_ascii_case("compressWhitespace") {
        Some(Transform::CompressWhitespace)
    } else if key.eq_ignore_ascii_case("trim") {
        Some(Transform::Trim)
    } else if key.eq_ignore_ascii_case("jsDecode") {
        Some(Transform::JsDecode)
    } else if key.eq_ignore_ascii_case("cssDecode") {
        Some(Transform::CssDecode)
    } else if key.eq_ignore_ascii_case("base64Decode") {
        Some(Transform::Base64Decode)
    } else if key.eq_ignore_ascii_case("utf8toUnicode") {
        Some(Transform::Utf8ToUnicode)
    } else if key.eq_ignore_ascii_case("escapeSeqDecode") {
        Some(Transform::EscapeSeqDecode)
    } else if key.eq_ignore_ascii_case("normalizePath") {
        Some(Transform::NormalizePath)
    } else {
        None
    }
}

fn parse_setvar_clause(v: &str) -> Option<SetVar> {
    let v = v.trim();
    if v.is_empty() || v.starts_with('!') {
        return None;
    }
    let (lhs, rhs) = v.split_once('=')?;
    let raw_name = lhs.trim().to_ascii_lowercase();
    let name = raw_name.strip_prefix("tx.").unwrap_or(raw_name.as_str()).to_string();
    if name.is_empty() {
        return None;
    }
    let rhs = rhs.trim();
    let (sign, rest) = if let Some(r) = rhs.strip_prefix('+') {
        (1i64, r.trim())
    } else if let Some(r) = rhs.strip_prefix('-') {
        (-1i64, r.trim())
    } else {
        (0i64, rhs)
    };
    if sign != 0 {
        let delta = if let Some(inner) = rest.strip_prefix("%{").and_then(|s| s.strip_suffix('}')) {
            match inner.trim().to_ascii_lowercase().as_str() {
                "tx.critical_anomaly_score" => 5,
                "tx.error_anomaly_score" => 4,
                "tx.warning_anomaly_score" => 3,
                "tx.notice_anomaly_score" => 2,
                "tx.info_anomaly_score" => 1,
                _ => return None,
            }
        } else {
            rest.parse::<i64>().ok()?
        };
        return Some(SetVar::Add { name, delta: sign * delta });
    }
    Some(SetVar::Set { name, value: rhs.to_string() })
}

fn parse_anomaly_setvar(v: &str) -> Option<i32> {
    let lower = v.to_ascii_lowercase();
    let rest = lower.strip_prefix("tx.anomaly_score=")?.trim();
    let (sign, num) = if let Some(r) = rest.strip_prefix('+') {
        (1, r)
    } else if let Some(r) = rest.strip_prefix('-') {
        (-1, r)
    } else {
        (1, rest)
    };
    let num = num.trim();
    let value = if let Some(inner) = num.strip_prefix("%{").and_then(|s| s.strip_suffix('}')) {
        match inner.trim() {
            "tx.critical_anomaly_score" => 5,
            "tx.error_anomaly_score" => 4,
            "tx.warning_anomaly_score" => 3,
            "tx.notice_anomaly_score" => 2,
            "tx.info_anomaly_score" => 1,
            _ => return None,
        }
    } else {
        num.parse::<i32>().ok()?
    };
    Some(sign * value)
}

fn parse_tag_paranoia(tag: &str) -> Option<u8> {
    let t = tag.trim();
    let prefix = "paranoia-level/";
    if t.len() < prefix.len() || !t.get(..prefix.len())?.eq_ignore_ascii_case(prefix) {
        return None;
    }
    let rest = &t[prefix.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let n: u8 = digits.parse().ok()?;
    if (1..=4).contains(&n) {
        Some(n)
    } else {
        None
    }
}

fn parse_secrule(line: &str, paranoia_level: u8) -> Result<(RuleCond, ParsedActions), String> {
    let tokens = split_tokens(line);
    if tokens.len() < 3 {
        return Err("SecRule requires VARIABLES and OPERATOR".to_string());
    }
    let vars = parse_vars(&unquote(&tokens[1]))?;
    let (op, negated, next) = parse_operator(&tokens, 2)?;
    let actions_raw = if next < tokens.len() {
        tokens[next..].join(" ")
    } else {
        String::new()
    };
    let mut actions = parse_actions(&actions_raw, paranoia_level)?;
    let cond = RuleCond {
        vars,
        op,
        negated,
        transforms: std::mem::take(&mut actions.transforms),
        match_raw_lower: false,
    };
    Ok((cond, actions))
}

fn parse_into(
    text: &str,
    label: &str,
    paranoia_level: u8,
    stats: &mut LoadStats,
    rules: &mut Vec<Rule>,
    updates: &mut Vec<TargetUpdate>,
) {
    let mut pending: Option<Rule> = None;
    let mut dropping = false;

    for (lineno, line) in logical_lines(text) {
        if line.starts_with('#') {
            continue;
        }
        let mut split = line.splitn(2, char::is_whitespace);
        let directive = split.next().unwrap_or("");
        if directive.eq_ignore_ascii_case("SecRuleUpdateTargetById") {
            let tokens = split_tokens(&line);
            if tokens.len() >= 3 {
                if let Ok(id) = unquote(&tokens[1]).parse::<u32>() {
                    let spec = tokens[2..]
                        .iter()
                        .map(|t| unquote(t))
                        .collect::<Vec<_>>()
                        .join("|");
                    updates.push(TargetUpdate { id, spec });
                }
            }
            continue;
        }
        if !directive.eq_ignore_ascii_case("SecRule") {
            // ponytail: SecAction-driven TX init is not executed; SecMarker,
            // SecRuleEngine, SecRuleRemoveById and unknown directives are no-ops.
            continue;
        }
        match parse_secrule(&line, paranoia_level) {
            Ok((cond, actions)) => {
                if dropping {
                    if !actions.chain {
                        dropping = false;
                    }
                    continue;
                }
                if actions.skip_pl {
                    if pending.is_some() {
                        pending = None;
                        stats.skipped += 1;
                        dropping = actions.chain;
                        continue;
                    }
                    stats.skipped += 1;
                    if actions.chain {
                        dropping = true;
                    }
                    continue;
                }
                if pending.is_some() {
                    if let Some(rule) = pending.as_mut() {
                        rule.conds.push(cond);
                    }
                    if !actions.chain {
                        if let Some(done) = pending.take() {
                            rules.push(done);
                        }
                    }
                } else {
                    let id = actions.id.unwrap_or(0);
                    let severity = actions.severity.unwrap_or(Severity::Medium);
                    let score = actions
                        .score_override
                        .unwrap_or_else(|| severity_score(severity));
                    let msg = actions
                        .msg
                        .filter(|m| !m.is_empty())
                        .unwrap_or_else(|| format!("Rule {}", id));
                    let rule = Rule {
                        id,
                        msg,
                        severity,
                        score,
                        phase: actions.phase,
                        conds: vec![cond],
                        setvars: actions.setvars,
                    };
                    if actions.chain {
                        pending = Some(rule);
                    } else {
                        rules.push(rule);
                    }
                }
            }
            Err(reason) => {
                eprintln!("phylax: {}:{}: skipping rule: {}", label, lineno, reason);
                stats.skipped += 1;
                pending = None;
                dropping = false;
            }
        }
    }
    if pending.is_some() {
        eprintln!(
            "phylax: {}: unterminated chain at EOF; skipping rule",
            label
        );
        stats.skipped += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_text(text: &str, pl: u8) -> (RuleSet, LoadStats) {
        let mut rules = Vec::new();
        let mut stats = LoadStats::default();
        let mut updates = Vec::new();
        parse_into(text, "<test>", pl, &mut stats, &mut rules, &mut updates);
        apply_target_updates(&mut rules, &updates);
        stats.loaded = rules.len();
        (RuleSet { rules }, stats)
    }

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

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "phylax-rules-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_rx_with_transforms_comments_and_continuation() {
        let conf = r#"
# comment line
SecRule ARGS "@rx ^evil$" \
    "id:1001,phase:2,msg:'rx transform',severity:'CRITICAL',t:urlDecode,t:lowercase"
SecRuleEngine On
SecAction "id:1,pass"
SecMarker "END"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 1);
        assert_eq!(stats.loaded, 1);
        assert_eq!(stats.skipped, 0);
        let m = rs.inspect(&get("/?x=%45VIL", "x=%45VIL"));
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule_id, 1001);
        assert_eq!(m[0].message, "rx transform");
        assert_eq!(m[0].severity, Severity::Critical);
        assert_eq!(m[0].score, 5);
        assert_eq!(m[0].target, "ARGS");
        assert!(rs.inspect(&get("/?x=good", "x=good")).is_empty());
    }

    #[test]
    fn string_operators() {
        let conf = r#"
SecRule ARGS "@contains badword" "id:1002,msg:'contains',severity:'WARNING'"
SecRule REQUEST_URI "@within /allowed/path" "id:1003,msg:'within'"
SecRule ARGS "@beginsWith pre" "id:1004,msg:'begins'"
SecRule ARGS "@endsWith suf" "id:1005,msg:'ends'"
SecRule ARGS "@pm foo bar" "id:1006,msg:'pm'"
SecRule ARGS "@eq exactly" "id:1007,msg:'eq'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 6, "skipped={}", stats.skipped);
        let m = rs.inspect(&get("/?q=xxBADWORDxx", "q=xxBADWORDxx"));
        assert!(m.iter().any(|x| x.rule_id == 1002));
        let m = rs.inspect(&get("/allowed", ""));
        assert!(m.iter().any(|x| x.rule_id == 1003));
        assert!(!rs.inspect(&get("/denied", "")).iter().any(|x| x.rule_id == 1003));
        let m = rs.inspect(&get("/?q=prefix", "q=prefix"));
        assert!(m.iter().any(|x| x.rule_id == 1004));
        let m = rs.inspect(&get("/?q=xsuf", "q=xsuf"));
        assert!(m.iter().any(|x| x.rule_id == 1005));
        let m = rs.inspect(&get("/?q=xxBARxx", "q=xxBARxx"));
        assert!(m.iter().any(|x| x.rule_id == 1006));
        let m = rs.inspect(&get("/?q=EXACTLY", "q=EXACTLY"));
        assert!(m.iter().any(|x| x.rule_id == 1007));
        let m = rs.inspect(&get("/?q=not-exactly", "q=not-exactly"));
        assert!(!m.iter().any(|x| x.rule_id == 1007));
    }

    #[test]
    fn negated_operator_and_detect_ops() {
        let conf = r#"
SecRule REQUEST_URI "!@rx \.php$" "id:1010,msg:'not php',severity:'NOTICE'"
SecRule ARGS "@detectSQLi" "id:1011,msg:'sqli',severity:'CRITICAL'"
SecRule ARGS "@detectXSS" "id:1012,msg:'xss',severity:'CRITICAL'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 3, "skipped={}", stats.skipped);
        let m = rs.inspect(&get("/index.html", ""));
        assert!(m.iter().any(|x| x.rule_id == 1010 && x.score == 2));
        assert!(rs.inspect(&get("/index.php", "")).iter().all(|x| x.rule_id != 1010));
        let m = rs.inspect(&get("/?id=1' OR '1'='1", "id=1' OR '1'='1"));
        assert!(m.iter().any(|x| x.rule_id == 1011));
        let m = rs.inspect(&get("/?q=<script>alert(1)</script>", "q=<script>alert(1)</script>"));
        assert!(m.iter().any(|x| x.rule_id == 1012));
    }

    #[test]
    fn chain_requires_all_conditions() {
        let conf = r#"
SecRule ARGS "@contains foo" \
    "id:1020,msg:'chained',severity:'CRITICAL',chain"
SecRule ARGS "@contains bar" "t:lowercase"
SecRule ARGS "@contains never" "id:1021,msg:'standalone'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 2, "skipped={}", stats.skipped);
        let m = rs.inspect(&get("/?x=foobar", "x=foobar"));
        assert_eq!(m.iter().filter(|x| x.rule_id == 1020).count(), 1);
        let hit = m.iter().find(|x| x.rule_id == 1020).unwrap();
        assert_eq!(hit.message, "chained");
        assert_eq!(hit.target, "ARGS");
        assert!(rs
            .inspect(&get("/?x=foo", "x=foo"))
            .iter()
            .all(|x| x.rule_id != 1020));
        // Second chain link may match a different target.
        let m = rs.inspect(&get("/?a=foo&b=bar", "a=foo&b=bar"));
        assert!(m.iter().any(|x| x.rule_id == 1020));
    }

    #[test]
    fn paranoia_level_filters_rules() {
        let conf = r#"
SecRule ARGS "@contains low" "id:1030,msg:'pl1',severity:'WARNING'"
SecRule ARGS "@contains mid" "id:1031,msg:'pl3 action',severity:'WARNING',paranoia-level:3"
SecRule ARGS "@contains tag" "id:1032,msg:'pl3 tag',severity:'WARNING',tag:'paranoia-level/3'"
SecRule ARGS "@contains tagx" "id:1033,msg:'pl3 tag suffix',severity:'WARNING',tag:'paranoia-level/3-detect'"
"#;
        let (rs1, stats1) = load_text(conf, 1);
        assert_eq!(rs1.len(), 1);
        assert_eq!(stats1.skipped, 3);
        let (rs3, stats3) = load_text(conf, 3);
        assert_eq!(rs3.len(), 4);
        assert_eq!(stats3.skipped, 0);
        let m = rs3.inspect(&get("/?q=mid", "q=mid"));
        assert!(m.iter().any(|x| x.rule_id == 1031));
        let m = rs3.inspect(&get("/?q=tagx", "q=tagx"));
        assert!(m.iter().any(|x| x.rule_id == 1033));
    }

    #[test]
    fn severity_scores_and_setvar() {
        let conf = r#"
SecRule ARGS "@contains sevtest" "id:1040,msg:'crit',severity:'CRITICAL'"
SecRule ARGS "@contains sevtest" "id:1041,msg:'err',severity:'ERROR'"
SecRule ARGS "@contains sevtest" "id:1042,msg:'warn',severity:'WARNING'"
SecRule ARGS "@contains sevtest" "id:1043,msg:'notice',severity:'NOTICE'"
SecRule ARGS "@contains sevtest" "id:1044,msg:'info',severity:'INFO'"
SecRule ARGS "@contains sevtest" "id:1045"
SecRule ARGS "@contains sevtest" "id:1046,msg:'setvar crit',severity:'WARNING',setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'"
SecRule ARGS "@contains sevtest" "id:1047,msg:'setvar num',setvar:'tx.anomaly_score=+2'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 8, "skipped={}", stats.skipped);
        let m = rs.inspect(&get("/?q=sevtest", "q=sevtest"));
        let by = |id: u32| m.iter().find(|x| x.rule_id == id).unwrap();
        assert_eq!(by(1040).severity, Severity::Critical);
        assert_eq!(by(1040).score, 5);
        assert_eq!(by(1041).severity, Severity::High);
        assert_eq!(by(1041).score, 4);
        assert_eq!(by(1042).severity, Severity::Medium);
        assert_eq!(by(1042).score, 3);
        assert_eq!(by(1043).severity, Severity::Low);
        assert_eq!(by(1043).score, 2);
        assert_eq!(by(1044).severity, Severity::Info);
        assert_eq!(by(1044).score, 1);
        assert_eq!(by(1045).severity, Severity::Medium);
        assert_eq!(by(1045).score, 3);
        assert_eq!(by(1045).message, "Rule 1045");
        assert_eq!(by(1046).severity, Severity::Medium);
        assert_eq!(by(1046).score, 5);
        assert_eq!(by(1047).severity, Severity::Medium);
        assert_eq!(by(1047).score, 2);
    }

    #[test]
    fn invalid_rules_are_skipped_and_counted() {
        let conf = r#"
SecRule ARGS
SecRule ARGS "@rx ([" "id:1050,msg:'bad regex'"
SecRule ARGS "@contains x" "id:1051,msg:'bad transform',t:notARealTransform"
SecRule REQUEST_FILENAME "@contains x" "id:1052,msg:'unsupported var'"
SecRule ARGS "@contains ok" "id:1053,msg:'good'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 1);
        assert_eq!(stats.loaded, 1);
        assert_eq!(stats.skipped, 4);
        let m = rs.inspect(&get("/?q=ok", "q=ok"));
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule_id, 1053);
    }

    #[test]
    fn selectors_and_header_selectors() {
        let conf = r#"
SecRule ARGS:foo "@contains evil" "id:1060,msg:'arg selector'"
SecRule REQUEST_HEADERS:X-Bad "@contains evil" "id:1061,msg:'header selector'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 2, "skipped={}", stats.skipped);
        let m = rs.inspect(&get("/?foo=evil&bar=evil", "foo=evil&bar=evil"));
        let hit = m.iter().find(|x| x.rule_id == 1060).unwrap();
        assert_eq!(hit.target, "ARGS:foo");
        assert_eq!(m.iter().filter(|x| x.rule_id == 1060).count(), 1);
        let mut req = get("/", "");
        req.headers.push(("X-Bad".to_string(), "evil".to_string()));
        let m = rs.inspect(&req);
        let hit = m.iter().find(|x| x.rule_id == 1061).unwrap();
        assert_eq!(hit.target, "REQUEST_HEADERS:X-Bad");
    }

    #[test]
    fn variable_exclusion() {
        let conf = r#"
SecRule ARGS|!ARGS:foo "@contains evil" "id:1070,msg:'exclude foo'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 1, "skipped={}", stats.skipped);
        assert!(rs.inspect(&get("/?foo=evil", "foo=evil")).is_empty());
        let m = rs.inspect(&get("/?bar=evil", "bar=evil"));
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule_id, 1070);
    }

    #[test]
    fn method_and_request_line_targets() {
        let conf = r#"
SecRule REQUEST_METHOD "@eq GET" "id:1080,msg:'get only'"
SecRule REQUEST_LINE "@rx HTTP/1\.1$" "id:1081,msg:'http11'"
SecRule REQUEST_METHOD "@unconditionalMatch" "id:1082,msg:'always'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 3, "skipped={}", stats.skipped);
        let m = rs.inspect(&get("/", ""));
        assert!(m.iter().any(|x| x.rule_id == 1080));
        let hit = m.iter().find(|x| x.rule_id == 1081).unwrap();
        assert_eq!(hit.target, "REQUEST_LINE");
        let hit = m.iter().find(|x| x.rule_id == 1082).unwrap();
        assert_eq!(hit.target, "REQUEST_METHOD");
    }

    #[test]
    fn loads_directory_and_handles_missing_path() {
        let dir = temp_dir("dir");
        fs::write(
            dir.join("01.conf"),
            "SecRule ARGS \"@contains one\" \"id:1090,msg:'one'\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("02.conf"),
            "SecRule ARGS \"@contains two\" \"id:1091,msg:'two'\"\n",
        )
        .unwrap();
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(
            dir.join("sub").join("03.conf"),
            "SecRule ARGS \"@contains three\" \"id:1092,msg:'three'\"\n",
        )
        .unwrap();
        let (rs, stats) = RuleSet::load_path(&dir, 1).unwrap();
        assert_eq!(rs.len(), 3);
        assert_eq!(stats.loaded, 3);
        assert_eq!(stats.skipped, 0);
        let m = rs.inspect(&get("/?q=three", "q=three"));
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule_id, 1092);
        let missing = dir.join("does-not-exist.conf");
        assert!(RuleSet::load_path(&missing, 1).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn new_transforms_decode() {
        // jsDecode: hex, unicode, surrogate pair, simple escapes, invalid literal.
        assert_eq!(js_decode(r#"a\x41\u0042\u00e9"#), "aABé");
        assert_eq!(js_decode(r#"\uD83D\uDE00"#), "😀");
        assert_eq!(
            js_decode(r#"\'\"\\\n\r\t\b\f\v\0"#),
            "'\"\\\n\r\t\u{0008}\u{000C}\u{000B}\0"
        );
        assert_eq!(js_decode(r#"\xZZ\q"#), r#"\xZZ\q"#);
        assert_eq!(js_decode("\\x4"), "\\x4");
        assert_eq!(js_decode("a\\"), "a\\");

        // cssDecode: 1-6 hex digits, whitespace consumption, non-hex, trailing.
        assert_eq!(css_decode(r#"\41 \42\43"#), "ABC");
        assert_eq!(css_decode(r#"a\/b"#), "a/b");
        assert_eq!(css_decode(r#"\000041"#), "A");
        assert_eq!(css_decode(r#"\1F600"#), "😀");
        assert_eq!(css_decode(r#"\110000"#), "\u{FFFD}");
        assert_eq!(css_decode("a\\"), "a\\");

        // base64Decode: standard, whitespace, missing padding, invalid input.
        assert_eq!(base64_decode("aGVsbG8="), "hello");
        assert_eq!(base64_decode("aGVs bG8"), "hello");
        assert_eq!(base64_decode("!!!"), "!!!");
        assert_eq!(base64_decode("a"), "a");
        assert_eq!(base64_decode("A=AA"), "A=AA");

        // utf8toUnicode: ASCII unchanged, BMP \uXXXX, astral \UXXXXXXXX.
        assert_eq!(utf8_to_unicode("abc"), "abc");
        assert_eq!(utf8_to_unicode("é"), "\\u00e9");
        assert_eq!(utf8_to_unicode("😀"), "\\U0001f600");

        // escapeSeqDecode: \xHH, \uHHHH, octal, simple escapes, invalid literal.
        assert_eq!(escape_seq_decode(r#"\x41\u0042\101\n\t\\"#), "ABA\n\t\\");
        assert_eq!(escape_seq_decode(r#"\q\xZ"#), r#"\q\xZ"#);

        // normalizePath: slashes, dot segments, clamping, query untouched.
        assert_eq!(normalize_path("/a/b/../c/./d/"), "/a/c/d");
        assert_eq!(normalize_path("/../../etc/passwd"), "/etc/passwd");
        assert_eq!(normalize_path(r#"\a\b\c"#), "/a/b/c");
        assert_eq!(normalize_path("/a//b/?q=../x"), "/a/b?q=../x");
        assert_eq!(normalize_path("/"), "/");
        assert_eq!(normalize_path("a/b/../c"), "a/c");

        // Case-insensitive transform names.
        assert_eq!(transform_from_str("JSDECODE"), Some(Transform::JsDecode));
        assert_eq!(transform_from_str("cssdecode"), Some(Transform::CssDecode));
        assert_eq!(
            transform_from_str("Base64Decode"),
            Some(Transform::Base64Decode)
        );
        assert_eq!(
            transform_from_str("UTF8TOUNICODE"),
            Some(Transform::Utf8ToUnicode)
        );
        assert_eq!(
            transform_from_str("escapeseqdecode"),
            Some(Transform::EscapeSeqDecode)
        );
        assert_eq!(
            transform_from_str("NORMALIZEPATH"),
            Some(Transform::NormalizePath)
        );
    }

    #[test]
    fn fancy_regex_fallback_supports_lookahead_and_backrefs() {
        let conf = r#"
SecRule ARGS "@rx foo(?=bar)" "id:1100,msg:'lookahead'"
SecRule ARGS "@rx (\w+)=\1" "id:1101,msg:'backref'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 2, "skipped={}", stats.skipped);
        assert_eq!(stats.skipped, 0);
        let m = rs.inspect(&get("/?q=foobar", "q=foobar"));
        assert!(m.iter().any(|x| x.rule_id == 1100));
        let m = rs.inspect(&get("/?q=foobaz", "q=foobaz"));
        assert!(!m.iter().any(|x| x.rule_id == 1100));
        let m = rs.inspect(&get("/?q=a=a", "q=a=a"));
        assert!(m.iter().any(|x| x.rule_id == 1101));
        let m = rs.inspect(&get("/?q=a=b", "q=a=b"));
        assert!(!m.iter().any(|x| x.rule_id == 1101));
    }

    #[test]
    fn tx_variables_flow_between_rules() {
        let conf = r#"
SecRule ARGS "@contains seed" "id:1110,msg:'seed',setvar:'tx.evil=1'"
SecRule TX:Evil "@eq 1" "id:1111,msg:'evil set'"
SecRule TX "@contains 1" "id:1112,msg:'any tx'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 3, "skipped={}", stats.skipped);
        let m = rs.inspect(&get("/?a=seed", "a=seed"));
        assert!(m.iter().any(|x| x.rule_id == 1110));
        let hit = m.iter().find(|x| x.rule_id == 1111).unwrap();
        assert_eq!(hit.target, "TX:evil");
        assert!(m.iter().any(|x| x.rule_id == 1112));
        assert!(rs.inspect(&get("/?a=clean", "a=clean")).is_empty());
    }

    #[test]
    fn tx_increment_and_macro_expansion() {
        let conf = r#"
SecRule ARGS "@contains seed" "id:1120,msg:'inc1',setvar:'tx.score=+2'"
SecRule ARGS "@contains seed" "id:1121,msg:'inc2',setvar:'tx.score=+%{tx.error_anomaly_score}'"
SecRule ARGS "@contains seed" "id:1122,msg:'del',setvar:'!tx.score'"
SecRule TX:score "@eq 6" "id:1123,msg:'score six'"
SecRule ARGS "@contains seed" "id:1124,msg:'copy',setvar:'tx.copy=%{tx.score}'"
SecRule TX:copy "@eq 6" "id:1125,msg:'copied'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 6, "skipped={}", stats.skipped);
        let m = rs.inspect(&get("/?a=seed", "a=seed"));
        assert!(m.iter().any(|x| x.rule_id == 1120));
        assert!(m.iter().any(|x| x.rule_id == 1121));
        assert!(m.iter().any(|x| x.rule_id == 1123));
        assert!(m.iter().any(|x| x.rule_id == 1125));
        assert!(rs.inspect(&get("/?a=clean", "a=clean")).is_empty());
    }

    #[test]
    fn anomaly_score_setvar_updates_tx_and_rule_score() {
        let conf = r#"
SecRule ARGS "@contains hit" "id:1130,msg:'a',severity:'WARNING',setvar:'tx.anomaly_score=+%{tx.warning_anomaly_score}'"
SecRule ARGS "@contains hit" "id:1131,msg:'b',severity:'NOTICE',setvar:'tx.anomaly_score=+%{tx.notice_anomaly_score}'"
SecRule TX:anomaly_score "@eq 5" "id:1132,msg:'total'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 3, "skipped={}", stats.skipped);
        let m = rs.inspect(&get("/?q=hit", "q=hit"));
        let by = |id: u32| m.iter().find(|x| x.rule_id == id).unwrap();
        assert_eq!(by(1130).score, 3);
        assert_eq!(by(1131).score, 2);
        assert!(m.iter().any(|x| x.rule_id == 1132));
    }

    #[test]
    fn secrule_update_target_by_id_excludes_and_adds() {
        let conf = r#"
SecRule ARGS "@contains evil" "id:1200,msg:'arg check'"
SecRuleUpdateTargetById 1200 "!ARGS:safe"
SecRule REQUEST_URI "@contains admin" "id:1201,msg:'uri check'"
SecRuleUpdateTargetById 1201 ARGS:hidden
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 2, "skipped={}", stats.skipped);
        assert!(rs.inspect(&get("/path", "safe=evil")).is_empty());
        let m = rs.inspect(&get("/path", "safe=evil&bad=evil"));
        let hits: Vec<_> = m.iter().filter(|x| x.rule_id == 1200).collect();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].target, "ARGS");
        let m = rs.inspect(&get("/path", "hidden=admin"));
        assert!(m.iter().any(|x| x.rule_id == 1201));
        assert!(!rs.inspect(&get("/path", "")).iter().any(|x| x.rule_id == 1201));
    }

    #[test]
    fn update_target_by_id_applies_across_files() {
        let dir = temp_dir("upd");
        fs::write(
            dir.join("01.conf"),
            "SecRule ARGS \"@contains evil\" \"id:1210,msg:'x'\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("02.conf"),
            "SecRuleUpdateTargetById 1210 \"!ARGS:safe\"\n",
        )
        .unwrap();
        let (rs, stats) = RuleSet::load_path(&dir, 1).unwrap();
        assert_eq!(rs.len(), 1, "skipped={}", stats.skipped);
        assert!(rs.inspect(&get("/", "safe=evil")).is_empty());
        assert!(!rs.inspect(&get("/", "bad=evil")).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
