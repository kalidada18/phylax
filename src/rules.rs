//! CRS-subset `.conf` rule loader and evaluator.
//!
//! ponytail: supports the ModSecurity/CRS subset that maps onto the existing
//! target model: SecRule with @rx/@contains/@eq/@within/@beginsWith/@endsWith/
//! @pm/@detectSQLi/@detectXSS/@unconditionalMatch, transforms, chains, PL
//! tags, and tx.anomaly_score setvars. Phases 1/2 run inbound (`inspect`),
//! phases 3/4 run outbound (`inspect_outbound`); phase 5 is ignored. Captures/
//! TX vars/collections beyond the listed targets are unsupported and their
//! rules are skipped with a warning.

use std::collections::HashSet;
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
        }
    }
}

pub enum Operator {
    Rx(Regex),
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
                    if matches!(self.var, Var::RequestHeaders | Var::ResponseHeaders) =>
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
        let mut stats = LoadStats::default();
        for file in files {
            let text = fs::read_to_string(&file)
                .map_err(|e| format!("{}: {}", file.display(), e))?;
            let label = file.display().to_string();
            parse_into(&text, &label, paranoia_level, &mut stats, &mut rules);
        }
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
        for rule in &self.rules {
            if !include(rule.phase) {
                continue;
            }
            for target in rule.matched_targets(targets) {
                if seen.insert((rule.id, target.clone())) {
                    matches.push(RuleMatch {
                        rule_id: rule.id,
                        message: rule.msg.clone(),
                        severity: rule.severity,
                        score: rule.score,
                        target,
                    });
                }
            }
        }
        matches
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
            other => return Err(format!("unsupported variable {}", other)),
        };
        if let Some(sel) = &selector {
            if !matches!(
                var,
                Var::Args | Var::RequestCookies | Var::RequestHeaders | Var::ResponseHeaders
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
        "@rx" => Operator::Rx(compile_regex(&arg)?),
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
    } else {
        None
    }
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
) {
    let mut pending: Option<Rule> = None;
    let mut dropping = false;

    for (lineno, line) in logical_lines(text) {
        if line.starts_with('#') {
            continue;
        }
        let mut split = line.splitn(2, char::is_whitespace);
        let directive = split.next().unwrap_or("");
        if !directive.eq_ignore_ascii_case("SecRule") {
            // SecAction, SecMarker, SecRuleEngine, SecRuleRemoveById,
            // SecRuleUpdateTargetById and unknown directives are no-ops.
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
        parse_into(text, "<test>", pl, &mut stats, &mut rules);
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
SecRule ARGS "@rx (?=lookahead)foo" "id:1050,msg:'bad regex'"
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
}
