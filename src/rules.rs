//! CRS-subset `.conf` rule loader and evaluator.
//!
//! ponytail: supports the ModSecurity/CRS subset that maps onto the existing
//! target model: SecRule with @rx/@contains/@eq/@within/@beginsWith/@endsWith/
//! @pm/@detectSQLi/@detectXSS/@unconditionalMatch, transforms, chains, PL
//! tags, setvars (tx.* runtime vars), and chains. Phases 1/2 run inbound
//! (`inspect`), phases 3/4 run outbound (`inspect_outbound`); phase 5 is
//! ignored. The outbound pass is seeded with the phase 1 initialization rules
//! so both phases share one transaction state. Captures/collections beyond the
//! listed targets are unsupported and their rules are skipped with a warning.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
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
    /// `SecAction` directives (TX initialization / bookkeeping).
    pub actions: usize,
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
    /// `nolog`: internal bookkeeping rule, must not produce an event.
    nolog: bool,
    /// `SecAction`: always applies its setvars, never matches on its own.
    always: bool,
    /// Phase 1 bookkeeping rule that only seeds transaction variables. The
    /// response phase replays these so the outbound rules see the same
    /// transaction state ModSecurity would have.
    init: bool,
    /// `ctl:ruleRemoveById`: rule ids disabled once this rule matches.
    remove_ids: Vec<u32>,
}

#[derive(Clone, Debug)]
enum SetVar {
    Set { name: String, value: String },
    Add { name: String, delta: i64 },
    /// `tx.a=+%{tx.b}`: add the numeric value of another TX variable.
    AddRef { name: String, ref_name: String, sign: i64 },
}

pub struct RuleCond {
    vars: Vec<VarSpec>,
    op: Operator,
    negated: bool,
    transforms: Vec<Transform>,
    // Builtin rules preserve the old engine's `raw_lower || normalized` check.
    match_raw_lower: bool,
    /// All variables use `&VAR` (occurrence-count) semantics.
    count: bool,
    /// `capture`: store the operator's capture groups in TX:0..TX:9.
    capture: bool,
    /// `setvar` actions declared by this chain link.
    setvars: Vec<SetVar>,
}

/// A variable that satisfied a chain link.
struct LinkHit {
    /// Reported target label, e.g. `ARGS:id`.
    label: String,
    /// Variable name, e.g. `id` for `ARGS:id`.
    name: String,
    /// Value the operator was applied to (after transforms).
    value: String,
    /// Capture groups, when the link declared `capture`.
    captures: Vec<String>,
}

/// Context of the most recent match, used by `%{MATCHED_VAR}` style macros.
#[derive(Default)]
struct MatchCtx {
    /// `(name, value)` of every variable matched by the current link.
    matched: Vec<(String, String)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Var {
    Args,
    ArgsNames,
    RequestCookies,
    RequestCookiesNames,
    RequestUri,
    RequestUriRaw,
    RequestPath,
    RequestFilename,
    RequestBasename,
    RequestHeaders,
    RequestHeadersNames,
    RequestBody,
    RequestBodyLength,
    RequestMethod,
    RequestLine,
    RequestProtocol,
    QueryString,
    ResponseHeaders,
    ResponseBody,
    ResponseStatus,
    Files,
    FilesNames,
    Xml,
    Tx,
    ReqBodyProcessor,
    /// `MATCHED_VAR`: value of the most recently matched variable.
    MatchedVar,
    /// `MATCHED_VARS`: every value matched by the previous chain link.
    MatchedVars,
    /// `MATCHED_VAR_NAME`: name of the most recently matched variable.
    MatchedVarName,
    /// `MATCHED_VARS_NAMES`: names of every variable matched so far.
    MatchedVarsNames,
}

impl Var {
    fn label(self) -> &'static str {
        match self {
            Var::Args => "ARGS",
            Var::ArgsNames => "ARGS_NAMES",
            Var::RequestCookies => "REQUEST_COOKIES",
            Var::RequestCookiesNames => "REQUEST_COOKIES_NAMES",
            Var::RequestUri => "REQUEST_URI",
            Var::RequestUriRaw => "REQUEST_URI_RAW",
            Var::RequestPath => "REQUEST_PATH",
            Var::RequestFilename => "REQUEST_FILENAME",
            Var::RequestBasename => "REQUEST_BASENAME",
            Var::RequestHeaders => "REQUEST_HEADERS",
            Var::RequestHeadersNames => "REQUEST_HEADERS_NAMES",
            Var::RequestBody => "REQUEST_BODY",
            Var::RequestBodyLength => "REQUEST_BODY_LENGTH",
            Var::RequestMethod => "REQUEST_METHOD",
            Var::RequestLine => "REQUEST_LINE",
            Var::RequestProtocol => "REQUEST_PROTOCOL",
            Var::QueryString => "QUERY_STRING",
            Var::ResponseHeaders => "RESPONSE_HEADERS",
            Var::ResponseBody => "RESPONSE_BODY",
            Var::ResponseStatus => "RESPONSE_STATUS",
            Var::Files => "FILES",
            Var::FilesNames => "FILES_NAMES",
            Var::Xml => "XML",
            Var::Tx => "TX",
            Var::ReqBodyProcessor => "REQBODY_PROCESSOR",
            Var::MatchedVar => "MATCHED_VAR",
            Var::MatchedVars => "MATCHED_VARS",
            Var::MatchedVarName => "MATCHED_VAR_NAME",
            Var::MatchedVarsNames => "MATCHED_VARS_NAMES",
        }
    }

    /// Variables that can carry a `:selector` suffix.
    fn selectable(self) -> bool {
        matches!(
            self,
            Var::Args
                | Var::ArgsNames
                | Var::RequestCookies
                | Var::RequestCookiesNames
                | Var::RequestHeaders
                | Var::RequestHeadersNames
                | Var::ResponseHeaders
                | Var::Files
                | Var::FilesNames
                | Var::Xml
                | Var::Tx
        )
    }
}

#[derive(Clone, Debug)]
pub struct VarSpec {
    var: Var,
    selector: Option<String>,
    /// `TX:/^prefix_/`: a regex selector over TX variable names.
    selector_re: Option<Regex>,
    exclude: bool,
    /// `&VAR` in ModSecurity: match on the occurrence count instead of the value.
    count: bool,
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
    /// Windows path normalization (backslashes, drive letters, dot segments).
    NormalizePathWin,
    /// Strip every whitespace character.
    RemoveWhitespace,
    /// Replace `/* ... */` comments with a single space.
    ReplaceComments,
    /// Remove `/* ... */` comments entirely.
    RemoveComments,
    /// Remove the `/*` and `*/` markers but keep the comment body.
    RemoveCommentsChar,
    /// Neutralize shell metacharacters used for command-line injection.
    CmdLine,
    /// Replace the value with its byte length.
    Length,
    /// Hex-encode the value.
    HexEncode,
    /// SHA-1 hex digest of the value.
    Sha1,
    /// Normalize obfuscated IPv4 literals (decimal/octal/hex/IPv6-mapped) to dotted-quad.
    NormalizeIp,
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
            Transform::NormalizePathWin => normalize_path_win(s),
            Transform::RemoveWhitespace => remove_whitespace(s),
            Transform::ReplaceComments => replace_comments(s, " "),
            Transform::RemoveComments => replace_comments(s, ""),
            Transform::RemoveCommentsChar => remove_comments_char(s),
            Transform::CmdLine => cmd_line(s),
            Transform::Length => s.len().to_string(),
            Transform::HexEncode => hex_encode(s),
            Transform::Sha1 => sha1_hex(s),
            Transform::NormalizeIp => normalize_ips_in_text(s),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumOp {
    Lt,
    Le,
    Gt,
    Ge,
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
    /// `@streq`: case-sensitive string equality.
    StrEq(String),
    /// `@lt`/`@le`/`@gt`/`@ge`: numeric comparison against a (macro-capable) argument.
    Numeric(NumOp, String),
    /// `@ipMatch`: CIDR list.
    IpMatch(Vec<(IpAddr, u8)>),
    /// `@validateByteRange`: allowed byte ranges.
    ByteRange(Vec<(u8, u8)>),
    /// `@validateUtf8Encoding`.
    ValidateUtf8,
    /// `@validateUrlEncoding`.
    ValidateUrlEncoding,
}

/// Runtime transaction variables. Keys are lower-cased: CRS mixes `tx.foo`
/// and `TX:FOO` for the same variable.
type TxMap = HashMap<String, String>;

fn tx_get<'a>(tx: &'a TxMap, name: &str) -> Option<&'a str> {
    tx.get(&name.to_ascii_lowercase()).map(|s| s.as_str())
}

impl Operator {
    fn matches(&self, val: &str, tx: &TxMap) -> bool {
        match self {
            Operator::Rx(re) | Operator::DetectSqli(re) | Operator::DetectXss(re) => {
                re.is_match(val)
            }
            Operator::FancyRx(re) => re.is_match(val).unwrap_or(false),
            Operator::Contains(s) => val.to_lowercase().contains(s),
            Operator::Eq(s) => {
                if let (Ok(a), Ok(b)) = (val.trim().parse::<f64>(), s.trim().parse::<f64>()) {
                    a == b
                } else {
                    val.to_lowercase() == *s
                }
            }
            // `@within` compares against a pipe-delimited policy list that the
            // CRS builds in `tx.*` (allowed methods, content types, versions).
            // The list is a macro, so it has to be expanded at match time.
            Operator::Within(s) => resolve_arg(s, tx).to_lowercase().contains(&val.to_lowercase()),
            Operator::BeginsWith(s) => val.to_lowercase().starts_with(s),
            Operator::EndsWith(s) => val.to_lowercase().ends_with(s),
            Operator::Pm(phrases) => {
                let lower = val.to_lowercase();
                phrases.iter().any(|p| lower.contains(p))
            }
            Operator::Unconditional => true,
            Operator::StrEq(s) => val == resolve_arg(s, tx),
            Operator::Numeric(op, arg) => {
                let rhs = resolve_arg(arg, tx);
                let a = match val.trim().parse::<f64>() {
                    Ok(v) => v,
                    Err(_) => return false,
                };
                let b = match rhs.trim().parse::<f64>() {
                    Ok(v) => v,
                    Err(_) => return false,
                };
                match op {
                    NumOp::Lt => a < b,
                    NumOp::Le => a <= b,
                    NumOp::Gt => a > b,
                    NumOp::Ge => a >= b,
                }
            }
            Operator::IpMatch(nets) => {
                let trimmed = val.trim();
                let parsed = trimmed
                    .parse::<IpAddr>()
                    .ok()
                    .map(|ip| match ip {
                        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
                        other => other,
                    })
                    .or_else(|| normalize_ip_literal(trimmed).map(IpAddr::V4));
                match parsed {
                    Some(ip) => nets.iter().any(|(net, prefix)| cidr_contains(*net, *prefix, ip)),
                    None => false,
                }
            },
            // ModSecurity's `@validate*` operators are inverted: they match when
            // the validation fails. The CRS writes them accordingly, e.g. rule
            // 920270 (`@validateByteRange 1-255`, "null character") has no `!`.
            Operator::ByteRange(ranges) => val
                .as_bytes()
                .iter()
                .any(|b| !ranges.iter().any(|(lo, hi)| b >= lo && b <= hi)),
            Operator::ValidateUtf8 => utf8_encoding_invalid(val),
            Operator::ValidateUrlEncoding => !valid_url_encoding(val),
        }
    }

    /// Capture groups of the last match, as ModSecurity's `capture` action
    /// stores them in TX:0..TX:9. Index 0 is the whole match.
    fn captures(&self, val: &str) -> Vec<String> {
        match self {
            Operator::Rx(re) => match re.captures(val) {
                Some(c) => (0..c.len().min(10))
                    .map(|i| c.get(i).map(|m| m.as_str().to_string()).unwrap_or_default())
                    .collect(),
                None => Vec::new(),
            },
            Operator::FancyRx(re) => match re.captures(val) {
                Ok(Some(c)) => (0..c.len().min(10))
                    .map(|i| c.get(i).map(|m| m.as_str().to_string()).unwrap_or_default())
                    .collect(),
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }
}

impl VarSpec {
    fn matches(&self, t: &Target) -> bool {
        if t.label != self.var.label() {
            return false;
        }
        let Some(sel) = &self.selector else {
            return true;
        };
        let Some(n) = &t.name else {
            return false;
        };
        if let Some(re) = &self.selector_re {
            return re.is_match(n);
        }
        match self.var {
            // HTTP header names are case-insensitive; ARGS names are exact.
            Var::RequestHeaders
            | Var::ResponseHeaders
            | Var::RequestHeadersNames
            | Var::Tx => n.eq_ignore_ascii_case(sel),
            _ => n == sel,
        }
    }

    fn label(&self) -> String {
        match &self.selector {
            Some(sel) => format!("{}:{}", self.var.label(), sel),
            None => self.var.label().to_string(),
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
    /// True when the link is expressed through the `MATCHED_*` family.
    fn uses_matched_vars(&self) -> bool {
        self.vars.iter().any(|v| {
            matches!(
                v.var,
                Var::MatchedVar
                    | Var::MatchedVars
                    | Var::MatchedVarName
                    | Var::MatchedVarsNames
            )
        })
    }

    /// Candidates for a `MATCHED_*` link: the values (or names) matched by
    /// the previous link of the chain.
    fn matched_candidates(&self, prev: &[LinkHit]) -> Vec<LinkHit> {
        let mut out = Vec::new();
        for v in &self.vars {
            match v.var {
                Var::MatchedVar => {
                    if let Some(last) = prev.last() {
                        out.push(LinkHit {
                            label: last.label.clone(),
                            name: last.name.clone(),
                            value: last.value.clone(),
                            captures: Vec::new(),
                        });
                    }
                }
                Var::MatchedVars => {
                    for h in prev {
                        out.push(LinkHit {
                            label: h.label.clone(),
                            name: h.name.clone(),
                            value: h.value.clone(),
                            captures: Vec::new(),
                        });
                    }
                }
                Var::MatchedVarName => {
                    if let Some(last) = prev.last() {
                        out.push(LinkHit {
                            label: last.label.clone(),
                            name: last.name.clone(),
                            value: last.name.clone(),
                            captures: Vec::new(),
                        });
                    }
                }
                Var::MatchedVarsNames => {
                    for h in prev {
                        out.push(LinkHit {
                            label: h.label.clone(),
                            name: h.name.clone(),
                            value: h.name.clone(),
                            captures: Vec::new(),
                        });
                    }
                }
                _ => {}
            }
        }
        out
    }

    fn match_target(&self, t: &Target, tx: &TxMap) -> Option<LinkHit> {
        if !vars_match(&self.vars, t) {
            return None;
        }
        let mut val = t.raw.clone();
        for tr in &self.transforms {
            val = tr.apply(&val);
        }
        let mut hit = self.op.matches(&val, tx);
        if !hit && self.match_raw_lower {
            hit = self.op.matches(&t.raw.to_lowercase(), tx);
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
        // ModSecurity's MATCHED_VAR_NAME is the qualified name, e.g. `ARGS:id`.
        let name = match &t.name {
            Some(n) => format!("{}:{}", t.label, n),
            None => t.label.to_string(),
        };
        let captures = if self.capture {
            self.op.captures(&val)
        } else {
            Vec::new()
        };
        Some(LinkHit {
            label,
            name,
            value: val,
            captures,
        })
    }
}

impl Rule {
    /// Evaluates the rule and its chain links against the targets.
    ///
    /// Links are evaluated in order. Each link may narrow the match down and
    /// may contribute `setvar` actions and `capture` groups, both of which are
    /// visible to the following links.
    fn evaluate(&self, base_targets: &[Target], tx: &mut TxMap) -> Vec<String> {
        let mut targets = base_targets.to_vec();
        sync_tx_targets(&mut targets, tx);
        let mut labels: Vec<String> = Vec::new();
        let mut count_labels: Vec<String> = Vec::new();
        let mut prev: Vec<LinkHit> = Vec::new();

        for cond in &self.conds {
            if cond.count {
                let n = targets.iter().filter(|t| vars_match(&cond.vars, t)).count();
                let mut hit = cond.op.matches(&n.to_string(), tx);
                if cond.negated {
                    hit = !hit;
                }
                if !hit {
                    return Vec::new();
                }
                if count_labels.is_empty() {
                    if let Some(v) = cond.vars.first() {
                        count_labels.push(v.label());
                    }
                }
                let ctx = MatchCtx::default();
                for sv in &cond.setvars {
                    apply_setvar(tx, &ctx, sv);
                }
                sync_tx_targets(&mut targets, tx);
                continue;
            }

            let mut hits: Vec<LinkHit> = Vec::new();
            for t in &targets {
                if let Some(hit) = cond.match_target(t, tx) {
                    hits.push(hit);
                }
            }
            if cond.uses_matched_vars() {
                for mut cand in cond.matched_candidates(&prev) {
                    for tr in &cond.transforms {
                        cand.value = tr.apply(&cand.value);
                    }
                    let mut hit = cond.op.matches(&cand.value, tx);
                    if !hit && cond.match_raw_lower {
                        hit = cond.op.matches(&cand.value.to_lowercase(), tx);
                    }
                    if cond.negated {
                        hit = !hit;
                    }
                    if !hit {
                        continue;
                    }
                    if cond.capture {
                        cand.captures = cond.op.captures(&cand.value);
                    }
                    hits.push(cand);
                }
            }
            if hits.is_empty() {
                return Vec::new();
            }

            // The first link reports the matched variables; the links after it
            // only narrow the match down.
            if labels.is_empty() {
                for h in &hits {
                    if !labels.contains(&h.label) {
                        labels.push(h.label.clone());
                    }
                }
            }

            let mut ctx = MatchCtx::default();
            for h in &hits {
                ctx.matched.push((h.name.clone(), h.value.clone()));
                if cond.capture {
                    store_captures(tx, &h.captures);
                }
                if !cond.uses_matched_vars() {
                    // ModSecurity runs `setvar` once per matched variable.
                    for sv in &cond.setvars {
                        apply_setvar(tx, &ctx, sv);
                    }
                }
            }
            if cond.uses_matched_vars() {
                for sv in &cond.setvars {
                    apply_setvar(tx, &ctx, sv);
                }
            }
            sync_tx_targets(&mut targets, tx);
            prev = hits;
        }
        if labels.is_empty() {
            return count_labels;
        }
        labels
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
            let base_dir = file.parent().map(|p| p.to_path_buf());
            parse_into(
                &text,
                &label,
                base_dir.as_deref(),
                paranoia_level,
                &mut stats,
                &mut rules,
                &mut updates,
            );
        }
        apply_target_updates(&mut rules, &updates);
        // ModSecurity evaluates phase 1 rules of every file before phase 2
        // rules of any file; a stable sort keeps file order inside a phase.
        rules.sort_by_key(|r| r.phase);
        stats.loaded = rules.len();
        Ok((RuleSet { rules }, stats))
    }

    /// Inbound rules only: phases 1 and 2.
    pub fn inspect(&self, req: &HttpRequest) -> Vec<RuleMatch> {
        let targets = build_targets(req);
        self.match_rules(&targets, |phase| phase <= 2, None)
    }

    /// Outbound rules only: phases 3 and 4. Request targets are included so
    /// rules can still reference REQUEST_URI/ARGS alongside response targets.
    ///
    /// The transaction is seeded with the phase 1 initialization rules first,
    /// so the response rules see the same variable state (paranoia levels,
    /// thresholds, anomaly score values) that the request phase produced.
    pub fn inspect_outbound(&self, req: &HttpRequest, resp: &HttpResponse) -> Vec<RuleMatch> {
        let mut targets = build_targets(req);
        targets.extend(build_response_targets(resp));
        let seed = self.seed_tx(&targets);
        self.match_rules(&targets, |phase| phase == 3 || phase == 4, Some(&seed))
    }

    /// Runs the phase 1 bookkeeping rules to build the initial transaction
    /// state (thresholds, paranoia levels, anomaly score values).
    ///
    /// The request targets are passed in because the phase 1 count rules
    /// (`&REQUEST_HEADERS:Host "@eq 0"` and friends) describe the request
    /// itself: seeding them against an empty target set would make every
    /// request look like a missing-header violation.
    fn seed_tx(&self, targets: &[Target]) -> TxMap {
        let mut tx = TxMap::new();
        let empty_ctx = MatchCtx::default();
        for rule in self.rules.iter().filter(|r| r.init) {
            if rule.always {
                for sv in &rule.setvars {
                    apply_setvar(&mut tx, &empty_ctx, sv);
                }
            } else {
                rule.evaluate(targets, &mut tx);
            }
        }
        tx
    }

    fn match_rules<F: Fn(u8) -> bool>(
        &self,
        targets: &[Target],
        include: F,
        seed: Option<&TxMap>,
    ) -> Vec<RuleMatch> {
        let mut matches = Vec::new();
        let mut seen: HashSet<(u32, String)> = HashSet::new();
        let mut tx: TxMap = seed.cloned().unwrap_or_default();
        let mut removed: HashSet<u32> = HashSet::new();
        let empty_ctx = MatchCtx::default();

        for rule in &self.rules {
            if !include(rule.phase) {
                continue;
            }
            if removed.contains(&rule.id) {
                continue;
            }
            if rule.always {
                for sv in &rule.setvars {
                    apply_setvar(&mut tx, &empty_ctx, sv);
                }
                continue;
            }
            let hits = rule.evaluate(targets, &mut tx);
            if hits.is_empty() {
                continue;
            }
            for id in &rule.remove_ids {
                removed.insert(*id);
            }
            if rule.nolog {
                continue;
            }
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
        }
        matches
    }
}

/// Rebuilds the `TX` targets from the transaction variables.
fn sync_tx_targets(targets: &mut Vec<Target>, tx: &TxMap) {
    targets.retain(|t| t.label != "TX");
    let mut entries: Vec<(&String, &String)> = tx.iter().collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    for (k, v) in entries {
        targets.push(Target {
            label: "TX",
            name: Some(k.clone()),
            raw: v.clone(),
            normalized: normalize_tx(v),
        });
    }
}

/// Stores capture groups in TX:0..TX:9.
fn store_captures(tx: &mut TxMap, captures: &[String]) {
    for (i, c) in captures.iter().enumerate() {
        if i >= 10 {
            break;
        }
        tx.insert(i.to_string(), c.clone());
    }
}

// ponytail: engine::normalize is private; same pipeline, TX values only.
fn normalize_tx(input: &str) -> String {
    let decoded = url_decode(&url_decode(input));
    let entities = html_entity_decode(&decoded);
    let no_nulls = remove_nulls(&entities);
    compress_whitespace(&no_nulls.to_lowercase())
}

fn apply_setvar(tx: &mut TxMap, ctx: &MatchCtx, sv: &SetVar) {
    match sv {
        SetVar::Set { name, value } => {
            // ModSecurity expands macros in the variable name as well.
            let key = expand_tx_macros(name, tx, Some(ctx)).to_ascii_lowercase();
            let expanded = expand_tx_macros(value, tx, Some(ctx));
            tx.insert(key, expanded);
        }
        SetVar::Add { name, delta } => {
            let key = name.to_ascii_lowercase();
            let current = tx.get(&key).and_then(|v| v.trim().parse::<i64>().ok()).unwrap_or(0);
            tx.insert(key, (current + delta).to_string());
        }
        SetVar::AddRef { name, ref_name, sign } => {
            let key = name.to_ascii_lowercase();
            let current = tx.get(&key).and_then(|v| v.trim().parse::<i64>().ok()).unwrap_or(0);
            let add = tx_get(tx, ref_name)
                .and_then(|v| v.trim().parse::<i64>().ok())
                .unwrap_or(0);
            tx.insert(key, (current + sign * add).to_string());
        }
    }
}

fn expand_tx_macros(value: &str, tx: &TxMap, ctx: Option<&MatchCtx>) -> String {
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(rel_end) = value[i + 2..].find('}') {
                let inner = value[i + 2..i + 2 + rel_end].trim().to_ascii_lowercase();
                let resolved = match inner.as_str() {
                    "tx.critical_anomaly_score" => "5".to_string(),
                    "tx.error_anomaly_score" => "4".to_string(),
                    "tx.warning_anomaly_score" => "3".to_string(),
                    "tx.notice_anomaly_score" => "2".to_string(),
                    "tx.info_anomaly_score" => "1".to_string(),
                    "matched_var" => ctx
                        .and_then(|c| c.matched.last())
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default(),
                    "matched_var_name" => ctx
                        .and_then(|c| c.matched.last())
                        .map(|(n, _)| n.clone())
                        .unwrap_or_default(),
                    "matched_vars" => ctx
                        .map(|c| {
                            c.matched
                                .iter()
                                .map(|(_, v)| v.clone())
                                .collect::<Vec<_>>()
                                .join(",")
                        })
                        .unwrap_or_default(),
                    "matched_vars_names" => ctx
                        .map(|c| {
                            c.matched
                                .iter()
                                .map(|(n, _)| n.clone())
                                .collect::<Vec<_>>()
                                .join(",")
                        })
                        .unwrap_or_default(),
                    _ => match inner.strip_prefix("tx.") {
                        Some(name) => tx_get(tx, name).unwrap_or("").to_string(),
                        None => String::new(),
                    },
                };
                out.push_str(&resolved);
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

/// Resolve an operator argument that may contain `%{tx.name}` macros.
fn resolve_arg(arg: &str, tx: &TxMap) -> String {
    if arg.contains("%{") {
        expand_tx_macros(arg, tx, None)
    } else {
        arg.to_string()
    }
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
            VarSpec { var: Var::Args, selector: None, selector_re: None, exclude: false, count: false },
            VarSpec { var: Var::RequestUri, selector: None, selector_re: None, exclude: false, count: false },
            VarSpec { var: Var::RequestHeaders, selector: None, selector_re: None, exclude: false, count: false },
            VarSpec { var: Var::RequestBody, selector: None, selector_re: None, exclude: false, count: false },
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
        count: false,
        capture: false,
        setvars: Vec::new(),
    };
    Rule {
        id,
        msg: msg.to_string(),
        severity,
        score,
        phase: 2,
        conds: vec![cond],
        setvars: Vec::new(),
        nolog: false,
        always: false,
        init: false,
        remove_ids: Vec::new(),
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
        } else if p.is_file()
            && p.extension().map(|e| e.eq_ignore_ascii_case("conf")).unwrap_or(false)
        {
            out.push(p);
        }
    }
    Ok(())
}

/// Extract XML targets for the `XML:/*` and `XML://@*` selectors:
/// `/*` yields the text of the root element's direct children, `//@*`
/// yields every attribute value in the document.
pub(crate) fn xml_targets(body: &str) -> Vec<(String, String)> {
    use quick_xml::events::Event;
    use quick_xml::Reader;

    const MAX_XML_EVENTS: usize = 20_000;
    const MAX_XML_DEPTH: usize = 64;

    let mut out = Vec::new();
    let mut reader = Reader::from_str(body);
    let mut depth = 0usize;
    let mut pending: Option<String> = None;
    let mut events = 0usize;

    loop {
        events += 1;
        if events > MAX_XML_EVENTS {
            break;
        }
        let ev = match reader.read_event() {
            Ok(e) => e,
            Err(_) => break,
        };
        match ev {
            Event::Start(e) => {
                depth += 1;
                if depth <= MAX_XML_DEPTH {
                    push_xml_attrs(&e, &mut out);
                }
                if depth == 2 {
                    pending = Some(String::new());
                }
            }
            Event::Empty(e) => {
                if depth + 1 <= MAX_XML_DEPTH {
                    push_xml_attrs(&e, &mut out);
                }
            }
            Event::End(_) => {
                if depth == 2 {
                    if let Some(text) = pending.take() {
                        let s = text.trim().to_string();
                        if !s.is_empty() {
                            out.push(("/*".to_string(), s));
                        }
                    }
                }
                depth = depth.saturating_sub(1);
            }
            Event::Text(t) => {
                if depth == 2 {
                    if let Some(buf) = pending.as_mut() {
                        let content = t.xml10_content();
                        let s = content.trim().to_string();
                        if !s.is_empty() {
                            buf.push_str(&s);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn push_xml_attrs(e: &quick_xml::events::BytesStart, out: &mut Vec<(String, String)>) {
    for attr in e.attributes().flatten() {
        if let Ok(v) = attr.unescape_value() {
            let s = v.trim().to_string();
            if !s.is_empty() {
                out.push(("//@*".to_string(), s));
            }
        }
    }
}

/// Load a `@pmFromFile` phrase list. The path resolves relative to the
/// directory of the `.conf` file that references it.
fn load_phrase_file(name: &str, base_dir: Option<&Path>) -> Result<Vec<String>, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("@pmFromFile missing file name".to_string());
    }
    let rel = Path::new(trimmed);
    let mut candidates: Vec<PathBuf> = Vec::new();
    if rel.is_absolute() {
        candidates.push(rel.to_path_buf());
    } else {
        if let Some(dir) = base_dir {
            candidates.push(dir.join(rel));
        }
        candidates.push(rel.to_path_buf());
    }
    for c in &candidates {
        if let Ok(text) = fs::read_to_string(c) {
            let phrases: Vec<String> = text
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(|l| l.to_lowercase())
                .collect();
            if phrases.is_empty() {
                return Err(format!("{}: phrase list is empty", c.display()));
            }
            return Ok(phrases);
        }
    }
    Err(format!("cannot read phrase file {}", trimmed))
}

fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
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

fn parse_cidr_list(arg: &str) -> Result<Vec<(IpAddr, u8)>, String> {
    let mut out = Vec::new();
    for part in arg.split(',') {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        match parse_cidr(item) {
            Some(c) => out.push(c),
            None => return Err(format!("invalid CIDR {:?}", item)),
        }
    }
    if out.is_empty() {
        return Err("@ipMatch: no networks".to_string());
    }
    Ok(out)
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

fn parse_byte_ranges(arg: &str) -> Result<Vec<(u8, u8)>, String> {
    let mut out = Vec::new();
    for part in arg.split(',') {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        let (lo, hi) = match item.split_once('-') {
            Some((a, b)) => {
                let lo: u8 = a
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid byte range {:?}", item))?;
                let hi: u8 = b
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid byte range {:?}", item))?;
                (lo, hi)
            }
            None => {
                let v: u8 = item.parse().map_err(|_| format!("invalid byte {:?}", item))?;
                (v, v)
            }
        };
        if lo > hi {
            return Err(format!("invalid byte range {:?}", item));
        }
        out.push((lo, hi));
    }
    if out.is_empty() {
        return Err("@validateByteRange: no ranges".to_string());
    }
    Ok(out)
}

/// True when `val`, after resolving `%XX` escapes, is not valid UTF-8.
/// Raw non-ASCII characters are already UTF-8 because `val` is a Rust `String`.
fn utf8_encoding_invalid(val: &str) -> bool {
    let b = val.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(hi), Some(lo)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    std::str::from_utf8(&out).is_err()
}

fn valid_url_encoding(val: &str) -> bool {
    let b = val.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() {
                return false;
            }
            if hex_val(b[i + 1]).is_none() || hex_val(b[i + 2]).is_none() {
                return false;
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    true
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

/// Windows-flavoured path normalization: backslashes become slashes, the drive
/// letter is dropped and dot segments are resolved.
fn normalize_path_win(input: &str) -> String {
    let mut s = input.replace('\\', "/");
    if s.len() >= 2 && s.as_bytes()[1] == b':' && s.as_bytes()[0].is_ascii_alphabetic() {
        s = s[2..].to_string();
    }
    normalize_path(&s)
}

fn remove_whitespace(input: &str) -> String {
    input.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Replaces every `/* ... */` block with `repl`.
fn replace_comments(input: &str, repl: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let mut j = i + 2;
            while j + 1 < bytes.len() && !(bytes[j] == b'*' && bytes[j + 1] == b'/') {
                j += 1;
            }
            out.push_str(repl);
            if j + 1 < bytes.len() {
                i = j + 2;
            } else {
                i = bytes.len();
            }
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Strips the comment markers but keeps the comment body.
fn remove_comments_char(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let mut j = i + 2;
            while j + 1 < bytes.len() && !(bytes[j] == b'*' && bytes[j + 1] == b'/') {
                j += 1;
            }
            if j + 1 < bytes.len() {
                out.push_str(&input[i + 2..j]);
                i = j + 2;
            } else {
                out.push_str(&input[i + 2..]);
                i = bytes.len();
            }
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Neutralizes shell metacharacters so command-injection payloads lose their
/// separators while remaining readable to the rule patterns.
fn cmd_line(input: &str) -> String {
    input
        .chars()
        .map(|c| match c {
            '`' | '$' | ';' | '&' | '|' | '<' | '>' | '(' | ')' | '{' | '}' | '[' | ']' | '*'
            | '?' | '!' | '#' | '\\' | '\'' | '"' => ' ',
            other => other,
        })
        .collect()
}

fn hex_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.as_bytes() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Parses an obfuscated IPv4 literal. Returns `(ipv4, is_bare_decimal)` where
/// `is_bare_decimal` is true for single-part decimal forms like `2852039166`.
fn parse_obfuscated_ipv4(s: &str) -> Option<(std::net::Ipv4Addr, bool)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(v6) = s.parse::<std::net::Ipv6Addr>() {
        return v6.to_ipv4_mapped().map(|v4| (v4, false));
    }
    if s.starts_with('[') && s.ends_with(']') {
        if let Ok(v6) = s[1..s.len() - 1].parse::<std::net::Ipv6Addr>() {
            return v6.to_ipv4_mapped().map(|v4| (v4, false));
        }
        return None;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let mut vals: Vec<u64> = Vec::with_capacity(parts.len());
    for p in parts.iter() {
        let v = if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            if hex.is_empty() || hex.len() > 8 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u64::from_str_radix(hex, 16).ok()?
        } else if p.len() > 1 && p.starts_with('0') {
            if p.len() > 12 || !p.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                return None;
            }
            u64::from_str_radix(p, 8).ok()?
        } else {
            if p.len() > 10 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            u64::from_str_radix(p, 10).ok()?
        };
        vals.push(v);
    }
    let n = vals.len();
    let last_max: u64 = match n {
        1 => 0xffff_ffff,
        2 => 0xff_ffff,
        3 => 0xffff,
        _ => 0xff,
    };
    for &v in &vals[..n - 1] {
        if v > 255 {
            return None;
        }
    }
    if vals[n - 1] > last_max {
        return None;
    }
    let mut acc: u32 = 0;
    for (i, &v) in vals[..n - 1].iter().enumerate() {
        acc |= (v as u32) << (8 * (3 - i));
    }
    acc |= vals[n - 1] as u32;
    // Only plain decimal u32 strings (no 0x prefix, no leading zero) are ambiguous
    // with ordinary numbers; hex and dotted forms are always converted.
    let bare_dec = n == 1 && !parts[0].starts_with('0');
    Some((std::net::Ipv4Addr::from(acc), bare_dec))
}

pub fn normalize_ip_literal(s: &str) -> Option<std::net::Ipv4Addr> {
    parse_obfuscated_ipv4(s).map(|(v4, _)| v4)
}

fn is_ip_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b':'
}

/// Rewrites obfuscated IPv4 tokens inside a string into dotted-quad notation.
/// Bare decimal u32 numbers are only converted in URL host context (`//` or `@`
/// before, `/`/`:`/end after) or when the entire string is that number, so
/// numeric IDs are not rewritten by accident.
fn normalize_ips_in_text(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut pos = 0usize;
    while pos < bytes.len() {
        if !is_ip_token_char(bytes[pos]) {
            let ch_start = pos;
            pos += 1;
            while pos < bytes.len() && !bytes[pos].is_ascii() {
                pos += 1;
            }
            out.push_str(&s[ch_start..pos]);
            continue;
        }
        let start = pos;
        while pos < bytes.len() && is_ip_token_char(bytes[pos]) {
            pos += 1;
        }
        let tok = &s[start..pos];
        let (core, port_suffix) = if tok.parse::<std::net::Ipv6Addr>().is_err() {
            if let Some((h, p)) = tok.rsplit_once(':') {
                if !h.is_empty() && !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) {
                    (h, &tok[h.len()..])
                } else {
                    (tok, "")
                }
            } else {
                (tok, "")
            }
        } else {
            (tok, "")
        };
        if core.parse::<std::net::Ipv4Addr>().is_ok() {
            out.push_str(core);
            out.push_str(port_suffix);
            continue;
        }
        if let Some((v4, bare_dec)) = parse_obfuscated_ipv4(core) {
            if bare_dec {
                let before = &s[..start];
                let after = &s[pos..];
                let url_host = (before.ends_with("//") || before.ends_with('@'))
                    && (after.starts_with('/')
                        || after.starts_with(':')
                        || after.starts_with('?')
                        || after.starts_with('#')
                        || after.is_empty());
                let whole = s.trim() == core;
                if !url_host && !whole {
                    out.push_str(core);
                    out.push_str(port_suffix);
                    continue;
                }
            }
            out.push_str(&v4.to_string());
            out.push_str(port_suffix);
        } else {
            out.push_str(core);
            out.push_str(port_suffix);
        }
    }
    out
}

fn sha1_hex(input: &str) -> String {
    use sha1::{Digest, Sha1};
    let mut h = Sha1::new();
    h.update(input.as_bytes());
    let digest = h.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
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
        let (count, rest) = match item.strip_prefix('&') {
            Some(r) => (true, r.trim()),
            None => (false, item),
        };
        let (exclude, rest) = match rest.strip_prefix('!') {
            Some(r) => (true, r.trim()),
            None => (false, rest),
        };
        let (name_part, selector) = match rest.split_once(':') {
            Some((n, s)) => (n.trim(), Some(s.trim().to_string())),
            None => (rest, None),
        };
        let var = match name_part.to_ascii_uppercase().as_str() {
            "ARGS" | "ARGS_POST" => Var::Args,
            "ARGS_GET" => Var::Args,
            "ARGS_NAMES" | "ARGS_GET_NAMES" => Var::ArgsNames,
            "REQUEST_COOKIES" => Var::RequestCookies,
            "REQUEST_COOKIES_NAMES" => Var::RequestCookiesNames,
            "REQUEST_URI" => Var::RequestUri,
            "REQUEST_URI_RAW" => Var::RequestUriRaw,
            "REQUEST_PATH" => Var::RequestPath,
            "REQUEST_FILENAME" => Var::RequestFilename,
            "REQUEST_BASENAME" => Var::RequestBasename,
            "REQUEST_HEADERS" => Var::RequestHeaders,
            "REQUEST_HEADERS_NAMES" => Var::RequestHeadersNames,
            "REQUEST_BODY" => Var::RequestBody,
            "REQUEST_BODY_LENGTH" => Var::RequestBodyLength,
            "REQUEST_METHOD" => Var::RequestMethod,
            "REQUEST_LINE" => Var::RequestLine,
            "REQUEST_PROTOCOL" => Var::RequestProtocol,
            "QUERY_STRING" => Var::QueryString,
            "RESPONSE_HEADERS" => Var::ResponseHeaders,
            "RESPONSE_BODY" => Var::ResponseBody,
            "RESPONSE_STATUS" => Var::ResponseStatus,
            "FILES" => Var::Files,
            "FILES_NAMES" => Var::FilesNames,
            "XML" => Var::Xml,
            "TX" => Var::Tx,
            "REQBODY_PROCESSOR" => Var::ReqBodyProcessor,
            "MATCHED_VAR" => Var::MatchedVar,
            "MATCHED_VARS" => Var::MatchedVars,
            "MATCHED_VAR_NAME" => Var::MatchedVarName,
            "MATCHED_VARS_NAMES" => Var::MatchedVarsNames,
            other => return Err(format!("unsupported variable {}", other)),
        };
        if let Some(sel) = &selector {
            if !var.selectable() {
                return Err(format!("selector not supported for {}", name_part));
            }
            if sel.is_empty() {
                return Err("empty variable selector".to_string());
            }
        }
        // `TX:/^prefix_/` selects TX variables by name pattern. ModSecurity
        // allows the same syntax for any selectable variable, and the CRS
        // uses it to exclude cookies (`!REQUEST_COOKIES:/^_ga(?:_\w+)?$/`).
        let mut selector_re = None;
        if let Some(sel) = &selector {
            if sel.len() >= 2 && sel.starts_with('/') && sel.ends_with('/') {
                if let Ok(re) = Regex::new(&sel[1..sel.len() - 1]) {
                    selector_re = Some(re);
                }
            }
        }
        out.push(VarSpec {
            var,
            selector,
            selector_re,
            exclude,
            count,
        });
    }
    if out.is_empty() {
        return Err("empty variable list".to_string());
    }
    Ok(out)
}

fn parse_operator(
    tokens: &[String],
    idx: usize,
    base_dir: Option<&Path>,
) -> Result<(Operator, bool, usize), String> {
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
        "@rx"
            | "@contains"
            | "@eq"
            | "@within"
            | "@beginswith"
            | "@endswith"
            | "@pm"
            | "@pmfromfile"
            | "@streq"
            | "@lt"
            | "@le"
            | "@gt"
            | "@ge"
            | "@ipmatch"
            | "@validatebyterange"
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
        "@pmfromfile" => {
            let phrases = load_phrase_file(&arg, base_dir)?;
            Operator::Pm(phrases)
        }
        "@streq" => Operator::StrEq(arg),
        "@lt" | "@le" | "@gt" | "@ge" => {
            let op = match opcode_l.as_str() {
                "@lt" => NumOp::Lt,
                "@le" => NumOp::Le,
                "@gt" => NumOp::Gt,
                _ => NumOp::Ge,
            };
            Operator::Numeric(op, arg)
        }
        "@ipmatch" => Operator::IpMatch(parse_cidr_list(&arg)?),
        "@validatebyterange" => Operator::ByteRange(parse_byte_ranges(&arg)?),
        "@validateutf8encoding" | "@validateutf" => Operator::ValidateUtf8,
        "@validateurlencoding" => Operator::ValidateUrlEncoding,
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
    nolog: bool,
    remove_ids: Vec<u32>,
    /// `capture`: store the operator's capture groups in TX:0..TX:9.
    capture: bool,
    /// `tag:'anomaly-evaluation'`: the rule only reports the score, it does
    /// not contribute to it.
    anomaly_eval: bool,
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
        nolog: false,
        remove_ids: Vec::new(),
        capture: false,
        anomaly_eval: false,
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
                    // The CRS anomaly score is the rule's contribution to the
                    // transaction score.
                    if let Some(delta) = anomaly_score_delta(&sv) {
                        out.score_override = Some(out.score_override.unwrap_or(0) + delta);
                    }
                    out.setvars.push(sv);
                }
            }
            "t" => {
                if val.eq_ignore_ascii_case("none") {
                    // ModSecurity's "no transform" marker.
                } else {
                    let tr = transform_from_str(&val)
                        .ok_or_else(|| format!("unsupported transform {:?}", val))?;
                    out.transforms.push(tr);
                }
            }
            "chain" => out.chain = true,
            "capture" => out.capture = true,
            "nolog" => out.nolog = true,
            "log" => out.nolog = false,
            "ctl" => {
                if let Some(rest) = val.strip_prefix("ruleRemoveById=") {
                    if let Ok(id) = rest.trim().parse::<u32>() {
                        out.remove_ids.push(id);
                    }
                }
            }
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
                if val.trim().eq_ignore_ascii_case("anomaly-evaluation") {
                    out.anomaly_eval = true;
                }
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

/// The score a rule contributes to a transaction.
///
/// The Core Rule Set scores through the anomaly score variables, so a rule
/// that declares one carries that delta. Rules that only report the score
/// (`tag:'anomaly-evaluation'`) never contribute to it.
fn rule_score(severity: Severity, delta: i32, anomaly_eval: bool) -> i32 {
    if anomaly_eval {
        return 0;
    }
    if delta > 0 {
        delta
    } else {
        severity_score(severity)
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
    } else if key.eq_ignore_ascii_case("normalizePathWin") {
        Some(Transform::NormalizePathWin)
    } else if key.eq_ignore_ascii_case("removeWhitespace") {
        Some(Transform::RemoveWhitespace)
    } else if key.eq_ignore_ascii_case("replaceComments") {
        Some(Transform::ReplaceComments)
    } else if key.eq_ignore_ascii_case("removeComments") {
        Some(Transform::RemoveComments)
    } else if key.eq_ignore_ascii_case("removeCommentsChar") {
        Some(Transform::RemoveCommentsChar)
    } else if key.eq_ignore_ascii_case("cmdLine") {
        Some(Transform::CmdLine)
    } else if key.eq_ignore_ascii_case("length") {
        Some(Transform::Length)
    } else if key.eq_ignore_ascii_case("hexEncode") {
        Some(Transform::HexEncode)
    } else if key.eq_ignore_ascii_case("sha1") {
        Some(Transform::Sha1)
    } else if key.eq_ignore_ascii_case("normalizeIp") {
        Some(Transform::NormalizeIp)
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
        if let Some(inner) = rest.strip_prefix("%{").and_then(|s| s.strip_suffix('}')) {
            let key = inner.trim().to_ascii_lowercase();
            let delta = match key.as_str() {
                "tx.critical_anomaly_score" => 5,
                "tx.error_anomaly_score" => 4,
                "tx.warning_anomaly_score" => 3,
                "tx.notice_anomaly_score" => 2,
                "tx.info_anomaly_score" => 1,
                _ => match key.strip_prefix("tx.") {
                    Some(ref_name) => {
                        return Some(SetVar::AddRef {
                            name,
                            ref_name: ref_name.to_string(),
                            sign,
                        });
                    }
                    None => return None,
                },
            };
            return Some(SetVar::Add { name, delta: sign * delta });
        }
        let delta = rest.parse::<i64>().ok()?;
        return Some(SetVar::Add { name, delta: sign * delta });
    }
    Some(SetVar::Set { name, value: rhs.to_string() })
}

/// The CRS anomaly score contribution of a `setvar` clause, if any.
///
/// The Core Rule Set scores a request through `tx.inbound_anomaly_score_plN`
/// (and the outbound counterpart); that delta is the rule's contribution to
/// the transaction score.
fn anomaly_score_delta(sv: &SetVar) -> Option<i32> {
    let (name, delta) = match sv {
        SetVar::Add { name, delta } => (name, *delta),
        SetVar::AddRef { name, .. } => (name, 0),
        SetVar::Set { .. } => return None,
    };
    let n = name.to_ascii_lowercase();
    if n.starts_with("inbound_anomaly_score_pl") || n.starts_with("outbound_anomaly_score_pl") {
        Some(delta as i32)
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

fn parse_secrule(
    line: &str,
    paranoia_level: u8,
    base_dir: Option<&Path>,
) -> Result<(RuleCond, ParsedActions), String> {
    let tokens = split_tokens(line);
    if tokens.len() < 3 {
        return Err("SecRule requires VARIABLES and OPERATOR".to_string());
    }
    let vars = parse_vars(&unquote(&tokens[1]))?;
    let (op, negated, next) = parse_operator(&tokens, 2, base_dir)?;
    let actions_raw = if next < tokens.len() {
        tokens[next..].join(" ")
    } else {
        String::new()
    };
    let mut actions = parse_actions(&actions_raw, paranoia_level)?;
    let count = vars.iter().all(|v| v.count);
    let cond = RuleCond {
        vars,
        op,
        negated,
        transforms: std::mem::take(&mut actions.transforms),
        match_raw_lower: false,
        count,
        capture: actions.capture,
        setvars: std::mem::take(&mut actions.setvars),
    };
    Ok((cond, actions))
}

fn parse_into(
    text: &str,
    label: &str,
    base_dir: Option<&Path>,
    paranoia_level: u8,
    stats: &mut LoadStats,
    rules: &mut Vec<Rule>,
    updates: &mut Vec<TargetUpdate>,
) {
    let mut pending: Option<Rule> = None;
    let mut pending_delta: i32 = 0;
    let mut pending_eval = false;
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
        if directive.eq_ignore_ascii_case("SecAction") {
            let tokens = split_tokens(&line);
            if tokens.len() < 2 {
                eprintln!("phylax: {}:{}: skipping SecAction: no actions", label, lineno);
                stats.skipped += 1;
                continue;
            }
            let raw = tokens[1..].join(" ");
            match parse_actions(&raw, paranoia_level) {
                Ok(actions) => {
                    if actions.skip_pl {
                        stats.skipped += 1;
                        continue;
                    }
                    let id = actions.id.unwrap_or(0);
                    let severity = actions.severity.unwrap_or(Severity::Info);
                    let score = actions
                        .score_override
                        .unwrap_or_else(|| severity_score(severity));
                    let msg = actions
                        .msg
                        .filter(|m| !m.is_empty())
                        .unwrap_or_else(|| format!("SecAction {}", id));
                    rules.push(Rule {
                        id,
                        msg,
                        severity,
                        score,
                        phase: actions.phase,
                        conds: Vec::new(),
                        setvars: actions.setvars,
                        nolog: true,
                        always: true,
                        init: actions.phase == 1,
                        remove_ids: actions.remove_ids,
                    });
                    stats.actions += 1;
                }
                Err(reason) => {
                    eprintln!("phylax: {}:{}: skipping SecAction: {}", label, lineno, reason);
                    stats.skipped += 1;
                }
            }
            continue;
        }
        if !directive.eq_ignore_ascii_case("SecRule") {
            // ponytail: SecMarker, SecRuleEngine, SecDefaultAction,
            // SecComponentSignature, SecRuleRemoveById and unknown directives
            // are no-ops. skipAfter is a no-op as well: paranoia-level gating
            // is applied at load time, which makes the marker jumps redundant.
            continue;
        }
        match parse_secrule(&line, paranoia_level, base_dir) {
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
                        pending_delta = 0;
                        pending_eval = false;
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
                    pending_delta += actions.score_override.unwrap_or(0);
                    if !actions.chain {
                        if let Some(mut done) = pending.take() {
                            done.score = rule_score(done.severity, pending_delta, pending_eval);
                            done.init = done.phase == 1 && done.conds.iter().all(|c| c.count);
                            rules.push(done);
                        }
                        pending_delta = 0;
                        pending_eval = false;
                    }
                } else {
                    let id = actions.id.unwrap_or(0);
                    let severity = actions.severity.unwrap_or(Severity::Medium);
                    let delta = actions.score_override.unwrap_or(0);
                    let anomaly_eval = actions.anomaly_eval;
                    let score = rule_score(severity, delta, anomaly_eval);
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
                        setvars: Vec::new(),
                        nolog: actions.nolog,
                        always: false,
                        init: false,
                        remove_ids: actions.remove_ids,
                    };
                    if actions.chain {
                        pending = Some(rule);
                        pending_delta = delta;
                        pending_eval = anomaly_eval;
                    } else {
                        let mut rule = rule;
                        rule.init = rule.phase == 1 && rule.conds.iter().all(|c| c.count);
                        rules.push(rule);
                    }
                }
            }
            Err(reason) => {
                eprintln!("phylax: {}:{}: skipping rule: {}", label, lineno, reason);
                stats.skipped += 1;
                pending = None;
                pending_delta = 0;
                pending_eval = false;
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
        parse_into(text, "<test>", None, pl, &mut stats, &mut rules, &mut updates);
        apply_target_updates(&mut rules, &updates);
        rules.sort_by_key(|r| r.phase);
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
        // The SecAction is loaded as a nolog bookkeeping rule alongside the
        // SecRule, so two Rule entries exist and `loaded` counts both.
        assert_eq!(rs.len(), 2);
        assert_eq!(stats.loaded, 2);
        assert_eq!(stats.actions, 1);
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
SecRule REMOTE_ADDR "@contains x" "id:1052,msg:'unsupported var'"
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

    #[test]
    fn capture_stores_groups_in_tx() {
        let conf = r#"
SecRule QUERY_STRING "@rx (\w+)=(\w+)" "id:1300,msg:'captured',capture"
SecRule TX:2 "@eq secret" "id:1301,msg:'capture used'"
SecRule TX:0 "@eq a=secret" "id:1302,msg:'whole match'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 3, "skipped={}", stats.skipped);
        let m = rs.inspect(&get("/?a=secret", "a=secret"));
        assert!(m.iter().any(|x| x.rule_id == 1301));
        assert!(m.iter().any(|x| x.rule_id == 1302));
    }

    #[test]
    fn matched_vars_chain_narrows_the_match() {
        let conf = r#"
SecRule ARGS "@contains foo" "id:1310,msg:'first link',chain"
SecRule MATCHED_VARS "@contains bar" "t:none,setvar:'tx.narrowed=1'"
SecRule TX:narrowed "@eq 1" "id:1311,msg:'matched vars'"
SecRule ARGS "@contains foo" "id:1312,msg:'second link',chain"
SecRule MATCHED_VARS "@contains nomatch" "t:none,setvar:'tx.narrowed=2'"
"#;
        let (rs, stats) = load_text(conf, 1);
        // Three rule entries: the 1310 chain, standalone 1311 and the 1312 chain.
        assert_eq!(rs.len(), 3, "skipped={}", stats.skipped);
        let m = rs.inspect(&get("/?x=foobar", "x=foobar"));
        assert!(m.iter().any(|x| x.rule_id == 1311));
        // The second chain does not narrow down, so it never fires.
        let m = rs.inspect(&get("/?x=foobar", "x=foobar"));
        assert!(!m.iter().any(|x| x.rule_id == 1312));
    }

    #[test]
    fn tx_regex_selector_matches_variable_names() {
        let conf = r#"
SecRule ARGS "@rx (seed)" "id:1320,msg:'seed',capture,setvar:'tx.rest_1=%{tx.1}'"
SecRule TX:/^rest_/ "@eq seed" "id:1321,msg:'tx selector'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 2, "skipped={}", stats.skipped);
        let m = rs.inspect(&get("/?a=seed", "a=seed"));
        assert!(m.iter().any(|x| x.rule_id == 1321));
    }

    #[test]
    fn crs_anomaly_score_drives_the_rule_score() {
        let conf = r#"
SecRule ARGS "@contains hit" "id:1330,msg:'scored',severity:'NOTICE',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"
SecRule ARGS "@contains hit" "id:1331,msg:'evaluation',severity:'CRITICAL',tag:'anomaly-evaluation'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 2, "skipped={}", stats.skipped);
        let m = rs.inspect(&get("/?q=hit", "q=hit"));
        let by = |id: u32| m.iter().find(|x| x.rule_id == id).unwrap();
        assert_eq!(by(1330).score, 5);
        assert_eq!(by(1331).score, 0);
    }

    #[test]
    fn chain_link_setvar_scores_the_rule() {
        let conf = r#"
SecRule ARGS "@contains shell" "id:1340,msg:'rce',severity:'NOTICE',chain"
SecRule MATCHED_VARS "@contains cmd" "t:none,setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 1, "skipped={}", stats.skipped);
        let m = rs.inspect(&get("/?x=shellcmd", "x=shellcmd"));
        let hit = m.iter().find(|x| x.rule_id == 1340).unwrap();
        assert_eq!(hit.score, 5);
    }

    #[test]
    fn outbound_rules_see_the_phase_one_initialization() {
        let conf = r#"
SecAction "id:900001,phase:1,pass,nolog,setvar:'tx.leak_threshold=4'"
SecRule TX:LEAK_THRESHOLD "@ge 4" "id:900100,phase:4,msg:'threshold reached',severity:'CRITICAL'"
"#;
        let (rs, stats) = load_text(conf, 1);
        assert_eq!(rs.len(), 2, "skipped={}", stats.skipped);
        let resp = HttpResponse {
            version: "HTTP/1.1".to_string(),
            status: 200,
            reason: "OK".to_string(),
            headers: Vec::new(),
            body: b"hello".to_vec(),
            body_truncated: false,
        };
        let hits = rs.inspect_outbound(&get("/", ""), &resp);
        assert_eq!(hits.len(), 1, "hits={:?}", hits);
        assert_eq!(hits[0].rule_id, 900100);
    }

    #[test]
    fn normalize_ip_handles_obfuscated_literals() {
        assert_eq!(normalize_ip_literal("2852039166").map(|v| v.to_string()), Some("169.254.169.254".to_string()));
        assert_eq!(normalize_ip_literal("0xa9fea9fe").map(|v| v.to_string()), Some("169.254.169.254".to_string()));
        assert_eq!(normalize_ip_literal("0xa9.0xfe.0xa9.0xfe").map(|v| v.to_string()), Some("169.254.169.254".to_string()));
        assert_eq!(normalize_ip_literal("0251.0376.0251.0376").map(|v| v.to_string()), Some("169.254.169.254".to_string()));
        assert_eq!(normalize_ip_literal("0xa9.254.0251.254").map(|v| v.to_string()), Some("169.254.169.254".to_string()));
        assert_eq!(normalize_ip_literal("::ffff:a9fe:a9fe").map(|v| v.to_string()), Some("169.254.169.254".to_string()));
        assert_eq!(normalize_ip_literal("::ffff:169.254.169.254").map(|v| v.to_string()), Some("169.254.169.254".to_string()));
        assert_eq!(normalize_ip_literal("2130706433").map(|v| v.to_string()), Some("127.0.0.1".to_string()));
        // Invalid / non-IP tokens stay untouched.
        for bad in ["0x", "0x110000000", "256.1.1.1", "1.2.3.256", "0800", "not-an-ip", "-1", ""] {
            assert!(normalize_ip_literal(bad).is_none(), "unexpected IP for {:?}", bad);
        }

        let t = transform_from_str("normalizeIp").unwrap();
        assert_eq!(t.apply("http://0xa9fea9fe/latest/meta-data"), "http://169.254.169.254/latest/meta-data");
        assert_eq!(t.apply("http://2852039166/latest"), "http://169.254.169.254/latest");
        assert_eq!(t.apply("http://[::ffff:a9fe:a9fe]/"), "http://[169.254.169.254]/");
        // Bare numeric query parameter is NOT rewritten (no false positive on order IDs).
        assert_eq!(t.apply("order_id=2852039166&port=080"), "order_id=2852039166&port=080");
    }

    #[test]
    fn ip_match_matches_obfuscated_literals() {
        let nets = vec![("169.254.0.0".parse::<IpAddr>().unwrap(), 16u8)];
        let op = Operator::IpMatch(nets);
        assert!(op.matches("0xa9fea9fe", &HashMap::new()));
        assert!(op.matches(" 2852039166 ", &HashMap::new()));
        assert!(op.matches("::ffff:a9fe:a9fe", &HashMap::new()));
        assert!(!op.matches("0x08080808", &HashMap::new()));
        assert!(!op.matches("plain-text", &HashMap::new()));
    }
}
