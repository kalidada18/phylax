use crate::config::SigmaConfig;
use crate::event::Severity;
use crate::http::HttpRequest;
use crate::packet::FlowKey;
use regex::{Regex, RegexBuilder};
use serde_yaml::{Mapping, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigmaMatch {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub description: String,
    pub mitre_technique: Option<String>,
}

pub struct SigmaEngine {
    rules: Vec<CompiledRule>,
    correlations: Vec<CorrelationRule>,
    rate_limit_per_min: u32,
    max_state_entries: usize,
    total_state_entries: usize,
    suppressed: u64,
}

impl SigmaEngine {
    pub fn empty() -> Self {
        SigmaEngine {
            rules: Vec::new(),
            correlations: Vec::new(),
            rate_limit_per_min: 0,
            max_state_entries: 20_000,
            total_state_entries: 0,
            suppressed: 0,
        }
    }

    /// Load .yml/.yaml Sigma rules recursively from cfg.rules_dir (or a single file path).
    /// Missing/unreadable rules_dir => Err(String). Empty dir => Ok(empty engine).
    /// Per-file/per-rule parse or regex errors => eprintln! warning, skip that rule (never fatal).
    pub fn from_config(cfg: &SigmaConfig) -> Result<Self, String> {
        let dir = cfg.rules_dir.trim();
        let max_state_entries = cfg.max_state_entries.max(1);
        if dir.is_empty() {
            return Ok(SigmaEngine {
                rules: Vec::new(),
                correlations: Vec::new(),
                rate_limit_per_min: cfg.per_rule_rate_limit_per_min,
                max_state_entries,
                total_state_entries: 0,
                suppressed: 0,
            });
        }
        let path = Path::new(dir);
        let meta = fs::metadata(path)
            .map_err(|e| format!("sigma rules_dir '{}': {}", dir, e))?;
        let mut files: Vec<PathBuf> = Vec::new();
        if meta.is_file() {
            files.push(path.to_path_buf());
        } else if meta.is_dir() {
            if let Err(e) = fs::read_dir(path) {
                return Err(format!("sigma rules_dir '{}': {}", dir, e));
            }
            let mut stack = vec![path.to_path_buf()];
            while let Some(d) = stack.pop() {
                let rd = match fs::read_dir(&d) {
                    Ok(rd) => rd,
                    Err(e) => {
                        eprintln!("sigma: warning: cannot read dir {}: {}", d.display(), e);
                        continue;
                    }
                };
                let mut entries: Vec<PathBuf> = Vec::new();
                for ent in rd {
                    match ent {
                        Ok(ent) => entries.push(ent.path()),
                        Err(e) => {
                            eprintln!("sigma: warning: dir entry error in {}: {}", d.display(), e)
                        }
                    }
                }
                entries.sort();
                for p in entries {
                    let md = match fs::metadata(&p) {
                        Ok(m) => m,
                        Err(e) => {
                            eprintln!("sigma: warning: cannot stat {}: {}", p.display(), e);
                            continue;
                        }
                    };
                    if md.is_dir() {
                        stack.push(p);
                    } else if md.is_file() && is_yaml(&p) {
                        files.push(p);
                    }
                }
            }
        } else {
            return Err(format!(
                "sigma rules_dir '{}' is not a file or directory",
                dir
            ));
        }
        files.sort();
        let mut rules = Vec::new();
        let mut pending = Vec::new();
        for f in &files {
            load_file(f, &mut rules, &mut pending);
        }
        let mut correlations = Vec::new();
        for (path, p) in pending {
            let mut indices = Vec::new();
            let mut ok = true;
            for r in &p.refs {
                match rules
                    .iter()
                    .position(|rule| rule.meta.rule_id == *r || rule.meta.title == *r)
                {
                    Some(i) => indices.push(i),
                    None => {
                        eprintln!(
                            "sigma: warning: skipping correlation rule '{}' in {}: referenced rule '{}' not found",
                            p.meta.rule_id, path, r
                        );
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                continue;
            }
            correlations.push(CorrelationRule {
                meta: p.meta,
                rule_indices: indices,
                group_by: p.group_by,
                timespan: p.timespan,
                cond: p.cond,
                threshold: p.threshold,
                kind: p.kind,
                groups: HashMap::new(),
                window_start: Instant::now(),
                window_count: 0,
            });
        }
        Ok(SigmaEngine {
            rules,
            correlations,
            rate_limit_per_min: cfg.per_rule_rate_limit_per_min,
            max_state_entries,
            total_state_entries: 0,
            suppressed: 0,
        })
    }

    /// Evaluate loaded rules against one HTTP request. Applies per-rule sliding-window
    /// rate limit (per_rule_rate_limit_per_min matches/minute; if 0 => unlimited;
    /// suppressed matches increment suppressed_count). At most one SigmaMatch per rule.
    pub fn inspect(&mut self, req: &HttpRequest, key: &FlowKey) -> Vec<SigmaMatch> {
        let fields = build_event_map(req, key);
        self.inspect_fields(&fields)
    }

    /// Evaluate all loaded rules against an event field map (lowercase keys, string values).
    /// Same rate limiting and dedupe semantics as `inspect`.
    pub fn inspect_fields(&mut self, fields: &HashMap<String, String>) -> Vec<SigmaMatch> {
        if self.rules.is_empty() && self.correlations.is_empty() {
            return Vec::new();
        }
        let now = Instant::now();
        let limit = self.rate_limit_per_min;
        let mut out = Vec::new();
        let mut suppressed_add = 0u64;
        let mut matched: HashSet<usize> = HashSet::new();
        for (i, rule) in self.rules.iter_mut().enumerate() {
            let results: Vec<bool> = rule.selections.iter().map(|s| s.matches(fields)).collect();
            if !eval_cond(&rule.condition, &rule.names, &results) {
                continue;
            }
            matched.insert(i);
            if limit > 0 {
                if now.duration_since(rule.window_start) >= Duration::from_secs(60) {
                    rule.window_start = now;
                    rule.window_count = 0;
                }
                if rule.window_count >= limit {
                    suppressed_add += 1;
                    continue;
                }
                rule.window_count += 1;
            }
            out.push(rule.meta.clone());
        }
        let max = self.max_state_entries;
        let mut total = self.total_state_entries;
        for corr in self.correlations.iter_mut() {
            if !corr.rule_indices.iter().any(|i| matched.contains(i)) {
                continue;
            }
            let kind = corr.kind;
            let timespan = corr.timespan;
            let (key, tuple) = match kind {
                CorrKind::EventCount => {
                    let mut key = String::new();
                    let mut missing = false;
                    for (n, f) in corr.group_by.iter().enumerate() {
                        match fields.get(f) {
                            Some(v) => {
                                if n > 0 {
                                    key.push('\x1f');
                                }
                                key.push_str(v);
                            }
                            None => {
                                missing = true;
                                break;
                            }
                        }
                    }
                    if missing {
                        continue;
                    }
                    (key, Vec::new())
                }
                CorrKind::ValueCount => {
                    // ponytail: Sigma value_count semantics approximated as distinct group-by tuples over a global sliding window.
                    let mut t = Vec::with_capacity(corr.group_by.len());
                    let mut missing = false;
                    for f in &corr.group_by {
                        match fields.get(f) {
                            Some(v) => t.push(v.clone()),
                            None => {
                                missing = true;
                                break;
                            }
                        }
                    }
                    if missing {
                        continue;
                    }
                    (String::new(), t)
                }
            };
            if !corr.groups.contains_key(&key) {
                while total >= max && !corr.groups.is_empty() {
                    // ponytail: O(n) scan for oldest last_seen; use a heap if group counts get large.
                    let oldest = corr
                        .groups
                        .iter()
                        .min_by_key(|(_, s)| s.last_seen)
                        .map(|(k, _)| k.clone());
                    if let Some(k) = oldest {
                        if corr.groups.remove(&k).is_some() {
                            total -= 1;
                        }
                    } else {
                        break;
                    }
                }
                corr.groups.insert(
                    key.clone(),
                    CorrGroupState {
                        events: VecDeque::new(),
                        distinct: HashMap::new(),
                        last_seen: now,
                    },
                );
                total += 1;
            }
            let fired = {
                let st = match corr.groups.get_mut(&key) {
                    Some(s) => s,
                    None => continue,
                };
                st.last_seen = now;
                let count: u64 = match kind {
                    CorrKind::EventCount => {
                        st.events.push_back(now);
                        while let Some(&front) = st.events.front() {
                            if now.duration_since(front) > timespan {
                                st.events.pop_front();
                            } else {
                                break;
                            }
                        }
                        st.events.len() as u64
                    }
                    CorrKind::ValueCount => {
                        st.distinct.insert(tuple, now);
                        st.distinct
                            .retain(|_, t| now.duration_since(*t) <= timespan);
                        st.distinct.len() as u64
                    }
                };
                match corr.cond {
                    CorrCond::Gte => count >= corr.threshold,
                    CorrCond::Gt => count > corr.threshold,
                    CorrCond::Lte => count <= corr.threshold,
                    CorrCond::Lt => count < corr.threshold,
                    CorrCond::Eq => count == corr.threshold,
                }
            };
            if !fired {
                continue;
            }
            // Reset the group window so the next alert needs a fresh batch of events.
            if corr.groups.remove(&key).is_some() {
                total -= 1;
            }
            if limit > 0 {
                if now.duration_since(corr.window_start) >= Duration::from_secs(60) {
                    corr.window_start = now;
                    corr.window_count = 0;
                }
                if corr.window_count >= limit {
                    suppressed_add += 1;
                    continue;
                }
                corr.window_count += 1;
            }
            out.push(corr.meta.clone());
        }
        self.total_state_entries = total;
        self.suppressed += suppressed_add;
        out
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len() + self.correlations.len()
    }

    pub fn suppressed_count(&self) -> u64 {
        self.suppressed
    }
}

struct CompiledRule {
    meta: SigmaMatch,
    names: Vec<String>,
    selections: Vec<Selection>,
    condition: Cond,
    window_start: Instant,
    window_count: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CorrKind {
    EventCount,
    ValueCount,
}

#[derive(Clone, Copy)]
enum CorrCond {
    Gte,
    Gt,
    Lte,
    Lt,
    Eq,
}

struct CorrGroupState {
    events: VecDeque<Instant>,
    distinct: HashMap<Vec<String>, Instant>,
    last_seen: Instant,
}

struct CorrelationRule {
    meta: SigmaMatch,
    rule_indices: Vec<usize>,
    group_by: Vec<String>,
    timespan: Duration,
    cond: CorrCond,
    threshold: u64,
    kind: CorrKind,
    groups: HashMap<String, CorrGroupState>,
    window_start: Instant,
    window_count: u32,
}

struct PendingCorrelation {
    meta: SigmaMatch,
    refs: Vec<String>,
    group_by: Vec<String>,
    timespan: Duration,
    cond: CorrCond,
    threshold: u64,
    kind: CorrKind,
}

struct Selection {
    // OR across maps, AND across checks within a map
    maps: Vec<Vec<FieldCheck>>,
}

enum Cmp {
    Eq,
    Contains,
    StartsWith,
    EndsWith,
    Re(Vec<Regex>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CmpKind {
    Eq,
    Contains,
    StartsWith,
    EndsWith,
    Re,
}

struct FieldCheck {
    field: String,
    cmp: Cmp,
    all: bool,
    values: Vec<String>,
    never: bool,
}

impl FieldCheck {
    fn matches(&self, ev: &str) -> bool {
        if self.never {
            return false;
        }
        match &self.cmp {
            Cmp::Re(res) => {
                if res.is_empty() {
                    return false;
                }
                if self.all {
                    res.iter().all(|r| r.is_match(ev))
                } else {
                    res.iter().any(|r| r.is_match(ev))
                }
            }
            cmp => {
                if self.values.is_empty() {
                    return false;
                }
                let ev_l = ev.to_lowercase();
                let f = |v: &String| match cmp {
                    Cmp::Eq => ev_l.as_str() == v.as_str(),
                    Cmp::Contains => ev_l.contains(v.as_str()),
                    Cmp::StartsWith => ev_l.starts_with(v.as_str()),
                    Cmp::EndsWith => ev_l.ends_with(v.as_str()),
                    Cmp::Re(_) => false,
                };
                if self.all {
                    self.values.iter().all(f)
                } else {
                    self.values.iter().any(f)
                }
            }
        }
    }
}

impl Selection {
    fn matches(&self, ev: &HashMap<String, String>) -> bool {
        self.maps.iter().any(|checks| {
            checks.iter().all(|c| match ev.get(&c.field) {
                Some(v) => c.matches(v),
                None => false,
            })
        })
    }
}

enum Cond {
    Ident(String),
    Not(Box<Cond>),
    And(Box<Cond>, Box<Cond>),
    Or(Box<Cond>, Box<Cond>),
    Quant {
        all: bool,
        min: usize,
        pattern: String,
    },
}

fn pattern_matches(pattern: &str, name: &str) -> bool {
    if pattern == "them" {
        true
    } else if let Some(prefix) = pattern.strip_suffix('*') {
        name.starts_with(prefix)
    } else {
        name == pattern
    }
}

fn eval_cond(cond: &Cond, names: &[String], results: &[bool]) -> bool {
    match cond {
        Cond::Ident(n) => names
            .iter()
            .position(|x| x == n)
            .map_or(false, |i| results[i]),
        Cond::Not(c) => !eval_cond(c, names, results),
        Cond::And(a, b) => eval_cond(a, names, results) && eval_cond(b, names, results),
        Cond::Or(a, b) => eval_cond(a, names, results) || eval_cond(b, names, results),
        Cond::Quant { all, min, pattern } => {
            let mut total = 0usize;
            let mut matched = 0usize;
            for (i, n) in names.iter().enumerate() {
                if pattern_matches(pattern, n) {
                    total += 1;
                    if results[i] {
                        matched += 1;
                    }
                }
            }
            if total == 0 {
                false
            } else if *all {
                matched == total
            } else {
                matched >= *min
            }
        }
    }
}

fn validate_cond(cond: &Cond, names: &[String]) -> Result<(), String> {
    match cond {
        Cond::Ident(n) => {
            if names.iter().any(|x| x == n) {
                Ok(())
            } else {
                Err(format!("condition references undefined selection '{}'", n))
            }
        }
        Cond::Not(c) => validate_cond(c, names),
        Cond::And(a, b) | Cond::Or(a, b) => {
            validate_cond(a, names)?;
            validate_cond(b, names)
        }
        Cond::Quant { pattern, .. } => {
            if names.iter().any(|x| pattern_matches(pattern, x)) {
                Ok(())
            } else {
                Err(format!(
                    "condition pattern '{}' matches no selection",
                    pattern
                ))
            }
        }
    }
}

fn tokenize_cond(s: &str) -> Vec<String> {
    let mut toks = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        if c == '(' || c == ')' {
            if !cur.is_empty() {
                toks.push(std::mem::take(&mut cur));
            }
            toks.push(c.to_string());
        } else if c.is_whitespace() {
            if !cur.is_empty() {
                toks.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        toks.push(cur);
    }
    toks
}

struct CondParser<'a> {
    toks: &'a [String],
    pos: usize,
}

impl<'a> CondParser<'a> {
    fn peek(&self) -> Option<&'a str> {
        self.toks.get(self.pos).map(|s| s.as_str())
    }

    fn next(&mut self) -> Option<&'a str> {
        let t = self.toks.get(self.pos).map(|s| s.as_str());
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn parse_expr(&mut self) -> Result<Cond, String> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<Cond, String> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(t) if t.eq_ignore_ascii_case("or")) {
            self.next();
            let right = self.parse_and()?;
            left = Cond::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Cond, String> {
        let mut left = self.parse_not()?;
        while matches!(self.peek(), Some(t) if t.eq_ignore_ascii_case("and")) {
            self.next();
            let right = self.parse_not()?;
            left = Cond::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Cond, String> {
        if matches!(self.peek(), Some(t) if t.eq_ignore_ascii_case("not")) {
            self.next();
            let inner = self.parse_not()?;
            Ok(Cond::Not(Box::new(inner)))
        } else {
            self.parse_primary()
        }
    }

    fn parse_primary(&mut self) -> Result<Cond, String> {
        let tok = self
            .next()
            .ok_or_else(|| "unexpected end of condition".to_string())?;
        if tok == "(" {
            let inner = self.parse_or()?;
            match self.next() {
                Some(")") => Ok(inner),
                _ => Err("missing ')'".to_string()),
            }
        } else if tok == ")" {
            Err("unexpected ')'".to_string())
        } else if tok.eq_ignore_ascii_case("and") || tok.eq_ignore_ascii_case("or") {
            Err(format!("unexpected keyword '{}'", tok))
        } else if tok.eq_ignore_ascii_case("all")
            || tok.eq_ignore_ascii_case("any")
            || tok.chars().all(|c| c.is_ascii_digit())
        {
            let of = self
                .next()
                .ok_or_else(|| format!("expected 'of' after '{}'", tok))?;
            if !of.eq_ignore_ascii_case("of") {
                return Err(format!("expected 'of' after '{}', got '{}'", tok, of));
            }
            let pat = self
                .next()
                .ok_or_else(|| "expected selection pattern after 'of'".to_string())?;
            if pat == "(" || pat == ")" {
                return Err("invalid selection pattern".to_string());
            }
            let pattern = pat.to_ascii_lowercase();
            if tok.eq_ignore_ascii_case("all") {
                Ok(Cond::Quant {
                    all: true,
                    min: 0,
                    pattern,
                })
            } else if tok.eq_ignore_ascii_case("any") {
                Ok(Cond::Quant {
                    all: false,
                    min: 1,
                    pattern,
                })
            } else {
                let n: usize = tok
                    .parse()
                    .map_err(|_| format!("invalid quantifier '{}'", tok))?;
                Ok(Cond::Quant {
                    all: false,
                    min: n,
                    pattern,
                })
            }
        } else {
            Ok(Cond::Ident(tok.to_ascii_lowercase()))
        }
    }
}

fn is_yaml(p: &Path) -> bool {
    match p.extension().and_then(|e| e.to_str()) {
        Some(ext) => ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml"),
        None => false,
    }
}

fn map_get<'a>(map: &'a Mapping, key: &str) -> Option<&'a Value> {
    for (k, v) in map.iter() {
        if let Value::String(s) = k {
            if s == key {
                return Some(v);
            }
        }
    }
    None
}

fn scalar_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn set_kind(slot: &mut Option<CmpKind>, kind: CmpKind) -> Result<(), String> {
    match slot {
        Some(existing) if *existing != kind => {
            Err("conflicting match modifiers on one field".to_string())
        }
        _ => {
            *slot = Some(kind);
            Ok(())
        }
    }
}


/// Maps SigmaHQ network/DNS field names onto the canonical keys emitted by
/// Phylax's protocol inspectors.
fn canonical_sigma_field(field: &str) -> &str {
    match field {
        "qname" | "query_name" | "dns.query.name" | "dns.question.name" => "query",
        "qtype" | "querytype" | "dns.question.type" | "record_type" => "query_type",
        "dns.response.code" | "response_code" => "rcode",
        "source_ip" | "source.ip" | "ip_src" | "client_ip" => "src_ip",
        "destination_ip" | "dest_ip" | "destination.ip" | "ip_dst" | "server_ip" => "dst_ip",
        "source_port" | "source.port" | "client_port" => "src_port",
        "destination_port" | "destination.port" | "dest_port" | "server_port" => "dst_port",
        "network.protocol" | "ip_protocol" | "ip_proto" => "protocol",
        _ => field,
    }
}

fn parse_field_check(key: &str, val: &Value) -> Result<FieldCheck, String> {
    let mut parts = key.split('|');
    let raw_field = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let field = canonical_sigma_field(&raw_field).to_string();
    if field.is_empty() {
        return Err(format!("empty field name in '{}'", key));
    }
    let mut all = false;
    let mut cmp_kind: Option<CmpKind> = None;
    for m in parts {
        let ml = m.trim().to_ascii_lowercase();
        match ml.as_str() {
            "all" => all = true,
            "contains" => set_kind(&mut cmp_kind, CmpKind::Contains)?,
            "startswith" => set_kind(&mut cmp_kind, CmpKind::StartsWith)?,
            "endswith" => set_kind(&mut cmp_kind, CmpKind::EndsWith)?,
            "re" => set_kind(&mut cmp_kind, CmpKind::Re)?,
            other => return Err(format!("unknown modifier '{}' in '{}'", other, key)),
        }
    }

    let mut raw: Vec<String> = Vec::new();
    let mut never = false;
    match val {
        Value::Null => never = true,
        Value::Sequence(seq) => {
            for item in seq {
                if matches!(item, Value::Null) {
                    never = true;
                    continue;
                }
                match scalar_to_string(item) {
                    Some(s) => raw.push(s),
                    None => return Err(format!("field '{}': unsupported value type", field)),
                }
            }
        }
        other => match scalar_to_string(other) {
            Some(s) => raw.push(s),
            None => return Err(format!("field '{}': unsupported value type", field)),
        },
    }
    if raw.is_empty() {
        never = true;
    }

    let (cmp, values) = match cmp_kind.unwrap_or(CmpKind::Eq) {
        CmpKind::Re => {
            let mut res = Vec::new();
            for p in &raw {
                let re = RegexBuilder::new(p)
                    .case_insensitive(true)
                    .build()
                    .map_err(|e| format!("field '{}': bad regex '{}': {}", field, p, e))?;
                res.push(re);
            }
            (Cmp::Re(res), Vec::new())
        }
        kind => {
            let c = match kind {
                CmpKind::Eq => Cmp::Eq,
                CmpKind::Contains => Cmp::Contains,
                CmpKind::StartsWith => Cmp::StartsWith,
                CmpKind::EndsWith => Cmp::EndsWith,
                CmpKind::Re => unreachable!(),
            };
            let vals = raw.iter().map(|s| s.to_lowercase()).collect();
            (c, vals)
        }
    };

    Ok(FieldCheck {
        field,
        cmp,
        all,
        values,
        never,
    })
}

fn parse_map_checks(map: &Mapping) -> Result<Vec<FieldCheck>, String> {
    let mut checks = Vec::with_capacity(map.len());
    for (k, v) in map.iter() {
        let key = match k {
            Value::String(s) => s.as_str(),
            _ => return Err("non-string field name in selection".to_string()),
        };
        checks.push(parse_field_check(key, v)?);
    }
    Ok(checks)
}

fn parse_selection(val: &Value) -> Result<Selection, String> {
    match val {
        Value::Mapping(map) => Ok(Selection {
            maps: vec![parse_map_checks(map)?],
        }),
        Value::Sequence(seq) => {
            if seq.is_empty() {
                return Err("empty selection list".to_string());
            }
            let mut maps = Vec::with_capacity(seq.len());
            for item in seq {
                match item {
                    Value::Mapping(m) => maps.push(parse_map_checks(m)?),
                    _ => return Err("selection list item is not a mapping".to_string()),
                }
            }
            Ok(Selection { maps })
        }
        _ => Err("selection must be a mapping or a list of mappings".to_string()),
    }
}

const NON_HTTP_CATEGORIES: &[&str] = &[
    "process_creation",
    "process_access",
    "image_load",
    "registry_set",
    "registry_add",
    "registry_delete",
    "ps_script",
    "ps_module",
    "wmi_event",
    "file_event",
    "file_rename",
    "driver_load",
    "pipe_created",
    "antivirus",
    "windows",
];

fn load_file(
    path: &Path,
    out: &mut Vec<CompiledRule>,
    pending: &mut Vec<(String, PendingCorrelation)>,
) {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("sigma: warning: cannot read {}: {}", path.display(), e);
            return;
        }
    };
    let value: Value = match serde_yaml::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("sigma: warning: cannot parse {}: {}", path.display(), e);
            return;
        }
    };
    let map = match value.as_mapping() {
        Some(m) => m,
        None => {
            eprintln!(
                "sigma: warning: {} is not a YAML mapping, skipping",
                path.display()
            );
            return;
        }
    };
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unnamed");
    if map_get(map, "correlation").is_some() {
        match parse_correlation(map, stem) {
            Ok(p) => pending.push((path.display().to_string(), p)),
            Err(e) => eprintln!(
                "sigma: warning: skipping correlation rule in {}: {}",
                path.display(),
                e
            ),
        }
        return;
    }
    match parse_rule(map, stem) {
        Ok(rule) => out.push(rule),
        Err(e) => eprintln!("sigma: warning: skipping rule in {}: {}", path.display(), e),
    }
}

fn parse_meta(map: &Mapping, file_stem: &str) -> SigmaMatch {
    let title_raw = map_get(map, "title")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let title = if title_raw.trim().is_empty() {
        file_stem.to_string()
    } else {
        title_raw.to_string()
    };

    let id = map_get(map, "id")
        .and_then(scalar_to_string)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| title.clone());

    let description = map_get(map, "description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let level = map_get(map, "level")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let severity = match level.as_str() {
        "informational" | "info" => Severity::Info,
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => Severity::Medium,
    };

    let mut mitre = None;
    if let Some(Value::Sequence(tags)) = map_get(map, "tags") {
        for t in tags {
            if let Some(s) = t.as_str() {
                let lc = s.trim().to_ascii_lowercase();
                if let Some(rest) = lc.strip_prefix("attack.t") {
                    let mut it = rest.split('.');
                    let tech = it.next().unwrap_or("");
                    let sub = it.next();
                    let extra = it.next();
                    let tech_ok =
                        tech.len() == 4 && tech.chars().all(|c| c.is_ascii_digit());
                    let sub_ok = match sub {
                        None => true,
                        Some(sub) => {
                            !sub.is_empty() && sub.chars().all(|c| c.is_ascii_digit())
                        }
                    };
                    if tech_ok && sub_ok && extra.is_none() {
                        mitre = Some(format!("T{}", rest).to_ascii_uppercase());
                        break;
                    }
                }
            }
        }
    }

    SigmaMatch {
        rule_id: id,
        title,
        severity,
        description,
        mitre_technique: mitre,
    }
}

fn parse_timespan(s: &str) -> Option<Duration> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (num, mult) = match s.as_bytes()[s.len() - 1] {
        b's' => (&s[..s.len() - 1], 1u64),
        b'm' => (&s[..s.len() - 1], 60),
        b'h' => (&s[..s.len() - 1], 3600),
        b'd' => (&s[..s.len() - 1], 86400),
        _ => (s, 1),
    };
    let n: u64 = num.trim().parse().ok()?;
    if n == 0 {
        return None;
    }
    n.checked_mul(mult).map(Duration::from_secs)
}

fn parse_correlation(map: &Mapping, file_stem: &str) -> Result<PendingCorrelation, String> {
    let meta = parse_meta(map, file_stem);
    let corr = map_get(map, "correlation")
        .and_then(|v| v.as_mapping())
        .ok_or_else(|| "correlation is not a mapping".to_string())?;
    let kind = match map_get(corr, "type").and_then(|v| v.as_str()).map(|s| s.trim()) {
        Some("event_count") => CorrKind::EventCount,
        Some("value_count") => CorrKind::ValueCount,
        Some(other) => return Err(format!("unknown correlation type '{}'", other)),
        None => return Err("missing correlation.type".to_string()),
    };
    let rules_val = map_get(corr, "rules")
        .and_then(|v| v.as_sequence())
        .ok_or_else(|| "missing correlation.rules list".to_string())?;
    let mut refs = Vec::new();
    for r in rules_val {
        match scalar_to_string(r) {
            Some(s) if !s.trim().is_empty() => refs.push(s.trim().to_string()),
            _ => return Err("invalid correlation.rules entry".to_string()),
        }
    }
    if refs.is_empty() {
        return Err("empty correlation.rules".to_string());
    }
    let mut group_by = Vec::new();
    match map_get(corr, "group-by") {
        None | Some(Value::Null) => {}
        Some(Value::Sequence(seq)) => {
            for g in seq {
                match g.as_str() {
                    Some(s) if !s.trim().is_empty() => {
                        group_by.push(s.trim().to_ascii_lowercase())
                    }
                    _ => return Err("invalid correlation.group-by entry".to_string()),
                }
            }
        }
        Some(_) => return Err("correlation.group-by must be a list".to_string()),
    }
    let ts_str = map_get(corr, "timespan")
        .and_then(scalar_to_string)
        .ok_or_else(|| "missing correlation.timespan".to_string())?;
    let timespan = parse_timespan(&ts_str)
        .ok_or_else(|| format!("invalid correlation.timespan '{}'", ts_str))?;
    let cond_map = map_get(corr, "condition")
        .and_then(|v| v.as_mapping())
        .ok_or_else(|| "missing correlation.condition mapping".to_string())?;
    let mut parsed: Option<(CorrCond, u64)> = None;
    for (k, v) in cond_map.iter() {
        let key = match k {
            Value::String(s) => s.trim(),
            _ => return Err("non-string correlation.condition key".to_string()),
        };
        let op = match key {
            "gte" => CorrCond::Gte,
            "gt" => CorrCond::Gt,
            "lte" => CorrCond::Lte,
            "lt" => CorrCond::Lt,
            "eq" => CorrCond::Eq,
            other => return Err(format!("unknown correlation.condition '{}'", other)),
        };
        let thr_s = scalar_to_string(v)
            .ok_or_else(|| "non-scalar correlation.condition threshold".to_string())?;
        let thr: u64 = thr_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid correlation.condition threshold '{}'", thr_s))?;
        if parsed.is_some() {
            return Err("correlation.condition must have exactly one key".to_string());
        }
        parsed = Some((op, thr));
    }
    let (cond, threshold) = parsed.ok_or_else(|| "empty correlation.condition".to_string())?;
    Ok(PendingCorrelation {
        meta,
        refs,
        group_by,
        timespan,
        cond,
        threshold,
        kind,
    })
}

fn parse_rule(map: &Mapping, file_stem: &str) -> Result<CompiledRule, String> {
    if let Some(ls) = map_get(map, "logsource") {
        if let Some(lsm) = ls.as_mapping() {
            if let Some(cat) = map_get(lsm, "category").and_then(|v| v.as_str()) {
                let lc = cat.trim().to_ascii_lowercase();
                if NON_HTTP_CATEGORIES.contains(&lc.as_str()) {
                    return Err(format!("non-HTTP logsource category '{}'", cat));
                }
            }
        }
    }

    let meta = parse_meta(map, file_stem);

    let detection = map_get(map, "detection")
        .and_then(|v| v.as_mapping())
        .ok_or_else(|| "missing detection mapping".to_string())?;
    let condition_str = map_get(detection, "condition")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing or non-string detection.condition".to_string())?;

    let mut names: Vec<String> = Vec::new();
    let mut selections: Vec<Selection> = Vec::new();
    for (k, v) in detection.iter() {
        let name = match k {
            Value::String(s) => s.as_str(),
            _ => return Err("non-string selection name".to_string()),
        };
        if name == "condition" {
            continue;
        }
        let sel = parse_selection(v).map_err(|e| format!("selection '{}': {}", name, e))?;
        names.push(name.to_ascii_lowercase());
        selections.push(sel);
    }
    if selections.is_empty() {
        return Err("no selections in detection".to_string());
    }

    let toks = tokenize_cond(condition_str);
    let mut parser = CondParser { toks: &toks, pos: 0 };
    let cond = parser
        .parse_expr()
        .map_err(|e| format!("condition parse error: {}", e))?;
    if parser.pos < toks.len() {
        return Err(format!(
            "unexpected token '{}' in condition",
            toks[parser.pos]
        ));
    }
    validate_cond(&cond, &names).map_err(|e| format!("condition error: {}", e))?;

    Ok(CompiledRule {
        meta,
        names,
        selections,
        condition: cond,
        window_start: Instant::now(),
        window_count: 0,
    })
}

fn header_value<'a>(req: &'a HttpRequest, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn put(m: &mut HashMap<String, String>, k: &str, v: &str) {
    m.insert(k.to_string(), v.to_string());
}

fn build_event_map(req: &HttpRequest, key: &FlowKey) -> HashMap<String, String> {
    let mut m: HashMap<String, String> = HashMap::new();
    for k in ["cs-method", "method"] {
        put(&mut m, k, &req.method);
    }
    for k in ["cs-uri-stem", "uri", "uri_path", "c-uri"] {
        put(&mut m, k, &req.path);
    }
    for k in ["cs-uri-query", "uri_query", "c-uri-query"] {
        put(&mut m, k, &req.query);
    }
    for k in ["cs-uri", "url", "request_uri"] {
        put(&mut m, k, &req.uri);
    }
    if let Some(v) = header_value(req, "Host") {
        for k in ["cs-host", "host", "server_name"] {
            put(&mut m, k, v);
        }
    }
    if let Some(v) = header_value(req, "User-Agent") {
        for k in ["cs-user-agent", "cs-useragent", "user_agent", "c-agent"] {
            put(&mut m, k, v);
        }
    }
    if let Some(v) = header_value(req, "Referer") {
        for k in ["cs-referer", "cs-referrer", "referer"] {
            put(&mut m, k, v);
        }
    }
    if let Some(v) = header_value(req, "Cookie") {
        for k in ["cs-cookie", "cookie"] {
            put(&mut m, k, v);
        }
    }
    let src = key.src.to_string();
    for k in ["c-ip", "src_ip", "source_ip", "client_ip", "ip"] {
        put(&mut m, k, &src);
    }
    let dst = key.dst.to_string();
    for k in ["s-ip", "dst_ip", "dest_ip", "server_ip"] {
        put(&mut m, k, &dst);
    }
    let sport = key.sport.to_string();
    for k in ["c-port", "src_port"] {
        put(&mut m, k, &sport);
    }
    let dport = key.dport.to_string();
    for k in ["s-port", "dst_port"] {
        put(&mut m, k, &dport);
    }
    let proto = match key.proto {
        6 => "tcp".to_string(),
        17 => "udp".to_string(),
        p => p.to_string(),
    };
    for k in ["protocol", "network.transport"] {
        put(&mut m, k, &proto);
    }
    let body = String::from_utf8_lossy(&req.body);
    for k in ["body", "request_body", "cs-body"] {
        put(&mut m, k, body.as_ref());
    }
    for (name, value) in &req.headers {
        let lname = name.to_ascii_lowercase();
        m.insert(lname.clone(), value.clone());
        m.insert(format!("cs-{}", lname), value.clone());
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn tmp_dir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "phylax-sigma-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_rule(dir: &Path, name: &str, body: &str) {
        let p = dir.join(name);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }

    fn cfg_for(dir: &Path, limit: u32) -> SigmaConfig {
        SigmaConfig {
            enabled: true,
            rules_dir: dir.to_string_lossy().into_owned(),
            per_rule_rate_limit_per_min: limit,
            max_state_entries: 20_000,
        }
    }

    fn flow() -> FlowKey {
        FlowKey {
            src: "10.0.0.5".parse::<IpAddr>().unwrap(),
            dst: "10.0.0.1".parse::<IpAddr>().unwrap(),
            sport: 44444,
            dport: 80,
            proto: 6,
        }
    }

    fn req(method: &str, uri: &str, headers: &[(&str, &str)], body: &[u8]) -> HttpRequest {
        let (path, query) = match uri.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (uri.to_string(), String::new()),
        };
        HttpRequest {
            method: method.to_string(),
            uri: uri.to_string(),
            path,
            query,
            version: "HTTP/1.1".to_string(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.to_vec(),
            body_truncated: false,
        }
    }

    #[test]
    fn simple_rule_matches_sqli_post() {
        let dir = tmp_dir("simple");
        write_rule(
            &dir,
            "sqli.yml",
            r#"
title: SQLi POST
id: sqli-post
level: high
description: union select in query
tags:
  - attack.t1190
  - attack.initial_access
logsource:
  category: webserver
detection:
  selection:
    cs-method: POST
    cs-uri-query|contains: 'union select'
  condition: selection
"#,
        );
        let mut eng = SigmaEngine::from_config(&cfg_for(&dir, 0)).unwrap();
        assert_eq!(eng.rule_count(), 1);

        let bad = req("POST", "/login?id=1 UNION SELECT 1", &[("Host", "x")], b"");
        let m = eng.inspect(&bad, &flow());
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule_id, "sqli-post");
        assert_eq!(m[0].title, "SQLi POST");
        assert_eq!(m[0].severity, Severity::High);
        assert_eq!(m[0].description, "union select in query");
        assert_eq!(m[0].mitre_technique, Some("T1190".to_string()));

        let clean = req("POST", "/login?id=1", &[("Host", "x")], b"");
        assert!(eng.inspect(&clean, &flow()).is_empty());
        let get = req("GET", "/login?id=1 UNION SELECT 1", &[("Host", "x")], b"");
        assert!(eng.inspect(&get, &flow()).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_or_vs_all_modifier() {
        let dir = tmp_dir("list");
        write_rule(
            &dir,
            "ua-any.yml",
            r#"
title: UA any
id: ua-any
detection:
  selection:
    cs-User-Agent|contains:
      - sqlmap
      - nikto
  condition: selection
"#,
        );
        write_rule(
            &dir,
            "ua-all.yml",
            r#"
title: UA all
id: ua-all
detection:
  selection:
    cs-User-Agent|contains|all:
      - sqlmap
      - python
  condition: selection
"#,
        );
        let mut eng = SigmaEngine::from_config(&cfg_for(&dir, 0)).unwrap();
        assert_eq!(eng.rule_count(), 2);

        let r = req("GET", "/", &[("User-Agent", "Nikto/2.1")], b"");
        let m = eng.inspect(&r, &flow());
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule_id, "ua-any");

        let r = req("GET", "/", &[("User-Agent", "sqlmap/1.0 (python)")], b"");
        let ids: Vec<String> = eng.inspect(&r, &flow()).into_iter().map(|m| m.rule_id).collect();
        assert_eq!(ids, vec!["ua-all".to_string(), "ua-any".to_string()]);

        let r = req("GET", "/", &[("User-Agent", "sqlmap/1.0")], b"");
        let ids: Vec<String> = eng.inspect(&r, &flow()).into_iter().map(|m| m.rule_id).collect();
        assert_eq!(ids, vec!["ua-any".to_string()]);

        let r = req("GET", "/", &[("User-Agent", "Mozilla/5.0")], b"");
        assert!(eng.inspect(&r, &flow()).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn startswith_endswith_and_regex_modifiers() {
        let dir = tmp_dir("mods");
        write_rule(
            &dir,
            "mods.yml",
            r#"
title: Mods
id: mods
detection:
  selection:
    cs-uri-stem|startswith: /admin
    cs-uri-stem|endswith: .php
    cs-uri-query|re: 'id=[0-9]+'
  condition: selection
"#,
        );
        write_rule(
            &dir,
            "re-case.yml",
            r#"
title: ReCase
id: re-case
detection:
  selection:
    cs-uri-query|re: 'union\s+select'
  condition: selection
"#,
        );
        let mut eng = SigmaEngine::from_config(&cfg_for(&dir, 0)).unwrap();
        assert_eq!(eng.rule_count(), 2);

        let r = req("GET", "/admin/login.php?id=42", &[], b"");
        let m = eng.inspect(&r, &flow());
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule_id, "mods");

        let r = req("GET", "/admin/login.php?id=abc", &[], b"");
        assert!(eng.inspect(&r, &flow()).is_empty());

        let r = req("GET", "/admin/login.php", &[], b"");
        assert!(eng.inspect(&r, &flow()).is_empty());

        let r = req("GET", "/public/login.php?id=1", &[], b"");
        assert!(eng.inspect(&r, &flow()).is_empty());

        let r = req("GET", "/x?q=1 UNION   SELECT 2", &[], b"");
        let m = eng.inspect(&r, &flow());
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule_id, "re-case");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn condition_not_parens_and_quantifiers() {
        let dir = tmp_dir("cond");
        write_rule(
            &dir,
            "logic.yml",
            r#"
title: Logic
id: logic
detection:
  selection_base:
    cs-method: GET
  selection_admin:
    cs-uri-stem|contains: admin
  filter_ok:
    cs-user-agent|contains: healthcheck
  condition: (selection_base and selection_admin) and not filter_ok
"#,
        );
        write_rule(
            &dir,
            "quant1.yml",
            r#"
title: Quant1
id: quant1
detection:
  selection_a:
    cs-method: POST
  selection_b:
    cs-uri-stem|contains: admin
  selection_c:
    cs-user-agent|contains: sqlmap
  filter_x:
    cs-user-agent|contains: healthcheck
  condition: 1 of selection* and not filter_x
"#,
        );
        write_rule(
            &dir,
            "quantall.yml",
            r#"
title: QuantAll
id: quantall
detection:
  selection_a:
    cs-method: POST
  selection_b:
    cs-uri-stem|contains: admin
  condition: all of them
"#,
        );
        let mut eng = SigmaEngine::from_config(&cfg_for(&dir, 0)).unwrap();
        assert_eq!(eng.rule_count(), 3);

        let r = req("GET", "/admin/x", &[("User-Agent", "curl")], b"");
        let ids: Vec<String> = eng.inspect(&r, &flow()).into_iter().map(|m| m.rule_id).collect();
        assert_eq!(ids, vec!["logic".to_string(), "quant1".to_string()]);

        let r = req("GET", "/admin/x", &[("User-Agent", "healthcheck")], b"");
        assert!(eng.inspect(&r, &flow()).is_empty());

        let r = req("POST", "/admin/x", &[("User-Agent", "sqlmap")], b"");
        let ids: Vec<String> = eng.inspect(&r, &flow()).into_iter().map(|m| m.rule_id).collect();
        assert_eq!(ids, vec!["quant1".to_string(), "quantall".to_string()]);

        let r = req(
            "POST",
            "/admin/x",
            &[("User-Agent", "healthcheck"), ("Host", "benign.local")],
            b"",
        );
        let ids: Vec<String> = eng.inspect(&r, &flow()).into_iter().map(|m| m.rule_id).collect();
        assert_eq!(ids, vec!["quantall".to_string()]);

        let r = req("GET", "/other", &[("User-Agent", "curl")], b"");
        assert!(eng.inspect(&r, &flow()).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn level_mapping_and_attack_tags() {
        let dir = tmp_dir("levels");
        write_rule(
            &dir,
            "crit.yml",
            r#"
title: Crit
id: crit
level: CRITICAL
tags:
  - attack.T1190
detection:
  selection:
    cs-method: POST
  condition: selection
"#,
        );
        write_rule(
            &dir,
            "low.yml",
            r#"
title: Low
id: low
level: low
detection:
  selection:
    cs-method: POST
  condition: selection
"#,
        );
        write_rule(
            &dir,
            "unknown.yml",
            r#"
title: Unknown
id: unknown
level: banana
detection:
  selection:
    cs-method: POST
  condition: selection
"#,
        );
        write_rule(
            &dir,
            "missing.yml",
            r#"
id: missing
detection:
  selection:
    cs-method: POST
  condition: selection
"#,
        );
        let mut eng = SigmaEngine::from_config(&cfg_for(&dir, 0)).unwrap();
        assert_eq!(eng.rule_count(), 4);
        let r = req("POST", "/", &[], b"");
        let matches = eng.inspect(&r, &flow());
        assert_eq!(matches.len(), 4);
        let crit = matches.iter().find(|m| m.rule_id == "crit").unwrap();
        assert_eq!(crit.severity, Severity::Critical);
        assert_eq!(crit.mitre_technique, Some("T1190".to_string()));
        let low = matches.iter().find(|m| m.rule_id == "low").unwrap();
        assert_eq!(low.severity, Severity::Low);
        assert_eq!(low.mitre_technique, None);
        let unknown = matches.iter().find(|m| m.rule_id == "unknown").unwrap();
        assert_eq!(unknown.severity, Severity::Medium);
        let missing = matches.iter().find(|m| m.rule_id == "missing").unwrap();
        assert_eq!(missing.title, "missing");
        assert_eq!(missing.severity, Severity::Medium);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rate_limit_suppresses_after_limit() {
        let dir = tmp_dir("ratelimit");
        write_rule(
            &dir,
            "always.yml",
            r#"
title: Always POST
id: always-post
detection:
  selection:
    cs-method: POST
  condition: selection
"#,
        );
        let mut eng = SigmaEngine::from_config(&cfg_for(&dir, 2)).unwrap();
        let r = req("POST", "/", &[], b"");
        assert_eq!(eng.inspect(&r, &flow()).len(), 1);
        assert_eq!(eng.inspect(&r, &flow()).len(), 1);
        assert!(eng.inspect(&r, &flow()).is_empty());
        assert_eq!(eng.suppressed_count(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bad_rules_are_skipped_others_load() {
        let dir = tmp_dir("bad");
        write_rule(&dir, "bad-yaml.yml", "title: [unclosed\n");
        write_rule(
            &dir,
            "bad-regex.yml",
            r#"
title: Bad Regex
id: bad-regex
detection:
  selection:
    cs-uri-query|re: '(['
  condition: selection
"#,
        );
        write_rule(
            &dir,
            "bad-mod.yml",
            r#"
title: Bad Mod
id: bad-mod
detection:
  selection:
    cs-uri|bogus: x
  condition: selection
"#,
        );
        write_rule(
            &dir,
            "bad-cond.yml",
            r#"
title: Bad Cond
id: bad-cond
detection:
  selection:
    cs-method: GET
  condition: nonexistent
"#,
        );
        write_rule(&dir, "not-mapping.yaml", "- a\n- b\n");
        write_rule(
            &dir,
            "good.yml",
            r#"
title: Good
id: good
detection:
  selection:
    cs-method: GET
  condition: selection
"#,
        );
        let mut eng = SigmaEngine::from_config(&cfg_for(&dir, 0)).unwrap();
        assert_eq!(eng.rule_count(), 1);
        let r = req("GET", "/", &[], b"");
        let m = eng.inspect(&r, &flow());
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule_id, "good");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_dir_errors_empty_dir_ok() {
        let dir = tmp_dir("empty");
        let eng = SigmaEngine::from_config(&cfg_for(&dir, 0)).unwrap();
        assert_eq!(eng.rule_count(), 0);

        let missing = dir.join("does-not-exist");
        assert!(SigmaEngine::from_config(&cfg_for(&missing, 0)).is_err());

        let empty_cfg = SigmaConfig {
            enabled: true,
            rules_dir: String::new(),
            per_rule_rate_limit_per_min: 0,
            max_state_entries: 20_000,
        };
        let eng = SigmaEngine::from_config(&empty_cfg).unwrap();
        assert_eq!(eng.rule_count(), 0);
        assert!(SigmaEngine::empty().inspect(&req("GET", "/", &[], b""), &flow()).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_http_logsource_skipped_and_subdirs_loaded() {
        let dir = tmp_dir("logsource");
        write_rule(
            &dir,
            "proc.yml",
            r#"
title: Process rule
id: proc-rule
logsource:
  category: process_creation
detection:
  selection:
    CommandLine|contains: 'powershell'
  condition: selection
"#,
        );
        write_rule(
            &dir,
            "dns_ok.yml",
            r#"
title: SigmaHQ DNS DGA probe
id: dns-sigmahq-1
logsource:
  category: dns
detection:
  selection:
    dns.query.name|endswith: '.xyz'
    dns.question.type: A
  condition: selection
"#,
        );
        write_rule(
            &dir,
            "net_fw.yml",
            r#"
title: Suspicious outbound port from host
id: net-fw-1
logsource:
  category: firewall
detection:
  selection:
    dst_port: 4444
    dst_ip: 198.51.100.0/24
  condition: selection
"#,
        );
        write_rule(
            &dir,
            "nested/web.yml",
            r#"
title: Web rule
id: web-rule
logsource:
  category: webserver
detection:
  selection:
    cs-method: GET
  condition: selection
"#,
        );
        write_rule(
            &dir,
            "nested/deeper/proxy.yaml",
            r#"
title: Proxy rule
id: proxy-rule
logsource:
  category: proxy
detection:
  selection:
    cs-method: GET
  condition: selection
"#,
        );
        let mut eng = SigmaEngine::from_config(&cfg_for(&dir, 0)).unwrap();
        assert_eq!(eng.rule_count(), 4, "process_creation skipped; dns + web + proxy + firewall loaded");

        let mut dns_fields = HashMap::new();
        dns_fields.insert("query".to_string(), "abcde12345.xyz".to_string());
        dns_fields.insert("query_type".to_string(), "A".to_string());
        assert!(eng.inspect_fields(&dns_fields).iter().any(|m| m.rule_id == "dns-sigmahq-1"));

        let mut bad_dns = HashMap::new();
        bad_dns.insert("query".to_string(), "example.com".to_string());
        bad_dns.insert("query_type".to_string(), "A".to_string());
        assert!(eng.inspect_fields(&bad_dns).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn inspect_fields_evaluates_protocol_events() {
        let dir = tmp_dir("fields");
        write_rule(
            &dir,
            "sni.yml",
            r#"
title: Evil SNI
id: evil-sni
level: high
detection:
  selection:
    sni: evil.example
  condition: selection
"#,
        );
        write_rule(
            &dir,
            "tunnel-query.yml",
            r#"
title: Tunnel Query
id: tunnel-query
level: medium
detection:
  selection:
    query|contains: '.tunnel.'
  condition: selection
"#,
        );
        let mut eng = SigmaEngine::from_config(&cfg_for(&dir, 0)).unwrap();
        assert_eq!(eng.rule_count(), 2);

        let mut fields = HashMap::new();
        fields.insert("sni".to_string(), "evil.example".to_string());
        fields.insert("query".to_string(), "x.tunnel.abc".to_string());
        let m = eng.inspect_fields(&fields);
        assert_eq!(m.len(), 2);
        let sni = m.iter().find(|m| m.rule_id == "evil-sni").unwrap();
        assert_eq!(sni.title, "Evil SNI");
        assert_eq!(sni.severity, Severity::High);
        let q = m.iter().find(|m| m.rule_id == "tunnel-query").unwrap();
        assert_eq!(q.title, "Tunnel Query");
        assert_eq!(q.severity, Severity::Medium);

        let mut clean = HashMap::new();
        clean.insert("sni".to_string(), "ok.example".to_string());
        assert!(eng.inspect_fields(&clean).is_empty());

        // Rate limit: limit 1, sni-only fields match one rule; second call suppressed.
        let mut limited = SigmaEngine::from_config(&cfg_for(&dir, 1)).unwrap();
        let mut only_sni = HashMap::new();
        only_sni.insert("sni".to_string(), "evil.example".to_string());
        let m = limited.inspect_fields(&only_sni);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule_id, "evil-sni");
        assert!(limited.inspect_fields(&only_sni).is_empty());
        assert_eq!(limited.suppressed_count(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn correlation_event_count_fires_and_resets() {
        let dir = tmp_dir("corr");
        write_rule(
            &dir,
            "scan.yml",
            r#"
title: Scanner UA
id: phylax-sigma-testscan
level: high
detection:
  selection:
    cs-User-Agent|contains: scanner
  condition: selection
"#,
        );
        write_rule(
            &dir,
            "corr.yml",
            r#"
title: Many scans
id: corr-1
level: low
correlation:
  type: event_count
  rules:
    - phylax-sigma-testscan
  group-by:
    - src_ip
  timespan: 1m
  condition:
    gte: 3
"#,
        );
        let mut eng = SigmaEngine::from_config(&cfg_for(&dir, 0)).unwrap();
        assert_eq!(eng.rule_count(), 2);
        let mut f = HashMap::new();
        f.insert("cs-user-agent".to_string(), "scanner".to_string());
        f.insert("src_ip".to_string(), "1.2.3.4".to_string());
        let has_corr = |m: &Vec<SigmaMatch>| m.iter().any(|x| x.rule_id == "corr-1");
        assert!(!has_corr(&eng.inspect_fields(&f)));
        assert!(!has_corr(&eng.inspect_fields(&f)));
        let m3 = eng.inspect_fields(&f);
        let c = m3.iter().find(|x| x.rule_id == "corr-1").unwrap();
        assert_eq!(c.severity, Severity::Low);
        assert_eq!(c.title, "Many scans");
        // Window reset: next event starts fresh, does not re-fire.
        assert!(!has_corr(&eng.inspect_fields(&f)));
        // Different src_ip gets its own group.
        let mut other = f.clone();
        other.insert("src_ip".to_string(), "5.6.7.8".to_string());
        assert!(!has_corr(&eng.inspect_fields(&other)));
        assert!(!has_corr(&eng.inspect_fields(&other)));
        assert!(has_corr(&eng.inspect_fields(&other)));
        // First group had 1 event after reset; two more reaches 3 and fires again.
        assert!(!has_corr(&eng.inspect_fields(&f)));
        assert!(has_corr(&eng.inspect_fields(&f)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn correlation_value_count_distinct_values() {
        let dir = tmp_dir("corrvalue");
        write_rule(
            &dir,
            "scan.yml",
            r#"
title: Scanner UA
id: phylax-sigma-testscan
detection:
  selection:
    cs-User-Agent|contains: scanner
  condition: selection
"#,
        );
        write_rule(
            &dir,
            "corr.yml",
            r#"
title: Many distinct URIs
id: corr-vc
correlation:
  type: value_count
  rules:
    - phylax-sigma-testscan
  group-by:
    - cs-uri-stem
  timespan: 1m
  condition:
    gte: 2
"#,
        );
        let mut eng = SigmaEngine::from_config(&cfg_for(&dir, 0)).unwrap();
        assert_eq!(eng.rule_count(), 2);
        let mut f = HashMap::new();
        f.insert("cs-user-agent".to_string(), "scanner".to_string());
        f.insert("cs-uri-stem".to_string(), "/a".to_string());
        let has_corr = |m: &Vec<SigmaMatch>| m.iter().any(|x| x.rule_id == "corr-vc");
        assert!(!has_corr(&eng.inspect_fields(&f)));
        // Same URI again: still 1 distinct value.
        assert!(!has_corr(&eng.inspect_fields(&f)));
        f.insert("cs-uri-stem".to_string(), "/b".to_string());
        assert!(has_corr(&eng.inspect_fields(&f)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn correlation_bad_or_missing_ref_skipped() {
        let dir = tmp_dir("corrbad");
        write_rule(
            &dir,
            "scan.yml",
            r#"
title: Scanner UA
id: phylax-sigma-testscan
detection:
  selection:
    cs-User-Agent|contains: scanner
  condition: selection
"#,
        );
        write_rule(
            &dir,
            "missing-ref.yml",
            r#"
title: Missing ref
id: corr-missing
correlation:
  type: event_count
  rules: [nope-rule]
  timespan: 1m
  condition:
    gte: 1
"#,
        );
        write_rule(
            &dir,
            "bad-timespan.yml",
            r#"
title: Bad timespan
id: corr-bad-ts
correlation:
  type: event_count
  rules: [phylax-sigma-testscan]
  timespan: banana
  condition:
    gte: 1
"#,
        );
        write_rule(
            &dir,
            "bad-condition.yml",
            r#"
title: Bad condition
id: corr-bad-cond
correlation:
  type: event_count
  rules: [phylax-sigma-testscan]
  timespan: 1m
  condition:
    gte: notanumber
"#,
        );
        write_rule(
            &dir,
            "bad-type.yml",
            r#"
title: Bad type
id: corr-bad-type
correlation:
  type: bogus_count
  rules: [phylax-sigma-testscan]
  timespan: 1m
  condition:
    gte: 1
"#,
        );
        let mut eng = SigmaEngine::from_config(&cfg_for(&dir, 0)).unwrap();
        assert_eq!(eng.rule_count(), 1);
        let mut f = HashMap::new();
        f.insert("cs-user-agent".to_string(), "scanner".to_string());
        for _ in 0..3 {
            let m = eng.inspect_fields(&f);
            assert!(m.iter().all(|x| x.rule_id == "phylax-sigma-testscan"));
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
