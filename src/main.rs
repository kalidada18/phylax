mod admin;
mod anomaly;
mod behavior;
mod baseline;
mod body;
mod capture;
mod config;
mod content;
mod correlate;
mod decap;
mod dns;
mod engine;
mod event;
mod forensics;
mod http;
mod http2;
mod identity;
mod integrity;
mod ioc;
mod kerberos;
mod online_ml;
mod packet;
mod pcap;
mod pdns;
mod proto;
mod rdp;
mod response;
mod rules;
mod sigma;
mod smb;
mod ssh;
mod suppress;
mod stream;
mod threatfeed;
mod tls;
mod yara;

#[cfg(test)]
mod pipeline_test;
#[cfg(test)]
mod pack_test;

use std::collections::HashMap;
use std::env;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use admin::Counters;
use anomaly::{AnomalyEngine, AnomalyHit};
use behavior::{BehaviorEngine, BehaviorHit};
use capture::{open_capture, read_packet_stats};
use config::Config;
use correlate::{community_id, flow_id, Correlator, IncidentHit};
use dns::{parse_dns, parse_dns_message, qtype_name, DnsEvent, DnsMessage};
use engine::WebEngine;
use event::{now_ms, Event, EventSink, Severity, ThresholdRule, ThresholdTrack};
use forensics::ForensicRing;
use baseline::{BaselineHit, RobustBaseline};
use identity::{IdentityEngine, IdentitySignal};
use kerberos::{parse_kerberos_message, KerberosMeta};
use http::{validate_request, HttpLimits, HttpRequest, HttpResponse, ValidationIssue};
use ioc::IocSet;
use packet::{FlowKey, PacketInfo};
use pcap::PcapReader;
use pdns::{PassiveDns, PdnsSignal};
use proto::{ProtoEvent, ProtoTracker};
use online_ml::MlOutlierEngine;
use response::{BlockBackend, NftBackend, RawRejectBackend, RejectController, ResponseOrchestrator};
use suppress::SuppressionEngine;
use sigma::{SigmaEngine, SigmaMatch};
use stream::{ConnectionTracker, MessageResult, TrackedMessage};
use tls::TlsHandshake;
use yara::YaraEngine;

const FANOUT_GROUP: u16 = 0x5048;
const DEDUPE_WINDOW: Duration = Duration::from_secs(60);
const METHOD_ALLOWLIST: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

struct FlowStats {
    packets: u64,
    bytes: u64,
    first_seen_ms: u64,
    first: Instant,
    last: Instant,
    /// True when key.src opened the connection (TCP SYN without ACK).
    initiator: bool,
}

/// Outcome of a single packet's flow-table update.
struct FlowUpdate {
    is_new: bool,
    /// Set only for a newly created entry: the side that opened the connection.
    initiator: bool,
    evicted: Option<(FlowKey, FlowStats)>,
}

/// True when the packet is the one that opened the connection: a SYN without
/// ACK. Response direction packets (SYN+ACK) are therefore not initiators.
fn opens_connection(pkt: &PacketInfo<'_>) -> bool {
    pkt.key.proto != 6 || ((pkt.tcp_flags & 0x02) != 0 && (pkt.tcp_flags & 0x10) == 0)
}

struct FlowTable {
    flows: HashMap<FlowKey, FlowStats>,
    max_flows: usize,
    idle: Duration,
}

impl FlowTable {
    fn new(max_flows: usize, idle: Duration) -> Self {
        FlowTable { flows: HashMap::new(), max_flows, idle }
    }

    /// Records the packet and reports whether a new entry was created, whether
    /// that entry opened the connection, and any entry evicted by the cap.
    fn record(&mut self, pkt: &PacketInfo<'_>) -> FlowUpdate {
        let now = Instant::now();
        if let Some(f) = self.flows.get_mut(&pkt.key) {
            f.packets += 1;
            f.bytes += pkt.len as u64;
            f.last = now;
            return FlowUpdate { is_new: false, initiator: false, evicted: None };
        }
        let evicted = if self.flows.len() >= self.max_flows {
            // ponytail: O(n) evict-oldest only when the cap is hit; clock/LRU if this shows up in a profile
            let oldest = self.flows.iter().min_by_key(|(_, f)| f.last).map(|(k, _)| *k);
            oldest.and_then(|k| self.flows.remove(&k).map(|f| (k, f)))
        } else {
            None
        };
        let initiator = opens_connection(pkt);
        self.flows.insert(
            pkt.key,
            FlowStats {
                packets: 1,
                bytes: pkt.len as u64,
                first_seen_ms: now_ms(),
                first: now,
                last: now,
                initiator,
            },
        );
        FlowUpdate { is_new: true, initiator, evicted }
    }

    fn evict_expired(&mut self) -> Vec<(FlowKey, FlowStats)> {
        let now = Instant::now();
        let idle = self.idle;
        let expired: Vec<FlowKey> = self
            .flows
            .iter()
            .filter(|(_, f)| now.duration_since(f.last) >= idle)
            .map(|(k, _)| *k)
            .collect();
        expired
            .into_iter()
            .filter_map(|k| self.flows.remove(&k).map(|f| (k, f)))
            .collect()
    }

    fn len(&self) -> usize {
        self.flows.len()
    }

    fn drain_all(&mut self) -> Vec<(FlowKey, FlowStats)> {
        self.flows.drain().collect()
    }
}

fn flow_json(key: &FlowKey, f: &FlowStats) -> String {
    format!(
        "{{\"ts\":{},\"type\":\"flow\",\"src\":\"{}\",\"dst\":\"{}\",\"sport\":{},\"dport\":{},\"proto\":{},\"packets\":{},\"bytes\":{},\"duration_ms\":{}}}",
        f.first_seen_ms,
        key.src,
        key.dst,
        key.sport,
        key.dport,
        key.proto,
        f.packets,
        f.bytes,
        f.last.duration_since(f.first).as_millis()
    )
}

fn emit_flow(key: &FlowKey, f: &FlowStats) {
    println!("{}", flow_json(key, f));
}

struct Shared {
    cfg: Config,
    limits: HttpLimits,
    engine: RwLock<Arc<WebEngine>>,
    ioc: RwLock<Arc<IocSet>>,
    anomaly: Mutex<AnomalyEngine>,
    behavior: Mutex<BehaviorEngine>,
    sigma: Mutex<Option<SigmaEngine>>,
    yara: Mutex<Option<YaraEngine>>,
    counters: Arc<Counters>,
    learn: Option<Mutex<HashMap<u32, u64>>>,
    forensics: Mutex<ForensicRing>,
    pdns: Mutex<PassiveDns>,
    identity: Mutex<IdentityEngine>,
    proto_tracker: Mutex<ProtoTracker>,
    tcp_seqs: Mutex<HashMap<FlowKey, (u32, Instant)>>,
    baseline: Mutex<RobustBaseline>,
    online_ml: Mutex<MlOutlierEngine>,
    events: SyncSender<Event>,
}

const EVENT_QUEUE_CAP: usize = 8192;

fn base_event(key: &FlowKey) -> Event {
    Event {
        ts: 0,
        event_id: 0,
        severity: Severity::Info,
        category: String::new(),
        source_engine: String::new(),
        src: key.src,
        dst: key.dst,
        sport: key.sport,
        dport: key.dport,
        proto: key.proto,
        flow_id: Some(flow_id(key)),
        community_id: Some(community_id(key)),
        http_method: None,
        http_uri: None,
        http_status: None,
        signature_id: String::new(),
        signature_name: String::new(),
        mitre_technique: None,
        host_id: String::new(),
        sensor_version: String::new(),
        rule_pack_version: String::new(),
    }
}

fn emit(shared: &Shared, ev: Event) {
    match shared.events.try_send(ev) {
        Ok(()) => {}
        Err(mpsc::TrySendError::Full(_)) => shared.counters.inc_event_drops(),
        Err(mpsc::TrySendError::Disconnected(_)) => {}
    }
}

fn emit_protocol_issue(shared: &Shared, key: &FlowKey, req: Option<&HttpRequest>, issue: ValidationIssue) {
    let mut ev = base_event(key);
    ev.severity = issue.severity;
    ev.category = "protocol_abuse".to_string();
    ev.source_engine = "http".to_string();
    if let Some(r) = req {
        ev.http_method = Some(r.method.clone());
        ev.http_uri = Some(r.uri.clone());
    }
    ev.signature_id = issue.id.to_string();
    ev.signature_name = issue.message;
    emit(shared, ev);
}

fn emit_anomaly(shared: &Shared, key: &FlowKey, req: Option<&HttpRequest>, hit: AnomalyHit) {
    shared.counters.inc_anomaly_hits();
    let mut ev = base_event(key);
    ev.severity = hit.severity;
    ev.category = "anomaly".to_string();
    ev.source_engine = "anomaly".to_string();
    if let Some(r) = req {
        ev.http_method = Some(r.method.clone());
        ev.http_uri = Some(r.uri.clone());
    }
    ev.signature_id = hit.signature_id.to_string();
    ev.signature_name = hit.signature_name;
    emit(shared, ev);
}

fn emit_pdns_signals(shared: &Shared, template: FlowKey, signals: Vec<PdnsSignal>) {
    for s in signals {
        let risk_hit = {
            let mut b = shared.behavior.lock().unwrap();
            b.add_risk(s.client, s.risk_weight)
        };
        let key = FlowKey { src: s.client, ..template };
        emit_behavior(
            shared,
            &key,
            BehaviorHit {
                signature_id: s.signature_id,
                signature_name: s.signature_name,
                severity: s.severity,
                mitre_technique: Some(s.mitre),
                entity_risk: 0.0,
            },
        );
        if let Some(rh) = risk_hit {
            emit_behavior(shared, &key, rh);
        }
    }
}

fn emit_behavior(shared: &Shared, key: &FlowKey, hit: BehaviorHit) {
    shared.counters.inc_behavior_hits();
    let mut ev = base_event(key);
    ev.severity = hit.severity;
    ev.category = "behavior".to_string();
    ev.source_engine = "behavior".to_string();
    ev.signature_id = hit.signature_id.to_string();
    ev.signature_name = hit.signature_name;
    ev.mitre_technique = hit.mitre_technique.map(|t| t.to_string());
    emit(shared, ev);
}

fn scan_yara_body(
    shared: &Shared,
    key: &FlowKey,
    method: Option<&str>,
    uri: Option<&str>,
    body: &[u8],
    escalated: bool,
) {
    if body.is_empty() {
        return;
    }
    let should_scan = match shared.cfg.yara.mode.as_str() {
        "all_http" | "flow_end_subset" => true,
        _ => escalated,
    };
    if !should_scan {
        return;
    }
    let hits = {
        let mut guard = shared.yara.lock().unwrap();
        match guard.as_mut() {
            Some(y) => y.scan(body),
            None => return,
        }
    };
    for hit in hits {
        shared.counters.inc_yara_hits();
        let mut ev = base_event(key);
        ev.severity = Severity::High;
        ev.category = "payload".to_string();
        ev.source_engine = "yara".to_string();
        ev.http_method = method.map(str::to_string);
        ev.http_uri = uri.map(str::to_string);
        ev.signature_id = hit.rule.clone();
        ev.signature_name = format!("YARA rule matched: {}", hit.rule);
        emit(shared, ev);
    }
}

fn maybe_scan_yara(shared: &Shared, key: &FlowKey, req: &HttpRequest, escalated: bool) {
    scan_yara_body(shared, key, Some(&req.method), Some(&req.uri), &req.body, escalated);
}

fn handle_messages(shared: &Shared, msgs: Vec<TrackedMessage>) {
    for msg in msgs {
        let key = msg.key;
        match msg.result {
            MessageResult::Invalid(issue) => emit_protocol_issue(shared, &key, None, issue),
            MessageResult::Request(req) => {
                let scan_hit = {
                    let mut a = shared.anomaly.lock().unwrap();
                    a.on_request(key.src, &req)
                };
                if let Some(hit) = scan_hit {
                    emit_anomaly(shared, &key, Some(&req), hit);
                }

                let issues = validate_request(&req, &shared.limits, METHOD_ALLOWLIST);
                let mut escalated = !issues.is_empty();
                for issue in issues {
                    emit_protocol_issue(shared, &key, Some(&req), issue);
                }

                if shared.cfg.web.crs.enabled {
                    let eng = shared.engine.read().unwrap().clone();
                    let verdict = eng.inspect(&req);
                    if verdict.attack {
                        escalated = true;
                        for m in &verdict.matches {
                            shared.counters.inc_crs_hits();
                            if let Some(learn) = &shared.learn {
                                *learn.lock().unwrap().entry(m.rule_id).or_insert(0) += 1;
                            }
                            let mut ev = base_event(&key);
                            ev.severity = m.severity;
                            ev.category = "web_attack".to_string();
                            ev.source_engine = "crs-lite".to_string();
                            ev.http_method = Some(req.method.clone());
                            ev.http_uri = Some(req.uri.clone());
                            ev.signature_id = m.rule_id.to_string();
                            ev.signature_name = format!("{} [{}]", m.message, m.target);
                            emit(shared, ev);
                        }
                    }
                    for m in eng.inspect_shadow(&req) {
                        shared.counters.inc_shadow_hits();
                        let mut ev = base_event(&key);
                        ev.severity = m.severity;
                        ev.category = "web_shadow".to_string();
                        ev.source_engine = "crs-shadow".to_string();
                        ev.http_method = Some(req.method.clone());
                        ev.http_uri = Some(req.uri.clone());
                        ev.signature_id = m.rule_id.to_string();
                        ev.signature_name = format!("{} [{}]", m.message, m.target);
                        emit(shared, ev);
                    }
                }

                if let Some(s) = shared.sigma.lock().unwrap().as_mut() {
                    let matches = s.inspect(&req, &key);
                    emit_sigma_matches(shared, &key, Some(&req), matches);
                }

                maybe_scan_yara(shared, &key, &req, escalated);
            }
            MessageResult::Tls(hs) => handle_tls(shared, &key, hs),
            MessageResult::Response { key, req, resp } => {
                handle_response(shared, &key, req.as_ref(), &resp)
            }
        }
    }
}

fn emit_sigma_matches(
    shared: &Shared,
    key: &FlowKey,
    req: Option<&HttpRequest>,
    matches: Vec<SigmaMatch>,
) {
    for m in matches {
        shared.counters.inc_sigma_hits();
        let mut ev = base_event(key);
        ev.severity = m.severity;
        ev.category = "sigma".to_string();
        ev.source_engine = "sigma".to_string();
        if let Some(r) = req {
            ev.http_method = Some(r.method.clone());
            ev.http_uri = Some(r.uri.clone());
        }
        ev.signature_id = m.rule_id;
        ev.signature_name = m.title;
        ev.mitre_technique = m.mitre_technique;
        emit(shared, ev);
    }
}

fn handle_response(shared: &Shared, key: &FlowKey, req: Option<&HttpRequest>, resp: &HttpResponse) {
    let mut outbound_attack = false;
    if shared.cfg.web.crs.enabled {
        if let Some(r) = req {
            let eng = shared.engine.read().unwrap().clone();
            let verdict = eng.inspect_response(r, resp);
            if verdict.attack {
                outbound_attack = true;
                for m in &verdict.matches {
                    shared.counters.inc_crs_hits();
                    let mut ev = base_event(key);
                    ev.severity = m.severity;
                    ev.category = "web_attack".to_string();
                    ev.source_engine = "crs-lite".to_string();
                    ev.http_method = Some(r.method.clone());
                    ev.http_uri = Some(r.uri.clone());
                    ev.http_status = Some(resp.status);
                    ev.signature_id = m.rule_id.to_string();
                    ev.signature_name = format!("{} [{}]", m.message, m.target);
                    emit(shared, ev);
                }
            }
        }
    }

    if let Some(s) = shared.sigma.lock().unwrap().as_mut() {
        let mut fields = HashMap::new();
        fields.insert("sc-status".to_string(), resp.status.to_string());
        fields.insert("status".to_string(), resp.status.to_string());
        if let Some(r) = req {
            fields.insert("cs-method".to_string(), r.method.clone());
            fields.insert("method".to_string(), r.method.clone());
            fields.insert("cs-uri-stem".to_string(), r.path.clone());
            fields.insert("cs-uri-query".to_string(), r.query.clone());
            fields.insert("cs-uri".to_string(), r.uri.clone());
            fields.insert("url".to_string(), r.uri.clone());
            for (n, v) in &r.headers {
                if n.eq_ignore_ascii_case("host") {
                    fields.insert("cs-host".to_string(), v.clone());
                    fields.insert("host".to_string(), v.clone());
                }
            }
        }
        for (n, v) in &resp.headers {
            let l = n.to_ascii_lowercase();
            fields.insert(l.clone(), v.clone());
            fields.insert(format!("sc-{}", l), v.clone());
        }
        if !resp.body.is_empty() {
            let body = String::from_utf8_lossy(&resp.body).into_owned();
            fields.insert("response_body".to_string(), body.clone());
            fields.insert("sc-body".to_string(), body);
        }
        fields.insert("src_ip".to_string(), key.src.to_string());
        fields.insert("dst_ip".to_string(), key.dst.to_string());
        fields.insert("c-port".to_string(), key.sport.to_string());
        fields.insert("s-port".to_string(), key.dport.to_string());
        fields.insert("protocol".to_string(), "tcp".to_string());
        let matches = s.inspect_fields(&fields);
        emit_sigma_matches(shared, key, req, matches);
    }

    {
        let mut a = shared.anomaly.lock().unwrap();
        a.on_response_status(key.src, resp.status);
    }

    if let Some(r) = req {
        scan_yara_body(shared, key, Some(&r.method), Some(&r.uri), &resp.body, outbound_attack);
    }
}

/// Human-readable summary of a correlated incident.
fn incident_name(hit: &IncidentHit) -> String {
    match hit.kind {
        correlate::INCIDENT_KILL_CHAIN => format!(
            "Kill-chain incident: {} (engines {}, score {})",
            hit.tactics.join(" -> "),
            hit.engines.join("+"),
            hit.score
        ),
        correlate::INCIDENT_FANOUT_ATTACK => format!(
            "Multi-source attack on {}: {} distinct sources in window (score {})",
            hit.entity, hit.sources, hit.score
        ),
        _ => format!(
            "Correlated incident: engines {} (score {}, tactics {})",
            hit.engines.join("+"),
            hit.score,
            hit.tactics.join("+")
        ),
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn json_opt_str(s: &Option<String>) -> String {
    match s {
        Some(v) => format!("\"{}\"", json_escape(v)),
        None => "null".to_string(),
    }
}

fn emit_domain_ioc(shared: &Shared, key: &FlowKey, name: &str, detail: &str) {
    let found = {
        let ioc = shared.ioc.read().unwrap();
        ioc.lookup_domain(name).cloned()
    };
    if let Some(entry) = found {
        shared.counters.inc_ioc_hits();
        let mut ev = base_event(key);
        ev.severity = Severity::High;
        ev.category = "ioc".to_string();
        ev.source_engine = "ioc".to_string();
        ev.signature_id = "ioc.domain".to_string();
        ev.signature_name = match &entry.category {
            Some(c) => format!("IOC domain match ({}): {} ({})", detail, name, c),
            None => format!("IOC domain match ({}): {}", detail, name),
        };
        ev.mitre_technique = entry.technique.clone();
        emit(shared, ev);
    }
}

fn handle_dns(shared: &Shared, key: &FlowKey, ev: &DnsEvent, full: Option<&DnsMessage>) {
    let qt = qtype_name(ev.qtype);
    println!(
        "{{\"ts\":{},\"type\":\"dns\",\"src\":\"{}\",\"dst\":\"{}\",\"sport\":{},\"dport\":{},\"txid\":{},\"qname\":\"{}\",\"qtype\":\"{}\",\"rcode\":{},\"is_response\":{}}}",
        now_ms(),
        key.src,
        key.dst,
        key.sport,
        key.dport,
        ev.txid,
        json_escape(&ev.qname),
        json_escape(&qt),
        ev.rcode,
        ev.is_response
    );

    emit_domain_ioc(shared, key, &ev.qname, "dns");

    if let Some(s) = shared.sigma.lock().unwrap().as_mut() {
        let mut fields = HashMap::new();
        for k in ["query", "qname", "query_name", "dns.question.name"] {
            fields.insert(k.to_string(), ev.qname.clone());
        }
        for k in ["query_type", "qtype", "dns.question.type"] {
            fields.insert(k.to_string(), qt.clone());
        }
        fields.insert("rcode".to_string(), ev.rcode.to_string());
        fields.insert("qr".to_string(), if ev.is_response { "1" } else { "0" }.to_string());
        fields.insert("src_ip".to_string(), key.src.to_string());
        fields.insert("dst_ip".to_string(), key.dst.to_string());
        fields.insert("c-port".to_string(), key.sport.to_string());
        fields.insert("s-port".to_string(), key.dport.to_string());
        fields.insert("src_port".to_string(), key.sport.to_string());
        fields.insert("dst_port".to_string(), key.dport.to_string());
        fields.insert("protocol".to_string(), "udp".to_string());
        fields.insert("network.transport".to_string(), "udp".to_string());
        if let Some(m) = full {
            let ips: Vec<String> = m.answers.iter().filter_map(|a| a.ip.map(|i| i.to_string())).collect();
            if !ips.is_empty() {
                let joined = ips.join(",");
                fields.insert("answer_ips".to_string(), joined.clone());
                fields.insert("dns.answers".to_string(), joined);
            }
        }
        let matches = s.inspect_fields(&fields);
        emit_sigma_matches(shared, key, None, matches);
    }

    let hit = {
        let mut a = shared.anomaly.lock().unwrap();
        a.on_dns(key.src, ev)
    };
    if let Some(hit) = hit {
        emit_anomaly(shared, key, None, hit);
    }

    if !ev.is_response {
        let hits = {
            let mut b = shared.behavior.lock().unwrap();
            b.on_dns(key.src, &ev.qname)
        };
        for hit in hits {
            emit_behavior(shared, key, hit);
        }
    }

    if let Some(m) = full {
        let client = if m.is_response { key.dst } else { key.src };
        let sigs = {
            let mut p = shared.pdns.lock().unwrap();
            p.observe(client, m)
        };
        if !sigs.is_empty() {
            let resolver = if m.is_response { key.src } else { key.dst };
            let sport = if m.is_response { key.dport } else { key.sport };
            emit_pdns_signals(
                shared,
                FlowKey { src: client, dst: resolver, sport, dport: 53, proto: 17 },
                sigs,
            );
        }
    }
}

fn emit_identity_signals(shared: &Shared, template: &FlowKey, signals: Vec<IdentitySignal>) {
    for s in signals {
        let key = FlowKey {
            src: s.src,
            dst: s.dst,
            dport: s.dst_port,
            ..*template
        };
        let risk_hit = {
            let mut b = shared.behavior.lock().unwrap();
            b.add_risk(s.src, s.risk_weight)
        };
        emit_behavior(
            shared,
            &key,
            BehaviorHit {
                signature_id: s.signature_id,
                signature_name: s.signature_name,
                severity: s.severity,
                mitre_technique: Some(s.mitre),
                entity_risk: 0.0,
            },
        );
        if let Some(rh) = risk_hit {
            emit_behavior(shared, &key, rh);
        }
    }
}

fn run_sigma_fields(shared: &Shared, key: &FlowKey, fields: HashMap<String, String>) {
    if let Some(s) = shared.sigma.lock().unwrap().as_mut() {
        let matches = s.inspect_fields(&fields);
        emit_sigma_matches(shared, key, None, matches);
    }
}

fn handle_proto_events(shared: &Shared, key: &FlowKey, events: Vec<ProtoEvent>) {
    for ev in events {
        match ev {
            ProtoEvent::Smb(m) => {
                println!(
                    "{{\"ts\":{},\"type\":\"smb\",\"src\":\"{}\",\"dst\":\"{}\",\"command\":\"{}\",\"share\":{},\"pipe\":{},\"user\":{},\"status\":{}}}",
                    now_ms(),
                    key.src,
                    key.dst,
                    m.command,
                    json_opt_str(&m.share),
                    json_opt_str(&m.pipe),
                    json_opt_str(&m.user),
                    json_opt_str(&m.status_name)
                );
                run_sigma_fields(shared, key, proto::smb_fields(key, &m));
                let auth_events = proto::smb_auth_events(key, &m);
                if !auth_events.is_empty() {
                    let sigs: Vec<IdentitySignal> = {
                        let mut id = shared.identity.lock().unwrap();
                        auth_events.iter().flat_map(|ev| id.observe(ev)).collect()
                    };
                    emit_identity_signals(shared, key, sigs);
                }
            }
            ProtoEvent::Kerberos(m) => handle_kerberos_meta(shared, key, "tcp", &m),
            ProtoEvent::Rdp(m) => {
                run_sigma_fields(shared, key, proto::rdp_fields(key, &m));
            }
            ProtoEvent::Ssh { banner, from_client } => {
                run_sigma_fields(shared, key, proto::ssh_fields(key, &banner, from_client));
            }
        }
    }
}

fn handle_kerberos_meta(shared: &Shared, key: &FlowKey, transport: &str, m: &KerberosMeta) {
    println!(
        "{{\"ts\":{},\"type\":\"kerberos\",\"src\":\"{}\",\"dst\":\"{}\",\"transport\":\"{}\",\"msg_type\":\"{}\",\"user\":{},\"realm\":{},\"error\":{}}}",
        now_ms(),
        key.src,
        key.dst,
        transport,
        m.msg_name,
        json_opt_str(&m.user),
        json_opt_str(&m.realm),
        json_opt_str(&m.error_name.map(|s| s.to_string()))
    );
    run_sigma_fields(shared, key, proto::kerberos_fields(key, transport, m));

    let is_resp = matches!(m.msg_type, 11 | 13 | 30);
    let (client, server) = if is_resp { (key.dst, key.src) } else { (key.src, key.dst) };
    let dport = if is_resp { key.sport } else { key.dport };
    let sigs = {
        let mut id = shared.identity.lock().unwrap();
        id.observe_kerberos(client, server, dport, m)
    };
    if !sigs.is_empty() {
        let mut tmpl = *key;
        tmpl.proto = if transport == "udp" { 17 } else { 6 };
        emit_identity_signals(shared, &tmpl, sigs);
    }
}

fn handle_tls(shared: &Shared, key: &FlowKey, hs: TlsHandshake) {
    let info = match hs {
        TlsHandshake::ClientHello(i) => i,
        TlsHandshake::ServerHello(i) => i,
    };
    println!(
        "{{\"ts\":{},\"type\":\"tls\",\"src\":\"{}\",\"dst\":\"{}\",\"sport\":{},\"dport\":{},\"version\":\"{}\",\"sni\":{},\"alpn\":\"{}\",\"ja3\":{},\"ja3s\":{},\"ja4\":{}}}",
        now_ms(),
        key.src,
        key.dst,
        key.sport,
        key.dport,
        json_escape(&info.version),
        json_opt_str(&info.sni),
        json_escape(&info.alpn.join(",")),
        json_opt_str(&info.ja3),
        json_opt_str(&info.ja3s),
        json_opt_str(&info.ja4)
    );

    if let Some(sni) = &info.sni {
        emit_domain_ioc(shared, key, sni, "sni");
    }

    {
        let hits = {
            let mut b = shared.behavior.lock().unwrap();
            b.on_tls(key.src, key.dst, info.sni.as_deref(), info.ja3.as_deref())
        };
        for hit in hits {
            emit_behavior(shared, key, hit);
        }
    }

    if let Some(s) = shared.sigma.lock().unwrap().as_mut() {
        let mut fields = HashMap::new();
        if let Some(sni) = &info.sni {
            for k in ["sni", "server_name", "cs-host"] {
                fields.insert(k.to_string(), sni.clone());
            }
        }
        if let Some(j) = &info.ja3 {
            fields.insert("ja3".to_string(), j.clone());
        }
        if let Some(j) = &info.ja3s {
            fields.insert("ja3s".to_string(), j.clone());
        }
        if let Some(j4) = &info.ja4 {
            fields.insert("ja4".to_string(), j4.clone());
        }
        if !info.alpn.is_empty() {
            fields.insert("alpn".to_string(), info.alpn.join(","));
        }
        for k in ["tls_version", "version"] {
            fields.insert(k.to_string(), info.version.clone());
        }
        fields.insert("src_ip".to_string(), key.src.to_string());
        fields.insert("dst_ip".to_string(), key.dst.to_string());
        fields.insert("c-port".to_string(), key.sport.to_string());
        fields.insert("s-port".to_string(), key.dport.to_string());
        fields.insert("protocol".to_string(), "tcp".to_string());
        fields.insert("network.transport".to_string(), "tcp".to_string());
        let matches = s.inspect_fields(&fields);
        emit_sigma_matches(shared, key, None, matches);
    }
}

fn check_ioc(shared: &Shared, key: &FlowKey) {
    let ioc = shared.ioc.read().unwrap().clone();
    if ioc.len() == 0 {
        return;
    }
    for (ip, side) in [(key.src, "src"), (key.dst, "dst")] {
        if let Some(entry) = ioc.lookup(ip) {
            shared.counters.inc_ioc_hits();
            let mut ev = base_event(key);
            ev.severity = Severity::High;
            ev.category = "ioc".to_string();
            ev.source_engine = "ioc".to_string();
            ev.signature_id = format!("ioc.ip.{}", side);
            ev.signature_name = match &entry.category {
                Some(c) => format!("IOC IP match: {} ({})", ip, c),
                None => format!("IOC IP match: {}", ip),
            };
            ev.mitre_technique = entry.technique.clone();
            emit(shared, ev);
        }
    }
}

fn finish_flow(shared: &Shared, key: FlowKey, f: FlowStats) {
    emit_flow(&key, &f);
    let duration_ms = f.last.duration_since(f.first).as_millis();
    let hit = {
        let mut a = shared.anomaly.lock().unwrap();
        a.on_flow(&key, f.bytes, f.packets, duration_ms)
    };
    if let Some(hit) = hit {
        emit_anomaly(shared, &key, None, hit);
    }
    if key.proto == 6 {
        let hits = {
            let mut b = shared.behavior.lock().unwrap();
            b.on_flow_bytes(key.src, key.dst, f.bytes)
        };
        for hit in hits {
            emit_behavior(shared, &key, hit);
        }
    }
    if shared.cfg.behavior.enabled {
        let (client, server, dport) = if f.initiator {
            (key.src, key.dst, key.dport)
        } else {
            (key.dst, key.src, key.sport)
        };
        let b_hits = {
            let mut rb = shared.baseline.lock().unwrap();
            rb.observe(client, dport, f.bytes, now_ms(), &shared.cfg.behavior)
        };
        for h in b_hits {
            emit_baseline_hit(shared, &key, &h, 15.0);
        }
        let ml_hit = {
            let mut ml = shared.online_ml.lock().unwrap();
            ml.observe(client, server, dport, f.bytes, f.packets, duration_ms as u64, now_ms(), &shared.cfg.behavior)
        };
        if let Some((score, entity)) = ml_hit {
            let mut ev = base_event(&key);
            ev.severity = Severity::Medium;
            ev.category = "behavior".to_string();
            ev.source_engine = "online_ml".to_string();
            ev.signature_id = "behavior.ml_outlier".to_string();
            ev.signature_name = format!(
                "Online half-space flow outlier for {} -> {}:{} (score {:.3}, {} bytes, {} packets)",
                client, server, dport, score, f.bytes, f.packets
            );
            shared.counters.inc_behavior_hits();
            emit(shared, ev);
            let risk_hit = {
                let mut b = shared.behavior.lock().unwrap();
                b.add_risk(entity, 12.0)
            };
            if let Some(rh) = risk_hit {
                emit_behavior(shared, &key, rh);
            }
        }
    }
}

fn emit_baseline_hit(shared: &Shared, key: &FlowKey, hit: &BaselineHit, risk_weight: f64) {
    shared.counters.inc_behavior_hits();
    let mut ev = base_event(key);
    ev.severity = hit.severity;
    ev.category = "behavior".to_string();
    ev.source_engine = "baseline".to_string();
    ev.signature_id = hit.signature_id.to_string();
    ev.signature_name = hit.signature_name.clone();
    emit(shared, ev);
    let rh = {
        let mut b = shared.behavior.lock().unwrap();
        b.add_risk(hit.entity, risk_weight)
    };
    if let Some(h) = rh {
        emit_behavior(shared, key, h);
    }
}

fn process_packet(
    shared: &Shared,
    table: &mut FlowTable,
    tracker: &mut ConnectionTracker,
    decoder: &mut decap::FrameDecoder,
    frame: &[u8],
) {
    shared.counters.inc_packets();
    let decoded = decoder.process(frame);
    for o in decoded.overlaps {
        let mut ev = base_event(&FlowKey {
            src: o.src,
            dst: o.dst,
            sport: 0,
            dport: 0,
            proto: o.proto,
        });
        ev.severity = Severity::Medium;
        ev.category = "protocol_abuse".to_string();
        ev.source_engine = "decap".to_string();
        ev.signature_id = "evasion.fragment_overlap".to_string();
        ev.signature_name = format!(
            "Conflicting IP fragment overlap ({} overlapping bytes, first-seen kept)",
            o.overlap_bytes
        );
        emit(shared, ev);
    }
    for dp in &decoded.packets {
        let pkt = dp.as_info();
        {
            let mut fx = shared.forensics.lock().unwrap();
            if fx.enabled() {
                fx.on_packet(&pkt.key, frame);
            }
        }
        let update = table.record(&pkt);
        if let Some((k, f)) = update.evicted {
            finish_flow(shared, k, f);
        }
        if update.is_new {
            shared.counters.inc_flows(1);
            check_ioc(shared, &pkt.key);
            // Connection-level behavioral signals need the initiating
            // side of a TCP conversation, not the response direction.
            if update.initiator && pkt.key.proto == 6 {
                let hits = {
                    let mut b = shared.behavior.lock().unwrap();
                    b.on_connection(pkt.key.src, pkt.key.dst, pkt.key.dport)
                };
                for hit in hits {
                    emit_behavior(shared, &pkt.key, hit);
                }
            }
            let pdns_sigs = {
                let mut p = shared.pdns.lock().unwrap();
                p.on_flow(
                    pkt.key.src,
                    pkt.key.dst,
                    pkt.key.dport,
                    update.initiator && pkt.key.proto == 6,
                )
            };
            emit_pdns_signals(shared, pkt.key, pdns_sigs);
        }
        if pkt.key.proto == 17
            && !pkt.payload.is_empty()
            && (pkt.key.sport == 53 || pkt.key.dport == 53)
        {
            if let Some(ev) = parse_dns(pkt.payload) {
                let full = parse_dns_message(pkt.payload);
                handle_dns(shared, &pkt.key, &ev, full.as_ref());
            }
        }
        if pkt.key.proto == 17
            && !pkt.payload.is_empty()
            && (pkt.key.sport == 88 || pkt.key.dport == 88)
        {
            if let Some(m) = parse_kerberos_message(pkt.payload) {
                handle_kerberos_meta(shared, &pkt.key, "udp", &m);
            }
        }
        if pkt.key.proto == 6 {
            if let Some(seq) = pkt.tcp_seq {
                let mut seqs = shared.tcp_seqs.lock().unwrap();
                if seqs.len() >= 8192 && !seqs.contains_key(&pkt.key) {
                    if let Some(old_k) = seqs.iter().min_by_key(|(_, v)| v.1).map(|(k, _)| *k) {
                        seqs.remove(&old_k);
                    }
                }
                let adv = pkt.payload.len() as u32
                    + u32::from(pkt.tcp_flags & 0x02 != 0)
                    + u32::from(pkt.tcp_flags & 0x01 != 0);
                seqs.insert(pkt.key, (seq.wrapping_add(adv), Instant::now()));
            }
        }
        if pkt.key.proto == 6 && !pkt.payload.is_empty() {
            if let Some(seq) = pkt.tcp_seq {
                let is_client = table
                    .flows
                    .get(&pkt.key)
                    .map(|f| f.initiator)
                    .unwrap_or(true);
                let events = shared
                    .proto_tracker
                    .lock()
                    .unwrap()
                    .feed(&pkt.key, is_client, seq, pkt.tcp_flags, pkt.payload);
                if !events.is_empty() {
                    handle_proto_events(shared, &pkt.key, events);
                }
            }
        }
        if let Some(seq) = pkt.tcp_seq {
            let msgs = tracker.feed(&pkt.key, seq, pkt.tcp_flags, pkt.payload);
            if !msgs.is_empty() {
                handle_messages(shared, msgs);
            }
        }
    }
    shared.counters.set_stored_flows(table.len() as u64);
}

fn run_worker(fd: std::os::fd::OwnedFd, shared: Arc<Shared>) {
    let idle = Duration::from_secs(shared.cfg.flow.timeout_established_s);
    let mut table = FlowTable::new(shared.cfg.flow.max_concurrent_flows, idle);
    let mut tracker = ConnectionTracker::new(shared.limits.clone(), shared.cfg.flow.max_stream_bytes, idle);
    let mut decoder = decap::FrameDecoder::new(&shared.cfg.network);
    let mut buf = vec![0u8; 65536];
    let mut last_sweep = Instant::now();
    let mut last_drop_alert = Instant::now();

    loop {
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n > 0 {
            process_packet(&shared, &mut table, &mut tracker, &mut decoder, &buf[..n as usize]);
        } else if n < 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EAGAIN) | Some(libc::EINTR) => {}
                _ => {
                    eprintln!("phylax: recv: {}", err);
                    break;
                }
            }
        }
        if last_sweep.elapsed() >= Duration::from_secs(1) {
            for (k, f) in table.evict_expired() {
                finish_flow(&shared, k, f);
            }
            tracker.evict_idle();
            if let Ok((_pkts, drops)) = read_packet_stats(fd.as_raw_fd()) {
                if drops > 0 {
                    shared.counters.inc_kernel_drops(drops as u64);
                    if last_drop_alert.elapsed() >= Duration::from_secs(60) {
                        last_drop_alert = Instant::now();
                        let zero = FlowKey {
                            src: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                            dst: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                            sport: 0,
                            dport: 0,
                            proto: 0,
                        };
                        let mut ev = base_event(&zero);
                        ev.severity = Severity::Medium;
                        ev.category = "sensor".to_string();
                        ev.source_engine = "sensor".to_string();
                        ev.signature_id = "sensor.kernel_drops".to_string();
                        ev.signature_name = format!(
                            "Kernel AF_PACKET dropped {} packets recently (capture overload; sensor partially blind)",
                            drops
                        );
                        emit(&shared, ev);
                    }
                }
            }
            shared.counters.set_stored_flows(table.len() as u64);
            last_sweep = Instant::now();
        }
    }
}

fn run_replay(path: &Path, shared: Arc<Shared>, ready: Arc<AtomicBool>) {
    let mut reader = match PcapReader::open(path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("phylax: replay {}: {}", path.display(), e);
            std::process::exit(1);
        }
    };
    let idle = Duration::from_secs(shared.cfg.flow.timeout_established_s);
    let mut table = FlowTable::new(shared.cfg.flow.max_concurrent_flows, idle);
    let mut tracker =
        ConnectionTracker::new(shared.limits.clone(), shared.cfg.flow.max_stream_bytes, idle);
    let mut decoder = decap::FrameDecoder::new(&shared.cfg.network);
    ready.store(true, Ordering::Relaxed);

    loop {
        match reader.next_packet() {
            Ok(Some((_ts_ms, frame))) => {
                process_packet(&shared, &mut table, &mut tracker, &mut decoder, &frame)
            }
            Ok(None) => break,
            Err(e) => {
                eprintln!("phylax: replay read {}: {}", path.display(), e);
                std::process::exit(1);
            }
        }
    }
    for (k, f) in table.drain_all() {
        finish_flow(&shared, k, f);
    }
    // Give the router thread time to drain the bounded event queue before exit.
    thread::sleep(Duration::from_millis(500));
    println!(
        "{{\"type\":\"replay_summary\",\"packets\":{},\"flows\":{},\"events_emitted\":{},\"events_deduped\":{}}}",
        shared.counters.get_packets(),
        shared.counters.get_flows(),
        shared.counters.get_events_emitted(),
        shared.counters.get_events_deduped()
    );
    eprintln!(
        "phylax: replay finished: {} packet(s), {} flow(s) (blocking disabled)",
        shared.counters.get_packets(),
        shared.counters.get_flows()
    );
    std::process::exit(0);
}

fn ioc_paths_for(cfg: &Config) -> Vec<String> {
    let mut paths = Vec::new();
    if !cfg.ioc.path.is_empty() {
        paths.push(cfg.ioc.path.clone());
    }
    for p in &cfg.ioc.paths {
        if !p.is_empty() {
            paths.push(p.clone());
        }
    }
    paths
}

fn load_iocs(cfg: &Config) -> IocSet {
    let mut set = IocSet::empty();
    let paths = ioc_paths_for(cfg);
    for p in &paths {
        if let Err(e) = set.extend_from_path(Path::new(p)) {
            eprintln!("phylax: IOC load {}: {} (skipped)", p, e);
        }
    }
    if !paths.is_empty() {
        eprintln!("phylax: loaded {} IOC entries from {} feed file(s)", set.len(), paths.len());
    }
    set
}

fn integrity_ok(cfg: &Config) -> bool {
    if !cfg.integrity.enabled {
        return true;
    }
    match integrity::verify_manifest_file(&cfg.integrity.manifest_path, &cfg.web.crs.rule_pack) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("phylax: rule-pack integrity verification failed: {}", e);
            false
        }
    }
}

fn load_engine(cfg: &Config) -> Arc<WebEngine> {
    if !integrity_ok(cfg) {
        eprintln!("phylax: falling back to built-in rule pack because manifest verification failed");
        return Arc::new(WebEngine::with_threshold(cfg.web.crs.inbound_threshold));
    }
    match WebEngine::from_config(&cfg.web.crs) {
        Ok(e) => {
            eprintln!(
                "phylax: crs engine loaded: {} rules, paranoia level {}",
                e.rule_count(),
                e.paranoia_level()
            );
            Arc::new(e)
        }
        Err(e) => {
            eprintln!("phylax: rule pack error: {}; falling back to built-in pack", e);
            Arc::new(WebEngine::with_threshold(cfg.web.crs.inbound_threshold))
        }
    }
}

fn load_sigma_engine(cfg: &Config) -> Option<SigmaEngine> {
    if !integrity_ok(cfg) {
        return None;
    }
    if !cfg.sigma.enabled {
        return None;
    }
    match SigmaEngine::from_config(&cfg.sigma) {
        Ok(s) if s.rule_count() > 0 => {
            eprintln!("phylax: sigma loaded {} rules from {}", s.rule_count(), cfg.sigma.rules_dir);
            Some(s)
        }
        Ok(_) => {
            eprintln!("phylax: sigma: no rules loaded from {}; sigma disabled", cfg.sigma.rules_dir);
            None
        }
        Err(e) => {
            eprintln!("phylax: sigma load failed: {}; continuing without sigma", e);
            None
        }
    }
}

fn print_usage() {
    println!("Usage: phylax [--config FILE] [--learn] [IFACE] [IOC_FILE]");
    println!("       phylax [--config FILE] --replay CAPTURE.pcap");
    println!("       phylax --detect-profile");
    println!("       phylax doctor [--config FILE]");
}

fn run_doctor(cfg: &Config, config_path: Option<&Path>) {
    println!("phylax doctor");
    println!(
        "  config: {}",
        config_path.map(|p| p.display().to_string()).unwrap_or_else(|| "(built-in defaults)".to_string())
    );
    println!("  profile: {}", config::detect_profile());
    let iface = &cfg.capture.interface;
    let exists = std::ffi::CString::new(iface.as_str())
        .ok()
        .map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) } != 0)
        .unwrap_or(false);
    println!("  interface {}: {}", iface, if exists { "exists" } else { "MISSING" });
    println!("  capture workers: {}", cfg.capture.workers);
    match Command::new("nft").arg("--version").output() {
        Ok(o) if o.status.success() => {
            println!("  nft: {}", String::from_utf8_lossy(&o.stdout).trim());
        }
        Ok(_) => println!("  nft: present but --version failed"),
        Err(e) => println!("  nft: unavailable ({})", e),
    }
    let ioc_paths = ioc_paths_for(&cfg);
    if ioc_paths.is_empty() {
        println!("  ioc: none configured");
    } else {
        let loaded = load_iocs(&cfg);
        println!("  ioc: {} entries from {} feed file(s)", loaded.len(), ioc_paths.len());
    }
    match WebEngine::from_config(&cfg.web.crs) {
        Ok(e) => {
            let s = e.load_stats();
            println!(
                "  crs: {} rules ({} sec actions, {} skipped), paranoia level {}",
                e.rule_count(),
                s.actions,
                s.skipped,
                e.paranoia_level()
            );
            if let Some(ss) = e.shadow_load_stats() {
                println!(
                    "  shadow pack: {} rules ({} skipped)",
                    e.shadow_rule_count(),
                    ss.skipped
                );
            }
        }
        Err(e) => println!("  crs: ERROR {}", e),
    }
    println!(
        "  behavior: {} (max entities {}, fanout window {}s, beacon cv {})",
        if cfg.behavior.enabled { "enabled" } else { "disabled" },
        cfg.behavior.max_entities,
        cfg.behavior.fanout_window_s,
        cfg.behavior.beacon_max_cv
    );
    println!(
        "  correlation: {} (window {}s, min engines {}, min tactics {}, min sources {})",
        if cfg.correlation.enabled { "enabled" } else { "disabled" },
        cfg.correlation.window_s,
        cfg.correlation.min_engines,
        cfg.correlation.min_tactics,
        cfg.correlation.min_distinct_sources
    );
    if cfg.sigma.enabled {
        match SigmaEngine::from_config(&cfg.sigma) {
            Ok(s) => println!("  sigma: {} rules from {}", s.rule_count(), cfg.sigma.rules_dir),
            Err(e) => println!("  sigma: ERROR {}", e),
        }
    } else {
        println!("  sigma: disabled");
    }
    if cfg.yara.enabled {
        match YaraEngine::from_config(&cfg.yara) {
            Ok(y) => println!("  yara: {} rules from {}", y.rule_count(), cfg.yara.rules_dir),
            Err(e) => println!("  yara: ERROR {}", e),
        }
    } else {
        println!("  yara: disabled");
    }
    println!(
        "  admin: {}",
        if cfg.admin.enabled { cfg.admin.listen.as_str() } else { "disabled" }
    );
}

struct Router {
    shared: Arc<Shared>,
    sink: EventSink,
    response: Option<ResponseOrchestrator>,
    reject: Option<RejectController>,
    suppressions: SuppressionEngine,
    correlator: Correlator,
    rx: Receiver<Event>,
}

impl Router {
    fn sweep(&mut self) {
        if let Some(resp) = &mut self.response {
            resp.sweep(&mut self.sink);
            self.shared.counters.set_active_blocks(resp.active_blocks() as u64);
        }
        self.correlator.evict_idle();
        {
            let behavior = self.shared.behavior.lock().unwrap();
            self.shared
                .counters
                .set_behavior_entities(behavior.entity_count() as u64);
            self.shared.counters.set_behavior_pairs(behavior.pair_count() as u64);
        }
    }

    fn route(&mut self, mut ev: Event) {
        if let Some(log_it) = self.suppressions.matches(&ev) {
            self.shared.counters.inc_events_suppressed();
            if log_it {
                ev.signature_name = format!("[suppressed] {}", ev.signature_name);
                self.sink.emit(ev);
            }
            return;
        }
        let key = FlowKey {
            src: ev.src,
            dst: ev.dst,
            sport: ev.sport,
            dport: ev.dport,
            proto: ev.proto,
        };
        let category = ev.category.clone();
        let severity = ev.severity;
        let signature_id = ev.signature_id.clone();
        let method = ev.http_method.clone();
        let uri = ev.http_uri.clone();
        let tactic = correlate::tactic_for(&category, &ev.signature_id);

        let incidents = self.correlator.observe(
            ev.src,
            ev.dst,
            &ev.source_engine,
            &category,
            severity,
            tactic,
        );
        for hit in incidents {
            self.emit_incident(&key, &hit, &ev.src, &method, &uri);
        }

        let printed = self.sink.emit(ev);
        if printed {
            self.shared.counters.inc_events_emitted();
            let mut fx = self.shared.forensics.lock().unwrap();
            if fx.severity_enabled(severity) {
                if let Some(p) = fx.trigger(&key, &signature_id) {
                    eprintln!("phylax: forensic pcap written: {}", p.display());
                }
            }
        } else {
            self.shared.counters.inc_events_deduped();
            return;
        }
        let blockable = matches!(category.as_str(), "web_attack" | "ioc" | "sigma")
            || (category == "behavior" && self.shared.cfg.response.block_on_behavior);
        if let Some(rej) = &mut self.reject {
            let (fwd, rev) = {
                let seqs = self.shared.tcp_seqs.lock().unwrap();
                let rev_key = FlowKey { src: key.dst, dst: key.src, sport: key.dport, dport: key.sport, proto: 6 };
                let now = Instant::now();
                let f = seqs.get(&key).filter(|(_, t)| now.duration_since(*t).as_secs() < 300).map(|(s, _)| *s);
                let r = seqs.get(&rev_key).filter(|(_, t)| now.duration_since(*t).as_secs() < 300).map(|(s, _)| *s);
                (f, r)
            };
            if rej.on_event(&key, severity, &category, fwd, rev, &mut self.sink, self.shared.counters.rejects_counter()) {
                self.shared.counters.inc_rejects();
            }
        }
        if blockable {
            if let Some(resp) = &mut self.response {
                if resp.on_event(&key, severity, &category, &mut self.sink) {
                    self.shared.counters.inc_blocks();
                }
                self.shared.counters.set_active_blocks(resp.active_blocks() as u64);
            }
        }
    }

    fn emit_incident(
        &mut self,
        key: &FlowKey,
        hit: &IncidentHit,
        other: &std::net::IpAddr,
        method: &Option<String>,
        uri: &Option<String>,
    ) {
        let mut inc = base_event(key);
        inc.severity = Severity::High;
        inc.category = "incident".to_string();
        inc.source_engine = "correlator".to_string();
        inc.http_method = method.clone();
        inc.http_uri = uri.clone();
        inc.signature_id = hit.kind.to_string();
        inc.signature_name = incident_name(hit);
        // The incident is anchored on the entity the correlation axis observed.
        inc.src = hit.entity;
        if hit.kind == correlate::INCIDENT_FANOUT_ATTACK {
            inc.dst = *other;
        }
        self.shared.counters.inc_incidents();
        if self.sink.emit(inc) {
            self.shared.counters.inc_events_emitted();
        }
    }

    fn run(mut self) {
        self.sweep();
        loop {
            match self.rx.recv_timeout(Duration::from_millis(200)) {
                Ok(ev) => self.route(ev),
                Err(RecvTimeoutError::Timeout) => self.sweep(),
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
    }
}

fn threshold_rules(cfg: &Config) -> Vec<ThresholdRule> {
    cfg.thresholds
        .iter()
        .map(|t| ThresholdRule {
            signature_id: t.signature_id.clone(),
            track: match t.track.as_str() {
                "by_src" => ThresholdTrack::BySrc,
                "by_dst" => ThresholdTrack::ByDst,
                _ => ThresholdTrack::Global,
            },
            limit: t.limit,
            seconds: t.seconds,
        })
        .collect()
}

fn build_sink(cfg: &Config) -> EventSink {
    let mut sink = EventSink::new(
        DEDUPE_WINDOW,
        env::var("HOSTNAME").unwrap_or_else(|_| "unknown".to_string()),
        env!("CARGO_PKG_VERSION").to_string(),
        "crs-subset-v1".to_string(),
    );
    sink.set_thresholds(threshold_rules(cfg));
    if !cfg.output.alert_log.is_empty() {
        match sink.set_alert_log(Path::new(&cfg.output.alert_log)) {
            Ok(()) => eprintln!("phylax: alert log (fast.log format) -> {}", cfg.output.alert_log),
            Err(e) => eprintln!("phylax: alert log {}: {} (disabled)", cfg.output.alert_log, e),
        }
    }
    if !cfg.output.event_log.is_empty() {
        match sink.set_file_sink(Path::new(&cfg.output.event_log), cfg.output.rotate_mb, cfg.output.keep) {
            Ok(()) => eprintln!(
                "phylax: event log -> {} (rotate {} MiB, keep {})",
                cfg.output.event_log, cfg.output.rotate_mb, cfg.output.keep
            ),
            Err(e) => eprintln!("phylax: event log {}: {} (disabled)", cfg.output.event_log, e),
        }
    }
    if !cfg.output.syslog.is_empty() {
        match sink.set_syslog(&cfg.output.syslog) {
            Ok(()) => eprintln!("phylax: syslog -> {}", cfg.output.syslog),
            Err(e) => eprintln!("phylax: syslog {}: {} (disabled)", cfg.output.syslog, e),
        }
    }
    sink
}

fn load_yara_engine(cfg: &Config) -> Option<YaraEngine> {
    if !integrity_ok(cfg) {
        return None;
    }
    if !cfg.yara.enabled {
        return None;
    }
    match YaraEngine::from_config(&cfg.yara) {
        Ok(y) if !y.is_empty() => {
            eprintln!("phylax: yara loaded {} rules", y.rule_count());
            Some(y)
        }
        Ok(_) => {
            eprintln!("phylax: yara: no rules loaded from {}; yara disabled", cfg.yara.rules_dir);
            None
        }
        Err(e) => {
            eprintln!("phylax: yara load failed: {}; continuing without yara", e);
            None
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut config_path: Option<PathBuf> = None;
    let mut iface_arg: Option<String> = None;
    let mut ioc_arg: Option<String> = None;
    let mut detect_profile_flag = false;
    let mut learn = false;
    let mut doctor = false;
    let mut replay_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("phylax: --config needs a path");
                    std::process::exit(2);
                }
                config_path = Some(PathBuf::from(&args[i]));
            }
            "--replay" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("phylax: --replay needs a pcap file path");
                    std::process::exit(2);
                }
                replay_path = Some(PathBuf::from(&args[i]));
            }
            "--detect-profile" => detect_profile_flag = true,
            "--learn" => learn = true,
            "--doctor" | "doctor" => doctor = true,
            "--help" | "-h" => {
                print_usage();
                return;
            }
            other if other.starts_with('-') => {
                eprintln!("phylax: unknown flag {}", other);
                std::process::exit(2);
            }
            other => {
                if iface_arg.is_none() {
                    iface_arg = Some(other.to_string());
                } else if ioc_arg.is_none() {
                    ioc_arg = Some(other.to_string());
                } else {
                    eprintln!("phylax: unexpected argument {}", other);
                    std::process::exit(2);
                }
            }
        }
        i += 1;
    }

    if detect_profile_flag {
        println!("{}", config::detect_profile());
        return;
    }

    let mut cfg = match &config_path {
        Some(p) => match Config::load(p) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("phylax: config: {}", e);
                std::process::exit(1);
            }
        },
        None => Config::default(),
    };
    if let Some(iface) = iface_arg {
        cfg.capture.interface = iface;
    }
    if let Some(ioc) = ioc_arg {
        cfg.ioc.path = ioc;
    }
    let errors = cfg.validate();
    if !errors.is_empty() {
        eprintln!("phylax: invalid config: {}", errors.join("; "));
        std::process::exit(1);
    }

    if doctor {
        run_doctor(&cfg, config_path.as_deref());
        return;
    }

    let counters = Counters::new();
    let ready = Arc::new(AtomicBool::new(false));

    let engine = load_engine(&cfg);

    let ioc = load_iocs(&cfg);

    let yara = load_yara_engine(&cfg);
    counters.set_ioc_entries(ioc.len() as u64);

    let limits = HttpLimits {
        max_header_count: cfg.http.max_header_count,
        max_header_bytes: cfg.http.max_header_size_bytes,
        max_uri_bytes: cfg.http.max_uri_length_bytes,
        max_body_bytes: cfg.http.max_body_inspect_bytes,
        max_decompression_ratio: cfg.http.max_decompression_ratio,
        max_decompressed_bytes: cfg.http.max_decompressed_bytes,
    };

    let (tx, rx) = mpsc::sync_channel::<Event>(EVENT_QUEUE_CAP);
    let shared = Arc::new(Shared {
        cfg: cfg.clone(),
        limits,
        engine: RwLock::new(engine),
        ioc: RwLock::new(Arc::new(ioc)),
        anomaly: Mutex::new(AnomalyEngine::new(&cfg.anomaly)),
        behavior: Mutex::new(BehaviorEngine::new(&cfg.behavior)),
        sigma: Mutex::new(load_sigma_engine(&cfg)),
        yara: Mutex::new(yara),
        counters: counters.clone(),
        learn: if learn { Some(Mutex::new(HashMap::new())) } else { None },
        forensics: Mutex::new(ForensicRing::new(&cfg.forensics)),
        pdns: Mutex::new(PassiveDns::new(&cfg.pdns)),
        identity: Mutex::new(IdentityEngine::new(&cfg.identity)),
        proto_tracker: Mutex::new(ProtoTracker::new(16_384)),
        tcp_seqs: Mutex::new(HashMap::new()),
        baseline: Mutex::new(RobustBaseline::new()),
        online_ml: Mutex::new(MlOutlierEngine::new()),
        events: tx,
    });
    if replay_path.is_none() {
        threatfeed::spawn_poller(Arc::downgrade(&shared), cfg.threat_feeds.clone());
    }

    // Replay never enforces nftables blocks, even if response.enabled is true.
    let response = if cfg.response.enabled && !learn && replay_path.is_none() {
        let backend: Box<dyn BlockBackend> = Box::new(NftBackend::new(cfg.response.dry_run));
        Some(ResponseOrchestrator::new(cfg.response.clone(), vec![], backend))
    } else {
        None
    };
    let reject = if cfg.response.reject_enabled && !learn && replay_path.is_none() {
        Some(RejectController::new(
            cfg.response.clone(),
            Box::new(RawRejectBackend::new(cfg.response.dry_run)),
        ))
    } else {
        None
    };
    let router = Router {
        shared: shared.clone(),
        sink: build_sink(&cfg),
        response,
        reject,
        suppressions: SuppressionEngine::new(&cfg.suppressions),
        correlator: Correlator::new(cfg.correlation.clone()),
        rx,
    };
    thread::spawn(move || router.run());

    if let Some(path) = replay_path {
        run_replay(&path, shared, ready);
        return;
    }

    let iface = cfg.capture.interface.clone();
    let workers = cfg.capture.workers.max(1);
    let fanout = if workers > 1 { Some(FANOUT_GROUP) } else { None };
    let mut fds = Vec::with_capacity(workers);
    for _ in 0..workers {
        match open_capture(&iface, fanout) {
            Ok(fd) => fds.push(fd),
            Err(e) => {
                eprintln!("phylax: capture {}: {} (needs root/CAP_NET_RAW)", iface, e);
                std::process::exit(1);
            }
        }
    }

    if cfg.admin.enabled {
        match cfg.admin.listen.parse::<SocketAddr>() {
            Ok(addr) => match admin::serve(addr, counters.clone(), ready.clone()) {
                Ok(_) => eprintln!("phylax: admin on http://{}", addr),
                Err(e) => eprintln!("phylax: admin bind {}: {} (continuing without admin)", addr, e),
            },
            Err(e) => eprintln!("phylax: admin.listen invalid: {}", e),
        }
    }

    for fd in fds {
        let s = shared.clone();
        thread::spawn(move || run_worker(fd, s));
    }
    ready.store(true, Ordering::Relaxed);
    eprintln!("phylax: capturing on {} with {} worker(s)", iface, workers);
    if learn {
        eprintln!("phylax: --learn mode: blocking disabled, per-rule match counts printed every 10s");
    }

    static RELOAD: AtomicBool = AtomicBool::new(false);
    extern "C" fn on_sighup(_: libc::c_int) {
        RELOAD.store(true, Ordering::Relaxed);
    }
    let handler: extern "C" fn(libc::c_int) = on_sighup;
    unsafe {
        libc::signal(libc::SIGHUP, handler as usize);
    }

    let mut last_learn = Instant::now();
    loop {
        thread::sleep(Duration::from_millis(200));
        if RELOAD.swap(false, Ordering::Relaxed) {
            if !integrity_ok(&shared.cfg) {
                eprintln!("phylax: SIGHUP reload aborted by integrity check; keeping all previous rules");
            } else {
            match WebEngine::from_config(&shared.cfg.web.crs) {
                Ok(e) => {
                    let count = e.rule_count();
                    *shared.engine.write().unwrap() = Arc::new(e);
                    shared.counters.inc_rule_reloads();
                    eprintln!("phylax: reloaded rule pack: {} rules", count);
                }
                Err(e) => eprintln!("phylax: rule reload failed: {}; keeping previous rules", e),
            }
            *shared.sigma.lock().unwrap() = load_sigma_engine(&shared.cfg);
            *shared.yara.lock().unwrap() = load_yara_engine(&shared.cfg);
            let new_ioc = load_iocs(&shared.cfg);
            shared.counters.set_ioc_entries(new_ioc.len() as u64);
            *shared.ioc.write().unwrap() = Arc::new(new_ioc);
            eprintln!("phylax: reloaded sigma, yara and IOC feeds");
            }
        }
        {
            let mut a = shared.anomaly.lock().unwrap();
            a.evict_idle();
        }
        {
            let mut b = shared.behavior.lock().unwrap();
            b.evict_idle();
        }
        if let Some(learn_map) = &shared.learn {
            if last_learn.elapsed() >= Duration::from_secs(10) {
                let map = learn_map.lock().unwrap();
                if !map.is_empty() {
                    let mut entries: Vec<(&u32, &u64)> = map.iter().collect();
                    entries.sort_by_key(|(id, _)| **id);
                    let summary: Vec<String> = entries.iter().map(|(id, n)| format!("{}={}", id, n)).collect();
                    eprintln!("phylax: learn rule matches: {}", summary.join(" "));
                }
                last_learn = Instant::now();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn key(dport: u16) -> FlowKey {
        FlowKey {
            src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            sport: 40000,
            dport,
            proto: 6,
        }
    }

    fn pkt(dport: u16) -> PacketInfo<'static> {
        PacketInfo { key: key(dport), len: 40, tcp_seq: Some(1), tcp_flags: 0x18, payload: &[] }
    }

    #[test]
    fn flow_table_aggregates_and_caps() {
        let mut t = FlowTable::new(1, Duration::from_secs(300));
        let u = t.record(&pkt(80));
        assert!(u.is_new);
        assert!(u.evicted.is_none());
        let u = t.record(&pkt(80));
        assert!(!u.is_new);
        let f = t.flows.get(&key(80)).unwrap();
        assert_eq!((f.packets, f.bytes), (2, 80));
        assert!(flow_json(&key(80), f).contains("\"packets\":2"));

        let u = t.record(&pkt(443));
        assert!(u.is_new);
        assert!(u.evicted.is_some());
        assert_eq!(t.len(), 1);
        assert!(t.flows.contains_key(&key(443)));
    }

}
