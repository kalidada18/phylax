//! Port-aware and magic-based protocol metadata dispatch for SMB, Kerberos, RDP and SSH.
//! Per-worker-friendly bounded buffering (metadata headers only, capped per flow and
//! with a global entry cap + idle eviction). Does not touch HTTP/TLS reassembly.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::identity::AuthEvent;
use crate::kerberos::{KerberosMeta, KerberosTcpStream};
use crate::packet::FlowKey;
use crate::rdp::{looks_like_rdp, parse_rdp, RdpMeta};
use crate::smb::{looks_like_smb, SmbMeta, SmbStream};
use crate::ssh::{looks_like_ssh, parse_ssh_banner, SshBanner};

#[derive(Clone, Debug)]
pub enum ProtoEvent {
    Smb(SmbMeta),
    Kerberos(KerberosMeta),
    Rdp(RdpMeta),
    Ssh { banner: SshBanner, from_client: bool },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Unknown,
    Smb,
    Kerb,
    Rdp,
    Ssh,
    Ignore,
}

struct ConnProto {
    last_seen: Instant,
    next_seq: Option<u32>,
    kind: Kind,
    buf: Vec<u8>,
    smb: SmbStream,
    kerb: KerberosTcpStream,
    rdp_done: bool,
    ssh_done: bool,
}

impl ConnProto {
    fn new(kind: Kind, now: Instant) -> Self {
        ConnProto {
            last_seen: now,
            next_seq: None,
            kind,
            buf: Vec::new(),
            smb: SmbStream::new(),
            kerb: KerberosTcpStream::new(),
            rdp_done: false,
            ssh_done: false,
        }
    }

    fn process_payload(
        &mut self,
        data: &[u8],
        is_client_side: bool,
        out: &mut Vec<ProtoEvent>,
    ) {
        match self.kind {
            Kind::Ignore => {}
            Kind::Smb => {
                for m in self.smb.feed(data) {
                    out.push(ProtoEvent::Smb(m));
                }
            }
            Kind::Kerb => {
                for m in self.kerb.feed(data) {
                    out.push(ProtoEvent::Kerberos(m));
                }
            }
            Kind::Rdp => {
                if !self.rdp_done {
                    if self.buf.len() < 8192 {
                        let room = 8192 - self.buf.len();
                        self.buf.extend_from_slice(&data[..data.len().min(room)]);
                    }
                    if let Some(m) = parse_rdp(&self.buf) {
                        self.rdp_done = true;
                        out.push(ProtoEvent::Rdp(m));
                    } else if self.buf.len() >= 8192 {
                        self.rdp_done = true;
                        self.buf.clear();
                    }
                }
            }
            Kind::Ssh => {
                if !self.ssh_done {
                    if self.buf.len() < 256 {
                        let room = 256 - self.buf.len();
                        self.buf.extend_from_slice(&data[..data.len().min(room)]);
                    }
                    match parse_ssh_banner(&self.buf) {
                        Some(Ok(b)) => {
                            self.ssh_done = true;
                            out.push(ProtoEvent::Ssh { banner: b, from_client: is_client_side });
                        }
                        Some(Err(())) => self.ssh_done = true,
                        None => {}
                    }
                }
            }
            Kind::Unknown => {
                if self.buf.len() < 4096 {
                    let room = 4096 - self.buf.len();
                    self.buf.extend_from_slice(&data[..data.len().min(room)]);
                }
                self.detect_unknown(out, is_client_side);
            }
        }
    }

    fn detect_unknown(&mut self, out: &mut Vec<ProtoEvent>, is_client_side: bool) {
        let b = &self.buf[..];
        let pending_len = self.buf.len();

        let is_ssh = looks_like_ssh(b);
        let is_rdp = looks_like_rdp(b);
        let is_smb = looks_like_smb(b);
        let is_kerb = detect_tcp_kerberos(b);

        let new_kind = if is_ssh {
            Some(Kind::Ssh)
        } else if is_rdp {
            Some(Kind::Rdp)
        } else if is_smb {
            Some(Kind::Smb)
        } else if is_kerb {
            Some(Kind::Kerb)
        } else {
            None
        };

        if let Some(k) = new_kind {
            self.kind = k;
            let saved = std::mem::take(&mut self.buf);
            self.process_payload(&saved, is_client_side, out);
            return;
        }

        if pending_len < 32 {
            return;
        }
        self.kind = Kind::Ignore;
        self.buf.clear();
    }
}

fn detect_tcp_kerberos(b: &[u8]) -> bool {
    if b.len() < 6 {
        return false;
    }
    if b[0] == 0 && b[1] == 0 {
        let len = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
        if len >= 5 && len <= 65_536 && matches!(b[4], 0x6a | 0x6c | 0x6e) {
            return true;
        }
    }
    false
}

fn port_kind(key: &FlowKey) -> Kind {
    let lo = key.sport.min(key.dport);
    let hi = key.sport.max(key.dport);
    if lo == 139 || lo == 445 || hi == 139 || hi == 445 {
        Kind::Smb
    } else if lo == 3389 || hi == 3389 {
        Kind::Rdp
    } else if lo == 22 || hi == 22 {
        Kind::Ssh
    } else if lo == 88 || hi == 88 {
        Kind::Kerb
    } else {
        Kind::Unknown
    }
}

pub struct ProtoTracker {
    max_conns: usize,
    idle: Duration,
    conns: HashMap<FlowKey, ConnProto>,
    last_sweep: Instant,
}

impl ProtoTracker {
    pub fn new(max_conns: usize) -> Self {
        Self {
            max_conns: max_conns.max(1),
            idle: Duration::from_secs(120),
            conns: HashMap::new(),
            last_sweep: Instant::now(),
        }
    }

    pub fn feed(
        &mut self,
        key: &FlowKey,
        is_client_side: bool,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<ProtoEvent> {
        if key.proto != 6 || (payload.is_empty() && flags & 0x07 == 0) {
            return Vec::new();
        }
        let now = Instant::now();
        if now.duration_since(self.last_sweep) >= Duration::from_secs(30) {
            self.evict_idle(now);
        }

        if !self.conns.contains_key(key) {
            if payload.is_empty() {
                return Vec::new();
            }
            if self.conns.len() >= self.max_conns {
                if let Some(oldest) = self.conns.iter().min_by_key(|(_, c)| c.last_seen).map(|(k, _)| *k) {
                    self.conns.remove(&oldest);
                }
            }
            self.conns.insert(*key, ConnProto::new(port_kind(key), now));
        }

        let mut out = Vec::new();
        let mut remove = false;
        if let Some(c) = self.conns.get_mut(key) {
            c.last_seen = now;
            if flags & 0x02 != 0 {
                if c.next_seq.is_none() {
                    c.next_seq = Some(seq.wrapping_add(1));
                }
                if payload.is_empty() {
                    return Vec::new();
                }
            }
            if payload.is_empty() {
                if flags & 0x05 != 0 {
                    remove = true;
                }
            } else {
                let (skip, accepted): (usize, &[u8]) = match c.next_seq {
                    None => {
                        c.next_seq = Some(seq.wrapping_add(payload.len() as u32));
                        (0, payload)
                    }
                    Some(next) => {
                        let diff = seq.wrapping_sub(next) as i32;
                        if diff > 0 {
                            (0, &[])
                        } else {
                            let skip = diff.unsigned_abs() as usize;
                            let skip = skip.min(payload.len());
                            c.next_seq = Some(next.wrapping_add((payload.len() - skip) as u32));
                            (skip, &payload[skip..])
                        }
                    }
                };
                let _ = skip;
                if !accepted.is_empty() {
                    c.process_payload(accepted, is_client_side, &mut out);
                }
                if flags & 0x01 != 0 {
                    remove = true;
                }
            }
        }
        if remove {
            self.conns.remove(key);
        }
        out
    }

    fn evict_idle(&mut self, now: Instant) {
        self.conns.retain(|_, c| now.duration_since(c.last_seen) < self.idle);
        self.last_sweep = now;
    }
}

fn base_fields(key: &FlowKey, transport: &str) -> HashMap<String, String> {
    let mut f = HashMap::new();
    f.insert("src_ip".to_string(), key.src.to_string());
    f.insert("dst_ip".to_string(), key.dst.to_string());
    f.insert("src_port".to_string(), key.sport.to_string());
    f.insert("dst_port".to_string(), key.dport.to_string());
    f.insert("c-port".to_string(), key.sport.to_string());
    f.insert("s-port".to_string(), key.dport.to_string());
    f.insert("protocol".to_string(), transport.to_string());
    f.insert("network.transport".to_string(), transport.to_string());
    f
}

pub fn smb_fields(key: &FlowKey, m: &SmbMeta) -> HashMap<String, String> {
    let mut f = base_fields(key, "tcp");
    f.insert("smb_command".to_string(), m.command.to_string());
    f.insert("smb_command_id".to_string(), m.command_id.to_string());
    f.insert(
        "smb_is_response".to_string(),
        if m.is_response { "true" } else { "false" }.to_string(),
    );
    f.insert("smb_session_id".to_string(), m.session_id.to_string());
    f.insert("smb_tree_id".to_string(), m.tree_id.to_string());
    f.insert("smb_message_id".to_string(), m.message_id.to_string());
    if let Some(st) = m.status {
        f.insert("smb_status_code".to_string(), format!("0x{:08X}", st));
    }
    if let Some(ref sn) = m.status_name {
        f.insert("smb_status".to_string(), sn.clone());
    }
    if let Some(ref s) = m.share {
        f.insert("smb_share".to_string(), s.clone());
    }
    if let Some(ref p) = m.pipe {
        f.insert("smb_pipe".to_string(), p.clone());
    }
    if let Some(ref fl) = m.file {
        f.insert("smb_file".to_string(), fl.clone());
    }
    if let Some(ref u) = m.user {
        f.insert("smb_user".to_string(), u.clone());
        f.insert("username".to_string(), u.clone());
    }
    if let Some(ref d) = m.domain {
        f.insert("smb_domain".to_string(), d.clone());
    }
    f
}

pub fn smb_auth_events(key: &FlowKey, m: &SmbMeta) -> Vec<AuthEvent> {
    let (c_ip, s_ip, s_port) = if m.is_response {
        (key.dst, key.src, key.sport)
    } else {
        (key.src, key.dst, key.dport)
    };
    let mut out = Vec::new();
    if let Some((ref u, ok)) = m.session_auth {
        out.push(AuthEvent {
            src_ip: c_ip,
            dst_ip: s_ip,
            dst_port: s_port,
            protocol: "smb",
            account: u.clone(),
            success: Some(ok),
            service: None,
        });
    }
    if !m.is_response {
        if let Some(ref u) = m.user {
            let svc = m
                .pipe
                .as_ref()
                .map(|p| format!("pipe:{}", p))
                .or_else(|| m.share.clone());
            if let Some(s) = svc {
                out.push(AuthEvent {
                    src_ip: c_ip,
                    dst_ip: s_ip,
                    dst_port: s_port,
                    protocol: "smb",
                    account: u.clone(),
                    success: None,
                    service: Some(s),
                });
            }
        }
    }
    out
}

pub fn kerberos_fields(key: &FlowKey, transport: &str, m: &KerberosMeta) -> HashMap<String, String> {
    let mut f = base_fields(key, transport);
    f.insert("kerberos_msg_type".to_string(), m.msg_name.to_string());
    f.insert("kerberos_msg_type_id".to_string(), m.msg_type.to_string());
    if let Some(ref u) = m.user {
        f.insert("kerberos_user".to_string(), u.clone());
        f.insert("username".to_string(), u.clone());
    }
    if let Some(ref r) = m.realm {
        f.insert("kerberos_realm".to_string(), r.clone());
    }
    if let Some(ref s) = m.service {
        f.insert("kerberos_service".to_string(), s.clone());
    }
    if let Some(en) = m.error_name {
        f.insert("kerberos_error".to_string(), en.to_string());
    }
    if let Some(ec) = m.error_code {
        f.insert("kerberos_error_code".to_string(), ec.to_string());
    }
    if !m.etypes.is_empty() {
        let joined = m
            .etypes
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join(",");
        f.insert("kerberos_etype".to_string(), joined);
    }
    if m.rc4_only {
        f.insert("kerberos_rc4_only".to_string(), "true".to_string());
    }
    if let Some(life) = m.ticket_lifetime_s {
        f.insert("kerberos_ticket_lifetime".to_string(), life.to_string());
    }
    f
}

pub fn rdp_fields(key: &FlowKey, m: &RdpMeta) -> HashMap<String, String> {
    let mut f = base_fields(key, "tcp");
    if let Some(ref c) = m.cookie {
        f.insert("rdp_cookie".to_string(), c.clone());
        f.insert("username".to_string(), c.clone());
    }
    if !m.protocol_neg.is_empty() {
        f.insert("rdp_protocol_neg".to_string(), m.protocol_neg.clone());
    }
    if let Some(req) = m.requested_protocols {
        f.insert("rdp_requested_protocols".to_string(), req.to_string());
    }
    if let Some(sel) = m.selected_protocol {
        let label = match sel {
            0 => "rdp",
            1 => "ssl",
            2 => "credssp",
            4 => "rdstls",
            _ => "other",
        };
        f.insert("rdp_selected_protocol".to_string(), label.to_string());
    }
    f.insert(
        "rdp_is_confirm".to_string(),
        if m.is_confirm { "true" } else { "false" }.to_string(),
    );
    f.insert(
        "rdp_legacy_only".to_string(),
        if m.legacy_only { "true" } else { "false" }.to_string(),
    );
    f.insert(
        "rdp_legacy_selected".to_string(),
        if m.legacy_selected { "true" } else { "false" }.to_string(),
    );
    f
}

pub fn ssh_fields(key: &FlowKey, b: &SshBanner, from_client: bool) -> HashMap<String, String> {
    let mut f = base_fields(key, "tcp");
    f.insert("ssh_banner".to_string(), b.banner.clone());
    f.insert("ssh_protocol_version".to_string(), b.protocol_version.clone());
    if from_client {
        f.insert("ssh_client_version".to_string(), b.software.clone());
    } else {
        f.insert("ssh_server_version".to_string(), b.software.clone());
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn k(sport: u16, dport: u16) -> FlowKey {
        FlowKey {
            src: "192.0.2.1".parse::<IpAddr>().unwrap(),
            dst: "192.0.2.2".parse::<IpAddr>().unwrap(),
            sport,
            dport,
            proto: 6,
        }
    }

    #[test]
    fn ssh_banner_reassembled_on_nonstandard_port() {
        let mut t = ProtoTracker::new(16);
        let key = k(45000, 2222);
        assert!(t.feed(&key, true, 100, 0x18, b"SS").is_empty());
        assert!(t.feed(&key, true, 102, 0x18, b"H-2.0-Nm").is_empty());
        let out = t.feed(&key, true, 110, 0x18, b"apNSE_7.94\r\n");
        assert_eq!(out.len(), 1);
        match &out[0] {
            ProtoEvent::Ssh { banner, from_client } => {
                assert!(*from_client);
                assert_eq!(banner.software, "NmapNSE_7.94");
            }
            other => panic!("unexpected event {:?}", other),
        }
        // No duplicate on retransmission
        assert!(t.feed(&key, true, 102, 0x18, b"H-2.0-NmapNSE_7.94\r\n").is_empty());
    }

    #[test]
    fn http_traffic_on_unknown_port_is_ignored_quickly() {
        let mut t = ProtoTracker::new(16);
        let key = k(51000, 8080);
        let http = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(t.feed(&key, true, 1, 0x18, http).is_empty());
        assert_eq!(t.conns.get(&key).map(|c| c.kind), Some(Kind::Ignore));
        assert!(t.conns.get(&key).map(|c| c.buf.is_empty()).unwrap_or(false));
    }
}
