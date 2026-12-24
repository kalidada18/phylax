//! Metadata-only Kerberos parser (RFC 4120, explicit tags, ASN.1 DER).
//! Handles TCP 4-byte length-prefixed records and raw UDP datagrams on port 88
//! (or magic-matched application tags). Never recurses deeper than 16 levels and
//! never allocates beyond bounded string/int collections.

use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Default)]
pub struct KerberosMeta {
    pub msg_type: u32,
    pub msg_name: &'static str,
    pub user: Option<String>,
    pub realm: Option<String>,
    pub service: Option<String>,
    pub error_code: Option<u32>,
    pub error_name: Option<&'static str>,
    pub etypes: Vec<u16>,
    pub rc4_only: bool,
    pub ticket_lifetime_s: Option<u64>,
}

pub fn msg_type_name(t: u32) -> &'static str {
    match t {
        10 => "AS-REQ",
        11 => "AS-REP",
        12 => "TGS-REQ",
        13 => "TGS-REP",
        14 => "AP-REQ",
        15 => "AP-REP",
        20 => "KRB-PRIV",
        21 => "KRB-CRED",
        22 => "KRB-SAFE",
        30 => "KRB-ERROR",
        _ => "UNKNOWN",
    }
}

pub fn error_name(code: u32) -> &'static str {
    match code {
        0 => "KDC_ERR_NONE",
        1 => "KDC_ERR_NIL",
        6 => "KDC_ERR_C_PRINCIPAL_UNKNOWN",
        7 => "KDC_ERR_S_PRINCIPAL_UNKNOWN",
        8 => "KDC_ERR_PRINCIPAL_NOT_UNIQUE",
        12 => "KDC_ERR_POLICY",
        13 => "KDC_ERR_BADOPTION",
        14 => "KDC_ERR_ETYPE_NOSUPP",
        16 => "KDC_ERR_BAD_TSTAMP",
        17 => "KDC_ERR_SKEW_TOO_GREAT",
        18 => "KDC_ERR_PREAUTH_FAILED",
        19 => "KDC_ERR_PREAUTH_REQUIRED_LEGACY",
        23 => "KDC_ERR_KEY_EXPIRED",
        24 => "KDC_ERR_PREAUTH_REQUIRED",
        25 => "KDC_ERR_USER_TO_USER_REQUIRED",
        37 => "KDC_ERR_REVOCATED",
        38 => "KDC_ERR_MUST_USE_USER2USER",
        60 => "KRB_AP_ERR_BAD_INTEGRITY",
        62 => "KRB_AP_ERR_TKT_EXPIRED",
        63 => "KRB_AP_ERR_TKT_NYV",
        _ => "KDC_ERR_OTHER",
    }
}

/// True for KRB-ERROR codes that represent failed credential attempts or unknown
/// principals (drives spray / brute-force detection). 24 (preauth required) is a
/// normal handshake step and must NOT count as a failure.
pub fn is_auth_failure_error(code: u32) -> bool {
    matches!(code, 6 | 18 | 23 | 37)
}

#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    val: &'a [u8],
}

fn read_tlv(data: &[u8]) -> Option<(Tlv<'_>, usize)> {
    if data.len() < 2 {
        return None;
    }
    let tag = data[0];
    if tag & 0x1f == 0x1f {
        return None; // multi-byte tags not used in fields we parse
    }
    let first_len = data[1];
    if first_len == 0x80 {
        return None; // indefinite length rejected
    }
    let (len, hdr_len) = if first_len < 0x80 {
        (first_len as usize, 2)
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        let mut v = 0usize;
        for b in &data[2..2 + n] {
            v = (v << 8) | (*b as usize);
        }
        (v, 2 + n)
    };
    if len > 4 * 1024 * 1024 {
        return None;
    }
    let end = hdr_len.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((Tlv { tag, val: &data[hdr_len..end] }, end))
}

fn children(data: &[u8]) -> Vec<Tlv<'_>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() && out.len() < 64 {
        match read_tlv(&data[pos..]) {
            Some((t, used)) if used > 0 => {
                out.push(t);
                pos += used;
            }
            _ => break,
        }
    }
    out
}

fn find_ctx<'a>(items: &[Tlv<'a>], num: u8) -> Option<Tlv<'a>> {
    let want = 0xa0u8.saturating_add(num);
    items.iter().find(|t| t.tag == want).copied()
}

fn unwrap_inner<'a>(t: &Tlv<'a>) -> Tlv<'a> {
    read_tlv(t.val).map(|(inner, _)| inner).unwrap_or(*t)
}

fn ctx_u32(t: &Tlv<'_>) -> Option<u32> {
    let inner = if t.tag >= 0xa0 && t.tag <= 0xbf {
        unwrap_inner(t)
    } else {
        *t
    };
    if inner.val.is_empty() || inner.val.len() > 4 {
        return None;
    }
    let mut v: u32 = 0;
    for b in inner.val {
        v = (v << 8) | (*b as u32);
    }
    Some(v)
}

fn decode_str_bytes(tag: u8, val: &[u8]) -> Option<String> {
    if !matches!(tag, 0x1b | 0x1a | 0x0c | 0x16 | 0x04 | 0x1e) {
        return None;
    }
    let s = if tag == 0x1e {
        if val.len() % 2 != 0 {
            return None;
        }
        let units: Vec<u16> = val
            .chunks_exact(2)
            .map(|p| u16::from_be_bytes([p[0], p[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(val).into_owned()
    };
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();
    if cleaned.is_empty() { None } else { Some(cleaned) }
}

fn ctx_string(t: &Tlv<'_>) -> Option<String> {
    if t.tag >= 0xa0 && t.tag <= 0xbf {
        let inner = unwrap_inner(t);
        decode_str_bytes(inner.tag, inner.val)
    } else {
        decode_str_bytes(t.tag, t.val)
    }
}

/// PrincipalName explicit encoding: [0] name-type, [1] SEQUENCE OF KerberosString.
fn parse_principal(t: &Tlv<'_>, depth: u8) -> Option<String> {
    if depth > 12 {
        return None;
    }
    let seq = unwrap_inner(t);
    let fields = children(seq.val);
    let name_seq = find_ctx(&fields, 1).map(|c| unwrap_inner(&c)).unwrap_or(seq);
    let mut parts = Vec::new();
    for s in children(name_seq.val) {
        if parts.len() >= 8 {
            break;
        }
        if let Some(p) = decode_str_bytes(s.tag, s.val) {
            parts.push(p);
        }
    }
    if parts.is_empty() { None } else { Some(parts.join("/")) }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_gentime(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 15 || b[b.len() - 1] != b'Z' {
        return None;
    }
    let num = |a: usize, z: usize| -> Option<i64> { std::str::from_utf8(b.get(a..z)?).ok()?.parse().ok() };
    let (y, mo, d) = (num(0, 4)?, num(4, 6)?, num(6, 8)?);
    let (h, mi, sec) = (num(8, 10)?, num(10, 12)?, num(12, 14)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3_600 + mi * 60 + sec)
}

fn ctx_time_epoch(t: &Tlv<'_>) -> Option<i64> {
    let inner = if t.tag >= 0xa0 && t.tag <= 0xbf { unwrap_inner(t) } else { *t };
    if inner.tag != 0x18 {
        return None;
    }
    let s = std::str::from_utf8(inner.val).ok()?;
    parse_gentime(s)
}

fn now_epoch_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Parse a single Kerberos message. Accepts raw ASN.1 starting with the
/// application tag (0x6a..=0x70, 0x7e) or a 4-byte big-endian TCP length prefix.
pub fn parse_kerberos_message(data: &[u8]) -> Option<KerberosMeta> {
    let body = if data.len() >= 8 && data[4] != 0 {
        let prefix_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
        if prefix_len == data.len() - 4 && is_kerb_app_tag(data[4]) {
            &data[4..]
        } else {
            data
        }
    } else {
        data
    };
    if body.is_empty() || !is_kerb_app_tag(body[0]) {
        return None;
    }
    let (outer, _) = read_tlv(body)?;
    let msg_type_from_tag: u32 = match outer.tag {
        0x6a => 10,
        0x6b => 11,
        0x6c => 12,
        0x6d => 13,
        0x6e => 14,
        0x6f => 15,
        0x70 => 16,
        0x7e => 30,
        _ => return None,
    };

    let top_seq = unwrap_inner(&outer);
    if top_seq.tag != 0x30 {
        return None;
    }
    let fields = children(top_seq.val);

    // KRB-ERROR uses 1-based message field indices (msg-type is [1]), KDC-REQ uses [2].
    let mut msg_type = msg_type_from_tag;
    let msg_field_num = if msg_type == 30 { 1 } else { 2 };
    if let Some(mt) = find_ctx(&fields, msg_field_num).and_then(|t| ctx_u32(&t)) {
        msg_type = mt;
    }

    let mut meta = KerberosMeta {
        msg_type,
        msg_name: msg_type_name(msg_type),
        ..Default::default()
    };

    match msg_type {
        10 | 12 => {
            // KDC-REQ: req-body[4] -> SEQUENCE -> fields [0..]
            let body_field = find_ctx(&fields, 4).map(|t| unwrap_inner(&t));
            if let Some(bf) = body_field {
                if bf.tag == 0x30 {
                    let bf_items = children(bf.val);
                    if let Some(cn) = find_ctx(&bf_items, 1) {
                        meta.user = parse_principal(&cn, 0);
                    }
                    if let Some(rl) = find_ctx(&bf_items, 2).and_then(|t| ctx_string(&t)) {
                        meta.realm = Some(rl);
                    }
                    if let Some(sn) = find_ctx(&bf_items, 3) {
                        meta.service = parse_principal(&sn, 0);
                    }
                    let from_s = find_ctx(&bf_items, 4).and_then(|t| ctx_time_epoch(&t));
                    let till_s = find_ctx(&bf_items, 5).and_then(|t| ctx_time_epoch(&t));
                    if let Some(till) = till_s {
                        let start = from_s.unwrap_or_else(now_epoch_s);
                        if till > start {
                            meta.ticket_lifetime_s = Some((till - start) as u64);
                        }
                    }
                    if let Some(et) = find_ctx(&bf_items, 8) {
                        let seq = unwrap_inner(&et);
                        for item in children(seq.val) {
                            if meta.etypes.len() >= 32 {
                                break;
                            }
                            if let Some(v) = ctx_u32(&item) {
                                if let Ok(v16) = u16::try_from(v) {
                                    meta.etypes.push(v16);
                                }
                            }
                        }
                    }
                }
            }
        }
        30 => {
            // KRB-ERROR: error-code[6], crealm[7], cname[8], realm[9]
            meta.error_code = find_ctx(&fields, 6).and_then(|t| ctx_u32(&t));
            if let Some(ec) = meta.error_code {
                meta.error_name = Some(error_name(ec));
            }
            meta.user = find_ctx(&fields, 8).and_then(|t| parse_principal(&t, 0));
            meta.realm = find_ctx(&fields, 7)
                .and_then(|t| ctx_string(&t))
                .or_else(|| find_ctx(&fields, 9).and_then(|t| ctx_string(&t)));
            meta.service = find_ctx(&fields, 10).and_then(|t| parse_principal(&t, 0));
        }
        11 | 13 => {
            // AS-REP / TGS-REP: crealm[3], cname[4]
            if let Some(cn) = find_ctx(&fields, 4) {
                meta.user = parse_principal(&cn, 0);
            }
            if let Some(rl) = find_ctx(&fields, 3).and_then(|t| ctx_string(&t)) {
                meta.realm = Some(rl);
            }
        }
        _ => {}
    }

    meta.rc4_only = !meta.etypes.is_empty()
        && meta.etypes.contains(&23)
        && !meta.etypes.iter().any(|e| matches!(e, 16 | 17 | 18 | 19 | 24));

    Some(meta)
}

pub fn is_kerb_app_tag(b: u8) -> bool {
    matches!(b, 0x6a..=0x70 | 0x7e)
}

/// Bounded per-direction buffer for TCP Kerberos (4-byte big-endian record length).
pub struct KerberosTcpStream {
    pub buf: Vec<u8>,
}

impl Default for KerberosTcpStream {
    fn default() -> Self {
        Self::new()
    }
}

impl KerberosTcpStream {
    pub fn new() -> Self {
        KerberosTcpStream { buf: Vec::new() }
    }

    pub fn feed(&mut self, data: &[u8]) -> Vec<KerberosMeta> {
        if self.buf.len() >= 262_144 {
            return Vec::new();
        }
        let room = 262_144 - self.buf.len();
        self.buf.extend_from_slice(&data[..data.len().min(room)]);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < 4 {
                break;
            }
            let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
            if len < 4 || len > 262_144 {
                self.buf.clear();
                break;
            }
            if self.buf.len() < 4 + len {
                break;
            }
            let record: Vec<u8> = self.buf[4..4 + len].to_vec();
            self.buf.drain(..4 + len);
            if let Some(m) = parse_kerberos_message(&record) {
                out.push(m);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        if val.len() < 128 {
            v.push(val.len() as u8);
        } else {
            v.push(0x81);
            v.push(val.len() as u8);
        }
        v.extend_from_slice(val);
        v
    }

    fn ctx(n: u8, inner: &[u8]) -> Vec<u8> {
        tlv(0xa0 + n, inner)
    }

    fn int_tlv(n: u8, v: u8) -> Vec<u8> {
        ctx(n, &tlv(0x02, &[v]))
    }

    fn gstr(n: u8, s: &str) -> Vec<u8> {
        ctx(n, &tlv(0x1b, s.as_bytes()))
    }

    fn principal(n: u8, parts: &[&str]) -> Vec<u8> {
        let mut seq_parts = Vec::new();
        for p in parts {
            seq_parts.extend_from_slice(&tlv(0x1b, p.as_bytes()));
        }
        let mut pn = int_tlv(0, 1);
        pn.extend_from_slice(&ctx(1, &tlv(0x30, &seq_parts)));
        ctx(n, &tlv(0x30, &pn))
    }

    fn gentime(n: u8, s: &str) -> Vec<u8> {
        ctx(n, &tlv(0x18, s.as_bytes()))
    }

    fn kdc_req(app_tag: u8, msg_type: u8, user: &str, service: &str, etypes: &[u8]) -> Vec<u8> {
        let mut et = Vec::new();
        for e in etypes {
            et.extend_from_slice(&tlv(0x02, &[*e]));
        }
        let mut body = Vec::new();
        body.extend_from_slice(&principal(1, &[user]));
        body.extend_from_slice(&gstr(2, "CORP.LOCAL"));
        body.extend_from_slice(&principal(3, &[service, "CORP.LOCAL"]));
        body.extend_from_slice(&gentime(5, "20261224120000Z"));
        body.extend_from_slice(&gentime(4, "20261224020000Z"));
        body.extend_from_slice(&ctx(8, &tlv(0x30, &et)));

        let mut req = int_tlv(1, 5);
        req.extend_from_slice(&int_tlv(2, msg_type));
        req.extend_from_slice(&ctx(4, &tlv(0x30, &body)));
        tlv(app_tag, &tlv(0x30, &req))
    }

    #[test]
    fn parses_as_req_tcp_framing_etypes_and_lifetime() {
        let msg = kdc_req(0x6a, 10, "alice", "krbtgt", &[18, 23, 3]);
        let mut tcp = Vec::new();
        tcp.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        tcp.extend_from_slice(&msg);

        let mut s = KerberosTcpStream::new();
        assert!(s.feed(&tcp[..20]).is_empty());
        let out = s.feed(&tcp[20..]);
        assert_eq!(out.len(), 1);
        let m = &out[0];
        assert_eq!(m.msg_name, "AS-REQ");
        assert_eq!(m.user.as_deref(), Some("alice"));
        assert_eq!(m.realm.as_deref(), Some("CORP.LOCAL"));
        assert_eq!(m.service.as_deref(), Some("krbtgt/CORP.LOCAL"));
        assert_eq!(m.etypes, vec![18, 23, 3]);
        assert!(!m.rc4_only);
        assert_eq!(m.ticket_lifetime_s, Some(10 * 3600));
    }

    #[test]
    fn rc4_only_as_req_flagged() {
        let msg = kdc_req(0x6a, 10, "bob", "krbtgt", &[23]);
        let m = parse_kerberos_message(&msg).expect("parse as-req");
        assert!(m.rc4_only);
    }

    #[test]
    fn krb_error_preauth_failed_and_principal_unknown() {
        for (code, user, is_fail) in [
            (18u8, "alice", true),
            (6u8, "ghost", true),
            (24u8, "alice", false),
        ] {
            let mut e = int_tlv(0, 5);
            e.extend_from_slice(&int_tlv(1, 30));
            e.extend_from_slice(&int_tlv(6, code));
            e.extend_from_slice(&gstr(7, "CORP.LOCAL"));
            e.extend_from_slice(&principal(8, &[user]));
            let wire = tlv(0x7e, &tlv(0x30, &e));
            let m = parse_kerberos_message(&wire).expect("parse krb-error");
            assert_eq!(m.msg_name, "KRB-ERROR");
            assert_eq!(m.error_code, Some(code as u32));
            assert_eq!(m.user.as_deref(), Some(user));
            assert_eq!(is_auth_failure_error(m.error_code.unwrap()), is_fail);
        }
    }

    #[test]
    fn malformed_der_never_panics() {
        assert!(parse_kerberos_message(&[]).is_none());
        assert!(parse_kerberos_message(&[0x6a, 0x80, 0x00]).is_none());
        assert!(parse_kerberos_message(&[0x6a, 0x82, 0xff]).is_none());
        assert!(parse_kerberos_message(b"GET / HTTP/1.1\r\n\r\n").is_none());
    }
}
