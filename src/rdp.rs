//! RDP metadata parser: TPKT (RFC 1006) + X.224 Connection Request/Confirm,
//! mstshash cookie username and RDP Negotiation Request/Response security layer.

#[derive(Clone, Debug, Default)]
pub struct RdpMeta {
    pub is_confirm: bool,
    pub cookie: Option<String>,
    pub requested_protocols: Option<u32>,
    pub selected_protocol: Option<u32>,
    pub protocol_neg: String,
    pub legacy_only: bool,
    pub legacy_selected: bool,
}

pub fn looks_like_rdp(data: &[u8]) -> bool {
    data.len() >= 6
        && data[0] == 3
        && data[1] == 0
        && (data[5] == 0xe0 || data[5] == 0xd0)
}

pub fn parse_rdp(data: &[u8]) -> Option<RdpMeta> {
    if !looks_like_rdp(data) || data.len() < 11 {
        return None;
    }
    let tpkt_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if tpkt_len < 11 || tpkt_len > data.len() || tpkt_len > 8192 {
        return None;
    }
    let pdu = &data[..tpkt_len];
    let is_confirm = pdu[5] == 0xd0;

    let mut meta = RdpMeta {
        is_confirm,
        ..Default::default()
    };

    if !is_confirm {
        if let Some(pos) = find_subslice_ascii_ci(pdu, b"mstshash=") {
            let start = pos + 9;
            let end = pdu[start..]
                .iter()
                .position(|b| *b == b'\r' || *b == b'\n' || *b == b';' || *b < 0x20)
                .map(|rel| start + rel)
                .unwrap_or(pdu.len());
            let cookie: String = String::from_utf8_lossy(&pdu[start..end])
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect();
            if !cookie.is_empty() {
                meta.cookie = Some(cookie);
            }
        }
        if let Some(protocols) = find_neg_block(pdu, 1) {
            meta.requested_protocols = Some(protocols);
            meta.legacy_only = protocols == 0;
            meta.protocol_neg = describe_requested(protocols);
        }
    } else if let Some(selected) = find_neg_block(pdu, 2) {
        meta.selected_protocol = Some(selected);
        meta.legacy_selected = selected == 0;
        meta.protocol_neg = selected_name(selected).to_string();
    }

    Some(meta)
}

fn find_subslice_ascii_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

fn find_neg_block(pdu: &[u8], kind: u8) -> Option<u32> {
    let last = pdu.len().min(128);
    for i in 6..last.saturating_sub(7) {
        if pdu[i] == kind && pdu[i + 2] == 8 && pdu[i + 3] == 0 {
            return Some(u32::from_le_bytes([
                pdu[i + 4],
                pdu[i + 5],
                pdu[i + 6],
                pdu[i + 7],
            ]));
        }
    }
    None
}

fn selected_name(v: u32) -> &'static str {
    match v {
        0 => "rdp",
        1 => "ssl",
        2 => "credssp",
        4 => "rdstls",
        _ => "other",
    }
}

fn describe_requested(mask: u32) -> String {
    if mask == 0 {
        return "rdp".to_string();
    }
    let mut parts = Vec::new();
    if mask & 1 != 0 {
        parts.push("ssl");
    }
    if mask & 2 != 0 {
        parts.push("credssp");
    }
    if mask & 4 != 0 {
        parts.push("rdstls");
    }
    if mask & 8 != 0 {
        parts.push("hybrid_ex");
    }
    if parts.is_empty() {
        format!("0x{:x}", mask)
    } else {
        parts.join(",")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cr_with_cookie(cookie: &str, neg: Option<u32>) -> Vec<u8> {
        let mut inner = Vec::new();
        if !cookie.is_empty() {
            inner.extend_from_slice(format!("Cookie: mstshash={}\r\n", cookie).as_bytes());
        }
        if let Some(proto) = neg {
            inner.extend_from_slice(&[1, 0, 8, 0]);
            inner.extend_from_slice(&proto.to_le_bytes());
        }
        let li = (inner.len() + 6) as u8;
        let mut x224 = vec![li, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00];
        x224.extend_from_slice(&inner);
        let total = (4 + x224.len()) as u16;
        let mut v = vec![3, 0, (total >> 8) as u8, total as u8];
        v.extend_from_slice(&x224);
        v
    }

    #[test]
    fn rdp_cr_cookie_and_legacy_negotiation() {
        let cr = cr_with_cookie("alice", Some(0));
        let m = parse_rdp(&cr).expect("parse rdp cr");
        assert!(!m.is_confirm);
        assert_eq!(m.cookie.as_deref(), Some("alice"));
        assert_eq!(m.requested_protocols, Some(0));
        assert!(m.legacy_only);
        assert_eq!(m.protocol_neg, "rdp");

        let nla = cr_with_cookie("bob", Some(3));
        let m2 = parse_rdp(&nla).expect("parse nla cr");
        assert!(!m2.legacy_only);
        assert_eq!(m2.protocol_neg, "ssl,credssp");
    }
}
