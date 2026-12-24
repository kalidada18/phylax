use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsAnswer {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    pub cname: Option<String>,
    pub ip: Option<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsMessage {
    pub qname: String,
    pub qtype: u16,
    pub txid: u16,
    pub is_response: bool,
    pub rcode: u8,
    pub answers: Vec<DnsAnswer>,
}

/// Decode a possibly-compressed domain name at `start`.
/// Returns `(lowercase_name, next_offset_in_original_stream)`.
/// Pointer jumps are bounded (32 max) and capped at the payload length so
/// pointer cycles terminate safely instead of looping forever.
fn decode_name(payload: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut total = 0usize;
    let mut pos = start;
    let mut next_pos = 0usize;
    let mut jumped = false;
    let mut jumps = 0usize;
    loop {
        let &len = payload.get(pos)?;
        if len & 0xc0 == 0xc0 {
            if jumps >= 32 {
                return None;
            }
            jumps += 1;
            let b2 = *payload.get(pos + 1)?;
            let ptr = (((len as usize) & 0x3f) << 8) | (b2 as usize);
            if ptr >= payload.len() || ptr >= pos {
                return None;
            }
            if !jumped {
                next_pos = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        if len > 63 {
            return None;
        }
        pos += 1;
        if len == 0 {
            if !jumped {
                next_pos = pos;
            }
            break;
        }
        let end = pos.checked_add(len as usize)?;
        let bytes = payload.get(pos..end)?;
        if !bytes.iter().all(|&b| (0x21..=0x7e).contains(&b)) {
            return None;
        }
        let label = String::from_utf8_lossy(bytes).to_ascii_lowercase();
        total += label.len() + if labels.is_empty() { 0 } else { 1 };
        if total > 253 {
            return None;
        }
        labels.push(label);
        pos = end;
        if !jumped {
            next_pos = pos;
        }
    }
    Some((labels.join("."), next_pos))
}

/// Full DNS message parse: first question + A/AAAA/CNAME answers (skips extra
/// questions and non-address records safely). Returns None on malformed packets.
pub fn parse_dns_message(payload: &[u8]) -> Option<DnsMessage> {
    if payload.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([payload[0], payload[1]]);
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let is_response = flags & 0x8000 != 0;
    let rcode = (flags & 0x000f) as u8;
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let ancount = u16::from_be_bytes([payload[6], payload[7]]) as usize;
    if qdcount == 0 || qdcount > 32 || ancount > 256 {
        return None;
    }

    let (qname, mut pos) = decode_name(payload, 12)?;
    if pos + 4 > payload.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
    pos += 4; // qtype + qclass

    for _ in 1..qdcount {
        let (_, next) = decode_name(payload, pos)?;
        if next + 4 > payload.len() {
            return None;
        }
        pos = next + 4;
    }

    let mut answers = Vec::new();
    for _ in 0..ancount {
        let (name, next) = decode_name(payload, pos)?;
        if next + 10 > payload.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([payload[next], payload[next + 1]]);
        let ttl = u32::from_be_bytes([
            payload[next + 4],
            payload[next + 5],
            payload[next + 6],
            payload[next + 7],
        ]);
        let rdlen = u16::from_be_bytes([payload[next + 8], payload[next + 9]]) as usize;
        let rstart = next + 10;
        let rend = rstart.checked_add(rdlen)?;
        let rd = payload.get(rstart..rend)?;
        pos = rend;

        let mut cname = None;
        let mut ip = None;
        match rtype {
            5 => {
                if let Some((target, _)) = decode_name(payload, rstart) {
                    cname = Some(target);
                }
            }
            1 if rdlen == 4 => {
                ip = Some(IpAddr::V4(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3])));
            }
            28 if rdlen == 16 => {
                if let Ok(arr) = <[u8; 16]>::try_from(rd) {
                    ip = Some(IpAddr::V6(Ipv6Addr::from(arr)));
                }
            }
            _ => {}
        }
        if cname.is_some() || ip.is_some() {
            answers.push(DnsAnswer { name, rtype, ttl, cname, ip });
        }
    }

    Some(DnsMessage { qname, qtype, txid, is_response, rcode, answers })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsEvent {
    pub qname: String,      // lowercase, no trailing dot
    pub qtype: u16,
    pub qclass: u16,
    pub txid: u16,
    pub is_response: bool,  // QR bit
    pub rcode: u8,          // low 4 bits of flags (0 for queries)
}

/// Parse a DNS message (UDP payload) header + first question section.
/// Returns None on malformed/truncated data or qdcount == 0.
pub fn parse_dns(payload: &[u8]) -> Option<DnsEvent> {
    if payload.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([payload[0], payload[1]]);
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let is_response = flags & 0x8000 != 0;
    let rcode = (flags & 0x000f) as u8;
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    let mut total = 0usize;
    loop {
        let &len = payload.get(pos)?;
        pos += 1;
        if len == 0 {
            break;
        }
        // Compression pointer (0xc0) or oversized label.
        if len > 63 || (len & 0xc0) != 0 {
            return None;
        }
        let end = pos.checked_add(len as usize)?;
        let bytes = payload.get(pos..end)?;
        if !bytes.iter().all(|&b| (0x21..=0x7e).contains(&b)) {
            return None;
        }
        let label = String::from_utf8_lossy(bytes).to_ascii_lowercase();
        total += label.len() + if labels.is_empty() { 0 } else { 1 };
        if total > 253 {
            return None;
        }
        labels.push(label);
        pos = end;
    }
    if labels.is_empty() {
        return None;
    }
    let qtype = u16::from_be_bytes([*payload.get(pos)?, *payload.get(pos + 1)?]);
    let qclass = u16::from_be_bytes([*payload.get(pos + 2)?, *payload.get(pos + 3)?]);
    Some(DnsEvent {
        qname: labels.join("."),
        qtype,
        qclass,
        txid,
        is_response,
        rcode,
    })
}

/// Human name for common qtypes: A(1), NS(2), CNAME(5), SOA(6), PTR(12), MX(15), TXT(16), AAAA(28), SRV(33), NULL(10), HTTPS(65), SVCB(64), ANY(255); else "TYPE<n>".
pub fn qtype_name(qtype: u16) -> String {
    match qtype {
        1 => "A".to_string(),
        2 => "NS".to_string(),
        5 => "CNAME".to_string(),
        6 => "SOA".to_string(),
        10 => "NULL".to_string(),
        12 => "PTR".to_string(),
        15 => "MX".to_string(),
        16 => "TXT".to_string(),
        28 => "AAAA".to_string(),
        33 => "SRV".to_string(),
        64 => "SVCB".to_string(),
        65 => "HTTPS".to_string(),
        255 => "ANY".to_string(),
        n => format!("TYPE{}", n),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question(name: &[&str], qtype: u16, qclass: u16) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&qclass.to_be_bytes());
        out
    }

    fn message(txid: u16, flags: u16, qdcount: u16, q: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&txid.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&qdcount.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // ancount
        out.extend_from_slice(&0u16.to_be_bytes()); // nscount
        out.extend_from_slice(&0u16.to_be_bytes()); // arcount
        out.extend_from_slice(q);
        out
    }

    #[test]
    fn parses_query() {
        let q = question(&["Example", "COM"], 1, 1);
        let msg = message(0x1234, 0x0100, 1, &q);
        let ev = parse_dns(&msg).unwrap();
        assert_eq!(ev.qname, "example.com");
        assert_eq!(ev.qtype, 1);
        assert_eq!(ev.qclass, 1);
        assert_eq!(ev.txid, 0x1234);
        assert!(!ev.is_response);
        assert_eq!(ev.rcode, 0);
    }

    #[test]
    fn parses_response_nxdomain() {
        let q = question(&["example", "com"], 1, 1);
        let msg = message(0xabcd, 0x8183, 1, &q); // QR=1, RD, RA, rcode=3
        let ev = parse_dns(&msg).unwrap();
        assert_eq!(ev.qname, "example.com");
        assert!(ev.is_response);
        assert_eq!(ev.rcode, 3);
    }

    #[test]
    fn parses_txt_query() {
        let q = question(&["txt", "example", "com"], 16, 1);
        let msg = message(1, 0x0100, 1, &q);
        let ev = parse_dns(&msg).unwrap();
        assert_eq!(ev.qname, "txt.example.com");
        assert_eq!(ev.qtype, 16);
    }

    #[test]
    fn rejects_malformed() {
        assert!(parse_dns(&[]).is_none());
        assert!(parse_dns(&[0u8; 11]).is_none());
        let q = question(&["example", "com"], 1, 1);
        let msg = message(1, 0x0100, 1, &q);
        for cut in 12..msg.len() {
            assert!(parse_dns(&msg[..cut]).is_none(), "truncated at {cut}");
        }
        // qdcount 0
        let msg0 = message(1, 0x0100, 0, &q);
        assert!(parse_dns(&msg0).is_none());
        // empty name (root)
        let root = message(1, 0x0100, 1, &question(&[], 1, 1));
        assert!(parse_dns(&root).is_none());
        // compression pointer
        let mut bad = message(1, 0x0100, 1, &[0xc0, 0x0c, 0, 1, 0, 1]);
        assert!(parse_dns(&bad).is_none());
        // non-printable label byte
        bad = message(1, 0x0100, 1, &[3, b'a', 0x01, b'b', 0, 0, 1, 0, 1]);
        assert!(parse_dns(&bad).is_none());
    }

    #[test]
    fn qtype_names() {
        assert_eq!(qtype_name(1), "A");
        assert_eq!(qtype_name(2), "NS");
        assert_eq!(qtype_name(5), "CNAME");
        assert_eq!(qtype_name(6), "SOA");
        assert_eq!(qtype_name(10), "NULL");
        assert_eq!(qtype_name(12), "PTR");
        assert_eq!(qtype_name(15), "MX");
        assert_eq!(qtype_name(16), "TXT");
        assert_eq!(qtype_name(28), "AAAA");
        assert_eq!(qtype_name(33), "SRV");
        assert_eq!(qtype_name(64), "SVCB");
        assert_eq!(qtype_name(65), "HTTPS");
        assert_eq!(qtype_name(255), "ANY");
        assert_eq!(qtype_name(999), "TYPE999");
    }

    fn rr_ptr_name(name_ptr: u16, rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut out = vec![0xc0, name_ptr as u8];
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    #[test]
    fn parses_compressed_cname_and_a_aaaa_answers() {
        let q = question(&["www", "Example", "com"], 1, 1);
        // Question ends at 12 + q.len(); header = 12, qd = q.len()
        let mut qname_bytes = Vec::new();
        for l in ["www", "example", "com"] {
            qname_bytes.push(l.len() as u8);
            qname_bytes.extend_from_slice(l.as_bytes());
        }
        qname_bytes.push(0);
        // Pointer back to offset 12 (0x0c) for answers, and CNAME target with suffix pointer.
        let mut cname_rdata = vec![4, b'c', b'd', b'n', b'0'];
        // cdn0 + pointer to 0x0c ("www.example.com" suffix? Offset to "example" is 12 + 4 = 16)
        cname_rdata.push(0xc0);
        cname_rdata.push(16);

        let mut msg = Vec::new();
        msg.extend_from_slice(&0x1111u16.to_be_bytes());
        msg.extend_from_slice(&0x8180u16.to_be_bytes()); // response, NOERROR
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&4u16.to_be_bytes()); // 4 answers
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&q);
        msg.extend_from_slice(&rr_ptr_name(0x0c, 5, 120, &cname_rdata));
        msg.extend_from_slice(&rr_ptr_name(0x0c, 1, 60, &[93, 184, 216, 34]));
        msg.extend_from_slice(&rr_ptr_name(0x0c, 1, 60, &[93, 184, 216, 35]));
        msg.extend_from_slice(&rr_ptr_name(0x0c, 28, 300, &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));

        let m = parse_dns_message(&msg).unwrap();
        assert_eq!(m.qname, "www.example.com");
        assert!(m.is_response);
        assert_eq!(m.rcode, 0);
        assert_eq!(m.answers.len(), 4);
        assert_eq!(m.answers[0].cname.as_deref(), Some("cdn0.example.com"));
        assert_eq!(m.answers[1].ip, Some("93.184.216.34".parse().unwrap()));
        assert_eq!(m.answers[3].ip, Some("2001:db8::1".parse().unwrap()));
        assert_eq!(m.answers[3].ttl, 300);

        for cut in 0..msg.len() {
            assert!(parse_dns_message(&msg[..cut]).is_none(), "truncated at {cut}");
        }
    }

    #[test]
    fn compression_pointer_cycle_terminates() {
        // qname at offset 12 points to 0x20 (32), which points back... wait: backward-only
        // pointers must point < pos, so craft a forward-chain cycle of 32+ jumps via 2-byte hops.
        // decode_name rejects ptr >= pos (must point backwards), which prevents forward cycles
        // and self-loops outright; verify self-pointer at 12 is rejected.
        let mut msg = Vec::new();
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&0x0100u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]); // self pointer
        assert!(parse_dns_message(&msg).is_none());
        assert!(parse_dns(&msg).is_none());
    }
}
