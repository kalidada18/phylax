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
}
