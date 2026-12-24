use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
}

#[derive(Debug)]
pub struct PacketInfo<'a> {
    pub key: FlowKey,
    pub len: u32,
    pub tcp_seq: Option<u32>,
    pub tcp_flags: u8,
    pub payload: &'a [u8],
}

pub fn parse_frame(frame: &[u8]) -> Option<PacketInfo<'_>> {
    if frame.len() < 14 {
        return None;
    }
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut off = 14;
    let mut vlan_tags = 0;
    while is_vlan_ethertype(ethertype) {
        if vlan_tags >= 4 || frame.len() < off + 4 {
            return None;
        }
        ethertype = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
        off += 4;
        vlan_tags += 1;
    }
    match ethertype {
        0x0800 => parse_ipv4(&frame[off..]),
        0x86DD => parse_ipv6(&frame[off..]),
        _ => None,
    }
}

pub fn is_vlan_ethertype(ethertype: u16) -> bool {
    matches!(ethertype, 0x8100 | 0x88A8 | 0x9100)
}

/// Strips up to 4 VLAN tags and returns `(ethertype, l3_offset)`.
pub fn strip_vlan_tags(frame: &[u8]) -> Option<(u16, usize)> {
    if frame.len() < 14 {
        return None;
    }
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut off = 14usize;
    let mut tags = 0;
    while is_vlan_ethertype(ethertype) {
        if tags >= 4 || frame.len() < off + 4 {
            return None;
        }
        ethertype = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
        off += 4;
        tags += 1;
    }
    Some((ethertype, off))
}

pub(crate) fn parse_ipv4(l3: &[u8]) -> Option<PacketInfo<'_>> {
    if l3.len() < 20 || l3[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((l3[0] & 0x0f) as usize) * 4;
    if ihl < 20 || l3.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([l3[2], l3[3]]) as usize;
    if total_len < ihl {
        return None;
    }
    let frag_word = u16::from_be_bytes([l3[6], l3[7]]);
    if frag_word & 0x3fff != 0 {
        // Non-first fragment or more-fragments flag set: handled by FrameDecoder.
        return None;
    }
    let src = IpAddr::V4(Ipv4Addr::new(l3[12], l3[13], l3[14], l3[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(l3[16], l3[17], l3[18], l3[19]));
    let l4 = &l3[ihl..total_len.min(l3.len())];
    parse_l4(src, dst, l3[9], l4, total_len as u32)
}

/// Walks IPv6 extension headers and returns `(next_l4_proto, l4_offset, end_offset)`.
/// Returns None on truncated headers or non-atomic fragments. Max 8 headers.
pub fn walk_ipv6_headers(l3: &[u8]) -> Option<(u8, usize, usize)> {
    if l3.len() < 40 || l3[0] >> 4 != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([l3[4], l3[5]]) as usize;
    let end = (40 + payload_len).min(l3.len());
    if end < 40 {
        return None;
    }
    let mut nh = l3[6];
    let mut off = 40usize;
    for _ in 0..8 {
        match nh {
            0 | 43 | 60 => {
                if off + 2 > end {
                    return None;
                }
                let next = l3[off];
                let hlen = (l3[off + 1] as usize + 1) * 8;
                if hlen < 8 || off + hlen > end {
                    return None;
                }
                nh = next;
                off += hlen;
            }
            51 => {
                if off + 2 > end {
                    return None;
                }
                let next = l3[off];
                let hlen = (l3[off + 1] as usize + 2) * 4;
                if hlen < 8 || off + hlen > end {
                    return None;
                }
                nh = next;
                off += hlen;
            }
            44 => {
                if off + 8 > end {
                    return None;
                }
                let next = l3[off];
                let fw = u16::from_be_bytes([l3[off + 2], l3[off + 3]]);
                if (fw & 0xfff8) != 0 || (fw & 1) != 0 {
                    return None;
                }
                nh = next;
                off += 8;
            }
            _ => break,
        }
    }
    Some((nh, off, end))
}

pub(crate) fn parse_ipv6(l3: &[u8]) -> Option<PacketInfo<'_>> {
    if l3.len() < 40 || l3[0] >> 4 != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([l3[4], l3[5]]) as usize;
    let total_len = 40 + payload_len;
    let mut s = [0u8; 16];
    let mut d = [0u8; 16];
    s.copy_from_slice(&l3[8..24]);
    d.copy_from_slice(&l3[24..40]);
    let src = IpAddr::V6(Ipv6Addr::from(s));
    let dst = IpAddr::V6(Ipv6Addr::from(d));
    let (proto, off, end) = walk_ipv6_headers(l3)?;
    let l4 = &l3[off..end];
    parse_l4(src, dst, proto, l4, total_len as u32)
}

pub fn parse_l4(src: IpAddr, dst: IpAddr, proto: u8, l4: &[u8], len: u32) -> Option<PacketInfo<'_>> {
    let (sport, dport, tcp_seq, tcp_flags, payload) = match proto {
        6 => {
            if l4.len() < 20 {
                return None;
            }
            let data_offset = ((l4[12] >> 4) as usize) * 4;
            if data_offset < 20 || data_offset > l4.len() {
                return None;
            }
            let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            (
                u16::from_be_bytes([l4[0], l4[1]]),
                u16::from_be_bytes([l4[2], l4[3]]),
                Some(seq),
                l4[13],
                &l4[data_offset..],
            )
        }
        17 => {
            if l4.len() < 8 {
                return None;
            }
            (
                u16::from_be_bytes([l4[0], l4[1]]),
                u16::from_be_bytes([l4[2], l4[3]]),
                None,
                0,
                &l4[8..],
            )
        }
        _ => (0, 0, None, 0, &l4[..0]),
    };
    Some(PacketInfo {
        key: FlowKey { src, dst, sport, dport, proto },
        len,
        tcp_seq,
        tcp_flags,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eth(ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 12];
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    fn ipv4_tcp() -> Vec<u8> {
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&45u16.to_be_bytes());
        ip[9] = 6;
        ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
        ip[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&12345u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&0x11223344u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        ip.extend_from_slice(&tcp);
        ip.extend_from_slice(b"hello");
        eth(0x0800, &ip)
    }

    #[test]
    fn parses_ipv4_tcp() {
        let mut frame = ipv4_tcp();
        frame.extend_from_slice(b"padding");
        let p = parse_frame(&frame).unwrap();
        assert_eq!(p.key.src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(p.key.dst, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(p.key.sport, 12345);
        assert_eq!(p.key.dport, 80);
        assert_eq!(p.key.proto, 6);
        assert_eq!(p.len, 45);
        assert_eq!(p.tcp_seq, Some(0x11223344));
        assert_eq!(p.tcp_flags, 0x18);
        assert_eq!(p.payload, b"hello");
    }

    #[test]
    fn parses_vlan_tagged() {
        let frame = ipv4_tcp();
        let mut tagged = frame[..12].to_vec();
        tagged.extend_from_slice(&0x8100u16.to_be_bytes());
        tagged.extend_from_slice(&[0, 1]);
        tagged.extend_from_slice(&frame[12..]);
        let p = parse_frame(&tagged).unwrap();
        assert_eq!(p.key.dport, 80);
        assert_eq!(p.payload, b"hello");
    }

    #[test]
    fn parses_ipv6_udp() {
        let mut ip = vec![0u8; 40];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&11u16.to_be_bytes());
        ip[6] = 17;
        ip[8] = 0x20;
        ip[24] = 0x20;
        ip[39] = 1;
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&5353u16.to_be_bytes());
        udp[2..4].copy_from_slice(&53u16.to_be_bytes());
        ip.extend_from_slice(&udp);
        ip.extend_from_slice(b"abc");
        let frame = eth(0x86DD, &ip);
        let p = parse_frame(&frame).unwrap();
        assert_eq!(p.key.src, "2000::".parse::<IpAddr>().unwrap());
        assert_eq!(p.key.dst, "2000::1".parse::<IpAddr>().unwrap());
        assert_eq!(p.key.sport, 5353);
        assert_eq!(p.key.dport, 53);
        assert_eq!(p.key.proto, 17);
        assert_eq!(p.len, 51);
        assert_eq!(p.tcp_seq, None);
        assert_eq!(p.tcp_flags, 0);
        assert_eq!(p.payload, b"abc");
    }

    #[test]
    fn parses_multiple_vlan_tags_and_ipv6_extensions() {
        let base = ipv4_tcp();
        let mut f = base[..12].to_vec();
        for tpid in [0x88A8u16, 0x8100, 0x8100, 0x9100] {
            f.extend_from_slice(&tpid.to_be_bytes());
            f.extend_from_slice(&[0, 7]);
        }
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        f.extend_from_slice(&base[14..]);
        let p = parse_frame(&f).unwrap();
        assert_eq!(p.key.dport, 80);
        assert_eq!(p.payload, b"hello");

        // 5 tags must be rejected
        let mut f5 = base[..12].to_vec();
        for _ in 0..5 {
            f5.extend_from_slice(&0x8100u16.to_be_bytes());
            f5.extend_from_slice(&[0, 7]);
        }
        f5.extend_from_slice(&0x0800u16.to_be_bytes());
        f5.extend_from_slice(&base[14..]);
        assert!(parse_frame(&f5).is_none());

        // IPv6 with Hop-by-Hop (8B) + Destination Options (8B) then TCP
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        v6[6] = 0; // hop-by-hop
        v6[8] = 0x20;
        v6[24] = 0x20;
        v6[39] = 1;
        let mut hbh = vec![60u8, 0]; // next = dest opts (60), len = (0+1)*8 = 8
        hbh.extend_from_slice(&[0u8; 6]);
        let mut dopt = vec![6u8, 0]; // next = TCP (6)
        dopt.extend_from_slice(&[0u8; 6]);
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&1111u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x02;
        v6.extend_from_slice(&hbh);
        v6.extend_from_slice(&dopt);
        v6.extend_from_slice(&tcp);
        v6.extend_from_slice(b"tls");
        let plen = (v6.len() - 40) as u16;
        v6[4..6].copy_from_slice(&plen.to_be_bytes());
        let eth_v6 = eth(0x86DD, &v6);
        let pkt = parse_frame(&eth_v6).unwrap();
        assert_eq!(pkt.key.proto, 6);
        assert_eq!(pkt.key.dport, 443);
        assert_eq!(pkt.payload, b"tls");
    }

    #[test]
    fn rejects_truncated_frames() {
        let frame = ipv4_tcp();
        assert!(parse_frame(&[]).is_none());
        assert!(parse_frame(&frame[..13]).is_none());
        assert!(parse_frame(&frame[..14 + 10]).is_none());
        assert!(parse_frame(&frame[..14 + 20 + 10]).is_none());
    }
}
