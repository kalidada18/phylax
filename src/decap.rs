//! Network-layer normalization: bounded IPv4/IPv6 fragment reassembly with
//! first-seen overlap policy and conflict signaling, plus bounded tunnel
//! decapsulation (GRE, ERSPAN, VXLAN, Geneve) with a recursion budget.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use crate::config::NetworkConfig;
use crate::packet::{parse_frame, parse_ipv4, parse_ipv6, parse_l4, strip_vlan_tags, FlowKey, PacketInfo};

#[derive(Clone, Debug)]
pub struct DecodedPacket {
    pub key: FlowKey,
    pub len: u32,
    pub tcp_seq: Option<u32>,
    pub tcp_flags: u8,
    pub payload: Vec<u8>,
}

impl DecodedPacket {
    pub fn as_info(&self) -> PacketInfo<'_> {
        PacketInfo {
            key: self.key,
            len: self.len,
            tcp_seq: self.tcp_seq,
            tcp_flags: self.tcp_flags,
            payload: &self.payload,
        }
    }
}

#[derive(Clone, Debug)]
pub struct OverlapNotice {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub overlap_bytes: usize,
}

#[derive(Default, Debug)]
pub struct DecapOutput {
    pub packets: Vec<DecodedPacket>,
    pub overlaps: Vec<OverlapNotice>,
}

struct FragmentView<'a> {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    id: u32,
    offset: usize,
    more: bool,
    data: &'a [u8],
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn fragment_view(frame: &[u8]) -> Option<FragmentView<'_>> {
    let (ethertype, off) = strip_vlan_tags(frame)?;
    let l3 = &frame[off..];
    if ethertype == 0x0800 {
        if l3.len() < 20 || l3[0] >> 4 != 4 {
            return None;
        }
        let ihl = ((l3[0] & 0x0f) as usize) * 4;
        if ihl < 20 || l3.len() < ihl {
            return None;
        }
        let total_len = be16(&l3[2..4]) as usize;
        if total_len < ihl {
            return None;
        }
        let fw = be16(&l3[6..8]);
        if (fw & 0x3fff) == 0 {
            return None;
        }
        let end = total_len.min(l3.len());
        let src = IpAddr::V4(Ipv4Addr::new(l3[12], l3[13], l3[14], l3[15]));
        let dst = IpAddr::V4(Ipv4Addr::new(l3[16], l3[17], l3[18], l3[19]));
        return Some(FragmentView {
            src,
            dst,
            proto: l3[9],
            id: be16(&l3[4..6]) as u32,
            offset: ((fw >> 3) as usize) * 8,
            more: (fw & 0x2000) != 0,
            data: &l3[ihl..end],
        });
    }
    if ethertype == 0x86DD {
        if l3.len() < 40 || l3[0] >> 4 != 6 {
            return None;
        }
        let end = (40 + be16(&l3[4..6]) as usize).min(l3.len());
        let mut nh = l3[6];
        let mut pos = 40usize;
        for _ in 0..8 {
            match nh {
                0 | 43 | 60 => {
                    if pos + 2 > end {
                        return None;
                    }
                    let hlen = (l3[pos + 1] as usize + 1) * 8;
                    if hlen < 8 || pos + hlen > end {
                        return None;
                    }
                    nh = l3[pos];
                    pos += hlen;
                }
                51 => {
                    if pos + 2 > end {
                        return None;
                    }
                    let hlen = (l3[pos + 1] as usize + 2) * 4;
                    if hlen < 8 || pos + hlen > end {
                        return None;
                    }
                    nh = l3[pos];
                    pos += hlen;
                }
                44 => {
                    if pos + 8 > end {
                        return None;
                    }
                    let next = l3[pos];
                    let fw = be16(&l3[pos + 2..pos + 4]);
                    if (fw & 0xfff8) == 0 && (fw & 1) == 0 {
                        return None;
                    }
                    let id = u32::from_be_bytes([l3[pos + 4], l3[pos + 5], l3[pos + 6], l3[pos + 7]]);
                    let mut s = [0u8; 16];
                    let mut d = [0u8; 16];
                    s.copy_from_slice(&l3[8..24]);
                    d.copy_from_slice(&l3[24..40]);
                    return Some(FragmentView {
                        src: IpAddr::V6(Ipv6Addr::from(s)),
                        dst: IpAddr::V6(Ipv6Addr::from(d)),
                        proto: next,
                        id,
                        offset: (((fw & 0xfff8) as usize) >> 3) * 8,
                        more: (fw & 1) != 0,
                        data: &l3[pos + 8..end],
                    });
                }
                _ => return None,
            }
        }
    }
    None
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct FragKey {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    id: u32,
}

struct FragBuf {
    last_seen: Instant,
    total_len: Option<usize>,
    /// Sorted, disjoint, non-adjacent byte segments `(offset, bytes)`.
    segments: Vec<(usize, Vec<u8>)>,
}

impl FragBuf {
    fn new(now: Instant) -> Self {
        Self { last_seen: now, total_len: None, segments: Vec::new() }
    }

    /// Inserts new bytes with first-seen semantics. Returns (conflict, overlap_bytes, pieces_added).
    fn insert(&mut self, offset: usize, data: &[u8]) -> (bool, usize, usize) {
        let mut uncovered: Vec<(usize, &[u8])> = vec![(offset, data)];
        let mut overlap_bytes = 0usize;
        let mut conflict = false;
        for (es, eb) in &self.segments {
            let ee = *es + eb.len();
            let mut next_unc: Vec<(usize, &[u8])> = Vec::new();
            for (us, ub) in uncovered {
                let ue = us + ub.len();
                let ov_s = us.max(*es);
                let ov_e = ue.min(ee);
                if ov_s < ov_e {
                    overlap_bytes += ov_e - ov_s;
                    if eb[ov_s - *es..ov_e - *es] != ub[ov_s - us..ov_e - us] {
                        conflict = true;
                    }
                    if us < ov_s {
                        next_unc.push((us, &ub[..ov_s - us]));
                    }
                    if ov_e < ue {
                        next_unc.push((ov_e, &ub[ov_e - us..]));
                    }
                } else {
                    next_unc.push((us, ub));
                }
            }
            uncovered = next_unc;
            if uncovered.is_empty() {
                break;
            }
        }

        let mut pieces_added = 0usize;
        for (us, ub) in uncovered {
            self.segments.push((us, ub.to_vec()));
            pieces_added += 1;
        }
        self.segments.sort_by_key(|(s, _)| *s);

        // Merge adjacent segments so completion detection is trivial.
        let mut merged: Vec<(usize, Vec<u8>)> = Vec::with_capacity(self.segments.len());
        for (s, bytes) in std::mem::take(&mut self.segments) {
            if let Some(last) = merged.last_mut() {
                if last.0 + last.1.len() == s {
                    last.1.extend_from_slice(&bytes);
                    continue;
                }
            }
            merged.push((s, bytes));
        }
        self.segments = merged;
        (conflict, overlap_bytes, pieces_added)
    }

    fn total_bytes(&self) -> usize {
        self.segments.iter().map(|(_, b)| b.len()).sum()
    }

    fn complete_payload(&self) -> Option<Vec<u8>> {
        let tl = self.total_len?;
        if self.segments.len() == 1
            && self.segments[0].0 == 0
            && self.segments[0].1.len() >= tl
        {
            Some(self.segments[0].1[..tl].to_vec())
        } else {
            None
        }
    }
}

pub struct FrameDecoder {
    cfg: NetworkConfig,
    frags: HashMap<FragKey, FragBuf>,
    last_sweep: Instant,
    overlap_window_start: Instant,
    overlap_emitted_in_window: u32,
}

impl FrameDecoder {
    pub fn new(cfg: &NetworkConfig) -> Self {
        let now = Instant::now();
        Self {
            cfg: cfg.clone(),
            frags: HashMap::new(),
            last_sweep: now,
            overlap_window_start: now,
            overlap_emitted_in_window: 0,
        }
    }


    fn note_overlap(&mut self, src: IpAddr, dst: IpAddr, proto: u8, bytes: usize, out: &mut DecapOutput) {
        let now = Instant::now();
        if now.duration_since(self.overlap_window_start) >= Duration::from_secs(60) {
            self.overlap_window_start = now;
            self.overlap_emitted_in_window = 0;
        }
        if self.overlap_emitted_in_window < self.cfg.overlap_alerts_per_min {
            self.overlap_emitted_in_window += 1;
            out.overlaps.push(OverlapNotice {
                src,
                dst,
                proto,
                overlap_bytes: bytes,
            });
        }
    }

    fn evict_excess(&mut self, budget_bytes: usize) {
        let max_datagrams = self.cfg.max_fragments.max(1);
        let max_pieces = max_datagrams.saturating_mul(8).max(64);
        loop {
            let pieces: usize = self.frags.values().map(|f| f.segments.len()).sum();
            if self.frags.len() < max_datagrams && pieces <= max_pieces {
                break;
            }
            if let Some(oldest) = self.frags.iter().min_by_key(|(_, f)| f.last_seen).map(|(k, _)| k.clone()) {
                self.frags.remove(&oldest);
            } else {
                break;
            }
        }
        let _ = budget_bytes;
    }

    fn feed_fragment(&mut self, fv: FragmentView<'_>) -> (Option<(IpAddr, IpAddr, u8, Vec<u8>)>, bool, usize) {
        let now = Instant::now();
        if now.duration_since(self.last_sweep) >= Duration::from_secs(1) {
            let ttl = Duration::from_secs(self.cfg.frag_ttl_s.max(1));
            self.frags.retain(|_, f| now.duration_since(f.last_seen) < ttl);
            self.last_sweep = now;
        }

        let max_b = self.cfg.max_frag_bytes.clamp(68, 65_535);
        let Some(end) = fv.offset.checked_add(fv.data.len()) else {
            return (None, false, 0);
        };
        if fv.data.is_empty() || end > max_b {
            return (None, false, 0);
        }
        self.evict_excess(max_b);

        let key = FragKey { src: fv.src, dst: fv.dst, proto: fv.proto, id: fv.id };
        if !self.frags.contains_key(&key) {
            if self.frags.len() >= self.cfg.max_fragments.max(1) {
                if let Some(oldest) = self.frags.iter().min_by_key(|(_, f)| f.last_seen).map(|(k, _)| k.clone()) {
                    self.frags.remove(&oldest);
                }
            }
            self.frags.insert(key.clone(), FragBuf::new(now));
        }
        let (conflict, overlap_bytes) = {
            let entry = self.frags.get_mut(&key).unwrap();
            entry.last_seen = now;
            let (c, ob, _) = entry.insert(fv.offset, fv.data);
            if !fv.more {
                entry.total_len = Some(match entry.total_len {
                    Some(prev) => prev.min(end),
                    None => end,
                });
            } else if let Some(prev) = entry.total_len {
                if prev > fv.offset {
                    entry.total_len = Some(fv.offset);
                }
            }
            let complete = entry.complete_payload();
            let bytes_after = entry.total_bytes();
            if let Some(l4) = complete {
                self.frags.remove(&key);
                return (Some((fv.src, fv.dst, fv.proto, l4)), c, ob);
            }
            if bytes_after > max_b {
                self.frags.remove(&key);
                return (None, true, ob);
            }
            (c, ob)
        };
        (None, conflict, overlap_bytes)
    }

    #[cfg(test)]
    pub fn cached_fragments(&self) -> usize {
        self.frags.len()
    }

    pub fn process(&mut self, frame: &[u8]) -> DecapOutput {
        let mut out = DecapOutput::default();
        if !self.cfg.enabled {
            if let Some(info) = parse_frame(frame) {
                out.packets.push(packet_from_info(&info));
            }
            return out;
        }

        if let Some(fv) = fragment_view(frame) {
            let (src, dst, proto) = (fv.src, fv.dst, fv.proto);
            let (complete, conflict, overlap_bytes) = self.feed_fragment(fv);
            if conflict && overlap_bytes > 0 {
                self.note_overlap(src, dst, proto, overlap_bytes, &mut out);
            }
            if let Some((src, dst, proto, l4)) = complete {
                decode_l4_owned(src, dst, proto, &l4, l4.len() as u32, self.cfg.tunnel_budget.min(2), &mut out.packets);
            }
            return out;
        }

        if let Some((ethertype, off)) = strip_vlan_tags(frame) {
            decode_l3(ethertype, &frame[off..], self.cfg.tunnel_budget.min(2), &mut out.packets);
        }
        out
    }
}

fn packet_from_info(info: &PacketInfo<'_>) -> DecodedPacket {
    DecodedPacket {
        key: info.key,
        len: info.len,
        tcp_seq: info.tcp_seq,
        tcp_flags: info.tcp_flags,
        payload: info.payload.to_vec(),
    }
}

fn decode_l3(ethertype: u16, l3: &[u8], budget: usize, out: &mut Vec<DecodedPacket>) {
    let parsed = match ethertype {
        0x0800 => parse_ipv4(l3),
        0x86DD => parse_ipv6(l3),
        _ => None,
    };
    if let Some(info) = parsed {
        out.push(packet_from_info(&info));
        decap_tunnels(&info, budget, out);
    }
}

fn decode_l4_owned(
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    l4: &[u8],
    len: u32,
    budget: usize,
    out: &mut Vec<DecodedPacket>,
) {
    if let Some(info) = parse_l4(src, dst, proto, l4, len) {
        out.push(packet_from_info(&info));
        decap_tunnels(&info, budget, out);
    }
}

fn decap_inner_eth(frame: &[u8], budget: usize, out: &mut Vec<DecodedPacket>) {
    if let Some((ethertype, off)) = strip_vlan_tags(frame) {
        decode_l3(ethertype, &frame[off..], budget, out);
    }
}

fn decap_gre(payload: &[u8], budget: usize, out: &mut Vec<DecodedPacket>) {
    if payload.len() < 4 {
        return;
    }
    let flags = be16(&payload[0..2]);
    if flags & 0x4000 != 0 || (flags & 0x0700) != 0 {
        // Routing bit or non-zero version is not supported.
        return;
    }
    let proto_type = be16(&payload[2..4]);
    let mut hlen = 4usize;
    if flags & 0x8000 != 0 {
        hlen += 4;
    }
    if flags & 0x2000 != 0 {
        hlen += 4;
    }
    if flags & 0x1000 != 0 {
        hlen += 4;
    }
    if hlen > payload.len() {
        return;
    }
    match proto_type {
        0x6558 => decap_inner_eth(&payload[hlen..], budget, out),
        0x88BE | 0x22EB => {
            // ERSPAN header follows GRE: 8 bytes for v1, 12 bytes for v2.
            let remain = payload.len() - hlen;
            let ver = if remain >= 1 { payload[hlen] >> 4 } else { 0 };
            let eh = if ver == 2 && remain >= 12 { 12 } else { 8 };
            if remain >= eh {
                decap_inner_eth(&payload[hlen + eh..], budget, out);
            }
        }
        0x0800 | 0x86DD => decode_l3(proto_type, &payload[hlen..], budget, out),
        _ => {}
    }
}

fn decap_tunnels(info: &PacketInfo<'_>, budget: usize, out: &mut Vec<DecodedPacket>) {
    if budget == 0 {
        return;
    }
    let inner_budget = budget - 1;
    if info.key.proto == 47 {
        decap_gre(info.payload, inner_budget, out);
        return;
    }
    if info.key.proto == 17 && info.payload.len() >= 8 {
        if info.key.sport == 4789 || info.key.dport == 4789 {
            decap_inner_eth(&info.payload[8..], inner_budget, out);
        } else if info.key.sport == 6081 || info.key.dport == 6081 {
            let b = info.payload;
            if b[0] >> 6 != 0 {
                return;
            }
            let opt_len = (b[0] & 0x3f) as usize * 4;
            let off = 8 + opt_len;
            if off > b.len() {
                return;
            }
            let pt = be16(&b[2..4]);
            match pt {
                0x6558 => decap_inner_eth(&b[off..], inner_budget, out),
                0x0800 | 0x86DD => decode_l3(pt, &b[off..], inner_budget, out),
                _ => {}
            }
        }
    }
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

    fn ipv4_packet(id: u16, frag_offset_bytes: u16, mf: bool, proto: u8, payload: &[u8]) -> Vec<u8> {
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        let total = (20 + payload.len()) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip[4..6].copy_from_slice(&id.to_be_bytes());
        let fw = (frag_offset_bytes / 8) | if mf { 0x2000 } else { 0 };
        ip[6..8].copy_from_slice(&fw.to_be_bytes());
        ip[9] = proto;
        ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
        ip[16..20].copy_from_slice(&[10, 0, 0, 2]);
        ip.extend_from_slice(payload);
        eth(0x0800, &ip)
    }

    fn tcp_payload() -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&1234u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&0x1000u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp.extend_from_slice(b"GET / HTTP/1.0\r\n\r\n");
        tcp
    }

    fn cfg() -> NetworkConfig {
        NetworkConfig::default()
    }

    #[test]
    fn reassembles_ipv4_tcp_fragments_out_of_order() {
        let l4 = tcp_payload();
        let f1 = ipv4_packet(7, 0, true, 6, &l4[..16]);
        let f2 = ipv4_packet(7, 16, false, 6, &l4[16..]);
        let mut d = FrameDecoder::new(&cfg());
        assert!(d.process(&f2).packets.is_empty());
        assert_eq!(d.cached_fragments(), 1);
        let out = d.process(&f1);
        assert_eq!(out.packets.len(), 1);
        let p = &out.packets[0];
        assert_eq!(p.key.dport, 80);
        assert_eq!(p.tcp_seq, Some(0x1000));
        assert_eq!(p.payload, b"GET / HTTP/1.0\r\n\r\n");
        assert_eq!(d.cached_fragments(), 0);
    }

    #[test]
    fn overlap_first_seen_wins_and_flags_conflict() {
        // Build a 24-byte L4 payload; send 0..8 first, then conflicting 0..16 overlap, then 16..24.
        let l4 = tcp_payload(); // 39 bytes; craft a clean 24-byte UDP payload instead
        let mut udp = vec![0u8; 24];
        udp[0..2].copy_from_slice(&53u16.to_be_bytes());
        udp[2..4].copy_from_slice(&5000u16.to_be_bytes());
        udp[4..6].copy_from_slice(&24u16.to_be_bytes());
        udp[8..24].copy_from_slice(b"0123456789ABCDEF");
        drop(l4);

        let mut d = FrameDecoder::new(&cfg());
        assert!(d.process(&ipv4_packet(9, 0, true, 17, &udp[..8])).packets.is_empty());

        // Conflicting overlap covering 0..16: bytes 0..8 must stay from first fragment.
        let mut bad = vec![0xFFu8; 16];
        let out2 = d.process(&ipv4_packet(9, 0, true, 17, &bad));
        assert_eq!(out2.overlaps.len(), 1, "conflicting overlap must emit notice");
        assert!(out2.packets.is_empty());

        // Identical retransmission overlap must NOT flag conflict.
        let out_rep = d.process(&ipv4_packet(9, 0, true, 17, &udp[..8]));
        assert!(out_rep.overlaps.is_empty());

        let out3 = d.process(&ipv4_packet(9, 16, false, 17, &udp[16..]));
        assert_eq!(out3.packets.len(), 1);
        assert_eq!(out3.packets[0].key.dport, 5000, "first-seen UDP header must survive overlap");
        let expected: Vec<u8> = [vec![0xFFu8; 8], b"89ABCDEF".to_vec()].concat();
        assert_eq!(out3.packets[0].payload, expected);
        bad.clear();
    }

    #[test]
    fn fragment_cache_cap_and_ttl_bound_state() {
        let mut c = cfg();
        c.max_fragments = 4;
        c.frag_ttl_s = 1;
        let mut d = FrameDecoder::new(&c);
        for id in 0..20u16 {
            d.process(&ipv4_packet(id, 0, true, 17, &[0u8; 8]));
        }
        assert!(d.cached_fragments() <= 4);
    }

    #[test]
    fn vxlan_and_gre_decap_inner_http_frame() {
        let mut inner = eth(0x0800, &{
            let mut ip = vec![0u8; 20];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&45u16.to_be_bytes());
            ip[9] = 6;
            ip[12..16].copy_from_slice(&[192, 168, 1, 10]);
            ip[16..20].copy_from_slice(&[192, 168, 1, 20]);
            let mut tcp = vec![0u8; 20];
            tcp[0..2].copy_from_slice(&5555u16.to_be_bytes());
            tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
            tcp[12] = 0x50;
            tcp[13] = 0x18;
            ip.extend_from_slice(&tcp);
            ip.extend_from_slice(b"inner-body");
            ip
        });

        // VXLAN: UDP outer payload = 8B vxlan hdr + inner eth
        let mut vx = vec![0x08, 0, 0, 0, 0x00, 0x00, 0x01, 0x00];
        vx.append(&mut inner);
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&49152u16.to_be_bytes());
        udp[2..4].copy_from_slice(&4789u16.to_be_bytes());
        udp[4..6].copy_from_slice(&((8 + vx.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&vx);
        let frame = eth(0x0800, &{
            let mut ip = vec![0u8; 20];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&((20 + udp.len()) as u16).to_be_bytes());
            ip[9] = 17;
            ip[12..16].copy_from_slice(&[172, 16, 0, 1]);
            ip[16..20].copy_from_slice(&[172, 16, 0, 2]);
            ip.extend_from_slice(&udp);
            ip
        });
        let mut d = FrameDecoder::new(&cfg());
        let out = d.process(&frame);
        assert_eq!(out.packets.len(), 2, "outer + inner");
        let inner_p = out.packets.iter().find(|p| p.key.dport == 80).unwrap();
        assert_eq!(inner_p.payload, b"inner-body");
        assert_eq!(inner_p.key.src.to_string(), "192.168.1.10");
    }
}
