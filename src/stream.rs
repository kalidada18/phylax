use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::http::{self, HttpLimits, HttpRequest, ParseOutcome, ValidationIssue};
use crate::packet::FlowKey;

pub enum MessageResult {
    Request(HttpRequest),
    Invalid(ValidationIssue),
}

pub struct TrackedMessage {
    pub key: FlowKey,
    pub result: MessageResult,
}

struct Conn {
    next_seq: Option<u32>,
    buf: Vec<u8>,
    last: Instant,
}

pub struct ConnectionTracker {
    limits: HttpLimits,
    max_stream_bytes: usize,
    idle: Duration,
    conns: HashMap<FlowKey, Conn>,
}

impl ConnectionTracker {
    pub fn new(limits: HttpLimits, max_stream_bytes: usize, idle: Duration) -> Self {
        ConnectionTracker { limits, max_stream_bytes, idle, conns: HashMap::new() }
    }

    /// Feed one TCP packet's payload for a directional flow key. Returns completed HTTP requests or protocol violations.
    pub fn feed(&mut self, key: &FlowKey, seq: u32, flags: u8, payload: &[u8]) -> Vec<TrackedMessage> {
        if key.proto != 6 {
            return Vec::new();
        }
        let now = Instant::now();

        if payload.is_empty() {
            if flags & 0x05 != 0 {
                if self.conns.get(key).map_or(false, |c| c.buf.is_empty()) {
                    self.conns.remove(key);
                }
                return Vec::new();
            }
            if flags & 0x02 != 0 {
                match self.conns.get_mut(key) {
                    Some(c) => {
                        if c.next_seq.is_none() {
                            c.next_seq = Some(seq.wrapping_add(1));
                        }
                    }
                    None => {
                        self.conns.insert(
                            *key,
                            Conn { next_seq: Some(seq.wrapping_add(1)), buf: Vec::new(), last: now },
                        );
                    }
                }
            }
            return Vec::new();
        }

        let drop_state = {
            let conn = self.conns.entry(*key).or_insert_with(|| Conn {
                next_seq: None,
                buf: Vec::new(),
                last: now,
            });
            if conn.next_seq.is_none() {
                conn.next_seq = Some(seq);
            }
            let next = conn.next_seq.unwrap();
            let diff = seq.wrapping_sub(next) as i32;
            if diff > 0 {
                // ponytail: no out-of-order buffering; gap packets are dropped and the
                // stream resumes on retransmit or gets reaped by idle eviction
                return Vec::new();
            }
            let skip = if diff < 0 { diff.unsigned_abs() as usize } else { 0 };
            let skip = skip.min(payload.len());
            let data = &payload[skip..];
            conn.buf.extend_from_slice(data);
            conn.next_seq = Some(next.wrapping_add(data.len() as u32));
            conn.last = now;

            if conn.buf.len() > self.max_stream_bytes {
                true
            } else if let Some(nl) = conn.buf.iter().position(|&b| b == b'\n') {
                !looks_like_http(&conn.buf[..nl])
            } else {
                conn.buf.len() > self.limits.max_uri_bytes + 64
            }
        };

        if drop_state {
            self.conns.remove(key);
            return Vec::new();
        }

        let mut out = Vec::new();
        let mut close = false;
        loop {
            let conn = match self.conns.get_mut(key) {
                Some(c) => c,
                None => break,
            };
            match http::parse_request(&conn.buf, &self.limits) {
                ParseOutcome::Complete { req, consumed } => {
                    let n = consumed.min(conn.buf.len());
                    if n == 0 {
                        break;
                    }
                    conn.buf.drain(..n);
                    conn.last = Instant::now();
                    out.push(TrackedMessage { key: *key, result: MessageResult::Request(req) });
                }
                ParseOutcome::Close { issue } => {
                    out.push(TrackedMessage { key: *key, result: MessageResult::Invalid(issue) });
                    close = true;
                    break;
                }
                ParseOutcome::NeedMore => break,
            }
        }
        if close {
            self.conns.remove(key);
        }
        out
    }

    /// Drop connections idle longer than `idle`. Returns number removed.
    pub fn evict_idle(&mut self) -> usize {
        let idle = self.idle;
        let before = self.conns.len();
        self.conns.retain(|_, c| c.last.elapsed() < idle);
        before - self.conns.len()
    }
}

fn looks_like_http(line: &[u8]) -> bool {
    let sp = match line.iter().position(|&b| b == b' ') {
        Some(i) => i,
        None => return false,
    };
    if sp == 0 || !line[..sp].iter().all(|b| b.is_ascii_uppercase()) {
        return false;
    }
    line.windows(8).any(|w| w == b" HTTP/1.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn tcp_key() -> FlowKey {
        FlowKey {
            src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            sport: 40000,
            dport: 80,
            proto: 6,
        }
    }

    fn tracker() -> ConnectionTracker {
        ConnectionTracker::new(HttpLimits::default(), 1 << 20, Duration::from_secs(60))
    }

    #[test]
    fn parses_request_split_across_packets() {
        let key = tcp_key();
        let mut t = tracker();
        assert!(t.feed(&key, 1000, 0x02, &[]).is_empty());

        let req = b"GET /hello HTTP/1.1\r\nHost: example\r\n\r\n";
        let (a, b) = req.split_at(10);
        assert!(t.feed(&key, 1001, 0x10, a).is_empty());
        let out = t.feed(&key, 1001 + a.len() as u32, 0x18, b);
        assert_eq!(out.len(), 1);
        match &out[0].result {
            MessageResult::Request(r) => assert_eq!(r.method, "GET"),
            MessageResult::Invalid(_) => panic!("expected request"),
        }
    }

    #[test]
    fn ignores_non_http_and_clears_state() {
        let key = tcp_key();
        let mut t = tracker();
        let ssh = b"SSH-2.0-OpenSSH_9.0\r\n";
        assert!(t.feed(&key, 1, 0x18, ssh).is_empty());
        assert!(t.conns.is_empty());
    }

    #[test]
    fn trims_retransmit_overlap() {
        let key = tcp_key();
        let mut t = tracker();
        assert!(t.feed(&key, 100, 0x10, b"GET /ab").is_empty());
        let full = b"GET /ab HTTP/1.1\r\nHost: x\r\n\r\n";
        let out = t.feed(&key, 100, 0x18, full);
        assert_eq!(out.len(), 1);
        match &out[0].result {
            MessageResult::Request(r) => assert_eq!(r.uri, "/ab"),
            MessageResult::Invalid(_) => panic!("expected request"),
        }
    }
}
