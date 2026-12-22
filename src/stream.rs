use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::http::{
    self, HttpLimits, HttpRequest, HttpResponse, ParseOutcome, ResponseOutcome, ValidationIssue,
};
use crate::packet::FlowKey;
use crate::tls::{self, TlsHandshake};

pub enum MessageResult {
    Request(HttpRequest),
    Invalid(ValidationIssue),
    Tls(TlsHandshake),
    Response { key: FlowKey, req: Option<HttpRequest>, resp: HttpResponse },
}

pub struct TrackedMessage {
    pub key: FlowKey,
    pub result: MessageResult,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Proto {
    Undecided,
    Http,
    HttpResponse,
    Tls,
    H2,
}

type ConnId = (IpAddr, u16, IpAddr, u16, u8);

fn conn_id(k: &FlowKey) -> ConnId {
    let a = (k.src, k.sport);
    let b = (k.dst, k.dport);
    if a <= b {
        (a.0, a.1, b.0, b.1, k.proto)
    } else {
        (b.0, b.1, a.0, a.1, k.proto)
    }
}

struct Conn {
    next_seq: Option<u32>,
    buf: Vec<u8>,
    last: Instant,
    proto: Proto,
    h2: Option<Box<crate::http2::H2Parser>>,
}

impl Conn {
    fn new(next_seq: Option<u32>, now: Instant) -> Self {
        Conn { next_seq, buf: Vec::new(), last: now, proto: Proto::Undecided, h2: None }
    }
}

pub struct ConnectionTracker {
    limits: HttpLimits,
    max_stream_bytes: usize,
    idle: Duration,
    conns: HashMap<FlowKey, Conn>,
    pending: HashMap<ConnId, VecDeque<(Instant, FlowKey, HttpRequest)>>,
}

impl ConnectionTracker {
    pub fn new(limits: HttpLimits, max_stream_bytes: usize, idle: Duration) -> Self {
        ConnectionTracker {
            limits,
            max_stream_bytes,
            idle,
            conns: HashMap::new(),
            pending: HashMap::new(),
        }
    }

    /// Feed one TCP packet's payload for a directional flow key. Returns completed HTTP requests,
    /// protocol violations, or TLS handshake events.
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
                            Conn::new(Some(seq.wrapping_add(1)), now),
                        );
                    }
                }
            }
            return Vec::new();
        }

        let mut out = Vec::new();
        let drop_state = {
            let conn = self.conns.entry(*key).or_insert_with(|| Conn::new(None, now));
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
            conn.next_seq = Some(next.wrapping_add(data.len() as u32));
            conn.last = now;

            if conn.proto == Proto::H2 {
                match conn.h2.as_mut() {
                    Some(parser) => match parser.feed(data) {
                        Ok(reqs) => {
                            for req in reqs {
                                out.push(TrackedMessage {
                                    key: *key,
                                    result: MessageResult::Request(req),
                                });
                            }
                            false
                        }
                        Err(_) => true,
                    },
                    None => true,
                }
            } else {
                conn.buf.extend_from_slice(data);
                conn.buf.len() > self.max_stream_bytes
            }
        };

        if drop_state {
            self.conns.remove(key);
            return out;
        }

        let mut remove = false;
        loop {
            let conn = match self.conns.get_mut(key) {
                Some(c) => c,
                None => break,
            };
            if conn.proto == Proto::Undecided {
                if !conn.buf.is_empty() && tls::looks_like_tls(&conn.buf) {
                    conn.proto = Proto::Tls;
                } else if conn.buf.len() >= crate::http2::PREFACE.len()
                    && conn.buf.starts_with(crate::http2::PREFACE)
                {
                    conn.proto = Proto::H2;
                } else if crate::http2::looks_like_h2c(&conn.buf) {
                    // Partial h2c preface: wait for more bytes.
                    break;
                } else if let Some(nl) = conn.buf.iter().position(|&b| b == b'\n') {
                    if http::looks_like_http_response(&conn.buf[..=nl]) {
                        conn.proto = Proto::HttpResponse;
                    } else if looks_like_http(&conn.buf[..nl]) {
                        conn.proto = Proto::Http;
                    } else {
                        remove = true;
                        break;
                    }
                } else if conn.buf.len() > self.limits.max_uri_bytes + 64 {
                    remove = true;
                    break;
                } else {
                    break;
                }
            }
            match conn.proto {
                Proto::Http => match http::parse_request(&conn.buf, &self.limits) {
                    ParseOutcome::Complete { req, consumed } => {
                        let n = consumed.min(conn.buf.len());
                        if n == 0 {
                            break;
                        }
                        conn.buf.drain(..n);
                        conn.last = Instant::now();
                        let cid = conn_id(key);
                        let q = self.pending.entry(cid).or_insert_with(VecDeque::new);
                        if q.len() >= 32 {
                            q.pop_front();
                        }
                        q.push_back((Instant::now(), *key, req.clone()));
                        out.push(TrackedMessage { key: *key, result: MessageResult::Request(req) });
                    }
                    ParseOutcome::Close { issue } => {
                        out.push(TrackedMessage {
                            key: *key,
                            result: MessageResult::Invalid(issue),
                        });
                        remove = true;
                        break;
                    }
                    ParseOutcome::NeedMore => break,
                },
                Proto::HttpResponse => match http::parse_response(&conn.buf, &self.limits) {
                    ResponseOutcome::Complete { resp, consumed } => {
                        let n = consumed.min(conn.buf.len());
                        if n == 0 {
                            break;
                        }
                        conn.buf.drain(..n);
                        conn.last = Instant::now();
                        let cid = conn_id(key);
                        let (rkey, req) = match self.pending.get_mut(&cid).and_then(|q| q.pop_front()) {
                            Some((_, rk, req)) => (rk, Some(req)),
                            None => (
                                FlowKey {
                                    src: key.dst,
                                    dst: key.src,
                                    sport: key.dport,
                                    dport: key.sport,
                                    proto: key.proto,
                                },
                                None,
                            ),
                        };
                        out.push(TrackedMessage {
                            key: rkey,
                            result: MessageResult::Response { key: rkey, req, resp },
                        });
                    }
                    ResponseOutcome::Close { issue } => {
                        out.push(TrackedMessage {
                            key: *key,
                            result: MessageResult::Invalid(issue),
                        });
                        remove = true;
                        break;
                    }
                    ResponseOutcome::NeedMore => break,
                },
                Proto::Tls => match tls::parse_handshake(&conn.buf) {
                    Ok(Some(hs)) => {
                        out.push(TrackedMessage { key: *key, result: MessageResult::Tls(hs) });
                        remove = true;
                        break;
                    }
                    Ok(None) => {
                        if conn.buf.len() > 16 * 1024 {
                            remove = true;
                        }
                        break;
                    }
                    Err(_) => {
                        remove = true;
                        break;
                    }
                },
                Proto::H2 => {
                    if conn.h2.is_none() {
                        let mut parser = Box::new(crate::http2::H2Parser::new(self.limits.max_body_bytes));
                        let buf = std::mem::take(&mut conn.buf);
                        match parser.feed(&buf) {
                            Ok(reqs) => {
                                conn.h2 = Some(parser);
                                conn.last = Instant::now();
                                for req in reqs {
                                    out.push(TrackedMessage {
                                        key: *key,
                                        result: MessageResult::Request(req),
                                    });
                                }
                            }
                            Err(_) => remove = true,
                        }
                    }
                    break;
                }
                Proto::Undecided => break,
            }
        }
        if remove {
            self.conns.remove(key);
        }
        out
    }

    /// Drop connections idle longer than `idle`. Returns number removed.
    pub fn evict_idle(&mut self) -> usize {
        let idle = self.idle;
        let before = self.conns.len();
        self.conns.retain(|_, c| c.last.elapsed() < idle);
        self.pending.retain(|_, q| {
            q.retain(|(t, _, _)| t.elapsed() < idle);
            !q.is_empty()
        });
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
            MessageResult::Tls(_) => panic!("expected request"),
            MessageResult::Response { .. } => panic!("expected request"),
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
            MessageResult::Tls(_) => panic!("expected request"),
            MessageResult::Response { .. } => panic!("expected request"),
        }
    }

    fn client_hello() -> Vec<u8> {
        let host = b"example.com";
        let mut sni = Vec::new();
        sni.extend_from_slice(&0u16.to_be_bytes()); // server_name extension type
        sni.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes()); // extension data len
        sni.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes()); // server_name_list len
        sni.push(0); // host_name
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression methods
        body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        hs.extend_from_slice(&[
            ((body.len() >> 16) & 0xff) as u8,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ]);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn tls_client_hello_split_across_segments() {
        let key = tcp_key();
        let mut t = tracker();
        assert!(t.feed(&key, 1000, 0x02, &[]).is_empty());

        let hello = client_hello();
        let (a, b) = hello.split_at(hello.len() / 2);
        assert!(t.feed(&key, 1001, 0x10, a).is_empty());
        let out = t.feed(&key, 1001 + a.len() as u32, 0x18, b);
        assert_eq!(out.len(), 1);
        match &out[0].result {
            MessageResult::Tls(TlsHandshake::ClientHello(info)) => {
                assert_eq!(info.sni, Some("example.com".to_string()));
            }
            _ => panic!("expected TLS ClientHello"),
        }
    }

    fn h2c_payload() -> Vec<u8> {
        let mut p = crate::http2::PREFACE.to_vec();
        // SETTINGS frame, empty
        p.extend_from_slice(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0]);
        // HEADERS frame on stream 1, END_HEADERS | END_STREAM
        p.extend_from_slice(&[0, 0, 6, 0x01, 0x05, 0, 0, 0, 1]);
        p.extend_from_slice(&[0x82, 0x84, 0x86, 0x01, 0x01, b'x']);
        p
    }

    fn assert_h2_request(out: &[TrackedMessage]) {
        assert_eq!(out.len(), 1);
        match &out[0].result {
            MessageResult::Request(r) => {
                assert_eq!(r.method, "GET");
                assert_eq!(r.uri, "/");
                assert_eq!(r.version, "HTTP/2.0");
                assert!(r.headers.contains(&("Host".to_string(), "x".to_string())));
            }
            _ => panic!("expected HTTP/2 request"),
        }
    }

    #[test]
    fn h2c_preface_and_headers_emit_request() {
        let key = tcp_key();
        let payload = h2c_payload();

        let mut t = tracker();
        let out = t.feed(&key, 1000, 0x18, &payload);
        assert_h2_request(&out);

        let mut t = tracker();
        let (a, b) = payload.split_at(10);
        assert!(t.feed(&key, 1000, 0x10, a).is_empty());
        let out = t.feed(&key, 1000 + a.len() as u32, 0x18, b);
        assert_h2_request(&out);
    }

    fn server_key() -> FlowKey {
        FlowKey {
            src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            sport: 80,
            dport: 40000,
            proto: 6,
        }
    }

    #[test]
    fn response_pairs_with_request() {
        let a = tcp_key();
        let b = server_key();
        let mut t = tracker();
        assert!(t.feed(&a, 1000, 0x02, &[]).is_empty());
        let out = t.feed(&a, 1001, 0x18, b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n");
        assert_eq!(out.len(), 1);
        assert!(matches!(out[0].result, MessageResult::Request(_)));

        assert!(t.feed(&b, 500, 0x02, &[]).is_empty());
        let out = t.feed(&b, 501, 0x18, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        assert_eq!(out.len(), 1);
        match &out[0].result {
            MessageResult::Response { key, req, resp } => {
                assert_eq!(*key, a);
                let r = req.as_ref().expect("paired request");
                assert_eq!(r.uri, "/x");
                assert_eq!(resp.status, 200);
                assert_eq!(resp.body, b"hello");
            }
            _ => panic!("expected Response"),
        }
    }

    #[test]
    fn pipelined_requests_pair_fifo() {
        let a = tcp_key();
        let b = server_key();
        let mut t = tracker();
        let reqs = b"GET /one HTTP/1.1\r\nHost: h\r\n\r\nGET /two HTTP/1.1\r\nHost: h\r\n\r\n";
        let out = t.feed(&a, 1000, 0x18, reqs);
        assert_eq!(out.len(), 2);
        for m in &out {
            assert!(matches!(m.result, MessageResult::Request(_)));
        }

        let resps = b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\nHTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n";
        let out = t.feed(&b, 500, 0x18, resps);
        assert_eq!(out.len(), 2);
        let got: Vec<(String, u16)> = out
            .iter()
            .map(|m| match &m.result {
                MessageResult::Response { key, req, resp } => {
                    assert_eq!(*key, a);
                    (req.as_ref().expect("paired request").uri.clone(), resp.status)
                }
                _ => panic!("expected Response"),
            })
            .collect();
        assert_eq!(
            got,
            vec![("/one".to_string(), 201), ("/two".to_string(), 202)]
        );
    }

    #[test]
    fn response_without_request_uses_reverse_key() {
        let a = tcp_key();
        let b = server_key();
        let mut t = tracker();
        let out = t.feed(&b, 500, 0x18, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        assert_eq!(out.len(), 1);
        match &out[0].result {
            MessageResult::Response { key, req, resp } => {
                assert!(req.is_none());
                assert_eq!(*key, a);
                assert_eq!(resp.status, 200);
            }
            _ => panic!("expected Response"),
        }
    }

    #[test]
    fn response_http_status_does_not_get_parsed_as_request() {
        let b = server_key();
        let mut t = tracker();
        let out = t.feed(&b, 500, 0x18, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        assert_eq!(out.len(), 1);
        assert!(matches!(out[0].result, MessageResult::Response { .. }));
    }
}
