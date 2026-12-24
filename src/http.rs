use crate::content::{decode_chunked, decode_content, ChunkedResult};
use crate::event::Severity;

#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub method: String,
    pub uri: String,
    pub path: String,
    pub query: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub body_truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationIssue {
    pub id: u32,
    pub message: String,
    pub severity: Severity,
}

#[derive(Clone, Debug)]
pub struct HttpLimits {
    pub max_header_count: usize,
    pub max_header_bytes: usize,
    pub max_uri_bytes: usize,
    pub max_body_bytes: usize,
    pub max_decompression_ratio: usize,
    pub max_decompressed_bytes: usize,
}

impl Default for HttpLimits {
    fn default() -> Self {
        HttpLimits {
            max_header_count: 100,
            max_header_bytes: 8192,
            max_uri_bytes: 8192,
            max_body_bytes: 131072,
            max_decompression_ratio: 100,
            max_decompressed_bytes: 1048576,
        }
    }
}

pub enum ParseOutcome {
    NeedMore,
    Complete { req: HttpRequest, consumed: usize },
    Close { issue: ValidationIssue },
}

fn close(id: u32, msg: &str, severity: Severity) -> ParseOutcome {
    ParseOutcome::Close {
        issue: ValidationIssue {
            id,
            message: msg.to_string(),
            severity,
        },
    }
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn parse_content_length(v: &str) -> Option<usize> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse::<usize>().ok()
}

fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect()
}

/// None = no Transfer-Encoding header; Some(true) = exactly "chunked"; Some(false) = unsupported.
fn transfer_encoding_kind(headers: &[(String, String)]) -> Option<bool> {
    let vals = header_values(headers, "transfer-encoding");
    if vals.is_empty() {
        return None;
    }
    Some(vals.iter().all(|v| v.trim().eq_ignore_ascii_case("chunked")))
}

fn decompress_body(
    headers: &[(String, String)],
    body: Vec<u8>,
    limits: &HttpLimits,
) -> Result<Vec<u8>, ValidationIssue> {
    let enc = header_values(headers, "content-encoding").join(",");
    let enc = enc.trim();
    if body.is_empty() || enc.is_empty() || enc.eq_ignore_ascii_case("identity") {
        return Ok(body);
    }
    decode_content(
        enc,
        &body,
        limits.max_decompressed_bytes,
        limits.max_decompression_ratio,
    )
    .map_err(|_| ValidationIssue {
        id: 920200,
        message: "Body decompression failed or exceeded limit".to_string(),
        severity: Severity::Medium,
    })
}

pub fn parse_request(buf: &[u8], limits: &HttpLimits) -> ParseOutcome {
    let header_end = match buf.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => i,
        None => {
            if buf.len() > limits.max_header_bytes {
                return close(920130, "Request header block exceeds limit", Severity::Medium);
            }
            return ParseOutcome::NeedMore;
        }
    };
    if header_end > limits.max_header_bytes {
        return close(920130, "Request header block exceeds limit", Severity::Medium);
    }

    let header_block = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_block.split("\r\n");

    let request_line = lines.next().unwrap_or("");
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() != 3
        || !is_token(parts[0])
        || !matches!(parts[2], "HTTP/1.0" | "HTTP/1.1")
    {
        return close(920100, "Invalid HTTP request line", Severity::High);
    }
    let (method, target, version) = (parts[0], parts[1], parts[2]);

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') {
            return close(920140, "Obsolete header line folding not allowed", Severity::High);
        }
        let (raw_name, raw_value) = match line.split_once(':') {
            Some((n, v)) => (n, v),
            None => return close(920100, "Malformed header line", Severity::High),
        };
        let name = raw_name.trim();
        let value = raw_value.trim();
        if name.is_empty() {
            return close(920100, "Malformed header line", Severity::High);
        }
        let is_cl = name.eq_ignore_ascii_case("content-length");
        let is_te = name.eq_ignore_ascii_case("transfer-encoding");
        if is_cl || is_te {
            if raw_name != name {
                return close(920271, "Whitespace between framing header name and colon", Severity::High);
            }
            let after_sp_tab = raw_value.trim_start_matches([' ', '\t']);
            if after_sp_tab.as_bytes().first().map(|b| b.is_ascii_control()).unwrap_or(false) {
                return close(920272, "Control character prefix in framing header value", Severity::High);
            }
            if is_te {
                let bare = raw_value.trim_matches([' ', '\t']);
                if bare.to_ascii_lowercase().contains("chunked") && !bare.eq_ignore_ascii_case("chunked") {
                    return close(920273, "Obfuscated Transfer-Encoding token containing 'chunked'", Severity::High);
                }
            }
        }
        headers.push((name.to_string(), value.to_string()));
    }

    let mut cl_count = 0usize;
    let mut body_len: usize = 0;
    let mut has_te = false;
    for (name, value) in &headers {
        if name.eq_ignore_ascii_case("content-length") {
            cl_count += 1;
            match parse_content_length(value) {
                Some(n) => body_len = n,
                None => {
                    return close(920150, "Duplicate or invalid Content-Length", Severity::High)
                }
            }
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
        }
    }
    if cl_count > 1 {
        return close(920150, "Duplicate or invalid Content-Length", Severity::High);
    }
    if has_te && cl_count > 0 {
        return close(920160, "Transfer-Encoding with Content-Length", Severity::High);
    }

    let (body, total) = if has_te {
        if transfer_encoding_kind(&headers) != Some(true) {
            return close(920170, "Unsupported Transfer-Encoding", Severity::Medium);
        }
        match decode_chunked(
            &buf[header_end + 4..],
            limits.max_body_bytes,
            limits.max_header_bytes,
        ) {
            ChunkedResult::NeedMore => return ParseOutcome::NeedMore,
            ChunkedResult::Error(e) => {
                if e == "body too large" {
                    return close(920180, "Body exceeds inspection limit", Severity::Low);
                }
                return close(920190, "Malformed chunked body", Severity::High);
            }
            ChunkedResult::Complete {
                body, consumed, ..
            } => {
                let total = match header_end
                    .checked_add(4)
                    .and_then(|n| n.checked_add(consumed))
                {
                    Some(t) => t,
                    None => return close(920190, "Malformed chunked body", Severity::High),
                };
                (body, total)
            }
        }
    } else {
        if body_len > limits.max_body_bytes {
            return close(920180, "Body exceeds inspection limit", Severity::Low);
        }
        let total = match header_end
            .checked_add(4)
            .and_then(|n| n.checked_add(body_len))
        {
            Some(t) => t,
            None => return ParseOutcome::NeedMore,
        };
        if buf.len() < total {
            return ParseOutcome::NeedMore;
        }
        (buf[header_end + 4..total].to_vec(), total)
    };

    let body = match decompress_body(&headers, body, limits) {
        Ok(b) => b,
        Err(issue) => return ParseOutcome::Close { issue },
    };

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let req = HttpRequest {
        method: method.to_string(),
        uri: target.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        version: version.to_string(),
        headers,
        body,
        body_truncated: false,
    };
    ParseOutcome::Complete { req, consumed: total }
}

pub fn validate_request(
    req: &HttpRequest,
    limits: &HttpLimits,
    method_allowlist: &[&str],
) -> Vec<ValidationIssue> {
    let mut issues = Vec::new();
    let issue = |id: u32, message: String, severity: Severity| ValidationIssue { id, message, severity };

    // ponytail: starter validation subset; extend with CRS protocol rules later
    if !method_allowlist.iter().any(|m| *m == req.method) {
        issues.push(issue(
            920110,
            format!("Method not allowed: {}", req.method),
            Severity::Medium,
        ));
    }
    if req.uri.len() > limits.max_uri_bytes {
        issues.push(issue(
            920250,
            "URI length limit exceeded".to_string(),
            Severity::Medium,
        ));
    }
    if req.headers.len() > limits.max_header_count {
        issues.push(issue(
            920120,
            "Too many request headers".to_string(),
            Severity::Medium,
        ));
    }
    for (name, value) in &req.headers {
        let bad_value = value.bytes().any(|b| b < 0x20 && b != b'\t');
        if name.is_empty() || bad_value {
            issues.push(issue(
                920100,
                "Malformed header line".to_string(),
                Severity::High,
            ));
        }
    }
    if req.version == "HTTP/1.1" {
        let has_host = req
            .headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("host"));
        let absolute = req
            .uri
            .get(..7)
            .map_or(false, |s| s.eq_ignore_ascii_case("http://"))
            || req
                .uri
                .get(..8)
                .map_or(false, |s| s.eq_ignore_ascii_case("https://"));
        if !has_host && !absolute {
            issues.push(issue(
                920280,
                "Request missing Host header".to_string(),
                Severity::Low,
            ));
        }
    }
    issues
}

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub version: String,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub body_truncated: bool,
}

pub enum ResponseOutcome {
    NeedMore,
    Complete { resp: HttpResponse, consumed: usize },
    Close { issue: ValidationIssue },
}

fn resp_close(id: u32, msg: &str, severity: Severity) -> ResponseOutcome {
    ResponseOutcome::Close {
        issue: ValidationIssue {
            id,
            message: msg.to_string(),
            severity,
        },
    }
}

/// Incremental parse of one HTTP/1 response from the front of buf.
pub fn parse_response(buf: &[u8], limits: &HttpLimits) -> ResponseOutcome {
    let header_end = match buf.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => i,
        None => {
            if buf.len() > limits.max_header_bytes {
                return resp_close(
                    920130,
                    "Response header block exceeds limit",
                    Severity::Medium,
                );
            }
            return ResponseOutcome::NeedMore;
        }
    };
    if header_end > limits.max_header_bytes {
        return resp_close(
            920130,
            "Response header block exceeds limit",
            Severity::Medium,
        );
    }

    let header_block = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_block.split("\r\n");

    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    let status_str = parts.next().unwrap_or("");
    let reason = parts.next().unwrap_or("").trim().to_string();
    let status = if matches!(version, "HTTP/1.0" | "HTTP/1.1")
        && status_str.len() == 3
        && status_str.bytes().all(|b| b.is_ascii_digit())
    {
        match status_str.parse::<u16>() {
            Ok(s) if (100..=599).contains(&s) => s,
            _ => {
                return resp_close(
                    920100,
                    "Invalid HTTP response status line",
                    Severity::High,
                )
            }
        }
    } else {
        return resp_close(920100, "Invalid HTTP response status line", Severity::High);
    };

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') {
            return resp_close(
                920140,
                "Obsolete header line folding not allowed",
                Severity::High,
            );
        }
        let (name, value) = match line.split_once(':') {
            Some((n, v)) => (n.trim(), v.trim()),
            None => return resp_close(920100, "Malformed header line", Severity::High),
        };
        if name.is_empty() {
            return resp_close(920100, "Malformed header line", Severity::High);
        }
        headers.push((name.to_string(), value.to_string()));
    }
    if headers.len() > limits.max_header_count {
        return resp_close(920120, "Too many response headers", Severity::Medium);
    }

    let no_body = (100..=199).contains(&status) || status == 204 || status == 304;
    let (body, consumed) = if no_body {
        (Vec::new(), header_end + 4)
    } else {
        let mut cl_count = 0usize;
        let mut body_len: usize = 0;
        for (name, value) in &headers {
            if name.eq_ignore_ascii_case("content-length") {
                cl_count += 1;
                match parse_content_length(value) {
                    Some(n) => body_len = n,
                    None => {
                        return resp_close(
                            920150,
                            "Duplicate or invalid Content-Length",
                            Severity::High,
                        )
                    }
                }
            }
        }
        if cl_count > 1 {
            return resp_close(920150, "Duplicate or invalid Content-Length", Severity::High);
        }
        let te = transfer_encoding_kind(&headers);
        if te.is_some() && cl_count > 0 {
            return resp_close(920160, "Transfer-Encoding with Content-Length", Severity::High);
        }
        if let Some(is_chunked) = te {
            if !is_chunked {
                return resp_close(920170, "Unsupported Transfer-Encoding", Severity::Medium);
            }
            match decode_chunked(
                &buf[header_end + 4..],
                limits.max_body_bytes,
                limits.max_header_bytes,
            ) {
                ChunkedResult::NeedMore => return ResponseOutcome::NeedMore,
                ChunkedResult::Error(e) => {
                    if e == "body too large" {
                        return resp_close(
                            920180,
                            "Body exceeds inspection limit",
                            Severity::Low,
                        );
                    }
                    return resp_close(920190, "Malformed chunked body", Severity::High);
                }
                ChunkedResult::Complete {
                    body, consumed, ..
                } => {
                    let total = match header_end
                        .checked_add(4)
                        .and_then(|n| n.checked_add(consumed))
                    {
                        Some(t) => t,
                        None => return resp_close(920190, "Malformed chunked body", Severity::High),
                    };
                    (body, total)
                }
            }
        } else if cl_count == 1 {
            if body_len > limits.max_body_bytes {
                return resp_close(920180, "Body exceeds inspection limit", Severity::Low);
            }
            let total = match header_end
                .checked_add(4)
                .and_then(|n| n.checked_add(body_len))
            {
                Some(t) => t,
                None => return ResponseOutcome::NeedMore,
            };
            if buf.len() < total {
                return ResponseOutcome::NeedMore;
            }
            (buf[header_end + 4..total].to_vec(), total)
        } else {
            (Vec::new(), header_end + 4)
        }
    };

    let body = match decompress_body(&headers, body, limits) {
        Ok(b) => b,
        Err(issue) => return ResponseOutcome::Close { issue },
    };

    let resp = HttpResponse {
        version: version.to_string(),
        status,
        reason,
        headers,
        body,
        body_truncated: false,
    };
    ResponseOutcome::Complete { resp, consumed }
}

/// True if buf's first line (complete, containing '\n') looks like an HTTP response.
pub fn looks_like_http_response(buf: &[u8]) -> bool {
    let nl = match buf.iter().position(|&b| b == b'\n') {
        Some(i) => i,
        None => return false,
    };
    let line = &buf[..nl];
    line.starts_with(b"HTTP/1.0 ") || line.starts_with(b"HTTP/1.1 ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = GzEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn close_id(outcome: ParseOutcome) -> u32 {
        match outcome {
            ParseOutcome::Close { issue } => issue.id,
            ParseOutcome::NeedMore => panic!("expected Close, got NeedMore"),
            ParseOutcome::Complete { .. } => panic!("expected Close, got Complete"),
        }
    }

    fn complete(outcome: ParseOutcome) -> (HttpRequest, usize) {
        match outcome {
            ParseOutcome::Complete { req, consumed } => (req, consumed),
            ParseOutcome::NeedMore => panic!("expected Complete, got NeedMore"),
            ParseOutcome::Close { issue } => panic!("expected Complete, got Close {}", issue.id),
        }
    }

    fn resp_complete(outcome: ResponseOutcome) -> (HttpResponse, usize) {
        match outcome {
            ResponseOutcome::Complete { resp, consumed } => (resp, consumed),
            ResponseOutcome::NeedMore => panic!("expected Complete, got NeedMore"),
            ResponseOutcome::Close { issue } => panic!("expected Complete, got Close {}", issue.id),
        }
    }

    fn resp_close_id(outcome: ResponseOutcome) -> u32 {
        match outcome {
            ResponseOutcome::Close { issue } => issue.id,
            ResponseOutcome::NeedMore => panic!("expected Close, got NeedMore"),
            ResponseOutcome::Complete { .. } => panic!("expected Close, got Complete"),
        }
    }

    #[test]
    fn parses_simple_get() {
        let raw = b"GET /index.html?a=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let (req, consumed) = complete(parse_request(raw, &HttpLimits::default()));
        assert_eq!(consumed, raw.len());
        assert_eq!(req.method, "GET");
        assert_eq!(req.uri, "/index.html?a=1");
        assert_eq!(req.path, "/index.html");
        assert_eq!(req.query, "a=1");
        assert_eq!(req.version, "HTTP/1.1");
        assert_eq!(req.headers, vec![("Host".to_string(), "example.com".to_string())]);
        assert!(req.body.is_empty());
        assert!(!req.body_truncated);
    }

    #[test]
    fn need_more_headers_and_body() {
        let limits = HttpLimits::default();
        assert!(matches!(
            parse_request(b"GET / HTTP/1.1\r\nHost: x\r\n", &limits),
            ParseOutcome::NeedMore
        ));
        let partial = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nab";
        assert!(matches!(parse_request(partial, &limits), ParseOutcome::NeedMore));
    }

    #[test]
    fn post_captures_body() {
        let raw = b"POST /submit HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello";
        let (req, consumed) = complete(parse_request(raw, &HttpLimits::default()));
        assert_eq!(consumed, raw.len());
        assert_eq!(req.body, b"hello");
    }

    #[test]
    fn rejects_duplicate_content_length() {
        let raw = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(close_id(parse_request(raw, &HttpLimits::default())), 920150);
    }

    #[test]
    fn rejects_te_with_cl() {
        let raw = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(close_id(parse_request(raw, &HttpLimits::default())), 920160);
    }

    #[test]
    fn rejects_unsupported_transfer_encoding() {
        let raw = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n";
        assert_eq!(close_id(parse_request(raw, &HttpLimits::default())), 920170);
    }

    #[test]
    fn detects_obfuscated_framing_headers_desync() {
        // Space before colon on Transfer-Encoding without CL (proxy may ignore it -> CL.TE).
        let r1 = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding : chunked\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(close_id(parse_request(r1, &HttpLimits::default())), 920271);
        // Vertical tab before 'chunked' (trim() would otherwise hide it).
        let r2 = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: \x0bchunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        assert_eq!(close_id(parse_request(r2, &HttpLimits::default())), 920272);
        // Non-standard token containing 'chunked'.
        let r3 = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: xchunked\r\n\r\n";
        assert_eq!(close_id(parse_request(r3, &HttpLimits::default())), 920273);
        // CL with space before colon.
        let r4 = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length : 5\r\n\r\nhello";
        assert_eq!(close_id(parse_request(r4, &HttpLimits::default())), 920271);
        // Normal TE header still works.
        let ok = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        assert!(matches!(parse_request(ok, &HttpLimits::default()), ParseOutcome::Complete { .. }));
    }

    #[test]
    fn chunked_post_decoded() {
        let raw = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (req, consumed) = complete(parse_request(raw, &HttpLimits::default()));
        assert_eq!(req.body, b"hello world");
        assert_eq!(consumed, raw.len());
        assert!(!req.body_truncated);
    }

    #[test]
    fn chunked_request_need_more() {
        let raw = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n";
        assert!(matches!(
            parse_request(raw, &HttpLimits::default()),
            ParseOutcome::NeedMore
        ));
    }

    #[test]
    fn malformed_chunked_request() {
        let raw = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\nhello\r\n0\r\n\r\n";
        assert_eq!(close_id(parse_request(raw, &HttpLimits::default())), 920190);
    }

    #[test]
    fn chunked_request_oversized() {
        let limits = HttpLimits {
            max_body_bytes: 4,
            ..HttpLimits::default()
        };
        let raw = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        assert_eq!(close_id(parse_request(raw, &limits)), 920180);
    }

    #[test]
    fn gzip_request_body_decoded() {
        let body = gzip(b"hello gzip request");
        let mut raw = format!(
            "POST / HTTP/1.1\r\nHost: x\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        raw.extend_from_slice(&body);
        let (req, consumed) = complete(parse_request(&raw, &HttpLimits::default()));
        assert_eq!(consumed, raw.len());
        assert_eq!(req.body, b"hello gzip request");
    }

    #[test]
    fn gzip_request_bomb_rejected() {
        let body = gzip(&vec![0u8; 1024 * 1024]);
        let limits = HttpLimits {
            max_decompression_ratio: 5,
            max_decompressed_bytes: 2_000_000,
            ..HttpLimits::default()
        };
        let mut raw = format!(
            "POST / HTTP/1.1\r\nHost: x\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        raw.extend_from_slice(&body);
        assert_eq!(close_id(parse_request(&raw, &limits)), 920200);
    }

    #[test]
    fn rejects_obs_fold() {
        let raw = b"GET / HTTP/1.1\r\nHost: x\r\n X-Injected: y\r\n\r\n";
        assert_eq!(close_id(parse_request(raw, &HttpLimits::default())), 920140);
    }

    #[test]
    fn rejects_oversized_header_block() {
        let limits = HttpLimits {
            max_header_bytes: 16,
            ..HttpLimits::default()
        };
        let raw = b"GET /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: x\r\n\r\n";
        assert_eq!(close_id(parse_request(raw, &limits)), 920130);
        let no_term = vec![b'A'; 32];
        assert_eq!(close_id(parse_request(&no_term, &limits)), 920130);
    }

    #[test]
    fn validates_allowlist_uri_headers_host() {
        let allow = ["GET", "POST"];
        let limits = HttpLimits {
            max_header_count: 1,
            max_uri_bytes: 4,
            ..HttpLimits::default()
        };
        let req = HttpRequest {
            method: "TRACE".to_string(),
            uri: "/longpath".to_string(),
            path: "/longpath".to_string(),
            query: String::new(),
            version: "HTTP/1.1".to_string(),
            headers: vec![("X-A".to_string(), "1".to_string()), ("X-B".to_string(), "2".to_string())],
            body: Vec::new(),
            body_truncated: false,
        };
        let issues = validate_request(&req, &limits, &allow);
        let ids: Vec<u32> = issues.iter().map(|i| i.id).collect();
        assert_eq!(ids, vec![920110, 920250, 920120, 920280]);
        assert_eq!(issues[0].message, "Method not allowed: TRACE");

        let ok_req = HttpRequest {
            method: "GET".to_string(),
            uri: "/a".to_string(),
            path: "/a".to_string(),
            query: String::new(),
            version: "HTTP/1.1".to_string(),
            headers: vec![("Host".to_string(), "example.com".to_string())],
            body: Vec::new(),
            body_truncated: false,
        };
        assert!(validate_request(&ok_req, &HttpLimits::default(), &allow).is_empty());
    }

    #[test]
    fn response_simple_with_content_length() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let (resp, consumed) = resp_complete(parse_response(raw, &HttpLimits::default()));
        assert_eq!(consumed, raw.len());
        assert_eq!(resp.version, "HTTP/1.1");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.reason, "OK");
        assert_eq!(
            resp.headers,
            vec![("Content-Length".to_string(), "5".to_string())]
        );
        assert_eq!(resp.body, b"hello");
        assert!(!resp.body_truncated);
    }

    #[test]
    fn response_chunked_body() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (resp, consumed) = resp_complete(parse_response(raw, &HttpLimits::default()));
        assert_eq!(resp.body, b"hello world");
        assert_eq!(consumed, raw.len());
    }

    #[test]
    fn response_gzip_body_decoded() {
        let body = gzip(b"hello gzip response");
        let mut raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        raw.extend_from_slice(&body);
        let (resp, consumed) = resp_complete(parse_response(&raw, &HttpLimits::default()));
        assert_eq!(resp.body, b"hello gzip response");
        assert_eq!(consumed, raw.len());
    }

    #[test]
    fn response_gzip_bomb_rejected() {
        let body = gzip(&vec![0u8; 1024 * 1024]);
        let limits = HttpLimits {
            max_decompression_ratio: 5,
            max_decompressed_bytes: 2_000_000,
            ..HttpLimits::default()
        };
        let mut raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        raw.extend_from_slice(&body);
        assert_eq!(resp_close_id(parse_response(&raw, &limits)), 920200);
    }

    #[test]
    fn response_304_no_body() {
        let raw = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n";
        let (resp, consumed) = resp_complete(parse_response(raw, &HttpLimits::default()));
        assert_eq!(resp.status, 304);
        assert!(resp.body.is_empty());
        assert_eq!(consumed, raw.len());
    }

    #[test]
    fn response_204_no_body() {
        let raw = b"HTTP/1.1 204 No Content\r\n\r\n";
        let (resp, consumed) = resp_complete(parse_response(raw, &HttpLimits::default()));
        assert_eq!(resp.status, 204);
        assert!(resp.body.is_empty());
        assert_eq!(consumed, raw.len());
    }

    #[test]
    fn response_100_continue_then_next_response() {
        let first = b"HTTP/1.1 100 Continue\r\n\r\n";
        let mut full = first.to_vec();
        full.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
        let (r1, consumed) = resp_complete(parse_response(&full, &HttpLimits::default()));
        assert_eq!(r1.status, 100);
        assert!(r1.body.is_empty());
        assert_eq!(consumed, first.len());
        let (r2, _) = resp_complete(parse_response(&full[consumed..], &HttpLimits::default()));
        assert_eq!(r2.status, 200);
        assert_eq!(r2.body, b"hi");
    }

    #[test]
    fn response_malformed_status_line() {
        assert_eq!(
            resp_close_id(parse_response(b"HTTP/1.1 abc OK\r\n\r\n", &HttpLimits::default())),
            920100
        );
        assert_eq!(
            resp_close_id(parse_response(b"HTTP/2 200 OK\r\n\r\n", &HttpLimits::default())),
            920100
        );
        assert_eq!(
            resp_close_id(parse_response(b"HTTP/1.1 099 Bad\r\n\r\n", &HttpLimits::default())),
            920100
        );
        assert_eq!(
            resp_close_id(parse_response(b"HTTP/1.1 600 Bad\r\n\r\n", &HttpLimits::default())),
            920100
        );
        assert_eq!(
            resp_close_id(parse_response(b"garbage\r\n\r\n", &HttpLimits::default())),
            920100
        );
    }

    #[test]
    fn response_duplicate_content_length() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(resp_close_id(parse_response(raw, &HttpLimits::default())), 920150);
    }

    #[test]
    fn response_oversized_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 131073\r\n\r\n";
        assert_eq!(resp_close_id(parse_response(raw, &HttpLimits::default())), 920180);
    }

    #[test]
    fn response_need_more() {
        let limits = HttpLimits::default();
        assert!(matches!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Len", &limits),
            ResponseOutcome::NeedMore
        ));
        assert!(matches!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhe", &limits),
            ResponseOutcome::NeedMore
        ));
        assert!(matches!(
            parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhe", &limits),
            ResponseOutcome::NeedMore
        ));
    }

    #[test]
    fn response_te_errors() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n";
        assert_eq!(resp_close_id(parse_response(raw, &HttpLimits::default())), 920170);
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(resp_close_id(parse_response(raw, &HttpLimits::default())), 920160);
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n0\r\n\r\n";
        assert_eq!(resp_close_id(parse_response(raw, &HttpLimits::default())), 920190);
    }

    #[test]
    fn response_header_rules() {
        let raw = b"HTTP/1.1 200 OK\r\n X-Fold: y\r\n\r\n";
        assert_eq!(resp_close_id(parse_response(raw, &HttpLimits::default())), 920140);
        let raw = b"HTTP/1.1 200 OK\r\nBadHeader\r\n\r\n";
        assert_eq!(resp_close_id(parse_response(raw, &HttpLimits::default())), 920100);
        let limits = HttpLimits {
            max_header_count: 1,
            ..HttpLimits::default()
        };
        let raw = b"HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n\r\n";
        assert_eq!(resp_close_id(parse_response(raw, &limits)), 920120);
    }

    #[test]
    fn response_no_cl_no_te_is_empty_body() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n";
        let (resp, consumed) = resp_complete(parse_response(raw, &HttpLimits::default()));
        assert!(resp.body.is_empty());
        assert_eq!(consumed, raw.len());
    }

    #[test]
    fn looks_like_response_sniffing() {
        assert!(looks_like_http_response(b"HTTP/1.1 200 OK\r\n"));
        assert!(looks_like_http_response(b"HTTP/1.0 404 Not Found\r\n\r\n"));
        assert!(!looks_like_http_response(b"HTTP/1.1 200 OK"));
        assert!(!looks_like_http_response(b"GET / HTTP/1.1\r\n"));
        assert!(!looks_like_http_response(b""));
        assert!(!looks_like_http_response(b"HTTP/1.2 200 OK\r\n"));
    }
}
