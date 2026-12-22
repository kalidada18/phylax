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
}

impl Default for HttpLimits {
    fn default() -> Self {
        HttpLimits {
            max_header_count: 100,
            max_header_bytes: 8192,
            max_uri_bytes: 8192,
            max_body_bytes: 131072,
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
        let (name, value) = match line.split_once(':') {
            Some((n, v)) => (n.trim(), v.trim()),
            None => return close(920100, "Malformed header line", Severity::High),
        };
        if name.is_empty() {
            return close(920100, "Malformed header line", Severity::High);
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
    if has_te {
        if cl_count > 0 {
            return close(920160, "Transfer-Encoding with Content-Length", Severity::High);
        }
        return close(920170, "Unsupported Transfer-Encoding", Severity::Medium);
    }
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
        body: buf[header_end + 4..total].to_vec(),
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn rejects_transfer_encoding_alone() {
        let raw = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(close_id(parse_request(raw, &HttpLimits::default())), 920170);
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
}
