use crate::http::HttpRequest;
use quick_xml::events::{BytesRef, BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use serde_json::Value;

const MAX_FIELDS: usize = 10_000;
const MAX_MULTIPART_PARTS: usize = 100;
const MAX_PART_BYTES: usize = 131_072;
const MAX_FILENAME_BYTES: usize = 255;
const MAX_JSON_DEPTH: usize = 32;
const MAX_JSON_NODES: usize = 10_000;
const MAX_XML_EVENTS: usize = 50_000;
const MAX_XML_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedField {
    pub label: &'static str, // "ARGS" | "REQUEST_COOKIES" | "FILES"
    pub name: Option<String>,
    pub raw: String,
}

/// Extract structured fields from an HTTP request's body (by Content-Type) and Cookie header.
/// Bounds: max 10000 emitted fields, max 100 multipart parts, part size 131072 bytes (truncate),
/// filename 255 bytes, JSON depth 32 / node cap 10000, XML 50000 events / depth 64.
/// Never panics on malformed input.
pub fn extract_fields(req: &HttpRequest) -> Vec<ExtractedField> {
    let mut out = Vec::new();

    for (hname, hval) in &req.headers {
        if !hname.eq_ignore_ascii_case("cookie") {
            continue;
        }
        for pair in hval.split(';') {
            let (name, value) = match pair.trim().split_once('=') {
                Some((n, v)) => (n.trim(), v.trim()),
                None => continue,
            };
            if name.is_empty() || value.is_empty() {
                continue;
            }
            if !push(&mut out, "REQUEST_COOKIES", Some(name.to_string()), value.to_string()) {
                return out;
            }
        }
    }

    let (media, boundary) = match parse_content_type(&req.headers) {
        Some(x) => x,
        None => return out,
    };

    if media == "application/x-www-form-urlencoded" {
        extract_form(&req.body, &mut out);
    } else if media == "application/json" || media.ends_with("+json") {
        extract_json(&req.body, &mut out);
    } else if media == "multipart/form-data" {
        if let Some(b) = boundary {
            extract_multipart(&req.body, &b, &mut out);
        }
    } else if media == "application/xml" || media == "text/xml" || media.ends_with("+xml") {
        extract_xml(&req.body, &mut out);
    }
    out
}

fn push(out: &mut Vec<ExtractedField>, label: &'static str, name: Option<String>, raw: String) -> bool {
    if out.len() >= MAX_FIELDS {
        return false;
    }
    out.push(ExtractedField { label, name, raw });
    true
}

fn parse_content_type(headers: &[(String, String)]) -> Option<(String, Option<String>)> {
    let value = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-type"))?
        .1
        .trim();
    if value.is_empty() {
        return None;
    }
    let mut parts = value.split(';');
    let media = parts.next()?.trim().to_ascii_lowercase();
    if media.is_empty() {
        return None;
    }
    let mut boundary = None;
    for p in parts {
        if let Some((k, v)) = p.trim().split_once('=') {
            if k.trim().eq_ignore_ascii_case("boundary") && boundary.is_none() {
                let mut val = v.trim();
                if val.len() >= 2
                    && ((val.starts_with('"') && val.ends_with('"'))
                        || (val.starts_with('\'') && val.ends_with('\'')))
                {
                    val = &val[1..val.len() - 1];
                }
                boundary = Some(val.to_string());
            }
        }
    }
    Some((media, boundary))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => match (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push((h << 4) | l);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn extract_form(body: &[u8], out: &mut Vec<ExtractedField>) {
    let s = String::from_utf8_lossy(body);
    for pair in s.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = url_decode(k);
        let value = url_decode(v);
        if key.is_empty() || value.is_empty() {
            continue;
        }
        if !push(out, "ARGS", Some(key), value) {
            break;
        }
    }
}

fn extract_json(body: &[u8], out: &mut Vec<ExtractedField>) {
    let value: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return,
    };
    let mut nodes = 0usize;
    walk_json(&value, None, 0, &mut nodes, out);
}

fn walk_json(
    v: &Value,
    path: Option<&str>,
    depth: usize,
    nodes: &mut usize,
    out: &mut Vec<ExtractedField>,
) {
    if depth > MAX_JSON_DEPTH || *nodes >= MAX_JSON_NODES || out.len() >= MAX_FIELDS {
        return;
    }
    *nodes += 1;
    match v {
        Value::Null => {}
        Value::Bool(b) => {
            push(out, "ARGS", path.map(|s| s.to_string()), b.to_string());
        }
        Value::Number(n) => {
            push(out, "ARGS", path.map(|s| s.to_string()), n.to_string());
        }
        Value::String(s) => {
            push(out, "ARGS", path.map(|s| s.to_string()), s.clone());
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                if *nodes >= MAX_JSON_NODES || out.len() >= MAX_FIELDS {
                    break;
                }
                let child = match path {
                    Some(p) => format!("{}[{}]", p, i),
                    None => format!("[{}]", i),
                };
                walk_json(item, Some(&child), depth + 1, nodes, out);
            }
        }
        Value::Object(map) => {
            for (k, val) in map {
                if *nodes >= MAX_JSON_NODES || out.len() >= MAX_FIELDS {
                    break;
                }
                let child = match path {
                    Some(p) => format!("{}.{}", p, k),
                    None => k.clone(),
                };
                walk_json(val, Some(&child), depth + 1, nodes, out);
            }
        }
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= haystack.len() || needle.len() > haystack.len() - from {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

fn parse_disposition(s: &str) -> (Option<String>, Option<String>) {
    let mut name = None;
    let mut filename = None;
    let mut chars = s.chars().peekable();

    while let Some(&c) = chars.peek() {
        if c == ';' {
            break;
        }
        chars.next();
    }

    loop {
        while let Some(&c) = chars.peek() {
            if c == ';' || c.is_whitespace() {
                chars.next();
            } else {
                break;
            }
        }
        if chars.peek().is_none() {
            break;
        }
        let mut key = String::new();
        while let Some(&c) = chars.peek() {
            if c == '=' || c == ';' {
                break;
            }
            key.push(c);
            chars.next();
        }
        let key = key.trim().to_ascii_lowercase();
        if chars.peek() == Some(&'=') {
            chars.next();
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    chars.next();
                } else {
                    break;
                }
            }
            let val = if chars.peek() == Some(&'"') {
                chars.next();
                let mut v = String::new();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            if let Some(esc) = chars.next() {
                                v.push(esc);
                            }
                        }
                        '"' => break,
                        _ => v.push(c),
                    }
                }
                v
            } else {
                let mut v = String::new();
                while let Some(&c) = chars.peek() {
                    if c == ';' {
                        break;
                    }
                    v.push(c);
                    chars.next();
                }
                v.trim().to_string()
            };
            match key.as_str() {
                "name" => {
                    if name.is_none() {
                        name = Some(val);
                    }
                }
                "filename" => {
                    if filename.is_none() {
                        filename = Some(val);
                    }
                }
                _ => {}
            }
        }
    }
    (name, filename)
}

fn extract_multipart(body: &[u8], boundary: &str, out: &mut Vec<ExtractedField>) {
    if boundary.is_empty() {
        return;
    }
    let mut delim = Vec::with_capacity(boundary.len() + 2);
    delim.extend_from_slice(b"--");
    delim.extend_from_slice(boundary.as_bytes());

    let mut pos = match find_bytes(body, &delim, 0) {
        Some(p) => p + delim.len(),
        None => return,
    };
    if body[pos..].starts_with(b"--") {
        return;
    }
    if body[pos..].starts_with(b"\r\n") {
        pos += 2;
    } else {
        return;
    }

    let mut marker = Vec::with_capacity(delim.len() + 2);
    marker.extend_from_slice(b"\r\n");
    marker.extend_from_slice(&delim);

    let mut parts = 0usize;
    while parts < MAX_MULTIPART_PARTS {
        if pos >= body.len() {
            break;
        }
        let hdr_end = match find_bytes(body, b"\r\n\r\n", pos) {
            Some(p) => p,
            None => break,
        };
        let headers = &body[pos..hdr_end];
        let body_start = hdr_end + 4;
        let next = match find_bytes(body, &marker, body_start) {
            Some(p) => p,
            None => break,
        };
        let part_body = &body[body_start..next];

        let headers_str = String::from_utf8_lossy(headers);
        let mut disposition = None;
        for line in headers_str.split("\r\n") {
            if let Some((hname, hval)) = line.split_once(':') {
                if hname.trim().eq_ignore_ascii_case("content-disposition") {
                    disposition = Some(hval);
                    break;
                }
            }
        }
        let (name, filename) = match disposition {
            Some(v) => parse_disposition(v),
            None => (None, None),
        };
        if let Some(name) = name.filter(|n| !n.is_empty()) {
            if !part_body.is_empty() {
                let truncated = &part_body[..part_body.len().min(MAX_PART_BYTES)];
                let raw = String::from_utf8_lossy(truncated).into_owned();
                if !push(out, "ARGS", Some(name.clone()), raw) {
                    break;
                }
            }
            if let Some(fname) = filename {
                if !fname.is_empty() && fname.len() <= MAX_FILENAME_BYTES {
                    if !push(out, "FILES", Some(name), fname) {
                        break;
                    }
                }
            }
        }
        parts += 1;

        let after = next + marker.len();
        if body[after..].starts_with(b"--") {
            break;
        }
        if body[after..].starts_with(b"\r\n") {
            pos = after + 2;
        } else {
            break;
        }
    }
}

fn local_name(name: &str) -> &str {
    match name.rsplit_once(':') {
        Some((_, local)) => local,
        None => name,
    }
}

fn emit_xml_attrs(e: &BytesStart<'_>, elem: &str, out: &mut Vec<ExtractedField>) {
    for attr in e.attributes() {
        let attr = match attr {
            Ok(a) => a,
            Err(_) => continue,
        };
        let key = local_name(attr.key.0);
        let value = match attr.normalized_value(XmlVersion::Implicit1_0) {
            Ok(v) => v.into_owned(),
            Err(_) => attr.value.to_string(),
        };
        if !push(out, "ARGS", Some(format!("{}@{}", elem, key)), value) {
            return;
        }
    }
}

fn resolve_general_ref(r: &BytesRef<'_>) -> Option<String> {
    if r.is_char_ref() {
        return r.resolve_char_ref().ok().flatten().map(|c| c.to_string());
    }
    let name: &str = r;
    match name {
        "amp" => Some("&".to_string()),
        "lt" => Some("<".to_string()),
        "gt" => Some(">".to_string()),
        "quot" => Some("\"".to_string()),
        "apos" => Some("'".to_string()),
        _ => None,
    }
}

fn extract_xml(body: &[u8], out: &mut Vec<ExtractedField>) {
    let text = String::from_utf8_lossy(body).into_owned();
    let mut reader = Reader::from_str(&text);
    let mut stack: Vec<String> = Vec::new();
    let mut events = 0usize;

    loop {
        events += 1;
        if events > MAX_XML_EVENTS {
            break;
        }
        let ev = match reader.read_event() {
            Ok(e) => e,
            Err(_) => break,
        };
        match ev {
            Event::Start(e) => {
                let name = local_name(e.name().into_inner()).to_string();
                if stack.len() < MAX_XML_DEPTH {
                    emit_xml_attrs(&e, &name, out);
                }
                stack.push(name);
            }
            Event::Empty(e) => {
                let name = local_name(e.name().into_inner()).to_string();
                if stack.len() < MAX_XML_DEPTH {
                    emit_xml_attrs(&e, &name, out);
                }
            }
            Event::End(_) => {
                stack.pop();
            }
            Event::Text(t) => {
                if stack.len() <= MAX_XML_DEPTH {
                    if let Some(elem) = stack.last() {
                        let content = t.xml10_content();
                        let s = content.trim();
                        if !s.is_empty()
                            && !push(out, "ARGS", Some(elem.clone()), s.to_string())
                        {
                            break;
                        }
                    }
                }
            }
            Event::GeneralRef(r) => {
                if stack.len() <= MAX_XML_DEPTH {
                    if let Some(elem) = stack.last() {
                        if let Some(resolved) = resolve_general_ref(&r) {
                            let s = resolved.trim();
                            if !s.is_empty()
                                && !push(out, "ARGS", Some(elem.clone()), s.to_string())
                            {
                                break;
                            }
                        }
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req_ct(ct: &str, body: &[u8]) -> HttpRequest {
        HttpRequest {
            method: "GET".to_string(),
            uri: "/".to_string(),
            path: "/".to_string(),
            query: String::new(),
            version: "HTTP/1.1".to_string(),
            headers: vec![("Content-Type".to_string(), ct.to_string())],
            body: body.to_vec(),
            body_truncated: false,
        }
    }

    fn fields(req: &HttpRequest) -> Vec<ExtractedField> {
        extract_fields(req)
    }

    fn get<'a>(fs: &'a [ExtractedField], label: &str, name: &str) -> &'a str {
        fs.iter()
            .find(|f| f.label == label && f.name.as_deref() == Some(name))
            .map(|f| f.raw.as_str())
            .unwrap_or_else(|| panic!("missing {label} {name}"))
    }

    #[test]
    fn extracts_cookies() {
        let mut req = req_ct("", b"");
        req.headers
            .push(("Cookie".to_string(), "a=1; b=two%20x".to_string()));
        let fs = fields(&req);
        assert_eq!(fs.len(), 2);
        assert_eq!(get(&fs, "REQUEST_COOKIES", "a"), "1");
        assert_eq!(get(&fs, "REQUEST_COOKIES", "b"), "two%20x");
    }

    #[test]
    fn extracts_form() {
        let fs = fields(&req_ct(
            "application/x-www-form-urlencoded",
            b"q=1%27+OR+%271%27%3D%271&x=2",
        ));
        assert_eq!(fs.len(), 2);
        assert_eq!(get(&fs, "ARGS", "q"), "1' OR '1'='1");
        assert_eq!(get(&fs, "ARGS", "x"), "2");
    }

    #[test]
    fn extracts_nested_json() {
        let body = br#"{"user":{"name":"bob","age":3},"tags":["a","b"],"ok":true}"#;
        let fs = fields(&req_ct("application/json", body));
        assert_eq!(fs.len(), 5);
        assert_eq!(get(&fs, "ARGS", "user.name"), "bob");
        assert_eq!(get(&fs, "ARGS", "user.age"), "3");
        assert_eq!(get(&fs, "ARGS", "tags[0]"), "a");
        assert_eq!(get(&fs, "ARGS", "tags[1]"), "b");
        assert_eq!(get(&fs, "ARGS", "ok"), "true");
        assert!(fields(&req_ct("application/json", b"{not json")).is_empty());
    }

    #[test]
    fn extracts_multipart() {
        let b = "----X";
        let body = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\nhello world\r\n--{b}\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"shell.php\"\r\nContent-Type: application/octet-stream\r\n\r\n<?php echo 1; ?>\r\n--{b}--\r\n"
        );
        let ct = format!("multipart/form-data; boundary=\"{b}\"");
        let fs = fields(&req_ct(&ct, body.as_bytes()));
        assert_eq!(fs.len(), 3);
        assert_eq!(get(&fs, "ARGS", "comment"), "hello world");
        assert_eq!(get(&fs, "ARGS", "upload"), "<?php echo 1; ?>");
        assert_eq!(get(&fs, "FILES", "upload"), "shell.php");
    }

    #[test]
    fn truncates_large_multipart_part() {
        let b = "----Y";
        let mut body =
            format!("--{b}\r\nContent-Disposition: form-data; name=\"big\"\r\n\r\n").into_bytes();
        body.extend(std::iter::repeat(b'A').take(MAX_PART_BYTES + 100));
        body.extend_from_slice(format!("\r\n--{b}--\r\n").as_bytes());
        let fs = fields(&req_ct(&format!("multipart/form-data; boundary={b}"), &body));
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].raw.len(), MAX_PART_BYTES);
    }

    #[test]
    fn extracts_xml() {
        let fs = fields(&req_ct(
            "application/xml",
            b"<root a=\"1\"><user>alice</user><pw>secret</pw></root>",
        ));
        assert_eq!(fs.len(), 3);
        assert_eq!(get(&fs, "ARGS", "root@a"), "1");
        assert_eq!(get(&fs, "ARGS", "user"), "alice");
        assert_eq!(get(&fs, "ARGS", "pw"), "secret");
    }

    #[test]
    fn xml_doctype_entities_not_expanded() {
        let fs = fields(&req_ct(
            "text/xml",
            b"<!DOCTYPE foo [<!ENTITY x \"boom\">]><root>&x;</root>",
        ));
        assert!(!fs.iter().any(|f| f.raw.contains("boom")));
    }

    #[test]
    fn malformed_xml_does_not_panic() {
        let _ = fields(&req_ct("application/xml", b"<root><a>1"));
        let _ = fields(&req_ct("application/xml", b"\xff\xfe<<<"));
    }

    #[test]
    fn ignores_unknown_and_empty() {
        assert!(fields(&req_ct("text/plain", b"q=1")).is_empty());
        assert!(fields(&req_ct("", b"q=1")).is_empty());
        assert!(fields(&req_ct("application/x-www-form-urlencoded", b"")).is_empty());
    }
}
