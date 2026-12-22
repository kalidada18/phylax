//! Cleartext HTTP/2 (h2c, prior knowledge) parser.
//!
//! Parses client-to-server HTTP/2 frames from a reassembled TCP byte stream and
//! emits ordinary [`HttpRequest`] values so the existing HTTP detection
//! pipeline can inspect them unchanged.
//!
//! ponytail: client->server direction only, no flow control/HPACK encoder;
//! enough to decode requests. Upgrade to full h2 if server-side responses are
//! ever needed.

use crate::http::HttpRequest;
use std::collections::{HashMap, VecDeque};
use std::sync::OnceLock;

pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const MAX_FRAME_LEN: usize = 1_048_576;
const MAX_BUFFERED: usize = 4 * 1024 * 1024;
const MAX_STREAMS: usize = 1024;
const MAX_HEADER_LIST_BYTES: usize = 128 * 1024;
const MAX_HEADER_COUNT: usize = 1000;
const MAX_PENDING_HEADER_BLOCK: usize = 1024 * 1024;
const MAX_TABLE_SIZE: usize = 65_536;
const DEFAULT_TABLE_SIZE: usize = 4096;

/// True if `buf` is a non-empty prefix of [`PREFACE`]. Used by stream demux to
/// wait for more bytes or pick HTTP/2.
pub fn looks_like_h2c(buf: &[u8]) -> bool {
    !buf.is_empty() && buf.len() <= PREFACE.len() && &PREFACE[..buf.len()] == buf
}

struct PendingHeaders {
    stream_id: u32,
    buf: Vec<u8>,
    end_stream: bool,
}

struct StreamState {
    method: Option<String>,
    path: Option<String>,
    authority: Option<String>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    body_truncated: bool,
}

impl StreamState {
    fn new() -> Self {
        StreamState {
            method: None,
            path: None,
            authority: None,
            headers: Vec::new(),
            body: Vec::new(),
            body_truncated: false,
        }
    }

    fn finish(self) -> Result<HttpRequest, String> {
        let method = self
            .method
            .ok_or_else(|| "HTTP/2 stream missing :method".to_string())?;
        let uri = self
            .path
            .ok_or_else(|| "HTTP/2 stream missing :path".to_string())?;
        let (path, query) = match uri.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (uri.clone(), String::new()),
        };
        let mut headers = self.headers;
        if let Some(authority) = self.authority {
            if !headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("host"))
            {
                headers.push(("Host".to_string(), authority));
            }
        }
        Ok(HttpRequest {
            method,
            uri,
            path,
            query,
            version: "HTTP/2.0".to_string(),
            headers,
            body: self.body,
            body_truncated: self.body_truncated,
        })
    }
}

pub struct H2Parser {
    buf: Vec<u8>,
    preface_done: bool,
    hpack: HpackDecoder,
    streams: HashMap<u32, StreamState>,
    pending: Option<PendingHeaders>,
    max_body_bytes: usize,
}

impl H2Parser {
    /// `max_body_bytes` caps each request body (default 131072 via [`H2Parser::new`]);
    /// bodies longer are truncated and `body_truncated` is set.
    pub fn new(max_body_bytes: usize) -> Self {
        H2Parser {
            buf: Vec::new(),
            preface_done: false,
            hpack: HpackDecoder::new(),
            streams: HashMap::new(),
            pending: None,
            max_body_bytes,
        }
    }

    /// Feed raw client-to-server stream bytes in order (the first call may
    /// include the connection preface). Returns completed `HttpRequest`s (one
    /// per stream when END_STREAM is seen). `Err` on protocol/HPACK error (the
    /// caller should drop the connection).
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<HttpRequest>, String> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();

        if !self.preface_done {
            if self.buf.len() < PREFACE.len() {
                if &self.buf[..] != &PREFACE[..self.buf.len()] {
                    return Err("invalid HTTP/2 connection preface".to_string());
                }
                return Ok(out);
            }
            if &self.buf[..PREFACE.len()] != PREFACE {
                return Err("invalid HTTP/2 connection preface".to_string());
            }
            self.buf.drain(..PREFACE.len());
            self.preface_done = true;
        }

        let mut offset = 0usize;
        let result = (|| -> Result<(), String> {
            loop {
                let rem = self.buf.len() - offset;
                if rem < 9 {
                    break;
                }
                if rem > MAX_BUFFERED {
                    return Err("HTTP/2 input buffer limit exceeded".to_string());
                }
                let len = ((self.buf[offset] as usize) << 16)
                    | ((self.buf[offset + 1] as usize) << 8)
                    | (self.buf[offset + 2] as usize);
                if len > MAX_FRAME_LEN {
                    return Err(format!("HTTP/2 frame too large: {}", len));
                }
                if rem < 9 + len {
                    break;
                }
                let ftype = self.buf[offset + 3];
                let flags = self.buf[offset + 4];
                let stream_id = u32::from_be_bytes([
                    self.buf[offset + 5],
                    self.buf[offset + 6],
                    self.buf[offset + 7],
                    self.buf[offset + 8],
                ]) & 0x7fff_ffff;
                let payload = self.buf[offset + 9..offset + 9 + len].to_vec();
                offset += 9 + len;
                self.handle_frame(ftype, flags, stream_id, &payload, &mut out)?;
            }
            Ok(())
        })();

        if offset > 0 {
            self.buf.drain(..offset);
        }
        result?;
        if self.buf.len() > MAX_BUFFERED {
            return Err("HTTP/2 input buffer limit exceeded".to_string());
        }
        Ok(out)
    }

    fn handle_frame(
        &mut self,
        ftype: u8,
        flags: u8,
        stream_id: u32,
        payload: &[u8],
        out: &mut Vec<HttpRequest>,
    ) -> Result<(), String> {
        // A header block must not be interleaved with any other frame.
        let interleaved = match &self.pending {
            Some(pending) => ftype != 0x9 || stream_id != pending.stream_id,
            None => false,
        };
        if interleaved {
            return Err("HTTP/2 frame interleaved within header block".to_string());
        }
        match ftype {
            0x0 => self.handle_data(flags, stream_id, payload, out),
            0x1 => self.handle_headers(flags, stream_id, payload, out),
            0x9 => self.handle_continuation(flags, stream_id, payload, out),
            0x4 => self.handle_settings(flags, payload),
            0x3 => {
                self.streams.remove(&stream_id);
                Ok(())
            }
            // PRIORITY, PUSH_PROMISE, PING, GOAWAY, WINDOW_UPDATE and unknown
            // frame types are accepted and ignored.
            _ => Ok(()),
        }
    }

    fn handle_settings(&mut self, flags: u8, payload: &[u8]) -> Result<(), String> {
        if flags & 0x1 != 0 {
            return Ok(());
        }
        if payload.len() % 6 != 0 {
            return Err("invalid HTTP/2 SETTINGS frame length".to_string());
        }
        for chunk in payload.chunks_exact(6) {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let value = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            if id == 0x1 {
                let size = (value as usize).min(MAX_TABLE_SIZE);
                self.hpack.set_max_size(size);
            }
        }
        Ok(())
    }

    fn handle_data(
        &mut self,
        flags: u8,
        stream_id: u32,
        payload: &[u8],
        out: &mut Vec<HttpRequest>,
    ) -> Result<(), String> {
        if stream_id == 0 {
            return Err("HTTP/2 DATA frame on stream 0".to_string());
        }
        if stream_id % 2 == 0 {
            // Server-initiated streams are not requests; ignore.
            return Ok(());
        }
        let mut data = payload;
        if flags & 0x8 != 0 {
            if payload.is_empty() {
                return Err("truncated HTTP/2 padded DATA frame".to_string());
            }
            let pad = payload[0] as usize;
            let rest = &payload[1..];
            if pad > rest.len() {
                return Err("invalid HTTP/2 DATA padding".to_string());
            }
            data = &rest[..rest.len() - pad];
        }
        if !self.streams.contains_key(&stream_id) {
            if self.streams.len() >= MAX_STREAMS {
                return Err("too many concurrent HTTP/2 streams".to_string());
            }
            self.streams.insert(stream_id, StreamState::new());
        }
        {
            let state = self
                .streams
                .get_mut(&stream_id)
                .ok_or_else(|| "HTTP/2 stream state missing".to_string())?;
            let remaining = self.max_body_bytes.saturating_sub(state.body.len());
            if data.len() > remaining {
                state.body.extend_from_slice(&data[..remaining]);
                state.body_truncated = true;
            } else {
                state.body.extend_from_slice(data);
            }
        }
        if flags & 0x1 != 0 {
            let state = self
                .streams
                .remove(&stream_id)
                .ok_or_else(|| "HTTP/2 stream state missing".to_string())?;
            out.push(state.finish()?);
        }
        Ok(())
    }

    fn handle_headers(
        &mut self,
        flags: u8,
        stream_id: u32,
        payload: &[u8],
        out: &mut Vec<HttpRequest>,
    ) -> Result<(), String> {
        if stream_id == 0 {
            return Err("HTTP/2 HEADERS frame on stream 0".to_string());
        }
        if stream_id % 2 == 0 {
            return Ok(());
        }
        let mut idx = 0usize;
        let mut pad = 0usize;
        if flags & 0x8 != 0 {
            if payload.is_empty() {
                return Err("truncated HTTP/2 padded HEADERS frame".to_string());
            }
            pad = payload[0] as usize;
            idx = 1;
        }
        if flags & 0x20 != 0 {
            if payload.len() < idx + 5 {
                return Err("truncated HTTP/2 HEADERS priority".to_string());
            }
            idx += 5;
        }
        if payload.len() < idx + pad {
            return Err("invalid HTTP/2 HEADERS padding".to_string());
        }
        let fragment = &payload[idx..payload.len() - pad];
        let end_stream = flags & 0x1 != 0;
        if flags & 0x4 != 0 {
            let headers = self.hpack.decode(fragment)?;
            self.apply_headers(stream_id, headers)?;
            if end_stream {
                let state = self
                    .streams
                    .remove(&stream_id)
                    .ok_or_else(|| "HTTP/2 stream state missing".to_string())?;
                out.push(state.finish()?);
            }
        } else {
            if self.pending.is_some() {
                return Err("nested HTTP/2 header block".to_string());
            }
            self.pending = Some(PendingHeaders {
                stream_id,
                buf: fragment.to_vec(),
                end_stream,
            });
        }
        Ok(())
    }

    fn handle_continuation(
        &mut self,
        flags: u8,
        stream_id: u32,
        payload: &[u8],
        out: &mut Vec<HttpRequest>,
    ) -> Result<(), String> {
        let end_headers;
        {
            let pending = self
                .pending
                .as_mut()
                .ok_or_else(|| "unexpected HTTP/2 CONTINUATION frame".to_string())?;
            if pending.stream_id != stream_id {
                return Err("HTTP/2 CONTINUATION on wrong stream".to_string());
            }
            if pending.buf.len() + payload.len() > MAX_PENDING_HEADER_BLOCK {
                return Err("HTTP/2 header block too large".to_string());
            }
            pending.buf.extend_from_slice(payload);
            end_headers = flags & 0x4 != 0;
        }
        if end_headers {
            let pending = self
                .pending
                .take()
                .ok_or_else(|| "unexpected HTTP/2 CONTINUATION frame".to_string())?;
            let headers = self.hpack.decode(&pending.buf)?;
            self.apply_headers(pending.stream_id, headers)?;
            if pending.end_stream {
                let state = self
                    .streams
                    .remove(&pending.stream_id)
                    .ok_or_else(|| "HTTP/2 stream state missing".to_string())?;
                out.push(state.finish()?);
            }
        }
        Ok(())
    }

    fn apply_headers(
        &mut self,
        stream_id: u32,
        headers: Vec<(String, String)>,
    ) -> Result<(), String> {
        if !self.streams.contains_key(&stream_id) {
            if self.streams.len() >= MAX_STREAMS {
                return Err("too many concurrent HTTP/2 streams".to_string());
            }
            self.streams.insert(stream_id, StreamState::new());
        }
        let state = self
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| "HTTP/2 stream state missing".to_string())?;
        for (name, value) in headers {
            if let Some(pseudo) = name.strip_prefix(':') {
                match pseudo {
                    "method" => state.method = Some(value),
                    "path" => state.path = Some(value),
                    "authority" => state.authority = Some(value),
                    _ => {}
                }
            } else {
                state.headers.push((name, value));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// HPACK (RFC 7541)
// ---------------------------------------------------------------------------

const STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

struct HpackDecoder {
    /// Newest entry at the front; index 62 is `dynamic[0]`.
    dynamic: VecDeque<(String, String)>,
    size: usize,
    max_size: usize,
}

impl HpackDecoder {
    fn new() -> Self {
        HpackDecoder {
            dynamic: VecDeque::new(),
            size: 0,
            max_size: DEFAULT_TABLE_SIZE,
        }
    }

    fn entry_size(name: &str, value: &str) -> usize {
        name.len() + value.len() + 32
    }

    fn set_max_size(&mut self, max_size: usize) {
        self.max_size = max_size;
        self.evict();
    }

    fn evict(&mut self) {
        while self.size > self.max_size {
            match self.dynamic.pop_back() {
                Some((name, value)) => self.size -= Self::entry_size(&name, &value),
                None => {
                    self.size = 0;
                    break;
                }
            }
        }
    }

    fn insert(&mut self, name: String, value: String) {
        let entry_size = Self::entry_size(&name, &value);
        if entry_size > self.max_size {
            // RFC 7541 4.4: an entry larger than the table empties the table.
            self.dynamic.clear();
            self.size = 0;
            return;
        }
        self.dynamic.push_front((name, value));
        self.size += entry_size;
        self.evict();
    }

    fn lookup_name(&self, index: usize) -> Result<String, String> {
        if index == 0 {
            return Err("HPACK index 0".to_string());
        }
        if index <= STATIC_TABLE.len() {
            return Ok(STATIC_TABLE[index - 1].0.to_string());
        }
        let dyn_idx = index - STATIC_TABLE.len() - 1;
        self.dynamic
            .get(dyn_idx)
            .map(|(name, _)| name.clone())
            .ok_or_else(|| format!("HPACK index out of range: {}", index))
    }

    fn lookup(&self, index: usize) -> Result<(String, String), String> {
        if index == 0 {
            return Err("HPACK index 0".to_string());
        }
        if index <= STATIC_TABLE.len() {
            let (name, value) = STATIC_TABLE[index - 1];
            return Ok((name.to_string(), value.to_string()));
        }
        let dyn_idx = index - STATIC_TABLE.len() - 1;
        self.dynamic
            .get(dyn_idx)
            .cloned()
            .ok_or_else(|| format!("HPACK index out of range: {}", index))
    }

    fn decode(&mut self, block: &[u8]) -> Result<Vec<(String, String)>, String> {
        let mut out: Vec<(String, String)> = Vec::new();
        let mut total = 0usize;
        let mut pos = 0usize;
        while pos < block.len() {
            let first = block[pos];
            let (name, value) = if first & 0x80 != 0 {
                // Indexed Header Field.
                let index = decode_int(block, &mut pos, 7)?;
                self.lookup(index)?
            } else if first & 0x40 != 0 {
                // Literal Header Field with Incremental Indexing.
                let index = decode_int(block, &mut pos, 6)?;
                let name = if index == 0 {
                    decode_string(block, &mut pos)?
                } else {
                    self.lookup_name(index)?
                };
                let value = decode_string(block, &mut pos)?;
                self.insert(name.clone(), value.clone());
                (name, value)
            } else if first & 0x20 != 0 {
                // Dynamic Table Size Update.
                let size = decode_int(block, &mut pos, 5)?;
                if size > MAX_TABLE_SIZE {
                    return Err(format!("HPACK dynamic table size too large: {}", size));
                }
                self.set_max_size(size);
                continue;
            } else {
                // Literal Header Field without Indexing / Never Indexed.
                let index = decode_int(block, &mut pos, 4)?;
                let name = if index == 0 {
                    decode_string(block, &mut pos)?
                } else {
                    self.lookup_name(index)?
                };
                let value = decode_string(block, &mut pos)?;
                (name, value)
            };
            total += name.len() + value.len() + 32;
            if out.len() >= MAX_HEADER_COUNT || total > MAX_HEADER_LIST_BYTES {
                return Err("HPACK header list too large".to_string());
            }
            out.push((name, value));
        }
        Ok(out)
    }
}

fn decode_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize, String> {
    if *pos >= buf.len() {
        return Err("truncated HPACK integer".to_string());
    }
    let max_prefix = (1usize << prefix_bits) - 1;
    let mut value = (buf[*pos] as usize) & max_prefix;
    *pos += 1;
    if value < max_prefix {
        return Ok(value);
    }
    let mut value = value as u64;
    let mut shift: u32 = 0;
    loop {
        if *pos >= buf.len() {
            return Err("truncated HPACK integer".to_string());
        }
        let byte = buf[*pos];
        *pos += 1;
        if shift > 28 {
            return Err("HPACK integer too large".to_string());
        }
        let add = ((byte & 0x7f) as u64)
            .checked_shl(shift)
            .ok_or_else(|| "HPACK integer overflow".to_string())?;
        value = value
            .checked_add(add)
            .ok_or_else(|| "HPACK integer overflow".to_string())?;
        if byte & 0x80 == 0 {
            return usize::try_from(value).map_err(|_| "HPACK integer overflow".to_string());
        }
        shift += 7;
    }
}

fn decode_string(buf: &[u8], pos: &mut usize) -> Result<String, String> {
    if *pos >= buf.len() {
        return Err("truncated HPACK string".to_string());
    }
    let huffman = buf[*pos] & 0x80 != 0;
    let len = decode_int(buf, pos, 7)?;
    if len > buf.len() - *pos {
        return Err("truncated HPACK string".to_string());
    }
    let bytes = &buf[*pos..*pos + len];
    *pos += len;
    if huffman {
        let decoded = huffman_decode(bytes)?;
        Ok(String::from_utf8_lossy(&decoded).into_owned())
    } else {
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }
}

// RFC 7541 Appendix B Huffman code table: 256 symbols plus EOS at index 256.
const HUFFMAN_CODES: [(u32, u8); 257] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
    (0x3fffffff, 30),
];

struct HuffNode {
    ch: [usize; 2],
    sym: i16,
}

fn huffman_tree() -> &'static [HuffNode] {
    static TREE: OnceLock<Vec<HuffNode>> = OnceLock::new();
    TREE.get_or_init(|| {
        let mut nodes = Vec::with_capacity(4096);
        nodes.push(HuffNode {
            ch: [usize::MAX; 2],
            sym: -1,
        });
        for (sym, &(code, len)) in HUFFMAN_CODES.iter().enumerate() {
            let mut idx = 0usize;
            for bitpos in (0..len).rev() {
                let bit = ((code >> bitpos) & 1) as usize;
                if nodes[idx].ch[bit] == usize::MAX {
                    let next = nodes.len();
                    nodes.push(HuffNode {
                        ch: [usize::MAX; 2],
                        sym: -1,
                    });
                    nodes[idx].ch[bit] = next;
                }
                idx = nodes[idx].ch[bit];
            }
            nodes[idx].sym = sym as i16;
        }
        nodes
    })
    .as_slice()
}

fn huffman_decode(input: &[u8]) -> Result<Vec<u8>, String> {
    let tree = huffman_tree();
    let mut out = Vec::new();
    let mut node = 0usize;
    let mut partial_bits = 0u32;
    let mut partial_ones = true;
    for &byte in input {
        for bitpos in (0..8).rev() {
            let bit = ((byte >> bitpos) & 1) as usize;
            partial_bits += 1;
            if bit == 0 {
                partial_ones = false;
            }
            let next = tree[node].ch[bit];
            if next == usize::MAX {
                return Err("invalid HPACK Huffman code".to_string());
            }
            node = next;
            let sym = tree[node].sym;
            if sym >= 0 {
                if sym == 256 {
                    return Err("EOS symbol in HPACK Huffman string".to_string());
                }
                out.push(sym as u8);
                node = 0;
                partial_bits = 0;
                partial_ones = true;
            }
        }
    }
    if node != 0 && (partial_bits > 7 || !partial_ones) {
        return Err("invalid HPACK Huffman padding".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(ftype: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut out = Vec::with_capacity(9 + len);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
        out.push(ftype);
        out.push(flags);
        out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn hex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn conn(body: &[u8]) -> Vec<u8> {
        let mut out = PREFACE.to_vec();
        out.extend_from_slice(&frame(0x4, 0, 0, &[]));
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn looks_like_h2c_prefix() {
        assert!(looks_like_h2c(b"P"));
        assert!(looks_like_h2c(b"PRI * "));
        assert!(looks_like_h2c(PREFACE));
        assert!(!looks_like_h2c(b""));
        assert!(!looks_like_h2c(b"GET / HTTP/1.1\r\n"));
        let mut longer = PREFACE.to_vec();
        longer.push(0);
        assert!(!looks_like_h2c(&longer));
    }

    #[test]
    fn hpack_rfc_c3_sequential_requests() {
        let mut parser = H2Parser::new(131072);
        let wire = conn(
            &[
                frame(0x1, 0x5, 1, &hex("828684410f7777772e6578616d706c652e636f6d")),
                frame(0x1, 0x5, 3, &hex("828684be58086e6f2d6361636865")),
                frame(
                    0x1,
                    0x5,
                    5,
                    &hex("828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565"),
                ),
            ]
            .concat(),
        );
        let reqs = parser.feed(&wire).unwrap();
        assert_eq!(reqs.len(), 3);

        assert_eq!(reqs[0].method, "GET");
        assert_eq!(reqs[0].uri, "/");
        assert_eq!(reqs[0].path, "/");
        assert_eq!(reqs[0].query, "");
        assert_eq!(reqs[0].version, "HTTP/2.0");
        assert_eq!(
            reqs[0].headers,
            vec![("Host".to_string(), "www.example.com".to_string())]
        );
        assert!(reqs[0].body.is_empty());
        assert!(!reqs[0].body_truncated);

        assert_eq!(reqs[1].method, "GET");
        assert_eq!(reqs[1].uri, "/");
        assert_eq!(
            reqs[1].headers,
            vec![
                ("cache-control".to_string(), "no-cache".to_string()),
                ("Host".to_string(), "www.example.com".to_string()),
            ]
        );

        assert_eq!(reqs[2].method, "GET");
        assert_eq!(reqs[2].uri, "/index.html");
        assert_eq!(reqs[2].path, "/index.html");
        assert_eq!(
            reqs[2].headers,
            vec![
                ("custom-key".to_string(), "custom-value".to_string()),
                ("Host".to_string(), "www.example.com".to_string()),
            ]
        );
    }

    #[test]
    fn hpack_rfc_c4_huffman_requests() {
        let mut parser = H2Parser::new(131072);
        let wire = conn(
            &[
                frame(0x1, 0x5, 1, &hex("828684418cf1e3c2e5f23a6ba0ab90f4ff")),
                frame(0x1, 0x5, 3, &hex("828684be5886a8eb10649cbf")),
                frame(
                    0x1,
                    0x5,
                    5,
                    &hex("828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"),
                ),
            ]
            .concat(),
        );
        let reqs = parser.feed(&wire).unwrap();
        assert_eq!(reqs.len(), 3);
        assert_eq!(
            reqs[0].headers,
            vec![("Host".to_string(), "www.example.com".to_string())]
        );
        assert_eq!(
            reqs[1].headers,
            vec![
                ("cache-control".to_string(), "no-cache".to_string()),
                ("Host".to_string(), "www.example.com".to_string()),
            ]
        );
        assert_eq!(reqs[2].uri, "/index.html");
        assert_eq!(
            reqs[2].headers,
            vec![
                ("custom-key".to_string(), "custom-value".to_string()),
                ("Host".to_string(), "www.example.com".to_string()),
            ]
        );
    }

    fn post_wire() -> Vec<u8> {
        // :method POST, :scheme http, :path /, :authority www.example.com
        let block = hex("838684410f7777772e6578616d706c652e636f6d");
        conn(
            &[
                frame(0x1, 0x4, 1, &block),
                frame(0x0, 0x0, 1, b"hello "),
                frame(0x0, 0x1, 1, b"world"),
            ]
            .concat(),
        )
    }

    #[test]
    fn post_body_concatenation_and_truncation() {
        let mut parser = H2Parser::new(131072);
        let reqs = parser.feed(&post_wire()).unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "POST");
        assert_eq!(reqs[0].uri, "/");
        assert_eq!(reqs[0].body.as_slice(), &b"hello world"[..]);
        assert!(!reqs[0].body_truncated);
        assert_eq!(
            reqs[0].headers,
            vec![("Host".to_string(), "www.example.com".to_string())]
        );

        let mut parser = H2Parser::new(4);
        let reqs = parser.feed(&post_wire()).unwrap();
        assert_eq!(reqs[0].body.as_slice(), &b"hell"[..]);
        assert!(reqs[0].body_truncated);

        let mut parser = H2Parser::new(11);
        let reqs = parser.feed(&post_wire()).unwrap();
        assert_eq!(reqs[0].body.as_slice(), &b"hello world"[..]);
        assert!(!reqs[0].body_truncated);
    }

    #[test]
    fn continuation_completes_header_block() {
        let block = hex("828684410f7777772e6578616d706c652e636f6d");
        let (a, b) = block.split_at(5);
        let wire = conn(
            &[
                frame(0x1, 0x1, 1, a), // END_STREAM, no END_HEADERS
                frame(0x9, 0x4, 1, b), // END_HEADERS
            ]
            .concat(),
        );
        let mut parser = H2Parser::new(131072);
        let reqs = parser.feed(&wire).unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "GET");
        assert_eq!(reqs[0].uri, "/");
        assert_eq!(
            reqs[0].headers,
            vec![("Host".to_string(), "www.example.com".to_string())]
        );

        // Interleaved HEADERS while a header block is in flight -> Err.
        let wire = conn(
            &[
                frame(0x1, 0x1, 1, a),
                frame(0x1, 0x5, 3, &block),
            ]
            .concat(),
        );
        let mut parser = H2Parser::new(131072);
        assert!(parser.feed(&wire).is_err());

        // CONTINUATION without a pending header block -> Err.
        let wire = conn(&frame(0x9, 0x4, 1, b));
        let mut parser = H2Parser::new(131072);
        assert!(parser.feed(&wire).is_err());
    }

    #[test]
    fn partial_preface_and_chunked_feed() {
        let wire = conn(&frame(
            0x1,
            0x5,
            1,
            &hex("828684410f7777772e6578616d706c652e636f6d"),
        ));
        let mut parser = H2Parser::new(131072);
        assert!(parser.feed(&wire[..10]).unwrap().is_empty());
        assert!(parser.feed(&wire[10..24]).unwrap().is_empty());
        let reqs = parser.feed(&wire[24..]).unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].uri, "/");

        let mut parser = H2Parser::new(131072);
        let mut all = Vec::new();
        for chunk in wire.chunks(1) {
            all.extend(parser.feed(chunk).unwrap());
        }
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].method, "GET");
        assert_eq!(
            all[0].headers,
            vec![("Host".to_string(), "www.example.com".to_string())]
        );
    }

    #[test]
    fn rejects_bad_preface_and_garbage() {
        let mut parser = H2Parser::new(131072);
        assert!(parser.feed(b"GET / HTTP/1.1\r\n\r\n").is_err());

        let mut parser = H2Parser::new(131072);
        assert!(parser.feed(b"PRI * ").unwrap().is_empty());
        assert!(parser.feed(b"X").is_err());

        // Garbage right after a valid preface parses as an oversized frame.
        let mut parser = H2Parser::new(131072);
        let mut wire = PREFACE.to_vec();
        wire.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
        assert!(parser.feed(&wire).is_err());

        // Frame length above 1 MiB.
        let mut parser = H2Parser::new(131072);
        let mut wire = PREFACE.to_vec();
        wire.extend_from_slice(&[0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
        assert!(parser.feed(&wire).is_err());
    }

    #[test]
    fn truncated_frames_and_malformed_requests() {
        let block = hex("828684410f7777772e6578616d706c652e636f6d");
        let wire = conn(&frame(0x1, 0x5, 1, &block));
        let mut parser = H2Parser::new(131072);
        let cut = wire.len() - 3;
        assert!(parser.feed(&wire[..cut]).unwrap().is_empty());
        let reqs = parser.feed(&wire[cut..]).unwrap();
        assert_eq!(reqs.len(), 1);

        // Truncated HPACK literal string -> Err, no panic.
        let mut parser = H2Parser::new(131072);
        let bad = conn(&frame(0x1, 0x5, 1, &[0x40, 0x05, b'a']));
        assert!(parser.feed(&bad).is_err());

        // HEADERS on stream 0 -> Err.
        let mut parser = H2Parser::new(131072);
        assert!(parser.feed(&conn(&frame(0x1, 0x5, 0, &block))).is_err());

        // DATA on stream 0 -> Err.
        let mut parser = H2Parser::new(131072);
        assert!(parser.feed(&conn(&frame(0x0, 0x1, 0, b"x"))).is_err());

        // Missing :method -> Err.
        let mut parser = H2Parser::new(131072);
        assert!(parser
            .feed(&conn(&frame(0x1, 0x5, 1, &hex("8684410178"))))
            .is_err());

        // HPACK indexed header index 0 -> Err.
        let mut parser = H2Parser::new(131072);
        assert!(parser.feed(&conn(&frame(0x1, 0x5, 1, &[0x80]))).is_err());

        // Even stream ids are ignored.
        let mut parser = H2Parser::new(131072);
        let reqs = parser
            .feed(&conn(
                &[
                    frame(0x1, 0x5, 2, &block),
                    frame(0x0, 0x1, 2, b"ignored"),
                ]
                .concat(),
            ))
            .unwrap();
        assert!(reqs.is_empty());
    }

    #[test]
    fn query_split_and_pseudo_header_filtering() {
        // :method GET, :scheme http, :path "/x?a=1" (literal without indexing,
        // indexed name 4), :authority "h" (indexed name 1).
        let mut parser = H2Parser::new(131072);
        let wire = conn(&frame(0x1, 0x5, 1, &hex("828604062f783f613d31010168")));
        let reqs = parser.feed(&wire).unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "GET");
        assert_eq!(reqs[0].uri, "/x?a=1");
        assert_eq!(reqs[0].path, "/x");
        assert_eq!(reqs[0].query, "a=1");
        assert_eq!(
            reqs[0].headers,
            vec![("Host".to_string(), "h".to_string())]
        );
    }

    #[test]
    fn padding_priority_and_settings_table_size() {
        let block = hex("828684410f7777772e6578616d706c652e636f6d");

        // HEADERS with PADDED|PRIORITY|END_HEADERS|END_STREAM.
        let mut payload = vec![2u8, 0, 0, 0, 0, 0];
        payload.extend_from_slice(&block);
        payload.extend_from_slice(&[0, 0]);
        let wire = conn(&frame(0x1, 0x1 | 0x4 | 0x8 | 0x20, 1, &payload));
        let mut parser = H2Parser::new(131072);
        let reqs = parser.feed(&wire).unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0].headers,
            vec![("Host".to_string(), "www.example.com".to_string())]
        );

        // Padded DATA.
        let wire = conn(
            &[
                frame(0x1, 0x4, 1, &block),
                frame(0x0, 0x1 | 0x8, 1, &[2, b'o', b'k', 0, 0]),
            ]
            .concat(),
        );
        let mut parser = H2Parser::new(131072);
        let reqs = parser.feed(&wire).unwrap();
        assert_eq!(reqs[0].body.as_slice(), &b"ok"[..]);

        // SETTINGS HEADER_TABLE_SIZE=0 disables dynamic table inserts.
        let mut parser = H2Parser::new(131072);
        let mut wire = PREFACE.to_vec();
        wire.extend_from_slice(&frame(
            0x4,
            0,
            0,
            &[0x00, 0x01, 0x00, 0x00, 0x00, 0x00],
        ));
        wire.extend_from_slice(&frame(0x1, 0x5, 1, &block));
        wire.extend_from_slice(&frame(0x1, 0x5, 3, &hex("828684be")));
        assert!(parser.feed(&wire).is_err());

        // RST_STREAM removes stream state silently.
        let mut parser = H2Parser::new(131072);
        let wire = conn(
            &[
                frame(0x1, 0x4, 1, &block),
                frame(0x3, 0, 1, &[0, 0, 0, 0]),
            ]
            .concat(),
        );
        assert!(parser.feed(&wire).unwrap().is_empty());
    }

    #[test]
    fn huffman_decode_known_and_invalid() {
        assert_eq!(
            huffman_decode(&hex("f1e3c2e5f23a6ba0ab90f4ff"))
                .unwrap()
                .as_slice(),
            &b"www.example.com"[..]
        );
        // 'a' = 00011, padded with three 1 bits.
        assert_eq!(huffman_decode(&[0x1f]).unwrap().as_slice(), &b"a"[..]);
        assert!(huffman_decode(&[]).unwrap().is_empty());
        assert!(huffman_decode(&[0xff]).is_err()); // 8 padding bits
        assert!(huffman_decode(&[0xff, 0xff, 0xff, 0xfc]).is_err()); // EOS
    }
}
