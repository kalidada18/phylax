use std::io::{self, Read};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    Unsupported(String),
    TooLarge { produced: usize },
    Invalid(String),
}

const READ_CHUNK: usize = 8192;

fn read_limited<R: Read>(mut reader: R, max_output: usize) -> Result<Vec<u8>, DecodeError> {
    let mut out: Vec<u8> = Vec::new();
    let mut buf = [0u8; READ_CHUNK];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                if n > max_output.saturating_sub(out.len()) {
                    let produced = out.len().saturating_add(n);
                    return Err(DecodeError::TooLarge { produced });
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(DecodeError::Invalid(e.to_string())),
        }
    }
}

fn decode_one(token: &str, input: &[u8], max_output: usize) -> Result<Vec<u8>, DecodeError> {
    match token {
        "identity" => {
            if input.len() > max_output {
                return Err(DecodeError::TooLarge {
                    produced: input.len(),
                });
            }
            Ok(input.to_vec())
        }
        "gzip" | "x-gzip" => read_limited(flate2::read::GzDecoder::new(input), max_output),
        "deflate" => match read_limited(flate2::read::ZlibDecoder::new(input), max_output) {
            Ok(v) => Ok(v),
            Err(DecodeError::TooLarge { produced }) => Err(DecodeError::TooLarge { produced }),
            Err(DecodeError::Invalid(_)) => {
                read_limited(flate2::read::DeflateDecoder::new(input), max_output)
            }
            Err(e) => Err(e),
        },
        "br" => read_limited(brotli::Decompressor::new(input, 4096), max_output),
        other => Err(DecodeError::Unsupported(other.to_string())),
    }
}

/// Decode a body according to HTTP Content-Encoding header value.
/// Supported (trimmed, case-insensitive): "" | "identity" | "gzip" | "x-gzip" | "deflate" | "br".
/// Multiple comma-separated encodings are applied rightmost-first (reverse of encoding order).
pub fn decode_content(
    encoding: &str,
    input: &[u8],
    max_output: usize,
    max_ratio: usize,
) -> Result<Vec<u8>, DecodeError> {
    let tokens: Vec<String> = encoding
        .split(',')
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return decode_one("identity", input, max_output);
    }

    let mut current: Option<Vec<u8>> = None;
    for token in tokens.iter().rev() {
        let src: &[u8] = current.as_deref().unwrap_or(input);
        current = Some(decode_one(token, src, max_output)?);
    }
    let current = current.unwrap_or_else(|| input.to_vec());

    if max_ratio > 0 && !input.is_empty() {
        let limit = input.len().saturating_mul(max_ratio);
        if current.len() > limit {
            return Err(DecodeError::TooLarge {
                produced: current.len(),
            });
        }
    }
    Ok(current)
}

pub enum ChunkedResult {
    Complete {
        body: Vec<u8>,
        trailers: Vec<(String, String)>,
        consumed: usize,
    },
    NeedMore,
    Error(String),
}

fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    if from >= buf.len() {
        return None;
    }
    buf[from..]
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|i| from + i)
}

fn hex_val(b: u8) -> Option<usize> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as usize),
        b'a'..=b'f' => Some((b - b'a' + 10) as usize),
        b'A'..=b'F' => Some((b - b'A' + 10) as usize),
        _ => None,
    }
}

fn parse_chunk_size(line: &[u8]) -> Option<usize> {
    let digits = match line.iter().position(|&b| b == b';') {
        Some(i) => &line[..i],
        None => line,
    };
    if digits.is_empty() {
        return None;
    }
    let mut value: usize = 0;
    for &b in digits {
        let d = hex_val(b)?;
        value = value.checked_mul(16)?.checked_add(d)?;
    }
    Some(value)
}

/// Decode an HTTP/1 chunked body from the front of `buf`.
/// Returns NeedMore when the buffer does not yet contain the full terminal chunk + trailers.
pub fn decode_chunked(buf: &[u8], max_body: usize, max_trailer_bytes: usize) -> ChunkedResult {
    let mut pos = 0usize;
    let mut body: Vec<u8> = Vec::new();

    loop {
        let crlf = match find_crlf(buf, pos) {
            Some(i) => i,
            None => {
                if buf.len().saturating_sub(pos) > max_trailer_bytes.max(1024) {
                    return ChunkedResult::Error("chunk size line too long".to_string());
                }
                return ChunkedResult::NeedMore;
            }
        };
        let size = match parse_chunk_size(&buf[pos..crlf]) {
            Some(n) => n,
            None => return ChunkedResult::Error("malformed chunk size".to_string()),
        };
        pos = crlf + 2;

        if size == 0 {
            let mut trailers: Vec<(String, String)> = Vec::new();
            let mut trailer_bytes = 0usize;
            loop {
                let t_crlf = match find_crlf(buf, pos) {
                    Some(i) => i,
                    None => {
                        if buf.len().saturating_sub(pos) > max_trailer_bytes {
                            return ChunkedResult::Error("trailers too large".to_string());
                        }
                        return ChunkedResult::NeedMore;
                    }
                };
                let line = &buf[pos..t_crlf];
                pos = t_crlf + 2;
                if line.is_empty() {
                    return ChunkedResult::Complete {
                        body,
                        trailers,
                        consumed: pos,
                    };
                }
                trailer_bytes = match trailer_bytes.checked_add(line.len() + 2) {
                    Some(n) if n <= max_trailer_bytes => n,
                    _ => return ChunkedResult::Error("trailers too large".to_string()),
                };
                if line[0] == b' ' || line[0] == b'\t' {
                    return ChunkedResult::Error("malformed trailer line".to_string());
                }
                let colon = match line.iter().position(|&b| b == b':') {
                    Some(i) => i,
                    None => return ChunkedResult::Error("malformed trailer line".to_string()),
                };
                let name = String::from_utf8_lossy(&line[..colon]).trim().to_string();
                if name.is_empty() {
                    return ChunkedResult::Error("malformed trailer line".to_string());
                }
                let value = String::from_utf8_lossy(&line[colon + 1..])
                    .trim()
                    .to_string();
                trailers.push((name, value));
            }
        }

        if body.len().checked_add(size).map_or(true, |n| n > max_body) {
            return ChunkedResult::Error("body too large".to_string());
        }
        let data_end = match pos.checked_add(size) {
            Some(n) => n,
            None => return ChunkedResult::Error("chunk size overflow".to_string()),
        };
        if buf.len() < data_end.saturating_add(2) {
            return ChunkedResult::NeedMore;
        }
        if &buf[data_end..data_end + 2] != b"\r\n" {
            return ChunkedResult::Error("missing CRLF after chunk data".to_string());
        }
        body.extend_from_slice(&buf[pos..data_end]);
        pos = data_end + 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
    use flate2::Compression;
    use std::io::Write;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = GzEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn raw_deflate(data: &[u8]) -> Vec<u8> {
        let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn brotli_compress(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut w = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
            w.write_all(data).unwrap();
        }
        out
    }

    #[test]
    fn gzip_roundtrip() {
        let data = b"hello world, this is a gzip test payload";
        let enc = gzip(data);
        let dec = decode_content("gzip", &enc, 1024, 100).unwrap();
        assert_eq!(dec, data);
        assert_eq!(decode_content(" GZIP ", &enc, 1024, 100).unwrap(), data);
        assert_eq!(decode_content("x-gzip", &enc, 1024, 100).unwrap(), data);
    }

    #[test]
    fn deflate_zlib_and_raw_roundtrip() {
        let data = b"deflate payload repeated repeated repeated";
        let z = zlib(data);
        assert_eq!(decode_content("deflate", &z, 1024, 100).unwrap(), data);
        let raw = raw_deflate(data);
        assert_eq!(decode_content("deflate", &raw, 1024, 100).unwrap(), data);
    }

    #[test]
    fn brotli_roundtrip() {
        let data = b"brotli payload brotli payload brotli payload";
        let enc = brotli_compress(data);
        assert_eq!(decode_content("br", &enc, 1024, 100).unwrap(), data);
    }

    #[test]
    fn identity_and_empty() {
        assert_eq!(decode_content("", b"abc", 100, 100).unwrap(), b"abc");
        assert_eq!(decode_content("identity", b"abc", 100, 100).unwrap(), b"abc");
        assert_eq!(decode_content(" Identity ", b"abc", 100, 100).unwrap(), b"abc");
    }

    #[test]
    fn unsupported_encoding() {
        assert_eq!(
            decode_content("zstd", b"abc", 100, 100),
            Err(DecodeError::Unsupported("zstd".to_string()))
        );
        assert_eq!(
            decode_content("gzip, zstd", b"abc", 100, 100),
            Err(DecodeError::Unsupported("zstd".to_string()))
        );
    }

    #[test]
    fn multiple_encodings_right_to_left() {
        let data = b"multi encoding payload multi encoding payload";
        let enc = brotli_compress(&gzip(data));
        let dec = decode_content("gzip, br", &enc, 4096, 100).unwrap();
        assert_eq!(dec, data);
    }

    #[test]
    fn invalid_garbage() {
        assert!(matches!(
            decode_content("gzip", b"not gzip data", 1024, 100),
            Err(DecodeError::Invalid(_))
        ));
        assert!(matches!(
            decode_content("deflate", b"not deflate data", 1024, 100),
            Err(DecodeError::Invalid(_))
        ));
        assert!(matches!(
            decode_content("br", b"\xff\xff\xff\xff", 1024, 100),
            Err(DecodeError::Invalid(_))
        ));
    }

    #[test]
    fn max_output_limit() {
        let data = vec![b'a'; 1000];
        let enc = gzip(&data);
        assert!(matches!(
            decode_content("gzip", &enc, 100, 1000),
            Err(DecodeError::TooLarge { .. })
        ));
    }

    #[test]
    fn ratio_bomb_rejected() {
        let data = vec![0u8; 1024 * 1024];
        let enc = gzip(&data);
        assert!(enc.len() < 10_000);
        assert!(matches!(
            decode_content("gzip", &enc, 2_000_000, 5),
            Err(DecodeError::TooLarge { .. })
        ));
    }

    fn chunked_ok(buf: &[u8], max_body: usize) -> (Vec<u8>, Vec<(String, String)>, usize) {
        match decode_chunked(buf, max_body, 8192) {
            ChunkedResult::Complete {
                body,
                trailers,
                consumed,
            } => (body, trailers, consumed),
            ChunkedResult::NeedMore => panic!("expected Complete, got NeedMore"),
            ChunkedResult::Error(e) => panic!("expected Complete, got Error({})", e),
        }
    }

    fn chunked_err(buf: &[u8], max_body: usize) -> String {
        match decode_chunked(buf, max_body, 8192) {
            ChunkedResult::Error(e) => e,
            ChunkedResult::NeedMore => panic!("expected Error, got NeedMore"),
            ChunkedResult::Complete { .. } => panic!("expected Error, got Complete"),
        }
    }

    #[test]
    fn chunked_single_and_multiple() {
        let raw = b"5\r\nhello\r\n0\r\n\r\n";
        let (body, trailers, consumed) = chunked_ok(raw, 1024);
        assert_eq!(body, b"hello");
        assert!(trailers.is_empty());
        assert_eq!(consumed, raw.len());

        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (body, _, consumed) = chunked_ok(raw, 1024);
        assert_eq!(body, b"hello world");
        assert_eq!(consumed, raw.len());
    }

    #[test]
    fn chunked_extensions_uppercase_and_trailers() {
        let raw = b"5;foo=bar\r\nhello\r\n0\r\n\r\n";
        let (body, _, consumed) = chunked_ok(raw, 1024);
        assert_eq!(body, b"hello");
        assert_eq!(consumed, raw.len());

        let raw = b"A\r\n0123456789\r\n0\r\n\r\n";
        let (body, _, consumed) = chunked_ok(raw, 1024);
        assert_eq!(body, b"0123456789");
        assert_eq!(consumed, raw.len());

        let raw = b"5\r\nhello\r\n0\r\nX-A: 1\r\nX-B: two\r\n\r\n";
        let (body, trailers, consumed) = chunked_ok(raw, 1024);
        assert_eq!(body, b"hello");
        assert_eq!(
            trailers,
            vec![
                ("X-A".to_string(), "1".to_string()),
                ("X-B".to_string(), "two".to_string())
            ]
        );
        assert_eq!(consumed, raw.len());
    }

    #[test]
    fn chunked_consumed_stops_at_final_crlf() {
        let raw = b"5\r\nhello\r\n0\r\n\r\nEXTRA";
        let (body, _, consumed) = chunked_ok(raw, 1024);
        assert_eq!(body, b"hello");
        assert_eq!(consumed, raw.len() - 5);
    }

    #[test]
    fn chunked_incomplete_need_more() {
        let raw = b"5\r\nhello\r\n0\r\nX-A: 1\r\n\r\n";
        for n in 0..raw.len() {
            assert!(
                matches!(decode_chunked(&raw[..n], 1024, 8192), ChunkedResult::NeedMore),
                "prefix {} should be NeedMore",
                n
            );
        }
    }

    #[test]
    fn chunked_malformed() {
        assert!(chunked_err(b"zz\r\nhello\r\n0\r\n\r\n", 1024).contains("malformed"));
        assert!(chunked_err(b"\r\nhello\r\n0\r\n\r\n", 1024).contains("malformed"));
        assert!(chunked_err(b"FFFFFFFFFFFFFFFFFFFF\r\n", 1024).contains("malformed"));
        assert!(chunked_err(b"5\r\nhelloXX0\r\n\r\n", 1024).contains("CRLF"));
        assert!(chunked_err(b"5\r\nhello\r\n0\r\nBadTrailer\r\n\r\n", 1024).contains("trailer"));
    }

    #[test]
    fn chunked_oversized_and_trailer_limit() {
        assert_eq!(chunked_err(b"5\r\nhello\r\n0\r\n\r\n", 4), "body too large");
        match decode_chunked(b"5\r\nhello\r\n0\r\nX-Long: 123456789\r\n\r\n", 1024, 8) {
            ChunkedResult::Error(e) => assert!(e.contains("trailers too large")),
            _ => panic!("expected trailer limit error"),
        }
    }
}
