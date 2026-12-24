//! SSH transport banner parser (RFC 4253 section 4.2). Metadata only.

#[derive(Clone, Debug)]
pub struct SshBanner {
    pub banner: String,
    pub software: String,
    pub protocol_version: String,
}

pub fn looks_like_ssh(data: &[u8]) -> bool {
    b"SSH-2.0-".starts_with(data) || data.starts_with(b"SSH-") || b"SSH-1.99-".starts_with(data)
}

/// Returns Some(Ok) when a complete valid banner line is buffered, Some(Err) when
/// the prefix is not an SSH banner, and None when more bytes are needed.
pub fn parse_ssh_banner(buf: &[u8]) -> Option<Result<SshBanner, ()>> {
    let max_check = buf.len().min(255);
    let prefix = &buf[..max_check];
    if !prefix.starts_with(b"SSH-") {
        if prefix.len() < 4 && b"SSH-".starts_with(prefix) {
            return None;
        }
        return Some(Err(()));
    }
    let nl = match prefix.iter().position(|b| *b == b'\n') {
        Some(p) => p,
        None => {
            if buf.len() < 255 {
                return None;
            }
            return Some(Err(()));
        }
    };
    let raw = &prefix[..nl];
    let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
    if raw.len() < 8 || !raw.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return Some(Err(()));
    }
    let banner = String::from_utf8_lossy(raw).into_owned();
    if !(banner.starts_with("SSH-2.0-")
        || banner.starts_with("SSH-1.99-")
        || banner.starts_with("SSH-1.5-")
        || banner.starts_with("SSH-1.3-"))
    {
        return Some(Err(()));
    }
    let mut parts = banner.splitn(3, '-');
    let _ = parts.next();
    let protocol_version = parts.next().unwrap_or("").to_string();
    let sw_rest = parts.next().unwrap_or("");
    let software = sw_rest
        .split_whitespace()
        .next()
        .unwrap_or(sw_rest)
        .chars()
        .take(64)
        .collect::<String>();
    Some(Ok(SshBanner { banner, software, protocol_version }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_banner_and_invalid_prefix() {
        let full = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n";
        assert!(matches!(parse_ssh_banner(&full[..15]), None));
        match parse_ssh_banner(full) {
            Some(Ok(b)) => {
                assert_eq!(b.software, "OpenSSH_9.6p1");
                assert_eq!(b.protocol_version, "2.0");
                assert_eq!(b.banner, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3");
            }
            _ => panic!("expected banner"),
        }
        assert!(matches!(parse_ssh_banner(b"GET / HTTP/1.1"), Some(Err(()))));
    }
}
