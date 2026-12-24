//! Metadata-only SMB1/SMB2 parsing (ports 139/445 and magic-matched elsewhere).
//! Extracts command, share/pipe targets, NTSTATUS codes and NTLM usernames without
//! retaining file payloads. Bounded reads throughout; never indexes unchecked.

use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct SmbMeta {
    pub command_id: u16,
    pub command: &'static str,
    pub is_response: bool,
    pub status: Option<u32>,
    pub status_name: Option<String>,
    pub share: Option<String>,
    pub pipe: Option<String>,
    pub file: Option<String>,
    pub user: Option<String>,
    pub domain: Option<String>,
    pub session_id: u64,
    pub tree_id: u32,
    pub message_id: u64,
    pub session_auth: Option<(String, bool)>,
}

pub fn command_name(cmd: u16) -> &'static str {
    match cmd {
        0 => "negotiate",
        1 => "session_setup",
        2 => "logoff",
        3 => "tree_connect",
        4 => "tree_disconnect",
        5 => "create",
        6 => "close",
        7 => "flush",
        8 => "read",
        9 => "write",
        10 => "lock",
        11 => "ioctl",
        12 => "cancel",
        13 => "echo",
        14 => "query_directory",
        15 => "change_notify",
        16 => "query_info",
        17 => "set_info",
        18 => "oplock_break",
        _ => "other",
    }
}

pub fn status_name(status: u32) -> Option<String> {
    let name = match status {
        0x0000_0000 => "STATUS_SUCCESS",
        0xC000_0022 => "STATUS_ACCESS_DENIED",
        0xC000_0064 => "STATUS_NO_SUCH_USER",
        0xC000_006A => "STATUS_WRONG_PASSWORD",
        0xC000_006D => "STATUS_LOGON_FAILURE",
        0xC000_0071 => "STATUS_PASSWORD_EXPIRED",
        0xC000_0072 => "STATUS_ACCOUNT_DISABLED",
        0xC000_0234 => "STATUS_ACCOUNT_LOCKED_OUT",
        0xC000_00BB => "STATUS_NOT_SUPPORTED",
        _ => return Some(format!("0x{:08X}", status)),
    };
    Some(name.to_string())
}

pub fn is_logon_failure_status(status: u32) -> bool {
    matches!(
        status,
        0xC000_0022 | 0xC000_0064 | 0xC000_006A | 0xC000_006D | 0xC000_0234
    )
}

pub fn looks_like_smb(data: &[u8]) -> bool {
    if data.starts_with(b"\xfeSMB") {
        return true;
    }
    if data.len() >= 8 && data[0] == 0 {
        let nb_len = ((data[1] as usize) << 16) | ((data[2] as usize) << 8) | (data[3] as usize);
        if nb_len >= 64 && (nb_len < 65_536) {
            if data[4..8] == *b"\xfeSMB" {
                return true;
            }
            if data[4..8] == *b"\xffSMB" {
                return true;
            }
        }
    }
    false
}

fn u16le(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32le(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64le(b: &[u8], off: usize) -> Option<u64> {
    b.get(off..off + 8).map(|s| {
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        u64::from_le_bytes(a)
    })
}

fn clean_string(s: &str, max_chars: usize) -> Option<String> {
    let t: String = s
        .chars()
        .filter(|c| !c.is_control() && *c != '\0')
        .take(max_chars)
        .collect();
    if t.trim().is_empty() { None } else { Some(t) }
}

fn utf16le_at(buf: &[u8], byte_off: usize, byte_len: usize) -> Option<String> {
    if byte_len == 0 || byte_len > 1024 || byte_len % 2 != 0 {
        return None;
    }
    let slice = buf.get(byte_off..byte_off.checked_add(byte_len)?)?;
    let units: Vec<u16> = slice
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    clean_string(&String::from_utf16_lossy(&units), 256)
}

pub fn extract_ntlm_user(secbuf: &[u8]) -> Option<(Option<String>, Option<String>)> {
    let pos = secbuf.windows(8).position(|w| w == b"NTLMSSP\0")?;
    let blob = &secbuf[pos..];
    if blob.len() < 44 {
        return None;
    }
    if u32le(blob, 8)? != 3 {
        return None;
    }
    let flags = u32le(blob, 60).unwrap_or(1);
    let unicode = flags & 0x1 != 0 || flags == 0;

    let read_field = |len_off: usize, off_off: usize| -> Option<String> {
        let len = u16le(blob, len_off)? as usize;
        let off = u32le(blob, off_off)? as usize;
        if len == 0 || len > 512 {
            return None;
        }
        let slice = blob.get(off..off.checked_add(len)?)?;
        if unicode {
            if slice.len() % 2 != 0 {
                return None;
            }
            let units: Vec<u16> = slice
                .chunks_exact(2)
                .map(|p| u16::from_le_bytes([p[0], p[1]]))
                .collect();
            clean_string(&String::from_utf16_lossy(&units), 128)
        } else {
            clean_string(&String::from_utf8_lossy(slice), 128)
        }
    };

    let user = read_field(36, 40);
    let domain = read_field(28, 32);
    if user.is_none() && domain.is_none() { None } else { Some((user, domain)) }
}

/// Stateful SMB parser for one directional byte stream. Tracks session -> share
/// and session -> user mappings (capped) so pipes on IPC$ and failed logons are named.
pub struct SmbStream {
    pub offset: usize,
    pub buf: Vec<u8>,
    session_shares: HashMap<u64, String>,
    session_users: HashMap<u64, (String, Option<String>)>,
}

impl Default for SmbStream {
    fn default() -> Self {
        Self::new()
    }
}

impl SmbStream {
    pub fn new() -> Self {
        SmbStream {
            offset: 0,
            buf: Vec::new(),
            session_shares: HashMap::new(),
            session_users: HashMap::new(),
        }
    }

    pub fn feed(&mut self, data: &[u8]) -> Vec<SmbMeta> {
        if self.buf.len() < 65_536 {
            let room = 65_536 - self.buf.len();
            self.buf.extend_from_slice(&data[..data.len().min(room)]);
        }
        let mut out = Vec::new();
        loop {
            let start = self.offset.min(self.buf.len());
            let rem_len = self.buf.len() - start;
            if rem_len < 4 {
                break;
            }
            let raw_smb = self.buf[start..].starts_with(b"\xfeSMB");
            let msg_len = if raw_smb {
                if rem_len < 64 {
                    break;
                }
                let msg: Vec<u8> = self.buf[start..].to_vec();
                if let Some(m) = self.parse_one(&msg) {
                    out.push(m);
                }
                self.offset = self.buf.len();
                break;
            } else if self.buf[start] == 0 {
                let nb_len = ((self.buf[start + 1] as usize) << 16)
                    | ((self.buf[start + 2] as usize) << 8)
                    | (self.buf[start + 3] as usize);
                if nb_len == 0 || nb_len > 65_536 {
                    self.offset += 1;
                    continue;
                }
                4 + nb_len
            } else {
                self.offset += 1;
                continue;
            };

            if rem_len < msg_len {
                break;
            }
            let msg: Vec<u8> = self.buf[start..start + msg_len].to_vec();
            if let Some(m) = self.parse_one(&msg) {
                out.push(m);
            }
            self.offset += msg_len;
            if self.offset >= 65_536 {
                self.buf.drain(..self.offset.min(self.buf.len()));
                self.offset = 0;
                break;
            }
        }
        out
    }

    fn parse_one(&mut self, frame: &[u8]) -> Option<SmbMeta> {
        let h: &[u8] = if frame.starts_with(b"\xfeSMB") {
            frame
        } else if frame.len() >= 68 && frame[0] == 0 && &frame[4..8] == b"\xfeSMB" {
            &frame[4..]
        } else {
            return None;
        };
        if h.len() < 64 {
            return None;
        }
        let flags = u32le(h, 16)?;
        let is_response = flags & 0x1 != 0;
        let command_id = u16le(h, 12)?;
        let status = if is_response { u32le(h, 8) } else { None };
        let session_id = u64le(h, 40).unwrap_or(0);
        let tree_id = u32le(h, 36).unwrap_or(0);
        let message_id = u64le(h, 24).unwrap_or(0);
        let status_name = status.and_then(status_name);

        let mut share = None;
        let mut pipe = None;
        let mut file = None;
        let mut user = None;
        let mut domain = None;
        let mut session_auth = None;

        if !is_response && command_id == 3 && h.len() >= 72 {
            let path_off = u16le(h, 68).unwrap_or(0) as usize;
            let path_len = u16le(h, 70).unwrap_or(0) as usize;
            if let Some(p) = utf16le_at(h, path_off, path_len) {
                let short = p.rsplit('\\').next().unwrap_or(&p).to_string();
                share = Some(short.clone());
                if session_id != 0 {
                    if self.session_shares.len() >= 64 && !self.session_shares.contains_key(&session_id)
                    {
                        if let Some(k) = self.session_shares.keys().next().copied() {
                            self.session_shares.remove(&k);
                        }
                    }
                    self.session_shares.insert(session_id, short);
                }
            }
        }

        if !is_response && command_id == 5 && h.len() >= 120 {
            let name_off = u16le(h, 108).unwrap_or(0) as usize;
            let name_len = u16le(h, 110).unwrap_or(0) as usize;
            if let Some(n) = utf16le_at(h, name_off, name_len) {
                let norm = n.trim_start_matches('\\');
                let leaf = norm.strip_prefix("pipe\\").unwrap_or(norm).to_string();
                let known_pipe = matches!(
                    leaf.to_ascii_lowercase().as_str(),
                    "svcctl"
                        | "atsvc"
                        | "samr"
                        | "lsarpc"
                        | "srvsvc"
                        | "wkssvc"
                        | "winreg"
                        | "spoolss"
                        | "browser"
                        | "epmapper"
                        | "eventlog"
                        | "ntsvcs"
                        | "netlogon"
                        | "scerpc"
                        | "plugplay"
                        | "protected_storage"
                );
                let on_ipc = self
                    .session_shares
                    .get(&session_id)
                    .map(|s| s.eq_ignore_ascii_case("IPC$"))
                    .unwrap_or(false);
                if known_pipe || (on_ipc && !leaf.contains('\\')) {
                    pipe = Some(leaf);
                } else if !norm.is_empty() {
                    file = Some(norm.chars().take(256).collect());
                }
            }
        }

        if command_id == 1 {
            if !is_response {
                let sec_off = u16le(h, 76).unwrap_or(0) as usize;
                let sec_len = u16le(h, 78).unwrap_or(0) as usize;
                let mut secbuf: &[u8] = if sec_off >= 64
                    && sec_len > 0
                    && h.get(sec_off..sec_off.saturating_add(sec_len)).is_some()
                {
                    &h[sec_off..sec_off + sec_len]
                } else {
                    h.get(64..).unwrap_or(&[])
                };
                if secbuf.len() > 4096 {
                    secbuf = &secbuf[..4096];
                }
                if let Some((u, d)) = extract_ntlm_user(secbuf) {
                    if let Some(ref uname) = u {
                        if session_id != 0 {
                            if self.session_users.len() >= 64
                                && !self.session_users.contains_key(&session_id)
                            {
                                if let Some(k) = self.session_users.keys().next().copied() {
                                    self.session_users.remove(&k);
                                }
                            }
                            self.session_users.insert(session_id, (uname.clone(), d.clone()));
                        }
                    }
                    user = u;
                    domain = d;
                }
            } else if let Some(st) = status {
                if let Some((uname, dom)) = self.session_users.get(&session_id).cloned() {
                    user = Some(uname.clone());
                    domain = dom;
                    let ok = st == 0;
                    if ok || is_logon_failure_status(st) {
                        session_auth = Some((uname, ok));
                    }
                }
            }
        } else if let Some((uname, dom)) = self.session_users.get(&session_id) {
            user = Some(uname.clone());
            domain = dom.clone();
        }

        Some(SmbMeta {
            command_id,
            command: command_name(command_id),
            is_response,
            status,
            status_name,
            share,
            pipe,
            file,
            user,
            domain,
            session_id,
            tree_id,
            message_id,
            session_auth,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nb_wrap(smb: &[u8]) -> Vec<u8> {
        let mut v = vec![
            0,
            ((smb.len() >> 16) & 0xff) as u8,
            ((smb.len() >> 8) & 0xff) as u8,
            (smb.len() & 0xff) as u8,
        ];
        v.extend_from_slice(smb);
        v
    }

    fn smb_header(cmd: u16, flags: u32, status: u32, sid: u64) -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[0..4].copy_from_slice(b"\xfeSMB");
        h[4..6].copy_from_slice(&64u16.to_le_bytes());
        h[8..12].copy_from_slice(&status.to_le_bytes());
        h[12..14].copy_from_slice(&cmd.to_le_bytes());
        h[16..20].copy_from_slice(&flags.to_le_bytes());
        h[40..48].copy_from_slice(&sid.to_le_bytes());
        h
    }

    fn put_utf16(v: &mut Vec<u8>, s: &str) -> usize {
        let off = v.len();
        for u in s.encode_utf16() {
            v.extend_from_slice(&u.to_le_bytes());
        }
        off
    }

    #[test]
    fn tree_connect_share_and_pipe_create_across_segments() {
        let mut tc = smb_header(3, 0, 0, 7);
        tc.extend_from_slice(&9u16.to_le_bytes());
        tc.extend_from_slice(&0u16.to_le_bytes());
        tc.resize(72, 0);
        let p = put_utf16(&mut tc, "\\\\server\\IPC$");
        let plen = tc.len() - p;
        tc[68..70].copy_from_slice(&(p as u16).to_le_bytes());
        tc[70..72].copy_from_slice(&(plen as u16).to_le_bytes());
        let w1 = nb_wrap(&tc);

        let mut cr = smb_header(5, 0, 0, 7);
        cr.extend_from_slice(&57u16.to_le_bytes());
        cr.resize(120, 0);
        let np = put_utf16(&mut cr, "svcctl");
        let nlen = cr.len() - np;
        cr[108..110].copy_from_slice(&(np as u16).to_le_bytes());
        cr[110..112].copy_from_slice(&(nlen as u16).to_le_bytes());
        let w2 = nb_wrap(&cr);

        let mut stream = SmbStream::new();
        assert!(stream.feed(&w1[..w1.len() - 10]).is_empty());
        let mut second_part = w1[w1.len() - 10..].to_vec();
        second_part.extend_from_slice(&w2[..50]);
        let first = stream.feed(&second_part);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].share.as_deref(), Some("IPC$"));
        assert!(first[0].pipe.is_none());

        let rest = stream.feed(&w2[50..]);
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].pipe.as_deref(), Some("svcctl"));
        assert_eq!(rest[0].command, "create");
    }

    fn ntlm_type3(user: &str, domain: &str) -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[0..8].copy_from_slice(b"NTLMSSP\0");
        b[8..12].copy_from_slice(&3u32.to_le_bytes());
        b[60..64].copy_from_slice(&1u32.to_le_bytes());
        let u_off = b.len();
        for c in user.encode_utf16() {
            b.extend_from_slice(&c.to_le_bytes());
        }
        let d_off = b.len();
        for c in domain.encode_utf16() {
            b.extend_from_slice(&c.to_le_bytes());
        }
        let ulen = d_off - u_off;
        let dlen = b.len() - d_off;
        b[36..38].copy_from_slice(&(ulen as u16).to_le_bytes());
        b[40..44].copy_from_slice(&(u_off as u32).to_le_bytes());
        b[28..30].copy_from_slice(&(dlen as u16).to_le_bytes());
        b[32..36].copy_from_slice(&(d_off as u32).to_le_bytes());
        b
    }

    #[test]
    fn session_setup_extracts_ntlm_user_and_auth_outcome() {
        let mut req = smb_header(1, 0, 0, 99);
        req.resize(80, 0);
        let tok = ntlm_type3("alice", "CORP");
        let spnego_off = 80u16;
        req.extend_from_slice(&tok);
        req[76..78].copy_from_slice(&spnego_off.to_le_bytes());
        req[78..80].copy_from_slice(&(tok.len() as u16).to_le_bytes());

        let resp = smb_header(1, 1, 0xC000_006D, 99);
        let mut stream = SmbStream::new();
        let mut bytes = nb_wrap(&req);
        bytes.extend_from_slice(&nb_wrap(&resp));
        let out = stream.feed(&bytes);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].user.as_deref(), Some("alice"));
        assert_eq!(out[0].domain.as_deref(), Some("CORP"));
        assert_eq!(out[1].status_name.as_deref(), Some("STATUS_LOGON_FAILURE"));
        assert_eq!(out[1].session_auth.as_ref().map(|(u, ok)| (u.as_str(), *ok)), Some(("alice", false)));
    }
}
