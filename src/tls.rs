use md5::{Digest, Md5};
use sha2::Sha256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsInfo {
    pub version: String,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub ja3: Option<String>,
    pub ja3_string: Option<String>,
    pub ja3s: Option<String>,
    pub ja3s_string: Option<String>,
    pub ja4: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsHandshake {
    ClientHello(TlsInfo),
    ServerHello(TlsInfo),
}

/// True if `buf` starts with a TLS handshake record header byte (0x16) with a 0x03 legacy version byte (or buf is a prefix of that: len==1 and buf[0]==0x16).
pub fn looks_like_tls(buf: &[u8]) -> bool {
    match buf.len() {
        0 => false,
        1 => buf[0] == 0x16,
        _ => buf[0] == 0x16 && buf[1] == 0x03,
    }
}

/// Try to parse a complete TLS ClientHello handshake message from the front of `buf`
/// (record layer type 0x16, possibly spanning multiple consecutive 0x16 records).
/// Ok(Some(info)) = complete; Ok(None) = more bytes needed; Err = not a plausible ClientHello.
pub fn parse_client_hello(buf: &[u8]) -> Result<Option<TlsInfo>, String> {
    match parse_message(buf)? {
        None => Ok(None),
        Some((1, body)) => parse_client_body(&body).map(Some),
        Some((t, _)) => Err(format!("expected ClientHello (1), got handshake type {}", t)),
    }
}

/// Same for ServerHello.
pub fn parse_server_hello(buf: &[u8]) -> Result<Option<TlsInfo>, String> {
    match parse_message(buf)? {
        None => Ok(None),
        Some((2, body)) => parse_server_body(&body).map(Some),
        Some((t, _)) => Err(format!("expected ServerHello (2), got handshake type {}", t)),
    }
}

/// Auto-detect handshake type (ClientHello=1, ServerHello=2) from the reassembled stream.
/// Ok(None) if not enough bytes yet; Err if not TLS handshake / malformed / other handshake type.
pub fn parse_handshake(buf: &[u8]) -> Result<Option<TlsHandshake>, String> {
    match parse_message(buf)? {
        None => Ok(None),
        Some((1, body)) => Ok(Some(TlsHandshake::ClientHello(parse_client_body(&body)?))),
        Some((2, body)) => Ok(Some(TlsHandshake::ServerHello(parse_server_body(&body)?))),
        Some((t, _)) => Err(format!("unexpected TLS handshake type {}", t)),
    }
}

struct Reader<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn new(d: &'a [u8]) -> Self {
        Self { d, p: 0 }
    }

    fn remaining(&self) -> usize {
        self.d.len() - self.p
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.p.checked_add(n).ok_or("length overflow")?;
        if end > self.d.len() {
            return Err("truncated TLS structure".into());
        }
        let s = &self.d[self.p..end];
        self.p = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, String> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }
}

#[derive(Default)]
struct Extensions {
    sni: Option<String>,
    alpn: Vec<String>,
    groups: Vec<u16>,
    ec_formats: Vec<u8>,
    versions: Vec<u16>,
    sig_algs: Vec<u16>,
    types: Vec<u16>,
}

/// Reassemble one handshake message from the leading 0x16 records.
/// Returns (handshake_type, body).
fn parse_message(buf: &[u8]) -> Result<Option<(u8, Vec<u8>)>, String> {
    if buf.len() < 5 {
        if let Some(&b0) = buf.first() {
            if b0 != 0x16 {
                return Err(format!("not a TLS handshake record (type 0x{:02x})", b0));
            }
        }
        if buf.len() >= 2 && buf[1] != 0x03 {
            return Err(format!("unsupported TLS record version 0x{:02x}", buf[1]));
        }
        return Ok(None);
    }
    if buf[0] != 0x16 {
        return Err(format!("not a TLS handshake record (type 0x{:02x})", buf[0]));
    }
    if buf[1] != 0x03 {
        return Err(format!("unsupported TLS record version 0x{:02x}", buf[1]));
    }

    let mut hs: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    loop {
        if pos == buf.len() || pos + 5 > buf.len() {
            return Ok(None);
        }
        if buf[pos] != 0x16 {
            return Err("handshake incomplete before non-handshake record".into());
        }
        if buf[pos + 1] != 0x03 {
            return Err(format!(
                "unsupported TLS record version 0x{:02x}",
                buf[pos + 1]
            ));
        }
        let rlen = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        let payload_start = pos + 5;
        let payload_end = payload_start + rlen;
        if payload_end > buf.len() {
            // Incomplete record; if the handshake header is already visible, reject huge lengths.
            if hs.len() < 4 {
                let avail = &buf[payload_start..];
                if hs.len() + avail.len() >= 4 {
                    let mut hdr = [0u8; 4];
                    hdr[..hs.len()].copy_from_slice(&hs);
                    hdr[hs.len()..4].copy_from_slice(&avail[..4 - hs.len()]);
                    let len =
                        ((hdr[1] as usize) << 16) | ((hdr[2] as usize) << 8) | hdr[3] as usize;
                    if len > 65536 {
                        return Err(format!("handshake message too large ({})", len));
                    }
                }
            }
            return Ok(None);
        }
        hs.extend_from_slice(&buf[payload_start..payload_end]);
        pos = payload_end;

        if hs.len() >= 4 {
            let len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
            if len > 65536 {
                return Err(format!("handshake message too large ({})", len));
            }
            if hs.len() >= 4 + len {
                return Ok(Some((hs[0], hs[4..4 + len].to_vec())));
            }
        }
    }
}

fn parse_extensions(data: &[u8]) -> Result<Extensions, String> {
    let mut r = Reader::new(data);
    let mut out = Extensions::default();
    while r.remaining() >= 4 {
        let typ = r.u16()?;
        let len = r.u16()? as usize;
        let body = r.take(len)?;
        out.types.push(typ);
        match typ {
            0 => {
                // server_name
                let mut er = Reader::new(body);
                let list_len = er.u16()? as usize;
                let list = er.take(list_len)?;
                let mut lr = Reader::new(list);
                while lr.remaining() >= 3 {
                    let nt = lr.u8()?;
                    let nl = lr.u16()? as usize;
                    let name = lr.take(nl)?;
                    if nt == 0 && out.sni.is_none() {
                        out.sni =
                            Some(String::from_utf8_lossy(name).trim().to_lowercase());
                    }
                }
            }
            16 => {
                // ALPN
                let mut ar = Reader::new(body);
                let list_len = ar.u16()? as usize;
                let list = ar.take(list_len)?;
                let mut lr = Reader::new(list);
                while lr.remaining() >= 1 {
                    let pl = lr.u8()? as usize;
                    let proto = lr.take(pl)?;
                    out.alpn.push(String::from_utf8_lossy(proto).into_owned());
                }
            }
            10 => {
                // supported_groups
                let mut gr = Reader::new(body);
                let list_len = gr.u16()? as usize;
                let list = gr.take(list_len)?;
                let mut lr = Reader::new(list);
                while lr.remaining() >= 2 {
                    out.groups.push(lr.u16()?);
                }
            }
            11 => {
                // ec_point_formats
                let mut fr = Reader::new(body);
                let list_len = fr.u8()? as usize;
                out.ec_formats.extend_from_slice(fr.take(list_len)?);
            }
            13 => {
                // signature_algorithms: u16 byte-length then list of u16 schemes
                let mut sr = Reader::new(body);
                let list_len = sr.u16()? as usize;
                let list = sr.take(list_len)?;
                let mut lr = Reader::new(list);
                while lr.remaining() >= 2 {
                    out.sig_algs.push(lr.u16()?);
                }
            }
            43 => {
                // supported_versions: ServerHello single u16, ClientHello u8-len list
                if body.len() == 2 {
                    out.versions.push(u16::from_be_bytes([body[0], body[1]]));
                } else if !body.is_empty() {
                    let mut vr = Reader::new(body);
                    let list_len = vr.u8()? as usize;
                    let list = vr.take(list_len)?;
                    let mut lr = Reader::new(list);
                    while lr.remaining() >= 2 {
                        out.versions.push(lr.u16()?);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

fn parse_client_body(body: &[u8]) -> Result<TlsInfo, String> {
    let mut r = Reader::new(body);
    let legacy = r.u16()?;
    r.take(32)?; // random
    let sid_len = r.u8()? as usize;
    r.take(sid_len)?;
    let cs_len = r.u16()? as usize;
    let cs = r.take(cs_len)?;
    let mut ciphers = Vec::new();
    let mut cr = Reader::new(cs);
    while cr.remaining() >= 2 {
        ciphers.push(cr.u16()?);
    }
    let comp_len = r.u8()? as usize;
    r.take(comp_len)?;
    let exts = if r.remaining() >= 2 {
        let el = r.u16()? as usize;
        let ed = r.take(el)?;
        parse_extensions(ed)?
    } else {
        Extensions::default()
    };

    let version = if exts.versions.contains(&0x0304) {
        version_name(0x0304)
    } else {
        version_name(legacy)
    };
    let ja3_string = format!(
        "{},{},{},{},{}",
        legacy,
        join_u16(ciphers.iter().copied().filter(|v| !is_grease(*v))),
        join_u16(exts.types.iter().copied().filter(|v| !is_grease(*v))),
        join_u16(exts.groups.iter().copied().filter(|v| !is_grease(*v))),
        join_u8(&exts.ec_formats),
    );
    let ja3 = md5_hex(ja3_string.as_bytes());
    let ja4 = ja4_fingerprint(&ciphers, &exts, legacy);
    Ok(TlsInfo {
        version,
        sni: exts.sni,
        alpn: exts.alpn,
        ja3: Some(ja3),
        ja3_string: Some(ja3_string),
        ja3s: None,
        ja3s_string: None,
        ja4: Some(ja4),
    })
}

fn parse_server_body(body: &[u8]) -> Result<TlsInfo, String> {
    let mut r = Reader::new(body);
    let legacy = r.u16()?;
    r.take(32)?; // random
    let sid_len = r.u8()? as usize;
    r.take(sid_len)?;
    let cipher = r.u16()?;
    r.u8()?; // compression method
    let exts = if r.remaining() >= 2 {
        let el = r.u16()? as usize;
        let ed = r.take(el)?;
        parse_extensions(ed)?
    } else {
        Extensions::default()
    };

    let selected = exts.versions.first().copied().unwrap_or(legacy);
    let version = version_name(selected);
    // JA3S uses the ServerHello legacy version field (771 for TLS 1.3), per Salesforce JA3S.
    let ja3s_string = format!(
        "{},{},{}",
        legacy,
        cipher,
        join_u16(exts.types.iter().copied().filter(|v| !is_grease(*v))),
    );
    let ja3s = md5_hex(ja3s_string.as_bytes());
    Ok(TlsInfo {
        version,
        sni: None,
        alpn: exts.alpn,
        ja3: None,
        ja3_string: None,
        ja3s: Some(ja3s),
        ja3s_string: Some(ja3s_string),
        ja4: None,
    })
}

fn version_name(v: u16) -> String {
    match v {
        0x0300 => "SSL3.0".into(),
        0x0301 => "TLS1.0".into(),
        0x0302 => "TLS1.1".into(),
        0x0303 => "TLS1.2".into(),
        0x0304 => "TLS1.3".into(),
        other => format!("0x{:04x}", other),
    }
}

fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a
}

fn sha256_12(s: &str) -> String {
    let hex: String = Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect();
    hex[..12].to_string()
}

/// FoxIO JA4 (TCP) fingerprint: extension/cipher order-independent, GREASE-excluded.
fn ja4_fingerprint(ciphers: &[u16], exts: &Extensions, legacy: u16) -> String {
    let ver_u16 = exts
        .versions
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .max()
        .unwrap_or(legacy);
    let ver_str = match ver_u16 {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    };
    let sni_part = match exts.sni.as_deref() {
        Some(s) if !s.is_empty() && s.parse::<std::net::IpAddr>().is_err() => "d",
        _ => "i",
    };
    let cs_clean: Vec<u16> = ciphers.iter().copied().filter(|c| !is_grease(*c)).collect();
    let mut ex_clean: Vec<u16> = exts
        .types
        .iter()
        .copied()
        .filter(|t| !is_grease(*t) && *t != 0x0000 && *t != 0x0010)
        .collect();

    let alpn_part = match exts.alpn.first() {
        Some(a) if !a.is_empty() => {
            let first = a.chars().next().unwrap_or('0');
            let last = a.chars().last().unwrap_or('0');
            format!("{}{}", first, last)
        }
        _ => "00".to_string(),
    };
    let ja4_a = format!(
        "t{}{}{:02}{:02}{}",
        ver_str,
        sni_part,
        cs_clean.len().min(99),
        ex_clean.len().min(99),
        alpn_part
    );

    let mut cs_sorted = cs_clean;
    cs_sorted.sort_unstable();
    let cs_str = cs_sorted
        .iter()
        .map(|c| format!("{:04x}", c))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_b = sha256_12(&cs_str);

    ex_clean.sort_unstable();
    let ex_str = ex_clean
        .iter()
        .map(|e| format!("{:04x}", e))
        .collect::<Vec<_>>()
        .join(",");
    let sa_str = exts
        .sig_algs
        .iter()
        .copied()
        .filter(|s| !is_grease(*s))
        .map(|s| format!("{:04x}", s))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_c = sha256_12(&format!("{}_{}", ex_str, sa_str));

    format!("{}_{}_{}", ja4_a, ja4_b, ja4_c)
}

fn join_u16(it: impl Iterator<Item = u16>) -> String {
    it.map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("-")
}

fn join_u8(vals: &[u8]) -> String {
    vals.iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("-")
}

fn md5_hex(data: &[u8]) -> String {
    Md5::digest(data)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use md5::{Digest, Md5};

    fn handshake_msg(typ: u8, body: &[u8]) -> Vec<u8> {
        let len = body.len();
        let mut out = vec![typ, (len >> 16) as u8, (len >> 8) as u8, len as u8];
        out.extend_from_slice(body);
        out
    }

    fn tls_record(handshake: &[u8]) -> Vec<u8> {
        let mut out = vec![0x16, 0x03, 0x03];
        out.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        out.extend_from_slice(handshake);
        out
    }

    fn md5_of(s: &str) -> String {
        Md5::digest(s.as_bytes())
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect()
    }

    fn encode_exts(exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut eb = Vec::new();
        for (t, d) in exts {
            eb.extend_from_slice(&t.to_be_bytes());
            eb.extend_from_slice(&(d.len() as u16).to_be_bytes());
            eb.extend_from_slice(d);
        }
        eb
    }

    fn client_hello(
        version: u16,
        ciphers: &[u16],
        sni: Option<&str>,
        alpn: &[&str],
        groups: &[u16],
        ec_formats: &[u8],
        extra_exts: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&version.to_be_bytes());
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id_length
        body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for c in ciphers {
            body.extend_from_slice(&c.to_be_bytes());
        }
        body.push(1);
        body.push(0); // compression_methods: null

        // Extension order: SNI(0), groups(10), ec_formats(11), ALPN(16), extras.
        let mut exts: Vec<(u16, Vec<u8>)> = Vec::new();
        if let Some(host) = sni {
            let hb = host.as_bytes();
            let mut e = Vec::new();
            e.extend_from_slice(&((hb.len() + 3) as u16).to_be_bytes());
            e.push(0); // name_type host_name
            e.extend_from_slice(&(hb.len() as u16).to_be_bytes());
            e.extend_from_slice(hb);
            exts.push((0, e));
        }
        if !groups.is_empty() {
            let mut e = Vec::new();
            e.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
            for g in groups {
                e.extend_from_slice(&g.to_be_bytes());
            }
            exts.push((10, e));
        }
        if !ec_formats.is_empty() {
            let mut e = Vec::new();
            e.push(ec_formats.len() as u8);
            e.extend_from_slice(ec_formats);
            exts.push((11, e));
        }
        if !alpn.is_empty() {
            let mut list = Vec::new();
            for p in alpn {
                list.push(p.len() as u8);
                list.extend_from_slice(p.as_bytes());
            }
            let mut e = Vec::new();
            e.extend_from_slice(&(list.len() as u16).to_be_bytes());
            e.extend_from_slice(&list);
            exts.push((16, e));
        }
        for (t, d) in extra_exts {
            exts.push((*t, d.clone()));
        }
        let eb = encode_exts(&exts);
        body.extend_from_slice(&(eb.len() as u16).to_be_bytes());
        body.extend_from_slice(&eb);
        handshake_msg(1, &body)
    }

    fn server_hello(version: u16, cipher: u16, exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&version.to_be_bytes());
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id_length
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0); // compression_method
        if !exts.is_empty() {
            let eb = encode_exts(exts);
            body.extend_from_slice(&(eb.len() as u16).to_be_bytes());
            body.extend_from_slice(&eb);
        }
        handshake_msg(2, &body)
    }

    #[test]
    fn client_hello_full_parse() {
        let ch = client_hello(
            0x0303,
            &[0x1301, 0x1302, 0xc02f],
            Some("Example.COM"),
            &["h2", "http/1.1"],
            &[0x001d, 0x0017],
            &[0],
            &[(43, vec![4, 0x03, 0x04, 0x03, 0x03])],
        );
        let info = parse_client_hello(&tls_record(&ch))
            .unwrap()
            .expect("complete ClientHello");
        assert_eq!(info.version, "TLS1.3");
        assert_eq!(info.sni.as_deref(), Some("example.com"));
        assert_eq!(
            info.alpn,
            vec!["h2".to_string(), "http/1.1".to_string()]
        );
        let expected = "771,4865-4866-49199,0-10-11-16-43,29-23,0";
        assert_eq!(info.ja3_string.as_deref(), Some(expected));
        assert_eq!(info.ja3, Some(md5_of(expected)));
        assert_eq!(info.ja3.as_ref().unwrap().len(), 32);
        assert_eq!(info.ja3s, None);
        assert_eq!(info.ja3s_string, None);
    }

    #[test]
    fn grease_values_excluded_from_ja3() {
        let ch = client_hello(
            0x0303,
            &[0x0a0a, 0x1301, 0x2a2a],
            Some("example.com"),
            &[],
            &[0x1a1a, 0x001d],
            &[0],
            &[(0x3a3a, vec![])],
        );
        let info = parse_client_hello(&tls_record(&ch))
            .unwrap()
            .expect("complete ClientHello");
        let expected = "771,4865,0-10-11,29,0";
        assert_eq!(info.ja3_string.as_deref(), Some(expected));
        assert_eq!(info.ja3, Some(md5_of(expected)));
        assert_eq!(info.version, "TLS1.2");
    }

    #[test]
    fn handshake_split_across_records_and_truncated() {
        let ch = client_hello(
            0x0303,
            &[0x1301],
            Some("split.example"),
            &["h2"],
            &[0x001d],
            &[0],
            &[],
        );
        let mid = ch.len() / 2;
        let mut split = tls_record(&ch[..mid]);
        split.extend_from_slice(&tls_record(&ch[mid..]));
        let info = parse_client_hello(&split)
            .unwrap()
            .expect("split ClientHello reassembled");
        assert_eq!(info.sni.as_deref(), Some("split.example"));
        assert_eq!(info.alpn, vec!["h2".to_string()]);

        let rec = tls_record(&ch);
        assert!(parse_client_hello(&rec[..rec.len() - 3]).unwrap().is_none());
        assert!(parse_client_hello(&rec[..5]).unwrap().is_none());
        assert!(parse_client_hello(&rec[..3]).unwrap().is_none());
        assert!(parse_client_hello(&[]).unwrap().is_none());
    }

    #[test]
    fn garbage_and_looks_like_tls() {
        let rec = tls_record(&client_hello(
            0x0303,
            &[0x1301],
            None,
            &[],
            &[],
            &[],
            &[],
        ));
        assert!(looks_like_tls(&rec));
        assert!(looks_like_tls(&[0x16]));
        assert!(!looks_like_tls(b"GET "));
        assert!(!looks_like_tls(&[]));
        assert!(!looks_like_tls(&[0x16, 0x01, 0x03]));

        assert!(parse_client_hello(b"GET / HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_client_hello(&[0x16, 0x01, 0x03, 0x00, 0x01, 0x00]).is_err());

        let mut bad = tls_record(&[0x01, 0x00, 0x00, 0x10]);
        bad.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00]);
        assert!(parse_client_hello(&bad).is_err());

        // Handshake length 65537 > 65536 guard.
        let huge = [0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x01, 0x00, 0x01];
        assert!(parse_client_hello(&huge).is_err());
        // Same, with an incomplete record.
        let huge_partial = [0x16, 0x03, 0x03, 0x00, 0x10, 0x01, 0x01, 0x00, 0x01];
        assert!(parse_client_hello(&huge_partial).is_err());
    }

    #[test]
    fn server_hello_ja3s() {
        let sh = server_hello(0x0303, 0x1301, &[(0, vec![0, 0])]);
        let info = parse_server_hello(&tls_record(&sh))
            .unwrap()
            .expect("complete ServerHello");
        assert_eq!(info.version, "TLS1.2");
        assert_eq!(info.ja3s_string.as_deref(), Some("771,4865,0"));
        assert_eq!(info.ja3s, Some(md5_of("771,4865,0")));
        assert_eq!(info.ja3, None);
        assert_eq!(info.ja3_string, None);
        assert_eq!(info.sni, None);

        let sh13 = server_hello(0x0303, 0x1301, &[(43, vec![0x03, 0x04])]);
        let info13 = parse_server_hello(&tls_record(&sh13))
            .unwrap()
            .expect("complete TLS1.3 ServerHello");
        assert_eq!(info13.version, "TLS1.3");
        assert_eq!(info13.ja3s_string.as_deref(), Some("771,4865,43"));

        let sh_no_ext = server_hello(0x0303, 0x1301, &[]);
        let info_ne = parse_server_hello(&tls_record(&sh_no_ext))
            .unwrap()
            .expect("complete ServerHello without extensions");
        assert_eq!(info_ne.ja3s_string.as_deref(), Some("771,4865,"));

        let ch = client_hello(0x0303, &[0x1301], None, &[], &[], &[], &[]);
        assert!(parse_server_hello(&tls_record(&ch)).is_err());
    }

    #[test]
    fn parse_handshake_detects_type() {
        let ch = client_hello(0x0303, &[0x1301], Some("a.example"), &[], &[], &[], &[]);
        let sh = server_hello(0x0303, 0x1301, &[]);

        match parse_handshake(&tls_record(&ch)).unwrap() {
            Some(TlsHandshake::ClientHello(info)) => {
                assert_eq!(info.sni.as_deref(), Some("a.example"));
                assert!(info.ja3.is_some());
                assert!(info.ja3s.is_none());
            }
            other => panic!("expected ClientHello, got {:?}", other),
        }
        match parse_handshake(&tls_record(&sh)).unwrap() {
            Some(TlsHandshake::ServerHello(info)) => {
                assert!(info.ja3s.is_some());
                assert!(info.ja3.is_none());
            }
            other => panic!("expected ServerHello, got {:?}", other),
        }

        assert!(parse_handshake(&tls_record(&handshake_msg(3, &[]))).is_err());
        assert!(parse_handshake(b"GET /").is_err());
        let rec = tls_record(&ch);
        assert!(parse_handshake(&rec[..7]).unwrap().is_none());
    }

    fn sig_algs_body(algs: &[u16]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&((algs.len() * 2) as u16).to_be_bytes());
        for a in algs {
            b.extend_from_slice(&a.to_be_bytes());
        }
        b
    }

    #[test]
    fn ja4_format_and_order_grease_invariance() {
        // Non-SNI/ALPN extensions: {43, 13} = 2 -> "02"; ciphers {1301,1302} = 2 -> "02".
        let ch_a = client_hello(
            0x0303,
            &[0x1301, 0x1302],
            Some("a.example.com"),
            &["h2"],
            &[],
            &[],
            &[(43, vec![2, 0x03, 0x04]), (13, sig_algs_body(&[0x0403, 0x0501]))],
        );
        let ja4_a = parse_client_hello(&tls_record(&ch_a)).unwrap().unwrap().ja4.unwrap();
        assert_eq!(ja4_a.len(), 36, "unexpected ja4 length: {}", ja4_a);
        assert!(ja4_a.starts_with("t13d0202h2_"), "expected t13d0202h2 prefix: {}", ja4_a);

        // Shuffled ciphers + GREASE in both lists, reordered exts, different SNI host -> identical JA4.
        let ch_b = client_hello(
            0x0303,
            &[0x1a1a, 0x1302, 0x1301],
            Some("b.example.net"),
            &["h2", "http/1.1"],
            &[],
            &[],
            &[(13, sig_algs_body(&[0x0403, 0x0501])), (0x0a0a, vec![]), (43, vec![2, 0x03, 0x04])],
        );
        let ja4_b = parse_client_hello(&tls_record(&ch_b)).unwrap().unwrap().ja4.unwrap();
        assert_eq!(ja4_a, ja4_b, "JA4 must ignore cipher/ext order and GREASE");

        // IP-literal SNI -> 'i', no ALPN -> "00"; b/c parts unchanged by SNI or ALPN.
        let ch_ip = client_hello(
            0x0303,
            &[0x1301, 0x1302],
            Some("93.184.216.34"),
            &[],
            &[],
            &[],
            &[(43, vec![2, 0x03, 0x04]), (13, sig_algs_body(&[0x0403, 0x0501]))],
        );
        let ja4_ip = parse_client_hello(&tls_record(&ch_ip)).unwrap().unwrap().ja4.unwrap();
        assert!(ja4_ip.starts_with("t13i020200_"), "expected IP/no-ALPN form: {}", ja4_ip);
        let parts_ip: Vec<&str> = ja4_ip.split('_').collect();
        let parts_a: Vec<&str> = ja4_a.split('_').collect();
        assert_eq!(parts_ip[1], parts_a[1]);
        assert_eq!(parts_ip[2], parts_a[2]);

        // ServerHello never carries ja4.
        let sh = server_hello(0x0303, 0x1301, &[]);
        assert!(parse_server_hello(&tls_record(&sh)).unwrap().unwrap().ja4.is_none());
    }
}
