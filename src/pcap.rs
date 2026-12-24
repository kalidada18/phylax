use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;

/// Upper bound on a single captured frame we will buffer (generous snaplen).
pub const MAX_RECORD_BYTES: usize = 262_144;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Read exactly `buf.len()` bytes unless EOF is hit first. Returns bytes read
/// (only `< buf.len()` when EOF was reached before reading anything or mid-way).
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        let n = r.read(&mut buf[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    Ok(got)
}

pub struct PcapReader {
    r: BufReader<File>,
    little_endian: bool,
    nanos: bool,
}

impl PcapReader {
    pub fn open(path: &Path) -> io::Result<Self> {
        let f = File::open(path)?;
        let mut r = BufReader::new(f);
        let mut hdr = [0u8; 24];
        if read_full(&mut r, &mut hdr)? != 24 {
            return Err(invalid("truncated pcap global header"));
        }
        let (little_endian, nanos) = match u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) {
            0xa1b2c3d4 => (true, false),
            0xd4c3b2a1 => (false, false),
            0xa1b23c4d => (true, true),
            0x4d3cb2a1 => (false, true),
            m => return Err(invalid(format!("unsupported pcap magic {:#010x} (classic pcap only)", m))),
        };
        let linktype = if little_endian {
            u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]])
        } else {
            u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]])
        };
        if linktype != 1 {
            return Err(invalid(format!(
                "unsupported pcap linktype {} (only Ethernet linktype 1 is supported)",
                linktype
            )));
        }
        Ok(Self { r, little_endian, nanos })
    }

    fn u32_at(&self, b: &[u8]) -> u32 {
        if self.little_endian {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        }
    }

    /// Returns `(ts_ms, frame)` for the next non-empty record, or `Ok(None)` at clean EOF.
    pub fn next_packet(&mut self) -> io::Result<Option<(u64, Vec<u8>)>> {
        loop {
            let mut hdr = [0u8; 16];
            let n = read_full(&mut self.r, &mut hdr)?;
            if n == 0 {
                return Ok(None);
            }
            if n < 16 {
                return Err(invalid("truncated pcap packet header at end of file"));
            }
            let ts_sec = self.u32_at(&hdr[0..4]) as u64;
            let ts_frac = self.u32_at(&hdr[4..8]) as u64;
            let incl_len = self.u32_at(&hdr[8..12]) as usize;
            if incl_len == 0 {
                continue;
            }
            if incl_len > MAX_RECORD_BYTES {
                return Err(invalid(format!(
                    "pcap record incl_len {} exceeds cap {}",
                    incl_len, MAX_RECORD_BYTES
                )));
            }
            let mut data = vec![0u8; incl_len];
            if read_full(&mut self.r, &mut data)? != incl_len {
                return Err(invalid("truncated pcap packet data at end of file"));
            }
            let ts_ms = if self.nanos {
                ts_sec.saturating_mul(1000) + ts_frac / 1_000_000
            } else {
                ts_sec.saturating_mul(1000) + ts_frac / 1_000
            };
            return Ok(Some((ts_ms, data)));
        }
    }
}

pub struct PcapWriter {
    w: BufWriter<File>,
}

impl PcapWriter {
    pub fn create(path: &Path) -> io::Result<Self> {
        let f = File::create(path)?;
        let mut w = BufWriter::new(f);
        let mut hdr = Vec::with_capacity(24);
        hdr.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]); // LE microsecond magic
        hdr.extend_from_slice(&2u16.to_le_bytes());
        hdr.extend_from_slice(&4u16.to_le_bytes());
        hdr.extend_from_slice(&0i32.to_le_bytes()); // thiszone
        hdr.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
        hdr.extend_from_slice(&(MAX_RECORD_BYTES as u32).to_le_bytes()); // snaplen
        hdr.extend_from_slice(&1u32.to_le_bytes()); // LINKTYPE_ETHERNET
        w.write_all(&hdr)?;
        Ok(Self { w })
    }

    pub fn write_packet(&mut self, ts_ms: u64, data: &[u8]) -> io::Result<()> {
        let data = &data[..data.len().min(MAX_RECORD_BYTES)];
        let ts_sec = (ts_ms / 1000) as u32;
        let ts_usec = ((ts_ms % 1000) * 1000) as u32;
        self.w.write_all(&ts_sec.to_le_bytes())?;
        self.w.write_all(&ts_usec.to_le_bytes())?;
        self.w.write_all(&(data.len() as u32).to_le_bytes())?;
        self.w.write_all(&(data.len() as u32).to_le_bytes())?;
        self.w.write_all(data)
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "phylax-pcap-test-{}-{}-{}.pcap",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn writer_reader_roundtrip() {
        let p = temp_path("rt");
        {
            let mut w = PcapWriter::create(&p).unwrap();
            w.write_packet(1_700_000_000_123, &[1, 2, 3, 4]).unwrap();
            w.write_packet(1_700_000_001_999, &[0xaa; 60]).unwrap();
            w.flush().unwrap();
        }
        let mut r = PcapReader::open(&p).unwrap();
        let (t1, d1) = r.next_packet().unwrap().unwrap();
        assert_eq!(t1, 1_700_000_000_123);
        assert_eq!(d1, vec![1, 2, 3, 4]);
        let (t2, d2) = r.next_packet().unwrap().unwrap();
        assert_eq!(t2, 1_700_000_001_999);
        assert_eq!(d2.len(), 60);
        assert!(r.next_packet().unwrap().is_none());
        assert!(r.next_packet().unwrap().is_none());
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn reads_big_endian_and_nanosecond_files() {
        // Big-endian microsecond pcap
        let mut be = Vec::new();
        be.extend_from_slice(&[0xa1, 0xb2, 0xc3, 0xd4]);
        be.extend_from_slice(&2u16.to_be_bytes());
        be.extend_from_slice(&4u16.to_be_bytes());
        be.extend_from_slice(&[0u8; 12]);
        be.extend_from_slice(&1u32.to_be_bytes());
        be.extend_from_slice(&100u32.to_be_bytes());
        be.extend_from_slice(&500_000u32.to_be_bytes());
        be.extend_from_slice(&3u32.to_be_bytes());
        be.extend_from_slice(&3u32.to_be_bytes());
        be.extend_from_slice(&[9, 8, 7]);

        let p1 = temp_path("be");
        std::fs::write(&p1, &be).unwrap();
        let mut r1 = PcapReader::open(&p1).unwrap();
        assert_eq!(r1.next_packet().unwrap(), Some((100_500, vec![9, 8, 7])));
        assert!(r1.next_packet().unwrap().is_none());
        let _ = std::fs::remove_file(p1);

        // Little-endian nanosecond pcap
        let mut le_ns = Vec::new();
        le_ns.extend_from_slice(&[0x4d, 0x3c, 0xb2, 0xa1]);
        le_ns.extend_from_slice(&2u16.to_le_bytes());
        le_ns.extend_from_slice(&4u16.to_le_bytes());
        le_ns.extend_from_slice(&[0u8; 12]);
        le_ns.extend_from_slice(&1u32.to_le_bytes());
        le_ns.extend_from_slice(&5u32.to_le_bytes());
        le_ns.extend_from_slice(&123_456_789u32.to_le_bytes());
        le_ns.extend_from_slice(&1u32.to_le_bytes());
        le_ns.extend_from_slice(&1u32.to_le_bytes());
        le_ns.push(42);
        let p2 = temp_path("lens");
        std::fs::write(&p2, &le_ns).unwrap();
        let mut r2 = PcapReader::open(&p2).unwrap();
        assert_eq!(r2.next_packet().unwrap(), Some((5_123, vec![42])));
        let _ = std::fs::remove_file(p2);
    }

    #[test]
    fn rejects_bad_files_without_panicking() {
        let base = {
            let p = temp_path("valid");
            {
                let mut w = PcapWriter::create(&p).unwrap();
                w.write_packet(10, &[0x11, 0x22]).unwrap();
            }
            std::fs::read(&p).unwrap()
        };
        // Every truncation: must return Err (or Ok(None) only at exact record boundary)
        for cut in 0..base.len() {
            let p = temp_path("trunc");
            std::fs::write(&p, &base[..cut]).unwrap();
            let r = PcapReader::open(&p);
            if cut < 24 {
                assert!(r.is_err(), "cut={} should fail header", cut);
            } else {
                let mut r = r.unwrap();
                let res = r.next_packet();
                if cut == 24 {
                    assert_eq!(res.unwrap(), None, "clean header-only EOF");
                } else {
                    assert!(res.is_err(), "cut={} should fail record", cut);
                }
            }
            let _ = std::fs::remove_file(p);
        }

        // Bad magic
        let mut bad = base.clone();
        bad[0] = 0x00;
        let p = temp_path("magic");
        std::fs::write(&p, &bad).unwrap();
        assert!(PcapReader::open(&p).is_err());
        let _ = std::fs::remove_file(&p);

        // Wrong linktype
        let mut bad2 = base.clone();
        bad2[20] = 101;
        let p2 = temp_path("link");
        std::fs::write(&p2, &bad2).unwrap();
        assert!(PcapReader::open(&p2).is_err());
        let _ = std::fs::remove_file(&p2);

        // Oversized incl_len
        let mut bad3 = base;
        bad3[32..36].copy_from_slice(&(10_000_000u32).to_le_bytes());
        let p3 = temp_path("incl");
        std::fs::write(&p3, &bad3).unwrap();
        let mut r3 = PcapReader::open(&p3).unwrap();
        assert!(r3.next_packet().is_err());
        let _ = std::fs::remove_file(&p3);
    }
}
