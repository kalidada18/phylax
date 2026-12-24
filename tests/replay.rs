use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "phylax-itest-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

fn eth_ipv4_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut p = Vec::with_capacity(54 + payload.len());
    // Ethernet II
    p.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
    p.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    p.extend_from_slice(&0x0800u16.to_be_bytes());
    // IPv4 (no options; Phylax does not require checksums for mirror traffic)
    let total_len = (20 + 20 + payload.len()) as u16;
    p.push(0x45);
    p.push(0);
    p.extend_from_slice(&total_len.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
    p.push(64);
    p.push(6);
    p.extend_from_slice(&[0, 0]); // checksum
    p.extend_from_slice(&src_ip);
    p.extend_from_slice(&dst_ip);
    // TCP
    p.extend_from_slice(&sport.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&ack.to_be_bytes());
    p.push(0x50); // data offset 5
    p.push(flags);
    p.extend_from_slice(&65535u16.to_be_bytes());
    p.extend_from_slice(&[0, 0]); // checksum
    p.extend_from_slice(&[0, 0]); // urg
    p.extend_from_slice(payload);
    p
}

fn write_pcap(path: &Path, frames: &[Vec<u8>]) {
    let mut b = Vec::new();
    b.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
    b.extend_from_slice(&2u16.to_le_bytes());
    b.extend_from_slice(&4u16.to_le_bytes());
    b.extend_from_slice(&0i32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&262144u32.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    for (i, f) in frames.iter().enumerate() {
        let ts_ms = 1_700_000_000_000u64 + i as u64 * 10;
        b.extend_from_slice(&((ts_ms / 1000) as u32).to_le_bytes());
        b.extend_from_slice(&(((ts_ms % 1000) * 1000) as u32).to_le_bytes());
        b.extend_from_slice(&(f.len() as u32).to_le_bytes());
        b.extend_from_slice(&(f.len() as u32).to_le_bytes());
        b.extend_from_slice(f);
    }
    fs::write(path, b).unwrap();
}

#[test]
fn replay_detects_sqli_and_never_blocks() {
    let dir = temp_dir("sqli");
    let pcap = dir.join("attack.pcap");
    let cfg_path = dir.join("phylax.toml");

    let cli = [192, 0, 2, 50];
    let srv = [198, 51, 100, 20];
    let sport = 40000;
    let dport = 80;
    let http = b"GET /?id=1'%20OR%201=1-- HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n";
    let frames = vec![
        eth_ipv4_tcp(cli, srv, sport, dport, 1000, 0, 0x02, &[]),
        eth_ipv4_tcp(srv, cli, dport, sport, 5000, 1001, 0x12, &[]),
        eth_ipv4_tcp(cli, srv, sport, dport, 1001, 5001, 0x10, &[]),
        eth_ipv4_tcp(cli, srv, sport, dport, 1001, 5001, 0x18, http),
    ];
    write_pcap(&pcap, &frames);

    fs::write(
        &cfg_path,
        r#"[capture]
workers = 1

[admin]
enabled = false

[sigma]
enabled = false

[yara]
enabled = false

[response]
enabled = true

[output]
alert_log = ""
event_log = ""

[web.crs]
inbound_threshold = 1
"#,
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_phylax"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .arg("--config")
        .arg(&cfg_path)
        .arg("--replay")
        .arg(&pcap)
        .output()
        .expect("spawn phylax");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "exit {:?}\nstdout:\n{}\nstderr:\n{}", out.status, stdout, stderr);
    assert!(stdout.contains("\"replay_summary\""), "missing summary:\n{}\nstderr:\n{}", stdout, stderr);
    assert!(
        stdout.contains("web_attack") || stdout.contains("942100"),
        "expected SQLi alert in replay output:\n{}\nstderr:\n{}",
        stdout,
        stderr
    );

    // Invalid pcap path must exit non-zero cleanly
    let out_bad = Command::new(env!("CARGO_BIN_EXE_phylax"))
        .arg("--config")
        .arg(&cfg_path)
        .arg("--replay")
        .arg(dir.join("missing.pcap"))
        .output()
        .expect("spawn phylax");
    assert!(!out_bad.status.success());

    let _ = fs::remove_dir_all(dir);
}
