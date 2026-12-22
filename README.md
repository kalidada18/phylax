# Phylax

Host network detection and response sensor with web application attack detection.
It captures traffic on a Linux host, reassembles TCP and HTTP/1 requests, runs layered detection, and emits JSONL flow records and events on stdout.

See [`design.md`](design.md) for the full design.

## Build

Rust 2021, Linux target. Dependencies: `libc`, `regex`, `serde`, `toml`, and optional `yara-x` (feature `yara`, enabled by default).

```bash
cargo build --release
cargo build --release --no-default-features   # without yara-x
```

## Run

Capture needs root or `CAP_NET_RAW`; nftables blocking needs `CAP_NET_ADMIN`.

```bash
sudo ./target/release/phylax --config phylax.toml eth0 /path/to/ioc.txt
```

CLI:

```text
phylax [--config FILE] [--learn] [IFACE] [IOC_FILE]
phylax --detect-profile
phylax doctor
```

- `--learn` runs detection-only (no blocking) and prints per-rule match counts.
- `phylax doctor` checks interface, config, nft binary, and IOC/YARA paths.
- `kill -HUP <pid>` reloads rules.

Output is JSONL on stdout: flow records and events (`web_attack`, `protocol_abuse`, `ioc`, `payload`, `anomaly`, `response`, `web_shadow`).

Detection runs a CRS-subset web rule engine (`.conf` loader plus built-in rules), IOC IP/CIDR matching, YARA scanning (escalation-only, `yara` feature), and lightweight anomaly/web-scan detection. Qualifying detections can block the source IP via nftables under safety rails.

Admin endpoints are served on `127.0.0.1:9090`: `/health`, `/ready`, `/metrics`.

## Config

Copy `phylax.toml.example` to `phylax.toml` and edit. Unknown keys are rejected.
A systemd unit is in `packaging/phylax.service`.

## Test

```bash
cargo test
cargo test --no-default-features
```

## Not implemented yet

XDP/Aya, HTTP/2, inline reverse proxy, forensic pcap, and rule signing.

## License

See [LICENSE](LICENSE).
