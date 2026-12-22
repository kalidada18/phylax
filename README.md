<p align="center">
  <img src="phylax.jpeg" alt="Phylax" width="240">
</p>

<p align="center">
  <strong>Host NDR sensor with web application attack detection, written in Rust.</strong><br>
  Captures traffic on a Linux host, understands HTTP, detects attacks, and can block the source.
</p>

---

Phylax watches traffic on a server or mirror port. It reassembles TCP flows, parses HTTP/1
requests, and runs several detection layers against them — from rule-based web attack
detection to IOC matching, payload scanning, and behavioral anomaly detection. Events and
flow records go out as JSONL on stdout; high-confidence detections can turn into timed
nftables blocks without taking the host offline.

Everything is in one binary, with no C/C++ runtime dependencies.

## How it works

```
 NIC ─► capture (AF_PACKET, fanout workers)
          └─► TCP reassembly ─► HTTP/1 parse + validation
                ├─► web rules (CRS-subset .conf packs)
                ├─► IOC lookup (IP / CIDR)
                ├─► YARA payload scan (on suspicion)
                └─► anomaly / web-scan detection
                      └─► JSONL events ─► nftables block + audit trail
```

Attacker-controlled state — flows, stream buffers, bodies, rule matches, blocks — is
bounded everywhere with an explicit overflow policy, so malicious traffic can't exhaust
the sensor. Every drop, refusal, and block is counted or audited.

## Detect

- **Web attacks** — CRS-style rules loaded from `.conf` files (SQLi, XSS, traversal,
  command injection, Log4Shell/JNDI, SSTI, LDAP/XPath), plus a built-in starter pack and
  a shadow pack for tuning before promotion.
- **Protocol abuse** — malformed request lines, duplicate `Content-Length`,
  `Transfer-Encoding` conflicts, obs-fold, missing Host, method allowlist, size limits.
- **Sigma rules** — YAML rules (webserver/proxy logsource) evaluated against HTTP
  requests: selections with `and`/`or`/`not`, `1 of`/`all of` quantifiers, field
  modifiers (`contains`, `startswith`, `endswith`, `re`, `all`), MITRE tags, and a
  per-rule match rate limit.
- **Protocol depth** — TLS ClientHello/ServerHello metadata (SNI, ALPN, JA3/JA3S), DNS
  query/response parsing with a tunneling heuristic, and cleartext HTTP/2 (h2c) requests
  decoded (HPACK) and fed through the same web engine.
- **Threat intel** — IP, CIDR, and domain (suffix) indicators with optional MITRE
  technique tags; matched on flow IPs, SNI, and DNS names.
- **Payloads** — YARA rules (`yara-x`), escalation-only by default.
- **Behavior** — per-source scanner/fuzzer detection and sampled flow-size anomalies with
  warm-up.

## Run

Capture needs root or `CAP_NET_RAW`; nftables blocking needs `CAP_NET_ADMIN`.

```bash
sudo phylax --config phylax.toml eth0 /path/to/ioc.txt
```

| Command | What it does |
|---|---|
| `phylax [--config FILE] [--learn] [IFACE] [IOC_FILE]` | Run the sensor |
| `phylax --detect-profile` | Pick a host profile from CPU count |
| `phylax doctor` | Check interface, nft, config, IOC and YARA paths |
| `kill -HUP <pid>` | Reload the rule pack |

Output is one JSON object per line on stdout: flow records (`"type":"flow"`), TLS/DNS
telemetry (`"type":"tls"`, `"type":"dns"`), and detection events
(`web_attack`, `sigma`, `protocol_abuse`, `ioc`, `payload`, `anomaly`, `response`, `web_shadow`).

`--learn` runs without blocking and prints per-rule match counts so you can tune rules on
real traffic first.

## Respond

Qualifying `web_attack` / `ioc` events can block the source IP in nftables (`inet phylax`
block sets) for a low or high TTL. The rails are enforced in code: reserved and protected
IPs are never blocked, active blocks are capped, and every block, refusal, expiry, and
unblock is an audit event. Set `response.dry_run = true` to see the commands without
executing them.

## Operate

- Config: TOML, unknown keys rejected. Start from `phylax.toml.example`.
- Admin on `127.0.0.1:9090`: `/health`, `/ready`, `/metrics` (Prometheus).
- systemd unit in `packaging/phylax.service`.
- Tests: `cargo test` (add `--no-default-features` to skip `yara-x`).

Full architecture, threat model, configuration surface, and roadmap: [`design.md`](design.md).

## Not yet

XDP/Aya kernel plane, HTTP/2, inline reverse proxy, forensic pcap, rule-pack signing.

## License

[LICENSE](LICENSE)
