# ThreatBase Phylax

Host network detection and response (NDR) sensor with web application attack
detection, written in Rust with no C/C++ runtime dependencies.

Phylax captures traffic on a Linux host (or mirror port), reassembles TCP flows,
parses HTTP/1 requests, and runs layered detection — a ModSecurity/OWASP-CRS-subset
web attack engine, IOC matching, YARA payload scanning, and lightweight behavioral
anomaly detection — then emits structured JSONL events and can apply nftables source
blocks under enforced safety rails.

See [`design.md`](design.md) for the full system and design document.

## Status

| Area | State |
|---|---|
| Capture (AF_PACKET, multi-worker `PACKET_FANOUT_HASH`) | implemented |
| Flow table (bounded, idle eviction, JSONL flow records) | implemented |
| TCP reassembly + HTTP/1 parser + protocol validation | implemented (in-order; chunked/HTTP2 not yet) |
| Web attack engine (CRS-subset `.conf` loader + built-in starter pack) | implemented |
| IOC IP/CIDR matching | implemented |
| Event schema + JSONL + 60 s dedupe | implemented |
| nftables response blocking with safety rails | implemented |
| YARA payload scanning (`yara-x`, escalation-only) | implemented (feature `yara`) |
| Web scan detector + sampled flow anomaly | implemented (lightweight heuristic) |
| Admin `/health` `/ready` `/metrics` | implemented |
| Config (TOML), CLI, `--detect-profile`, `--learn`, `doctor`, SIGHUP rule reload | implemented |
| Aya XDP, HTTP/2, full CRS parity, inline reverse proxy, forensic pcap, rule-pack signing | not yet |

## Build

```bash
# Rust stable, Linux
cargo build --release

# without the optional yara-x dependency
cargo build --release --no-default-features
```

## Run

Capture requires `CAP_NET_RAW`; nftables blocking requires `CAP_NET_ADMIN`
(typically run as root or via the provided systemd unit).

```bash
sudo ./target/release/phylax
sudo ./target/release/phylax --config phylax.toml
sudo ./target/release/phylax --config phylax.toml eth0 /path/to/ioc.txt
```

Output is JSONL on stdout: flow records (`"type":"flow"`) and detection events
(`category`: `web_attack`, `protocol_abuse`, `ioc`, `payload`, `anomaly`,
`response`, `web_shadow`).

CLI:

| Command | Purpose |
|---|---|
| `phylax [--config FILE] [IFACE] [IOC_FILE]` | Run the sensor |
| `phylax --detect-profile` | Print the host profile selected from CPU count |
| `phylax --learn` | Detection-only mode: suppresses blocking, prints per-rule match counts |
| `phylax doctor` | Check interface, config, nft binary, IOC/YARA paths |
| `kill -HUP <pid>` | Hot-reload the rule pack |

Admin endpoints (localhost only, default `127.0.0.1:9090`):

- `GET /health` — liveness
- `GET /ready` — readiness (capture active)
- `GET /metrics` — Prometheus text metrics

## Configuration

Copy [`phylax.toml.example`](phylax.toml.example) to `phylax.toml` and edit. Unknown
keys are rejected; invalid values fail startup. Sections: `[capture]`, `[flow]`,
`[http]`, `[web.crs]`, `[response]`, `[anomaly]`, `[yara]`, `[admin]`, `[ioc]`.

## Rule packs

Set `web.crs.rule_pack` to a `.conf` file or a directory of `.conf` files. The loader
understands the CRS constructs Phylax uses:

- Directives: `SecRule`, `SecAction`, `SecMarker`; `chain`; `paranoia-level:N` /
  `tag:'paranoia-level/N'`
- Variables: `ARGS` (`ARGS_GET`/`ARGS_POST`), `REQUEST_URI`, `REQUEST_HEADERS`,
  `REQUEST_BODY`, `REQUEST_METHOD`, `REQUEST_LINE`, with `ARGS:name` selectors
- Operators: `@rx` (plain pattern), `@contains`, `@eq`, `@within`, `@beginsWith`,
  `@endsWith`, `@pm`, `@detectSQLi`, `@detectXSS`, `@unconditionalMatch`, negation `!`
- Transforms: `urlDecode`/`urlDecodeUni`, `htmlEntityDecode`, `lowercase`,
  `removeNulls`, `compressWhitespace`, `trim`
- Actions: `id`, `msg`, `severity`, `setvar:'tx.anomaly_score=+%{tx.<level>_anomaly_score}'`,
  `phase`, `tag`, `deny`/`block`/`pass`/`log`/`nolog` (other CRS actions ignored)

Unsupported rules or transforms are logged and skipped, never fatal. Without a rule
pack, a built-in starter pack covers SQLi, XSS, path traversal, command injection,
Log4Shell/JNDI, SSTI, and LDAP/XPath probes. `web.crs.shadow_pack` loads a second
pack whose hits are only counted/reported (`web_shadow`), for tuning before promotion.

## Response blocking

Qualifying detections (`web_attack`, `ioc` at Medium or higher) can block the source IP
for a TTL via nftables:

- Dedicated table `inet phylax`, sets `block_v4` / `block_v6` (timeout elements),
  input-hook drop rules created automatically on startup.
- Safety rails enforced in code: never block loopback/unspecified/link-local/
  multicast/broadcast or `response.never_block_cidrs`; cap active blocks; audit events
  for every block, refusal, expiry, and unblock.
- `response.dry_run = true` logs `nft` commands instead of executing them; `--learn`
  also disables blocking.

## Testing

```bash
cargo test                        # all unit tests
cargo test --no-default-features  # without yara-x
```

CI (`.github/workflows/ci.yml`) builds and tests both configurations on
`ubuntu-latest`.

## Deployment

A hardened systemd unit is provided at [`packaging/phylax.service`](packaging/phylax.service)
(`CAP_NET_RAW`, `CAP_NET_ADMIN`, strict filesystem protection, watchdog).

## License

See [LICENSE](LICENSE).
