<p align="center">
  <img src="phylax.jpeg" alt="Phylax" width="260">
</p>

<p align="center">
  <strong>Host NDR sensor with web application attack detection, written in Rust.</strong><br>
  Captures traffic on a Linux host, understands HTTP, TLS, DNS and HTTP/2, correlates signals from
  four detection engines, and can block the source — in one binary, with no C/C++ runtime.
</p>

---

Phylax sits on a public-facing server or a mirror port. It reassembles TCP flows, decodes
HTTP bodies, parses protocol metadata, and runs layered detection against everything it sees.
Alerts are structured JSONL and Suricata-style fast.log lines; qualifying detections can become
timed nftables blocks under enforced safety rails.

Attacker-controlled state — flows, streams, bodies, parser scratch, rule state, blocks — is
bounded everywhere with an explicit overflow policy. Malicious traffic cannot grow the sensor
out of memory, and every drop, suppression, refusal and block is counted or audited.

## Pipeline

```
              NIC
               │
        AF_PACKET capture  ──►  fanout workers (PACKET_FANOUT_HASH)
               │
        TCP reassembly  ──►  HTTP/1 · TLS handshake · HTTP/2 (h2c)
               │                    │
               │                    ├─► web engine      CRS-subset .conf packs + transforms
               │                    ├─► Sigma           YAML rules + correlation windows
               │                    ├─► IOC             IP/CIDR/domain feeds + Suricata ip rules
               │                    ├─► YARA            payload signatures (request + response)
               │                    └─► anomaly         scanner/fuzzer, DNS tunnel, flow EWMA
               │
               ▼
        bounded event channel ──► event router
                                   ├─► correlator (multi-engine incident scoring)
                                   ├─► thresholds (Suricata-style per-signature limits)
                                   ├─► dedupe + fast.log + eve-style JSONL + syslog
                                   └─► response ──► nftables block (safety rails + audit)
```

## What it detects

| Layer | Coverage |
|---|---|
| **Web engine** | SQLi, XSS, traversal/LFI/RFI, command injection, Shellshock, Log4Shell/JNDI, SSTI, OGNL/Spring, deserialization, XXE, SSRF, CRLF injection, JWT `alg=none`, webshell uploads, scanner UAs, CVE endpoint probes, outbound leaks (SQL errors, private keys, AWS keys, passwd files). CRS-subset `.conf` loader: chains, TX vars, transforms (`urlDecode`, `jsDecode`, `cssDecode`, `base64Decode`, `normalizePath`, …), PCRE fallback, paranoia levels, `SecRuleUpdateTargetById`, shadow packs. |
| **Content pipeline** | Bounded gzip/deflate/brotli decompression (ratio + size caps), chunked transfer decoding, JSON/XML/multipart/form/cookie field extraction, HTTP response parsing + request↔response pairing, outbound CRS phases. |
| **Protocols** | TLS ClientHello/ServerHello metadata (SNI, ALPN, JA3/JA3S), DNS query/response parsing, cleartext HTTP/2 (HPACK) decoded into regular HTTP requests. |
| **Sigma** | YAML rules with selections, modifiers (`contains`, `startswith`, `endswith`, `re`, `all`), boolean conditions and quantifiers; **correlation rules** (`event_count` / `value_count`, group-by, sliding timespan); MITRE tags; per-rule rate limits; live reload. |
| **Threat intel** | IP, CIDR, domain suffix and wildcard indicators with MITRE technique tags; **Suricata `drop ip … msg:"…"` rule feeds**; large EDL support (150k+ entries, multi-feed config); matched on flow IPs, TLS SNI and DNS names. |
| **Payloads** | YARA via `yara-x` (webshell, Log4Shell, SQLi, XXE, reverse shell, deserialization, executable uploads); escalation-only / flow-end / all-HTTP modes; request and response bodies. |
| **Behavior** | Per-source scanner/fuzzer detection (rate, distinct URIs, entropy, 404/403 ratio), DNS tunneling heuristic, sampled flow-size anomalies with warm-up. |

## Correlation & incident scoring

Lines that fire independently are not the whole story:

- **Incident scoring** — when two or more engines (CRS, Sigma, IOC, YARA, anomaly, protocol)
  hit the same source within 60 seconds, Phylax emits one `incident.multi_signal` event with
  the engines and score.
- **Sigma correlation windows** — e.g. *5 scanner requests from one source per minute* or
  *3 SQLi attempts per minute*, bounded by `sigma.max_state_entries`.
- **Suricata-style thresholds** — per-signature `limit` / `seconds` tracking `by_src`,
  `by_dst`, or `global`, overriding the default dedupe window.
- Every event carries `flow_id` and **Community ID** so alerts join across HTTP, TLS, DNS and flow records.

## Output

```json
{"ts":1797966469725,"event_id":11,"severity":"high","category":"incident",
 "source_engine":"correlator","src":"192.168.168.1","dst":"192.168.168.132",
 "flow_id":1818248937269274664,"community_id":"1:I9cnkZvHfBE05lwpU3HEa12TLUc=",
 "signature_id":"incident.multi_signal","signature_name":"Correlated incident: engines crs-lite+sigma (score 97)",
 "event_type":"alert","alert":{"action":"alert","gid":1,"signature_id":"incident.multi_signal",
 "signature":"…","category":"Misc Activity","severity":1,"mitre_technique":null}}
```

- **stdout** — JSONL flow records (`"type":"flow"`), TLS/DNS telemetry, and detection events.
- **fast.log** — Suricata format: `[**] [1:942100:1] SQL injection … [Classification: …] [Priority: 1] {TCP} src -> dst`.
- **event log** — rotating, gzipped JSONL file (`output.event_log`, `rotate_mb`, `keep`).
- **syslog** — RFC 5424 alerts over UDP (`output.syslog`).

## Run

Capture needs root or `CAP_NET_RAW`; nftables blocking needs `CAP_NET_ADMIN`.

```bash
sudo phylax --config phylax.toml eth0
```

| Command | What it does |
|---|---|
| `phylax [--config FILE] [--learn] [IFACE] [IOC_FILE]` | Run the sensor |
| `phylax --detect-profile` | Pick a host profile from CPU count |
| `phylax doctor` | Check interface, nft, config, rule packs and IOC feeds |
| `kill -HUP <pid>` | Hot-reload CRS rules, Sigma rules, YARA rules and IOC feeds |

`--learn` disables blocking and prints per-rule match counts so rules can be tuned on real
traffic before enforcement.

## Rules & intelligence

```
rules/
  crs/phylax-web.conf      # web attack + outbound rules (CRS-subset syntax)
  sigma/*.yml              # Sigma rules + correlation rules
  yara/web.yar             # YARA payload signatures
  ioc.txt                  # starter indicators (IP / CIDR / domain + technique)
  phylax.rules             # Suricata ip rule feed
  phylax-ips.txt           # plain IP list
```

Point `[web.crs] rule_pack`, `[sigma] rules_dir`, `[yara] rules_dir` and `[ioc] path` /
`paths` at your packs. Missing `rule_pack` falls back to the built-in starter rules. Invalid
rules are logged and skipped, never fatal; `phylax doctor` reports what loaded.

## Respond

Qualifying `web_attack` / `ioc` / `sigma` events can block the source IP in nftables
(`inet phylax` block sets) for a low or high TTL. Safety rails are enforced in code:

- reserved, loopback, multicast, link-local and configured protected CIDRs are never blocked;
- active blocks are capped and every refusal is an audit event;
- every block, expiry and unblock is logged as an event with reason;
- `response.dry_run = true` prints the nftables commands instead of running them.

## Operate

- **Config**: TOML, unknown keys rejected. Start from [`phylax.toml.example`](phylax.toml.example).
- **Admin** on `127.0.0.1:9090`: `/health` (with version), `/ready`, `/metrics` (Prometheus).
- **systemd**: hardened unit in [`packaging/phylax.service`](packaging/phylax.service).
- **Tests**: `cargo test` (add `--no-default-features` to skip `yara-x`).

See [`design.md`](design.md) for the full architecture, threat model, resource bounds and roadmap.

## Not yet

Aya XDP kernel plane, HTTP/2 over TLS, inline reverse-proxy mode, forensic pcap ring,
rule-pack signing, STIX/MISP feed sync.

## License

[LICENSE](LICENSE)
