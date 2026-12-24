<p align="center">
  <img src="phylax.jpeg" alt="Phylax" width="260">
</p>

<p align="center">
  <strong>Real-time threat detection for public-facing services.</strong><br>
  Watches network traffic as it happens — web attacks, protocol abuse, malicious payloads,
  threat intel and suspicious behavior — correlates the signals, and blocks the source.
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
        Decap/fragments ──► GRE · ERSPAN · VXLAN · Geneve, IPv4/IPv6 reassembly
        TCP reassembly  ──►  HTTP/1 · TLS handshake · HTTP/2 (h2c)
               │                    │
               │                    ├─► web engine      OWASP CRS 4.x packs + transforms
               │                    ├─► Sigma           YAML rules + correlation windows
               │                    ├─► IOC             IP/CIDR/domain feeds + expiring STIX/MISP feeds
               │                    ├─► YARA            payload signatures (request + response)
               │                    ├─► anomaly         scanner/fuzzer, DNS tunnel, flow EWMA
               │                    └─► behavior        entity profiles, MAD baselines, online ML, beaconing
               │
               ▼
        bounded event channel ──► event router
                                   ├─► suppressions ([[suppressions]] analyst rule filters)
                                   ├─► correlator (multi-engine, kill-chain, fan-out incidents)
                                   ├─► thresholds (Suricata-style per-signature limits)
                                   ├─► dedupe + fast.log + eve-style JSONL + syslog
                                   └─► response ──► nftables block / TCP RST reject (safety rails + audit)
```

## What it detects

| Layer | Coverage |
|---|---|
| **Web engine** | SQLi, XSS, traversal/LFI/RFI, command injection, Shellshock, Log4Shell/JNDI, SSTI, OGNL/Spring, deserialization, XXE, SSRF, CRLF injection, JWT `alg=none`, webshell uploads, scanner UAs, CVE endpoint probes, outbound leaks (SQL errors, private keys, AWS keys, passwd files). SSRF internal/obfuscated IP literals (hex, decimal, short-form, IPv4-mapped IPv6) via `normalizeIp` + rule `750051`. Full **OWASP Core Rule Set 4.33.0-dev** (vendored in `rules/crs/`) plus Phylax's own pack in `rules/phylax/`: chains, TX vars, `capture` → `TX:0..9`, `MATCHED_VAR(S)` narrowing, `TX:/regex/` selectors, transforms (`urlDecode`, `jsDecode`, `cssDecode`, `base64Decode`, `normalizePath`, `normalizeIp`, …), PCRE fallback, paranoia levels 1–4, `SecRuleUpdateTargetById`, shadow packs. |
| **Content pipeline** | Bounded gzip/deflate/brotli decompression (ratio + size caps), chunked transfer decoding, JSON/XML/multipart/form/cookie field extraction, HTTP response parsing + request↔response pairing, outbound CRS phases. |
| **Capture, decap & anti-evasion** | Bounded IPv4/IPv6 fragment reassembly (first-seen wins) with **fragment-overlap conflict alerts** (`evasion.fragment_overlap`, category `protocol_abuse`), stacked 802.1Q VLAN tags (up to 4), IPv6 extension header walking (up to 8), and bounded decapsulation of **GRE/ERSPAN, VXLAN and Geneve** (`network.tunnel_budget`). HTTP request smuggling framing checks flag whitespace before a `Content-Length`/`Transfer-Encoding` colon (`920271`), control characters after SP/tab in framing values (`920272`) and obfuscated chunked tokens (`920273`). Both live capture and `--replay` share the exact same decoder. |
| **Protocols** | TLS ClientHello/ServerHello metadata (SNI, ALPN, JA3/JA3S, JA4 client fingerprint), full DNS response parsing (compressed names, CNAME/A/AAAA answers, TTLs) with answer fields in Sigma (`answer_ips`), cleartext HTTP/2 (HPACK) decoded into regular HTTP requests, plus metadata-only **SMB2/3** (`smb_command`, `smb_share`, `smb_pipe`, `smb_status`, `smb_user` from NTLMv2 Type 3), **Kerberos** TCP/UDP 88 (`kerberos_msg_type`, `kerberos_user`, `kerberos_realm`, `kerberos_service`, `kerberos_error`, `kerberos_etype`, ticket lifetime), **RDP** (`rdp_cookie` from `mstshash`, `rdp_protocol_neg`, `rdp_legacy_only`, `rdp_legacy_selected`) and **SSH** banners (`ssh_client_version`, `ssh_server_version`). Port-independent magic matching catches SSH, RDP, SMB and TCP Kerberos on non-standard ports. |
| **East-west & identity** | Bounded `[identity]` correlation across SMB and Kerberos auth events: **password spraying** (`identity.spray`, T1110.003), **brute force** (`identity.bruteforce`, T1110.001), **account hopping** (`identity.account_hop`, T1078, successful auth from ≥5 sources), **new service access** (`identity.new_service_access`, T1021, after baseline warmup), **Kerberos RC4 downgrade** (`kerberos.rc4_downgrade`, T1558.004, RC4 offered without AES — precision rule so default Windows cipher lists do not false-positive; silence with `identity.allow_rc4 = true`) and **long ticket lifetime** (`kerberos.ticket_lifetime`, T1558.001, golden-ticket indicator). Emitted as non-blocking `behavior` events and fed into entity risk scores. Bundled Sigma rules match `ADMIN$` share connects, `svcctl`/`atsvc` pipes, RC4-only Kerberos, legacy RDP security and scanner SSH banners. |
| **Sigma** | YAML rules with `web`/`proxy` plus `dns`, `firewall` and `network` logsource categories (canonical Sigma field names like `dns.query.name`, `source_ip`, `dst_port` mapped onto Phylax's HTTP/DNS/flow fields), selections, modifiers (`contains`, `startswith`, `endswith`, `re`, `all`), boolean conditions and quantifiers; **correlation rules** (`event_count` / `value_count`, group-by, sliding timespan); MITRE tags; per-rule rate limits; live reload. |
| **Threat intel** | IP, CIDR, domain suffix and wildcard indicators with MITRE technique tags; **Suricata `drop ip … msg:"…"` rule feeds**; large EDL support (150k+ entries, multi-feed config); matched on flow IPs, TLS SNI and DNS names. **External feed poller** (`[threat_feeds]`): polls STIX 2.1 bundles, TAXII 2.1 object URLs, MISP attribute JSON and plain lists on an interval, tracks confidence/source/TTL per indicator, deduplicates, auto-expires stale IOCs (manual `[ioc]` files never expire and are never overwritten by feed entries), and keeps the last good feed cache on fetch errors. |
| **Payloads** | YARA via `yara-x` (webshell, Log4Shell, SQLi, XXE, reverse shell, deserialization, executable uploads); escalation-only / flow-end / all-HTTP modes; request and response bodies. |
| **Anomaly** | Per-source scanner/fuzzer detection (rate, distinct URIs, entropy, 404/403 ratio), DNS tunneling heuristic, sampled flow-size anomalies with warm-up. |
| **Behavioral NDR** | Per-host entity profiles built from traffic Phylax already sees: **beaconing** (low-jitter periodic connections), **first-seen destination/service** (rarity), **recon fan-out** (many destinations in a window), **exfiltration** (egress z-score vs. the host's own baseline), **DGA** (entropy/digit/consonant heuristics on DNS labels), **JA3 rarity and JA3 fan-out**, **passive DNS analytics** (`[pdns]`: high NXDOMAIN ratio `behavior.dns_nxdomain` and public-only fast-flux `behavior.dns_fast_flux` enabled by default, plus opt-in no-prior-DNS lookup `behavior.dns_no_lookup` — all feeding the risk score and mapped to ATT&CK Command and Control `T1071`/`T1568`), and a decayed **per-host risk score** that raises an elevated-risk event when it crosses the threshold. **Hour-of-week robust baselines** (`[behavior]`, 168 buckets, median + MAD, `robust_baseline_min_samples`/`robust_baseline_k`) flag `behavior.baseline_spike` volume spikes without global mean/std drift; **online half-space forest ML** (`online_ml`, `behavior.ml_outlier`, pure Rust, fixed memory) scores flow feature vectors and alerts only on sustained high-score anomalies; opt-in **peer-group rarity** (`peer_rarity_enabled`, /24 or /64 peer buckets) flags `behavior.peer_outlier`. All ML/baseline detections emit non-blocking `behavior` events and fuse into entity risk.


## Correlation & incident scoring

Lines that fire independently are not the whole story:

- **Incident scoring** — when two or more engines (CRS, Sigma, IOC, YARA, anomaly, behavior,
  protocol) hit the same source within 60 seconds, Phylax emits one `incident.multi_signal` event
  with the engines and score.
- **Kill-chain incidents** — detections are mapped to ATT&CK tactics (initial access, discovery,
  command and control, lateral movement, exfiltration). When one source spans
  `correlation.min_tactics` distinct tactics in a window, Phylax emits `incident.kill_chain`:
  the "scan → beacon → exfiltrate" story in one alert instead of three unrelated lines.
- **Fan-out incidents** — on the destination axis, Phylax counts distinct sources hitting one
  host. When `correlation.min_distinct_sources` sources hit the same destination in a window,
  it emits `incident.fanout_attack` (a distributed scan or a botnet converging on one target).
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
| `phylax [--config FILE] --replay CAPTURE.pcap` | Replay a classic pcap (Ethernet linktype 1, µs or ns timestamps) through the live detection pipeline and exit with a `replay_summary` JSON line. Never blocks (`nftables` response forced off) and needs no root. |
| `phylax --detect-profile` | Pick a host profile from CPU count |
| `phylax doctor` | Check interface, nft, config, rule packs and IOC feeds |
| `kill -HUP <pid>` | Hot-reload CRS rules, Sigma rules, YARA rules and IOC feeds |

`--learn` disables blocking and prints per-rule match counts so rules can be tuned on real
traffic before enforcement.

## Rules & intelligence

```
rules/
  crs/                       # vendored OWASP Core Rule Set 4.33.0-dev (Apache-2.0)
  phylax/phylax-web.conf     # Phylax's own web rules (shadow pack by default)
  sigma/*.yml                # Sigma rules + correlation rules
  yara/web.yar               # YARA payload signatures
  ioc.txt                    # starter indicators (IP / CIDR / domain + technique)
  phylax.rules               # Suricata ip rule feed
  phylax-ips.txt             # plain IP list
```

Point `[web.crs] rule_pack` at the CRS directory, `[web.crs] shadow_pack` at
`rules/phylax`, `[sigma] rules_dir`, `[yara] rules_dir` and `[ioc] path` / `paths` at your
packs. Missing `rule_pack` falls back to the built-in starter rules. Invalid
rules are logged and skipped, never fatal; `phylax doctor` reports what loaded.

### CRS loader

The loader implements the ModSecurity v3 subset the CRS needs: `SecRule` / `SecAction` /
`SecMarker`, chained rules, `tx.*` variables and `setvar` (including `+%{tx.x}`), the
`capture` action (`TX:0..TX:9`), `MATCHED_VAR(S)` / `MATCHED_VAR_NAME(S)` chain narrowing,
`TX:/^prefix_/` name selectors, `%{matched_var}`-style macro expansion, `SecRuleUpdateTargetById`,
the CRS anomaly-scoring model (per-PL scores aggregated by rule 949/959 and compared against
`tx.inbound_anomaly_score_threshold`), and paranoia-level 1–4 gating via `tag:'paranoia-level/N'`.

Known gaps — rules that use them are skipped with a warning at load time:

| Not supported | Effect |
|---|---|
| `UNIQUE_ID`, `REMOTE_ADDR`, `REMOTE_HOST`, `REMOTE_PORT`, `MULTIPART_PART_HEADERS` | Rules keyed on connection identity or multipart part headers are skipped. |
| `skipAfter` / `SecMarker` jumps | Accepted and ignored. PL gating is done at load time instead, so `skipAfter` is not needed; the only CRS use (`END-SAMPLING`) is inert because `tx.sampling_rnd100` never exists. |
| `initcol`, `ctl:forceRequestBodyVariable`, `ctl:auditLogParts` | Accepted and ignored; request-body variables are always populated. |
| `setenv`, `xmlns:*`, `multipart` collections | Accepted and ignored. |

Fidelity notes — behaviour that differs from ModSecurity but stays safe:

| Area | Behaviour |
|---|---|
| `@within` policy lists | The CRS compares pipe-delimited lists that live in `tx.*` (allowed methods, content types, HTTP versions). The list is expanded at match time, so `GET` matches `\|GET\|` but not `GETX`. |
| `@validateByteRange` / `@validateUtf8Encoding` / `@validateUrlEncoding` | Inverted like ModSecurity's: they match when validation *fails*. The CRS writes them without `!` (e.g. 920270 `@validateByteRange 1-255` catches null bytes), so returning "valid" would flag every request. |
| `REQUEST_FILENAME` / `REQUEST_BASENAME` | ModSecurity semantics: the filename is the URI path (`/dir/index.php`), the basename the last segment with extension (`index.php`). Restricted-path and restricted-extension rules rely on this. |
| Empty header values | A header with an empty value produces no variable, so the "empty header" rules (920290, 920310, 920311, 920330) stay silent instead of firing. |
| Non-`tx` macros | `%{request_headers.host}` and friends cannot be resolved, so rule 943100 (session fixation) stays silent. `%{tx.*}`, `%{MATCHED_VAR*}` and the anomaly-score constants resolve. |
| Outbound phase | Phases 3/4 run against the request plus the response and reuse the phase-1 transaction state (thresholds, paranoia levels) through a seeded pass, so `tx.outbound_anomaly_score_threshold` is set. |


## Respond

Qualifying `web_attack` / `ioc` / `sigma` events can block the source IP in nftables
(`inet phylax` block sets) for a low or high TTL. Safety rails are enforced in code:

- reserved, loopback, multicast, link-local and configured protected CIDRs are never blocked;
- active blocks are capped and every refusal is an audit event;
- every block, expiry and unblock is logged as an event with reason;
- `response.dry_run = true` prints the nftables commands instead of running them.

Behavioral detections (beaconing, exfiltration, fan-out) are reported but **not** blocked
unless `response.block_on_behavior = true` — they need a warmed-up baseline before they are
trustworthy enough to enforce on.

### TCP RST reject

When `response.reject_enabled = true` (and not in `--learn` or `--replay`), qualifying
**High/Critical** `web_attack` / `ioc` / `sigma` events also trigger TCP RST+ACK packets
in both directions using recent sequence numbers tracked per flow (sent from a raw
`IPPROTO_RAW` socket). Reject-specific rails apply in addition to the never-block CIDR
guards: `reject_per_source_per_min` (default 30), `reject_per_flow_max` (default 4 per 60s),
and a global `reject_global_per_sec` token bucket (default 100/s). Every reject emits a
`response.reject` audit event (`category = "response"`, never auto-blocked) and increments
`phylax_rejects_total`.

## Operate

- **Config**: TOML, unknown keys rejected. Start from [`phylax.toml.example`](phylax.toml.example).
- **Admin** on `127.0.0.1:9090`: `/health` (with version), `/ready`, `/metrics` (Prometheus).
- **Forensic pcaps** (`[forensics]`, disabled by default): every worker keeps a bounded byte ring
  (`ring_mb` total across workers is approximate — each worker holds up to `ring_mb` bytes)
  of raw frames. When an alert at or above `min_severity` (`low`/`medium`/`high`/`critical`) is
  emitted for a tracked flow, a pcap with `pre_seconds` before and `post_seconds` after the
  trigger is written to `dir`, capped to `max_files` with oldest-first pruning. Trigger
  signatures and IPs appear in the filename (`phylax-<ts>-<sig>-<src>.pcap`).
- **Suppressions** (`[[suppressions]]`): analyst rules with `signature_id` (exact, `prefix*`,
  or `Any` when a CIDR/port is set), optional `src_cidr`, `dst_cidr`, `port`, and `log`.
  Evaluated in the router before correlation, risk accounting and response actions; matching
  events increment `phylax_events_suppressed_total` and are dropped, or emitted tagged
  `[suppressed]` when `log = true`.
- **Threat feed poller** (`[threat_feeds]`): `kind = "stix"` (STIX 2.1 bundles and TAXII 2.1
  `objects` envelopes), `"misp"` (MISP `Attribute` arrays; respects `to_ids`/`expired`) or
  `"plain"` (IP/CIDR/domain lines). Plain HTTP is fetched directly over TCP; HTTPS uses the
  system `curl` binary with the auth header passed as an argument (never logged). Indicators
  below `min_confidence` or past `valid_until`/`default_ttl_s` are skipped or expire.
- **Rule-pack integrity** (`[integrity]`): when `enabled = true`, verifies a sha256sum-format
  `manifest_path` covering every active `.conf` file in `[web.crs] rule_pack` (and listed Sigma
  files if listed in the manifest) before startup load and on SIGHUP. Any hash mismatch or
  uncovered `.conf` file falls back to built-in CRS rules, skips Sigma/YARA loads, and on SIGHUP
  keeps all previously loaded rules. Cryptographic rule-pack signing is still future work.
- **Passive DNS cache** (`[pdns]`): caches `ip -> [domain]` with clamped TTLs (`min_ttl_s`..`max_ttl_s`)
  and bounded tables (`max_entries`, `max_clients`, `max_domains`). `no_dns_lookup` is opt-in
  because hosts with hardcoded IPs trigger false positives.
- **systemd**: hardened unit in [`packaging/phylax.service`](packaging/phylax.service).
- **Tests**: `cargo test` (add `--no-default-features` to skip `yara-x`).

Prometheus metrics include `phylax_crs_hits_total`, `phylax_sigma_hits_total`,
`phylax_ioc_hits_total`, `phylax_yara_hits_total`, `phylax_anomaly_hits_total`,
`phylax_behavior_hits_total`, `phylax_incidents_total`, `phylax_blocks_total`,
`phylax_blocks_refused_total`, `phylax_behavior_entities`, `phylax_behavior_pairs`,
`phylax_ioc_entries`, `phylax_active_blocks`, `phylax_stored_flows`, `phylax_event_drops_total`
and `phylax_kernel_drops_total` (AF_PACKET `PACKET_STATISTICS` socket drops, also alerted once
per minute as `sensor.kernel_drops`), plus `phylax_events_suppressed_total` and `phylax_rejects_total`.

## Not yet

Aya XDP kernel plane (`XDP_DROP` offload of IOC/blocked CIDRs), eBPF `libssl` TLS uprobes
(HTTP/2 over TLS 1.3 / encrypted payload visibility), inline reverse-proxy mode, and
cryptographic rule-pack signing (SHA-256 manifest verification is available via `[integrity]`).

## License

Phylax is licensed under the terms in [LICENSE](LICENSE).

The vendored OWASP Core Rule Set in `rules/crs/` is **not** covered by that license: it is
Copyright the OWASP Foundation and licensed under **Apache-2.0** (see
[`rules/crs/LICENSE`](rules/crs/LICENSE)). Keep that file and the attribution in
`rules/crs/000-crs-setup.conf` (`SecComponentSignature "OWASP_CRS/4.33.0-dev"`) when you
redistribute the pack.

JA4 fingerprinting follows the FoxIO JA4 methodology (JA4 is open source under the FoxIO
License 1.1 for non-commercial/research or permitted vendor use; Phylax computes the JA4
string locally from TLS ClientHello fields and does not bundle FoxIO reference databases).
