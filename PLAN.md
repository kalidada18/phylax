# Phylax — Enterprise NDR Roadmap & Design Plan

Goal: evolve Phylax from a web-heavy sensor (HTTP/CRS, Sigma, IOC, YARA, initial
behavioral layer) into an **enterprise-grade Network Detection & Response (NDR)**
sensor that detects east-west movement, identity abuse, C2 and evasion — without
giving up Phylax's core guarantees.

## Non-negotiable invariants

Every phase obeys the rules Phylax already follows:

1. **Bounded state everywhere.** Every cache, set, queue and ring has an explicit
   cap and a deterministic overflow policy (evict-oldest or refuse-new), plus a
   Prometheus gauge for occupancy.
2. **No silent loss.** Drops (kernel socket drops, event-channel drops, capture
   overflow evictions, YARA skips) are counted in Prometheus and, for kernel drops,
   raised as a sensor-health alert. An NDR blind during a DDoS is worse than none.
3. **Config strictness.** New TOML sections live in `src/config.rs` with
   `#[serde(default, deny_unknown_fields)]`, validated in `Config::validate()`,
   documented in `phylax.toml.example`.
4. **Learn before enforce.** New behavioral detections never trigger nftables
   blocks unless `response.block_on_behavior = true` (or a dedicated opt-in flag).
   `--learn` prints per-rule match counts.
5. **Explainable alerts.** Alerts carry ATT&CK technique IDs, MITRE-mapped
   `tactic_for()` entries so they join kill-chain correlation, `flow_id` and
   Community ID, and the contributing evidence in `signature_name` or Sigma fields.
6. **Verification.** `cargo check --target x86_64-unknown-linux-gnu
   --no-default-features --all-targets` on dev machines; GitHub CI runs full
   `cargo build --release` + `cargo test --all-targets` both with and without YARA.

---

## Current baseline (already in repo)

- Capture: AF_PACKET `SOCK_RAW` sockets in a `PACKET_FANOUT_HASH` group, per-worker
  `FlowTable` and `ConnectionTracker` (bounded TCP reassembly). No `TPACKET_V3`,
  no `PACKET_STATISTICS` drop accounting yet.
- Decoding: `src/packet.rs` (1 VLAN tag, IPv4 without fragment reassembly, IPv6
  without extension-header walking), `src/http.rs` + `src/http2.rs` (h2c + HPACK),
  `src/tls.rs` (ClientHello/ServerHello: SNI, ALPN, JA3, JA3S; JA3 vulnerable to
  extension-order randomization), `src/dns.rs` (question section only — no answers,
  no TTLs, no compression-pointer RDATA).
- Detection: CRS 4.33 (`src/rules.rs`, `src/engine.rs`), Sigma + correlation
  (`src/sigma.rs`), IOC IP/CIDR/domain (`src/ioc.rs`), YARA (`src/yara.rs`),
  anomaly (`src/anomaly.rs`), behavior (`src/behavior.rs`).
- Correlation & response: `src/correlate.rs` (multi-signal, kill-chain, fan-out),
  Suricata-style thresholds, dedupe, `fast.log`, rotating JSONL, UDP syslog,
  nftables timed blocks (`src/response.rs`) — **which do nothing when Phylax runs
  passively on a mirror port**.
- Gaps called out in `README.md`: Aya XDP plane, HTTP/2 over TLS, inline mode,
  forensic pcap ring, rule-pack signing, STIX/MISP sync.

---

## Phase A — Evidence, replay and sensor self-defense

Foundation for everything else: deterministic replay of captures and packet
evidence attached to alerts. Lets us measure precision/recall on labeled pcaps in
CI and the user's VM instead of guessing from live traffic.

### A1. Pcap reader/writer (`src/pcap.rs`)

- `PcapReader` over `BufReader<File>`: classic pcap only (µs and ns magics, BE/LE),
  linktype must be Ethernet (`1`), record `incl_len` capped at 262,144 bytes,
  truncated record returns clean EOF or a descriptive error (never panics).
  API: `open(path)`, `next_packet() -> io::Result<Option<(u64 /*ts_ms*/, Vec<u8>)>>`.
- `PcapWriter`: writes classic LE pcap global header + frames (`create(path)`,
  `write_packet(ts_ms, &[u8])`, `flush()`). Used by forensic capture and tests.

### A2. Offline replay (`--replay FILE.pcap`)

- Extract the per-packet body of `run_worker` into
  `process_packet(shared, &mut FlowTable, &mut ConnectionTracker, frame: &[u8])`
  so live capture and replay run **identical** detection code.
- `phylax --config FILE --replay capture.pcap`:
  - Never opens AF_PACKET sockets, never binds admin interface unless enabled,
    and **forces response off** (same as `--learn` — replay must never touch nft).
  - Feeds every packet through `process_packet`, then drains all flows at EOF via
    `FlowTable::drain_all()` → `finish_flow` so exfiltration/anomaly flow-end
    signals fire.
  - Waits briefly for the router thread to drain its event queue, prints a replay
    summary (packets, flows, emitted events, deduped events) and exits `0`.
  - Invalid pcap → exit code 1 with a clear stderr message.

### A3. Forensic pcap ring (`src/forensics.rs`)

Captures evidence when an alert fires, bounded by RAM bytes and file count.

- Global pre-trigger ring: `VecDeque` of `(ts_ms, key_5tuple_bidi_hash, frame)`
  bounded by `ring_mb` (default 64 MiB); oldest dropped when over budget.
- `trigger(key, sig_id)` on alert:
  - Immediately writes packets matching that 5-tuple in either direction from the
    last `pre_seconds` (default 10s) into
    `<dir>/phylax-<ts_ms>-<safe_sig>-<src>.pcap`.
  - Registers an **active post-trigger capture** for `post_seconds` (default 10s)
    appended on each subsequent matching packet in `on_packet`, then closed.
  - Caps: at most `max_active` (default 64) concurrent captures and `max_files`
    (default 256) files in the directory; oldest `.pcap` files pruned on creation.
- Config `[forensics]`:
  `enabled` (default false), `dir` (default `/var/log/phylax/pcaps`),
  `ring_mb` (64), `pre_seconds` (10), `post_seconds` (10), `max_files` (256),
  `min_severity` (`"high"` — `medium`/`high`/`critical` accepted).
- Wired in router `route()` on emitted (non-deduped) events meeting severity;
  `ForensicRing::on_packet` called per packet inside `process_packet` so replay
  also produces forensic pcaps.

### A4. Kernel drop telemetry (`PACKET_STATISTICS`)

- `capture::read_socket_stats(fd)` calls `getsockopt(SOL_PACKET, PACKET_STATISTICS)`
  (`struct tpacket_stats { tp_packets: u32, tp_drops: u32 }`). Linux returns counts
  **since the previous read** (resets on read), so deltas are summed directly.
- Each worker polls once per sweep second; sums into a new Prometheus counter
  `phylax_kernel_drops_total` (distinct from channel `phylax_event_drops_total`).
- When drops in an interval exceed `0`, emit a rate-limited (1/min per worker)
  event: `category="sensor"`, `source_engine="sensor"`,
  `signature_id="sensor.kernel_drops"`, severity Medium. `sensor` category is not
  blockable and excluded from cross-engine correlation categories.

### Phase A exit criteria

- Unit tests: pcap roundtrip, BE/ns/truncated/bad-linktype handling, forensic ring
  byte cap, pre+post-trigger pcap contents and 5-tuple direction matching, file
  pruning, `PcapReader` reading forensic output.
- Integration test / CI smoke: replay a generated pcap containing a SQLi request →
  CRS alert emitted, exit 0, nft untouched.
- Metrics visible on `/metrics`.

---

## Phase B — Passive DNS, C2 context and stronger TLS fingerprints

Highest detection gain per line of code, no decryption required.

### B1. Full DNS message decoding (`src/dns.rs`)

Keep `parse_dns` (used by `AnomalyEngine::on_dns`) compatible. Add
`parse_dns_message(payload) -> Option<DnsMessage>`:
- Decompresses names with RFC 1035 pointers (0xC0) with a **jump budget** (max 32
  jumps + visited-offset set) so pointer loops never hang or loop forever.
- Skips all questions (`qdcount` capped at 32), decodes answers (`ancount` capped
  at 128), handles `CNAME` (type 5, rdata is a compressed name — decode relative
  to full packet), `A` (1 → IPv4) and `AAAA` (28 → IPv6, 16 bytes), skips unknown
  types via `rdlength`. Bounds-checks every read.

### B2. Passive DNS cache & DNS analytics (`src/pdns.rs`)

Bounded state, TTL-aware (clamped `min_ttl_s`..`max_ttl_s`), evict-oldest on cap.

- `ip_names: HashMap<IpAddr, NameSet>` — IP → set of domains (`max_entries` default
  100,000, `max_names_per_ip` default 32). Expired on lookup by `expires_at`.
- `client_stats: HashMap<IpAddr, WindowStats>` — per-client DNS response counters
  in `nxdomain_window_s` (default 300s): total responses and NXDOMAIN count
  (`max_clients` default 50,000).
- `domain_ips: HashMap<String, WindowIps>` — distinct A/AAAA IPs seen for a domain
  in `fast_flux_window_s` (default 300s) (`max_domains` default 50,000,
  `max_ips_per_domain` default 256).

Detections (all emitted through `BehaviorEngine`-style events + added entity
risk weight via the new `BehaviorEngine::add_risk(...)` helper so they also
contribute to `SIG_ENTITY_RISK` and incident scoring):

| Signature ID | Condition | Severity | MITRE | Default |
|---|---|---|---|---|
| `behavior.dns_nxdomain` | NXDOMAIN/total ≥ `nxdomain_ratio` (0.5) with total ≥ `nxdomain_min_queries` (50) in window; once per window per client | Medium | T1568 (Dynamic Resolution) | on |
| `behavior.dns_fast_flux` | domain resolves to ≥ `fast_flux_min_ips` (20) distinct IPs in window; once per window per domain | Medium | T1071 (Application Layer Protocol) | on |
| `behavior.dns_no_lookup` | new outbound TCP connection from a client to a public `dst` IP that has **no unexpired entry** in `ip_names` and wasn't in the client's own resolved set; once per (client, IP) | Medium | T1071 | **off by default** (`no_dns_lookup` opt-in — high precision on client/VLAN segments, noisy on servers with hardcoded IPs; run under `--learn` first) |

- Enrichment: flow-end JSON gains `"domains"` (comma-joined passive-DNS names for
  `dst`), and DNS JSON gains `"answers"` (A/AAAA IPs from response).
- Sigma DNS fields gain `answer_ips` / `dns.answers` so Sigma rules can match on
  resolved IPs.

### B3. JA4 client fingerprint (`src/tls.rs`)

JA3 hashes extensions in client order → browsers that randomize extension order
defeat JA3 baselining. Implement JA4 (TCP) alongside JA3:

- `ja4_a` = `t` + TLS version code from `supported_versions` max non-GREASE
  (`13`/`12`/`11`/`10`/`s3`) + `d` (SNI is DNS name) or `i` (absent/IP literal) +
  2-digit non-GREASE cipher count (≤99) + 2-digit non-GREASE extension count
  (≤99, excluding SNI `0x0000` and ALPN `0x0010`) + first/last char of first ALPN
  (`00` if no ALPN). Example shape: `t13d1516h2`.
- `ja4_b` = first 12 hex chars of SHA-256 over comma-joined **sorted** 4-hex-digit
  cipher suites (GREASE removed).
- `ja4_c` = first 12 hex chars of SHA-256 over sorted non-GREASE extension IDs
  (excluding SNI & ALPN, comma-joined) + `_` + signature algorithms (ext 13, in
  original order, GREASE removed, comma-joined 4-hex).
- Full `ja4 = a_b_c` (36 chars). Needs `sha2 = "0.10"` dependency and parsing
  extension `13` into `Extensions.sig_algs`.
- Exposed in TLS JSONL (`"ja4"`) and Sigma fields (`ja4`).
- Note in README: JA4 method by FoxIO (JA4+ license applies to JA4 suite names/
  trademarks; review FoxIO license terms before commercial redistribution).
- TLS certificate metadata (self-signed issuer==subject, cert SAN vs SNI) is
  deferred: TLS 1.3 encrypts certificates in flight, so cert analytics on a
  passive tap mostly cover legacy TLS 1.2 only. Real cert/HTTP2-over-TLS visibility
  comes from B4 / Phase D decryption.

### Phase B exit criteria

- Tests: pointer compression, pointer loops rejected, CNAME+A chains, multi-A
  responses; TTL expiry in cache; NXDOMAIN ratio/window/re-fire; fast-flux distinct
  IP threshold; `dns_no_lookup` private-IP exclusion and per-pair rate limit; JA4
  invariance under extension/cipher order and GREASE.

---

## Phase C — East-west protocols and identity correlation

What makes Phylax an NDR rather than a web IPS. All parsers extract **metadata
only** (bounded fields, no payload retention) and feed:
1. `SigmaEngine::inspect_fields` (so Sigma YAML rules apply immediately), and
2. a new `src/identity.rs` engine for account/host relationships.

### C1. Protocol metadata parsers (new `src/proto/` or flat modules)

| Module | Transport | Extracted metadata fields (Sigma + logs) |
|---|---|---|
| `src/smb.rs` | TCP 445 (and NetBIOS 139 session service) | SMB2 command (`smb_command`: negotiate, session_setup, tree_connect, create, read, write, ioctl, close), `smb_share` (`IPC$`, `ADMIN$`, C$), `smb_pipe` (`svcctl`, `samr`, `lsarpc`, `srvsvc` from named-pipe path), `smb_status` (NTSTATUS e.g. `STATUS_ACCESS_DENIED` 0xC0000022, `STATUS_LOGON_FAILURE` 0xC000006D), `smb_user` / `smb_session_id` when NTLM auth present |
| `src/kerberos.rs` | TCP/UDP 88 (AS-REQ/TGS-REQ/AP-REQ/TGS-REP/KRB-ERROR) | `kerberos_msg_type`, `kerberos_user` (cname principal), `kerberos_realm`, `kerberos_service` (sname, e.g. `krbtgt`, `HTTP/...`, `cifs/...`), `kerberos_error` (KDC_ERR_* codes: 6 principal unknown, 18 clients credentials incorrect / pre-auth failed → brute force/spray signal), `kerberos_etype` (downgrade to RC4-HMAC 23 when realm baseline is AES), `kerberos_ticket_lifetime` (golden-ticket anomaly: lifetime ≫ 10h policy) |
| `src/rdp.rs` | TCP 3389 (X.224 CR / MCS / TPKT) | `rdp_cookie` (`mstshash` / `Cookie:` username), `rdp_protocol_neg` requested/selected security layer (RDP, SSL, CredSSP/NLA, RDSTLS — flag forced legacy RDP security downgrade) |
| `src/ssh.rs` | TCP 22 handshake | `ssh_client_version`, `ssh_server_version` (software/version strings → banner anomalies, scanner version probes) |

Also port-independent dispatch: try protocol magic on any TCP port for SSH
(`SSH-` banner), RDP (`03 00 len ... 0e e0` TPKT X.224 CR), SMB2 (`\xfeSMB` header)
and Kerberos (ASN.1 application tags on 88), so services on non-standard ports are
still seen. All messages passed through bounded per-connection buffering (cap
message header parse at first packet / 64 KiB — metadata only, no reassembly
beyond header needed for v1).

### C2. Identity & lateral-movement engine (`src/identity.rs`)

Bounded state (`max_accounts` default 50,000, `max_account_peers` default 64,
window-bounded `HashMap`s with evict-oldest). Consumes normalized auth events:
`AuthEvent { src_ip, dst_ip, dst_port, protocol: &'static str ("smb"|"kerberos"|"rdp"), account: String, success: Option<bool>, service: Option<String>, ts }`.

| Signature ID | Detection | MITRE |
|---|---|---|
| `identity.spray` | one `src_ip` uses ≥ `spray_min_accounts` (default 8) distinct failed accounts within `window_s` (300s) | T1110.003 (Password Spraying) |
| `identity.bruteforce` | many failures (`bruteforce_min_failures`, default 12) against **one** account from one `src_ip` in window | T1110.001 / T1110.004 |
| `identity.account_hop` | one account authenticates successfully from ≥ `hop_min_sources` (default 5) distinct `src_ip`s in window | T1078 (Valid Accounts) |
| `identity.new_service_access` | account accesses a previously unseen service/share after baseline warmup (account has > `new_service_min_baseline` distinct services; once per window) | T1021 (Remote Services) |
| `kerberos.rc4_downgrade` | Kerberos request offers etype 23 (RC4-HMAC) **without AES** (`rc4_only`) — precision indicator that avoids flagging default Windows cipher lists (config `allow_rc4` default false → report-only medium signal, per-source window cooldown) | T1558.004 (Steal or Forge Kerberos Tickets) |
| `kerberos.ticket_lifetime` | requested ticket lifetime exceeds `max_ticket_lifetime_hours` (default 12h) | T1558.001 (Golden Ticket) |

- Each alert carries `username` (in `signature_name` and added to Sigma fields for
  correlation), `src_ip`, `dst_ip`, and ATT&CK tactic mapped in `tactic_for`
  (`lateral-movement` / `credential-access` — extend tactic mapping if adding a
  credential-access tactic string, or map to existing `lateral-movement` so the
  5-tactic kill-chain model stays intact; prefer mapping to `lateral-movement`
  and `initial-access` consistently with `TACTIC_*` constants).
- Default blocking: identity alerts are `category="behavior"` (or
  `protocol_abuse` only for hard protocol violations) and do not auto-block.

### Phase C exit criteria

- Tests with hand-built binary protocol fixtures (SMB2 header + negotiate/tree
  connect/session setup, Kerberos AS-REQ/TGS-REQ/KRB-ERROR ASN.1 minimal encodings,
  RDP X.224 CR with cookie, SSH banner split across TCP segments).
- Sigma rules in `rules/sigma/` matching new fields (e.g. SMB access to ADMIN$ +
  svcctl pipe, Kerberos RC4 downgrade, RDP NLA downgrade), tested in
  `src/pack_test.rs` so CI verifies rule-pack loading.

---

## Phase D — Evasion resistance, real prevention, and mature baselining

### D1. Network-layer normalization (`src/packet.rs` + new `src/decap.rs`)

- Ethernet: multiple VLAN tags (802.1Q / 802.1AD up to 4 deep) instead of one.
- IPv4: reassemble fragments into a bounded fragment cache (max `max_fragments`
  datagrams, per-datagram byte cap, short TTL, LRU/oldest eviction) **before**
  `parse_l4`; enforce consistent overlap policy (first-seen wins for overlap
  policy; conflicting overlap also flagged as `protocol_abuse` evasion signal).
- IPv6: walk Hop-by-Hop, Destination Options, Routing, Fragment headers (bounded
  hop count, e.g. max 8 headers) to find TCP/UDP.
- Tunnel decapsulation (single inner layer, recursion budget 2): GRE
  (proto 47), VXLAN (UDP 4789, VNI ignored), Geneve (UDP 6081), ERSPAN (GRE
  proto 0x88BE/0x22EB). Inner Ethernet/IP frame re-enters `parse_frame` (which is
  why making `parse_frame` recursion-aware and bounded matters).

### D2. Web evasion classes

- **IP obfuscation normalization** (`src/rules.rs` pre-target normalization or
  transform): convert decimal (`2852036454`), octal (`0251.0376.0254.0376`), hex
  (`0xa9fea9fe` / `0xa9.0xfe.0xa9.0xfe`), mixed-base and IPv6-mapped
  (`::ffff:a9fe:a9fe`) literals into dotted-quad so `@ipMatch` / SSRF rules match
  them. Applied to ARGS / REQUEST_URI / REQUEST_BODY targets alongside existing
  transforms (or exposed as `@normalizeIp` — prefer a built-in normalization pass
  on SSRF variables + new transform `normalizeIp` so `!`/`@ipMatch` work).
- **HTTP request smuggling / desync** (`src/http.rs` + `stream.rs`):
  - Both `Transfer-Encoding: chunked` and `Content-Length` present (CL.TE / TE.CL
    classic signal — note: legitimate proxy chains sometimes forward TE+CL, so
    check normalization and emit `protocol_abuse`, Medium/High, not auto-block by
    default).
  - Multiple conflicting `Content-Length` values with different integers
    (duplicate identical values per RFC 7230 can be tolerated/normalized, differing
    values always flagged High).
  - Obfuscated `Transfer-Encoding` (e.g. `Transfer-Encoding : chunked`, vertical
    tab/form-feed before value, `Transfer-Encoding: xchunked`) with CL present.

### D3. Real prevention on mirror ports and at kernel speed

- **TCP RST injection (`reject`) backend** (`src/response.rs`):
  - New `response.reject_enabled` (default false) + `RejectBackend` that crafts a
    raw TCP RST (correct seq from tracked flow, or both-side RSTs using last seen
    seq/ack from `FlowTable`) and sends via raw AF_PACKET socket on the capture
    interface.
  - Safety rails reused from nft blocking (protected CIDRs, never reserved/loopback/
    multicast, max blocks cap, dry_run audit log) **plus** RST-specific rails:
    max RSTs per source per minute (default 30), max RSTs per flow (default 4),
    global token bucket (default 100/s) so spoofed-source alerts can't turn Phylax
    into a reflection amplifier. Never block/RST on low-severity or behavioral
    detections.
- **Inline / router offload beyond host nftables**: document that host nftables
  only protects traffic terminating on the sensor host; XDP (`Aya` eBPF map of
  IOC/blocked CIDRs → `XDP_DROP`) is the line-rate kernel-plane follow-up once
  eBPF toolchain packaging is chosen.

### D4. Behavioral baselining maturity (`src/behavior.rs`, new `src/baseline.rs`)

- **Time-bucketed robust baselines** per entity/flow-feature: ring of 168 hourly
  buckets (hour-of-week) with median & MAD (median absolute deviation) instead of
  global mean/std Welford alone; outlier when `value > median + k*1.4826*MAD`.
- **Peer-group rarity**: group hosts by (subnet /24 or /64 prefix, client vs server
  role) so comparing a server against workstations doesn't cause false rarity.
- **Online unsupervised outlier scorer** (`src/online_ml.rs`): pure-Rust
  **half-space trees / Isolation Forest** (e.g. 64 trees × subsample 256, bounded
  fixed memory, O(log ψ) update per flow) over flow feature vector
  `[log(bytes), log(duration_ms), log(pkts), byte_ratio, dst_port_rarity, is_new_dst,
  hour_sin, hour_cos]`, producing `[0,1]` anomaly score; emits only when score
  exceeds high threshold for sustained window AND fuses into entity risk
  (never sole reason for auto-block).
- **Suppressions** (`[suppressions]` array or file): bounded list of rules
  `{ signature_id (or prefix), src_cidr?, dst_cidr?, port? }` evaluated in router
  `route()` **before** correlator and risk accounting; matching events are counted
  in `phylax_events_suppressed_total` and dropped (or logged at Info with
  `suppressed: true`). SOC teams need this to operate noise-prone behavioral rules.

### D5. Offline TLS visibility via on-host key capture (larger, separate design)

- On-host deployment mode: eBPF uprobes on `libssl.so` `SSL_read`/`SSL_write` (and
  `SSL_set_fd`/SSL pointer mapping to 5-tuple) via Aya → feeds cleartext directly
  into `process_stream` for TLS streams where keys were captured. This is the
  clean path to HTTP/2-over-TLS and TLS 1.3 payload/cert visibility on the server
  Phylax protects. Deferred until Phase A–C land; keep behind a cargo feature so
  non-eBPF builds stay dependency-light.

### D6. Threat intel & rule-pack lifecycle

- STIX 2.1 / TAXII 2.1 collection poller + MISP REST feed poller writing to a
  bounded IOC store with **indicator TTL, confidence and source tracking**
  (expired IOCs removed automatically — stale IOCs are a leading enterprise FP
  source). Manual `ioc.txt` entries never expire.
- SigmaHQ subset importer: map `logsource.category: proxy|web|dns|firewall` onto
  Phylax's HTTP/DNS/TLS Sigma fields so standard Sigma rules load cleanly.
- Rule-pack signing & checksum verification at load time + SIGHUP reload.

> **Phase D status:** D1–D4 and D6 are implemented on `main`; **D5 (eBPF `libssl` uprobes)
> remains deferred** (keep behind a cargo feature when designed). Implementation notes:
> D1 reassembly/overlap and tunnel decap live in `src/decap.rs` with `FrameDecoder` shared
> by live capture and `--replay` (`[network]` config); `normalizeIp` only converts bare
> decimals in URL authority or whole-string context to avoid false positives. D3 TCP RSTs
> are sent via a raw `IPPROTO_RAW` socket with tracked per-flow sequence numbers rather than
> AF_PACKET, behind `response.reject_*` rails. D4 MAD baselines (`src/baseline.rs`), pure-Rust
> half-space forest (`src/online_ml.rs`) and pre-router suppressions (`src/suppress.rs`,
> `[[suppressions]]`) emit non-blocking `behavior` events only. D6 STIX/TAXII/MISP polling
> (`src/threatfeed.rs`) merges cached feeds with never-expiring manual IOCs, Sigma imports
> `dns`/`firewall`/`network` categories, and `[integrity]` performs SHA-256 `sha256sum`
> manifest + pack coverage verification (cryptographic signing and XDP offload remain open).

---

## Build & release sequence

| Order | Commit(s) | Contents |
|---|---|---|
| 1 | `Add NDR roadmap and design plan` | `PLAN.md` |
| 2 | Phase A | `src/pcap.rs`, `--replay`, `src/forensics.rs`, `PACKET_STATISTICS` drops + `phylax_kernel_drops_total`, config, tests |
| 3 | Phase B (part 1) | Full DNS answers parser, `src/pdns.rs` (passive DNS, NXDOMAIN, fast-flux, opt-in no-DNS lookup), JA4 fingerprint, config, Sigma fields, `tactic_for` mapping, tests |
| 4+ | Phase C, then D1–D4, D6 | Protocol parsers & identity engine, decap/fragments & smuggling, RST reject + baselining/suppressions |

## Risks & mitigations

- **False positives from new behavioral signals** (no-DNS lookup, rarity, ML):
  default conservative thresholds, opt-in flags where context-dependent, learn
  mode validation, suppression list support, and never auto-block on them.
- **Parser bugs on attacker-controlled input**: every binary parser is bounds-
  checked with slice `.get()` / reader cursor helpers (no unchecked indexing on
  untrusted offsets), pointer-loop budgets on DNS, size caps on lengths, unit
  tests over truncations of every valid fixture (`for cut in 0..len` must not
  panic) and fuzz-like random byte mutations in tests.
- **Performance / lock contention**: shared engines currently sit behind Mutexes
  (`behavior`, `sigma`, `anomaly`). Keep new state in bounded structures with short
  critical sections (do parsing outside locks, lock only to insert/query and emit
  events after unlocking — the pattern `main.rs` already uses for behavior/TLS).
  If lock contention appears in profiling, shard state by flow hash per worker.
- **Replay vs live parity**: replay must call the exact same `process_packet`
  function as live capture — never a separate simplified code path that drifts.
