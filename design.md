# Phylax — System and Design Document

**Product:** ThreatBase Phylax
**Technical identifier:** `phylax`
**Class:** Host network detection and response (NDR) sensor with web application attack detection
**Language:** Rust (stable, 2021 edition), Aya eBPF for the kernel plane
**Status:** Design baseline
**Revision note:** The earlier 1 GB RAM hard cap is removed. Memory is now a **configurable, auto-scaled resource envelope**, and the sensor can scale across cores and hosts. The *bounds* that remain are attack-resilience controls (bounded attacker-driven state), not a hardware budget.

---

## 1. Purpose and Scope

### 1.1 Purpose

Phylax runs on a public-facing server (or on a mirror port feeding that host) and detects network and web application attacks in real time. It combines a kernel prevention plane for volumetric abuse with a userspace detection plane for signature, threat-intel, and behavioral detection, including full HTTP L7 inspection for web attacks.

### 1.2 Goals

| Goal | Design response |
|---|---|
| Broad attack coverage | Layered detection: XDP volumetric, Sigma signatures, IOC matching, YARA payload scanning, web attack engines, anomaly scoring |
| Web attack detection | Pure-Rust ModSecurity-compatible engine (OWASP CRS), Sigma webserver rules, lightweight input detectors, HTTP protocol validation |
| No C/C++ runtime dependency | All detection in Rust; no libmodsecurity, no FFI to C libraries |
| Memory-safe under attack | Bounded attacker-driven state; never OOM from malicious traffic |
| Operable | Single binary, declarative config, structured OCSF/JSON output, health/metrics endpoints |
| Deployable inline or passive | Passive tap by default; reverse-proxy inline mode optional |
| Scales with host | Single-core minimum; multi-worker and ring fanout when cores are available |
| Incremental | Each phase ships a measurable, working sensor |

### 1.3 Non-Goals

- TLS decryption (metadata only: SNI, JA3/JA4, certificate fields) unless deployed as a TLS-terminating proxy.
- Full packet capture retention (bounded forensic ring only, on alert).
- Distributed correlation across hosts (single-host sensor; fleet coordination is a separate product, ThreatBase Fleet).
- Endpoint/host integrity (EDR) and application logic abuse with valid credentials.
- Replacing perimeter DDoS scrubbing or a dedicated WAF appliance.

### 1.4 Success Criteria

| Metric | Target |
|---|---|
| Steady-state RSS | Configurable; default profile ≤ 400 MB, scale profile proportional to workers |
| Peak RSS under attack | Bounded by configured memcaps; never OOM |
| Packet loss (normal traffic) | < 0.1% |
| Signature detection latency | < 1 s, packet to event |
| Web attack detection latency | < 1 s, request completion to event |
| Anomaly detection latency | < 60 s (sampled path) |
| Event loss (normal load) | 0 |
| CPU utilization | Configurable cap; default 2 workers |

---

## 2. Threat Model

### 2.1 Assets

- The protected public service (web, API, SSH, DNS).
- The sensor's event store, rule packs, and control plane.
- Host availability (CPU, RAM, network).

### 2.2 Attack Classes In Scope

| Class | Examples | Primary detection layer |
|---|---|---|
| Volumetric / L3–L4 | SYN flood, UDP flood, ICMP flood, amplification | Kernel XDP |
| Protocol abuse | Malformed packets, fragmentation attacks, port scans | XDP + L4 parser |
| Known-payload exploits | CVE payloads in HTTP/DNS/SMB, shellcode | Sigma + YARA |
| Threat-intel indicators | Known-bad IPs, domains, SNI, JA3/JA4 | IOC engine |
| **Web injection** | SQLi, command injection, SSTI, LDAP/XPath, JNDI | CRS engine + Sigma + input detectors |
| **Web XSS** | Reflected, stored, DOM payloads in parameters/body | CRS engine + Sigma |
| **Web path/file** | Traversal, LFI/RFI, webshell upload | CRS engine + YARA |
| **Web protocol abuse** | Request smuggling, malformed requests, oversized headers, method abuse | HTTP parser validation + CRS |
| **Known web CVE exploit** | Public-facing app CVEs (Grafana, Tomcat, FortiWeb, etc.) | Sigma webserver rules + YARA |
| **Web scanning / fuzzing** | sqlmap, nikto, directory brute force | Anomaly + Sigma + flow metadata |
| C2 / beaconing | Periodic callbacks, DNS tunneling | Anomaly + Sigma |
| Data exfiltration | Slow exfil, DNS exfil | Anomaly |
| TLS abuse | Malicious fingerprints, self-signed certs | IOC + metadata rules |

### 2.3 Out of Scope

Application-logic abuse with valid credentials; supply-chain and host-integrity attacks; physical and insider threats; encrypted payload content (absent TLS termination).

### 2.4 Attacker Capabilities Assumed

Arbitrary packet control; many concurrent connections (flow-table exhaustion); large payloads split across segments (reassembly exhaustion); spoofed source IPs; HTTP request flooding and slowloris; fuzzing and tooling-driven exploitation.

---

## 3. Architecture

### 3.1 Planes

```
┌──────────────────────────────────────────────────────────────────────┐
│                          CONTROL PLANE                               │
│  Config · Rule packs · IOC feed sync · Health · Metrics             │
│  Alert routing · Response orchestration · Version reporting         │
└──────────────────────────────────────────────────────────────────────┘
              ▲ events / metrics                    │ config / blocks
              │                                     ▼
┌──────────────────────────────────────────────────────────────────────┐
│                       DETECTION PLANE (userspace)                    │
│                                                                      │
│  Capture ──► Flow/L7 parse ──► Detection engines ──► Event router    │
│  (netring)   (flowscope)      ├─ Web (CRS)           ──► Sinks       │
│                               ├─ Sigma                               │
│                               ├─ IOC                                 │
│                               ├─ YARA                                │
│                               └─ Anomaly                             │
└──────────────────────────────────────────────────────────────────────┘
              ▲ passed packets
┌──────────────────────────────────────────────────────────────────────┐
│                    PREVENTION PLANE (kernel XDP/eBPF)                │
│  Stateless drop · Rate limiting · Dynamic block list · Counters      │
└──────────────────────────────────────────────────────────────────────┘
              ▲ wire
           [ NIC ]
```

### 3.2 Design Rationale

- **Split plane.** The kernel makes fast, stateless decisions before packets reach userspace. Userspace makes stateful, content-aware decisions. This frees worker cores for deep inspection.
- **Bounded state as attack resilience.** Removing the 1 GB budget does not remove bounds. Every attacker-influenced buffer (reassembly, flow table, parser scratch, web body inspection) still has an explicit cap and overflow policy, because unbounded state is how an attacker causes OOM. The caps are now generous and auto-scaled rather than tight.
- **Pipeline over monolith.** Each stage is isolated with a bounded channel between stages, so a slow engine cannot back-pressure into capture.
- **Fail-open for inspection, fail-safe for prevention.** If detection stalls, capture drops and alerts. If the XDP loader stalls, the kernel keeps its last-known block list.
- **Worker model.** One capture ring, N parser/detector workers, one router. Single core = one worker; multi-core = N workers with per-worker flow shards.

### 3.3 Component Inventory

| ID | Component | Responsibility | Plane | Default bound |
|---|---|---|---|---|
| C1 | XDP program | Stateless drop, rate limit, block list, counters | Kernel | eBPF maps, configurable |
| C2 | eBPF loader | Load/update maps, push blocks | Userspace | small |
| C3 | Capture engine | Zero-copy packet I/O, fanout | Userspace | ring size, configurable |
| C4 | Flow engine | Flow tracking, TCP reassembly, sharding | Userspace | memcap, configurable |
| C5 | L7 parser | HTTP/1, HTTP/2, TLS, DNS, QUIC, SMB | Userspace | within C4 cap |
| C6 | **Web attack engine** | CRS rules, HTTP validation, input detectors | Userspace | rule + body caps |
| C7 | Sigma engine | Rule evaluation on L7 events | Userspace | rule + state caps |
| C8 | IOC engine | IP/domain/SNI/JA3 matching | Userspace | feed size cap |
| C9 | YARA engine | Payload signature scanning | Userspace | rule + scan caps |
| C10 | Anomaly engine | Online behavioral scoring | Userspace | state cap |
| C11 | Event router | Normalize, dedupe, enrich, route | Userspace | queue caps |
| C12 | Sink layer | File/SIEM/metrics/pcap export | Userspace | per-sink queues |
| C13 | Control plane | Config, health, metrics, reload | Userspace | small |
| C14 | Response orchestrator | Escalate to XDP blocks, capture | Userspace | small |

---

## 4. Data Flow

### 4.1 Hot Path (every packet)

```
NIC
 └─► XDP: parse headers
       ├─► block-list hit        → DROP, counter++
       ├─► rate limit exceeded   → DROP, counter++
       └─► pass → kernel stack + AF_PACKET/AF_XDP tap
                     └─► C3 Capture (ring)
                           └─► fanout to worker
                                 └─► C4 Flow engine (sharded)
                                       └─► C5 L7 parser
                                             ├─► HTTP request/response
                                             │     └─► C6 Web engine
                                             ├─► TLS / DNS / QUIC / SMB events
                                             │     ├─► C7 Sigma
                                             │     ├─► C8 IOC
                                             │     └─► C9 YARA (on escalation or flow end)
                                             └─► flow records
                                                   └─► C10 Anomaly (sampled)
                                                         └─► C11 Event router
                                                               └─► C12 Sinks
```

### 4.2 Web Attack Path (detail)

```
C5 HTTP parser
  ├─► header validation (size, count, method, version, smuggling checks)
  ├─► request line + headers → CRS phase 1
  ├─► request body (bounded) → CRS phase 2
  ├─► response headers → CRS phase 3
  ├─► response body (bounded) → CRS phase 4
  └─► per-request verdict ──► C11 router
```

CRS phases run only for HTTP flows. Non-HTTP protocols bypass C6 entirely.

### 4.3 Response Path

```
C11 Event router ──► C14 Response orchestrator
                       ├─► severity/confidence policy
                       ├─► C2 eBPF loader → update block map (TTL)
                       └─► C12 Sinks (alert + forensic pcap trigger)
```

### 4.4 Backpressure Rules

| Link | Queue | Overflow policy |
|---|---|---|
| C3 → workers | Ring (per-worker shard) | Drop packet, `ring_drops++` |
| C4 → C5 | Inline per flow | Reassembly memcap → `DropFlow` |
| C5 → C6/C7/C8 | Bounded channel | Drop oldest, `event_drops++` |
| C5 → C9 | Bounded channel | Drop, `yara_skips++` |
| C4 → C10 | Bounded channel | Drop, `anomaly_skips++` |
| C11 → C12 | Per-sink bounded queue | Drop oldest, `sink_drops++` |

**Rule:** every drop is counted and exported. No silent loss.

---

## 5. Component Design

### 5.1 C1 — XDP Prevention Plane

**Responsibilities:** drop blocklisted sources (IP and CIDR), rate-limit SYN/UDP per source, maintain per-source counters, pass all other traffic.

**Design decisions**
- XDP native (driver mode) where supported; generic XDP fallback documented as a performance warning.
- Maps: `blocklist_v4`/`blocklist_v6` (LRU hash, configurable max, value = TTL), `ratelimit` (token bucket per source, LRU), `counters` (per-CPU array), `config` (array).
- Overflow: when a map is full, new blocks are refused and an alert is raised; existing blocks persist.
- Loader runs privileged at startup, then privileges are dropped.

**Bounds:** eBPF map memory configurable; loader small.

### 5.2 C3 — Capture Engine

**Responsibilities:** zero-copy packet I/O, ring fanout across workers, container namespace support.

**Design decisions**
- `netring` with a configurable ring profile. Presets: `LowMemory` (16 MiB), `Balanced` (64 MiB), `HighThroughput` (256 MiB default, up to 1 GiB). The profile is chosen by the host profile, not hard-coded.
- Zero-allocation hot path; verified by an allocation counter in tests.
- Fanout: single worker on one core; `N` workers with per-worker ring shards when cores are available.
- Privileges: open capture as root at startup, then drop to the dedicated `phylax` UID/GID before entering the main loop.
- CPU affinity: worker threads pinned according to config.

**Bounds:** ring = blocks × block size (configurable).

### 5.3 C4 — Flow Engine

**Responsibilities:** flow state keyed by five-tuple, bounded TCP reassembly, idle eviction, flow sharding.

**Design decisions**
- `flowscope` for TCP reassembly and flow records; `netring` flow tracking where it meets requirements (decided by prototype benchmark).
- Per-flow caps: in-order 1 MiB, out-of-order 256 KiB (configurable, defaults kept).
- **Cross-flow memcap:** configurable; default **512 MiB** on a Balanced profile, **2 GiB** on a HighThroughput profile. Policy **`DropFlow`**.
- **Critical:** the default `Ignore` policy is reporting-only and does not bound memory. A bounding policy must always be set explicitly.
- Flow table: max concurrent flows (default 100,000; configurable). Overflow: evict oldest idle flow, `flow_evictions++`.
- Timeouts: TCP established 300 s, TCP half-open 30 s, UDP 30 s, ICMP 10 s (configurable).
- Sharding: flow table partitioned by hash across workers; each worker owns its shard, no cross-worker locking on the hot path.
- Eviction: O(1) clock/LRU; never scan the full table on the hot path.

**Bounds:** reassembly memcap + flow table overhead (configurable).

### 5.4 C5 — L7 Parser

**Responsibilities:** parse HTTP/1, HTTP/2, TLS (ClientHello, SNI, JA3/JA4), DNS, QUIC, SMB; emit typed L7 events.

**Design decisions**
- `flowscope` protocol parsers.
- Parsing limits (all configurable): max header count, max header size, max URI length, max body inspection size (default 128 KiB per direction), max HTTP/2 stream count per connection.
- Exceeding limits emits an event with `truncated=true` and does not grow buffers.
- Unknown protocols: flow metadata only, no payload buffering.
- Malformed input is an event, not a crash; parsers are fuzz-tested.
- HTTP parser performs protocol validation for C6: duplicate `Content-Length`, `Transfer-Encoding` conflicts, obs-fold, invalid versions, method allowlist.

**Bounds:** within C4 reassembly cap; parser scratch buffers pooled and reused.

### 5.5 C6 — Web Attack Engine

This is the component that makes Phylax a web-attack sensor, not just an NDR tool.

**Responsibilities**
- Evaluate HTTP requests and responses against OWASP CRS rules and Phylax web detectors.
- Detect injection, XSS, path/file attacks, protocol abuse, and known web CVE exploitation.
- Emit per-request verdicts with rule IDs, matched field, and severity.

**Design decisions**

- **Engine:** pure-Rust ModSecurity-compatible rule engine — no libmodsecurity, no C FFI. The rule model covers the CRS constructs that matter: `SecRule`, `SecAction`, `SecMarker`, chained rules, `TX`/`ARGS`/`REQUEST_HEADERS`/`RESPONSE_BODY` collections, transformations (`t:urlDecode`, `t:htmlEntityDecode`, `t:lowercase`, `t:removeNulls`, `t:compressWhitespace`, etc.), operators (`rx`, `@pm`, `@detectSQLi`, `@detectXSS`, `@contains`, `@eq`, `@within`, `@ipMatch`, `@geoLookup`, etc.), `SecRuleEngine`, `SecRuleUpdateTargetById`, and anomaly-score mode (`setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'`).
- **Rule set:** OWASP CRS (latest) as the primary pack; delivered as a versioned rule pack managed by the control plane, not baked into the binary. Optional vendor packs: a Phylax "web-core" pack for common app frameworks, and a CVE pack for public-facing app exploits.
- **Phases:** CRS phase 1 (request headers/URI), phase 2 (request body), phase 3 (response headers), phase 4 (response body). Phase 5 (logging) feeds C11.
- **Paranoia level:** configurable (1–4). Default 1 for production, 2 for high-security deployments. Paranoia level is the primary false-positive dial.
- **Anomaly scoring:** CRS default thresholds (inbound 5, outbound 4). Configurable. Scoring mode is the default; blocking mode is only used in inline reverse-proxy deployment.
- **Body inspection:** bounded per direction. Default 128 KiB; configurable up to 1 MiB. Bodies beyond the cap are inspected up to the cap and marked `body_truncated`.
- **Compression:** gzip/deflate/brotli decompression is bounded by a decompression ratio cap and an output size cap to prevent zip-bomb amplification.
- **Multipart:** multipart parsing with part-count, part-size, and filename length caps.
- **Performance:** CRS evaluation is the heaviest engine. Rule indexing by target collection and a per-rule pre-filter (literal/substring bloom) reduce evaluation cost. Rules are compiled once at load and shared across workers (immutable, `Arc`-shared).
- **Rate limiting:** per-rule match rate limit to prevent alert storms (default 100/min/rule, then summarize).
- **Reload:** rule pack hot reload with atomic swap; invalid rules are logged and skipped, never fatal.

**Bounds:** rule pack memory (compiled CRS is tens of MB, configurable) + body inspection buffer (per-request, bounded) + decompression cap.

### 5.6 C7 — Sigma Engine

**Responsibilities:** evaluate Sigma rules against typed L7 events (DNS, TLS, HTTP, flow), including Sigma webserver rules that complement CRS.

**Design decisions**
- `rsigma-runtime` (or `sigma-rust`); both evaluated at prototype time.
- Rule set: SigmaHQ corpus, filtered to log sources the sensor actually emits. Webserver rules are enabled when C6 is enabled.
- Candidate index enabled (default) — prunes rules before expensive matching.
- Bloom pre-filter off by default; benchmark before enabling. If enabled, size is configurable.
- Correlation state `max_state_entries` configurable (default 20,000; raise after measuring).
- Hot reload with atomic swap; invalid rules logged and skipped.
- Per-rule match rate limit (default 100/min).

**Bounds:** configurable rule + correlation state memory.

### 5.7 C8 — IOC Engine

**Responsibilities:** match flow IPs, DNS names, TLS SNI, JA3/JA4, and HTTP Host against threat-intel sets; tag with feed source and MITRE ATT&CK technique.

**Design decisions**
- Data structures: IP sets as sorted arrays or radix trie; domain sets as suffix trie with subdomain-aware matching; hash sets for JA3/JA4.
- Feed formats: STIX 2.1, MISP, plain CSV/JSON; a normalizer converts to internal format.
- Update cadence: periodic sync (default hourly), atomic swap, previous version retained for rollback.
- Size cap configurable (default 2,000,000 entries); oldest-feed-first eviction.
- False-positive control: allowlist evaluated before IOC match; per-feed confidence weighting.

**Bounds:** configurable feed size.

### 5.9 C9 — YARA Engine

**Responsibilities:** scan reassembled payloads for known exploit patterns and webshell content.

**Design decisions**
- `yara-x` (Rust-native).
- Rule sets: exploit-payload pack, webshell pack, malware-pack (small, plain-string rules preferred; heavy regex discouraged and flagged by a linter at rule load).
- **Trigger policy (configurable):** `escalation_only` (default — scan when C6/C7/C8 raises suspicion), `flow_end_subset` (scan HTTP/DNS/SMB at flow end), `all_http` (scan every HTTP body; CPU-expensive).
- Scan scope: HTTP request/response bodies up to configured cap, DNS payloads, SMB payloads.
- Per-scan wall-clock timeout (default 50 ms); timeout increments `yara_timeout`.
- Rule loading validates against a complexity budget and rejects rules above it unless explicitly allowed.

**Bounds:** binary + rules (configurable), scan buffer (bounded per scan).

### 5.10 C10 — Anomaly Engine

**Responsibilities:** score flow behavior against learned baselines; flag novel attacks and web scanning/fuzzing bursts.

**Design decisions**
- `kitsune-rs` (pure Rust, no C deps), with the option of a pluggable feature extractor for a custom model.
- Input: flow feature vectors (byte/packet counts, durations, inter-arrival stats, protocol flags) plus web-specific features (request rate per source, URI entropy, parameter count, status-code distribution, 404 ratio — for scanning/fuzzing detection).
- Sampling: configurable (`sample_every_n_flows`, default 10) or time-sampled; never inline on the hot path by default.
- State caps: configurable (`max_entries` default 50,000 with `evict_on_full`).
- Thresholding: adaptive threshold plus floor/ceiling; alert on score > threshold for K consecutive windows (default 3).
- Warm-up: configurable (default 24 h or N flows); warm-up state exposed in health metrics.
- Web scanning detector: a dedicated lightweight sub-detector that flags high request rate with high 404/403 ratio or high URI entropy per source, independent of the ML model.

**Bounds:** configurable state cap.

### 5.11 C11 — Event Router

**Responsibilities:** normalize engine outputs into one schema, deduplicate, enrich, route by severity.

**Design decisions**
- Schema: internal struct serialized as **OCSF** (recommended) or ECS JSON, selected by config.
- Required fields: timestamp (UTC, ns), event_id, severity, category, source engine, src/dst IP+port, protocol, HTTP method/URI/status, signature_id, signature_name, mitre_technique, raw_ref, host_id, sensor_version, rule_pack_version.
- Dedupe: rolling window (default 60 s) keyed by (signature_id, src, dst, protocol); duplicates increment a counter.
- Enrichment: asset inventory lookup; optional geo/ASN from a locally cached database.
- Routing: severity ≥ high → alert sink + response orchestrator; low/medium → log sink only.

**Bounds:** bounded queue + capped dedupe table.

### 5.12 C12 — Sink Layer

**Responsibilities:** export events and metrics reliably without blocking the router.

| Sink | Format | Notes |
|---|---|---|
| Local file | JSONL, rotated, compressed | Default; always enabled |
| Syslog | RFC 5424 | For existing SIEM |
| SIEM HTTP | OCSF JSON over HTTPS | Bounded queue + retry with backoff |
| Metrics | Prometheus text endpoint | Always enabled |
| Forensic pcap | pcapng ring | Disk-capped; triggered only on alert |
| Webhook | JSON POST | Optional; signed payload |

**Design decisions**
- Per-sink bounded queue; a stalled sink drops oldest and increments `sink_drops`, never blocks the router.
- File sinks rotate and compress; disk quota enforced.
- No synchronous network calls on the hot path; all sinks have retry with backoff.
- Forensic capture is triggered per policy (severity + category), bounded by a disk quota and a per-alert duration.

### 5.13 C13 — Control Plane

**Responsibilities:** config load/validation, health and metrics, rule/IOC reloads and versioning.

**Design decisions**
- Config format: TOML, schema-validated at startup; unknown keys are errors.
- Health endpoints: `/health` (liveness), `/ready` (warm-up complete, capture active).
- Metrics endpoint: `/metrics` (Prometheus).
- Reload: SIGHUP or admin socket triggers atomic reload of rules/IOC/config for reload-safe keys.
- Versioning: sensor, rule pack, CRS version, IOC feed version reported in every event and in `/health`.
- Admin surface bound to localhost or a Unix socket only.

### 5.14 C14 — Response Orchestrator

**Responsibilities:** convert qualifying detections into prevention actions.

**Design decisions**
- Policy table: (severity, confidence, category) → action (alert only, block src TTL, rate-limit src, capture pcap).
- Block TTLs: default 300 s low-confidence, 3600 s high-confidence, max 86400 s.
- Safety rails (enforced, not advisory):
  - Never block the management IP, the default gateway, or configured protected CIDRs.
  - Never auto-block CIDRs larger than /24 (v4) or /64 (v6).
  - Cap total active blocks (default 10,000); refuse new blocks when full and alert.
  - Every block is logged with reason and expiry; a manual unblock path exists.
- Feedback loop: block actions generate their own events so response is auditable.

---

## 6. Web Attack Detection in Detail

Because web attacks are a first-class goal, this section spells out what C6 plus C7 and C9 cover.

### 6.1 Coverage matrix

| Attack | Primary detector | Secondary |
|---|---|---|
| SQL injection | CRS `@detectSQLi` + regex rules | Sigma web rules |
| Command injection | CRS regex + metacharacter rules | YARA payload |
| XSS (reflected/stored) | CRS `@detectXSS` + regex rules | Sigma web rules |
| SSTI | CRS regex rules | YARA payload |
| LDAP / XPath injection | CRS regex rules | — |
| JNDI / Log4Shell | Sigma + YARA | CRS rules |
| Path traversal / LFI / RFI | CRS regex + normalization rules | YARA payload |
| Webshell upload | YARA webshell pack | CRS rules |
| HTTP request smuggling | HTTP parser validation + CRS | — |
| Malformed / oversized requests | HTTP parser validation | CRS |
| Method abuse | HTTP parser method policy | CRS |
| Scanner / fuzzer activity | Anomaly web sub-detector | Sigma + flow metadata |
| Known web CVE exploit | Sigma webserver rules | YARA + CRS |

### 6.2 Normalization pipeline

CRS matching depends on correct normalization before rules run. For each request field (URI, query args, headers, cookies, body), the engine applies the CRS transformation chain in order (URL decode, HTML entity decode, null removal, case folding, whitespace compression) and matches rules against the normalized form. Multiple encodings are handled by running detection on both raw and decoded forms.

### 6.3 False-positive management

The dominant operational risk in web attack detection is false positives. Controls:

- **Paranoia level** — the main dial; default 1 in production.
- **Anomaly scoring** — a single weak rule match does not alert; scoring crosses a threshold.
- **Per-rule tuning** — `SecRuleUpdateTargetById` exclusions and per-app allowlists.
- **Learning mode** — run in detection-only mode for a baseline period; export per-rule match counts so operators can tune before enabling alerts.
- **Rate limiting** — per-rule match rate limit prevents storms.
- **Rule pack staging** — new CRS versions load in shadow mode alongside the active pack before promotion.

### 6.4 Inline vs passive deployment for web attacks

- **Passive (default):** Phylax observes mirrored HTTP traffic, emits verdicts, and feeds source IPs to XDP block lists. No request is delayed or dropped inline.
- **Inline (optional):** Deploy Phylax as a reverse proxy in front of the protected service. In this mode the CRS verdict can block a request directly. This changes the failure model and must be chosen deliberately; inline mode has its own config profile.

---

## 7. Resource Model (No Hard Memory Cap)

Memory is no longer a fixed 1 GB budget. It is a **configurable envelope** with auto-sizing presets, and the bounds that remain exist for attack resilience, not hardware fit.

### 7.1 Host profiles

| Profile | Target host | Ring | Reassembly memcap | Workers | YARA | Anomaly | CRS |
|---|---|---|---|---|---|---|---|
| `minimal` | 1 core / 1 GB | 16 MiB | 256 MiB | 1 | escalation-only | off | PL 1 |
| `balanced` (default) | 2–4 cores / 2–4 GB | 64 MiB | 512 MiB | 2 | escalation-only | sampled | PL 1 |
| `throughput` | 4–8 cores / 8–16 GB | 256 MiB | 2 GiB | 4 | flow-end subset | sampled | PL 1–2 |
| `max` | 8+ cores / 16 GB+ | 1 GiB | 8 GiB | 8 | all-http | full-rate | PL 2 |

The profile sets defaults; every value is individually overridable. `phylax --detect-profile` prints the host profile Phylax would select.

### 7.2 Scaling dimensions

| Resource | Scaling mechanism |
|---|---|
| Packet capture | Per-worker ring shards; fanout by flow hash |
| Flow state | Sharded flow table, one shard per worker, no cross-worker locks |
| CRS / Sigma / YARA rules | Compiled once, `Arc`-shared across workers |
| Event routing | Single router with bounded queues; optionally one router per sink |
| Anomaly | Per-worker or dedicated worker, fed by sampled stream |
| XDP | Per-CPU counters; maps shared |

### 7.3 Bounds that remain (attack resilience)

These are not hardware budgets; they are controls that prevent attacker-driven memory exhaustion. All are configurable and all have an overflow policy.

| State | Bound | Overflow policy |
|---|---|---|
| Flow table | `flow.max_concurrent_flows` | Evict oldest idle |
| TCP reassembly | `flow.reassembly_memcap` | `DropFlow` |
| Per-flow reassembly | 1 MiB in-order / 256 KiB out-of-order | `DropPacket` |
| HTTP body inspection | `http.max_body_inspect_bytes` | Truncate, mark `body_truncated` |
| Decompression | `http.max_decompression_ratio`, `http.max_decompressed_bytes` | Reject body |
| Multipart | part count / part size / filename length caps | Reject part |
| Parser scratch | pooled, reused | Pool exhaustion → reject flow |
| Engine event queues | bounded channels | Drop oldest, count |
| Dedupe table | capped | Evict oldest |
| Anomaly state | `anomaly.max_entries` + evict-on-full | Evict |
| XDP block list | `response.max_active_blocks` | Refuse new block |
| Forensic pcap | disk quota | Stop capture, alert |

### 7.4 Resource guard (optional safety net)

Instead of a hard 1 GB cap, Phylax offers an optional guard with configurable thresholds:

- `guard.enabled` (default false in `balanced`, true in `minimal`)
- `guard.soft_rss_mb` — disable optional engines in order (YARA → anomaly → reduce reassembly depth)
- `guard.hard_rss_mb` — clean exit with diagnostic; systemd restarts
- `guard.cpu_shed_threshold_pct` — shedding order as in §7.1

The guard is a safety net for misconfiguration or unexpected traffic, not the primary resource design.

---

## 8. Configuration Surface

All defaults below belong to the `balanced` profile unless noted.

### 8.1 Capture
| Key | Default | Notes |
|---|---|---|
| `capture.interface` | `eth0` | Must exist at startup |
| `capture.profile` | `balanced` | `minimal`/`balanced`/`throughput`/`max` |
| `capture.ring_blocks` | 64 | × block size |
| `capture.block_size_mb` | 1 | 1–4 |
| `capture.poll_timeout_ms` | 100 | — |
| `capture.workers` | 2 | 1 = single-core mode |
| `capture.drop_privileges_to` | `phylax` | Required in production |

### 8.2 Flow engine
| Key | Default | Notes |
|---|---|---|
| `flow.reassembly_memcap_mb` | 512 | **Hard cap** |
| `flow.reassembly_memcap_policy` | `drop_flow` | **Never `ignore`** |
| `flow.max_concurrent_flows` | 100000 | Overflow = evict idle |
| `flow.timeout_tcp_established_s` | 300 | — |
| `flow.timeout_tcp_half_open_s` | 30 | — |
| `flow.timeout_udp_s` | 30 | — |
| `flow.timeout_icmp_s` | 10 | — |

### 8.3 HTTP / web
| Key | Default | Notes |
|---|---|---|
| `http.max_header_count` | 100 | — |
| `http.max_header_size_bytes` | 8192 | — |
| `http.max_uri_length_bytes` | 8192 | — |
| `http.max_body_inspect_bytes` | 131072 | Per direction |
| `http.max_decompression_ratio` | 100 | Zip-bomb guard |
| `http.max_decompressed_bytes` | 1048576 | — |
| `http.max_multipart_parts` | 100 | — |
| `http.method_allowlist` | `[GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS]` | Others → event |
| `web.crs.enabled` | true | — |
| `web.crs.paranoia_level` | 1 | 1–4 |
| `web.crs.inbound_threshold` | 5 | Anomaly score |
| `web.crs.outbound_threshold` | 4 | Anomaly score |
| `web.crs.rule_pack` | `crs-latest` | Versioned pack |
| `web.crs.mode` | `scoring` | Or `blocking` (inline only) |
| `web.crs.shadow_pack` | none | Staged pack for tuning |

### 8.4 Sigma
| Key | Default | Notes |
|---|---|---|
| `sigma.rules_dir` | `/etc/phylax/sigma` | Hot-reloaded |
| `sigma.candidate_index` | true | Leave on |
| `sigma.bloom_prefilter` | false | Benchmark before enabling |
| `sigma.max_state_entries` | 20000 | Correlation state |
| `sigma.per_rule_rate_limit_per_min` | 100 | Storm control |

### 8.5 IOC
| Key | Default | Notes |
|---|---|---|
| `ioc.feeds` | `[]` | URLs or local paths |
| `ioc.sync_interval_s` | 3600 | Atomic swap |
| `ioc.max_entries` | 2000000 | Evict oldest feed first |
| `ioc.allowlist_path` | `/etc/phylax/allowlist.txt` | Evaluated first |

### 8.6 YARA
| Key | Default | Notes |
|---|---|---|
| `yara.enabled` | true | — |
| `yara.mode` | `escalation_only` | `flow_end_subset`, `all_http` |
| `yara.rules_dir` | `/etc/phylax/yara` | — |
| `yara.scan_timeout_ms` | 50 | Per scan |
| `yara.max_scan_bytes` | 131072 | Per flow |

### 8.7 Anomaly
| Key | Default | Notes |
|---|---|---|
| `anomaly.enabled` | true | — |
| `anomaly.sample_every_n_flows` | 10 | Raise to reduce CPU |
| `anomaly.max_entries` | 50000 | Hard cap |
| `anomaly.evict_on_full` | true | Required |
| `anomaly.warmup_hours` | 24 | Suppress alerts |
| `anomaly.alert_consecutive_windows` | 3 | Reduce FPs |
| `anomaly.web_scan_detector` | true | Request-rate/404/entropy detector |

### 8.8 Response
| Key | Default | Notes |
|---|---|---|
| `response.enabled` | true | — |
| `response.block_ttl_low_s` | 300 | — |
| `response.block_ttl_high_s` | 3600 | — |
| `response.max_block_ttl_s` | 86400 | Hard max |
| `response.max_active_blocks` | 10000 | Refuse beyond |
| `response.never_block_cidrs` | management + gateway | Enforced |
| `response.forensic_pcap` | `on_high_severity` | Disk-capped |

### 8.9 Event output
| Key | Default | Notes |
|---|---|---|
| `output.format` | `ocsf` | Or `ecs` |
| `output.sinks` | `[file]` | `file`, `syslog`, `siem_http`, `webhook` |
| `output.file.path` | `/var/log/phylax/events.jsonl` | Rotated |
| `output.file.rotate_mb` | 256 | — |
| `output.file.keep` | 8 | — |
| `output.dedupe_window_s` | 60 | — |

### 8.10 Guard
| Key | Default | Notes |
|---|---|---|
| `guard.enabled` | false (`balanced`) | true in `minimal` |
| `guard.soft_rss_mb` | profile-dependent | Disable optional engines |
| `guard.hard_rss_mb` | profile-dependent | Clean exit |
| `guard.cpu_shed_threshold_pct` | 70 | Shedding order §7.4 |
| `guard.watchdog_interval_s` | 5 | — |

---

## 9. Deployment

### 9.1 Operating model
- Single binary `phylax` + systemd unit + config/rules directories.
- **Two-phase privilege:** start as root, load XDP, open capture ring, set up namespaces; then drop to the `phylax` UID/GID with `no_new_privs`. If dynamic blocking is enabled, retain the minimal capability for map updates or use a small privileged broker.
- **systemd hardening:** `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `CPUQuota` configurable, `Restart=on-failure`, `RestartSec=5`. Memory limits are optional and set by the operator, not baked in.
- **Watchdog:** systemd `WatchdogSec` tied to the sensor's health thread.

### 9.2 Placement options

| Option | When to use | Caveat |
|---|---|---|
| Passive on the server's NIC | Default; simplest | Sees only that host's traffic |
| Mirror port (SPAN) | You want the sensor on a dedicated host | No inline prevention; XDP block is on the sensor, not the protected host unless it is a router |
| Inline reverse proxy | You want web attack blocking in the request path | Changes failure model; needs its own profile; TLS termination |
| Router / gateway XDP | You want prevention for a subnet | Requires deploying XDP on the routing host; separate config profile |

### 9.3 Packaging
- Static binary with `musl` (or glibc with a documented minimum).
- `.deb` / `.rpm` packages with systemd unit, default config, and rule-pack directories.
- Container image for the passive/SPAN deployment (not for XDP inline, which needs host networking and privileges).
- Rule packs distributed separately with versioning and checksums; the control plane manages staged rollout.

### 9.4 Upgrade and rollback
- Rule packs: shadow-mode staging, then promotion; previous version retained.
- Binary: systemd restart; state is derived, not migrated.
- Config: schema-validated; a failing config leaves the previous one active and logs an error.

---

## 10. Observability of the Sensor Itself

- **Metrics (Prometheus):** packets/bytes seen, ring drops, flow count, reassembly memcap hits, event drops per engine, Sigma matches by rule, CRS matches by rule and paranoia level, IOC hits by feed, YARA scans/timeouts/skips, anomaly scores and skips, sink drops, block list size, response actions, warm-up state, RSS, CPU.
- **Health:** `/health` and `/ready` as in §5.13.
- **Self-audit:** every block, rule reload, config change, and engine shed is an event in the same OCSF stream.
- **Diagnostics:** `phylax doctor` checks interface, privileges, ring stats, rule pack versions, and profile selection.
- **Tuning mode:** `phylax --learn` runs in detection-only mode and exports per-rule match counts and top talkers so operators can tune paranoia level and allowlists before enabling alerts.

---

## 11. Security of the Sensor

- Least privilege after startup; `no_new_privs`; dedicated UID/GID.
- Parser fuzzing in CI for HTTP, TLS, DNS, QUIC, SMB parsers and the CRS transformation engine.
- Decompression and multipart bombs bounded as in §7.3.
- Rule packs are data, not code: CRS is a declarative rule model; YARA rules are validated against a complexity budget; no rule can execute code.
- Admin surface bound to localhost or Unix socket; no remote code execution path.
- Signed rule packs (checksum + signature) verified at load; unsigned packs refused unless explicitly allowed.
- Block safety rails in §5.14 enforced in code, not just documented.
- Sensor's own traffic excluded from detection to avoid self-block.

---

## 12. Phased Delivery Roadmap

| Phase | Deliverable | Exit criteria |
|---|---|---|
| 0 — Skeleton | Workspace, config, control plane, capture, flow records, sinks | Flows visible, health/metrics up |
| 1 — Signature plane | Sigma + IOC engines, OCSF output, dedupe, rate limits | Known test events matched; reload works |
| 2 — Web engine | HTTP/1+2 validation, CRS engine, paranoia config, scoring, shadow pack | CRS test corpus detected; FP baseline measured |
| 3 — Kernel prevention | Aya XDP block list + rate limit, loader, response orchestrator | Blocks applied/expired; safety rails verified |
| 4 — Payload and behavior | YARA escalation-only, anomaly engine, web scan detector | YARA timeouts bounded; anomaly FP measured |
| 5 — Scale and inline | Multi-worker fanout, sharded flow table, inline profile, forensic pcap | Throughput scales with cores |
| 6 — Hardening | Fuzzing, rule-pack signing, `doctor`, `--learn`, packaging | Fuzz suite green; packages install |

---

## 13. Key Risks and Mitigations
| Risk | Mitigation |
|---|---|
| Web false positives dominate alerts | PL 1 default; anomaly scoring; shadow pack; `--learn`; rate limits |
| CRS engine semantic gaps vs libmodsecurity | Coverage test suite against CRS vectors; document unsupported constructs; rule linter |
| Attacker-driven memory exhaustion | Bounded attacker state with explicit overflow policies |
| Single-core CPU saturation | Worker shedding order; sampling for YARA/anomaly; profile selection |
| Parser bug becomes sensor compromise | Fuzzing; privilege drop; minimal post-startup capabilities |
| Rule pack supply chain | Signed packs; checksum verification; staged rollout; rollback |
| Block safety rail bypass | Enforced in code with tests; audit events |
| TLS blindness | Metadata-based detection (SNI, JA3/JA4, cert); document TLS-termination mode |

---

## 14. Summary
Phylax is a layered host NDR and web application attack sensor built entirely in Rust. The kernel XDP plane handles volumetric abuse and block lists; the userspace detection plane runs a pure-Rust ModSecurity-compatible CRS engine for web attacks, Sigma for signature coverage, IOC matching for threat intel, YARA for payload signatures, and a sampled anomaly engine for novel behavior. Memory is a configurable envelope with host profiles rather than a fixed cap, while attacker-driven state remains bounded for resilience. Product name: **ThreatBase Phylax**; technical identifier: **`phylax`**.
