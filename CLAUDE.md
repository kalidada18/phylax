# CLAUDE.md — Phylax

Project instructions for Claude Code.

## What this is

**ThreatBase Phylax** (`phylax`) — a Linux host NDR sensor with web application attack
detection, written in Rust (edition 2021). `design.md` is the system & design baseline
(architecture, components C1–C14, config surface, roadmap). This repo implements it in
thin vertical slices.

## Modes and skills — always on

- **Ponytail (ultra) is always active.** Act as a lazy senior developer: YAGNI first,
  stdlib/native/existing deps before new code, shortest working diff, deletion before
  addition. No unrequested abstractions, no scaffolding "for later". Mark deliberate
  ceilings with `ponytail: <ceiling>; upgrade if <trigger>` comments. Non-trivial logic
  leaves one runnable check (assert-based self-test or `#[cfg(test)]` unit test). Never
  simplify away input validation at trust boundaries, safety rails, or security.
- **Use Superpowers skills.** Before creative work or new features, run
  `brainstorming` and get approval of the design before code. For bugs, use
  `systematic-debugging`. Before claiming done, use `verification-before-completion`
  with real command output. For multi-step plans, use `writing-plans`.
- User instructions override skills; skills override defaults.

## Build & test environment

- **Dev host is Windows and has no Rust toolchain.** Do not claim builds/tests pass
  from the local machine. Code compiles and is tested in a **Linux VM** and in GitHub
  Actions (`ubuntu-latest`).
- Verification commands (run in Linux VM or CI):
  - `cargo test` — unit tests across all modules
  - `cargo test --no-default-features` — without the optional `yara-x` dependency
  - `cargo build --release`
  - `cargo run --release -- --config phylax.toml` (capture needs root / `CAP_NET_RAW`;
    blocking via `nft` needs `CAP_NET_ADMIN`)
- When a change cannot be compiled locally, write compile-correct Rust carefully and
  tell the user exactly which command/output is still unverified.

## Architecture map

| File | Responsibility |
|---|---|
| `src/main.rs` | CLI (`--config`, `--detect-profile`, `--learn`, `doctor`), worker threads, shared state, SIGHUP reload, pipeline wiring |
| `src/config.rs` | TOML config schema (`deny_unknown_fields`), defaults, validation, profile detection |
| `src/capture.rs` | AF_PACKET raw socket, optional `PACKET_FANOUT_HASH` worker fanout |
| `src/packet.rs` | Ethernet/VLAN/IPv4/IPv6/TCP/UDP parsing → `FlowKey`, TCP seq/flags/payload |
| `src/stream.rs` | Per-flow TCP reassembly (bounded); demux HTTP/1, TLS handshake, h2c |
| `src/tls.rs` | TLS ClientHello/ServerHello parser: SNI, ALPN, JA3/JA3S |
| `src/dns.rs` | DNS query/response header + question parser, qtype names |
| `src/http2.rs` | Cleartext HTTP/2 (h2c) framing + HPACK decoder → `HttpRequest` |
| `src/http.rs` | HTTP/1 request parser + protocol validation issues |
| `src/rules.rs` | ModSecurity/CRS-subset `.conf` loader: SecRule/chains/vars/transforms/operators/paranoia/anomaly scoring |
| `src/engine.rs` | `WebEngine`: targets, normalization, built-in pack, CRS rules + shadow pack, verdicts |
| `src/sigma.rs` | Sigma YAML-subset loader/evaluator (webserver HTTP fields, condition expressions, rate limit) |
| `src/ioc.rs` | IP/CIDR threat-intel set + lookup |
| `src/yara.rs` | `yara-x` payload scanning (feature `yara`, escalation-only) |
| `src/anomaly.rs` | Lightweight web-scan detector + sampled flow-size EWMA anomaly with warm-up |
| `src/event.rs` | Event schema, JSONL serialization, dedupe sink |
| `src/response.rs` | Response orchestrator safety rails + nftables block backend (`inet phylax` sets) |
| `src/admin.rs` | Counters + localhost HTTP `/health`, `/ready`, `/metrics` |
| `src/pipeline_test.rs` | End-to-end synthetic-frame tests (capture parse → stream → engine → response) |
| `scripts/smoke.sh` | Linux VM smoke test on `lo`/NIC with curl attacks |

## Hard rules

- Target is Linux; do not add C/C++ FFI or runtime deps. Allowed crates today: `libc`,
  `regex`, `serde`, `toml`, optional `yara-x`. Adding a dependency needs a reason.
- Attacker-influenced state must stay bounded with an explicit overflow policy; never
  grow buffers without a cap; count every drop/refusal.
- Response safety rails in `response.rs` are enforced in code, not docs: never block
  reserved/protected IPs, cap active blocks, audit every block/refusal/unblock.
- Events are single-line JSON on stdout (schema in `event.rs`); flows are JSONL
  (`"type":"flow"`). Keep the fields stable.
- Config is TOML, unknown keys are errors, bad values are rejected at startup.
- No secrets in the repo; don't commit generated artifacts. Commit `Cargo.lock` once
  generated (binary crate).

## Git / CI

- Default branch: `main`; remote `origin` → github.com/kalidada18/phylax.
- CI (`.github/workflows/ci.yml`) builds and tests on Linux, with and without the
  `yara` feature.
- Commit only when asked or when the task includes it; commits and pushes must use the
  user's own git identity only — no Claude/Co-Authored-By trailers. Never force-push.
