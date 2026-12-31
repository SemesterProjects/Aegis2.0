# AEGIS Shield Monitoring Handover

**As of:** 2026-12-31
**Status:** Active Rust endpoint development; **not production-ready**

## What exists

The production endpoint direction is Rust (`endpoint/`). It currently includes:

- **Windows:** ETW process events and parent lineage; selected TCP/UDP/DNS events; selected registry persistence operations; and a Security Event Log subscription for selected logon, logoff, and privilege events.
- **Files:** Native filesystem notifications on Windows, Linux, and macOS, restricted to explicitly configured roots. Emits metadata, samples at most 64 KiB in memory for entropy, tracks coarse mutation velocity, and supports configured canaries. It does not collect file contents or identify the writer process.
- **Local processing:** UEM v1.0 event normalization, command-line secret redaction, and deterministic process-lineage/file alerts. Alerts are not OS-level prevention.
- **Windows persistence:** Asynchronous AES-256-GCM encrypted event spool with a DPAPI-protected key, bounded to 512 MiB by default. Records are acknowledged explicitly; a full or failed spool reports an error and stops the agent rather than silently discarding data.
- **Windows lifecycle:** Native SCM dispatcher for service start/stop/shutdown and Application event-log diagnostics when available. Service installation and restart policy are administrator-managed; no installer exists.

The Go packages under `pkg/` are legacy/baseline components, not the live Windows sensor pipeline. Do not feed live endpoint telemetry to their unencrypted SQLite storage. Linux/macOS currently have file monitoring only.

## Known gaps and limits

- Windows ETW, Security Event Log access, and service operation have **not** been validated from an elevated service session. The available shell was not elevated; the live ETW test is skipped unless run elevated.
- Network coverage is selective: UDP is IPv4 only, and TCP connection direction may be unknown. No DNS/gateway inventory is collected.
- Registry collection is limited to selected persistence paths and operation metadata; registry values are intentionally not read.
- Authentication is limited to selected Security event IDs and allowlisted fields. Audit-policy gaps and token manipulation are not detected.
- Process user, image hash, digital signature, and injection indicators are not populated by the current source.
- File notifications are not a kernel minifilter and can miss events or lack writer attribution.
- The spool has no cloud transport/drain/acknowledgement path yet. Key rotation/recovery, retention policy, spool ACL review, and crash/power-loss validation remain open.
- Baseline inventory, incident investigation/HITL, response, signed updates, and broad Linux/macOS telemetry are not implemented in this endpoint.

## Next steps — in order

1. **Elevated Windows validation:** Build and install/run `AegisShield` on a supported Windows test host; verify SCM state transitions and recovery, ETW process/network/registry events, Security log permissions and events, orderly shutdown, and real spool persistence. Record OS/build, account, privileges, and results. Do not call the service production-ready until this passes.
2. **Close source coverage and health gaps:** Validate ETW payload decoding against the target Windows versions; address IPv6 UDP and direction/state gaps if supported by providers; verify persistence-key coverage and Security audit policy; explicitly report unsupported or denied sources.
3. **Harden the local evidence store:** Review spool directory ACLs and service-account/DPAPI behavior; define retention and key recovery/rotation; test corruption, disk-full, abrupt termination, and restart behavior.
4. **Implement offline delivery:** Add authenticated TLS 1.3 gRPC/Protobuf transport with bounded retries/backoff, replay of oldest pending spool records, and acknowledgement only after server acceptance. Test outage, reconnection, duplicates, and full-spool behavior.
5. **Complete detection and platform scope:** Populate process identity fields only from verified sources; design a safe Windows file minifilter only as a separately reviewed driver milestone; add Linux eBPF and macOS Endpoint Security adapters after Windows acceptance.
6. **Build investigation and response separately:** Add durable evidence/cases, authenticated HITL approvals and audit trails, then policy-controlled reversible response. Alerts alone do not block or contain threats.

## Verification snapshot

The latest local Rust validation passed: **23 tests passed, 1 elevated-only ETW test ignored; Clippy passed with warnings denied; release build succeeded.** A non-elevated Windows smoke test produced encrypted file-event spool records with no tested marker/path plaintext and no UEM JSON on stdout. This does not validate ETW, Security-channel access, SCM installation, cloud delivery, or production readiness.

Run from the repository root (Rust toolchain must be on `PATH`):

```powershell
cargo fmt --manifest-path endpoint\Cargo.toml
cargo test --manifest-path endpoint\Cargo.toml
cargo clippy --manifest-path endpoint\Cargo.toml --all-targets -- -D warnings
cargo build --manifest-path endpoint\Cargo.toml --release
cargo test --manifest-path endpoint\Cargo.toml live_etw_observes_a_real_child_process -- --ignored
```

The last test requires an elevated Windows session with ETW access. For runtime configuration and the administrator-managed service example, see [README.md](README.md). The detailed product requirements and release gates remain in [plan.txt](plan.txt).
