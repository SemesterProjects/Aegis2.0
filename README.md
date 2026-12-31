# AEGIS

AEGIS has two product surfaces: **Forge** for pre-deployment application
security analysis and **Shield** for endpoint monitoring and response.

The Rust endpoint currently has Windows ETW process, network, registry, and
DNS collection; a Security Event Log authentication collector; a scoped native
filesystem watcher; local deterministic alerts; and an asynchronous encrypted
spool. Command-line secrets are redacted before UEM serialization. The spool
uses AES-256-GCM for events and a DPAPI-protected key. On Windows the binary
also registers with the Service Control Manager when launched as a service,
reports lifecycle status, and handles stop/shutdown requests.

This is **not yet production-ready**. Windows ETW and Security log access have
not been live-validated in an elevated service session. The network provider
coverage is limited to selected TCP events, IPv4 UDP send/receive, and DNS
queries; established/closed TCP direction can be unknown. Registry telemetry
is limited to selected persistence keys and stores paths/actions, not registry
values. Authentication covers selected Security event IDs and does not detect
token manipulation or verify audit-policy configuration. Process user, SHA-256,
signature, and injection telemetry are not populated by the current source.
The spool is bounded at 512 MiB and persists events, but no cloud transport
drains/acknowledges it yet; a full spool surfaces a failure instead of evicting
unacknowledged data and stops the agent so configured SCM recovery can restart
it. Service diagnostics are sent to the Windows Application event log when
available. Linux/macOS currently have the filesystem adapter only.
Investigation workflows, cloud delivery, inventory scanning, response actions,
driver-level file monitoring, signed updates, and broad OS coverage remain
unimplemented.

## Phase 1 layout

- `cmd/aegis`: AEGIS command entry point.
- `pkg/uem`: UEM v1.0 event types and validation.
- `pkg/agent`: host agent processing helpers, including CLI argument redaction.
- `pkg/storage`: bounded SQLite ring-buffer storage.

## Phase 2 layout

- `pkg/scanner`: scanner framework, UEM normalization, read-only Windows modules, and tests.
- `pkg/scanner/windows.go`: Windows PowerShell/CIM provider adapters.

The baseline scanner modules collect system, account, process, service/startup, network, and security posture information. Privilege and collection failures are represented in UEM payload status fields.

## Phase 3 layout

- `pkg/collector`: continuous collector framework, UEM normalization, redaction/privacy pipeline, entropy, and ring-buffer enqueue.
- `pkg/collector/windows`: legacy Go provider interfaces; test-only event
  sources are confined to `_test.go` files.

The active endpoint is in `endpoint/`. The Windows process source uses the
Microsoft-Windows-Kernel-Process ETW provider. The file source uses native
filesystem notifications and is available on Windows, Linux, and macOS;
explicit roots are required to avoid monitoring user content by default.
File-change notifications cannot identify the writing PID, and no kernel
minifilter is included.

To run interactively on Windows, set the identifiers and one or more
semicolon-separated monitor roots. Add canary paths only when they are inside
a configured root:

```powershell
$env:AEGIS_AGENT_ID = "local-agent"
$env:AEGIS_TENANT_ID = "local-tenant"
$env:AEGIS_MONITOR_ROOTS = "C:\ProgramData\Aegis"
$env:AEGIS_CANARY_PATHS = "C:\ProgramData\Aegis\canary.bin"
$env:AEGIS_EXCLUDE_PATHS = "C:\ProgramData\Aegis\logs"
cargo run --release --manifest-path endpoint\Cargo.toml
```

UEM events are persisted to the encrypted spool, not emitted as JSON Lines.
By default, spool files are under `%LOCALAPPDATA%\Aegis\Shield\Spool`;
`AEGIS_SPOOL_DIR` can override the directory. The spool key is protected for
the current Windows account by DPAPI. A configured filesystem root permits
file-only operation when ETW access is denied; the startup and health messages
identify disabled sources. The endpoint executable is excluded automatically;
configure agent log/output directories in `AEGIS_EXCLUDE_PATHS` to prevent
self-monitoring feedback. Keep an overridden spool directory writable only by
the agent account; DPAPI protects confidentiality, not deletion-based denial
of service.

### Windows service operation

The service name is `AegisShield`. The executable uses the SCM dispatcher when
started by Windows and falls back to interactive monitoring otherwise. Service
registration and restart policy are administrator-managed; no installer is
included. For a LocalSystem service, configure the required machine-level
environment variables before starting it:

```powershell
[Environment]::SetEnvironmentVariable("AEGIS_AGENT_ID", "local-agent", "Machine")
[Environment]::SetEnvironmentVariable("AEGIS_TENANT_ID", "local-tenant", "Machine")
[Environment]::SetEnvironmentVariable("AEGIS_MONITOR_ROOTS", "C:\ProgramData\Aegis", "Machine")
sc.exe create AegisShield binPath= '"C:\Program Files\Aegis\aegis-endpoint.exe"' start= auto obj= LocalSystem
sc.exe failure AegisShield reset= 86400 actions= restart/5000/restart/30000/restart/60000
sc.exe start AegisShield
```

These commands require an elevated terminal. Reboot or restart the service
after changing machine environment variables. Review configured roots and
service account permissions before deployment. The service lifecycle code has
been compiled and unit-tested, but installation, SCM recovery, elevated ETW,
and Security log behavior have not been validated in this environment.

The same file-only runtime can be built and exercised on Linux/macOS using the
native `notify` backend:

```sh
export AEGIS_AGENT_ID=local-agent
export AEGIS_TENANT_ID=local-tenant
export AEGIS_MONITOR_ROOTS=/etc
cargo run --release --manifest-path endpoint/Cargo.toml
```

On these platforms this does not enable process, network, registry, or
authentication telemetry, and it does not use the Windows DPAPI spool or SCM
service host.

## Phase 4 layout

- `pkg/engine`: Dual-Path Fast/Slow engine, deterministic rules, and async batching.
- `pkg/transport`: gRPC/TLS contracts, retry/backoff, fallback, and reconnect
  logic. The Go gRPC `Send` method explicitly returns not-implemented.
- `pkg/backend`: Kafka/ClickHouse interfaces; no production adapters yet.
- `pkg/transport/proto`: Protobuf event batch and acknowledgement contract.

Test transports and backend adapters are test-only and do not represent live
cloud infrastructure.

## Build and test

```powershell
C:\Go\bin\go.exe fmt ./...
C:\Go\bin\go.exe test ./...
C:\Go\bin\go.exe vet ./...
C:\Go\bin\go.exe build ./...
```

Rust endpoint checks and build:

```powershell
cargo test --manifest-path endpoint\Cargo.toml
cargo clippy --manifest-path endpoint\Cargo.toml --all-targets -- -D warnings
cargo build --manifest-path endpoint\Cargo.toml --release
```

Run the live ETW smoke test from an elevated Windows terminal:

```powershell
cargo test --manifest-path endpoint\Cargo.toml live_etw_observes_a_real_child_process -- --ignored
```
