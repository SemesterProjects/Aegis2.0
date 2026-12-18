# AEGIS

AEGIS is an enterprise endpoint security platform organized around two application surfaces:

- **Forge**: pre-deployment static and dynamic application security analysis.
- **Shield**: baseline and continuous endpoint security telemetry.

Phase 1 establishes the shared Universal Event Model (UEM), CLI secret redaction, and an offline SQLite ring buffer. It does not yet implement OS telemetry collection, cloud transport, or enforcement.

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
- `pkg/collector/windows`: ETW/Minifilter provider interfaces and mock event streams.

Phase 3 provides mockable telemetry collectors and does not activate live ETW or kernel hooks.

## Phase 4 layout

- `pkg/engine`: Dual-Path Fast/Slow engine, deterministic rules, and async batching.
- `pkg/transport`: gRPC/TLS transport contract, retry/backoff, fallback, and reconnect flushing.
- `pkg/backend`: Kafka/ClickHouse interfaces plus in-memory ingestion and time-series mocks.
- `pkg/transport/proto`: Protobuf event batch and acknowledgement contract.

Phase 4 test transports and backend adapters do not perform live blocking or deploy production infrastructure.

## Build and test

```powershell
C:\Go\bin\go.exe fmt ./...
C:\Go\bin\go.exe test ./...
C:\Go\bin\go.exe vet ./...
C:\Go\bin\go.exe build ./...
```
