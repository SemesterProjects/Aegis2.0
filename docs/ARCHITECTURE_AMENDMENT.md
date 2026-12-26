# AEGIS Architecture Amendment — Python User-Mode Endpoint Agent

- **Status**: Approved for BE Computer Engineering Final-Year Project / Research Prototype
- **Date**: 2026-12-26
- **Amends**: `prd.pdf` Section 2.2 ("Core Tech Stack Specifications: Endpoint Agent: Rust / C++")

## 1. Purpose

The original `prd.pdf` specifies Rust/C++ for the endpoint agent and kernel-space telemetry hooks (ETW, Minifilter `FLTMGR`, MWTI, eBPF, ESF). During implementation, the repository was migrated from Go (`9bd4528`) to Python 3.11+ (`caec060`).

This amendment formally defines the approved **component/language boundary** so the Python implementation is architecturally aligned and makes **zero false claims** about kernel-level capabilities.

## 2. Component / Language Responsibility Matrix

| Component | Approved Language | Implementation Scope |
|---|---|---|
| Baseline Windows Scanners (12 modules) | Python 3.11+ (`psutil`, `winreg`, PowerShell/CIM) | **Implemented** (read-only user-mode) |
| Continuous Polling & Change Detection | Python 3.11+ | **Implemented** (polling-based, NOT ETW/Minifilter) |
| Canonical UEM v1.0 Envelope & Validation | Python 3.11+ (`pydantic` / typed models) | **Implemented** (canonical envelope enforced) |
| Local SQLite Evidence & Ring Buffer | Python 3.11+ (`sqlite3` + encryption layer + SHA-256 chain) | **Implemented** (user-mode encryption + hash chain) |
| User-Mode Dual-Path Engine & HITL State | Python 3.11+ | **Implemented** (alerting + durable HITL; no kernel blocking) |
| gRPC / Protobuf Transport | Python 3.11+ (`grpcio`, `protobuf`) | **Implemented** (generated stubs + streaming RPC + ack) |
| Kernel Drivers (ETW, Minifilter, eBPF, ESF) & `<1ms` OS Containment | Rust / C++ | **Future Native Scope — NOT Implemented** |
| Production Kafka / ClickHouse / S3 / LangGraph | Java / Rust / Python Cloud | **Development Mocks Only — NOT Production** |

## 3. Hard Boundaries

1. **No kernel claims**: This Python agent does not implement ETW kernel tracing, `FLTMGR` Minifilter drivers, or OS-level process/file blocking.
2. **Read-only monitoring**: Endpoint scanning and investigation remain strictly read-only.
3. **No unapproved containment**: Fast Path generates deterministic `INTERCEPT_ALERT` records and hands off to Slow Path / HITL; no OS kill/quarantine executes without explicit Policy Engine + human approval.
