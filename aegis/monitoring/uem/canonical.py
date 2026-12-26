"""Strict Pydantic v2 canonical PRD UEM v1.0 envelope and host models."""

from __future__ import annotations

import platform
import socket
import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic import ValidationError as PydanticValidationError

from aegis.monitoring.logging_config import get_logger

logger = get_logger("uem.canonical")

SCHEMA_URL = "https://aegis.ai/schemas/uem/v1.0.json"
SUPPORTED_SCHEMA_VERSIONS = frozenset({SCHEMA_URL})


class UEMValidationError(ValueError):
    """Raised when a canonical UEM envelope, snapshot, or event fails validation."""


class CanonicalOSType(str, Enum):
    WINDOWS = "windows"
    LINUX = "linux"
    MACOS = "macos"


class CanonicalArchitecture(str, Enum):
    X64 = "x64"
    ARM64 = "arm64"


class CanonicalEventCategory(str, Enum):
    BASELINE_INVENTORY = "BASELINE_INVENTORY"
    CONTINUOUS_TELEMETRY = "CONTINUOUS_TELEMETRY"


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def normalize_architecture(raw: str) -> CanonicalArchitecture:
    val = (raw or "").strip().lower()
    if val in ("arm64", "aarch64"):
        return CanonicalArchitecture.ARM64
    return CanonicalArchitecture.X64


def normalize_os_type(raw: str) -> CanonicalOSType:
    val = (raw or "").strip().lower()
    if val.startswith("win"):
        return CanonicalOSType.WINDOWS
    if val == "linux":
        return CanonicalOSType.LINUX
    if val in ("darwin", "macos"):
        return CanonicalOSType.MACOS
    raise ValueError(f"unsupported os_type: {raw!r}")


class CanonicalHost(BaseModel):
    """Canonical UEM host metadata."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    hostname: str = Field(min_length=1)
    ip_address: str = ""
    os_type: CanonicalOSType
    os_version: str = ""
    architecture: CanonicalArchitecture = CanonicalArchitecture.X64


class CanonicalUEMEnvelope(BaseModel):
    """Canonical PRD Section 4 Universal Event Model (UEM v1.0) envelope."""

    model_config = ConfigDict(
        extra="forbid",
        populate_by_name=True,
        str_strip_whitespace=True,
    )

    schema_url: str = Field(default=SCHEMA_URL, alias="$schema")
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp_utc: str = Field(default_factory=_utc_now_iso)
    agent_id: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    host: CanonicalHost
    event_type: str = Field(min_length=1)
    event_category: CanonicalEventCategory
    severity_score: int = Field(ge=0, le=100)
    payload: dict[str, Any]

    @field_validator("schema_url")
    @classmethod
    def _check_schema(cls, value: str) -> str:
        if value not in SUPPORTED_SCHEMA_VERSIONS:
            raise ValueError(f"unsupported $schema: {value!r}")
        return value

    @field_validator("event_id")
    @classmethod
    def _check_uuid(cls, value: str) -> str:
        uuid.UUID(value)
        return value

    @field_validator("timestamp_utc")
    @classmethod
    def _check_timestamp(cls, value: str) -> str:
        if not value:
            raise ValueError("timestamp_utc is required")
        datetime.fromisoformat(value)
        return value

    def to_prd_dict(self) -> dict[str, Any]:
        """Serialize using exact PRD JSON field names including `$schema`."""
        return self.model_dump(by_alias=True, mode="json")

    def to_prd_json(self) -> str:
        return self.model_dump_json(by_alias=True)

    @classmethod
    def from_prd_dict(cls, data: dict[str, Any]) -> CanonicalUEMEnvelope:
        try:
            return cls.model_validate(data)
        except PydanticValidationError as exc:
            logger.warning("Canonical UEM validation failed: %s", exc)
            raise UEMValidationError(str(exc)) from exc


def build_local_host(
    *,
    hostname: str = "",
    os_type: str = "",
    os_version: str = "",
    architecture: str = "",
    ip_address: str = "",
) -> CanonicalHost:
    """Build a validated CanonicalHost from explicit values or local OS defaults."""
    resolved_host = hostname or socket.gethostname() or "unknown-host"
    resolved_os = normalize_os_type(os_type or platform.system() or "windows")
    resolved_ver = os_version or platform.version() or ""
    resolved_arch = normalize_architecture(architecture or platform.machine() or "x64")
    return CanonicalHost(
        hostname=resolved_host,
        ip_address=ip_address,
        os_type=resolved_os,
        os_version=resolved_ver,
        architecture=resolved_arch,
    )
