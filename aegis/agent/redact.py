"""Host agent processing helpers, including CLI argument redaction."""

from __future__ import annotations

import re

_REDACTED = "[REDACTED]"

_SENSITIVE_ARGUMENT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # --password=..., -token "...", --api-key ...
    (
        re.compile(
            r"""(?i)(--?(?:password|passwd|pwd|pass|token|api[-_]?key|secret|client[-_]?secret|private[-_]?key|credential|auth)(?:=|\s+))("[^"]*"|'[^']*'|\S+)"""
        ),
        rf"\1{_REDACTED}",
    ),
    # Short -p flag (lowercase only so -P <port> is not redacted)
    (
        re.compile(r"""((?:^|\s)-p(?:=|\s+))("[^"]*"|'[^']*'|\S+)"""),
        rf"\1{_REDACTED}",
    ),
    # Windows slash flags: /pass:secret, /password=secret, /token secret
    (
        re.compile(
            r"""(?i)((?:^|\s)/(?:password|passwd|pwd|pass|token|api[-_]?key|secret|key)(?::|=|\s+))("[^"]*"|'[^']*'|\S+)"""
        ),
        rf"\1{_REDACTED}",
    ),
    # HTTP Authorization Bearer / Basic tokens
    (
        re.compile(r"""(?i)(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)"""),
        rf"\1{_REDACTED}",
    ),
    (
        re.compile(r"""(?i)(Basic\s+)([A-Za-z0-9+/=]{8,})"""),
        rf"\1{_REDACTED}",
    ),
    # URL embedded credentials: https://user:pass@host
    (
        re.compile(r"""([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)"""),
        rf"\1{_REDACTED}\3",
    ),
    # Inline env-style secrets: PASSWORD=..., API_KEY=..., ACCESS_TOKEN=...
    (
        re.compile(
            r"""(?i)((?:^|\s)(?:AWS_SECRET_ACCESS_KEY|PASSWORD|PASSWD|API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY)=)("[^"]*"|'[^']*'|\S+)"""
        ),
        rf"\1{_REDACTED}",
    ),
]


def redact_sensitive_arguments(command_line: str) -> str:
    """Mask sensitive CLI flag values, tokens, and URL credentials with [REDACTED]."""
    result = command_line
    for pattern, replacement in _SENSITIVE_ARGUMENT_PATTERNS:
        result = pattern.sub(replacement, result)
    return result.strip()
