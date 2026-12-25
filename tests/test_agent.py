import pytest

from aegis.agent import redact_sensitive_arguments


@pytest.mark.parametrize(
    "raw,expected",
    [
        (
            "tool.exe --password=hunter2 --count=3",
            "tool.exe --password=[REDACTED] --count=3",
        ),
        (
            'tool.exe -token "secret value" --name worker',
            "tool.exe -token [REDACTED] --name worker",
        ),
        (
            "tool.exe --api-key abc123",
            "tool.exe --api-key [REDACTED]",
        ),
        (
            "tool.exe --private-key=topsecret --mode safe",
            "tool.exe --private-key=[REDACTED] --mode safe",
        ),
        (
            "tool.exe --config safe.json",
            "tool.exe --config safe.json",
        ),
        (
            "mysql.exe -p mysecretpass -P 3306",
            "mysql.exe -p [REDACTED] -P 3306",
        ),
        (
            "cmdkey /generic:target /user:alice /pass:mysecret",
            "cmdkey /generic:target /user:alice /pass:[REDACTED]",
        ),
        (
            'curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.xyz" https://example.com',
            'curl -H "Authorization: Bearer [REDACTED]" https://example.com',
        ),
        (
            "curl https://alice:superpass@example.com/api",
            "curl https://alice:[REDACTED]@example.com/api",
        ),
        (
            "app.exe API_KEY=topsecret123 --mode=safe",
            "app.exe API_KEY=[REDACTED] --mode=safe",
        ),
    ],
)
def test_redact_sensitive_arguments(raw: str, expected: str) -> None:
    assert redact_sensitive_arguments(raw) == expected
