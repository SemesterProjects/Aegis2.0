"""Authenticated encryption-at-rest for SQLite telemetry payloads.

Uses `cryptography.fernet.Fernet` (AES-128-CBC + HMAC-SHA256) with support for
key rotation (`MultiFernet`), environment-variable key loading (`AEGIS_DB_KEY`),
and optional external key-file storage (never stored beside the database by default).
"""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

ENC_PREFIX = "ENC:v1:"


class EncryptionKeyError(ValueError):
    """Raised when an encrypted SQLite payload cannot be decrypted with the provided key."""


def generate_key() -> bytes:
    """Generate a new URL-safe base64-encoded 32-byte Fernet key."""
    return Fernet.generate_key()


def load_key_from_env(env_var: str = "AEGIS_DB_KEY") -> bytes | None:
    """Load an encryption key from an environment variable, if set."""
    val = os.environ.get(env_var, "").strip()
    return val.encode("ascii") if val else None


def save_key_file(key: bytes, key_path: str | Path) -> Path:
    """Save an encryption key to an explicit external path (never beside the DB)."""
    target = Path(key_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(key)
    return target


def load_key_file(key_path: str | Path) -> bytes:
    return Path(key_path).read_bytes().strip()


class PayloadCipher:
    """Encrypts and decrypts SQLite JSON payload strings with key rotation support."""

    def __init__(self, primary_key: bytes, *previous_keys: bytes) -> None:
        try:
            fernets = [Fernet(primary_key), *(Fernet(k) for k in previous_keys)]
        except Exception as exc:
            raise EncryptionKeyError(f"invalid encryption key: {exc}") from exc
        self._multi = MultiFernet(fernets)
        self._primary = fernets[0]

    def encrypt_text(self, plaintext: str) -> str:
        token = self._primary.encrypt(plaintext.encode("utf-8")).decode("ascii")
        return f"{ENC_PREFIX}{token}"

    def decrypt_text(self, value: str) -> str:
        if not value.startswith(ENC_PREFIX):
            # Legacy unencrypted JSON record (migration compatibility)
            return value
        token = value[len(ENC_PREFIX) :].encode("ascii")
        try:
            return self._multi.decrypt(token).decode("utf-8")
        except InvalidToken as exc:
            raise EncryptionKeyError(
                "failed to decrypt SQLite payload: wrong or missing encryption key"
            ) from exc

    def rotate_text(self, value: str) -> str:
        """Re-encrypt an existing encrypted (or plaintext) payload under the primary key."""
        plaintext = self.decrypt_text(value)
        return self.encrypt_text(plaintext)
