# AEGIS SQLite Encryption & Key Management

## 1. Encryption Design (Honest Scope)

Because `sqlcipher3-binary` has **no prebuilt Windows wheel** on PyPI (and `sqlcipher3` source compilation requires native C `libsqlcipher` + MSVC build tools), AEGIS uses **authenticated application-layer encryption** via `cryptography.fernet.Fernet` (AES-128-CBC + HMAC-SHA256) in `aegis/monitoring/storage/crypto.py`:

- **Encrypted columns**: `inventory_snapshots.data_json`, `inventory_snapshots.warnings_json`, `inventory_snapshots.uem_envelope_json`, `monitoring_events.data_json`, and `monitoring_events.uem_envelope_json` are encrypted with prefix `ENC:v1:` before writing to SQLite.
- **Separate tamper-evidence**: `evidence_chain` computes `payload_hash` over canonical plaintext **before** encryption, keeping tamper detection independent of encryption.
- **Honest limitation**: Unlike full-file `SQLCipher` page encryption, SQLite schema metadata and unencrypted index columns (`run_id`, `timestamp_utc`, `event_type`, `status`) remain readable in the `.db` file.

## 2. Key Management Rules

1. **Never hardcode keys** in source code.
2. **Never store keys beside the `.db` file** (e.g., never place `aegis.key` next to `aegis_monitoring.db`).
3. Supply keys via:
   - Environment variable `AEGIS_DB_KEY` (generated via `generate_key()`), or
   - A restricted external key path (e.g., `%LOCALAPPDATA%\AEGIS\keys\master.key` with NTFS ACLs restricted to the service/user).

## 3. Key Rotation & Legacy Migration

- **Migrate existing plaintext DB**: Open `SQLiteMonitoringStore(db_path, cipher=PayloadCipher(key))` and call `store.encrypt_existing_records()`.
- **Rotate keys**: Initialize `PayloadCipher(new_key, old_key)` and call `store.rotate_encryption_key(new_key)` to re-encrypt all records atomically in a transaction.
- **Backup & Restore**: Copy both the `.db` file and securely back up the external key separately; restoring requires the matching key (wrong key raises `EncryptionKeyError`).
