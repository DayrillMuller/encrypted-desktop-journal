"""Local filesystem persistence for the encrypted journal.

This module demonstrates defensive Python file handling:
- **``pathlib.Path``** for cross-platform path construction instead of brittle
  string concatenation.
- **Context managers (``with open(...)`` / ``with zipfile.ZipFile(...)``)** to
  guarantee file descriptors and archive handles are flushed and closed cleanly.
- **Atomic file writes** (write to a same-directory ``.tmp`` file -> ``flush()``
  -> ``os.fsync()`` -> ``Path.replace()``) so power loss or crashes never leave
  half-written, corrupted JSON files on disk.
- **Restrictive POSIX permissions** (``0o700`` on the vault directory, ``0o600``
  on vault/entry/backup files) for defense-in-depth on multi-user systems.
- **Per-file corruption isolation** during loading so a single tampered or
  malformed entry never blocks the rest of the journal from opening.
- **Staged atomic master-password rotation** and **validated encrypted backup
  export/restore** with path-traversal protection.
"""

from __future__ import annotations

import json
import os
import secrets
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from cryptography.fernet import InvalidToken

from journal_app.crypto import (
    DEFAULT_PBKDF2_ITERATIONS,
    SALT_SIZE_BYTES,
    DecryptionError,
    create_vault_metadata,
    decrypt_entry_payload,
    encrypt_entry_payload,
    reencrypt_entry_payload,
    verify_vault_password,
)

# Environment variable allowing automated tests or power users to relocate the vault.
JOURNAL_DIR_ENV_VAR: str = "JOURNAL_DIR"
DEFAULT_JOURNAL_DIR_NAME: str = ".encrypted_journal"
VAULT_FILENAME: str = "vault.json"
ENTRY_SCHEMA_VERSION: int = 1
CORRUPTED_ENTRY_TITLE: str = "[Corrupted / Tampered Entry]"

# Restrictive POSIX permission modes (owner-only read/write/traverse).
POSIX_DIR_MODE: int = 0o700
POSIX_FILE_MODE: int = 0o600


class StorageError(Exception):
    """Base exception for local journal storage errors."""


@dataclass(slots=True)
class JournalEntry:
    """In-memory representation of a decrypted (or isolated corrupted) entry."""

    filename: str
    title: str
    body: str
    created_at: str
    updated_at: str
    is_corrupted: bool = False
    error_detail: str = ""


@dataclass(slots=True)
class RestoreResult:
    """Summary returned after restoring encrypted entries from a ``.zip`` backup."""

    restored: int
    skipped: int
    total: int
    salt_matches: bool = True


def _is_posix() -> bool:
    """Return ``True`` when running on a POSIX operating system."""
    return os.name == "posix"


def _apply_restrictive_dir_permissions(directory: Path) -> None:
    """Set ``0o700`` on POSIX so other local OS users cannot list or access the vault.

    Why bother if the files are encrypted? Defense in depth: blocking group/other
    access prevents local users from observing entry timestamps, file counts, or
    copying ``vault.json`` for offline brute-force attempts.
    """
    if _is_posix():
        os.chmod(directory, POSIX_DIR_MODE)


def _apply_restrictive_file_permissions(file_path: Path) -> None:
    """Set ``0o600`` on POSIX so only the owning user can read or write the file."""
    if _is_posix():
        os.chmod(file_path, POSIX_FILE_MODE)


def resolve_journal_dir(base_dir: Path | str | None = None) -> Path:
    """Resolve and return the vault directory path.

    Precedence:
    1. Explicit ``base_dir`` argument (if provided).
    2. ``JOURNAL_DIR`` environment variable (ideal for isolated pytest runs).
    3. Default ``~/.encrypted_journal/`` inside the user's home directory.
    """
    if base_dir is not None:
        return Path(base_dir).expanduser()

    env_override = os.environ.get(JOURNAL_DIR_ENV_VAR)
    if env_override:
        return Path(env_override).expanduser()

    return Path.home() / DEFAULT_JOURNAL_DIR_NAME


def _write_staged_json_tmp(target_path: Path, data: dict[str, Any]) -> Path:
    """Write ``data`` to a unique same-directory ``.tmp`` file, fsync, and chmod.

    Returns the staged temporary ``Path`` ready for an atomic ``Path.replace()``.
    Separating staging from replacement allows both single-file atomic writes and
    multi-file staged operations (such as master password rotation) to share the
    exact same crash-safe durability guarantees.
    """
    target_path = Path(target_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    _apply_restrictive_dir_permissions(target_path.parent)

    # Place the temporary file in the same directory so Path.replace() never fails
    # with EXDEV (cross-device link) and remains an atomic rename operation.
    tmp_path = target_path.with_name(
        f".{target_path.name}.{secrets.token_hex(6)}.tmp"
    )
    serialized = json.dumps(data, indent=2, ensure_ascii=False) + "\n"

    try:
        with open(tmp_path, mode="w", encoding="utf-8") as tmp_file:
            # Restrict permissions immediately after creation on POSIX so data is
            # never readable by other local users even briefly during writing.
            _apply_restrictive_file_permissions(tmp_path)
            tmp_file.write(serialized)
            # Push buffered bytes out of Python into OS kernel buffers.
            tmp_file.flush()
            # Force the operating system to flush kernel buffers to stable storage.
            os.fsync(tmp_file.fileno())
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    return tmp_path


def atomic_write_json(target_path: Path, data: dict[str, Any]) -> None:
    """Atomically write a JSON-serializable dictionary to ``target_path``.

    Why atomic writes matter:
    Opening ``target_path`` directly with ``"w"`` truncates the existing file
    immediately. If the application crashes, loses power, or runs out of disk
    space mid-write, the previous version of the note is permanently lost and
    replaced with truncated, unreadable JSON.

    How this prevents corruption:
    1. Stage the full JSON payload into a same-directory ``.tmp`` file with
       ``0o600`` permissions (POSIX), ``flush()``, and ``os.fsync()``.
    2. Atomically swap the temporary file into place using ``Path.replace()``,
       which works across both POSIX and Windows even when ``target_path`` exists.
    """
    target_path = Path(target_path)
    tmp_path = _write_staged_json_tmp(target_path, data)
    try:
        tmp_path.replace(target_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def _format_entry_filename(timestamp: datetime) -> str:
    """Build a sortable, cross-platform ``<ISO-timestamp>_<short-id>.json`` name.

    Colons are replaced with hyphens (``%Y-%m-%dT%H-%M-%S-%fZ``) because Windows
    filesystems forbid ``:`` in filenames, while preserving strict ISO-8601
    lexicographical ordering down to the microsecond.
    """
    iso_stamp = timestamp.strftime("%Y-%m-%dT%H-%M-%S-%fZ")
    short_id = secrets.token_hex(4)  # 8 lowercase hex characters
    return f"{iso_stamp}_{short_id}.json"


def _format_backup_filename(timestamp: datetime) -> str:
    """Build a timestamped backup archive filename safe on Windows and POSIX."""
    iso_stamp = timestamp.strftime("%Y-%m-%dT%H-%M-%SZ")
    return f"encrypted_journal_backup_{iso_stamp}.zip"


def _validate_archive_member_name(member_name: str) -> str:
    """Ensure a ZIP member name is a flat, safe ``.json`` filename (blocks Zip Slip).

    Why check for Zip Slip? Malicious or hand-crafted archives can include member
    names like ``../../.bashrc`` or ``C:\\Windows\\...``. Requiring a single
    flat filename segment with no path separators guarantees extraction can never
    escape the vault directory.
    """
    if not member_name or "/" in member_name or "\\" in member_name:
        raise StorageError(f"Unsafe path in backup archive: {member_name!r}")
    pure = PurePosixPath(member_name)
    if (
        pure.is_absolute()
        or ".." in pure.parts
        or len(pure.parts) != 1
        or pure.name != member_name
        or not member_name.endswith(".json")
    ):
        raise StorageError(f"Unsafe or unsupported archive entry: {member_name!r}")
    return member_name


def _validate_entry_envelope(filename: str, envelope: Any) -> dict[str, Any]:
    """Validate that a parsed JSON object matches the encrypted entry envelope schema."""
    if not isinstance(envelope, dict):
        raise StorageError(f"Entry file {filename!r} is not a JSON object.")
    for field in ("created_at", "updated_at", "ciphertext"):
        value = envelope.get(field)
        if not isinstance(value, str) or not value:
            raise StorageError(
                f"Entry file {filename!r} is missing valid string field {field!r}."
            )
    return envelope


class JournalStorage:
    """Manages vault metadata, encrypted journal entries, backups, and re-keying."""

    def __init__(self, base_dir: Path | str | None = None) -> None:
        self.base_dir: Path = resolve_journal_dir(base_dir)
        # Create the directory tree safely; exist_ok=True makes repeated startup
        # idempotent without raising FileExistsError.
        self.base_dir.mkdir(parents=True, exist_ok=True)
        _apply_restrictive_dir_permissions(self.base_dir)

    @property
    def vault_path(self) -> Path:
        """Absolute path to ``vault.json``."""
        return self.base_dir / VAULT_FILENAME

    def vault_exists(self) -> bool:
        """Return ``True`` if the vault has already been initialized."""
        return self.vault_path.is_file()

    def get_vault_security_info(self) -> dict[str, Any]:
        """Return non-sensitive vault metadata for display in the Security Info modal."""
        kdf_name = "PBKDF2-HMAC-SHA256"
        iterations = DEFAULT_PBKDF2_ITERATIONS
        if self.vault_exists():
            try:
                with open(self.vault_path, mode="r", encoding="utf-8") as vault_file:
                    meta = json.load(vault_file)
                if isinstance(meta, dict):
                    raw_kdf = str(meta.get("kdf", "PBKDF2HMAC-SHA256"))
                    kdf_name = (
                        "PBKDF2-HMAC-SHA256"
                        if raw_kdf == "PBKDF2HMAC-SHA256"
                        else raw_kdf
                    )
                    iterations = int(meta.get("iterations", DEFAULT_PBKDF2_ITERATIONS))
            except (OSError, json.JSONDecodeError, ValueError, TypeError):
                pass

        return {
            "vault_dir": str(self.base_dir),
            "note_count": len(self._iter_entry_paths(reverse=False)),
            "kdf": kdf_name,
            "iterations": iterations,
            "salt_bytes": SALT_SIZE_BYTES,
            "cipher": "Fernet (AES-128-CBC + HMAC-SHA256)",
        }

    def initialize_vault(self, password: str) -> bytes:
        """Create ``vault.json`` for a new master password and return the derived key.

        Raises:
            FileExistsError: If ``vault.json`` already exists in ``base_dir``.
        """
        if self.vault_exists():
            raise FileExistsError(f"Vault already exists at {self.vault_path}")

        vault_metadata, key = create_vault_metadata(password)
        atomic_write_json(self.vault_path, vault_metadata)
        return key

    def unlock_vault(self, password: str) -> bytes:
        """Read ``vault.json``, verify ``password``, and return the derived key.

        Raises:
            FileNotFoundError: If ``vault.json`` does not exist.
            InvalidPasswordError: If the password is incorrect or the vault is invalid.
        """
        if not self.vault_exists():
            raise FileNotFoundError(f"No vault found at {self.vault_path}")

        with open(self.vault_path, mode="r", encoding="utf-8") as vault_file:
            vault_metadata = json.load(vault_file)

        return verify_vault_password(password, vault_metadata)

    def _resolve_entry_path(self, filename: str) -> Path:
        """Resolve an entry filename safely inside ``base_dir`` (blocks traversal)."""
        if (
            not filename
            or filename == VAULT_FILENAME
            or Path(filename).name != filename
            or not filename.endswith(".json")
        ):
            raise StorageError(f"Invalid journal entry filename: {filename!r}")

        candidate = (self.base_dir / filename).resolve()
        if candidate.parent != self.base_dir.resolve():
            raise StorageError(f"Path traversal detected for filename: {filename!r}")
        return candidate

    def _iter_entry_paths(self, reverse: bool = False) -> list[Path]:
        """Return all entry ``.json`` paths (excluding ``vault.json``), sorted."""
        entry_paths = [
            path
            for path in self.base_dir.glob("*.json")
            if path.is_file() and path.name != VAULT_FILENAME
        ]
        # Filenames begin with a UTC ISO-8601 timestamp, so sorting by name
        # naturally orders entries chronologically.
        entry_paths.sort(key=lambda path: path.name, reverse=reverse)
        return entry_paths

    def create_entry(self, title: str, body: str, key: bytes) -> JournalEntry:
        """Encrypt and atomically persist a new journal entry file."""
        now = _utc_now()
        iso_now = now.isoformat()
        filename = _format_entry_filename(now)
        entry_path = self._resolve_entry_path(filename)

        ciphertext = encrypt_entry_payload(title=title, body=body, key=key)
        envelope: dict[str, Any] = {
            "version": ENTRY_SCHEMA_VERSION,
            "created_at": iso_now,
            "updated_at": iso_now,
            "ciphertext": ciphertext,
        }
        atomic_write_json(entry_path, envelope)

        return JournalEntry(
            filename=filename,
            title=title,
            body=body,
            created_at=iso_now,
            updated_at=iso_now,
        )

    def update_entry(
        self,
        filename: str,
        title: str,
        body: str,
        key: bytes,
    ) -> JournalEntry:
        """Re-encrypt and atomically overwrite an existing journal entry file.

        Preserves the original filename and ``created_at`` timestamp while
        advancing ``updated_at`` and generating a freshly encrypted ciphertext.
        """
        entry_path = self._resolve_entry_path(filename)
        if not entry_path.is_file():
            raise FileNotFoundError(f"Journal entry not found: {filename}")

        with open(entry_path, mode="r", encoding="utf-8") as entry_file:
            existing = json.load(entry_file)

        created_at = str(existing.get("created_at") or _utc_now().isoformat())
        updated_at = _utc_now().isoformat()
        ciphertext = encrypt_entry_payload(title=title, body=body, key=key)

        envelope: dict[str, Any] = {
            "version": ENTRY_SCHEMA_VERSION,
            "created_at": created_at,
            "updated_at": updated_at,
            "ciphertext": ciphertext,
        }
        atomic_write_json(entry_path, envelope)

        return JournalEntry(
            filename=filename,
            title=title,
            body=body,
            created_at=created_at,
            updated_at=updated_at,
        )

    def read_entry(self, filename: str, key: bytes) -> JournalEntry:
        """Read and decrypt a single journal entry file from disk."""
        entry_path = self._resolve_entry_path(filename)
        if not entry_path.is_file():
            raise FileNotFoundError(f"Journal entry not found: {filename}")

        with open(entry_path, mode="r", encoding="utf-8") as entry_file:
            envelope = _validate_entry_envelope(filename, json.load(entry_file))

        payload = decrypt_entry_payload(ciphertext=envelope["ciphertext"], key=key)
        return JournalEntry(
            filename=filename,
            title=payload["title"],
            body=payload["body"],
            created_at=envelope["created_at"],
            updated_at=envelope["updated_at"],
        )

    def load_entries(self, key: bytes, reverse: bool = False) -> list[JournalEntry]:
        """Load and decrypt all entries chronologically, isolating corrupted files.

        Why per-file error isolation?
        If a single note file on disk is truncated, manually edited, or encrypted
        with a mismatched key, catching ``InvalidToken`` / ``DecryptionError`` /
        ``json.JSONDecodeError`` / ``StorageError`` per file ensures the user can
        still unlock and access every healthy note while clearly spotting the
        damaged file as ``[Corrupted / Tampered Entry]``.

        Args:
            key: Active Fernet key derived from the unlocked vault.
            reverse: When ``False`` (default), returns entries in ascending
                chronological order (oldest first). Pass ``True`` for newest-first.
        """
        entries: list[JournalEntry] = []
        for path in self._iter_entry_paths(reverse=reverse):
            try:
                entries.append(self.read_entry(path.name, key=key))
            except (
                DecryptionError,
                InvalidToken,
                json.JSONDecodeError,
                StorageError,
                OSError,
                UnicodeDecodeError,
            ) as exc:
                # Best-effort timestamp recovery from valid JSON headers or mtime.
                created_at = ""
                updated_at = ""
                try:
                    raw = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        created_at = str(raw.get("created_at") or "")
                        updated_at = str(raw.get("updated_at") or "")
                except Exception:
                    pass
                if not created_at:
                    try:
                        mtime = datetime.fromtimestamp(
                            path.stat().st_mtime, tz=timezone.utc
                        ).isoformat()
                        created_at = mtime
                        updated_at = mtime
                    except OSError:
                        pass

                entries.append(
                    JournalEntry(
                        filename=path.name,
                        title=CORRUPTED_ENTRY_TITLE,
                        body="",
                        created_at=created_at,
                        updated_at=updated_at,
                        is_corrupted=True,
                        error_detail=str(exc),
                    )
                )
        return entries

    def list_entries(self, key: bytes, reverse: bool = False) -> list[JournalEntry]:
        """Alias for :meth:`load_entries` preserving backwards compatibility."""
        return self.load_entries(key=key, reverse=reverse)

    def delete_entry(self, filename: str) -> None:
        """Permanently delete a journal entry file from disk."""
        entry_path = self._resolve_entry_path(filename)
        if not entry_path.is_file():
            raise FileNotFoundError(f"Journal entry not found: {filename}")
        entry_path.unlink()

    def export_encrypted_backup(
        self,
        destination: Path | str | None = None,
    ) -> Path:
        """Bundle ``vault.json`` and all encrypted entry files into a ``.zip`` archive.

        Why this preserves end-to-end encryption:
        The backup copies the raw encrypted JSON files verbatim from disk into a
        compressed archive without ever decrypting them or needing the master key.
        Using ``arcname=path.name`` avoids leaking local filesystem directory paths
        inside the archive metadata, and writing via a same-directory ``.tmp`` file
        plus ``Path.replace()`` ensures interrupted exports never leave partial zips.

        Args:
            destination: Optional target ``.zip`` file path or target directory.
                Defaults to a timestamped archive inside ``base_dir``.

        Returns:
            Resolved ``Path`` of the created ``.zip`` backup archive.
        """
        if not self.vault_exists():
            raise FileNotFoundError(f"No vault found at {self.vault_path}")

        default_name = _format_backup_filename(_utc_now())
        if destination is None:
            archive_path = self.base_dir / default_name
        else:
            dest_path = Path(destination).expanduser()
            if dest_path.is_dir() or dest_path.suffix.lower() != ".zip":
                archive_path = dest_path / default_name
            else:
                archive_path = dest_path

        archive_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_archive = archive_path.with_name(
            f".{archive_path.name}.{secrets.token_hex(6)}.tmp"
        )

        files_to_bundle = [self.vault_path, *self._iter_entry_paths(reverse=False)]

        try:
            with open(tmp_archive, mode="wb") as raw_handle:
                _apply_restrictive_file_permissions(tmp_archive)
                with zipfile.ZipFile(
                    raw_handle,
                    mode="w",
                    compression=zipfile.ZIP_DEFLATED,
                ) as zf:
                    for source_path in files_to_bundle:
                        # Store only the filename (arcname) so host paths stay private.
                        zf.write(source_path, arcname=source_path.name)
                raw_handle.flush()
                os.fsync(raw_handle.fileno())

            tmp_archive.replace(archive_path)
        except BaseException:
            tmp_archive.unlink(missing_ok=True)
            raise

        return archive_path

    def restore_encrypted_backup(
        self,
        archive_path: Path | str,
    ) -> RestoreResult:
        """Validate an encrypted ``.zip`` backup and atomically restore missing entries.

        Validation runs completely in memory before any file is written to disk:
        1. Rejects non-ZIP files, path-traversal member names (Zip Slip), and any
           non-JSON or nested archive members.
        2. Requires a valid ``vault.json`` containing ``salt`` and ``canary``.
        3. Validates every entry ``.json`` envelope (``created_at``, ``updated_at``,
           ``ciphertext``).
        4. Copies only non-conflicting entries (and ``vault.json`` if absent) via
           ``atomic_write_json`` so existing local entries are never overwritten.
        """
        source = Path(archive_path).expanduser()
        if not source.is_file():
            raise FileNotFoundError(f"Backup archive not found: {source}")

        validated_vault: dict[str, Any] | None = None
        validated_entries: list[tuple[str, dict[str, Any]]] = []

        try:
            with zipfile.ZipFile(source, mode="r") as zf:
                infos = [info for info in zf.infolist() if not info.is_dir()]
                if not infos:
                    raise StorageError("Backup archive is empty.")

                for info in infos:
                    safe_name = _validate_archive_member_name(info.filename)
                    try:
                        parsed = json.loads(zf.read(info).decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        raise StorageError(
                            f"Invalid JSON in backup member {safe_name!r}."
                        ) from exc

                    if safe_name == VAULT_FILENAME:
                        if (
                            not isinstance(parsed, dict)
                            or not isinstance(parsed.get("salt"), str)
                            or not isinstance(parsed.get("canary"), str)
                        ):
                            raise StorageError(
                                "Backup archive contains an invalid vault.json."
                            )
                        validated_vault = parsed
                    else:
                        validated_entries.append(
                            (safe_name, _validate_entry_envelope(safe_name, parsed))
                        )
        except zipfile.BadZipFile as exc:
            raise StorageError("Selected file is not a valid ZIP archive.") from exc

        if validated_vault is None:
            raise StorageError("Backup archive is missing vault.json.")

        # Check whether the backup belongs to the same vault salt as the active vault.
        salt_matches = True
        if self.vault_exists():
            try:
                current_vault = json.loads(self.vault_path.read_text(encoding="utf-8"))
                salt_matches = current_vault.get("salt") == validated_vault.get("salt")
            except (OSError, json.JSONDecodeError):
                salt_matches = False
        else:
            atomic_write_json(self.vault_path, validated_vault)

        restored = 0
        skipped = 0
        for filename, envelope in validated_entries:
            target_path = self._resolve_entry_path(filename)
            if target_path.exists():
                skipped += 1
                continue
            atomic_write_json(target_path, envelope)
            restored += 1

        return RestoreResult(
            restored=restored,
            skipped=skipped,
            total=len(validated_entries),
            salt_matches=salt_matches,
        )

    def rotate_master_password(
        self,
        current_password: str,
        new_password: str,
    ) -> bytes:
        """Safely rotate the vault master password using two-phase staged atomic swaps.

        Why staged rotation is critical:
        Re-encrypting files one by one in place would leave a broken "mixed-key"
        vault if the process crashed halfway through (half encrypted under the old
        key, half under the new key). Instead, this method:
        1. Verifies ``current_password`` to obtain ``old_key``.
        2. Generates a brand-new 16-byte random salt, derives ``new_key``, and
           encrypts a fresh canary for ``vault.json``.
        3. **Stage phase:** Re-encrypts *every* entry and the new ``vault.json``
           into fsynced ``.tmp`` files while capturing original bytes for rollback.
           If any entry fails to decrypt or write, all ``.tmp`` files are removed
           and zero target files are modified.
        4. **Commit phase:** Atomically swaps every staged ``.tmp`` file into place
           with ``Path.replace()``. If an OS error interrupts the swap mid-way,
           already-swapped files are rolled back to their original bytes so the
           vault stays consistent under ``old_key``.

        Returns:
            The newly derived Fernet key corresponding to ``new_password``.
        """
        if not new_password:
            raise ValueError("New master password cannot be empty.")

        old_key = self.unlock_vault(current_password)
        new_vault_metadata, new_key = create_vault_metadata(new_password)

        entry_paths = self._iter_entry_paths(reverse=False)
        staged_pairs: list[tuple[Path, Path]] = []  # (tmp_path, target_path)
        original_snapshots: dict[Path, bytes] = {}

        # Phase 1: Decrypt, re-encrypt, and fsync all staged .tmp files first.
        try:
            for entry_path in entry_paths:
                original_bytes = entry_path.read_bytes()
                original_snapshots[entry_path] = original_bytes
                envelope = _validate_entry_envelope(
                    entry_path.name,
                    json.loads(original_bytes.decode("utf-8")),
                )

                new_ciphertext = reencrypt_entry_payload(
                    ciphertext=envelope["ciphertext"],
                    old_key=old_key,
                    new_key=new_key,
                )
                new_envelope: dict[str, Any] = {
                    "version": int(envelope.get("version", ENTRY_SCHEMA_VERSION)),
                    "created_at": envelope["created_at"],
                    "updated_at": envelope["updated_at"],
                    "ciphertext": new_ciphertext,
                }
                tmp_entry = _write_staged_json_tmp(entry_path, new_envelope)
                staged_pairs.append((tmp_entry, entry_path))

            # Stage the updated vault.json (new salt + new canary) last.
            original_snapshots[self.vault_path] = self.vault_path.read_bytes()
            tmp_vault = _write_staged_json_tmp(self.vault_path, new_vault_metadata)
            staged_pairs.append((tmp_vault, self.vault_path))
        except BaseException:
            for tmp_path, _ in staged_pairs:
                tmp_path.unlink(missing_ok=True)
            raise

        # Phase 2: Commit all staged files atomically; roll back on OS failure.
        swapped_targets: list[Path] = []
        try:
            for tmp_path, target_path in staged_pairs:
                tmp_path.replace(target_path)
                swapped_targets.append(target_path)
        except BaseException:
            # Remove any unswapped .tmp files first.
            for tmp_path, _ in staged_pairs:
                tmp_path.unlink(missing_ok=True)
            # Restore any already-swapped files to their original old-key bytes.
            for target_path in swapped_targets:
                original_data = original_snapshots.get(target_path)
                if original_data is not None:
                    rollback_tmp = target_path.with_name(
                        f".{target_path.name}.{secrets.token_hex(6)}.rollback.tmp"
                    )
                    try:
                        with open(rollback_tmp, mode="wb") as rb_file:
                            _apply_restrictive_file_permissions(rollback_tmp)
                            rb_file.write(original_data)
                            rb_file.flush()
                            os.fsync(rb_file.fileno())
                        rollback_tmp.replace(target_path)
                    except BaseException:
                        rollback_tmp.unlink(missing_ok=True)
            raise

        return new_key
