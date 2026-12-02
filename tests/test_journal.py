"""Headless pytest suite covering encryption, password rotation, backups, resilience, and storage."""

from __future__ import annotations

import json
import os
import re
import stat
import time
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from journal_app.crypto import (
    MIN_PBKDF2_ITERATIONS,
    DecryptionError,
    InvalidPasswordError,
    create_vault_metadata,
    decrypt_entry_payload,
    derive_key,
    encrypt_entry_payload,
    evaluate_password_strength,
    generate_salt,
    reencrypt_entry_payload,
    verify_vault_password,
)
from journal_app.storage import (
    CORRUPTED_ENTRY_TITLE,
    JOURNAL_DIR_ENV_VAR,
    POSIX_DIR_MODE,
    POSIX_FILE_MODE,
    VAULT_FILENAME,
    JournalStorage,
    StorageError,
    atomic_write_json,
    resolve_journal_dir,
)

ENTRY_FILENAME_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{6}Z_[0-9a-f]{8}\.json$"
)


class TestCrypto:
    """Unit tests for key derivation, canary verification, strength scoring, and Fernet."""

    def test_salt_generation_is_16_bytes_and_unique(self) -> None:
        salt_a = generate_salt()
        salt_b = generate_salt()
        assert len(salt_a) == 16
        assert len(salt_b) == 16
        assert salt_a != salt_b

    def test_derive_key_rejects_low_iterations(self) -> None:
        salt = generate_salt()
        with pytest.raises(ValueError, match="iteration"):
            derive_key("my-secret-password", salt, iterations=MIN_PBKDF2_ITERATIONS - 1)

    def test_vault_metadata_never_contains_password_or_key(self) -> None:
        password = "Correct-Horse-Battery-Staple!"
        metadata, derived_key = create_vault_metadata(password)

        assert metadata["iterations"] >= MIN_PBKDF2_ITERATIONS
        serialized = json.dumps(metadata)
        assert password not in serialized
        assert derived_key.decode("ascii") not in serialized

        unlocked_key = verify_vault_password(password, metadata)
        assert unlocked_key == derived_key

    def test_wrong_password_rejected(self) -> None:
        metadata, _ = create_vault_metadata("right-password-123")

        with pytest.raises(InvalidPasswordError):
            verify_vault_password("wrong-password-123", metadata)

        with pytest.raises(InvalidPasswordError):
            verify_vault_password("", metadata)

    def test_tampered_canary_rejected(self) -> None:
        password = "vault-password"
        metadata, _ = create_vault_metadata(password)
        tampered = dict(metadata)
        canary = metadata["canary"]
        # Flip the final character of the Fernet token to simulate disk tampering.
        flipped_char = "A" if canary[-1] != "A" else "B"
        tampered["canary"] = canary[:-1] + flipped_char

        with pytest.raises(InvalidPasswordError):
            verify_vault_password(password, tampered)

    def test_entry_encryption_roundtrip_and_confidentiality(self) -> None:
        _, key = create_vault_metadata("journal-secret")
        title = "Private Medical Appointment — Dr. Alvarez"
        body = "Line 1: Confidential details.\nLine 2: Unicode check ✓ — 日本語"

        ciphertext = encrypt_entry_payload(title=title, body=body, key=key)

        # Neither title nor body may appear in plaintext inside the ciphertext.
        assert title not in ciphertext
        assert "Medical" not in ciphertext
        assert "Confidential" not in ciphertext

        # Fernet uses a fresh random IV on every encryption call.
        ciphertext_again = encrypt_entry_payload(title=title, body=body, key=key)
        assert ciphertext != ciphertext_again

        decrypted = decrypt_entry_payload(ciphertext, key)
        assert decrypted == {"title": title, "body": body}

    def test_entry_decryption_rejects_wrong_key_and_tampering(self) -> None:
        _, key_a = create_vault_metadata("password-a")
        _, key_b = create_vault_metadata("password-b")
        ciphertext = encrypt_entry_payload("Secret Title", "Secret Body", key_a)

        with pytest.raises(DecryptionError):
            decrypt_entry_payload(ciphertext, key_b)

        tampered = ciphertext[:-2] + ("AA" if not ciphertext.endswith("AA") else "BB")
        with pytest.raises(DecryptionError):
            decrypt_entry_payload(tampered, key_a)

    def test_reencrypt_entry_payload_rotates_key_and_iv(self) -> None:
        _, old_key = create_vault_metadata("old-pass")
        _, new_key = create_vault_metadata("new-pass")

        original_ct = encrypt_entry_payload("Title", "Body", old_key)
        rotated_ct = reencrypt_entry_payload(original_ct, old_key, new_key)

        assert rotated_ct != original_ct
        with pytest.raises(DecryptionError):
            decrypt_entry_payload(rotated_ct, old_key)
        assert decrypt_entry_payload(rotated_ct, new_key) == {
            "title": "Title",
            "body": "Body",
        }

    def test_password_strength_evaluator(self) -> None:
        assert evaluate_password_strength("") == ("", 0.0)
        assert evaluate_password_strength("short")[0] == "Weak"
        assert evaluate_password_strength("alllowercase")[0] == "Fair"
        assert evaluate_password_strength("Summer2026")[0] == "Fair"
        assert evaluate_password_strength("Correct-Horse-42!")[0] == "Strong"


class TestStorage:
    """Unit tests for storage, resilience, backups, restore, rotation, and permissions."""

    def test_journal_dir_env_override(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        custom_dir = tmp_path / "isolated_vault"
        monkeypatch.setenv(JOURNAL_DIR_ENV_VAR, str(custom_dir))

        assert resolve_journal_dir() == custom_dir

        storage = JournalStorage()
        assert storage.base_dir == custom_dir
        assert custom_dir.is_dir()

    def test_vault_initialize_unlock_and_wrong_password(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv(JOURNAL_DIR_ENV_VAR, str(tmp_path / "vault"))
        storage = JournalStorage()

        assert not storage.vault_exists()
        password = "super-secure-master-pass"
        created_key = storage.initialize_vault(password)
        assert storage.vault_exists()

        # Verify vault.json on disk contains neither password nor derived key.
        raw_vault_text = (storage.base_dir / VAULT_FILENAME).read_text(encoding="utf-8")
        assert password not in raw_vault_text
        assert created_key.decode("ascii") not in raw_vault_text

        # Correct password unlocks to the exact same key; wrong password fails.
        assert storage.unlock_vault(password) == created_key
        with pytest.raises(InvalidPasswordError):
            storage.unlock_vault("incorrect-pass")

    def test_entry_crud_file_format_and_chronological_sorting(
        self,
        tmp_path: Path,
    ) -> None:
        storage = JournalStorage(base_dir=tmp_path)
        key = storage.initialize_vault("journal-pass")

        first = storage.create_entry("Morning Thoughts", "Coffee and planning.", key)
        time.sleep(0.005)
        second = storage.create_entry(
            "Evening Reflection", "Shipped encrypted journal!", key
        )

        assert ENTRY_FILENAME_PATTERN.match(first.filename)
        assert ENTRY_FILENAME_PATTERN.match(second.filename)

        # Verify raw JSON envelope on disk contains timestamps + ciphertext, never plaintext.
        first_path = storage.base_dir / first.filename
        raw_text = first_path.read_text(encoding="utf-8")
        assert "Morning Thoughts" not in raw_text
        assert "Coffee and planning." not in raw_text

        envelope = json.loads(raw_text)
        assert envelope["created_at"] == first.created_at
        assert envelope["updated_at"] == first.updated_at
        assert isinstance(envelope["ciphertext"], str) and envelope["ciphertext"]

        # Chronological listing (oldest first by default, newest first when reversed).
        ascending = storage.list_entries(key)
        assert [e.filename for e in ascending] == [first.filename, second.filename]
        assert [e.title for e in ascending] == ["Morning Thoughts", "Evening Reflection"]

        descending = storage.list_entries(key, reverse=True)
        assert [e.filename for e in descending] == [second.filename, first.filename]

        # Updating preserves filename and created_at while updating updated_at & content.
        time.sleep(0.005)
        updated = storage.update_entry(
            filename=first.filename,
            title="Morning Thoughts (Edited)",
            body="Updated body content.",
            key=key,
        )
        assert updated.filename == first.filename
        assert updated.created_at == first.created_at
        assert updated.updated_at > first.updated_at

        reread = storage.read_entry(first.filename, key)
        assert reread.title == "Morning Thoughts (Edited)"
        assert reread.body == "Updated body content."

        # Deletion removes the file cleanly.
        storage.delete_entry(first.filename)
        assert not first_path.exists()
        assert [e.filename for e in storage.list_entries(key)] == [second.filename]

    def test_corrupted_and_tampered_entries_isolated_gracefully(
        self,
        tmp_path: Path,
    ) -> None:
        storage = JournalStorage(base_dir=tmp_path)
        key = storage.initialize_vault("resilient-pass")

        healthy_1 = storage.create_entry("Healthy Note 1", "Body 1", key)
        time.sleep(0.005)
        tampered = storage.create_entry("Will Be Tampered", "Body X", key)
        time.sleep(0.005)
        healthy_2 = storage.create_entry("Healthy Note 2", "Body 2", key)

        # 1) Corrupt ciphertext in the middle note (simulates bit-flip / tampering).
        tampered_path = tmp_path / tampered.filename
        tampered_data = json.loads(tampered_path.read_text(encoding="utf-8"))
        ct = tampered_data["ciphertext"]
        tampered_data["ciphertext"] = ct[:-2] + ("AA" if not ct.endswith("AA") else "BB")
        tampered_path.write_text(json.dumps(tampered_data), encoding="utf-8")

        # 2) Drop a truncated/invalid JSON file into the vault directory.
        bad_json_path = tmp_path / "2026-12-02T00-00-00-000000Z_deadbeef.json"
        bad_json_path.write_text("{not valid json", encoding="utf-8")

        # 3) Drop a JSON object missing the required ciphertext envelope key.
        missing_fields_path = tmp_path / "2026-12-02T00-00-01-000000Z_cafebabe.json"
        missing_fields_path.write_text(json.dumps({"created_at": "2026-12-02T00:00:01Z"}), encoding="utf-8")

        loaded = storage.load_entries(key)
        by_name = {entry.filename: entry for entry in loaded}

        # Healthy entries still decrypt cleanly.
        assert not by_name[healthy_1.filename].is_corrupted
        assert by_name[healthy_1.filename].title == "Healthy Note 1"
        assert by_name[healthy_1.filename].body == "Body 1"

        assert not by_name[healthy_2.filename].is_corrupted
        assert by_name[healthy_2.filename].title == "Healthy Note 2"
        assert by_name[healthy_2.filename].body == "Body 2"

        # All three damaged files are isolated with the warning sentinel title.
        for broken_name in (tampered.filename, bad_json_path.name, missing_fields_path.name):
            broken_entry = by_name[broken_name]
            assert broken_entry.is_corrupted is True
            assert broken_entry.title == CORRUPTED_ENTRY_TITLE
            assert broken_entry.error_detail

    def test_path_traversal_rejected(self, tmp_path: Path) -> None:
        storage = JournalStorage(base_dir=tmp_path)
        with pytest.raises(StorageError):
            storage.delete_entry("../outside.json")
        with pytest.raises(StorageError):
            storage.delete_entry(VAULT_FILENAME)

    def test_atomic_write_calls_fsync_and_leaves_no_tmp_files(
        self,
        tmp_path: Path,
    ) -> None:
        target = tmp_path / "entry.json"
        fsync_calls: list[int] = []
        real_fsync = os.fsync

        def spy_fsync(fd: int) -> None:
            fsync_calls.append(fd)
            real_fsync(fd)

        with patch("journal_app.storage.os.fsync", side_effect=spy_fsync):
            atomic_write_json(target, {"status": "ok", "count": 1})

        assert len(fsync_calls) == 1
        assert json.loads(target.read_text(encoding="utf-8")) == {
            "status": "ok",
            "count": 1,
        }
        assert list(tmp_path.glob("*.tmp")) == []

    def test_atomic_write_preserves_original_file_on_crash(
        self,
        tmp_path: Path,
    ) -> None:
        target = tmp_path / "important.json"
        original_payload = {"title": "original", "version": 1}
        atomic_write_json(target, original_payload)

        with patch(
            "journal_app.storage.os.fsync",
            side_effect=OSError("Simulated disk I/O crash"),
        ):
            with pytest.raises(OSError, match="Simulated disk I/O crash"):
                atomic_write_json(target, {"title": "corrupted-new", "version": 2})

        assert json.loads(target.read_text(encoding="utf-8")) == original_payload
        assert list(tmp_path.glob("*.tmp")) == []

    def test_master_password_rotation_reencrypts_all_entries_and_rejects_old(
        self,
        tmp_path: Path,
    ) -> None:
        storage = JournalStorage(base_dir=tmp_path)
        old_password = "original-master-password"
        new_password = "rotated-master-password-2026"

        old_key = storage.initialize_vault(old_password)
        first = storage.create_entry("Entry One", "First historical secret.", old_key)
        time.sleep(0.005)
        second = storage.create_entry("Entry Two", "Second historical secret.", old_key)

        old_vault_meta = json.loads(storage.vault_path.read_text(encoding="utf-8"))

        with pytest.raises(InvalidPasswordError):
            storage.rotate_master_password("wrong-current", new_password)

        new_key = storage.rotate_master_password(old_password, new_password)
        assert new_key != old_key

        new_vault_meta = json.loads(storage.vault_path.read_text(encoding="utf-8"))
        assert new_vault_meta["salt"] != old_vault_meta["salt"]
        with pytest.raises(InvalidPasswordError):
            storage.unlock_vault(old_password)

        assert storage.unlock_vault(new_password) == new_key
        entries = storage.list_entries(new_key)
        assert [(e.filename, e.title, e.body, e.created_at) for e in entries] == [
            (first.filename, first.title, first.body, first.created_at),
            (second.filename, second.title, second.body, second.created_at),
        ]
        assert list(tmp_path.glob("*.tmp")) == []

    def test_master_password_rotation_rolls_back_on_mid_commit_failure(
        self,
        tmp_path: Path,
    ) -> None:
        storage = JournalStorage(base_dir=tmp_path)
        old_password = "steady-old-password"
        old_key = storage.initialize_vault(old_password)
        entry_a = storage.create_entry("Alpha", "Content A", old_key)
        time.sleep(0.005)
        entry_b = storage.create_entry("Beta", "Content B", old_key)

        real_replace = Path.replace
        replace_count = 0

        def flaky_replace(self_path: Path, target: Path) -> Path:
            nonlocal replace_count
            replace_count += 1
            if replace_count == 2 and not self_path.name.endswith(".rollback.tmp"):
                raise OSError("Simulated mid-rotation crash")
            return real_replace(self_path, target)

        with patch.object(Path, "replace", flaky_replace):
            with pytest.raises(OSError, match="Simulated mid-rotation crash"):
                storage.rotate_master_password(old_password, "aborted-new-password")

        recovered_key = storage.unlock_vault(old_password)
        entries = storage.list_entries(recovered_key)
        assert [(e.filename, e.title, e.body) for e in entries] == [
            (entry_a.filename, "Alpha", "Content A"),
            (entry_b.filename, "Beta", "Content B"),
        ]
        assert list(tmp_path.glob("*.tmp")) == []

    def test_encrypted_zip_backup_export_and_non_destructive_restore(
        self,
        tmp_path: Path,
    ) -> None:
        vault_dir = tmp_path / "vault"
        backup_dir = tmp_path / "backups"

        storage = JournalStorage(base_dir=vault_dir)
        password = "backup-master-password"
        key = storage.initialize_vault(password)
        entry_kept = storage.create_entry("Kept Note", "Original kept body.", key)
        time.sleep(0.005)
        entry_deleted = storage.create_entry(
            "Deleted Secret", "Recover me from backup!", key
        )

        archive_path = storage.export_encrypted_backup(backup_dir)
        assert archive_path.is_file()
        assert archive_path.suffix == ".zip"
        assert zipfile.is_zipfile(archive_path)

        # Confirm every archived file remains encrypted ciphertext (zero plaintext).
        with zipfile.ZipFile(archive_path, mode="r") as zf:
            names = sorted(zf.namelist())
            assert names == sorted([VAULT_FILENAME, entry_kept.filename, entry_deleted.filename])
            for member_name in names:
                raw_content = zf.read(member_name).decode("utf-8")
                assert password not in raw_content
                assert key.decode("ascii") not in raw_content
                assert "Kept Note" not in raw_content
                assert "Deleted Secret" not in raw_content
                assert "Recover me from backup!" not in raw_content

        # Edit the kept note locally, delete the second note, and create a brand-new note.
        storage.update_entry(entry_kept.filename, "Kept Note (Newer)", "Newer local edit.", key)
        storage.delete_entry(entry_deleted.filename)
        time.sleep(0.005)
        entry_new = storage.create_entry("Created After Backup", "Fresh note.", key)

        # Restore should recover only the deleted entry while preserving existing notes.
        result = storage.restore_encrypted_backup(archive_path)
        assert result.restored == 1
        assert result.skipped == 1
        assert result.total == 2
        assert result.salt_matches is True

        restored_entries = {e.filename: e for e in storage.load_entries(key)}
        assert set(restored_entries.keys()) == {
            entry_kept.filename,
            entry_deleted.filename,
            entry_new.filename,
        }
        assert restored_entries[entry_kept.filename].title == "Kept Note (Newer)"
        assert restored_entries[entry_kept.filename].body == "Newer local edit."
        assert restored_entries[entry_deleted.filename].title == "Deleted Secret"
        assert restored_entries[entry_deleted.filename].body == "Recover me from backup!"
        assert restored_entries[entry_new.filename].title == "Created After Backup"

    def test_restore_rejects_path_traversal_and_invalid_archives(
        self,
        tmp_path: Path,
    ) -> None:
        storage = JournalStorage(base_dir=tmp_path / "vault")
        storage.initialize_vault("pass-123")

        # Zip Slip path traversal attempt must be rejected before writing anything.
        evil_zip = tmp_path / "evil.zip"
        with zipfile.ZipFile(evil_zip, mode="w") as zf:
            zf.writestr(VAULT_FILENAME, json.dumps({"salt": "abc", "canary": "def"}))
            zf.writestr("../escape.json", json.dumps({
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
                "ciphertext": "abc",
            }))

        with pytest.raises(StorageError, match="Unsafe path"):
            storage.restore_encrypted_backup(evil_zip)
        assert not (tmp_path / "escape.json").exists()

        # Archive missing vault.json must also be rejected.
        no_vault_zip = tmp_path / "no_vault.zip"
        with zipfile.ZipFile(no_vault_zip, mode="w") as zf:
            zf.writestr("2026-01-01T00-00-00-000000Z_12345678.json", json.dumps({
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
                "ciphertext": "abc",
            }))

        with pytest.raises(StorageError, match="missing vault.json"):
            storage.restore_encrypted_backup(no_vault_zip)

    @pytest.mark.skipif(
        os.name != "posix",
        reason="POSIX 0o700/0o600 permission bits are not enforced on Windows.",
    )
    def test_posix_restrictive_permissions_enforced(self, tmp_path: Path) -> None:
        vault_dir = tmp_path / "posix_vault"
        storage = JournalStorage(base_dir=vault_dir)
        key = storage.initialize_vault("posix-pass")
        entry = storage.create_entry("POSIX Secret", "Locked down mode bits.", key)
        backup_path = storage.export_encrypted_backup(tmp_path / "backup.zip")

        assert stat.S_IMODE(vault_dir.stat().st_mode) == POSIX_DIR_MODE
        assert stat.S_IMODE(storage.vault_path.stat().st_mode) == POSIX_FILE_MODE
        assert (
            stat.S_IMODE((vault_dir / entry.filename).stat().st_mode)
            == POSIX_FILE_MODE
        )
        assert stat.S_IMODE(backup_path.stat().st_mode) == POSIX_FILE_MODE

    def test_posix_chmod_hooks_invoked_with_0700_and_0600(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Verify permission helpers call os.chmod with 0o700/0o600 when POSIX."""
        chmod_calls: list[tuple[Path, int]] = []

        def spy_chmod(path: Path | str, mode: int) -> None:
            chmod_calls.append((Path(path), mode))

        monkeypatch.setattr("journal_app.storage._is_posix", lambda: True)
        monkeypatch.setattr("journal_app.storage.os.chmod", spy_chmod)

        vault_dir = tmp_path / "simulated_posix_vault"
        storage = JournalStorage(base_dir=vault_dir)
        key = storage.initialize_vault("simulated-pass")
        storage.create_entry("Note", "Body", key)
        storage.export_encrypted_backup(tmp_path / "backup.zip")

        dir_modes = [mode for path, mode in chmod_calls if path == vault_dir]
        file_modes = [mode for path, mode in chmod_calls if path != vault_dir]

        assert dir_modes and all(mode == POSIX_DIR_MODE for mode in dir_modes)
        assert file_modes and all(mode == POSIX_FILE_MODE for mode in file_modes)
