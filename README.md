# Encrypted Desktop Journal

A calm, local-first desktop journal built in Python with `customtkinter` and `cryptography`. Every note title and body is authenticated and encrypted locally before touching disk—with zero cloud dependencies, zero plaintext indexes, and crash-safe atomic storage.

---

## Key Features

- **Local-First Strong Cryptography:** Derives a 32-byte key from your master password using **PBKDF2-HMAC-SHA256** (`480,000` iterations + 16-byte CSPRNG salt) and encrypts each note's `{title, body}` payload with **Fernet** (`AES-128-CBC` + `HMAC-SHA256` authenticated encryption).
- **Zero-Secret Vault Verification:** Verifies your master password on unlock via an encrypted canary in `vault.json`—neither your password nor the derived key is ever written to disk.
- **Crash-Safe Atomic Persistence:** Writes every note to an individual `<ISO-timestamp>_<short-id>.json` file using same-directory `.tmp` staging, `flush()`, `os.fsync()`, and `Path.replace()`, plus POSIX `0o700`/`0o600` permissions on macOS and Linux.
- **Per-File Resilience:** Corrupted or tampered entry files are isolated as `[Corrupted / Tampered Entry]` warning items in the sidebar without blocking healthy notes from opening.
- **Instant In-Memory Search:** Real-time filtering across decrypted titles and bodies purely in RAM—never writing plaintext search indexes to disk.
- **Encrypted Backup & Non-Destructive Restore:** Export `vault.json` and all encrypted entry files verbatim into a timestamped `.zip` archive, and restore missing entries later with Zip Slip path-traversal validation.
- **Two-Phase Master Password Rotation:** Re-keys the vault with a fresh 16-byte salt by staging all re-encrypted entries first and rolling back automatically if an interruption occurs.
- **Distraction-Free Writing & Privacy Hygiene:** Light/Dark dual-mode document canvas, Focus mode, live word/character counter, undo/redo, 4-space `Tab`, smart bullet/numbered lists, dirty-state unsaved guard, live password strength meter, explicit password field scrubbing, `ⓘ` Vault Security Info modal, and 5-minute idle auto-lock.

---

## Visual Preview

![Encrypted Desktop Journal Screenshot](docs/screenshot.png)

---

## Security & File Architecture

### Vault Verification Without Storing Secrets (`vault.json`)
When you create a vault, `journal_app/crypto.py` generates a cryptographically secure 16-byte salt via `os.urandom(16)` and derives a 32-byte URL-safe Base64 key via `PBKDF2HMAC` (`SHA-256`, `480,000` iterations). It encrypts a known verification canary (`"VAULT_VERIFIED"`) with that key and persists **only** the Base64 salt, KDF metadata, and encrypted canary in `vault.json`. On unlock, the app re-derives the key and authenticates the canary; any wrong password or tampered byte raises `InvalidPasswordError` without ever storing a password hash or key on disk.

### Atomic Individual JSON Storage (`~/.encrypted_journal/`)
All files live in `~/.encrypted_journal/` (overridable via the `JOURNAL_DIR` environment variable for testing):

- Each entry is stored as `<ISO-timestamp>_<short-id>.json` containing plaintext UTC timestamps (`created_at`, `updated_at`) and a single Fernet `ciphertext` token encrypting both `title` and `body`.
- Every write goes through `atomic_write_json()`: write to a unique same-directory `.tmp` file inside a `with open(...)` context manager → tighten POSIX mode to `0o600` → `flush()` → `os.fsync()` → atomic `Path.replace()` into the target filename. Power loss or mid-write crashes leave the previous version untouched.

### Repository Layout

```text
.
├── journal_app/
│   ├── __init__.py     # Package metadata
│   ├── crypto.py       # PBKDF2-HMAC-SHA256 KDF, canary verification, Fernet encryption & strength meter
│   ├── storage.py      # pathlib storage, atomic writes, POSIX perms, backups/restore & staged rotation
│   └── gui.py          # Two-tone Light/Dark CustomTkinter UI, Focus mode, smart lists & idle auto-lock
├── tests/
│   └── test_journal.py # Headless pytest suite (crypto, atomic writes, corruption, backups & rotation)
├── docs/
│   └── screenshot.png  # Application screenshot preview
├── main.py                # Desktop GUI entry point
├── build.py               # Cross-platform PyInstaller build & release packager
├── requirements.txt       # Pinned runtime and test dependencies
├── requirements-build.txt # Build dependencies (includes PyInstaller)
├── LICENSE                # MIT License
└── README.md
```

---

## Quickstart & Testing

### 1. Create a Virtual Environment & Install Dependencies

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Launch the Desktop App

```bash
python main.py
```

### 3. Run the Headless Test Suite

No display server is required to run the full crypto and storage test suite:

```bash
pytest -v
```

---

## Building Standalone Binaries

You can package the application into a standalone desktop bundle for GitHub Releases using PyInstaller. Because PyInstaller builds natively for the host operating system, run the build on Windows for `.exe` bundles, macOS for `.app` bundles, or Linux for Linux binaries.

1. Install the build dependencies inside your virtual environment:

```bash
pip install -r requirements-build.txt
```

2. Run the cross-platform build script:

```bash
# Recommended: fast-startup windowed folder bundle (--onedir)
python build.py

# Optional: single-file windowed executable (--onefile)
python build.py --onefile
```

3. Locate the packaged release archive in `release/`:

```text
release/EncryptedJournal-v1.0.0-<platform>-<arch>.zip
```

The build automatically bundles all `customtkinter` themes and JSON assets (`--collect-all customtkinter`), and the local vault always resolves safely to `~/.encrypted_journal/` (or `JOURNAL_DIR`) inside frozen binaries.

---

## Keyboard Shortcuts

| Action | Windows / Linux | macOS |
| :--- | :--- | :--- |
| Save current entry | `Ctrl+S` | `Cmd+S` |
| Create new entry | `Ctrl+N` | `Cmd+N` |
| Lock vault immediately | `Ctrl+L` | `Cmd+L` |
| Toggle Focus mode (hide/show sidebar) | `Ctrl+Shift+F` | `Cmd+Shift+F` |
| Undo in note body | `Ctrl+Z` | `Cmd+Z` |
| Redo in note body | `Ctrl+Y` / `Ctrl+Shift+Z` | `Cmd+Shift+Z` / `Cmd+Y` |
| Insert 4 spaces in note body | `Tab` | `Tab` |
| Continue / clear bullet or numbered list | `Return` | `Return` |
| Submit password on Lock / Setup screen | `Return` | `Return` |

---

## License

Released under the [MIT License](LICENSE).
