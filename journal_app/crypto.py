"""Cryptographic primitives for the local encrypted journal vault.

This module wraps the audited ``cryptography`` library to provide:
1. **Password-based key derivation (PBKDF2-HMAC-SHA256)** with a random per-vault
   salt and high iteration count to resist rainbow tables and brute-force attacks.
2. **Zero-secret password verification** via an encrypted canary string stored in
   ``vault.json``—neither the master password nor the derived key is ever written
   to disk.
3. **Authenticated symmetric encryption (Fernet)** combining AES-128-CBC for
   confidentiality with HMAC-SHA256 for integrity and authenticity, ensuring that
   both journal titles and bodies remain confidential and tamper-evident on disk.
"""

from __future__ import annotations

import base64
import hmac
import json
import os
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# 16 bytes (128 bits) of cryptographically secure randomness prevents precomputed
# rainbow-table attacks and ensures identical passwords produce distinct keys.
SALT_SIZE_BYTES: int = 16

# 32 raw bytes Base64-encode into the 44-character URL-safe key expected by Fernet
# (16 bytes for AES-128 encryption + 16 bytes for HMAC-SHA256 authentication).
DERIVED_KEY_LENGTH_BYTES: int = 32

# Key stretching slows down offline dictionary and brute-force guessing attacks.
# 480,000+ iterations of PBKDF2-HMAC-SHA256 aligns with modern security guidance
# while keeping interactive unlock times well under a second.
MIN_PBKDF2_ITERATIONS: int = 480_000
DEFAULT_PBKDF2_ITERATIONS: int = 480_000

# Known plaintext sentinel ("canary") encrypted at vault creation time.
# Successfully decrypting and matching this string proves the user entered the
# correct master password without ever storing a password hash or key on disk.
VAULT_VERIFICATION_CANARY: str = "VAULT_VERIFIED"
VAULT_SCHEMA_VERSION: int = 1


class CryptoError(Exception):
    """Base exception for all cryptographic failures in the journal."""


class InvalidPasswordError(CryptoError):
    """Raised when a master password fails to unlock the vault canary."""


class DecryptionError(CryptoError):
    """Raised when an encrypted entry cannot be authenticated or decoded."""


def generate_salt(length: int = SALT_SIZE_BYTES) -> bytes:
    """Generate a cryptographically secure random salt using the OS CSPRNG.

    Why ``os.urandom``? Unlike Python's ``random`` module (which uses a predictable
    Mersenne Twister PRNG), ``os.urandom`` pulls entropy directly from the operating
    system's cryptographic random number generator.
    """
    if length < SALT_SIZE_BYTES:
        raise ValueError(f"Salt length must be at least {SALT_SIZE_BYTES} bytes.")
    return os.urandom(length)


def derive_key(
    password: str,
    salt: bytes,
    iterations: int = DEFAULT_PBKDF2_ITERATIONS,
) -> bytes:
    """Derive a Fernet-compatible key from a user password and random salt.

    Why PBKDF2-HMAC-SHA256?
    - Human passwords have low entropy and cannot be used directly as AES keys.
    - Combining the password with a unique ``salt`` defeats precomputed rainbow tables.
    - Repeating the HMAC-SHA256 compression function ``iterations`` times ("key
      stretching") makes every brute-force guess computationally expensive.

    Returns:
        URL-safe Base64-encoded 32-byte key suitable for ``cryptography.fernet.Fernet``.
    """
    if not password:
        raise ValueError("Master password cannot be empty.")
    if len(salt) < SALT_SIZE_BYTES:
        raise ValueError(f"Salt must be at least {SALT_SIZE_BYTES} bytes.")
    if iterations < MIN_PBKDF2_ITERATIONS:
        raise ValueError(
            f"PBKDF2 iteration count must be at least {MIN_PBKDF2_ITERATIONS}."
        )

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=DERIVED_KEY_LENGTH_BYTES,
        salt=salt,
        iterations=iterations,
    )
    # Encode the Unicode password as UTF-8 bytes before feeding it to the KDF.
    raw_key = kdf.derive(password.encode("utf-8"))
    # Fernet requires its 32-byte key to be URL-safe Base64 encoded.
    return base64.urlsafe_b64encode(raw_key)


def create_vault_metadata(
    password: str,
    iterations: int = DEFAULT_PBKDF2_ITERATIONS,
) -> tuple[dict[str, Any], bytes]:
    """Initialize a new vault configuration and return ``(vault_metadata, derived_key)``.

    Only the Base64-encoded random salt, KDF iteration count, and Fernet-encrypted
    canary token are returned for persistence in ``vault.json``. The master password
    and derived key remain exclusively in memory.
    """
    salt = generate_salt()
    key = derive_key(password, salt, iterations=iterations)

    # Encrypt the known canary string with the newly derived key. Because Fernet
    # is authenticated encryption, any wrong password or bit-flip in the canary
    # will be rejected during future unlock attempts.
    fernet = Fernet(key)
    encrypted_canary = fernet.encrypt(
        VAULT_VERIFICATION_CANARY.encode("utf-8")
    ).decode("ascii")

    vault_metadata: dict[str, Any] = {
        "version": VAULT_SCHEMA_VERSION,
        "kdf": "PBKDF2HMAC-SHA256",
        "iterations": iterations,
        "salt": base64.b64encode(salt).decode("ascii"),
        "canary": encrypted_canary,
    }
    return vault_metadata, key


def verify_vault_password(password: str, vault_metadata: dict[str, Any]) -> bytes:
    """Verify a master password against stored vault metadata and return the derived key.

    Raises:
        InvalidPasswordError: If the password is empty, wrong, or the vault metadata
            is malformed or tampered with.
    """
    if not password:
        raise InvalidPasswordError("Password cannot be empty.")

    try:
        salt = base64.b64decode(vault_metadata["salt"], validate=True)
        canary_token = str(vault_metadata["canary"]).encode("ascii")
        iterations = int(vault_metadata.get("iterations", DEFAULT_PBKDF2_ITERATIONS))
    except (KeyError, ValueError, TypeError) as exc:
        raise InvalidPasswordError("Vault metadata is corrupted or incomplete.") from exc

    try:
        key = derive_key(password, salt, iterations=iterations)
    except ValueError as exc:
        raise InvalidPasswordError("Vault parameters are invalid.") from exc

    fernet = Fernet(key)
    try:
        decrypted_canary = fernet.decrypt(canary_token).decode("utf-8")
    except (InvalidToken, UnicodeDecodeError) as exc:
        # InvalidToken fires if either the HMAC tag fails (wrong key or tampered data)
        # or the token structure is invalid.
        raise InvalidPasswordError("Incorrect master password.") from exc

    # Constant-time comparison avoids leaking timing differences when validating
    # the decrypted canary sentinel.
    if not hmac.compare_digest(decrypted_canary, VAULT_VERIFICATION_CANARY):
        raise InvalidPasswordError("Vault verification canary mismatch.")

    return key


def encrypt_entry_payload(title: str, body: str, key: bytes) -> str:
    """Encrypt a journal entry's title and body together as a single Fernet token.

    Why encrypt both ``title`` and ``body`` inside one JSON payload?
    - Journal titles often contain deeply personal names, dates, or topics.
      Encrypting them alongside the body ensures zero sensitive content is ever
      exposed in plaintext on disk.
    - Fernet generates a fresh random 128-bit IV for every encryption call, so
      saving the exact same text twice produces completely different ciphertexts.
    - Fernet appends an HMAC-SHA256 signature over the IV, timestamp, and
      ciphertext ("Encrypt-then-MAC"), preventing silent tampering or padding-oracle
      attacks.
    """
    payload = {"title": title, "body": body}
    plaintext_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    fernet = Fernet(key)
    token = fernet.encrypt(plaintext_bytes)
    return token.decode("ascii")


def decrypt_entry_payload(ciphertext: str, key: bytes) -> dict[str, str]:
    """Authenticate and decrypt a Fernet-encrypted entry payload.

    Fernet verifies the HMAC-SHA256 authentication tag *before* decrypting the
    AES-128-CBC ciphertext. If the key is wrong or a single byte on disk was
    altered, ``InvalidToken`` is raised and surfaced as ``DecryptionError``.
    """
    fernet = Fernet(key)
    try:
        plaintext_bytes = fernet.decrypt(ciphertext.encode("ascii"))
        payload = json.loads(plaintext_bytes.decode("utf-8"))
    except (InvalidToken, UnicodeError, json.JSONDecodeError) as exc:
        raise DecryptionError(
            "Failed to decrypt journal entry: invalid key or corrupted ciphertext."
        ) from exc

    if (
        not isinstance(payload, dict)
        or not isinstance(payload.get("title"), str)
        or not isinstance(payload.get("body"), str)
    ):
        raise DecryptionError("Decrypted entry payload has an unexpected structure.")

    return {"title": payload["title"], "body": payload["body"]}


def reencrypt_entry_payload(
    ciphertext: str,
    old_key: bytes,
    new_key: bytes,
) -> str:
    """Decrypt an entry payload under ``old_key`` and re-encrypt it under ``new_key``.

    Used during master password rotation: Fernet verifies the HMAC-SHA256 tag
    under ``old_key`` before decrypting, then encrypts the JSON payload under
    ``new_key`` with a fresh random 128-bit IV and a new authentication tag.
    """
    payload = decrypt_entry_payload(ciphertext=ciphertext, key=old_key)
    return encrypt_entry_payload(
        title=payload["title"],
        body=payload["body"],
        key=new_key,
    )


def evaluate_password_strength(password: str) -> tuple[str, float]:
    """Return a non-blocking ``(label, progress)`` password strength estimate.

    Evaluates length and character-class diversity (lowercase, uppercase, digits,
    and punctuation/symbols) to help users choose strong master passwords without
    enforcing brittle character rules.
    """
    if not password:
        return ("", 0.0)

    variety = sum(
        [
            any(ch.islower() for ch in password),
            any(ch.isupper() for ch in password),
            any(ch.isdigit() for ch in password),
            any(not ch.isalnum() for ch in password),
        ]
    )
    length = len(password)

    if length < 8:
        return ("Weak", 0.25)

    score = variety + (1 if length >= 12 else 0) + (1 if length >= 16 else 0)
    if (length >= 12 and variety >= 3) or (length >= 10 and score >= 5):
        return ("Strong", 1.0)
    if variety >= 2 or length >= 12:
        return ("Fair", 0.6)
    return ("Weak", 0.3)


