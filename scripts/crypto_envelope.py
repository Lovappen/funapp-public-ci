#!/usr/bin/env python3
"""Zero-dependency authenticated encryption (Encrypt-then-MAC) for CI dispatch payloads.

Uses Python 3 stdlib PBKDF2-HMAC-SHA256 (200,000 iterations) to derive independent
256-bit AES encryption and 256-bit HMAC-SHA256 authentication subkeys, combined with
system `openssl enc -aes-256-cbc -nosalt -K ... -iv ...` for cross-platform
compatibility across macOS LibreSSL, Linux OpenSSL 3.x, and Windows Git-Bash OpenSSL.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import time
import zlib
from pathlib import Path
from typing import Any

ENVELOPE_MAGIC = b"CIENV1"
FILE_MAGIC = b"CIFIL1"
PBKDF2_ITERATIONS = 200_000


class EnvelopeError(RuntimeError):
    """Raised when decryption, authentication, or freshness verification fails."""


def _derive_keys(secret: str, salt: bytes) -> tuple[bytes, bytes]:
    if not secret or len(secret.strip()) < 16:
        raise EnvelopeError("DISPATCH_PAYLOAD_KEY must be at least 16 characters.")
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        secret.strip().encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=64,
    )
    return dk[:32], dk[32:]


def _openssl_aes_cbc(data: bytes, enc_key: bytes, iv: bytes, decrypt: bool) -> bytes:
    cmd = [
        "openssl",
        "enc",
        "-aes-256-cbc",
        "-nosalt",
        "-K",
        enc_key.hex(),
        "-iv",
        iv.hex(),
    ]
    if decrypt:
        cmd.append("-d")
    proc = subprocess.run(cmd, input=data, capture_output=True, check=False)
    if proc.returncode != 0:
        raise EnvelopeError("OpenSSL cipher operation failed.")
    return proc.stdout


def seal_manifest(manifest: dict[str, Any], secret: str, ttl_seconds: int = 900) -> str:
    now = int(time.time())
    envelope_obj = {
        "v": 1,
        "iat": now,
        "exp": now + int(ttl_seconds),
        "nonce": secrets.token_hex(8),
        "body": manifest,
    }
    compressed = zlib.compress(
        json.dumps(envelope_obj, separators=(",", ":"), sort_keys=True).encode("utf-8"),
        level=9,
    )
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(16)
    enc_key, mac_key = _derive_keys(secret, salt)
    ciphertext = _openssl_aes_cbc(compressed, enc_key, iv, decrypt=False)

    authenticated = ENVELOPE_MAGIC + salt + iv + ciphertext
    tag = hmac.new(mac_key, authenticated, hashlib.sha256).digest()
    token = base64.urlsafe_b64encode(authenticated + tag).decode("ascii")
    return token


def unseal_manifest(
    token: str,
    secret: str,
    enforce_expiry: bool = True,
    clock_skew_seconds: int = 60,
) -> dict[str, Any]:
    try:
        raw = base64.urlsafe_b64decode(token.strip().encode("ascii"))
    except Exception as exc:
        raise EnvelopeError("Invalid base64 dispatch payload.") from exc

    min_len = len(ENVELOPE_MAGIC) + 16 + 16 + 16 + 32
    if len(raw) < min_len or not raw.startswith(ENVELOPE_MAGIC):
        raise EnvelopeError("Malformed or unsupported dispatch payload header.")

    authenticated = raw[:-32]
    expected_tag = raw[-32:]
    offset = len(ENVELOPE_MAGIC)
    salt = authenticated[offset : offset + 16]
    iv = authenticated[offset + 16 : offset + 32]
    ciphertext = authenticated[offset + 32 :]

    enc_key, mac_key = _derive_keys(secret, salt)
    computed_tag = hmac.new(mac_key, authenticated, hashlib.sha256).digest()
    if not hmac.compare_digest(computed_tag, expected_tag):
        raise EnvelopeError("Dispatch payload HMAC verification failed.")

    compressed = _openssl_aes_cbc(ciphertext, enc_key, iv, decrypt=True)
    try:
        envelope_obj = json.loads(zlib.decompress(compressed).decode("utf-8"))
    except Exception as exc:
        raise EnvelopeError("Failed to decompress/parse dispatch manifest.") from exc

    if enforce_expiry:
        now = int(time.time())
        exp = int(envelope_obj.get("exp", 0))
        iat = int(envelope_obj.get("iat", 0))
        if now > exp + clock_skew_seconds:
            raise EnvelopeError(
                f"Dispatch payload expired (now={now}, exp={exp}). Re-dispatch fresh URLs."
            )
        if iat > now + clock_skew_seconds:
            raise EnvelopeError("Dispatch payload timestamp is in the future.")

    body = envelope_obj.get("body")
    if not isinstance(body, dict):
        raise EnvelopeError("Dispatch manifest body must be an object.")
    return body


def encrypt_file(src_path: Path, dst_path: Path, secret: str) -> str:
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(16)
    enc_key, mac_key = _derive_keys(secret, salt)
    cmd = [
        "openssl",
        "enc",
        "-aes-256-cbc",
        "-nosalt",
        "-K",
        enc_key.hex(),
        "-iv",
        iv.hex(),
        "-in",
        str(src_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, check=False)
    if proc.returncode != 0:
        raise EnvelopeError("Failed to encrypt snapshot archive.")
    header_and_ct = FILE_MAGIC + salt + iv + proc.stdout
    tag = hmac.new(mac_key, header_and_ct, hashlib.sha256).digest()
    payload = header_and_ct + tag
    dst_path.write_bytes(payload)
    return hashlib.sha256(payload).hexdigest()


def decrypt_file(src_path: Path, dst_path: Path, secret: str, expected_sha256: str = "") -> None:
    payload = src_path.read_bytes()
    if expected_sha256:
        actual_sha256 = hashlib.sha256(payload).hexdigest()
        if not hmac.compare_digest(actual_sha256.lower(), expected_sha256.lower()):
            raise EnvelopeError("Encrypted snapshot SHA-256 mismatch.")
    min_len = len(FILE_MAGIC) + 16 + 16 + 16 + 32
    if len(payload) < min_len or not payload.startswith(FILE_MAGIC):
        raise EnvelopeError("Invalid encrypted snapshot header.")
    authenticated = payload[:-32]
    tag = payload[-32:]
    offset = len(FILE_MAGIC)
    salt = authenticated[offset : offset + 16]
    iv = authenticated[offset + 16 : offset + 32]
    ciphertext = authenticated[offset + 32 :]
    enc_key, mac_key = _derive_keys(secret, salt)
    computed_tag = hmac.new(mac_key, authenticated, hashlib.sha256).digest()
    if not hmac.compare_digest(computed_tag, tag):
        raise EnvelopeError("Encrypted snapshot HMAC verification failed.")
    plaintext = _openssl_aes_cbc(ciphertext, enc_key, iv, decrypt=True)
    dst_path.write_bytes(plaintext)
