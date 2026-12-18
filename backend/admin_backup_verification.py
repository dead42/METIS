"""Offline backup integrity checking.

No jobs, connections or restore operations are started by importing this module.
The expected digest must come from a trusted source independent of the backup.
"""

import codecs
import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import BinaryIO


MAX_BACKUP_BYTES = 2 * 1024 * 1024 * 1024
_CHUNK_BYTES = 1024 * 1024
_EXPORT_HEADER = b"-- Investigation System Data Export (data-only)"
_SHA256 = re.compile(r"[0-9a-fA-F]{64}\Z")


class IntegrityError(ValueError):
    """The input, manifest or integrity check is invalid."""


class IsolatedRestoreUnavailable(RuntimeError):
    """No independently enforced isolated restore backend is available."""


@dataclass(frozen=True)
class IntegrityResult:
    size_bytes: int
    sha256: str


def verify_integrity(
    stream: BinaryIO, *, expected_sha256: str, expected_size: int,
    max_bytes: int = MAX_BACKUP_BYTES,
) -> IntegrityResult:
    """Check a METIS data export against a trusted size and SHA-256 digest.

    Reads from the stream's current position to EOF. A successful result proves
    byte equality with the supplied manifest, not authenticity, SQL validity,
    consistency, completeness at creation, or restorability. The caller must
    arrange a stable snapshot if the bytes will subsequently be used elsewhere.
    """
    if not isinstance(expected_sha256, str) or not _SHA256.fullmatch(expected_sha256):
        raise IntegrityError("expected_sha256 must be a SHA-256 hex digest")
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_BACKUP_BYTES:
        raise IntegrityError("invalid maximum size")
    if type(expected_size) is not int or not 1 <= expected_size <= max_bytes:
        raise IntegrityError("invalid expected size")

    digest = hashlib.sha256()
    decoder = codecs.getincrementaldecoder("utf-8")("strict")
    size = 0
    prefix = b""
    try:
        while True:
            chunk = stream.read(_CHUNK_BYTES)
            if not isinstance(chunk, bytes):
                raise IntegrityError("backup stream must return bytes")
            if not chunk:
                break
            size += len(chunk)
            if size > expected_size or size > max_bytes:
                raise IntegrityError("backup size exceeds manifest or limit")
            if len(prefix) < len(_EXPORT_HEADER) + 2:
                prefix += chunk[:len(_EXPORT_HEADER) + 2 - len(prefix)]
            digest.update(chunk)
            decoder.decode(chunk)
        decoder.decode(b"", final=True)
    except UnicodeDecodeError as exc:
        raise IntegrityError("backup is not valid UTF-8") from exc

    if size != expected_size:
        raise IntegrityError("backup size does not match manifest")
    remainder = prefix[len(_EXPORT_HEADER):]
    if not prefix.startswith(_EXPORT_HEADER) or not (
        remainder.startswith(b"\n") or remainder.startswith(b"\r\n")
    ):
        raise IntegrityError("backup does not have the METIS export header")
    actual = digest.hexdigest()
    if not hmac.compare_digest(actual, expected_sha256.lower()):
        raise IntegrityError("backup digest does not match manifest")
    return IntegrityResult(size_bytes=size, sha256=actual)


def verify_isolated_restore(*, enabled: bool = False, target: str = "") -> None:
    """Fail closed until a separately enforced isolation mechanism is available.

    A target name or connection string cannot prove separation from production.
    Neither explicit opt-in nor a target bypasses this guard.
    """
    if type(enabled) is not bool or not isinstance(target, str):
        raise ValueError("invalid restore verification configuration")
    raise IsolatedRestoreUnavailable(
        "isolated restore verification is not implemented; no target is contacted"
    )
