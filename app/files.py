"""Upload validation, filename sanitization, and inline-view safety policy."""

import hashlib
import re
from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath

SAFE_INLINE_MIMES = frozenset(
    {
        "application/pdf",
        "image/png",
        "image/jpeg",
        "text/plain",
    }
)

# Extension -> canonical MIME allowlist. Active web/script types (html, svg, js, exe) are blocked.
ALLOWED_EXTENSIONS: dict[str, str] = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".txt": "text/plain",
    ".csv": "text/csv",
    ".json": "application/json",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".zip": "application/zip",
}

_BLOCKED_DECLARED_MIMES = frozenset(
    {
        "text/html",
        "application/xhtml+xml",
        "image/svg+xml",
        "application/javascript",
        "text/javascript",
        "application/x-msdownload",
        "application/x-sh",
    }
)

_FILENAME_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")


class FileValidationError(ValueError):
    """Raised when an uploaded file fails size, extension, or content validation."""


@dataclass(frozen=True)
class ValidatedUpload:
    filename: str
    mime: str
    size: int
    sha256: str
    content: bytes


def sanitize_filename(raw_filename: str | None) -> str:
    """Strip directory components and unsafe characters; never used as a disk path."""
    if not raw_filename:
        return "document"
    cleaned = raw_filename.replace("\x00", "").strip()
    basename = PureWindowsPath(PurePosixPath(cleaned).name).name
    sanitized = _FILENAME_SAFE_RE.sub("_", basename).strip("._")
    if not sanitized:
        return "document"
    return sanitized[:180]


def is_inline_view_safe(mime: str) -> bool:
    """Return True only for types safe to render inline inside a sandboxed CSP."""
    return mime in SAFE_INLINE_MIMES


def _verify_magic_bytes(canonical_mime: str, content: bytes) -> None:
    if canonical_mime == "application/pdf":
        if not content.startswith(b"%PDF-"):
            raise FileValidationError("File content does not match PDF header.")
    elif canonical_mime == "image/png":
        if not content.startswith(b"\x89PNG\r\n\x1a\n"):
            raise FileValidationError("File content does not match PNG header.")
    elif canonical_mime == "image/jpeg":
        if not content.startswith(b"\xff\xd8\xff"):
            raise FileValidationError("File content does not match JPEG header.")
    elif canonical_mime in {"text/plain", "text/csv", "application/json"}:
        try:
            content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FileValidationError("Text uploads must be valid UTF-8.") from exc
    elif canonical_mime in {
        "application/zip",
        ALLOWED_EXTENSIONS[".docx"],
        ALLOWED_EXTENSIONS[".xlsx"],
    }:
        if not content.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            raise FileValidationError("File content does not match ZIP header.")


def validate_upload(
    *,
    raw_filename: str | None,
    declared_mime: str | None,
    content: bytes,
    max_bytes: int,
) -> ValidatedUpload:
    """Validate file size, extension allowlist, magic bytes, and compute SHA-256."""
    size = len(content)
    if size == 0:
        raise FileValidationError("Uploaded file is empty.")
    if size > max_bytes:
        limit_mb = max_bytes / (1024 * 1024)
        raise FileValidationError(f"File exceeds the {limit_mb:.1f} MB upload limit.")

    safe_name = sanitize_filename(raw_filename)
    suffix = PurePosixPath(safe_name.lower()).suffix
    canonical_mime = ALLOWED_EXTENSIONS.get(suffix)
    if canonical_mime is None:
        raise FileValidationError(
            "Unsupported file type. Allowed: pdf, png, jpg, txt, csv, json, docx, xlsx, zip."
        )

    normalized_declared = (declared_mime or "").split(";", 1)[0].strip().lower()
    if normalized_declared in _BLOCKED_DECLARED_MIMES:
        raise FileValidationError("Executable or active script content is not allowed.")

    _verify_magic_bytes(canonical_mime, content)
    digest = hashlib.sha256(content).hexdigest()

    return ValidatedUpload(
        filename=safe_name,
        mime=canonical_mime,
        size=size,
        sha256=digest,
        content=content,
    )
