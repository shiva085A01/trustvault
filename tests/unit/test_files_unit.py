"""Unit tests for file validation, sanitization, and safe-inline checks."""

import pytest

from app.files import (
    FileValidationError,
    is_inline_view_safe,
    sanitize_filename,
    validate_upload,
)


def test_sanitize_filename_strips_paths_and_unsafe_chars():
    assert sanitize_filename("../../etc/passwd.txt") == "passwd.txt"
    assert sanitize_filename(r"C:\Users\victim\secret<script>.pdf") == "secret_script_.pdf"
    assert sanitize_filename("   \x00\n ") == "document"


def test_validate_upload_accepts_valid_files():
    validated = validate_upload(
        raw_filename="report.txt",
        declared_mime="text/plain",
        content=b"hello trustvault",
        max_bytes=1024,
    )
    assert validated.filename == "report.txt"
    assert validated.mime == "text/plain"
    assert validated.size == len(b"hello trustvault")
    assert len(validated.sha256) == 64
    assert is_inline_view_safe(validated.mime) is True


def test_validate_upload_rejects_disallowed_types_and_spoofed_magic_bytes():
    with pytest.raises(FileValidationError):
        validate_upload(
            raw_filename="evil.html",
            declared_mime="text/html",
            content=b"<script>alert(1)</script>",
            max_bytes=1024,
        )

    with pytest.raises(FileValidationError):
        validate_upload(
            raw_filename="evil.svg",
            declared_mime="image/svg+xml",
            content=b"<svg onload=alert(1)>",
            max_bytes=1024,
        )

    with pytest.raises(FileValidationError):
        validate_upload(
            raw_filename="fake.png",
            declared_mime="image/png",
            content=b"<html>not a png</html>",
            max_bytes=1024,
        )

    with pytest.raises(FileValidationError):
        validate_upload(
            raw_filename="fake.pdf",
            declared_mime="application/pdf",
            content=b"not a pdf",
            max_bytes=1024,
        )


def test_validate_upload_enforces_size_limits():
    with pytest.raises(FileValidationError):
        validate_upload(
            raw_filename="empty.txt",
            declared_mime="text/plain",
            content=b"",
            max_bytes=1024,
        )

    with pytest.raises(FileValidationError):
        validate_upload(
            raw_filename="big.txt",
            declared_mime="text/plain",
            content=b"a" * 1025,
            max_bytes=1024,
        )


def test_inline_view_only_for_safe_types():
    assert is_inline_view_safe("application/pdf") is True
    assert is_inline_view_safe("image/png") is True
    assert is_inline_view_safe("image/jpeg") is True
    assert is_inline_view_safe("text/plain") is True
    assert is_inline_view_safe("text/csv") is False
    assert is_inline_view_safe("application/zip") is False
    assert is_inline_view_safe("text/html") is False


@pytest.mark.parametrize("filename", ["book.xlsx", "report.docx", "table.csv", "data.json"])
def test_rejects_binary_garbage_for_office_and_text_formats(filename):
    with pytest.raises(FileValidationError):
        validate_upload(raw_filename=filename, declared_mime=None, content=b"\xff", max_bytes=1024)
