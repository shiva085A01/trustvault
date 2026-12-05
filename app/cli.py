"""CLI utilities for TrustVault administration (never exposed via web routes)."""

import argparse
import getpass
import os
import sys

from sqlalchemy import select

from app.auth.passwords import hash_password, validate_password_policy
from app.db import get_session_factory
from app.models import User


def create_admin_user(email: str, password: str) -> None:
    """Create or promote an admin account safely from the CLI."""
    normalized_email = email.strip().lower()
    if "@" not in normalized_email or "." not in normalized_email.split("@", 1)[1]:
        raise ValueError("Invalid email address.")
    policy_error = validate_password_policy(password)
    if policy_error:
        raise ValueError(policy_error)

    session_factory = get_session_factory()
    with session_factory() as db:
        existing = db.execute(
            select(User).where(User.email == normalized_email)
        ).scalar_one_or_none()
        if existing is not None:
            existing.is_admin = True
            existing.password_hash = hash_password(password)
            db.commit()
            print(f"Updated existing admin account: {normalized_email}")
            return

        user = User(
            email=normalized_email,
            password_hash=hash_password(password),
            is_admin=True,
        )
        db.add(user)
        db.commit()
        print(f"Created admin account: {normalized_email}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TrustVault administration CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    admin_cmd = sub.add_parser("create-admin", help="Create or update an admin user")
    admin_cmd.add_argument("--email", default=os.getenv("ADMIN_EMAIL", ""))

    args = parser.parse_args(argv)
    if args.command == "create-admin":
        email = args.email or input("Admin email: ").strip()
        password = os.getenv("ADMIN_PASSWORD", "") or getpass.getpass(
            "Admin password (12+ chars): "
        )
        try:
            create_admin_user(email, password)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
