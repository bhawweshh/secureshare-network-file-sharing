"""Initialize database and create demonstration users without hardcoding passwords."""

from __future__ import annotations

import argparse
import getpass
import secrets
import sys
from pathlib import Path

# Ensure project root is importable when run directly as a script
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from common.config import load_server_config  # noqa: E402
from server.database import DatabaseManager, DuplicateResourceError  # noqa: E402
from server.user_manager import UserManager  # noqa: E402


DEMO_USERS = ("demo_user1", "demo_user2", "demo_user3")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Initialise SecureShare database and provision demo_user1..3 securely."
    )
    parser.add_argument(
        "--config",
        default=str(PROJECT_ROOT / "config" / "server_config.json"),
        help="Path to server_config.json",
    )
    parser.add_argument(
        "--generate",
        action="store_true",
        help="Generate random passwords for demo users and print them once.",
    )
    args = parser.parse_args(argv)

    config = load_server_config(args.config)
    db = DatabaseManager(config.database_path)
    user_manager = UserManager(
        db=db,
        hash_iterations=config.password_hash_iterations,
        max_auth_attempts=config.max_auth_attempts,
        auth_lockout_seconds=config.auth_lockout_seconds,
    )

    print(f"Database initialised at: {config.database_path}")
    try:
        for username in DEMO_USERS:
            if db.get_user_by_username(username) is not None:
                print(f"User '{username}' already exists (skipping).")
                continue

            if args.generate:
                password = secrets.token_urlsafe(10)
            else:
                while True:
                    pw1 = getpass.getpass(f"Enter password for {username} (min 4 chars): ")
                    pw2 = getpass.getpass(f"Confirm password for {username}: ")
                    if pw1 != pw2:
                        print("Passwords do not match. Try again.")
                        continue
                    if len(pw1) < 4:
                        print("Password must be at least 4 characters.")
                        continue
                    password = pw1
                    break

            try:
                user_manager.register_user(username, password)
                if args.generate:
                    print(f"Created {username} | temporary demo password: {password}")
                else:
                    print(f"Created {username} successfully.")
            except DuplicateResourceError:
                print(f"User '{username}' already exists.")
    finally:
        db.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
