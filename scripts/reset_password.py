"""
Reset an FW-GUI user's password to a new random one.

For a server admin recovering a user who forgot their password. Run it
inside the container, where it picks up the MongoDB settings the container
was started with:

    docker exec -it fw-gui .venv/bin/python scripts/reset_password.py alice

It prints the new password once; it is not stored or logged anywhere else.
Give it to the user over a safe channel and have them change it under
Change Password after logging in.

The password is hashed with Flask-Bcrypt's defaults, exactly as the app
hashes one at registration. The user's sessions are deleted too, so anyone
still logged in as them must log in again with the new password.

A disabled account stays disabled: the reset does not let it log in.

Settings come from the environment first and then the app's .env file, exactly
as the app reads them: MONGODB_URI, MONGODB_DATABASE (default fwgui_database),
MONGODB_USERS_COLLECTION (default users).
"""

import argparse
import secrets
import sys
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP_ROOT))

from package.admin_cli import (  # noqa: E402
    connect,
    delete_sessions,
    sessions_by_user,
    users_collection_name,
)

DEFAULT_LENGTH = 16
MIN_LENGTH = 12  # above the app's 8-character minimum, since it is random
# No look-alikes (0/O, 1/l/I), so it can be read out or retyped.
ALPHABET = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def random_password(length=DEFAULT_LENGTH):
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


def reset_password(db, username, password):
    """
    Stores a bcrypt hash of password for username and logs them out.

    Returns (account document before the change, sessions deleted), or
    (None, 0) when there is no such account; nothing is changed then.
    """
    from flask_bcrypt import Bcrypt

    users = db[users_collection_name()]
    account = users.find_one({"_id": username}, {"disabled": 1})
    if account is None:
        return None, 0
    hashed = Bcrypt().generate_password_hash(password).decode("utf-8")
    users.update_one({"_id": username}, {"$set": {"password": hashed}})
    sessions = sessions_by_user(db, [username])[username]
    return account, delete_sessions(db, sessions)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Reset an FW-GUI user's password to a random one.")
    parser.add_argument("username")
    parser.add_argument("--length", type=int, default=DEFAULT_LENGTH,
                        help=f"password length (default {DEFAULT_LENGTH}, minimum {MIN_LENGTH})")
    args = parser.parse_args(argv)
    if args.length < MIN_LENGTH:
        parser.error(f"--length must be at least {MIN_LENGTH}")

    import pymongo.errors

    db = connect(APP_ROOT)
    if db is None:
        return 2
    password = random_password(args.length)
    try:
        account, logged_out = reset_password(db, args.username, password)
    except pymongo.errors.PyMongoError as e:
        print(f"Cannot update MongoDB ({db.name}): {type(e).__name__}", file=sys.stderr)
        return 1
    if account is None:
        print(f"No such user: {args.username}", file=sys.stderr)
        return 1

    print(f"Password for {args.username} reset. New password (shown once):")
    print()
    print(f"    {password}")
    print()
    print(f"Logged out {logged_out} session(s). Ask the user to change it under Change Password.")
    if account.get("disabled"):
        print("Note: this account is disabled, so it still cannot log in.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
