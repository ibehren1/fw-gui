"""
Shared helpers for the admin scripts in scripts/ (remove_users.py,
reset_password.py), which a server admin runs by hand inside the container:

    docker exec -it fw-gui .venv/bin/python scripts/<script>.py ...

They read the MongoDB settings exactly as the app does: the container's
environment first, then the app's .env file (which never overrides it).
"""

import os
import sys
from pathlib import Path

from package.validators import DEFAULT_USERS_COLLECTION

APP_ROOT = Path(__file__).resolve().parent.parent
SESSIONS_COLLECTION = "sessions"
SESSION_ID_PREFIX = "u:"  # user_store.SESSION_ID_PREFIX
SERVER_SELECTION_TIMEOUT_MS = 5000


def users_collection_name():
    return os.environ.get("MONGODB_USERS_COLLECTION", DEFAULT_USERS_COLLECTION)


def connect(app_root=None):
    """
    The app database, or None after printing why not (no MONGODB_URI).

    Loads <app_root>/.env without overriding the environment, like app.py.
    """
    from dotenv import load_dotenv
    import pymongo

    load_dotenv(Path(app_root or APP_ROOT) / ".env")
    if not os.environ.get("MONGODB_URI"):
        print("MONGODB_URI is not set (environment or .env).", file=sys.stderr)
        return None
    client = pymongo.MongoClient(
        os.environ["MONGODB_URI"], serverSelectionTimeoutMS=SERVER_SELECTION_TIMEOUT_MS
    )
    return client[os.environ.get("MONGODB_DATABASE", "fwgui_database")]


def session_user(val):
    """The username a stored Flask-Session document is logged in as, or None."""
    import msgspec

    raw = val.encode() if isinstance(val, str) else bytes(val)
    for decode in (msgspec.msgpack.decode, msgspec.json.decode):
        try:
            data = decode(raw)
        except Exception:  # nosec B112 -- not this format; try the next
            continue
        if isinstance(data, dict):
            uid = data.get("_user_id")
            if isinstance(uid, str) and uid.startswith(SESSION_ID_PREFIX):
                return uid[len(SESSION_ID_PREFIX):]
            name = data.get("username")
            return name if isinstance(name, str) else None
    return None


def sessions_by_user(db, usernames):
    """{username: [session _id, ...]} for the given usernames."""
    found = {u: [] for u in usernames}
    for doc in db[SESSIONS_COLLECTION].find({}, {"val": 1}):
        user = session_user(doc.get("val", b""))
        if user in found:
            found[user].append(doc["_id"])
    return found


def delete_sessions(db, session_ids):
    """Deletes the given session documents; returns how many went."""
    if not session_ids:
        return 0
    return db[SESSIONS_COLLECTION].delete_many({"_id": {"$in": list(session_ids)}}).deleted_count
