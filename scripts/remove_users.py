"""
Remove FW-GUI user accounts and everything stored for them.

Meant for resetting a demo instance. Run it inside the container, where it
picks up the MongoDB settings the container was started with:

    docker exec -it fw-gui .venv/bin/python scripts/remove_users.py --all
    docker exec -it fw-gui .venv/bin/python scripts/remove_users.py --all --keep admin --yes

Without --yes it only prints what it would remove (a dry run).

For each user it removes, in this order:

1. their sessions (the `sessions` collection), so nobody stays logged in;
2. the account (the users collection, MONGODB_USERS_COLLECTION);
3. their encrypted SSH keys (the `keys` collection);
4. their config collection, named after the user: every config and snapshot;
5. their data directory, data/<username>: per-user backups and leftovers.

All of it goes together on purpose. The app only ever disables accounts,
because a deleted account frees its username, and the next person to register
it would inherit the old collection and directory. Removing the collection and
directory as well closes that, and removing the sessions stops an old login
cookie (which names the user) carrying over to a new account of the same name.

--orphans also removes config collections and data directories that belong to
no account, e.g. left by an earlier partial cleanup.

Not touched: the `instance` collection (telemetry id, backup schedule), full
backups in data/backups (they contain every user's data; delete them by hand if
needed), logs and S3.

Settings come from the environment first and then the app's .env file, exactly
as the app reads them: MONGODB_URI, MONGODB_DATABASE (default fwgui_database),
MONGODB_USERS_COLLECTION (default users).
"""

import argparse
import os
import shutil
import sys
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP_ROOT))

from package.validators import (  # noqa: E402
    DEFAULT_USERS_COLLECTION,
    INSTANCE_COLLECTION,
    KEYS_COLLECTION,
    is_reserved_username,
)

SESSIONS_COLLECTION = "sessions"
SESSION_ID_PREFIX = "u:"  # user_store.SESSION_ID_PREFIX
# Directories under data/ that are the app's own, never a user's.
DATA_SUBDIRS = frozenset({"backups", "log", "mongo_dumps", "database", "tmp", "uploads", "mongodb"})


def users_collection_name():
    return os.environ.get("MONGODB_USERS_COLLECTION", DEFAULT_USERS_COLLECTION)


def _system_collections():
    return {users_collection_name(), SESSIONS_COLLECTION, KEYS_COLLECTION, INSTANCE_COLLECTION}


def _session_user(val):
    """The username a stored session is logged in as, or None."""
    import msgspec

    raw = bytes(val) if not isinstance(val, str) else val.encode()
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


def _user_dir(data_dir, name):
    """data/<name>, or None if the name would not stay inside data/."""
    path = (data_dir / name).resolve()
    if path.parent != data_dir.resolve() or name in DATA_SUBDIRS:
        return None
    return path


def plan(db, data_dir, users=None, all_users=False, keep=(), orphans=False):
    """
    Work out what to remove. Nothing is changed.

    Returns a dict: users (list of names), missing (asked for but no account),
    refused (reserved names), sessions ({user: [session ids]}), keys
    ({user: count}), collections, dirs, orphan_collections, orphan_dirs.
    """
    accounts = sorted(d["_id"] for d in db[users_collection_name()].find({}, {"_id": 1}))
    keep = set(keep)
    if all_users:
        wanted = [u for u in accounts if u not in keep]
        missing = []
    else:
        wanted = [u for u in dict.fromkeys(users or []) if u in accounts and u not in keep]
        missing = [u for u in dict.fromkeys(users or []) if u not in accounts]
    refused = [u for u in wanted if is_reserved_username(u) or u in _system_collections()]
    wanted = [u for u in wanted if u not in refused]

    sessions = {u: [] for u in wanted}
    for doc in db[SESSIONS_COLLECTION].find({}, {"id": 1, "val": 1}):
        user = _session_user(doc.get("val", b""))
        if user in sessions:
            sessions[user].append(doc["_id"])

    existing = set(db.list_collection_names())
    out = {
        "users": wanted,
        "missing": missing,
        "refused": refused,
        "sessions": sessions,
        "keys": {u: db[KEYS_COLLECTION].count_documents({"user": u}) for u in wanted},
        "collections": [u for u in wanted if u in existing],
        "dirs": [p for p in (_user_dir(data_dir, u) for u in wanted) if p and p.is_dir()],
        "orphan_collections": [],
        "orphan_dirs": [],
    }
    if orphans:
        reserved = _system_collections() | set(accounts)
        out["orphan_collections"] = sorted(
            c for c in existing
            if c not in reserved and not c.startswith("system.") and not is_reserved_username(c)
            and c not in keep
        )
        if data_dir.is_dir():
            out["orphan_dirs"] = sorted(
                p for p in data_dir.iterdir()
                if p.is_dir() and p.name not in DATA_SUBDIRS and p.name not in accounts
                and p.name not in keep and not p.name.startswith(".")
            )
    return out


def execute(db, p):
    """Remove everything in plan p. Returns a list of lines describing it."""
    done = []
    for user in p["users"]:
        if p["sessions"][user]:
            db[SESSIONS_COLLECTION].delete_many({"_id": {"$in": p["sessions"][user]}})
        db[users_collection_name()].delete_one({"_id": user})
        db[KEYS_COLLECTION].delete_many({"user": user})
        done.append(f"removed user {user}")
    for name in p["collections"] + p["orphan_collections"]:
        db.drop_collection(name)
        done.append(f"dropped collection {name}")
    for path in p["dirs"] + p["orphan_dirs"]:
        shutil.rmtree(path)
        done.append(f"deleted {path}")
    return done


def describe(p, data_dir):
    lines = []
    for user in p["users"]:
        lines.append(
            f"  user {user}: {len(p['sessions'][user])} session(s), {p['keys'][user]} SSH key(s), "
            f"collection {'yes' if user in p['collections'] else 'none'}, "
            f"directory {'yes' if _user_dir(data_dir, user) in p['dirs'] else 'none'}"
        )
    for name in p["orphan_collections"]:
        lines.append(f"  orphan collection {name}")
    for path in p["orphan_dirs"]:
        lines.append(f"  orphan directory {path}")
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Remove FW-GUI users with their sessions, SSH keys, configs and data directories.")
    who = parser.add_mutually_exclusive_group(required=True)
    who.add_argument("--user", action="append", metavar="NAME", help="user to remove (repeatable)")
    who.add_argument("--all", action="store_true", help="remove every user (see --keep)")
    who.add_argument("--orphans-only", action="store_true",
                     help="remove only collections and directories that belong to no account")
    parser.add_argument("--keep", action="append", default=[], metavar="NAME",
                        help="user to leave alone (repeatable)")
    parser.add_argument("--orphans", action="store_true",
                        help="also remove collections and directories that belong to no account")
    parser.add_argument("--yes", action="store_true", help="actually remove (default: dry run)")
    args = parser.parse_args(argv)

    from dotenv import load_dotenv
    import pymongo
    import pymongo.errors

    load_dotenv(APP_ROOT / ".env")  # never overrides the container's environment
    if not os.environ.get("MONGODB_URI"):
        print("MONGODB_URI is not set (environment or .env).", file=sys.stderr)
        return 2
    client = pymongo.MongoClient(os.environ["MONGODB_URI"], serverSelectionTimeoutMS=5000)
    db = client[os.environ.get("MONGODB_DATABASE", "fwgui_database")]
    data_dir = APP_ROOT / "data"

    try:
        p = plan(db, data_dir, users=args.user, all_users=args.all, keep=args.keep,
                 orphans=args.orphans or args.orphans_only)
    except pymongo.errors.PyMongoError as e:
        print(f"Cannot read MongoDB ({db.name}): {type(e).__name__}", file=sys.stderr)
        return 1
    print(f"Database {db.name}, data directory {data_dir}")
    for user in p["missing"]:
        print(f"  no such user: {user}")
    for user in p["refused"]:
        print(f"  refusing reserved name: {user}")
    lines = describe(p, data_dir)
    if not lines:
        print("Nothing to remove.")
        return 0
    print("\n".join(lines))
    if not args.yes:
        print("Dry run: nothing removed. Add --yes to remove the above.")
        return 0
    print("\n".join(execute(db, p)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
