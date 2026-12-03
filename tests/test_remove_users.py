"""Tests for scripts/remove_users.py (demo cleanup)."""

import importlib.util
import os
from pathlib import Path

import mongomock
import msgspec
import pytest

from package.admin_cli import session_user

SCRIPT = Path(__file__).parent.parent / "scripts" / "remove_users.py"
spec = importlib.util.spec_from_file_location("remove_users", SCRIPT)
remove_users = importlib.util.module_from_spec(spec)
spec.loader.exec_module(remove_users)


def _session(db, sid, data, fmt="msgpack"):
    encode = msgspec.msgpack.encode if fmt == "msgpack" else msgspec.json.encode
    db["sessions"].insert_one({"id": f"session:{sid}", "val": encode(data)})


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.delenv("MONGODB_USERS_COLLECTION", raising=False)
    db = mongomock.MongoClient()["fwgui_database"]
    data = tmp_path / "data"
    for sub in ("backups", "log", "mongo_dumps"):
        (data / sub).mkdir(parents=True)
    (data / "backups" / "full-backup-1.zip").write_text("x")
    for user in ("alice", "bob", "admin"):
        db["users"].insert_one({"_id": user, "email": f"{user}@example.com", "password": "h"})
        db[user].insert_many([{"_id": "example"}, {"firewall": "example", "snapshot": "t"}])
        (data / user).mkdir()
        (data / user / f"user-{user}-backup.zip").write_text("x")
        db["keys"].insert_one({"_id": f"{user}/k", "user": user, "name": "k"})
        _session(db, user, {"_user_id": f"u:{user}", "username": user})
    _session(db, "anon", {"_fresh": False})
    _session(db, "json", {"_user_id": "u:bob"}, fmt="json")
    db["instance"].insert_one({"_id": "instance_id", "value": "x"})
    # leftovers of an earlier partial cleanup
    db["ghost"].insert_one({"_id": "cfg"})
    (data / "ghost").mkdir()
    return db, data


def test_dry_run_changes_nothing(env):
    db, data = env
    p = remove_users.plan(db, data, all_users=True, keep=["admin"])
    assert p["users"] == ["alice", "bob"]
    assert len(p["sessions"]["bob"]) == 2  # msgpack and json sessions
    assert p["keys"] == {"alice": 1, "bob": 1}
    assert db["users"].count_documents({}) == 3 and (data / "alice").is_dir()


def test_removes_everything_for_the_user(env):
    db, data = env
    remove_users.execute(db, remove_users.plan(db, data, users=["alice", "nobody"]))
    assert db["users"].find_one({"_id": "alice"}) is None
    assert "alice" not in db.list_collection_names()
    assert db["keys"].count_documents({"user": "alice"}) == 0
    assert not (data / "alice").exists()
    remaining = {session_user(d["val"]) for d in db["sessions"].find()}
    assert "alice" not in remaining and {"bob", "admin"} <= remaining
    # others and the instance untouched
    assert db["users"].count_documents({}) == 2 and (data / "bob").is_dir()
    assert db["instance"].count_documents({}) == 1
    assert (data / "backups" / "full-backup-1.zip").exists()
    assert "ghost" in db.list_collection_names()


def test_missing_user_reported(env):
    db, data = env
    p = remove_users.plan(db, data, users=["nobody"])
    assert p["missing"] == ["nobody"] and p["users"] == []


def test_all_with_keep_and_orphans(env):
    db, data = env
    p = remove_users.plan(db, data, all_users=True, keep=["admin"], orphans=True)
    assert p["orphan_collections"] == ["ghost"]
    assert [d.name for d in p["orphan_dirs"]] == ["ghost"]
    remove_users.execute(db, p)
    assert sorted(db.list_collection_names()) == ["admin", "instance", "keys", "sessions", "users"]
    assert sorted(d.name for d in data.iterdir()) == ["admin", "backups", "log", "mongo_dumps"]


def test_reserved_names_refused(env):
    db, data = env
    db["users"].insert_one({"_id": "keys"})  # should never exist, but never drop it
    p = remove_users.plan(db, data, all_users=True)
    assert p["refused"] == ["keys"] and "keys" not in p["users"]
    assert "keys" not in p["collections"]


def test_unsafe_name_never_leaves_data_dir(env):
    db, data = env
    assert remove_users._user_dir(data, "../etc") is None
    assert remove_users._user_dir(data, "backups") is None


def test_main_requires_yes(env, monkeypatch, capsys):
    db, data = env
    monkeypatch.setenv("MONGODB_URI", "mongodb://example")
    monkeypatch.setattr(remove_users, "APP_ROOT", data.parent)
    monkeypatch.setattr("pymongo.MongoClient", lambda *a, **k: {os.environ.get("MONGODB_DATABASE", "fwgui_database"): db})
    assert remove_users.main(["--user", "alice"]) == 0
    assert "Dry run" in capsys.readouterr().out and (data / "alice").is_dir()
    assert remove_users.main(["--user", "alice", "--yes"]) == 0
    assert not (data / "alice").exists()
