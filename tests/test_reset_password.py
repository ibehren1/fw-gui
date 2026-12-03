"""Tests for scripts/reset_password.py and package.admin_cli."""

import importlib.util
import os
from pathlib import Path

import mongomock
import msgspec
import pytest
from flask_bcrypt import Bcrypt

from package import admin_cli

SCRIPT = Path(__file__).parent.parent / "scripts" / "reset_password.py"
spec = importlib.util.spec_from_file_location("reset_password", SCRIPT)
reset_password = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reset_password)

OLD_HASH = Bcrypt().generate_password_hash("old-password").decode("utf-8")


@pytest.fixture
def db(monkeypatch):
    monkeypatch.delenv("MONGODB_USERS_COLLECTION", raising=False)
    db = mongomock.MongoClient()["fwgui_database"]
    for user, disabled in (("alice", False), ("bob", False), ("carol", True)):
        db["users"].insert_one({"_id": user, "email": "x", "password": OLD_HASH, "disabled": disabled})
        db["sessions"].insert_one({"id": f"session:{user}",
                                   "val": msgspec.msgpack.encode({"_user_id": f"u:{user}"})})
    return db


def test_random_password():
    pw = reset_password.random_password()
    assert len(pw) == 16 and set(pw) <= set(reset_password.ALPHABET)
    assert reset_password.random_password() != pw
    assert not set("0O1lI") & set(reset_password.ALPHABET)


def test_reset_stores_a_hash_the_app_accepts(db):
    account, logged_out = reset_password.reset_password(db, "alice", "N3wPassw0rdXyz")
    assert account["_id"] == "alice" and logged_out == 1
    stored = db["users"].find_one({"_id": "alice"})["password"]
    assert isinstance(stored, str) and "N3wPassw0rdXyz" not in stored
    assert Bcrypt().check_password_hash(stored, "N3wPassw0rdXyz")
    assert not Bcrypt().check_password_hash(stored, "old-password")
    # only alice changed and was logged out
    assert db["users"].find_one({"_id": "bob"})["password"] == OLD_HASH
    users = {admin_cli.session_user(d["val"]) for d in db["sessions"].find()}
    assert users == {"bob", "carol"}


def test_login_route_accepts_the_new_password(db):
    # The same check process_login uses.
    from package.auth_functions import _password_matches
    from package.user_store import User

    reset_password.reset_password(db, "bob", "Another1Passwd")
    user = User(db["users"].find_one({"_id": "bob"}))
    assert _password_matches(Bcrypt(), user, "Another1Passwd")


def test_unknown_user_changes_nothing(db):
    assert reset_password.reset_password(db, "nobody", "whatever12345") == (None, 0)
    assert db["sessions"].count_documents({}) == 3


def _main(db, monkeypatch, tmp_path, argv):
    monkeypatch.setenv("MONGODB_URI", "mongodb://example")
    monkeypatch.setattr(reset_password, "APP_ROOT", tmp_path)
    monkeypatch.setattr("pymongo.MongoClient",
                        lambda *a, **k: {os.environ.get("MONGODB_DATABASE", "fwgui_database"): db})
    return reset_password.main(argv)


def test_main_prints_the_password_once(db, monkeypatch, tmp_path, capsys):
    assert _main(db, monkeypatch, tmp_path, ["alice"]) == 0
    out = capsys.readouterr().out
    pw = out.split("\n")[2].strip()
    assert out.count(pw) == 1
    assert Bcrypt().check_password_hash(db["users"].find_one({"_id": "alice"})["password"], pw)


def test_main_disabled_and_missing(db, monkeypatch, tmp_path, capsys):
    assert _main(db, monkeypatch, tmp_path, ["carol"]) == 0
    assert "disabled" in capsys.readouterr().out
    assert _main(db, monkeypatch, tmp_path, ["nobody"]) == 1
    assert "No such user" in capsys.readouterr().err


def test_main_rejects_short_length(db, monkeypatch, tmp_path):
    with pytest.raises(SystemExit):
        _main(db, monkeypatch, tmp_path, ["alice", "--length", "8"])


def test_connect_needs_a_uri(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("MONGODB_URI", raising=False)
    assert admin_cli.connect(tmp_path) is None
    assert "MONGODB_URI" in capsys.readouterr().err
