"""Tests for the Add set commands routes: preview, apply, staleness, snapshot."""

import copy
import json
import re
from html import unescape
from pathlib import Path
from unittest.mock import patch

import pytest

# The pre-4.4.19 two-chain example: small enough to reason about a merge.
EXAMPLE = Path(__file__).parent / "fixtures" / "minimal_config.json"
LINES = "set firewall ipv4 name WAN_IN rule 10 log\nset system host-name fw\n"


@pytest.fixture
def store():
    """One stored config (test_firewall) behind read/write/snapshot patches."""
    state = {"doc": json.loads(EXAMPLE.read_text()), "writes": [], "snapshots": []}

    def read(filename, *args, **kwargs):
        assert filename.endswith("/test_firewall")
        return copy.deepcopy(state["doc"])

    def write(filename, data, snapshot="current"):
        state["writes"].append((filename, copy.deepcopy(data)))
        state["doc"] = copy.deepcopy(data)

    def snap(filename, tag=""):
        state["snapshots"].append((filename, tag))
        return "2026-11-30_10-00-00"

    patches = [
        patch("app.read_user_data_file", side_effect=read),
        patch("app.write_user_data_file", side_effect=write),
        patch("app.create_snapshot", side_effect=snap),
        patch("app.list_user_files", return_value=["test_firewall"]),
        patch("app.list_snapshots", return_value=[]),
    ]
    for p in patches:
        p.start()
    yield state
    for p in patches:
        p.stop()


def _hidden(body, name):
    m = re.search(rf'name="{name}" value="([^"]*)"', body)
    return unescape(m.group(1)) if m else None


def _preview(auth_client, text=LINES, target="test_firewall"):
    return auth_client.post("/set_commands_preview", data={"target": target, "set_commands": text})


def test_configurations_page_has_the_form(auth_client, store):
    body = auth_client.get("/configurations").get_data(as_text=True)
    assert 'id="set-import"' in body and 'action="/set_commands_preview"' in body
    assert '<option value="test_firewall" selected>' in body


def test_preview_writes_nothing(auth_client, store):
    resp = _preview(auth_client)
    body = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "+ set firewall ipv4 name WAN_IN rule 10 log" in body
    assert "ipv4 chain WAN_IN" in body
    assert "set system host-name fw" in body and "not under set firewall" in body
    assert store["writes"] == [] and store["snapshots"] == []
    assert 'action="/set_commands_apply"' in body


def test_apply_snapshots_then_writes(auth_client, store):
    body = _preview(auth_client).get_data(as_text=True)
    digest = _hidden(body, "digest")
    resp = auth_client.post("/set_commands_apply", data={
        "target": "test_firewall", "digest": digest, "set_commands": LINES})
    assert resp.status_code == 302 and resp.headers["Location"].endswith("/display_config")
    assert store["snapshots"] == [("data/testuser/test_firewall", "before set import")]
    assert len(store["writes"]) == 1
    assert store["doc"]["ipv4"]["chains"]["WAN_IN"]["10"]["logging"]


def test_apply_refuses_a_stale_preview(auth_client, store):
    digest = _hidden(_preview(auth_client).get_data(as_text=True), "digest")
    store["doc"]["ipv4"]["chains"]["WAN_IN"]["20"]["description"] = "edited meanwhile"
    resp = auth_client.post("/set_commands_apply", data={
        "target": "test_firewall", "digest": digest, "set_commands": LINES})
    assert resp.status_code == 302
    assert store["writes"] == [] and store["snapshots"] == []
    page = auth_client.get("/configurations").get_data(as_text=True)
    assert "changed since the preview" in page


def test_nothing_to_change(auth_client, store):
    text = "set firewall group address-group DNS_Servers address '10.53.53.53'"
    body = _preview(auth_client, text).get_data(as_text=True)
    assert "No change" in body and 'action="/set_commands_apply"' not in body


@pytest.mark.parametrize("data,needle", [
    ({"target": "someone_else", "set_commands": LINES}, "Choose one of your configurations"),
    ({"target": "test_firewall", "set_commands": "  "}, "Paste or choose a file"),
    ({"target": "test_firewall", "set_commands": "set system host-name x"}, "No set firewall commands"),
])
def test_preview_errors(auth_client, store, data, needle):
    resp = auth_client.post("/set_commands_preview", data=data)
    assert resp.status_code == 302 and resp.headers["Location"].endswith("#set-import")
    assert needle in auth_client.get("/configurations").get_data(as_text=True)
    assert store["writes"] == []


def test_upload_file(auth_client, store):
    from io import BytesIO

    resp = auth_client.post("/set_commands_preview", data={
        "target": "test_firewall", "set_file": (BytesIO(LINES.encode()), "cmds.txt")},
        content_type="multipart/form-data")
    body = resp.get_data(as_text=True)
    assert "+ set firewall ipv4 name WAN_IN rule 10 log" in body
    # the uploaded text is carried to Apply
    assert "set firewall ipv4 name WAN_IN rule 10 log" in body.split('name="set_commands" hidden>')[1]


def test_apply_when_only_moving_an_extra_item(auth_client, store):
    line = "set firewall ipv4 name WAN_IN rule 10 inbound-interface name 'eth7'"
    store["doc"]["extra-items"] = [line]
    body = _preview(auth_client, line).get_data(as_text=True)
    assert "Moved from extra items" in body and "No change" not in body
    resp = auth_client.post("/set_commands_apply", data={
        "target": "test_firewall", "digest": _hidden(body, "digest"), "set_commands": line})
    assert resp.status_code == 302 and len(store["writes"]) == 1
    assert "extra-items" not in store["doc"]
    assert store["doc"]["ipv4"]["chains"]["WAN_IN"]["10"]["inbound_interface"] == "eth7"
