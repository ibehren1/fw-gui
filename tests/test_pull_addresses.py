"""
Tests for Pull Addresses on the push page.

Covers: interface_addresses_from_output (device JSON -> name: addresses),
        apply_pulled_addresses (only existing interfaces, only addresses),
        and the push route action (pinned key enforced, errors, no output echo)
"""

import json
from unittest.mock import patch

import pytest

from package.config_import import ConfigImportError, interface_addresses_from_output
from package.host_key_store import HostKeyMismatch
from package.interface_functions import apply_pulled_addresses

DEVICE = json.dumps({
    "interfaces": {
        "ethernet": {
            "eth0": {"address": "dhcp", "description": "WAN"},
            "eth1": {"address": ["10.1.0.1/24", "fd00:1::1/64"], "vif": {"10": {"address": "10.10.0.1/24"}}},
            "eth3": {},
        },
        "wireguard": {"wg0": {"address": "10.9.0.1/24", "private-key": "SECRET"}},
        "loopback": {"lo": {"address": "127.0.0.1/8"}},
    },
    "system": {"login": {"user": {"vyos": {"authentication": {"encrypted-password": "$6$hash"}}}}},
})


def test_addresses_from_output():
    assert interface_addresses_from_output("banner\n" + DEVICE) == {
        "eth0": ["dhcp"], "eth1": ["10.1.0.1/24", "fd00:1::1/64"], "eth1.10": ["10.10.0.1/24"],
        "eth3": [], "wg0": ["10.9.0.1/24"],
    }


@pytest.mark.parametrize("raw", ["", "no json", '{"firewall": {}}', "[1]"])
def test_addresses_from_output_needs_interfaces(raw):
    with pytest.raises(ConfigImportError):
        interface_addresses_from_output(raw)


class _Store:
    def __init__(self, doc):
        self.doc, self.writes = doc, 0

    def read(self, *a, **k):
        return json.loads(json.dumps(self.doc))

    def write(self, path, data, *a, **k):
        self.doc, self.writes = data, self.writes + 1


@pytest.fixture
def store(monkeypatch):
    s = _Store({"interfaces": [
        {"name": "eth0", "description": "WAN", "type": "public_wan"},
        {"name": "eth1", "description": "LAN", "addresses": ["10.1.0.1/24", "fd00:1::1/64"]},
        {"name": "eth2", "description": "DMZ", "addresses": ["10.2.0.1/24"]},
        {"name": "eth3", "description": "", "addresses": ["192.0.2.1/24"]},
    ]})
    monkeypatch.setattr("package.interface_functions.read_user_data_file", s.read)
    monkeypatch.setattr("package.interface_functions.write_user_data_file", s.write)
    return s


def test_apply_updates_only_existing_interfaces(app, mock_session, store):
    with app.test_request_context():
        text = apply_pulled_addresses(mock_session, interface_addresses_from_output(DEVICE))
    ifs = {i["name"]: i for i in store.doc["interfaces"]}
    assert ifs["eth0"] == {"name": "eth0", "description": "WAN", "type": "public_wan", "addresses": ["dhcp"]}
    assert ifs["eth1"]["addresses"] == ["10.1.0.1/24", "fd00:1::1/64"]
    assert ifs["eth2"]["addresses"] == ["10.2.0.1/24"]  # not on the device: left alone
    assert "addresses" not in ifs["eth3"]  # on the device with none: cleared
    assert len(ifs) == 4 and store.writes == 1
    assert "eth0: dhcp" in text and "eth3: (none)" in text
    assert "Already up to date: eth1" in text
    assert "Not on the firewall (left as they were): eth2" in text
    assert "eth1.10, wg0" in text


def test_apply_without_changes_does_not_write(app, mock_session, store):
    with app.test_request_context():
        text = apply_pulled_addresses(mock_session, {"eth1": ["10.1.0.1/24", "fd00:1::1/64"]})
    assert store.writes == 0 and "No addresses changed." in text


def _pull(auth_client, **patches):
    with patch("app.generate_config", return_value=("config", ["line"])), \
            patch("app.list_user_keys", return_value=[]), \
            patch("app.apply_pulled_addresses", return_value="SUMMARY") as apply, \
            patch("app.fetch_running_config", **patches) as fetch:
        resp = auth_client.post("/configuration_push", data={
            "username": "vyos", "password": "pw", "action": "Pull Addresses"})
    return resp, fetch, apply


def test_route_pulls_with_the_pinned_key(auth_client):
    resp, fetch, apply = _pull(auth_client, return_value=DEVICE)
    assert resp.status_code == 200
    args, kwargs = fetch.call_args
    # No host key passed: assemble_paramiko_driver_string enforces the pin.
    assert len(args) == 2 and "host_key" not in kwargs
    assert args[0]["username"] == "vyos"
    assert apply.call_args[0][1]["eth1"] == ["10.1.0.1/24", "fd00:1::1/64"]
    body = resp.get_data(as_text=True)
    assert "SUMMARY" in body
    # The device output (secrets included) is never echoed back.
    assert "SECRET" not in body and "$6$hash" not in body


def test_route_host_key_mismatch(auth_client):
    resp, _, apply = _pull(auth_client, side_effect=HostKeyMismatch("key changed"))
    assert "Host key verification failed!" in resp.get_data(as_text=True)
    apply.assert_not_called()


def test_route_login_error(auth_client):
    resp, _, apply = _pull(auth_client, side_effect=OSError("timed out"))
    assert "timed out" in resp.get_data(as_text=True)
    apply.assert_not_called()


def test_push_page_offers_the_button(auth_client):
    resp, _, _ = _pull(auth_client, return_value=DEVICE)
    assert 'value="Pull Addresses"' in resp.get_data(as_text=True)
