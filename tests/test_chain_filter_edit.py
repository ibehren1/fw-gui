"""
Tests for editing a chain's or filter's own options (description, default
action, default logging) through /chain_add and /filter_add.

Covers: the chain add form's logging checkbox reaching add_chain_to_data
"""

from unittest.mock import patch

import pytest


def _data():
    return {
        "version": "1",
        "ipv4": {
            "chains": {
                "WAN_LOCAL": {
                    "rule-order": ["10"],
                    "default": {"default_action": "drop", "default_logging": False,
                                "description": "WAN to router"},
                    "10": {"description": "SSH", "action": "accept", "protocol": "tcp"},
                }
            },
            "filters": {
                "input": {
                    "rule-order": ["1"],
                    "description": "Input",
                    "default-action": "drop",
                    "log": False,
                    "rules": {
                        "1": {"description": "a", "action": "jump",
                              "jump_target": "WAN_LOCAL", "ip_version": "ipv4",
                              "interface": "eth0", "direction": "in"},
                    },
                }
            },
        },
    }


class Store:
    def __init__(self):
        self.data = _data()

    def read(self, *a, **k):
        return self.data

    def write(self, path, data, *a, **k):
        self.data = data


@pytest.fixture
def store():
    store = Store()
    patches = [
        patch(f"package.{module}.{name}", getattr(store, op))
        for module in ("chain_functions", "filter_functions")
        for name, op in (("read_user_data_file", "read"),
                         ("write_user_data_file", "write"))
    ] + [
        patch("app.read_user_data_file", store.read),
        patch("app.list_user_files", return_value=["testfirewall"]),
        patch("app.list_snapshots", return_value=[]),
        patch("app.list_flowtables", return_value=[]),
    ]
    for p in patches:
        p.start()
    yield store
    for p in patches:
        p.stop()


def test_chain_add_form_logging_checkbox_matches_handler(auth_client, store):
    body = auth_client.get("/chain_add").get_data(as_text=True)
    assert 'type="checkbox" name="logging"' in body
    assert "enable_logging" not in body
    assert 'name="chain_type"' not in body


def test_chain_add_logging_checkbox_sets_default_logging(auth_client, store):
    auth_client.post(
        "/chain_add",
        data={"ip_version": "ipv4", "fw_chain": "LAN_IN", "description": "x",
              "default_action": "drop", "logging": "true"},
    )
    assert store.data["ipv4"]["chains"]["LAN_IN"]["default"]["default_logging"] is True
