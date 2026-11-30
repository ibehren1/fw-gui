"""
Tests for the /graylog_settings and /logs routes.

Graylog itself is never contacted: client_for is patched with a fake client
that answers from the captured fixture lines.
"""

import csv
import re
from pathlib import Path
from unittest.mock import patch

import pytest

from package.graylog_client import GraylogError
from package.graylog_settings import set_settings

FIXTURES = Path(__file__).parent / "fixtures" / "graylog"
TOKEN = "route-test-token-xyz"


def config(**graylog):
    data = {
        "system": {"hostname": "10.0.0.1", "port": "22"},
        "ipv4": {"chains": {
            "corp_desktop_out": {
                "default": {"description": "", "default_action": "drop", "default_logging": True},
                "rule-order": ["20"],
                "20": {"description": "block <b>bad</b>", "action": "drop", "logging": "on"},
            },
        }},
    }
    if graylog:
        set_settings(data, {"url": "https://graylog.example.com", "token": TOKEN,
                            "source": "", "tls": "verify", **graylog}, "test-secret-key")
    return data


class FakeClient:
    def __init__(self, counts=None, error=None):
        with open(FIXTURES / "messages.csv", newline="") as handle:
            self.rows = [{"timestamp": r["timestamp"], "source": r["source"], "message": r["message"]}
                         for r in csv.DictReader(handle)]
        self._counts = counts or {}
        self.error = error
        self.queries = []

    def counts(self, base, queries, seconds):
        if self.error:
            raise GraylogError(self.error)
        self.queries.append(base)
        return {k: self._counts.get(k, 0) for k in queries}

    def messages(self, query, seconds, cap):
        return self.rows[:cap], len(self.rows)

    def server_version(self):
        if self.error:
            raise GraylogError(self.error)
        return "7.2.2"

    def sources(self):
        return [("vyos-lab", 1234), ("other-fw", 5)]


@pytest.fixture
def store(mock_read_write):
    def _store(data):
        return mock_read_write("package.graylog_settings", data)
    return _store


def _get(auth_client, url):
    with patch("app.list_user_files", return_value=["test_firewall"]), \
            patch("app.list_snapshots", return_value=[]):
        return auth_client.get(url)


def _post(auth_client, url, data):
    with patch("app.list_user_files", return_value=["test_firewall"]), \
            patch("app.list_snapshots", return_value=[]):
        return auth_client.post(url, data=data)


def test_requires_login(client, flask_app):
    for url in ("/logs", "/graylog_settings"):
        with flask_app.app_context():
            resp = client.get(url)
        assert resp.status_code == 302 and "/user_login" in resp.headers["Location"]


def test_logs_not_configured(auth_client, store):
    store(config())
    body = _get(auth_client, "/logs").get_data(as_text=True)
    assert "Graylog is not set up" in body
    assert 'class="nav-item active" href="/logs"' in body


def test_logs_page(auth_client, store):
    store(config(source="vyos-lab"))
    fake = FakeClient({"ipv4-NAM-corp_desktop_ou-default-D": 4321})
    with patch("app.client_for", return_value=fake):
        resp = _get(auth_client, "/logs?range=4h&actions=all")
    body = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert fake.queries == ['source:"vyos-lab"']
    assert "4,321" in body and "corp_desktop_out" in body
    assert "block &lt;b&gt;bad&lt;/b&gt;" in body  # descriptions escaped
    assert "10.1.1.70" in body  # a sampled TCP line
    assert "Logged by the firewall, not by this configuration" in body
    assert "ipv4-NAM-mgmt_local-default-D" in body
    assert 'value="4h" selected' in body
    assert TOKEN not in body


def test_logs_source_defaults_to_ssh_hostname(auth_client, store):
    store(config())
    data = config(source="")
    store(data)
    fake = FakeClient()
    with patch("app.client_for", return_value=fake):
        _get(auth_client, "/logs")
    assert fake.queries == ['source:"10.0.0.1"']


def test_logs_bad_params_and_graylog_error(auth_client, store):
    store(config(source="fw"))
    with patch("app.client_for", return_value=FakeClient(error="Could not connect to Graylog.")):
        body = _get(auth_client, "/logs?range=nope&src=bad").get_data(as_text=True)
    assert "Could not connect to Graylog." in body
    assert "Unknown time range" in body and "SRC must be a single IP address" in body


def test_settings_save_hides_token(auth_client, store):
    capture = store(config())
    resp = _post(auth_client, "/graylog_settings", {
        "action": "save", "url": "https://graylog.example.com/", "token": TOKEN,
        "source": "vyos-lab", "tls": "insecure",
    })
    assert resp.status_code == 302
    stored = capture.written_data["system"]["graylog"]
    assert stored["url"] == "https://graylog.example.com" and stored["tls"] == "insecure"
    assert TOKEN not in str(stored)
    body = _get(auth_client, "/graylog_settings").get_data(as_text=True)
    assert "Graylog settings saved." in body
    assert TOKEN not in body and stored["token_enc"] not in body
    assert "Set (leave blank to keep)" in body
    assert re.search(r'value="insecure"[^>]*checked', body)


def test_settings_save_error(auth_client, store):
    capture = store(config())
    _post(auth_client, "/graylog_settings", {"action": "save", "url": "nope", "token": "x"})
    assert capture.written_data is None
    body = _get(auth_client, "/graylog_settings").get_data(as_text=True)
    assert "must start with http" in body


def test_settings_test_lists_sources(auth_client, store):
    store(config(source="vyos-lab"))
    with patch("app.client_for", return_value=FakeClient()):
        body = _post(auth_client, "/graylog_settings", {"action": "test"}).get_data(as_text=True)
    assert "Graylog 7.2.2" in body
    assert 'data-fill-source="other-fw"' in body
    assert "in use" in body


def test_settings_test_error(auth_client, store):
    store(config(source="vyos-lab"))
    with patch("app.client_for", return_value=FakeClient(error="Graylog rejected the token (HTTP 401).")):
        body = _post(auth_client, "/graylog_settings", {"action": "test"}).get_data(as_text=True)
    assert "Graylog rejected the token" in body


def test_settings_clear(auth_client, store):
    capture = store(config(source="vyos-lab"))
    _post(auth_client, "/graylog_settings", {"action": "clear"})
    assert "graylog" not in capture.written_data["system"]


def test_plain_http_warning(auth_client, store):
    data = config()
    set_settings(data, {"url": "http://graylog.lan:9000", "token": TOKEN, "tls": "verify"},
                 "test-secret-key")
    store(data)
    body = _get(auth_client, "/graylog_settings").get_data(as_text=True)
    assert "plain HTTP" in body


@pytest.mark.parametrize("page,kind,patched", [
    ("/chain_view", "chain", "app.assemble_detail_list_of_chains"),
    ("/filter_view", "filter", "app.assemble_detail_list_of_filters"),
])
def test_logs_button_on_chain_and_filter_views(auth_client, store, page, kind, patched):
    listing = {"ipv4": {"corp_desktop_out": {"description": "", "rules": []}}}
    for configured, expected in ((False, False), (True, True)):
        store(config(source="fw") if configured else config())
        with patch(patched, return_value=listing):
            body = _get(auth_client, page).get_data(as_text=True)
        link = f'href="/logs?element=ipv4:{kind}:corp_desktop_out&amp;range=1h"'
        assert (link in body) is expected, (page, configured)


def test_visualize_hits_json(auth_client, store):
    store(config(source="vyos-lab"))
    fake = FakeClient({"ipv4-NAM-corp_desktop_ou-default-D": 4321})
    fake.counts = lambda base, queries, seconds: {
        k: 4321 if k == "p|ipv4-NAM-corp_desktop_ou-default-D" else 0 for k in queries}
    with patch("app.client_for", return_value=fake):
        resp = auth_client.get("/visualize/hits.json?range=bogus")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["range"] == "1h"
    assert data["families"]["ipv4"]["rules"]["chain:corp_desktop_out:default"] == 4321
    assert TOKEN not in resp.get_data(as_text=True)


def test_visualize_hits_json_errors(auth_client, store):
    store(config())
    resp = auth_client.get("/visualize/hits.json")
    assert resp.status_code == 409 and "not set up" in resp.get_json()["error"]
    store(config(source="fw"))
    with patch("app.client_for", return_value=FakeClient(error="Could not connect to Graylog.")):
        resp = auth_client.get("/visualize/hits.json")
    assert resp.status_code == 502 and resp.get_json() == {"error": "Could not connect to Graylog."}


def test_visualize_log_hits_control_only_when_configured(auth_client, store):
    for configured in (False, True):
        data = config(source="fw") if configured else config()
        store(data)
        with patch("package.visualize_functions.read_user_data_file", return_value=data):
            body = _get(auth_client, "/visualize").get_data(as_text=True)
        assert ('id="viz-hits"' in body) is configured
        assert ('data-url-hits="/visualize/hits.json"' in body) is configured
        if configured:
            assert '<option value="">Off</option>' in body and '<option value="7d">7 days</option>' in body
