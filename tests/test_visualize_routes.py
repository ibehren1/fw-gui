"""
Tests for the /visualize route.

Covers: login and selection guards, the page shell and nav entry, the
        embedded model (escaped JSON), and the example config end to end
"""

import json
from unittest.mock import patch

from package.visualize_functions import build_model


def _get(client, data):
    with patch("app.list_user_files", return_value=["test_firewall"]), \
            patch("app.list_snapshots", return_value=[]), \
            patch("package.visualize_functions.read_user_data_file", return_value=data):
        return client.get("/visualize")


def _model(body):
    raw = body.split('<script type="application/json" id="viz-model">', 1)[1].split("</script>", 1)[0]
    return json.loads(raw)


def test_requires_login(client, flask_app):
    with flask_app.app_context():
        resp = client.get("/visualize")
    assert resp.status_code == 302 and "/user_login" in resp.headers["Location"]


def test_requires_a_selected_config(auth_client):
    with auth_client.session_transaction() as sess:
        sess.pop("firewall_name", None)
    resp = auth_client.get("/visualize")
    assert resp.status_code == 302


def test_page_shell_nav_and_model(auth_client, example_user_data):
    resp = _get(auth_client, example_user_data)
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    for view in ("flow", "map", "zones", "sankey"):
        assert f'data-view="{view}"' in body
    assert 'class="nav-item active" href="/visualize"' in body
    assert 'data-url-chain="/chain_view"' in body
    # The interface type filter is filled in by visualize.js from the model.
    assert 'id="viz-types"' in body
    assert 'data-fold-all="collapse"' in body and 'data-fold-all="expand"' in body
    assert 'id="viz-fit"' in body
    assert "visualize.js" in body
    assert _model(body) == json.loads(json.dumps(build_model(example_user_data)))


def test_model_json_cannot_close_the_script(auth_client):
    data = {"ipv4": {"chains": {"C": {"default": {"description": "</script><b>x", "default_action": "drop"},
                                      "rule-order": []}}}}
    body = _get(auth_client, data).get_data(as_text=True)
    assert "</script><b>x" not in body
    assert _model(body)["families"]["ipv4"]["chains"][0]["description"] == "</script><b>x"


def test_missing_document_renders_empty(auth_client):
    body = _get(auth_client, None).get_data(as_text=True)
    model = _model(body)
    assert model["families"]["ipv4"]["empty"] and model["families"]["ipv6"]["empty"]
