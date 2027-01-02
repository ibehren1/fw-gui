"""
Tests for managing chains and filters themselves, as opposed to their rules:
editing their own options (description, default action, default logging),
and deleting and duplicating chains.

Covers: the chain add form's logging checkbox reaching add_chain_to_data,
        chain edit (get_chain_detail, update_chain_in_data, the Edit link),
        filter edit (get_filter_detail, update_filter_in_data, the Edit link),
        chain delete (delete_chain_from_data, chain_jump_references),
        chain duplicate (duplicate_chain_in_data),
        new chain name and filter type checks (valid_new_chain, FILTER_TYPES)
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
                              "fw_chain": "WAN_LOCAL", "ip_version": "ipv4",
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


# ---------------------------------------------------------------------------
# Chain edit
# ---------------------------------------------------------------------------


def test_chain_view_links_to_chain_edit(auth_client, store):
    body = auth_client.get("/chain_view").get_data(as_text=True)
    assert "/chain_add?fw_chain=ipv4,WAN_LOCAL" in body or "/chain_add?fw_chain=ipv4%2CWAN_LOCAL" in body


def test_chain_edit_form_prefilled(auth_client, store):
    store.data["ipv4"]["chains"]["WAN_LOCAL"]["default"]["default_logging"] = True
    body = auth_client.get("/chain_add?fw_chain=ipv4,WAN_LOCAL").get_data(as_text=True)
    assert "Edit Chain" in body
    assert 'name="mode" value="edit"' in body
    assert 'value="WAN_LOCAL"' in body and "readonly" in body
    assert 'value="WAN to router"' in body
    assert 'type="hidden" name="ip_version" value="ipv4"' in body
    assert 'name="default_action" value="drop"\n                                   checked' in body
    assert 'name="logging" value="true"\n                               checked' in body


def test_chain_edit_form_keeps_unlisted_default_action(auth_client, store):
    store.data["ipv4"]["chains"]["WAN_LOCAL"]["default"]["default_action"] = "return"
    body = auth_client.get("/chain_add?fw_chain=ipv4,WAN_LOCAL").get_data(as_text=True)
    assert 'name="default_action" value="return"\n                                   checked' in body


@pytest.mark.parametrize("arg", ["ipv4,NOPE", "ipv5,WAN_LOCAL", "ipv4", "ipv4,"])
def test_chain_edit_unknown_chain_redirects(auth_client, store, arg):
    resp = auth_client.get(f"/chain_add?fw_chain={arg}")
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/chain_view")


def test_chain_edit_updates_options_and_keeps_rules(auth_client, store):
    rule_before = dict(store.data["ipv4"]["chains"]["WAN_LOCAL"]["10"])
    resp = auth_client.post(
        "/chain_add",
        data={"mode": "edit", "ip_version": "ipv4", "fw_chain": "WAN_LOCAL",
              "description": "new desc", "default_action": "reject",
              "logging": "true"},
    )
    assert resp.headers["Location"].endswith("/chain_view#ipv4WAN_LOCAL")
    chain = store.data["ipv4"]["chains"]["WAN_LOCAL"]
    assert chain["default"] == {"description": "new desc", "default_action": "reject",
                                "default_logging": True}
    assert chain["rule-order"] == ["10"]
    assert chain["10"] == rule_before


def test_chain_edit_unchecked_logging_clears_it(auth_client, store):
    store.data["ipv4"]["chains"]["WAN_LOCAL"]["default"]["default_logging"] = True
    auth_client.post(
        "/chain_add",
        data={"mode": "edit", "ip_version": "ipv4", "fw_chain": "WAN_LOCAL",
              "description": "d", "default_action": "drop"},
    )
    assert store.data["ipv4"]["chains"]["WAN_LOCAL"]["default"]["default_logging"] is False


def test_chain_edit_missing_chain_does_not_create_it(auth_client, store):
    auth_client.post(
        "/chain_add",
        data={"mode": "edit", "ip_version": "ipv4", "fw_chain": "GHOST",
              "description": "d", "default_action": "drop"},
    )
    assert "GHOST" not in store.data["ipv4"]["chains"]


def test_chain_add_refuses_existing_chain(auth_client, store):
    before = dict(store.data["ipv4"]["chains"]["WAN_LOCAL"]["default"])
    auth_client.post(
        "/chain_add",
        data={"ip_version": "ipv4", "fw_chain": "WAN_LOCAL", "description": "clobber",
              "default_action": "accept"},
    )
    assert store.data["ipv4"]["chains"]["WAN_LOCAL"]["default"] == before


# ---------------------------------------------------------------------------
# Filter edit
# ---------------------------------------------------------------------------


def test_filter_view_links_to_filter_edit(auth_client, store):
    body = auth_client.get("/filter_view").get_data(as_text=True)
    assert "/filter_add?filter=ipv4,input" in body or "/filter_add?filter=ipv4%2Cinput" in body


def test_filter_edit_form_prefilled(auth_client, store):
    store.data["ipv4"]["filters"]["input"]["log"] = "True"  # pre-4.3.31 form value
    body = auth_client.get("/filter_add?filter=ipv4,input").get_data(as_text=True)
    assert "Edit Filter" in body
    assert 'name="mode" value="edit"' in body
    assert 'value="Input"' in body
    assert 'type="hidden" name="ip_version" value="ipv4"' in body
    assert 'type="hidden" name="type" value="input"' in body
    assert 'name="default_action" value="drop"\n                                   checked' in body
    assert 'name="logging" value="True"\n                               checked' in body


@pytest.mark.parametrize("arg", ["ipv4,output", "ipv7,input", "ipv4"])
def test_filter_edit_unknown_filter_redirects(auth_client, store, arg):
    resp = auth_client.get(f"/filter_add?filter={arg}")
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/filter_view")


def test_filter_edit_updates_options_and_keeps_rules(auth_client, store):
    rules_before = dict(store.data["ipv4"]["filters"]["input"]["rules"])
    resp = auth_client.post(
        "/filter_add",
        data={"mode": "edit", "ip_version": "ipv4", "type": "input",
              "description": "new", "default_action": "accept", "logging": "True"},
    )
    assert resp.headers["Location"].endswith("/filter_view#ipv4input")
    filt = store.data["ipv4"]["filters"]["input"]
    assert filt["description"] == "new"
    assert filt["default-action"] == "accept"
    assert filt["log"] is True
    assert filt["rule-order"] == ["1"]
    assert filt["rules"] == rules_before


def test_filter_edit_works_before_first_rule(auth_client, store):
    store.data["ipv4"]["filters"]["forward"] = {
        "rule-order": [], "description": "", "default-action": "accept", "log": False,
    }
    auth_client.post(
        "/filter_add",
        data={"mode": "edit", "ip_version": "ipv4", "type": "forward",
              "description": "fwd", "default_action": "drop"},
    )
    assert store.data["ipv4"]["filters"]["forward"]["default-action"] == "drop"


def test_filter_edit_missing_filter_does_not_create_it(auth_client, store):
    auth_client.post(
        "/filter_add",
        data={"mode": "edit", "ip_version": "ipv4", "type": "output",
              "description": "d", "default_action": "drop"},
    )
    assert "output" not in store.data["ipv4"]["filters"]


def test_filter_add_refuses_existing_filter(auth_client, store):
    before = dict(store.data["ipv4"]["filters"]["input"])
    auth_client.post(
        "/filter_add",
        data={"ip_version": "ipv4", "type": "input", "description": "clobber",
              "default_action": "accept"},
    )
    assert store.data["ipv4"]["filters"]["input"] == before


# ---------------------------------------------------------------------------
# Chain delete
# ---------------------------------------------------------------------------


def _add_unreferenced_chain(store, name="SPARE"):
    store.data["ipv4"]["chains"][name] = {
        "rule-order": ["10"],
        "default": {"description": "", "default_action": "drop", "default_logging": False},
        "10": {"description": "r", "action": "accept", "protocol": "tcp"},
    }


def test_chain_view_has_delete_button(auth_client, store):
    body = auth_client.get("/chain_view").get_data(as_text=True)
    assert 'action="/chain_delete"' in body
    assert 'name="chain" value="ipv4,WAN_LOCAL"' in body


def test_chain_delete_removes_chain(auth_client, store):
    _add_unreferenced_chain(store)
    resp = auth_client.post("/chain_delete", data={"chain": "ipv4,SPARE"})
    assert resp.headers["Location"].endswith("/chain_view#ipv4")
    assert "SPARE" not in store.data["ipv4"]["chains"]
    assert "WAN_LOCAL" in store.data["ipv4"]["chains"]


def test_chain_delete_refused_while_filter_jumps_to_it(auth_client, store):
    resp = auth_client.post("/chain_delete", data={"chain": "ipv4,WAN_LOCAL"},
                            follow_redirects=True)
    assert "WAN_LOCAL" in store.data["ipv4"]["chains"]
    assert "input rule 1" in resp.get_data(as_text=True)


def test_chain_delete_ignores_other_family_jumps(auth_client, store):
    _add_unreferenced_chain(store)
    store.data["ipv6"] = {"filters": {"input": {"rule-order": ["1"], "rules": {
        "1": {"action": "jump", "fw_chain": "SPARE"}}}}}
    auth_client.post("/chain_delete", data={"chain": "ipv4,SPARE"})
    assert "SPARE" not in store.data["ipv4"]["chains"]


def test_chain_delete_warns_on_extra_items_mention(auth_client, store):
    _add_unreferenced_chain(store)
    store.data["extra-items"] = ["set firewall ipv4 name OTHER rule 5 jump-target SPARE"]
    resp = auth_client.post("/chain_delete", data={"chain": "ipv4,SPARE"},
                            follow_redirects=True)
    assert "SPARE" not in store.data["ipv4"]["chains"]
    assert "Extra items still mention SPARE" in resp.get_data(as_text=True)


@pytest.mark.parametrize("chain", ["ipv4,NOPE", "ipv9,WAN_LOCAL", "ipv4"])
def test_chain_delete_unknown_chain_changes_nothing(auth_client, store, chain):
    before = {k: dict(v) for k, v in store.data["ipv4"]["chains"].items()}
    auth_client.post("/chain_delete", data={"chain": chain})
    assert store.data["ipv4"]["chains"] == before


# ---------------------------------------------------------------------------
# Chain duplicate
# ---------------------------------------------------------------------------


def test_chain_view_links_to_duplicate(auth_client, store):
    body = auth_client.get("/chain_view").get_data(as_text=True)
    assert ("/chain_duplicate?fw_chain=ipv4,WAN_LOCAL" in body
            or "/chain_duplicate?fw_chain=ipv4%2CWAN_LOCAL" in body)


def test_chain_duplicate_form(auth_client, store):
    body = auth_client.get("/chain_duplicate?fw_chain=ipv4,WAN_LOCAL").get_data(as_text=True)
    assert 'name="chain" value="ipv4,WAN_LOCAL"' in body
    assert 'value="WAN_LOCAL_copy"' in body
    assert "all 1 rule," in body


@pytest.mark.parametrize("arg", ["ipv4,NOPE", "ipv5,WAN_LOCAL", ""])
def test_chain_duplicate_form_unknown_chain_redirects(auth_client, store, arg):
    resp = auth_client.get(f"/chain_duplicate?fw_chain={arg}")
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/chain_view")


def test_chain_duplicate_copies_options_and_rules(auth_client, store):
    resp = auth_client.post("/chain_duplicate",
                            data={"chain": "ipv4,WAN_LOCAL", "new_name": "LAN_LOCAL"})
    assert resp.headers["Location"].endswith("/chain_view#ipv4LAN_LOCAL")
    chains = store.data["ipv4"]["chains"]
    assert chains["LAN_LOCAL"] == chains["WAN_LOCAL"]
    # A deep copy: editing the copy leaves the source alone.
    chains["LAN_LOCAL"]["10"]["description"] = "changed"
    chains["LAN_LOCAL"]["rule-order"].append("20")
    assert chains["WAN_LOCAL"]["10"]["description"] == "SSH"
    assert chains["WAN_LOCAL"]["rule-order"] == ["10"]


@pytest.mark.parametrize("new_name", ["WAN_LOCAL", "", "bad name", "a.b", "-x", "x;y"])
def test_chain_duplicate_rejects_bad_or_taken_name(auth_client, store, new_name):
    before = set(store.data["ipv4"]["chains"])
    resp = auth_client.post("/chain_duplicate",
                            data={"chain": "ipv4,WAN_LOCAL", "new_name": new_name})
    assert "/chain_duplicate?fw_chain=ipv4" in resp.headers["Location"]
    assert set(store.data["ipv4"]["chains"]) == before


# ---------------------------------------------------------------------------
# New chain / filter name checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["", "bad name", "a.b", "-x", "x');alert(1);('", "x;y"])
def test_chain_add_rejects_bad_name(auth_client, store, name):
    before = set(store.data["ipv4"]["chains"])
    resp = auth_client.post(
        "/chain_add",
        data={"ip_version": "ipv4", "fw_chain": name, "description": "",
              "default_action": "drop"},
    )
    assert resp.headers["Location"].endswith("/chain_add")
    assert set(store.data["ipv4"]["chains"]) == before


def test_chain_add_rejects_bad_ip_version(auth_client, store):
    auth_client.post(
        "/chain_add",
        data={"ip_version": "ipv5", "fw_chain": "OK", "description": "",
              "default_action": "drop"},
    )
    assert "ipv5" not in store.data


def test_chain_add_strips_surrounding_space(auth_client, store):
    resp = auth_client.post(
        "/chain_add",
        data={"ip_version": "ipv4", "fw_chain": " LAN_IN ", "description": "",
              "default_action": "drop"},
    )
    assert resp.headers["Location"].endswith("/chain_view#ipv4LAN_IN")
    assert "LAN_IN" in store.data["ipv4"]["chains"]


def test_chain_add_form_has_name_pattern(auth_client, store):
    body = auth_client.get("/chain_add").get_data(as_text=True)
    assert 'pattern="[A-Za-z0-9][A-Za-z0-9_\\-]*"' in body


def test_chain_edit_keeps_legacy_name(auth_client, store):
    store.data["ipv4"]["chains"]["old.name"] = {
        "rule-order": [],
        "default": {"description": "", "default_action": "drop", "default_logging": False},
    }
    body = auth_client.get("/chain_add?fw_chain=ipv4,old.name").get_data(as_text=True)
    assert "pattern=" not in body
    auth_client.post(
        "/chain_add",
        data={"mode": "edit", "ip_version": "ipv4", "fw_chain": "old.name",
              "description": "kept", "default_action": "accept"},
    )
    assert store.data["ipv4"]["chains"]["old.name"]["default"]["description"] == "kept"


@pytest.mark.parametrize("ip_version, type", [
    ("ipv4", "prerouting"), ("ipv4", "x');alert(1);('"), ("ipv5", "input"),
])
def test_filter_add_rejects_bad_type_or_version(auth_client, store, ip_version, type):
    before = dict(store.data)
    before_filters = set(store.data["ipv4"]["filters"])
    resp = auth_client.post(
        "/filter_add",
        data={"ip_version": ip_version, "type": type, "description": "",
              "default_action": "drop"},
    )
    assert resp.headers["Location"].endswith("/filter_add")
    assert set(store.data) == set(before)
    assert set(store.data["ipv4"]["filters"]) == before_filters


# ---------------------------------------------------------------------------
# Chain rule interface match
# ---------------------------------------------------------------------------
def _rule_edit_form(auth_client, **fields):
    interfaces = [{"name": "bond0.41", "description": "WFH"}, {"name": "eth0", "description": ""}]
    groups = [{"ip_version": "ipv4", "group_name": "WANS", "group_desc": "",
               "group_type": "interface-group", "group_value": ["eth0"]}]
    with patch("app.list_interfaces", return_value=interfaces), \
            patch("app.assemble_detail_list_of_groups", return_value=groups):
        resp = auth_client.post("/chain_rule_add", data={
            "type": "edit", "chain": "ipv4,WAN_LOCAL", "name": "10", "action": "accept", **fields})
    assert resp.status_code == 200
    return resp.get_data(as_text=True)


def test_chain_rule_edit_preselects_interfaces(auth_client, store):
    body = _rule_edit_form(auth_client, inbound_interface="interface,bond0.41",
                           outbound_interface="interface_group,WANS")
    assert body.count('<option value="interface,bond0.41" selected>') == 1
    assert body.count('<option value="interface_group,WANS" selected>') == 1
    assert "(not in list)" not in body


def test_chain_rule_edit_keeps_unlisted_interface(auth_client, store):
    body = _rule_edit_form(auth_client, inbound_interface="interface,!eth0", outbound_interface="")
    assert '<option value="interface,!eth0" selected>!eth0 (not in list)</option>' in body
    assert body.count("(not in list)") == 1


def test_chain_view_shows_and_posts_interfaces(auth_client, store):
    store.data["ipv4"]["chains"]["WAN_LOCAL"]["10"].update(
        inbound_interface="bond0.41", inbound_interface_type="interface",
        outbound_interface="WANS", outbound_interface_type="interface_group")
    body = auth_client.get("/chain_view").get_data(as_text=True)
    assert '<span class="mono">bond0.41</span>' in body
    assert 'data-ref="ipv4|interface-group|WANS"' in body
    assert 'name="inbound_interface" value="interface,bond0.41"' in body
    assert 'name="outbound_interface" value="interface_group,WANS"' in body
