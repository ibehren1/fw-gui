"""
Tests for the shared page layout (basic_page.html) and the Configurations page.

Covers: theme attribute on <html>, top-bar config switcher, nav, /configurations
"""

from unittest.mock import patch


def _patched():
    return [
        patch("app.list_user_files", return_value=["edge-fw-01", "lab-fw"]),
        patch("app.list_snapshots",
              return_value=[{"id": "edge-fw-01", "name": "2026-11-14", "tag": "pre-bgp"}]),
    ]


def _get(client, path):
    ctx = _patched()
    for c in ctx:
        c.start()
    try:
        return client.get(path)
    finally:
        for c in ctx:
            c.stop()


def test_logged_out_page_is_dark(client, flask_app):
    # flask_app keeps an app context pushed for the whole session, and
    # Flask-Login caches the user on g; a fresh context drops any user an
    # earlier test logged in.
    with flask_app.app_context():
        body = client.get("/user_login").get_data(as_text=True)
    assert 'data-theme="dark"' in body
    assert 'class="nav"' not in body


def test_configurations_page_lists_configs_and_snapshots(auth_client):
    resp = _get(auth_client, "/configurations")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert 'value="edge-fw-01"' in body
    assert 'value="lab-fw"' in body
    assert 'value="test_firewall/create"' in body
    assert 'value="edge-fw-01/2026-11-14"' in body
    assert 'value="edge-fw-01/delete/2026-11-14"' in body
    assert "pre-bgp" in body
    for action in ("/create_config", "/delete_config", "/upload_json"):
        assert f'action="{action}"' in body
    assert 'href="/download_config"' in body
    assert 'href="/download_json"' in body


def test_top_bar_switcher_and_nav(auth_client):
    body = _get(auth_client, "/configurations").get_data(as_text=True)
    assert 'id="cfg-select"' in body
    assert 'class="nav-item active" href="/configurations"' in body
    # A firewall is selected in auth_client, so Build/Deploy links are shown.
    assert 'href="/chain_view"' in body
    assert 'href="/configuration_push"' in body
    # Downloads live on the Configurations page, not in the nav.
    nav = body.split('<nav class="nav"', 1)[1].split("</nav>", 1)[0]
    assert "download_config" not in nav


def test_configurations_without_firewall(auth_client):
    with auth_client.session_transaction() as sess:
        sess.pop("firewall_name", None)
    body = _get(auth_client, "/configurations").get_data(as_text=True)
    assert 'value="test_firewall/create"' not in body
    assert 'href="/chain_view"' not in body


def test_page_without_config_list_still_shows_selected_config(auth_client):
    # The change-password route passes neither file_list nor firewall_name;
    # the top bar falls back to the session and links to the Configurations page.
    body = auth_client.get("/user_change_password").get_data(as_text=True)
    assert 'class="cfg-select cfg-link"' in body
    assert ">test_firewall</a>" in body
    assert 'href="/chain_view"' in body


def test_logged_in_user_on_login_page(auth_client):
    # user_login overrides the template's session variable with a string; the
    # layout must not treat it as the session.
    assert auth_client.get("/user_login").status_code == 200


def test_interfaces_page_shows_types_and_edit(auth_client):
    interfaces = [
        {"name": "eth0", "description": "WAN", "type": "public_wan"},
        {"name": "eth9", "description": "", "type": "custom", "type_label": "Guest", "type_color": "pink"},
        {"name": "wg0", "description": ""},
    ]
    with patch("app.list_interfaces", return_value=interfaces), \
            patch("app.list_user_files", return_value=[]), patch("app.list_snapshots", return_value=[]):
        body = auth_client.get("/interface_view").get_data(as_text=True)
    assert 'iftype iftype-public_wan' in body and "Public WAN" in body
    assert 'iftype iftype-c-pink' in body and ">Guest<" not in body.split("iftype-c-pink", 1)[0][-5:]
    assert "Unassigned" in body
    assert 'name="interface_type" value="custom"' in body
    assert 'name="interface_type" value=""' in body  # untyped interface posts no type
    assert 'value="None"' not in body


def test_interface_edit_form_preselects_type(auth_client):
    with patch("app.list_user_files", return_value=[]), patch("app.list_snapshots", return_value=[]):
        body = auth_client.post("/interface_add", data={
            "type": "edit", "interface_name": "eth9", "interface_desc": "",
            "interface_type": "custom", "type_label": "Guest", "type_color": "brown",
        }).get_data(as_text=True)
    assert "Edit Interface" in body
    assert 'value="custom" checked' in body
    assert 'value="brown" checked' in body
    assert "readonly" in body


def test_interface_types_show_on_flowtables_and_pickers(auth_client):
    interfaces = [{"name": "eth0", "description": "WAN", "type": "public_wan"},
                  {"name": "eth9", "description": "", "type": "custom", "type_label": "Guest", "type_color": "pink"}]
    with patch("app.list_interfaces", return_value=interfaces), \
            patch("app.list_flowtables", return_value=[{"name": "FT", "description": "", "interfaces": ["eth0", "eth9"]}]), \
            patch("app.list_user_files", return_value=[]), patch("app.list_snapshots", return_value=[]):
        flow = auth_client.get("/flowtable_view").get_data(as_text=True)
        form = auth_client.get("/flowtable_add").get_data(as_text=True)
    assert flow.count('class="chip chip-if"') == 2
    assert "iftype-public_wan" in flow and "iftype-c-pink" in flow
    assert "iftype-public_wan" in form and ">Guest<" in form


def test_filter_rule_interface_picker_names_the_type(auth_client):
    interfaces = [{"name": "eth0", "description": "WAN", "type": "public_wan"},
                  {"name": "eth9", "description": "", "type": "custom", "type_label": "Guest", "type_color": "pink"},
                  {"name": "wg0", "description": ""}]
    with patch("app.list_interfaces", return_value=interfaces), \
            patch("app.list_flowtables", return_value=[]), \
            patch("app.assemble_list_of_filters", return_value=[("ipv4", "input")]), \
            patch("app.assemble_list_of_chains", return_value=[("ipv4", "WAN_IN")]), \
            patch("app.list_user_files", return_value=[]), patch("app.list_snapshots", return_value=[]):
        body = auth_client.get("/filter_rule_add?filter=ipv4,input").get_data(as_text=True)
    assert "eth0 - WAN [Public WAN]</option>" in body
    assert "eth9 [Guest]</option>" in body
    assert ">wg0</option>" in body


def _filter_rule_form(client, method="get", data=None):
    flowtables = [{"name": "FT_WAN", "description": "Offload", "interfaces": ["eth0"]},
                  {"name": "FT_LAN", "description": "", "interfaces": []}]
    with patch("app.list_interfaces", return_value=[{"name": "eth0", "description": ""}]), \
            patch("app.list_flowtables", return_value=flowtables), \
            patch("app.assemble_list_of_filters", return_value=[("ipv4", "forward")]), \
            patch("app.assemble_list_of_chains", return_value=[("ipv4", "WAN_IN")]), \
            patch("app.list_user_files", return_value=[]), patch("app.list_snapshots", return_value=[]):
        if method == "get":
            return client.get("/filter_rule_add?filter=ipv4,forward")
        return client.post("/filter_rule_add", data=data)


def test_filter_rule_form_renders_with_flowtables(auth_client):
    # Regression: the template indexed flowtable[0]/[1], but list_flowtables()
    # returns dicts, so the page 500'd whenever any flowtable existed.
    resp = _filter_rule_form(auth_client)
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert '<option value="FT_WAN" >' in body
    assert "FT_WAN - Offload" in body
    assert '<option value="FT_LAN" >' in body


def test_filter_rule_edit_preselects_offload_flowtable(auth_client):
    resp = _filter_rule_form(auth_client, "post", {
        "type": "edit", "filter": "ipv4,forward", "name": "20", "description": "",
        "action": "offload", "direction": "", "ip_version": "ipv4",
        "target": "FT_LAN", "interface": "",
    })
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert '<option value="FT_LAN" selected>' in body
    assert '<option value="FT_WAN" >' in body


def test_filter_rule_edit_preselects_jump_chain(auth_client):
    # Regression: a stored rule's fw_chain is the bare chain name, but the
    # options are "ipv4,NAME", so editing always fell back to the first chain.
    chains = [("ipv4", "WAN_IN"), ("ipv4", "LAN_IN"), ("ipv6", "LAN_IN")]
    with patch("app.list_interfaces", return_value=[{"name": "eth0", "description": ""}]), \
            patch("app.list_flowtables", return_value=[]), \
            patch("app.assemble_list_of_filters", return_value=[("ipv4", "forward")]), \
            patch("app.assemble_list_of_chains", return_value=chains), \
            patch("app.list_user_files", return_value=[]), patch("app.list_snapshots", return_value=[]):
        resp = auth_client.post("/filter_rule_add", data={
            "type": "edit", "filter": "ipv4,forward", "name": "20", "description": "",
            "action": "jump", "direction": "inbound-interface", "ip_version": "ipv4",
            "target": "LAN_IN", "interface": "eth0",
        })
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "<option value='ipv4,LAN_IN' selected>" in body
    assert "<option value='ipv4,WAN_IN' >" in body
    assert "<option value='ipv6,LAN_IN' >" in body


def test_flowtable_edit_prechecks_member_interfaces(auth_client):
    # Regression: the view posts members as interface_<name>, but the form
    # only looked at "interfaces", so editing unchecked every interface.
    import re
    interfaces = [{"name": "eth0", "description": ""}, {"name": "eth1", "description": ""}]
    with patch("app.list_interfaces", return_value=interfaces), \
            patch("app.list_user_files", return_value=[]), patch("app.list_snapshots", return_value=[]):
        resp = auth_client.post("/flowtable_add", data={
            "type": "edit", "flowtable_name": "FT", "flowtable_desc": "",
            "interface_eth0": "checked",
        })
    assert resp.status_code == 200
    boxes = dict(re.findall(r'name="interface_(\w+)" value="\w+"\s*([^>]*)>', resp.get_data(as_text=True)))
    assert boxes["eth0"].strip() == "checked"
    assert boxes["eth1"].strip() == ""


def test_chain_rule_edit_preselects_domain_and_mac_groups(auth_client):
    # Regression: the form had no domain/MAC group choice, so editing an
    # imported rule using one showed no address type and no group.
    groups = [
        {"ip_version": "ipv4", "group_name": "BAD", "group_type": "domain-group", "group_desc": "", "group_value": []},
        {"ip_version": "ipv6", "group_name": "BAD", "group_type": "domain-group", "group_desc": "", "group_value": []},
        {"ip_version": "ipv4", "group_name": "OK", "group_type": "domain-group", "group_desc": "", "group_value": []},
        {"ip_version": "ipv4", "group_name": "PCS", "group_type": "mac-group", "group_desc": "", "group_value": []},
    ]
    with patch("app.assemble_list_of_chains", return_value=[("ipv4", "WAN_IN")]), \
            patch("app.assemble_detail_list_of_groups", return_value=groups), \
            patch("app.list_user_files", return_value=[]), patch("app.list_snapshots", return_value=[]):
        resp = auth_client.post("/chain_rule_add", data={
            "type": "edit", "chain": "ipv4,WAN_IN", "name": "10", "description": "",
            "action": "drop", "ip_version": "ipv4",
            "source_address_type": "mac_group", "source_address": "PCS",
            "dest_address_type": "domain_group", "dest_address": "BAD",
        })
    assert resp.status_code == 200
    body = " ".join(resp.get_data(as_text=True).split())
    assert 'name="source_address_type" value="mac_group" checked>' in body
    assert 'name="dest_address_type" value="domain_group" checked>' in body
    assert 'name="source_address_type" value="address" >' in body
    assert '<option value="ipv4,PCS" selected>' in body
    assert '<option value="ipv4,BAD" selected>' in body
    assert '<option value="ipv4,OK" >' in body
    # A legacy copy of the same domain group under ipv6 lists once.
    assert 'value="ipv6,BAD"' not in body


def test_chain_rule_edit_lists_shared_port_group_once(auth_client):
    # A port group with a legacy copy under both families was listed twice,
    # both options marked selected on edit.
    groups = [
        {"ip_version": "ipv4", "group_name": "WEB", "group_type": "port-group", "group_desc": "", "group_value": []},
        {"ip_version": "ipv6", "group_name": "WEB", "group_type": "port-group", "group_desc": "", "group_value": []},
    ]
    with patch("app.assemble_list_of_chains", return_value=[("ipv4", "WAN_IN")]), \
            patch("app.assemble_detail_list_of_groups", return_value=groups), \
            patch("app.list_user_files", return_value=[]), patch("app.list_snapshots", return_value=[]):
        resp = auth_client.post("/chain_rule_add", data={
            "type": "edit", "chain": "ipv4,WAN_IN", "name": "10", "description": "",
            "action": "accept", "ip_version": "ipv4", "dest_port": "WEB",
            "source_address_type": "address", "dest_address_type": "address",
        })
    body = " ".join(resp.get_data(as_text=True).split())
    assert body.count('<option value="ipv4,WEB" selected>') == 1  # destination only
    assert 'value="ipv6,WEB"' not in body


def test_interfaces_grouped_by_type_in_order(auth_client):
    interfaces = [
        {"name": "wg0", "description": ""},
        {"name": "eth9", "description": "", "type": "custom", "type_label": "Guest", "type_color": "pink"},
        {"name": "eth1", "description": "", "type": "lan"},
        {"name": "eth0", "description": "", "type": "public_wan"},
    ]
    with patch("app.list_interfaces", return_value=interfaces), \
            patch("app.list_user_files", return_value=[]), patch("app.list_snapshots", return_value=[]):
        body = auth_client.get("/interface_view").get_data(as_text=True)
    ids = ["if-public_wan", "if-lan", "if-custom", "if-unassigned"]
    positions = [body.index(f'id="{i}"') for i in ids]
    assert positions == sorted(positions)
    # Types with no interfaces get no section.
    assert 'id="if-private_wan"' not in body and 'id="if-dmz"' not in body
    assert "interface_type=lan" in body


def test_interface_add_preselects_type_from_query(auth_client):
    with patch("app.list_user_files", return_value=[]), patch("app.list_snapshots", return_value=[]):
        body = auth_client.get("/interface_add?interface_type=dmz").get_data(as_text=True)
        bogus = auth_client.get("/interface_add?interface_type=nope").get_data(as_text=True)
    assert 'value="dmz" checked' in body
    assert 'name="interface_type" value="" checked' in bogus


def test_layout_does_not_load_jquery(auth_client):
    # jQuery 1.6.2 had known XSS issues and nothing used it; it was removed.
    with patch("app.list_user_files", return_value=[]), patch("app.list_snapshots", return_value=[]):
        body = auth_client.get("/configurations").get_data(as_text=True)
    assert "jquery" not in body.lower()


def test_static_urls_carry_the_version(auth_client, flask_app):
    # An upgrade must fetch its own CSS/JS rather than a cached copy of the
    # previous release's (the 4.0 restyle changed both completely).
    version = flask_app.jinja_env.globals["ASSET_VERSION"]
    with patch("app.list_user_files", return_value=[]), patch("app.list_snapshots", return_value=[]):
        body = auth_client.get("/configurations").get_data(as_text=True)
    assert f"/static/styles.css?v={version}" in body
    assert "/static/styles.css\"" not in body


def test_filter_rule_edit_keeps_log_and_disable_checked(auth_client):
    resp = _filter_rule_form(auth_client, "post", {
        "type": "edit", "filter": "ipv4,forward", "name": "20", "description": "",
        "action": "accept", "direction": "", "ip_version": "ipv4",
        "target": "", "interface": "", "logging": "True", "rule_disable": "True",
    })
    body = resp.get_data(as_text=True)
    assert 'name="rule_disable" value="True" checked' in body
    assert 'name="logging" value="True" checked' in body


def test_filter_rule_add_defaults_to_next_number(auth_client):
    with patch("app.filter_next_rule_numbers", return_value={"ipv4,forward": 40}):
        body = _filter_rule_form(auth_client).get_data(as_text=True)
    assert 'value="40"' in body
    assert "Add Filter Rule</button>" in body


def test_filter_rule_edit_says_update(auth_client):
    with patch("app.filter_next_rule_numbers", return_value={"ipv4,forward": 40}):
        body = _filter_rule_form(auth_client, "post", {
            "type": "edit", "filter": "ipv4,forward", "name": "20", "description": "",
            "action": "accept", "direction": "", "ip_version": "ipv4",
            "target": "", "interface": "",
        }).get_data(as_text=True)
    assert "Update Filter Rule</button>" in body
    assert "Edit Filter Rule" in body
    assert 'value="20"' in body and 'value="40"' not in body


def test_footer_links_to_the_github_container_package(client, flask_app):
    with flask_app.app_context():
        body = client.get("/user_login").get_data(as_text=True)
    footer = body.split('<footer class="foot">', 1)[1].split("</footer>", 1)[0]
    assert 'href="https://github.com/ibehren1/fw-gui/pkgs/container/fw-gui">GitHub Package</a>' in footer
    assert "hub.docker.com" not in footer


def test_interfaces_page_and_form_carry_addresses(auth_client):
    interfaces = [{"name": "eth1", "description": "LAN", "addresses": ["10.1.0.1/24", "dhcpv6"]}]
    with patch("app.list_interfaces", return_value=interfaces), \
            patch("app.list_user_files", return_value=[]), patch("app.list_snapshots", return_value=[]):
        body = auth_client.get("/interface_view").get_data(as_text=True)
        assert "10.1.0.1/24, dhcpv6" in body
        assert 'name="interface_addresses" value="10.1.0.1/24 dhcpv6"' in body
        form = auth_client.post("/interface_add", data={
            "type": "edit", "interface_name": "eth1", "interface_desc": "LAN",
            "interface_addresses": "10.1.0.1/24 dhcpv6"}).get_data(as_text=True)
    assert 'id="interface_addresses"' in form and 'value="10.1.0.1/24 dhcpv6"' in form
