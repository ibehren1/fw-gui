"""
Tests for the Visualize page model.

Covers: build_model (filters/chains in drawing and rule order, group refs,
        orphan chains and groups, shared groups, extra-item mentions,
        interfaces only rules mention), zone_matrix verdicts, rule_label
"""

from package.visualize_functions import build_model, rule_label


def _jump(n, chain, iface, direction="inbound", **extra):
    return n, dict({"action": "jump", "fw_chain": chain, "interface": iface,
                    "direction": direction, "description": f"to {chain}"}, **extra)


def _filter(default, *rules):
    return {"description": "", "default-action": default, "log": False,
            "rule-order": [n for n, _ in rules], "rules": dict(rules)}


def _chain(default, *rules):
    c = {"default": {"description": "", "default_action": default, "default_logging": False},
         "rule-order": [n for n, _ in rules]}
    c.update(dict(rules))
    return c


def _cr(n, action, description="", **fields):
    return n, dict({"action": action, "description": description, "protocol": ""}, **fields)


def _doc():
    return {
        "interfaces": [
            {"name": "eth1", "description": "LAN", "type": "lan"},
            {"name": "eth2", "description": "DMZ", "type": "dmz"},
            {"name": "pppoe0", "description": "Internet", "type": "public_wan"},
        ],
        "flowtables": [{"name": "FT0", "description": "", "interfaces": ["pppoe0", "eth1"]}],
        "extra-items": ["set firewall ipv4 name LEGACY rule 1 action accept"],
        "ipv4": {
            "groups": {
                "MGMT": {"group_desc": "", "group_type": "address-group", "group_value": ["10.1.0.10"]},
                "LAN_NETS": {"group_desc": "", "group_type": "network-group", "group_value": ["10.1.0.0/24"]},
                "WEB_PORTS": {"group_desc": "", "group_type": "port-group", "group_value": ["80", "443"]},
                "V6ONLY_PORTS": {"group_desc": "", "group_type": "port-group", "group_value": ["546"]},
                "OLD": {"group_desc": "", "group_type": "address-group", "group_value": ["10.1.0.50", ""]},
                "IFS": {"group_desc": "", "group_type": "interface-group", "group_value": ["eth1"]},
            },
            "filters": {
                "input": _filter("drop", _jump("10", "WAN_LOCAL", "pppoe0")),
                "forward": _filter(
                    "drop",
                    ("5", {"action": "offload", "fw_chain": "FT0", "description": ""}),
                    _jump("10", "WAN_IN", "pppoe0"),
                    _jump("20", "LAN_IN", "eth1"),
                    _jump("30", "DMZ_IN", "eth2"),
                    _jump("40", "WAN_IN", "eth2", rule_disable=True),
                ),
            },
            "chains": {
                "WAN_IN": _chain(
                    "drop",
                    _cr("10", "accept", "Replies", state_est=True, state_rel=True),
                    _cr("20", "drop", "Invalid", state_inv=True),
                    _cr("30", "accept", "Web", protocol="tcp",
                        dest_port_type="port_group", dest_port="WEB_PORTS"),
                ),
                "WAN_LOCAL": _chain(
                    "drop",
                    _cr("10", "accept", "Replies", state_est=True, state_rel=True),
                    _cr("20", "accept", "SSH", protocol="tcp", dest_port_type="port",
                        dest_port="22", source_address_type="address_group", source_address="MGMT"),
                ),
                "LAN_IN": _chain("accept", _cr("10", "drop", "Invalid", state_inv=True)),
                "DMZ_IN": _chain(
                    "drop",
                    _cr("10", "accept", "Replies", state_est=True, state_rel=True),
                    _cr("20", "drop", "No DMZ to LAN", dest_address_type="network_group",
                        dest_address="LAN_NETS"),
                    _cr("30", "accept", "", protocol="tcp", dest_port_type="port", dest_port="443"),
                    _cr("40", "drop", "Everything", rule_disable=True),
                ),
                "ORPHAN": _chain("drop", _cr("10", "accept", "x")),
                "LEGACY": _chain("drop"),
            },
        },
        "ipv6": {
            "groups": {
                "MGMT": {"group_desc": "", "group_type": "address-group", "group_value": ["fd00::10"]},
            },
            "chains": {
                "WAN6_LOCAL": _chain("drop", _cr("10", "accept", "DHCPv6", protocol="udp",
                                                 dest_port_type="port_group", dest_port="V6ONLY_PORTS")),
            },
        },
    }


def _by(items, name, key="name"):
    return next(i for i in items if i[key] == name)


def test_filters_in_drawing_and_rule_order():
    fam = build_model(_doc())["families"]["ipv4"]
    assert [f["hook"] for f in fam["filters"]] == ["forward", "input"]
    fwd = fam["filters"][0]
    assert [r["n"] for r in fwd["rules"]] == ["5", "10", "20", "30", "40"]
    assert fwd["rules"][0] == {"n": "5", "action": "offload", "target": "FT0", "interface": "",
                               "direction": "", "description": "", "disabled": False, "log": False}
    assert fwd["rules"][4]["disabled"] is True


def test_chain_rules_endpoints_and_jumps():
    fam = build_model(_doc())["families"]["ipv4"]
    wl = _by(fam["chains"], "WAN_LOCAL")
    ssh = wl["rules"][1]
    assert ssh["src"] == {"kind": "group", "value": "MGMT", "group_type": "address-group", "store": "ipv4"}
    assert ssh["dport"] == {"kind": "port", "value": "22"}
    assert wl["rules"][0]["states"] == ["est", "rel"]
    assert wl["jumped_by"] == ["input 10"]
    assert _by(fam["chains"], "WAN_IN")["jumped_by"] == ["forward 10", "forward 40"]


def test_orphans_allow_for_extra_items():
    fam = build_model(_doc())["families"]["ipv4"]
    assert _by(fam["chains"], "ORPHAN")["orphan"] is True
    legacy = _by(fam["chains"], "LEGACY")
    assert legacy["orphan"] is False and legacy["extra_ref"] is True
    assert _by(fam["chains"], "WAN_IN")["orphan"] is False


def test_group_usage_orphans_and_sharing():
    model = build_model(_doc())
    v4, v6 = model["families"]["ipv4"], model["families"]["ipv6"]
    assert _by(v4["groups"], "OLD")["orphan"] is True
    assert _by(v4["groups"], "OLD")["values"] == ["10.1.0.50"]
    assert _by(v4["groups"], "MGMT")["used_by"] == [{"chain": "WAN_LOCAL", "n": "20"}]
    # Chain rules can match interface groups, so one nothing uses is unused.
    assert _by(v4["groups"], "IFS")["orphan"] is True
    # A port group only IPv6 uses is not unused under IPv4, and shows under IPv6.
    v6only = _by(v4["groups"], "V6ONLY_PORTS")
    assert v6only["orphan"] is False and v6only["used_elsewhere"] is True and v6only["used_by"] == []
    assert _by(v6["groups"], "V6ONLY_PORTS")["shared"] is True
    # Shared groups IPv6 does not use stay out of the IPv6 picture.
    assert "WEB_PORTS" not in [g["name"] for g in v6["groups"]]
    # Per-family address groups: the IPv6 MGMT is its own (unused) group.
    assert _by(v6["groups"], "MGMT")["orphan"] is True


def test_legacy_shared_group_under_ipv6():
    # Older documents hold port groups under ipv6 too; rules still resolve to
    # the ipv4 copy, and a type ipv4 lacks falls back to the ipv6 store.
    doc = _doc()
    doc["ipv6"]["groups"]["V6ONLY_PORTS"] = dict(doc["ipv4"]["groups"]["V6ONLY_PORTS"])
    doc["ipv6"]["groups"]["ONLY6"] = {"group_desc": "", "group_type": "port-group", "group_value": ["1"]}
    doc["ipv6"]["chains"]["WAN6_LOCAL"]["20"] = {"action": "accept", "description": "",
                                                 "dest_port_type": "port_group", "dest_port": "ONLY6"}
    doc["ipv6"]["chains"]["WAN6_LOCAL"]["rule-order"].append("20")
    v6 = build_model(doc)["families"]["ipv6"]
    copies = [(g["store"], g["orphan"]) for g in v6["groups"] if g["name"] == "V6ONLY_PORTS"]
    assert sorted(copies) == [("ipv4", False), ("ipv6", True)]
    only6 = _by(v6["groups"], "ONLY6")
    assert only6["store"] == "ipv6" and only6["orphan"] is False
    assert v6["chains"][0]["rules"][1]["dport"]["store"] == "ipv6"


def test_interfaces_include_names_only_rules_mention():
    doc = _doc()
    doc["ipv4"]["filters"]["input"]["rules"]["10"]["interface"] = "wg0"
    names = [(i["name"], i["known"]) for i in build_model(doc)["interfaces"]]
    assert names == [("eth1", True), ("eth2", True), ("pppoe0", True), ("wg0", False)]


def test_zone_matrix_verdicts():
    z = build_model(_doc())["families"]["ipv4"]["zones"]
    assert z["sources"] == ["eth1", "eth2", "pppoe0", "router"]
    c = z["cells"]
    assert "eth1>eth1" not in c
    # WAN to LAN: replies plus a port-limited accept.
    assert c["pppoe0>eth1"]["verdict"] == "limited"
    assert c["pppoe0>eth1"]["services"] == ["Web"]
    assert c["pppoe0>eth1"]["chain"] == "WAN_IN" and c["pppoe0>eth1"]["via"] == "forward 10"
    # LAN chain defaults to accept.
    assert c["eth1>pppoe0"]["verdict"] == "open"
    # DMZ: a destination-limited drop is an exception, the unnamed accept gets a label,
    # and the disabled catch-all is skipped.
    dmz = c["eth2>eth1"]
    assert dmz["verdict"] == "limited"
    assert dmz["services"] == ["tcp port 443"] and dmz["exceptions"] == ["No DMZ to LAN"]
    assert "Rule 20: No DMZ to LAN dropped." in dmz["why"]
    # Nothing on the input hook for eth2: input default drop.
    assert c["eth2>router"]["verdict"] == "blocked" and c["eth2>router"]["chain"] is None
    assert c["pppoe0>router"]["verdict"] == "limited" and c["pppoe0>router"]["services"] == ["SSH"]
    # No output filter at all: open.
    assert c["router>eth1"]["verdict"] == "open"
    # Flowtable fast path between its interfaces only.
    assert c["pppoe0>eth1"]["fast_path"] == "FT0" and c["eth1>pppoe0"]["fast_path"] == "FT0"
    assert c["eth2>eth1"]["fast_path"] is None


def test_zone_matrix_replies_only_and_outbound_rules():
    doc = _doc()
    doc["ipv4"]["chains"]["WAN_IN"] = _chain(
        "drop", _cr("10", "accept", "Replies", state_est=True, state_rel=True))
    # An outbound rule ahead of the inbound ones catches traffic to eth2 first.
    fwd = doc["ipv4"]["filters"]["forward"]
    fwd["rules"]["1"] = _jump("1", "LAN_IN", "eth2", "outbound")[1]
    fwd["rule-order"].insert(0, "1")
    c = build_model(doc)["families"]["ipv4"]["zones"]["cells"]
    assert c["pppoe0>eth1"]["verdict"] == "replies"
    assert c["pppoe0>eth2"]["chain"] == "LAN_IN" and c["pppoe0>eth2"]["verdict"] == "open"


def test_zone_matrix_unknown_chain_and_catch_all():
    doc = _doc()
    doc["ipv4"]["filters"]["forward"]["rules"]["20"]["fw_chain"] = "MISSING"
    doc["ipv4"]["chains"]["WAN_IN"]["rules"] = None
    doc["ipv4"]["chains"]["WAN_IN"]["15"] = {"action": "reject", "description": "Rest"}
    doc["ipv4"]["chains"]["WAN_IN"]["rule-order"] = ["10", "15", "30"]
    c = build_model(doc)["families"]["ipv4"]["zones"]["cells"]
    assert c["eth1>pppoe0"]["verdict"] == "unknown"
    # The unlimited reject decides before rule 30's accept.
    assert c["pppoe0>eth1"]["verdict"] == "replies" and c["pppoe0>eth1"]["services"] == []


def test_zone_matrix_chain_default_return_falls_through_to_filter():
    doc = _doc()
    fwd = doc["ipv4"]["filters"]["forward"]
    # A return chain ahead of WAN_IN: its port-limited accept is kept, then
    # the filter carries on to rule 10 (WAN_IN).
    doc["ipv4"]["chains"]["WAN_PRE"] = _chain(
        "return", _cr("10", "accept", "SSH", protocol="tcp", dest_port="22"))
    fwd["rules"]["1"] = _jump("1", "WAN_PRE", "pppoe0")[1]
    fwd["rule-order"].insert(0, "1")
    c = build_model(doc)["families"]["ipv4"]["zones"]["cells"]
    cell = c["pppoe0>eth1"]
    assert cell["chain"] == "WAN_IN" and cell["via"] == "forward 10"
    assert cell["verdict"] == "limited" and cell["services"][0] == "SSH" and "Web" in cell["services"]
    assert "Chain default: return, back to the filter's next rule." in cell["why"]


def test_zone_matrix_chain_default_return_then_filter_default():
    doc = _doc()
    doc["ipv4"]["chains"]["LAN_IN"] = _chain("return")
    c = build_model(doc)["families"]["ipv4"]["zones"]["cells"]
    # LAN_IN returns, no later forward rule matches eth1: forward default drop.
    cell = c["eth1>pppoe0"]
    assert cell["verdict"] == "blocked"
    assert cell["chain"] == "LAN_IN" and cell["via"] == "forward 20"
    assert cell["why"][-1] == "No later forward rule matches, so the forward default (drop) applies."


def test_empty_and_partial_documents():
    model = build_model({})
    assert model["interfaces"] == [] and model["flowtables"] == []
    assert model["families"]["ipv4"]["empty"] is True
    assert model["families"]["ipv4"]["zones"]["cells"] == {}
    # A filter with no rules dict and a chain with a dangling rule-order entry.
    doc = {"ipv4": {"filters": {"forward": {"default-action": "accept"}},
                    "chains": {"C": {"rule-order": ["10", "20"], "10": {"action": "accept"}}}}}
    fam = build_model(doc)["families"]["ipv4"]
    assert fam["filters"][0]["rules"] == []
    assert [r["n"] for r in fam["chains"][0]["rules"]] == ["10"]
    assert fam["chains"][0]["default"] == "drop"
    assert build_model(None)["families"]["ipv6"]["empty"] is True


def test_rule_label_falls_back_to_match():
    r = {"n": "7", "description": "", "protocol": "udp", "dport": {"kind": "group", "value": "DNS"},
         "src": {"kind": "address", "value": "10.0.0.1"}, "dst": None, "iif": None, "oif": None}
    assert rule_label(r) == "udp @DNS from 10.0.0.1"
    assert rule_label({"n": "7", "description": "", "protocol": "", "dport": None,
                       "src": None, "dst": None, "iif": None, "oif": None}) == "rule 7"


# --- interface addresses ------------------------------------------------------

from package.visualize_functions import interface_networks, parse_networks  # noqa: E402


def _addressed():
    doc = _doc()
    addrs = {"eth1": ["10.1.0.1/24", "fd00:1::1/64"], "eth2": ["10.2.0.1/24"], "pppoe0": ["dhcp"]}
    for i in doc["interfaces"]:
        i["addresses"] = addrs[i["name"]]
    return doc


def test_parse_networks_and_interface_networks():
    import ipaddress as ip
    assert parse_networks(["10.0.0.1", "10.1.0.0/24", "", "fd00::/64"], 4) == [
        ip.ip_network("10.0.0.1/32"), ip.ip_network("10.1.0.0/24")]
    assert parse_networks(["10.0.0.0-10.0.0.3"], 4) == [ip.ip_network("10.0.0.0/30")]
    assert parse_networks(["!10.0.0.0/8"], 4) is None
    assert parse_networks(["not-an-ip"], 4) is None
    assert interface_networks(["10.1.0.1/24", "dhcpv6", "junk"], 4) == ([ip.ip_network("10.1.0.0/24")], False)
    assert interface_networks(["dhcp"], 4) == ([], True)


def test_addresses_carried_in_model():
    ifs = {i["name"]: i["addresses"] for i in build_model(_addressed())["interfaces"]}
    assert ifs["eth1"] == ["10.1.0.1/24", "fd00:1::1/64"] and ifs["pppoe0"] == ["dhcp"]
    z = build_model(_addressed())["families"]["ipv4"]["zones"]
    assert z["networks"] == {"eth1": ["10.1.0.0/24"], "eth2": ["10.2.0.0/24"], "pppoe0": []}


def test_destination_limit_covering_a_whole_subnet_decides():
    c = build_model(_addressed())["families"]["ipv4"]["zones"]["cells"]
    # LAN_NETS is exactly eth1's subnet, so DMZ to LAN is dropped outright.
    dmz_lan = c["eth2>eth1"]
    assert dmz_lan["verdict"] == "replies" and dmz_lan["exceptions"] == []
    assert any("everything else dropped" in w for w in dmz_lan["why"])


def test_limit_inside_other_interfaces_skips_the_wan():
    c = build_model(_addressed())["families"]["ipv4"]["zones"]["cells"]
    # LAN_NETS sits behind eth1, so it cannot be out on pppoe0: the drop is skipped.
    dmz_wan = c["eth2>pppoe0"]
    assert dmz_wan["verdict"] == "limited" and dmz_wan["exceptions"] == []
    assert "Rule 20 (No DMZ to LAN) does not apply: @LAN_NETS is not in pppoe0's networks." in dmz_wan["why"]
    assert any("stands for everything not behind another interface" in n for n in dmz_wan["notes"])
    # MGMT (10.1.0.10) lives behind eth1, so SSH from it cannot arrive on pppoe0.
    wan_router = c["pppoe0>router"]
    assert wan_router["verdict"] == "replies" and wan_router["services"] == []


def test_partial_cover_still_counts_as_some():
    doc = _addressed()
    doc["ipv4"]["chains"]["LAN_IN"] = _chain(
        "drop", _cr("10", "accept", "Admin box", source_address_type="address", source_address="10.1.0.10"))
    c = build_model(doc)["families"]["ipv4"]["zones"]["cells"]
    assert c["eth1>eth2"]["verdict"] == "limited" and c["eth1>eth2"]["services"] == ["Admin box"]
    # A source address eth1 cannot hold does not apply.
    doc["ipv4"]["chains"]["LAN_IN"]["10"]["source_address"] = "10.2.0.9"
    c = build_model(doc)["families"]["ipv4"]["zones"]["cells"]
    assert c["eth1>eth2"]["verdict"] == "blocked"


def test_router_addresses_and_ipv6():
    doc = _addressed()
    doc["ipv4"]["chains"]["WAN_LOCAL"]["30"] = {
        "action": "accept", "description": "To eth1 IP", "dest_address_type": "address",
        "dest_address": "10.1.0.1"}
    doc["ipv4"]["chains"]["WAN_LOCAL"]["rule-order"].append("30")
    c = build_model(doc)["families"]["ipv4"]["zones"]["cells"]
    assert c["pppoe0>router"]["services"] == ["To eth1 IP"]
    z6 = build_model(doc)["families"]["ipv6"]["zones"]
    assert z6["networks"]["eth1"] == ["fd00:1::/64"] and z6["networks"]["eth2"] == []


def _bound_doc(**fields):
    """LAN_IN drops by default and accepts only what its one rule matches."""
    doc = _doc()
    doc["ipv4"]["chains"]["LAN_IN"] = _chain("drop", _cr("10", "accept", **fields))
    doc["ipv4"]["filters"]["forward"]["rules"]["20"].update(interface="", direction="")
    doc["ipv4"]["filters"]["forward"]["rule-order"] = ["20"]
    return doc


def _open_cells(doc):
    cells = build_model(doc)["families"]["ipv4"]["zones"]["cells"]
    return {k for k, c in cells.items() if "router" not in k and c["verdict"] == "open"}


def test_zone_matrix_chain_rule_interfaces():
    doc = _bound_doc(inbound_interface="eth1", inbound_interface_type="interface")
    assert _open_cells(doc) == {"eth1>eth2", "eth1>pppoe0"}
    cell = build_model(doc)["families"]["ipv4"]["zones"]["cells"]["eth2>eth1"]
    assert cell["verdict"] == "blocked"
    assert "Rule 10 (in eth1) is skipped: its inbound interface is eth1, not eth2." in cell["why"]
    assert _open_cells(_bound_doc(
        inbound_interface="eth*", inbound_interface_type="interface",
        outbound_interface="pppoe0", outbound_interface_type="interface",
    )) == {"eth1>pppoe0", "eth2>pppoe0"}
    assert _open_cells(_bound_doc(
        inbound_interface="!eth*", inbound_interface_type="interface",
    )) == {"pppoe0>eth1", "pppoe0>eth2"}


def test_zone_matrix_chain_rule_interface_groups():
    doc = _bound_doc(inbound_interface="IFS", inbound_interface_type="interface_group")
    assert _open_cells(doc) == {"eth1>eth2", "eth1>pppoe0"}
    group = _by(build_model(doc)["families"]["ipv4"]["groups"], "IFS")
    assert group["orphan"] is False and group["used_by"] == [{"chain": "LAN_IN", "n": "10"}]
    doc = _bound_doc(outbound_interface="!IFS", outbound_interface_type="interface_group")
    assert _open_cells(doc) == {"eth1>eth2", "eth1>pppoe0", "eth2>pppoe0", "pppoe0>eth2"}
    # A group the config lacks: some traffic only, never open.
    doc = _bound_doc(inbound_interface="GONE", inbound_interface_type="interface_group")
    assert _open_cells(doc) == set()
    cells = build_model(doc)["families"]["ipv4"]["zones"]["cells"]
    assert cells["eth1>eth2"]["services"] == ["in @GONE"]


def test_zone_matrix_router_has_no_outbound_interface():
    doc = _doc()
    doc["ipv4"]["chains"]["WAN_LOCAL"] = _chain("drop", _cr(
        "10", "accept", outbound_interface="eth1", outbound_interface_type="interface"))
    cell = build_model(doc)["families"]["ipv4"]["zones"]["cells"]["pppoe0>router"]
    assert cell["verdict"] == "blocked"


def test_interfaces_named_only_by_chain_rules():
    names = [i["name"] for i in build_model(_bound_doc(
        inbound_interface="wg9", inbound_interface_type="interface",
        outbound_interface="!wg8", outbound_interface_type="interface"))["interfaces"]]
    assert "wg9" in names and "!wg8" not in names
