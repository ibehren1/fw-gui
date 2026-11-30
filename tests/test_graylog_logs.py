"""Tests for package.graylog_logs: plain-text VyOS log lines mapped to a config."""

import csv
from pathlib import Path

import pytest

from package.graylog_logs import (
    visualize_hits,
    element_groups,
    parse_params,
    run_query,
    build_view,
    config_elements,
    log_prefix,
    parse_message,
    prefix_index,
    select_elements,
)

FIXTURES = Path(__file__).parent / "fixtures" / "graylog"


@pytest.fixture
def messages():
    """Raw lines captured from a lab Graylog 7.2 (addresses/MACs sanitised)."""
    with open(FIXTURES / "messages.csv", newline="") as handle:
        return [
            {"timestamp": r["timestamp"], "message": r["message"]}
            for r in csv.DictReader(handle)
        ]


def chain(default_action="drop", default_logging=True, rules=None):
    data = {
        "default": {
            "description": "",
            "default_action": default_action,
            "default_logging": default_logging,
        },
        "rule-order": [],
    }
    for number, rule in (rules or {}).items():
        data["rule-order"].append(number)
        data[number] = {"description": "", **rule}
    return data


@pytest.fixture
def user_data():
    return {
        "ipv4": {
            "chains": {
                "corp_desktop_out": chain(),
                "data_center_out": chain(),
                "data_center_local": chain(rules={
                    "20": {"action": "drop", "logging": "on", "description": "bad"},
                    "200": {"action": "accept", "logging": "on"},
                    "210": {"action": "accept"},
                }),
                "mgmt_local": chain(default_logging=False),
            },
            "filters": {
                "input": {
                    "description": "",
                    "default-action": "accept",
                    "log": True,
                    "rule-order": ["10"],
                    "rules": {"10": {"description": "", "action": "jump", "log": "on"}},
                },
            },
        },
        "ipv6": {
            "chains": {"wan_in": chain(rules={"20": {"action": "drop", "logging": "on"}})},
            "filters": {
                "input": {
                    "description": "",
                    "default-action": "accept",
                    "log": True,
                    "rule-order": [],
                    "rules": {},
                },
            },
        },
    }


class TestLogPrefix:
    def test_short_name_kept_whole(self):
        assert log_prefix("ipv4", "NAM", "wan_local", "200", "accept") == (
            "ipv4-NAM-wan_local-200-A"
        )

    def test_default_cuts_hook_and_name_to_19(self):
        # Seen on a real device: chain behrens_home_out logs as ..._home_ou.
        assert log_prefix("ipv4", "NAM", "corp_desktop_out", "default", "drop") == (
            "ipv4-NAM-corp_desktop_ou-default-D"
        )

    def test_rule_never_cut(self):
        # Seen on a real device: ipv4-NAM-data_center_local-200-A.
        name = "a_really_long_chain_name_here"
        assert log_prefix("ipv4", "NAM", name, "200", "drop") == (
            f"ipv4-NAM-{name}-200-D"
        )

    def test_filter_and_jump(self):
        assert log_prefix("ipv6", "INP", "filter", "default", "accept") == (
            "ipv6-INP-filter-default-A"
        )
        assert log_prefix("ipv4", "FWD", "filter", "10", "jump") == "ipv4-FWD-filter-10-J"


class TestConfigElements:
    def test_elements_and_prefixes(self, user_data):
        elements = {e["key"]: e for e in config_elements(user_data)}
        assert elements["ipv4:chain:corp_desktop_out:default"]["prefix"] == (
            "ipv4-NAM-corp_desktop_ou-default-D"
        )
        assert elements["ipv4:filter:input:default"]["prefix"] == (
            "ipv4-INP-filter-default-A"
        )
        assert elements["ipv4:filter:input:10"]["prefix"] == "ipv4-INP-filter-10-J"
        assert elements["ipv4:chain:data_center_local:20"]["description"] == "bad"
        assert elements["ipv4:chain:data_center_local:20"]["anchor"] == (
            "ipv4data_center_local"
        )

    def test_logged_flag(self, user_data):
        elements = {e["key"]: e for e in config_elements(user_data)}
        assert elements["ipv4:chain:data_center_local:200"]["logged"]
        assert not elements["ipv4:chain:data_center_local:210"]["logged"]
        assert not elements["ipv4:chain:mgmt_local:default"]["logged"]

    def test_missing_sections_tolerated(self):
        assert config_elements({}) == []
        assert config_elements({"ipv4": {"chains": {"x": "junk"}}}) == []

    def test_ambiguous_default_prefix(self):
        # Both names cut to NAM-branch_office_l in the default prefix.
        data = {"ipv4": {"chains": {
            "branch_office_lan": chain(rules={"10": {"action": "drop", "logging": "on"}}),
            "branch_office_local": chain(),
        }}}
        index = prefix_index(config_elements(data))
        owners = index["ipv4-NAM-branch_office_l-default-D"]
        assert {e["name"] for e in owners} == {"branch_office_lan", "branch_office_local"}
        assert len(index["ipv4-NAM-branch_office_lan-10-D"]) == 1

    def test_select(self, user_data):
        elements = config_elements(user_data)
        keys = {e["key"] for e in select_elements(elements, actions=("drop", "reject"))}
        assert "ipv4:chain:data_center_local:20" in keys
        assert "ipv4:chain:data_center_local:200" not in keys
        assert "ipv4:chain:mgmt_local:default" not in keys  # not logged
        one = select_elements(elements, element="ipv6:chain:wan_in:20")
        assert [e["key"] for e in one] == ["ipv6:chain:wan_in:20"]
        assert len(select_elements(elements)) == sum(e["logged"] for e in elements)


class TestParseMessage:
    def test_tcp(self, messages):
        line = next(m["message"] for m in messages if "PROTO=TCP" in m["message"])
        row = parse_message(line)
        assert row["prefix"] == "ipv4-NAM-corp_desktop_ou-default-D"
        assert (row["in"], row["out"]) == ("bond0.10", "bond0.12")
        assert (row["src"], row["dst"]) == ("10.1.1.70", "10.1.3.127")
        assert (row["proto"], row["sport"], row["dport"]) == ("TCP", "51084", "49153")
        assert row["flags"] == "SYN"
        assert row["len"] == "64"

    def test_udp_keeps_ip_length(self, messages):
        line = next(m["message"] for m in messages if "PROTO=UDP" in m["message"])
        row = parse_message(line)
        assert row["proto"] == "UDP"
        assert row["len"] == "52"  # not the UDP header's LEN=32
        assert row["out"] == ""

    def test_icmp(self, messages):
        line = next(m["message"] for m in messages if "PROTO=ICMP " in m["message"])
        row = parse_message(line)
        assert row["icmp"] == "8/0"
        assert row["sport"] == row["dport"] == ""
        assert row["dst"] == "1.1.1.1"

    def test_icmpv6_error_ignores_quoted_packet(self, messages):
        line = next(m["message"] for m in messages if "[SRC=" in m["message"])
        row = parse_message(line)
        assert row["prefix"] == "ipv6-NAM-wan_in-20-D"
        assert row["src"] == "2001:db8:99:1::2"  # outer header, compressed
        assert row["icmp"] == "3/0"

    def test_not_a_firewall_line(self):
        assert parse_message("vyos kernel: eth0: link up") is None
        assert parse_message("") is None
        assert parse_message(None) is None

    def test_hyphenated_chain(self):
        row = parse_message("h kernel: [ipv4-NAM-VPN-IN-20-D]IN=wg0 OUT= SRC=10.0.0.1 "
                            "DST=10.0.0.2 LEN=60 PROTO=TCP SPT=1 DPT=2 SYN")
        assert row["prefix"] == "ipv4-NAM-VPN-IN-20-D"


class TestBuildView:
    def test_counts_rows_and_unknown(self, user_data, messages):
        elements = select_elements(config_elements(user_data))
        counts = {"ipv4-NAM-corp_desktop_ou-default-D": 9078, "ipv6-NAM-wan_in-20-D": 5}
        view = build_view(elements, counts, messages + [{"message": "junk"}])
        top = view["summary"][0]
        assert top["prefix"] == "ipv4-NAM-corp_desktop_ou-default-D"
        assert top["hits"] == 9078
        assert top["elements"][0]["name"] == "corp_desktop_out"
        assert view["total"] == 9083
        assert view["unparsed"] == 1
        unknown = dict(view["unknown"])
        assert "ipv4-NAM-mgmt_local-default-D" in unknown  # logging off in config
        assert all(r["elements"] for r in view["rows"])
        assert ("10.1.1.70", 1) in view["top"]["sources"]

    def test_sample_filters(self, user_data, messages):
        elements = select_elements(config_elements(user_data))
        view = build_view(elements, {}, messages, src="2001:0db8:0099:0001::2")
        assert view["rows"] and all(r["src"] == "2001:db8:99:1::2" for r in view["rows"])
        view = build_view(elements, {}, messages, port="49153")
        assert [r["dport"] for r in view["rows"]] == ["49153"]


class FakeClient:
    """Records queries; answers counts and messages from fixtures."""

    def __init__(self, messages, counts=None):
        self._messages = messages
        self._counts = counts or {}
        self.count_calls = []
        self.message_calls = []

    def counts(self, base, queries, seconds):
        self.count_calls.append((base, queries, seconds))
        return {k: self._counts.get(k, 0) for k in queries}

    def messages(self, query, seconds, cap):
        self.message_calls.append((query, seconds, cap))
        return self._messages[:cap], len(self._messages)


class TestParams:
    def test_defaults(self, user_data):
        params, errors = parse_params({}, config_elements(user_data))
        assert params == {"range": "1h", "actions": "deny", "element": "",
                          "src": "", "dst": "", "port": ""}
        assert errors == []

    def test_bad_values_dropped(self, user_data):
        params, errors = parse_params(
            {"range": "1y", "actions": "x", "element": "ipv4:chain:nope:1",
             "src": "10.0.0.1 OR x", "dst": "2001:0db8::1", "port": "99999"},
            config_elements(user_data),
        )
        assert params["range"] == "1h" and params["actions"] == "deny"
        assert params["element"] == "" and params["src"] == "" and params["port"] == ""
        assert params["dst"] == "2001:db8::1"
        assert len(errors) == 4


class TestRunQuery:
    def test_queries_and_view(self, user_data, messages):
        client = FakeClient(messages, {"ipv4-NAM-corp_desktop_ou-default-D": 7})
        params, _ = parse_params({"range": "24h"}, config_elements(user_data))
        view = run_query(client, user_data, "vyos-lab", params)
        base, queries, seconds = client.count_calls[0]
        assert base == 'source:"vyos-lab"' and seconds == 86400
        # deny filter: drop/reject elements only, by prefix
        assert "ipv4-NAM-corp_desktop_ou-default-D" in queries
        assert "ipv4-NAM-data_center_local-200-A" not in queries
        assert queries["ipv6-NAM-wan_in-20-D"] == 'message:"ipv6-NAM-wan_in-20-D"'
        sample_query = client.message_calls[0][0]
        assert sample_query.startswith('source:"vyos-lab" AND (message:"')
        unknown_query = client.message_calls[1][0]
        assert "message:kernel" in unknown_query and "AND NOT (" in unknown_query
        assert view["summary"][0]["hits"] == 7
        assert view["sample_total"] == len(messages) and not view["capped"]
        assert dict(view["unknown"])["ipv4-NAM-mgmt_local-default-D"] == 1

    def test_address_and_port_filters_in_graylog_query(self, user_data, messages):
        client = FakeClient(messages)
        params, _ = parse_params({"src": "2001:db8::1", "port": "22"}, config_elements(user_data))
        run_query(client, user_data, "fw", params)
        base = client.count_calls[0][0]
        assert 'message:"SRC=2001:0db8:0000:0000:0000:0000:0000:0001"' in base
        assert '(message:"SPT=22" OR message:"DPT=22")' in base

    def test_one_element_skips_unknown(self, user_data, messages):
        client = FakeClient(messages)
        params, _ = parse_params({"element": "ipv6:chain:wan_in:20"}, config_elements(user_data))
        view = run_query(client, user_data, "fw", params)
        assert list(client.count_calls[0][1]) == ["ipv6-NAM-wan_in-20-D"]
        assert len(client.message_calls) == 1
        assert view["unknown"] == []
        assert {r["prefix"] for r in view["rows"]} == {"ipv6-NAM-wan_in-20-D"}

    def test_nothing_logged(self, messages):
        client = FakeClient(messages)
        data = {"ipv4": {"chains": {"c": chain(default_logging=False)}}}
        params, _ = parse_params({}, config_elements(data))
        view = run_query(client, data, "fw", params)
        assert client.count_calls == []
        assert view["summary"] == [] and view["logged_total"] == 0
        # every firewall line from the device is unexplained by the config
        assert "AND NOT" not in client.message_calls[0][0]

    def test_capped(self, user_data, messages):
        client = FakeClient(messages)
        params, _ = parse_params({"actions": "all"}, config_elements(user_data))
        view = run_query(client, user_data, "fw", params, cap=2)
        assert view["capped"]


class TestGroups:
    def test_whole_chain_selection(self, user_data):
        elements = config_elements(user_data)
        keys = {e["key"] for e in select_elements(elements, element="ipv4:chain:data_center_local")}
        assert keys == {"ipv4:chain:data_center_local:default",
                        "ipv4:chain:data_center_local:20",
                        "ipv4:chain:data_center_local:200"}
        # a name that is only a prefix of another chain's name does not match
        assert select_elements(elements, element="ipv4:chain:data_center") == []

    def test_params_accept_group(self, user_data):
        params, errors = parse_params({"element": "ipv6:filter:input"}, config_elements(user_data))
        assert params["element"] == "ipv6:filter:input" and errors == []

    def test_groups_listed(self, user_data):
        groups = dict(element_groups(config_elements(user_data)))
        assert groups["ipv4:filter:input"] == "ipv4 input filter"
        assert "ipv4:chain:mgmt_local" not in groups  # nothing logged


class TestVisualizeHits:
    @pytest.fixture
    def viz_data(self, user_data):
        user_data["interfaces"] = [{"name": "eth0"}, {"name": "wg0"}]
        user_data["ipv4"]["filters"]["forward"] = {
            "description": "", "default-action": "accept", "log": False,
            "rule-order": ["10", "20", "30"],
            "rules": {
                "10": {"action": "jump", "fw_chain": "corp_desktop_out", "interface": "wg0",
                       "direction": "outbound", "description": ""},
                "20": {"action": "jump", "fw_chain": "data_center_local", "interface": "eth0",
                       "direction": "inbound", "description": ""},
                "30": {"action": "jump", "fw_chain": "data_center_local", "interface": "wg0",
                       "direction": "inbound", "description": "", "rule_disable": "on"},
            },
        }
        return user_data

    def test_queries_and_result(self, viz_data):
        client = FakeClient([], {
            "p|ipv4-NAM-corp_desktop_ou-default-D": 50,
            "p|ipv4-NAM-data_center_local-200-A": 7,
            "s|ipv4|corp_desktop_out|wg0": 40,
            "z|ipv4|deny|eth0>router": 3,
            "z|ipv4|accept|eth0>router": 2,
        })
        hits = visualize_hits(client, viz_data, "fw", "24h")
        base, queries, seconds = client.count_calls[0]
        assert base == 'source:"fw"' and seconds == 86400
        assert queries["s|ipv4|corp_desktop_out|wg0"] == (
            '(message:"ipv4-NAM-corp_desktop_ou-default-D") AND message:"OUT=wg0"')
        assert queries["s|ipv4|data_center_local|eth0"].endswith('AND message:"IN=eth0"')
        assert "s|ipv4|data_center_local|wg0" not in queries  # disabled jump
        deny_local = queries["z|ipv4|deny|eth0>router"]
        assert 'message:"IN=eth0 OUT= MAC" OR message:"IN=eth0 OUT= SRC"' in deny_local
        assert "data_center_local-200-A" not in deny_local  # accept rule
        assert queries["z|ipv4|accept|router>wg0"].endswith('AND message:"IN= OUT=wg0"')
        assert queries["z|ipv4|deny|eth0>wg0"].endswith('AND message:"IN=eth0 OUT=wg0"')
        assert "z|ipv4|deny|eth0>eth0" not in queries

        v4 = hits["families"]["ipv4"]
        assert v4["rules"]["chain:corp_desktop_out:default"] == 50
        assert v4["rules"]["chain:data_center_local:200"] == 7
        assert "chain:data_center_local:210" not in v4["rules"]  # not logged
        assert v4["rules"]["filter:input:10"] == 0
        assert v4["sankey"]["corp_desktop_out"] == {"wg0": 40}
        assert v4["zones"]["eth0>router"] == {"deny": 3, "accept": 2}
        assert hits["families"]["ipv6"]["rules"]["filter:input:default"] == 0
        assert hits["total"] == 57 and hits["label"] == "24 hours"

    def test_shared_defaults(self):
        data = {"ipv4": {"chains": {
            "branch_office_lan": chain(), "branch_office_local": chain()}}}
        client = FakeClient([], {"p|ipv4-NAM-branch_office_l-default-D": 9})
        v4 = visualize_hits(client, data, "fw", "1h")["families"]["ipv4"]
        assert v4["rules"] == {"chain:branch_office_lan:default": 9,
                               "chain:branch_office_local:default": 9}
        assert v4["shared"] == ["chain:branch_office_lan:default", "chain:branch_office_local:default"]

    def test_too_many_interfaces_skips_zones(self, viz_data):
        viz_data["interfaces"] = [{"name": f"eth{i}"} for i in range(17)]
        client = FakeClient([])
        hits = visualize_hits(client, viz_data, "fw", "1h")
        assert hits["families"]["ipv4"]["zones"] is None and hits["zones_note"]
        assert not any(k.startswith("z|") for k in client.count_calls[0][1])

    def test_nothing_logged_no_query(self):
        client = FakeClient([])
        hits = visualize_hits(client, {}, "fw", "1h")
        assert client.count_calls == [] and hits["total"] == 0
