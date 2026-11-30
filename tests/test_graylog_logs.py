"""Tests for package.graylog_logs: plain-text VyOS log lines mapped to a config."""

import csv
from pathlib import Path

import pytest

from package.graylog_logs import (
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
