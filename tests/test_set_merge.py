"""Tests for package.set_merge: pasted set firewall commands merged into a config."""

import copy
import json
from pathlib import Path

import pytest

from package.config_import import extract_trees, import_config
from package.set_merge import (
    SetMergeError,
    build_tree,
    element_of,
    merge_set_commands,
    parse_set_lines,
)

FIXTURES = Path(__file__).parent / "fixtures" / "import"
# The pre-4.4.19 two-chain example: small enough to reason about a merge.
EXAMPLE = Path(__file__).parent / "fixtures" / "minimal_config.json"


@pytest.fixture
def example():
    return json.loads(EXAMPLE.read_text())


class TestParse:
    def test_quoted_values_and_valueless_nodes(self):
        commands, skipped = parse_set_lines(
            "set firewall ipv4 name WAN rule 10 action 'drop'\n"
            "set firewall ipv4 name WAN rule 10 log\n"
            "set firewall group address-group G description 'two words'\n"
        )
        assert commands == [
            (("firewall", "ipv4", "name", "WAN", "rule", "10", "action"), "drop"),
            (("firewall", "ipv4", "name", "WAN", "rule", "10", "log"), None),
            (("firewall", "group", "address-group", "G", "description"), "two words"),
        ]
        assert skipped == []

    def test_unquoted_hand_typed_values(self):
        commands, _ = parse_set_lines(
            "set firewall ipv4 name WAN rule 10 action drop\n"
            "set firewall ipv4 name WAN\n"  # bare tag node, not a value
            "set firewall group address-group G\n"
        )
        assert commands[0] == (("firewall", "ipv4", "name", "WAN", "rule", "10", "action"), "drop")
        assert commands[1] == (("firewall", "ipv4", "name", "WAN"), None)
        assert commands[2] == (("firewall", "group", "address-group", "G"), None)

    def test_unquoted_flowtable_offload_is_a_value(self):
        commands, _ = parse_set_lines("set firewall flowtable FT0 offload software\n")
        assert commands == [(("firewall", "flowtable", "FT0", "offload"), "software")]

    def test_skipped_lines(self):
        commands, skipped = parse_set_lines(
            "# a comment\n\n"
            "set system host-name fw\n"
            "delete firewall ipv4 name WAN rule 10\n"
            "set firewall ipv4 name WAN description 'unterminated\n"
            "show firewall\n"
        )
        assert commands == []
        reasons = [reason for _, reason in skipped]
        assert reasons == ["not under set firewall", "delete is not applied",
                           "unbalanced quotes", "not a set command"]

    def test_device_commands_build_the_device_tree(self):
        # show configuration commands vs show configuration json of one device.
        json_tree, _ = extract_trees((FIXTURES / "firewall.json").read_text())
        commands, skipped = parse_set_lines((FIXTURES / "firewall_commands.txt").read_text())
        assert skipped == []
        assert build_tree(commands) == json_tree

    def test_list_leaves_and_overwrites(self):
        commands, _ = parse_set_lines(
            "set firewall group port-group P port '22'\n"
            "set firewall group port-group P port '22'\n"
            "set firewall group port-group P port '80'\n"
            "set firewall ipv4 name C rule 1 action 'drop'\n"
            "set firewall ipv4 name C rule 1 action 'accept'\n"
            "set firewall ipv4 name C rule 1 state 'established'\n"
        )
        tree = build_tree(commands)
        assert tree["group"]["port-group"]["P"]["port"] == ["22", "80"]
        assert tree["ipv4"]["name"]["C"]["rule"]["1"] == {"action": "accept", "state": ["established"]}


class TestElementOf:
    @pytest.mark.parametrize("line,element", [
        ("firewall group address-group G address", ("group", "address-group", "G")),
        ("firewall group ipv6-network-group N network", ("group", "ipv6-network-group", "N")),
        ("firewall ipv6 name C rule 5 action", ("chain", "ipv6", "C")),
        ("firewall ipv4 forward filter rule 10 action", ("filter", "ipv4", "forward")),
        ("firewall flowtable FT interface", ("flowtable", "FT")),
        ("firewall global-options all-ping", ("extra",)),
        ("firewall zone LAN default-action", ("extra",)),
    ])
    def test_elements(self, line, element):
        assert element_of(tuple(line.split())) == element


class TestMerge:
    def test_add_change_and_keep_the_rest(self, example):
        before = copy.deepcopy(example)
        merged, report = merge_set_commands(example, "\n".join([
            "set firewall ipv4 name WAN_IN rule 10 log",
            "set firewall ipv4 name NEW default-action 'drop'",
            "set firewall ipv4 name NEW rule 5 action 'accept'",
            "set firewall ipv4 name NEW rule 5 protocol 'tcp'",
            "set firewall ipv4 name NEW rule 5 destination port '22'",
            "set firewall group address-group DNS_Servers address '10.53.53.54'",
        ]))
        assert example == before  # input untouched
        assert report["added"] == ["ipv4 chain NEW"]
        assert report["changed"] == ["ipv4 chain WAN_IN", "address-group DNS_Servers"]
        chains = merged["ipv4"]["chains"]
        assert chains["WAN_IN"]["10"]["logging"]
        # partial line: the rest of rule 10 kept; rule 20 and other chains untouched
        assert chains["WAN_IN"]["10"]["description"] == before["ipv4"]["chains"]["WAN_IN"]["10"]["description"]
        assert chains["WAN_IN"]["20"] == before["ipv4"]["chains"]["WAN_IN"]["20"]
        assert chains["WAN_LOCAL"] == before["ipv4"]["chains"]["WAN_LOCAL"]
        assert merged["ipv6"] == before["ipv6"]
        assert chains["NEW"]["rule-order"] == ["5"]
        assert merged["ipv4"]["groups"]["DNS_Servers"]["group_value"] == ["10.53.53.53", "10.53.53.54"]
        assert "set firewall ipv4 name WAN_IN rule 10 log" in report["lines_added"]
        assert report["lines_removed"] == []

    def test_overwrite_single_value(self, example):
        merged, report = merge_set_commands(example, "set firewall ipv4 name WAN_IN rule 20 action 'reject'")
        assert merged["ipv4"]["chains"]["WAN_IN"]["20"]["action"] == "reject"
        assert any(line.endswith("rule 20 action drop") for line in report["lines_removed"])
        assert any(line.endswith("rule 20 action reject") for line in report["lines_added"])

    def test_new_rule_keeps_order(self, example):
        merged, _ = merge_set_commands(example, "set firewall ipv4 name WAN_IN rule 15 action 'accept'")
        assert merged["ipv4"]["chains"]["WAN_IN"]["rule-order"] == ["10", "15", "20"]

    def test_unchanged_when_already_set(self, example):
        merged, report = merge_set_commands(
            example, "set firewall group address-group DNS_Servers address '10.53.53.53'")
        assert report["unchanged"] == ["address-group DNS_Servers"]
        assert report["lines_added"] == report["lines_removed"] == []
        assert merged == example

    def test_unmodelled_lines_go_to_extra_items_once(self, example):
        example["extra-items"] = ["set firewall global-options all-ping 'enable'"]
        merged, report = merge_set_commands(example, "\n".join([
            "set firewall global-options all-ping 'enable'",
            "set firewall global-options log-martians 'disable'",
        ]))
        assert merged["extra-items"] == ["set firewall global-options all-ping 'enable'",
                                         "set firewall global-options log-martians 'disable'"]
        assert report["extra_added"] == ["set firewall global-options log-martians 'disable'"]

    def test_filter_rule_and_interfaces(self, example):
        merged, report = merge_set_commands(example, "\n".join([
            "set firewall ipv4 forward filter rule 50 action 'jump'",
            "set firewall ipv4 forward filter rule 50 jump-target 'WAN_IN'",
            "set firewall ipv4 forward filter rule 50 inbound-interface name 'wg7'",
        ]))
        rule = merged["ipv4"]["filters"]["forward"]["rules"]["50"]
        assert rule["fw_chain"] == "WAN_IN" and rule["interface"] == "wg7"
        assert report["changed"] == ["ipv4 forward filter"]
        assert report["interfaces_added"] == ["wg7"]
        assert {"name": "wg7", "description": ""} in merged["interfaces"]

    def test_last_used_kept_on_touched_rule(self, example):
        example["ipv4"]["chains"]["WAN_IN"]["20"]["last_used"] = True
        merged, report = merge_set_commands(example, "set firewall ipv4 name WAN_IN rule 20 log")
        assert merged["ipv4"]["chains"]["WAN_IN"]["20"]["last_used"] is True
        assert report["warnings"] == []

    def test_last_used_warning(self, example):
        _, report = merge_set_commands(example, "set firewall ipv4 name WAN_IN rule 20 last-used")
        assert any("last-used" in w for w in report["warnings"])

    def test_imported_config_round_trip(self):
        doc, _ = import_config((FIXTURES / "firewall.json").read_text())
        commands = (FIXTURES / "firewall_commands.txt").read_text()
        merged, report = merge_set_commands(doc, commands)
        assert report["added"] == [] and report["changed"] == []
        assert report["lines_added"] == report["lines_removed"] == []

    def test_flowtable_stays_modelled(self, example):
        # generate_config writes `offload software` unquoted; the rebuild must
        # still read it as the value, or every flowtable looks unmodelled.
        example["flowtables"] = [{"name": "FT0", "description": "Offload", "interfaces": ["eth0", "eth1"]}]
        merged, report = merge_set_commands(example, "set firewall group address-group A address '10.0.0.1'")
        assert report["warnings"] == []
        assert merged["flowtables"] == example["flowtables"]

    def test_flowtable_change_is_merged(self, example):
        example["flowtables"] = [{"name": "FT0", "description": "Offload", "interfaces": ["eth0", "eth1"]}]
        merged, report = merge_set_commands(example, "\n".join([
            "set firewall flowtable FT0 interface 'eth2'",
            "set firewall flowtable FT0 description 'WAN fast path'",
        ]))
        assert report["warnings"] == []
        assert merged["flowtables"] == [
            {"name": "FT0", "description": "WAN fast path", "interfaces": ["eth0", "eth1", "eth2"]}
        ]
        assert not merged.get("extra-items")

    def test_nothing_to_apply(self, example):
        with pytest.raises(SetMergeError):
            merge_set_commands(example, "set system host-name fw\n# only comments")


class TestChainInterfaces:
    RULE = "set firewall ipv4 name WAN_IN rule 20 "

    def test_new_rule(self, example):
        base = "set firewall ipv4 name WAN_IN rule 150 "
        merged, report = merge_set_commands(example, "\n".join([
            base + "description 'Allow WFH to Internet'", base + "action 'accept'",
            base + "inbound-interface name 'bond0.41'", base + "state 'new'"]))
        rule = merged["ipv4"]["chains"]["WAN_IN"]["150"]
        assert rule["inbound_interface"] == "bond0.41" and rule["state_new"] is True
        assert report["extra_added"] == [] and report["interfaces_added"] == ["bond0.41"]
        assert len(report["lines_added"]) == 4 and report["lines_removed"] == []

    def test_repasting_moves_line_out_of_extra_items(self, example):
        line = self.RULE + "inbound-interface name 'eth7'"
        other = "set firewall ipv4 name WAN_IN rule 10 inbound-interface name 'eth7'"
        example["extra-items"] = ["# note\n" + line + "\n" + other, line]
        merged, report = merge_set_commands(example, line)
        assert merged["ipv4"]["chains"]["WAN_IN"]["20"]["inbound_interface"] == "eth7"
        # Rule 10 was not pasted: its line stays.
        assert merged["extra-items"] == ["# note\n" + other]
        assert "inbound_interface" not in merged["ipv4"]["chains"]["WAN_IN"]["10"]
        assert report["extra_moved"] == [line, line]
        assert report["lines_added"] == report["lines_removed"] == []

    def test_new_value_replaces_extra_item(self, example):
        old = self.RULE + "inbound-interface name 'eth7'"
        example["extra-items"] = [old]
        merged, report = merge_set_commands(example, self.RULE + "inbound-interface group LANS")
        rule = merged["ipv4"]["chains"]["WAN_IN"]["20"]
        assert (rule["inbound_interface"], rule["inbound_interface_type"]) == ("LANS", "interface_group")
        assert "extra-items" not in merged
        assert report["lines_added"] == [self.RULE + "inbound-interface group LANS"]
        assert report["lines_removed"] == [self.RULE + "inbound-interface name eth7"]

    def test_name_and_group_replace_each_other(self, example):
        example["ipv4"]["chains"]["WAN_IN"]["20"].update(
            inbound_interface="LANS", inbound_interface_type="interface_group")
        merged, report = merge_set_commands(example, self.RULE + "inbound-interface name eth7")
        rule = merged["ipv4"]["chains"]["WAN_IN"]["20"]
        assert (rule["inbound_interface"], rule["inbound_interface_type"]) == ("eth7", "interface")
        assert report["extra_added"] == []
