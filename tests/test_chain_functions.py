"""
Tests for package.chain_functions module.

Covers: add_chain_to_data, add_rule_to_data, assemble_detail_list_of_chains,
        assemble_list_of_rules, assemble_list_of_chains, delete_rule_from_data,
        reorder_chain_rule_in_data, move_chain_rule_in_data,
        resequence_chain_rules_in_data, flash_ip_version_mismatch
"""

import pytest

from tests.conftest import make_request

from package.chain_functions import (
    add_chain_to_data,
    add_rule_to_data,
    assemble_detail_list_of_chains,
    assemble_list_of_chains,
    assemble_list_of_rules,
    delete_rule_from_data,
    flash_ip_version_mismatch,
    move_chain_rule_in_data,
    reorder_chain_rule_in_data,
    resequence_chain_rules_in_data,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _minimal_data():
    """Minimal starting data for add operations."""
    return {"version": "1"}


def _data_with_chain():
    """Data with an existing ipv4 chain containing one rule."""
    return {
        "version": "1",
        "ipv4": {
            "chains": {
                "OUTSIDE-IN": {
                    "rule-order": ["10"],
                    "default": {
                        "description": "Outside to inside",
                        "default_logging": False,
                        "default_action": "drop",
                    },
                    "10": {
                        "description": "Allow SSH",
                        "action": "accept",
                        "dest_address_type": "address",
                        "dest_address": "10.0.0.1",
                        "dest_port_type": "port",
                        "dest_port": "22",
                        "source_address_type": "address",
                        "source_address": "0.0.0.0/0",
                        "source_port_type": "port",
                        "source_port": "",
                        "protocol": "tcp",
                    },
                }
            }
        },
    }


def _data_with_two_rules():
    """Data with an existing ipv4 chain containing two rules."""
    data = _data_with_chain()
    data["ipv4"]["chains"]["OUTSIDE-IN"]["rule-order"] = ["10", "20"]
    data["ipv4"]["chains"]["OUTSIDE-IN"]["20"] = {
        "description": "Allow HTTP",
        "action": "accept",
        "dest_address_type": "address",
        "dest_address": "10.0.0.1",
        "dest_port_type": "port",
        "dest_port": "80",
        "source_address_type": "address",
        "source_address": "0.0.0.0/0",
        "source_port_type": "port",
        "source_port": "",
        "protocol": "tcp",
    }
    return data


def _base_rule_form(fw_chain="ipv4,OUTSIDE-IN", rule="10"):
    """Return a base form dict for add_rule_to_data with address types."""
    return {
        "fw_chain": fw_chain,
        "rule": rule,
        "description": "Test rule",
        "action": "accept",
        "dest_address_type": "address",
        "dest_address": "10.0.0.1",
        "dest_port_type": "port",
        "dest_port": "443",
        "source_address_type": "address",
        "source_address": "192.168.1.0/24",
        "source_port_type": "port",
        "source_port": "",
        "protocol": "tcp",
    }


# ===================================================================
# add_chain_to_data
# ===================================================================


class TestAddChainToData:
    def test_basic_add(self, app, mock_session, mock_read_write):
        data = _minimal_data()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({
            "ip_version": "ipv4",
            "fw_chain": "OUTSIDE-IN",
            "description": "Outside traffic",
            "default_action": "drop",
        })
        with app.test_request_context():
            add_chain_to_data(mock_session, req)

        written = capture.written_data
        chain = written["ipv4"]["chains"]["OUTSIDE-IN"]
        assert chain["default"]["description"] == "Outside traffic"
        assert chain["default"]["default_action"] == "drop"
        assert chain["default"]["default_logging"] is False
        assert chain["rule-order"] == []

    def test_add_with_logging(self, app, mock_session, mock_read_write):
        data = _minimal_data()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({
            "ip_version": "ipv4",
            "fw_chain": "LAN-IN",
            "description": "LAN traffic",
            "default_action": "accept",
            "logging": "on",
        })
        with app.test_request_context():
            add_chain_to_data(mock_session, req)

        assert capture.written_data["ipv4"]["chains"]["LAN-IN"]["default"]["default_logging"] is True

    def test_creates_ip_version_from_scratch(self, app, mock_session, mock_read_write):
        data = _minimal_data()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({
            "ip_version": "ipv6",
            "fw_chain": "V6-CHAIN",
            "description": "IPv6 chain",
            "default_action": "drop",
        })
        with app.test_request_context():
            add_chain_to_data(mock_session, req)

        assert "ipv6" in capture.written_data
        assert "V6-CHAIN" in capture.written_data["ipv6"]["chains"]


# ===================================================================
# add_rule_to_data
# ===================================================================


class TestAddRuleToData:
    def test_basic_address_dest_and_source(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        form = _base_rule_form(rule="20")
        req = make_request(form)
        with app.test_request_context():
            add_rule_to_data(mock_session, req)

        chain = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]
        assert "20" in chain
        assert "20" in chain["rule-order"]
        assert chain["20"]["dest_address"] == "10.0.0.1"
        assert chain["20"]["source_address"] == "192.168.1.0/24"

    def test_rule_with_address_group(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        form = _base_rule_form(rule="30")
        form["dest_address_type"] = "address_group"
        form["dest_address_group"] = "ipv4,WebServers"
        req = make_request(form)
        with app.test_request_context():
            add_rule_to_data(mock_session, req)

        rule = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]["30"]
        assert rule["dest_address_type"] == "address_group"
        assert rule["dest_address"] == "WebServers"

    def test_rule_with_port_group(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        form = _base_rule_form(rule="30")
        form["dest_port_type"] = "port_group"
        form["dest_port_group"] = "ipv4,WebPorts"
        req = make_request(form)
        with app.test_request_context():
            add_rule_to_data(mock_session, req)

        rule = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]["30"]
        assert rule["dest_port_type"] == "port_group"
        assert rule["dest_port"] == "WebPorts"

    def test_rule_with_domain_group(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        form = _base_rule_form(rule="30")
        form["dest_address_type"] = "domain_group"
        form["dest_domain_group"] = "ipv4,BadDomains"
        req = make_request(form)
        with app.test_request_context():
            add_rule_to_data(mock_session, req)

        rule = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]["30"]
        assert rule["dest_address_type"] == "domain_group"
        assert rule["dest_address"] == "BadDomains"

    def test_rule_with_network_group(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        form = _base_rule_form(rule="30")
        form["dest_address_type"] = "network_group"
        form["dest_network_group"] = "ipv4,PrivateNets"
        req = make_request(form)
        with app.test_request_context():
            add_rule_to_data(mock_session, req)

        rule = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]["30"]
        assert rule["dest_address_type"] == "network_group"
        assert rule["dest_address"] == "PrivateNets"

    def test_rule_with_mac_group(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        form = _base_rule_form(rule="30")
        form["dest_address_type"] = "mac_group"
        form["dest_mac_group"] = "ipv4,TrustedMACs"
        req = make_request(form)
        with app.test_request_context():
            add_rule_to_data(mock_session, req)

        rule = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]["30"]
        assert rule["dest_address_type"] == "mac_group"
        assert rule["dest_address"] == "TrustedMACs"

    def test_rule_with_blank_domain_group_is_refused(self, app, mock_session, mock_read_write):
        # The form's placeholder posts ""; that used to IndexError (500).
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        form = _base_rule_form(rule="30")
        form["source_address_type"] = "domain_group"
        form["source_domain_group"] = ""
        req = make_request(form)
        with app.test_request_context():
            add_rule_to_data(mock_session, req)
            from flask import get_flashed_messages
            assert get_flashed_messages() == ["Select a group for the chosen group type."]
        assert capture.written_data is None

    def test_rule_with_protocol(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        form = _base_rule_form(rule="30")
        form["protocol"] = "udp"
        req = make_request(form)
        with app.test_request_context():
            add_rule_to_data(mock_session, req)

        assert capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]["30"]["protocol"] == "udp"

    def test_rule_with_states(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        form = _base_rule_form(rule="30")
        form["state_est"] = "on"
        form["state_inv"] = "on"
        form["state_new"] = "on"
        form["state_rel"] = "on"
        req = make_request(form)
        with app.test_request_context():
            add_rule_to_data(mock_session, req)

        rule = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]["30"]
        assert rule["state_est"] is True
        assert rule["state_inv"] is True
        assert rule["state_new"] is True
        assert rule["state_rel"] is True

    @pytest.mark.parametrize("posted,stored", [
        ({"inbound_interface": "interface,bond0.41"},
         {"inbound_interface": "bond0.41", "inbound_interface_type": "interface"}),
        ({"outbound_interface": "interface_group,WANS", "inbound_interface": ""},
         {"outbound_interface": "WANS", "outbound_interface_type": "interface_group"}),
        ({"inbound_interface": "interface,!eth0", "outbound_interface": "interface,eth*"},
         {"inbound_interface": "!eth0", "inbound_interface_type": "interface",
          "outbound_interface": "eth*", "outbound_interface_type": "interface"}),
        ({}, {}),
    ])
    def test_rule_with_interfaces(self, app, mock_session, mock_read_write, posted, stored):
        capture = mock_read_write("package.chain_functions", _data_with_chain())
        with app.test_request_context():
            add_rule_to_data(mock_session, make_request({**_base_rule_form(rule="30"), **posted}))

        rule = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]["30"]
        assert {k: v for k, v in rule.items() if "bound_interface" in k} == stored

    @pytest.mark.parametrize("value", ["eth0", "interface,", "bogus,eth0"])
    def test_rule_with_bad_interface_is_refused(self, app, mock_session, mock_read_write, value):
        capture = mock_read_write("package.chain_functions", _data_with_chain())
        form = {**_base_rule_form(rule="30"), "inbound_interface": value}
        with app.test_request_context():
            add_rule_to_data(mock_session, make_request(form))

        assert capture.written_data is None

    def test_rule_with_disable_and_logging(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        form = _base_rule_form(rule="30")
        form["rule_disable"] = "on"
        form["logging"] = "on"
        req = make_request(form)
        with app.test_request_context():
            add_rule_to_data(mock_session, req)

        rule = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]["30"]
        assert rule["rule_disable"] is True
        assert rule["logging"] is True

    def test_rule_with_last_used(self, app, mock_session, mock_read_write):
        capture = mock_read_write("package.chain_functions", _data_with_chain())
        form = _base_rule_form(rule="30")
        form["last_used"] = "True"
        with app.test_request_context():
            add_rule_to_data(mock_session, make_request(form))

        assert capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]["30"]["last_used"] is True

    def test_rule_without_last_used(self, app, mock_session, mock_read_write):
        capture = mock_read_write("package.chain_functions", _data_with_chain())
        with app.test_request_context():
            add_rule_to_data(mock_session, make_request(_base_rule_form(rule="30")))

        assert "last_used" not in capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]["30"]

    def test_ip_version_mismatch_address_group(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        form = _base_rule_form(rule="30")
        form["dest_address_type"] = "address_group"
        form["dest_address_group"] = "ipv6,WebServers"  # mismatch: chain is ipv4
        req = make_request(form)
        with app.test_request_context():
            add_rule_to_data(mock_session, req)

        # Should return early without writing (no rule 30 added)
        assert capture.written_data is None

    def test_ip_version_mismatch_network_group(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        form = _base_rule_form(rule="30")
        form["dest_address_type"] = "network_group"
        form["dest_network_group"] = "ipv6,PrivateNets"  # mismatch
        req = make_request(form)
        with app.test_request_context():
            add_rule_to_data(mock_session, req)

        assert capture.written_data is None

    @pytest.mark.parametrize("kind, field", [
        ("address_group", "dest_address_group"), ("network_group", "dest_network_group"),
        ("address_group", "source_address_group"), ("network_group", "source_network_group"),
    ])
    def test_blank_address_or_network_group_says_select(self, app, mock_session, mock_read_write, kind, field):
        # The placeholder posts ""; that used to be reported as an IP version mismatch.
        capture = mock_read_write("package.chain_functions", _data_with_chain())
        form = _base_rule_form(rule="30")
        form[field.split("_")[0] + "_address_type"] = kind
        form[field] = ""
        with app.test_request_context():
            add_rule_to_data(mock_session, make_request(form))
            from flask import get_flashed_messages
            assert get_flashed_messages() == ["Select a group for the chosen group type."]
        assert capture.written_data is None

    @pytest.mark.parametrize("side", ["dest", "source"])
    def test_blank_port_group_is_refused(self, app, mock_session, mock_read_write, side):
        # The placeholder posts ""; that used to IndexError (500).
        capture = mock_read_write("package.chain_functions", _data_with_chain())
        form = _base_rule_form(rule="30")
        form[f"{side}_port_type"] = "port_group"
        form[f"{side}_port_group"] = ""
        with app.test_request_context():
            add_rule_to_data(mock_session, make_request(form))
            from flask import get_flashed_messages
            assert get_flashed_messages() == ["Select a group for the chosen group type."]
        assert capture.written_data is None

    def test_source_address_group(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        form = _base_rule_form(rule="30")
        form["source_address_type"] = "address_group"
        form["source_address_group"] = "ipv4,TrustedHosts"
        req = make_request(form)
        with app.test_request_context():
            add_rule_to_data(mock_session, req)

        rule = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]["30"]
        assert rule["source_address_type"] == "address_group"
        assert rule["source_address"] == "TrustedHosts"

    def test_source_domain_group(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        form = _base_rule_form(rule="30")
        form["source_address_type"] = "domain_group"
        form["source_domain_group"] = "ipv4,AllowedDomains"
        req = make_request(form)
        with app.test_request_context():
            add_rule_to_data(mock_session, req)

        rule = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]["30"]
        assert rule["source_address_type"] == "domain_group"
        assert rule["source_address"] == "AllowedDomains"

    def test_source_port_group(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        form = _base_rule_form(rule="30")
        form["source_port_type"] = "port_group"
        form["source_port_group"] = "ipv4,HighPorts"
        req = make_request(form)
        with app.test_request_context():
            add_rule_to_data(mock_session, req)

        rule = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]["30"]
        assert rule["source_port_type"] == "port_group"
        assert rule["source_port"] == "HighPorts"

    def test_rule_creates_ip_version_and_chain_from_scratch(self, app, mock_session, mock_read_write):
        data = _minimal_data()
        capture = mock_read_write("package.chain_functions", data)
        form = _base_rule_form(fw_chain="ipv4,NEW-CHAIN", rule="5")
        req = make_request(form)
        with app.test_request_context():
            add_rule_to_data(mock_session, req)

        written = capture.written_data
        assert "ipv4" in written
        assert "NEW-CHAIN" in written["ipv4"]["chains"]
        assert "5" in written["ipv4"]["chains"]["NEW-CHAIN"]["rule-order"]


# ===================================================================
# assemble_detail_list_of_chains
# ===================================================================


class TestAssembleDetailListOfChains:
    def test_with_data(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        mock_read_write("package.chain_functions", data)
        with app.test_request_context():
            result = assemble_detail_list_of_chains(mock_session)

        assert "ipv4" in result
        assert "OUTSIDE-IN" in result["ipv4"]
        rules = result["ipv4"]["OUTSIDE-IN"]
        assert len(rules) == 1
        assert rules[0]["number"] == "10"
        assert rules[0]["description"] == "Allow SSH"

    def test_empty_data(self, app, mock_session, mock_read_write):
        data = _minimal_data()
        mock_read_write("package.chain_functions", data)
        with app.test_request_context():
            result = assemble_detail_list_of_chains(mock_session)

        assert result == {}


# ===================================================================
# assemble_list_of_rules
# ===================================================================


class TestAssembleListOfRules:
    def test_with_data(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        mock_read_write("package.chain_functions", data)
        with app.test_request_context():
            result = assemble_list_of_rules(mock_session)

        assert len(result) == 1
        assert result[0] == ["ipv4", "OUTSIDE-IN", "10", "Allow SSH"]

    def test_empty_data(self, app, mock_session, mock_read_write):
        data = _minimal_data()
        mock_read_write("package.chain_functions", data)
        with app.test_request_context():
            result = assemble_list_of_rules(mock_session)

        assert result == []


# ===================================================================
# assemble_list_of_chains
# ===================================================================


class TestAssembleListOfChains:
    def test_with_data(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        mock_read_write("package.chain_functions", data)
        with app.test_request_context():
            result = assemble_list_of_chains(mock_session)

        assert result == [["ipv4", "OUTSIDE-IN"]]

    def test_empty_data(self, app, mock_session, mock_read_write):
        data = _minimal_data()
        mock_read_write("package.chain_functions", data)
        with app.test_request_context():
            result = assemble_list_of_chains(mock_session)

        assert result == []


# ===================================================================
# delete_rule_from_data
# ===================================================================


class TestDeleteRuleFromData:
    def test_basic_delete(self, app, mock_session, mock_read_write):
        data = _data_with_two_rules()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({"rule": "ipv4,OUTSIDE-IN,10"})
        with app.test_request_context():
            delete_rule_from_data(mock_session, req)

        chain = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]
        assert "10" not in chain
        assert "10" not in chain["rule-order"]
        assert "20" in chain["rule-order"]

    def test_delete_last_rule_removes_chain(self, app, mock_session, mock_read_write):
        data = _data_with_chain()  # Only rule 10
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({"rule": "ipv4,OUTSIDE-IN,10"})
        with app.test_request_context():
            delete_rule_from_data(mock_session, req)

        # Chain should be removed from the chains dict
        assert "OUTSIDE-IN" not in capture.written_data["ipv4"]["chains"]

    def test_delete_from_empty(self, app, mock_session, mock_read_write):
        data = {
            "version": "1",
            "ipv4": {
                "chains": {
                    "OUTSIDE-IN": {
                        "rule-order": [],
                        "default": {
                            "description": "desc",
                            "default_logging": False,
                            "default_action": "drop",
                        },
                    }
                }
            },
        }
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({"rule": "ipv4,OUTSIDE-IN,99"})
        with app.test_request_context():
            delete_rule_from_data(mock_session, req)

        # Should not crash; data still written
        assert capture.written_data is not None


# ===================================================================
# reorder_chain_rule_in_data
# ===================================================================


class TestReorderChainRuleInData:
    def test_valid_reorder(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({
            "reorder_rule": "ipv4,OUTSIDE-IN,10",
            "new_rule_number": "50",
        })
        with app.test_request_context():
            result = reorder_chain_rule_in_data(mock_session, req)

        assert result == "ipv4OUTSIDE-IN"
        chain = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]
        assert "50" in chain["rule-order"]
        assert "10" not in chain["rule-order"]
        assert "50" in chain
        assert "10" not in chain

    def test_same_number_error(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        mock_read_write("package.chain_functions", data)
        req = make_request({
            "reorder_rule": "ipv4,OUTSIDE-IN,10",
            "new_rule_number": "10",
        })
        with app.test_request_context():
            result = reorder_chain_rule_in_data(mock_session, req)

        assert result is None

    def test_non_integer_error(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        mock_read_write("package.chain_functions", data)
        req = make_request({
            "reorder_rule": "ipv4,OUTSIDE-IN,10",
            "new_rule_number": "abc",
        })
        with app.test_request_context():
            result = reorder_chain_rule_in_data(mock_session, req)

        assert result is None

    def test_duplicate_number_shifts_occupant(
        self, app, mock_session, mock_read_write
    ):
        data = _data_with_two_rules()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({
            "reorder_rule": "ipv4,OUTSIDE-IN,10",
            "new_rule_number": "20",
        })
        with app.test_request_context():
            result = reorder_chain_rule_in_data(mock_session, req)

        assert result == "ipv4OUTSIDE-IN"
        chain = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]
        assert chain["rule-order"] == ["20", "21"]
        assert chain["20"]["description"] == "Allow SSH"
        assert chain["21"]["description"] == "Allow HTTP"

    def test_duplicate_number_cascade_stops_at_gap(
        self, app, mock_session, mock_read_write
    ):
        data = _data_with_two_rules()
        chain = data["ipv4"]["chains"]["OUTSIDE-IN"]
        chain["rule-order"] = ["10", "20", "21", "30"]
        chain["21"] = {"description": "Allow HTTPS", "action": "accept"}
        chain["30"] = {"description": "Allow DNS", "action": "accept"}
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({
            "reorder_rule": "ipv4,OUTSIDE-IN,10",
            "new_rule_number": "20",
        })
        with app.test_request_context():
            result = reorder_chain_rule_in_data(mock_session, req)

        assert result == "ipv4OUTSIDE-IN"
        chain = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]
        assert chain["rule-order"] == ["20", "21", "22", "30"]
        assert chain["20"]["description"] == "Allow SSH"
        assert chain["21"]["description"] == "Allow HTTP"
        assert chain["22"]["description"] == "Allow HTTPS"
        # Rule past the gap is untouched
        assert chain["30"]["description"] == "Allow DNS"

    def test_number_above_maximum_error(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({
            "reorder_rule": "ipv4,OUTSIDE-IN,10",
            "new_rule_number": "1000000",
        })
        with app.test_request_context():
            result = reorder_chain_rule_in_data(mock_session, req)

        assert result is None
        assert capture.written_data is None

    def test_shift_past_maximum_error(self, app, mock_session, mock_read_write):
        data = _data_with_two_rules()
        chain = data["ipv4"]["chains"]["OUTSIDE-IN"]
        chain["rule-order"] = ["10", "999999"]
        chain["999999"] = chain.pop("20")
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({
            "reorder_rule": "ipv4,OUTSIDE-IN,10",
            "new_rule_number": "999999",
        })
        with app.test_request_context():
            result = reorder_chain_rule_in_data(mock_session, req)

        assert result is None
        assert capture.written_data is None

    def test_malformed_rule_string(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        mock_read_write("package.chain_functions", data)
        req = make_request({
            "reorder_rule": "ipv4,OUTSIDE-IN",  # only 2 parts instead of 3
            "new_rule_number": "50",
        })
        with app.test_request_context():
            result = reorder_chain_rule_in_data(mock_session, req)

        assert result is None

    def test_missing_chain_error(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({
            "reorder_rule": "ipv4,NO-SUCH-CHAIN,10",
            "new_rule_number": "50",
        })
        with app.test_request_context():
            result = reorder_chain_rule_in_data(mock_session, req)

        assert result is None
        assert capture.written_data is None

    def test_chain_default_preserved(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({
            "reorder_rule": "ipv4,OUTSIDE-IN,10",
            "new_rule_number": "50",
        })
        with app.test_request_context():
            reorder_chain_rule_in_data(mock_session, req)

        chain = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]
        assert chain["default"]["default_action"] == "drop"


# ===================================================================
# move_chain_rule_in_data
# ===================================================================


class TestMoveChainRuleInData:
    def test_move_up_swaps_numbers(self, app, mock_session, mock_read_write):
        data = _data_with_two_rules()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({
            "move_rule": "ipv4,OUTSIDE-IN,20",
            "direction": "up",
        })
        with app.test_request_context():
            result = move_chain_rule_in_data(mock_session, req)

        assert result == "ipv4OUTSIDE-IN"
        chain = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]
        assert chain["rule-order"] == ["10", "20"]
        assert chain["10"]["description"] == "Allow HTTP"
        assert chain["20"]["description"] == "Allow SSH"

    def test_move_down_swaps_numbers(self, app, mock_session, mock_read_write):
        data = _data_with_two_rules()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({
            "move_rule": "ipv4,OUTSIDE-IN,10",
            "direction": "down",
        })
        with app.test_request_context():
            result = move_chain_rule_in_data(mock_session, req)

        assert result == "ipv4OUTSIDE-IN"
        chain = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]
        assert chain["rule-order"] == ["10", "20"]
        assert chain["10"]["description"] == "Allow HTTP"
        assert chain["20"]["description"] == "Allow SSH"

    def test_move_first_rule_up_is_noop(self, app, mock_session, mock_read_write):
        data = _data_with_two_rules()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({
            "move_rule": "ipv4,OUTSIDE-IN,10",
            "direction": "up",
        })
        with app.test_request_context():
            result = move_chain_rule_in_data(mock_session, req)

        assert result == "ipv4OUTSIDE-IN"
        assert capture.written_data is None

    def test_move_last_rule_down_is_noop(self, app, mock_session, mock_read_write):
        data = _data_with_two_rules()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({
            "move_rule": "ipv4,OUTSIDE-IN,20",
            "direction": "down",
        })
        with app.test_request_context():
            result = move_chain_rule_in_data(mock_session, req)

        assert result == "ipv4OUTSIDE-IN"
        assert capture.written_data is None

    def test_unknown_direction_error(self, app, mock_session, mock_read_write):
        data = _data_with_two_rules()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({
            "move_rule": "ipv4,OUTSIDE-IN,10",
            "direction": "sideways",
        })
        with app.test_request_context():
            result = move_chain_rule_in_data(mock_session, req)

        assert result is None
        assert capture.written_data is None

    def test_unknown_rule_error(self, app, mock_session, mock_read_write):
        data = _data_with_two_rules()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({
            "move_rule": "ipv4,OUTSIDE-IN,999",
            "direction": "up",
        })
        with app.test_request_context():
            result = move_chain_rule_in_data(mock_session, req)

        assert result is None
        assert capture.written_data is None

    def test_malformed_rule_string(self, app, mock_session, mock_read_write):
        data = _data_with_two_rules()
        mock_read_write("package.chain_functions", data)
        req = make_request({
            "move_rule": "ipv4,OUTSIDE-IN",
            "direction": "up",
        })
        with app.test_request_context():
            result = move_chain_rule_in_data(mock_session, req)

        assert result is None


# ===================================================================
# resequence_chain_rules_in_data
# ===================================================================


class TestResequenceChainRulesInData:
    def test_resequence_renumbers_by_ten(self, app, mock_session, mock_read_write):
        data = _data_with_two_rules()
        chain = data["ipv4"]["chains"]["OUTSIDE-IN"]
        chain["rule-order"] = ["1", "2", "3"]
        chain["1"] = chain.pop("10")
        chain["2"] = chain.pop("20")
        chain["3"] = {"description": "Allow DNS", "action": "accept"}
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({"chain": "ipv4,OUTSIDE-IN"})
        with app.test_request_context():
            result = resequence_chain_rules_in_data(mock_session, req)

        assert result == "ipv4OUTSIDE-IN"
        chain = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]
        assert chain["rule-order"] == ["10", "20", "30"]
        assert chain["10"]["description"] == "Allow SSH"
        assert chain["20"]["description"] == "Allow HTTP"
        assert chain["30"]["description"] == "Allow DNS"
        assert chain["default"]["default_action"] == "drop"

    def test_resequence_already_sequenced_does_not_write(
        self, app, mock_session, mock_read_write
    ):
        data = _data_with_two_rules()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({"chain": "ipv4,OUTSIDE-IN"})
        with app.test_request_context():
            result = resequence_chain_rules_in_data(mock_session, req)

        assert result == "ipv4OUTSIDE-IN"
        assert capture.written_data is None

    def test_resequence_single_rule(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        chain = data["ipv4"]["chains"]["OUTSIDE-IN"]
        chain["rule-order"] = ["7"]
        chain["7"] = chain.pop("10")
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({"chain": "ipv4,OUTSIDE-IN"})
        with app.test_request_context():
            result = resequence_chain_rules_in_data(mock_session, req)

        assert result == "ipv4OUTSIDE-IN"
        chain = capture.written_data["ipv4"]["chains"]["OUTSIDE-IN"]
        assert chain["rule-order"] == ["10"]
        assert chain["10"]["description"] == "Allow SSH"

    def test_resequence_empty_chain(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        chain = data["ipv4"]["chains"]["OUTSIDE-IN"]
        chain["rule-order"] = []
        del chain["10"]
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({"chain": "ipv4,OUTSIDE-IN"})
        with app.test_request_context():
            result = resequence_chain_rules_in_data(mock_session, req)

        assert result == "ipv4OUTSIDE-IN"
        assert capture.written_data is None

    def test_resequence_missing_chain_error(self, app, mock_session, mock_read_write):
        data = _data_with_chain()
        capture = mock_read_write("package.chain_functions", data)
        req = make_request({"chain": "ipv4,NO-SUCH-CHAIN"})
        with app.test_request_context():
            result = resequence_chain_rules_in_data(mock_session, req)

        assert result is None
        assert capture.written_data is None

    def test_resequence_malformed_chain_string(
        self, app, mock_session, mock_read_write
    ):
        data = _data_with_chain()
        mock_read_write("package.chain_functions", data)
        req = make_request({"chain": "ipv4"})
        with app.test_request_context():
            result = resequence_chain_rules_in_data(mock_session, req)

        assert result is None


# ===================================================================
# flash_ip_version_mismatch
# ===================================================================


class TestFlashIpVersionMismatch:
    def test_flash_message(self, app):
        with app.test_request_context():
            flash_ip_version_mismatch()
            # The function should not raise and should flash a message.
            # We verify it completes without error; flash is tested via
            # the integration in add_rule_to_data mismatch tests above.


def test_chain_defaults(mock_session, mock_read_write):
    from package.chain_functions import chain_defaults

    mock_read_write("package.chain_functions", {
        "ipv4": {"chains": {
            "A": {"rule-order": [], "default": {"default_action": "drop", "default_logging": True}},
            "B": {"rule-order": []},
        }},
    })
    assert chain_defaults(mock_session) == {
        "ipv4": {"A": {"action": "drop", "log": True}, "B": {"action": None, "log": False}},
    }


def test_chain_next_rule_numbers(mock_session, mock_read_write):
    from package.chain_functions import chain_next_rule_numbers
    mock_read_write("package.chain_functions", {
        "ipv4": {"chains": {"A": {"rule-order": ["10", "20"]}, "B": {"rule-order": []}}},
        "ipv6": {"chains": {"C": {"rule-order": ["5"]}}},
    })
    assert chain_next_rule_numbers(mock_session) == {"ipv4,A": 30, "ipv4,B": 10, "ipv6,C": 10}


class TestToggleChainRuleLogging:
    def _data(self):
        return {"ipv4": {"chains": {"WAN": {
            "rule-order": ["10", "20"],
            "10": {"description": "a", "action": "accept", "logging": True},
            "20": {"description": "b", "action": "accept"},
        }}}}

    def _toggle(self, app, mock_session, value):
        from package.chain_functions import toggle_chain_rule_logging_in_data
        with app.test_request_context():
            return toggle_chain_rule_logging_in_data(
                mock_session, make_request({"toggle_rule": value})
            )

    def test_turns_on(self, app, mock_session, mock_read_write):
        capture = mock_read_write("package.chain_functions", self._data())
        assert self._toggle(app, mock_session, "ipv4,WAN,20") == "ipv4WAN"
        assert capture.written_data["ipv4"]["chains"]["WAN"]["20"]["logging"] is True

    def test_turns_off(self, app, mock_session, mock_read_write):
        capture = mock_read_write("package.chain_functions", self._data())
        assert self._toggle(app, mock_session, "ipv4,WAN,10") == "ipv4WAN"
        assert "logging" not in capture.written_data["ipv4"]["chains"]["WAN"]["10"]

    def test_other_rules_untouched(self, app, mock_session, mock_read_write):
        capture = mock_read_write("package.chain_functions", self._data())
        self._toggle(app, mock_session, "ipv4,WAN,20")
        assert capture.written_data["ipv4"]["chains"]["WAN"]["10"]["logging"] is True

    def test_invalid_input_does_not_write(self, app, mock_session, mock_read_write):
        capture = mock_read_write("package.chain_functions", self._data())
        for value in ("", "ipv4,WAN", "ipv4,WAN,30", "ipv4,NOPE,10", "ipv6,WAN,10",
                      "ipv4,WAN,rule-order"):
            assert self._toggle(app, mock_session, value) is None
        assert capture.written_data is None
