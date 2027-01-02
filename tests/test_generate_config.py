"""
Tests for package/generate_config.py

Covers download_json_data, generate_config with empty data, extra items,
flowtables, IPv4/IPv6 groups, filters (jump/offload/disable/log),
chains (addresses, ports, protocol, states, logging, disable),
IPv6 icmp conversion, diff mode, full example data, and build_merge_config.
"""

import copy
import json

import pytest

from package.generate_config import (
    _safe_name,
    _vq,
    build_merge_config,
    download_json_data,
    generate_config,
    render_config,
)


# ---------------------------------------------------------------------------
# Helper: minimal chain rule with all required fields
# ---------------------------------------------------------------------------
def _make_chain_rule(
    description="",
    action="accept",
    dest_address="",
    dest_address_type="address",
    dest_port="",
    dest_port_type="port",
    source_address="",
    source_address_type="address",
    source_port="",
    source_port_type="port",
    protocol="",
    **extra,
):
    rule = {
        "description": description,
        "action": action,
        "dest_address": dest_address,
        "dest_address_type": dest_address_type,
        "dest_port": dest_port,
        "dest_port_type": dest_port_type,
        "source_address": source_address,
        "source_address_type": source_address_type,
        "source_port": source_port,
        "source_port_type": source_port_type,
        "protocol": protocol,
    }
    rule.update(extra)
    return rule


# ---------------------------------------------------------------------------
# Fixture: patch only read_user_data_file (generate_config has no write)
# ---------------------------------------------------------------------------
@pytest.fixture
def patch_read(monkeypatch):
    """Patches read_user_data_file in package.generate_config to return data.

    Usage:
        patch_read(data)
    """

    def _factory(data):
        monkeypatch.setattr(
            "package.generate_config.read_user_data_file",
            lambda *args, **kwargs: copy.deepcopy(data),
        )

    return _factory


# ===========================================================================
# download_json_data
# ===========================================================================
def test_download_json_data(mock_session, patch_read):
    """download_json_data returns a valid JSON string of the user data."""
    data = {"ipv4": {"chains": {}}, "some_key": [1, 2, 3]}
    patch_read(data)

    result = download_json_data(mock_session)

    parsed = json.loads(result)
    assert parsed["some_key"] == [1, 2, 3]
    assert "ipv4" in parsed


# ===========================================================================
# generate_config -- empty data
# ===========================================================================
def test_generate_config_empty(mock_session, patch_read):
    """Empty user data returns 'Empty rule set...' message."""
    patch_read({})

    message, config = generate_config(mock_session)

    assert len(config) == 1
    assert "Empty rule set" in config[0]
    assert "Empty rule set" in message


# ===========================================================================
# generate_config -- extra items
# ===========================================================================
def test_generate_config_extra_items(mock_session, patch_read):
    """Extra configuration items appear in the output."""
    data = {
        "extra-items": [
            "set system host-name router1",
            "set service ssh port 22",
        ]
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "#\n#\n# Extra Configuration Items\n#\n#" in config
    assert "set system host-name router1" in config
    assert "set service ssh port 22" in config


# ===========================================================================
# generate_config -- flowtables
# ===========================================================================
def test_generate_config_flowtables(mock_session, patch_read):
    """Flowtable commands include interface, description, and offload."""
    data = {
        "flowtables": [
            {
                "name": "ft1",
                "description": "Test flowtable",
                "interfaces": ["eth0", "eth1"],
            }
        ]
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "# Flowtable: ft1" in config
    assert "set firewall flowtable ft1 interface 'eth0'" in config
    assert "set firewall flowtable ft1 interface 'eth1'" in config
    assert "set firewall flowtable ft1 description 'Test flowtable'" in config
    assert "set firewall flowtable ft1 offload software" in config


# ===========================================================================
# generate_config -- IPv4 groups
# ===========================================================================
def test_generate_config_ipv4_address_group(mock_session, patch_read):
    """IPv4 address-group generates description and address entries."""
    data = {
        "ipv4": {
            "groups": {
                "SERVERS": {
                    "group_desc": "Server addresses",
                    "group_type": "address-group",
                    "group_value": ["10.0.0.1", "10.0.0.2"],
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "set firewall group address-group SERVERS description 'Server addresses'" in config
    assert "set firewall group address-group SERVERS address '10.0.0.1'" in config
    assert "set firewall group address-group SERVERS address '10.0.0.2'" in config


def test_generate_config_ipv4_port_group(mock_session, patch_read):
    """IPv4 port-group generates port entries."""
    data = {
        "ipv4": {
            "groups": {
                "WEB_PORTS": {
                    "group_desc": "Web ports",
                    "group_type": "port-group",
                    "group_value": ["80", "443"],
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "set firewall group port-group WEB_PORTS description 'Web ports'" in config
    assert "set firewall group port-group WEB_PORTS port '80'" in config
    assert "set firewall group port-group WEB_PORTS port '443'" in config


def test_generate_config_ipv4_network_group(mock_session, patch_read):
    """IPv4 network-group generates network entries."""
    data = {
        "ipv4": {
            "groups": {
                "LAN_NETS": {
                    "group_desc": "LAN networks",
                    "group_type": "network-group",
                    "group_value": ["10.0.0.0/24", "192.168.1.0/24"],
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "set firewall group network-group LAN_NETS description 'LAN networks'" in config
    assert "set firewall group network-group LAN_NETS network '10.0.0.0/24'" in config
    assert "set firewall group network-group LAN_NETS network '192.168.1.0/24'" in config


def test_generate_config_ipv4_domain_group(mock_session, patch_read):
    """IPv4 domain-group generates address entries (value_type is 'address')."""
    data = {
        "ipv4": {
            "groups": {
                "BLOCKED_DOMAINS": {
                    "group_desc": "Blocked domains",
                    "group_type": "domain-group",
                    "group_value": ["example.com", "bad.org"],
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "set firewall group domain-group BLOCKED_DOMAINS description 'Blocked domains'" in config
    assert "set firewall group domain-group BLOCKED_DOMAINS address 'example.com'" in config
    assert "set firewall group domain-group BLOCKED_DOMAINS address 'bad.org'" in config


# ===========================================================================
# generate_config -- IPv6 groups
# ===========================================================================
def test_generate_config_ipv6_group(mock_session, patch_read):
    """IPv6 groups use ipv6-{type} prefix in the command."""
    data = {
        "ipv6": {
            "groups": {
                "V6_SERVERS": {
                    "group_desc": "IPv6 servers",
                    "group_type": "address-group",
                    "group_value": ["fc00::1", "fc00::2"],
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "set firewall group ipv6-address-group V6_SERVERS description 'IPv6 servers'" in config
    assert "set firewall group ipv6-address-group V6_SERVERS address 'fc00::1'" in config
    assert "set firewall group ipv6-address-group V6_SERVERS address 'fc00::2'" in config


# ===========================================================================
# generate_config -- filters
# ===========================================================================
def test_generate_config_filter_jump(mock_session, patch_read):
    """Filter rule with jump action generates interface direction and jump-target."""
    data = {
        "ipv4": {
            "filters": {
                "input": {
                    "rule-order": ["10"],
                    "description": "Input filter",
                    "default-action": "accept",
                    "log": False,
                    "rules": {
                        "10": {
                            "description": "Jump to WAN_LOCAL",
                            "action": "jump",
                            "interface": "eth0",
                            "direction": "inbound",
                            "fw_chain": "WAN_LOCAL",
                        }
                    },
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "set firewall ipv4 input filter rule 10 action 'jump'" in config
    assert "set firewall ipv4 input filter rule 10 inbound-interface name 'eth0'" in config
    assert "set firewall ipv4 input filter rule 10 jump-target 'WAN_LOCAL'" in config
    assert "set firewall ipv4 input filter rule 10 description 'Jump to WAN_LOCAL'" in config


def test_generate_config_filter_jump_unspecified_direction(mock_session, patch_read):
    """Filter jump rule with no direction emits no interface match."""
    data = {
        "ipv4": {
            "filters": {
                "input": {
                    "rule-order": ["10"],
                    "description": "Input filter",
                    "default-action": "accept",
                    "log": False,
                    "rules": {
                        "10": {
                            "description": "",
                            "action": "jump",
                            "interface": "",
                            "direction": "",
                            "fw_chain": "WAN_LOCAL",
                        }
                    },
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "set firewall ipv4 input filter rule 10 jump-target 'WAN_LOCAL'" in config
    assert not any("interface" in line for line in config if "rule 10" in line)


def test_generate_config_filter_outbound_jump(mock_session, patch_read):
    """Filter rule with outbound direction generates outbound-interface."""
    data = {
        "ipv4": {
            "filters": {
                "output": {
                    "rule-order": ["5"],
                    "description": "Output filter",
                    "default-action": "drop",
                    "log": False,
                    "rules": {
                        "5": {
                            "description": "Outbound jump",
                            "action": "jump",
                            "interface": "eth1",
                            "direction": "outbound",
                            "fw_chain": "LAN_OUT",
                        }
                    },
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "set firewall ipv4 output filter rule 5 outbound-interface name 'eth1'" in config
    assert "set firewall ipv4 output filter rule 5 jump-target 'LAN_OUT'" in config


def test_generate_config_filter_offload(mock_session, patch_read):
    """Filter rule with offload action generates offload-target."""
    data = {
        "ipv4": {
            "filters": {
                "forward": {
                    "rule-order": ["20"],
                    "description": "Forward filter",
                    "default-action": "accept",
                    "log": False,
                    "rules": {
                        "20": {
                            "description": "Offload to ft1",
                            "action": "offload",
                            "fw_chain": "ft1",
                        }
                    },
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "set firewall ipv4 forward filter rule 20 action 'offload'" in config
    assert "set firewall ipv4 forward filter rule 20 offload-target 'ft1'" in config


def test_generate_config_filter_disable_and_log(mock_session, patch_read):
    """Filter rule with disable and log flags generates both commands."""
    data = {
        "ipv4": {
            "filters": {
                "forward": {
                    "rule-order": ["10"],
                    "description": "Forward filter",
                    "default-action": "drop",
                    "log": True,
                    "rules": {
                        "10": {
                            "description": "Disabled logged rule",
                            "action": "jump",
                            "interface": "eth0",
                            "direction": "inbound",
                            "fw_chain": "TEST",
                            "rule_disable": True,
                            "log": True,
                        }
                    },
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "set firewall ipv4 forward filter rule 10 disable" in config
    assert "set firewall ipv4 forward filter rule 10 log" in config
    # The filter-level default-log should also be present
    assert "set firewall ipv4 forward filter default-log" in config
    assert "enable-default-log" not in config


# ===========================================================================
# generate_config -- chains
# ===========================================================================
def test_generate_config_chain_basic(mock_session, patch_read):
    """Chain with default action and description is generated correctly."""
    data = {
        "ipv4": {
            "chains": {
                "WAN_LOCAL": {
                    "rule-order": [],
                    "default": {
                        "description": "WAN to local",
                        "default_action": "drop",
                    },
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "set firewall ipv4 name WAN_LOCAL description 'WAN to local'" in config
    assert "set firewall ipv4 name WAN_LOCAL default-action 'drop'" in config


def test_generate_config_chain_default_logging(mock_session, patch_read):
    """Chain with default_logging=True generates default-log command."""
    data = {
        "ipv4": {
            "chains": {
                "WAN_LOCAL": {
                    "rule-order": [],
                    "default": {
                        "description": "WAN to local",
                        "default_action": "drop",
                        "default_logging": True,
                    },
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "set firewall ipv4 name WAN_LOCAL default-log" in config


def test_generate_config_chain_rule_addresses(mock_session, patch_read):
    """Chain rule with various destination/source address types."""
    data = {
        "ipv4": {
            "chains": {
                "TEST_CHAIN": {
                    "rule-order": ["10", "20", "30", "40", "50"],
                    "default": {
                        "description": "Test",
                        "default_action": "drop",
                    },
                    "10": _make_chain_rule(
                        description="Plain address dest",
                        dest_address="10.0.0.1",
                        dest_address_type="address",
                    ),
                    "20": _make_chain_rule(
                        description="Address group dest",
                        dest_address="SERVERS",
                        dest_address_type="address_group",
                    ),
                    "30": _make_chain_rule(
                        description="Domain group source",
                        source_address="BLOCKED",
                        source_address_type="domain_group",
                    ),
                    "40": _make_chain_rule(
                        description="Mac group source",
                        source_address="TRUSTED_MACS",
                        source_address_type="mac_group",
                    ),
                    "50": _make_chain_rule(
                        description="Network group dest",
                        dest_address="LAN_NETS",
                        dest_address_type="network_group",
                    ),
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    # Rule 10: plain dest address
    assert "set firewall ipv4 name TEST_CHAIN rule 10 destination address '10.0.0.1'" in config

    # Rule 20: dest address-group
    assert "set firewall ipv4 name TEST_CHAIN rule 20 destination group address-group 'SERVERS'" in config

    # Rule 30: source domain-group
    assert "set firewall ipv4 name TEST_CHAIN rule 30 source group domain-group 'BLOCKED'" in config

    # Rule 40: source mac-group
    assert "set firewall ipv4 name TEST_CHAIN rule 40 source group mac-group 'TRUSTED_MACS'" in config

    # Rule 50: dest network-group
    assert "set firewall ipv4 name TEST_CHAIN rule 50 destination group network-group 'LAN_NETS'" in config


def test_generate_config_chain_rule_ports(mock_session, patch_read):
    """Chain rule with destination/source port and port-group types."""
    data = {
        "ipv4": {
            "chains": {
                "PORT_CHAIN": {
                    "rule-order": ["10", "20"],
                    "default": {
                        "description": "Test",
                        "default_action": "drop",
                    },
                    "10": _make_chain_rule(
                        description="Plain ports",
                        dest_port="443",
                        dest_port_type="port",
                        source_port="1024",
                        source_port_type="port",
                    ),
                    "20": _make_chain_rule(
                        description="Port groups",
                        dest_port="WEB_PORTS",
                        dest_port_type="port_group",
                        source_port="HIGH_PORTS",
                        source_port_type="port_group",
                    ),
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    # Rule 10: plain ports
    assert "set firewall ipv4 name PORT_CHAIN rule 10 destination port '443'" in config
    assert "set firewall ipv4 name PORT_CHAIN rule 10 source port '1024'" in config

    # Rule 20: port groups
    assert "set firewall ipv4 name PORT_CHAIN rule 20 destination group port-group 'WEB_PORTS'" in config
    assert "set firewall ipv4 name PORT_CHAIN rule 20 source group port-group 'HIGH_PORTS'" in config


def test_generate_config_chain_rule_protocol(mock_session, patch_read):
    """Chain rule with protocol generates protocol command."""
    data = {
        "ipv4": {
            "chains": {
                "PROTO_CHAIN": {
                    "rule-order": ["10"],
                    "default": {
                        "description": "Test",
                        "default_action": "drop",
                    },
                    "10": _make_chain_rule(
                        description="TCP rule",
                        protocol="tcp",
                    ),
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "set firewall ipv4 name PROTO_CHAIN rule 10 protocol 'tcp'" in config


def test_generate_config_chain_rule_states(mock_session, patch_read):
    """Chain rule with state flags generates state commands."""
    data = {
        "ipv4": {
            "chains": {
                "STATE_CHAIN": {
                    "rule-order": ["10"],
                    "default": {
                        "description": "Test",
                        "default_action": "drop",
                    },
                    "10": _make_chain_rule(
                        description="Stateful rule",
                        state_est=True,
                        state_inv=True,
                        state_new=True,
                        state_rel=True,
                    ),
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "set firewall ipv4 name STATE_CHAIN rule 10 state 'established'" in config
    assert "set firewall ipv4 name STATE_CHAIN rule 10 state 'invalid'" in config
    assert "set firewall ipv4 name STATE_CHAIN rule 10 state 'new'" in config
    assert "set firewall ipv4 name STATE_CHAIN rule 10 state 'related'" in config


def test_generate_config_chain_rule_logging_and_disable(mock_session, patch_read):
    """Chain rule with logging and disable flags."""
    data = {
        "ipv4": {
            "chains": {
                "LOG_CHAIN": {
                    "rule-order": ["10"],
                    "default": {
                        "description": "Test",
                        "default_action": "drop",
                    },
                    "10": _make_chain_rule(
                        description="Logged disabled rule",
                        action="drop",
                        logging=True,
                        rule_disable=True,
                    ),
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "set firewall ipv4 name LOG_CHAIN rule 10 log" in config
    assert "set firewall ipv4 name LOG_CHAIN rule 10 disable" in config


# ===========================================================================
# generate_config -- IPv6 icmp conversion
# ===========================================================================
def test_generate_config_ipv6_icmp_conversion(mock_session, patch_read):
    """IPv6 chain rule with protocol 'icmp' is converted to 'ipv6-icmp'."""
    data = {
        "ipv6": {
            "chains": {
                "V6_CHAIN": {
                    "rule-order": ["10"],
                    "default": {
                        "description": "IPv6 chain",
                        "default_action": "drop",
                    },
                    "10": _make_chain_rule(
                        description="Allow ICMPv6",
                        protocol="icmp",
                    ),
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session)

    assert "set firewall ipv6 name V6_CHAIN rule 10 protocol 'ipv6-icmp'" in config
    # Ensure raw 'icmp' does NOT appear in the ipv6 protocol line
    assert "set firewall ipv6 name V6_CHAIN rule 10 protocol 'icmp'" not in config


# ===========================================================================
# generate_config -- diff mode
# ===========================================================================
def test_generate_config_diff_mode(mock_session, patch_read):
    """diff=True returns (message, config) with same format as normal mode."""
    data = {
        "ipv4": {
            "chains": {
                "DIFF_CHAIN": {
                    "rule-order": ["10"],
                    "default": {
                        "description": "Diff test",
                        "default_action": "accept",
                    },
                    "10": _make_chain_rule(
                        description="Diff rule",
                        action="accept",
                    ),
                }
            }
        }
    }
    patch_read(data)

    message, config = generate_config(mock_session, snapshot="snap1", diff=True)

    assert isinstance(message, str)
    assert isinstance(config, list)
    assert "set firewall ipv4 name DIFF_CHAIN rule 10 action 'accept'" in config
    assert "set firewall ipv4 name DIFF_CHAIN description 'Diff test'" in config
    # Message should contain HTML <br> tags
    assert "<br>" in message


# ===========================================================================
# generate_config -- full example data
# ===========================================================================
def test_generate_config_full_example(mock_session, patch_read, example_user_data):
    """The shipped example renders every kind of statement, IPv4 and IPv6."""
    patch_read(example_user_data)

    message, config = generate_config(mock_session)
    assert len(message) > 0

    # Section headers
    assert "#\n#\n# IPv4\n#\n#\n" in config
    assert "#\n#\n# IPv6\n#\n#\n" in config

    # Extra items, flowtable
    assert "set firewall global-options syn-cookies 'enable'" in config
    assert "set firewall flowtable FT_LAN interface 'eth0'" in config
    assert "set firewall flowtable FT_LAN offload software" in config

    # Every group type; port/domain/MAC/interface groups only once (shared)
    assert "set firewall group network-group NET_SERVER network '10.20.20.0/24'" in config
    assert "set firewall group address-group SRV_DNS address '10.20.20.53'" in config
    assert "set firewall group port-group P_WEB port '443'" in config
    assert "set firewall group domain-group IOT_CLOUD address 'api.example-iot.com'" in config
    assert "set firewall group mac-group ADMIN_DEVICES mac-address '02:00:00:00:30:01'" in config
    assert "set firewall group interface-group INTERNAL_IFACES interface 'wg0'" in config
    assert "set firewall group ipv6-network-group NET_SERVER network '2001:db8:100:20::/64'" in config
    assert "set firewall group ipv6-address-group SRV_DNS address '2001:db8:100:20::53'" in config
    assert not [line for line in config if "ipv6-port-group" in line or "ipv6-domain-group" in line]

    # Chains: default action and log, states, group matches, flags
    assert "set firewall ipv4 name WAN_IN default-action 'drop'" in config
    assert "set firewall ipv4 name WAN_IN default-log" in config
    assert "set firewall ipv4 name WAN_IN rule 10 state 'established'" in config
    assert "set firewall ipv4 name WAN_IN rule 20 state 'invalid'" in config
    assert "set firewall ipv4 name WAN_IN rule 30 destination group address-group 'DMZ_WEB'" in config
    assert "set firewall ipv4 name WAN_IN rule 30 destination group port-group 'P_WEB'" in config
    assert "set firewall ipv4 name WAN_IN rule 30 state 'new'" in config
    assert "set firewall ipv4 name WAN_LOCAL rule 30 disable" in config
    assert "set firewall ipv4 name IOT_IN rule 50 destination group domain-group 'IOT_CLOUD'" in config
    assert "set firewall ipv4 name HOME_IN rule 60 source group mac-group 'ADMIN_DEVICES'" in config
    assert "set firewall ipv4 name GUEST_IN rule 30 action 'reject'" in config
    assert "set firewall ipv6 name WAN_LOCAL rule 30 protocol 'ipv6-icmp'" in config
    # last_used is stored but the example targets stable, so it is not emitted
    assert not [line for line in config if line.endswith("last-used")]

    # Filters: input, forward (offload, outbound and inbound jumps), output
    assert "set firewall ipv4 forward filter default-action drop" in config
    assert "set firewall ipv4 forward filter default-log" in config
    assert "set firewall ipv4 forward filter rule 5 action 'offload'" in config
    assert "set firewall ipv4 forward filter rule 5 offload-target 'FT_LAN'" in config
    assert "set firewall ipv4 forward filter rule 10 outbound-interface name 'eth5'" in config
    assert "set firewall ipv4 input filter rule 10 inbound-interface name 'eth0'" in config
    assert "set firewall ipv4 input filter rule 10 jump-target 'WAN_LOCAL'" in config
    assert "set firewall ipv6 output filter rule 10 jump-target 'LOCAL_OUT'" in config


# ===========================================================================
# Config injection: value quoting (_vq) and bareword name validation
# ===========================================================================
class TestVyosQuoting:
    def test_plain_value_unchanged(self):
        assert _vq("10.0.0.1") == "'10.0.0.1'"
        assert _vq("80-443") == "'80-443'"

    def test_single_quote_is_escaped(self):
        # The '\'' technique prevents breaking out of the surrounding quotes.
        assert _vq("a'b") == "'a'\\''b'"

    def test_newlines_collapsed(self):
        assert "\n" not in _vq("a\nb")
        assert "\r" not in _vq("a\r\nb")

    def test_non_string_coerced(self):
        assert _vq(10) == "'10'"


class TestSafeName:
    def test_valid_identifiers(self):
        assert _safe_name("WAN-IN")
        assert _safe_name("LAN_LOCAL")
        assert _safe_name("10")
        assert _safe_name("address-group")

    def test_invalid_identifiers(self):
        assert not _safe_name("has space")
        assert not _safe_name("a'b")
        assert not _safe_name("../evil")
        assert not _safe_name("a;b")
        assert not _safe_name("")


def test_group_value_with_quote_is_escaped(mock_session, patch_read):
    """A group value containing a single quote cannot break out of quoting."""
    data = {
        "ipv4": {
            "groups": {
                "Servers": {
                    "group_desc": "test",
                    "group_type": "address-group",
                    "group_value": ["1.1.1.1' delete firewall"],
                }
            }
        }
    }
    patch_read(data)

    _, config = generate_config(mock_session)

    line = next(c for c in config if "1.1.1.1" in c)
    # The escaped form is present; no raw breakout `1.1.1.1' delete`.
    assert "'\\''" in line
    assert "'1.1.1.1' delete firewall'" not in line


def test_unsafe_chain_name_is_skipped(mock_session, patch_read):
    """A chain whose name is not a valid identifier is skipped, not emitted."""
    data = {
        "ipv4": {
            "chains": {
                "bad name; delete firewall": {
                    "default": {
                        "description": "x",
                        "default_action": "drop",
                    },
                    "rule-order": [],
                }
            }
        }
    }
    patch_read(data)

    _, config = generate_config(mock_session)

    assert not any("delete firewall" in c and c.startswith("set ") for c in config)
    assert any("Skipped chain with invalid name" in c for c in config)


@pytest.mark.parametrize(
    "tag",
    [
        "Added chains for VPN",
        "reorder filters",
        "new groups added",
        "plain note",
    ],
)
def test_snapshot_tag_does_not_break_generation(mock_session, patch_read, tag):
    """A snapshot `tag` is not an IP version and must not be walked as config.

    Snapshot documents carry a free-text `tag` alongside ipv4/ipv6. Iterating
    every top-level key made `"chains" in user_data["tag"]` a substring test on
    that text, so a tag mentioning chains/filters/groups then indexed a string
    with a string.
    """
    data = {
        "tag": tag,
        "ipv4": {
            "chains": {
                "WAN_LOCAL": {
                    "rule-order": [],
                    "default": {
                        "description": "WAN to local",
                        "default_action": "drop",
                    },
                }
            }
        },
    }
    patch_read(data)

    _, config = generate_config(mock_session, snapshot="01-01-2026 00:00:00", diff=True)

    assert "set firewall ipv4 name WAN_LOCAL default-action 'drop'" in config
    assert not any(tag in line for line in config)


# ---------------------------------------------------------------------------
# build_merge_config
# ---------------------------------------------------------------------------
class TestBuildMergeConfig:
    """The command list is rendered into the string sent to the device.

    generate_config emits comment banners and blank separators for the humans
    reading the download and the snapshot diff. Those must not reach the device:
    VyOS rejects them, and config_session refuses an unquoted comment line.
    """

    SET_CMD = "set firewall ipv4 name FOO rule 10 action accept"

    def test_plain_commands_joined_with_newlines(self):
        result = build_merge_config(["set one", "set two"])

        assert result == "set one\nset two"

    def test_no_trailing_newline(self):
        assert not build_merge_config(["set one"]).endswith("\n")

    def test_delete_prepends_single_delete_firewall(self):
        result = build_merge_config(["set one"], delete=True)

        assert result.startswith("delete firewall\n")
        assert result.split("\n").count("delete firewall") == 1

    def test_comment_elements_dropped(self):
        result = build_merge_config(["# a comment", self.SET_CMD])

        assert result == self.SET_CMD

    def test_blank_and_whitespace_only_elements_dropped(self):
        result = build_merge_config(["", "   ", "\t", self.SET_CMD])

        assert result == self.SET_CMD

    def test_indented_comment_dropped(self):
        result = build_merge_config(["  # indented comment", self.SET_CMD])

        assert result == self.SET_CMD

    def test_embedded_newline_keeps_command_drops_comment(self):
        """A single element may hold both a comment and a real command.

        add_extra_items splits the textarea on "\\r" only, so an LF-only POST
        (curl, an API client) collapses several typed lines into one element.
        Filtering per element instead of per line would discard the set command
        along with the comment.
        """
        result = build_merge_config([f"# comment\n{self.SET_CMD}"])

        assert result == self.SET_CMD

    def test_multiline_banner_element_dropped_entirely(self):
        result = build_merge_config(
            ["#\n#\n# Extra Configuration Items\n#\n#", self.SET_CMD]
        )

        assert result == self.SET_CMD

    def test_empty_list_returns_empty_string(self):
        assert build_merge_config([]) == ""

    def test_empty_list_with_delete(self):
        assert build_merge_config([], delete=True) == "delete firewall"

    def test_all_comments_returns_empty_string(self):
        """The seeded extra-items placeholder is three comment lines.

        Callers guard on this and do not connect for an empty config.
        """
        assert build_merge_config(["# one", "# two", ""]) == ""

    def test_all_comments_with_delete_keeps_delete(self):
        assert build_merge_config(["# one"], delete=True) == "delete firewall"

    def test_order_preserved(self):
        result = build_merge_config(
            ["set one", "# banner", "", "set two", "   ", "set three"]
        )

        assert result == "set one\nset two\nset three"

    def test_hash_inside_quoted_value_survives(self):
        command = "set firewall ipv4 name FOO rule 10 description '#1 rule'"

        assert build_merge_config([command]) == command

    def test_user_typed_delete_firewall_survives_in_place(self):
        result = build_merge_config(["delete firewall", "set one"])

        assert result == "delete firewall\nset one"


# ===========================================================================
# generate_config -- rolling release: last-used
# ===========================================================================
def _last_used_data(release=None):
    data = {
        "ipv4": {
            "chains": {
                "LU": {
                    "rule-order": ["10", "20"],
                    "default": {"description": "Test", "default_action": "drop"},
                    "10": _make_chain_rule(description="tracked", last_used=True),
                    "20": _make_chain_rule(description="untracked"),
                }
            },
            "filters": {
                "input": {
                    "rule-order": ["10"],
                    "description": "Input",
                    "default-action": "drop",
                    "log": False,
                    "rules": {
                        "10": {
                            "description": "to LU",
                            "action": "jump",
                            "interface": "eth0",
                            "direction": "inbound",
                            "fw_chain": "LU",
                            "last_used": True,
                        }
                    },
                }
            },
        },
        "system": {"hostname": "None", "port": "None"},
    }
    if release is not None:
        data["system"]["vyos_release"] = release
    return data


ROLLING_AUG = {"rolling": True, "milestone": "2026-08", "last_used_all": False}


def test_last_used_emitted_on_rolling(mock_session, patch_read):
    patch_read(_last_used_data(ROLLING_AUG))

    _, config = generate_config(mock_session)

    assert "set firewall ipv4 name LU rule 10 last-used" in config
    assert "set firewall ipv4 name LU rule 20 last-used" not in config
    assert "set firewall ipv4 input filter rule 10 last-used" in config


def test_last_used_not_emitted_on_stable(mock_session, patch_read):
    patch_read(_last_used_data())

    _, config = generate_config(mock_session)

    assert not any("last-used" in line for line in config)


def test_last_used_not_emitted_when_rolling_off(mock_session, patch_read):
    patch_read(_last_used_data({**ROLLING_AUG, "rolling": False}))

    _, config = generate_config(mock_session)

    assert not any("last-used" in line for line in config)


def test_last_used_not_emitted_for_unknown_milestone(mock_session, patch_read):
    patch_read(_last_used_data({**ROLLING_AUG, "milestone": "2026-07"}))

    _, config = generate_config(mock_session)

    assert not any("last-used" in line for line in config)


def test_rolling_without_flags_matches_stable(mock_session, patch_read):
    stable = _last_used_data()
    for chain_rule in ("10",):
        stable["ipv4"]["chains"]["LU"][chain_rule].pop("last_used")
    stable["ipv4"]["filters"]["input"]["rules"]["10"].pop("last_used")
    patch_read(stable)
    _, stable_config = generate_config(mock_session)

    rolling = copy.deepcopy(stable)
    rolling["system"]["vyos_release"] = ROLLING_AUG
    patch_read(rolling)
    _, rolling_config = generate_config(mock_session)

    assert rolling_config == stable_config


def test_last_used_all_rules(mock_session, patch_read):
    patch_read(_last_used_data({**ROLLING_AUG, "last_used_all": True}))

    _, config = generate_config(mock_session)

    assert "set firewall ipv4 name LU rule 10 last-used" in config
    assert "set firewall ipv4 name LU rule 20 last-used" in config
    assert "set firewall ipv4 input filter rule 10 last-used" in config


def test_last_used_all_rules_ignored_when_rolling_off(mock_session, patch_read):
    patch_read(
        _last_used_data({**ROLLING_AUG, "rolling": False, "last_used_all": True})
    )

    _, config = generate_config(mock_session)

    assert not any("last-used" in line for line in config)


class TestChainRuleInterface:
    """Inbound / outbound interface match on a chain rule."""

    def _lines(self, **fields):
        doc = {"ipv4": {"chains": {"wan_out": {
            "rule-order": ["150"], "150": _make_chain_rule(**fields)}}}}
        return [line for line in render_config(doc) if line.startswith("set ")]

    def test_inbound_name(self):
        base = "set firewall ipv4 name wan_out rule 150 "
        assert self._lines(description="Allow WFH to Internet", state_new=True,
                           inbound_interface="bond0.41",
                           inbound_interface_type="interface") == [
            base + "description 'Allow WFH to Internet'",
            base + "action 'accept'",
            base + "inbound-interface name 'bond0.41'",
            base + "state 'new'",
        ]

    def test_both_directions_and_group(self):
        lines = self._lines(inbound_interface="LANS", inbound_interface_type="interface_group",
                            outbound_interface="it's", outbound_interface_type="interface")
        base = "set firewall ipv4 name wan_out rule 150 "
        assert base + "inbound-interface group 'LANS'" in lines
        assert base + "outbound-interface name 'it'\\''s'" in lines

    def test_absent_by_default(self):
        assert self._lines() == ["set firewall ipv4 name wan_out rule 150 action 'accept'"]
