"""
The shipped example configuration (examples/example.json).

Every new account starts with it, so it must be valid and must do what it
says: six zones behind a WAN, with the Guest LAN on the internet only. The
policy is checked through the Visualize zone matrix (rows = from, columns =
to), which reads the same rules the device would.
"""

import json
import re
from pathlib import Path

import pytest

from package.generate_config import build_merge_config, render_config
from package.set_merge import merge_set_commands
from package.visualize_functions import build_model

EXAMPLE = Path(__file__).parent.parent / "examples" / "example.json"
WAN, DMZ, SERVER, HOME, IOT, GUEST, VPN = "eth0", "eth1", "eth2", "eth3", "eth4", "eth5", "wg0"
INTERNAL = (DMZ, SERVER, HOME, IOT, GUEST, VPN)


@pytest.fixture(scope="module")
def doc():
    return json.loads(EXAMPLE.read_text())


@pytest.fixture(scope="module")
def commands(doc):
    return build_merge_config(render_config(doc)).split("\n")


@pytest.fixture(scope="module")
def zones(doc):
    return {fam: m["zones"]["cells"] for fam, m in build_model(doc)["families"].items()}


def test_only_set_commands(commands):
    assert commands and all(line.startswith("set firewall ") for line in commands)


def test_every_referenced_group_is_defined(commands):
    defined = set(re.findall(r"^set firewall group (\S+) (\S+) ", "\n".join(commands), re.M))
    shared = ("port-group", "domain-group", "mac-group")
    for line in commands:
        m = re.search(r"firewall (ipv[46]) name \S+ rule \d+ (?:source|destination) group (\S+) '([^']+)'", line)
        if m:
            family, group_type, name = m.groups()
            store = group_type if group_type in shared or family == "ipv4" else f"ipv6-{group_type}"
            assert (store, name) in defined, line


def test_shared_group_types_are_not_ipv6_prefixed(commands):
    # VyOS has no ipv6-port-group (or domain, MAC, interface): one group serves both.
    assert not [c for c in commands if re.search(r"ipv6-(port|domain|mac|interface)-group", c)]


def test_every_jump_target_and_chain_is_used(commands):
    text = "\n".join(commands)
    for family in ("ipv4", "ipv6"):
        targets = set(re.findall(rf"firewall {family} \S+ filter rule \d+ jump-target '(\S+)'", text))
        chains = set(re.findall(rf"firewall {family} name (\S+) ", text))
        assert targets == chains


def test_no_orphan_groups(doc):
    for family in build_model(doc)["families"].values():
        assert not [g["name"] for g in family["groups"] if g.get("orphan")]


def test_own_commands_merge_as_no_change(doc, commands):
    # The example reads back through the import model exactly: nothing is lost
    # to extra-items and nothing changes.
    merged, report = merge_set_commands(doc, "\n".join(commands))
    assert report["added"] == report["changed"] == []
    assert report["lines_added"] == report["lines_removed"] == []
    assert merged["extra-items"] == doc["extra-items"]


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
class TestPolicy:
    def verdict(self, zones, family, src, dst):
        return zones[family][f"{src}>{dst}"]["verdict"]

    def test_guest_reaches_the_internet_only(self, zones, family):
        assert self.verdict(zones, family, GUEST, WAN) == "open"
        for dst in INTERNAL:
            if dst != GUEST:
                assert self.verdict(zones, family, GUEST, dst) == "replies", dst

    def test_nothing_opens_connections_into_guest(self, zones, family):
        for src in (WAN, DMZ, SERVER, HOME, IOT, VPN):
            assert self.verdict(zones, family, src, GUEST) == "replies", src

    def test_wan_reaches_only_the_dmz(self, zones, family):
        assert self.verdict(zones, family, WAN, DMZ) == "limited"
        for dst in (SERVER, HOME, IOT, GUEST, VPN):
            assert self.verdict(zones, family, WAN, dst) == "replies", dst
        services = zones[family][f"{WAN}>router"]["services"]
        assert "Allow WireGuard VPN" in services

    def test_vpn_reaches_server_and_home_only(self, zones, family):
        assert self.verdict(zones, family, VPN, SERVER) == "open"
        assert self.verdict(zones, family, VPN, HOME) == "open"
        for dst in (WAN, DMZ, IOT, GUEST):
            assert self.verdict(zones, family, VPN, dst) == "replies", dst

    def test_server_lan_serves_dmz_and_home(self, zones, family):
        assert self.verdict(zones, family, DMZ, SERVER) == "limited"
        assert self.verdict(zones, family, HOME, SERVER) == "limited"
        # but does not open connections into them
        assert self.verdict(zones, family, SERVER, DMZ) == "replies"
        assert self.verdict(zones, family, SERVER, HOME) == "replies"

    def test_dmz_cannot_reach_home(self, zones, family):
        for dst in (HOME, IOT, VPN):
            assert self.verdict(zones, family, DMZ, dst) == "replies", dst
