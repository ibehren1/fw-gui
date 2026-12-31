"""Tests for package.natural_sort (the ``natsort`` Jinja filter)."""

from package.natural_sort import natsort


def test_digits_compare_as_numbers():
    assert natsort(["eth10", "eth2", "eth1"]) == ["eth1", "eth2", "eth10"]


def test_case_insensitive():
    assert natsort(["beta", "Alpha", "gamma"]) == ["Alpha", "beta", "gamma"]


def test_pairs_sort_by_ip_version_then_name():
    chains = [["ipv6", "A"], ["ipv4", "wan-local"], ["ipv4", "LAN-IN"]]
    assert natsort(chains) == [["ipv4", "LAN-IN"], ["ipv4", "wan-local"], ["ipv6", "A"]]


def test_dicts_by_attribute():
    items = [{"name": "eth10"}, {"name": "bond0"}, {"name": "eth2"}]
    assert [i["name"] for i in natsort(items, attribute="name")] == ["bond0", "eth2", "eth10"]


def test_mixed_digit_and_text_chunks_do_not_raise():
    assert natsort(["10", "a", "1a", None]) == [None, "1a", "10", "a"]


def test_empty():
    assert natsort(None) == []


def test_registered_as_jinja_filter(flask_app):
    assert flask_app.jinja_env.filters["natsort"] is natsort
