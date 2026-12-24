"""Tests for package.op_output: choosing the push page's view of op output."""

from package.op_output import build_op_view


class TestBuildOpView:
    def test_text_only_output_is_shown_raw(self):
        assert build_op_view("Version: VyOS 1.5") is None
        assert build_op_view("") is None
        assert build_op_view(None) is None

    def test_tabulated_output_is_a_table_view(self):
        view = build_op_view("A    B\n---  ---\n1    2\n\nnote")
        assert view["kind"] == "tables"
        assert view["table_count"] == 1
        assert [s["kind"] for s in view["segments"]] == ["table", "text"]

    def test_firewall_rules_get_log_keys_for_logged_config_elements(self):
        output = (
            'ipv4 Firewall "name wan_out"\n'
            "\n"
            "Rule     Action    Protocol      Packets    Bytes  Conditions\n"
            "-------  --------  ----------  ---------  -------  ----------\n"
            '10       drop      udp                99     7720  prefix "[ipv4-NAM-wan_out-10-D]" drop\n'
            "20       drop      udp                 0        0  drop\n"
            'default  accept    all                 5      500  prefix "[ipv4-NAM-wan_out-default-A]"\n'
            "\n"
            'ipv4 Firewall "forward filter"\n'
            "\n"
            "Rule     Action    Protocol      Packets    Bytes  Conditions\n"
            "-------  --------  ----------  ---------  -------  ----------\n"
            '5        jump      all                 1       60  prefix "[ipv4-FWD-filter-5-J]" jump NAME_x\n'
        )
        config = {"ipv4": {
            "chains": {"wan_out": {
                "rule-order": ["10", "20"],
                "default": {"default_action": "accept", "default_logging": True},
                "10": {"action": "drop", "logging": True},
                "20": {"action": "drop"},
            }},
            "filters": {"forward": {"rules": {"5": {"action": "jump", "log": True}}}},
        }}
        view = build_op_view(output, config)
        chain, filt = view["chains"]
        assert [r["log_key"] for r in chain["rules"]] == [
            "ipv4:chain:wan_out:10", None, "ipv4:chain:wan_out:default",
        ]
        assert filt["rules"][0]["log_key"] == "ipv4:filter:forward:5"

    def test_firewall_rules_have_no_log_keys_without_a_config(self):
        output = (
            'ipv4 Firewall "name wan_out"\n'
            "\n"
            "Rule     Action    Protocol      Packets    Bytes  Conditions\n"
            "-------  --------  ----------  ---------  -------  ----------\n"
            '10       drop      udp                99     7720  prefix "[ipv4-NAM-wan_out-10-D]" drop\n'
        )
        view = build_op_view(output, None)
        assert view["chains"][0]["rules"][0]["log_key"] is None


class TestCounterHistory:
    def test_key_ignores_whitespace(self):
        from package.op_output import counter_history_key

        assert counter_history_key("fw1", "show  firewall ") == "fw1|show firewall"

    def test_newest_last_and_trimmed(self):
        from package.op_output import COUNTER_HISTORY_LIMIT, remember_counters

        history = None
        for i in range(COUNTER_HISTORY_LIMIT + 2):
            history = remember_counters(history, f"k{i}", {"x": i}, "12:00:00")
        assert len(history) == COUNTER_HISTORY_LIMIT
        assert "k0" not in history and "k1" not in history
        # Re-saving an existing key moves it to newest, so it survives trimming.
        history = remember_counters(history, "k2", {"x": 99}, "12:01:00")
        assert list(history)[-1] == "k2"
        assert history["k2"] == {"at": "12:01:00", "counters": {"x": 99}}
