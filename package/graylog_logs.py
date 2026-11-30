"""
Graylog log view: VyOS firewall log lines mapped back to a config.

Pure functions only (no network, no Flask), like ``op_firewall.py``. The
Graylog transport lives in ``graylog_client.py``.

Only plain text is used: each message's ``message`` field is the kernel line
VyOS sends over syslog, for example::

    vyos-1 kernel: [ipv4-NAM-wan_local-default-D]IN=eth0 OUT= MAC=... SRC=1.2.3.4
    DST=5.6.7.8 LEN=44 TOS=0x00 PREC=0x00 TTL=236 ID=14732 PROTO=TCP SPT=51301
    DPT=22 WINDOW=1025 RES=0x00 SYN URGP=0

Graylog extractor or pipeline fields are not relied on: an install that only
has a plain syslog input works the same.

VyOS (vyos-1x ``python/vyos/firewall.py`` ``parse_rule`` and
``python/vyos/template.py`` ``nft_default_rule``) writes the log prefix as:

- rule: ``{family}-{hook}-{name}-{rule}-{A}``, never cut;
- default action: ``{family}-{(hook + "-" + name)[:19]}-default-{A}``.

``A`` is the first letter of the action, upper case. Hook is ``NAM`` for a
named chain (name = the chain) and ``INP`` / ``FWD`` / ``OUT`` for a base
filter (name = the literal ``filter``). The 19-character cut means a long
chain name loses its tail in its default-action prefix
(``behrens_home_out`` -> ``ipv4-NAM-behrens_home_ou-default-D``), and chain
names may themselves contain ``-``. So a prefix is never split apart to find
its element; instead every element in the config gets its expected prefix
computed the same way, and log lines are looked up by exact prefix. Two
chains whose default-action prefixes cut to the same text are ambiguous and
reported as such.
"""

import ipaddress
import re
from collections import Counter

# nft_default_rule cuts "{hook}-{name}" to this many characters.
DEFAULT_NAME_LIMIT = 19

FILTER_HOOKS = {"input": "INP", "forward": "FWD", "output": "OUT"}
FAMILIES = ("ipv4", "ipv6")

# Actions treated as a deny for the default action filter.
DENY_ACTIONS = ("drop", "reject")

_PREFIX = re.compile(r"\[(?P<prefix>(?:ipv4|ipv6)-[A-Z]{3}-[^\]\s]+-[A-Z])\]")
_FIELD = re.compile(r"(?P<key>[A-Z]+)=(?P<value>\S*)")
_TCP_FLAGS = ("CWR", "ECE", "URG", "ACK", "PSH", "RST", "SYN", "FIN")


def log_prefix(family, hook, name, rule, action):
    """The prefix VyOS writes for one element, without the brackets."""
    letter = (action or "accept")[:1].upper()
    if rule == "default":
        return f"{family}-{f'{hook}-{name}'[:DEFAULT_NAME_LIMIT]}-default-{letter}"
    return f"{family}-{hook}-{name}-{rule}-{letter}"


def element_key(family, kind, name, rule):
    """Stable string id of an element, used in URLs: ``ipv4:chain:wan_in:10``."""
    return f"{family}:{kind}:{name}:{rule}"


def _element(family, kind, name, rule, action, logged, description, disabled=False):
    hook = "NAM" if kind == "chain" else FILTER_HOOKS.get(name, name[:3].upper())
    prefix_name = name if kind == "chain" else "filter"
    return {
        "key": element_key(family, kind, name, rule),
        "family": family,
        "kind": kind,
        "name": name,
        "rule": rule,
        "action": action or "",
        "logged": bool(logged),
        "disabled": bool(disabled),
        "description": description or "",
        "prefix": log_prefix(family, hook, prefix_name, rule, action),
        "anchor": family + name,
    }


def _rule_sort_key(rule):
    return (0, int(rule)) if str(rule).isdigit() else (1, str(rule))


def config_elements(user_data):
    """
    Every chain/filter rule and default action of a config, in display order.

    Returns:
        list[dict]: one dict per element (see ``_element``). ``logged`` says
        whether the config asks VyOS to log it; only logged elements can have
        log lines.
    """
    elements = []
    for family in FAMILIES:
        section = (user_data or {}).get(family) or {}

        for name, data in (section.get("filters") or {}).items():
            if not isinstance(data, dict):
                continue
            elements.append(_element(
                family, "filter", name, "default", data.get("default-action"),
                data.get("log"), data.get("description"),
            ))
            rules = data.get("rules") or {}
            for rule in data.get("rule-order") or sorted(rules, key=_rule_sort_key):
                rule_data = rules.get(rule)
                if not isinstance(rule_data, dict):
                    continue
                elements.append(_element(
                    family, "filter", name, str(rule), rule_data.get("action"),
                    "log" in rule_data, rule_data.get("description"),
                    "rule_disable" in rule_data,
                ))

        for name, data in (section.get("chains") or {}).items():
            if not isinstance(data, dict):
                continue
            default = data.get("default")
            if isinstance(default, dict):
                elements.append(_element(
                    family, "chain", name, "default", default.get("default_action"),
                    default.get("default_logging"), default.get("description"),
                ))
            for rule in data.get("rule-order") or []:
                rule_data = data.get(rule)
                if not isinstance(rule_data, dict):
                    continue
                elements.append(_element(
                    family, "chain", name, str(rule), rule_data.get("action"),
                    "logging" in rule_data, rule_data.get("description"),
                    "rule_disable" in rule_data,
                ))
    return elements


def prefix_index(elements):
    """``{prefix: [element, ...]}`` for logged elements; >1 entry = ambiguous."""
    index = {}
    for element in elements:
        if element["logged"]:
            index.setdefault(element["prefix"], []).append(element)
    return index


def select_elements(elements, actions=None, element=None):
    """
    Logged elements to query: one element by key, else those whose configured
    action is in ``actions`` (all logged elements when ``actions`` is empty).
    """
    logged = [e for e in elements if e["logged"]]
    if element:
        return [e for e in logged if e["key"] == element]
    if actions:
        return [e for e in logged if e["action"] in actions]
    return logged


def normalize_address(value):
    """Compressed form of an address (VyOS logs IPv6 fully expanded)."""
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        return value or ""


def parse_message(message):
    """
    Parse one VyOS kernel firewall log line.

    Returns:
        dict or None: ``prefix``, ``in``, ``out``, ``src``, ``dst``, ``proto``,
        ``sport``, ``dport``, ``len``, ``flags`` (TCP flags, space separated),
        ``icmp`` ("type/code" for ICMP), or None when the line carries no
        firewall log prefix.
    """
    if not message:
        return None
    match = _PREFIX.search(message)
    if not match:
        return None
    rest = message[match.end():]
    # An ICMP error quotes the offending packet as "[SRC=... DST=...]"; only
    # the outer header counts, so stop there.
    quoted = rest.find("[")
    if quoted != -1:
        rest = rest[:quoted]
    # First occurrence wins: ICMP repeats ID=, UDP repeats LEN= (its own
    # header length), and the IP header comes first.
    fields = {}
    for m in _FIELD.finditer(rest):
        fields.setdefault(m.group("key"), m.group("value"))
    words = set(rest.split())
    proto = fields.get("PROTO", "")
    icmp = ""
    if proto.upper().startswith("ICMP") and "TYPE" in fields:
        icmp = f"{fields.get('TYPE', '')}/{fields.get('CODE', '')}"
    return {
        "prefix": match.group("prefix"),
        "in": fields.get("IN", ""),
        "out": fields.get("OUT", ""),
        "src": normalize_address(fields.get("SRC", "")),
        "dst": normalize_address(fields.get("DST", "")),
        "proto": proto,
        "sport": fields.get("SPT", ""),
        "dport": fields.get("DPT", ""),
        "len": fields.get("LEN", ""),
        "flags": " ".join(f for f in _TCP_FLAGS if f in words),
        "icmp": icmp,
    }


def _row_matches(row, src=None, dst=None, port=None):
    if src and row["src"] != normalize_address(src):
        return False
    if dst and row["dst"] != normalize_address(dst):
        return False
    if port and port not in (row["sport"], row["dport"]):
        return False
    return True


def build_view(elements, counts, messages, src=None, dst=None, port=None, top=10):
    """
    Assemble the Logs page model.

    Args:
        elements: the queried elements (``select_elements``).
        counts: ``{prefix: hits}`` from Graylog for the time window.
        messages: iterable of ``{"timestamp", "message"}`` (the capped sample).
        src, dst, port: optional exact-match filters on the sample.

    Returns:
        dict with ``summary`` (one row per prefix: elements, hits, ambiguous),
        ``total``, ``rows`` (parsed sample lines with their elements),
        ``unparsed`` (sample lines with no firewall prefix), ``unknown``
        (prefixes in the sample not in the queried elements, with sample
        counts), and ``top`` source / destination / destination-port counters
        from the sample.
    """
    index = prefix_index(elements)
    summary = []
    for prefix, owners in index.items():
        summary.append({
            "prefix": prefix,
            "elements": owners,
            "hits": int(counts.get(prefix, 0) or 0),
            "ambiguous": len(owners) > 1,
        })
    summary.sort(key=lambda s: (-s["hits"], s["prefix"]))

    rows, unknown, unparsed = [], Counter(), 0
    sources, destinations, ports = Counter(), Counter(), Counter()
    for item in messages:
        parsed = parse_message(item.get("message", ""))
        if parsed is None:
            unparsed += 1
            continue
        owners = index.get(parsed["prefix"])
        if owners is None:
            unknown[parsed["prefix"]] += 1
            continue
        if not _row_matches(parsed, src, dst, port):
            continue
        parsed["timestamp"] = item.get("timestamp", "")
        parsed["elements"] = owners
        rows.append(parsed)
        sources[parsed["src"]] += 1
        destinations[parsed["dst"]] += 1
        if parsed["dport"]:
            ports[f"{parsed['proto']}/{parsed['dport']}"] += 1

    return {
        "summary": summary,
        "total": sum(s["hits"] for s in summary),
        "rows": rows,
        "unparsed": unparsed,
        "unknown": unknown.most_common(),
        "top": {
            "sources": sources.most_common(top),
            "destinations": destinations.most_common(top),
            "ports": ports.most_common(top),
        },
    }
