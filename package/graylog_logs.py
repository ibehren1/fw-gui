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

from package.graylog_client import FIREWALL_LINE_QUERY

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


def group_key(family, kind, name):
    """Id of a whole chain/filter, e.g. ``ipv4:chain:wan_in``."""
    return f"{family}:{kind}:{name}"


def element_matches(element, key):
    """``key`` names this element, or the chain/filter it belongs to."""
    return element["key"] == key or element["key"].startswith(key + ":")


def element_groups(elements):
    """``[(group key, label), ...]`` of chains/filters with a logged element."""
    seen = {}
    for e in elements:
        if e["logged"]:
            key = group_key(e["family"], e["kind"], e["name"])
            seen.setdefault(key, f"{e['family']} {e['name']}{' filter' if e['kind'] == 'filter' else ''}")
    return list(seen.items())


def select_elements(elements, actions=None, element=None):
    """
    Logged elements to query: one element (or every element of one
    chain/filter) by key, else those whose configured action is in
    ``actions`` (all logged elements when ``actions`` is empty).
    """
    logged = [e for e in elements if e["logged"]]
    if element:
        return [e for e in logged if element_matches(e, element)]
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


# Time windows offered on the Logs page: key -> (label, seconds).
RANGES = {
    "15m": ("15 minutes", 900),
    "1h": ("1 hour", 3600),
    "4h": ("4 hours", 14400),
    "24h": ("24 hours", 86400),
    "7d": ("7 days", 604800),
}
DEFAULT_RANGE = "1h"
# Action filter key -> configured actions (None = every logged element).
ACTION_FILTERS = {"deny": DENY_ACTIONS, "accept": ("accept",), "all": None}
DEFAULT_ACTIONS = "deny"
MESSAGE_CAP = 1000
UNKNOWN_CAP = 200
_PORT = re.compile(r"^\d{1,5}$")


def _phrase(value):
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _logged_address(value):
    """An address as VyOS writes it in a log line (IPv6 fully expanded)."""
    address = ipaddress.ip_address(value)
    return address.exploded if address.version == 6 else str(address)


def parse_params(args, elements):
    """
    Validate the Logs page query string.

    Returns:
        tuple: (params, errors). ``params`` has ``range``, ``actions``,
        ``element``, ``src``, ``dst``, ``port`` (invalid values replaced by
        defaults / blanks); ``errors`` lists what was dropped.
    """
    errors = []
    range_key = args.get("range") or DEFAULT_RANGE
    if range_key not in RANGES:
        errors.append("Unknown time range; showing the last hour.")
        range_key = DEFAULT_RANGE
    actions = args.get("actions") or DEFAULT_ACTIONS
    if actions not in ACTION_FILTERS:
        actions = DEFAULT_ACTIONS
    element = args.get("element") or ""
    if element and not any(element_matches(e, element) for e in elements):
        errors.append("That rule is not in this configuration.")
        element = ""
    params = {"range": range_key, "actions": actions, "element": element,
              "src": "", "dst": "", "port": ""}
    for key in ("src", "dst"):
        value = (args.get(key) or "").strip()
        if value:
            try:
                params[key] = ipaddress.ip_address(value).compressed
            except ValueError:
                errors.append(f"{key.upper()} must be a single IP address.")
    port = (args.get("port") or "").strip()
    if port:
        if _PORT.match(port) and int(port) <= 65535:
            params["port"] = str(int(port))
        else:
            errors.append("Port must be a number from 0 to 65535.")
    return params, errors


def _filter_query(params):
    clauses = []
    if params["src"]:
        clauses.append("message:" + _phrase("SRC=" + _logged_address(params["src"])))
    if params["dst"]:
        clauses.append("message:" + _phrase("DST=" + _logged_address(params["dst"])))
    if params["port"]:
        clauses.append(
            "(message:" + _phrase("SPT=" + params["port"])
            + " OR message:" + _phrase("DPT=" + params["port"]) + ")"
        )
    return clauses


def run_query(client, user_data, source, params, cap=MESSAGE_CAP):
    """
    Query Graylog for the Logs page and build its model.

    ``client`` is a ``GraylogClient`` (any object with ``counts`` and
    ``messages``); all errors it raises propagate.

    Returns:
        dict: ``build_view`` output plus ``params``, ``range_label``,
        ``sample_total`` (messages matching in the window), ``capped``,
        ``selected`` (elements queried) and ``logged_total`` / ``elements``.
    """
    elements = config_elements(user_data)
    selected = select_elements(
        elements, ACTION_FILTERS[params["actions"]], params["element"] or None
    )
    seconds = RANGES[params["range"]][1]
    base = " AND ".join(["source:" + _phrase(source)] + _filter_query(params))
    prefixes = sorted({e["prefix"] for e in selected})

    counts, rows, total = {}, [], 0
    if prefixes:
        counts = client.counts(base, {p: "message:" + _phrase(p) for p in prefixes}, seconds)
        anyof = " OR ".join("message:" + _phrase(p) for p in prefixes)
        rows, total = client.messages(f"{base} AND ({anyof})", seconds, cap)

    view = build_view(selected, counts, rows, params["src"], params["dst"], params["port"])

    # Firewall lines from this device whose prefix no logged element of the
    # config produces: logging switched off in FW-GUI, rules deleted, state
    # policies, or configuration made outside FW-GUI. Sampled, so counts are
    # a lower bound; skipped when looking at one element.
    unknown = []
    if not params["element"]:
        known = sorted(prefix_index(elements))
        query = f"{base} AND ({FIREWALL_LINE_QUERY})"
        if known:
            query += " AND NOT (" + " OR ".join("message:" + _phrase(p) for p in known) + ")"
        extra, _ = client.messages(query, seconds, UNKNOWN_CAP)
        seen = Counter()
        for item in extra:
            parsed = parse_message(item.get("message", ""))
            if parsed:
                seen[parsed["prefix"]] += 1
        unknown = seen.most_common()
    view["unknown"] = unknown

    view.update(
        params=params,
        range_label=RANGES[params["range"]][0],
        sample_total=total,
        capped=total > len(rows),
        selected=selected,
        elements=elements,
        groups=element_groups(elements),
        logged_total=sum(1 for e in elements if e["logged"]),
    )
    return view


# ----------------------------------------------------------------------------
# Visualize overlay
# ----------------------------------------------------------------------------
ROUTER = "router"  # the zone matrix's name for the firewall itself
ZONE_MAX_INTERFACES = 16  # more makes too many count queries for one page load
_CLASS_ACTIONS = {"deny": DENY_ACTIONS, "accept": ("accept",)}


def _anyof(prefixes):
    return "(" + " OR ".join("message:" + _phrase(p) for p in sorted(prefixes)) + ")"


def _iface_phrase(src, dst):
    """Lucene clause matching log lines that came in on src and left on dst."""
    if src == ROUTER:
        return "message:" + _phrase(f"IN= OUT={dst}")
    if dst == ROUTER:
        # Locally delivered: OUT= is empty, then MAC= (or SRC= on interfaces
        # without a link layer header, e.g. WireGuard).
        return ("(message:" + _phrase(f"IN={src} OUT= MAC") + " OR message:"
                + _phrase(f"IN={src} OUT= SRC") + ")")
    return "message:" + _phrase(f"IN={src} OUT={dst}")


def _jump_bindings(user_data, family):
    """``[(chain, interface, direction), ...]`` from the family's filter jump rules."""
    out = []
    for data in (((user_data or {}).get(family) or {}).get("filters") or {}).values():
        if not isinstance(data, dict):
            continue
        for rule in (data.get("rules") or {}).values():
            if (isinstance(rule, dict) and rule.get("action") == "jump" and rule.get("interface")
                    and rule.get("fw_chain") and "rule_disable" not in rule):
                out.append((rule["fw_chain"], rule["interface"], rule.get("direction") or "inbound"))
    return sorted(set(out))


def _interface_names(user_data):
    names = []
    for item in (user_data or {}).get("interfaces") or []:
        if isinstance(item, dict) and item.get("name") and item["name"] not in names:
            names.append(item["name"])
    return names


def visualize_hits(client, user_data, source, range_key):
    """
    Graylog hit counts for the Visualize overlay, for every logged element.

    Exact counts over the window (no sampling), all from the raw message
    text:

    - ``rules``: ``{"chain:<name>:<rule>" | "filter:<hook>:<rule>": hits}``
      per logged element (``rule`` is a number or ``default``); unlogged
      elements are absent. ``shared`` lists keys whose prefix another
      default shares (their hits are the combined count).
    - ``sankey``: ``{chain: {interface: hits}}``, the chain's logged hits
      that came in on (inbound jump) or left on (outbound jump) each
      interface a filter rule jumps to it from.
    - ``zones``: ``{"<from>>><to>": {"deny": hits, "accept": hits}}`` for
      every pair of interfaces plus ``router``, from each line's IN= / OUT=.
      ``None`` (with ``zones_note``) when the config has more than
      ``ZONE_MAX_INTERFACES`` interfaces.

    Returns:
        dict: ``range``, ``label``, ``source``, ``families`` (per family the
        three maps above), ``total``.
    """
    seconds = RANGES[range_key][1]
    base = "source:" + _phrase(source)
    elements = config_elements(user_data)
    index = prefix_index(elements)

    queries, owners = {}, {}
    for prefix in index:
        queries["p|" + prefix] = "message:" + _phrase(prefix)

    families = {}
    interfaces = _interface_names(user_data)
    zones_on = len(interfaces) <= ZONE_MAX_INTERFACES
    zone_names = interfaces + [ROUTER]
    for family in FAMILIES:
        logged = [e for e in elements if e["logged"] and e["family"] == family]
        fam = {"rules": {}, "shared": [], "sankey": {}, "zones": {} if zones_on else None}
        families[family] = fam
        for e in logged:
            owners.setdefault(e["prefix"], []).append((family, f"{e['kind']}:{e['name']}:{e['rule']}"))

        by_chain = {}
        for e in logged:
            if e["kind"] == "chain":
                by_chain.setdefault(e["name"], set()).add(e["prefix"])
        for chain, iface, direction in _jump_bindings(user_data, family):
            if chain not in by_chain:
                continue
            side = "OUT" if direction == "outbound" else "IN"
            queries[f"s|{family}|{chain}|{iface}"] = (
                _anyof(by_chain[chain]) + " AND message:" + _phrase(f"{side}={iface}")
            )

        if zones_on:
            for cls, actions in _CLASS_ACTIONS.items():
                prefixes = {e["prefix"] for e in logged if e["action"] in actions}
                if not prefixes:
                    continue
                anyof = _anyof(prefixes)
                for src in zone_names:
                    for dst in zone_names:
                        if src != dst:
                            queries[f"z|{family}|{cls}|{src}>{dst}"] = anyof + " AND " + _iface_phrase(src, dst)

    counts = client.counts(base, queries, seconds) if queries else {}

    total = 0
    for prefix, pairs in owners.items():
        hits = int(counts.get("p|" + prefix, 0) or 0)
        total += hits
        for family, key in pairs:
            families[family]["rules"][key] = hits
            if len(pairs) > 1:
                families[family]["shared"].append(key)
    for key, hits in counts.items():
        parts = key.split("|")
        if parts[0] == "s":
            _, family, chain, iface = parts
            families[family]["sankey"].setdefault(chain, {})[iface] = int(hits or 0)
        elif parts[0] == "z":
            _, family, cls, cell = parts
            families[family]["zones"].setdefault(cell, {"deny": 0, "accept": 0})[cls] = int(hits or 0)
    for fam in families.values():
        fam["shared"].sort()

    return {
        "range": range_key,
        "label": RANGES[range_key][0],
        "source": source,
        "families": families,
        "total": total,
        "zones_note": None if zones_on else (
            f"More than {ZONE_MAX_INTERFACES} interfaces: zone matrix hits are not fetched."
        ),
    }
