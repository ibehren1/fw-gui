"""
    Merge pasted VyOS `set firewall ...` commands into an existing config.

    The commands are applied the way VyOS itself would apply them on top of
    the configuration FW-GUI would push: a single-value leaf is overwritten, a
    multi-value leaf (a group's addresses, a rule's states, a flowtable's
    interfaces) gains the value, and a partial line (`... rule 10 log`) edits
    that one setting.

    How: the config is rendered to its set commands (generate_config), the
    pasted commands are added, the result is turned back into a VyOS JSON
    tree and read by the config importer (config_import._Builder). Only the
    elements the pasted lines touch -- a group, a chain, a base filter, a
    flowtable -- are taken from that rebuild; every other element of the
    config is kept exactly as it was. Firewall paths FW-GUI does not model go
    to extra items, as in the JSON import.

    Only `set firewall ...` lines are applied. Anything else (other `set`
    trees, `delete`, comments) is listed as skipped.

    Pure functions only: no database, session or network access.
"""

import copy
import shlex

from package.config_import import _Builder, _command_set, set_line
from package.generate_config import render_config
from package.release_features import enabled_features

MAX_SET_LINES = 20000

# Keys whose last token is a value even when it is not quoted (hand-typed
# lines). VyOS's own `show configuration commands` quotes every value, and so
# does FW-GUI except for a few keys (generate_config writes
# `flowtable X offload software` unquoted); an unquoted last token is
# otherwise a valueless node (`log`, `disable`, `last-used`).
_VALUED_KEYS = {
    "action", "address", "address-group", "default-action", "description",
    "domain-group", "interface", "interface-group", "jump-target", "mac-address",
    "mac-group", "name", "network", "network-group", "offload", "offload-target",
    "port", "port-group", "protocol", "state",
}
# Leaves that hold a list: VyOS adds a value instead of replacing it.
_GROUP_LIST_KEYS = {"address", "network", "port", "mac-address", "interface", "include"}
# A chain rule's interface match: `<direction>-interface name X` or `group X`.
_INTERFACE_MATCHES = {"inbound-interface": "inbound_interface",
                      "outbound-interface": "outbound_interface"}
_FAMILIES = ("ipv4", "ipv6")
_HOOKS = ("input", "forward", "output")


class SetMergeError(ValueError):
    """The pasted text holds no usable `set firewall` commands."""


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def parse_set_lines(text):
    """
    Reads `set firewall ...` commands from pasted text.

    Returns:
        tuple: (commands, skipped). ``commands`` is a list of
            ``(tokens, value)``: tokens start at ``firewall``; value is the
            leaf's value, or None for a valueless node. ``skipped`` is a list
            of ``(line, reason)`` for every other non-blank line.
    """
    commands, skipped = [], []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            continue
        try:
            tokens = shlex.split(line)
        except ValueError:
            skipped.append((line, "unbalanced quotes"))
            continue
        if not tokens or tokens[0] != "set":
            skipped.append((line, "not a set command" if tokens[0] != "delete" else "delete is not applied"))
            continue
        if len(tokens) < 3 or tokens[1] != "firewall":
            skipped.append((line, "not under set firewall"))
            continue
        path = tokens[1:]
        quoted = line.rstrip()[-1:] in ("'", '"')
        # A value needs a key in front of it and sits below the tag nodes
        # (set firewall ipv4 name X / set firewall group address-group G).
        valued = len(path) >= 5 and (
            path[-2] in _VALUED_KEYS
            or (path[-2] == "group" and path[-3] in _INTERFACE_MATCHES))
        if len(path) >= 3 and (quoted or valued):
            commands.append((tuple(path[:-1]), path[-1]))
        else:
            commands.append((tuple(path), None))
        if len(commands) > MAX_SET_LINES:
            raise SetMergeError(f"More than {MAX_SET_LINES} set commands; split the paste.")
    return commands, skipped


def _is_list_leaf(path):
    key = path[-1]
    if len(path) > 1 and path[1] == "group":
        return key in _GROUP_LIST_KEYS
    if len(path) > 1 and path[1] == "flowtable":
        return key == "interface"
    return key == "state"


def _is_chain_interface(path):
    """True for the name / group leaf of a chain rule's interface match."""
    return (len(path) == 8 and path[1] in _FAMILIES and path[2] == "name" and path[4] == "rule"
            and path[6] in _INTERFACE_MATCHES and path[7] in ("name", "group"))


def build_tree(commands):
    """
    Turns set commands into the VyOS JSON tree of the `firewall` node, as
    `show configuration json` would print it (applied in order, VyOS style).

    One difference: a chain rule's interface name replaces its interface
    group and the reverse, because VyOS refuses to commit both.
    """
    root = {}
    for path, value in commands:
        node = root
        for key in path[1:-1]:
            child = node.get(key)
            if not isinstance(child, dict):
                child = {}
                node[key] = child
            node = child
        key = path[-1]
        if len(path) == 1:
            continue
        if value is None:
            if not isinstance(node.get(key), dict):
                node[key] = {}
        elif _is_list_leaf(path):
            existing = node.get(key)
            values = existing if isinstance(existing, list) else ([existing] if isinstance(existing, str) else [])
            if value not in values:
                values.append(value)
            node[key] = values  # VyOS prints a multi-value leaf as a list, even of one
        else:
            if _is_chain_interface(path):
                node.pop("group" if key == "name" else "name", None)
            node[key] = value
    return root


def config_commands(user_data):
    """The set commands a push of ``user_data`` would send, parsed."""
    lines = [line for line in render_config(user_data) for line in line.split("\n")]
    commands, _ = parse_set_lines("\n".join(lines))
    return commands


# ---------------------------------------------------------------------------
# Merge
# ---------------------------------------------------------------------------


def element_of(path):
    """
    The config element a set path belongs to:
    ("group", vyos_type, name) | ("chain", family, name) |
    ("filter", family, hook) | ("flowtable", name) | ("extra",).
    """
    if len(path) >= 4 and path[1] == "group":
        return ("group", path[2], path[3])
    if len(path) >= 4 and path[1] in _FAMILIES and path[2] == "name":
        return ("chain", path[1], path[3])
    if len(path) >= 4 and path[1] in _FAMILIES and path[2] in _HOOKS and path[3] == "filter":
        return ("filter", path[1], path[2])
    if len(path) >= 3 and path[1] == "flowtable":
        return ("flowtable", path[2])
    return ("extra",)


def _group_slot(vyos_type):
    """(family, stored type) of a VyOS group type, as the importer stores it."""
    if vyos_type.startswith("ipv6-"):
        return "ipv6", vyos_type[len("ipv6-"):]
    return "ipv4", vyos_type


def _get(doc, element):
    kind = element[0]
    if kind == "group":
        family, _ = _group_slot(element[1])
        return ((doc.get(family) or {}).get("groups") or {}).get(element[2])
    if kind == "chain":
        return ((doc.get(element[1]) or {}).get("chains") or {}).get(element[2])
    if kind == "filter":
        return ((doc.get(element[1]) or {}).get("filters") or {}).get(element[2])
    if kind == "flowtable":
        return next((f for f in doc.get("flowtables") or [] if f.get("name") == element[1]), None)
    return None


def _put(doc, element, value):
    kind = element[0]
    if kind == "flowtable":
        tables = doc.setdefault("flowtables", [])
        for i, table in enumerate(tables):
            if table.get("name") == element[1]:
                tables[i] = value
                return
        tables.append(value)
        return
    if kind == "group":
        family, _ = _group_slot(element[1])
        doc.setdefault(family, {}).setdefault("groups", {})[element[2]] = value
    elif kind == "chain":
        doc.setdefault(element[1], {}).setdefault("chains", {})[element[2]] = value
    elif kind == "filter":
        doc.setdefault(element[1], {}).setdefault("filters", {})[element[2]] = value


# FW-GUI rule fields a push may not render (last-used only while the
# config's VyOS release enables it), so the rebuild cannot see them.
_KEEP_RULE_FLAGS = ("last_used",)


def _keep_unrendered(old, new, kind):
    if not isinstance(old, dict) or not isinstance(new, dict):
        return
    if kind == "chain":
        rules_old, rules_new = old, new
    elif kind == "filter":
        rules_old, rules_new = old.get("rules") or {}, new.get("rules") or {}
    else:
        return
    for n in new.get("rule-order") or []:
        before, after = rules_old.get(n), rules_new.get(n)
        if isinstance(before, dict) and isinstance(after, dict):
            for flag in _KEEP_RULE_FLAGS:
                if flag in before and flag not in after:
                    after[flag] = before[flag]


def _part_of(element, path):
    """Within a chain / filter: the rule number a path sets, or "head"."""
    if element[0] == "chain" and len(path) >= 6 and path[4] == "rule":
        return path[5]
    if element[0] == "filter" and len(path) >= 6 and path[4] == "rule":
        return path[5]
    return "head"


def _rule_key(n):
    return (0, int(n)) if str(n).isdigit() else (1, str(n))


def _splice(kind, old, new, parts):
    """
    The old chain / filter with only the touched rules (and, for "head",
    its own settings) taken from the rebuild, so untouched rules stay
    exactly as stored.
    """
    result = copy.deepcopy(old)
    if kind == "chain":
        rules_old, rules_new = result, new
        head_keys = [k for k in new if k != "rule-order" and k not in (new.get("rule-order") or [])]
    else:
        rules_old = result.setdefault("rules", {})
        rules_new = new.get("rules") or {}
        head_keys = [k for k in new if k not in ("rules", "rule-order")]
    if "head" in parts:
        for key in head_keys:
            result[key] = copy.deepcopy(new[key])
    order = list(result.get("rule-order") or [])
    for n in sorted((p for p in parts if p != "head"), key=_rule_key):
        if n in rules_new:
            rules_old[n] = copy.deepcopy(rules_new[n])
            if n not in order:
                order.append(n)
    result["rule-order"] = sorted(order, key=_rule_key)
    return result


def _element_commands(element, value):
    """The set commands one element renders to, on its own."""
    doc = {}
    _put(doc, element, value)
    return _command_set(render_config(doc))


def _label(element):
    kind = element[0]
    if kind == "group":
        return f"{element[1]} {element[2]}"
    if kind == "chain":
        return f"{element[1]} chain {element[2]}"
    if kind == "filter":
        return f"{element[1]} {element[2]} filter"
    return f"flowtable {element[1]}"


def _move_interface_lines(merged, parts):
    """
    Drops extra-items lines that set the interface of a touched chain rule
    which now holds that match itself. Before 4.4.33 such lines could only be
    kept as extra items; left there, they would outlive a later edit of the
    rule.

    Returns:
        list: The lines dropped (``merged`` is changed in place).
    """
    moved, kept = [], []
    for item in merged.get("extra-items") or []:
        if not isinstance(item, str):
            kept.append(item)
            continue
        lines = []
        for line in item.split("\n"):
            commands, _ = parse_set_lines(line)
            path = commands[0][0] if commands else ()
            if _is_chain_interface(path):
                element = element_of(path)
                rule = (_get(merged, element) or {}).get(path[5]) or {}
                if path[5] in parts.get(element, ()) and rule.get(_INTERFACE_MATCHES[path[6]]):
                    moved.append(line.strip())
                    continue
            lines.append(line)
        if len(lines) == item.count("\n") + 1:
            kept.append(item)
        elif any(line.strip() for line in lines):
            kept.append("\n".join(lines))
    if moved:
        if kept:
            merged["extra-items"] = kept
        else:
            del merged["extra-items"]
    return moved


def merge_set_commands(user_data, text):
    """
    Applies pasted `set firewall` commands to a copy of ``user_data``.

    Returns:
        tuple: (merged document, report). The report has ``added`` /
            ``changed`` (element labels), ``unchanged`` (touched but
            identical), ``extra_added`` (lines kept as extra items),
            ``extra_moved`` (extra items lines now held by their rule),
            ``skipped`` ((line, reason)), ``warnings``, ``interfaces_added``,
            ``lines_added`` / ``lines_removed`` (set commands a push gains or
            loses), and ``applied`` (number of commands read).

    Raises:
        SetMergeError: No `set firewall` command in the text.
    """
    pasted, skipped = parse_set_lines(text)
    if not pasted:
        raise SetMergeError("No set firewall commands found in the input.")

    existing = config_commands(user_data)
    builder = _Builder(build_tree(existing + pasted))
    rebuilt = builder.build(None)

    merged = copy.deepcopy(user_data)
    touched, parts = [], {}
    for path, _ in pasted:
        element = element_of(path)
        if element[0] == "extra":
            continue
        if element not in touched:
            touched.append(element)
        parts.setdefault(element, set()).add(_part_of(element, path))

    report = {"added": [], "changed": [], "unchanged": [], "extra_added": [],
              "skipped": [f"{line}  ({reason})" for line, reason in skipped],
              "warnings": list(builder.warnings), "interfaces_added": [],
              "applied": len(pasted)}

    for element in touched:
        new = _get(rebuilt, element)
        old = _get(user_data, element)
        if new is None:
            # The importer could not model it (it went to extra items).
            continue
        new = copy.deepcopy(new)
        _keep_unrendered(old, new, element[0])
        if old is not None and element[0] in ("chain", "filter"):
            new = _splice(element[0], old, new, parts[element])
        if old is None:
            report["added"].append(_label(element))
            # The whole element is new, rules only extra items held included.
            parts[element].update(new.get("rule-order") or [])
        elif old == new or _element_commands(element, old) == _element_commands(element, new):
            # Same commands (a legacy document may only spell a default
            # differently): keep the stored element as it is.
            report["unchanged"].append(_label(element))
            continue
        else:
            report["changed"].append(_label(element))
        _put(merged, element, new)

    # Extra items: pasted lines the importer could not model, not already kept.
    pasted_lines = {tuple(path) + ((value,) if value is not None else ()) for path, value in pasted}
    have = _command_set(user_data.get("extra-items") or [])
    extra = list(user_data.get("extra-items") or [])
    for line in rebuilt.get("extra-items") or []:
        cmd = next(iter(_command_set([line])), None)
        if cmd is not None and cmd in pasted_lines and cmd not in have:
            extra.append(line)
            have.add(cmd)
            report["extra_added"].append(line)
    if extra:
        merged["extra-items"] = extra
    report["extra_moved"] = _move_interface_lines(merged, parts)

    # Interfaces the pasted rules / flowtables name that the config lacks.
    known = {i.get("name") for i in merged.get("interfaces") or [] if isinstance(i, dict)}
    pasted_tokens = {token for path, value in pasted for token in path + ((value,) if value else ())}
    for iface in rebuilt.get("interfaces") or []:
        name = iface.get("name")
        if name and name not in known and name in pasted_tokens:
            merged.setdefault("interfaces", []).append({"name": name, "description": ""})
            known.add(name)
            report["interfaces_added"].append(name)

    if any(path[-1] == "last-used" for path, _ in pasted) and "last_used" not in enabled_features(merged):
        report["warnings"].append(
            "The pasted commands use last-used, which this configuration does not emit: "
            "turn it on for a rolling release on the VyOS release page."
        )

    before = _command_set(render_config(user_data))
    after = _command_set(render_config(merged))
    report["lines_added"] = sorted("set " + shlex.join(c) for c in after - before)
    report["lines_removed"] = sorted("set " + shlex.join(c) for c in before - after)
    return merged, report


__all__ = ["SetMergeError", "build_tree", "config_commands", "element_of",
           "merge_set_commands", "parse_set_lines", "set_line"]
