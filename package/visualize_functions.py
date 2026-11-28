"""
Visualize page: the selected config as a picture.

build_model() turns a config document into a plain, JSON-ready model that
static/visualize.js draws four ways (packet flow, reference map, zone matrix,
rule sankey). Everything that needs judgment is worked out here, in Python
and under test, so the browser only lays things out:

- which chains nothing jumps to and which groups no rule uses (orphans),
  allowing for names that extra config items mention and for groups shared
  between IPv4 and IPv6;
- the zone matrix: for every from/to pair of interfaces (and the router
  itself), what the filter and chain rules let through.

The model is read-only and never written back.
"""

import logging
import re

from package.data_file_functions import read_user_data_file

FAMILIES = ("ipv4", "ipv6")

# Drawing order of the filter hooks: traffic through the router, then to it,
# then from it. Any other hook name an imported config carries goes last.
HOOK_ORDER = ("forward", "input", "output")

# Groups stored per IP version; every other type lives under ipv4 and is
# shared by IPv6 rules (see the group_key macro in templates/_macros.html).
PER_FAMILY_GROUP_TYPES = ("address-group", "network-group")

# Rule *_address_type / *_port_type values that point at a group, and the
# group type each points at.
RULE_GROUP_TYPES = {
    "address_group": "address-group",
    "network_group": "network-group",
    "domain_group": "domain-group",
    "mac_group": "mac-group",
    "port_group": "port-group",
}

# Group types a chain or filter rule can reference. Others (interface-group)
# can still be used from extra config, so they are never called unused.
REFERENCEABLE_GROUP_TYPES = set(RULE_GROUP_TYPES.values())

ROUTER = "router"

PAST = {"accept": "accepted", "drop": "dropped", "reject": "rejected"}


# ----------------------------------------------------------------------------
# Small readers
# ----------------------------------------------------------------------------
def _rule_ids(container, rules):
    """Rule ids in rule-order, falling back to numeric order; only ids present."""
    order = container.get("rule-order")
    if not isinstance(order, list):
        order = sorted((k for k in rules if str(k).isdigit()), key=int)
    return [str(r) for r in order if str(r) in rules and isinstance(rules[str(r)], dict)]


def _group_store(user_data, family, group_type, name):
    """
    Which family's groups a rule reference resolves to.

    Address and network groups are per family; every other type is shared
    and lives under ipv4. Older documents may still hold a shared type under
    ipv6 only, so fall back to the rule's own family when ipv4 lacks it.
    """
    if group_type in PER_FAMILY_GROUP_TYPES:
        return family
    g = ((user_data.get("ipv4") or {}).get("groups") or {}).get(name)
    if isinstance(g, dict) and g.get("group_type") == group_type:
        return "ipv4"
    return family


def _endpoint(rule, side):
    """Address side of a chain rule: None, an address, or a group reference."""
    kind = rule.get(f"{side}_address_type")
    value = rule.get(f"{side}_address")
    if not kind or not value:
        return None
    if kind in RULE_GROUP_TYPES:
        return {"kind": "group", "value": value, "group_type": RULE_GROUP_TYPES[kind]}
    return {"kind": "address", "value": value}


def _port(rule, side):
    kind = rule.get(f"{side}_port_type")
    value = rule.get(f"{side}_port")
    if not kind or not value:
        return None
    if kind == "port_group":
        return {"kind": "group", "value": value, "group_type": "port-group"}
    return {"kind": "port", "value": value}


def _states(rule):
    return [s for s in ("est", "rel", "new", "inv") if rule.get(f"state_{s}")]


def _chain_rule(n, rule):
    return {
        "n": n,
        "action": rule.get("action", ""),
        "description": rule.get("description", ""),
        "disabled": bool(rule.get("rule_disable")),
        "log": bool(rule.get("logging")),
        "protocol": rule.get("protocol") or "",
        "states": _states(rule),
        "src": _endpoint(rule, "source"),
        "dst": _endpoint(rule, "dest"),
        "sport": _port(rule, "source"),
        "dport": _port(rule, "dest"),
    }


def _filter_rule(n, rule):
    action = rule.get("action", "")
    return {
        "n": n,
        "action": action,
        "target": rule.get("fw_chain", ""),
        "interface": rule.get("interface", "") if action == "jump" else "",
        "direction": rule.get("direction", "") if action == "jump" else "",
        "description": rule.get("description", ""),
        "disabled": bool(rule.get("rule_disable")),
        "log": bool(rule.get("log")),
    }


def _group_refs(rule):
    """The group references (endpoint dicts) a modelled chain rule holds."""
    return [x for x in (rule["src"], rule["dst"], rule["sport"], rule["dport"])
            if x and x["kind"] == "group"]


def _extra_text(user_data):
    items = user_data.get("extra-items") or []
    return "\n".join(i for i in items if isinstance(i, str))


def _mentioned(name, text):
    return bool(text) and re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", text) is not None


def rule_label(rule):
    """Short human label for a chain rule: its description, else what it matches."""
    if rule["description"]:
        return rule["description"]
    parts = []
    if rule["protocol"] and rule["protocol"] != "all":
        parts.append(rule["protocol"])
    if rule["dport"]:
        parts.append(("@" if rule["dport"]["kind"] == "group" else "port ") + rule["dport"]["value"])
    if rule["src"]:
        parts.append("from " + ("@" if rule["src"]["kind"] == "group" else "") + rule["src"]["value"])
    if rule["dst"]:
        parts.append("to " + ("@" if rule["dst"]["kind"] == "group" else "") + rule["dst"]["value"])
    return " ".join(parts) or f"rule {rule['n']}"


# ----------------------------------------------------------------------------
# Zone matrix
# ----------------------------------------------------------------------------
def _filter_rule_matches(rule, hook, src, dst):
    """Does a filter jump rule catch traffic from src to dst on this hook?"""
    if rule["disabled"] or rule["action"] != "jump":
        return False
    iface = rule["interface"]
    if not iface:
        return True
    if rule["direction"] == "outbound":
        return hook in ("forward", "output") and iface == dst
    # inbound (the default): the input/forward hooks see the arriving interface
    return hook in ("forward", "input") and iface == src


def _chain_verdict(chain, why):
    """
    Walks a chain's rules for traffic that has reached it.

    Addresses are not known per interface, so a rule limited by address,
    group, protocol or port is treated as applying to some traffic only:
    accepts become listed services, drops and rejects become exceptions.
    The first rule with no limits decides everything left, else the default.
    """
    services, exceptions, replies = [], [], False
    for r in chain["rules"]:
        if r["disabled"]:
            continue
        action = r["action"]
        if action not in ("accept", "drop", "reject"):
            continue  # continue (or anything unknown) passes to the next rule
        label = rule_label(r)
        if r["states"] and "new" not in r["states"]:
            if action == "accept" and ({"est", "rel"} & set(r["states"])):
                replies = True
                why.append(f"Rule {r['n']}: replies to existing connections accepted.")
            continue
        narrow = (r["protocol"] not in ("", "all")) or r["src"] or r["dst"] or r["sport"] or r["dport"]
        if narrow:
            if action == "accept":
                services.append(label)
                why.append(f"Rule {r['n']}: {label} accepted.")
            else:
                exceptions.append(label)
                why.append(f"Rule {r['n']}: {label} {PAST[action]}.")
            continue
        why.append(f"Rule {r['n']} ({label}): everything else {PAST[action]}.")
        return _settle(action, services, exceptions, replies)
    default = chain["default"]
    why.append(f"Chain default: {default}.")
    return _settle(default, services, exceptions, replies)


def _settle(action, services, exceptions, replies):
    if action == "accept":
        verdict = "open"
    elif services:
        verdict = "limited"
    elif replies:
        verdict = "replies"
    else:
        verdict = "blocked"
    return {"verdict": verdict, "services": services, "exceptions": exceptions}


def _cell(fam, src, dst):
    hook = "input" if dst == ROUTER else "output" if src == ROUTER else "forward"
    filt = next((f for f in fam["filters"] if f["hook"] == hook), None)
    if filt is None:
        return {"verdict": "open", "services": [], "exceptions": [], "chain": None, "via": None,
                "why": [f"No {hook} filter, so nothing filters this traffic."]}
    for rule in filt["rules"]:
        if not _filter_rule_matches(rule, hook, src, dst):
            continue
        chain = next((c for c in fam["chains"] if c["name"] == rule["target"]), None)
        why = [f"{hook} rule {rule['n']} jumps to {rule['target']}."]
        if chain is None:
            why.append(f"Chain {rule['target']} is not in this config.")
            return {"verdict": "unknown", "services": [], "exceptions": [], "chain": rule["target"],
                    "via": f"{hook} {rule['n']}", "why": why}
        out = _chain_verdict(chain, why)
        out.update(chain=chain["name"], via=f"{hook} {rule['n']}", why=why)
        return out
    out = _settle(filt["default"], [], [], False)
    out.update(chain=None, via=None,
               why=[f"No {hook} rule matches, so the {hook} default ({filt['default']}) applies."])
    return out


def zone_matrix(fam, interfaces, flowtables):
    """Every from/to pair of interfaces, plus the router, with its verdict."""
    names = [i["name"] for i in interfaces]
    offloaded = set()
    offload_targets = {r["target"] for f in fam["filters"] if f["hook"] == "forward"
                       for r in f["rules"] if r["action"] == "offload" and not r["disabled"]}
    for ft in flowtables:
        if ft["name"] in offload_targets:
            offloaded.add((ft["name"], frozenset(ft["interfaces"])))
    cells = {}
    for src in names + [ROUTER]:
        for dst in names + [ROUTER]:
            if src == dst:
                continue
            cell = _cell(fam, src, dst)
            cell["fast_path"] = next((n for n, s in sorted(offloaded, key=lambda x: x[0])
                                      if src in s and dst in s), None)
            cells[f"{src}>{dst}"] = cell
    return {"sources": names + [ROUTER], "dests": names + [ROUTER], "cells": cells}


# ----------------------------------------------------------------------------
# Model
# ----------------------------------------------------------------------------
def _family_rules(user_data, family):
    """Filters and chains of one family, modelled, in drawing order."""
    root = user_data.get(family) or {}
    filters = []
    raw_filters = root.get("filters") or {}
    hooks = [h for h in HOOK_ORDER if h in raw_filters] + sorted(h for h in raw_filters if h not in HOOK_ORDER)
    for hook in hooks:
        f = raw_filters[hook] or {}
        rules = f.get("rules") or {}
        filters.append({
            "hook": hook,
            "description": f.get("description", ""),
            "default": f.get("default-action", "accept"),
            "log": bool(f.get("log")),
            "rules": [_filter_rule(n, rules[n]) for n in _rule_ids(f, rules)],
        })
    chains = []
    for name, c in (root.get("chains") or {}).items():
        if not isinstance(c, dict):
            continue
        default = c.get("default") or {}
        chains.append({
            "name": name,
            "description": default.get("description", ""),
            "default": default.get("default_action", "drop"),
            "rules": [_chain_rule(n, c[n]) for n in _rule_ids(c, c)],
        })
    return filters, chains


def _interfaces(user_data, families):
    """Typed interfaces from the document, plus any name only rules mention."""
    out, seen = [], set()
    for i in user_data.get("interfaces") or []:
        if not isinstance(i, dict) or not i.get("name") or i["name"] in seen:
            continue
        seen.add(i["name"])
        out.append({
            "name": i["name"],
            "description": i.get("description", ""),
            "type": i.get("type", ""),
            "type_label": i.get("type_label", ""),
            "type_color": i.get("type_color", ""),
            "known": True,
        })
    mentioned = []
    for fam in families.values():
        for f in fam["filters"]:
            mentioned += [r["interface"] for r in f["rules"] if r["interface"]]
    for ft in user_data.get("flowtables") or []:
        mentioned += list(ft.get("interfaces") or [])
    for name in mentioned:
        if name not in seen:
            seen.add(name)
            out.append({"name": name, "description": "", "type": "", "type_label": "",
                        "type_color": "", "known": False})
    return out


def build_model(user_data):
    """
    Builds the Visualize page model from a config document.

    Args:
        user_data: Firewall configuration document (may be empty)

    Returns:
        dict: {"interfaces": [...], "flowtables": [...],
               "families": {"ipv4": {...}, "ipv6": {...}}} -- each family
               has filters, chains, groups, zones and empty.
    """
    user_data = user_data or {}
    extra = _extra_text(user_data)
    families = {}
    for family in FAMILIES:
        filters, chains = _family_rules(user_data, family)
        families[family] = {"filters": filters, "chains": chains}

    # Group usage across both families: shared groups count either way.
    usage = {}
    for family, fam in families.items():
        for c in fam["chains"]:
            for r in c["rules"]:
                for ref in _group_refs(r):
                    ref["store"] = _group_store(user_data, family, ref["group_type"], ref["value"])
                    key = (ref["store"], ref["group_type"], ref["value"])
                    usage.setdefault(key, []).append({"family": family, "chain": c["name"], "n": r["n"]})

    flowtables = []
    for ft in user_data.get("flowtables") or []:
        if not isinstance(ft, dict) or not ft.get("name"):
            continue
        offloaded_by = [f"{family} {f['hook']} {r['n']}" for family, fam in families.items()
                        for f in fam["filters"] for r in f["rules"]
                        if r["action"] == "offload" and r["target"] == ft["name"]]
        flowtables.append({"name": ft["name"], "description": ft.get("description", ""),
                           "interfaces": list(ft.get("interfaces") or []), "offloaded_by": offloaded_by})

    for family, fam in families.items():
        jumped = {}
        for f in fam["filters"]:
            for r in f["rules"]:
                if r["action"] == "jump":
                    jumped.setdefault(r["target"], []).append(f"{f['hook']} {r['n']}")
        for c in fam["chains"]:
            c["jumped_by"] = jumped.get(c["name"], [])
            c["extra_ref"] = _mentioned(c["name"], extra)
            c["orphan"] = not c["jumped_by"] and not c["extra_ref"]

        groups = []
        # The family's own groups, and for IPv6 the shared ones under ipv4.
        stores = [(family, False)] + ([("ipv4", True)] if family == "ipv6" else [])
        for store, shared_only in stores:
            for name, g in ((user_data.get(store) or {}).get("groups") or {}).items():
                if not isinstance(g, dict):
                    continue
                gtype = g.get("group_type", "")
                if shared_only and gtype in PER_FAMILY_GROUP_TYPES:
                    continue
                users = usage.get((store, gtype, name), [])
                here = [u for u in users if u["family"] == family]
                shared = store == "ipv4" and gtype not in PER_FAMILY_GROUP_TYPES
                # A shared group appears under IPv6 only when IPv6 rules use it.
                if shared_only and not here:
                    continue
                extra_ref = _mentioned(name, extra)
                groups.append({
                    "name": name,
                    "type": gtype,
                    "store": store,
                    "description": g.get("group_desc", ""),
                    "values": [v for v in g.get("group_value") or [] if v != ""],
                    "shared": shared,
                    "used_by": [{"chain": u["chain"], "n": u["n"]} for u in here],
                    "used_elsewhere": len(users) > len(here),
                    "extra_ref": extra_ref,
                    "orphan": gtype in REFERENCEABLE_GROUP_TYPES and not users and not extra_ref,
                })
        groups.sort(key=lambda g: g["name"].lower())
        fam["groups"] = groups

    interfaces = _interfaces(user_data, families)
    for fam in families.values():
        fam["zones"] = zone_matrix(fam, interfaces, flowtables)
        fam["empty"] = not fam["filters"] and not fam["chains"]
    return {"interfaces": interfaces, "flowtables": flowtables, "families": families}


def visualize_model(session):
    """The Visualize page model for the config selected in the session."""
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}') or {}
    model = build_model(user_data)
    logging.debug(
        "Visualize model: %s",
        {f: (len(m["filters"]), len(m["chains"]), len(m["groups"])) for f, m in model["families"].items()},
    )
    return model
