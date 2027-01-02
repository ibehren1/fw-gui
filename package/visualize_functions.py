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

import fnmatch
import ipaddress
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
    "interface_group": "interface-group",
}

# Group types a chain rule can reference. Any other type an imported config
# carries is never called unused.
REFERENCEABLE_GROUP_TYPES = set(RULE_GROUP_TYPES.values())

ROUTER = "router"

PAST = {"accept": "accepted", "drop": "dropped", "reject": "rejected"}

# Interface address values that mean "assigned at run time" (VyOS keywords),
# and the IP version each one assigns.
DYNAMIC_ADDRESSES = {"dhcp": 4, "dhcpv6": 6}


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


def _interface(rule, direction):
    """
    Interface side of a chain rule: None, an interface name (or a VyOS
    pattern such as eth* or !eth0), or an interface group reference. A
    negated group (!NAME) keeps the bare name as its value, with negate set.
    """
    value = rule.get(f"{direction}_interface")
    if not value:
        return None
    if rule.get(f"{direction}_interface_type") == "interface_group":
        return {"kind": "group", "value": value.lstrip("!"), "group_type": "interface-group",
                "negate": value.startswith("!")}
    return {"kind": "interface", "value": value}


def _interface_text(match):
    if match["kind"] == "group":
        return ("!" if match["negate"] else "") + "@" + match["value"]
    return match["value"]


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
        "iif": _interface(rule, "inbound"),
        "oif": _interface(rule, "outbound"),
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
    return [x for x in (rule["src"], rule["dst"], rule["sport"], rule["dport"], rule["iif"], rule["oif"])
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
    if rule["iif"]:
        parts.append("in " + _interface_text(rule["iif"]))
    if rule["oif"]:
        parts.append("out " + _interface_text(rule["oif"]))
    return " ".join(parts) or f"rule {rule['n']}"


# ----------------------------------------------------------------------------
# Zone matrix
# ----------------------------------------------------------------------------
class _Side:
    """
    One end of a zone-matrix cell: an interface or the router itself.

    nets are the networks known to sit there (an interface's connected
    subnets, or the router's own addresses as host routes). exact means that
    list is complete: static addresses only, no dhcp/dhcpv6. An interface with
    no static address stands for everything not behind another interface
    (complement), which is how a WAN behaves.
    """

    def __init__(self, name, nets, exact, complement=(), note=None):
        self.name = name
        self.nets = list(nets)
        self.exact = exact
        self.complement = list(complement)
        self.note = note


def parse_networks(values, version):
    """
    Networks a list of address values covers, for one IP version.

    Accepts addresses, CIDR networks and a-b ranges; values of the other IP
    version are dropped. Returns None when any value cannot be judged (a
    negation such as !10.0.0.0/8, or anything unparseable).
    """
    out = []
    for value in values:
        value = str(value).strip()
        if not value:
            continue
        if value.startswith("!"):
            return None
        try:
            if "-" in value:
                first, last = (ipaddress.ip_address(v.strip()) for v in value.split("-", 1))
                if first.version != last.version:
                    return None
                out.extend(ipaddress.summarize_address_range(first, last))
            else:
                out.append(ipaddress.ip_network(value, strict=False))
        except (ValueError, TypeError):
            return None
    return [n for n in out if n.version == version]


def interface_networks(addresses, version):
    """(connected networks, dynamic?) for an interface's stored addresses."""
    nets, dynamic = [], False
    for a in addresses or []:
        a = str(a).strip()
        if a.lower() in DYNAMIC_ADDRESSES:
            dynamic = dynamic or DYNAMIC_ADDRESSES[a.lower()] == version
            continue
        try:
            iface = ipaddress.ip_interface(a)
        except ValueError:
            continue
        if iface.version == version:
            nets.append(iface.network)
    return nets, dynamic


def _sides(interfaces, version):
    """The _Side for every interface name and for the router."""
    known = {}
    for i in interfaces:
        nets, dynamic = interface_networks(i.get("addresses"), version)
        known[i["name"]] = (nets, dynamic)
    sides = {}
    for name, (nets, dynamic) in known.items():
        exact = bool(nets) and not dynamic
        others = [n for other, (on, od) in known.items() if other != name and on and not od for n in on]
        note = None
        if not nets:
            note = (f"{name} has no static IPv{version} address"
                    + (" (it is assigned dynamically)" if dynamic else "")
                    + ", so it stands for everything not behind another interface.")
        elif dynamic:
            note = f"{name} also gets a dynamic address, so its networks may be incomplete."
        sides[name] = _Side(name, nets, exact, [] if nets else others, note)
    router_ips = []
    for i in interfaces:
        for a in i.get("addresses") or []:
            try:
                ip = ipaddress.ip_interface(str(a).strip()).ip
            except ValueError:
                continue
            if ip.version == version:
                router_ips.append(ipaddress.ip_network(ip))
    router_exact = bool(router_ips) and all(n and not d for n, d in known.values())
    sides[ROUTER] = _Side(ROUTER, router_ips, router_exact)
    return sides


def _coverage(networks, side):
    """
    How much of a side a rule's address limit covers: "all", "some" or "none".

    networks is the rule's limit from parse_networks (None: cannot judge).
    """
    if networks is None:
        return "some"
    if any(n.prefixlen == 0 for n in networks):
        return "all"
    if side.nets and side.exact:
        if not any(n.overlaps(e) for n in networks for e in side.nets):
            return "none"
        if all(any(e.subnet_of(n) for n in networks) for e in side.nets):
            return "all"
        return "some"
    if not side.nets and side.complement and networks:
        if all(any(n.subnet_of(c) for c in side.complement) for n in networks):
            return "none"
    if not networks:
        return "none"
    return "some"


class _Groups:
    """Group values by (store, type, name), for address limits."""

    def __init__(self, groups):
        self.by_key = {(g["store"], g["type"], g["name"]): g for g in groups}

    def networks(self, endpoint, version):
        if endpoint["kind"] == "address":
            return parse_networks([endpoint["value"]], version)
        if endpoint["group_type"] not in ("address-group", "network-group"):
            return None  # domain and MAC groups cannot be placed on a network
        g = self.by_key.get((endpoint.get("store"), endpoint["group_type"], endpoint["value"]))
        if g is None:
            return None
        return parse_networks(g["values"], version)

    def matches_interface(self, match, name):
        """
        Does an interface match catch this interface? None when its group is
        not in the config. An empty name is the router's own end, which only
        a negated match catches.
        """
        if match["kind"] == "interface":
            negate, patterns = match["value"].startswith("!"), [match["value"].lstrip("!")]
        else:
            g = self.by_key.get((match.get("store"), match["group_type"], match["value"]))
            if g is None:
                return None
            negate, patterns = match["negate"], g["values"]
        return any(fnmatch.fnmatchcase(name, p) for p in patterns) != negate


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


def _chain_verdict(chain, ctx, why, carry=None):
    """
    Walks a chain's rules for traffic from ctx's source side to its
    destination side.

    A rule bound to another inbound or outbound interface is skipped.
    A rule's source and destination limits are checked against the networks
    known for each side: a limit that cannot reach a side skips the rule, one
    covering the whole side does not narrow it. Anything still limited (by
    protocol, port, or an address that only covers part of a side, or cannot
    be placed) applies to some traffic only: accepts become listed services,
    drops and rejects become exceptions. The first rule with no limits decides
    everything left, else the chain default. A return default hands the
    findings back (``returned``) for the filter's next rule; ``carry`` is
    what an earlier returning chain found.
    """
    services, exceptions, replies = carry or ([], [], False)
    services, exceptions = list(services), list(exceptions)
    for r in chain["rules"]:
        if r["disabled"]:
            continue
        action = r["action"]
        if action not in ("accept", "drop", "reject"):
            continue  # continue (or anything unknown) passes to the next rule
        label = rule_label(r)
        skip, unsure = None, False
        for key, side, word in (("iif", ctx["src"], "inbound"), ("oif", ctx["dst"], "outbound")):
            if r[key] is None:
                continue
            hit = ctx["groups"].matches_interface(r[key], "" if side.name == ROUTER else side.name)
            if hit is None:
                unsure = True
            elif not hit:
                skip = skip or (f"Rule {r['n']} ({label}) is skipped: its {word} interface is "
                                f"{_interface_text(r[key])}, not "
                                + ("the router itself." if side.name == ROUTER else f"{side.name}."))
        if skip:
            why.append(skip)
            continue
        cover = {}
        for side_key, ep in (("src", r["src"]), ("dst", r["dst"])):
            side = ctx["src"] if side_key == "src" else ctx["dst"]
            cover[side_key] = "all" if ep is None else _coverage(ctx["groups"].networks(ep, ctx["version"]), side)
        miss = [k for k, v in cover.items() if v == "none"]
        if miss:
            side = ctx[miss[0]]
            ep = r[miss[0]]
            what = ("@" if ep["kind"] == "group" else "") + ep["value"]
            where = "the router's own addresses" if side.name == ROUTER else f"{side.name}'s networks"
            why.append(f"Rule {r['n']} ({label}) does not apply: {what} is not in {where}.")
            continue
        if r["states"] and "new" not in r["states"]:
            if action == "accept" and ({"est", "rel"} & set(r["states"])):
                replies = True
                why.append(f"Rule {r['n']}: replies to existing connections accepted.")
            continue
        narrow = ((r["protocol"] not in ("", "all")) or r["sport"] or r["dport"]
                  or unsure or "some" in cover.values())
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
    if default == "return":
        # Back to the filter, which carries on with its next rule.
        why.append("Chain default: return, back to the filter's next rule.")
        return {"returned": True, "services": services, "exceptions": exceptions,
                "replies": replies}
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


def _cell(fam, ctx, src, dst):
    hook = "input" if dst == ROUTER else "output" if src == ROUTER else "forward"
    filt = next((f for f in fam["filters"] if f["hook"] == hook), None)
    if filt is None:
        return {"verdict": "open", "services": [], "exceptions": [], "chain": None, "via": None,
                "why": [f"No {hook} filter, so nothing filters this traffic."]}
    # A chain whose default is return hands what it found (services,
    # exceptions, replies) back to the filter, which goes on to its next rule.
    why, services, exceptions, replies, first = [], [], [], False, None
    for rule in filt["rules"]:
        if not _filter_rule_matches(rule, hook, src, dst):
            continue
        chain = next((c for c in fam["chains"] if c["name"] == rule["target"]), None)
        why.append(f"{hook} rule {rule['n']} jumps to {rule['target']}.")
        first = first or rule
        if chain is None:
            why.append(f"Chain {rule['target']} is not in this config.")
            return {"verdict": "unknown", "services": services, "exceptions": exceptions,
                    "chain": rule["target"], "via": f"{hook} {rule['n']}", "why": why}
        out = _chain_verdict(chain, dict(ctx, src=ctx["sides"][src], dst=ctx["sides"][dst]), why,
                             (services, exceptions, replies))
        if out.get("returned"):
            services, exceptions, replies = out["services"], out["exceptions"], out["replies"]
            continue
        out.update(chain=chain["name"], via=f"{hook} {rule['n']}", why=why)
        return out
    out = _settle(filt["default"], services, exceptions, replies)
    if first is None:
        why.append(f"No {hook} rule matches, so the {hook} default ({filt['default']}) applies.")
        out.update(chain=None, via=None, why=why)
    else:
        why.append(f"No later {hook} rule matches, so the {hook} default ({filt['default']}) applies.")
        out.update(chain=first["target"], via=f"{hook} {first['n']}", why=why)
    return out


def zone_matrix(fam, family, interfaces, flowtables):
    """Every from/to pair of interfaces, plus the router, with its verdict."""
    names = [i["name"] for i in interfaces]
    version = 4 if family == "ipv4" else 6
    ctx = {"version": version, "groups": _Groups(fam.get("groups") or []),
           "sides": _sides(interfaces, version)}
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
            cell = _cell(fam, ctx, src, dst)
            cell["fast_path"] = next((n for n, s in sorted(offloaded, key=lambda x: x[0])
                                      if src in s and dst in s), None)
            # Only worth saying when a rule actually had an address limit to judge.
            limited = cell.get("chain") and any("does not apply" in w for w in cell["why"]) \
                or cell["exceptions"] or cell["services"]
            cell["notes"] = [ctx["sides"][n].note for n in (src, dst)
                             if ctx["sides"][n].note and limited]
            cells[f"{src}>{dst}"] = cell
    networks = {n: [str(x) for x in ctx["sides"][n].nets] for n in names}
    return {"sources": names + [ROUTER], "dests": names + [ROUTER], "cells": cells,
            "networks": networks}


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
            "addresses": [str(a) for a in i.get("addresses") or [] if str(a).strip()],
            "known": True,
        })
    mentioned = []
    for fam in families.values():
        for f in fam["filters"]:
            mentioned += [r["interface"] for r in f["rules"] if r["interface"]]
        for c in fam["chains"]:
            # Names only: a pattern (eth*, !eth0) is not an interface.
            mentioned += [m["value"] for r in c["rules"] for m in (r["iif"], r["oif"])
                          if m and m["kind"] == "interface" and not re.search(r"[!*]", m["value"])]
    for ft in user_data.get("flowtables") or []:
        mentioned += list(ft.get("interfaces") or [])
    for name in mentioned:
        if name not in seen:
            seen.add(name)
            out.append({"name": name, "description": "", "type": "", "type_label": "",
                        "type_color": "", "addresses": [], "known": False})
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
    for family, fam in families.items():
        fam["zones"] = zone_matrix(fam, family, interfaces, flowtables)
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
