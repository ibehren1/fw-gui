"""
    Generate Configuration

    This module handles firewall configuration generation and JSON data management.

    Key functions:
    - download_json_data: Retrieves and formats user data as JSON
    - generate_config: Generates firewall configuration from user data

    The configuration generation handles:
    - Extra configuration items
    - Flow tables configuration 
    - IPv4 and IPv6 configurations including:
    - Groups (address, domain, interface, MAC, network, port)
    - Filters with rules and actions
    - Rule descriptions, logging, and actions (jump, offload)
"""

import json
import logging
import re

from package.data_file_functions import read_user_data_file
from package.release_features import enabled_features, last_used_all

# Names that appear as bareword tokens in `set firewall ...` commands (chain,
# filter, group, flowtable names, group types). VyOS identifiers are limited to
# this character set, so anything outside it is both invalid on the device and a
# command-injection risk and is skipped.
_SAFE_NAME = re.compile(r"^[A-Za-z0-9_.\-]+$")


def _vq(value):
    """Return a value safely single-quoted for a VyOS `set` command.

    Escapes embedded single quotes using the '\\'' technique so a value cannot
    break out of its quoting and inject additional config tokens, and collapses
    newlines so a value cannot start a new command line.
    """
    s = str(value).replace("\r", " ").replace("\n", " ")
    s = s.replace("'", "'\\''")
    return "'" + s + "'"


def _safe_name(name):
    """True if `name` is a valid bareword identifier for a set command."""
    return bool(_SAFE_NAME.match(str(name)))


def download_json_data(session):
    """
    Retrieves user data and converts it to formatted JSON

    Args:
        session: Dictionary containing data_dir and firewall_name

    Returns:
        str: Formatted JSON string of user data
    """
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}')
    json_data = json.dumps(user_data, indent=4)

    return json_data


def generate_config(session, snapshot="current", diff=False):
    """
    Generates firewall configuration from user data

    Args:
        session: Dictionary containing data_dir and firewall_name
        snapshot: Snapshot name to use, defaults to "current"
        diff: Whether to generate diff configuration, defaults to "False"

    Returns:
        list: Configuration commands
    """

    if not diff:
        # Get user data
        user_data = read_user_data_file(
            f'{session["data_dir"]}/{session["firewall_name"]}'
        )
    else:
        # Get user data for specific snapshot
        user_data = read_user_data_file(
            f'{session["data_dir"]}/{session["firewall_name"]}',
            snapshot=snapshot,
            diff=diff,
        )

    config = render_config(user_data)

    # If this is a Diff, just return the config
    if diff:
        message = ""
        for line in config:
            message = message + line.replace("\n", "<br>") + "<br>"
        return message, config

    # Convert list of lines to single string
    message = ""
    for line in config:
        message = message + line.replace("\n", "<br>") + "<br>"

    # Return message of config commands
    return message, config


def render_config(user_data):
    """
    Renders a configuration document into VyOS set commands.

    Args:
        user_data: Firewall configuration document (working copy or snapshot)

    Returns:
        list: Configuration lines, comment banners included
    """
    # Rolling-release features this config (or snapshot) targets; empty for
    # stable, which leaves the output unchanged.
    rolling_features = enabled_features(user_data)
    # The release page can switch last-used on for every rule at once.
    last_used_every_rule = last_used_all(user_data)

    # Create firewall configuration
    config = []

    if (
        "ipv4" not in user_data
        and "ipv6" not in user_data
        and "extra-items" not in user_data
    ):
        config.append(
            "Empty rule set.  Start by adding a Chain using the button on the right."
        )

    # Add Extra Items
    if "extra-items" in user_data:
        config.append("#\n#\n# Extra Configuration Items\n#\n#")
        for item in user_data["extra-items"]:
            config.append(f"{item}")
        config.append("")

    # Work through each IP Version, Chain and Rule adding to config
    if "flowtables" in user_data:
        config.append("#\n#\n# FLOW TABLES\n#\n#\n")

        for flowtable in user_data["flowtables"]:
            if not _safe_name(flowtable["name"]):
                logging.warning(f"Skipping flowtable with unsafe name: {flowtable['name']!r}")
                config.append(f"# Skipped flowtable with invalid name: {flowtable['name']}")
                continue
            config.append(f"# Flowtable: {flowtable["name"]}")
            for interface in flowtable["interfaces"]:
                config.append(
                    f"set firewall flowtable {flowtable["name"]} interface {_vq(interface)}"
                )
            config.append(
                f"set firewall flowtable {flowtable["name"]} description {_vq(flowtable["description"])}"
            )
            config.append(
                f"set firewall flowtable {flowtable["name"]} offload software"
            )
            config.append("")

    # Only the IP-version keys hold firewall config; every other top-level
    # key (_id, firewall, snapshot, tag, version, system, interfaces,
    # flowtables, extra-items) is handled elsewhere or not at all. An
    # allow-list keeps a non-dict value (e.g. the snapshot `tag` string) from
    # reaching the dict lookups below.
    for ip_version in ("ipv4", "ipv6"):
        if ip_version not in user_data:
            continue

        if ip_version == "ipv4":
            config.append("#\n#\n# IPv4\n#\n#\n")
        if ip_version == "ipv6":
            config.append("#\n#\n# IPv6\n#\n#\n")

        if "groups" in user_data[ip_version]:
            config.append("#\n# Groups\n#")
            for group_name in user_data[ip_version]["groups"]:
                # Get Values
                group_desc = user_data[ip_version]["groups"][group_name][
                    "group_desc"
                ]
                group_type = user_data[ip_version]["groups"][group_name][
                    "group_type"
                ]
                if not _safe_name(group_name) or not _safe_name(group_type):
                    logging.warning(f"Skipping group with unsafe name/type: {group_name!r}/{group_type!r}")
                    config.append(f"# Skipped group with invalid name: {group_name}")
                    continue
                group_value = user_data[ip_version]["groups"][group_name][
                    "group_value"
                ]

                if group_type == "address-group":
                    value_type = "address"
                elif group_type == "domain-group":
                    value_type = "address"
                elif group_type == "interface-group":
                    value_type = "interface"
                elif group_type == "mac-group":
                    value_type = "mac-address"
                elif group_type == "network-group":
                    value_type = "network"
                elif group_type == "port-group":
                    value_type = "port"
                else:
                    value_type = "address"

                config.append(f"\n# Group: {group_name}")

                # Write Config Statements
                if ip_version == "ipv4":
                    if group_desc != "":
                        config.append(
                            f"set firewall group {group_type} {group_name} description {_vq(group_desc)}"
                        )
                    for value in group_value:
                        if value != "":
                            config.append(
                                f"set firewall group {group_type} {group_name} {value_type} {_vq(value)}"
                            )

                if ip_version == "ipv6":
                    if group_desc != "":
                        config.append(
                            f"set firewall group {ip_version}-{group_type} {group_name} description {_vq(group_desc)}"
                        )
                    for value in group_value:
                        if value != "":
                            config.append(
                                f"set firewall group {ip_version}-{group_type} {group_name} {value_type} {_vq(value)}"
                            )

            config.append("")

        if "filters" in user_data[ip_version]:
            for filter_name in user_data[ip_version]["filters"]:
                if not _safe_name(filter_name):
                    logging.warning(f"Skipping filter with unsafe name: {filter_name!r}")
                    config.append(f"# Skipped filter with invalid name: {filter_name}")
                    continue
                # Get Values
                filter_desc = user_data[ip_version]["filters"][filter_name][
                    "description"
                ]
                filter_action = user_data[ip_version]["filters"][filter_name][
                    "default-action"
                ]
                filter_log = user_data[ip_version]["filters"][filter_name]["log"]

                # Write Config Statements
                config.append(f"#\n# Filter: {filter_name}\n#")
                config.append(
                    f"set firewall {ip_version} {filter_name} filter description {_vq(filter_desc)}"
                )
                config.append(
                    f"set firewall {ip_version} {filter_name} filter default-action {filter_action}"
                )
                if filter_log:
                    config.append(
                        f"set firewall {ip_version} {filter_name} filter default-log"
                    )
                config.append("\n")

                for rule in user_data[ip_version]["filters"][filter_name][
                    "rule-order"
                ]:
                    if not _safe_name(rule):
                        logging.warning(f"Skipping filter rule with unsafe id: {rule!r}")
                        continue
                    # Get Values
                    rule_data = user_data[ip_version]["filters"][filter_name][
                        "rules"
                    ][rule]
                    description = rule_data["description"]
                    log = "log" in rule_data
                    rule_disable = "rule_disable" in rule_data
                    action = rule_data["action"]
                    if action == "jump":
                        interface = rule_data["interface"]
                        direction = rule_data["direction"]
                        jump_target = rule_data["fw_chain"]
                    if action == "offload":
                        offload_target = rule_data["fw_chain"]

                    # Write Config Statements
                    config.append(f"# Rule {rule}")

                    # Description
                    if description != "":
                        config.append(
                            f"set firewall {ip_version} {filter_name} filter rule {rule} description {_vq(description)}"
                        )

                    # Action
                    config.append(
                        f"set firewall {ip_version} {filter_name} filter rule {rule} action {_vq(action)}"
                    )
                    if action == "offload":
                        config.append(
                            f"set firewall {ip_version} {filter_name} filter rule {rule} offload-target {_vq(offload_target)}"
                        )

                    # Interface / Directions
                    if action == "jump":
                        if direction == "inbound":
                            config.append(
                                f"set firewall {ip_version} {filter_name} filter rule {rule} inbound-interface name {_vq(interface)}"
                            )
                        if direction == "outbound":
                            config.append(
                                f"set firewall {ip_version} {filter_name} filter rule {rule} outbound-interface name {_vq(interface)}"
                            )
                        config.append(
                            f"set firewall {ip_version} {filter_name} filter rule {rule} jump-target {_vq(jump_target)}"
                        )

                    # Disable
                    if rule_disable:
                        config.append(
                            f"set firewall {ip_version} {filter_name} filter rule {rule} disable"
                        )

                    # Log
                    if log:
                        config.append(
                            f"set firewall {ip_version} {filter_name} filter rule {rule} log"
                        )

                    # Last used (VyOS rolling Aug 2026+)
                    if "last_used" in rolling_features and (
                        last_used_every_rule or "last_used" in rule_data
                    ):
                        config.append(
                            f"set firewall {ip_version} {filter_name} filter rule {rule} last-used"
                        )
                    config.append("\n")

        if "chains" in user_data[ip_version]:
            for fw_chain in user_data[ip_version]["chains"]:
                if not _safe_name(fw_chain):
                    logging.warning(f"Skipping chain with unsafe name: {fw_chain!r}")
                    config.append(f"# Skipped chain with invalid name: {fw_chain}")
                    continue
                config.append(f"#\n# Chain: {fw_chain}\n#")

                if "default" in user_data[ip_version]["chains"][fw_chain]:
                    description = user_data[ip_version]["chains"][fw_chain][
                        "default"
                    ]["description"]
                    if (
                        "default_logging"
                        in user_data[ip_version]["chains"][fw_chain]["default"]
                    ):
                        default_logging = user_data[ip_version]["chains"][fw_chain][
                            "default"
                        ]["default_logging"]
                    else:
                        default_logging = False
                    default_action = user_data[ip_version]["chains"][fw_chain][
                        "default"
                    ]["default_action"]
                    config.append(
                        f"set firewall {ip_version} name {fw_chain} description {_vq(description)}"
                    )
                    config.append(
                        f"set firewall {ip_version} name {fw_chain} default-action {_vq(default_action)}"
                    )
                    if default_logging:
                        config.append(
                            f"set firewall {ip_version} name {fw_chain} default-log"
                        )
                    config.append("\n")

                for rule in user_data[ip_version]["chains"][fw_chain]["rule-order"]:
                    if not _safe_name(rule):
                        logging.warning(f"Skipping chain rule with unsafe id: {rule!r}")
                        continue
                    # Get Values
                    rule_data = user_data[ip_version]["chains"][fw_chain][rule]
                    description = rule_data["description"]
                    rule_disable = "rule_disable" in rule_data
                    rule_logging = "logging" in rule_data
                    action = rule_data["action"]
                    dest_address = rule_data["dest_address"]
                    dest_address_type = rule_data["dest_address_type"]
                    dest_port = rule_data["dest_port"]
                    dest_port_type = rule_data["dest_port_type"]
                    source_address = rule_data["source_address"]
                    source_address_type = rule_data["source_address_type"]
                    source_port = rule_data["source_port"]
                    source_port_type = rule_data["source_port_type"]
                    protocol = rule_data["protocol"]
                    state_est = "state_est" in rule_data
                    state_inv = "state_inv" in rule_data
                    state_new = "state_new" in rule_data
                    state_rel = "state_rel" in rule_data

                    # Write Config Statements
                    config.append(f"# Rule {rule}")

                    # Disable
                    if rule_disable:
                        config.append(
                            f"set firewall {ip_version} name {fw_chain} rule {rule} disable"
                        )

                    # Description
                    if description != "":
                        config.append(
                            f"set firewall {ip_version} name {fw_chain} rule {rule} description {_vq(description)}"
                        )

                    # Action
                    config.append(
                        f"set firewall {ip_version} name {fw_chain} rule {rule} action {_vq(action)}"
                    )

                    # Inbound / outbound interface (name or interface group)
                    for direction in ("inbound", "outbound"):
                        interface = rule_data.get(f"{direction}_interface")
                        if not interface:
                            continue
                        match_key = (
                            "group"
                            if rule_data.get(f"{direction}_interface_type") == "interface_group"
                            else "name"
                        )
                        config.append(
                            f"set firewall {ip_version} name {fw_chain} rule {rule} {direction}-interface {match_key} {_vq(interface)}"
                        )

                    # Destination
                    if dest_address != "":
                        if dest_address_type == "address":
                            config.append(
                                f"set firewall {ip_version} name {fw_chain} rule {rule} destination address {_vq(dest_address)}"
                            )
                        elif dest_address_type == "address_group":
                            config.append(
                                f"set firewall {ip_version} name {fw_chain} rule {rule} destination group address-group {_vq(dest_address)}"
                            )
                        elif dest_address_type == "domain_group":
                            config.append(
                                f"set firewall {ip_version} name {fw_chain} rule {rule} destination group domain-group {_vq(dest_address)}"
                            )
                        elif dest_address_type == "mac_group":
                            config.append(
                                f"set firewall {ip_version} name {fw_chain} rule {rule} destination group mac-group {_vq(dest_address)}"
                            )
                        elif dest_address_type == "network_group":
                            config.append(
                                f"set firewall {ip_version} name {fw_chain} rule {rule} destination group network-group {_vq(dest_address)}"
                            )
                    if dest_port != "":
                        if dest_port_type == "port":
                            config.append(
                                f"set firewall {ip_version} name {fw_chain} rule {rule} destination port {_vq(dest_port)}"
                            )
                        elif dest_port_type == "port_group":
                            config.append(
                                f"set firewall {ip_version} name {fw_chain} rule {rule} destination group port-group {_vq(dest_port)}"
                            )

                    # Source
                    if source_address != "":
                        if source_address_type == "address":
                            config.append(
                                f"set firewall {ip_version} name {fw_chain} rule {rule} source address {_vq(source_address)}"
                            )
                        elif source_address_type == "address_group":
                            config.append(
                                f"set firewall {ip_version} name {fw_chain} rule {rule} source group address-group {_vq(source_address)}"
                            )
                        elif source_address_type == "domain_group":
                            config.append(
                                f"set firewall {ip_version} name {fw_chain} rule {rule} source group domain-group {_vq(source_address)}"
                            )
                        elif source_address_type == "mac_group":
                            config.append(
                                f"set firewall {ip_version} name {fw_chain} rule {rule} source group mac-group {_vq(source_address)}"
                            )
                        elif source_address_type == "network_group":
                            config.append(
                                f"set firewall {ip_version} name {fw_chain} rule {rule} source group network-group {_vq(source_address)}"
                            )
                    if source_port != "":
                        if source_port_type == "port":
                            config.append(
                                f"set firewall {ip_version} name {fw_chain} rule {rule} source port {_vq(source_port)}"
                            )
                        elif source_port_type == "port_group":
                            config.append(
                                f"set firewall {ip_version} name {fw_chain} rule {rule} source group port-group {_vq(source_port)}"
                            )

                    # Protocol
                    if protocol != "":
                        if ip_version == "ipv6" and protocol == "icmp":
                            protocol = "ipv6-icmp"
                        config.append(
                            f"set firewall {ip_version} name {fw_chain} rule {rule} protocol {_vq(protocol)}"
                        )

                    # Logging
                    if rule_logging:
                        config.append(
                            f"set firewall {ip_version} name {fw_chain} rule {rule} log"
                        )

                    # Last used (VyOS rolling Aug 2026+)
                    if "last_used" in rolling_features and (
                        last_used_every_rule or "last_used" in rule_data
                    ):
                        config.append(
                            f"set firewall {ip_version} name {fw_chain} rule {rule} last-used"
                        )

                    # States
                    if state_est:
                        config.append(
                            f"set firewall {ip_version} name {fw_chain} rule {rule} state 'established'"
                        )
                    if state_inv:
                        config.append(
                            f"set firewall {ip_version} name {fw_chain} rule {rule} state 'invalid'"
                        )
                    if state_new:
                        config.append(
                            f"set firewall {ip_version} name {fw_chain} rule {rule} state 'new'"
                        )
                    if state_rel:
                        config.append(
                            f"set firewall {ip_version} name {fw_chain} rule {rule} state 'related'"
                        )
                    config.append("")


    return config
def build_merge_config(command_list, delete=False):
    """
    Renders a command list into the configuration string sent to the device.

    Args:
        command_list (list): Commands from generate_config()
        delete (bool): If True, prepend 'delete firewall' to tear down the
            existing ruleset before the set commands

    Returns:
        str: Newline-joined commands, comments and blank lines removed. Empty
            when nothing survives the filter -- callers guard on that and do
            not connect (see commit_to_firewall / get_diffs_from_firewall).

    Comments and blanks are dropped here rather than in generate_config because
    the same command list feeds the human-facing views: the snapshot diff
    (diff_functions.process_diff) renders the "# Extra Configuration Items" /
    "# FLOW TABLES" banners as section headings and wants them. The
    device does not: VyOS rejects a '#' line as an invalid command, and before
    4.2.6 (NAPALM, which only grepped for "Set failed" / "Delete failed") the
    rejection was swallowed silently. config_session would now refuse such a
    line outright, as an unquoted comment.

    The list is joined *before* it is split, not filtered element by element.
    Elements can hold several lines: generate_config appends multi-line banners,
    and add_extra_items splits the textarea on "\\r" alone, so an LF-only POST
    collapses a user's typed lines into one element such as
    "# comment\\nset firewall ...". Filtering per element would discard the set
    command along with the comment.

    Not filtered: the "Empty rule set." sentinel generate_config emits for a
    config with no rules. It is neither blank nor a comment, so it still reaches
    the device and is still rejected there, exactly as before this function
    existed. Restricting the output to 'set'/'delete' lines would fix that but
    would also silently swallow the other config-mode verbs (comment, rename,
    copy, load, edit) that users legitimately put in extra-items, which is the
    worse failure.
    """
    blob = "\n".join(command_list)

    lines = [
        line
        for line in blob.split("\n")
        if line.strip() and not line.strip().startswith("#")
    ]

    if delete:
        lines.insert(0, "delete firewall")

    return "\n".join(lines)
