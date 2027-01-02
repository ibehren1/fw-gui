"""
    Chain Support functions.

    This module provides functions for managing firewall chains and rules in a user's data structure.
    It includes functions for:
    - Adding new firewall rules to chains
    - Adding new firewall chains
    - Reading and writing user data files
    - Processing form data for rules and chains
    - Validating IP versions and configurations

    Dependencies:
    - package.data_file_functions: For reading/writing user data files
    - flask: For flash messaging
    - logging: For logging functionality
"""

import copy
import logging
import re

from flask import flash

from package.data_file_functions import read_user_data_file, write_user_data_file
from package.rule_order_functions import (
    next_rule_number,
    apply_renumber_map,
    build_renumber_map,
    build_resequence_map,
    build_swap_map,
    RESEQUENCE_STEP,
)

# A chain rule's interface matches; each is stored with a "<field>_type".
# Both keys are absent when the rule matches any interface.
INTERFACE_MATCH_FIELDS = ("inbound_interface", "outbound_interface")
INTERFACE_MATCH_TYPES = ("interface", "interface_group")


def add_rule_to_data(session, request):
    """
    Adds a new firewall rule to a chain in the user's data structure and saves it to file.

    Args:
        session: Session object containing data_dir and firewall_name
        request: Request object containing form data with rule details

    Form data expected:
        fw_chain: Combined string of IP version and chain name (e.g. "ipv4,INPUT")
        rule: Rule number/ID
        description: Description of the rule
        rule_disable: Optional, disables rule if present
        logging: Optional, enables logging if present
        action: Action to take (e.g. ACCEPT, DROP)
        dest_address_type: Type of destination address (address, address_group, domain_group, etc)
        dest_address: Destination address value
        dest_port_type: Type of destination port (port or port_group)
        dest_port: Destination port value
        source_address_type: Type of source address (address, address_group, domain_group, etc)
        source_address: Source address value
        source_port_type: Type of source port (port or port_group)
        source_port: Source port value
        protocol: Protocol (optional)
        state_est: Optional, enables established state matching
        state_inv: Optional, enables invalid state matching
        state_new: Optional, enables new state matching
        state_rel: Optional, enables related state matching
        inbound_interface: Optional "<type>,<name>", type interface or
            interface_group; empty or missing matches any interface
        outbound_interface: Optional, same format

    The function:
    1. Reads the existing user data file
    2. Extracts rule details from the form
    3. Creates necessary data structures if they don't exist
    4. Processes destination and source address/port configurations
    5. Adds the rule to the specified chain
    6. Updates the rule order list
    7. Saves updated data back to file
    8. Displays success message

    Returns:
        None
    """
    # Get user's data
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}')

    # Set local vars from posted form data
    chain = request.form["fw_chain"].split(",")
    ip_version = chain[0]
    fw_chain = chain[1]

    # Check and create higher level data structure if it does not exist
    if ip_version not in user_data:
        user_data[ip_version] = {}
        user_data[ip_version]["chains"] = {}
    if fw_chain not in user_data[ip_version]["chains"]:
        user_data[ip_version]["chains"][fw_chain] = {}
    if "rule-order" not in user_data[ip_version]["chains"][fw_chain]:
        user_data[ip_version]["chains"][fw_chain]["rule-order"] = []

    # Assemble rule dict
    rule = request.form["rule"]
    rule_dict = {}
    rule_dict["description"] = request.form["description"]
    if "rule_disable" in request.form:
        rule_dict["rule_disable"] = True
    if "logging" in request.form:
        rule_dict["logging"] = True
    # Stored whatever the VyOS release; generate_config only emits it when
    # the config's rolling release has the feature (release_features).
    if "last_used" in request.form:
        rule_dict["last_used"] = True
    rule_dict["action"] = request.form["action"]

    # Process inbound / outbound interface
    for field in INTERFACE_MATCH_FIELDS:
        picked = request.form.get(field, "").strip()
        if not picked:
            continue
        kind, _, name = picked.partition(",")
        name = name.strip()
        if kind not in INTERFACE_MATCH_TYPES or not name:
            flash("Select an interface or interface group from the list.", "danger")
            return
        rule_dict[field] = name
        rule_dict[f"{field}_type"] = kind

    # Process destination
    if request.form["dest_address_type"] == "address":
        rule_dict["dest_address_type"] = "address"
        rule_dict["dest_address"] = request.form["dest_address"].strip()
    if request.form["dest_address_type"] == "address_group":
        rule_dict["dest_address_type"] = "address_group"
        rule_dict["dest_address"] = _picked_group(request.form, "dest_address_group")
        if not rule_dict["dest_address"]:
            flash_no_group_selected()
            return
        if request.form["dest_address_group"].split(",")[0] != ip_version:
            flash_ip_version_mismatch()
            return
    if request.form["dest_address_type"] == "domain_group":
        rule_dict["dest_address_type"] = "domain_group"
        rule_dict["dest_address"] = _picked_group(request.form, "dest_domain_group")
        if not rule_dict["dest_address"]:
            flash_no_group_selected()
            return
    if request.form["dest_address_type"] == "mac_group":
        rule_dict["dest_address_type"] = "mac_group"
        rule_dict["dest_address"] = _picked_group(request.form, "dest_mac_group")
        if not rule_dict["dest_address"]:
            flash_no_group_selected()
            return
    if request.form["dest_address_type"] == "network_group":
        rule_dict["dest_address_type"] = "network_group"
        rule_dict["dest_address"] = _picked_group(request.form, "dest_network_group")
        if not rule_dict["dest_address"]:
            flash_no_group_selected()
            return
        if request.form["dest_network_group"].split(",")[0] != ip_version:
            flash_ip_version_mismatch()
            return
    if request.form["dest_port_type"] == "port":
        rule_dict["dest_port_type"] = "port"
        rule_dict["dest_port"] = request.form["dest_port"].strip()
    if request.form["dest_port_type"] == "port_group":
        rule_dict["dest_port_type"] = "port_group"
        rule_dict["dest_port"] = _picked_group(request.form, "dest_port_group")
        if not rule_dict["dest_port"]:
            flash_no_group_selected()
            return

    # Process source
    if request.form["source_address_type"] == "address":
        rule_dict["source_address_type"] = "address"
        rule_dict["source_address"] = request.form["source_address"].strip()
    if request.form["source_address_type"] == "address_group":
        rule_dict["source_address_type"] = "address_group"
        rule_dict["source_address"] = _picked_group(request.form, "source_address_group")
        if not rule_dict["source_address"]:
            flash_no_group_selected()
            return
        if request.form["source_address_group"].split(",")[0] != ip_version:
            flash_ip_version_mismatch()
            return
    if request.form["source_address_type"] == "domain_group":
        rule_dict["source_address_type"] = "domain_group"
        rule_dict["source_address"] = _picked_group(request.form, "source_domain_group")
        if not rule_dict["source_address"]:
            flash_no_group_selected()
            return
    if request.form["source_address_type"] == "mac_group":
        rule_dict["source_address_type"] = "mac_group"
        rule_dict["source_address"] = _picked_group(request.form, "source_mac_group")
        if not rule_dict["source_address"]:
            flash_no_group_selected()
            return
    if request.form["source_address_type"] == "network_group":
        rule_dict["source_address_type"] = "network_group"
        rule_dict["source_address"] = _picked_group(request.form, "source_network_group")
        if not rule_dict["source_address"]:
            flash_no_group_selected()
            return
        if request.form["source_network_group"].split(",")[0] != ip_version:
            flash_ip_version_mismatch()
            return
    if request.form["source_port_type"] == "port":
        rule_dict["source_port_type"] = "port"
        rule_dict["source_port"] = request.form["source_port"].strip()
    if request.form["source_port_type"] == "port_group":
        rule_dict["source_port_type"] = "port_group"
        rule_dict["source_port"] = _picked_group(request.form, "source_port_group")
        if not rule_dict["source_port"]:
            flash_no_group_selected()
            return

    rule_dict["protocol"] = (
        request.form["protocol"] if "protocol" in request.form else ""
    )
    if "state_est" in request.form:
        rule_dict["state_est"] = True
    if "state_inv" in request.form:
        rule_dict["state_inv"] = True
    if "state_new" in request.form:
        rule_dict["state_new"] = True
    if "state_rel" in request.form:
        rule_dict["state_rel"] = True

    # Assign value to data structure
    user_data[ip_version]["chains"][fw_chain][rule] = rule_dict

    # Add rule to rule-order in user data
    if rule not in user_data[ip_version]["chains"][fw_chain]["rule-order"]:
        user_data[ip_version]["chains"][fw_chain]["rule-order"].append(rule)

    # Sort rule-order in user data
    user_data[ip_version]["chains"][fw_chain]["rule-order"] = sorted(
        user_data[ip_version]["chains"][fw_chain]["rule-order"], key=int
    )

    # Write user_data to file
    write_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}', user_data)

    flash(f"Rule {rule} added to chain {ip_version}/{fw_chain}.", "success")

    return


# A new chain name: what VyOS accepts as a bareword, without the "." that
# generate_config tolerates (a dotted key is awkward in a MongoDB document).
# Applied to new names only (add, duplicate); existing chains keep theirs.
_NEW_CHAIN_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
IP_VERSIONS = ("ipv4", "ipv6")


def valid_new_chain(ip_version, name):
    """
    True if (ip_version, name) may be used for a new chain; otherwise flashes
    why and returns False.
    """
    if ip_version not in IP_VERSIONS:
        flash("IP version must be ipv4 or ipv6.", "danger")
        return False
    if not _NEW_CHAIN_NAME.match(name):
        flash(
            "Chain name must start with a letter or digit and contain only "
            "letters, digits, - and _.",
            "danger",
        )
        return False
    return True


def add_chain_to_data(session, request):
    """
    Adds a new firewall chain to the user's data structure and saves it.

    Args:
        session: Session object containing data_dir and firewall_name
        request: Request object containing form data with chain details

    Form data expected:
        ip_version: IP version for the chain (ipv4/ipv6)
        fw_chain: Name of the firewall chain
        description: Description of the chain
        default_action: Default action for the chain
        logging: Optional, enables default-log if present

    A chain that already exists is left alone: its options are changed with
    update_chain_in_data (the edit form), so a repeated add cannot silently
    overwrite them.

    Returns:
        True: The chain was added
        False: A chain of that name already exists
        None: The IP version or name is invalid (nothing was read or written)
    """
    ip_version = request.form["ip_version"]
    fw_chain = request.form["fw_chain"].strip()
    if not valid_new_chain(ip_version, fw_chain):
        return None

    # Get user's data
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}')

    chains = user_data.setdefault(ip_version, {}).setdefault("chains", {})
    if fw_chain in chains:
        flash(
            f"Chain {ip_version}/{fw_chain} already exists. Use Edit on the chain to change its options.",
            "warning",
        )
        return False

    chains[fw_chain] = {"rule-order": [], "default": _chain_default_from_form(request)}

    write_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}', user_data)

    flash(f"Chain {ip_version}/{fw_chain} added.", "success")

    return True


def update_chain_in_data(session, request):
    """
    Updates an existing chain's own options: description, default action and
    default-log. Its rules and rule order are untouched, and so is any other
    key under "default". The chain name and IP version cannot change here.

    Args:
        session: Session object containing data_dir and firewall_name
        request: Request object with the same form fields as add_chain_to_data

    Returns:
        bool: True if the chain was updated, False if it does not exist
    """
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}')

    ip_version = request.form["ip_version"]
    fw_chain = request.form["fw_chain"]

    chain = _get_chain(user_data, ip_version, fw_chain)
    if chain is None:
        return False

    chain.setdefault("default", {}).update(_chain_default_from_form(request))

    write_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}', user_data)

    flash(f"Chain {ip_version}/{fw_chain} updated.", "success")

    return True


def get_chain_detail(session, ip_version, fw_chain):
    """
    Returns a chain's own options, to prefill the chain edit form.

    Args:
        session: Session object containing data_dir and firewall_name
        ip_version: Either "ipv4" or "ipv6"
        fw_chain: Name of the chain

    Returns:
        dict: ip_version, chain_name, description, default_action, enable_logging,
              rule_count
        None: If the chain does not exist (a danger message is flashed)
    """
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}') or {}

    chain = _get_chain(user_data, ip_version, fw_chain)
    if chain is None:
        return None

    default = chain.get("default") or {}
    return {
        "ip_version": ip_version,
        "chain_name": fw_chain,
        "description": default.get("description", ""),
        "default_action": default.get("default_action", ""),
        "enable_logging": bool(default.get("default_logging", False)),
        "rule_count": len(chain.get("rule-order") or []),
    }


def _chain_default_from_form(request):
    """The chain's "default" fields from the add/edit form."""
    return {
        "description": request.form["description"],
        "default_logging": "logging" in request.form,
        "default_action": request.form["default_action"],
    }


def chain_defaults(session):
    """
    Returns each chain's default action, for display as the chain's last rule.

    Args:
        session: The current session containing data directory and firewall name

    Returns:
        dict: {ip_version: {chain_name: {"action": str or None, "log": bool}}}.
              "action" is None when no default action is stored; the generated
              config then sets none and VyOS applies its own.
    """
    # read_user_data_file returns None when the config document is missing.
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}') or {}

    defaults = {}
    for ip_version in ["ipv4", "ipv6"]:
        for chain_name, chain in user_data.get(ip_version, {}).get("chains", {}).items():
            default = chain.get("default", {})
            defaults.setdefault(ip_version, {})[chain_name] = {
                "action": default.get("default_action") or None,
                "log": bool(default.get("default_logging", False)),
            }
    return defaults


def assemble_detail_list_of_chains(session):
    """
    Assembles a detailed dictionary of all firewall chains and their rules from the user's data.

    Args:
        session: The current session containing data directory and firewall name

    Returns:
        dict: A nested dictionary structure containing chain and rule details:
            {
                'ipv4': {
                    'chain_name': [
                        {rule_details_dict1},
                        {rule_details_dict2},
                        ...
                    ]
                },
                'ipv6': {
                    'chain_name': [
                        {rule_details_dict1},
                        {rule_details_dict2},
                        ...
                    ]
                }
            }
            Returns empty dict if no chains are defined.

    The function:
    1. Reads the user's data file
    2. Creates a nested dictionary structure for IPv4 and IPv6 chains
    3. For each chain, gets all rules and their details
    4. Adds rule number to each rule's details
    5. Flashes a warning message if no chains are found
    6. Returns the assembled dictionary structure
    """
    # Get user's data
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}')

    # Create dict of defined groups
    chain_dict = {}
    try:
        for ip_version in ["ipv4", "ipv6"]:
            if ip_version in user_data:
                chain_dict[ip_version] = {}
                if "chains" in user_data[ip_version]:
                    for chain_name in sorted(user_data[ip_version]["chains"]):
                        chain_dict[ip_version][chain_name] = []
                        for rule in user_data[ip_version]["chains"][chain_name][
                            "rule-order"
                        ]:
                            rule_detail = user_data[ip_version]["chains"][chain_name][
                                rule
                            ]
                            rule_detail["number"] = rule
                            chain_dict[ip_version][chain_name].append(rule_detail)
    except Exception:
        logging.info("Error in assemble_detail_list_of_rules")
        pass

    # If there are no groups, flash message
    if chain_dict == {}:
        flash("There are no chains defined.", "danger")

    return chain_dict


def assemble_list_of_rules(session):
    """
    Assembles a list of all firewall rules defined in the user's data.

    Args:
        session: The current session containing data directory and firewall name

    Returns:
        list: A list of [ip_version, chain_name, rule_number, description] for each rule.
              Returns empty list if no rules are defined.

    The function:
    1. Reads the user's data file
    2. Iterates through IPv4 and IPv6 sections
    3. For each IP version, gets all chains and their rules
    4. Creates a list entry with rule details for each rule found
    5. Flashes a warning message if no rules are found
    6. Returns the assembled list

    Example return value:
        [
            ["ipv4", "INPUT", "1", "Allow SSH"],
            ["ipv4", "OUTPUT", "10", "Allow HTTP"],
            ["ipv6", "INPUT", "5", "Block telnet"]
        ]
    """
    # Get user's data
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}')

    # Create list of defined rules
    rule_list = []
    try:
        for ip_version in ["ipv4", "ipv6"]:
            if ip_version in user_data:
                for fw_chain in user_data[ip_version]["chains"]:
                    for rule in user_data[ip_version]["chains"][fw_chain]["rule-order"]:
                        rule_list.append(
                            [
                                ip_version,
                                fw_chain,
                                rule,
                                user_data[ip_version]["chains"][fw_chain][rule][
                                    "description"
                                ],
                            ]
                        )
    except Exception as e:
        logging.info(e)

    # If there are no rules, flash message
    if rule_list == []:
        flash("There are no rules defined.", "danger")

    return rule_list


def assemble_list_of_chains(session):
    """
    Assembles a list of all firewall chains defined in the user's data.

    Args:
        session: The current session containing data directory and firewall name

    Returns:
        list: A list of [ip_version, chain_name] pairs for each defined chain.
              Returns empty list if no chains are defined.

    The function:
    1. Reads the user's data file
    2. Iterates through IPv4 and IPv6 sections
    3. For each IP version, gets all defined chain names
    4. Creates a list of [ip_version, chain_name] pairs
    5. Flashes a warning message if no chains are found
    6. Returns the assembled list

    Example return value:
        [
            ["ipv4", "INPUT"],
            ["ipv4", "OUTPUT"],
            ["ipv6", "INPUT"]
        ]
    """
    # Get user's data
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}')

    # Create list of defined chains
    chain_list = []
    try:
        for ip_version in ["ipv4", "ipv6"]:
            if ip_version in user_data:
                for fw_chain in user_data[ip_version]["chains"]:
                    chain_list.append([ip_version, fw_chain])
    except Exception as e:
        logging.info(e)

    # If there are no chains, flash message
    if chain_list == []:
        flash("There are no chains defined.", "danger")

    return chain_list


def chain_next_rule_numbers(session):
    """{"ipv4,NAME": next rule number} for every chain (see next_rule_number)."""
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}')
    numbers = {}
    for ip_version in ("ipv4", "ipv6"):
        for name, chain in ((user_data or {}).get(ip_version, {}).get("chains") or {}).items():
            if isinstance(chain, dict):
                numbers[f"{ip_version},{name}"] = next_rule_number(chain.get("rule-order"))
    return numbers


def delete_rule_from_data(session, request):
    """
    Deletes a firewall rule from the user's data and updates the data file.

    Args:
        session: The current session containing data directory and firewall name
        request: The HTTP request containing form data with the rule to delete

    Form Parameters:
        rule: Comma-separated string containing "ip_version,chain,rule_number"

    Returns:
        None

    The function:
    1. Reads the user's data file
    2. Extracts ip_version, chain and rule number from the form data
    3. Deletes the rule from the chain and removes it from the rule order list
    4. Cleans up by removing empty chains and ip versions
    5. Writes the updated data back to file
    6. Flashes success/failure messages to the user

    Example:
        For rule="ipv4,INPUT,10":
        - Deletes rule 10 from the INPUT chain in the IPv4 firewall
        - If INPUT chain becomes empty, removes the chain
        - If IPv4 has no more chains, removes the IPv4 section
    """
    # Get user's data
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}')

    # Set local vars from posted form data
    rule = request.form["rule"].split(",")
    ip_version = rule[0]
    fw_chain = rule[1]
    rule = rule[2]

    # Delete rule from data
    try:
        del user_data[ip_version]["chains"][fw_chain][rule]
        user_data[ip_version]["chains"][fw_chain]["rule-order"].remove(rule)
        flash(f"Deleted rule {rule} from chain {ip_version}/{fw_chain}.", "warning")
    except Exception:
        flash(
            f"Failed to delete rule {rule} from chain {ip_version}/{fw_chain}.",
            "danger",
        )
        pass

    # Clean-up data — intentionally removes the entire chain (including defaults)
    # when the last rule is deleted, as empty chains are not desired.
    try:
        if not user_data[ip_version]["chains"][fw_chain]["rule-order"]:
            del user_data[ip_version]["chains"][fw_chain]
        if not user_data[ip_version]:
            del user_data[ip_version]
    except Exception as e:
        logging.info(e)

    # Write user's data to file
    write_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}', user_data)

    return


def _picked_group(form, field):
    """
    Return the group name from a domain/MAC group select ("<ip_version>,<name>").

    Returns "" when the field is missing or the placeholder was left selected.
    """
    value = form.get(field, "")
    return value.split(",", 1)[1] if "," in value else ""


def flash_no_group_selected():
    """Flash a danger-level message when a group type is chosen without a group."""
    flash("Select a group for the chosen group type.", "danger")


def flash_ip_version_mismatch():
    """
    Displays an error message when there is a mismatch between IP versions.

    This function flashes a danger-level message to notify the user that the IP version
    of a rule does not match the IP version of the associated group object.

    Returns:
        None
    """
    flash("IP version of rule must match IP version of group object.", "danger")
    return


def reorder_chain_rule_in_data(session, request):
    """
    Reorders a rule within a firewall chain by assigning it a new rule number.

    Args:
        session: The current session containing data directory and firewall name
        request: The HTTP request containing form data with the rule to reorder

    Form Parameters:
        reorder_rule: Comma-separated string containing "ip_version,chain,old_rule_number"
        new_rule_number: The desired new rule number to assign

    Returns:
        str: Concatenated ip_version and chain name on success
        None: If validation fails

    Validation:
    - Rule must have 3 components (ip_version, chain, old rule number)
    - New rule number must be different from old rule number
    - New rule number must be a valid integer between 1 and 999999

    If the new rule number is already in use, that rule — and any rules directly
    following it with no gap in between — are each shifted up by one to make room.
    """
    # Get user's data
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}')

    # Set local vars from posted form data
    rule = request.form["reorder_rule"].split(",")

    if len(rule) != 3:
        return None
    else:
        ip_version = rule[0]
        fw_chain = rule[1]
        old_rule_number = rule[2]
        new_rule_number = request.form["new_rule_number"].strip()

    chain = _get_chain(user_data, ip_version, fw_chain)
    if chain is None:
        return None

    # Build the map of rule number changes, shifting rules that are in the way
    try:
        renumber_map = build_renumber_map(
            chain["rule-order"], old_rule_number, new_rule_number
        )
    except ValueError as e:
        flash(str(e), "danger")
        return None

    # Apply the renumbering to the chain in user data
    apply_renumber_map(chain, chain, renumber_map)

    # Write user's data to file
    write_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}', user_data)

    flash(
        f"Renumbered rule {old_rule_number} to {new_rule_number} "
        f"in chain {ip_version}/{fw_chain}.",
        "success",
    )

    return f"{ip_version}{fw_chain}"


def move_chain_rule_in_data(session, request):
    """
    Moves a rule up or down within a firewall chain by swapping rule numbers.

    Args:
        session: The current session containing data directory and firewall name
        request: The HTTP request containing form data with the rule to move

    Form Parameters:
        move_rule: Comma-separated string containing "ip_version,chain,rule_number"
        direction: Either "up" (towards a lower rule number) or "down"

    Returns:
        str: Concatenated ip_version and chain name on success
        None: If validation fails

    The moved rule and its neighbour exchange rule numbers, so no other rule in
    the chain is affected.  Moving the first rule up, or the last rule down, does
    nothing.
    """
    # Get user's data
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}')

    # Set local vars from posted form data
    rule = request.form["move_rule"].split(",")

    if len(rule) != 3:
        return None
    else:
        ip_version = rule[0]
        fw_chain = rule[1]
        rule_number = rule[2]
        direction = request.form["direction"].strip()

    chain = _get_chain(user_data, ip_version, fw_chain)
    if chain is None:
        return None

    # Build the map that swaps this rule with its neighbour
    try:
        renumber_map = build_swap_map(chain["rule-order"], rule_number, direction)
    except ValueError as e:
        flash(str(e), "danger")
        return None

    # Rule is already at the top or bottom of the chain
    if not renumber_map:
        return f"{ip_version}{fw_chain}"

    # Apply the renumbering to the chain in user data
    apply_renumber_map(chain, chain, renumber_map)

    # Write user's data to file
    write_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}', user_data)

    flash(
        f"Moved rule {rule_number} {direction} in chain {ip_version}/{fw_chain}.",
        "success",
    )

    return f"{ip_version}{fw_chain}"


def toggle_chain_rule_logging_in_data(session, request):
    """
    Turns logging on or off for one chain rule (the Log column toggle).

    Form Parameters:
        toggle_rule: Comma-separated string containing "ip_version,chain,rule_number"

    Returns:
        str: Concatenated ip_version and chain name on success
        None: If validation fails
    """
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}')

    parts = request.form.get("toggle_rule", "").split(",")
    if len(parts) != 3:
        return None
    ip_version, fw_chain, rule_number = parts

    chain = _get_chain(user_data, ip_version, fw_chain)
    if chain is None or rule_number not in chain["rule-order"]:
        return None
    rule = chain.get(rule_number)
    if not isinstance(rule, dict):
        return None

    # Stored like the rule form does: the key is present only when on.
    if rule.pop("logging", None):
        state = "disabled"
    else:
        rule["logging"] = True
        state = "enabled"

    write_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}', user_data)

    flash(
        f"Logging {state} for rule {rule_number} in chain {ip_version}/{fw_chain}.",
        "success",
    )

    return f"{ip_version}{fw_chain}"


def resequence_chain_rules_in_data(session, request):
    """
    Resequences every rule in a firewall chain to 10, 20, 30, ...

    Args:
        session: The current session containing data directory and firewall name
        request: The HTTP request containing form data with the chain to resequence

    Form Parameters:
        chain: Comma-separated string containing "ip_version,chain"

    Returns:
        str: Concatenated ip_version and chain name on success
        None: If validation fails

    Relative rule order is preserved; only the rule numbers change.  This is used
    to restore gaps in a chain whose rule numbers have been used up.
    """
    # Get user's data
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}')

    # Set local vars from posted form data
    chain_parts = request.form["chain"].split(",")

    if len(chain_parts) != 2:
        return None
    else:
        ip_version = chain_parts[0]
        fw_chain = chain_parts[1]

    chain = _get_chain(user_data, ip_version, fw_chain)
    if chain is None:
        return None

    # Build the map of rule number changes
    try:
        renumber_map = build_resequence_map(chain["rule-order"], RESEQUENCE_STEP)
    except ValueError as e:
        flash(str(e), "danger")
        return None

    # Rules are already sequenced
    if not renumber_map:
        flash(
            f"Rules in chain {ip_version}/{fw_chain} are already sequenced by "
            f"{RESEQUENCE_STEP}.",
            "warning",
        )
        return f"{ip_version}{fw_chain}"

    # Apply the renumbering to the chain in user data
    apply_renumber_map(chain, chain, renumber_map)

    # Write user's data to file
    write_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}', user_data)

    flash(
        f"Resequenced rules in chain {ip_version}/{fw_chain} by {RESEQUENCE_STEP}.",
        "success",
    )

    return f"{ip_version}{fw_chain}"


def _get_chain(user_data, ip_version, fw_chain):
    """
    Returns the chain dict for the given ip version and chain name.

    Args:
        user_data: The user's firewall data
        ip_version: Either "ipv4" or "ipv6"
        fw_chain: Name of the chain

    Returns:
        dict: The chain, including its rule-order list
        None: If the chain does not exist or has no rule-order list
    """
    try:
        chain = user_data[ip_version]["chains"][fw_chain]
        chain["rule-order"]
    except (KeyError, TypeError):
        flash(f"Chain {ip_version}/{fw_chain} does not exist.", "danger")
        return None

    return chain


def chain_jump_references(user_data, ip_version, fw_chain):
    """
    The filter rules that jump to a chain: ["<hook> rule <n>", ...].

    Filter rules store their target as "fw_chain" and can only jump within
    their own IP version, so only that version's filters are searched.
    """
    refs = []
    filters = ((user_data or {}).get(ip_version) or {}).get("filters") or {}
    for hook, fw_filter in filters.items():
        if not isinstance(fw_filter, dict):
            continue
        for number, rule in (fw_filter.get("rules") or {}).items():
            if isinstance(rule, dict) and rule.get("fw_chain") == fw_chain:
                refs.append(f"{hook} rule {number}")
    return sorted(refs)


def delete_chain_from_data(session, request):
    """
    Deletes a whole chain (options and rules).

    Refused while any filter rule jumps to it: VyOS rejects a jump-target
    that does not exist, so the next push would fail. A mention in extra
    items does not block the delete but is warned about.

    Form data expected:
        chain: "<ip_version>,<chain name>"

    Returns:
        bool: True if the chain was deleted
    """
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}')

    ip_version, _, fw_chain = request.form["chain"].partition(",")
    if _get_chain(user_data, ip_version, fw_chain) is None:
        return False

    refs = chain_jump_references(user_data, ip_version, fw_chain)
    if refs:
        flash(
            f"Chain {ip_version}/{fw_chain} not deleted: {ip_version} filter "
            f"{', '.join(refs)} jump to it. Change or delete those rules first.",
            "danger",
        )
        return False

    del user_data[ip_version]["chains"][fw_chain]

    write_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}', user_data)

    flash(f"Chain {ip_version}/{fw_chain} deleted.", "success")
    extra = "\n".join(i for i in (user_data.get("extra-items") or []) if isinstance(i, str))
    if re.search(rf"(?<![\w-]){re.escape(fw_chain)}(?![\w-])", extra):
        flash(
            f"Extra items still mention {fw_chain}; check them before pushing.",
            "warning",
        )

    return True


def duplicate_chain_in_data(session, request):
    """
    Copies a chain, its options and every rule, under a new name in the same
    IP version. Group references stay valid because groups are per version.

    Form data expected:
        chain: "<ip_version>,<source chain name>"
        new_name: Name for the copy

    Returns:
        str: The new chain's name on success
        None: If the source is missing, or the new name is invalid or taken
    """
    user_data = read_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}')

    ip_version, _, fw_chain = request.form["chain"].partition(",")
    new_name = request.form.get("new_name", "").strip()

    source = _get_chain(user_data, ip_version, fw_chain)
    if source is None:
        return None
    if not valid_new_chain(ip_version, new_name):
        return None
    if new_name in user_data[ip_version]["chains"]:
        flash(f"Chain {ip_version}/{new_name} already exists.", "danger")
        return None

    user_data[ip_version]["chains"][new_name] = copy.deepcopy(source)

    write_user_data_file(f'{session["data_dir"]}/{session["firewall_name"]}', user_data)

    flash(f"Chain {ip_version}/{fw_chain} duplicated as {ip_version}/{new_name}.", "success")

    return new_name
