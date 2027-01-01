"""
Natural, case-insensitive ordering for the form dropdowns.

Registered as the Jinja filter ``natsort``: ``eth2`` sorts before ``eth10``
and ``lan`` next to ``LAN``. Lists such as ``[ip_version, name]`` (chains,
filters) sort element by element; dicts sort by ``attribute``.
"""

import re

_CHUNK = re.compile(r"(\d+)")


def natural_key(value):
    """Sort key: digit runs compare as numbers, text compares case-folded."""
    if isinstance(value, (list, tuple)):
        return tuple(natural_key(part) for part in value)
    text = "" if value is None else str(value)
    return tuple(
        (0, int(chunk), "") if chunk.isdigit() else (1, 0, chunk.casefold())
        for chunk in _CHUNK.split(text)
        if chunk
    )


def natsort(items, attribute=None):
    """Jinja filter: ``items`` naturally sorted, by ``attribute`` for dicts."""
    if attribute is None:
        return sorted(items or [], key=natural_key)
    return sorted(items or [], key=lambda item: natural_key(item.get(attribute)))
