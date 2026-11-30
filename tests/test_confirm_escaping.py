"""
Tests that names never reach JavaScript through an inline handler.

Inside an onclick/onsubmit attribute the browser decodes &#39; back to '
before running the code, so HTML escaping does not protect a name there: a
chain called x');alert(1);(' ran script from the Resequence button. Confirms
now use data-confirm (static/confirm.js), where a name is only text.

Covers: no template interpolates into an inline event handler, the chain
        view's buttons with a hostile chain name, basic_page loads confirm.js
"""

import pathlib
import re

from tests.test_chain_filter_edit import store  # noqa: F401  (fixture)

TEMPLATES = pathlib.Path(__file__).resolve().parent.parent / "templates"
HANDLER = re.compile(r"""\son[a-z]+\s*=\s*("[^"]*"|'[^']*')""", re.I)


def test_no_template_interpolates_into_an_event_handler():
    offenders = []
    for path in sorted(TEMPLATES.glob("*.html")):
        for match in HANDLER.finditer(path.read_text()):
            if "{{" in match.group(1) or "{%" in match.group(1):
                offenders.append(f"{path.name}: {match.group(0)[:80]}")
    assert offenders == []


def test_basic_page_loads_confirm_script():
    assert "confirm.js" in (TEMPLATES / "basic_page.html").read_text()


def test_hostile_chain_name_stays_text(auth_client, store):  # noqa: F811
    evil = "x');alert(1);('"
    store.data["ipv4"]["chains"][evil] = {
        "rule-order": [],
        "default": {"description": "", "default_action": "drop", "default_logging": False},
    }
    body = auth_client.get("/chain_view").get_data(as_text=True)
    assert "alert(1);(" in body  # rendered, but only as escaped text
    assert "x&#39;);alert(1);(&#39;" in body
    assert "onclick=\"return confirm" not in body
    assert 'data-confirm="Renumber all rules in x&#39;);alert(1);(&#39; to' in body
