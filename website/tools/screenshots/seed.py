"""
Seed a local FW-GUI with the fictional edge-fw-01 configuration for the
website screenshots.

    seed.py <base url> <username> <password>

Run it against a throwaway instance (its own MONGODB_DATABASE), never a
real one: it registers an account and imports a configuration. Prints the
session cookie for capture.mjs. Uses only the standard library.
"""

import http.cookiejar
import json
import pathlib
import re
import sys
import urllib.parse
import urllib.request

BASE, USER, PASSWORD = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3]
HERE = pathlib.Path(__file__).parent

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def get(path):
    with opener.open(BASE + path) as r:
        return r.read().decode()


def post(path, fields, page=None):
    token = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', get(page or path))
    data = dict(fields, csrf_token=token.group(1) if token else "")
    req = urllib.request.Request(BASE + path, urllib.parse.urlencode(data).encode())
    with opener.open(req) as r:
        return r.read().decode()


post("/user_registration", {"username": USER, "email": f"{USER}@example.com", "password": PASSWORD, "confirm_password": PASSWORD})
post("/user_login", {"username": USER, "password": PASSWORD})
post("/choose_theme", {"theme": "dark"})

fixture = (HERE / "edge-fw-01.json").read_text()
report = post("/import_config", {"config_name": "edge-fw-01", "source": "text", "config_json": fixture}, page="/configurations")
(HERE / ".import_report.html").write_text(report)
print("import:", "ok" if "Import report" in report or "imported" in report.lower() else "check .import_report.html", file=sys.stderr)

# Interface types, for the colour coding (an import brings names,
# descriptions and addresses, not types).
TYPES = {"eth0": ("public_wan", "", ""), "eth1": ("lan", "", ""), "eth2": ("dmz", "", ""),
         "eth3": ("custom", "Guest", "pink"), "wg0": ("custom", "VPN", "blue")}
ifs = json.loads(fixture)["interfaces"]
for kind in ("ethernet", "wireguard"):
    for name, conf in ifs[kind].items():
        t, label, color = TYPES[name]
        post("/interface_add", {"type": "add", "interface_name": name, "interface_desc": conf["description"], "interface_type": t,
                                "type_label": label, "type_color": color,
                                "interface_addresses": ", ".join(conf["address"])}, page="/interface_add")

# A second, Quick start configuration so the Configurations page has more than one.
post("/quick_start", {"config_name": "branch-office", "wan_interface": "eth0", "lan_interface": "eth1",
                      "accept_responsibility": "on", "allow_wan_ping": "on"}, page="/start")

# Back to edge-fw-01, with a couple of snapshots.
post("/select_firewall_config", {"file": "edge-fw-01"}, page="/configurations")
post("/snapshot_create", {}, page="/snapshots")
post("/snapshot_create", {}, page="/snapshots")
# A (fictional) device address, so the push page shows its connection form.
post("/configuration_hostname_add", {"hostname": "fw01.example.net", "port": "22"}, page="/configuration_hostname_add")

print(json.dumps({c.name: c.value for c in jar}))
