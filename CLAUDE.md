# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

FW-GUI is a Flask web application for visually creating and managing VyOS firewall configurations. Users create firewall chains, filters, groups, interfaces, and flowtables through web forms, then push generated VyOS CLI commands to devices over SSH.

## Tech Stack

- **Backend:** Python 3.14+ / Flask / Waitress (WSGI)
- **Database:** MongoDB via PyMongo — firewall configs, user accounts (`users`), encrypted SSH keys (`keys`), the telemetry instance id (`instance`), and server-side sessions (all as of 3.0.0)
- **Auth:** Flask-Login + Flask-Bcrypt
- **Network:** Paramiko for all device connectivity (vbash script-template sessions); NAPALM/napalm-vyos removed in 4.2.6
- **Frontend:** Jinja2 templates + plain JavaScript (no jQuery as of 4.0.40) + CSS Grid/Flexbox. One stylesheet, `static/styles.css`, with dark and light themes as custom properties scoped by `data-theme` on `<html>` (dark before login); components use only those tokens. Templates have no page-local `<style>` blocks; shared Jinja macros live in `templates/_macros.html`
- **Package Manager:** uv (with uv.lock for deterministic builds)
- **Container:** Docker (Ubuntu 24.04 base, multi-arch ARM64/AMD64)

## Build & Development Commands

```bash
# Run locally (debug mode when FLASK_ENV=Development in .env)
python app.py

# Run tests
pytest

# Run security scan
bandit -c pyproject.toml -r .

# Docker builds (run bandit + pytest first, then buildx)
make local    # Local Docker image only
make dev      # Push to internal registry
make pubdev   # Push dev build to Docker Hub (manual only; PRs publish dev-{VERSION} + dev-latest to GHCR only via ci.yml)
make prod     # Push production build to Docker Hub (manual fallback)
# Releases: every push to master whose version has no release yet runs
# .github/workflows/publish.yml: tests, push {VERSION} + latest to GHCR and
# Docker Hub, then create GitHub release v{VERSION}

# Install dependencies
uv sync
```

## Architecture

### Application Entry Point

`app.py` (~1880 lines) is the monolithic Flask application. It defines:
- All route handlers (40+ endpoints)
- Flask app initialization, login manager, bcrypt setup
- Logging configuration (file + console)

### Package Modules (`package/`)

Each module handles a specific domain. Routes in `app.py` delegate to these functions:

| Module | Purpose |
|--------|---------|
| `auth_functions.py` | Login, registration, password change, version checking |
| `user_store.py` | MongoDB `users` collection: account lookup/create, password set, Flask-Login `User` |
| `admin_cli.py` | Shared helpers for the admin scripts in `scripts/` (`remove_users.py`, `reset_password.py`; shipped in the image, run by hand with `docker exec`): MongoDB connection from the environment then `.env`, and finding a user's Flask-Session documents (`_user_id` = `u:<username>`) |
| `user_migration.py` | One-shot pre-3.0.0 SQLite `auth.db` → MongoDB account migration (runs at startup) |
| `instance_id.py` | MongoDB `instance` collection: telemetry instance id, incl. adoption of the pre-3.0.0 `instance.id` file |
| `ssh_key_store.py` | MongoDB `keys` collection: Fernet-encrypted SSH keys, decrypt-and-stage, adoption of pre-3.0.0 `.key` files |
| `host_key_store.py` | SSH host key pinning (trust on first use) in each config's `system.host_key`; both SSH paths refuse a changed key |
| `data_file_functions.py` | MongoDB CRUD, backups (local + S3), file uploads, snapshots |
| `backup_scheduler.py` | Automatic weekly full backup: schedule document in the `instance` collection, atomic run claim, daemon thread, retention pruning |
| `chain_functions.py` | Chain and chain rule management (add/delete/reorder) |
| `filter_functions.py` | Filter and filter rule management (parallel to chains) |
| `rule_order_functions.py` | Shared rule renumbering logic (move up/down, renumber, resequence) used by chains and filters |
| `group_funtions.py` | Address/network/port/domain/MAC/interface groups |
| `interface_functions.py` | Network interface management |
| `flowtable_functions.py` | Flowtable configuration |
| `natural_sort.py` | `natsort` Jinja filter: natural, case-insensitive order for the form dropdowns (`eth2` before `eth10`); `[ip_version, name]` pairs element by element, dicts by `attribute` |
| `generate_config.py` | Converts data structures to VyOS CLI commands |
| `napalm_ssh_functions.py` | SSH connectivity (Paramiko only; the name is historical): config push, diffs, operational commands, config import fetch |
| `config_session.py` | View Diffs / Commit as one vbash configure session: line safety check, script builder (per-line markers, commit gated on no rejected line and real changes), output parser. VyOS exits 0 even for a rejected line, so errors come from the output |
| `diff_functions.py` | Configuration diff generation |
| `op_tables.py` | Splits operational command output into text and table segments (VyOS tabulate tables: header, dash-run line, rows; blank-first-column continuation lines) |
| `op_output.py` | Chooses the push page's view of operational output: a table view when it parses into tables, else raw text (`None`). In the `show firewall` view each rule the config logs gets a `log_key` (`graylog_logs.element_key`), so its LOG pill links to the Logs page when Graylog is set up |
| `op_firewall.py` | `show firewall` view: rulesets with numeric counters, nftables conditions condensed (states, group refs, jump target, log flag), matched to the selected config by IP version + chain/filter + rule number for descriptions. Also parses `show firewall <family> <name X / hook filter> detail` (vertical key/value blocks), the only output with VyOS's "Last Used" field; the view then adds a Last used column |
| `release_features.py` | VyOS rolling-release target per config (`system.vyos_release`): the `FEATURES` / `MILESTONES` tables, `enabled_features()` used by forms and `generate_config`, and the VyOS release page's read/save |
| `mongo_converter.py` | Legacy pre-1.4.0 JSON-to-MongoDB config migration (runs at startup) |
| `start_functions.py` | Getting started page: build-order progress for the selected config, and the quick-start starter config |
| `config_import.py` | Import a running firewall: `show configuration json` (full config or firewall subtree) → a new config document. Modelled paths map to fields, every other `set firewall` leaf goes to `extra-items` verbatim, and a self-check compares a render of the document (`generate_config.render_config`) with the device. Keeps only the firewall subtree and interface names/descriptions/addresses (`walk_interfaces`, shared with Pull Addresses via `interface_addresses_from_output`); the rest (keys, password hashes) is discarded, never logged |
| `set_merge.py` | Add set commands (Configurations page): pasted `set firewall ...` lines applied to an existing config the way VyOS would (single values replaced, group/state/flowtable-interface lists added to, partial lines edit one setting). The config's own commands plus the pasted ones are rebuilt into a VyOS JSON tree (quoted last token = value) and read by `config_import._Builder`; only touched elements, and within chains/filters only touched rules, are taken from the rebuild. Unmodelled firewall paths go to `extra-items`; other lines (`set system`, `delete`) are skipped |
| `mongo_admin.py` | MongoDB server version and feature compatibility version (FCV) for Admin Settings; raising the FCV to match the server before a major upgrade (docs/mongodb-upgrade.md) |
| `visualize_functions.py` | Visualize page model (`build_model`): filters/chains in drawing and rule order, group refs resolved to their store (address/network per family, other types shared under ipv4, legacy ipv6 copies honoured), orphan chains/groups/flowtables (extra-items mentions excluded), and the zone matrix verdicts with reasoning, using interface `addresses` (connected subnets; an interface without a static address is "everything not behind another interface") when present. Embedded as JSON; `static/visualize.js` only lays out and draws (packet flow, reference map, zone matrix, rule sankey). Read-only |
| `graylog_client.py` | Graylog REST client (token basic auth, TLS verify / insecure / custom CA, no redirects): count pivots and a newest-first `messages` search type via `/api/views/search/sync`, plus syslog source discovery. Failures become `GraylogError` with a user-safe message (never the token) |
| `graylog_logs.py` | Logs page model, pure: each chain/filter rule and default gets its expected VyOS log prefix (rules uncut; defaults cut `{hook}-{name}` to 19 chars), raw kernel lines parsed from the plain `message` text (no Graylog extractor needed; outer header only, IPv6 compressed), the query string validated and run (`run_query`). Also `visualize_hits` for the Visualize overlay (`/visualize/hits.json`, fetched on demand by `static/visualize.js`): exact counts per logged element, per chain and jump interface (`IN=`/`OUT=`) for the sankey, and per zone matrix cell by each line's in/out interface |
| `graylog_settings.py` | `system.graylog` on the config document: URL, Fernet-encrypted token (key derived from APP_SECRET_KEY, never shown again), syslog source (default: SSH hostname), TLS mode |
| `telemetry_functions.py` | Anonymous usage telemetry: instance check-ins (startup, login, heartbeat every 90-240 min) and diff/commit counters, posted on a background thread; never raises, so it cannot break a config push. Payload in docs/data-architecture.md §10 |
| `telemetry_collect.py` | Builds the anonymous deployment / bucketed size / feature-flag fields of the startup and heartbeat check-ins; every collector isolated and time-bounded |

Note: `group_funtions.py` has a typo in the filename — this is intentional/historical.

### Data Flow

```
HTTP Request → Flask route (app.py) → package function
  → read_user_data_file() [MongoDB read]
  → process/modify data
  → write_user_data_file() [MongoDB write]
  → render template or redirect
```

### Data Storage

- **MongoDB:** One collection per user/firewall config. Documents contain complete firewall configuration (chains, filters, groups, etc.) with IPv4/IPv6 root keys.
- **MongoDB `users` collection:** one document per account, `_id` = username, fields `email`, `password` (bcrypt hash, str), `disabled`, `theme` (`dark`/`light`; absent until the user picks one on the post-login chooser). Accounts are disabled, never deleted — deleting one frees the username, and the next registrant would inherit that username's collection and `data/<username>` directory. The exception is `scripts/remove_users.py` (shipped in the image, run by hand with `docker exec`), which removes an account together with its sessions, keys, collection and directory, so nothing is left to inherit. Pre-3.0.0 this was SQLite (`data/database/auth.db`); an upgraded install retains it as `auth.db.migrated` for rollback only.
- **MongoDB `instance` collection:** two fixed documents. `{_id: "instance_id", value: <uuid4>}` holds the anonymous telemetry id — pre-3.0.0 this was `data/database/instance.id`; the value is adopted on upgrade and the file retired as `instance.id.migrated`. `{_id: "backup_schedule", ...}` holds the automatic weekly backup's **entire configuration and state** (`enabled`, `day_of_week`, `hour`, `retention`, `poll_seconds`, `lease_seconds`, `next_run`, the claim fields and the last result) — there are no environment variables for it. The schedule shares this collection deliberately: a username is also a collection name, so a new collection would mean reserving another username. `users`, `sessions`, `instance` and `keys` are all rejected as usernames for that reason.
- **Imported configs:** `/import_config` writes a new config (never an existing one) with `origin: "import"`. Over SSH, `fetch_running_config` runs the fixed `show configuration json` (output never logged) with the probed host key enforced, and the import writes that key as the new config's pin (`host_key_store.pin_record`). The op-command allow-list still rejects pipes; filtering to the firewall subtree happens in Python.
- **Merged set commands:** `/set_commands_preview` shows what pasted `set firewall` commands would change in one of the user's configs and writes nothing; `/set_commands_apply` re-runs the merge, refuses if the stored config changed since the preview (digest), snapshots it (tag `before set import`), then writes. `origin` is left as it was.
- **SSH host key pins:** each firewall config document carries `system.host_key` (`host`, `type`, `key`, `pinned`). The first connection to a hostname/port pins the presented key; later connections must match or are refused before authentication. Changing hostname/port drops the pin; the push page shows the fingerprint and a reset button. Pre-3.1.0 no host key was checked (GHSA-64wj-4f9q-rwr7).
- **VyOS release target:** each firewall config document may carry `system.vyos_release` (`rolling`, `milestone` "YYYY-MM", `last_used_all`), set on the VyOS release page. If it is absent the config targets stable and is generated as before 4.1.0. A rolling feature is gated on `FEATURES[key]["since"] <= milestone`. To add a feature, add a `FEATURES` entry, plus a `MILESTONES` entry if its month is new; the dropdown lists only months where FW-GUI gained a feature. Per-rule flags (e.g. `last_used` on chain/filter rules) are stored whatever the release and emitted only while the feature is enabled.
- **MongoDB `keys` collection:** one document per SSH key, `_id` = `"<user>/<name>"`, ciphertext as BSON Binary. The Fernet key is generated at upload, shown to the user once and **never stored**, so the server holds a blob it cannot read. Decrypted keys are staged in the system temp dir, never under `data/`.
- **Graylog settings:** each firewall config document may carry `system.graylog` (`url`, `token_enc`, `source`, `tls`, `ca_pem`), set on the Graylog settings page and used by the Logs page (Deploy > Logs). The token is encrypted with a key derived from APP_SECRET_KEY and never rendered back. Only `timestamp`, `source` and `message` are read from Graylog, never extractor fields, so a plain syslog input is enough. Display only, never pushed. See docs/data-architecture.md.
- **Interface addresses:** each `interfaces[]` entry may carry `addresses` (CIDR strings and the `dhcp`/`dhcpv6` keywords), filled by the import, by **Pull Addresses** on the push page (`fetch_running_config` with the pinned key, output never logged; updates only existing interfaces) or by the interface form. Display only, like `type`: read by the Visualize zone matrix, never rendered into the pushed config.
- **Filesystem:** outputs only as of 3.0.0 — `data/log/app.log`, `data/backups/`, `data/mongo_dumps/` — plus retained pre-3.0.0 artifacts (`auth.db.migrated`, `instance.id.migrated`, `*.key.migrated`). No durable state and no secrets.

### Session State

Flask session stores `data_dir`, `firewall_name`, and `username`. Each user has isolated data directories under `data/`.

The push page also keeps `op_counters` in the session: the last `show firewall` packet counters per (config, command), at most 8 entries, so the next run can show each rule's change since then. Logging out discards them.

### Environment Configuration

Configured via `.env` file (loaded by python-dotenv). Key variables:
- `FLASK_ENV` — "Development" (debug) or "Production"
- `MONGODB_URI` / `MONGODB_DATABASE` — MongoDB connection (`MONGODB_DATABASE` defaults to `fwgui_database`)
- `MONGODB_USERS_COLLECTION` — Collection holding accounts (default `users`)
- `FWGUI_INSTANCE_ID` — Pins the telemetry instance id instead of reading it from MongoDB; used by CI
- `APP_SECRET_KEY` — Flask session secret
- `SESSION_TIMEOUT` — Minutes (default 120)
- `DISABLE_REGISTRATION` — Boolean to lock out new users
- `LOG_LEVEL` — DEBUG, INFO, WARNING, ERROR
- `BUCKET_NAME`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` — S3 backup config

The automatic weekly backup has **no environment variables** — enabled state, day, hour, retention, poll interval and claim lease all live on the `backup_schedule` document and are edited on the Admin Settings page. One source of truth on purpose: an env var and a stored value that disagreed would need a precedence rule, and whichever lost would look like a bug.

### Deployment

- **Docker Compose (basic):** `docker/docker-compose.basic.yml` — FW-GUI + MongoDB
- **Docker Compose (recommended):** `docker/docker-compose.recommended.yml` — adds Nginx Proxy Manager + MariaDB
- **Kubernetes:** Helm chart in `chart/fw-gui/`
- **Container runs as** `www-data` on port 8080, data volume at `/opt/fw-gui/data`

### Marketing website (`website/`)

The public site at https://fw-gui.com is a separate product in `website/`. The app demo runs at https://demo.fw-gui.com. The site is a Hugo static build served by `nginxinc/nginx-unprivileged` on port 8080, behind Nginx Proxy Manager. It is self-contained: own `Dockerfile` (build context `website/`), own `VERSION`, own image `ghcr.io/<owner>/fw-gui-website`, own workflows (`.github/workflows/website-ci.yml` on PRs, `website-publish.yml` on master, which pushes `{VERSION}` + `latest` and tags `website-v{VERSION}`, with no GitHub Release). The root `.dockerignore` excludes `website/` from the app image.

- Single page: `website/layouts/home.html` + `layouts/_partials/*`, text in `website/data/*.yaml`, styles in `website/assets/css/site.css` (the app's dark tokens), JS in `website/assets/js/site.js`. No inline scripts or styles: nginx sends a strict CSP.
- Contact form: no backend. It opens a prefilled `github.com/<repo>/issues/new?template=website-contact.md&title=…&body=…` URL. The `website` label comes from the template's frontmatter, because the `labels` URL parameter needs triage rights.
- Commands: `make -C website serve` (Hugo dev server in Docker), `make -C website build`, `make -C website image`, `make -C website smoke`.

## Testing

Tests live in `tests/` and use pytest with mongomock for MongoDB mocking. Run a single test file with:

```bash
pytest tests/test_auth_functions.py
```

Pytest configuration is in `pyproject.toml` (`-v -ra -q` flags).

## Version Management

Version is set in `pyproject.toml` under `[project] version`. The build script reads it and writes `v{VERSION}` to `.version`. Update `pyproject.toml` when bumping versions.

**The user chooses x and y; every commit increments z.** (Rule as of 3.5.0.)
- x (major) and y (minor) are set only by the user. Never change them on your own.
- Every commit increments z by one relative to its parent commit, docs-only commits included (e.g. 3.5.0 → 3.5.1 → 3.5.2). The bump goes in the same commit as the change.
- When the user sets a new x.y, the first commit at that version is x.y.0.
- Commit regularly in small, self-contained steps: one logical change per commit, with tests passing. Do not save work up into one large commit at the end.

A version bump touches exactly three files, kept in sync so a build does not produce a diff:
- `pyproject.toml` — `[project] version` (source of truth)
- `.version` — `v{VERSION}`
- `uv.lock` — the `fw-gui` package entry (run `uv lock` after editing `pyproject.toml`)

**The website is versioned separately** in `website/VERSION` (same x.y-by-the-user, +1 z rule):
- **Website files** are `website/**` plus the three files outside it that serve only the site: `.github/workflows/website-ci.yml`, `.github/workflows/website-publish.yml` and `.github/ISSUE_TEMPLATE/website-contact.md`. A commit that touches only website files bumps the website z only, not the app.
- A commit that touches anything else (app code, docs, other CI, root files such as this one) bumps the app z.
- A commit that touches both bumps both.
- Why: every app bump publishes an app release on merge (publish.yml). A website-only change must not ship an empty app release.

Leave "As of X" / "pre-X" references in comments and docs alone; they mark when a behavior changed, not the current version.
