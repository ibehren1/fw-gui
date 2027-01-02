![GitHub Release](https://img.shields.io/github/v/release/ibehren1/fw-gui)

[!["Buy Me A Coffee"](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/ibehren1)  
Tell me how you are using FW-GUI! [File a Usage Report](https://github.com/ibehren1/fw-gui/issues/new?assignees=ibehren1&labels=Usage+Information&projects=&template=report-usage-information.md&title=Report+Usage+Information)


# FW-GUI for use with VyOS

**Website:** [fw-gui.com](https://fw-gui.com) · **Try it:** [demo.fw-gui.com](https://demo.fw-gui.com)

### Disclaimer
The FW-GUI project is not affiliated with VyOS in any way.  It is a wholly separate project to build a community tool that helps to visually build and manage firewall specific configurations for VyOS firewalls.  This project is not owned by VyOS.io, or Sentrium S.L., nor does it seek to appear to be an official project, product or partner of the aforementioned.

FW-GUI is developed and maintained by [@ibehren1](https://www.github.com/ibehren1).  
Copyright © 2023-2027 Isaac Behrens. All rights reserved.

## What's new in 4.4

- **Firewall logs from Graylog.** Point a configuration at the Graylog instance your firewall sends syslog to, and the new **Deploy → Logs** page shows the hits on each rule and default action that has logging on, for example what is hitting a chain's default drop. It also shows the newest log lines, the top sources, destinations and ports, and anything the firewall logs that this configuration does not explain. FW-GUI reads only the raw syslog message, so no Graylog extractor or pipeline is needed. See [Firewall logs from Graylog](#firewall-logs-from-graylog).
- **Log hits on Visualize.** With Graylog set up, a **Log hits** selector on the Visualize page adds real traffic to all four pictures. The rule sankey is sized by hits, the packet flow and reference map show hits per rule and chain, and the zone matrix shows the drops and accepts seen between each pair of interfaces.
- **Add set commands to a configuration.** Paste `set firewall ...` commands into an existing configuration. They are applied the way VyOS would apply them, you preview the changes first, and the configuration is snapshotted before they are saved. See [Adding set commands to a configuration](#adding-set-commands-to-a-configuration).

## What's new in 4.3

- **See your firewall as a picture.** The new **Visualize** page draws the selected configuration four ways:
  - a **packet flow**: interfaces down the middle, inbound rules, chains and groups to the right, outbound ones to the left, with animated packets landing on rules;
  - a **reference map** that picks out chains nothing jumps to and groups no rule uses;
  - a **zone matrix** showing who can talk to whom;
  - a **rule sankey**.

  You can filter by interface type, hover to trace a path, click for details and a link to edit, fold rule boxes, and download any picture as SVG. See [Visualizing a configuration](#visualizing-a-configuration).
- **Interface addresses.** The import now keeps each interface's addresses, a new **Pull Addresses** button on the push page reads them from the firewall, and the interface form can set them. The zone matrix uses them to tell which networks sit behind each interface. They are never pushed.
- **Fuller release notes.** Each GitHub release now carries the merged pull request's description, the image to pull, and every commit since the last release.

## What's new in 4.2

- **Bring your existing firewall into FW-GUI.** Import the configuration of a running VyOS firewall, either straight over **SSH** or by **copying and pasting** (or uploading) the output of `show configuration json`. No more rebuilding every group, chain and filter by hand. See [Importing an existing firewall](#importing-an-existing-firewall).
- **Clearer, safer pushes.** View Diffs and Commit now run in a single VyOS configure session. If the firewall rejects a line, you see that line and VyOS's own message, and nothing is committed. A commit only reports success once the firewall shows nothing left uncommitted.
- **Lighter install.** NAPALM and its multi-vendor libraries are gone (25 fewer packages); every connection to the firewall uses the same SSH path, with the pinned host key enforced in one place.

## FW-GUI for Managing Firewall Rule Configurations on VyOS Firewalls

The web-based FW-GUI allows the user to visually:
- **Import an existing firewall's configuration** over SSH or by copy/paste of `show configuration json` output, so a firewall you already run can be managed in FW-GUI straight away ([details](#importing-an-existing-firewall))
- Get started quickly: a **Getting started** page shows the build order (interfaces, groups, chains, filters, extra configuration, deploy) and how far the selected configuration has got, and **Quick start** creates a ready-made WAN/LAN policy for IPv4 and IPv6 that allows all outbound and blocks all inbound
- Create and manage interfaces, colour-coded by type (Public WAN, Private WAN, LAN, DMZ, or a custom label and colour), with their addresses (imported, pulled from the firewall, or typed in) for the Visualize zone matrix
- Create and manage group objects (address, network, port, MAC, domain and interface groups)
- Create and manage firewall chains and filters, shown as compact rule tables with each chain's or filter's default action as its last row
- Match traffic in a chain rule by its inbound or outbound interface, or by an interface group
- See a group's type and values by hovering over it in a rule
- **Visualize** a configuration as a packet-flow diagram, a reference map, a zone matrix (who can talk to whom) or a rule sankey, and download it as SVG ([details](#visualizing-a-configuration))
- Create and manage flowtables
- Manage multiple firewall configurations: create, rename, import/export (JSON) and delete them on the **Configurations** page
- **Add set commands** to an existing configuration, with a preview of the changes and a snapshot first ([details](#adding-set-commands-to-a-configuration))
- See which rules your traffic actually hits, from the firewall's logs in **Graylog** ([details](#firewall-logs-from-graylog))
- Create and compare (diff) snapshots of firewall configurations
- Create, tag (with a note describing why it was taken), load and delete snapshots on the **Snapshots** page
- Loading a snapshot automatically snapshots the working copy first (tagged "auto-snapshot before reloading snapshot"), so nothing is lost
- Push the created policy configurations to the firewall(s) via SSH from the web interface, with a password or a stored SSH key, and the firewall's SSH host key pinned on first use
- See exactly what a push would change (View Diffs) before committing; rejected lines are reported with the firewall's own error message
- Run operational `show` commands from the push page; tabular output becomes sortable tables, and `show firewall` is shown per rule with packet counts, the change since the last run and each rule's description
- Download the generated VyOS configuration (`.cfg`)
- Work in a dark or light theme, chosen at first login and switchable from the top bar

(FW-GUI only manages configurations under 'set firewall' in the command line syntax.)

![](images/fw-gui-usage-diagram.png)

## Documentation

- [Data Architecture](docs/data-architecture.md) — how FW-GUI stores and moves data: MongoDB config/snapshot model, MongoDB-backed authentication (SQLite before 3.0.0), session store, filesystem layout, backups, and data flow (with diagrams).
- [SSH, Password, Key & Cookie Handling](docs/ssh-credential-handling.md) — how SSH connectivity, passwords, keys, and cookies are stored, used, and disposed of (with diagrams).
- [MongoDB Restore Procedure](docs/mongodb-restore-procedure.md) — how to restore a MongoDB dump into a running `mongodb` container (with diagram).
- [MongoDB Major-Version Upgrade](docs/mongodb-upgrade.md) — why `mongo:latest` can stop an existing install from starting, and how to upgrade one major at a time using the feature compatibility version (with diagram).

## VyOS Release Support

| VyOS Release   | FW-GUI Testing | FW-GUI Support (no SLA) |
|----------------|----------------------------|----------------|
| VyOS 1.3.x Equuleus | - Untested | - No support (do not open issues) |
| VyOS 1.4.x Sagitta | - Designed for 1.4 and heavily tested in 2024.<br> - No known issues but no longer tested due to VyOS closed release versions. | - Open [GitHub issues](https://github.com/ibehren1/fw-gui/issues/new/choose) for errors.<br> - Best effort support on old build from July 2024. |
| VyOS 1.5.x Circinus<br>(rolling release) | - Minimal testing but no known issues. | - Open [GitHub issues](https://github.com/ibehren1/fw-gui/issues/new/choose) for errors.<br> - Issues may be deprioritized due to unstable daily build status.
| **VyOS 1.5 Stream**<br>(latest release) | - Minimal testing but no known issues.<br>- Current target version for development and testing. | - Open [GitHub issues](https://github.com/ibehren1/fw-gui/issues/new/choose) for errors.<br>- Current quarterly stream release is where testing/fixes will be targeted.

| Status | | |
| - | - | - |
| Source Code | ![](https://status.behrenshome.com/api/v1/endpoints/web---fw-gui_github---https:--github-com-ibehren1-fw-gui/health/badge.svg) | [https://github.com/ibehren1/fw-gui](https://github.com/ibehren1/fw-gui)  |
| GitHub Container Registry | | [https://github.com/ibehren1/fw-gui/pkgs/container/fw-gui](https://github.com/ibehren1/fw-gui/pkgs/container/fw-gui) |
| Docker Hub | ![](https://status.behrenshome.com/api/v1/endpoints/web---fw-gui_dockerhub---https:--hub-docker-com-repository-docker-ibehren1-fw-gui-general/health/badge.svg) | [https://hub.docker.com/repository/docker/ibehren1/fw-gui/general](https://hub.docker.com/repository/docker/ibehren1/fw-gui/general)  |
| Website | ![](https://status.behrenshome.com/api/v1/endpoints/web---fw-gui_fw-gui---https:--fw-gui-com/health/badge.svg) | [https://fw-gui.com](https://fw-gui.com) |
| Working Demo | ![](https://status.behrenshome.com/api/v1/endpoints/web---fw-gui_fw-gui-demo---https:--demo-fw-gui-com/health/badge.svg) | [https://demo.fw-gui.com](https://demo.fw-gui.com) (register an account to try it) |

### Rolling release features

Some VyOS features reach the rolling (daily) builds well before a stable release. To use them, open **VyOS release** in the sidebar for a configuration, turn on **Target a VyOS rolling release**, and choose the oldest rolling build you run. Each choice in the list names the features it enables. Configurations that leave rolling off target stable and generate exactly the same commands as before.

| Rolling build | Feature | What FW-GUI adds |
|---------------|---------|------------------|
| Aug 2026+ | Rule last-used tracking ([T8221](https://vyos.dev/T8221)) | A **Track last used** option on chain and filter rules, plus a switch on the VyOS release page that applies it to every rule. Generates `set firewall ... rule N last-used`, after which `show firewall ... detail` reports when each rule last matched. Run e.g. `show firewall ipv4 name WAN_LOCAL detail` or `show firewall ipv4 forward filter detail` from the push page to get a sortable **Last used** column. |

Rule settings for a rolling feature are kept if you switch back to stable or pick an earlier build. They are just not generated, because a stable release would reject them.

### Recommended Usage

Deploy via Docker on a server/VM that will be used to manage multiple VyOS Firewall instances.  Use [Nginx Proxy Manager](https://nginxproxymanager.com/) (also via Docker) on the same host to provide LetsEncrypt TLS encryption between client (web browser) and FW-GUI. Recommend adding `proxy_read_timeout 30m;` as a custom Nginx configuration.

![images](./images/nginx_custom_config.png)

See [Deployment](#deployment) section below for configuration commands.

### Known Issue

When deployed behind HAProxy (VyOS load-balancing reverse-proxy) timeouts can prevent diffs and commits for firewalls with large configurations.  Issue is not observed connecting directly to app when hosted in Docker or behind Nginx proxy.

Resolution: TBD

## Importing an existing firewall

Already running a VyOS firewall? Import its configuration instead of rebuilding it. Open **Configurations → Import from firewall** (also linked from **Getting started**), give the new configuration a name, and pick one of two ways:

**Over SSH.** Enter the firewall's hostname or IP, SSH port, username, and either the password or one of your stored SSH keys (with its key). FW-GUI connects, runs `show configuration json`, and builds the new configuration from it. The firewall's SSH host key is pinned to the new configuration, exactly as on a first push, and its hostname and port are filled in so it is ready to deploy.

**By copy and paste (or upload).** On the firewall, run:

```
show configuration json
```

and paste the output into the form, or save it to a file and upload it. The whole configuration or just its firewall part (for example `show configuration json | jq .firewall`) both work. This is handy for a firewall FW-GUI cannot reach, or for a saved copy.

What you get:

- Groups, chains, input/forward/output filters, flowtables and interfaces (with their descriptions and addresses, VLANs included) become normal, editable FW-GUI objects. Interface addresses are used only by [Visualize](#visualizing-a-configuration) and are never pushed.
- Anything FW-GUI has no field for (for example `global-options`, ICMP types or TCP flags on a rule) is kept verbatim under **Extra configuration**, so a push sends it back unchanged.
- An **import report** lists what was imported, what went to extra configuration, any warnings, and a check that a push of the new configuration would send exactly the firewall's current rules.
- If the firewall's rules use `last-used`, the configuration is set to target the VyOS rolling release that supports it.

The import always creates a **new** configuration; it never changes an existing one or the firewall. Only the firewall rules and interface names, descriptions and addresses are kept: the rest of the device configuration, including keys and password hashes, is discarded and never stored or logged. A good first step after importing is **View Diffs** on the push page, which should report no changes.

## Adding set commands to a configuration

**Configurations → Add set commands** applies `set firewall ...` commands to one of your existing configurations. They can come from another firewall (`show configuration commands | match firewall`), from documentation, or be typed by hand.

- The commands are applied the way VyOS would apply them on top of the configuration. A setting is replaced, a group gains the value, and a partial line such as `set firewall ipv4 name WAN_IN rule 10 log` changes only that rule.
- Rules, chains and groups the commands do not mention are left exactly as they are.
- Interface matches on chain rules that an older version kept as extra configuration move into the rule when you paste them again.
- Firewall settings FW-GUI has no field for go to **Extra configuration**, as with the import. Interfaces named by new rules are added to the Interfaces page (names only).
- Only `set firewall` lines are applied. Other lines (`set system ...`, `delete ...`) are listed as skipped.

**Preview changes** shows what would be added and changed, and the exact set commands a push would gain or lose. Nothing is saved until you click **Apply**. Apply first takes a snapshot of the configuration (tagged "before set import"), so you can undo the change from **Snapshots**. If the configuration was edited after the preview, Apply refuses and asks you to review again.

## Firewall logs from Graylog

If your VyOS firewall sends its syslog to [Graylog](https://graylog.org/), FW-GUI can show what its logged rules are matching.

1. In Chains and Filters, turn on logging for the rules and default actions you care about (for example a chain's default drop), and push.
2. Open **Deploy → Logs → Graylog settings** and enter:
   - the Graylog URL and an access token for a user that can search the firewall's messages;
   - the firewall's syslog source (normally its VyOS host-name). **Test connection** lists the sources sending firewall logs.
   - The TLS check: verify, use a custom CA, or skip it for a self-signed certificate.

   Settings are per configuration. The token is stored encrypted and never shown again.
3. **Deploy → Logs** then shows, for a window from 15 minutes to 7 days:
   - the hits on each logged rule and default action;
   - the newest 1000 log lines, mapped back to their rule;
   - the top sources, destinations and ports;
   - log prefixes the firewall writes that this configuration does not explain.

   You can filter by action, rule or chain, source and destination IP, and port. Each chain and filter also has a **Logs** button.

FW-GUI reads only each message's text, timestamp and source, so a plain syslog input is enough: no extractor or pipeline is needed. Graylog 5.x to 7.x is supported. On the **Visualize** page, the **Log hits** selector adds the same counts to the pictures.

## Visualizing a configuration

A rule list tells you what each rule says; a picture tells you what the whole firewall does. **Build → Visualize** draws the selected configuration four ways, from the same data the push uses. It only reads the configuration: nothing on the page changes anything.

![Visualize: packet flow, with animated packets landing on chain rules](./images/fw-gui_visualize.gif)

### The four views

**Packet flow:** what happens to a packet.
- The interfaces, in their type colours, run down the middle.
- To the right are the **inbound** rules: `input`, and `forward` rules that match an inbound interface. Each rule points at the chain it jumps to; each chain lists its rules and default action, and points at the groups those rules use.
- To the left, mirrored, are the **outbound** rules: `forward` rules that match an outbound interface, and the `output` filter, with their own chains and groups.
- A chain or group used from both sides is drawn on both. A configuration with no outbound rules shows only the right half.
- Offload rules point at their flowtable. Disabled rules are faded.
- Animated packets start on an interface and run out through its rules into a chain. There they land on one of the chain's rules, or its default, picked at random on every trip, and the row flashes.

**Reference map:** what depends on what.
- The same objects without the rule rows, in the same layout: interfaces in the middle, inbound to the right, outbound to the left.
- Anything outlined in orange is worth a look before you clean up or delete:
  - a chain no filter rule jumps to;
  - a group no rule uses;
  - a name a rule refers to that doesn't exist.
- A chain or group that only extra configuration mentions doesn't count as unused.

**Zone matrix:** who can talk to whom.
- One row for each interface traffic arrives on, plus the router itself; one column for each destination.
- Each cell says **Open**, **Limited** (with the services allowed), **Replies only** or **Blocked**, and which chain decides.
- Click a cell for the rule-by-rule reasoning and what it had to assume.

**Rule sankey:** where the rules end up.
- Interfaces flow into the chains they jump to, then split by what the rules do: accept, drop, reject or offload.
- Band widths count rules, not traffic.

### Controls

- **IPv4 / IPv6** switches the address family.
- **The interface type buttons** (All, Public WAN, LAN, DMZ, your custom types, Unassigned) show only that type's interfaces and the rules, chains, groups and flowtables they reach. In the zone matrix they keep that type's rows.
- **Hover** anything to light up everything it connects to. **Click** it for details and a link to the page that edits it.
- **The caret** on a filter, chain or flowtable box (packet flow) folds it to its header, keeping the rule count, the default action and its links. **Collapse all** / **Expand all** fold every box. Folding is remembered while the tab is open.
- **Animate packets** switches the animation on and off. It starts off if your system asks for reduced motion.
- **Fit to width** scales wide pictures to the window. Untick it to see them at full size and scroll.
- **Download SVG** saves the packet flow, reference map or sankey as a standalone image in the current theme's colours. **Print** prints just the picture.
- **The URL** keeps the view, family and type (for example `/visualize#zones-ipv4~lan`), so you can bookmark or share a view.

### Interface addresses and the zone matrix

The zone matrix is most accurate when FW-GUI knows each interface's **addresses**, so it can tell which networks sit behind it:
- A rule limited to an address or group that can't reach an interface is skipped for it.
- A chain rule that matches an inbound or outbound interface is skipped for every other interface.
- A rule whose limit covers an interface's whole subnet decides for it. That's why a "drop to `LAN_NETS`" rule shows the DMZ → LAN cell as blocked.
- An interface with no static address, such as a DHCP or PPPoE WAN, stands for everything not behind another interface.

Addresses come from three places:
- **Import from firewall** keeps them.
- **Pull Addresses** on the push page reads them from the firewall over the same SSH connection as a push, with the host key checked. It changes nothing on the device.
- The **Addresses** field on the interface form.

Like the interface type, addresses are for display only and are never pushed.

Without addresses, or where a limit covers only part of a subnet, a limited rule counts as applying to some traffic: limited accepts are listed as services and limited drops as exceptions. Only connected subnets are known, not networks reached through static routes or a VPN.

## Committing to the Firewall

Connections to the firewall are made over SSH, running the generated commands in a VyOS configure session.  View Diffs always discards the session.  Commit commits and saves only if the firewall accepted every line and the commit fully applied; otherwise it reports each rejected line, or the commit error, with the firewall's message, and nothing is committed.

You can log in with a password or with an SSH key.  To use a key, upload the private key file (ending in `.key`) with **Import / export** on the Configurations page; FW-GUI encrypts it and shows you its encryption key **once**.  Keep that key: on the push page you choose the stored SSH key and enter its encryption key in the password field.  FW-GUI never stores the encryption key, so it cannot read your SSH key without you.

The first connection to a firewall pins its SSH host key, and the push page shows its fingerprint.  A later connection presenting a different key is refused before any credentials are sent; if the key changed legitimately (for example after a reinstall), reset the pin on the push page.

Pushes merge configurations (changes with existing) rather than replacing them.  As such, by default, if you remove an item from the config and push, it will not be removed from the firewall as the configs are merged.  To work around this, the View Diffs and Commit interface has the option to preface the firewall configuration with a 'delete firewall' command.  This causes the configuration to remove all firewall configuration and then add the specified configuration settings so that the net configuration is a replacement of the existing configuration.  You will __NOT__ want to use this feature unless you are managing __ALL__ firewall configurations via the GUI.

![images](./images/commit.png)

## Initial Login

There is no initial username and password.  After starting the application, use the "Register as a new user" link to create your username and password.  Once you have registered your user(s), you can disable user registration by updating the environment variable in Docker configuration to `DISABLE_REGISTRATION=True`. Doing this will remove the link to the registration page and stop any POSTS to the route /user_registration from being processed.  This can be reenabled anytime you need to setup users.

The first time you log in you are asked to choose a dark or light theme; it is saved to your account and can be changed at any time from the top bar.  You then land on the **Getting started** page: open or create a configuration, use **Quick start**, or import an existing firewall's configuration, and follow the build order from there.

### The example configuration

Every new account starts with a configuration named **example**: a worked six-zone network that uses every FW-GUI feature (all group types, input/forward/output filters, inbound and outbound jumps, a chain rule that matches an interface group, a flowtable with an offload rule, extra configuration, interface types and addresses, and rules that are disabled, logged or marked for last-used). Open **Visualize** on it to see the policy.

| Zone | Interface | IPv4 / IPv6 | May reach |
|------|-----------|-------------|-----------|
| WAN | eth0 | DHCP / DHCPv6 | Web (80, 443) on the DMZ web servers; WireGuard (51820/udp) on the firewall |
| DMZ | eth1 | 10.10.10.0/24, 2001:db8:100:10::/64 | The database and DNS on the Server LAN; web and NTP out |
| Server LAN | eth2 | 10.20.20.0/24, 2001:db8:100:20::/64 | The internet; the automation hub may reach IoT |
| Home LAN | eth3 | 10.30.30.0/24, 2001:db8:100:30::/64 | DNS, file shares, web apps (and SSH from admin MAC addresses) on the Server LAN; the DMZ web servers; IoT; the internet |
| IoT LAN | eth4 | 10.40.40.0/24, 2001:db8:100:40::/64 | DNS and MQTT on the Server LAN; HTTPS to its vendor cloud (domain group) only |
| Guest LAN | eth5 | 10.50.50.0/24, 2001:db8:100:50::/64 | The internet only. Everything private is rejected, and nothing may open a connection into it |
| VPN | wg0 | 10.99.99.0/24, 2001:db8:100:99::/64 | The Server LAN and the Home LAN only |

The firewall itself accepts only what each zone needs (DHCP, NTP, ping, admin SSH from Home and the VPN). Guests must be handed a public DNS server, since they cannot reach the internal one. The addresses, MAC addresses and domains are placeholders: change them, and add the interfaces, NAT (destination NAT for the DMZ web servers) and WireGuard peers on the firewall, before using it.

Configurations generated by FW-GUI, including Quick start, are a starting point and not security advice.  You are responsible for reviewing and testing any configuration before deploying it, and deploying it is at your own risk (FW-GUI is provided as-is under the MIT License).

Admin Settings covers backups and MongoDB status.  There is no user management yet: accounts are created through registration.

### Resetting a forgotten password

A server admin can give a user a new random password with `scripts/reset_password.py`, run inside the container (it uses the MongoDB settings the container was started with):

```bash
docker exec -it fw-gui .venv/bin/python scripts/reset_password.py alice
```

It prints the new password once (16 characters with no look-alikes; `--length` for longer) and logs the user out of any open sessions. Nothing else records the password, so pass it to the user over a safe channel and have them change it under **Change Password**. A disabled account stays disabled.

### Removing users (e.g. resetting a demo)

The app never deletes an account, only disables it. To wipe accounts completely, for example on a public demo, run `scripts/remove_users.py` inside the container. It uses the MongoDB settings the container was started with. For each user it removes their sessions, account, SSH keys, configurations with their snapshots, and `data/<username>` directory. It is a dry run unless you add `--yes`:

```bash
docker exec -it fw-gui .venv/bin/python scripts/remove_users.py --all --keep admin         # show what would go
docker exec -it fw-gui .venv/bin/python scripts/remove_users.py --all --keep admin --yes   # remove it
docker exec -it fw-gui .venv/bin/python scripts/remove_users.py --user alice --user bob --yes
```

`--orphans` also removes configuration collections and data directories that belong to no account (`--orphans-only` removes just those). Full backups in `data/backups`, the telemetry id and the backup schedule are left alone. On Kubernetes use `kubectl exec -it <pod> -- .venv/bin/python scripts/remove_users.py ...`.

## Backups

You can provide an Amazon S3 bucket name and user credentials as environment variables to enable offsite storage of backups in the S3 bucket.  Backups are created in the Admin Settings page.  Backups are always kept locally and uploaded if the S3 settings are provided.  __Only Amazon S3 is supported.__

Access to the backup files is not provided via the web interface as it contains configurations of all users.  Access to the backup is on the Docker host in the FW-GUI volume or via the S3 bucket (if configured).

### Automatic weekly backups

As of 3.0.0 FW-GUI can take the full backup on its own, once a week, without anyone clicking the button.  It is **off until you switch it on**, and everything about it is configured on the Admin Settings page:

| Setting | Default | Purpose |
|---------|---------|---------|
| Run a full backup automatically every week | off | Whether the schedule runs at all. |
| Day | Sundays | Day of the run. |
| Hour (UTC) | 03:00 | Hour of the run.  **UTC**, so it does not shift with daylight saving. |
| Backups to keep | 4 | How many archives and MongoDB dumps to keep.  Four *weekly* backups, so about a month.  `0` never deletes anything. |

**There are no environment variables for any of this.**  The settings are stored in MongoDB, so they survive a restart, a container replacement and a redeploy, and a change takes effect immediately without one.  The same page shows the current schedule, the last run and its result, and the next run.

**Scheduled runs delete old backups; manual ones never do.**  This is deliberate: before 3.0.0 nothing in FW-GUI removed a backup or a MongoDB dump, and because every archive re-includes every retained dump, the archives grew without bound.  After each scheduled run only the newest N archives and dumps are kept.  When you save the settings the page tells you exactly how many old files the next run will remove, so an install that has accumulated years of them is not surprised.  Set **Backups to keep** to `0` to schedule backups without ever deleting anything — but note that nothing then bounds the size of the data directory.

Nothing is ever deleted from S3.  Offsite copies exist to survive mistakes made on the host, so the app does not prune them — use an [S3 lifecycle rule](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lifecycle-mgmt.html) on the `fw-gui/backups/` prefix if you want them expired.

A missed window is caught up once, not once per week missed: an instance that was switched off for a month takes one backup shortly after it starts again, then returns to its normal schedule.  Running more than one replica is safe — each claims the run atomically in MongoDB, so exactly one of them backs up.

There is still no automated restore.  Retrieving an archive, and restoring a MongoDB dump from it, remains a manual operation on the host or from S3 — see the [MongoDB Restore Procedure](docs/mongodb-restore-procedure.md).

### MongoDB upgrades

An existing MongoDB install can only move up **one major version at a time**, and only after its *feature compatibility version* (FCV) has been raised to match the version it runs.  The compose files pin `image: mongo:8` for that reason: with `mongo:latest` a pull can skip a major and leave MongoDB unable to start.  **Admin Settings → MongoDB** shows the server version and FCV, says whether the install is ready for the next major, and can raise the FCV (taking a full backup first).  The full procedure is in [MongoDB Major-Version Upgrade](docs/mongodb-upgrade.md).

## Telemetry

FW-GUI reports anonymous usage to `telemetry.fw-gui.com` so the developer can see how many installs exist, which versions are in use and how FW-GUI is deployed.  It is sent in the background and never affects the app if the server is unreachable.

- **Each install** is identified by a random UUID generated on first start (stored in MongoDB), not by anything about you.
- **At startup and every 90 to 240 minutes:** the FW-GUI version; how it is deployed (Docker, Kubernetes or from source), CPU architecture, Python and MongoDB versions; the number of accounts, configurations and rules **in ranges** (e.g. `2-5`), never exact; and yes/no flags for which features are in use (light theme, quick start, flowtables, interface types, scheduled and S3 backups, stored SSH keys, open registration, VyOS rolling release, configuration imported from a firewall).
- **At each login:** only the UUID and version.
- **For each View Diffs, Commit and operational command:** only the UUID, to count use.

**Never sent:** usernames or emails, configuration or rule contents, the names of chains, groups or interfaces, IP addresses or hostnames from your configurations, credentials or SSH keys.  Like any web request, the telemetry server sees the IP address the request comes from.  The full list is in [Data Architecture §10](docs/data-architecture.md#10-telemetry).

## Deployment

FW-GUI needs MongoDB (as of v1.4.0 for configurations, and as of 3.0.0 for accounts, SSH keys and sessions too).  The Compose files below are also in [`docker/`](docker/), with comments on each setting.  Images are published to the [GitHub Container Registry](https://github.com/ibehren1/fw-gui/pkgs/container/fw-gui) (`ghcr.io/ibehren1/fw-gui`) and to [Docker Hub](https://hub.docker.com/repository/docker/ibehren1/fw-gui/general) (`ibehren1/fw-gui`).

### Recommended Deployment -- Docker Compose for combined FW-GUI, MongoDB and Nginx Proxy Manager

```yaml
services:
  fw-gui:
    image: ghcr.io/ibehren1/fw-gui:latest
    container_name: fw-gui
    depends_on:
      - mongodb
    environment:
      # Change this default to a unique random value before any non-local use.
      - APP_SECRET_KEY='This is the secret key.'
      - DISABLE_REGISTRATION=<True|False>
      - SESSION_TIMEOUT=<number-of-minutes> # Default 120 minutes
      - MONGODB_URI=mongodb
      - MONGODB_DATABASE=fwgui_database
      - BUCKET_NAME=<bucket-name>
      - AWS_ACCESS_KEY_ID=<access-key>
      - AWS_SECRET_ACCESS_KEY=<secret-access-key>
    ports:
      - 8080:8080/tcp
    restart: unless-stopped
    volumes:
      - fwgui-data:/opt/fw-gui/data
  nginx:
    restart: always
    image: 'jc21/nginx-proxy-manager:latest'
    ports:
      - '80:80'
      - '81:81'
      - '443:443'
    environment:
      DB_MYSQL_HOST: "db"
      DB_MYSQL_PORT: 3306
      DB_MYSQL_USER: "npm"
      DB_MYSQL_PASSWORD: "npm"
      DB_MYSQL_NAME: "npm"
    volumes:
      - nginx-data:/data
      - letsencrypt:/etc/letsencrypt
  db:
    restart: always
    image: 'jc21/mariadb-aria:latest'
    environment:
      MYSQL_ROOT_PASSWORD: 'npm'
      MYSQL_DATABASE: 'npm'
      MYSQL_USER: 'npm'
      MYSQL_PASSWORD: 'npm'
    volumes:
      - mysql-data:/var/lib/mysql
  mongodb:
    container_name: mongodb
    image: mongo:8
    restart: always
    volumes:
      - mongo-data:/data/db
      - mongo-config:/data/configdb
volumes:
  fwgui-data:
  nginx-data:
  mysql-data:
  letsencrypt:
  mongo-data:
  mongo-config:
```

### Docker Run

Not recommended: FW-GUI needs a MongoDB container alongside it, which Compose sets up for you.

### Docker Compose Minimal (just FW-GUI and MongoDB no TLS)

```yaml
services:
  fw-gui:
    image: ghcr.io/ibehren1/fw-gui:latest
    container_name: fw-gui
    depends_on:
      - mongodb
    environment:
      # Change this default to a unique random value before any non-local use.
      - APP_SECRET_KEY='This is the secret key.'
      - DISABLE_REGISTRATION=False
      - SESSION_TIMEOUT=120
      - MONGODB_URI=mongodb
      - MONGODB_DATABASE=fwgui_database
      - BUCKET_NAME=
      - AWS_ACCESS_KEY_ID=
      - AWS_SECRET_ACCESS_KEY=
    ports:
      - 8080:8080/tcp
    restart: unless-stopped
    volumes:
      - data:/opt/fw-gui/data
  mongodb:
    container_name: mongodb
    image: mongo:8
    restart: always
    volumes:
      - mongo-data:/data/db
      - mongo-config:/data/configdb
volumes:
  data:
  mongo-data:
  mongo-config:
```

### Kubernetes Install via Helm

```bash
git clone https://github.com/ibehren1/fw-gui.git
cd fw-gui
helm install fw-gui ./chart/fw-gui
```

### Running from source

FW-GUI requires **Python 3.14+** and a reachable MongoDB.  With [uv](https://docs.astral.sh/uv/):

```bash
uv sync
uv run python app.py
```

Settings are read from the environment or a `.env` file (`APP_SECRET_KEY`, `MONGODB_URI`, and the others shown in the Docker Compose examples).

## Interface Screenshots

**Getting started:** open or create a configuration, Quick start, and the build order with progress for the selected configuration.
![Getting started page](./images/fw-gui_interface_1.png)

**Chains:** one row per rule, the default action as the last row, and a group's values on hover.
![Chains page](./images/fw-gui_interface_2.png)

**Groups:** grouped by IPv4, IPv6 and other types.
![Groups page](./images/fw-gui_interface_3.png)

**Interfaces:** grouped and colour-coded by type.
![Interfaces page](./images/fw-gui_interface_4.png)

**Filters:** input and forward filters jumping to chains per interface and direction.
![Filters page](./images/fw-gui_interface_5.png)

**Configurations:** configurations, snapshots, and create, rename, import, export and delete, plus **Import from firewall**: over SSH, or paste / upload `show configuration json` output.
![Configurations page](./images/fw-gui_interface_6.png)

**Import report:** what an import brought in, what was kept as extra configuration, and the check that a push would send exactly the firewall's current rules.
![Import report](./images/fw-gui_interface_7.png)

**Visualize, packet flow:** interfaces down the middle; inbound rules, chains and groups to the right, outbound ones to the left.
![Visualize packet flow](./images/fw-gui_interface_8.png)

**Visualize, zone matrix:** who can talk to whom, worked out from the rules and each interface's subnets.
![Visualize zone matrix](./images/fw-gui_interface_9.png)

**Visualize, reference map:** what depends on what, inbound to the right of the interfaces and outbound to the left; the orphan chain sits at the bottom, outlined.
![Visualize reference map](./images/fw-gui_interface_10.png)
