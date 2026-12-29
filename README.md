# Ravelin

*A ravelin is the outwork built in front of a fort's gate to protect it.* Ravelin is a small
self-hosted web UI for a fleet of FortiGate firewalls. It is not affiliated with Fortinet.

It backs up FortiGate configurations over the REST API, searches inside the backup files,
and (optionally) loads them into a PostgreSQL inventory of interfaces, firewall policies,
address and service objects and groups, IPsec tunnels, VIPs, IP pools, SSL-VPN settings and
policy routes, with a cross-reference of which policies and groups use which objects. On top
of the backups it audits the configuration, matches each firewall's FortiOS version against
known CVEs, maps the results to CIS and PCI DSS, and can push objects, policies and
administrators to several firewalls at once. It also asks the firewalls which policy a connection
hits, and lets AI agents do the same and ask for changes over MCP.

No build step and no framework: plain Node.js, a single HTML page and two
dependencies (`pg`, only used when the inventory database is enabled, and `yaml`, for playbooks).

![Overview](docs/screenshots/overview.png)

## What's new

- **[Traffic check](#traffic-check)**: does `10.1.20.30` reach `8.8.8.8` on UDP 53? Type it, tick the VDOMs it goes
  through, and see which policy allows or blocks it in each one. The firewalls answer live, several connections at
  once, with a summary ready to paste in a ticket.
- **[AI agents over MCP](#ai-agents)**: connect Claude or any other MCP client. It can read the firewalls you choose, check
  traffic and ask for changes. It never makes them: an admin approves each one.

![Traffic check](docs/screenshots/traffic-check.png)

Everything else is in the [changelog](CHANGELOG.md).

## Why use it

Ravelin is for network and security teams, MSPs and auditors who look after more than a
handful of FortiGates and have no FortiManager / FortiAnalyzer for this (or don't want to
open it for everyday questions). It answers the questions that otherwise mean logging into
each firewall in turn:

| Question | How Ravelin answers it |
|----------|------------------------|
| *Do I have a recent backup of every firewall?* | Backups run on a schedule, failures are retried, and **Firewalls** shows in red any firewall not backed up for a week. A known-good config is always at hand after a bad change or a hardware swap. |
| *Where is this IP, object or setting used?* | Search every config at once, open any object to see where it is used (through nested groups), and use **IP lookup** to see, per firewall, where an address is configured, the objects that contain it, the policies that apply and the threat feeds that list it. |
| *Is this connection allowed, and by which policy?* | **Traffic check** asks the firewalls live, VDOM by VDOM, and shows the policy, which of its objects match and the routes. |
| *What can I clean up?* | Objects no policy or group uses are marked `unused`; shadowed policies are listed in **Security**. |
| *What changed, and does it matter?* | Each backup is compared with the one before it. Changes that matter for security (admins, trusted hosts, management access, VIPs, VPN, HA…) are listed, and those that open management to the internet are marked critical. |
| *How well hardened are we?* | The **Security** tab checks admin access, crypto, VPN, policies, logging and more, and explains why each finding matters and how to fix it. |
| *Are we affected by the latest FortiOS CVE?* | The **CVEs** tab lists the CVEs for each firewall's version, checks whether the affected feature is configured and shows the fixed version. CVEs in the CISA list of exploited vulnerabilities are flagged. |
| *Can I show this to an auditor?* | **Compliance** maps the checks to CIS FortiGate and PCI DSS 4.0.1 controls and prints a PDF report with evidence, remediation and sign-off lines. |
| *What do I do first?* | **Action plan** joins findings, CVEs and policy problems into one ordered list of tasks, each with the firewalls that need it and the commands to paste. |
| *How do I fix each risky policy?* | **Mitigation** ranks risky policies across the fleet and gives the checks before, GUI steps, CLI, how to verify and how to roll back. |
| *I need the same change on 20 firewalls.* | **Push** creates addresses, services, schedules, groups, external connectors, policies, administrators and REST API administrators on many firewalls and VDOMs at once. It always previews first and logs every push with the user who made it. |
| *I need all firewalls to have the same objects and policies, and to stay that way.* | **Playbooks** describe that as a list of steps, like Ansible, made with forms or written in YAML. A check shows what is different on each firewall, and a run changes only that. |
| *Can an AI agent help, without the keys to the firewalls?* | **AI agents** connect over MCP or REST, read the firewalls you choose, check traffic and ask for changes. Ravelin works out what each one would do and refuses the dangerous ones, and an admin approves the rest. |

It is also designed to be easy to trust:

- **Self-hosted, data stays with you.** Configs, the inventory and the API keys never leave
  your server. The only outbound call besides your firewalls is the CVE list download from
  NVD, which sends only the product name. If you connect an [AI agent](#ai-agents), what it reads goes to
  whoever runs its model.
- **Read-only by default.** Most of it works from backups alone. Changing firewalls needs
  `ENABLE_PUSH=1`, an admin account and a preview of the exact change.
- **Secrets are protected.** API keys are encrypted at rest and never sent to the browser.
  Passwords, PSKs and keys are redacted in search results and object views.
- **Small and easy to run.** One `docker compose up`, or `npm start` without a database for
  backups, search, audit, CVEs and compliance.

Ravelin does not replace FortiManager: it doesn't manage firmware, policy packages or
templates, and pushes cover only the object types listed under [Push](#push).

## Screenshots

The firewalls, addresses and findings below come from a demo with made-up configs.

| | |
|---|---|
| **Security audit**: findings per firewall and security-relevant changes ![Security](docs/screenshots/security.png) | **CVEs**: known vulnerabilities for each firewall's FortiOS version ![CVEs](docs/screenshots/cves.png) |
| **Compliance**: CIS FortiGate and PCI DSS scores per firewall ![Compliance](docs/screenshots/compliance.png) | **Mitigation**: risky policies ranked, with fix steps and rollback ![Mitigation](docs/screenshots/mitigation.png) |
| **Inventory**: an object's contents and where it is used ![Inventory](docs/screenshots/inventory.png) | **IP lookup**: objects and policies for an address on every firewall ![IP lookup](docs/screenshots/ip-lookup.png) |
| **Config search**: search every backup, with the config path of each match ![Config search](docs/screenshots/config-search.png) | **Push**: create policies and objects on several firewalls, preview first ![Push](docs/screenshots/push.png) |

## Requirements

- Node.js 18 or newer
- Docker + Docker Compose (only for the optional inventory database)
- A FortiGate REST API admin with read access to the configuration and its API key

## Quick start

```bash
npm install
npm start
```

Open <http://127.0.0.1:5555>, go to **Firewalls**, add a firewall (host, HTTPS port,
API key), click **Test**, then **Backup**.

### With Docker

Runs the app and the inventory database together; only Docker is needed.

```bash
docker compose up -d --build
```

Open `https://<IP of the server>`. The browser warns about the certificate until you
[install Ravelin's CA](#web-address-and-https). On first start it asks you to create the first admin
account: log in with the temporary login `admin` / `admin`, which works only until then. The same page
takes the DNS name you want to use, if any.

[Caddy](https://caddyserver.com) serves HTTPS on port 443, and port 80 only redirects to it, on all
host interfaces. The app's own port is not published. Use `HTTPS_PORT=8443 HTTP_PORT=8080` for other
host ports. Set `PGPASSWORD`,
`ENABLE_PUSH` or `FGT_MASTER_KEY` in the shell or in a `.env` file next to
`docker-compose.yml` (URL-safe characters only in `PGPASSWORD`).

`data/` (master key, push log) and `backups/` live in the `appdata` and `backups`
volumes, the database in `pgdata`, and the key of the HTTPS CA in `caddydata`. `docker compose down` keeps them;
`docker compose down -v` **deletes them**, including the master key. Without
that key, the stored API keys can't be decrypted. To copy the key out:

```bash
docker compose cp app:/app/data/master.key ./master.key
```

Behind a proxy, put it in `.env` with the scheme, e.g.
`HTTPS_PROXY=http://10.0.0.1:8080` (and `HTTP_PROXY`, `NO_PROXY`), so `npm ci` can
reach the registry during the build. If the proxy or firewall inspects TLS, copy its CA
certificate (PEM) into `certs/` as a `.crt` file; the image trusts it for the build and
at runtime. These variables are only for the build: to reach a *firewall* through a proxy, set
it on that firewall (see [Firewalls](#firewalls)).

To load existing backup files from inside the container:

```bash
docker compose exec app sh -c 'node scripts/ingest.js backups/*.conf'
```

### With the inventory database (without Docker for the app)

```bash
docker compose up -d postgres   # PostgreSQL 16; db/schema.sql is applied on first start
DATABASE_URL=postgres://fortiinv:fortiinv@127.0.0.1:5432/fortiinv npm start
```

With `DATABASE_URL` set, every new backup is loaded into the inventory automatically.
Existing backups can be loaded from **Firewalls → Backup files** (**Load**) or from the
command line:

```bash
DATABASE_URL=postgres://fortiinv:fortiinv@127.0.0.1:5432/fortiinv \
  node scripts/ingest.js backups/*.conf
```

With `DATABASE_URL` set, saved firewalls (and their encrypted API keys) are stored in
the database too. Firewalls from an earlier `data/firewalls.json` are imported on
startup and the file is deleted. `db/schema.sql` is applied on every start, so
existing databases pick up new tables automatically.

## Configuration

| Variable       | Default     | Description                                                               |
|----------------|-------------|---------------------------------------------------------------------------|
| `HTTPS_PORT`   | `443`       | With Docker: host port for HTTPS                                          |
| `HTTP_PORT`    | `80`        | With Docker: host port that redirects to HTTPS                            |
| `PORT`         | `5555`      | Without Docker: HTTP port                                                 |
| `BIND`         | `0.0.0.0`   | Without Docker: listen address. Use `127.0.0.1` to keep it local only (see Security). |
| `TRUST_PROXY`  | *(unset)*   | `1` takes the client's address from `X-Forwarded-For`. Only when nothing but your reverse proxy can reach the app; `docker-compose.yml` sets it |
| `DATABASE_URL` | *(unset)*   | PostgreSQL connection string; enables the inventory features              |
| `PGPASSWORD`   | `fortiinv`  | Password for the Postgres container in `docker-compose.yml`               |
| `FGT_MASTER_KEY` | *(unset)* | Master key that encrypts the stored API keys (32 bytes, base64)          |
| `FGT_MASTER_KEY_FILE` | `data/master.key` | Where the master key is read from / generated when `FGT_MASTER_KEY` is unset |
| `ENABLE_PUSH`  | *(unset)*   | `1` allows the **Push** tab to change firewall configuration (see Security) |
| `AUTO_BACKUP_HOURS` | `24`   | Back up every firewall automatically this often (`0` = off)               |
| `BACKUPS_PATH` | *(unset)* | With Docker: folder of the server for the backups instead of the `backups` volume, e.g. `./backups` (Git ignores it). It must belong to UID 1000 with mode `700`, and existing backups have to be copied there first |
| `BACKUP_CLEANUP`    | `preview` | `on` deletes the backups that need not be kept once a day; `preview` only lists them in **Firewalls → Backup files**; `off` never deletes by itself |
| `BACKUP_KEEP_ALL_DAYS` | `7`  | Every backup with changes is kept for this many days                      |
| `BACKUP_KEEP_DAILY_DAYS` | `90` | After that, one per day until this age                                 |
| `BACKUP_KEEP_WEEKLY_DAYS` | `365` | After that, one per week until this age                              |
| `BACKUP_KEEP_MONTHLY_DAYS` | `1095` | After that, one per month until this age, then none                |
| `AUTO_ROUTES_HOURS` | `1`    | Refresh every firewall's routing table this often (`0` = off; needs `DATABASE_URL`) |
| `ROUTES_KEEP_DAYS`  | `30`   | Hourly routing tables older than this are deleted (the one each inventory snapshot shows is kept) |
| `AUTO_FEEDS_HOURS`  | `1`    | Store every firewall's threat feed status and entries this often (`0` = off; needs `DATABASE_URL`) |
| `AUTO_USAGE_HOURS`  | `1`    | Store when each firewall policy was last used this often (`0` = off; needs `DATABASE_URL`) |
| `FEEDS_KEEP_DAYS`   | `30`   | Threat feed statuses older than this are deleted (entries are only kept for the newest pull) |
| `CVE_REFRESH_HOURS` | `24`   | The CVE list is downloaded from NVD again when older than this (`0` = only with **Update CVE list**) |
| `NVD_API_KEY`       | *(unset)* | Optional NVD API key; without one NVD allows 5 requests per 30 seconds, which is enough |

## Using the UI

### Overview

The page the app opens on: **one line per firewall** with its name, model, version, management IP and
VDOMs. Click a VDOM to see its policies in the Inventory, or the IP to open the firewall itself.

The search (`/`) finds a firewall by name, IP, model or version, or a VDOM; Enter opens the first one.
What to fix is in **Action plan** and **Detailed reports**.
The category buttons limit the whole page to the firewalls of those categories.

### Firewalls
Under **Administration**, only for admins: read-only accounts don't have this page, and the server refuses
them to add, change or delete a firewall or to set categories.

Add, test, back up and delete firewalls. You only enter the IP/hostname, HTTPS port
and API key: the firewall's name is taken from the device hostname when you save it.
If the device can't be reached at that moment, it is listed under its IP until the
next successful **Test** or **Backup**. **Test** shows hostname, model, firmware and
serial number.

Backups run automatically (every `AUTO_BACKUP_HOURS`, default daily) and each one also
saves the firewall's live routing table; routing tables are refreshed again every
`AUTO_ROUTES_HOURS` (default hourly). A firewall that fails is retried after 30 minutes
and its error shows in its row. The **Backup** button does the same on demand.

**Categories** labels a firewall with one or more categories that you name yourself; there
are no built-in ones. A category is then offered for every firewall for as long as at least
one has it. Names that differ only in upper / lower case are the same category. The buttons
above the list filter it by category (with several pressed, firewalls with any of them are
shown), and **Back up all** then backs up only the firewalls shown. The same buttons are on
the Overview, in the Inventory's firewall filter and in the Push targets.

**VDOM categories**, below the list, are apart from the categories of the firewalls: each one is a set
of VDOMs on any firewalls, such as the ones with the way out to the internet. Name it and tick its
VDOMs. The **VDOM** filter of Inventory, IP lookup, Policies, Security and Mitigation offers them next to
the single VDOMs, and a [playbook](#playbooks) can run only on them. Playbooks find a category by its name: after
renaming or deleting it, a playbook that uses the old name stops with an error instead of running elsewhere.

**Proxy** sets an HTTP proxy for one firewall, e.g. `http://10.0.0.1:8080`, with an optional
username and password. It can also be filled in when adding the firewall. Empty means a direct
connection, so some firewalls can use a proxy (each its own, if needed) and others none.
Everything sent to that firewall goes through its proxy: tests, backups, routing tables, threat
feeds and pushes. If the proxy fails, the action fails with the proxy's error; it never falls
back to a direct connection. The proxy must allow `CONNECT` to the firewall's HTTPS port (many
allow only 443), and the API admin's trusted hosts must include the address the proxy connects from.

Tick **Save this proxy** to reuse it: it is then offered under **Saved proxy** when adding a
firewall and in the **Proxy** dialog, without typing its address or login again. To save the proxy
a firewall already has, open its **Proxy** dialog, tick the box and save; the password is not needed
again. Each firewall gets its own copy: removing a saved proxy, or saving it again with a new
password, does not change the firewalls already set up with it.

### Backups
Opened with **Backup files** in **Firewalls**; read-only accounts, which don't have that page, have it in the menu.

- **Search configs**: searches inside the backup files as you type.
  - Literal by default. Every character, including `" / * $ \ # [ ]` and spaces,
    matches exactly as typed. Enable **Regex** for regular expressions and
    **Match case** for case-sensitive search.
  - **Within config section** narrows matches to a config path, e.g. `firewall address`
    or `vpn ipsec phase1-interface`. Clicking a section in a result's path does the same.
  - **Backup** chooses what to search: **Latest per device** (default) searches only the
    newest backup of each firewall, **All backups** searches every file, or pick one file
    (or use **Search in file** on a backup row).
  - Each match shows its line number and full config path
    (`vdom › "root" › firewall address › "obj1"`). Secret values (passwords, PSKs,
    private keys, `ENC …` values) are redacted and cannot be searched for.
  - **Lines below** shows that many lines after each match (like `grep -A`), e.g. to see
    the rest of an `edit` block. Secrets stay redacted in these lines too.
  - Shows up to 500 matches; the total count is always shown.
- The backup list lets you download each file and load it into the inventory.
- **Backups to clean up** lists the backups that need not be kept and why, and an admin can delete
  them there. With `BACKUP_CLEANUP=on` it happens once a day.
  - Of backups in a row with the same configuration, the first and the last are kept. FortiOS encrypts
    secrets again for each backup, so a change of only a password or key is not noticed; the last
    backup has the new one.
  - Older backups are thinned out: one per day, then per week, then per month (`BACKUP_KEEP_…`).
  - Never deleted: the newest backup of each firewall, those less than a day old, those taken before
    deleting policies, and files that can't be read as a complete configuration.
  - The inventory snapshot of a backup is deleted with it. `data/backup-cleanup.jsonl` logs every cleanup.
  - The daily cleanup deletes nothing if more than 20% of the backups (and more than 20, or more than half) are due
    because of their age, e.g. after a wrong clock. The Firewalls page says so.

### Inventory
- **Firewalls** (top of the sidebar) is a one-line-per-device overview: model, FortiOS
  version and build, management IP (the address the backup was taken from), serial,
  VDOMs and last backup. Tick **All firewalls** to see the whole fleet; the VDOM filter
  shows the firewalls that have that VDOM. Click a row for the full VDOM list.
- **Objects → Threat Feeds** lists the feeds of the backup (global ones under VDOM
  `global`) with type, URL, refresh and status. Opening one shows every policy, address
  group and web filter / DNS filter / antivirus profile that uses it, in any VDOM, with
  the profile groups and policies that apply those profiles.
- **Network → Routing table** is the live routing table (what `get router info routing-table all`
  shows): every VDOM, IPv4 and IPv6, with gateway, interface, type, distance and priority.
  It is not in the config, so it is read from the device with each backup and refreshed
  hourly. Each snapshot shows the table that was current until the next backup; the note
  under the table says when it was read. Needs read access to **Router** in the API admin
  profile; a VDOM that could not be read is named there.
- Click a firewall in the list on the left (filterable) to show just that one. The
  newest snapshot is selected by default; older ones are in the **Snapshot** dropdown.
- Tick the checkboxes to view several firewalls at once, or **All firewalls**
  (which follows the list filter, e.g. filter "HQ" then tick All). Each firewall's
  latest snapshot is used, a **Firewall** column is added, and the VDOM filter
  lists the VDOMs of all selected firewalls.
- Filter by VDOM and search: matches are highlighted and counted. Separate several terms with
  commas (`10.1.2.3, 10.1.2.4`) to see the rows with any of them.
- Click a column header to sort (ascending → descending → off). IPs sort numerically.
- Click a row to see all of its settings (secrets redacted). For policies, policy
  routes, addresses, services, their groups, VIPs and IP pools it also shows the correlation:
  - **contents**: a policy's source / destination / service / NAT pool, or a group's
    members, with nested groups expanded down to the actual subnets, ranges, FQDNs,
    VIPs and ports;
  - **where used**: every policy, policy route and group that references the object,
    directly or through (nested) groups (`via G1 › G2`).
  Names in there are links that jump to that object.
- The **Used by** column (addresses, services, groups, VIPs, IP pools) counts direct references; `unused` marks objects that no
  group, policy or policy route references.
- Policies are listed in evaluation order (config order), not by ID. Large tables show
  the first 1000 matching rows; search or pick a VDOM to narrow down.
- **Export CSV** downloads every row of the section that matches the search, also beyond the first
  1000, with full member lists.
- **Save this search** keeps the firewalls, section, filters and search under a name (see IP lookup).
- The view state lives in the URL (e.g. `#inventory?dev=1&sec=vips&q=172.30`), so
  you can bookmark or share a view and the browser back button works.

### IP lookup
Type an IP or network to see, per firewall, the policies that apply to it. The address objects and
threat feed entries it was found through are folded below the policies of each firewall. Firewalls
that have it in no policy, and **Where it is configured**, are folded at the end.

A search is a list of conditions. Each one has a field and its values, and is joined to the one above
by **AND** or **OR**, as you choose:

| Field | Values |
|-------|--------|
| Source or destination | `10.1.2.3`, `10.1.2.0/24`, `10.1.2.0 255.255.255.0`, `10.1.2.10-10.1.2.20` |
| Source, Destination | the same, only in that side of a policy |
| Destination port | `443`, `8000-8100`, `tcp/443`, `udp/53`: policies with a service for that port, directly or through service groups. Choose **TCP**, **UDP** or either next to the ports |

- **Search in** chooses the firewalls to search, with a checkbox for each one; click a name for only that
  one, or filter the list by text or category. It starts with all of them, and is kept in the address
  and in saved searches.
- Several values in one condition, separated by commas or pasted as a list, mean **any** of them. A
  search can have up to 20 conditions and 100 values. Empty conditions are ignored.
- **is not** negates a condition: the policy must have none of its values, so several values work as a
  NOR. For example, source `10.1.2.3` AND destination port **is not** `443, 80`. It leaves out exactly
  what the same condition with **is** would find, so tick **Include broader networks**, **Include
  address all** or **Include broader port ranges (ALL)** to leave out policies through those too.
- **Ignore** leaves out what adds noise, such as a group with half the network in it. Type names of
  objects, address groups or external connectors (`fast track` is found in `G-FastTrack`; `"G-FastTrack"`
  in quotes is only that one), press **Ignore** next to a group in the results, or tick **All address
  groups** or **External connectors**. A policy is not found through them, but it still is when it also
  has the address some other way. A policy whose source or destination has nothing but ignored things is left
  out, however it was found, and the message above the results says how many were. In the other policies
  they are crossed out.
- **Ignore services** does the same for services: by name (`"ALL"`, service groups too), with the button
  next to a service in the results, or with **Open to all ports (ALL)**, which covers `ALL`, `ALL_TCP`,
  `ALL_UDP` and any other service with every port.
- **Only** narrows the results to a VDOM, action, status, kind of match (`exact`, `inside`, `broader`) or
  text in the policy, or to firewalls with policies. It is part of the search: fill it in, then press
  **Search**. With a kind of match, every address condition needs a match of that kind.
- **AND** goes before **OR**: source A AND port 443 OR destination B finds (source A AND port 443) OR
  destination B. Conditions joined by AND share a bar at their left, and the line below them says how
  the search is read. A field can be used more than once.
- A port finds only services with exactly that port, or within the range typed. Tick **Include broader port
  ranges (ALL)** to add those with a wider range that has it, such as `ALL` or `1-1000` for port `21`.
- To see everything that could apply to a connection, tick **Include address all**, which adds broader
  networks and the address `all`, and **Include broader port ranges (ALL)**.
- A field that is negated in the policy is marked. VIPs used as a destination and policies by internet
  service are not matched.
- Click a column header of the results to sort (ascending → descending → original order; policies
  start in evaluation order).

**Export CSV** downloads the policies, the address objects or where they are configured, as shown:
in the order on screen. The file opens in Excel.

**Save this search** keeps what is filled in under a name, to run it again with one click. Saved
searches are personal, also for read-only users; the same name again replaces the search.

It also searches the **threat feed entries** stored by the newest feed pull of each firewall
(see Threat feeds): a match lists the feed, the entry and every policy that uses the feed,
directly or through address groups, in every VDOM for a global feed.

**Where it is configured** lists every setting in each firewall's newest backup that has the IP:
interfaces, VIPs, IP pools, static routes, VPN peers, DNS, syslog, trusted hosts, address objects
and anything else, IPv4 and IPv6. Secrets are not searched. This part also works without the
inventory database.

**Add a new IP next to it** (admins, `ENABLE_PUSH=1`) gives a new address the same access as an
old one, for example while a server moves:

- It is under **Where it is configured**, when an address object has exactly the IP that was searched. Type the new IP and
  a name, and tick the firewalls and VDOMs.
- **Preview** reads from the firewalls which address groups and firewall policies use the old
  address, and which policies each group reaches. Untick what should not get the new IP.
- **Add** creates the address where it is missing and appends it to what is ticked. The old
  address and all other members stay. Every change is logged under **Recent pushes**.
- Other uses (policy routes, central SNAT, local-in policies, IPsec phase 2, SSL-VPN…) are listed
  in the preview but not changed, and neither are VIPs, interfaces or routes.

### Traffic check
Says which policy allows or blocks one connection, in each VDOM you choose. Type the source, the
destination, the protocol and the port (e.g. `10.1.20.30` to `8.8.8.8`, UDP 53), tick the VDOMs the traffic
goes through, and press **Check**. **Add connection** adds a row, to check up to 20 connections at once in the same VDOMs. The buttons of the VDOM categories tick all of theirs.

For each VDOM, Ravelin asks the firewall itself, live:

1. Its routing table: the route back to the source gives the incoming interface.
2. The policy lookup of FortiOS, with that interface: the policy that a packet like this would hit, as
   `diagnose firewall iprope lookup` does.

The result is **Allowed** or **Blocked** with the policy, **Blocked: no policy** (the implicit deny), **No route**,
or **Not known** when the answer is not clear. With several equal routes to the source there is a line for each interface.

Each line has the answer, the policy, the interfaces and when the policy was last used. **Details** opens the rest, as it is on the
firewall now: the objects with their addresses and ports, which of them **matches** the connection (also inside
groups), the routes, NAT, schedule, log, hits, users and security profiles. Objects whose contents only the firewall knows,
such as FQDNs, countries and threat feeds, are listed without saying whether they match.

**Summary to paste**, below, has the answer as text, e.g. `FortiGate-60E / root: allowed by policy 1 (LAN to WAN)`, with a **Copy** button.

[AI agents](#ai-agents) can ask the same with the tool `check_traffic`, for the firewalls of their token.

- Nothing changes on the firewalls. The API admin needs read access to **Router** and **Firewall policies**.
- Each VDOM is checked with the addresses you typed. If one before it does NAT, check the next one with the
  translated address.
- **Goes out** is the routing table's answer. Policy routes and SD-WAN rules can send the traffic another way.
- A policy that allows it can still block it later with a security profile. The lookup uses source port 50000.

### Security
Audits the newest backup of each firewall for configuration weaknesses and explains each
one (why it matters and how to fix it). Nothing is read from the devices: the checks run on
the backup files, so this works without the database too. Settings absent from a backup are
treated as FortiOS defaults.

| Area | Checks |
|------|--------|
| Administrators | admins and REST API users without trusted hosts, API users with `super_admin`, default `admin` account, local admins without two-factor, password policy off or allowing passwords under 12 characters, weak lockout, idle timeout over 15 minutes, maintainer account, no pre-/post-login banner |
| Management access | admin access (HTTPS/SSH/HTTP/Telnet/SNMP/FGFM) on internet-facing interfaces (role `wan`, DHCP/PPPoE or a public IP), HTTP/Telnet anywhere, VDOMs without a local-in policy, SNMP `public`/`private` or unrestricted communities, HTTPS redirect off, default admin ports (443 / 22) |
| System hardening | USB firmware / configuration auto-install on |
| Crypto | TLS 1.0/1.1 on the admin GUI, strong-crypto off, TLS static key ciphers allowed, private-data-encryption off, factory / self-signed certificate on the admin GUI or SSL-VPN, certificates in the config that are expired, expire within 30 days, use SHA-1/MD5 or RSA under 2048 bits |
| VPN | IPsec with DES/3DES/MD5/SHA-1 or DH 1/2/5, IKEv1 aggressive mode with PSK, dial-up IPsec with PSK, local VPN users (SSL-VPN rules and policies, XAuth groups) without two-factor, SSL-VPN web mode, SSL-VPN enabled / allowing old TLS |
| Firewall policy | asymmetric routing (stateful inspection off), accept all → all on `ALL`, accept policies on service `ALL`, anti-spoofing (`src-check`) off, zones allowing intra-zone traffic, inbound from WAN with source `all` or without an IPS profile, shadowed policies (fully covered by a policy above, compared by object name), VIPs publishing RDP/SMB/SSH/databases…, VIPs forwarding all ports |
| Security profiles | internet-bound policies without any security profile, DNS filters not blocking botnet domains or not logging all queries |
| Authentication / HA | LDAP servers without LDAPS/STARTTLS, HA heartbeat without authentication or encryption, HA without monitored interfaces |
| Logging / firmware | no remote logging, syslog without encryption (or FortiAnalyzer with `enc-algorithm low`), event logging off, accept policies without logging, NTP off, scheduled FortiGuard updates off, FortiOS 6.x or older |

**Security-relevant changes** compares each backup with the one before it (last 20 per
firewall) and lists what changed: administrators and API users (including trusted hosts),
local-in policies, interface admin access, local users, VIPs, policies from WAN interfaces,
SSL-VPN, IPsec, SNMP, HA and key global settings, plus findings that appeared or were fixed.
Changes that open management to the internet or remove a trusted-host restriction are
marked critical. Only settings are compared, never secrets.

The table at the top counts findings per firewall by severity (and changes in the last 7 days); click a firewall to see only
its findings plus the checks it passed and those that are not applicable (e.g. HA checks on a
standalone unit). Filter by severity, category or text; the view state is kept in the URL.
**Re-check** reads new backups.

### CVEs
Lists the known vulnerabilities of the FortiOS version each firewall runs, and checks its
newest backup to see whether the affected feature is in use.

- **Version**: read from the header of the newest backup (`#config-version=…`), so nothing
  is asked of the devices.
- **CVE list**: every CVE that names FortiOS, downloaded from the public
  [NVD API](https://nvd.nist.gov/developers/vulnerabilities) and kept in
  `data/cve-cache.json`. It is refreshed when older than `CVE_REFRESH_HOURS` (default 24)
  or with **Update CVE list**. Only the product name is sent to NVD: no version, hostname
  or configuration. If NVD can't be reached, the last downloaded list is used and the
  error is shown.
- **Which CVEs apply**: those whose affected versions include the firewall's version. The
  vendor's ranges in the CVE record are used first, because NVD takes weeks to analyse new
  CVEs; NVD's own ranges or the advisory text are the fallback.
- **Result** per CVE and firewall:

  | Result | Meaning |
  |--------|---------|
  | Vulnerable | the version is affected and a feature the advisory names is in use; the evidence from the backup is shown |
  | Check manually | the version is affected, but the advisory names no feature that can be looked up in a backup |
  | Feature not in use | the version is affected, but the feature (HA, BGP, OSPF, SSL-VPN, captive portal…) is not configured |

  The feature is worked out from the advisory text (about 30 features: SSL-VPN, admin GUI /
  REST API, CLI, SSH, FGFM, HA / FGSP, OSPF, BGP, IPsec, explicit proxy, ZTNA, proxy-mode
  inspection, captive portal, web filter, wireless, FortiLink, Security Fabric, SNMP, SAML,
  RADIUS, TACACS+, LDAP, FSSO, DHCP, DNS, IPS, antivirus, SD-WAN, FortiExtender, VIPs,
  automation). It is a heuristic: **Feature not in use** lowers the priority, it is not a
  fix. Only the upgrade in the **Fix** column removes the vulnerability.
- Each CVE shows its CVSS score (the higher of the vendor's and NVD's), what an attacker
  needs (network / local access, login or not), whether it is in the CISA Known Exploited
  Vulnerabilities catalogue, and links to NVD and the Fortinet advisory.
- The tab's counter shows critical / high CVEs the backup does not rule out.

### Action plan
The place to start under **Assess**: what to do, in order, instead of everything that is
wrong. It joins the results of Security, CVEs, Mitigation and Policies for the newest backup
of every firewall into tasks, so one fix that five firewalls need is one task.

- **Order**: **Do now** (critical and high), **Next** (medium), **When you have time** (low,
  information and clean-up). Within the same severity, the changes that are easier to make come first.
- The list is on the left and the task being worked on at the right, as numbered steps, with
  a tab per firewall. On a phone the list opens the task. Each task has its own link.
- Each task says why it matters, what to check before, which firewalls and objects need it,
  and the CLI commands for each firewall with a **Copy** button. Values only you know are
  left as marked `<placeholders>`. Where the change depends on your network there is
  guidance instead of commands.
- **Low impact**, **Check first** and **Can cut service** say how careful to be. **Quick
  wins** shows only the low-impact tasks.
- FortiOS updates are one task: the lowest release of the installed branch with every fix
  the CVE list knows of, and what that release leaves open.
- Nothing is changed on a firewall from here, and nothing has to be ticked off: a task goes
  away when a newer backup shows the fix.
- **Detailed reports** in the menu has the full Security, CVEs, Compliance, Mitigation and
  Policies pages. Compliance scores are only there.

### Threat feeds
External connectors (Security Fabric > External Connectors > Threat Feeds) have no page of
their own. They show up in:

- **Inventory → Objects → Threat Feeds**: type, URL (any `user:password` in it is hidden),
  refresh and status. Opening one shows where it is used and what it holds.
- **IP lookup**: which feeds list an address, and the policies that use them.
- **Push**: create, edit and delete them (see [Push](#push)).

With the database, each firewall is asked every `AUTO_FEEDS_HOURS` (default 1), read-only, for
the last download of every feed (`/api/v2/monitor/system/external-resource/entry-list`). The
status and the entries (newest pull only, up to 300000 per feed) are stored; statuses are kept
`FEEDS_KEEP_DAYS` (default 30). The API admin needs read access to Security Fabric.
`GET /api/threatfeeds` still returns every feed with where it is used and what looks wrong.

### Compliance
Maps the security checks to the controls of a compliance framework and shows, per firewall,
which controls pass, fail or need a person to confirm them. Like the Security tab, it works
on the newest backup of each firewall and needs no database.

- **Frameworks**: **CIS FortiGate Benchmark** (7.4.x numbering) and **PCI DSS 4.0.1** (the
  requirements a firewall configuration can give evidence for: Req. 1, 2, 4, 5, 6, 7, 8, 10, 11).
  Control titles are short summaries written for this tool, not the frameworks' text.
  The CIS numbering changes between benchmark versions: check it against your licensed copy.
- **Status** of each control:

  | Status | Meaning |
  |--------|---------|
  | Fail   | at least one mapped check found a problem |
  | Review | the mapped checks passed, but they cover only part of the control; what to confirm is shown |
  | Pass   | the mapped checks fully cover the control and passed |
  | Manual | can't be judged from a config backup (e.g. passwords, log retention, rule reviews) |
  | N/A    | the config has nothing the control applies to (no HA, no SSL-VPN, no VIPs…) |

- **Score** = controls without a failure ÷ controls the checks could judge (fail + review + pass).
- Click a firewall to see only its results; filter by status or text. Each control lists its
  mapped checks with the findings behind a failure (VDOM, object, detail) and the fix.
- **PDF report** opens a printable report for the selected firewall (or all): scope and
  backup used, summary, every control with status and evidence, remediation sorted by
  severity, and a reviewer checklist with sign-off lines for the review and manual controls.
  Use the browser's **Print → Save as PDF**.

### Mitigation
Shows what to fix first and how, for the risky firewall policies the audit finds in each
firewall's newest backup. It is guidance only; nothing is sent to the firewall.

Policies are ranked across firewalls by severity, then internet exposure, then number of
issues. A summary per firewall counts them by effort, which you can also filter on. Each fix
lists what to check beforehand, the GUI steps, the CLI, how to confirm it worked, and how to
undo it. With the inventory database, a policy links to its row in Inventory.

| Issue | How to fix it | Impact |
|-------|---------------|--------|
| Logging off | `set logtraffic all` | Low impact |
| Inbound without IPS, internet-bound without profiles | Add security profiles (the ones in the backup are listed) | Review first |
| Any-to-any, service `ALL`, inbound from any source | Replace the wildcard with specific objects | Can break traffic |
| Shadowed policy | Disable it if not needed (low impact), or move it above the broader policy (can break traffic) | |

### Policies
Separates the firewall policies by status, from each firewall's newest backup. It opens on the
**Disabled** ones; **Expired schedule**, **Enabled** and **All** are one click away. A summary counts them per
firewall: click a row to show only that firewall. Works without the inventory database; with
it, the policy ID links to its row in Inventory.

**Expired schedule** lists the policies whose one-time schedule has ended, or whose schedule
group holds only ended ones. They match no traffic even when they are still enabled, so such a
policy also counts under Enabled. The end is read in the firewall's own time zone; when the
backup has only a time zone number (old FortiOS versions), the server's time zone is used.

**Unused** (needs the inventory database) lists the enabled policies without traffic for the
number of days you set, 90 by default. A backup does not hold this, so Ravelin asks each
firewall every `AUTO_USAGE_HOURS` when its policies were last used and stores the newest use it
has ever seen. The firewall itself forgets it when it restarts or its counters are cleared.

- **No use seen yet**: no traffic so far, but Ravelin has not watched the policy for that many
  days. It moves to Unused when it has. The clock starts when Ravelin first sees the policy.
- A policy replaced by another one with the same ID starts again (they are told apart by UUID).
- Traffic between the last read and a restart of the firewall is missed, so a long time with
  Ravelin stopped makes the list less certain.
- The API admin profile needs read access to **Firewall** policies.

**Export** downloads the policies for Excel, with **one CSV per VDOM** of each firewall, together in a ZIP
file (a single VDOM comes as a plain CSV). VDOMs without such policies get no file. Both exports follow the filters (firewall, VDOM, action and search):

- **This list**: every policy of the open list, also beyond the first 1000 shown.
- **Cleanup report**: the disabled, schedule-expired and unused policies, with the
  reason of each one. Unused ones need the inventory database and use the number of days set under **Unused**.

The last row of each CSV, **All IDs**, has the IDs of all its policies in one cell, separated by commas, to copy them at once.

#### Deleting policies
Admins can tick policies under **Disabled**, **Expired schedule** or **Unused** and delete them.
It needs the inventory database, `ENABLE_PUSH=1` and an API admin profile with read-write
access to **Firewall** policies.

1. Tick the policies, choose **Delete**, and write the reason (required) and a ticket number.
2. Per firewall, Ravelin takes a fresh backup, reads the usage again and checks that each policy
   is still disabled, expired or unused. One that is not, or was replaced, is skipped. If the
   backup fails, nothing is deleted.
3. Each policy is documented in the database, then deleted, then looked up on the firewall to
   confirm that it is gone.

If in doubt, disable a policy first (in the FortiGate GUI) and delete it some weeks later.

**Deleted policies**, below the list, keeps the documentation: who, when, why, the ticket, the
policy's settings and last use, the backup taken before, and the CLI commands that restore it in
its old position. **Document** opens it as a page to print or save as PDF. The records stay when
the firewall is removed from Ravelin, and every attempt is also in `data/push-log.jsonl`.

### Push
Creates or updates configuration on one or more firewalls through the REST API:
**Policy**, **Address** (subnet, IP range or FQDN), **Address group**, **Service**
(TCP/UDP/SCTP ports, ICMP or IP protocol), **Service group**, **Recurring schedule**,
**One-time schedule**, **External connector** (threat feeds), **Administrator** and **API administrator**.

The page has three steps: **Firewalls**, **What to push**, and **Preview, then push**. The form uses
the FortiOS names: ACCEPT / DENY buttons, switches, and entry boxes that open a **Select Entries**
panel. A policy shows where the traffic comes from and where it goes on each side of the firewall.
The bar at the bottom always says what will be pushed, to how many firewalls, and which required
fields are still empty; click one to go to it.

- Tick one or more firewalls, then tick one or more **VDOMs**. The VDOM list shows every
  VDOM of the ticked firewalls (with several ticked, `2/3` = on how many of them it
  exists); each ticked VDOM is pushed to every ticked firewall that has it.
  VDOMs come from each firewall's newest inventory snapshot, so they appear instantly;
  only firewalls without a snapshot are asked over the API. A VDOM created since the last
  backup appears after the next backup.
- **Select Entries**: click an entry box (interfaces, source, destination, service,
  schedule, group members) to pick from what the first ticked firewall and VDOM has,
  grouped by kind, with search. `↑ ↓` and `Enter` pick, `Esc` goes back. A name the
  firewall does not list can be typed and used as it is.
- **Create along the way**: the panel has **+ Address**, **+ Address group**, **+ Service**,
  **+ Service group**, **+ Recurring schedule** and **+ One-time schedule**. What was typed
  in the search becomes the name (and the subnet, when it is one). Such an object is
  tagged `new`; nothing is created until the push, which creates addresses, services and
  schedules first, then groups, then the policy. An object a firewall already has is used
  as it is. If one fails on a firewall, the policy is not pushed there.
- Subnets can be typed as `10.1.0.0/24`, `10.1.0.0 255.255.255.0` or a single host IP.
  Port ranges as `443 8080-8090`, or `dst:src` (`1000:2000`).
- Policies: logging defaults to **Security Events**; a DENY policy has no NAT and logs
  violations (on / off). New policies go to the bottom of the list, or above
  **Insert above policy ID**.
- **Preview** only reads from the firewalls: it shows the exact API requests and, per
  firewall, whether each object will be created, updated, or already exists.
  **Push** is enabled only after a preview of exactly the current form.
- Existing objects are left alone unless **Update … if it exists** is ticked. Policies
  are matched by name (a policy without a name is always created).
- **Address groups and service groups** can instead **add the members to an existing
  group**: each firewall's current members are read and only the missing ones are added
  (an update replaces the member list). The preview lists what each firewall will get.
- **Configured objects**: for addresses, address groups, services, service groups and
  schedules, the tab lists what the ticked firewalls and VDOMs have today, read live, with
  a filter. With several targets each row says on how many it exists and is tagged
  `differs` when they disagree. **Edit** loads an entry into the form (name locked, update
  ticked); **Delete** removes it from every ticked VDOM that has it, after a confirmation
  (FortiOS refuses to delete an object that is still in use). Kinds the form does not
  cover (geography addresses, proxy services, …) are listed but cannot be edited.
- Every push (per firewall, with the payload and result) is appended to
  `data/push-log.jsonl` and shown under **Recent pushes**.
- Pushing needs `ENABLE_PUSH=1` and an API admin profile with read-write access to
  Firewall configuration (and to System for administrators, Security Fabric for external connectors). Changes reach the inventory
  with the next backup.

**External connectors** are the threat feeds under Security Fabric > External Connectors: lists of
IP addresses, domain names, FortiGuard categories, malware hashes or MAC addresses that the
firewall downloads from a URL. (SDN connectors such as AWS or Azure are not covered.)

- The tab lists the connectors of the chosen scope, read live, to edit or delete, like the other
  objects. An update leaves alone the settings that are not in the form (source IP,
  interface, user agent).
- **Scope: Global** (the default): each ticked firewall gets the connector once, every VDOM can use
  it, and there are no VDOMs to pick. On a firewall with VDOMs a new one needs a name that starts
  with `g-`, as FortiOS requires; the preview says so where it is missing.
- **Scope: VDOM**: the connector belongs to the ticked VDOMs and its name cannot start with `g-`.
  The list then shows what those VDOMs have of their own, without the global ones.
- Domain and category feeds need a category number (192-221) that no other connector uses.
- **Certificate check** starts at **Full** for a new connector. Choose Basic or None if the list
  is on a server whose certificate the firewall does not trust.
- The password is never read back, logged or shown in the preview. Empty on an update keeps the
  stored one; an empty username removes the login. A password inside the URL is not accepted;
  a connector that has one asks for the password when it is edited.
- Connectors that receive their entries through the API (`update-method push`) and other types
  are listed but cannot be edited.
- IP address feeds are offered under **Select Entries** as source, destination or group member.
- The API admin needs read-write access to Security Fabric.

**Administrators** are global: each ticked firewall gets the account once, and the ticked
VDOMs become the VDOMs it may access (not sent for `super_admin` profiles).

- The tab lists the administrators the ticked firewalls have today, read live. With several
  firewalls there is one row per username, with on how many it exists and a `differs` tag
  when its settings are not the same everywhere. REST API admins
  have their own type, below.
- **Edit** loads an account into the form (from the first firewall that has it), ticks the
  update option and the VDOMs it has today, and locks the username.
- Local user, or a match on a remote user group (optionally all its users). The password is
  typed twice; empty on an update keeps the current one, and a firewall where the account
  does not exist yet refuses the push rather than create it without one.
- FortiOS refuses (HTTP 403) a password in a normal update of an existing account. There are
  two ways to change it:
  - With the **current password**, Ravelin uses the password request of FortiOS. It goes first;
    if it is refused, nothing else is changed.
  - Without it, tick **delete the account and create it again**. The settings are updated first,
    then its open sessions are closed (FortiOS does not delete an administrator who is logged in;
    the preview says how many there are), and the account is deleted and created with the new password and the settings it had (trusted
    hosts, VDOMs, two-factor, SSH keys). GUI dashboards are lost. The only `super_admin` account
    is never replaced, and a password that breaks the firewall's password policy is refused
    before anything is deleted. If creating it fails, the error says that the account is gone.
- Trusted hosts: up to 10. Setting any replaces the whole list on an update.
- The password is never written to `data/push-log.jsonl` or shown in the preview.
- **Delete** removes the account from every ticked firewall that has it, after a
  confirmation. The only `super_admin` account of a firewall is never deleted.

**API administrators** (REST API admins, `system api-user`) are global like administrators, and the
ticked VDOMs are also the ones they may access.

- The tab lists them, read live, to edit or delete: profile, trusted hosts (IPv4 and IPv6), VDOMs
  and comments. CORS and PKI settings are not in the form, and an update leaves them alone.
- A new account gets an API key, a different one on each firewall. The keys are shown **once**,
  in the result of the push, with a **Copy** button. Ravelin does not store or log them.
- **Replace the key of an existing account** makes a new key on an update. The old one stops
  working at once.
- Trusted hosts: the list replaces the one the account has. Empty on an update keeps it.
- The account Ravelin itself uses on a firewall can be edited, with a warning: trusted hosts that
  leave out this server, or a profile with less access, lock Ravelin out. After the update it checks
  that it still has access. It is never deleted and its key is never replaced here. To know which one it is, Ravelin reads the user in the first line of a config
  backup, which it downloads for this; if that fails, nothing is changed.

### Playbooks
A playbook is a list of steps that brings several firewalls to the same configuration. It works like
Ansible, but runs inside Ravelin with the same checks and log as **Push**; it does not read Ansible's
own playbooks.

The page has three parts: **Where to run it** (firewalls: all, by name or by category; VDOMs: all, by name or by VDOM category),
**Steps, in order**, and **Check, then run**. A step is made with the form of Push: choose what it is
about, and whether to create or update it, add members to a group, or delete it. Objects that earlier
steps create can be picked like the ones on the firewall, and a new one made in **Select Entries**
becomes a step of its own. Steps can be moved, edited and removed.

- An empty playbook offers a few **examples** to start from. **Copy** makes a new playbook from a saved one.
- **Several addresses** go in one step: choose **Several**, then **Subnet** or **FQDN**, and type or paste
  one per line, name and then value (two spreadsheet columns work). A line with only an IP or FQDN is named
  after it. **Name prefix** goes before every name: with `FQDN-`, `app.example.com` becomes `FQDN-app.example.com`.
  It is kept with the step; in YAML it is `name: "FQDN-{{ item.name }}"`.
- **Values that change per firewall**: give a value a name, a default, and another value on the
  firewalls that need it. `{{ name }}` in a text field of a step is replaced on each firewall.
- After a check or a run, each step shows its own result, with the firewalls under **details**.

**YAML** shows the same playbook as text. Both views change the same text and comments are kept.
Loops over anything but addresses, and variables that are lists, are only written there:

```yaml
name: Base objects
hosts:
  - category: branch        # or firewall names, or all
vars:
  dns: 10.0.0.53
host_vars:
  FW-MADRID:                # other values for one firewall
    dns: 10.9.0.53
tasks:
  - name: DNS server
    address:
      name: SRV-DNS
      subnet: "{{ dns }}/32"

  - name: Web servers
    address:
      name: "{{ item.name }}"
      subnet: "{{ item.ip }}"
    loop:
      - { name: WEB-1, ip: 10.0.0.11 }
      - { name: WEB-2, ip: 10.0.0.12 }

  - name: Add them to the group
    address_group:
      name: Servers
      member: [SRV-DNS, WEB-1, WEB-2]
    state: append
```

- **Check** only reads: it shows, per task and firewall, what would be created, updated (and which
  settings differ) or deleted. **Run** needs a check of exactly this text and these firewalls, and
  `ENABLE_PUSH=1`. Everything is validated before the first firewall is changed.
- An object that is already as described is left alone, so a playbook can be run again at any time.
- **Add to playbook**, on the Push page, adds what is in the form as a task, new objects included.
  The first one starts a playbook with the ticked firewalls.
- **Tasks**: `address`, `address_group`, `service`, `service_group`, `schedule`,
  `onetime_schedule`, `external_connector` and `policy`, with the FortiOS field names.
- **state**: `present` (create or update, the default), `absent` (delete) or `append` (add members
  to a group). Policies are not deleted here: **Policies** backs up and documents each deletion.
- **vdoms**: names, `category: name` or `all`; root if left out. With a category, only the VDOMs that
  have that VDOM category are used, and only on the firewalls of `hosts`:

  ```yaml
  hosts: [all]
  vdoms:
    - category: Internet exit
  ```

  A global external connector goes once to each
  firewall, unless the task has `scope: vdom`.
- **Variables**: `vars`, `host_vars` (which win over `vars`), and always `firewall`, `host` and
  `vdom`. A value that starts with `{{` needs quotes.
- Settings a task leaves out are not changed, except those with a default: a policy is enabled,
  without NAT, always on, and logs security events. A policy needs a `name` and an `action`; `before` (a policy
  ID) only places a new one.
- After a failure the remaining tasks are skipped on that firewall and VDOM. The others go on.
  Nothing is rolled back.
- A check looks at the firewalls as they are now. When a task depends on an earlier one of the
  same playbook, the check cannot tell whether the firewall will accept it.
- Administrators and passwords cannot be in a playbook. A connector with a login is created with **Push**; a
  playbook can then update it, and keeps its password.
- Playbooks are files in `data/playbooks/`. Every change is in **Recent pushes**, with the name of the playbook.

Keyboard: `/` focuses the search box, `Esc` clears it.

### AI agents

Lets an AI agent (Claude, or any other that speaks MCP or REST) look at your firewalls and **ask** for changes.
It can't make them: every request waits in **AI agents** until an admin approves it.

1. **Create a token**: a name, the firewalls it can see, how long it lasts (at most 90 days) and its access:
   *Only read*, *Ask for objects* or *Ask for objects and policies*. The token is shown once.
2. **Connect the agent**, with the token in the header `Authorization: Bearer rvl_…`:
   - MCP: `https://<ravelin>/api/agent/mcp` (Streamable HTTP). See [Connecting an MCP client](#connecting-an-mcp-client).
     **How to connect** on the page has the settings ready to copy for the usual agents.
   - REST: `https://<ravelin>/api/agent/v1/`; `/openapi.json` below it describes it.
3. **Decide.** Each request shows what would change on each firewall, what the names in it stand for today, the policies
   affected and any warnings. This is worked out by Ravelin; only the reason is the agent's own words. Approving needs
   `ENABLE_PUSH=1` and your password.

What happens on **Approve**: a backup of each firewall; a second check, which cancels the approval if anything is no longer as
shown; then one firewall at a time, reading each change back, and stopping at the first failure.
There is no automatic undo: the request keeps the values before the change and the name of the backup.

These are refused before an admin sees them, whatever names are used:

- Policies that allow everywhere to everywhere, every service (or more than 10,000 ports), or traffic that is not logged.
- The interface `any` together with every address as source or destination. Between known addresses it is allowed, with a warning.
- FTP, SSH, Telnet, RPC, NetBIOS, SMB, RDP or VNC open to every address.
- Policies that block all traffic.
- Addresses larger than a /8, groups that add up to more than four of them (in a policy, that many count as every address), and changes to objects that stand for everything, such as `all`.
- Changes to an object or group that would make a policy using it break one of these rules.
- A policy without a name that does the same as one the firewall already has. A name is optional for a new policy, but
  one without a name can't be changed by an agent later.
- Names that don't exist or that another kind of object already has, settings of a present policy that Ravelin can't judge (such as negated addresses), unknown fields, and anything that Ravelin could not read from the firewall.
- Changes to an object that a policy uses negated, subnet masks with holes, and invisible characters in names.

Never possible for an agent: deleting, administrators, API keys, external connectors, playbooks, downloading backups, and approving.
Only firewall policies are looked at to see where an object is used, not VPNs or routing. A token is limited to firewalls, not to VDOMs.

Limits: 60 calls a minute per token, 10 of them reading live from firewalls (checking traffic or a change, and asking, included); 10 targets and
20 new objects per request; 20 waiting requests per token. A request nobody decides on expires after 24 hours. The last 500
requests are kept, and the log starts a new file at 10 MB, keeping one old one. If `data/agents.json` is damaged, Ravelin keeps it
as `agents.json.damaged-…` and starts with no agents, paused: make new tokens, then resume.

#### Connecting an MCP client

Any MCP client that can send a header over HTTPS works. It needs three things:

- The address, `https://<ravelin>/api/agent/mcp`, with the IP address or DNS name set in [Web address](#web-address-and-https):
  the certificate is only good for those.
- The header `Authorization: Bearer rvl_…`. There is no OAuth login.
- Trust in Ravelin's CA. Download `ravelin-ca.crt` in **Web address** and copy it to the agent's computer. Don't turn the
  certificate check off instead: anyone in between could then read the token.

**Claude Code**, with the CA in the file named by `NODE_EXTRA_CA_CERTS` (set it where you start `claude`, e.g. in `~/.bashrc`):

```bash
export NODE_EXTRA_CA_CERTS=~/ravelin-ca.crt
claude mcp add --transport http ravelin https://<ravelin>/api/agent/mcp --header "Authorization: Bearer rvl_…"
```

**Hermes**, in `~/.hermes/config.yaml`, with the line `RAVELIN_TOKEN=rvl_…` in `~/.hermes/.env`:

```yaml
mcp_servers:
  ravelin:
    url: "https://<ravelin>/api/agent/mcp"
    headers:
      Authorization: "Bearer ${RAVELIN_TOKEN}"
    ssl_verify: "/home/me/ravelin-ca.crt"
```

To test the address, the token and the certificate without an agent:

```bash
curl --cacert ravelin-ca.crt -H "Authorization: Bearer rvl_…" https://<ravelin>/api/agent/v1/
```

`401` means a wrong, expired or revoked token (the answer says which), `403` that the agents are paused, and a certificate
error that the CA or the address is not the right one.

### Web address and HTTPS

**Web address**, under **Administration** (admins only, with Docker), sets the IP address and DNS name
that Ravelin is opened at. The certificate is made for both, and renewed automatically. A change takes
effect at once, without a restart. The DNS name is optional, and your DNS server must point it to the
server. The IP address keeps working, so a wrong name does not lock you out.

The certificates are signed by a CA that belongs to this installation and never needs the internet.
To remove the browser's warning, download the CA certificate on that page, compare its fingerprint, and
install it as a trusted root on each computer.

## Project layout

```
server.js            HTTP server and JSON API
public/index.html    the whole web UI
public/login.html    login form (/login)
public/setup.html    first admin account (/setup, only while there is none)
lib/auth.js          login: password check, sessions, roles, failed-login lockout
lib/users.js         user accounts (database or data/users.json)
lib/webaddress.js    IP address and DNS name for HTTPS, configures Caddy
lib/fortigate.js     FortiGate REST API client (status, config backup, routing table)
lib/routes.js        routing tables: pull from firewalls, store, look up
lib/audit.js         security checks on a backup (Security tab)
lib/auditstore.js    runs audits in a worker thread and caches the results
lib/auditworker.js   that worker thread
lib/cve.js           CVE list from NVD, version matching, feature-in-use check (CVEs tab)
lib/threatfeeds.js   threat feeds in a backup, where they are used, live status
lib/plan.js          joins findings, CVEs and policy problems into tasks (Action plan tab)
lib/feedstore.js     threat feed status and entries: pull from firewalls, store, history
lib/compliance.js    CIS / PCI DSS control mappings and scoring (Compliance tab)
public/report.html   printable compliance report (/report)
lib/usage.js         when each policy was last used: pull + storage
lib/policydelete.js  deletes policies and documents each one
lib/policies.js      policies of a backup with their status (Policies tab)
lib/searches.js      searches saved by each user (database or data/searches.json)
lib/criteria.js      reads the lists of IPs and ports typed in IP lookup
lib/ignore.js        names of groups, objects and connectors that IP lookup ignores
lib/ipplaces.js      every setting of a backup that has an IP (IP lookup)
lib/ipalongside.js   adds a new address wherever an old one is used
lib/mitigation.js    fix steps and priority of each risky policy (Mitigation tab)
lib/push.js          creating / updating objects, external connectors, policies and administrators on firewalls
lib/agents.js        AI agents: tokens, limits, their requests and log
lib/agentplan.js     what a request of an agent would do, and the safety rules
lib/agentapi.js      the API for agents (REST and MCP), and approving their requests
test/                tests of the agent API, with a made-up firewall (`npm test`)
lib/playbook.js      playbooks: reading the YAML, checking and running it with push.js
lib/fgtparse.js      FortiOS config parser
lib/extract.js       extracts inventory records from a parsed config
lib/inventory.js     PostgreSQL ingest + queries
lib/retention.js     which backups to keep, and deleting the others
lib/fingerprint.js   tells whether two backups have the same configuration
lib/search.js        full-text search inside backup files
lib/firewalls.js     saved firewalls (database or JSON file)
lib/proxies.js       proxies saved for reuse (database or data/proxies.json)
lib/secrets.js       API key encryption (AES-256-GCM)
lib/db.js            shared PostgreSQL pool + schema setup
scripts/ingest.js    CLI: load backup files into the database
db/schema.sql        database schema
data/master.key      master key for API key encryption (generated at first start)
data/firewalls.json  saved firewalls when running without a database
data/proxies.json    saved proxies when running without a database
data/push-log.jsonl  log of every config push
data/agents.json     AI agents (tokens as hashes) and their requests
data/agent-log.jsonl log of every call of an agent
data/playbooks/      saved playbooks (*.yml)
data/cve-cache.json  CVE list downloaded from NVD
data/backup-cleanup.jsonl  log of the deleted backups
data/audit-cache/    audit result of each backup (safe to delete: it is worked out again)
backups/             backup files (*.conf) + device metadata (*.meta.json)
```

## API

| Method | Path                                         | Description                          |
|--------|----------------------------------------------|--------------------------------------|
| POST   | `/api/login`                                 | Log in: `{ user, password }`; sets the session cookie. Everything else answers `401` without it |
| POST   | `/api/logout`                                | End the session                      |
| GET    | `/api/login/info`                            | `{ firstStart }`: whether the temporary login `admin` / `admin` works (no account yet) |
| POST   | `/api/setup`                                 | Create the first admin: `{ user, password, name }` (`name`: optional DNS name). Only from a session of the temporary login |
| GET    | `/api/me`                                    | The logged-in user and role          |
| POST   | `/api/me/password`                           | Change your own password: `{ current, password }` |
| GET    | `/api/webaddress`                            | The IP address and DNS name set for HTTPS, and the CA's fingerprint |
| PUT    | `/api/webaddress`                            | Set them (admin): `{ ip, name }`     |
| GET    | `/api/webaddress/ca.crt`                     | The CA certificate (PEM)             |
| GET    | `/api/users`                                 | List accounts (admin)                |
| POST   | `/api/users`                                 | Add an account (admin): `{ user, role: "admin"\|"viewer", password }` |
| PATCH  | `/api/users/:name`                           | Change `role`, `disabled` or `password` of an account (admin) |
| DELETE | `/api/users/:name`                           | Delete an account (admin)            |
| GET    | `/api/firewalls`                             | List firewalls (without API keys)    |
| POST   | `/api/firewalls`                             | Add a firewall                       |
| PATCH  | `/api/firewalls/:id`                         | Replace a firewall's categories: `{ categories: ["Name", "Another name"] }`, or its proxy: `{ proxy: "http://10.0.0.1:8080", proxyUser, proxyPassword }` (`proxy: ""` = direct) or `{ savedProxy: id }`. `saveProxy: true` also saves the proxy for reuse |
| GET    | `/api/proxies`                               | Saved proxies, without passwords (admin) |
| DELETE | `/api/proxies/:id`                           | Remove a saved proxy (admin); firewalls that use it keep it |
| DELETE | `/api/firewalls/:id`                         | Remove a firewall                    |
| PUT    | `/api/vdom-categories`                       | Set the VDOMs of a VDOM category: `{ name, was, vdoms: [{ firewall: id, vdom }] }`; `was` is its present name, left out for a new one. `GET /api/firewalls` returns them as `vdomCategories` |
| DELETE | `/api/vdom-categories/:name`                 | Delete a VDOM category |
| GET    | `/api/categories`                            | Names of the categories in use |
| POST   | `/api/firewalls/:id/test`                    | Test the connection                  |
| POST   | `/api/firewalls/:id/backup`                  | Take a backup                        |
| POST   | `/api/test`                                  | Test credentials before saving       |
| GET    | `/api/backups`                               | List backup files                    |
| GET    | `/api/backups/cleanup`                       | Backups that need not be kept, with the reason and the `id` of the list |
| POST   | `/api/backups/cleanup`                       | Delete the backups of that list: `{ id }`; refused if the list has changed |
| GET    | `/api/backups/:file`                         | Download a backup                    |
| POST   | `/api/backups/:file/ingest`                  | Load a backup into the inventory     |
| GET    | `/api/search?q=&regex=1&case=1&in=&file=&after=&latest=1` | Search inside backups (`after` = lines below each match, `latest=1` = newest backup per device) |
| GET    | `/api/firewalls/:id/vdoms`                   | VDOM names on the device             |
| GET    | `/api/firewalls/:id/objects?vdom=`           | Object names on the device (for autocompletion) |
| GET    | `/api/audit?file=&history=`                  | Security audit of the newest backup per device (or one file) and the changes between its last `history` (default 20) backups |
| GET    | `/api/cves?refresh=1&cached=1`               | CVEs of the FortiOS version in the newest backup per device, each with a result from the config (`refresh=1` downloads the CVE list again, `cached=1` never downloads) |
| GET    | `/api/threatfeeds`                           | Threat feeds in the newest backup per device: settings, where each is used, issues and the newest stored status |
| POST   | `/api/firewalls/:id/threatfeeds`             | Live status of each threat feed of that firewall's newest backup (last download, error, entries); stored when the database is configured |
| GET    | `/api/compliance?framework=&file=`           | Compliance with `cis` (default) or `pci` of the newest backup per device (or one file): score, counts and every control's status with its evidence |
| GET    | `/report?framework=&file=`                   | Printable compliance report (HTML, save as PDF from the browser) |
| GET    | `/api/policies`                              | Every firewall policy of the newest backup per device, with its status, when its schedule ends and when it was last used |
| POST   | `/api/policies/delete`                       | Back up, check, document and delete policies of one firewall (admin, `ENABLE_PUSH=1`) |
| GET    | `/api/policies/deletions`                    | Documentation of the deleted policies (`?batch=` for one deletion) |
| GET    | `/api/plan`                                  | Tasks for the newest backup per device, most urgent first: firewalls, objects and commands |
| GET    | `/api/mitigation`                            | Risky policies of the newest backup per device and how to fix each one |
| GET / POST | `/api/searches`                          | Your saved searches / save one. Body: `{ view, name, params }` with `view` = `iplookup` or `inventory` |
| DELETE | `/api/searches/:id`                          | Delete one of your saved searches |
| POST   | `/api/traffic`                               | Which policy a connection hits, asked live: `{ connections: [{ source, destination, protocol: "tcp"\|"udp"\|"icmp", port }], targets: [{ firewall: id, vdom }] }`, at most 200 checks (connections x VDOMs). Read-only on the firewalls |
| GET    | `/api/ip/places?c=&broader=1&fw=&vdom=&match=` | Every setting of the newest backup per device that has any of the IPs or networks (lists); `fw` (hostname, repeatable) searches only those firewalls |
| POST   | `/api/ip/alongside`                          | Create an address and add it to the groups and policies that use an old one (admin, `ENABLE_PUSH=1`). Body: `{ oldIp, newIp, name, comment, dryRun, targets: [{ firewall: id, vdom, places: [id] }] }`; `dryRun` only reads and returns the `places` to pick from |
| GET    | `/api/push/status`                           | Whether pushing is enabled, object types, which are global / can be listed / can be appended to |
| POST   | `/api/push`                                  | Create / update an object on firewalls. Body: `{ targets: [{ firewall: id, vdom }], type, data, update, append, dryRun }`, with `scope: "vdom"` for external connectors of the VDOMs instead of global ones (or `firewalls: [ids], vdom`); `type` = `address`, `addrgrp`, `service`, `servicegrp`, `schedule`, `schedonce`, `feed`, `admin`, `apiuser`, `policy`; `objects: [{ type, data }]` are created first where missing; `append` adds group members instead of replacing them; `dryRun` only checks |
| POST   | `/api/push/validate`                         | Check one object definition (`{ type, data }`) without touching a firewall |
| POST   | `/api/push/delete`                           | Delete an entry (administrator, API administrator, address, group, service, schedule, external connector) from firewalls. Body: `{ targets: [{ firewall: id, vdom }], type, name }`, with `scope: "vdom"` as in a push (or `firewalls: [ids]` for root) |
| GET    | `/api/firewalls/:id/existing?type=&vdom=&scope=`    | What the firewall (VDOM) has of a type today, read live |
| GET / POST | `/api/playbooks`                         | List playbooks / save a new one. Body: `{ source }` (YAML). Admins only, like the rest of `/api/playbooks` |
| GET / PUT / DELETE | `/api/playbooks/:id`             | Read, replace (`{ source }`) or delete a playbook |
| POST   | `/api/playbooks/run`                         | Check or run a playbook. Body: `{ source, dryRun, checked }`; `dryRun` only reads and returns `checked`, which the run must send back |
| POST   | `/api/playbooks/edit`                        | Read a playbook's text, or change it first: `{ source, op }` with `op` = `set` (`name`, `hosts`, `vdoms`), `add` / `replace` (`index`, `step: { type, state, scope, data, name }`, `objects`), `remove` (`index`), `move` (`index`, `to`) or `var` (`name`, `value`, `host`, `remove`). `step.many: [{ name, ip }]` or `[{ name, fqdn }]` makes several addresses, and `step.prefix` goes before their names. Returns `{ source, model }`, saves nothing |
| POST   | `/api/playbooks/add`                         | Add a push as tasks to a playbook's text. Body: `{ source, hosts, vdoms, type, scope, data, append, objects }`; returns `{ source }`, saves nothing |
| GET    | `/api/push/history?limit=`                   | Recent pushes, newest first          |
| POST   | `/api/firewalls/:id/routes`                  | Read the routing table of every VDOM and store it |
| GET    | `/api/routes/snapshots`                      | List stored routing tables           |
| GET    | `/api/routes/snapshots/:id?vdom=&type=&q=&limit=&format=csv` | Routes of one pull (`q` = IP / prefix or text) |
| DELETE | `/api/routes/snapshots/:id`                  | Delete a stored routing table        |
| GET    | `/api/routes/lookup?q=&mode=best\|covering\|inside&all=1` | Which route each firewall / VDOM uses for an IP or network |
| GET    | `/api/inventory/iplookup?c=src:10.1.2.3&c=and:port:443&broader=1&any=1&all=1&skip=&nogroups=1&nofeeds=1&skipsvc=&noanyport=1&broadports=1&fw=&vdom=&action=&status=&match=&text=&withpol=1` | Address objects with any of the IPs, and the policies that match the conditions `c=[and:\|or:][not:]field:values`, with `field` = `any`, `src`, `dst` or `port` (also `q=&src=&dst=&port=&op=and\|or`, all joined alike); `skip` (names), `nogroups` and `nofeeds` ignore objects, groups and threat feeds, `skipsvc` (names) and `noanyport` services; `broadports` adds services with a wider range than the port; `fw` (hostname, repeatable) searches only those firewalls; `vdom`, `action` (`accept`, `deny`), `status` (`enable`, `disable`), `match` (`exact`, `inside`, `broader`), `text` and `withpol` narrow the results; `any` includes the address `all`, `all` every snapshot |
| GET    | `/api/inventory/snapshots`                   | List inventory snapshots             |
| GET    | `/api/inventory/snapshots/:id/:section`      | Rows of one section of a snapshot    |
| GET    | `/api/inventory/snapshots/:id/xref/:section?vdom=&name=` | Settings, contents and where-used of one object (`name` = policy ID / route seq for policies) |
| GET    | `/api/auto`                                  | The automatic jobs (backups, routes, threat feeds, policy usage, cleanup): how often, and the last result per firewall |
| GET / POST | `/api/agents`                           | AI agents, their requests and log / create a token: `{ name, access: "read"\|"objects"\|"policies", firewalls: [ids], days }` (admin, like the four below) |
| DELETE | `/api/agents/:id`                            | Revoke a token |
| PUT    | `/api/agents/paused`                         | Stop or resume all agents: `{ paused }` |
| POST   | `/api/agents/requests/:id/approve`           | Approve and apply a request: `{ digest, password }`; `digest` is the one shown with the request |
| POST   | `/api/agents/requests/:id/reject`            | Reject a request: `{ note }` |

For AI agents, with a token instead of a session, under `/api/agent/v1` (the same as tools in MCP at `/api/agent/mcp`):

| Method | Path | Description |
|--------|------|-------------|
| GET    | `/`                       | What the token can do, and its limits |
| GET    | `/firewalls`              | Firewalls it can see |
| GET    | `/policies?firewall=&vdom=&text=&offset=&limit=` | Policies in the newest backup |
| GET    | `/findings?firewall=&severity=&offset=&limit=` | Security findings and how to fix them |
| GET    | `/find-ip?firewall=&ip=&broader=true` | Where an IP is configured |
| GET    | `/objects?firewall=&vdom=&type=&text=&offset=&limit=` | Objects on the firewall, read live |
| POST   | `/traffic`                | Which policy a connection hits, asked live: `{ source, destination, protocol, port, targets: [{ firewall, vdom }] }`, at most 10 targets. Changes nothing |
| POST   | `/checks`                 | What a change would do: `{ type, mode: "create"\|"update"\|"append", data, objects, targets }`. Stores nothing |
| POST   | `/requests`               | Ask for it: the same with `reason` and `ticket`. `202` when it waits for an admin, `422` when the safety rules refuse it |
| GET    | `/requests`, `/requests/:id` | Its own requests and their results |
| POST   | `/requests/:id/cancel`    | Withdraw one |
| GET    | `/openapi.json`           | Description of all this |

Lists come in pages of 100 (`limit` up to 500). `reason` is needed, 10-1000 characters; `ticket` is optional. Errors are
`{ error, code }`; `429` has a `Retry-After`.

Sections: `interfaces`, `policies`, `addresses`, `addrgrps`, `services`, `servicegrps`, `routepolicies`, `phase1`, `phase2`,
`vips`, `ippools`, `sslvpn`. Correlation (`xref`) works for `policies`, `routepolicies`,
`addresses`, `addrgrps`, `services`, `servicegrps`, `vips` and `ippools`; references are stored in `object_refs`.

## Security

- **Login.** Every page and API call needs a session. Accounts are managed under **Users**
  in the web UI and stored in the `users` table (database mode) or `data/users.json` (file
  mode); nothing about them lives in `.env`.
  - Passwords need at least 12 characters and are kept only as scrypt hashes.
  - **Roles.** *Admin* can do everything, including managing accounts. *Read-only* can look
    at the firewalls in the Overview, backups, inventory and reports, and run the read-only threat feed status
    check; the server refuses everything else (`403`), adding or removing firewalls, categories and
    the Push tab included.
  - **First start.** While there is no account, the temporary login `admin` / `admin` works.
    It can only open `/setup`, which creates your own admin account; right after, the
    temporary login stops working (it is never stored) and you continue as the new admin.
    Until then anyone who can reach the port can do the same, so create the account right
    after starting, or let only your computer reach the server for that moment.
  - **Upgrading from the single login.** `AUTH_USER` / `AUTH_PASSWORD` and `data/auth.json`
    are no longer read: after upgrading, log in with the temporary login and create your account.
  - No one can delete, disable or demote themselves, and the last enabled admin stays an
    admin. A new password, role or disabled state logs that user out everywhere.
  - Sessions live in memory: they end after 12 hours without activity, on **Log out**, and
    when the server restarts. Five wrong passwords from one address, or in the
    sessions of one user, lock it out for 15 minutes. Failed logins are logged.
  - Pushes and deletions in `data/push-log.jsonl` record the user who made them.
  - The session cookie is `HttpOnly` and `SameSite=Strict`, and requests from other sites
    are refused. There is no two-factor authentication.
  - With Docker, only HTTPS is reachable. **Without Docker the app speaks plain HTTP**, so on a network
    the password travels unencrypted. It listens on `0.0.0.0` by default; set `BIND=127.0.0.1` to
    keep it local, or put a reverse proxy with HTTPS in front.
- **API keys are encrypted at rest** with AES-256-GCM, in the `firewalls` table
  (database mode) or `data/firewalls.json` (file mode). The key is never sent to
  the browser, not even masked.
  Each encrypted key is bound to its firewall's id, so it cannot be copied onto
  another record.
- **Proxy passwords**, also those of saved proxies, are encrypted the same way and never sent to the browser. A proxy only
  relays the encrypted connection, but with **Verify TLS cert** off it could pose as the
  firewall and read the API key: turn it on, or use only proxies you trust. The login to the
  proxy itself is sent to it unencrypted (HTTP Basic).
- **The master key is never stored in the database.** It comes from `FGT_MASTER_KEY`
  or from `data/master.key`, which is generated (mode `0600`) on first start. A
  database dump alone does not reveal any API key.
  - **Back up the master key** separately from the database. Without it, the stored
    API keys cannot be decrypted and every firewall has to be re-added.
  - For production, set `FGT_MASTER_KEY` from a secret manager or systemd
    credential (`openssl rand -base64 32`) instead of keeping a key file next to the app.
  - Anyone who has both the master key and the database (or who controls the
    running server) can decrypt the keys. Give the FortiGate API user a
    **read-only** profile and restrict its **trusted hosts** to this server.
- **Pushing changes is off by default.** With `ENABLE_PUSH=1`, any admin
  can change firewall policies and create, change or delete administrators and API administrators. Pushing also needs a
  **read-write** API profile; limit it to Firewall configuration (and the VDOMs you manage), add
  System only if you manage administrators here, or keep read-only firewalls for backups only.
- **AI agents** have their own API and their own tokens; a token doesn't work anywhere else, and a session doesn't work there.
  Tokens are kept as hashes, expire, and stop working when their creator is no longer an admin. An agent gets 60 calls per minute,
  10 of them reading from firewalls, and 20 waiting requests. Approving asks for the password again, so that a program that
  controls an admin's browser can't do it alone. What an agent reads (policies, addresses, findings) goes to whoever runs its AI model.
- Backups contain the full configuration. `data/` and `backups/` are set to mode
  `0700`, files to `0600`, and both are git-ignored. Treat them as secrets.
- Leave **Verify TLS cert** on wherever the firewall has a trusted certificate.
- The **CVEs** tab is the only feature that contacts the internet: it downloads the public
  FortiOS CVE list from `services.nvd.nist.gov`. The request carries the product name only.
  On a server without internet access the tab reports that the list could not be downloaded.

## License

[MIT](LICENSE). Ravelin is not affiliated with or endorsed by Fortinet. FortiGate and FortiOS
are trademarks of Fortinet, Inc.
