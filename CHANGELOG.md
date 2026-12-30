# Changelog

## Unreleased

- **FortiGate red** instead of blue: menu, buttons, links, login page and reports, in the light and dark themes.
  Buttons that delete are now outlined, so they don't look like the main button.
- **Playbooks**: **Several** addresses in one step can also be FQDNs, one per line, and **Name prefix** goes before
  every name. The prefix is kept with the step.
- **Select Entries** has **Add all** for the new objects, such as the ones earlier steps of a playbook create.

## 2026-12-25 — v0.2.0

- Second tagged release, with everything below down to v0.1.0. The main news: **Traffic check**, and **AI agents**
  over MCP.
- **Upgrading with Docker:** Ravelin is now at `https://<IP of the server>`, no longer at port 5555. See **HTTPS** below.

## 2026-12-25 — Traffic check

- New **Traffic check** page: type a source, a destination and a port, tick the VDOMs the traffic goes through, and see
  in each one which policy allows or blocks it. The firewalls answer live; nothing changes on them.
- One line for each VDOM. **Details** opens the policy: what its objects have and which one matches, routes, NAT, log,
  security profiles and use.
- **Add connection** checks several at once in the same VDOMs.
- **Summary to paste**: the answer as text, with a button to copy it.
- AI agents can ask the same: `check_traffic` in MCP, `POST /api/agent/v1/traffic` in REST. It only reads.

## 2026-12-25 — Overview starts with the firewalls and their VDOMs

- **Overview** shows one line per firewall: name, model, version, management IP and its VDOMs, which open in the
  Inventory. It has a search. The problems are no longer there: see **Action plan** and **Detailed reports**.
- **Firewalls** now warns when the disk of the backups has less than 10% free or a cleanup fails.
- **Backups** is no longer in the menu: open it with **Backup files** in **Firewalls**. Links to it still work.
- **Firewalls**, with the categories of firewalls and VDOMs, is under **Administration** and only for admins. Read-only
  accounts could not change anything there before either; now they don't see it, and have **Backup files** in the menu.

## 2026-12-25 — A pass over everything

**AI agents**
- An approval only covers what was shown: long lists are complete, a comment changed along with a group is listed, two
  objects can't share a name, and each firewall is checked again just before its change. A request that the safety rules
  refuse by now can't be approved.
- Closed ways around the rules: TCP written as IP protocol 6, wildcard addresses, masks with holes, extra objects, groups
  used negated, hidden characters, very long texts.
- The page shows what goes from where to where, before and after, and has settings to copy for the usual agents.
- Tokens, requests and the log survive a full disk, a damaged file and a clock change. MCP clients are told why when agents
  are paused or call too often.

**Pushes**
- Changes to the same VDOM wait for each other. Policies are matched by their exact name, an unclear answer is checked
  instead of trusted, members that can't be read are not overwritten, and a policy is read again before it is deleted.
- Stopping Ravelin waits for running changes.

**Security**
- Passwords can't be guessed in parallel, a login under way ends when its account is disabled, and pages can't be framed.
- A slow regex search is stopped instead of holding up the server.
- Encrypted values under any name are redacted in the inventory. Snapshots loaded before keep them: load those again.

**Backups, audit and CVEs**
- The cleanup tells firewalls with "_" in their names apart, and stops when more than half of the backups are due by age.
- An incomplete CVE list no longer replaces a good one, and more version ranges are understood.
- FortiOS branches past their support are reported. Policies on zones and SD-WAN are judged; fewer false "shadowed" ones.

**Speed**
- IP lookup of large networks takes seconds instead of minutes, and large tables stay responsive while you type.
- After login you return to the page you were on.

## 2026-12-24 — AI agents

- New **AI agents** page: tokens for AI agents, which can read the firewalls you tick and ask for changes.
  They never change a firewall: an admin approves each request there, with their password.
- Ravelin works out what a request does on each firewall and refuses the dangerous ones (everywhere to
  everywhere, every service, RDP or SSH open to every address…), also behind group and object names.
- An approval backs the firewalls up, checks that they are still as shown, goes one firewall at a time,
  stops at the first failure and reads the change back.
- **Pause all agents** stops them all at once. Every call is logged in `data/agent-log.jsonl`.
- New: `/api/agent/v1/…` (REST), `/api/agent/mcp` (MCP) and `/api/agents`. `npm test` runs the first tests.
- The README tells how to connect Claude Code, Hermes and other MCP clients, and the limits of a token.
- Tests that play a hostile agent (`test/redteam.test.js`).

## 2026-12-24 — Policies: export to CSV

- **Export** in **Policies**: the open list, or a **Cleanup report** with the disabled, schedule-expired
  and unused policies and the reason of each one. It makes one CSV per VDOM, in a ZIP file when there are several.
  The last row of each CSV has all its policy IDs separated by commas.

## 2026-12-24 — Backup retention

- New **Backups to clean up** in **Backups**: repeated backups of an unchanged configuration (the first
  and the last are kept), and older ones thinned out to one per day after 7 days, one per week after
  90 days, one per month after a year and none after 3 years. Their inventory snapshots go with them.
- By default it only lists them. `BACKUP_CLEANUP=on` deletes them once a day; `BACKUP_KEEP_…` sets the ages.
- The newest backup of each firewall and those taken before deleting policies are never deleted.
- **Overview** warns when the disk of the backups has less than 10% free or a cleanup fails.
- With Docker, `BACKUPS_PATH` keeps the backups in a folder of the server instead of a volume.
- New: `/api/backups/cleanup`.

## 2026-12-24 — VDOM categories

- New **VDOM categories** in **Firewalls**: named groups of VDOMs, apart from the categories of the firewalls.
- **Playbooks** can run only on the VDOMs of a category: `vdoms: [{ category: name }]` in YAML.
  The page lists the firewalls and VDOMs it will run on.
- The **VDOM** filter of **Inventory** and **IP lookup** offers the VDOM categories too.
- **Policies**, **Security** and **Mitigation** can be filtered by VDOM, VDOM category and firewall
  category, and **Policies** also by action. The filters are kept in the address.
- New: `PUT /api/vdom-categories`, `DELETE /api/vdom-categories/:name` and the column `firewalls.vdom_categories`.

## 2026-12-24 — IP lookup: policies first

- The results of **IP lookup** start with the policies, already open when there are up to 5 firewalls.
  Address objects, threat feed entries, firewalls without policies and **Where it is configured** are folded below.

## 2026-12-24 — HTTPS

- With Docker, Ravelin is served over **HTTPS on port 443** by a new `caddy` container. Port 80
  redirects to it, and port 5555 is no longer published.
- New **Web address** page under **Administration**: the IP address and DNS name the certificate is
  made for, and the CA certificate to install on your computers. The first-start page asks for the DNS name too.
- The lockout after failed logins still counts each client on its own behind the proxy (`TRUST_PROXY`).
- **Upgrading:** open `https://<IP of the server>` instead of `http://…:5555`. `PORT` is replaced by
  `HTTPS_PORT` and `HTTP_PORT` with Docker.
- New: `/api/webaddress`.

## 2026-12-24 — IP lookup: several IPs, source, destination and ports

- **IP lookup** takes several IPs, networks and ranges at once, typed or pasted as a list.
- A search is a list of conditions on source, destination, either of them, or destination port, each
  joined to the one above by **AND** or **OR**, and negated with **is not**. A line below says how the search is read.
- **Destination port** has a choice of **TCP**, **UDP** or either, and finds only services with exactly that
  port. **Include broader port ranges (ALL)** adds `ALL` and the like.
- **Search in** chooses which firewalls to search, with a checkbox for each one, by name or by category.
- **Only** narrows the search by VDOM, action, status, match and text before it runs, in place of the
  filters below the results. It is kept in the address and in saved searches.
- **Ignore** keeps address groups, objects and external connectors, by name or all of them, from
  bringing policies into the results. Policies that have nothing else as source or destination are left out.
- **Ignore services** does the same for services, by name or all those open to every port, such as `ALL`.
- The result tables of **IP lookup** can be sorted by any column.
- **Export CSV** in **IP lookup** and **Inventory**, with what is on screen and in that order.
- **Include address all** also lists the address `all` and the policies using it. Negated fields are marked.
- **Save this search**, in **IP lookup** and **Inventory**, keeps a search under a name. Each user has their own.
  New: `/api/searches` and the table `saved_searches`.
- The **Inventory** search takes several terms separated by commas.
- Fixed: a search for a network left out the IP range objects inside it, and showed the objects inside
  it as `broader`.

## 2026-12-24 — Playbooks

- New **Playbooks** page under **Administration**: a list of steps, similar to Ansible, that
  brings several firewalls to the same objects and policies. Steps are made with the forms of Push, or
  written in YAML. **Check** shows what differs, **Run**
  changes only that. It has variables, values per firewall, loops, and firewalls chosen by category.
- **Push** has **Add to playbook**, which turns the form into a task.
- **Recent pushes** names the playbook a change came from.
- New dependency: `yaml`. New: `/api/playbooks`, `POST /api/playbooks/run`, `/edit` and `/add`.

## 2026-12-23 — Push: new layout

- **Push** is laid out in three steps: firewalls, what to push, and preview, then push. The firewalls
  stay in view while the form scrolls, and the object types are grouped by family.
- A policy shows its source and destination on each side of the firewall, open for ACCEPT and
  closed for DENY.
- A bar at the bottom always shows what will be pushed and where, links to the required fields that
  are still empty, and says when the form has changed since the preview.
- **Select Entries** opens on the left, so on a wide window it no longer covers the form.
- Fixed: **Preview** failed with "Cannot destructure property 'devices'" since the action plan was
  added, so nothing could be pushed.
- Fixed: after a push, the **Push** button could be used again without a new preview.

## 2026-12-23 — Push: REST API administrators

- **Push** can list, create, edit and delete REST API administrators on several firewalls at once,
  with the same preview and log as the other objects.
- A new account gets an API key per firewall, and the key of an existing one can be replaced.
  Keys are shown once, in the result, and are never stored or logged.
- The account Ravelin itself uses on a firewall can be edited, with a warning, but it is never
  deleted and its key is never replaced.
- `POST /api/push` and `POST /api/push/delete` take the type `apiuser`. With `new-key: true` in
  `data` an update replaces the key; new keys come back as `apiKey` in each result.

## 2026-12-23 — Action plan

- New **Action plan** under **Assess**: one ordered list of what to do, instead of five reports
  to read. Each task has the firewalls that need it, what to check before and the commands to copy.
- Security, CVEs, Compliance, Mitigation and Policies are now under **Detailed reports** in the menu.
- **Overview** links to the plan with **What to do first**.
- New: `GET /api/plan`. `GET /api/cves` also gives `fixedIn` per CVE, and the steps of
  `GET /api/mitigation` a `key`.

## 2026-12-23 — Threat feeds page removed

- The **Threat feeds** page is gone from the **Assess** menu. Feeds are still in **Inventory →
  Objects → Threat Feeds**, **IP lookup** and **Push**, and their status and entries are still
  stored automatically. The API is unchanged.
- A feed in the **IP lookup** results now opens in Inventory.

## 2026-12-23 — New look, Overview by problem and faster loading

- **Overview** lists what to fix by problem, most urgent first, with the firewalls that have it,
  instead of one line per firewall and problem. The firewall table is sorted worst first and
  shows the findings by severity and the exploited CVEs.
- On a wide window the menu stays open beside the page; the menu button folds it away and the
  choice is remembered. On a narrow one it opens over the page as before.
- New look in Prussian blue, light and dark, with the Archivo font served by the app itself.
  Login and first start match. Red, amber and green still only mean fail, review and pass.
- Pages are sent compressed (about 92 KB instead of 334 KB for the app), and Overview loads its
  data once instead of twice, at start and when going back or forward.
- Fixed: the object details in **Inventory** opened at the bottom of the page, not as a side panel.
- Fixed: Firewalls, Backups, Mitigation and Users scrolled sideways on a phone.

## 2026-12-23 — External connectors: global or per VDOM

- **Push** asks for the **Scope** of external connectors. **Global** (the default) goes once to
  each ticked firewall, without picking VDOMs; **VDOM** goes to the ticked VDOMs. The list shows
  the connectors of the chosen scope.
- On a firewall with VDOMs a new global connector needs a name that starts with `g-`; the form
  starts with it. A connector of a VDOM cannot have that prefix.
- The preview no longer makes the page scroll sideways on a narrow screen.
- `POST /api/push`, `POST /api/push/delete` and `GET /api/firewalls/:id/existing` take
  `scope=vdom` for the type `feed`; without it they work with the global connectors.
- Fixed: global connectors were sent with `global=1`, which FortiOS ignores, so they were refused
  in VDOM `root` ("the table name should not start with 'g-'"). They now use `scope=global`.

## 2026-12-23 — Push: external connectors

- **Push** can create, edit and delete external connectors (threat feeds) on several firewalls
  and VDOMs at once, with the same preview, live list and log as the other objects.
- On a firewall with VDOMs, a name that starts with `g-` is pushed once, as a global connector.
- The password is never read back, logged or shown. Empty on an update keeps the stored one.
- IP address feeds can be picked as source, destination or group member under **Select Entries**.
- `POST /api/push` and `POST /api/push/delete` take the type `feed`. The API admin needs
  read-write access to Security Fabric.

## 2026-12-23 — Saved proxies

- **Save this proxy** keeps a proxy with its login, to pick it under **Saved proxy** for other
  firewalls instead of typing it again. Each firewall gets its own copy.
- New: `GET /api/proxies` and `DELETE /api/proxies/:id`. `POST /api/firewalls` and
  `PATCH /api/firewalls/:id` take `savedProxy` and `saveProxy`, `POST /api/test` takes
  `savedProxy`. Existing databases get the new table on the next start.

## 2026-12-23 — IP lookup: where an IP is configured, and a new IP next to it

- **IP lookup** lists every setting that has the IP in the newest backup of each firewall
  (interfaces, VIPs, routes, VPN peers, DNS, address objects…), also without the database.
- **Add a new IP next to it** creates an address and appends it to the groups and firewall
  policies that use the old one, after a preview read from the firewalls. The old one stays.
- IP lookup no longer shows the route each firewall uses. The routing tables are still in the
  Inventory, and `GET /api/routes/lookup` still answers.
- New: `GET /api/ip/places` and `POST /api/ip/alongside`.

## 2026-12-22 — Policies tab: disabled and schedule-expired policies on their own

- New **Policies** tab under Assess that separates disabled from enabled firewall policies,
  with counts per firewall, a firewall filter and search.
- **Expired schedule** in the same tab lists policies whose one-time schedule has ended.
- **Unused** lists enabled policies without traffic for a number of days you choose. When each
  policy was last used is read from the firewalls every hour (`AUTO_USAGE_HOURS`) and stored in
  the database, because a firewall forgets it when it restarts. Existing databases get the new
  tables on the next start.
- Admins can delete disabled, expired and unused policies there (needs `ENABLE_PUSH=1`). The
  firewall is backed up first, each policy is checked again, and who, when, why and the commands
  to restore it are kept in the database. `/deletions` shows that as a document to print.
- New: `GET /api/policies`, `POST /api/policies/delete` and `GET /api/policies/deletions`.

## 2026-12-22 — Push: no false error when the firewall does not answer

- A firewall can apply a change without answering, which was shown as failed after 20 seconds.
  Ravelin now reads the entry back: with the pushed settings in place the push counts as done,
  otherwise the error says what is missing. The change is never sent twice.

## 2026-12-22 — Push: change the password of an existing administrator

- FortiOS refuses the password in a normal update (HTTP 403). With the current password, it is
  now changed through its own request. Without it, Ravelin can delete the account and create it
  again with the settings it had, after closing its open sessions.

## 2026-12-22 — Proxy per firewall

- A firewall can be reached through an HTTP proxy, with an optional username and password. Set
  it when adding the firewall or with **Proxy** in its row; empty means a direct connection, and
  each firewall can have a different one. Existing firewalls stay direct.
- `POST /api/firewalls`, `POST /api/test` and `PATCH /api/firewalls/:id` take `proxy`,
  `proxyUser` and `proxyPassword`. Existing databases get the new columns on the next start.

## 2026-12-22 — Firewall categories

- Firewalls can be labelled with one or more categories, which you name yourself. Set them
  with **Categories** in the firewall's row.
- Category buttons filter the Firewalls list, the Overview, the Inventory's firewall filter
  and the Push targets. With a filter on, **Back up all** backs up only the firewalls shown.
- New: `PATCH /api/firewalls/:id` and `GET /api/categories`. Existing databases get the new
  column on the next start.
- Fixed: the firewall names in the Inventory's firewall filter were drawn at the right edge of
  the window instead of in the list.

## 2026-12-22 — No more freezes while backups are audited

- The security audit ran inside the web server and compared every firewall policy with all the
  ones above it. With thousands of policies and several backups per firewall that took many
  minutes, during which nothing answered: it looked as if the database connection was lost.
  - Finding policies covered by an earlier one now uses an index instead of comparing all
    pairs. The findings are the same.
  - Audits and the mitigation guidance run in a worker thread, so the site keeps answering.
  - Results are kept in `data/audit-cache/`, so a restart does not repeat them. New backups are
    audited as soon as they are taken. An audit is redone when one of its certificates starts
    to expire or expires, or when the checks change.
- A firewall that drops the connection halfway through an answer is now reported as an error.
  Before, that request never ended and stopped all automatic backups, routing table and threat
  feed updates until a restart.
- A lost database connection no longer ends the process: the next query opens a new one.
  Waiting for a connection fails after 15 seconds instead of never.

## 2026-11-30 — See and edit configured objects; add members to an existing group

- The Push page lists what the ticked firewalls already have for addresses, address groups,
  services, service groups and schedules, as it did for administrators: read live from each
  ticked VDOM, with a filter for long lists, which firewalls/VDOMs have each entry, and a
  "differs" mark when they disagree. **Edit** loads an entry into the form (with "Update"
  ticked); **Delete** removes it from every ticked VDOM that has it. Kinds of objects the
  form does not cover (geography addresses, proxy services, …) are listed but cannot be
  edited.
- `POST /api/push/delete` now takes `targets: [{ firewall, vdom }]` like `POST /api/push`
  (the old `firewalls: [ids]` form still works and means root).

- Pushing an address group or service group that already exists used to replace its member
  list with the members in the form. A new option, **Add the members to an existing group
  instead of replacing them**, reads the group's current members on each firewall and adds
  only the missing ones. The preview lists what each firewall will get, and a group that
  already has every member is left untouched.

## 2026-11-23 — v0.1.0, first release

- First tagged release. Ravelin is now licensed under the [MIT license](LICENSE).
- The README explains who Ravelin is for and how it helps, and shows screenshots from a demo
  with made-up firewalls.

## 2026-11-22 — Renamed to Ravelin

- The app was called "FortiGate Backup" in the interface, which named only one of its features.
  It is now **Ravelin** (a fortification that guards a fort's gate): page titles, header, login,
  setup, the compliance report footer, the server's start-up line, `package.json` and the
  User-Agent sent to NVD.
- Unchanged, so existing installs keep working: the Postgres database, user and password
  (`fortiinv`) in `docker-compose.yml` and `DATABASE_URL`.

## 2026-11-22 — Side menu

### Changed: navigation moves into a hamburger menu
- The row of twelve tabs in the header is replaced by a ☰ button that opens a side menu.
  The views are grouped there under Devices, Look up, Assess and Administration (admins only),
  with the same counts as before.
- The header now shows only the menu button, the app name, the current view and the theme toggle.
- Your name and role, **Change password** and **Log out** moved to the foot of the menu.
- The menu is a modal: Esc, clicking outside or picking a view closes it.

## 2026-11-22 — User accounts

### New: user accounts and roles
- The single login from `AUTH_USER` / `AUTH_PASSWORD` (or `data/auth.json`) is replaced by
  user accounts, stored in the `users` table (or `data/users.json` without a database), with
  scrypt-hashed passwords.
- Two roles: **Admin** (everything) and **Read-only** (looks, changes nothing). The server
  enforces it; the UI hides what a read-only account cannot use, the Push tab included.
- **Users** tab (admins): add accounts, make admin / read-only, set a password, disable,
  delete. The last enabled admin cannot be removed, and no one can demote or delete themselves.
- The account button in the header changes your own password.
- First start: log in with the temporary login `admin` / `admin`. It can only open `/setup`, which
  creates your own admin account; the temporary login stops working right after.
- The push log records who made each push or deletion (**By** column in Recent pushes).

### Upgrading
- `AUTH_USER` / `AUTH_PASSWORD` and `data/auth.json` are no longer read; remove them. After
  upgrading, log in with `admin` / `admin` and create your own admin account.

## 2026-11-22 — Threat feed contents in the inventory

### Fixed
- Opening a policy (or group) that uses a threat feed showed only the feed's name. It now
  shows its type, URL, number of entries, status and the first 100 entries from the newest
  status check, so it works even before the backups are re-ingested into `threat_feeds`.
- Opening a feed under **Objects → Threat Feeds** shows a **Contents** block with the same.
- The link to a global feed from a policy opens it in the `global` scope instead of the
  policy's VDOM.

## 2026-11-21 — Threat feeds tab

### New: Threat feeds
Visibility of the external connectors (Security Fabric > External Connectors > Threat Feeds).

- Every feed in the newest backup of each firewall, global and per VDOM: type, URL (without
  credentials), refresh, login, certificate check.
- Where each one is used: policies (directly or through address groups), web filter, DNS
  filter and antivirus profiles, and the policies applying those profiles.
- Issues: disabled, not used, profile not applied, only in disabled policies, monitor only,
  HTTP, credentials over HTTP or in the URL, certificate not checked.
- **Check status now** reads each feed's last download from the firewall (read-only):
  error, last attempt, entries and invalid entries, a sample.
- New API: `GET /api/threatfeeds`, `POST /api/firewalls/:id/threatfeeds`.

### New: threat feeds in the inventory database
- New table `threat_feeds` per snapshot and an **Objects → Threat Feeds** inventory section
  whose details show every policy, group and security profile using the feed, in any VDOM.
- `object_refs` now also holds feeds defined inside a VDOM (they were `unknown`), feeds used
  by web filter / DNS filter / antivirus profiles, and the profiles applied by policies and
  profile groups.
- Feed status and entries are pulled every `AUTO_FEEDS_HOURS` (default 1) into `feed_pulls`,
  `feed_status` and `feed_entries`; statuses are kept `FEEDS_KEEP_DAYS` (30), entries only
  for the newest pull. The Threat feeds tab opens on the stored status and says since when a
  feed fails.
- **IP lookup** finds addresses inside stored feed entries and the policies using the feed.
- Backups need re-ingesting (`node scripts/ingest.js backups/*.conf`, or each one from the Backups tab) to fill `threat_feeds`
  and the new references for snapshots loaded before.

## 2026-11-17 — Push: FortiOS-style form, objects along the way, administrators

### Changed: Push tab
The form now follows the FortiOS editor and opens on **Policy**.

- One row per setting, ACCEPT / DENY buttons, switches, comments with a counter.
- Interfaces, addresses, services, schedule and group members are picked in a slide-in
  **Select Entries** panel: grouped by kind, with search and keyboard control. Names the
  firewall does not list can still be typed.
- Logging defaults to **Security Events** (was all sessions). `any` is offered as an interface.

### New: create objects along the way
Addresses, address groups, services, service groups and schedules can be defined from the
Select Entries panel while writing a policy (or a group).

- They are created with the push, before the policy, on the firewalls that miss them; the
  preview shows each one per firewall. If one fails, the policy is not pushed there.
- New object types: **Recurring schedule** and **One-time schedule**.
- New API: `POST /api/push/validate`; `POST /api/push` takes `objects`.

### New: administrators
Create, edit and delete administrator accounts on the ticked firewalls.

- Once per firewall; the ticked VDOMs become the account's VDOM access.
- The tab lists the accounts the firewalls have today, with **Edit** and **Delete**.
- Passwords are never logged or echoed. The only `super_admin` of a firewall is never deleted.
- New API: `GET /api/firewalls/:id/existing?type=admin`, `POST /api/push/delete`.
- The API admin needs read-write access to System for this.

Not yet run against a real FortiGate: checked in the browser and against a stubbed device.

## 2026-11-16 — Login

### New: login
The UI and the API now need a user and password.

- One user: `AUTH_USER` (default `admin`) with `AUTH_PASSWORD`. Without `AUTH_PASSWORD` a
  random password is generated on first start, printed once in the server output and kept
  only as a scrypt hash in `data/auth.json`.
- Sessions are kept in memory (12 h idle limit, ended by **Log out** or a restart) in an
  `HttpOnly`, `SameSite=Strict` cookie. Requests from other sites are refused.
- Five failed logins from one address lock it out for 15 minutes.
- `ENABLE_PUSH=1` is still needed to push changes.

## 2026-11-14 — CVEs

### New: CVEs tab
Lists the known vulnerabilities of the FortiOS version each firewall runs and checks the
newest backup to see whether the affected feature is in use.

- The version comes from the backup header; the CVE list from the public NVD API, cached in
  `data/cve-cache.json` and refreshed daily (`CVE_REFRESH_HOURS`) or on demand. Only the
  product name is sent to NVD.
- CVEs that NVD has not analysed yet are included: the vendor's affected version ranges in
  the CVE record are used first.
- Each CVE gets a result per firewall: **Vulnerable** (feature in use, with the evidence from
  the backup), **Check manually** (the advisory names no feature a backup can show) or
  **Feature not in use**. The feature is read from the advisory text, so the last one lowers
  the priority but is not a fix.
- CVSS score, what an attacker needs, CISA "known exploited" flag, the release that fixes
  it, and links to NVD and the Fortinet advisory.
- Overview: critical / high CVEs that the backup does not rule out appear under Needs attention.
- New API: `GET /api/cves`. New settings: `CVE_REFRESH_HOURS`, `NVD_API_KEY` (optional).

## 2026-11-14 — Overview

### New: Overview tab
The page the app now opens on. It answers "is everything OK?" without visiting four tabs.

- Needs attention: firewalls never backed up or not backed up for a week, backups that
  can't be read, failed automatic jobs, critical and high findings, and findings that
  appeared in the last 7 days.
- One row per firewall: last backup, critical / high / medium findings, changes in the
  last 7 days, compliance score and risky policies. Every number links to the tab that
  explains it, already filtered to that firewall.
- The six most recent security-relevant changes across all firewalls.
- No new API: it combines `/api/firewalls`, `/api/auto`, `/api/audit`, `/api/compliance`
  and `/api/mitigation`, and re-reads them on every visit.

## 2026-11-14 — Interface redesign

Same features and layout, new look. No API or data changes.

- Neutral palette with ink-coloured primary buttons. Red, amber and green now only mean
  fail, review and pass; before, the red accent on buttons and tabs competed with
  critical findings.
- Flat pages divided by hairlines instead of shadowed cards, so tables get the full width.
- One style for every state label (severity, control status, fix impact, up/down): a
  coloured dot and a word. Summary tables show plain coloured counts.
- Findings, controls, changes and search hits are grouped lists with a chevron that shows
  whether a row is open.
- Tabs are grouped by job (devices, look-up, assessment, push) and the header follows the
  light or dark theme.
- The "pushing is disabled" notice is a neutral note, not an error.
- Larger controls on phones.

## 2026-11-08 — Policy mitigation

### New: Mitigation tab
Ranks the risky firewall policies across your firewalls and shows how to fix each one.
Guidance only: nothing is sent to the firewall.

- Fixes with their likely impact: turn on logging, add security profiles, narrow `all` /
  `ALL`, disable or move a shadowed policy.
- Each fix has pre-checks, GUI steps, CLI, how to confirm it worked and how to undo it.
- Ranking by severity, internet exposure and number of issues, with a summary per firewall.
- Filters by firewall, issue, effort and text.
- API: `GET /api/mitigation`.

## 2026-11-08 — Compliance

### New: Compliance tab
Shows how each firewall's newest backup measures up against a compliance framework. Like
the Security tab, it runs on the backup files, so nothing is read from the devices and no
database is needed.

- **CIS FortiGate Benchmark** (7.4.x numbering, 52 controls) and **PCI DSS 4.0.1** (37
  requirements a firewall configuration can give evidence for). Titles are our own short
  summaries; check the CIS numbering against your licensed copy of the benchmark.
- Each control is **Fail**, **Review** (checks passed but cover only part of it), **Pass**,
  **Manual** (can't be judged from a config) or **N/A**, with the findings behind a failure,
  the fix, and what still needs a person to confirm.
- A score per firewall, a filter by firewall, status and text, and the view kept in the URL.
- **PDF report** (`/report`): a printable report per firewall or for the fleet, with a summary,
  every control with evidence, remediation sorted by severity, and a reviewer checklist with
  sign-off lines. Saved as PDF from the browser, so no new dependency.
- API: `GET /api/compliance?framework=cis|pci&file=`.

### Security audit: 16 new checks (57 in total)
Pre-login and post-login banners, admin passwords shorter than 12 characters, default admin
ports, USB auto-install, TLS static key ciphers, anti-spoofing (`src-check`) off, intra-zone
traffic allowed, accept policies on service `ALL`, internet-bound policies without security
profiles, DNS filter not blocking botnet domains / not logging all queries, scheduled
FortiGuard updates off, event logging off, unencrypted remote logging, HA without monitored
interfaces.

### Changed
- Checks that don't apply to a config (no HA, no SSL-VPN, no VIPs, no API users…) are now
  reported as **not applicable** instead of passed (`notApplicable` in `/api/audit`).
- The admin idle timeout is flagged above 15 minutes (was 30), as PCI DSS 8.2.8 requires.

## 2026-11-08 — Security audit, routing tables, scheduled jobs

### New: Security tab
Audits the newest backup of every firewall for configuration weaknesses. Each finding
explains why it matters and how to fix it (with the FortiOS CLI). The checks run on the
backup files, so nothing extra is read from the firewalls and no database is needed.

- **Fleet summary**: one row per firewall with findings by severity (critical → info)
  and changes in the last 7 days. The **Security** tab in the menu shows the number of
  critical and high findings.
- **Findings grouped by problem**, each listing every firewall, VDOM and object where it
  occurs. Filter by firewall, minimum severity, category or text; the view is kept in
  the URL so it can be bookmarked or shared. With one firewall selected, the checks it
  passed are listed too.
- **41 checks**:
  - *Administrators*: admins and REST API users without trusted hosts, API users with
    `super_admin`, the default `admin` account, local admins without two-factor,
    password policy off, weak lockout, long idle timeout, maintainer account.
  - *Management access*: admin access (HTTPS/SSH/HTTP/Telnet/SNMP/FGFM) on
    internet-facing interfaces, HTTP/Telnet on any interface, VDOMs without a local-in
    policy, weak or unrestricted SNMP communities, HTTPS redirect off.
  - *Crypto*: TLS 1.0/1.1 on the admin GUI, strong-crypto off, private-data-encryption
    off, factory / self-signed certificates on the admin GUI or SSL-VPN, certificates
    that are expired, expire within 30 days, use SHA-1/MD5 or RSA keys under 2048 bits.
  - *VPN*: weak IPsec proposals and DH groups, IKEv1 aggressive mode with PSK, dial-up
    IPsec with PSK, VPN users without two-factor, SSL-VPN web mode, old TLS on SSL-VPN.
  - *Firewall policy*: asymmetric routing (stateful inspection off), any → any on `ALL`,
    inbound from the internet with source `all` or without IPS, shadowed policies,
    VIPs publishing RDP/SMB/SSH/databases, VIPs forwarding all ports.
  - *Authentication / HA*: LDAP without TLS, HA heartbeat without authentication or
    encryption.
  - *Logging / firmware*: no remote logging, policies without traffic logging, NTP off,
    FortiOS 6.x or older.
- **Security-relevant changes**: every backup is compared with the previous one (last 20
  per firewall). It shows what was added, removed or changed (old → new value) in
  administrators and API users, trusted hosts, local-in policies, interface admin access,
  local users, VIPs, inbound policies, SSL-VPN, IPsec, SNMP, HA and key global settings,
  plus findings that appeared or were fixed. Opening admin access on a WAN interface or
  removing a trusted-host restriction is flagged as critical.
- API: `GET /api/audit?file=&history=`.

### New: routing tables
- The live routing table of every VDOM (IPv4 and IPv6) is read from the firewall with
  each backup and refreshed hourly, stored in the database and shown under
  **Inventory → Network → Routing table**, with CSV export.
- **IP lookup** shows the route each firewall and VDOM uses for an IP or network, and
  flags VDOMs that have no route for it.

### New: automatic backups
- Every firewall is backed up automatically (`AUTO_BACKUP_HOURS`, default daily) and its
  routing table refreshed (`AUTO_ROUTES_HOURS`, default hourly). Failed firewalls are
  retried after 30 minutes and the error is shown in their row.
- Old routing tables are cleaned up after `ROUTES_KEEP_DAYS` (default 30).

### Fixes
- The Push tab no longer throws an error at page load when the firewall list loads
  before the push form.
