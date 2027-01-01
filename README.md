# Printer Monitor (Rust)

A from-scratch Rust rewrite of the Django `printer_monitor` project: a printer fleet monitor that
polls devices over **hand-rolled SNMP (v1/v2c/v3) and IPP clients**, stores results in SQLite (dev) or
MySQL (production) through one binary, and serves a login-gated web dashboard with per-printer
reports, CSV export, and manager-only pages to add printers, SNMP credential profiles, and users.

Like the Django version, the design brief was: **implement the SNMP and IPP wire protocols by
hand, don't reach for a `snmp`/`pysnmp`/`ipp`/`pyipp`-equivalent wrapper crate.** General-purpose
crypto crates (hashing, AEAD, block ciphers) are fair game and used deliberately -- the goal was
never to avoid depending on *any* library, just the ones that would hand you the SNMP/IPP protocol
itself pre-built.

## Verification status

The project was originally written without access to crates.io and had never been compiled. It has
since been built and exercised for real:

- Builds on Linux, and cross-compiles for Windows (`x86_64-pc-windows-gnu`). The Windows service has been
  installed, started, used, updated and stopped under Wine.
- `cargo test` covers BER, SNMP PDU framing, RFC 3414 key localization, privacy-cipher round trips,
  SNMPv3 reply verification (forged, unsigned, replayed and reflected replies are rejected),
  supply-table parsing, and creating/re-opening a fresh SQLite database.
- Run end to end on both SQLite and MySQL 8.0: login, roles, every add/edit/delete/restore page,
  CSV export, live logs, retention and purging.
- SNMP polled against net-snmp's `snmpd`: v1, v2c, and v3 noAuthNoPriv, authNoPriv (SHA-1) and authPriv
  (MD5+DES, and SHA-1/224/256/384/512 + AES-128).

**Not verified yet:** the Windows installer script or service on real Windows, IPP against anything but a
minimal fake server, IPP over TLS, and any physical printer.

## What's hand-rolled vs. what isn't

Same split as the Django version, carried over deliberately for consistency:

| Hand-rolled (the actual point of the exercise) | Not hand-rolled (general-purpose, not a protocol wrapper) |
|---|---|
| BER/ASN.1 encoding (`protocols/ber.rs`) | MD5/SHA-1/SHA-2 (`md-5`, `sha1`, `sha2`) |
| SNMPv1/v2c GET/GETNEXT/GETBULK PDUs | HMAC (`hmac`) |
| SNMPv3 USM: engine discovery, auth, key localization (RFC 3414/7860) | AES/DES block ciphers (`aes`, `des`) -- the CBC/CFB *mode* construction around them is hand-rolled |
| IPP binary attribute encoding + Get-Printer-Attributes | AES-256-GCM for credentials at rest (`aes-gcm`) |
| The web-panel-then-ping connectivity check | Argon2 for password hashing (`argon2`) |
| Base64 for the encryption-key config value | Axum/Askama/SQLx/reqwest/tokio themselves |

Unlike the Python build, Rust's `des`/`aes` crates are perfectly capable of DES (Python's
`cryptography` package dropped single-DES support, which is *why* DES was hand-rolled there) --
here, only the CBC/CFB mode construction is hand-rolled on top of those crates' block-level
primitives, for the same "minimize unfamiliar-API surface in one pass" reasoning as point 1 above,
not because the primitive itself was unavailable.

## Project layout

```
src/
  main.rs                 CLI entrypoint: serve / poll / create-user / update / service (Windows)
  server.rs                Shared Axum bootstrap, used by both `serve` and the Windows service
  winservice.rs             Windows Service Control Manager integration (Windows-only)
  models.rs                Plain structs mirroring the old Django models (no ORM)
  db.rs                    sqlx::Any connection + hand-rolled migration runner + every query
  crypto.rs                AES-256-GCM credential encryption, Argon2 password hashing, base64
  poll.rs                  The polling engine (async port of poll_printers.py)
  update.rs                Finding, downloading and installing new releases (the `update` command)
  web_updates.rs           The Updates part of the Settings page
  web.rs                   Axum router + handlers (login, dashboard, reports, add-* pages)
  protocols/
    ber.rs                 BER/ASN.1 primitives
    oids.rs                 Well-known SNMP OIDs + lookup tables
    snmp.rs                 SNMPv1/v2c/v3 client
    ipp.rs                  IPP client
    connectivity.rs         Web-panel + ping connectivity check
migrations/
  sqlite/0001_init.sql                      Schema, SQLite dialect
  sqlite/0002_logging.sql                    Event-log + settings tables, SQLite dialect
  sqlite/0003_printer_snmp_profiles.sql       printer<->SNMP-profile join table, SQLite dialect
  mysql/0001_init.sql                       Schema, MySQL dialect
  mysql/0002_logging.sql                     Event-log + settings tables, MySQL dialect
  mysql/0003_printer_snmp_profiles.sql        printer<->SNMP-profile join table, MySQL dialect
  (no 0004 file -- `printers.deleted_at`, for soft-deleting a printer, is added by
   `Db::ensure_printer_deleted_at_column` in src/db.rs instead; see that fn's doc comment)
templates/                  Askama HTML templates (includes logs.html, edit_printer.html, deleted_printers.html)
packaging/
  windows/install-windows.ps1    Installer: copies files, registers the service, prints the setup code
  windows/uninstall-windows.ps1   Stops + unregisters the service
  linux/build-deb.sh              Assembles printer-monitor_<ver>_<arch>.deb from a release build
  linux/postinst, prerm, postrm    .deb maintainer scripts (user/secrets/service setup, teardown)
  linux/printer-monitor.service    systemd unit for the web dashboard
  linux/printer-monitor-update.*   systemd units that run the update as root when the dashboard asks
```

There's no ORM and no `sqlx::migrate!`/schema-tracking table: every `CREATE TABLE`/`CREATE INDEX`
in the migration files is `IF NOT EXISTS`, so `db.rs`'s runner just re-executes the right file on
every startup. If the schema ever needs a second version, add `0002_*.sql` to *both*
`migrations/sqlite/` and `migrations/mysql/` and extend the small file list in `Db::run_migrations`.

## Setup

1. Copy `.env.example` to `.env` and fill it in (see below).
2. `cargo build --release` (see "Verification status" above).
3. Create the first account -- there's no public sign-up page and no Django-admin superuser to
   fall back on here, so the very first Manager account is created directly against the database:
   ```
   cargo run -- create-user --username alice --role manager
   ```
   (omit `--password` to be prompted for one without it echoing to the terminal.)
4. `cargo run -- serve` and open `http://<bind-addr>/`. It scans every printer on the schedule set on
   the Settings page (every 5 minutes by default). `cargo run -- poll` runs one extra pass by hand.

## Running as a service

Both installers do the same three things: install the files, register a service that runs `serve`
continuously, and -- because the generated encryption key, session secret, and first admin
password can never be recovered once the window closes -- print a **setup code** at the end so you
can copy it somewhere safe. They only do this on a *fresh* install (if `.env` already exists, or an
admin account with that username already exists, nothing is regenerated and the script says so).

### Windows

1. `cargo build --release` (on Windows, or cross-compiled for it).
2. Copy `target\release\printer_monitor.exe`, `migrations\`, and `templates\` into one folder (the
   `.ps1` scripts expect them alongside each other -- that's already true straight out of
   `target\release\` if you build there and copy `migrations\`/`templates\` in next to the exe).
3. From an elevated PowerShell (**Run as Administrator**), from that folder:
   ```powershell
   .\install-windows.ps1
   ```
   This copies everything into `%ProgramFiles%\PrinterMonitor`, generates `.env`, registers and
   starts the **PrinterMonitor** Windows service (auto-start, `LocalSystem`), creates a first
   Manager account, and ends by printing the setup code -- the encryption/session keys and the
   first login -- to the console (also saved to `setup-code.txt` in the install directory).
   Re-running the script later (e.g. to upgrade the exe) reuses the existing `.env` and database and
   skips regenerating secrets or recreating the admin account.
4. To remove it: `.\uninstall-windows.ps1` (add `-RemoveFiles` to also delete the install directory,
   database, and `.env`).

There's no third-party service-wrapper tool (NSSM, WinSW, ...) involved -- `printer_monitor.exe
service install`/`service run` talk to the Service Control Manager directly via the `windows-service`
crate (see `src/winservice.rs`), the same general-crates-not-protocol-wrappers approach as the rest
of this project. `install-windows.ps1` just calls that for you and generates the `.env`/admin
account around it.

### Linux (systemd, via a .deb package)

1. `cargo build --release` on (or targeting) the Debian/Ubuntu system you're deploying to.
2. `./packaging/linux/build-deb.sh` -- builds `printer-monitor_<version>_<arch>.deb` next to the project
   root (needs `dpkg-deb`, which ships with `dpkg` on every Debian-family system).
3. `sudo apt install ./printer-monitor_<version>_<arch>.deb` (or `sudo dpkg -i ...`).

The package creates a dedicated `printer-monitor` system user, installs to `/opt/printer-monitor`,
writes `/etc/printer-monitor/.env` with generated secrets, creates a first Manager account, enables
and starts **`printer-monitor.service`** (the web dashboard and scheduled scans), and prints the same kind of setup
code the Windows installer does -- also saved, root-readable only, to
`/etc/printer-monitor/setup-code.txt`. `sudo apt remove printer-monitor` stops the service but keeps
the database/secrets; `sudo apt purge printer-monitor` deletes everything, including the dedicated
user.

**This packaging mechanism (the .deb structure, the user/secret-generation/systemd-enable logic in
`postinst`, and the remove/purge paths in `prerm`/`postrm`) was independently verified** in the
sandbox this was built in, by substituting a dummy stand-in binary for the not-yet-compiled real
one and actually running `dpkg -i` / `dpkg -r` / `dpkg -P` against it end-to-end (as root, in a
container, so `systemctl` itself predictably no-ops with "not booted with systemd" -- those calls
are all guarded with `|| true` and the install/remove/purge still completed correctly around them). Since
0.3.9 the real package has also been installed, updated, removed and purged on Ubuntu 24.04 with systemd.

### Updating from the dashboard

**Settings > Updates** (managers only) shows when a newer release is out and installs it. The same from a
terminal: `sudo /opt/printer-monitor/bin/printer_monitor update`, or `printer_monitor.exe update` as
Administrator; add `--check` to only look. All of it is in `src/update.rs`:

1. Ask GitHub for this repository's latest published release. Drafts, pre-releases and older versions don't count.
2. Download the zip and check it against the release's `SHA256SUMS.txt`. That catches damaged downloads;
   trust in the release itself rests on HTTPS and on who can publish on this repository.
3. Install it: on Linux with `apt-get install` on the `.deb`; on Windows by swapping the `.exe`. Both restart
   the service.
4. If the login page doesn't answer within a minute, put the previous program back and restart.
   Database changes the new version already made stay, so migrations must keep working with the version before.

On Linux the dashboard runs without the rights to change its own program. It writes
`/var/lib/printer-monitor/update-request`, `printer-monitor-update.path` sees that, and systemd runs
`printer-monitor-update.service` as root. The file's contents are never read, so the dashboard can't choose
what gets installed. To turn this off: `sudo systemctl disable --now printer-monitor-update.path`; upgrades leave it off.

To test updates without GitHub, build with `PRINTER_MONITOR_UPDATE_API=http://127.0.0.1:<port>` set.
It's fixed at build time on purpose: whoever controls that address controls the server.

### `.env` variables

- `DATABASE_URL` -- `sqlite://printer_monitor.db` for dev, or
  `mysql://user:password@host:3306/printer_monitor` for production. Required.
- `CREDENTIAL_ENCRYPTION_KEY` -- a 32-byte key, standard-base64-encoded (44 characters, e.g. from
  `openssl rand -base64 32`), used to encrypt SNMP community strings/passphrases at rest with
  AES-256-GCM. If unset, secrets are stored in plain text (prefixed `plain:` so this is visible in
  the database) -- fine for a first local test, not for production.
- `SESSION_SECRET` -- any long random string, used to sign the login session cookie. If unset, a
  random one is generated for that run only, which means **everyone is logged out on every
  restart** -- set this for anything beyond a quick local check.
- `BIND_ADDR` -- defaults to `0.0.0.0:8000`; overridable per-run with `serve --bind`.
- `UPDATE_PROXY` -- a proxy such as `http://proxy.example:3128` for reaching GitHub, if the server needs one.
  Connections to printers never use it.
- `POLL_CONCURRENCY` -- defaults to 10; overridable per-run with `poll --concurrency`.

### Releasing a new version

1. In a pull request into `main`, raise the version in `Cargo.toml` (run `cargo build` so `Cargo.lock`
   follows) and add release notes as `release-notes/v<version>.md`. Without that file, GitHub writes
   a list of changes instead.
2. Merge it. GitHub (`.github/workflows/release-build.yml`) runs the tests, builds the Windows and
   Linux zips and `SHA256SUMS.txt`, and puts them on a draft release.
3. Check the draft on the **Releases** page and publish it. That also creates the tag.

Approving the pull request also runs a trial build, which only attaches the files to the run. To build
again by hand, use **Actions > Release build > Run workflow**. Another merge before you publish
refreshes the draft's files but keeps your edits to its notes. `./packaging/build-release.sh` builds
the same files locally into `dist/`.

## Roles

Three roles, stored in a plain `role` column on the user:

| | Viewer | Operator | Manager |
|---|---|---|---|
| Dashboard, printer reports, CSV export | yes | yes | yes |
| Add, edit and scan printers | - | yes | yes |
| Delete and restore printers | - | - | yes |
| Users, subnet scans, SNMP profiles, settings, logs | - | - | yes |

An Operator never sees SNMP credentials, but can choose which profile a printer uses and what address
it's polled at. Someone who points a printer entry at a machine they control could capture an
SNMPv1/v2c community string (including the default one) that way, so give the role only to people you'd trust with those.

There's no public sign-up; accounts are
created by an existing Manager from the **Users** page, or via `create-user` for the first one. Managers
can also change a user's name, role or password there, or delete the account. A new password signs that user
out everywhere. The only remaining manager can't be given another role, and nobody can delete their own account.

Managers add and edit SNMP credential profiles on the **SNMP profiles** page. Saved secrets are never shown;
leave one blank when editing to keep it. A change applies to every printer and site using the profile,
from the next scan. Its edit page lists them. A profile can only be deleted when nothing uses it, including
deleted printers that can still be restored.

## Scanning: schedule and "Scan now"

The `serve` process scans every enabled printer itself. Managers set how often on the **Settings**
page (1 minute to 1 week, or 0 to turn automatic scans off; the default is 5 minutes). Changes apply
within a few seconds, without a restart. The setting and the last scan time are in the database, so
they survive restarts, and several `serve` processes sharing one database won't scan twice.

**Scan now** on a printer's report page (Managers and Operators) scans just that printer immediately, even if it's disabled.
Both actions are recorded on the Logs page with the user's name.

Version 0.1.0 polled from a systemd timer or Windows scheduled task instead; the installers remove
those on upgrade. If you run `poll` from your own cron job, remove it or set the schedule to 0.

## Default SNMP community

Managers can set one SNMPv2c community on the **Settings** page. It's used for every printer with no
SNMP credential profile selected, and as a fallback when a printer's SNMPv3 profiles fail. Selecting
only SNMPv1/v2c profiles on a printer overrides it, and **Don't use SNMP for this printer** opts one
out (e.g. IPP-only printers). So a printer with SNMPv3 is asked over v3, then v2c, and if both fail its
status and supplies come from IPP, as long as IPP is enabled for it. Communities are sent unencrypted,
so leave the default unset if you use SNMPv3 to avoid that. It's stored encrypted, like profiles.

## Sites: finding printers on your subnets

Managers can add **Sites**, each with a name and one or more subnets or IP ranges
(e.g. `192.168.1.0/24`, `192.168.1.10-192.168.1.50` or `192.168.1.10-50`; private
networks only, up to 4096 addresses per site). Every address is asked over IPP (port 631) first and,
only if no printer answers there, over SNMP (port 161). Nothing is pinged. Printers found are listed on
the site's page; tick the ones to monitor, or add them all. They're listed under the site.

- Every page lists the sites as folders on the left, with their printers and whether each is online.
  Everyone can see them; click a printer for its details and reports, or a site for its printers.
- Right-click a site or printer there for the actions your role allows, such as adding a printer to a
  site, editing or scanning. **+ New** above the list adds a printer or site.
- Sites can have folders, such as buildings and floors, with folders inside them. Managers right-click a
  site or folder to add, rename or delete one; what's in a deleted folder moves up a level. Managers and
  operators move a printer by dragging it onto a site or folder.
- The dashboard groups printers by site too. Managers and operators choose a printer's site when adding or
  editing it. When adding, the site whose subnets contain the IP address is selected, or else None.
- Printers that were added before their site can be put in it with one button on the site's page.
- Sites are scanned when added and then every 24 hours. **Settings** changes the interval or turns off
  all subnet scans; each site also has its own switch. Turning either off stops a running scan.
- SNMP uses the default community, or the profile chosen for the site (with the default as a fallback
  for SNMPv3). It's sent to every address that
  isn't found over IPP, so use a read-only one, or SNMPv3.
- A scan contacts every address, up to 64 at once, which security tools may report as a port scan, and
  other devices may report the SNMP attempts as failed logins. **Scan slowly** starts one address a
  second instead (about 4 minutes for a /24), and **Search over IPP only** leaves SNMP out.
- This only finds printers. Those you add are then monitored like any other, on the normal schedule.

## Printer details

Each printer's report page shows, to all roles, what the printer says about itself: serial number,
firmware, console message, state, errors and alerts, model, colour and duplex, uptime, hostname, MAC
address, lifetime page count, the SNMP version used, toner/supply levels and paper trays. It's read during
normal scans (SNMP first, with IPP filling any gaps) and shows the last scan the printer answered, with its
time. Printers differ in what they report; missing values say "Not reported". There's no standard place for
the firmware version, so it's taken from the ENTITY-MIB, or else from the printer's description text.

Toner and paper, the supply level history and the recent polls (managers only) are collapsed until clicked. A
badge on the toner and paper heading counts anything low, empty or faulty.

## Live SNMP/IPP logs + retention

Managers get a **Logs** page (nav bar, or `/logs`) showing the diagnostic log lines `poll.rs`
records for every printer it polls: the connectivity check's result, SNMP success/failure (with
the error message if it failed), IPP success/failure likewise, and a line marking the poll
finished. It's filterable by printer and by level (all / warnings & errors / errors only), and
**live**: `/logs/stream` is a Server-Sent-Events endpoint that re-checks the database every 2
seconds for lines newer than the last one shown and pushes them straight into the page -- no
refresh needed. "Live" here means live *relative to how often printers are scanned* (on the
schedule above, not continuously) -- the page sits quiet between
poll cycles and updates within a couple of seconds of the next one landing, which is as live as
the underlying data gets.

A retention period controls how long these log lines are kept -- a number of days, settable right
on the Logs page (0 means keep forever). `poll` purges anything past that age once at the end of
every run, and the `serve` process *also* purges on its own hourly, in case a deployment runs
`serve` but doesn't schedule `poll` through this same binary. This only governs `event_logs` (the
new table backing this page) -- it does not touch `poll_results`/`supply_levels` (the data behind
the dashboard and per-printer reports), which still accumulate indefinitely, same as the Django
version.

Only Managers can view or change any of this ("admins" in this app's vocabulary are Managers --
there's no separate admin role). Viewers and Operators don't get a Logs link and `/logs`/`/logs/stream` reject
them the same way every other manager-only page does.

## Multiple SNMP logins per printer

A printer can now be configured with more than one SNMP credential profile. This exists because a
printer's SNMPv3 security settings (which auth protocol, which privacy protocol) are frequently
hard-coded by the manufacturer rather than freely chosen -- one model on the fleet might only
speak SHA1 auth + AES128 privacy, another might only speak MD5 + DES, and there's often no way to
tell which just by looking at the printer. Rather than guessing and re-editing the printer if the
first guess is wrong, the "Add printer" page lets a Manager check as many SNMP profiles as might
apply and set a "try order" for each.

During polling, `poll_printer` (in `src/poll.rs`) works through a printer's configured profiles in
that order and stops at the first one that succeeds. Every attempt -- each failure along the way,
and the eventual success or final failure -- gets its own line on the Logs page (tagged with which
profile it was), so if a printer is only reachable with, say, the third profile tried, that's
visible without guessing: the Logs page literally shows "SNMP profile 'X' failed", "SNMP profile
'Y' failed", "SNMP OK using profile 'Z'" in sequence. A printer with zero profiles checked still
skips SNMP entirely, same as before this change.

Schema-wise, this is a new `printer_snmp_profiles` join table (`printer_id`, `snmp_profile_id`,
`priority`) added in `migrations/{sqlite,mysql}/0003_printer_snmp_profiles.sql` -- see that
migration's own comments for why the old single `printers.snmp_profile_id` column is left in
place, unused, rather than dropped (SQLite's `ALTER TABLE DROP COLUMN` isn't safely repeatable
under this project's idempotent-migration-file design, which has no "already applied" tracking to
guard a one-time drop with). A printer's profile selection (along with every other field) can be
changed later from the "Edit printer" page -- see "Editing a printer" below.

## Editing a printer

Managers and Operators get an **Edit printer** link on each printer's report page (`/printers/<id>/edit`),
which reuses the exact same form as "Add printer" -- same fields, same SNMP-profile picker --
just pre-filled with the printer's current values and posting back to update it in place instead
of creating a new one. Saving replaces the printer's row *and* its entire set of linked SNMP
profiles (`Db::update_printer` deletes and re-inserts `printer_snmp_profiles` rather than trying
to diff the old selection against the new one, since the form always submits the complete desired
set anyway). A deleted printer (see "Deleting a printer" below) can't be edited -- the Edit link
is replaced with a Restore button on its report page instead.

## Deleting a printer

Managers get a **Delete printer** button on each printer's report page. Deleting is a *soft*
delete: the printer disappears from the dashboard and stops being polled immediately, but the row
itself (and all its poll history) stays in the database for 10 days, recoverable with one click --
a **Restore** button appears in its place on the same report page, and every deleted printer is
also listed on the manager-only **Deleted printers** page (`/printers/deleted`, linked from the
nav bar), which shows when each one was deleted and roughly when it'll be gone for good.

After 10 days, a background purge (the same one that enforces log retention -- once at the end of
every `poll` run, and hourly from a long-running `serve` process) permanently deletes the printer
row along with its poll history and supply-level readings. Just before removing it, a log line is
written recording the printer's name, id, and original deletion date -- so "when was this deleted"
stays answerable on the [Logs](#live-snmpipp-logs--retention) page even after the printer itself is
long gone. Delete, restore, and permanent-removal are all logged the same way, under a new `admin`
log source (alongside the existing `connectivity`/`snmp`/`ipp`/`poll` ones).

The 10-day grace period is a fixed constant (`DELETED_PRINTER_RETENTION_DAYS` in `src/db.rs`), not
a setting on any page -- it was asked for as a specific number of days, not something that needs
tuning per deployment, so it's a one-line change in the source rather than more settings-page UI.

Permanently removing a printer required deleting its historical `poll_results`/`supply_levels`/
`printer_snmp_profiles` rows explicitly, in the right order, rather than relying on the `ON DELETE
CASCADE`/`ON DELETE SET NULL` clauses already declared on those tables' foreign keys in
`migrations/sqlite/0001_init.sql`: this app's SQLite connections never run `PRAGMA foreign_keys =
ON` (SQLite defaults that off), so those clauses have never actually been enforced there, even
though MySQL's InnoDB enforces its own copies for real. That mismatch was harmless until now,
because nothing ever issued a hard `DELETE` against a `printers` row before this feature --
`Db::purge_deleted_printers` is the first thing that does, so it does the cascade itself rather
than risk a backend-dependent correctness bug (dependent rows deleted on MySQL, silently orphaned
on SQLite).

## Known simplifications vs. the Django version

- **No CSRF token.** The Django version relied on Django's CSRF middleware; this version doesn't
  implement an equivalent token, and leans on the session cookie's `SameSite=Lax` default (which
  blocks the classic cross-site form-POST pattern) as the only mitigation. A real per-form CSRF
  token would be a reasonable follow-up hardening pass.
- **Fresh schema, no data migration.** This is a new database schema (see `migrations/`), not a
  port of existing SQLite/MySQL data from the Django version -- moving between the two isn't
  handled by anything here.
- **Timestamps as text.** All timestamps are stored as fixed-width millisecond-precision RFC 3339
  text rather than a native `DATETIME` column, specifically so they're portable across SQLite
  (which has no real datetime type) and MySQL, and still sort correctly as plain text.
- **Minimal input validation.** Field validation on the add-printer/add-profile/add-user forms
  covers the same required-field and format checks as the Django version's forms (IP address
  format, URL format, SNMPv3 credential completeness per `SNMPCredentialProfile.clean()`), but
  Django's automatic model-field validation (e.g. max-length enforcement at the form layer) isn't
  reproduced in full -- the database columns still have length limits, so an overlong value fails
  at insert time with a less friendly error rather than a field-level one.
