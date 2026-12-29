# Printer Monitor (Rust)

A from-scratch Rust rewrite of the Django `printer_monitor` project: a printer fleet monitor that
polls devices over **hand-rolled SNMP (v2c/v3) and IPP clients**, stores results in SQLite (dev) or
MySQL (production) through one binary, and serves a login-gated web dashboard with per-printer
reports, CSV export, and manager-only pages to add printers, SNMP credential profiles, and users.

Like the Django version, the design brief was: **implement the SNMP and IPP wire protocols by
hand, don't reach for a `snmp`/`pysnmp`/`ipp`/`pyipp`-equivalent wrapper crate.** General-purpose
crypto crates (hashing, AEAD, block ciphers) are fair game and used deliberately -- the goal was
never to avoid depending on *any* library, just the ones that would hand you the SNMP/IPP protocol
itself pre-built.

## ⚠️ This could not be compiled in the environment that wrote it -- read this first

The sandbox this was written in has `crates.io` and `static.crates.io` blocked by network policy
(confirmed via explicit 403 "policy denial" responses and failed DNS resolution), the same way the
original Django build's environment had PyPI blocked. That means **`cargo build` has never
actually been run against this code.** Every module was written as carefully as possible and
cross-checked line-by-line against the working, tested Python implementation, but Rust's compiler
is unusually good at catching the kind of small mistakes (an unresolved import, a trait bound that
doesn't quite line up, a lifetime issue) that only a real build will surface.

**What that means practically:** run `cargo build` yourself as the first step, and if it errors,
paste the error back -- most Rust compiler errors point at an exact line and are quick to fix even
without re-deriving the whole module. A few spots are flagged below as the most likely place to
need a small fix, roughly in descending order of risk:

1. **`src/winservice.rs`, the Windows Service Control Manager glue** (added when the Windows
   installer/service support was built -- see "Running as a service" below). This is OS-API glue
   around the `windows-service` crate, written from memory of its examples; the method names/call
   shapes on `ServiceManager`/`Service` (`local_computer`, `create_service`, `set_description`,
   `open_service`, ...) are the most likely things to need a small correction against whatever
   `windows-service` version you build with -- check docs.rs if `cargo build` flags this file. One
   structural thing *was* checked without compiling, by parsing the whole module tree with
   `rustc --cfg windows` (no linked crates, so it can't resolve types, but it does catch real syntax
   errors): no parse errors, only the expected "crate not found" cascades. The part that can't be
   checked that way at all -- whether `main()` safely hands the thread to
   `service_dispatcher::start()` before any Tokio runtime exists, and whether the control-handler
   callback correctly reports StartPending/Running/StopPending/Stopped to the SCM -- needs an actual
   Windows build to confirm.
2. **Multiple SNMP profiles per printer, and editing a printer** (`Db::create_printer`/
   `Db::update_printer`/`list_all_printer_snmp_links`/`list_snmp_profiles_for_printer`/
   `printer_snmp_profile_ids` in `src/db.rs`, the try-each-profile-in-order loop in `poll_printer`
   in `src/poll.rs`, and the SNMP-profile picker + form parsing shared by `add_printer_get`/
   `add_printer_post`/`edit_printer_get`/`edit_printer_post` in `src/web.rs` -- see "Multiple SNMP
   logins per printer" and "Editing a printer" below). The riskiest single piece of this is
   `add_printer_post`/`edit_printer_post` switching from a typed `Form<PrinterFormBody>` to
   `Form<HashMap<String, String>>`, since the picker's `profile_{i}_id`/`profile_{i}_use`/
   `profile_{i}_order` fields aren't a fixed, compile-time-known set -- this is standard
   `serde_urlencoded` usage (deserializing a flat key/value form body into a
   `HashMap<String, String>` is one of its documented use cases), but it's new to this codebase,
   which until now only ever used fixed-field `#[derive(Deserialize)]` structs for form bodies.
   `Db::update_printer`'s delete-then-reinsert of `printer_snmp_profiles` inside the same
   transaction as the `UPDATE printers` statement follows the same transactional pattern
   `create_printer` already used. The `printer_snmp_profiles` join-table SQL and the per-printer
   grouping logic in `run_poll` follow the same dynamic-WHERE/bind-list and query-then-group
   patterns already used elsewhere in this
   file, so those are lower risk than the form-parsing change.
3. **Deleting a printer** (`Db::ensure_printer_deleted_at_column`/`soft_delete_printer`/
   `restore_printer`/`purge_deleted_printers`/`list_deleted_printers` in `src/db.rs`, and the new
   routes/handlers/templates in `src/web.rs` -- see "Deleting a printer" below). Two specific
   pieces here are new to this project and worth checking first if `cargo build` (or a real run)
   flags anything: `ensure_printer_deleted_at_column`'s existence-check-then-`ALTER TABLE` dance
   (`PRAGMA table_info(printers)` for SQLite, `information_schema.columns` for MySQL) is the first
   schema change in this project that alters an existing table rather than creating a new one, so
   it's never been tested against a real database at all; and `purge_deleted_printers`'s explicit,
   ordered deletes of `supply_levels`/`poll_results`/`printer_snmp_profiles` (rather than relying
   on the schema's declared `ON DELETE CASCADE`/`SET NULL`) is new logic, even though the reasoning
   behind it (SQLite never gets `PRAGMA foreign_keys = ON` here, so those clauses aren't actually
   enforced there) was double-checked against SQLite's own documented default.
4. **`src/web.rs`'s `logs_stream` handler, the Server-Sent-Events glue** (the Logs page's live
   tail -- see "Live SNMP/IPP logs + retention" below). `axum::response::sse::{Event, KeepAlive,
   Sse}` is part of axum's core (no extra feature flag), and `async-stream`'s `stream!` macro
   (used so the "poll the DB every 2 seconds, yield any new rows" loop can be written with a plain
   `yield` instead of hand-implementing the `Stream` trait) is a well-established, widely-used
   crate -- but this combination, plus whether `Sse<S>` correctly implements `IntoResponse` for
   the `Result<Event, Infallible>` item type produced here, is new surface area that's never been
   compiled. If this is what errors, the fix is almost certainly a types-don't-quite-line-up issue
   in `logs_stream` itself, not anything structural.
5. **`src/protocols/snmp.rs`, the AES-128-CFB/DES-CBC block-cipher plumbing** (functions
   `aes128_cfb_crypt`/`des_cbc_crypt`). These build the CFB/CBC cipher *modes* directly on the
   `aes`/`des` crates' block-level `BlockEncrypt`/`BlockDecrypt`/`KeyInit` traits and
   `cipher::generic_array::GenericArray`, deliberately avoiding the higher-level `cfb-mode`/`cbc`
   mode crates (fewer unfamiliar APIs to get wrong in one pass). The exact trait/type names and
   where `generic_array`/`typenum` live have moved around across RustCrypto crate versions before,
   so this is the single likeliest spot to need an import or type-path tweak. The module's own doc
   comment flags this too. **This logic was verified independently** -- the RFC 3414 Appendix A.3
   key-localization math it depends on was checked against the published test vectors in the
   Python build, and the SNMPv3 message-framing logic (including two subtle bugs found and fixed
   during the Python build -- see below) was ported line-for-line -- but the Rust-specific
   *cipher-trait wiring* itself is unverified.
6. **`src/web.rs` + `templates/*.html`, the Askama/Axum integration.** Askama template field names
   were hand-checked against every template file (see the "templates" note below), but the crate
   wiring itself (`askama_axum`'s blanket `IntoResponse` impl, `axum-extra`'s `SignedCookieJar`
   composing with a tuple response, the multi-header CSV response tuple in `printer_report_csv`,
   `Key::derive_from`) is exactly the kind of glue code that's right 95% of the time from memory and
   wrong in a small way the other 5%.
7. **`src/db.rs`, sqlx's `Any` driver.** Using one driver that dispatches to either SQLite or MySQL
   at runtime is somewhat less common than picking one backend at compile time, so if anything in
   the dependency graph is version-mismatched this is where it'll show up (e.g. in
   `sqlx::any::install_default_drivers()` or the `AnyRow`/`Row::try_get` calls) -- including the
   log-listing queries added for the Logs page, which build their `WHERE`/bind-value lists
   dynamically the same way `list_printers`/`low_supplies` already did.
8. Everything else -- `ber.rs`, `oids.rs`, the pure (non-network, non-DB) logic in `ipp.rs`,
   `connectivity.rs`, and `poll.rs`'s supply-table assembly -- **was independently verified** by
   copying the dependency-free parts into standalone files and compiling+running them with plain
   `rustc --edition 2021 --test some_file.rs` (no Cargo, no network, since even that was blocked).
   Real `cargo test` output for those modules, not just code that looks right:
   - `protocols::ber`: 10/10 tests (BER/ASN.1 encode/decode, including a full GetRequest PDU shape)
   - IPP encode/decode (request building, attribute-group parsing, multivalued attributes via the
     zero-length-name continuation mechanism, error paths): 12/12 tests
   - Connectivity's `ping` argument construction and output-summary-line extraction: 6/6 tests
   - The hand-rolled base64 used for credential-encryption-key handling, against the RFC 4648
     section 10 test vectors plus a full 0-255 byte round-trip: 6/6 tests
   - The SNMP-supply-table-to-rows and IPP-marker-array-to-rows assembly logic (the part of
     `poll.rs` most likely to have an off-by-one or column-mapping bug): 7/7 tests

If `cargo build` succeeds outright, treat that as a pleasant surprise rather than an assumption --
and if it doesn't, the error message plus this list should make the fix fast.

## What's hand-rolled vs. what isn't

Same split as the Django version, carried over deliberately for consistency:

| Hand-rolled (the actual point of the exercise) | Not hand-rolled (general-purpose, not a protocol wrapper) |
|---|---|
| BER/ASN.1 encoding (`protocols/ber.rs`) | MD5/SHA-1/SHA-2 (`md-5`, `sha1`, `sha2`) |
| SNMPv2c GET/GETNEXT/GETBULK PDUs | HMAC (`hmac`) |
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
  main.rs                 CLI entrypoint: serve / poll / create-user / service (Windows)
  server.rs                Shared Axum bootstrap, used by both `serve` and the Windows service
  winservice.rs             Windows Service Control Manager integration (Windows-only)
  models.rs                Plain structs mirroring the old Django models (no ORM)
  db.rs                    sqlx::Any connection + hand-rolled migration runner + every query
  crypto.rs                AES-256-GCM credential encryption, Argon2 password hashing, base64
  poll.rs                  The polling engine (async port of poll_printers.py)
  web.rs                   Axum router + handlers (login, dashboard, reports, add-* pages)
  protocols/
    ber.rs                 BER/ASN.1 primitives
    oids.rs                 Well-known SNMP OIDs + lookup tables
    snmp.rs                 SNMPv2c/v3 client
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
  linux/printer-monitor-poll.{service,timer}   systemd timer for periodic polling
```

There's no ORM and no `sqlx::migrate!`/schema-tracking table: every `CREATE TABLE`/`CREATE INDEX`
in the migration files is `IF NOT EXISTS`, so `db.rs`'s runner just re-executes the right file on
every startup. If the schema ever needs a second version, add `0002_*.sql` to *both*
`migrations/sqlite/` and `migrations/mysql/` and extend the small file list in `Db::run_migrations`.

## Setup

1. Copy `.env.example` to `.env` and fill it in (see below).
2. `cargo build --release` (see the warning at the top of this file).
3. Create the first account -- there's no public sign-up page and no Django-admin superuser to
   fall back on here, so the very first Manager account is created directly against the database:
   ```
   cargo run -- create-user --username alice --role manager
   ```
   (omit `--password` to be prompted for one without it echoing to the terminal.)
4. `cargo run -- serve` and open `http://<bind-addr>/`, or `cargo run -- poll` to run one polling
   pass (point this at a cron job / systemd timer for continuous monitoring).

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
2. `./packaging/linux/build-deb.sh` -- builds `printer-monitor_0.1.0_<arch>.deb` next to the project
   root (needs `dpkg-deb`, which ships with `dpkg` on every Debian-family system).
3. `sudo apt install ./printer-monitor_0.1.0_<arch>.deb` (or `sudo dpkg -i ...`).

The package creates a dedicated `printer-monitor` system user, installs to `/opt/printer-monitor`,
writes `/etc/printer-monitor/.env` with generated secrets, creates a first Manager account, enables
and starts **`printer-monitor.service`** (the web dashboard) and **`printer-monitor-poll.timer`**
(runs `poll` every 5 minutes via `printer-monitor-poll.service`), and prints the same kind of setup
code the Windows installer does -- also saved, root-readable only, to
`/etc/printer-monitor/setup-code.txt`. `sudo apt remove printer-monitor` stops the service but keeps
the database/secrets; `sudo apt purge printer-monitor` deletes everything, including the dedicated
user.

**This packaging mechanism (the .deb structure, the user/secret-generation/systemd-enable logic in
`postinst`, and the remove/purge paths in `prerm`/`postrm`) was independently verified** in the
sandbox this was built in, by substituting a dummy stand-in binary for the not-yet-compiled real
one and actually running `dpkg -i` / `dpkg -r` / `dpkg -P` against it end-to-end (as root, in a
container, so `systemctl` itself predictably no-ops with "not booted with systemd" -- those calls
are all guarded with `|| true` and the install/remove/purge still completed correctly around them).
That's a stronger verification than most of this project could get (see below) precisely because
packaging logic doesn't need the real Rust binary to compile -- only the real `serve`/`poll`/
`create-user` behavior inside it is still unverified for the reasons described next.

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
- `POLL_CONCURRENCY` -- defaults to 10; overridable per-run with `poll --concurrency`.

## Roles

Two roles, same as the Django version's Managers/Viewers groups, just modelled as a plain `role`
column instead of Django auth Groups: **Manager** (can add printers, SNMP credential profiles, and
users) and **Viewer** (read-only dashboard/report access). There's no public sign-up; accounts are
created by an existing Manager from the "Add user" page, or via `create-user` for the first one.

Because there's no Django-admin equivalent in this version, SNMP credential profiles -- which the
Python build managed from `/admin/` -- get their own manager-only "Add SNMP profile" page instead.

## Live SNMP/IPP logs + retention

Managers get a **Logs** page (nav bar, or `/logs`) showing the diagnostic log lines `poll.rs`
records for every printer it polls: the connectivity check's result, SNMP success/failure (with
the error message if it failed), IPP success/failure likewise, and a line marking the poll
finished. It's filterable by printer and by level (all / warnings & errors / errors only), and
**live**: `/logs/stream` is a Server-Sent-Events endpoint that re-checks the database every 2
seconds for lines newer than the last one shown and pushes them straight into the page -- no
refresh needed. "Live" here means live *relative to how often `poll` actually runs* (every few
minutes via cron/systemd timer/Task Scheduler, not continuously) -- the page sits quiet between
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
there's no separate admin role). Viewers don't get a Logs link and `/logs`/`/logs/stream` reject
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

Managers get an **Edit printer** link on each printer's report page (`/printers/<id>/edit`),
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
