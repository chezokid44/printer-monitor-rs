# Project instructions for Claude Code

This file exists so you (Claude Code) don't need the user to re-explain this
project's history every time a new session opens against this repo. Read this
first, then `README.md` for full setup/operational detail.

## What this is

A printer fleet monitor for a large network: polls printers over **SNMP
(v1/v2c/v3)** and **IPP**, both **hand-rolled from scratch** (no `pysnmp`/
`pyipp`/`snmp`/`ipp`-style wrapper crates — the user's explicit, repeated
requirement). Stores results in SQLite (dev) or MySQL (production, same
schema, selected at runtime via `DATABASE_URL`'s scheme). Serves a
login-protected web dashboard (fleet stats + charts), per-printer report
pages with CSV export, and manager/operator/viewer roles.

This is a **from-scratch Rust rewrite** (Axum + SQLx + Askama) of an earlier
Django/Python build. The Django version exists too but is not the one
published here — only the Rust rewrite was asked to go on GitHub.

## Hard rule carried over from every previous round of this project

**Never replace the hand-rolled SNMP/IPP protocol code with a wrapper
crate/library**, even if one would be far less code or "just work." This has
been asked for explicitly and repeatedly throughout this project's history
(Python build, then the Rust rewrite). If a dependency is ever added for
SNMP/IPP, it should only be a general-purpose primitive (e.g. a crypto
crate for AES/DES/SHA, never an SNMP- or IPP-specific library).

## Current state

Builds and runs on Linux with SQLite and MySQL 8.0; see README.md's "Verification status" for what
has and hasn't been exercised. The Windows service works under Wine but has not been run on real Windows.

Constraints learned from running it:

- MySQL columns must be types sqlx's `Any` driver can decode: no `TINYINT` (use `SMALLINT`), no
  `DATETIME` (timestamps are RFC 3339 text in `VARCHAR(30)`), no `DECIMAL` results (so `COUNT`, not
  `SUM`). `TEXT` columns must be read with `long_text()` in `db.rs`.
- Test database changes against both backends; bugs here have been runtime-only, not compile errors.

## Conventions to preserve when extending this app

- No ORM — `src/db.rs` maps rows to/from plain structs by hand via sqlx's
  `Any` driver. Keep writing SQL by hand.
- Migrations live in `migrations/sqlite/*.sql` and `migrations/mysql/*.sql`
  (same tables, dialect-specific syntax where needed), applied as
  idempotent `CREATE TABLE/INDEX IF NOT EXISTS` statements re-run on every
  startup — there's no "already applied" tracking table. An `ALTER TABLE`
  (which can't portably be made `IF NOT EXISTS`) instead gets its own
  `ensure_*_column`-style function in `db.rs` that checks column metadata
  first (see `ensure_printer_deleted_at_column` for the pattern).
- Credentials (SNMP, user passwords) are encrypted/hashed at rest via
  `src/crypto.rs` (AES-256-GCM / Argon2) — never store them in plaintext.
- Sessions are a signed cookie via `axum-extra`'s `SignedCookieJar`; there is
  **no CSRF token** yet (relies on `SameSite=Lax` only) — a known, flagged
  gap, not an oversight if you notice it.
- Roles: Viewer (read-only), Operator (also adds/edits/scans printers) and Manager (everything;
  there is no separate admin tier). Gate handlers with `require_printer_editor` or
  `require_manager`, and default new privileged pages to `require_manager`.
- `serve` runs scheduled scans itself (`spawn_scheduler_task` in `server.rs`); the interval is an
  `app_settings` row edited on the Settings page. Don't add external timers back.
- Subnet scans for printers (`src/discover.rs`, pages in `src/web_sites.rs`) ask over IPP, then SNMP.
  Never ping there: the user doesn't want it.
- The site, folder and printer tree on the left (`src/folders.rs`, script in `templates/base.html`) is visible to all roles.
  Its right-click menu only offers what the role allows; the routes behind it do the real checks.
- DB writes happen on the calling task/request, not inside concurrently
  spawned per-printer poll tasks (avoids SQLite write contention) — see
  `run_poll` in `src/poll.rs` for the established pattern before changing it.

## Full history and reasoning

`README.md` in this repo has the complete setup/operational docs and the
verification status referenced above. If you want the round-by-round history of
*why* each feature looks the way it does (clarifying questions asked, bugs
found and fixed, alternatives considered), that lives in a `claude.ai`
Project doc the user keeps outside this repo (`claude/build-log.md`) — ask
the user for it if you need that level of detail; don't assume it's missing
just because it isn't in this repo.
