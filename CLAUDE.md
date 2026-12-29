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
pages with CSV export, and manager/viewer roles.

This is a **from-scratch Rust rewrite** (Axum + SQLx + Askama) of an earlier
Django/Python build. The Django version exists too but is not the one
published here — only the Rust rewrite was asked to go on GitHub.

## Immediate first task

A previous Claude session (running in a sandbox with no GitHub push access
at all — not even `gh repo create` worked there) prepared this repo locally:
`git init`, a `.gitignore`, and **one clean initial commit on `main`**. It
could not push. The empty GitHub repo `chezokid44/printer-monitor-rs` has
since been created by the user (public) and this Claude Code session should
have real push access to it.

**If `origin` isn't already set up and pushed:**

```
git remote add origin https://github.com/chezokid44/printer-monitor-rs.git
git push -u origin main
```

If `origin` already exists and/or `main` is already pushed, skip straight to
whatever the user actually asked this session to do.

The placeholder git author on that initial commit is
`Mike <noreply@users.noreply.github.com>` (deliberately not the user's real
email, to avoid putting it in public commit history). Leave it unless the
user asks you to change it.

## Hard rule carried over from every previous round of this project

**Never replace the hand-rolled SNMP/IPP protocol code with a wrapper
crate/library**, even if one would be far less code or "just work." This has
been asked for explicitly and repeatedly throughout this project's history
(Python build, then the Rust rewrite). If a dependency is ever added for
SNMP/IPP, it should only be a general-purpose primitive (e.g. a crypto
crate for AES/DES/SHA, never an SNMP- or IPP-specific library).

## Current, unresolved state: this has never been `cargo build`-ed

The sandbox that wrote this code had `crates.io` network-blocked, so
**no build has ever actually been run against it.** Verification so far was
limited to: compiling dependency-free logic standalone with plain `rustc`
(41 tests, all passing — BER/ASN.1, IPP encode/decode, connectivity helpers,
base64, SNMP/IPP supply-table assembly), and parsing the whole module tree
with `rustc --cfg windows --emit=metadata` (no linked crates, so it can't
resolve types, but it does catch real syntax errors — none found, every
reported error was an expected "crate not found" cascade).

**Your first useful action in a real environment is almost certainly
`cargo build` and fixing whatever it reports.** README.md's section
"⚠️ This could not be compiled in the environment that wrote it" has a
ranked list of the specific spots most likely to need a fix, roughly in
descending order of risk:

1. `src/winservice.rs` — Windows Service Control Manager glue (the
   `windows-service` crate's exact method names/call shapes were written
   from memory).
2. Multiple-SNMP-profiles-per-printer and edit-printer code in
   `src/db.rs`/`src/poll.rs`/`src/web.rs` — specifically `add_printer_post`/
   `edit_printer_post`'s `Form<HashMap<String, String>>` parsing (new
   pattern for this codebase).
3. Soft-delete/restore/purge for printers (`src/db.rs`'s
   `ensure_printer_deleted_at_column`/`purge_deleted_printers`) — the first
   schema change in this project that alters an existing table rather than
   creating one, and the first explicit (non-FK-cascade) multi-table delete.
4. `src/web.rs`'s `logs_stream` — Server-Sent-Events via `axum::response::sse`
   + `async-stream`'s `stream!` macro, never compiled together before.
5. `src/protocols/snmp.rs` — AES-128-CFB/DES-CBC block-cipher mode plumbing
   built directly on `aes`/`des` crate traits.
6. `src/web.rs` + `templates/*.html` — Askama/Axum/axum-extra glue
   (`IntoResponse`, `SignedCookieJar`, multi-header CSV response).
7. `src/db.rs` — sqlx's `Any` driver (runtime SQLite/MySQL dispatch).
8. Everything else (`ber.rs`, `oids.rs`, pure logic in `ipp.rs`/
   `connectivity.rs`/`poll.rs`) — already independently verified, lowest risk.

If the user reports a `cargo build` error, go straight to the matching item
above for context before diagning the compiler message from scratch.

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
- "Manager" is this app's only privileged role — there is no separate admin
  tier. Anything manager-only in the UI should stay manager-gated.
- DB writes happen on the calling task/request, not inside concurrently
  spawned per-printer poll tasks (avoids SQLite write contention) — see
  `run_poll` in `src/poll.rs` for the established pattern before changing it.

## Full history and reasoning

`README.md` in this repo has the complete setup/operational docs and the
full risk list referenced above. If you want the round-by-round history of
*why* each feature looks the way it does (clarifying questions asked, bugs
found and fixed, alternatives considered), that lives in a `claude.ai`
Project doc the user keeps outside this repo (`claude/build-log.md`) — ask
the user for it if you need that level of detail; don't assume it's missing
just because it isn't in this repo.
