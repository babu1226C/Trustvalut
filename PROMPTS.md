# AI-assisted Development Log — TrustVault

> Keep this file honest and update it while building. The entries below describe the initial implementation brief and validation work; add the exact prompts you personally use, mistakes you actually observe, and the tests you actually run. Do not claim a model made a mistake unless you observed it.

## Development session 1 — Architecture

**Prompt / task:** Design a secure document-sharing app with accounts, private uploads, View/Download permissions, immediate revocation, owner-only controls and a tamper-evident audit trail.

**Implementation decision:** Use Flask, SQLAlchemy, Flask-Login, Flask-Session, PostgreSQL-compatible models, private filesystem storage for local development and server-rendered responsive templates.

**Risk checked:** Avoid relying on frontend button visibility or public static file paths for authorization.

**Validation recorded:** Verified via `test_private_document_is_denied_to_other_user` and live `403` checks against separate authenticated sessions.

## Development session 2 — Authorization and revocation

**Prompt / task:** Implement permission checks for viewing and downloading, plus owner-only share/revoke/delete operations.

**Important review points:** Confirm that View permission cannot call the download endpoint; ensure permission state is queried on every request; ensure the old document route stops working after revoke.

**Validation recorded:** Verified via `test_view_permission_cannot_download`, `test_download_permission_allows_download`, and `test_revocation_blocks_old_view_and_download_routes`.

## Development session 3 — Audit integrity

**Prompt / task:** Implement an append-only hash-linked audit history.

**Implementation decision:** Hash each canonical event payload together with the preceding entry hash; add database triggers that reject UPDATE and DELETE.

**Important limitation:** A database superuser could rewrite the complete chain unless its latest hash is anchored independently. This limitation is documented in THREATS.md.

**Validation recorded:** Verified via `test_audit_chain_verifies_and_database_rejects_mutation` and `test_external_audit_anchor_detects_full_table_rewrite`.

## Personal review log — observed issues & fixes

### Entry 1 — 2026-12-08 — Global `X-Frame-Options: DENY` broke in-app PDF preview
- **What I asked for:** Preview uploaded PDF files inside the in-app modal (`<iframe src="/documents/<id>/view">`).
- **What the tool produced:** `app/__init__.py` applied `X-Frame-Options: DENY` to every HTTP response without exception.
- **What was wrong with it:** Because `DENY` blocks even same-origin framing, the browser refused to render `<iframe src="/documents/<id>/view">` in the preview modal and showed a broken frame icon.
- **What I did instead:** Updated `view_document()` in `app/main.py` to set `X-Frame-Options: SAMEORIGIN` and `Content-Security-Policy: frame-ancestors 'self'`, keeping `DENY` on all other routes while allowing same-origin document previews (later upgraded to PDF.js canvas rendering in [`29914ee`](https://github.com/babu1226C/Trustvalut/commit/29914ee)).

### Entry 2 — 2026-12-09 — Local dev preview leaked reset link on `/forgot-password`
- **What I asked for:** Implement real-site Forgot Password email recovery.
- **What the tool produced:** An initial dev-mode fallback rendered a "Local Inbox Preview" card with the clickable reset URL directly on the `/forgot-password` page, and silently reported success even if SMTP failed.
- **What was wrong with it:** Anyone who knew a user's email could request a reset and immediately click the reset link rendered in the HTML response, bypassing email ownership verification.
- **What I did instead:** Removed the on-page reset link preview from `app/templates/forgot_password.html` and `app/auth.py`, added explicit registered-account validation and confirmation password matching on `/register`, and made `_send_reset_email()` return its real SMTP delivery status (skipping live SMTP when `current_app.testing` is True).
- **Commits:** [`f446e83`](https://github.com/babu1226C/Trustvalut/commit/f446e83), [`0a430b9`](https://github.com/babu1226C/Trustvalut/commit/0a430b9)

### Entry 3 — 2026-12-09 — Python wheel ABI mismatch in `.venv` (`msgspec._core`)
- **What I asked for:** Start the Flask app via `.venv\Scripts\python.exe run.py` after configuring SQLAlchemy-backed sessions.
- **What the tool produced:** `pytest` passed because tests overrode `SESSION_TYPE='filesystem'`, while `run.py` used `SESSION_TYPE='sqlalchemy'` which imported `msgspec`.
- **What was wrong with it:** `run.py` crashed at startup with `ModuleNotFoundError: No module named 'msgspec._core'` because `.venv` (Python 3.11.9) had `cp315` `.pyd` binaries installed.
- **What I did instead:** Reinstalled `cp311-win_amd64` wheels for `msgspec`, `markupsafe`, and `psycopg-binary` in `.venv`, and verified `run.app.test_client()` starts cleanly and returns `200` on `/login`, `/register`, and `/forgot-password`.

### Entry 4 — 2026-12-09 — Dedicated `/access` page authorization check (Authorisation / G4)
- **What I asked for:** Add a top-level **Manage Access** page (`/access`) in the sidebar so owners can manage all shares in one place.
- **What the tool produced:** A second sharing endpoint (`POST /access`) alongside `POST /documents/<id>/share`.
- **What was wrong with it:** Having two sharing routes risked duplicating validation or missing `can_manage()` checks when a non-owner POSTs another user's `document_id` to `/access`.
- **What I did instead:** Extracted a shared `_grant_document_access()` helper in `app/main.py`, enforced `can_manage(doc)` (`403` on failure) on `POST /access`, and added an explicit `403` assertion for `POST /access` in `test_non_owner_cannot_share_revoke_or_delete`.
- **Commit:** [`d2080c1`](https://github.com/babu1226C/Trustvalut/commit/d2080c1)

### Entry 5 — 2026-12-10 — Audit hash-chain verification broke on un-flushed rows & naive timestamps (Audit Trail / G5)
- **What I asked for:** Ensure multiple audit events within one request or across SQLite/PostgreSQL always pass `verify_audit_chain()`.
- **What the tool produced:** `append_audit()` queried `AuditLog.query.order_by(AuditLog.id.desc()).first()` without flushing new rows, and formatted `timestamp.isoformat()` without normalizing naive SQLite datetimes to UTC.
- **What was wrong with it:** Two audit inserts before `commit()` read the same `previous_hash`, and SQLite returned naive `datetime` objects whose `.isoformat()` lacked `+00:00`, causing `verify_audit_chain()` to compute a mismatched SHA-256 hash.
- **What I did instead:** Added `db.session.flush()` at the end of `append_audit()`, normalized all timestamps to UTC via `astimezone(timezone.utc)` in both `append_audit()` and `verify_audit_chain()`, and added a PostgreSQL `pg_advisory_xact_lock` in `app/audit.py` to prevent concurrent chain races.
- **Commit:** [`41e457e`](https://github.com/babu1226C/Trustvalut/commit/41e457e)

### Entry 6 — 2026-12-10 — Registered user dropdown exposed all account emails (Access Control / Privacy)
- **What I asked for:** Let document owners pick a recipient when sharing a document.
- **What the tool produced:** The share page rendered a `<select>` dropdown containing every registered user's name and email in the HTML response.
- **What was wrong with it:** Any authenticated user could view the share page HTML and scrape the full directory of all registered users and emails.
- **What I did instead:** Removed the full user list from `share.html` and `access.html`, switched to manual recipient email input, and added a prefix-gated `/api/users/lookup` endpoint requiring at least 2 characters and capped at 5 non-admin matches.
- **Commits:** [`1de006b`](https://github.com/babu1226C/Trustvalut/commit/1de006b), [`2271cca`](https://github.com/babu1226C/Trustvalut/commit/2271cca)

### Entry 7 — 2026-12-10 — Render PostgreSQL driver URL & ephemeral uploads/SMTP (Deployment)
- **What I asked for:** Deploy TrustVault to Render with PostgreSQL persistence and real password-reset / verification emails.
- **What the tool produced:** `app/__init__.py` passed `DATABASE_URL` directly to SQLAlchemy (which defaults `postgresql://` to `psycopg2`, whereas `requirements.txt` installs `psycopg` v3), and `app/auth.py` only supported outbound SMTP (blocked on Render Free tier).
- **What was wrong with it:** Render's `DATABASE_URL` failed without `+psycopg`, ephemeral container restarts wiped `instance/private_uploads`, and SMTP timed out on port `587`.
- **What I did instead:** Added `_normalize_database_url()` in `app/__init__.py`, stored persistent file bytes in `Document.file_data` (`BYTEA` fallback in PostgreSQL), and added HTTPS email API support (`BREVO_API_KEY`, `RESEND_API_KEY`, `MAIL_WEBHOOK_URL`) in `app/auth.py`.
- **Commits:** [`0ca3c1d`](https://github.com/babu1226C/Trustvalut/commit/0ca3c1d), [`747f8a0`](https://github.com/babu1226C/Trustvalut/commit/747f8a0), [`5ce089b`](https://github.com/babu1226C/Trustvalut/commit/5ce089b)

### Entry 8 — 2026-12-10 — Chromium PDF iframe black-box & in-memory rate-limit reset (UI & Hardening)
- **What I asked for:** Reliable in-app PDF previews on desktop/mobile and production-grade rate limiting, email verification, and audit anchoring.
- **What the tool produced:** Chromium's native PDF `<iframe>` rendered a dark compositing rectangle in `#preview-modal`, and the first rate limiter used a per-process dict (`_RATE_BUCKETS`).
- **What was wrong with it:** Per-process dicts reset on restart and aren't shared across workers, and native PDF iframes fail on mobile Chrome.
- **What I did instead:** Replaced PDF iframe rendering with PDF.js `<canvas>` + view-only forensic watermarks (`29914ee`), replaced `_RATE_BUCKETS` with DB-backed `RateLimitAttempt`, added magic-byte validation (`_validate_file_magic`), HMAC external audit anchoring (`audit.py`), and `/admin` + `/health`.
- **Commits:** [`29914ee`](https://github.com/babu1226C/Trustvalut/commit/29914ee), [`e765db6`](https://github.com/babu1226C/Trustvalut/commit/e765db6), [`42d1622`](https://github.com/babu1226C/Trustvalut/commit/42d1622), [`48adb87`](https://github.com/babu1226C/Trustvalut/commit/48adb87)

### Entry 9 — 2026-12-10 — Stored XSS via client MIME type, `X-Forwarded-For` spoofing, enumeration, and audit repair endpoint
- **What I asked for:** Harden file serving, rate limiting, and audit immutability after external security review.
- **What the tool produced:** Earlier code trusted `file.mimetype` on upload, read the first `X-Forwarded-For` IP, exposed account existence on `/register` & `/forgot-password`, kept `file_data` on soft delete, and included `/admin/audit/repair` which dropped audit triggers.
- **What was wrong with it:** Client-supplied `text/html` on `.xml` enabled stored XSS, spoofed `X-Forwarded-For` bypassed rate limits, and `/admin/audit/repair` weakened G5 tamper-evidence.
- **What I did instead:** Derived MIME types strictly from `MIME_BY_EXT` on upload & serve, forced `attachment` + `sandbox` CSP for non-PDF/image types, added `ProxyFix(x_for=1)`, made `/register` and `/forgot-password` responses uniform, cleared `doc.file_data = None` on delete, added `pg_advisory_xact_lock(727001)` / `BEGIN IMMEDIATE` to `append_audit()`, removed `/admin/audit/repair`, and added regression tests for all fixes.

## Final reflection
- Server-side authorization (`can_manage()`, `active_permission()`, and route-level `view` vs `download` enforcement) is isolated in `app/main.py` and verified directly against Flask endpoints without relying on UI state.
- Auth hardening now includes DB-backed sliding-window rate limiting (`RateLimitAttempt`), mandatory email verification for new registrations, and magic-byte upload inspection.
- Audit log immutability combines canonical SHA-256 hash chaining (`app/audit.py`), database `BEFORE UPDATE` / `BEFORE DELETE` triggers (`app/__init__.py`), and HMAC-SHA256 external anchoring (`audit_anchor.jsonl` / `AUDIT_ANCHOR_URL`).
