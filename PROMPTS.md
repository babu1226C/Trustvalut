# AI-assisted Development Log — TrustVault

> Keep this file honest and update it while building. The entries below describe the initial implementation brief and validation work; add the exact prompts you personally use, mistakes you actually observe, and the tests you actually run. Do not claim a model made a mistake unless you observed it.

## Development session 1 — Architecture

**Prompt / task:** Design a secure document-sharing app with accounts, private uploads, View/Download permissions, immediate revocation, owner-only controls and a tamper-evident audit trail.

**Implementation decision:** Use Flask, SQLAlchemy, Flask-Login, Flask-Session, PostgreSQL-compatible models, private filesystem storage for local development and server-rendered responsive templates.

**Risk checked:** Avoid relying on frontend button visibility or public static file paths for authorization.

**Validation to record:** Verify every protected route with at least two separately authenticated users.

## Development session 2 — Authorization and revocation

**Prompt / task:** Implement permission checks for viewing and downloading, plus owner-only share/revoke/delete operations.

**Important review points:** Confirm that View permission cannot call the download endpoint; ensure permission state is queried on every request; ensure the old document route stops working after revoke.

**Validation to record:** Record the actual pytest output and deployed direct-API test results here.

## Development session 3 — Audit integrity

**Prompt / task:** Implement an append-only hash-linked audit history.

**Implementation decision:** Hash each canonical event payload together with the preceding entry hash; add database triggers that reject UPDATE and DELETE.

**Important limitation:** A database superuser could rewrite the complete chain unless its latest hash is anchored independently. This limitation is documented in THREATS.md.

**Validation to record:** Run the chain verification test and attempt direct database UPDATE/DELETE; record exact results.

## Personal review log — observed issues & fixes

### Entry 1 — Global `X-Frame-Options: DENY` broke in-app PDF preview
- **Prompt / task:** Preview uploaded PDF files inside the in-app modal (`<iframe src="/documents/<id>/view">`).
- **What went wrong:** `app/__init__.py` applied `X-Frame-Options: DENY` to every response, so the browser blocked the same-origin `<iframe>` in the preview modal and showed a broken frame icon.
- **What was changed and why:** Updated `view_document()` in `app/main.py` to set `X-Frame-Options: SAMEORIGIN` and `Content-Security-Policy: frame-ancestors 'self'`, keeping `DENY` on all other routes while allowing same-origin document previews.
- **Test / check:** Verified `pytest` passes and confirmed PDF preview renders in the modal without lowering external clickjacking protection.

### Entry 2 — Local dev preview leaked reset link on `/forgot-password`
- **Prompt / task:** Implement real-site Forgot Password email recovery.
- **What went wrong:** An initial dev-mode fallback rendered a "Local Inbox Preview" card with the clickable reset URL directly on the `/forgot-password` page, and silently reported success even if SMTP failed.
- **What was changed and why:** Removed the on-page reset link preview from `app/templates/forgot_password.html` and `app/auth.py`, added explicit registered-account validation and confirmation password matching on `/register`, and made `_send_reset_email()` return its real SMTP delivery status (skipping live SMTP when `current_app.testing` is True).
- **Test / check:** Verified live Gmail SMTP login & delivery (`SMTP_LOGIN_OK`) and ran `test_forgot_and_reset_password_flow` in `tests/test_security.py`.

### Entry 3 — Python wheel ABI mismatch in `.venv` (`msgspec._core`)
- **Prompt / task:** Start the Flask app via `.venv\Scripts\python.exe run.py`.
- **What went wrong:** `pytest` passed because tests used `SESSION_TYPE='filesystem'`, but `run.py` used `SESSION_TYPE='sqlalchemy'` which imported `msgspec` — failing with `ModuleNotFoundError: No module named 'msgspec._core'` because `.venv` (Python 3.11.9) had `cp315` `.pyd` binaries installed.
- **What was changed and why:** Reinstalled `cp311-win_amd64` wheels for `msgspec`, `markupsafe`, and `psycopg-binary` in `.venv`.
- **Test / check:** Verified `run.app.test_client()` starts cleanly and returns `200` on `/login`, `/register`, and `/forgot-password`.

### Entry 4 — Dedicated `/access` page authorization check (G4)
- **Prompt / task:** Add a top-level **Manage Access** page (`/access`) in the sidebar so owners can manage all shares in one place.
- **What went wrong / risk checked:** Adding a second sharing endpoint (`/access`) risked duplicating validation or missing `can_manage()` checks for `POST /access` with another user's `document_id`.
- **What was changed and why:** Extracted a shared `_grant_document_access()` helper in `app/main.py` and enforced `can_manage(doc)` on `POST /access`, plus added a `403` assertion for `/access` in `test_non_owner_cannot_share_revoke_or_delete`.
- **Test / check:** Ran `.venv\Scripts\python.exe -m pytest -q` (9 passed).

## Final reflection
- Server-side authorization (`can_manage()`, `active_permission()`, and route-level `view` vs `download` enforcement) is isolated in `app/main.py` and verified directly against Flask endpoints without relying on UI state.
- Audit log immutability is enforced both by canonical SHA-256 hash chaining (`app/audit.py`) and database `BEFORE UPDATE` / `BEFORE DELETE` triggers (`app/__init__.py`).
- Remaining production considerations: external hash-chain anchoring against database-superuser tampering, rate limiting on auth endpoints, and deploying with `SESSION_COOKIE_SECURE=true` over HTTPS.
