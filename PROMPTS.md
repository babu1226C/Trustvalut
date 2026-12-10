# AI-assisted Development Log — TrustVault

This log records real prompts, concrete AI-generated defects caught during review and testing, and the fixes committed to the repository.

### Entry 1 — 2026-12-08 — Global `X-Frame-Options: DENY` broke in-app PDF preview
- **Prompt:** `"Allow uploaded PDFs to preview inside the in-app modal iframe while keeping clickjacking protection."`
- **Wrong output:** `security_headers()` in `app/__init__.py` set `response.headers.setdefault('X-Frame-Options', 'DENY')` on every response without exception.
- **How caught:** Manual browser preview of an uploaded PDF showed a blocked frame error in `#preview-modal`.
- **What changed:** Set `X-Frame-Options: SAMEORIGIN` and `Content-Security-Policy: frame-ancestors 'self'` on `view_document()`, keeping `DENY` globally (later upgraded to PDF.js `<canvas>` rendering in `29914ee`).
- **Commit:** [`29914ee`](https://github.com/babu1226C/Trustvalut/commit/29914ee)

### Entry 2 — 2026-12-09 — Dev reset-link preview leaked password reset URL in HTML
- **Prompt:** `"Implement real Forgot Password email recovery without exposing reset links on the page."`
- **Wrong output:** Initial `/forgot-password` template rendered a `"Local Inbox Preview"` card containing `<a href="{{ reset_url }}">` directly in the HTTP 200 response.
- **How caught:** Manual inspection of `/forgot-password` response HTML showed anyone knowing an email could click the reset link without owning the inbox.
- **What changed:** Removed the on-page reset link preview from `forgot_password.html` and `app/auth.py` and returned real mail delivery status.
- **Commits:** [`f446e83`](https://github.com/babu1226C/Trustvalut/commit/f446e83), [`0a430b9`](https://github.com/babu1226C/Trustvalut/commit/0a430b9)

### Entry 3 — 2026-12-09 — Dedicated `/access` endpoint risked diverging from `/documents/<id>/share` authorization (G4)
- **Prompt:** `"Add a top-level Manage Access page (/access) so owners can manage all document shares in one place."`
- **Wrong output:** Generating a second `POST /access` handler duplicated validation logic separately from `POST /documents/<id>/share`, risking inconsistent `can_manage()` checks on a user-supplied `document_id`.
- **How caught:** Code review of `POST /access` against G4 owner-only requirements and adding `test_non_owner_cannot_share_revoke_or_delete`.
- **What changed:** Extracted `_grant_document_access()`, enforced `can_manage(doc)` on `POST /access`, and added an explicit non-owner `POST /access` denial assertion in `tests/test_security.py`.
- **Commit:** [`d2080c1`](https://github.com/babu1226C/Trustvalut/commit/d2080c1)

### Entry 4 — 2026-12-10 — Unflushed audit rows & naive SQLite timestamps broke `verify_audit_chain()` (G5)
- **Prompt:** `"Ensure multiple audit events in one request or across SQLite and PostgreSQL always pass verify_audit_chain()."`
- **Wrong output:** `append_audit()` queried `AuditLog.query.order_by(AuditLog.id.desc()).first()` without calling `db.session.flush()`, and formatted `timestamp.isoformat()` without `.astimezone(timezone.utc)`.
- **How caught:** Live `/audit` on PostgreSQL displayed `Integrity check failed` after concurrent/multi-event transactions.
- **What changed:** Added `db.session.flush()` in `append_audit()` and normalized all timestamps with `.astimezone(timezone.utc)` in `app/audit.py`.
- **Commit:** [`41e457e`](https://github.com/babu1226C/Trustvalut/commit/41e457e)

### Entry 5 — 2026-12-10 — Share dropdown exposed every registered user's email
- **Prompt:** `"In choose a user section, don't show registered emails until I enter them manually."`
- **Wrong output:** `share.html` and `access.html` rendered `<select name="email">` containing `{% for user in users %}{{ user.name }} · {{ user.email }}{% endfor %}` in the page HTML.
- **How caught:** Inspecting `/access` showed any signed-in user could read all registered emails from the DOM.
- **What changed:** Removed the user directory from templates, replaced it with a manual email input, and added a prefix-gated `/api/users/lookup` endpoint requiring 2+ characters.
- **Commits:** [`1de006b`](https://github.com/babu1226C/Trustvalut/commit/1de006b), [`2271cca`](https://github.com/babu1226C/Trustvalut/commit/2271cca)

### Entry 6 — 2026-12-10 — Render PostgreSQL URL, ephemeral uploads, and SMTP port block
- **Prompt:** `"Fix Render deployment errors, persistent accounts/files, and password-reset emails."`
- **Wrong output:** `app/__init__.py` passed `postgresql://` directly to SQLAlchemy (which looked for `psycopg2` instead of `psycopg`), `upload()` wrote only to Render's ephemeral disk, and `app/auth.py` used SMTP port `587` (which timed out on Render Free tier).
- **How caught:** Live Render logs showed `ModuleNotFoundError: No module named 'psycopg2'`, `404` on previews after redeploy, and `timed out` on `/forgot-password`.
- **What changed:** Added `_normalize_database_url()`, stored persistent file bytes in `Document.file_data` (`BYTEA`), and added HTTPS mail API support (`BREVO_API_KEY`, `RESEND_API_KEY`, `MAIL_WEBHOOK_URL`).
- **Commits:** [`0ca3c1d`](https://github.com/babu1226C/Trustvalut/commit/0ca3c1d), [`747f8a0`](https://github.com/babu1226C/Trustvalut/commit/747f8a0), [`5ce089b`](https://github.com/babu1226C/Trustvalut/commit/5ce089b)

### Entry 7 — 2026-12-10 — UI copy claimed "encrypted at rest" without file encryption
- **Prompt:** `"Remove 'encrypted at rest' everywhere, or make it true."`
- **Wrong output:** `landing.html`, `login.html`, and `profile.html` displayed `"Encrypted Storage"`, `"All files encrypted at rest & in transit"`, and `"Encrypted server-side"`, even though files were stored unencrypted in `file_data` and `UPLOAD_FOLDER`.
- **How caught:** External security code review flagged the unsubstantiated encryption claim in the templates.
- **What changed:** Replaced all misleading encryption copy with accurate `"Private Storage"` / `"Private storage by default & TLS in transit"` / `"Private server-side"` labels.

### Entry 8 — 2026-12-10 — `/admin/audit/repair` weakened tamper-evident audit guarantees (G5)
- **Prompt:** `"Add admin console and fix legacy audit chain mismatch."`
- **Wrong output:** `admin_repair_audit()` dropped `audit_no_mutation` triggers and recomputed every row's `previous_hash` and `entry_hash` via `POST /admin/audit/repair`.
- **How caught:** External security review pointed out that an admin route capable of dropping triggers and rewriting hashes undermines G5 tamper-evidence.
- **What changed:** Removed `repair_audit_chain()` and `/admin/audit/repair` completely, added `pg_advisory_xact_lock(727001)` / `BEGIN IMMEDIATE` in `append_audit()`, and moved audit triggers into Alembic migration `c7a1f3b92e10`.
- **Commits:** [`9c2d1a4`](https://github.com/babu1226C/Trustvalut/commit/9c2d1a4), [`00e019d`](https://github.com/babu1226C/Trustvalut/commit/00e019d)

### Entry 9 — 2026-12-10 — Stored XSS via client MIME type, `THREATS.md` enumeration mismatch, and `.txt` auto-download
- **Prompt:** `"Fix stored XSS, ProxyFix rate limiting, account enumeration, and text preview auto-downloading."`
- **Wrong output:** `upload()` stored client-sent `file.mimetype` (allowing `text/html` on `.xml`), `_client_ip_hash()` trusted the first `X-Forwarded-For` header, `THREATS.md` claimed uniform `/register` responses before the code did it, and `Content-Disposition: attachment` on `/view` caused `<iframe src="/documents/<id>/view">` to download `train.txt`.
- **How caught:** Security review uploaded `x.xml` with `Content-Type: text/html`, and live testing clicked **Preview** on `train.txt`.
- **What changed:** Derived MIME types from `MIME_BY_EXT`, enforced `sandbox` CSP + `nosniff`, added `ProxyFix(x_for=1)`, made `/register` and `/forgot-password` responses uniform, rendered text previews safely via `fetch()` + `pre.textContent`, and refused `403` on `/view` for `view`-only non-renderable binaries.
- **Commits:** [`9c2d1a4`](https://github.com/babu1226C/Trustvalut/commit/9c2d1a4), [`0ba4cf2`](https://github.com/babu1226C/Trustvalut/commit/0ba4cf2), [`1c92247`](https://github.com/babu1226C/Trustvalut/commit/1c92247)

### Entry 10 — 2026-12-10 — Final security refactor: `authorize()`, `404` on unshared IDs, minimal `/health`, and blueprint split
- **Prompt:** `"Implement authorize(doc, user, action), return 404 for unshared documents, make /health return only {'status':'ok'}, split main.py into blueprints, use Alembic only, and add live_check.py."`
- **Wrong output:** `app/main.py` had grown to ~680 lines, unshared IDs returned `403` (leaking ID existence vs `404`), `/health` exposed `audit_chain_ok`, and `create_app()` ran `db.create_all()` at startup.
- **How caught:** Final architecture and security audit checklist.
- **What changed:** Created `app/permissions.py` (`authorize`), split `main.py` into `app/routes/{documents,sharing,audit,admin}.py`, enforced `SECRET_KEY` fail-fast, minimized `/health`, removed startup `create_all()`, added `tests/live_check.py` + GitHub Actions CI, and added tests for exact audit counts, ID guessing, traversal, mass assignment, and CSRF.

Server-side authorization (`authorize()` in `app/permissions.py`) and append-only audit logging (`app/audit.py` + DB triggers) are verified end-to-end by both `pytest` and `tests/live_check.py`.
