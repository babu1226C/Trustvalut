# TrustVault — Secure Document Sharing

TrustVault is a Flask + PostgreSQL secure document-sharing application featuring private-by-default uploads, server-side authorization (`authorize()`), View/Download permissions with optional expiry, immediate revocation, and a SHA-256 hash-linked append-only audit trail.

## Architecture

- `app/__init__.py`: App factory, `ProxyFix(x_for=1)`, fail-fast `SECRET_KEY` check, security headers (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`).
- `app/permissions.py`: Centralized `authorize(doc, user, action)` (`view`, `download`, `manage`), returning `404` when a document is missing/deleted or unshared and `403` when `view` permission attempts `download` or non-renderable binary access.
- `app/routes/documents.py`: Landing, dashboard, private upload (`validate_file_magic()`), `/documents/<id>/view`, `/documents/<id>/download`, `/documents/<id>/delete`, and `/profile`.
- `app/routes/sharing.py`: `/shared`, `/access`, `/documents/<id>/share` (with per-document audit history), `/documents/<id>/revoke/<user_id>`, and `/api/users/lookup`.
- `app/routes/audit.py`: `/audit`, formula-safe `/audit/export` CSV, and minimal `/health` (`{"status": "ok"}`).
- `app/routes/admin.py`: Role-gated `/admin` console, role toggle, and `/admin/backup.json`.
- `app/audit.py`: Canonical SHA-256 hash chain serialized with `pg_advisory_xact_lock(727001)` (PostgreSQL) / `BEGIN IMMEDIATE` (SQLite) and HMAC-SHA256 external anchoring.

## Permission Matrix

| Caller | View renderable (`pdf`, `png`, `txt`, ...) | View binary (`.zip`, `.docx`) | Download | Share / Revoke / Delete |
|---|---|---|---|---|
| **Owner / Admin** | `200` | `200` (attachment) | `200` | `200` / `302` |
| **Recipient (`download`)** | `200` | `200` (attachment) | `200` | `404` |
| **Recipient (`view`)** | `200` | `403` | `403` | `404` |
| **Unshared / Revoked / Expired** | `404` | `404` | `404` | `404` |

## Run locally (Windows PowerShell)

```powershell
cd path\to\trustvault_project
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
Copy-Item .env.example .env
flask --app run.py db upgrade
python run.py
```

Open `http://127.0.0.1:5000`. On Render's Free tier, the first request after 15 minutes of inactivity can take ~50 seconds to wake up.

## Environment variables

- `SECRET_KEY`: Required in production (`RuntimeError` if missing when `TESTING=False`).
- `DATABASE_URL`: PostgreSQL URL (`postgresql+psycopg://...`; `postgres://` and `postgresql://` are normalized automatically).
- `UPLOAD_FOLDER`: Private directory outside `app/static/` (files are also stored in PostgreSQL `Document.file_data` for persistence across ephemeral restarts).
- `SESSION_COOKIE_SECURE=true`: Required behind HTTPS in production.
- `REQUIRE_EMAIL_VERIFICATION=false`: Opt-in (`true` requires `/verify-email/<token>` before sign-in).
- `BREVO_API_KEY` / `RESEND_API_KEY` / `MAIL_WEBHOOK_URL`: HTTPS email delivery providers.
- `AUDIT_ANCHOR_SECRET` / `AUDIT_ANCHOR_URL` / `REQUIRE_EXTERNAL_ANCHOR`: External HMAC audit-chain anchoring options.
- `ADMIN_EMAIL`: Optional email auto-promoted to `admin` on startup.

## Tests & Live Verification

```bash
python -m pytest -q
```

- **26 unit/integration tests** in `tests/test_security.py` covering G1–G5, exact per-action audit counts, stored XSS, magic-byte/macro/EICAR scanning, `ProxyFix` rate limiting, ID guessing (`404`), traversal (`404`), mass assignment, CSRF, and fail-fast `SECRET_KEY`.
- **Live G1–G5 HTTP check** against the deployed app:

```bash
BASE_URL=https://trustvalut-9aq8.onrender.com python tests/live_check.py
```

## Live Deployment & Documentation

- **Live URL**: https://trustvalut-9aq8.onrender.com/
- **Threat Model**: [THREATS.md](THREATS.md)
- **AI Development Log**: [PROMPTS.md](PROMPTS.md)
- **Demo Accounts**: Register any two throwaway accounts on `/register` (auto-verified by default) or sign in with `live-owner-1210@example.test` (`OwnerPass123!`) and `live-viewer-1210@example.test` (`ViewerPass123!`).
