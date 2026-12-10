# TrustVault — Secure Document Sharing

TrustVault is a Flask + PostgreSQL-ready secure document-sharing application. It demonstrates private-by-default uploads, server-side authorization, View/Download permissions, immediate revocation on subsequent requests, and a SHA-256 hash-linked append-only audit history.

## Features

- Account registration and login with Werkzeug password hashing.
- Server-side sessions using Flask-Session with SQLAlchemy storage.
- Private file storage outside the public static directory.
- Document upload (PDF, Office, TXT, CSV, archives, PNG, JPG, WEBP, GIF; 15 MB default limit).
- Owner-only sharing, revocation and deletion.
- View-only and Download permissions enforced on every file request.
- No permanent public file URLs or bearer links; document routes require a logged-in session.
- Audit entries for registration, login, upload, share, revoke, view, download, denied access, delete and logout.
- SHA-256 hash chain and database triggers that reject audit UPDATE/DELETE statements.
- Responsive UI with purpose-made TrustVault visual assets.

## Requirements

- Python 3.11 or newer
- PostgreSQL for production (SQLite is used by default for local development)

## Run locally (Windows PowerShell)

```powershell
cd path\to\trustvault_project
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python run.py
```

Open http://127.0.0.1:5000 and register two different accounts to test owner and recipient flows. If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in that terminal and activate again.

## Run locally (macOS/Linux)

```bash
cd trustvault_project
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python run.py
```

## Environment configuration

Set these values in `.env` or your deployment provider's environment settings:

- `SECRET_KEY`: long, random secret (required in production).
- `DATABASE_URL`: PostgreSQL connection string, e.g. `postgresql+psycopg://user:password@host:5432/trustvault`.
- `UPLOAD_FOLDER`: persistent private directory mounted by your hosting provider. Do not point it at `app/static` or a public bucket.
- `SESSION_COOKIE_SECURE=true` when deployed behind HTTPS.
- `MAX_CONTENT_LENGTH`: upload limit in bytes (default 15 MiB).

For a hosted service, provision a persistent PostgreSQL database and a persistent private disk/object store. Configure the app to use that disk path for `UPLOAD_FOLDER`. Never expose the storage bucket or directory publicly. If using object storage, adapt the storage adapter to use private objects and stream them only after the same authorization checks.

## Deploy

The included `Procfile` runs Gunicorn. A typical deployment uses:

1. A Python web service with `gunicorn run:app`.
2. A managed PostgreSQL database.
3. A persistent private disk mounted at `/var/data/trustvault-files`.
4. Environment variables: `SECRET_KEY`, `DATABASE_URL`, `UPLOAD_FOLDER=/var/data/trustvault-files`, `SESSION_COOKIE_SECURE=true`.
5. HTTPS enabled at the host.

Run database migrations or `db.create_all()` on initial setup. Flask-Migrate is included. For the first local schema, run `flask --app run.py db init`, `flask --app run.py db migrate -m "initial schema"`, and `flask --app run.py db upgrade`. Commit the generated `migrations/` folder. On each later schema change, create and review a migration, then run `flask --app run.py db upgrade` during deployment. The app also calls `create_all()` as a convenience for first-run challenge setup; keep migrations as the source of truth as the schema evolves.

## Admin account

Register the account normally, then promote it from a trusted terminal:

```bash
flask --app run.py make-admin
```

Enter the registered email when prompted. Do not expose an admin-registration endpoint.

## Security model and limitations

- File contents are never served by Flask's static-file server. All view/download requests pass through authenticated routes and query current permission state from the database.
- View permission allows inline viewing only; download requires the explicit `download` level. A recipient can still capture content visible on screen; browser-based view-only cannot prevent screenshots or manual copying.
- Revocation blocks future requests immediately. It cannot erase a copy that a recipient downloaded before revocation.
- The audit chain detects row modification, deletion, reordering or insertion when verified. Database triggers block UPDATE/DELETE through the configured database. A database superuser who can replace the database and rewrite the entire chain can defeat an unanchored hash chain. For stronger production assurance, periodically anchor the latest hash in an independently controlled immutable store and restrict database-owner credentials.
- This is a challenge starter, not a certified compliance product. Before production use, add rate limiting, email verification, malware scanning, security headers, backup/restore drills, monitoring, stronger file content validation and an independent audit-chain anchor.

## Tests

```bash
pytest -q
```

The tests exercise access denial, view/download permission enforcement, owner-only management, immediate revocation and append-only audit protection. Add integration tests against the deployed environment before submitting.

## Repository contents

- `app/`: Flask application, routes, models, templates and static assets.
- `tests/`: security regression tests.
- `THREATS.md`: threat model and validation matrix.
- `PROMPTS.md`: honest AI-assisted development log template; update it with your real prompts and corrections as you work.
