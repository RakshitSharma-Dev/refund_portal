# RefundDesk — Secure Refund Portal

RefundDesk is a small Flask + SQLite web application for merchant refund requests with two-stage staff review. It is designed as a security-focused portfolio project: secure defaults, threat modeling, an OWASP Top 10 review, and a regression test suite that proves the controls behave as documented.

> RefundDesk records refunds in its own ledger. It does **not** call a real payment service provider, and it is not production-ready without the hardening listed in [SECURITY.md](SECURITY.md).

## What it does

- **Merchants** see their payments and refundable balances, submit refund requests with an optional evidence file, and track status.
- **Support agents** review pending requests. Within their approval limit, approval processes the refund immediately. Above the limit, approval forwards it to an admin.
- **Admins** review forwarded refunds for a mandatory second approval, manage the support approval limit, inspect users and the audit log, and verify audit integrity.
- **Everyone** with a role gets a role-appropriate queue or dashboard, CSRF-protected forms, and generic error pages.

Refund statuses: `PENDING_SUPPORT` → `PENDING_ADMIN` (above limit only) → `PROCESSED`, or `REJECTED` at either review stage.

## Security controls

| Area | Control |
| --- | --- |
| Access control | Role checks on routes plus service-layer `ForbiddenError`; merchant data scoped by `merchant_id`; cross-tenant reads return `404` |
| Workflow integrity | Stage-specific decisions (`PENDING_SUPPORT` for support, `PENDING_ADMIN` for admin), two-person rule for second approval, configurable support limit (default `500000` minor units) |
| Money handling | Integer minor units only; pending refunds reserve available balance; `BEGIN IMMEDIATE` transactions; conditional `UPDATE` prevents double processing under concurrency |
| Idempotency | `(merchant_id, idempotency_key)` unique; identical replay returns the existing refund; conflicting payload returns `409` |
| Audit trail | Append-only triggers on `audit_logs`; SHA-256 hash chain; `verify-audit` CLI and admin page detect edits or deletions |
| Evidence uploads | PDF/PNG/JPG by extension + magic bytes + declared type; 2 MiB per-file limit; randomized stored names; private download route with ownership checks and sandboxed response headers |
| Sessions & CSRF | CSRF token on all unsafe methods; session cleared and rotated at login; `HttpOnly`, `SameSite=Lax`, optional `Secure`; 30-minute permanent session lifetime |
| Login protection | scrypt hashes, generic error text, dummy-hash verification for unknown accounts, failed-attempt throttle per email + IP (5 failures / 15 minutes by default) |
| Browser hardening | CSP `default-src 'self'; script-src 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store`, optional HSTS |
| Input handling | Parameterized SQL everywhere, server-side validation, autoescaped Jinja templates, no inline scripts or styles |

## Quick start (Windows PowerShell)

```powershell
cd D:\C\refund_portal
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt

$env:SECRET_KEY = "replace-with-a-long-random-value"
python -m flask --app refund_portal init-db
python -m flask --app refund_portal seed-demo
python -m refund_portal
```

Open `http://127.0.0.1:5000/login`. `seed-demo` prints one generated password per demo account **once**; store them before closing the terminal. Accounts: `merchant@demo.local`, `merchant2@demo.local`, `support@demo.local`, `admin@demo.local`.

Locally the session cookie is not marked `Secure` because the development server uses HTTP. Set `REFUNDDESK_COOKIE_SECURE=1` and `REFUNDDESK_ENABLE_HSTS=1` when running behind HTTPS.

The database (`instance/refunddesk.sqlite3`) and uploads (`instance/uploads/`) live under Flask's instance folder and are git-ignored. To use custom paths, set `REFUNDDESK_DATABASE` and `REFUNDDESK_UPLOAD_FOLDER` and make sure the parent directory exists.

## CLI

| Command | Purpose |
| --- | --- |
| `flask --app refund_portal init-db` | Create tables, triggers, indexes, and default settings |
| `flask --app refund_portal seed-demo` | Seed demo users and five payments (no-op if users exist); prints generated passwords once |
| `flask --app refund_portal create-user` | Interactively create a merchant, support, or admin account |
| `flask --app refund_portal verify-audit` | Verify the audit hash chain; exits non-zero on failure |

## Tests and checks

```powershell
python -m pytest
python -m bandit -c pyproject.toml -r refund_portal
python -m pip_audit -r requirements.txt
```

Current status: **83 tests pass**, `bandit` reports no issues, `pip-audit` reports no known vulnerabilities in `Flask==3.1.3`. (Flask 3.1.2 was initially pinned; `pip-audit` flagged PYSEC-2026-2151 and the pin was upgraded to 3.1.3.)

Test coverage by file:

| File | Focus |
| --- | --- |
| `tests/test_auth.py` | Login success/failure, generic errors, CSRF, cookie flags, session rotation, logout, throttling, deactivated users |
| `tests/test_access_control.py` | Role matrix, IDOR, queue scoping, stage separation, two-person rule, CSRF on decisions |
| `tests/test_refund_workflow.py` | Limits and boundaries, approval/rejection stages, caps, reserved balance, idempotency, settings updates |
| `tests/test_concurrency.py` | Parallel creation and approval with separate SQLite connections and threads |
| `tests/test_audit.py` | Hash chain, tamper detection, append-only triggers, transaction requirement |
| `tests/test_evidence.py` | Magic-byte and type validation, size limits, traversal filenames, download headers, ownership |
| `tests/test_security.py` | Headers, CSP, no inline script/style, stored XSS escaping, SQL injection payloads, generic errors |
| `tests/test_cli.py` | `init-db`, `seed-demo`, `verify-audit`, `create-user`, seeding behavior |

Not yet executed: the manual Burp Suite / browser review in `docs/manual-review-checklist.md`. The project does not claim Burp Suite results.

## Project layout

```
refund_portal/
├── refund_portal/
│   ├── __init__.py          # app factory, headers, error pages, CLI
│   ├── __main__.py          # python -m refund_portal
│   ├── schema.sql           # tables, constraints, audit triggers
│   ├── db.py                # SQLite connection and write_transaction
│   ├── security.py          # CSRF and role decorators
│   ├── services.py          # domain logic, validation, evidence, limits
│   ├── audit.py             # append-only hash-chained audit helper
│   ├── seed.py              # demo users, payments
│   ├── util.py              # money/time formatting
│   ├── views/               # auth, merchant, refunds, staff, admin blueprints
│   ├── templates/           # Jinja templates (autoescaped, no inline JS/CSS)
│   └── static/style.css
├── tests/                   # pytest suite (83 tests)
├── docs/                    # threat model, OWASP Top 10 review, security review, manual checklist
├── requirements.txt
├── requirements-dev.txt
├── pyproject.toml           # pytest + bandit configuration
├── SECURITY.md
└── .env.example
```

## Documentation

- [`docs/threat-model.md`](docs/threat-model.md) — assets, actors, trust boundaries, STRIDE-style threats and mitigations
- [`docs/owasp-top-10-review.md`](docs/owasp-top-10-review.md) — OWASP Top 10 (2021) mapping with controls, evidence, and residual risks
- [`docs/security-review.md`](docs/security-review.md) — review scope, findings and resolutions, verified controls, residual risk
- [`docs/manual-review-checklist.md`](docs/manual-review-checklist.md) — Burp Suite / browser checklist for manual verification (not yet executed)
- [`SECURITY.md`](SECURITY.md) — security model, reporting, limitations

## License / use

Personal portfolio project. Review the limitations in `SECURITY.md` before adapting it for any real deployment.
