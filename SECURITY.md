# Security Policy

RefundDesk is a portfolio project that demonstrates secure-by-design refund workflows. It is not a production payment processor and does not connect to a real PSP.

## Supported version

| Version | Supported |
| ------- | --------- |
| `main` / current snapshot | Yes |

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Report it privately to the repository owner with:

- affected route or function,
- reproduction steps or a proof-of-concept request,
- expected vs. observed behavior,
- any suggested remediation.

This is a personal project, so no formal SLA is offered. Reports are acknowledged on a best-effort basis.

## Security model in one page

- **Roles:** `merchant`, `support`, `admin`, one role per user, enforced on every route and again in the service layer.
- **Maker-checker refunds:** merchants create requests; support performs first review; amounts above the support limit move to `PENDING_ADMIN` and require an admin second approval before the payment ledger is updated.
- **Tenant isolation:** merchants can only view or create refunds for their own payments; cross-tenant access returns `404`.
- **Money integrity:** amounts are integer minor units; pending requests reserve available balance; creation and approval run in `BEGIN IMMEDIATE` transactions with conditional updates; idempotency keys are unique per merchant.
- **Audit trail:** append-only `audit_logs` table protected by SQLite triggers plus a SHA-256 hash chain verified in the admin UI and via `flask verify-audit`.
- **Evidence uploads:** PDF/PNG/JPG only, magic-byte sniffing plus extension and declared-type checks, 2 MiB limit, randomized stored filenames, private authenticated download route with `Content-Disposition: attachment`, `nosniff`, and a sandbox CSP.
- **Browser controls:** CSRF token required on every unsafe method, session cleared and rotated on login, `HttpOnly` + `SameSite=Lax` cookies, CSP with `script-src 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- **Authentication:** scrypt password hashes, generic login errors, dummy-hash timing equalization for unknown accounts, failed-login throttling per email + IP.

## Verified by automated checks

- `python -m pytest` — 83 tests covering auth, RBAC/IDOR, workflow, limits, idempotency, concurrency, audit tamper detection, evidence handling, headers, XSS, and injection payloads.
- `python -m bandit -c pyproject.toml -r refund_portal` — no issues reported.
- `python -m pip_audit -r requirements.txt` — no known vulnerabilities in pinned dependencies.

## Known limitations and out of scope

- Refund processing updates an internal ledger; no real payment gateway is called.
- The Flask development server is used. Production deployment needs a hardened WSGI server, HTTPS termination, `SECURE` cookies, and HSTS.
- SQLite files and uploaded evidence are not encrypted at rest; filesystem permissions are the boundary.
- Magic-byte sniffing is not a full file parser or antivirus scan. A well-formed malicious PDF/image could pass.
- The hash chain detects casual database edits but is not externally anchored; an attacker with full database write access can drop triggers and recompute the chain. Ship audit entries to append-only external storage for stronger guarantees.
- No MFA, password reset, account recovery, or admin user-management UI. Users are provisioned with the CLI.
- Login throttling is per email + IP; distributed credential stuffing is not fully mitigated.
- No email notifications or async job queue.
- A manual Burp Suite / browser review checklist is provided in `docs/manual-review-checklist.md`; items there are marked as not yet executed unless recorded otherwise.

See `docs/threat-model.md`, `docs/owasp-top-10-review.md`, `docs/security-review.md`, and `docs/manual-review-checklist.md`.
