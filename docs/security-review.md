# RefundDesk Security Review

| Field | Value |
| --- | --- |
| Review type | Design review + manual source review + automated verification |
| Target | `refund_portal/` at the current snapshot |
| Environment | Windows, Python 3.13.0, Flask 3.1.3, Werkzeug 3.1.3, Jinja2 3.1.6, SQLite (WAL) |
| Reviewer | Project author (self-review) |
| Review date | 2026-12-23 |
| Overall result | No open critical or high findings in automated checks. One dependency vulnerability was found and fixed. Manual Burp Suite/browser verification is still outstanding. |

## 1. Scope and method

**Reviewed**

- All Python code in `refund_portal/`: application factory, blueprints, security helpers, service layer, audit helper, database helper, seed/CLI helpers.
- `schema.sql`: constraints, indexes, triggers, defaults.
- All Jinja templates and `static/style.css`.
- `requirements.txt`, `requirements-dev.txt`, `pyproject.toml`, `.env.example`, `.gitignore`.
- Threat model and OWASP Top 10 mapping (`docs/threat-model.md`, `docs/owasp-top-10-review.md`).

**Not reviewed / out of scope**

- Hosting, TLS, reverse proxy, WSGI server, OS and filesystem hardening, backups, secrets manager.
- Real PSP integration (none exists).
- Burp Suite/browser manual testing (checklist not yet executed).
- GitHub Actions execution (workflow file is provided; it has not been run on GitHub from this environment).
- Third-party package source code (relied on `pip-audit` and version currency).

**Methods**

1. Asset, actor, trust-boundary, and threat enumeration → `docs/threat-model.md`.
2. OWASP Top 10 2021 category-by-category design and source review → `docs/owasp-top-10-review.md`.
3. Automated dynamic tests: 83 pytest tests exercising HTTP routes, service functions, database triggers, the CLI, and threaded concurrency against real SQLite connections.
4. Static analysis: `bandit -c pyproject.toml -r refund_portal`.
5. Dependency audit: `pip-audit -r requirements.txt`.
6. Real-process smoke test: `python -m refund_portal` started locally, exercised over HTTP with a cookie jar, then terminated.

## 2. Findings

### 2.1 Open findings

None identified in the automated verification. Residual risks are documented in section 4 and in the threat model; they are accepted for a portfolio/demo deployment but should be addressed before any real-money production use.

### 2.2 Resolved finding (dependency)

| ID | Severity | Finding | Resolution | Verification |
| --- | --- | --- | --- | --- |
| SR-01 | Medium | Initial `requirements.txt` pinned `Flask==3.1.2`. `pip-audit -r requirements.txt` reported **PYSEC-2026-2151** affecting Flask 3.1.2, fixed in 3.1.3. | Upgraded the pin to `Flask==3.1.3` and installed 3.1.3 in the review environment. | `python -m pytest` → 83 passed; `python -m pip_audit -r requirements.txt` → "No known vulnerabilities found". |

### 2.3 Design hazards identified and mitigated during implementation

These are risks that were explicitly identified while designing the workflow and are recorded with the control that addresses them. They were not reported as exploitable defects in a shipped release; the tests are regression guards for the design.

| ID | Hazard | Mitigation | Regression tests |
| --- | --- | --- | --- |
| SR-02 | Check-then-insert/update races could over-refund a payment or process one refund twice under concurrent requests. | `BEGIN IMMEDIATE` transactions; pending-amount reservation inside the write transaction; conditional `UPDATE` on refund status and payment balance; rollback on `ConflictError`. | `test_parallel_refund_creation_never_over_allocates`, `test_parallel_approval_processes_refund_exactly_once`, `test_parallel_admin_second_approvals_process_once` |
| SR-03 | Reusing an idempotency key with a different payload could silently return an unrelated refund or hide an attempt to change amount/payment. | Key unique per merchant; replay compares payment, amount, and reason; mismatch raises `409 ConflictError`. Concurrent same-key and conflicting-key requests return one row. | `test_idempotent_replay_returns_existing_refund`, `test_idempotency_conflict_on_different_payload`, `test_idempotency_key_is_scoped_per_merchant`, `test_parallel_idempotent_create_returns_one_refund`, `test_parallel_conflicting_idempotency_key_has_one_winner` |
| SR-04 | Boundary error at the support limit could let support process refunds above its authority. | `amount <= limit` processes; `amount > limit` forwards to `PENDING_ADMIN`. Boundary tested at `500000`/`500001` and after the limit changes; `0` forces admin review. | `test_support_processes_refund_within_limit`, `test_amount_one_above_limit_requires_admin_second_approval`, `test_admin_updates_support_limit`, `test_zero_limit_forces_admin_review` |
| SR-05 | Admin could skip the support stage or a single person could perform both approvals. | Role/stage checks in `approve_refund`/`reject_refund`; admin second approval requires a different approver id; schema CHECK enforces distinct approvers. | `test_stage_separation_between_support_and_admin`, `test_two_person_rule_rejects_same_approver`, `test_reject_stage_enforcement` |
| SR-06 | Audit log rows in SQLite could be modified or deleted, or success could be logged without the underlying change (or vice versa). | Append-only triggers; hash chain over all entry fields; audit appended inside the same write transaction; verification in admin UI and CLI; CLI exits non-zero on failure. | `test_audit_table_is_append_only_at_database_level`, `test_verify_detects_modified_entry_even_after_trigger_removed`, `test_verify_detects_deleted_entry_even_after_trigger_removed`, `test_verify_detects_metadata_or_link_tampering`, `test_append_audit_requires_transaction`, `test_cli_verify_audit_fails_on_tampering` |
| SR-07 | Evidence upload trusted filename extension or client-declared MIME type; stored files could be reachable from the web or used for active content. | Extension allowlist + magic-byte signature + declared-type check; 2 MiB per-file and 3 MiB request caps; random UUID stored name outside `static/`; authenticated ownership-checked download with `attachment`, `nosniff`, and sandbox CSP. | `test_spoofed_extension_or_magic_bytes_are_rejected`, `test_declared_content_type_must_match_contents`, `test_size_limit_is_enforced`, `test_traversal_filename_is_sanitized_and_contained`, `test_evidence_download_headers_and_ownership`, `test_uploaded_files_are_not_publicly_routed` |
| SR-08 | Authentication endpoints could leak account existence or allow session fixation. | Generic error text for all failure modes; dummy scrypt verification; session cleared and new CSRF token on login; CSRF protection on login and logout; inactive users invalidated on each request. | `test_wrong_password_and_unknown_email_are_indistinguishable`, `test_session_and_csrf_token_rotate_on_login`, `test_login_requires_csrf_token`, `test_deactivated_user_session_is_invalidated` |
| SR-09 | Cross-tenant object references or stage-blind actions could expose refund/evidence data. | Merchant ownership filter on payments and refunds; `404` on foreign objects; queue queries scoped by stage; service-level role checks; uniqueness/audit checks for admin endpoints. | `test_merchant_cannot_see_or_touch_another_merchants_data`, `test_merchant_cannot_access_staff_or_admin_areas`, `test_stage_separation_between_support_and_admin`, `test_evidence_download_headers_and_ownership` |

## 3. Verification evidence

### 3.1 Automated tests

Command: `python -m pytest` (run from `D:\C\refund_portal`, Flask 3.1.3)

Result: **83 passed** (about 1.5-2.5 minutes on the review machine; most time spent on scrypt hashing during login tests). One benign `getpass.GetPassWarning` in the interactive `create-user` CLI test is suppressed via `pyproject.toml`.

| Test file | Count | Area |
| --- | --- | --- |
| `tests/test_auth.py` | 17 | Authentication, sessions, cookies, CSRF, throttling, inactive users |
| `tests/test_access_control.py` | 11 | Role matrix, IDOR, queue scoping, stage enforcement, two-person rule, CSRF on decisions |
| `tests/test_refund_workflow.py` | 17 | Limits, workflow, caps, reservations, idempotency, note validation |
| `tests/test_audit.py` | 9 | Hash chain, tamper detection, triggers, transaction requirement |
| `tests/test_evidence.py` | 11 | Upload validation, size, traversal, download headers/ownership |
| `tests/test_security.py` | 9 | Headers, CSP, escaping, SQLi payloads, error pages, method handling |
| `tests/test_concurrency.py` | 5 | Threaded creation/approval/idempotency against separate SQLite connections |
| `tests/test_cli.py` | 4 | `init-db`, `seed-demo`, `verify-audit`, `create-user`, seed behavior |

### 3.2 Static analysis

Command: `python -m bandit -c pyproject.toml -r refund_portal`

Result: **No issues identified.** 1,557 lines scanned; 0 `#nosec` suppressions; 0 issues across all severities. `B101` (assert) skip is configured because `tests/` is excluded; application code contains no security-relevant suppressions.

### 3.3 Dependency audit

Command: `python -m pip_audit -r requirements.txt`

Result: **No known vulnerabilities found** after upgrading Flask to 3.1.3. Direct dependency: Flask 3.1.3.

### 3.4 Real-process smoke test

Method: `init-db` and `seed-demo` through `python -m flask --app refund_portal` against a temporary database, then `python -m refund_portal` started on `127.0.0.1:5017`, driven by a Python cookie-jar HTTP client, then terminated.

Observed:

- CLI initialized the DB and seeded 5 demo payments with four accounts.
- Login as `admin@demo.local` returned `200` at `/queue`.
- Queue page rendered and CSP header was present; `X-Content-Type-Options: nosniff`; `X-Frame-Options: DENY`.
- Session cookie `refunddesk_session` was marked `HttpOnly`.
- `/refunds/does-not-exist` returned `404` with the custom "Not found" page.
- `/admin/audit` displayed "Integrity verified".

### 3.5 Manual smoke checklist in tests

- HTML templates contain no `<script>` tags, inline event handlers (`on*=`), or `style=` attributes.
- Error pages do not contain "Traceback" or "Werkzeug" strings.
- Passwords and session secrets do not appear in audit rows or failure responses.

## 4. Residual risks and accepted gaps

| Area | Residual risk | Why accepted for this project | Suggested next step |
| --- | --- | --- | --- |
| Transport & deployment | Local development runs HTTP without `Secure`/HSTS; no production server/reverse-proxy configuration is provided | Demo runs locally; flags exist and are tested | Deploy behind HTTPS WSGI with `REFUNDDESK_COOKIE_SECURE=1`, `REFUNDDESK_ENABLE_HSTS=1`, request size/rate limits |
| Data at rest | SQLite DB, audit entries, reasons, and evidence files are unencrypted | Local demo data only | Encrypted volume/DB, secrets manager, backup policy |
| Audit anchoring | DB-write attacker can drop triggers and recompute the hash chain | Hash chain + triggers demonstrate tamper evidence and detection of casual edits; no external infrastructure | Ship audit entries or chain heads to append-only storage or sign them |
| Upload safety | Magic-byte sniffing does not parse files or scan for malware | Only PDF/PNG/JPG allowed and served as sandboxed attachments | Add antivirus/CDR or full parser before reviewers open files |
| Authentication | No MFA, password reset, breach check, or account lockout; throttle is per email+IP | Scope limited to demonstrating secure auth fundamentals | Add MFA for staff at minimum; proxy-level rate limiting |
| Governance | Admin can raise the support limit and process refunds; role changes are not audited; staff see all tenants | Single-admin demo setup | Dual control/alerting for limit changes, audit role changes, enforce least privilege operationally |
| Error handling | 500 handler behavior was not exercised in production config (`TESTING=True` propagates exceptions) | Low likelihood of leakage; template shares generic error page | Add a non-testing integration test for 500 and log review |
| CI | Workflow file added but not executed on GitHub from this environment | No remote repository configured here | Run workflow in GitHub Actions and enable branch protection |
| Manual testing | No Burp Suite/browser review has been executed for this snapshot | Automated tests cover most controls; manual verification is a separate step | Execute `docs/manual-review-checklist.md` and record actual results |

## 5. Design decisions worth noting

- **No floating point for money.** All amounts are integer minor units; display formatting uses `divmod`.
- **Deny-by-default for unsafe HTTP methods.** CSRF is checked in `before_request` before routing, so unknown unsafe methods fail closed; the CSRF token is compared with `hmac.compare_digest`.
- **Service layer is the authority.** Decorators gate routes, but every sensitive service re-checks actor role; tests call services directly to confirm merchant self-approval is impossible even without HTTP.
- **404 for cross-tenant objects, 403 for missing roles.** Merchants cannot probe whether another merchant's refund id exists.
- **Audit append inside the transaction.** There is no path that changes refund or settings state without an audit entry committing alongside it.
- **Errors are fixed text.** Domain errors are explicit messages written by the code; exception traces are not rendered in responses.

## 6. Sign-off

Automated verification supports the security claims listed in `README.md`, `SECURITY.md`, and `docs/owasp-top-10-review.md`. Manual proxy/browser testing is pending; until it is performed and recorded, do not claim Burp Suite execution or manual penetration-test findings for RefundDesk on a resume or elsewhere.
