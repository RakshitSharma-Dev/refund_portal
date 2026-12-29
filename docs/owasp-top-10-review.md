# OWASP Top 10 (2021) Review — RefundDesk

| Field | Value |
| --- | --- |
| Target | RefundDesk refund portal (Flask 3.1.3, SQLite, Jinja2) |
| Review method | Design review against OWASP Top 10 categories, manual source review, automated regression tests, `bandit`, `pip-audit` |
| Review date | 2026-12-23 |
| Result | No open critical/high findings in automated checks; one dependency finding found and fixed (Flask 3.1.2 → 3.1.3). Residual risks are listed per category and should be read before any deployment. |

This document maps each OWASP Top 10 2021 category to how RefundDesk addresses it, which automated evidence backs the claim, and what is **not** covered. It is a design/code review of a portfolio project, not a penetration test report.

## Summary

| Category | Relevance | Status | Primary controls |
| --- | --- | --- | --- |
| A01 Broken Access Control | High | Mitigated (design + tests); residual staff-wide visibility, DB-privileged role changes | Route `role_required`, service-layer role checks, tenant scoping with `404`, stage-specific decisions, private evidence route |
| A02 Cryptographic Failures | Medium | Partially mitigated; transport/at-rest encryption is deployment scope | scrypt password hashes, signed session cookie with `HttpOnly`/`SameSite`/optional `Secure`, optional HSTS, SHA-256 evidence digest & audit chain |
| A03 Injection | High | Mitigated | Parameterized SQL, Jinja autoescaping, CSP `script-src 'none'`, no shell/OS command use, typed input parsing |
| A04 Insecure Design | High | Mitigated for documented workflow; governance gaps remain | Threat model, maker-checker flow, two-person rule, limit boundary, reservation of pending amounts, idempotency, `BEGIN IMMEDIATE` + conditional updates |
| A05 Security Misconfiguration | Medium | Mitigated for in-scope app; production hardening required | Safe defaults, headers, CSP, error handlers, debug off, configurable `Secure`/HSTS, `.env.example` |
| A06 Vulnerable and Outdated Components | Medium | Managed; one finding fixed | Pinned Flask 3.1.3, `pip-audit` in CI, `bandit` clean; residual no lockfile hashes/SBOM |
| A07 Identification and Authentication Failures | High | Mitigated with noted residual | scrypt hashes, generic errors, dummy-hash timing path, session rotation, CSRF on login/logout, per email+IP throttling; no MFA |
| A08 Software and Data Integrity Failures | Medium | Partially mitigated | Evidence type/magic checks + random storage, audit trigger + hash chain, pin + CI; residual uploads not malware-scanned, chain not externally anchored |
| A09 Security Logging and Monitoring Failures | Medium | Partially mitigated | Transactional audit trail for logins, refunds, settings; tamper verification via UI/CLI; residual no external shipping/alerting |
| A10 Server-Side Request Forgery (SSRF) | Not applicable | No outbound HTTP | No outbound requests, webhooks, URL fetching, or user-controlled redirects |

## A01 — Broken Access Control

**Risk in RefundDesk**

- Merchant A reading or changing merchant B's payments, refunds, or evidence (IDOR).
- Merchant or support reaching admin routes (`/admin/*`) or staff routes.
- Support approving above its limit, acting on an admin-stage refund, or an admin skipping the support stage.
- Direct access to uploaded evidence outside the authorized refund view.

**Controls implemented**

- Every route declares its access rule: `login_required` or `role_required(...)` in `refund_portal/security.py`; role checks are repeated in the service layer (`create_refund`, `approve_refund`, `reject_refund`, `update_support_limit`), so bypassing a route decorator does not bypass authorization.
- Merchant views and queries scope by `merchant_id`. A merchant opening another merchant's refund or evidence receives `404`, not `403`, so object existence is not disclosed.
- Stage-specific decisions: support acts only on `PENDING_SUPPORT`; admin acts only on `PENDING_ADMIN`. The admin second approver must differ from the first approver.
- Evidence downloads call the same refund visibility helper before streaming; files live outside `static/` and use random UUID names.
- Admin routes (`/admin/users`, `/admin/audit`, `/admin/settings`) are limited to `admin`.
- The support queue and admin queue query different statuses, so each role sees only its own work list.

**Evidence**

- `test_merchant_cannot_access_staff_or_admin_areas`
- `test_support_cannot_access_merchant_or_admin_areas`
- `test_admin_cannot_access_merchant_areas`
- `test_merchant_cannot_approve_or_reject`
- `test_merchant_cannot_see_or_touch_another_merchants_data`
- `test_stage_separation_between_support_and_admin`
- `test_two_person_rule_rejects_same_approver`
- `test_evidence_download_headers_and_ownership`
- `test_unknown_refund_returns_404_for_every_role`

**Residual risk**

- Staff roles are intentionally global: any support/admin user can view any merchant's refund by design. There is no per-merchant staff assignment.
- Roles live in SQLite; a DBA can change them and role changes are not separately audited. There is no UI for user administration (CLI only).
- An admin can raise the support approval limit and then process high-value refunds as within-limit; this is logged but not dual-controlled.

## A02 — Cryptographic Failures

**Risk in RefundDesk**

- Password storage; session cookie exposure or tampering; missing transport security; evidence or audit digest weaknesses; unencrypted data at rest.

**Controls implemented**

- Passwords hashed with `werkzeug.security.generate_password_hash(..., method="scrypt")`; plaintext passwords are never stored or logged.
- Session cookie is signed with Flask's `SECRET_KEY` (from environment, ephemeral random fallback with warning) and configured `HttpOnly`, `SameSite=Lax`, and optional `Secure` via `REFUNDDESK_COOKIE_SECURE=1`.
- HSTS is emitted only when `REFUNDDESK_ENABLE_HSTS=1` (production behind HTTPS); `Cache-Control: no-store` on HTML and evidence; `Referrer-Policy: no-referrer`.
- Evidence integrity is recorded as SHA-256 of the stored bytes and shown on the refund detail page; audit entries form a SHA-256 hash chain verified with `hmac.compare_digest`.
- Unknown and inactive accounts still incur a scrypt verification against a dummy hash, so the failure path is not a fast-fail existence oracle.

**Evidence**

- `test_login_sets_hardened_session_cookie`, `test_hsts_and_secure_cookie_can_be_enabled`
- `test_wrong_password_and_unknown_email_are_indistinguishable`
- `test_workflow_builds_valid_hash_chain`, `test_audit_logs_do_not_store_raw_secrets`
- `test_valid_pdf_is_stored_with_random_name_and_hash`

**Residual risk**

- SQLite database, audit log, refund reasons/notes, and evidence files are stored unencrypted on disk; protection depends on filesystem permissions and backups.
- Session cookies are signed, not encrypted; the cookie payload contains `user_id` and the CSRF token but no secrets. No server-side session store or cookie-key rotation procedure.
- Transport security (TLS, certificate management, HSTS at the edge) is deployment responsibility. Local development intentionally runs over HTTP with `Secure` off.
- No MFA, password reset, or password reuse checks.

## A03 — Injection

**Risk in RefundDesk**

- SQL injection in login, payment/refund IDs, audit queries, settings updates.
- Stored/reflected XSS through refund reasons, decision notes, display names, evidence filenames, or flash messages.
- Template/HTML injection via filename `Content-Disposition` header.
- Command injection or path traversal through filenames.

**Controls implemented**

- All SQL statements use bound parameters (`?` placeholders), including dynamic-looking lookups; values are never interpolated into SQL strings.
- Amounts are parsed as integers from digit strings only; booleans and floats are rejected; limits bound values and schema `CHECK` constraints backstop them.
- Jinja2 autoescaping is on (`.html` templates); no template uses `|safe` or `Markup`; there is no `innerHTML`/inline script; CSP sets `script-src 'none'`, `object-src 'none'`, `base-uri 'self'`.
- Evidence filenames are reduced to a safe basename with `secure_filename`, NUL bytes removed, length capped, and stored under a random UUID name; the original name is only displayed autoescaped and sent as an attachment filename.
- The application uses no shell commands, `eval`, `pickle`, or dynamic `render_template` paths; `bandit` reports no issues (including B608 SQL-string checks).

**Evidence**

- `test_sql_injection_payloads_do_not_break_queries` (login emails, payment IDs, refund IDs, settings SQL, idempotency key with SQL metacharacters)
- `test_validation_errors_render_form_without_creating_refund`
- `test_stored_xss_in_refund_fields_is_escaped_everywhere`
- `test_flash_error_messages_are_escaped`
- `test_templates_have_no_inline_scripts_or_styles`
- `test_traversal_filename_is_sanitized_and_contained`

**Residual risk**

- Dynamic SQL is avoided by construction rather than enforced by a query builder; future changes adding string-built queries would need review. `bandit` is run, not a full SAST/DAST pipeline.
- XSS defense relies on autoescaping and no-script CSP; CSS injection via user-controlled text is not possible because templates do not place user input into `style` contexts.

## A04 — Insecure Design

**Risk in RefundDesk**

- Over-refund, double processing, stage skipping, self-approval, idempotency confusion, limit bypass, abuse of pending amounts, race conditions between concurrent requests.

**Controls implemented**

- Threat model (`docs/threat-model.md`) written before/alongside implementation; abuse cases drive tests.
- Maker-checker: merchant creates → support first review → admin second approval only when amount exceeds the support limit (default `500000` minor units, admin-configurable non-negative integer).
- Pending refunds (`PENDING_SUPPORT`, `PENDING_ADMIN`) reserve available balance. New refunds are rejected when amount exceeds `captured - refunded - pending`.
- Creation and decisions run in `BEGIN IMMEDIATE` write transactions; decisions use conditional `UPDATE ... WHERE status = expected` and the ledger update uses `WHERE refunded_amount_minor + amount <= amount_minor`. Any mismatch rolls back the entire transaction.
- Idempotency key is unique per merchant; identical payload returns the existing refund, different payload returns `409`.
- Two-person rule is implemented twice: application check in `approve_refund` and schema `CHECK (first_approver_id IS NULL OR second_approver_id IS NULL OR first_approver_id <> second_approver_id)`.
- Demo seeding is idempotent (no-op if users exist); schema uses constraints for positive amounts, currency allowlist, status allowlist, reason length, and valid roles.

**Evidence**

- `test_pending_refunds_reserve_available_amount`, `test_rejected_refund_releases_reserved_amount`, `test_processed_refund_reduces_refundable_balance`
- `test_idempotent_replay_returns_existing_refund`, `test_idempotency_conflict_on_different_payload`, `test_idempotency_key_is_scoped_per_merchant`
- `test_amount_one_above_limit_requires_admin_second_approval`, `test_support_processes_refund_within_limit`, `test_zero_limit_forces_admin_review`
- `test_parallel_refund_creation_never_over_allocates`, `test_parallel_approval_processes_refund_exactly_once`, `test_parallel_idempotent_create_returns_one_refund`, `test_parallel_conflicting_idempotency_key_has_one_winner`, `test_parallel_admin_second_approvals_process_once`
- `test_admin_updates_support_limit`, `test_invalid_limit_update_is_rejected`

**Residual risk**

- Concurrency was tested with threads against one SQLite database. A multi-instance deployment would need a client/server database and revalidation of locking assumptions.
- The support limit is a single global setting, not per-merchant or per-currency. Changing currency or limit is not versioned per refund; the detail page shows the current limit, not a historical snapshot.
- An admin can raise the limit and self-approve large refunds; policy controls beyond audit are not implemented.
- Idempotency records never expire and evidence supplied with a replayed request is ignored.

## A05 — Security Misconfiguration

**Risk in RefundDesk**

- Missing security headers, inline scripts weakening CSP, verbose errors, debug server exposure, insecure cookie flags, oversized request bodies, default secrets.

**Controls implemented**

- Central `after_request` sets CSP (`default-src 'self'; style-src 'self'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store` for HTML/JSON, and optional HSTS.
- Custom error handlers for 400, 403, 404, 413, 429, 500 and generic `HTTPException` render a fixed error template with no stack trace.
- `python -m refund_portal` runs with `debug=False`; default host is `127.0.0.1`.
- `MAX_CONTENT_LENGTH=3 MiB`; evidence per-file limit 2 MiB; data/upload directories under `instance/` are git-ignored; `.env.example` uses a placeholder key.
- Session cookie flags are set in config; `Secure`/HSTS intentionally configurable for local HTTP.
- Only GET/HEAD/OPTIONS/TRACE are treated as safe; all other methods require a CSRF token. Methods not supported by a route return `405`.

**Evidence**

- `test_security_headers_on_public_and_authenticated_pages`
- `test_templates_have_no_inline_scripts_or_styles`
- `test_hsts_and_secure_cookie_can_be_enabled`
- `test_request_body_over_global_limit_returns_413_page`
- `test_error_pages_are_generic_and_do_not_leak_details`
- `test_unsafe_methods_rejected_where_not_supported`

**Residual risk**

- Flask's development server is not suitable for production. No container/TLS/proxy configuration is shipped, only environment flag guidance.
- No `Cache-Control` vary by path beyond the current rule; errors for non-HTML responses rely on defaults.
- CSP does not use nonces or hashes because scripts are fully disabled; adding JS later requires revisiting CSP, and no CSP reporting endpoint exists.

## A06 — Vulnerable and Outdated Components

**Risk in RefundDesk**

- Web framework or transitive dependency with a known vulnerability; stale pinned versions; unvetted dev tools.

**Controls implemented**

- `requirements.txt` pins `Flask==3.1.3`; dev tooling pinned in `requirements-dev.txt` (`pytest==9.2.0`, `bandit==1.9.4`, `pip-audit==2.10.1`).
- `pip-audit -r requirements.txt` run locally and in CI; `bandit -c pyproject.toml -r refund_portal` run locally and in CI.
- No JavaScript build chain or frontend dependencies; no CDN assets; static CSS only.

**Finding and resolution**

- During this review, `pip-audit` flagged `Flask 3.1.2` for **PYSEC-2026-2151** (fixed in `3.1.3`). Flask was upgraded to `3.1.3`, the full test suite was re-run (83 passed), and `pip-audit` then reported **no known vulnerabilities**. Details are in `docs/security-review.md`.

**Residual risk**

- `requirements.txt` does not hash-pin transitive dependencies (Werkzeug, Jinja2, etc. resolve at install time). A hash-locked file, Dependabot/Renovate, and SBOM generation are not yet configured.
- `bandit` is a static checker; it is not a substitute for manual review or DAST.
- CI runs on a single Python version (3.13) and not against a matrix of versions.

## A07 — Identification and Authentication Failures

**Risk in RefundDesk**

- Credential stuffing/brute force, account enumeration, weak password storage, session fixation, missing logout protections, CSRF on auth endpoints.

**Controls implemented**

- Minimum password length 12 enforced in `create_user`; scrypt hashing; dummy hash verification for unknown or inactive accounts keeps failure timing aligned.
- Login throttle: failed attempts counted per email + IP within a window; default 5 failures / 15 minutes returns `429` with `Retry-After` before password verification. Successful attempts do not clear earlier failures (they add a `success = 1` row); cleanup removes attempts older than 24 hours.
- Generic error text for missing input, wrong password, unknown email, inactive account, and overlong input.
- On successful login: `session.clear()`, set `session.permanent = True`, new `csrf_token` generated, `user_id` stored; `PERMANENT_SESSION_LIFETIME` is 30 minutes. Logout is POST-only, CSRF-protected, audited, and clears the session.
- Every request revalidates that the session's user exists and is active.
- Login and logout POSTs require CSRF tokens.

**Evidence**

- `test_login_success_redirects_to_role_home`, `test_login_redirects_staff_to_queue`
- `test_wrong_password_and_unknown_email_are_indistinguishable`
- `test_login_rate_limit_blocks_after_max_failures`, `test_rate_limit_is_scoped_to_email_and_ip`, `test_rate_limit_does_not_apply_to_successful_logins`
- `test_session_and_csrf_token_rotate_on_login`, `test_login_requires_csrf_token`
- `test_logout_requires_post_and_csrf_and_clears_session`
- `test_deactivated_user_session_is_invalidated`, `test_deactivated_user_cannot_log_in`
- `test_password_policy_enforced`

**Residual risk**

- No MFA, CAPTCHA, breached-password check, account lockout, or password reset flow.
- Throttling is per email + IP, stored in SQLite; distributed attempts rotating IPs or emails are not blocked, and scrypt verification can still be used for CPU exhaustion.
- `session.permanent` refreshes on activity (sliding expiry); there is no absolute session lifetime.
- `record_login_attempt` writes on every attempt in its own transaction; heavy login floods add DB write load (partial mitigation: throttled requests return before verification and before recording another row).

## A08 — Software and Data Integrity Failures

**Risk in RefundDesk**

- Untrusted evidence files (active content, spoofed type, traversal names).
- Audit log tampering or silent modification.
- Deserialization of untrusted objects; supply-chain integrity.

**Controls implemented**

- Evidence validation combines extension allowlist (`.pdf`, `.png`, `.jpg`, `.jpeg`), magic-byte sniffing, and declared content-type check; empty files and >2 MiB rejected; storage name is a random UUID plus matched extension; files live outside `static/`; downloads are authenticated, ownership-checked, forced as attachment, with `nosniff` and `CSP sandbox`.
- Audit log is append-only at the application and DB-trigger level, with a SHA-256 hash chain over every field; `verify-audit` CLI and admin audit page recompute the chain, and the CLI exits non-zero on failure.
- Refund, payment, evidence, audit, and limit changes are written in the same transaction, so audit entries cannot commit without the change and vice versa.
- JSON metadata is produced with `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=True)` for deterministic hashing; no untrusted deserialization (`pickle`, `yaml.load`, `marshal`) is used.
- Dependencies are pinned and audited (see A06).

**Evidence**

- `test_spoofed_extension_or_magic_bytes_are_rejected`, `test_declared_content_type_must_match_contents`, `test_size_limit_is_enforced`, `test_traversal_filename_is_sanitized_and_contained`, `test_uploaded_files_are_not_publicly_routed`
- `test_audit_table_is_append_only_at_database_level`, `test_verify_detects_modified_entry_even_after_trigger_removed`, `test_verify_detects_deleted_entry_even_after_trigger_removed`, `test_verify_detects_metadata_or_link_tampering`, `test_append_audit_requires_transaction`, `test_cli_verify_audit_fails_on_tampering`

**Residual risk**

- Magic-byte checking is shallow; a syntactically valid malicious PDF or image passes. No antivirus, sandbox detonation, or content disarm.
- Audit chain is not anchored outside the database and has no digital signature; an attacker with DB write access who drops triggers could rewrite the chain consistently.
- No signed commits/releases, lockfile hashes, or SBOM.

## A09 — Security Logging and Monitoring Failures

**Risk in RefundDesk**

- Refund decisions without attribution, failed logins invisible, tampering with logs, verbose errors leaking internals, no alerting.

**Controls implemented**

- Audit entries created for `auth.login`, `auth.logout`, `refund.created`, `refund.forwarded_to_admin`, `refund.approved`, `refund.rejected`, `settings.limit_updated`, each with actor id, actor role, action, entity type/id, summary, ISO-8601 UTC timestamp, and non-secret metadata.
- Audit writes occur inside the same transaction as the state change; if the state change fails, no misleading success audit is written.
- Admin audit page shows recent entries, total count, and chain verification status; `verify-audit` CLI returns a non-zero exit code for failed verification so CI/cron can alert.
- Generic error pages avoid stack traces or SQL detail; passwords/tokens are not written to audit entries.
- Failed logins are recorded in `login_attempts` (not in the audit log) and are used for throttling.

**Evidence**

- `test_workflow_builds_valid_hash_chain`, `test_workflow_builds_valid_hash_chain` action checks, `test_cli_verify_audit_fails_on_tampering`
- `test_audit_logs_do_not_store_raw_secrets`
- `test_admin_audit_page_reports_integrity`
- `test_error_pages_are_generic_and_do_not_leak_details`
- `test_workflow_builds_valid_hash_chain` (settings update entry)

**Residual risk**

- Logs are local SQLite rows only; there is no shipping to a SIEM, no log retention/rotation policy, no alerting on failed-login spikes, lockouts, repeated `409`s, or audit verification failure.
- The admin audit page shows only the 200 most recent entries; older entries require CLI/DB access.
- Failed login attempts are not visible in the admin UI.
- Server-side application logs (Werkzeug/Flask) are not configured or reviewed as part of this project.

## A10 — Server-Side Request Forgery (SSRF)

**Risk in RefundDesk**

- Any feature causing the server to fetch a user-supplied URL, e.g., payment verification webhooks, evidence URLs, avatars.

**Assessment**

- RefundDesk makes **no outbound network requests**. There are no `requests`, `urllib`, `http.client`, webhook, or URL-fetch calls in application code; payment data is inserted through the local seed/CLI path.
- All redirects go to fixed local endpoints via `url_for`; no user-controlled `next`/return URL parameter exists.
- Evidence is accepted only as multipart file upload, not as a URL.
- CSP `form-action 'self'` and `default-src 'self'` restrict browser-side exfiltration paths.

**Evidence**

- Manual source review of `refund_portal/`; no outbound client usage.
- `test_templates_have_no_inline_scripts_or_styles` (CSP baseline) and `test_security_headers_on_public_and_authenticated_pages`.

**Residual risk**

- Not applicable today. If a future version adds PSP refund calls or webhook verification, this section must be revisited with an allowlist, egress controls, and SSRF tests.

## Manual verification still to do

Automated tests cover the controls above, but a browser/proxy (Burp Suite) pass has **not** been executed for this snapshot. Use `docs/manual-review-checklist.md` to validate the same categories interactively (headers, cookie flags, CSRF removal, IDOR manipulation, workflow abuse, upload tampering, concurrency via Turbo Intruder, stored XSS probes, and audit tamper checks). Record actual results before claiming Burp Suite experience or findings for this project.
