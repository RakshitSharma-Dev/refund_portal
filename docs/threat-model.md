# RefundDesk Threat Model

| Field | Value |
| --- | --- |
| System | RefundDesk — merchant refund portal with two-stage review |
| Version | Current repository snapshot |
| Method | Asset/actor inventory, trust-boundary analysis, STRIDE-style threat enumeration, mapped to OWASP Top 10 (2021) |
| Status | Living document; updated alongside code and tests |

## 1. Scope

**In scope**

- Flask application: authentication, sessions, CSRF, routing, templates, response headers, error handling.
- Refund domain logic: creation, idempotency, balance reservation, support/admin decisions, support approval limit.
- Evidence upload, storage, and download.
- Audit logging and hash-chain verification.
- SQLite schema, constraints, triggers, and transaction handling.
- CLI commands (`init-db`, `seed-demo`, `create-user`, `verify-audit`).
- Dependency and static-analysis posture of pinned requirements.

**Out of scope**

- Real payment service provider (PSP) integration and settlement. `PROCESSED` updates an internal ledger only.
- TLS termination, reverse proxy, WSGI server, host OS, filesystem permissions, backups, and physical security.
- Email delivery, notifications, password reset, MFA, and identity provider integration (not implemented).
- Browser security outside the application's headers and markup.
- Manual Burp Suite testing results (checklist provided; not executed as part of this snapshot's automated evidence).

## 2. System model

### Components

| Component | Responsibility |
| --- | --- |
| Browser | Submits login, refund, decision, settings, and upload requests; renders HTML/CSS only |
| Flask app (`refund_portal/`) | Authentication, CSRF, RBAC, templates, business logic, headers, error pages |
| SQLite database | `users`, `payments`, `refunds`, `refund_evidence`, `audit_logs`, `settings`, `login_attempts` |
| Upload storage | Local folder outside `static/`, randomized filenames, served only through an authorized route |
| CLI operator | Initializes schema, seeds demo data, provisions users, verifies audit chain |

### Data flow

```
Browser (untrusted)
   │  HTTPS in production / HTTP in local dev
   ▼
Flask request → before_request: load user, csrf_protect
   │
   ├─ auth blueprint ─────────────► users, login_attempts, audit_logs
   ├─ merchant blueprint ─────────► payments, refunds, refund_evidence, audit_logs
   ├─ refunds blueprint ──────────► refunds, payments, audit_logs, upload folder (write on create / read on download)
   ├─ staff blueprint ────────────► refunds (read queue)
   └─ admin blueprint ────────────► users, settings, audit_logs, refunds
   │
   ▼
Templates (autoescaped, no inline JS/CSS) + static CSS + security headers
```

### Trust boundaries

| Boundary | Untrusted side | Trusted side | Notes |
| --- | --- | --- | --- |
| B1 Browser ↔ Flask | All request data: form fields, files, headers, cookies, path parameters | Application process | Every input is validated and treated as hostile; session cookie is signed but not encrypted |
| B2 Flask ↔ SQLite | Application queries built from request-derived values | Database file | Values always bound as parameters; DB constraints backstop service checks |
| B3 Flask ↔ upload storage | Uploaded bytes and filenames | Local upload folder | Contents are untrusted; stored names are random; folder is not web-served |
| B4 Merchant ↔ Merchant | Another merchant's payments, refunds, evidence | Owning merchant's data | Enforced by `merchant_id` scoping on reads and writes; cross-tenant access returns `404` |
| B5 Support ↔ Admin | Support agents | Admin-only settings, audit, second approvals | Role and workflow-stage checks on every decision |
| B6 Operator/DB access ↔ Application | Anyone with filesystem/DB write access | Audit guarantees | Triggers stop ordinary UPDATE/DELETE; hash chain detects edits; neither resists a privileged attacker who drops triggers and recomputes the chain |

### Actors

| Actor | Trust | Goals / capabilities |
| --- | --- | --- |
| Anonymous internet user | None | May attempt credential stuffing, CSRF, injection, fuzzing |
| Merchant (tenant) | Authenticated, low privilege | Create and view own refunds; may attempt IDOR, amount manipulation, double refunds, idempotency abuse, evidence upload abuse |
| Support agent | Authenticated staff | First-stage review; may attempt to approve above limit, act on admin stage, or exceed role |
| Admin | Authenticated staff | Second-stage approvals, limit changes, audit review, user listing; may be a malicious insider |
| Operator / DBA | High trust | Runs CLI, holds filesystem access, can modify DB files directly |
| Supply-chain attacker | External | Compromised dependency or malicious package |

### Assumptions

- A1: In production the app runs with `SECRET_KEY` set to a high-entropy secret stored outside source control.
- A2: Production traffic is HTTPS-only, with `REFUNDDESK_COOKIE_SECURE=1` and `REFUNDDESK_ENABLE_HSTS=1`.
- A3: Database and upload files are readable/writable only by the application account.
- A4: Debug mode is off; stack traces and configuration are not exposed to users.
- A5: The application is not internet-exposed without the production hardening noted in `SECURITY.md`.

## 3. Assets

| Asset | Why it matters | Owner |
| --- | --- | --- |
| Payment captured/refunded amounts and refund statuses | Financial integrity; over-refunds and double processing cause direct loss | Merchant, platform |
| Refund request contents (reason, decision notes) | Accuracy of review; business confidentiality | Merchant, platform |
| Evidence files and metadata | May contain invoices or personal data; serves as review evidence | Merchant, platform |
| User credentials and password hashes | Account takeover enables fraud and data access | All users |
| Session cookies and CSRF tokens | Bound to authentication and state-changing actions | All users |
| Audit log and hash chain | Non-repudiation, accountability, incident reconstruction | Platform, auditors |
| Support approval limit setting | Directly controls which refunds need a second approver | Platform |
| Availability of the portal | Support and merchants must be able to process refunds | Platform |

## 4. Threat enumeration

Severity reflects the project's own assessment for the documented design; it is not a formal risk-rating exercise. "Residual" describes what remains after implemented mitigations.

### 4.1 Authentication and session threats

| ID | Threat | STRIDE | OWASP | Mitigation in code | Evidence | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| T-01 | Password guessing or credential stuffing against an account | Spoofing | A07 | scrypt password hashes; failed attempts counted per email + IP in `login_attempts`; 5 failures in 15 minutes blocks with `429` and `Retry-After`; throttle checked before password verification | `test_login_rate_limit_blocks_after_max_failures`, `test_rate_limit_is_scoped_to_email_and_ip` | Attacker rotating IPs or emails can bypass per-key throttle; no account lockout or MFA; scrypt cost can be abused for CPU exhaustion |
| T-02 | Username/email enumeration through login responses or timing | Information disclosure | A07 | Same generic error `Invalid email or password.` for unknown, inactive, and wrong-password accounts; unknown accounts still verify a dummy scrypt hash; rate-limited response does not confirm account existence | `test_wrong_password_and_unknown_email_are_indistinguishable`, `test_deactivated_user_cannot_log_in`, `test_failed_login_response_does_not_echo_password` | Timing differences from DB lookup are negligible relative to scrypt; rate-limit response reveals that failures occurred for that email+IP |
| T-03 | Session fixation: attacker sets a session cookie before login | Spoofing | A07 | `session.clear()` on login and logout; new CSRF token generated; pre-login session keys removed; signed cookie prevents tampering | `test_session_and_csrf_token_rotate_on_login` | Stolen post-login cookie remains valid until session expiry; no server-side revocation list beyond deactivation check |
| T-04 | Session theft via JavaScript or cross-site requests | Spoofing / Information disclosure | A02 / A07 | `HttpOnly`, `SameSite=Lax`, optional `Secure` cookie; CSP `script-src 'none'`; no inline scripts; `X-Content-Type-Options: nosniff` | `test_login_sets_hardened_session_cookie`, `test_hsts_and_secure_cookie_can_be_enabled`, `test_templates_have_no_inline_scripts_or_styles` | Cookie is signed, not encrypted: `user_id` and CSRF token are visible to the local user; `Secure` is off by default for local HTTP |
| T-05 | Deactivated user keeps using an existing session | Spoofing | A07 | `before_request` reloads the user by id with `is_active = 1` on each request and clears the session when missing or inactive | `test_deactivated_user_session_is_invalidated` | Deactivation itself is only available through DB/CLI; there is no admin UI or audit event for it |
| T-06 | Weak or leaked `SECRET_KEY` allows session forgery | Spoofing / Tampering | A02 | Key read from `SECRET_KEY` env; ephemeral random key with warning when unset; `.env` git-ignored; `.env.example` placeholder only | Manual review; `test_cli.py` uses explicit test keys | If a weak key is chosen in deployment, signed cookies can be forged; key rotation/session invalidation procedure is not implemented |

### 4.2 Authorization and workflow threats

| ID | Threat | STRIDE | OWASP | Mitigation in code | Evidence | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| T-07 | Horizontal privilege escalation: merchant reads or acts on another merchant's payment, refund, or evidence | Information disclosure / Tampering | A01 | Payment lookup filters by `merchant_id`; refund detail hides non-owned refunds behind `404`; evidence route reuses the visibility check; dashboard lists only own rows | `test_merchant_cannot_see_or_touch_another_merchants_data`, `test_evidence_download_headers_and_ownership` | Admin and support can view all refunds and evidence by role design; no finer-grained tenant scoping for staff |
| T-08 | Vertical privilege escalation: merchant or support accesses admin functionality | Elevation of privilege | A01 | `role_required` on every staff/admin/merchant route; service layer independently raises `ForbiddenError` for role mismatch; merchant cannot call decision services; non-admin cannot update the limit | `test_merchant_cannot_access_staff_or_admin_areas`, `test_support_cannot_access_merchant_or_admin_areas`, `test_admin_cannot_access_merchant_areas`, `test_service_layer_rejects_merchant_self_approval` | Roles are single-valued and stored in the DB; a DBA can change them. Role changes have no dedicated audit event |
| T-09 | Skipping the support stage or acting on the wrong stage | Tampering / Repudiation | A04 | Support approval requires `PENDING_SUPPORT`; admin approval requires `PENDING_ADMIN`; reject requires the actor's own stage; mismatches raise `ConflictError` and are flashed without state change | `test_stage_separation_between_support_and_admin`, `test_reject_stage_enforcement` | None identified at the application layer |
| T-10 | Self-approval / two-person rule bypass | Tampering / Repudiation | A04 | Above-limit refunds move to `PENDING_ADMIN`; admin cannot perform first approval; admin second approval rejected when `first_approver_id == actor.id`; schema CHECK prevents equal first/second approvers; snapshot of support→admin promotion is tested | `test_two_person_rule_rejects_same_approver`, `test_amount_one_above_limit_requires_admin_second_approval` | Only one admin is required; an admin who controls the support account can collude. Limit changes are not dual-controlled |
| T-11 | Unauthorized limit increase or tampering with the threshold | Elevation of privilege / Tampering | A01 / A08 | Limit update is admin-only at route and service layer; non-negative integer bound; change writes an audit entry with old and new values | `test_admin_updates_support_limit`, `test_invalid_limit_update_is_rejected` | An admin can raise the limit and then process high-value refunds as if within limit; this governance gap is not technically prevented, only logged |
| T-12 | Queue leakage across stages | Information disclosure | A01 | Support queue queries only `PENDING_SUPPORT`; admin queue queries only `PENDING_ADMIN`; direct detail view does not grant decision rights | `test_stage_separation_between_support_and_admin` | Staff of either role can still open any refund by direct URL for review context, by design |

### 4.3 Input, injection, and browser-side threats

| ID | Threat | STRIDE | OWASP | Mitigation in code | Evidence | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| T-13 | SQL injection via login, ids, search-like parameters, or settings | Tampering / Information disclosure | A03 | All SQL uses bound parameters, including login, payment/refund IDs, audit filters, settings update; IDs with SQL metacharacters are treated as data; test payloads include quotes, `OR 1=1`, `DROP TABLE`, `UNION SELECT` | `test_sql_injection_payloads_do_not_break_queries` | Queries are reviewed manually; no ORM/query-builder enforcement. Bandit static scan is clean |
| T-14 | Stored or reflected XSS in reasons, notes, names, filenames, or flash messages | Tampering / Information disclosure | A03 | Jinja autoescaping; no `|safe` or manual HTML construction; CSP `script-src 'none'`; HTML response headers; no inline event handlers or `style` attributes; error text uses fixed templates | `test_stored_xss_in_refund_fields_is_escaped_everywhere`, `test_flash_error_messages_are_escaped`, `test_templates_have_no_inline_scripts_or_styles` | A browser extension or same-origin CSS injection is out of scope; CSP has no nonce because scripts are fully disabled |
| T-15 | CSRF on login, logout, refund creation, decisions, or settings | Spoofing / Tampering | A01 | Global `before_request` validates `_csrf_token` or `X-CSRF-Token` for every non-safe method; token per session, compared with `hmac.compare_digest`; login and logout both protected; `SameSite=Lax` cookie | `test_login_requires_csrf_token`, `test_decision_endpoints_require_valid_csrf`, `test_logout_requires_post_and_csrf_and_clears_session` | Login CSRF is mitigated by token issuance on GET `/login`; an attacker who can read the token already has same-origin script execution, which CSP aims to prevent |
| T-16 | Open redirect or SSRF through user-controlled destinations | Tampering / Information disclosure | A10 | No outbound HTTP clients or webhooks; redirects always use `url_for` with fixed endpoints; payment/refund IDs are not used to build external URLs | Code review; `test_sql_injection_payloads_do_not_break_queries` | None identified; outbound integrations would require a new threat assessment |
| T-17 | Clickjacking or framing of authenticated pages | Spoofing | A05 | `X-Frame-Options: DENY` and CSP `frame-ancestors 'none'` | `test_security_headers_on_public_and_authenticated_pages` | None identified |
| T-18 | Sensitive pages cached by shared browsers or proxies | Information disclosure | A05 | `Cache-Control: no-store` on HTML/JSON responses and evidence downloads; `Referrer-Policy: no-referrer` | `test_security_headers_on_public_and_authenticated_pages`, `test_evidence_download_headers_and_ownership` | Evidence downloads set `no-store` explicitly; intermediate proxies are outside project control |

### 4.4 Business-logic and concurrency threats

| ID | Threat | STRIDE | OWASP | Mitigation in code | Evidence | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| T-19 | Race condition: two concurrent requests over-refund the same payment or double-process one refund | Tampering | A04 | Writes use `BEGIN IMMEDIATE`; balance check and insert are inside one transaction; approval increments `payments.refunded_amount_minor` with a conditional `UPDATE ... WHERE refunded + amount <= amount_minor`; refund status transition uses `WHERE status = expected`; rollback restores everything on conflict | `test_parallel_refund_creation_never_over_allocates`, `test_parallel_approval_processes_refund_exactly_once`, `test_parallel_admin_second_approvals_process_once` | Only tested against SQLite on one machine with threads; multi-instance or network filesystem deployments need a different database/locking strategy |
| T-20 | Idempotency abuse: duplicate submissions create double refunds, or a reused key silently returns an unrelated refund | Tampering | A04 | Unique `(merchant_id, idempotency_key)`; identical payload returns existing refund with a notice; different payment/amount/reason returns `409`; concurrent same-key requests yield one row | `test_idempotent_replay_returns_existing_refund`, `test_idempotency_conflict_on_different_payload`, `test_idempotency_key_is_scoped_per_merchant`, `test_parallel_idempotent_create_returns_one_refund`, `test_parallel_conflicting_idempotency_key_has_one_winner` | Idempotency key is user-supplied client input; there is no server-side request-ID binding or expiry. Replay with an additional evidence file returns the original refund and ignores the new file |
| T-21 | Amount manipulation: negative, zero, fractional, oversized, or `bool` values | Tampering | A04 | Amounts are integer minor units parsed from digits only; zero rejected unless allowed (limit); max `1,000,000,000,000`; service checks available balance (`captured - refunded - pending`); DB CHECK constraints reinforce positivity and cap | `test_validation_errors_render_form_without_creating_refund`, `test_invalid_limit_update_is_rejected`, `test_pending_refunds_reserve_available_amount` | No currency conversion; per-currency formatting is display-only. Payment records are provisioned by CLI/seed, not through a reviewed ingestion API |
| T-22 | Stale or forged decision on a refund that already moved | Tampering / Repudiation | A04 | State read inside `BEGIN IMMEDIATE` plus conditional status `UPDATE`; lost race raises `ConflictError` and rolls back any payment increment | `test_parallel_approval_processes_refund_exactly_once`, `test_stage_separation_between_support_and_admin` | None identified at the application layer |
| T-23 | Malicious or malformed evidence upload (HTML/JS disguised as PDF/PNG, polyglot, wrong type) | Tampering / Information disclosure | A08 / A05 | Allowlist by extension AND magic bytes (`%PDF-`, PNG signature, JPEG SOI) AND declared type; 2 MiB per-file limit; generated UUID filename; stored outside static directory; download only through authenticated route with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: sandbox`, `Cache-Control: no-store` | `test_spoofed_extension_or_magic_bytes_are_rejected`, `test_declared_content_type_must_match_contents`, `test_evidence_download_headers_and_ownership`, `test_uploaded_files_are_not_publicly_routed` | Magic-byte sniffing is not a full parser, malware scan, or CDR. A well-formed malicious PDF/JPEG/PNG could pass and rely on the reviewer's client for safety. SVG and other active formats are excluded |
| T-24 | Path traversal or dangerous filenames (`../../evil.pdf`, null bytes, overlong names) | Tampering / Information disclosure | A01 / A05 | Basename extraction handles `/` and `\`; NUL bytes removed; `secure_filename` strips unsafe characters; name trimmed to 120 chars; stored name is UUID + validated extension; download resolves against upload dir and requires an immediate child | `test_traversal_filename_is_sanitized_and_contained` | Original display name is still user-influenced after sanitization; it is autoescaped in HTML and placed in `Content-Disposition` only as an attachment filename |
| T-25 | Evidence cross-tenant access or enumeration | Information disclosure | A01 | Download route checks refund visibility first; unknown refund and unknown evidence both `404`; no directory listing or static route to uploads; random 128-bit stored names | `test_evidence_download_headers_and_ownership`, `test_uploaded_files_are_not_publicly_routed`, `test_refund_without_evidence_returns_404_on_evidence_route` | Staff roles can access any evidence; there is no per-refund access log separate from the audit trail, and no retention/erasure workflow |
| T-26 | Oversized upload or request-body DoS | Denial of service | A05 | `MAX_CONTENT_LENGTH` 3 MiB at Flask level returns `413` error page; per-file `MAX_EVIDENCE_BYTES` 2 MiB validated before storage; one evidence row per refund | `test_size_limit_is_enforced`, `test_request_body_over_global_limit_returns_413_page` | No rate limiting on uploads or general routes; repeated large requests can still exhaust resources; Flask dev server is not hardened for hostile traffic |

### 4.5 Logging, audit, supply chain, and configuration threats

| ID | Threat | STRIDE | OWASP | Mitigation in code | Evidence | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| T-27 | Repudiation: user denies creating or approving a refund | Repudiation | A09 / A08 | Every login, logout, creation, forwarding, approval, rejection, and limit change appends an audit entry in the same transaction as the state change; entries carry actor id/role, action, entity, summary, metadata, timestamp | `test_workflow_builds_valid_hash_chain`, `test_decision_endpoints_require_valid_csrf`, `test_admin_updates_support_limit` | Audit is not shipped off-host; no real-time alerting on failures |
| T-28 | Audit log tampering or deletion by an application-level or DB-level attacker | Tampering / Repudiation | A08 / A09 | `audit_logs_no_update` and `audit_logs_no_delete` triggers abort UPDATE/DELETE; each entry stores `prev_hash` and `entry_hash = SHA-256(canonical entry incl. prev_hash and metadata)`; `verify_audit_chain` recomputes and compares with `hmac.compare_digest`; CLI exits non-zero and admin page reports failure | `test_audit_table_is_append_only_at_database_level`, `test_verify_detects_modified_entry_even_after_trigger_removed`, `test_verify_detects_deleted_entry_even_after_trigger_removed`, `test_verify_detects_metadata_or_link_tampering`, `test_cli_verify_audit_fails_on_tampering` | A DB-write attacker can drop triggers and recompute the full chain; no external anchor, signature, or WORM storage. The tests deliberately simulate this to prove detection of edits/deletions, not prevention of privileged attackers |
| T-29 | Failures or errors leak stack traces, SQL, secrets, or internal paths | Information disclosure | A09 / A05 | Error handlers for 400/403/404/413/429/500 and generic `HTTPException` page; debug off in `__main__`; login failures never echo passwords; no raw exception text in responses | `test_error_pages_are_generic_and_do_not_leak_details`, `test_failed_login_response_does_not_echo_password`, `test_request_body_over_global_limit_returns_413_page` | Server-side logs are not part of this review; Flask's default error logging may include paths in operator logs; 500 page behavior under `TESTING=True` is not exercised end-to-end |
| T-30 | Audit metadata or logs store secrets or overly sensitive data | Information disclosure | A09 | Audit entries include actor, amounts, IDs, stage, limit values, and boolean `has_note`/`has_evidence`; passwords, session tokens, and raw evidence bytes are never logged; refund reasons/notes are not copied into `metadata` except where already part of the entity | `test_audit_logs_do_not_store_raw_secrets`, `test_workflow_builds_valid_hash_chain` | Actor display names, refund summaries, and entity IDs remain personal/business data at rest, unencrypted |
| T-31 | Vulnerable or malicious dependency | Tampering / Information disclosure | A06 / A08 | `requirements.txt` pins Flask 3.1.3; `pip-audit` run in CI and locally; `bandit` static scan; no dynamic `pip install` at runtime | `pip-audit -r requirements.txt` → no known vulnerabilities; `bandit -c pyproject.toml -r refund_portal` → no issues; see `docs/security-review.md` for the Flask 3.1.2 → 3.1.3 finding | Only direct Flask dependency is pinned in `requirements.txt`; transitive pins rely on pip resolution. No lockfile with hashes, SBOM, or artifact signing |
| T-32 | Insecure defaults: debug mode, missing headers, misconfigured cookies in production | Tampering / Information disclosure | A05 | Safe config defaults; `debug=False` in `__main__`; headers set in `after_request` with `setdefault`; `SESSION_COOKIE_HTTPONLY=True`, `SAMESITE=Lax`, `PERMANENT_SESSION_LIFETIME=30 min`; CSP disables scripts; optional `Secure`/HSTS via env flags | `test_security_headers_on_public_and_authenticated_pages`, `test_login_sets_hardened_session_cookie`, `test_hsts_and_secure_cookie_can_be_enabled` | Defaults for local dev intentionally omit `Secure`/HSTS over HTTP; production operator must enable them and terminate TLS. CSRF token is not rotated per request; `SESSION_COOKIE_SECURE` is off unless configured |

## 5. Prioritized risks and recommended next steps

| Priority | Item | Recommended action |
| --- | --- | --- |
| High (production readiness) | External audit anchoring | Ship audit entries (or periodic chain heads) to append-only external storage or sign chain heads so DB-write attackers cannot recompute silently |
| High (production readiness) | TLS, proxy, cookies, HSTS, WSGI server | Run behind HTTPS with `REFUNDDESK_COOKIE_SECURE=1`, `REFUNDDESK_ENABLE_HSTS=1`, a production WSGI server, and request/rate limits at the proxy |
| Medium | Evidence safety | Add antivirus/CDR or a full parser/sandbox for uploaded evidence before reviewers open it |
| Medium | Distributed brute force / CPU DoS | Add global and per-IP throttling at the proxy and consider CAPTCHA/MFA for staff accounts |
| Medium | Admin governance | Consider dual control or alerting for support-limit changes and admin account provisioning; audit role changes |
| Medium | Dependency integrity | Add hash-pinned lockfile, Dependabot/Renovate, and SBOM generation in CI |
| Low | Session lifecycle | Add idle/absolute timeout policy review, CSRF token rotation on privilege change, and explicit session revocation on password change/deactivation |
| Low (manual assurance) | Verification breadth | Execute `docs/manual-review-checklist.md` with Burp Suite and record results honestly before claiming manual test coverage |
