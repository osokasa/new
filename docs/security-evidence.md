# Security Evidence — backend v0.1

Generated 2026-12-05. Test run: `138 passed` (`cd backend && pytest -q`).

## Checklist mapping

| # | Requirement | Implementation | Evidence |
|---|---|---|---|
| 1 | No secrets in code | All secrets from env (`JWT_SECRET`, `DEMO_PASSWORD`) as `SecretStr`; `.env` gitignored; `.env.example` placeholders; config errors hide input (`hide_input_in_errors`). | `test_settings_repr_hides_secrets`, `test_misconfigured_secret_is_not_echoed` |
| 2 | Authentication on non-public endpoints | JWT bearer via `current_user` on every route except `/health`, `/auth/login`; HS256 pinned; `exp/sub/iat` required; argon2 password hashes. | `test_protected_endpoints_require_token`, `test_forged_expired_or_unknown_tokens_rejected` (bad signature, expired, unknown user, `alg=none`, HS512) |
| 3 | Server-side authorization | `get_owned_scan` checks `scan.owner_user_id == current user`; foreign scan = same 404 as missing. Owner is never taken from the client. | `test_other_users_scan_is_indistinguishable_from_missing` (5 endpoints) |
| 4 | Input validation, parameterized queries | Pydantic on body/path/query, `extra="forbid"` (client cannot send ids/scores); strict domain validator; SQLAlchemy ORM only, no raw SQL. | `test_scan_errors`, `test_domain_validation`; SQL-like path → 422 |
| 5 | No sensitive data in logs | Redaction filter on all `omicron` loggers; access log is an allowlist; scan id sanitized against log injection; exceptions logged by type only. | `test_logging_redaction` (live login/token cycle) |
| 6 | Encrypted transport | App binds to 127.0.0.1; TLS terminated by a reverse proxy (below). | deployment config below |
| 7 | No known critical dependency vulns | Direct deps pinned in `requirements*.txt`. | pip-audit output below |
| 8a | Outbound policy (live mode) | Live collectors run only with `OUTBOUND_REQUESTS_ALLOWED=true`; fixed hosts (crt.sh, dns.google, internetdb.shodan.io); domain validated and scope-checked first; non-public DNS answers never looked up (no SSRF to internal ranges); timeouts; no redirects followed; no traffic to the target's hosts. | `test_live_collectors.py` (MockTransport, socket guard still on) |
| 8 | Threat model support | Offline by default, scope guard, no outbound calls; socket guard in every test. | autouse `network_guard` (0 attempts), golden test asserts no clock read |

## pip-audit (pip-audit 2.10.1, run 2026-12-05)

```text
$ pip-audit -r requirements.txt -r requirements-dev.txt
No known vulnerabilities found
```

## HTTPS deployment (hosted demo)

Run the API only on localhost and put Caddy in front (automatic Let's Encrypt certificates, HTTP→HTTPS redirect):

```caddyfile
api.example-demo.az {
    reverse_proxy 127.0.0.1:8000
    header Strict-Transport-Security "max-age=31536000"
}
```

```bash
uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000 --proxy-headers
```

On Vercel, TLS is terminated by Vercel's edge (HTTPS by default, HTTP redirected).

Credentials and tokens only travel over this HTTPS endpoint; port 8000 must not be exposed publicly.

## Known limitations
- No login rate limiting / lockout yet (recommend proxy-level rate limit on `/auth/login`).
- Tables are created with `create_all`; no migrations.
- Single demo user from env; no user management endpoints.
