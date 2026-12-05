# Backend Progress

| Step | Status | Notes |
|---|---|---|
| B1 Skeleton | done | FastAPI app factory, env settings, error shape, redacted logging, `/health` |
| B2 Contract + auth + mock | done | JWT login, all section-7 endpoints, `DATA_SOURCE=mock`, `API_CONTRACT.md` v0.1 |
| B3 Golden test | done | written first and run red (module missing), then green at B7 |
| B4 Domain + scope | done | `core/domain.py` |
| B5 Normalization + attribution | done | |
| B6 Lookalike generator | done | offline only |
| B7 Risk engine | done | **MVP-0: golden test green**, boundary tests incl. 24h/7d/30d, .5 rounding |
| B8 Persistence + jobs | done | SQLAlchemy models, orchestrator, background task, default `DATA_SOURCE=synthetic` |
| B9 Authorization + evidence | done | ownership 404, pip-audit clean, `security-evidence.md` |
| B10 Demo readiness | done | README one-command start, live uvicorn smoke test passed |
| B11 MVP-2 | waiting | needs Kənan's "go" |
| B12 Freeze | partly | README backend section written; final pass after B11 decision |

## Decisions taken (defaults; confirm or change)
1. **No existing repo** — layout built from section 5 from scratch (Kənan's answer).
2. **Synthetic `as_of`** — in synthetic mode `as_of` is the dataset's `as_of` (`2026-12-05T08:00:00Z`), not request time, so the demo always shows 77/high and 35/low. Live collectors (later) will use request time.
3. **"Excluded" in golden check 2** — `other.test` is in `excluded_hosts` (`out_of_scope`); `omircon.test` is excluded by being a lookalike candidate (never an asset). Lookalikes are not copied into `excluded_hosts` (would add 30–200 noise rows).
4. **Foreign scan → 404** (not 403), so scan ids cannot be probed.
5. **Unscored findings** get category `unclassified_service_observation`, title `Təsnif olunmamış xidmət müşahidəsi`, action `Analitik xidmətin kontekstini və sahibini əl ilə yoxlasın.` — PROPOSED, needs Simral.
6. **Scan target** may be the approved root or a subdomain of it; lookalikes are always generated for the approved root.
7. **`mode`** accepts only `passive`; `active` → 422.
8. **`PARTIAL`** = at least one source `failed`. `not_configured`/`disabled_by_policy` do not make a scan partial.
9. **Vercel demo**: when `VERCEL` is set, DB defaults to `/tmp/omicron.db` and scans run inline (no work after the
   response on serverless). Optional `DATABASE_URL` for Postgres. Background mode stays the default elsewhere.
10. **Live passive mode** (requested by the team, beyond v0.1 scope): crt.sh + DNS-over-HTTPS + Shodan InternetDB,
    gated by `OUTBOUND_REQUESTS_ALLOWED`. PROPOSED rules for Simral: (a) ports 80/443 → `public_web` with
    `context_basis=standard_port`; (b) undated InternetDB data → recency 60 via `freshness_basis=source_refresh_cycle`;
    (c) InternetDB `cdn` tag → dropped as `shared_infrastructure`. Open item 3 (organizers allow external sources?) still needs an answer.
11. **Demo datasets** (teacher's advice: do not scan a real company in front of the jury): bundled fictional `.test`
    datasets are always in scope; team run-based format supported (latest run only — earlier runs, HTTPS headers and
    `expected_for_review_only` belong to B11 change detection).
12. Dependencies: latest releases at build time (FastAPI 0.165.1, SQLAlchemy 2.1.10, Pydantic 2.14.4), pip-audit clean.

## Open questions (section 12)
1. Repo stack: none existed; confirm this layout becomes the team repo.
2. Job status uppercase and lookalike field names: confirm with Rufat/Simral.
3. Any external source allowed by the organizers? Default: none.
4. Demo user for the hosted demo: who owns the credentials, set via env on the server?
5. Official snapshot/submission times.
6. Decisions 2, 3, 5 above.
