# Omicron EASM — External Attack Surface Management + brand protection

FireWall 26 / A2, team Omicron. Given an approved root domain, the backend finds subdomain assets with proof of
ownership, exposed service observations, offline lookalike (typosquatting) candidates and findings ranked by an
explainable risk score.

> **v0.1 runs fully offline on a synthetic dataset.** No DNS, HTTP, port scans or third-party APIs are called.

## Backend

### Setup (one command after the first install)

```bash
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
cp .env.example .env                                   # Windows: copy; then set JWT_SECRET and DEMO_PASSWORD
uvicorn app.main:create_app --factory --port 8000
```

Demo panel: `http://localhost:8000/` (redirects to `/ui/`) — login, start a scan, browse findings/assets/services/
lookalikes/exclusions. It is a plain HTML/JS viewer served by the backend under a strict CSP; Rufat's dashboard is the
real UI. API docs: `http://localhost:8000/docs`. Demo flow: login → `POST /api/v1/scans {"domain":"omicron.test"}` → read
`/scans/{id}`, `/assets`, `/services`, `/lookalikes`, `/findings`. The demo user is created at startup from env.

### Deploy to Vercel (demo)

1. Vercel → **Add New → Project** → import this GitHub repo → **Root Directory: `backend`** (framework: Other).
2. Environment variables: `JWT_SECRET` (≥32 random chars), `DEMO_USERNAME`, `DEMO_PASSWORD`.
3. Deploy, then open the deployment URL (it redirects to the demo panel). Vercel serves it over HTTPS.

On Vercel (`VERCEL` env is set automatically) the app stores data in `/tmp/omicron.db` and runs scans inline.
`/tmp` is per serverless instance and is wiped on cold start, so an old scan can disappear — just start a new one.
For persistent storage add a Postgres database (e.g. Neon from the Vercel Marketplace) and set `DATABASE_URL`;
`postgres://` URLs are converted to the psycopg driver automatically.

### Environment variables (names only — values live in `.env`, never in git)
`JWT_SECRET` (≥32 chars), `JWT_EXPIRE_MINUTES`, `DEMO_USERNAME`, `DEMO_PASSWORD`, `DATABASE_URL`, `DATA_SOURCE`
(`synthetic` | `mock`), `SYNTHETIC_DATASET_PATH`, `ALLOWED_ROOT_DOMAINS`, `OUTBOUND_REQUESTS_ALLOWED`,
`ACTIVE_SCAN_ENABLED`, `SCAN_EXECUTION` (`background` | `inline`), `CORS_ORIGINS`, `LOG_LEVEL`.

### Tests

```bash
cd backend && pytest -q            # 124 tests; every test runs with sockets blocked
ruff check . --exclude .venv       # lint
pip-audit -r requirements.txt -r requirements-dev.txt
```

The golden test (`tests/test_golden_scan.py`) runs the pure pipeline on `tests/fixtures/synthetic_scan_v0_1.json` and
checks assets, exclusions, lookalikes and the 77/high and 35/low findings, with zero network attempts and no clock reads.

### Tools and versions
Python 3.12+, FastAPI 0.165.1, Pydantic 2.14.4, pydantic-settings 2.16.4, SQLAlchemy 2.1.10 (SQLite), PyJWT 2.15.1,
argon2-cffi 25.1.0, Uvicorn 0.55.0, psycopg 3.3.9 (optional Postgres); dev: pytest 9.2.0, httpx 0.29.0, pip-audit 2.10.1, ruff.

### AI tools used
Claude (Anthropic) generated the initial backend code, tests and docs from the team's task specification; every module
was reviewed and is explained in `docs/FUNCTION_CATALOG.md`.

### Limitations
- Synthetic data only; real collectors (crt.sh, Subfinder, Shodan, Censys) are not implemented and stay disabled by policy.
- In synthetic mode `as_of` comes from the dataset so the demo is reproducible.
- No login rate limiting, no migrations, single demo user. See `docs/security-evidence.md`.

### Docs
`docs/API_CONTRACT.md` · `docs/FUNCTION_CATALOG.md` · `docs/PROGRESS.md` · `docs/HANDOFFS.md` · `docs/security-evidence.md`
