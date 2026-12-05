# Omicron EASM — External Attack Surface Management + brand protection

FireWall 26 / A2, team Omicron. Given an approved root domain, the backend finds subdomain assets with proof of
ownership, exposed service observations, offline lookalike (typosquatting) candidates and findings ranked by an
explainable risk score.

> **Two data modes.** `synthetic` (default) runs fully offline on the golden dataset. `live` reads **passive public
> sources only** — crt.sh certificate logs, DNS-over-HTTPS and Shodan InternetDB — and is off unless
> `OUTBOUND_REQUESTS_ALLOWED=true`. The tool never connects to the target's hosts, never port-scans and never
> resolves lookalike domains. Reserved `.test` domains always use the synthetic dataset.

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
   For real data add `DATA_SOURCE=live`, `OUTBOUND_REQUESTS_ALLOWED=true` and the approved roots, e.g.
   `ALLOWED_ROOT_DOMAINS=["omicron.test","example.az"]` (only domains you are authorized to assess).
3. Deploy, then open the deployment URL (it redirects to the demo panel). Vercel serves it over HTTPS.

On Vercel (`VERCEL` env is set automatically) the app stores data in `/tmp/omicron.db` and runs scans inline.
`/tmp` is per serverless instance and is wiped on cold start, so an old scan can disappear — just start a new one.
For persistent storage add a Postgres database (e.g. Neon from the Vercel Marketplace) and set `DATABASE_URL`;
`postgres://` URLs are converted to the psycopg driver automatically.

### Environment variables (names only — values live in `.env`, never in git)
`JWT_SECRET` (≥32 chars), `JWT_EXPIRE_MINUTES`, `DEMO_USERNAME`, `DEMO_PASSWORD`, `DATABASE_URL`, `DATA_SOURCE`
(`synthetic` | `live` | `mock`), `SYNTHETIC_DATASET_PATH`, `ALLOWED_ROOT_DOMAINS`, `OUTBOUND_REQUESTS_ALLOWED`,
`ACTIVE_SCAN_ENABLED`, `SCAN_EXECUTION` (`background` | `inline`), `CORS_ORIGINS`, `LOG_LEVEL`.

### Demo datasets (fictional, safe to show a jury)

Scanning a real company in front of judges is not appropriate, so the demo uses fictional `.test` domains
(reserved by RFC 2606; they can never exist on the internet). They are always in scope, no env change needed:

| Domain | File | Shows |
|---|---|---|
| `omicron.test` | `tests/fixtures/synthetic_scan_v0_1.json` | golden test: 77/high, 35/low |
| `lumorabank.test` | `app/datasets/lumorabank.json` | every ownership level, high/medium/low, all 4 review reasons, excluded hosts, duplicate and foreign services, approved alias, phishing lookalike with its own certificate |
| `selviaclinic.test` | `app/datasets/selviaclinic.json` | healthcare: exposed admin (high), stale telemedicine admin (medium), imaging and mail servers for review, appointment-phishing lookalike with certificate |
| `xezerpay.test` | `app/datasets/xezerpay.json` | team run-based format (latest run), observed lookalike `xezerpay-destek.test` |
| `zirvon.test` | `app/datasets/zirvon.json` | team format with two runs (ready for B11): new host, new certificates, HSTS added, lookalike starts resolving |

Add a dataset by dropping a JSON file into `backend/app/datasets/` in either format (native `root_domain` + `input`,
or team `brand` + `runs`). Its root must end in `.test`.

### Tests

```bash
cd backend && pytest -q            # 138 tests; every test runs with sockets blocked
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
- Live mode: assets come from CT logs only, so ownership is `likely` (no inventory to confirm); up to 40 hosts per scan get
  DNS + InternetDB lookups; InternetDB has no per-port timestamps (refresh-cycle recency 60, PROPOSED); ports other than
  80/443 have unknown context and go to review; CDN addresses are dropped as shared infrastructure.
- In synthetic mode `as_of` comes from the dataset so the demo is reproducible.
- No login rate limiting, no migrations, single demo user. See `docs/security-evidence.md`.

### Docs
`docs/API_CONTRACT.md` · `docs/FUNCTION_CATALOG.md` · `docs/PROGRESS.md` · `docs/HANDOFFS.md` · `docs/security-evidence.md`
