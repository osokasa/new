# Handoffs

## 2026-12-05 — Backend API v0.1 ready for UI

```text
FROM: Kənan (backend)
TO: Rufat (dashboard)
TASK ID: B2/B8 — API contract v0.1
WHAT I DID: All v0.1 endpoints work with stored synthetic scans; mock mode serves the same shapes.
FILES CHANGED: backend/app/**, docs/API_CONTRACT.md
INPUT-OUTPUT CONTRACT: docs/API_CONTRACT.md (base /api/v1, bearer JWT, {"items","count","data_mode"} lists,
  {"error":{"code","message"}} errors). Findings come pre-sorted by risk; severity filter ?severity=high.
HOW TO RUN OR TEST:
  cd backend && cp .env.example .env   (set JWT_SECRET, DEMO_PASSWORD, CORS_ORIGINS=["http://localhost:5173"])
  uvicorn app.main:create_app --factory --reload --port 8000
  POST /api/v1/auth/login -> token; POST /api/v1/scans {"domain":"omicron.test"} -> scan_id; poll GET /api/v1/scans/{id}
  UI-only work without DB results: DATA_SOURCE=mock (scan id is always scan-mock-0001)
TEST RESULT: 124 passed; live smoke test passed (77/high, 35/low)
KNOWN LIMITATIONS: synthetic data only; no pagination (lookalikes max 200); no change history yet (B11).
WHAT I NEED FROM YOU: confirm uppercase job statuses and PROPOSED fields; render hostnames/titles as text
  (escape, never innerHTML); show null risk_score as "needs review"; show "synthetic data" badge from data_mode.
```

```text
FROM: Kənan (backend)
TO: Simral (rules)
TASK ID: B7 — risk engine
WHAT I DID: Your v0.1 rule exactly; all tables in backend/app/services/risk_engine.py.
INPUT-OUTPUT CONTRACT: management_interface 77/high, public_web 35/low on the golden fixture.
HOW TO RUN OR TEST: cd backend && pytest tests/test_risk_engine.py tests/test_golden_scan.py -q
TEST RESULT: green
KNOWN LIMITATIONS: v0.2 hooks are design only.
WHAT I NEED FROM YOU: approve the "unclassified_service_observation" title/action text (PROGRESS.md decision 5)
  and the synthetic as_of decision (decision 2).
```
