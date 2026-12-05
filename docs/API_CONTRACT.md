# Omicron EASM API Contract — version 0.1

Base URL: `/api/v1`. Every scan/list response carries `"data_mode"`: `"synthetic"` (golden dataset) or `"live"`
(passive public sources; `.test` domains are always synthetic).
Timestamps are UTC ISO-8601 with `Z`. Enum values are English; finding titles and actions are Azerbaijani.
Fields marked **PROPOSED** are additions beyond the fixture; Rufat/Simral should confirm them.

## Authentication

All endpoints except `/health` and `/auth/login` need `Authorization: Bearer <access_token>`.
Missing, malformed, expired, wrongly signed or `alg=none` tokens → `401 unauthorized`.

## Error shape (every error)

```json
{"error": {"code": "invalid_domain", "message": "Domain must be a bare, valid hostname"}}
```

| HTTP | code | When |
|---|---|---|
| 400 | `invalid_domain` | domain is a URL, IP, `localhost`, single label, has spaces/port/path/flags, bad punycode |
| 401 | `unauthorized` | no/invalid token; wrong username or password (same message for both) |
| 403 | `out_of_scope` | domain not under an approved root (dot boundary: `evilomicron.test` is out) |
| 404 | `not_found` | unknown scan **or a scan owned by another user** (identical response, no existence leak) |
| 405 | `method_not_allowed` | wrong HTTP method |
| 422 | `validation_error` | body/path/query fails validation; message lists field names only, never the values |
| 500 | `internal_error` | unexpected; no stack trace, SQL, path or secret is returned |

---

## GET /health — public
`200 {"status": "ok"}`

## POST /auth/login — public
Request `{"username": "analyst", "password": "<from env>"}` (username 1–64, password 1–256 chars).
Response `200 {"access_token": "eyJ...", "token_type": "bearer", "expires_in": 1800}`. Errors: 401, 422.

## POST /scans
Request:
```json
{"domain": "omicron.test", "brand_label": "omicron", "mode": "passive"}
```
`brand_label` optional (defaults to the root's first label), lowercase `[a-z0-9-]`. `mode` only `"passive"`.
Unknown fields (e.g. `owner_user_id`, `risk_score`) → 422: the client never supplies ids, owners or scores.

Response `202`:
```json
{"scan_id": "scan-9c36ede5810142b6", "status": "QUEUED", "data_mode": "synthetic"}
```
The scan runs in the background; poll `GET /scans/{scan_id}`. Errors: 400, 401, 403, 422.

## GET /scans/{scan_id}
`scan_id` must match `^scan-[a-z0-9-]+$` (else 422).
```json
{
  "scan_id": "scan-9c36ede5810142b6", "target": "omicron.test", "status": "COMPLETED",
  "data_mode": "synthetic", "as_of": "2026-12-05T08:00:00Z",
  "created_at": "2026-12-05T10:56:47Z", "started_at": "2026-12-05T10:56:47Z", "finished_at": "2026-12-05T10:56:47Z",
  "error": null,
  "sources": [
    {"source": "synthetic_inventory", "status": "success", "message": null},
    {"source": "synthetic_ct", "status": "success", "message": null},
    {"source": "synthetic_service_export", "status": "success", "message": null},
    {"source": "offline_generator", "status": "success", "message": null}
  ],
  "summary": {"assets": 2, "services": 2, "lookalikes": 30, "findings": 2, "high": 1, "medium": 0, "low": 1, "needs_review": 0},
  "excluded_hosts": [{"hostname": "other.test", "reason": "out_of_scope", "evidence": ["ct-1"]}],
  "dropped_services": []
}
```
- `status`: `QUEUED | RUNNING | COMPLETED | PARTIAL | FAILED`. `PARTIAL` = at least one source `failed`, the rest processed.
- source `status`: `success | failed | not_configured | disabled_by_policy`.
- `error`: safe text only, e.g. `"Synthetic dataset is unavailable"`.
- PROPOSED: `created_at`, `started_at`, `finished_at`, `error`, `message`, `excluded_hosts`, `dropped_services`.
- `excluded_hosts.reason`: `out_of_scope | invalid_hostname`. `dropped_services.reason`: `invalid_hostname | host_not_an_in_scope_asset | duplicate_superseded | shared_infrastructure`.
- Live source names: `crtsh`, `shodan_internetdb` (+ `offline_generator`); `message` explains counts or why a source failed.

## List envelope (assets, services, lookalikes, findings)
`{"items": [...], "count": n, "data_mode": "synthetic"}`. Errors for all: 401, 404, 422.

### GET /scans/{scan_id}/assets
```json
{"hostname": "portal.omicron.test", "asset_type": "subdomain", "ownership_status": "confirmed",
 "ownership_evidence": ["inv-1"], "sources": ["synthetic_inventory", "synthetic_ct"],
 "evidence": ["inv-1", "ct-1"], "first_seen": "2026-12-05T07:00:00Z", "last_seen": "2026-12-05T07:15:00Z"}
```
`ownership_status`: `confirmed` (in inventory) | `likely` (only CT, under the root) | `unverified`.
`asset_type`: `subdomain`, or `root_domain` when the host is the root itself (PROPOSED). Sorted by hostname.

### GET /scans/{scan_id}/services
```json
{"evidence_id": "svc-1", "hostname": "ops.omicron.test", "port": 8443, "protocol": "tcp", "service_name": "https",
 "service_context": "management_interface", "exposure_context": "external_observation",
 "source": "synthetic_service_export", "observed_at": "2026-12-05T07:30:00Z", "confidence": "medium"}
```

Live mode adds (PROPOSED, nullable): `ip`, `known_vulns` (CVE ids reported by InternetDB for that IP, display only —
not scored), `context_basis` (`standard_port | unknown | evidence | port_signal`), `freshness_basis` (`source_refresh_cycle`).

### GET /scans/{scan_id}/lookalikes
```json
{"candidate_domain": "omircon.test", "matched_domain": "omicron.test", "method": "adjacent_transposition",
 "similarity_score": null, "dns_status": "unknown", "mx_present": null, "certificate_evidence": null,
 "status": "candidate", "source": "offline_generator", "observed_at": "2026-12-05T08:00:00Z"}
```
`method`: `adjacent_transposition | omission | insertion | substitution | hyphenation | homoglyph`. Max 200. Never resolved.

### GET /scans/{scan_id}/findings?severity=high
`severity` optional: `low | medium | high` (else 422). Sorted by `risk_score` desc, unscored last.
```json
{"finding_id": "fnd-svc-1", "hostname": "ops.omicron.test", "port": 8443,
 "title": "İdarəetmə interfeysi müşahidəsi", "category": "management_exposure", "severity": "high",
 "risk_score": 77, "risk_factors": {"impact": 80, "exposure": 70, "recency": 80}, "confidence_score": 60,
 "evidence": ["inv-2", "svc-1"], "observed_at": "2026-12-05T07:30:00Z",
 "recommended_action": "Şəbəkə sahibi xarici girişin biznes ehtiyacını və giriş siyasətini yoxlasın.",
 "needs_review": false, "needs_review_reason": null}
```
Unscored finding (unknown context, missing/future date, non-external exposure): `severity`, `risk_score`,
`risk_factors` are `null`, `needs_review: true`, `needs_review_reason` ∈ `unknown_service_context | missing_observed_at |
future_observed_at | unsupported_exposure_context`. PROPOSED: `finding_id`, `hostname`, `port`, `needs_review`,
`needs_review_reason`, and category `unclassified_service_observation` with title `Təsnif olunmamış xidmət müşahidəsi`.

## GET /demo-targets
`200 {"items": ["omicron.test", "lumorabank.test", "selviaclinic.test", "xezerpay.test", "zirvon.test"]}` — fictional domains with bundled datasets. Auth required.

Lookalike items may also come from a data source: `method: "observed"`, `dns_status` ∈ `unknown | resolves | no_record`,
`certificate_evidence` (CT ids), `source` (e.g. `synthetic_brand_monitor`). We never resolve or visit them ourselves.
Assets may be `unverified` (seen only in DNS) and include hosts under approved aliases.

## Mock mode
`DATA_SOURCE=mock`: same auth, same validation (400/403), `POST /scans` always returns `scan-mock-0001`, and GETs serve
`backend/app/mock/mock_scan.json`, generated from the golden fixture (a test fails if it drifts).
