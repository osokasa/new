# Function Catalog — backend v0.1

Request flow: **route** (`app/api/routes`) → **auth dependency** (`core/auth.current_user`) → **service**
(`services/scan_orchestrator` for writes, `services/scan_reader` for reads) → **pure pipeline** (`services/pipeline`) /
**repository** (`db/repository`, ORM only).

## core
| Function | Signature | What it does | Security / tests |
|---|---|---|---|
| `validate_domain` | `(raw: str) -> str` | Strict user-input check; returns lowercase ASCII FQDN, IDN→punycode, trailing dot removed. Raises `InvalidDomain`. | rejects URL, IP, port, creds, spaces, flags, localhost, single label, bad punycode — `test_domain_validation` |
| `normalize_hostname` | `(raw: str) -> str \| None` | Same rules for collected data, additionally strips leading `*.`; `None` if unusable. | `test_normalization` |
| `is_in_scope` | `(host, root) -> bool` | `host == root or host.endswith("." + root)`. | dot boundary test |
| `matching_root` | `(host, allowed_roots) -> str \| None` | The approved root covering a host. | |
| `authenticate` | `(session, username, password) -> User` | argon2 verify; unknown user still verifies a dummy hash (equal timing). 401 on failure. | `test_api_auth` |
| `create_access_token` | `(user, settings) -> (token, expires_in)` | JWT HS256 (pinned), claims `sub`, `iat`, `exp`. | |
| `current_user` | FastAPI dependency | Decodes bearer token with pinned algorithm, requires `exp/sub/iat`, loads user. 401 otherwise. | forged/expired/`none` tests |
| `ensure_demo_user` | `(session, settings) -> None` | Creates/re-hashes demo user from env at startup. | never logs password |
| `redact` / `RedactionFilter` | `(text) -> str` | Masks bearer tokens and `password/token/api_key/key/secret/authorization` values in every log record. | `test_logging_redaction` |
| `add_access_log` | middleware | Logs only request id, method, route template, safe scan id, status, duration. | log-injection test |
| `register_error_handlers` | `(app)` | All errors → `{"error":{code,message}}`; 422 lists fields, not values; 500 hides details. | `test_scan_errors` |

## pipeline (pure: no DB, no clock, no network)
| Function | Signature | What it does |
|---|---|---|
| `run_pipeline` | `(payload: ScanInput, *, as_of, policy) -> ScanResult` | validate+scope target → discovery → attribution → service normalization → findings → lookalikes → source statuses → `COMPLETED`/`PARTIAL`. |
| `resolve_target` | `(domain, policy) -> (target, root)` | 400 `invalid_domain` / 403 `out_of_scope`. Also used by `POST /scans` before anything is stored. |
| `collect_discovery` | `(payload) -> Discovery` | Inventory hosts + every CT SAN, normalized, evidence deduped per host, sorted chronologically (undated last). |
| `normalize_services` | `(observations, asset_hosts) -> (kept, dropped)` | Drops invalid/out-of-asset hosts; dedupes `(hostname, port, protocol)` keeping latest; records every drop. |
| `attribute` | `(discovery, root) -> (assets, excluded)` | In-scope → asset; foreign SANs → `out_of_scope`; bad names → `invalid_hostname`. |
| `build_asset` | `(hostname, root, records) -> Asset` | ownership from inventory/CT; first/last seen from discovery evidence only. |
| `generate_lookalikes` | `(brand_label, suffix, matched_domain, *, as_of, limit=200)` | Six offline permutation methods; valid labels only; original excluded; capped. |
| `risk_score` | `(impact, exposure, recency) -> int` | `(50i + 30e + 20r + 50) // 100` — .5 rounds up. |
| `severity` | `(score) -> str` | 0–39 low, 40–69 medium, 70–100 high. |
| `recency_value` | `(as_of, observed_at) -> int \| None` | ≤24h 80, ≤7d 60, ≤30d 40, else 20; missing/future → None. |
| `assess` | `(service, as_of) -> Assessment` | Scores only `external_observation` + known context; never uses the port. |
| `build_findings` | `(services, assets, as_of) -> list[Finding]` | One finding per kept service; evidence = asset ownership evidence + service id; sorted by score, unscored last. |

## collectors / orchestration / persistence
| Function | Signature | What it does | DB side effects |
|---|---|---|---|
| `load_synthetic` | `(path, domain, brand_label) -> CollectedInput` | Reads local dataset; broken section → that source `failed`; unreadable file → `CollectorUnavailable`. | none |
| `create_scan` | `(session, owner, request, settings) -> Scan` | Validates scope first, then stores target + scan `QUEUED`. | `targets`, `scans` |
| `run_scan` | `(session_factory, scan_id, settings)` | Background task (or inline when `SCAN_EXECUTION=inline`, the Vercel default): RUNNING → pipeline → save → COMPLETED/PARTIAL; any error → FAILED with safe message. | all result tables |
| `get_owned_scan` | `(session, owner, scan_id) -> Scan` | 404 when missing **or** not owned. | none |
| `save_result` | `(session, scan_id, payload, result)` | Persists evidence, sources, assets, services, lookalikes, exclusions, findings + ordered `finding_evidence`. | inserts |
| `list_*` / `scan_status` | `(session, scan_id, …)` | Rows → API schemas. | reads |
| `StoredScanReader` / `MockScanReader` | read interface | Same schemas from DB or from `mock_scan.json`. | |

## Endpoints → tests
| Endpoint | Tests |
|---|---|
| `GET /health` | `test_health_is_public` |
| `POST /auth/login` | `test_login_returns_bearer_token`, `test_bad_credentials_get_the_same_401` |
| `POST /scans` | `test_invalid_domain_is_400`, `test_out_of_scope_is_403`, `test_body_validation_is_422_without_echo` |
| `GET /scans/{id}` and lists | `test_end_to_end_real_mode_matches_golden`, `test_other_users_scan_is_indistinguishable_from_missing`, `test_mock_mode_has_same_shapes_and_still_needs_auth`, `test_broken_section_gives_partial`, `test_missing_dataset_ends_failed_with_safe_message` |
