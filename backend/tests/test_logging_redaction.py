import logging

from app.core.logging import REDACTED, RedactionFilter, redact
from tests.conftest import DEMO_PASS, DEMO_USER, TEST_SECRET


def test_redact_masks_secret_values():
    text = redact('Authorization: Bearer eyJhbGciOi.abc.def password=hunter2 {"token": "t0k"} api_key=AKIA123 key: k1')
    for secret in ("eyJhbGciOi", "hunter2", "t0k", "AKIA123", "k1"):
        assert secret not in text
    assert REDACTED in text


def test_filter_redacts_format_args():
    record = logging.LogRecord("omicron", logging.INFO, __file__, 1, "login password=%s", ("s3cret",), None)
    RedactionFilter().filter(record)
    assert record.getMessage() == f"login password={REDACTED}"


def test_request_cycle_never_logs_credentials_or_token(client, caplog):
    caplog.set_level(logging.DEBUG)
    logging.getLogger("omicron").propagate = True
    try:
        body = {"username": DEMO_USER, "password": DEMO_PASS}
        token = client.post("/api/v1/auth/login", json=body).json()["access_token"]
        client.get("/api/v1/scans/scan-x", headers={"Authorization": f"Bearer {token}"})
        client.post("/api/v1/auth/login", json={"username": DEMO_USER, "password": "wrong-guess"})
    finally:
        logging.getLogger("omicron").propagate = False
    logged = caplog.text
    assert "route=/auth/login" in logged and "route=/scans/{scan_id} scan_id=scan-x" in logged
    for secret in (DEMO_PASS, "wrong-guess", token, TEST_SECRET):
        assert secret not in logged


def test_settings_repr_hides_secrets():
    from tests.conftest import make_settings
    shown = repr(make_settings()) + str(make_settings().model_dump())
    assert TEST_SECRET not in shown and DEMO_PASS not in shown


def test_forged_log_line_in_path_is_not_logged(client, caplog):
    caplog.set_level(logging.INFO)
    logging.getLogger("omicron").propagate = True
    try:
        client.get("/api/v1/scans/x%0Astatus=200%20admin")
    finally:
        logging.getLogger("omicron").propagate = False
    ours = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("omicron"))
    assert "admin" not in ours and "scan_id=invalid" in ours


def test_misconfigured_secret_is_not_echoed():
    import pytest
    from pydantic import ValidationError

    from app.core.config import Settings
    with pytest.raises(ValidationError) as error:
        Settings(_env_file=None, jwt_secret="short-but-still-secret")
    assert "short-but-still-secret" not in str(error.value)
