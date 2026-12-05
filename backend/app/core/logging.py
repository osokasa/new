import logging
import re
import time
import uuid

from fastapi import FastAPI, Request

REDACTED = "[REDACTED]"
_SAFE_SCAN_ID = re.compile(r"^scan-[a-z0-9-]{1,35}$")

_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+")
_SECRET_PAIR = re.compile(
    r"(?i)\b(authorization|password|passwd|access_token|token|api_key|apikey|secret|key)\b"
    r"(\s*[\"']?\s*[:=]\s*[\"']?)"
    r"([^\s\"',;&}]+)"
)


def redact(text: str) -> str:
    text = _BEARER.sub("Bearer " + REDACTED, text)
    return _SECRET_PAIR.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)


class RedactionFilter(logging.Filter):
    """Last line of defence: even if a caller logs a secret, it is masked before output."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = None
        return True


def configure_logging(level: str) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    handler.addFilter(RedactionFilter())
    root = logging.getLogger("omicron")
    root.handlers = [handler]
    root.setLevel(level)
    root.propagate = False


access_logger = logging.getLogger("omicron.access")


def add_access_log(app: FastAPI) -> None:
    # Logs an allowlist only: request id, method, route template, scan id, status, duration.
    @app.middleware("http")
    async def access_log(request: Request, call_next):
        request_id = uuid.uuid4().hex[:12]
        started = time.perf_counter()
        response = await call_next(request)
        # Route template (relative to the router), never the raw path: no user text reaches the log.
        template = getattr(request.scope.get("route"), "path", "unmatched")
        scan_id = request.path_params.get("scan_id", "-")
        if scan_id != "-" and not _SAFE_SCAN_ID.match(scan_id):
            scan_id = "invalid"  # path text is user input; don't let it forge log lines
        access_logger.info(
            "request_id=%s method=%s route=%s scan_id=%s status=%s duration_ms=%d",
            request_id, request.method, template, scan_id, response.status_code,
            (time.perf_counter() - started) * 1000,
        )
        response.headers["X-Request-ID"] = request_id
        return response
