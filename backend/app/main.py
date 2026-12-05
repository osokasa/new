from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes import assets, auth, demo, findings, health, lookalikes, scans, services
from app.core.auth import ensure_demo_user
from app.core.config import Settings, get_settings
from app.core.errors import register_error_handlers
from app.core.logging import add_access_log, configure_logging
from app.db.session import build_engine, init_db

API_PREFIX = "/api/v1"
STATIC_DIR = Path(__file__).parent / "static"
# The demo UI loads only its own files and talks only to this API.
UI_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
          "img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        engine = build_engine(settings.database_url)
        app.state.session_factory = init_db(engine)
        with app.state.session_factory() as session:
            ensure_demo_user(session, settings)
        yield
        engine.dispose()

    app = FastAPI(title="Omicron EASM API", version="0.1", lifespan=lifespan)
    app.state.settings = settings
    register_error_handlers(app)
    add_access_log(app)
    if settings.cors_origins:
        app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins,
                           allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"])
    for module in (health, auth, demo, scans, assets, services, lookalikes, findings):
        app.include_router(module.router, prefix=API_PREFIX)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/ui"):
            response.headers["Content-Security-Policy"] = UI_CSP
        return response

    app.mount("/ui", StaticFiles(directory=STATIC_DIR, html=True), name="ui")
    app.add_api_route("/", lambda: RedirectResponse("/ui/"), include_in_schema=False)
    return app
