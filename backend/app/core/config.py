import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]
DEFAULT_DATASET = BACKEND_DIR / "tests" / "fixtures" / "synthetic_scan_v0_1.json"

# Vercel runs serverless functions: only /tmp is writable and work after the response may be frozen.
ON_VERCEL = bool(os.environ.get("VERCEL"))

# Pinned on purpose: the algorithm is never read from env or from the token header.
JWT_ALGORITHM = "HS256"


class Settings(BaseSettings):
    # hide_input_in_errors: a misconfigured secret must not be echoed in the startup error.
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", hide_input_in_errors=True)

    database_url: str = "sqlite:////tmp/omicron.db" if ON_VERCEL else "sqlite:///./omicron.db"
    # live: passive real sources (needs OUTBOUND_REQUESTS_ALLOWED=true); reserved .test domains stay synthetic.
    data_source: Literal["synthetic", "live", "mock"] = "synthetic"
    scan_execution: Literal["background", "inline"] = "inline" if ON_VERCEL else "background"
    synthetic_dataset_path: Path = DEFAULT_DATASET

    jwt_secret: SecretStr = Field(min_length=32)
    jwt_expire_minutes: int = Field(default=30, ge=1, le=240)

    demo_username: str | None = None
    demo_password: SecretStr | None = None

    allowed_root_domains: list[str] = ["omicron.test"]
    outbound_requests_allowed: bool = False
    active_scan_enabled: bool = False

    cors_origins: list[str] = []
    log_level: str = "INFO"


@lru_cache
def get_settings() -> Settings:
    return Settings()
