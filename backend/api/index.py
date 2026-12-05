"""Vercel entrypoint: every request is rewritten here (see vercel.json)."""

import sys
from pathlib import Path

# The function runs from api/; the `app` package lives one level up.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.main import create_app  # noqa: E402

app = create_app()
