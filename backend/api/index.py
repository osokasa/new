"""Vercel entrypoint: every request is rewritten here (see vercel.json)."""

from app.main import create_app

app = create_app()
