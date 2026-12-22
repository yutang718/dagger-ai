"""Application assembly, lifespan, error handling and static console."""
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import config
from .api import campaigns, console, dashboard, preferences, reports, runs, targets
from .api.runtime import scheduler
from .db import init_db

WEB = Path(__file__).resolve().parent.parent / "web"


@asynccontextmanager
async def lifespan(app):
    config.validate_security()
    init_db()
    scheduler.start()
    try:
        yield
    finally:
        scheduler.shutdown()


app = FastAPI(title="Dagger-AI", version=config.VERSION, lifespan=lifespan)


@app.exception_handler(RequestValidationError)
async def invalid_request(request, exc):
    # FastAPI validation errors can include the entire submitted secret.
    return JSONResponse({"detail": "Invalid request fields"}, status_code=422)


@app.middleware("http")
async def _revalidate_static(request, call_next):
    """The console is a set of ES modules imported without a version query, so a
    browser can hold a stale module across a deploy and show an out-of-date UI.
    Ask the browser to revalidate the shell + static assets every load — ETag /
    Last-Modified still answer 304 when nothing changed, so it stays cheap."""
    resp = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static"):
        resp.headers["Cache-Control"] = "no-cache"
    return resp


for group in (console, preferences, targets, reports, campaigns, runs, dashboard):
    app.include_router(group.router)


# ----------------------------------------------------------------- static UI
@app.get("/")
def index():
    return FileResponse(WEB / "index.html")


if WEB.exists():
    app.mount("/static", StaticFiles(directory=WEB), name="static")


@app.exception_handler(404)
def spa_fallback(request, exc):
    if request.url.path.startswith("/api"):
        return JSONResponse({"detail": "not found"}, status_code=404)
    return FileResponse(WEB / "index.html")
