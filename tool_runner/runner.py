"""Authenticated status API for the sidecar's registered tool inventory."""
from __future__ import annotations

import hmac
import os
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

if __package__:
    from . import tools
    from .egress_audit import audit_run_denial
else:
    import tools
    from egress_audit import audit_run_denial

app = FastAPI(title="Dagger-AI tool-runner")
TOKEN = os.getenv("TOOL_RUNNER_TOKEN", "")
BLOCKED = "Tool execution requires destination enforcement for the entire job."


@app.on_event("startup")
def validate_runner_token():
    if (len(TOKEN.strip()) < 32 or len(set(TOKEN)) < 12
            or TOKEN in {"dagger-local-runner", "paste-a-64-char-random-hex-string-here"}):
        raise RuntimeError("Set TOOL_RUNNER_TOKEN to an independent random secret.")


def _auth(x_runner_token: str = Header(default="")):
    if not TOKEN or not hmac.compare_digest(x_runner_token.encode(), TOKEN.encode()):
        raise HTTPException(401, "bad runner token")


class RunIn(BaseModel):
    tool: str
    job_id: str | None = Field(default=None, min_length=32, max_length=32, pattern=r"^[0-9a-f]{32}$")


@app.exception_handler(RequestValidationError)
async def invalid_request(_request, _exc):
    return JSONResponse({"detail": "Invalid runner request"}, status_code=422)


@app.get("/health")
def health():
    return {"status": "ok", "role": "tool-runner"}


@app.get("/tools", dependencies=[Depends(_auth)])
def list_tools():
    return {"tools": dict.fromkeys(tools.REGISTRY, False), "installed": tools.available_tools(),
            "execution_blocked": BLOCKED}


@app.post("/run", dependencies=[Depends(_auth)])
def run(body: RunIn):
    if body.tool not in tools.REGISTRY:
        raise HTTPException(400, "unknown tool")
    # A process may resolve, redirect, or open more destinations after launch.
    # Fail closed until the worker can enforce scope at connection time.
    job_id = body.job_id or uuid4().hex
    request_id = audit_run_denial(body.tool, job_id)
    raise HTTPException(403, {"status": "policy_denied", "message": BLOCKED,
                              "job_id": job_id, "request_id": request_id})
