"""Dagger-AI tool-runner — an isolated sidecar that executes pentest tools.

The main app never runs offensive binaries itself; it calls this service over
the internal Docker network. Keeping the toolchain in one container (a) isolates
it, (b) lets us enforce a safety gate on every invocation, and (c) mirrors the
sandbox model used by Strix/PentAGI.

Safety gate:
  * A shared token (TOOL_RUNNER_TOKEN) must match — only the app may drive it.
  * Link-local and loopback are always blocked. Only the authorized bundled
    demo hostname may use private addresses.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from urllib.parse import urlparse

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

import oast
import tools

app = FastAPI(title="Dagger-AI tool-runner")
TOKEN = os.getenv("TOOL_RUNNER_TOKEN", "")

# Built-in OAST catcher (see oast.py + core/oast.py). OAST_HOST is the
# target-reachable address of THIS runner that gets planted in callback URLs;
# the default is the runner's service name on the bundled lab network, which the
# demo targets can reach. Point it at a routable host for external engagements.
OAST = oast.OastStore()
OAST_HOST = os.getenv("DAGGER_OAST_HOST", "tool-runner:9020")
# Callback scheme. Default cleartext: an OAST catcher receives blind out-of-band
# callbacks (SSRF/RCE payloads that can only speak http) from the target to this
# internal host — TLS is not available there. Set DAGGER_OAST_SCHEME=https when
# the catcher is fronted by a TLS terminator for external engagements.
OAST_SCHEME = os.getenv("DAGGER_OAST_SCHEME", "http")


NUCLEI_TEMPLATES_DIR = os.path.expanduser("~/nuclei-templates")


@app.on_event("startup")
def _refresh_nuclei_templates():
    """Refresh the nuclei templates in the background on every start, so recent
    CVEs (e.g. new PHP CVEs) are detectable without rebuilding the image.
    Non-blocking: the API is available immediately while templates update.

    Templates are baked in as a shallow git clone (see Dockerfile), so refresh
    with `git pull`, which is reliable. `nuclei -update-templates` is avoided: its
    HTTP client times out reading the large release-zip body on slow networks and
    silently leaves an empty dir. Fall back to the nuclei updater only if the
    baked clone is somehow missing its .git."""
    def _run():
        try:
            if os.path.isdir(os.path.join(NUCLEI_TEMPLATES_DIR, ".git")):
                subprocess.run(
                    ["git", "-C", NUCLEI_TEMPLATES_DIR, "pull", "--ff-only", "--depth", "1"],
                    timeout=600, capture_output=True)
            elif shutil.which("nuclei"):
                subprocess.run(["nuclei", "-update-templates", "-silent"],
                               timeout=600, capture_output=True)
        except Exception:
            pass

    threading.Thread(target=_run, daemon=True).start()


class RunIn(BaseModel):
    tool: str
    target: str
    options: dict = {}
    allow_internal: bool = False
    cookies: str = ""        # authenticated testing: Cookie header value
    auth_header: str = ""    # authenticated testing: Authorization header value


def _host(target: str) -> str:
    if "://" in target:
        return urlparse(target).hostname or target
    return target.split("/")[0].split(":")[0]


def _is_internal(host: str, allow_private: bool) -> bool:
    # Shared implementation (tools.is_internal_host): checks every resolved
    # address across IPv4 and IPv6 and fails closed on resolution failure, so an
    # IPv6-only or unresolvable name can't slip past this gate.
    return tools.is_internal_host(host, allow_private)


@app.get("/health")
def health():
    return {"status": "ok", "role": "tool-runner"}


@app.get("/tools")
def list_tools(x_runner_token: str = Header(default="")):
    _auth(x_runner_token)
    return {"tools": tools.available_tools()}


@app.post("/run")
def run(body: RunIn, x_runner_token: str = Header(default="")):
    _auth(x_runner_token)
    fn = tools.REGISTRY.get(body.tool)
    if not fn:
        raise HTTPException(400, f"unknown tool: {body.tool}")
    host = _host(body.target)
    if _is_internal(host, body.allow_internal and host == "vulnerable-webapp"):
        raise HTTPException(403, "refusing out-of-scope target (safety gate)")
    opts = dict(body.options or {})
    if body.cookies:
        opts["cookies"] = body.cookies
    if body.auth_header:
        opts["auth_header"] = body.auth_header
    return fn(body.target, opts)


class OastPollIn(BaseModel):
    correlation_id: str


@app.post("/oast/register")
def oast_register(x_runner_token: str = Header(default="")):
    """Mint a correlation token + the callback URL to plant in a blind payload."""
    _auth(x_runner_token)
    token = OAST.register()
    return {"correlation_id": token, "url": f"{OAST_SCHEME}://{OAST_HOST}/oast/c/{token}",
            "host": OAST_HOST}


@app.api_route("/oast/c/{token}",
               methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
def oast_catch(token: str, request: Request):
    """The callback endpoint a target hits out-of-band. UNAUTHENTICATED by design
    (the target can't send the runner token), but it only records for a token the
    app registered, and returns a benign 200 so the target's fetch 'succeeds'."""
    OAST.record(token, {
        "ts": time.time(),
        "remote": request.client.host if request.client else "",
        "method": request.method,
        "path": str(request.url.path),
        "ua": request.headers.get("user-agent", "")[:200],
    })
    return PlainTextResponse("ok")


@app.post("/oast/poll")
def oast_poll(body: OastPollIn, x_runner_token: str = Header(default="")):
    """Report the interactions a correlation token has seen so far."""
    _auth(x_runner_token)
    hits = OAST.poll(body.correlation_id)
    return {"correlation_id": body.correlation_id, "hits": hits or [],
            "known": hits is not None}


def _auth(token: str):
    # Fail closed: an unset/empty TOOL_RUNNER_TOKEN means the offensive runner is
    # misconfigured, so refuse every request rather than accepting all of them.
    if not TOKEN:
        raise HTTPException(503, "runner token not configured (set TOOL_RUNNER_TOKEN)")
    if token != TOKEN:
        raise HTTPException(401, "bad runner token")
