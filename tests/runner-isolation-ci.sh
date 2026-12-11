#!/bin/sh
# Verify the exact Runner entrypoint and policy in a container with only its API dependencies.
set -eu

image=dagger-runner-isolation-test
docker build -t "$image" -f - tool_runner <<'DOCKERFILE'
FROM docker.io/library/python:3.14-slim-trixie@sha256:38252129834048ebaf378a26f982717f92dc6328708291e8638eb3d9c5940e58
ENV PYTHONDONTWRITEBYTECODE=1
RUN python3 -c 'import ctypes; ctypes.CDLL("libseccomp.so.2")'
RUN python3 -m pip --isolated install --disable-pip-version-check --no-cache-dir --only-binary=:all: \
    fastapi==0.135.3 pydantic==2.13.4 uvicorn==0.38.0
WORKDIR /srv
COPY tools.py runner.py isolation.py entrypoint.py egress_audit.py ./
RUN useradd -M -u 10001 runner && install -d -m 0700 -o runner /run/dagger-runner
USER runner
CMD ["python3", "entrypoint.py"]
DOCKERFILE

docker run -i --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --entrypoint python3 "$image" - < tests/test_runner_isolation.py

docker run -i --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --entrypoint python3 "$image" - < tests/test_runner_connect_trace.py

run_id="dagger-isolation-ci-$$"
docker volume create "$run_id" >/dev/null
cleanup() {
    docker rm -f "$run_id" >/dev/null 2>&1 || :
    docker volume rm "$run_id" >/dev/null 2>&1 || :
}
trap cleanup 0

token=$(python3 -c 'from secrets import token_urlsafe; print(token_urlsafe(32))')
socket_mount="type=volume,source=$run_id,target=/run/dagger-runner"
docker run -d --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --name "$run_id" --mount "$socket_mount" \
    -e "TOOL_RUNNER_TOKEN=$token" "$image" >/dev/null

if ! docker run -i --rm --network none --read-only --cap-drop ALL \
    --mount "$socket_mount,readonly" -e "TOOL_RUNNER_TOKEN=$token" \
    --entrypoint python3 "$image" - <<'PYTHON'
import http.client
import json
import os
import socket
import time


class Control(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/run/dagger-runner/runner.sock")


def request(method, path, body=None, token=None):
    connection = Control("runner", timeout=2)
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["X-Runner-Token"] = token
    try:
        connection.request(method, path, None if body is None else json.dumps(body), headers)
        response = connection.getresponse()
        return response.status, json.load(response)
    finally:
        connection.close()


deadline = time.monotonic() + 15
while True:
    try:
        assert request("GET", "/health")[0] == 200
        break
    except (FileNotFoundError, ConnectionRefusedError):
        if time.monotonic() >= deadline:
            raise
        time.sleep(0.2)

# Authenticated control-plane traffic must work without a network interface.
assert request("GET", "/tools")[0] == 401
assert request("GET", "/tools", token="wrong")[0] == 401
token = os.environ["TOOL_RUNNER_TOKEN"]
code, inventory = request("GET", "/tools", token=token)
assert code == 200
assert "testssl" in inventory["tools"]
assert inventory["execution_blocked"] and not any(inventory["tools"].values())
print("Unix socket authentication and inventory passed")

job = {"tool": "testssl", "target": "https://fixture.invalid"}
assert request("POST", "/run", job)[0] == 401
code, body = request("POST", "/run", job, token=token)
assert code == 403 and body["detail"]["status"] == "policy_denied"
print("Authenticated /run returned 403 policy_denied")
PYTHON
then
    docker logs "$run_id"
    exit 1
fi

docker logs "$run_id" 2>&1 | grep '"event": "run_denied"' | grep -q '"outbound": "blocked"'
echo "Runner emitted a structured denial audit"

docker exec "$run_id" python3 -c '
from pathlib import Path
status = dict(line.split(":", 1) for line in Path("/proc/1/status").read_text().splitlines() if ":" in line)
assert int(status["Seccomp"]) == 2 and int(status["Seccomp_filters"]) >= 2
print("Runner PID 1 has the added seccomp filter")
'

if output=$(docker run --rm --network bridge --read-only --cap-drop ALL \
    --security-opt no-new-privileges "$image" 2>&1); then
    echo "Runner unexpectedly started with bridge networking" >&2
    exit 1
fi
printf '%s\n' "$output" | grep -q 'without active non-loopback interfaces'
echo "Runner rejected a network-enabled container"
