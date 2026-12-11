"""Offline evaluation of outbound events. Decisions never authorize execution."""

from __future__ import annotations

from dataclasses import dataclass
import errno
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
import json
import logging
import re
from urllib.parse import urljoin, urlsplit
from uuid import uuid4


_LOG = logging.getLogger("uvicorn.error")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_TRANSLATION_RANGES = tuple(map(ip_network, ("64:ff9b::/96", "64:ff9b:1::/48")))
IpAddress = IPv4Address | IPv6Address


def _write(record: dict) -> dict:
    _LOG.info("%s", json.dumps(record, sort_keys=True))
    return record


def audit_run_denial(tool: str) -> None:
    # The handler supplies a registry key. Request URLs, options and headers stay out of the log.
    _write({
        "event": "run_denied", "source": "runner", "request_id": uuid4().hex,
        "tool": tool, "outbound": "blocked", "reason": "execution_disabled",
    })


def _ip(value: str) -> IpAddress:
    if not isinstance(value, str) or "%" in value:
        raise ValueError("invalid IP address")
    parsed = ip_address(value)
    return getattr(parsed, "ipv4_mapped", None) or parsed


def _public(address: IpAddress) -> bool:
    return (address.is_global and not (address.is_multicast or address.is_reserved
                                      or address.is_link_local or address.is_unspecified)
            and not any(address in network for network in _TRANSLATION_RANGES))


@dataclass(frozen=True)
class _Origin:
    scheme: str
    host: str
    port: int
    literal: IpAddress | None = None

    def audit_fields(self) -> dict:
        return {"scheme": self.scheme, "host": self.host, "port": self.port}


def _check_url(url: str) -> None:
    if not isinstance(url, str) or not url or any(c.isspace() or ord(c) < 32 or ord(c) == 127 or c == "\\" for c in url):
        raise ValueError("invalid URL")


def _origin(url: str) -> _Origin:
    _check_url(url)
    destination = urlsplit(url)
    host = destination.hostname
    if (destination.scheme not in ("http", "https") or not host
            or destination.username is not None or destination.port == 0):
        raise ValueError("invalid origin")
    port = destination.port or (443 if destination.scheme == "https" else 80)
    try:
        address = _ip(host)
    except ValueError:
        if (len(host) > 253 or destination.netloc.startswith("[")
                or not all(_LABEL.fullmatch(label) for label in host.split("."))):
            raise ValueError("invalid DNS name") from None
        return _Origin(destination.scheme, host, port)
    return _Origin(destination.scheme, str(ip_address(host)), port, address)


class EgressReplay:
    """Evaluate ordered synthetic events against one pre-approved HTTP(S) origin.

    Records are replay diagnostics. A peer address or process ID supplied here is
    not a kernel observation or a credential that can be presented to the Runner.
    """

    def __init__(self, approved_origin: str):
        self._scope = _origin(approved_origin)
        self._job_id = uuid4().hex
        self._sequence = 0
        self._addresses: frozenset[IpAddress] = frozenset()

    def _record(self, event: str, reason: str, *, source: str = "replay", **fields) -> dict:
        self._sequence += 1
        return _write({
            "event": event, "source": source, "job_id": self._job_id,
            "sequence": self._sequence, "approved_origin": self._scope.audit_fields(),
            "decision": "in_scope" if reason == "matched_scope" else "out_of_scope",
            "outbound": "blocked", "reason": reason, **fields,
        })

    def dns(self, requested_url: str, answers: tuple[str, ...] | list[str]) -> dict:
        self._addresses = frozenset()
        try:
            destination = _origin(requested_url)
        except ValueError:
            return self._record("dns", "invalid_origin")
        observed = destination.audit_fields()
        if destination != self._scope:
            return self._record("dns", "origin_mismatch", destination=observed)
        if not isinstance(answers, (list, tuple)):
            return self._record("dns", "invalid_answer", destination=observed)
        if not answers:
            return self._record("dns", "no_answers", destination=observed)
        try:
            addresses = frozenset(map(_ip, answers))
        except ValueError:
            return self._record("dns", "invalid_answer", destination=observed)
        if not all(map(_public, addresses)):
            return self._record("dns", "non_public_answer", destination=observed, answer_count=len(addresses))
        if destination.literal is not None and addresses != {destination.literal}:
            return self._record("dns", "literal_mismatch", destination=observed)
        self._addresses = addresses
        return self._record("dns", "matched_scope", destination=observed, answer_count=len(addresses))

    def redirect(self, current_url: str, location: str) -> dict:
        self._addresses = frozenset()
        try:
            if _origin(current_url) != self._scope:
                return self._record("redirect", "origin_mismatch")
            _check_url(location)
            destination = _origin(urljoin(current_url, location))
        except ValueError:
            return self._record("redirect", "invalid_origin")
        reason = "matched_scope" if destination == self._scope else "origin_mismatch"
        return self._record("redirect", reason, destination=destination.audit_fields())

    def _peer_reason(self, peer: IpAddress, port: int) -> str:
        if port != self._scope.port:
            return "origin_mismatch"
        if not _public(peer):
            return "non_public_peer"
        if peer == self._scope.literal or peer in self._addresses:
            return "matched_scope"
        if self._scope.literal is not None or self._addresses:
            return "peer_mismatch"
        return "resolution_required"

    @staticmethod
    def _peer_fields(peer_ip: str, peer_port: int, pid: int) -> tuple[IpAddress, dict]:
        peer = _ip(peer_ip)
        if (type(peer_port) is not int or not 1 <= peer_port <= 65535
                or type(pid) is not int or pid <= 0):
            raise ValueError("invalid connection")
        return peer, {"peer_ip": str(peer), "peer_port": peer_port, "pid": pid}

    def connect(self, requested_url: str, *, peer_ip: str, peer_port: int, pid: int) -> dict:
        try:
            destination = _origin(requested_url)
            peer, observed = self._peer_fields(peer_ip, peer_port, pid)
        except ValueError:
            return self._record("connect", "invalid_connection")
        reason = self._peer_reason(peer, peer_port) if destination == self._scope else "origin_mismatch"
        return self._record("connect", reason, destination=destination.audit_fields(), **observed)

    def audit_blocked_test_connect(self, *, peer_ip: str, peer_port: int, pid: int, error: int) -> dict:
        """Correlate a rejected kernel syscall from the isolated test fixture."""
        if error != errno.EPERM:
            raise ValueError("expected a kernel denial")
        peer, observed = self._peer_fields(peer_ip, peer_port, pid)
        return self._record(
            "connect_attempt", self._peer_reason(peer, peer_port),
            source="kernel_test", decision_basis="peer_only", syscall_error="EPERM", **observed,
        )
