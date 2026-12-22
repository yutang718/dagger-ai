"""Same-origin policy for target HTTP clients, including redirect hops."""
import ipaddress
import socket
from contextvars import ContextVar

import httpx

cancel_event = ContextVar("run_cancel_event", default=None)


def origin(value):
    try:
        url = httpx.URL(value)
    except httpx.InvalidURL:
        raise ValueError("Invalid target URL") from None
    if url.scheme not in ("http", "https") or not url.host or url.userinfo:
        raise ValueError("Expected HTTP(S) URL without credentials")
    return url.scheme, url.host, url.port


def require_same(endpoint, url):
    if origin(endpoint) != origin(url):
        raise ValueError("Login must use the authorized target origin")


class _PinnedTransport(httpx.HTTPTransport):
    """Connect to the checked address, retaining the original Host and TLS identity."""

    def handle_request(self, request):
        original = request.url
        request.extensions["sni_hostname"] = original.raw_host.decode("ascii")
        request.url = original.copy_with(host=request.extensions.pop("checked_ip"))
        try:
            return super().handle_request(request)
        finally:
            request.url = original


def client(endpoint, internal=False, **kwargs):
    cancelled = cancel_event.get()

    def check(request):
        if cancelled is not None and cancelled.is_set():
            raise httpx.RequestError("Run cancelled", request=request)
        from . import scope as _scope
        if not _scope.active().in_scope(str(request.url)):
            raise httpx.RequestError("Target out of engagement scope", request=request)
        try:
            require_same(endpoint, request.url)
            answers = socket.getaddrinfo(request.url.host, None, type=socket.SOCK_STREAM)
            if not answers:
                raise ValueError()
            for answer in answers:
                ip = ipaddress.ip_address(answer[4][0])
                ip = getattr(ip, "ipv4_mapped", None) or ip
                if (ip.is_link_local or ip.is_multicast or ip.is_loopback or ip.is_unspecified
                        or (not ip.is_global and not internal)):
                    raise ValueError()
            request.extensions["checked_ip"] = answers[0][4][0]
        except (ValueError, OSError):
            raise httpx.RequestError("Target outside authorized scope", request=request) from None

    if "transport" not in kwargs:
        kwargs["transport"] = _PinnedTransport(trust_env=False)
    return httpx.Client(event_hooks={"request": [check]}, trust_env=False, **kwargs)
