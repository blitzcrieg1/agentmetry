"""API authentication: required by default (pilot hardening item 8).

Every route but health requires one of:

* the per-install token (`core/api_token.py`), or AGENTMETRY_API_KEY when set,
  as `X-API-Key` or `Authorization: Bearer`;
* a dashboard session cookie (`core/dashboard_session.py`), where a request
  that changes state must also carry `X-Agentmetry-Request: 1`;
* a principal an extension already authenticated (Agentmetry Enterprise's
  per-host tokens), which the core defers to rather than re-checking against
  its own key.

The API used to skip authentication whenever AGENTMETRY_API_KEY was unset,
which on a default install was always.

AGENTMETRY_AUTH_DISABLED=1 restores that for development: no token is created
or required. An AGENTMETRY_API_KEY that is explicitly set is still enforced,
because somebody configured it on purpose.
"""

from __future__ import annotations

import secrets
from urllib.parse import urlparse

from fastapi import HTTPException, Request, Security
from fastapi.security import APIKeyHeader

from agentmetry.core import api_token
from agentmetry.core.config import settings
from agentmetry.core.dashboard_session import CSRF_HEADER, SESSION_COOKIE, sessions

_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

_LOOPBACK = ("localhost", "127.0.0.1", "::1")

#: Origins other than the recorder's own that may use a dashboard session: the
#: Next.js dev server. The built dashboard is served by the recorder itself, so
#: it is same-origin and needs no entry here. This replaced "any loopback port"
#: (audit PUB-02, 2026-10-30): cookies ignore ports, so a page on another local
#: port could read the API and triage as the signed-in operator.
DASHBOARD_DEV_ORIGINS = (
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:3001",
    "http://127.0.0.1:3001",
    "http://dashboard:3000",
)


def dashboard_origin_allowed(origin: str, host: str, server_port: int | None = None) -> bool:
    """May a page at `origin` use the session cookie on a request to `host`?

    Yes for the dev server, and for a loopback page on the port this request
    arrived on, which is the recorder serving its own dashboard. When the
    request's Host carries no port, the actual socket port from the ASGI
    scope is used instead: without it, any loopback origin would be accepted
    on port 80 or behind a port-less proxy.
    """
    if origin in DASHBOARD_DEV_ORIGINS:
        return True
    page = urlparse(origin)
    if page.hostname not in _LOOPBACK:
        return False
    served = urlparse(f"//{host}")
    actual = served.port or server_port
    if actual is None or actual == 80:
        # No port anywhere to compare against (test client, port-80 proxy):
        # the origin hostname is already verified loopback.
        return True
    return page.port == actual


def auth_is_disabled() -> bool:
    return bool(getattr(settings, "auth_disabled", False)) or api_token.auth_disabled()


def effective_key() -> str:
    """The key requests must present, or empty when nothing is enforced."""
    configured = settings.api_key.strip()
    if configured:
        return configured
    if auth_is_disabled():
        return ""
    return api_token.ensure_token()


def _token_matches(token: str | None, key: str) -> bool:
    """Constant-time compare so the key can't be recovered a byte at a time.

    A plain `==` short-circuits on the first differing byte, leaking the key's
    prefix through response timing to anyone who can reach the endpoint.
    `compare_digest` runs in time independent of where the mismatch is.

    It compares bytes: on two `str` it raises for anything outside ASCII, so a
    bearer token carrying a stray non-ASCII byte was a 500 instead of a 401.
    """
    if not key:
        return False
    presented = (token or "").encode("utf-8", "surrogateescape")
    return secrets.compare_digest(presented, key.encode("utf-8", "surrogateescape"))


def _presented_token(request: Request, header_value: str | None) -> str | None:
    if header_value:
        return header_value
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return None


_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


async def require_api_key(
    request: Request,
    api_key: str | None = Security(_api_key_header),
) -> None:
    """Authenticate the request; record how on `request.state.auth`."""
    if getattr(request.state, "principal", None) is not None:
        # An extension authenticated this request with its own, stronger
        # credential (Enterprise per-host tokens). Re-checking it against the
        # core key would refuse every enterprise caller.
        request.state.auth = ("extension", getattr(request.state.principal, "operator_id", ""))
        return

    key = effective_key()
    if not key:
        request.state.auth = ("disabled", "")
        return

    if _token_matches(_presented_token(request, api_key), key):
        request.state.auth = ("token", "")
        return

    operator = sessions.operator(request.cookies.get(SESSION_COOKIE))
    if operator is not None:
        if request.method.upper() not in _SAFE_METHODS and request.headers.get(CSRF_HEADER) != "1":
            raise HTTPException(status_code=403, detail="dashboard writes need the X-Agentmetry-Request header")
        request.state.auth = ("session", operator)
        return

    raise HTTPException(status_code=401, detail="Invalid or missing API key")


async def require_ingest_key(
    request: Request,
    api_key: str | None = Security(_api_key_header),
) -> None:
    """`require_api_key`, plus the ingest-only token. For the ingest route alone.

    A hook that runs as another account cannot be given the full key without
    also being given the trail and the triage queue. The ingest-only token
    (`api_token.ensure_ingest_token`) can post events and nothing else, because
    this is the only dependency that accepts it: every other route keeps
    `require_api_key`, which never reads that file.
    """
    if getattr(request.state, "principal", None) is None and effective_key():
        ingest = api_token.read_token(api_token.ingest_token_path())
        if _token_matches(_presented_token(request, api_key), ingest):
            request.state.auth = ("ingest", "")
            return
    await require_api_key(request, api_key)


def verify_ws_token(query_token: str | None, request: Request) -> bool:
    """Authenticate a WebSocket: API key in a header, or a dashboard session.

    The query string is deliberately not accepted when auth is on: a token in
    a URL lands in proxy and shell history logs. (The dashboard authenticates
    with its session cookie, so nothing shipped uses the query form.)
    """
    if getattr(request.state, "principal", None) is not None:
        return True
    key = effective_key()
    if not key:
        return True
    token = request.headers.get("X-API-Key") or _presented_token(request, None)
    if _token_matches(token, key):
        return True
    if sessions.operator(request.cookies.get(SESSION_COOKIE)) is None:
        return False
    # A cookie rides along on any WebSocket the browser opens, so the page
    # opening it must be one of ours: the dashboard's own origin, or dev.
    server = request.scope.get("server") or (None, None)
    server_port = server[1] if isinstance(server[1], int) else None
    return dashboard_origin_allowed(
        request.headers.get("origin", ""), request.headers.get("host", ""), server_port
    )
