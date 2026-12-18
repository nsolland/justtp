"""Runnable HTTP surface for the WAG/JustTP profile.

Endpoints (stdlib only, no runtime dependency):

  POST /oauth/token        RFC 7523 JWT-bearer (WAG assertion) and
                           RFC 8693 token-exchange, form-encoded.
  POST /justtp/accept      JustTP acceptance, JSON envelope + auth frame.
                           Returns the signed receiver receipt.
  POST /justtp/reconnect   Fresh-token reconnect, same session key.
  GET  /.well-known/oauth-authorization-server
  GET  /.well-known/justtp-receiver
                           Preregistered receiver identity: receiver_id,
                           receipt kid and receipt public key. Clients must
                           verify receipts against an identity registered
                           out of band, never against a key the server
                           merely presents (see verify_preregistered_receipt).
  GET  /healthz

Fail-closed wiring rules enforced by make_server:
  * AS replay cache and receiver replay cache must both be the persistent
    SqliteReplayCache, and receiver session/sequence state must be the
    persistent SqliteReceiverState. In-memory replay is refused here so a
    restart cannot silently reopen jti/envelope/permit/sequence replay.
  * The receiver must carry a preregistered receiver_id; it is bound into
    the signed receipt body.
  * Non-loopback binds require a TLS context. Plain HTTP is loopback-only
    (tests / local development) and is not a production deployment.

A receipt proves JustTP acceptance under this profile. It does not prove
execution, correctness, or goal attainment, and this module does not make
any test server a production deployment: key custody, mandate/permit
lookups, TLS termination, supervision and rate limiting stay operator-owned.
"""
from __future__ import annotations

import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Mapping
from urllib.error import HTTPError
from urllib.parse import parse_qsl, urlencode, urlparse
from urllib.request import Request, urlopen

from wag_justtp import (
    JWT_BEARER_GRANT,
    TOKEN_EXCHANGE_GRANT,
    AuthFrame,
    AuthorizationServer,
    JustTPEnvelope,
    JustTPReceiver,
    SessionProof,
    SqliteReceiverState,
    SqliteReplayCache,
    WagError,
    _b64d,
    _b64e,
)

TOKEN_PATH = "/oauth/token"
ACCEPT_PATH = "/justtp/accept"
RECONNECT_PATH = "/justtp/reconnect"
AS_METADATA_PATH = "/.well-known/oauth-authorization-server"
RECEIVER_IDENTITY_PATH = "/.well-known/justtp-receiver"
HEALTH_PATH = "/healthz"
DEFAULT_MAX_BODY_BYTES = 64 * 1024
_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


class HttpSurfaceError(RuntimeError):
    """Client-side error carrying the HTTP status and decoded error body."""

    def __init__(self, status: int, body: Mapping[str, object]):
        super().__init__(f"HTTP {status}: {body.get('error', 'error')}")
        self.status = status
        self.body = dict(body)


def receiver_identity(receiver: JustTPReceiver) -> dict[str, object]:
    """The preregistered receiver identity a client pins out of band."""
    if receiver.receiver_id is None:
        raise ValueError("receiver has no preregistered receiver_id")
    return {
        "receiver_id": receiver.receiver_id,
        "receipt_kid": receiver.receipt_key_id,
        "receipt_public_key": _b64e(receiver.receipt_public_key),
        "resource": receiver.resource,
        "accept_path": ACCEPT_PATH,
        "reconnect_path": RECONNECT_PATH,
    }


def verify_preregistered_receipt(
    receipt: Mapping[str, object],
    *,
    receiver_id: str,
    receipt_kid: str,
    receipt_public_key: bytes,
) -> bool:
    """Verify a receipt against an out-of-band preregistered identity only."""
    if receipt.get("receiver_id") != receiver_id:
        return False
    if receipt.get("receipt_kid") != receipt_kid:
        return False
    return JustTPReceiver.verify_receipt(receipt, receipt_public_key)


def auth_frame_to_dict(
    auth: AuthFrame, *, session_public_key: bytes
) -> dict[str, object]:
    return {
        "access_token": auth.access_token,
        "proof": {
            "session_id": auth.proof.session_id,
            "sequence": auth.proof.sequence,
            "signature": auth.proof.signature,
        },
        "permit_id": auth.permit_id,
        "effect_digest": auth.effect_digest,
        "session_public_key": _b64e(session_public_key),
    }


def _require_exact_keys(value: object, expected: set[str], name: str) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != expected:
        raise WagError("invalid_request", f"{name} must have exactly {sorted(expected)}")
    return value


def _optional_str(value: object, name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise WagError("invalid_request", f"{name} must be a non-empty string or null")
    return value


def _parse_envelope(value: object) -> JustTPEnvelope:
    raw = _require_exact_keys(
        value,
        {"envelope_id", "principal_id", "kind", "source", "target",
         "payload", "consequence", "cnp_binding"},
        "envelope",
    )
    for name in ("envelope_id", "principal_id", "kind", "source", "target"):
        if not isinstance(raw[name], str) or not str(raw[name]).strip():
            raise WagError("invalid_request", f"envelope.{name} must be a non-empty string")
    if not isinstance(raw["payload"], dict):
        raise WagError("invalid_request", "envelope.payload must be an object")
    if not isinstance(raw["consequence"], bool):
        raise WagError("invalid_request", "envelope.consequence must be a boolean")
    envelope = JustTPEnvelope(
        envelope_id=str(raw["envelope_id"]),
        principal_id=str(raw["principal_id"]),
        kind=str(raw["kind"]),
        source=str(raw["source"]),
        target=str(raw["target"]),
        payload=dict(raw["payload"]),  # type: ignore[arg-type]
        consequence=raw["consequence"],
        cnp_binding=_optional_str(raw["cnp_binding"], "envelope.cnp_binding"),
    )
    envelope.validate()
    return envelope


def _parse_auth(value: object) -> tuple[AuthFrame, bytes]:
    raw = _require_exact_keys(
        value,
        {"access_token", "proof", "permit_id", "effect_digest", "session_public_key"},
        "auth",
    )
    if not isinstance(raw["access_token"], str) or not raw["access_token"]:
        raise WagError("invalid_request", "auth.access_token is required")
    proof_raw = _require_exact_keys(
        raw["proof"], {"session_id", "sequence", "signature"}, "auth.proof"
    )
    if not isinstance(proof_raw["session_id"], str) or not proof_raw["session_id"]:
        raise WagError("invalid_request", "auth.proof.session_id is required")
    sequence = proof_raw["sequence"]
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 0:
        raise WagError("invalid_request", "auth.proof.sequence must be a non-negative integer")
    if not isinstance(proof_raw["signature"], str) or not proof_raw["signature"]:
        raise WagError("invalid_request", "auth.proof.signature is required")
    if not isinstance(raw["session_public_key"], str):
        raise WagError("invalid_request", "auth.session_public_key is required")
    session_public_key = _b64d(raw["session_public_key"])
    if len(session_public_key) != 32:
        raise WagError("invalid_request", "auth.session_public_key must be 32 bytes")
    auth = AuthFrame(
        access_token=str(raw["access_token"]),
        proof=SessionProof(
            session_id=str(proof_raw["session_id"]),
            sequence=sequence,
            signature=str(proof_raw["signature"]),
        ),
        permit_id=_optional_str(raw["permit_id"], "auth.permit_id"),
        effect_digest=_optional_str(raw["effect_digest"], "auth.effect_digest"),
    )
    return auth, session_public_key


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise WagError("invalid_request", f"duplicate JSON member: {key}")
        out[key] = value
    return out


class _Surface:
    def __init__(
        self,
        authorization_server: AuthorizationServer,
        receiver: JustTPReceiver,
        *,
        max_body_bytes: int,
    ):
        self.as_server = authorization_server
        self.receiver = receiver
        self.max_body_bytes = max_body_bytes
        # Serialize state-changing calls: receiver sequence/session checks
        # and replay consumption are one critical section per process.
        self.lock = threading.Lock()

    def token(self, form: Mapping[str, str]) -> dict[str, object]:
        grant_type = form.get("grant_type")
        with self.lock:
            if grant_type == JWT_BEARER_GRANT:
                return self.as_server.token_endpoint(form)
            if grant_type == TOKEN_EXCHANGE_GRANT:
                return self.as_server.token_exchange(form)
        raise WagError("unsupported_grant_type", "unsupported grant_type")

    def accept(self, body: Mapping[str, object]) -> dict[str, object]:
        raw = _require_exact_keys(body, {"envelope", "auth"}, "accept request")
        envelope = _parse_envelope(raw["envelope"])
        if raw["auth"] is None:
            with self.lock:
                return self.receiver.accept(envelope, None)
        auth, session_public_key = _parse_auth(raw["auth"])
        with self.lock:
            return self.receiver.accept(
                envelope, auth, session_public_key=session_public_key
            )

    def reconnect(self, body: Mapping[str, object]) -> dict[str, object]:
        raw = _require_exact_keys(
            body, {"access_token", "session_public_key"}, "reconnect request"
        )
        if not isinstance(raw["access_token"], str) or not raw["access_token"]:
            raise WagError("invalid_request", "access_token is required")
        if not isinstance(raw["session_public_key"], str):
            raise WagError("invalid_request", "session_public_key is required")
        session_public_key = _b64d(raw["session_public_key"])
        if len(session_public_key) != 32:
            raise WagError("invalid_request", "session_public_key must be 32 bytes")
        with self.lock:
            return self.receiver.reconnect(
                access_token=str(raw["access_token"]),
                session_public_key=session_public_key,
            )


def _validate_wiring(
    authorization_server: AuthorizationServer, receiver: JustTPReceiver
) -> None:
    if receiver.as_server is not authorization_server:
        raise ValueError("receiver must use the same AuthorizationServer instance")
    if not isinstance(authorization_server.replay, SqliteReplayCache):
        raise ValueError(
            "HTTP surface requires persistent SqliteReplayCache on the AS; "
            "in-memory replay would reopen jti replay on restart"
        )
    if not isinstance(receiver.replay, SqliteReplayCache):
        raise ValueError(
            "HTTP surface requires persistent SqliteReplayCache on the receiver; "
            "in-memory replay would reopen envelope/permit replay on restart"
        )
    if not isinstance(receiver.state_store, SqliteReceiverState):
        raise ValueError(
            "HTTP surface requires persistent SqliteReceiverState; "
            "in-memory state would reopen sequence regression on restart"
        )
    if receiver.receiver_id is None or not receiver.receiver_id.strip():
        raise ValueError("HTTP surface requires a preregistered receiver_id")


def make_server(
    host: str,
    port: int,
    *,
    authorization_server: AuthorizationServer,
    receiver: JustTPReceiver,
    ssl_context: ssl.SSLContext | None = None,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> ThreadingHTTPServer:
    """Build (but do not start) the HTTP surface. Caller owns serve/close."""
    _validate_wiring(authorization_server, receiver)
    if host not in _LOOPBACK_HOSTS and ssl_context is None:
        raise ValueError(
            "non-loopback bind requires a TLS context; plain HTTP is loopback-only"
        )
    if max_body_bytes <= 0:
        raise ValueError("max_body_bytes must be positive")
    surface = _Surface(
        authorization_server, receiver, max_body_bytes=max_body_bytes
    )

    class Handler(BaseHTTPRequestHandler):
        server_version = "JustTP-HTTP/1"
        sys_version = ""

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass  # never log assertions, tokens or envelope payloads

        def _send_json(self, status: int, body: Mapping[str, object]) -> None:
            raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_error(self, status: int, error: str) -> None:
            self._send_json(status, {"error": error})

        def _read_body(self) -> bytes | None:
            length = self.headers.get("Content-Length")
            if length is None:
                self._send_error(411, "length_required")
                return None
            try:
                size = int(length)
            except ValueError:
                self._send_error(400, "invalid_request")
                return None
            if size < 0 or size > surface.max_body_bytes:
                self._send_error(413, "request_too_large")
                return None
            return self.rfile.read(size)

        def _content_type(self) -> str:
            return (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == HEALTH_PATH:
                self._send_json(200, {"status": "ok"})
            elif path == AS_METADATA_PATH:
                body = dict(surface.as_server.metadata())
                body["token_endpoint_path"] = TOKEN_PATH
                self._send_json(200, body)
            elif path == RECEIVER_IDENTITY_PATH:
                self._send_json(200, receiver_identity(surface.receiver))
            else:
                self._send_error(404, "not_found")

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            try:
                if path == TOKEN_PATH:
                    if self._content_type() != "application/x-www-form-urlencoded":
                        self._send_error(415, "unsupported_media_type")
                        return
                    raw = self._read_body()
                    if raw is None:
                        return
                    pairs = parse_qsl(
                        raw.decode("utf-8"), keep_blank_values=True,
                        strict_parsing=True,
                    )
                    if len({k for k, _ in pairs}) != len(pairs):
                        raise WagError("invalid_request", "duplicate form parameter")
                    self._send_json(200, surface.token(dict(pairs)))
                elif path in (ACCEPT_PATH, RECONNECT_PATH):
                    if self._content_type() != "application/json":
                        self._send_error(415, "unsupported_media_type")
                        return
                    raw = self._read_body()
                    if raw is None:
                        return
                    body = json.loads(
                        raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys
                    )
                    if not isinstance(body, dict):
                        raise WagError("invalid_request", "JSON body must be an object")
                    result = (
                        surface.accept(body)
                        if path == ACCEPT_PATH
                        else surface.reconnect(body)
                    )
                    self._send_json(200, result)
                else:
                    self._send_error(404, "not_found")
            except WagError as exc:
                # OAuth-style error code only; detail stays server-side.
                self._send_error(400, exc.error)
            except (ValueError, UnicodeDecodeError):
                self._send_error(400, "invalid_request")

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    if ssl_context is not None:
        server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
    return server


class JustTPHttpClient:
    """Minimal client for the surface above. HTTPS for non-loopback hosts."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 10.0,
        ssl_context: ssl.SSLContext | None = None,
    ):
        parsed = urlparse(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("base_url must be an http(s) URL")
        if parsed.scheme == "http" and parsed.hostname not in _LOOPBACK_HOSTS:
            raise ValueError("plain HTTP client is loopback-only; use HTTPS")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.ssl_context = ssl_context

    def _request(
        self, method: str, path: str, *, body: bytes | None, content_type: str | None
    ) -> dict[str, object]:
        headers = {"Accept": "application/json"}
        if content_type is not None:
            headers["Content-Type"] = content_type
        request = Request(
            self.base_url + path, data=body, headers=headers, method=method
        )
        try:
            with urlopen(
                request, timeout=self.timeout, context=self.ssl_context
            ) as response:
                decoded = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            try:
                decoded = json.loads(exc.read().decode("utf-8"))
            except Exception:
                decoded = {"error": "http_error"}
            if not isinstance(decoded, dict):
                decoded = {"error": "http_error"}
            raise HttpSurfaceError(exc.code, decoded) from exc
        if not isinstance(decoded, dict):
            raise HttpSurfaceError(502, {"error": "non_object_response"})
        return decoded

    def receiver_identity(self) -> dict[str, object]:
        return self._request("GET", RECEIVER_IDENTITY_PATH, body=None, content_type=None)

    def exchange_wag(
        self, *, assertion: str, resource: str, scope: str | None = None
    ) -> dict[str, object]:
        form = {
            "grant_type": JWT_BEARER_GRANT,
            "assertion": assertion,
            "resource": resource,
        }
        if scope:
            form["scope"] = scope
        return self._request(
            "POST", TOKEN_PATH,
            body=urlencode(form).encode("utf-8"),
            content_type="application/x-www-form-urlencoded",
        )

    def accept(
        self,
        envelope: JustTPEnvelope,
        auth: AuthFrame | None = None,
        *,
        session_public_key: bytes | None = None,
    ) -> dict[str, object]:
        if auth is not None and session_public_key is None:
            raise ValueError("session_public_key is required with an auth frame")
        body = {
            "envelope": envelope.to_dict(),
            "auth": (
                auth_frame_to_dict(auth, session_public_key=session_public_key)
                if auth is not None and session_public_key is not None
                else None
            ),
        }
        return self._request(
            "POST", ACCEPT_PATH,
            body=json.dumps(body, separators=(",", ":")).encode("utf-8"),
            content_type="application/json",
        )

    def reconnect(
        self, *, access_token: str, session_public_key: bytes
    ) -> dict[str, object]:
        body = {
            "access_token": access_token,
            "session_public_key": _b64e(session_public_key),
        }
        return self._request(
            "POST", RECONNECT_PATH,
            body=json.dumps(body, separators=(",", ":")).encode("utf-8"),
            content_type="application/json",
        )
