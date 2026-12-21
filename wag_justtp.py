"""WAG interoperability profile for JustTP.

Responsibility split (normative for this profile):
  Credentials       workload identity and WAG issuance
  HEIMEL            owner, delegation and mandate
  Execution Permits concrete action / consequence authorization
  JustTP            secure transport, session binding, verifiable receipts
  Agentgateway      optional external OAuth token exchange only

WAG therefore does not replace Execution Permits, and JustTP does not become
dependent on Agentgateway or on an external identity provider.  The legacy
JustTP envelope is unchanged; authentication travels in a separate frame so
existing state/artifact envelopes remain backward compatible.

Security choices that draft-carleton-workload-authz-grant-02 leaves open are
closed in this REHT profile: mandatory jti replay rejection, a 60 second
maximum WAG lifetime (45 seconds by default), sender constraint through a
host-held session key (cnf.jkt plus a signed session proof), mandatory
resource indication, no refresh tokens, and access tokens that never outlive
the WAG.  Nickname is display-only and is never consulted.

The Ed25519 implementation below is a small RFC 8032 reference implementation
so the profile has no runtime dependency.  Production deployments may inject
an equivalent host/HSM signer and verifier through the same interfaces; keys
must stay with Credentials / the runtime host and must never be exposed to a
model.  A workload receives only a short-lived WAG and then a short-lived,
resource-bound access token.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping, Protocol
from urllib.parse import urlparse

WAG_TYP = "oauth-wag+jwt"
ACCESS_TOKEN_TYP = "at+jwt"
JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
WAG_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:wag"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"
CLAIM_PREFIX = "https://reht.dev/claims/"
MAX_WAG_TTL_SECONDS = 60
DEFAULT_WAG_TTL_SECONDS = 45
CLOCK_SKEW_SECONDS = 5


class WagError(ValueError):
    """OAuth-style error; `error` is safe to return, detail is local."""

    def __init__(self, error: str, detail: str):
        super().__init__(detail)
        self.error = error
        self.detail = detail


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    if not isinstance(text, str) or not text or "=" in text:
        raise WagError("invalid_grant", "invalid base64url segment")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception as exc:
        raise WagError("invalid_grant", "invalid base64url segment") from exc


def _canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _digest(value: object) -> str:
    raw = value if isinstance(value, bytes) else _canonical_json(value)
    return hashlib.sha256(raw).hexdigest()


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise WagError("invalid_grant", f"duplicate JSON member: {key}")
        out[key] = value
    return out


def _decode_json_segment(segment: str) -> dict[str, object]:
    try:
        value = json.loads(_b64d(segment), object_pairs_hook=_no_duplicates)
    except WagError:
        raise
    except Exception as exc:
        raise WagError("invalid_grant", "invalid JWT JSON") from exc
    if not isinstance(value, dict):
        raise WagError("invalid_grant", "JWT segment is not a JSON object")
    return value


# --- RFC 8032 Ed25519 reference signer/verifier -----------------------------
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q)
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = _xrecover(_BY)
_B = (_BX, _BY)


def _to_extended(p: tuple[int, int]) -> tuple[int, int, int, int]:
    x, y = p
    return x % _Q, y % _Q, 1, (x * y) % _Q


def _from_extended(p: tuple[int, int, int, int]) -> tuple[int, int]:
    x, y, z, _t = p
    zinv = pow(z, _Q - 2, _Q)
    return (x * zinv) % _Q, (y * zinv) % _Q


def _ext_add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _Q
    b = ((y1 + x1) * (y2 + x2)) % _Q
    c = (2 * _D * t1 * t2) % _Q
    d = (2 * z1 * z2) % _Q
    e, f, g, h = (b - a) % _Q, (d - c) % _Q, (d + c) % _Q, (b + a) % _Q
    return (e * f) % _Q, (g * h) % _Q, (f * g) % _Q, (e * h) % _Q


def _ext_double(p):
    x, y, z, _t = p
    a = (x * x) % _Q
    b = (y * y) % _Q
    c = (2 * z * z) % _Q
    d = (-a) % _Q
    e = ((x + y) * (x + y) - a - b) % _Q
    g = (d + b) % _Q
    f = (g - c) % _Q
    h = (d - b) % _Q
    return (e * f) % _Q, (g * h) % _Q, (f * g) % _Q, (e * h) % _Q


def _scalarmult(p: tuple[int, int], e: int) -> tuple[int, int]:
    result = (0, 1, 1, 0)
    addend = _to_extended(p)
    while e:
        if e & 1:
            result = _ext_add(result, addend)
        addend = _ext_double(addend)
        e >>= 1
    return _from_extended(result)


def _edwards(p: tuple[int, int], q: tuple[int, int]) -> tuple[int, int]:
    return _from_extended(_ext_add(_to_extended(p), _to_extended(q)))


def _encode_int(y: int) -> bytes:
    return y.to_bytes(32, "little")


def _encode_point(p: tuple[int, int]) -> bytes:
    x, y = p
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decode_int(raw: bytes) -> int:
    return int.from_bytes(raw, "little")


def _decode_point(raw: bytes) -> tuple[int, int]:
    if len(raw) != 32:
        raise WagError("invalid_grant", "invalid Ed25519 public key")
    y = _decode_int(raw) & ((1 << 255) - 1)
    sign = (_decode_int(raw) >> 255) & 1
    if y >= _Q:
        raise WagError("invalid_grant", "invalid Ed25519 public key")
    x = _xrecover(y)
    if x & 1 != sign:
        x = _Q - x
    p = (x, y)
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _Q != 0:
        raise WagError("invalid_grant", "public key is not on curve")
    return p


@dataclass(frozen=True)
class Ed25519KeyPair:
    """Host-held key material. Never serialize the seed to a model."""

    seed: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if len(self.seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")

    @classmethod
    def generate(cls) -> "Ed25519KeyPair":
        return cls(secrets.token_bytes(32))

    def _expanded(self) -> tuple[int, bytes]:
        h = hashlib.sha512(self.seed).digest()
        a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
        return a, h[32:]

    @property
    def public_key(self) -> bytes:
        a, _ = self._expanded()
        return _encode_point(_scalarmult(_B, a))

    @property
    def jkt(self) -> str:
        """RFC 7638 thumbprint of the OKP JWK."""
        jwk = {"crv": "Ed25519", "kty": "OKP", "x": _b64e(self.public_key)}
        return _b64e(hashlib.sha256(_canonical_json(jwk)).digest())

    def sign(self, message: bytes) -> bytes:
        a, prefix = self._expanded()
        r = _decode_int(hashlib.sha512(prefix + message).digest()) % _L
        r_point = _scalarmult(_B, r)
        s = (r + _decode_int(hashlib.sha512(_encode_point(r_point) + self.public_key + message).digest()) * a) % _L
        return _encode_point(r_point) + _encode_int(s)


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(signature) != 64:
        return False
    try:
        a_point = _decode_point(public_key)
        r_point = _decode_point(signature[:32])
    except WagError:
        return False
    s = _decode_int(signature[32:])
    if s >= _L:
        return False
    h = _decode_int(hashlib.sha512(signature[:32] + public_key + message).digest()) % _L
    return _scalarmult(_B, s) == _edwards(r_point, _scalarmult(a_point, h))


def jkt_for_public_key(public_key: bytes) -> str:
    jwk = {"crv": "Ed25519", "kty": "OKP", "x": _b64e(public_key)}
    return _b64e(hashlib.sha256(_canonical_json(jwk)).digest())


def encode_jwt(header: Mapping[str, object], claims: Mapping[str, object], key: Ed25519KeyPair) -> str:
    signing_input = f"{_b64e(_canonical_json(dict(header)))}.{_b64e(_canonical_json(dict(claims)))}"
    return f"{signing_input}.{_b64e(key.sign(signing_input.encode('ascii')))}"


def decode_jwt_unverified(token: str) -> tuple[dict[str, object], dict[str, object], bytes, bytes]:
    if not isinstance(token, str):
        raise WagError("invalid_grant", "token must be a string")
    parts = token.split(".")
    if len(parts) != 3 or not all(parts):
        raise WagError("invalid_grant", "token must have three segments")
    header = _decode_json_segment(parts[0])
    claims = _decode_json_segment(parts[1])
    if header.get("alg") != "EdDSA":
        raise WagError("invalid_grant", "only EdDSA is accepted in this profile")
    if any(name in header for name in ("jwk", "jku", "x5u", "x5c")):
        raise WagError("invalid_grant", "key material in token header is forbidden")
    return header, claims, f"{parts[0]}.{parts[1]}".encode("ascii"), _b64d(parts[2])


def _require_https_issuer(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise WagError("invalid_grant", f"{name} must be a string")
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.netloc or parsed.query or parsed.fragment:
        raise WagError("invalid_grant", f"{name} must be an https issuer without query/fragment")
    return value


def _scope_set(value: object) -> frozenset[str]:
    if value is None:
        return frozenset()
    if not isinstance(value, str):
        raise WagError("invalid_scope", "scope must be a space-separated string")
    scopes = value.split()
    if len(scopes) != len(set(scopes)):
        raise WagError("invalid_scope", "duplicate scope")
    return frozenset(scopes)


def _claim(claims: Mapping[str, object], name: str) -> object:
    return claims.get(CLAIM_PREFIX + name)


# --- HEIMEL / Execution Permit boundaries -----------------------------------
@dataclass(frozen=True)
class HeimelMandate:
    """Owner/delegation/mandate as decided by HEIMEL, not by WAG."""

    mandate_id: str
    principal_id: str  # owner on whose behalf work is done
    workload_id: str   # immutable WAG sub, scoped by issuer registration
    scopes: frozenset[str]
    resources: frozenset[str]
    expires_at: int
    revoked: bool = False
    actor_workload_ids: frozenset[str] = frozenset()


@dataclass(frozen=True)
class ExecutionPermit:
    """Concrete consequence authorization. WAG/access tokens never replace it."""

    permit_id: str
    mandate_id: str
    workload_id: str
    resource: str
    effect_digest: str
    expires_at: int
    revoked: bool = False
    single_use: bool = True


class ReplayCache(Protocol):
    def consume(self, namespace: str, identifier: str, expires_at: int, now: int) -> bool: ...

    def consume_many(
        self, entries: list[tuple[str, str, int]], now: int
    ) -> bool: ...


class InMemoryReplayCache:
    def __init__(self) -> None:
        self._seen: dict[tuple[str, str], int] = {}

    def consume(self, namespace: str, identifier: str, expires_at: int, now: int) -> bool:
        return self.consume_many([(namespace, identifier, expires_at)], now)

    def consume_many(
        self, entries: list[tuple[str, str, int]], now: int
    ) -> bool:
        if not entries:
            return False
        self._seen = {k: v for k, v in self._seen.items() if v + CLOCK_SKEW_SECONDS >= now}
        keys = [(namespace, identifier) for namespace, identifier, _ in entries]
        if len(keys) != len(set(keys)) or any(key in self._seen for key in keys):
            return False
        for namespace, identifier, expires_at in entries:
            self._seen[(namespace, identifier)] = expires_at
        return True


class SqliteReplayCache:
    """Restart-surviving replay cache; use one shared store per AS/JustTP host."""

    def __init__(self, path: str | Path):
        self._path = str(path)
        with sqlite3.connect(self._path) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS wag_replay "
                "(namespace TEXT NOT NULL, identifier TEXT NOT NULL, expires_at INTEGER NOT NULL, "
                "PRIMARY KEY(namespace, identifier))"
            )

    def consume(self, namespace: str, identifier: str, expires_at: int, now: int) -> bool:
        return self.consume_many([(namespace, identifier, expires_at)], now)

    def consume_many(
        self, entries: list[tuple[str, str, int]], now: int
    ) -> bool:
        if not entries:
            return False
        keys = [(namespace, identifier) for namespace, identifier, _ in entries]
        if len(keys) != len(set(keys)):
            return False
        with sqlite3.connect(self._path, timeout=10) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM wag_replay WHERE expires_at + ? < ?", (CLOCK_SKEW_SECONDS, now))
            try:
                db.executemany(
                    "INSERT INTO wag_replay(namespace, identifier, expires_at) VALUES (?, ?, ?)",
                    entries,
                )
            except sqlite3.IntegrityError:
                db.rollback()
                return False
            db.commit()
            return True


class ReceiverStateStore(Protocol):
    """Session binding + monotonic sequence state for a JustTP receiver."""

    def session_jkt(self, session_id: str) -> str | None: ...

    def last_sequence(self, session_id: str) -> int: ...

    def bind_session(self, session_id: str, session_jkt: str) -> bool: ...

    def record_acceptance(self, session_id: str, session_jkt: str, sequence: int) -> bool: ...


class InMemoryReceiverState:
    """Single-process receiver state; not restart-surviving."""

    def __init__(self) -> None:
        self._sessions: dict[str, tuple[str, int]] = {}

    def session_jkt(self, session_id: str) -> str | None:
        row = self._sessions.get(session_id)
        return row[0] if row else None

    def last_sequence(self, session_id: str) -> int:
        row = self._sessions.get(session_id)
        return row[1] if row else -1

    def bind_session(self, session_id: str, session_jkt: str) -> bool:
        known = self.session_jkt(session_id)
        if known is not None:
            return known == session_jkt
        self._sessions[session_id] = (session_jkt, -1)
        return True

    def record_acceptance(self, session_id: str, session_jkt: str, sequence: int) -> bool:
        if not self.bind_session(session_id, session_jkt):
            return False
        if sequence <= self.last_sequence(session_id):
            return False
        self._sessions[session_id] = (session_jkt, sequence)
        return True


class SqliteReceiverState:
    """Restart-surviving session/sequence state.

    ``record_acceptance`` is a conditional update: a sequence that does not
    advance the stored sequence, or a session-key switch, records nothing
    and returns False, including across processes sharing the database.
    """

    def __init__(self, path: str | Path):
        self._path = str(path)
        with sqlite3.connect(self._path) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS justtp_receiver_sessions "
                "(session_id TEXT PRIMARY KEY, session_jkt TEXT NOT NULL, "
                "last_sequence INTEGER NOT NULL)"
            )

    def session_jkt(self, session_id: str) -> str | None:
        with sqlite3.connect(self._path, timeout=10) as db:
            row = db.execute(
                "SELECT session_jkt FROM justtp_receiver_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        return str(row[0]) if row else None

    def last_sequence(self, session_id: str) -> int:
        with sqlite3.connect(self._path, timeout=10) as db:
            row = db.execute(
                "SELECT last_sequence FROM justtp_receiver_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        return int(row[0]) if row else -1

    def bind_session(self, session_id: str, session_jkt: str) -> bool:
        with sqlite3.connect(self._path, timeout=10) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT OR IGNORE INTO justtp_receiver_sessions"
                "(session_id, session_jkt, last_sequence) VALUES (?, ?, -1)",
                (session_id, session_jkt),
            )
            row = db.execute(
                "SELECT session_jkt FROM justtp_receiver_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            db.commit()
        return row is not None and str(row[0]) == session_jkt

    def record_acceptance(self, session_id: str, session_jkt: str, sequence: int) -> bool:
        with sqlite3.connect(self._path, timeout=10) as db:
            db.execute("BEGIN IMMEDIATE")
            cursor = db.execute(
                "INSERT INTO justtp_receiver_sessions"
                "(session_id, session_jkt, last_sequence) VALUES (?, ?, ?) "
                "ON CONFLICT(session_id) DO UPDATE SET last_sequence = excluded.last_sequence "
                "WHERE justtp_receiver_sessions.session_jkt = excluded.session_jkt "
                "AND excluded.last_sequence > justtp_receiver_sessions.last_sequence",
                (session_id, session_jkt, sequence),
            )
            changed = cursor.rowcount
            db.commit()
        return changed == 1


@dataclass
class RevocationRegistry:
    workloads: set[tuple[str, str]] = field(default_factory=set)  # (issuer, sub)
    mandates: set[str] = field(default_factory=set)
    sessions: set[str] = field(default_factory=set)
    jtis: set[tuple[str, str]] = field(default_factory=set)       # (issuer, jti)
    permits: set[str] = field(default_factory=set)

    def check_claims(self, claims: Mapping[str, object]) -> None:
        issuer = str(claims.get("iss", ""))
        if (issuer, str(claims.get("sub", ""))) in self.workloads:
            raise WagError("invalid_grant", "workload revoked")
        if (issuer, str(claims.get("jti", ""))) in self.jtis:
            raise WagError("invalid_grant", "token revoked")
        if str(_claim(claims, "mandate_id") or "") in self.mandates:
            raise WagError("invalid_grant", "mandate revoked")
        if str(_claim(claims, "session_id") or "") in self.sessions:
            raise WagError("invalid_grant", "session revoked")


# --- Credentials: WAG issuance ----------------------------------------------
class CredentialsIssuer:
    """Workload Identity Provider. Signing key stays in Credentials."""

    def __init__(self, issuer: str, key_id: str, key: Ed25519KeyPair, *, tenant: str | None = None):
        self.issuer = _require_https_issuer(issuer, "issuer")
        self.key_id = key_id
        self._key = key
        self.tenant = tenant

    @property
    def public_key(self) -> bytes:
        return self._key.public_key

    def issue_wag(
        self,
        *,
        mandate: HeimelMandate,
        audience: str,
        resource: str,
        session_id: str,
        session_public_key: bytes,
        scopes: frozenset[str] | None = None,
        ttl_seconds: int = DEFAULT_WAG_TTL_SECONDS,
        now: int | None = None,
        nickname: str | None = None,
    ) -> str:
        now = int(time.time()) if now is None else now
        _require_https_issuer(audience, "audience")
        if mandate.revoked or mandate.expires_at <= now:
            raise WagError("invalid_grant", "mandate is revoked or expired")
        if resource not in mandate.resources:
            raise WagError("invalid_target", "resource is outside mandate")
        requested = mandate.scopes if scopes is None else scopes
        if not requested <= mandate.scopes:
            raise WagError("invalid_scope", "scope escalation beyond mandate")
        if not (1 <= ttl_seconds <= MAX_WAG_TTL_SECONDS):
            raise WagError("invalid_request", "WAG ttl must be 1..60 seconds")
        if not session_id.strip() or len(session_public_key) != 32:
            raise WagError("invalid_request", "session binding is required")
        claims: dict[str, object] = {
            "iss": self.issuer,
            "sub": mandate.workload_id,
            "aud": audience,
            "iat": now,
            "exp": now + ttl_seconds,
            "jti": secrets.token_urlsafe(24),
            "scope": " ".join(sorted(requested)),
            "cnf": {"jkt": jkt_for_public_key(session_public_key)},
            CLAIM_PREFIX + "principal_id": mandate.principal_id,
            CLAIM_PREFIX + "mandate_id": mandate.mandate_id,
            CLAIM_PREFIX + "resource": resource,
            CLAIM_PREFIX + "session_id": session_id,
            CLAIM_PREFIX + "session_jkt": jkt_for_public_key(session_public_key),
        }
        if self.tenant is not None:
            claims["tenant"] = self.tenant
        if nickname is not None:
            claims["nickname"] = nickname[:64]  # display only, never authorization
        return encode_jwt(
            {"typ": WAG_TYP, "alg": "EdDSA", "kid": self.key_id}, claims, self._key
        )


@dataclass(frozen=True)
class WorkloadRegistration:
    """One AS-side registration of a Workload Identity Provider (WAG §6)."""

    issuer: str
    keys: Mapping[str, bytes]  # kid -> Ed25519 public key, configured out of band
    tenant_claim: str | None = None
    tenant_value: str | None = None
    allowed_scopes: frozenset[str] = frozenset()
    allowed_resources: frozenset[str] = frozenset()

    @property
    def namespace(self) -> str:
        return f"{self.issuer}|{self.tenant_claim or ''}={self.tenant_value or ''}"


@dataclass(frozen=True)
class VerifiedWag:
    registration: WorkloadRegistration
    claims: Mapping[str, object]

    @property
    def workload_id(self) -> str:
        return str(self.claims["sub"])

    @property
    def scopes(self) -> frozenset[str]:
        return _scope_set(self.claims.get("scope"))


class AuthorizationServer:
    """RFC 7523 WAG endpoint plus RFC 8693 exchange, REHT-hardened.

    This is the internal AS.  External OAuth may instead be reached through
    Agentgateway; JustTP never depends on that path.
    """

    def __init__(
        self,
        issuer: str,
        key_id: str,
        key: Ed25519KeyPair,
        registrations: list[WorkloadRegistration],
        *,
        replay_cache: ReplayCache | None = None,
        revocations: RevocationRegistry | None = None,
        mandate_lookup: Callable[[str], HeimelMandate | None] | None = None,
    ):
        self.issuer = _require_https_issuer(issuer, "issuer")
        self.key_id = key_id
        self._key = key
        self.registrations = registrations
        self.replay = replay_cache or InMemoryReplayCache()
        self.revocations = revocations or RevocationRegistry()
        self.mandate_lookup = mandate_lookup

    @property
    def public_key(self) -> bytes:
        return self._key.public_key

    def metadata(self) -> dict[str, object]:
        return {
            "issuer": self.issuer,
            "grant_types_supported": [JWT_BEARER_GRANT, TOKEN_EXCHANGE_GRANT],
            "authorization_grant_profiles_supported": ["urn:ietf:params:oauth:grant-profile:wag"],
            "token_endpoint_auth_methods_supported": ["private_key_jwt", "none"],
        }

    def _match_registration(self, claims: Mapping[str, object]) -> WorkloadRegistration:
        matches = []
        for reg in self.registrations:
            if claims.get("iss") != reg.issuer:
                continue
            if reg.tenant_claim is not None and claims.get(reg.tenant_claim) != reg.tenant_value:
                continue
            matches.append(reg)
        if len(matches) != 1:
            raise WagError("invalid_grant", "WAG matches no unique registration")
        return matches[0]

    def verify_wag(self, token: str, *, now: int | None = None, consume_replay: bool = True, role: str = "subject") -> VerifiedWag:
        now = int(time.time()) if now is None else now
        header, claims, signing_input, signature = decode_jwt_unverified(token)
        if header.get("typ") != WAG_TYP:
            raise WagError("invalid_grant", "typ must be oauth-wag+jwt")
        _require_https_issuer(claims.get("iss"), "iss")
        if claims.get("aud") != self.issuer:
            raise WagError("invalid_grant", "aud must be this authorization server")
        for name in ("sub", "jti"):
            if not isinstance(claims.get(name), str) or not str(claims[name]).strip():
                raise WagError("invalid_grant", f"{name} is required")
        iat, exp = claims.get("iat"), claims.get("exp")
        if not isinstance(iat, int) or not isinstance(exp, int) or exp <= iat:
            raise WagError("invalid_grant", "iat/exp are invalid")
        if exp - iat > MAX_WAG_TTL_SECONDS:
            raise WagError("invalid_grant", "WAG lifetime exceeds 60 seconds")
        if iat > now + CLOCK_SKEW_SECONDS or exp + CLOCK_SKEW_SECONDS < now:
            raise WagError("invalid_grant", "WAG is not currently valid")
        reg = self._match_registration(claims)
        kid = header.get("kid")
        public_key = reg.keys.get(kid) if isinstance(kid, str) else None
        if public_key is None:
            raise WagError("invalid_grant", "unknown kid for matched registration")
        if not ed25519_verify(public_key, signing_input, signature):
            raise WagError("invalid_grant", "signature verification failed")
        # REHT binding claims are mandatory in this profile.
        for name in ("principal_id", "mandate_id", "resource", "session_id", "session_jkt"):
            if not isinstance(_claim(claims, name), str) or not str(_claim(claims, name)).strip():
                raise WagError("invalid_grant", f"missing REHT binding claim: {name}")
        cnf = claims.get("cnf")
        if not isinstance(cnf, dict) or cnf.get("jkt") != _claim(claims, "session_jkt"):
            raise WagError("invalid_grant", "cnf.jkt does not match session binding")
        self.revocations.check_claims(claims)
        if self.mandate_lookup is not None:
            mandate = self.mandate_lookup(str(_claim(claims, "mandate_id")))
            if mandate is None or mandate.revoked or mandate.expires_at <= now:
                raise WagError("invalid_grant", "mandate unknown, revoked or expired")
            workload_ok = (
                mandate.workload_id == claims["sub"]
                if role == "subject"
                else claims["sub"] in mandate.actor_workload_ids
            )
            if (
                not workload_ok
                or mandate.principal_id != _claim(claims, "principal_id")
                or _claim(claims, "resource") not in mandate.resources
                or not _scope_set(claims.get("scope")) <= mandate.scopes
            ):
                raise WagError("invalid_grant", "WAG exceeds HEIMEL mandate")
        if consume_replay and not self.replay.consume(
            f"wag:{reg.namespace}", str(claims["jti"]), exp, now
        ):
            raise WagError("invalid_grant", "jti replay")
        return VerifiedWag(reg, claims)

    def _issue_access_token(
        self,
        verified: VerifiedWag,
        *,
        resource: str,
        scopes: frozenset[str],
        now: int,
        act: Mapping[str, object] | None = None,
    ) -> dict[str, object]:
        claims = verified.claims
        exp = min(int(claims["exp"]), now + MAX_WAG_TTL_SECONDS)
        if exp <= now:
            raise WagError("invalid_grant", "no token lifetime remains")
        out: dict[str, object] = {
            "iss": self.issuer,
            "sub": claims["sub"],
            "aud": resource,
            "iat": now,
            "exp": exp,
            "jti": secrets.token_urlsafe(24),
            "scope": " ".join(sorted(scopes)),
            "cnf": claims["cnf"],
            CLAIM_PREFIX + "principal_id": _claim(claims, "principal_id"),
            CLAIM_PREFIX + "mandate_id": _claim(claims, "mandate_id"),
            CLAIM_PREFIX + "resource": resource,
            CLAIM_PREFIX + "session_id": _claim(claims, "session_id"),
            CLAIM_PREFIX + "session_jkt": _claim(claims, "session_jkt"),
            CLAIM_PREFIX + "wag_iss": claims["iss"],
        }
        if act is not None:
            out["act"] = dict(act)
        token = encode_jwt(
            {"typ": ACCESS_TOKEN_TYP, "alg": "EdDSA", "kid": self.key_id}, out, self._key
        )
        # Deliberately no refresh_token.
        return {
            "access_token": token,
            "issued_token_type": ACCESS_TOKEN_TYPE,
            "token_type": "Bearer",
            "expires_in": exp - now,
            "scope": " ".join(sorted(scopes)),
        }

    def _attenuate(
        self, verified: VerifiedWag, form: Mapping[str, str]
    ) -> tuple[str, frozenset[str]]:
        resource = form.get("resource") or str(_claim(verified.claims, "resource"))
        if resource != _claim(verified.claims, "resource"):
            raise WagError("invalid_target", "resource cannot change during exchange")
        if verified.registration.allowed_resources and resource not in verified.registration.allowed_resources:
            raise WagError("invalid_target", "resource not allowed for registration")
        requested = _scope_set(form.get("scope")) if form.get("scope") else verified.scopes
        if not requested <= verified.scopes:
            raise WagError("invalid_scope", "scope escalation")
        if verified.registration.allowed_scopes and not requested <= verified.registration.allowed_scopes:
            raise WagError("invalid_scope", "scope not allowed for registration")
        return resource, requested

    def token_endpoint(self, form: Mapping[str, str], *, now: int | None = None) -> dict[str, object]:
        """RFC 7523 JWT-bearer grant carrying a WAG assertion."""
        now = int(time.time()) if now is None else now
        if form.get("grant_type") != JWT_BEARER_GRANT:
            raise WagError("unsupported_grant_type", "expected jwt-bearer grant")
        if not form.get("assertion"):
            raise WagError("invalid_request", "assertion is required")
        if not form.get("resource"):
            raise WagError("invalid_target", "resource indicator is required in REHT profile")
        verified = self.verify_wag(form["assertion"], now=now)
        resource, scopes = self._attenuate(verified, form)
        return self._issue_access_token(verified, resource=resource, scopes=scopes, now=now)

    def verify_access_token(
        self, token: str, *, resource: str, now: int | None = None
    ) -> dict[str, object]:
        now = int(time.time()) if now is None else now
        header, claims, signing_input, signature = decode_jwt_unverified(token)
        if header.get("typ") != ACCESS_TOKEN_TYP or header.get("kid") != self.key_id:
            raise WagError("invalid_grant", "not an access token from this AS")
        if claims.get("iss") != self.issuer or claims.get("aud") != resource:
            raise WagError("invalid_grant", "access token issuer/audience mismatch")
        if _claim(claims, "resource") != resource:
            raise WagError("invalid_grant", "access token resource binding mismatch")
        iat, exp = claims.get("iat"), claims.get("exp")
        if not isinstance(iat, int) or not isinstance(exp, int) or exp - iat > MAX_WAG_TTL_SECONDS:
            raise WagError("invalid_grant", "access token lifetime invalid")
        if iat > now + CLOCK_SKEW_SECONDS or exp + CLOCK_SKEW_SECONDS < now:
            raise WagError("invalid_grant", "access token is not currently valid")
        if not ed25519_verify(self.public_key, signing_input, signature):
            raise WagError("invalid_grant", "access token signature failed")
        self.revocations.check_claims(claims)
        return claims


    def token_exchange(self, form: Mapping[str, str], *, now: int | None = None) -> dict[str, object]:
        """RFC 8693 exchange. Delegation only; impersonation is denied.

        subject_token: WAG (urn:...:wag) for the workload acting for a mandate.
        actor_token:   optional WAG/access token for a distinct acting workload;
                       when present it becomes the RFC 8693 `act` claim and must
                       share mandate, principal, resource and session binding.
        requested_token_type: access_token (default) or wag (re-issued, shorter).
        """
        now = int(time.time()) if now is None else now
        if form.get("grant_type") != TOKEN_EXCHANGE_GRANT:
            raise WagError("unsupported_grant_type", "expected token-exchange grant")
        subject_type = form.get("subject_token_type")
        if subject_type not in {WAG_TOKEN_TYPE, JWT_TOKEN_TYPE} or not form.get("subject_token"):
            raise WagError("invalid_request", "subject_token must be a WAG")
        if bool(form.get("actor_token")) != bool(form.get("actor_token_type")):
            raise WagError("invalid_request", "actor_token and actor_token_type must appear together")
        verified = self.verify_wag(form["subject_token"], now=now)
        resource, scopes = self._attenuate(verified, form)
        act: dict[str, object] | None = None
        if form.get("actor_token"):
            if form["actor_token_type"] not in {WAG_TOKEN_TYPE, JWT_TOKEN_TYPE, ACCESS_TOKEN_TYPE}:
                raise WagError("invalid_request", "unsupported actor_token_type")
            if form["actor_token_type"] == ACCESS_TOKEN_TYPE:
                actor_claims = self.verify_access_token(form["actor_token"], resource=resource, now=now)
                actor_sub = str(actor_claims["sub"])
                actor_iss = str(_claim(actor_claims, "wag_iss") or self.issuer)
            else:
                actor = self.verify_wag(form["actor_token"], now=now, role="actor")
                actor_claims = actor.claims
                actor_sub = actor.workload_id
                actor_iss = str(actor_claims["iss"])
            for name in ("principal_id", "mandate_id", "resource", "session_id", "session_jkt"):
                if _claim(actor_claims, name) != _claim(verified.claims, name):
                    raise WagError("invalid_grant", f"actor {name} binding mismatch")
            act = {"iss": actor_iss, "sub": actor_sub}
        requested_type = form.get("requested_token_type") or ACCESS_TOKEN_TYPE
        if requested_type == ACCESS_TOKEN_TYPE:
            return self._issue_access_token(verified, resource=resource, scopes=scopes, now=now, act=act)
        if requested_type != WAG_TOKEN_TYPE:
            raise WagError("invalid_request", "unsupported requested_token_type")
        # Re-issue a WAG only with attenuation and no lifetime extension.  The
        # internal AS signs with its own key, so this form is for AS-to-AS /
        # gateway hops where this AS is itself a registered WIP downstream.
        claims = dict(verified.claims)
        claims.update(
            {
                "iss": self.issuer,
                "aud": form.get("audience") or self.issuer,
                "iat": now,
                "exp": min(int(claims["exp"]), now + MAX_WAG_TTL_SECONDS),
                "jti": secrets.token_urlsafe(24),
                "scope": " ".join(sorted(scopes)),
            }
        )
        claims.pop("nickname", None)
        if act is not None:
            claims["act"] = act
        token = encode_jwt({"typ": WAG_TYP, "alg": "EdDSA", "kid": self.key_id}, claims, self._key)
        return {
            "access_token": token,
            "issued_token_type": WAG_TOKEN_TYPE,
            "token_type": "N_A",
            "expires_in": int(claims["exp"]) - now,
            "scope": " ".join(sorted(scopes)),
        }


# --- Optional Agentgateway path ---------------------------------------------
class FormSender(Protocol):
    def post_form(self, url: str, form: Mapping[str, str]) -> Mapping[str, object]: ...


@dataclass(frozen=True)
class AgentgatewayExchange:
    """Optional external OAuth exchange through Agentgateway.

    The gateway holds any confidential-client credential (prefer privateKeyJwt);
    the model/workload never receives a permanent API key.  Removing this
    adapter leaves the direct WAG -> internal AS -> JustTP path fully working.
    """

    token_endpoint: str
    sender: FormSender

    def exchange(
        self,
        *,
        subject_token: str,
        resource: str,
        scopes: frozenset[str],
        actor_token: str | None = None,
    ) -> dict[str, object]:
        if urlparse(self.token_endpoint).scheme != "https":
            raise WagError("invalid_request", "Agentgateway token endpoint must use https")
        form = {
            "grant_type": TOKEN_EXCHANGE_GRANT,
            "subject_token": subject_token,
            "subject_token_type": WAG_TOKEN_TYPE,
            "resource": resource,
            "audience": resource,
            "scope": " ".join(sorted(scopes)),
            "requested_token_type": ACCESS_TOKEN_TYPE,
        }
        if actor_token:
            form["actor_token"] = actor_token
            form["actor_token_type"] = WAG_TOKEN_TYPE
        response = dict(self.sender.post_form(self.token_endpoint, form))
        if "refresh_token" in response:
            raise WagError("invalid_grant", "refresh tokens are forbidden in this profile")
        if not isinstance(response.get("access_token"), str):
            raise WagError("invalid_grant", "gateway exchange returned no access token")
        if response.get("issued_token_type") not in {None, ACCESS_TOKEN_TYPE}:
            raise WagError("invalid_grant", "gateway returned unexpected token type")
        granted = _scope_set(response.get("scope")) if response.get("scope") else scopes
        if not granted <= scopes:
            raise WagError("invalid_scope", "gateway granted escalated scope")
        return response

    @staticmethod
    def standalone_config(
        *,
        backend_host: str,
        token_host: str,
        token_path: str,
        audience: str,
        client_id: str,
        signing_key_file: str,
        assertion_audience: str,
        kid: str,
    ) -> str:
        """Agentgateway standalone config: RFC 8693 + privateKeyJwt, no secret."""
        return f"""config: {{}}
binds:
- port: 3000
  listeners:
  - name: default
    protocol: HTTP
    routes:
    - name: justtp-external-oauth
      matches:
      - path:
          pathPrefix: /justtp
      backends:
      - host: {backend_host}
        policies:
          backendAuth:
            oauthTokenExchange:
              host: {token_host}
              path: {token_path}
              grantType: tokenExchange
              audiences: [{audience}]
              resources: [{audience}]
              subjectToken:
                tokenType: {WAG_TOKEN_TYPE}
                source:
                  header:
                    name: x-wag
                    prefix: "Bearer "
              clientAuth:
                method: privateKeyJwt
                clientId: {client_id}
                signingKey: {{file: {signing_key_file}}}
                assertionAudience: {assertion_audience}
                alg: ES256
                kid: {kid}
              policies:
                backendTLS: {{}}
"""


# --- JustTP transport binding ------------------------------------------------
_RAW_CREDENTIAL_KEYS = {
    "api_key", "apikey", "access_token", "refresh_token", "password",
    "secret", "client_secret", "private_key", "assertion", "wag",
}
LEGACY_KINDS = {"state", "artifact"}


def _contains_raw_credentials(value: object) -> bool:
    if isinstance(value, dict):
        return any(
            str(k).strip().lower().replace("-", "_") in _RAW_CREDENTIAL_KEYS
            or _contains_raw_credentials(v)
            for k, v in value.items()
        )
    if isinstance(value, (list, tuple, set)):
        return any(_contains_raw_credentials(v) for v in value)
    return False


@dataclass(frozen=True)
class JustTPEnvelope:
    """Field-for-field compatible with the existing JustTP envelope."""

    envelope_id: str
    principal_id: str
    kind: str
    source: str
    target: str
    payload: Mapping[str, object] = field(default_factory=dict)
    consequence: bool = False
    cnp_binding: str | None = None

    def validate(self) -> None:
        for name in ("envelope_id", "principal_id", "source", "target"):
            if not str(getattr(self, name)).strip():
                raise WagError("invalid_request", f"{name} is required")
        if self.consequence and not self.cnp_binding:
            raise WagError("invalid_request", "consequence envelope requires CNP binding")
        if self.cnp_binding is not None and not self.cnp_binding.startswith("cnp://"):
            raise WagError("invalid_request", "cnp_binding must use cnp://")
        if _contains_raw_credentials(self.payload):
            raise WagError("invalid_request", "envelope payload contains credential material")

    def to_dict(self) -> dict[str, object]:
        return {
            "envelope_id": self.envelope_id,
            "principal_id": self.principal_id,
            "kind": self.kind,
            "source": self.source,
            "target": self.target,
            "payload": dict(self.payload),
            "consequence": self.consequence,
            "cnp_binding": self.cnp_binding,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> "JustTPEnvelope":
        expected = {
            "envelope_id", "principal_id", "kind", "source", "target",
            "payload", "consequence", "cnp_binding",
        }
        if set(value) != expected:
            raise WagError("invalid_request", "legacy envelope must have exactly eight fields")
        envelope = cls(
            envelope_id=str(value["envelope_id"]),
            principal_id=str(value["principal_id"]),
            kind=str(value["kind"]),
            source=str(value["source"]),
            target=str(value["target"]),
            payload=dict(value["payload"]),  # type: ignore[arg-type]
            consequence=bool(value["consequence"]),
            cnp_binding=value["cnp_binding"],  # type: ignore[arg-type]
        )
        envelope.validate()
        return envelope

    @property
    def digest(self) -> str:
        return _digest(self.to_dict())


@dataclass(frozen=True)
class SessionProof:
    """Host-held session key proof; the model never sees the private key."""

    session_id: str
    sequence: int
    signature: str  # base64url Ed25519 over canonical proof bytes

    @staticmethod
    def message(*, session_id: str, sequence: int, envelope_digest: str, access_token_jti: str) -> bytes:
        return _canonical_json(
            {
                "profile": "justtp-wag-session-proof/1",
                "session_id": session_id,
                "sequence": sequence,
                "envelope_digest": envelope_digest,
                "access_token_jti": access_token_jti,
            }
        )

    @classmethod
    def create(
        cls, key: Ed25519KeyPair, *, session_id: str, sequence: int,
        envelope: JustTPEnvelope, access_token_jti: str,
    ) -> "SessionProof":
        signature = key.sign(
            cls.message(
                session_id=session_id, sequence=sequence,
                envelope_digest=envelope.digest, access_token_jti=access_token_jti,
            )
        )
        return cls(session_id, sequence, _b64e(signature))


@dataclass(frozen=True)
class AuthFrame:
    """Separate from the legacy envelope; tokens never enter the payload."""

    access_token: str
    proof: SessionProof
    permit_id: str | None = None
    effect_digest: str | None = None


class JustTPReceiver:
    """Acceptance + signed receipt. Receipt != execution or goal attainment."""

    def __init__(
        self,
        *,
        resource: str,
        authorization_server: AuthorizationServer,
        receipt_key: Ed25519KeyPair,
        receipt_key_id: str,
        permit_lookup: Callable[[str], ExecutionPermit | None] | None = None,
        replay_cache: ReplayCache | None = None,
        allow_legacy: bool = True,
        receiver_id: str | None = None,
        state_store: ReceiverStateStore | None = None,
    ):
        self.resource = resource
        self.as_server = authorization_server
        self._receipt_key = receipt_key
        self.receipt_key_id = receipt_key_id
        self.permit_lookup = permit_lookup
        self.replay = replay_cache or InMemoryReplayCache()
        self.allow_legacy = allow_legacy
        if receiver_id is not None and not receiver_id.strip():
            raise ValueError("receiver_id must not be empty")
        self.receiver_id = receiver_id
        self.state_store: ReceiverStateStore = state_store or InMemoryReceiverState()

    @property
    def receipt_public_key(self) -> bytes:
        return self._receipt_key.public_key

    def _receipt(self, envelope: JustTPEnvelope, status: str, now: int, extra: Mapping[str, object]) -> dict[str, object]:
        receipt: dict[str, object] = {
            "status": status,
            "envelope_id": envelope.envelope_id,
            "envelope_digest": envelope.digest,
            "principal_id": envelope.principal_id,
            "source": envelope.source,
            "target": envelope.target,
            "resource": self.resource,
            "issued_at": now,
            **dict(extra),
        }
        if self.receiver_id is not None:
            receipt["receiver_id"] = self.receiver_id
        receipt["receipt_signature"] = _b64e(
            self._receipt_key.sign(_canonical_json(receipt))
        )
        receipt["receipt_kid"] = self.receipt_key_id
        return receipt

    @staticmethod
    def verify_receipt(receipt: Mapping[str, object], public_key: bytes) -> bool:
        signature = receipt.get("receipt_signature")
        if not isinstance(signature, str):
            return False
        unsigned = {k: v for k, v in receipt.items() if k not in {"receipt_signature", "receipt_kid"}}
        try:
            return ed25519_verify(public_key, _canonical_json(unsigned), _b64d(signature))
        except WagError:
            return False

    @staticmethod
    def _presents_consequence(envelope: JustTPEnvelope, auth: AuthFrame | None) -> bool:
        """Whether the request itself carries a consequence.

        Engagement is derived from the presented material, never
        decided by the sender declared flag: an effect kind, operative
        effect terms in the payload, a CNP binding, or permit material
        in the auth frame each engage the permit gate.  The declared
        flag can engage the gate; its absence can never disengage it.
        """
        if envelope.consequence or envelope.cnp_binding is not None:
            return True
        if envelope.kind == "effect" or "effect" in envelope.payload:
            return True
        return bool(auth is not None and (auth.permit_id or auth.effect_digest))

    def accept(
        self,
        envelope: JustTPEnvelope,
        auth: AuthFrame | None = None,
        *,
        session_public_key: bytes | None = None,
        now: int | None = None,
    ) -> dict[str, object]:
        now = int(time.time()) if now is None else now
        envelope.validate()
        if auth is None:
            # Backward compatibility: exact legacy profile only, never consequence.
            if (
                not self.allow_legacy
                or envelope.kind not in LEGACY_KINDS
                or self._presents_consequence(envelope, None)
            ):
                raise WagError("invalid_grant", "legacy JustTP acceptance is not allowed here")
            if not self.replay.consume("justtp-envelope", envelope.envelope_id, now + 3600, now):
                raise WagError("invalid_grant", "envelope replay")
            return self._receipt(envelope, "accepted", now, {"auth_profile": "legacy"})
        claims = self.as_server.verify_access_token(auth.access_token, resource=self.resource, now=now)
        if envelope.principal_id != _claim(claims, "principal_id"):
            raise WagError("invalid_grant", "principal identity switch")
        if envelope.source != claims.get("sub"):
            raise WagError("invalid_grant", "workload identity switch")
        session_id = str(_claim(claims, "session_id"))
        if auth.proof.session_id != session_id:
            raise WagError("invalid_grant", "session binding mismatch")
        if session_public_key is None or jkt_for_public_key(session_public_key) != _claim(claims, "session_jkt"):
            raise WagError("invalid_grant", "session key does not match cnf.jkt")
        if not self.state_store.bind_session(session_id, str(_claim(claims, "session_jkt"))):
            raise WagError("invalid_grant", "session key changed on reconnect")
        if auth.proof.sequence <= self.state_store.last_sequence(session_id):
            raise WagError("invalid_grant", "session sequence replay/regression")
        message = SessionProof.message(
            session_id=session_id,
            sequence=auth.proof.sequence,
            envelope_digest=envelope.digest,
            access_token_jti=str(claims["jti"]),
        )
        if not ed25519_verify(session_public_key, message, _b64d(auth.proof.signature)):
            raise WagError("invalid_grant", "session proof verification failed")
        if self._presents_consequence(envelope, auth):
            if not auth.permit_id or not auth.effect_digest:
                raise WagError("invalid_grant", "consequence requires Execution Permit + effect digest")
            permit = self.permit_lookup(auth.permit_id) if self.permit_lookup else None
            if permit is None or permit.revoked or permit.permit_id in self.as_server.revocations.permits:
                raise WagError("invalid_grant", "Execution Permit unknown or revoked")
            if permit.expires_at <= now:
                raise WagError("invalid_grant", "Execution Permit expired")
            if (
                permit.mandate_id != _claim(claims, "mandate_id")
                or permit.workload_id != claims.get("sub")
                or permit.resource != self.resource
            ):
                raise WagError("invalid_grant", "Execution Permit binding mismatch")
            # The binding digest is computed here, from the operative
            # effect terms the envelope actually presents, as in VALO
            # composed verification (the permit's action_digest is
            # recomputed from the presented action, and the signed
            # request is bound by its request_digest).  The permit
            # record and the frame's asserted digest must both match
            # the computed value: an asserted digest is verified
            # against the presented terms, never trusted as the
            # binding itself.  A consequence envelope that presents no
            # operative terms cannot be grounded and is denied, never
            # kept as a best effort.
            presented_terms = envelope.payload.get("effect")
            if not isinstance(presented_terms, Mapping):
                raise WagError(
                    "invalid_grant",
                    "consequence envelope presents no operative effect terms",
                )
            presented_digest = _digest(presented_terms)
            if (
                not hmac.compare_digest(permit.effect_digest, presented_digest)
                or not hmac.compare_digest(auth.effect_digest, presented_digest)
            ):
                raise WagError("invalid_grant", "Execution Permit binding mismatch")
            if permit.single_use and not self.replay.consume(
                "execution-permit", permit.permit_id, permit.expires_at, now
            ):
                raise WagError("invalid_grant", "Execution Permit replay")
        if not self.replay.consume("justtp-envelope", envelope.envelope_id, now + 3600, now):
            raise WagError("invalid_grant", "envelope replay")
        if not self.state_store.record_acceptance(
            session_id, str(_claim(claims, "session_jkt")), auth.proof.sequence
        ):
            raise WagError("invalid_grant", "session sequence replay/regression")
        return self._receipt(
            envelope,
            "accepted",
            now,
            {
                "auth_profile": "wag",
                "workload_id": claims["sub"],
                "mandate_id": _claim(claims, "mandate_id"),
                "session_id": session_id,
                "sequence": auth.proof.sequence,
                "permit_id": auth.permit_id,
            },
        )

    def reconnect(
        self,
        *,
        access_token: str,
        session_public_key: bytes,
        now: int | None = None,
    ) -> dict[str, object]:
        """Reconnect requires a fresh token, same session key, no revocation."""
        now = int(time.time()) if now is None else now
        claims = self.as_server.verify_access_token(access_token, resource=self.resource, now=now)
        session_id = str(_claim(claims, "session_id"))
        if jkt_for_public_key(session_public_key) != _claim(claims, "session_jkt"):
            raise WagError("invalid_grant", "reconnect session key mismatch")
        if not self.state_store.bind_session(session_id, str(_claim(claims, "session_jkt"))):
            raise WagError("invalid_grant", "session identity switch on reconnect")
        return {
            "status": "reconnected",
            "session_id": session_id,
            "next_sequence": self.state_store.last_sequence(session_id) + 1,
            "workload_id": claims["sub"],
            "mandate_id": _claim(claims, "mandate_id"),
        }
