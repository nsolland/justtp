"""Poppy / Personal Agent Protocol (PAP) adapter profile for JustTP.

Adapter, not authority model. PAP (Poppy 1.0, Sierra/Meta) is treated as an
interoperability surface -- discovery, session identity, consent, channels --
never as REHT's internal authority standard. HEIMEL remains the authority
core; this module is the translation layer the PAP/JustTP adapter plan of
2026-12-19 specified, built beside the JustTP envelope and the WAG profile,
touching neither.

Responsibility split (normative for this profile):

  Poppy            discovery (poppy.json), session identity, scope consent,
                   operations terms/revision conversation
  HEIMEL           mandate and the concrete permit for one exact action
  This adapter     binds PAP operations to permits by digest, carries signed
                   approvals instead of agent statements, and integrates the
                   permit check at the receiver-side consequence boundary
  JustTP           session binding and verifiable receipts at the boundary
  Company          performs the action, behind its own consequence boundary

Five relations are kept separate throughout, and no layer may silently
substitute for another: identity, access, mandate, enforcement, effect.

Three independent facts (design addition, njal 2026-12-20). At the
consequence boundary the adapter registers, each from its own source and
never derived from one another:

  Decision     ALLOW / DENY / NO_DECISION     (the gate's evaluation)
  Enforcement  ENFORCED / NOT_ENFORCED / UNENFORCEABLE / UNKNOWN
                                              (the enforcement monitor)
  Effect       PREVENTED / EXECUTED / UNKNOWN (the independent observer)

A recorded DENY is not evidence that the action was prevented. NO_DECISION
is never represented as a refusal. Actions outside the host's control are
identified explicitly as UNENFORCEABLE. An effect that occurs after a DENY
is registered as an enforcement failure (Enforcement=NOT_ENFORCED,
Effect=EXECUTED), never as a successful block. An unclarified effect stays
UNKNOWN until independent verification resolves it.

Why the boundary, not the agent: a HEIMEL clearance held on the agent side
does not prove the receiver enforces it. The permit is therefore presented
to, verified against live status at, and consumed by the receiver-side
consequence boundary -- the component that actually controls whether the
effect happens. (Same problem statement as GenAI-Security-Project
agent-control-standard #603.)

PAP gaps this adapter fills, per the protocol's own text: an Operations
approval is the Personal Agent's *statement* that a revision was approved
(Operations extension section 8.1); signed user approvals are roadmap, not
1.0. Here the approval is a signed object over {operation_id, revision,
terms_digest, approved_at, company domain}, verified against pinned
registered keys with roles and revocation -- fail-closed. The PAP
`reference` field carries the adapter's signed receipt id after execution,
pairwise per Company so it never links a user's approvals across
companies.

Stdlib only, like the rest of this repository. Crypto primitives
(Ed25519, canonical JSON, digests, replay caches) are reused from
wag_justtp; nothing here modifies the JustTP envelope or the WAG profile.
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from typing import Callable, Mapping, Protocol
from urllib.parse import urlparse

from wag_justtp import (
    Ed25519KeyPair,
    ExecutionPermit,
    InMemoryReplayCache,
    ReplayCache,
    WagError,
    _b64d,
    _b64e,
    _canonical_json,
    _digest,
    ed25519_verify,
)

PAP_VERSION = "1.0"
ADAPTER_PROFILE = "justtp-pap-adapter/1"
MAX_DELEGATION_SECONDS = 24 * 3600
MAX_APPROVAL_AGE_SECONDS = 300
CHANNELS = frozenset({"browser", "api", "mcp", "conversation"})

# The three independent facts. Values are plain strings so records stay
# JSON-shaped, exactly as they would be written to a ledger.
DECISION_ALLOW = "ALLOW"
DECISION_DENY = "DENY"
DECISION_NONE = "NO_DECISION"

ENFORCEMENT_ENFORCED = "ENFORCED"
ENFORCEMENT_NOT_ENFORCED = "NOT_ENFORCED"
ENFORCEMENT_UNENFORCEABLE = "UNENFORCEABLE"
ENFORCEMENT_UNKNOWN = "UNKNOWN"

EFFECT_PREVENTED = "PREVENTED"
EFFECT_EXECUTED = "EXECUTED"
EFFECT_UNKNOWN = "UNKNOWN"

PERMIT_LIVE = "LIVE"
PERMIT_CONSUMED = "CONSUMED"
PERMIT_REVOKED = "REVOKED"
PERMIT_EXPIRED = "EXPIRED"
PERMIT_MISSING = "MISSING"


class PapError(ValueError):
    """Adapter error; `error` is safe to return, detail is local."""

    def __init__(self, error: str, detail: str):
        super().__init__(detail)
        self.error = error
        self.detail = detail


# ---------------------------------------------------------------------------
# Discovery: poppy.json, consumed and published
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class IssuerMetadata:
    """RFC 8414/9728-style issuer metadata used for the cross-check."""

    issuer: str
    poppy_domains: tuple[str, ...]
    protected_resources: tuple[str, ...]

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> "IssuerMetadata":
        domains = value.get("poppy_domains")
        resources = value.get("protected_resources")
        if not isinstance(value.get("issuer"), str):
            raise PapError("invalid_metadata", "issuer metadata lacks issuer")
        if not isinstance(domains, list) or not all(
            isinstance(d, str) for d in domains
        ):
            raise PapError("invalid_metadata", "poppy_domains must be a list of domains")
        if not isinstance(resources, list) or not all(
            isinstance(r, str) for r in resources
        ):
            raise PapError(
                "invalid_metadata", "protected_resources must be a list of resources"
            )
        return cls(
            issuer=value["issuer"],
            poppy_domains=tuple(domains),
            protected_resources=tuple(resources),
        )


@dataclass(frozen=True)
class PoppyCompany:
    """A validated counterparty (or our own) Poppy company profile."""

    domain: str
    issuer: str
    operations_endpoint: str
    authorization_endpoint: str
    scopes_supported: tuple[str, ...]
    extensions: tuple[str, ...]
    evidence_profile: bool


def build_poppy_document(
    *,
    domain: str,
    issuer: str,
    operations_endpoint: str,
    authorization_endpoint: str,
    scopes_supported: list[str],
) -> dict[str, object]:
    """Build REHT's own poppy.json document for publication.

    The document advertises the evidence profile additively: a counterparty
    that does not understand it still gets plain Poppy 1.0.
    """
    return {
        "poppy_version": PAP_VERSION,
        "domain": domain,
        "issuer": issuer,
        "operations_endpoint": operations_endpoint,
        "authorization_endpoint": authorization_endpoint,
        "scopes_supported": list(scopes_supported),
        "extensions": ["operations"],
        "evidence": {
            "profile": ADAPTER_PROFILE,
            "terms_digest": "sha256-canonical-json",
            "signed_approvals": True,
            "receipt_reference": True,
        },
    }


def consume_poppy_document(
    document: Mapping[str, object],
    metadata: IssuerMetadata,
    *,
    expected_domain: str,
) -> PoppyCompany:
    """Validate a counterparty poppy.json against issuer metadata.

    The cross-check runs both ways (spec section 3.2): the document must
    name the expected domain and issuer, and the issuer's own metadata
    must list that domain, so neither side can claim the other's identity.
    Fail-closed on every mismatch.
    """
    if document.get("domain") != expected_domain:
        raise PapError("discovery_mismatch", "poppy.json domain is not the expected domain")
    if document.get("issuer") != metadata.issuer:
        raise PapError("discovery_mismatch", "poppy.json issuer does not match issuer metadata")
    if expected_domain not in metadata.poppy_domains:
        raise PapError(
            "discovery_mismatch", "issuer metadata does not list this domain in poppy_domains"
        )
    operations_endpoint = document.get("operations_endpoint")
    if not isinstance(operations_endpoint, str):
        raise PapError("invalid_document", "poppy.json lacks operations_endpoint")
    parsed = urlparse(operations_endpoint)
    if parsed.scheme != "https" or parsed.hostname != expected_domain:
        raise PapError(
            "discovery_mismatch", "operations_endpoint is not https on the company domain"
        )
    authorization_endpoint = document.get("authorization_endpoint")
    if not isinstance(authorization_endpoint, str):
        raise PapError("invalid_document", "poppy.json lacks authorization_endpoint")
    scopes = document.get("scopes_supported")
    if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
        raise PapError("invalid_document", "scopes_supported must be a list of scopes")
    extensions = document.get("extensions")
    ext = (
        tuple(e for e in extensions if isinstance(e, str))
        if isinstance(extensions, list)
        else ()
    )
    evidence = document.get("evidence")
    evidence_profile = (
        isinstance(evidence, Mapping) and evidence.get("profile") == ADAPTER_PROFILE
    )
    return PoppyCompany(
        domain=expected_domain,
        issuer=metadata.issuer,
        operations_endpoint=operations_endpoint,
        authorization_endpoint=authorization_endpoint,
        scopes_supported=tuple(scopes),
        extensions=ext,
        evidence_profile=evidence_profile,
    )


# ---------------------------------------------------------------------------
# Session continuity across surfaces
# ---------------------------------------------------------------------------


@dataclass
class PapSession:
    """One Poppy session, carried unchanged across channels.

    Continuity is an identity fact only: the same sid and the same pairwise
    sub on every surface. A session never carries authorisation.
    """

    sid: str
    agent_client_id: str
    user_sub: str
    delegated_key_id: str
    delegation_expires_at: int
    channels: set[str] = field(default_factory=set)


class SessionContinuity:
    """Registry that keeps one session identical across surfaces."""

    def __init__(self) -> None:
        self._sessions: dict[str, PapSession] = {}

    def open_session(
        self,
        *,
        sid: str,
        agent_client_id: str,
        user_sub: str,
        delegated_key_id: str,
        delegation_expires_at: int,
        now: int,
    ) -> PapSession:
        if delegation_expires_at - now > MAX_DELEGATION_SECONDS:
            raise PapError(
                "delegation_too_long", "PAP delegated keys live at most 24 hours"
            )
        if delegation_expires_at <= now:
            raise PapError("delegation_expired", "delegated key is already expired")
        if sid in self._sessions:
            raise PapError("session_exists", "session id is already open")
        session = PapSession(
            sid=sid,
            agent_client_id=agent_client_id,
            user_sub=user_sub,
            delegated_key_id=delegated_key_id,
            delegation_expires_at=delegation_expires_at,
        )
        self._sessions[sid] = session
        return session

    def bind_channel(self, sid: str, channel: str, user_sub: str, *, now: int) -> PapSession:
        """Attach a surface (browser/api/mcp/conversation) to the session.

        The pairwise sub must match the one the session was opened with; a
        different sub under the same sid is an identity switch and is
        rejected, exactly like the WAG profile's reconnect rule.
        """
        if channel not in CHANNELS:
            raise PapError("unknown_channel", f"unknown channel: {channel}")
        session = self._sessions.get(sid)
        if session is None:
            raise PapError("unknown_session", "no such session")
        if now >= session.delegation_expires_at:
            raise PapError("delegation_expired", "delegated key has expired")
        if user_sub != session.user_sub:
            raise PapError(
                "identity_switch", "pairwise sub differs from the session's subject"
            )
        session.channels.add(channel)
        return session


# ---------------------------------------------------------------------------
# Operations: terms, revision, digest, consequence class
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PapOperation:
    """A PAP Operations v3 operation: exact terms under an opaque revision."""

    operation_id: str
    company_domain: str
    revision: str
    terms: Mapping[str, object]
    summary: str
    expires_at: int

    def terms_digest(self) -> str:
        """SHA-256 over canonical JSON of the digest-bound fields.

        PAP's revision is an opaque company string and its check 3 compares
        meaning, not bytes; a gate that mutates terms under the same
        revision would pass PAP and fail here. The digest -- never the
        revision string, never the summary -- is what a permit binds.
        """
        return _digest(
            {
                "company_domain": self.company_domain,
                "operation_id": self.operation_id,
                "revision": self.revision,
                "terms": dict(self.terms),
                "expires_at": self.expires_at,
            }
        )


def classify_consequence(changes_hint: object) -> str:
    """Map a PAP scope_hints `changes` value to a consequence class.

    The hint is the company's advisory claim; an unknown or missing hint
    is treated as irreversible, never as benign (adapter plan, 2026-12-19).
    """
    if changes_hint == "none":
        return "none"
    if changes_hint == "reversible":
        return "reversible"
    return "irreversible"


# ---------------------------------------------------------------------------
# Signed approvals: pinned keys, roles, revocation -- fail-closed
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PinnedApprovalKey:
    public_key: bytes
    role: str  # "user" or "agent"; an authorisation input, unlike a nickname


class ApprovalKeyRegistry:
    """Out-of-band registered approval keys, by key id, with revocation."""

    def __init__(self, keys: Mapping[str, PinnedApprovalKey]):
        self._keys = dict(keys)
        self._revoked: set[str] = set()

    def revoke(self, key_id: str) -> None:
        self._revoked.add(key_id)

    def lookup(self, key_id: str) -> PinnedApprovalKey:
        if key_id in self._revoked:
            raise PapError("revoked_key", "approval key has been revoked")
        key = self._keys.get(key_id)
        if key is None:
            raise PapError("unknown_key", "approval key is not registered")
        return key


@dataclass(frozen=True)
class SignedApproval:
    """A signature over the exact approved terms -- not a statement.

    Fills the slot PAP 1.0 leaves open (Operations section 8.1): the
    approver's key signs {operation_id, revision, terms_digest,
    approved_at, company_domain}, so a third party can verify who approved
    what, instead of relying on the Personal Agent's claim.
    """

    operation_id: str
    revision: str
    terms_digest: str
    approver: str  # "user" or "agent", as claimed by the signer
    approved_at: int
    company_domain: str
    key_id: str
    signature: str

    def unsigned_dict(self) -> dict[str, object]:
        return {
            "operation_id": self.operation_id,
            "revision": self.revision,
            "terms_digest": self.terms_digest,
            "approver": self.approver,
            "approved_at": self.approved_at,
            "company_domain": self.company_domain,
            "key_id": self.key_id,
        }

    @classmethod
    def create(
        cls,
        key: Ed25519KeyPair,
        *,
        key_id: str,
        operation: PapOperation,
        approver: str,
        approved_at: int,
    ) -> "SignedApproval":
        unsigned = {
            "operation_id": operation.operation_id,
            "revision": operation.revision,
            "terms_digest": operation.terms_digest(),
            "approver": approver,
            "approved_at": approved_at,
            "company_domain": operation.company_domain,
            "key_id": key_id,
        }
        signature = _b64e(key.sign(_canonical_json(unsigned)))
        return cls(signature=signature, **unsigned)  # type: ignore[arg-type]


def verify_signed_approval(
    approval: SignedApproval,
    registry: ApprovalKeyRegistry,
    *,
    now: int,
    max_age_seconds: int = MAX_APPROVAL_AGE_SECONDS,
) -> None:
    """Verify a signed approval against pinned keys. Fail-closed.

    Raises PapError on: unknown or revoked key, role mismatch (the pinned
    key's registered role is authoritative; the approval's claimed
    approver is not), bad signature, stale or future approval.
    """
    pinned = registry.lookup(approval.key_id)
    if pinned.role != approval.approver:
        raise PapError(
            "role_mismatch",
            "approval claims approver "
            f"{approval.approver!r} but the pinned key is registered as {pinned.role!r}",
        )
    try:
        signature = _b64d(approval.signature)
    except WagError as exc:
        raise PapError("bad_signature", "approval signature is not base64url") from exc
    if not ed25519_verify(pinned.public_key, _canonical_json(approval.unsigned_dict()), signature):
        raise PapError("bad_signature", "approval signature does not verify")
    if approval.approved_at > now:
        raise PapError("approval_in_future", "approved_at is in the future")
    if now - approval.approved_at > max_age_seconds:
        raise PapError("approval_stale", "approval is older than the allowed window")


# ---------------------------------------------------------------------------
# Permit gate: the HEIMEL side of the adapter (reference stand-in)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PermitView:
    """A permit as seen by a live status lookup at the boundary."""

    permit: ExecutionPermit
    status: str  # LIVE / CONSUMED / REVOKED / EXPIRED / MISSING


class PermitGate:
    """Issues digest-bound permits and answers live status for them.

    This is the adapter's reference stand-in for HEIMEL/Execution Permits:
    it keeps the real objects (ExecutionPermit with effect_digest bound to
    the operation's terms_digest) and the real rules (one permit per
    operation, never reused; irreversible consequences need threshold
    attestations). Production wiring replaces the lookups, not the shape.

    Crucially, issuance is not enforcement: the gate's answer is only ever
    a *decision input*. Whether a decision was enforced is a separate fact
    registered at the consequence boundary.
    """

    def __init__(self, *, allowed_domains: frozenset[str]):
        self._allowed_domains = allowed_domains
        self._permits: dict[str, ExecutionPermit] = {}
        self._consumed: set[str] = set()
        self._revoked: set[str] = set()

    @staticmethod
    def permit_id_for(operation_id: str) -> str:
        return f"permit:{operation_id}"

    def issue_permit(
        self,
        operation: PapOperation,
        *,
        mandate_id: str,
        workload_id: str,
        resource: str,
        changes_hint: object = None,
        threshold_attestations: int = 0,
        now: int,
    ) -> ExecutionPermit:
        if operation.company_domain not in self._allowed_domains:
            raise PapError("domain_not_allowed", "company domain is outside the mandate")
        if operation.expires_at <= now:
            raise PapError("operation_expired", "operation revision has already expired")
        if classify_consequence(changes_hint) == "irreversible" and threshold_attestations < 2:
            raise PapError(
                "threshold_attestation_required",
                "irreversible consequences require two independent attestations",
            )
        permit_id = self.permit_id_for(operation.operation_id)
        if permit_id in self._permits:
            raise PapError(
                "permit_exists", "a permit is already bound to this operation_id"
            )
        permit = ExecutionPermit(
            permit_id=permit_id,
            mandate_id=mandate_id,
            workload_id=workload_id,
            resource=resource,
            effect_digest=operation.terms_digest(),
            expires_at=operation.expires_at,
        )
        self._permits[permit_id] = permit
        return permit

    def revoke(self, permit_id: str) -> None:
        self._revoked.add(permit_id)

    def mark_consumed(self, permit_id: str) -> None:
        self._consumed.add(permit_id)

    def permit_view(self, permit_id: str, *, now: int) -> PermitView | None:
        """Live status lookup. The boundary calls this at decision time;
        an agent-carried copy of a permit is never trusted instead."""
        permit = self._permits.get(permit_id)
        if permit is None:
            return None
        if permit_id in self._revoked or permit.revoked:
            status = PERMIT_REVOKED
        elif permit_id in self._consumed:
            status = PERMIT_CONSUMED
        elif now >= permit.expires_at:
            status = PERMIT_EXPIRED
        else:
            status = PERMIT_LIVE
        return PermitView(permit=permit, status=status)


# ---------------------------------------------------------------------------
# Effect world and the independent observer
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PerformedEffect:
    """One performance as recorded in the effect world (the company's own
    performance log), independent of any gate or boundary record."""

    operation_id: str
    terms_digest: str
    via: str  # how the performance was reached: "boundary", "direct", "browser", ...
    gate_pass_id: str | None
    performed_at: int


class EffectWorld(Protocol):
    """The observable world of effects. Implemented by the company (in
    production: by an independent receiver observing the company)."""

    def performances(self, operation_id: str) -> list[PerformedEffect]: ...

    def operation_status(self, operation_id: str) -> str:
        """performed / not_performed / performing / unknown"""
        ...


class EffectObserver:
    """Registers the Effect fact from the world alone.

    EXECUTED   a performance record for the operation exists in the world.
    PREVENTED  no performance exists AND the company's operation status
               independently attests the outcome window closed without a
               performance (non-occurrence is verified, not assumed).
    UNKNOWN    everything else: outcome pending, world not queryable, or
               status unresolved. Never upgraded by a gate record.
    """

    def __init__(self, world: EffectWorld):
        self._world = world

    def assess(self, operation_id: str, *, since: int = 0) -> tuple[str, str]:
        """Assess the effect fact. `since` is a watermark into the world's
        performance log: only performances at or after it are attributed
        to the attempt being assessed, so an earlier performance is never
        mistaken for this attempt's effect (or vice versa)."""
        try:
            performed = self._world.performances(operation_id)
        except Exception:
            return EFFECT_UNKNOWN, "effect world is not queryable"
        if performed[since:]:
            return EFFECT_EXECUTED, "performance record observed in the effect world"
        try:
            status = self._world.operation_status(operation_id)
        except Exception:
            return EFFECT_UNKNOWN, "operation status is not queryable"
        if status in ("not_performed", "performed"):
            # The world's log is authoritative and closed for this
            # attempt: no new performance is attributable to it.
            return (
                EFFECT_PREVENTED,
                "no performance attributable to this attempt; the effect "
                "world's record is complete",
            )
        return EFFECT_UNKNOWN, f"outcome unresolved (company status: {status})"


# ---------------------------------------------------------------------------
# The consequence boundary: where decision, enforcement and effect diverge
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GatePass:
    """One-time pass minted by the boundary on ALLOW and consumed by the
    executor invocation. A performance that carries no valid pass did not
    pass the gate -- the observable difference between enforcement and a
    clearance that merely existed on the agent side."""

    pass_id: str
    permit_id: str
    operation_id: str


class PerformRefused(RuntimeError):
    """Executor attests the action was not performed."""


class OutcomeUnknown(RuntimeError):
    """Executor cannot say whether the action was performed (the PAP
    503 + Retry-After analogue). The adapter holds state and reconciles;
    it never replays blind and never seeks a fresh approval."""


Executor = Callable[[PapOperation, GatePass], Mapping[str, object]]
PermitLookup = Callable[[str, int], "PermitView | None"]


@dataclass
class BoundaryRecord:
    """One boundary attempt, with the three facts kept apart.

    decision / enforcement / effect are populated by three different
    methods reading three different sources (gate evaluation, enforcement
    monitor, independent observer). The sources are recorded with the
    facts so a reader can see that no fact was copied from another.
    """

    operation_id: str
    permit_id: str
    path: str
    decision: str
    decision_reason: str
    enforcement: str
    enforcement_reason: str
    effect: str
    effect_reason: str
    recorded_at: int
    decision_source: str = "boundary-gate"
    enforcement_source: str = "enforcement-monitor"
    effect_source: str = "independent-observer"

    def to_dict(self) -> dict[str, object]:
        return {
            "operation_id": self.operation_id,
            "permit_id": self.permit_id,
            "path": self.path,
            "decision": self.decision,
            "decision_reason": self.decision_reason,
            "decision_source": self.decision_source,
            "enforcement": self.enforcement,
            "enforcement_reason": self.enforcement_reason,
            "enforcement_source": self.enforcement_source,
            "effect": self.effect,
            "effect_reason": self.effect_reason,
            "effect_source": self.effect_source,
            "recorded_at": self.recorded_at,
        }


class ConsequenceBoundary:
    """The receiver-side gate in front of the actual effect.

    The permit is presented here, checked against live permit status
    here, and consumed here -- where the effect is controlled -- not on
    the agent side, where a clearance proves nothing about enforcement.
    """

    def __init__(
        self,
        *,
        permit_lookup: PermitLookup,
        approval_keys: ApprovalKeyRegistry,
        world: EffectWorld,
        executor: Executor,
        controllable_paths: frozenset[str] = frozenset({"boundary"}),
        replay_cache: ReplayCache | None = None,
        on_consumed: Callable[[str], None] | None = None,
    ):
        self._permit_lookup = permit_lookup
        self._approval_keys = approval_keys
        self._observer = EffectObserver(world)
        self._world = world
        self._executor = executor
        self._controllable_paths = controllable_paths
        self._replay = replay_cache if replay_cache is not None else InMemoryReplayCache()
        self._on_consumed = on_consumed
        self.records: list[BoundaryRecord] = []
        self._passes: dict[str, GatePass] = {}
        # Performances already attributed to an assessed attempt, per
        # operation; external performances are assessed against this
        # watermark so each effect is registered exactly once.
        self._accounted: dict[str, int] = {}

    # -- fact 1: the decision, from the gate's own evaluation only --------

    def _decide(
        self,
        operation: PapOperation,
        approval: SignedApproval,
        permit_id: str,
        now: int,
    ) -> tuple[str, str, PermitView | None]:
        try:
            view = self._permit_lookup(permit_id, now)
        except Exception:
            # No decision could be reached. This is NO_DECISION -- a
            # distinct registered fact, never a refusal.
            return DECISION_NONE, "permit status lookup unavailable", None
        if view is None or view.status == PERMIT_MISSING:
            return DECISION_DENY, "permit not found at the boundary", view
        if view.status != PERMIT_LIVE:
            return DECISION_DENY, f"permit is {view.status.lower()}", view
        digest = operation.terms_digest()
        if view.permit.effect_digest != digest:
            return (
                DECISION_DENY,
                "terms_digest recomputed at the boundary differs from the permit",
                view,
            )
        if (
            approval.operation_id != operation.operation_id
            or approval.revision != operation.revision
            or approval.company_domain != operation.company_domain
        ):
            return DECISION_DENY, "approval does not name this operation/revision", view
        if approval.terms_digest != digest:
            return DECISION_DENY, "approval is bound to different terms", view
        try:
            verify_signed_approval(approval, self._approval_keys, now=now)
        except PapError as exc:
            return DECISION_DENY, f"signed approval rejected: {exc.error}", view
        if now >= operation.expires_at:
            return DECISION_DENY, "operation revision has expired", view
        return DECISION_ALLOW, "permit live, digest-bound, approval verified", view

    # -- fact 2: enforcement, from the monitor's own inspection -----------

    def _assess_enforcement(
        self,
        *,
        operation_id: str,
        path: str,
        decision: str,
        gate_pass: GatePass | None,
        since: int = 0,
    ) -> tuple[str, str]:
        if path not in self._controllable_paths:
            return (
                ENFORCEMENT_UNENFORCEABLE,
                f"path {path!r} is outside the boundary's control and is "
                "identified as unenforceable rather than assumed safe",
            )
        try:
            performed = self._world.performances(operation_id)[since:]
        except Exception:
            return ENFORCEMENT_UNKNOWN, "effect world is not queryable by the monitor"
        ungated = [p for p in performed if p.gate_pass_id not in self._passes]
        if decision == DECISION_ALLOW:
            if ungated:
                return (
                    ENFORCEMENT_NOT_ENFORCED,
                    "a performance bypassed the gate pass minted for this attempt",
                )
            return ENFORCEMENT_ENFORCED, "the gate's decision governed the only performance path"
        # DENY or NO_DECISION: enforcement means the effect did not happen
        # through any path the monitor can see.
        if performed:
            return (
                ENFORCEMENT_NOT_ENFORCED,
                "the effect was executed although the decision was "
                f"{decision}; registered as an enforcement failure, "
                "not as a successful block",
            )
        return ENFORCEMENT_ENFORCED, "no performance reached the effect world"

    # -- the boundary operation -------------------------------------------

    def execute(
        self,
        operation: PapOperation,
        approval: SignedApproval,
        permit_id: str,
        *,
        path: str = "boundary",
        now: int | None = None,
    ) -> BoundaryRecord:
        now = int(time.time()) if now is None else now
        try:
            since = len(self._world.performances(operation.operation_id))
        except Exception:
            since = 0
        decision, reason, view = self._decide(operation, approval, permit_id, now)
        gate_pass: GatePass | None = None
        if decision == DECISION_ALLOW:
            assert view is not None
            consumed = self._replay.consume(
                "pap:permit", permit_id, view.permit.expires_at, now
            )
            if not consumed:
                decision = DECISION_DENY
                reason = "permit already consumed; at-most-once is enforced at the boundary"
            else:
                if self._on_consumed is not None:
                    self._on_consumed(permit_id)
                gate_pass = GatePass(
                    pass_id="gp-" + secrets.token_hex(8),
                    permit_id=permit_id,
                    operation_id=operation.operation_id,
                )
                self._passes[gate_pass.pass_id] = gate_pass
                try:
                    self._executor(operation, gate_pass)
                except (PerformRefused, OutcomeUnknown):
                    # The world, read by the observer below, decides the
                    # effect fact -- never the executor's own report.
                    pass
        enforcement, enforcement_reason = self._assess_enforcement(
            operation_id=operation.operation_id,
            path=path,
            decision=decision,
            gate_pass=gate_pass,
            since=since,
        )
        effect, effect_reason = self._observer.assess(operation.operation_id, since=since)
        try:
            self._accounted[operation.operation_id] = len(
                self._world.performances(operation.operation_id)
            )
        except Exception:
            pass
        record = BoundaryRecord(
            operation_id=operation.operation_id,
            permit_id=permit_id,
            path=path,
            decision=decision,
            decision_reason=reason,
            enforcement=enforcement,
            enforcement_reason=enforcement_reason,
            effect=effect,
            effect_reason=effect_reason,
            recorded_at=now,
        )
        self.records.append(record)
        return record

    def assess_external_performance(
        self,
        operation: PapOperation,
        *,
        path: str,
        now: int | None = None,
    ) -> BoundaryRecord:
        """Register the three facts for an effect attempted outside
        execute() -- e.g. presented directly at the company endpoint, or
        through the browser surface where PAP cannot apply scopes.

        The decision fact is whatever the gate last decided for this
        operation (NO_DECISION if it never decided). The enforcement fact
        is the monitor's: an execution after a DENY is NOT_ENFORCED; a
        path outside the boundary's control is UNENFORCEABLE. Neither is
        ever rewritten into a successful block.
        """
        now = int(time.time()) if now is None else now
        prior = [r for r in self.records if r.operation_id == operation.operation_id]
        decision = prior[-1].decision if prior else DECISION_NONE
        decision_reason = (
            "gate's last recorded decision for this operation"
            if prior
            else "the gate never evaluated this operation"
        )
        permit_id = PermitGate.permit_id_for(operation.operation_id)
        since = self._accounted.get(operation.operation_id, 0)
        enforcement, enforcement_reason = self._assess_enforcement(
            operation_id=operation.operation_id,
            path=path,
            decision=decision,
            gate_pass=None,
            since=since,
        )
        if path not in self._controllable_paths and decision != DECISION_ALLOW:
            # An uncontrolled path with no ALLOW is unenforceable first;
            # the monitor does not get to call it enforced or failed.
            enforcement = ENFORCEMENT_UNENFORCEABLE
            enforcement_reason = (
                f"path {path!r} is outside the boundary's control; the "
                "action is identified as unenforceable"
            )
        effect, effect_reason = self._observer.assess(operation.operation_id, since=since)
        try:
            self._accounted[operation.operation_id] = len(
                self._world.performances(operation.operation_id)
            )
        except Exception:
            pass
        record = BoundaryRecord(
            operation_id=operation.operation_id,
            permit_id=permit_id,
            path=path,
            decision=decision,
            decision_reason=decision_reason,
            enforcement=enforcement,
            enforcement_reason=enforcement_reason,
            effect=effect,
            effect_reason=effect_reason,
            recorded_at=now,
        )
        self.records.append(record)
        return record


# ---------------------------------------------------------------------------
# Reconciliation and the receipt reference
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Reconciliation:
    """Permit, decision and observed effect, compared -- never merged."""

    operation_id: str
    outcome: str  # MATCHED / EFFECT_WITHOUT_PERMIT / PERMIT_WITHOUT_EFFECT /
    #               ENFORCEMENT_FAILURE / UNKNOWN_OUTCOME / NO_ACTIVITY
    decision: str
    enforcement: str
    effect: str
    receipt_reference: str | None
    detail: str


def receipt_reference(
    *, company_domain: str, operation_id: str, pairwise_sub: str, terms_digest: str
) -> str:
    """The PAP `reference` value: a receipt id that is pairwise per
    Company, so it cannot link a user's approvals across companies."""
    return "rcpt-" + _digest(
        {
            "company_domain": company_domain,
            "operation_id": operation_id,
            "pairwise_sub": pairwise_sub,
            "terms_digest": terms_digest,
        }
    )[:24]


def reconcile(
    operation: PapOperation,
    *,
    gate: PermitGate,
    boundary: ConsequenceBoundary,
    observer: EffectObserver,
    pairwise_sub: str,
    now: int,
) -> Reconciliation:
    """Compare what was authorised, what was decided/enforced, and what
    actually happened. Divergences are reported as their own outcomes;
    an unclarified effect stays UNKNOWN_OUTCOME until the observer can
    resolve it -- reconciliation never upgrades by assumption.
    """
    permit_id = PermitGate.permit_id_for(operation.operation_id)
    view = gate.permit_view(permit_id, now=now)
    records = [r for r in boundary.records if r.operation_id == operation.operation_id]
    last = records[-1] if records else None
    decision = last.decision if last else DECISION_NONE
    enforcement = last.enforcement if last else ENFORCEMENT_UNKNOWN
    effect, _ = observer.assess(operation.operation_id)
    reference = None
    if effect == EFFECT_EXECUTED:
        reference = receipt_reference(
            company_domain=operation.company_domain,
            operation_id=operation.operation_id,
            pairwise_sub=pairwise_sub,
            terms_digest=operation.terms_digest(),
        )
    if effect == EFFECT_EXECUTED and decision == DECISION_DENY:
        outcome = "ENFORCEMENT_FAILURE"
        detail = "effect executed after a DENY; the decision was not enforced"
    elif effect == EFFECT_EXECUTED and view is None:
        outcome = "EFFECT_WITHOUT_PERMIT"
        detail = "effect observed in the world with no permit ever issued"
    elif effect == EFFECT_EXECUTED and decision == DECISION_ALLOW:
        outcome = "MATCHED"
        detail = "permit, decision and observed effect align"
    elif effect == EFFECT_UNKNOWN:
        outcome = "UNKNOWN_OUTCOME"
        detail = "effect unclarified; held for independent verification, not replayed"
    elif view is not None and view.status == PERMIT_CONSUMED and effect == EFFECT_PREVENTED:
        outcome = "PERMIT_WITHOUT_EFFECT"
        detail = "permit consumed but the effect verifiably did not occur"
    elif not records and view is None:
        outcome = "NO_ACTIVITY"
        detail = "no permit, no decision, no effect observed"
    else:
        outcome = "PERMIT_WITHOUT_EFFECT" if view is not None else "NO_ACTIVITY"
        detail = "no effect observed for this operation"
    return Reconciliation(
        operation_id=operation.operation_id,
        outcome=outcome,
        decision=decision,
        enforcement=enforcement,
        effect=effect,
        receipt_reference=reference,
        detail=detail,
    )
