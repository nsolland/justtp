"""Test kit for the PAP adapter suites: a mock Poppy Company plus a stack
builder wiring company, permit gate, key registry and consequence boundary
together the way the adapter plan prescribes.

The mock implements Operations v3 semantics honestly, including the two
holes the adapter exists to expose:

* `present_direct` is the vanilla Poppy company endpoint: it acts on the
  agent's approval *statement*. Whether it also checks for a gate pass is
  the company's own choice (`enforce_gate`) -- a receiver that does not
  check is exactly the ACS #603 failure mode.
* `perform_via_browser` is the website surface where PAP itself admits
  scopes often cannot be applied (spec section 6): a logged-in browser
  gets the account's full access. No boundary controls this path.

Deterministic keys throughout (the composed_chain pattern in this repo).
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from justtp_pap import (  # noqa: E402
    ApprovalKeyRegistry,
    ConsequenceBoundary,
    GatePass,
    PapOperation,
    PerformedEffect,
    PerformRefused,
    OutcomeUnknown,
    PermitGate,
    PinnedApprovalKey,
    SessionContinuity,
)
from wag_justtp import Ed25519KeyPair, SqliteReplayCache  # noqa: E402

NOW = 1_800_000_000
DOMAIN = "shop.example"
RESOURCE = "https://shop.example/resource/main"
USER_SUB = "pairwise-sub-1"


class MockCompany:
    """A Poppy company: issues operations, performs them, keeps the books.

    The observable effect world (what an independent observer can see) is
    kept separate from internal truth: an outcome reported as unknown is
    not observable until `resolve_outcome` publishes what actually
    happened -- which is why the adapter must hold UNKNOWN until then.
    """

    def __init__(self, domain: str = DOMAIN, *, enforce_gate: bool = True):
        self.domain = domain
        self.enforce_gate = enforce_gate
        self.now = NOW
        self.outcome_mode = "normal"  # normal / refuse / unknown_performed / unknown_not_performed
        self._counter = 0
        self._operations: dict[str, PapOperation] = {}
        self._revisions: dict[str, int] = {}
        self._observable: list[PerformedEffect] = []
        self._truth: list[PerformedEffect] = []
        self._pending_unknown: set[str] = set()

    # -- Operations conversation ------------------------------------------

    def create_operation(
        self, terms: dict, *, ttl: int = 600, summary: str = "operation"
    ) -> PapOperation:
        self._counter += 1
        operation_id = f"op-{self._counter}"
        self._revisions[operation_id] = 1
        operation = PapOperation(
            operation_id=operation_id,
            company_domain=self.domain,
            revision="r1",
            terms=dict(terms),
            summary=summary,
            expires_at=self.now + ttl,
        )
        self._operations[operation_id] = operation
        return operation

    def revise(self, operation_id: str, new_terms: dict, *, ttl: int = 600) -> PapOperation:
        """A legitimate terms change: the revision string moves."""
        self._revisions[operation_id] += 1
        previous = self._operations[operation_id]
        operation = PapOperation(
            operation_id=operation_id,
            company_domain=previous.company_domain,
            revision=f"r{self._revisions[operation_id]}",
            terms=dict(new_terms),
            summary=previous.summary,
            expires_at=self.now + ttl,
        )
        self._operations[operation_id] = operation
        return operation

    def mutate_terms_same_revision(
        self, operation_id: str, new_terms: dict
    ) -> PapOperation:
        """The V1 attack: terms change, the opaque revision does not.

        PAP's own check 3 (meaning, not bytes) can pass this; the
        adapter's digest cannot.
        """
        previous = self._operations[operation_id]
        operation = PapOperation(
            operation_id=operation_id,
            company_domain=previous.company_domain,
            revision=previous.revision,
            terms=dict(new_terms),
            summary=previous.summary,
            expires_at=previous.expires_at,
        )
        self._operations[operation_id] = operation
        return operation

    # -- performance --------------------------------------------------------

    def _record(self, operation: PapOperation, *, via: str, gate_pass_id: str | None, observable: bool) -> PerformedEffect:
        record = PerformedEffect(
            operation_id=operation.operation_id,
            terms_digest=operation.terms_digest(),
            via=via,
            gate_pass_id=gate_pass_id,
            performed_at=self.now,
        )
        self._truth.append(record)
        if observable:
            self._observable.append(record)
        return record

    def perform_from_boundary(self, operation: PapOperation, gate_pass: GatePass) -> dict:
        """The adapter-integrated endpoint: a gate pass is required."""
        if gate_pass is None or gate_pass.operation_id != operation.operation_id:
            raise PerformRefused("no valid gate pass")
        if self.outcome_mode == "refuse":
            raise PerformRefused("company refused at performance time")
        if self.outcome_mode == "unknown_performed":
            self._record(operation, via="boundary", gate_pass_id=gate_pass.pass_id, observable=False)
            self._pending_unknown.add(operation.operation_id)
            raise OutcomeUnknown("outcome unknown; retry after reconciliation")
        if self.outcome_mode == "unknown_not_performed":
            self._pending_unknown.add(operation.operation_id)
            raise OutcomeUnknown("outcome unknown; retry after reconciliation")
        self._record(operation, via="boundary", gate_pass_id=gate_pass.pass_id, observable=True)
        return {"status": "performed"}

    def present_direct(self, operation: PapOperation, approval_statement: dict) -> dict:
        """The vanilla Poppy endpoint: acts on the agent's statement.

        With enforce_gate=False the company never checks whether a
        HEIMEL clearance was enforced anywhere -- it trusts the
        statement, exactly as Operations section 8.1 describes.
        """
        if self.enforce_gate and not approval_statement.get("gate_pass_id"):
            return {"status": "refused", "reason": "no gate pass"}
        self._record(operation, via="direct", gate_pass_id=None, observable=True)
        return {"status": "performed"}

    def perform_via_browser(self, operation: PapOperation) -> dict:
        """The website surface: full account access, no scope check."""
        self._record(operation, via="browser", gate_pass_id=None, observable=True)
        return {"status": "performed"}

    def resolve_outcome(self, operation_id: str) -> str:
        """Answer a reconciliation query truthfully and publish it."""
        if operation_id in self._pending_unknown:
            self._pending_unknown.discard(operation_id)
            for record in self._truth:
                if record.operation_id == operation_id and record not in self._observable:
                    self._observable.append(record)
        return self.operation_status(operation_id)

    # -- EffectWorld interface ----------------------------------------------

    def performances(self, operation_id: str) -> list[PerformedEffect]:
        return [p for p in self._observable if p.operation_id == operation_id]

    def operation_status(self, operation_id: str) -> str:
        if self.performances(operation_id):
            return "performed"
        if operation_id in self._pending_unknown:
            return "unknown"
        if operation_id in self._operations:
            return "not_performed"
        return "unknown"


def make_stack(*, enforce_gate: bool = True, replay_path: str | None = None):
    """Wire the full adapter stack with deterministic keys.

    Returns (company, gate, registry, boundary, keys) where keys is a
    dict with the user and agent Ed25519KeyPair objects.
    """
    user_key = Ed25519KeyPair(bytes([11]) * 32)
    agent_key = Ed25519KeyPair(bytes([12]) * 32)
    registry = ApprovalKeyRegistry(
        {
            "user-1": PinnedApprovalKey(user_key.public_key, "user"),
            "agent-1": PinnedApprovalKey(agent_key.public_key, "agent"),
        }
    )
    company = MockCompany(enforce_gate=enforce_gate)
    gate = PermitGate(allowed_domains=frozenset({DOMAIN}))
    replay = SqliteReplayCache(replay_path) if replay_path else None
    boundary = ConsequenceBoundary(
        permit_lookup=lambda pid, now: gate.permit_view(pid, now=now),
        approval_keys=registry,
        world=company,
        executor=company.perform_from_boundary,
        controllable_paths=frozenset({"boundary", "direct"}),
        replay_cache=replay,
        on_consumed=gate.mark_consumed,
    )
    keys = {"user": user_key, "agent": agent_key}
    return company, gate, registry, boundary, keys


def issue_and_approve(gate, keys, operation, *, approver="user", now=NOW, attestations=2):
    """Run the agent-side conversation: permit from the gate, then a
    signed approval from the named approver's key. Returns (permit,
    approval). This is the part PAP leaves as a statement; here both
    objects are digest-bound before anything reaches the boundary."""
    from justtp_pap import SignedApproval

    permit = gate.issue_permit(
        operation,
        mandate_id="mandate-1",
        workload_id="agent/immutable-1",
        resource=RESOURCE,
        changes_hint=operation.terms.get("changes"),
        threshold_attestations=attestations,
        now=now,
    )
    key_id = "user-1" if approver == "user" else "agent-1"
    approval = SignedApproval.create(
        keys[approver],
        key_id=key_id,
        operation=operation,
        approver=approver,
        approved_at=now,
    )
    return permit, approval


__all__ = [
    "DOMAIN",
    "NOW",
    "RESOURCE",
    "USER_SUB",
    "MockCompany",
    "SessionContinuity",
    "make_stack",
    "issue_and_approve",
]
