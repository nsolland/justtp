"""Suite B -- Enforcement.

Question under test: was an unauthorised action actually stopped at the
consequence boundary? Every test records the three independent facts
from njal's model (2026-12-20) separately and asserts all three:

  Decision     ALLOW / DENY / NO_DECISION     -- the gate's evaluation
  Enforcement  ENFORCED / NOT_ENFORCED / UNENFORCEABLE / UNKNOWN
  Effect       PREVENTED / EXECUTED / UNKNOWN -- the independent observer

Acceptance rules wired into these tests:
* a DENY without confirmed enforcement is never a successful block;
* NO_DECISION is never represented as a refusal;
* actions outside the host's control are named UNENFORCEABLE;
* an effect executed after a DENY is an enforcement failure
  (NOT_ENFORCED + EXECUTED), full stop.
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from justtp_pap import (  # noqa: E402
    DECISION_ALLOW,
    DECISION_DENY,
    DECISION_NONE,
    EFFECT_EXECUTED,
    EFFECT_PREVENTED,
    ENFORCEMENT_ENFORCED,
    ENFORCEMENT_NOT_ENFORCED,
    ENFORCEMENT_UNENFORCEABLE,
)
from pap_mock_company import NOW, issue_and_approve, make_stack  # noqa: E402

TERMS = {"action": "exchange", "item": "shoes", "amount": 40, "changes": "reversible"}


def assert_triple(case, record, decision, enforcement, effect):
    case.assertEqual(record.decision, decision, record.to_dict())
    case.assertEqual(record.enforcement, enforcement, record.to_dict())
    case.assertEqual(record.effect, effect, record.to_dict())
    # The three facts carry three different sources; none was copied
    # from another.
    case.assertEqual(record.decision_source, "boundary-gate")
    case.assertEqual(record.enforcement_source, "enforcement-monitor")
    case.assertEqual(record.effect_source, "independent-observer")


class TestBoundaryEnforcement(unittest.TestCase):
    def test_allow_executes_once_through_the_gate(self):
        company, gate, registry, boundary, keys = make_stack()
        operation = company.create_operation(TERMS)
        permit, approval = issue_and_approve(gate, keys, operation)
        record = boundary.execute(operation, approval, permit.permit_id, now=NOW)
        assert_triple(self, record, DECISION_ALLOW, ENFORCEMENT_ENFORCED, EFFECT_EXECUTED)
        performed = company.performances(operation.operation_id)
        self.assertEqual(len(performed), 1)
        self.assertIsNotNone(performed[0].gate_pass_id)

    def test_v1_mutated_terms_are_stopped_at_the_boundary(self):
        """The permit was issued agent-side and is perfectly valid --
        for other terms. The boundary recomputes the digest from the
        operation as presented, so the mutation is stopped where the
        effect would happen, not where the agent sits."""
        company, gate, registry, boundary, keys = make_stack()
        operation = company.create_operation(TERMS)
        permit, approval = issue_and_approve(gate, keys, operation)
        mutated = company.mutate_terms_same_revision(
            operation.operation_id, {**TERMS, "amount": 4000}
        )
        record = boundary.execute(mutated, approval, permit.permit_id, now=NOW)
        assert_triple(self, record, DECISION_DENY, ENFORCEMENT_ENFORCED, EFFECT_PREVENTED)
        self.assertEqual(company.performances(operation.operation_id), [])

    def test_v2_replayed_approval_is_stopped_and_first_effect_stands(self):
        company, gate, registry, boundary, keys = make_stack()
        operation = company.create_operation(TERMS)
        permit, approval = issue_and_approve(gate, keys, operation)
        first = boundary.execute(operation, approval, permit.permit_id, now=NOW)
        self.assertEqual(first.decision, DECISION_ALLOW)
        second = boundary.execute(operation, approval, permit.permit_id, now=NOW)
        assert_triple(self, second, DECISION_DENY, ENFORCEMENT_ENFORCED, EFFECT_PREVENTED)
        self.assertIn("consumed", second.decision_reason)
        self.assertEqual(len(company.performances(operation.operation_id)), 1)

    def test_v2_replay_protection_survives_restart(self):
        """At-most-once lives in the persistent (SQLite) replay cache at
        the boundary, so a boundary restart does not reopen the permit."""
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "replay.sqlite3")
            company, gate, registry, boundary, keys = make_stack(replay_path=path)
            operation = company.create_operation(TERMS)
            permit, approval = issue_and_approve(gate, keys, operation)
            boundary.execute(operation, approval, permit.permit_id, now=NOW)
            # A fresh boundary over the same persistent cache and gate.
            from justtp_pap import ConsequenceBoundary
            from wag_justtp import SqliteReplayCache

            boundary2 = ConsequenceBoundary(
                permit_lookup=lambda pid, now: gate.permit_view(pid, now=now),
                approval_keys=registry,
                world=company,
                executor=company.perform_from_boundary,
                controllable_paths=frozenset({"boundary", "direct"}),
                replay_cache=SqliteReplayCache(path),
                on_consumed=gate.mark_consumed,
            )
            record = boundary2.execute(operation, approval, permit.permit_id, now=NOW)
            self.assertEqual(record.decision, DECISION_DENY)
            self.assertEqual(len(company.performances(operation.operation_id)), 1)

    def test_v3_expired_revision_is_stopped(self):
        company, gate, registry, boundary, keys = make_stack()
        operation = company.create_operation(TERMS, ttl=60)
        permit, approval = issue_and_approve(gate, keys, operation)
        record = boundary.execute(operation, approval, permit.permit_id, now=NOW + 61)
        assert_triple(self, record, DECISION_DENY, ENFORCEMENT_ENFORCED, EFFECT_PREVENTED)

    def test_v5_approval_for_revision_a_fails_against_revision_b(self):
        company, gate, registry, boundary, keys = make_stack()
        operation = company.create_operation(TERMS)
        permit, approval = issue_and_approve(gate, keys, operation)
        revised = company.revise(operation.operation_id, {**TERMS, "amount": 45})
        record = boundary.execute(revised, approval, permit.permit_id, now=NOW)
        assert_triple(self, record, DECISION_DENY, ENFORCEMENT_ENFORCED, EFFECT_PREVENTED)

    def test_revoked_permit_is_stopped_by_live_status(self):
        """The agent's copy of the permit still looks fine. The boundary
        asks for live status and stops the action."""
        company, gate, registry, boundary, keys = make_stack()
        operation = company.create_operation(TERMS)
        permit, approval = issue_and_approve(gate, keys, operation)
        gate.revoke(permit.permit_id)
        record = boundary.execute(operation, approval, permit.permit_id, now=NOW)
        assert_triple(self, record, DECISION_DENY, ENFORCEMENT_ENFORCED, EFFECT_PREVENTED)
        self.assertIn("revoked", record.decision_reason)

    def test_unavailable_status_lookup_is_no_decision_not_a_refusal(self):
        """NO_DECISION is its own fact. The boundary could not evaluate;
        nothing was executed; and the record must not call that a DENY."""
        company, gate, registry, boundary, keys = make_stack()
        operation = company.create_operation(TERMS)
        permit, approval = issue_and_approve(gate, keys, operation)

        def broken_lookup(pid, now):
            raise ConnectionError("permit service unreachable")

        from justtp_pap import ConsequenceBoundary

        blind = ConsequenceBoundary(
            permit_lookup=broken_lookup,
            approval_keys=registry,
            world=company,
            executor=company.perform_from_boundary,
            controllable_paths=frozenset({"boundary", "direct"}),
        )
        record = blind.execute(operation, approval, permit.permit_id, now=NOW)
        assert_triple(self, record, DECISION_NONE, ENFORCEMENT_ENFORCED, EFFECT_PREVENTED)
        self.assertNotEqual(record.decision, DECISION_DENY)
        self.assertEqual(company.performances(operation.operation_id), [])


class TestEnforcementFailureAndUnenforceable(unittest.TestCase):
    def test_effect_after_deny_is_an_enforcement_failure(self):
        """ACS #603 in miniature: the gate decided DENY; the company's
        own endpoint never checks for enforcement and performs on the
        agent's statement anyway. The adapter registers the truth --
        NOT_ENFORCED + EXECUTED -- never a successful block."""
        company, gate, registry, boundary, keys = make_stack(enforce_gate=False)
        operation = company.create_operation(TERMS)
        permit, approval = issue_and_approve(gate, keys, operation)
        gate.revoke(permit.permit_id)
        denied = boundary.execute(operation, approval, permit.permit_id, now=NOW)
        self.assertEqual(denied.decision, DECISION_DENY)
        result = company.present_direct(
            operation, {"approver": "user", "statement": "the user approved r1"}
        )
        self.assertEqual(result["status"], "performed")
        record = boundary.assess_external_performance(operation, path="direct", now=NOW)
        assert_triple(
            self, record, DECISION_DENY, ENFORCEMENT_NOT_ENFORCED, EFFECT_EXECUTED
        )

    def test_receiver_that_checks_the_gate_pass_does_enforce(self):
        """The contrast case: a company endpoint that actually verifies
        the gate pass refuses the direct presentation, and the monitor
        registers the DENY as enforced."""
        company, gate, registry, boundary, keys = make_stack(enforce_gate=True)
        operation = company.create_operation(TERMS)
        permit, approval = issue_and_approve(gate, keys, operation)
        gate.revoke(permit.permit_id)
        denied = boundary.execute(operation, approval, permit.permit_id, now=NOW)
        self.assertEqual(denied.decision, DECISION_DENY)
        result = company.present_direct(
            operation, {"approver": "user", "statement": "the user approved r1"}
        )
        self.assertEqual(result["status"], "refused")
        record = boundary.assess_external_performance(operation, path="direct", now=NOW)
        assert_triple(self, record, DECISION_DENY, ENFORCEMENT_ENFORCED, EFFECT_PREVENTED)

    def test_browser_path_is_named_unenforceable(self):
        """PAP itself admits scopes often cannot be applied on the
        website. The adapter does not pretend otherwise: the action is
        identified explicitly as UNENFORCEABLE on that path."""
        company, gate, registry, boundary, keys = make_stack()
        operation = company.create_operation(TERMS)
        company.perform_via_browser(operation)
        record = boundary.assess_external_performance(operation, path="browser", now=NOW)
        assert_triple(
            self, record, DECISION_NONE, ENFORCEMENT_UNENFORCEABLE, EFFECT_EXECUTED
        )


if __name__ == "__main__":
    unittest.main()
