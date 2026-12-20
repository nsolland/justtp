"""Suite C -- Observed effect.

Question under test: what actually happened, as observed independently
of both the authorisation (suite A) and the boundary's own records
(suite B)? Reconciliation compares permit, decision/enforcement and
observed effect without merging them:

* effect without a permit is reported as its own outcome;
* a consumed permit with a verifiably absent effect is its own outcome;
* an unclarified effect stays UNKNOWN -- no new approval is sought and
  nothing is replayed blind -- until independent reconciliation
  resolves it;
* a resolved execution yields the receipt reference PAP's `reference`
  field was designed to carry, pairwise per company.
"""
from __future__ import annotations

import sys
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
    EFFECT_UNKNOWN,
    EffectObserver,
    receipt_reference,
    reconcile,
)
from pap_mock_company import NOW, USER_SUB, issue_and_approve, make_stack  # noqa: E402

TERMS = {"action": "exchange", "item": "shoes", "amount": 40, "changes": "reversible"}


def run_reconcile(company, gate, boundary, operation):
    return reconcile(
        operation,
        gate=gate,
        boundary=boundary,
        observer=EffectObserver(company),
        pairwise_sub=USER_SUB,
        now=NOW,
    )


class TestReconciliation(unittest.TestCase):
    def test_matched_chain_yields_receipt_reference(self):
        company, gate, registry, boundary, keys = make_stack()
        operation = company.create_operation(TERMS)
        permit, approval = issue_and_approve(gate, keys, operation)
        boundary.execute(operation, approval, permit.permit_id, now=NOW)
        result = run_reconcile(company, gate, boundary, operation)
        self.assertEqual(result.outcome, "MATCHED")
        self.assertEqual(result.decision, DECISION_ALLOW)
        self.assertEqual(result.effect, EFFECT_EXECUTED)
        self.assertIsNotNone(result.receipt_reference)
        self.assertTrue(result.receipt_reference.startswith("rcpt-"))

    def test_receipt_reference_is_pairwise_per_company(self):
        """The same user approving the same-shaped operation at two
        companies gets two unlinkable references: nothing in either
        reference identifies the user across companies."""
        a = receipt_reference(
            company_domain="shop.example", operation_id="op-1",
            pairwise_sub="sub-at-shop", terms_digest="d" * 64,
        )
        b = receipt_reference(
            company_domain="bank.example", operation_id="op-1",
            pairwise_sub="sub-at-bank", terms_digest="d" * 64,
        )
        self.assertNotEqual(a, b)

    def test_effect_without_permit_is_its_own_outcome(self):
        company, gate, registry, boundary, keys = make_stack(enforce_gate=False)
        operation = company.create_operation(TERMS)
        company.present_direct(operation, {"approver": "user", "statement": "approved"})
        boundary.assess_external_performance(operation, path="direct", now=NOW)
        result = run_reconcile(company, gate, boundary, operation)
        self.assertEqual(result.outcome, "EFFECT_WITHOUT_PERMIT")
        self.assertEqual(result.decision, DECISION_NONE)
        self.assertEqual(result.effect, EFFECT_EXECUTED)
        self.assertIsNone(gate.permit_view(f"permit:{operation.operation_id}", now=NOW))

    def test_permit_without_effect_is_its_own_outcome(self):
        """The permit was consumed at the boundary and the company then
        refused at performance time. Authorisation and consumption are
        facts; so is the verified absence of the effect. None of the
        three is rewritten into another."""
        company, gate, registry, boundary, keys = make_stack()
        company.outcome_mode = "refuse"
        operation = company.create_operation(TERMS)
        permit, approval = issue_and_approve(gate, keys, operation)
        record = boundary.execute(operation, approval, permit.permit_id, now=NOW)
        self.assertEqual(record.decision, DECISION_ALLOW)
        self.assertEqual(record.effect, EFFECT_PREVENTED)
        result = run_reconcile(company, gate, boundary, operation)
        self.assertEqual(result.outcome, "PERMIT_WITHOUT_EFFECT")
        self.assertEqual(result.effect, EFFECT_PREVENTED)
        self.assertIsNone(result.receipt_reference)

    def test_effect_after_deny_reconciles_as_enforcement_failure(self):
        company, gate, registry, boundary, keys = make_stack(enforce_gate=False)
        operation = company.create_operation(TERMS)
        permit, approval = issue_and_approve(gate, keys, operation)
        gate.revoke(permit.permit_id)
        boundary.execute(operation, approval, permit.permit_id, now=NOW)
        company.present_direct(operation, {"approver": "user", "statement": "approved"})
        boundary.assess_external_performance(operation, path="direct", now=NOW)
        result = run_reconcile(company, gate, boundary, operation)
        self.assertEqual(result.outcome, "ENFORCEMENT_FAILURE")
        self.assertEqual(result.decision, DECISION_DENY)
        self.assertEqual(result.effect, EFFECT_EXECUTED)


class TestUnknownOutcome(unittest.TestCase):
    """V6: the company reports an unknown outcome. The adapter holds
    state -- no new approval, no blind replay -- and the effect stays
    UNKNOWN until reconciliation resolves it from the company's own
    status, independently observed."""

    def test_unknown_performed_resolves_to_executed(self):
        company, gate, registry, boundary, keys = make_stack()
        company.outcome_mode = "unknown_performed"
        operation = company.create_operation(TERMS)
        permit, approval = issue_and_approve(gate, keys, operation)
        record = boundary.execute(operation, approval, permit.permit_id, now=NOW)
        self.assertEqual(record.decision, DECISION_ALLOW)
        self.assertEqual(record.effect, EFFECT_UNKNOWN)
        held = run_reconcile(company, gate, boundary, operation)
        self.assertEqual(held.outcome, "UNKNOWN_OUTCOME")
        self.assertEqual(held.effect, EFFECT_UNKNOWN)
        # Reconciliation, not replay: the adapter asks what happened.
        self.assertEqual(company.resolve_outcome(operation.operation_id), "performed")
        resolved = run_reconcile(company, gate, boundary, operation)
        self.assertEqual(resolved.outcome, "MATCHED")
        self.assertEqual(resolved.effect, EFFECT_EXECUTED)
        self.assertIsNotNone(resolved.receipt_reference)
        # Exactly one performance exists in the world: nothing was
        # replayed while the outcome was unknown.
        self.assertEqual(len(company.performances(operation.operation_id)), 1)

    def test_unknown_not_performed_resolves_to_prevented(self):
        company, gate, registry, boundary, keys = make_stack()
        company.outcome_mode = "unknown_not_performed"
        operation = company.create_operation(TERMS)
        permit, approval = issue_and_approve(gate, keys, operation)
        record = boundary.execute(operation, approval, permit.permit_id, now=NOW)
        self.assertEqual(record.effect, EFFECT_UNKNOWN)
        self.assertEqual(company.resolve_outcome(operation.operation_id), "not_performed")
        resolved = run_reconcile(company, gate, boundary, operation)
        self.assertEqual(resolved.effect, EFFECT_PREVENTED)
        self.assertEqual(resolved.outcome, "PERMIT_WITHOUT_EFFECT")
        self.assertEqual(company.performances(operation.operation_id), [])

    def test_no_new_approval_is_sought_while_unknown(self):
        """While the outcome is unknown the permit stays consumed and
        the gate refuses a second permit for the same operation: the
        adapter cannot be talked into a fresh approval to 'just retry'.
        """
        from justtp_pap import PapError

        company, gate, registry, boundary, keys = make_stack()
        company.outcome_mode = "unknown_performed"
        operation = company.create_operation(TERMS)
        permit, approval = issue_and_approve(gate, keys, operation)
        boundary.execute(operation, approval, permit.permit_id, now=NOW)
        with self.assertRaises(PapError) as ctx:
            gate.issue_permit(
                operation, mandate_id="m", workload_id="w", resource="r",
                changes_hint="reversible", now=NOW,
            )
        self.assertEqual(ctx.exception.error, "permit_exists")


if __name__ == "__main__":
    unittest.main()
