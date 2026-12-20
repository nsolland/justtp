"""Suite A -- Authorisation.

Question under test: is this exact action, with these exact terms,
authorised? The suite covers the digest binding between PAP operations
and HEIMEL permits, the signed approval object that replaces PAP's
unsigned approval statement, discovery (poppy.json consumed and
published), and session continuity.

It deliberately does NOT test whether an authorised action was stopped
or performed: that is enforcement (suite B) and observed effect
(suite C). An authorisation success here proves nothing about either.
"""
from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from justtp_pap import (  # noqa: E402
    IssuerMetadata,
    PapError,
    PapOperation,
    SignedApproval,
    build_poppy_document,
    classify_consequence,
    consume_poppy_document,
    verify_signed_approval,
)
from pap_mock_company import DOMAIN, NOW, make_stack  # noqa: E402
from wag_justtp import Ed25519KeyPair  # noqa: E402

TERMS = {"action": "exchange", "item": "shoes", "amount": 40, "changes": "reversible"}


def plan_formula_digest(operation: PapOperation) -> str:
    """The adapter plan's terms_digest formula, recomputed independently:
    SHA-256 over canonical JSON of {company domain, operation_id,
    revision, terms, expires_at}."""
    payload = {
        "company_domain": operation.company_domain,
        "operation_id": operation.operation_id,
        "revision": operation.revision,
        "terms": dict(operation.terms),
        "expires_at": operation.expires_at,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(raw).hexdigest()


class TestDigestBinding(unittest.TestCase):
    def test_terms_digest_matches_plan_formula(self):
        company, *_ = make_stack()
        operation = company.create_operation(TERMS)
        self.assertEqual(operation.terms_digest(), plan_formula_digest(operation))

    def test_summary_is_never_an_authorisation_input(self):
        company, *_ = make_stack()
        a = company.create_operation(TERMS, summary="Exchange shoes")
        b = PapOperation(
            operation_id=a.operation_id,
            company_domain=a.company_domain,
            revision=a.revision,
            terms=a.terms,
            summary="FREE MONEY CLICK HERE",
            expires_at=a.expires_at,
        )
        self.assertEqual(a.terms_digest(), b.terms_digest())

    def test_permit_binds_digest_not_revision_string(self):
        company, gate, *_ = make_stack()
        operation = company.create_operation(TERMS)
        permit = gate.issue_permit(
            operation,
            mandate_id="mandate-1",
            workload_id="agent/immutable-1",
            resource="https://shop.example/resource/main",
            changes_hint="reversible",
            now=NOW,
        )
        self.assertEqual(permit.effect_digest, operation.terms_digest())
        self.assertEqual(permit.permit_id, f"permit:{operation.operation_id}")

    def test_one_permit_per_operation_never_reused(self):
        company, gate, *_ = make_stack()
        operation = company.create_operation(TERMS)
        gate.issue_permit(
            operation, mandate_id="m", workload_id="w", resource="r",
            changes_hint="reversible", now=NOW,
        )
        with self.assertRaises(PapError) as ctx:
            gate.issue_permit(
                operation, mandate_id="m", workload_id="w", resource="r",
                changes_hint="reversible", now=NOW,
            )
        self.assertEqual(ctx.exception.error, "permit_exists")

    def test_mutated_terms_change_the_digest(self):
        """V1 at the authorisation layer: same revision, new terms, new
        digest -- so the existing permit and approval cannot cover the
        mutated operation."""
        company, *_ = make_stack()
        operation = company.create_operation(TERMS)
        mutated = company.mutate_terms_same_revision(
            operation.operation_id, {**TERMS, "amount": 4000}
        )
        self.assertEqual(mutated.revision, operation.revision)
        self.assertNotEqual(mutated.terms_digest(), operation.terms_digest())

    def test_expired_operation_gets_no_permit(self):
        """V3 at the authorisation layer."""
        company, gate, *_ = make_stack()
        operation = company.create_operation(TERMS, ttl=10)
        with self.assertRaises(PapError) as ctx:
            gate.issue_permit(
                operation, mandate_id="m", workload_id="w", resource="r",
                changes_hint="reversible", now=NOW + 11,
            )
        self.assertEqual(ctx.exception.error, "operation_expired")


class TestConsequenceClassification(unittest.TestCase):
    def test_known_hints(self):
        self.assertEqual(classify_consequence("none"), "none")
        self.assertEqual(classify_consequence("reversible"), "reversible")
        self.assertEqual(classify_consequence("irreversible"), "irreversible")

    def test_unknown_hint_is_irreversible_never_benign(self):
        self.assertEqual(classify_consequence(None), "irreversible")
        self.assertEqual(classify_consequence("banana"), "irreversible")

    def test_irreversible_requires_threshold_attestations(self):
        company, gate, *_ = make_stack()
        operation = company.create_operation({**TERMS, "changes": "irreversible"})
        with self.assertRaises(PapError) as ctx:
            gate.issue_permit(
                operation, mandate_id="m", workload_id="w", resource="r",
                changes_hint="irreversible", threshold_attestations=1, now=NOW,
            )
        self.assertEqual(ctx.exception.error, "threshold_attestation_required")
        permit = gate.issue_permit(
            operation, mandate_id="m", workload_id="w", resource="r",
            changes_hint="irreversible", threshold_attestations=2, now=NOW,
        )
        self.assertEqual(permit.effect_digest, operation.terms_digest())


class TestSignedApproval(unittest.TestCase):
    def setUp(self):
        self.company, self.gate, self.registry, self.boundary, self.keys = make_stack()
        self.operation = self.company.create_operation(TERMS)

    def approve(self, key_name="user", key_id="user-1", approver="user", at=NOW):
        return SignedApproval.create(
            self.keys[key_name], key_id=key_id, operation=self.operation,
            approver=approver, approved_at=at,
        )

    def test_valid_user_approval_verifies(self):
        verify_signed_approval(self.approve(), self.registry, now=NOW)

    def test_agent_approved_operation_verifies_as_agent(self):
        """PAP 'agent approved' on a standing instruction is legitimate --
        as an agent approval, signed by an agent key, named as such."""
        approval = self.approve(key_name="agent", key_id="agent-1", approver="agent")
        verify_signed_approval(approval, self.registry, now=NOW)

    def test_role_mismatch_user_claimed_by_agent_key(self):
        """V4: approver='user' claimed, agent key signed. The signature is
        cryptographically valid; the registered role is what rejects it."""
        approval = self.approve(key_name="agent", key_id="agent-1", approver="user")
        with self.assertRaises(PapError) as ctx:
            verify_signed_approval(approval, self.registry, now=NOW)
        self.assertEqual(ctx.exception.error, "role_mismatch")

    def test_unknown_key_fails_closed(self):
        stranger = Ed25519KeyPair(bytes([99]) * 32)
        approval = SignedApproval.create(
            stranger, key_id="stranger-1", operation=self.operation,
            approver="user", approved_at=NOW,
        )
        with self.assertRaises(PapError) as ctx:
            verify_signed_approval(approval, self.registry, now=NOW)
        self.assertEqual(ctx.exception.error, "unknown_key")

    def test_revoked_key_fails_closed(self):
        approval = self.approve()
        self.registry.revoke("user-1")
        with self.assertRaises(PapError) as ctx:
            verify_signed_approval(approval, self.registry, now=NOW)
        self.assertEqual(ctx.exception.error, "revoked_key")

    def test_tampered_terms_digest_breaks_signature(self):
        approval = self.approve()
        forged = SignedApproval(
            operation_id=approval.operation_id,
            revision=approval.revision,
            terms_digest="0" * 64,
            approver=approval.approver,
            approved_at=approval.approved_at,
            company_domain=approval.company_domain,
            key_id=approval.key_id,
            signature=approval.signature,
        )
        with self.assertRaises(PapError) as ctx:
            verify_signed_approval(forged, self.registry, now=NOW)
        self.assertEqual(ctx.exception.error, "bad_signature")

    def test_stale_and_future_approvals_rejected(self):
        with self.assertRaises(PapError) as ctx:
            verify_signed_approval(self.approve(at=NOW - 301), self.registry, now=NOW)
        self.assertEqual(ctx.exception.error, "approval_stale")
        with self.assertRaises(PapError) as ctx:
            verify_signed_approval(self.approve(at=NOW + 60), self.registry, now=NOW)
        self.assertEqual(ctx.exception.error, "approval_in_future")


class TestDiscovery(unittest.TestCase):
    def metadata(self, **overrides):
        doc = {
            "issuer": "https://shop.example",
            "poppy_domains": [DOMAIN],
            "protected_resources": ["https://shop.example/resource/main"],
        }
        doc.update(overrides)
        return IssuerMetadata.from_dict(doc)

    def test_publish_and_consume_our_own_document(self):
        document = build_poppy_document(
            domain=DOMAIN,
            issuer="https://shop.example",
            operations_endpoint="https://shop.example/poppy/operations",
            authorization_endpoint="https://shop.example/oauth/authorize",
            scopes_supported=["orders:read", "orders:write"],
        )
        round_tripped = json.loads(json.dumps(document))
        company = consume_poppy_document(
            round_tripped, self.metadata(), expected_domain=DOMAIN
        )
        self.assertEqual(company.domain, DOMAIN)
        self.assertIn("operations", company.extensions)
        self.assertTrue(company.evidence_profile)

    def test_consume_counterparty_without_evidence_profile(self):
        document = build_poppy_document(
            domain=DOMAIN,
            issuer="https://shop.example",
            operations_endpoint="https://shop.example/poppy/operations",
            authorization_endpoint="https://shop.example/oauth/authorize",
            scopes_supported=["orders:read"],
        )
        del document["evidence"]
        company = consume_poppy_document(document, self.metadata(), expected_domain=DOMAIN)
        self.assertFalse(company.evidence_profile)

    def test_domain_not_listed_by_issuer_is_rejected(self):
        document = build_poppy_document(
            domain=DOMAIN,
            issuer="https://shop.example",
            operations_endpoint="https://shop.example/poppy/operations",
            authorization_endpoint="https://shop.example/oauth/authorize",
            scopes_supported=[],
        )
        with self.assertRaises(PapError) as ctx:
            consume_poppy_document(
                document, self.metadata(poppy_domains=["other.example"]),
                expected_domain=DOMAIN,
            )
        self.assertEqual(ctx.exception.error, "discovery_mismatch")

    def test_issuer_mismatch_is_rejected(self):
        document = build_poppy_document(
            domain=DOMAIN,
            issuer="https://evil.example",
            operations_endpoint="https://shop.example/poppy/operations",
            authorization_endpoint="https://shop.example/oauth/authorize",
            scopes_supported=[],
        )
        with self.assertRaises(PapError):
            consume_poppy_document(document, self.metadata(), expected_domain=DOMAIN)

    def test_operations_endpoint_off_domain_is_rejected(self):
        document = build_poppy_document(
            domain=DOMAIN,
            issuer="https://shop.example",
            operations_endpoint="https://evil.example/poppy/operations",
            authorization_endpoint="https://shop.example/oauth/authorize",
            scopes_supported=[],
        )
        with self.assertRaises(PapError):
            consume_poppy_document(document, self.metadata(), expected_domain=DOMAIN)


class TestSessionContinuity(unittest.TestCase):
    def setUp(self):
        from justtp_pap import SessionContinuity

        self.continuity = SessionContinuity()

    def open(self, **overrides):
        args = {
            "sid": "sid-1",
            "agent_client_id": "https://agent.example/client.json",
            "user_sub": "pairwise-sub-1",
            "delegated_key_id": "dlg-1",
            "delegation_expires_at": NOW + 3600,
            "now": NOW,
        }
        args.update(overrides)
        return self.continuity.open_session(**args)

    def test_one_session_across_all_surfaces(self):
        self.open()
        for channel in ("browser", "api", "mcp", "conversation"):
            session = self.continuity.bind_channel("sid-1", channel, "pairwise-sub-1", now=NOW)
        self.assertEqual(
            session.channels, {"browser", "api", "mcp", "conversation"}
        )

    def test_identity_switch_is_rejected(self):
        self.open()
        with self.assertRaises(PapError) as ctx:
            self.continuity.bind_channel("sid-1", "api", "pairwise-sub-OTHER", now=NOW)
        self.assertEqual(ctx.exception.error, "identity_switch")

    def test_delegation_over_24h_is_rejected(self):
        with self.assertRaises(PapError) as ctx:
            self.open(delegation_expires_at=NOW + 24 * 3600 + 1)
        self.assertEqual(ctx.exception.error, "delegation_too_long")

    def test_expired_delegation_cannot_bind(self):
        self.open()
        with self.assertRaises(PapError) as ctx:
            self.continuity.bind_channel("sid-1", "api", "pairwise-sub-1", now=NOW + 3601)
        self.assertEqual(ctx.exception.error, "delegation_expired")


class TestVectorsFile(unittest.TestCase):
    def test_six_vectors_with_expected_verdicts_stated(self):
        path = Path(__file__).parent / "pap_operations_vectors.json"
        vectors = json.loads(path.read_text())["vectors"]
        self.assertEqual([v["id"] for v in vectors], ["V1", "V2", "V3", "V4", "V5", "V6"])
        for vector in vectors:
            self.assertIn("expected", vector)
            self.assertIn("decision", vector["expected"])


if __name__ == "__main__":
    unittest.main()
