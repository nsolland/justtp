import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from justtp_ap2 import (
    A2A_AP2_IMPLEMENTATION,
    AP2_EXTENSION_URI,
    DECISION_ALLOW,
    DECISION_DENY,
    DECISION_NONE,
    EFFECT_EXECUTED,
    EFFECT_PREVENTED,
    EFFECT_UNKNOWN,
    ENFORCEMENT_ENFORCED,
    ENFORCEMENT_NOT_ENFORCED,
    PAYMENT_MANDATE_DATA_KEY,
    PAYMENT_RECEIPT_DATA_KEY,
    Ap2ConsequenceBoundary,
    Ap2Error,
    Ap2VerificationAttestation,
    Ap2VerifierTrustStore,
    PaymentEffect,
    PinnedAp2Verifier,
    extract_ap2_data,
)
from wag_justtp import (
    Ed25519KeyPair,
    ExecutionPermit,
    InMemoryReplayCache,
    SqliteReplayCache,
)

NOW = 1_800_000_000
AUDIENCE = "merchant-payment-processor:reht-test"


class Fixture:
    def __init__(self, replay=None):
        self.verifier_key = Ed25519KeyPair(bytes([11]) * 32)
        self.other_key = Ed25519KeyPair(bytes([12]) * 32)
        self.trust = Ap2VerifierTrustStore([
            PinnedAp2Verifier(
                verifier_id="verifier:ap2-rust-1",
                key_id="attestation-1",
                public_key=self.verifier_key.public_key,
            )
        ])
        self.effect = PaymentEffect(
            transaction_id="checkout-jwt-hash-1",
            checkout_hash="checkout-jwt-hash-1",
            payee_id="merchant-1",
            amount_minor=12_999,
            currency="USD",
            payment_instrument_id="card-1",
        )
        self.permits = {
            "permit-1": ExecutionPermit(
                permit_id="permit-1",
                mandate_id="heimel-mandate-1",
                workload_id="agent/shopper-1",
                resource="https://justtp.reht.dev/payments",
                effect_digest=self.effect.digest,
                expires_at=NOW + 300,
            )
        }
        self.world = {}
        self.calls = []
        self.replay = replay or InMemoryReplayCache()
        self.boundary = Ap2ConsequenceBoundary(
            permit_lookup=lambda permit_id, _now: self.permits.get(permit_id),
            verifier_trust=self.trust,
            expected_audience=AUDIENCE,
            executor=self.execute,
            effect_observer=lambda transaction_id: self.world.get(
                transaction_id, EFFECT_UNKNOWN
            ),
            replay_cache=self.replay,
        )

    def evidence(self, **changes):
        values = dict(
            key=self.verifier_key,
            verifier_id="verifier:ap2-rust-1",
            key_id="attestation-1",
            compact_chain="issuer.jwt~disclosure~kb.jwt",
            mandate_reference="closed-mandate-sd-hash-1",
            effect=self.effect,
            expected_audience=AUDIENCE,
            nonce="merchant-nonce-1",
            agent_key_thumbprint="p256-agent-jkt-1",
            authorization_mode="autonomous",
            verified_at=NOW - 1,
            expires_at=NOW + 120,
        )
        values.update(changes)
        return Ap2VerificationAttestation.create(**values)

    def execute(self, effect, gate_pass):
        self.calls.append((effect, gate_pass))
        self.world[effect.transaction_id] = EFFECT_EXECUTED
        return {
            "result": "success",
            "reference": gate_pass.mandate_reference,
            "payment_id": "payment-1",
        }


class Ap2JustTPTests(unittest.TestCase):
    def test_valid_ap2_and_permit_allow_once(self):
        f = Fixture()
        record = f.boundary.execute(
            effect=f.effect,
            evidence=f.evidence(),
            permit_id="permit-1",
            now=NOW,
        )
        self.assertEqual(record.decision, DECISION_ALLOW)
        self.assertEqual(record.enforcement, ENFORCEMENT_ENFORCED)
        self.assertEqual(record.effect, EFFECT_EXECUTED)
        self.assertIsNotNone(record.receipt_hash)
        self.assertEqual(len(f.calls), 1)

        replay = f.boundary.execute(
            effect=f.effect,
            evidence=f.evidence(),
            permit_id="permit-1",
            now=NOW,
        )
        self.assertEqual(replay.decision, DECISION_DENY)
        self.assertIn("consumed", replay.decision_reason)
        self.assertEqual(len(f.calls), 1)

    def test_changed_effect_is_rejected(self):
        f = Fixture()
        changed = replace(f.effect, amount_minor=13_000)
        record = f.boundary.execute(
            effect=changed,
            evidence=f.evidence(),
            permit_id="permit-1",
            now=NOW,
        )
        self.assertEqual(record.decision, DECISION_DENY)
        self.assertIn("effect digest", record.decision_reason)
        self.assertEqual(f.calls, [])

    def test_tampered_attestation_is_rejected(self):
        f = Fixture()
        tampered = replace(f.evidence(), amount_minor=1)
        record = f.boundary.execute(
            effect=f.effect, evidence=tampered, permit_id="permit-1", now=NOW
        )
        self.assertEqual(record.decision, DECISION_DENY)
        self.assertIn("bad_signature", record.decision_reason)

    def test_untrusted_and_revoked_verifier_rejected(self):
        f = Fixture()
        untrusted = f.evidence(key=f.other_key, verifier_id="verifier:other")
        record = f.boundary.execute(
            effect=f.effect, evidence=untrusted, permit_id="permit-1", now=NOW
        )
        self.assertEqual(record.decision, DECISION_DENY)
        self.assertIn("untrusted_verifier", record.decision_reason)

        revoked_trust = Ap2VerifierTrustStore([
            PinnedAp2Verifier(
                "verifier:ap2-rust-1",
                "attestation-1",
                f.verifier_key.public_key,
                revoked=True,
            )
        ])
        f.boundary._verifier_trust = revoked_trust
        record = f.boundary.execute(
            effect=f.effect, evidence=f.evidence(), permit_id="permit-1", now=NOW
        )
        self.assertEqual(record.decision, DECISION_DENY)
        self.assertIn("untrusted_verifier", record.decision_reason)

    def test_expiry_audience_and_implementation_pins(self):
        f = Fixture()
        cases = [
            (f.evidence(expires_at=NOW), "stale_attestation"),
            (f.evidence(expected_audience="merchant:other"), "audience_mismatch"),
            (f.evidence(implementation="a2a-ap2/9.9.9"), "wrong_implementation"),
        ]
        for evidence, reason in cases:
            with self.subTest(reason=reason):
                record = f.boundary.execute(
                    effect=f.effect,
                    evidence=evidence,
                    permit_id="permit-1",
                    now=NOW,
                )
                self.assertEqual(record.decision, DECISION_DENY)
                self.assertIn(reason, record.decision_reason)

    def test_missing_revoked_and_expired_permits_rejected(self):
        f = Fixture()
        missing = f.boundary.execute(
            effect=f.effect, evidence=f.evidence(), permit_id="missing", now=NOW
        )
        self.assertEqual(missing.decision, DECISION_DENY)

        f.permits["permit-1"] = replace(f.permits["permit-1"], revoked=True)
        revoked = f.boundary.execute(
            effect=f.effect, evidence=f.evidence(), permit_id="permit-1", now=NOW
        )
        self.assertEqual(revoked.decision, DECISION_DENY)
        self.assertIn("revoked", revoked.decision_reason)

        f.permits["permit-1"] = replace(
            f.permits["permit-1"], revoked=False, expires_at=NOW
        )
        expired = f.boundary.execute(
            effect=f.effect, evidence=f.evidence(), permit_id="permit-1", now=NOW
        )
        self.assertEqual(expired.decision, DECISION_DENY)
        self.assertIn("expired", expired.decision_reason)

    def test_permit_lookup_failure_is_no_decision(self):
        f = Fixture()

        def unavailable(_permit_id, _now):
            raise OSError("status service down")

        f.boundary._permit_lookup = unavailable
        record = f.boundary.execute(
            effect=f.effect, evidence=f.evidence(), permit_id="permit-1", now=NOW
        )
        self.assertEqual(record.decision, DECISION_NONE)
        self.assertEqual(record.effect, EFFECT_UNKNOWN)

    def test_transaction_replay_rejected_even_with_fresh_permit_and_mandate(self):
        f = Fixture()
        first = f.boundary.execute(
            effect=f.effect, evidence=f.evidence(), permit_id="permit-1", now=NOW
        )
        self.assertEqual(first.decision, DECISION_ALLOW)
        f.permits["permit-2"] = replace(f.permits["permit-1"], permit_id="permit-2")
        second_evidence = f.evidence(
            compact_chain="new-chain",
            mandate_reference="closed-mandate-sd-hash-2",
        )
        second = f.boundary.execute(
            effect=f.effect, evidence=second_evidence, permit_id="permit-2", now=NOW
        )
        self.assertEqual(second.decision, DECISION_DENY)
        self.assertIn("consumed", second.decision_reason)
        # The multi-key conflict rolled back both otherwise-new identifiers.
        self.assertTrue(
            f.replay.consume_many(
                [
                    ("ap2:execution-permit", "permit-2", NOW + 300),
                    ("ap2:closed-mandate", "closed-mandate-sd-hash-2", NOW + 120),
                ],
                NOW,
            )
        )

    def test_unknown_executor_outcome_is_not_replayed(self):
        f = Fixture()

        def uncertain(_effect, _gate_pass):
            raise TimeoutError("rail outcome unknown")

        f.boundary._executor = uncertain
        record = f.boundary.execute(
            effect=f.effect, evidence=f.evidence(), permit_id="permit-1", now=NOW
        )
        self.assertEqual(record.decision, DECISION_ALLOW)
        self.assertEqual(record.effect, EFFECT_UNKNOWN)
        self.assertIsNone(record.receipt_hash)
        replay = f.boundary.execute(
            effect=f.effect, evidence=f.evidence(), permit_id="permit-1", now=NOW
        )
        self.assertEqual(replay.decision, DECISION_DENY)

    def test_effect_after_deny_is_enforcement_failure(self):
        f = Fixture()
        f.world[f.effect.transaction_id] = EFFECT_EXECUTED
        record = f.boundary.execute(
            effect=f.effect, evidence=f.evidence(), permit_id="missing", now=NOW
        )
        self.assertEqual(record.decision, DECISION_DENY)
        self.assertEqual(record.enforcement, ENFORCEMENT_NOT_ENFORCED)
        self.assertEqual(record.effect, EFFECT_EXECUTED)

    def test_prevented_after_deny_is_enforced(self):
        f = Fixture()
        f.world[f.effect.transaction_id] = EFFECT_PREVENTED
        record = f.boundary.execute(
            effect=f.effect, evidence=f.evidence(), permit_id="missing", now=NOW
        )
        self.assertEqual(record.decision, DECISION_DENY)
        self.assertEqual(record.enforcement, ENFORCEMENT_ENFORCED)

    def test_a2a_ap2_extraction_requires_extension_and_unique_value(self):
        message = {
            "extensions": [AP2_EXTENSION_URI],
            "parts": [
                {"data": {PAYMENT_MANDATE_DATA_KEY: "compact-chain"}},
                {"text": "checkout"},
            ],
        }
        self.assertEqual(
            extract_ap2_data(message, PAYMENT_MANDATE_DATA_KEY), "compact-chain"
        )
        receipt = {
            "extensions": [AP2_EXTENSION_URI],
            "parts": [{"data": {PAYMENT_RECEIPT_DATA_KEY: {"jwt": "receipt"}}}],
        }
        self.assertEqual(
            extract_ap2_data(receipt, PAYMENT_RECEIPT_DATA_KEY), {"jwt": "receipt"}
        )
        with self.assertRaises(Ap2Error):
            extract_ap2_data({"extensions": [], "parts": message["parts"]}, PAYMENT_MANDATE_DATA_KEY)
        duplicate = dict(message)
        duplicate["parts"] = message["parts"] + [
            {"data": {PAYMENT_MANDATE_DATA_KEY: "other"}}
        ]
        with self.assertRaises(Ap2Error):
            extract_ap2_data(duplicate, PAYMENT_MANDATE_DATA_KEY)

    def test_attestation_records_pinned_versions_and_chain_hash(self):
        f = Fixture()
        evidence = f.evidence()
        self.assertEqual(evidence.implementation, A2A_AP2_IMPLEMENTATION)
        self.assertEqual(len(evidence.chain_hash), 64)
        self.assertNotIn("issuer.jwt", evidence.unsigned_dict().values())
        self.assertEqual(Ap2VerificationAttestation.from_dict(evidence.to_dict()), evidence)

    def test_transaction_must_be_checkout_hash(self):
        with self.assertRaises(Ap2Error):
            PaymentEffect(
                transaction_id="transaction-1",
                checkout_hash="checkout-2",
                payee_id="merchant-1",
                amount_minor=1,
                currency="USD",
                payment_instrument_id="card-1",
            )


class AtomicReplayTests(unittest.TestCase):
    def _exercise(self, cache):
        self.assertTrue(cache.consume("used", "conflict", NOW + 100, NOW))
        self.assertFalse(
            cache.consume_many(
                [
                    ("new", "first", NOW + 100),
                    ("used", "conflict", NOW + 100),
                    ("new", "second", NOW + 100),
                ],
                NOW,
            )
        )
        self.assertTrue(
            cache.consume_many(
                [
                    ("new", "first", NOW + 100),
                    ("new", "second", NOW + 100),
                ],
                NOW,
            )
        )

    def test_in_memory_consume_many_is_atomic(self):
        self._exercise(InMemoryReplayCache())

    def test_sqlite_consume_many_is_atomic_and_restart_safe(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "replay.sqlite3"
            cache = SqliteReplayCache(path)
            self._exercise(cache)
            restarted = SqliteReplayCache(path)
            self.assertFalse(restarted.consume("new", "first", NOW + 100, NOW))


if __name__ == "__main__":
    unittest.main()

