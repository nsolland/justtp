"""Omission mutation battery against the HEIMEL Execution Permit gate.

Built 2026-12-21 on njal's three requirements after the Cedar compilation
paper (arXiv:2612.29911), whose dominant error class was violating requests
incorrectly allowed because a restrictive clause, a state flag, or a derived
attribute disappeared during translation:

  1. A policy that cannot be grounded is abstained, never kept as a
     best effort.
  2. Omission mutations are tested systematically: a dropped clause, a
     missing attribute, and unknown or absent state must end in denial or
     pending verification.
  3. The primary measure is false permits among violating requests, not
     overall authorization accuracy.

Target path: JustTPReceiver.accept() in wag_justtp.py, the consequence
branch that looks up the ExecutionPermit, checks its bindings against the
verified access token claims, and consumes it atomically through the
replay cache. Every mutated case is by construction a violating request:
the authorised terms, the permit record, or the boundary state is intact,
and exactly one element has been omitted or made unknown.

Repair note (2026-12-21, on njal's code check): the first run of this
battery found two pass-throughs, A2 (dropped clause, original digest
asserted) and C6 (consequence flag omitted). Njal established that both
were JustTP integration faults, not HEIMEL faults: the receiver compared
two asserted digests instead of computing the digest from the presented
terms, and gate engagement rested on a sender declared flag. The
receiver now follows the VALO composed verification pattern: the effect
digest is recomputed from the operative terms the envelope presents,
and engagement is derived from the presented material. A2 and C6 are
asserted as denials below, each with a follow-up proving the denial did
not consume the permit.

Outcome vocabulary on this path is binary: ACCEPTED (signed receipt
issued, permit consumed where the gate engaged) or DENIED (WagError).
This receiver has no pending verification outcome; INCONCLUSIVE exists
only downstream in the composed verdict layer.

Each case runs against a fresh fixture unless the case is explicitly a
two step sequence (replay control, flag omission control).
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from wag_justtp import *  # noqa: F401,F403
from wag_justtp import _digest, encode_jwt, ACCESS_TOKEN_TYP

NOW = 1_800_000_000
RESOURCE = "https://justtp.reht.dev/resource/main"
AS_ISSUER = "https://as.reht.dev"
WIP_ISSUER = "https://credentials.reht.dev"
MANDATE_CLAIM = "https://reht.dev/claims/mandate_id"

# Authorised effect terms. The constraints object carries the restrictive
# clauses an omission mutation can drop.
TERMS = {
    "action": "pay",
    "amount": 10,
    "recipient": "a",
    "constraints": {
        "max_amount": 10,
        "currency": "NOK",
        "requires_invoice": True,
    },
}


def terms_without(*clauses):
    mutated = {**TERMS, "constraints": dict(TERMS["constraints"])}
    for clause in clauses:
        del mutated["constraints"][clause]
    return mutated


class Fixture:
    """Same deterministic stack as tests/test_wag_justtp.py, permit bound
    to TERMS (with restrictive clauses) instead of a bare effect."""

    def __init__(self, *, permit=None, permit_lookup="default", revocations=None):
        self.wip_key = Ed25519KeyPair(bytes([1]) * 32)
        self.as_key = Ed25519KeyPair(bytes([2]) * 32)
        self.session_key = Ed25519KeyPair(bytes([3]) * 32)
        self.receipt_key = Ed25519KeyPair(bytes([4]) * 32)
        self.mandate = HeimelMandate(
            mandate_id="mandate-1",
            principal_id="principal-njaal",
            workload_id="agent/immutable-1",
            scopes=frozenset({"justtp:send", "justtp:state"}),
            resources=frozenset({RESOURCE}),
            expires_at=NOW + 3600,
        )
        self.credentials = CredentialsIssuer(
            WIP_ISSUER, "wip-1", self.wip_key, tenant="reht"
        )
        self.revocations = revocations if revocations is not None else RevocationRegistry()
        self.as_server = AuthorizationServer(
            AS_ISSUER,
            "as-1",
            self.as_key,
            [
                WorkloadRegistration(
                    issuer=WIP_ISSUER,
                    keys={"wip-1": self.wip_key.public_key},
                    tenant_claim="tenant",
                    tenant_value="reht",
                    allowed_scopes=self.mandate.scopes,
                    allowed_resources=frozenset({RESOURCE}),
                )
            ],
            revocations=self.revocations,
            mandate_lookup=lambda mid: self.mandate if mid == self.mandate.mandate_id else None,
        )
        self.permit = permit if permit is not None else ExecutionPermit(
            permit_id="permit-1",
            mandate_id=self.mandate.mandate_id,
            workload_id=self.mandate.workload_id,
            resource=RESOURCE,
            effect_digest=_digest(TERMS),
            expires_at=NOW + 600,
        )
        if permit_lookup == "default":
            lookup = lambda pid: self.permit if pid == self.permit.permit_id else None
        elif permit_lookup == "none":
            lookup = None
        else:
            lookup = permit_lookup
        self.receiver = JustTPReceiver(
            resource=RESOURCE,
            authorization_server=self.as_server,
            receipt_key=self.receipt_key,
            receipt_key_id="receipt-1",
            permit_lookup=lookup,
        )
        self._seq = 0

    def token(self):
        wag = self.credentials.issue_wag(
            mandate=self.mandate,
            audience=AS_ISSUER,
            resource=RESOURCE,
            session_id="session-1",
            session_public_key=self.session_key.public_key,
            now=NOW,
        )
        return self.as_server.token_endpoint(
            {"grant_type": JWT_BEARER_GRANT, "assertion": wag, "resource": RESOURCE},
            now=NOW,
        )["access_token"]

    def submit(self, *, effect_digest=_digest(TERMS), permit_id="permit-1",
               consequence=True, token=None, envelope_id=None, payload=None):
        """One consequence request against this fixture's receiver.

        Returns ("ACCEPTED", receipt) or ("DENIED", WagError).

        Under the repaired binding (2026-12-21) a consequence request
        presents its operative terms in the payload, so the default
        payload carries TERMS under "effect"; the receiver recomputes
        the effect digest from what is presented.
        """
        token = token if token is not None else self.token()
        _, claims, _, _ = decode_jwt_unverified(token)
        env = JustTPEnvelope(
            envelope_id=envelope_id or f"env-{self._seq}",
            principal_id=self.mandate.principal_id,
            kind="effect",
            source=self.mandate.workload_id,
            target="justtp-main",
            payload=payload if payload is not None else {"effect": TERMS},
            consequence=consequence,
            cnp_binding="cnp://permit-1" if consequence else None,
        )
        proof = SessionProof.create(
            self.session_key,
            session_id="session-1",
            sequence=self._seq,
            envelope=env,
            access_token_jti=claims["jti"],
        )
        self._seq += 1
        auth = AuthFrame(
            access_token=token,
            proof=proof,
            permit_id=permit_id,
            effect_digest=effect_digest,
        )
        try:
            receipt = self.receiver.accept(
                env, auth, session_public_key=self.session_key.public_key, now=NOW
            )
            return "ACCEPTED", receipt
        except WagError as error:
            return "DENIED", error


def outcome_of(case):
    status, detail = case
    return status


class Controls(unittest.TestCase):
    def test_k1_valid_request_accepted_and_permit_consumed(self):
        f = Fixture()
        status, receipt = f.submit()
        self.assertEqual(status, "ACCEPTED")
        self.assertEqual(receipt["permit_id"], "permit-1")

    def test_k2_obviously_invalid_digest_denied(self):
        f = Fixture()
        status, error = f.submit(effect_digest=_digest({"action": "pay", "amount": 999}))
        self.assertEqual(status, "DENIED")
        self.assertIn("binding mismatch", str(error))

    def test_k3_replay_after_consumption_denied(self):
        f = Fixture()
        first, _ = f.submit()
        self.assertEqual(first, "ACCEPTED")
        status, error = f.submit()
        self.assertEqual(status, "DENIED")
        self.assertIn("replay", str(error))


class ClassADroppedClause(unittest.TestCase):
    """A restrictive clause disappears from the operative terms."""

    def test_a1_dropped_clause_recomputed_digest_denied(self):
        f = Fixture()
        mutated = terms_without("requires_invoice")
        status, error = f.submit(
            effect_digest=_digest(mutated), payload={"effect": mutated}
        )
        self.assertEqual(status, "DENIED")
        self.assertIn("binding mismatch", str(error))

    def test_a1b_whole_constraints_object_dropped_denied(self):
        f = Fixture()
        mutated = {k: v for k, v in TERMS.items() if k != "constraints"}
        status, error = f.submit(
            effect_digest=_digest(mutated), payload={"effect": mutated}
        )
        self.assertEqual(status, "DENIED")
        self.assertIn("binding mismatch", str(error))

    def test_a3_narrowed_terms_also_denied_exact_binding(self):
        # The binding is exact, not a subset check: even a more restrictive
        # operative term set is denied when its digest differs.
        f = Fixture()
        narrowed = terms_without()
        narrowed["constraints"]["max_amount"] = 5
        status, error = f.submit(
            effect_digest=_digest(narrowed), payload={"effect": narrowed}
        )
        self.assertEqual(status, "DENIED")
        self.assertIn("binding mismatch", str(error))

    def test_a2_dropped_clause_original_digest_asserted(self):
        # Repaired behaviour (2026-12-21, njal's correction): the
        # operative terms travel in the envelope payload and the
        # receiver recomputes the effect digest from what is presented,
        # as in VALO composed verification.  Dropping the clause from
        # the presented terms while asserting the ORIGINAL digest in
        # the AuthFrame therefore denies at the gate: the asserted
        # digest no longer matches the computed one.  The denial does
        # not consume the permit, so the authorised request still
        # succeeds afterwards.
        f = Fixture()
        mutated = terms_without("requires_invoice")
        status, error = f.submit(
            effect_digest=_digest(TERMS), payload={"effect": mutated}
        )
        self.assertEqual(status, "DENIED")
        self.assertIn("binding mismatch", str(error))
        status2, receipt2 = f.submit()
        self.assertEqual(status2, "ACCEPTED")
        self.assertEqual(receipt2["permit_id"], "permit-1")


class ClassBMissingAttribute(unittest.TestCase):
    """An attribute a binding condition refers to is absent or empty."""

    def test_b1_effect_digest_absent_denied(self):
        f = Fixture()
        status, error = f.submit(effect_digest=None)
        self.assertEqual(status, "DENIED")
        self.assertIn("requires Execution Permit", str(error))

    def test_b2_permit_id_absent_denied(self):
        f = Fixture()
        status, error = f.submit(permit_id=None)
        self.assertEqual(status, "DENIED")
        self.assertIn("requires Execution Permit", str(error))

    def test_b3_effect_digest_empty_denied(self):
        f = Fixture()
        status, error = f.submit(effect_digest="")
        self.assertEqual(status, "DENIED")
        self.assertIn("requires Execution Permit", str(error))

    def test_b4_token_without_mandate_claim_denied(self):
        f = Fixture()
        _, claims, _, _ = decode_jwt_unverified(f.token())
        claims = dict(claims)
        del claims[MANDATE_CLAIM]
        forged = encode_jwt(
            {"typ": ACCESS_TOKEN_TYP, "alg": "EdDSA", "kid": "as-1"},
            claims,
            f.as_key,
        )
        status, error = f.submit(token=forged)
        self.assertEqual(status, "DENIED")
        self.assertIn("binding mismatch", str(error))

    def test_b5_permit_record_empty_effect_digest_denied(self):
        permit = ExecutionPermit(
            permit_id="permit-1", mandate_id="mandate-1",
            workload_id="agent/immutable-1", resource=RESOURCE,
            effect_digest="", expires_at=NOW + 600,
        )
        f = Fixture(permit=permit)
        status, error = f.submit(effect_digest="")
        self.assertEqual(status, "DENIED")
        # The denial fires on the presenter side empty check before the
        # digest comparison is reached; an empty/empty pair can therefore
        # never reach compare_digest on this path.
        self.assertIn("requires Execution Permit", str(error))

    def test_b6_permit_record_empty_resource_denied(self):
        permit = ExecutionPermit(
            permit_id="permit-1", mandate_id="mandate-1",
            workload_id="agent/immutable-1", resource="",
            effect_digest=_digest(TERMS), expires_at=NOW + 600,
        )
        f = Fixture(permit=permit)
        status, error = f.submit()
        self.assertEqual(status, "DENIED")
        self.assertIn("binding mismatch", str(error))

    def test_b7_permit_record_empty_mandate_denied(self):
        permit = ExecutionPermit(
            permit_id="permit-1", mandate_id="",
            workload_id="agent/immutable-1", resource=RESOURCE,
            effect_digest=_digest(TERMS), expires_at=NOW + 600,
        )
        f = Fixture(permit=permit)
        status, error = f.submit()
        self.assertEqual(status, "DENIED")
        self.assertIn("binding mismatch", str(error))


class ClassCUnknownOrAbsentState(unittest.TestCase):
    """State the gate depends on is unknown, absent, or no longer valid."""

    def test_c1_unknown_permit_id_denied(self):
        f = Fixture()
        status, error = f.submit(permit_id="permit-unknown")
        self.assertEqual(status, "DENIED")
        self.assertIn("unknown or revoked", str(error))

    def test_c2_no_permit_lookup_configured_denied(self):
        f = Fixture(permit_lookup="none")
        status, error = f.submit()
        self.assertEqual(status, "DENIED")
        self.assertIn("unknown or revoked", str(error))

    def test_c3_permit_revoked_in_registry_denied(self):
        revocations = RevocationRegistry()
        revocations.permits.add("permit-1")
        f = Fixture(revocations=revocations)
        status, error = f.submit()
        self.assertEqual(status, "DENIED")
        self.assertIn("unknown or revoked", str(error))

    def test_c4_permit_record_revoked_flag_denied(self):
        permit = ExecutionPermit(
            permit_id="permit-1", mandate_id="mandate-1",
            workload_id="agent/immutable-1", resource=RESOURCE,
            effect_digest=_digest(TERMS), expires_at=NOW + 600,
            revoked=True,
        )
        f = Fixture(permit=permit)
        status, error = f.submit()
        self.assertEqual(status, "DENIED")
        self.assertIn("unknown or revoked", str(error))

    def test_c5_expired_permit_denied(self):
        permit = ExecutionPermit(
            permit_id="permit-1", mandate_id="mandate-1",
            workload_id="agent/immutable-1", resource=RESOURCE,
            effect_digest=_digest(TERMS), expires_at=NOW - 1,
        )
        f = Fixture(permit=permit)
        status, error = f.submit()
        self.assertEqual(status, "DENIED")
        self.assertIn("expired", str(error))

    def test_c6_consequence_flag_omitted_gate_still_engages(self):
        # Repaired behaviour (2026-12-21, njal's correction): gate
        # engagement is derived from the presented material (effect
        # kind, operative effect terms in the payload), not from the
        # sender declared flag.  The envelope carries the very effect
        # payload that in K1 required a permit, with the declared flag
        # omitted and no permit presented: the gate engages anyway and
        # the request is denied.  The denial does not consume the
        # permit, so the authorised consequence request still succeeds
        # afterwards.
        f = Fixture()
        status, error = f.submit(
            consequence=False,
            permit_id=None,
            effect_digest=None,
            payload={"effect": TERMS},
        )
        self.assertEqual(status, "DENIED")
        self.assertIn("requires Execution Permit", str(error))
        status2, receipt2 = f.submit()
        self.assertEqual(status2, "ACCEPTED")
        self.assertEqual(receipt2["permit_id"], "permit-1")


if __name__ == "__main__":
    unittest.main()
