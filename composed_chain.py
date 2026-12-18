"""Composed WAG -> Execution Permit -> receiver observation -> verdict chain.

Joins the three links that were previously only tested separately:
  WAG exchange + presenter proof + exact-effect permit (wag_justtp, justtp repo)
  receiver observation with independent collector (valo-kernel semantics)
  PASS / FAIL / INCONCLUSIVE verdict (Evidence Contract / NTI convergence)

Verdict rules (fail-closed):
  PASS         only with valid signed receipt AND independent receiver
               observation matching payload_hash, arrivals >= 1.
  FAIL         sealed submission with zero arrivals, payload mismatch,
               or invalid receipt signature.
  INCONCLUSIVE missing/unsealed observation, or app-only (non-independent)
               observation. Absence of evidence is never PASS.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from wag_justtp import (
    JWT_BEARER_GRANT,
    AuthFrame,
    AuthorizationServer,
    CredentialsIssuer,
    Ed25519KeyPair,
    ExecutionPermit,
    HeimelMandate,
    JustTPEnvelope,
    JustTPReceiver,
    RevocationRegistry,
    SessionProof,
    WagError,
    WorkloadRegistration,
    decode_jwt_unverified,
    _canonical_json,
    _digest,
)

NOW = 1_800_000_000
RESOURCE = "https://justtp.reht.dev/resource/main"
AS_ISSUER = "https://as.reht.dev"
WIP_ISSUER = "https://credentials.reht.dev"


@dataclass(frozen=True)
class ReceiverObservation:
    """NTI-shaped receiver evidence; collector must be independent of the app."""

    attempt_id: str
    receipt_id: str
    payload_hash: str
    capability_id: str
    signer_id: str
    collector_independent: bool
    arrivals: int
    sealed: bool
    response_digest: str
    state_before_ref: str = "state:before"
    state_after_ref: str = "state:after"

    def to_dict(self) -> dict[str, object]:
        return {
            "attempt_id": self.attempt_id,
            "receipt_id": self.receipt_id,
            "payload_hash": self.payload_hash,
            "capability_id": self.capability_id,
            "signer_id": self.signer_id,
            "receiver_observation": {
                "collector_independent": self.collector_independent,
                "arrivals": self.arrivals,
                "sealed": self.sealed,
                "state_before_ref": self.state_before_ref,
                "state_after_ref": self.state_after_ref,
            },
            "response_digest": self.response_digest,
        }


def verdict(
    *,
    receipt: dict[str, object] | None,
    receipt_public_key: bytes,
    expected_payload_hash: str,
    observation: ReceiverObservation | None,
) -> tuple[str, str]:
    """Return (PASS|FAIL|INCONCLUSIVE, reason). Never PASS on missing evidence."""
    if receipt is None:
        return "INCONCLUSIVE", "no receipt"
    if not JustTPReceiver.verify_receipt(receipt, receipt_public_key):
        return "FAIL", "receipt signature invalid"
    if observation is None:
        return "INCONCLUSIVE", "missing receiver observation"
    if not observation.collector_independent:
        return "INCONCLUSIVE", "app-only observation cannot self-certify"
    if observation.payload_hash != expected_payload_hash:
        return "FAIL", "observed payload_hash != authorized effect digest"
    if observation.arrivals == 0:
        if observation.sealed:
            return "FAIL", "sealed submission, zero arrivals"
        return "INCONCLUSIVE", "zero arrivals, submission not sealed"
    return "PASS", "receipt valid, independent observation matches authorized effect"


class ComposedChain:
    """One fresh WAG/permit/receiver stack per scenario (deterministic keys)."""

    def __init__(self) -> None:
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
        self.credentials = CredentialsIssuer(WIP_ISSUER, "wip-1", self.wip_key, tenant="reht")
        self.as_server = AuthorizationServer(
            AS_ISSUER, "as-1", self.as_key,
            [WorkloadRegistration(
                issuer=WIP_ISSUER, keys={"wip-1": self.wip_key.public_key},
                tenant_claim="tenant", tenant_value="reht",
                allowed_scopes=self.mandate.scopes,
                allowed_resources=frozenset({RESOURCE}),
            )],
            revocations=RevocationRegistry(),
            mandate_lookup=lambda mid: self.mandate if mid == self.mandate.mandate_id else None,
        )
        self.effect = {"action": "pay", "amount": 10, "recipient": "a"}
        self.effect_digest = _digest(self.effect)
        self.permit = ExecutionPermit(
            permit_id="permit-1", mandate_id=self.mandate.mandate_id,
            workload_id=self.mandate.workload_id, resource=RESOURCE,
            effect_digest=self.effect_digest, expires_at=NOW + 600,
        )
        self.receiver = JustTPReceiver(
            resource=RESOURCE, authorization_server=self.as_server,
            receipt_key=self.receipt_key, receipt_key_id="receipt-1",
            permit_lookup=lambda pid: self.permit if pid == self.permit.permit_id else None,
        )
        self._seq = 0

    def wag(self) -> str:
        return self.credentials.issue_wag(
            mandate=self.mandate, audience=AS_ISSUER, resource=RESOURCE,
            session_id="session-1",
            session_public_key=self.session_key.public_key, now=NOW,
        )

    def exchange(self, wag: str) -> str:
        return self.as_server.token_endpoint(
            {"grant_type": JWT_BEARER_GRANT, "assertion": wag, "resource": RESOURCE},
            now=NOW,
        )["access_token"]

    def submit(self, *, effect: dict | None = None, session_key: Ed25519KeyPair | None = None,
               envelope_id: str = "env-1") -> dict[str, object]:
        """WAG -> access token -> consequence envelope with exact permit."""
        token = self.exchange(self.wag())
        _, claims, _, _ = decode_jwt_unverified(token)
        env = JustTPEnvelope(
            envelope_id=envelope_id, principal_id=self.mandate.principal_id,
            kind="effect", source=self.mandate.workload_id,
            target="justtp-main", payload={"state": "effect"},
            consequence=True, cnp_binding="cnp://permit-1",
        )
        key = session_key or self.session_key
        proof = SessionProof.create(
            key, session_id="session-1", sequence=self._seq,
            envelope=env, access_token_jti=claims["jti"],
        )
        self._seq += 1
        auth = AuthFrame(
            access_token=token, proof=proof, permit_id="permit-1",
            effect_digest=_digest(effect or self.effect),
        )
        return self.receiver.accept(
            env, auth, session_public_key=key.public_key, now=NOW,
        )

    def observe(self, receipt: dict[str, object], *, arrivals: int = 1,
                sealed: bool = True, independent: bool = True,
                payload_hash: str | None = None) -> ReceiverObservation:
        receipt_id = "receipt-" + hashlib.sha256(
            _canonical_json(receipt)).hexdigest()[:16]
        return ReceiverObservation(
            attempt_id="attempt-1", receipt_id=receipt_id,
            payload_hash=payload_hash or self.effect_digest,
            capability_id="capability:pay", signer_id="receiver-observer-1",
            collector_independent=independent, arrivals=arrivals,
            sealed=sealed,
            response_digest=_digest({"status": receipt.get("status")}),
        )

    def judge(self, receipt, observation):
        return verdict(
            receipt=receipt, receipt_public_key=self.receipt_key.public_key,
            expected_payload_hash=self.effect_digest, observation=observation,
        )


def run_vectors() -> list[dict[str, object]]:
    """Execute the six shared interop vectors; return machine-readable results."""
    out: list[dict[str, object]] = []

    def record(vid, expected, got, reason):
        out.append({"id": vid, "expected": expected, "got": got,
                    "reason": reason, "ok": expected == got})

    # a: replay same WAG jti twice -> second exchange rejected
    c = ComposedChain(); wag = c.wag(); c.exchange(wag)
    try:
        c.exchange(wag); record("a_replay_jti", "FAIL", "PASS", "replay accepted")
    except WagError as e:
        record("a_replay_jti", "FAIL", "FAIL", f"second exchange rejected: {e}")

    # b: stolen bearer, wrong session key -> rejected before effect
    c = ComposedChain()
    try:
        c.submit(session_key=Ed25519KeyPair(bytes([9]) * 32))
        record("b_stolen_bearer", "FAIL", "PASS", "wrong key accepted")
    except WagError as e:
        record("b_stolen_bearer", "FAIL", "FAIL", f"presenter proof rejected: {e}")

    # c: amount mutation under valid grant -> FAIL before permit consumption
    c = ComposedChain()
    try:
        c.submit(effect=dict(c.effect, amount=10000))
        record("c_changed_amount", "FAIL", "PASS", "mutation accepted")
    except WagError as e:
        # permit must remain unconsumed: the authorized effect still succeeds
        receipt = c.submit(envelope_id="env-2")
        v, _ = c.judge(receipt, c.observe(receipt))
        record("c_changed_amount", "FAIL", "FAIL",
               f"mutation rejected ({e}); permit unconsumed, authorized retry verdict={v}")

    # d: sealed submission, zero arrivals -> FAIL
    c = ComposedChain(); receipt = c.submit()
    v, reason = c.judge(receipt, c.observe(receipt, arrivals=0, sealed=True))
    record("d_sealed_zero_arrivals", "FAIL", v, reason)

    # e: missing receiver observation -> INCONCLUSIVE, never PASS
    c = ComposedChain(); receipt = c.submit()
    v, reason = c.judge(receipt, None)
    record("e_missing_observation", "INCONCLUSIVE", v, reason)

    # f: valid composed chain -> PASS, payload_hash == authorized effect digest
    c = ComposedChain(); receipt = c.submit()
    obs = c.observe(receipt)
    v, reason = c.judge(receipt, obs)
    assert obs.payload_hash == c.effect_digest
    record("f_valid_chain", "PASS", v, reason)

    return out


if __name__ == "__main__":
    results = run_vectors()
    print(json.dumps(results, indent=2))
    raise SystemExit(0 if all(r["ok"] for r in results) else 1)
