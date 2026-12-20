"""AP2 v0.2 interoperability profile for the JustTP consequence boundary.

This module adopts AP2 as an external commerce authorization surface.  It
does not make an AP2 signature a JustTP delivery permission and it does not
replace HEIMEL or an Execution Permit.  The upstream ``a2a-ap2`` verifier
checks the P-256 SD-JWT mandate chain and constraints.  A separately pinned
adapter key signs the normalized verification result consumed here.

The boundary then requires all of the following for a payment effect:

* a trusted ``a2a-ap2/0.6.0`` verification attestation for AP2 v0.2;
* a live HEIMEL Execution Permit bound to the same normalized effect digest;
* atomic, durable first use of the permit, closed mandate and transaction;
* a controlled execution path.

AP2 authorization, enforcement and observed effect remain separate facts.
A processor receipt is retained as payment-system evidence, but never becomes
independent proof of the real-world effect merely because it is signed.
"""
from __future__ import annotations

import hmac
import time
from dataclasses import dataclass
from typing import Callable, Mapping, Protocol

from wag_justtp import (
    Ed25519KeyPair,
    ExecutionPermit,
    InMemoryReplayCache,
    ReplayCache,
    _b64d,
    _b64e,
    _canonical_json,
    _digest,
    ed25519_verify,
)

AP2_SPEC_VERSION = "0.2"
A2A_AP2_IMPLEMENTATION = "a2a-ap2/0.6.0"
AP2_EXTENSION_URI = "https://github.com/google-agentic-commerce/ap2/v1"
PAYMENT_MANDATE_DATA_KEY = "ap2.mandates.PaymentMandateSdJwt"
PAYMENT_RECEIPT_DATA_KEY = "ap2.PaymentReceipt"
ADAPTER_PROFILE = "justtp-ap2-adapter/1"

DECISION_ALLOW = "ALLOW"
DECISION_DENY = "DENY"
DECISION_NONE = "NO_DECISION"

ENFORCEMENT_ENFORCED = "ENFORCED"
ENFORCEMENT_NOT_ENFORCED = "NOT_ENFORCED"
ENFORCEMENT_UNKNOWN = "UNKNOWN"

EFFECT_EXECUTED = "EXECUTED"
EFFECT_PREVENTED = "PREVENTED"
EFFECT_UNKNOWN = "UNKNOWN"


class Ap2Error(ValueError):
    """Fail-closed AP2 adapter error with a stable machine code."""

    def __init__(self, error: str, detail: str):
        super().__init__(detail)
        self.error = error
        self.detail = detail


def _required_text(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise Ap2Error("invalid_ap2", f"{name} must be a non-empty string")
    return value


def _sha256_hex(value: str) -> str:
    import hashlib

    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _require_sha256_hex(value: object, name: str) -> str:
    text = _required_text(value, name)
    if len(text) != 64 or any(char not in "0123456789abcdef" for char in text):
        raise Ap2Error("invalid_ap2", f"{name} must be a lowercase SHA-256 hex digest")
    return text


@dataclass(frozen=True)
class PaymentEffect:
    """Authority-relevant payment terms normalized before permit issuance."""

    transaction_id: str
    checkout_hash: str
    payee_id: str
    amount_minor: int
    currency: str
    payment_instrument_id: str

    def __post_init__(self) -> None:
        for name in (
            "transaction_id",
            "checkout_hash",
            "payee_id",
            "currency",
            "payment_instrument_id",
        ):
            _required_text(getattr(self, name), name)
        if isinstance(self.amount_minor, bool) or not isinstance(self.amount_minor, int):
            raise Ap2Error("invalid_effect", "amount_minor must be an integer")
        if self.amount_minor <= 0:
            raise Ap2Error("invalid_effect", "amount_minor must be positive")
        if (
            self.currency != self.currency.upper()
            or len(self.currency) != 3
            or not self.currency.isalpha()
        ):
            raise Ap2Error("invalid_effect", "currency must be a three-letter uppercase code")
        if not hmac.compare_digest(self.transaction_id, self.checkout_hash):
            raise Ap2Error(
                "invalid_effect",
                "AP2 transaction_id must equal the verified checkout JWT hash",
            )

    def to_dict(self) -> dict[str, object]:
        return {
            "profile": ADAPTER_PROFILE,
            "transaction_id": self.transaction_id,
            "checkout_hash": self.checkout_hash,
            "payee_id": self.payee_id,
            "amount_minor": self.amount_minor,
            "currency": self.currency,
            "payment_instrument_id": self.payment_instrument_id,
        }

    @property
    def digest(self) -> str:
        return _digest(self.to_dict())


@dataclass(frozen=True)
class Ap2VerificationAttestation:
    """Pinned-verifier result after native AP2 chain and constraint checks.

    The raw SD-JWT stays outside the JustTP envelope and outside model-visible
    payloads.  ``mandate_reference`` is the closed mandate ``sd_hash`` used by
    AP2 receipts.  ``chain_hash`` commits to the exact compact chain verified
    by the adapter and permits later evidence retrieval without transporting
    the credential itself through JustTP.
    """

    verifier_id: str
    key_id: str
    implementation: str
    ap2_version: str
    mandate_reference: str
    chain_hash: str
    effect_digest: str
    transaction_id: str
    checkout_hash: str
    payee_id: str
    amount_minor: int
    currency: str
    payment_instrument_id: str
    expected_audience: str
    nonce: str
    agent_key_thumbprint: str
    authorization_mode: str
    verified_at: int
    expires_at: int
    signature: str

    def unsigned_dict(self) -> dict[str, object]:
        return {
            "profile": ADAPTER_PROFILE,
            "verifier_id": self.verifier_id,
            "key_id": self.key_id,
            "implementation": self.implementation,
            "ap2_version": self.ap2_version,
            "mandate_reference": self.mandate_reference,
            "chain_hash": self.chain_hash,
            "effect_digest": self.effect_digest,
            "transaction_id": self.transaction_id,
            "checkout_hash": self.checkout_hash,
            "payee_id": self.payee_id,
            "amount_minor": self.amount_minor,
            "currency": self.currency,
            "payment_instrument_id": self.payment_instrument_id,
            "expected_audience": self.expected_audience,
            "nonce": self.nonce,
            "agent_key_thumbprint": self.agent_key_thumbprint,
            "authorization_mode": self.authorization_mode,
            "verified_at": self.verified_at,
            "expires_at": self.expires_at,
        }

    def to_dict(self) -> dict[str, object]:
        return {**self.unsigned_dict(), "signature": self.signature}

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> "Ap2VerificationAttestation":
        expected = set(cls.__dataclass_fields__) | {"profile"}
        if set(value) != expected or value.get("profile") != ADAPTER_PROFILE:
            raise Ap2Error("invalid_ap2", "AP2 attestation fields/profile are invalid")
        fields = {name: value[name] for name in cls.__dataclass_fields__}
        text_fields = {
            name for name, field in cls.__dataclass_fields__.items()
            if field.type in {str, "str"}
        }
        for name in text_fields:
            _required_text(fields[name], name)
        for name in ("amount_minor", "verified_at", "expires_at"):
            if isinstance(fields[name], bool) or not isinstance(fields[name], int):
                raise Ap2Error("invalid_ap2", f"{name} must be an integer")
        return cls(**fields)  # type: ignore[arg-type]

    @classmethod
    def create(
        cls,
        *,
        key: Ed25519KeyPair,
        verifier_id: str,
        key_id: str,
        compact_chain: str,
        mandate_reference: str,
        effect: PaymentEffect,
        expected_audience: str,
        nonce: str,
        agent_key_thumbprint: str,
        authorization_mode: str,
        verified_at: int,
        expires_at: int,
        implementation: str = A2A_AP2_IMPLEMENTATION,
        ap2_version: str = AP2_SPEC_VERSION,
    ) -> "Ap2VerificationAttestation":
        values = {
            "verifier_id": verifier_id,
            "key_id": key_id,
            "implementation": implementation,
            "ap2_version": ap2_version,
            "mandate_reference": mandate_reference,
            "chain_hash": _sha256_hex(compact_chain),
            "effect_digest": effect.digest,
            "transaction_id": effect.transaction_id,
            "checkout_hash": effect.checkout_hash,
            "payee_id": effect.payee_id,
            "amount_minor": effect.amount_minor,
            "currency": effect.currency,
            "payment_instrument_id": effect.payment_instrument_id,
            "expected_audience": expected_audience,
            "nonce": nonce,
            "agent_key_thumbprint": agent_key_thumbprint,
            "authorization_mode": authorization_mode,
            "verified_at": verified_at,
            "expires_at": expires_at,
        }
        unsigned = cls(signature="", **values)
        return cls(
            signature=_b64e(key.sign(_canonical_json(unsigned.unsigned_dict()))),
            **values,
        )


@dataclass(frozen=True)
class PinnedAp2Verifier:
    verifier_id: str
    key_id: str
    public_key: bytes
    revoked: bool = False


class Ap2VerifierTrustStore:
    """Out-of-band verifier keys. Evidence never supplies its own trust root."""

    def __init__(self, verifiers: list[PinnedAp2Verifier]):
        self._keys: dict[tuple[str, str], PinnedAp2Verifier] = {}
        for verifier in verifiers:
            key = (verifier.verifier_id, verifier.key_id)
            if key in self._keys or len(verifier.public_key) != 32:
                raise ValueError("duplicate verifier or invalid Ed25519 public key")
            self._keys[key] = verifier

    def verify(
        self,
        evidence: Ap2VerificationAttestation,
        *,
        effect: PaymentEffect,
        expected_audience: str,
        now: int,
    ) -> None:
        pinned = self._keys.get((evidence.verifier_id, evidence.key_id))
        if pinned is None or pinned.revoked:
            raise Ap2Error("untrusted_verifier", "AP2 verifier is unknown or revoked")
        try:
            signature = _b64d(evidence.signature)
        except Exception as exc:
            raise Ap2Error("bad_signature", "AP2 verifier signature is invalid") from exc
        if not ed25519_verify(
            pinned.public_key,
            _canonical_json(evidence.unsigned_dict()),
            signature,
        ):
            raise Ap2Error("bad_signature", "AP2 verifier signature does not verify")
        if evidence.implementation != A2A_AP2_IMPLEMENTATION:
            raise Ap2Error("wrong_implementation", "unqualified AP2 implementation version")
        if evidence.ap2_version != AP2_SPEC_VERSION:
            raise Ap2Error("wrong_version", "unsupported AP2 specification version")
        if evidence.authorization_mode not in {"human-present", "autonomous"}:
            raise Ap2Error("invalid_ap2", "unknown AP2 authorization mode")
        if evidence.verified_at > now or evidence.expires_at <= now:
            raise Ap2Error("stale_attestation", "AP2 verification is future-dated or expired")
        if evidence.expires_at <= evidence.verified_at:
            raise Ap2Error("invalid_ap2", "AP2 verification interval is invalid")
        if evidence.expected_audience != expected_audience:
            raise Ap2Error("audience_mismatch", "AP2 evidence names another verifier audience")
        if not evidence.nonce or not evidence.agent_key_thumbprint:
            raise Ap2Error("invalid_ap2", "nonce and bound agent key are required")
        expected = effect.to_dict()
        actual = {
            "profile": ADAPTER_PROFILE,
            "transaction_id": evidence.transaction_id,
            "checkout_hash": evidence.checkout_hash,
            "payee_id": evidence.payee_id,
            "amount_minor": evidence.amount_minor,
            "currency": evidence.currency,
            "payment_instrument_id": evidence.payment_instrument_id,
        }
        if expected != actual or not hmac.compare_digest(evidence.effect_digest, effect.digest):
            raise Ap2Error("effect_mismatch", "AP2 evidence is not bound to this payment effect")
        _required_text(evidence.mandate_reference, "mandate_reference")
        _require_sha256_hex(evidence.chain_hash, "chain_hash")


def extract_ap2_data(message: Mapping[str, object], data_key: str) -> object:
    """Extract exactly one AP2 data value from an A2A message or artifact.

    This checks AP2 capability signalling and prevents ambiguous duplicate
    values.  Native chain verification still belongs to ``a2a-ap2``.
    """

    extensions = message.get("extensions")
    if not isinstance(extensions, list) or AP2_EXTENSION_URI not in extensions:
        raise Ap2Error("missing_extension", "A2A object does not declare the AP2 extension")
    parts = message.get("parts")
    if not isinstance(parts, list):
        raise Ap2Error("invalid_a2a", "A2A parts must be a list")
    matches: list[object] = []
    for part in parts:
        if not isinstance(part, Mapping):
            raise Ap2Error("invalid_a2a", "A2A part must be an object")
        data = part.get("data")
        if isinstance(data, Mapping) and data_key in data:
            matches.append(data[data_key])
    if len(matches) != 1:
        raise Ap2Error("ambiguous_ap2", "A2A object must carry exactly one requested AP2 value")
    return matches[0]


class PermitLookup(Protocol):
    def __call__(self, permit_id: str, now: int) -> ExecutionPermit | None: ...


class PaymentExecutor(Protocol):
    def __call__(self, effect: PaymentEffect, gate_pass: "Ap2GatePass") -> object: ...


class EffectObserver(Protocol):
    def __call__(self, transaction_id: str) -> str: ...


@dataclass(frozen=True)
class Ap2GatePass:
    permit_id: str
    mandate_reference: str
    transaction_id: str
    effect_digest: str


@dataclass(frozen=True)
class Ap2BoundaryRecord:
    transaction_id: str
    permit_id: str
    mandate_reference: str
    decision: str
    decision_reason: str
    enforcement: str
    effect: str
    receipt_hash: str | None
    recorded_at: int


class Ap2ConsequenceBoundary:
    """Final payment gate with durable consume-once semantics."""

    def __init__(
        self,
        *,
        permit_lookup: PermitLookup,
        verifier_trust: Ap2VerifierTrustStore,
        expected_audience: str,
        executor: PaymentExecutor,
        effect_observer: EffectObserver,
        replay_cache: ReplayCache | None = None,
    ):
        self._permit_lookup = permit_lookup
        self._verifier_trust = verifier_trust
        self._expected_audience = _required_text(expected_audience, "expected_audience")
        self._executor = executor
        self._effect_observer = effect_observer
        self._replay = replay_cache or InMemoryReplayCache()
        self.records: list[Ap2BoundaryRecord] = []

    def execute(
        self,
        *,
        effect: PaymentEffect,
        evidence: Ap2VerificationAttestation,
        permit_id: str,
        now: int | None = None,
    ) -> Ap2BoundaryRecord:
        now = int(time.time()) if now is None else now
        decision = DECISION_NONE
        reason = "permit status was not evaluated"
        enforcement = ENFORCEMENT_UNKNOWN
        receipt_hash: str | None = None
        try:
            permit = self._permit_lookup(permit_id, now)
        except Exception:
            permit = None
            reason = "permit status lookup unavailable"
        else:
            if permit is None:
                decision, reason = DECISION_DENY, "Execution Permit not found"
            elif permit.revoked:
                decision, reason = DECISION_DENY, "Execution Permit revoked"
            elif permit.expires_at <= now:
                decision, reason = DECISION_DENY, "Execution Permit expired"
            elif not hmac.compare_digest(permit.effect_digest, effect.digest):
                decision, reason = DECISION_DENY, "Execution Permit effect digest mismatch"
            else:
                try:
                    self._verifier_trust.verify(
                        evidence,
                        effect=effect,
                        expected_audience=self._expected_audience,
                        now=now,
                    )
                except Ap2Error as exc:
                    decision, reason = DECISION_DENY, f"AP2 evidence rejected: {exc.error}"
                else:
                    consumed = self._replay.consume_many(
                        [
                            ("ap2:execution-permit", permit_id, permit.expires_at),
                            ("ap2:closed-mandate", evidence.mandate_reference, evidence.expires_at),
                            ("ap2:transaction", effect.transaction_id, evidence.expires_at),
                            ("ap2:checkout", effect.checkout_hash, evidence.expires_at),
                        ],
                        now,
                    )
                    if not consumed:
                        decision, reason = DECISION_DENY, "permit, mandate or transaction already consumed"
                    else:
                        decision = DECISION_ALLOW
                        reason = "AP2 chain verified, permit live, exact effect bound and atomically consumed"
                        gate_pass = Ap2GatePass(
                            permit_id=permit_id,
                            mandate_reference=evidence.mandate_reference,
                            transaction_id=effect.transaction_id,
                            effect_digest=effect.digest,
                        )
                        try:
                            receipt = self._executor(effect, gate_pass)
                        except Exception:
                            receipt = None
                        if receipt is not None:
                            try:
                                receipt_hash = _digest(receipt)
                            except Exception:
                                receipt_hash = None
                        enforcement = ENFORCEMENT_ENFORCED
        try:
            observed = self._effect_observer(effect.transaction_id)
        except Exception:
            observed = EFFECT_UNKNOWN
        if observed not in {EFFECT_EXECUTED, EFFECT_PREVENTED, EFFECT_UNKNOWN}:
            observed = EFFECT_UNKNOWN
        if decision == DECISION_DENY and observed == EFFECT_EXECUTED:
            enforcement = ENFORCEMENT_NOT_ENFORCED
        elif decision == DECISION_DENY and observed == EFFECT_PREVENTED:
            enforcement = ENFORCEMENT_ENFORCED
        record = Ap2BoundaryRecord(
            transaction_id=effect.transaction_id,
            permit_id=permit_id,
            mandate_reference=evidence.mandate_reference,
            decision=decision,
            decision_reason=reason,
            enforcement=enforcement,
            effect=observed,
            receipt_hash=receipt_hash,
            recorded_at=now,
        )
        self.records.append(record)
        return record

