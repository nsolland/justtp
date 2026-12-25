"""JustTP Value-Course Profile (VCP): additive application profile.

The native JustTP envelope carries bytes and receipts; it has no
semantics for the value-creation course a need travels: composition,
execution, verification, accumulation, value and reinvestment. The
domain mechanisms that own those stages (World Commander registry,
Avdekk, HEIMEL / Execution Permits, Genesis, the ACU framework) each
keep their bindings in local conventions, so the connections between
stages do not survive transfer between mechanisms.

This profile names the missing records and the shared stage-link
fields, carried unchanged inside the native eight-field envelope as
artifact payloads (consequence: false, cnp_binding: null). It does not
modify JustTP Core, does not compute return, does not qualify
competence, does not compose and does not authorise. Every record
carries authority: "NONE": transport of a record creates no authority
at the receiver; authority is established separately there (HEIMEL
owns mandate, Execution Permits own concrete consequence).

Records:
  need        -- an expressed need with referable identity; its
                 need_id is the course_id of the course it opens.
  status      -- a transported qualification status, derived only
                 from named verification records, with scope and
                 dependency versions.
  deviation   -- negative knowledge (Avviksskuffen): failed attempts,
                 errors, negative results, unexpected outcomes,
                 discarded hypotheses. Born CANDIDATE; a deviation is
                 candidate capital and is never booked as qualified.
  economic    -- one economic class per record: resource_consumption,
                 capital_formation, return, maintenance,
                 depreciation, reinvestment, realised_loss. The
                 classes are kept separate; no double counting. A
                 reinvestment record requires both a return reference
                 and a documented application reference: a saving is
                 not reinvestment until actually applied to new
                 capital building.

Stage links (shared profile fields, present on every record):
  need_id, composition_ref, execution_ref, verification_refs,
  evidence_refs, lineage_ref. These replace the four local conventions
  (composition_id+version in the registry, permit_id+effect digest in
  the WAG chain, evidence:// in Avdekk, lineage_id in the Continuity
  Kernel) with one named field set a receiver can follow.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

PROFILE_ID = "justtp-vcp/0.1"

RECORD_TYPES = ("need", "status", "deviation", "economic")

QUALIFICATION_STATUSES = ("CANDIDATE", "QUALIFIED", "REJECTED",
                          "SUSPENDED")

EPISTEMIC_STATUSES = ("fact", "hypothesis", "assumption", "uncertain")

DEVIATION_KINDS = ("failed_attempt", "error", "negative_result",
                   "unexpected_outcome", "discarded_hypothesis")

ECONOMIC_CLASSES = ("resource_consumption", "capital_formation",
                    "return", "maintenance", "depreciation",
                    "reinvestment", "realised_loss")

ECONOMIC_UNITS = ("seconds", "usd", "tokens", "joules",
                  "human_minutes", "unmeasured")

# Fields that would turn a transported record into an authority claim.
# A reference (permit_id plus effect digest under execution_ref) is a
# link, never authority; these keys assert authority itself and are
# rejected anywhere in a record, as are raw credential fields (the
# envelope rejects those too; the profile repeats the rule so a record
# is invalid even before wrapping).
_FORBIDDEN_KEYS = {
    "grants_authority", "grant_authority", "authority_grant",
    "mandate_grant", "authorised", "authorized", "is_authorised",
    "is_authorized", "api_key", "apikey", "access_token",
    "refresh_token", "password", "secret", "client_secret",
    "private_key",
}

_EPISTEMIC_RANK = {"uncertain": 0, "assumption": 1, "hypothesis": 2,
                   "fact": 3}


class ProfileError(ValueError):
    """A record violates the Value-Course Profile."""


def _require_text(value, field_name):
    if not isinstance(value, str) or not value.strip():
        raise ProfileError(f"{field_name} is required")
    return value


def _check_forbidden(value, path="record"):
    if isinstance(value, dict):
        for key, nested in value.items():
            normalised = str(key).strip().lower().replace("-", "_")
            if normalised in _FORBIDDEN_KEYS:
                raise ProfileError(
                    f"{path}.{key}: authority or credential material "
                    "must not be carried in a profile record")
            _check_forbidden(nested, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for item in value:
            _check_forbidden(item, path)


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def record_digest(record: dict) -> str:
    return hashlib.sha256(canonical(record)).hexdigest()


@dataclass(frozen=True)
class StageLinks:
    """The shared stage-link fields (gap: stage links as profile
    fields). All fields are references, never authority."""

    need_id: str | None = None
    composition_ref: dict | None = None
    execution_ref: dict | None = None
    verification_refs: tuple = ()
    evidence_refs: tuple = ()
    lineage_ref: dict | None = None

    def to_dict(self) -> dict:
        out: dict = {}
        if self.need_id is not None:
            out["need_id"] = self.need_id
        if self.composition_ref is not None:
            out["composition_ref"] = dict(self.composition_ref)
        if self.execution_ref is not None:
            out["execution_ref"] = dict(self.execution_ref)
        if self.verification_refs:
            out["verification_refs"] = [dict(r) for r in
                                         self.verification_refs]
        if self.evidence_refs:
            out["evidence_refs"] = [dict(r) for r in self.evidence_refs]
        if self.lineage_ref is not None:
            out["lineage_ref"] = dict(self.lineage_ref)
        return out

    @classmethod
    def from_dict(cls, data: dict | None) -> "StageLinks":
        data = data or {}
        return cls(
            need_id=data.get("need_id"),
            composition_ref=data.get("composition_ref"),
            execution_ref=data.get("execution_ref"),
            verification_refs=tuple(data.get("verification_refs") or ()),
            evidence_refs=tuple(data.get("evidence_refs") or ()),
            lineage_ref=data.get("lineage_ref"),
        )


def _validate_links(links: StageLinks) -> None:
    if links.composition_ref is not None:
        ref = links.composition_ref
        _require_text(ref.get("composition_id"),
                      "links.composition_ref.composition_id")
        _require_text(ref.get("version"),
                      "links.composition_ref.version")
    if links.execution_ref is not None:
        ref = links.execution_ref
        _require_text(ref.get("permit_id"),
                      "links.execution_ref.permit_id")
        _require_text(ref.get("effect_digest"),
                      "links.execution_ref.effect_digest")
    for ref in links.evidence_refs:
        value = ref.get("ref", "")
        sha = ref.get("sha256", "")
        if not (isinstance(value, str) and
                value == f"evidence://{sha}" and len(sha) == 64):
            raise ProfileError(
                "links.evidence_refs entries must be content-addressed "
                "evidence://<sha256> refs whose sha256 matches the ref")


def _base(record_type: str, record_id: str, course_id: str,
          links: StageLinks) -> dict:
    return {
        "profile": PROFILE_ID,
        "record_type": record_type,
        "record_id": record_id,
        "course_id": course_id,
        "authority": "NONE",
        "links": links.to_dict(),
    }


@dataclass(frozen=True)
class NeedRecord:
    """Gap 1: a need post type with referable identity. The need_id
    is the course_id every later record in the course links to."""

    need_id: str
    principal_id: str
    statement: str
    intent: str
    desired_result: str
    epistemic_status: str = "hypothesis"
    constraints: tuple = ()
    links: StageLinks = field(default_factory=StageLinks)

    def to_dict(self) -> dict:
        _require_text(self.need_id, "need_id")
        _require_text(self.principal_id, "principal_id")
        _require_text(self.statement, "statement")
        _require_text(self.intent, "intent")
        _require_text(self.desired_result, "desired_result")
        if self.epistemic_status not in EPISTEMIC_STATUSES:
            raise ProfileError(
                f"epistemic_status must be one of {EPISTEMIC_STATUSES}")
        if self.epistemic_status == "fact" and not (
                self.links.evidence_refs and
                self.links.verification_refs):
            raise ProfileError(
                "a need stated as fact requires evidence and "
                "verification references; a hypothesis must travel "
                "as a hypothesis")
        _validate_links(self.links)
        record = _base("need", self.need_id, self.need_id, self.links)
        record.update({
            "principal_id": self.principal_id,
            "statement": self.statement,
            "intent": self.intent,
            "desired_result": self.desired_result,
            "epistemic_status": self.epistemic_status,
            "constraints": list(self.constraints),
        })
        _check_forbidden(record)
        return record


@dataclass(frozen=True)
class StatusRecord:
    """Gap 3: a transported qualification status. Status is derived
    only from the subject's own named verification records; a claimed
    QUALIFIED with empty derived_from is invalid, mirroring the
    registry rule that such a claim falls back to CANDIDATE."""

    subject_record_id: str
    subject_record_type: str
    status: str
    derived_from: tuple
    scope: str
    course_id: str = ""
    dependency_versions: tuple = ()
    verifier: str = ""
    subject_composer: str = ""

    def to_dict(self) -> dict:
        _require_text(self.subject_record_id, "subject_record_id")
        _require_text(self.subject_record_type, "subject_record_type")
        _require_text(self.scope, "scope")
        if self.status not in QUALIFICATION_STATUSES:
            raise ProfileError(
                f"status must be one of {QUALIFICATION_STATUSES}")
        derived = derive_status(self.derived_from,
                                subject_record_type=(
                                    self.subject_record_type))
        if self.status == "QUALIFIED":
            _require_text(self.verifier, "verifier")
            if self.subject_composer and \
                    self.verifier == self.subject_composer:
                raise ProfileError(
                    "verifier must be independent of the subject's "
                    "composer")
            if derived != "QUALIFIED":
                raise ProfileError(
                    "claimed QUALIFIED is not derivable from the "
                    f"named verification records (derived: {derived})")
        if self.status == "REJECTED" and derived != "REJECTED":
            raise ProfileError(
                "claimed REJECTED is not derivable from the named "
                "verification records")
        record_id = "status:" + record_digest({
            "subject": self.subject_record_id,
            "derived_from": [r.get("ref") for r in self.derived_from],
        })[:16]
        record = _base("status", record_id,
                       self.course_id or self.subject_record_id,
                       StageLinks())
        record.update({
            "subject_record_id": self.subject_record_id,
            "subject_record_type": self.subject_record_type,
            "status": self.status,
            "derived_from": [dict(r) for r in self.derived_from],
            "derived_status": derived,
            "scope": self.scope,
            "dependency_versions": [dict(d) for d in
                                     self.dependency_versions],
            "verifier": self.verifier,
            "subject_composer": self.subject_composer,
        })
        _check_forbidden(record)
        return record


def derive_status(verification_records,
                  *, subject_record_type: str = "") -> str:
    """Derive a qualification status from named verification records
    alone, following the registry's rule: status comes only from the
    subject's own verification records, never from assertion.

    REJECTED if any named record rejects. QUALIFIED if at least one
    named record verifies; where the subject is a deviation, that
    record must be application evidence (documented value in
    application), because a deviation is candidate capital until
    application yields documented value. Otherwise CANDIDATE.
    """
    verdicts = []
    for record in verification_records or ():
        verdict = str(record.get("verdict", "")).upper()
        if verdict:
            verdicts.append((verdict, str(record.get("kind", ""))))
    if any(v == "REJECTED" for v, _ in verdicts):
        return "REJECTED"
    verifying = [k for v, k in verdicts if v in ("VERIFIED", "PASS")]
    if verifying:
        if subject_record_type == "deviation" and \
                "application_evidence" not in verifying:
            return "CANDIDATE"
        return "QUALIFIED"
    return "CANDIDATE"


def status_currency(status_record: dict,
                    current_dependency_versions) -> str:
    """Whether a transported status still stands against the
    receiver's current dependency versions. A dependency whose
    version or digest changed, or that is absent at the receiver,
    suspends the status: a qualified solution does not keep
    unconditional qualification when its dependencies change."""
    recorded = {d.get("dependency"): d for d in
                status_record.get("dependency_versions") or ()}
    if not recorded:
        return status_record.get("status", "CANDIDATE")
    current = {d.get("dependency"): d for d in
               current_dependency_versions or ()}
    for name, old in recorded.items():
        now = current.get(name)
        if now is None:
            return "SUSPENDED"
        if old.get("version") != now.get("version"):
            return "SUSPENDED"
        if old.get("digest") and now.get("digest") and \
                old["digest"] != now["digest"]:
            return "SUSPENDED"
    return status_record.get("status", "CANDIDATE")


@dataclass(frozen=True)
class DeviationRecord:
    """Gap 4: negative knowledge with candidate status
    (Avviksskuffen). capital_status is fixed CANDIDATE by
    construction; there is no field by which a deviation can be
    booked as qualified capital. Promotion is only possible through
    a separate status record whose derivation includes application
    evidence (see derive_status)."""

    deviation_id: str
    course_id: str
    kind: str
    description: str
    basis: str
    links: StageLinks = field(default_factory=StageLinks)

    def to_dict(self) -> dict:
        _require_text(self.deviation_id, "deviation_id")
        _require_text(self.course_id, "course_id")
        _require_text(self.description, "description")
        _require_text(self.basis, "basis")
        if self.kind not in DEVIATION_KINDS:
            raise ProfileError(
                f"kind must be one of {DEVIATION_KINDS}")
        _validate_links(self.links)
        record = _base("deviation", self.deviation_id, self.course_id,
                       self.links)
        record.update({
            "kind": self.kind,
            "description": self.description,
            "basis": self.basis,
            "capital_status": "CANDIDATE",
        })
        _check_forbidden(record)
        return record


@dataclass(frozen=True)
class EconomicRecord:
    """Gap 5: economic records bound to the documented course. One
    class per record; splits are separate records, never a record
    with two classes, so input and value cannot be double counted.
    Unmeasurable quantities are recorded with unit "unmeasured" and
    value null, never silently estimated."""

    econ_id: str
    course_id: str
    econ_class: str
    unit: str
    subject_ref: str
    basis: str
    value: float | None = None
    links: StageLinks = field(default_factory=StageLinks)
    return_ref: str | None = None
    application_ref: str | None = None

    def to_dict(self) -> dict:
        _require_text(self.econ_id, "econ_id")
        _require_text(self.course_id, "course_id")
        _require_text(self.subject_ref, "subject_ref")
        _require_text(self.basis, "basis")
        if self.econ_class not in ECONOMIC_CLASSES:
            raise ProfileError(
                f"econ_class must be one of {ECONOMIC_CLASSES}")
        if self.unit not in ECONOMIC_UNITS:
            raise ProfileError(
                f"unit must be one of {ECONOMIC_UNITS}")
        if self.unit == "unmeasured":
            if self.value is not None:
                raise ProfileError(
                    "an unmeasured quantity carries no value; record "
                    "the gap, do not estimate it")
        elif self.value is None:
            raise ProfileError(
                "a measured unit requires a value; use unit "
                "'unmeasured' for a gap")
        if self.econ_class == "reinvestment":
            _require_text(self.return_ref,
                          "return_ref (reinvestment requires the "
                          "return it applies)")
            _require_text(self.application_ref,
                          "application_ref (a saving is not "
                          "reinvestment until documented application "
                          "to new capital building)")
        _validate_links(self.links)
        record = _base("economic", self.econ_id, self.course_id,
                       self.links)
        record.update({
            "econ_class": self.econ_class,
            "unit": self.unit,
            "value": self.value,
            "subject_ref": self.subject_ref,
            "basis": self.basis,
        })
        if self.return_ref is not None:
            record["return_ref"] = self.return_ref
        if self.application_ref is not None:
            record["application_ref"] = self.application_ref
        _check_forbidden(record)
        return record


def wrap_record(record: dict, *, envelope_id: str, principal_id: str,
                source: str, target: str):
    """Carry a profile record in the native eight-field envelope,
    unchanged: kind artifact, consequence false, cnp_binding null.
    The record is the payload; the envelope gains no semantics."""
    from justtp import TransportEnvelope

    if record.get("profile") != PROFILE_ID:
        raise ProfileError("record is not a Value-Course Profile record")
    if record.get("record_type") not in RECORD_TYPES:
        raise ProfileError("record_type is not a profile record type")
    envelope = TransportEnvelope(
        envelope_id=envelope_id,
        principal_id=principal_id,
        kind="artifact",
        source=source,
        target=target,
        payload={"profile": PROFILE_ID,
                 "record_type": record["record_type"],
                 "record": record},
        consequence=False,
        cnp_binding=None,
    )
    envelope.validate()
    return envelope


def unwrap_record(envelope_dict: dict) -> dict:
    """Extract the profile record from a received envelope dict.
    Validation of the record itself is the checker's job; this only
    confirms the carriage shape."""
    payload = envelope_dict.get("payload") or {}
    if payload.get("profile") != PROFILE_ID:
        raise ProfileError("envelope does not carry a VCP record")
    record = payload.get("record")
    if not isinstance(record, dict):
        raise ProfileError("envelope payload has no record object")
    return record
