"""Value-Course Profile tests, including the five receiver risks as
conformance cases. Synthetic conformance only: these tests establish
that the profile's contracts hold their rules, not that any economic
value was realised."""

import pytest

from justtp import InMemoryTransport, JustTP
from justtp_vcp import (
    DeviationRecord,
    EconomicRecord,
    NeedRecord,
    ProfileError,
    StageLinks,
    StatusRecord,
    derive_status,
    status_currency,
    unwrap_record,
    wrap_record,
)

SHA = "a" * 64
EVIDENCE = ({"ref": f"evidence://{SHA}", "sha256": SHA,
             "kind": "run_result"},)


def make_need(**overrides):
    fields = dict(
        need_id="need-1",
        principal_id="principal-1",
        statement="Fleet status must be visible before decisions",
        intent="situational awareness",
        desired_result="a verified fleet status composition",
        epistemic_status="hypothesis",
    )
    fields.update(overrides)
    return NeedRecord(**fields).to_dict()


def verification(ref="ver-1", verdict="VERIFIED", kind=""):
    return {"ref": ref, "verdict": verdict, "kind": kind}


def make_status(**overrides):
    fields = dict(
        subject_record_id="composition:fleet-status",
        subject_record_type="composition",
        status="QUALIFIED",
        derived_from=(verification(),),
        scope="read-only fleet status on the WC MCP surface",
        course_id="need-1",
        verifier="independent-verifier",
        subject_composer="avdekk-compose",
        dependency_versions=(
            {"dependency": "wc-mcp:list_machines", "version": "1",
             "digest": "d1"},),
    )
    fields.update(overrides)
    return StatusRecord(**fields).to_dict()


# --- carriage ------------------------------------------------------

def test_records_travel_in_the_unchanged_native_envelope():
    transport = InMemoryTransport()
    tp = JustTP(transport)
    tp.register_endpoint("sender")
    tp.register_endpoint("receiver")
    envelope = wrap_record(make_need(), envelope_id="env-1",
                           principal_id="principal-1",
                           source="sender", target="receiver")
    assert envelope.kind == "artifact"
    assert envelope.consequence is False
    assert envelope.cnp_binding is None
    receipt = tp.send(envelope)
    assert receipt["status"] == "delivered"
    received = transport.receive("receiver")
    record = unwrap_record(received[0].to_dict())
    assert record["record_type"] == "need"
    assert record["authority"] == "NONE"


def test_need_id_is_the_course_identity():
    record = make_need()
    assert record["course_id"] == "need-1"
    assert record["record_id"] == "need-1"


# --- receiver risk 1: hypothesis must not become fact --------------

def test_hypothesis_cannot_be_stated_as_fact_without_evidence():
    with pytest.raises(ProfileError):
        make_need(epistemic_status="fact")


def test_fact_with_evidence_and_verification_refs_is_carried():
    links = StageLinks(
        evidence_refs=EVIDENCE,
        verification_refs=({"ref": "ver-1"},))
    record = make_need(epistemic_status="fact", links=links)
    assert record["epistemic_status"] == "fact"


# --- receiver risk 2: candidate must not become qualified ----------

def test_qualified_with_empty_derivation_is_invalid():
    with pytest.raises(ProfileError):
        make_status(derived_from=())


def test_derive_status_rules():
    assert derive_status(()) == "CANDIDATE"
    assert derive_status((verification(),)) == "QUALIFIED"
    assert derive_status((verification(verdict="REJECTED"),)) == \
        "REJECTED"
    # A deviation qualifies only on application evidence.
    assert derive_status((verification(),),
                         subject_record_type="deviation") == "CANDIDATE"
    assert derive_status(
        (verification(kind="application_evidence"),),
        subject_record_type="deviation") == "QUALIFIED"


def test_deviation_cannot_be_constructed_as_qualified_without_application():
    with pytest.raises(ProfileError):
        StatusRecord(
            subject_record_id="dev-1", subject_record_type="deviation",
            status="QUALIFIED", derived_from=(verification(),),
            scope="deviation reuse", course_id="need-1",
            verifier="independent-verifier",
            subject_composer="avdekk-compose").to_dict()


def test_qualification_requires_an_independent_verifier():
    with pytest.raises(ProfileError):
        make_status(verifier="avdekk-compose")


def test_deviation_is_candidate_by_construction():
    record = DeviationRecord(
        deviation_id="dev-1", course_id="need-1",
        kind="negative_result",
        description="scratch arm produced no reusable composition",
        basis="run record exec-7, check ok but nothing registered",
    ).to_dict()
    assert record["capital_status"] == "CANDIDATE"
    assert "qualification_status" not in record


# --- receiver risk 3: a saving is not reinvestment ------------------

def test_reinvestment_requires_return_and_application_refs():
    with pytest.raises(ProfileError):
        EconomicRecord(
            econ_id="econ-1", course_id="need-1",
            econ_class="reinvestment", unit="seconds", value=12.0,
            subject_ref="composition:fleet-status",
            basis="time saved by reuse",
        ).to_dict()
    with pytest.raises(ProfileError):
        EconomicRecord(
            econ_id="econ-1", course_id="need-1",
            econ_class="reinvestment", unit="seconds", value=12.0,
            subject_ref="composition:fleet-status",
            basis="time saved, applied to nothing documented",
            return_ref="econ-return-1",
        ).to_dict()


def test_reinvestment_with_both_refs_is_carried():
    record = EconomicRecord(
        econ_id="econ-3", course_id="need-1",
        econ_class="reinvestment", unit="seconds", value=12.0,
        subject_ref="composition:fleet-status",
        basis="documented return applied to building composition 2",
        return_ref="econ-return-1", application_ref="econ-capital-2",
    ).to_dict()
    assert record["econ_class"] == "reinvestment"


def test_unmeasured_gap_carries_no_estimated_value():
    record = EconomicRecord(
        econ_id="econ-gap", course_id="need-1",
        econ_class="resource_consumption", unit="unmeasured",
        value=None, subject_ref="course",
        basis="human minutes not metered in this loop",
    ).to_dict()
    assert record["value"] is None
    with pytest.raises(ProfileError):
        EconomicRecord(
            econ_id="econ-gap2", course_id="need-1",
            econ_class="resource_consumption", unit="unmeasured",
            value=30.0, subject_ref="course",
            basis="estimated human minutes",
        ).to_dict()


def test_economic_classes_are_single_and_separate():
    for cls in ("resource_consumption", "capital_formation", "return",
                "maintenance", "depreciation", "realised_loss"):
        record = EconomicRecord(
            econ_id=f"econ-{cls}", course_id="need-1",
            econ_class=cls, unit="seconds", value=1.0,
            subject_ref="composition:fleet-status", basis="measured",
        ).to_dict()
        assert record["econ_class"] == cls


# --- receiver risk 4: no authority travels --------------------------

def test_authority_material_is_rejected_in_records():
    with pytest.raises(ProfileError):
        NeedRecord(
            need_id="need-x", principal_id="p", statement="s",
            intent="i", desired_result="d",
            constraints=({"grants_authority": True},),
        ).to_dict()
    with pytest.raises(ProfileError):
        EconomicRecord(
            econ_id="econ-x", course_id="need-1",
            econ_class="return", unit="usd", value=1.0,
            subject_ref="s", basis="b",
            links=StageLinks(execution_ref={
                "permit_id": "permit-1", "effect_digest": "d",
                "api_key": "should-not-travel"}),
        ).to_dict()


def test_execution_reference_is_a_link_not_authority():
    links = StageLinks(execution_ref={
        "permit_id": "permit-1", "effect_digest": "abc"})
    record = make_need(links=links)
    assert record["authority"] == "NONE"
    assert record["links"]["execution_ref"]["permit_id"] == "permit-1"


# --- receiver risk 5: dependency change suspends --------------------

def test_dependency_change_suspends_qualification():
    record = make_status()
    current = ({"dependency": "wc-mcp:list_machines", "version": "1",
                "digest": "d1"},)
    assert status_currency(record, current) == "QUALIFIED"
    changed = ({"dependency": "wc-mcp:list_machines", "version": "2",
                 "digest": "d1"},)
    assert status_currency(record, changed) == "SUSPENDED"
    missing = ()
    assert status_currency(record, missing) == "SUSPENDED"


# --- stage links ----------------------------------------------------

def test_stage_links_validate_evidence_addressing():
    bad = StageLinks(evidence_refs=(
        {"ref": "file:///tmp/result.json", "sha256": SHA},))
    with pytest.raises(ProfileError):
        make_need(links=bad)
    good = make_need(links=StageLinks(evidence_refs=EVIDENCE))
    assert good["links"]["evidence_refs"][0]["ref"] == \
        f"evidence://{SHA}"
