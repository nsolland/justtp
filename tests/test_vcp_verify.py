"""Tests for the independent VCP conformance checker. The checker
imports neither the profile implementation nor justtp core; these
tests feed it raw dicts, including mutated wire forms, which is the
receiver's actual situation."""

import copy
import json

from justtp_vcp import (
    DeviationRecord,
    EconomicRecord,
    NeedRecord,
    StageLinks,
    StatusRecord,
    wrap_record,
)
from vcp_verify import check_course

SHA = "b" * 64
EXPORT = {"ver-1": {"verdict": "VERIFIED", "kind": ""},
          "ver-app": {"verdict": "VERIFIED",
                      "kind": "application_evidence"}}


def course():
    need = NeedRecord(
        need_id="need-1", principal_id="principal-1",
        statement="Fleet status visible", intent="awareness",
        desired_result="verified fleet status",
        epistemic_status="hypothesis").to_dict()
    status = StatusRecord(
        subject_record_id="composition:fleet-status",
        subject_record_type="composition", status="QUALIFIED",
        derived_from=({"ref": "ver-1", "verdict": "VERIFIED",
                       "kind": ""},),
        scope="read-only fleet status", course_id="need-1",
        verifier="independent-verifier",
        subject_composer="avdekk-compose",
        dependency_versions=(
            {"dependency": "wc-mcp:list_machines", "version": "1",
             "digest": "d1"},)).to_dict()
    deviation = DeviationRecord(
        deviation_id="dev-1", course_id="need-1",
        kind="failed_attempt", description="first plan failed check",
        basis="run record: result check failed, nothing registered",
    ).to_dict()
    consumption = EconomicRecord(
        econ_id="econ-consumption", course_id="need-1",
        econ_class="resource_consumption", unit="seconds", value=6.5,
        subject_ref="composition:fleet-status",
        basis="measured wall time of the composing run").to_dict()
    return envelopes(need, status, deviation, consumption)


def envelopes(*records):
    out = []
    for i, record in enumerate(records):
        env = wrap_record(record, envelope_id=f"env-{i}",
                          principal_id="principal-1",
                          source="sender", target="receiver")
        out.append(env.to_dict())
    return out


def test_clean_course_passes():
    report = check_course(course(), EXPORT)
    assert report["verdict"] == "PASS", report


def test_mutated_hypothesis_to_fact_fails():
    items = course()
    record = items[0]["payload"]["record"]
    record["epistemic_status"] = "fact"
    report = check_course(items, EXPORT)
    assert report["verdict"] == "FAIL"


def test_candidate_arriving_as_qualified_fails():
    items = course()
    record = items[1]["payload"]["record"]
    record["derived_from"] = []
    report = check_course(items, EXPORT)
    assert report["verdict"] == "FAIL"


def test_status_without_supplied_verification_is_inconclusive():
    report = check_course(course(), None)
    assert report["verdict"] == "INCONCLUSIVE"


def test_tampered_verdict_against_source_fails():
    items = course()
    record = items[1]["payload"]["record"]
    record["derived_from"][0]["verdict"] = "VERIFIED"
    export = {"ver-1": {"verdict": "INCONCLUSIVE", "kind": ""}}
    report = check_course(items, export)
    assert report["verdict"] == "FAIL"


def test_deviation_booked_as_qualified_fails():
    items = course()
    record = items[2]["payload"]["record"]
    record["capital_status"] = "QUALIFIED"
    report = check_course(items, EXPORT)
    assert report["verdict"] == "FAIL"


def test_deviation_qualification_needs_application_evidence():
    items = course()
    # The profile implementation refuses to construct this record at
    # all (ProfileError on to_dict); a non-conforming sender could
    # still put it on the wire, so the checker is fed the raw form.
    raw_status = {
        "profile": "justtp-vcp/0.1", "record_type": "status",
        "record_id": "status:raw1", "course_id": "need-1",
        "authority": "NONE", "links": {},
        "subject_record_id": "dev-1",
        "subject_record_type": "deviation", "status": "QUALIFIED",
        "derived_from": [{"ref": "ver-1", "verdict": "VERIFIED",
                          "kind": ""}],
        "derived_status": "QUALIFIED", "scope": "deviation reuse",
        "dependency_versions": [], "verifier": "independent-verifier",
        "subject_composer": "avdekk-compose",
    }
    items.extend(envelopes(raw_status))
    report = check_course(items, EXPORT)
    assert report["verdict"] == "FAIL"
    status2 = StatusRecord(
        subject_record_id="dev-1", subject_record_type="deviation",
        status="QUALIFIED",
        derived_from=({"ref": "ver-app", "verdict": "VERIFIED",
                       "kind": "application_evidence"},),
        scope="deviation reuse", course_id="need-1",
        verifier="independent-verifier",
        subject_composer="avdekk-compose").to_dict()
    items = course() + envelopes(status2)
    report = check_course(items, EXPORT)
    assert report["verdict"] == "PASS", report


def test_saving_labelled_reinvestment_fails():
    items = course()
    saving = EconomicRecord(
        econ_id="econ-saving", course_id="need-1",
        econ_class="return", unit="seconds", value=3.0,
        subject_ref="composition:fleet-status",
        basis="measured time saved by reuse").to_dict()
    relabelled = copy.deepcopy(saving)
    relabelled["record_id"] = "econ-reinvestment"
    relabelled["econ_class"] = "reinvestment"
    relabelled["return_ref"] = "econ-saving"
    items.extend(envelopes(saving, relabelled))
    report = check_course(items, EXPORT)
    assert report["verdict"] == "FAIL"


def test_documented_reinvestment_passes():
    items = course()
    ret = EconomicRecord(
        econ_id="econ-return", course_id="need-1",
        econ_class="return", unit="seconds", value=3.0,
        subject_ref="composition:fleet-status",
        basis="measured time saved by reuse").to_dict()
    formation = EconomicRecord(
        econ_id="econ-formation", course_id="need-1",
        econ_class="capital_formation", unit="seconds", value=9.0,
        subject_ref="composition:next",
        basis="composition pipeline for the next need").to_dict()
    reinvestment = EconomicRecord(
        econ_id="econ-reinvestment", course_id="need-1",
        econ_class="reinvestment", unit="seconds", value=3.0,
        subject_ref="composition:next",
        basis="return applied to the documented capital formation",
        return_ref="econ-return",
        application_ref="econ-formation").to_dict()
    items.extend(envelopes(ret, formation, reinvestment))
    report = check_course(items, EXPORT)
    assert report["verdict"] == "PASS", report


def test_authority_claim_in_transit_fails():
    items = course()
    record = items[0]["payload"]["record"]
    record["authority"] = "EXECUTION_PERMIT"
    report = check_course(items, EXPORT)
    assert report["verdict"] == "FAIL"
    items = course()
    record = items[0]["payload"]["record"]
    record["links"] = {"execution_ref": {
        "permit_id": "p-1", "effect_digest": "d",
        "grants_authority": True}}
    report = check_course(items, EXPORT)
    assert report["verdict"] == "FAIL"


def test_broken_stage_link_fails():
    items = course()
    record = items[2]["payload"]["record"]
    record["course_id"] = "need-that-was-not-transported"
    report = check_course(items, EXPORT)
    assert report["verdict"] == "FAIL"


def test_dependency_change_reports_suspended_effective_status():
    items = course()
    current = [{"dependency": "wc-mcp:list_machines", "version": "2",
                "digest": "d1"}]
    report = check_course(items, EXPORT, current)
    assert report["verdict"] == "PASS", report
    status_items = [i for i in items
                    if i["payload"]["record"]["record_type"] == "status"]
    # check_course annotates the record dicts it was given
    assert status_items[0]["payload"]["record"]["_effective_status"] \
        == "SUSPENDED"


def test_cli_round_trip(tmp_path):
    path = tmp_path / "records.json"
    path.write_text(json.dumps(course()), encoding="utf-8")
    export_path = tmp_path / "export.json"
    export_path.write_text(json.dumps(EXPORT), encoding="utf-8")
    import subprocess
    import sys
    result = subprocess.run(
        [sys.executable, "vcp_verify.py", str(path),
         f"--verification={export_path}"],
        capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(result.stdout)["verdict"] == "PASS"
