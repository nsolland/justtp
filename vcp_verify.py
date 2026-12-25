"""Independent conformance checker for the JustTP Value-Course
Profile. This module imports neither justtp_vcp nor justtp: it works
on the raw wire form (envelope dicts and record dicts) and re-derives
every claim from the transported material itself, following the
established pattern that a checker must not import the loop or the
ledger module it checks.

Verdicts follow the chain's existing semantics: PASS only when every
check passes on resolvable evidence; FAIL when a transported claim
contradicts its own derivation; INCONCLUSIVE when a claim cannot be
resolved from the material supplied (a status whose named
verification records were not supplied is never passed on trust).

Usage:
  python3 vcp_verify.py records.json [--verification export.json]
          [--dependencies current.json]
records.json: a list of envelope dicts or bare record dicts.
export.json:  {"<verification ref>": {"verdict": ..., "kind": ...}}
              as exported from the source registry.
current.json: [{"dependency": ..., "version": ..., "digest": ...}]
Exit codes: 0 PASS, 1 FAIL, 2 INCONCLUSIVE.
"""

from __future__ import annotations

import json
import sys

PROFILE_ID = "justtp-vcp/0.1"
STATUSES = ("CANDIDATE", "QUALIFIED", "REJECTED", "SUSPENDED")
ECON_CLASSES = ("resource_consumption", "capital_formation", "return",
                "maintenance", "depreciation", "reinvestment",
                "realised_loss")
CREDENTIAL_KEYS = {
    "api_key", "apikey", "access_token", "refresh_token", "password",
    "secret", "client_secret", "private_key",
}
AUTHORITY_KEYS = {
    "grants_authority", "grant_authority", "authority_grant",
    "mandate_grant", "authorised", "authorized", "is_authorised",
    "is_authorized",
}
ENVELOPE_FIELDS = {"envelope_id", "principal_id", "kind", "source",
                   "target", "payload", "consequence", "cnp_binding"}


def _scan_forbidden(value, path, problems):
    if isinstance(value, dict):
        for key, nested in value.items():
            norm = str(key).strip().lower().replace("-", "_")
            if norm in CREDENTIAL_KEYS:
                problems.append(
                    f"{path}.{key}: raw credential material in record")
            if norm in AUTHORITY_KEYS:
                problems.append(
                    f"{path}.{key}: authority claim in record; "
                    "transport creates no authority")
            _scan_forbidden(nested, f"{path}.{key}", problems)
    elif isinstance(value, list):
        for item in value:
            _scan_forbidden(item, path, problems)


def _derive(verification_records, subject_type):
    verdicts = [(str(r.get("verdict", "")).upper(),
                 str(r.get("kind", "")))
                for r in verification_records]
    if any(v == "REJECTED" for v, _ in verdicts):
        return "REJECTED"
    verifying = [k for v, k in verdicts if v in ("VERIFIED", "PASS")]
    if verifying:
        if subject_type == "deviation" and \
                "application_evidence" not in verifying:
            return "CANDIDATE"
        return "QUALIFIED"
    return "CANDIDATE"


def _currency(record, current):
    recorded = {d.get("dependency"): d
                for d in record.get("dependency_versions") or ()}
    if not recorded:
        return record.get("status")
    now_by_name = {d.get("dependency"): d for d in current or ()}
    for name, old in recorded.items():
        now = now_by_name.get(name)
        if now is None:
            return "SUSPENDED"
        if old.get("version") != now.get("version"):
            return "SUSPENDED"
        if old.get("digest") and now.get("digest") and \
                old["digest"] != now["digest"]:
            return "SUSPENDED"
    return record.get("status")


def check_course(items, verification_export=None, current_dependencies=None):
    problems: list[str] = []
    unresolved: list[str] = []
    records: list[dict] = []

    for item in items:
        if isinstance(item, dict) and "envelope_id" in item:
            if set(item.keys()) != ENVELOPE_FIELDS:
                problems.append(
                    f"envelope {item.get('envelope_id')}: not the "
                    "native eight-field envelope")
            if item.get("kind") != "artifact":
                problems.append("envelope kind must be artifact for "
                                "profile carriage")
            if item.get("consequence") is not False:
                problems.append("profile records travel without "
                                "consequence")
            if item.get("cnp_binding") is not None:
                problems.append("profile records travel with "
                                "cnp_binding null")
            payload = item.get("payload") or {}
            if payload.get("profile") != PROFILE_ID:
                problems.append("envelope payload is not a VCP record")
                continue
            record = payload.get("record")
        else:
            record = item
        if not isinstance(record, dict):
            problems.append("record is not an object")
            continue
        records.append(record)

    by_id = {}
    for record in records:
        rid = record.get("record_id")
        if not rid:
            problems.append("record without record_id")
            continue
        if rid in by_id:
            problems.append(f"duplicate record_id {rid}")
        by_id[rid] = record
        if record.get("profile") != PROFILE_ID:
            problems.append(f"{rid}: wrong profile id")
        if record.get("authority") != "NONE":
            problems.append(
                f"{rid}: authority must be NONE; transport of a "
                "record creates no authority at the receiver")
        _scan_forbidden(record, rid, problems)

    need_ids = {r["record_id"] for r in records
                if r.get("record_type") == "need"}

    for record in records:
        rid = record.get("record_id")
        rtype = record.get("record_type")
        links = record.get("links") or {}
        for ref in links.get("evidence_refs") or ():
            sha = ref.get("sha256", "")
            if ref.get("ref") != f"evidence://{sha}" or len(sha) != 64:
                problems.append(
                    f"{rid}: evidence ref is not content-addressed "
                    "evidence://<sha256>")
        if rtype != "need" and record.get("course_id") not in need_ids:
            problems.append(
                f"{rid}: course_id does not resolve to a transported "
                "need record; the stage link is broken")

        if rtype == "need":
            status = record.get("epistemic_status")
            if status == "fact" and not (
                    links.get("evidence_refs") and
                    links.get("verification_refs")):
                problems.append(
                    f"{rid}: a hypothesis must not arrive as a fact; "
                    "fact status requires evidence and verification "
                    "references")

        elif rtype == "deviation":
            if record.get("capital_status") != "CANDIDATE":
                problems.append(
                    f"{rid}: deviation capital_status must be "
                    "CANDIDATE; candidate capital is never booked "
                    "as qualified")

        elif rtype == "status":
            claimed = record.get("status")
            if claimed not in STATUSES:
                problems.append(f"{rid}: unknown status {claimed}")
            derived_from = record.get("derived_from") or []
            if claimed == "QUALIFIED" and not derived_from:
                problems.append(
                    f"{rid}: QUALIFIED claimed with no named "
                    "verification records; the claim falls back to "
                    "CANDIDATE and is rejected as transported")
            resolved = []
            for entry in derived_from:
                ref = entry.get("ref")
                source = (verification_export or {}).get(ref)
                if source is None:
                    unresolved.append(
                        f"{rid}: verification record {ref} not "
                        "supplied; status cannot be re-derived")
                else:
                    if str(source.get("verdict", "")).upper() != \
                            str(entry.get("verdict", "")).upper():
                        problems.append(
                            f"{rid}: transported verdict for {ref} "
                            "differs from the source record")
                    resolved.append(source)
            if len(resolved) == len(derived_from) and derived_from:
                derived = _derive(
                    resolved, record.get("subject_record_type", ""))
                if claimed in ("QUALIFIED", "REJECTED") and \
                        derived != claimed:
                    problems.append(
                        f"{rid}: claimed {claimed} but the named "
                        f"verification records derive {derived}")
                if record.get("derived_status") not in (None, derived):
                    problems.append(
                        f"{rid}: record's own derived_status "
                        "disagrees with re-derivation")
            if claimed == "QUALIFIED":
                verifier = record.get("verifier")
                composer = record.get("subject_composer")
                if not verifier:
                    problems.append(
                        f"{rid}: QUALIFIED without a named verifier")
                if composer and verifier == composer:
                    problems.append(
                        f"{rid}: verifier is the subject's composer; "
                        "qualification requires independence")
            if current_dependencies is not None:
                effective = _currency(record, current_dependencies)
                record["_effective_status"] = effective

        elif rtype == "economic":
            cls = record.get("econ_class")
            if cls not in ECON_CLASSES:
                problems.append(f"{rid}: unknown economic class {cls}")
            unit = record.get("unit")
            value = record.get("value")
            if unit == "unmeasured" and value is not None:
                problems.append(
                    f"{rid}: unmeasured quantity carries a value; "
                    "gaps are recorded, not estimated")
            if unit != "unmeasured" and value is None:
                problems.append(
                    f"{rid}: measured unit without a value")
            if cls == "reinvestment":
                ret = by_id.get(record.get("return_ref") or "")
                if ret is None or ret.get("record_type") != "economic" \
                        or ret.get("econ_class") != "return":
                    problems.append(
                        f"{rid}: reinvestment without a resolvable "
                        "return record; a saving is not reinvestment")
                app = by_id.get(record.get("application_ref") or "")
                if app is None or not (
                        app.get("record_type") == "economic" and
                        app.get("econ_class") == "capital_formation"):
                    problems.append(
                        f"{rid}: reinvestment without a documented "
                        "application to new capital building")

    if problems:
        verdict = "FAIL"
    elif unresolved:
        verdict = "INCONCLUSIVE"
    else:
        verdict = "PASS"
    return {"verdict": verdict, "records": len(records),
            "problems": problems, "unresolved": unresolved}


def main(argv):
    args = [a for a in argv if not a.startswith("--")]
    opts = {a.split("=")[0]: a.split("=", 1)[1]
            for a in argv if a.startswith("--") and "=" in a}
    with open(args[0], encoding="utf-8") as fh:
        items = json.load(fh)
    export = None
    if "--verification" in opts:
        with open(opts["--verification"], encoding="utf-8") as fh:
            export = json.load(fh)
    current = None
    if "--dependencies" in opts:
        with open(opts["--dependencies"], encoding="utf-8") as fh:
            current = json.load(fh)
    report = check_course(items, export, current)
    print(json.dumps(report, ensure_ascii=False, indent=1))
    return {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 2}[report["verdict"]]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
