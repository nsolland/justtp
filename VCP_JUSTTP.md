# JustTP Value-Course Profile (VCP)

Additive application profile. It does not modify the native
eight-field envelope (SPECIFICATION.txt §2) or any other profile.
Records travel as native envelopes with kind "artifact",
consequence false and cnp_binding null; the record is the payload.

## Why this profile exists

JustTP carries bytes and receipts. The domain mechanisms around it
(World Commander registry, Avdekk, HEIMEL / Execution Permits,
Genesis, the ACU framework) each keep the bindings between the
stages of a value-creation course in local conventions, so the
connections do not survive transfer between mechanisms. A coverage
mapping (2026-12-25) named five gaps: no need record, stage links as
four local conventions instead of shared fields, qualification
status existing only as a derivation inside one registry, no
deviation record for negative knowledge, and no economic records.
This profile names those records. It does not implement the domain
mechanisms, compute return, qualify competence, compose, or
authorise. Every record carries authority: "NONE".

## Records

All records carry: profile ("justtp-vcp/0.1"), record_type,
record_id, course_id, authority ("NONE") and links (the shared
stage-link fields: need_id, composition_ref, execution_ref,
verification_refs, evidence_refs, lineage_ref; all references,
never authority).

**need.** An expressed need with referable identity: need_id,
principal_id, statement, intent, desired_result, epistemic_status,
constraints. The need_id is the course_id of the course it opens;
every later record links to it. A need stated as fact requires
evidence and verification references; a hypothesis travels as a
hypothesis.

**status.** A transported qualification status: subject_record_id,
subject_record_type, status (CANDIDATE, QUALIFIED, REJECTED,
SUSPENDED), derived_from (named verification records), scope,
dependency_versions, verifier, subject_composer. Status is derived
only from the subject's own named verification records: a claimed
QUALIFIED that is not derivable, or whose derivation is empty, is
invalid. Qualification requires a verifier independent of the
subject's composer. For a deviation subject, derivation to
QUALIFIED requires application evidence. A status whose recorded
dependency versions no longer match the receiver's current versions
is SUSPENDED, not unconditionally qualified.

**deviation.** Negative knowledge (the deviation drawer):
deviation_id, kind (failed_attempt, error, negative_result,
unexpected_outcome, discarded_hypothesis), description, basis.
capital_status is CANDIDATE by construction; the record has no
field by which it could be booked as qualified capital.

**economic.** One economic class per record: econ_class
(resource_consumption, capital_formation, return, maintenance,
depreciation, reinvestment, realised_loss), unit (seconds, usd,
tokens, joules, human_minutes, unmeasured), value, subject_ref,
basis. The classes are kept separate and splits are separate
records, so input and value cannot be double counted. Unit
"unmeasured" carries value null: a gap is recorded, never
estimated. A reinvestment record requires return_ref (a resolvable
return record) and application_ref (a resolvable capital_formation
record): a saving is not reinvestment until documented application
to new capital building. Requalification cost is maintenance, not
depreciation; the two classes are never merged.

## Receiver rules (conformance)

The independent checker (vcp_verify.py, which imports neither this
profile nor justtp core) re-derives every claim from the wire form:

1. A hypothesis must not arrive as a fact.
2. Candidate capital must not arrive as qualified capital; a status
   is re-derived from the source verification records, and an
   unresolvable status is INCONCLUSIVE, never PASS.
3. A saving must not be recorded as reinvestment without a
   documented return and application.
4. No record creates authority at the receiver; authority fields
   and credential material anywhere in a record fail the check.
5. A qualified status does not survive a dependency change
   unconditionally; the checker reports the effective status
   against current dependency versions.

## Delimitations

The profile carries contracts and connections; the judgements stay
with the domain mechanisms (registry derivation, HEIMEL mandate,
Execution Permits, ACU qualification). No record in this profile is
an ACU, and no economic record here is a value realisation claim:
synthetic conformance and actual value realisation are separate
reports. Production activation is not part of this profile.
