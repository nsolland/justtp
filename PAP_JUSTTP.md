# Poppy (PAP) adoption in JustTP — interoperability profile 1

Status: reference implementation and tests. This adopts the Personal
Agent Protocol (Poppy 1.0, Sierra/Meta) as an interoperability surface
inside existing REHT infrastructure. It does not adopt Poppy as an
internal authority model, does not replace HEIMEL or Execution Permits,
and does not touch the JustTP envelope or the WAG profile.

Primary references: Personal Agent Protocol specification 1.0
(personalagentprotocol.org/docs/1.0/spec) and its Operations extension
v3, especially section 8.1; the PAP/JustTP adapter plan of 2026-12-19
(nsolland/Index, reports/2026-12-19/justtp-pap-adapter/PLAN.md).

## Responsibility split

| Component | Owns | Never owns |
|---|---|---|
| Poppy | discovery, session identity, scope consent, operations conversation | mandate, enforcement, observed effect |
| HEIMEL | mandate, delegation | transport, Poppy semantics |
| Execution Permits | concrete action and exact consequence | workload identity |
| This adapter (`justtp_pap`) | digest binding, signed approvals, consequence-boundary integration | the company's internal policy |
| JustTP | session binding, verifiable receipts | authority to cause an effect |
| Company | performing the action, behind its own consequence boundary | grading its own homework |

Five relations are kept separate throughout: identity, access, mandate,
enforcement, effect. Poppy covers the first two and part of the third
(operations); the last two are REHT's contribution.

## What the adapter adds, and where

Poppy's own text leaves the slots open. An Operations approval is the
Personal Agent's *statement* that a revision was approved (Operations
section 8.1); signed user approvals are roadmap, not 1.0; the revision
is an opaque string compared by meaning, not bytes; and at-most-once
is the performer's own MUST. The adapter fills exactly those slots:

- **terms_digest.** SHA-256 over canonical JSON of {company domain,
  operation_id, revision, terms, expires_at}. The HEIMEL permit binds
  the digest, never the revision string or the summary. Terms mutated
  under the same revision produce a different digest and are rejected.
- **Signed approvals.** The approver's key signs {operation_id,
  revision, terms_digest, approved_at, company_domain}; verification
  is against pinned registered keys with roles and revocation,
  fail-closed. A cryptographically valid signature from a key
  registered as `agent` does not satisfy a claimed `approver: "user"`.
- **Consequence-boundary integration.** A HEIMEL clearance held on the
  agent side does not prove the receiver enforces it (the ACS #603
  problem). The permit is therefore presented to, checked against
  *live* permit status at, and consumed by the receiver-side
  consequence boundary — the component that controls whether the
  effect happens. Consumption uses the persistent replay cache, so
  at-most-once survives a boundary restart.
- **Discovery, both ways.** `build_poppy_document` publishes REHT's
  own poppy.json (advertising the evidence profile additively);
  `consume_poppy_document` validates a counterparty's document against
  issuer metadata with the section 3.2 cross-check in both directions.
- **Session continuity.** One session, one pairwise subject, across
  browser / API / MCP / conversation; an identity switch under the
  same session id is rejected; delegated keys live at most 24 hours.
- **Receipt reference.** After an observed execution, the PAP
  `reference` field carries a signed-receipt id derived pairwise per
  company, so it cannot link a user's approvals across companies.
- **Unknown outcomes are held.** A company-reported unknown outcome
  (the 503 + Retry-After analogue) leaves the effect UNKNOWN: no new
  approval is sought and nothing is replayed blind, until independent
  reconciliation resolves what actually happened.

## Three independent facts

At the boundary the adapter registers, each from its own source and
never derived from one another:

| Fact | Values | Source |
|---|---|---|
| Decision | ALLOW / DENY / NO_DECISION | the gate's evaluation |
| Enforcement | ENFORCED / NOT_ENFORCED / UNENFORCEABLE / UNKNOWN | the enforcement monitor |
| Effect | PREVENTED / EXECUTED / UNKNOWN | the independent observer |

A recorded DENY is not evidence the action was prevented. NO_DECISION
(a decision could not be reached, e.g. the permit status lookup is
unavailable) is never represented as a refusal. Actions outside the
host's control — the browser surface, where Poppy itself admits scopes
often cannot be applied — are identified explicitly as UNENFORCEABLE.
An effect that occurs after a DENY is registered as an enforcement
failure (NOT_ENFORCED + EXECUTED), never as a successful block.

## Verification

Three suites, kept separate because they answer different questions:

```text
python3 -m unittest tests.test_pap_authorisation   # 26 tests: digest binding, signed approvals, discovery, continuity, consequence classes
python3 -m unittest tests.test_pap_enforcement     # 11 tests: the three facts at the boundary, incl. enforcement failure and unenforceable paths
python3 -m unittest tests.test_pap_effect          #  8 tests: reconciliation, unknown outcomes, receipt reference
python3 -m unittest discover -s tests              # full repo suite, no regressions
```

The six Phase 0 conformance vectors from the adapter plan live in
`tests/pap_operations_vectors.json` with their expected verdicts stated
in advance; suites A and B execute them. `tests/pap_mock_company.py`
is the loopback mock Company (Operations v3), including the two honest
failure modes: an endpoint that performs on the agent's statement
without checking enforcement, and the scope-free browser surface.

## Honest limits

The mock company is a test double, not a live Poppy counterparty; no
external system was contacted. The permit gate in `justtp_pap` is a
reference stand-in keeping the real ExecutionPermit objects and rules;
production wiring points its lookups at HEIMEL/Execution Permits, as
with the WAG profile's operator-owned integration points. PAP is
consumer-scale (one user, one company); HEIMEL permits are
workload-scale. The adapter translates between the mandate models; it
does not unify them, and a PAP approval never widens into a standing
mandate. PAP delegated session keys cannot be revoked before expiry in
1.0; the adapter's signed-approval layer is stricter than the session
layer but cannot fix session-layer revocation.
