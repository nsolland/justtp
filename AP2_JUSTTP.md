# AP2 v0.2 adoption in JustTP, interoperability profile 1

Status: reference implementation and tests. This adopts Google Agentic
Payments Protocol v0.2 through `a2a-ap2` 0.6.0 as a commerce authorization
surface at the JustTP consequence boundary. It does not replace HEIMEL,
Execution Permits, the WAG profile, payment rails, escrow or independent
effect verification. It does not change the JustTP envelope or QUIC carrier.

Primary references: AP2 v0.2, the AP2 Agent Authorization model, AP2 Security
and Privacy Considerations, and `a2a-ap2` 0.6.0 from the `a2a-rs` project.

## Responsibility split

| Component | Owns | Never owns |
|---|---|---|
| AP2 | user or trusted-surface payment authorization, mandate constraints, delegation chain, processor receipt binding | HEIMEL mandate, execution permission, observed effect |
| `a2a-ap2` | deterministic P-256 SD-JWT chain, schema and constraint verification | trust policy, durable consumption, payment execution |
| This adapter | pinned verifier attestation, exact-effect binding, atomic consume-once at the boundary | user intent formation, payment rail |
| HEIMEL | owner, mandate and delegation | AP2 token format or transport |
| Execution Permits | one exact consequence under current authority | AP2 identity or checkout negotiation |
| JustTP | session binding, transport acceptance and signed receipts | payment success or goal attainment |
| Observer | independent effect fact | authorization decision |

## Flow

1. A trusted surface signs an AP2 open or closed mandate. In autonomous mode
   the open mandate is bound to the shopping agent key.
2. The agent produces a closed mandate for one checkout.
3. A pinned `a2a-ap2` 0.6.0 verifier checks every signature, `cnf.jwk`, audience,
   nonce, expiry, disclosures, schemas and constraints.
4. The adapter signs only the normalized verification result. The raw SD-JWT
   remains outside the JustTP envelope and outside model-visible payloads.
5. HEIMEL issues an Execution Permit over the same normalized payment effect:
   transaction, checkout, payee, amount, currency and instrument.
6. The receiver-side consequence boundary verifies the pinned adapter
   signature and current permit status.
7. In one replay-store transaction it consumes the Execution Permit, closed
   mandate reference and transaction id. Any prior use rejects all three.
8. Only then does it release a gate pass to the payment executor.
9. Authorization, enforcement and independently observed effect are recorded
   separately. A processor receipt is retained by hash but is not promoted to
   independent proof of effect.

## Why atomic consumption is mandatory

AP2 v0.2 binds signatures and constraints correctly, but its base verifier
does not by itself establish first use. Replaying one byte-identical closed
mandate can otherwise mint more than one payment credential or receipt. Nonce
and audience checks establish presentation context, not novelty. This profile
therefore uses durable atomic consumption at the actual consequence boundary,
not a caller-side used flag.

`ReplayCache.consume_many` provides the required all-or-none primitive. The
SQLite implementation uses one immediate transaction and rolls the whole set
back on conflict. Production uses this persistent implementation or an
equivalent single-writer store. In-memory state remains test-only.

## Representation boundary

AP2 protects the mandate that was represented. It does not prove that an
agent translated the user's actual need into the correct merchant, item,
amount or constraints. JustTP therefore never converts an AP2 verification
into a general mandate. The exact normalized effect must independently match
the HEIMEL Execution Permit. Autonomous and human-present modes are retained
in evidence and never treated as equivalent sources of semantic assurance.

## A2A carriage

The adapter recognizes the upstream AP2 extension URI and the upstream data
keys `ap2.mandates.PaymentMandateSdJwt` and `ap2.PaymentReceipt`. It requires
exactly one requested AP2 value and rejects missing capability signalling or
ambiguous duplicates. The native SD-JWT remains an opaque input until the
external `a2a-ap2` verifier validates it.

## Verification

```text
python3 -m unittest tests.test_ap2_justtp
python3 -m unittest discover -s tests
```

The AP2 suite covers valid authorization, exact effect binding, pinned and
revoked verifier keys, signature tampering, expiry, audience, implementation
pinning, missing permits, permit lookup failure, permit and mandate replay,
transaction replay under a fresh mandate, atomic rollback in memory and
SQLite, A2A extraction, unknown execution outcomes and effects after DENY.

## Honest limits

The test verifier models the signed normalized output expected after
`a2a-ap2` verification. It does not reimplement P-256 or SD-JWT in Python.
Production wiring must run the pinned Rust verifier, keep its attestation key
outside the model, retain the original chain by hash and provide current key
and revocation state. No live merchant, credential provider, network,
processor or payment rail is exercised by this repository.

