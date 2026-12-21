# WAG adoption in JustTP — interoperability profile 1

Status: reference implementation and tests. This adopts WAG as an
interoperability mechanism inside existing REHT infrastructure. It does not
replace Execution Permits, does not make JustTP depend on Agentgateway, and
does not make REHT depend on an external identity provider.

Primary references: draft-carleton-workload-authz-grant-02 (early individual
Internet-Draft, expires 6 May 2027), RFC 7523 (JWT bearer grant), RFC 8693
(token exchange), RFC 8707 (resource indicators), RFC 7800 (cnf), RFC 7638
(JWK thumbprint), RFC 8032 (Ed25519), and Agentgateway's documented
`oauthTokenExchange` backend-auth policy (RFC 8693 default, RFC 7523
`jwtBearer` alternative, `privateKeyJwt` client authentication).

## Responsibility split

| Component | Owns | Never owns |
|---|---|---|
| Credentials | workload identity, WAG signing/issuance | mandate, consequence |
| HEIMEL | owner, delegation, mandate | transport, token format |
| Execution Permits | concrete action and exact consequence | workload identity |
| JustTP | secure transport, session binding, signed receipts | authority to cause an effect |
| Agentgateway | optional external OAuth token exchange | internal identity or mandate |

A receipt proves JustTP acceptance under the stated profile. It does not prove
execution, correctness, or goal attainment.

A receiver observation is a separate evidence object. In the composed profile
it is signed by a named receiver key and must verify against an explicitly
configured receiver trust store. A self-supplied key, an unregistered receiver,
or a modified observation cannot produce PASS. The signed independence flag is
still a claim about collection topology, not proof of an independent operator.

## Flows

Direct (no Agentgateway):

1. HEIMEL decides owner, workload, mandate, scopes, resources, actors, expiry.
2. The runtime host creates a session key. The private key stays with the host;
   no permanent API key and no signing key is exposed to a model.
3. Credentials issues a WAG: `typ=oauth-wag+jwt`, immutable `sub`, single AS
   `aud`, `iat/exp/jti`, asserted `scope`, optional tenant and nickname, plus
   REHT binding claims for principal, mandate, resource, session and
   `cnf.jkt`.
4. The workload presents it by RFC 7523:
   `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`,
   `assertion=<WAG>`, mandatory RFC 8707 `resource`.
5. The internal AS matches exactly one WIP registration (issuer plus tenant
   claim where shared), verifies only under registered keys, checks HEIMEL
   mandate and revocation, consumes `jti` replay state, attenuates scope, and
   returns a resource-bound access token. No refresh token is issued.
6. JustTP carries the unchanged legacy envelope plus a separate auth frame:
   access token, host-signed session proof, and, for consequence envelopes,
   Execution Permit id plus asserted effect digest. The envelope payload
   presents the operative effect terms; the receiver recomputes the effect
   digest from the presented terms and requires the permit record and the
   asserted digest to match the computed value.
7. The receiver checks principal/workload/session binding, proof, sequence,
   envelope replay, revocation, and permit binding/single-use, then returns a
   signed receipt.
8. A separately configured receiver identity signs the resulting observation.
   Final PASS requires trusted observation signature, independent collection,
   at least one arrival, and an observed payload hash exactly equal to the
   Execution Permit effect digest.

Delegation (RFC 8693): `subject_token` is the subject workload WAG
(`urn:ietf:params:oauth:token-type:wag`); optional `actor_token` is a distinct
actor WAG/access token and becomes `act`. Actor must be named in the HEIMEL
mandate and share principal, mandate, resource and session binding.
Impersonation is not offered. Scope/resource can only attenuate.
`requested_token_type` may be access token or WAG; re-issued WAGs never extend
lifetime.

External OAuth (optional Agentgateway): Agentgateway exchanges the incoming
WAG as RFC 8693 `subject_token` for a per-backend token, authenticating itself
with `privateKeyJwt`. Any confidential credential stays in the gateway. See
`examples/agentgateway.yaml`. Removing Agentgateway leaves the direct path
fully functional; that path is covered by tests.

## REHT hardening where WAG-02 is open

WAG-02 leaves proof-of-possession and replay open and only says assertions
SHOULD be short-lived. This profile closes those gaps:

- maximum WAG lifetime 60 seconds, default 45; access token never outlives WAG;
- mandatory single-use `jti`, retained until expiry plus clock skew, with a
  SQLite replay cache for restart survival;
- sender constraint: `cnf.jkt` plus a host-held session-key proof over session,
  sequence, envelope digest and access-token `jti`;
- mandatory resource indication; audience is exactly one resource;
- registered keys only; `jwk/jku/x5u/x5c` in token headers are rejected;
- nickname is display-only and never an authorization input;
- revocation is checked at exchange, JustTP acceptance and reconnect for
  workload, mandate, session, token and permit;
- reconnect requires a fresh token, the same session key and monotonic
  sequence; identity/key switch is rejected;
- consequence envelopes additionally require a valid, unrevoked, single-use
  Execution Permit bound to mandate, workload, resource and exact effect
  digest. A WAG or access token alone never authorizes a consequence.
  Permit gate engagement is derived from the presented material (effect
  kind, operative effect terms in the payload, CNP binding, or permit
  material in the auth frame), never from the sender declared consequence
  flag alone, and the binding digest is recomputed by the receiver from
  the presented terms, following the VALO composed verification pattern
  (action_digest recomputed from the presented action; an asserted digest
  is verified, never trusted). A consequence envelope that presents no
  operative effect terms is denied. Repaired 2026-12-21 after the omission
  mutation battery found the two earlier pass-throughs (asserted-digest
  comparison, flag-gated engagement); see
  tests/test_omission_mutation_battery.py.

## Backward compatibility

The legacy JustTP envelope keeps exactly its eight fields and credential-free
payload. Authentication is a separate frame, never payload material. Legacy
acceptance remains available only for non-consequence `state`/`artifact`
envelopes when the receiver explicitly allows it. Consequence envelopes always
require the WAG profile plus an Execution Permit.

## Production integration points still operator-owned

- Register the real Credentials issuer, tenant, `kid` and public keys at the
  internal AS; publish/rotate keys through the chosen JWKS route.
- Wire `mandate_lookup` to HEIMEL and `permit_lookup` to Execution Permits.
- Use the SQLite replay cache (or a shared equivalent) on every AS/JustTP host;
  in-memory replay state is for tests/single-process use only.
- Keep Credentials, AS, receipt and session private keys in host/HSM custody.
  The bundled Ed25519 code is an RFC 8032 reference implementation with test
  vectors; production may inject host/HSM crypto behind the same interfaces.
- Provision receiver-observation identities and public keys out of band through
  `ReceiverTrustStore`; never trust a key supplied alongside the observation.
  Separate application-path collection from the stronger claim of an
  independently operated receiver.
- If Agentgateway is used, register its ES256 public key at the external AS and
  mount the private key as a file secret. No client secret is needed.
- The canonical private JustTP implementation was not identified from the
  public snapshot alone; this profile is additive and transport-compatible, so
  it can be vendored into that codebase without changing the legacy envelope.

## Verification

`python3 -m unittest discover -s tests -v` — 150 tests (21 native tests skip
until their Rust binaries are built) covering RFC 8032
vectors, RFC 7523 exchange, mandatory replay, restart-surviving replay state,
scope/resource escalation, audience/tenant/tamper rejection, nickname,
RFC 8693 delegation and WAG re-issue, signed receipts, identity switch, stolen
token without session key, envelope/sequence replay, exact-effect permit and
single-use, revocation at exchange/accept/reconnect, reconnect, legacy
compatibility, credential-free payloads, optional Agentgateway exchange/config,
the direct path without Agentgateway, signed receiver observations, explicit
receiver trust, observation tamper rejection, unknown-receiver rejection, and
the runnable HTTP surface in `HTTP_SURFACE.md` (RFC 7523 exchange and JustTP
acceptance over a real socket, persistent SQLite replay and receiver
sequence state across restart, receipts bound to a preregistered receiver
identity).
