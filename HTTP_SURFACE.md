# JustTP HTTP surface

Status: runnable reference surface over the WAG/JustTP profile in
`WAG_JUSTTP.md`. Stdlib only (`justtp_http.py`). This is not a production
deployment claim: key custody, HEIMEL/Execution Permit lookups, TLS
termination, supervision and rate limiting remain operator-owned, and no
test server is a production deploy.

## Endpoints

- `POST /oauth/token` — form-encoded. RFC 7523 JWT-bearer grant carrying a
  WAG assertion (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`,
  mandatory `resource`), and RFC 8693 token-exchange dispatch. No refresh
  token is ever issued. Errors are OAuth-style `{"error": ...}` with HTTP
  400; internal detail stays server-side.
- `POST /justtp/accept` — JSON `{"envelope": {...8 legacy fields...},
  "auth": {...} | null}`. The auth frame carries the access token, the
  host-signed session proof, optional permit id + exact effect digest, and
  the session public key (accepted only when its thumbprint matches the
  token's `cnf.jkt` and the proof verifies). Returns the signed receiver
  receipt. `auth: null` is legacy acceptance and only works when the
  receiver explicitly allows it; consequence envelopes always require the
  WAG profile plus an Execution Permit.
- `POST /justtp/reconnect` — fresh access token + same session key; returns
  the persistent next sequence.
- `GET /.well-known/oauth-authorization-server` — AS metadata plus
  `token_endpoint_path`.
- `GET /.well-known/justtp-receiver` — receiver identity document:
  `receiver_id`, `receipt_kid`, `receipt_public_key` (base64url), resource
  and paths.
- `GET /healthz`.

Wire parsing is strict: exact key sets, duplicate JSON members and duplicate
form parameters rejected, content types enforced, body size bounded
(64 KiB default), request data never logged.

## Fail-closed wiring

`make_server` refuses to build unless all of these hold:

- AS and receiver share one `AuthorizationServer` instance.
- AS replay cache and receiver replay cache are both the persistent
  `SqliteReplayCache` (WAG `jti`, envelope and permit replay survive
  restart).
- Receiver session/sequence state is the persistent `SqliteReceiverState`
  (session-key binding and monotonic sequence survive restart; sequence
  recording is a conditional update, so regression records nothing).
- The receiver carries a preregistered `receiver_id`, bound into the signed
  receipt body together with `receipt_kid`.
- Non-loopback binds require a TLS context. Plain HTTP is loopback-only,
  for tests and local development.

## Preregistered receiver identity

A receipt is only as meaningful as the identity it is checked against.
Clients pin `receiver_id`, `receipt_kid` and the receipt public key out of
band and verify with `verify_preregistered_receipt`. The identity document
endpoint is for discovery/consistency checking; a key the server merely
presents never self-qualifies a receipt.

## Client

`JustTPHttpClient` wraps the surface (`exchange_wag`, `accept`,
`reconnect`, `receiver_identity`) and refuses plain HTTP to non-loopback
hosts. Errors raise `HttpSurfaceError` with status and decoded error body.

## Verification

`python3 -m unittest discover -s tests` — HTTP tests cover RFC 7523
exchange and consequence acceptance over a real loopback socket, receipt
verification against the preregistered identity (and rejection under a
different identity/key), WAG and envelope replay rejection, replay and
sequence survival across a restart over the same SQLite state, strict wire
parsing, and refusal of in-memory replay / plain non-loopback wiring.
