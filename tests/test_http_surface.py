import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from justtp_http import (
    HttpSurfaceError,
    JustTPHttpClient,
    make_server,
    verify_preregistered_receipt,
)
from wag_justtp import (
    AuthorizationServer,
    CredentialsIssuer,
    Ed25519KeyPair,
    ExecutionPermit,
    HeimelMandate,
    JustTPEnvelope,
    JustTPReceiver,
    RevocationRegistry,
    SessionProof,
    AuthFrame,
    SqliteReceiverState,
    SqliteReplayCache,
    WorkloadRegistration,
    _digest,
    decode_jwt_unverified,
)

RESOURCE = "https://justtp.reht.dev/resource/main"
AS_ISSUER = "https://as.reht.dev"
WIP_ISSUER = "https://credentials.reht.dev"
RECEIVER_ID = "receiver:justtp-main"


class Stack:
    """One AS+receiver stack over persistent state in a shared directory."""

    def __init__(self, state_dir: Path):
        self.wip_key = Ed25519KeyPair(bytes([1]) * 32)
        self.as_key = Ed25519KeyPair(bytes([2]) * 32)
        self.session_key = Ed25519KeyPair(bytes([3]) * 32)
        self.receipt_key = Ed25519KeyPair(bytes([4]) * 32)
        now = int(time.time())
        self.mandate = HeimelMandate(
            mandate_id="mandate-1",
            principal_id="principal-njaal",
            workload_id="agent/immutable-1",
            scopes=frozenset({"justtp:send", "justtp:state"}),
            resources=frozenset({RESOURCE}),
            expires_at=now + 3600,
        )
        self.credentials = CredentialsIssuer(WIP_ISSUER, "wip-1", self.wip_key, tenant="reht")
        replay = SqliteReplayCache(state_dir / "replay.sqlite3")
        self.as_server = AuthorizationServer(
            AS_ISSUER, "as-1", self.as_key,
            [WorkloadRegistration(
                issuer=WIP_ISSUER, keys={"wip-1": self.wip_key.public_key},
                tenant_claim="tenant", tenant_value="reht",
                allowed_scopes=self.mandate.scopes,
                allowed_resources=frozenset({RESOURCE}),
            )],
            replay_cache=replay,
            revocations=RevocationRegistry(),
            mandate_lookup=lambda mid: self.mandate if mid == "mandate-1" else None,
        )
        self.effect = {"action": "pay", "amount": 10, "recipient": "a"}
        self.permit = ExecutionPermit(
            permit_id="permit-1", mandate_id="mandate-1",
            workload_id=self.mandate.workload_id, resource=RESOURCE,
            effect_digest=_digest(self.effect), expires_at=now + 600,
        )
        self.receiver = JustTPReceiver(
            resource=RESOURCE,
            authorization_server=self.as_server,
            receipt_key=self.receipt_key,
            receipt_key_id="receipt-1",
            permit_lookup=lambda pid: self.permit if pid == "permit-1" else None,
            replay_cache=SqliteReplayCache(state_dir / "replay.sqlite3"),
            allow_legacy=False,
            receiver_id=RECEIVER_ID,
            state_store=SqliteReceiverState(state_dir / "receiver-state.sqlite3"),
        )

    def wag(self) -> str:
        return self.credentials.issue_wag(
            mandate=self.mandate, audience=AS_ISSUER, resource=RESOURCE,
            session_id="session-1",
            session_public_key=self.session_key.public_key,
        )

    def envelope(self, envelope_id="env-1", **kw) -> JustTPEnvelope:
        values = dict(
            envelope_id=envelope_id,
            principal_id=self.mandate.principal_id,
            kind="effect",
            source=self.mandate.workload_id,
            target="justtp-main",
            payload={"effect": self.effect},
            consequence=True,
            cnp_binding="cnp://permit-1",
        )
        values.update(kw)
        return JustTPEnvelope(**values)

    def auth(self, envelope, access_token, sequence=0) -> AuthFrame:
        _, claims, _, _ = decode_jwt_unverified(access_token)
        proof = SessionProof.create(
            self.session_key, session_id="session-1", sequence=sequence,
            envelope=envelope, access_token_jti=claims["jti"],
        )
        return AuthFrame(
            access_token=access_token, proof=proof,
            permit_id="permit-1", effect_digest=_digest(self.effect),
        )


class RunningServer:
    def __init__(self, stack: Stack, **kw):
        self.server = make_server(
            "127.0.0.1", 0,
            authorization_server=stack.as_server, receiver=stack.receiver, **kw,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address[:2]
        self.client = JustTPHttpClient(f"http://{host}:{port}")

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class HttpSurfaceTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._td.name)
        self.stack = Stack(self.state_dir)
        self.running = RunningServer(self.stack)
        self.client = self.running.client

    def tearDown(self):
        self.running.stop()
        self._td.cleanup()

    def exchange(self, wag=None):
        return self.client.exchange_wag(
            assertion=wag or self.stack.wag(), resource=RESOURCE
        )

    def test_rfc7523_exchange_and_consequence_accept_over_http(self):
        identity = self.client.receiver_identity()
        self.assertEqual(identity["receiver_id"], RECEIVER_ID)
        self.assertEqual(identity["receipt_kid"], "receipt-1")

        token = self.exchange()
        self.assertNotIn("refresh_token", token)
        envelope = self.stack.envelope()
        receipt = self.client.accept(
            envelope,
            self.stack.auth(envelope, token["access_token"]),
            session_public_key=self.stack.session_key.public_key,
        )
        self.assertEqual(receipt["status"], "accepted")
        self.assertEqual(receipt["receiver_id"], RECEIVER_ID)
        self.assertTrue(verify_preregistered_receipt(
            receipt, receiver_id=RECEIVER_ID, receipt_kid="receipt-1",
            receipt_public_key=self.stack.receipt_key.public_key,
        ))
        # A different preregistered identity must not verify this receipt.
        self.assertFalse(verify_preregistered_receipt(
            receipt, receiver_id="receiver:other", receipt_kid="receipt-1",
            receipt_public_key=self.stack.receipt_key.public_key,
        ))
        self.assertFalse(verify_preregistered_receipt(
            receipt, receiver_id=RECEIVER_ID, receipt_kid="receipt-1",
            receipt_public_key=Ed25519KeyPair(bytes([9]) * 32).public_key,
        ))

    def test_wag_replay_and_envelope_replay_rejected_over_http(self):
        wag = self.stack.wag()
        token = self.exchange(wag)
        with self.assertRaises(HttpSurfaceError) as ctx:
            self.exchange(wag)
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(ctx.exception.body["error"], "invalid_grant")

        envelope = self.stack.envelope()
        self.client.accept(
            envelope, self.stack.auth(envelope, token["access_token"], sequence=0),
            session_public_key=self.stack.session_key.public_key,
        )
        with self.assertRaises(HttpSurfaceError) as ctx:
            self.client.accept(
                envelope,
                self.stack.auth(envelope, token["access_token"], sequence=1),
                session_public_key=self.stack.session_key.public_key,
            )
        self.assertEqual(ctx.exception.status, 400)

    def test_replay_and_sequence_survive_restart(self):
        wag = self.stack.wag()
        token = self.exchange(wag)
        envelope = self.stack.envelope()
        self.client.accept(
            envelope, self.stack.auth(envelope, token["access_token"], sequence=0),
            session_public_key=self.stack.session_key.public_key,
        )
        self.running.stop()

        # Fresh process-equivalent stack over the same persistent state.
        stack2 = Stack(self.state_dir)
        self.running = RunningServer(stack2)
        client2 = self.running.client

        with self.assertRaises(HttpSurfaceError):
            client2.exchange_wag(assertion=wag, resource=RESOURCE)

        token2 = client2.exchange_wag(assertion=stack2.wag(), resource=RESOURCE)
        state_env = stack2.envelope(
            "env-2", kind="state", payload={"state": "ready"},
            consequence=False, cnp_binding=None,
        )
        _, claims, _, _ = decode_jwt_unverified(token2["access_token"])
        proof = SessionProof.create(
            stack2.session_key, session_id="session-1", sequence=0,
            envelope=state_env, access_token_jti=claims["jti"],
        )
        with self.assertRaises(HttpSurfaceError) as ctx:
            client2.accept(
                state_env,
                AuthFrame(access_token=token2["access_token"], proof=proof),
                session_public_key=stack2.session_key.public_key,
            )
        self.assertEqual(ctx.exception.status, 400)

        # Reconnect reports the persistent next sequence.
        reconnected = client2.reconnect(
            access_token=token2["access_token"],
            session_public_key=stack2.session_key.public_key,
        )
        self.assertEqual(reconnected["next_sequence"], 1)

    def test_strict_wire_parsing(self):
        base = self.client.base_url
        # Wrong content type on token endpoint.
        req = urllib.request.Request(
            base + "/oauth/token", data=b"{}", method="POST",
            headers={"Content-Type": "application/json"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 415)

        # Duplicate JSON members rejected.
        req = urllib.request.Request(
            base + "/justtp/accept",
            data=b'{"envelope":{},"envelope":{},"auth":null}',
            method="POST", headers={"Content-Type": "application/json"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 400)

        # Legacy (unauthenticated) acceptance is off on this surface.
        legacy = self.stack.envelope(
            "env-legacy", kind="state", payload={"state": "ready"},
            consequence=False, cnp_binding=None,
        )
        with self.assertRaises(HttpSurfaceError):
            self.client.accept(legacy, None)

        # Unknown path.
        req = urllib.request.Request(base + "/nope", method="GET")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 404)

    def test_wiring_refuses_inmemory_replay_and_plain_nonloopback(self):
        from wag_justtp import InMemoryReplayCache

        stack = Stack(self.state_dir)
        stack.as_server.replay = InMemoryReplayCache()
        with self.assertRaises(ValueError):
            make_server(
                "127.0.0.1", 0,
                authorization_server=stack.as_server, receiver=stack.receiver,
            )
        with self.assertRaises(ValueError):
            make_server(
                "0.0.0.0", 0,
                authorization_server=self.stack.as_server,
                receiver=self.stack.receiver,
            )
        with self.assertRaises(ValueError):
            JustTPHttpClient("http://example.com")


if __name__ == "__main__":
    unittest.main()
