import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from wag_justtp import *  # noqa: F401,F403
from wag_justtp import _digest

NOW = 1_800_000_000
RESOURCE = "https://justtp.reht.dev/resource/main"
AS_ISSUER = "https://as.reht.dev"
WIP_ISSUER = "https://credentials.reht.dev"


class Fixture:
    def __init__(self):
        self.wip_key = Ed25519KeyPair(bytes([1]) * 32)
        self.as_key = Ed25519KeyPair(bytes([2]) * 32)
        self.session_key = Ed25519KeyPair(bytes([3]) * 32)
        self.receipt_key = Ed25519KeyPair(bytes([4]) * 32)
        self.mandate = HeimelMandate(
            mandate_id="mandate-1",
            principal_id="principal-njaal",
            workload_id="agent/immutable-1",
            scopes=frozenset({"justtp:send", "justtp:state"}),
            resources=frozenset({RESOURCE}),
            expires_at=NOW + 3600,
            actor_workload_ids=frozenset({"agent/actor-2"}),
        )
        self.credentials = CredentialsIssuer(WIP_ISSUER, "wip-1", self.wip_key, tenant="reht")
        self.revocations = RevocationRegistry()
        self.as_server = AuthorizationServer(
            AS_ISSUER,
            "as-1",
            self.as_key,
            [
                WorkloadRegistration(
                    issuer=WIP_ISSUER,
                    keys={"wip-1": self.wip_key.public_key},
                    tenant_claim="tenant",
                    tenant_value="reht",
                    allowed_scopes=self.mandate.scopes,
                    allowed_resources=frozenset({RESOURCE}),
                )
            ],
            revocations=self.revocations,
            mandate_lookup=lambda mid: self.mandate if mid == self.mandate.mandate_id else None,
        )
        self.effect = {"action": "pay", "amount": 10, "recipient": "a"}
        self.permit = ExecutionPermit(
            permit_id="permit-1",
            mandate_id=self.mandate.mandate_id,
            workload_id=self.mandate.workload_id,
            resource=RESOURCE,
            effect_digest=_digest(self.effect),
            expires_at=NOW + 600,
        )
        self.receiver = JustTPReceiver(
            resource=RESOURCE,
            authorization_server=self.as_server,
            receipt_key=self.receipt_key,
            receipt_key_id="receipt-1",
            permit_lookup=lambda pid: self.permit if pid == self.permit.permit_id else None,
        )

    def wag(self, **kw):
        return self.credentials.issue_wag(
            mandate=self.mandate,
            audience=AS_ISSUER,
            resource=RESOURCE,
            session_id="session-1",
            session_public_key=self.session_key.public_key,
            now=NOW,
            **kw,
        )

    def access(self, wag=None):
        result = self.as_server.token_endpoint(
            {
                "grant_type": JWT_BEARER_GRANT,
                "assertion": wag or self.wag(),
                "resource": RESOURCE,
            },
            now=NOW,
        )
        return result

    def envelope(self, **kw):
        values = dict(
            envelope_id="env-1",
            principal_id=self.mandate.principal_id,
            kind="state",
            source=self.mandate.workload_id,
            target="justtp-main",
            payload={"state": "ready"},
        )
        values.update(kw)
        return JustTPEnvelope(**values)

    def auth(self, envelope, sequence=0, token=None, **kw):
        token = token or self.access()["access_token"]
        _, claims, _, _ = decode_jwt_unverified(token)
        proof = SessionProof.create(
            self.session_key,
            session_id="session-1",
            sequence=sequence,
            envelope=envelope,
            access_token_jti=claims["jti"],
        )
        return AuthFrame(access_token=token, proof=proof, **kw)


class WagJustTPTests(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()

    def test_ed25519_rfc8032_vector(self):
        # RFC 8032 TEST 1: empty message.
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        )
        key = Ed25519KeyPair(seed)
        self.assertEqual(
            key.public_key.hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        signature = key.sign(b"")
        self.assertEqual(
            signature.hex(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        self.assertTrue(ed25519_verify(key.public_key, b"", signature))
        self.assertFalse(ed25519_verify(key.public_key, b"x", signature))

    def test_rfc7523_wag_exchange_no_refresh_bounded_lifetime(self):
        result = self.f.access()
        self.assertNotIn("refresh_token", result)
        self.assertLessEqual(result["expires_in"], 45)
        claims = self.f.as_server.verify_access_token(
            result["access_token"], resource=RESOURCE, now=NOW
        )
        self.assertEqual(claims["sub"], self.f.mandate.workload_id)
        self.assertEqual(claims["aud"], RESOURCE)

    def test_replay_rejected_mandatory(self):
        wag = self.f.wag()
        self.f.access(wag)
        with self.assertRaises(WagError):
            self.f.access(wag)

    def test_sqlite_replay_survives_restart(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "replay.sqlite3"
            self.assertTrue(SqliteReplayCache(path).consume("wag", "jti-1", NOW + 45, NOW))
            self.assertFalse(SqliteReplayCache(path).consume("wag", "jti-1", NOW + 45, NOW))

    def test_scope_and_resource_escalation_rejected(self):
        with self.assertRaises(WagError):
            self.f.credentials.issue_wag(
                mandate=self.f.mandate, audience=AS_ISSUER, resource=RESOURCE,
                session_id="s", session_public_key=self.f.session_key.public_key,
                scopes=frozenset({"admin"}), now=NOW,
            )
        wag = self.f.wag()
        with self.assertRaises(WagError):
            self.f.as_server.token_endpoint(
                {"grant_type": JWT_BEARER_GRANT, "assertion": wag,
                 "resource": RESOURCE, "scope": "justtp:send admin"},
                now=NOW,
            )

    def test_wrong_audience_tenant_and_tamper_rejected(self):
        wrong_aud = self.f.credentials.issue_wag(
            mandate=self.f.mandate, audience="https://other.example", resource=RESOURCE,
            session_id="session-1", session_public_key=self.f.session_key.public_key, now=NOW,
        )
        with self.assertRaises(WagError):
            self.f.access(wrong_aud)
        wag = self.f.wag()
        head, payload, sig = wag.split(".")
        tampered = f"{head}.{payload[:-2]}aa.{sig}"
        with self.assertRaises(WagError):
            self.f.access(tampered)

    def test_nickname_never_authorizes(self):
        wag = self.f.wag(nickname="admin")
        result = self.f.as_server.token_endpoint(
            {"grant_type": JWT_BEARER_GRANT, "assertion": wag,
             "resource": RESOURCE, "scope": "justtp:state"},
            now=NOW,
        )
        self.assertEqual(result["scope"], "justtp:state")

    def test_rfc8693_delegation_act_and_attenuation(self):
        actor_mandate = HeimelMandate(
            mandate_id=self.f.mandate.mandate_id,
            principal_id=self.f.mandate.principal_id,
            workload_id="agent/actor-2",
            scopes=self.f.mandate.scopes,
            resources=self.f.mandate.resources,
            expires_at=NOW + 3600,
        )
        # Actor shares mandate lookup exception: register lookup by mandate only
        # checks subject workload, actor is checked for binding equality.
        actor_wag = self.f.credentials.issue_wag(
            mandate=actor_mandate, audience=AS_ISSUER, resource=RESOURCE,
            session_id="session-1", session_public_key=self.f.session_key.public_key, now=NOW,
        )
        result = self.f.as_server.token_exchange(
            {
                "grant_type": TOKEN_EXCHANGE_GRANT,
                "subject_token": self.f.wag(),
                "subject_token_type": WAG_TOKEN_TYPE,
                "actor_token": actor_wag,
                "actor_token_type": WAG_TOKEN_TYPE,
                "resource": RESOURCE,
                "scope": "justtp:state",
            },
            now=NOW,
        )
        claims = self.f.as_server.verify_access_token(result["access_token"], resource=RESOURCE, now=NOW)
        self.assertEqual(claims["act"]["sub"], "agent/actor-2")
        self.assertEqual(claims["scope"], "justtp:state")

    def test_rfc8693_requested_wag_no_lifetime_extension(self):
        result = self.f.as_server.token_exchange(
            {
                "grant_type": TOKEN_EXCHANGE_GRANT,
                "subject_token": self.f.wag(),
                "subject_token_type": WAG_TOKEN_TYPE,
                "resource": RESOURCE,
                "requested_token_type": WAG_TOKEN_TYPE,
            },
            now=NOW + 10,
        )
        self.assertEqual(result["issued_token_type"], WAG_TOKEN_TYPE)
        self.assertLessEqual(result["expires_in"], 35)

    def test_justtp_wag_accept_signed_receipt(self):
        env = self.f.envelope()
        receipt = self.f.receiver.accept(
            env, self.f.auth(env), session_public_key=self.f.session_key.public_key, now=NOW
        )
        self.assertEqual(receipt["status"], "accepted")
        self.assertTrue(JustTPReceiver.verify_receipt(receipt, self.f.receipt_key.public_key))
        forged = dict(receipt, status="delivered")
        self.assertFalse(JustTPReceiver.verify_receipt(forged, self.f.receipt_key.public_key))

    def test_identity_switch_and_stolen_token_without_session_key_rejected(self):
        env = self.f.envelope(source="agent/other")
        with self.assertRaises(WagError):
            self.f.receiver.accept(env, self.f.auth(env), session_public_key=self.f.session_key.public_key, now=NOW)
        env2 = self.f.envelope(envelope_id="env-2")
        auth = self.f.auth(env2)
        other_key = Ed25519KeyPair(bytes([9]) * 32)
        with self.assertRaises(WagError):
            self.f.receiver.accept(env2, auth, session_public_key=other_key.public_key, now=NOW)

    def test_envelope_and_sequence_replay_rejected(self):
        env = self.f.envelope()
        token = self.f.access()["access_token"]
        self.f.receiver.accept(env, self.f.auth(env, token=token), session_public_key=self.f.session_key.public_key, now=NOW)
        env2 = self.f.envelope(envelope_id="env-2")
        with self.assertRaises(WagError):
            self.f.receiver.accept(env2, self.f.auth(env2, sequence=0, token=token), session_public_key=self.f.session_key.public_key, now=NOW)

    def test_consequence_requires_exact_permit_and_single_use(self):
        env = self.f.envelope(kind="effect", consequence=True, cnp_binding="cnp://permit-1", payload={"effect": self.f.effect})
        with self.assertRaises(WagError):
            self.f.receiver.accept(env, self.f.auth(env), session_public_key=self.f.session_key.public_key, now=NOW)
        token = self.f.access()["access_token"]
        receipt = self.f.receiver.accept(
            env,
            self.f.auth(env, token=token, permit_id="permit-1", effect_digest=_digest(self.f.effect)),
            session_public_key=self.f.session_key.public_key,
            now=NOW,
        )
        self.assertEqual(receipt["permit_id"], "permit-1")
        env2 = self.f.envelope(envelope_id="env-2", kind="effect", consequence=True, cnp_binding="cnp://permit-1", payload={"effect": self.f.effect})
        with self.assertRaises(WagError):
            self.f.receiver.accept(
                env2,
                self.f.auth(env2, sequence=1, token=token, permit_id="permit-1", effect_digest=_digest(self.f.effect)),
                session_public_key=self.f.session_key.public_key,
                now=NOW,
            )

    def test_changed_effect_rejected(self):
        env = self.f.envelope(kind="effect", consequence=True, cnp_binding="cnp://permit-1", payload={"effect": self.f.effect})
        changed = dict(self.f.effect, amount=10000)
        with self.assertRaises(WagError):
            self.f.receiver.accept(
                env,
                self.f.auth(env, permit_id="permit-1", effect_digest=_digest(changed)),
                session_public_key=self.f.session_key.public_key,
                now=NOW,
            )

    def test_revocation_at_exchange_accept_and_reconnect(self):
        self.f.revocations.mandates.add(self.f.mandate.mandate_id)
        with self.assertRaises(WagError):
            self.f.access()

        f2 = Fixture()
        token = f2.access()["access_token"]
        f2.revocations.sessions.add("session-1")
        env = f2.envelope()
        with self.assertRaises(WagError):
            f2.receiver.accept(env, f2.auth(env, token=token), session_public_key=f2.session_key.public_key, now=NOW)
        with self.assertRaises(WagError):
            f2.receiver.reconnect(access_token=token, session_public_key=f2.session_key.public_key, now=NOW)

    def test_reconnect_same_session_fresh_token(self):
        env = self.f.envelope()
        self.f.receiver.accept(env, self.f.auth(env), session_public_key=self.f.session_key.public_key, now=NOW)
        fresh = self.f.access()["access_token"]
        result = self.f.receiver.reconnect(
            access_token=fresh, session_public_key=self.f.session_key.public_key, now=NOW
        )
        self.assertEqual(result["next_sequence"], 1)

    def test_legacy_backward_compat_exact_envelope(self):
        legacy = {
            "envelope_id": "legacy-1",
            "principal_id": "principal-njaal",
            "kind": "state",
            "source": "legacy-source",
            "target": "justtp-main",
            "payload": {"state": "ready"},
            "consequence": False,
            "cnp_binding": None,
        }
        env = JustTPEnvelope.from_dict(legacy)
        self.assertEqual(env.to_dict(), legacy)
        receipt = self.f.receiver.accept(env, now=NOW)
        self.assertEqual(receipt["auth_profile"], "legacy")
        consequence = dict(legacy, envelope_id="legacy-2", kind="effect", consequence=True, cnp_binding="cnp://x")
        with self.assertRaises(WagError):
            self.f.receiver.accept(JustTPEnvelope.from_dict(consequence), now=NOW)

    def test_credentials_never_in_payload(self):
        env = self.f.envelope(payload={"access_token": "nope"})
        with self.assertRaises(WagError):
            env.validate()

    def test_agentgateway_optional_exchange_and_config(self):
        calls = []

        class Sender:
            def post_form(self, url, form):
                calls.append((url, dict(form)))
                return {
                    "access_token": "external-token",
                    "issued_token_type": ACCESS_TOKEN_TYPE,
                    "token_type": "Bearer",
                    "expires_in": 45,
                    "scope": "justtp:state",
                }

        gateway = AgentgatewayExchange("https://gateway.reht.dev/token", Sender())
        result = gateway.exchange(
            subject_token=self.f.wag(), resource=RESOURCE, scopes=frozenset({"justtp:state"})
        )
        self.assertEqual(result["access_token"], "external-token")
        self.assertEqual(calls[0][1]["grant_type"], TOKEN_EXCHANGE_GRANT)
        self.assertEqual(calls[0][1]["subject_token_type"], WAG_TOKEN_TYPE)
        config = AgentgatewayExchange.standalone_config(
            backend_host="justtp.internal:8443",
            token_host="as.example.com:443",
            token_path="/token",
            audience=RESOURCE,
            client_id="agentgateway-reht",
            signing_key_file="/run/secrets/agentgateway-es256.pem",
            assertion_audience="https://as.example.com/token",
            kid="gateway-1",
        )
        self.assertIn("grantType: tokenExchange", config)
        self.assertIn("method: privateKeyJwt", config)
        self.assertNotIn("clientSecret", config)

    def test_direct_path_works_without_agentgateway(self):
        # No gateway object is constructed anywhere in this flow.
        env = self.f.envelope()
        receipt = self.f.receiver.accept(
            env, self.f.auth(env), session_public_key=self.f.session_key.public_key, now=NOW
        )
        self.assertEqual(receipt["auth_profile"], "wag")


if __name__ == "__main__":
    unittest.main()
