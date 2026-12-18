import sys
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from composed_chain import ComposedChain, ReceiverTrustStore, run_vectors
from wag_justtp import _b64e


class ComposedChainTests(unittest.TestCase):
    def test_all_six_vectors(self):
        results = run_vectors()
        self.assertEqual(len(results), 6)
        for r in results:
            self.assertTrue(r["ok"], r)

    def test_app_only_observation_inconclusive(self):
        c = ComposedChain(); receipt = c.submit()
        v, _ = c.judge(receipt, c.observe(receipt, independent=False))
        self.assertEqual(v, "INCONCLUSIVE")

    def test_unsealed_zero_arrivals_inconclusive(self):
        c = ComposedChain(); receipt = c.submit()
        v, _ = c.judge(receipt, c.observe(receipt, arrivals=0, sealed=False))
        self.assertEqual(v, "INCONCLUSIVE")

    def test_payload_mismatch_fail(self):
        c = ComposedChain(); receipt = c.submit()
        v, _ = c.judge(receipt, c.observe(receipt, payload_hash="0" * 64))
        self.assertEqual(v, "FAIL")

    def test_tampered_receipt_fail(self):
        c = ComposedChain(); receipt = c.submit()
        forged = dict(receipt, status="delivered")
        v, _ = c.judge(forged, c.observe(receipt))
        self.assertEqual(v, "FAIL")

    def test_tampered_receiver_observation_fails(self):
        c = ComposedChain(); receipt = c.submit()
        observation = replace(c.observe(receipt), arrivals=2)
        v, reason = c.judge(receipt, observation)
        self.assertEqual(v, "FAIL")
        self.assertIn("signature", reason)

    def test_unregistered_receiver_identity_fails(self):
        c = ComposedChain(); receipt = c.submit()
        observation = c.observe(receipt)
        c.observation_trust_store = ReceiverTrustStore({})
        v, reason = c.judge(receipt, observation)
        self.assertEqual(v, "FAIL")
        self.assertIn("trusted", reason)

    def test_receiver_trust_store_round_trip(self):
        c = ComposedChain(); receipt = c.submit()
        store = ReceiverTrustStore.from_dict({
            "version": 1,
            "receivers": [{
                "receiver_id": c.observation_receiver_id,
                "keys": {c.observation_key_id: _b64e(c.observation_key.public_key)},
            }],
        })
        self.assertTrue(store.verify(c.observe(receipt)))

    def test_permit_single_use_in_chain(self):
        c = ComposedChain(); c.submit()
        with self.assertRaises(Exception):
            c.submit(envelope_id="env-2")


if __name__ == "__main__":
    unittest.main()
