import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from composed_chain import ComposedChain, run_vectors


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

    def test_permit_single_use_in_chain(self):
        c = ComposedChain(); c.submit()
        with self.assertRaises(Exception):
            c.submit(envelope_id="env-2")


if __name__ == "__main__":
    unittest.main()
