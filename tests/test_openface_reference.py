import unittest
from justtp import openface_archive_reference

class ArchiveReferenceTests(unittest.TestCase):
    def test_reference_is_metadata_only(self):
        args = dict(envelope_id="e", principal_id="p", source="a", target="b", repo_id="demo/model", revision="a"*40, infohash_v2="b"*64, manifest_sha256="c"*64)
        envelope = openface_archive_reference(**args)
        self.assertEqual(envelope.kind, "artifact")
        self.assertFalse(envelope.consequence)
        self.assertTrue(envelope.payload["verification_required"])
        self.assertEqual(envelope.payload["authority"], "none")
        for key, value in [("revision", "main"), ("repo_id", "../bad/other"), ("infohash_v2", "b"), ("manifest_sha256", "c")]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                openface_archive_reference(**(args | {key: value}))
