import unittest

from fingerprint import fingerprint


class FingerprintTests(unittest.TestCase):
    def test_whole_buffer(self):
        self.assertEqual(
            fingerprint(memoryview(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
