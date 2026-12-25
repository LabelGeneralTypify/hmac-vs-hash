import hashlib
import hmac
import random
import unittest

from demo import DEMO_KEY, MESSAGE, SUFFIX, extend, try_extension
from sha256 import padding, sha256, state_from_digest
from toyapi import ToyAPI, hmac_tag, naive_tag

# RFC 4231, section 4: (key, data, HMAC-SHA-256). Case 5 is truncated to 128 bits.
RFC4231 = [
    (b"\x0b" * 20, b"Hi There",
     "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
    (b"Jefe", b"what do ya want for nothing?",
     "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
    (b"\xaa" * 20, b"\xdd" * 50,
     "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
    (bytes(range(1, 26)), b"\xcd" * 50,
     "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
    (b"\x0c" * 20, b"Test With Truncation",
     "a3b6167473100ee06e0c796c2955552b"),
    (b"\xaa" * 131, b"Test Using Larger Than Block-Size Key - Hash Key First",
     "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
    (b"\xaa" * 131,
     b"This is a test using a larger than block-size key and a larger than "
     b"block-size data. The key needs to be hashed before being used by the "
     b"HMAC algorithm.",
     "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
]


def hmac_on_own_sha256(key, message):
    """RFC 2104, section 2, on top of sha256.py."""
    if len(key) > 64:
        key = sha256(key)
    key = key.ljust(64, b"\x00")
    inner = sha256(bytes(b ^ 0x36 for b in key) + message)
    return sha256(bytes(b ^ 0x5c for b in key) + inner)


class OwnSha256(unittest.TestCase):
    def test_every_length_up_to_300(self):
        rng = random.Random(1)
        for n in range(301):
            data = bytes(rng.getrandbits(8) for _ in range(n))
            self.assertEqual(sha256(data), hashlib.sha256(data).digest(), n)

    def test_resume_from_digest(self):
        first, more = b"a" * 100, b"b" * 77
        glued = first + padding(len(first))
        resumed = sha256(more, state_from_digest(hashlib.sha256(first).digest()), len(glued))
        self.assertEqual(resumed, hashlib.sha256(glued + more).digest())

    def test_resume_needs_a_block_boundary(self):
        with self.assertRaises(ValueError):
            sha256(b"x", state_from_digest(bytes(32)), 63)


class Rfc4231(unittest.TestCase):
    def test_stdlib_and_own_construction(self):
        for number, (key, data, expected) in enumerate(RFC4231, 1):
            with self.subTest(case=number):
                for tag in (hmac.new(key, data, hashlib.sha256).hexdigest(),
                            hmac_on_own_sha256(key, data).hex()):
                    self.assertEqual(tag[:len(expected)], expected)


class Extension(unittest.TestCase):
    def test_naive_accepts_the_forgery(self):
        api = ToyAPI(DEMO_KEY, naive_tag)
        key_length, forged, _, fields = try_extension(api, api.issue(MESSAGE))
        self.assertEqual(key_length, len(DEMO_KEY))
        self.assertTrue(forged.startswith(MESSAGE) and forged.endswith(SUFFIX))
        self.assertEqual(fields[b"role"], b"admin")

    def test_hmac_rejects_it(self):
        api = ToyAPI(DEMO_KEY, hmac_tag)
        self.assertIsNone(try_extension(api, api.issue(MESSAGE)))

    def test_hmac_rejects_the_right_key_length_too(self):
        api = ToyAPI(DEMO_KEY, hmac_tag)
        forged, tag = extend(api.issue(MESSAGE), MESSAGE, SUFFIX, len(DEMO_KEY))
        self.assertIsNone(api.accept(forged, tag))


if __name__ == "__main__":
    unittest.main()
