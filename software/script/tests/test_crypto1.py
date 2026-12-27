#!/usr/bin/env python3
import os
import sys
import unittest
from crypto1 import Crypto1, odd_parity_u8

CURRENT_DIR = os.path.split(os.path.abspath(__file__))[0]
config_path = CURRENT_DIR.rsplit(os.sep, 1)[0]
sys.path.append(config_path)
print(config_path)


class TestCrypto1(unittest.TestCase):

    def test_key_getter_setter(self):
        state = Crypto1()
        state.key = "a0a1a2a3a4a5"
        self.assertEqual(state.key, "a0a1a2a3a4a5")

    def test_prng_next(self):
        self.assertEqual(Crypto1.prng_next(0x2C198BE4, 64), 0xCC14C013)

    def test_reader_three_pass_auth(self):
        uid, nt, nr, atEnc = 0x65535D33, 0xBE2B7B5D, 0x0B4271BA, 0x36081500
        reader = Crypto1()
        reader.key = "974C262B9278"
        ks0 = reader.lfsr48_u32(uid ^ nt, False)
        self.assertEqual(ks0, 0xAC93C1A4, "ks0 assert failed")
        ks1 = reader.lfsr48_u32(nr, False)
        self.assertEqual(ks1, 0xBAA3C92B, "ks1 assert failed")
        nrEnc = nr ^ ks1
        self.assertEqual(nrEnc, 0xB1E1B891, "nrEnc assert failed")
        ar = Crypto1.prng_next(nt, 64)
        self.assertEqual(ar, 0xF0928568, "ar assert failed")
        ks2 = reader.lfsr48_u32(0, False)
        self.assertEqual(ks2, 0xDC652720, "ks2 assert failed")
        arEnc = ar ^ ks2
        self.assertEqual(arEnc, 0x2CF7A248, "arEnc assert failed")
        ks3 = reader.lfsr48_u32(0, False)
        self.assertEqual(ks3, 0xC6F4A093, "ks3 assert failed")
        at = atEnc ^ ks3
        nt96 = Crypto1.prng_next(nt, 96)
        self.assertEqual(at, nt96, "at assert failed")

    def test_tag_three_pass_auth(self):
        uid, nt, nrEnc, arEnc = 0x65535D33, 0xBE2B7B5D, 0xB1E1B891, 0x2CF7A248
        tag = Crypto1()
        tag.key = "974C262B9278"
        ks0 = tag.lfsr48_u32(uid ^ nt, False)
        self.assertEqual(ks0, 0xAC93C1A4, "ks0 assert failed")
        ks1 = tag.lfsr48_u32(nrEnc, True)
        self.assertEqual(ks1, 0xBAA3C92B, "ks1 assert failed")
        nr = ks1 ^ nrEnc
        self.assertEqual(nr, 0x0B4271BA, "nr assert failed")
        ks2 = tag.lfsr48_u32(0, False)
        self.assertEqual(ks2, 0xDC652720, "ks2 assert failed")
        ar = ks2 ^ arEnc
        self.assertEqual(ar, 0xF0928568, "ar assert failed")
        at = Crypto1.prng_next(nt, 96)
        self.assertEqual(at, 0xF0FCB593, "at assert failed")
        ks3 = tag.lfsr48_u32(0, False)
        self.assertEqual(ks3, 0xC6F4A093, "ks3 assert failed")
        atEnc = at ^ ks3
        self.assertEqual(atEnc, 0x36081500, "atEnc assert failed")

    def test_mfkey32_is_reader_has_key_true(self):
        self.assertTrue(
            Crypto1.mfkey32_is_reader_has_key(
                uid=0x65535D33,
                nt=0x2C198BE4,
                nrEnc=0xFEDAC6D2,
                arEnc=0xCF0A3C7E,
                key="A9AC67832330",
            )
        )

    def test_mfkey32_is_reader_has_key_false(self):
        self.assertFalse(
            Crypto1.mfkey32_is_reader_has_key(
                uid=0x65535D33,
                nt=0x2C198BE4,
                nrEnc=0xFEDAC6D2,
                arEnc=0xCF0A3C7E,
                key="FFFFFFFFFFFF",
            )
        )

    def _simulate_nested_reply(self, uid, key_hex, nt2):
        """Tag side: encrypt a chosen nt2 under key_hex, as nested_key_fits
        expects to invert it. Ground truth for the test below, independent of
        any firmware/hardware assumption."""
        state = Crypto1()
        state.key = key_hex
        enc_bytes = []
        par3 = 0
        for i, b in enumerate((3, 2, 1, 0)):
            plain = (nt2 >> (8 * b)) & 0xFF
            uid_byte = (uid >> (8 * b)) & 0xFF
            ks = state.lfsr48_u8(plain ^ uid_byte, False)
            enc = plain ^ ks
            enc_bytes.append(enc)
            if b != 0:
                wire_bit = state.lfsr48_filter() ^ odd_parity_u8(plain)
                cu_bit = odd_parity_u8(enc) ^ wire_bit
                par3 |= cu_bit << i
        nt_enc = int.from_bytes(bytes(enc_bytes), "big")
        return nt_enc, par3

    # Distinct nonces spread across all 32 bits -- bytes 1,2,3 (the checked
    # ones) must actually vary between samples, or every sample retests the
    # same few bits and a wrong key's chance hit isn't diluted.
    _NESTED_TEST_NONCES = (
        0xBE2B7B5D, 0x1A2B3C4D, 0x9F8E7D6C, 0x5566778, 0xCAFEBABE,
        0x01234567, 0xFEDCBA98, 0x33445566, 0xAABBCCDD, 0x778899FF,
    )

    def test_nested_key_fits_true(self):
        uid, key_hex = 0x65535D33, "974C262B9278"
        samples = [
            self._simulate_nested_reply(uid, key_hex, nt2)
            for nt2 in self._NESTED_TEST_NONCES
        ]
        self.assertTrue(Crypto1.nested_key_fits(uid, key_hex, samples))

    def test_nested_key_fits_false(self):
        uid, key_hex = 0x65535D33, "974C262B9278"
        samples = [
            self._simulate_nested_reply(uid, key_hex, nt2)
            for nt2 in self._NESTED_TEST_NONCES
        ]
        for wrong in ("FFFFFFFFFFFF", "A0A1A2A3A4A5", "000000000000"):
            self.assertFalse(Crypto1.nested_key_fits(uid, wrong, samples))


if __name__ == "__main__":
    unittest.main()
