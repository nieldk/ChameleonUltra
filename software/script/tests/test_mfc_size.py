#!/usr/bin/env python3
"""get_mf_size must size a Classic from a masked SAK, like Proxmark3."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cli_hf_mf import HFMFAutopwn


class MfcSizeTests(unittest.TestCase):
    def size(self, sak_hex):
        return HFMFAutopwn().get_mf_size(bytes.fromhex(sak_hex))

    def test_known_saks(self):
        cases = {
            "08": ("1k", 16), "01": ("1k", 16),
            "09": ("mini", 5),
            "18": ("4k", 40), "38": ("4k", 40),
            "19": ("2k", 32),
        }
        for sak, want in cases.items():
            self.assertEqual(self.size(sak), want, sak)

    def test_renfe_1k_not_2k(self):
        # 1K card reporting SAK 0x10; the old exact-byte table called it 2K
        self.assertEqual(self.size("10"), ("1k", 16))

    def test_unknown_sak_defaults_1k(self):
        self.assertEqual(self.size("00"), ("1k", 16))


if __name__ == "__main__":
    unittest.main()
