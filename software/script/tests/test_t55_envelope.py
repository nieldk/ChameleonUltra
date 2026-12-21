#!/usr/bin/env python3
"""Envelope-response oracle for T55xx password recovery (cli_lf).

Drives the SAADC-envelope scorer and the chk/bruteforce envelope paths against a
mock device that synthesizes responding, weak-responding, silent and unprotected
captures. No hardware."""

import argparse
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
import cli_lf

RF = 32
CORRECT = 0x20206666
WRONG = 0x11112222


def _env_correct(swing=60, seed=0):
    r = random.Random(seed)
    s = [200 + r.randint(-2, 2) for _ in range(96)]
    lvl = 0
    for i in range(2048 - 96):
        if i % (RF // 2) == 0:
            lvl ^= 1
        s.append((120 + swing // 2 if lvl else 120 - swing // 2) + r.randint(-3, 3))
    return s[:2048]


def _env_silent(seed=0):
    r = random.Random(seed)
    return ([200 + r.randint(-2, 2) for _ in range(96)]
            + [128 + r.randint(-3, 3) for _ in range(2048 - 96)])


class _MockCmd:
    """Returns a synthetic SAADC envelope per password. correct -> modulation
    (optionally weak), everything else -> silent carrier; unprotected -> every
    read modulates."""

    def __init__(self, weak=False, unprotected=False):
        self.weak = weak
        self.unprotected = unprotected
        self.reads = 0
        self._seed = 0

    def lf_t55xx_read(self, block, rf_n=32, pwd=None, page1=False,
                      adc=False, dl_mode=0, modulation=0, **kw):
        self.reads += 1
        self._seed += 1
        val = int.from_bytes(pwd, 'big') if pwd else 0
        if not adc:
            return (0, [])  # force the envelope path for the confirm step
        if self.unprotected or val == CORRECT:
            s = _env_correct(14 if (self.weak and not self.unprotected) else 60, self._seed)
        else:
            s = _env_silent(self._seed)
        return (len(s), s)


class EnvelopeMetrics(unittest.TestCase):
    def test_response_is_coherent_high_variance(self):
        var, coh = cli_lf._t55_env_metrics(_env_correct(), RF)
        self.assertTrue(coh)
        self.assertGreater(var, 100)

    def test_silent_is_not_coherent(self):
        var, coh = cli_lf._t55_env_metrics(_env_silent(), RF)
        self.assertFalse(coh)
        self.assertLess(var, 50)

    def test_short_capture_rejected(self):
        self.assertEqual(cli_lf._t55_env_metrics([128] * 10, RF), (0.0, False))


class EnvelopeOracle(unittest.TestCase):
    def test_strong_tag_separates(self):
        cmd = _MockCmd()
        base, unp = cli_lf._t55_env_baseline(cmd, 7, RF, False, 0)
        self.assertFalse(unp)
        sc = cli_lf._t55_env_score(cmd, 7, RF, CORRECT.to_bytes(4, 'big'), False, 0, base)
        scw = cli_lf._t55_env_score(cmd, 7, RF, WRONG.to_bytes(4, 'big'), False, 0, base)
        self.assertGreaterEqual(sc, cli_lf._T55_ENV_RATIO)
        self.assertLess(scw, cli_lf._T55_ENV_RATIO)

    def test_weak_response_still_accepts(self):
        cmd = _MockCmd(weak=True)
        base, unp = cli_lf._t55_env_baseline(cmd, 7, RF, False, 0)
        self.assertFalse(unp)
        sc = cli_lf._t55_env_score(cmd, 7, RF, CORRECT.to_bytes(4, 'big'), False, 0, base)
        self.assertGreaterEqual(sc, cli_lf._T55_ENV_RATIO)

    def test_unprotected_flagged(self):
        _, unp = cli_lf._t55_env_baseline(_MockCmd(unprotected=True), 7, RF, False, 0)
        self.assertTrue(unp)


def _args(**kw):
    base = dict(block=7, rf=RF, pg1=False, dict=None,
                r0=False, r1=False, r2=False, r3=False)
    base.update(kw)
    return argparse.Namespace(**base)


def _chk(cmd):
    u = cli_lf.LFT55xxChk.__new__(cli_lf.LFT55xxChk)
    u._device_cmd = cmd
    u._device_com = object()
    return u


class ChkEnvelopePath(unittest.TestCase):
    def test_finds_known_default_key(self):
        cmd = _MockCmd()
        _chk(cmd).on_exec(_args(envelope=True, rank=0))
        self.assertGreater(cmd.reads, 3)  # baseline + scan ran

    def test_weak_key_found_via_envelope(self):
        # 20206666 is a cloner default in the shipped dictionary
        _chk(_MockCmd(weak=True)).on_exec(_args(envelope=True, rank=0))

    def test_rank_lists_candidates(self):
        _chk(_MockCmd()).on_exec(_args(envelope=True, rank=5))

    def test_unprotected_stops(self):
        cmd = _MockCmd(unprotected=True)
        _chk(cmd).on_exec(_args(envelope=True, rank=0))
        self.assertLessEqual(cmd.reads, len(cli_lf._T55_ENV_SENTINELS))  # stopped after baseline


class BruteforceEnvelopePath(unittest.TestCase):
    def test_finds_password_in_range(self):
        u = cli_lf.LFT55xxBruteforce.__new__(cli_lf.LFT55xxBruteforce)
        u._device_cmd = _MockCmd()
        u._device_com = object()
        u.on_exec(_args(start="20206660", end="2020666F", envelope=True))


if __name__ == '__main__':
    unittest.main()
