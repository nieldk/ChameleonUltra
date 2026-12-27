"use strict";
/* ---------------------------------------------------------------------
 * crypto1.js — MIFARE Classic Crypto1 cipher, ported line-for-line from
 * software/script/crypto1.py in NielDK/ChameleonUltra. The 48-bit LFSR
 * state needs BigInt (JS's native bitwise operators truncate to 32 bits);
 * everything else (bytes, nonces, parity bits) stays plain Number, exactly
 * as Python keeps them as plain ints.
 *
 * This is the first crypto1 math in this web page -- every other MF1
 * key-recovery command here (fullcmd.js, terminal.js) is explicitly
 * nonce-acquisition-only, deferring the actual math to the Python CLI's
 * external nested/hardnested/darkside tools. This file is scoped to just
 * the one piece of that math the nested-dictionary-check sieve needs
 * (ported from cli_hf_mf.py's _nested_dict_sieve / crypto1.py's
 * Crypto1.nested_key_fits) -- not a general crypto1 port, not
 * mfkey32/mfkey64, not the full nested/hardnested attack.
 *
 * Verify against software/script/tests/test_crypto1.py's vectors before
 * trusting a change here -- see crypto1_selftest() at the bottom, which
 * mirrors those same vectors and is called once on load (throws on any
 * mismatch rather than silently miscomputing).
 * ------------------------------------------------------------------- */

const LFSR48_FILTER_A = 0x9E98;
const LFSR48_FILTER_B = 0xB48E;
const LFSR48_FILTER_C = 0xEC57E80A;
const LFSR48_POLY = 0xE882B0AD621n;

const U8_TO_ODD4 = Array.from({length: 256}, (_, i) =>
  ((i & 0x80) >> 4) + ((i & 0x20) >> 3) + ((i & 0x08) >> 2) + ((i & 0x02) >> 1));

const EVEN_PARITY_U8 = Array.from({length: 256}, (_, i) => {
  let tmp = i;
  tmp ^= tmp >> 4;
  tmp ^= tmp >> 2;
  return (tmp ^ (tmp >> 1)) & 1;
});

function u8ToOdd4(u8) { return U8_TO_ODD4[u8 & 0xFF]; }
function getBit(num, x) { return (num >> x) & 1; }
function evenParityU8(u8) { return EVEN_PARITY_U8[u8 & 0xFF]; }
function oddParityU8(u8) { return evenParityU8(u8) ^ 1; }

// u48: BigInt, up to 48 bits. Mirrors even_parity_u48 -> even_parity_u16 ->
// even_parity_u8 in crypto1.py exactly (the intermediate XOR-fold is done
// in BigInt so no bits are lost before the final &0xFF reduction).
function evenParityU48(u48) {
  const x = (u48 >> 32n) ^ (u48 >> 16n) ^ u48;
  const y = (x >> 8n) ^ x;
  return EVEN_PARITY_U8[Number(y & 0xFFn)];
}

function keyHexToLfsr48(keyHex) {
  if (!/^[0-9a-fA-F]{12}$/.test(keyHex)) throw new Error("invalid hex12 key: " + keyHex);
  let tmp = BigInt("0x" + keyHex);
  let lfsr48 = 0n;
  for (let i = 0; i < 6; i++) {
    lfsr48 = (lfsr48 << 8n) | (tmp & 0xFFn);
    tmp >>= 8n;
  }
  return lfsr48;
}

function lfsr48Filter(lfsr48 /* BigInt */) {
  let f = 0;
  f |= getBit(LFSR48_FILTER_B, u8ToOdd4(Number((lfsr48 >> 8n) & 0xFFn)));
  f |= getBit(LFSR48_FILTER_A, u8ToOdd4(Number((lfsr48 >> 16n) & 0xFFn))) << 1;
  f |= getBit(LFSR48_FILTER_A, u8ToOdd4(Number((lfsr48 >> 24n) & 0xFFn))) << 2;
  f |= getBit(LFSR48_FILTER_B, u8ToOdd4(Number((lfsr48 >> 32n) & 0xFFn))) << 3;
  f |= getBit(LFSR48_FILTER_A, u8ToOdd4(Number((lfsr48 >> 40n) & 0xFFn))) << 4;
  return getBit(LFSR48_FILTER_C, f);
}

// state: {lfsr48: BigInt}, mutated in place (mirrors Crypto1.lfsr48_bit).
function lfsr48Bit(state, bitIn, isEncrypted) {
  const outBit = lfsr48Filter(state.lfsr48);
  const feedback = (evenParityU48(LFSR48_POLY & state.lfsr48) ^ (bitIn & 1) ^ ((isEncrypted ? 1 : 0) & outBit)) & 1;
  state.lfsr48 = ((BigInt(feedback) << 47n) | (state.lfsr48 >> 1n)) & 0xFFFFFFFFFFFFn;
  return outBit;
}

function lfsr48U8(state, u8In, isEncrypted) {
  let outU8 = 0;
  for (let i = 0; i < 8; i++) {
    outU8 |= lfsr48Bit(state, u8In >> i, isEncrypted) << i;
  }
  return outU8;
}

function lfsr48U32(state, u32In, isEncrypted) {
  let outU32 = 0;
  for (let i = 3; i >= 0; i--) {
    const off = i << 3;
    outU32 |= lfsr48U8(state, u32In >> off, isEncrypted) << off;
  }
  return outU32 >>> 0;
}

/**
 * Nested-auth dictionary check (ported from Proxmark3 chk_nested_key_fits
 * by way of crypto1.py's Crypto1.nested_key_fits -- see that file for the
 * full derivation/citation). samples: array of [ntEnc, par3] pairs from a
 * nested auth to one sector, done with a different, already-known key.
 * A filter, not a verdict: always confirm a surviving key with a real
 * online auth before treating it as found -- see _nested_dict_sieve-style
 * callers.
 */
function nestedKeyFits(uid, keyHex, samples, maxMiss = 1) {
  const baseLfsr = keyHexToLfsr48(keyHex);
  let miss = 0;
  for (const [ntEnc, par3] of samples) {
    const state = { lfsr48: baseLfsr };
    let fits = true;
    let idx = 0;
    for (let b = 3; b >= 1; b--, idx++) {
      const enc = (ntEnc >> (8 * b)) & 0xFF;
      const uidByte = (uid >> (8 * b)) & 0xFF;
      const ks = lfsr48U8(state, enc ^ uidByte, true);
      const dec = ks ^ enc;
      const expected = lfsr48Filter(state.lfsr48) ^ oddParityU8(dec);
      const wireBit = oddParityU8(enc) ^ ((par3 >> idx) & 1);
      if (expected !== wireBit) { fits = false; break; }
    }
    if (!fits) {
      miss += 1;
      if (miss > maxMiss) return false;
    }
  }
  return true;
}

// Mirrors test_crypto1.py's test_reader_three_pass_auth / test_tag_three_pass_auth
// / test_nested_key_fits_true / test_nested_key_fits_false. Thrown error means
// this port has drifted from the Python reference -- do not trust it until fixed.
function crypto1SelfTest() {
  const assertEq = (got, want, label) => {
    if (got !== want) throw new Error(`crypto1.js self-test failed: ${label}: got ${got.toString(16)}, want ${want.toString(16)}`);
  };

  // test_reader_three_pass_auth
  {
    const uid = 0x65535D33, nt = 0xBE2B7B5D, nr = 0x0B4271BA;
    const state = { lfsr48: keyHexToLfsr48("974C262B9278") };
    const ks0 = lfsr48U32(state, uid ^ nt, false);
    assertEq(ks0, 0xAC93C1A4, "ks0");
    const ks1 = lfsr48U32(state, nr, false);
    assertEq(ks1, 0xBAA3C92B, "ks1");
    const nrEnc = (nr ^ ks1) >>> 0;
    assertEq(nrEnc, 0xB1E1B891, "nrEnc");
    const ks2 = lfsr48U32(state, 0, false);
    assertEq(ks2, 0xDC652720, "ks2");
  }

  // test_tag_three_pass_auth
  {
    const uid = 0x65535D33, nt = 0xBE2B7B5D, nrEnc = 0xB1E1B891, arEnc = 0x2CF7A248;
    const state = { lfsr48: keyHexToLfsr48("974C262B9278") };
    const ks0 = lfsr48U32(state, uid ^ nt, false);
    assertEq(ks0, 0xAC93C1A4, "tag ks0");
    const ks1 = lfsr48U32(state, nrEnc, true);
    assertEq(ks1, 0xBAA3C92B, "tag ks1");
    const nr = (ks1 ^ nrEnc) >>> 0;
    assertEq(nr, 0x0B4271BA, "nr");
    const ks2 = lfsr48U32(state, 0, false);
    assertEq(ks2, 0xDC652720, "tag ks2");
    const ar = (ks2 ^ arEnc) >>> 0;
    assertEq(ar, 0xF0928568, "ar");
  }

  // test_nested_key_fits_true / test_nested_key_fits_false
  {
    const uid = 0x65535D33, keyHex = "974C262B9278";
    const nonces = [0xBE2B7B5D, 0x1A2B3C4D, 0x9F8E7D6C, 0x05566778, 0xCAFEBABE,
                    0x01234567, 0xFEDCBA98, 0x33445566, 0xAABBCCDD, 0x778899FF];
    const simulate = (nt2) => {
      const state = { lfsr48: keyHexToLfsr48(keyHex) };
      const encBytes = [];
      let par3 = 0, idx = 0;
      for (let b = 3; b >= 0; b--) {
        const plain = (nt2 >> (8 * b)) & 0xFF;
        const uidByte = (uid >> (8 * b)) & 0xFF;
        const ks = lfsr48U8(state, plain ^ uidByte, false);
        const enc = plain ^ ks;
        encBytes.push(enc);
        if (b !== 0) {
          const wireBit = lfsr48Filter(state.lfsr48) ^ oddParityU8(plain);
          const cuBit = oddParityU8(enc) ^ wireBit;
          par3 |= cuBit << idx;
          idx++;
        }
      }
      const ntEnc = ((encBytes[0] << 24) | (encBytes[1] << 16) | (encBytes[2] << 8) | encBytes[3]) >>> 0;
      return [ntEnc, par3];
    };
    const samples = nonces.map(simulate);
    if (!nestedKeyFits(uid, keyHex, samples)) {
      throw new Error("crypto1.js self-test failed: nested_key_fits true-case rejected the real key");
    }
    for (const wrong of ["FFFFFFFFFFFF", "A0A1A2A3A4A5", "000000000000"]) {
      if (nestedKeyFits(uid, wrong, samples)) {
        throw new Error(`crypto1.js self-test failed: nested_key_fits false-case accepted wrong key ${wrong}`);
      }
    }
  }
}

crypto1SelfTest();

if (typeof module !== "undefined" && module.exports) {
  module.exports = { lfsr48U32, lfsr48U8, lfsr48Filter, keyHexToLfsr48, nestedKeyFits, crypto1SelfTest };
}
