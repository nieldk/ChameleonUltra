"""cli_hf_emrtd — ePassport (ICAO 9303) identification and Basic
Access Control (hf emrtd ...).

The unauthenticated "info" probe is PM3-style: no BAC/PACE keys, just what
a document will tell a reader before any authentication. Built entirely
on hf14b_4_reader_apdu() (cli_hf_14b_apdu's transport, already proven on
hardware) -- no firmware changes. Every APDU here fits one unchained T=CL
block, so it only ever uses a single-transmission exchange, same as what
the GET CHALLENGE work this fork went through confirmed this card
tolerates (see nfc_14b_4.h).

BAC itself (when -m, or -n/-d/-e, is given) is a different shape: key
derivation from the MRZ (SHA-1 + DES parity, this file) is unchanged, but
the challenge-dependent crypto (3DES-CBC of S, the retail MAC, and the
matching decrypt/verify of the card's reply) runs in firmware via
hf14b_4_emrtd_bac() -- see nfc_14b_emrtd_bac.h for why that one piece
could not stay client-side like everything else here. The whole chain
(Kseed/KEnc/KMAC derivation, the S/E.IFD/M.IFD construction PM3 and the
firmware side both reuse, and the session KSenc/KSmac/SSC derivation
below) was verified against the ICAO 9303 Part 11 Appendix D published
worked example before any of this was wired up.
"""

import argparse
import contextlib
import hashlib
import io
import os
import time

import emrtd_lds as lds
import emrtd_sod

from cli_core import (
    ArgumentParserNoExit,
    C0,
    CC,
    CG,
    CR,
    CY,
    ReaderRequiredUnit,
    UnexpectedResponseError,
    _box,
    hf_emrtd,
)

SELECT_AID_MRTD = bytes.fromhex("00A4040C07A0000002471001")
EF_CARDACCESS = 0x011C  # PACE SecurityInfos, lives on the MF (ICAO 9303-11)
EF_COM = 0x011E         # header/DG presence list, lives under the LDS1 AID

_CHUNK = 21  # one unchained T=CL block's worth of READ BINARY data
_MAX_CHUNKS = 12  # 252 bytes cap, generous for a SecurityInfos SET

# bsi-de arcs an eMRTD's EF_CardAccess/EF_DG14 protocols live under
# (TR-03110 part 3, table A.1). Matched by prefix: a protocol OID adds
# cipher/keylength arcs after these.
_OID_PREFIXES = (
    ("0.4.0.127.0.7.2.2.1", "Chip Authentication public key"),
    ("0.4.0.127.0.7.2.2.4", "PACE"),
    ("0.4.0.127.0.7.2.2.3", "Chip Authentication"),
    ("0.4.0.127.0.7.2.2.2", "Terminal Authentication"),
)


def _select_ef(file_id):
    return bytes([0x00, 0xA4, 0x02, 0x0C, 0x02, file_id >> 8, file_id & 0xFF])


def _read_binary(offset, length):
    return bytes([0x00, 0xB0, (offset >> 8) & 0xFF, offset & 0xFF, length])


def _der_tlv(buf, pos):
    """One DER TLV at pos: (tag, value_bytes, next_pos), or None if buf is
    too short or the length encoding is malformed."""
    if pos >= len(buf):
        return None
    tag = buf[pos]
    if pos + 1 >= len(buf):
        return None
    first_len = buf[pos + 1]
    if first_len & 0x80 == 0:
        length, vpos = first_len, pos + 2
    else:
        n = first_len & 0x7F
        if n == 0 or pos + 2 + n > len(buf):
            return None
        length, vpos = int.from_bytes(buf[pos + 2:pos + 2 + n], "big"), pos + 2 + n
    if vpos + length > len(buf):
        return None
    return tag, buf[vpos:vpos + length], vpos + length


def _der_header(buf, pos):
    """Tag + declared length at pos, WITHOUT requiring the value bytes to
    be present too (unlike _der_tlv). Needed to size a file from its first
    chunk before the rest has been read -- _der_tlv would see the value
    extending past what we have so far and call it malformed, which is
    wrong here: incomplete is the expected state mid-chunking, not garbage.
    Returns (tag, declared_value_len, header_len), or None only if even
    the length encoding itself isn't fully present yet."""
    if pos + 1 >= len(buf):
        return None
    tag = buf[pos]
    first_len = buf[pos + 1]
    if first_len & 0x80 == 0:
        return tag, first_len, 2
    n = first_len & 0x7F
    if n == 0 or pos + 2 + n > len(buf):
        return None
    return tag, int.from_bytes(buf[pos + 2:pos + 2 + n], "big"), 2 + n


def _oid_to_str(oid_bytes):
    if not oid_bytes:
        return ""
    arcs = [oid_bytes[0] // 40, oid_bytes[0] % 40]
    val = 0
    for b in oid_bytes[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(val)
            val = 0
    return ".".join(str(a) for a in arcs)


def _classify_oid(oidstr):
    for prefix, name in _OID_PREFIXES:
        if oidstr == prefix or oidstr.startswith(prefix + "."):
            return name
    return None


def _parse_security_infos(data):
    """DER SET OF SecurityInfo (ICAO 9303-11 EF.CardAccess) -> list of
    {'oid', 'protocol', 'version', 'param_id'}. [] if data doesn't parse as
    one -- never raises, this is probing a format a hostile or malformed
    card could hand us garbage for."""
    outer = _der_tlv(data, 0)
    if outer is None or outer[0] != 0x31:  # SET
        return []
    set_body = outer[1]
    infos = []
    pos = 0
    while pos < len(set_body):
        seq = _der_tlv(set_body, pos)
        if seq is None or seq[0] != 0x30:  # SEQUENCE
            break
        seq_body, pos = seq[1], seq[2]
        oid_tlv = _der_tlv(seq_body, 0)
        if oid_tlv is None or oid_tlv[0] != 0x06:  # OBJECT IDENTIFIER
            continue
        oidstr = _oid_to_str(oid_tlv[1])
        info = {"oid": oidstr, "oid_bytes": oid_tlv[1], "protocol": _classify_oid(oidstr),
                "version": None, "param_id": None}
        rest, rpos, nums = seq_body[oid_tlv[2]:], 0, []
        while True:
            num = _der_tlv(rest, rpos)
            if num is None or num[0] != 0x02:  # INTEGER
                break
            nums.append(int.from_bytes(num[1], "big"))
            rpos = num[2]
        if nums:
            info["version"] = nums[0]
        if len(nums) > 1:
            info["param_id"] = nums[1]
        infos.append(info)
    return infos


def _sw(resp):
    return resp[-2:] if len(resp) >= 2 else b""


def _check_digit(s):
    """ICAO 9303 Part 3 check-digit algorithm (weights 7,3,1 repeating),
    digits/letters/'<' only -- used for the document number, DOB and
    expiry check digits folded into the BAC key seed string below."""
    weights = (7, 3, 1)
    total = 0
    for i, ch in enumerate(s):
        if ch.isdigit():
            v = int(ch)
        elif ch == "<":
            v = 0
        else:
            v = ord(ch) - ord("A") + 10
        total += v * weights[i % 3]
    return str(total % 10)


def _kmrz(docnum, dob, expiry):
    """Build the MRZ_information string (ICAO 9303-11 Appendix D.2) from
    the raw document number / DOB / expiry fields -- docnum padded with
    '<' to 9 chars, dob/expiry as 6-digit YYMMDD -- recomputing all three
    check digits rather than trusting any embedded in a pasted MRZ line,
    same as pm3's own emrtd_pace_kmrz()/cmdhfemrtd.c -m handling."""
    docnum = docnum.upper().ljust(9, "<")[:9]
    return (docnum + _check_digit(docnum)
            + dob + _check_digit(dob)
            + expiry + _check_digit(expiry))


def _set_parity(b):
    v = b & 0xFE
    return v | (0 if bin(v).count("1") % 2 else 1)


def _deskey(seed16, counter):
    """ICAO 9303-11 Appendix D.1: first 16 bytes of SHA-1(seed || counter
    as 4-byte big-endian), DES-parity-adjusted. counter=1 -> KEnc/KSenc,
    counter=2 -> KMAC/KSmac."""
    digest = hashlib.sha1(seed16 + counter.to_bytes(4, "big")).digest()[:16]
    return bytes(_set_parity(b) for b in digest)


def _derive_bac_keys(mrz_info):
    kseed = hashlib.sha1(mrz_info.encode("ascii")).digest()[:16]
    return _deskey(kseed, 1), _deskey(kseed, 2)


# Mirrors nfcb_bac_result_t (nfc_14b_emrtd_bac.h) -- NFCB_BAC_OK is 8, not
# listed here; on_exec() checks result != _BAC_OK for success.
_BAC_OK = 8
_BAC_FAILURE_STEPS = {
    0: "SELECT AID: no reply ( desync )",
    1: "SELECT AID failed, SW={sw}",
    2: "GET CHALLENGE: no reply ( desync )",
    3: "GET CHALLENGE failed, SW={sw}",
    4: "EXTERNAL AUTHENTICATE: no reply ( desync )",
    5: "EXTERNAL AUTHENTICATE failed, SW={sw} -- wrong keys ( check the MRZ "
       "fields ), or this document enforces PACE instead of BAC",
    6: "EXTERNAL AUTHENTICATE: M.ICC did not verify against E.ICC -- "
       "corrupted reply or wrong keys",
    7: "EXTERNAL AUTHENTICATE: decrypted reply doesn't echo our own "
       "RND.IFD -- desync, not a key problem",
}


# What the firmware implements: ECDH-GM with AES-CBC-CMAC, keyed by key size,
# on these standardized domain parameters (BSI TR-03110 part 3).
_PACE_SUITES = {
    "0.4.0.127.0.7.2.2.4.2.2": 16,
    "0.4.0.127.0.7.2.2.4.2.3": 24,
    "0.4.0.127.0.7.2.2.4.2.4": 32,
}
# NIST P-256, brainpoolP256r1, NIST P-384, brainpoolP384r1
_PACE_PARAM_IDS = (None, 12, 13, 15, 16)


def _pace_kdf(k, counter, keylen):
    """ICAO 9303-11 9.7.1.1: SHA-1 for AES-128, SHA-256 for AES-192/256."""
    h = hashlib.sha1 if keylen == 16 else hashlib.sha256
    return h(k + counter.to_bytes(4, "big")).digest()[:keylen]


def _derive_pace_kpi_mrz(mrz_info, keylen=16):
    """K_pi = KDF(K, 3), K the full SHA-1 of MRZ_information."""
    return _pace_kdf(hashlib.sha1(mrz_info.encode("ascii")).digest(), 3, keylen)


def _derive_pace_kpi_can(can, keylen=16):
    """K_pi = KDF(K, 3), K the CAN's ASCII bytes."""
    return _pace_kdf(can.encode("ascii"), 3, keylen)


# Mirrors nfcb_pace_result_t (nfc_14b_emrtd_pace.h) -- NFCB_PACE_OK is 14,
# not listed here; on_exec() checks result != _PACE_OK for success.
_PACE_OK = 14
_PACE_FAILURE_STEPS = {
    0: "MSE:Set AT: no reply ( desync )",
    1: "MSE:Set AT failed, SW={sw}",
    2: "GA step 1 ( nonce request ): no reply ( desync )",
    3: "GA step 1 failed, SW={sw}",
    4: "GA step 2 ( map nonce ): no reply ( desync )",
    5: "GA step 2 failed, SW={sw}",
    6: "Generic Mapping ( G'=[s]G+H ) failed -- vanishingly unlikely crypto "
       "coincidence, retry",
    7: "GA step 3 ( key agreement ): no reply ( desync )",
    8: "GA step 3 failed, SW={sw}",
    9: "document echoed our own ephemeral public key back ( ICAO 9303-11 "
       "4.4.3.3 anti-replay check ) -- retry",
    10: "round-2 shared secret computation failed -- vanishingly unlikely "
        "crypto coincidence, retry",
    11: "GA step 4 ( mutual authentication ): no reply ( desync )",
    12: "GA step 4 failed, SW={sw}",
    13: "mutual authentication token mismatch -- wrong password ( check the "
        "MRZ fields or CAN ), or a transport/desync error",
    15: "cipher suite or curve not supported by this firmware",
}
# Which of hf14b_4_emrtd_pace()'s SW fields corresponds to each failed-SW
# result code above (mirrors nfcb_pace_result_t's SW-bearing steps).
_PACE_SW_FIELD = {1: "mse_set_at_sw"}  # ga_sw[0..3] handled separately, see below
_PACE_GA_SW_INDEX = {3: 0, 5: 1, 8: 2, 12: 3}


def _read_ef(cmd, prefix_apdus, file_id):
    """SELECT EF by file ID (after prefix_apdus, e.g. a prior AID select)
    then READ BINARY it in _CHUNK-sized unchained reads, growing the read
    count to the DER length found in the first chunk. One extra device
    call only if the file needs more than one chunk.

    :return: dict with 'found' (bool: tag answered at all this round),
             'select_sw' (2 bytes, or None if the SELECT itself never got a
             transport-level reply), 'data' (bytes or None), 'truncated'
             (bool: file is longer than _MAX_CHUNKS * _CHUNK covers).
    """
    n_prefix = len(prefix_apdus)
    empty = {"found": False, "prefix_sw": None, "select_sw": None, "data": None, "truncated": False}
    try:
        resp = cmd.hf14b_4_reader_apdu(prefix_apdus + [_select_ef(file_id), _read_binary(0, _CHUNK)])
    except (UnexpectedResponseError, TimeoutError):
        # TimeoutError is chameleon_com.send_cmd_sync()'s own transport-level
        # timeout (distinct from UnexpectedResponseError, which only covers a
        # reply that arrived with an unexpected status) -- a slow/silent
        # card after select hits this path too, not just a desync.
        return dict(empty)
    if resp is None:
        return dict(empty)
    responses = resp["responses"]
    atqb = resp["atqb"]  # empty on Type A
    # Last prefix APDU's own status (e.g. the AID select before this file's
    # SELECT EF) -- kept separate from select_sw below so a prefix failure
    # and this file's own SELECT EF failure are never conflated under one
    # name, which is what caused EF_COM's SELECT EF rejection to print as
    # "SELECT AID failed" (confirmed on hardware 2026-12-25, SW=6982).
    prefix_sw = _sw(responses[n_prefix - 1]) if n_prefix and len(responses) >= n_prefix else None
    if len(responses) <= n_prefix:
        return {"atqb": atqb, "found": True, "prefix_sw": prefix_sw, "select_sw": None, "data": None, "truncated": False}
    select_sw = _sw(responses[n_prefix])
    if select_sw != b"\x90\x00":
        return {"atqb": atqb, "found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "data": None, "truncated": False}
    if len(responses) <= n_prefix + 1:
        return {"atqb": atqb, "found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "data": None, "truncated": False}
    chunk0 = responses[n_prefix + 1]
    data0, read_sw = chunk0[:-2], _sw(chunk0)
    # 6282: the file ended before Le
    if read_sw not in (b"\x90\x00", b"\x62\x82") or not data0:
        return {"atqb": atqb, "found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "read_sw": read_sw,
                "data": None, "truncated": False}

    header = _der_header(data0, 0)
    if header is None:
        # Not even the length encoding fit in one chunk, or not DER at all
        # -- hand back what we got rather than guess a length to chase.
        return {"atqb": atqb, "found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "read_sw": read_sw,
                "data": data0, "truncated": False}
    _, content_len, header_len = header
    total_len = header_len + content_len
    if total_len <= len(data0):
        return {"atqb": atqb, "found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "read_sw": read_sw,
                "data": data0[:total_len], "truncated": False}

    remaining = total_len - len(data0)
    n_more = -(-remaining // _CHUNK)  # ceil div
    truncated = n_more > _MAX_CHUNKS
    n_more = min(n_more, _MAX_CHUNKS)
    more_apdus = [_read_binary(off, min(_CHUNK, total_len - off))
                  for off in range(len(data0), len(data0) + n_more * _CHUNK, _CHUNK)]
    try:
        resp2 = cmd.hf14b_4_reader_apdu(prefix_apdus + [_select_ef(file_id)] + more_apdus)
    except (UnexpectedResponseError, TimeoutError):
        return {"atqb": atqb, "found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "read_sw": read_sw,
                "data": data0, "truncated": True}
    if resp2 is None:
        return {"atqb": atqb, "found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "read_sw": read_sw,
                "data": data0, "truncated": True}
    responses2 = resp2["responses"]
    if len(responses2) <= n_prefix or _sw(responses2[n_prefix]) != b"\x90\x00":
        return {"atqb": atqb, "found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "read_sw": read_sw,
                "data": data0, "truncated": True}

    data = bytearray(data0)
    for r in responses2[n_prefix + 1:]:
        if _sw(r) != b"\x90\x00":
            truncated = True
            break
        data += r[:-2]
    return {"atqb": atqb, "found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "read_sw": read_sw,
            "data": bytes(data[:total_len]), "truncated": truncated or len(data) < total_len}


EF_SOD = 0x011D
# EF.COM tag -> data group number. DG3/DG4 (fingers, iris) need Terminal
# Authentication and are not read.
_DG_TAGS = {0x61: 1, 0x75: 2, 0x63: 3, 0x76: 4, 0x65: 5, 0x66: 6, 0x67: 7,
            0x68: 8, 0x69: 9, 0x6A: 10, 0x6B: 11, 0x6C: 12, 0x6D: 13,
            0x6E: 14, 0x6F: 15, 0x70: 16}
_DG_EAC = (3, 4)
_DG_SLOW = (2, 5, 7)  # images
_SM_CHUNK = 1024
_SM_HEAD = 8


class _SMError(Exception):
    pass


def _sm_read(cmd, file_id, offset, length):
    r = cmd.hf14b_4_emrtd_sm(2, file_id, offset, length)
    if r is None:
        raise _SMError("session lost")
    if not r["ok"] or r["sw"] != 0x9000:
        raise _SMError(f"SW={r['sw']:04X}" if r["sw"] else "no reply or bad MAC")
    if not r["data"]:
        raise _SMError("empty reply")
    return r["data"]


def _sm_read_file(cmd, file_id, progress=False):
    """Read a whole EF, sized from its DER header."""
    data = bytearray(_sm_read(cmd, file_id, 0, _SM_HEAD))
    header = _der_header(bytes(data), 0)
    if header is None:
        raise _SMError("not a DER file")
    total = header[1] + header[2]
    if total > 0x8000:
        raise _SMError(f"{total} bytes, over the 32K READ BINARY limit")
    while len(data) < total:
        data += _sm_read(cmd, file_id, len(data), min(_SM_CHUNK, total - len(data)))
        if progress:
            print(f"\r  {len(data)}/{total} bytes", end="", flush=True)
    if progress:
        print("\r" + " " * 40 + "\r", end="", flush=True)
    return bytes(data[:total])


@contextlib.contextmanager
def _framed(title):
    """Collect what the block prints and show it in the CLI's usual box."""
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            yield
    finally:
        lines = [line[2:] if line.startswith("  ") else line
                 for line in buf.getvalue().strip("\n").split("\n")]
        for line in _box(title, lines, color=CC, min_width=34):
            print(line)


def _com_dgs(com):
    """DG numbers from EF.COM's tag list (tag 5C)."""
    tags = lds.first(lds.body(com), 0x5C) or b""
    return [_DG_TAGS[t] for t in tags if t in _DG_TAGS]


def _save(directory, name, data):
    path = os.path.join(directory, name)
    with open(path, "wb") as f:
        f.write(data)
    print(f"  saved {path} ( {len(data)} bytes )")


def _print_dg14(data):
    for info in _parse_security_infos(lds.body(data)):
        line = info["protocol"] or "unrecognized protocol"
        line += f"  OID {info['oid']}"
        if info["version"] is not None:
            line += f"  version {info['version']}"
        print(f"  {line}")


def _show_dg(number, data, dump_dir):
    if number == 1:
        lds.print_dg1(data)
    elif number in (2, 5, 7):
        image = lds.print_image(data)
        if number == 2:
            lds.print_face_info(data)
        if image and dump_dir:
            _save(dump_dir, f"{ {2: 'face', 5: 'portrait', 7: 'signature'}[number]}.{image[0]}",
                  image[1])
    elif number in (11, 12):
        images = (lds.print_dg11 if number == 11 else lds.print_dg12)(data)
        for name, ext, image in images:
            if dump_dir:
                _save(dump_dir, f"{name}.{ext}", image)
    elif number == 14:
        _print_dg14(data)
    else:
        lds.field("Size", f"{len(data)} bytes")


def _dump_document(cmd, dump_dir, fast=False, anchors=None):
    """Read and print every file that needs no EAC, then check the hashes."""
    start = time.monotonic()
    r = cmd.hf14b_4_emrtd_sm(1)
    if r is None or not r["ok"] or r["sw"] != 0x9000:
        sw = f" SW={r['sw']:04X}" if r and r["sw"] else ""
        print(f"  {CR}secure SELECT AID failed{sw}{C0}")
        return
    if dump_dir:
        os.makedirs(dump_dir, exist_ok=True)

    com = _sm_read_file(cmd, EF_COM)
    dgs = _com_dgs(com)
    with _framed("EF_COM"):
        for n in dgs:
            lds.field(f"EF_DG{n}", lds.DG_NAMES[n])
        if dump_dir:
            _save(dump_dir, "EF_COM.bin", com)

    sod = _sm_read_file(cmd, EF_SOD)

    files = {}
    for n in sorted(dgs):
        title = f"EF_DG{n}  {lds.DG_NAMES[n]}"
        if n in _DG_EAC or (fast and n in _DG_SLOW):
            with _framed(title):
                print("not read, needs Terminal Authentication ( EAC )"
                      if n in _DG_EAC else "skipped ( --fast )")
            continue
        t0 = time.monotonic()
        data = _sm_read_file(cmd, 0x0100 + n, progress=n in _DG_SLOW)
        elapsed = time.monotonic() - t0
        files[n] = data
        with _framed(title):
            _show_dg(n, data, dump_dir)
            if n in _DG_SLOW:
                lds.field("Read time", f"{elapsed:.1f} s")
            if dump_dir:
                _save(dump_dir, f"EF_DG{n}.bin", data)

    with _framed("EF_SOD  Document Security Object"):
        lds.print_hash_check(sod, files, anchors)
        if dump_dir:
            _save(dump_dir, "EF_SOD.bin", sod)
        lds.field("Total read time", f"{time.monotonic() - start:.1f} s")


@hf_emrtd.command("info")
class HF14BEmrtdInfo(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Identify an ePassport/eMRTD. With no arguments: the "
            "unauthenticated probe, the way pm3's `hf emrtd info` starts "
            "-- read EF.CardAccess ( MF level, no AID select ) to see "
            "whether PACE is offered, then select the LDS1 application "
            "and probe EF.COM to confirm the data groups are actually "
            "access-protected. With -m, or all of -n/-d/-e: also attempt "
            "BAC authentication afterwards, using the 2nd MRZ line ( or "
            "its three fields ) to derive the keys."
        )
        parser.add_argument(
            "-m", "--mrz", type=str, default=None, metavar="<line2>",
            help="TD3 2nd MRZ line, 44 characters, e.g. "
                 "P<GBRSMITH<<JOHN<<<<<<<<<<<<<<<<<<<<<<<<<<<. Runs BAC "
                 "after the probe above. Takes priority over -n/-d/-e if "
                 "both are given.",
        )
        parser.add_argument(
            "-n", "--doc", type=str, default=None, metavar="<docnum>",
            help="Document number. Must be given together with -d and -e "
                 "( or use -m instead ).",
        )
        parser.add_argument(
            "-d", "--dob", type=str, default=None, metavar="<YYMMDD>",
            help="Date of birth. Must be given together with -n and -e.",
        )
        parser.add_argument(
            "-e", "--expiry", type=str, default=None, metavar="<YYMMDD>",
            help="Expiry date. Must be given together with -n and -d.",
        )
        parser.add_argument(
            "-c", "--can", type=str, default=None, metavar="<CAN>",
            help="Card Access Number, for PACE only ( BAC has no CAN form ). "
                 "If EF.CardAccess offers PACE, this is used in place of "
                 "-m/-n/-d/-e for the password; if both are given, -m/-n/-d/-e "
                 "take priority.",
        )
        parser.add_argument(
            "--dump", type=str, default=None, metavar="<dir>",
            help="After PACE, also save the files read and their images "
                 "to this directory.",
        )
        parser.add_argument(
            "--fast", action="store_true",
            help="After PACE, skip the image data groups ( DG2, DG5, DG7 ).",
        )
        parser.add_argument(
            "--csca", type=str, default=None, metavar="<file>",
            help="After PACE, check the document signer against these CSCA "
                 "certificates ( PEM, DER or master list .ml ).",
        )
        parser.add_argument(
            "--capture", type=str, default=None, metavar="<file>",
            help="Diagnostics: save the raw samples of the last reply.",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        try:
            self._info(args)
        finally:
            if args.capture:
                self._save_capture(os.path.expanduser(args.capture))

    def _save_capture(self, path):
        data = bytearray()
        try:
            while len(data) < 8191:
                r = self.cmd.hf14b_4_emrtd_sm(3, offset=len(data),
                                              length=min(512, 8191 - len(data)))
                if not r or not r["data"]:
                    break
                data += r["data"]
            with open(path, "wb") as f:
                f.write(data)
            print(f"  capture: {len(data)} bytes to {path}")
        except (UnexpectedResponseError, TimeoutError, OSError) as e:
            print(f"  {CR}capture failed: {e}{C0}")

    def _info(self, args: argparse.Namespace):
        anchors = None
        if args.csca:
            try:
                with open(os.path.expanduser(args.csca), "rb") as f:
                    anchors = emrtd_sod.load_csca(f.read())
            except (OSError, ValueError) as e:
                print(f"{CR}--csca: {e}{C0}")
                return
        pace = _read_ef(self.cmd, [], EF_CARDACCESS)
        if not pace["found"]:
            print("No ISO14443-4 tag found ( 14A or 14B )")
            return

        pace_security_infos = None

        with _framed("EF_CardAccess ( PACE )"):
            lds.field("Interface", "ISO14443-B" if pace["atqb"] else "ISO14443-A")
            if pace["select_sw"] is None:
                # PACE support unknown: don't go on to BAC
                print(f"  {CR}SELECT got no reply {C0}( {CR}desync{C0} )")
                return
            elif not pace["data"] and "read_sw" not in pace and pace["select_sw"] == b"\x90\x00":
                print(f"  {CR}READ BINARY got no reply {C0}( {CR}desync{C0} )")
                return
            elif pace["select_sw"] != b"\x90\x00":
                print(f"  {CY}not present {C0}( {CY}SW={pace['select_sw'].hex().upper()}{C0} ) "
                      "-- PACE not offered, this document is BAC-only")
            elif not pace["data"]:
                print(f"  {CR}present but unreadable {C0}( {CR}SW={pace.get('read_sw', b'').hex().upper()}{C0} )")
            else:
                infos = _parse_security_infos(pace["data"])
                if not infos:
                    print(f"  {CR}present but could not be parsed as SecurityInfos "
                          f"{C0}( {CR}{len(pace['data'])} bytes{C0} )")
                else:
                    pace_security_infos = infos
                    for info in infos:
                        label = info["protocol"] or "unrecognized protocol"
                        line = f"  {CG}{label}{C0}  OID {info['oid']}"
                        if info["version"] is not None:
                            line += f"  version {info['version']}"
                        if info["param_id"] is not None:
                            line += f"  param {info['param_id']}"
                        print(line)
                if pace["truncated"]:
                    print(f"  {CY}only {len(pace['data'])} bytes of the file could be read{C0}")

        mrz_info = None
        if args.mrz:
            line2 = args.mrz.strip().upper().replace(" ", "")
            if len(line2) != 44:
                print(f"\n{CR}-m must be exactly 44 characters {C0}( {CR}TD3 2nd MRZ "
                      f"line{C0} ){CR}, got {len(line2)}{C0}")
                return
            mrz_info = _kmrz(line2[0:9], line2[13:19], line2[21:27])
        elif args.doc or args.dob or args.expiry:
            if not (args.doc and args.dob and args.expiry):
                print(f"\n{CR}-n/-d/-e must all be given together {C0}( {CR}or use "
                      f"-m instead{C0} )")
                return
            mrz_info = _kmrz(args.doc, args.dob, args.expiry)

        can = args.can.strip() if args.can else None
        # an incomplete EF.CardAccess may hide a PACE offer: don't go on to BAC
        if pace_security_infos is None and pace["data"] and pace["truncated"]:
            return

        offered = [i for i in pace_security_infos or [] if i["protocol"] == "PACE"]
        have_creds = mrz_info is not None or can is not None

        # PACE runs from the MF: don't select the LDS1 application first
        if not (offered and have_creds):
            with _framed("EF_COM ( under the LDS1 application )"):
                com = _read_ef(self.cmd, [SELECT_AID_MRTD], EF_COM)
                if not com["found"]:
                    print(f"  {CR}tag lost between the two probes -- retry{C0}")
                    return
                if com["prefix_sw"] is None:
                    print(f"  {CR}SELECT AID got no reply {C0}( {CR}desync{C0} )")
                elif com["prefix_sw"] != b"\x90\x00":
                    print(f"  {CR}SELECT AID failed {C0}( {CR}SW={com['prefix_sw'].hex().upper()}{C0} ){CR} "
                          f"-- not an ISO14443-4 eMRTD application{C0}")
                elif com["select_sw"] is None:
                    print(f"  {CR}SELECT EF_COM got no reply {C0}( {CR}desync{C0} )")
                elif com["select_sw"] != b"\x90\x00":
                    # Confirmed on hardware 2026-12-25: this card gates SELECT EF
                    # itself, not just READ BINARY -- same "need BAC/PACE first"
                    # condition as the read_sw case below, just caught one step
                    # earlier. Previously misreported as an AID/application failure
                    # (it was actually responses[n_prefix], this file's own SELECT
                    # EF, not the prefix AID select -- see _read_ef()).
                    print(f"  {CG}access-protected at SELECT EF {C0}( {CG}SW={com['select_sw'].hex().upper()}{C0} ) "
                          "-- BAC/PACE required before reading data groups, as expected")
                elif com.get("read_sw") is None:
                    print(f"  {CR}READ BINARY got no reply {C0}( {CR}desync{C0} )")
                elif com["read_sw"] != b"\x90\x00" and com["data"] is None:
                    print(f"  {CG}access-protected {C0}( {CG}SW={com['read_sw'].hex().upper()}{C0} ) "
                          "-- BAC/PACE required before reading data groups, as expected")
                elif com["data"]:
                    print(f"  {CY}readable without authentication{C0} "
                          f"( {len(com['data'])} bytes ) -- unusual for a real ePassport:")
                    print(f"  {com['data'].hex().upper()}")
                else:
                    print(f"  {CR}SELECT ok but READ BINARY returned nothing {C0}( {CR}SW="
                          f"{com.get('read_sw', b'').hex().upper()}{C0} )")

        if not have_creds:
            return

        # A document that offers PACE never falls back to BAC
        if offered:
            pace_info = next((i for i in offered
                              if i["oid"] in _PACE_SUITES
                              and i["param_id"] in _PACE_PARAM_IDS), None)
            if pace_info is None:
                print(f"\n{CR}PACE offered, but only ECDH-GM-AES on NIST P-256/P-384 "
                      f"and brainpoolP256r1/P384r1 is implemented{C0}")
                return
            keylen = _PACE_SUITES[pace_info["oid"]]
            if mrz_info is not None:
                kpi, password_ref = _derive_pace_kpi_mrz(mrz_info, keylen), 1
            else:
                kpi, password_ref = _derive_pace_kpi_can(can, keylen), 2
            param_id = pace_info["param_id"]

            with _framed("PACE authentication"):
                has_param = param_id is not None
                if param_id in (15, 16):
                    print("  384-bit curve, this takes several seconds")
                try:
                    p = self.cmd.hf14b_4_emrtd_pace(
                        kpi, pace_info["oid_bytes"], password_ref,
                        has_param=has_param, param_id=param_id or 0, keep=True)
                except (UnexpectedResponseError, TimeoutError):
                    print(f"  {CR}device call failed{C0}")
                    return
                if p is None:
                    print(f"  {CR}tag lost since the probe above -- retry{C0}")
                    return

                result = p["result"]
                if result != _PACE_OK:
                    if result in _PACE_SW_FIELD:
                        sw = p[_PACE_SW_FIELD[result]]
                    elif result in _PACE_GA_SW_INDEX:
                        sw = p["ga_sw"][_PACE_GA_SW_INDEX[result]]
                    else:
                        sw = None
                    step = _PACE_FAILURE_STEPS.get(result, f"unknown result code {result}")
                    if sw is not None:
                        step = step.format(sw=sw.hex().upper())
                    print(f"  {CR}failed at {step}{C0}")
                    return

                print(f"  {CG}authenticated{C0}")
            try:
                _dump_document(self.cmd, args.dump, args.fast, anchors)
            except (_SMError, UnexpectedResponseError, TimeoutError, OSError) as e:
                print(f"\n  {CR}read failed: {e}{C0}")
            finally:
                try:
                    self.cmd.hf14b_4_emrtd_sm(0)
                except (UnexpectedResponseError, TimeoutError):
                    pass
            return

        if mrz_info is None:
            print()
            print(f"{CY}no PACE in EF.CardAccess, "
                  f"and -c alone has no BAC equivalent -- give -m/-n/-d/-e for "
                  f"BAC.{C0}")
            return

        with _framed("BAC authentication"):
            kenc, kmac = _derive_bac_keys(mrz_info)
            rnd_ifd = os.urandom(8)
            k_ifd = os.urandom(16)
            try:
                p = self.cmd.hf14b_4_emrtd_bac(kenc, kmac, rnd_ifd, k_ifd)
            except (UnexpectedResponseError, TimeoutError):
                print(f"  {CR}device call failed{C0}")
                return
            if p is None:
                print(f"  {CR}tag lost since the probe above -- retry{C0}")
                return

            result = p["result"]
            if result != _BAC_OK:
                sw_by_result = {1: p["select_aid_sw"], 3: p["get_challenge_sw"], 5: p["ext_auth_sw"]}
                step = _BAC_FAILURE_STEPS.get(result, f"unknown result code {result}")
                if result in sw_by_result:
                    step = step.format(sw=sw_by_result[result].hex().upper())
                print(f"  {CR}failed at {step}{C0}")
                return

            k_icc = p["k_icc"]
            kseed_session = bytes(a ^ b for a, b in zip(k_ifd, k_icc))
            ks_enc = _deskey(kseed_session, 1)
            ks_mac = _deskey(kseed_session, 2)
            ssc = p["rnd_ic"][4:8] + rnd_ifd[4:8]
            print(f"  {CG}authenticated{C0}")
            print(f"  KSenc: {ks_enc.hex().upper()}")
            print(f"  KSmac: {ks_mac.hex().upper()}")
            print(f"  SSC:   {ssc.hex().upper()}")
            print(f"  ( {CY}session keys only -- secure messaging for BAC {C0}( {CY}3DES{C0} ){CY} "
                  f"is not implemented{C0} )")
