"""cli_hf_14b_emrtd — ePassport (ICAO 9303) identification and Basic
Access Control (hf 14b emrtd ...).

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
import hashlib
import os

from cli_core import (
    ArgumentParserNoExit,
    C0,
    CG,
    CR,
    CY,
    ReaderRequiredUnit,
    UnexpectedResponseError,
    hf_14b_emrtd,
)

SELECT_AID_MRTD = bytes.fromhex("00A4040007A0000002471001")
EF_CARDACCESS = 0x011C  # PACE SecurityInfos, lives on the MF (ICAO 9303-11)
EF_COM = 0x011E         # header/DG presence list, lives under the LDS1 AID

_CHUNK = 21  # one unchained T=CL block's worth of READ BINARY data
_MAX_CHUNKS = 12  # 252 bytes cap, generous for a SecurityInfos SET

# bsi-de arcs an eMRTD's EF_CardAccess/EF_DG14 protocols live under
# (TR-03110 part 3, table A.1). Matched by prefix: a protocol OID adds
# cipher/keylength arcs after these.
_OID_PREFIXES = (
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
    0: "SELECT AID: no reply (desync)",
    1: "SELECT AID failed, SW={sw}",
    2: "GET CHALLENGE: no reply (desync)",
    3: "GET CHALLENGE failed, SW={sw}",
    4: "EXTERNAL AUTHENTICATE: no reply (desync)",
    5: "EXTERNAL AUTHENTICATE failed, SW={sw} -- wrong keys (check the MRZ "
       "fields), or this document enforces PACE instead of BAC",
    6: "EXTERNAL AUTHENTICATE: M.ICC did not verify against E.ICC -- "
       "corrupted reply or wrong keys",
    7: "EXTERNAL AUTHENTICATE: decrypted reply doesn't echo our own "
       "RND.IFD -- desync, not a key problem",
}


_PACE_NIST_P256_PARAM_ID = 12  # BSI TR-03110 part 3, StandardizedDomainParameters table
_PACE_ECDH_GM_AES128 = "0.4.0.127.0.7.2.2.4.2.2"  # the only suite in firmware


def _derive_pace_kpi_mrz(mrz_info):
    """ICAO 9303-11 9.7.1.1/9.7.2, MRZ-based password: K = SHA-1(MRZ_information),
    the FULL 20-byte digest -- unlike BAC's KSeed, this is NOT truncated to
    16 bytes before the KDF. Then K_pi = KDF(K, 3) = SHA-1(K || 00000003)[:16].
    No DES-parity adjustment: PACE's AES-128 keys don't need it (that's a
    3DES/BAC-specific step), confirmed against the ICAO 9303-11 Appendix G
    worked example before this was written."""
    k = hashlib.sha1(mrz_info.encode("ascii")).digest()
    return hashlib.sha1(k + (3).to_bytes(4, "big")).digest()[:16]


def _derive_pace_kpi_can(can):
    """ICAO 9303-11 9.7.1.1/9.7.2, CAN-based password: K = the CAN's own
    raw ASCII bytes (no hash at this stage -- that's the one difference
    from the MRZ path above). Then K_pi = KDF(K, 3), same as above."""
    k = can.encode("ascii")
    return hashlib.sha1(k + (3).to_bytes(4, "big")).digest()[:16]


# Mirrors nfcb_pace_result_t (nfc_14b_emrtd_pace.h) -- NFCB_PACE_OK is 14,
# not listed here; on_exec() checks result != _PACE_OK for success.
_PACE_OK = 14
_PACE_FAILURE_STEPS = {
    0: "MSE:Set AT: no reply (desync)",
    1: "MSE:Set AT failed, SW={sw}",
    2: "GA step 1 (nonce request): no reply (desync)",
    3: "GA step 1 failed, SW={sw}",
    4: "GA step 2 (map nonce): no reply (desync)",
    5: "GA step 2 failed, SW={sw}",
    6: "Generic Mapping (G'=[s]G+H) failed -- vanishingly unlikely crypto "
       "coincidence, retry",
    7: "GA step 3 (key agreement): no reply (desync)",
    8: "GA step 3 failed, SW={sw}",
    9: "document echoed our own ephemeral public key back (ICAO 9303-11 "
       "4.4.3.3 anti-replay check) -- retry",
    10: "round-2 shared secret computation failed -- vanishingly unlikely "
        "crypto coincidence, retry",
    11: "GA step 4 (mutual authentication): no reply (desync)",
    12: "GA step 4 failed, SW={sw}",
    13: "mutual authentication token mismatch -- wrong password (check the "
        "MRZ fields or CAN), or a transport/desync error",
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
    # Last prefix APDU's own status (e.g. the AID select before this file's
    # SELECT EF) -- kept separate from select_sw below so a prefix failure
    # and this file's own SELECT EF failure are never conflated under one
    # name, which is what caused EF_COM's SELECT EF rejection to print as
    # "SELECT AID failed" (confirmed on hardware 2026-12-25, SW=6982).
    prefix_sw = _sw(responses[n_prefix - 1]) if n_prefix and len(responses) >= n_prefix else None
    if len(responses) <= n_prefix:
        return {"found": True, "prefix_sw": prefix_sw, "select_sw": None, "data": None, "truncated": False}
    select_sw = _sw(responses[n_prefix])
    if select_sw != b"\x90\x00":
        return {"found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "data": None, "truncated": False}
    if len(responses) <= n_prefix + 1:
        return {"found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "data": None, "truncated": False}
    chunk0 = responses[n_prefix + 1]
    data0, read_sw = chunk0[:-2], _sw(chunk0)
    if read_sw != b"\x90\x00" or not data0:
        return {"found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "read_sw": read_sw,
                "data": None, "truncated": False}

    header = _der_header(data0, 0)
    if header is None:
        # Not even the length encoding fit in one chunk, or not DER at all
        # -- hand back what we got rather than guess a length to chase.
        return {"found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "read_sw": read_sw,
                "data": data0, "truncated": False}
    _, content_len, header_len = header
    total_len = header_len + content_len
    if total_len <= len(data0):
        return {"found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "read_sw": read_sw,
                "data": data0[:total_len], "truncated": False}

    remaining = total_len - len(data0)
    n_more = -(-remaining // _CHUNK)  # ceil div
    truncated = n_more > _MAX_CHUNKS
    n_more = min(n_more, _MAX_CHUNKS)
    more_apdus = [_read_binary(len(data0) + i * _CHUNK, _CHUNK) for i in range(n_more)]
    try:
        resp2 = cmd.hf14b_4_reader_apdu(prefix_apdus + [_select_ef(file_id)] + more_apdus)
    except (UnexpectedResponseError, TimeoutError):
        return {"found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "read_sw": read_sw,
                "data": data0, "truncated": True}
    if resp2 is None:
        return {"found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "read_sw": read_sw,
                "data": data0, "truncated": True}
    responses2 = resp2["responses"]
    if len(responses2) <= n_prefix or _sw(responses2[n_prefix]) != b"\x90\x00":
        return {"found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "read_sw": read_sw,
                "data": data0, "truncated": True}

    data = bytearray(data0)
    for r in responses2[n_prefix + 1:]:
        if _sw(r) != b"\x90\x00":
            truncated = True
            break
        data += r[:-2]
    return {"found": True, "prefix_sw": prefix_sw, "select_sw": select_sw, "read_sw": read_sw,
            "data": bytes(data[:total_len]), "truncated": truncated or len(data) < total_len}


EF_SOD = 0x011D
# EF.COM tag -> data group number. DG3/DG4 (fingers, iris) need Terminal
# Authentication and are not read.
_DG_TAGS = {0x61: 1, 0x75: 2, 0x63: 3, 0x76: 4, 0x65: 5, 0x66: 6, 0x67: 7,
            0x68: 8, 0x69: 9, 0x6A: 10, 0x6B: 11, 0x6C: 12, 0x6D: 13,
            0x6E: 14, 0x6F: 15, 0x70: 16}
_DG_EAC = (3, 4)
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
    if progress and total > _SM_HEAD:
        print()
    return bytes(data[:total])


def _com_dgs(com):
    """DG numbers from EF.COM's tag list (tag 5C)."""
    header = _der_header(com, 0)
    pos = header[2] if header else len(com)
    while pos < len(com):
        tag = com[pos]
        two = tag & 0x1F == 0x1F
        if two:
            pos += 1
        h = _der_header(com, pos)
        if h is None:
            break
        start = pos + h[2]
        if tag == 0x5C and not two:
            return [_DG_TAGS[t] for t in com[start:start + h[1]] if t in _DG_TAGS]
        pos = start + h[1]
    return []


def _dg1_mrz(dg1):
    i = dg1.find(b"\x5f\x1f")
    h = _der_header(dg1, i + 1) if i >= 0 else None
    if h is None:
        return None
    start = i + 1 + h[2]
    mrz = dg1[start:start + h[1]].decode("ascii", "replace")
    width = {90: 30, 72: 36, 88: 44}.get(len(mrz), len(mrz) or 1)
    return [mrz[i:i + width] for i in range(0, len(mrz), width)]


def _face_image(dg2):
    """First JPEG or JPEG 2000 image inside DG2, as (extension, bytes)."""
    for magic, ext in ((b"\xff\xd8\xff", "jpg"),
                       (b"\x00\x00\x00\x0cjP  ", "jp2"),
                       (b"\xff\x4f\xff\x51", "j2k")):
        i = dg2.find(magic)
        if i >= 0:
            return ext, dg2[i:]
    return None


def _save(directory, name, data):
    path = os.path.join(directory, name)
    with open(path, "wb") as f:
        f.write(data)
    print(f"  saved {path} ({len(data)} bytes)")


def _dump_document(cmd, dump_dir):
    """Read EF.COM and DG1 over the open session; with dump_dir, all files."""
    r = cmd.hf14b_4_emrtd_sm(1)
    if r is None or not r["ok"] or r["sw"] != 0x9000:
        sw = f" SW={r['sw']:04X}" if r and r["sw"] else ""
        print(f"  {CR}secure SELECT AID failed{sw}{C0}")
        return
    if dump_dir:
        os.makedirs(dump_dir, exist_ok=True)

    com = _sm_read_file(cmd, EF_COM)
    dgs = _com_dgs(com)
    print(f"  data groups: {', '.join(f'DG{n}' for n in dgs) or 'none listed'}")
    if dump_dir:
        _save(dump_dir, "EF_COM.bin", com)

    if 1 in dgs:
        dg1 = _sm_read_file(cmd, 0x0101)
        for line in _dg1_mrz(dg1) or ["(no MRZ found in DG1)"]:
            print(f"  {line}")
        if dump_dir:
            _save(dump_dir, "EF_DG1.bin", dg1)

    if not dump_dir:
        return
    files = [(f"DG{n}", 0x0100 + n) for n in dgs if n != 1 and n not in _DG_EAC]
    for name, file_id in files + [("SOD", EF_SOD)]:
        print(f"  reading EF_{name}")
        try:
            data = _sm_read_file(cmd, file_id, progress=True)
        except _SMError as e:
            print(f"\n  {CR}EF_{name}: {e}{C0}")
            return
        _save(dump_dir, f"EF_{name}.bin", data)
        if name == "DG2":
            face = _face_image(data)
            if face:
                _save(dump_dir, f"face.{face[0]}", face[1])


@hf_14b_emrtd.command("info")
class HF14BEmrtdInfo(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Identify an ePassport/eMRTD. With no arguments: the "
            "unauthenticated probe, the way pm3's `hf emrtd info` starts "
            "-- read EF.CardAccess (MF level, no AID select) to see "
            "whether PACE is offered, then select the LDS1 application "
            "and probe EF.COM to confirm the data groups are actually "
            "access-protected. With -m, or all of -n/-d/-e: also attempt "
            "BAC authentication afterwards, using the 2nd MRZ line (or "
            "its three fields) to derive the keys."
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
                 "(or use -m instead).",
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
            help="Card Access Number, for PACE only (BAC has no CAN form). "
                 "If EF.CardAccess offers PACE, this is used in place of "
                 "-m/-n/-d/-e for the password; if both are given, -m/-n/-d/-e "
                 "take priority.",
        )
        parser.add_argument(
            "--dump", type=str, default=None, metavar="<dir>",
            help="After PACE, also save every readable file (not DG3/DG4) "
                 "and the face image to this directory.",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        pace = _read_ef(self.cmd, [], EF_CARDACCESS)
        if not pace["found"]:
            print("ISO14443-4 Type B tag not found (or not ISO14443-4)")
            return

        pace_security_infos = None

        print("EF_CardAccess (PACE):")
        if pace["select_sw"] is None:
            # PACE support unknown: don't go on to BAC
            print(f"  {CR}SELECT got no reply (desync){C0}")
            return
        elif pace["select_sw"] != b"\x90\x00":
            print(f"  {CY}not present (SW={pace['select_sw'].hex().upper()}){C0} "
                  "-- PACE not offered, this document is BAC-only")
        elif not pace["data"]:
            print(f"  {CR}present but unreadable (SW={pace.get('read_sw', b'').hex().upper()}){C0}")
        else:
            infos = _parse_security_infos(pace["data"])
            if not infos:
                print(f"  {CR}present but could not be parsed as SecurityInfos "
                      f"({len(pace['data'])} bytes){C0}")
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
                print(f"  {CY}(file is longer than the {_MAX_CHUNKS * _CHUNK}-byte "
                      f"read cap -- raise _MAX_CHUNKS if a real document needs it){C0}")

        mrz_info = None
        if args.mrz:
            line2 = args.mrz.strip().upper().replace(" ", "")
            if len(line2) != 44:
                print(f"\n{CR}-m must be exactly 44 characters (TD3 2nd MRZ "
                      f"line), got {len(line2)}{C0}")
                return
            mrz_info = _kmrz(line2[0:9], line2[13:19], line2[21:27])
        elif args.doc or args.dob or args.expiry:
            if not (args.doc and args.dob and args.expiry):
                print(f"\n{CR}-n/-d/-e must all be given together (or use "
                      f"-m instead){C0}")
                return
            mrz_info = _kmrz(args.doc, args.dob, args.expiry)

        can = args.can.strip() if args.can else None
        offered = [i for i in pace_security_infos or [] if i["protocol"] == "PACE"]
        have_creds = mrz_info is not None or can is not None

        # PACE runs from the MF: don't select the LDS1 application first
        if not (offered and have_creds):
            print()
            print("EF_COM (under the LDS1 application):")
            com = _read_ef(self.cmd, [SELECT_AID_MRTD], EF_COM)
            if not com["found"]:
                print(f"  {CR}tag lost between the two probes -- retry{C0}")
                return
            if com["prefix_sw"] is None:
                print(f"  {CR}SELECT AID got no reply (desync){C0}")
            elif com["prefix_sw"] != b"\x90\x00":
                print(f"  {CR}SELECT AID failed (SW={com['prefix_sw'].hex().upper()}) "
                      f"-- not an ISO14443-4 eMRTD application{C0}")
            elif com["select_sw"] is None:
                print(f"  {CR}SELECT EF_COM got no reply (desync){C0}")
            elif com["select_sw"] != b"\x90\x00":
                # Confirmed on hardware 2026-12-25: this card gates SELECT EF
                # itself, not just READ BINARY -- same "need BAC/PACE first"
                # condition as the read_sw case below, just caught one step
                # earlier. Previously misreported as an AID/application failure
                # (it was actually responses[n_prefix], this file's own SELECT
                # EF, not the prefix AID select -- see _read_ef()).
                print(f"  {CG}access-protected at SELECT EF (SW={com['select_sw'].hex().upper()}){C0} "
                      "-- BAC/PACE required before reading data groups, as expected")
            elif com.get("read_sw") is None:
                print(f"  {CR}READ BINARY got no reply (desync){C0}")
            elif com["read_sw"] != b"\x90\x00" and com["data"] is None:
                print(f"  {CG}access-protected (SW={com['read_sw'].hex().upper()}){C0} "
                      "-- BAC/PACE required before reading data groups, as expected")
            elif com["data"]:
                print(f"  {CY}readable without authentication{C0} "
                      f"({len(com['data'])} bytes) -- unusual for a real ePassport:")
                print(f"  {com['data'].hex().upper()}")
            else:
                print(f"  {CR}SELECT ok but READ BINARY returned nothing (SW="
                      f"{com.get('read_sw', b'').hex().upper()}){C0}")

        if not have_creds:
            return

        # A document that offers PACE never falls back to BAC
        if offered:
            pace_info = next((i for i in offered
                              if i["oid"] == _PACE_ECDH_GM_AES128
                              and i["param_id"] in (None, _PACE_NIST_P256_PARAM_ID)), None)
            if pace_info is None:
                print(f"\n{CR}PACE offered, but only ECDH-GM-AES128 on NIST P-256 "
                      f"is implemented{C0}")
                return
            if mrz_info is not None:
                kpi, password_ref = _derive_pace_kpi_mrz(mrz_info), 1
            else:
                kpi, password_ref = _derive_pace_kpi_can(can), 2
            param_id = pace_info["param_id"]

            print()
            print("PACE authentication:")
            has_param = param_id is not None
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
                _dump_document(self.cmd, args.dump)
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

        print()
        print("BAC authentication:")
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
        print(f"  {CY}(session keys only -- secure messaging for BAC (3DES) "
              f"is not implemented){C0}")


# Firmware's NFCB_PROBE_MAX_SKIP_US (nfcb_reader.h) -- the SoftDevice's own
# 100ms single-timeslot ceiling leaves room for at most this much skip on
# top of the ~37ms capture + TX/settle overhead. Checked client-side too so
# a bad value is rejected before a device round trip, not just by firmware.
_PROBE_MAX_SKIP_MS = 50


@hf_14b_emrtd.command("pace_probe_ga1")
class HF14BEmrtdPaceProbeGa1(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Diagnostic only, not real PACE: read EF.CardAccess for its "
            "PACEInfo, run MSE:Set AT normally, then raw-probe (~37ms "
            "amplitude sweep, no decode -- same mechanism as `hf 14b "
            "probe`) General Authenticate step 1's reply instead of the "
            "usual decode-capable exchange and its ~29ms window. No "
            "password needed: MSE:Set AT only needs to know which password "
            "type the card should expect, not its value -- this never "
            "derives keys or decrypts anything. Built 2026-12-25 after GA "
            "step 1 reproducibly got no reply at all right after a "
            "correctly-answered MSE:Set AT, to measure its real timing "
            "instead of guessing whether the capture window is too short. "
            "-s/--skip-ms slides that ~37ms window out later (one capture "
            "per run -- a card's full FWT can be far beyond what even the "
            "max skip reaches in one shot; see -s's own help)."
        )
        parser.add_argument(
            "-p", "--password-ref", type=int, choices=[1, 2], default=1,
            help="which password type MSE:Set AT should declare: 1=MRZ "
                 "(default), 2=CAN -- ICAO 9303-11 Table 7",
        )
        parser.add_argument(
            "-s", "--skip-ms", type=float, default=0,
            help="silently wait this many ms after TX before this run's "
                 f"~37ms capture starts, instead of starting at TX -- "
                 f"0-{_PROBE_MAX_SKIP_MS} (SoftDevice's 100ms single-"
                 "timeslot ceiling, not this tool's choice: re-run with a "
                 "different value to cover a later slice, it can't widen "
                 "to cover everything in one go).",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if not 0 <= args.skip_ms <= _PROBE_MAX_SKIP_MS:
            print(f"{CR}-s/--skip-ms must be 0-{_PROBE_MAX_SKIP_MS}{C0}")
            return
        skip_us = round(args.skip_ms * 1000)

        pace = _read_ef(self.cmd, [], EF_CARDACCESS)
        if not pace["found"]:
            print("ISO14443-4 Type B tag not found (or not ISO14443-4)")
            return
        if pace["select_sw"] != b"\x90\x00" or not pace["data"]:
            sw = (pace["select_sw"] or b"").hex().upper()
            print(f"{CR}EF.CardAccess not readable (SW={sw}) -- can't get PACEInfo{C0}")
            return

        infos = _parse_security_infos(pace["data"])
        pace_info = next((i for i in infos if i["protocol"] == "PACE"), None) if infos else None
        if pace_info is None:
            print(f"{CR}no PACEInfo in EF.CardAccess -- this document doesn't offer PACE{C0}")
            return

        param_id = pace_info["param_id"]
        if param_id is not None and param_id != _PACE_NIST_P256_PARAM_ID:
            print(f"{CR}PACEInfo uses parameterId {param_id}, not NIST P-256 "
                  f"({_PACE_NIST_P256_PARAM_ID}) -- only that curve is implemented{C0}")
            return
        has_param = param_id is not None

        try:
            p = self.cmd.hf14b_4_emrtd_pace_probe_ga1(
                pace_info["oid_bytes"], args.password_ref,
                has_param=has_param, param_id=param_id or 0, skip_us=skip_us)
        except (UnexpectedResponseError, TimeoutError):
            print(f"{CR}device call failed{C0}")
            return
        if p is None:
            print(f"{CR}tag lost since the EF.CardAccess probe, or the probe "
                  f"capture itself failed -- retry{C0}")
            return

        print(f"ATQB            {p['atqb'].hex().upper()}")
        print(f"MSE:Set AT  SW  {p['mse_set_at_sw'].hex().upper()}")
        if not p["probe_ran"]:
            print(f"{CR}MSE:Set AT didn't succeed -- GA step 1 was never attempted{C0}")
            return

        chunk_ms = p['chunk_us'] / 1000.0
        print(f"GA step 1: {len(p['chunks'])} chunks x {chunk_ms:.3f}ms, starting "
              f"{args.skip_ms:.1f}ms after TX "
              f"(covers {args.skip_ms:.1f}-{args.skip_ms + len(p['chunks']) * chunk_ms:.1f}ms):")
        for i, amp in enumerate(p['chunks']):
            bar = "#" * min(amp, 32)
            print(f"  {args.skip_ms + i * chunk_ms:6.2f}ms  {amp:2d}  {bar}")
        print(f"{CR}idle noise floor is whatever most chunks read; a reply shows "
              f"as a clear jump above that, starting at its first high chunk{C0}")
