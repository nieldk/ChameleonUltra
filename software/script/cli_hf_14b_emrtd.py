"""cli_hf_14b_emrtd — ePassport (ICAO 9303) identification (hf 14b emrtd ...).

PM3-style unauthenticated "info" probe: no BAC/PACE keys, just what a
document will tell a reader before any authentication. Built entirely on
hf14b_4_reader_apdu() (cli_hf_14b_apdu's transport, already proven on
hardware) -- no firmware changes. Every APDU here fits one unchained T=CL
block, so it only ever uses a single-transmission exchange, same as what
the GET CHALLENGE work this fork went through confirmed this card
tolerates (see nfc_14b_4.h).
"""

import argparse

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
        info = {"oid": oidstr, "protocol": _classify_oid(oidstr),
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
    try:
        resp = cmd.hf14b_4_reader_apdu(prefix_apdus + [_select_ef(file_id), _read_binary(0, _CHUNK)])
    except UnexpectedResponseError:
        return {"found": False, "select_sw": None, "data": None, "truncated": False}
    if resp is None:
        return {"found": False, "select_sw": None, "data": None, "truncated": False}
    responses = resp["responses"]
    if len(responses) <= n_prefix:
        return {"found": True, "select_sw": None, "data": None, "truncated": False}
    select_sw = _sw(responses[n_prefix])
    if select_sw != b"\x90\x00":
        return {"found": True, "select_sw": select_sw, "data": None, "truncated": False}
    if len(responses) <= n_prefix + 1:
        return {"found": True, "select_sw": select_sw, "data": None, "truncated": False}
    chunk0 = responses[n_prefix + 1]
    data0, read_sw = chunk0[:-2], _sw(chunk0)
    if read_sw != b"\x90\x00" or not data0:
        return {"found": True, "select_sw": select_sw, "read_sw": read_sw, "data": None, "truncated": False}

    header = _der_header(data0, 0)
    if header is None:
        # Not even the length encoding fit in one chunk, or not DER at all
        # -- hand back what we got rather than guess a length to chase.
        return {"found": True, "select_sw": select_sw, "read_sw": read_sw, "data": data0, "truncated": False}
    _, content_len, header_len = header
    total_len = header_len + content_len
    if total_len <= len(data0):
        return {"found": True, "select_sw": select_sw, "read_sw": read_sw,
                "data": data0[:total_len], "truncated": False}

    remaining = total_len - len(data0)
    n_more = -(-remaining // _CHUNK)  # ceil div
    truncated = n_more > _MAX_CHUNKS
    n_more = min(n_more, _MAX_CHUNKS)
    more_apdus = [_read_binary(len(data0) + i * _CHUNK, _CHUNK) for i in range(n_more)]
    try:
        resp2 = cmd.hf14b_4_reader_apdu(prefix_apdus + [_select_ef(file_id)] + more_apdus)
    except UnexpectedResponseError:
        return {"found": True, "select_sw": select_sw, "read_sw": read_sw, "data": data0, "truncated": True}
    if resp2 is None:
        return {"found": True, "select_sw": select_sw, "read_sw": read_sw, "data": data0, "truncated": True}
    responses2 = resp2["responses"]
    if len(responses2) <= n_prefix or _sw(responses2[n_prefix]) != b"\x90\x00":
        return {"found": True, "select_sw": select_sw, "read_sw": read_sw, "data": data0, "truncated": True}

    data = bytearray(data0)
    for r in responses2[n_prefix + 1:]:
        if _sw(r) != b"\x90\x00":
            truncated = True
            break
        data += r[:-2]
    return {"found": True, "select_sw": select_sw, "read_sw": read_sw,
            "data": bytes(data[:total_len]), "truncated": truncated or len(data) < total_len}


@hf_14b_emrtd.command("info")
class HF14BEmrtdInfo(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Identify an ePassport/eMRTD without any BAC or PACE keys, the "
            "way pm3's `hf emrtd info` starts: read EF.CardAccess (MF "
            "level, no AID select) to see whether PACE is offered, then "
            "select the LDS1 application and probe EF.COM to confirm the "
            "data groups are actually access-protected. No key derivation "
            "or secure messaging -- this only reads what the card will "
            "hand over before authentication."
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        pace = _read_ef(self.cmd, [], EF_CARDACCESS)
        if not pace["found"]:
            print("ISO14443-4 Type B tag not found (or not ISO14443-4)")
            return

        print("EF_CardAccess (PACE):")
        if pace["select_sw"] is None:
            print(f"  {CR}SELECT got no reply (desync){C0}")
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

        print()
        print("EF_COM (under the LDS1 application):")
        com = _read_ef(self.cmd, [SELECT_AID_MRTD], EF_COM)
        if not com["found"]:
            print(f"  {CR}tag lost between the two probes -- retry{C0}")
            return
        if com["select_sw"] is None:
            print(f"  {CR}SELECT AID got no reply (desync){C0}")
        elif com["select_sw"] != b"\x90\x00":
            print(f"  {CR}SELECT AID failed (SW={com['select_sw'].hex().upper()}) "
                  f"-- not an ISO14443-4 eMRTD application{C0}")
        elif com.get("read_sw") is None:
            print(f"  {CR}SELECT EF_COM got no reply (desync){C0}")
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
