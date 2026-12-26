import struct
import ctypes
from typing import Union

import chameleon_com
from chameleon_utils import expect_response, reconstruct_full_nt, parity_to_str, UnexpectedResponseError
from chameleon_enum import Command, SlotNumber, Status, TagSenseType, TagSpecificType
from chameleon_enum import ButtonPressFunction, ButtonType, MifareClassicDarksideStatus
from chameleon_enum import MfcKeyType, MfcValueBlockOperator

CURRENT_VERSION_SETTINGS = 6

# T55xx clone password. Default 0 = no password (pm3-style open clone). old_keys
# are the known passwords a previous clone may have set, tried so a locked tag
# can still be rewritten (20206666 was this fork's old default).
new_key = b'\x00\x00\x00\x00'
old_keys = [b'\x20\x20\x66\x66', b'\x51\x24\x36\x48', b'\x19\x92\x04\x27']


class ChameleonCMD:
    """
        Chameleon cmd function
    """

    def __init__(self, chameleon: chameleon_com.ChameleonCom):
        """
        :param chameleon: chameleon instance, @see chameleon_device.Chameleon
        """
        self.device = chameleon

    @expect_response(Status.SUCCESS)
    def get_app_version(self):
        """
            Get firmware version number(application)
        """
        resp = self.device.send_cmd_sync(Command.GET_APP_VERSION)
        if resp.status == Status.SUCCESS:
            resp.parsed = struct.unpack('!BB', resp.data)
        # older protocol, must upgrade!
        if resp.status == 0 and resp.data == b'\x00\x01':
            print("Chameleon does not understand new protocol. Please update firmware")
            return chameleon_com.Response(cmd=Command.GET_APP_VERSION,
                                          status=Status.NOT_IMPLEMENTED)
        return resp

    @expect_response(Status.SUCCESS)
    def get_device_chip_id(self):
        """
            Get device chip id
        """
        resp = self.device.send_cmd_sync(Command.GET_DEVICE_CHIP_ID)
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data.hex()
        return resp

    @expect_response(Status.SUCCESS)
    def get_device_address(self):
        """
            Get device address
        """
        resp = self.device.send_cmd_sync(Command.GET_DEVICE_ADDRESS)
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data.hex()
        return resp

    @expect_response(Status.SUCCESS)
    def get_git_version(self):
        resp = self.device.send_cmd_sync(Command.GET_GIT_VERSION)
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data.decode('utf-8')
        return resp

    @expect_response(Status.SUCCESS)
    def get_bootloader_version(self):
        """Get bootloader version (read from DFU settings flash page)"""
        resp = self.device.send_cmd_sync(Command.GET_BOOTLOADER_VERSION)
        if resp.status == Status.SUCCESS:
            if len(resp.data) == 4:
                resp.parsed, = struct.unpack('!I', resp.data)
            elif len(resp.data) == 2:
                major, minor = struct.unpack('!BB', resp.data)
                resp.parsed = (major << 8) | minor
            else:
                resp.parsed = None
        return resp

    @expect_response(Status.SUCCESS)
    def get_dfu_app_version(self):
        """
            Get the DFU application-version counter (set by build.sh
            --application-version) from the bootloader settings page.
        """
        resp = self.device.send_cmd_sync(Command.GET_DFU_APP_VERSION)
        if resp.status == Status.SUCCESS:
            resp.parsed = struct.unpack('!I', resp.data)[0]
        return resp

    @expect_response(Status.SUCCESS)
    def get_free_memory(self):
        """Get heap memory usage (free / total bytes)"""
        resp = self.device.send_cmd_sync(Command.GET_FREE_MEMORY)
        if resp.status == Status.SUCCESS:
            free_bytes, total_bytes = struct.unpack('!II', resp.data)
            resp.parsed = {'free': free_bytes, 'total': total_bytes}
        return resp

    @expect_response(Status.SUCCESS)
    def log_get_status(self):
        """Persistent debug log state. Also asks the device to flush RAM to flash."""
        resp = self.device.send_cmd_sync(Command.LOG_GET_STATUS)
        if resp.status == Status.SUCCESS:
            data = resp.data + bytes(24 - len(resp.data))  # older firmware sends 20 bytes
            level, failed, pages, _, stored, pending, dropped, boots, err = struct.unpack('!BBBBIIIII', data[:24])
            resp.parsed = {'level': level, 'failed': bool(failed), 'pages': pages,
                           'stored': stored, 'pending': pending, 'dropped': dropped, 'boots': boots, 'err': err}
        return resp

    @expect_response(Status.SUCCESS)
    def log_set_level(self, level: int):
        """Set and persist the debug log level (0 off, 1 error, 2 warning, 3 info, 4 debug)."""
        return self.device.send_cmd_sync(Command.LOG_SET_LEVEL, struct.pack('!B', level))

    @expect_response(Status.SUCCESS)
    def log_read(self, offset: int, length: int):
        """Read length bytes of the stored log starting at offset."""
        resp = self.device.send_cmd_sync(Command.LOG_READ, struct.pack('!IH', offset, length))
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data
        return resp

    @expect_response(Status.SUCCESS)
    def log_clear(self):
        """Erase the stored log."""
        return self.device.send_cmd_sync(Command.LOG_CLEAR)

    BL_STAGE_ERRORS = {
        1: "bad length or offset", 2: "MBR param page not set in UICR (flash the bootloader once via SWD)",
        3: "bootloader address is not 0xF3000", 4: "flash erase/write failed",
        5: "wrong command order", 6: "CRC mismatch", 7: "image is not a bootloader", 8: "bad commit magic",
        9: "0xF3000 is ACL write-locked by the bootloader - no app-side update possible (SWD required)",
        10: "not a ChameleonUltra/Lite bootloader (no identity block or device name), "
            "or it cannot host the running app (layout/features)",
        11: "bootloader image is built for the other device (Ultra vs Lite)",
    }

    def _bl_stage(self, cmd, payload):
        resp = self.device.send_cmd_sync(cmd, payload, timeout=15)
        if resp.status != Status.SUCCESS:
            why = self.BL_STAGE_ERRORS.get(resp.data[0], "unknown") if resp.data else "unknown"
            raise UnexpectedResponseError(f"bootloader stage failed (status 0x{resp.status:02X}): {why}")

    def bl_stage_begin(self, length, crc32):
        """Erase the staging area and announce an image of `length` bytes."""
        self._bl_stage(Command.BL_STAGE_BEGIN, struct.pack('!II', length, crc32))

    def bl_stage_data(self, offset, data):
        self._bl_stage(Command.BL_STAGE_DATA, struct.pack('!I', offset) + data)

    def bl_stage_commit(self):
        """Verify, copy to 0xF3000 via the MBR and reset the device."""
        self._bl_stage(Command.BL_STAGE_COMMIT, struct.pack('!I', 0x434F5059))

    def bl_stage_commit_raw(self, force=False):
        """Verify, then install WITHOUT the MBR: NVMC-write 0xF3000 directly and
        convert UICR (NRFFW[0]/[1], REGOUT0), then reset. For a device whose
        bootloader was never MBR-registered. No journaling: a power loss mid-
        write bricks the device (SWD-only recovery). force: skip the identity check ("RAWF")."""
        self._bl_stage(Command.BL_STAGE_COMMIT_RAW, struct.pack('!I', 0x52415746 if force else 0x52415721))

    def bl_info(self):
        """Read-only bootloader-forwarding snapshot (no reflash risk)."""
        return self.device.send_cmd_sync(Command.BL_INFO, b"", timeout=3)

    @expect_response(Status.SUCCESS)
    def get_dfu_settings_version(self):
        """Read the Secure-DFU version counters (app, bootloader) from the settings page."""
        resp = self.device.send_cmd_sync(Command.GET_DFU_SETTINGS_VERSION)
        if resp.status == Status.SUCCESS:
            resp.parsed = struct.unpack('!II', resp.data)
        return resp

    @expect_response(Status.SUCCESS)
    def set_dfu_settings_version(self, mask, app_ver, bl_ver):
        """Set the settings-page version counters (mask b0=app, b1=bl); returns the new (app, bl)."""
        resp = self.device.send_cmd_sync(Command.SET_DFU_SETTINGS_VERSION,
                                         struct.pack('!BII', mask, app_ver, bl_ver))
        if resp.status == Status.SUCCESS:
            resp.parsed = struct.unpack('!II', resp.data)
        return resp

    @expect_response(Status.SUCCESS)
    def get_device_mode(self):
        resp = self.device.send_cmd_sync(Command.GET_DEVICE_MODE)
        if resp.status == Status.SUCCESS:
            resp.parsed, = struct.unpack('!?', resp.data)
        return resp

    def is_device_reader_mode(self) -> bool:
        """
            Get device mode, reader or tag.

        :return: True is reader mode, else tag mode
        """
        return self.get_device_mode()

    # Note: Will return NOT_IMPLEMENTED if one tries to set reader mode on Lite
    @expect_response(Status.SUCCESS)
    def change_device_mode(self, mode):
        data = struct.pack('!B', mode)
        return self.device.send_cmd_sync(Command.CHANGE_DEVICE_MODE, data)

    def set_device_reader_mode(self, reader_mode: bool = True):
        """
            Change device mode, reader or tag.

        :param reader_mode: True if reader mode, False if tag mode.
        :return:
        """
        self.change_device_mode(reader_mode)

    @expect_response(Status.HF_TAG_OK)
    def hf14a_scan(self):
        """
        14a tags in the scanning field.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.HF14A_SCAN)
        if resp.status == Status.HF_TAG_OK:
            # uidlen[1]|uid[uidlen]|atqa[2]|sak[1]|atslen[1]|ats[atslen]
            offset = 0
            data = []
            while offset < len(resp.data):
                uidlen, = struct.unpack_from('!B', resp.data, offset)
                offset += struct.calcsize('!B')
                uid, atqa, sak, atslen = struct.unpack_from(f'!{uidlen}s2s1sB', resp.data, offset)
                offset += struct.calcsize(f'!{uidlen}s2s1sB')
                ats, = struct.unpack_from(f'!{atslen}s', resp.data, offset)
                offset += struct.calcsize(f'!{atslen}s')
                data.append({'uid': uid, 'atqa': atqa, 'sak': sak, 'ats': ats})
            resp.parsed = data
        return resp

    @expect_response([Status.HF_TAG_OK, Status.HF_TAG_NO])
    def hf14b_scan(self):
        """
        ISO14443-B tags in the scanning field (REQB/WUPB -> ATQB).

        No native Type-B receiver on this hardware; the firmware bit-bangs
        the request and recovers the BPSK reply from the RC522's I/Q test
        ADC in software, over a fixed ~2ms capture window. Not yet verified
        against real Type-B hardware.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.HF14B_SCAN)
        if resp.status == Status.HF_TAG_OK:
            # atqblen[1]|atqb[atqblen]|[attrib answer MBLI|CID [1], if ATTRIB was answered]
            atqblen, = struct.unpack_from('!B', resp.data, 0)
            atqb, = struct.unpack_from(f'!{atqblen}s', resp.data, 1)
            attrib = resp.data[1 + atqblen] if len(resp.data) > 1 + atqblen else None
            resp.parsed = {'atqb': atqb, 'attrib': attrib}
        return resp

    @expect_response([Status.HF_TAG_OK, Status.HF_TAG_NO])
    def st25tb_scan(self):
        """
        ST25TB tag in the scanning field: SELECT, UID, then a block dump
        (data blocks and the system block, data block count depending on
        product -- 16 for a 512-bit part, 64 for a 02K, 128 for a 04K) if
        the UID matches a known ST25TB product. Read-only -- no
        write/tearoff. Same software-BPSK path as hf14b_scan, over the
        RC522's I/Q test ADC.

        :return:
        """
        # Each block read is its own SoftDevice timeslot session (open+close),
        # not one session for the whole scan -- a 04K/SRI4K dump is ~130 of
        # those round trips, well past the 3s default.
        resp = self.device.send_cmd_sync(Command.ST25TB_SCAN, timeout=15)
        if resp.status == Status.HF_TAG_OK:
            uid, chip_id, known, total = struct.unpack_from('!8sBBB', resp.data, 0)
            blocks = []
            offset = 11
            while offset + 4 <= len(resp.data):
                block, = struct.unpack_from('!4s', resp.data, offset)
                blocks.append(block)
                offset += 4
            resp.parsed = {
                'uid': uid,
                'chip_id': chip_id,
                'known': bool(known),
                'total': total,
                'blocks': blocks,
            }
        return resp

    @expect_response([Status.HF_TAG_OK, Status.HF_TAG_NO])
    def hf14b_cts_dump(self):
        """
        ASK CTS / C-ticket (ST CTS256B / CTS512B) in the field: REQT, UID
        select, then a full block dump (16 blocks for CTS256B, 32 for
        CTS512B; 2 bytes each). Read-only, same software-BPSK 14B path as
        hf14b_scan, but the reply has no SOF/EOF. Needs a real CTS card to
        validate -- the SOF-less decode is untested on hardware.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.HF14B_CTS_DUMP, timeout=15)
        if resp.status == Status.HF_TAG_OK and len(resp.data) >= 7:
            pc, fc, count = resp.data[0], resp.data[1], resp.data[6]
            uid = bytes(resp.data[2:6])
            blocks = [bytes(resp.data[7 + i * 2:7 + i * 2 + 2])
                      for i in range(count) if 7 + i * 2 + 2 <= len(resp.data)]
            resp.parsed = {'pc': pc, 'fc': fc, 'uid': uid,
                           'block_count': count, 'blocks': blocks}
        return resp

    @expect_response([Status.HF_TAG_OK, Status.HF_TAG_NO])
    def hf14b_4_reader_apdu(self, apdus):
        """
        ISO14443-4 (T=CL) reader mode over the software-BPSK Type-B PHY:
        select (REQB/WUPB -> ATQB -> ATTRIB) once, then send each of apdus
        over that one session before closing -- all in a single firmware
        call, avoiding a USB round-trip that would depower the card between
        APDUs (same reasoning as hf14a_4_reader_apdu). No BAC key derivation
        or secure messaging here -- this is the raw APDU transport, for
        bringing the Type-B T=CL path up against a real card (ePassport
        BAC's GET CHALLENGE/SELECT, EMV-style SELECT, etc).

        Capture-window/FSDI limits mean a single APDU here is capped at
        NFCB_TCL_MAX_APDU_BYTES (firmware's nfc_14b_4.h) -- enough for
        SELECT/GET CHALLENGE, not yet for a ~48-byte MUTUAL AUTHENTICATE
        (outgoing chaining is not implemented yet).

        :param apdus: list of raw APDU bytes (no PCB wrapping needed)
        :return: response.parsed = {'atqb': bytes, 'responses': [bytes, ...]}
                 responses may be shorter than apdus if an exchange failed
                 partway through (ATTRIB itself failing is STATUS_HF_TAG_NO
                 with no data, same as hf14b_scan seeing a Type-B-only card).
        """
        payload = bytes([len(apdus)])
        for apdu in apdus:
            apdu = bytes(apdu)
            payload += bytes([len(apdu)]) + apdu
        resp = self.device.send_cmd_sync(Command.HF14B_4_READER_APDU, payload, timeout=10)
        if resp.status == Status.HF_TAG_OK and len(resp.data) >= 2:
            atqblen = resp.data[0]
            atqb = bytes(resp.data[1:1 + atqblen])
            offset = 1 + atqblen
            num_done = resp.data[offset]
            offset += 1
            responses = []
            for _ in range(num_done):
                rlen = resp.data[offset] | (resp.data[offset + 1] << 8)
                offset += 2
                responses.append(bytes(resp.data[offset:offset + rlen]))
                offset += rlen
            resp.parsed = {'atqb': atqb, 'responses': responses}
        return resp

    @expect_response([Status.HF_TAG_OK, Status.HF_TAG_NO])
    def hf14b_4_emrtd_bac(self, kenc, kmac, rnd_ifd, k_ifd):
        """
        ICAO 9303 Basic Access Control: select, then SELECT AID / GET
        CHALLENGE / EXTERNAL AUTHENTICATE within that one session. Only
        the two steps that need the card's own GET CHALLENGE response
        (the 3DES-CBC encrypt of S and the retail MAC over it, then the
        matching decrypt + MAC check of the card's reply) happen in
        firmware -- see nfc_14b_emrtd_bac.h for why. Key derivation from
        the MRZ (SHA-1 + DES parity) and the session-key derivation from
        this call's k_icc both stay here in cli_hf_14b_emrtd.py, verified
        there against the ICAO 9303 Appendix D worked example.

        :param kenc: 16-byte BAC encryption key (host-derived from the MRZ)
        :param kmac: 16-byte BAC MAC key
        :param rnd_ifd: 8-byte reader nonce (host-generated, CSPRNG)
        :param k_ifd: 16-byte reader keying material (host-generated, CSPRNG)
        :return: response.parsed = {'atqb': bytes, 'result': int (see
                 nfcb_bac_result_t in nfc_14b_emrtd_bac.h: 7=OK, 0-6 are
                 the specific failed step), 'select_aid_sw': bytes,
                 'get_challenge_sw': bytes, 'ext_auth_sw': bytes,
                 'rnd_ic': bytes (8), 'k_icc': bytes (16, meaningless
                 unless result==7)}. HF_TAG_NO: no card / not ISO14443-4.
        """
        for name, val, n in (("kenc", kenc, 16), ("kmac", kmac, 16),
                             ("rnd_ifd", rnd_ifd, 8), ("k_ifd", k_ifd, 16)):
            if len(val) != n:
                raise ValueError(f"{name} must be {n} bytes, got {len(val)}")
        payload = bytes(kenc) + bytes(kmac) + bytes(rnd_ifd) + bytes(k_ifd)
        resp = self.device.send_cmd_sync(Command.HF14B_4_EMRTD_BAC, payload, timeout=10)
        if resp.status == Status.HF_TAG_OK and len(resp.data) >= 1:
            atqblen = resp.data[0]
            offset = 1 + atqblen
            if len(resp.data) >= offset + 1 + 2 + 2 + 2 + 8 + 16:
                atqb = bytes(resp.data[1:1 + atqblen])
                result = resp.data[offset]
                offset += 1
                select_aid_sw = bytes(resp.data[offset:offset + 2]); offset += 2
                get_challenge_sw = bytes(resp.data[offset:offset + 2]); offset += 2
                ext_auth_sw = bytes(resp.data[offset:offset + 2]); offset += 2
                rnd_ic = bytes(resp.data[offset:offset + 8]); offset += 8
                k_icc = bytes(resp.data[offset:offset + 16]); offset += 16
                resp.parsed = {
                    'atqb': atqb, 'result': result,
                    'select_aid_sw': select_aid_sw,
                    'get_challenge_sw': get_challenge_sw,
                    'ext_auth_sw': ext_auth_sw,
                    'rnd_ic': rnd_ic, 'k_icc': k_icc,
                }
        return resp

    @expect_response([Status.HF_TAG_OK, Status.HF_TAG_NO])
    def hf14b_4_emrtd_pace(self, kpi, oid, password_ref, has_param=False, param_id=0, keep=False):
        """
        ICAO 9303 PACE-ECDH-GM-AES-CMAC-128: select, then MSE:Set AT
        followed by General Authenticate steps 1-4 within that one
        session. Unlike BAC, every step here depends on live EC/AES
        crypto computed from the step before it, so the whole handshake
        runs in firmware, not just one piece of it -- see
        nfc_14b_emrtd_pace.h for why. Only K_pi's own derivation (from the
        MRZ or CAN, SHA-1-based KDF, no live-card dependency) stays here in
        cli_hf_14b_emrtd.py, verified there against the ICAO 9303-11
        Appendix G worked example.

        :param kpi: 16-byte PACE password key (host-derived, K_pi = KDF(K, 3))
        :param oid: raw DER OID bytes of the PACEInfo (e.g. from EF.CardAccess),
                 at most 20 bytes
        :param password_ref: 1 (MRZ) or 2 (CAN), ICAO 9303-11 Table 7
        :param has_param: whether the PACEInfo carried a parameterId
        :param param_id: the PACEInfo's parameterId (e.g. 12 for NIST P-256);
                 meaningless unless has_param
        :return: response.parsed = {'atqb': bytes, 'result': int (see
                 nfcb_pace_result_t in nfc_14b_emrtd_pace.h: 14=OK, 0-13 are
                 the specific failed step), 'mse_set_at_sw': bytes,
                 'ga_sw': list of four 2-byte values (one per General
                 Authenticate step, as far as reached), 'ks_enc': bytes
                 (16, meaningless unless result==14), 'ks_mac': bytes (16,
                 likewise)}. HF_TAG_NO: no card / not ISO14443-4.
        """
        if len(kpi) != 16:
            raise ValueError(f"kpi must be 16 bytes, got {len(kpi)}")
        if len(oid) > 20:
            raise ValueError(f"oid must be at most 20 bytes, got {len(oid)}")
        payload = (bytes(kpi) + bytes([password_ref, 1 if has_param else 0, param_id, len(oid)])
                   + bytes(oid) + bytes([1 if keep else 0]))
        resp = self.device.send_cmd_sync(Command.HF14B_4_EMRTD_PACE, payload, timeout=10)
        if resp.status == Status.HF_TAG_OK and len(resp.data) >= 1:
            atqblen = resp.data[0]
            offset = 1 + atqblen
            if len(resp.data) >= offset + 1 + 2 + 8 + 16 + 16:
                atqb = bytes(resp.data[1:1 + atqblen])
                result = resp.data[offset]
                offset += 1
                mse_set_at_sw = bytes(resp.data[offset:offset + 2]); offset += 2
                ga_sw = [bytes(resp.data[offset + 2 * i:offset + 2 * i + 2]) for i in range(4)]
                offset += 8
                ks_enc = bytes(resp.data[offset:offset + 16]); offset += 16
                ks_mac = bytes(resp.data[offset:offset + 16]); offset += 16
                resp.parsed = {
                    'atqb': atqb, 'result': result,
                    'mse_set_at_sw': mse_set_at_sw,
                    'ga_sw': ga_sw,
                    'ks_enc': ks_enc, 'ks_mac': ks_mac,
                }
        return resp

    @expect_response([Status.HF_TAG_OK, Status.HF_TAG_NO])
    def hf14b_4_emrtd_sm(self, op, file_id=0, offset=0, length=0):
        """
        Secure messaging on the session hf14b_4_emrtd_pace(keep=True) left
        open. op: 0 close, 1 select the eMRTD application, 2 read a file
        (offset 0 also selects it), at most 1024 bytes per call.

        :return: parsed = {'ok': bool, 'sw': int, 'data': bytes};
                 ok False means the session is closed. HF_TAG_NO: no session.
        """
        payload = bytes([op])
        if op == 2:
            payload += struct.pack('!HHH', file_id, offset, length)
        resp = self.device.send_cmd_sync(Command.HF14B_4_EMRTD_SM, payload, timeout=15)
        if resp.status == Status.HF_TAG_OK and len(resp.data) >= 3:
            resp.parsed = {'ok': resp.data[0] == 1,
                           'sw': (resp.data[1] << 8) | resp.data[2],
                           'data': bytes(resp.data[3:])}
        return resp

    @expect_response([Status.HF_TAG_OK, Status.HF_TAG_NO, Status.HF_ERR_STAT])
    def hf14b_4_emrtd_pace_probe_ga1(self, oid, password_ref, has_param=False, param_id=0, skip_us=0):
        """
        Diagnostic only, not part of the normal PACE flow: select, run
        MSE:Set AT normally, then raw-probe (no decode, ~37ms amplitude
        sweep) General Authenticate step 1's reply instead of the usual
        decode-capable exchange and its ~29ms capture window. Built
        2026-12-25 after GA step 1 reproducibly got no reply at all on
        hardware right after a correctly-answered MSE:Set AT, to measure
        its real timing instead of guessing whether the window is too
        short -- see nfcb_emrtd_pace_probe_ga1() (firmware's
        nfc_14b_emrtd_pace.h) for the two different reasons this can come
        back without a chunk profile.

        :param oid: raw DER OID bytes of the PACEInfo, at most 20 bytes
        :param password_ref: 1 (MRZ) or 2 (CAN), ICAO 9303-11 Table 7
        :param has_param: whether the PACEInfo carried a parameterId
        :param param_id: the PACEInfo's parameterId (e.g. 12 for NIST P-256)
        :param skip_us: silently delay this ~37ms capture by this many
                 microseconds after TX, to see further out than one
                 timeslot otherwise could -- added when a card's FWT is
                 much longer than the un-skipped window reaches. Capped at
                 NFCB_PROBE_MAX_SKIP_US (firmware's nfcb_reader.h, 50000 as
                 of 2026-12-25) by the SoftDevice's own 100ms single-
                 timeslot ceiling, well short of covering a full ~154ms
                 FWT in one shot -- raises PAR_ERR if exceeded.
        :return: response.parsed = {'atqb': bytes, 'probe_ran': bool (False
                 means MSE:Set AT itself failed and GA step 1 was never
                 attempted -- check mse_set_at_sw for why), 'mse_set_at_sw':
                 bytes, 'chunk_us': int, 'chunks': list[int]} (chunk_us/
                 chunks are all-zero when probe_ran is False; chunk i
                 starts skip_us + i*chunk_us after TX, not just i*chunk_us).
                 HF_TAG_NO: no card / not ISO14443-4. HF_ERR_STAT: MSE:Set
                 AT succeeded but the raw probe capture itself then failed
                 (timeslot/SPI trouble, not a card-side timeout -- a
                 timeout is all-quiet chunks with HF_TAG_OK), or skip_us
                 was rejected as too large.
        """
        if len(oid) > 20:
            raise ValueError(f"oid must be at most 20 bytes, got {len(oid)}")
        payload = (bytes([password_ref, 1 if has_param else 0, param_id, len(oid)]) + bytes(oid)
                   + bytes([skip_us & 0xFF, (skip_us >> 8) & 0xFF]))
        resp = self.device.send_cmd_sync(Command.HF14B_4_EMRTD_PACE_PROBE_GA1, payload, timeout=10)
        if resp.status == Status.HF_TAG_OK and len(resp.data) >= 1:
            atqblen = resp.data[0]
            offset = 1 + atqblen
            if len(resp.data) >= offset + 1 + 2 + 2:
                atqb = bytes(resp.data[1:1 + atqblen])
                probe_ran = resp.data[offset] != 0
                offset += 1
                mse_set_at_sw = bytes(resp.data[offset:offset + 2]); offset += 2
                chunk_us = resp.data[offset] | (resp.data[offset + 1] << 8)
                offset += 2
                chunks = list(resp.data[offset:])
                resp.parsed = {
                    'atqb': atqb, 'probe_ran': probe_ran,
                    'mse_set_at_sw': mse_set_at_sw,
                    'chunk_us': chunk_us, 'chunks': chunks,
                }
        return resp

    @expect_response([Status.HF_TAG_OK, Status.HF_TAG_NO, Status.HF_ERR_STAT])
    def hf14b_4_probe_timing(self, apdu, skip_us=0):
        """
        One-shot hardware timing probe: select, send one APDU, then capture
        ~37ms raw (no decode) in a single timeslot and report where (if at
        all) a reply's subcarrier energy shows up, chunked over time. Built
        to answer "how long does this card actually take to answer" without
        a scope -- see nfcb_pcd_probe_timing() (firmware's nfcb_reader.c)
        for the two hardware limits (DMA timeout, single-timeslot length)
        this works around, and why it does NOT loop timeslots the way the
        reverted hf14b_4_reader_apdu retry mechanism did.

        :param apdu: one raw APDU (no PCB wrapping needed)
        :param skip_us: silently delay this ~37ms capture by this many
                 microseconds after TX, to see further out than one
                 timeslot otherwise could. Capped at NFCB_PROBE_MAX_SKIP_US
                 (firmware's nfcb_reader.h, 50000 as of 2026-12-25) by the
                 SoftDevice's own 100ms single-timeslot ceiling -- raises
                 PAR_ERR if exceeded.
        :return: response.parsed = {'atqb': bytes, 'chunk_us': int,
                 'chunks': list[int]} -- chunks[i] is chunk i's peak-to-peak
                 I/Q swing (0-7ish; idle noise vs. a real reply is visibly
                 different), chunk i starts at skip_us + i * chunk_us
                 microseconds after this probe's own TX. HF_TAG_NO: no card
                 / not ISO14443-4. HF_ERR_STAT: the probe capture itself
                 failed (timeslot/SPI trouble), not a card-side timeout.
        """
        apdu = bytes(apdu)
        payload = bytes([len(apdu)]) + apdu + bytes([skip_us & 0xFF, (skip_us >> 8) & 0xFF])
        resp = self.device.send_cmd_sync(Command.HF14B_4_PROBE_TIMING, payload, timeout=10)
        if resp.status == Status.HF_TAG_OK and len(resp.data) >= 14 + 3:
            atqblen = resp.data[0]
            atqb = bytes(resp.data[1:1 + atqblen])
            offset = 1 + atqblen
            chunk_us = resp.data[offset] | (resp.data[offset + 1] << 8)
            offset += 2
            chunks = list(resp.data[offset:])
            resp.parsed = {'atqb': atqb, 'chunk_us': chunk_us, 'chunks': chunks}
        return resp

    def mf1_detect_support(self):
        """
        Detect whether it is mifare classic tag.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.MF1_DETECT_SUPPORT)
        return resp.status == Status.HF_TAG_OK

    @expect_response(Status.HF_TAG_OK)
    def mf1_detect_prng(self):
        """
        Detect mifare Class of classic nt vulnerabilities.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.MF1_DETECT_PRNG)
        if resp.status == Status.HF_TAG_OK:
            resp.parsed = resp.data[0]
        return resp

    @expect_response(Status.HF_TAG_OK)
    def mf1_detect_nt_dist(self, block_known, type_known, key_known):
        """
        Detect the random number distance of the card.

        :return:
        """
        data = struct.pack('!BB6s', type_known, block_known, key_known)
        resp = self.device.send_cmd_sync(Command.MF1_DETECT_NT_DIST, data)
        if resp.status == Status.HF_TAG_OK:
            uid, dist = struct.unpack('!II', resp.data)
            resp.parsed = {'uid': uid, 'dist': dist}
        return resp

    @expect_response(Status.HF_TAG_OK)
    def mf1_nested_acquire(self, block_known, type_known, key_known, block_target, type_target):
        """
        Collect the key NT parameters needed for Nested decryption
        :return:
        """
        data = struct.pack('!BB6sBB', type_known, block_known, key_known, type_target, block_target)
        resp = self.device.send_cmd_sync(Command.MF1_NESTED_ACQUIRE, data)
        if resp.status == Status.HF_TAG_OK:
            resp.parsed = [{'nt': nt, 'nt_enc': nt_enc, 'par': par}
                           for nt, nt_enc, par in struct.iter_unpack('!IIB', resp.data)]
        return resp

    @expect_response(Status.HF_TAG_OK)
    def mf1_darkside_acquire(self, block_target, type_target, first_recover: Union[int, bool], sync_max):
        """
        Collect the key parameters needed for Darkside decryption.

        :param block_target:
        :param type_target:
        :param first_recover:
        :param sync_max:
        :return:
        """
        data = struct.pack('!BBBB', type_target, block_target, first_recover, sync_max)
        resp = self.device.send_cmd_sync(Command.MF1_DARKSIDE_ACQUIRE, data, timeout=sync_max * 10)
        if resp.status == Status.HF_TAG_OK:
            if resp.data[0] == MifareClassicDarksideStatus.OK:
                darkside_status, uid, nt1, par, ks1, nr, ar = struct.unpack('!BIIQQII', resp.data)
                resp.parsed = (darkside_status, {'uid': uid, 'nt1': nt1, 'par': par, 'ks1': ks1, 'nr': nr, 'ar': ar})
            else:
                resp.parsed = (resp.data[0],)
        return resp

    @expect_response([Status.HF_TAG_OK, Status.MF_ERR_AUTH])
    def mf1_auth_one_key_block(self, block, type_value: MfcKeyType, key):
        """
        Verify the mf1 key, only verify the specified type of key for a single sector.

        :param block:
        :param type_value:
        :param key:
        :return:
        """
        data = struct.pack('!BB6s', type_value, block, key)
        resp = self.device.send_cmd_sync(Command.MF1_AUTH_ONE_KEY_BLOCK, data)
        resp.parsed = resp.status == Status.HF_TAG_OK
        return resp

    @expect_response(Status.HF_TAG_OK)
    def mf1_read_one_block(self, block, type_value: MfcKeyType, key):
        """
        Read one mf1 block.

        :param block:
        :param type_value:
        :param key:
        :return:
        """
        data = struct.pack('!BB6s', type_value, block, key)
        resp = self.device.send_cmd_sync(Command.MF1_READ_ONE_BLOCK, data)
        resp.parsed = resp.data
        return resp

    @expect_response(Status.HF_TAG_OK)
    def mf1_write_one_block(self, block, type_value: MfcKeyType, key, block_data):
        """
        Write mf1 single block.

        :param block:
        :param type_value:
        :param key:
        :param block_data:
        :return:
        """
        data = struct.pack('!BB6s16s', type_value, block, key, block_data)
        resp = self.device.send_cmd_sync(Command.MF1_WRITE_ONE_BLOCK, data)
        resp.parsed = resp.status == Status.HF_TAG_OK
        return resp

    @expect_response(Status.HF_TAG_OK)
    def mf0_ulc_auth(self, key: bytes):
        assert len(key) == 16
        resp = self.device.send_cmd_sync(Command.MF0_ULC_AUTH, struct.pack('!16s', key))
        resp.parsed = resp.status == Status.HF_TAG_OK
        return resp

    @expect_response(Status.HF_TAG_OK)
    def mf0_ulc_read(self, key: bytes, page: int, count: int):
        assert len(key) == 16
        data = struct.pack('!16sBB', key, page, count)
        resp = self.device.send_cmd_sync(Command.MF0_ULC_READ, data)
        resp.parsed = resp.data
        return resp

    @expect_response(Status.HF_TAG_OK)
    def mf0_ulc_write(self, key: bytes, page: int, page_data: bytes):
        assert len(key) == 16
        assert len(page_data) == 4
        data = struct.pack('!16sB4s', key, page, page_data)
        resp = self.device.send_cmd_sync(Command.MF0_ULC_WRITE, data)
        resp.parsed = resp.status == Status.HF_TAG_OK
        return resp

    @expect_response(Status.HF_TAG_OK)
    def mf0_ulc_set_key(self, old_key: bytes, new_key: bytes):
        assert len(old_key) == 16
        assert len(new_key) == 16
        data = struct.pack('!16s16s', old_key, new_key)
        resp = self.device.send_cmd_sync(Command.MF0_ULC_SET_KEY, data)
        resp.parsed = resp.status == Status.HF_TAG_OK
        return resp

    @expect_response(Status.HF_TAG_OK)
    def hf14a_scan_keep(self):
        """
        Scan ISO14443-A tag with full select + RATS, keeping field alive.

        Identical to hf14a_scan but does NOT tear down the RF field afterward.
        The card remains powered and in ISO14443-4 T=CL state so subsequent
        hf14a_raw calls can exchange APDUs without re-selecting.
        """
        resp = self.device.send_cmd_sync(Command.HF14A_SCAN_KEEP)
        if resp.status == Status.HF_TAG_OK:
            offset = 0
            data = []
            while offset < len(resp.data):
                uidlen, = struct.unpack_from('!B', resp.data, offset)
                offset += 1
                uid, atqa, sak, atslen = struct.unpack_from(
                    f'!{uidlen}s2s1sB', resp.data, offset)
                offset += struct.calcsize(f'!{uidlen}s2s1sB')
                ats, = struct.unpack_from(f'!{atslen}s', resp.data, offset)
                offset += atslen
                data.append({'uid': uid, 'atqa': atqa, 'sak': sak, 'ats': ats})
            resp.parsed = data
        return resp

    def hf14a_4_set_anti_coll(self, uid: bytes, atqa: bytes, sak: int, ats: bytes):
        """
        Set UID / ATQA / SAK / ATS for the active HF14A_4 slot.

        :param uid:  UID bytes (4 or 7 bytes)
        :param atqa: ATQA 2 bytes (wire order, e.g. b'\x04\x00' for ATQA 00 04)
        :param sak:  SAK byte value (int), use 0x20 for ISO14443-4
        :param ats:  ATS bytes (without CRC)
        """
        uid_size = len(uid)
        payload = (bytes([uid_size]) + bytes(uid) + bytes(atqa) +
                   bytes([sak]) + bytes([len(ats)]) + bytes(ats))
        return self.device.send_cmd_sync(Command.HF14A_4_SET_ANTI_COLL, payload)

    def hf14a_4_apdu_recv(self):
        """
        Non-blocking poll for a pending APDU from the ISO14443-4 T=CL stack.

        Returns immediately: STATUS_SUCCESS + APDU bytes if one is pending,
        STATUS_HF_TAG_NO if no APDU is waiting.  Call in a tight loop from
        the host side for relay/capture use cases.
        """
        return self.device.send_cmd_sync(Command.HF14A_4_APDU_RECV, b'', timeout=2)

    def hf14a_4_apdu_send(self, resp: bytes):
        """Send an APDU response to the ISO14443-4 T=CL stack."""
        payload = bytes([(len(resp) >> 8) & 0xFF, len(resp) & 0xFF]) + bytes(resp)
        return self.device.send_cmd_sync(Command.HF14A_4_APDU_SEND, payload)

    def hf14a_4_add_static_response(self, cmd: bytes, resp: bytes):
        """
        Add a static APDU command→response pair to the HF14A_4 slot.

        The firmware will automatically reply with resp whenever it receives
        an APDU whose first len(cmd) bytes match cmd, without USB involvement.
        Must be called before hw mode -e.
        """
        rlen = len(resp)
        payload = bytes([len(cmd)]) + bytes(cmd) + bytes([(rlen >> 8) & 0xFF, rlen & 0xFF]) + bytes(resp)
        return self.device.send_cmd_sync(Command.HF14A_4_STATIC_RESP, payload)

    def hf14a_4_reader_apdu(self, apdu: bytes):
        """
        Select card (with RATS) and send one ISO14443-4 T=CL APDU in a single
        firmware call — avoiding the USB round-trip gap that would depower the card.

        :param apdu: raw APDU bytes (no PCB wrapping needed)
        :return: response object with resp.data = APDU response bytes (no PCB/CRC)
        """
        return self.device.send_cmd_sync(
            Command.HF14A_4_READER_APDU, bytes(apdu), timeout=3)

    def hf14a_4_emv_scan(self):
        """
        Full EMV card scan in a single firmware call.

        The firmware performs the complete sequence (field cycle, select, RATS,
        PPSE, SELECT AID, GPO, READ RECORDs) without returning to the host
        between APDUs, avoiding the field-drop issue with separate calls.

        Response format:
            uid_len(1) uid(n) atqa(2) sak(1) ats_len(1) ats(m)
            num_apdus(1)
            for each APDU pair:
                cmd_len(1) cmd(n) resp_len_le(2) resp(m)
        """
        resp = self.device.send_cmd_sync(Command.HF14A_4_EMV_SCAN, b'', timeout=10)
        return resp

    def hf14a_4_clear_static_responses(self):
        """Clear all static APDU responses from the active HF14A_4 slot."""
        return self.device.send_cmd_sync(Command.HF14A_4_STATIC_RESP, b'\x00')

    def hf14a_4_get_static_resp_info(self):
        """
        Read back the active slot's static response table size, without
        reading the APDU contents themselves.

        Returns:
            dict with flash_count/flash_bytes (persisted table) and
            ram_count/ram_bytes (RAM-only overflow, lost on power cycle).
        """
        resp = self.device.send_cmd_sync(Command.HF14A_4_STATIC_RESP_INFO, b'')
        d = resp.data
        return {
            "flash_count": d[0],
            "flash_bytes": (d[1] << 8) | d[2],
            "ram_count": d[3],
            "ram_bytes": (d[4] << 8) | d[5],
        }

    def hf14a_4_dump_static_responses(self):
        """
        Read back the active slot's persisted static APDU response table.

        Returns a list of (cmd: bytes, resp: bytes) pairs, in storage
        order. Does not include the RAM-only large-response overflow
        (never persisted; see hf14a_4_get_static_resp_info's ram_* fields).
        """
        resp = self.device.send_cmd_sync(Command.HF14A_4_STATIC_RESP_DUMP, b'')
        d = resp.data
        count = d[0]
        off = 1
        pairs = []
        for _ in range(count):
            cmd_len = d[off]
            off += 1
            c = bytes(d[off:off + cmd_len])
            off += cmd_len
            resp_len = d[off]
            off += 1
            r = bytes(d[off:off + resp_len])
            off += resp_len
            pairs.append((c, r))
        return pairs

    def hf14a_raw(self, options, resp_timeout_ms=100, data=[], bitlen=None):
        """
        Send raw cmd to 14a tag.

        :param options:
        :param resp_timeout_ms:
        :param data:
        :param bit_owned_by_the_last_byte:
        :return:
        """

        class CStruct(ctypes.BigEndianStructure):
            _fields_ = [
                ("activate_rf_field", ctypes.c_uint8, 1),
                ("wait_response", ctypes.c_uint8, 1),
                ("append_crc", ctypes.c_uint8, 1),
                ("auto_select", ctypes.c_uint8, 1),
                ("keep_rf_field", ctypes.c_uint8, 1),
                ("check_response_crc", ctypes.c_uint8, 1),
                ("reserved", ctypes.c_uint8, 2),
            ]

        cs = CStruct()
        cs.activate_rf_field = options['activate_rf_field']
        cs.wait_response = options['wait_response']
        cs.append_crc = options['append_crc']
        cs.auto_select = options['auto_select']
        cs.keep_rf_field = options['keep_rf_field']
        cs.check_response_crc = options['check_response_crc']

        if bitlen is None:
            bitlen = len(data) * 8  # bits = bytes * 8(bit)
        else:
            if len(data) == 0:
                raise ValueError(f'bitlen={bitlen} but missing data')
            if not ((len(data) - 1) * 8 < bitlen <= len(data) * 8):
                raise ValueError(f'bitlen={bitlen} incompatible with provided data ({len(data)} bytes), '
                                 f'must be between {((len(data) - 1) * 8)+1} and {len(data) * 8} included')

        data = bytes(cs)+struct.pack(f'!HH{len(data)}s', resp_timeout_ms, bitlen, bytearray(data))
        resp = self.device.send_cmd_sync(Command.HF14A_RAW, data, timeout=(resp_timeout_ms // 1000) + 1)
        return resp.data

    @expect_response(Status.HF_TAG_OK)
    def mf1_manipulate_value_block(self, src_block, src_type: MfcKeyType, src_key, operator: MfcValueBlockOperator, operand, dst_block, dst_type: MfcKeyType, dst_key):
        """
        1. Increment: increments value from source block and write to dest block
        2. Decrement: decrements value from source block and write to dest block
        3. Restore: copy value from source block and write to dest block


        :param src_block:
        :param src_type:
        :param src_key:
        :param operator:
        :param operand:
        :param dst_block:
        :param dst_type:
        :param dst_key:
        :return:
        """
        data = struct.pack('!BB6sBiBB6s', src_type, src_block, src_key, operator, operand, dst_type, dst_block, dst_key)
        resp = self.device.send_cmd_sync(Command.MF1_MANIPULATE_VALUE_BLOCK, data)
        resp.parsed = resp.status == Status.HF_TAG_OK
        return resp

    @expect_response([Status.HF_TAG_OK, Status.HF_TAG_NO])
    def mf1_check_keys_of_sectors(self, mask: bytes, keys: list[bytes]):
        """
        Check keys of sectors.
        :return:
        """
        if len(mask) != 10:
            raise ValueError("len(mask) should be 10")
        if len(keys) < 1 or len(keys) > 83:
            raise ValueError("Invalid len(keys)")
        data = struct.pack(f'!10s{6*len(keys)}s', mask, b''.join(keys))

        bitsCnt = 80  # maximum sectorKey_to_be_checked
        for b in mask:
            while b > 0:
                [bitsCnt, b] = [bitsCnt - (b & 0b1), b >> 1]
        if bitsCnt < 1:
            # All sectorKey is masked
            return chameleon_com.Response(
                cmd=Command.MF1_CHECK_KEYS_OF_SECTORS,
                status=Status.HF_TAG_OK,
                parsed={'status': Status.HF_TAG_OK},
            )
        # base timeout: 1s
        # auth: len(keys) * sectorKey_to_be_checked * 0.1s
        # read keyB from trailer block: 0.1s
        timeout = 1 + (bitsCnt + 1) * len(keys) * 0.1

        resp = self.device.send_cmd_sync(Command.MF1_CHECK_KEYS_OF_SECTORS, data, timeout=timeout)
        resp.parsed = {'status': resp.status}
        if len(resp.data) == 490:
            found = ''.join([format(i, '08b') for i in resp.data[0:10]])
            # print(f'{found = }')
            resp.parsed.update({
                'found': resp.data[0:10],
                'sectorKeys': {k: resp.data[6 * k + 10:6 * k + 16] for k, v in enumerate(found) if v == '1'}
            })
        return resp

    @expect_response([Status.HF_TAG_OK, Status.HF_TAG_NO, Status.MF_ERR_AUTH])
    def mf1_check_keys_on_block(self, block: int, key_type: int, keys: list[bytes]):
        if key_type not in [0x60, 0x61]:
            raise ValueError("Wrong key type")
        if len(keys) < 1 or len(keys) > 83:
            raise ValueError("Invalid len(keys)")
        data = struct.pack(f'!BBB{6*len(keys)}s', block, key_type, len(keys), b''.join(keys))

        resp = self.device.send_cmd_sync(Command.MF1_CHECK_KEYS_ON_BLOCK, data, timeout=10)

        if resp.status == Status.HF_TAG_OK and len(resp.data) == 7:
            found, key = struct.unpack('!B6s', resp.data)
            if found:
                resp.parsed = key

        return resp

    @expect_response(Status.HF_TAG_OK)
    def mf1_static_nested_acquire(self, block_known, type_known, key_known, block_target, type_target):
        """
        Collect the key NT parameters needed for StaticNested decryption
        :return:
        """
        data = struct.pack('!BB6sBB', type_known, block_known, key_known, type_target, block_target)
        resp = self.device.send_cmd_sync(Command.MF1_STATIC_NESTED_ACQUIRE, data)
        if resp.status == Status.HF_TAG_OK:
            resp.parsed = {
                'uid': struct.unpack('!I', resp.data[0:4])[0],
                'nts': [
                    {
                        'nt': nt,
                        'nt_enc': nt_enc
                    } for nt, nt_enc in struct.iter_unpack('!II', resp.data[4:])
                ]
            }
        return resp

    @expect_response(Status.HF_TAG_OK)
    def mf1_hard_nested_acquire(self, slow, block_known, type_known, key_known, block_target, type_target):
        """
        Collect the NT_ENC list for HardNested decryption
        :return:
        """
        data = struct.pack('!BBB6sBB', slow, type_known, block_known, key_known, type_target, block_target)
        resp = self.device.send_cmd_sync(Command.MF1_HARDNESTED_ACQUIRE, data, timeout=30)
        if resp.status == Status.HF_TAG_OK:
            resp.parsed = resp.data  # we can return the raw nonces bytes
        return resp

    @expect_response([Status.HF_TAG_OK, Status.HF_TAG_NO])
    def mf1_static_encrypted_nested_acquire(self, backdoor_key, sector_count, starting_sector):
        data = struct.pack('!6sBB', backdoor_key, sector_count, starting_sector)
        resp = self.device.send_cmd_sync(Command.MF1_ENC_NESTED_ACQUIRE, data, timeout=30)
        if resp.status == Status.HF_TAG_OK:
            resp.parsed = {
                'uid': struct.unpack('!I', resp.data[0:4])[0],
                'nts': {
                    'a': [],
                    'b': []
                }
            }

            i = 4

            while i < len(resp.data):
                resp.parsed['nts']['a'].append(
                    {
                        'nt': reconstruct_full_nt(resp.data, i),
                        'nt_enc': int.from_bytes(resp.data[i + 3: i + 7], byteorder='big'),
                        'parity': parity_to_str(resp.data[i + 2])
                    }
                )

                resp.parsed['nts']['b'].append(
                    {
                        'nt': reconstruct_full_nt(resp.data, i + 7),
                        'nt_enc': int.from_bytes(resp.data[i + 10: i + 14], byteorder='big'),
                        'parity': parity_to_str(resp.data[i + 9])
                    }
                )

                i += 14
        return resp

    def hf14a_sniff(self, timeout_ms: int = 5000, tap: bool = False):
        """
        Capture ISO14443A frames and return them packed as:
          [2 bytes: bit count, big-endian] [N bytes: frame data, ceil(bits/8)] ...
        Bit 15 of the bit count: 0 = reader->card, 1 = card->reader.

        Two modes:
          tap=False (classic): CU acts as a tag emulator and answers the reader;
              reader commands + CU's own emulated responses are logged.
          tap=True (passive tap): CU stays silent while a REAL card in the field
              answers the reader. The reader->card downlink is captured on the NFCT
              side; per frame the firmware flips HF_ANT_SEL to the RC522 and grabs
              the card->reader uplink (listen-only, no field driven). Place the CU,
              the card, and the reader so all three share the field.

        :param timeout_ms: Listen duration in ms (1-30000, default 5000)
        :param tap: Passive-tap mode (real card in the loop) if True
        :return: Raw response — check .status and .data
        """
        timeout_ms = max(1, min(30000, timeout_ms))
        payload = bytes([(timeout_ms >> 8) & 0xFF, timeout_ms & 0xFF, 0x01 if tap else 0x00])
        timeout_s = (timeout_ms // 1000) + 5
        return self.device.send_cmd_sync(Command.HF14A_SNIFF, payload, timeout=timeout_s)

    def hf14a_auth_trace(self, block: int, key_type: int, key: bytes, timeout_ms: int = 5000):
        """
        Run a full reader-side ISO14443A + MIFARE Classic Crypto1 auth flow
        against a real card and return every wire frame for inspection.

        The firmware polls for a tag in the field for up to `timeout_ms`
        milliseconds, then performs anticoll + SELECT + (optional RATS) +
        AUTH and packs all frames — synthesized anticoll plus the live
        AUTH/NT/NR||AR/AT — into the same buffer format used by hf14a_sniff:
          [2 bytes: bit count, big-endian] [N bytes: frame data, ceil(bits/8)] ...
        Bit 15 of the bit-count header: 0 = reader→card, 1 = card→reader.

        :param block:      target block number (0-255)
        :param key_type:   0x60 (Key A) or 0x61 (Key B)
        :param key:        6-byte sector key
        :param timeout_ms: tag-presence polling timeout in ms (1-30000)
        :return: Raw response — check .status and .data
        """
        if key_type not in (0x60, 0x61):
            raise ValueError("key_type must be 0x60 (Key A) or 0x61 (Key B)")
        if len(key) != 6:
            raise ValueError("key must be exactly 6 bytes")
        timeout_ms = max(1, min(30000, int(timeout_ms)))
        payload = (
            bytes([key_type, block & 0xFF])
            + bytes(key)
            + bytes([(timeout_ms >> 8) & 0xFF, timeout_ms & 0xFF])
        )
        # Add a couple of seconds of slack on top of the device-side polling
        # window so the USB/BLE round-trip doesn't time out before firmware
        # gives up on its own.
        return self.device.send_cmd_sync(Command.HF14A_AUTH_TRACE, payload, timeout=(timeout_ms // 1000) + 3)

    @expect_response(Status.SUCCESS)
    def hf14a_get_config(self):
        """
        Get hf 14a config

        :return:
        """
        resp = self.device.send_cmd_sync(Command.HF14A_GET_CONFIG)
        if resp.status == Status.SUCCESS:
            bcc, cl2, cl3, rats = struct.unpack('!bbbb', resp.data)
            resp.parsed = {'bcc': bcc,
                           'cl2': cl2,
                           'cl3': cl3,
                           'rats': rats}
        return resp

    @expect_response(Status.SUCCESS)
    def hf14a_set_config(self, data):
        """
        Set hf 14a config

        :return:
        """
        data = struct.pack('!bbbb', data['bcc'], data['cl2'], data['cl3'], data['rats'])
        return self.device.send_cmd_sync(Command.HF14A_SET_CONFIG, data)

    @expect_response([Status.LF_TAG_OK, Status.LF_TAG_NO_FOUND])
    def lf_search(self):
        """
        PM3-style LF search: sweep every supported LF decoder on the device and
        return the first hit as (TagSpecificType, id_bytes), or (None, None) if
        nothing was found.
        """
        resp = self.device.send_cmd_sync(Command.LF_SEARCH)
        if resp.status == Status.LF_TAG_OK:
            tag_type = struct.unpack('!H', resp.data[:2])[0]
            resp.parsed = (TagSpecificType(tag_type), resp.data[2:])
        else:
            resp.parsed = (None, None)
        return resp

    @expect_response(Status.LF_TAG_OK)
    def em410x_scan(self):
        """
        Read the card number of EM410X.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.EM410X_SCAN)
        if resp.status == Status.LF_TAG_OK:
            tag_type = struct.unpack('!H', resp.data[:2])[0]
            if tag_type == TagSpecificType.EM410X_ELECTRA:
                fmt = '!H13s'
            else:
                fmt = '!H5s'
            resp.parsed = struct.unpack(fmt, resp.data[:struct.calcsize(fmt)])  # tag type + uid
        return resp

    @expect_response(Status.LF_TAG_OK)
    def em410x_write_to_t55xx(self, id_bytes: bytes):
        """
        Write EM410X card number into T55XX.

        :param id_bytes: ID card number
        :return:
        """
        if len(id_bytes) == 5:
            data = struct.pack(f'!5s4s{4*len(old_keys)}s', id_bytes, new_key, b''.join(old_keys))
            return self.device.send_cmd_sync(Command.EM410X_WRITE_TO_T55XX, data)
        if len(id_bytes) == 13:
            data = struct.pack(f'!13s4s{4*len(old_keys)}s', id_bytes, new_key, b''.join(old_keys))
            return self.device.send_cmd_sync(Command.EM410X_ELECTRA_WRITE_TO_T55XX, data)
        raise ValueError("The id bytes length must equal 5 (EM410X) or 13 (Electra)")

    @expect_response(Status.LF_TAG_OK)
    def lf_t55xx_write(self, block: int, word: bytes, pwd: bytes = None, page1: bool = False,
                       dl_mode: int = 0):
        """
        Write a raw 32-bit word to a T55xx block (Ultra only).

        :param block: block number (0-7 page 0, 0-3 page 1)
        :param word:  4-byte big-endian data word
        :param pwd:   4-byte password, or None for open write
        :param page1: target page 1 instead of page 0
        :param dl_mode: downlink coding: 0 fixed, 1 long leading ref, 2 leading zero, 3 1-of-4
        """
        use_pwd = pwd is not None
        pwd_bytes = pwd if use_pwd else b'\x00\x00\x00\x00'
        data = struct.pack('!B4sB4sBB', block, word, int(use_pwd), pwd_bytes, int(page1), dl_mode)
        return self.device.send_cmd_sync(Command.LF_T55XX_WRITE, data)

    @expect_response(Status.LF_TAG_OK)
    def lf_t55xx_read(self, block: int, rf_n: int = 32, pwd: bytes = None,
                      page1: bool = False, raw: bool = False, downlink: bool = True,
                      adc: bool = False, max_items: int = None, modulation: int = 0,
                      dl_mode: int = 0):
        """
        Read a T55xx block (Ultra only).

        Returns (n, items). mode 0 (default): items is a list of demod bits.
        mode 1 (raw=True): items is a list of edge-interval integers. mode 2
        (adc=True): items is a list of 8-bit SAADC envelope amplitude samples
        (~32 samples/bit at RF/32) — the robust path for dense data.

        :param block:    block number (0-7 page 0, 0-3 page 1)
        :param rf_n:     bitrate divisor RF/n (demod only)
        :param pwd:      4-byte password, or None for open read
        :param page1:    target page 1
        :param raw:      True => raw edge intervals (diagnostic)
        :param downlink: True => send addressed read command; False => regular read
        :param adc:      True => raw SAADC amplitude envelope (diagnostic)
        :param max_items: capture ceiling (firmware clamps: 320 edge, 2048 adc)
        :param dl_mode:  downlink coding: 0 fixed, 1 long leading ref, 2 leading zero, 3 1-of-4
        """
        mode = 2 if adc else (1 if raw else 0)
        if max_items is None:
            max_items = 2048 if adc else 320
        use_pwd = pwd is not None
        pwd_bytes = pwd if use_pwd else b'\x00\x00\x00\x00'
        data = struct.pack('!BBB4sBBBBHB', block, int(page1), int(use_pwd), pwd_bytes,
                           rf_n, mode, int(modulation), int(downlink), max_items, dl_mode)
        resp = self.device.send_cmd_sync(Command.LF_T55XX_READ, data)
        if resp.status == Status.LF_TAG_OK and len(resp.data) >= 2:
            n = struct.unpack('!H', resp.data[:2])[0]
            body = resp.data[2:]
            if mode == 0:
                items = [(body[i >> 3] >> (7 - (i & 7))) & 1 for i in range(n)]
            else:
                items = list(body[:n])
            resp.parsed = (n, items)
        else:
            resp.parsed = (0, [])
        return resp

    @expect_response(Status.LF_TAG_OK)
    def hidprox_scan(self, format: int):
        """
        Read the length, facility code and card number of HID Prox.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.HIDPROX_SCAN, struct.pack('!B', format))
        if resp.status == Status.LF_TAG_OK:
            resp.parsed = struct.unpack('>BIBIBH', resp.data[:13])
        return resp

    @expect_response(Status.LF_TAG_OK)
    def hidprox_write_to_t55xx(self, id_bytes: bytes):
        """
        Write HID Prox card number into T55XX.

        :param id_bytes: ID card number
        :return:
        """
        if len(id_bytes) != 13:
            raise ValueError("The id bytes length must equal 13")
        data = struct.pack(f'!13s4s{4*len(old_keys)}s', id_bytes, new_key, b''.join(old_keys))
        return self.device.send_cmd_sync(Command.HIDPROX_WRITE_TO_T55XX, data)

    @expect_response(Status.LF_TAG_OK)
    def ioprox_scan(self):
        """
        Read ioProx (XSF): version, facility, number, raw.
        """
        resp = self.device.send_cmd_sync(Command.IOPROX_SCAN)
        if resp.status == Status.LF_TAG_OK:
            resp.parsed = struct.unpack(">BBH8sBBBB", resp.data[:16])
        return resp

    @expect_response(Status.LF_TAG_OK)
    def ioprox_write_to_t55xx(self, id_bytes: bytes):
        """
        Write ioProx card data to a T55XX tag.
        """
        if len(id_bytes) != 16:
            raise ValueError("The ioProx id bytes length must equal 16")

        # Pack id_bytes (16), new_key (4), and all old_keys (4 each) into one buffer
        fmt = f'!16s4s{4 * len(old_keys)}s'
        data = struct.pack(fmt, id_bytes, new_key, b''.join(old_keys))
        return self.device.send_cmd_sync(Command.IOPROX_WRITE_TO_T55XX, data)

    @expect_response(Status.SUCCESS)
    def ioprox_decode_raw(self, raw8_bytes):
        """
        Send 8 raw card bytes to firmware and return 16-byte card data structure.
        Response layout: [0]=ver, [1]=fc, [2..3]=cn, [4..11]=raw8, [12..15]=padding.
        """
        resp = self.device.send_cmd_sync(Command.IOPROX_DECODE_RAW, data=raw8_bytes)
        if resp.status == Status.SUCCESS:
            resp.parsed = struct.unpack(">BBH8sBBBB", resp.data[:16])
        return resp

    @expect_response(Status.SUCCESS)
    def ioprox_compose_id(self, ver, fc, cn):
        """
        Encode ioProx parameters into a 16-byte card data structure via firmware.
        Response layout: [0]=ver, [1]=fc, [2..3]=cn, [4..11]=raw8, [12..15]=padding.
        """
        payload = struct.pack(">BBH", ver, fc, cn)
        resp = self.device.send_cmd_sync(Command.IOPROX_COMPOSE_ID, data=payload)
        if resp.status == Status.SUCCESS:
            resp.parsed = struct.unpack(">BBH8sBBBB", resp.data[:16])
        return resp

    def lf_sniff(self, timeout_ms: int = 2000, passive: bool = False):
        """
        Capture raw LF field ADC samples.

        The ChameleonUltra samples the LF antenna at 125kHz (8µs/sample).
        Each byte is an 8-bit ADC value: ~0x80 = field on, lower = gap/no field.

        :param timeout_ms: Capture duration in ms (1-10000, default 2000)
        :param passive: If True, this device's own LF field stays OFF during
            capture, for observing another ACTIVE transmitter (e.g. another
            Chameleon in emulation mode) without this device's own
            independently-clocked carrier beating against it and dominating
            the capture. If False (default), this device's own field is on,
            for sniffing a passive tag the normal way.
        :return: Raw response object — check .status and .data
        """
        timeout_ms = max(1, min(10000, timeout_ms))
        payload = bytes([(timeout_ms >> 8) & 0xFF, timeout_ms & 0xFF, 1 if passive else 0])
        timeout_s = (timeout_ms // 1000) + 2
        return self.device.send_cmd_sync(Command.LF_SNIFF, payload, timeout=timeout_s)

    @expect_response(Status.SUCCESS)
    def logic_arm(self, sources: list, prescaler: int = 4, merge_ticks: int = 0):
        """
        Start edge capture. sources: up to 4 bytes, 0..2 named net or 0x40|pin raw.
        Tick rate = 16 MHz >> prescaler.
        merge_ticks: drop CS-style pulses (fall within N ticks of a rise). parsed = (init_levels, tick_hz).
        """
        payload = struct.pack('!BB', prescaler, len(sources)) + bytes(sources)
        if merge_ticks:
            payload += struct.pack('!H', merge_ticks)
        resp = self.device.send_cmd_sync(Command.LOGIC_ARM, payload)
        if resp.status == Status.SUCCESS:
            resp.parsed = struct.unpack('!BI', resp.data[:5])
        return resp

    @expect_response(Status.SUCCESS)
    def logic_read(self, offset: int, count: int):
        """parsed = (running, overflow, init_levels, total, [(ts, channel, level), ...])"""
        resp = self.device.send_cmd_sync(Command.LOGIC_READ, struct.pack('!HH', offset, count))
        if resp.status == Status.SUCCESS:
            running, overflow, init, total = struct.unpack('!BBBH', resp.data[:5])
            events = []
            body = resp.data[5:]
            for i in range(0, len(body) - 4, 5):
                ts, ev = struct.unpack('!IB', body[i:i + 5])
                events.append((ts, ev & 0x7F, ev >> 7))
            resp.parsed = (bool(running), bool(overflow), init, total, events)
        return resp

    @expect_response(Status.SUCCESS)
    def logic_spi_read(self, offset: int, count: int):
        """parsed = (overflow, dropped, total_bytes, data) of the packed RC522 SPI log"""
        resp = self.device.send_cmd_sync(Command.LOGIC_SPI_READ, struct.pack('!HH', offset, count))
        if resp.status == Status.SUCCESS:
            over, drops, total = struct.unpack('!BHH', resp.data[:5])
            resp.parsed = (bool(over), drops, total, bytes(resp.data[5:]))
        return resp

    @expect_response(Status.SUCCESS)
    def logic_stop(self):
        """parsed = (overflow, total, handler_calls, [capture per channel])"""
        resp = self.device.send_cmd_sync(Command.LOGIC_STOP)
        if resp.status == Status.SUCCESS:
            overflow, total, calls, *cc = struct.unpack('!BHH4I', resp.data[:21])
            resp.parsed = (bool(overflow), total, calls, cc)
        return resp

    @expect_response([Status.SUCCESS, Status.DEVICE_MODE_ERROR])
    def lf_xtal_start(self):
        """
        Hold HFXO on and start a free-running 16 MHz tick count on TIMER1,
        for measuring this device's own crystal ppm offset against an
        external time reference. parsed = busy (True if TIMER1 is on loan
        to something else, e.g. an in-progress `hf 14a sniff --tap`).
        """
        resp = self.device.send_cmd_sync(Command.LF_XTAL_START)
        resp.parsed = (resp.status == Status.DEVICE_MODE_ERROR)
        return resp

    @expect_response([Status.SUCCESS, Status.PAR_ERR])
    def lf_xtal_read(self):
        """
        Sample the running tick counter. parsed = (not_running, raw_ticks,
        hfclk_lapsed, running). raw_ticks is a raw 32-bit register that
        wraps roughly every 268 s -- the caller is responsible for polling
        more often than that and accumulating across wraps.
        """
        resp = self.device.send_cmd_sync(Command.LF_XTAL_READ)
        if resp.status == Status.PAR_ERR:
            resp.parsed = (True, 0, False, False)
        else:
            raw_ticks, hfclk_lapsed, running = struct.unpack('!IBB', resp.data[:6])
            resp.parsed = (False, raw_ticks, bool(hfclk_lapsed), bool(running))
        return resp

    @expect_response([Status.SUCCESS, Status.PAR_ERR])
    def lf_xtal_stop(self):
        """
        Final sample (taken before teardown), then release HFXO and TIMER1.
        parsed = (not_running, raw_ticks, hfclk_lapsed).
        """
        resp = self.device.send_cmd_sync(Command.LF_XTAL_STOP)
        if resp.status == Status.PAR_ERR:
            resp.parsed = (True, 0, False)
        else:
            raw_ticks, hfclk_lapsed, _running = struct.unpack('!IBB', resp.data[:6])
            resp.parsed = (False, raw_ticks, bool(hfclk_lapsed))
        return resp

    @expect_response(Status.SUCCESS)
    def get_lf_xtal_trim(self):
        """parsed = signed trim value in tenths of a ppm (0 = no correction)"""
        resp = self.device.send_cmd_sync(Command.GET_LF_XTAL_TRIM)
        resp.parsed = struct.unpack('!h', resp.data[:2])[0]
        return resp

    @expect_response(Status.SUCCESS)
    def set_lf_xtal_trim(self, trim_ppm_x10: int):
        """
        :param trim_ppm_x10: signed tenths-of-a-ppm correction applied to
            every LF tag-emulation PWM step's duration. Positive lengthens
            (slows) the emulated bit timing, negative shortens (speeds) it.
        """
        trim_ppm_x10 = max(-32768, min(32767, int(trim_ppm_x10)))
        payload = struct.pack('!h', trim_ppm_x10)
        return self.device.send_cmd_sync(Command.SET_LF_XTAL_TRIM, payload)

    @expect_response(Status.LF_TAG_OK)
    def em4x05_scan(self, pwd: int = 0):
        """
        Read an EM4x05 or EM4x69 tag (reader-talk-first).

        Response payload (14 bytes, big-endian):
          config    4 bytes  — block 0 configuration word
          uid       4 bytes  — EM4x05 UID
          uid_hi    4 bytes  — EM4x69 uid_hi (zero for plain EM4x05)
          is_em4x69 1 byte   — 1 if a 64-bit EM4x69 UID was read
          uid_block 1 byte   — block number UID was read from

        :param pwd: 32-bit password for LOGIN (default 0x00000000)
        :return: parsed tuple (config, uid, uid_hi, is_em4x69, uid_block)
        """
        pwd_bytes = struct.pack('!I', pwd & 0xFFFFFFFF)
        resp = self.device.send_cmd_sync(Command.EM4X05_SCAN, pwd_bytes)
        if resp.status == Status.LF_TAG_OK:
            resp.parsed = struct.unpack('!IIIBB', resp.data[:14])
        return resp

    @expect_response([Status.LF_TAG_OK, Status.LF_TAG_NO_FOUND])
    def hitag2_read(self, password: bytes):
        """
        Password-mode Hitag2 session: START_AUTH, read UID, send `password`,
        and if the tag accepts it, read every other page. For a crypto-mode
        tag with a known key, use hitag2_crypto_read instead.

        :param password: 4-byte reader password (this device's own page-1
            value, i.e. what a real reader would be configured with)
        :return: parsed tuple (status, pages, fail) where pages is a list
            of 8 bytes objects (4 bytes each), or None on failure; fail is
            then (stage, attempts, uid): stage 1 = no answer to START_AUTH,
            2 = no answer to the password, 3 = a page read failed
        """
        resp = self.device.send_cmd_sync(Command.LF_HITAG2_READ, bytes(password), timeout=12)
        if resp.status == Status.LF_TAG_OK:
            pages = [resp.data[i * 4:(i + 1) * 4] for i in range(8)]
            resp.parsed = (resp.status, pages, None)
        else:
            # fail_stage(1) attempts(1) uid(4): how far the device got.
            # Older firmware sends nothing.
            fail = None
            if len(resp.data) >= 6:
                fail = (resp.data[0], resp.data[1], bytes(resp.data[2:6]))
            resp.parsed = (resp.status, None, fail)
        return resp

    @expect_response([Status.LF_TAG_OK, Status.LF_TAG_NO_FOUND])
    def hitag2_crypto_read(self, key: bytes):
        """
        Crypto-mode Hitag2 session with a known key: START_AUTH, read UID,
        send a Nr/Ar challenge built from `key` (no key recovery -- the key
        must already be known), and if accepted, read every other page
        under the resulting keystream.

        :param key: 6-byte crypto-mode key, same byte order as this
            device's own page 1/2 key storage (see `lf hitag2 econfig`)
        :return: parsed tuple (status, pages, fail), as hitag2_read (stage
            2 = no answer to the challenge)
        """
        resp = self.device.send_cmd_sync(Command.LF_HITAG2_CRYPTO_READ, bytes(key), timeout=12)
        if resp.status == Status.LF_TAG_OK:
            pages = [resp.data[i * 4:(i + 1) * 4] for i in range(8)]
            resp.parsed = (resp.status, pages, None)
        else:
            # fail_stage(1) attempts(1) uid(4): how far the device got.
            # Older firmware sends nothing.
            fail = None
            if len(resp.data) >= 6:
                fail = (resp.data[0], resp.data[1], bytes(resp.data[2:6]))
            resp.parsed = (resp.status, None, fail)
        return resp

    @expect_response([Status.LF_TAG_OK, Status.LF_TAG_NO_FOUND])
    def hitag2_crack(self, nrar: bytes):
        """
        Key-agnostic malleability crack ("Gone in 360 Seconds" sect. 5.1):
        replay a captured 8-byte {nR}{aR}, brute-force the encrypted read
        command, recover keystream from the known id, and dump all 8 pages.
        Reads a crypto-mode tag whose key is unknown.

        :param nrar: 8-byte {nR}{aR} pair eavesdropped from a genuine
            reader/tag crypto-mode authentication
        :return: parsed tuple (status, pages, fail); on failure fail is
            (crack_status, uid) with crack_status 1=no UID, 2=no e-cmd
            answered (not crypto mode or bad {nR}{aR}), 3=no read-page-0 cmd
        """
        resp = self.device.send_cmd_sync(Command.LF_HITAG2_CRACK, bytes(nrar), timeout=30)
        if resp.status == Status.LF_TAG_OK:
            pages = [resp.data[i * 4:(i + 1) * 4] for i in range(8)]
            resp.parsed = (resp.status, pages, None)
        else:
            # crack_status(1) uid(4). Older firmware sends nothing.
            fail = None
            if len(resp.data) >= 5:
                fail = (resp.data[0], bytes(resp.data[1:5]))
            resp.parsed = (resp.status, None, fail)
        return resp

    @expect_response([Status.LF_TAG_OK])
    def hitag2_gen_nonces(self, key: bytes, count: int):
        """
        Bench car stand-in (sect 5.3): run `count` crypto auths with a distinct
        reader nonce each, so a tag being emulated captures distinct {nR}{aR}.
        Needs the key. Returns the number of auths the tag answered.

        :param key: 6-byte crypto-mode key
        :param count: how many auths to send (1-32)
        """
        resp = self.device.send_cmd_sync(Command.LF_HITAG2_GEN_NONCES,
                                         bytes(key) + bytes([count]), timeout=30)
        resp.parsed = resp.data[0] if len(resp.data) else 0
        return resp

    @expect_response([Status.LF_TAG_OK])
    def hitag2_raw_capture(self, both_edges: bool = False):
        """
        Debug: send START_AUTH and return the raw GPIOTE edge intervals the
        device captured, instead of decoding them.

        both_edges=False (default): rising-to-rising intervals (Tc units,
        truncated mod 256) -- the original dump.
        both_edges=True: the same both-edge, leveled runs the reader's own
        decode (lf_ia_decode_runs(), Manchester) consumes -- each byte packs
        the run's load level in bit 7 and its length (Tc units, clamped to
        0x7F) in bits 6..0. Use this one to see the actual decode input when
        `read`/`cread` fail, not a rising-only proxy for it.

        Also returns the RTC1 app_timer tick gap (~61us/tick) between the
        last TX edge and RX actually arming, since on this device's
        architecture (TX via a radio timeslot, RX armed only after that
        timeslot's SD radio session fully closes) that gap competes
        directly with Hitag2's own ~1.6-1.65ms reply window.

        Also returns hfclk_running: whether the crystal, not the RC
        oscillator, was the HFCLK source while the TX burst ran. The radio
        timeslot this TX uses only asks for NRF_RADIO_HFCLK_CFG_NO_GUARANTEE,
        so the SoftDevice is allowed to leave HFCLK on the RC oscillator
        for it; False here means the bit timing just sent ran at whatever
        the RC oscillator's tolerance is, not nominal 16 MHz.

        :return: parsed tuple (rx_arm_gap_us, hfclk_running, intervals)
            where intervals is a list of ints (possibly empty, if no edges
            at all were seen -- that is itself informative)
        """
        resp = self.device.send_cmd_sync(Command.LF_HITAG2_RAW_CAPTURE, bytes([1 if both_edges else 0]))
        gap_ticks = int.from_bytes(resp.data[0:4], "little") if len(resp.data) >= 4 else 0
        hfclk_running = bool(resp.data[4]) if len(resp.data) > 4 else False
        n = resp.data[5] if len(resp.data) > 5 else 0
        intervals = list(resp.data[6:6 + n])
        rx_arm_gap_us = round(gap_ticks * 1000000 / 16384)
        resp.parsed = (rx_arm_gap_us, hfclk_running, intervals)
        return resp

    @expect_response(Status.SUCCESS)
    def lf_ia_trace_read(self, first: int = 0):
        """
        Read records of the interactive LF exchange trace, from index first (oldest kept is 0).

        :return: (records written since the clear, record size, list of raw records, first records kept, current boot)
        """
        resp = self.device.send_cmd_sync(
            Command.LF_IA_TRACE_READ, struct.pack(">H", first)
        )
        if resp.status == Status.SUCCESS:
            total, size, n, keep, boot = struct.unpack_from("<IHBBH", resp.data)
            resp.parsed = (
                total,
                size,
                [resp.data[10 + i * size: 10 + (i + 1) * size] for i in range(n)],
                keep,
                boot,
            )
        return resp

    @expect_response(Status.SUCCESS)
    def lf_ia_counters(self):
        """
        Read the interactive LF engine's counters, which survive sleep until the trace is cleared.

        :return: dict of sessions, commands, responses, late, buffers, buffer_slips, max_handler_us
        """
        resp = self.device.send_cmd_sync(Command.LF_IA_TUNING)
        if resp.status == Status.SUCCESS:
            names = (
                "sessions",
                "commands",
                "responses",
                "late",
                "buffers",
                "buffer_slips",
                "max_handler_us",
            )
            # The reply is the engine's 14-byte tuning, then the counters.
            resp.parsed = dict(zip(names, struct.unpack_from("<7I", resp.data, 14)))
        return resp

    LF_IA_TUNING_FIELDS = (
        "settle_us", "lost_us", "min_gap_us", "thr_pct", "quiet_after_cmd", "tx_lead_us", "eof_us", "rsp_delay_us",
    )
    LF_IA_TUNING_FMT = struct.Struct("<HHHBBhHH")

    @expect_response(Status.SUCCESS)
    def lf_ia_tuning_get(self):
        """
        Read the interactive LF engine's live tuning (settle_us, lost_us, min_gap_us, thr_pct, quiet_after_cmd,
        tx_lead_us, eof_us, rsp_delay_us). 0 for eof_us/rsp_delay_us means the module's own default applies.

        :return: dict of the tuning fields
        """
        resp = self.device.send_cmd_sync(Command.LF_IA_TUNING)
        if resp.status == Status.SUCCESS:
            resp.parsed = dict(zip(self.LF_IA_TUNING_FIELDS, self.LF_IA_TUNING_FMT.unpack_from(resp.data)))
        return resp

    @expect_response(Status.SUCCESS)
    def lf_ia_tuning_set(self, tuning: dict):
        """
        Set the interactive LF engine's live tuning. Takes effect immediately, lost on reset -- re-apply after
        every power cycle if it isn't just a one-off test.

        :param tuning: dict with all of LF_IA_TUNING_FIELDS
        :return: dict of the tuning fields as the device now has them
        """
        packed = self.LF_IA_TUNING_FMT.pack(*(tuning[f] for f in self.LF_IA_TUNING_FIELDS))
        resp = self.device.send_cmd_sync(Command.LF_IA_TUNING, packed)
        if resp.status == Status.SUCCESS:
            resp.parsed = dict(zip(self.LF_IA_TUNING_FIELDS, self.LF_IA_TUNING_FMT.unpack_from(resp.data)))
        return resp

    @expect_response(Status.SUCCESS)
    def lf_ia_trace_clear(self):
        """
        Clear the interactive LF exchange trace and its counters.
        """
        return self.device.send_cmd_sync(Command.LF_IA_TRACE_CLEAR)

    @expect_response(Status.SUCCESS)
    def lf_ia_env_arm(self):
        """
        Arm the interactive LF engine's raw envelope ring. It keeps recording until a command ends the listening
        session, or is overwritten by newer samples -- read it promptly.
        """
        return self.device.send_cmd_sync(Command.LF_IA_ENV_ARM)

    @expect_response(Status.SUCCESS)
    def lf_ia_env_read(self, offset: int = 0):
        """
        Read samples from the envelope ring, from index offset (oldest kept is 0).

        :return: (frozen, newest sample's time in us, list of raw i16 samples)
        """
        resp = self.device.send_cmd_sync(
            Command.LF_IA_ENV_READ, struct.pack(">H", offset)
        )
        if resp.status == Status.SUCCESS:
            frozen = resp.data[0]
            last_us = struct.unpack_from("<I", resp.data, 1)[0]
            n = struct.unpack_from("<H", resp.data, 5)[0]
            samples = list(struct.unpack_from(f"<{n}h", resp.data, 7))
            resp.parsed = (frozen, last_us, samples)
        return resp

    @expect_response(Status.LF_TAG_OK)
    def viking_scan(self):
        """
        Read the card number of Viking.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.VIKING_SCAN)
        if resp.status == Status.LF_TAG_OK:
            resp.parsed = resp.data  # uid
        return resp

    @expect_response(Status.LF_TAG_OK)
    def viking_write_to_t55xx(self, id_bytes: bytes):
        """
        Write Viking card number into T55XX.

        :param id_bytes: ID card number
        :return:
        """
        if len(id_bytes) != 4:
            raise ValueError("The id bytes length must equal 4")
        data = struct.pack(f'!4s4s{4*len(old_keys)}s', id_bytes, new_key, b''.join(old_keys))
        return self.device.send_cmd_sync(Command.VIKING_WRITE_TO_T55XX, data)

    def paradox_scan_response(self):
        """Read Paradox; returns the raw response so callers can check the status."""
        resp = self.device.send_cmd_sync(Command.PARADOX_SCAN)
        if resp.status == Status.LF_TAG_OK:
            resp.parsed = resp.data[:6]
        return resp

    @expect_response(Status.LF_TAG_OK)
    def paradox_scan(self):
        """Read the six-byte Paradox card payload."""
        return self.paradox_scan_response()

    @expect_response(Status.LF_TAG_OK)
    def paradox_write_to_t55xx(self, id_bytes: bytes):
        """Write six-byte Paradox data into T55XX."""
        if len(id_bytes) != 6:
            raise ValueError("The Paradox id bytes length must equal 6")
        data = struct.pack(f'!6s4s{4*len(old_keys)}s', id_bytes, new_key, b''.join(old_keys))
        return self.device.send_cmd_sync(Command.PARADOX_WRITE_TO_T55XX, data)

    @expect_response(Status.LF_TAG_OK)
    def pac_scan(self):
        """
        Read the card ID of PAC/Stanley.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.PAC_SCAN)
        if resp.status == Status.LF_TAG_OK:
            resp.parsed = resp.data[:8]
        return resp

    @expect_response(Status.LF_TAG_OK)
    def pac_write_to_t55xx(self, id_bytes: bytes):
        """
        Write PAC/Stanley card data to a T55XX tag.

        :param id_bytes: 8-byte ASCII card ID
        :return:
        """
        if len(id_bytes) != 8:
            raise ValueError("The id bytes length must equal 8")
        data = struct.pack(f'!8s4s{4*len(old_keys)}s', id_bytes, new_key, b''.join(old_keys))
        return self.device.send_cmd_sync(Command.PAC_WRITE_TO_T55XX, data)

    @expect_response(Status.LF_TAG_OK)
    def jablotron_scan(self):
        """
        Read the card number of Jablotron.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.JABLOTRON_SCAN)
        if resp.status == Status.LF_TAG_OK:
            resp.parsed = resp.data[:5]
        return resp

    def fdxb_scan(self):
        """
        Read an FDX-B animal tag (134.2 kHz).

        :return: response with parsed = (tag_type_int, 13-byte destuffed frame)
        """
        resp = self.device.send_cmd_sync(Command.FDXB_SCAN)
        if resp.status == Status.LF_TAG_OK:
            tag_type = struct.unpack('!H', resp.data[:2])[0]
            frame = resp.data[2:15]
            resp.parsed = (tag_type, frame)
        return resp

    @expect_response(Status.LF_TAG_OK)
    def fdxb_write_to_t55xx(self, fdxb_data: bytes):
        """
        Write FDX-B tag data to T55XX.

        :param fdxb_data: 13-byte FDX-B frame (national_id[5] + country[2] + crc[2] + reserved[4])
        :return:
        """
        if len(fdxb_data) != 13:
            raise ValueError("FDX-B data must be exactly 13 bytes")
        data = struct.pack(f'!13s4s{4*len(old_keys)}s', fdxb_data, new_key, b''.join(old_keys))
        return self.device.send_cmd_sync(Command.FDXB_WRITE_TO_T55XX, data)

    @expect_response(Status.LF_TAG_OK)
    def pyramid_scan(self):
        """
        Read a Farpointe/Pyramid tag. Returns the raw 16-byte (128-bit) frame;
        the card number and format length are decoded host-side by the CLI.
        """
        resp = self.device.send_cmd_sync(Command.PYRAMID_SCAN)
        if resp.status == Status.LF_TAG_OK:
            resp.parsed = resp.data[:16]
        return resp

    @expect_response(Status.LF_TAG_OK)
    def jablotron_write_to_t55xx(self, id_bytes: bytes):
        """
        Write Jablotron card number into T55XX.

        :param id_bytes: 5-byte Jablotron card ID
        :return:
        """
        if len(id_bytes) != 5:
            raise ValueError("The id bytes length must equal 5")
        data = struct.pack(f'!5s4s{4*len(old_keys)}s', id_bytes, new_key, b''.join(old_keys))
        return self.device.send_cmd_sync(Command.JABLOTRON_WRITE_TO_T55XX, data)

    @expect_response(Status.LF_TAG_OK)
    def idteck_write_to_t55xx(self, id_bytes: bytes):
        """
        Write an IDTECK 64-bit PSK1 frame onto a T55xx tag.

        :param id_bytes: 8 bytes = full 64-bit frame (preamble 4 bytes + data 4 bytes)
        :return:
        """
        if len(id_bytes) != 8:
            raise ValueError("The id bytes length must equal 8")
        data = struct.pack(f'!8s4s{4*len(old_keys)}s', id_bytes, new_key, b''.join(old_keys))
        return self.device.send_cmd_sync(Command.IDTECK_WRITE_TO_T55XX, data)

    def indala_scan(self):
        """
        Read the card number of Indala.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.INDALA_SCAN)
        if resp.status == Status.LF_TAG_OK:
            resp.parsed = resp.data
        return resp

    @expect_response(Status.LF_TAG_OK)
    def indala_write_to_t55xx(self, id_bytes: bytes):
        """
        Write Indala card number into T55XX.

        :param id_bytes: 8-byte raw Indala frame
        :return:
        """
        if len(id_bytes) != 8:
            raise ValueError("The id bytes length must equal 8")
        data = struct.pack(f'!8s4s{4*len(old_keys)}s', id_bytes, new_key, b''.join(old_keys))
        return self.device.send_cmd_sync(Command.INDALA_WRITE_TO_T55XX, data)

    @expect_response(Status.LF_TAG_OK)
    def adc_generic_read(self):
        """
        Read the ADC when the field is on.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.ADC_GENERIC_READ, None)
        if resp.status == Status.LF_TAG_OK:
            resp.parsed = resp.data
        return resp

    @expect_response(Status.SUCCESS)
    def get_slot_info(self):
        """
        Get slots info.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.GET_SLOT_INFO)
        if resp.status == Status.SUCCESS:
            resp.parsed = [{'hf': hf, 'lf': lf}
                           for hf, lf in struct.iter_unpack('!HH', resp.data)]
        return resp

    @expect_response(Status.SUCCESS)
    def get_active_slot(self):
        """
        Get selected slot.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.GET_ACTIVE_SLOT)
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data[0]
        return resp

    @expect_response(Status.SUCCESS)
    def set_active_slot(self, slot_index: SlotNumber):
        """
        Set the card slot currently active for use.

        :param slot_index: Card slot index
        :return:
        """
        # SlotNumber() will raise error for us if slot_index not in slot range
        data = struct.pack('!B', SlotNumber.to_fw(slot_index))
        return self.device.send_cmd_sync(Command.SET_ACTIVE_SLOT, data)

    @expect_response(Status.SUCCESS)
    def set_slot_tag_type(self, slot_index: SlotNumber, tag_type: TagSpecificType):
        """
        Set the label type of the emulated card of the current card slot
        Note: This operation will not change the data in the flash,
        and the change of the data in the flash will only be updated at the next save.

        :param slot_index:  Card slot number
        :param tag_type:  label type
        :return:
        """
        # SlotNumber() will raise error for us if slot_index not in slot range
        data = struct.pack('!BH', SlotNumber.to_fw(slot_index), tag_type)
        return self.device.send_cmd_sync(Command.SET_SLOT_TAG_TYPE, data)

    @expect_response(Status.SUCCESS)
    def delete_slot_sense_type(self, slot_index: SlotNumber, sense_type: TagSenseType):
        """
        Delete a sense type for a specific slot.

        :param slot_index: Slot index
        :param sense_type: Sense type to disable
        :return:
        """
        data = struct.pack('!BB', SlotNumber.to_fw(slot_index), sense_type)
        return self.device.send_cmd_sync(Command.DELETE_SLOT_SENSE_TYPE, data)

    @expect_response(Status.SUCCESS)
    def set_slot_data_default(self, slot_index: SlotNumber, tag_type: TagSpecificType):
        """
        Set the data of the emulated card in the specified card slot as the default data
        Note: This API will set the data in the flash together.

        :param slot_index: Card slot number
        :param tag_type:  The default label type to set
        :return:
        """
        # SlotNumber() will raise error for us if slot_index not in slot range
        data = struct.pack('!BH', SlotNumber.to_fw(slot_index), tag_type)
        return self.device.send_cmd_sync(Command.SET_SLOT_DATA_DEFAULT, data)

    @expect_response(Status.SUCCESS)
    def set_slot_enable(self, slot_index: SlotNumber, sense_type: TagSenseType, enabled: bool):
        """
        Set whether the specified card slot is enabled.

        :param slot_index: Card slot number
        :param enable: Whether to enable
        :return:
        """
        # SlotNumber() will raise error for us if slot_index not in slot range
        data = struct.pack('!BBB', SlotNumber.to_fw(slot_index), sense_type, enabled)
        return self.device.send_cmd_sync(Command.SET_SLOT_ENABLE, data)

    def _get_active_lf_tag_type(self) -> TagSpecificType:
        slotinfo = self.get_slot_info()
        active_slot = SlotNumber.from_fw(self.get_active_slot())
        lf_tag_value = slotinfo[active_slot - 1]['lf']
        return TagSpecificType(lf_tag_value)

    @expect_response(Status.SUCCESS)
    def em410x_set_emu_id(self, id: bytes):
        """
        Set the card number emulated by EM410x.

        :param id_bytes: byte of the card number
        :return:
        """
        lf_tag_type = self._get_active_lf_tag_type()
        if lf_tag_type == TagSpecificType.EM410X_ELECTRA:
            expected_len = 13
        elif lf_tag_type == TagSpecificType.EM410X:
            expected_len = 5
        else:
            raise ValueError(f"Active LF slot type {lf_tag_type} is not EM410X")

        if len(id) != expected_len:
            raise ValueError(f"The id bytes length must equal {expected_len}")

        data = struct.pack(f'!{expected_len}s', id)
        return self.device.send_cmd_sync(Command.EM410X_SET_EMU_ID, data)

    @expect_response(Status.SUCCESS)
    def em410x_get_emu_id(self):
        """
        Get the emulated EM410x card id
        """
        resp = self.device.send_cmd_sync(Command.EM410X_GET_EMU_ID)
        if resp.status == Status.SUCCESS:
            data = resp.data
            id_bytes = data
            tag_type = None

            if len(data) >= 2:
                try:
                    candidate = TagSpecificType(int.from_bytes(data[:2], byteorder='big'))
                except ValueError:
                    candidate = None

                if candidate in (TagSpecificType.EM410X, TagSpecificType.EM410X_ELECTRA):
                    expected_len = 13 if candidate == TagSpecificType.EM410X_ELECTRA else 5
                    if len(data) == expected_len + 2:
                        tag_type = candidate
                        id_bytes = data[2:2 + expected_len]

            if tag_type is None:
                lf_tag_type = self._get_active_lf_tag_type()
                if lf_tag_type == TagSpecificType.EM410X_ELECTRA:
                    expected_len = 13
                elif lf_tag_type == TagSpecificType.EM410X:
                    expected_len = 5
                else:
                    expected_len = len(data)
                id_bytes = data[:expected_len]

            resp.parsed = id_bytes
        return resp

    @expect_response(Status.SUCCESS)
    def hidprox_set_emu_id(self, id: bytes):
        """
        Set the card number emulated by HID Prox.

        :param id_bytes: byte of the card number
        :return:
        """
        if len(id) != 13:
            raise ValueError("The id bytes length must equal 13")
        return self.device.send_cmd_sync(Command.HIDPROX_SET_EMU_ID, id)

    @expect_response(Status.SUCCESS)
    def hidprox_get_emu_id(self):
        """
        Get the emulated HID Prox card id
        """
        resp = self.device.send_cmd_sync(Command.HIDPROX_GET_EMU_ID)
        if resp.status == Status.SUCCESS:
            resp.parsed = struct.unpack('>BIBIBH', resp.data[:13])
        return resp

    @expect_response(Status.SUCCESS)
    def ioprox_set_emu_id(self, id: bytes):
        """
        Set the card number emulated by ioProx.

        :param id_bytes: byte of the card number
        :return:
        """
        if len(id) != 16:
            raise ValueError("The id bytes length must equal 16")
        return self.device.send_cmd_sync(Command.IOPROX_SET_EMU_ID, id)

    @expect_response(Status.SUCCESS)
    def ioprox_get_emu_id(self):
        """
        Get the emulated ioProx card id
        """
        resp = self.device.send_cmd_sync(Command.IOPROX_GET_EMU_ID)
        if resp.status == Status.SUCCESS:
            resp.parsed = struct.unpack(">BBH8sBBBB", resp.data[:16])
        return resp

    @expect_response(Status.SUCCESS)
    def idteck_set_emu_id(self, id: bytes):
        """
        Set the 64-bit IDTECK frame emulated on the active slot.

        :param id: 8 bytes (preamble + card data, big-endian)
        """
        if len(id) != 8:
            raise ValueError("The id bytes length must equal 8")
        return self.device.send_cmd_sync(Command.IDTECK_SET_EMU_ID, id)

    @expect_response(Status.SUCCESS)
    def idteck_get_emu_id(self):
        """
        Get the emulated IDTECK 64-bit frame.
        """
        resp = self.device.send_cmd_sync(Command.IDTECK_GET_EMU_ID)
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data[:8]
        return resp

    @expect_response(Status.SUCCESS)
    def indala_set_emu_id(self, id: bytes):
        """
        Set the 64-bit Indala frame emulated on the active slot.

        :param id: 8 bytes, same raw layout as 'lf indala write'/scan
        """
        if len(id) != 8:
            raise ValueError("The id bytes length must equal 8")
        return self.device.send_cmd_sync(Command.INDALA_SET_EMU_ID, id)

    @expect_response(Status.SUCCESS)
    def indala_get_emu_id(self):
        """
        Get the emulated Indala 64-bit frame.
        """
        resp = self.device.send_cmd_sync(Command.INDALA_GET_EMU_ID)
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data[:8]
        return resp

    @expect_response(Status.SUCCESS)
    def viking_set_emu_id(self, id: bytes):
        """
        Set the card number emulated by Viking.

        :param id_bytes: byte of the card number
        :return:
        """
        if len(id) != 4:
            raise ValueError("The id bytes length must equal 4")
        data = struct.pack('4s', id)
        return self.device.send_cmd_sync(Command.VIKING_SET_EMU_ID, data)

    @expect_response(Status.SUCCESS)
    def viking_get_emu_id(self):
        """
        Get the emulated Viking card id
        """
        resp = self.device.send_cmd_sync(Command.VIKING_GET_EMU_ID)
        resp.parsed = resp.data
        return resp

    @expect_response(Status.SUCCESS)
    def paradox_set_emu_id(self, id: bytes):
        """Set six-byte Paradox data for the active LF slot."""
        if len(id) != 6:
            raise ValueError("The id bytes length must equal 6")
        return self.device.send_cmd_sync(Command.PARADOX_SET_EMU_ID, id)

    @expect_response(Status.SUCCESS)
    def paradox_get_emu_id(self):
        """Get six-byte Paradox data for the active LF slot."""
        resp = self.device.send_cmd_sync(Command.PARADOX_GET_EMU_ID)
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data[:6]
        return resp

    @expect_response(Status.SUCCESS)
    def pac_set_emu_id(self, id: bytes):
        """
        Set the card ID emulated by PAC/Stanley.

        :param id: 8-byte ASCII card ID
        :return:
        """
        if len(id) != 8:
            raise ValueError("The id bytes length must equal 8")
        data = struct.pack('8s', id)
        return self.device.send_cmd_sync(Command.PAC_SET_EMU_ID, data)

    @expect_response(Status.SUCCESS)
    def pac_get_emu_id(self):
        """
        Get the emulated PAC/Stanley card ID
        """
        resp = self.device.send_cmd_sync(Command.PAC_GET_EMU_ID)
        resp.parsed = resp.data[:8]
        return resp

    @expect_response(Status.SUCCESS)
    def fdxb_set_emu_id(self, frame: bytes):
        """
        Set the FDX-B frame emulated by the active slot.

        :param frame: 13-byte destuffed FDX-B frame (64-bit payload + CRC-16 + 24-bit trailer)
        :return:
        """
        if len(frame) != 13:
            raise ValueError("The frame bytes length must equal 13")
        data = struct.pack('13s', frame)
        return self.device.send_cmd_sync(Command.FDXB_SET_EMU_ID, data)

    @expect_response(Status.SUCCESS)
    def fdxb_get_emu_id(self):
        """
        Get the emulated FDX-B frame (13 bytes)
        """
        resp = self.device.send_cmd_sync(Command.FDXB_GET_EMU_ID)
        resp.parsed = resp.data[:13]
        return resp

    @expect_response(Status.SUCCESS)
    def hitag2_set_emu_id(self, pages: bytes):
        """
        Set the 8 Hitag2 pages (32 bytes) emulated by the active slot:
        page0 UID, page1 reader's password, page2 key-high (crypto mode
        only, unused here), page3 config+tag password, pages4-7 user data.

        :param pages: 32 bytes (8 pages * 4 bytes)
        """
        if len(pages) != 32:
            raise ValueError("The pages bytes length must equal 32")
        return self.device.send_cmd_sync(Command.HITAG2_SET_EMU_ID, pages)

    @expect_response(Status.SUCCESS)
    def hitag2_get_emu_id(self):
        """
        Get the emulated Hitag2 pages (32 bytes, 8 pages * 4 bytes).
        """
        resp = self.device.send_cmd_sync(Command.HITAG2_GET_EMU_ID)
        resp.parsed = [resp.data[i * 4:(i + 1) * 4] for i in range(8)]
        return resp

    @expect_response(Status.SUCCESS)
    def hitag2_get_nonces(self):
        """
        Get the {nR}{aR} reader auth attempts captured while emulating a
        Hitag2 tag (sect 5.3 key recovery). Returns a list of 8-byte pairs.
        """
        resp = self.device.send_cmd_sync(Command.HITAG2_GET_NONCES)
        n = resp.data[0] if len(resp.data) else 0
        resp.parsed = [bytes(resp.data[1 + i * 8:1 + i * 8 + 8]) for i in range(n)]
        return resp

    @expect_response(Status.SUCCESS)
    def hitag2_clear_nonces(self):
        """Clear the captured {nR}{aR} log."""
        return self.device.send_cmd_sync(Command.HITAG2_CLEAR_NONCES)

    @expect_response(Status.SUCCESS)
    def jablotron_set_emu_id(self, id: bytes):
        """
        Set the card number emulated by Jablotron.

        :param id: 5-byte Jablotron card ID
        :return:
        """
        if len(id) != 5:
            raise ValueError("The id bytes length must equal 5")
        data = struct.pack('5s', id)
        return self.device.send_cmd_sync(Command.JABLOTRON_SET_EMU_ID, data)

    @expect_response(Status.SUCCESS)
    def jablotron_get_emu_id(self):
        """
        Get the emulated Jablotron card id
        """
        resp = self.device.send_cmd_sync(Command.JABLOTRON_GET_EMU_ID)
        resp.parsed = resp.data[:5]
        return resp

    @expect_response(Status.SUCCESS)
    def mf1_set_detection_enable(self, enabled: bool):
        """
        Set whether to enable the detection of the current card slot.

        :param enable: Whether to enable
        :return:
        """
        data = struct.pack('!B', enabled)
        return self.device.send_cmd_sync(Command.MF1_SET_DETECTION_ENABLE, data)

    @expect_response(Status.SUCCESS)
    def mf1_get_detection_count(self):
        """
        Get the statistics of the current detection records.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.MF1_GET_DETECTION_COUNT)
        if resp.status == Status.SUCCESS:
            resp.parsed, = struct.unpack('!I', resp.data)
        return resp

    @expect_response(Status.SUCCESS)
    def mf1_get_detection_log(self, index: int):
        """
        Get detection logs from the specified index position.

        :param index: start index
        :return:
        """
        data = struct.pack('!I', index)
        resp = self.device.send_cmd_sync(Command.MF1_GET_DETECTION_LOG, data)
        if resp.status == Status.SUCCESS:
            # convert
            result_list = []
            pos = 0
            while pos < len(resp.data):
                block, bitfield, uid, nt, nr, ar = struct.unpack_from('!BB4s4s4s4s', resp.data, pos)
                result_list.append({
                    'block': block,
                    'type': ['A', 'B'][bitfield & 0x01],
                    'is_nested': bool(bitfield & 0x02),
                    'uid': uid.hex(),
                    'nt': nt.hex(),
                    'nr': nr.hex(),
                    'ar': ar.hex()
                })
                pos += struct.calcsize('!BB4s4s4s4s')
            resp.parsed = result_list
        return resp

    @expect_response(Status.SUCCESS)
    def mf0_ntag_get_detection_enable(self):
        """
        Get whether NTAG password detection is enabled.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.MF0_NTAG_GET_DETECTION_ENABLE)
        if resp.status == Status.SUCCESS:
            resp.parsed = struct.unpack('!B', resp.data)[0] == 1
        return resp

    @expect_response(Status.SUCCESS)
    def mf0_ntag_set_detection_enable(self, enabled: bool):
        """
        Set whether to enable NTAG password detection.

        :param enable: Whether to enable
        :return:
        """
        data = struct.pack('!B', enabled)
        return self.device.send_cmd_sync(Command.MF0_NTAG_SET_DETECTION_ENABLE, data)

    @expect_response(Status.SUCCESS)
    def mf0_ntag_get_detection_count(self):
        """
        Get the statistics of the current NTAG password detection records.

        :return:
        """
        resp = self.device.send_cmd_sync(Command.MF0_NTAG_GET_DETECTION_COUNT)
        if resp.status == Status.SUCCESS:
            resp.parsed = struct.unpack('!I', resp.data)[0]
        return resp

    @expect_response(Status.SUCCESS)
    def mf0_ntag_get_detection_log(self, index: int):
        """
        Get NTAG password detection logs from the specified index position.

        :param index: start index
        :return:
        """
        data = struct.pack('!I', index)
        resp = self.device.send_cmd_sync(Command.MF0_NTAG_GET_DETECTION_LOG, data)
        if resp.status == Status.SUCCESS:
            # convert - each log entry is just a 4-byte password
            result_list = []
            pos = 0
            while pos < len(resp.data):
                password = resp.data[pos:pos+4]
                result_list.append({
                    'password': password.hex()
                })
                pos += 4
            resp.parsed = result_list
        return resp

    @expect_response(Status.SUCCESS)
    def mf1_write_emu_block_data(self, block_start: int, block_data: bytes):
        """
        Set the block data of the analog card of MF1.

        :param block_start:  Start setting the location of block data, including this location
        :param block_data:  The byte buffer of the block data to be set can contain multiple block data,
                            automatically from block_start  increment
        :return:
        """
        data = struct.pack(f'!B{len(block_data)}s', block_start, block_data)
        return self.device.send_cmd_sync(Command.MF1_WRITE_EMU_BLOCK_DATA, data)

    # ---------------------------------------------------------- DESFire --

    DESFIRE_CHUNK = 1024

    def desfire_set_credential(self, blob: bytes, progress=None):
        """
        Load a DESFire credential (.dfcb octets) into the active slot.

        Chunked with the offset and total in every chunk, so a failed transfer
        is retried by simply starting again rather than needing a reset.

        :param blob: credential in the .dfcb encoding, see chameleon_dfc
        :param progress: optional callback(sent, total)
        """
        total = len(blob)
        if total == 0:
            raise ValueError("empty credential blob")
        if total > 0xFFFF:
            raise ValueError(f"credential blob too large for the protocol: {total}")
        # Every credential starts with the 0x60 identifier. Refusing here means a
        # wrong encoding never reaches the wire, and the device does the same
        # check on the first chunk.
        if blob[0] != 0x60:
            raise ValueError(
                f"not a .dfcb credential: first octet is 0x{blob[0]:02X}, not 0x60")
        sent = 0
        while sent < total:
            chunk = blob[sent:sent + self.DESFIRE_CHUNK]
            data = struct.pack(f'!HHH{len(chunk)}s', total, sent, len(chunk), chunk)
            resp = self.device.send_cmd_sync(Command.DESFIRE_SET_CREDENTIAL, data)
            if resp.status != Status.SUCCESS:
                # The device may append a 1-byte DfcDerStatus code:
                # 1 = malformed (bad DER/order/semantic), 2 = unsupported
                # (well-formed but this build lacks it), 3 = capacity.
                der = {1: "malformed", 2: "unsupported (build lacks this feature)",
                       3: "too large for device"}
                stages = {1: "decode", 2: "ATS-consistency", 3: "materialize/capacity",
                          4: "reload/bind_session"}
                detail = ""
                if resp.data and len(resp.data) >= 1:
                    detail = f" — DfcDer: {der.get(resp.data[0], resp.data[0])}"
                    if len(resp.data) >= 2:
                        detail += f", stage: {stages.get(resp.data[1], resp.data[1])}"
                # Surface a device-side rejection instead of pretending the load
                # succeeded. STATUS_DEVICE_MODE_ERROR (0x69) means the tag is
                # emulating (RF field present) — the engine holds pointers into
                # the credential from the NFC ISR and will not accept a load then.
                raise UnexpectedResponseError(
                    f"device rejected credential load (status 0x{resp.status:02X}"
                    + (" — tag is emulating; remove it from any reader field and retry"
                       if resp.status == 0x69 else "") + ")" + detail)
            sent += len(chunk)
            if progress:
                progress(sent, total)

    def desfire_get_credential(self, progress=None) -> bytes:
        """
        Read the active slot's credential back as .dfcb octets.
        """
        out = bytearray()
        total = None
        offset = 0
        while total is None or offset < total:
            resp = self.device.send_cmd_sync(
                Command.DESFIRE_GET_CREDENTIAL, struct.pack('!H', offset))
            if resp.status != Status.SUCCESS:
                raise Exception(f"device refused credential read: {resp.status}")
            got_total, got_offset, chunk_len = struct.unpack('!HHH', resp.data[:6])
            if got_offset != offset:
                raise Exception(
                    f"device returned offset {got_offset}, expected {offset}")
            if total is None:
                total = got_total
            out += resp.data[6:6 + chunk_len]
            offset += chunk_len
            if progress:
                progress(offset, total)
            if chunk_len == 0:
                break
        return bytes(out)

    @expect_response(Status.SUCCESS)
    def desfire_get_info(self):
        """
        Summary of the active DESFire slot: UID, counts, pool usage and the
        capacity limits the firmware was built with.
        """
        resp = self.device.send_cmd_sync(Command.DESFIRE_GET_INFO)
        if resp.status == Status.SUCCESS and len(resp.data) >= 20:
            d = resp.data
            resp.parsed = {
                'uid': d[1:1 + d[0]],
                'num_apps': d[8],
                'num_files': d[9],
                'pool_used': int.from_bytes(d[10:12], 'big'),
                'pool_size': int.from_bytes(d[12:14], 'big'),
                'cred_size': int.from_bytes(d[14:16], 'big'),
                'max_apps': d[16],
                'max_keys': d[17],
                'max_files': d[18],
                'picc_auth_command': d[19],
            }
        return resp

    @expect_response(Status.SUCCESS)
    def desfire_factory_blank(self, uid: bytes = b''):
        """
        Reset the active slot to a blank, emulatable card. With no uid a random
        one is generated by the device.
        """
        data = struct.pack(f'!B{len(uid)}s', len(uid), uid) if uid else b''
        resp = self.device.send_cmd_sync(Command.DESFIRE_FACTORY_BLANK, data)
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data
        return resp

    @expect_response(Status.SUCCESS)
    def desfire_get_stats(self):
        """
        RF frame counters, engine rejections, worst observed handler duration in
        microseconds, and entropy-reserve starvations.
        """
        resp = self.device.send_cmd_sync(Command.DESFIRE_GET_STATS)
        if resp.status == Status.SUCCESS and len(resp.data) >= 10:
            rx, tx, errs, us, starv = struct.unpack('!HHHHH', resp.data[:10])
            resp.parsed = {
                'frames_rx': rx, 'frames_tx': tx, 'engine_errors': errs,
                'max_handler_us': us, 'entropy_starvations': starv,
            }
            if len(resp.data) >= 18:
                activations, atqa, timeouts, reset_us = struct.unpack('!HHHH', resp.data[10:18])
                resp.parsed.update({
                    'activation_requests': activations,
                    'atqa_tx': atqa,
                    'fdt_timeouts': timeouts,
                    'max_reset_us': reset_us,
                })
        return resp

    # Cipher name -> (algorithm byte, key length, challenge length), matching
    # dfc_reader_authenticate_iso7816_begin()'s validation in dfc_reader.c
    # exactly: 2tdea (legacy DES / 2-key 3DES) takes a 16-byte key and an
    # 8-byte challenge; 3tdea (3-key 3DES) a 24-byte key and 16-byte
    # challenge; aes a 16-byte key and 16-byte challenge.
    _DESFIRE_ISO7816_AUTH_ALGORITHMS = {
        '2tdea': (0x02, 16),
        '3tdea': (0x04, 24),
        'aes':   (0x09, 16),
    }

    def desfire_reader_auth_iso7816(self, key_no: int, algorithm: str, key: bytes, aid: bytes = None):
        """
        Reader mode: ISO 7816 mutual authentication against a physical DESFire
        card, in one firmware call. The firmware cycles the field, does
        select+RATS, optionally ISO-selects `aid`, then runs the
        GET CHALLENGE / EXTERNAL AUTHENTICATE / INTERNAL AUTHENTICATE exchange
        without ever returning to the host in between -- avoiding the T=CL
        session drop that a separate select-then-auth pair of USB calls would
        cause.

        :param key_no: key number, 0-31. Authenticates the PICC master key
                        when aid is None, or a key inside the selected
                        application when aid is given.
        :param algorithm: '2tdea' (legacy DES / 2-key 3DES), '3tdea'
                        (3-key 3DES), or 'aes'.
        :param key: raw key bytes; length must match algorithm
                        (16 for 2tdea/aes, 24 for 3tdea).
        :param aid: optional 3-byte AID to select before authenticating.
        :return: response object.
            resp.status:
                Status.HF_TAG_OK  -- request reached the card (see resp.data
                                     for the actual outcome)
                Status.HF_TAG_NO  -- no card found in the field
                Status.PAR_ERR    -- malformed request (should not happen if
                                     this wrapper's own checks pass)
            resp.data[0]: DfcReaderStatus (0 = DfcReaderOk = authenticated).
            resp.data[1]: only present when resp.data[0] == 6
                          (DfcReaderCardError) -- the card's native DESFire
                          status byte, e.g. 0xAE = AUTHENTICATION_ERROR,
                          0xA0 = APPLICATION_NOT_FOUND (see DFC_STATUS_* in
                          dfc_common.h).
        """
        if algorithm not in self._DESFIRE_ISO7816_AUTH_ALGORITHMS:
            raise ValueError(
                f"algorithm must be one of {list(self._DESFIRE_ISO7816_AUTH_ALGORITHMS)}")
        alg_byte, want_key_len = self._DESFIRE_ISO7816_AUTH_ALGORITHMS[algorithm]
        if len(key) != want_key_len:
            raise ValueError(f"{algorithm} key must be {want_key_len} bytes, got {len(key)}")
        if not (0 <= key_no <= 0x1F):
            raise ValueError("key_no must be 0-31")

        has_aid = aid is not None
        if has_aid and len(aid) != 3:
            raise ValueError("aid must be 3 bytes")
        aid_bytes = aid if has_aid else b'\x00\x00\x00'
        # DFC_ISO7816_AUTH_APP_REFERENCE (0x80) | key number, matching the
        # key_reference format dfc_reader_authenticate_iso7816_begin expects.
        key_reference = (0x80 if has_aid else 0x00) | key_no

        payload = bytes([1 if has_aid else 0]) + aid_bytes + \
            bytes([key_reference, alg_byte, want_key_len]) + bytes(key)

        return self.device.send_cmd_sync(
            Command.DESFIRE_READER_AUTH_ISO7816, payload, timeout=3)

    def desfire_reader_get_version(self):
        """
        Reader mode: full three-frame DESFire GetVersion in one firmware call.
        The firmware cycles the field, does select+RATS, then sends the
        ISO-wrapped 0x60 / 0xAF / 0xAF sequence in a single T=CL session, so the
        continuation frames (SW/production) arrive — unlike the per-APDU path,
        which re-selects the card each call and only ever reads the HW frame.

        :return: response object.
            resp.status:
                Status.HF_TAG_OK  -- card answered (resp.data holds the frames)
                Status.HF_TAG_NO  -- no card found in the field
            resp.data: num_frames(1), then per frame len(1) bytes(len), where
                       bytes = frame payload + SW1 SW2 (91 XX).
        """
        return self.device.send_cmd_sync(
            Command.DESFIRE_READER_GET_VERSION, b"", timeout=3)

    @expect_response(Status.SUCCESS)
    def ble_bench(self, nbytes: int):
        """
            Link-throughput probe: ask the device to return `nbytes` (<=4096) in
            one response. Content is meaningless; used to time bulk transfer.
        """
        nbytes = max(0, min(4096, nbytes))
        resp = self.device.send_cmd_sync(Command.BLE_BENCH, struct.pack('!H', nbytes))
        resp.parsed = resp.data
        return resp

    @expect_response(Status.SUCCESS)
    def mf1_read_emu_block_data(self, block_start: int, block_count: int):
        """
            Gets data for selected block range
        """
        data = struct.pack('!BB', block_start, block_count)
        resp = self.device.send_cmd_sync(Command.MF1_READ_EMU_BLOCK_DATA, data)
        resp.parsed = resp.data
        return resp

    @expect_response(Status.SUCCESS)
    def mfu_get_emu_pages_count(self):
        """
            Gets the number of pages available in the current MF0 / NTAG slot
        """
        resp = self.device.send_cmd_sync(Command.MF0_NTAG_GET_PAGE_COUNT)
        resp.parsed = resp.data[0]
        return resp

    @expect_response(Status.SUCCESS)
    def mfu_read_emu_page_data(self, page_start: int, page_count: int):
        """
            Gets data for selected block range
        """
        data = struct.pack('!BB', page_start, page_count)
        resp = self.device.send_cmd_sync(Command.MF0_NTAG_READ_EMU_PAGE_DATA, data)
        resp.parsed = resp.data
        return resp

    @expect_response(Status.SUCCESS)
    def mfu_write_emu_page_data(self, page_start: int, data: bytes):
        """
            Gets data for selected block range
        """
        count = len(data) >> 2

        assert (len(data) % 4) == 0
        assert (page_start >= 0) and (count + page_start) <= 256

        data = struct.pack('!BB', page_start, count) + data
        resp = self.device.send_cmd_sync(Command.MF0_NTAG_WRITE_EMU_PAGE_DATA, data)
        return resp

    @expect_response(Status.SUCCESS)
    def mfu_read_emu_counter_data(self, index: int) -> tuple[int, bool]:
        """
            Gets data for selected counter
        """
        data = struct.pack('!B', index)
        resp = self.device.send_cmd_sync(Command.MF0_NTAG_GET_COUNTER_DATA, data)
        if resp.status == Status.SUCCESS:
            resp.parsed = (((resp.data[2] << 16) | (resp.data[1] << 8) | resp.data[0]), resp.data[3] == 0xBD)
        return resp

    @expect_response(Status.SUCCESS)
    def mfu_write_emu_counter_data(self, index: int, value: int, reset_tearing: bool):
        """
            Sets data for selected counter
        """
        data = struct.pack('!BBBB', index | (int(reset_tearing) << 7),
                           value & 0xFF, (value >> 8) & 0xFF, (value >> 16) & 0xFF)
        resp = self.device.send_cmd_sync(Command.MF0_NTAG_SET_COUNTER_DATA, data)
        return resp

    @expect_response(Status.SUCCESS)
    def mfu_reset_auth_cnt(self):
        """
            Resets authentication counter
        """
        resp = self.device.send_cmd_sync(Command.MF0_NTAG_RESET_AUTH_CNT, bytes())
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data[0]
        return resp

    @expect_response(Status.SUCCESS)
    def hf14a_set_anti_coll_data(self, uid: bytes, atqa: bytes, sak: bytes, ats: bytes = b''):
        """
        Set anti-collision data of current HF slot (UID/SAK/ATQA/ATS).

        :param uid:  uid bytes
        :param atqa: atqa bytes
        :param sak:  sak bytes
        :param ats:  ats bytes (optional)
        :return:
        """
        data = struct.pack(f'!B{len(uid)}s2s1sB{len(ats)}s', len(uid), uid, atqa, sak, len(ats), ats)
        return self.device.send_cmd_sync(Command.HF14A_SET_ANTI_COLL_DATA, data)

    @expect_response(Status.SUCCESS)
    def set_slot_tag_nick(self, slot: SlotNumber, sense_type: TagSenseType, name: str):
        """
        Set the nick name of the slot.

        :param slot:  Card slot number
        :param sense_type:  field type
        :param name:  Card slot nickname
        :return:
        """
        encoded_name = name.encode(encoding="utf8")
        if len(encoded_name) > 32:
            raise ValueError("Your tag nick name too long.")
        # SlotNumber() will raise error for us if slot not in slot range
        data = struct.pack(f'!BB{len(encoded_name)}s', SlotNumber.to_fw(slot), sense_type, encoded_name)
        return self.device.send_cmd_sync(Command.SET_SLOT_TAG_NICK, data)

    @expect_response(Status.SUCCESS)
    def get_slot_tag_nick(self, slot: SlotNumber, sense_type: TagSenseType):
        """
        Get the nick name of the slot.

        :param slot:  Card slot number
        :param sense_type:  field type
        :return:
        """
        # SlotNumber() will raise error for us if slot not in slot range
        data = struct.pack('!BB', SlotNumber.to_fw(slot), sense_type)
        resp = self.device.send_cmd_sync(Command.GET_SLOT_TAG_NICK, data)
        resp.parsed = resp.data.decode(encoding="utf8")
        return resp

    @expect_response(Status.SUCCESS)
    def get_all_slot_nicks(self):
        resp = self.device.send_cmd_sync(Command.GET_ALL_SLOT_NICKS, b'')

        slots = []
        i = 0
        slot_index = 0

        while i < len(resp.data) and slot_index < 8:
            slot_names = {'hf': '', 'lf': ''}

            if i < len(resp.data):
                hf_len = resp.data[i]
                i += 1
                if hf_len > 0 and i + hf_len <= len(resp.data):
                    slot_names['hf'] = resp.data[i:i + hf_len].decode(encoding="utf8", errors="ignore")
                    i += hf_len
                else:
                    i += hf_len

            if i < len(resp.data):
                lf_len = resp.data[i]
                i += 1
                if lf_len > 0 and i + lf_len <= len(resp.data):
                    slot_names['lf'] = resp.data[i:i + lf_len].decode(encoding="utf8", errors="ignore")
                    i += lf_len
                else:
                    i += lf_len

            slots.append(slot_names)
            slot_index += 1

        resp.parsed = slots
        return resp

    @expect_response(Status.SUCCESS)
    def delete_slot_tag_nick(self, slot: SlotNumber, sense_type: TagSenseType):
        """
        Delete the nick name of the slot.

        :param slot:  Card slot number
        :param sense_type:  field type
        :return:
        """
        # SlotNumber() will raise error for us if slot not in slot range
        data = struct.pack('!BB', SlotNumber.to_fw(slot), sense_type)
        return self.device.send_cmd_sync(Command.DELETE_SLOT_TAG_NICK, data)

    @expect_response(Status.SUCCESS)
    def mf1_get_emulator_config(self):
        """
            Get array of Mifare Classic emulators settings:
            [0] - mf1_is_detection_enable (mfkey32)
            [1] - mf1_is_gen1a_magic_mode
            [2] - mf1_is_gen2_magic_mode
            [3] - mf1_is_use_mf1_coll_res (use UID/BCC/SAK/ATQA from 0 block)
            [4] - mf1_get_write_mode

        :return:
        """
        resp = self.device.send_cmd_sync(Command.MF1_GET_EMULATOR_CONFIG)
        if resp.status == Status.SUCCESS:
            b1, b2, b3, b4, b5 = struct.unpack('!????B', resp.data)
            resp.parsed = {'detection': b1,
                           'gen1a_mode': b2,
                           'gen2_mode': b3,
                           'block_anti_coll_mode': b4,
                           'write_mode': b5}
        return resp

    @expect_response(Status.SUCCESS)
    def mf1_set_gen1a_mode(self, enabled: bool):
        """
        Set gen1a magic mode
        """
        data = struct.pack('!B', enabled)
        return self.device.send_cmd_sync(Command.MF1_SET_GEN1A_MODE, data)

    @expect_response(Status.SUCCESS)
    def mf1_set_gen2_mode(self, enabled: bool):
        """
        Set gen2 magic mode
        """
        data = struct.pack('!B', enabled)
        return self.device.send_cmd_sync(Command.MF1_SET_GEN2_MODE, data)

    @expect_response(Status.SUCCESS)
    def mf1_set_block_anti_coll_mode(self, enabled: bool):
        """
        Set 0 block anti-collision data
        """
        data = struct.pack('!B', enabled)
        return self.device.send_cmd_sync(Command.MF1_SET_BLOCK_ANTI_COLL_MODE, data)

    @expect_response(Status.SUCCESS)
    def mf1_set_write_mode(self, mode: int):
        """
        Set write mode
        """
        data = struct.pack('!B', mode)
        return self.device.send_cmd_sync(Command.MF1_SET_WRITE_MODE, data)

    def mf1_get_prng_type(self):
        """
        Get PRNG type used for MF1 auth nonce:
          0 = Static  (fixed nonce)
          1 = Weak    (LFSR-based, predictable)
          2 = Hard    (unpredictable)
        """
        resp = self.device.send_cmd_sync(Command.MF1_GET_PRNG_TYPE)
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data[0]
        return resp

    @expect_response(Status.SUCCESS)
    def mf1_set_prng_type(self, prng_type: int):
        """
        Set PRNG type (0=Static, 1=Weak, 2=Hard)
        """
        data = struct.pack('!B', prng_type)
        return self.device.send_cmd_sync(Command.MF1_SET_PRNG_TYPE, data)

    @expect_response(Status.SUCCESS)
    def slot_data_config_save(self):
        """
        Update the configuration and data of the card slot to flash.
        :return:
        """
        return self.device.send_cmd_sync(Command.SLOT_DATA_CONFIG_SAVE)

    def enter_bootloader(self):
        """
        Reboot into DFU mode (bootloader)
        :return:
        """
        self.device.send_cmd_auto(Command.ENTER_BOOTLOADER, close=True)

    def enter_flasher(self):
        """
        Reboot into the standalone UF2 flasher. The device replies first, then
        the CLI port disappears and a mass storage drive takes its place.
        """
        resp = self.device.send_cmd_sync(Command.ENTER_FLASHER, timeout=15)
        resp.parsed = resp.status == Status.SUCCESS
        if resp.parsed:
            self.device.close()
        return resp

    def reset_device(self):
        """
        Plain reboot: restart the application, no bootloader, no settings/slot wipe.
        The device replies success first, then reboots ~50ms later, so we can
        wait for the response before closing the (now-dead) connection.
        """
        resp = self.device.send_cmd_sync(Command.RESET_DEVICE)
        resp.parsed = resp.status == Status.SUCCESS
        self.device.close()
        return resp

    def update_bl(self):
        """
        Ask the device to flash the embedded bootloader (bl_updater) and reset.
        The device validates CRC then writes the BL region and reboots, so the
        USB port drops immediately — send and close, like enter_bootloader.
        :return:
        """
        self.device.send_cmd_auto(Command.UPDATE_BL, close=True)

    @expect_response(Status.SUCCESS)
    def get_animation_mode(self):
        """
        Get animation mode value
        """
        resp = self.device.send_cmd_sync(Command.GET_ANIMATION_MODE)
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data[0]
        return resp

    @expect_response(Status.SUCCESS)
    def get_enabled_slots(self):
        """
        Get enabled slots
        """
        resp = self.device.send_cmd_sync(Command.GET_ENABLED_SLOTS)
        if resp.status == Status.SUCCESS:
            resp.parsed = [{'hf': hf, 'lf': lf} for hf, lf in struct.iter_unpack('!BB', resp.data)]
        return resp

    @expect_response(Status.SUCCESS)
    def set_animation_mode(self, value: int):
        """
        Set animation mode value
        """
        data = struct.pack('!B', value)
        return self.device.send_cmd_sync(Command.SET_ANIMATION_MODE, data)

    @expect_response(Status.SUCCESS)
    def get_sleep_timeout(self):
        """
        Get the wake timeout (in seconds) after a button wakeup
        """
        resp = self.device.send_cmd_sync(Command.GET_SLEEP_TIMEOUT)
        if resp.status == Status.SUCCESS:
            resp.parsed = struct.unpack('!B', resp.data)[0]
        return resp

    @expect_response(Status.SUCCESS)
    def set_sleep_timeout(self, seconds: int):
        """
        Set the wake timeout (in seconds) after a button wakeup
        """
        data = struct.pack('!B', seconds)
        return self.device.send_cmd_sync(Command.SET_SLEEP_TIMEOUT, data)

    @expect_response(Status.SUCCESS)
    def reset_settings(self):
        """
        Reset settings stored in flash memory
        """
        resp = self.device.send_cmd_sync(Command.RESET_SETTINGS)
        resp.parsed = resp.status == Status.SUCCESS
        return resp

    @expect_response(Status.SUCCESS)
    def save_settings(self):
        """
        Store settings to flash memory
        """
        resp = self.device.send_cmd_sync(Command.SAVE_SETTINGS)
        resp.parsed = resp.status == Status.SUCCESS
        return resp

    @expect_response(Status.SUCCESS)
    def wipe_fds(self):
        """
        Reset to factory settings
        """
        resp = self.device.send_cmd_sync(Command.WIPE_FDS)
        resp.parsed = resp.status == Status.SUCCESS
        self.device.close()
        return resp

    @expect_response(Status.SUCCESS)
    def get_battery_info(self):
        """
        Get battery info
        """
        resp = self.device.send_cmd_sync(Command.GET_BATTERY_INFO)
        if resp.status == Status.SUCCESS:
            resp.parsed = struct.unpack('!HB', resp.data)
        return resp

    @expect_response(Status.SUCCESS)
    def get_battery_info_ex(self):
        """
        Get battery info with condition hint
        """
        resp = self.device.send_cmd_sync(Command.GET_BATTERY_INFO_EX)
        if resp.status == Status.SUCCESS:
            resp.parsed = struct.unpack('!HBB', resp.data)
        return resp

    @expect_response(Status.SUCCESS)
    def get_button_press_config(self, button: ButtonType):
        """
        Get config of button press function
        """
        data = struct.pack('!B', button)
        resp = self.device.send_cmd_sync(Command.GET_BUTTON_PRESS_CONFIG, data)
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data[0]
        return resp

    @expect_response(Status.SUCCESS)
    def set_button_press_config(self, button: ButtonType, function: ButtonPressFunction):
        """
        Set config of button press function
        """
        data = struct.pack('!BB', button, function)
        return self.device.send_cmd_sync(Command.SET_BUTTON_PRESS_CONFIG, data)

    @expect_response(Status.SUCCESS)
    def get_long_button_press_config(self, button: ButtonType):
        """
        Get config of long button press function
        """
        data = struct.pack('!B', button)
        resp = self.device.send_cmd_sync(Command.GET_LONG_BUTTON_PRESS_CONFIG, data)
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data[0]
        return resp

    @expect_response(Status.SUCCESS)
    def set_long_button_press_config(self, button: ButtonType, function: ButtonPressFunction):
        """
        Set config of long button press function
        """
        data = struct.pack('!BB', button, function)
        return self.device.send_cmd_sync(Command.SET_LONG_BUTTON_PRESS_CONFIG, data)

    @expect_response(Status.SUCCESS)
    def set_ble_connect_key(self, key: str):
        """
        Set config of ble connect key
        """
        data_bytes = key.encode(encoding='ascii')

        # check key length
        if len(data_bytes) != 6:
            raise ValueError("The ble connect key length must be 6")

        data = struct.pack('6s', data_bytes)
        return self.device.send_cmd_sync(Command.SET_BLE_PAIRING_KEY, data)

    @expect_response(Status.SUCCESS)
    def get_ble_pairing_key(self):
        """
        Get config of ble connect key
        """
        resp = self.device.send_cmd_sync(Command.GET_BLE_PAIRING_KEY)
        resp.parsed = resp.data.decode(encoding='ascii')
        return resp

    @expect_response(Status.SUCCESS)
    def get_ble_name(self):
        """
        Get the custom BLE advertised name. Empty string means the firmware default is in use.
        """
        resp = self.device.send_cmd_sync(Command.GET_BLE_NAME)
        if resp.status == Status.SUCCESS:
            # Stored name may be uninitialized or non-UTF-8; never crash the CLI.
            resp.parsed = resp.data.decode(encoding='utf-8', errors='backslashreplace').rstrip('\x00')
        return resp

    @expect_response(Status.SUCCESS)
    def set_ble_name(self, name: str):
        """
        Set a custom BLE advertised name (max 20 bytes UTF-8). Pass an empty string to reset
        to the firmware default name.
        """
        data = name.encode(encoding='utf-8')
        if len(data) > 20:
            raise ValueError("The BLE name must be at most 20 bytes")
        return self.device.send_cmd_sync(Command.SET_BLE_NAME, data)

    @expect_response(Status.SUCCESS)
    def delete_all_ble_bonds(self):
        """
        From peer manager delete all bonds.
        """
        return self.device.send_cmd_sync(Command.DELETE_ALL_BLE_BONDS)

    @expect_response(Status.SUCCESS)
    def get_fds_list(self):
        """List all FDS records as (file_id, key, length_bytes) tuples."""
        resp = self.device.send_cmd_sync(Command.FDS_LIST)
        if resp.status == Status.SUCCESS:
            d = resp.data
            resp.parsed = [struct.unpack('!HHH', d[o:o + 6]) for o in range(0, len(d) - 5, 6)]
        return resp

    @expect_response(Status.SUCCESS)
    def _get_fds_chunk(self, file_id, key, offset, length):
        resp = self.device.send_cmd_sync(Command.FDS_READ, struct.pack('!HHHH', file_id, key, offset, length))
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data
        return resp

    def get_fds_record(self, file_id, key):
        """Read a full FDS record by file_id + key (chunked; records may be up to 8 KB)."""
        out = b''
        while True:
            chunk = self._get_fds_chunk(file_id, key, len(out), 0)
            if not chunk:
                break
            out += chunk
            if len(chunk) < 4096:
                break
        return out

    @expect_response(Status.SUCCESS)
    def u2f_set_attestation(self, priv: bytes, cert: bytes):
        """Provision the U2F attestation key (32 bytes) + cert (DER) into FDS."""
        if len(priv) != 32:
            raise ValueError("attestation private key must be 32 bytes")
        return self.device.send_cmd_sync(Command.U2F_SET_ATTESTATION, priv + cert)

    @expect_response(Status.SUCCESS)
    def get_device_capabilities(self):
        """
        Get list of commands that client understands
        """
        try:
            resp = self.device.send_cmd_sync(Command.GET_DEVICE_CAPABILITIES)
        except chameleon_com.CMDInvalidException:
            print("Chameleon does not understand get_device_capabilities command. Please update firmware")
            return chameleon_com.Response(cmd=Command.GET_DEVICE_CAPABILITIES,
                                          status=Status.NOT_IMPLEMENTED)
        else:
            if resp.status == Status.SUCCESS:
                resp.parsed = [x[0] for x in struct.iter_unpack('!H', resp.data)]
            return resp

    @expect_response(Status.SUCCESS)
    def get_device_model(self):
        """
        Get device model
        0 - Chameleon Ultra
        1 - Chameleon Lite
        """

        resp = self.device.send_cmd_sync(Command.GET_DEVICE_MODEL)
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data[0]
        return resp

    @expect_response(Status.SUCCESS)
    def get_device_settings(self):
        """
        Get all possible settings
        For version 6:
        settings[0] = SETTINGS_CURRENT_VERSION; // current version
        settings[1] = settings_get_animation_config(); // animation mode
        settings[2] = settings_get_button_press_config('A'); // short A button press mode
        settings[3] = settings_get_button_press_config('B'); // short B button press mode
        settings[4] = settings_get_long_button_press_config('A'); // long A button press mode
        settings[5] = settings_get_long_button_press_config('B'); // long B button press mode
        settings[6] = settings_get_ble_pairing_enable(); // does device require pairing
        settings[7:13] = settings_get_ble_pairing_key(); // BLE pairing key
        settings[13] = sleep_timeout in seconds; // wake timeout after button wakeup
        """
        resp = self.device.send_cmd_sync(Command.GET_DEVICE_SETTINGS)
        if resp.status == Status.SUCCESS:
            if resp.data[0] > CURRENT_VERSION_SETTINGS:
                raise ValueError("Settings version in app older than Chameleon. "
                                 "Please upgrade client")
            if resp.data[0] < CURRENT_VERSION_SETTINGS:
                raise ValueError("Settings version in app newer than Chameleon. "
                                 "Please upgrade Chameleon firmware")
            settings_version, animation_mode, btn_press_A, btn_press_B, btn_long_press_A, \
                btn_long_press_B, ble_pairing_enable, ble_pairing_key, sleep_timeout = \
                struct.unpack('!BBBBBBB6sB', resp.data)
            resp.parsed = {'settings_version': settings_version,
                           'animation_mode': animation_mode,
                           'btn_press_A': btn_press_A,
                           'btn_press_B': btn_press_B,
                           'btn_long_press_A': btn_long_press_A,
                           'btn_long_press_B': btn_long_press_B,
                           'ble_pairing_enable': ble_pairing_enable,
                           'ble_pairing_key': ble_pairing_key,
                           'sleep_timeout': sleep_timeout}
        return resp

    @expect_response(Status.SUCCESS)
    def hf14a_get_anti_coll_data(self):
        """
        Get anti-collision data from current HF slot (UID/SAK/ATQA/ATS)

        :return:
        """
        resp = self.device.send_cmd_sync(Command.HF14A_GET_ANTI_COLL_DATA)
        if resp.status == Status.SUCCESS and len(resp.data) > 0:
            # uidlen[1]|uid[uidlen]|atqa[2]|sak[1]|atslen[1]|ats[atslen]
            offset = 0
            uidlen, = struct.unpack_from('!B', resp.data, offset)
            offset += struct.calcsize('!B')
            uid, atqa, sak, atslen = struct.unpack_from(f'!{uidlen}s2s1sB', resp.data, offset)
            offset += struct.calcsize(f'!{uidlen}s2s1sB')
            ats, = struct.unpack_from(f'!{atslen}s', resp.data, offset)
            offset += struct.calcsize(f'!{atslen}s')
            resp.parsed = {'uid': uid, 'atqa': atqa, 'sak': sak, 'ats': ats}
        return resp

    @expect_response(Status.SUCCESS)
    def mf0_ntag_get_uid_magic_mode(self):
        resp = self.device.send_cmd_sync(Command.MF0_NTAG_GET_UID_MAGIC_MODE)
        if resp.status == Status.SUCCESS:
            resp.parsed, = struct.unpack('!?', resp.data)
        return resp

    @expect_response(Status.SUCCESS)
    def mf0_ntag_set_uid_magic_mode(self, enabled: bool):
        return self.device.send_cmd_sync(Command.MF0_NTAG_SET_UID_MAGIC_MODE, struct.pack('?', enabled))

    @expect_response(Status.SUCCESS)
    def mf0_ntag_get_version_data(self):
        resp = self.device.send_cmd_sync(Command.MF0_NTAG_GET_VERSION_DATA)
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data[:8]
        return resp

    @expect_response(Status.SUCCESS)
    def mf0_ntag_set_version_data(self, data: bytes):
        assert len(data) == 8
        return self.device.send_cmd_sync(Command.MF0_NTAG_SET_VERSION_DATA, data)

    @expect_response(Status.SUCCESS)
    def mf0_ntag_get_signature_data(self):
        resp = self.device.send_cmd_sync(Command.MF0_NTAG_GET_SIGNATURE_DATA)
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data[:32]
        return resp

    @expect_response(Status.SUCCESS)
    def mf0_ntag_set_signature_data(self, data: bytes):
        assert len(data) == 32
        return self.device.send_cmd_sync(Command.MF0_NTAG_SET_SIGNATURE_DATA, data)

    @expect_response(Status.SUCCESS)
    def mf0_ntag_get_write_mode(self):
        """
        Get write mode for MF0/NTAG
        """
        resp = self.device.send_cmd_sync(Command.MF0_NTAG_GET_WRITE_MODE)
        if resp.status == Status.SUCCESS:
            resp.parsed = resp.data[0]
        return resp

    @expect_response(Status.SUCCESS)
    def mf0_ntag_set_write_mode(self, mode: int):
        """
        Set write mode for MF0/NTAG
        """
        data = struct.pack('!B', mode)
        return self.device.send_cmd_sync(Command.MF0_NTAG_SET_WRITE_MODE, data)

    @expect_response(Status.SUCCESS)
    def get_ble_pairing_enable(self):
        """
        Is ble pairing enable?

        :return: True if pairing is enable, False if pairing disabled
        """
        resp = self.device.send_cmd_sync(Command.GET_BLE_PAIRING_ENABLE)
        if resp.status == Status.SUCCESS:
            resp.parsed, = struct.unpack('!?', resp.data)
        return resp

    @expect_response(Status.SUCCESS)
    def set_ble_pairing_enable(self, enabled: bool):
        data = struct.pack('!B', enabled)
        return self.device.send_cmd_sync(Command.SET_BLE_PAIRING_ENABLE, data)

    @expect_response(Status.SUCCESS)
    def mf1_get_field_off_do_reset(self):
        resp = self.device.send_cmd_sync(Command.MF1_GET_FIELD_OFF_DO_RESET)
        if resp.status == Status.SUCCESS:
            resp.parsed = struct.unpack('!B', resp.data)[0] == 1
        return resp

    @expect_response(Status.SUCCESS)
    def mf1_set_field_off_do_reset(self, enabled: bool):
        data = struct.pack('!B', enabled)
        return self.device.send_cmd_sync(Command.MF1_SET_FIELD_OFF_DO_RESET, data)

    # ===================================================================
    # Standalone (host-less) modes subsystem
    # ===================================================================

    def standalone_get_mode(self):
        """Read current standalone state, mode, flags, and FDS stats.

        Response: {u8 state, u8 mode, u8 flags, u8 reserved,
                   u16 words_used_le, u16 pages_available_le,
                   u8 valid_records, u8 dirty_records}  (10 bytes).
        Older firmware returns 4 bytes; fds field is None in that case.
        Returns tuple (state, mode, flags, fds_or_None).
        """
        from chameleon_enum import StandaloneMode, StandaloneState, StandaloneFlag
        resp = self.device.send_cmd_sync(Command.STANDALONE_GET_MODE, b'')
        if resp.status != Status.SUCCESS or len(resp.data) < 4:
            raise UnexpectedResponseError(
                f"STANDALONE_GET_MODE failed: status={resp.status} "
                f"data_len={len(resp.data) if resp.data else 0}"
            )
        state_v, mode_v, flags_v, _reserved = struct.unpack('<BBBB', resp.data[:4])
        fds = None
        if len(resp.data) >= 10:
            wu, wa, vr, dr = struct.unpack('<HHBB', resp.data[4:10])
            fds = {'words_used': wu, 'pages_available': wa,
                   'valid_records': vr, 'dirty_records': dr}
        return (StandaloneState(state_v),
                StandaloneMode(mode_v),
                StandaloneFlag(flags_v),
                fds)

    def standalone_set_mode(self, mode, flags=0):
        """Select a standalone mode (persisted to FDS).

        Modes with destructive capabilities (AUTOCLONE, READ_REPLAY) require
        StandaloneFlag.HOST_OPTED_IN in `flags` or the firmware returns
        STATUS_PAR_ERR.

        On success returns the same tuple as standalone_get_mode().
        On error returns the raw response object so the caller can inspect
        resp.status.
        """
        from chameleon_enum import StandaloneMode, StandaloneState, StandaloneFlag
        payload = struct.pack('<BB', int(mode), int(flags))
        resp = self.device.send_cmd_sync(Command.STANDALONE_SET_MODE, payload)
        if resp.status != Status.SUCCESS:
            return resp
        state_v, mode_v, flags_v, _reserved = struct.unpack('<BBBB', resp.data[:4])
        return (StandaloneState(state_v),
                StandaloneMode(mode_v),
                StandaloneFlag(flags_v))

    def standalone_get_config(self, mode) -> bytes:
        """Read the persisted config blob for a given mode.

        Returns raw bytes; each mode defines its own format.
        Empty bytes if no config has ever been written for this mode.
        """
        payload = struct.pack('<B', int(mode))
        resp = self.device.send_cmd_sync(Command.STANDALONE_GET_CONFIG, payload)
        if resp.status != Status.SUCCESS:
            raise UnexpectedResponseError(
                f"STANDALONE_GET_CONFIG failed: status={resp.status}"
            )
        # Response: { u8 mode, u8 cfg_len, u8[cfg_len] cfg }
        if len(resp.data) < 2:
            return b''
        cfg_len = resp.data[1]
        return bytes(resp.data[2:2 + cfg_len])

    def standalone_set_config(self, mode, cfg):
        """Persist a mode-specific config blob (max 64 bytes).
        cfg can be a hex string (e.g. 'D0070000') or bytes.
        """
        if isinstance(cfg, str):
            cfg = bytes.fromhex(cfg)
        payload = struct.pack('<B', int(mode)) + bytes(cfg)
        return self.device.send_cmd_sync(Command.STANDALONE_SET_CONFIG, payload)

    def standalone_get_result(self):
        """Pull one chunk of the active mode's result buffer.

        The firmware tracks an internal read cursor; call repeatedly until
        the returned chunk is empty. Use standalone_clear_result() to
        reset the cursor and discard the underlying buffer.

        Returns tuple (total_size: int, chunk: bytes).
        """
        resp = self.device.send_cmd_sync(Command.STANDALONE_GET_RESULT, b'',
                                         timeout=5)
        if resp.status != Status.SUCCESS:
            raise UnexpectedResponseError(
                f"STANDALONE_GET_RESULT failed: status={resp.status}"
            )
        if len(resp.data) < 4:
            return (0, b'')
        total_size = struct.unpack('<I', resp.data[:4])[0]
        chunk      = bytes(resp.data[4:])
        return (total_size, chunk)

    def standalone_drain_result(self) -> bytes:
        """Loop GET_RESULT until the firmware returns an empty chunk.

        The firmware advances an internal read cursor on each call and
        sends 4 zero bytes (total=0, chunk empty) once all data has been
        read.  Do NOT break on total_size == len(out) -- total_size only
        reflects the current chunk size, not the full buffer size.
        """
        out = bytearray()
        while True:
            total_size, chunk = self.standalone_get_result()
            if not chunk:
                break
            out.extend(chunk)
        return bytes(out)

    def standalone_clear_result(self):
        """Discard the active mode's result buffer."""
        return self.device.send_cmd_sync(Command.STANDALONE_CLEAR_RESULT, b'')

    def standalone_get_result_for(self, mode):
        """Pull one chunk of an explicit mode's result buffer, regardless
        of which mode (if any) is currently active.

        Same cursor/chunking contract as standalone_get_result(): call
        repeatedly until the returned chunk is empty. Each mode keeps its
        own cursor, so this doesn't disturb any other mode's.

        Returns tuple (total_size: int, chunk: bytes).
        """
        resp = self.device.send_cmd_sync(Command.STANDALONE_GET_RESULT_FOR,
                                         bytes([int(mode)]), timeout=5)
        if resp.status != Status.SUCCESS:
            raise UnexpectedResponseError(
                f"STANDALONE_GET_RESULT_FOR failed: status={resp.status}"
            )
        if len(resp.data) < 4:
            return (0, b'')
        total_size = struct.unpack('<I', resp.data[:4])[0]
        chunk      = bytes(resp.data[4:])
        return (total_size, chunk)

    def standalone_drain_result_for(self, mode) -> bytes:
        """Loop standalone_get_result_for(mode) until the chunk is empty."""
        out = bytearray()
        while True:
            total_size, chunk = self.standalone_get_result_for(mode)
            if not chunk:
                break
            out.extend(chunk)
        return bytes(out)

    def standalone_clear_result_for(self, mode):
        """Discard an explicit mode's result buffer, regardless of which
        mode (if any) is currently active."""
        return self.device.send_cmd_sync(Command.STANDALONE_CLEAR_RESULT_FOR,
                                         bytes([int(mode)]))

    def standalone_trigger(self):
        """Fire the active mode's primary action (same as the STANDALONE_ACTION button).

        If standalone is disarmed, this performs an implicit arm first.
        Destructive modes still require HOST_OPTED_IN; otherwise returns
        STATUS_PAR_ERR.
        """
        return self.device.send_cmd_sync(Command.STANDALONE_TRIGGER, b'',
                                         timeout=10)

    def standalone_esb_inject_load(self, op, framedata=b''):
        """Stream host-built ESB frames into the esb-inject mode (CMD 7015).

        op: 0 resets the mode's frame buffer, 1 appends. framedata is a
        concatenation of length-prefixed records [u8 len][u8 payload[len]].
        Only valid when esb-inject is the selected mode.
        """
        payload = bytes([op & 0xFF]) + bytes(framedata)
        return self.device.send_cmd_sync(Command.STANDALONE_ESB_INJECT_LOAD, payload)

    def standalone_disarm(self):
        """Disarm the currently armed standalone mode, triggering on_exit
        (saves result data to FDS)."""
        return self.device.send_cmd_sync(Command.STANDALONE_DISARM, b'',
                                         timeout=10)

    def relay_get_diag(self) -> dict:
        """Return relay diagnostic info: counters, BLE state, sub-state, UID."""
        resp = self.device.send_cmd_sync(Command.STANDALONE_RELAY_DIAG, b'')
        if resp.status != Status.SUCCESS or len(resp.data) < 8:
            return {}
        import struct
        d = resp.data
        result = {
            'adv_reports':  struct.unpack_from('<I', d, 0)[0],
            'relay_hits':   struct.unpack_from('<I', d, 4)[0],
            'ble_state':    d[8]  if len(d) > 8  else 0,
            'ble_role':     d[9]  if len(d) > 9  else 0,
            'sub_state':    d[10] if len(d) > 10 else 0,
            'card_found':   d[11] if len(d) > 11 else 0,
            'identity_rx':  d[12] if len(d) > 12 else 0,
            'uid_len':      d[13] if len(d) > 13 else 0,
            'uid':          list(d[14:14+7]) if len(d) >= 21 else [],
        }
        return result

    def relay_get_adv_reports(self) -> int:
        return self.relay_get_diag().get('adv_reports', 0)

    def relay_get_relay_hits(self) -> int:
        return self.relay_get_diag().get('relay_hits', 0)

    def standalone_get_sizes(self) -> list:
        """Return stored byte count for each mode, indexed by mode_id.

        Queries CMD 7007. Each element is bytes stored in the FDS result
        record for that mode; 0 means no data stored.
        """
        resp = self.device.send_cmd_sync(Command.STANDALONE_GET_SIZES, b'')
        if resp.status != Status.SUCCESS or not resp.data:
            return []
        n = len(resp.data) // 4
        import struct
        return [struct.unpack_from('<I', resp.data, i * 4)[0] for i in range(n)]

    def standalone_get_status(self) -> list:
        """Return the selected mode's status as [(key, value), ...].

        Queries CMD 7014: UTF-8 "key=value" lines, generic ones first, then
        the mode's own. Empty list on older firmware or when no mode is
        selected.
        """
        resp = self.device.send_cmd_sync(Command.STANDALONE_GET_STATUS, b'')
        if resp.status != Status.SUCCESS or not resp.data:
            return []
        out = []
        for line in resp.data.decode('utf-8', errors='replace').splitlines():
            key, sep, val = line.partition('=')
            if sep:
                out.append((key.strip(), val.strip()))
        return out

    def standalone_get_available(self) -> list:
        """Return build-time availability for each mode, indexed by mode_id.

        Queries CMD 7011. Each element is True if that mode is compiled
        into this firmware (CONFIG_STANDALONE_*), False otherwise. Empty
        list on failure, including older firmware that predates this
        command -- callers should treat that as "unknown, assume all
        named modes are available" rather than "nothing is available".
        """
        resp = self.device.send_cmd_sync(Command.STANDALONE_GET_AVAILABLE, b'')
        if resp.status != Status.SUCCESS or not resp.data:
            return []
        return [b != 0 for b in resp.data]

    @expect_response(Status.SUCCESS)
    def seos_read_emu_data(self):
        resp = self.device.send_cmd_sync(Command.SEOS_READ_EMU_DATA, None)
        resp.parsed = {}

        def extract_next():
            length = resp.data[0]
            value = resp.data[1:length+1]
            resp.data = resp.data[length+1:]
            return value

        data, oid, tag, diversifier = extract_next(), extract_next(), extract_next(), extract_next()
        hash_alg, encr_alg = struct.unpack('!BB', resp.data)

        resp.parsed = {
            "data": data, "oid": oid, "tag": tag, "diversifier": diversifier,
            "hash_alg": hash_alg, "encr_alg": encr_alg
        }

        return resp

    @expect_response(Status.SUCCESS)
    def seos_write_emu_data(self, data: bytes, oid: bytes, tag: bytes, diversifier: bytes, hash_alg: int, encr_alg: int):
        data = bytes([len(data)]) + data
        oid = bytes([len(oid)]) + oid
        tag = bytes([len(tag)]) + tag
        diversifier = bytes([len(diversifier)]) + diversifier
        
        payload = (
            data + oid + tag + diversifier +
            struct.pack('!BB', hash_alg, encr_alg)
        )
        
        if len(payload) > 4096:
            raise ValueError("Too much provided data")

        return self.device.send_cmd_sync(Command.SEOS_WRITE_EMU_DATA, payload)
    
    @expect_response(Status.SUCCESS)
    def seos_write_emu_keys(self, auth: bytes, privenc: bytes, privmac: bytes):
        payload = auth + privenc + privmac
        return self.device.send_cmd_sync(Command.SEOS_WRITE_EMU_KEYS, payload)

    ST25TB_IMAGE_SIZE = 77

    @expect_response(Status.SUCCESS)
    def st25tb_get_emu_data(self):
        """Read the 77-byte ST25TB image (UID + 16 blocks + system block + chip ID)
        currently loaded in the active slot. Slot's HF tag type must be ST25TB512_AT."""
        resp = self.device.send_cmd_sync(Command.ST25TB_GET_EMU_DATA, None)
        resp.parsed = resp.data
        return resp

    @expect_response(Status.SUCCESS)
    def st25tb_set_emu_data(self, image: bytes):
        """Load a 77-byte ST25TB image into the active slot for emulation.
        image[5:8] must be the fixed 0x33 0x02 0xd0 system-block marker; the
        firmware rejects anything else. Slot's HF tag type must already be
        set to ST25TB512_AT (see TagSpecificType.ST25TB512_AT / hw slot type)."""
        if len(image) != self.ST25TB_IMAGE_SIZE:
            raise ValueError(f"ST25TB image must be exactly {self.ST25TB_IMAGE_SIZE} bytes, got {len(image)}")
        return self.device.send_cmd_sync(Command.ST25TB_SET_EMU_DATA, image)

    ST25TA_CHUNK = 240

    @expect_response(Status.SUCCESS)
    def st25ta_get_info(self):
        resp = self.device.send_cmd_sync(Command.ST25TA_GET_INFO, None)
        if resp.status == Status.SUCCESS:
            resp.parsed = {
                "ndef_size": int.from_bytes(resp.data[0:2], "big"),
                "cc": resp.data[2:17],
                "pwd_read": resp.data[17:33],
                "pwd_write": resp.data[33:49],
            }
        return resp

    @expect_response(Status.SUCCESS)
    def _st25ta_read_chunk(self, offset: int, length: int):
        resp = self.device.send_cmd_sync(
            Command.ST25TA_READ_NDEF, struct.pack("!HB", offset, length))
        resp.parsed = resp.data
        return resp

    def st25ta_read_ndef(self, offset: int, length: int) -> bytes:
        out = b""
        while length > 0:
            n = min(length, self.ST25TA_CHUNK)
            out += self._st25ta_read_chunk(offset, n)
            offset += n
            length -= n
        return out

    @expect_response(Status.SUCCESS)
    def _st25ta_write_chunk(self, offset: int, data: bytes):
        return self.device.send_cmd_sync(
            Command.ST25TA_WRITE_NDEF, struct.pack("!H", offset) + data)

    def st25ta_write_ndef(self, offset: int, data: bytes):
        for i in range(0, len(data), self.ST25TA_CHUNK):
            self._st25ta_write_chunk(offset + i, data[i:i + self.ST25TA_CHUNK])

    @expect_response(Status.SUCCESS)
    def st25ta_set_config(self, ndef_size: int, read_access: int, write_access: int,
                          pwd_read: bytes, pwd_write: bytes):
        payload = struct.pack("!HBB", ndef_size, read_access, write_access) + pwd_read + pwd_write
        return self.device.send_cmd_sync(Command.ST25TA_SET_CONFIG, payload)

    @expect_response(Status.SUCCESS)
    def mfplus_get_info(self):
        """Returns the active MIFARE Plus slot's security level (0 = SL0,
        not yet personalized; 3 = SL3, AES) and its block_max (128 for a
        2K/S2K card, 256 for a 4K/S4K card)."""
        resp = self.device.send_cmd_sync(Command.MFPLUS_GET_INFO, None)
        if resp.status == Status.SUCCESS:
            resp.parsed = {
                "level": resp.data[0],
                "block_max": resp.data[1] | (resp.data[2] << 8),
            }
        return resp

    @expect_response(Status.SUCCESS)
    def mfplus_write_perso(self, addr_hi: int, addr_lo: int, key: bytes):
        """One WritePerso write: addr_hi/addr_lo select the key slot per the
        MIFARE Plus key-numbering scheme (0x40xx = per-sector Key A/B,
        0x9000/0x9001/0x9003 = the three mandatory admin keys), key is the
        16-byte AES key. Only valid while the card is in SL0."""
        if len(key) != 16:
            raise ValueError("MIFARE Plus key must be 16 bytes")
        payload = bytes([addr_hi & 0xFF, addr_lo & 0xFF]) + key
        return self.device.send_cmd_sync(Command.MFPLUS_WRITE_PERSO, payload)

    @expect_response(Status.SUCCESS)
    def mfplus_commit_perso(self):
        """Switches the card from SL0 to SL3 once the three mandatory admin
        keys (CardMasterKey 0x9000, CardConfigKey 0x9001, L3SwitchKey 0x9003)
        have been written via mfplus_write_perso."""
        return self.device.send_cmd_sync(Command.MFPLUS_COMMIT_PERSO, None)

    @expect_response([Status.HF_TAG_OK, Status.MF_ERR_AUTH])
    def mf1_magic_auth(self, auth_type: int, block: int, key: bytes, keep_field: bool):
        """Authenticate with an arbitrary auth command byte (e.g. 0x80 for GDM
        magic auth), keeping the antenna field on afterward on success so a
        follow-up hf14a_raw backdoor command can reuse the same RF session --
        unlike mf1_auth_one_key_block, which always drops the field."""
        if len(key) != 6:
            raise ValueError("key must be 6 bytes")
        data = struct.pack('!BB6sB', auth_type, block, key, 1 if keep_field else 0)
        resp = self.device.send_cmd_sync(Command.MF1_MAGIC_AUTH, data)
        resp.parsed = resp.status == Status.HF_TAG_OK
        return resp


def test_fn():
    # connect to chameleon
    dev = chameleon_com.ChameleonCom()
    try:
        dev.open('com19')
    except chameleon_com.OpenFailException:
        dev.open('/dev/ttyACM0')

    cml = ChameleonCMD(dev)
    ver = cml.get_app_version()
    print(f"Firmware number of application: {ver[0]}.{ver[1]}")
    chip = cml.get_device_chip_id()
    print(f"Device chip id: {chip}")

    # change to reader mode
    cml.set_device_reader_mode()

    options = {
        'activate_rf_field': 1,
        'wait_response': 1,
        'append_crc': 0,
        'auto_select': 0,
        'keep_rf_field': 1,
        'check_response_crc': 0,
    }

    try:
        # unlock 1
        resp = cml.hf14a_raw(options=options, resp_timeout_ms=1000, data=[0x40], bitlen=7)

        if resp[0] == 0x0a:
            print("Gen1A unlock 1 success")
            # unlock 2
            resp = cml.hf14a_raw(options=options, resp_timeout_ms=1000, data=[0x43])
            if resp[0] == 0x0a:
                print("Gen1A unlock 2 success")
                print("Start dump gen1a memory...")
                # Transfer with crc
                options['append_crc'] = 1
                options['check_response_crc'] = 1
                block = 0
                while block < 64:
                    # Tag read block cmd
                    cmd_read_gen1a_block = [0x30, block]
                    if block == 63:
                        options['keep_rf_field'] = 0
                    resp = cml.hf14a_raw(options=options, resp_timeout_ms=100, data=cmd_read_gen1a_block)

                    print(f"Block {block} : {resp.hex()}")
                    block += 1

            else:
                print("Gen1A unlock 2 fail")
                raise
        else:
            print("Gen1A unlock 1 fail")
            raise
    except Exception:
        options['keep_rf_field'] = 0
        options['wait_response'] = 0
        cml.hf14a_raw(options=options)

    # disconnect
    dev.close()


if __name__ == '__main__':
    test_fn()
