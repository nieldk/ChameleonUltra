/*
 * ccid_apdu.c - command translation for the CCID PC/SC emulation.
 *
 * Two independent command layers, both carried on PC_to_RDR_XfrBlock (see
 * ccid.c):
 *
 *  Layer 1 - standard PC/SC pseudo-APDUs (FF xx ..), translated directly to
 *  this firmware's native MIFARE reader calls (rc522.h). Byte formats are
 *  from the ACS ACR122U API reference and Microsoft's PC/SC storage-card
 *  spec page, cross-checked against each other, not invented:
 *    FF CA 00 00 00                       Get UID
 *    FF 82 00 <loc> 06 <6-byte key>        Load Authentication Key
 *    FF 86 00 00 05 01 00 <blk> <type> <loc>   Authenticate ("General
 *                                               Authenticate" form; the
 *                                               older FF 88 form is not
 *                                               implemented -- see the
 *                                               comment at its call site)
 *    FF B0 00 <blk> <Le>                   Read Binary Block
 *    FF D6 00 <blk> <Lc> <data>             Update Binary Block
 *    FF 00 40 <xx> 04 <4 bytes>             LED/Buzzer control (ack only)
 *    FF 00 48 00 00                        Get Firmware Version -- libnfc's
 *                                           acr122_pcsc_open() sends this and
 *                                           requires the reply to contain
 *                                           "ACR122U" (plain strstr, no SW1SW2
 *                                           check) before it will attach the
 *                                           driver at all; without it libnfc-
 *                                           based hosts (NFC Tools for
 *                                           Desktop) never get past open()
 *                                           and just sit waiting for a tag.
 *
 *  Layer 2 - raw PN532 "Direct Transmit" passthrough (FF 00 00 00 Lc
 *  <PN532 frame>). Frame layout and command codes are from the NXP PN532
 *  User Manual (UM0701-02) via two independent re-postings (NXP's own
 *  PN532C106 app note and a direct user-manual mirror); the
 *  InDataExchange MIFARE-auth payload layout (auth cmd + block + 6-byte
 *  key + 4-byte UID, as opposed to raw air bytes) is confirmed against
 *  two independent PN532 driver implementations (ESPHome's
 *  pn532_mifare_classic.cpp and an ST25R3916 community port), since that
 *  part is PN532-specific sugar, not something obvious from the ISO
 *  14443 spec alone.
 *
 * Only MIFARE Classic read/write/auth and UID retrieval are implemented;
 * anything else (ISO14443-4/APDU-wrapped cards, Ultralight-specific
 * commands, NFC-DEP) returns a clean error response rather than being
 * silently wrong. This firmware's HF reader is single-session (one
 * select, one key context at a time; see mf1_toolbox.c's own comment
 * "each verification of a block must re-find a card"), so every
 * authenticate here re-selects the tag first, same as the existing
 * DATA_CMD_MF1_* command handlers in app_cmd.c.
 */
#include "ccid.h"
#include <string.h>

#include "rfid/reader/hf/rc522.h"
#include "app_status.h"
#include "bsp_delay.h"

#define NRF_LOG_MODULE_NAME usb_ccid_apdu
#include "nrf_log.h"
NRF_LOG_MODULE_REGISTER();

/* FF 82: two key locations, matching the two-key (A/B) pattern every
 * ACR122U pseudo-APDU example in the vendor docs uses (location 0x00,
 * 0x01); a location beyond that is rejected rather than guessed at. */
static uint8_t m_key[2][6];
static bool    m_key_loaded[2];

bool ccid_apdu_select_for_poweron(ccid_tag_session_t *out) {
    picc_14a_tag_t tag;
    memset(&tag, 0, sizeof(tag));

    pcd_14a_reader_reset();
    pcd_14a_reader_antenna_on();
    bsp_delay_ms(8);   /* settling time after antenna on -- every other
                         * caller of pcd_14a_reader_scan_auto() in this
                         * codebase (mode_authtrace.c's run_session(),
                         * mode_dict_check.c's on_button()) does this before
                         * scanning; this file was the one place that didn't. */

    if (pcd_14a_reader_scan_auto(&tag) != STATUS_HF_TAG_OK) {
        return false;
    }

    out->present = true;
    out->uid_len = tag.uid_len;
    memcpy(out->uid, tag.uid, sizeof(out->uid));
    out->sak = tag.sak;
    memcpy(out->atqa, tag.atqa, sizeof(out->atqa));
    return true;
}

/* Re-select + authenticate one block, mirroring auth_key_use_522_hw()'s
 * "re-find a card every time" approach (app_cmd.c / mf1_toolbox.c) --
 * cheap on this hardware and avoids relying on crypto1 state surviving
 * between separate PC/SC Transmit calls. */
static uint16_t reselect_and_auth(uint8_t block, uint8_t auth_cmd, const uint8_t *key) {
    picc_14a_tag_t tag;
    memset(&tag, 0, sizeof(tag));
    if (pcd_14a_reader_scan_auto(&tag) != STATUS_HF_TAG_OK) {
        return STATUS_HF_TAG_NO;
    }
    return pcd_14a_reader_mf1_auth(&tag, auth_cmd, block, (uint8_t *)key);
}

/* ---- Layer 1: standard pseudo-APDUs ---- */

static void sw(uint8_t *out, uint32_t *out_len, uint8_t sw1, uint8_t sw2) {
    out[0] = sw1; out[1] = sw2; *out_len = 2;
}

static bool layer1_handle(const uint8_t *a, uint32_t len, uint8_t *out, uint32_t *out_len) {
    if (len < 4) return false;
    uint8_t ins = a[1], p1 = a[2], p2 = a[3];

    if (ins == 0xCA && p1 == 0x00 && p2 == 0x00) {           /* Get UID */
        ccid_tag_session_t *s = ccid_session();
        if (!s->present) { sw(out, out_len, 0x63, 0x00); return true; }
        memcpy(out, s->uid, s->uid_len);
        out[s->uid_len] = 0x90; out[s->uid_len + 1] = 0x00;
        *out_len = s->uid_len + 2;
        return true;
    }

    if (ins == 0x82) {                                        /* Load Authentication Key */
        if (len < 5 + 6 || p2 > 1) { sw(out, out_len, 0x63, 0x00); return true; }
        memcpy(m_key[p2], a + 5, 6);
        m_key_loaded[p2] = true;
        sw(out, out_len, 0x90, 0x00);
        return true;
    }

    if (ins == 0x86) {                                        /* Authenticate ("General Authenticate")
                                                                * Data In = Version(01h), 00h, Block, KeyType,
                                                                * KeyNumber -- confirmed via Microsoft's PC/SC
                                                                * storage-card doc. The older FF 88 form's exact
                                                                * byte layout wasn't pinned down to the same
                                                                * confidence in this pass (two plausible readings
                                                                * of the vendor doc's flattened table), so it's
                                                                * deliberately not implemented rather than guessed
                                                                * at -- flag to Niel if an app is seen using it. */
        uint8_t block, type, loc;
        if (len < 5 + 5) return false;
        block = a[7]; type = a[8]; loc = a[9];
        if (loc > 1 || !m_key_loaded[loc]) { sw(out, out_len, 0x63, 0x00); return true; }
        uint8_t auth_cmd = (type == 0x61) ? PICC_AUTHENT1B : PICC_AUTHENT1A;
        uint16_t st = reselect_and_auth(block, auth_cmd, m_key[loc]);
        sw(out, out_len, (st == STATUS_HF_TAG_OK) ? 0x90 : 0x63, (st == STATUS_HF_TAG_OK) ? 0x00 : 0x00);
        return true;
    }

    if (ins == 0xB0) {                                        /* Read Binary Block */
        if (len < 5) return false;
        uint8_t block = p2;
        uint8_t data[16];
        uint16_t st = pcd_14a_reader_mf1_read(block, data);
        if (st != STATUS_HF_TAG_OK) { sw(out, out_len, 0x63, 0x00); return true; }
        memcpy(out, data, 16);
        out[16] = 0x90; out[17] = 0x00;
        *out_len = 18;
        return true;
    }

    if (ins == 0xD6) {                                        /* Update Binary Block */
        if (len < 5 + 16 || a[4] != 16) { sw(out, out_len, 0x6A, 0x87); return true; } /* wrong Lc */
        uint8_t block = p2;
        uint8_t st = pcd_14a_reader_mf1_write(block, (uint8_t *)a + 5);
        sw(out, out_len, (st == STATUS_HF_TAG_OK) ? 0x90 : 0x63, 0x00);
        return true;
    }

    if (ins == 0x00 && p1 == 0x40) {                          /* LED/Buzzer control: ack only */
        sw(out, out_len, 0x90, 0x00);
        return true;
    }

    if (ins == 0x00 && p1 == 0x48 && p2 == 0x00) {            /* Get Firmware Version */
        /* Real ACR122U hardware answers with the raw ASCII string alone,
         * no SW1SW2 trailer (confirmed independently: the vendor API doc's
         * response table lists only the 10-byte string, and libnfc's own
         * 11-byte receive buffer -- sizeof(abtFw), zero-initialised -- has
         * no room left for a trailer after a 10-byte reply either). Content
         * just needs to contain "ACR122U"; libnfc checks with strstr(). */
        static const uint8_t fw[] = "ACR122U106";
        memcpy(out, fw, sizeof(fw) - 1);
        *out_len = sizeof(fw) - 1;
        return true;
    }

    return false; /* not a Layer-1 command this firmware implements */
}

/* ---- Layer 2: PN532 Direct Transmit passthrough ---- */

#define PN532_HOST_TO_PN532  0xD4
#define PN532_PN532_TO_HOST  0xD5

#define PN532_CMD_GETFIRMWAREVERSION  0x02
#define PN532_CMD_SAMCONFIGURATION    0x14
#define PN532_CMD_RFCONFIGURATION     0x32
#define PN532_CMD_INLISTPASSIVETARGET 0x4A
#define PN532_CMD_INDATAEXCHANGE      0x40
#define PN532_CMD_INDESELECT          0x44
#define PN532_CMD_INRELEASE           0x52

/* Builds a complete PN532 response frame (preamble/start/len/lcs/tfi/data/dcs/
 * postamble) around `data[0..data_len)`, which the caller fills starting
 * with the response command code. */
static uint32_t pn532_build_frame(uint8_t *out, const uint8_t *data, uint32_t data_len) {
    uint32_t n = 0;
    out[n++] = 0x00;                 /* preamble */
    out[n++] = 0x00; out[n++] = 0xFF; /* start code */
    uint8_t len = (uint8_t)(data_len + 1); /* + TFI */
    out[n++] = len;
    out[n++] = (uint8_t)(0 - len);    /* LCS: low byte of (LEN+LCS) == 0 */
    out[n++] = PN532_PN532_TO_HOST;   /* TFI */
    uint8_t dcs = PN532_PN532_TO_HOST;
    for (uint32_t i = 0; i < data_len; i++) {
        out[n++] = data[i];
        dcs = (uint8_t)(dcs + data[i]);
    }
    out[n++] = (uint8_t)(0 - dcs);    /* DCS: low byte of (TFI+data+DCS) == 0 */
    out[n++] = 0x00;                 /* postamble */
    return n;
}

/* The host always gets the fixed ACK frame first, then the real response;
 * CCID's one-shot XfrBlock model here returns both concatenated in a
 * single bulk-IN message -- real pseudo-APDU readers (this is itself an
 * APDU-wrapped passthrough, not the raw HSU/I2C/SPI link the ACK/response
 * split exists for) do the same, since there is no separate "poll for
 * more data" step in the pseudo-APDU model. */
static const uint8_t PN532_ACK[] = { 0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00 };

static bool pn532_parse_frame(const uint8_t *f, uint32_t len, const uint8_t **cmd, uint32_t *cmd_len) {
    if (len < 6 || f[0] != 0x00 || f[1] != 0x00 || f[2] != 0xFF) return false;
    uint8_t pkt_len = f[3];
    if (len < (uint32_t)(5 + pkt_len)) return false; /* 3 (preamble/start) + len + lcs + data + dcs + postamble */
    if ((uint8_t)(pkt_len + f[4]) != 0x00) return false; /* LCS check */
    if (f[5] != PN532_HOST_TO_PN532) return false;
    *cmd = f + 6;            /* command code, then params -- TFI already consumed */
    *cmd_len = pkt_len - 1;  /* exclude TFI */
    return true;
}

static uint32_t pn532_dispatch(const uint8_t *cmd, uint32_t cmd_len, uint8_t *resp_data) {
    uint8_t code = cmd[0];
    switch (code) {
        case PN532_CMD_GETFIRMWAREVERSION:
            /* IC=0x32 (PN532), Ver=1, Rev=6, Support=0x07 -- a plausible,
             * clearly-labelled stand-in; real firmware/rev numbers aren't
             * meaningful for an emulated reader and no app should gate
             * behaviour on them beyond "a PN532 answered". */
            resp_data[0] = (uint8_t)(code + 1);
            resp_data[1] = 0x32; resp_data[2] = 0x01; resp_data[3] = 0x06; resp_data[4] = 0x07;
            return 5;
        case PN532_CMD_SAMCONFIGURATION:
        case PN532_CMD_RFCONFIGURATION:
            /* Both just reconfigure internal PN532 parameters this
             * emulation doesn't model; ack with the response code alone. */
            resp_data[0] = (uint8_t)(code + 1);
            return 1;
        case PN532_CMD_INLISTPASSIVETARGET: {
            ccid_tag_session_t *s = ccid_session();
            resp_data[0] = (uint8_t)(code + 1);
            if (!s->present) {
                resp_data[1] = 0x00; /* NbTg = 0: none found */
                return 2;
            }
            resp_data[1] = 0x01;                       /* NbTg */
            resp_data[2] = 0x01;                        /* Tg   */
            resp_data[3] = s->atqa[0]; resp_data[4] = s->atqa[1]; /* SENS_RES (ATQA) */
            resp_data[5] = s->sak;                      /* SEL_RES (SAK) */
            resp_data[6] = s->uid_len;
            memcpy(resp_data + 7, s->uid, s->uid_len);
            return 7u + s->uid_len;
        }
        case PN532_CMD_INDATAEXCHANGE: {
            if (cmd_len < 3) { resp_data[0] = (uint8_t)(code + 1); resp_data[1] = 0x01; return 2; }
            uint8_t sub = cmd[2]; /* cmd[1] = Tg, ignored (single target) */
            resp_data[0] = (uint8_t)(code + 1);
            if (sub == PICC_AUTHENT1A || sub == PICC_AUTHENT1B) {
                if (cmd_len < 3 + 1 + 6 + 4) { resp_data[1] = 0x01; return 2; }
                uint8_t block = cmd[3];
                uint16_t st = reselect_and_auth(block, sub, cmd + 4);
                resp_data[1] = (st == STATUS_HF_TAG_OK) ? 0x00 : 0x14; /* 0x14: MIFARE auth error */
                return 2;
            }
            if (sub == PICC_READ) {
                if (cmd_len < 4) { resp_data[1] = 0x01; return 2; }
                uint8_t data[16];
                uint16_t st = pcd_14a_reader_mf1_read(cmd[3], data);
                resp_data[1] = (st == STATUS_HF_TAG_OK) ? 0x00 : 0x01;
                if (st != STATUS_HF_TAG_OK) return 2;
                memcpy(resp_data + 2, data, 16);
                return 18;
            }
            if (sub == PICC_WRITE) {
                if (cmd_len < 4 + 16) { resp_data[1] = 0x01; return 2; }
                uint8_t st = pcd_14a_reader_mf1_write(cmd[3], (uint8_t *)cmd + 4);
                resp_data[1] = (st == STATUS_HF_TAG_OK) ? 0x00 : 0x01;
                return 2;
            }
            resp_data[1] = 0x01; /* unsupported sub-command under InDataExchange */
            return 2;
        }
        case PN532_CMD_INDESELECT:
        case PN532_CMD_INRELEASE:
            resp_data[0] = (uint8_t)(code + 1);
            resp_data[1] = 0x00;
            return 2;
        default:
            NRF_LOG_WARNING("ccid: unhandled PN532 command 0x%02x", code);
            return 0;
    }
}

static bool layer2_handle(const uint8_t *a, uint32_t len, uint8_t *out, uint32_t *out_len) {
    if (len < 5 || a[0] != 0xFF || a[1] != 0x00 || a[2] != 0x00 || a[3] != 0x00) return false;
    uint8_t lc = a[4];
    if (len < (uint32_t)(5 + lc)) return false;
    const uint8_t *frame = a + 5;

    const uint8_t *cmd; uint32_t cmd_len;
    if (!pn532_parse_frame(frame, lc, &cmd, &cmd_len)) return false;

    uint8_t resp_data[32 + 10]; /* command code + up to a 10-byte UID response */
    uint32_t resp_len = pn532_dispatch(cmd, cmd_len, resp_data);
    if (resp_len == 0) return false;

    uint32_t n = 0;
    memcpy(out + n, PN532_ACK, sizeof(PN532_ACK)); n += sizeof(PN532_ACK);
    n += pn532_build_frame(out + n, resp_data, resp_len);
    out[n++] = 0x90; out[n++] = 0x00; /* SW1SW2: Direct Transmit itself succeeded */
    *out_len = n;
    return true;
}

bool ccid_apdu_handle(const uint8_t *apdu, uint32_t apdu_len,
                       uint8_t *out, uint32_t *out_len, uint32_t out_cap) {
    (void)out_cap; /* every path above writes well under CCID_BULK_BUF_SIZE */
    if (apdu_len >= 5 && apdu[1] == 0x00 && apdu[2] == 0x00 && apdu[3] == 0x00) {
        /* FF 00 00 00 Lc .. is Layer 2 (Direct Transmit); everything else
         * starting FF is Layer 1. */
        if (layer2_handle(apdu, apdu_len, out, out_len)) return true;
    }
    if (layer1_handle(apdu, apdu_len, out, out_len)) return true;

    sw(out, out_len, 0x6D, 0x00); /* INS not supported */
    return true;
}
