#ifndef DATA_CMD_H
#define DATA_CMD_H


// ******************************************************************
//                      CMD for device
//                  Range from 1000 -> 1999
// ******************************************************************
//
#define DATA_CMD_GET_APP_VERSION                (1000)
#define DATA_CMD_CHANGE_DEVICE_MODE             (1001)
#define DATA_CMD_GET_DEVICE_MODE                (1002)
#define DATA_CMD_SET_ACTIVE_SLOT                (1003)
#define DATA_CMD_SET_SLOT_TAG_TYPE              (1004)
#define DATA_CMD_SET_SLOT_DATA_DEFAULT          (1005)
#define DATA_CMD_SET_SLOT_ENABLE                (1006)
#define DATA_CMD_SET_SLOT_TAG_NICK              (1007)
#define DATA_CMD_GET_SLOT_TAG_NICK              (1008)
#define DATA_CMD_SLOT_DATA_CONFIG_SAVE          (1009)
#define DATA_CMD_ENTER_BOOTLOADER               (1010)
#define DATA_CMD_GET_DEVICE_CHIP_ID             (1011)
#define DATA_CMD_GET_DEVICE_ADDRESS             (1012)
#define DATA_CMD_SAVE_SETTINGS                  (1013)
#define DATA_CMD_RESET_SETTINGS                 (1014)
#define DATA_CMD_SET_ANIMATION_MODE             (1015)
#define DATA_CMD_GET_ANIMATION_MODE             (1016)
#define DATA_CMD_GET_GIT_VERSION                (1017)
#define DATA_CMD_GET_ACTIVE_SLOT                (1018)
#define DATA_CMD_GET_SLOT_INFO                  (1019)
#define DATA_CMD_WIPE_FDS                       (1020)
#define DATA_CMD_DELETE_SLOT_TAG_NICK           (1021)
// 1022 was DATA_CMD_UPDATE_BL (app-side BL self-flash) — removed; BL
// updates/reverts now go through serial DFU. ID left reserved.

#define DATA_CMD_GET_ENABLED_SLOTS              (1023)
#define DATA_CMD_DELETE_SLOT_SENSE_TYPE         (1024)
#define DATA_CMD_GET_BATTERY_INFO               (1025)
#define DATA_CMD_GET_BUTTON_PRESS_CONFIG        (1026)
#define DATA_CMD_SET_BUTTON_PRESS_CONFIG        (1027)
#define DATA_CMD_GET_LONG_BUTTON_PRESS_CONFIG   (1028)
#define DATA_CMD_SET_LONG_BUTTON_PRESS_CONFIG   (1029)
#define DATA_CMD_SET_BLE_PAIRING_KEY            (1030)
#define DATA_CMD_GET_BLE_PAIRING_KEY            (1031)
#define DATA_CMD_DELETE_ALL_BLE_BONDS           (1032)
#define DATA_CMD_GET_DEVICE_MODEL               (1033)
#define DATA_CMD_GET_DEVICE_SETTINGS            (1034)
#define DATA_CMD_GET_DEVICE_CAPABILITIES        (1035)
#define DATA_CMD_GET_BLE_PAIRING_ENABLE         (1036)
#define DATA_CMD_SET_BLE_PAIRING_ENABLE         (1037)
#define DATA_CMD_GET_ALL_SLOT_NICKS             (1038)
#define DATA_CMD_GET_SLEEP_TIMEOUT              (1039)
#define DATA_CMD_SET_SLEEP_TIMEOUT              (1040)
// 1041/1042 were DATA_CMD_GET_BOOTLOADER_VERSION/GET_FREE_MEMORY -- moved to
// 1061/1062. 1041/1042 are RRG's DATA_CMD_GET_LONG_PRESS_THRESHOLD/
// SET_LONG_PRESS_THRESHOLD; the official ChameleonUltraGUI gates those
// settings on the device reporting these IDs as a capability (which it did,
// since capabilities is just every registered command ID), then sent/parsed
// the long-press-threshold shape against what were actually these two
// commands. IDs left reserved, same as 1022.
//
// Likewise 1043/1044/1045 are RRG's DATA_CMD_GET_BATTERY_INFO_EX/
// GET_BLE_ADVERTISING_ENABLE/SET_BLE_ADVERTISING_ENABLE: this fork implements
// GET_BATTERY_INFO_EX too, so it now uses RRG's own 1043 for it (moved off
// 1063). 1044/1045 (BLE advertising enable, not implemented here) stay
// reserved, same as 1022/1041/1042.
#define DATA_CMD_GET_DFU_APP_VERSION            (1046)  /* DFU application-version counter (build.sh) from settings page */
#define DATA_CMD_GET_BLE_NAME                   (1063)
#define DATA_CMD_SET_BLE_NAME                   (1068)
#define DATA_CMD_RESET_DEVICE                   (1069)
#define DATA_CMD_LOG_GET_STATUS                 (1047)  /* persistent debug log: level, sizes, counters */
#define DATA_CMD_LOG_SET_LEVEL                  (1048)  /* 0 off .. 4 debug, persisted in settings */
#define DATA_CMD_LOG_READ                       (1049)  /* u32 offset, u16 len -> text */
#define DATA_CMD_LOG_CLEAR                      (1050)
#define DATA_CMD_BL_STAGE_BEGIN                 (1051)  /* u32 len, u32 crc32 */
#define DATA_CMD_BL_STAGE_DATA                  (1052)  /* u32 offset, data */
#define DATA_CMD_BL_STAGE_COMMIT                (1053)  /* u32 magic "COPY": verify, copy, reset */
#define DATA_CMD_BL_STAGE_COMMIT_RAW            (1056)  /* u32 magic "RAW!": verify, NVMC write 0xF3000 + UICR convert, reset */
#define DATA_CMD_BL_INFO                        (1057)  /* read-only: NRFFW[0/1], MBR words, REGOUT0, vector@0xF3000 */
#define DATA_CMD_GET_DFU_SETTINGS_VERSION       (1054)  /* -> u32 app_version, u32 bootloader_version (settings page) */
#define DATA_CMD_SET_DFU_SETTINGS_VERSION       (1055)  /* u8 mask (b0 app, b1 bl), u32 app, u32 bl */
#define DATA_CMD_FDS_LIST                       (1058)  /* -> N * {u16 file_id, u16 key, u16 len_bytes} (big-endian) */
#define DATA_CMD_FDS_READ                       (1059)  /* u16 file_id, u16 key, u16 offset, u16 len -> record slice (len 0 = max) */
#define DATA_CMD_U2F_SET_ATTESTATION            (1060)  /* u8[32] att_priv, u8[] att_cert_der -> provision U2F attestation */
#define DATA_CMD_GET_BOOTLOADER_VERSION         (1061)
#define DATA_CMD_GET_FREE_MEMORY                (1062)
#define DATA_CMD_GET_BATTERY_INFO_EX            (1043)
#define DATA_CMD_GET_LF_XTAL_TRIM               (1064)  /* -> i16 tenths-of-ppm, see settings.h lf_xtal_trim_ppm_x10 */
#define DATA_CMD_SET_LF_XTAL_TRIM               (1065)  /* i16 tenths-of-ppm */
#define DATA_CMD_BLE_BENCH                      (1066)  /* req u16 N -> N bytes (<=4096) in one response; link-throughput probe, see hw info --bench */
#define DATA_CMD_ENTER_FLASHER                  (1067)  /* start the standalone UF2 flasher */

//
// ******************************************************************


// ******************************************************************
//                      CMD for hf reader
//                  Range from 2000 -> 2999
// ******************************************************************
//
#define DATA_CMD_HF14A_SCAN                     (2000)
#define DATA_CMD_MF1_DETECT_SUPPORT             (2001)
#define DATA_CMD_MF1_DETECT_PRNG                (2002)
#define DATA_CMD_MF1_STATIC_NESTED_ACQUIRE      (2003)
#define DATA_CMD_MF1_DARKSIDE_ACQUIRE           (2004)
#define DATA_CMD_MF1_DETECT_NT_DIST             (2005)
#define DATA_CMD_MF1_NESTED_ACQUIRE             (2006)
#define DATA_CMD_MF1_AUTH_ONE_KEY_BLOCK         (2007)
#define DATA_CMD_MF1_READ_ONE_BLOCK             (2008)
#define DATA_CMD_MF1_WRITE_ONE_BLOCK            (2009)
#define DATA_CMD_HF14A_RAW                      (2010)
#define DATA_CMD_MF0_ULC_AUTH                   (2018)
#define DATA_CMD_MF0_ULC_READ                   (2019)
#define DATA_CMD_MF0_ULC_WRITE                  (2021)
#define DATA_CMD_MF0_ULC_SET_KEY                (2022)
#define DATA_CMD_HF14A_SCAN_KEEP                (2016)  /* scan+RATS, keep field alive for APDU exchange */
#define DATA_CMD_HF14A_AUTH_TRACE               (2017)  /* full anticoll + Crypto1 auth, every frame returned for inspection */
// 2018 was DATA_CMD_HF14A_PASSIVE_RECV -- moved to 2023. 2018/2019/2021/2022
// are RRG's DATA_CMD_MF0_ULC_AUTH/READ/WRITE/SET_KEY; this firmware doesn't
// implement Ultralight-C reader auth, but 2018 being registered here made
// GET_DEVICE_CAPABILITIES report it present, so the official ChameleonUltraGUI
// (which gates its Ultralight-C option on that same ID) offered it and then
// got a passive-sniff response instead of a 3DES auth result.
#define DATA_CMD_HF14A_PASSIVE_RECV             (2023)  /* listen-only: capture one card->reader frame under an external field (uplink sniff gate test) */
#define DATA_CMD_MF1_MANIPULATE_VALUE_BLOCK     (2011)
#define DATA_CMD_MF1_CHECK_KEYS_OF_SECTORS      (2012)
#define DATA_CMD_MF1_HARDNESTED_ACQUIRE         (2013)
#define DATA_CMD_MF1_ENC_NESTED_ACQUIRE         (2014)
#define DATA_CMD_MF1_CHECK_KEYS_ON_BLOCK        (2015)
#define DATA_CMD_HF14B_SCAN                     (2024)  /* REQB/WUPB -> ATQB, software BPSK (no native Type-B receiver on this hw) */
#define DATA_CMD_ST25TB_SCAN                     (2025)  /* SELECT+UID+block dump, same software BPSK path as HF14B_SCAN; read-only */
#define DATA_CMD_HF14B_CTS_DUMP                  (2026)  /* ASK CTS / C-ticket (CTS256B/CTS512B) dump, same 14B PHY; read-only */
#define DATA_CMD_HF14B_4_READER_APDU             (2027)  /* select (REQB/ATTRIB) + batch of raw T=CL APDUs, one firmware call; see nfc_14b_4.h */
#define DATA_CMD_HF14A_ENUM                      (2028)  /* multi-tag anticollision enumeration (no RATS), mirrors PM3's "hf 14a enum" / RRG PR #4124; see iso14a_enum_t in rc522.h */
#define DATA_CMD_HF14B_4_EMRTD_BAC               (2029)  /* select + SELECT AID/GET CHALLENGE/EXTERNAL AUTHENTICATE, one firmware call; see nfc_14b_emrtd_bac.h */
#define DATA_CMD_HF14B_4_EMRTD_PACE              (2030)  /* select + MSE:Set AT/General Authenticate 1-4, one firmware call; see nfc_14b_emrtd_pace.h */
#define DATA_CMD_HF14A_LOCK_UID                  (2031)  /* pin scan_once/scan_auto (and hf14a_raw auto_select) to one known tag; empty payload clears. See pcd_14a_reader_set_uid_lock in rc522.h */
#define DATA_CMD_HF14B_4_EMRTD_SM                (2032)  /* secure messaging reads on the PACE session */

#define DATA_CMD_HF14A_SET_FIELD_ON             (2100)
#define DATA_CMD_HF14A_SET_FIELD_OFF            (2101)

#define DATA_CMD_HF14A_GET_CONFIG               (2200)
#define DATA_CMD_HF14A_SET_CONFIG               (2201)
#define DATA_CMD_HF14A_SNIFF                    (2020)

//
// ******************************************************************


// ******************************************************************
//                      CMD for lf reader
//                  Range from 3000 -> 3999
// ******************************************************************
//
#define DATA_CMD_EM410X_SCAN                    (3000)
#define DATA_CMD_EM410X_WRITE_TO_T55XX          (3001)
#define DATA_CMD_EM410X_ELECTRA_WRITE_TO_T55XX  (3006)
#define DATA_CMD_HIDPROX_SCAN                   (3002)
#define DATA_CMD_HIDPROX_WRITE_TO_T55XX         (3003)
#define DATA_CMD_PAC_SCAN                       (3014)
#define DATA_CMD_PAC_WRITE_TO_T55XX             (3015)
#define DATA_CMD_VIKING_SCAN                    (3004)
#define DATA_CMD_VIKING_WRITE_TO_T55XX          (3005)
#define DATA_CMD_ADC_GENERIC_READ               (3009)
#define DATA_CMD_GENERIC_READ                   (3007)
#define DATA_CMD_CORR_GENERIC_READ              (3008)
#define DATA_CMD_IOPROX_SCAN                    (3010)
#define DATA_CMD_IOPROX_WRITE_TO_T55XX          (3011)
#define DATA_CMD_IOPROX_DECODE_RAW              (3012)
#define DATA_CMD_IOPROX_COMPOSE_ID              (3013)
#define DATA_CMD_LF_T55XX_WRITE                 (3016)
#define DATA_CMD_LF_T55XX_READ                  (3017)
#define DATA_CMD_IDTECK_WRITE_TO_T55XX          (3018)
#define DATA_CMD_JABLOTRON_SCAN                 (3019)
#define DATA_CMD_JABLOTRON_WRITE_TO_T55XX       (3020)
#if defined(PROJECT_CHAMELEON_ULTRA)
#define DATA_CMD_FDXB_SCAN                       (3024)  /* fork-only; was 3021, RRG's PYRAMID_SCAN */
#define DATA_CMD_FDXB_WRITE_TO_T55XX             (3025)  /* fork-only; was 3022, RRG's PARADOX_SCAN */
#endif
#define DATA_CMD_INDALA_SCAN                    (3026)  /* RRG id; was 3035 */
#define DATA_CMD_INDALA_WRITE_TO_T55XX          (3027)  /* RRG id; was 3036 */
#if defined(PROJECT_CHAMELEON_ULTRA)
#define DATA_CMD_LOGIC_ARM                      (3037)  // in: prescaler(1) n(1) src(n)
#define DATA_CMD_LOGIC_READ                     (3038)  // in: offset(2) count(2)
#define DATA_CMD_LOGIC_STOP                     (3039)
#define DATA_CMD_LOGIC_SPI_READ                 (3040)  // in: offset(2) count(2)
#endif
#define DATA_CMD_PARADOX_WRITE_TO_T55XX         (3023)  /* same as RRG */
#define DATA_CMD_PARADOX_SCAN                   (3022)  /* RRG id; was 3049 */
#define DATA_CMD_PYRAMID_SCAN                   (3021)  /* RRG id; was 3041 */
#define DATA_CMD_LF_XTAL_START                  (3042)  // hold HFXO, start free-running 16MHz tick count on TIMER1
#define DATA_CMD_LF_XTAL_READ                   (3043)  // out: raw_ticks(4) hfclk_lapsed(1) running(1)
#define DATA_CMD_LF_XTAL_STOP                   (3044)  // out: same as READ (final sample, before teardown)

//
// ******************************************************************


// ******************************************************************
//                      CMD for hf emulator
//                  Range from 4000 -> 4999
// ******************************************************************
//
#define DATA_CMD_MF1_WRITE_EMU_BLOCK_DATA       (4000)
#define DATA_CMD_HF14A_SET_ANTI_COLL_DATA       (4001)
#define DATA_CMD_MF1_SET_DETECTION_ENABLE       (4004)
#define DATA_CMD_MF1_GET_DETECTION_COUNT        (4005)
#define DATA_CMD_MF1_GET_DETECTION_LOG          (4006)
#define DATA_CMD_MF1_GET_DETECTION_ENABLE       (4007)
#define DATA_CMD_MF1_READ_EMU_BLOCK_DATA        (4008)
#define DATA_CMD_MF1_GET_EMULATOR_CONFIG        (4009)
#define DATA_CMD_MF1_GET_GEN1A_MODE             (4010)
#define DATA_CMD_MF1_SET_GEN1A_MODE             (4011)
#define DATA_CMD_MF1_GET_GEN2_MODE              (4012)
#define DATA_CMD_MF1_SET_GEN2_MODE              (4013)
#define DATA_CMD_MF1_GET_BLOCK_ANTI_COLL_MODE   (4014)
#define DATA_CMD_MF1_SET_BLOCK_ANTI_COLL_MODE   (4015)
#define DATA_CMD_MF1_GET_WRITE_MODE             (4016)
#define DATA_CMD_MF1_SET_WRITE_MODE             (4017)
#define DATA_CMD_HF14A_GET_ANTI_COLL_DATA       (4018)
#define DATA_CMD_MF0_NTAG_GET_UID_MAGIC_MODE    (4019)
#define DATA_CMD_MF0_NTAG_SET_UID_MAGIC_MODE    (4020)
#define DATA_CMD_MF0_NTAG_READ_EMU_PAGE_DATA    (4021)
#define DATA_CMD_MF0_NTAG_WRITE_EMU_PAGE_DATA   (4022)
#define DATA_CMD_MF0_NTAG_GET_VERSION_DATA      (4023)
#define DATA_CMD_MF0_NTAG_SET_VERSION_DATA      (4024)
#define DATA_CMD_MF0_NTAG_GET_SIGNATURE_DATA    (4025)
#define DATA_CMD_MF0_NTAG_SET_SIGNATURE_DATA    (4026)
#define DATA_CMD_MF0_NTAG_GET_COUNTER_DATA      (4027)
#define DATA_CMD_MF0_NTAG_SET_COUNTER_DATA      (4028)
#define DATA_CMD_MF0_NTAG_RESET_AUTH_CNT        (4029)
#define DATA_CMD_MF0_NTAG_GET_PAGE_COUNT        (4030)
#define DATA_CMD_MF0_NTAG_RESET_AUTH_CNT        (4029)
#define DATA_CMD_MF0_NTAG_GET_PAGE_COUNT        (4030)
#define DATA_CMD_MF0_NTAG_GET_WRITE_MODE        (4031)
#define DATA_CMD_MF0_NTAG_SET_WRITE_MODE        (4032)
#define DATA_CMD_MF0_NTAG_SET_DETECTION_ENABLE  (4033)
#define DATA_CMD_MF0_NTAG_GET_DETECTION_COUNT   (4034)
#define DATA_CMD_MF0_NTAG_GET_DETECTION_LOG     (4035)
#define DATA_CMD_MF0_NTAG_GET_DETECTION_ENABLE  (4036)
#define DATA_CMD_MF0_NTAG_GET_EMULATOR_CONFIG   (4037)
#define DATA_CMD_MF1_SET_FIELD_OFF_DO_RESET     (4038)
#define DATA_CMD_MF1_GET_FIELD_OFF_DO_RESET     (4039)
#define DATA_CMD_MF1_GET_PRNG_TYPE              (4040)  // 0=static 1=weak(LFSR) 2=hard(rand)
#define DATA_CMD_MF1_SET_PRNG_TYPE              (4041)
#define DATA_CMD_SEOS_READ_EMU_DATA             (4042)
#define DATA_CMD_SEOS_WRITE_EMU_DATA            (4043)
#define DATA_CMD_SEOS_WRITE_EMU_KEYS            (4044)
#define DATA_CMD_SEOS_READ_EMU_DATA             (4042)
#define DATA_CMD_SEOS_WRITE_EMU_DATA            (4043)
#define DATA_CMD_SEOS_WRITE_EMU_KEYS            (4044)
#define DATA_CMD_ST25TA_GET_INFO                (4055)  /* fork-only; was 4045, RRG's MF1_GET_STRICT_KEY_B_AUTH */
#define DATA_CMD_ST25TA_READ_NDEF               (4056)  /* fork-only; was 4046, RRG's MF1_SET_STRICT_KEY_B_AUTH */
#define DATA_CMD_ST25TA_WRITE_NDEF              (4047)
#define DATA_CMD_ST25TA_SET_CONFIG              (4048)
#define DATA_CMD_MFPLUS_GET_INFO                (4049)
#define DATA_CMD_MFPLUS_WRITE_PERSO             (4050)  // in: addr_hi(1) addr_lo(1) key(16) -- was MFPLUS_SET_KEY
#define DATA_CMD_MF1_MAGIC_AUTH                 (4051)
#define DATA_CMD_MFPLUS_COMMIT_PERSO            (4052)  // no payload; SL0 -> SL3
#define DATA_CMD_ST25TB_SET_EMU_DATA            (4053)  /* 77-byte image -> current slot */
#define DATA_CMD_ST25TB_GET_EMU_DATA            (4054)  /* current slot -> 77-byte image */
//
// ******************************************************************


// ******************************************************************
//                      CMD for lf emulator
//                  Range from 5000 -> 5999
// ******************************************************************
//

//
// ******************************************************************
/* ISO14443-4 T=CL emulation commands */
#define DATA_CMD_HF14A_4_APDU_RECV              (6000)  /* non-blocking poll: firmware->host APDU */
#define DATA_CMD_HF14A_4_APDU_SEND              (6001)  /* host->firmware APDU response */
#define DATA_CMD_HF14A_4_SET_ANTI_COLL          (6002)  /* set UID/ATQA/SAK/ATS */
#define DATA_CMD_HF14A_4_STATIC_RESP            (6003)  /* add/clear static APDU response pair */
#define DATA_CMD_HF14A_4_READER_APDU            (6004)  /* select+RATS+send APDU, keep field   */
#define DATA_CMD_HF14A_4_EMV_SCAN               (6005)  /* full EMV scan in one call            */
#define DATA_CMD_HF14A_4_STATIC_RESP_INFO       (6014)  /* read-only: static resp count/bytes   */
#define DATA_CMD_HF14A_4_STATIC_RESP_DUMP       (6015)  /* read-only: static resp table contents */

#define DATA_CMD_DESFIRE_SET_CREDENTIAL         (6006)  /* chunked .dfcb octets -> active slot  */
#define DATA_CMD_DESFIRE_GET_CREDENTIAL         (6007)  /* chunked .dfcb octets <- active slot  */
#define DATA_CMD_DESFIRE_GET_INFO               (6008)  /* summary of the active DESFire slot   */
#define DATA_CMD_DESFIRE_FACTORY_BLANK          (6009)  /* re-init slot to a blank card         */
#define DATA_CMD_DESFIRE_GET_STATS              (6011)  /* RF frame counters + max handler us   */
#define DATA_CMD_DESFIRE_READER_AUTH_ISO7816    (6012)  /* reader mode: ISO 7816 mutual auth vs a physical DESFire card */
#define DATA_CMD_DESFIRE_READER_GET_VERSION     (6013)  /* reader mode: full 3-frame GetVersion in one T=CL session */

//
// ******************************************************************
// Standalone (host-less) modes subsystem
//
#define DATA_CMD_STANDALONE_GET_MODE            (7000)
#define DATA_CMD_STANDALONE_SET_MODE            (7001)
#define DATA_CMD_STANDALONE_GET_CONFIG          (7002)
#define DATA_CMD_STANDALONE_SET_CONFIG          (7003)
#define DATA_CMD_STANDALONE_GET_RESULT          (7004)
#define DATA_CMD_STANDALONE_CLEAR_RESULT        (7005)
#define DATA_CMD_STANDALONE_TRIGGER             (7006)
#define DATA_CMD_STANDALONE_DISARM              (7009)
#define DATA_CMD_STANDALONE_GET_SIZES           (7007)
#define DATA_CMD_STANDALONE_RELAY_DIAG          (7008)
#define DATA_CMD_STANDALONE_CANARY_EVENT        (7010)  /* device -> host BLE notification (nfc_canary) */
#define DATA_CMD_STANDALONE_GET_AVAILABLE       (7011)
#define DATA_CMD_STANDALONE_GET_RESULT_FOR      (7012)
#define DATA_CMD_STANDALONE_CLEAR_RESULT_FOR    (7013)
#define DATA_CMD_STANDALONE_GET_STATUS          (7014)
#define DATA_CMD_STANDALONE_ESB_INJECT_LOAD     (7015)  /* host -> device: stream built ESB frames into the inject mode's RAM */

#define DATA_CMD_EM410X_SET_EMU_ID              (5000)
#define DATA_CMD_EM410X_GET_EMU_ID              (5001)
#define DATA_CMD_HIDPROX_SET_EMU_ID             (5002)
#define DATA_CMD_HIDPROX_GET_EMU_ID             (5003)
#define DATA_CMD_VIKING_SET_EMU_ID              (5004)
#define DATA_CMD_VIKING_GET_EMU_ID              (5005)
#define DATA_CMD_PAC_SET_EMU_ID                 (5006)
#define DATA_CMD_PAC_GET_EMU_ID                 (5007)
#define DATA_CMD_IOPROX_SET_EMU_ID              (5008)
#define DATA_CMD_IOPROX_GET_EMU_ID              (5009)
#define DATA_CMD_JABLOTRON_SET_EMU_ID           (5010)
#define DATA_CMD_JABLOTRON_GET_EMU_ID           (5011)
#define DATA_CMD_IDTECK_SET_EMU_ID              (5012)
#define DATA_CMD_IDTECK_GET_EMU_ID              (5013)
#define DATA_CMD_INDALA_SET_EMU_ID              (5016)  /* RRG id; was 5014 */
#define DATA_CMD_INDALA_GET_EMU_ID              (5017)  /* RRG id; was 5015 */
#define DATA_CMD_FDXB_SET_EMU_ID                (5022)  /* fork-only; was 5016, RRG's INDALA_SET_EMU_ID */
#define DATA_CMD_FDXB_GET_EMU_ID                (5023)  /* fork-only; was 5017, RRG's INDALA_GET_EMU_ID */
#define DATA_CMD_PARADOX_SET_EMU_ID             (5014)  /* RRG id; was 5022 */
#define DATA_CMD_PARADOX_GET_EMU_ID             (5015)  /* RRG id; was 5023 */
#define DATA_CMD_HITAG2_SET_EMU_ID              (5018)  // in: 32 bytes, 8 pages
#define DATA_CMD_HITAG2_GET_EMU_ID              (5019)  // out: 32 bytes, 8 pages
#define DATA_CMD_HITAG2_GET_NONCES              (5020)  // out: n(1) + n*8 bytes {nR}{aR} captured while emulating (sect 5.3)
#define DATA_CMD_HITAG2_CLEAR_NONCES            (5021)  // in: none; clears the captured-nonce log

#define DATA_CMD_EM4X05_SCAN                    (3030)
#define DATA_CMD_EM4X05_READSNIFF               (3032)
#define DATA_CMD_LF_SNIFF                       (3031)
#define DATA_CMD_LF_SEARCH                      (3033)  // PM3-style: sweep all LF decoders, first hit
#define DATA_CMD_LF_HITAG2_READ                 (3034)  // in: 4-byte password; out: 8 pages * 4 bytes (password mode only)
#define DATA_CMD_LF_HITAG2_CRYPTO_READ          (3045)  // in: 6-byte key; out: 8 pages * 4 bytes (known-key crypto mode)
#define DATA_CMD_LF_HITAG2_RAW_CAPTURE          (3046)  // in: none; out: n(1) raw_intervals(n), Tc units -- RX classifier debug
#define DATA_CMD_LF_HITAG2_CRACK                (3047)  // in: 8-byte {nR}{aR}; out: 8 pages * 4 bytes (key-agnostic malleability crack)
#define DATA_CMD_LF_HITAG2_GEN_NONCES           (3048)  // in: 6-byte key + 1-byte count; out: 1-byte auths answered (bench car for sect 5.3)

#define DATA_CMD_LF_IA_TRACE_READ               (3180)  // in: u16 first index; out: trace records from there
#define DATA_CMD_LF_IA_TRACE_CLEAR              (3181)
#define DATA_CMD_LF_IA_ENV_ARM                  (3182)
#define DATA_CMD_LF_IA_ENV_READ                 (3183)  // in: u16 offset; out: raw envelope samples from there
#define DATA_CMD_LF_IA_TUNING                   (3184)  // in: optional lf_ia_tuning_t to set; out: tuning + stats

#endif
