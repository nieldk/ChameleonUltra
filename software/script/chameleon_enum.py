import enum


@enum.unique
class Command(enum.IntEnum):
    GET_APP_VERSION = 1000
    CHANGE_DEVICE_MODE = 1001
    GET_DEVICE_MODE = 1002
    SET_ACTIVE_SLOT = 1003
    SET_SLOT_TAG_TYPE = 1004
    SET_SLOT_DATA_DEFAULT = 1005
    SET_SLOT_ENABLE = 1006

    SET_SLOT_TAG_NICK = 1007
    GET_SLOT_TAG_NICK = 1008
    GET_ALL_SLOT_NICKS = 1038

    SLOT_DATA_CONFIG_SAVE = 1009

    ENTER_BOOTLOADER = 1010
    GET_DEVICE_CHIP_ID = 1011
    GET_DEVICE_ADDRESS = 1012

    SAVE_SETTINGS = 1013
    RESET_SETTINGS = 1014
    SET_ANIMATION_MODE = 1015
    GET_ANIMATION_MODE = 1016

    GET_GIT_VERSION = 1017

    GET_ACTIVE_SLOT = 1018
    GET_SLOT_INFO = 1019

    WIPE_FDS = 1020

    DELETE_SLOT_TAG_NICK = 1021
    UPDATE_BL = 1022

    GET_ENABLED_SLOTS = 1023
    DELETE_SLOT_SENSE_TYPE = 1024

    GET_BATTERY_INFO = 1025
    GET_BATTERY_INFO_EX = 1043

    GET_BUTTON_PRESS_CONFIG = 1026
    SET_BUTTON_PRESS_CONFIG = 1027

    GET_LONG_BUTTON_PRESS_CONFIG = 1028
    SET_LONG_BUTTON_PRESS_CONFIG = 1029

    SET_BLE_PAIRING_KEY = 1030
    GET_BLE_PAIRING_KEY = 1031
    DELETE_ALL_BLE_BONDS = 1032

    GET_DEVICE_MODEL = 1033
    # FIXME: implemented but unused in CLI commands
    GET_DEVICE_SETTINGS = 1034
    GET_DEVICE_CAPABILITIES = 1035
    GET_BLE_PAIRING_ENABLE = 1036
    SET_BLE_PAIRING_ENABLE = 1037

    GET_SLEEP_TIMEOUT = 1039
    SET_SLEEP_TIMEOUT = 1040

    GET_LF_XTAL_TRIM = 1064
    SET_LF_XTAL_TRIM = 1065
    BLE_BENCH = 1066
    ENTER_FLASHER = 1067

    GET_DFU_APP_VERSION = 1046

    # 1041/1042 reserved -- see firmware data_cmd.h (collided with RRG's
    # long-press-threshold IDs, which the official GUI gates on).
    GET_BOOTLOADER_VERSION = 1061
    GET_FREE_MEMORY = 1062

    GET_BLE_NAME = 1063
    SET_BLE_NAME = 1068

    RESET_DEVICE = 1069

    LOG_GET_STATUS = 1047
    LOG_SET_LEVEL = 1048
    LOG_READ = 1049
    LOG_CLEAR = 1050
    BL_STAGE_BEGIN = 1051
    BL_STAGE_DATA = 1052
    BL_STAGE_COMMIT = 1053
    BL_STAGE_COMMIT_RAW = 1056
    BL_INFO = 1057
    GET_DFU_SETTINGS_VERSION = 1054
    SET_DFU_SETTINGS_VERSION = 1055
    FDS_LIST = 1058
    FDS_READ = 1059
    U2F_SET_ATTESTATION = 1060

    HF14A_SCAN = 2000
    MF1_DETECT_SUPPORT = 2001
    MF1_DETECT_PRNG = 2002
    MF1_STATIC_NESTED_ACQUIRE = 2003
    MF1_DARKSIDE_ACQUIRE = 2004
    MF1_DETECT_NT_DIST = 2005
    MF1_NESTED_ACQUIRE = 2006
    MF1_AUTH_ONE_KEY_BLOCK = 2007
    MF1_READ_ONE_BLOCK = 2008
    MF1_WRITE_ONE_BLOCK = 2009
    HF14A_RAW = 2010
    MF0_ULC_AUTH = 2018
    MF0_ULC_READ = 2019
    MF0_ULC_WRITE = 2021
    MF0_ULC_SET_KEY = 2022
    HF14A_SCAN_KEEP = 2016
    HF14A_AUTH_TRACE = 2017
    MF1_MANIPULATE_VALUE_BLOCK = 2011
    MF1_CHECK_KEYS_OF_SECTORS = 2012
    MF1_HARDNESTED_ACQUIRE = 2013
    MF1_ENC_NESTED_ACQUIRE = 2014
    MF1_CHECK_KEYS_ON_BLOCK = 2015
    HF14A_GET_CONFIG = 2200
    HF14A_SET_CONFIG = 2201
    HF14A_SNIFF = 2020
    HF14B_SCAN = 2024
    ST25TB_SCAN = 2025
    HF14B_CTS_DUMP = 2026
    HF14B_4_READER_APDU = 2027
    HF14B_4_PROBE_TIMING = 2028
    HF14B_4_EMRTD_BAC = 2029
    HF14B_4_EMRTD_PACE = 2030
    HF14B_4_EMRTD_PACE_PROBE_GA1 = 2031
    HF14B_4_EMRTD_SM = 2032

    EM410X_SCAN = 3000
    EM410X_WRITE_TO_T55XX = 3001
    EM410X_ELECTRA_WRITE_TO_T55XX = 3006
    HIDPROX_SCAN = 3002
    HIDPROX_WRITE_TO_T55XX = 3003
    VIKING_SCAN = 3004
    VIKING_WRITE_TO_T55XX = 3005
    PAC_SCAN = 3014
    PAC_WRITE_TO_T55XX = 3015
    ADC_GENERIC_READ = 3009
    IOPROX_SCAN = 3010
    IOPROX_WRITE_TO_T55XX = 3011
    IOPROX_DECODE_RAW = 3012
    IOPROX_COMPOSE_ID = 3013
    LF_T55XX_WRITE = 3016
    LF_T55XX_READ = 3017
    IDTECK_WRITE_TO_T55XX = 3018
    JABLOTRON_SCAN = 3019
    JABLOTRON_WRITE_TO_T55XX = 3020
    FDXB_SCAN = 3024
    FDXB_WRITE_TO_T55XX = 3025
    PYRAMID_SCAN = 3021
    PARADOX_SCAN = 3022
    PARADOX_WRITE_TO_T55XX = 3023
    INDALA_SCAN = 3026
    INDALA_WRITE_TO_T55XX = 3027
    LOGIC_ARM = 3037
    LOGIC_READ = 3038
    LOGIC_STOP = 3039
    LOGIC_SPI_READ = 3040
    LF_XTAL_START = 3042
    LF_XTAL_READ = 3043
    LF_XTAL_STOP = 3044

    MF1_WRITE_EMU_BLOCK_DATA = 4000
    HF14A_SET_ANTI_COLL_DATA = 4001
    MF1_SET_DETECTION_ENABLE = 4004
    MF1_GET_DETECTION_COUNT = 4005
    MF1_GET_DETECTION_LOG = 4006
    # FIXME: not implemented
    MF1_GET_DETECTION_ENABLE = 4007
    MF1_READ_EMU_BLOCK_DATA = 4008
    MF1_GET_EMULATOR_CONFIG = 4009
    # FIXME: not implemented
    MF1_GET_GEN1A_MODE = 4010
    MF1_SET_GEN1A_MODE = 4011
    # FIXME: not implemented
    MF1_GET_GEN2_MODE = 4012
    MF1_SET_GEN2_MODE = 4013
    # FIXME: not implemented
    MF1_GET_BLOCK_ANTI_COLL_MODE = 4014
    MF1_SET_BLOCK_ANTI_COLL_MODE = 4015
    # FIXME: not implemented
    MF1_GET_WRITE_MODE = 4016
    MF1_SET_WRITE_MODE = 4017
    HF14A_GET_ANTI_COLL_DATA = 4018
    MF0_NTAG_GET_UID_MAGIC_MODE = 4019
    MF0_NTAG_SET_UID_MAGIC_MODE = 4020
    MF0_NTAG_READ_EMU_PAGE_DATA = 4021
    MF0_NTAG_WRITE_EMU_PAGE_DATA = 4022
    MF0_NTAG_GET_VERSION_DATA = 4023
    MF0_NTAG_SET_VERSION_DATA = 4024
    MF0_NTAG_GET_SIGNATURE_DATA = 4025
    MF0_NTAG_SET_SIGNATURE_DATA = 4026
    MF0_NTAG_GET_COUNTER_DATA = 4027
    MF0_NTAG_SET_COUNTER_DATA = 4028
    MF0_NTAG_RESET_AUTH_CNT = 4029
    MF0_NTAG_GET_PAGE_COUNT = 4030
    MF0_NTAG_GET_WRITE_MODE = 4031
    MF0_NTAG_SET_WRITE_MODE = 4032
    MF0_NTAG_SET_DETECTION_ENABLE = 4033
    MF0_NTAG_GET_DETECTION_COUNT = 4034
    MF0_NTAG_GET_DETECTION_LOG = 4035
    MF0_NTAG_GET_DETECTION_ENABLE = 4036
    # FIXME: not implemented
    MF0_NTAG_GET_EMULATOR_CONFIG = 4037

    MF1_SET_FIELD_OFF_DO_RESET = 4038
    MF1_GET_FIELD_OFF_DO_RESET = 4039

    MF1_GET_PRNG_TYPE = 4040
    MF1_SET_PRNG_TYPE = 4041

    SEOS_READ_EMU_DATA = 4042
    SEOS_WRITE_EMU_DATA = 4043
    SEOS_WRITE_EMU_KEYS = 4044

    ST25TA_GET_INFO = 4055
    ST25TA_READ_NDEF = 4056
    ST25TA_WRITE_NDEF = 4047
    ST25TA_SET_CONFIG = 4048
    MFPLUS_GET_INFO = 4049
    MFPLUS_WRITE_PERSO = 4050
    MF1_MAGIC_AUTH = 4051
    MFPLUS_COMMIT_PERSO = 4052
    ST25TB_SET_EMU_DATA = 4053
    ST25TB_GET_EMU_DATA = 4054

    # ISO14443-4 T=CL emulation
    HF14A_4_APDU_RECV = 6000
    HF14A_4_APDU_SEND = 6001
    HF14A_4_SET_ANTI_COLL = 6002
    HF14A_4_STATIC_RESP = 6003
    HF14A_4_READER_APDU = 6004
    HF14A_4_EMV_SCAN = 6005
    DESFIRE_SET_CREDENTIAL = 6006
    DESFIRE_GET_CREDENTIAL = 6007
    DESFIRE_GET_INFO = 6008
    DESFIRE_FACTORY_BLANK = 6009
    DESFIRE_GET_STATS = 6011
    DESFIRE_READER_AUTH_ISO7816 = 6012
    DESFIRE_READER_GET_VERSION = 6013
    HF14A_4_STATIC_RESP_INFO = 6014
    HF14A_4_STATIC_RESP_DUMP = 6015

    # Standalone (host-less) modes subsystem
    STANDALONE_GET_MODE         = 7000
    STANDALONE_SET_MODE         = 7001
    STANDALONE_GET_CONFIG       = 7002
    STANDALONE_SET_CONFIG       = 7003
    STANDALONE_GET_RESULT       = 7004
    STANDALONE_CLEAR_RESULT     = 7005
    STANDALONE_TRIGGER          = 7006
    STANDALONE_DISARM           = 7009
    STANDALONE_GET_SIZES        = 7007
    STANDALONE_RELAY_DIAG       = 7008
    STANDALONE_CANARY_EVENT     = 7010   # device -> host BLE notification (nfc_canary)
    STANDALONE_GET_AVAILABLE    = 7011
    STANDALONE_GET_RESULT_FOR   = 7012
    STANDALONE_CLEAR_RESULT_FOR = 7013
    STANDALONE_GET_STATUS       = 7014
    STANDALONE_ESB_INJECT_LOAD  = 7015

    EM410X_SET_EMU_ID = 5000
    EM410X_GET_EMU_ID = 5001
    HIDPROX_SET_EMU_ID = 5002
    HIDPROX_GET_EMU_ID = 5003
    VIKING_SET_EMU_ID = 5004
    VIKING_GET_EMU_ID = 5005
    PAC_SET_EMU_ID = 5006
    PAC_GET_EMU_ID = 5007
    IOPROX_SET_EMU_ID = 5008
    IOPROX_GET_EMU_ID = 5009
    JABLOTRON_SET_EMU_ID = 5010
    JABLOTRON_GET_EMU_ID = 5011
    IDTECK_SET_EMU_ID = 5012
    IDTECK_GET_EMU_ID = 5013
    INDALA_SET_EMU_ID = 5016
    INDALA_GET_EMU_ID = 5017
    FDXB_SET_EMU_ID = 5022
    FDXB_GET_EMU_ID = 5023
    PARADOX_SET_EMU_ID = 5014
    PARADOX_GET_EMU_ID = 5015
    HITAG2_SET_EMU_ID = 5018
    HITAG2_GET_EMU_ID = 5019
    HITAG2_GET_NONCES = 5020
    HITAG2_CLEAR_NONCES = 5021
    EM4X05_SCAN = 3030
    EM4X05_READSNIFF = 3032
    LF_SNIFF = 3031
    LF_SEARCH = 3033
    LF_HITAG2_READ = 3034
    LF_HITAG2_CRYPTO_READ = 3045
    LF_HITAG2_RAW_CAPTURE = 3046
    LF_HITAG2_CRACK = 3047
    LF_HITAG2_GEN_NONCES = 3048
    LF_IA_TRACE_READ = 3180
    LF_IA_TRACE_CLEAR = 3181
    LF_IA_ENV_ARM = 3182
    LF_IA_ENV_READ = 3183
    LF_IA_TUNING = 3184


@enum.unique
class Status(enum.IntEnum):
    HF_TAG_OK = 0x00  # IC card operation is successful
    HF_TAG_NO = 0x01  # IC card not found
    HF_ERR_STAT = 0x02  # Abnormal IC card communication
    HF_ERR_CRC = 0x03  # IC card communication verification abnormal
    HF_COLLISION = 0x04  # IC card conflict
    HF_ERR_BCC = 0x05  # IC card BCC error
    MF_ERR_AUTH = 0x06  # MF card verification failed
    HF_ERR_PARITY = 0x07  # IC card parity error
    HF_ERR_ATS = 0x08  # ATS should be present but card NAKed, or ATS too large

    # Some operations with low frequency cards succeeded!
    LF_TAG_OK = 0x40
    # Unable to search for a valid EM410X tag
    LF_TAG_NO_FOUND = 0x41

    # The parameters passed by the BLE instruction are wrong, or the parameters passed
    # by calling some functions are wrong
    PAR_ERR = 0x60
    # The mode of the current device is wrong, and the corresponding API cannot be called
    DEVICE_MODE_ERROR = 0x66
    INVALID_CMD = 0x67
    SUCCESS = 0x68
    NOT_IMPLEMENTED = 0x69
    FLASH_WRITE_FAIL = 0x70
    FLASH_READ_FAIL = 0x71
    INVALID_SLOT_TYPE = 0x72

    def __str__(self):
        if self == Status.HF_TAG_OK:
            return "HF tag operation succeeded"
        elif self == Status.HF_TAG_NO:
            return "HF tag no found or lost"
        elif self == Status.HF_ERR_STAT:
            return "HF tag status error"
        elif self == Status.HF_ERR_CRC:
            return "HF tag data crc error"
        elif self == Status.HF_COLLISION:
            return "HF tag collision"
        elif self == Status.HF_ERR_BCC:
            return "HF tag uid bcc error"
        elif self == Status.MF_ERR_AUTH:
            return "HF tag auth fail"
        elif self == Status.HF_ERR_PARITY:
            return "HF tag data parity error"
        elif self == Status.HF_ERR_ATS:
            return "HF tag was supposed to send ATS but didn't"
        elif self == Status.LF_TAG_OK:
            return "LF tag operation succeeded"
        elif self == Status.LF_TAG_NO_FOUND:
            return "LF tag not found"
        elif self == Status.PAR_ERR:
            return "API request fail, param error"
        elif self == Status.DEVICE_MODE_ERROR:
            return "API request fail, device mode error"
        elif self == Status.INVALID_CMD:
            return "API request fail, cmd invalid"
        elif self == Status.SUCCESS:
            return "Device operation succeeded"
        elif self == Status.NOT_IMPLEMENTED:
            return "Some api not implemented"
        elif self == Status.FLASH_WRITE_FAIL:
            return "Flash write failed"
        elif self == Status.FLASH_READ_FAIL:
            return "Flash read failed"
        elif self == Status.INVALID_SLOT_TYPE:
            return "Invalid card type in slot"
        return "Invalid status"


@enum.unique
class SlotNumber(enum.IntEnum):
    SLOT_1 = 1
    SLOT_2 = 2
    SLOT_3 = 3
    SLOT_4 = 4
    SLOT_5 = 5
    SLOT_6 = 6
    SLOT_7 = 7
    SLOT_8 = 8

    @staticmethod
    def to_fw(index: int):  # can be int or SlotNumber
        # SlotNumber() will raise error for us if index not in slot range
        return SlotNumber(index).value - 1

    @staticmethod
    def from_fw(index: int):
        # SlotNumber() will raise error for us if index not in fw range
        return SlotNumber(index + 1)


@enum.unique
class TagSenseType(enum.IntEnum):
    # Unknown
    UNDEFINED = 0
    # 125 kHz
    LF = 1
    # 13.56 MHz
    HF = 2


@enum.unique
class TagSpecificType(enum.IntEnum):
    UNDEFINED = 0

    # old HL/LF common types, slots using these ones need to be migrated first
    OLD_EM410X = 1
    OLD_MIFARE_Mini = 2
    OLD_MIFARE_1024 = 3
    OLD_MIFARE_2048 = 4
    OLD_MIFARE_4096 = 5
    OLD_NTAG_213 = 6
    OLD_NTAG_215 = 7
    OLD_NTAG_216 = 8
    OLD_TAG_TYPES_END = 9

    # LF

    # ASK Tag-Talk-First      100
    # EM410x
    EM410X = 100
    EM410X_16 = 101
    EM410X_32 = 102
    EM410X_64 = 103
    EM410X_ELECTRA = 104
    # FDX-B
    FDXB = 105
    # securakey
    # gallagher
    # PAC/Stanley
    PAC = 150
    # Presco
    # Visa2000
    Viking = 170
    # Noralsy
    Jablotron = 180

    # FSK Tag-Talk-First      200
    HIDProx = 200
    ioProx = 201
    Pyramid = 202
    Paradox = 203
    # AWID

    # PSK Tag-Talk-First      300
    # Keri
    # NexWatch
    IDTECK = 310
    Indala = 311

    # Reader-Talk-First       400
    # T5577
    # EM4x05/4x69
    # EM4x50/4x70
    # Hitag2: password mode only, no crypto mode
    HITAG2 = 400

    TAG_TYPES_LF_END = 999

    # HF

    # MIFARE Classic series  1000
    MIFARE_Mini = 1000
    MIFARE_1024 = 1001
    MIFARE_2048 = 1002
    MIFARE_4096 = 1003

    # MIFARE Plus (SL1 / Classic-compatible mode only)
    MIFARE_PLUS_S2K = 1004
    MIFARE_PLUS_S4K = 1005

    # MIFARE Plus SL3 (AES) -- v1: AuthenticateFirst, ReadBlock, WriteBlock,
    # GetVersion only. All sectors share one configurable key (set via econfig).
    MIFARE_PLUS_S2K_SL3 = 1006
    MIFARE_PLUS_S4K_SL3 = 1007

    # MFUL / NTAG series     1100
    NTAG_213 = 1100
    NTAG_215 = 1101
    NTAG_216 = 1102
    MF0ICU1 = 1103
    MF0ICU2 = 1104
    MF0UL11 = 1105
    MF0UL21 = 1106
    NTAG_210 = 1107
    NTAG_212 = 1108
    # MIFARE Plus series     1200
    # DESFire series         1300
    DESFIRE_EV1_2K = 1300
    DESFIRE_EV1_4K = 1301
    DESFIRE_EV1_8K = 1302
    DESFIRE_EV2_2K = 1303
    DESFIRE_EV2_4K = 1304
    DESFIRE_EV2_8K = 1305
    DESFIRE_EV3_2K = 1306
    DESFIRE_EV3_4K = 1307
    DESFIRE_EV3_8K = 1308

    # ST25TA series          2000
    ST25TA = 2000

    # ISO14443-4 T=CL emulation
    HF14A_4 = 3000
    SEOS = 3001

    # ST25TB series          4000
    ST25TB512_AT = 4000

    @staticmethod
    def list(exclude_meta=True):
        return [
            t
            for t in TagSpecificType
            if (
                t > TagSpecificType.OLD_TAG_TYPES_END
                and t != TagSpecificType.TAG_TYPES_LF_END
            )
            or not exclude_meta
        ]

    @staticmethod
    def list_hf():
        return [
            t for t in TagSpecificType.list() if (t > TagSpecificType.TAG_TYPES_LF_END)
        ]

    @staticmethod
    def list_lf():
        return [
            t
            for t in TagSpecificType.list()
            if (TagSpecificType.UNDEFINED < t < TagSpecificType.TAG_TYPES_LF_END)
        ]

    def __str__(self):
        if self == TagSpecificType.UNDEFINED:
            return "Undefined"
        elif self == TagSpecificType.EM410X:
            return "EM410X"
        elif self == TagSpecificType.EM410X_16:
            return "EM410X/16"
        elif self == TagSpecificType.EM410X_32:
            return "EM410X/32"
        elif self == TagSpecificType.EM410X_64:
            return "EM410X/64"
        elif self == TagSpecificType.EM410X_ELECTRA:
            return "EM410X Electra"
        elif self == TagSpecificType.FDXB:
            return "FDX-B"
        elif self == TagSpecificType.HIDProx:
            return "HIDProx"
        elif self == TagSpecificType.ioProx:
            return "ioProx"
        elif self == TagSpecificType.Pyramid:
            return "Farpointe/Pyramid"
        elif self == TagSpecificType.Paradox:
            return "Paradox"
        elif self == TagSpecificType.PAC:
            return "PAC/Stanley"
        elif self == TagSpecificType.Viking:
            return "Viking"
        elif self == TagSpecificType.Jablotron:
            return "Jablotron"
        elif self == TagSpecificType.IDTECK:
            return "IDTECK"
        elif self == TagSpecificType.Indala:
            return "Indala"
        elif self == TagSpecificType.HITAG2:
            return "Hitag2"
        elif self == TagSpecificType.MIFARE_Mini:
            return "Mifare Mini"
        elif self == TagSpecificType.MIFARE_1024:
            return "Mifare Classic 1k"
        elif self == TagSpecificType.MIFARE_2048:
            return "Mifare Classic 2k"
        elif self == TagSpecificType.MIFARE_4096:
            return "Mifare Classic 4k"
        elif self == TagSpecificType.MIFARE_PLUS_S2K:
            return "Mifare Plus S 2K (SL1)"
        elif self == TagSpecificType.MIFARE_PLUS_S4K:
            return "Mifare Plus S 4K (SL1)"
        elif self == TagSpecificType.MIFARE_PLUS_S2K_SL3:
            return "Mifare Plus S 2K (SL3)"
        elif self == TagSpecificType.MIFARE_PLUS_S4K_SL3:
            return "Mifare Plus S 4K (SL3)"
        elif self == TagSpecificType.NTAG_213:
            return "NTAG 213"
        elif self == TagSpecificType.NTAG_215:
            return "NTAG 215"
        elif self == TagSpecificType.NTAG_216:
            return "NTAG 216"
        elif self == TagSpecificType.MF0ICU1:
            return "Mifare Ultralight"
        elif self == TagSpecificType.MF0ICU2:
            return "Mifare Ultralight C"
        elif self == TagSpecificType.MF0UL11:
            return "Mifare Ultralight EV1 (640 bit)"
        elif self == TagSpecificType.MF0UL21:
            return "Mifare Ultralight EV1 (1312 bit)"
        elif self == TagSpecificType.NTAG_210:
            return "NTAG 210"
        elif self == TagSpecificType.NTAG_212:
            return "NTAG 212"
        elif self == TagSpecificType.SEOS:
            return "SEOS"
        elif self == TagSpecificType.ST25TA:
            return "ST25TA"
        elif self == TagSpecificType.DESFIRE_EV1_2K:
            return "DESFire EV1 2K"
        elif self == TagSpecificType.DESFIRE_EV1_4K:
            return "DESFire EV1 4K"
        elif self == TagSpecificType.DESFIRE_EV1_8K:
            return "DESFire EV1 8K"
        elif self == TagSpecificType.DESFIRE_EV2_2K:
            return "DESFire EV2 2K"
        elif self == TagSpecificType.DESFIRE_EV2_4K:
            return "DESFire EV2 4K"
        elif self == TagSpecificType.DESFIRE_EV2_8K:
            return "DESFire EV2 8K"
        elif self == TagSpecificType.DESFIRE_EV3_2K:
            return "DESFire EV3 2K"
        elif self == TagSpecificType.DESFIRE_EV3_4K:
            return "DESFire EV3 4K"
        elif self == TagSpecificType.DESFIRE_EV3_8K:
            return "DESFire EV3 8K"
        elif self == TagSpecificType.HF14A_4:
            return "ISO14443-4"
        elif self == TagSpecificType.ST25TB512_AT:
            return "ST25TB-512-AT"
        elif self < TagSpecificType.OLD_TAG_TYPES_END:
            return "Old tag type, must be migrated! Upgrade fw!"
        return "Invalid"


@enum.unique
class MifareClassicWriteMode(enum.IntEnum):
    # Normal write
    NORMAL = 0
    # Send NACK to write attempts
    DENIED = 1
    # Acknowledge writes, but don't remember contents
    DECEIVE = 2
    # Store data to RAM, but not to ROM
    SHADOW = 3
    # Shadow requested, will be changed to SHADOW and stored to ROM
    SHADOW_REQ = 4

    @staticmethod
    def list(exclude_meta=True):
        return [
            m
            for m in MifareClassicWriteMode
            if m != MifareClassicWriteMode.SHADOW_REQ or not exclude_meta
        ]

    def __str__(self):
        if self == MifareClassicWriteMode.NORMAL:
            return "Normal"
        elif self == MifareClassicWriteMode.DENIED:
            return "Denied"
        elif self == MifareClassicWriteMode.DECEIVE:
            return "Deceive"
        elif self == MifareClassicWriteMode.SHADOW:
            return "Shadow"
        elif self == MifareClassicWriteMode.SHADOW_REQ:
            return "Shadow requested"
        return "None"


@enum.unique
class MifareUltralightWriteMode(enum.IntEnum):
    # Normal write
    NORMAL = 0
    # Send NACK to write attempts
    DENIED = 1
    # Acknowledge writes, but don't remember contents
    DECEIVE = 2
    # Store data to RAM, but not to ROM
    SHADOW = 3
    # Shadow requested, will be changed to SHADOW and stored to ROM
    SHADOW_REQ = 4

    @staticmethod
    def list(exclude_meta=True):
        return [
            m
            for m in MifareUltralightWriteMode
            if m != MifareUltralightWriteMode.SHADOW_REQ or not exclude_meta
        ]

    def __str__(self):
        if self == MifareUltralightWriteMode.NORMAL:
            return "Normal"
        elif self == MifareUltralightWriteMode.DENIED:
            return "Denied"
        elif self == MifareUltralightWriteMode.DECEIVE:
            return "Deceive"
        elif self == MifareUltralightWriteMode.SHADOW:
            return "Shadow"
        elif self == MifareUltralightWriteMode.SHADOW_REQ:
            return "Shadow requested"
        return "None"


@enum.unique
class MifareClassicPrngType(enum.IntEnum):
    # the random number of the card response is fixed
    STATIC = 0
    # the random number of the card response is weak
    WEAK = 1
    # the random number of the card response is unpredictable
    HARD = 2

    def __str__(self):
        if self == MifareClassicPrngType.STATIC:
            return "Static"
        elif self == MifareClassicPrngType.WEAK:
            return "Weak"
        elif self == MifareClassicPrngType.HARD:
            return "Hard"
        return "None"


@enum.unique
class MifareClassicDarksideStatus(enum.IntEnum):
    OK = 0
    # Darkside can't fix NT (PRNG is unpredictable)
    CANT_FIX_NT = 1
    # Darkside try to recover a default key
    LUCKY_AUTH_OK = 2
    # Darkside can't get tag response enc(nak)
    NO_NAK_SENT = 3
    # Darkside running, can't change tag
    TAG_CHANGED = 4

    def __str__(self):
        if self == MifareClassicDarksideStatus.OK:
            return "Success"
        elif self == MifareClassicDarksideStatus.CANT_FIX_NT:
            return "Cannot fix NT (unpredictable PRNG)"
        elif self == MifareClassicDarksideStatus.LUCKY_AUTH_OK:
            return "Try to recover a default key"
        elif self == MifareClassicDarksideStatus.NO_NAK_SENT:
            return "Cannot get tag response enc(nak)"
        elif self == MifareClassicDarksideStatus.TAG_CHANGED:
            return "Tag changed during attack"
        return "None"


@enum.unique
class AnimationMode(enum.IntEnum):
    FULL = 0
    MINIMAL = 1
    SYMMETRIC = 3
    NONE = 2

    def __str__(self):
        if self == AnimationMode.FULL:
            return "Full animation"
        elif self == AnimationMode.MINIMAL:
            return "Minimal animation"
        elif self == AnimationMode.SYMMETRIC:
            return "Symmetric animation"
        elif self == AnimationMode.NONE:
            return "No animation"


@enum.unique
class ButtonType(enum.IntEnum):
    A = ord("A")
    B = ord("B")


@enum.unique
class MfcKeyType(enum.IntEnum):
    A = 0x60
    B = 0x61


@enum.unique
class ButtonPressFunction(enum.IntEnum):
    NONE = 0
    NEXTSLOT = 1
    PREVSLOT = 2
    CLONE = 3
    BATTERY = 4
    FIELDGEN = 5
    STANDALONE_DISARM = 6
    STANDALONE_TOGGLE = 7
    STANDALONE_ACTION = 8
    STANDALONE_CLEAR = 9

    def __str__(self):
        if self == ButtonPressFunction.NONE:
            return "No Function"
        elif self == ButtonPressFunction.NEXTSLOT:
            return "Select next slot"
        elif self == ButtonPressFunction.PREVSLOT:
            return "Select previous slot"
        elif self == ButtonPressFunction.CLONE:
            return "Read then simulate the ID/UID card number"
        elif self == ButtonPressFunction.BATTERY:
            return "Show Battery Level"
        elif self == ButtonPressFunction.FIELDGEN:
            return "Toggle NFC Field Generator"
        elif self == ButtonPressFunction.STANDALONE_DISARM:
            return "Disarm active standalone mode"
        elif self == ButtonPressFunction.STANDALONE_TOGGLE:
            return "Arm / disarm standalone mode"
        elif self == ButtonPressFunction.STANDALONE_ACTION:
            return "Run armed standalone mode"
        elif self == ButtonPressFunction.STANDALONE_CLEAR:
            return "Clear standalone results"
        return "None"


@enum.unique
class MfcValueBlockOperator(enum.IntEnum):
    DECREMENT = 0xC0
    INCREMENT = 0xC1
    RESTORE = 0xC2


@enum.unique
class BatteryHealth(enum.IntEnum):
    CRITICAL = 0
    LOW = 1
    FAIR = 2
    GOOD = 3
    EXCELLENT = 4


@enum.unique
class HIDFormat(enum.IntEnum):
    H10301 = 1
    IND26 = 2
    IND27 = 3
    INDASC27 = 4
    TECOM27 = 5
    W2804 = 6
    IND29 = 7
    ATSW30 = 8
    ADT31 = 9
    HCP32 = 10
    HPP32 = 11
    KASTLE = 12
    KANTECH = 13
    WIE32 = 14
    D10202 = 15
    H10306 = 16
    N10002 = 17
    OPTUS34 = 18
    SMP34 = 19
    BQT34 = 20
    C1K35S = 21
    C15001 = 22
    S12906 = 23
    ACTPHID = 42
    SIE36 = 24
    H10320 = 25
    H10302 = 26
    H10304 = 27
    P10004 = 28
    HGEN37 = 29
    MDI37 = 30

    def __str__(self):
        descriptions = {
            HIDFormat.H10301: "HID H10301 26-bit",
            HIDFormat.IND26: "Indala 26-bit",
            HIDFormat.IND27: "Indala 27-bit",
            HIDFormat.INDASC27: "Indala ASC 27-bit",
            HIDFormat.TECOM27: "Tecom 27-bit",
            HIDFormat.W2804: "2804 Wiegand 28-bit",
            HIDFormat.IND29: "Indala 29-bit",
            HIDFormat.ATSW30: "ATS Wiegand 30-bit",
            HIDFormat.ADT31: "HID ADT 31-bit",
            HIDFormat.HCP32: "HID Check Point 32-bit",
            HIDFormat.HPP32: "HID Hewlett-Packard 32-bit",
            HIDFormat.KASTLE: "Kastle 32-bit",
            HIDFormat.KANTECH: "Indala/Kantech KFS 32-bit",
            HIDFormat.WIE32: "Wiegand 32-bit",
            HIDFormat.D10202: "HID D10202 33-bit",
            HIDFormat.H10306: "HID H10306 34-bit",
            HIDFormat.N10002: "Honeywell/Northern N10002 34-bit",
            HIDFormat.OPTUS34: "Indala Optus 34-bit",
            HIDFormat.SMP34: "Cardkey Smartpass 34-bit",
            HIDFormat.BQT34: "BQT 34-bit",
            HIDFormat.C1K35S: "HID Corporate 1000 35-bit Std",
            HIDFormat.C15001: "HID KeyScan 36-bit",
            HIDFormat.S12906: "HID Simplex 36-bit",
            HIDFormat.ACTPHID: "HID ACTProx 36-bit",
            HIDFormat.SIE36: "HID 36-bit Siemens",
            HIDFormat.H10320: "HID H10320 37-bit BCD",
            HIDFormat.H10302: "HID H10302 37-bit huge ID",
            HIDFormat.H10304: "HID H10304 37-bit",
            HIDFormat.P10004: "HID P10004 37-bit PCSC",
            HIDFormat.HGEN37: "HID Generic 37-bit",
            HIDFormat.MDI37: "PointGuard MDI 37-bit",
        }
        if self in descriptions:
            return descriptions[self]
        return "Invalid"


# =============================================================================
# Standalone (host-less) modes subsystem
# =============================================================================


class StandaloneMode(enum.IntEnum):
    """Host-less standalone workflow modes.

    Values match standalone_mode_t in firmware/application/src/app_standalone.h
    and are persisted to FDS - do not renumber.
    """
    DISABLED    = 0x00
    AUTOCLONE   = 0x01   # writes_tag, writes_slot - needs HOST_OPTED_IN
    READ_REPLAY = 0x02   # writes_slot             - needs HOST_OPTED_IN
    AUTHTRACE   = 0x03   # active reader; logs auth exchanges (mfkey-ready)
    SLOT_CYCLE  = 0x04
    DICT_CHECK  = 0x05
    EMUL_TRACE  = 0x06   # CU as card; logs reader auth exchanges (mfkey-ready)
    RELAY       = 0x07   # two-CU BLE peer relay (Ultra only)
    HF14A_TAP_SNIFF = 0x08   # passive hf14a tap sniff (Ultra only)
    NFC_CANARY  = 0x09   # bait card; alerts when a reader probes it
    GDB_GATEWAY = 0x0A   # CDC becomes a GDB memory/flash gateway (no SWD)
    U2F         = 0x0B   # FIDO U2F (CTAP1) authenticator over NFC
    USB_NET     = 0x0C   # USB Ethernet (ECM/RNDIS); CLI frames over TCP port 18888
    ZIGBEE      = 0x0D   # passive 802.15.4 (Zigbee) receive
    SPECTRUM    = 0x0E   # one-shot 2.4 GHz ISM energy-detect sweep
    ESB         = 0x0F   # passive ESB-framed RX, known address (e.g. Logitech Unifying)
    ESB_PROMISC = 0x10   # brute-force partial-address ESB sniff, unknown address (experimental)
    ESB_INJECT  = 0x11   # transmit host-built ESB frames, e.g. Logitech Unifying keystrokes (experimental)
    ESB_ENUM    = 0x12   # active enumeration of a Unifying dongle via ESB ACK (experimental)
    ESB_PRX     = 0x13   # emulate a Unifying receiver: RX + decrypt keystrokes (two-CU test peer, experimental)
    ZB_TX       = 0x14   # transmit a raw 802.15.4 frame, e.g. a NWK Leave to force re-pair (experimental)
    ACR122U     = 0x15   # ACR122U-style PC/SC MIFARE reader emulation over USB CCID (experimental)
    USB_MSC     = 0x16   # read-only USB drive with the stored results (MODExx.BIN); needs USB_MSC_DATA=1

    @classmethod
    def from_name(cls, name: str) -> "StandaloneMode":
        """Case-insensitive lookup by name; raises ValueError for unknown."""
        try:
            return cls[name.upper().replace('-', '_')]
        except KeyError as e:
            raise ValueError(
                f"unknown standalone mode '{name}'; valid: "
                + ", ".join(m.name.lower().replace('_', '-')
                            for m in cls if m != cls.DISABLED)
            ) from e


class StandaloneState(enum.IntEnum):
    """Runtime state of the standalone subsystem (read-only - host observes)."""
    DISARMED    = 0
    ARMED_IDLE  = 1
    MODE_SELECT = 2
    MODE_ACTIVE = 3


class StandaloneFlag(enum.IntFlag):
    """Flags passed to STANDALONE_SET_MODE."""
    NONE          = 0
    HOST_OPTED_IN = 1 << 0   # required for AUTOCLONE / READ_REPLAY
    BUZZER_QUIET  = 1 << 1
    LED_QUIET     = 1 << 2
