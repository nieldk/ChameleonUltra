#ifndef TAG_BASE_TYPE_H
#define TAG_BASE_TYPE_H

// Field sensor type
typedef enum {
    // No sense of induction
    TAG_SENSE_NO,
    // Low -frequency 125kHz field induction
    TAG_SENSE_LF,
    // High -frequency 13.56MHz field induction
    TAG_SENSE_HF,
} tag_sense_type_t;

/**
 * The definition of all types of labels that support analog
 * Note that all the defined tag type below is the specific type statistics of
 * the application layer refine No longer distinguish between high and low
 * frequencies
 */
typedef enum {
    TAG_TYPE_UNDEFINED = 0,

    // old HL/LF common types, slots using these ones need to be migrated first
    OLD_TAG_TYPE_EM410X,
    OLD_TAG_TYPE_MIFARE_Mini,
    OLD_TAG_TYPE_MIFARE_1024,
    OLD_TAG_TYPE_MIFARE_2048,
    OLD_TAG_TYPE_MIFARE_4096,
    OLD_TAG_TYPE_NTAG_213,
    OLD_TAG_TYPE_NTAG_215,
    OLD_TAG_TYPE_NTAG_216,

    //////////// LF ////////////

    //////// ASK Tag-Talk-First   100
    // EM410x, EM-Micro
    TAG_TYPE_EM410X = 100,
    TAG_TYPE_EM410X_16,
    TAG_TYPE_EM410X_32,
    TAG_TYPE_EM410X_64,
    TAG_TYPE_EM410X_ELECTRA,
    TAG_TYPE_FDXB = 105,
    // securakey
    // gallagher
    // PAC/Stanley
    TAG_TYPE_PAC = 150,
    // Presco
    // Visa2000
    // Viking
    TAG_TYPE_VIKING = 170,
    // Noralsy
    // Jablotron
    TAG_TYPE_JABLOTRON = 180,

    //////// FSK Tag-Talk-First   200
    TAG_TYPE_HID_PROX = 200,
    TAG_TYPE_IOPROX,
    // Farpointe / Pyramid (FSK2a, RF/50) — read + emulation
    TAG_TYPE_FARPOINTE_PYRAMID,
    // Paradox (FSK2a, RF/50), same value as RRG
    TAG_TYPE_PARADOX = 203,
    // AWID

    //////// PSK Tag-Talk-First   300
    // Indala
    // Keri
    // NexWatch
    TAG_TYPE_IDTECK = 310,
    // Indala 64-bit PSK1
    TAG_TYPE_INDALA = 311,

    //////// Reader-Talk-First    400
    // T5577
    // EM4x05/4x69
    // EM4x50/4x70
    // Hitag2: password mode only, no crypto mode
    TAG_TYPE_HITAG2 = 400,

    //////////// HF ////////////

    // MIFARE Classic series     1000
    TAG_TYPE_MIFARE_Mini = 1000,
    TAG_TYPE_MIFARE_1024,
    TAG_TYPE_MIFARE_2048,
    TAG_TYPE_MIFARE_4096,
    // MIFARE Plus (SL1 / Classic-compatible mode only)
    TAG_TYPE_MIFARE_PLUS_S2K,
    TAG_TYPE_MIFARE_PLUS_S4K,
    // MIFARE Plus SL3 (AES) -- see nfc_mfplus.h for v1 scope/limitations
    TAG_TYPE_MIFARE_PLUS_S2K_SL3,
    TAG_TYPE_MIFARE_PLUS_S4K_SL3,
    // MFUL / NTAG series        1100
    TAG_TYPE_NTAG_213 = 1100,
    TAG_TYPE_NTAG_215,
    TAG_TYPE_NTAG_216,
    TAG_TYPE_MF0ICU1,
    TAG_TYPE_MF0ICU2,
    TAG_TYPE_MF0UL11,
    TAG_TYPE_MF0UL21,
    TAG_TYPE_NTAG_210,
    TAG_TYPE_NTAG_212,
    // MIFARE Plus series        1200
    // DESFire series            1300
    TAG_TYPE_DESFIRE_EV1_2K = 1300,
    TAG_TYPE_DESFIRE_EV1_4K,
    TAG_TYPE_DESFIRE_EV1_8K,
    TAG_TYPE_DESFIRE_EV2_2K,
    TAG_TYPE_DESFIRE_EV2_4K,
    TAG_TYPE_DESFIRE_EV2_8K,
    TAG_TYPE_DESFIRE_EV3_2K,
    TAG_TYPE_DESFIRE_EV3_4K,
    TAG_TYPE_DESFIRE_EV3_8K,

    // ST25TA series             2000
    TAG_TYPE_ST25TA = 2000,

    // HF14A-4 series            3000
    TAG_TYPE_HF14A_4 = 3000,
    TAG_TYPE_SEOS,

    // ST25TB / SRx series       4000 (ISO14443-B, bit-banged; see nfc_st25tb.c)
    TAG_TYPE_ST25TB512_AT = 4000,

} tag_specific_type_t;

#define TAG_SPECIFIC_TYPE_OLD2NEW_LF_VALUES \
    {OLD_TAG_TYPE_EM410X, TAG_TYPE_EM410X}

#define TAG_SPECIFIC_TYPE_OLD2NEW_HF_VALUES               \
    {OLD_TAG_TYPE_MIFARE_Mini, TAG_TYPE_MIFARE_Mini},     \
        {OLD_TAG_TYPE_MIFARE_1024, TAG_TYPE_MIFARE_1024}, \
        {OLD_TAG_TYPE_MIFARE_2048, TAG_TYPE_MIFARE_2048}, \
        {OLD_TAG_TYPE_MIFARE_4096, TAG_TYPE_MIFARE_4096}, \
        {OLD_TAG_TYPE_NTAG_213, TAG_TYPE_NTAG_213},       \
        {OLD_TAG_TYPE_NTAG_215, TAG_TYPE_NTAG_215}, {     \
        OLD_TAG_TYPE_NTAG_216, TAG_TYPE_NTAG_216          \
    }

#define TAG_SPECIFIC_TYPE_LF_VALUES \
    TAG_TYPE_EM410X, TAG_TYPE_EM410X_ELECTRA, TAG_TYPE_FDXB, TAG_TYPE_PAC, TAG_TYPE_HID_PROX, TAG_TYPE_IOPROX, TAG_TYPE_FARPOINTE_PYRAMID, TAG_TYPE_PARADOX, TAG_TYPE_VIKING, TAG_TYPE_JABLOTRON, TAG_TYPE_IDTECK, TAG_TYPE_INDALA, TAG_TYPE_HITAG2

// Tag types that use PSK1 modulation for emulation. These require the PWM
// base clock to be set to 1MHz (see lf_tag_em.c pwm_init) so the 16us
// subcarrier period can be expressed with a counter_top valid under the
// nRF52 PWM spec. Legacy ASK/FSK types keep the default 125kHz base.
#define IS_PSK1_TYPE(t) ((t) == TAG_TYPE_IDTECK || (t) == TAG_TYPE_INDALA)

// Tag types whose PWM sequence needs the 1MHz base clock: PSK1 (16us subcarrier)
// and FDX-B (134.2kHz bit rate, 119us half-bit; 125kHz ticks are too coarse).
#define IS_1MHZ_BASE_TYPE(t) (IS_PSK1_TYPE(t) || (t) == TAG_TYPE_FDXB)

#define TAG_SPECIFIC_TYPE_HF_VALUES                                   \
    TAG_TYPE_MIFARE_Mini, TAG_TYPE_MIFARE_1024, TAG_TYPE_MIFARE_2048, \
        TAG_TYPE_MIFARE_4096, TAG_TYPE_MIFARE_PLUS_S2K,                \
        TAG_TYPE_MIFARE_PLUS_S4K, TAG_TYPE_MIFARE_PLUS_S2K_SL3,          \
        TAG_TYPE_MIFARE_PLUS_S4K_SL3, TAG_TYPE_NTAG_213, TAG_TYPE_NTAG_215, \
        TAG_TYPE_NTAG_216, TAG_TYPE_MF0ICU1, TAG_TYPE_MF0ICU2,        \
        TAG_TYPE_MF0UL11, TAG_TYPE_MF0UL21, TAG_TYPE_NTAG_210,        \
        TAG_TYPE_NTAG_212, TAG_TYPE_HF14A_4, TAG_TYPE_SEOS, TAG_TYPE_ST25TA, \
        TAG_TYPE_DESFIRE_EV1_2K,                                         \
        TAG_TYPE_DESFIRE_EV1_4K, TAG_TYPE_DESFIRE_EV1_8K,                \
        TAG_TYPE_DESFIRE_EV2_2K, TAG_TYPE_DESFIRE_EV2_4K,                \
        TAG_TYPE_DESFIRE_EV2_8K, TAG_TYPE_DESFIRE_EV3_2K,                \
        TAG_TYPE_DESFIRE_EV3_4K, TAG_TYPE_DESFIRE_EV3_8K, TAG_TYPE_ST25TB512_AT

typedef struct {
    tag_specific_type_t tag_hf;
    tag_specific_type_t tag_lf;
} tag_slot_specific_type_t;

#endif
