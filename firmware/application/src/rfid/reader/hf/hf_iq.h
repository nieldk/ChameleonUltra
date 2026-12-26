#ifndef HF_IQ_H
#define HF_IQ_H
#include <stdbool.h>
#include <stdint.h>

/* RC522 I/Q test-ADC sample stream and its running correlator integrals.
 * Ported from SecLabz/ChameleonUnleashed (nfcb_decode.c's BPSK recovery).
 * hf_iq_cosine is nfcb_decode.c's subcarrier table (SUBCARRIER_PERIOD entries). */
extern uint16_t *hf_iq_integral_i, *hf_iq_integral_q;
extern int16_t *hf_iq_cosine;
/* The 1 MSample/s alias completes 61 subcarrier cycles every 400 samples
 * (nfcb_decode.c's SUBCARRIER_PERIOD). */
#define HF_IQ_COSINE_ENTRIES 400u
uint8_t *hf_iq_prepare(void);

static inline uint16_t hf_iq_accumulate(uint16_t previous, float value) {
    /* Keep this intrinsic with the firmware's -fno-builtin build. */
    int32_t scaled = (int32_t)(value * 16 + __builtin_copysignf(0.5f, value));
    return (uint16_t)(previous + scaled);
}

static inline float hf_iq_difference(const uint16_t *values, unsigned begin, unsigned end) {
    int32_t delta = (uint16_t)(values[end] - values[begin]);
    if (delta >= 32768) delta -= 65536;
    return delta / 16.0f;
}
#endif
