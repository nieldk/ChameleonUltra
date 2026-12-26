/* BPSK recovery from the RC522's signed four-bit I/Q test ADC at 1 MSample/s.
 * The 847.5 kHz subcarrier aliases to 152.5 kHz. No native Type-B decoder is
 * used. From SecLabz/ChameleonUnleashed, without the live decode path.
 */
#include "hf_iq.h"
#include "nfcb_decode.h"

uint16_t nfcb_crc_b(const uint8_t *bytes, size_t size) {
    uint16_t crc = 0xffff;
    while (size--) {
        crc ^= *bytes++;
        for (unsigned i = 0; i < 8; i++)
            crc = (crc >> 1) ^ ((crc & 1) ? 0x8408 : 0);
    }
    return ~crc;
}

static unsigned etu_sample(unsigned etu) {
    return (etu * 12800u + 678u) / 1356u;
}

/* The 1 MSample/s alias completes 61 subcarrier cycles every 400 samples. */
#define SUBCARRIER_PERIOD HF_IQ_COSINE_ENTRIES
#define SUBCARRIER_STEP 61u
#define SUBCARRIER_QUARTER 100u
/* Fixed-point mixer: Q10 DC-removed ADC samples times Q14 cosine, emitted at
 * the 1/16 integral scale shared with the float candidate checks. */
#define MEAN_SHIFT 10
#define COSINE_SHIFT 14
#define MIX_SHIFT (MEAN_SHIFT + COSINE_SHIFT - 4)

/* Frontend ADC orientation is stable across exchanges; learn it from CRC-B. */
static bool conjugate_first;

static void build_cosine(void) {
    if (hf_iq_cosine[0]) return;
    /* cos/sin(2*pi/400); one recurrence pass avoids libm and a constant table. */
    const float dc = 0.9998766325f, ds = 0.0157073173f;
    float c = 1, s = 0;
    for (unsigned k = 0; k < SUBCARRIER_PERIOD; k++) {
        hf_iq_cosine[k] = (int16_t)(c * (1 << COSINE_SHIFT) + (c < 0 ? -0.5f : 0.5f));
        float next = c * dc - s * ds;
        s = s * dc + c * ds;
        c = next;
    }
}

static int32_t mean_q10(int32_t sum, size_t count) {
    int32_t half = (int32_t)count / 2;
    return (sum * (1 << MEAN_SHIFT) + (sum < 0 ? -half : half)) / (int32_t)count;
}

static float project(unsigned begin, unsigned end, float ri, float rq) {
    return hf_iq_difference(hf_iq_integral_i, begin, end) * ri +
           hf_iq_difference(hf_iq_integral_q, begin, end) * rq;
}

/* Phase follower: pull the reference toward each decided ETU. */
#define FOLLOW_GAIN 0.25f

static bool decide(unsigned begin, unsigned end, float *ri, float *rq, bool follow) {
    float i = hf_iq_difference(hf_iq_integral_i, begin, end);
    float q = hf_iq_difference(hf_iq_integral_q, begin, end);
    bool one = i * *ri + q * *rq > 0;
    if (follow) {
        float k = (one ? 2.0f : -2.0f) / (end - begin);
        *ri += FOLLOW_GAIN * (i * k - *ri);
        *rq += FOLLOW_GAIN * (q * k - *rq);
    }
    return one;
}

/* Longest pause before a character: PICC EGT is 0..19 us (about 2 ETU). */
#define MAX_GAP_SAMPLES 21u

/* Find the falling edge of the next start bit at or after 'from'. */
static bool next_start(unsigned from, unsigned avail, float ri, float rq, unsigned *start) {
    unsigned width = etu_sample(1), half = width / 2;
    unsigned first = from - half - 1, last = from - half + MAX_GAP_SAMPLES;
    for (unsigned x = first; x <= last && x + width <= avail; x++) {
        if (project(x, x + width, ri, rq) <= 0) {
            *start = x + half;
            return true;
        }
    }
    return false;
}

/* Parse characters after the SOF at 'pos' up to EOF. 'track' resyncs on each
 * start bit, otherwise characters are exactly 10 ETU apart. Returns the frame
 * length (min_len..max_len), 0 if none: EOF has no stop bit, so it is unique. */
static size_t parse_frame(unsigned pos, unsigned avail, size_t min_len, size_t max_len,
        float ri, float rq, bool track, bool follow, uint8_t *out) {
    unsigned start = 0;
    for (size_t b = 0; b <= max_len; b++) {
        unsigned base = pos, etu = 12 + b * 10;
        if (track) {
            unsigned from = b ? start + etu_sample(10) : pos + etu_sample(12);
            if (!next_start(from, avail, ri, rq, &start)) return 0;
            base = start;
            etu = 0;
        }
        if (base + etu_sample(etu + 10) > avail) return 0;
        if (decide(base + etu_sample(etu), base + etu_sample(etu + 1), &ri, &rq, follow)) return 0;
        uint8_t byte = 0;
        for (unsigned bit = 0; bit < 8; bit++)
            if (decide(base + etu_sample(etu + bit + 1), base + etu_sample(etu + bit + 2),
                       &ri, &rq, follow))
                byte |= 1u << bit;
        float stop = project(base + etu_sample(etu + 9), base + etu_sample(etu + 10), ri, rq);
        if (stop > 0) decide(base + etu_sample(etu + 9), base + etu_sample(etu + 10), &ri, &rq, follow);
        if (stop <= 0) {
            /* EOF: all 10 ETU low */
            if (b < min_len || byte || stop >= 0) return 0;
            for (unsigned bit = 0; bit < 9; bit++)
                if (project(base + etu_sample(etu + bit), base + etu_sample(etu + bit + 1),
                            ri, rq) >= 0)
                    return 0;
            return b;
        }
        if (b == max_len) return 0;
        out[b] = byte;
    }
    return 0;
}

static bool crc_matches(const uint8_t *out, size_t expected) {
    uint16_t crc = nfcb_crc_b(out, expected - 2);
    return out[expected - 2] == (uint8_t)crc && out[expected - 1] == (uint8_t)(crc >> 8);
}

/* Match the SOF at 'pos' and decode the frame behind it. */
static size_t try_frame(unsigned pos, unsigned avail, size_t min_len, size_t max_len,
        uint8_t *out, bool *crc_error) {
    unsigned low_end = etu_sample(10), high_end = etu_sample(12);
    /* Reject mismatched SOF phases before float normalization. ADC/window
     * bounds keep the dot product in int32_t; leave rounding margin at zero. */
    int16_t low_i = (uint16_t)(hf_iq_integral_i[pos + low_end] - hf_iq_integral_i[pos]);
    int16_t low_q = (uint16_t)(hf_iq_integral_q[pos + low_end] - hf_iq_integral_q[pos]);
    int16_t high_i = (uint16_t)(hf_iq_integral_i[pos + high_end] - hf_iq_integral_i[pos + low_end]);
    int16_t high_q = (uint16_t)(hf_iq_integral_q[pos + high_end] - hf_iq_integral_q[pos + low_end]);
    if ((int32_t)low_i * high_i + (int32_t)low_q * high_q > 1024) return 0;
    float low_scale = 1.0f / low_end;
    float high_scale = 1.0f / (high_end - low_end);
    float li = hf_iq_difference(hf_iq_integral_i, pos, pos + low_end) * low_scale;
    float lq = hf_iq_difference(hf_iq_integral_q, pos, pos + low_end) * low_scale;
    float hi = hf_iq_difference(hf_iq_integral_i, pos + low_end, pos + high_end) * high_scale;
    float hq = hf_iq_difference(hf_iq_integral_q, pos + low_end, pos + high_end) * high_scale;
    float ll = li * li + lq * lq, hh = hi * hi + hq * hq;
    if (ll < 0.01f || hh < 0.01f || li * hi + lq * hq >= 0 ||
            hh < ll * 0.04f || ll < hh * 0.04f)
        return 0;
    float ri = hi - li, rq = hq - lq;
    /* Fixed spacing, start-bit resync, then both again with phase following. */
    for (unsigned mode = 0; mode < 4; mode++) {
        size_t len = parse_frame(pos, avail, min_len, max_len, ri, rq, mode & 1u, mode >> 1, out);
        if (!len) continue;
        if (crc_matches(out, len)) return len;
        if (crc_error) *crc_error = true;
    }
    return 0;
}

/* CTS (ASK C-ticket) reply: ISO14443-B character frames with no SOF/EOF, ending
 * on signal loss (RfidResearchGroup/proxmark3 armsrc/iso14443b.c). 'pos' is the
 * start of char 0's start bit. The BPSK phase reference comes from char 0's own
 * start bit (logic 0) and stop bit (logic 1) -- fixed position, guaranteed
 * opposite -- so no SOF is needed. FIRST CUT: the timing/phase model is the 14B
 * character model, not yet checked against a real CTS capture. */
static bool try_frame_cts(unsigned pos, unsigned avail, size_t expected, uint8_t *out,
        bool *crc_error) {
    unsigned e1 = etu_sample(1), e9 = etu_sample(9), e10 = etu_sample(10);
    if (pos + e10 > avail) return false;
    float ai = hf_iq_difference(hf_iq_integral_i, pos, pos + e1);
    float aq = hf_iq_difference(hf_iq_integral_q, pos, pos + e1);
    float bi = hf_iq_difference(hf_iq_integral_i, pos + e9, pos + e10);
    float bq = hf_iq_difference(hf_iq_integral_q, pos + e9, pos + e10);
    float aa = ai * ai + aq * aq, bb = bi * bi + bq * bq;
    if (aa < 0.01f || bb < 0.01f || ai * bi + aq * bq >= 0) return false;  /* opposite phases */
    float ri = bi - ai, rq = bq - aq;
    unsigned start = pos;
    for (unsigned b = 0; b < expected; b++) {
        unsigned base;
        if (b == 0) {
            base = pos;
        } else if (!next_start(start + etu_sample(10), avail, ri, rq, &start)) {
            return false;  /* no further start bit (signal lost): not a frame here */
        } else {
            base = start;
        }
        if (base + e10 > avail) return false;
        if (project(base, base + e1, ri, rq) > 0 ||            /* start bit = logic 0 */
                project(base + e9, base + e10, ri, rq) <= 0)   /* stop bit  = logic 1 */
            return false;
        uint8_t byte = 0;
        for (unsigned bit = 0; bit < 8; bit++)
            if (project(base + etu_sample(bit + 1), base + etu_sample(bit + 2), ri, rq) > 0)
                byte |= 1u << bit;
        out[b] = byte;
    }
    if (crc_matches(out, expected)) return true;
    if (crc_error) *crc_error = true;
    return false;
}

/* Data + CRC-B; must cover NFCB_TCL_MAX_FRAME_BYTES. */
#define NFCB_DECODE_MAX_FRAME_BYTES 74u

/* out must hold max_len bytes. CTS frames are fixed length (max_len). */
static size_t decode_iq(const uint8_t *samples, size_t count, size_t min_len, size_t max_len,
        uint8_t *out, unsigned *offset, bool conjugate, int32_t mean_i, int32_t mean_q,
        bool *crc_error, bool cts) {
    if (!samples || !out || !offset || count > 8192 || max_len < min_len ||
            (cts ? (max_len != 4) : (min_len < 3 || max_len > NFCB_DECODE_MAX_FRAME_BYTES)))
        return 0;
    unsigned total = cts ? etu_sample(max_len * 10 + 10) : etu_sample(12 + min_len * 10 + 10);
    unsigned longest = (cts ? total : etu_sample(12 + max_len * 10 + 10)) +
                       (max_len + 1) * MAX_GAP_SAMPLES;
    if (count < total)
        return 0;
    hf_iq_prepare();
    build_cosine();
    /* Reversing the oscillator conjugates the recovered Q axis: sin(x) is
     * cos(x - pi/2), and -sin(x) is cos(x + pi/2). */
    unsigned phase = 0, sine_offset = conjugate ? SUBCARRIER_QUARTER : 3 * SUBCARRIER_QUARTER;
    hf_iq_integral_i[0] = hf_iq_integral_q[0] = 0;
    unsigned pos = 0;
    for (size_t n = 0; n < count; n++) {
        unsigned sample = samples[n];
        int32_t i = ((int8_t)sample >> 4) * (1 << MEAN_SHIFT) - mean_i;
        int32_t q = ((int)((sample & 15u) ^ 8u) - 8) * (1 << MEAN_SHIFT) - mean_q;
        unsigned sine = phase + sine_offset;
        if (sine >= SUBCARRIER_PERIOD) sine -= SUBCARRIER_PERIOD;
        int32_t c = hf_iq_cosine[phase], s = hf_iq_cosine[sine];
        const int32_t round = 1 << (MIX_SHIFT - 1);
        hf_iq_integral_i[n + 1] = (uint16_t)(hf_iq_integral_i[n] + ((i * c + q * s + round) >> MIX_SHIFT));
        hf_iq_integral_q[n + 1] = (uint16_t)(hf_iq_integral_q[n] + ((q * c - i * s + round) >> MIX_SHIFT));
        phase += SUBCARRIER_STEP;
        if (phase >= SUBCARRIER_PERIOD) phase -= SUBCARRIER_PERIOD;
        for (; pos + longest <= n + 1; pos++) {
            size_t len = cts ? (try_frame_cts(pos, n + 1, max_len, out, crc_error) ? max_len : 0)
                             : try_frame(pos, n + 1, min_len, max_len, out, crc_error);
            if (len) {
                *offset = pos;
                return len;
            }
        }
    }
    /* Frames near the end of the capture. */
    for (; pos + total <= count; pos++) {
        size_t len = cts ? (try_frame_cts(pos, count, max_len, out, crc_error) ? max_len : 0)
                         : try_frame(pos, count, min_len, max_len, out, crc_error);
        if (len) {
            *offset = pos;
            return len;
        }
    }
    return 0;
}

bool nfcb_decode_iq(const uint8_t *samples, size_t count, size_t expected,
                    uint8_t *out, unsigned *offset) {
    return nfcb_decode_iq_checked(samples, count, expected, out, offset, NULL);
}

static size_t decode_checked_core(const uint8_t *samples, size_t count, size_t min_len,
        size_t max_len, uint8_t *out, unsigned *offset, bool *crc_error, bool cts) {
    if (!samples || !count || count > 8192) return 0;
    int32_t sum_i = 0, sum_q = 0;
    for (size_t n = 0; n < count; n++) {
        unsigned sample = samples[n];
        sum_i += (int8_t)sample >> 4;
        sum_q += (int)((sample & 15u) ^ 8u) - 8;
    }
    int32_t mean_i = mean_q10(sum_i, count), mean_q = mean_q10(sum_q, count);
    size_t len = decode_iq(samples, count, min_len, max_len, out, offset, conjugate_first,
                           mean_i, mean_q, crc_error, cts);
    if (len) return len;
    len = decode_iq(samples, count, min_len, max_len, out, offset, !conjugate_first,
                    mean_i, mean_q, crc_error, cts);
    if (len) conjugate_first = !conjugate_first;
    return len;
}

bool nfcb_decode_iq_checked(const uint8_t *samples, size_t count, size_t expected,
        uint8_t *out, unsigned *offset, bool *crc_error) {
    return decode_checked_core(samples, count, expected, expected, out, offset, crc_error, false) != 0;
}

size_t nfcb_decode_iq_var(const uint8_t *samples, size_t count, size_t min_len, size_t max_len,
        uint8_t *out, unsigned *offset, bool *crc_error) {
    return decode_checked_core(samples, count, min_len, max_len, out, offset, crc_error, false);
}

/* CTS (ASK C-ticket) reply decode: 4 bytes (2 data + 2 CRC-B), no SOF/EOF. */
bool nfcb_decode_cts(const uint8_t *samples, size_t count, uint8_t *out, unsigned *offset) {
    bool crc_error = false;
    return decode_checked_core(samples, count, 4, 4, out, offset, &crc_error, true) != 0;
}
