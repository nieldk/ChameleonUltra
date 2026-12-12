#include "lf_reader_generic.h"
#include "lf_reader_data.h"

#include "bsp_delay.h"
#include "bsp_wdt.h"
#include "bsp_time.h"
#include "circular_buffer.h"
#include "lf_125khz_radio.h"
#include "lf_reader_data.h"
#include "protocols/protocols.h"

#define NRF_LOG_MODULE_NAME lfgeneric
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();

/* The SAADC callback delivers a whole DMA buffer at once, larger than any
 * staging FIFO here, so it writes straight into the caller's buffer. */
static uint8_t *s_out;
static size_t s_max;
static volatile size_t s_len;

static void saadc_cb(nrf_saadc_value_t *vals, size_t size) {
    for (size_t i = 0; i < size && s_len < s_max; i++) {
        uint16_t val = (uint16_t)vals[i] >> 5;
        s_out[s_len++] = val > 0xff ? 0xff : (uint8_t)val;
    }
}

static void init_saadc_hw(void) {
    lf_125khz_radio_saadc_enable(saadc_cb);
}

static void uninit_saadc_hw(void) {
    lf_125khz_radio_saadc_disable();
}

/* TIMER3-triggered 166.67kHz capture: completely decoupled from the local
 * carrier PWM (see lf_125khz_radio.c). Used for passive=true captures below,
 * since the normal path's SAADC trigger is a PPI event wired to the local
 * PWM's own period-end -- if that PWM never starts (field off), there is no
 * trigger source at all and nothing gets sampled. This path samples
 * regardless of whether this device's own field is running. */
static void init_saadc_hw_passive(void) {
    lf_125khz_radio_saadc166_enable(saadc_cb);
}

static void uninit_saadc_hw_passive(void) {
    lf_125khz_radio_saadc166_disable();
}

// passive: TIMER3 166.67 kHz sampling; otherwise 125 kHz, triggered by the carrier PWM.
static bool raw_read_core(uint8_t *data, size_t maxlen, uint32_t timeout_ms, size_t *outlen,
                          bool manage_field, bool passive) {
    *outlen = 0;
    s_out = data;
    s_max = maxlen;
    s_len = 0;

    if (passive) {
        init_saadc_hw_passive();
    } else {
        init_saadc_hw();
    }
    if (manage_field) {
        start_lf_125khz_radio();

        /* Wait for antenna to settle before capturing.
         * The LC circuit rings for ~400µs on field startup, then takes
         * another ~800µs to reach steady state. Skip 2ms to be safe. */
        bsp_delay_ms(2);
    }

    autotimer *p_at = bsp_obtain_timer(0);
    while (NO_TIMEOUT_1MS(p_at, timeout_ms) && s_len < maxlen) {
        bsp_wdt_feed();  /* prevent watchdog reset during long captures */
    }

    bsp_return_timer(p_at);
    if (manage_field) {
        stop_lf_125khz_radio();
    }
    if (passive) {
        uninit_saadc_hw_passive();
    } else {
        uninit_saadc_hw();
    }
    *outlen = s_len;

    return true;
}

bool raw_read_to_buffer_ex(uint8_t *data, size_t maxlen, uint32_t timeout_ms, size_t *outlen, bool manage_field) {
    // Field off (!manage_field) needs the independent 166.67 kHz sample clock.
    return raw_read_core(data, maxlen, timeout_ms, outlen, manage_field, !manage_field);
}

bool raw_read_to_buffer_field_on(uint8_t *data, size_t maxlen, uint32_t timeout_ms, size_t *outlen) {
    // Caller already runs the field: keep the 125 kHz carrier-synchronous sampling.
    return raw_read_core(data, maxlen, timeout_ms, outlen, false, false);
}

bool raw_read_to_buffer(uint8_t *data, size_t maxlen, uint32_t timeout_ms, size_t *outlen) {
    /* Field-managed variant: powers the field up/down around the capture. */
    return raw_read_to_buffer_ex(data, maxlen, timeout_ms, outlen, true);
}
