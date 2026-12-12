#include <stdio.h>

#include "bsp_delay.h"
#include "bsp_time.h"
#include "circular_buffer.h"
#include "lf_125khz_radio.h"
#include "lf_reader_data.h"
#include "lf_reader_main.h"
#include "nrfx_saadc.h"
#include "protocols/hidprox.h"
#include "time.h"
#include "rfid_main.h"

#define NRF_LOG_MODULE_NAME lf_read
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();

#define HIDPROX_BUFFER_SIZE (3072)  // 6 KB; the whole heap is ~9 KB

/* fsk_feed groups raw samples into fixed 50-sample windows counted from
 * whichever sample happens to arrive first after start_lf_125khz_radio();
 * that grid never resyncs itself. If the tag's real bit edges don't fall on
 * it, every window straddles two symbols for the rest of this read, even
 * though the tag and the signal are fine. One full HID cycle is 8 SOF-search
 * bits + 44 data bits x2 FSK symbols/bit = 96 symbols x 50 samples. If no
 * lock lands within that many samples, the phase (not the signal) is the
 * problem: drop one extra raw sample to shift the grid and try again. */
#define HIDPROX_RESYNC_SAMPLES (96 * 50)

static circular_buffer cb;

// saadc irq is used to sample ANT GPIO.
static void saadc_cb(nrf_saadc_value_t *vals, size_t size) {
    for (int i = 0; i < size; i++) {
        nrf_saadc_value_t val = vals[i];
        if (!cb_push_back(&cb, &val)) {
            return;
        }
    }
}

static void init_hidprox_hw(void) {
    lf_125khz_radio_saadc_enable(saadc_cb);
}

static void uninit_hidprox_hw(void) {
    lf_125khz_radio_saadc_disable();
}

bool hidprox_read(uint8_t *data, uint8_t format_hint, uint32_t timeout_ms) {
    void *codec = hidprox.alloc();
    if (!codec) {
        NRF_LOG_ERROR("HID: alloc failed");
        return false;
    }
    hidprox.decoder.start(codec, format_hint);

    if (!cb_init(&cb, HIDPROX_BUFFER_SIZE, sizeof(uint16_t))) {
        NRF_LOG_ERROR("HID: cb_init failed (heap exhaustion)");
        hidprox.free(codec);
        return false;
    }
    init_hidprox_hw();
    start_lf_125khz_radio();

    bool ok = false;
    uint32_t since_resync = 0;
    autotimer *p_at = bsp_obtain_timer(0);
    while (!ok && NO_TIMEOUT_1MS(p_at, timeout_ms)) {
        uint16_t val = 0;
        while (!ok && NO_TIMEOUT_1MS(p_at, timeout_ms) && cb_pop_front(&cb, &val)) {
            if (hidprox.decoder.feed(codec, val)) {
                memcpy(data, hidprox.get_data(codec), hidprox.data_size);
                ok = true;
                break;
            }
            /* Only discard while still hunting for SOF. Once SOF has matched,
             * a frame is in progress and this same shift would corrupt it
             * instead of fixing anything -- that regression is why a card
             * that read fine before this resync was added stopped reading
             * after: the first attempt landed on a frame that needed more
             * than HIDPROX_RESYNC_SAMPLES to finish, and the discard fired
             * mid-frame. */
            if (((hidprox_codec *)codec)->state == STATE_SOF) {
                if (++since_resync >= HIDPROX_RESYNC_SAMPLES) {
                    since_resync = 0;
                    (void)cb_pop_front(&cb, &val);   /* shifts the window grid by one sample */
                }
            } else {
                since_resync = 0;
            }
        }
    }

    bsp_return_timer(p_at);
    stop_lf_125khz_radio();
    uninit_hidprox_hw();
    cb_free(&cb);

    hidprox.free(codec);
    return ok;
}
