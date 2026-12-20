#include <string.h>

#include "bsp_delay.h"
#include "bsp_wdt.h"
#include "bsp_time.h"
#include "circular_buffer.h"
#include "utils/pskdemod.h"
#include "lf_125khz_radio.h"
#include "lf_reader_main.h"
#include "protocols/protocols.h"

#define NRF_LOG_MODULE_NAME lf_psk_reader
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();

static circular_buffer cb;

static void saadc_cb(nrf_saadc_value_t *vals, size_t size) {
    for (size_t i = 0; i < size; i++) {
        nrf_saadc_value_t val = vals[i];
        if (!cb_push_back(&cb, &val)) {
            return;
        }
    }
}

bool psk_generic_read(const protocol *p, uint8_t *data, uint32_t timeout_ms, bool hi_rate) {
    void *codec = p->alloc();
    if (!codec) {
        NRF_LOG_ERROR("PSK: alloc failed");
        return false;
    }
    p->decoder.start(codec, 0);

    start_lf_125khz_radio();
    // T55XX POR + antenna settle. 10ms was enough from a cold/idle field
    // (standalone command), but inside lf_search's sweep this runs back-to-
    // back with other protocols at machine speed, with the field having just
    // been switched off milliseconds earlier. PSK1 phase correlation is far
    // more sensitive to residual antenna ringing from that than an ASK/FSK
    // envelope decoder is, so give it more margin.
    bsp_delay_ms(40);
    // Static sample pool, like the FSK readers: the heap grows into free RAM
    // and a feature-heavy build can leave < this buffer free, so malloc here
    // failed. PSK reads run one at a time, so the shared pool is safe.
    cb_init_static(&cb, psk_shared_samples, PSK_SHARED_BUF_SIZE, sizeof(uint16_t));
    if (hi_rate) {
        lf_125khz_radio_saadc166_enable(saadc_cb);  // 166.67 kHz for PSK1 fc/2
    } else {
        lf_125khz_radio_saadc_enable(saadc_cb);     // 125 kHz (carrier-locked)
    }

    bool ok = false;
    autotimer *p_at = bsp_obtain_timer(0);
    while (!ok && NO_TIMEOUT_1MS(p_at, timeout_ms)) {
        uint16_t val = 0;
        while (!ok && NO_TIMEOUT_1MS(p_at, timeout_ms) && cb_pop_front(&cb, &val)) {
            if (p->decoder.feed(codec, val)) {
                memcpy(data, p->get_data(codec), p->data_size);
                ok = true;
                break;
            }
        }
        bsp_wdt_feed();
    }

    NRF_LOG_INFO("PSK: exit ok=%d", ok);

    bsp_return_timer(p_at);
    stop_lf_125khz_radio();
    if (hi_rate) {
        lf_125khz_radio_saadc166_disable();
    } else {
        lf_125khz_radio_saadc_disable();
    }
    cb_free(&cb);

    p->free(codec);
    return ok;
}
