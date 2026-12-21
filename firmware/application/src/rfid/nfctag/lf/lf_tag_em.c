#include "lf_tag_em.h"

#include <stdint.h>

#include "bsp_delay.h"
#include "fds_util.h"
#include "interactive/lf_ia.h"
#include "interactive/lf_ia_hitag2.h"
#include "lf_hitag2_data.h"
#include "nrf_gpio.h"
#include "nrf_soc.h"
#include "nrfx_lpcomp.h"
#include "nrfx_pwm.h"
#include "protocols/em410x.h"
#include "protocols/fdxb.h"
#include "protocols/hidprox.h"
#include "protocols/indala.h"
#include "protocols/idteck.h"
#include "protocols/ioprox.h"
#include "protocols/jablotron.h"
#include "protocols/pac.h"
#include "protocols/pyramid.h"
#include "protocols/paradox.h"
#include "protocols/viking.h"
#include "settings.h"
#include "syssleep.h"
#include "tag_emulation.h"
#include "tag_persistence.h"

#define NRF_LOG_MODULE_NAME tag_em410x
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();

#define ANT_NO_MOD() nrf_gpio_pin_clear(LF_MOD)

// Whether the USB light effect is allowed to enable
extern bool g_usb_led_marquee_enable;

// Whether it is currently in the low -frequency card number of broadcasting
static volatile bool m_is_lf_emulating = false;
// Cache tag type
static tag_specific_type_t m_tag_type = TAG_TYPE_UNDEFINED;

// The interactive engine, instead of the broadcast, owns the PWM while sense is enabled.
static bool m_ia_active = false;

// The pwm to broadcast modulated card id
const nrfx_pwm_t m_broadcast = NRFX_PWM_INSTANCE(0);
const nrf_pwm_sequence_t *m_pwm_seq = NULL;

static void pwm_init(void);
// PWM base clock currently programmed (set by pwm_init)
static nrf_pwm_clk_t m_pwm_base_clock = NRF_PWM_CLK_125kHz;

static nrf_pwm_clk_t pwm_base_for_type(tag_specific_type_t type) {
    return IS_1MHZ_BASE_TYPE(type) ? NRF_PWM_CLK_1MHz : NRF_PWM_CLK_125kHz;
}

// The slot type can change while sensing is armed (hw slot type, econfig); re-init
// the PWM when the loaded type needs a different base clock. Call only while the
// PWM is stopped.
static void lf_pwm_sync_base_clock(void) {
    if (m_pwm_base_clock != pwm_base_for_type(m_tag_type)) {
        nrfx_pwm_uninit(&m_broadcast);
        pwm_init();
    }
}

static void lf_field_lost(void) {
    // Open the incident interruption, so that the next event can be in and out normally
    g_is_tag_emulating = false;  // Reset the flag in the emulation
    m_is_lf_emulating = false;
    TAG_FIELD_LED_OFF()  // Make sure the indicator light of the LF field status
    // Re-arm LPCOMP so the next field appearance triggers lpcomp_event_handler.
    NRF_LPCOMP->INTENSET = LPCOMP_INTENSET_UP_Msk;
    // call sleep_timer_start *after* unsetting g_is_tag_emulating
    sleep_timer_start(SLEEP_DELAY_MS_FIELD_125KHZ_LOST);  // Start the timer to enter the sleep
    NRF_LOG_INFO("LF FIELD LOST");
}

// The interactive engine (lf_ia_engine.c) has no PWM/EVT_STOPPED hook, so
// its own field-loss path can't reach lf_field_lost() directly (static,
// and m_is_lf_emulating is file-local). Without this, m_is_lf_emulating
// stayed stuck true past the end of an interactive session, so
// lpcomp_event_handler() short-circuited on every later LPCOMP UP event
// and the tag never responded to a second reader approach in the same boot.
void lf_tag_em_ia_field_lost(void) {
    lf_field_lost();
}

/**
 * @brief Judge field status
 */
bool is_lf_field_exists(void) {
    nrfx_lpcomp_enable();
    bsp_delay_us(30);  // Display for a period of time and sampling to avoid misjudgment
    nrf_lpcomp_task_trigger(NRF_LPCOMP_TASK_SAMPLE);
    return nrf_lpcomp_result_get() == 1;  // Determine the sampling results of the LF field status
}

/**
 * @brief LPCOMP event handler is called when LPCOMP detects voltage drop.
 *
 * This function is called from interrupt context so it is very important
 * to return quickly. Don't put busy loops or any other CPU intensive actions here.
 * It is also not allowed to call soft device functions from it (if LPCOMP IRQ
 * priority is set to APP_IRQ_PRIORITY_HIGH).
 */
static void lpcomp_event_handler(nrf_lpcomp_event_t event) {
    // Only when the lf-frequency emulation is not launched, and the analog card is started
    if (m_is_lf_emulating || event != NRF_LPCOMP_EVENT_UP) {
        return;
    }

    sleep_timer_stop();  // turn off dormant delay
    // Disable LPCOMP during emulation — LF_RSSI fluctuates during load
    // modulation and would trigger spurious DOWN events with DETECT_CROSS.
    // Field-loss is checked periodically via EVT_END_SEQ0 in pwm_handler.
    nrfx_lpcomp_disable();

    // set the emulation status logo bit
    m_is_lf_emulating = true;
    g_is_tag_emulating = true;
    // turn off USB light effect when emulating cards
    g_usb_led_marquee_enable = false;

    // LED status update
    set_slot_light_color(RGB_BLUE);
    TAG_FIELD_LED_ON()

    if (m_ia_active) {
        lf_ia_field_detected();
        NRF_LOG_INFO("LF FIELD DETECTED, interactive");
        return;
    }

    // Play a finite burst then stop — field check happens in EVT_STOPPED after
    // PWM has fully released LF_MOD, so ANT_NO_MOD() and the settle delay are
    // effective. NRFX_PWM_FLAG_LOOP kept the pin owned by the peripheral,
    // making the field check always read "present" due to self-drive on LF_RSSI.
    lf_pwm_sync_base_clock();
    nrfx_pwm_simple_playback(&m_broadcast, m_pwm_seq, 10, NRFX_PWM_FLAG_STOP);

    NRF_LOG_INFO("LF FIELD DETECTED");
}

static void lpcomp_init(void) {
    nrfx_lpcomp_config_t cfg = NRFX_LPCOMP_DEFAULT_CONFIG;
    cfg.input = LF_RSSI;
    cfg.hal.reference = NRF_LPCOMP_REF_SUPPLY_1_16;
    cfg.hal.detection = NRF_LPCOMP_DETECT_UP;
    cfg.hal.hyst = NRF_LPCOMP_HYST_50mV;

    ret_code_t err_code = nrfx_lpcomp_init(&cfg, lpcomp_event_handler);
    APP_ERROR_CHECK(err_code);
}

static void pwm_handler(nrfx_pwm_evt_type_t event_type) {
    if (event_type != NRFX_PWM_EVT_STOPPED) {
        return;
    }
    // PWM has fully stopped — LF_MOD is released back to GPIO.
    // Now ANT_NO_MOD() and the settle delay are effective.
    ANT_NO_MOD();
    bsp_delay_ms(2);  // let peak detector drain: ~2 ms time constant on LF_RSSI
    if (is_lf_field_exists()) {
        // Field still present — play another finite burst then check again.
        lf_pwm_sync_base_clock();
        nrfx_pwm_simple_playback(&m_broadcast, m_pwm_seq, 10, NRFX_PWM_FLAG_STOP);
    } else {
        // Field gone — clean up.
        lf_field_lost();
    }
}

static void pwm_init(void) {
    nrfx_pwm_config_t cfg = NRFX_PWM_DEFAULT_CONFIG;
    cfg.output_pins[0] = LF_MOD;
    for (uint8_t i = 1; i < NRF_PWM_CHANNEL_COUNT; i++) {
        cfg.output_pins[i] = NRFX_PWM_PIN_NOT_USED;
    }
    cfg.irq_priority = APP_IRQ_PRIORITY_LOW;
    // Base clock depends on the currently-loaded tag type. Legacy ASK/FSK
    // protocols (EM410x, HID, ioProx, Viking, PAC) use 125kHz base so that
    // their hardcoded counter_top values (8-64 range) produce the correct
    // absolute timing. PSK1 protocols need finer resolution for the 16us
    // subcarrier period, so pwm_init uses 1MHz base with counter_top=16.
    // FDX-B (134.2kHz) also uses the 1MHz base.
    // See tag_base_type.h IS_1MHZ_BASE_TYPE for the list of qualifying types.
    cfg.base_clock = pwm_base_for_type(m_tag_type);
    m_pwm_base_clock = cfg.base_clock;
    cfg.count_mode = NRF_PWM_MODE_UP;
    cfg.load_mode = NRF_PWM_LOAD_WAVE_FORM;
    cfg.step_mode = NRF_PWM_STEP_AUTO;

    nrfx_err_t err_code = nrfx_pwm_init(&m_broadcast, &cfg, pwm_handler);
    APP_ERROR_CHECK(err_code);
}

static void lf_sense_enable(void) {
    // PWM bit timing divides HFCLK by a fixed ratio. On HFINT (64 MHz RC,
    // ±1.5% at 25°C after factory trim, wider over temperature) this gives a
    // chip-to-chip spread that NRZ readers — which see cumulative error across
    // runs of same-polarity bits with no intra-run resync — reject even when
    // Manchester/FSK readers don't. Holding HFXO brings the PWM clock to
    // ±40 ppm, which is also tight enough for differential PSK encodings
    // (e.g. IDTECK) where what the reader decodes are bit-to-bit phase
    // transitions, so absolute phase lock to the reader's carrier is not
    // required. The tag-mode antenna taps on this board are envelope-only,
    // which rules out coherent demodulation or phase-lock-based approaches,
    // but does not preclude the differential-phase encodings supported here.
    //
    // Paired release in lf_sense_disable(). SD reference-counts HFXO requests,
    // so this coexists with BLE. Both functions run from thread context
    // (tag_mode_enter/tag_emulation_sense_end) where SVCs are safe.
    sd_clock_hfclk_request();
    uint32_t hfclk_running = 0;
    while (!hfclk_running) {
        sd_clock_hfclk_is_running(&hfclk_running);
    }

    lpcomp_init();
    m_ia_active = lf_ia_get_module() != NULL;
    if (m_ia_active) {
        lf_ia_sense_enable();
    } else {
        pwm_init();  // use precise hardware pwm to broadcast card id
    }
    if (is_lf_field_exists()) {
        lpcomp_event_handler(NRF_LPCOMP_EVENT_UP);
    }
}

static void lf_sense_disable(void) {
    if (m_ia_active) {
        lf_ia_sense_disable();
        m_ia_active = false;
    } else {
        nrfx_pwm_uninit(&m_broadcast);
    }
    nrfx_lpcomp_uninit();
    m_pwm_seq = NULL;
    m_is_lf_emulating = false;
    sd_clock_hfclk_release();
}

static enum {
    LF_SENSE_STATE_NONE,
    LF_SENSE_STATE_DISABLE,
    LF_SENSE_STATE_ENABLE,
} m_lf_sense_state = LF_SENSE_STATE_NONE;

static uint16_t lf_em410x_id_size(tag_specific_type_t type) {
    return type == TAG_TYPE_EM410X_ELECTRA ? LF_EM410X_ELECTRA_TAG_ID_SIZE : LF_EM410X_TAG_ID_SIZE;
}

/**
 * @brief switchLfFieldInductionToEnableTheState
 */
void lf_tag_125khz_sense_switch(bool enable) {
    // init modulation PIN as output PIN
    nrf_gpio_cfg_output(LF_MOD);
    // turn off mod, otherwise its hard to judge RSSI
    ANT_NO_MOD();

    if ((m_lf_sense_state == LF_SENSE_STATE_NONE || m_lf_sense_state == LF_SENSE_STATE_DISABLE) && enable) {
        // switch from disable -> enable
        m_lf_sense_state = LF_SENSE_STATE_ENABLE;
        lf_sense_enable();
    } else if (m_lf_sense_state == LF_SENSE_STATE_ENABLE && !enable) {
        // switch from enable -> disable
        m_lf_sense_state = LF_SENSE_STATE_DISABLE;
        lf_sense_disable();
    }
}

/**
 * Scale every wave-form step's real-world duration by the stored LF crystal
 * trim (settings_get_lf_xtal_trim_ppm_x10(), see settings.h), so the whole
 * frame's total duration ends up right even though a single step's own
 * correction is far below one tick.
 *
 * A single ppm-scale correction per step, rounded independently, is NOT
 * enough: at 125 kHz PWM clock (8 us/tick) and a realistic ~100 ppm trim,
 * one EM410x half-bit (counter_top=64, 512 us) is only off by ~0.05 tick,
 * which every independent round() throws away -- the whole frame would come
 * out with zero correction applied. Instead this runs the usual
 * Bresenham/DDA-style error-accumulation: cum_target tracks the ideal
 * (fractional) cumulative tick position, cum_applied tracks what has
 * actually been emitted as whole ticks so far, and each step gets the
 * difference between the two -- so the sub-tick remainder a step couldn't
 * use carries forward instead of being discarded, and surfaces as a real
 * +-1 tick adjustment once it has accumulated enough across later steps.
 *
 * Every protocol modulator here encodes a step's duty as a fixed fraction
 * of its own counter_top (e.g. channel_0 = polarity | counter_top/2 for the
 * ASK/FSK protocols, same idea for the PSK ones); that fraction is
 * recomputed against each step's own (possibly adjusted) counter_top, so
 * the waveform shape stays correct even where a step's length changed.
 * Polarity (channel_0 bit 15) is preserved. A zero trim is a no-op: nothing
 * is rewritten, so a sequence built once stays stable across repeated
 * plays of the same load.
 *
 * Call exactly once per freshly-built sequence, right after a modulator()
 * call — never on every playback — scaling an already-scaled buffer again
 * would compound the error.
 */
static void lf_wave_form_apply_trim(const nrf_pwm_sequence_t *seq) {
    int16_t trim_x10 = settings_get_lf_xtal_trim_ppm_x10();
    if (trim_x10 == 0 || seq == NULL || seq->values.p_wave_form == NULL) {
        return;
    }
    double scale = 1.0 + ((double)trim_x10 / 10.0) / 1.0e6;
    // seq->values.p_wave_form is declared `const` for readers of the
    // sequence (the PWM peripheral, nrfx_pwm_simple_playback callers); the
    // backing array itself is a plain mutable static buffer that every
    // modulator() writes to directly, so rewriting it here through a
    // non-const view is the same kind of access those modulators already do.
    nrf_pwm_values_wave_form_t *values = (nrf_pwm_values_wave_form_t *)seq->values.p_wave_form;
    size_t count = seq->length / 4; // 4 x uint16 fields per wave-form entry
    double cum_target = 0.0;  // ideal fractional cumulative tick position
    double cum_applied = 0.0; // whole ticks actually emitted so far
    for (size_t i = 0; i < count; i++) {
        uint16_t top = values[i].counter_top;
        uint16_t pol = values[i].channel_0 & (uint16_t)(1U << 15);
        uint16_t mag = values[i].channel_0 & (uint16_t)0x7FFF;
        double duty_frac = (top > 0) ? ((double)mag / (double)top) : 0.5;

        cum_target += (double)top * scale;
        double new_cum_applied = (double)(int32_t)(cum_target + 0.5);
        double step_ticks = new_cum_applied - cum_applied;
        cum_applied = new_cum_applied;

        uint16_t new_top = (step_ticks >= 1.0) ? (uint16_t)step_ticks : 1;
        uint16_t new_mag = (uint16_t)((double)new_top * duty_frac + 0.5);
        values[i].counter_top = new_top;
        values[i].channel_0 = pol | new_mag;
    }
}

/** @brief lf card data loader
 * @param type     Refined tag type
 * @param buffer   Data buffer
 */
int lf_tag_data_loadcb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    // The interactive types replace the module in one step: the engine may be using the old one from an interrupt, so
    // it must never see NULL between the two.
    if (type == TAG_TYPE_HITAG2 && buffer->length >= LF_HITAG2_TAG_ID_SIZE) {
        m_tag_type = type;
        lf_ia_set_module(lf_ia_hitag2_load(buffer->buffer));
        NRF_LOG_INFO("load lf hitag2 data finish.");
        return LF_HITAG2_TAG_ID_SIZE;
    }
    lf_ia_set_module(NULL);

    // ensure buffer size is large enough for specific tag type,
    // so that tag data (e.g., card numbers) can be converted to corresponding pwm sequence here.
    if ((type == TAG_TYPE_EM410X || type == TAG_TYPE_EM410X_ELECTRA) && buffer->length >= lf_em410x_id_size(type)) {
        const protocol *p = type == TAG_TYPE_EM410X_ELECTRA ? &em410x_electra : &em410x_64;
        m_tag_type = type;
        void *codec = p->alloc();
        m_pwm_seq = p->modulator(codec, buffer->buffer);
        lf_wave_form_apply_trim(m_pwm_seq);
        p->free(codec);
        NRF_LOG_INFO("load lf em410x%s data finish.", type == TAG_TYPE_EM410X_ELECTRA ? " electra" : "");
        return lf_em410x_id_size(type);
    }

    if (type == TAG_TYPE_HID_PROX && buffer->length >= LF_HIDPROX_TAG_ID_SIZE) {
        m_tag_type = type;
        void *codec = hidprox.alloc();
        m_pwm_seq = hidprox.modulator(codec, buffer->buffer);
        lf_wave_form_apply_trim(m_pwm_seq);
        hidprox.free(codec);
        NRF_LOG_INFO("load lf hidprox data finish.");
        return LF_HIDPROX_TAG_ID_SIZE;
    }

    if (type == TAG_TYPE_INDALA && buffer->length >= LF_INDALA_TAG_ID_SIZE) {
        m_tag_type = type;
        void *codec = indala.alloc();
        m_pwm_seq = indala.modulator(codec, buffer->buffer);
        lf_wave_form_apply_trim(m_pwm_seq);
        indala.free(codec);
        NRF_LOG_INFO("load lf indala data finish.");
        return LF_INDALA_TAG_ID_SIZE;
    }

    if (type == TAG_TYPE_IOPROX && buffer->length >= LF_IOPROX_TAG_ID_SIZE) {
        m_tag_type = type;
        void *codec = ioprox.alloc();
        m_pwm_seq = ioprox.modulator(codec, buffer->buffer);
        lf_wave_form_apply_trim(m_pwm_seq);
        ioprox.free(codec);
        NRF_LOG_INFO("load lf ioprox data finish.");
        return LF_IOPROX_TAG_ID_SIZE;
    }

    if (type == TAG_TYPE_VIKING && buffer->length >= LF_VIKING_TAG_ID_SIZE) {
        m_tag_type = type;
        void *codec = viking.alloc();
        m_pwm_seq = viking.modulator(codec, buffer->buffer);
        lf_wave_form_apply_trim(m_pwm_seq);
        viking.free(codec);
        NRF_LOG_INFO("load lf viking data finish.");
        return LF_VIKING_TAG_ID_SIZE;
    }

    if (type == TAG_TYPE_PAC && buffer->length >= LF_PAC_TAG_ID_SIZE) {
        m_tag_type = type;
        void *codec = pac.alloc();
        m_pwm_seq = pac.modulator(codec, buffer->buffer);
        lf_wave_form_apply_trim(m_pwm_seq);
        pac.free(codec);
        NRF_LOG_INFO("load lf pac data finish.");
        return LF_PAC_TAG_ID_SIZE;
    }

    if (type == TAG_TYPE_JABLOTRON && buffer->length >= LF_JABLOTRON_TAG_ID_SIZE) {
        m_tag_type = type;
        void *codec = jablotron.alloc();
        m_pwm_seq = jablotron.modulator(codec, buffer->buffer);
        lf_wave_form_apply_trim(m_pwm_seq);
        jablotron.free(codec);
        NRF_LOG_INFO("load lf jablotron data finish.");
        return LF_JABLOTRON_TAG_ID_SIZE;
    }

    if (type == TAG_TYPE_FDXB && buffer->length >= LF_FDXB_TAG_ID_SIZE) {
        m_tag_type = type;
        void *codec = fdxb.alloc();
        m_pwm_seq = fdxb.modulator(codec, buffer->buffer);
        lf_wave_form_apply_trim(m_pwm_seq);
        fdxb.free(codec);
        NRF_LOG_INFO("load lf fdxb data finish.");
        return LF_FDXB_TAG_ID_SIZE;
    }

    if (type == TAG_TYPE_IDTECK && buffer->length >= LF_IDTECK_TAG_ID_SIZE) {
        m_tag_type = type;
        void *codec = idteck.alloc();
        m_pwm_seq = idteck.modulator(codec, buffer->buffer);
        lf_wave_form_apply_trim(m_pwm_seq);
        idteck.free(codec);
        NRF_LOG_INFO("load lf idteck data finish.");
        return LF_IDTECK_TAG_ID_SIZE;
    }

    if (type == TAG_TYPE_FARPOINTE_PYRAMID && buffer->length >= LF_PYRAMID_TAG_ID_SIZE) {
        m_tag_type = type;
        void *codec = pyramid.alloc();
        m_pwm_seq = pyramid.modulator(codec, buffer->buffer);
        lf_wave_form_apply_trim(m_pwm_seq);
        pyramid.free(codec);
        NRF_LOG_INFO("load lf pyramid data finish.");
        return LF_PYRAMID_TAG_ID_SIZE;
    }

    if (type == TAG_TYPE_PARADOX && buffer->length >= LF_PARADOX_TAG_ID_SIZE) {
        m_tag_type = type;
        void *codec = paradox.alloc();
        m_pwm_seq = paradox.modulator(codec, buffer->buffer);
        lf_wave_form_apply_trim(m_pwm_seq);
        paradox.free(codec);
        NRF_LOG_INFO("load lf paradox data finish.");
        return LF_PARADOX_TAG_ID_SIZE;
    }

    NRF_LOG_ERROR("no valid data exists in buffer for tag type: %d.", type);
    return 0;
}

/** @brief Id card deposit card number before callback
 * @param type      Refined tag type
 * @param buffer    Data buffer
 * @return The length of the data that needs to be saved is that it does not save when 0
 */
int lf_tag_em410x_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    // Make sure to load this tag before allowing saving
    // Just save the original card package directly
    if (m_tag_type == TAG_TYPE_EM410X) {
        return LF_EM410X_TAG_ID_SIZE;
    }
    if (m_tag_type == TAG_TYPE_EM410X_ELECTRA) {
        return LF_EM410X_ELECTRA_TAG_ID_SIZE;
    }
    return 0;
}

/** @brief Id card deposit card number before callback
 * @param type      Refined tag type
 * @param buffer    Data buffer
 * @return The length of the data that needs to be saved is that it does not save when 0
 */
int lf_tag_hidprox_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    // Make sure to load this tag before allowing saving
    // Just save the original card package directly
    return m_tag_type == TAG_TYPE_HID_PROX ? LF_HIDPROX_TAG_ID_SIZE : 0;
}

/** @brief Id card deposit card number before callback
 * @param type      Refined tag type
 * @param buffer    Data buffer
 * @return The length of the data that needs to be saved is that it does not save when 0
 */
int lf_tag_indala_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    // Make sure to load this tag before allowing saving
    // Just save the original card package directly
    return m_tag_type == TAG_TYPE_INDALA ? LF_INDALA_TAG_ID_SIZE : 0;
}

/** @brief Id card deposit card number before callback
 * @param type      Refined tag type
 * @param buffer    Data buffer
 * @return The length of the data that needs to be saved is that it does not save when 0
 */
int lf_tag_ioprox_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    // Make sure to load this tag before allowing saving
    // Just save the original card package directly
    return m_tag_type == TAG_TYPE_IOPROX ? LF_IOPROX_TAG_ID_SIZE : 0;
}

/** @brief Id card deposit card number before callback
 * @param type      Refined tag type
 * @param buffer    Data buffer
 * @return The length of the data that needs to be saved is that it does not save when 0
 */
int lf_tag_viking_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    // Make sure to load this tag before allowing saving
    // Just save the original card package directly
    return m_tag_type == TAG_TYPE_VIKING ? LF_VIKING_TAG_ID_SIZE : 0;
}

bool lf_tag_data_factory(uint8_t slot, tag_specific_type_t tag_type, uint8_t *tag_id, uint16_t length) {
    // write data to flash
    tag_sense_type_t sense_type = get_sense_type_from_tag_type(tag_type);
    fds_slot_record_map_t map_info;  // Get the special card slot FDS record information
    get_fds_map_by_slot_sense_type_for_dump(slot, sense_type, &map_info);
    // Call the blocked FDS to write the function, and write the data of the specified field type of the card slot into the Flash
    bool ret = fds_write_sync(map_info.id, map_info.key, length, (uint8_t *)tag_id);
    if (ret) {
        NRF_LOG_INFO("Factory slot data success.");
    } else {
        NRF_LOG_ERROR("Factory slot data error.");
    }
    return ret;
}

/** @brief Id card deposit card number before callback
 * @param slot      Card slot number
 * @param tag_type  Refined tag type
 * @return Whether the format is successful, if the formatting is successful, it will return to True, otherwise False will be returned
 */
bool lf_tag_em410x_data_factory(uint8_t slot, tag_specific_type_t tag_type) {
    static const uint8_t tag_id_base[LF_EM410X_TAG_ID_SIZE] = {0xDE, 0xAD, 0xBE, 0xEF, 0x88};
    static const uint8_t tag_id_electra[LF_EM410X_ELECTRA_TAG_ID_SIZE] = {0xDE, 0xAD, 0xBE, 0xEF, 0x88,
                                                                          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
                                                                         };

    switch (tag_type) {
        case TAG_TYPE_EM410X_ELECTRA:
            return lf_tag_data_factory(slot, tag_type, (uint8_t *)tag_id_electra, sizeof(tag_id_electra));
        case TAG_TYPE_EM410X:
            return lf_tag_data_factory(slot, tag_type, (uint8_t *)tag_id_base, sizeof(tag_id_base));
        default:
            return false;
    }
}

/** @brief Id card deposit card number before callback
 * @param slot      Card slot number
 * @param tag_type  Refined tag type
 * @return Whether the format is successful, if the formatting is successful, it will return to True, otherwise False will be returned
 */
bool lf_tag_hidprox_data_factory(uint8_t slot, tag_specific_type_t tag_type) {
    // default id, must to align(4), more word...
    uint8_t tag_id[13] = {0x01, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x51, 0x45, 0x00, 0x00, 0x00};
    return lf_tag_data_factory(slot, tag_type, tag_id, sizeof(tag_id));
}

/** @brief Id card deposit card number before callback
 * @param slot      Card slot number
 * @param tag_type  Refined tag type
 * @return Whether the format is successful, if the formatting is successful, it will return to True, otherwise False will be returned
 */
bool lf_tag_indala_data_factory(uint8_t slot, tag_specific_type_t tag_type) {
    // default id, same raw 8-byte layout as 'lf indala write'/scan
    uint8_t tag_id[LF_INDALA_TAG_ID_SIZE] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x00};
    return lf_tag_data_factory(slot, tag_type, tag_id, sizeof(tag_id));
}

/** @brief Id card deposit card number before callback
 * @param slot      Card slot number
 * @param tag_type  Refined tag type
 * @return Whether the format is successful, if the formatting is successful, it will return to True, otherwise False will be returned
 */
bool lf_tag_ioprox_data_factory(uint8_t slot, tag_specific_type_t tag_type) {
    uint8_t tag_id[16] = {
        0x01, 0xAA, 0x30, 0x39, 0x00, 0x78, 0x6A, 0xA0, 0x33, 0x09, 0xCF, 0xEF, 0x00, 0x00, 0x00, 0x00
    };
    return lf_tag_data_factory(slot, tag_type, tag_id, sizeof(tag_id));
}

/** @brief Id card deposit card number before callback
 * @param slot      Card slot number
 * @param tag_type  Refined tag type
 * @return Whether the format is successful, if the formatting is successful, it will return to True, otherwise False will be returned
 */
bool lf_tag_viking_data_factory(uint8_t slot, tag_specific_type_t tag_type) {
    // default id
    uint8_t tag_id[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    return lf_tag_data_factory(slot, tag_type, tag_id, sizeof(tag_id));
}

int lf_tag_pac_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    return m_tag_type == TAG_TYPE_PAC ? LF_PAC_TAG_ID_SIZE : 0;
}

bool lf_tag_pac_data_factory(uint8_t slot, tag_specific_type_t tag_type) {
    // default id: 8 ASCII bytes
    uint8_t tag_id[8] = {'C', 'A', 'R', 'D', '0', '0', '0', '1'};
    return lf_tag_data_factory(slot, tag_type, tag_id, sizeof(tag_id));
}

int lf_tag_jablotron_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    return m_tag_type == TAG_TYPE_JABLOTRON ? LF_JABLOTRON_TAG_ID_SIZE : 0;
}

bool lf_tag_jablotron_data_factory(uint8_t slot, tag_specific_type_t tag_type) {
    // default id: 5 bytes (top bit must be 0)
    uint8_t tag_id[5] = {0x01, 0xB6, 0x69, 0x00, 0x00};
    return lf_tag_data_factory(slot, tag_type, tag_id, sizeof(tag_id));
}

int lf_tag_fdxb_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    return m_tag_type == TAG_TYPE_FDXB ? LF_FDXB_TAG_ID_SIZE : 0;
}

bool lf_tag_fdxb_data_factory(uint8_t slot, tag_specific_type_t tag_type) {
    // default frame: country 999 (ISO 11784 test code), national ID 1, animal flag, CRC-16 in bytes 8-9
    uint8_t tag_id[LF_FDXB_TAG_ID_SIZE] = {
        0x01, 0x00, 0x00, 0x00, 0xC0, 0xF9, 0x00, 0x80, 0x44, 0x2E, 0x00, 0x00, 0x00,
    };
    return lf_tag_data_factory(slot, tag_type, tag_id, sizeof(tag_id));
}

/** @brief IDTECK data save callback. */
int lf_tag_idteck_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    return m_tag_type == TAG_TYPE_IDTECK ? LF_IDTECK_TAG_ID_SIZE : 0;
}

/** @brief IDTECK default frame: preamble "IDTK" + 32-bit placeholder card data. */
bool lf_tag_idteck_data_factory(uint8_t slot, tag_specific_type_t tag_type) {
    uint8_t tag_id[LF_IDTECK_TAG_ID_SIZE] = {
        0x49, 0x44, 0x54, 0x4B,   // "IDTK" preamble (MSB first)
        0xDE, 0xAD, 0xBE, 0xEF,   // default card data
    };
    return lf_tag_data_factory(slot, tag_type, tag_id, sizeof(tag_id));
}

/** @brief Pyramid data save callback. */
int lf_tag_pyramid_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    return m_tag_type == TAG_TYPE_FARPOINTE_PYRAMID ? LF_PYRAMID_TAG_ID_SIZE : 0;
}

/** @brief Pyramid default frame: full 128-bit on-air frame, replayed verbatim. */
bool lf_tag_pyramid_data_factory(uint8_t slot, tag_specific_type_t tag_type) {
    // A valid 26-bit Pyramid frame (preamble + Wiegand + parity + CRC-8/Maxim).
    uint8_t tag_id[LF_PYRAMID_TAG_ID_SIZE] = {
        0x00, 0x01, 0x01, 0x4A, 0x3E, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x4A, 0xE3, 0x5E, 0x7F, 0x4F,
    };
    return lf_tag_data_factory(slot, tag_type, tag_id, sizeof(tag_id));
}

/** @brief Paradox data save callback. */
int lf_tag_paradox_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    return m_tag_type == TAG_TYPE_PARADOX ? LF_PARADOX_TAG_ID_SIZE : 0;
}

/** @brief Paradox default data. */
bool lf_tag_paradox_data_factory(uint8_t slot, tag_specific_type_t tag_type) {
    static const uint8_t tag_id[LF_PARADOX_TAG_ID_SIZE] = {
        0x00, 0x00, 0x40, 0x00, 0x7A, 0xF0
    };
    return lf_tag_data_factory(slot, tag_type, (uint8_t *)tag_id, sizeof(tag_id));
}

/** @brief Hitag2 data save callback. */
int lf_tag_hitag2_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    return m_tag_type == TAG_TYPE_HITAG2 ? LF_HITAG2_TAG_ID_SIZE : 0;
}

/** @brief Hitag2 default frame: UID DE AD BE EF, password mode, no crypto. */
bool lf_tag_hitag2_data_factory(uint8_t slot, tag_specific_type_t tag_type) {
    // Default: UID DE AD BE EF, password 00000000, password-mode config
    // (crypto bit clear), tag password 00000000, user pages zeroed.
    uint8_t pages[HITAG2_NUM_PAGES][HITAG2_PAGE_SIZE] = {
        {0xDE, 0xAD, 0xBE, 0xEF},
        {0x00, 0x00, 0x00, 0x00},
        {0x00, 0x00, 0x00, 0x00},
        {0x06, 0x00, 0x00, 0x00},
    };
    return lf_tag_data_factory(slot, tag_type, (uint8_t *)pages, sizeof(pages));
}
