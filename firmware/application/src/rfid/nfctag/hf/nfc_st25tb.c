/* SPDX-License-Identifier: GPL-3.0-only */
/* ST25TB512-AT emulation glue: slot persistence and field-sense/service hooks.
 * Ported from SecLabz/ChameleonUnleashed (rfid/nfctag/hf/nfc_st25tb.c). The
 * button-priority and LED hooks that fork adds for its Cardputer target are
 * dropped; this fork has no equivalent and emulation works without them. */
#include "nfc_st25tb.h"

#include "fds_util.h"
#include "st25tb/model.h"
#include "tag_persistence.h"
#include "rfid_main.h"
#include "nrfx_nfct.h"
#include "syssleep.h"
#include "app_timer.h"
#include <string.h>

#define ST25TB_RECORD_SIZE 80u

extern volatile bool g_usb_led_marquee_enable;
static bool sensing;
static bool watching;
static volatile bool field_active;
static uint32_t last_window;

static void field_event(nrfx_nfct_evt_t const *event) {
    if (event->evt_id != NRFX_NFCT_EVT_FIELD_DETECTED) {
        return;
    }
    field_active = true;
    sleep_timer_stop();
    g_is_tag_emulating = true;
    g_usb_led_marquee_enable = false;
}

static void watch_field(void) {
    if (watching || !sensing) {
        return;
    }
    nrf_gpio_cfg_output(HF_ANT_SEL);
    nrf_gpio_pin_set(HF_ANT_SEL);
    nrfx_nfct_config_t config = {.rxtx_int_mask = 0, .cb = field_event};
    if (nrfx_nfct_init(&config) != NRFX_SUCCESS) {
        return;
    }
    nrfx_nfct_autocolres_disable();
    nrfx_nfct_enable();
    watching = true;
}

int nfc_st25tb_data_loadcb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    if (type != TAG_TYPE_ST25TB512_AT || buffer->length < ST25TB_RECORD_SIZE || buffer->buffer[77] ||
        buffer->buffer[78] || buffer->buffer[79] || !st25tb_load(buffer->buffer)) {
        st25tb_unload();
        return 0;
    }
    return ST25TB_RECORD_SIZE;
}

int nfc_st25tb_data_savecb(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    if (type != TAG_TYPE_ST25TB512_AT || buffer->length < ST25TB_RECORD_SIZE || !st25tb_save(buffer->buffer)) {
        return 0;
    }
    memset(buffer->buffer + ST25TB_IMAGE_SIZE, 0, ST25TB_RECORD_SIZE - ST25TB_IMAGE_SIZE);
    return ST25TB_RECORD_SIZE;
}

bool nfc_st25tb_data_factory(uint8_t slot, tag_specific_type_t type) {
    if (type != TAG_TYPE_ST25TB512_AT) {
        return false;
    }
    uint8_t image[ST25TB_RECORD_SIZE] = {0};
    image[5] = 0x33;
    image[6] = 0x02;
    image[7] = 0xd0;
    fds_slot_record_map_t map;
    get_fds_map_by_slot_sense_type_for_dump(slot, TAG_SENSE_HF, &map);
    return fds_write_sync(map.id, map.key, sizeof(image), image);
}

bool nfc_st25tb_set_image(const uint8_t data[ST25TB_IMAGE_SIZE]) {
    uint8_t slot = tag_emulation_get_slot();
    tag_slot_specific_type_t types;
    tag_emulation_get_specific_types_by_slot(slot, &types);
    if (types.tag_hf != TAG_TYPE_ST25TB512_AT || !data || data[5] != 0x33 || data[6] != 0x02 || data[7] != 0xd0) {
        return false;
    }

    tag_data_buffer_t *buffer = get_buffer_by_tag_type(types.tag_hf);
    if (!buffer || buffer->length < ST25TB_RECORD_SIZE) {
        return false;
    }

    uint8_t record[ST25TB_RECORD_SIZE] = {0};
    memcpy(record, data, ST25TB_IMAGE_SIZE);
    fds_slot_record_map_t map;
    get_fds_map_by_slot_sense_type_for_dump(slot, TAG_SENSE_HF, &map);
    bool was_sensing = sensing;
    nfc_st25tb_sense_switch(false);
    if (!fds_write_sync(map.id, map.key, sizeof(record), record)) {
        nfc_st25tb_sense_switch(was_sensing);
        return false;
    }
    /* Reload only HF: LF may contain edits that have not been saved to flash. */
    memcpy(buffer->buffer, record, sizeof(record));
    bool loaded = tag_emulation_load_by_buffer(types.tag_hf, true);
    if (loaded && get_device_mode() == DEVICE_MODE_TAG) {
        tag_emulation_sense_switch(TAG_SENSE_HF, true);
    }
    return loaded;
}

bool nfc_st25tb_get_image(uint8_t image[ST25TB_IMAGE_SIZE]) {
    tag_slot_specific_type_t types;
    tag_emulation_get_specific_types_by_slot(tag_emulation_get_slot(), &types);
    return types.tag_hf == TAG_TYPE_ST25TB512_AT && st25tb_save(image);
}

void nfc_st25tb_sense_switch(bool enable) {
    bool was_sensing = sensing;
    if (watching && !enable) {
        nrfx_nfct_uninit();
        watching = false;
    }
    if (!enable) {
        nfc_st25tb_radio_stop();
    }
    sensing = enable;
    if (!enable && was_sensing) {
        st25tb_field_lost();
        field_active = false;
        g_is_tag_emulating = false;
    } else {
        watch_field();
    }
}

bool nfc_st25tb_service(void) {
    if (!sensing || get_device_mode() != DEVICE_MODE_TAG) {
        return false;
    }
    if (field_active) {
        /* A USB reset must not restart animation while the reader owns the field. */
        g_usb_led_marquee_enable = false;
    }
    /* Leave 10 ms after every bounded RF window to drain queued USB replies.
     * Host traffic must not prevent the next listening window. */
    if (app_timer_cnt_diff_compute(app_timer_cnt_get(), last_window) < APP_TIMER_TICKS(10)) {
        return field_active;
    }
    bool active = field_active;
    if (watching) {
        nrfx_nfct_uninit();
        watching = false;
    }
    bool present;
    bool sampled = nfc_st25tb_radio_poll(&present, active);
    last_window = app_timer_cnt_get();
    if (!sampled) {
        if (!active) {
            nfc_st25tb_radio_stop();
            watch_field();
        }
        return active;
    }
    if (present) {
        field_active = true;
        sleep_timer_stop();
        g_is_tag_emulating = true;
        g_usb_led_marquee_enable = false;
        return true;
    }
    nfc_st25tb_radio_stop();
    if (active) {
        field_active = false;
        st25tb_field_lost();
        g_is_tag_emulating = false;
        sleep_timer_start(SLEEP_DELAY_MS_FIELD_NFC_LOST);
    }
    watch_field();
    return false;
}
