#ifndef BLE_MAIN_H
#define BLE_MAIN_H

#include "ble_bas.h"
#include "ble_gatts.h"
#include "ble_nus.h"
#include "nrfx_saadc.h"

extern uint16_t batt_lvl_in_milli_volts;
extern uint8_t percentage_batt_lvl;

typedef void (*lf_adc_callback_t)(nrf_saadc_value_t *, size_t);

void ble_slave_init(void);
void advertising_start(bool erase_bonds);
void advertising_stop(void);
bool advertising_pause(bool *resume);
void delete_bonds_all(void);
void nus_data_response(uint8_t *p_data, uint16_t length);
bool is_nus_working(void);
void set_ble_connect_key(uint8_t *key);
void ble_update_device_name(void);

void register_lf_adc_callback(lf_adc_callback_t cb);
void unregister_lf_adc_callback(void);

/* Keeps the battery timer off the SAADC while a caller drives it directly
 * with its own init/channel config (the interactive LF engine,
 * lf_ia_engine.c). The caller leaves the nrfx driver uninitialised on
 * release; lf_adc_release() reconfigures it for the battery timer. */
void lf_adc_claim(void);
void lf_adc_release(void);

/* Relay mode: temporarily take over advertising with raw relay data.
 * Call ble_main_relay_adv_restore() when relay stops. */
#if CONFIG_STANDALONE_RELAY
void ble_main_relay_adv_set(const uint8_t *raw_adv, uint8_t len);
void ble_main_relay_adv_restore(void);
#endif

#endif
