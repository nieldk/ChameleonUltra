/**
 * Copyright (c) 2016 - 2021, Nordic Semiconductor ASA
 *
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form, except as embedded into a Nordic
 *    Semiconductor ASA integrated circuit in a product or a software update for
 *    such product, must reproduce the above copyright notice, this list of
 *    conditions and the following disclaimer in the documentation and/or other
 *    materials provided with the distribution.
 *
 * 3. Neither the name of Nordic Semiconductor ASA nor the names of its
 *    contributors may be used to endorse or promote products derived from this
 *    software without specific prior written permission.
 *
 * 4. This software, with or without modification, must only be used with a
 *    Nordic Semiconductor ASA integrated circuit.
 *
 * 5. Any software provided in binary form under this license must not be reverse
 *    engineered, decompiled, modified and/or disassembled.
 *
 * THIS SOFTWARE IS PROVIDED BY NORDIC SEMICONDUCTOR ASA "AS IS" AND ANY EXPRESS
 * OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY, NONINFRINGEMENT, AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL NORDIC SEMICONDUCTOR ASA OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
 * GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT
 * OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */
/** @file
 *
 * @defgroup bootloader_secure_ble main.c
 * @{
 * @ingroup dfu_bootloader_api
 * @brief Bootloader project main file for secure DFU.
 *
 */

#include <stdint.h>
#include "nrf_mbr.h"
#include "nrf_bootloader.h"
#include "nrf_bootloader_app_start.h"
#include "nrf_bootloader_dfu_timers.h"
#include "nrf_dfu.h"
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#if !defined(NRF_LOG_ENABLED) || (NRF_LOG_ENABLED == 0)
#include "nrf_log_default_backends.h"
#endif
#include "app_error.h"
#include "app_error_weak.h"
#include "nrf_bootloader_info.h"
#include "nrf_delay.h"
#include "app_scheduler.h"
#include "nrfx_systick.h"
#include "nrf_gpio.h"
#include "hw_connect.h"
#include "uf2_ghostfat.h"
#include "bl_recovery.h"


static void on_error(void) {
    NRF_LOG_FINAL_FLUSH();

#if NRF_MODULE_ENABLED(NRF_LOG_BACKEND_RTT)
    // To allow the buffer to be flushed by the host.
    nrf_delay_ms(100);
#endif
#ifdef NRF_DFU_DEBUG_VERSION
    NRF_BREAKPOINT_COND;
#endif
    NVIC_SystemReset();
}


void app_error_handler(uint32_t error_code, uint32_t line_num, const uint8_t *p_file_name) {
    NRF_LOG_ERROR("%s:%d", p_file_name, line_num);
    on_error();
}


void app_error_fault_handler(uint32_t id, uint32_t pc, uint32_t info) {
    NRF_LOG_ERROR("Received a fault! id: 0x%08x, pc: 0x%08x, info: 0x%08x", id, pc, info);
    on_error();
}


void app_error_handler_bare(uint32_t error_code) {
    NRF_LOG_ERROR("Received an error: 0x%08x!", error_code);
    on_error();
}

static uint8_t m_led_flash_state = 0;
static bool m_led_flash_setp = 0;
static nrfx_systick_state_t systick;
void flash_led(void *p_event_data, uint16_t event_size) {
    nrf_gpio_pin_clear(LED_5);
    nrf_gpio_pin_clear(LED_4);
    set_slot_light_color(m_led_flash_state);

    int led_flash_speed;
    switch (m_led_flash_state) {
        case 0:
        default:
            led_flash_speed = 250000;
            break;
        case 1:
            led_flash_speed = 150000;
            break;
        case 2:
            led_flash_speed = 50000;
            break;
    }

    if (m_led_flash_setp == 0) {
        nrf_gpio_pin_set(LED_4);
        if (nrfx_systick_test(&systick, led_flash_speed)) {
            m_led_flash_setp = 1;
            nrfx_systick_get(&systick);
            nrf_gpio_pin_clear(LED_5);
        }
    } else {
        nrf_gpio_pin_set(LED_5);
        if (nrfx_systick_test(&systick, led_flash_speed)) {
            m_led_flash_setp = 0;
            nrfx_systick_get(&systick);
            nrf_gpio_pin_clear(LED_4);
        }
    }

    /* This task re-queues itself, so app_sched_execute() never returns and
     * the feed in loop_forever() never runs. Feed the inherited WDT here. */
    bl_recovery_wdt_feed();

    // restart led flash task.
    app_sched_event_put(NULL, 0, flash_led);

#if defined(NRF_LOG_ENABLED) && (NRF_LOG_ENABLED == 1)
    NRF_LOG_FLUSH();   /* drain CDC log queue (stage 2 only) */
#endif
}

/**
 * @brief Function notifies certain events in DFU process.
 */
static void dfu_observer(nrf_dfu_evt_type_t evt_type) {
    switch (evt_type) {
        case NRF_DFU_EVT_DFU_INITIALIZED:
            nrfx_systick_init();
            m_led_flash_state = 0;
            m_led_flash_setp = 0;
            nrfx_systick_get(&systick);
            app_sched_event_put(NULL, 0, flash_led);
            break;
        case NRF_DFU_EVT_DFU_FAILED:
        case NRF_DFU_EVT_DFU_ABORTED:
        case NRF_DFU_EVT_TRANSPORT_DEACTIVATED:
            m_led_flash_state = 0;
            break;
        case NRF_DFU_EVT_TRANSPORT_ACTIVATED:
            m_led_flash_state = 1;
            break;
        case NRF_DFU_EVT_DFU_STARTED:
            m_led_flash_state = 2;
            break;
        default:
            break;
    }
}

/**
 * It is normal that the DFU will automatically reboot the entire hardware
 * after the USB connection is not started for a period of time.
 *
 */

/**
 * @brief Magic value written to GPREGRET to request UF2 drag-and-drop mode.
 *
 * The SDK's dfu_enter_check() in nrf_bootloader.c tests:
 *     (GPREGRET & BOOTLOADER_DFU_START_MASK) == BOOTLOADER_DFU_START
 * where START_MASK = 0xF8|0x01 = 0xF9 and START = 0xB0|0x01 = 0xB1.
 *
 * So bit 0 (BOOTLOADER_DFU_START_BIT_MASK) MUST be set for the SDK to
 * recognise the GPREGRET as a DFU-enter request. Bits 1-2 are free for
 * us to encode the sub-mode (UF2 vs legacy CDC). We use bit 1.
 *
 * Resulting GPREGRET = 0xB0 | 0x01 | 0x02 = 0xB3.
 *   - masked by 0xF9 → 0xB1 (matches BOOTLOADER_DFU_START) → DFU entered
 *   - bit 1 set → UF2 mode (informational for the application side)
 */
#define BOOTLOADER_DFU_UF2_BIT_MASK   (0x02)
#define BOOTLOADER_DFU_UF2_MAGIC      (BOOTLOADER_DFU_START | BOOTLOADER_DFU_UF2_BIT_MASK)

/* GPREGRET2 bit 2: set when entered with A held but not into UF2. This
 * bootloader waits for A to be released before starting the app, so RRG PR #554
 * sees A already up; this bit lets it tell a real A wake from static. Bit free
 * (SDK GPREGRET2 magic is 0xF8, skip-CRC is bit 0). App reads then clears it. */
#define BOOTLOADER_WOKE_BY_BUTTON_A_BIT  (1UL << 2)

/**@brief Function for application main entry. */
/* --- REGOUT0 self-heal (nRF52840 high-voltage-mode boards) ---------------
 * On battery, VDD is REG0-regulated per UICR.REGOUT0. At the erased default
 * (0xFFFFFFFF) that is 1.8V — too low for USB/LEDs, so the unit looks dead on
 * battery and only recovers by disconnecting the battery. Any UICR erase (or a
 * fresh/partly-provisioned chip) can leave it at default. Set it to 3.3V here
 * if it is at the default: 0xFFFFFFFF -> 0xFFFFFFFD clears one bit, so NO page
 * erase is needed and no REGOUT0 window is opened. Runs from USB normal-voltage
 * power even when battery boot is dead, so it self-heals on the next USB boot
 * and the unit works on battery again after one reset. */
static void ensure_regout0_3v3(void) {
    /* Write 3.3V whenever REGOUT0 is not ALREADY 3.3V. The previous test
     * (VOUT != DEFAULT) was inverted: DEFAULT is 1.8V, so a blank/1.8V unit --
     * exactly the one that bricks (core too low to boot: powers on, red LED,
     * no USB) -- matched "== DEFAULT" and returned WITHOUT setting 3.3V. VOUT
     * 3.3V (0b101) is reachable from the blank/erased value (0b111) by a plain
     * flash write (clears bit 1 only), so no UICR erase is needed here. */
    if ((NRF_UICR->REGOUT0 & UICR_REGOUT0_VOUT_Msk) ==
            (UICR_REGOUT0_VOUT_3V3 << UICR_REGOUT0_VOUT_Pos)) {
        return;                     /* already 3.3V — nothing to do */
    }
    /* Only write REGOUT0 while powered from USB. On battery a bricked unit runs
     * at 1.8V, and a flash write below the rated voltage can be incomplete or
     * corrupt REGOUT0 (a hard brick), and if it doesn't take we'd reset into a
     * loop. VBUS present means VDD is a solid ~3.3V, so the write is safe. The
     * self-heal therefore lands on the next USB boot; the unit then works on
     * battery again. Without USB, leave REGOUT0 alone and boot normally. */
    if ((NRF_POWER->USBREGSTATUS & POWER_USBREGSTATUS_VBUSDETECT_Msk) == 0) {
        return;
    }
    NRF_NVMC->CONFIG = (NVMC_CONFIG_WEN_Wen << NVMC_CONFIG_WEN_Pos);
    while (NRF_NVMC->READY == NVMC_READY_READY_Busy) {}
    NRF_UICR->REGOUT0 = (NRF_UICR->REGOUT0 & ~(uint32_t)UICR_REGOUT0_VOUT_Msk) |
                        (UICR_REGOUT0_VOUT_3V3 << UICR_REGOUT0_VOUT_Pos);
    while (NRF_NVMC->READY == NVMC_READY_READY_Busy) {}
    NRF_NVMC->CONFIG = (NVMC_CONFIG_WEN_Ren << NVMC_CONFIG_WEN_Pos);
    while (NRF_NVMC->READY == NVMC_READY_READY_Busy) {}
    NVIC_SystemReset();             /* REGOUT0 takes effect only after reset */
}

int main(void) {
    ensure_regout0_3v3();   /* self-heal VDD rail before anything else */
    ret_code_t ret_val;

    // Must to init hardware connect.
    hw_connect_init();

    /*
     * Hold BUTTON_2 (A) while plugging in USB to enter UF2 drag-and-drop
     * mode. Without VBUS the button is ignored. The pull config matches
     * the existing BUTTON_1 setup (pulldown, active-high). The flag is written to GPREGRET so the
     * SDK's existing dfu_enter_check() picks it up; nrf_dfu_uf2.c can
     * inspect the bits if it wants to distinguish UF2 from legacy DFU.
     *
     * BUTTON_1 + plug → legacy signed CDC/BLE DFU (existing behaviour).
     * BUTTON_2 + plug → UF2 drag-and-drop mode (new).
     * Neither enters DFU on battery power.
     */
    bool uf2_mode = false;
    nrf_gpio_cfg_input(BUTTON_2, BUTTON_PULL);
    nrf_gpio_cfg_input(BUTTON_1, BUTTON_PULL);
    nrf_delay_ms(5);  /* let the pins settle before sampling */
    /* A watchdog reset means the app hung (see bl_recovery_arm_wdt): treat it
     * like BUTTON_2 so the device shows up for reflashing without a button. */
    bool app_hung = bl_recovery_wdt_reset_consume();
    bool a_pressed_at_boot = (nrf_gpio_pin_read(BUTTON_2) == 1);  /* A held at entry */
    /* A held: wait for VBUS while it stays held (as the SDK button path
     * does), so plugging in USB after power-on still counts. */
    bool button2 = false;
    while (nrf_gpio_pin_read(BUTTON_2) == 1) {
        if (NRF_POWER->USBREGSTATUS & POWER_USBREGSTATUS_VBUSDETECT_Msk) {
            button2 = true;
            break;
        }
    }
    if (button2 || app_hung) {
        NRF_POWER->GPREGRET = BOOTLOADER_DFU_UF2_MAGIC;
        uf2_mode = true;
        /* Fall through; the GPREGRET enter-method in nrf_bootloader.c will
         * recognise the magic and route us into DFU mode with both
         * transports (CDC + MSC) active. */
    }
    /* Real A wake (A held at entry, not UF2): flag it for PR #554, which can't
     * see the press once this bootloader has waited for A to be released. */
    if (a_pressed_at_boot && !uf2_mode) {
        NRF_POWER->GPREGRET2 |= BOOTLOADER_WOKE_BY_BUTTON_A_BIT;
    }
    /* Only UF2 mode exposes MSC; legacy serial DFU stays CDC-only or the host
     * resets the port mid-flash. Set before nrf_bootloader_init. */
    uf2_set_mode(uf2_mode);
    init_leds();

    nrf_bootloader_mbr_addrs_populate();

    // ACL flash protection removed for open-source development.

#if defined(NRF_LOG_ENABLED) && (NRF_LOG_ENABLED == 1)
    /* Stage 2: custom CDC log backend. Init frontend only — the backend
     * is registered later in usb_dfu_transport_class_register() once USB
     * is up. Do NOT call NRF_LOG_DEFAULT_BACKENDS_INIT (pulls in RTT/UART). */
    (void) nrf_log_init(nrf_bootloader_dfu_timer_counter_get, 32768);
#else
    /* Stage 1: logging disabled — macros compile to no-ops. */
    (void) NRF_LOG_INIT(nrf_bootloader_dfu_timer_counter_get);
#endif

    NRF_LOG_INFO("Inside main");

    ret_val = nrf_bootloader_init(dfu_observer);
    APP_ERROR_CHECK(ret_val);

    NRF_LOG_FLUSH();

    NRF_LOG_ERROR("After main, should never be reached.");
    NRF_LOG_FLUSH();

    APP_ERROR_CHECK_BOOL(false);
}

/**
 * @}
 */
