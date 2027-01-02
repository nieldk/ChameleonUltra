include ../Makefile.defs

TARGETS          := application
$(OUTPUT_DIRECTORY)/application.out: \
  LINKER_SCRIPT  := application.ld

# ---------------------------------------------------------------------------
# Standalone mode selection -- each of these 9 modes can be included to
# shrink the image (each 0/1; default 0 = excluded).
#
# Persistent local config: copy ../standalone_modes.mk.sample to
# ../standalone_modes.mk (gitignored, one level up -- shared by Ultra and
# Lite) and edit it there -- values set in that file take effect on every
# `./build.sh` / `make`, no need to pass STANDALONE_*=1 on the command line
# each time. The include is silent (`-include`) if the file doesn't exist,
# so a fresh clone still builds with the defaults below.
# ---------------------------------------------------------------------------
-include ../standalone_modes.mk

# ---------------------------------------------------------------------------
# Family bundles. Set a *_SUITE=1 to turn on a coherent group of standalone
# modes in one flag; each member is still individually overridable on the
# command line (CLI > suite > default-off), because this block sets members
# with ?= and runs before the per-flag defaults below. Bundles only group the
# toggleable standalone modes -- the HF14A core, EMV, DESFire and the LF
# protocols are always compiled (see standalone-modes.md for the budget).
# ---------------------------------------------------------------------------
HF14A_SUITE   ?= 0   # MIFARE/14A standalone modes
HF14B_SUITE   ?= 0   # ISO14443-B: 14b scan + ST25TB emulation
WIRELESS_SUITE ?= 0  # 2.4GHz timeslot RX: ESB + Zigbee + spectrum

ifeq ($(strip $(HF14A_SUITE)),1)
STANDALONE_AUTHTRACE       ?= 1
STANDALONE_EMUL_TRACE      ?= 1
STANDALONE_HF14A_TAP_SNIFF ?= 1
STANDALONE_READ_REPLAY     ?= 1
STANDALONE_AUTOCLONE       ?= 1
STANDALONE_DICT_CHECK      ?= 1
STANDALONE_NFC_CANARY      ?= 1
STANDALONE_SLOT_CYCLE      ?= 1
endif

ifeq ($(strip $(HF14B_SUITE)),1)
ENABLE_HF14B_SCAN     ?= 1
ENABLE_ST25TB_EMULATE ?= 1
endif

ifeq ($(strip $(WIRELESS_SUITE)),1)
STANDALONE_ESB         ?= 1
STANDALONE_ESB_PROMISC ?= 1
STANDALONE_ZIGBEE      ?= 1
STANDALONE_SPECTRUM    ?= 1
endif

STANDALONE_AUTHTRACE       ?= 0   # disabled by default
STANDALONE_SLOT_CYCLE      ?= 0   # disabled by default
STANDALONE_AUTOCLONE       ?= 0   # disabled by default
STANDALONE_READ_REPLAY     ?= 0   # disabled by default
STANDALONE_DICT_CHECK      ?= 0   # disabled by default
STANDALONE_EMUL_TRACE      ?= 0   # disabled by default
STANDALONE_NFC_CANARY      ?= 0   # disabled by default
STANDALONE_HF14A_TAP_SNIFF ?= 0   # disabled by default
STANDALONE_RELAY           ?= 0   # disabled by default
STANDALONE_GDB_GATEWAY     ?= 0   # disabled by default
GDB_GATEWAY_EXEC           ?= 1   # exec control (breakpoints/step) in gdb_gateway; 0 = memory/flash only
GDB_GATEWAY_PKT            ?= 0x200   # RSP PacketSize; raise (e.g. 0x800) for faster bulk reads, more RAM
STANDALONE_U2F             ?= 0   # disabled by default (FIDO U2F over NFC; needs micro-ecc)
STANDALONE_USB_NET         ?= 0   # disabled by default (USB Ethernet; swaps the USB stack to TinyUSB + lwIP, needs ../fetch_usbnet_deps.sh)
STANDALONE_ACR122U         ?= 0   # disabled by default (ACR122U-style PC/SC MIFARE reader emulation over USB CCID; swaps the USB stack to TinyUSB, no lwIP; needs ../fetch_usbnet_deps.sh; cannot combine with STANDALONE_USB_NET yet -- experimental, no real-hardware PC/SC testing yet)
FLASHER                   ?= 1   # hw flasher: standalone UF2 drive for app/bootloader updates (~21 KB, uses the debug log ring)
USB_MSC_DATA              ?= 0   # disabled by default (read-only USB drive with the stored standalone results, MODExx.BIN; nRF SDK USB stack only, cannot combine with STANDALONE_USB_NET/STANDALONE_ACR122U)
STANDALONE_ZIGBEE          ?= 0   # disabled by default (passive 802.15.4 receive in SoftDevice timeslots)
STANDALONE_SPECTRUM        ?= 0   # disabled by default (one-shot 2.4 GHz ISM energy-detect sweep in SoftDevice timeslots)
STANDALONE_ESB             ?= 0   # disabled by default (passive ESB-framed RX, known address, in SoftDevice timeslots)
STANDALONE_ESB_PROMISC     ?= 0   # disabled by default (brute-force partial-address ESB sniff, unknown address -- experimental)
STANDALONE_ESB_INJECT      ?= 0   # disabled by default (transmit host-built ESB frames, e.g. Unifying keystrokes -- experimental)
STANDALONE_ESB_ENUM        ?= 0   # disabled by default (active enumeration of a Unifying dongle via ESB ACK -- experimental)
STANDALONE_ESB_PRX         ?= 0   # disabled by default (emulate a Unifying receiver: RX + decrypt, two-CU test peer -- experimental)
STANDALONE_ZB_TX           ?= 0   # disabled by default (transmit a raw 802.15.4 frame, e.g. a NWK Leave to force re-pair -- experimental)
LF_IA_DEBUG                ?= 0   # disabled by default (interactive LF engine's trace ring + envelope capture, ~10KB RAM; bring-up only)
# usb_net only fits flash without hf 14b scan
ifeq ($(strip $(STANDALONE_USB_NET)),1)
ENABLE_HF14B_SCAN          ?= 0
endif
ENABLE_HF14B_SCAN          ?= 1   # enabled by default (hf 14b scan + hf st25tb scan, share one ISO14443-B physical layer); off with STANDALONE_USB_NET
ENABLE_ST25TB_EMULATE      ?= 0   # disabled by default (ST25TB tag emulation port; ~12KB flash)
ST25TB_REPAIR              ?= 0   # CRC repair of damaged reader requests; +~10KB flash
                                  # REAL ULTRA HARDWARE ONLY. The field-presence poll in nfc_st25tb_radio.c
                                  # toggles HF_ANT_SEL roughly every 15ms while idle (every 200ms once a
                                  # field is seen), once per radio-timeslot window on top of that -- a no-op
                                  # on the Ultra's MOSFET antenna switch, but a continuous mechanical
                                  # actuation on boards (e.g. the RRG devkit) that route this same net
                                  # through a relay instead. No GPIO or build flag here can tell those boards
                                  # apart at runtime -- the two schematics are identical except for that one
                                  # switch component -- so there is no software gate to add; don't enable
                                  # this on a relay-switched board.

CFLAGS += -DCONFIG_STANDALONE_AUTHTRACE=$(STANDALONE_AUTHTRACE)
CFLAGS += -DCONFIG_STANDALONE_SLOT_CYCLE=$(STANDALONE_SLOT_CYCLE)
CFLAGS += -DCONFIG_STANDALONE_AUTOCLONE=$(STANDALONE_AUTOCLONE)
CFLAGS += -DCONFIG_STANDALONE_READ_REPLAY=$(STANDALONE_READ_REPLAY)
CFLAGS += -DCONFIG_STANDALONE_DICT_CHECK=$(STANDALONE_DICT_CHECK)
CFLAGS += -DCONFIG_STANDALONE_EMUL_TRACE=$(STANDALONE_EMUL_TRACE)
CFLAGS += -DCONFIG_STANDALONE_NFC_CANARY=$(STANDALONE_NFC_CANARY)
CFLAGS += -DCONFIG_STANDALONE_HF14A_TAP_SNIFF=$(STANDALONE_HF14A_TAP_SNIFF)
CFLAGS += -DCONFIG_STANDALONE_RELAY=$(STANDALONE_RELAY)
CFLAGS += -DCONFIG_STANDALONE_GDB_GATEWAY=$(STANDALONE_GDB_GATEWAY)
CFLAGS += -DCONFIG_USB_MSC_DATA=$(USB_MSC_DATA)
CFLAGS += -DCONFIG_FLASHER=$(FLASHER)
CFLAGS += -DCONFIG_ENABLE_HF14B_SCAN=$(ENABLE_HF14B_SCAN)
CFLAGS += -DCONFIG_ENABLE_ST25TB_EMULATE=$(ENABLE_ST25TB_EMULATE)
CFLAGS += -DCONFIG_ST25TB_REPAIR=$(ST25TB_REPAIR)
CFLAGS += -DCONFIG_STANDALONE_U2F=$(STANDALONE_U2F)
CFLAGS += -DCONFIG_STANDALONE_USB_NET=$(STANDALONE_USB_NET)
CFLAGS += -DCONFIG_STANDALONE_ACR122U=$(STANDALONE_ACR122U)
CFLAGS += -DCONFIG_STANDALONE_ZIGBEE=$(STANDALONE_ZIGBEE)
CFLAGS += -DCONFIG_STANDALONE_SPECTRUM=$(STANDALONE_SPECTRUM)
CFLAGS += -DCONFIG_STANDALONE_ESB=$(STANDALONE_ESB)
CFLAGS += -DCONFIG_STANDALONE_ESB_PROMISC=$(STANDALONE_ESB_PROMISC)
CFLAGS += -DCONFIG_STANDALONE_ESB_INJECT=$(STANDALONE_ESB_INJECT)
CFLAGS += -DCONFIG_STANDALONE_ESB_ENUM=$(STANDALONE_ESB_ENUM)
CFLAGS += -DCONFIG_STANDALONE_ESB_PRX=$(STANDALONE_ESB_PRX)
CFLAGS += -DCONFIG_STANDALONE_ZB_TX=$(STANDALONE_ZB_TX)
CFLAGS += -DCONFIG_GDB_GATEWAY_EXEC=$(GDB_GATEWAY_EXEC)
CFLAGS += -DCONFIG_GDB_GATEWAY_PKT=$(GDB_GATEWAY_PKT)
CFLAGS += -DLF_IA_DEBUG=$(LF_IA_DEBUG)

# Source files common to all targets
SRC_FILES += \
  $(SRC_COMMON)/hw_connect.c \
  $(SRC_COMMON)/libc_nano_stubs.c \
  $(PROJ_DIR)/heap_guard.c \
  $(PROJ_DIR)/app_main.c \
  $(PROJ_DIR)/app_cmd.c \
  $(PROJ_DIR)/logic_analyzer.c \
  $(PROJ_DIR)/ble_main.c \
  $(PROJ_DIR)/rfid_main.c \
  $(PROJ_DIR)/settings.c \
  $(PROJ_DIR)/timer1_lock.c \
  $(PROJ_DIR)/lf_xtal_counter.c \
  $(PROJ_DIR)/app_standalone.c \
  $(PROJ_DIR)/app_cmd_standalone.c \
  $(PROJ_DIR)/standalone_led.c \
  $(PROJ_DIR)/usb_main.c \
  $(PROJ_DIR)/rgb_marquee.c \
  $(PROJ_DIR)/bsp/bsp_delay.c \
  $(PROJ_DIR)/bsp/bsp_time.c \
  $(PROJ_DIR)/bsp/bsp_wdt.c \
  $(PROJ_DIR)/rfid/byte_mirror.c \
  $(PROJ_DIR)/rfid/crc_utils.c \
  $(PROJ_DIR)/rfid/hex_utils.c \
  $(PROJ_DIR)/rfid/crypto/ulc_3des.c \
  $(PROJ_DIR)/rfid/crypto/hitag2_crypto.c \
  $(PROJ_DIR)/rfid/mf1_crapto1.c \
  $(PROJ_DIR)/rfid/mf1_crypto1.c \
  $(PROJ_DIR)/rfid/parity.c \
  $(PROJ_DIR)/rfid/nfctag/tag_emulation.c \
  $(PROJ_DIR)/rfid/nfctag/tag_persistence.c \
  $(PROJ_DIR)/rfid/nfctag/hf/crypto1_helper.c \
  $(PROJ_DIR)/rfid/nfctag/hf/nfc_14a.c \
  $(PROJ_DIR)/rfid/nfctag/hf/nfc_14a_4.c \
  $(PROJ_DIR)/rfid/nfctag/hf/nfc_mf1.c \
  $(PROJ_DIR)/rfid/nfctag/hf/nfc_mf0_ntag.c \
  $(PROJ_DIR)/rfid/nfctag/hf/nfc_seos.c \
  $(PROJ_DIR)/rfid/nfctag/hf/nfc_st25ta.c \
  $(PROJ_DIR)/rfid/nfctag/lf/lf_tag_em.c \
  $(PROJ_DIR)/rfid/nfctag/lf/utils/fskdemod.c \
  $(PROJ_DIR)/rfid/nfctag/lf/utils/circular_buffer.c \
  $(PROJ_DIR)/rfid/nfctag/lf/utils/manchester.c \
  $(PROJ_DIR)/rfid/nfctag/lf/utils/psk1.c \
  $(PROJ_DIR)/rfid/nfctag/lf/protocols/em410x.c \
  $(PROJ_DIR)/rfid/nfctag/lf/protocols/hidprox.c \
  $(PROJ_DIR)/rfid/nfctag/lf/protocols/pac.c \
  $(PROJ_DIR)/rfid/nfctag/lf/utils/pskdemod.c \
  $(PROJ_DIR)/rfid/nfctag/lf/protocols/indala.c \
  $(PROJ_DIR)/rfid/nfctag/lf/protocols/ioprox.c \
  $(PROJ_DIR)/rfid/nfctag/lf/protocols/viking.c \
  $(PROJ_DIR)/rfid/nfctag/lf/protocols/jablotron.c \
  $(PROJ_DIR)/rfid/nfctag/lf/protocols/fdxb.c \
  $(PROJ_DIR)/rfid/nfctag/lf/utils/diphase.c \
  $(PROJ_DIR)/rfid/nfctag/lf/protocols/wiegand.c \
  $(PROJ_DIR)/rfid/nfctag/lf/protocols/idteck.c \
  $(PROJ_DIR)/rfid/nfctag/lf/protocols/pyramid.c \
  $(PROJ_DIR)/rfid/nfctag/lf/protocols/paradox.c \
  $(PROJ_DIR)/rfid/nfctag/lf/interactive/lf_ia_codec.c \
  $(PROJ_DIR)/rfid/nfctag/lf/interactive/lf_ia_engine.c \
  $(PROJ_DIR)/rfid/nfctag/lf/interactive/lf_ia_trace.c \
  $(PROJ_DIR)/rfid/nfctag/lf/interactive/lf_ia_hitag2.c \
  $(PROJ_DIR)/utils/dataframe.c \
  $(PROJ_DIR)/utils/battery_health.c \
  $(PROJ_DIR)/utils/delayed_reset.c \
  $(PROJ_DIR)/utils/logflash.c \
  $(PROJ_DIR)/utils/blstage.c \
  $(PROJ_DIR)/utils/dfuver.c \
  $(PROJ_DIR)/utils/fds_util.c \
  $(PROJ_DIR)/utils/syssleep.c \
  $(PROJ_DIR)/utils/timeslot.c \
  $(SDK_ROOT)/modules/nrfx/mdk/gcc_startup_nrf52840.S \
  $(PROJ_DIR)/app_info.c \
  $(SDK_ROOT)/components/libraries/log/src/nrf_log_backend_rtt.c \
  $(SDK_ROOT)/components/libraries/log/src/nrf_log_backend_serial.c \
  $(SDK_ROOT)/components/libraries/log/src/nrf_log_default_backends.c \
  $(SDK_ROOT)/components/libraries/log/src/nrf_log_frontend.c \
  $(SDK_ROOT)/components/libraries/log/src/nrf_log_str_formatter.c \
  $(SDK_ROOT)/components/libraries/button/app_button.c \
  $(SDK_ROOT)/components/libraries/util/app_error.c \
  $(SDK_ROOT)/components/libraries/util/app_error_handler_gcc.c \
  $(SDK_ROOT)/components/libraries/util/app_error_weak.c \
  $(SDK_ROOT)/components/libraries/fifo/app_fifo.c \
  $(SDK_ROOT)/components/libraries/scheduler/app_scheduler.c \
  $(SDK_ROOT)/components/libraries/timer/app_timer2.c \
  $(SDK_ROOT)/components/libraries/usbd/app_usbd.c \
  $(SDK_ROOT)/components/libraries/usbd/class/cdc/acm/app_usbd_cdc_acm.c \
  $(SDK_ROOT)/components/libraries/usbd/app_usbd_core.c \
  $(SDK_ROOT)/components/libraries/usbd/app_usbd_serial_num.c \
  $(SDK_ROOT)/components/libraries/usbd/app_usbd_string_desc.c \
  $(SDK_ROOT)/components/libraries/util/app_util_platform.c \
  $(SDK_ROOT)/components/libraries/timer/drv_rtc.c \
  $(SDK_ROOT)/components/libraries/hardfault/nrf52/handler/hardfault_handler_gcc.c \
  $(SDK_ROOT)/components/libraries/hardfault/hardfault_implementation.c \
  $(SDK_ROOT)/components/libraries/util/nrf_assert.c \
  $(SDK_ROOT)/components/libraries/atomic_fifo/nrf_atfifo.c \
  $(SDK_ROOT)/components/libraries/atomic_flags/nrf_atflags.c \
  $(SDK_ROOT)/components/libraries/atomic/nrf_atomic.c \
  $(SDK_ROOT)/components/libraries/balloc/nrf_balloc.c \
  $(SDK_ROOT)/external/fprintf/nrf_fprintf.c \
  $(SDK_ROOT)/external/fprintf/nrf_fprintf_format.c \
  $(SDK_ROOT)/components/libraries/memobj/nrf_memobj.c \
  $(SDK_ROOT)/components/libraries/pwr_mgmt/nrf_pwr_mgmt.c \
  $(SDK_ROOT)/components/libraries/ringbuf/nrf_ringbuf.c \
  $(SDK_ROOT)/components/libraries/experimental_section_vars/nrf_section_iter.c \
  $(SDK_ROOT)/components/libraries/sortlist/nrf_sortlist.c \
  $(SDK_ROOT)/components/libraries/strerror/nrf_strerror.c \
  $(SDK_ROOT)/components/libraries/queue/nrf_queue.c \
  $(SDK_ROOT)/components/libraries/fstorage/nrf_fstorage.c \
  $(SDK_ROOT)/components/libraries/fstorage/nrf_fstorage_sd.c \
  $(SDK_ROOT)/components/libraries/fds/fds.c \
  $(SDK_ROOT)/modules/nrfx/mdk/system_nrf52840.c \
  $(SDK_ROOT)/integration/nrfx/legacy/nrf_drv_clock.c \
  $(SDK_ROOT)/integration/nrfx/legacy/nrf_drv_power.c \
  $(SDK_ROOT)/integration/nrfx/legacy/nrf_drv_rng.c \
  $(SDK_ROOT)/integration/nrfx/legacy/nrf_drv_spi.c \
  $(SDK_ROOT)/integration/nrfx/legacy/nrf_drv_ppi.c \
  $(SDK_ROOT)/modules/nrfx/soc/nrfx_atomic.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_saadc.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_clock.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_gpiote.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_power.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/prs/nrfx_prs.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_systick.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_usbd.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_nfct.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_timer.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_lpcomp.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_pwm.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_spi.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_rng.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_ppi.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_wdt.c \
  $(SDK_ROOT)/external/segger_rtt/SEGGER_RTT.c \
  $(SDK_ROOT)/external/segger_rtt/SEGGER_RTT_Syscalls_GCC.c \
  $(SDK_ROOT)/external/segger_rtt/SEGGER_RTT_printf.c \
  $(SDK_ROOT)/components/ble/common/ble_advdata.c \
  $(SDK_ROOT)/components/ble/ble_advertising/ble_advertising.c \
  $(SDK_ROOT)/components/ble/common/ble_conn_params.c \
  $(SDK_ROOT)/components/ble/common/ble_conn_state.c \
  $(SDK_ROOT)/components/ble/ble_link_ctx_manager/ble_link_ctx_manager.c \
  $(SDK_ROOT)/components/ble/common/ble_srv_common.c \
  $(SDK_ROOT)/components/ble/nrf_ble_gatt/nrf_ble_gatt.c \
  $(SDK_ROOT)/external/utf_converter/utf.c \
  $(SDK_ROOT)/components/ble/ble_services/ble_nus/ble_nus.c \
  $(SDK_ROOT)/components/ble/ble_services/ble_bas/ble_bas.c \
  $(SDK_ROOT)/components/ble/nrf_ble_qwr/nrf_ble_qwr.c \
  $(SDK_ROOT)/components/softdevice/common/nrf_sdh.c \
  $(SDK_ROOT)/components/softdevice/common/nrf_sdh_ble.c \
  $(SDK_ROOT)/components/softdevice/common/nrf_sdh_soc.c \
  $(SDK_ROOT)/components/ble/peer_manager/auth_status_tracker.c \
  $(SDK_ROOT)/components/ble/peer_manager/gatt_cache_manager.c \
  $(SDK_ROOT)/components/ble/peer_manager/gatts_cache_manager.c \
  $(SDK_ROOT)/components/ble/peer_manager/id_manager.c \
  $(SDK_ROOT)/components/ble/peer_manager/nrf_ble_lesc.c \
  $(SDK_ROOT)/components/ble/peer_manager/peer_data_storage.c \
  $(SDK_ROOT)/components/ble/peer_manager/peer_database.c \
  $(SDK_ROOT)/components/ble/peer_manager/peer_id.c \
  $(SDK_ROOT)/components/ble/peer_manager/peer_manager.c \
  $(SDK_ROOT)/components/ble/peer_manager/peer_manager_handler.c \
  $(SDK_ROOT)/components/ble/peer_manager/pm_buffer.c \
  $(SDK_ROOT)/components/ble/peer_manager/security_dispatcher.c \
  $(SDK_ROOT)/components/ble/peer_manager/security_manager.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/nrf_hw/nrf_hw_backend_init.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/nrf_hw/nrf_hw_backend_rng.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/nrf_hw/nrf_hw_backend_rng_mbedtls.c \
  $(SDK_ROOT)/components/libraries/crypto/nrf_crypto_aead.c \
  $(SDK_ROOT)/components/libraries/crypto/nrf_crypto_aes.c \
  $(SDK_ROOT)/components/libraries/crypto/nrf_crypto_aes_shared.c \
  $(SDK_ROOT)/components/libraries/crypto/nrf_crypto_ecc.c \
  $(SDK_ROOT)/components/libraries/crypto/nrf_crypto_ecdh.c \
  $(SDK_ROOT)/components/libraries/crypto/nrf_crypto_ecdsa.c \
  $(SDK_ROOT)/components/libraries/crypto/nrf_crypto_eddsa.c \
  $(SDK_ROOT)/components/libraries/crypto/nrf_crypto_error.c \
  $(SDK_ROOT)/components/libraries/crypto/nrf_crypto_hash.c \
  $(SDK_ROOT)/components/libraries/crypto/nrf_crypto_hkdf.c \
  $(SDK_ROOT)/components/libraries/crypto/nrf_crypto_hmac.c \
  $(SDK_ROOT)/components/libraries/crypto/nrf_crypto_init.c \
  $(SDK_ROOT)/components/libraries/crypto/nrf_crypto_rng.c \
  $(SDK_ROOT)/components/libraries/crypto/nrf_crypto_shared.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/cc310/cc310_backend_aes.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/cc310/cc310_backend_aes_aead.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/cc310/cc310_backend_chacha_poly_aead.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/cc310/cc310_backend_ecc.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/cc310/cc310_backend_ecdh.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/cc310/cc310_backend_ecdsa.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/cc310/cc310_backend_eddsa.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/cc310/cc310_backend_hash.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/cc310/cc310_backend_hmac.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/cc310/cc310_backend_init.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/cc310/cc310_backend_mutex.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/cc310/cc310_backend_rng.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/cc310/cc310_backend_shared.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/oberon/oberon_backend_chacha_poly_aead.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/oberon/oberon_backend_ecc.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/oberon/oberon_backend_ecdh.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/oberon/oberon_backend_ecdsa.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/oberon/oberon_backend_eddsa.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/oberon/oberon_backend_hash.c \
  $(SDK_ROOT)/components/libraries/crypto/backend/oberon/oberon_backend_hmac.c \

ifeq ($(strip $(STANDALONE_AUTHTRACE)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_authtrace.c
endif
ifeq ($(strip $(STANDALONE_SLOT_CYCLE)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_slot_cycle.c
endif
ifeq ($(strip $(STANDALONE_EMUL_TRACE)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_emultrace.c
endif
ifeq ($(strip $(STANDALONE_HF14A_TAP_SNIFF)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_hf14a_tap_sniff.c
endif
ifeq ($(strip $(STANDALONE_NFC_CANARY)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/nfc_canary_core.c
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_nfc_canary.c
endif
ifeq ($(strip $(STANDALONE_AUTOCLONE)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_autoclone.c
endif
ifeq ($(strip $(STANDALONE_READ_REPLAY)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_read_replay.c
endif
ifeq ($(strip $(STANDALONE_DICT_CHECK)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_dict_check.c
endif
# mf1_dict.c is shared between autoclone and dict_check -- include it if
# either is enabled (ifneq-on-nonempty, not ifeq-on-"1": filter returns
# "1 1" when BOTH are enabled, which would never match a plain "1").
ifneq (,$(filter 1,$(strip $(STANDALONE_AUTOCLONE)) $(strip $(STANDALONE_DICT_CHECK))))
SRC_FILES += $(PROJ_DIR)/standalone_modes/mf1_dict.c
endif
ifeq ($(strip $(STANDALONE_RELAY)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_relay.c
SRC_FILES += $(PROJ_DIR)/ble_relay.c
SRC_FILES += $(PROJ_DIR)/rfid/nfctag/hf/nfc_relay_tag.c
endif
ifeq ($(strip $(USB_MSC_DATA)),1)
ifneq ($(filter 1,$(strip $(STANDALONE_USB_NET)) $(strip $(STANDALONE_ACR122U))),)
$(error USB_MSC_DATA needs the nRF SDK USB stack; it cannot combine with STANDALONE_USB_NET or STANDALONE_ACR122U)
endif
CFLAGS += -DAPP_USBD_MSC_ENABLED=1
SRC_FILES += \
  $(SDK_ROOT)/components/libraries/usbd/class/msc/app_usbd_msc.c \
  $(PROJ_DIR)/usb_msc_data.c \
  $(PROJ_DIR)/standalone_modes/mode_usb_msc.c
INC_FOLDERS += $(SDK_ROOT)/components/libraries/block_dev
endif
ifeq ($(strip $(STANDALONE_GDB_GATEWAY)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_gdb_gateway.c
SRC_FILES += $(PROJ_DIR)/utils/gdb_rsp.c
endif
ifeq ($(strip $(STANDALONE_ZB_TX)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_zb_tx.c
SRC_FILES += $(PROJ_DIR)/zigbee/zb_tx_radio.c
INC_FOLDERS += $(PROJ_DIR)/zigbee
endif
ifeq ($(strip $(STANDALONE_ZIGBEE)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_zigbee.c
SRC_FILES += $(PROJ_DIR)/zigbee/zb_radio.c
INC_FOLDERS += $(PROJ_DIR)/zigbee
endif
ifeq ($(strip $(STANDALONE_SPECTRUM)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_spectrum.c
SRC_FILES += $(PROJ_DIR)/spectrum/sa_radio.c
INC_FOLDERS += $(PROJ_DIR)/spectrum
endif
ifeq ($(strip $(STANDALONE_ESB)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_esb.c
INC_FOLDERS += $(PROJ_DIR)/esb
endif
ifeq ($(strip $(STANDALONE_ESB_PROMISC)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_esb_promisc.c
SRC_FILES += $(PROJ_DIR)/esb/esb_promisc_radio.c
INC_FOLDERS += $(PROJ_DIR)/esb
endif
ifeq ($(strip $(STANDALONE_ESB_INJECT)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_esb_inject.c
SRC_FILES += $(PROJ_DIR)/esb/esb_tx_radio.c
INC_FOLDERS += $(PROJ_DIR)/esb
endif
ifeq ($(strip $(STANDALONE_ESB_ENUM)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_esb_enum.c
SRC_FILES += $(PROJ_DIR)/esb/esb_enum_radio.c
INC_FOLDERS += $(PROJ_DIR)/esb
endif
ifeq ($(strip $(STANDALONE_ESB_PRX)),1)
SRC_FILES += $(PROJ_DIR)/standalone_modes/mode_esb_prx.c
SRC_FILES += $(PROJ_DIR)/esb/esb_prx_radio.c
SRC_FILES += $(PROJ_DIR)/esb/esb_unifying.c
INC_FOLDERS += $(PROJ_DIR)/esb
endif
ifeq ($(strip $(STANDALONE_ESB)),1)
SRC_FILES += $(PROJ_DIR)/esb/esb_radio.c
endif
ifeq ($(strip $(STANDALONE_U2F)),1)
SRC_FILES   += $(PROJ_DIR)/standalone_modes/mode_u2f.c
endif
# Vendored micro-ecc (kmackay/micro-ecc): copy the WHOLE repo into
# crypto/micro-ecc/ — uECC.c #includes uECC.h, uECC_vli.h, types.h and the
# curve/asm .inc files, so all of them must be present (only uECC.c is compiled).
# Needed by STANDALONE_U2F (FIDO U2F ECDSA) and separately by
# ENABLE_HF14B_SCAN's PACE support (nfc_emrtd_ec.c, NIST P-256 key
# agreement) -- either one alone must pull this in, so it is no longer
# gated on STANDALONE_U2F by itself. uECC_ENABLE_VLI_API exposes the
# modular-arithmetic primitives (uECC_vli.h) that nfc_emrtd_ec.c's
# own point-addition needs; STANDALONE_U2F's mode_u2f.c does not use them
# but is unaffected by them being visible.
ifneq (,$(filter 1,$(strip $(STANDALONE_U2F)) $(strip $(ENABLE_HF14B_SCAN))))
SRC_FILES   += $(PROJ_DIR)/crypto/micro-ecc/uECC.c
INC_FOLDERS += $(PROJ_DIR)/crypto/micro-ecc/
CFLAGS      += -DuECC_SUPPORTS_secp256r1=1 -DuECC_SUPPORTS_secp160r1=0 \
               -DuECC_SUPPORTS_secp192r1=0 -DuECC_SUPPORTS_secp224r1=0 \
               -DuECC_SUPPORTS_secp256k1=0 -DuECC_OPTIMIZATION_LEVEL=2 \
               -DuECC_SUPPORT_COMPRESSED_POINT=0 -DuECC_ENABLE_VLI_API=1
endif

# Include folders common to all targets
INC_FOLDERS += \
  ${PROJ_DIR} \
  ${SRC_COMMON} \
  ${PROJ_DIR}/bsp/ \
  ${PROJ_DIR}/utils/ \
  ${PROJ_DIR}/rfid/ \
  ${PROJ_DIR}/rfid/crypto/ \
  ${PROJ_DIR}/rfid/nfctag/ \
  ${PROJ_DIR}/rfid/nfctag/hf \
  ${PROJ_DIR}/rfid/nfctag/lf \
  ${PROJ_DIR}/rfid/nfctag/lf/utils \
  ${PROJ_DIR}/rfid/nfctag/lf/interactive \
  $(SDK_ROOT)/components/nfc/ndef/generic/message \
  $(SDK_ROOT)/components/nfc/t2t_lib \
  $(SDK_ROOT)/components/nfc/t4t_parser/hl_detection_procedure \
  $(SDK_ROOT)/components/ble/ble_services/ble_ancs_c \
  $(SDK_ROOT)/components/nfc/platform \
  $(SDK_ROOT)/components/ble/ble_services/ble_ias_c \
  $(SDK_ROOT)/components/libraries/pwm \
  $(SDK_ROOT)/components/libraries/usbd/class/cdc/acm \
  $(SDK_ROOT)/components/libraries/usbd/class/hid/generic \
  $(SDK_ROOT)/components/libraries/usbd/class/msc \
  $(SDK_ROOT)/components/libraries/usbd/class/hid \
  $(SDK_ROOT)/modules/nrfx/hal \
  $(SDK_ROOT)/components/nfc/ndef/conn_hand_parser/le_oob_rec_parser \
  $(SDK_ROOT)/components/libraries/log \
  $(SDK_ROOT)/components/ble/ble_services/ble_gls \
  $(SDK_ROOT)/components/libraries/fstorage \
  $(SDK_ROOT)/components/nfc/ndef/text \
  $(SDK_ROOT)/components/libraries/mutex \
  $(SDK_ROOT)/components/libraries/gfx \
  $(SDK_ROOT)/components/libraries/bootloader/ble_dfu \
  $(SDK_ROOT)/components/nfc/ndef/connection_handover/common \
  $(SDK_ROOT)/components/libraries/fifo \
  $(SDK_ROOT)/components/libraries/stack_info \
  $(SDK_ROOT)/components/boards \
  $(SDK_ROOT)/components/nfc/ndef/generic/record \
  $(SDK_ROOT)/components/nfc/t4t_parser/cc_file \
  $(SDK_ROOT)/components/ble/ble_advertising \
  $(SDK_ROOT)/external/utf_converter \
  $(SDK_ROOT)/components/ble/ble_services/ble_bas_c \
  $(SDK_ROOT)/modules/nrfx/drivers/include \
  $(SDK_ROOT)/components/libraries/experimental_task_manager \
  $(SDK_ROOT)/components/ble/ble_services/ble_hrs_c \
  $(SDK_ROOT)/components/softdevice/s140/headers/nrf52 \
  $(SDK_ROOT)/components/nfc/ndef/connection_handover/le_oob_rec \
  $(SDK_ROOT)/components/libraries/queue \
  $(SDK_ROOT)/components/libraries/pwr_mgmt \
  $(SDK_ROOT)/components/ble/ble_dtm \
  $(SDK_ROOT)/components/toolchain/cmsis/include \
  $(SDK_ROOT)/components/ble/ble_services/ble_rscs_c \
  $(SDK_ROOT)/components/ble/common \
  $(SDK_ROOT)/components/ble/ble_services/ble_lls \
  $(SDK_ROOT)/components/libraries/hardfault/nrf52 \
  $(SDK_ROOT)/components/libraries/bsp \
  $(SDK_ROOT)/components/nfc/ndef/connection_handover/ac_rec \
  $(SDK_ROOT)/components/ble/ble_services/ble_bas \
  $(SDK_ROOT)/components/libraries/mpu \
  $(SDK_ROOT)/components/libraries/experimental_section_vars \
  $(SDK_ROOT)/components/ble/ble_services/ble_ans_c \
  $(SDK_ROOT)/components/libraries/slip \
  $(SDK_ROOT)/components/libraries/delay \
  $(SDK_ROOT)/components/libraries/csense_drv \
  $(SDK_ROOT)/components/libraries/memobj \
  $(SDK_ROOT)/components/ble/ble_services/ble_nus_c \
  $(SDK_ROOT)/components/ble/ble_services/ble_bas_c \
  $(SDK_ROOT)/components/softdevice/common \
  $(SDK_ROOT)/components/ble/ble_services/ble_ias \
  $(SDK_ROOT)/components/libraries/usbd/class/hid/mouse \
  $(SDK_ROOT)/components/libraries/low_power_pwm \
  $(SDK_ROOT)/components/nfc/ndef/conn_hand_parser/ble_oob_advdata_parser \
  $(SDK_ROOT)/components/ble/ble_services/ble_dfu \
  $(SDK_ROOT)/external/fprintf \
  $(SDK_ROOT)/components/libraries/svc \
  $(SDK_ROOT)/components/libraries/atomic \
  $(SDK_ROOT)/components \
  $(SDK_ROOT)/components/libraries/scheduler \
  $(SDK_ROOT)/components/libraries/cli \
  $(SDK_ROOT)/components/ble/ble_services/ble_lbs \
  $(SDK_ROOT)/components/ble/ble_services/ble_hts \
  $(SDK_ROOT)/components/ble/ble_services/ble_cts_c \
  $(SDK_ROOT)/components/libraries/crc16 \
  $(SDK_ROOT)/components/nfc/t4t_parser/apdu \
  $(SDK_ROOT)/components/libraries/util \
  $(SDK_ROOT)/components/libraries/usbd/class/cdc \
  $(SDK_ROOT)/components/libraries/csense \
  $(SDK_ROOT)/components/libraries/balloc \
  $(SDK_ROOT)/components/libraries/ecc \
  $(SDK_ROOT)/components/libraries/hardfault \
  $(SDK_ROOT)/components/ble/ble_services/ble_cscs \
  $(SDK_ROOT)/components/libraries/hci \
  $(SDK_ROOT)/components/libraries/usbd/class/hid/kbd \
  $(SDK_ROOT)/components/libraries/timer \
  $(SDK_ROOT)/components/softdevice/s140/headers \
  $(SDK_ROOT)/integration/nrfx \
  $(SDK_ROOT)/components/nfc/t4t_parser/tlv \
  $(SDK_ROOT)/components/libraries/sortlist \
  $(SDK_ROOT)/components/libraries/spi_mngr \
  $(SDK_ROOT)/components/libraries/led_softblink \
  $(SDK_ROOT)/components/nfc/ndef/conn_hand_parser \
  $(SDK_ROOT)/components/libraries/sdcard \
  $(SDK_ROOT)/components/nfc/ndef/parser/record \
  $(SDK_ROOT)/modules/nrfx/mdk \
  $(SDK_ROOT)/components/ble/ble_link_ctx_manager \
  $(SDK_ROOT)/components/ble/ble_services/ble_nus \
  $(SDK_ROOT)/components/libraries/twi_mngr \
  $(SDK_ROOT)/components/ble/ble_services/ble_hids \
  $(SDK_ROOT)/components/libraries/strerror \
  $(SDK_ROOT)/components/libraries/crc32 \
  $(SDK_ROOT)/components/nfc/ndef/connection_handover/ble_oob_advdata \
  $(SDK_ROOT)/components/nfc/t2t_parser \
  $(SDK_ROOT)/components/nfc/ndef/connection_handover/ble_pair_msg \
  $(SDK_ROOT)/components/libraries/usbd/class/audio \
  $(SDK_ROOT)/components/nfc/t4t_lib \
  $(SDK_ROOT)/components/ble/peer_manager \
  $(SDK_ROOT)/components/libraries/mem_manager \
  $(SDK_ROOT)/components/libraries/ringbuf \
  $(SDK_ROOT)/components/ble/ble_services/ble_tps \
  $(SDK_ROOT)/components/nfc/ndef/parser/message \
  $(SDK_ROOT)/components/ble/ble_services/ble_dis \
  $(SDK_ROOT)/components/nfc/ndef/uri \
  $(SDK_ROOT)/components/ble/nrf_ble_gatt \
  $(SDK_ROOT)/components/ble/nrf_ble_qwr \
  $(SDK_ROOT)/components/libraries/gpiote \
  $(SDK_ROOT)/components/libraries/button \
  $(SDK_ROOT)/modules/nrfx \
  $(SDK_ROOT)/components/libraries/twi_sensor \
  $(SDK_ROOT)/integration/nrfx/legacy \
  $(SDK_ROOT)/components/libraries/usbd \
  $(SDK_ROOT)/components/nfc/ndef/connection_handover/ep_oob_rec \
  $(SDK_ROOT)/external/segger_rtt \
  $(SDK_ROOT)/components/libraries/atomic_fifo \
  $(SDK_ROOT)/components/ble/ble_services/ble_lbs_c \
  $(SDK_ROOT)/components/nfc/ndef/connection_handover/ble_pair_lib \
  $(SDK_ROOT)/components/libraries/crypto \
  $(SDK_ROOT)/components/ble/ble_racp \
  $(SDK_ROOT)/components/libraries/fds \
  $(SDK_ROOT)/components/nfc/ndef/launchapp \
  $(SDK_ROOT)/components/libraries/atomic_flags \
  $(SDK_ROOT)/components/ble/ble_services/ble_hrs \
  $(SDK_ROOT)/components/ble/ble_services/ble_rscs \
  $(SDK_ROOT)/components/nfc/ndef/connection_handover/hs_rec \
  $(SDK_ROOT)/components/nfc/ndef/conn_hand_parser/ac_rec_parser \
  $(SDK_ROOT)/components/libraries/stack_guard \
  $(SDK_ROOT)/components/libraries/log/src \
  $(SDK_ROOT)/components/libraries/crypto/backend/cc310 \
  $(SDK_ROOT)/components/libraries/crypto/backend/cc310_bl \
  $(SDK_ROOT)/components/libraries/crypto/backend/mbedtls \
  $(SDK_ROOT)/components/libraries/crypto/backend/oberon \
  $(SDK_ROOT)/components/libraries/crypto/backend/micro_ecc \
  $(SDK_ROOT)/external/nrf_cc310/include \
  $(SDK_ROOT)/external/nrf_cc310_bl/include \
  $(SDK_ROOT)/components/libraries/crypto/backend/optiga \
  $(SDK_ROOT)/components/libraries/crypto/backend/nrf_sw \
  $(SDK_ROOT)/components/libraries/crypto/backend/nrf_hw \
  $(SDK_ROOT)/components/libraries/crypto/backend/cifra \

# lf_tag_em.c (nfctag/lf, built for every device type) includes lf_hitag2_data.h
# for its page-layout constants; that file only lives under rfid/reader/lf,
# which is otherwise an Ultra-only include path below. Lite builds need it too.
INC_FOLDERS += ${PROJ_DIR}/rfid/reader/lf

# Libraries common to all targets
LIB_FILES += \
  $(SDK_ROOT)/external/nrf_cc310/lib/cortex-m4/hard-float/libnrf_cc310_0.9.13.a \
  $(SDK_ROOT)/external/nrf_oberon/lib/cortex-m4/hard-float/liboberon_3.0.8.a \

ifeq	(${CURRENT_DEVICE_TYPE}, ${CHAMELEON_ULTRA})
ifeq ($(strip $(ENABLE_HF14B_SCAN)),1)
  INC_FOLDERS += $(SDK_ROOT)/external/nrf_oberon/include
  SRC_FILES +=\
    $(PROJ_DIR)/rfid/reader/hf/nfcb_decode.c \
    $(PROJ_DIR)/rfid/reader/hf/nfcb_reader.c \
    $(PROJ_DIR)/rfid/reader/hf/nfc_14b_4.c \
    $(PROJ_DIR)/rfid/reader/hf/nfc_emrtd_ec.c \
    $(PROJ_DIR)/rfid/reader/hf/nfc_14a_tcl.c \
    $(PROJ_DIR)/rfid/reader/hf/emrtd_link.c \
    $(PROJ_DIR)/rfid/reader/hf/nfc_14b_emrtd_bac.c \
    $(PROJ_DIR)/rfid/reader/hf/nfc_14b_emrtd_pace.c \
    $(PROJ_DIR)/rfid/reader/hf/nfc_14b_emrtd_sm.c \
    $(PROJ_DIR)/rfid/reader/hf/st25tb_reader.c \
    $(PROJ_DIR)/rfid/reader/hf/cts_reader.c
endif
# ST25TB emulation shares only the ISO15693 CRC (now inlined), not the 14B
# reader, so it builds independently of ENABLE_HF14B_SCAN.
ifeq ($(strip $(ENABLE_ST25TB_EMULATE)),1)
  SRC_FILES +=\
    $(PROJ_DIR)/rfid/st25tb/model.c \
    $(PROJ_DIR)/rfid/st25tb/receiver.c \
    $(PROJ_DIR)/rfid/nfctag/hf/nfc_st25tb.c \
    $(PROJ_DIR)/rfid/nfctag/hf/nfc_st25tb_radio.c \
    $(PROJ_DIR)/utils/rf_timeslot.c
endif
# Append reader module source code to compile list.
  SRC_FILES +=\
    $(PROJ_DIR)/rfid/reader/hf/mf1_toolbox.c \
    $(PROJ_DIR)/rfid/reader/hf/rc522.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_125khz_radio.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_em410x_data.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_em4x05_data.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_hitag2_data.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_gap.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_reader_generic.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_reader_data.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_reader_main.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_t55xx_data.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_hidprox_data.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_pac_data.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_ioprox_data.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_viking_data.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_jablotron_data.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_fdxb_data.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_psk_reader.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_pyramid_data.c \
    $(PROJ_DIR)/rfid/reader/lf/lf_paradox_data.c \

  INC_FOLDERS +=\
    ${PROJ_DIR}/rfid/reader/ \
    ${PROJ_DIR}/rfid/reader/hf \
    ${PROJ_DIR}/rfid/reader/lf \

  CFLAGS += -DPROJECT_CHAMELEON_ULTRA
  CFLAGS += -DCONFIG_LOGIC_HOOKS

# DESFire EV1 tag emulation. dfc-core's mbedTLS backend calls
# shim/mbedtls_compat.c, which routes AES to nrf_crypto (CC310) and DES/3DES
# to the vendored tiny-crypto-c, so no mbedTLS or OpenSSL dependency is added.
  DESFIRE_DIR := $(PROJ_DIR)/rfid/nfctag/hf/desfire
  # DES/3DES has no CC310 frontend: tiny-crypto-c (submodule, tag
  # flipper-v5.0.0), DES only. TC_DES_SBOX picks the generated config:
  # fast (default; table S-boxes, ~19x faster per its Cortex-M4 benchmark,
  # key-dependent timing) or constant-time (library default). See
  # crypto/tiny-crypto-c-config/README.txt.
  TC_DIR := $(DESFIRE_DIR)/crypto/tiny-crypto-c
  ifeq ($(wildcard $(TC_DIR)/src/des.c),)
    $(error tiny-crypto-c submodule missing; run: git submodule update --init)
  endif
  TC_DES_SBOX ?= fast
  TC_DES_SBOX := $(strip $(TC_DES_SBOX))
  ifeq ($(TC_DES_SBOX),constant-time)
    TC_FINGERPRINT := 0xd9c742fe19fe8907ULL
  else ifeq ($(TC_DES_SBOX),fast)
    TC_FINGERPRINT := 0x594a258bc047f484ULL
  else
    $(error TC_DES_SBOX must be constant-time or fast)
  endif

  SRC_FILES +=\
    $(DESFIRE_DIR)/desfire_shim.c \
    $(DESFIRE_DIR)/nfc_desfire.c \
    $(PROJ_DIR)/rfid/nfctag/hf/nfc_mfplus.c \
    $(DESFIRE_DIR)/src/dfc_virtual_picc.c \
    $(DESFIRE_DIR)/src/dfc_emulator.c \
    $(DESFIRE_DIR)/src/dfc_emulator_access.c \
    $(DESFIRE_DIR)/src/dfc_emulator_commands.c \
    $(DESFIRE_DIR)/src/dfc_emulator_commands_auth.c \
    $(DESFIRE_DIR)/src/dfc_emulator_commands_data.c \
    $(DESFIRE_DIR)/src/dfc_emulator_commands_keys.c \
    $(DESFIRE_DIR)/src/dfc_emulator_commands_lifecycle.c \
    $(DESFIRE_DIR)/src/dfc_emulator_commands_metadata.c \
    $(DESFIRE_DIR)/src/dfc_emulator_commands_proximity.c \
    $(DESFIRE_DIR)/src/dfc_emulator_commands_records.c \
    $(DESFIRE_DIR)/src/dfc_emulator_commands_transactions.c \
    $(DESFIRE_DIR)/src/dfc_emulator_crypto.c \
    $(DESFIRE_DIR)/src/dfc_emulator_iso7816.c \
    $(DESFIRE_DIR)/src/dfc_credential.c \
    $(DESFIRE_DIR)/src/dfc_der.c \
    $(DESFIRE_DIR)/src/dfc_secure_messaging.c \
    $(DESFIRE_DIR)/src/dfc_common.c \
    $(DESFIRE_DIR)/src/dfc_crypto.c \
    $(DESFIRE_DIR)/src/dfc_crypto_des_chain.c \
    $(DESFIRE_DIR)/src/dfc_crypto_disabled.c \
    $(DESFIRE_DIR)/src/dfc_profile.c \
    $(DESFIRE_DIR)/src/dfc_ev2.c \
    $(DESFIRE_DIR)/src/dfc_ev2_command.c \
    $(DESFIRE_DIR)/src/dfc_ev2_crypto.c \
    $(DESFIRE_DIR)/src/dfc_command.c \
    $(DESFIRE_DIR)/src/dfc_reader.c \
    $(DESFIRE_DIR)/src/aes_cmac.c \
    $(DESFIRE_DIR)/src/des_cmac.c \
    $(DESFIRE_DIR)/src/dfc_an10922.c \
    $(DESFIRE_DIR)/src/dfc_sdm.c \
    $(DESFIRE_DIR)/src/dfc_transaction_mac.c \
    $(DESFIRE_DIR)/src/dfc_response.c \
    $(DESFIRE_DIR)/src/dfc_model.c \
    $(DESFIRE_DIR)/src/dfc_tlv.c \
    $(DESFIRE_DIR)/src/dfc_base.c \
    $(DESFIRE_DIR)/src/dfc_file.c \
    $(DESFIRE_DIR)/src/dfc_aes_session.c \
    $(DESFIRE_DIR)/src/dfc_challenge.c \
    $(TC_DIR)/src/common.c \
    $(TC_DIR)/src/des.c \
    $(TC_DIR)/src/des_modes.c \
    $(TC_DIR)/src/des_mac.c \
    $(TC_DIR)/src/des_bindings.c \
    $(TC_DIR)/src/block_modes.c \
    $(TC_DIR)/src/tlv.c \
    $(TC_DIR)/src/tlv_walk.c \
    $(TC_DIR)/src/tlv_write.c \
    $(DESFIRE_DIR)/shim/mbedtls_compat.c \

  # PACE curves micro-ecc lacks: tiny-crypto ec.c, configured only for these
  # two objects (workspace size in nfc_emrtd_ec.c must match).
  ifeq ($(strip $(ENABLE_HF14B_SCAN)),1)
    SRC_FILES += $(TC_DIR)/src/ec.c
    TC_EC_FLAGS := -UTC_USER_CONFIG -UTC_EXPECTED_CONFIG_FINGERPRINT \
                   -DTC_USER_CONFIG=\"tc_ec_config.h\"
  endif

  INC_FOLDERS +=\
    ${DESFIRE_DIR} \
    ${DESFIRE_DIR}/src \
    ${DESFIRE_DIR}/port \
    $(TC_DIR)/src \
    $(DESFIRE_DIR)/crypto/tiny-crypto-c-config/$(TC_DES_SBOX) \
    ${DESFIRE_DIR}/shim \

  CFLAGS += -DDFC_BUILD_PROFILE=DFC_PROFILE_FULL_EV3
  CFLAGS += -DDFC_CRYPTO_BACKEND_MBEDTLS=1
  CFLAGS += -DTC_USER_CONFIG=\"tc_user_config.h\" -DTC_EXPECTED_CONFIG_FINGERPRINT=$(TC_FINGERPRINT)
  # The device emulates; it does not read or write credential files, so neither
  # codec is built. The text codec would also pull in formatted output.
  CFLAGS += -DDFC_ENABLE_TEXT_CODEC=0
  CFLAGS += -DPROJECT_DESFIRE_EMULATION
  CFLAGS += -DDFC_FIRMWARE_BUILD
# Device capacity limits. These fix sizeof(DfcCredential), which fixes the
# persisted slot record layout -- changing any of them invalidates stored
# DESFire slots, so treat them as frozen once released.
#
# Ceiling is the _Static_assert in nfc_desfire.c: slot record must fit one
# 8192B FDS page (8136B after record overhead). ARM sizes with dfc-core 2.3.0:
# credential 4140B, record 4432B.
CFLAGS += -DDFC_KEY_POOL_SIZE=448
CFLAGS += -DDFC_MAX_APPS=4 -DDFC_MAX_KEYS=14 -DDFC_MAX_FILES=8
CFLAGS += -DDFC_FILE_POOL_SIZE=1024 -DDFC_MAX_FILE_DATA=1024

# The credential codec runs once per load, never per frame. Its writer makes two
# passes over the same body callbacks, and at -O3 GCC devirtualises and inlines
# every one of them at every call site, which costs roughly 15 KiB of flash for
# no useful speed. Build this one translation unit for size; the trailing -Os
# wins over the global -O3.
%/dfc_der.c.o: CFLAGS += -Os

# hf 14b scan runs once per command, not per frame; -O3 inlining/unrolling of
# the correlator loop buys nothing here and costs real flash. Same trade as
# dfc_der.c above.
%/nfcb_decode.c.o: CFLAGS += -Os
%/nfcb_reader.c.o: CFLAGS += -Os
%/st25tb_reader.c.o: CFLAGS += -Os

# Pooled-mode state machines run at button/host cadence, not per sample, so -O3
# inlining buys nothing and costs flash that limits how many modes fit. Build
# just these (the ones that share the scratch arena) for size. Deliberately NOT
# the framework glue or the non-pooled modes: a build without any pooled mode
# (e.g. usb_net + gdb_gateway) must compile byte-for-byte as on main, since its
# RAM sits at the cliff where a code-size shift tips .bss padding. The
# timing-critical RF receive lives in the separate <proto>/*_radio.c files and
# keeps -O3.
STANDALONE_SIZE_OBJS := mode_authtrace mode_emultrace mode_hf14a_tap_sniff \
                        mode_nfc_canary nfc_canary_core mode_relay mode_zigbee \
                        mode_esb mode_esb_promisc mode_u2f mode_autoclone
$(foreach o,$(STANDALONE_SIZE_OBJS),$(eval %/$(o).c.o: CFLAGS += -Os))

# Host-command and reader-side code: USB/BLE or reader paced, not per bit.
# -O3 costs tens of KB here. Card emulation and RF paths keep -O3.
FLASH_SIZE_OBJS := app_cmd logflash wiegand dfc_reader dfc_credential \
                   nfc_14b_4 nfc_14b_emrtd_bac nfc_14b_emrtd_pace nfc_14b_emrtd_sm \
                   nfc_14a_tcl emrtd_link nfc_emrtd_ec ec uECC \
                   gdb_rsp mode_gdb_gateway
# -fgnu89-inline: some sources rely on plain `inline` emitting a symbol.
# -U: mf1_crapto1.h only inlines filter() when the whole build is not -Os.
$(foreach o,$(FLASH_SIZE_OBJS),$(eval %/$(o).c.o: CFLAGS += -Os -fgnu89-inline -U__OPTIMIZE_SIZE__))
%/ec.c.o %/nfc_emrtd_ec.c.o: CFLAGS += $(TC_EC_FLAGS)

# dfc-core 2.3.0 does not fit at -O3. Build card admin and codec parts for size;
# auth, data, records and crypto keep -O3.
DESFIRE_SIZE_OBJS := dfc_model dfc_tlv dfc_file tlv tlv_walk tlv_write \
                     dfc_emulator_commands_lifecycle dfc_emulator_commands_metadata \
                     dfc_emulator_commands_keys
$(foreach o,$(DESFIRE_SIZE_OBJS),$(eval %/$(o).c.o: CFLAGS += -Os))

# Same for housekeeping code with no RF timing: BLE bonding, logging, storage,
# USB CDC, LEDs, startup. Room for the heavy standalone modes.
SYSTEM_SIZE_OBJS := app_main ble_main rgb_marquee nrf_log_frontend SEGGER_RTT \
                    fds fds_util peer_manager peer_manager_handler gatt_cache_manager \
                    security_dispatcher security_manager id_manager pm_buffer \
                    peer_data_storage peer_database peer_id gattc_cache_manager \
                    gatts_cache_manager app_usbd app_usbd_core app_usbd_cdc_acm \
                    app_usbd_string_desc
$(foreach o,$(SYSTEM_SIZE_OBJS),$(eval %/$(o).c.o: CFLAGS += -Os))

# False positive: dfc_emulator_abort_transaction_snapshot loops `index <
# emulator->credential->num_files` over a DFC_MAX_FILES-sized array. Every
# site that increments num_files (dfc_der.c's decoder, dfc_credential.c's
# live file-create path) gates on `>= DFC_MAX_FILES` first, so it can never
# exceed the array bound -- but at -O3 GCC splits this function into a cold
# path (the ".part.0" in the diagnostic) and loses that invariant across the
# split. Demote to a warning for this one object rather than disable
# array-bounds checking globally.
%/dfc_emulator.c.o: CFLAGS += -Wno-error=array-bounds

$(info  Chameleon Ultra <Application>: reader and tag emulation module enable.)
else ifeq (${CURRENT_DEVICE_TYPE}, ${CHAMELEON_LITE})

  CFLAGS += -DPROJECT_CHAMELEON_LITE

$(info  Chameleon Lite <Application>: tag emulation module enable.)
else
$(error Chameleon <Application>: No device type define.)
endif


ifeq (${NRF_LOG_UART_ON_SWO_ENABLED}, 1)
SRC_FILES += \
  $(SDK_ROOT)/components/libraries/log/src/nrf_log_backend_uart.c \
  $(SDK_ROOT)/integration/nrfx/legacy/nrf_drv_uart.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_uarte.c

  CFLAGS += -DNRFX_UARTE_ENABLED=1 -DNRFX_UARTE0_ENABLED=1
  CFLAGS += -DNRF_LOG_BACKEND_UART_ENABLED=1
#define NRF_GPIO_PIN_MAP(port, pin) (((port) << 5) | ((pin) & 0x1F))
#define NRF_LOG_BACKEND_UART_TX_PIN NRF_GPIO_PIN_MAP(1, 0)
  CFLAGS += -DNRF_LOG_BACKEND_UART_TX_PIN=32
# 30801920 = 115200 baud
  CFLAGS += -DNRF_LOG_BACKEND_UART_BAUDRATE=30801920
  CFLAGS += -DNRF_LOG_BACKEND_UART_TEMP_BUFFER_SIZE=64

$(info  Chameleon <Application>: enable NRF_LOG on UART via SWO pin.)
endif

ifeq ($(strip $(FLASHER)),1)
SRC_FILES += \
  $(PROJ_DIR)/utils/flasher.c \
  $(PROJ_DIR)/utils/flasher_blob.S
INC_FOLDERS += ../flasher/src
endif

ifeq (${SDK_VALIDATION}, 1)
SRC_FILES += \
  $(SRC_COMMON)/sdk_validation.c
endif

# Optimization flags.
# OPT_SIZE=1 builds the whole app for size (-Os) to reclaim flash when a feature
# combo (e.g. usb_net + gdb_gateway + 14b + a mode) overflows FLASH. This also
# changes the hot LF/RF/crypto paths, which are tuned at -O3, so verify timing
# on hardware before relying on it. The per-file -Os overrides above are a
# subset of this and remain in effect either way.
OPT_SIZE ?= 0
ifeq ($(strip $(OPT_SIZE)),1)
OPT = -Os -g3 -fgnu89-inline
else
OPT = -O3 -g3
endif
# LTO=1 is an alternative flash lever (cross-TU inlining); same hardware-timing
# caveat, and some SDK units are sensitive to it.
ifeq ($(strip $(LTO)),1)
OPT += -flto
endif

# C flags common to all targets
CFLAGS += $(OPT)
CFLAGS += -DAPP_TIMER_V2
CFLAGS += -DAPP_TIMER_V2_RTC1_ENABLED
# CFLAGS += -DCONFIG_GPIO_AS_PINRESET
CFLAGS += -DFLOAT_ABI_HARD
CFLAGS += -DNRF52840_XXAA
CFLAGS += -DNRF_SD_BLE_API_VERSION=7
CFLAGS += -DS140
CFLAGS += -DSOFTDEVICE_PRESENT
CFLAGS += -mcpu=cortex-m4
CFLAGS += -mthumb -mabi=aapcs
CFLAGS += -Wall -Werror
CFLAGS += -mfloat-abi=hard -mfpu=fpv4-sp-d16
# keep every function in a separate section, this allows linker to discard unused ones
CFLAGS += -ffunction-sections -fdata-sections -fno-strict-aliasing
CFLAGS += -fno-builtin -fshort-enums

# Versioning flags
CFLAGS += -DGIT_VERSION=\"$(GIT_VERSION)\"
ifndef APP_FW_VER_MAJOR
$(error APP_FW_VER_MAJOR is not defined, please define it)
endif
ifndef APP_FW_VER_MINOR
$(error APP_FW_VER_MINOR is not defined, please define it)
endif
CFLAGS += -DAPP_FW_VER_MAJOR=$(APP_FW_VER_MAJOR) -DAPP_FW_VER_MINOR=$(APP_FW_VER_MINOR)

# Bootloader version shown by `hw blver` — compile-time, ships in the app UF2
BL_VERSION ?= 0
CFLAGS += -DBL_VERSION=$(BL_VERSION)
APP_VERSION ?= 0
CFLAGS += -DAPP_VERSION=$(APP_VERSION)
CFLAGS += -DAPP_GIT_REV=\"$(if $(GIT_REV),g$(GIT_REV)$(GIT_DIRTY))\"

# C++ flags common to all targets
CXXFLAGS += $(OPT)
# Assembler flags common to all targets
ASMFLAGS += -g3
ASMFLAGS += -mcpu=cortex-m4
ASMFLAGS += -mthumb -mabi=aapcs
ASMFLAGS += -mfloat-abi=hard -mfpu=fpv4-sp-d16
ASMFLAGS += -DAPP_TIMER_V2
ASMFLAGS += -DAPP_TIMER_V2_RTC1_ENABLED

ASMFLAGS += -DCONFIG_GPIO_AS_PINRESET
# "WDTF", must match bl_recovery.c
ASMFLAGS += -DFW_WDT_MARKER=0x46544457
ASMFLAGS += -DFLOAT_ABI_HARD
ASMFLAGS += -DNRF52840_XXAA
ASMFLAGS += -DNRF_SD_BLE_API_VERSION=7
ASMFLAGS += -DS140
ASMFLAGS += -DSOFTDEVICE_PRESENT

# Linker flags
LDFLAGS += $(OPT)
LDFLAGS += -mthumb -mabi=aapcs -L$(SDK_ROOT)/modules/nrfx/mdk -L${LD_DIR} -T$(LINKER_SCRIPT)
LDFLAGS += -mcpu=cortex-m4
LDFLAGS += -mfloat-abi=hard -mfpu=fpv4-sp-d16
# let linker dump unused sections
LDFLAGS += -Wl,--gc-sections
# use newlib in nano version
LDFLAGS += --specs=nano.specs

application: CFLAGS += -D__HEAP_SIZE=4096
application: CFLAGS += -D__STACK_SIZE=8192
application: ASMFLAGS += -D__HEAP_SIZE=4096
application: ASMFLAGS += -D__STACK_SIZE=8192

# Add standard libraries at the very end of the linker input, after all objects
# that may need symbols provided by these libraries.
LIB_FILES += -lc -lnosys -lm


.PHONY: default help

# Default target - first one defined
default: application

# Print all targets that can be built
help:
	@echo following targets are available:
	@echo		application
	@echo		flash_softdevice
	@echo		sdk_config - starting external tool for editing sdk_config.h
	@echo		flash      - flashing binary

# usb_net / acr122u: the nRF SDK USB stack is replaced by TinyUSB. usb_net
# adds CDC-ECM/RNDIS + lwIP; acr122u adds a custom CCID class (no lwIP).
# Fetch the pinned sources first: ../fetch_usbnet_deps.sh (used by either).
ifneq ($(and $(filter 1,$(strip $(STANDALONE_USB_NET))),$(filter 1,$(strip $(STANDALONE_ACR122U)))),)
$(error STANDALONE_USB_NET and STANDALONE_ACR122U cannot both be built in yet -- \
usb_main_tusb.c has one profile-switch descriptor set at a time; see its top comment)
endif
ifneq ($(filter 1,$(strip $(STANDALONE_USB_NET)) $(strip $(STANDALONE_ACR122U))),)
USBNET_DEPS ?= ../deps
TINYUSB     := $(USBNET_DEPS)/tinyusb
ifeq ($(wildcard $(TINYUSB)/src/tusb.c),)
$(error TinyUSB not found in $(USBNET_DEPS); run ../fetch_usbnet_deps.sh)
endif
SRC_FILES := $(filter-out \
  $(PROJ_DIR)/usb_main.c \
  $(SDK_ROOT)/components/libraries/usbd/app_usbd.c \
  $(SDK_ROOT)/components/libraries/usbd/class/cdc/acm/app_usbd_cdc_acm.c \
  $(SDK_ROOT)/components/libraries/usbd/app_usbd_core.c \
  $(SDK_ROOT)/components/libraries/usbd/app_usbd_serial_num.c \
  $(SDK_ROOT)/components/libraries/usbd/app_usbd_string_desc.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_usbd.c, \
  $(SRC_FILES))
SRC_FILES += \
  $(PROJ_DIR)/usb_main_tusb.c \
  $(TINYUSB)/src/tusb.c \
  $(TINYUSB)/src/common/tusb_fifo.c \
  $(TINYUSB)/src/device/usbd.c \
  $(TINYUSB)/src/device/usbd_control.c \
  $(TINYUSB)/src/class/cdc/cdc_device.c \
  $(TINYUSB)/src/portable/nordic/nrf5x/dcd_nrf5x.c
INC_FOLDERS += \
  $(SDK_ROOT)/modules/nrfx/drivers/src \
  $(TINYUSB)/src

ifeq ($(strip $(STANDALONE_USB_NET)),1)
USBNET_CLASS ?= ecm
USBNET_CLASS := $(strip $(USBNET_CLASS))
USBNET_MTU  ?= 1514
USBNET_MTU  := $(strip $(USBNET_MTU))
# USBNET_CLASS is only the default; `standalone config usb-net --class` overrides it
ifeq ($(USBNET_CLASS),rndis)
CFLAGS      += -DUSBNET_DEFAULT_RNDIS=1
else ifneq ($(USBNET_CLASS),ecm)
$(error USBNET_CLASS must be ecm or rndis)
endif
CFLAGS      += -DCFG_TUD_NET_MTU=$(USBNET_MTU)
LWIP        := $(USBNET_DEPS)/lwip
ifeq ($(wildcard $(LWIP)/src/core/init.c),)
$(error lwIP not found in $(USBNET_DEPS); run ../fetch_usbnet_deps.sh)
endif
SRC_FILES += \
  $(PROJ_DIR)/usbnet/usbnet.c \
  $(PROJ_DIR)/standalone_modes/mode_usb_net.c \
  $(TINYUSB)/src/class/net/ecm_rndis_device.c \
  $(TINYUSB)/lib/networking/rndis_reports.c \
  $(TINYUSB)/lib/networking/dhserver.c \
  $(wildcard $(LWIP)/src/core/*.c) \
  $(filter-out $(LWIP)/src/core/ipv4/dhcp.c,$(wildcard $(LWIP)/src/core/ipv4/*.c)) \
  $(LWIP)/src/apps/mdns/mdns.c \
  $(LWIP)/src/apps/mdns/mdns_domain.c \
  $(LWIP)/src/apps/mdns/mdns_out.c \
  $(LWIP)/src/netif/ethernet.c
INC_FOLDERS += \
  $(PROJ_DIR)/usbnet \
  $(TINYUSB)/lib/networking \
  $(LWIP)/src/include
endif

ifeq ($(strip $(STANDALONE_ACR122U)),1)
SRC_FILES += \
  $(PROJ_DIR)/usb_ccid/ccid.c \
  $(PROJ_DIR)/usb_ccid/ccid_apdu.c \
  $(PROJ_DIR)/standalone_modes/mode_acr122u.c
INC_FOLDERS += \
  $(PROJ_DIR)/usb_ccid
endif

# TinyUSB and lwIP are not on any RF timing path, and at the global -O3 they
# don't fit next to the rest of the image. Build them for size. The nRF5x
# device controller driver (EasyDMA/ISR) stays at -O3.
USBNET_OS_SRC := $(filter-out %/dcd_nrf5x.c,$(filter $(TINYUSB)/% $(LWIP)/%,$(SRC_FILES)))
$(foreach f,$(notdir $(USBNET_OS_SRC)),$(eval %/$(f).o: CFLAGS += -Os))
endif

TEMPLATE_PATH := $(SDK_ROOT)/components/toolchain/gcc

include ../Makefile.defs
include $(TEMPLATE_PATH)/Makefile.common

# need to be called after $(TEMPLATE_PATH)/Makefile.common
CC_VERSION = $(shell $(CC) -dumpversion 2>/dev/null|sed 's/\..*//')
CC_VERSION := $(or $(strip $(CC_VERSION)),0)
# usage example:
#ifeq ($(shell expr $(CC_VERSION) \>= 12), 1)
#    CFLAGS += -Wno-error=sizeof-array-div
#endif

$(foreach target, $(TARGETS), $(call define_target, $(target)))

ifeq ($(strip $(FLASHER)),1)
.PHONY: flasher_force
../objects/flasher.bin: flasher_force
	+$(MAKE) --no-print-directory -C ../flasher CURRENT_DEVICE_TYPE=$(CURRENT_DEVICE_TYPE)
$(OUTPUT_DIRECTORY)/application/flasher_blob.S.o: ../objects/flasher.bin
endif

.PHONY: flash flash_softdevice erase config

# Flash the program
flash: default
	@echo Flashing: $(OUTPUT_DIRECTORY)/application.hex
	nrfjprog -f nrf52 --program $(OUTPUT_DIRECTORY)/application.hex --sectorerase
	nrfjprog -f nrf52 --reset

# Flash softdevice
flash_softdevice:
	@echo Flashing: s140_nrf52_7.2.0_softdevice.hex
	nrfjprog -f nrf52 --program $(SDK_ROOT)/components/softdevice/s140/hex/s140_nrf52_7.2.0_softdevice.hex --sectorerase
	nrfjprog -f nrf52 --reset

# Flash with ST-Link + OpenOCD
flash_stlink:
	@echo Generating settings...
	nrfutil settings generate --family NRF52840 --application $(OUTPUT_DIRECTORY)/application.hex --application-version 1 --bootloader-version 1 --bl-settings-version 2 $(OUTPUT_DIRECTORY)/settings.hex
	@echo Merging required files
	mergehex --merge $(OUTPUT_DIRECTORY)/bootloader.hex $(OUTPUT_DIRECTORY)/settings.hex --output $(OUTPUT_DIRECTORY)/bootloader_settings.hex
	mergehex --merge $(OUTPUT_DIRECTORY)/bootloader_settings.hex $(OUTPUT_DIRECTORY)/application.hex $(SDK_ROOT)/components/softdevice/s140/hex/s140_nrf52_7.2.0_softdevice.hex --output $(OUTPUT_DIRECTORY)/project.hex
	@echo Flashing...
	openocd -f interface/stlink.cfg -f target/nrf52.cfg -c "program $(OUTPUT_DIRECTORY)/project.hex verify reset ; shutdown"

erase:
	nrfjprog -f nrf52 --eraseall

# Erase with ST-Link
erase_stlink:
	openocd -f interface/stlink.cfg -f target/nrf52.cfg -c "flash init; init; reset halt; flash erase_sector 0 1 last; exit"
	@echo Successfully deleted everything!

SDK_CONFIG_FILE := ./${PROJ_DIR}/sdk_config.h
CMSIS_CONFIG_TOOL := $(SDK_ROOT)/external_tools/cmsisconfig/CMSIS_Configuration_Wizard.jar
config:
	java -jar $(CMSIS_CONFIG_TOOL) $(SDK_CONFIG_FILE)
