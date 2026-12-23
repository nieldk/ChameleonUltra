# Standalone UF2 flasher, loaded by the app (hw flasher).
include ../Makefile.defs

OUTPUT_DIRECTORY := ../objects/flasher_build
SDK_ROOT         := ../nrf52_sdk
SRC_COMMON       := ../common
PROJ_DIR         := ./src
TARGETS          := flasher
CURRENT_DEVICE_TYPE ?= ultra

$(OUTPUT_DIRECTORY)/flasher.out: LINKER_SCRIPT := flasher.ld

SRC_FILES += \
  $(PROJ_DIR)/main.c \
  $(PROJ_DIR)/flasher_core.c \
  $(SRC_COMMON)/hw_connect.c \
  $(SRC_COMMON)/libc_nano_stubs.c \
  $(SDK_ROOT)/modules/nrfx/mdk/gcc_startup_nrf52840.S \
  $(SDK_ROOT)/modules/nrfx/mdk/system_nrf52840.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_clock.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_power.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_systick.c \
  $(SDK_ROOT)/modules/nrfx/drivers/src/nrfx_usbd.c \
  $(SDK_ROOT)/modules/nrfx/hal/nrf_nvmc.c \
  $(SDK_ROOT)/modules/nrfx/soc/nrfx_atomic.c \
  $(SDK_ROOT)/integration/nrfx/legacy/nrf_drv_clock.c \
  $(SDK_ROOT)/integration/nrfx/legacy/nrf_drv_power.c \
  $(SDK_ROOT)/components/libraries/usbd/app_usbd.c \
  $(SDK_ROOT)/components/libraries/usbd/app_usbd_core.c \
  $(SDK_ROOT)/components/libraries/usbd/app_usbd_serial_num.c \
  $(SDK_ROOT)/components/libraries/usbd/app_usbd_string_desc.c \
  $(SDK_ROOT)/components/libraries/usbd/class/msc/app_usbd_msc.c \
  $(SDK_ROOT)/components/libraries/util/app_util_platform.c \
  $(SDK_ROOT)/components/libraries/crc32/crc32.c \
  $(SDK_ROOT)/components/libraries/atomic_fifo/nrf_atfifo.c \
  $(SDK_ROOT)/components/libraries/atomic/nrf_atomic.c \

INC_FOLDERS += \
  $(PROJ_DIR) \
  $(SRC_COMMON) \
  ../bootloader/src \
  $(SDK_ROOT)/components \
  $(SDK_ROOT)/components/libraries/atomic \
  $(SDK_ROOT)/components/libraries/atomic_fifo \
  $(SDK_ROOT)/components/libraries/block_dev \
  $(SDK_ROOT)/components/libraries/bootloader \
  $(SDK_ROOT)/components/libraries/bootloader/dfu \
  $(SDK_ROOT)/components/libraries/crc32 \
  $(SDK_ROOT)/components/libraries/delay \
  $(SDK_ROOT)/components/libraries/experimental_section_vars \
  $(SDK_ROOT)/components/libraries/log \
  $(SDK_ROOT)/components/libraries/log/src \
  $(SDK_ROOT)/components/libraries/strerror \
  $(SDK_ROOT)/components/libraries/svc \
  $(SDK_ROOT)/components/libraries/usbd \
  $(SDK_ROOT)/components/libraries/usbd/class/msc \
  $(SDK_ROOT)/components/libraries/util \
  $(SDK_ROOT)/components/softdevice/common \
  $(SDK_ROOT)/components/softdevice/s140/headers \
  $(SDK_ROOT)/components/softdevice/s140/headers/nrf52 \
  $(SDK_ROOT)/components/toolchain/cmsis/include \
  $(SDK_ROOT)/external/utf_converter \
  $(SDK_ROOT)/external/fprintf \
  $(SDK_ROOT)/integration/nrfx \
  $(SDK_ROOT)/integration/nrfx/legacy \
  $(SDK_ROOT)/modules/nrfx \
  $(SDK_ROOT)/modules/nrfx/drivers/include \
  $(SDK_ROOT)/modules/nrfx/hal \
  $(SDK_ROOT)/modules/nrfx/mdk \

OPT = -Os -g3 -flto

ifeq ($(CURRENT_DEVICE_TYPE),lite)
CFLAGS += -DPROJECT_CHAMELEON_LITE
else
CFLAGS += -DPROJECT_CHAMELEON_ULTRA
endif

# USB mass storage only, no SoftDevice, no logging (overrides sdk_config.h)
CFLAGS += -DNRF_LOG_ENABLED=0
CFLAGS += -DNRF_SDH_ENABLED=0
CFLAGS += -DAPP_USBD_ENABLED=1
CFLAGS += -DAPP_USBD_MSC_ENABLED=1
CFLAGS += -DAPP_USBD_CDC_ACM_ENABLED=0
CFLAGS += -DAPP_USBD_CONFIG_EVENT_QUEUE_ENABLE=1
CFLAGS += -DAPP_USBD_CONFIG_EVENT_QUEUE_SIZE=32
CFLAGS += -DAPP_USBD_STRINGS_PRODUCT_EXTERN=0
CFLAGS += -D'APP_USBD_STRINGS_PRODUCT=APP_USBD_STRING_DESC("ChameleonUltra Flasher")'

CFLAGS += $(OPT)
CFLAGS += -DFLOAT_ABI_HARD -DNRF52840_XXAA -DS140
CFLAGS += -mcpu=cortex-m4 -mthumb -mabi=aapcs -mfloat-abi=hard -mfpu=fpv4-sp-d16
CFLAGS += -Wall -Werror
CFLAGS += -ffunction-sections -fdata-sections -fno-strict-aliasing -fno-builtin -fshort-enums
CFLAGS += -D__HEAP_SIZE=0 -D__STACK_SIZE=4096

ASMFLAGS += -g3 -mcpu=cortex-m4 -mthumb -mabi=aapcs -mfloat-abi=hard -mfpu=fpv4-sp-d16
ASMFLAGS += -DFLOAT_ABI_HARD -DNRF52840_XXAA -D__HEAP_SIZE=0 -D__STACK_SIZE=4096

LDFLAGS += $(OPT)
LDFLAGS += -mthumb -mabi=aapcs -L$(SDK_ROOT)/modules/nrfx/mdk -T$(LINKER_SCRIPT)
LDFLAGS += -mcpu=cortex-m4 -mfloat-abi=hard -mfpu=fpv4-sp-d16
LDFLAGS += -Wl,--gc-sections --specs=nano.specs

LIB_FILES += -lc -lnosys -lm

.PHONY: default bin

default: bin

TEMPLATE_PATH := $(SDK_ROOT)/components/toolchain/gcc

include $(TEMPLATE_PATH)/Makefile.common

ifeq ($(shell expr $(shell $(CC) -dumpversion | cut -f1 -d.) \>= 12),1)
    CFLAGS += --param=min-pagesize=0
endif

$(foreach target, $(TARGETS), $(call define_target, $(target)))

bin: flasher
	$(OBJCOPY) -O binary $(OUTPUT_DIRECTORY)/flasher.out ../objects/flasher.bin
