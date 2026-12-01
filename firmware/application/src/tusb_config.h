/* TinyUSB configuration, shared by both TinyUSB-based builds
 * (STANDALONE_USB_NET=1 and STANDALONE_USB_CCID=1 -- see usb_main_tusb.c's
 * top comment for why only one of the two is built at a time). CDC is
 * common to both profiles (the CLI link); ECM/RNDIS only applies to
 * usb_net, and the CCID class has no CFG_TUD_* switch of its own since
 * it's a custom class driver (usb_ccid/ccid.c), not a built-in TinyUSB
 * class. */
#pragma once

#define CFG_TUSB_MCU             OPT_MCU_NRF5X
#define CFG_TUSB_OS              OPT_OS_NONE
#define CFG_TUSB_DEBUG           0
/* nRF5 SDK 17.1 ships MDK 8.40.3 = nrfx 1.9.x */
#define CFG_TUD_NRF_NRFX_VERSION 1

#define CFG_TUD_ENABLED          1
#define CFG_TUD_MAX_SPEED        OPT_MODE_FULL_SPEED
#define CFG_TUD_ENDPOINT0_SIZE   64

#define CFG_TUD_CDC              1
#define CFG_TUD_CDC_EP_BUFSIZE   64
#define CFG_TUD_CDC_RX_BUFSIZE   256
#define CFG_TUD_CDC_TX_BUFSIZE   512

#if CONFIG_STANDALONE_USB_NET
#define CFG_TUD_ECM_RNDIS        1
#define CFG_TUD_NCM              0
/* Frame size reported to the host. 600 holds a full TCP segment (MSS 536 + 40
 * + 14) and saves ~1.8 KB; the Makefile sets 1514 for RNDIS, which Windows
 * needs. Override with USBNET_MTU. */
#ifndef CFG_TUD_NET_MTU
#define CFG_TUD_NET_MTU          600
#endif
#else
#define CFG_TUD_ECM_RNDIS        0
#define CFG_TUD_NCM              0
#endif

#define CFG_TUD_MSC              0
#define CFG_TUD_HID              0
#define CFG_TUD_MIDI             0
#define CFG_TUD_VENDOR           0
