/*
 * usb_msc_data.h - read-only USB drive exposing stored standalone results.
 *
 * Build with USB_MSC_DATA=1. One file per standalone mode that has a
 * persisted result: MODExx.BIN (xx = hex mode id), plus INFO.TXT.
 *
 * The drive is attached at runtime: always when the usb_msc mode config has
 * auto on, or while that mode is armed. Changes made with USB attached take
 * effect on the next USB attach.
 */
#ifndef USB_MSC_DATA_H
#define USB_MSC_DATA_H

#include <stdbool.h>
#include <stddef.h>

#if CONFIG_USB_MSC_DATA
void   usb_msc_data_boot(void);               /* load stored config, before USB is enabled */
void   usb_msc_data_apply(void);              /* attach/detach if USBD is disabled */
void   usb_msc_data_set_auto(bool on);
void   usb_msc_data_set_armed(bool on);
size_t usb_msc_data_get_status(char *out, size_t out_max);
#else
#define usb_msc_data_boot()  ((void)0)
#define usb_msc_data_apply() ((void)0)
#endif

#endif
