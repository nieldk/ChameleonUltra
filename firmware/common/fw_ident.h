/* Firmware identity blocks and the pure checks the bootloader and the app
 * run before accepting an image. No SDK dependencies (host-testable). */
#ifndef FW_IDENT_H__
#define FW_IDENT_H__

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define FW_APP_BASE         0x00027000UL
#define FW_APP_END          0x000F3000UL   /* bootloader start */
#define FW_BL_BASE          0x000F3000UL
#define FW_BL_SIZE          0x0000B000UL
#define FW_RAM_BASE         0x20000000UL
#define FW_RAM_END          0x20040000UL

/* Device ids match chameleon_device_type_t and the DFU hw_version. */
#define FW_DEV_ULTRA        0u
#define FW_DEV_LITE         1u

/* Bootloader capabilities an app may require (bl_info_t.features). */
#define FW_BL_FEAT_UF2      (1u << 0)
#define FW_BL_FEAT_CDC_DFU  (1u << 1)
#define FW_BL_FEAT_RAW_APP  (1u << 2)
#define FW_BL_FEAT_GDB      (1u << 3)

/* GPREGRET2 bit 1: bootloader "monitor debug", app halts for gdb after init. */
#define FW_GPREGRET2_DEBUG  (1u << 1)

/* App identity block: first bytes after the 0x200 vector table. */
#define APP_INFO_OFFSET     0x200u
#define APP_INFO_ADDR       (FW_APP_BASE + APP_INFO_OFFSET)
#define APP_INFO_MAGIC      0x4E495041UL   /* "APIN" */
#define APP_INFO_LAYOUT     1
#define APP_INFO_UNSTAMPED  0xFFFFFFFFUL

typedef struct {
    uint32_t magic;
    uint16_t layout;
    uint16_t size;          /* sizeof(app_info_t) */
    uint32_t version;       /* APP_VERSION from build.sh */
    uint8_t  device;        /* FW_DEV_* */
    uint8_t  reserved0[3];
    uint16_t bl_layout_min; /* lowest bl_info layout this app supports */
    uint16_t reserved1;
    uint32_t bl_features;   /* FW_BL_FEAT_* the app needs from the bootloader */
    uint32_t image_size;    /* bytes from FW_APP_BASE; stamped after link */
    uint32_t image_crc;     /* CRC32 of the image, this field read as 0 */
    char     rev[16];       /* "g1a2b3c[-dirty]", empty without git */
    uint8_t  reserved2[16];
} app_info_t;

_Static_assert(sizeof(app_info_t) == 64, "app_info_t must be 64 bytes");
_Static_assert(offsetof(app_info_t, image_size) == 24 && offsetof(app_info_t, image_crc) == 28,
               "offsets are mirrored in tools/fwident.py");
#define APP_INFO_CRC_OFFSET (APP_INFO_OFFSET + offsetof(app_info_t, image_crc))

/* Bootloader identity block, see bootloader/src/bl_info.h. */
#define FW_BL_INFO_OFFSET   0xAFC0u
#define FW_BL_INFO_MAGIC    0x4E494C42UL   /* "BLIN" */

typedef enum {
    FW_OK = 0,
    FW_ERR_VECTORS,      /* SP/reset vector not an app at 0x27000 */
    FW_ERR_NO_INFO,      /* no app_info / bl_info magic where expected */
    FW_ERR_LAYOUT,       /* identity block layout unknown */
    FW_ERR_DEVICE,       /* built for the other device */
    FW_ERR_BL_MISMATCH,  /* app needs a newer bootloader than this one */
    FW_ERR_UNSTAMPED,    /* build did not stamp size/CRC */
    FW_ERR_SIZE,         /* image_size out of range */
    FW_ERR_CRC,          /* flash content does not match the stamped CRC */
    FW_ERR_NOT_BL,       /* image is not a bootloader */
} fw_err_t;

/* zlib-style CRC32 continuation: crc(p, len, 0) starts, crc(p, len, prev) continues. */
typedef uint32_t (*fw_crc32_fn)(const uint8_t *p, uint32_t len, uint32_t prev);

static inline const char *fw_err_str(fw_err_t e)
{
    switch (e) {
        case FW_OK:             return "ok";
        case FW_ERR_VECTORS:    return "bad vector table (not an application image)";
        case FW_ERR_NO_INFO:    return "not a ChameleonUltra/Lite image (no identity block or device name)";
        case FW_ERR_LAYOUT:     return "unknown identity block layout";
        case FW_ERR_DEVICE:     return "built for the other device (Ultra vs Lite)";
        case FW_ERR_BL_MISMATCH:return "needs a newer bootloader";
        case FW_ERR_UNSTAMPED:  return "image size/CRC not stamped";
        case FW_ERR_SIZE:       return "stamped size out of range";
        case FW_ERR_CRC:        return "CRC mismatch (incomplete or corrupt image)";
        case FW_ERR_NOT_BL:     return "not a bootloader image";
    }
    return "unknown";
}

static inline uint32_t fw_rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint16_t fw_rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

/* Device marker for images without an identity block (RRG, stock, older
 * Phreakbyte): DEVICE_NAME_STR from common/device_info.h, as its own string or
 * folded into hw_connect.c's "%s: hw_v%d, fw_v%d" product string. Every RRG
 * release since v1.0 links hw_connect.c into both app and bootloader.
 * Returns FW_DEV_*, FW_MARK_NONE, or FW_MARK_BOTH. */
#define FW_MARK_NONE        0xFFu
#define FW_MARK_BOTH        0xFEu

static inline uint8_t fw_marker_device(const uint8_t *p, uint32_t len)
{
    static const struct { const char *s; uint8_t n; uint8_t dev; } names[] = {
        { "ChameleonUltra",        15, FW_DEV_ULTRA },  /* incl. NUL */
        { "ChameleonUltra: hw_v",  20, FW_DEV_ULTRA },
        { "ChameleonLite",         14, FW_DEV_LITE  },
        { "ChameleonLite: hw_v",   19, FW_DEV_LITE  },
    };
    uint8_t seen = 0, hw = 0, fw = 0;
    for (uint32_t i = 0; i < len; i++) {
        uint32_t rem = len - i;
        if (p[i] == 'C') {
            for (uint32_t k = 0; k < sizeof(names) / sizeof(names[0]); k++) {
                if (rem >= names[k].n && !memcmp(p + i, names[k].s, names[k].n)) {
                    seen |= 1u << names[k].dev;
                }
            }
        } else if (p[i] == ':' && rem >= 6 && !memcmp(p + i, ": hw_v", 6)) {
            hw = 1;
        } else if (p[i] == ',' && rem >= 6 && !memcmp(p + i, ", fw_v", 6)) {
            fw = 1;
        }
    }
    if (!hw || !fw || !seen) {
        return FW_MARK_NONE;
    }
    if (seen == 3) {
        return FW_MARK_BOTH;
    }
    return seen == 1 ? FW_DEV_ULTRA : FW_DEV_LITE;
}

/* Vector table sanity for an image linked at `base` and ending before `end`. */
static inline int fw_vectors_ok(const uint8_t *img, uint32_t base, uint32_t end)
{
    uint32_t sp = fw_rd32(img);
    uint32_t rv = fw_rd32(img + 4);
    return sp >= FW_RAM_BASE && sp <= FW_RAM_END && (rv & 1u) &&
           (rv & ~1u) >= base && (rv & ~1u) < end;
}

/* Verify an application image. `img` points at FW_APP_BASE (flash or a RAM
 * copy), `avail` is the readable length (flash: FW_APP_END - FW_APP_BASE).
 * `device`, `bl_layout`, `bl_features` describe the running bootloader/board;
 * without an identity block the device marker must name `device` and `avail`
 * must be the written length, so stale flash past the image is not scanned;
 * crc computes CRC32 (same as zlib.crc32). The stamped CRC is computed with
 * the image_crc field read as zero, so the check runs on a scratch-free
 * three-part CRC: [0,crc_off) + 4 zero bytes + (crc_off+4,size). */
static inline fw_err_t fw_check_app(const uint8_t *img, uint32_t avail,
                                    uint32_t device, uint16_t bl_layout,
                                    uint32_t bl_features, fw_crc32_fn crc)
{
    if (avail < APP_INFO_OFFSET + sizeof(app_info_t) || !fw_vectors_ok(img, FW_APP_BASE, FW_APP_END)) {
        return FW_ERR_VECTORS;
    }
    const uint8_t *ai = img + APP_INFO_OFFSET;
    if (fw_rd32(ai) != APP_INFO_MAGIC) {
        uint8_t m = fw_marker_device(img, avail);
        if (m == device) {
            return FW_OK;
        }
        return m == FW_MARK_NONE ? FW_ERR_NO_INFO : FW_ERR_DEVICE;
    }
    if (fw_rd16(ai + 4) != APP_INFO_LAYOUT || fw_rd16(ai + 6) != sizeof(app_info_t)) {
        return FW_ERR_LAYOUT;
    }
    if (ai[offsetof(app_info_t, device)] != device) {
        return FW_ERR_DEVICE;
    }
    if (fw_rd16(ai + offsetof(app_info_t, bl_layout_min)) > bl_layout ||
        (fw_rd32(ai + offsetof(app_info_t, bl_features)) & ~bl_features)) {
        return FW_ERR_BL_MISMATCH;
    }
    uint32_t size = fw_rd32(ai + offsetof(app_info_t, image_size));
    uint32_t want = fw_rd32(ai + offsetof(app_info_t, image_crc));
    if (size == APP_INFO_UNSTAMPED || want == APP_INFO_UNSTAMPED) {
        return FW_ERR_UNSTAMPED;
    }
    if (size < APP_INFO_OFFSET + sizeof(app_info_t) || size > avail) {
        return FW_ERR_SIZE;
    }
    static const uint8_t zero4[4] = {0, 0, 0, 0};
    uint32_t c = crc(img, APP_INFO_CRC_OFFSET, 0);
    c = crc(zero4, 4, c);
    c = crc(img + APP_INFO_CRC_OFFSET + 4, size - APP_INFO_CRC_OFFSET - 4, c);
    return c == want ? FW_OK : FW_ERR_CRC;
}

#endif
