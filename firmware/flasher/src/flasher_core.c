#include "flasher_core.h"
#include "flasher_layout.h"
#include "fw_ident.h"

#include <string.h>

#define UF2_MAGIC0      0x0A324655UL
#define UF2_MAGIC1      0x9E5D5157UL
#define UF2_MAGIC_END   0x0AB16F30UL
#define UF2_FAMILY      0x1B57745FUL   /* nRF52840 */
#define UF2_F_NOFLASH   0x00000001UL
#define UF2_F_FAMILY    0x00002000UL
#define UICR_BASE       0x10000000UL

typedef struct {
    uint32_t magic0, magic1, flags, addr, len, no, count, family;
    uint8_t  data[476];
    uint32_t magic_end;
} uf2_t;

_Static_assert(sizeof(uf2_t) == FL_SECTOR, "uf2 block size");

#define MAX_BLOCKS   4096u
#define MAX_PAGES    ((FL_APP_END - FL_APP_BASE) / FL_PAGE)

enum { KIND_NONE, KIND_APP, KIND_BOOT };

static uint8_t     m_got[MAX_BLOCKS / 8];
static uint8_t     m_erased[(MAX_PAGES + 7) / 8];
static uint32_t    m_count, m_have, m_size;
static uint8_t     m_kind;
static fl_state_t  m_state;
static const char *m_error = "";

static bool bit_get(const uint8_t *m, uint32_t i) { return m[i / 8] & (1u << (i % 8)); }
static void bit_set(uint8_t *m, uint32_t i)       { m[i / 8] |= (uint8_t)(1u << (i % 8)); }

static void restart(void) {
    memset(m_got, 0, sizeof(m_got));
    memset(m_erased, 0, sizeof(m_erased));
    m_count = m_have = m_size = 0;
    m_kind = KIND_NONE;
    m_state = FL_IDLE;
}

fl_state_t fl_core_state(void)      { return m_state; }
uint32_t   fl_core_size(void)       { return m_size; }
const char *fl_core_error(void)     { return m_error; }

void fl_core_fail(const char *why) {
    restart();
    m_error = why;
    m_state = FL_ERROR;
}

/* Where image address `addr` is written: app in place, bootloader to staging. */
static uint32_t dest(uint32_t addr) {
    return m_kind == KIND_BOOT ? addr - FL_BL_BASE + FL_STAGE_BASE : addr;
}

static uint32_t dest_base(void) {
    return m_kind == KIND_BOOT ? FL_STAGE_BASE : FL_APP_BASE;
}

static void erase_once(uint32_t addr) {
    uint32_t i = (addr - dest_base()) / FL_PAGE;
    if (!bit_get(m_erased, i)) {
        fl_hal_erase(addr & ~(FL_PAGE - 1u));
        bit_set(m_erased, i);
    }
}

static void begin(uint8_t kind) {
    m_kind = kind;
    if (kind == KIND_APP) {
        /* invalid until the whole image is verified */
        fl_hal_app_invalidate();
    } else {
        /* erase all of staging: gaps between blocks must read 0xFF */
        for (uint32_t a = FL_STAGE_BASE; a < FL_STAGE_BASE + (FL_BL_END - FL_BL_BASE); a += FL_PAGE) {
            erase_once(a);
        }
    }
}

static void uf2_block(const uf2_t *b) {
    if (b->flags & UF2_F_NOFLASH) {
        return;
    }
    if (!(b->flags & UF2_F_FAMILY) || b->family != UF2_FAMILY) {
        fl_core_fail("wrong UF2 family (need nRF52840 0x1B57745F)");
        return;
    }
    if (b->count == 0 || b->count > MAX_BLOCKS || b->no >= b->count ||
            b->len == 0 || b->len > sizeof(b->data) || (b->len & 3u) || (b->addr & 3u)) {
        fl_core_fail("malformed UF2 block");
        return;
    }

    uint8_t kind = KIND_NONE;                 /* UICR: counted, never written */
    if (b->addr >= FL_APP_BASE && b->addr < FL_APP_END && b->len <= FL_APP_END - b->addr) {
        kind = KIND_APP;
    } else if (b->addr >= FL_BL_BASE && b->addr < FL_BL_END && b->len <= FL_BL_END - b->addr) {
        kind = KIND_BOOT;
    } else if (b->addr < UICR_BASE) {
        fl_core_fail("address outside application and bootloader");
        return;
    }

    if (b->count != m_count || (kind != KIND_NONE && m_kind != KIND_NONE && kind != m_kind)) {
        restart();                            /* a different file */
        m_count = b->count;
    }
    if (bit_get(m_got, b->no)) {
        if (kind == KIND_NONE || !memcmp(fl_hal_ptr(dest(b->addr)), b->data, b->len)) {
            return;                           /* host rewrote a block */
        }
        restart();                            /* new contents: new copy */
        m_count = b->count;
    }
    if (m_state == FL_APP_READY || m_state == FL_BOOT_READY) {
        return;
    }
    m_state = FL_RECEIVING;

    if (kind != KIND_NONE) {
        if (m_kind == KIND_NONE) {
            begin(kind);
        }
        uint32_t d = dest(b->addr);
        erase_once(d);
        erase_once(d + b->len - 1u);
        fl_hal_write(d, b->data, b->len);
        if (memcmp(fl_hal_ptr(d), b->data, b->len)) {
            fl_core_fail("flash write failed");
            return;
        }
        uint32_t end = d + b->len - dest_base();
        if (end > m_size) {
            m_size = end;
        }
    }
    bit_set(m_got, b->no);
    if (++m_have == m_count) {
        if (m_kind == KIND_NONE) {
            fl_core_fail("no flashable blocks");
        } else {
            m_state = m_kind == KIND_APP ? FL_APP_READY : FL_BOOT_READY;
        }
    }
}

/* ---- image checks ------------------------------------------------------- */

static uint32_t crc32_step(const uint8_t *p, uint32_t len, uint32_t prev) {
    uint32_t c = ~prev;
    while (len--) {
        c ^= *p++;
        for (int i = 0; i < 8; i++) {
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
        }
    }
    return ~c;
}

/* bl_info layout/features of the installed bootloader, 0 if it has none. */
static void installed_bl(uint16_t *layout, uint32_t *features) {
    const uint8_t *bi = fl_hal_ptr(FL_BL_BASE + FW_BL_INFO_OFFSET);
    bool ok = fw_rd32(bi) == FW_BL_INFO_MAGIC;
    *layout   = ok ? fw_rd16(bi + 4) : 0;
    *features = ok ? fw_rd32(bi + 12) : 0;
}

const char *fl_core_check_app(uint32_t device) {
    uint16_t layout;
    uint32_t features;
    installed_bl(&layout, &features);
    fw_err_t e = fw_check_app(fl_hal_ptr(FL_APP_BASE), m_size, device, layout, features, crc32_step);
    return e == FW_OK ? NULL : fw_err_str(e);
}

const char *fl_core_check_boot(uint32_t device) {
    const uint8_t *img = fl_hal_ptr(FL_STAGE_BASE);
    const uint8_t *bi = img + FW_BL_INFO_OFFSET;
    if (!fw_vectors_ok(img, FL_BL_BASE, FL_BL_END)) {
        return "not a bootloader image";
    }
    if (m_size < FW_BL_INFO_OFFSET + 64u || fw_rd32(bi) != FW_BL_INFO_MAGIC || fw_rd16(bi + 4) < 2) {
        return "no bootloader identity block (use hw bl push)";
    }
    if (bi[44] != device) {
        return "built for the other device (Ultra vs Lite)";
    }
    return NULL;
}

/* ---- virtual FAT12 ------------------------------------------------------ */

#define SEC_PER_CLUSTER  4u
#define SEC_PER_FAT      12u
#define ROOT_ENTRIES     16u
#define FAT_START        1u
#define ROOT_START       (FAT_START + 2u * SEC_PER_FAT)
#define DATA_START       (ROOT_START + 1u)
#define CLUSTERS         ((FL_TOTAL_SECTORS - DATA_START) / SEC_PER_CLUSTER)

_Static_assert(CLUSTERS < 4085u, "must stay FAT12");

#define INFO_CLUSTER     2u
#define STATUS_CLUSTER   3u

static const char INFO_TXT[] =
    "ChameleonUltra flasher\r\n"
    "Board-ID: NRF52840-ChameleonUltra\r\n"
    "Copy an application or bootloader .uf2 here.\r\n"
    "Bootloader: press A or B to confirm.\r\n"
    "Press B while idle to leave.\r\n";

static const uint8_t BPB[62] = {
    0xEB, 0x3C, 0x90, 'M', 'S', 'D', 'O', 'S', '5', '.', '0',
    0x00, 0x02,                                  /* bytes per sector */
    SEC_PER_CLUSTER, 0x01, 0x00, 0x02,           /* reserved, FATs */
    ROOT_ENTRIES, 0x00,
    FL_TOTAL_SECTORS & 0xFF, FL_TOTAL_SECTORS >> 8,
    0xF8, SEC_PER_FAT, 0x00, 0x01, 0x00, 0x01, 0x00,
    0, 0, 0, 0, 0, 0, 0, 0,
    0x80, 0x00, 0x29, 0x46, 0x4C, 0x53, 0x48,
    'C', 'H', 'A', 'M', 'F', 'L', 'A', 'S', 'H', ' ', ' ',
    'F', 'A', 'T', '1', '2', ' ', ' ', ' ',
};

static uint32_t status_text(char *out) {
    const char *s = m_state == FL_ERROR ? m_error : "ready";
    uint32_t n = (uint32_t)strlen(s);
    memcpy(out, s, n);
    memcpy(out + n, "\r\n", 2);
    return n + 2u;
}

static void dir_entry(uint8_t *e, const char *name11, uint8_t attr, uint16_t cluster, uint32_t size) {
    memcpy(e, name11, 11);
    e[11] = attr;
    e[24] = 0x21;
    e[25] = 0x52;
    e[26] = (uint8_t)cluster;
    e[27] = (uint8_t)(cluster >> 8);
    for (int i = 0; i < 4; i++) {
        e[28 + i] = (uint8_t)(size >> (8 * i));
    }
}

void fl_core_read(uint32_t lba, uint8_t *buf) {
    memset(buf, 0, FL_SECTOR);
    if (lba == 0) {
        memcpy(buf, BPB, sizeof(BPB));
        buf[510] = 0x55;
        buf[511] = 0xAA;
    } else if (lba == FAT_START || lba == FAT_START + SEC_PER_FAT) {
        /* clusters 0,1 reserved; 2 and 3 are one-cluster files */
        static const uint8_t fat[6] = { 0xF8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
        memcpy(buf, fat, sizeof(fat));
    } else if (lba == ROOT_START) {
        char st[96];
        dir_entry(buf,      "CHAMFLASH  ", 0x08, 0, 0);
        dir_entry(buf + 32, "INFO_UF2TXT", 0x01, INFO_CLUSTER, sizeof(INFO_TXT) - 1);
        dir_entry(buf + 64, "STATUS  TXT", 0x01, STATUS_CLUSTER, status_text(st));
    } else if (lba == DATA_START + (INFO_CLUSTER - 2u) * SEC_PER_CLUSTER) {
        memcpy(buf, INFO_TXT, sizeof(INFO_TXT) - 1);
    } else if (lba == DATA_START + (STATUS_CLUSTER - 2u) * SEC_PER_CLUSTER) {
        (void)status_text((char *)buf);
    }
}

void fl_core_write(uint32_t lba, const uint8_t *buf) {
    static uf2_t block;                          /* aligned copy */
    if (lba < DATA_START) {
        return;                                  /* FAT/directory updates */
    }
    memcpy(&block, buf, sizeof(block));
    if (block.magic0 == UF2_MAGIC0 && block.magic1 == UF2_MAGIC1 && block.magic_end == UF2_MAGIC_END) {
        uf2_block(&block);
    }
}
