/*
 * usb_msc_data.c - read-only FAT12 view of the stored standalone results.
 *
 * Files: INFO.TXT and one <mode>.bin per standalone mode that has a persisted
 * result (long file names, e.g. nfc_canary.bin; content = the raw result record, same bytes as
 * "standalone get-result").
 *
 * Read-only by design: writes from the host are dropped, nothing here erases
 * or programs flash, so it cannot disturb RF timing or the FDS area.
 *
 * The directory is a snapshot taken whenever the host reads sector 0 (each
 * mount). New captures show up after a remount or replug.
 */
#include "usb_msc_data.h"

#if CONFIG_USB_MSC_DATA

#include <stdio.h>
#include <string.h>

#include "app_standalone.h"
#include "app_usbd.h"
#include "app_usbd_msc.h"
#include "fds.h"
#include "nrf_block_dev.h"

#define NRF_LOG_MODULE_NAME usb_msc_data
#include "nrf_log.h"
NRF_LOG_MODULE_REGISTER();

#define FDS_STANDALONE_FILE_ID  0x1010   /* see app_standalone.h key layout */

#define SECTOR_SIZE     512u
#define TOTAL_SECTORS   4026u
#define SECTORS_PER_FAT 12u
#define ROOT_ENTRIES    64u
#define FAT_START       1u
#define ROOT_START      (FAT_START + 2u * SECTORS_PER_FAT)
#define ROOT_SECTORS    ((ROOT_ENTRIES * 32u) / SECTOR_SIZE)
#define DATA_START      (ROOT_START + ROOT_SECTORS)
#define INFO_CLUSTER    2u

#define REC_DATA_MAX    (STANDALONE_RESULT_PERSIST_MAX - 4u)
#define REC_SECTORS     ((REC_DATA_MAX + SECTOR_SIZE - 1u) / SECTOR_SIZE)

#define MSC_INTERFACE   2
#define MSC_EPIN        NRF_DRV_USBD_EPIN3
#define MSC_EPOUT       NRF_DRV_USBD_EPOUT3

#pragma pack(push, 1)
typedef struct {
    uint8_t  jump[3];
    uint8_t  oem_name[8];
    uint16_t bytes_per_sector;
    uint8_t  sectors_per_cluster;
    uint16_t reserved_sectors;
    uint8_t  num_fats;
    uint16_t root_entries;
    uint16_t total_sectors_16;
    uint8_t  media_descriptor;
    uint16_t sectors_per_fat;
    uint16_t sectors_per_track;
    uint16_t num_heads;
    uint32_t hidden_sectors;
    uint32_t total_sectors_32;
    uint8_t  drive_number;
    uint8_t  reserved1;
    uint8_t  boot_sig;
    uint32_t volume_id;
    uint8_t  volume_label[11];
    uint8_t  fs_type[8];
} fat_bpb_t;

typedef struct {
    uint8_t  name[11];
    uint8_t  attr;
    uint8_t  ntres;
    uint8_t  ctime_tenth;
    uint16_t ctime;
    uint16_t cdate;
    uint16_t adate;
    uint16_t first_cluster_hi;
    uint16_t wtime;
    uint16_t wdate;
    uint16_t first_cluster_lo;
    uint32_t file_size;
} fat_dir_entry_t;
#pragma pack(pop)

_Static_assert(sizeof(fat_dir_entry_t) == 32, "dir entry must be 32B");
_Static_assert(sizeof(fat_bpb_t) <= SECTOR_SIZE, "bpb too large");
_Static_assert(STANDALONE_MODE__COUNT <= 0x100, "mode id must fit two hex digits");
_Static_assert((STANDALONE_MODE__COUNT - 1u) * REC_SECTORS + 1u + 2u < 340u,
               "FAT must fit in the first FAT sector");

typedef struct {
    uint8_t  mode;
    uint16_t size;
    uint16_t first_cluster;
    uint16_t clusters;
} file_t;

static file_t          m_files[STANDALONE_MODE__COUNT];
static uint32_t        m_nfiles;
static uint32_t        m_volume_id;
static char            m_info[SECTOR_SIZE];
static uint32_t        m_info_size;
static fat_dir_entry_t m_dir[ROOT_ENTRIES];
static uint32_t        m_dir_used;
static bool            m_valid;

/* One-record cache: a multi-sector read of a file hits the same record. */
static uint8_t         m_rec[REC_DATA_MAX];
static int             m_rec_mode = -1;
static uint16_t        m_rec_len;

/* ---- FDS access (find/open/close, no leaked open handle) ---------------- */

/* Copy the persisted result of 'mode' into out (max out_max bytes).
 * Returns the stored length (0 if none), clamped to REC_DATA_MAX. */
static uint16_t rec_load(uint8_t mode, uint8_t *out, uint16_t out_max) {
    fds_record_desc_t  desc;
    fds_find_token_t   tok;
    fds_flash_record_t rec;

    memset(&tok, 0, sizeof(tok));
    if (fds_record_find(FDS_STANDALONE_FILE_ID,
                        FDS_KEY_STANDALONE_RESULT_BASE + mode, &desc, &tok) != NRF_SUCCESS) {
        return 0;
    }
    if (fds_record_open(&desc, &rec) != NRF_SUCCESS) {
        return 0;
    }
    uint16_t len = 0;
    uint32_t words = rec.p_header->length_words;
    if (words >= 1) {
        const uint8_t *p = (const uint8_t *)rec.p_data;
        uint32_t n = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                     ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
        if (n > words * 4u - 4u) n = words * 4u - 4u;   /* header lies: trust the record */
        if (n > REC_DATA_MAX)    n = REC_DATA_MAX;
        if (n > out_max)         n = out_max;
        if (out != NULL && n) memcpy(out, p + 4, n);
        len = (uint16_t)n;
    }
    (void)fds_record_close(&desc);
    return len;
}

/* ---- FAT12 helpers ------------------------------------------------------- */

static void fat12_put(uint8_t *fat, uint32_t entry, uint16_t value) {
    uint32_t off = entry + (entry >> 1);
    if (entry & 1) {
        fat[off]     = (fat[off] & 0x0F) | ((value & 0x0F) << 4);
        fat[off + 1] = (value >> 4) & 0xFF;
    } else {
        fat[off]     = value & 0xFF;
        fat[off + 1] = (fat[off + 1] & 0xF0) | ((value >> 8) & 0x0F);
    }
}

static void dir_file(fat_dir_entry_t *e, const char *name11, uint16_t cluster, uint32_t size) {
    memset(e, 0, sizeof(*e));
    memcpy(e->name, name11, 11);
    e->attr             = 0x20;
    e->cdate            = 0x5221;
    e->adate            = 0x5221;
    e->wdate            = 0x5221;
    e->first_cluster_lo = cluster;
    e->file_size        = size;
}

static const fat_bpb_t k_bpb_tmpl = {
    .jump                = { 0xEB, 0x3C, 0x90 },
    .oem_name            = { 'M', 'S', 'D', 'O', 'S', '5', '.', '0' },
    .bytes_per_sector    = SECTOR_SIZE,
    .sectors_per_cluster = 1,
    .reserved_sectors    = 1,
    .num_fats            = 2,
    .root_entries        = ROOT_ENTRIES,
    .total_sectors_16    = TOTAL_SECTORS,
    .media_descriptor    = 0xF8,
    .sectors_per_fat     = SECTORS_PER_FAT,
    .sectors_per_track   = 1,
    .num_heads           = 1,
    .drive_number        = 0x80,
    .boot_sig            = 0x29,
    .volume_label        = { 'C', 'H', 'A', 'M', 'D', 'A', 'T', 'A', ' ', ' ', ' ' },
    .fs_type             = { 'F', 'A', 'T', '1', '2', ' ', ' ', ' ' },
};

/* File base name: registered mode name, else "modeXX". Only [a-z0-9_-]. */
static const char *mode_base(uint8_t mode, char *out, size_t cap) {
    static const char hex[] = "0123456789abcdef";
    const char *nm = app_standalone_mode_name((standalone_mode_t)mode);
    size_t j = 0;
    for (; nm && *nm && j + 1 < cap && j < 20; nm++) {
        char c = *nm;
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        out[j++] = ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') ? c : '_';
    }
    if (j == 0) {
        memcpy(out, "mode", 4);
        out[4] = hex[mode >> 4];
        out[5] = hex[mode & 15];
        j = 6;
    }
    out[j] = 0;
    return out;
}

/* Long file name: LFN entries (descending), then the 8.3 alias entry. The
 * alias is 5 name chars + "~" + hex mode id, so it is unique per mode. */
static uint8_t lfn_sum(const char *n11) {
    uint8_t s = 0;
    for (int i = 0; i < 11; i++) s = (uint8_t)(((s & 1u) ? 0x80u : 0u) + (s >> 1) + (uint8_t)n11[i]);
    return s;
}

static void lfn_put(fat_dir_entry_t *e, const char *lname, size_t len, uint32_t seq,
                    bool last, uint8_t sum) {
    static const uint8_t pos[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
    uint8_t *b = (uint8_t *)e;
    memset(b, 0, 32);
    b[0]  = (uint8_t)(seq | (last ? 0x40u : 0u));
    b[11] = 0x0F;
    b[13] = sum;
    for (uint32_t k = 0; k < 13; k++) {
        size_t   idx = (size_t)(seq - 1u) * 13u + k;
        uint16_t ch  = idx < len ? (uint8_t)lname[idx] : (idx == len ? 0x0000u : 0xFFFFu);
        b[pos[k]]     = (uint8_t)ch;
        b[pos[k] + 1] = (uint8_t)(ch >> 8);
    }
}

/* Appends the entries for lname (+".bin") at m_dir[m_dir_used]; false if full. */
static bool dir_add_long(const char *base, uint8_t mode, uint16_t cluster, uint32_t size) {
    static const char hex[] = "0123456789ABCDEF";
    char     lname[40];
    char     a[12];
    size_t   len = (size_t)snprintf(lname, sizeof(lname), "%s.bin", base);
    uint32_t n   = (uint32_t)((len + 12u) / 13u);
    if (len >= sizeof(lname) || m_dir_used + n + 1u > ROOT_ENTRIES) return false;

    size_t j = 0;
    for (const char *c = base; *c && j < 5; c++) {
        char u = (*c >= 'a' && *c <= 'z') ? (char)(*c - 32) : *c;
        if ((u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9')) a[j++] = u;
    }
    while (j < 5) a[j++] = '_';
    a[5] = '~'; a[6] = hex[mode >> 4]; a[7] = hex[mode & 15];
    memcpy(&a[8], "BIN", 3);
    uint8_t sum = lfn_sum(a);

    for (uint32_t s = n; s >= 1u; s--)
        lfn_put(&m_dir[m_dir_used++], lname, len, s, s == n, sum);
    dir_file(&m_dir[m_dir_used++], a, cluster, size);
    return true;
}

/* ---- snapshot ------------------------------------------------------------ */

static void snapshot_build(void) {
    char     nb[24];
    uint32_t h = 2166136261u;           /* FNV-1a over (mode,size) pairs */
    uint16_t next = INFO_CLUSTER + 1u;
    size_t   il = 0;

    m_nfiles = 0;
    m_rec_mode = -1;

    il += (size_t)snprintf(m_info + il, sizeof(m_info) - il,
                           "Standalone results (read-only)\r\n<mode>.bin: raw result record\r\n");

    for (uint32_t m = 1; m < STANDALONE_MODE__COUNT; m++) {
        uint16_t sz = rec_load((uint8_t)m, m_rec, sizeof(m_rec));
        if (sz == 0) continue;

        file_t *f = &m_files[m_nfiles++];
        f->mode          = (uint8_t)m;
        f->size          = sz;
        f->first_cluster = next;
        f->clusters      = (uint16_t)((sz + SECTOR_SIZE - 1u) / SECTOR_SIZE);
        next = (uint16_t)(next + f->clusters);

        h = (h ^ m) * 16777619u;
        h = (h ^ sz) * 16777619u;
        if (il < sizeof(m_info)) {
            il += (size_t)snprintf(m_info + il, sizeof(m_info) - il,
                                   "%s.bin %u\r\n", mode_base((uint8_t)m, nb, sizeof(nb)),
                                   (unsigned)sz);
        }
    }
    if (il >= sizeof(m_info)) il = sizeof(m_info) - 1u;
    m_info_size = (uint32_t)il;
    m_volume_id = h;

    memset(m_dir, 0, sizeof(m_dir));
    memcpy(m_dir[0].name, k_bpb_tmpl.volume_label, 11);
    m_dir[0].attr = 0x08;
    dir_file(&m_dir[1], "INFO    TXT", INFO_CLUSTER, m_info_size);
    m_dir_used = 2;
    for (uint32_t i = 0; i < m_nfiles; i++) {
        if (!dir_add_long(mode_base(m_files[i].mode, nb, sizeof(nb)), m_files[i].mode,
                          m_files[i].first_cluster, m_files[i].size))
            NRF_LOG_WARNING("msc data: root dir full, mode %u hidden", m_files[i].mode);
    }
    m_valid = true;
    NRF_LOG_INFO("msc data: %u file(s)", (unsigned)m_nfiles);
}

/* ---- sector synthesis ---------------------------------------------------- */

static void read_sector(uint32_t lba, uint8_t *buf) {
    memset(buf, 0, SECTOR_SIZE);
    if (lba >= TOTAL_SECTORS) return;

    if (lba == 0) {
        snapshot_build();               /* every mount re-reads sector 0 */
        fat_bpb_t *b = (fat_bpb_t *)buf;
        *b = k_bpb_tmpl;
        b->volume_id = m_volume_id;     /* changes with content: host drops its cache */
        buf[510] = 0x55;
        buf[511] = 0xAA;
        return;
    }
    if (!m_valid) snapshot_build();

    if (lba < ROOT_START) {
        if (((lba - FAT_START) % SECTORS_PER_FAT) == 0) {
            fat12_put(buf, 0, 0xFF8);
            fat12_put(buf, 1, 0xFFF);
            fat12_put(buf, INFO_CLUSTER, 0xFFF);
            for (uint32_t i = 0; i < m_nfiles; i++) {
                const file_t *f = &m_files[i];
                for (uint32_t c = 0; c < f->clusters; c++) {
                    fat12_put(buf, f->first_cluster + c,
                              (c == f->clusters - 1u) ? 0xFFF : (uint16_t)(f->first_cluster + c + 1u));
                }
            }
        }
        return;
    }
    if (lba < DATA_START) {
        memcpy(buf, (const uint8_t *)m_dir + (lba - ROOT_START) * SECTOR_SIZE, SECTOR_SIZE);
        return;
    }

    uint32_t cluster = lba - DATA_START + INFO_CLUSTER;
    if (cluster == INFO_CLUSTER) {
        memcpy(buf, m_info, m_info_size);
        return;
    }
    for (uint32_t i = 0; i < m_nfiles; i++) {
        const file_t *f = &m_files[i];
        if (cluster < f->first_cluster || cluster >= f->first_cluster + f->clusters) continue;

        if (m_rec_mode != f->mode) {
            m_rec_len  = rec_load(f->mode, m_rec, sizeof(m_rec));
            m_rec_mode = f->mode;
        }
        uint32_t off = (cluster - f->first_cluster) * SECTOR_SIZE;
        uint32_t lim = f->size < m_rec_len ? f->size : m_rec_len;   /* record may have changed since the snapshot */
        if (off < lim) {
            uint32_t n = lim - off;
            if (n > SECTOR_SIZE) n = SECTOR_SIZE;
            memcpy(buf, m_rec + off, n);
        }
        return;
    }
}

/* ---- nrf_block_dev glue --------------------------------------------------- */

static nrf_block_dev_ev_handler m_ev_handler;
static void const              *m_ev_context;

static const nrf_block_dev_geometry_t m_geometry = {
    .blk_count = TOTAL_SECTORS,
    .blk_size  = SECTOR_SIZE,
};

static const nrf_block_dev_info_strings_t m_info_strings = {
    .p_vendor   = "Sec1",
    .p_product  = "CU-Data",
    .p_revision = "1.0 ",
};

static void fire_event(nrf_block_dev_t const *p_blk_dev, nrf_block_dev_event_type_t type,
                       nrf_block_req_t const *p_req) {
    if (!m_ev_handler) return;
    nrf_block_dev_event_t ev = {
        .ev_type   = type,
        .result    = NRF_BLOCK_DEV_RESULT_SUCCESS,
        .p_blk_req = p_req,
        .p_context = m_ev_context,
    };
    m_ev_handler(p_blk_dev, &ev);
}

static ret_code_t op_init(nrf_block_dev_t const *p_blk_dev, nrf_block_dev_ev_handler ev_handler,
                          void const *p_context) {
    m_ev_handler = ev_handler;
    m_ev_context = p_context;
    m_valid = false;                    /* FDS may not be up yet; snapshot on first read */
    fire_event(p_blk_dev, NRF_BLOCK_DEV_EVT_INIT, NULL);
    return NRF_SUCCESS;
}

static ret_code_t op_uninit(nrf_block_dev_t const *p_blk_dev) {
    fire_event(p_blk_dev, NRF_BLOCK_DEV_EVT_UNINIT, NULL);
    m_ev_handler = NULL;
    return NRF_SUCCESS;
}

static ret_code_t op_read(nrf_block_dev_t const *p_blk_dev, nrf_block_req_t const *p_req) {
    uint8_t *out = (uint8_t *)p_req->p_buff;
    for (uint32_t i = 0; i < p_req->blk_count; i++) {
        read_sector(p_req->blk_id + i, out + i * SECTOR_SIZE);
    }
    fire_event(p_blk_dev, NRF_BLOCK_DEV_EVT_BLK_READ_DONE, p_req);
    return NRF_SUCCESS;
}

/* Read-only: acknowledge and discard. */
static ret_code_t op_write(nrf_block_dev_t const *p_blk_dev, nrf_block_req_t const *p_req) {
    fire_event(p_blk_dev, NRF_BLOCK_DEV_EVT_BLK_WRITE_DONE, p_req);
    return NRF_SUCCESS;
}

static ret_code_t op_ioctl(nrf_block_dev_t const *p_blk_dev, nrf_block_dev_ioctl_req_t req,
                           void *p_data) {
    (void)p_blk_dev;
    switch (req) {
        case NRF_BLOCK_DEV_IOCTL_REQ_CACHE_FLUSH:
            if (p_data) *(bool *)p_data = true;
            return NRF_SUCCESS;
        case NRF_BLOCK_DEV_IOCTL_REQ_INFO_STRINGS:
            if (p_data) *(const nrf_block_dev_info_strings_t **)p_data = &m_info_strings;
            return NRF_SUCCESS;
        default:
            return NRF_ERROR_NOT_SUPPORTED;
    }
}

static nrf_block_dev_geometry_t const *op_geometry(nrf_block_dev_t const *p_blk_dev) {
    (void)p_blk_dev;
    return &m_geometry;
}

static const struct nrf_block_dev_ops_s m_ops = {
    .init      = op_init,
    .uninit    = op_uninit,
    .read_req  = op_read,
    .write_req = op_write,
    .ioctl     = op_ioctl,
    .geometry  = op_geometry,
};

static const nrf_block_dev_t m_data_blockdev = { .p_ops = &m_ops };

/* ---- USB class ------------------------------------------------------------ */

static void msc_user_ev_handler(app_usbd_class_inst_t const *p_inst, app_usbd_msc_user_event_t event) {
    (void)p_inst;
    (void)event;
}

APP_USBD_MSC_GLOBAL_DEF(m_app_msc_data,
                        MSC_INTERFACE,
                        msc_user_ev_handler,
                        (MSC_EPIN, MSC_EPOUT),
                        (&m_data_blockdev),
                        SECTOR_SIZE);

static bool m_auto;       /* persisted: attach on every USB attach */
static bool m_armed;      /* usb_msc mode armed */
static bool m_attached;   /* class is in the USB device now */

static bool wanted(void) { return m_auto || m_armed; }

/* The SDK only allows class append/remove while USBD is disabled, so a change
 * made with the cable attached waits for the next USB stop (unplug). */
void usb_msc_data_apply(void) {
    if (nrf_drv_usbd_is_enabled() || wanted() == m_attached) return;
    app_usbd_class_inst_t const *inst = app_usbd_msc_class_inst_get(&m_app_msc_data);
    ret_code_t ret = wanted() ? app_usbd_class_append(inst) : app_usbd_class_remove(inst);
    if (ret != NRF_SUCCESS) {
        NRF_LOG_ERROR("msc data: %s failed (%u)", wanted() ? "append" : "remove", (unsigned)ret);
        return;
    }
    m_attached = wanted();
    NRF_LOG_INFO("msc data: %s", m_attached ? "attached" : "detached");
}

void usb_msc_data_set_auto(bool on) {
    m_auto = on;
    usb_msc_data_apply();
}

void usb_msc_data_set_armed(bool on) {
    m_armed = on;
    usb_msc_data_apply();
}

size_t usb_msc_data_get_status(char *out, size_t out_max) {
    size_t len = 0;
    STATUS_KV(out, out_max, len, "msc=%s\n", m_attached ? "attached" : "detached");
    if (wanted() != m_attached) {
        STATUS_KV(out, out_max, len, "msc_pending=%s (applies on next USB attach)\n",
                  wanted() ? "attach" : "detach");
    }
    return len;
}

#endif /* CONFIG_USB_MSC_DATA */
