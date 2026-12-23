#include "bl_gdb.h"

#include <string.h>

#include "bl_flash.h"
#include "bl_gdb_hal.h"

#define PKT_SIZE      0x800u
#define PAGES         (HAL_FLASH_SIZE / HAL_PAGE_SIZE)

/* Pages in use while this code runs (MBR, bootloader, MBR params): they are
 * staged in RAM and rewritten together at the end. */
#define BL_FIRST      (0xF3000u / HAL_PAGE_SIZE)
#define BL_LAST       (0xFE000u / HAL_PAGE_SIZE)
#define STAGE_PAGES   (1u + BL_LAST - BL_FIRST + 1u)

static uint8_t  m_stage[STAGE_PAGES][HAL_PAGE_SIZE];
static uint32_t m_staged;                  /* bit per stage slot */
static uint32_t m_erase[PAGES / 32];       /* pages awaiting erase */
static bool     m_commit;
static bool     m_app_dirty;
static uint32_t m_app_end;

static bool    m_active;
static uint8_t m_pkt[PKT_SIZE + 16];
static char    m_out[PKT_SIZE + 16];
static uint8_t m_tx[PKT_SIZE + 24];
static uint32_t m_len;
static uint8_t m_state, m_sum, m_rsum;
static bool    m_overflow;
static bl_gdb_tx_t m_send;

static const char HEXD[] = "0123456789abcdef";

static const char MEMORY_MAP[] =
    "<memory-map>"
    "<memory type=\"flash\" start=\"0x0\" length=\"0x100000\">"
    "<property name=\"blocksize\">0x1000</property></memory>"
    "<memory type=\"ram\" start=\"0x100000\" length=\"0xfff00000\"/>"
    "</memory-map>";

/* Without it gdb asks for registers the stub lacks and `set` fails. */
static const char TARGET_XML[] =
    "<target><architecture>arm</architecture>"
    "<feature name=\"org.gnu.gdb.arm.m-profile\">"
    "<reg name=\"r0\" bitsize=\"32\"/><reg name=\"r1\" bitsize=\"32\"/>"
    "<reg name=\"r2\" bitsize=\"32\"/><reg name=\"r3\" bitsize=\"32\"/>"
    "<reg name=\"r4\" bitsize=\"32\"/><reg name=\"r5\" bitsize=\"32\"/>"
    "<reg name=\"r6\" bitsize=\"32\"/><reg name=\"r7\" bitsize=\"32\"/>"
    "<reg name=\"r8\" bitsize=\"32\"/><reg name=\"r9\" bitsize=\"32\"/>"
    "<reg name=\"r10\" bitsize=\"32\"/><reg name=\"r11\" bitsize=\"32\"/>"
    "<reg name=\"r12\" bitsize=\"32\"/><reg name=\"sp\" bitsize=\"32\"/>"
    "<reg name=\"lr\" bitsize=\"32\"/><reg name=\"pc\" bitsize=\"32\"/>"
    "<reg name=\"xpsr\" bitsize=\"32\" regnum=\"25\"/>"
    "</feature></target>";

void bl_gdb_enable(void) { m_active = true; }
bool bl_gdb_active(void) { return m_active; }

/* ---- replies ---------------------------------------------------------- */
static void reply_n(const char *p, uint32_t n)
{
    uint32_t j = 0;
    uint8_t sum = 0;
    m_tx[j++] = '+';
    m_tx[j++] = '$';
    for (uint32_t i = 0; i < n; i++) {
        m_tx[j++] = (uint8_t)p[i];
        sum += (uint8_t)p[i];
    }
    m_tx[j++] = '#';
    m_tx[j++] = HEXD[sum >> 4];
    m_tx[j++] = HEXD[sum & 15];
    m_send(m_tx, j);
}
static void reply(const char *s) { reply_n(s, strlen(s)); }

/* ---- parsing ---------------------------------------------------------- */
static int nib(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    c |= 0x20;
    return (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
}

static uint32_t num(const char **p)
{
    uint32_t v = 0;
    while (nib(**p) >= 0) v = (v << 4) | (uint32_t)nib(*(*p)++);
    return v;
}

/* ---- flash ------------------------------------------------------------ */
static int stage_slot(uint32_t page)
{
    if (page == 0) return 0;
    if (page >= BL_FIRST && page <= BL_LAST) return (int)(1 + page - BL_FIRST);
    return -1;
}

static uint32_t stage_addr(uint32_t slot)
{
    return slot ? (BL_FIRST + slot - 1) * HAL_PAGE_SIZE : 0;
}

static bool erase_pending(uint32_t page) { return m_erase[page / 32] & (1u << (page % 32)); }
static void erase_clear(uint32_t page) { m_erase[page / 32] &= ~(1u << (page % 32)); }

static void stage_open(uint32_t slot, bool erased)
{
    if (erased) {
        memset(m_stage[slot], 0xFF, HAL_PAGE_SIZE);
    } else if (!(m_staged & (1u << slot))) {
        hal_read(stage_addr(slot), m_stage[slot], HAL_PAGE_SIZE);
    }
    m_staged |= 1u << slot;
}

/* Erases are lazy so a long `load` keeps answering within gdb's timeout. */
static void page_prepare(uint32_t page)
{
    int slot = stage_slot(page);
    if (slot >= 0) {
        stage_open((uint32_t)slot, erase_pending(page));
    } else if (erase_pending(page)) {
        if (page == BL_APP_START / HAL_PAGE_SIZE) {
            hal_app_invalidate();   /* an interrupted load stays in DFU */
            m_app_dirty = true;
        }
        hal_erase(page * HAL_PAGE_SIZE);
    }
    erase_clear(page);
}

static void flash_write(uint32_t addr, const uint8_t *data, uint32_t len)
{
    while (len) {
        uint32_t page = addr / HAL_PAGE_SIZE;
        uint32_t off = addr % HAL_PAGE_SIZE;
        uint32_t n = HAL_PAGE_SIZE - off;
        if (n > len) n = len;
        page_prepare(page);
        int slot = stage_slot(page);
        if (slot >= 0) {
            memcpy(&m_stage[slot][off], data, n);
        } else {
            hal_write(addr, data, n);
        }
        if (addr >= BL_APP_START && addr + n <= BL_APP_END && addr + n > m_app_end) {
            m_app_end = addr + n;
        }
        addr += n;
        data += n;
        len -= n;
    }
}

/* Memory write into flash (set/restore): rewrite the page around it. */
static void flash_patch(uint32_t addr, const uint8_t *data, uint32_t len)
{
    static uint8_t page_buf[HAL_PAGE_SIZE];
    if (addr >= BL_APP_START && addr < BL_APP_END) hal_app_patched();
    while (len) {
        uint32_t page = addr / HAL_PAGE_SIZE;
        uint32_t off = addr % HAL_PAGE_SIZE;
        uint32_t n = HAL_PAGE_SIZE - off;
        if (n > len) n = len;
        int slot = stage_slot(page);
        if (slot >= 0) {
            stage_open((uint32_t)slot, false);
            memcpy(&m_stage[slot][off], data, n);
        } else {
            hal_read(page * HAL_PAGE_SIZE, page_buf, HAL_PAGE_SIZE);
            bool erase = false;
            for (uint32_t i = 0; i < n; i++) {
                if (data[i] & ~page_buf[off + i]) erase = true;
            }
            if (erase) {
                memcpy(&page_buf[off], data, n);
                hal_erase(page * HAL_PAGE_SIZE);
                hal_write(page * HAL_PAGE_SIZE, page_buf, HAL_PAGE_SIZE);
            } else {
                hal_write(addr, data, n);
            }
        }
        addr += n;
        data += n;
        len -= n;
    }
}

static void flash_done(void)
{
    for (uint32_t page = 0; page < PAGES; page++) {
        if (erase_pending(page)) page_prepare(page);
    }
    if (m_app_dirty && m_app_end > BL_APP_START) {
        hal_app_valid((m_app_end - BL_APP_START + 3u) & ~3u);
        m_app_dirty = false;
    }
    m_app_end = 0;
    if (m_staged) m_commit = true;
}

void bl_gdb_poll(void)
{
    if (!m_commit) return;
    static uint32_t addrs[STAGE_PAGES];
    static const uint8_t *data[STAGE_PAGES];
    uint32_t n = 0;
    for (uint32_t s = 0; s < STAGE_PAGES; s++) {
        if (m_staged & (1u << s)) {
            addrs[n] = stage_addr(s);
            data[n++] = m_stage[s];
        }
    }
    hal_delay_ms(200);      /* let the last reply leave */
    m_commit = false;
    m_staged = 0;
    hal_commit_reset(addrs, data, n);
}

/* ---- monitor ---------------------------------------------------------- */
static void reboot(void)
{
    if (m_staged) {
        m_commit = true;        /* commit resets */
        return;
    }
    hal_delay_ms(100);
    hal_reset();
}

/* Hex text as the qRcmd reply: one packet, one CDC write. */
static void console(const char *s)
{
    uint32_t j = 0;
    for (; *s && j + 2 < sizeof(m_out); s++) {
        m_out[j++] = HEXD[(uint8_t)*s >> 4];
        m_out[j++] = HEXD[*s & 15];
    }
    reply_n(m_out, j);
}

static bool hex_arg(const char **p, uint32_t *v)
{
    while (**p == ' ') (*p)++;
    if ((*p)[0] == '0' && ((*p)[1] | 0x20) == 'x') *p += 2;
    if (nib(**p) < 0) return false;
    *v = num(p);
    return **p == ' ' || **p == 0;
}

/* "uicr <addr> <value>": set one UICR word, erasing UICR only if needed. */
static void monitor_uicr(const char *p)
{
    static uint32_t img[HAL_UICR_SIZE / 4], check[HAL_UICR_SIZE / 4];
    uint32_t addr, val;
    if (!hex_arg(&p, &addr) || !hex_arg(&p, &val) || *p || (addr & 3u) ||
            addr < HAL_UICR_BASE || addr >= HAL_UICR_BASE + HAL_UICR_SIZE) {
        console("usage: monitor uicr <0x10001000-0x10001ffc> <value>\n");
        return;
    }
    if (m_staged) {
        console("MBR/bootloader writes pending: monitor reset first\n");
        return;
    }
    hal_read(HAL_UICR_BASE, img, sizeof(img));
    uint32_t i = (addr - HAL_UICR_BASE) / 4;
    bool erase = (val & ~img[i]) != 0;
    img[i] = val;
    if (erase) {
        /* REGOUT0: always 3V3, the erased 1V8 kills battery boot. */
        img[0x304 / 4] = (img[0x304 / 4] & ~7u) | 5u;
    }
    hal_uicr_write(img, erase);
    hal_read(HAL_UICR_BASE, check, sizeof(check));
    if (memcmp(img, check, sizeof(img))) {
        console("UICR verify FAILED, not rebooting. Check x/wx and retry.\n");
        return;
    }
    console(erase ? "UICR erased and rewritten, rebooting\n" : "UICR programmed, rebooting\n");
    reboot();
}

static void monitor(const char *hex)
{
    char cmd[48];
    uint32_t n = 0;
    while (n < sizeof(cmd) - 1 && nib(hex[0]) >= 0 && nib(hex[1]) >= 0) {
        cmd[n++] = (char)((nib(hex[0]) << 4) | nib(hex[1]));
        hex += 2;
    }
    cmd[n] = 0;
    if (!strcmp(cmd, "reset")) {
        reply("OK");
        reboot();
        return;
    }
    if (!strncmp(cmd, "uicr", 4) && (cmd[4] == ' ' || !cmd[4])) {
        monitor_uicr(cmd + 4);
        return;
    }
    if (!strcmp(cmd, "debug")) {
        hal_debug_request();
        console("booting to a halt (app needs STANDALONE_GDB_GATEWAY=1)\n"
                "reconnect within 60 s: target remote <port>\n");
        reboot();
        return;
    }
    console("CU bootloader gdb: all of flash, RAM and peripherals writable\n"
            "  monitor reset  boot the app\n"
            "  monitor debug  boot the app halted, for gdb\n"
            "  monitor uicr <addr> <value>  rewrite a UICR word, reboot\n");
}

/* ---- dispatch --------------------------------------------------------- */
static void do_read(const char *p)
{
    static uint8_t buf[PKT_SIZE / 2];
    uint32_t addr = num(&p);
    if (*p++ != ',') { reply("E01"); return; }
    uint32_t len = num(&p);
    if (len > sizeof(buf)) len = sizeof(buf);
    hal_read(addr, buf, len);
    for (uint32_t i = 0; i < len; i++) {
        m_out[2 * i] = HEXD[buf[i] >> 4];
        m_out[2 * i + 1] = HEXD[buf[i] & 15];
    }
    reply_n(m_out, 2 * len);
}

static void do_write(const char *p)
{
    static uint8_t buf[PKT_SIZE / 2];
    uint32_t addr = num(&p);
    if (*p++ != ',') { reply("E01"); return; }
    uint32_t len = num(&p);
    if (*p++ != ':' || len > sizeof(buf)) { reply("E01"); return; }
    for (uint32_t i = 0; i < len; i++, p += 2) {
        if (nib(p[0]) < 0 || nib(p[1]) < 0) { reply("E01"); return; }
        buf[i] = (uint8_t)((nib(p[0]) << 4) | nib(p[1]));
    }
    if (addr < HAL_FLASH_SIZE && len <= HAL_FLASH_SIZE - addr) {
        flash_patch(addr, buf, len);
    } else {
        hal_write(addr, buf, len);
    }
    reply("OK");
}

static void do_xfer(const char *p, const char *doc)
{
    uint32_t off = num(&p);
    if (*p++ != ',') { reply("E01"); return; }
    uint32_t len = num(&p);
    uint32_t total = strlen(doc);
    if (off >= total) { reply("l"); return; }
    uint32_t n = total - off;
    if (n > len) n = len;
    if (n > PKT_SIZE - 1) n = PKT_SIZE - 1;
    m_out[0] = (off + n < total) ? 'm' : 'l';
    memcpy(&m_out[1], doc + off, n);
    reply_n(m_out, n + 1);
}

static bool pref(const char *s, const char *p, const char **rest)
{
    size_t n = strlen(p);
    if (strncmp(s, p, n)) return false;
    *rest = s + n;
    return true;
}

static void dispatch(void)
{
    const char *s = (const char *)m_pkt;
    const char *r;

    if (pref(s, "vFlashWrite:", &r)) {
        uint32_t addr = num(&r);
        if (*r++ != ':') { reply("E01"); return; }
        uint8_t *data = (uint8_t *)r, *w = data;
        for (const uint8_t *q = data; q < m_pkt + m_len; q++) {
            *w++ = (*q == 0x7d && q + 1 < m_pkt + m_len) ? (uint8_t)(*++q ^ 0x20) : *q;
        }
        uint32_t len = (uint32_t)(w - data);
        if (addr >= HAL_FLASH_SIZE || len > HAL_FLASH_SIZE - addr) { reply("E02"); return; }
        flash_write(addr, data, len);
        reply("OK");
    } else if (pref(s, "vFlashErase:", &r)) {
        uint32_t addr = num(&r);
        if (*r++ != ',') { reply("E01"); return; }
        uint32_t len = num(&r);
        if (addr >= HAL_FLASH_SIZE || len > HAL_FLASH_SIZE - addr) { reply("E02"); return; }
        for (uint32_t a = addr; a < addr + len; a += HAL_PAGE_SIZE) {
            m_erase[a / HAL_PAGE_SIZE / 32] |= 1u << (a / HAL_PAGE_SIZE % 32);
        }
        reply("OK");
    } else if (pref(s, "vFlashDone", &r)) {
        flash_done();
        reply("OK");
    } else if (s[0] == 'm') {
        do_read(s + 1);
    } else if (s[0] == 'M') {
        do_write(s + 1);
    } else if (pref(s, "qSupported", &r)) {
        reply("PacketSize=800;qXfer:memory-map:read+;qXfer:features:read+");
    } else if (pref(s, "qXfer:memory-map:read::", &r)) {
        do_xfer(r, MEMORY_MAP);
    } else if (pref(s, "qXfer:features:read:target.xml:", &r)) {
        do_xfer(r, TARGET_XML);
    } else if (pref(s, "qRcmd,", &r)) {
        monitor(r);
    } else if (s[0] == '?' || s[0] == 'c' || s[0] == 's') {
        reply("S05");
    } else if (s[0] == 'g') {
        memset(m_out, '0', 17 * 8);
        reply_n(m_out, 17 * 8);
    } else if (s[0] == 'D') {
        reply("OK");
        if (m_staged) m_commit = true;
    } else if (s[0] == 'G' || s[0] == 'P' || s[0] == 'H') {
        reply("OK");
    } else if (pref(s, "qAttached", &r)) {
        reply("1");
    } else {
        reply("");
    }
}

void bl_gdb_rx(const uint8_t *data, size_t len, bl_gdb_tx_t tx)
{
    m_send = tx;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = data[i];
        switch (m_state) {
            case 0:
                if (c == '$') { m_state = 1; m_len = 0; m_sum = 0; m_overflow = false; }
                break;
            case 1:
                if (c == '#') { m_state = 2; break; }
                m_sum += c;
                if (m_len < sizeof(m_pkt) - 1) m_pkt[m_len++] = c;
                else m_overflow = true;
                break;
            case 2:
                m_rsum = (uint8_t)(nib((char)c) << 4);
                m_state = 3;
                break;
            default:
                m_rsum |= (uint8_t)(nib((char)c) & 15);
                m_state = 0;
                if (m_rsum != m_sum || m_overflow) {
                    m_send("-", 1);
                } else {
                    m_pkt[m_len] = 0;
                    dispatch();
                }
                break;
        }
    }
}
