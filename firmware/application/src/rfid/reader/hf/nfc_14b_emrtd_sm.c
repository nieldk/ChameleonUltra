/* See nfc_14b_emrtd_sm.h. Layout follows Proxmark3's emrtd_sm. */
#include "nfc_14b_emrtd_sm.h"
#include "nfc_14b_4.h"
#include "emrtd_link.h"
#include "app_timer.h"
#include <mbedtls/aes.h>
#include <aes_cmac.h>
#include <string.h>
#define NRF_LOG_MODULE_NAME emrtdsm
#include "nrf_log.h"
NRF_LOG_MODULE_REGISTER();

#define SM_IDLE_MS 5000

APP_TIMER_DEF(m_idle_timer);
static bool m_timer_created;
static volatile bool m_expired;
static bool m_active;
static uint8_t m_ks_enc[16];
static uint8_t m_ks_mac[16];
static uint8_t m_ssc[16];
static uint8_t m_resp[NFCB_SM_RESP_BYTES];
/* MAC input and decrypt output share this: SSC + response DOs + padding. */
static uint8_t m_work[16 + NFCB_SM_RESP_BYTES + 16];

static void idle_handler(void *ctx) {
    (void)ctx;
    m_expired = true;
}

static void idle_restart(void) {
    app_timer_stop(m_idle_timer);
    m_expired = false;
    app_timer_start(m_idle_timer, APP_TIMER_TICKS(SM_IDLE_MS), NULL);
}

void nfcb_sm_start(const uint8_t *ks_enc, const uint8_t *ks_mac) {
    if (!m_timer_created) {
        m_timer_created = app_timer_create(&m_idle_timer, APP_TIMER_MODE_SINGLE_SHOT,
                                           idle_handler) == NRF_SUCCESS;
    }
    memcpy(m_ks_enc, ks_enc, 16);
    memcpy(m_ks_mac, ks_mac, 16);
    memset(m_ssc, 0, sizeof(m_ssc));
    m_active = true;
    idle_restart();
}

void nfcb_sm_stop(void) {
    if (!m_active) return;
    m_active = false;
    app_timer_stop(m_idle_timer);
    memset(m_ks_enc, 0, sizeof(m_ks_enc));
    memset(m_ks_mac, 0, sizeof(m_ks_mac));
    memset(m_ssc, 0, sizeof(m_ssc));
    emrtd_link_close();
}

bool nfcb_sm_active(void) {
    return m_active;
}

void nfcb_sm_poll(void) {
    if (m_active && m_expired) nfcb_sm_stop();
}

static void ssc_bump(void) {
    for (int i = 15; i >= 0; i--) {
        if (++m_ssc[i] != 0) break;
    }
}

/* ISO 7816-4 padding in place, returns the padded length. */
static size_t pad16(uint8_t *buf, size_t len) {
    buf[len++] = 0x80;
    while (len % 16u) buf[len++] = 0x00;
    return len;
}

/* AES-CBC with IV = E(KSenc, SSC). len is a multiple of 16. */
static bool sm_crypt(bool encrypt, const uint8_t *in, size_t len, uint8_t *out) {
    uint8_t iv[16];
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    bool ok = mbedtls_aes_setkey_enc(&aes, m_ks_enc, 128) == 0
              && mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, m_ssc, iv) == 0;
    if (ok && !encrypt) ok = mbedtls_aes_setkey_dec(&aes, m_ks_enc, 128) == 0;
    if (ok) {
        ok = mbedtls_aes_crypt_cbc(&aes, encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT,
                                   len, iv, in, out) == 0;
    }
    mbedtls_aes_free(&aes);
    return ok;
}

/* Append DO'8E' over SSC || pad(header) || dos, then exchange. */
static bool sm_exchange(const uint8_t header[4], const uint8_t *dos, size_t dos_len,
                        size_t *resp_len) {
    size_t n = 0;
    memcpy(m_work, m_ssc, 16);
    n += 16;
    memcpy(&m_work[n], header, 4);
    n += pad16(&m_work[n], 4);
    memcpy(&m_work[n], dos, dos_len);
    n += dos_len;
    n = pad16(m_work, n);

    uint8_t cmac[16];
    if (!aes_cmac(m_ks_mac, 16, m_work, n, cmac)) return false;

    uint8_t apdu[NFCB_TCL_MAX_APDU_BYTES];
    size_t o = 0;
    memcpy(apdu, header, 4);
    o += 4;
    apdu[o++] = (uint8_t)(dos_len + 10u);
    memcpy(&apdu[o], dos, dos_len);
    o += dos_len;
    apdu[o++] = 0x8E;
    apdu[o++] = 0x08;
    memcpy(&apdu[o], cmac, 8);
    o += 8;
    apdu[o++] = 0x00;

    return emrtd_link_apdu(apdu, o, m_resp, sizeof(m_resp), resp_len);
}

/* Verify DO'8E' and locate DO'87'. m_ssc must already be the response SSC. */
static bool sm_check(size_t resp_len, const uint8_t **do87, size_t *do87_len, uint16_t *sw) {
    *do87 = NULL;
    *do87_len = 0;
    if (resp_len < 2u) return false;
    *sw = (uint16_t)((m_resp[resp_len - 2] << 8) | m_resp[resp_len - 1]);
    size_t end = resp_len - 2u;
    size_t p = 0;
    while (p + 2u <= end) {
        size_t start = p;
        uint8_t tag = m_resp[p++];
        size_t len = m_resp[p++];
        if (len == 0x81u && p < end) {
            len = m_resp[p++];
        } else if (len > 0x80u) {
            return false;
        }
        if (p + len > end) return false;
        if (tag == 0x87) {
            *do87 = &m_resp[p];
            *do87_len = len;
        } else if (tag == 0x99 && len == 2u) {
            *sw = (uint16_t)((m_resp[p] << 8) | m_resp[p + 1]);
        } else if (tag == 0x8E) {
            if (len != 8u) return false;
            memcpy(m_work, m_ssc, 16);
            memcpy(&m_work[16], m_resp, start);
            size_t n = pad16(m_work, 16u + start);
            uint8_t cmac[16];
            if (!aes_cmac(m_ks_mac, 16, m_work, n, cmac)) return false;
            return memcmp(cmac, &m_resp[p], 8) == 0;
        }
        p += len;
    }
    return false; /* plain SW or no MAC */
}

bool nfcb_sm_select(uint8_t p1, const uint8_t *data, size_t data_len, uint16_t *sw) {
    *sw = 0;
    if (!m_active || data_len == 0u || data_len > 15u) return false;
    idle_restart();
    const uint8_t header[4] = {0x0C, 0xA4, p1, 0x0C};

    ssc_bump();
    uint8_t plain[16];
    memcpy(plain, data, data_len);
    pad16(plain, data_len);
    uint8_t do87[3 + 16] = {0x87, 0x11, 0x01};
    if (!sm_crypt(true, plain, sizeof(plain), &do87[3])) return false;

    size_t resp_len = 0;
    if (!sm_exchange(header, do87, sizeof(do87), &resp_len)) return false;
    ssc_bump();
    const uint8_t *r87;
    size_t r87_len;
    bool ok = sm_check(resp_len, &r87, &r87_len, sw);
    if (!ok) NRF_LOG_INFO("sm: select failed sw=%04x len=%u", *sw, (unsigned)resp_len);
    return ok;
}

bool nfcb_sm_read(uint16_t offset, uint8_t le, uint8_t *out, size_t *out_len, uint16_t *sw) {
    *out_len = 0;
    *sw = 0;
    if (!m_active || le == 0u || le > NFCB_SM_READ_BYTES || offset > 0x7FFFu) return false;
    idle_restart();
    const uint8_t header[4] = {0x0C, 0xB0, (uint8_t)(offset >> 8), (uint8_t)offset};
    const uint8_t do97[3] = {0x97, 0x01, le};

    ssc_bump();
    size_t resp_len = 0;
    if (!sm_exchange(header, do97, sizeof(do97), &resp_len)) return false;
    ssc_bump();
    const uint8_t *do87;
    size_t do87_len;
    if (!sm_check(resp_len, &do87, &do87_len, sw)) {
        NRF_LOG_INFO("sm: read failed sw=%04x len=%u", *sw, (unsigned)resp_len);
        return false;
    }
    if (do87 == NULL) return true; /* status only */
    if (do87_len < 17u || do87[0] != 0x01 || ((do87_len - 1u) % 16u) != 0u) return false;
    size_t clen = do87_len - 1u;
    if (!sm_crypt(false, do87 + 1, clen, m_work)) return false;
    while (clen > 0u && m_work[clen - 1u] == 0x00) clen--;
    if (clen == 0u || m_work[clen - 1u] != 0x80) return false;
    clen--;
    if (clen > le) return false;
    memcpy(out, m_work, clen);
    *out_len = clen;
    return true;
}
