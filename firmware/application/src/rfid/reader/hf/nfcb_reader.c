/*
 * ISO14443-B reader (REQB/WUPB -> ATQB), ported from SecLabz/ChameleonUnleashed
 * (firmware/application/src/rfid/reader/hf/{rc522_raw.c,hf_radio.c,nfcb_reader.c}).
 *
 * The RC522-class frontend has no usable native Type-B receiver on this
 * hardware, so the TX side bit-bangs ASK10% by toggling CWGsCfgReg at exact
 * ETU boundaries (DWT cycle counter, IRQs off), and the RX side captures the
 * chip's internal 4-bit signed I/Q test ADC (TestADCReg) at 1 MSample/s via
 * raw SPIM DMA, then nfcb_decode.c recovers the BPSK-on-847.5kHz-subcarrier
 * reply in software (the 1 MSa/s sample rate deliberately aliases the
 * subcarrier down to 152.5 kHz).
 *
 * Not ported: ST25TB write/tearoff/repair, NFC-V, DMA-accelerated TX.
 * Each exchange runs in a SoftDevice radio timeslot (BLE coexistence).
 */
#include "nfcb_reader.h"
#include "nfcb_decode.h"
#include "nfcb_tx.h"
#include "hf_iq.h"
#include "rc522.h"
#include "rfid_main.h"
#include "hw_connect.h"
#include "bsp_delay.h"
#include "app_status.h"
#include "pskdemod.h"
#include "nrf.h"
#include "nrf_gpio.h"
#include "timeslot.h"
#include <string.h>
#define NRF_LOG_MODULE_NAME nfcb
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
NRF_LOG_MODULE_REGISTER();

#define NFCB_ATQB_BYTES 14u
#define CPU_CYCLES_PER_US 64u
#define SPI_TIMEOUT_CYCLES 64000u
#define READER_RESET_TIMEOUT_CYCLES 640000u
#define NFCB_DMA_TIMEOUT_CYCLES 640000u
/* Each ETU spans 128 carrier cycles at 13.56 MHz; the CPU runs at 64 MHz. */
#define ETU_CYCLES_NUMERATOR 819200u
#define ETU_CYCLES_DENOMINATOR 1356u
#define TX_START_MARGIN_CYCLES 640u
#define FRONTEND_SETTLE_US 1000u
#define NFCB_FIELD_SETTLE_MS 5u
#define SEND_SETTLE_US 200u

enum {
    RC522_SPI_ADDRESS_MASK = 0x7e,
    RC522_SPI_READ = 0x80,
    RC522_POWER_DOWN = 0x10,
    RC522_CLEAR_IRQ_FLAGS = 0x7f,
    RC522_FLUSH_FIFO = 0x80,
    RC522_FIELD_OFF = 0x80,
    RC522_FIELD_ON = 0x83,
    RC522_TX_TYPE_B = 3,
    RC522_TX_CONSTANT_CARRIER = 0x30,
    RC522_CARRIER_LEVEL = 32u,
    RC522_ASK_SHALLOW = 16u,
    RC522_ASK_DEEP = 8u,
    SOFTWARE_RX_MODE = 0x14,
    SOFTWARE_RX_SELECT = 0x84,
    SOFTWARE_RX_THRESHOLD = 0x84,
    SOFTWARE_DEMOD = 0x4d,
    SOFTWARE_RF_GAIN = 0x48,
    SOFTWARE_N_CONDUCTANCE = 0x88,
    NFC_A_TX_AUTO = 0x40,
    NFC_A_MODE = 0x3d,
};

static uint8_t dma_address;
static bool spi_ok;
extern bool g_is_reader_antenna_on;

uint16_t *hf_iq_integral_i;
uint16_t *hf_iq_integral_q;
int16_t *hf_iq_cosine;

static uint8_t *nfcb_samples(void) {
    return (uint8_t *)psk_shared_pwm_vals;
}

/* Q integrals and cosine live outside the pool: it is too small for a long
 * window, and raw captures would overwrite the cosine table. */
static uint16_t iq_integral_q[NFCB_LONG_IQ_SAMPLES + 1u];
static int16_t iq_cosine[HF_IQ_COSINE_ENTRIES];

_Static_assert(3u * (NFCB_LONG_IQ_SAMPLES + 1u) <= sizeof(psk_shared_pwm_vals), "iq pool");

uint8_t *hf_iq_prepare(void) {
    uint8_t *pool = nfcb_samples();
    hf_iq_integral_i = (uint16_t *)(pool + (NFCB_LONG_IQ_SAMPLES + 1u));
    hf_iq_integral_q = iq_integral_q;
    hf_iq_cosine = iq_cosine;
    return pool;
}

static void delay_us(uint32_t us) {
    uint32_t start = DWT->CYCCNT;
    while (DWT->CYCCNT - start < us * CPU_CYCLES_PER_US) {
    }
}

static uint8_t spi_transfer(uint8_t value) {
    if (!spi_ok) return 0;
    NRF_SPI0->EVENTS_READY = 0;
    NRF_SPI0->TXD = value;
    uint32_t start = DWT->CYCCNT;
    while (!NRF_SPI0->EVENTS_READY) {
        if (DWT->CYCCNT - start > SPI_TIMEOUT_CYCLES) {
            spi_ok = false;
            return 0;
        }
    }
    uint8_t rx = NRF_SPI0->RXD;
    /* rc522.c expects READY cleared. */
    NRF_SPI0->EVENTS_READY = 0;
    return rx;
}

static void write_register(uint8_t reg, uint8_t value) {
    nrf_gpio_pin_clear(HF_SPI_SELECT);
    spi_transfer((reg << 1) & RC522_SPI_ADDRESS_MASK);
    spi_transfer(value);
    nrf_gpio_pin_set(HF_SPI_SELECT);
}

static uint8_t read_register(uint8_t reg) {
    nrf_gpio_pin_clear(HF_SPI_SELECT);
    spi_transfer((reg << 1) | RC522_SPI_READ);
    uint8_t value = spi_transfer(0);
    nrf_gpio_pin_set(HF_SPI_SELECT);
    return value;
}

static void wait_reset(void) {
    uint32_t start = DWT->CYCCNT;
    while (read_register(CommandReg) & RC522_POWER_DOWN) {
        if (!spi_ok || DWT->CYCCNT - start > READER_RESET_TIMEOUT_CYCLES) { spi_ok = false; return; }
    }
}

static void start_dma(unsigned count) {
    if (!spi_ok || !count || count > UINT16_MAX - 1u) {
        spi_ok = false;
        return;
    }
    NRF_SPI0->ENABLE = 0;
    NRF_SPIM0->PSEL.SCK = HF_SPI_SCK;
    NRF_SPIM0->PSEL.MOSI = HF_SPI_MOSI;
    NRF_SPIM0->PSEL.MISO = HF_SPI_MISO;
    NRF_SPIM0->CONFIG = 0;
    NRF_SPIM0->FREQUENCY = SPIM_FREQUENCY_FREQUENCY_M8;
    NRF_SPIM0->TXD.PTR = (uint32_t)&dma_address;
    NRF_SPIM0->TXD.MAXCNT = 1;
    NRF_SPIM0->ORC = dma_address;
    NRF_SPIM0->RXD.PTR = (uint32_t)nfcb_samples();
    /* Discard the RX byte clocked while sending the register address. */
    NRF_SPIM0->RXD.MAXCNT = count + 1;
    NRF_SPIM0->EVENTS_END = 0;
    NRF_SPIM0->ENABLE = SPIM_ENABLE_ENABLE_Enabled;
    nrf_gpio_pin_clear(HF_SPI_SELECT);
    NRF_SPIM0->EVENTS_STOPPED = 0;
    NRF_SPIM0->TASKS_START = 1;
}

static uint32_t dma_started_at;

/* timeout_cycles is how long to wait for EVENTS_END before giving up on the
 * transfer as stalled (spi_ok=false) -- normal callers use the fixed
 * NFCB_DMA_TIMEOUT_CYCLES (end_dma(), ~10ms: any real capture this driver
 * normally does is far under that, so it only ever fires on a genuinely
 * wedged SPI bus). nfcb_pcd_probe_timing() is the one caller that passes a
 * larger value, because its capture is deliberately far longer than
 * anything else here. */
static void stop_dma(void);

static void end_dma_timeout(uint32_t timeout_cycles) {
    while (!NRF_SPIM0->EVENTS_END) {
        if (DWT->CYCCNT - dma_started_at > timeout_cycles) {
            spi_ok = false;
            break;
        }
    }
    stop_dma();
}

static void stop_dma(void) {
    NRF_SPIM0->SHORTS = 0;
    NRF_SPIM0->TASKS_STOP = 1;
    uint32_t start = DWT->CYCCNT;
    while (!NRF_SPIM0->EVENTS_STOPPED && DWT->CYCCNT - start < SPI_TIMEOUT_CYCLES) {}
    if (!NRF_SPIM0->EVENTS_STOPPED) {
        /* Do not hand the SPI alias or DMA banks to another driver. */
        NRF_LOG_ERROR("spim stop timeout, reset");
        NRF_LOG_FINAL_FLUSH();
        NVIC_SystemReset();
    }
    nrf_gpio_pin_set(HF_SPI_SELECT);
    NRF_SPIM0->ENABLE = 0;
    NRF_SPI0->ENABLE = SPI_ENABLE_ENABLE_Enabled;
}

static void end_dma(void) {
    end_dma_timeout(NFCB_DMA_TIMEOUT_CYCLES);
}

static void sample_dma(unsigned count) {
    dma_started_at = DWT->CYCCNT;
    start_dma(count);
    end_dma();
}

static void symbol(uint32_t start, unsigned etu, uint8_t value) {
    uint32_t target = start + (etu * ETU_CYCLES_NUMERATOR) / ETU_CYCLES_DENOMINATOR;
    while ((int32_t)(DWT->CYCCNT - target) < 0) {
    }
    write_register(CWGsCfgReg, value);
}

/* ASK10% TX by directly toggling the carrier conductance register at exact
 * ETU boundaries -- bypasses the chip's own Miller/Manchester encoder, which
 * only knows Type A framing. IRQs off for the frame; call from a timeslot. */
static uint8_t tx_low = RC522_ASK_SHALLOW;

void nfcb_depth(bool deeper) {
    tx_low = deeper ? RC522_ASK_DEEP : RC522_ASK_SHALLOW;
}

static void nfcb_tx(const uint8_t *data, size_t n) {
    write_register(TxSelReg, RC522_TX_CONSTANT_CARRIER);
    write_register(CWGsCfgReg, RC522_CARRIER_LEVEL);
    uint32_t mask = __get_PRIMASK();
    __disable_irq();
    uint32_t start = DWT->CYCCNT + TX_START_MARGIN_CYCLES;
    symbol(start, 0, tx_low);
    symbol(start, NFCB_TX_SOF_LOW_SYMBOLS, RC522_CARRIER_LEVEL);
    unsigned etu = NFCB_TX_SOF_SYMBOLS;
    for (size_t i = 0; i < n; i++) {
        symbol(start, etu++, tx_low);
        for (unsigned b = 0; b < 8; b++)
            symbol(start, etu++, data[i] & (1u << b) ? RC522_CARRIER_LEVEL : tx_low);
        symbol(start, etu++, RC522_CARRIER_LEVEL);
    }
    symbol(start, etu, tx_low);
    symbol(start, etu + NFCB_TX_EOF_LOW_SYMBOLS, RC522_CARRIER_LEVEL);
    __set_PRIMASK(mask);
}

static void prepare_receive(void) {
    write_register(CommandReg, PCD_IDLE);
    write_register(ComIrqReg, RC522_CLEAR_IRQ_FLAGS);
    write_register(FIFOLevelReg, RC522_FLUSH_FIFO);
    write_register(CommandReg, PCD_RECEIVE);
}

#if NFCB_DEBUG
#define NFCB_PROBE_SAMPLES 2048u

static void probe_stats(const char *name) {
    const uint8_t *rx = nfcb_samples() + 1;
    int imin = 7, imax = -8, qmin = 7, qmax = -8;
    int32_t si = 0, sq = 0;
    for (unsigned n = 0; n < NFCB_PROBE_SAMPLES; n++) {
        unsigned sample = rx[n];
        int i = (int8_t)sample >> 4;
        int q = (int)((sample & 15u) ^ 8u) - 8;
        si += i;
        sq += q;
        if (i < imin) imin = i;
        if (i > imax) imax = i;
        if (q < qmin) qmin = q;
        if (q > qmax) qmax = q;
    }
    /* NRF_LOG takes at most 6 arguments. */
    NFCB_LOG("14b: probe %s i=%d..%d m10=%d", name, imin, imax,
             (int)(si * 10 / (int)NFCB_PROBE_SAMPLES));
    NFCB_LOG("14b: probe %s q=%d..%d m10=%d", name, qmin, qmax,
             (int)(sq * 10 / (int)NFCB_PROBE_SAMPLES));
}

static void probe_capture(const char *name) {
    prepare_receive();
    delay_us(FRONTEND_SETTLE_US);
    sample_dma(NFCB_PROBE_SAMPLES);
    if (spi_ok) probe_stats(name);
}

/* Receiver sanity check: ADC levels with the carrier on, weaker, and off. If
 * they do not move, the I/Q readout is not seeing the antenna at all. */
static void nfcb_probe(void) {
    NFCB_LOG("14b: regs ver=0x%02x txctl=0x%02x rfcfg=0x%02x cwgs=0x%02x demod=0x%02x rxsel=0x%02x",
             read_register(VersionReg), read_register(TxControlReg), read_register(RFCfgReg),
             read_register(CWGsCfgReg), read_register(DemodReg), read_register(RxSelReg));
    probe_capture("cw32");
    write_register(CWGsCfgReg, 8);
    probe_capture("cw8");
    write_register(CWGsCfgReg, RC522_CARRIER_LEVEL);
    write_register(TxControlReg, RC522_FIELD_OFF);
    probe_capture("off");
    write_register(TxControlReg, RC522_FIELD_ON);
    bsp_delay_ms(NFCB_FIELD_SETTLE_MS);
}
#endif

bool nfcb_open(void) {
    NFCB_LOG("14b: open");
    nfcb_depth(false);
    /* Cosine table lives in the shared PSK pool: force a rebuild per scan. */
    hf_iq_prepare();
    hf_iq_cosine[0] = 0;
    pcd_14a_reader_antenna_off();
    pcd_14a_reader_uninit();
    dma_address = ((TestADCReg << 1) & RC522_SPI_ADDRESS_MASK) | RC522_SPI_READ;
    NRF_SPIM0->ENABLE = 0;
    NRF_SPI0->ENABLE = 0;
    NRF_SPI0->PSELSCK = HF_SPI_SCK;
    NRF_SPI0->PSELMOSI = HF_SPI_MOSI;
    NRF_SPI0->PSELMISO = HF_SPI_MISO;
    nrf_gpio_cfg_output(HF_SPI_SELECT);
    nrf_gpio_pin_set(HF_SPI_SELECT);
    nrf_gpio_cfg_output(HF_SPI_SCK);
    nrf_gpio_pin_clear(HF_SPI_SCK);
    nrf_gpio_cfg_output(HF_SPI_MOSI);
    nrf_gpio_cfg_input(HF_SPI_MISO, NRF_GPIO_PIN_NOPULL);
    NRF_SPI0->FREQUENCY = SPI_FREQUENCY_FREQUENCY_M8;
    NRF_SPI0->CONFIG = 0;
    NRF_SPI0->ENABLE = SPI_ENABLE_ENABLE_Enabled;
    spi_ok = true;
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
    write_register(CommandReg, PCD_RESET);
    wait_reset();
    write_register(TxModeReg, RC522_TX_TYPE_B);
    write_register(RxModeReg, SOFTWARE_RX_MODE);
    write_register(TxAutoReg, 0);
    write_register(TxSelReg, RC522_TX_CONSTANT_CARRIER);
    write_register(RxSelReg, SOFTWARE_RX_SELECT);
    write_register(RxThresholdReg, SOFTWARE_RX_THRESHOLD);
    write_register(DemodReg, SOFTWARE_DEMOD);
    write_register(RFCfgReg, SOFTWARE_RF_GAIN);
    write_register(GsNReg, SOFTWARE_N_CONDUCTANCE);
    write_register(CWGsCfgReg, RC522_CARRIER_LEVEL);
    write_register(ModGsCfgReg, RC522_ASK_SHALLOW);
    write_register(TxControlReg, RC522_FIELD_ON);
    g_is_reader_antenna_on = true;
    bsp_delay_ms(NFCB_FIELD_SETTLE_MS);
#if NFCB_DEBUG
    if (spi_ok) nfcb_probe();
#endif
    NFCB_LOG("14b: open done spi_ok=%d", spi_ok);
    return spi_ok;
}

bool nfcb_spi_ok(void) {
    return spi_ok;
}

void nfcb_close(void) {
    bool needed_recovery = !spi_ok;
    NFCB_LOG("14b: close needed_recovery=%d", needed_recovery);
    if (!spi_ok) {
        /* Lost SPI sync mid-capture: power-cycle the reader IC and let the
         * reinit below re-prove the bus. spi_ok is re-armed here so that
         * proof is real -- the writes/wait_reset() that follow set it back
         * to false themselves if the chip still isn't answering. */
        nrf_gpio_pin_clear(READER_POWER);
        bsp_delay_ms(10);
        nrf_gpio_pin_set(READER_POWER);
        bsp_delay_ms(10);
        spi_ok = true;
    }
    write_register(CommandReg, PCD_IDLE);
    write_register(TxControlReg, RC522_FIELD_OFF);
    write_register(CommandReg, PCD_RESET);
    wait_reset();
    write_register(TxControlReg, RC522_FIELD_OFF);
    write_register(TModeReg, 0);
    write_register(TxAutoReg, NFC_A_TX_AUTO);
    write_register(ModeReg, NFC_A_MODE);
    nrf_gpio_pin_set(HF_SPI_SELECT);
    NRF_SPIM0->ENABLE = 0;
    NRF_SPI0->ENABLE = 0;
    /* Only escalate to a full reboot if recovery itself failed to bring the
     * bus back -- a single transient timeout during capture (which the
     * power cycle above already handles) must not take the whole MCU down. */
    if (needed_recovery && !spi_ok) NVIC_SystemReset();
    g_is_reader_antenna_on = false;
    pcd_14a_reader_init();
    NFCB_LOG("14b: close done");
}

/* payload_len + 2 (CRC-B) must fit. This is a TX-only buffer -- building
 * and clocking out a frame has none of the decode-window constraint that
 * caps NFCB_TCL_MAX_FRAME_BYTES (nfc_14b_4.h) on the RX side, so it is
 * sized off the longest command this reader builds, not off that cap.
 * That longest command is now PACE's General Authenticate steps 2/3
 * (nfc_14b_emrtd_pace.c): PCB(1) + NFCB_TCL_MAX_APDU_BYTES(81) + CRC-B(2)
 * = 84 bytes, directly derived from nfc_14b_4.h's NFCB_TCL_MAX_APDU_BYTES
 * (was 56 = 1+53+2, when that constant was sized for BAC's EXTERNAL
 * AUTHENTICATE instead -- see its own comment for the margin already
 * baked into NFCB_TCL_MAX_APDU_BYTES; nothing extra is added again here).
 * Still no outgoing I-block chaining -- a command that does not fit here
 * still fails outright, and a card with a declared FSC (ATQB Protocol_Info
 * FSCI nibble) smaller than this would reject an unchained frame this long
 * even though it fits our own buffer; this still only works unchained
 * because Niel's own test document declares FSCI=8 (FSC=256), read
 * straight off its real ATQB this session. */
#define NFCB_PCD_FRAME_BYTES 84u

static struct {
    const uint8_t *frame;
    size_t length;
    unsigned samples;
    bool ran;
} xfer;

/* Runs inside a SoftDevice timeslot so a BLE event cannot hit the IRQs-off TX. */
static void xfer_window(void) {
    prepare_receive();
    delay_us(FRONTEND_SETTLE_US);
    if (!spi_ok) return;
    nfcb_tx(xfer.frame, xfer.length);
    sample_dma(xfer.samples);
    xfer.ran = true;
}

/* TX the CRC-B-framed payload and capture iq_samples of I/Q. Leaves the
 * capture in nfcb_samples()+1 for the caller to decode (once, or -- for
 * nfcb_pcd_exchange_var() -- repeatedly at different candidate lengths).
 * Returns false if the timeslot never ran or the SPI bus dropped out. */
static bool pcd_capture(const uint8_t *payload, size_t payload_len, unsigned iq_samples) {
    static uint8_t frame[NFCB_PCD_FRAME_BYTES];
    if (payload_len + 2u > sizeof(frame)) return false;
    memcpy(frame, payload, payload_len);
    uint16_t crc = nfcb_crc_b(frame, payload_len);
    frame[payload_len] = (uint8_t)crc;
    frame[payload_len + 1] = (uint8_t)(crc >> 8);
    size_t length = payload_len + 2u;
    xfer.frame = frame;
    xfer.length = length;
    xfer.samples = iq_samples;
    xfer.ran = false;
    request_timeslot(iq_samples >= 7000u ? 25000u : 15000u, xfer_window);
    if (!xfer.ran) {
        NFCB_LOG("14b: exchange skipped spi_ok=%d", spi_ok);
        return false;
    }
    return spi_ok;
}

#if NFCB_DEBUG
static void pcd_capture_probe(unsigned iq_samples, size_t expected_bytes, bool ok, bool crc_error) {
    /* Peak-to-peak I/Q: a tag reply shows as a swing well above idle noise. */
    const uint8_t *rx = nfcb_samples() + 1;
    int imin = 7, imax = -8, qmin = 7, qmax = -8;
    for (unsigned n = 0; n < iq_samples; n++) {
        unsigned sample = rx[n];
        int i = (int8_t)sample >> 4;
        int q = (int)((sample & 15u) ^ 8u) - 8;
        if (i < imin) imin = i;
        if (i > imax) imax = i;
        if (q < qmin) qmin = q;
        if (q > qmax) qmax = q;
    }
    NFCB_LOG("14b: rx exp=%u ok=%d crc_err=%d i_pp=%d q_pp=%d deep=%d", (unsigned)expected_bytes,
             ok, crc_error, imax - imin, qmax - qmin, tx_low == RC522_ASK_DEEP);
}
#endif

static bool pcd_exchange(const uint8_t *payload, size_t payload_len,
        unsigned iq_samples, size_t expected_bytes, uint8_t *out, bool cts) {
    if (!pcd_capture(payload, payload_len, iq_samples)) return false;
    unsigned offset;
    bool crc_error = false;
    bool ok = cts ? nfcb_decode_cts(nfcb_samples() + 1, iq_samples, out, &offset)
                  : nfcb_decode_iq_checked(nfcb_samples() + 1, iq_samples, expected_bytes,
                        out, &offset, &crc_error);
#if NFCB_DEBUG
    pcd_capture_probe(iq_samples, expected_bytes, ok, crc_error);
#endif
    if (!ok) return false;
    delay_us(SEND_SETTLE_US);
    return true;
}

bool nfcb_pcd_exchange(const uint8_t *payload, size_t payload_len,
        unsigned iq_samples, size_t expected_bytes, uint8_t *out) {
    return pcd_exchange(payload, payload_len, iq_samples, expected_bytes, out, false);
}

/* CTS (ASK C-ticket): same CRC-B framed TX, but a SOF-less 4-byte reply decode. */
bool nfcb_pcd_exchange_cts(const uint8_t *payload, size_t payload_len,
        unsigned iq_samples, uint8_t *out) {
    return pcd_exchange(payload, payload_len, iq_samples, 4, out, true);
}

#define NFCB_ATTRIB_REPLY_BYTES 3u /* MBLI|CID + CRC-B */

/* ATTRIB with no higher-layer INF: 106 kbit/s both ways, 256-byte PCD frame,
 * CID 0. Only for ISO14443-4 tags; leaves the tag selected until field off. */
static bool nfcb_attrib(const uint8_t *atqb, uint8_t *out_mbli_cid) {
    uint8_t frame[9] = {0x1D, atqb[1], atqb[2], atqb[3], atqb[4], 0x00, 0x08,
                        (uint8_t)(atqb[10] & 0x0F), 0x00};
    uint8_t reply[NFCB_ATTRIB_REPLY_BYTES];
    if (!nfcb_pcd_exchange(frame, sizeof(frame), NFCB_ATQB_IQ_SAMPLES, sizeof(reply), reply)) {
        return false;
    }
    *out_mbli_cid = reply[0];
    return true;
}

uint16_t nfcb_reader_scan(uint8_t *out_atqb, uint8_t *out_len, uint8_t *out_attrib, bool *out_has_attrib) {
    static const uint8_t params[2] = {0x00, 0x08}; /* REQB, WUPB */
    /* Weakest first; 0 is near 100% ASK. */
    static const uint8_t depths[3] = {RC522_ASK_SHALLOW, RC522_ASK_DEEP, 0};
    if (!nfcb_open()) {
        nfcb_close();
        return STATUS_HF_ERR_STAT;
    }
    bool found = false;
    uint8_t frame[3] = {0x05, 0x00, 0x00}; /* APf, AFI, PARAM */
    for (unsigned i = 0; i < 6 && !found && spi_ok; i++) {
        tx_low = depths[i / 2];
        frame[2] = params[i % 2];
        found = nfcb_pcd_exchange(frame, sizeof(frame), NFCB_ATQB_IQ_SAMPLES, NFCB_ATQB_BYTES,
                out_atqb) && out_atqb[0] == 0x50;
    }
    *out_has_attrib = found && (out_atqb[10] & 0x01) && nfcb_attrib(out_atqb, out_attrib);
    uint16_t status = !spi_ok ? STATUS_HF_ERR_STAT : found ? STATUS_HF_TAG_OK : STATUS_HF_TAG_NO;
    NFCB_LOG("14b: scan status=0x%04x found=%d spi_ok=%d", status, found, spi_ok);
    nfcb_close();
    if (status == STATUS_HF_TAG_OK) *out_len = NFCB_ATQB_BYTES;
    return status;
}

/* ---------------------------------------------------------------------
 * One-shot hardware timing probe. NOT part of any normal exchange path --
 * does not touch nfcb_pcd_exchange()/_var()/_cts() or their field-held
 * repeat pattern (see nfc_14b_4.h's note on why that pattern was reverted).
 * Built to answer one question without needing a scope: how long does a
 * slow-to-answer command (e.g. ePassport GET CHALLENGE) actually take on
 * real hardware, versus the ~154.6ms worst case its ATQB/FWI declares.
 *
 * TX the CRC-B-framed payload once, then capture as much of the shared
 * pool as will fit as RAW bytes -- bypassing hf_iq_prepare()'s integral-
 * array carve-out entirely, since nothing here decodes bits, only measures
 * when a reply's subcarrier energy first appears. That raises the capture
 * from ~7167 samples (~7.2ms, the decode path's RAM ceiling) to the whole
 * pool, ~36863 samples (~36.9ms) -- one single timeslot, one single DMA
 * transfer, not a retry loop.
 *
 * skip_us (see nfcb_reader.h) silently delays arming that capture after TX,
 * sliding this same ~37ms window out later instead of widening it -- added
 * 2026-12-25 when PACE GA step 1 (a much higher FWI than GET CHALLENGE)
 * stayed dead silent across the un-skipped window. It cannot reach a card's
 * full FWT on its own: see NFCB_PROBE_MAX_SKIP_US's comment for the harder,
 * independent ceiling that caps it.
 *
 * Two things had to be worked around to get even that far, both discovered
 * on this specific hardware while building this probe, not assumed:
 *   - NFCB_DMA_TIMEOUT_CYCLES (end_dma()) aborts any DMA transfer past
 *     ~10ms as presumed-stalled; a ~37ms capture needs its own longer
 *     timeout, scoped to this call only (end_dma_timeout()).
 *   - request_timeslot() here asks for ~45ms in ONE call. The longest
 *     single timeslot this firmware has hardware-proven safe before this
 *     is ~25ms (NFCB_ATQB_IQ_SAMPLES's 7167-sample ATQB capture). Whether
 *     a ~45ms single slot is itself safe for BLE coexistence is NOT
 *     verified from here -- it is a different risk than the reverted
 *     back-to-back-reopen bug (this is one slot, not many), but still an
 *     extrapolation past anything proven on this hardware. Treat a first
 *     run of this probe with the same caution as any first hardware test.
 *
 * out_chunks[NFCB_PROBE_CHUNKS] gets each chunk's peak-to-peak I/Q swing
 * (0-7ish; idle noise floor vs. a real reply's swing is visibly different
 * in practice -- same metric pcd_capture_probe() already uses for this).
 * *out_chunk_us gets each chunk's duration in microseconds (samples are
 * 1 MSa/s, so this is just chunk_samples), so chunk index * *out_chunk_us
 * is that chunk's start time relative to the end of TX. Returns false only
 * if the timeslot never ran or the SPI bus dropped out -- a false reading
 * everywhere in out_chunks (no swing at all) is a valid, meaningful result
 * (no reply within the capture), not a failure.
 */
#define NFCB_TIMING_PROBE_SAMPLES ((unsigned)sizeof(psk_shared_pwm_vals) - 1u)
/* NFCB_PROBE_CHUNKS is declared in nfcb_reader.h (the caller needs it too,
 * to size out_chunks). */
#define NFCB_PROBE_DMA_TIMEOUT_CYCLES (NFCB_TIMING_PROBE_SAMPLES * CPU_CYCLES_PER_US * 2u)

/* nfcb_pcd_probe_timing(): TX the frame, then capture `samples` raw bytes (no integral arrays,
 * nothing is decoded)
 * in one timeslot, with a timeout scoped to that sample count rather than
 * the ~10ms end_dma() default. */
static struct {
    const uint8_t *frame;
    size_t length;
    unsigned samples;
    uint32_t dma_timeout_cycles;
    unsigned skip_us; /* probe_timing() only */
    bool ran;
} raw_xfer;

static void raw_xfer_window(void) {
    prepare_receive();
    delay_us(FRONTEND_SETTLE_US);
    if (!spi_ok) return;
    nfcb_tx(raw_xfer.frame, raw_xfer.length);
    if (raw_xfer.skip_us) delay_us(raw_xfer.skip_us);
    dma_started_at = DWT->CYCCNT;
    start_dma(raw_xfer.samples);
    end_dma_timeout(raw_xfer.dma_timeout_cycles);
    raw_xfer.ran = true;
}

/* Builds the CRC-B-framed TX buffer once for both raw-capture callers. */
static size_t raw_xfer_build_frame(uint8_t *frame, size_t frame_cap,
        const uint8_t *payload, size_t payload_len) {
    if (payload_len + 2u > frame_cap) return 0;
    memcpy(frame, payload, payload_len);
    uint16_t crc = nfcb_crc_b(frame, payload_len);
    frame[payload_len] = (uint8_t)crc;
    frame[payload_len + 1] = (uint8_t)(crc >> 8);
    return payload_len + 2u;
}

bool nfcb_pcd_probe_timing(const uint8_t *payload, size_t payload_len,
        unsigned skip_us, uint8_t *out_chunks, unsigned *out_chunk_us) {
    if (skip_us > NFCB_PROBE_MAX_SKIP_US) return false;
    static uint8_t frame[NFCB_PCD_FRAME_BYTES];
    size_t length = raw_xfer_build_frame(frame, sizeof(frame), payload, payload_len);
    if (!length) return false;
    raw_xfer.frame = frame;
    raw_xfer.length = length;
    raw_xfer.samples = NFCB_TIMING_PROBE_SAMPLES;
    raw_xfer.dma_timeout_cycles = NFCB_PROBE_DMA_TIMEOUT_CYCLES;
    raw_xfer.skip_us = skip_us;
    raw_xfer.ran = false;
    /* 45000us already covers TX+settle+the ~36.9ms capture with margin
     * (see the big comment above) -- skip_us rides on top of that same
     * budget, kept under the SoftDevice's 100ms single-timeslot ceiling by
     * NFCB_PROBE_MAX_SKIP_US (see nfcb_reader.h). */
    request_timeslot(45000u + skip_us, raw_xfer_window);
    if (!raw_xfer.ran || !spi_ok) return false;

    unsigned chunk_samples = NFCB_TIMING_PROBE_SAMPLES / NFCB_PROBE_CHUNKS;
    const uint8_t *rx = nfcb_samples() + 1;
    for (unsigned c = 0; c < NFCB_PROBE_CHUNKS; c++) {
        int imin = 7, imax = -8, qmin = 7, qmax = -8;
        for (unsigned n = 0; n < chunk_samples; n++) {
            unsigned sample = rx[c * chunk_samples + n];
            int i = (int8_t)sample >> 4;
            int q = (int)((sample & 15u) ^ 8u) - 8;
            if (i < imin) imin = i;
            if (i > imax) imax = i;
            if (q < qmin) qmin = q;
            if (q > qmax) qmax = q;
        }
        int ipp = imax - imin, qpp = qmax - qmin;
        out_chunks[c] = (uint8_t)(ipp > qpp ? ipp : qpp);
    }
    *out_chunk_us = chunk_samples; /* 1 MSa/s: 1 sample == 1us */
    return true;
}

/* ---------------------------------------------------------------------
 * Long-wait receive: SPIM refills a ring of segments while completed ones are
 * scanned for reply energy, so the wait (up to FWT) is not limited by RAM.
 * Only TX runs in a timeslot: FWT can exceed the 100ms slot limit.
 */
#define NFCB_RING_SEG       4096u     /* 4.1ms at 1MSa/s */
#define NFCB_RING_SEGS      8u
#define NFCB_RING_BYTES     (NFCB_RING_SEG * NFCB_RING_SEGS)
#define NFCB_SCAN_CHUNK     200u      /* onset resolution, ~0.2ms */
#define NFCB_SCAN_THRESHOLD 8         /* I/Q p-p: idle ~1, TX tail ~4, reply ~15 */
#define NFCB_ONSET_MARGIN   400u      /* kept before onset; a 74-byte frame needs ~7.2k */
#define NFCB_SEG_CYCLES     (NFCB_RING_SEG * CPU_CYCLES_PER_US)
#define NFCB_PTR_MARGIN_CYCLES (100u * CPU_CYCLES_PER_US)

_Static_assert(NFCB_RING_BYTES <= sizeof(psk_shared_pwm_vals), "ring");

/* Wait for segment `seg` to start. The next PTR must be written before it
 * ends, else the SPIM reuses this one. */
static bool ring_wait_started(uint32_t seg) {
    uint32_t limit = (seg + 1u) * NFCB_SEG_CYCLES - NFCB_PTR_MARGIN_CYCLES;
    while (!NRF_SPIM0->EVENTS_STARTED) {
        if (DWT->CYCCNT - dma_started_at > limit) return false;
    }
    NRF_SPIM0->EVENTS_STARTED = 0;
    return DWT->CYCCNT - dma_started_at <= limit;
}

static void ring_xfer_window(void) {
    prepare_receive();
    delay_us(FRONTEND_SETTLE_US);
    if (!spi_ok) return;
    nfcb_tx(raw_xfer.frame, raw_xfer.length);
    NRF_SPIM0->EVENTS_STARTED = 0;
    dma_started_at = DWT->CYCCNT;
    start_dma(NFCB_RING_SEG - 1u); /* MAXCNT = NFCB_RING_SEG */
    if (!spi_ok) return;
    if (!ring_wait_started(0)) {
        stop_dma();
        return;
    }
    /* PTR is double-buffered: queue segment 1, then chain without a gap. */
    NRF_SPIM0->RXD.PTR = (uint32_t)(nfcb_samples() + NFCB_RING_SEG);
    NRF_SPIM0->SHORTS = SPIM_SHORTS_END_START_Msk;
    raw_xfer.ran = true;
}

static void reverse_bytes(uint8_t *p, size_t n) {
    for (size_t i = 0; i < n / 2; i++) {
        uint8_t t = p[i];
        p[i] = p[n - 1 - i];
        p[n - 1 - i] = t;
    }
}

static unsigned chunk_swing(const uint8_t *rx, unsigned n) {
    int imin = 7, imax = -8, qmin = 7, qmax = -8;
    for (unsigned k = 0; k < n; k++) {
        unsigned sample = rx[k];
        int i = (int8_t)sample >> 4;
        int q = (int)((sample & 15u) ^ 8u) - 8;
        if (i < imin) imin = i;
        if (i > imax) imax = i;
        if (q < qmin) qmin = q;
        if (q > qmax) qmax = q;
    }
    return (imax - imin) > (qmax - qmin) ? imax - imin : qmax - qmin;
}

/* Run the ring until a reply onset plus one decode window is in RAM, or
 * wait_us passes. On success the window is moved to the pool base. */
static bool ring_receive(uint32_t wait_us) {
    uint8_t *ring = nfcb_samples();
    uint32_t started_at = dma_started_at;
    uint32_t done = 0, scanned = 1, onset = 0; /* stream positions; byte 0 is junk */
    bool found = false, ok = false, late = false;

    for (uint32_t seg = 1; ; seg++) {
        /* Segment `seg` has started, so `seg - 1` is complete. */
        if (!ring_wait_started(seg)) {
            late = true;
            break;
        }
        NRF_SPIM0->RXD.PTR = (uint32_t)(ring + ((seg + 1u) % NFCB_RING_SEGS) * NFCB_RING_SEG);
        done = seg * NFCB_RING_SEG;
        while (!found && scanned < done) {
            unsigned offset = scanned % NFCB_RING_BYTES;
            unsigned n = NFCB_SCAN_CHUNK;
            if (n > done - scanned) n = done - scanned;
            if (n > NFCB_RING_BYTES - offset) n = NFCB_RING_BYTES - offset;
            if (chunk_swing(ring + offset, n) >= NFCB_SCAN_THRESHOLD) {
                found = true;
                onset = scanned;
            }
            scanned += n;
        }
        if (found) {
            uint32_t first = onset > NFCB_ONSET_MARGIN ? onset - NFCB_ONSET_MARGIN : 1u;
            if (done >= first + NFCB_LONG_IQ_SAMPLES) {
                ok = true;
                break;
            }
        } else if (DWT->CYCCNT - started_at > wait_us * CPU_CYCLES_PER_US) {
            break;
        }
    }
    stop_dma();
    if (!ok) {
        if (late) {
            NRF_LOG_INFO("locate: ring late at %dus", done);
        } else {
            NRF_LOG_INFO("locate: no reply in %dus", done);
        }
        return false;
    }
    NRF_LOG_INFO("locate: onset at %dus", onset);

    uint32_t first = onset > NFCB_ONSET_MARGIN ? onset - NFCB_ONSET_MARGIN : 1u;
    unsigned shift = first % NFCB_RING_BYTES;
    reverse_bytes(ring, shift);
    reverse_bytes(ring + shift, NFCB_RING_BYTES - shift);
    reverse_bytes(ring, NFCB_RING_BYTES);
    return true;
}

bool nfcb_pcd_exchange_locate(const uint8_t *payload, size_t payload_len,
        uint32_t wait_us, size_t min_len, size_t max_len,
        uint8_t *out, size_t *out_len) {
    if (min_len < 3 || max_len < min_len) return false;
    static uint8_t frame[NFCB_PCD_FRAME_BYTES];
    size_t length = raw_xfer_build_frame(frame, sizeof(frame), payload, payload_len);
    if (!length) return false;
    raw_xfer.frame = frame;
    raw_xfer.length = length;
    raw_xfer.ran = false;
    /* Closing the session waits for the slot to expire, and the ring needs
     * service within ~8ms: size the slot to TX (10 ETU/byte), no more. */
    request_timeslot(FRONTEND_SETTLE_US + (length * 10u + 30u) * 10u + 2000u, ring_xfer_window);
    if (!raw_xfer.ran || !spi_ok || !ring_receive(wait_us)) return false;

    const uint8_t *rx = nfcb_samples();
    hf_iq_prepare();
    unsigned offset;
    bool crc_error = false;
    size_t len = nfcb_decode_iq_var(rx, NFCB_LONG_IQ_SAMPLES, min_len, max_len, out,
                                    &offset, &crc_error);
    if (!len) {
        NRF_LOG_INFO("locate: onset found but not decoded (crc_error_seen=%d)", crc_error);
        return false;
    }
    NRF_LOG_INFO("locate: decoded %d bytes at offset %d", (int)len, offset);
    *out_len = len;
    delay_us(SEND_SETTLE_US);
    return true;
}
