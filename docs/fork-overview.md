# Fork overview

What this fork adds on top of upstream ChameleonUltra. At the time of writing
the branch is ~300 commits ahead of `RfidResearchGroup/ChameleonUltra` main —
roughly **15,000 added lines across 85 files**, plus a handful of vendored nRF
SDK files patched for the bootloader and DFU behaviour.

For general device usage see the
[upstream wiki](https://github.com/RfidResearchGroup/ChameleonUltra/wiki); the
pages linked from [README.md](README.md) cover the fork-specific behaviour in
detail.

## GDB bootloader

A **GDB server + CDC serial DFU** bootloader: flash, dump and patch the whole
chip over USB with no external probe, and boot the app halted for debugging.

* Bootloader: `bl_gdb.[ch]`, `bl_gdb_hal.[ch]`, `bl_flash.[ch]`; reworked
  `bootloader/Makefile`, `main.c`, `sdk_config.h`.
* Host tooling: `flash-dfu-sdbl.sh`, a rewritten `build.sh`, and
  `firmware/tools/BOOTLOADER_INSTALL.md`.
* Several vendored SDK bootloader/USB files patched to support it.

See [flashing-and-bootloader.md](flashing-and-bootloader.md) for the commands,
flash map and recovery.

## UF2 flasher drive

`hw flasher` loads a small standalone flasher into the debug log area and
reboots into it. The `CHAMFLASH` drive takes an application or bootloader UF2.

* Flasher: `firmware/flasher/`.
* App side: `utils/flasher.[ch]`, `flasher_blob.S`, command 1067.

## Standalone-mode framework

Run captures/actions on the device with no host attached; results persist to
flash and are pulled later.

* Core: `app_standalone.[ch]`, `app_cmd_standalone.c`, `standalone_led.[ch]`.
* Modes (`standalone_modes/`): `mode_template.c`, `mode_authtrace.c`,
  `mode_emultrace.c`, `mode_hf14a_tap_sniff.c`, `mode_relay.c`,
  `mode_slot_cycle.c`, with `CONTRIBUTING STANDALONE.md` and `TESTING.md`.
* Client `standalone` command group: status, set-mode, trigger, disarm,
  get-result, ls, clear-result, config.

## HF-14A sniffing

* Sniff callbacks and passive-tap mode in `nfc_14a.[ch]`; card-side passive
  receive in `rc522.[ch]`; sniff engine, capture buffer and finalize in
  `app_cmd.c`.
* Client decoders, MIFARE Classic nonce extraction and mfkey glue.
* Standalone `hf14a_tap_sniff` mode and Proxmark3 `.trace` export — see
  [hf14a-sniff-pm3-trace.md](hf14a-sniff-pm3-trace.md).

## Logic analyser

`hw logic`: timestamped chip-select and field-LED edges plus an RC522 register
log with values, plotted or exported as VCD. Hooks in `rc522.c` and
`hw_connect.h`, engine in `logic_analyzer.[ch]`, `common/logic_hook.h`,
client `cli_hw_logic.py`. Command IDs 3037-3040. See
[logic-analyzer.md](logic-analyzer.md).

## HF relay

BLE reader/tag relay: `ble_relay.[ch]`, `nfc_relay_tag.[ch]`, `mode_relay.c`.

## ISO14443-B reader (14B / ST25TB / ASK CTS)

`rfid/reader/hf/{nfcb_reader,nfcb_decode,st25tb_reader,cts_reader}.[ch]`, ported
from SecLabz/ChameleonUnleashed (14B/ST25TB) and RfidResearchGroup/proxmark3
(CTS). The RC522-class frontend has no usable native Type-B receiver on this
hardware, so `nfcb_reader.c` bit-bangs ASK10% TX by toggling the carrier
conductance register at ETU boundaries and captures the chip's 4-bit I/Q test
ADC at 1 MSa/s, then `nfcb_decode.c` recovers the BPSK-on-847.5kHz-subcarrier
reply in software (CRC-B framed). Each exchange runs in a SoftDevice radio
timeslot for BLE coexistence. Read-only; no write/tearoff.

* **14B / ST25TB** (`hf 14b scan`): REQB/WUPB then ATQB, and ST25TB
  INITIATE/SELECT/GET_UID/READ_BLOCK on the same physical layer. ST25TB512-AT is
  also an emulation slot type (`hf 14b eload`); merged to main and verified on
  hardware. Command IDs 2024/2025.
* **ASK CTS / C-ticket** (`hf 14b ctdump`, command ID 2026): ST CTS256B / CTS512B
  tickets ride the exact same 14B physical layer, so the port is the REQT / UID
  select / block-read command set plus a SOF-less reply decode (`try_frame_cts`
  in `nfcb_decode.c`, isolated from the 14B/ST25TB path) that locks BPSK phase
  from the first character's start and stop bits. The TX frames and the framing
  math are verified (byte-exact CRC-B, synthetic decode), but the SOF-less
  decode is a first cut not yet validated against a real CTS card.

## Client transport & DFU

* `chameleon_ble.py` — native cross-platform BLE (Nordic UART) transport for
  the Python CLI.
* `chameleon_dfu.py` — serial/BLE DFU driven from the CLI.

## LF FDX-B

`fdxb.[ch]`, `lf_fdxb_data.c`, client `fdxb_country.py`, plus LF reader / T55xx
changes (`lf_125khz_radio`, `lf_em4x05_data`, `lf_reader_*`, `lf_t55xx_data`,
`t55xx.h`, `tag_base_type.h`).

FDX-B is also an emulation slot type (`TAG_TYPE_FDXB`): `fdxb_modulator()` in
`fdxb.c` drives the PWM (1 MHz base, 119 µs half-bit, 238 µs bit = 32 cycles of
134.2 kHz), set per slot with `lf fdxb econfig`. Command IDs 5016/5017.
`lf/tests/` holds a host test that round-trips the modulator through the
decoder (`make -C firmware/application/src/rfid/nfctag/lf/tests test`).

Known limit: the emulation loads the antenna through a fixed switched load
(LF_MOD drives the load MOSFET), so modulation depth is set by the hardware and
cannot be raised in firmware. The antenna is tuned for 125 kHz, so one Chameleon
reading another's FDX-B emulation at 134.2 kHz couples weakly and the result
varies between units. A raw `lf sniff` capture of the emulation shows the
intended 238 µs bit period (118 µs half-bit).

## Interactive LF engine & Hitag2

A reusable framework for LF tag types that must decode a reader's command and
answer it in time, not just transmit (`lf/interactive/`: `lf_ia_engine.c`,
`lf_ia_codec.[ch]`, `lf_ia_trace.[ch]`, `lf_ia_debug.h`). Hitag2
(`lf_ia_hitag2.[ch]`, `TAG_TYPE_HITAG2`) is the first protocol on it, reader
and emulation both, password mode and known-key crypto mode (the latter's
cipher core is `rfid/crypto/hitag2_crypto.[ch]`, shared by both sides).
`lf hitag2 econfig` configures either mode for emulation; `lf hitag2 read`
(password mode) and `cread` (known-key crypto mode) are the reader-side
commands, with `raw` to dump the reader's own raw RX intervals when neither
gets an answer. A retained exchange trace, live tuning and a raw envelope
capture (`lf interactive trace` / `tuning` / `env`) debug a new reader or
board without a reflash on the emulation side. See
[lf-interactive-hitag2.md](lf-interactive-hitag2.md).

## T55xx envelope password oracle

`lf t55xx chk` and `bruteforce` gain an `--envelope` accept test (client only,
`cli_lf.py`). A password-gated read answers only on the correct password, so the
raw SAADC envelope (read mode 2, already captured) either carries tag modulation
or just carrier and noise. Instead of requiring a clean 32-bit Manchester decode,
the envelope is scored against a silent baseline taken from wrong-password reads:
a response counts when its variance is at least 3x the baseline and its midline
transition rate is coherent (near `2*len/rf`, so noise and DC steps are rejected).
This catches weak or odd-rate responses the decoder drops. `chk --rank N` lists
the N highest-scoring candidates as a best-effort guess. A tag that modulates for
wrong passwords too is reported as unprotected and the run stops, since a password
frame to an unprotected tag risks a bad write. Best effort, not per-bit recovery:
the T5577 compare is all-or-nothing, so the gain is sensitivity, not a smaller
search space. Host tests in `software/script/tests/test_t55_envelope.py`.

## DESFire EV3 slot types

`TAG_TYPE_DESFIRE_EV3_2K/4K/8K` (1306–1308) sit beside the EV1/EV2 types. The
engine already emulated EV3 from the credential; the slot type is the label, and
`hf des eload` now sets it from the credential generation (1/2/3) and storage
tier. Previously an EV3 credential was labelled EV1.

## DFU behaviour & versioning

* Firmware downgrade prevention removed — see the downgrade section of
  [flashing-and-bootloader.md](flashing-and-bootloader.md).
* Manual (non-git-tag) versioning and the flat `hw blver` — see
  [versioning.md](versioning.md).
