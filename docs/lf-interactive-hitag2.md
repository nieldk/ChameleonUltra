# Interactive LF engine & Hitag2 emulation (`lf interactive`, `lf hitag2`)

A general-purpose framework for emulating a reader-interrogated LF tag (one
that must decode a reader's command and answer it in time), plus Hitag2 --
password mode and known-key crypto mode -- as its first protocol. Earlier LF
emulation types (FDX-B, EM410x, ...) only ever transmit; Hitag2 is the first
that has to listen and respond, which this engine exists for.

## Use

```
lf hitag2 econfig --uid 11223344 --pwd AABBCCDD      # set a slot's Hitag2 pages
lf hitag2 econfig                                     # show them
```

For crypto mode, set the config byte's bit 3 and load the 48-bit key across
pages 1 and 2 -- page 1's 4 bytes hold key bytes 2-5, page 2's bytes 2-3 hold
key bytes 0-1 (page 2 bytes 0-1 are reserved), same split
RfidResearchGroup/proxmark3 uses. The example below is the "MIKRON" test key
from proxmark3's own self-test (`lf hitag test` there; key `4F 4E 4D 49 4B
52`, serial `49 43 57 69`):

```
lf hitag2 econfig --uid 49435769 --config 0E --page 1 4D494B52 --page 2 00004F4E
```

Put the slot in emulation mode and present it to a reader. If it never
answers, the usual first checks:

```
lf interactive trace                 # commands seen, decoded bits, what was sent back
lf interactive tuning --thr-pct 85   # live-adjust the gap detector, no reflash
lf interactive env arm               # then present the tag, then:
lf interactive env read              # raw ADC envelope, to see gap depth directly
```

`lf interactive clear` resets the trace and its counters.

## How it works

`lf_ia_engine.c` owns the hardware: SAADC on `LF_RSSI_PIN` (field envelope,
100 kHz), TIMER3 (1 MHz time base), PWM0 (125 kHz, drives `LF_MOD` for the
tag's own modulation). A gap detector (`det_sample()`) tracks a drifting
field-on level and calls a gap whenever the smoothed signal dips below
`thr_pct` percent of it. `lf_ia_codec.c`'s `lf_ia_decode_intervals()` turns
the gap-to-gap timings of one command into bits by splitting them into a
short and a long class; `lf_ia_hitag2.c` is the Hitag2 module on top --
5/10/32/64-bit reader commands, Manchester answers at RF/32.

Protocol files (`firmware/application/src/rfid/nfctag/lf/interactive/`):
`lf_ia.h` (module interface), `lf_ia_codec.[ch]` (interval decode/encode, run
encode/decode -- no hardware state, also used by a host test), `lf_ia_engine.c`
(SAADC/TIMER/PWM, the state machine), `lf_ia_hitag2.[ch]` (the protocol),
`lf_ia_trace.[ch]` (retained exchange trace), `lf_ia_debug.h` (tuning,
counters, envelope ring).

## Crypto mode (known key only)

Hitag2's crypto mode replaces the plaintext password with a Nr/Ar
challenge-response, after which every frame in both directions is XORed
with a continuing keystream from a 48-bit LFSR. This fork implements the
keystream generator and both sides of the handshake, assuming the key is
already known -- there is no rollback/key-recovery machinery, and (as in
password mode) no WRITE_PAGE.

* **Cipher core** (`firmware/application/src/rfid/crypto/hitag2_crypto.c/.h`):
  `hitag2_crypto_init`/`_bit`/`_byte` (the LFSR + filter function),
  `hitag2_crypto_check_auth`/`_build_auth` (the Nr/Ar authenticator, the
  inverted next 4 keystream bytes), `hitag2_crypto_transcrypt` (XOR in
  place -- the same call encrypts or decrypts). Ported from
  RfidResearchGroup/proxmark3's `common/hitag2/hitag2_crypto.c` and
  verified against its self-test vector
  (`hitag2_verify_crypto_test_round` in `client/src/cmdlfhitag.c`) via a
  standalone compiled C program, byte for byte.
* **`hitag2_rev32`/`hitag2_rev64`**: reverse the bits *within* each byte,
  byte positions unchanged -- matching proxmark3's own `REV32`/`REV64`
  macros (`common/commonutil.h`) exactly. This is easy to get wrong: a
  literal reading of the macro name suggests a full word reversal
  (byte-swap included), which it is not, and an earlier draft of this
  port got exactly that wrong before the self-test caught it.
* **Emulation** (`lf_ia_hitag2.c`): on a 64-bit command, if the loaded tag
  is configured for crypto mode, resets the cipher from the stored key/UID
  and the reader's Nr and checks Ar; on success, every later READ PAGE is
  decrypted before dispatch and the reply encrypted after being built. A
  32-bit plaintext password is ignored on a crypto-mode tag, same as a
  real one staying silent to it.
* **Reader** (`lf_hitag2_data.c`,
  `hitag2_reader_crypto_read(key[6], pages[8][4], timeout_ms)`): sends
  Nr=0 (freshness only matters to an attacker, not a legitimate known-key
  read) and the matching Ar, then reads the remaining pages encrypted.
  Wired to `lf hitag2 cread -k <key>`; `lf hitag2 read -k <pwd>` is the
  separate password-mode command.

The 48-bit key is split across two pages, same layout proxmark3 uses: page
1's 4 bytes are key bytes 2-5, and page 2's bytes 2-3 are key bytes 0-1
(page 2 bytes 0-1 are reserved). `key[0]` is the byte `hitag2_reader_crypto_read`
takes as its least significant.

### Debugging tools

* **Trace** (`lf interactive trace`): one record per command -- gaps, decoded
  bits, decode status, what the module answered, when it went out versus when
  it was due. Kept in retained RAM (`.noinit`), survives sleep and a USB
  reconnect, so a run at a reader on battery can be read back afterwards.
* **Tuning** (`lf interactive tuning`): live-adjustable `settle_us`,
  `lost_us`, `min_gap_us`, `thr_pct`, `tx_lead_us`, etc., so a timing
  hypothesis can be tested without reflashing. Lost on reset.
* **Envelope capture** (`lf interactive env arm` / `env read`): the raw
  smoothed ADC samples the gap detector itself sees, 10 µs apart. For seeing
  gap depth directly when the trace shows nothing (gaps too shallow to clear
  `thr_pct`, or the field never settling).

By default (`LF_IA_DEBUG=0`, see below) the trace keeps only the latest
record and the envelope ring is a token size -- both commands still work,
just with ~no history. Build with `LF_IA_DEBUG=1` for the full ring (32
records, 10.24 ms of envelope) when actually debugging a new protocol or a
new board's RX circuit; see `firmware/application/Makefile`.

## Reader side (`lf hitag2 read`/`cread`)

Separate code path from everything above: `lf_hitag2_data.c`'s
`hitag2_reader_read()`/`hitag2_reader_crypto_read()` drive the CU's own LF
field and decode a tag's load-modulated reply from `LF_OA_OUT` (the
comparator output), not through the interactive engine.

The reply is five SOF `1` bits then the data, RF/32 Manchester. Both edges
are captured on a dedicated GPIOTE channel (`hi_accuracy`; the PORT/SENSE
path is too slow for toggle), but only rising edges are used for timing: on
real hardware falling edges move by up to half a unit with the preceding
pattern, and a single high half-bit after a two-unit high and one-unit low
sometimes never crosses the comparator. `hitag2_receive_frame()` walks
rising-to-rising intervals (1T/1.5T/2T, plus 2.5T/3T for a lost edge)
through a two-state machine. RX arms about one bit into the SOF, so the
number of SOF bits left is taken from when the first edge lands relative
to the end of TX (`HITAG2_REPLY_START_TC`).

* **`lf hitag2 raw`**: sends START_AUTH and prints the raw GPIOTE edge
  intervals captured (Tc units, 1 Tc = 8 µs) instead of decoding them
  (`-b` dumps every run with its level, the decoder's actual input) -- the reader-side equivalent of `lf interactive env read`,
  for when `read`/`cread` report no answer and the question is what the
  comparator is actually producing. Also prints the app_timer tick gap
  between the last TX edge and RX actually arming: TX happens inside a
  `request_timeslot()` callback, and RX only arms after that call returns,
  which means after its SD radio session has fully closed. EM4x05/T55xx
  (whose reply windows are far more forgiving) proved this structure fine,
  but Hitag2's own reply window is only ~199-206 T0 (~1.6-1.65ms) after the
  reader's last edge -- if the session-close overhead alone is in that
  range, RX arms after the tag has already answered and nothing is ever
  seen. On real hardware this printed zero captured edges on every attempt,
  which is consistent with that gap, but the gap itself hasn't been read
  back yet to confirm it.
* **Field left on across a failed attempt** (found on real hardware): none
  of the three reader functions ever called `stop_lf_125khz_radio()` --
  `start_lf_125khz_radio()` ran once per session and was never matched, so a
  failed attempt left the field running into the next one, denying the tag
  the fresh power-up its next `START_AUTH` needs. Fixed to stop the field on
  every exit, matching `lf_em4x05_data.c`'s own reader functions.
* **The RF/32 classifier itself is still a first-cut.** `HITAG2_T1`/`T15`/
  `T2` (32/48/64 Tc) are dimensionally scaled from the EM4x05 classifier, not
  derived from a real Hitag2 capture -- unlike the TX timing and the
  `T_WAIT_*` constants, which are upstream proxmark3's own verified values.
  `lf hitag2 raw` exists to get a real capture before adjusting these.

## Attacks (Gone in 360 Seconds)

Verdult, Garcia & Balasch, USENIX 2012. The CU captures; heavy key
recovery runs on a PC with proxmark3 `tools/hitag2crack`.

* **`lf hitag2 dict -k <key> / -f <file>`**: tries a list of known keys
  (8 hex = password-mode read, 12 hex = crypto-mode read), prints the first
  that authenticates. A dictionary check, not recovery -- it only finds keys
  already in the list.

* **`lf hitag2 crack --nrar <16 hex>`** (sect. 5.1, malleability): reads a
  crypto-mode tag whose key is unknown, from one eavesdropped `{nR}{aR}`.
  The tag issues no challenge, so the pair is replayed to authenticate, the
  encrypted read command is brute-forced (`hitag2_reader_crack()` in
  `lf_hitag2_data.c`, ported from proxmark3 `armsrc/hitag2_crack.c`
  `ht2_crack1`), keystream is recovered from the known UID, and all 8 pages
  are dumped including the tag password. No key, no PC. Each read uses the
  same verify-two-agree as `cread`, since the link carries no checksum.
  crack2 (2048-bit keystream for the PC TMTO solver, sect. 5.2) is not
  implemented: the longest extended read is ~2016 bits (~400 ms of one
  continuous RF burst), past the SoftDevice timeslot ceiling.

* **`lf hitag2 nonces`** (sect. 5.3 capture): while this device emulates a
  Hitag2 tag, every reader `{nR}{aR}` auth attempt is logged (before the key
  check, so no key is needed) into a 32-entry ring in `lf_ia_hitag2.c`.
  `nonces` prints the pairs (`-f` writes an ht2crack5 input file, `--clear`
  empties the log). Against a real car this collects genuine distinct
  nonces; a PC then recovers the 48-bit key with `ht2crack5`. Confirmed end
  to end on real hardware: a user captured enough nonces this way to recover
  a live Hitag2 key in ht2crack5.

* **`lf hitag2 gennonces -k <key> -n <N>`**: a bench stand-in for a car.
  Runs `N` crypto auths with a distinct reader nonce each (correct `aR` per
  nonce, so auth still succeeds) so a tag emulated on another CU captures
  distinct `{nR}{aR}`. Needs the key; CU-vs-CU bench only, since a real car
  varies its own nonce. The emulator validates the repeated read command of
  an extended (10+5r-bit) frame, so the bench behaves like a real tag rather
  than accepting a wrong-page command padded with garbage.

## Lessons from bringing Hitag2 up on real hardware

Two bugs took real reader captures to find, and are worth knowing before
porting a second protocol onto this engine:

* **`thr_pct` is board-specific.** The engine's default (50, a gap dips below
  half the tracked field-on level) assumes nothing about the RX circuit. On
  this board's `LF_RSSI` coupling, a real reader's gaps only reach ~72-79% of
  the field-on level -- confirmed via `env read` -- so the default never saw a
  single gap. Fixed by raising the default to 85
  (`lf_ia_engine.c`'s `m_tuning` initializer). Worth re-checking (`env arm`
  then `env read` against a real reader) on a new board revision.
* **A same-bit-value frame has nothing to self-calibrate against.**
  `lf_ia_decode_intervals()` deliberately classifies a frame's bits by its
  own observed min/max span, so it tracks a reader's own clock rather than a
  fixed threshold -- but that only works if both bit values appear at least
  once. A 32-bit password of all zero bits (a real, protocol-valid frame)
  left no second class to compare against, so it always read as
  `LF_IA_DECODE_ONE_CLASS`. Fixed with an optional fixed `t0_us`/`t1_us`
  fallback on `lf_ia_decode_cfg_t`, used only when the self-calibrated check
  already failed; Hitag2 sets it to the protocol's documented 20/30
  carrier-period bit timing. A future protocol with its own fixed bit timing
  should set the same fields.

## RAM layout

The debug ring above, and the retained-RAM mechanism it uses, live in
`.noinit` -- a fixed-size region reserved at the top of RAM (`noinit.ld`),
entirely separate from the application's own RAM region that
`STANDALONE_*` builds can overflow. Sizing one does not free RAM for the
other; see `firmware/common/noinit.ld`'s comment for the current split and
headroom (checked against the map file, not assumed).
