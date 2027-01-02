# Phreakbyte CLI Command Reference

> **Use only on cards/systems you own or are authorized to test.** See
> [Legal / responsible use](../README.md#legal--responsible-use) in the
> top-level README.

Complete reference for the Phreakbyte edition ChameleonUltra client (`chameleon_cli_main.py`), auto-generated from the live CLI parser: 64 command groups, 283 commands.

Notation: `<...>` are values you supply. Each option lists its flags, help, allowed `choices`, whether it is `required`, and its `default`. Run any command with `-h` in the client for the same information live.

## File formats

Several commands read and write **Proxmark3-compatible** files, sniffed by content so the extension is a convenience, not a requirement:

| Card | Command | Reads | Writes |
|------|---------|-------|--------|
| MIFARE Classic | `hf mf eload` / `hf mf esave` | `.bin`, `.eml`, PM3 `mfc v2` `.json` | `.bin`, `.eml`, PM3 `mfc v2` `.json` |
| DESFire | `hf des eload` / `hf des edump` / `hf des parse` | `.dfc`, `.dfcb`, PM3 `mfdes v1` `.json` | `.dfcb`, PM3 `mfdes v1` `.json` |
| EMV | `emv scan` / `emv load` | PM3 `emv scan` `.json` | PM3 `emv scan` `.json` |
| Keys | `hf mf fchk` | `.dic`, `.key` | `.dic`, `.key` |
| Traces | `hf 14a sniff -o` / `standalone get-result --pm3` / `data pm3import` | PM3 `.trace` | PM3 `.trace` |

Round-trips are validated against Proxmark3's own tooling: a `hf des edump -f x.json` file loads in `hf mfdes view`, and a `hf mfdes dump` file loads via `hf des eload`. Absent DESFire keys/files are preserved honestly (version-only keys carry no key bytes; unread files carry no data), per PM3's `mfdes v1` spec.


## `clear`

Clear screen


## `data`

Data analysis and visualization commands

### `data esb-analyze`

Analyse a saved ESB/Unifying capture offline (no device needed)

- `file` — raw promisc blob, or payload hex lines with --hex (required)
- `--hex` — treat <file> as payload hex, one frame per line (# comments ok)
- `--pairing` — derive the Unifying AES link key from captured pairing frames
- `--key` — 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `data esb-build`

Build encrypted Unifying keyboard frames for a string (offline)

- `--key` — 16-byte device key (hex), e.g. from esb-analyze --pairing (required)
- `--text` — text to type (required)
- `--layout` — keyboard layout (default us) (choices: us, dk; default: us)
- `--counter` — start AES counter (decimal or 0x..); default 0
- `-f`, `--file` — write frame hex to file instead of stdout

### `data hexsamples`

Dump last LF sniff capture as hex bytes (PM3 style)

- `-n`, `--num` — Number of bytes to display (default: 512) (default: 512)

### `data manrawdecode`

Manchester decode the last LF sniff capture

- `--clock` — Clock divisor in Tc (default: 64 = RF/64) (default: 64)
- `--invert` — Invert logic (high=0, low=1)

### `data modulation`

Detect clock rate and modulation type in last LF capture


### `data plot`

Graphical waveform plot of last LF sniff capture (PyQt5 or matplotlib)

- `--start` — Start sample (default: 0)
- `--len` — Number of samples to plot (default: all) (default: 4000)
- `--ascii` — Force ASCII plot even if GUI is available

### `data pm3import`

Import and decode a Proxmark3 .trace file (offline, no device needed)

- `file` — Proxmark3 .trace file (from `trace save` or CU's --pm3 export) (required)
- `--json` — emit the parsed frames as JSON instead of a pretty dump

## `dump_help`

Dump available commands

- `-d`, `--show-desc` — Dump full command description
- `-g`, `--show-groups` — Dump command groups as well

## `emv`

EMV contactless payment card commands

### `emv apdu`

ISO14443-4 T=CL interactive APDU relay (manual response mode)

- `--timeout` — Total relay timeout in ms (default: 15000) (default: 15000)

### `emv debug`

Show T=CL emulation debug counters


### `emv load`

Load EMV APDU responses into HF14A_4 slot for autonomous emulation

- `-f`, `--file` — Load from PM3 emv scan JSON file (default: )
- `-s`, `--slot` — Target slot when using --file (default: active)
- `--clear` — Clear all static responses from active slot
- `--cmd` — Command APDU prefix to match (hex) (default: )
- `--resp` — Response APDU to return (hex) (default: )
- `--defaults` — Load built-in Mastercard test responses

### `emv scan`

EMV contactless card scan (reader mode) — like PM3 emv scan -at

- `-f`, `--file` — Save results to JSON file (PM3-compatible format) (default: )
- `-s`, `--slot` — Also load scanned card into this slot for emulation

## `exit`

Exit client


## `hf`

High Frequency commands

### `hf 14a`

ISO14443-a commands

#### `hf 14a auth-trace`

Run a full reader-side ISO14443A + MIFARE Classic Crypto1 auth against a real card and print every wire frame: REQA → ATQA → anticoll/SELECT → SAK → (RATS/ATS) → AUTH(0x60/0x61) → NT → NR||AR (enc) → AT (enc), with host-side Crypto1 decryption of the auth sub-frames for verification.

- `--blk`, `--block` — Target block number (required)
- `-a`, `-A` — Use Key A (default)
- `-b`, `-B` — Use Key B
- `-k`, `--key` — 6-byte sector key (12 hex chars) (required)
- `-t`, `--timeout` — Tag-presence polling timeout in ms (1-30000, default 5000) (default: 5000)
- `-@` — repeat the auth trace until a key is pressed

```
examples:
  hf 14a auth-trace --blk 0 -k FFFFFFFFFFFF
  hf 14a auth-trace --blk 4 -b -k A0A1A2A3A4A5
  hf 14a auth-trace --blk 0 -k FFFFFFFFFFFF -t 10000   # wait up to 10s for tag
  hf 14a auth-trace --blk 0 -k FFFFFFFFFFFF -@         # loop until a key is pressed
```

#### `hf 14a config`

Configure 14a settings (use with caution)

- `--std` — Reset default configuration (follow standard)
- `--bcc` — follow standard / fix bad BCC / ignore bad BCC, always use card BCC (choices: std, fix, ignore)
- `--cl2` — follow standard / always do CL2 / always skip CL2 (choices: std, force, skip)
- `--cl3` — follow standard / always do CL3 / always skip CL3 (choices: std, force, skip)
- `--rats` — follow standard / always do RATS / always skip RATS (choices: std, force, skip)

#### `hf 14a info`

Scan 14a tag, and print detail information


#### `hf 14a raw`

Send raw command

- `-a`, `--activate-rf` — Active signal field ON without select
- `-s`, `--select-tag` — Active signal field ON with select
- `-d`, `--data` — Data to be sent
- `-b`, `--bits` — Number of bits to send. Useful for send partial byte
- `-c`, `--crc` — Calculate and append CRC
- `-r`, `--no-response` — Do not read response
- `-cc`, `--crc-clear` — Verify and clear CRC of received data
- `-k`, `--keep-rf` — Keep signal field ON after receive
- `-t`, `--timeout` — Timeout in ms (default: 100)

```
examples/notes:
  hf 14a raw -b 7 -d 40 -k
  hf 14a raw -d 43 -k
  hf 14a raw -d 3000 -c
  hf 14a raw -sc -d 6000
```

#### `hf 14a scan`

Scan 14a tag, and print basic information


#### `hf 14a sniff`

Capture ISO14443A reader frames while CU acts as a tag. Place CU near a reader — all commands the reader sends are logged. Useful for understanding what a reader expects before configuring emulation.

- `--timeout` — Listen duration in milliseconds (default: 5000, max: 30000, firmware blocks for full duration) (default: 5000)
- `--tap` — Passive tap: CU stays silent while a REAL card answers the reader. Captures reader->card on NFCT and card->reader via the RC522. Place CU, card, and reader in the same field.
- `-o`, `--trace` — Write capture as a Proxmark3 .trace file

### `hf 14b`

ISO14443-b commands

#### `hf 14b ctdump`

Read an ASK CTS / C-ticket (ST CTS256B / CTS512B): product/fab code, UID and a full block dump. Read-only. Rides the same 14B physical layer as 'hf 14b scan'. Needs a real CTS card -- the SOF-less reply decode is not yet validated on hardware.


#### `hf 14b eload`

Load an ST25TB dump into a slot for emulation. Sets the slot's HF tag type to ST25TB512_AT, enables HF sensing, and loads the data. By default re-scans the card in the field now; use -f to load a saved dump (the text 'hf 14b scan' printed) instead, no card needed. Real ChameleonUltra hardware only: the field-presence poll toggles the antenna switch continuously while armed, which is silent on the Ultra's MOSFET switch but will audibly and mechanically hammer a relay-switched board (e.g. the RRG devkit).

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `-f`, `--file` — Saved 'hf 14b scan' output to load instead of scanning now

#### `hf 14b scan`

Scan for an ISO14443-B tag (ATQB), then an ST25TB tag (UID and block dump of known products). Read-only.


### `hf des`

MIFARE DESFire commands

#### `hf des auth-trace`

Run a full DESFire authentication against a real card and print every wire frame: REQA → ATQA → anticoll → SELECT → SAK → RATS → ATS → (optional SELECT AID) → AUTHENTICATE → E(RndB) → E(RndA||RndB') → E(RndA'), with host-side AES / 3DES / 3K3DES decryption of the random nonces for verification.

Supports AuthenticateDES (0x0A, D40), AuthenticateAES (0xAA, EV1+) and AuthenticateISO 3K3DES (0x1A). Requires the 'cryptography' Python package.

This is the verbose per-frame tracer. To simply authenticate a card reliably in one firmware call (no per-frame USB round trips), use `hf des readerauth`.

- `--keyno` — DESFire key number (default 0 = master)
- `-k`, `--key` — Auth key in hex. 8 bytes = DES, 16 bytes = AES or 2TDEA (use --type to disambiguate), 24 bytes = 3K3DES. (required)
- `--type` — Auth type. Auto-detected if omitted: 8=DES, 16=AES, 24=3K3DES. (choices: des, aes, 3k3des)
- `--aid` — Optional 3-byte AID to select before auth. Pass in the same form `hf des info` displays (e.g. --aid 808020 if info shows 'AID: 808020'). Default: PICC level (no SelectApplication).
- `-t`, `--timeout` — Tag-presence polling timeout in ms (default 5000). Reader keeps the field on and polls for a card; auth aborts if no card appears within this window. (default: 5000)

```
examples:
  hf des auth-trace -k 00000000000000000000000000000000
        # AES default key, PICC master
  hf des auth-trace -k 0000000000000000 --type des
        # legacy DES (D40)
  hf des auth-trace --type 3k3des -k 000000000000000000000000000000000000000000000000
        # 3K3DES (24-byte key)
  hf des auth-trace --aid 010203 --keyno 1 -k <16-byte AES key>
        # auth against key 1 of application 010203
  hf des auth-trace -k 00000000000000000000000000000000 -t 15000
        # wait up to 15s for a card to be placed on the antenna
```

#### `hf des bruteaid`

Brute-force the DESFire application-ID space: issue SelectApplication (0x5A) for each AID and report those the card accepts, including apps hidden from GetApplicationIDs. One field cycle per AID over USB/BLE, so it is slow (~tens of ms each) - bound the range. Found AIDs are usable as 'hf des chk --aid'.

- `--start` — start AID, 3 hex bytes (default 000000) (default: 000000)
- `--end` — end AID inclusive, 3 hex bytes (default 0000FF) (default: 0000FF)

#### `hf des chk`

Check DESFire keys against a card (dictionary / pattern / single key). Tries DES, 2TDEA, and AES for each key. Iterates all AIDs on card unless --aid is specified.

- `--aid` — Target AID (3 hex bytes, e.g. 123456). Default: PICC master (000000) + all apps.
- `-n`, `--keyno` — Key number to authenticate with (default: 0)
- `-k`, `--key` — Single key to try (8, 16 or 24 hex bytes)
- `-f`, `--file` — Dictionary file (one hex key per line)
- `--pattern1b` — Try all 1-byte patterns (0000..00, 0101..01, ..., FFFF..FF) for DES and AES
- `--pattern2b` — Try all 2-byte patterns for AES (0000..00 to FFFF..FF, step 0x0101)
- `-t`, `--timeout` — Card presence timeout ms (default 5000) (default: 5000)

```
examples:
  hf des chk                              -> try built-in defaults on all AIDs
  hf des chk --aid 123456 -k 00112233445566778899AABBCCDDEEFF
  hf des chk -f mykeys.txt
  hf des chk --pattern1b
```

#### `hf des divkey`

NXP AN10922 symmetric key diversification: derive a per-card key from a master key so each card gets a unique key instead of sharing one global secret. Diversification input is UID || key-number || AID [|| extra data]. AES-128 only for now. Requires the 'cryptography' package.

- `-k`, `--master-key` — master key, 16 hex bytes (AES-128) (required)
- `--key-type` — diversified key algorithm (default: aes-128) (choices: aes-128; default: aes-128)
- `--key-number` — key number the diversified key will occupy (required)
- `--aid` — application ID, 3 hex bytes (e.g. 010203) (required)
- `--uid` — card UID, hex (4/7/10 bytes). If omitted, read live from a card presented to the reader
- `--data` — extra bytes appended to the diversification input (e.g. a system identifier), optional (default: )

```
examples:
  hf des divkey -k 00112233445566778899AABBCCDDEEFF --key-number 0 --aid 010203
    (reads UID from a presented card)
  hf des divkey -k 00112233445566778899AABBCCDDEEFF --key-number 0 --aid 010203 --uid 04AABBCCDDEEFF
    (fully offline, no device needed)
```

#### `hf des eblank`

Reset a DESFire emulation slot to a blank card: one application, one all-zero DES key, and one writable Standard Data file.

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `-u`, `--uid` — 7-byte UID in hex, must start with 04. Random if omitted.

```
examples:
  hf des eblank
  hf des eblank -u 04112233445566
```

#### `hf des edump`

Read a DESFire emulation slot's credential back.

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `-f`, `--file` — write the credential here; .json -> Proxmark3 mfdes-v1 dump, else raw .dfcb

```
examples:
  hf des edump
  hf des edump -f slot.dfcb
  hf des edump -f hf-mfdes-dump.json
```

#### `hf des einfo`

Show the DESFire emulation slot summary.

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)

```
examples:
  hf des einfo
```

#### `hf des eload`

Load a credential, in either encoding, into a DESFire emulation slot.

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `-f`, `--file` — path to a .dfc, .dfcb, or Proxmark3 mfdes-v1 .json file (required)

```
examples:
  hf des eload -f card.dfc
  hf des eload -f hf-mfdes-<UID>-dump.json
  hf des eload -f card.dfcb -s 2
```

#### `hf des estats`

DESFire emulation diagnostics. max_handler_us is the worst observed engine time for one frame; it must stay well under the ~19 ms frame delay budget. entropy_starvations should stay at 0.


```
examples:
  hf des estats
```

#### `hf des info`

Get MIFARE DESFire card information (version, UID, AIDs).


```
examples:
  hf des info
```

#### `hf des parse`

Parse a credential file, in either encoding, and show what it contains. Needs no device, so it is the quickest way to check a file before loading it.

- `-f`, `--file` — path to a .dfc, .dfcb, or Proxmark3 mfdes-v1 .json file (required)
- `--hexdump` — also print the .dfcb octets the device would receive

```
examples:
  hf des parse -f card.dfc
  hf des parse -f card.dfcb
  hf des parse -f hf-mfdes-<UID>-dump.json
```

#### `hf des readerauth`

ISO 7816 mutual authentication against a physical DESFire card in a single firmware call (field cycle + select/RATS + optional AID select + auth), so the card's T=CL session never has to survive a USB/BLE round trip.

Use this to authenticate reliably (EV1+; 2TDEA/3TDEA/AES). For a verbose host-side crypto walkthrough with every wire frame, or for legacy D40 single-DES cards, use `hf des auth-trace` instead.

- `--aid` — 3-byte AID to select first -> application-level auth. Omit for PICC master-key auth.
- `-n`, `--key-no` — Key number to authenticate with. (required)
- `-a`, `--algo` — 2tdea = 2-key 3DES, EV1+ 16-byte key (for legacy D40 single-DES use hf des auth-trace); 3tdea = 3-key 3DES (24-byte key); aes = AES-128 (16-byte key) (choices: 2tdea, 3tdea, aes; required)
- `-k`, `--key` — Key bytes in hex; length must match --algo (required)

```
examples:
  hf des readerauth -n 0 -a aes -k 00000000000000000000000000000000
  hf des readerauth --aid 123456 -n 1 -a 3tdea -k 00112233445566778899AABBCCDDEEFF0102030405060708
```

#### `hf des signature`

Read the NXP originality signature (Read_Sig 0x3C) from a DESFire card and verify it against NXP's public keys (secp224r1). A match means a genuine NXP chip; no match points to a clone / magic card. Requires the 'cryptography' package.


### `hf mf`

MIFARE Classic commands

#### `hf mf autopwn`

MIFARE Classic auto recovery (PM3-style): detect PRNG, check known keys, then escalate darkside -> nested -> hardnested -> staticnested, propagating each recovered key. Keys and a dump are saved automatically as hf-mf-<uid>-key.(dic|key) and hf-mf-<uid>-dump.json; -o adds a suffix, --base sets the name, --no-save disables it. -f is the key dictionary, -s/--slot also loads the card into a slot.

- `-k`, `--key` — Known key (12 hex)
- `-f`, `--file`, `--dict`, `--dic` — Filename of key dictionary to try first (PM3 -f).
- `-o`, `--output` — Dump the card + keys to hf-mf-<uid>-dump[-<suffix>].json and hf-mf-<uid>-key[-<suffix>].(dic|bin). Bare -o uses no suffix.
- `--bin` — With -o, also write the raw .bin dump next to the JSON.
- `-s`, `--slot` — Also load the recovered card into this emulation slot (1-8). (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--slow` — Slower acquisition for non-standard cards (PM3 -s/--slow).
- `--keyfile` — Resume: seed known keys from a Proxmark3 .key (A||B per sector) or .dic file, so already-recovered sectors are skipped.
- `--no-dump` — Recover keys only; skip the card dump.
- `--base` — Output base filename, default hf-mf-<uid>. Files are <base>-key.(dic|key) and <base>-dump.json.
- `--no-save` — Do not write any key/dump files.

#### `hf mf cgetblk`

Read one block via the gen1a backdoor (no keys needed)

- `-b`, `--block` — Block number (required)

#### `hf mf cload`

Write a dump to a gen1a magic card via the backdoor (no keys needed). Equivalent to `hf mf clone --gen1a`, named to match Proxmark3's `hf mf cload`.

- `-f`, `--dump-file` — Dump file (raw .bin) (required)

#### `hf mf clone`

Mifare Classic clone tag from dump

- `-t`, `--dump-file-type` — Dump file content type (choices: bin, hex)
- `-a`, `--clone-access` — Write ACL from original dump too (! could brick your tag)
- `--gen1a` — Write via the gen1a backdoor (magic card); no keys needed, clones block 0
- `-f`, `--dump-file` — Dump file containing data to write on new tag (required)
- `-d`, `--dic` — Read keys (to communicate with tag to write) from .dic format file

#### `hf mf csetblk`

Write one block via the gen1a backdoor (no keys needed)

- `-b`, `--block` — Block number (required)
- `-d`, `--data` — 16-byte block data (required)

#### `hf mf csetuid`

Set the UID on a gen1a magic card via the backdoor (no keys needed). 4-byte UID only - keeps the rest of block 0 (SAK/ATQA/manufacturer bytes) as read from the card and recomputes BCC.

- `-u`, `--uid` — New 4-byte UID (required)

#### `hf mf cview`

Dump a gen1a magic card via the backdoor (no keys needed)

- `--4k` — 256 blocks (4K) instead of the default 64 blocks (1K)
- `-f`, `--file` — Save to file (.bin raw, or .json Proxmark3 'mfc v2')

#### `hf mf darkside`

Mifare Classic darkside recover key

- `-o`, `--output` — Append the found key to <base>-key[-suffix].dic
- `--base` — Output base filename, default hf-mf-<uid>
- `--no-save` — Do not append the key to a dictionary file

#### `hf mf dump`

Mifare Classic dump tag (pm3-style: .bin + .json)

- `--mini` — MIFARE Classic Mini / S20
- `--1k` — MIFARE Classic 1k / S50 (default)
- `--2k` — MIFARE Classic/Plus 2k
- `--4k` — MIFARE Classic 4k / S70
- `-f`, `--file` — Dump filename base, or .bin/.json (default: hf-mf-<uid>-dump)
- `-k`, `--keys` — Key dictionary file, one 12-hex-digit key per line (required)
- `--ns` — No save to file

#### `hf mf econfig`

Settings of Mifare Classic emulator

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--uid` — Unique ID
- `--atqa` — Answer To Request
- `--sak` — Select AcKnowledge
- `--ats` — Answer To Select
- `--delete-ats` — Delete Answer To Select
- `--enable-gen1a` — Enable Gen1a magic mode
- `--disable-gen1a` — Disable Gen1a magic mode
- `--enable-gen2` — Enable Gen2 magic mode
- `--disable-gen2` — Disable Gen2 magic mode
- `--enable-block0` — Use anti-collision data from block 0 for 4 byte UID tags
- `--disable-block0` — Use anti-collision data from settings
- `--write` — Write Mode: NORMAL, DENIED, DECEIVE, SHADOW (choices: NORMAL, DENIED, DECEIVE, SHADOW)
- `--enable-log` — Enable logging of MFC authentication data
- `--disable-log` — Disable logging of MFC authentication data
- `--enable_field_off_do_reset` — Enable FIELD_OFF_DO_RESET
- `--disable_field_off_do_reset` — Disable FIELD_OFF_DO_RESET

#### `hf mf eload`

Load data to emulator memory

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `-f`, `--file` — file path (required)
- `-t`, `--type` — content type (choices: bin, hex)

#### `hf mf elog`

MF1 Detection log count/decrypt

- `--decrypt` — Decrypt key from MF1 log list

#### `hf mf esave`

Read data from emulator memory

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `-f`, `--file` — file path (required)
- `-t`, `--type` — content type (choices: bin, hex)

#### `hf mf eview`

View data from emulator memory

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)

#### `hf mf fchk`

Mifare Classic fast key check on sectors

- `--mini` — MIFARE Classic Mini / S20 (default: 16)
- `--1k` — MIFARE Classic 1k / S50 (default) (default: 16)
- `--2k` — MIFARE Classic/Plus 2k (default: 16)
- `--4k` — MIFARE Classic 4k / S70 (default: 16)
- `keys` — Key (as hex[12] format)
- `--key` — Read keys from .key format file
- `--dic` — Read keys from .dic format file
- `--export-key` — Export result as .key format, file will be OVERWRITTEN if exists
- `--export-dic` — Export result as .dic format, file will be OVERWRITTEN if exists
- `-m`, `--mask` — Which sectorKey to be skip, 1 bit per sectorKey. `0b1` represent to skip to check. (in hex[20] format) (default: 00000000000000000000)

#### `hf mf gconfig`

Read or write the Gen4-GTU ('Ultimate Magic') config block

- `-d`, `--data` — Config bytes to write; omit to read current config
- `-p`, `--pwd` — Gen4 password, 4 bytes (default 00000000)

#### `hf mf gdmgetblk`

Read a public block from a GDM ('USCUID') card. With no wakeup flag, auto-detects (tries gen1a, then gdm alt, then WUPA default-key auth).

- `--blk` — Block number (required)
- `--gen1a` — force gen1a (40/43) magic wakeup
- `--gdm` — force gdm alt (20/23) magic wakeup
- `--wupa` — force WUPA + magic auth wakeup
- `-k`, `--key` — 6-byte magic auth key for --wupa (default 000000000000)

#### `hf mf gdmgetcfg`

Get configuration data from a GDM ('USCUID') card. With no wakeup flag, auto-detects (tries WUPA magic auth, then gen1a, then gdm alt).

- `--gen1a` — force gen1a (40/43) magic wakeup
- `--gdm` — force gdm alt (20/23) magic wakeup
- `--wupa` — force WUPA + magic auth wakeup
- `-k`, `--key` — 6-byte magic auth key for --wupa (default 000000000000)

#### `hf mf gdmsetblk`

Write a public block on a GDM ('USCUID') card. With no wakeup flag, auto-detects (tries gen1a, then gdm alt, then WUPA default-key auth).

- `--blk` — Block number (required)
- `-d`, `--data` — 16 bytes of block data (32 hex chars) (required)
- `--gen1a` — force gen1a (40/43) magic wakeup
- `--gdm` — force gdm alt (20/23) magic wakeup
- `--wupa` — force WUPA + magic auth wakeup
- `-k`, `--key` — 6-byte magic auth key for --wupa (default 000000000000)

#### `hf mf gdmsetcfg`

Set configuration data on a GDM ('USCUID') card (raw hex)

- `-d`, `--data` — 16-byte config block (32 hex chars) (required)
- `--gen1a` — force gen1a (40/43) magic wakeup
- `--gdm` — force gdm alt (20/23) magic wakeup
- `--wupa` — force WUPA + magic auth wakeup
- `-k`, `--key` — 6-byte magic auth key for --wupa (default 000000000000)

#### `hf mf gen3blk`

Write full block 0 on a Gen3 magic card

- `-d`, `--data` — 16-byte block 0 (required)

#### `hf mf gen3freeze`

Permanently lock the UID of a Gen3 magic card (IRREVERSIBLE)


#### `hf mf gen3uid`

Set UID on a Gen3 magic card (block 0 manufacturer bytes kept)

- `-u`, `--uid` — New UID, 4 or 7 bytes (required)

#### `hf mf ggetblk`

Read one block from a Gen4-GTU ('Ultimate Magic') card - not Gen4-GDM, a different protocol

- `-b`, `--block` — Block number (required)
- `-p`, `--pwd` — Gen4 password, 4 bytes (default 00000000)

#### `hf mf gsetblk`

Write one block to a Gen4-GTU ('Ultimate Magic') card - not Gen4-GDM, a different protocol

- `-b`, `--block` — Block number (required)
- `-d`, `--data` — 16-byte block data (required)
- `-p`, `--pwd` — Gen4 password, 4 bytes (default 00000000)

#### `hf mf gsetpwd`

Change the Gen4-GTU ('Ultimate Magic') password

- `-p`, `--pwd` — Current password, 4 bytes (default 00000000)
- `-n`, `--new` — New password, 4 bytes (required)

#### `hf mf gsetuid`

Set the UID on a Gen4-GTU ('Ultimate Magic') card

- `-u`, `--uid` — New UID, 4 or 7 bytes (required)
- `-p`, `--pwd` — Gen4 password, 4 bytes (default 00000000)

#### `hf mf hardnested`

Mifare Classic hardnested recover key

- `--blk`, `--known-block` — Known key block number (required)
- `-a`, `-A` — Known key is A key (default)
- `-b`, `-B` — Known key is B key
- `-k`, `--key` — Known key (required)
- `--tblk`, `--target-block` — Target key block number (required)
- `--ta`, `--tA` — Target A key (default)
- `--tb`, `--tB` — Target B key
- `--slow` — Use slower acquisition mode (more nonces)
- `--keep-nonce-file` — Keep the generated nonce file (nonces.bin)
- `--max-runs` — Maximum acquisition runs per attempt before giving up (default: 200) (default: 200)
- `--max-attempts` — Maximum acquisition attempts if MSB sum is invalid (default: 3) (default: 3)
- `-o`, `--output` — Append the found key to <base>-key[-suffix].dic
- `--base` — Output base filename, default hf-mf-<uid>
- `--no-save` — Do not append the key to a dictionary file

#### `hf mf nested`

Mifare Classic nested recover key

- `--blk`, `--known-block` — Known key block number (required)
- `-a`, `-A` — Known key is A key (default)
- `-b`, `-B` — Known key is B key
- `-k`, `--key` — Known key (required)
- `--tblk`, `--target-block` — Target key block number (required)
- `--ta`, `--tA` — Target A key (default)
- `--tb`, `--tB` — Target B key
- `-o`, `--output` — Append the found key to <base>-key[-suffix].dic
- `--base` — Output base filename, default hf-mf-<uid>
- `--no-save` — Do not append the key to a dictionary file

#### `hf mf rdbl`

Mifare Classic read one block

- `--blk`, `--block` — The block where the key of the card is known (required)
- `-a`, `-A` — Known key is A key (default)
- `-b`, `-B` — Known key is B key
- `-k`, `--key` — tag sector key (required)

#### `hf mf senested`

Mifare Classic static encrypted recover key via backdoor

- `--key`, `-k` — Backdoor key (as hex[12] format), currently known: A396EFA4E24F (default), A31667A8CEC1, 518B3354E760. See https://eprint.iacr.org/2024/1275 (default: A396EFA4E24F)
- `--sectors`, `-s` — Sector count (default: 16)
- `--starting-sector` — Start recovery from this sector
- `-o`, `--output` — Save keys + dump PM3-style: hf-mf-<uid>-key[-suffix].(dic|key) and hf-mf-<uid>-dump[-suffix].json. Bare -o uses no suffix
- `--slot` — Load the recovered dump into this emulation slot
- `--bin` — Also write the raw .bin dump
- `--no-dump` — Recover keys only, do not read/dump the card
- `--base` — Output base filename, default hf-mf-<uid>
- `--no-save` — Do not write any key/dump files

#### `hf mf sim`

Emulate a MIFARE Classic dump: load a Proxmark3 'mfc v2' .json, raw .bin, or .eml into a slot and leave that slot active. One-shot crack-file -> live tag.

- `-f`, `--file` — Dump file: .json (PM3 mfc v2), .bin, or .eml (required)
- `-s`, `--slot` — Target slot 1-8 (default: active slot) (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `-t`, `--type` — Force content type for non-.json files (choices: bin, hex)

#### `hf mf value`

MIFARE Classic value block commands

- `--get` — get value from src block
- `--set` — set value X (-2147483647 ~ 2147483647) to src block
- `--inc` — increment value by X (0 ~ 2147483647) from src to dst
- `--dec` — decrement value by X (0 ~ 2147483647) from src to dst
- `--res`, `--cp` — copy value from src to dst (Restore and Transfer)
- `--blk`, `--src-block` — block number of src (required)
- `-a`, `-A` — key of src is A key (default)
- `-b`, `-B` — key of src is B key
- `-k`, `--src-key` — key of src (required)
- `--tblk`, `--dst-block` — block number of dst (default to src)
- `--ta`, `--tA` — key of dst is A key (default to src)
- `--tb`, `--tB` — key of dst is B key (default to src)
- `--tkey`, `--dst-key` — key of dst (default to src)

#### `hf mf view`

Display content from tag memory or dump file

- `--mini` — MIFARE Classic Mini / S20 (default: 16)
- `--1k` — MIFARE Classic 1k / S50 (default) (default: 16)
- `--2k` — MIFARE Classic/Plus 2k (default: 16)
- `--4k` — MIFARE Classic 4k / S70 (default: 16)
- `-d`, `--dump-file` — Dump file to read
- `-k`, `--key-file` — Keys of the tag: .key file (fchk --export-key, autopwn) or 'keyA:keyB' lines

#### `hf mf wrbl`

Mifare Classic write one block

- `--blk`, `--block` — The block where the key of the card is known (required)
- `-a`, `-A` — Known key is A key (default)
- `-b`, `-B` — Known key is B key
- `-k`, `--key` — tag sector key (required)
- `-d`, `--data` — Your block data, as hex string. (required)

### `hf mfplus`

MIFARE Plus SL3 (AES) commands

#### `hf mfplus commitp`

CommitPerso: switch SL0 -> SL3. Requires the three mandatory admin keys (master/config/l3switch) to have been written first.

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)

#### `hf mfplus info`

Show MIFARE Plus emulator state (security level, block count)

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)

#### `hf mfplus wrp`

WritePerso: write one AES key into the MIFARE Plus key table. Only valid while the card is in SL0.

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `-a`, `--addr` — Key slot: 'master', 'config', 'l3switch' (the three mandatory admin keys), '<sector>:A' / '<sector>:B' for a per-sector key, or a raw 4-hex-digit key number (e.g. 4002) (required)
- `-k`, `--key` — 16-byte AES key (32 hex chars) (required)

### `hf mfu`

MIFARE Ultralight / NTAG commands

#### `hf mfu authnonce`

Get authentication nonce from MIFARE Ultralight C tag.


#### `hf mfu dump`

MIFARE Ultralight dump pages

- `-k`, `--key` — Authentication key: 4 bytes (UL EV1/NTAG password) or 16 bytes (Ultralight-C 3DES key, cipher order).
- `-l` — Swap endianness of the key.
- `-p`, `--page` — Manually set number of pages to dump
- `-q`, `--qty` — Manually set number of pages to dump
- `-f`, `--file` — Specify a filename for dump file (default: )
- `-t`, `--type` — Force writing as either raw binary or hex. (choices: bin, hex)

#### `hf mfu econfig`

Settings of Mifare Ultralight / NTAG emulator

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--uid` — Unique ID
- `--atqa` — Answer To Request
- `--sak` — Select AcKnowledge
- `--ats` — Answer To Select
- `--delete-ats` — Delete Answer To Select
- `--enable-uid-magic` — Enable UID magic mode
- `--disable-uid-magic` — Disable UID magic mode
- `--write` — Write Mode: NORMAL, DENIED, DECEIVE, SHADOW (choices: NORMAL, DENIED, DECEIVE, SHADOW)
- `--set-version` — Set data to be returned by the GET_VERSION command.
- `--set-signature` — Set data to be returned by the READ_SIG command.
- `--reset-auth-cnt` — Resets the counter of unsuccessful authentication attempts.
- `--enable-log` — Enable password authentication logging
- `--disable-log` — Disable password authentication logging

#### `hf mfu edetect`

Get Mifare Ultralight / NTAG emulator detection logs

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--count` — Number of log entries to retrieve
- `--index` — Starting index (default: 0)

#### `hf mfu eload`

MIFARE Ultralight / NTAG load emulator data

- `-f`, `--file` — File to load data from. (required)
- `-t`, `--type` — Force writing as either raw binary or hex. (choices: bin, hex)

#### `hf mfu ercnt`

Read MIFARE Ultralight / NTAG counter value.

- `-c`, `--counter` — Counter index. (required)

#### `hf mfu esave`

MIFARE Ultralight / NTAG save emulator data

- `-f`, `--file` — File to save data to. (required)
- `-t`, `--type` — Force writing as either raw binary or hex. (choices: bin, hex)

#### `hf mfu eview`

MIFARE Ultralight / NTAG view emulator data


#### `hf mfu ewcnt`

Write MIFARE Ultralight / NTAG counter value.

- `-c`, `--counter` — Counter index. (required)
- `-v`, `--value` — Counter value (24-bit). (required)
- `-t`, `--reset-tearing` — Reset tearing event flag.

#### `hf mfu ndefread`

Read an NDEF message from a MIFARE Ultralight / NTAG tag (Type 2 Tag TLV area, starting at the first user memory page).

- `-k`, `--key` — Authentication key: 4 bytes (UL EV1/NTAG password) or 16 bytes (Ultralight-C 3DES key, cipher order).
- `-l` — Swap endianness of the key.
- `-p`, `--page` — First page to start scanning the TLV area from (default: 4). (default: 4)
- `-q`, `--qty` — Number of pages to read before giving up (default: read until an empty response or a Terminator TLV is found).
- `-f`, `--file` — Save the raw NDEF message bytes to this file. (default: )
- `--raw` — Only print the raw NDEF message hex, skip record decoding.

#### `hf mfu ndefwrite`

Write an NDEF message to a MIFARE Ultralight / NTAG tag (Type 2 Tag TLV area, starting at the first user memory page).

- `-k`, `--key` — Authentication key: 4 bytes (UL EV1/NTAG password) or 16 bytes (Ultralight-C 3DES key, cipher order).
- `-l` — Swap endianness of the key.
- `-u`, `--uri` — Write a URI record, e.g. a URL.
- `-t`, `--text` — Write a Text record.
- `-m`, `--mime` — Write a MIME record payload as hex, requires --mime-type.
- `-r`, `--raw` — Write a complete, already-encoded raw NDEF message as hex (will still be TLV-wrapped).
- `--lang` — Text record language code (default: en). (default: en)
- `--mime-type` — MIME type for --mime, e.g. text/plain.
- `-p`, `--page` — First page to write the TLV area at (default: 4). (default: 4)
- `-q`, `--qty` — Number of available user pages on the tag, used as a safety check before writing (default: no check).

#### `hf mfu nfcimport`

Import a Flipper Zero .nfc file into a MIFARE Ultralight / NTAG emulator slot

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `-f`, `--file` — Path to Flipper Zero .nfc file (required)
- `--amiibo` — Derive and write correct PWD/PACK for amiibo (NTAG215)

#### `hf mfu rcnt`

MIFARE Ultralight / NTAG read counter

- `-k`, `--key` — Authentication key: 4 bytes (UL EV1/NTAG password) or 16 bytes (Ultralight-C 3DES key, cipher order).
- `-l` — Swap endianness of the key.
- `-c`, `--counter` — Index of the counter to read (always 0 for NTAG, 0-2 for Ultralight EV1). (required)

#### `hf mfu rdpg`

MIFARE Ultralight / NTAG read one page

- `-k`, `--key` — Authentication key: 4 bytes (UL EV1/NTAG password) or 16 bytes (Ultralight-C 3DES key, cipher order).
- `-l` — Swap endianness of the key.
- `-p`, `--page` — The page where the key will be used against (required)

#### `hf mfu setkey`

Change the MIFARE Ultralight C 3DES key (authenticate with the current key, then write the new key)

- `-k`, `--key` — Current 16-byte 3DES key (cipher order). (required)
- `-n`, `--new-key` — New 16-byte 3DES key (cipher order). (required)

#### `hf mfu signature`

Request MIFARE Ultralight / NTAG ECC signature data.


#### `hf mfu ulcg`

Key recovery for Giantec ULCG and USCUID-UL cards (won't work on NXP cards!)

- `-c`, `--challenges` — Number of challenges to collect (default: 1000) (default: 1000)
- `-t`, `--threads` — Number of threads for key recovery (default: 1) (default: 1)
- `-j`, `--json` — Path to JSON file to load or save challenges
- `-o`, `--offline` — Use offline mode with pre-collected challenges

#### `hf mfu version`

Request MIFARE Ultralight / NTAG version data.


#### `hf mfu wrpg`

MIFARE Ultralight / NTAG write one page

- `-k`, `--key` — Authentication key: 4 bytes (UL EV1/NTAG password) or 16 bytes (Ultralight-C 3DES key, cipher order).
- `-l` — Swap endianness of the key.
- `-p`, `--page` — The index of the page to write to. (required)
- `-d`, `--data` — Your page data, as a 4 byte (8 character) hex string. (required)

### `hf search`

Search for a supported HF tag and identify it (PM3-style full identify): ISO14443-A, then ISO14443-B and ST25TB


### `hf seos`

SEOS commands

#### `hf seos eload`

Load data into emulator memory

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--uid` — Unique ID
- `--atqa` — Answer To Request
- `--sak` — Select AcKnowledge
- `--ats` — Answer To Select
- `--delete-ats` — Delete Answer To Select
- `-d`, `--data` — Data to present to reader (2-255 bytes). Must be valid BER-TLV.
- `-o`, `--oid` — Target OID (1-32 bytes).
- `-t`, `--tag` — Tag of presented data (1-2 bytes).
- `--diversifier` — Simulated card diversifier (1-16 bytes).

#### `hf seos eview`

View data from emulator memory

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)

#### `hf seos keys`

Load data into emulator memory

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `-a`, `--auth` — Auth key (16 bytes) (required)
- `-e`, `--privenc` — PrivEnc key (16 bytes) (required)
- `-m`, `--privmac` — PrivMac key (16 bytes) (required)

### `hf slot`

HF emulation slot commands

#### `hf slot list`

Get information about the HF side of the slots

- `-s`, `--slot` — Show only this slot (default: all) (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--short` — Hide slot nicknames and Mifare Classic emulator settings

### `hf st25ta`

ST25TA (NFC Forum Type 4) commands

#### `hf st25ta econfig`

Configure ST25TA emulator size, access rights and passwords

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--size` — NDEF file size incl. 2-byte length (2-7680)
- `--read-access` (choices: free, locked, forbidden)
- `--write-access` (choices: free, locked, forbidden)
- `--read-pwd`
- `--write-pwd`

#### `hf st25ta eload`

Load NDEF message and anti-collision data into emulator memory

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--uid` — Unique ID
- `--atqa` — Answer To Request
- `--sak` — Select AcKnowledge
- `--ats` — Answer To Select
- `--delete-ats` — Delete Answer To Select
- `-d`, `--data` — NDEF message (hex)
- `-f`, `--file` — NDEF message (binary file)

#### `hf st25ta eview`

View NDEF data from emulator memory

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--full` — Dump the whole NDEF file, not only the message
- `-o`, `--output` — Write the data to a binary file

#### `hf st25ta info`

Show ST25TA emulator configuration

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)

## `hw`

Hardware-related commands

### `hw address`

Get device address (used with Bluetooth)


### `hw battery`

Get battery information, voltage and level


### `hw bl`

Bootloader update through the running firmware

#### `hw bl info`

Read-only bootloader-forwarding snapshot: where the MBR boots from (UICR NRFFW / MBR flash words), REGOUT0, and the vector table at 0xF3000. Does not write anything.


#### `hw bl push`

Write a bootloader image to 0xF3000, bypassing Secure DFU and the MBR: NVMC-write 0xF3000 directly and convert UICR (NRFFW/REGOUT0). No journaling - a power loss mid-write bricks the device (SWD-only recovery). The device resets into the new bootloader.

- `file` — bootloader .hex (UICR records are ignored) or raw .bin linked for 0xF3000 (required)
- `-y`, `--yes` — do not ask for confirmation
- `--force` — write a bootloader that is not a Phreakbyte or RRG bootloader for this device. Vector table and CRC are still checked

### `hw blver`

Show the bootloader version, git revision, toolchain, features and image CRC32, read from the bootloader's own info block, plus the DFU settings counter


### `hw chipid`

Get device chipset ID


### `hw connect`

Connect to chameleon by serial port, TCP, or BLE. Examples: -p /dev/ttyACM0 | -p tcp:127.0.0.1:4321 | -p usbnet (usb-net mode, 192.168.16.1:18888) | -p ble (scan) | -p ble:AA:BB:CC:DD:EE:FF (needs 'bleak')

- `-p`, `--port`

### `hw dfu`

Restart application to bootloader/DFU mode


### `hw disconnect`

Disconnect chameleon


### `hw flasher`

Reboot into the UF2 flasher drive `CHAMFLASH` (application or bootloader
`.uf2`). Clears the debug log. See
[flashing-and-bootloader.md](flashing-and-bootloader.md#uf2-flasher-drive-hw-flasher).

### `hw factory_reset`

Wipe all slot data and custom settings and return to factory settings

- `--force` — Just to be sure

### `hw fds`

Inspect the device FDS flash store

#### `hw fds dump`

Hex-dump one FDS record by file_id and key.

- `-f`, `--file-id` — FDS file id, e.g. 0x1001 (required)
- `-k`, `--key` — FDS record key (default 0x1) (default: 0x1)

#### `hw fds ls`

List FDS records: file_id, key, size and kind.


### `hw flash`

Flash a DFU firmware package (.zip) over Secure DFU, or an application .hex/.bin directly (unsigned raw write, CRC32 only, serial DFU port). Enters bootloader mode automatically, then uploads with no external tools required (no nrfutil).

- `file` — DFU package .zip, or application .hex/.bin (required)
- `--no-enter` — Skip enter-bootloader; device is already in DFU mode
- `-p`, `--port` — Override the upload transport (default: the same transport the client is connected on). A serial port path, or 'ble' / 'ble:AA:BB:CC:DD:EE:FF' to force BLE DFU (needs bleak)
- `--wait` — Seconds to wait for the DFU device to appear (default: 30) (default: 30.0)
- `--force` — Flash an image that is not a Phreakbyte or RRG image for this device. Vector table and CRC are still checked

### `hw freemem`

Get device heap memory usage


### `hw info`

Show connection, firmware, bootloader and hardware info

- `--bench` — Measure link throughput: bulk device->host read of the MIFARE emulator buffer, shown as KB/s. Needs a MIFARE slot active.
- `--bench-kb` — Total KB to transfer for the throughput bench (default 32). Implies --bench.
- `--bench-chunk` — Bytes per response, 1-4096 (default 4096). Bigger = less per-command overhead, so the number better reflects BLE throughput. Implies --bench.

### `hw log`

Persistent debug log (kept in flash)

#### `hw log clear`

Erase the stored debug log


#### `hw log dump`

Read the stored debug log

- `-o`, `--output` — write to a file instead of the screen

#### `hw log level`

Get or set the debug log level (persisted)

- `level` — off, error, warning, info or debug (0-4); omit to show (choices: off, error, warning, info, debug, 0, 1, 2, 3, 4)

#### `hw log status`

Show debug log level and storage


#### `hw log stream`

Live-tail the debug log over the current link (RTT-like, no J-Link). Each poll flushes the device's RAM tail to flash, then prints new entries until Ctrl-C.

- `-i`, `--interval` — poll interval in seconds (default 0.3) (default: 0.3)
- `--from-start` — print the existing log first, then follow

### `hw logic`

Edge logic analyser (internal nets / raw pins, VCD export)

#### `hw logic capture`

Arm, wait, stop and dump in one go

- `sources` — see 'hw logic start' (required)
- `--rate` (choices: 1, 2, 4, 8, 16; default: 1)
- `--ms` — capture time (default 1000) (default: 1000)
- `--merge` — merge pulses closer than US us (hides polling storms)
- `--vcd`
- `--plot` — plot the capture
- `--ascii` — ASCII plot instead of a window
- `--decode` — summarise field and RC522 activity

#### `hw logic decode`

Summarise the last capture: field on/off, CS bursts, polling loops

- `--gap` — CS pulses closer than this belong to one burst (default 100) (default: 100)

#### `hw logic plot`

Plot the last logic capture (matplotlib, ASCII fallback)

- `--ascii` — ASCII plot instead of a window
- `--png` — save a PNG instead of opening a window

#### `hw logic start`

Arm edge capture, run other commands, then 'hw logic stop'. Up to 4 sources, 1024 edges max. hf_cs, field_led and lf_oa are logged through the firmware's own handler for that net; raw pins rely on GPIOTE events and are rejected for any pin a driver already owns (crashes the device otherwise -- use the named source for those nets instead).

- `sources` — hf_cs (RC522 chip select), field_led (low = field on), spi (RC522 register accesses with values), lf_oa (LF_OA_OUT rising edges, reader RX comparator) (required)
- `--rate` — tick rate in MHz (default 1; the 32-bit stamp wraps after 2^32 ticks) (choices: 1, 2, 4, 8, 16; default: 1)
- `--merge` — merge pulses closer than US us (hides polling storms)

#### `hw logic stop`

Stop capture, download edges, print them and optionally write VCD

- `--vcd` — write VCD (opens in PulseView/GTKWave)
- `--plot` — plot the capture
- `--ascii` — ASCII plot instead of a window
- `--decode` — summarise field and RC522 activity

### `hw mode`

Get or change device mode: tag reader or tag emulator

- `-r`, `--reader` — Set reader mode
- `-e`, `--emulator` — Set emulator mode

### `hw raw`

Send raw command

- `-c`, `--command` — Command: ADC_GENERIC_READ, BLE_BENCH, BL_INFO, BL_STAGE_BEGIN, BL_STAGE_COMMIT, BL_STAGE_COMMIT_RAW, BL_STAGE_DATA, CHANGE_DEVICE_MODE, DELETE_ALL_BLE_BONDS, DELETE_SLOT_SENSE_TYPE, DELETE_SLOT_TAG_NICK, DESFIRE_FACTORY_BLANK, DESFIRE_GET_CREDENTIAL, DESFIRE_GET_INFO, DESFIRE_GET_STATS, DESFIRE_READER_AUTH_ISO7816, DESFIRE_READER_GET_VERSION, DESFIRE_SET_CREDENTIAL, EM410X_ELECTRA_WRITE_TO_T55XX, EM410X_GET_EMU_ID, EM410X_SCAN, EM410X_SET_EMU_ID, EM410X_WRITE_TO_T55XX, EM4X05_READSNIFF, EM4X05_SCAN, ENTER_BOOTLOADER, FDS_LIST, FDS_READ, FDXB_GET_EMU_ID, FDXB_SCAN, FDXB_SET_EMU_ID, FDXB_WRITE_TO_T55XX, GET_ACTIVE_SLOT, GET_ALL_SLOT_NICKS, GET_ANIMATION_MODE, GET_APP_VERSION, GET_BATTERY_INFO, GET_BATTERY_INFO_EX, GET_BLE_NAME, GET_BLE_PAIRING_ENABLE, GET_BLE_PAIRING_KEY, GET_BOOTLOADER_VERSION, GET_BUTTON_PRESS_CONFIG, GET_DEVICE_ADDRESS, GET_DEVICE_CAPABILITIES, GET_DEVICE_CHIP_ID, GET_DEVICE_MODE, GET_DEVICE_MODEL, GET_DEVICE_SETTINGS, GET_DFU_APP_VERSION, GET_DFU_SETTINGS_VERSION, GET_ENABLED_SLOTS, GET_FREE_MEMORY, GET_GIT_VERSION, GET_LF_XTAL_TRIM, GET_LONG_BUTTON_PRESS_CONFIG, GET_SLEEP_TIMEOUT, GET_SLOT_INFO, GET_SLOT_TAG_NICK, HF14A_4_APDU_RECV, HF14A_4_APDU_SEND, HF14A_4_EMV_SCAN, HF14A_4_READER_APDU, HF14A_4_SET_ANTI_COLL, HF14A_4_STATIC_RESP, HF14A_4_STATIC_RESP_DUMP, HF14A_4_STATIC_RESP_INFO, HF14A_AUTH_TRACE, HF14A_GET_ANTI_COLL_DATA, HF14A_GET_CONFIG, HF14A_RAW, HF14A_SCAN, HF14A_SCAN_KEEP, HF14A_SET_ANTI_COLL_DATA, HF14A_SET_CONFIG, HF14A_SNIFF, HF14B_CTS_DUMP, HF14B_SCAN, HIDPROX_GET_EMU_ID, HIDPROX_SCAN, HIDPROX_SET_EMU_ID, HIDPROX_WRITE_TO_T55XX, HITAG2_CLEAR_NONCES, HITAG2_GET_EMU_ID, HITAG2_GET_NONCES, HITAG2_SET_EMU_ID, IDTECK_GET_EMU_ID, IDTECK_SET_EMU_ID, IDTECK_WRITE_TO_T55XX, INDALA_GET_EMU_ID, INDALA_SCAN, INDALA_SET_EMU_ID, INDALA_WRITE_TO_T55XX, IOPROX_COMPOSE_ID, IOPROX_DECODE_RAW, IOPROX_GET_EMU_ID, IOPROX_SCAN, IOPROX_SET_EMU_ID, IOPROX_WRITE_TO_T55XX, JABLOTRON_GET_EMU_ID, JABLOTRON_SCAN, JABLOTRON_SET_EMU_ID, JABLOTRON_WRITE_TO_T55XX, LF_HITAG2_CRACK, LF_HITAG2_CRYPTO_READ, LF_HITAG2_GEN_NONCES, LF_HITAG2_RAW_CAPTURE, LF_HITAG2_READ, LF_IA_ENV_ARM, LF_IA_ENV_READ, LF_IA_TRACE_CLEAR, LF_IA_TRACE_READ, LF_IA_TUNING, LF_SEARCH, LF_SNIFF, LF_T55XX_READ, LF_T55XX_WRITE, LF_XTAL_READ, LF_XTAL_START, LF_XTAL_STOP, LOGIC_ARM, LOGIC_READ, LOGIC_SPI_READ, LOGIC_STOP, LOG_CLEAR, LOG_GET_STATUS, LOG_READ, LOG_SET_LEVEL, MF0_NTAG_GET_COUNTER_DATA, MF0_NTAG_GET_DETECTION_COUNT, MF0_NTAG_GET_DETECTION_ENABLE, MF0_NTAG_GET_DETECTION_LOG, MF0_NTAG_GET_EMULATOR_CONFIG, MF0_NTAG_GET_PAGE_COUNT, MF0_NTAG_GET_SIGNATURE_DATA, MF0_NTAG_GET_UID_MAGIC_MODE, MF0_NTAG_GET_VERSION_DATA, MF0_NTAG_GET_WRITE_MODE, MF0_NTAG_READ_EMU_PAGE_DATA, MF0_NTAG_RESET_AUTH_CNT, MF0_NTAG_SET_COUNTER_DATA, MF0_NTAG_SET_DETECTION_ENABLE, MF0_NTAG_SET_SIGNATURE_DATA, MF0_NTAG_SET_UID_MAGIC_MODE, MF0_NTAG_SET_VERSION_DATA, MF0_NTAG_SET_WRITE_MODE, MF0_NTAG_WRITE_EMU_PAGE_DATA, MF0_ULC_AUTH, MF0_ULC_READ, MF0_ULC_SET_KEY, MF0_ULC_WRITE, MF1_AUTH_ONE_KEY_BLOCK, MF1_CHECK_KEYS_OF_SECTORS, MF1_CHECK_KEYS_ON_BLOCK, MF1_DARKSIDE_ACQUIRE, MF1_DETECT_NT_DIST, MF1_DETECT_PRNG, MF1_DETECT_SUPPORT, MF1_ENC_NESTED_ACQUIRE, MF1_GET_BLOCK_ANTI_COLL_MODE, MF1_GET_DETECTION_COUNT, MF1_GET_DETECTION_ENABLE, MF1_GET_DETECTION_LOG, MF1_GET_EMULATOR_CONFIG, MF1_GET_FIELD_OFF_DO_RESET, MF1_GET_GEN1A_MODE, MF1_GET_GEN2_MODE, MF1_GET_PRNG_TYPE, MF1_GET_WRITE_MODE, MF1_HARDNESTED_ACQUIRE, MF1_MAGIC_AUTH, MF1_MANIPULATE_VALUE_BLOCK, MF1_NESTED_ACQUIRE, MF1_READ_EMU_BLOCK_DATA, MF1_READ_ONE_BLOCK, MF1_SET_BLOCK_ANTI_COLL_MODE, MF1_SET_DETECTION_ENABLE, MF1_SET_FIELD_OFF_DO_RESET, MF1_SET_GEN1A_MODE, MF1_SET_GEN2_MODE, MF1_SET_PRNG_TYPE, MF1_SET_WRITE_MODE, MF1_STATIC_NESTED_ACQUIRE, MF1_WRITE_EMU_BLOCK_DATA, MF1_WRITE_ONE_BLOCK, MFPLUS_COMMIT_PERSO, MFPLUS_GET_INFO, MFPLUS_WRITE_PERSO, PAC_GET_EMU_ID, PAC_SCAN, PAC_SET_EMU_ID, PAC_WRITE_TO_T55XX, PARADOX_GET_EMU_ID, PARADOX_SCAN, PARADOX_SET_EMU_ID, PARADOX_WRITE_TO_T55XX, PYRAMID_SCAN, RESET_DEVICE, RESET_SETTINGS, SAVE_SETTINGS, SEOS_READ_EMU_DATA, SEOS_WRITE_EMU_DATA, SEOS_WRITE_EMU_KEYS, SET_ACTIVE_SLOT, SET_ANIMATION_MODE, SET_BLE_NAME, SET_BLE_PAIRING_ENABLE, SET_BLE_PAIRING_KEY, SET_BUTTON_PRESS_CONFIG, SET_DFU_SETTINGS_VERSION, SET_LF_XTAL_TRIM, SET_LONG_BUTTON_PRESS_CONFIG, SET_SLEEP_TIMEOUT, SET_SLOT_DATA_DEFAULT, SET_SLOT_ENABLE, SET_SLOT_TAG_NICK, SET_SLOT_TAG_TYPE, SLOT_DATA_CONFIG_SAVE, ST25TA_GET_INFO, ST25TA_READ_NDEF, ST25TA_SET_CONFIG, ST25TA_WRITE_NDEF, ST25TB_GET_EMU_DATA, ST25TB_SCAN, ST25TB_SET_EMU_DATA, STANDALONE_CANARY_EVENT, STANDALONE_CLEAR_RESULT, STANDALONE_CLEAR_RESULT_FOR, STANDALONE_DISARM, STANDALONE_ESB_INJECT_LOAD, STANDALONE_GET_AVAILABLE, STANDALONE_GET_CONFIG, STANDALONE_GET_MODE, STANDALONE_GET_RESULT, STANDALONE_GET_RESULT_FOR, STANDALONE_GET_SIZES, STANDALONE_GET_STATUS, STANDALONE_RELAY_DIAG, STANDALONE_SET_CONFIG, STANDALONE_SET_MODE, STANDALONE_TRIGGER, U2F_SET_ATTESTATION, UPDATE_BL, VIKING_GET_EMU_ID, VIKING_SCAN, VIKING_SET_EMU_ID, VIKING_WRITE_TO_T55XX, WIPE_FDS (choices: ADC_GENERIC_READ, BLE_BENCH, BL_INFO, BL_STAGE_BEGIN, BL_STAGE_COMMIT, BL_STAGE_COMMIT_RAW, BL_STAGE_DATA, CHANGE_DEVICE_MODE, DELETE_ALL_BLE_BONDS, DELETE_SLOT_SENSE_TYPE, DELETE_SLOT_TAG_NICK, DESFIRE_FACTORY_BLANK, DESFIRE_GET_CREDENTIAL, DESFIRE_GET_INFO, DESFIRE_GET_STATS, DESFIRE_READER_AUTH_ISO7816, DESFIRE_READER_GET_VERSION, DESFIRE_SET_CREDENTIAL, EM410X_ELECTRA_WRITE_TO_T55XX, EM410X_GET_EMU_ID, EM410X_SCAN, EM410X_SET_EMU_ID, EM410X_WRITE_TO_T55XX, EM4X05_READSNIFF, EM4X05_SCAN, ENTER_BOOTLOADER, FDS_LIST, FDS_READ, FDXB_GET_EMU_ID, FDXB_SCAN, FDXB_SET_EMU_ID, FDXB_WRITE_TO_T55XX, GET_ACTIVE_SLOT, GET_ALL_SLOT_NICKS, GET_ANIMATION_MODE, GET_APP_VERSION, GET_BATTERY_INFO, GET_BATTERY_INFO_EX, GET_BLE_NAME, GET_BLE_PAIRING_ENABLE, GET_BLE_PAIRING_KEY, GET_BOOTLOADER_VERSION, GET_BUTTON_PRESS_CONFIG, GET_DEVICE_ADDRESS, GET_DEVICE_CAPABILITIES, GET_DEVICE_CHIP_ID, GET_DEVICE_MODE, GET_DEVICE_MODEL, GET_DEVICE_SETTINGS, GET_DFU_APP_VERSION, GET_DFU_SETTINGS_VERSION, GET_ENABLED_SLOTS, GET_FREE_MEMORY, GET_GIT_VERSION, GET_LF_XTAL_TRIM, GET_LONG_BUTTON_PRESS_CONFIG, GET_SLEEP_TIMEOUT, GET_SLOT_INFO, GET_SLOT_TAG_NICK, HF14A_4_APDU_RECV, HF14A_4_APDU_SEND, HF14A_4_EMV_SCAN, HF14A_4_READER_APDU, HF14A_4_SET_ANTI_COLL, HF14A_4_STATIC_RESP, HF14A_4_STATIC_RESP_DUMP, HF14A_4_STATIC_RESP_INFO, HF14A_AUTH_TRACE, HF14A_GET_ANTI_COLL_DATA, HF14A_GET_CONFIG, HF14A_RAW, HF14A_SCAN, HF14A_SCAN_KEEP, HF14A_SET_ANTI_COLL_DATA, HF14A_SET_CONFIG, HF14A_SNIFF, HF14B_CTS_DUMP, HF14B_SCAN, HIDPROX_GET_EMU_ID, HIDPROX_SCAN, HIDPROX_SET_EMU_ID, HIDPROX_WRITE_TO_T55XX, HITAG2_CLEAR_NONCES, HITAG2_GET_EMU_ID, HITAG2_GET_NONCES, HITAG2_SET_EMU_ID, IDTECK_GET_EMU_ID, IDTECK_SET_EMU_ID, IDTECK_WRITE_TO_T55XX, INDALA_GET_EMU_ID, INDALA_SCAN, INDALA_SET_EMU_ID, INDALA_WRITE_TO_T55XX, IOPROX_COMPOSE_ID, IOPROX_DECODE_RAW, IOPROX_GET_EMU_ID, IOPROX_SCAN, IOPROX_SET_EMU_ID, IOPROX_WRITE_TO_T55XX, JABLOTRON_GET_EMU_ID, JABLOTRON_SCAN, JABLOTRON_SET_EMU_ID, JABLOTRON_WRITE_TO_T55XX, LF_HITAG2_CRACK, LF_HITAG2_CRYPTO_READ, LF_HITAG2_GEN_NONCES, LF_HITAG2_RAW_CAPTURE, LF_HITAG2_READ, LF_IA_ENV_ARM, LF_IA_ENV_READ, LF_IA_TRACE_CLEAR, LF_IA_TRACE_READ, LF_IA_TUNING, LF_SEARCH, LF_SNIFF, LF_T55XX_READ, LF_T55XX_WRITE, LF_XTAL_READ, LF_XTAL_START, LF_XTAL_STOP, LOGIC_ARM, LOGIC_READ, LOGIC_SPI_READ, LOGIC_STOP, LOG_CLEAR, LOG_GET_STATUS, LOG_READ, LOG_SET_LEVEL, MF0_NTAG_GET_COUNTER_DATA, MF0_NTAG_GET_DETECTION_COUNT, MF0_NTAG_GET_DETECTION_ENABLE, MF0_NTAG_GET_DETECTION_LOG, MF0_NTAG_GET_EMULATOR_CONFIG, MF0_NTAG_GET_PAGE_COUNT, MF0_NTAG_GET_SIGNATURE_DATA, MF0_NTAG_GET_UID_MAGIC_MODE, MF0_NTAG_GET_VERSION_DATA, MF0_NTAG_GET_WRITE_MODE, MF0_NTAG_READ_EMU_PAGE_DATA, MF0_NTAG_RESET_AUTH_CNT, MF0_NTAG_SET_COUNTER_DATA, MF0_NTAG_SET_DETECTION_ENABLE, MF0_NTAG_SET_SIGNATURE_DATA, MF0_NTAG_SET_UID_MAGIC_MODE, MF0_NTAG_SET_VERSION_DATA, MF0_NTAG_SET_WRITE_MODE, MF0_NTAG_WRITE_EMU_PAGE_DATA, MF0_ULC_AUTH, MF0_ULC_READ, MF0_ULC_SET_KEY, MF0_ULC_WRITE, MF1_AUTH_ONE_KEY_BLOCK, MF1_CHECK_KEYS_OF_SECTORS, MF1_CHECK_KEYS_ON_BLOCK, MF1_DARKSIDE_ACQUIRE, MF1_DETECT_NT_DIST, MF1_DETECT_PRNG, MF1_DETECT_SUPPORT, MF1_ENC_NESTED_ACQUIRE, MF1_GET_BLOCK_ANTI_COLL_MODE, MF1_GET_DETECTION_COUNT, MF1_GET_DETECTION_ENABLE, MF1_GET_DETECTION_LOG, MF1_GET_EMULATOR_CONFIG, MF1_GET_FIELD_OFF_DO_RESET, MF1_GET_GEN1A_MODE, MF1_GET_GEN2_MODE, MF1_GET_PRNG_TYPE, MF1_GET_WRITE_MODE, MF1_HARDNESTED_ACQUIRE, MF1_MAGIC_AUTH, MF1_MANIPULATE_VALUE_BLOCK, MF1_NESTED_ACQUIRE, MF1_READ_EMU_BLOCK_DATA, MF1_READ_ONE_BLOCK, MF1_SET_BLOCK_ANTI_COLL_MODE, MF1_SET_DETECTION_ENABLE, MF1_SET_FIELD_OFF_DO_RESET, MF1_SET_GEN1A_MODE, MF1_SET_GEN2_MODE, MF1_SET_PRNG_TYPE, MF1_SET_WRITE_MODE, MF1_STATIC_NESTED_ACQUIRE, MF1_WRITE_EMU_BLOCK_DATA, MF1_WRITE_ONE_BLOCK, MFPLUS_COMMIT_PERSO, MFPLUS_GET_INFO, MFPLUS_WRITE_PERSO, PAC_GET_EMU_ID, PAC_SCAN, PAC_SET_EMU_ID, PAC_WRITE_TO_T55XX, PARADOX_GET_EMU_ID, PARADOX_SCAN, PARADOX_SET_EMU_ID, PARADOX_WRITE_TO_T55XX, PYRAMID_SCAN, RESET_DEVICE, RESET_SETTINGS, SAVE_SETTINGS, SEOS_READ_EMU_DATA, SEOS_WRITE_EMU_DATA, SEOS_WRITE_EMU_KEYS, SET_ACTIVE_SLOT, SET_ANIMATION_MODE, SET_BLE_NAME, SET_BLE_PAIRING_ENABLE, SET_BLE_PAIRING_KEY, SET_BUTTON_PRESS_CONFIG, SET_DFU_SETTINGS_VERSION, SET_LF_XTAL_TRIM, SET_LONG_BUTTON_PRESS_CONFIG, SET_SLEEP_TIMEOUT, SET_SLOT_DATA_DEFAULT, SET_SLOT_ENABLE, SET_SLOT_TAG_NICK, SET_SLOT_TAG_TYPE, SLOT_DATA_CONFIG_SAVE, ST25TA_GET_INFO, ST25TA_READ_NDEF, ST25TA_SET_CONFIG, ST25TA_WRITE_NDEF, ST25TB_GET_EMU_DATA, ST25TB_SCAN, ST25TB_SET_EMU_DATA, STANDALONE_CANARY_EVENT, STANDALONE_CLEAR_RESULT, STANDALONE_CLEAR_RESULT_FOR, STANDALONE_DISARM, STANDALONE_ESB_INJECT_LOAD, STANDALONE_GET_AVAILABLE, STANDALONE_GET_CONFIG, STANDALONE_GET_MODE, STANDALONE_GET_RESULT, STANDALONE_GET_RESULT_FOR, STANDALONE_GET_SIZES, STANDALONE_GET_STATUS, STANDALONE_RELAY_DIAG, STANDALONE_SET_CONFIG, STANDALONE_SET_MODE, STANDALONE_TRIGGER, U2F_SET_ATTESTATION, UPDATE_BL, VIKING_GET_EMU_ID, VIKING_SCAN, VIKING_SET_EMU_ID, VIKING_WRITE_TO_T55XX, WIPE_FDS)
- `-n`, `--num_command` — Numeric command ID: <dec>
- `-d`, `--data` — Data to send (default: )
- `-t`, `--timeout` — Timeout in seconds (default: 3)

### `hw reset`

Reboot the device. Plain restart only — slots and settings are untouched.


### `hw settings`

Chameleon settings commands

#### `hw settings animation`

Get or change current animation mode value

- `-m`, `--mode` — Mode: FULL, MINIMAL, SYMMETRIC, NONE (choices: FULL, MINIMAL, SYMMETRIC, NONE)

#### `hw settings bleclearbonds`

Clear all BLE bindings. Warning: effect is immediate!

- `--force` — Just to be sure

#### `hw settings blekey`

Get or set the ble connect key

- `-k`, `--key` — Ble connect key for your device

#### `hw settings blename`

Get or set the BLE advertised name (max 20 chars). Pass an empty string to reset to the firmware default.

- `-n`, `--name` — BLE advertised name for your device (max 20 chars), or "" to reset to default

#### `hw settings blepair`

Show or configure BLE pairing

- `-e`, `--enable` — Enable BLE pairing
- `-d`, `--disable` — Disable BLE pairing

#### `hw settings btnpress`

Get or set button press function of Button A and Button B

- `-a`, `-A` — Button A
- `-b`, `-B` — Button B
- `-s`, `--short` — Short-press (default)
- `-l`, `--long` — Long-press
- `-f`, `--function` — Function: NONE (No Function), NEXTSLOT (Select next slot), PREVSLOT (Select previous slot), CLONE (Read then simulate the ID/UID card number), BATTERY (Show Battery Level), FIELDGEN (Toggle NFC Field Generator), STANDALONE_DISARM (Disarm active standalone mode), STANDALONE_TOGGLE (Arm / disarm standalone mode), STANDALONE_ACTION (Run armed standalone mode), STANDALONE_CLEAR (Clear standalone results) (choices: NONE, NEXTSLOT, PREVSLOT, CLONE, BATTERY, FIELDGEN, STANDALONE_DISARM, STANDALONE_TOGGLE, STANDALONE_ACTION, STANDALONE_CLEAR)

#### `hw settings reset`

Reset settings to default values

- `--force` — Just to be sure

#### `hw settings sleeptimeout`

Get or set the wake timeout after a button press (5-60 seconds)

- `-s`, `--seconds` — Wake timeout in seconds (5-60)

#### `hw settings store`

Store current settings to flash


### `hw slot`

Emulation slots commands

#### `hw slot change`

Set emulation tag slot activated

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8; required)

#### `hw slot delete`

Delete sense type data for a specific slot

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--hf` — HF type
- `--lf` — LF type

#### `hw slot disable`

Disable tag slot

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--hf` — HF type
- `--lf` — LF type

#### `hw slot enable`

Enable tag slot

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--hf` — HF type
- `--lf` — LF type

#### `hw slot init`

Set emulation tag data to default

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `-t`, `--type` — Tag Type: EM410X, EM410X_16, EM410X_32, EM410X_64, EM410X_ELECTRA, FDXB, PAC, Viking, Jablotron, HIDProx, ioProx, Pyramid, Paradox, IDTECK, Indala, HITAG2, MIFARE_Mini, MIFARE_1024, MIFARE_2048, MIFARE_4096, MIFARE_PLUS_S2K, MIFARE_PLUS_S4K, MIFARE_PLUS_S2K_SL3, MIFARE_PLUS_S4K_SL3, NTAG_213, NTAG_215, NTAG_216, MF0ICU1, MF0ICU2, MF0UL11, MF0UL21, NTAG_210, NTAG_212, DESFIRE_EV1_2K, DESFIRE_EV1_4K, DESFIRE_EV1_8K, DESFIRE_EV2_2K, DESFIRE_EV2_4K, DESFIRE_EV2_8K, DESFIRE_EV3_2K, DESFIRE_EV3_4K, DESFIRE_EV3_8K, ST25TA, HF14A_4, SEOS, ST25TB512_AT (choices: EM410X, EM410X_16, EM410X_32, EM410X_64, EM410X_ELECTRA, FDXB, PAC, Viking, Jablotron, HIDProx, ioProx, Pyramid, Paradox, IDTECK, Indala, HITAG2, MIFARE_Mini, MIFARE_1024, MIFARE_2048, MIFARE_4096, MIFARE_PLUS_S2K, MIFARE_PLUS_S4K, MIFARE_PLUS_S2K_SL3, MIFARE_PLUS_S4K_SL3, NTAG_213, NTAG_215, NTAG_216, MF0ICU1, MF0ICU2, MF0UL11, MF0UL21, NTAG_210, NTAG_212, DESFIRE_EV1_2K, DESFIRE_EV1_4K, DESFIRE_EV1_8K, DESFIRE_EV2_2K, DESFIRE_EV2_4K, DESFIRE_EV2_8K, DESFIRE_EV3_2K, DESFIRE_EV3_4K, DESFIRE_EV3_8K, ST25TA, HF14A_4, SEOS, ST25TB512_AT; required)

#### `hw slot list`

Get information about slots

- `-s`, `--slot` — Show only this slot (default: all) (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--short` — Hide slot nicknames and Mifare Classic emulator settings

#### `hw slot nick`

Get/Set/Delete tag nick name for slot

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--hf` — HF type
- `--lf` — LF type
- `-n`, `--name` — Set tag nick name for slot
- `-d`, `--delete` — Delete tag nick name for slot

#### `hw slot openall`

Open all slot and set to default data


#### `hw slot prng`

Get or set the PRNG type for the MF1 emulator of a slot. PRNG controls the nonce used during MIFARE Classic authentication: 0=Static (fixed), 1=Weak (LFSR/predictable), 2=Hard (unpredictable). Omit --type to read the current setting.

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `-t`, `--type` — PRNG type: 0=Static, 1=Weak, 2=Hard (choices: 0, 1, 2)

#### `hw slot store`

Store slots config & data to device flash


#### `hw slot type`

Set emulation tag type

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `-t`, `--type` — Tag Type: EM410X, EM410X_16, EM410X_32, EM410X_64, EM410X_ELECTRA, FDXB, PAC, Viking, Jablotron, HIDProx, ioProx, Pyramid, Paradox, IDTECK, Indala, HITAG2, MIFARE_Mini, MIFARE_1024, MIFARE_2048, MIFARE_4096, MIFARE_PLUS_S2K, MIFARE_PLUS_S4K, MIFARE_PLUS_S2K_SL3, MIFARE_PLUS_S4K_SL3, NTAG_213, NTAG_215, NTAG_216, MF0ICU1, MF0ICU2, MF0UL11, MF0UL21, NTAG_210, NTAG_212, DESFIRE_EV1_2K, DESFIRE_EV1_4K, DESFIRE_EV1_8K, DESFIRE_EV2_2K, DESFIRE_EV2_4K, DESFIRE_EV2_8K, DESFIRE_EV3_2K, DESFIRE_EV3_4K, DESFIRE_EV3_8K, ST25TA, HF14A_4, SEOS, ST25TB512_AT (choices: EM410X, EM410X_16, EM410X_32, EM410X_64, EM410X_ELECTRA, FDXB, PAC, Viking, Jablotron, HIDProx, ioProx, Pyramid, Paradox, IDTECK, Indala, HITAG2, MIFARE_Mini, MIFARE_1024, MIFARE_2048, MIFARE_4096, MIFARE_PLUS_S2K, MIFARE_PLUS_S4K, MIFARE_PLUS_S2K_SL3, MIFARE_PLUS_S4K_SL3, NTAG_213, NTAG_215, NTAG_216, MF0ICU1, MF0ICU2, MF0UL11, MF0UL21, NTAG_210, NTAG_212, DESFIRE_EV1_2K, DESFIRE_EV1_4K, DESFIRE_EV1_8K, DESFIRE_EV2_2K, DESFIRE_EV2_4K, DESFIRE_EV2_8K, DESFIRE_EV3_2K, DESFIRE_EV3_4K, DESFIRE_EV3_8K, ST25TA, HF14A_4, SEOS, ST25TB512_AT; required)

### `hw u2f`

Provision the U2F standalone mode

#### `hw u2f set-attestation`

Provision the U2F attestation key + cert into FDS (no recompile). Accepts PEM or DER.

- `-k`, `--key` — P-256 attestation private key (PEM or DER) (required)
- `-c`, `--cert` — attestation certificate (PEM or DER) (required)

```
example:
  firmware/tools/gen_u2f_attestation.sh   # or your own openssl key+cert
  hw u2f set-attestation -k att.key -c att.crt
```

### `hw version`

Alias for 'hw info'. With -a/-b, set the app/bootloader version counters stored in the DFU settings page (0xFF000 + backup). These are the versions the Secure-DFU bootloader checks for anti-rollback. Set them to restore a known value or to let a signed DFU of a given version through.

- `-a`, `--app` — set stored application version
- `-b`, `--bl` — set stored bootloader version

## `lf`

Low Frequency commands

### `lf clone`

Clone a LF card ID onto a blank T55xx tag.
Supported types: em410x, electra, hid, ioprox, paradox, pac, viking, idteck.
Only supported on Chameleon Ultra (Lite has no LF writer).

- `-t`, `--type` — Card type: em410x, electra, hid, ioprox, paradox, pac, viking, idteck (choices: em410x, electra, hid, ioprox, paradox, pac, viking, idteck; required)
- `--id` — Card ID in hex: 10 for em410x, 26 for electra, 12 for paradox, 8 for viking, 8 or 16 for idteck; 8 ASCII chars for pac
- `-f`, `--format` — HID Prox format, e.g. H10301 (required for hid type) (choices: H10301, IND26, IND27, INDASC27, TECOM27, W2804, IND29, ATSW30, ADT31, HCP32, HPP32, KASTLE, KANTECH, WIE32, D10202, H10306, N10002, OPTUS34, SMP34, BQT34, C1K35S, C15001, S12906, ACTPHID, SIE36, H10320, H10302, H10304, P10004, HGEN37, MDI37)
- `--fc` — Facility code (HID / ioProx)
- `--cn` — Card number (HID / ioProx)
- `--il` — Issue level (HID, optional)
- `--oem` — OEM code (HID, optional)
- `--ver` — Version byte (ioProx)
- `--raw8` — ioProx raw 8 bytes in hex, e.g. 007854E03A5D65AB

### `lf em`

EM commands

#### `lf em 410x`

EM410x commands

##### `lf em 410x econfig`

Set emulated em410x card id

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--id` — EM410x tag id

##### `lf em 410x read`

Scan em410x tag and print id


##### `lf em 410x write`

Write em410x id to t55xx

- `--id` — EM410x tag id (required)

#### `lf em 4x05`

EM4x05/EM4x69 commands

##### `lf em 4x05 read`

Scan EM4x05 or EM4x69 tag (reader-talk-first) and print config, UID


### `lf fdxb`

FDX-B animal tag commands (134.2 kHz)

#### `lf fdxb clone`

Clone FDX-B animal tag to T55xx (alias for 'write')

- `--country` — country/manufacturer code (ISO 3166 numeric, e.g. 208 for Denmark)
- `--national` — national ID, up to 274877906943 (38-bit)
- `--animal` — animal flag (default 1) (choices: 0, 1; default: 1)
- `--extended` — optional 24-bit extended data (default 0)
- `--id` — raw 26-hex frame instead of fields (advanced; not validated for reserved bits)

#### `lf fdxb econfig`

Get or set the emulated FDX-B frame on a slot. Provide --country/--national or --id to set; omit to read back.

- `--country` — country/manufacturer code (ISO 3166 numeric, e.g. 208 for Denmark)
- `--national` — national ID, up to 274877906943 (38-bit)
- `--animal` — animal flag (default 1) (choices: 0, 1; default: 1)
- `--extended` — optional 24-bit extended data (default 0)
- `--id` — raw 26-hex frame instead of fields (advanced; not validated for reserved bits)
- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)

#### `lf fdxb read`

Scan FDX-B animal tag (134.2 kHz) and print id

- `--raw` — also print the raw 13-byte frame
- `-@` — continuous scan until a key is pressed (helps locate an implant)

#### `lf fdxb write`

Write FDX-B frame to T55xx (by fields, or raw --id)

- `--country` — country/manufacturer code (ISO 3166 numeric, e.g. 208 for Denmark)
- `--national` — national ID, up to 274877906943 (38-bit)
- `--animal` — animal flag (default 1) (choices: 0, 1; default: 1)
- `--extended` — optional 24-bit extended data (default 0)
- `--id` — raw 26-hex frame instead of fields (advanced; not validated for reserved bits)

### `lf generic`

Generic commands

#### `lf generic adcread`

Read ADC and return the array


### `lf hid`

HID commands

#### `lf hid prox`

HID Prox commands

##### `lf hid prox econfig`

Set emulated hidprox card id

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `-f`, `--format` — HIDProx card format (choices: H10301, IND26, IND27, INDASC27, TECOM27, W2804, IND29, ATSW30, ADT31, HCP32, HPP32, KASTLE, KANTECH, WIE32, D10202, H10306, N10002, OPTUS34, SMP34, BQT34, C1K35S, C15001, S12906, ACTPHID, SIE36, H10320, H10302, H10304, P10004, HGEN37, MDI37)
- `--fc` — HIDProx tag facility code
- `--cn` — HIDProx tag card number
- `--il` — HIDProx tag issue level
- `--oem` — HIDProx tag OEM

##### `lf hid prox read`

Scan hid prox tag and print card format, facility code, card number, issue level and OEM code

- `-f`, `--format` — HIDProx card format hint (choices: H10301, IND26, IND27, INDASC27, TECOM27, W2804, IND29, ATSW30, ADT31, HCP32, HPP32, KASTLE, KANTECH, WIE32, D10202, H10306, N10002, OPTUS34, SMP34, BQT34, C1K35S, C15001, S12906, ACTPHID, SIE36, H10320, H10302, H10304, P10004, HGEN37, MDI37)

##### `lf hid prox write`

Write hidprox card data to t55xx

- `-f`, `--format` — HIDProx card format (choices: H10301, IND26, IND27, INDASC27, TECOM27, W2804, IND29, ATSW30, ADT31, HCP32, HPP32, KASTLE, KANTECH, WIE32, D10202, H10306, N10002, OPTUS34, SMP34, BQT34, C1K35S, C15001, S12906, ACTPHID, SIE36, H10320, H10302, H10304, P10004, HGEN37, MDI37; required)
- `--fc` — HIDProx tag facility code
- `--cn` — HIDProx tag card number (required)
- `--il` — HIDProx tag issue level
- `--oem` — HIDProx tag OEM

### `lf hitag2`

Hitag2 commands (125 kHz) -- password mode, and known-key crypto mode for emulation

#### `lf hitag2 crack`

Recover a crypto-mode Hitag2's memory without its key, using the malleability attack from 'Gone in 360 Seconds' (sect. 5.1). Needs one valid {nR}{aR} pair eavesdropped from a genuine reader/tag authentication. The tag issues no challenge, so the pair is replayed to authenticate, the encrypted read command is brute-forced, and keystream is recovered from the known UID to dump all 8 pages, including the tag password.

- `--nrar` — 8-byte {nR}{aR} pair, 16 hex digits (required)

#### `lf hitag2 cread`

Read a Hitag2 tag in crypto mode with a known key (no key recovery). Sends START_AUTH, reads the UID, sends a Nr/Ar challenge built from -k, and on acceptance reads the remaining pages under the resulting keystream.

- `-k`, `--key` — 6-byte crypto-mode key, 12 hex digits (same byte order as econfig's --pwd/--page 1-2) (required)

#### `lf hitag2 dict`

Try a list of known keys against a Hitag2 tag. Each 8-hex-digit key is tried as a password-mode read, each 12-hex-digit key as a crypto-mode read; the first that authenticates is printed. With no -f, a short built-in list of published defaults is used. This only finds keys already in the list -- it is not key recovery.

- `-f`, `--file` — key list, one per line (8 or 12 hex digits; # comments ok)
- `-k`, `--key` — extra key to try, tried before the list (repeatable)

#### `lf hitag2 econfig`

Set or show the Hitag2 tag emulated by a slot: password mode, or known-key crypto mode (page 3 byte 0 bit 3 set -- no key recovery, and no writes in either mode). With no options, shows the slot's current 8 pages. Any option given overlays onto the slot's current pages (read first) and writes the result back -- so setting --pwd alone, for instance, does not erase the UID or other pages already configured.

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--uid` — page 0: UID, 4 bytes
- `--pwd` — page 1: reader's password (password mode) or key bytes 2-5 (crypto mode)
- `--config` — page 3 byte 0: config (bit 3 set = crypto mode)
- `--tag-pwd` — page 3 bytes 1-3: tag's own password, 3 bytes
- `--page` — set page N (0-7) to raw 4-byte hex; repeatable

#### `lf hitag2 gennonces`

Bench stand-in for a car (sect. 5.3): run N crypto auths with a distinct reader nonce each, against a Hitag2 tag being emulated on another CU, so that tag captures distinct {nR}{aR} traces for ht2crack5. Needs the key; only for a CU-vs-CU bench (a real car varies its own nonce).

- `-k`, `--key` — 6-byte crypto-mode key, 12 hex digits (required)
- `-n`, `--count` — number of auths to send, 1-32 (default 16) (default: 16)

#### `lf hitag2 nonces`

Show the {nR}{aR} reader auth attempts captured while this device emulates a Hitag2 tag (sect. 5.3 key recovery). Arm Hitag2 emulation, let a reader authenticate repeatedly, then read the pairs here and recover the key on a PC with proxmark3 tools/hitag2crack (ht2crack5).

- `-f`, `--file` — write the UID and pairs to a file for ht2crack5
- `--clear` — clear the capture log

#### `lf hitag2 raw`

Debug: send START_AUTH and print the raw GPIOTE edge intervals the device captured, in Tc units (1 Tc = 8us), instead of decoding them. Use this to see what the comparator actually produces on real hardware when `read`/`cread` report no answer.

- `-b`, `--both-edges` — dump the same both-edge, leveled runs read/cread's own decode consumes, instead of the original rising-only dump -- use this to see the actual decode input

#### `lf hitag2 read`

Read a Hitag2 tag in password mode. Sends START_AUTH, reads the UID, sends -k as the reader password, and on acceptance reads the remaining 7 pages.

- `-k`, `--pwd` — 4-byte reader password, 8 hex digits (e.g. 55667788) (required)

### `lf idteck`

IDTECK commands

#### `lf idteck econfig`

Get or set the IDTECK emulated id on a slot. Provide --id to set; omit it to read back the current value.

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--id` — IDTECK frame in hex: 16 chars for the full 64-bit frame, or 8 chars for the 32-bit payload only (preamble 4944544B is auto-prepended).

#### `lf idteck write`

Clone an IDTECK PSK1 frame onto a T55xx tag.

- `--id` — IDTECK frame in hex: 16 chars for the full 64-bit frame, or 8 chars for the 32-bit payload only (preamble 4944544B is auto-prepended). (required)

### `lf indala`

Indala commands

#### `lf indala econfig`

Get or set the Indala emulated frame on a slot. Provide -r <hex> or --fc/--cn to set; omit to read back the current value.

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `-r`, `--raw` — Raw 64-bit frame (16 hex chars)
- `--fc` — Facility code (26-bit format, use with --cn)
- `--cn` — Card number (26-bit format, use with --fc)

#### `lf indala read`

Scan for an Indala tag


#### `lf indala write`

Clone Indala tag to T55XX (use -r <hex>, or --fc <n> --cn <n>)

- `-r`, `--raw` — Raw 64-bit frame (16 hex chars)
- `--fc` — Facility code (26-bit format, use with --cn)
- `--cn` — Card number (26-bit format, use with --fc)

### `lf interactive`

Interactive LF emulation commands

#### `lf interactive clear`

Clear the interactive LF emulation's exchange trace and its counters


#### `lf interactive env`

Raw field envelope capture, for bench debugging

##### `lf interactive env arm`

Arm the raw field envelope ring (the smoothed ADC samples the gap detector itself sees, 10 us apart). It keeps recording from here, oldest samples dropping off the back, until a command ends a listening session -- then it freezes on that command. With no command, there is no freeze: run 'env read' promptly after the test, while it still holds it.


##### `lf interactive env read`

Read back the raw field envelope ring armed by 'env arm'. Prints the newest sample's time, whether the ring froze on a command, the sample range, and the samples themselves (ADC counts, 10 us apart).


#### `lf interactive trace`

Show the exchange trace of an interactive LF emulation (such as Hitag 2): each reader command with its decoded bits, what the slot answered and when, grouped by boot and field session, with the counters since the last clear. The trace survives sleep. A session with no command only counts in the counters.


#### `lf interactive tuning`

Read or change the interactive LF engine's live tuning. With no options, just prints the current values. A change takes effect immediately and is lost on reset -- re-apply after every power cycle if it isn't just a one-off test.

- `--settle-us` — samples skipped after the load switches on, while the field line settles
- `--lost-us` — a gap this long means the field has gone
- `--min-gap-us` — shorter dips are noise
- `--thr-pct` — a gap is a dip below this percentage of the tracked field-on level
- `--quiet-after-cmd` — 1: drop the load as soon as a command ends; 0: hold it until the answer starts (choices: 0, 1)
- `--tx-lead-us` — the answer is armed this much early, to cancel the modulator's start latency
- `--eof-us` — overrides the module's eof_us if not 0
- `--rsp-delay-us` — overrides the module's answer delay if not 0

### `lf ioprox`

ioProx commands

#### `lf ioprox econfig`

Set/Get emulated ioProx card id (stored in slot)

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--ver` — ioProx version
- `--fc` — ioProx facility code, e.g., 83 or 0x53
- `--cn` — ioProx card number
- `--raw8` — ioProx raw 8 bytes hex (e.g. 00AABBCCDDEEFF55)

#### `lf ioprox read`

Scan ioProx tag and print version, facility, card number and raw

- `-v`, `--verbose` — Verbose output

#### `lf ioprox write`

Write ioProx card data to t55xx

- `--ver` — ioProx version
- `--fc` — ioProx facility code, e.g., 83 or 0x53
- `--cn` — ioProx card number
- `--raw8` — ioProx raw 8 bytes hex (e.g. 00AABBCCDDEEFF55)

### `lf jablotron`

Jablotron commands

#### `lf jablotron econfig`

Set emulated Jablotron card id

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--id` — Jablotron tag id (5 bytes hex)

#### `lf jablotron read`

Scan Jablotron tag and print id


#### `lf jablotron write`

Write Jablotron id to t55xx

- `--id` — Jablotron tag id (5 bytes hex) (required)

### `lf pac`

PAC/Stanley commands

#### `lf pac econfig`

Set emulated PAC/Stanley card ID

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--cn` — Card number (8 ASCII characters, e.g. CARD0001)
- `--raw` — T55XX bitstream (32 hex chars, PM3 raw format)

#### `lf pac read`

Scan PAC/Stanley tag and print card ID


#### `lf pac write`

Write PAC/Stanley id to T55xx

- `--cn` — Card number (8 ASCII characters, e.g. CARD0001)
- `--raw` — T55XX bitstream (32 hex chars, PM3 raw format)

### `lf paradox`

Paradox commands

#### `lf paradox econfig`

Set or get emulated Paradox card data

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--id` — Paradox tag data (6 bytes hex)

#### `lf paradox read`

Scan Paradox tag and print card data


#### `lf paradox write`

Write Paradox card data to t55xx

- `--id` — Paradox tag data (6 bytes hex) (required)

### `lf pyramid`

Farpointe/Pyramid commands

#### `lf pyramid read`

Scan a Farpointe/Pyramid tag and print card number and raw frame


### `lf search`

Search for any supported LF tag — tries every decoder in turn (PM3-style) and reports the first match


### `lf sniff`

Capture raw LF field ADC samples (125kHz, 8µs/sample). ~0x80 = field on, lower values = gap or no field.

- `--timeout` — Capture duration in milliseconds (default: 2000, max: 10000, firmware blocks for full duration) (default: 2000)
- `--out` — Save raw samples to binary file (for offline analysis)
- `--hex` — Print hex dump of samples to screen
- `--passive` — Keep this device's own LF field OFF during capture — use when observing another ACTIVE transmitter (e.g. another Chameleon in emulation mode) facing this one, so this device's own carrier doesn't beat against / dominate the capture.

### `lf t55xx`

T55xx/T5577 raw block commands

#### `lf t55xx bruteforce`

Sequential password range search on a T55xx block. Same accept test as `chk`: a wrong password gets no response (PWD-gated read), so a stable 32-bit block decode is proof the password was accepted.
WARNING: may brick a non-password-protected chip — a password frame sent to a tag with no password set is interpreted as a write.

- `-s`, `--start` — search start password (4 hex bytes, default 00000000) (default: 00000000)
- `-e`, `--end` — search end password (4 hex bytes, default FFFFFFFF) (default: FFFFFFFF)
- `-b`, `--block` — block to probe (default 7, the config block) (default: 7)
- `--rf`
- `--pg1` — Target page 1
- `--envelope` — Accept by raw SAADC envelope response, not a clean 32-bit decode (catches weak or odd-rate responses the decoder misses)
- `--r0` — downlink - fixed bit length
- `--r1` — downlink - long leading reference
- `--r2` — downlink - leading zero
- `--r3` — downlink - 1 of 4 coding reference

#### `lf t55xx chk`

Dictionary attack on a T55xx block. A wrong password gets no response from the tag (PWD-gated read), so a stable 32-bit block decode is proof the password was accepted. Default dictionary is pm3's t55xx_default_pwds.dic (126 known cloner/default keys).

- `-b`, `--block`
- `--rf`
- `--pg1` — Target page 1
- `--dict` — Password dictionary file (default: built-in t55xx_default_pwds.dic)
- `--envelope` — Accept by raw SAADC envelope response, not a clean 32-bit decode (catches weak or odd-rate responses the decoder misses)
- `--rank` — Best effort (implies --envelope): after the sweep, list the N highest-scoring passwords by envelope response (0 = off)
- `--r0` — downlink - fixed bit length
- `--r1` — downlink - long leading reference
- `--r2` — downlink - leading zero
- `--r3` — downlink - 1 of 4 coding reference

#### `lf t55xx config`

View or set the default rf/downlink/password used by other t55xx commands when their own flags are omitted (normally filled by `detect`).

- `--rf` — default bitrate divisor RF/n
- `-p`, `--pwd` — default password, 4 hex bytes
- `--maxblock`
- `--r0` — downlink - fixed bit length
- `--r1` — downlink - long leading reference
- `--r2` — downlink - leading zero
- `--r3` — downlink - 1 of 4 coding reference
- `--clear` — reset to defaults

#### `lf t55xx detect`

Detect a T55xx tag by reading block 0 and stride-locking its config: slides a 32-bit window over the demodulated stream and accepts the first window that repeats and parses to a valid config at the read rate. Tries Manchester (amplitude path), biphase (firmware diphase) and FSK (host envelope demod, e.g. ioProx/HID). PSK is not wired; streaming tags with no addressable config block (e.g. FDX-B) are reported as such. Sets the default RF/n for subsequent `read`.

- `-p`, `--pwd` — Password, 4 hex bytes (if block 0 is read-protected)
- `-o`, `--override` — override safety check
- `--r0` — downlink - fixed bit length
- `--r1` — downlink - long leading reference
- `--r2` — downlink - leading zero
- `--r3` — downlink - 1 of 4 coding reference

#### `lf t55xx dump`

Dump a T55xx card: page 0 blocks 0-7 and page 1 blocks 0-3. Saves .bin and .json (PM3 format) when page 0 reads completely. Run `lf t55xx detect` first, or pass --rf/--mod.

- `-f`, `--file` — filename (default is generated on blk 0)
- `-o`, `--override` — override, force pwd read despite danger to card
- `-p`, `--pwd` — password (4 hex bytes)
- `--ns` — no save to file
- `--r0` — downlink - fixed bit length
- `--r1` — downlink - long leading reference
- `--r2` — downlink - leading zero
- `--r3` — downlink - 1 of 4 coding reference
- `--rf` — Bitrate divisor RF/n (default: from `detect`)
- `--mod` — Demod (default: from `detect`) (choices: auto, manchester, biphase; default: auto)
- `--blk0` — First block of page 0 to dump (default 0; partial dumps are not saved)
- `--maxblock` — Last block of page 0 to dump (default 7; partial dumps are not saved) (default: 7)
- `--no-page1` — Skip page 1 (partial dumps are not saved)

```
examples:
  lf t55xx dump
  lf t55xx dump -p aabbccdd --override
  lf t55xx dump -f my_lf_dump
```

#### `lf t55xx info`

Show T55x7 configuration data (page 0 blk 0) read from the tag. Use -c to decode given config block data instead of reading the tag.

- `-p`, `--pwd` — password (4 hex bytes)
- `-c`, `--blk0` — use these data instead (4 hex bytes)
- `--q5` — interpret provided data as T5555/Q5 config
- `--rf` — Bitrate divisor RF/n (default: from `detect`)
- `--mod` — Demod (default: from `detect`) (choices: auto, manchester, biphase; default: auto)
- `--r0` — downlink - fixed bit length
- `--r1` — downlink - long leading reference
- `--r2` — downlink - leading zero
- `--r3` — downlink - 1 of 4 coding reference

```
examples:
  lf t55xx info
  lf t55xx info -p 11223344
  lf t55xx info -c 00083040
  lf t55xx info -c 6001805A --q5
```

#### `lf t55xx p1detect`

Probe for data on T55xx page 1 (the ISO11784/85 animal-tag trace block on many T5577s). Presence only, via Manchester/biphase - this fork has no FSK/PSK/NRZ demod, so pm3's trace-preamble match isn't ported; a hit here means page 1 answers cleanly, not that it decodes as ISO11784/85.

- `--r0` — downlink - fixed bit length
- `--r1` — downlink - long leading reference
- `--r2` — downlink - leading zero
- `--r3` — downlink - 1 of 4 coding reference

#### `lf t55xx protect`

Set the password-protect bit on a T55xx and write a new password.
WARNING: locks the tag - a wrong current password or a failed write here can leave it needing the new password to do anything else.

- `-p`, `--pwd` — current password, 4 hex bytes (omit if not yet protected)
- `-n`, `--new` — new password, 4 hex bytes (required)
- `--r0` — downlink - fixed bit length
- `--r1` — downlink - long leading reference
- `--r2` — downlink - leading zero
- `--r3` — downlink - 1 of 4 coding reference

```
examples:
  lf t55xx protect -n 01020304
  lf t55xx protect -p 11223344 -n 00000000
```

#### `lf t55xx read`

Read a T55xx block (Manchester) and dump the demodulated bitstream

- `-b`, `--block` (required)
- `--rf` — Bitrate divisor RF/n (default: from `detect`, else 32; em410x uses 64)
- `-p`, `--pwd` — Password, 4 hex bytes
- `--pg1` — Target page 1
- `--expect` — Verify: report whether this 32-bit word (4 hex bytes) is present
- `--raw` — Diagnostic: dump raw edge intervals (carrier cycles) instead of decoding
- `--adc` — Diagnostic: dump raw SAADC envelope amplitude (robust for dense data)
- `--regread` — Diagnostic: skip the addressed downlink, capture the regular-read stream
- `--mod` — Demod: manchester (SAADC amplitude, robust), biphase (firmware diphase_feed), or fsk (host envelope demod, ioProx/HID). auto = whatever `detect` found (else manchester). (choices: auto, manchester, biphase, fsk; default: auto)
- `-o`, `--override` — override safety check
- `--r0` — downlink - fixed bit length
- `--r1` — downlink - long leading reference
- `--r2` — downlink - leading zero
- `--r3` — downlink - 1 of 4 coding reference

#### `lf t55xx recoverpw`

Recover a mangled T55xx password (e.g. from a write interrupted mid-EEPROM-program) by probing bit-flips and bit-masked variants of a known/expected password, same three passes pm3 uses.
WARNING: like pm3's version, this sends password-gated frames repeatedly and may brick a non-password-protected chip.

- `-p`, `--pwd` — expected/original password (4 hex bytes, default 51243648 - pm3's own default) (default: 51243648)
- `-b`, `--block` — block to probe (default 7, the config block) (default: 7)
- `--r0` — downlink - fixed bit length
- `--r1` — downlink - long leading reference
- `--r2` — downlink - leading zero
- `--r3` — downlink - 1 of 4 coding reference

#### `lf t55xx restore`

Restore T55xx card page 0/1 blocks from a (bin/eml/json) dump file

- `-f`, `--file` — Specify a filename for dump file (required)
- `-p`, `--pwd` — password if target card has password set (4 hex bytes)

```
example:
  lf t55xx restore -f lf-t55xx-00148040-dump.bin
```

#### `lf t55xx view`

Print a T55xx dump file (bin/eml/json)

- `-f`, `--file` — Specify a filename for dump file (required)

#### `lf t55xx wipe`

Wipe a T55xx: default config to block 0, zeros to blocks 1-7

- `-c`, `--cfg` — Override config block 0 (4 hex bytes)
- `-p`, `--pwd` — Current password, 4 hex bytes (to auth the wipe)
- `--q5` — Target Q5/T5555 (config 0x6001F004)
- `--extended` — Also zero block 3 page 1 (extended-mode config)
- `--r0` — downlink - fixed bit length
- `--r1` — downlink - long leading reference
- `--r2` — downlink - leading zero
- `--r3` — downlink - 1 of 4 coding reference

#### `lf t55xx write`

Write a raw 32-bit word to a T55xx block

- `-b`, `--block` — Block number (0-7 on page 0, 0-3 on page 1) (required)
- `-d`, `--data` — 32-bit data word, 4 hex bytes (required)
- `-p`, `--pwd` — Password, 4 hex bytes (password-protected write)
- `--pg1` — Target page 1
- `--r0` — downlink - fixed bit length
- `--r1` — downlink - long leading reference
- `--r2` — downlink - leading zero
- `--r3` — downlink - 1 of 4 coding reference

### `lf viking`

Viking commands

#### `lf viking econfig`

Set emulated Viking card id

- `-s`, `--slot` — Slot Index: [1, 2, 3, 4, 5, 6, 7, 8] Default: active slot (choices: 1, 2, 3, 4, 5, 6, 7, 8)
- `--id` — Viking tag id

#### `lf viking read`

Scan Viking tag and print id


#### `lf viking write`

Write Viking id to t55xx

- `--id` — Viking tag id (required)

### `lf xtal`

LF crystal ppm measurement / tag-emulation timing trim

#### `lf xtal measure`

Measure this device's crystal offset in ppm against this computer's clock. Longer runs are more accurate: ~5 min is rough (+/-2 ppm or so), 30 min (the default) is tight enough to be useful. By default the host clock's own drift is checked against NTP at the start and end of the run and corrected for; pass --no-ntp to skip that (e.g. no network) and get the raw, host-relative figure instead.

- `--minutes` — measurement duration (default 30) (choices: 5, 15, 30, 60; default: 30)
- `--interval` — seconds between samples, max 120 (default 5) (default: 5.0)
- `--no-ntp` — skip the NTP host-clock check, report the raw host-relative ppm
- `--ntp-server` — NTP server for the host-clock check (default time.cloudflare.com) (default: time.cloudflare.com)

#### `lf xtal trim`

Show, set, or clear the stored LF tag-emulation timing trim. Applied to every LF emulation protocol's PWM step duration: output duration is scaled by (1 + trim/1e7). Positive lengthens (slows), negative shortens (speeds). 0 = no correction.

- `--set` — set the trim, in tenths of a ppm (e.g. 15 = +1.5 ppm)
- `--clear` — reset the trim to 0

## `rem`

Timestamped comment

- `comment` — Your comment

## `script`

Lua and Python scripting

### `script list`

List available Lua and Python scripts


### `script run`

Execute a trusted local Lua or Python script (not sandboxed)

- `filename` — Bundled name or explicit script path (required)
- `params` — Arguments passed to the script

## `standalone`

Host-less standalone modes

### `standalone acr122u`

Result data for the acr122u mode

#### `standalone acr122u clear-result`

Clear acr122u result buffer


#### `standalone acr122u get-result`

Read acr122u result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone authtrace`

Result data for the authtrace mode

#### `standalone authtrace clear-result`

Clear authtrace result buffer


#### `standalone authtrace get-result`

Read authtrace result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone autoclone`

Result data for the autoclone mode

#### `standalone autoclone clear-result`

Clear autoclone result buffer


#### `standalone autoclone get-result`

Read autoclone result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone clear-result`

Clear standalone result buffer


### `standalone config`

Read or write mode-specific config

- `mode` — target mode name (required)
- `--block` — [authtrace] target block (0-255)
- `--key-type` — [authtrace] MIFARE key type (choices: A, B)
- `--key` — [authtrace] 12-hex-char sector key (e.g. FFFFFFFFFFFF)
- `--timeout` — [authtrace] tag-poll timeout in ms (100-30000); [hf14a-tap-sniff] capture duration in ms (100-30000); [relay] WTX ms (500-10000)
- `--min-level` — [nfc-canary] ignore windows that never get this deep (choices: field, poll, select, engage)
- `--cooldown` — [nfc-canary] quiet seconds before a window closes (1-255)
- `--ble` — [nfc-canary] which BLE notifications to send (choices: off, alert, end, both)
- `--read-blocks` — [read-replay] also read MFC data blocks with the default key (choices: on, off)
- `--also-slot` — [autoclone] also clone the source into the active slot (choices: on, off)
- `--sectors` — [dict-check] number of sectors to test (1-16)
- `--port` — [usb-net] TCP port (1-65535, default 18888)
- `--gateway` — [usb-net] DHCP offers the CU as default gateway (default off) (choices: on, off)
- `--auto` — [usb-net/usb-msc] keep it on whenever USB is attached, beside any other mode (choices: on, off)
- `--class` — [usb-net] host class: ecm (Linux, macOS), rndis (Windows), default = build default (choices: ecm, rndis, default)
- `--channel` — [zigbee] 802.15.4 channel 11-26, or 0 to hop over all (default 11); [esb] MHz offset from 2400, 0-100, or 255 to hop over the whole range (default 5)
- `--channels` — [zigbee] hop only over these channels, e.g. "15,20,25" or "15,20-23" (11-26) -- instead of --channel 0's full 11-26 sweep
- `--dwell` — [zigbee/esb] hop dwell per channel in ms (50-60000, default 500)
- `--address` — [esb] 10-hex-char known address, base-first as a capture shows it (e.g. a paired Logitech Unifying receiver's address)
- `--bitrate` — [esb] PHY bitrate (default 2m) (choices: 1m, 2m)
- `--prefix-lo` — [esb-promisc] low end of the device-ID guess range (0-255, default 0)
- `--prefix-hi` — [esb-promisc] high end of the device-ID guess range, inclusive (0-255, default 7)
- `--hop` — [esb-promisc] sweep the Unifying channel set instead of one fixed channel (choices: on, off)
- `--strict` — [esb-promisc] only log Unifying frames with a valid vendor checksum (choices: on, off)
- `--start` — [spectrum] sweep start MHz (2400-2483, default 2400)
- `--end` — [spectrum] sweep end MHz, inclusive (2400-2483, default 2483)
- `--repeat` — [spectrum] ED samples per point, peak-hold (1-32, default 1); raises the odds of catching an intermittent/bursty emitter at the cost of a slower sweep

### `standalone decode`

Decode saved standalone results offline

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)
- `path` — a <mode>.bin file or a folder of them (default: the mounted CHAMDATA drive)
- `--mode` — mode for a file not named <mode>.bin

### `standalone dict-check`

Result data for the dict-check mode

#### `standalone dict-check clear-result`

Clear dict-check result buffer


#### `standalone dict-check get-result`

Read dict-check result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone disarm`

Disarm standalone mode and save results


### `standalone emul-trace`

Result data for the emul-trace mode

#### `standalone emul-trace clear-result`

Clear emul-trace result buffer


#### `standalone emul-trace get-result`

Read emul-trace result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone esb`

Result data for the esb mode

#### `standalone esb clear-result`

Clear esb result buffer


#### `standalone esb get-result`

Read esb result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone esb-enum`

Enumerate a Unifying dongle by pinging prefixes (ACK = device)

- `--base` — 4-byte dongle base address (8 hex chars) (required)
- `--prefix-lo` — first prefix to probe (default 0x00)
- `--prefix-hi` — last prefix to probe, inclusive (default 0xFF) (default: 255)
- `--bitrate` — PHY bitrate (default 2m) (choices: 1m, 2m; default: 2m)
- `--timeout` — seconds to wait for the sweep (default 60) (default: 60)

### `standalone esb-enum`

Result data for the esb-enum mode

#### `standalone esb-enum clear-result`

Clear esb-enum result buffer


#### `standalone esb-enum get-result`

Read esb-enum result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone esb-inject`

Build and inject Unifying keystrokes for a string

- `--addr` — target 10-hex-char address, base-first as a capture shows it (required)
- `--key` — 16-byte device key (hex) (required)
- `--text` — text to type (required)
- `--layout` — keyboard layout (default us) (choices: us, dk; default: us)
- `--counter` — start AES counter (at/ahead of the receiver; default 0)
- `--bitrate` — PHY bitrate (default 2m) (choices: 1m, 2m; default: 2m)
- `--gap` — per-frame gap in ms (default 8) (default: 8)
- `--repeat` — whole-job repeats (default 1) (default: 1)

### `standalone esb-inject`

Result data for the esb-inject mode

#### `standalone esb-inject clear-result`

Clear esb-inject result buffer


#### `standalone esb-inject get-result`

Read esb-inject result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone esb-pair`

Transmit a Unifying pairing handshake (key-recovery test source)

- `--device-addr` — assigned device RF address, 10 hex chars (default random)
- `--name` — device name (default CU-TEST) (default: CU-TEST)
- `--repeat` — retransmit the handshake N times so capture catches it (default 5) (default: 5)
- `--bitrate` — PHY bitrate (default 2m) (choices: 1m, 2m; default: 2m)

### `standalone esb-promisc`

Result data for the esb-promisc mode

#### `standalone esb-promisc clear-result`

Clear esb-promisc result buffer


#### `standalone esb-promisc get-result`

Read esb-promisc result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone esb-prx`

Emulate a Unifying receiver: RX + decrypt keystrokes (test peer)

- `--addr` — address to listen on, 10 hex chars base-first (required)
- `--key` — 16-byte device key (hex), shared with the injector (required)
- `--channel` — fixed channel 0..100 (default 5); esb-inject sweeps, so any works (default: 5)
- `--hop` — hop the Unifying channel set instead of a fixed channel (choices: on, off; default: off)
- `--ack` — ACK received frames like a real receiver (needed to answer esb-enum) (choices: on, off; default: on)
- `--bitrate` — PHY bitrate (default 2m) (choices: 1m, 2m; default: 2m)

### `standalone esb-prx`

Result data for the esb-prx mode

#### `standalone esb-prx clear-result`

Clear esb-prx result buffer


#### `standalone esb-prx get-result`

Read esb-prx result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone gdb-gateway`

Result data for the gdb-gateway mode

#### `standalone gdb-gateway clear-result`

Clear gdb-gateway result buffer


#### `standalone gdb-gateway get-result`

Read gdb-gateway result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone get-result`

Read standalone result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone hf14a-tap-sniff`

Result data for the hf14a-tap-sniff mode

#### `standalone hf14a-tap-sniff clear-result`

Clear hf14a-tap-sniff result buffer


#### `standalone hf14a-tap-sniff get-result`

Read hf14a-tap-sniff result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone ls`

List standalone modes: built-in status and stored result data


### `standalone modes`

List standalone modes and build-time availability


### `standalone nfc-canary`

Result data for the nfc-canary mode

#### `standalone nfc-canary clear-result`

Clear nfc-canary result buffer


#### `standalone nfc-canary get-result`

Read nfc-canary result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone read-replay`

Result data for the read-replay mode

#### `standalone read-replay clear-result`

Clear read-replay result buffer


#### `standalone read-replay get-result`

Read read-replay result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone relay`

Result data for the relay mode

#### `standalone relay clear-result`

Clear relay result buffer


#### `standalone relay get-result`

Read relay result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone set-mode`

Set standalone mode

- `mode` — mode name (authtrace, emul-trace, relay, slot-cycle, autoclone, read-replay, dict-check, hf14a-tap-sniff, disabled) (required)
- `--opt-in` — set HOST_OPTED_IN flag (required for autoclone and read-replay)
- `--quiet-buzzer`
- `--quiet-led`

### `standalone slot-cycle`

Result data for the slot-cycle mode

#### `standalone slot-cycle clear-result`

Clear slot-cycle result buffer


#### `standalone slot-cycle get-result`

Read slot-cycle result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone spectrum`

Result data for the spectrum mode

#### `standalone spectrum clear-result`

Clear spectrum result buffer


#### `standalone spectrum get-result`

Read spectrum result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

#### `standalone spectrum plot`

Plot the last 2.4 GHz ISM sweep (matplotlib). Run `standalone trigger` first to capture one; this only reads/plots the result.

- `-o`, `--out` — save to a file instead of opening an interactive window
- `--raw` — print raw values instead of plotting

#### `standalone spectrum waterfall`

Live frequency-vs-time waterfall: repeatedly fires sweeps (like calling `standalone trigger` + `spectrum plot` in a loop) and scrolls them into a heatmap, newest row on top. Needs the mode already armed. Close the window or Ctrl+C to stop.

- `--rows` — sweep history kept on screen (default 60) (default: 60)
- `--max-sweeps` — stop after N sweeps instead of running until closed/interrupted (default: unlimited live, 30 when saving with --out)
- `--sweep-timeout` — seconds to wait for each sweep to finish before giving up (default 30; raise this if `standalone config spectrum --repeat` is set high -- more repeats means a slower sweep) (default: 30.0)
- `-o`, `--out` — save the session as an animated GIF instead of a live window
- `--vmax` — pin the color scale's top to this raw EDSAMPLE value instead of autoscaling to the loudest point seen so far. Real readings rarely get near the 0-255 theoretical ceiling -- a quiet room is often single digits -- so autoscale (the default) is what keeps weak signals visible instead of washed out to near-black.

### `standalone status`

Show standalone subsystem state

- `-p`, `--plain` — flat key=value lines instead of the boxed dashboard

### `standalone trigger`

Trigger active standalone mode


### `standalone u2f`

Result data for the u2f mode

#### `standalone u2f clear-result`

Clear u2f result buffer


#### `standalone u2f get-result`

Read u2f result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone usb-msc`

Result data for the usb-msc mode

#### `standalone usb-msc clear-result`

Clear usb-msc result buffer


#### `standalone usb-msc get-result`

Read usb-msc result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone usb-net`

Result data for the usb-net mode

#### `standalone usb-net clear-result`

Clear usb-net result buffer


#### `standalone usb-net get-result`

Read usb-net result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone zb-leave`

Transmit a NWK-secured Leave to force a Zigbee device to re-pair

- `--key` — 16-byte network key (hex) (required)
- `--target` — target device short address (4 hex chars) (required)
- `--channel` — Zigbee channel 11..26 (required)
- `--dst-pan` — PAN id (4 hex chars) (required)
- `--src-ieee` — spoofed source (coordinator) IEEE, 16 hex chars (required)
- `--src` — spoofed source short address (default 0000 = coordinator) (default: 0000)
- `--counter` — NWK frame counter, ahead of the target (default 1) (default: 1)
- `--key-seq` — network key sequence (default 0)
- `--repeat` — retransmit N times (default 3) (default: 3)
- `--no-rejoin` — leave without the rejoin flag

### `standalone zb-tx`

Result data for the zb-tx mode

#### `standalone zb-tx clear-result`

Clear zb-tx result buffer


#### `standalone zb-tx get-result`

Read zb-tx result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

### `standalone zigbee`

Result data for the zigbee mode

#### `standalone zigbee clear-result`

Clear zigbee result buffer


#### `standalone zigbee devices`

Device inventory per PAN from cleartext MAC/NWK headers: short addresses, any IEEE addresses seen, frame counts and LQI (raw, uncompensated).

- `-t`, `--time` — capture duration in seconds (default 30) (default: 30)

#### `standalone zigbee dump`

Print each captured frame decoded (MAC, beacon, NWK) plus hex. NWK payloads stay opaque unless you give the network key of your own network with -k.

- `-k`, `--key` — 16-byte NWK key (32 hex chars) to decrypt NWK payloads (AES-CCM*, MIC-32). If omitted, the well-known Zigbee HA/ZLL default key is tried automatically.
- `--no-default-key` — don't fall back to the well-known default/ZLL keys when -k is not given or fails (these are key-transport keys, not real network keys -- a MIC-ok hit here means the device non-compliantly reused one as its actual NWK key)
- `-t`, `--time` — capture duration in seconds (default 10) (default: 10)

#### `standalone zigbee get-result`

Read zigbee result buffer

- `-f`, `--file` — write output to file instead of stdout
- `--raw` — dump raw bytes (no parsing)
- `--json` — emit parsed sessions as JSON
- `--dump` — dump every frame in each session
- `--pm3` — write each session as a Proxmark3 .trace (<prefix>-NN.trace)
- `--pairing` — [esb] derive the Unifying AES link key from captured pairing frames
- `--key` — [esb] 16-byte device key (hex) to decrypt captured keyboard frames to text
- `--layout` — [esb] keyboard layout for --key decryption (default us) (choices: us, dk; default: us)

#### `standalone zigbee hunt`

Scan all channels (11-26) for activity -- rx frame counts and energy-detect peaks -- rank them, and optionally lock the mode onto the result. --lock locks a single channel (--rank N picks the Nth busiest, default 1 = busiest); --lock-top N instead hops only over the N busiest channels (less dwell time per channel than a single lock, but covers more than one). --lock-top acts on its own; it does not need --lock.

Requires zigbee already armed and hopping: `standalone config zigbee --channel 0` (or --channels) then `standalone trigger`.

- `-t`, `--time` — scan duration in seconds (default 120) (default: 120)
- `--lock` — after scanning, reconfigure the armed mode onto the ranked channel(s)
- `--rank` — with --lock, lock onto the Nth busiest channel (default 1 = busiest) (default: 1)
- `--lock-top` — hop only over the N busiest channels instead of locking a single one (acts on its own, no --lock needed)

#### `standalone zigbee scan`

Passively list Zigbee networks seen in beacons and traffic, per channel. Arm the mode with channel 0 (hop) to cover 11-26: `standalone config zigbee --channel 0`.

- `-t`, `--time` — capture duration in seconds (default 30) (default: 30)

