# Phreakbyte ChameleonUltra Fork vs Proxmark3 (Iceman)

> **Use only on cards/systems you own or are authorized to test.** See
> [Legal / responsible use](../README.md#legal--responsible-use) in the
> top-level README.

The two devices overlap heavily on RFID auditing workflows but sit on
different RF architectures, so "parity" is stated per task as **Full**,
**Partial**, or **N/A** with the reason, not as a percentage. Where the
Phreakbyte fork matches Proxmark3 it is on **commands, workflows, and file
formats**, not on the raw-RF layer (see Bottom line).

| Feature / Capability | Phreakbyte ChameleonUltra Fork | Proxmark3 (Iceman) | Parity |
|---|---|---|---|
| **File interoperability** | PM3 `mfc v2`/`mfdes v1` JSON, `.eml`, `.dic`, `.key`, `.dfc`, `.dfcb`, `.trace` (import/export, no device needed). | Native, and a wider set (EMV JSON, `.mct`, iCESERE, etc.). | **Full for MFC/DESFire dumps + keys + traces.** PM3 supports more container types overall. |
| **Card identification (`hf 14a info`)** | Deep scan: UID/ATQA/SAK/ATS, SAK-based type guess, MIFARE Classic+PRNG detect, Gen1A/2/3 magic probes, "what to run next" recommendation. | `hf 14a info` identifies the tag and prints detected features/fingerprint. | **Full.** Comparable identify, plus guided next-step hints. |
| **MIFARE Classic recovery** | Full attack chain: check-keys, darkside, nested, hardnested, static-nested, autopwn (chains + resumes + dumps to slot/JSON). Emulation-side key capture via mfkey32/64. | Full recovery suite (darkside, nested, hardnested, staticnested, autopwn, sim+mfkey). | **Full.** Same algorithms, same workflow. |
| **MIFARE Classic magic cards** | Gen1A full backdoor suite (`hf mf c*`), no keys needed, plus Gen1A/Gen2 emulation and clone. Gen3 UID/block-0 write, permanent UID lock. Gen4-GTU full password-gated block/UID/password/config read-write. Gen4-GDM config and public-block get/set, wakeup auto-detect across gen1a/GDM-alt/WUPA styles. `identify_magic_gen` distinguishes all four generations. Hidden blocks, signature, UID-set, wipe, and config field-level flags not yet implemented. | Gen1A/Gen2/Gen3/Gen4 (ultimate magic / GTU and GDM) read, write, and config, including GDM hidden blocks and signature. | **Full for Gen1A–Gen4-GTU. Partial for Gen4-GDM:** core config/block read-write and all three wakeup styles are implemented. |
| **MIFARE Plus** | SL1 emulation on the same Classic core. SL0→SL3 personalization (`WritePerso`/`CommitPerso`), per-sector AES keys plus admin keys, SL0 gating enforced both ways. SL3: `AuthenticateFirst`/`AuthenticateNonFirst`, CMAC-verified AES-CBC `ReadBlock`/`WriteBlock`, `GetVersion`, keyed per-sector. Protocol cross-checked against RRG proxmark3's `mifare4.c`/`cmdhfmfp.c`. | Full SL0–SL3 including personalization, hardnested on SL1, non-first auth, and broader SL3 secure-messaging coverage. | **Full.** SL0-SL3.Hidden blocks, signature, and UID-set/wipe aren't implemented yet. |
| **DESFire** | EV1/EV2/EV3 emulation (DES/2TDEA/3TDEA/AES; slot types EV1/EV2/EV3 2K/4K/8K, built with `PROJECT_DESFIRE_EMULATION`; `hf des eload` picks the slot type from the credential's generation and storage), SDM, static-signature replay, key-version semantics, v6 credential format, PM3-compatible dump/keys. Reader-side: info, AID/file enumeration, key check, ISO 7816 auth, `auth-trace`. | Full read/enumerate/auth/key-dictionary, plus EV3 features (SDM/LRP, originality signatures). | **Full for EV1/EV2/EV3 read/enumerate/auth/key-dictionary and SDM.** The signature command replays a stored signature rather than generating a fresh one (that needs NXP's private key). LRP is not implemented. |
| **MIFARE Ultralight / NTAG** | Full read/write (pages, counters, signature, version), NDEF read/write, dump/eload/esave, UL-C key gen, PWD/PACK detection logging. | Full UL/NTAG suite plus tearoff/glitch attacks. | **Full.** Protocol/workflow full. |
| **Other HF protocols** | SEOS (eload/keys), ST25TA (NDEF read/write, access-rights config), EMV APDU scan/relay, ISO14443-4 (T=CL) raw/APDU passthrough, ISO14443-B (ATQB scan), ST25TB512-AT read (UID/block dump, Intertic transport-ticket decode) and emulation (`hf 14b eload`, verified against a real reader), ASK CTS256B/CTS512B C-ticket read (`hf 14b ctdump`; framing verified, SOF-less decode not yet validated against a real card). | Full, plus iCLASS/PICOPASS, FeliCa, Legic, Topaz, ISO15693, and more; wider ST25TB/SRx family support. | **Partial.** CU covers ST25TB512-AT and ASK CTS specifically, not the broader ST25TB/SRx family (ST25TB02K/04K, SRI512/SRI4K/SRT512); PM3 covers more HF families overall. |
| **ICAO 9303 eMRTD (ePassports)** | Reader-only, over the ISO14443-B physical layer: Basic Access Control (BAC) and PACE-ECDH-GM-AES-CMAC, secure-messaging file read (DG1 etc.) once a BAC/PACE session is open. Key derivation from the MRZ/CAN happens host-side; the device runs the APDU exchange. | `hf emrtd` — BAC, PACE, secure messaging, plus photo/data-group extraction and passive-auth signature checks. | **Partial.** Core BAC/PACE/secure-messaging session establishment matches; PM3's client-side data-group parsing and passive-authentication checks are more complete. |
| **FIDO U2F (CTAP1) authenticator** | Emulates a U2F token over NFC (ISO14443-4, AID `A0000006472F0001`): REGISTER/AUTHENTICATE with stateless, HMAC-derived per-site keys (no per-credential storage) and a provisionable attestation key/cert. Android/Chrome and PC/SC readers; CTAP2/FIDO2 (needed for iOS Safari) is out of scope. | No equivalent — PM3 is a reader/analysis tool, not an authenticator. | **N/A / CU advantage.** Not something PM3 does. |
| **Low Frequency (LF)** | 125 kHz (EM410x, HID Prox, ioProx, PAC, Viking, Jablotron, Paradox, Indala 64-bit PSK1, IDTECK: emulate; all but IDTECK also read; IDTECK write-to-T55xx only), Hitag2 (password mode and known-key crypto mode, both reader and emulation, on a reusable interactive LF engine so new "answer in time" protocols can reuse it), and 134.2 kHz FDX-B (read, write/clone to T55xx, emulate via `lf fdxb econfig`; emulation timing is host-tested only, not yet verified against a physical reader). Full T55xx toolset (detect/read/write/wipe/dump/restore/chk/bruteforce/config/protect/recoverpw, Manchester+biphase demod), PM3-compatible dumps, plus an `--envelope` password-oracle mode for `chk`/`bruteforce` that scores a password guess from the raw capture's envelope instead of requiring a clean bit decode. Passive LF sniff. | Full 125/134.2 kHz decode, raw modulation synthesis, T55xx, Hitag2 (incl. `lf hitag2 crack`), and a larger LF protocol set. | **Partial.** Common tags plus Hitag2 covered; PM3 decodes more protocols and synthesizes arbitrary LF waveforms. |
| **Raw RF capture & DSP** | Frame/bit-level HF capture via the MFRC522; some LF raw/`--adc` sampling. No HF raw-sample capture or arbitrary waveform synthesis. | FPGA + ADC: raw sample-level capture, sample-level sniffing, arbitrary modulation synthesis, antenna tuning. | **N/A** The Ultra's HF path is a MFRC522 reader IC (framing/decoded frames) plus the nRF52840 NFC peripheral for emulation: there is no ADC/FPGA to pull raw sample windows from. Sample-level RF work and ISO15693 (needs a different reader IC) are out of scope. |
| **Sniffing & relaying** | Passive (`hf 14a sniff --tap`) and active (`hf 14a sniff`) HF sniff via the MFRC522, exact-slot nonce tracking, PM3 `.trace` export/import. LF sniff. Live T=CL/EMV relay (`emv apdu`) and standalone `relay` mode with WTX handling. | Sample-level FPGA sniffing and interactive card/reader relay, incl. MIFARE Classic relay over a low-latency link. | **Full.** Frame-level HF sniffing via the MFRC522. |
| **Field portability & emulation** | 8 HF + 8 LF slots, host-less standalone modes (`authtrace`, `emul-trace`, `hf14a-tap-sniff`, `nfc-canary` reader-tripwire with BLE alerts, `relay`, `slot-cycle`, `autoclone`, `read-replay`, `dict-check`, `gdb_gateway` — turns the USB/BLE link into a full GDB remote-serial target for the CU itself, no SWD probe needed, `u2f`, `usb-net`, `acr122u` PC/SC-reader emulation over USB, `usb-msc` read-only data drive, `zigbee`, `spectrum`), plus a built-in logic analyser (`hw logic`) for the RC522 bus. All on a BLE 5.0, battery-powered, pocketable device. | Powerful but typically tethered; more limited standalone/emulation profile; no analogous self-debug (GDB-over-air) or logic-analyser tooling. | **CU advantage.** This is where the ChameleonUltra clearly wins. |
| **2.4 GHz / wireless extras** | Passive ESB/Nordic Unifying receive and offline keystroke/pairing-key analysis (MouseJack-style), passive 802.15.4/Zigbee channel scan, one-shot 2.4 GHz ISM spectrum sweep. Standalone modes, same device, same antenna path as the RFID work. | No equivalent — PM3 has no 2.4 GHz radio. | **N/A / CU advantage.** Outside PM3's scope entirely; it's an RFID/NFC reader, not a 2.4 GHz radio platform. |

## Bottom line

For **everyday RFID auditing**, cracking and cloning MIFARE Classic,
emulating and key-handling DESFire EV1/EV2 and MIFARE Plus, common LF tags,
protocol-level sniffing and relaying, and moving dumps and traces to/from a
Proxmark3, the Phreakbyte fork gives you **command, workflow, and
file-format parity** in a battery-powered, multi-slot, standalone pocket
device.

The real, unavoidable difference is the **RF front end**. Proxmark3 pairs an
FPGA with an ADC, so it can capture and synthesize raw RF at the sample
level. The ChameleonUltra
handles HF two ways: the nRF52840's built-in NFC peripheral for card
**emulation**, and a dedicated **MFRC522** reader IC for HF **read, write,
and sniffing** (passive and active), the MFRC522 is what the Ultra and
DevKit have and the Lite does not.

**ST25TB emulation is Ultra hardware only, not DevKit.** Both boards expose
the same `HF_ANT_SEL` net to switch the coil between reader and tag mode,
but the Ultra does it with a MOSFET and the DevKit with a mechanical relay.
ST25TB emulation's field-presence poll toggles that line roughly every
15ms while idle (every 200ms once a reader field is seen), continuously
for as long as emulation is armed -- a no-op on the MOSFET, but a
continuous mechanical actuation on the DevKit's relay (audible clicking,
and well past the switch count a relay is rated for under occasional,
not continuous, duty). There's no runtime signal to tell the two boards
apart -- they're electrically identical apart from that one component --
so `ENABLE_ST25TB_EMULATE` has no software gate for this; don't build it
for a relay-switched board.
