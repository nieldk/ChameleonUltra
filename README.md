# Phreakbyte

**Phreakbyte edition** is an independent firmware and tooling distribution for the
ChameleonUltra hardware, focused on fast, frictionless flashing and iteration.

<img width="694" height="295" alt="image" src="https://github.com/user-attachments/assets/c4db8cef-7880-4977-af05-9684e142649f" />

It is a standalone project with its own roadmap. It is derived from
[RfidResearchGroup/ChameleonUltra](https://github.com/RfidResearchGroup/ChameleonUltra)
and remains GPLv3. See [Credits and license](#credits-and-license).

- **Maintainer:** [nieldk](https://github.com/nieldk) at [sec1.dk](https://sec1.dk)
- **Hardware:** ChameleonUltra / ChameleonLite (unmodified)

![overview](docs/images/ultra-overview.png)

## Legal / responsible use

This firmware emulates and analyzes contactless card protocols (MIFARE
Classic/Plus, MIFARE DESFire, and others) for security research, interoperability
testing, and development purposes. It is intended for use on **cards and systems
you own or are explicitly authorized to test**.

Using this hardware or firmware to access, clone, or interfere with payment
systems, transit systems, access-control systems, or any other card or system
you do not own and are not authorized to test is illegal in most jurisdictions
and is not an authorized or supported use of this project. The maintainer and
contributors accept no responsibility for misuse.

If you're doing authorized security research or a pentest engagement, keep your
scope/authorization documentation on hand.

## Why Phreakbyte

The stock firmware ships a signed Nordic Secure DFU bootloader, so every update
means `nrfutil`, signed packages, and driver handling. Phreakbyte replaces that
with its own bootloader: a GDB server over USB next to serial DFU. Day-to-day
updates become `load` in gdb, with no SWD probe. That is the whole point:
shorter build-flash-test loops.

## What is different from stock

- **GDB bootloader.** Hold **A** while plugging in USB, then `load`, `dump`,
  `x` and `disassemble` from gdb. Nothing is write-protected. See
  [`docs/flashing-and-bootloader.md`](docs/flashing-and-bootloader.md).
- **UF2 flasher drive.** `hw flasher`, then copy an app or bootloader `.uf2`.
- **Multi-image DFU flashing.** Combined images can be pushed in a single pass.
- **Stock-compatible.** The bootloader lives at the stock address and speaks
  the stock serial/BLE DFU, so stock firmware installs straight
  through it — no bootloader swap. See
  [`firmware/tools/RECOVERY_BUILD.md`](firmware/tools/RECOVERY_BUILD.md).
- **Native cross-platform BLE.** The desktop CLI connects over BLE (Nordic UART)
  as well as USB.

The RFID/NFC research feature set and the client protocol are carried forward,
so existing tooling such as ChameleonUltraGUI continues to work.

## Install

**Prebuilt app (quickest, once the bootloader is installed):** download
`ultra-application.hex` (or `lite-application.hex`) from the
[Releases page](https://github.com/nieldk/ChameleonUltra/releases) and run
`hw flash <file>` in the CLI.

**Build from source:** full walkthrough, including the first-time bootloader
install, in
[`firmware/tools/BOOTLOADER_INSTALL.md`](firmware/tools/BOOTLOADER_INSTALL.md).
In short:

```
git submodule update --init   # tiny-crypto-c; build fails without it
cd firmware
./build.sh
./flash-dfu-app.sh
```

Or hold **A**, plug USB, and `load` from gdb. `flash-dfu-full.sh` flashes
SoftDevice, bootloader and app over serial DFU.

Standalone modes are excluded by default to shrink the image; opt in to the
ones you want. Copy
[`firmware/standalone_modes.mk.sample`](firmware/standalone_modes.mk.sample)
to `firmware/standalone_modes.mk` (gitignored) and edit it for a setting
that persists across builds, or override just one build with an env var
prefix, e.g. `STANDALONE_AUTOCLONE=1 ./build.sh`. See
[`CONTRIBUTING STANDALONE.md`](firmware/application/src/standalone_modes/CONTRIBUTING%20STANDALONE.md#3-add-to-the-makefile).

## Revert to stock

You don't need to change the bootloader to run stock firmware — this fork's
bootloader is a superset of the stock one. Just flash the stock **app** through
it: enter serial DFU (hold button B, plug USB) and push the upstream app zip
with `nrfutil` or any stock DFU flasher. Full steps in
[`firmware/tools/RECOVERY_BUILD.md`](firmware/tools/RECOVERY_BUILD.md).

Details and the recovery-image build are documented in
[`firmware/tools/RECOVERY_BUILD.md`](firmware/tools/RECOVERY_BUILD.md).

## Client

The Python CLI lives in `software/script`.

```
cd software/script
python3 -m pip install -r requirements.txt
python3 chameleon_cli_main.py
```

Connect over USB or BLE from the `hw connect` command. Run `hw info` to see
the running firmware and build.

Run `script list` to see bundled Lua and Python scripts. The
[scripting guide](docs/scripting.md) includes examples that work offline.

## Versioning

Device version is derived at build time from `git describe` against `v*.*` tags
(`firmware/Makefile.defs`). Releases are tagged `vMAJOR.MINOR`, and `hw info`
reports the tag plus the short commit.

## Commands

A complete list and arguments for all CLI commands in this fork.
[`docs/command.md`](docs/command.md).

## Credits and license

Phreakbyte is built on the work of the
[RfidResearchGroup ChameleonUltra](https://github.com/RfidResearchGroup/ChameleonUltra)
project and its contributors. Thanks to Iceman and the RRG team. The detachment
into a standalone project was made with their knowledge.

### Logitech Unifying / ESB research

The Logitech Unifying and ESB tooling in Phreakbyte builds directly on the work
of **Marcus Mengs ([mame82](https://github.com/mame82))**, who discovered the
Unifying wireless vulnerabilities (CVE-2019-13052, -13053, -13054, -13055) and
wrote [LOGITacker](https://github.com/mame82/LOGITacker) and munifying. The
pairing key derivation, encrypted-keyboard decryption, and HID keymap are ported
from LOGITacker, and parts of this work were done in close collaboration with
Marcus. Earlier foundations it rests on: Bastille Research's MouseJack
(Marc Newlin) and KeyKeriki (Thorsten Schröder and Max Moser).

This project is licensed under the **GNU General Public License v3.0**. Upstream
copyright notices and `AUTHORS.md` are preserved. See [`LICENSE`](LICENSE).
