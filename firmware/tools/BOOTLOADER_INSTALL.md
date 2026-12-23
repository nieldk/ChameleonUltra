# Installing the Phreakbyte bootloader on ChameleonUltra

A practical guide to building and flashing the bootloader from
[`github.com/nieldk/ChameleonUltra`](https://github.com/nieldk/ChameleonUltra)
onto a stock ChameleonUltra or Lite.

**No SWD required for install or for going back to stock.** The stock serial
DFU flashes the SoftDevice and bootloader over USB. Keep an SWD probe in mind
if you later rewrite the MBR or bootloader from gdb: a power cut there needs it.

**Buttons (held while plugging in USB):** **A** starts the GDB server, **B**
serial DFU. Without USB power the buttons are ignored.

---

## Prerequisites

Hardware: a ChameleonUltra or Lite, and a USB-C cable. A computer running Linux
or macOS (Windows via WSL). No programmer or SWD adapter.

Software — ARM toolchain, Python, git:

Download the arm toolchain from [Arm toolchain official releases](https://gitlab.arm.com/tooling/gnu-toolchains-for-arm)

Follow instructions on [Installing Arm tool-chain](https://learn.arm.com/install-guides/gcc/arm-gnu/) on how to install the tool-chain.

Your distros package manager version will likely build a bootloader that does not fit memory regions and you will encounter errors compiling!!!

**nRF Util (v7 or newer).** The build and flash scripts use the modern, modular
`nrfutil` — a standalone native binary, **not** the legacy `pip install nrfutil`
(v6.x), which lacks the commands used here. Download the `nrfutil` binary from
Nordic's [nRF Util page](https://www.nordicsemi.com/Products/Development-tools/nRF-Util),
put it on your `PATH`, then add the two plugins the scripts call:

```bash
nrfutil install nrf5sdk-tools   # build.sh:  pkg generate, settings generate
nrfutil install device          # flash-*.sh: nrfutil device program
```

**mergehex** is used by `build.sh` to merge the full-image hex. It ships in
Nordic's
[nRF Command Line Tools](https://www.nordicsemi.com/Products/Development-tools/nRF-Command-Line-Tools);
install it and put its `bin/` on your `PATH`. Nordic has
[deprecated](https://devzone.nordicsemi.com/f/nordic-q-a/119649) that package,
but the `mergehex` binary still works. If you can't or won't install it, the
standalone Python
[`mergehex.py`](https://github.com/nrfconnect/sdk-zephyr/blob/main/scripts/build/mergehex.py)
performs the same merge.

**Toolchain path.** `build.sh` reads the ARM toolchain location from
`firmware/nrf52_sdk/components/toolchain/gcc/Makefile.posix`. If `arm-none-eabi-gcc`
isn't on the default `/usr/bin/`, point it there, e.g.:

```bash
export GNU_INSTALL_ROOT=/Applications/ArmGNUToolchain/16.2.rel1/arm-none-eabi/bin/
export GNU_VERSION=16.2.rel1
export GNU_PREFIX=arm-none-eabi
```

(or edit `Makefile.posix`). Match `GNU_VERSION` to your installed toolchain.

**macOS notes.** To list USB devices natively, use `ioreg -p IOUSB` (no
install). `lsusb` isn't present by default; the `flash-*.sh` scripts call it,
so to run them unmodified install it with `brew install usbutils` (the older
`lsusb` formula is deprecated). On Apple Silicon,
`nrfutil nrf5sdk-tools` is an x86 binary and needs Rosetta
(`softwareupdate --install-rosetta`); note Rosetta is slated for removal in a
future macOS, so a native nrfutil will eventually be required.

Verify:

```bash
arm-none-eabi-gcc --version          # 10.x or newer
nrfutil --version                    # 7.0.0 or newer
nrfutil nrf5sdk-tools --help         # plugin present
nrfutil device --version             # plugin present
mergehex --version
```

---

## Step 1: clone this repository

```bash
git clone https://github.com/nieldk/ChameleonUltra.git
cd ChameleonUltra
git submodule update --init             # tiny-crypto-c (DESFire DES/3DES); build fails without it
```

> **Only updating the app on a device that already runs this bootloader?**
> Download `ultra-application.hex` (or `lite-application.hex`) from the
> [Releases page](https://github.com/nieldk/ChameleonUltra/releases) and
> `hw flash` it. The first install over stock still needs a build.

## Step 2: build

```bash
cd firmware
./build.sh                              # Ultra (default)
CURRENT_DEVICE_TYPE=lite ./build.sh     # Lite
```

Tail of a successful build:

```
==========================================================
Build complete.
  SD+BL      : objects/ultra-dfu-bl.zip
  App        : objects/ultra-dfu-app.zip
  Full image : objects/fullimage.hex
Update BL  : hw bl push [-y] objects/bootloader.hex
flash-dfu-sdbl.sh is ONLY for the first install over stock, never for updates.
==========================================================
```

Standalone modes are excluded by default to shrink the image; opt in to
the ones you want. Copy
[`../standalone_modes.mk.sample`](../standalone_modes.mk.sample) to
`../standalone_modes.mk` for a setting that persists across builds, or
override just one build with an env var prefix, e.g.
`STANDALONE_AUTOCLONE=1 ./build.sh`. See
[`CONTRIBUTING STANDALONE.md`](../application/src/standalone_modes/CONTRIBUTING%20STANDALONE.md#3-add-to-the-makefile).
A smaller app image is also the usual fix for serial-DFU stalling near
completion — see Troubleshooting below.

Artifacts land in `firmware/objects/` (Lite builds carry a `lite-` prefix):

| File                    | Purpose |
|-------------------------|---------|
| `ultra-dfu-sdbl.zip`    | First install over stock ONLY (`flash-dfu-sdbl.sh`). |
| `ultra-dfu-app.zip`     | App package (`flash-dfu-app.sh`, `hw flash`). |
| `ultra-dfu-full.zip`    | SD + BL + app (`flash-dfu-full.sh`). |
| `application.out`       | ELF with symbols, for gdb. |
| `bootloader.hex`        | Bootloader, for `hw bl push` or gdb. |
| `ultra-binaries.zip`    | Raw hex files. |
| `fullimage.hex`         | Merged SD + BL + app, for gdb or SWD. |
| `*.uf2`                 | Only for devices still on the old UF2 bootloader. |

---

## Step 3: enter serial DFU

`flash-dfu-sdbl.sh` (Step 4) does this **for you** via
`resource/tools/enter_dfu.py`, which talks to the running device over serial and
commands a reboot into DFU. The manual sequence is only the fallback:

1. **Unplug** the device.
2. Press and hold **B** (the side button).
3. **Plug in** USB while still holding **B**.
4. Hold ~2 seconds, then release.

In serial-DFU mode the device enumerates as `1915:521f` and LEDs 4 & 5 blink.

---

## Step 4: flash the bootloader (serial DFU)

> **First install only.** `./flash-dfu-sdbl.sh` is ONLY for putting this
> bootloader on a device that still has the stock one. Once it is installed,
> never run it again; update the app with `hw flash`, gdb or
> `flash-dfu-app.sh`, and the bootloader with `hw bl push [-y] bootloader.hex`
> (Step 7).

```bash
./flash-dfu-sdbl.sh
```

The script auto-detects Ultra vs Lite, enters DFU (auto, with the Step 3
fallback), waits for the serial-DFU device (`1915:521f`), and programs the
SoftDevice + bootloader with `nrfutil device program`:

```
=== Flashing bootloader (SD+BL) via serial DFU ===
Waiting for serial DFU device (1915:521f)...
<nrfutil transfer progress>
Done. Bootloader (GDB server + CDC serial DFU) installed at 0xF3000.
Flash the application with ./flash-dfu-app.sh or gdb load.
```

The bootloader fits the stock 44 KB region at `0xF3000`, so the stock
serial DFU accepts it directly — no two-stage, no SWD.

---

## Step 5: flash the application

```bash
./flash-dfu-app.sh                      # serial DFU
```

Or hold **A**, plug USB and use gdb:

```
arm-none-eabi-gdb objects/application.out
(gdb) target extended-remote /dev/ttyACM0
(gdb) load
(gdb) monitor reset
```

---

## Step 6: verify

Unplug and replug without holding a button: the device boots normally. Then
hold **A**, plug USB, connect gdb and run `monitor help`.

---

## Step 7: future updates

* **App:** `hw flash application.hex`, or gdb `load`.
* **Bootloader:** `hw bl push [-y] objects/bootloader.hex`, or gdb `load`.
* **SoftDevice:** gdb `load`, or `./flash-dfu-full.sh`.

The gdb command set is in
[`docs/flashing-and-bootloader.md`](../../docs/flashing-and-bootloader.md).

---

## Step 8: going back to stock firmware (no SWD)

You don't swap the bootloader — this fork's bootloader already speaks stock
serial DFU. Just flash the stock app through it:

```bash
# device unplugged: hold button B, plug USB -> enumerates as 1915:521f
nrfutil device program --firmware ~/Downloads/<stock-app>.zip --traits nordicDfu
```

The device reboots into stock firmware; you keep this bootloader.
Details in `firmware/tools/RECOVERY_BUILD.md`.

---

## Troubleshooting

**`nrfutil: command not found` / `unknown command nrf5sdk-tools`** — you need
the modern nrfutil (v7+) on `PATH` plus plugins. `nrfutil --version` must be
7.x; then `nrfutil install nrf5sdk-tools` and `nrfutil install device`. If it's
6.x or lower, `pip uninstall nrfutil` and install the standalone binary.

**`mergehex: command not found`** — install nRF Command Line Tools, add its
`bin/` to `PATH`, or use the Python `mergehex.py` (see Prerequisites).

**macOS: `lsusb: command not found` / `arm-none-eabi-gcc: command not found` /
Rosetta error from `nrf5sdk-tools`** (see the macOS and toolchain notes under
Prerequisites). The `flash-*.sh` helpers use `lsusb`: install `usbutils`.

**`Unknown CURRENT_DEVICE_TYPE`** — set `CURRENT_DEVICE_TYPE=ultra` or `=lite`
before `./build.sh` (default `ultra`).

**No `1915:521f` serial-DFU device** — auto-entry couldn't reach the device;
use the manual Step 3 sequence (LEDs 4 & 5 blink in DFU).

**No port after holding A:** confirm the bootloader flash finished and watch
`sudo dmesg -w` while replugging. The port is `1915:521f`.

**Serial DFU (`flash-dfu-app.sh`/`nrfutil device program`) stalls near 100%
and times out, app not updated** — seen on larger application images; the
bootloader's post-data validation does a single blocking CRC32 over the
whole received image before replying, so a bigger image means a longer
silent window, and some hosts give up first before the device responds.
Not yet confirmed as the actual cause, and not yet confirmed that trimming
the image fixes it — but it's the leading theory and worth trying: build
with some `STANDALONE_*` flags off (above) for a smaller image, or use gdb
`load` for that flash.

---

## Where to ask for help

- **Issues:** [github.com/nieldk/ChameleonUltra/issues](https://github.com/nieldk/ChameleonUltra/issues)
- **Design write-up:** [sec1.dk](https://sec1.dk)

---

## Acknowledgments

- **Nordic nRF5 SDK 17** — DFU framework and USBD class layer.
- **RfidResearchGroup ChameleonUltra** — upstream application and stock
  bootloader this fork modifies.
