# Flashing & the UF2 bootloader

This fork uses a single composite bootloader at `0xF3000` (UF2/MSC + CDC serial
DFU). Understanding what the UF2 path can and cannot write is essential —
flashing the wrong image over UF2 will brick the device to an SWD-only state.

## Flash map

```
0x00000 - 0x27000   SoftDevice (S140)
0x27000 - 0xB0000   Application     <- UF2 writes only [0x27000, 0xF3000)
0xB0000 - 0xBF000   Bootloader staging (hw bl push)
0xBF000 - 0xC7000   Debug log ring (see debug-log.md)
0xC7000 - 0xF3000   FDS
0xF3000 - 0xFE000   Bootloader (44 KB)
0xFE000 - 0xFF000   MBR params
0xFF000 - 0x100000  Bootloader / DFU settings
```

## The UF2 write window

The UF2 transport (`firmware/bootloader/src/nrf_dfu_uf2.c`,
`uf2_ghostfat.h`) hard-guards writes to the application region only:

```c
#define UF2_FLASH_APP_START 0x00027000UL
#define UF2_FLASH_APP_END   0x000F3000UL
// uf2_flash_write() rejects any block outside [START, END)
```

Consequences:

* **`*-application.uf2` is safe.** It is built from `application.hex` and lands
  entirely inside the app region.
* **`*-fullimage.uf2` must NOT be dragged onto the UF2 drive.** It contains the
  SoftDevice, bootloader and settings page, all outside the write window. Those
  blocks are dropped while the app blocks land, leaving an inconsistent state
  that won't boot — recoverable only over SWD. `fullimage.uf2` is for SWD use.
* The **DFU settings page (`0xFF000`) can never be written over UF2.** Anything
  that must live there cannot be delivered by the UF2 drive.

## Normal flashing (application)

```bash
git submodule update --init   # once per clone: tiny-crypto-c (DESFire DES/3DES)
cd firmware
./build.sh
./flash-uf2-app.sh      # hold A, plug USB to enter UF2 mode; copies *-application.uf2
```

`flash-uf2-app.sh` waits for the `CHAMELEON` UF2 drive, copies the application
UF2, and the device resets into the new application.

`build.sh`'s closing message says whether this build actually needs the SD+BL
stage reflashed or just the app: it fingerprints the bootloader's source
inputs (`bootloader/`, `common/`, `nrf52_sdk/`, `Makefile.defs`) and compares
against the last build on this machine (cached in `firmware/.bootloader_hash`,
gitignored). It cannot see what is actually flashed on the device, so the
first build after cloning, or after deleting that cache file, always says
"changed".

## Serial drop during `hw flash` (Linux, Windows)

`hw flash` over the USB DFU port (VID:PID `1915:521f`) can drop the serial
port early in the upload. It happens on Windows and Linux alike, so it is
not specific to ModemManager. The CLI restarts the upload once by itself and
that has always been enough; nothing was committed to the device before the
drop. On Linux, ModemManager probing the new `ttyACM` port is one possible
cause. To check:

```bash
journalctl -u ModemManager --since "-2min" | grep -i ttyACM
```

If the DFU port is listed, tell ModemManager to ignore the device. A ready-made
rule ships at `software/script/udev-rules/77-chameleon-dfu.rules`:

```bash
sudo cp software/script/udev-rules/77-chameleon-dfu.rules /etc/udev/rules.d/
sudo udevadm control --reload && sudo udevadm trigger
```

The tag is scoped to the USB device (`SUBSYSTEM=="usb"`), not only the tty
port -- ModemManager ignores the device by its USB identity, not its serial
node.

The rule needs root and is optional: `hw flash` restarts the upload once by
itself when the port drops.

## Flashing SoftDevice / bootloader

These are outside the UF2 window, so use one of:

* **SWD** — the `flash_stlink` make target (OpenOCD + ST-Link) or `nrfjprog`,
  flashing `fullimage.hex` / the merged hex.
* **Serial / CDC DFU** — `./flash-dfu-sdbl.sh` (the SD+BL DFU zip). ONLY for the
  first install, to put this bootloader on a stock device. Not for updates; use
  `hw bl push [-y] bootloader.hex` (below).

## Recovering an SWD-only device

If a bad `fullimage.uf2` (or an interrupted BL flash) left the device
unresponsive, reflash a known-good image over SWD (`flash_stlink` /
`nrfjprog`), or flash the stock app through the existing bootloader (
`RECOVERY_ZIP=…`). After recovery the normal application-UF2 path works again.

## Downgrade prevention

This fork **does not enforce firmware downgrade prevention**:

* `NRF_DFU_APP_DOWNGRADE_PREVENTION = 0` in the bootloader `sdk_config.h`, so
  `fw_version_ok()` accepts any application/SoftDevice version.
* The bootloader branch of `fw_version_ok()`
  (`nrf52_sdk/.../nrf_dfu_ver_validation.c`) is patched to return `true`
  unconditionally, so an equal or older bootloader is accepted — re-flashing
  the same build works; stock firmware installs through the bootloader.

Because of this, the `bootloader_version` value carries no monotonic
constraint here; it is free to use as the `hw blver` display value (see
[versioning.md](versioning.md)).

Still enforced (not downgrade checks): the hardware-version match, the
SoftDevice compatibility gate for SoftDevice-type updates, and the DFU package
signature (`NRF_DFU_REQUIRE_SIGNED_APP_UPDATE = 1`). Packages must be signed
with the fork's DFU key.

## Image verification (app and bootloader must match)

Every app build carries a 64-byte identity block (`app_info_t`, `firmware/common/fw_ident.h`) at `0x27200`, right after the vector table. `build.sh` stamps the image size and CRC32 into it (`tools/fwident.py stamp`) and then verifies both images for the target device.

The bootloader re-checks what actually landed in flash before it marks the app valid, on both the UF2 drive and the raw `hw flash` path:

| Check | Rejects |
|---|---|
| vector table | a bootloader, blank or wrongly linked image |
| identity block or device name | an image that is neither Phreakbyte nor RRG/stock |
| device | an Ultra image on a Lite and the reverse |
| bootloader compatibility | an app that needs a newer bootloader layout/feature |
| stamped size and CRC32 | truncated, partial or corrupted copies |

Images without an identity block (RRG releases, stock, Phreakbyte builds from before this change) are recognised by the device name every RRG release since v1.0 builds into both app and bootloader (`DEVICE_NAME_STR`, `ChameleonUltra` or `ChameleonLite`, from `common/hw_connect.c`). They are accepted for the matching board only; the stamped size/CRC check does not apply to them. An image with neither is refused.

A UF2 rejection shows up as `FAIL.TXT` (reason `VERIFY`). The old app is invalidated before the first block is written, so an interrupted copy stays in DFU instead of booting half an image.

`hw flash` (raw `.hex`/`.bin` and the images in a `.zip`) and `hw bl push` run the same checks on the host first, against the connected board's model. The running app repeats the bootloader checks before it writes `0xF3000`: a Phreakbyte identity block (layout >= 2) is checked in full (device, features the app needs), any other bootloader must carry this board's device name.

`--force` on `hw flash` and `hw bl push` flashes an image that fails the identity checks (unknown image, wrong device). The vector table and CRC32 are still checked. On the raw paths the device skips its own identity check too (commit magic `RAWF`). The UF2 drive has no override.

Downgrading to the stock/RRG bootloader needs no flag: `hw bl push stock-bootloader.hex`. The push notes that it was identified by device name. After the downgrade the bootloader no longer verifies app images.

Check a file by hand: `python3 firmware/tools/fwident.py verify FILE [--device ultra|lite]` (`.hex`, `.bin`, `.uf2`).

## Updating the bootloader from the app (`hw bl push`)

Secure DFU rejects a bootloader image on units that still run an older UF2
bootloader (`VerificationFailed`). The application can replace the bootloader
itself, without DFU:

1. Flash a current application through the UF2 drive (works on any unit).
2. `hw bl push [-y] bootloader.hex` (`-y` skips the confirmation; or a raw `.bin` linked for 0xF3000; UICR records in a hex are ignored).

The app erases and fills the staging area (0xB0000-0xBF000) and checks the
CRC32 and the vector table. It then writes 0xF3000 directly with the NVMC,
converts UICR (NRFFW/REGOUT0) and resets. The MBR is not involved, so this works
on units whose bootloader was never MBR-registered. There is no journaling: a
power loss during the write bricks the device (SWD-only recovery). The
application is limited to 0x27000-0xB0000 (560 KB).

## Forcing bootloader entry

The bootloader can be reached whatever state the application is in:

* **Hung or crashed app** - just before starting the app, the bootloader
  starts the watchdog (10 s, runs in sleep; the app already feeds it from its
  first instruction). If the app hangs, even before it starts its own watchdog,
  the device resets, the bootloader sees the watchdog reset and enters UF2 +
  CDC DFU mode as if BUTTON_2 were held. It stays for the 30 s DFU inactivity
  timeout, then starts the app again, so a hanging app cycles between a short
  flashable window and the hang. `hw flash application.hex --no-enter` works in
  that window.
* **Button** - hold BUTTON_2 (A) while plugging in USB, or at any reset with USB
  connected: UF2 + CDC DFU mode. Without USB the button is ignored.
  With the watchdog above, a hung app resets within 10 s, so the next reset
  picks up the button.
* **Invalid app** - an interrupted or failed raw/UF2 flash leaves the app
  marked invalid, so the bootloader stays in DFU mode.

The watchdog timeout is locked once started, so it is also the app's runtime
timeout. A watchdog reset in normal use now shows up as a DFU window instead of
a silent restart. A fast crash loop (app resets itself immediately, no hang)
is not detected; hold BUTTON_2 for that.

