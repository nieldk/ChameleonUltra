# Flashing & the bootloader

This fork uses a single composite bootloader at `0xF3000` (CDC serial DFU +
GDB server).

## Flash map

```
0x00000 - 0x01000   MBR
0x01000 - 0x27000   SoftDevice (S140)
0x27000 - 0xB4000   Application
0xB4000 - 0xBF000   Bootloader staging (hw bl push)
0xBF000 - 0xC7000   Debug log ring (see debug-log.md), reused by hw flasher
0xC7000 - 0xF3000   FDS
0xF3000 - 0xFE000   Bootloader (44 KB)
0xFE000 - 0xFF000   MBR params
0xFF000 - 0x100000  Bootloader / DFU settings
```

## GDB server

Hold A and plug USB. The CDC port (1915:521f) then speaks GDB remote serial.
Use `arm-none-eabi-gdb` or `gdb-multiarch`; the port is `/dev/ttyACM0` on
Linux, `/dev/cu.usbmodem*` on macOS and `COMx` on Windows.

```
arm-none-eabi-gdb objects/application.out
(gdb) target extended-remote /dev/ttyACM0
(gdb) load
(gdb) compare-sections
(gdb) monitor reset
```

Connecting, reading, `set` and `dump` need no file. `load` and
`compare-sections` do: give it on the command line or with `file` (ELF or HEX).
`load app.hex` also flashes, without setting the file. Symbols need the ELF.

### Commands

| Command | Does |
|---|---|
| `load` / `load app.hex` | flash and mark the app valid |
| `compare-sections` | compare flash with the loaded file |
| `x/16wx 0x27000` | read memory |
| `dump binary memory out.bin 0x0 0x100000` | read all flash |
| `set *(unsigned*)0x20030000=1` | write RAM |
| `restore data.bin binary 0xd0000` | write flash (see below) |
| `x/8i main`, `disassemble /r Reset_Handler` | disassemble |
| `info mem` | memory map |
| `flash-erase` | **erase the whole chip, bootloader included** |
| `monitor help` / `reset` / `debug` | list, boot the app, boot it halted |
| `monitor uicr <addr> <value>` | rewrite a UICR word, reboot |

Without a file, `x/8i *(unsigned*)0xf3004 & ~1` disassembles the bootloader's
reset handler. The bootloader has no execution control (no breakpoints, step or
continue) and registers read as zero; see `monitor debug` below.

### Non-destructive check

With the `bootloader.out` of the flashed build loaded:

```
x/wx 0x10000100              # 0x00052840
x/wx 0x10001014              # 0x000f3000
x/wx 0x10001018              # 0x000fe000
compare-sections .text       # matched
dump binary memory a.bin 0x0 0x100000
```

### Writing

Nothing is write-protected: MBR, SoftDevice, bootloader, settings, FDS, RAM and
peripherals. There is no signature or identity check.

* MBR and bootloader writes are held in RAM and committed by a RAM routine when
  `load` finishes (or on `detach` / `monitor reset`), then the device resets and
  gdb loses the link. A power cut during the commit needs SWD to recover.
* GDB refuses `set` and `restore` into flash while it uses the memory map. Run
  `set remote memory-map-packet off` before `target` to allow them. Pages are
  erased and rewritten as needed. Do not use `load` in this mode.
* `set` can only program UICR (bits 1 to 0); use `monitor uicr` to set bits.
* Loading the app invalidates it first, so an interrupted `load` stays in DFU.
* The server never times out. `monitor reset` boots the app.

## Repairing UICR (`monitor uicr`)

```
(gdb) dump binary memory uicr.bin 0x10001000 0x10002000     # backup first
(gdb) x/wx 0x10001014
(gdb) monitor uicr 0x10001014 0x000f3000
```

| Address | Word | Expected |
|---|---|---|
| `0x10001014` | bootloader address | `0x000f3000` |
| `0x10001018` | MBR params page | `0x000fe000` |
| `0x10001304` | REGOUT0 | 3.3 V (low 3 bits `101`) |

One word per call; values are hex. If the change only clears bits it is just
programmed. Otherwise the whole UICR is erased and every word written back with
the change, and REGOUT0 is forced to 3.3 V. APPROTECT and the other words keep
their values. The result is read back, then the device reboots.

Do not remove power during the command. An erased UICR includes APPROTECT,
which on newer nRF52840 revisions locks SWD until a mass erase. The MBR also
keeps the bootloader address at `0xFF8`, so the bootloader should still start,
but this has not been tested.

A bootloader that no longer starts cannot be repaired this way: use SWD.

## Debugging the app (`monitor debug`)

Needs an app built with `STANDALONE_GDB_GATEWAY=1`. After `load`:

```
(gdb) monitor debug
(gdb) disconnect
      wait for USB to re-enumerate
(gdb) target remote /dev/ttyACM0
(gdb) finish                      # out of gdb_rsp_boot_halt, into main
(gdb) break <function>
(gdb) continue
```

The app halts after its init, before the main loop, and resumes by itself after
60 s without gdb. Code that runs during init cannot be broken into. No Ctrl-C:
stop on a breakpoint or watchpoint. No SWD probe may be attached.

## UF2 flasher drive (`hw flasher`)

`hw flasher` reboots into a standalone flasher with a USB drive, `CHAMFLASH`.
Copy one UF2 file to it:

| File | Result |
| --- | --- |
| `ultra-application.uf2` / `lite-application.uf2` | written in place, checked, booted |
| `ultra-bootloader.uf2` / `lite-bootloader.uf2` | staged, checked, installed after a button press |

The type comes from the addresses in the file, not from its name. Both files are
made by `build.sh`. A hex from a plain `make` is unstamped and is refused.
`fullimage.uf2` is refused (it contains the SoftDevice).

* **Application:** the old app is invalidated before the first erase. An
  interrupted or bad copy leaves no app: copy the file again, or use
  bootloader DFU or gdb.
* **Bootloader:** nothing is touched until the whole image is staged and
  checked. Press A or B within 30 s to install. The MBR does the copy.
* **LEDs:** slow blink idle, fast blink receiving, triple blink error. The
  reason is in `STATUS.TXT` (replug is not needed, but the host may cache it).
* **Leave:** press A or B while idle, or unplug.

The flasher is loaded into the debug log area by the app, so **the debug log is
cleared**. It runs once: any reset returns to the normal boot. Without USB power
it reboots after 5 s. Build the app with `FLASHER=0` to leave it out.

## Upgrading from the UF2 bootloader

Flash a current application (through the old UF2 drive or `hw flash`), then
`hw bl push [-y] bootloader.hex`. There is no `CHAMELEON` drive afterwards.

## Normal flashing (application)

```bash
git submodule update --init   # once per clone: tiny-crypto-c (DESFire DES/3DES)
cd firmware
./build.sh
```

Then `hw flash` from the CLI, `./flash-dfu-app.sh`, or `load` from gdb.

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

* **GDB** - `load` in GDB server mode.
* **App** - `hw bl push [-y] bootloader.hex` (below).
* **Serial / CDC DFU** - `./flash-dfu-sdbl.sh` (the SD+BL DFU zip). ONLY for the
  first install, to put this bootloader on a stock device.
* **SWD** - the `flash_stlink` make target (OpenOCD + ST-Link) or `nrfjprog`.

## Recovering an SWD-only device

After an interrupted MBR/bootloader write, or a bad image written over GDB,
reflash a known-good image over SWD (`flash_stlink` / `nrfjprog`).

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

The bootloader re-checks what actually landed in flash before it marks the app valid, on the raw `hw flash` path (not on GDB `load`):

| Check | Rejects |
|---|---|
| vector table | a bootloader, blank or wrongly linked image |
| identity block or device name | an image that is neither Phreakbyte nor RRG/stock |
| device | an Ultra image on a Lite and the reverse |
| bootloader compatibility | an app that needs a newer bootloader layout/feature |
| stamped size and CRC32 | truncated, partial or corrupted copies |

Images without an identity block (RRG releases, stock, Phreakbyte builds from before this change) are recognised by the device name every RRG release since v1.0 builds into both app and bootloader (`DEVICE_NAME_STR`, `ChameleonUltra` or `ChameleonLite`, from `common/hw_connect.c`). They are accepted for the matching board only; the stamped size/CRC check does not apply to them. An image with neither is refused.

`hw flash` (raw `.hex`/`.bin` and the images in a `.zip`) and `hw bl push` run the same checks on the host first, against the connected board's model. The running app repeats the bootloader checks before it writes `0xF3000`: a Phreakbyte identity block (layout >= 2) is checked in full (device, features the app needs), any other bootloader must carry this board's device name.

`--force` on `hw flash` and `hw bl push` flashes an image that fails the identity checks (unknown image, wrong device). The vector table and CRC32 are still checked. On the raw paths the device skips its own identity check too (commit magic `RAWF`).

Downgrading to the stock/RRG bootloader needs no flag: `hw bl push stock-bootloader.hex`. The push notes that it was identified by device name. After the downgrade the bootloader no longer verifies app images.

Check a file by hand: `python3 firmware/tools/fwident.py verify FILE [--device ultra|lite]` (`.hex`, `.bin`).

## Updating the bootloader from the app (`hw bl push`)

Secure DFU rejects a bootloader image on units that still run an older UF2
bootloader (`VerificationFailed`). The application can replace the bootloader
itself, without DFU:

1. Flash a current application (on an older UF2 bootloader: through its UF2 drive).
2. `hw bl push [-y] bootloader.hex` (`-y` skips the confirmation; or a raw `.bin` linked for 0xF3000; UICR records in a hex are ignored).

The app erases and fills the staging area (0xB4000-0xBF000) and checks the
CRC32 and the vector table. It then writes 0xF3000 directly with the NVMC,
converts UICR (NRFFW/REGOUT0) and resets. The MBR is not involved, so this works
on units whose bootloader was never MBR-registered. There is no journaling: a
power loss during the write bricks the device (SWD-only recovery). The
application is limited to 0x27000-0xB4000 (564 KB).

## Forcing bootloader entry

The bootloader can be reached whatever state the application is in:

* **Hung or crashed app** - for an app that opts in (see below), just before
  starting it the bootloader
  starts the watchdog (10 s, runs in sleep; the app already feeds it from its
  first instruction). If the app hangs, even before it starts its own watchdog,
  the device resets, the bootloader sees the watchdog reset and enters CDC
  DFU mode. It stays for the 30 s DFU inactivity
  timeout, then starts the app again, so a hanging app cycles between a short
  flashable window and the hang. `hw flash application.hex --no-enter` works in
  that window.
* **Button** - hold BUTTON_2 (A) while plugging in USB, or at any reset with USB
  connected: GDB server mode. BUTTON_1 (B) gives CDC DFU. Without USB the button is ignored.
  With the watchdog above, a hung app resets within 10 s, so the next reset
  picks up the button.
* **Invalid app** - an interrupted or failed raw/GDB flash leaves the app
  marked invalid, so the bootloader stays in DFU mode.

The watchdog timeout is locked once started, so it is also the app's runtime
timeout. A watchdog reset in normal use now shows up as a DFU window instead of
a silent restart.

Opting in: the app holds `0x46544457` in reserved vector 7 (`0x2701C`). Apps
without it (stock or third-party firmware, older Phreakbyte builds) get no
watchdog from the bootloader and no DFU entry on a watchdog reset. A watchdog
left running by the previous app can still reset such an app once. A fast crash loop (app resets itself immediately, no hang)
is not detected; hold BUTTON_2 for that.

