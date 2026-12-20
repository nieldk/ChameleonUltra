# USB data drive (USB_MSC_DATA)

Read-only USB mass-storage drive in the application, next to the CDC serial port.
Compiled in with `make USB_MSC_DATA=1` in `firmware/application` (off by default).
Attached at runtime through the `usb_msc` standalone mode (id 0x16).

Control:

* `standalone config usb-msc --auto on`: attach on every USB attach (persisted).
* `standalone mode usb-msc`, then arm: attach while armed.
* The SDK only changes USB classes while USBD is disabled, so with the cable
  already attached a change applies at the next USB attach (replug or reset).
  While the mode is armed, `standalone status` shows `msc_pending` until then.

Files (FAT12, label `CHAMDATA`):

* `INFO.TXT`: list of the files below with sizes.
* `<mode>.bin`: persisted result of a standalone mode, named after it (e.g.
  `nfc_canary.bin`, `hf14a_tap_sniff.bin`), the same
  bytes `standalone get-result` returns. Max 2080 bytes each
  (`STANDALONE_RESULT_PERSIST_MAX`).

Behaviour:

* Read-only. Host writes are acknowledged and dropped. Nothing is erased or
  programmed, so RF timing and FDS are untouched.
* The file list is a snapshot taken on each mount. New captures appear after a
  remount or replug.
* Content comes from the FDS record, not live RAM. A mode shows up once it has
  saved its result.
* Uses the nRF SDK USB stack. Build error with `STANDALONE_USB_NET=1` or
  `STANDALONE_ACR122U=1` (TinyUSB path, no MSC yet).
* Flash cost is paid at build time whether or not the drive is attached:
  about +13 KB flash and +5 KB RAM over the default build.

Not included: import (host to device) and storage beyond the 2080 byte
per-mode FDS record.

## Decoding the files offline

`standalone decode` parses the saved files on the host, no device needed. With
no path it finds the mounted `CHAMDATA` drive (Linux via findmnt or the usual
media folders, macOS `/Volumes`, Windows by volume label, WSL via the Windows
drive letter) and decodes every file on it. Otherwise it
takes one `<mode>.bin` or the drive folder, and accepts the
same options as `standalone <mode> get-result`:

```
standalone decode
standalone decode /media/user/CHAMDATA
standalone decode /media/user/CHAMDATA/nfc_canary.bin --json
standalone decode /media/user/CHAMDATA/hf14a_tap_sniff.bin --pm3 sniff
```

For a folder, `--pm3 <prefix>` writes `<prefix>-<id>-NN.trace` per mode. A file
not named after its mode needs `--mode <name|hex>`. `-f` needs a single file.
