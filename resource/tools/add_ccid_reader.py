#!/usr/bin/env python3
#
# Adds the ChameleonUltra's acr122u standalone mode (VID:PID 6868:8686) to
# libccid's reader whitelist, so pcscd will actually hand the device to
# libccid instead of silently ignoring it (hotplug_libudev.c's get_driver()
# rejects any VID:PID not listed in Info.plist's ifdVendorID/ifdProductID/
# ifdFriendlyName arrays -- unlike Windows' inbox CCID driver, which matches
# generically on bInterfaceClass and needs no such step).
#
# This edits the libccid package's own Info.plist in place, so a `ccid`
# package update will silently revert it -- re-run this script after any
# such update. Needs root (sudo).
#
# Usage: sudo python3 add_ccid_reader.py [path to Info.plist]

import os
import plistlib
import shutil
import sys

CANDIDATE_PATHS = [
    "/usr/lib/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist",            # Arch, generic 64-bit
    "/usr/lib/x86_64-linux-gnu/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist",  # Debian/Ubuntu
    "/usr/lib64/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist",          # Fedora/RHEL
]

VID = "0x6868"
PID = "0x8686"
NAME = "ChameleonUltra ACR122U Emulation"


def find_plist(explicit):
    if explicit:
        return explicit
    for path in CANDIDATE_PATHS:
        if os.path.exists(path):
            return path
    return None


def main():
    explicit = sys.argv[1] if len(sys.argv) > 1 else None
    path = find_plist(explicit)
    if not path:
        print("Couldn't find libccid's Info.plist. Pass its path explicitly:")
        print("  sudo python3 add_ccid_reader.py /path/to/Info.plist")
        sys.exit(1)

    with open(path, "rb") as f:
        plist = plistlib.load(f)

    ifd_vid = plist["ifdVendorID"]
    ifd_pid = plist["ifdProductID"]
    ifd_name = plist["ifdFriendlyName"]

    if VID in ifd_vid and PID in [p for v, p in zip(ifd_vid, ifd_pid) if v == VID]:
        print(f"Already present in {path}, nothing to do.")
        return

    # Position-aligned: append to all three arrays in lockstep regardless of
    # how many entries already exist.
    ifd_vid.append(VID)
    ifd_pid.append(PID)
    ifd_name.append(NAME)

    shutil.copy2(path, path + ".bak")
    with open(path, "wb") as f:
        plistlib.dump(plist, f)

    print(f"Added {VID}:{PID} ({NAME}) to {path}")
    print(f"Backup saved as {path}.bak")
    print("Restart pcscd for it to take effect: sudo systemctl restart pcscd.service")


if __name__ == "__main__":
    main()
