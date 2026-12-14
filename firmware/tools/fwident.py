#!/usr/bin/env python3
"""Stamp and verify firmware identity blocks (common/fw_ident.h).

  fwident.py stamp  application.hex [application.bin]   fill image_size/image_crc
  fwident.py verify FILE [--device ultra|lite]           check an app or bootloader image

FILE may be an Intel HEX, a raw .bin (app linked at 0x27000, or bootloader
linked at 0xF3000) or a .uf2. Exit status is non-zero on any failure.
"""
import argparse
import struct
import sys
import zlib

APP_BASE = 0x27000
APP_END = 0xF3000
BL_BASE = 0xF3000
BL_END = 0xFE000
APP_INFO_OFF = 0x200
APP_INFO_MAGIC = 0x4E495041
APP_INFO_LAYOUT = 1
APP_INFO_SIZE = 64
CRC_OFF = APP_INFO_OFF + 28            # offsetof(app_info_t, image_crc)
SIZE_OFF = APP_INFO_OFF + 24           # offsetof(app_info_t, image_size)
BL_INFO_OFF = 0xAFC0
BL_INFO_MAGIC = 0x4E494C42
BL_INFO_LAYOUT_MIN = 2
DEVICES = {"ultra": 0, "lite": 1}
UF2_FAMILY = 0x1B57745F

# bl_info.features of a bootloader we accept (same bits as FW_BL_FEAT_*)
BL_FEAT_CDC_DFU = 1 << 1


class FwError(Exception):
    pass


def _hex_records(path):
    with open(path) as f:
        for ln, line in enumerate(f, 1):
            line = line.strip()
            if not line.startswith(":"):
                continue
            raw = bytes.fromhex(line[1:])
            if sum(raw) & 0xFF:
                raise FwError(f"{path}:{ln}: bad Intel HEX checksum")
            yield ln, raw


def read_hex(path):
    """Intel HEX -> {addr: byte} for flash addresses (UICR and above skipped)."""
    mem, upper = {}, 0
    for _, raw in _hex_records(path):
        n, addr, typ = raw[0], (raw[1] << 8) | raw[2], raw[3]
        if typ == 4:
            upper = ((raw[4] << 8) | raw[5]) << 16
        elif typ == 2:
            upper = ((raw[4] << 8) | raw[5]) << 4
        elif typ == 0:
            for i, b in enumerate(raw[4:4 + n]):
                a = upper + addr + i
                if a < 0x100000:
                    mem[a] = b
    return mem


def read_uf2(path):
    mem = {}
    data = open(path, "rb").read()
    if len(data) % 512:
        raise FwError("UF2 size is not a multiple of 512")
    for off in range(0, len(data), 512):
        m0, m1, flags, addr, size, _, _, fam = struct.unpack_from("<8I", data, off)
        if (m0, m1) != (0x0A324655, 0x9E5D5157) or struct.unpack_from("<I", data, off + 508)[0] != 0x0AB16F30:
            raise FwError(f"UF2 block {off // 512}: bad magic")
        if flags & 0x2000 and fam != UF2_FAMILY:
            raise FwError(f"UF2 block {off // 512}: family 0x{fam:08X}, expected nRF52840")
        for i, b in enumerate(data[off + 32:off + 32 + size]):
            mem[addr + i] = b
    return mem


def image_from_mem(mem, base, fill=None):
    """Contiguous bytes from base; gaps are an error unless `fill` is given
    (bootloader hex has gaps; `hw bl push` pads them with 0xFF)."""
    lo, hi = min(mem), max(mem) + 1
    if lo != base:
        raise FwError(f"image starts at 0x{lo:X}, expected 0x{base:X}")
    if fill is None:
        holes = [a for a in range(base, hi) if a not in mem]
        if holes:
            raise FwError(f"image has a gap at 0x{holes[0]:X}")
        return bytes(mem[a] for a in range(base, hi))
    return bytes(mem.get(a, fill) for a in range(base, hi))


def load(path):
    """Return ('app'|'bl', bytes). Auto-detects from the start address (.hex/.uf2)
    or from the vector table / identity block (.bin)."""
    low = path.lower()
    if low.endswith((".hex", ".uf2")):
        mem = read_hex(path) if low.endswith(".hex") else read_uf2(path)
        if not mem:
            raise FwError("no flash data")
        lo = min(mem)
        if lo == BL_BASE:
            mem = {a: b for a, b in mem.items() if a < BL_END}
            return "bl", image_from_mem(mem, BL_BASE, fill=0xFF)
        if lo == APP_BASE:
            mem = {a: b for a, b in mem.items() if a < APP_END}
            return "app", image_from_mem(mem, APP_BASE)
        raise FwError(f"starts at 0x{lo:X}: neither an app (0x{APP_BASE:X}) nor a bootloader (0x{BL_BASE:X})")
    data = open(path, "rb").read()
    if len(data) > BL_INFO_OFF + 4 and struct.unpack_from("<I", data, BL_INFO_OFF)[0] == BL_INFO_MAGIC:
        return "bl", data
    return "app", data


def vectors_ok(img, base, end):
    if len(img) < 8:
        return False
    sp, rv = struct.unpack_from("<II", img)
    return 0x20000000 <= sp <= 0x20040000 and (rv & 1) and base <= (rv & ~1) < end


def app_crc(img, size):
    """CRC32 of img[:size] with the image_crc field read as zero."""
    return zlib.crc32(img[:CRC_OFF] + b"\0\0\0\0" + img[CRC_OFF + 4:size]) & 0xFFFFFFFF


def check_app(img, device=None, max_pad=3):
    """Return app_info dict or raise FwError (mirrors fw_check_app in C)."""
    if len(img) < APP_INFO_OFF + APP_INFO_SIZE or not vectors_ok(img, APP_BASE, APP_END):
        raise FwError("bad vector table (not an application image)")
    ai = img[APP_INFO_OFF:APP_INFO_OFF + APP_INFO_SIZE]
    magic, layout, size, version, dev, _, bl_min, _, bl_feat, isize, icrc = struct.unpack_from("<IHHIB3sHHIII", ai)
    rev = ai[32:48].split(b"\0")[0].decode("ascii", "replace")
    if magic != APP_INFO_MAGIC:
        raise FwError("no app identity block (not built for this firmware)")
    if layout != APP_INFO_LAYOUT or size != APP_INFO_SIZE:
        raise FwError(f"unknown app identity layout {layout}")
    if device is not None and dev != device:
        raise FwError(f"built for {_dev_name(dev)}, device is {_dev_name(device)}")
    if isize == 0xFFFFFFFF or icrc == 0xFFFFFFFF:
        raise FwError("image size/CRC not stamped (run fwident.py stamp)")
    if not (APP_INFO_OFF + APP_INFO_SIZE <= isize <= len(img)):
        raise FwError(f"stamped size {isize} out of range (image is {len(img)} bytes)")
    if len(img) - isize > max_pad:   # raw upload pads to 4 bytes, a UF2 to 256
        raise FwError(f"stamped size {isize} != image size {len(img)}")
    if app_crc(img, isize) != icrc:
        raise FwError("CRC mismatch (image modified after stamping, or corrupt)")
    return {"version": version, "device": dev, "bl_layout_min": bl_min,
            "bl_features": bl_feat, "size": isize, "crc": icrc, "rev": rev}


def check_bl(img, device=None):
    """Return bl_info dict or raise FwError. Used before pushing a bootloader."""
    if len(img) < BL_INFO_OFF + 64:
        raise FwError("image too short to contain a bootloader identity block")
    if not vectors_ok(img, BL_BASE, BL_END):
        raise FwError("bad vector table (not a bootloader linked for 0xF3000)")
    magic, layout, size, version, feat = struct.unpack_from("<IHHII", img, BL_INFO_OFF)
    dev = img[BL_INFO_OFF + 44]
    rev = img[BL_INFO_OFF + 20:BL_INFO_OFF + 44].split(b"\0")[0].decode("ascii", "replace")
    if magic != BL_INFO_MAGIC:
        raise FwError("no bootloader identity block (not a bootloader image)")
    if layout < BL_INFO_LAYOUT_MIN or size != 64:
        raise FwError(f"bootloader identity layout {layout} (need >= {BL_INFO_LAYOUT_MIN}; "
                      "images without a device id cannot be matched to this board)")
    if not feat & BL_FEAT_CDC_DFU:
        raise FwError("bootloader lacks the CDC DFU feature the app needs")
    if device is not None and dev != device:
        raise FwError(f"built for {_dev_name(dev)}, device is {_dev_name(device)}")
    return {"version": version, "features": feat, "device": dev, "rev": rev}


def _dev_name(d):
    return {0: "Ultra", 1: "Lite"}.get(d, f"device {d}")


def patch_hex(path, patches):
    """Overlay {addr: byte} on the data records of an Intel HEX file in place."""
    out, upper = [], 0
    with open(path) as f:
        lines = f.read().splitlines()
    for line in lines:
        s = line.strip()
        if not s.startswith(":"):
            out.append(line)
            continue
        raw = bytearray(bytes.fromhex(s[1:]))
        n, addr, typ = raw[0], (raw[1] << 8) | raw[2], raw[3]
        if typ == 4:
            upper = ((raw[4] << 8) | raw[5]) << 16
        elif typ == 2:
            upper = ((raw[4] << 8) | raw[5]) << 4
        elif typ == 0:
            hit = False
            for i in range(n):
                a = upper + addr + i
                if a in patches:
                    raw[4 + i] = patches[a]
                    hit = True
            if hit:
                raw[-1] = (-sum(raw[:-1])) & 0xFF
                line = ":" + raw.hex().upper()
        out.append(line)
    with open(path, "w") as f:
        f.write("\n".join(out) + "\n")


def cmd_stamp(args):
    img = image_from_mem(read_hex(args.hex), APP_BASE)
    if len(img) > APP_END - APP_BASE:
        raise FwError(f"image is {len(img)} bytes, limit {APP_END - APP_BASE}")
    if not vectors_ok(img, APP_BASE, APP_END):
        raise FwError("bad vector table (not an application image)")
    if struct.unpack_from("<I", img, APP_INFO_OFF)[0] != APP_INFO_MAGIC:
        raise FwError(f"app_info not at 0x{APP_BASE + APP_INFO_OFF:X}: .isr_vector link order changed")
    buf = bytearray(img)
    struct.pack_into("<I", buf, SIZE_OFF, len(buf))
    struct.pack_into("<I", buf, CRC_OFF, 0)
    crc = app_crc(bytes(buf), len(buf))
    struct.pack_into("<I", buf, CRC_OFF, crc)
    patches = {APP_BASE + o: buf[o] for o in list(range(SIZE_OFF, SIZE_OFF + 4)) + list(range(CRC_OFF, CRC_OFF + 4))}
    patch_hex(args.hex, patches)
    for extra in args.bins:
        with open(extra, "r+b") as f:
            f.seek(0)
            if len(f.read()) != len(buf):
                raise FwError(f"{extra}: size differs from the hex image")
            for o in (SIZE_OFF, CRC_OFF):
                f.seek(o)
                f.write(buf[o:o + 4])
    check_app(read_back(args.hex))
    print(f"stamped {args.hex}: {len(buf)} bytes, CRC32 0x{crc:08X}")


def read_back(path):
    return image_from_mem(read_hex(path), APP_BASE)


def cmd_verify(args):
    kind, img = load(args.file)
    dev = DEVICES[args.device] if args.device else None
    if kind == "app":
        info = check_app(img, dev, max_pad=255 if args.file.lower().endswith(".uf2") else 3)
        print(f"{args.file}: application OK, {info['size']} bytes, CRC32 0x{info['crc']:08X}, "
              f"{_dev_name(info['device'])}, version {info['version']} {info['rev']}")
    else:
        info = check_bl(img, dev)
        print(f"{args.file}: bootloader OK, {_dev_name(info['device'])}, "
              f"version {info['version']} {info['rev']}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("stamp")
    s.add_argument("hex")
    s.add_argument("bins", nargs="*", help="raw .bin images of the same app to patch too")
    s.set_defaults(fn=cmd_stamp)
    v = sub.add_parser("verify")
    v.add_argument("file")
    v.add_argument("--device", choices=sorted(DEVICES))
    v.set_defaults(fn=cmd_verify)
    args = ap.parse_args()
    try:
        args.fn(args)
    except (FwError, OSError) as e:
        print(f"fwident: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
