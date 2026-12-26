"""ICAO 9303-10 LDS parsing and printing for hf 14b emrtd info."""

import datetime
import hashlib

DG_NAMES = {
    1: "Details recorded in MRZ", 2: "Encoded Face", 3: "Encoded Finger(s)",
    4: "Encoded Eye(s)", 5: "Displayed Portrait", 6: "Reserved for Future Use",
    7: "Displayed Signature or Usual Mark", 8: "Data Feature(s)",
    9: "Structure Feature(s)", 10: "Substance Feature(s)",
    11: "Additional Personal Detail(s)", 12: "Additional Document Detail(s)",
    13: "Optional Detail(s)", 14: "Security Options",
    15: "Active Authentication Public Key Info", 16: "Person(s) to Notify",
}

_DG11_FIELDS = {
    0x5F0E: "Full name", 0x5F0F: "Other name", 0x5F10: "Personal number",
    0x5F11: "Place of birth", 0x5F2B: "Date of birth", 0x5F42: "Address",
    0x5F12: "Telephone", 0x5F13: "Profession", 0x5F14: "Title",
    0x5F15: "Personal summary", 0x5F17: "Other valid TD numbers",
    0x5F18: "Custody information",
}
_DG12_FIELDS = {
    0x5F19: "Issuing authority", 0x5F26: "Date of issue",
    0x5F1A: "Other person", 0x5F1B: "Endorsements", 0x5F1C: "Tax/exit requirements",
    0x5F55: "Personalized at", 0x5F56: "Personalization system",
}
_IMAGE_TAGS = {0x5F16: "proof_of_citizenship", 0x5F1D: "front", 0x5F1E: "back"}

_HASH_OIDS = {
    bytes.fromhex("2b0e03021a"): "sha1",
    bytes.fromhex("608648016503040204"): "sha224",
    bytes.fromhex("608648016503040201"): "sha256",
    bytes.fromhex("608648016503040202"): "sha384",
    bytes.fromhex("608648016503040203"): "sha512",
}
_LDS_SO_OID = bytes.fromhex("0606678108010101")  # 2.23.136.1.1.1


def tlvs(buf):
    """(tag, value) for each BER TLV in buf; stops at malformed data."""
    pos = 0
    while pos < len(buf):
        tag = buf[pos]
        pos += 1
        if tag & 0x1F == 0x1F:
            while pos < len(buf):
                tag = (tag << 8) | buf[pos]
                pos += 1
                if not tag & 0x80:
                    break
        if pos >= len(buf):
            return
        length = buf[pos]
        pos += 1
        if length & 0x80:
            n = length & 0x7F
            if n == 0 or pos + n > len(buf):
                return
            length = int.from_bytes(buf[pos:pos + n], "big")
            pos += n
        if pos + length > len(buf):
            return
        yield tag, buf[pos:pos + length]
        pos += length


def first(buf, tag):
    return next((v for t, v in tlvs(buf) if t == tag), None)


def body(data):
    """Value of the file's outer template."""
    return next((v for _, v in tlvs(data)), b"")


def field(label, value):
    print(f"  {label + ' ':.<26} {value}")


def check_digit(s):
    total = 0
    for i, ch in enumerate(s):
        v = int(ch) if ch.isdigit() else 0 if ch == "<" else ord(ch) - ord("A") + 10
        total += v * (7, 3, 1)[i % 3]
    return str(total % 10)


def _name(s):
    surname, _, given = s.rstrip("<").partition("<<")
    surname, given = surname.replace("<", " "), given.replace("<", " ").strip()
    return f"{surname}, {given}" if given else surname


def _date(yymmdd, birth):
    if len(yymmdd) != 6 or not yymmdd.isdigit():
        return yymmdd
    yy = int(yymmdd[:2])
    if birth:
        century = 1900 if yy > datetime.date.today().year % 100 else 2000
    else:
        century = 2000 if yy < 70 else 1900
    return f"{century + yy}-{yymmdd[2:4]}-{yymmdd[4:]}"


def _checked(value, digit):
    ok = check_digit(value) == digit or (digit == "<" and not value.strip("<"))
    return "" if ok else "  (check digit INVALID)"


def mrz_of(dg1):
    mrz = first(body(dg1), 0x5F1F)
    return None if mrz is None else mrz.decode("ascii", "replace")


def print_dg1(dg1):
    mrz = mrz_of(dg1)
    if mrz is None or len(mrz) not in (72, 88, 90):
        print("  no usable MRZ in DG1")
        return
    width = {72: 36, 88: 44, 90: 30}[len(mrz)]
    for i in range(0, len(mrz), width):
        print(f"  {mrz[i:i + width]}")
    kind = {"P": "Passport", "I": "ID card", "A": "Residence permit"}.get(mrz[0], "Unknown")
    field("Document type", kind)
    field("Issuing state", mrz[2:5])
    if len(mrz) == 90:  # TD1
        name, nationality = mrz[60:90], mrz[45:48]
        number, number_cd = mrz[5:14], mrz[14]
        dob, sex, expiry = mrz[30:37], mrz[37], mrz[38:45]
        optional = [mrz[15:30], mrz[48:59]]
    else:  # TD3 and TD2 share the second line layout
        line2 = mrz[width:]
        name, nationality = mrz[5:width], line2[10:13]
        number, number_cd = line2[0:9], line2[9]
        dob, sex, expiry = line2[13:20], line2[20], line2[21:28]
        optional = [line2[28:-2] if len(mrz) == 88 else line2[28:-1]]
    field("Name", _name(name))
    field("Nationality", nationality)
    field("Document number", number.rstrip("<") + _checked(number, number_cd))
    field("Date of birth", _date(dob[:6], True) + _checked(dob[:6], dob[6]))
    field("Sex", {"M": "male", "F": "female"}.get(sex, "unspecified"))
    field("Date of expiry", _date(expiry[:6], False) + _checked(expiry[:6], expiry[6]))
    for value in optional:
        if value.strip("<"):
            field("Optional data", value.rstrip("<"))


def _text(tag, value):
    # ICAO allows the dates as packed BCD instead of ASCII
    if tag in (0x5F2B, 0x5F26) and len(value) == 4:
        value = value.hex().encode()
    text = value.decode("utf-8", "replace")
    if tag in (0x5F2B, 0x5F26) and len(text) == 8 and text.isdigit():
        return f"{text[:4]}-{text[4:6]}-{text[6:]}"
    if tag in (0x5F0E, 0x5F0F):
        return _name(text)
    return text.rstrip("<").replace("<<", ", ").replace("<", " ")


def print_fields(data, names):
    """DG11/DG12. Returns embedded images as [(name, extension, bytes)]."""
    images = []

    def walk(buf):
        for tag, value in tlvs(buf):
            if tag == 0xA0:
                walk(value)
            elif tag in (0x5C, 0x02) or not value:
                continue
            elif tag in _IMAGE_TAGS:
                ext = "jpg" if value[:1] == b"\xff" else "jp2"
                images.append((_IMAGE_TAGS[tag], ext, value))
                field(_IMAGE_TAGS[tag].replace("_", " ").capitalize(), f"image, {len(value)} bytes")
            elif tag in names:
                field(names[tag], _text(tag, value))
            else:
                field(f"Tag {tag:X}", value.hex().upper())

    walk(body(data))
    return images


def print_dg11(data):
    return print_fields(data, _DG11_FIELDS)


def print_dg12(data):
    return print_fields(data, _DG12_FIELDS)


def find_image(data):
    """First JPEG or JPEG 2000 image in data, as (extension, bytes)."""
    for magic, ext in ((b"\xff\xd8\xff", "jpg"),
                       (b"\x00\x00\x00\x0cjP  ", "jp2"),
                       (b"\xff\x4f\xff\x51", "j2k")):
        i = data.find(magic)
        if i >= 0:
            return ext, data[i:]
    return None


def image_size(ext, image):
    """(width, height) or None."""
    if ext == "jp2":
        i = image.find(b"ihdr")
        if i >= 0 and i + 12 <= len(image):
            return (int.from_bytes(image[i + 8:i + 12], "big"),
                    int.from_bytes(image[i + 4:i + 8], "big"))
    elif ext == "j2k" and len(image) >= 24:
        xsiz, ysiz, xo, yo = (int.from_bytes(image[i:i + 4], "big") for i in (8, 12, 16, 20))
        return xsiz - xo, ysiz - yo
    elif ext == "jpg":
        pos = 2
        while pos + 9 <= len(image) and image[pos] == 0xFF:
            marker = image[pos + 1]
            if 0xC0 <= marker <= 0xC3:
                return (int.from_bytes(image[pos + 7:pos + 9], "big"),
                        int.from_bytes(image[pos + 5:pos + 7], "big"))
            pos += 2 + int.from_bytes(image[pos + 2:pos + 4], "big")
    return None


def print_image(data):
    """Returns (extension, bytes) of the image in a DG2/5/7, or None."""
    found = find_image(data)
    if found is None:
        print("  no image header found")
        return None
    ext, image = found
    kind = {"jpg": "JPEG", "jp2": "JPEG 2000", "j2k": "JPEG 2000 codestream"}[ext]
    size = image_size(ext, image)
    field("Image", f"{kind}, {len(image)} bytes" + (f", {size[0]}x{size[1]}" if size else ""))
    return found


def sod_hashes(sod):
    """(hash name, {dg number: digest}) from EF.SOD's LDSSecurityObject, or
    None. The signature over it is not checked."""
    i = sod.find(_LDS_SO_OID)
    if i < 0:
        return None
    wrapped = first(sod[i + len(_LDS_SO_OID):], 0xA0)
    octets = first(wrapped, 0x04) if wrapped is not None else None
    lds = first(octets, 0x30) if octets is not None else None
    if lds is None:
        return None
    seqs = [v for t, v in tlvs(lds) if t == 0x30]
    if len(seqs) < 2:
        return None
    name = _HASH_OIDS.get(first(seqs[0], 0x06))
    if name is None:
        return None
    hashes = {}
    for tag, entry in tlvs(seqs[1]):
        number, digest = first(entry, 0x02), first(entry, 0x04)
        if tag == 0x30 and number and digest:
            hashes[int.from_bytes(number, "big")] = digest
    return name, hashes


def print_hash_check(sod, files):
    """files: {dg number: raw file}. Compares each against EF.SOD."""
    parsed = sod_hashes(sod)
    if parsed is None:
        print("  could not parse the hash list")
        return
    name, hashes = parsed
    field("Hash algorithm", name.upper())
    for number in sorted(hashes):
        if number not in files:
            field(f"EF_DG{number}", "not read")
        elif hashlib.new(name, files[number]).digest() == hashes[number]:
            field(f"EF_DG{number}", "hash OK")
        else:
            field(f"EF_DG{number}", "hash MISMATCH")
    for number in sorted(set(files) - set(hashes)):
        field(f"EF_DG{number}", "no hash in SOD")
    print("  SOD signature not verified")
