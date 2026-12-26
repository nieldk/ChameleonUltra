"""EF.SOD signature check and signer certificate (ICAO 9303-10/11/12).

Pure Python: passport certificates carry explicit EC parameters, which the
common libraries reject. Verification only, all inputs are public.
"""

import base64
import hashlib

_OID_DATA_HASH = {
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.4": "sha224",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}
_RSA = "1.2.840.113549.1.1."
_RSA_KEY = _RSA + "1"
_RSA_PSS = _RSA + "10"
_MGF1 = _RSA + "8"
_RSA_HASH = {_RSA + "5": "sha1", _RSA + "11": "sha256", _RSA + "12": "sha384",
             _RSA + "13": "sha512", _RSA + "14": "sha224"}
_EC_KEY = "1.2.840.10045.2.1"
_EC_HASH = {"1.2.840.10045.4.1": "sha1", "1.2.840.10045.4.3.1": "sha224",
            "1.2.840.10045.4.3.2": "sha256", "1.2.840.10045.4.3.3": "sha384",
            "1.2.840.10045.4.3.4": "sha512"}
_PRIME_FIELD = "1.2.840.10045.1.1"
_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
_NAME_ATTRS = {"2.5.4.3": "CN", "2.5.4.5": "serialNumber", "2.5.4.6": "C",
               "2.5.4.10": "O", "2.5.4.11": "OU"}


class Unsupported(Exception):
    pass


def _items(buf):
    """[(tag, value, raw)] for a DER buffer; ValueError if malformed."""
    out, pos = [], 0
    while pos < len(buf):
        start = pos
        tag = buf[pos]
        pos += 1
        if tag & 0x1F == 0x1F:
            raise ValueError("multi-byte tag")
        length = buf[pos]
        pos += 1
        if length & 0x80:
            n = length & 0x7F
            if not 0 < n <= 3:
                raise ValueError("bad length")
            length = int.from_bytes(buf[pos:pos + n], "big")
            pos += n
        if pos + length > len(buf):
            raise ValueError("truncated")
        out.append((tag, buf[pos:pos + length], buf[start:pos + length]))
        pos += length
    return out


def _seq(buf):
    return _items(_items(buf)[0][1])


def _oid(value):
    arcs, n = [], 0
    for b in value:
        n = (n << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(n)
            n = 0
    first = min(arcs[0] // 40, 2)
    return ".".join(map(str, [first, arcs[0] - 40 * first] + arcs[1:]))


def _int(value):
    return int.from_bytes(value, "big")


def _algorithm(item):
    """(OID, parameters item or None) of an AlgorithmIdentifier."""
    parts = _items(item[1])
    return _oid(parts[0][1]), parts[1] if len(parts) > 1 else None


def _name(value):
    parts = []
    for _, rdn, _ in _items(value):
        for _, attr, _ in _items(rdn):
            key, val = _items(attr)[:2]
            label = _NAME_ATTRS.get(_oid(key[1]))
            if label:
                enc = "utf-16-be" if val[0] == 0x1E else "utf-8"
                parts.append(f"{label}={val[1].decode(enc, 'replace')}")
    return ", ".join(parts)


def _time(item):
    text = item[1].decode("ascii", "replace")
    if item[0] == 0x17:  # UTCTime, RFC 5280 century rule
        text = ("19" if text[:2] >= "50" else "20") + text
    return f"{text[:4]}-{text[4:6]}-{text[6:8]}"


def _key_ids(fields):
    """(subject key id, authority key id), None where absent."""
    ski = aki = None
    for tag, value, _ in fields:
        if tag != 0xA3:
            continue
        for _, ext, _ in _seq(value):
            parts = _items(ext)
            oid, body = _oid(parts[0][1]), parts[-1][1]
            if oid == "2.5.29.14":
                ski = _items(body)[0][1]
            elif oid == "2.5.29.35":
                aki = next((v for t, v, _ in _seq(body) if t == 0x80), None)
    return ski, aki


def certificate(raw):
    tbs, sig_alg, sig = _seq(raw)[:3]
    fields = _items(tbs[1])
    if fields[0][0] == 0xA0:
        fields = fields[1:]
    serial, _, issuer, validity, subject, spki = fields[:6]
    algorithm, key = _items(spki[1])[:2]
    oid, params = _algorithm(algorithm)
    not_before, not_after = _items(validity[1])[:2]
    try:
        ski, aki = _key_ids(fields[6:])
    except (ValueError, IndexError):
        ski = aki = None
    return {"ski": ski, "aki": aki, "serial": serial[1].hex().upper(), "issuer": _name(issuer[1]),
            "subject": _name(subject[1]), "not_before": _time(not_before),
            "not_after": _time(not_after), "key_oid": oid,
            "key_params": params, "key": key[1][1:],
            "tbs": tbs[2], "sig_alg": _algorithm(sig_alg), "sig": sig[1][1:]}


def key_type(cert):
    try:
        if cert["key_oid"] in (_RSA_KEY, _RSA_PSS):
            return f"RSA-{_int(_seq(cert['key'])[0][1]).bit_length()}"
        if cert["key_oid"] == _EC_KEY:
            return f"EC-{(len(cert['key']) - 1) // 2 * 8}"
    except (ValueError, IndexError):
        pass
    return cert["key_oid"]


# RSA (RFC 8017)

def _rsa_public(cert):
    n, e = (_int(v) for _, v, _ in _seq(cert["key"])[:2])
    if not (512 <= n.bit_length() <= 8192 and 1 < e < 1 << 64 and n & 1):
        raise Unsupported("RSA key out of range")
    return n, e


def _rsa_pkcs1(cert, sig, data, name):
    n, e = _rsa_public(cert)
    k = (n.bit_length() + 7) // 8
    if len(sig) != k or _int(sig) >= n:
        return False
    em = pow(_int(sig), e, n).to_bytes(k, "big")
    digest = hashlib.new(name, data).digest()
    oid = next(o for o, h in _OID_DATA_HASH.items() if h == name)
    der = _der_oid(oid)
    # rebuild and compare whole blocks, with and without the NULL
    for null in (b"\x05\x00", b""):
        algorithm = _tlv(0x30, _tlv(0x06, der) + null)
        info = _tlv(0x30, algorithm + _tlv(0x04, digest))
        if em == b"\x00\x01" + b"\xff" * (k - len(info) - 3) + b"\x00" + info:
            return True
    return False


def _tlv(tag, value):
    return bytes([tag, len(value)]) + value


def _der_oid(oid):
    arcs = list(map(int, oid.split(".")))
    out = bytearray()
    for arc in [40 * arcs[0] + arcs[1]] + arcs[2:]:
        chunk = [arc & 0x7F]
        while arc > 0x7F:
            arc >>= 7
            chunk.append(0x80 | (arc & 0x7F))
        out += bytes(reversed(chunk))
    return bytes(out)


def _mgf1(seed, length, name):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.new(name, seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def _pss_params(params):
    name, mgf_name, salt = "sha1", "sha1", 20
    for tag, value, _ in (_items(params[1]) if params else []):
        inner = _items(value)[0]
        if tag == 0xA0:
            name = _OID_DATA_HASH[_algorithm(inner)[0]]
        elif tag == 0xA1:
            oid, hash_alg = _algorithm(inner)
            if oid != _MGF1:
                raise Unsupported("PSS mask function")
            mgf_name = _OID_DATA_HASH[_algorithm(hash_alg)[0]]
        elif tag == 0xA2:
            salt = _int(inner[1])
    return name, mgf_name, salt


def _rsa_pss(cert, sig, data, params):
    n, e = _rsa_public(cert)
    name, mgf_name, salt_len = _pss_params(params)
    k, bits = (n.bit_length() + 7) // 8, n.bit_length() - 1
    size = (bits + 7) // 8
    if len(sig) != k or _int(sig) >= n:
        return False
    m = pow(_int(sig), e, n)
    if m >> bits:
        return False
    em = m.to_bytes(size, "big")
    digest = hashlib.new(name, data).digest()
    h_len = len(digest)
    if size < h_len + salt_len + 2 or em[-1] != 0xBC:
        return False
    masked, h = em[:size - h_len - 1], em[size - h_len - 1:-1]
    top = 8 * size - bits
    if masked[0] >> (8 - top):
        return False
    db = bytearray(a ^ b for a, b in zip(masked, _mgf1(h, len(masked), mgf_name)))
    db[0] &= 0xFF >> top
    pad = len(db) - salt_len - 1
    if any(db[:pad]) or db[pad] != 1:
        return False
    salt = bytes(db[pad + 1:])
    return hashlib.new(name, bytes(8) + digest + salt).digest() == h


# ECDSA over the curve written out in the certificate

def _curve(cert):
    params = cert["key_params"]
    if params is None or params[0] != 0x30:
        raise Unsupported("named EC curve")
    _, field, curve, base, order = _items(params[1])[:5]
    field_type, prime = _items(field[1])[:2]
    if _oid(field_type[1]) != _PRIME_FIELD:
        raise Unsupported("not a prime-field curve")
    a, b = (_int(v) for _, v, _ in _items(curve[1])[:2])
    p, n = _int(prime[1]), _int(order[1])
    if not (159 < p.bit_length() <= 521 and 159 < n.bit_length() <= 521 and p & 1 and n & 1):
        raise Unsupported("EC parameters out of range")
    return p, a, b, _point(base[1], p, a, b), n


def _point(data, p, a, b):
    size = (p.bit_length() + 7) // 8
    if len(data) != 2 * size + 1 or data[0] != 4:
        raise Unsupported("EC point format")
    x, y = _int(data[1:size + 1]), _int(data[size + 1:])
    if x >= p or y >= p or (y * y - x * x * x - a * x - b) % p:
        raise ValueError("point not on curve")
    return x, y


def _add(P, Q, p, a):
    if P is None:
        return Q
    if Q is None:
        return P
    if P[0] == Q[0]:
        if (P[1] + Q[1]) % p == 0:
            return None
        slope = (3 * P[0] * P[0] + a) * pow(2 * P[1], -1, p) % p
    else:
        slope = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
    x = (slope * slope - P[0] - Q[0]) % p
    return x, (slope * (P[0] - x) - P[1]) % p


def _mul(k, P, p, a):
    result = None
    for bit in bin(k)[2:]:
        result = _add(result, result, p, a)
        if bit == "1":
            result = _add(result, P, p, a)
    return result


def _ecdsa(cert, sig, data, name):
    p, a, b, g, n = _curve(cert)
    q = _point(cert["key"], p, a, b)
    r, s = (_int(v) for _, v, _ in _seq(sig)[:2])
    if not (0 < r < n and 0 < s < n):
        return False
    digest = hashlib.new(name, data).digest()
    z = _int(digest) >> max(0, len(digest) * 8 - n.bit_length())
    w = pow(s, -1, n)
    point = _add(_mul(z * w % n, g, p, a), _mul(r * w % n, q, p, a), p, a)
    return point is not None and point[0] % n == r


def _verify(cert, algorithm, digest_name, sig, data):
    oid, params = algorithm
    if cert["key_oid"] == _EC_KEY and oid in _EC_HASH:
        return _ecdsa(cert, sig, data, _EC_HASH[oid])
    if cert["key_oid"] in (_RSA_KEY, _RSA_PSS):
        if oid == _RSA_PSS:
            return _rsa_pss(cert, sig, data, params)
        if oid == _RSA_KEY or oid in _RSA_HASH:
            return _rsa_pkcs1(cert, sig, data, _RSA_HASH.get(oid, digest_name))
    raise Unsupported(f"signature algorithm {oid}")


def parse(sod):
    """{"content", "certs", "signer"} from EF.SOD, or None."""
    try:
        outer = _items(sod)[0]
        content_info = _seq(outer[1] if outer[0] == 0x77 else sod)
        signed = _seq(content_info[1][1])
        encap = _items(signed[2][1])
        content = _items(encap[1][1])[0][1]
        certs = []
        for tag, value, _ in signed[3:-1]:
            if tag == 0xA0:
                certs = [certificate(raw) for t, _, raw in _items(value) if t == 0x30]
        signer = _items(_items(signed[-1][1])[0][1])
        return {"content": content, "certs": certs, "signer": signer}
    except (ValueError, IndexError):
        return None


def check_signature(parsed):
    """(True/False/None, detail, certificate or None). None = not checked."""
    try:
        signer = parsed["signer"]
        digest_name = _OID_DATA_HASH.get(_algorithm(signer[2])[0])
        if digest_name is None:
            raise Unsupported("digest algorithm")
        data, pos = parsed["content"], 3
        if signer[pos][0] == 0xA0:  # signed attributes
            attrs = signer[pos]
            wanted = hashlib.new(digest_name, data).digest()
            found = None
            for _, attr, _ in _items(attrs[1]):
                key, values = _items(attr)[:2]
                if _oid(key[1]) == _MESSAGE_DIGEST:
                    found = _items(values[1])[0][1]
            if found != wanted:
                return False, "message digest does not match the hash list", None
            data = b"\x31" + attrs[2][1:]  # signed as SET OF
            pos += 1
        algorithm, sig = _algorithm(signer[pos]), signer[pos + 1][1]
        if not parsed["certs"]:
            return None, "no certificate in SOD", None
        for cert in parsed["certs"]:
            if _verify(cert, algorithm, digest_name, sig, data):
                return True, digest_name.upper(), cert
        return False, "does not verify with the certificate in the SOD", None
    except Unsupported as e:
        return None, f"unsupported: {e}", None
    except (ValueError, IndexError, KeyError):
        return None, "could not parse", None


# CSCA trust anchor

_MASTER_LIST = "2.23.136.1.1.2"


def load_csca(data):
    """Certificates from a PEM file, one DER certificate, or an ICAO/BSI
    CSCA master list. ValueError if there are none. The file is the trust
    anchor: a master list's own signature is not checked."""
    raws = []
    if b"-----BEGIN CERTIFICATE-----" in data:
        for chunk in data.split(b"-----BEGIN CERTIFICATE-----")[1:]:
            raws.append(base64.b64decode(chunk.split(b"-----END")[0]))
    else:
        try:
            outer = _seq(data)
            if outer[0][0] != 0x06:
                raws = [data]
            else:
                encap = _items(_seq(outer[1][1])[2][1])
                if _oid(encap[0][1]) != _MASTER_LIST:
                    raise ValueError("not a CSCA master list")
                listing = _seq(_items(encap[1][1])[0][1])
                raws = [raw for _, _, raw in _items(listing[1][1])]
        except IndexError:
            raise ValueError("not a certificate or master list") from None
    certs = []
    for raw in raws:
        try:
            certs.append(certificate(raw))
        except (ValueError, IndexError, KeyError):
            pass  # one odd entry must not spoil the list
    if not certs:
        raise ValueError("no certificates found")
    return certs


def check_chain(cert, anchors):
    """(True/False/None, detail, CSCA certificate or None) for a document
    signer against the anchors. None = not checked."""
    named = [a for a in anchors if a["subject"].casefold() == cert["issuer"].casefold()]
    if not named:
        return None, "no CSCA for this issuer in the file", None
    if cert["aki"]:  # one CSCA name is reused across key generations
        named = [a for a in named if a["ski"] in (None, cert["aki"])]
        if not named:
            wanted = cert["aki"].hex().upper()
            return None, f"file lacks the CSCA with key id {wanted}", None
    unsupported = None
    for anchor in named:
        try:
            if _verify(anchor, cert["sig_alg"], None, cert["sig"], cert["tbs"]):
                return True, f"{len(named)} candidate(s)", anchor
        except Unsupported as e:
            unsupported = f"unsupported: {e}"
        except (ValueError, IndexError, KeyError):
            pass
    if unsupported:
        return None, unsupported, None
    return False, "signer is not signed by any CSCA of this name", None


def main(argv):
    """Offline report on a `hf emrtd info --dump` directory."""
    import pathlib

    import emrtd_lds as lds

    anchors = None
    if len(argv) == 4 and argv[2] == "--csca":
        anchors = load_csca(pathlib.Path(argv[3]).read_bytes())
    elif len(argv) != 2:
        print(f"usage: {argv[0]} <dump dir> [--csca <file>]")
        return 1
    files = {}
    for path in pathlib.Path(argv[1]).glob("EF_DG*.bin"):
        files[int(path.stem[5:])] = path.read_bytes()
    if 2 in files:
        lds.print_face_info(files[2])
    lds.print_hash_check((pathlib.Path(argv[1]) / "EF_SOD.bin").read_bytes(), files,
                         anchors)
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main(sys.argv))
