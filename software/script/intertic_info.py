"""Intertic transit data on ST25TB512 / SRT512. Pure functions, no device access.
Layout from Proxmark3 client/pyscripts/intertic.py (gentilkiwi, GPLv3) and
https://maya.pm/tisseo.html"""

from datetime import date, timedelta

COUNTRIES = {0x250: "France", 0x504: "Maroc"}

TISSEO = (0x250, 0x916, 1)
NETWORKS = {TISSEO: "Toulouse, Tisseo"}

MODES = {1: "urban bus", 2: "interurban bus", 3: "metro", 4: "tramway",
         5: "train", 8: "parking"}
EVENTS = {1: "entry validation", 2: "exit validation", 4: "ticket inspection",
          6: "connection entry validation", 0x14: "test validation",
          0x15: "connection exit validation", 0x16: "canceled validation",
          0x17: "invalidation", 0x18: "distribution"}
DIRECTIONS = {0: "undefined", 1: "outward", 2: "inward", 3: "circular"}


class _Bits:
    """MSB-first reader over a list of (value, width) chunks."""

    def __init__(self, *chunks):
        self.value, self.left = 0, 0
        for v, n in chunks:
            self.value = (self.value << n) | v
            self.left += n

    def take(self, n):
        self.left -= n
        return (self.value >> self.left) & ((1 << n) - 1)


def _day(days):
    return date(1997, 1, 1) + timedelta(days=days)


def _usage(name, words, end_date, tisseo):
    """words: data words, the last one holds 16 data bits and the signature."""
    chunks = [(w, 32) for w in words[:-1]] + [(words[-1] >> 16, 16)]
    bits = _Bits(*chunks)
    sig = words[-1] & 0xFFFF
    if bits.value == 0:
        return [f"Usage {name}     empty ( sig {sig:04X} )"]

    day, minute = bits.take(10), bits.take(11)
    lines = [f"Usage {name}     {_day(end_date - day)} "
             f"{minute // 60:02d}:{minute % 60:02d} ( sig {sig:04X} )"]
    if tisseo:
        operator, mode, event = bits.take(8), bits.take(5), bits.take(5)
        bits.take(11)
        line, direction = bits.take(14), bits.take(2)
        lines += [
            f"  Operator  {operator}",
            f"  Mode      {mode} ( {MODES.get(mode, '?')} )",
            f"  Event     {event} ( {EVENTS.get(event, '?')} )",
            f"  Line      {line}",
            f"  Direction {direction} ( {DIRECTIONS[direction]} )",
        ]
    return lines


def decode(blocks):
    """blocks: 4-byte blocks 0..15 as read from the tag.
    Returns lines to print, or None if this is not recognised as Intertic."""
    if len(blocks) < 16:
        return None
    w = [int.from_bytes(b, "little") for b in blocks[:16]]
    pid, key_id = w[0] & 0x1F, (w[0] >> 5) & 0x0F
    if pid == 0x10:
        dist_words = w[1:3]
        usage_a, usage_b = [w[3], w[4], w[7], w[8], w[9]], w[10:15]
    elif pid in (0x11, 0x19):
        dist_words = w[1:5]
        usage_a, usage_b = w[7:11], w[11:15]
    else:
        return None

    dist = _Bits(*[(x, 32) for x in dist_words], (w[0] >> 9, 23))
    country, authority = dist.take(12), dist.take(12)
    if country not in COUNTRIES:
        return None
    dist.take(6)  # application version
    provider, tariff, end_date = dist.take(8), dist.take(16), dist.take(14)

    network = (country, authority, provider)
    lines = [
        f"Product     0x{pid:02X}  KeyId {key_id}",
        f"Country     {country:03X} ( {COUNTRIES[country]} )",
        f"Network     {authority:03X} provider {provider}"
        + (f" ( {NETWORKS[network]} )" if network in NETWORKS else ""),
        f"Tariff      {tariff}",
        f"Valid until {_day(end_date)}",
        f"Counter     {w[5] & 0xFFFFFF}  reloads {w[5] >> 24}",
        f"Last usage  {'B' if w[6] & 1 else 'A'} ( swap {w[6]:08X} )",
    ]
    for name, words in (("A", usage_a), ("B", usage_b)):
        lines += _usage(name, words, end_date, network == TISSEO)
    lines.append(f"Dist. sig   {w[15]:08X}")
    return lines
