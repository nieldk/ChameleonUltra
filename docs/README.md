# ChameleonUltra (PhreakByte Edition)) — Documentation

This is a standalone fork of ChameleonUltra. General device usage, protocol
coverage and CLI reference are shared with upstream and documented in the
[upstream wiki](https://github.com/RfidResearchGroup/ChameleonUltra/wiki).

The pages below cover behaviour **specific to this fork** — where it differs
from upstream you should follow these docs, not the wiki.

| Topic | Page |
|-------|------|
| What this fork adds over upstream (feature map) | [fork-overview.md](fork-overview.md) |
| Running and writing Lua and Python scripts | [scripting.md](scripting.md) |
| Firmware / bootloader versioning and how `hw blver` works | [versioning.md](versioning.md) |
| Bootloader: GDB server, UF2 flasher, flashing, recovery | [flashing-and-bootloader.md](flashing-and-bootloader.md) |
| Persistent debug log (`hw log`) | [debug-log.md](debug-log.md) |
| HF-14A sniff → Proxmark3 `.trace` export (live + standalone) | [hf14a-sniff-pm3-trace.md](hf14a-sniff-pm3-trace.md) |
| Logic analyser: field/chip-select edges and RC522 register log (`hw logic`) | [logic-analyzer.md](logic-analyzer.md) |
