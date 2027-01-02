# DESFire emulation engine — provenance and licensing

## Licensing

All sources under this directory are licensed **GPL-2.0-or-later**, matching the
ChameleonUltra application they are compiled into. Every file carries an SPDX
identifier.

The DESFire engine under `src/` originates in the author's CinderSocket
`dfc-core` project (github.com/cindersocket/dfc-core) and was relicensed by
its author (CinderSocket) as GPL-2.0-or-later for inclusion here. It is a
first-class part of this application, not a vendored third-party subtree.
`src/` and `port/dfc_*.h` are synced to upstream v2.3.0 as of 2027-01-02; when
checking for upstream fixes, diff against that tag. The MIFARE card, reader and
loopback sources are not copied.

The engine was originally written against a third-party embedded NFC
application SDK. That coupling has been fully removed — see **Porting notes**.
No code from any such SDK remains in this tree.

## Third-party components

| Path | Component | License |
|---|---|---|
| `crypto/tiny-DES-c/` | [mistial-dev/tiny-DES-c](https://github.com/mistial-dev/tiny-DES-c) | Unlicense (public domain) |
| `tests/munit/munit.{c,h}` | [µnit](https://nemequ.github.io/munit/) | MIT — Copyright (c) 2013-2017 Evan Nemerson |

tiny-DES-c is public domain and imposes no conditions on this project. µnit's
MIT notice is preserved verbatim in its own headers and is host-test-only —
it is never linked into firmware.

tiny-DES-c is a pinned copy (see its own `VENDORED.txt`), not a Git submodule.

AES is not vendored: `shim/tiny_aes_nrf/` and `shim/mbedtls_compat.c`'s AES
path both call the nRF5 SDK's `nrf_crypto_aes` (CC310 hardware AES), under
the same license as the rest of this firmware. No third-party AES source
lives in this tree.

## Porting notes

- The engine's platform dependencies are confined to `port/dfc_port.h`
  (assertions, logging, randomness, object allocation) and
  `port/dfc_bytebuf.h` (an append-only byte buffer). The firmware implements
  these in `desfire_shim.c`; `port/host/` has a separate implementation for
  host-side testing.
- `shim/mbedtls/{aes,des}.h` + `shim/mbedtls_compat.c` provide the small subset
  of the mbedTLS API the engine calls, implemented over tiny-DES-c and the
  nRF5 SDK's `nrf_crypto_aes` (CC310 hardware AES). There is no mbedTLS or
  OpenSSL dependency.
- Allocation is tagged (`dfc_platform_alloc`) rather than a generic heap call,
  so the firmware can serve each of the engine's four long-lived objects from
  static storage. See the header for why a heap is unsuitable here.
- `tests/` here is a curated subset of upstream's host test suite, not the
  full tree (no `tests/vectors/`, and `tests/fixtures/` referenced by
  `tests/test_dfc_der.c` is not present). It has not been kept in step with
  `src/`'s upstream syncs and should not be assumed to build or pass as-is.

## Scope

Full EV3 profile (`DFC_BUILD_PROFILE=DFC_PROFILE_FULL_EV3` in the Makefile):
D40, EV1, EV2, and EV3 commands and authentication are all enabled, selected
per slot by the emulated tag type (`nfc_desfire.c`). Commands the active
profile doesn't cover return `ILLEGAL_COMMAND_CODE` rather than a false
success.

Do not cite external specification document names or table numbers in commit
messages or user-facing strings.
