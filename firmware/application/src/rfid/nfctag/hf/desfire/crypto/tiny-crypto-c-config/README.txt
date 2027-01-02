tiny-crypto-c configs for DESFire DES/3DES.

The library is the submodule ../tiny-crypto-c, pinned to tag flipper-v5.0.0
(commit 2262f6f), from https://github.com/mistial-dev/tiny-crypto-c.
License: GPL-2.0-or-later.
Clone with --recurse-submodules, or run: git submodule update --init

Only DES and 2K/3K 3DES (ECB, CBC) and TLV are built. AES stays on CC310
(shim/mbedtls_compat.c).

<mode>/: generated from v5.0.0 (full tag, not the flipper package) with
  python3 tools/select_sources.py --preset 3des-cbc \
      --define TC_DES_ENABLE_ECB=ON --define TC_DES_ENABLE_ECB_ENCRYPT=ON \
      --define TC_DES_ENABLE_ECB_DECRYPT=ON --define TC_DES_SBOX_MODE=<mode> \
      --define TC_FOOTGUN_SINGLE_DES=ON --define TC_FOOTGUN_DES_WEAK_KEYS=ON \
      --define TC_ENABLE_TLV=ON
  fast:          lookup-table S-boxes, key-dependent timing (build default)
  constant-time: algebraic S-boxes (library default; TC_DES_SBOX=constant-time)
The fingerprint each config prints is TC_FINGERPRINT in application/Makefile;
regenerate both and update it when moving the submodule to a new tag.
The two FOOTGUN switches are required: DESFire default keys are all zero.
