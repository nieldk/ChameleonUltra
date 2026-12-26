/* tiny-crypto configuration for ec.c and nfc_emrtd_ec.c only; the rest of the
 * submodule uses the DESFire 3DES config. */
#pragma once
#define TC_ENABLE_EC 1
#define TC_EC_ENABLE_USE 1
#define TC_EC_ENABLE_KEYGEN 0
#define TC_EC_ENABLE_POINT_OPS 1
#define TC_EC_ENABLE_P256 0
#define TC_EC_ENABLE_P384 1
#define TC_EC_ENABLE_BRAINPOOL_P256 1
#define TC_EC_ENABLE_BRAINPOOL_P384 1
