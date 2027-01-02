/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * Passing a DfcCredential from one binary to another, for example from a plugin that
 * decodes it to a plugin that emulates it. The model holds no pointers, so the memory
 * itself is what is passed.
 */
#pragma once

#include "dfc_credential.h"

#if DFC_ENABLE_DESFIRE

// The switches that add fields to the model.
#define DFC_MODEL_FIELD_SWITCHES                                                            \
    (DFC_ENABLE_TRANSACTION_MAC << 0 | DFC_ENABLE_SDM << 1 | DFC_ENABLE_KEY_SETS << 2 |     \
     DFC_ENABLE_DELEGATED_APPLICATIONS << 3 | DFC_ENABLE_APPLICATION_CAPABILITY_DATA << 4 | \
     DFC_ENABLE_PROXIMITY_CHECK << 5 | DFC_ENABLE_EV2_SECURE_MESSAGING << 6 |               \
     DFC_ENABLE_STATIC_SIGNATURE << 7 | DFC_ENABLE_VIRTUAL_CARD << 8)

#if DFC_ENABLE_KEY_SETS
#define DFC_MODEL_KEY_SET_POOL DFC_KEY_SET_METADATA_POOL_SIZE
#else
#define DFC_MODEL_KEY_SET_POOL 0
#endif

// Everything that decides where a field of DfcCredential is, or how much it may hold, in
// one number, each part with a factor of its own. Two binaries may share a model only when
// their numbers are equal. tests/check_model_layout.py fails when the declarations change
// and this does not.
#define DFC_MODEL_TERM(value, factor) ((uint32_t)(value) * UINT32_C(factor))
#define DFC_MODEL_LAYOUT                                                                         \
    (DFC_MODEL_TERM(sizeof(DfcCredential), 0x796D172F) +                                         \
     DFC_MODEL_TERM(sizeof(DfcApplication), 0x9D085EDD) +                                        \
     DFC_MODEL_TERM(sizeof(DfcFile), 0x367F57ED) + DFC_MODEL_TERM(sizeof(DfcCard), 0x591CC02D) + \
     DFC_MODEL_TERM(DFC_MODEL_FIELD_SWITCHES, 0x3AF75FAB) +                                      \
     DFC_MODEL_TERM(DFC_MAX_APPS, 0x15850263) + DFC_MODEL_TERM(DFC_MAX_FILES, 0x5D8426CD) +      \
     DFC_MODEL_TERM(DFC_MAX_KEYS, 0xA782B76B) + DFC_MODEL_TERM(DFC_MAX_KEY_LEN, 0xD67EB7E1) +    \
     DFC_MODEL_TERM(DFC_MAX_FILE_DATA, 0x68D05A39) +                                             \
     DFC_MODEL_TERM(DFC_FILE_POOL_SIZE, 0x70D3BABF) +                                            \
     DFC_MODEL_TERM(DFC_KEY_POOL_SIZE, 0xE791DAFF) +                                             \
     DFC_MODEL_TERM(DFC_MODEL_KEY_SET_POOL, 0x5FD0B023) +                                        \
     DFC_MODEL_TERM(DFC_MAX_KEY_SETS, 0x98166A8B) +                                              \
     DFC_MODEL_TERM(DFC_EXTENSION_CAPACITY, 0x998BF815) +                                        \
     DFC_MODEL_TERM(DFC_PICC_ATS_MAX, 0xA5BF5EA3) +                                              \
     DFC_MODEL_TERM(DFC_FORMAT_VERSION, 0x8A1EEC2B))

// For the binary that was handed a model: refuses it unless `layout`, the DFC_MODEL_LAYOUT
// of the binary that filled it, is this binary's own and the model passes
// dfc_credential_validate_model. Nothing of the model is read before the layouts match.
DfcModelStatus dfc_model_accept(const DfcCredential* credential, uint32_t layout);

#endif // DFC_ENABLE_DESFIRE
