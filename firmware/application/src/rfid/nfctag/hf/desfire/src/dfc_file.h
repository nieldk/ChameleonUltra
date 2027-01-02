/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * What every credential file has in common, whichever card it holds.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dfc_build_config.h"

#define DFC_FORMAT_VERSION          8
#define DFC_MIN_READ_FORMAT_VERSION 4

// One status vocabulary for the in-memory model and both credential codecs.
typedef enum {
    DfcModelOk = 0,
    DfcModelMalformed,
    DfcModelUnsupported,
    DfcModelCapacity,
} DfcModelStatus;

// Identifier octet every .dfcb credential opens with.
#define DFC_DER_CREDENTIAL_TAG 0x60u

// Largest .dfcb value, from section 2.2.1. Bounds every length to two octets.
#define DFC_DER_MAX_SIZE 65535

// Error classes from section 2.4. Conformance is on the class, not the message.
typedef DfcModelStatus DfcDerStatus;
#define DfcDerOk          DfcModelOk
#define DfcDerMalformed   DfcModelMalformed
#define DfcDerUnsupported DfcModelUnsupported
#define DfcDerCapacity    DfcModelCapacity

// Where the UID came from.
typedef enum {
    DfcUidProvenanceReal = 0,
    DfcUidProvenanceRandom = 1,
    DfcUidProvenanceUnknown = 2,
} DfcUidProvenance;

// Which card a file holds. The values are the ones a .dfcb file stores.
typedef enum {
    DfcCardUnknown = 0x00,
    DfcCardDesfireEv1 = 0x01,
    DfcCardDesfireEv2 = 0x02,
    DfcCardDesfireEv3 = 0x03,
    DfcCardMini = 0x10,
    DfcCardClassic1K = 0x11,
    DfcCardClassic4K = 0x12,
    DfcCardUltralight = 0x20,
    DfcCardUltralightC = 0x21,
    DfcCardUltralightEv1 = 0x22,
    DfcCardUltralightAes = 0x23,
    DfcCardPlus = 0x30,
    DfcCardGen4 = 0x40, // The Ultimate Magic Card
} DfcCardType;

// Name of a card type, NULL for one this version does not know. For a card other
// than DESFire it is also the value of the text key `Card Type`.
const char* dfc_card_type_name(uint8_t type);
bool dfc_card_type_is_desfire(uint8_t type);

typedef struct {
    bool text; // .dfc rather than .dfcb
    uint8_t version;
    uint8_t card_type; // A DfcCardType, or the unknown value a newer file holds
} DfcFileInfo;

// Enough of a .dfcb for the probe, wherever its length fields fall.
#define DFC_FILE_PROBE_BINARY_SIZE 14

// Reads what a file holds from its first octets, without decoding the card.
//   Ok           a card this format version knows
//   Unsupported  a version or card type it does not; `info` still has what was read
//   Capacity     `head` ends too early. At the end of the file, that is damage
//   Malformed    not a credential file
DfcModelStatus dfc_file_probe(const uint8_t* head, size_t length, DfcFileInfo* info);

// Optional additions a reader may ignore but must keep. They end the root
// component of a .dfcb, in ascending tag order.
#define DFC_EXTENSION_TAG_MIN 0xC0u
#define DFC_EXTENSION_MAX     1024u // Octets, tags and lengths included

typedef struct {
    // The length in the file. Above DFC_EXTENSION_CAPACITY, `data` holds nothing
    // and the credential cannot be written.
    uint16_t length;
#if DFC_EXTENSION_CAPACITY > 0
    uint8_t data[DFC_EXTENSION_CAPACITY];
#endif
} DfcExtensions;

bool dfc_extensions_are_well_formed(const uint8_t* data, size_t length);
// Whether `extensions` is well formed, as far as this build holds it.
bool dfc_extensions_are_valid(const DfcExtensions* extensions);
static inline bool dfc_extensions_can_be_written(const DfcExtensions* extensions) {
    return extensions->length <= DFC_EXTENSION_CAPACITY;
}

// Human-readable name of a status, for logs and test failures.
const char* dfc_der_status_name(DfcDerStatus status);

#if DFC_ENABLE_DER_DECODER
// Length of the first credential in a padded buffer, or zero for a bad header.
// Checks framing only; use dfc_der_decode to validate the credential.
size_t dfc_der_length(const uint8_t* data, size_t capacity);

#endif
