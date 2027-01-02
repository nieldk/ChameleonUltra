/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_file.h"

#include <string.h>

#include "dfc_tlv.h"

const char* dfc_der_status_name(DfcDerStatus status) {
    switch(status) {
    case DfcDerOk:
        return "ok";
    case DfcDerMalformed:
        return "malformed";
    case DfcDerUnsupported:
        return "unsupported";
    case DfcDerCapacity:
        return "capacity";
    }
    return "unknown";
}

const char* dfc_card_type_name(uint8_t type) {
    static const struct {
        uint8_t type;
        const char* name;
    } names[] = {
        {DfcCardDesfireEv1, "MIFARE DESFire EV1"},
        {DfcCardDesfireEv2, "MIFARE DESFire EV2"},
        {DfcCardDesfireEv3, "MIFARE DESFire EV3"},
        {DfcCardMini, "MIFARE Mini"},
        {DfcCardClassic1K, "MIFARE Classic 1K"},
        {DfcCardClassic4K, "MIFARE Classic 4K"},
        {DfcCardUltralight, "MIFARE Ultralight"},
        {DfcCardUltralightC, "MIFARE Ultralight C"},
        {DfcCardUltralightEv1, "MIFARE Ultralight EV1"},
        {DfcCardUltralightAes, "MIFARE Ultralight AES"},
        {DfcCardPlus, "MIFARE Plus"},
        {DfcCardGen4, "Ultimate Magic Card"},
    };
    for(size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if(names[i].type == type) return names[i].name;
    return NULL;
}

bool dfc_card_type_is_desfire(uint8_t type) {
    return type >= DfcCardDesfireEv1 && type <= DfcCardDesfireEv3;
}

// ------------------------------------------------------------------- probe ---

// The version and type are read. Decides what they mean.
static DfcModelStatus judge(const DfcFileInfo* info) {
    if(info->version < DFC_MIN_READ_FORMAT_VERSION || info->version > DFC_FORMAT_VERSION)
        return DfcModelUnsupported;
    // Versions before 8 hold DESFire cards only.
    if(info->version < 8)
        return dfc_card_type_is_desfire(info->card_type) ? DfcModelOk : DfcModelMalformed;
    return dfc_card_type_name(info->card_type) ? DfcModelOk : DfcModelUnsupported;
}

// Reads one header at the start of `head` and steps over it, or over the whole
// component when `value` is wanted. The full decoder judges the outer lengths.
static DfcModelStatus probe_tlv(TC_bytes* head, uint8_t tag, uint8_t* value) {
    static const TC_TLV_limits limits = DFC_TLV_LIMITS;
    TC_TLV_element element = {0};
    TC_TLV_result result = value ? TC_TLV_read(*head, TC_TLV_DER, &limits, &element) :
                                   TC_TLV_header_read(*head, TC_TLV_DER, &limits, &element.header);
    if(result == TC_TLV_MORE) return DfcModelCapacity;
    if(result != TC_TLV_OK || element.header.tag[0] != tag) return DfcModelMalformed;
    size_t length = element.header.header_length;
    if(value) {
        // A small non-negative INTEGER.
        if(element.value.length != 1 || element.value.data[0] >= 0x80) return DfcModelMalformed;
        *value = element.value.data[0];
        length = element.encoded.length;
    }
    head->data += length;
    head->length -= length;
    return DfcModelOk;
}

static DfcModelStatus probe_binary(TC_bytes head, DfcFileInfo* info) {
    DfcModelStatus status = probe_tlv(&head, DFC_DER_CREDENTIAL_TAG, NULL);
    if(status == DfcModelOk) status = probe_tlv(&head, 0x80, &info->version);
    if(status != DfcModelOk) return status;
    status = probe_tlv(&head, 0xA1, NULL);
    if(status == DfcModelOk) status = probe_tlv(&head, 0x80, &info->card_type);
    // A newer version may have moved the type. Its number is answer enough.
    if(status != DfcModelOk && info->version <= DFC_FORMAT_VERSION) return status;
    return judge(info);
}

// The start of a text file, consumed a line at a time.
typedef struct {
    const uint8_t* data;
    size_t left;
    DfcModelStatus status;
} Head;

typedef struct {
    const char* data;
    size_t length;
} Span;

static bool span_is(Span span, const char* text) {
    return span.length == strlen(text) && memcmp(span.data, text, span.length) == 0;
}

// The next line that counts, split at its colon.
static bool head_line(Head* head, Span* key, Span* value) {
    while(head->status == DfcModelOk) {
        const uint8_t* end = head->left ? memchr(head->data, '\n', head->left) : NULL;
        if(!end) {
            head->status = DfcModelCapacity;
            break;
        }
        Span line = {(const char*)head->data, (size_t)(end - head->data)};
        head->data += line.length + 1;
        head->left -= line.length + 1;
        if(line.length == 0 || line.data[0] == '#') continue;
        const char* colon = memchr(line.data, ':', line.length);
        size_t before = colon ? (size_t)(colon - line.data) : 0;
        if(before == 0 || line.length < before + 3 || colon[1] != ' ') {
            head->status = DfcModelMalformed;
            break;
        }
        *key = (Span){line.data, before};
        *value = (Span){colon + 2, line.length - before - 2};
        return true;
    }
    return false;
}

static uint8_t text_card_type(Span key, Span value) {
    static const uint8_t types[] = {
        DfcCardDesfireEv1,
        DfcCardDesfireEv2,
        DfcCardDesfireEv3,
        DfcCardMini,
        DfcCardClassic1K,
        DfcCardClassic4K,
        DfcCardUltralight,
        DfcCardUltralightC,
        DfcCardUltralightEv1,
        DfcCardUltralightAes,
        DfcCardPlus,
        DfcCardGen4};
    bool generation = span_is(key, "Card Generation");
    if(!generation && !span_is(key, "Card Type")) return DfcCardUnknown;
    for(size_t i = 0; i < sizeof(types); i++) {
        if(dfc_card_type_is_desfire(types[i]) != generation) continue;
        const char* name = dfc_card_type_name(types[i]);
        if(generation) name += sizeof("MIFARE DESFire ") - 1;
        if(span_is(value, name)) return types[i];
    }
    return DfcCardUnknown;
}

static DfcModelStatus probe_text(Head* head, DfcFileInfo* info) {
    Span key, value;
    static const char filetype[] = "Filetype: DFC Credential\n";
    size_t compared = head->left < sizeof(filetype) - 1 ? head->left : sizeof(filetype) - 1;
    // Only comments and blank lines may come before it. This turns away a file of
    // another kind without waiting for the end of its first line.
    if(compared && head->data[0] != '#' && head->data[0] != '\n' &&
       memcmp(head->data, filetype, compared) != 0)
        return DfcModelMalformed;
    if(!head_line(head, &key, &value)) return head->status;
    if(!span_is(key, "Filetype") || !span_is(value, "DFC Credential")) return DfcModelMalformed;
    if(!head_line(head, &key, &value)) return head->status;
    if(!span_is(key, "Version") || value.length > 3 || value.data[0] == '0')
        return DfcModelMalformed;
    unsigned version = 0;
    for(size_t i = 0; i < value.length; i++) {
        if(value.data[i] < '0' || value.data[i] > '9') return DfcModelMalformed;
        version = version * 10 + (unsigned)(value.data[i] - '0');
    }
    info->version = version > UINT8_MAX ? UINT8_MAX : (uint8_t)version;
    if(head_line(head, &key, &value)) {
        info->card_type = text_card_type(key, value);
        if(info->card_type == DfcCardUnknown && info->version <= DFC_FORMAT_VERSION &&
           !(info->version == DFC_FORMAT_VERSION && span_is(key, "Card Type")))
            return DfcModelMalformed;
    } else if(version <= DFC_FORMAT_VERSION) {
        return head->status;
    }
    return judge(info);
}

DfcModelStatus dfc_file_probe(const uint8_t* data, size_t length, DfcFileInfo* info) {
    if(!info) return DfcModelMalformed;
    memset(info, 0, sizeof(*info));
    if(!data || length == 0) return DfcModelCapacity;
    info->text = data[0] != DFC_DER_CREDENTIAL_TAG;
    if(!info->text) return probe_binary((TC_bytes){data, length}, info);
    Head head = {data, length, DfcModelOk};
    return probe_text(&head, info);
}

// -------------------------------------------------------------- extensions ---

bool dfc_extensions_are_well_formed(const uint8_t* data, size_t length) {
    DfcTlvSlice slice = {data, length};
    if(slice.len > DFC_EXTENSION_MAX) return false;
    uint8_t last = 0;
    while(slice.len) {
        DfcTlv tlv;
        if(!dfc_tlv_next(&slice, &tlv)) return false;
        if(tlv.tag < DFC_EXTENSION_TAG_MIN || tlv.tag <= last) return false;
        last = tlv.tag;
    }
    return true;
}

bool dfc_extensions_are_valid(const DfcExtensions* extensions) {
#if DFC_EXTENSION_CAPACITY > 0
    if(dfc_extensions_can_be_written(extensions))
        return dfc_extensions_are_well_formed(extensions->data, extensions->length);
#endif
    return extensions->length <= DFC_EXTENSION_MAX;
}

#if DFC_ENABLE_DER_DECODER

bool dfc_extensions_split(DfcTlvSlice* root, DfcTlvSlice* extensions) {
    DfcTlvSlice rest = *root;
    while(rest.len && rest.p[0] < DFC_EXTENSION_TAG_MIN) {
        DfcTlv tlv;
        if(!dfc_tlv_next(&rest, &tlv)) return false;
    }
    root->len -= rest.len;
    *extensions = rest;
    return dfc_extensions_are_well_formed(rest.p, rest.len);
}

size_t dfc_der_length(const uint8_t* data, size_t capacity) {
    if(!data) return 0;
    // A larger buffer is fine. A larger file is not.
    if(capacity > DFC_DER_MAX_SIZE) capacity = DFC_DER_MAX_SIZE;
    DfcTlvSlice input = {data, capacity};
    DfcTlv tlv;
    if(!dfc_tlv_next(&input, &tlv) || tlv.tag != DFC_DER_CREDENTIAL_TAG) return 0;
    return capacity - input.len;
}

#endif // DFC_ENABLE_DER_DECODER
