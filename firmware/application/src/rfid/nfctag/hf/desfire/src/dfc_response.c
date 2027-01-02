#include "dfc_response.h"

#if DFC_ENABLE_DESFIRE_READER

#include <string.h>

static bool input_is_valid(const uint8_t* response, size_t response_len) {
    return response != NULL || response_len == 0;
}

static uint32_t read_u24_le(const uint8_t* value) {
    return (uint32_t)value[0] | ((uint32_t)value[1] << 8) | ((uint32_t)value[2] << 16);
}

static int32_t read_i32_le(const uint8_t* value) {
    uint32_t raw = (uint32_t)value[0] | ((uint32_t)value[1] << 8) | ((uint32_t)value[2] << 16) |
                   ((uint32_t)value[3] << 24);
    int32_t result;
    memcpy(&result, &raw, sizeof(result));
    return result;
}

static DfcResponseAccess decode_access(uint8_t nibble) {
    DfcResponseAccess access = {0};
    if(nibble == DFC_ACCESS_FREE) {
        access.kind = DfcResponseAccessFree;
    } else if(nibble == DFC_ACCESS_DENY) {
        access.kind = DfcResponseAccessDenied;
    } else {
        access.kind = DfcResponseAccessKey;
        access.key_number = nibble;
    }
    return access;
}

static DfcResponseAccessRights decode_access_rights(uint16_t rights) {
    DfcResponseAccessRights decoded = {
        .read = decode_access((uint8_t)(rights >> 12)),
        .write = decode_access(dfc_access_nibble(rights, 8)),
        .read_write = decode_access(dfc_access_nibble(rights, 4)),
        .change = decode_access((uint8_t)(rights & 0x0Fu)),
    };
    return decoded;
}

static DfcResponseVersionPart decode_version_part(const uint8_t* response) {
    DfcResponseVersionPart part = {
        .vendor_id = response[0],
        .type = response[1],
        .subtype = response[2],
        .major_version = response[3],
        .minor_version = response[4],
        .storage_size = response[5],
        .protocol = response[6],
    };
    return part;
}

const char* dfc_response_decode_status_name(DfcResponseDecodeStatus status) {
    switch(status) {
    case DfcResponseDecodeOk:
        return "ok";
    case DfcResponseDecodeMalformed:
        return "malformed";
    case DfcResponseDecodeUnsupported:
        return "unsupported";
    case DfcResponseDecodeBufferTooSmall:
        return "buffer-too-small";
    default:
        return "unknown";
    }
}

DfcResponseDecodeStatus dfc_response_decode_version(
    const uint8_t* response,
    size_t response_len,
    DfcResponseVersion* version) {
    if(!version) return DfcResponseDecodeMalformed;
    memset(version, 0, sizeof(*version));
    if(!input_is_valid(response, response_len) || response_len != DFC_RESPONSE_VERSION_LENGTH)
        return DfcResponseDecodeMalformed;

    DfcResponseVersion decoded = {
        .hardware = decode_version_part(response),
        .software = decode_version_part(response + 7),
        .production_week = response[26],
        .production_year = response[27],
    };
    memcpy(decoded.uid, response + 14, sizeof(decoded.uid));
    memcpy(decoded.batch_number, response + 21, sizeof(decoded.batch_number));
    *version = decoded;
    return DfcResponseDecodeOk;
}

DfcResponseDecodeStatus dfc_response_decode_application_ids(
    const uint8_t* response,
    size_t response_len,
    uint8_t (*aids)[DFC_RESPONSE_AID_LENGTH],
    size_t aid_capacity,
    size_t* aid_count) {
    if(!aid_count) return DfcResponseDecodeMalformed;
    *aid_count = 0;
    if(!input_is_valid(response, response_len) || response_len % DFC_RESPONSE_AID_LENGTH != 0 ||
       (!aids && aid_capacity != 0))
        return DfcResponseDecodeMalformed;

    size_t required = response_len / DFC_RESPONSE_AID_LENGTH;
    *aid_count = required;
    if(aid_capacity < required) return DfcResponseDecodeBufferTooSmall;
    for(size_t i = 0; i < required; i++) {
        const uint8_t* wire = response + i * DFC_RESPONSE_AID_LENGTH;
        // Preserve the complete wire value before writing so callers may decode
        // a response in place.
        const uint8_t first = wire[0];
        const uint8_t middle = wire[1];
        const uint8_t last = wire[2];
        aids[i][0] = last;
        aids[i][1] = middle;
        aids[i][2] = first;
    }
    return DfcResponseDecodeOk;
}

DfcResponseDecodeStatus dfc_response_decode_file_ids(
    const uint8_t* response,
    size_t response_len,
    uint8_t* file_ids,
    size_t file_id_capacity,
    size_t* file_id_count) {
    if(!file_id_count) return DfcResponseDecodeMalformed;
    *file_id_count = 0;
    if(!input_is_valid(response, response_len) || (!file_ids && file_id_capacity != 0))
        return DfcResponseDecodeMalformed;
    *file_id_count = response_len;
    if(file_id_capacity < response_len) return DfcResponseDecodeBufferTooSmall;
    // JNI and other adapters may reuse their response buffer for decoded IDs.
    if(response_len != 0 && file_ids != response) memcpy(file_ids, response, response_len);
    return DfcResponseDecodeOk;
}

DfcResponseDecodeStatus dfc_response_decode_file_settings(
    const uint8_t* response,
    size_t response_len,
    DfcResponseFileSettings* settings) {
    if(!settings) return DfcResponseDecodeMalformed;
    memset(settings, 0, sizeof(*settings));
    if(!input_is_valid(response, response_len) || response_len < 4)
        return DfcResponseDecodeMalformed;

    size_t required_len;
    switch(response[0]) {
    case DFC_FILE_TYPE_STANDARD_DATA:
    case DFC_FILE_TYPE_BACKUP_DATA:
        required_len = 7;
        break;
    case DFC_FILE_TYPE_VALUE:
        required_len = 17;
        break;
    case DFC_FILE_TYPE_LINEAR_RECORD:
    case DFC_FILE_TYPE_CYCLIC_RECORD:
        required_len = 13;
        break;
    case DFC_FILE_TYPE_TRANSACTION_MAC:
    default:
        return DfcResponseDecodeUnsupported;
    }
    // SDM-enabled responses append fields whose presence depends on the SDM
    // options. Do not publish an incomplete typed result for that layout.
    if((response[1] & (uint8_t)~(DFC_COMM_MODE_MASK | DFC_FILE_OPTION_ADDITIONAL_RIGHTS)) != 0)
        return DfcResponseDecodeUnsupported;
    if((response[1] & DFC_FILE_OPTION_ADDITIONAL_RIGHTS) != 0) {
        if(response_len < required_len + 1) return DfcResponseDecodeMalformed;
        if(response[required_len] != 0) return DfcResponseDecodeUnsupported;
        required_len++;
    }
    if(response_len != required_len) return DfcResponseDecodeMalformed;
    uint8_t communication_mode = response[1] & DFC_COMM_MODE_MASK;
    if(communication_mode == 0x02u) communication_mode = DFC_COMM_PLAIN;
    if(communication_mode != DFC_COMM_PLAIN && communication_mode != DFC_COMM_MAC &&
       communication_mode != DFC_COMM_ENCIPHERED)
        return DfcResponseDecodeUnsupported;

    DfcResponseFileSettings decoded = {
        .type = response[0],
        .communication_mode = communication_mode,
        .access_rights_raw = (uint16_t)((uint16_t)response[2] | ((uint16_t)response[3] << 8)),
    };
    decoded.access = decode_access_rights(decoded.access_rights_raw);
    if(decoded.type == DFC_FILE_TYPE_STANDARD_DATA || decoded.type == DFC_FILE_TYPE_BACKUP_DATA) {
        decoded.settings.data.size = read_u24_le(response + 4);
    } else if(decoded.type == DFC_FILE_TYPE_VALUE) {
        decoded.settings.value.lower_limit = read_i32_le(response + 4);
        decoded.settings.value.upper_limit = read_i32_le(response + 8);
        decoded.settings.value.limited_credit_value = read_i32_le(response + 12);
        if((response[16] & (uint8_t)(UINT8_MAX ^ 0x03u)) != 0) return DfcResponseDecodeUnsupported;
        decoded.settings.value.limited_credit_options = response[16];
        decoded.settings.value.limited_credit_enabled = (response[16] & 0x01u) != 0;
    } else {
        decoded.settings.records.record_size = read_u24_le(response + 4);
        decoded.settings.records.max_records = read_u24_le(response + 7);
        decoded.settings.records.current_records = read_u24_le(response + 10);
    }
    *settings = decoded;
    return DfcResponseDecodeOk;
}

DfcResponseDecodeStatus dfc_response_decode_key_settings(
    const uint8_t* response,
    size_t response_len,
    DfcResponseKeySettings* settings) {
    if(!settings) return DfcResponseDecodeMalformed;
    memset(settings, 0, sizeof(*settings));
    if(!input_is_valid(response, response_len) || (response_len != 2 && response_len != 6))
        return DfcResponseDecodeMalformed;

    uint8_t key_type = response[1] & DFC_KEY_TYPE_MASK;
    if(key_type != DFC_KEY_TYPE_DES_2K3DES && key_type != DFC_KEY_TYPE_3K3DES &&
       key_type != DFC_KEY_TYPE_AES)
        return DfcResponseDecodeUnsupported;
    uint8_t key_count = response[1] & DFC_NUM_KEYS_MASK;
    if(key_count > DFC_MAX_KEYS) return DfcResponseDecodeUnsupported;

    DfcResponseKeySettings decoded = {
        .settings_1 = response[0],
        .settings_2 = response[1],
        .key_type = key_type,
        .key_count = key_count,
        .has_key_set_settings = response_len == 6,
    };
    if(response_len == 6) {
        decoded.active_key_set_version = response[2];
        decoded.key_set_count = response[3];
        decoded.max_key_size = response[4];
        decoded.key_set_settings = response[5];
        if(decoded.key_set_count < 2 || decoded.key_set_count > 16 ||
           (decoded.max_key_size != 0x10 && decoded.max_key_size != 0x18))
            return DfcResponseDecodeUnsupported;
    }
    *settings = decoded;
    return DfcResponseDecodeOk;
}

DfcResponseDecodeStatus dfc_response_decode_key_version(
    const uint8_t* response,
    size_t response_len,
    uint8_t* key_version) {
    if(!key_version) return DfcResponseDecodeMalformed;
    *key_version = 0;
    if(!input_is_valid(response, response_len) || response_len != 1)
        return DfcResponseDecodeMalformed;
    *key_version = response[0];
    return DfcResponseDecodeOk;
}

static uint32_t read_le24(const uint8_t* bytes) {
    return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 | (uint32_t)bytes[2] << 16;
}

enum {
    SettingsHeaderLength = 4,
    DataSettingsLength = 7,
    ValueSettingsLength = 17,
    RecordSettingsLength = 13,
    TransactionMacSettingsLength = 6,
};

static size_t settings_body_length(uint8_t type) {
    switch(type) {
    case DFC_FILE_TYPE_STANDARD_DATA:
    case DFC_FILE_TYPE_BACKUP_DATA:
        return DataSettingsLength;
    case DFC_FILE_TYPE_VALUE:
        return ValueSettingsLength;
    case DFC_FILE_TYPE_LINEAR_RECORD:
    case DFC_FILE_TYPE_CYCLIC_RECORD:
        return RecordSettingsLength;
    case DFC_FILE_TYPE_TRANSACTION_MAC:
        return TransactionMacSettingsLength;
    default:
        return 0;
    }
}

DfcResponseDecodeStatus dfc_response_decode_full_file_settings(
    const uint8_t* response,
    size_t response_len,
    DfcResponseFullFileSettings* settings) {
    if(!response || !settings || response_len < SettingsHeaderLength)
        return DfcResponseDecodeMalformed;
    DfcResponseFullFileSettings decoded = {0};
    const uint8_t type = response[0];
    const uint8_t options = response[1];
    size_t length = settings_body_length(type);
    if(!length) return DfcResponseDecodeUnsupported;
    if(response_len < length) return DfcResponseDecodeMalformed;

    // The part every layout has goes through the plain decoder.
    uint8_t body[ValueSettingsLength];
    memcpy(body, response, length);
    body[1] &= (uint8_t)~(DFC_SDM_ENABLED_MASK | DFC_FILE_OPTION_ADDITIONAL_RIGHTS);
    if(type == DFC_FILE_TYPE_TRANSACTION_MAC) {
        decoded.file.type = type;
        decoded.file.communication_mode = body[1];
        decoded.file.access_rights_raw = (uint16_t)(body[2] | (uint16_t)body[3] << 8);
        decoded.file.access = decode_access_rights(decoded.file.access_rights_raw);
        decoded.transaction_mac_key_type = body[4];
        decoded.transaction_mac_key_version = body[5];
    } else {
        const DfcResponseDecodeStatus status =
            dfc_response_decode_file_settings(body, length, &decoded.file);
        if(status != DfcResponseDecodeOk) return status;
    }

    if(options & DFC_FILE_OPTION_ADDITIONAL_RIGHTS) {
        if(length >= response_len) return DfcResponseDecodeMalformed;
        const uint8_t count = response[length++];
        if(count > DFC_MAX_ADDITIONAL_ACCESS_RIGHTS || response_len - length < 2u * count)
            return DfcResponseDecodeMalformed;
        for(size_t i = 0; i < count; i++, length += 2)
            decoded.additional[i] = decode_access_rights(
                (uint16_t)(response[length] | (uint16_t)response[length + 1] << 8));
        decoded.additional_count = count;
    }

    if(options & DFC_SDM_ENABLED_MASK) {
#if DFC_ENABLE_SDM
        if(response_len - length < DFC_SDM_BASE_SETTINGS_LENGTH) return DfcResponseDecodeMalformed;
        decoded.has_sdm = true;
        decoded.file.sdm_enabled = true;
        decoded.sdm.options = response[length];
        decoded.sdm.access_rights =
            (uint16_t)(response[length + 1] | (uint16_t)response[length + 2] << 8);
        length += DFC_SDM_BASE_SETTINGS_LENGTH;
        uint32_t* fields[DFC_SDM_LAYOUT_MAX_FIELDS];
        const size_t count = dfc_sdm_layout_fields(&decoded.sdm, fields);
        if(response_len - length != count * DFC_SDM_OFFSET_LENGTH)
            return DfcResponseDecodeMalformed;
        for(size_t i = 0; i < count; i++, length += DFC_SDM_OFFSET_LENGTH)
            *fields[i] = read_le24(response + length);
#else
        return DfcResponseDecodeUnsupported;
#endif
    }
    if(length != response_len) return DfcResponseDecodeMalformed;
    *settings = decoded;
    return DfcResponseDecodeOk;
}

DfcResponseDecodeStatus dfc_response_decode_file_counters(
    const uint8_t* response,
    size_t response_len,
    uint32_t* read_counter) {
    // The counter and two octets the card keeps to itself.
    if(!response || !read_counter || response_len != 5) return DfcResponseDecodeMalformed;
    *read_counter = read_le24(response);
    return DfcResponseDecodeOk;
}

DfcResponseDecodeStatus dfc_response_decode_delegated_info(
    const uint8_t* response,
    size_t response_len,
    DfcResponseDelegatedInfo* info) {
    if(!response || !info || response_len != 8) return DfcResponseDecodeMalformed;
    DfcResponseDelegatedInfo decoded = {
        .slot_version = response[0],
        .quota_limit = (uint16_t)(response[1] | (uint16_t)response[2] << 8),
        .free_blocks = (uint16_t)(response[3] | (uint16_t)response[4] << 8),
        .aid = {response[7], response[6], response[5]},
    };
    *info = decoded;
    return DfcResponseDecodeOk;
}

DfcResponseDecodeStatus
    dfc_response_decode_df_name(const uint8_t* record, size_t record_len, DfcResponseDfName* name) {
    const size_t header = DFC_RESPONSE_AID_LENGTH + 2;
    if(!record || !name || record_len < header ||
       record_len - header > DFC_RESPONSE_DF_NAME_MAX_LENGTH)
        return DfcResponseDecodeMalformed;
    DfcResponseDfName decoded = {
        .aid = {record[2], record[1], record[0]},
        .file_id = (uint16_t)(record[3] | (uint16_t)record[4] << 8),
        .name_length = record_len - header,
    };
    memcpy(decoded.name, record + header, decoded.name_length);
    *name = decoded;
    return DfcResponseDecodeOk;
}

#endif
