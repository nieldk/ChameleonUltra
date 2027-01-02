#include "dfc_text.h"

#include <stdio.h>
#include <string.h>

// File type codes, from the table in section 1.5.

#if DFC_ENABLE_TEXT_CODEC && DFC_ENABLE_DESFIRE

bool dfc_credential_content_is_binary(const uint8_t* content, size_t len) {
    return content && len > 0 && content[0] == DFC_DER_CREDENTIAL_TAG;
}

#define TYPE_STANDARD 0x00u
#define TYPE_BACKUP   0x01u
#define TYPE_VALUE    0x02u
#define TYPE_LINEAR   0x03u
#define TYPE_CYCLIC   0x04u
#define TYPE_TMAC     0x05u

#define U24_MAX 16777215u
#define U32_MAX 4294967295u

// Key spelling buffers. A parent is "PICC" or "Application NN", a prefix adds
// " File FF", and a key adds the longest suffix of the section 2.1.6 table.
#define PARENT_MAX 16
#define PREFIX_MAX 40
#define KEY_MAX    DFC_TEXT_KEY_MAX

static const char* const GENERATION_NAMES[] = {"EV1", "EV2", "EV3"};
static const char* const AUTH_NAMES[] = {"D40", "ISO", "AES"};
static const char* const AUTH_COMMAND_NAMES[] =
    {"D40", "ISO", "AES", "EV2First", "EV2NonFirst", "ISO7816"};
static const uint8_t AUTH_COMMAND_BITS[] = {
    DFC_AUTH_COMMAND_D40,
    DFC_AUTH_COMMAND_ISO_NATIVE,
    DFC_AUTH_COMMAND_AES,
    DFC_AUTH_COMMAND_EV2_FIRST,
    DFC_AUTH_COMMAND_EV2_NON_FIRST,
    DFC_AUTH_COMMAND_ISO7816};
static const char* const FILE_TYPE_NAMES[] =
    {"Standard Data", "Backup Data", "Value", "Linear Record", "Cyclic Record", "Transaction MAC"};

static bool type_is_data(uint8_t type) {
    return type == TYPE_STANDARD || type == TYPE_BACKUP;
}

static bool type_is_record(uint8_t type) {
    return type == TYPE_LINEAR || type == TYPE_CYCLIC;
}

static uint8_t text_auth_command_for(size_t index) {
    if(index == 2) return DFC_CMD_AUTHENTICATE_AES;
    if(index == 1) return DFC_CMD_AUTHENTICATE_ISO;
    return DFC_CMD_AUTHENTICATE_LEGACY;
}

// Stored key length is fixed by the key type (section 1.4); 8-octet DES is held
// as 16, which is what the model already carries.
// ------------------------------------------------------------------ parser ---

static DfcCredential* credential_of(const DfcTextReader* p) {
    return p->model;
}

static bool req_auth_commands(DfcTextReader* p, const char* key, uint8_t* commands) {
    DfcTextLine line;
    if(!dfc_text_required(p, key, &line)) return false;
    if(line.value_len == 4 && memcmp(line.value, "None", 4) == 0) {
        *commands = 0;
        return true;
    }
    size_t at = 0;
    uint8_t result = 0;
    for(size_t i = 0; i < sizeof(AUTH_COMMAND_BITS); i++) {
        size_t length = strlen(AUTH_COMMAND_NAMES[i]);
        if(at + length <= line.value_len &&
           memcmp(line.value + at, AUTH_COMMAND_NAMES[i], length) == 0 &&
           (at + length == line.value_len || (at + length + 2 <= line.value_len &&
                                              memcmp(line.value + at + length, ", ", 2) == 0))) {
            result |= AUTH_COMMAND_BITS[i];
            at += length;
            if(at == line.value_len) break;
            at += 2;
        }
    }
    if(at != line.value_len || result == 0) {
        return dfc_text_fail(p, line.number, "%s: invalid command set or order", key);
    }
    *commands = result;
    return true;
}

static bool
    opt_preferred_auth_command(DfcTextReader* p, const char* key, bool* present, uint8_t* command) {
    *present = false;
    DfcTextLine line;
    if(!dfc_text_lookup(p, key, &line, true)) return !p->failed;
    for(size_t i = 0; i < sizeof(AUTH_COMMAND_BITS); i++) {
        size_t len = strlen(AUTH_COMMAND_NAMES[i]);
        if(line.value_len == len && memcmp(line.value, AUTH_COMMAND_NAMES[i], len) == 0) {
            *present = true;
            *command = AUTH_COMMAND_BITS[i];
            return true;
        }
    }
    return dfc_text_fail(p, line.number, "%s: expected one authentication command", key);
}

static bool opt_iso_file_id(DfcTextReader* p, const char* key, bool* present, uint16_t* value) {
    *present = false;
    DfcTextLine l;
    if(!dfc_text_lookup(p, key, &l, true)) return !p->failed;
    size_t n = 0;
    if(!dfc_text_hex_count(p, &l, key, &n)) return false;
    if(n != 2) return dfc_text_fail(p, l.number, "%s: expected 2 octets", key);
    uint8_t raw[2];
    dfc_text_hex_decode(&l, raw, 2);
    uint16_t v = (uint16_t)((raw[0] << 8) | raw[1]);
    if(!dfc_credential_can_hold_iso_file_id(credential_of(p), v))
        return dfc_text_fail(p, l.number, "%s: %04X is reserved", key, v);
    *present = true;
    *value = v;
    return true;
}

// `app` selects an application, NULL the PICC record.
static bool
    parse_keys(DfcTextReader* p, const char* prefix, uint8_t key_settings_2, DfcApplication* app) {
    char key[KEY_MAX];
    uint8_t* versions = app ? app->key_versions : credential_of(p)->picc_key_versions;
    snprintf(key, sizeof(key), "%s Key Count", prefix);
    uint32_t count = 0;
    if(!dfc_text_req_uint(p, key, 0, 14, &count)) return false;
    if(count > DFC_MAX_KEYS) {
        return dfc_text_fail_class(
            p, DfcTextCapacity, 0, "%s: %u keys exceed this build", key, (unsigned)count);
    }
    size_t want = dfc_credential_key_length(key_settings_2);
    if(!dfc_credential_keys_resize(credential_of(p), app, (size_t)count, want)) {
        return dfc_text_fail_class(
            p, DfcTextCapacity, 0, "%s: %u keys do not fit", key, (unsigned)count);
    }
    for(size_t i = 0; i < count; i++) {
        uint8_t key_buf[DFC_MAX_KEY_LEN] = {0};
        snprintf(key, sizeof(key), "%s Key %02X", prefix, (unsigned)i);
        bool ok = dfc_text_req_hex(p, key, key_buf, want);
        if(ok && !dfc_credential_set_key(credential_of(p), app, i, key_buf, want)) {
            dfc_secure_wipe(key_buf, sizeof(key_buf));
            return dfc_text_fail_class(p, DfcTextCapacity, 0, "%s: no room for keys", prefix);
        }
        dfc_secure_wipe(key_buf, sizeof(key_buf));
        if(!ok) return false;
        snprintf(key, sizeof(key), "%s Key %02X Version", prefix, (unsigned)i);
        if(!dfc_text_req_hex(p, key, &versions[i], 1)) return false;
    }
    return true;
}

static bool parse_sdm(DfcTextReader* p, const char* prefix, DfcFile* f) {
    char key[KEY_MAX];
    snprintf(key, sizeof(key), "%s SDM Options", prefix);
    DfcTextLine probe;
    if(!dfc_text_lookup(p, key, &probe, false)) return !p->failed;
#if DFC_ENABLE_SDM
    if(!dfc_text_req_hex(p, key, &f->state.data.sdm.options, 1)) return false;
    snprintf(key, sizeof(key), "%s SDM Access Rights", prefix);
    uint8_t rights[2];
    if(!dfc_text_req_hex(p, key, rights, 2)) return false;
    f->state.data.sdm.access_rights = (uint16_t)((rights[0] << 8) | rights[1]);

    static const char* const OFFSETS[] = {
        "UID Offset",
        "Counter Offset",
        "PICC Data Offset",
        "MAC Input Offset",
        "MAC Offset",
        "Encrypted File Offset"};
    static const DfcSdmFlag flags[] = {
        DfcSdmFlagUidOffset,
        DfcSdmFlagCounterOffset,
        DfcSdmFlagPiccDataOffset,
        DfcSdmFlagMacInputOffset,
        DfcSdmFlagMacOffset,
        DfcSdmFlagEncryptedFile};
    uint32_t* values[] = {
        &f->state.data.sdm.uid_offset,
        &f->state.data.sdm.counter_offset,
        &f->state.data.sdm.picc_data_offset,
        &f->state.data.sdm.mac_input_offset,
        &f->state.data.sdm.mac_offset,
        &f->state.data.sdm.encrypted_file_offset};
    for(size_t i = 0; i < 6; i++) {
        snprintf(key, sizeof(key), "%s SDM %s", prefix, OFFSETS[i]);
        bool present = false;
        if(!dfc_text_opt_uint(p, key, 0, U24_MAX, values[i], &present)) return false;
        dfc_file_sdm_flag_set(f, flags[i], present);
    }

    bool has_length = false;
    uint32_t length = 0;
    snprintf(key, sizeof(key), "%s SDM Encrypted File Length", prefix);
    if(!dfc_text_opt_uint(p, key, 0, U24_MAX, &length, &has_length)) return false;
    // The encrypted offset and its length occur together.
    if(has_length != dfc_file_sdm_flag_is_set(f, DfcSdmFlagEncryptedFile)) {
        return dfc_text_fail(p, 0, "%s: SDM encrypted offset and length occur together", prefix);
    }
    f->state.data.sdm.encrypted_file_length = length;

    snprintf(key, sizeof(key), "%s SDM Counter Limit", prefix);
    bool has_limit = false;
    if(!dfc_text_opt_uint(p, key, 0, U24_MAX, &f->state.data.sdm.counter_limit, &has_limit)) {
        return false;
    }
    dfc_file_sdm_flag_set(f, DfcSdmFlagCounterLimit, has_limit);
    snprintf(key, sizeof(key), "%s SDM Read Counter", prefix);
    if(!dfc_text_req_uint(p, key, 0, U24_MAX, &f->state.data.sdm_read_counter)) return false;
    dfc_file_sdm_flag_set(f, DfcSdmFlagEnabled, true);
    return true;
#else
    (void)f;
    // The field is recognized but the build omits the feature.
    return dfc_text_fail_class(
        p, DfcTextUnsupported, 0, "%s SDM Options: not in this build", prefix);
#endif
}

static bool parse_data_contents(DfcTextReader* p, const char* prefix, DfcFile* f) {
    char key[KEY_MAX];
    snprintf(key, sizeof(key), "%s Size", prefix);
    uint32_t size = 0;
    if(!dfc_text_req_uint(p, key, 1, U24_MAX, &size)) return false;
    if(!dfc_file_set_declared_size(f, size)) return false;

    snprintf(key, sizeof(key), "%s Data", prefix);
    DfcTextLine l;
    size_t n = 0;
    bool has_data = dfc_text_lookup(p, key, &l, true);
    if(p->failed) return false;
    if(has_data) {
        if(!dfc_text_hex_count(p, &l, key, &n)) return false;
        if(n > size) return dfc_text_fail(p, l.number, "%s: Data longer than Size", prefix);
        if(!dfc_file_resize(credential_of(p), f, n)) {
            return dfc_text_fail_class(
                p, DfcTextCapacity, l.number, "%s: %u octets do not fit", prefix, (unsigned)n);
        }
        uint8_t* dst = dfc_file_data(credential_of(p), f);
        if(!dst)
            return dfc_text_fail_class(
                p, DfcTextCapacity, l.number, "%s: no room for Data", prefix);
        dfc_text_hex_decode(&l, dst, n);
    }

    snprintf(key, sizeof(key), "%s Data Complete", prefix);
    if(!dfc_text_req_bool(p, key, &f->contents_complete)) return false;
    if(f->contents_complete && f->data_len != size) {
        return dfc_text_fail(p, 0, "%s: Data Complete is 1 but Data length is not Size", prefix);
    }
    return parse_sdm(p, prefix, f);
}

static bool parse_value_contents(DfcTextReader* p, const char* prefix, DfcFile* f) {
    char key[KEY_MAX];
    snprintf(key, sizeof(key), "%s Value Lower Limit", prefix);
    if(!dfc_text_req_int32(p, key, &f->state.value.lower_limit)) return false;
    snprintf(key, sizeof(key), "%s Value Upper Limit", prefix);
    if(!dfc_text_req_int32(p, key, &f->state.value.upper_limit)) return false;
    snprintf(key, sizeof(key), "%s Value", prefix);
    if(!dfc_text_req_int32(p, key, &f->state.value.current)) return false;
    if(f->state.value.lower_limit > f->state.value.current ||
       f->state.value.current > f->state.value.upper_limit) {
        return dfc_text_fail(p, 0, "%s: Value outside its own limits", prefix);
    }
    snprintf(key, sizeof(key), "%s Limited Credit", prefix);
    if(!dfc_text_req_hex(p, key, &f->state.value.limited_credit, 1)) return false;
    snprintf(key, sizeof(key), "%s Limited Credit Value", prefix);
    return dfc_text_opt_nonnegative_int32(p, key, &f->state.value.limited_credit_value);
}

static bool parse_record_contents(DfcTextReader* p, const char* prefix, DfcFile* f) {
    char key[KEY_MAX];
    uint32_t rsize = 0, rmax = 0, rcount = 0;
    snprintf(key, sizeof(key), "%s Record Size", prefix);
    if(!dfc_text_req_uint(p, key, 1, U24_MAX, &rsize)) return false;
    snprintf(key, sizeof(key), "%s Max Records", prefix);
    if(!dfc_text_req_uint(p, key, 1, U24_MAX, &rmax)) return false;
    snprintf(key, sizeof(key), "%s Record Count", prefix);
    if(!dfc_text_req_uint(p, key, 0, U24_MAX, &rcount)) return false;
    if(rcount > rmax) return dfc_text_fail(p, 0, "%s: Max Records below Record Count", prefix);
    if(f->type == TYPE_CYCLIC && rmax < 2) {
        return dfc_text_fail(p, 0, "%s: cyclic Max Records below 2", prefix);
    }
    f->state.record.size = (uint32_t)rsize;
    f->state.record.max_records = (uint32_t)rmax;
    f->state.record.count = (uint32_t)rcount;

    // Decode contiguous record lines in one forward pass so streaming readers
    // never need lookahead past the current line window. Because `f` is the
    // newest file, its slice sits at the end of `file_pool` and grows in place.
    size_t stored = 0;
    while(true) {
        snprintf(key, sizeof(key), "%s Record %02X", prefix, (unsigned)stored);
        DfcTextLine l;
        if(!dfc_text_lookup(p, key, &l, true)) {
            if(p->failed) return false;
            break;
        }
        if(stored >= rcount) {
            return dfc_text_fail(p, 0, "%s: more records than Record Count", prefix);
        }
        size_t n = 0;
        if(!dfc_text_hex_count(p, &l, key, &n)) return false;
        if(n != rsize) return dfc_text_fail(p, l.number, "%s: length is not Record Size", key);
        DfcCredential* cred = credential_of(p);
        if(stored == 0) {
            if(!dfc_file_resize(cred, f, (size_t)rsize)) {
                return dfc_text_fail_class(
                    p, DfcTextCapacity, 0, "%s: records do not fit", prefix);
            }
        } else {
            if((size_t)f->data_offset + f->data_len != cred->file_pool_used ||
               (size_t)rsize > (size_t)DFC_MAX_FILE_DATA - f->data_len ||
               (size_t)rsize > (size_t)DFC_FILE_POOL_SIZE - cred->file_pool_used) {
                return dfc_text_fail_class(
                    p, DfcTextCapacity, 0, "%s: records do not fit", prefix);
            }
            f->data_len = (DfcFilePoolSize)(f->data_len + rsize);
            cred->file_pool_used = (DfcFilePoolSize)(cred->file_pool_used + rsize);
        }
        uint8_t* dst = dfc_file_data(cred, f);
        if(!dst)
            return dfc_text_fail_class(p, DfcTextCapacity, 0, "%s: no room for records", prefix);
        dfc_text_hex_decode(&l, dst + stored * (size_t)rsize, (size_t)rsize);
        stored++;
    }

    snprintf(key, sizeof(key), "%s Record Complete", prefix);
    if(!dfc_text_req_bool(p, key, &f->contents_complete)) return false;
    if(f->contents_complete && stored != rcount) {
        return dfc_text_fail(p, 0, "%s: Record Complete is 1 but records are missing", prefix);
    }

    return true;
}

static bool parse_transaction_mac_contents(DfcTextReader* p, const char* prefix, DfcFile* f) {
#if DFC_ENABLE_TRANSACTION_MAC
    char key[KEY_MAX];
    snprintf(key, sizeof(key), "%s Transaction Counter", prefix);
    if(!dfc_text_req_uint(p, key, 0, UINT32_MAX, &f->state.transaction_mac.counter)) return false;
    snprintf(key, sizeof(key), "%s Transaction MAC", prefix);
    if(!dfc_text_req_hex(
           p, key, f->state.transaction_mac.mac, sizeof(f->state.transaction_mac.mac))) {
        return false;
    }
    snprintf(key, sizeof(key), "%s Transaction Key Type", prefix);
    uint32_t key_type = 0;
    if(!dfc_text_req_uint(p, key, 0, 0xFF, &key_type)) return false;
    f->state.transaction_mac.key_type = (uint8_t)key_type;
    snprintf(key, sizeof(key), "%s Transaction Key Version", prefix);
    if(!dfc_text_req_hex(p, key, &f->state.transaction_mac.key_version, 1)) return false;
    snprintf(key, sizeof(key), "%s Transaction Key", prefix);
    if(!dfc_text_req_hex(
           p, key, f->state.transaction_mac.key, sizeof(f->state.transaction_mac.key)))
        return false;
    snprintf(key, sizeof(key), "%s Previous Reader ID", prefix);
    return dfc_text_req_hex(
        p,
        key,
        f->state.transaction_mac.previous_reader_id,
        sizeof(f->state.transaction_mac.previous_reader_id));
#else
    (void)f;
    // The field is recognized but the build omits the feature.
    return dfc_text_fail_class(
        p, DfcTextUnsupported, 0, "%s: transaction MAC is not in this build", prefix);
#endif
}

static bool parse_files(DfcTextReader* p, const char* parent, size_t owner) {
    char key[KEY_MAX];
    char prefix[PREFIX_MAX];
    snprintf(key, sizeof(key), "%s File Count", parent);
    uint32_t count = 0;
    if(!dfc_text_req_uint(p, key, 0, DFC_EV1_MAX_FILES_PER_APP, &count)) return false;

    for(size_t i = 0; i < count; i++) {
        snprintf(prefix, sizeof(prefix), "%s File %02X", parent, (unsigned)i);
        if(credential_of(p)->num_files >= DFC_MAX_FILES) {
            return dfc_text_fail_class(
                p, DfcTextCapacity, 0, "%s: file does not fit this build", prefix);
        }
        DfcFile* f = &credential_of(p)->files[credential_of(p)->num_files];
        memset(f, 0, sizeof(*f));
        f->app_index = (uint8_t)owner;
        f->data_offset = DFC_FILE_POOL_NONE;

        snprintf(key, sizeof(key), "%s Number", prefix);
        if(!dfc_text_req_hex(p, key, &f->number, 1)) return false;
        if(f->number > DFC_EV1_MAX_FILE_NUMBER) {
            return dfc_text_fail(p, 0, "%s Number: %02X above 1F", prefix, f->number);
        }
        for(size_t j = 0; j < credential_of(p)->num_files; j++) {
            if(credential_of(p)->files[j].app_index == owner &&
               credential_of(p)->files[j].number == f->number) {
                return dfc_text_fail(p, 0, "%s Number: duplicate %02X", prefix, f->number);
            }
        }

        snprintf(key, sizeof(key), "%s Type", prefix);
        size_t type_index = 0;
        if(!dfc_text_req_token(p, key, FILE_TYPE_NAMES, 6, &type_index)) return false;
        f->type = (uint8_t)type_index;

        snprintf(key, sizeof(key), "%s Communication Settings", prefix);
        if(!dfc_text_req_hex(p, key, &f->comm_settings, 1)) return false;

        snprintf(key, sizeof(key), "%s Access Rights", prefix);
        uint8_t rights[2];
        if(!dfc_text_req_hex(p, key, rights, 2)) return false;
        f->access_rights = (uint16_t)((rights[0] << 8) | rights[1]);

        if((f->comm_settings & DFC_FILE_OPTION_ADDITIONAL_RIGHTS) != 0) {
            if(p->format_version < 7) {
                return dfc_text_fail(
                    p,
                    0,
                    "%s Communication Settings: additional access rights require format 7",
                    prefix);
            }
            snprintf(key, sizeof(key), "%s Additional Access Rights Count", prefix);
            uint32_t additional_count = 0;
            bool has_additional_count = false;
            if(!dfc_text_opt_uint(
                   p,
                   key,
                   0,
                   DFC_MAX_ADDITIONAL_ACCESS_RIGHTS,
                   &additional_count,
                   &has_additional_count)) {
                return false;
            }
            if(has_additional_count) {
                f->additional_access_rights_count = (uint8_t)additional_count;
                for(size_t rights_index = 0; rights_index < additional_count; rights_index++) {
                    snprintf(
                        key,
                        sizeof(key),
                        "%s Additional Access Rights %02X",
                        prefix,
                        (unsigned)rights_index);
                    if(!dfc_text_req_hex(p, key, rights, 2)) return false;
                    f->additional_access_rights[rights_index] =
                        (uint16_t)((rights[0] << 8) | rights[1]);
                }
            }
        }

        snprintf(key, sizeof(key), "%s ISO File ID", prefix);
        if(!opt_iso_file_id(p, key, &f->has_iso_file_id, &f->iso_file_id)) return false;

        // The count moves before the contents so the pool slice belongs to a
        // file the model already owns.
        credential_of(p)->num_files++;

        if(type_is_data(f->type)) {
            if(!parse_data_contents(p, prefix, f)) return false;
        } else if(f->type == TYPE_VALUE) {
            if(!parse_value_contents(p, prefix, f)) return false;
        } else if(type_is_record(f->type)) {
            if(!parse_record_contents(p, prefix, f)) return false;
        } else if(f->type == TYPE_TMAC) {
            if(!parse_transaction_mac_contents(p, prefix, f)) return false;
        } else {
            return dfc_text_fail_class(p, DfcTextUnsupported, 0, "%s Type: unsupported", prefix);
        }
    }
    return true;
}

static bool parse_capability_data(DfcTextReader* p, const char* prefix, DfcApplication* app) {
    char key[KEY_MAX];
    snprintf(key, sizeof(key), "%s Capability Data", prefix);
    DfcTextLine probe;
    if(!dfc_text_lookup(p, key, &probe, false)) return !p->failed;
#if DFC_ENABLE_APPLICATION_CAPABILITY_DATA
    if(!dfc_text_req_hex(p, key, app->capability_data, sizeof(app->capability_data))) return false;
    app->has_capability_data = true;
    return true;
#else
    (void)app;
    // The field is recognized but the build omits the feature.
    return dfc_text_fail_class(p, DfcTextUnsupported, 0, "%s: not in this build", key);
#endif
}

static bool parse_delegated(DfcTextReader* p, const char* prefix, DfcApplication* app) {
    char key[KEY_MAX];
    snprintf(key, sizeof(key), "%s Delegated Slot Number", prefix);
    DfcTextLine probe;
    if(!dfc_text_lookup(p, key, &probe, false)) return !p->failed;
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    uint32_t slot = 0, quota = 0, free_blocks = 0;
    if(!dfc_text_req_uint(p, key, 0, 0xFFFFu, &slot)) return false;
    snprintf(key, sizeof(key), "%s Delegated Slot Version", prefix);
    if(!dfc_text_req_hex(p, key, &app->delegated_slot_version, 1)) return false;
    snprintf(key, sizeof(key), "%s Delegated Quota Limit", prefix);
    if(!dfc_text_req_uint(p, key, 0, 0xFFFFu, &quota)) return false;
    snprintf(key, sizeof(key), "%s Delegated Free Blocks", prefix);
    if(!dfc_text_req_uint(p, key, 0, 0xFFFFu, &free_blocks)) return false;
    snprintf(key, sizeof(key), "%s Delegated Format Disabled", prefix);
    if(!dfc_text_opt_bool(p, key, &app->delegated_format_disabled)) return false;
    if(free_blocks > quota) {
        return dfc_text_fail(p, 0, "%s Delegated Free Blocks: exceeds the quota", prefix);
    }
    app->delegated_slot_number = (uint16_t)slot;
    app->delegated_quota_limit = (uint16_t)quota;
    app->delegated_free_blocks = (uint16_t)free_blocks;
    app->delegated = true;
    return true;
#else
    (void)app;
    return dfc_text_fail_class(p, DfcTextUnsupported, 0, "%s: not in this build", key);
#endif
}

static bool parse_key_sets(DfcTextReader* p, const char* prefix, DfcApplication* app) {
#if DFC_ENABLE_KEY_SETS
    char key[KEY_MAX];
    char name[PREFIX_MAX];
    uint32_t key_count = 0, max_size = 0, count = 0;
    snprintf(key, sizeof(key), "%s Key Set Key Count", prefix);
    if(!dfc_text_req_uint(p, key, 1, DFC_MAX_KEYS, &key_count)) return false;
    snprintf(key, sizeof(key), "%s Key Set Maximum Key Size", prefix);
    if(!dfc_text_req_uint(p, key, 16, 24, &max_size)) return false;
    if(max_size != 16 && max_size != 24) {
        return dfc_text_fail(p, 0, "%s: maximum key size shall be 16 or 24", key);
    }
    snprintf(key, sizeof(key), "%s Key Set Settings", prefix);
    uint8_t settings = 0;
    if(!dfc_text_req_hex(p, key, &settings, 1)) return false;
    snprintf(key, sizeof(key), "%s Key Set Count", prefix);
    if(!dfc_text_req_uint(p, key, DFC_KEY_SET_MINIMUM_COUNT, DFC_MAX_KEY_SETS, &count))
        return false;
    if(!dfc_credential_key_sets_resize(
           credential_of(p), app, count, key_count, app->key_len, max_size)) {
        return dfc_text_fail_class(
            p, DfcTextCapacity, 0, "%s: key sets do not fit this build", prefix);
    }
    app->key_set_settings = settings;

    for(size_t set = 0; set < count; set++) {
        uint8_t* set_version = dfc_credential_key_set_version(credential_of(p), app, set);
        uint8_t* set_type = dfc_credential_key_set_type(credential_of(p), app, set);
        if(!set_version || !set_type) {
            return dfc_text_fail_class(
                p, DfcTextCapacity, 0, "%s: metadata does not fit this build", prefix);
        }
        snprintf(name, sizeof(name), "%s Key Set %02X", prefix, (unsigned)set);
        snprintf(key, sizeof(key), "%s Version", name);
        if(!dfc_text_req_hex(p, key, set_version, 1)) return false;
        snprintf(key, sizeof(key), "%s Type", name);
        size_t type_index = 0;
        if(!dfc_text_req_token(p, key, AUTH_NAMES, 3, &type_index)) return false;
        *set_type = (uint8_t)type_index;
        size_t dfc_text_required = dfc_key_set_type_length((uint8_t)type_index);
        if(dfc_text_required > max_size) {
            return dfc_text_fail(p, 0, "%s Type: key type exceeds the maximum key size", name);
        }
        snprintf(key, sizeof(key), "%s Initialized", name);
        bool initialized;
        if(!dfc_text_req_bool(p, key, &initialized) ||
           !dfc_credential_key_set_set_initialized(credential_of(p), app, set, initialized))
            return false;
        uint32_t set_keys = 0;
        snprintf(key, sizeof(key), "%s Key Count", name);
        if(!dfc_text_req_uint(p, key, 0, key_count, &set_keys)) return false;
        for(size_t slot = 0; slot < set_keys; slot++) {
            uint8_t* version = dfc_credential_key_version_in_set(credential_of(p), app, set, slot);
            if(!version) {
                return dfc_text_fail_class(
                    p, DfcTextCapacity, 0, "%s: key does not fit this build", name);
            }
            uint8_t key_buf[DFC_MAX_KEY_LEN] = {0};
            snprintf(key, sizeof(key), "%s Key %02X", name, (unsigned)slot);
            bool ok = dfc_text_req_hex(p, key, key_buf, dfc_text_required);
            if(ok && !dfc_credential_set_key_in_set(
                         credential_of(p), app, set, slot, key_buf, dfc_text_required)) {
                dfc_secure_wipe(key_buf, sizeof(key_buf));
                return dfc_text_fail_class(
                    p, DfcTextCapacity, 0, "%s: key does not fit this build", name);
            }
            dfc_secure_wipe(key_buf, sizeof(key_buf));
            if(!ok) return false;
            snprintf(key, sizeof(key), "%s Key %02X Version", name, (unsigned)slot);
            if(!dfc_text_req_hex(p, key, version, 1)) return false;
        }
    }
    if(!dfc_credential_key_set_is_initialized(credential_of(p), app, 0)) {
        return dfc_text_fail(p, 0, "%s Key Set 00: set zero shall be initialized", prefix);
    }
    return true;
#else
    (void)app;
    // The field is recognized but the build omits the feature.
    return dfc_text_fail_class(
        p, DfcTextUnsupported, 0, "%s Key Set Count: not in this build", prefix);
#endif
}

static bool parse_applications(DfcTextReader* p) {
    char key[KEY_MAX];
    char prefix[PARENT_MAX];
    uint32_t count = 0;
    if(!dfc_text_req_uint(p, "Application Count", 0, 0xFF, &count)) return false;
    if(count > DFC_MAX_APPS) {
        return dfc_text_fail_class(
            p, DfcTextCapacity, 0, "Application Count: %u exceeds this build", (unsigned)count);
    }

    for(size_t i = 0; i < count; i++) {
        snprintf(prefix, sizeof(prefix), "Application %02X", (unsigned)(uint8_t)i);
        DfcApplication* app = &credential_of(p)->apps[i];
        dfc_credential_reset_application(app);

        snprintf(key, sizeof(key), "%s AID", prefix);
        if(!dfc_text_req_hex(p, key, app->aid, 3)) return false;
        for(size_t j = 0; j < i; j++) {
            if(memcmp(credential_of(p)->apps[j].aid, app->aid, 3) == 0) {
                return dfc_text_fail(p, 0, "%s AID: duplicate", prefix);
            }
        }

        snprintf(key, sizeof(key), "%s ISO File ID", prefix);
        if(!opt_iso_file_id(p, key, &app->has_iso_file_id, &app->iso_file_id)) return false;

        snprintf(key, sizeof(key), "%s DF Name", prefix);
        bool has_df = false;
        size_t iso_aid_len = 0;
        if(!dfc_text_opt_hex(
               p, key, app->iso_aid, sizeof(app->iso_aid), 16, &iso_aid_len, &has_df)) {
            return false;
        }
        app->iso_aid_len = (uint8_t)iso_aid_len;

        snprintf(key, sizeof(key), "%s Key Settings 1", prefix);
        if(!dfc_text_req_hex(p, key, &app->key_settings_1, 1)) return false;
        snprintf(key, sizeof(key), "%s Key Settings 2", prefix);
        if(!dfc_text_req_hex(p, key, &app->key_settings_2, 1)) return false;

        if(p->format_version >= 6) {
            snprintf(key, sizeof(key), "%s Authentication Commands", prefix);
            if(!req_auth_commands(p, key, &app->auth_commands)) return false;
            app->has_auth_commands = true;
            snprintf(key, sizeof(key), "%s Preferred Authentication Command", prefix);
            if(!opt_preferred_auth_command(
                   p, key, &app->has_preferred_auth_command, &app->preferred_auth_command))
                return false;
        } else {
            snprintf(key, sizeof(key), "%s Authentication Mode", prefix);
            size_t auth = 0;
            if(!dfc_text_req_token(p, key, AUTH_NAMES, 3, &auth)) return false;
            app->auth_command = text_auth_command_for(auth);
            app->preferred_auth_command = AUTH_COMMAND_BITS[auth];
            app->has_preferred_auth_command = true;
        }

        char selector[KEY_MAX];
        snprintf(selector, sizeof(selector), "%s Key Set Key Count", prefix);
        DfcTextLine probe;
        // The key-set block replaces the ordinary key list.
        if(dfc_text_lookup(p, selector, &probe, false)) {
            app->key_len = (uint8_t)dfc_credential_key_length(app->key_settings_2);
            if(!parse_key_sets(p, prefix, app)) return false;
        } else {
            if(p->failed) return false;
            if(!parse_keys(p, prefix, app->key_settings_2, app)) return false;
        }

        // Files reference their owner by index, so the application has to be
        // part of the model before they are parsed.
        credential_of(p)->num_apps = (uint8_t)(i + 1);
        if(!parse_files(p, prefix, i)) return false;
        if(!parse_capability_data(p, prefix, app)) return false;
        if(!parse_delegated(p, prefix, app)) return false;
        if(p->format_version >= 6) {
            size_t sm_len = 0;
            snprintf(key, sizeof(key), "%s SM Disable", prefix);
            if(!dfc_text_opt_hex(p, key, &app->sm_disable, 1, 1, &sm_len, &app->has_sm_disable)) {
                return false;
            }
        }
        if(p->format_version >= 7) {
            snprintf(key, sizeof(key), "%s Delete With AppMaster", prefix);
            if(!dfc_text_opt_bool(p, key, &app->delete_with_app_master)) return false;
        }
    }
    return true;
}

static bool parse_static_signature(DfcTextReader* p) {
    DfcCredential* c = credential_of(p);
    (void)c;
    DfcTextLine probe;
    if(!dfc_text_lookup(p, "Card Static Signature", &probe, false)) return !p->failed;
#if DFC_ENABLE_STATIC_SIGNATURE
    if(!dfc_text_req_hex(
           p,
           "Card Static Signature",
           c->picc_static_signature,
           sizeof(c->picc_static_signature))) {
        return false;
    }
    c->picc_has_static_signature = true;
    return true;
#else
    // The field is recognized but the build omits the feature.
    return dfc_text_fail_class(
        p, DfcTextUnsupported, 0, "Card Static Signature: not in this build");
#endif
}

static bool parse_ev2_capabilities(DfcTextReader* p) {
    DfcCredential* c = credential_of(p);
    (void)c;
    DfcTextLine probe;
    if(!dfc_text_lookup(p, "PICC EV2 Card Capabilities", &probe, false)) return !p->failed;
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    if(!dfc_text_req_hex(
           p,
           "PICC EV2 Card Capabilities",
           c->picc_ev2_capabilities,
           sizeof(c->picc_ev2_capabilities))) {
        return false;
    }
    c->picc_has_ev2_capabilities = true;
    return true;
#else
    // The field is recognized but the build omits the feature.
    return dfc_text_fail_class(
        p, DfcTextUnsupported, 0, "PICC EV2 Card Capabilities: not in this build");
#endif
}

static bool parse_proximity(DfcTextReader* p) {
    DfcCredential* c = credential_of(p);
    (void)c;
    DfcTextLine probe;
    if(!dfc_text_lookup(p, "PICC Proximity Key", &probe, false)) return !p->failed;
#if DFC_ENABLE_PROXIMITY_CHECK
    if(!dfc_text_req_hex(
           p, "PICC Proximity Key", c->picc_proximity_key, sizeof(c->picc_proximity_key))) {
        return false;
    }
    if(!dfc_text_req_hex(p, "PICC Proximity Option", &c->picc_proximity_option, 1)) return false;
    uint32_t published = 0;
    if(!dfc_text_req_uint(p, "PICC Proximity Published Response Time", 0, 0xFFFFu, &published))
        return false;
    c->picc_proximity_published_response_time = (uint16_t)published;
    size_t len = 0;
    if(!dfc_text_opt_hex(
           p,
           "PICC Proximity Bitrate",
           &c->picc_proximity_bitrate,
           1,
           1,
           &len,
           &c->picc_has_proximity_bitrate)) {
        return false;
    }
    c->picc_has_proximity_key = true;
    return true;
#else
    return dfc_text_fail_class(p, DfcTextUnsupported, 0, "PICC Proximity Key: not in this build");
#endif
}

static bool parse_virtual_card(DfcTextReader* p) {
    DfcCredential* c = credential_of(p);
    (void)c;
    DfcTextLine probe;
    if(!dfc_text_lookup(p, "PICC Virtual Card Installation ID", &probe, false)) return !p->failed;
#if DFC_ENABLE_VIRTUAL_CARD
    bool present = false;
    size_t installation_id_len = 0;
    if(!dfc_text_opt_hex(
           p,
           "PICC Virtual Card Installation ID",
           c->virtual_card_installation_id,
           sizeof(c->virtual_card_installation_id),
           DFC_VIRTUAL_CARD_MAX_INSTALLATION_ID_LENGTH,
           &installation_id_len,
           &present)) {
        return false;
    }
    if(installation_id_len == 0) {
        return dfc_text_fail(p, 0, "PICC Virtual Card Installation ID: at least one octet");
    }
    c->virtual_card_installation_id_len = (uint8_t)installation_id_len;
    if(!dfc_text_req_hex(p, "PICC Virtual Card Information", &c->virtual_card_information, 1))
        return false;
    if(!dfc_text_req_hex(
           p,
           "PICC Virtual Card Capabilities",
           c->virtual_card_capabilities,
           sizeof(c->virtual_card_capabilities))) {
        return false;
    }
    size_t virtual_uid_len = 0;
    if(!dfc_text_opt_hex(
           p,
           "PICC Virtual Card UID",
           c->virtual_card_uid,
           sizeof(c->virtual_card_uid),
           DFC_VIRTUAL_CARD_UID_MAX_LENGTH,
           &virtual_uid_len,
           &present)) {
        return false;
    }
    if(!dfc_uid_length_is_valid(virtual_uid_len)) {
        return dfc_text_fail(p, 0, "PICC Virtual Card UID: length shall be 4, 7, or 10");
    }
    c->virtual_card_uid_len = (uint8_t)virtual_uid_len;
    if(!dfc_text_req_hex(
           p,
           "PICC Virtual Card Select MAC Key",
           c->virtual_card_select_mac_key,
           sizeof(c->virtual_card_select_mac_key))) {
        return false;
    }
    if(!dfc_text_req_hex(
           p,
           "PICC Virtual Card Select Encryption Key",
           c->virtual_card_select_encryption_key,
           sizeof(c->virtual_card_select_encryption_key))) {
        return false;
    }
    // Both flags are dfc_text_required, so an absent one is malformed.
    if(!dfc_text_req_bool(
           p,
           "PICC Virtual Card Authentication Mandatory",
           &c->virtual_card_authentication_mandatory)) {
        return false;
    }
    if(!dfc_text_req_bool(
           p, "PICC Virtual Card Proximity Mandatory", &c->virtual_card_proximity_mandatory)) {
        return false;
    }
    c->virtual_card_configured = true;
    return true;
#else
    return dfc_text_fail_class(
        p, DfcTextUnsupported, 0, "PICC Virtual Card Installation ID: not in this build");
#endif
}

static bool parse_dam_keys(DfcTextReader* p) {
    DfcCredential* c = credential_of(p);
    (void)c;
    DfcTextLine probe;
    if(!dfc_text_lookup(p, "PICC DAM Authentication Key", &probe, false)) return !p->failed;
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    if(!dfc_text_req_hex(
           p, "PICC DAM Authentication Key", c->picc_dam_auth_key, sizeof(c->picc_dam_auth_key))) {
        return false;
    }
    if(!dfc_text_req_hex(p, "PICC DAM MAC Key", c->picc_dam_mac_key, sizeof(c->picc_dam_mac_key))) {
        return false;
    }
    if(!dfc_text_req_hex(
           p,
           "PICC DAM Encryption Key",
           c->picc_dam_encryption_key,
           sizeof(c->picc_dam_encryption_key))) {
        return false;
    }
    c->picc_has_dam_keys = true;
    return true;
#else
    return dfc_text_fail_class(
        p, DfcTextUnsupported, 0, "PICC DAM Authentication Key: not in this build");
#endif
}

static bool parse_proximity_mandatory(DfcTextReader* p) {
    DfcTextLine probe;
    if(!dfc_text_lookup(p, "PICC Proximity Mandatory", &probe, false)) return !p->failed;
#if DFC_ENABLE_VIRTUAL_CARD
    DfcCredential* c = credential_of(p);
    if(c->virtual_card_configured)
        return dfc_text_fail(
            p, 0, "PICC Proximity Mandatory: the virtual card has its own field for this");
    return dfc_text_opt_bool(p, "PICC Proximity Mandatory", &c->virtual_card_proximity_mandatory);
#else
    return dfc_text_fail_class(
        p, DfcTextUnsupported, 0, "PICC Proximity Mandatory: not in this build");
#endif
}

static bool parse_delegated_slots(DfcTextReader* p) {
    DfcTextLine probe;
    if(!dfc_text_lookup(p, "PICC Delegated Empty Slots", &probe, false)) return !p->failed;
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    uint8_t slots[DFC_DELEGATED_EMPTY_SLOTS_LENGTH];
    size_t length = 0;
    bool present = false;
    if(!dfc_text_opt_hex(
           p, "PICC Delegated Empty Slots", slots, sizeof(slots), sizeof(slots), &length, &present))
        return false;
    return dfc_credential_restore_delegated_slots(credential_of(p), slots, length) ||
           dfc_text_fail(p, 0, "PICC Delegated Empty Slots: expected 5 octets for each slot");
#else
    return dfc_text_fail_class(
        p, DfcTextUnsupported, 0, "PICC Delegated Empty Slots: not in this build");
#endif
}

static bool parse_card_keys(DfcTextReader* p) {
    DfcTextLine probe;
    if(!dfc_text_lookup(p, "PICC Card Key State", &probe, false)) return !p->failed;
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    uint8_t state[DFC_CARD_KEY_STATE_LENGTH];
    if(!dfc_text_req_hex(p, "PICC Card Key State", state, sizeof(state))) return false;
    const bool restored = dfc_credential_restore_card_key_state(credential_of(p), state);
    dfc_secure_wipe(state, sizeof(state));
    if(!restored)
        return dfc_text_fail_class(
            p, DfcTextMalformed, 0, "PICC Card Key State: names keys that are not there");
    return true;
#else
    return dfc_text_fail_class(p, DfcTextUnsupported, 0, "PICC Card Key State: not in this build");
#endif
}

static bool parse_picc(DfcTextReader* p) {
    DfcCredential* c = credential_of(p);
    if(!dfc_text_req_hex(p, "PICC Key Settings 1", &c->picc_key_settings_1, 1)) return false;
    if(!dfc_text_req_hex(p, "PICC Key Settings 2", &c->picc_key_settings_2, 1)) return false;
    if(p->format_version >= 6) {
        if(!req_auth_commands(p, "PICC Authentication Commands", &c->picc_auth_commands)) {
            return false;
        }
        c->picc_has_auth_commands = true;
        if(!opt_preferred_auth_command(
               p,
               "PICC Preferred Authentication Command",
               &c->picc_has_preferred_auth_command,
               &c->picc_preferred_auth_command))
            return false;
    } else {
        size_t auth = 0;
        if(!dfc_text_req_token(p, "PICC Authentication Mode", AUTH_NAMES, 3, &auth)) return false;
        c->picc_auth_command = text_auth_command_for(auth);
        c->picc_preferred_auth_command = AUTH_COMMAND_BITS[auth];
        c->picc_has_preferred_auth_command = true;
    }
    if(!parse_keys(p, "PICC", c->picc_key_settings_2, NULL)) return false;
    if(!dfc_text_opt_bool(p, "PICC Random ID", &c->picc_random_id)) return false;
    if(!dfc_text_opt_bool(p, "PICC Random ID Legacy Prefix", &c->picc_random_id_legacy))
        return false;
    if(c->picc_random_id_legacy && !c->picc_random_id) {
        return dfc_text_fail(p, 0, "PICC Random ID Legacy Prefix requires PICC Random ID");
    }
    if(!dfc_text_opt_bool(p, "PICC Format Disabled", &c->picc_format_disabled)) return false;

    bool present = false;
    size_t default_key_len = 0;
    if(!dfc_text_opt_hex(
           p,
           "PICC Default Key",
           c->picc_default_key,
           sizeof(c->picc_default_key),
           sizeof(c->picc_default_key),
           &default_key_len,
           &present))
        return false;
    if(present && default_key_len != sizeof(c->picc_default_key))
        return dfc_text_fail(p, 0, "PICC Default Key: expected 25 octets");
    // The factory default is all zero and has one spelling: no line.
    if(present && !dfc_credential_has_default_key(c))
        return dfc_text_fail(p, 0, "PICC Default Key: all zero, leave it out");
    present = false;
    size_t ats_len = 0;
    if(!dfc_text_opt_hex(
           p, "PICC ATS", c->picc_ats, sizeof(c->picc_ats), U24_MAX, &ats_len, &present)) {
        return false;
    }
    c->picc_ats_len = (uint8_t)ats_len;
    size_t len = 0;
    if(!dfc_text_opt_hex(p, "PICC SAK", &c->picc_sak, 1, 1, &len, &c->picc_has_sak)) return false;
    if(!dfc_text_opt_hex(p, "PICC ATQA", c->picc_atqa, 2, 2, &len, &c->picc_has_atqa))
        return false;
    if(c->picc_has_atqa && len != 2) return dfc_text_fail(p, 0, "PICC ATQA: expected 2 octets");
    if(!dfc_text_opt_hex(
           p, "PICC SM Disable", &c->picc_sm_disable, 1, 1, &len, &c->picc_has_sm_disable)) {
        return false;
    }
    if(!parse_ev2_capabilities(p)) return false;
    if(!parse_proximity(p)) return false;
    if(!parse_virtual_card(p)) return false;
    if(!parse_dam_keys(p)) return false;
    if(!parse_card_keys(p)) return false;
    if(!parse_delegated_slots(p)) return false;
    if(!parse_proximity_mandatory(p)) return false;
    return true;
}

static bool parse_extensions(DfcTextReader* p, DfcExtensions* extensions) {
#if DFC_EXTENSION_CAPACITY > 0
    uint8_t* out = extensions->data;
#else
    uint8_t* out = NULL;
#endif
    size_t length = 0;
    if(!dfc_text_opt_extensions(p, out, DFC_EXTENSION_CAPACITY, &length)) return false;
    extensions->length = (uint16_t)length;
    return true;
}

// Fills `credential` in place. Like the binary decoder, it is only reached
// through its public entry point, which owns the failure contract.
static DfcTextStatus parse_credential_reader(
    DfcTextReader* reader,
    DfcCredential* credential,
    DfcTextError* detail) {
    DfcTextReader p = *reader;
    p.model = credential;
    p.status = DfcTextOk;

    dfc_credential_clear(credential);

    do {
        if(!dfc_text_header(&p)) break;
        unsigned format_version = p.format_version;
        DfcTextLine l;
        if(format_version >= 8 && dfc_text_peek_line(&p, &l) && l.key_len == 9 &&
           memcmp(l.key, "Card Type", 9) == 0) {
            dfc_text_fail_class(&p, DfcTextUnsupported, l.number, "not a DESFire card");
            break;
        }

        size_t index = 0;
        if(!dfc_text_req_token(&p, "Card Generation", GENERATION_NAMES, 3, &index)) break;
        credential->card.generation = (DfcGeneration)(index + 1);
        uint32_t storage = 0;
        if(!dfc_text_req_uint(&p, "Card Storage", 0, U32_MAX, &storage)) break;
        credential->card.storage = (uint32_t)storage;
        bool uid_present = false;
        size_t uid_len = 0;
        if(!dfc_text_opt_hex(
               &p,
               "UID",
               credential->uid,
               sizeof(credential->uid),
               DFC_DESFIRE_UID_LONG_LEN,
               &uid_len,
               &uid_present)) {
            break;
        }
        if(!dfc_uid_length_is_valid(uid_len)) {
            DfcTextLine next;
            size_t line = dfc_text_peek_line(&p, &next) ? next.number : 0;
            dfc_text_fail(&p, line, "UID: length shall be 4, 7, or 10");
            break;
        }
        credential->uid_len = (uint8_t)uid_len;
        if(!dfc_text_req_token(&p, "UID Provenance", dfc_text_provenance_names, 3, &index)) break;
        credential->card.uid_provenance = (DfcUidProvenance)index;
        if(!parse_static_signature(&p)) break;
        if(format_version >= 5) {
            if(!dfc_text_opt_hex_exact(
                   &p,
                   "Card Hardware Version",
                   credential->card.hardware_version,
                   sizeof(credential->card.hardware_version),
                   &credential->card.has_hardware_version)) {
                break;
            }
            if(!dfc_text_opt_hex_exact(
                   &p,
                   "Card Software Version",
                   credential->card.software_version,
                   sizeof(credential->card.software_version),
                   &credential->card.has_software_version)) {
                break;
            }
        }
        if(format_version >= 7) {
            bool high_water_present = false;
            if(!dfc_text_opt_uint(
                   &p,
                   "Card Nonvolatile Memory High Water",
                   0,
                   U32_MAX,
                   &credential->card.nonvolatile_memory_high_water,
                   &high_water_present)) {
                break;
            }
            if(!dfc_text_opt_bool(
                   &p,
                   "Card EV2 NonFirst Resets Command Counter",
                   &credential->card.ev2_nonfirst_resets_command_counter)) {
                break;
            }
        }

        if(format_version >= 8 && !dfc_text_opt_hex_exact(
                                      &p,
                                      "Card Production Data",
                                      credential->card.production_data,
                                      sizeof(credential->card.production_data),
                                      &credential->card.has_production_data))
            break;

        if(!parse_picc(&p)) break;
        if(!parse_files(&p, "PICC", DFC_FILE_OWNER_PICC)) break;
        if(!parse_applications(&p)) break;
        if(format_version >= 8 && !parse_extensions(&p, &credential->extensions)) break;

        if(!dfc_text_finish(&p)) break;
    } while(false);

    if(!p.failed) {
        // Text this accepts is text the binary codec also accepts, so the
        // shared model rules apply here too.
        DfcModelStatus model = dfc_credential_validate_model(credential);
        if(model != DfcDerOk) {
            dfc_text_fail_class(&p, (DfcTextStatus)model, 0, "the model breaks a DFC format rule");
        }
    }

    if(p.failed) {
        if(detail) *detail = p.err;
        return p.status;
    }
    dfc_credential_reserve_records(credential);
    credential->dirty = false;
    return DfcTextOk;
}

DfcTextStatus
    dfc_text_parse(DfcCredential* credential, const char* text, size_t len, DfcTextError* detail) {
    if(detail) {
        detail->line = 0;
        detail->message[0] = '\0';
    }
    if(!credential || !text) {
        if(credential) dfc_credential_clear(credential);
        return DfcTextMalformed;
    }
    if(len > DFC_TEXT_MAX_SIZE) {
        if(detail) {
            snprintf(detail->message, sizeof(detail->message), "file is larger than this build");
        }
        if(credential) dfc_credential_clear(credential);
        return DfcTextCapacity;
    }
    DfcTextReader reader;
    memset(&reader, 0, sizeof(reader));
    reader.text = text;
    reader.len = len;
    DfcTextStatus status = parse_credential_reader(&reader, credential, detail);
    // One exit for every failure, argument and capacity errors included.
    if(status != DfcTextOk) dfc_credential_clear(credential);
    return status;
}

DfcTextStatus dfc_text_parse_stream(
    DfcCredential* credential,
    DfcTextSource source,
    void* context,
    char* window,
    size_t window_capacity,
    DfcTextError* detail) {
    if(detail) {
        detail->line = 0;
        detail->message[0] = '\0';
    }
    if(!credential || !source || !window || window_capacity == 0) {
        if(credential) dfc_credential_clear(credential);
        if(window && window_capacity > 0) dfc_secure_wipe(window, window_capacity);
        return DfcTextMalformed;
    }
    DfcTextReader reader;
    memset(&reader, 0, sizeof(reader));
    reader.source = source;
    reader.source_context = context;
    reader.text = window;
    reader.window = window;
    reader.window_capacity = window_capacity;
    DfcTextStatus status = parse_credential_reader(&reader, credential, detail);
    dfc_secure_wipe(window, window_capacity);
    if(status != DfcTextOk) dfc_credential_clear(credential);
    return status;
}

// ------------------------------------------------------------------ writer ---

static void w_line_auth_commands(DfcTextWriter* w, const char* key, uint8_t commands) {
    char value[80];
    size_t at = 0;
    if(commands == 0) {
        dfc_text_put_line(w, key, "None");
        return;
    }
    for(size_t i = 0; i < sizeof(AUTH_COMMAND_BITS); i++) {
        if(!(commands & AUTH_COMMAND_BITS[i])) continue;
        if(at != 0) {
            value[at++] = ',';
            value[at++] = ' ';
        }
        size_t length = strlen(AUTH_COMMAND_NAMES[i]);
        memcpy(value + at, AUTH_COMMAND_NAMES[i], length);
        at += length;
    }
    value[at] = '\0';
    dfc_text_put_line(w, key, value);
}

// `app` selects an application, NULL the PICC record.
static void write_keys(
    DfcTextWriter* w,
    const char* prefix,
    const DfcCredential* c,
    const DfcApplication* app,
    size_t count,
    size_t key_len) {
    char key[KEY_MAX];
    const uint8_t* versions = app ? app->key_versions : c->picc_key_versions;
    for(size_t i = 0; i < count; i++) {
        const uint8_t* value = dfc_credential_key_const(c, app, i);
        if(!value) {
            w->overflow = true;
            return;
        }
        snprintf(key, sizeof(key), "%s Key %02X", prefix, (unsigned)i);
        dfc_text_put_hex(w, key, value, key_len);
        snprintf(key, sizeof(key), "%s Key %02X Version", prefix, (unsigned)i);
        dfc_text_put_hex(w, key, &versions[i], 1);
    }
}

#if DFC_ENABLE_KEY_SETS
static void write_key_sets(
    DfcTextWriter* w,
    const char* prefix,
    const DfcCredential* c,
    const DfcApplication* a) {
    char key[KEY_MAX];
    char name[PREFIX_MAX];
    snprintf(key, sizeof(key), "%s Key Set Key Count", prefix);
    dfc_text_put_uint(w, key, (uint32_t)a->num_keys);
    snprintf(key, sizeof(key), "%s Key Set Maximum Key Size", prefix);
    dfc_text_put_uint(w, key, a->max_key_size);
    snprintf(key, sizeof(key), "%s Key Set Settings", prefix);
    dfc_text_put_hex(w, key, &a->key_set_settings, 1);
    snprintf(key, sizeof(key), "%s Key Set Count", prefix);
    dfc_text_put_uint(w, key, a->num_key_sets);
    for(size_t set = 0; set < a->num_key_sets; set++) {
        const uint8_t* set_version = dfc_credential_key_set_version_const(c, a, set);
        const uint8_t* set_type = dfc_credential_key_set_type_const(c, a, set);
        if(!set_version || !set_type) {
            w->overflow = true;
            return;
        }
        snprintf(name, sizeof(name), "%s Key Set %02X", prefix, (unsigned)set);
        snprintf(key, sizeof(key), "%s Version", name);
        dfc_text_put_hex(w, key, set_version, 1);
        snprintf(key, sizeof(key), "%s Type", name);
        dfc_text_put_line(w, key, AUTH_NAMES[*set_type]);
        snprintf(key, sizeof(key), "%s Initialized", name);
        dfc_text_put_bool(w, key, dfc_credential_key_set_is_initialized(c, a, set));
        snprintf(key, sizeof(key), "%s Key Count", name);
        dfc_text_put_uint(w, key, (uint32_t)a->num_keys);
        for(size_t slot = 0; slot < a->num_keys; slot++) {
            const uint8_t* value = dfc_credential_key_in_set_const(c, a, set, slot);
            if(!value) {
                w->overflow = true;
                return;
            }
            const uint8_t* version_ptr = dfc_credential_key_version_in_set_const(c, a, set, slot);
            if(!version_ptr) {
                w->overflow = true;
                return;
            }
            uint8_t version = *version_ptr;
            snprintf(key, sizeof(key), "%s Key %02X", name, (unsigned)slot);
            size_t key_len = dfc_key_set_type_length(*set_type);
            dfc_text_put_hex(w, key, value, key_len);
            snprintf(key, sizeof(key), "%s Key %02X Version", name, (unsigned)slot);
            dfc_text_put_hex(w, key, &version, 1);
        }
    }
}
#endif

static DfcTextStatus
    write_files(DfcTextWriter* w, const DfcCredential* c, const char* parent, size_t owner) {
    char key[KEY_MAX];
    char prefix[PREFIX_MAX];
    size_t count = 0;
    for(size_t i = 0; i < c->num_files; i++) {
        if(c->files[i].app_index == owner) count++;
    }
    snprintf(key, sizeof(key), "%s File Count", parent);
    dfc_text_put_uint(w, key, (uint32_t)count);

    size_t index = 0;
    for(size_t i = 0; i < c->num_files; i++) {
        const DfcFile* f = &c->files[i];
        if(f->app_index != owner) continue;
        snprintf(prefix, sizeof(prefix), "%s File %02X", parent, (unsigned)index++);

        snprintf(key, sizeof(key), "%s Number", prefix);
        dfc_text_put_hex(w, key, &f->number, 1);
        if(f->type > TYPE_TMAC) return DfcTextUnsupported;
        snprintf(key, sizeof(key), "%s Type", prefix);
        dfc_text_put_line(w, key, FILE_TYPE_NAMES[f->type]);
        snprintf(key, sizeof(key), "%s Communication Settings", prefix);
        dfc_text_put_hex(w, key, &f->comm_settings, 1);
        snprintf(key, sizeof(key), "%s Access Rights", prefix);
        uint8_t rights[2] = {(uint8_t)(f->access_rights >> 8), (uint8_t)(f->access_rights & 0xFF)};
        dfc_text_put_hex(w, key, rights, 2);
        if((f->comm_settings & DFC_FILE_OPTION_ADDITIONAL_RIGHTS) != 0) {
            snprintf(key, sizeof(key), "%s Additional Access Rights Count", prefix);
            dfc_text_put_uint(w, key, f->additional_access_rights_count);
            for(size_t rights_index = 0; rights_index < f->additional_access_rights_count;
                rights_index++) {
                rights[0] = (uint8_t)(f->additional_access_rights[rights_index] >> 8);
                rights[1] = (uint8_t)f->additional_access_rights[rights_index];
                snprintf(
                    key,
                    sizeof(key),
                    "%s Additional Access Rights %02X",
                    prefix,
                    (unsigned)rights_index);
                dfc_text_put_hex(w, key, rights, 2);
            }
        }
        if(f->has_iso_file_id) {
            uint8_t fid[2] = {(uint8_t)(f->iso_file_id >> 8), (uint8_t)(f->iso_file_id & 0xFF)};
            snprintf(key, sizeof(key), "%s ISO File ID", prefix);
            dfc_text_put_hex(w, key, fid, 2);
        }

        const uint8_t* known = dfc_file_data_const(c, f);
        if(type_is_data(f->type)) {
            uint32_t declared_size;
            if(!dfc_file_get_declared_size(f, &declared_size)) return DfcTextMalformed;
            snprintf(key, sizeof(key), "%s Size", prefix);
            dfc_text_put_uint(w, key, declared_size);
            if(known && f->data_len > 0) {
                snprintf(key, sizeof(key), "%s Data", prefix);
                dfc_text_put_hex(w, key, known, f->data_len);
            }
            snprintf(key, sizeof(key), "%s Data Complete", prefix);
            dfc_text_put_bool(w, key, f->contents_complete);
#if DFC_ENABLE_SDM
            if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagEnabled)) {
                uint8_t sdm_rights[2] = {
                    (uint8_t)(f->state.data.sdm.access_rights >> 8),
                    (uint8_t)(f->state.data.sdm.access_rights & 0xFF)};
                snprintf(key, sizeof(key), "%s SDM Options", prefix);
                dfc_text_put_hex(w, key, &f->state.data.sdm.options, 1);
                snprintf(key, sizeof(key), "%s SDM Access Rights", prefix);
                dfc_text_put_hex(w, key, sdm_rights, 2);
                if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagUidOffset)) {
                    snprintf(key, sizeof(key), "%s SDM UID Offset", prefix);
                    dfc_text_put_uint(w, key, f->state.data.sdm.uid_offset);
                }
                if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagCounterOffset)) {
                    snprintf(key, sizeof(key), "%s SDM Counter Offset", prefix);
                    dfc_text_put_uint(w, key, f->state.data.sdm.counter_offset);
                }
                if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagPiccDataOffset)) {
                    snprintf(key, sizeof(key), "%s SDM PICC Data Offset", prefix);
                    dfc_text_put_uint(w, key, f->state.data.sdm.picc_data_offset);
                }
                if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagMacInputOffset)) {
                    snprintf(key, sizeof(key), "%s SDM MAC Input Offset", prefix);
                    dfc_text_put_uint(w, key, f->state.data.sdm.mac_input_offset);
                }
                if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagMacOffset)) {
                    snprintf(key, sizeof(key), "%s SDM MAC Offset", prefix);
                    dfc_text_put_uint(w, key, f->state.data.sdm.mac_offset);
                }
                if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagEncryptedFile)) {
                    snprintf(key, sizeof(key), "%s SDM Encrypted File Offset", prefix);
                    dfc_text_put_uint(w, key, f->state.data.sdm.encrypted_file_offset);
                    snprintf(key, sizeof(key), "%s SDM Encrypted File Length", prefix);
                    dfc_text_put_uint(w, key, f->state.data.sdm.encrypted_file_length);
                }
                if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagCounterLimit)) {
                    snprintf(key, sizeof(key), "%s SDM Counter Limit", prefix);
                    dfc_text_put_uint(w, key, f->state.data.sdm.counter_limit);
                }
                snprintf(key, sizeof(key), "%s SDM Read Counter", prefix);
                dfc_text_put_uint(w, key, f->state.data.sdm_read_counter);
            }
#endif
        } else if(f->type == TYPE_VALUE) {
            snprintf(key, sizeof(key), "%s Value Lower Limit", prefix);
            dfc_text_put_int(w, key, f->state.value.lower_limit);
            snprintf(key, sizeof(key), "%s Value Upper Limit", prefix);
            dfc_text_put_int(w, key, f->state.value.upper_limit);
            snprintf(key, sizeof(key), "%s Value", prefix);
            dfc_text_put_int(w, key, f->state.value.current);
            snprintf(key, sizeof(key), "%s Limited Credit", prefix);
            dfc_text_put_hex(w, key, &f->state.value.limited_credit, 1);
            if(f->state.value.limited_credit_value != 0) {
                snprintf(key, sizeof(key), "%s Limited Credit Value", prefix);
                dfc_text_put_int(w, key, f->state.value.limited_credit_value);
            }
        } else if(f->type == TYPE_TMAC) {
#if DFC_ENABLE_TRANSACTION_MAC
            snprintf(key, sizeof(key), "%s Transaction Counter", prefix);
            dfc_text_put_uint(w, key, f->state.transaction_mac.counter);
            snprintf(key, sizeof(key), "%s Transaction MAC", prefix);
            dfc_text_put_hex(
                w, key, f->state.transaction_mac.mac, sizeof(f->state.transaction_mac.mac));
            snprintf(key, sizeof(key), "%s Transaction Key Type", prefix);
            dfc_text_put_uint(w, key, f->state.transaction_mac.key_type);
            snprintf(key, sizeof(key), "%s Transaction Key Version", prefix);
            dfc_text_put_hex(w, key, &f->state.transaction_mac.key_version, 1);
            snprintf(key, sizeof(key), "%s Transaction Key", prefix);
            dfc_text_put_hex(
                w, key, f->state.transaction_mac.key, sizeof(f->state.transaction_mac.key));
            snprintf(key, sizeof(key), "%s Previous Reader ID", prefix);
            dfc_text_put_hex(
                w,
                key,
                f->state.transaction_mac.previous_reader_id,
                sizeof(f->state.transaction_mac.previous_reader_id));
#else
            // The field is recognized but the build omits the feature.
            return DfcTextUnsupported;
#endif
        } else {
            if(f->state.record.size == 0) return DfcTextMalformed;
            snprintf(key, sizeof(key), "%s Record Size", prefix);
            dfc_text_put_uint(w, key, f->state.record.size);
            snprintf(key, sizeof(key), "%s Max Records", prefix);
            dfc_text_put_uint(w, key, f->state.record.max_records);
            snprintf(key, sizeof(key), "%s Record Count", prefix);
            dfc_text_put_uint(w, key, f->state.record.count);
            size_t stored = f->data_len / f->state.record.size;
            // The rest is room for records to come.
            if(stored > f->state.record.count) stored = f->state.record.count;
            for(size_t r = 0; r < stored && known; r++) {
                snprintf(key, sizeof(key), "%s Record %02X", prefix, (unsigned)r);
                dfc_text_put_hex(w, key, known + r * f->state.record.size, f->state.record.size);
            }
            snprintf(key, sizeof(key), "%s Record Complete", prefix);
            dfc_text_put_bool(w, key, f->contents_complete);
        }
    }
    return DfcTextOk;
}

static DfcTextStatus write_credential(DfcTextWriter* w, const DfcCredential* c) {
    DfcModelStatus model = dfc_credential_validate_model(c);
    if(model != DfcDerOk) return (DfcTextStatus)model;
    if(!dfc_uid_length_is_valid(c->uid_len)) {
        return DfcTextMalformed;
    }
    if(c->card.generation < DfcGenerationEv1 || c->card.generation > DfcGenerationEv3) {
        return DfcTextMalformed;
    }
    if(c->card.uid_provenance > DfcUidProvenanceUnknown) return DfcTextMalformed;
    if(c->picc_num_keys > DFC_MAX_KEYS) return DfcTextMalformed;

    dfc_text_put_line(w, "Filetype", "DFC Credential");
    dfc_text_put_uint(w, "Version", DFC_FORMAT_VERSION);
    dfc_text_put_line(w, "Card Generation", GENERATION_NAMES[c->card.generation - 1]);
    dfc_text_put_uint(w, "Card Storage", c->card.storage);
    dfc_text_put_hex(w, "UID", c->uid, c->uid_len);
    dfc_text_put_line(w, "UID Provenance", dfc_text_provenance_names[c->card.uid_provenance]);
#if DFC_ENABLE_STATIC_SIGNATURE
    if(c->picc_has_static_signature) {
        dfc_text_put_hex(
            w, "Card Static Signature", c->picc_static_signature, sizeof(c->picc_static_signature));
    }
#endif
    if(c->card.has_hardware_version) {
        dfc_text_put_hex(
            w, "Card Hardware Version", c->card.hardware_version, sizeof(c->card.hardware_version));
    }
    if(c->card.has_software_version) {
        dfc_text_put_hex(
            w, "Card Software Version", c->card.software_version, sizeof(c->card.software_version));
    }
    if(c->card.nonvolatile_memory_high_water != 0) {
        dfc_text_put_uint(
            w, "Card Nonvolatile Memory High Water", c->card.nonvolatile_memory_high_water);
    }
    if(c->card.ev2_nonfirst_resets_command_counter) {
        dfc_text_put_bool(w, "Card EV2 NonFirst Resets Command Counter", true);
    }
    if(c->card.has_production_data) {
        dfc_text_put_hex(
            w, "Card Production Data", c->card.production_data, sizeof(c->card.production_data));
    }

    dfc_text_put_hex(w, "PICC Key Settings 1", &c->picc_key_settings_1, 1);
    dfc_text_put_hex(w, "PICC Key Settings 2", &c->picc_key_settings_2, 1);
    w_line_auth_commands(w, "PICC Authentication Commands", dfc_credential_picc_auth_commands(c));
    if(c->picc_has_preferred_auth_command) {
        w_line_auth_commands(
            w, "PICC Preferred Authentication Command", c->picc_preferred_auth_command);
    }
    dfc_text_put_uint(w, "PICC Key Count", (uint32_t)c->picc_num_keys);
    write_keys(
        w, "PICC", c, NULL, c->picc_num_keys, dfc_credential_stored_key_length(c->picc_key_len));
    // Canonical omission: these carry their default (rule 5).
    if(c->picc_random_id) dfc_text_put_bool(w, "PICC Random ID", true);
    if(c->picc_random_id_legacy) dfc_text_put_bool(w, "PICC Random ID Legacy Prefix", true);
    if(c->picc_format_disabled) dfc_text_put_bool(w, "PICC Format Disabled", true);
    if(dfc_credential_has_default_key(c))
        dfc_text_put_hex(w, "PICC Default Key", c->picc_default_key, sizeof(c->picc_default_key));
    if(c->picc_ats_len > 0) dfc_text_put_hex(w, "PICC ATS", c->picc_ats, c->picc_ats_len);
    if(c->picc_has_sak) dfc_text_put_hex(w, "PICC SAK", &c->picc_sak, 1);
    if(c->picc_has_atqa) dfc_text_put_hex(w, "PICC ATQA", c->picc_atqa, 2);
    if(c->picc_has_sm_disable) dfc_text_put_hex(w, "PICC SM Disable", &c->picc_sm_disable, 1);
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    if(c->picc_has_ev2_capabilities) {
        dfc_text_put_hex(
            w,
            "PICC EV2 Card Capabilities",
            c->picc_ev2_capabilities,
            sizeof(c->picc_ev2_capabilities));
    }
#endif
#if DFC_ENABLE_PROXIMITY_CHECK
    if(c->picc_has_proximity_key) {
        dfc_text_put_hex(
            w, "PICC Proximity Key", c->picc_proximity_key, sizeof(c->picc_proximity_key));
        dfc_text_put_hex(w, "PICC Proximity Option", &c->picc_proximity_option, 1);
        dfc_text_put_uint(
            w,
            "PICC Proximity Published Response Time",
            c->picc_proximity_published_response_time);
        if(c->picc_has_proximity_bitrate) {
            dfc_text_put_hex(w, "PICC Proximity Bitrate", &c->picc_proximity_bitrate, 1);
        }
    }
#endif
#if DFC_ENABLE_VIRTUAL_CARD
    if(c->virtual_card_configured) {
        dfc_text_put_hex(
            w,
            "PICC Virtual Card Installation ID",
            c->virtual_card_installation_id,
            c->virtual_card_installation_id_len);
        dfc_text_put_hex(w, "PICC Virtual Card Information", &c->virtual_card_information, 1);
        dfc_text_put_hex(
            w,
            "PICC Virtual Card Capabilities",
            c->virtual_card_capabilities,
            sizeof(c->virtual_card_capabilities));
        dfc_text_put_hex(w, "PICC Virtual Card UID", c->virtual_card_uid, c->virtual_card_uid_len);
        dfc_text_put_hex(
            w,
            "PICC Virtual Card Select MAC Key",
            c->virtual_card_select_mac_key,
            sizeof(c->virtual_card_select_mac_key));
        dfc_text_put_hex(
            w,
            "PICC Virtual Card Select Encryption Key",
            c->virtual_card_select_encryption_key,
            sizeof(c->virtual_card_select_encryption_key));
        dfc_text_put_bool(
            w,
            "PICC Virtual Card Authentication Mandatory",
            c->virtual_card_authentication_mandatory);
        dfc_text_put_bool(
            w, "PICC Virtual Card Proximity Mandatory", c->virtual_card_proximity_mandatory);
    }
#endif
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    if(c->picc_has_dam_keys) {
        dfc_text_put_hex(
            w, "PICC DAM Authentication Key", c->picc_dam_auth_key, sizeof(c->picc_dam_auth_key));
        dfc_text_put_hex(w, "PICC DAM MAC Key", c->picc_dam_mac_key, sizeof(c->picc_dam_mac_key));
        dfc_text_put_hex(
            w,
            "PICC DAM Encryption Key",
            c->picc_dam_encryption_key,
            sizeof(c->picc_dam_encryption_key));
    }
#endif
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    if(c->picc_card_keys_set) {
        uint8_t state[DFC_CARD_KEY_STATE_LENGTH];
        dfc_credential_card_key_state(c, state);
        dfc_text_put_hex(w, "PICC Card Key State", state, sizeof(state));
        dfc_secure_wipe(state, sizeof(state));
    }
#endif
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    if(c->picc_delegated_slot_count)
        dfc_text_put_hex(
            w,
            "PICC Delegated Empty Slots",
            c->picc_delegated_slots[0],
            (size_t)c->picc_delegated_slot_count * DFC_DELEGATED_SLOT_LENGTH);
#endif
#if DFC_ENABLE_VIRTUAL_CARD
    if(c->virtual_card_proximity_mandatory && !c->virtual_card_configured)
        dfc_text_put_bool(w, "PICC Proximity Mandatory", true);
#endif

    DfcTextStatus st = write_files(w, c, "PICC", DFC_FILE_OWNER_PICC);
    if(st != DfcTextOk) return st;

    dfc_text_put_uint(w, "Application Count", (uint32_t)c->num_apps);
    char prefix[PARENT_MAX];
    char key[KEY_MAX];
    for(size_t i = 0; i < c->num_apps; i++) {
        const DfcApplication* a = &c->apps[i];
        if(a->num_keys > DFC_MAX_KEYS) return DfcTextMalformed;
        if(a->iso_aid_len > sizeof(a->iso_aid)) return DfcTextMalformed;
        snprintf(prefix, sizeof(prefix), "Application %02X", (unsigned)(uint8_t)i);

        snprintf(key, sizeof(key), "%s AID", prefix);
        dfc_text_put_hex(w, key, a->aid, 3);
        if(a->has_iso_file_id) {
            uint8_t fid[2] = {(uint8_t)(a->iso_file_id >> 8), (uint8_t)(a->iso_file_id & 0xFF)};
            snprintf(key, sizeof(key), "%s ISO File ID", prefix);
            dfc_text_put_hex(w, key, fid, 2);
        }
        if(a->iso_aid_len > 0) {
            snprintf(key, sizeof(key), "%s DF Name", prefix);
            dfc_text_put_hex(w, key, a->iso_aid, a->iso_aid_len);
        }
        snprintf(key, sizeof(key), "%s Key Settings 1", prefix);
        dfc_text_put_hex(w, key, &a->key_settings_1, 1);
        snprintf(key, sizeof(key), "%s Key Settings 2", prefix);
        dfc_text_put_hex(w, key, &a->key_settings_2, 1);
        snprintf(key, sizeof(key), "%s Authentication Commands", prefix);
        w_line_auth_commands(w, key, dfc_credential_app_auth_commands(c, a));
        if(a->has_preferred_auth_command) {
            snprintf(key, sizeof(key), "%s Preferred Authentication Command", prefix);
            w_line_auth_commands(w, key, a->preferred_auth_command);
        }
#if DFC_ENABLE_KEY_SETS
        if(a->num_key_sets >= DFC_KEY_SET_MINIMUM_COUNT) {
            write_key_sets(w, prefix, c, a);
        } else {
#endif
            snprintf(key, sizeof(key), "%s Key Count", prefix);
            dfc_text_put_uint(w, key, (uint32_t)a->num_keys);
            write_keys(w, prefix, c, a, a->num_keys, dfc_credential_stored_key_length(a->key_len));
#if DFC_ENABLE_KEY_SETS
        }
#endif

        st = write_files(w, c, prefix, i);
        if(st != DfcTextOk) return st;

#if DFC_ENABLE_APPLICATION_CAPABILITY_DATA
        if(a->has_capability_data) {
            snprintf(key, sizeof(key), "%s Capability Data", prefix);
            dfc_text_put_hex(w, key, a->capability_data, sizeof(a->capability_data));
        }
#endif
#if DFC_ENABLE_DELEGATED_APPLICATIONS
        if(a->delegated) {
            snprintf(key, sizeof(key), "%s Delegated Slot Number", prefix);
            dfc_text_put_uint(w, key, a->delegated_slot_number);
            snprintf(key, sizeof(key), "%s Delegated Slot Version", prefix);
            dfc_text_put_hex(w, key, &a->delegated_slot_version, 1);
            snprintf(key, sizeof(key), "%s Delegated Quota Limit", prefix);
            dfc_text_put_uint(w, key, a->delegated_quota_limit);
            snprintf(key, sizeof(key), "%s Delegated Free Blocks", prefix);
            dfc_text_put_uint(w, key, a->delegated_free_blocks);
            if(a->delegated_format_disabled) {
                snprintf(key, sizeof(key), "%s Delegated Format Disabled", prefix);
                dfc_text_put_bool(w, key, true);
            }
        }
#endif
        if(a->has_sm_disable) {
            snprintf(key, sizeof(key), "%s SM Disable", prefix);
            dfc_text_put_hex(w, key, &a->sm_disable, 1);
        }
        if(a->delete_with_app_master) {
            snprintf(key, sizeof(key), "%s Delete With AppMaster", prefix);
            dfc_text_put_bool(w, key, true);
        }
    }
#if DFC_EXTENSION_CAPACITY > 0
    if(c->extensions.length <= DFC_EXTENSION_CAPACITY) {
        dfc_text_put_extensions(w, c->extensions.data, c->extensions.length);
        return DfcTextOk;
    }
#endif
    if(c->extensions.length) return DfcTextCapacity;
    return DfcTextOk;
}

DfcTextStatus dfc_text_write(const DfcCredential* credential, char* out, size_t cap, size_t* len) {
    if(!credential || !len) return DfcTextMalformed;
    if(!out && cap > 0) return DfcTextMalformed;

    DfcTextWriter w = {.buf = out, .cap = cap};
    DfcTextStatus st = write_credential(&w, credential);
    if(st != DfcTextOk) return st;
    *len = w.len;
    if(w.overflow) {
        if(out && cap) out[0] = '\0';
        return DfcTextCapacity;
    }
    if(w.len < cap) out[w.len] = '\0';
    return DfcTextOk;
}

DfcTextStatus
    dfc_text_write_stream(const DfcCredential* credential, DfcTextSink sink, void* context) {
    if(!credential || !sink) return DfcTextMalformed;

    DfcTextWriter w = {0};
    w.sink = sink;
    w.sink_ctx = context;
    DfcTextStatus st = write_credential(&w, credential);
    if(st != DfcTextOk) return st;
    if(w.sink_failed || w.overflow) return DfcTextCapacity;
    return DfcTextOk;
}

DfcTextStatus dfc_credential_load(
    DfcCredential* credential,
    const uint8_t* content,
    size_t len,
    DfcTextError* detail) {
    if(detail) {
        detail->line = 0;
        detail->message[0] = '\0';
    }
    if(!credential) return DfcTextMalformed;
    if(!content && len > 0) {
        dfc_credential_clear(credential);
        return DfcTextMalformed;
    }
    if(dfc_credential_content_is_binary(content, len)) {
        DfcDerStatus st = dfc_der_decode(credential, content, len);
        if(st != DfcDerOk && detail) {
            snprintf(
                detail->message,
                sizeof(detail->message),
                "binary credential is %s",
                dfc_der_status_name(st));
        }
        return st;
    }
    return dfc_text_parse(credential, (const char*)content, len, detail);
}

#endif // DFC_ENABLE_TEXT_CODEC
