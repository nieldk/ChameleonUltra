/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * The rules a DfcCredential obeys, whoever filled it. No codec is needed here.
 */
#include "dfc_model.h"

#include <string.h>

#if DFC_ENABLE_DESFIRE

#define U24_MAX 16777215u

// Model validation is part of the credential API, not either codec. Keep it
// available even when both codec directions are compiled out.

static bool
    model_slice_is_valid(size_t offset, size_t length, size_t used, size_t capacity, size_t none) {
    if(used > capacity) return false;
    if(length == 0) return offset == none;
    return offset != none && offset <= used && length <= used - offset;
}

static bool model_slices_overlap(
    size_t left_offset,
    size_t left_length,
    size_t right_offset,
    size_t right_length) {
    if(left_length == 0 || right_length == 0) return false;
    return left_offset < right_offset + right_length && right_offset < left_offset + left_length;
}

static bool model_key_length_is_valid(uint8_t key_settings_2, size_t key_length) {
    switch(key_settings_2 & DFC_KEY_TYPE_MASK) {
    case DFC_KEY_TYPE_DES_2K3DES:
        return key_length == 8 || key_length == 16;
    case DFC_KEY_TYPE_3K3DES:
        return key_length == 24;
    case DFC_KEY_TYPE_AES:
        return key_length == 16;
    default:
        return false;
    }
}

static bool model_key_refs_are_valid(
    const DfcCredential* c,
    const DfcApplication* app,
    size_t* ref_count_16,
    size_t* ref_count_24) {
    size_t count = app ? app->num_keys : c->picc_num_keys;
    size_t key_length = app ? app->key_len : c->picc_key_len;
    uint8_t settings = app ? app->key_settings_2 : c->picc_key_settings_2;
    if(count > DFC_MAX_KEYS) return false;
    if(count > 0 && !model_key_length_is_valid(settings, key_length)) return false;

    size_t storage_length = key_length;
    size_t num_sets = 1;
#if DFC_ENABLE_KEY_SETS
    if(app) {
        if(app->num_key_sets == 0 || app->num_key_sets > DFC_MAX_KEY_SETS) return false;
        if(app->num_key_sets >= DFC_KEY_SET_MINIMUM_COUNT) {
            if(count == 0 || !dfc_credential_key_set_is_initialized(c, app, 0)) return false;
            const uint8_t* active_type = dfc_credential_key_set_type_const(c, app, 0);
            if(!active_type) return false;
            if(app->max_key_size != DFC_KEY_SET_MAXIMUM_16_BYTE &&
               app->max_key_size != DFC_KEY_SET_MAXIMUM_24_BYTE)
                return false;
            if(app->key_storage_len != app->max_key_size) return false;
            if(key_length > app->max_key_size ||
               dfc_key_set_type_length(*active_type) != key_length ||
               (settings & DFC_KEY_TYPE_MASK) != dfc_key_type_for_set_type(*active_type))
                return false;
            for(size_t set = 0; set < app->num_key_sets; set++) {
                const uint8_t* type = dfc_credential_key_set_type_const(c, app, set);
                if(!type) return false;
                size_t width = dfc_key_set_type_length(*type);
                if(width == 0 || width > app->max_key_size) return false;
            }
            storage_length = app->key_storage_len;
            num_sets = app->num_key_sets;
        } else if(app->num_key_sets != 1) {
            return false;
        }
    }
#endif
    const bool zone24 = dfc_credential_stored_key_length(storage_length) == 24u;
    const DfcKeyRef zone_limit = zone24 ? c->key_pool_24_count : c->key_pool_16_count;
    const DfcKeyRef* refs = app ? app->key_refs : c->picc_key_refs;
    for(size_t slot = 0; slot < DFC_MAX_KEYS; slot++) {
        DfcKeyRef ref = refs[slot];
        if(slot >= count) {
            if(ref != 0) return false;
            continue;
        }
        if(ref > zone_limit) return false;
        if(ref > 0) {
            if(zone24)
                (*ref_count_24)++;
            else
                (*ref_count_16)++;
        }
    }
#if DFC_ENABLE_KEY_SETS
    if(app && num_sets >= DFC_KEY_SET_MINIMUM_COUNT) {
        for(size_t set = 1; set < num_sets; set++) {
            for(size_t slot = 0; slot < count; slot++) {
                const uint8_t* key = dfc_credential_key_in_set_const(c, app, set, slot);
                if(!key) return false;
                if(key >= c->key_pool && key < c->key_pool + DFC_KEY_POOL_SIZE) {
                    if(zone24)
                        (*ref_count_24)++;
                    else
                        (*ref_count_16)++;
                }
            }
        }
    }
#else
    DFC_UNUSED(num_sets);
#endif
    return true;
}

static bool model_pools_are_valid(const DfcCredential* c) {
    const size_t num_apps = c->num_apps;
    const size_t c16 = c->key_pool_16_count;
    const size_t c24 = c->key_pool_24_count;
    if(num_apps > DFC_MAX_APPS || c16 > DFC_KEY_POOL_SIZE / 16u || c24 > DFC_KEY_POOL_SIZE / 24u ||
       c16 * 16u + c24 * 24u > DFC_KEY_POOL_SIZE || c->file_pool_used > DFC_FILE_POOL_SIZE
#if DFC_ENABLE_KEY_SETS
       || c->key_set_metadata_pool_used > DFC_KEY_SET_METADATA_POOL_SIZE
#endif
    ) {
        return false;
    }
    size_t ref_count_16 = 0;
    size_t ref_count_24 = 0;
    if(!model_key_refs_are_valid(c, NULL, &ref_count_16, &ref_count_24)) return false;
    for(size_t i = 0; i < num_apps; i++) {
        if(!model_key_refs_are_valid(c, &c->apps[i], &ref_count_16, &ref_count_24)) return false;
    }
    if((c16 > 0 && ref_count_16 == 0) || (c24 > 0 && ref_count_24 == 0)) return false;

#if DFC_ENABLE_KEY_SETS
    size_t metadata_total = 0;
    for(size_t i = 0; i < num_apps; i++) {
        const DfcApplication* app = &c->apps[i];
        if(app->num_key_sets < DFC_KEY_SET_MINIMUM_COUNT) {
            if(app->key_set_metadata_offset != DFC_KEY_SET_METADATA_POOL_NONE ||
               app->key_set_metadata_len != 0)
                return false;
            continue;
        }
        if(!dfc_credential_key_set_version_const(c, app, 0)) return false;
        if(metadata_total > SIZE_MAX - app->key_set_metadata_len) return false;
        metadata_total += app->key_set_metadata_len;
        for(size_t j = 0; j < i; j++) {
            if(model_slices_overlap(
                   c->apps[j].key_set_metadata_offset,
                   c->apps[j].key_set_metadata_len,
                   app->key_set_metadata_offset,
                   app->key_set_metadata_len))
                return false;
        }
    }
    if(metadata_total != c->key_set_metadata_pool_used) return false;
#endif

    size_t file_total = 0;
    for(size_t i = 0; i < c->num_files; i++) {
        const DfcFile* file = &c->files[i];
        if(!model_slice_is_valid(
               file->data_offset,
               file->data_len,
               c->file_pool_used,
               DFC_FILE_POOL_SIZE,
               DFC_FILE_POOL_NONE))
            return false;
        if(file_total > SIZE_MAX - file->data_len) return false;
        file_total += file->data_len;
        for(size_t j = 0; j < i; j++) {
            if(model_slices_overlap(
                   c->files[j].data_offset,
                   c->files[j].data_len,
                   file->data_offset,
                   file->data_len))
                return false;
        }
    }
    return file_total == c->file_pool_used;
}

// The authentication and messaging policy of the PICC (`a == NULL`) or of one application.
static DfcModelStatus validate_authentication(const DfcCredential* c, const DfcApplication* a) {
    const DfcGeneration generation = c->card.generation;
    const uint8_t key_settings_2 = a ? a->key_settings_2 : c->picc_key_settings_2;
    const uint8_t commands = a ? dfc_credential_app_auth_commands(c, a) :
                                 dfc_credential_picc_auth_commands(c);
    const bool has_commands = a ? a->has_auth_commands : c->picc_has_auth_commands;
    const bool has_preferred = a ? a->has_preferred_auth_command :
                                   c->picc_has_preferred_auth_command;
    const uint8_t preferred = a ? a->preferred_auth_command : c->picc_preferred_auth_command;
    const bool has_sm_disable = a ? a->has_sm_disable : c->picc_has_sm_disable;
    const uint8_t sm_disable = a ? a->sm_disable : c->picc_sm_disable;
    if(commands & (uint8_t)(UINT8_MAX ^ DFC_AUTH_COMMAND_ALL)) return DfcDerMalformed;
    const uint8_t possible = dfc_credential_possible_auth_commands(key_settings_2, generation);
    if(has_preferred && (preferred == 0 || (preferred & (preferred - 1u)) != 0 ||
                         (preferred & DFC_AUTH_COMMAND_ALL) == 0 ||
                         ((has_commands ? commands : possible) & preferred) == 0))
        return DfcDerMalformed;
    if(commands & (uint8_t)(UINT8_MAX ^ (possible | DFC_AUTH_COMMAND_ISO7816)))
        return DfcDerMalformed;
    const uint8_t compiled = dfc_credential_compiled_auth_commands();
    if((commands & (uint8_t)(UINT8_MAX ^ compiled)) || (has_preferred && !(compiled & preferred)))
        return DfcDerUnsupported;
    if(generation < DfcGenerationEv2 &&
       (commands & (DFC_AUTH_COMMAND_EV2_FIRST | DFC_AUTH_COMMAND_EV2_NON_FIRST))) {
        return DfcDerMalformed;
    }
    if(has_sm_disable && (sm_disable & (uint8_t)(UINT8_MAX ^ DFC_SM_DISABLE_VALID_MASK))) {
        return DfcDerMalformed;
    }
    return DfcDerOk;
}

static DfcModelStatus validate_file(const DfcCredential* c, size_t index) {
    const DfcFile* f = &c->files[index];
    if((f->app_index != DFC_FILE_OWNER_PICC && f->app_index >= c->num_apps) ||
       f->number > DFC_EV1_MAX_FILE_NUMBER) {
        return DfcDerMalformed;
    }
#if DFC_ENABLE_TRANSACTION_MAC
    if(f->type > DFC_FILE_TYPE_TRANSACTION_MAC) return DfcDerUnsupported;
#else
    if(f->type == DFC_FILE_TYPE_TRANSACTION_MAC || f->type > DFC_FILE_TYPE_CYCLIC_RECORD)
        return DfcDerUnsupported;
#endif
    size_t key_count = f->app_index == DFC_FILE_OWNER_PICC ? c->picc_num_keys :
                                                             c->apps[f->app_index].num_keys;
    if(!dfc_communication_settings_is_valid(f->comm_settings) ||
       f->additional_access_rights_count > DFC_MAX_ADDITIONAL_ACCESS_RIGHTS ||
       (f->additional_access_rights_count > 0 &&
        (f->comm_settings & DFC_FILE_OPTION_ADDITIONAL_RIGHTS) == 0)) {
        return DfcDerMalformed;
    }
    // A file created with the SDM bit has no SDM settings until they are written.
    bool rights_ok =
#if DFC_ENABLE_TRANSACTION_MAC
        f->type == DFC_FILE_TYPE_TRANSACTION_MAC ?
            dfc_transaction_mac_access_rights_are_valid(f->access_rights, key_count) :
#endif
            dfc_access_rights_are_valid(f->access_rights, key_count);
    if(!rights_ok) return DfcDerMalformed;
    for(size_t rights = 0; rights < f->additional_access_rights_count; rights++) {
        if(!dfc_access_rights_are_valid(f->additional_access_rights[rights], key_count))
            return DfcDerMalformed;
    }
    for(size_t j = index + 1; j < c->num_files; j++) {
        if(c->files[j].app_index == f->app_index && c->files[j].number == f->number)
            return DfcDerMalformed;
    }
    if(dfc_file_type_is_data(f->type)) {
        uint32_t declared_size;
        if(!dfc_file_get_declared_size(f, &declared_size) || declared_size == 0 ||
           declared_size > U24_MAX || f->data_len > declared_size ||
           (f->contents_complete && f->data_len != declared_size)) {
            return DfcDerMalformed;
        }
    } else if(f->type == DFC_FILE_TYPE_VALUE) {
        if(f->state.value.lower_limit > f->state.value.current ||
           f->state.value.current > f->state.value.upper_limit ||
           f->state.value.limited_credit > 3 || f->state.value.limited_credit_value < 0) {
            return DfcDerMalformed;
        }
#if DFC_ENABLE_TRANSACTION_MAC
    } else if(f->type == DFC_FILE_TYPE_TRANSACTION_MAC) {
        if(c->card.generation < DfcGenerationEv2 ||
           !dfc_transaction_mac_key_type_is_valid(f->state.transaction_mac.key_type)) {
            return DfcDerMalformed;
        }
#endif
    } else {
        if(f->state.record.size == 0 || f->state.record.size > U24_MAX ||
           f->state.record.max_records == 0 || f->state.record.max_records > U24_MAX ||
           f->state.record.count > f->state.record.max_records ||
           f->data_len % f->state.record.size != 0) {
            return DfcDerMalformed;
        }
        size_t stored = f->data_len / f->state.record.size;
        bool reserved = stored == f->state.record.max_records;
        if((stored > f->state.record.count && !reserved) ||
           (f->contents_complete && stored != f->state.record.count && !reserved) ||
           (f->type == DFC_FILE_TYPE_CYCLIC_RECORD && f->state.record.max_records < 2)) {
            return DfcDerMalformed;
        }
    }
    if(f->has_iso_file_id && !dfc_credential_can_hold_iso_file_id(c, f->iso_file_id))
        return DfcDerMalformed;
#if DFC_ENABLE_SDM
    if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagEnabled)) {
        uint32_t size;
        if(f->type != DFC_FILE_TYPE_STANDARD_DATA ||
           (f->state.data.sdm.options &
            (uint8_t)~(
                DFC_SDM_UID_MIRROR_MASK | DFC_SDM_COUNTER_MIRROR_MASK |
                DFC_SDM_COUNTER_LIMIT_MASK | DFC_SDM_ENCRYPTED_FILE_MASK |
                DFC_SDM_ASCII_ENCODING_MASK)) != 0 ||
           !dfc_sdm_access_rights_are_valid(f->state.data.sdm.access_rights, key_count) ||
           !dfc_file_get_declared_size(f, &size)) {
            return DfcDerMalformed;
        }
        const struct {
            DfcSdmFlag flag;
            uint32_t offset;
        } offsets[] = {
            {DfcSdmFlagUidOffset, f->state.data.sdm.uid_offset},
            {DfcSdmFlagCounterOffset, f->state.data.sdm.counter_offset},
            {DfcSdmFlagPiccDataOffset, f->state.data.sdm.picc_data_offset},
            {DfcSdmFlagMacInputOffset, f->state.data.sdm.mac_input_offset},
            {DfcSdmFlagMacOffset, f->state.data.sdm.mac_offset},
            {DfcSdmFlagEncryptedFile, f->state.data.sdm.encrypted_file_offset},
        };
        for(size_t k = 0; k < sizeof(offsets) / sizeof(offsets[0]); k++) {
            if(dfc_file_sdm_flag_is_set(f, offsets[k].flag) && offsets[k].offset >= size)
                return DfcDerMalformed;
        }
        if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagEncryptedFile) &&
           f->state.data.sdm.encrypted_file_length >
               size - f->state.data.sdm.encrypted_file_offset) {
            return DfcDerMalformed;
        }
    }
#endif
    return DfcDerOk;
}

// Reject a model that would encode into something a conforming decoder refuses,
// so an invalid credential cannot leave this process.
DfcModelStatus dfc_credential_validate_model(const DfcCredential* c) {
    if(!c || c->num_apps > DFC_MAX_APPS || c->num_files > DFC_MAX_FILES ||
       !model_pools_are_valid(c) || !dfc_uid_length_is_valid(c->uid_len) ||
       c->card.generation < DfcGenerationEv1 || c->card.generation > DfcGenerationEv3 ||
       c->card.uid_provenance > DfcUidProvenanceUnknown ||
       !dfc_extensions_are_valid(&c->extensions) ||
       (c->picc_random_id_legacy && !c->picc_random_id) || c->picc_num_keys > DFC_MAX_KEYS ||
       c->picc_ats_len > DFC_PICC_ATS_MAX) {
        return DfcDerMalformed;
    }
    DfcModelStatus status = validate_authentication(c, NULL);
    if(status != DfcDerOk) return status;

    // Generation gating. A feature that a generation does not define is
    // malformed, which is distinct from a feature this build omits.
    bool has_ev2 = false;
    bool has_ev3 = false;
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    has_ev2 = has_ev2 || c->picc_has_ev2_capabilities;
#endif
#if DFC_ENABLE_VIRTUAL_CARD
    has_ev2 = has_ev2 || c->virtual_card_configured || c->virtual_card_proximity_mandatory;
    // Only a virtual card can be selected with authentication.
    if(c->virtual_card_authentication_mandatory && !c->virtual_card_configured)
        return DfcDerMalformed;
    if(c->virtual_card_configured &&
       (c->virtual_card_installation_id_len > DFC_VIRTUAL_CARD_MAX_INSTALLATION_ID_LENGTH ||
        !dfc_uid_length_is_valid(c->virtual_card_uid_len))) {
        return DfcDerMalformed;
    }
#endif
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    has_ev2 = has_ev2 || c->picc_has_dam_keys;
    if(c->picc_delegated_slot_count > DFC_DELEGATED_EMPTY_SLOTS) return DfcDerMalformed;
#endif
#if DFC_ENABLE_STATIC_SIGNATURE
    has_ev2 = has_ev2 || c->picc_has_static_signature;
#endif
#if DFC_ENABLE_PROXIMITY_CHECK
    has_ev2 = has_ev2 || c->picc_has_proximity_key;
#endif
    for(size_t i = 0; i < c->num_apps; i++) {
        const DfcApplication* a = &c->apps[i];
        status = validate_authentication(c, a);
        if(status != DfcDerOk) return status;
#if DFC_ENABLE_KEY_SETS
        has_ev2 = has_ev2 || a->num_key_sets >= DFC_KEY_SET_MINIMUM_COUNT;
#endif
#if DFC_ENABLE_DELEGATED_APPLICATIONS
        has_ev2 = has_ev2 || a->delegated;
#endif
#if DFC_ENABLE_APPLICATION_CAPABILITY_DATA
        has_ev3 = has_ev3 || a->has_capability_data;
#endif
    }
    for(size_t i = 0; i < c->num_files; i++) {
        const DfcFile* f = &c->files[i];
        has_ev2 = has_ev2 || f->type == DFC_FILE_TYPE_TRANSACTION_MAC ||
                  (f->comm_settings & DFC_FILE_OPTION_ADDITIONAL_RIGHTS) != 0 ||
                  f->additional_access_rights_count != 0;
#if DFC_ENABLE_SDM
        has_ev3 = has_ev3 || dfc_file_sdm_flag_is_set(f, DfcSdmFlagEnabled);
#endif
    }
    if((has_ev2 && c->card.generation < DfcGenerationEv2) ||
       (has_ev3 && c->card.generation < DfcGenerationEv3)) {
        return DfcDerMalformed;
    }

    for(size_t i = 0; i < c->num_apps; i++) {
        const DfcApplication* a = &c->apps[i];
        if(a->num_keys > DFC_MAX_KEYS || a->iso_aid_len > 16 ||
           (a->has_iso_file_id && !dfc_credential_can_hold_iso_file_id(c, a->iso_file_id))) {
            return DfcDerMalformed;
        }
        for(size_t j = i + 1; j < c->num_apps; j++) {
            if(memcmp(a->aid, c->apps[j].aid, 3) == 0) return DfcDerMalformed;
        }
    }

    for(size_t i = 0; i < c->num_files; i++) {
        status = validate_file(c, i);
        if(status != DfcDerOk) return status;
    }
    return DfcDerOk;
}

DfcModelStatus dfc_model_accept(const DfcCredential* credential, uint32_t layout) {
    if(layout != DFC_MODEL_LAYOUT) return DfcModelUnsupported;
    return dfc_credential_validate_model(credential);
}

#endif // DFC_ENABLE_DESFIRE
