#include "dfc_credential_i.h"

#include <stdio.h>

#if DFC_ENABLE_DESFIRE

DfcFile* dfc_credential_find_transaction_mac_file(DfcCredential* credential, size_t app_index) {
#if DFC_ENABLE_TRANSACTION_MAC
    for(size_t i = 0; i < credential->num_files; i++) {
        DfcFile* file = &credential->files[i];
        if(file->app_index == app_index && file->type == DFC_FILE_TYPE_TRANSACTION_MAC)
            return file;
    }
#else
    DFC_UNUSED(credential);
    DFC_UNUSED(app_index);
#endif
    return NULL;
}

#define TAG "DfcCredential"

uint8_t dfc_credential_compiled_auth_commands(void) {
    uint8_t commands = 0;
#if DFC_ENABLE_AUTH_D40
    commands |= DFC_AUTH_COMMAND_D40;
#endif
#if DFC_ENABLE_AUTH_ISO
    commands |= DFC_AUTH_COMMAND_ISO_NATIVE;
#endif
#if DFC_ENABLE_AUTH_AES
    commands |= DFC_AUTH_COMMAND_AES;
#endif
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    commands |= DFC_AUTH_COMMAND_EV2_FIRST | DFC_AUTH_COMMAND_EV2_NON_FIRST;
#endif
#if DFC_ENABLE_ISO7816_AUTH
    commands |= DFC_AUTH_COMMAND_ISO7816;
#endif
    return commands;
}

uint8_t dfc_credential_possible_auth_commands(uint8_t key_settings_2, DfcGeneration generation) {
    uint8_t commands;
    switch(key_settings_2 & DFC_KEY_TYPE_MASK) {
    case DFC_KEY_TYPE_AES:
        commands = DFC_AUTH_COMMAND_AES |
                   (generation >= DfcGenerationEv2 ?
                        DFC_AUTH_COMMAND_EV2_FIRST | DFC_AUTH_COMMAND_EV2_NON_FIRST :
                        0);
        break;
    case DFC_KEY_TYPE_3K3DES:
        commands = DFC_AUTH_COMMAND_ISO_NATIVE;
        break;
    default:
        commands = DFC_AUTH_COMMAND_D40 | DFC_AUTH_COMMAND_ISO_NATIVE;
        break;
    }
    return commands;
}

uint8_t dfc_credential_default_auth_commands(uint8_t key_settings_2, DfcGeneration generation) {
    return dfc_credential_possible_auth_commands(key_settings_2, generation) &
           dfc_credential_compiled_auth_commands();
}

uint8_t
    dfc_credential_default_picc_auth_commands(uint8_t key_settings_2, DfcGeneration generation) {
    uint8_t commands = dfc_credential_default_auth_commands(key_settings_2, generation);
    // Genuine cards always take the ISO login for the card's own key.
    return commands | (DFC_AUTH_COMMAND_ISO7816 & dfc_credential_compiled_auth_commands());
}

uint8_t dfc_credential_picc_auth_commands(const DfcCredential* credential) {
    if(credential->picc_has_auth_commands) return credential->picc_auth_commands;
    return dfc_credential_default_picc_auth_commands(
        credential->picc_key_settings_2, credential->card.generation);
}

uint8_t
    dfc_credential_app_auth_commands(const DfcCredential* credential, const DfcApplication* app) {
    if(app->has_auth_commands) return app->auth_commands;
    return dfc_credential_default_auth_commands(app->key_settings_2, credential->card.generation);
}

void dfc_credential_reset_application(DfcApplication* app) {
    if(!app) return;
    memset(app, 0, sizeof(DfcApplication));
#if DFC_ENABLE_KEY_SETS
    app->num_key_sets = 1;
    app->key_set_metadata_offset = DFC_KEY_SET_METADATA_POOL_NONE;
#endif
}

static void remove_file_at(DfcCredential* credential, size_t i) {
    dfc_file_release(credential, &credential->files[i]);
    if(i + 1 < credential->num_files) {
        memmove(
            &credential->files[i],
            &credential->files[i + 1],
            (credential->num_files - i - 1) * sizeof(DfcFile));
    }
    credential->num_files--;
    memset(&credential->files[credential->num_files], 0, sizeof(DfcFile));
}

static void dfc_application_clear(DfcApplication* app) {
    dfc_credential_reset_application(app);
}

DfcApplication* dfc_credential_get_application(DfcCredential* credential, size_t app_index) {
    return (DfcApplication*)dfc_credential_get_application_const(credential, app_index);
}

const DfcApplication*
    dfc_credential_get_application_const(const DfcCredential* credential, size_t app_index) {
    if(app_index >= credential->num_apps) return NULL;
    return &credential->apps[app_index];
}

DfcApplication* dfc_credential_get_primary_application(DfcCredential* credential) {
    return dfc_credential_get_application(credential, 0);
}

const DfcApplication*
    dfc_credential_get_primary_application_const(const DfcCredential* credential) {
    return dfc_credential_get_application_const(credential, 0);
}

DfcApplication* dfc_credential_find_application(DfcCredential* credential, const uint8_t aid[3]) {
    for(size_t i = 0; i < credential->num_apps; i++) {
        if(memcmp(credential->apps[i].aid, aid, 3) == 0) return &credential->apps[i];
    }
    return NULL;
}

DfcApplication*
    dfc_credential_find_application_desfire_order(DfcCredential* credential, const uint8_t aid[3]) {
    for(size_t i = 0; i < credential->num_apps; i++) {
        DfcApplication* app = &credential->apps[i];
        if(aid[0] == app->aid[2] && aid[1] == app->aid[1] && aid[2] == app->aid[0]) {
            return app;
        }
    }
    return NULL;
}

size_t dfc_credential_application_index(DfcCredential* credential, DfcApplication* application) {
    if(!application) return SIZE_MAX;
    for(size_t i = 0; i < credential->num_apps; i++) {
        if(&credential->apps[i] == application) return i;
    }
    return SIZE_MAX;
}

DfcApplication* dfc_credential_create_application_desfire_order(
    DfcCredential* credential,
    const uint8_t aid[3],
    uint8_t key_settings_1,
    uint8_t key_settings_2) {
    if(credential->num_apps >= DFC_MAX_APPS) return NULL;
    if(dfc_credential_find_application_desfire_order(credential, aid)) return NULL;

    size_t num_keys = key_settings_2 & DFC_NUM_KEYS_MASK;
    // A zero-key application is valid; only an over-count is rejected. The
    // empty key list round-trips through the model and DER codec already.
    if(num_keys > DFC_EV1_MAX_KEYS_PER_APP || num_keys > DFC_MAX_KEYS) {
        return NULL;
    }

    DfcApplication* app = &credential->apps[credential->num_apps];
    dfc_application_clear(app);
    // Key material has to be reserved before the application counts as created,
    // so a pool that cannot hold it leaves the credential untouched.
    if(!dfc_credential_keys_resize(
           credential, app, num_keys, dfc_credential_key_length(key_settings_2))) {
        return NULL;
    }
    credential->num_apps++;
    app->aid[0] = aid[2];
    app->aid[1] = aid[1];
    app->aid[2] = aid[0];
    app->key_settings_1 = key_settings_1;
    app->key_settings_2 = key_settings_2;
    uint8_t key_type = key_settings_2 & DFC_KEY_TYPE_MASK;
    if(key_type == DFC_KEY_TYPE_AES) {
        app->auth_command = DFC_CMD_AUTHENTICATE_AES;
    } else if(key_type == DFC_KEY_TYPE_3K3DES) {
        app->auth_command = DFC_CMD_AUTHENTICATE_ISO;
    } else {
        app->auth_command = DFC_CMD_AUTHENTICATE_LEGACY;
    }
    return app;
}

DfcApplication* dfc_credential_replace_application_desfire_order(
    DfcCredential* credential,
    size_t app_index,
    const uint8_t aid[3],
    uint8_t key_settings_1,
    uint8_t key_settings_2,
    bool has_key_sets,
    size_t key_set_count,
    size_t max_key_size) {
    if(!credential || app_index >= credential->num_apps) return NULL;
    DfcApplication* duplicate = dfc_credential_find_application_desfire_order(credential, aid);
    if(duplicate && dfc_credential_application_index(credential, duplicate) != app_index)
        return NULL;

    size_t num_keys = key_settings_2 & DFC_NUM_KEYS_MASK;
    if(num_keys > DFC_EV1_MAX_KEYS_PER_APP || num_keys > DFC_MAX_KEYS) return NULL;

    DfcApplication* app = &credential->apps[app_index];
#if DFC_ENABLE_KEY_SETS
    if(has_key_sets) {
        if(!dfc_credential_key_sets_resize(
               credential,
               app,
               key_set_count,
               num_keys,
               dfc_credential_key_length(key_settings_2),
               max_key_size))
            return NULL;
    } else
#else
    DFC_UNUSED(has_key_sets);
    DFC_UNUSED(key_set_count);
    DFC_UNUSED(max_key_size);
#endif
    {
        // Always release the replaced app's old key references first so a
        // same-footprint replacement never inherits secret keys from the old app.
        dfc_credential_keys_release(credential, app);
        if(!dfc_credential_keys_resize(
               credential, app, num_keys, dfc_credential_key_length(key_settings_2)))
            return NULL;
    }

    DfcKeyRef key_refs[DFC_MAX_KEYS];
    memcpy(key_refs, app->key_refs, sizeof(key_refs));
    uint8_t key_len = app->key_len;
#if DFC_ENABLE_KEY_SETS
    uint8_t key_storage_len = app->key_storage_len;
    uint16_t key_set_metadata_offset = app->key_set_metadata_offset;
    uint16_t key_set_metadata_len = app->key_set_metadata_len;
    uint8_t num_key_sets = app->num_key_sets;
    uint8_t saved_max_key_size = app->max_key_size;
    uint8_t key_set_settings = app->key_set_settings;
#endif

    for(size_t i = 0; i < credential->num_files;) {
        if(credential->files[i].app_index != app_index) {
            i++;
            continue;
        }
        remove_file_at(credential, i);
    }

    dfc_application_clear(app);
    memcpy(app->key_refs, key_refs, sizeof(key_refs));
    app->num_keys = (uint8_t)num_keys;
    app->key_len = key_len;
#if DFC_ENABLE_KEY_SETS
    app->key_storage_len = key_storage_len;
    app->key_set_metadata_offset = key_set_metadata_offset;
    app->key_set_metadata_len = key_set_metadata_len;
    app->num_key_sets = num_key_sets;
    app->max_key_size = saved_max_key_size;
    app->key_set_settings = key_set_settings;
#endif
    app->aid[0] = aid[2];
    app->aid[1] = aid[1];
    app->aid[2] = aid[0];
    app->key_settings_1 = key_settings_1;
    app->key_settings_2 = key_settings_2;
    uint8_t key_type = key_settings_2 & DFC_KEY_TYPE_MASK;
    app->auth_command = key_type == DFC_KEY_TYPE_AES    ? DFC_CMD_AUTHENTICATE_AES :
                        key_type == DFC_KEY_TYPE_3K3DES ? DFC_CMD_AUTHENTICATE_ISO :
                                                          DFC_CMD_AUTHENTICATE_LEGACY;
    return app;
}

bool dfc_credential_delete_application_at(DfcCredential* credential, size_t app_index) {
    if(app_index >= credential->num_apps) return false;

    // Release before the array shifts: the release fixes up the offsets held by
    // the other records, which is only correct while they are still in place.
    dfc_credential_keys_release(credential, &credential->apps[app_index]);

    for(size_t i = 0; i < credential->num_files;) {
        if(credential->files[i].app_index == app_index) {
            remove_file_at(credential, i);
            continue;
        }
        // Only real application indices shift. DFC_FILE_OWNER_PICC is larger
        // than any of them, so renumbering it would quietly turn a PICC-level
        // file into a file of an application that does not exist.
        if(credential->files[i].app_index != DFC_FILE_OWNER_PICC &&
           credential->files[i].app_index > app_index) {
            credential->files[i].app_index--;
        }
        i++;
    }

    if(app_index + 1 < credential->num_apps) {
        memmove(
            &credential->apps[app_index],
            &credential->apps[app_index + 1],
            (credential->num_apps - app_index - 1) * sizeof(DfcApplication));
    }
    credential->num_apps--;
    dfc_credential_reset_application(&credential->apps[credential->num_apps]);
    return true;
}

#if DFC_ENABLE_DELEGATED_APPLICATIONS
static size_t empty_delegated_slot_index(const DfcCredential* credential, uint16_t slot) {
    size_t i = 0;
    while(i < credential->picc_delegated_slot_count &&
          dfc_read_uint16_be(credential->picc_delegated_slots[i]) != slot)
        i++;
    return i;
}

const uint8_t*
    dfc_credential_empty_delegated_slot(const DfcCredential* credential, uint16_t slot) {
    const size_t i = empty_delegated_slot_index(credential, slot);
    return i < credential->picc_delegated_slot_count ? credential->picc_delegated_slots[i] : NULL;
}

void dfc_credential_forget_delegated_slot(DfcCredential* credential, uint16_t slot) {
    const size_t i = empty_delegated_slot_index(credential, slot);
    if(i >= credential->picc_delegated_slot_count) return;
    const size_t after = --credential->picc_delegated_slot_count - i;
    memmove(
        credential->picc_delegated_slots[i],
        credential->picc_delegated_slots[i] + DFC_DELEGATED_SLOT_LENGTH,
        after * DFC_DELEGATED_SLOT_LENGTH);
}

void dfc_credential_keep_delegated_slot(DfcCredential* credential, const DfcApplication* app) {
    if(!app->delegated) return;
    dfc_credential_forget_delegated_slot(credential, app->delegated_slot_number);
    if(credential->picc_delegated_slot_count == DFC_DELEGATED_EMPTY_SLOTS)
        dfc_credential_forget_delegated_slot(
            credential, dfc_read_uint16_be(credential->picc_delegated_slots[0]));
    uint8_t* row = credential->picc_delegated_slots[credential->picc_delegated_slot_count++];
    row[0] = (uint8_t)(app->delegated_slot_number >> 8);
    row[1] = (uint8_t)app->delegated_slot_number;
    row[2] = app->delegated_slot_version;
    row[3] = (uint8_t)(app->delegated_quota_limit >> 8);
    row[4] = (uint8_t)app->delegated_quota_limit;
}

bool dfc_credential_restore_delegated_slots(
    DfcCredential* credential,
    const uint8_t* slots,
    size_t length) {
    credential->picc_delegated_slot_count = 0;
    if(length == 0 || length > DFC_DELEGATED_EMPTY_SLOTS_LENGTH ||
       length % DFC_DELEGATED_SLOT_LENGTH != 0)
        return false;
    for(size_t at = 0; at < length; at += DFC_DELEGATED_SLOT_LENGTH) {
        const uint8_t* row = slots + at;
        if((row[3] | row[4]) == 0 ||
           dfc_credential_empty_delegated_slot(credential, dfc_read_uint16_be(row)))
            return false;
        memcpy(
            credential->picc_delegated_slots[credential->picc_delegated_slot_count++],
            row,
            DFC_DELEGATED_SLOT_LENGTH);
    }
    return true;
}
#endif

static void dfc_key_pool_gc(DfcCredential* credential, const DfcApplication* extra_app);

void dfc_credential_format_picc(DfcCredential* credential) {
    // The PICC record survives a format; reset every application and run key
    // pool GC so any key material belonging only to applications is wiped.
#if DFC_ENABLE_KEY_SETS
    if(credential->key_set_metadata_pool_used > 0) {
        dfc_secure_wipe(credential->key_set_metadata_pool, credential->key_set_metadata_pool_used);
        credential->key_set_metadata_pool_used = 0;
    }
#endif
    for(size_t i = 0; i < DFC_MAX_APPS; i++) {
        dfc_credential_reset_application(&credential->apps[i]);
    }
    dfc_key_pool_gc(credential, NULL);
    if(credential->num_files > 0) {
        dfc_secure_wipe(credential->files, credential->num_files * sizeof(DfcFile));
    }
    if(credential->file_pool_used > 0) {
        dfc_secure_wipe(credential->file_pool, credential->file_pool_used);
    }
    credential->num_apps = 0;
    credential->num_files = 0;
    credential->file_pool_used = 0;
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    credential->picc_delegated_slot_count = 0;
#endif
}

DfcFile* dfc_credential_find_file(DfcCredential* credential, uint8_t number) {
    return dfc_credential_find_file_in_app(credential, 0, number);
}

DfcFile*
    dfc_credential_find_file_in_app(DfcCredential* credential, size_t app_index, uint8_t number) {
    for(size_t i = 0; i < credential->num_files; i++) {
        if(credential->files[i].app_index == app_index && credential->files[i].number == number) {
            return &credential->files[i];
        }
    }
    return NULL;
}

// Measured on a genuine EV1 (hardware_genuine_ev1_2k_iso_file_ids.vec) and an EV3
// (hardware_physical_ev3_8k_names_and_ids.vec): a new file takes the first place a deleted
// one left, and lists follow the places. No EV2 was seen to do that.
static bool reuses_file_slots(const DfcCredential* credential) {
    return credential->card.generation != DfcGenerationEv2;
}

static void number_file_slots(DfcCredential* credential, size_t app_index) {
    if(!reuses_file_slots(credential)) return;
    uint8_t slot = 0;
    for(size_t i = 0; i < credential->num_files; i++) {
        DfcFile* file = &credential->files[i];
        if(file->app_index != app_index) continue;
        if(file->slot != 0) return;
        file->slot = ++slot;
    }
}

static uint8_t first_free_file_slot(const DfcCredential* credential, size_t app_index) {
    if(!reuses_file_slots(credential)) return 0;
    for(uint8_t slot = 1;; slot++) {
        bool used = false;
        for(size_t i = 0; i < credential->num_files && !used; i++)
            used = credential->files[i].app_index == app_index &&
                   credential->files[i].slot == slot;
        if(!used) return slot;
    }
}

DfcFile*
    dfc_credential_next_file_in_app(DfcCredential* credential, size_t app_index, DfcFile* after) {
    DfcFile* next = NULL;
    for(size_t i = 0; i < credential->num_files; i++) {
        DfcFile* file = &credential->files[i];
        if(file->app_index != app_index) continue;
        if(after && (file->slot < after->slot || (file->slot == after->slot && file <= after)))
            continue;
        if(!next || file->slot < next->slot) next = file;
    }
    return next;
}

DfcFile* dfc_credential_create_file(DfcCredential* credential, size_t app_index, uint8_t number) {
    if(app_index >= credential->num_apps) return NULL;
    if(credential->num_files >= DFC_MAX_FILES) return NULL;
    if(dfc_credential_find_file_in_app(credential, app_index, number)) return NULL;

    number_file_slots(credential, app_index);
    uint8_t slot = first_free_file_slot(credential, app_index);
    DfcFile* file = &credential->files[credential->num_files++];
    memset(file, 0, sizeof(DfcFile));
    file->slot = slot;
    file->app_index = (uint8_t)app_index;
    file->number = number;
    file->data_offset = DFC_FILE_POOL_NONE;
    file->data_len = 0;
    return file;
}

static void dfc_file_pool_compact_after_release(
    DfcCredential* credential,
    size_t freed_offset,
    size_t freed_len) {
    if(freed_len == 0 || freed_offset == DFC_FILE_POOL_NONE) return;
    size_t tail = credential->file_pool_used - (freed_offset + freed_len);
    if(tail > 0) {
        memmove(
            credential->file_pool + freed_offset,
            credential->file_pool + freed_offset + freed_len,
            tail);
    }
    credential->file_pool_used = (DfcFilePoolSize)(credential->file_pool_used - freed_len);
    dfc_secure_wipe(credential->file_pool + credential->file_pool_used, freed_len);
    for(size_t i = 0; i < credential->num_files; i++) {
        DfcFile* other = &credential->files[i];
        if(other->data_offset != DFC_FILE_POOL_NONE && other->data_offset > freed_offset) {
            other->data_offset = (DfcFilePoolSize)(other->data_offset - freed_len);
        }
    }
}

static bool dfc_pool_slice_resolve(
    size_t offset,
    size_t length,
    size_t used,
    size_t none,
    size_t* resolved_offset) {
    if(length == 0) {
        if(offset != 0 && offset != none) return false;
        *resolved_offset = none;
        return true;
    }
    if(offset == none || offset > used || length > used - offset) return false;
    *resolved_offset = offset;
    return true;
}

#if DFC_ENABLE_KEY_SETS
static size_t dfc_key_set_metadata_length(size_t num_key_sets, size_t num_keys) {
    if(num_key_sets < DFC_KEY_SET_MINIMUM_COUNT || num_key_sets > DFC_MAX_KEY_SETS ||
       num_keys == 0 || num_keys > DFC_MAX_KEYS) {
        return 0;
    }
    return 2u * num_key_sets + sizeof(uint16_t) +
           (1u + sizeof(DfcKeyRef)) * (num_key_sets - 1u) * num_keys;
}

static bool dfc_key_set_metadata_slice(
    const DfcCredential* credential,
    const DfcApplication* app,
    const uint8_t** data) {
    if(!credential || !app || app->num_key_sets < DFC_KEY_SET_MINIMUM_COUNT ||
       credential->key_set_metadata_pool_used > DFC_KEY_SET_METADATA_POOL_SIZE) {
        return false;
    }
    size_t expected = dfc_key_set_metadata_length(app->num_key_sets, app->num_keys);
    size_t metadata_offset = app->key_set_metadata_offset;
    size_t metadata_pool_used = credential->key_set_metadata_pool_used;
    if(expected == 0 || app->key_set_metadata_len != expected ||
       app->key_set_metadata_offset == DFC_KEY_SET_METADATA_POOL_NONE ||
       metadata_offset > DFC_KEY_SET_METADATA_POOL_SIZE ||
       expected > DFC_KEY_SET_METADATA_POOL_SIZE - metadata_offset ||
       metadata_offset > metadata_pool_used || expected > metadata_pool_used - metadata_offset) {
        return false;
    }
    *data = credential->key_set_metadata_pool + metadata_offset;
    return true;
}

static void dfc_key_set_metadata_compact_after_release(
    DfcCredential* credential,
    size_t freed_offset,
    size_t freed_len) {
    if(freed_len == 0 || freed_offset == DFC_KEY_SET_METADATA_POOL_NONE) return;
    size_t tail = credential->key_set_metadata_pool_used - (freed_offset + freed_len);
    if(tail > 0) {
        memmove(
            credential->key_set_metadata_pool + freed_offset,
            credential->key_set_metadata_pool + freed_offset + freed_len,
            tail);
    }
    credential->key_set_metadata_pool_used =
        (uint16_t)(credential->key_set_metadata_pool_used - freed_len);
    dfc_secure_wipe(
        credential->key_set_metadata_pool + credential->key_set_metadata_pool_used, freed_len);
    for(size_t i = 0; i < DFC_MAX_APPS; i++) {
        DfcApplication* other = &credential->apps[i];
        if(other->key_set_metadata_offset != DFC_KEY_SET_METADATA_POOL_NONE &&
           other->key_set_metadata_offset > freed_offset) {
            other->key_set_metadata_offset =
                (uint16_t)(other->key_set_metadata_offset - freed_len);
        }
    }
}

static void dfc_key_set_metadata_release(DfcCredential* credential, DfcApplication* app) {
    if(!credential || !app) return;
    size_t old_offset = app->key_set_metadata_offset;
    size_t old_len = app->key_set_metadata_len;
    app->key_set_metadata_offset = DFC_KEY_SET_METADATA_POOL_NONE;
    app->key_set_metadata_len = 0;
    if(old_offset == DFC_KEY_SET_METADATA_POOL_NONE || old_len == 0) return;
    if(old_offset > credential->key_set_metadata_pool_used ||
       old_len > credential->key_set_metadata_pool_used - old_offset) {
        return;
    }
    dfc_key_set_metadata_compact_after_release(credential, old_offset, old_len);
}

static bool dfc_key_set_metadata_can_resize(
    const DfcCredential* credential,
    const DfcApplication* app,
    size_t want) {
    if(!credential || !app || want > DFC_KEY_SET_METADATA_POOL_SIZE ||
       credential->key_set_metadata_pool_used > DFC_KEY_SET_METADATA_POOL_SIZE) {
        return false;
    }
    size_t old_offset;
    if(!dfc_pool_slice_resolve(
           app->key_set_metadata_offset,
           app->key_set_metadata_len,
           credential->key_set_metadata_pool_used,
           DFC_KEY_SET_METADATA_POOL_NONE,
           &old_offset)) {
        return false;
    }
    size_t used_without_old = credential->key_set_metadata_pool_used;
    if(old_offset != DFC_KEY_SET_METADATA_POOL_NONE) used_without_old -= app->key_set_metadata_len;
    return want <= DFC_KEY_SET_METADATA_POOL_SIZE - used_without_old;
}

static bool
    dfc_key_set_metadata_resize(DfcCredential* credential, DfcApplication* app, size_t want) {
    if(!dfc_key_set_metadata_can_resize(credential, app, want)) return false;
    dfc_key_set_metadata_release(credential, app);
    if(want == 0) return true;
    app->key_set_metadata_offset = (uint16_t)credential->key_set_metadata_pool_used;
    app->key_set_metadata_len = (uint16_t)want;
    memset(credential->key_set_metadata_pool + credential->key_set_metadata_pool_used, 0, want);
    credential->key_set_metadata_pool_used =
        (uint16_t)(credential->key_set_metadata_pool_used + want);
    return true;
}

static uint8_t* dfc_key_set_metadata_mutable(DfcCredential* credential, DfcApplication* app) {
    const uint8_t* data;
    return dfc_key_set_metadata_slice(credential, app, &data) ? (uint8_t*)data : NULL;
}

uint8_t* dfc_credential_key_set_version(
    DfcCredential* credential,
    DfcApplication* app,
    size_t key_set_number) {
    return (uint8_t*)dfc_credential_key_set_version_const(credential, app, key_set_number);
}

const uint8_t* dfc_credential_key_set_version_const(
    const DfcCredential* credential,
    const DfcApplication* app,
    size_t key_set_number) {
    const uint8_t* data;
    return dfc_key_set_metadata_slice(credential, app, &data) &&
                   key_set_number < app->num_key_sets ?
               &data[key_set_number] :
               NULL;
}

uint8_t* dfc_credential_key_set_type(
    DfcCredential* credential,
    DfcApplication* app,
    size_t key_set_number) {
    return (uint8_t*)dfc_credential_key_set_type_const(credential, app, key_set_number);
}

const uint8_t* dfc_credential_key_set_type_const(
    const DfcCredential* credential,
    const DfcApplication* app,
    size_t key_set_number) {
    const uint8_t* data;
    return dfc_key_set_metadata_slice(credential, app, &data) &&
                   key_set_number < app->num_key_sets ?
               &data[app->num_key_sets + key_set_number] :
               NULL;
}

bool dfc_credential_key_set_is_initialized(
    const DfcCredential* credential,
    const DfcApplication* app,
    size_t key_set_number) {
    if(!app || key_set_number >= app->num_key_sets) return false;
    if(app->num_key_sets < DFC_KEY_SET_MINIMUM_COUNT) return key_set_number == 0;
    const uint8_t* data;
    if(!dfc_key_set_metadata_slice(credential, app, &data)) return false;
    size_t mask_offset = 2u * app->num_key_sets;
    uint16_t mask = (uint16_t)(data[mask_offset] | ((uint16_t)data[mask_offset + 1] << 8));
    return (mask & ((uint16_t)1u << key_set_number)) != 0;
}

bool dfc_credential_key_set_set_initialized(
    DfcCredential* credential,
    DfcApplication* app,
    size_t key_set_number,
    bool initialized) {
    uint8_t* data = dfc_key_set_metadata_mutable(credential, app);
    if(!data || key_set_number >= app->num_key_sets) return false;
    size_t mask_offset = 2u * app->num_key_sets;
    uint16_t mask = (uint16_t)(data[mask_offset] | ((uint16_t)data[mask_offset + 1] << 8));
    uint16_t bit = (uint16_t)((uint16_t)1u << key_set_number);
    mask = initialized ? (uint16_t)(mask | bit) : (uint16_t)(mask & (uint16_t)~bit);
    data[mask_offset] = (uint8_t)mask;
    data[mask_offset + 1] = (uint8_t)(mask >> 8);
    return true;
}
#endif

uint8_t* dfc_file_data(DfcCredential* credential, DfcFile* file) {
    return (uint8_t*)dfc_file_data_const(credential, file);
}

const uint8_t* dfc_file_data_const(const DfcCredential* credential, const DfcFile* file) {
    if(!credential || !file || file->data_offset == DFC_FILE_POOL_NONE || file->data_len == 0) {
        return NULL;
    }
    if(file->data_offset + file->data_len > credential->file_pool_used) return NULL;
    return credential->file_pool + file->data_offset;
}

bool dfc_file_resize(DfcCredential* credential, DfcFile* file, size_t data_len) {
    if(!credential || !file) return false;
    if(data_len > DFC_MAX_FILE_DATA) return false;
    if(data_len > DFC_FILE_POOL_SIZE) return false;
    if(credential->file_pool_used > DFC_FILE_POOL_SIZE) return false;
    size_t old_offset;
    if(!dfc_pool_slice_resolve(
           file->data_offset,
           file->data_len,
           credential->file_pool_used,
           DFC_FILE_POOL_NONE,
           &old_offset)) {
        return false;
    }

    if(old_offset != DFC_FILE_POOL_NONE && file->data_len == data_len) {
        return true;
    }

    size_t used_without_old = credential->file_pool_used;
    if(old_offset != DFC_FILE_POOL_NONE) {
        if(file->data_len > used_without_old) return false;
        used_without_old -= file->data_len;
    }
    if(data_len > DFC_FILE_POOL_SIZE - used_without_old) return false;

    // Capacity is known before releasing the old slice, so a failed resize
    // never destroys file data that still backs the live model.
    if(old_offset != DFC_FILE_POOL_NONE) {
        size_t old_len = file->data_len;
        file->data_offset = DFC_FILE_POOL_NONE;
        file->data_len = 0;
        dfc_file_pool_compact_after_release(credential, old_offset, old_len);
    }

    if(data_len == 0) {
        file->data_offset = DFC_FILE_POOL_NONE;
        file->data_len = 0;
        return true;
    }

    file->data_offset = (DfcFilePoolSize)credential->file_pool_used;
    file->data_len = (DfcFilePoolSize)data_len;
    memset(credential->file_pool + file->data_offset, 0, data_len);
    credential->file_pool_used = (DfcFilePoolSize)(credential->file_pool_used + data_len);
    return true;
}

void dfc_credential_reserve_records(DfcCredential* credential) {
    if(!credential) return;
    for(size_t i = 0; i < credential->num_files; i++) {
        DfcFile* file = &credential->files[i];
        if(file->type != DFC_FILE_TYPE_LINEAR_RECORD && file->type != DFC_FILE_TYPE_CYCLIC_RECORD)
            continue;
        const uint64_t size = file->state.record.size;
        const uint64_t room = size * file->state.record.max_records;
        if(room <= file->data_len || file->data_len != size * file->state.record.count ||
           room > DFC_MAX_FILE_DATA ||
           room - file->data_len > dfc_credential_file_pool_free(credential))
            continue;
        if(file->data_len == 0) {
            (void)dfc_file_resize(credential, file, (size_t)room);
            continue;
        }
        const size_t extra = (size_t)room - file->data_len;
        const size_t end = (size_t)file->data_offset + file->data_len;
        memmove(
            credential->file_pool + end + extra,
            credential->file_pool + end,
            credential->file_pool_used - end);
        memset(credential->file_pool + end, 0, extra);
        for(size_t j = 0; j < credential->num_files; j++) {
            DfcFile* other = &credential->files[j];
            if(other->data_len > 0 && other->data_offset >= end)
                other->data_offset = (DfcFilePoolSize)(other->data_offset + extra);
        }
        file->data_len = (DfcFilePoolSize)room;
        credential->file_pool_used = (DfcFilePoolSize)(credential->file_pool_used + extra);
    }
}

void dfc_file_release(DfcCredential* credential, DfcFile* file) {
    if(!credential || !file) return;
    if(file->data_offset == DFC_FILE_POOL_NONE) {
        file->data_len = 0;
        return;
    }
    size_t off = file->data_offset;
    size_t len = file->data_len;
    file->data_offset = DFC_FILE_POOL_NONE;
    file->data_len = 0;
    dfc_file_pool_compact_after_release(credential, off, len);
}

size_t dfc_credential_file_pool_free(const DfcCredential* credential) {
    if(!credential) return 0;
    if(credential->file_pool_used >= DFC_FILE_POOL_SIZE) return 0;
    return DFC_FILE_POOL_SIZE - credential->file_pool_used;
}

size_t dfc_credential_stored_key_length(size_t key_len) {
    return key_len == 24 ? 24 : 16;
}

static const uint8_t dfc_zero_key[DFC_MAX_KEY_LEN] = {0};

#if DFC_ENABLE_KEY_SETS
static DfcKeyRef key_ref_read_le(const uint8_t* p) {
#if DFC_KEY_REF_MAX <= UINT8_MAX
    return p[0];
#else
    return (DfcKeyRef)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
#endif
}

static void key_ref_write_le(uint8_t* p, DfcKeyRef value) {
#if DFC_KEY_REF_MAX <= UINT8_MAX
    p[0] = value;
#else
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
#endif
}
#endif

static size_t num_keys_of(const DfcCredential* credential, const DfcApplication* app) {
    return app ? app->num_keys : credential->picc_num_keys;
}

static void set_num_keys(DfcCredential* credential, DfcApplication* app, uint8_t count) {
    if(app)
        app->num_keys = count;
    else
        credential->picc_num_keys = count;
}

static size_t key_len_of(const DfcCredential* credential, const DfcApplication* app) {
    return app ? app->key_len : credential->picc_key_len;
}

static void set_key_len(DfcCredential* credential, DfcApplication* app, uint8_t length) {
    if(app)
        app->key_len = length;
    else
        credential->picc_key_len = length;
}

static size_t owner_storage_width(const DfcCredential* credential, const DfcApplication* app) {
#if DFC_ENABLE_KEY_SETS
    if(app && app->num_key_sets >= DFC_KEY_SET_MINIMUM_COUNT)
        return dfc_credential_stored_key_length(app->key_storage_len);
#endif
    return dfc_credential_stored_key_length(key_len_of(credential, app));
}

static bool key_pool_counts_valid(const DfcCredential* credential) {
    if(!credential) return false;
    size_t c16 = credential->key_pool_16_count;
    size_t c24 = credential->key_pool_24_count;
    return c16 <= DFC_KEY_POOL_SIZE / 16u && c24 <= DFC_KEY_POOL_SIZE / 24u &&
           c16 * 16u + c24 * 24u <= DFC_KEY_POOL_SIZE;
}

static uint8_t* key_pool_slot_mut(DfcCredential* credential, bool zone24, DfcKeyRef ref) {
    size_t count = zone24 ? credential->key_pool_24_count : credential->key_pool_16_count;
    if(ref == 0 || ref > count) return NULL;
    return zone24 ? credential->key_pool + DFC_KEY_POOL_SIZE - (size_t)ref * 24u :
                    credential->key_pool + (size_t)(ref - 1u) * 16u;
}

static const uint8_t*
    key_pool_slot_const(const DfcCredential* credential, bool zone24, DfcKeyRef ref) {
    if(ref == 0) return dfc_zero_key;
    if(!key_pool_counts_valid(credential)) return NULL;
    return key_pool_slot_mut((DfcCredential*)credential, zone24, ref);
}

static bool key_is_all_zero(const uint8_t* key, size_t len) {
    uint8_t non_zero = 0;
    for(size_t i = 0; i < len; i++)
        non_zero |= key[i];
    return non_zero == 0;
}

static DfcKeyRef key_pool_find_slot(
    const DfcCredential* credential,
    bool zone24,
    const uint8_t* key,
    size_t width) {
    size_t count = zone24 ? credential->key_pool_24_count : credential->key_pool_16_count;
    for(size_t ref = 1; ref <= count; ref++) {
        if(dfc_ct_equal(
               key_pool_slot_mut((DfcCredential*)credential, zone24, (DfcKeyRef)ref), key, width))
            return (DfcKeyRef)ref;
    }
    return 0;
}

#if DFC_ENABLE_KEY_SETS
static size_t extra_refs_offset_of(const DfcApplication* app) {
    return 2u * app->num_key_sets + sizeof(uint16_t) +
           (size_t)(app->num_key_sets - 1u) * app->num_keys;
}
#endif

static bool get_slot_ref(
    const DfcCredential* credential,
    const DfcApplication* app,
    size_t set,
    size_t slot,
    DfcKeyRef* out) {
    size_t count = num_keys_of(credential, app);
    if(slot >= count || count > DFC_MAX_KEYS) return false;
    if(set == 0) {
        *out = app ? app->key_refs[slot] : credential->picc_key_refs[slot];
        return true;
    }
#if DFC_ENABLE_KEY_SETS
    if(!app || set >= app->num_key_sets) return false;
    const uint8_t* metadata;
    if(!dfc_key_set_metadata_slice(credential, app, &metadata)) return false;
    size_t index = (set - 1u) * app->num_keys + slot;
    *out = key_ref_read_le(metadata + extra_refs_offset_of(app) + index * sizeof(DfcKeyRef));
    return true;
#else
    return false;
#endif
}

static bool set_slot_ref(
    DfcCredential* credential,
    DfcApplication* app,
    size_t set,
    size_t slot,
    DfcKeyRef ref) {
    size_t count = num_keys_of(credential, app);
    if(slot >= count || count > DFC_MAX_KEYS) return false;
    if(set == 0) {
        if(app)
            app->key_refs[slot] = ref;
        else
            credential->picc_key_refs[slot] = ref;
        return true;
    }
#if DFC_ENABLE_KEY_SETS
    if(!app || set >= app->num_key_sets) return false;
    uint8_t* metadata = dfc_key_set_metadata_mutable(credential, app);
    if(!metadata) return false;
    size_t index = (set - 1u) * app->num_keys + slot;
    key_ref_write_le(metadata + extra_refs_offset_of(app) + index * sizeof(DfcKeyRef), ref);
    return true;
#else
    return false;
#endif
}

static bool scan_key_refs(DfcKeyRef* refs, size_t count, DfcKeyRef needle, DfcKeyRef replacement) {
    for(size_t s = 0; s < count; s++) {
        if(refs[s] == needle) {
            if(replacement == 0) return true;
            refs[s] = replacement;
        }
    }
    return false;
}

static bool scan_app_refs(
    DfcCredential* credential,
    DfcApplication* app,
    bool zone24,
    DfcKeyRef needle,
    DfcKeyRef replacement) {
    if(app->num_keys == 0 || app->num_keys > DFC_MAX_KEYS ||
       (owner_storage_width(credential, app) == 24u) != zone24)
        return false;
    if(scan_key_refs(app->key_refs, app->num_keys, needle, replacement)) return true;
#if DFC_ENABLE_KEY_SETS
    if(app->num_key_sets >= DFC_KEY_SET_MINIMUM_COUNT) {
        uint8_t* metadata = dfc_key_set_metadata_mutable(credential, app);
        if(metadata) {
            size_t total = (size_t)(app->num_key_sets - 1u) * app->num_keys;
            uint8_t* refs = metadata + extra_refs_offset_of(app);
            for(size_t k = 0; k < total; k++) {
                uint8_t* p = refs + k * sizeof(DfcKeyRef);
                if(key_ref_read_le(p) == needle) {
                    if(replacement == 0) return true;
                    key_ref_write_le(p, replacement);
                }
            }
        }
    }
#endif
    return false;
}

static bool scan_or_rewrite_key_ref(
    DfcCredential* credential,
    bool zone24,
    DfcKeyRef needle,
    DfcKeyRef replacement,
    const DfcApplication* exclude_app,
    const DfcApplication* extra_app) {
    if(credential->picc_num_keys > 0 && credential->picc_num_keys <= DFC_MAX_KEYS &&
       (dfc_credential_stored_key_length(credential->picc_key_len) == 24u) == zone24 &&
       scan_key_refs(credential->picc_key_refs, credential->picc_num_keys, needle, replacement))
        return true;
    const size_t active_apps = credential->num_apps <= DFC_MAX_APPS ? credential->num_apps :
                                                                      DFC_MAX_APPS;
    for(size_t i = 0; i < active_apps; i++) {
        if(&credential->apps[i] == exclude_app) continue;
        if(scan_app_refs(credential, &credential->apps[i], zone24, needle, replacement))
            return true;
    }
    if(extra_app &&
       (extra_app < credential->apps || extra_app >= credential->apps + active_apps) &&
       scan_app_refs(credential, (DfcApplication*)extra_app, zone24, needle, replacement))
        return true;
    return false;
}

static void key_pool_release_entry(
    DfcCredential* credential,
    bool zone24,
    DfcKeyRef ref,
    const DfcApplication* extra_app) {
    if(ref == 0 || !key_pool_counts_valid(credential)) return;
    DfcKeyRef* count_ptr = zone24 ? &credential->key_pool_24_count :
                                    &credential->key_pool_16_count;
    if(ref > *count_ptr) return;
    if(scan_or_rewrite_key_ref(credential, zone24, ref, 0, NULL, extra_app)) return;
    DfcKeyRef last = *count_ptr;
    size_t width = zone24 ? 24u : 16u;
    if(ref != last) {
        memcpy(
            key_pool_slot_mut(credential, zone24, ref),
            key_pool_slot_mut(credential, zone24, last),
            width);
        (void)scan_or_rewrite_key_ref(credential, zone24, last, ref, NULL, extra_app);
    }
    dfc_secure_wipe(key_pool_slot_mut(credential, zone24, last), width);
    (*count_ptr)--;
}

static void dfc_key_pool_gc(DfcCredential* credential, const DfcApplication* extra_app) {
    if(!key_pool_counts_valid(credential)) return;
    for(size_t z = 0; z < 2; z++) {
        bool zone24 = z == 1;
        DfcKeyRef* count_ptr = zone24 ? &credential->key_pool_24_count :
                                        &credential->key_pool_16_count;
        for(size_t ref = *count_ptr; ref >= 1; ref--) {
            key_pool_release_entry(credential, zone24, (DfcKeyRef)ref, extra_app);
        }
    }
}

const uint8_t* dfc_credential_key_const(
    const DfcCredential* credential,
    const DfcApplication* app,
    size_t slot) {
    if(!credential) return NULL;
    DfcKeyRef ref = 0;
    if(!get_slot_ref(credential, app, 0, slot, &ref)) return NULL;
    return key_pool_slot_const(credential, owner_storage_width(credential, app) == 24u, ref);
}

static bool set_key_at(
    DfcCredential* credential,
    DfcApplication* app,
    size_t set,
    size_t slot,
    const uint8_t* key,
    size_t key_len) {
    if(!key_pool_counts_valid(credential) || !key || key_len == 0 || key_len > DFC_MAX_KEY_LEN)
        return false;
    size_t stored_len = owner_storage_width(credential, app);
    if(key_len > stored_len) return false;
    DfcKeyRef old_ref = 0;
    if(!get_slot_ref(credential, app, set, slot, &old_ref)) return false;

    bool zone24 = stored_len == 24u;
    uint8_t padded[DFC_MAX_KEY_LEN] = {0};
    memcpy(padded, key, key_len);

    bool ok = false;
    if(key_is_all_zero(padded, stored_len)) {
        (void)set_slot_ref(credential, app, set, slot, 0);
        key_pool_release_entry(credential, zone24, old_ref, app);
        ok = true;
        goto cleanup;
    }

    DfcKeyRef existing = key_pool_find_slot(credential, zone24, padded, stored_len);
    if(existing != 0) {
        (void)set_slot_ref(credential, app, set, slot, existing);
        if(old_ref != existing) key_pool_release_entry(credential, zone24, old_ref, app);
        ok = true;
        goto cleanup;
    }

    DfcKeyRef* count_ptr = zone24 ? &credential->key_pool_24_count :
                                    &credential->key_pool_16_count;

    // If this slot uniquely owns its current pool entry in the same zone,
    // overwrite in place so rotating a unique key never fails when full.
    if(old_ref != 0 && old_ref <= *count_ptr) {
        (void)set_slot_ref(credential, app, set, slot, 0);
        bool shared = scan_or_rewrite_key_ref(credential, zone24, old_ref, 0, NULL, app);
        (void)set_slot_ref(credential, app, set, slot, old_ref);
        if(!shared) {
            memcpy(key_pool_slot_mut(credential, zone24, old_ref), padded, stored_len);
            ok = true;
            goto cleanup;
        }
    }

    if(*count_ptr >= DFC_KEY_REF_MAX || dfc_credential_key_pool_free(credential) < stored_len)
        goto cleanup;

    DfcKeyRef new_ref = (DfcKeyRef)(*count_ptr + 1u);
    *count_ptr = new_ref;
    memcpy(key_pool_slot_mut(credential, zone24, new_ref), padded, stored_len);
    (void)set_slot_ref(credential, app, set, slot, new_ref);
    ok = true;

cleanup:
    dfc_secure_wipe(padded, sizeof(padded));
    return ok;
}

bool dfc_credential_set_key(
    DfcCredential* credential,
    DfcApplication* application,
    size_t slot,
    const uint8_t* key,
    size_t key_len) {
    return set_key_at(credential, application, 0, slot, key, key_len);
}

bool dfc_credential_keys_resize(
    DfcCredential* credential,
    DfcApplication* app,
    size_t num_keys,
    size_t key_len) {
    if(!key_pool_counts_valid(credential)) return false;
    if(num_keys > DFC_MAX_KEYS || key_len > DFC_MAX_KEY_LEN) return false;

    size_t old_num = num_keys_of(credential, app);
    size_t old_stored = owner_storage_width(credential, app);
    size_t new_stored = dfc_credential_stored_key_length(key_len);
    bool single_set = true;
#if DFC_ENABLE_KEY_SETS
    if(app && app->num_key_sets >= DFC_KEY_SET_MINIMUM_COUNT) single_set = false;
#endif

    if(single_set && old_num == num_keys && num_keys > 0 && old_stored == new_stored) {
        // Same footprint: keep existing key references, only update key_len.
        set_key_len(credential, app, (uint8_t)key_len);
        return true;
    }

    dfc_credential_keys_release(credential, app);
    set_num_keys(credential, app, (uint8_t)num_keys);
    set_key_len(credential, app, (uint8_t)key_len);
#if DFC_ENABLE_KEY_SETS
    if(app) {
        app->key_storage_len = (uint8_t)key_len;
        app->num_key_sets = 1;
        app->max_key_size = 0;
        app->key_set_settings = 0;
    }
#endif
    return true;
}

#if DFC_ENABLE_KEY_SETS
bool dfc_credential_key_sets_resize(
    DfcCredential* credential,
    DfcApplication* app,
    size_t num_key_sets,
    size_t num_keys,
    size_t active_key_len,
    size_t max_key_size) {
    if(!key_pool_counts_valid(credential) || !app) return false;
    if(num_key_sets < DFC_KEY_SET_MINIMUM_COUNT || num_key_sets > DFC_MAX_KEY_SETS) return false;
    if(num_keys == 0 || num_keys > DFC_MAX_KEYS || active_key_len > DFC_MAX_KEY_LEN ||
       max_key_size > DFC_MAX_KEY_LEN)
        return false;
    size_t metadata_len = dfc_key_set_metadata_length(num_key_sets, num_keys);
    if(metadata_len == 0 || !dfc_key_set_metadata_can_resize(credential, app, metadata_len))
        return false;
    dfc_credential_keys_release(credential, app);
    if(!dfc_key_set_metadata_resize(credential, app, metadata_len)) return false;
    app->num_keys = (uint8_t)num_keys;
    app->key_len = (uint8_t)active_key_len;
    app->key_storage_len = (uint8_t)max_key_size;
    app->num_key_sets = (uint8_t)num_key_sets;
    app->max_key_size = (uint8_t)max_key_size;
    uint8_t* metadata = dfc_key_set_metadata_mutable(credential, app);
    if(!metadata) return false;
    size_t mask_offset = 2u * num_key_sets;
    uint16_t initialized_mask =
        num_key_sets == 16 ? UINT16_MAX : (uint16_t)(((uint16_t)1u << num_key_sets) - 1u);
    metadata[mask_offset] = (uint8_t)initialized_mask;
    metadata[mask_offset + 1] = (uint8_t)(initialized_mask >> 8);
    return true;
}

const uint8_t* dfc_credential_key_in_set_const(
    const DfcCredential* credential,
    const DfcApplication* app,
    size_t key_set_number,
    size_t slot) {
    if(!credential || !app || key_set_number >= app->num_key_sets || slot >= app->num_keys)
        return NULL;
    DfcKeyRef ref = 0;
    if(!get_slot_ref(credential, app, key_set_number, slot, &ref)) return NULL;
    return key_pool_slot_const(credential, owner_storage_width(credential, app) == 24u, ref);
}

bool dfc_credential_set_key_in_set(
    DfcCredential* credential,
    DfcApplication* application,
    size_t key_set_number,
    size_t slot,
    const uint8_t* key,
    size_t key_len) {
    if(!application || key_set_number >= application->num_key_sets) return false;
    return set_key_at(credential, application, key_set_number, slot, key, key_len);
}

const uint8_t* dfc_credential_key_version_in_set_const(
    const DfcCredential* credential,
    const DfcApplication* app,
    size_t key_set_number,
    size_t slot) {
    if(!credential || !app || key_set_number >= app->num_key_sets || slot >= app->num_keys)
        return NULL;
    if(key_set_number == 0) return &app->key_versions[slot];
    const uint8_t* metadata;
    if(!dfc_key_set_metadata_slice(credential, app, &metadata)) return NULL;
    return metadata ? &metadata
                          [2u * app->num_key_sets + sizeof(uint16_t) +
                           (key_set_number - 1u) * app->num_keys + slot] :
                      NULL;
}

uint8_t* dfc_credential_key_version_in_set(
    DfcCredential* credential,
    DfcApplication* app,
    size_t key_set_number,
    size_t slot) {
    return (
        uint8_t*)dfc_credential_key_version_in_set_const(credential, app, key_set_number, slot);
}

static bool
    dfc_credential_rotate_key_set_metadata(DfcCredential* credential, DfcApplication* app) {
    uint8_t* metadata = dfc_key_set_metadata_mutable(credential, app);
    if(!metadata) return false;
    uint8_t* set_versions = metadata;
    uint8_t* set_types = metadata + app->num_key_sets;
    size_t mask_offset = 2u * app->num_key_sets;
    uint16_t initialized_mask =
        (uint16_t)(metadata[mask_offset] | ((uint16_t)metadata[mask_offset + 1] << 8));
    uint8_t* additional_versions = metadata + mask_offset + sizeof(uint16_t);
    uint8_t* additional_refs = metadata + extra_refs_offset_of(app);

    uint8_t first_versions[DFC_MAX_KEYS];
    DfcKeyRef first_refs[DFC_MAX_KEYS];
    memcpy(first_versions, app->key_versions, sizeof(first_versions));
    memcpy(first_refs, app->key_refs, sizeof(first_refs));

    memcpy(app->key_versions, additional_versions, app->num_keys);
    for(size_t s = 0; s < app->num_keys; s++)
        app->key_refs[s] = key_ref_read_le(additional_refs + s * sizeof(DfcKeyRef));

    if(app->num_key_sets > DFC_KEY_SET_MINIMUM_COUNT) {
        size_t tail_slots =
            (size_t)(app->num_key_sets - DFC_KEY_SET_MINIMUM_COUNT) * app->num_keys;
        memmove(additional_versions, additional_versions + app->num_keys, tail_slots);
        memmove(
            additional_refs,
            additional_refs + app->num_keys * sizeof(DfcKeyRef),
            tail_slots * sizeof(DfcKeyRef));
    }
    size_t last_slot_offset =
        (size_t)(app->num_key_sets - DFC_KEY_SET_MINIMUM_COUNT) * app->num_keys;
    memcpy(additional_versions + last_slot_offset, first_versions, app->num_keys);
    for(size_t s = 0; s < app->num_keys; s++)
        key_ref_write_le(
            additional_refs + (last_slot_offset + s) * sizeof(DfcKeyRef), first_refs[s]);
    dfc_secure_wipe(first_versions, sizeof(first_versions));
    dfc_secure_wipe(first_refs, sizeof(first_refs));

    uint8_t first_set_version = set_versions[0];
    uint8_t first_set_type = set_types[0];
    bool first_initialized = (initialized_mask & 1u) != 0;
    memmove(set_versions, set_versions + 1, (app->num_key_sets - 1) * sizeof(set_versions[0]));
    memmove(set_types, set_types + 1, (app->num_key_sets - 1) * sizeof(set_types[0]));
    set_versions[app->num_key_sets - 1] = first_set_version;
    set_types[app->num_key_sets - 1] = first_set_type;
    initialized_mask = (uint16_t)(initialized_mask >> 1);
    if(first_initialized) initialized_mask |= (uint16_t)1u << (app->num_key_sets - 1u);
    metadata[mask_offset] = (uint8_t)initialized_mask;
    metadata[mask_offset + 1] = (uint8_t)(initialized_mask >> 8);
    return true;
}

bool dfc_credential_roll_key_set(
    DfcCredential* credential,
    DfcApplication* app,
    size_t key_set_number) {
    if(!credential || !app || key_set_number == 0 || key_set_number >= app->num_key_sets)
        return false;
    if(!dfc_key_set_metadata_mutable(credential, app)) return false;
    for(size_t rotation = 0; rotation < key_set_number; rotation++) {
        if(!dfc_credential_rotate_key_set_metadata(credential, app)) return false;
    }
    const uint8_t* active_type = dfc_credential_key_set_type_const(credential, app, 0);
    if(!active_type) return false;
    app->key_len = (uint8_t)dfc_key_set_type_length(*active_type);
    const uint8_t old_key_settings_2 = app->key_settings_2;
    app->key_settings_2 = (uint8_t)((app->key_settings_2 & ~DFC_KEY_TYPE_MASK) |
                                    dfc_key_type_for_set_type(*active_type));
    if(app->key_settings_2 != old_key_settings_2) {
        // Keys of another type are used with other login commands.
        app->auth_commands =
            (app->auth_commands & DFC_AUTH_COMMAND_ISO7816) |
            dfc_credential_default_auth_commands(app->key_settings_2, credential->card.generation);
        if((app->preferred_auth_command & app->auth_commands) == 0) {
            app->has_preferred_auth_command = false;
            app->preferred_auth_command = 0;
        }
    }
    return true;
}
#endif

void dfc_credential_keys_release(DfcCredential* credential, DfcApplication* app) {
    if(!credential) return;
    bool had_refs = false;
    DfcKeyRef* refs = app ? app->key_refs : credential->picc_key_refs;
    for(size_t i = 0; i < DFC_MAX_KEYS; i++) {
        if(refs[i] != 0) had_refs = true;
        refs[i] = 0;
    }
#if DFC_ENABLE_KEY_SETS
    if(app && app->num_key_sets >= DFC_KEY_SET_MINIMUM_COUNT && app->num_keys <= DFC_MAX_KEYS) {
        const uint8_t* metadata = NULL;
        if(dfc_key_set_metadata_slice(credential, app, &metadata) && metadata) {
            size_t total = (size_t)(app->num_key_sets - 1u) * app->num_keys;
            const uint8_t* extra = metadata + extra_refs_offset_of(app);
            for(size_t k = 0; k < total; k++) {
                if(key_ref_read_le(extra + k * sizeof(DfcKeyRef)) != 0) {
                    had_refs = true;
                    break;
                }
            }
        }
    }
#endif
    set_num_keys(credential, app, 0);
    set_key_len(credential, app, 0);
#if DFC_ENABLE_KEY_SETS
    if(app) {
        app->key_storage_len = 0;
        app->num_key_sets = 1;
        app->max_key_size = 0;
        app->key_set_settings = 0;
        dfc_key_set_metadata_release(credential, app);
    }
#endif
    if(had_refs) dfc_key_pool_gc(credential, app);
}

size_t dfc_credential_key_pool_used(const DfcCredential* credential) {
    if(!credential) return 0;
    return (size_t)credential->key_pool_16_count * 16u +
           (size_t)credential->key_pool_24_count * 24u;
}

size_t dfc_credential_key_pool_free(const DfcCredential* credential) {
    if(!credential) return 0;
    size_t used = dfc_credential_key_pool_used(credential);
    if(used >= DFC_KEY_POOL_SIZE) return 0;
    return DFC_KEY_POOL_SIZE - used;
}

bool dfc_credential_has_default_key(const DfcCredential* credential) {
    return !key_is_all_zero(credential->picc_default_key, sizeof(credential->picc_default_key));
}

// A genuine EV1 creates files and applications with any identifier
// (hardware_genuine_ev1_2k_iso_file_ids.vec, _iso_names.vec).
bool dfc_credential_can_hold_iso_file_id(const DfcCredential* credential, uint16_t value) {
    return credential->card.generation == DfcGenerationEv1 || !dfc_iso_file_id_is_reserved(value);
}

bool dfc_credential_can_apply_default_key(
    const DfcCredential* credential,
    const DfcApplication* replaced,
    size_t stored_key_len) {
    if(!key_pool_counts_valid(credential)) return false;
    const size_t stored_len = dfc_credential_stored_key_length(stored_key_len);
    const bool zone24 = stored_len == 24u;
    const uint8_t* key = credential->picc_default_key;
    if(key_is_all_zero(key, stored_len) ||
       key_pool_find_slot(credential, zone24, key, stored_len) != 0)
        return true;
    const size_t count = zone24 ? credential->key_pool_24_count : credential->key_pool_16_count;
    const size_t free_bytes = dfc_credential_key_pool_free(credential);
    if(count < DFC_KEY_REF_MAX && free_bytes >= stored_len) return true;
    if(!replaced || replaced->num_keys == 0 || replaced->num_keys > DFC_MAX_KEYS) return false;
    const size_t old_width = owner_storage_width(credential, replaced);
    const bool old_zone24 = old_width == 24u;
    if(free_bytes + old_width < stored_len || (old_zone24 != zone24 && count >= DFC_KEY_REF_MAX))
        return false;
    for(size_t s = 0; s < replaced->num_keys; s++) {
        const DfcKeyRef ref = replaced->key_refs[s];
        if(ref != 0 && !scan_or_rewrite_key_ref(
                           (DfcCredential*)credential, old_zone24, ref, 0, replaced, NULL))
            return true;
    }
    return false;
}

bool dfc_credential_apply_default_key(DfcCredential* credential, DfcApplication* application) {
    for(size_t slot = 0; slot < application->num_keys; slot++) {
        if(!dfc_credential_set_key(
               credential, application, slot, credential->picc_default_key, application->key_len))
            return false;
        application->key_versions[slot] = credential->picc_default_key[DFC_MAX_KEY_LEN];
    }
    return true;
}

bool dfc_credential_delete_file(DfcCredential* credential, size_t app_index, uint8_t number) {
    number_file_slots(credential, app_index);
    for(size_t i = 0; i < credential->num_files; i++) {
        if(credential->files[i].app_index == app_index && credential->files[i].number == number) {
            remove_file_at(credential, i);
            return true;
        }
    }
    return false;
}

size_t dfc_credential_count_files_in_app(const DfcCredential* credential, size_t app_index) {
    size_t count = 0;
    for(size_t i = 0; i < credential->num_files; i++) {
        if(credential->files[i].app_index == app_index) count++;
    }
    return count;
}

void dfc_credential_copy_model(DfcCredential* credential, const DfcCredential* loaded) {
    if(!credential || !loaded) return;
    // DfcCredential is deliberately a pointer-free value type. Assignment
    // includes every current and future inline field, including pool metadata.
    *credential = *loaded;
}

bool dfc_file_set_data_size(DfcCredential* credential, DfcFile* file, uint32_t size) {
    if(!credential || !file) return false;
    if(!dfc_file_type_is_data(file->type)) return false;
    if(!dfc_file_resize(credential, file, size)) return false;
    if(!dfc_file_set_declared_size(file, size)) return false;
    file->contents_complete = true;
    return true;
}

#if DFC_ENABLE_PROXIMITY_CHECK
void dfc_credential_default_proximity(DfcCredential* credential) {
    const bool ev2 = credential->card.generation == DfcGenerationEv2;
    credential->picc_proximity_option = 0x01;
    credential->picc_proximity_published_response_time = ev2 ? 0x06A0 : 0x0320;
    credential->picc_has_proximity_bitrate = true;
    credential->picc_proximity_bitrate = ev2 ? 0x07 : 0x00;
}
#endif

#if DFC_ENABLE_EV2_SECURE_MESSAGING
// The position of a card-level key in the stored state, or DFC_CARD_KEY_COUNT.
static uint8_t card_key_index(uint8_t key_number) {
    if(key_number >= DFC_DAM_AUTH_KEY_NUMBER && key_number <= DFC_DAM_ENCRYPTION_KEY_NUMBER)
        return key_number - DFC_DAM_AUTH_KEY_NUMBER;
    if(key_number >= DFC_VC_CONFIGURATION_KEY_NUMBER &&
       key_number <= DFC_VC_SELECT_ENCRYPTION_KEY_NUMBER)
        return key_number - DFC_VC_CONFIGURATION_KEY_NUMBER + 3;
    return DFC_CARD_KEY_COUNT;
}

static uint8_t card_keys_set(const DfcCredential* credential) {
    uint8_t set = credential->picc_card_keys_set;
    if(set) return set;
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    if(credential->picc_has_dam_keys) set |= 0x07;
#endif
#if DFC_ENABLE_PROXIMITY_CHECK
    if(credential->picc_has_proximity_key) set |= 0x10;
#endif
#if DFC_ENABLE_VIRTUAL_CARD
    if(credential->virtual_card_configured) set |= 0x60;
#endif
    return set;
}

bool dfc_credential_card_key_is_set(const DfcCredential* credential, uint8_t key_number) {
    const uint8_t index = card_key_index(key_number);
    return index < DFC_CARD_KEY_COUNT && (card_keys_set(credential) >> index & 1) != 0;
}

uint8_t* dfc_credential_card_key(DfcCredential* credential, uint8_t key_number) {
    switch(key_number) {
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    case DFC_DAM_AUTH_KEY_NUMBER:
        return credential->picc_dam_auth_key;
    case DFC_DAM_MAC_KEY_NUMBER:
        return credential->picc_dam_mac_key;
    case DFC_DAM_ENCRYPTION_KEY_NUMBER:
        return credential->picc_dam_encryption_key;
#endif
#if DFC_ENABLE_PROXIMITY_CHECK
    case DFC_VC_PROXIMITY_KEY_NUMBER:
        return credential->picc_proximity_key;
#endif
#if DFC_ENABLE_VIRTUAL_CARD
    case DFC_VC_SELECT_MAC_KEY_NUMBER:
        return credential->virtual_card_select_mac_key;
    case DFC_VC_SELECT_ENCRYPTION_KEY_NUMBER:
        return credential->virtual_card_select_encryption_key;
#endif
    case DFC_VC_CONFIGURATION_KEY_NUMBER:
        return credential->virtual_card_configuration_key;
    default:
        return NULL;
    }
}

uint8_t dfc_credential_card_key_version(const DfcCredential* credential, uint8_t key_number) {
    const uint8_t index = card_key_index(key_number);
    return index < DFC_CARD_KEY_COUNT ? credential->picc_card_key_versions[index] : 0;
}

void dfc_credential_card_key_state(
    const DfcCredential* credential,
    uint8_t state[DFC_CARD_KEY_STATE_LENGTH]) {
    state[0] = credential->picc_card_keys_set;
    memcpy(state + 1, credential->picc_card_key_versions, DFC_CARD_KEY_COUNT);
    memcpy(
        state + 1 + DFC_CARD_KEY_COUNT,
        credential->virtual_card_configuration_key,
        DFC_AES_KEY_LENGTH);
}

uint8_t dfc_credential_possible_card_keys(const DfcCredential* credential) {
    if(credential->card.generation == DfcGenerationEv1) return 0;
    uint8_t possible = 0x08;
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    if(credential->picc_has_dam_keys) possible |= 0x07;
#endif
#if DFC_ENABLE_PROXIMITY_CHECK
    if(credential->picc_has_proximity_key) possible |= 0x10;
#endif
#if DFC_ENABLE_VIRTUAL_CARD
    if(credential->virtual_card_configured) possible |= 0x60;
#endif
    return possible;
}

bool dfc_credential_restore_card_key_state(
    DfcCredential* credential,
    const uint8_t state[DFC_CARD_KEY_STATE_LENGTH]) {
    const uint8_t possible = dfc_credential_possible_card_keys(credential);
    if(state[0] == 0 || (state[0] & (uint8_t)~possible) != 0) return false;
    credential->picc_card_keys_set = state[0];
    memcpy(credential->picc_card_key_versions, state + 1, DFC_CARD_KEY_COUNT);
    memcpy(
        credential->virtual_card_configuration_key,
        state + 1 + DFC_CARD_KEY_COUNT,
        DFC_AES_KEY_LENGTH);
    return true;
}

#if DFC_ENABLE_VIRTUAL_CARD
// What a genuine EV2 says about itself when nothing else was configured
// (hardware_physical_ev2_4k_selection_authenticated.vec).
static void configure_virtual_card(DfcCredential* credential) {
    static const uint8_t name[] = {0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x00};
    if(credential->virtual_card_configured) return;
    credential->virtual_card_configured = true;
    memcpy(credential->virtual_card_installation_id, name, sizeof(name));
    credential->virtual_card_installation_id_len = sizeof(name);
    credential->virtual_card_information = 0x04;
    credential->virtual_card_capabilities[0] = 0x00;
    credential->virtual_card_capabilities[1] = 0x0B;
    memcpy(credential->virtual_card_uid, credential->uid, credential->uid_len);
    credential->virtual_card_uid_len = credential->uid_len;
}
#endif

bool dfc_credential_set_card_key(
    DfcCredential* credential,
    uint8_t key_number,
    const uint8_t key[DFC_AES_KEY_LENGTH],
    uint8_t version) {
    uint8_t* stored = dfc_credential_card_key(credential, key_number);
    if(!stored) return false;
    const uint8_t index = card_key_index(key_number);
    credential->picc_card_keys_set = card_keys_set(credential) | (uint8_t)(1u << index);
    credential->picc_card_key_versions[index] = version;
    memcpy(stored, key, DFC_AES_KEY_LENGTH);
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    if(index < 3) credential->picc_has_dam_keys = true;
#endif
#if DFC_ENABLE_PROXIMITY_CHECK
    if(key_number == DFC_VC_PROXIMITY_KEY_NUMBER && !credential->picc_has_proximity_key) {
        credential->picc_has_proximity_key = true;
        dfc_credential_default_proximity(credential);
    }
#endif
#if DFC_ENABLE_VIRTUAL_CARD
    if(key_number == DFC_VC_SELECT_MAC_KEY_NUMBER ||
       key_number == DFC_VC_SELECT_ENCRYPTION_KEY_NUMBER)
        configure_virtual_card(credential);
#endif
    return true;
}
#endif

void dfc_credential_mark_dirty(DfcCredential* credential) {
    credential->dirty = true;
}

void dfc_credential_clear_dirty(DfcCredential* credential) {
    credential->dirty = false;
}

bool dfc_credential_picc_ats_is_consistent(const DfcCredential* credential) {
    if(!credential) return false;
    if(credential->picc_ats_len == 0) return true;
    if(credential->picc_ats_len > DFC_PICC_ATS_MAX) return false;
    // An ATS is self-describing: its first octet is the length of the whole
    // answer. One that contradicts itself cannot be transmitted, only clamped or
    // padded, and either would put a frame on the wire that no card would send.
    return credential->picc_ats[0] == (uint8_t)credential->picc_ats_len;
}

DfcCredential* dfc_credential_alloc(void) {
    DfcCredential* credential = malloc(sizeof(DfcCredential));
    if(credential) memset(credential, 0, sizeof(DfcCredential));
    return credential;
}

bool dfc_credential_clear(DfcCredential* credential) {
    if(!credential) return false;
    // Whatever the credential held, key material included, is wiped first: this
    // is also how a decoder discards a credential it only partly filled.
    dfc_secure_wipe(credential, sizeof(DfcCredential));
    credential->picc_key_settings_1 = 0x0F;
    credential->picc_key_settings_2 = DFC_KEY_TYPE_DES_2K3DES | 1;
    credential->picc_auth_command = DFC_CMD_AUTHENTICATE_LEGACY;
    credential->card.generation = DfcGenerationEv1;
    credential->card.storage = DFC_DEFAULT_CARD_STORAGE;
    credential->card.uid_provenance = DfcUidProvenanceReal;
    for(size_t i = 0; i < DFC_MAX_APPS; i++) {
#if DFC_ENABLE_KEY_SETS
        credential->apps[i].num_key_sets = 1;
        credential->apps[i].key_set_metadata_offset = DFC_KEY_SET_METADATA_POOL_NONE;
#endif
    }
    return dfc_credential_keys_resize(credential, NULL, 1, 8);
}

bool dfc_credential_init_factory(DfcCredential* credential) {
    uint8_t uid[DFC_DESFIRE_UID_LEN];
    if(!dfc_random_fill(uid, sizeof(uid))) return false;
    if(!dfc_credential_clear(credential)) return false;

    credential->uid_len = DFC_DESFIRE_UID_LEN;
    memcpy(credential->uid, uid, sizeof(uid));
    credential->uid[0] = DFC_DESFIRE_UID_FIRST_BYTE;
    return true;
}

bool dfc_credential_init_blank(DfcCredential* credential) {
    if(!dfc_credential_init_factory(credential)) return false;
    const uint8_t aid_desfire_order[3] = {0x01, 0x00, 0x00};
    DfcApplication* app = dfc_credential_create_application_desfire_order(
        credential, aid_desfire_order, 0x0F, DFC_KEY_TYPE_DES_2K3DES | 1);
    if(!app) return false;

    DfcFile* file = dfc_credential_create_file(credential, 0, 0x00);
    if(!file) return false;
    file->number = 0x00;
    file->type = 0x00;
    file->comm_settings = DFC_COMM_PLAIN;
    file->access_rights = 0x0000;
    file->data_offset = DFC_FILE_POOL_NONE;
    file->data_len = 0;
    if(!dfc_file_set_data_size(credential, file, DFC_BLANK_FILE_SIZE)) {
        file->data_offset = DFC_FILE_POOL_NONE;
        file->data_len = 0;
        (void)dfc_file_set_declared_size(file, 0);
        return false;
    }
    return true;
}

void dfc_credential_free(DfcCredential* credential) {
    if(!credential) return;
    dfc_secure_wipe(credential, sizeof(*credential));
    free(credential);
}

size_t dfc_credential_key_length(uint8_t key_settings_2) {
    switch(key_settings_2 & DFC_KEY_TYPE_MASK) {
    case DFC_KEY_TYPE_3K3DES:
        return 24;
    case DFC_KEY_TYPE_AES:
        return 16;
    case DFC_KEY_TYPE_DES_2K3DES:
    default:
        return 16;
    }
}

bool dfc_credential_uid_is_detectable(const DfcCredential* credential) {
    return dfc_desfire_uid_is_detectable(credential->uid, credential->uid_len);
}

#endif // DFC_ENABLE_DESFIRE
