#include "dfc_emulator_commands_i.h"
#include "dfc_credential_i.h"
#include "dfc_ev2_command.h"

#if DFC_ENABLE_DESFIRE_EMULATOR

#define TAG                  DFC_EMULATOR_TAG
#define emulator_current_app dfc_emulator_current_app
#define emulator_num_keys    dfc_emulator_num_keys
#define read_uint24_le       dfc_emulator_read_uint24_le

#if DFC_ENABLE_SDM
enum {
    DfcSdmFieldUidOffset,
    DfcSdmFieldCounterOffset,
    DfcSdmFieldPiccDataOffset,
    DfcSdmFieldMacInputOffset,
    DfcSdmFieldEncryptedFileOffset,
    DfcSdmFieldEncryptedFileLength,
    DfcSdmFieldMacOffset,
    DfcSdmFieldCounterLimit,
    DfcSdmFieldCount,
};

static void set_sdm_field(DfcFile* file, size_t field, uint32_t value) {
    DfcSdmSettings* sdm = &file->state.data.sdm;
    switch(field) {
    case DfcSdmFieldUidOffset:
        sdm->uid_offset = value;
        dfc_file_sdm_flag_set(file, DfcSdmFlagUidOffset, true);
        break;
    case DfcSdmFieldCounterOffset:
        sdm->counter_offset = value;
        dfc_file_sdm_flag_set(
            file, DfcSdmFlagCounterOffset, value != DFC_SDM_HIDDEN_COUNTER_OFFSET);
        break;
    case DfcSdmFieldPiccDataOffset:
        sdm->picc_data_offset = value;
        dfc_file_sdm_flag_set(file, DfcSdmFlagPiccDataOffset, true);
        break;
    case DfcSdmFieldMacInputOffset:
        sdm->mac_input_offset = value;
        dfc_file_sdm_flag_set(file, DfcSdmFlagMacInputOffset, true);
        break;
    case DfcSdmFieldEncryptedFileOffset:
        sdm->encrypted_file_offset = value;
        dfc_file_sdm_flag_set(file, DfcSdmFlagEncryptedFile, true);
        break;
    case DfcSdmFieldEncryptedFileLength:
        sdm->encrypted_file_length = value;
        break;
    case DfcSdmFieldMacOffset:
        sdm->mac_offset = value;
        dfc_file_sdm_flag_set(file, DfcSdmFlagMacOffset, true);
        break;
    case DfcSdmFieldCounterLimit:
        sdm->counter_limit = value;
        dfc_file_sdm_flag_set(file, DfcSdmFlagCounterLimit, true);
        break;
    default:
        DFC_ASSERT(false);
        break;
    }
}

#endif

static bool require_create_delete_access(DfcEmulator* emulator, DfcByteBuf* tx_buffer) {
    uint8_t settings = dfc_emulator_command_current_key_settings_1(emulator);
    const bool master =
        emulator->in_second_application ?
            dfc_emulator_is_authenticated_with_key(emulator, DFC_FILE_SECOND_APPLICATION_MASK) :
            dfc_emulator_command_is_authenticated_as_master(emulator);
    if((settings & DFC_KS1_FREE_CREATE_DELETE) != 0 || master) {
        return true;
    }

    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_AUTHENTICATION_ERR);
    return false;
}

static void
    reject_application_selection(DfcEmulator* emulator, DfcByteBuf* tx_buffer, uint8_t status) {
    dfc_emulator_reset_session(emulator);
    emulator->selected_application = DfcEmulatorSelectedApplicationPicc;
    emulator->selected_app_index = 0;
    emulator->selected_secondary_application = false;
    emulator->selected_secondary_app_index = 0;
    dfc_bytebuf_append_byte(tx_buffer, status);
}

void dfc_emulator_command_select_application(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    size_t apdu_len,
    DfcByteBuf* tx_buffer,
    Dfc* dfc) {
    const uint8_t* req_aid = apdu + 1;
    DfcApplication* app =
        dfc_credential_find_application_desfire_order(emulator->credential, req_aid);

    bool is_picc = req_aid[0] == 0x00 && req_aid[1] == 0x00 && req_aid[2] == 0x00;
    bool is_app = app != NULL;
    DfcApplication* secondary =
        apdu_len == 7 ?
            dfc_credential_find_application_desfire_order(emulator->credential, apdu + 4) :
            NULL;
    if(apdu_len == 7) {
        const uint8_t* secondary_aid = apdu + 4;
        bool secondary_is_picc = secondary_aid[0] == 0 && secondary_aid[1] == 0 &&
                                 secondary_aid[2] == 0;
        if(is_picc || secondary_is_picc || dfc_ct_equal(req_aid, secondary_aid, 3)) {
            reject_application_selection(emulator, tx_buffer, DFC_STATUS_PERMISSION_DENIED);
            return;
        }
        if(!is_app || !secondary) {
            reject_application_selection(emulator, tx_buffer, DFC_STATUS_APPLICATION_NOT_FOUND);
            return;
        }
    }
#if DFC_ENABLE_TRANSACTION_MAC
    const DfcFile* primary_transaction_mac =
        is_app ? dfc_credential_find_transaction_mac_file(
                     emulator->credential,
                     dfc_credential_application_index(emulator->credential, app)) :
                 NULL;
    const DfcFile* secondary_transaction_mac =
        secondary ? dfc_credential_find_transaction_mac_file(
                        emulator->credential,
                        dfc_credential_application_index(emulator->credential, secondary)) :
                    NULL;
    if(primary_transaction_mac && secondary_transaction_mac) {
        // hardware_physical_ev3_8k_pm3_tmac_dual_both_plain.vec
        reject_application_selection(emulator, tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return;
    }
    if((primary_transaction_mac &&
        primary_transaction_mac->state.transaction_mac.counter == UINT32_MAX) ||
       (secondary_transaction_mac &&
        secondary_transaction_mac->state.transaction_mac.counter == UINT32_MAX)) {
        reject_application_selection(emulator, tx_buffer, DFC_STATUS_INTEGRITY_ERROR);
        return;
    }
#endif

    if(is_picc || is_app) {
        dfc_emulator_select_application(
            emulator,
            is_app ? DfcEmulatorSelectedApplicationApp : DfcEmulatorSelectedApplicationPicc,
            is_app ? dfc_credential_application_index(emulator->credential, app) : 0);
        if(secondary) {
            emulator->selected_secondary_application = true;
            emulator->selected_secondary_app_index =
                dfc_credential_application_index(emulator->credential, secondary);
            dfc_emulator_refresh_transaction_timer(emulator);
        }
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
        if(dfc && is_app) {
            dfc_port_notify(dfc, DfcEventApplicationSelected);
        }
    } else {
        DFC_LOG_I(TAG, "SelectApplication: unknown AID");
        reject_application_selection(emulator, tx_buffer, DFC_STATUS_APPLICATION_NOT_FOUND);
    }
}

static bool require_picc_authentication(DfcEmulator* emulator, DfcByteBuf* tx_buffer) {
    if(emulator->selected_application == DfcEmulatorSelectedApplicationPicc &&
       dfc_emulator_command_is_authenticated_as_master(emulator)) {
        return true;
    }

    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_AUTHENTICATION_ERR);
    return false;
}

static size_t card_file_capacity_bytes(const DfcCard* card) {
    if(card->generation == DfcGenerationEv2 && card->storage == DfcStorage4KByteCount)
        return DFC_EV2_4K_FREE_MEMORY_BYTES;
    if(card->generation == DfcGenerationEv3 && card->storage == DfcStorage4KByteCount)
        return DFC_EV3_4K_FREE_MEMORY_BYTES;
    // A zeroed card has no configured storage. Keep the legacy EV1 fallback.
    return card->storage ? card->storage : DFC_EV1_PICC_STORAGE_BYTES;
}

static size_t round_up_card_block(size_t value, size_t block) {
    if(value > SIZE_MAX - (block - 1)) return SIZE_MAX;
    return (value + block - 1) & ~(block - 1);
}

static size_t card_nonvolatile_capacity_bytes(const DfcCard* card) {
    size_t capacity = card_file_capacity_bytes(card);
    // An empty EV1 2K reports 2304 octets and an empty 8K 7936. The 4K is not measured.
    // An empty EV3 reports 2560, 5120 or 8192 octets.
    if(card->generation == DfcGenerationEv1 && capacity == DfcStorage2KByteCount)
        capacity += capacity / 8;
    if(card->generation == DfcGenerationEv1 && capacity == DfcStorage8KByteCount)
        capacity -= capacity / 32;
    if(card->generation == DfcGenerationEv3 && capacity == DfcStorage2KByteCount)
        capacity += capacity / 4;
    return capacity;
}

/*
 * Memory use, measured on a genuine EV1 2K and 8K, an EV2 4K and EV3 cards of 2K,
 * 4K and 8K. Everything is counted in blocks of 32 octets: a directory block for
 * every four applications of an EV1 and for each one of a newer card, one block for
 * every two files of an application, a further one when it has ISO file ids, and its
 * keys. An EV1 keeps 48 octets beside them. A newer card keeps four octets for each
 * key and twenty more in blocks of their own, does so for every key set, and spends
 * one more block on having sets. A backup file holds its data twice, and a record
 * file has one block of its own. A delegated application takes its whole quota when it
 * is created, and its files are counted against that quota in the same way
 * (hardware_physical_ev3_8k_delegated_quota.vec).
 */
#define MEMORY_BLOCK                 32u
#define EV1_APPLICATIONS_PER_BLOCK   4u
#define FILES_PER_BLOCK              2u
#define TRANSACTION_MAC_FILE_BLOCKS  3u
#define EV1_APPLICATION_HEADER_BYTES 48u
#define EV2_KEY_SET_HEADER_BYTES     20u
#define EV2_KEY_HEADER_BYTES         4u
#define SHORTEST_KEY_BYTES           16u

static size_t block_application_bytes(uint8_t generation, const DfcApplication* app) {
    size_t names = (app->key_settings_2 & DFC_KS2_ISO_FILE_IDS) != 0 ? MEMORY_BLOCK : 0;
    size_t key = app->key_len < SHORTEST_KEY_BYTES ? SHORTEST_KEY_BYTES : app->key_len;
    size_t keys = app->num_keys;
    if(generation == DfcGenerationEv1) {
        // An AES key is stored with its version; a DES key carries it in the parity bits.
        key += (app->key_settings_2 & DFC_KEY_TYPE_MASK) == DFC_KEY_TYPE_AES;
        return names +
               round_up_card_block(EV1_APPLICATION_HEADER_BYTES + key * keys, MEMORY_BLOCK);
    }
    size_t sets = 1;
#if DFC_ENABLE_KEY_SETS
    if(app->num_key_sets > 1) {
        sets = app->num_key_sets;
        key = app->key_storage_len;
    }
#endif
    return names +
           sets * (round_up_card_block(key * keys, MEMORY_BLOCK) +
                   round_up_card_block(
                       EV2_KEY_SET_HEADER_BYTES + EV2_KEY_HEADER_BYTES * keys, MEMORY_BLOCK));
}

#if DFC_ENABLE_DELEGATED_APPLICATIONS
// A delegated application pays for its place and its slot out of its own quota
// (hardware_physical_ev3_8k_pm3_delegated_keysets.vec and _delegated_sdm.vec).
uint16_t dfc_emulator_command_delegated_application_overhead_blocks(const DfcApplication* app) {
    return (uint16_t)(DFC_APPLICATION_GENERAL_OVERHEAD_BLOCKS +
                      DFC_DELEGATED_APPLICATION_OVERHEAD_BLOCKS +
                      block_application_bytes(DfcGenerationEv3, app) / MEMORY_BLOCK);
}
#endif

static size_t block_file_bytes(const DfcFile* file) {
    uint32_t size = 0;
    switch(file->type) {
    case DFC_FILE_TYPE_STANDARD_DATA:
    case DFC_FILE_TYPE_BACKUP_DATA:
        if(!dfc_file_get_declared_size(file, &size)) return SIZE_MAX;
        return round_up_card_block(size, MEMORY_BLOCK) *
               (file->type == DFC_FILE_TYPE_BACKUP_DATA ? 2u : 1u);
    case DFC_FILE_TYPE_LINEAR_RECORD:
    case DFC_FILE_TYPE_CYCLIC_RECORD:
        return MEMORY_BLOCK +
               round_up_card_block(
                   (size_t)file->state.record.size * file->state.record.max_records, MEMORY_BLOCK);
    case DFC_FILE_TYPE_TRANSACTION_MAC:
        // hardware_physical_ev3_8k_pm3_delegated_transaction.vec
        return TRANSACTION_MAC_FILE_BLOCKS * MEMORY_BLOCK;
    default:
        return MEMORY_BLOCK;
    }
}

static size_t whole_blocks(size_t count, size_t per_block) {
    return (count + per_block - 1) / per_block * MEMORY_BLOCK;
}

static size_t application_directory_bytes(const DfcCredential* credential, size_t slots) {
    bool ev1 = credential->card.generation == DfcGenerationEv1;
    return whole_blocks(slots, ev1 ? EV1_APPLICATIONS_PER_BLOCK : 1);
}

static bool is_delegated(const DfcCredential* credential, size_t app_index) {
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    return app_index < credential->num_apps && credential->apps[app_index].delegated;
#else
    (void)credential;
    (void)app_index;
    return false;
#endif
}

static size_t block_memory_use(const DfcCredential* credential) {
    size_t ordinary = 0;
    size_t used = 0;
    for(size_t i = 0; i < credential->num_apps; i++) {
#if DFC_ENABLE_DELEGATED_APPLICATIONS
        if(credential->apps[i].delegated) {
            used += credential->apps[i].delegated_quota_limit * (size_t)MEMORY_BLOCK;
            continue;
        }
#endif
        ordinary++;
        used += block_application_bytes(credential->card.generation, &credential->apps[i]) +
                whole_blocks(dfc_credential_count_files_in_app(credential, i), FILES_PER_BLOCK);
    }
    used += application_directory_bytes(credential, ordinary);
    for(size_t i = 0; i < credential->num_files; i++) {
        if(is_delegated(credential, credential->files[i].app_index)) continue;
        size_t bytes = block_file_bytes(&credential->files[i]);
        if(bytes > SIZE_MAX - used) return SIZE_MAX;
        used += bytes;
    }
    return used;
}

static void update_nonvolatile_memory_high_water(DfcEmulator* emulator) {
    size_t used = block_memory_use(emulator->credential);
    uint32_t bounded = used > UINT32_MAX ? UINT32_MAX : (uint32_t)used;
    if(bounded > emulator->credential->card.nonvolatile_memory_high_water)
        emulator->credential->card.nonvolatile_memory_high_water = bounded;
}

// What a card spends on one more file, and the file slots it then has. The slot
// of a deleted file is used again, its data is not.
static size_t new_file_bytes(
    const DfcCredential* credential,
    size_t app_index,
    const DfcFile* file,
    size_t files_before,
    size_t* slots) {
    size_t had = credential->apps[app_index].file_slots;
    if(had < files_before) had = files_before;
    *slots = had > files_before ? had : files_before + 1;
    size_t bytes = block_file_bytes(file);
    size_t header = whole_blocks(*slots, FILES_PER_BLOCK) - whole_blocks(had, FILES_PER_BLOCK);
    return bytes > SIZE_MAX - header ? SIZE_MAX : bytes + header;
}

static size_t application_slots_needed(const DfcCredential* credential, size_t applications) {
    return credential->card.application_slots > applications ? credential->card.application_slots :
                                                               applications;
}

// The same for one more application: a deleted one leaves its place in the directory.
static size_t new_application_bytes(const DfcCredential* credential, const DfcApplication* app) {
    const size_t had = application_slots_needed(credential, credential->num_apps);
    const size_t slots = application_slots_needed(credential, credential->num_apps + 1);
    return block_application_bytes(credential->card.generation, app) +
           application_directory_bytes(credential, slots) -
           application_directory_bytes(credential, had);
}

static void charge_memory(DfcEmulator* emulator, size_t used_before, size_t bytes) {
    emulator->credential->card.nonvolatile_memory_high_water = (uint32_t)(used_before + bytes);
}

static bool has_nonvolatile_memory_capacity(DfcEmulator* emulator, size_t allocation) {
    update_nonvolatile_memory_high_water(emulator);
    size_t used = emulator->credential->card.nonvolatile_memory_high_water;
    size_t capacity = card_nonvolatile_capacity_bytes(&emulator->credential->card);
    return allocation == 0 || (used <= capacity && allocation <= capacity - used);
}

#if DFC_ENABLE_DELEGATED_APPLICATIONS
bool dfc_emulator_command_has_free_blocks(DfcEmulator* emulator, uint16_t blocks) {
    return has_nonvolatile_memory_capacity(emulator, blocks * (size_t)MEMORY_BLOCK);
}

void dfc_emulator_command_charge_blocks(
    DfcEmulator* emulator,
    uint32_t used_before,
    uint16_t blocks) {
    charge_memory(emulator, used_before, blocks * (size_t)MEMORY_BLOCK);
}
#endif

// Takes what a new file needs from its application's quota or from the card.
static void charge_new_file(DfcEmulator* emulator, size_t app_index, size_t bytes) {
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    DfcApplication* app = &emulator->credential->apps[app_index];
    if(app->delegated) {
        const size_t blocks = bytes / MEMORY_BLOCK;
        app->delegated_free_blocks -=
            (uint16_t)(blocks < app->delegated_free_blocks ? blocks : app->delegated_free_blocks);
        return;
    }
#else
    (void)app_index;
#endif
    charge_memory(emulator, emulator->credential->card.nonvolatile_memory_high_water, bytes);
}

void dfc_emulator_command_free_mem(DfcEmulator* emulator, DfcByteBuf* tx_buffer) {
    update_nonvolatile_memory_high_water(emulator);
    size_t used = emulator->credential->card.nonvolatile_memory_high_water;
    size_t advertised_capacity = card_nonvolatile_capacity_bytes(&emulator->credential->card);
    uint32_t free_bytes = 0;
    if(used >= advertised_capacity) {
        free_bytes = 0;
    } else {
        free_bytes = (uint32_t)(advertised_capacity - used);
    }
    uint8_t free_mem[3] = {
        (uint8_t)(free_bytes & 0xFF),
        (uint8_t)((free_bytes >> 8) & 0xFF),
        (uint8_t)((free_bytes >> 16) & 0xFF),
    };
    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
    dfc_bytebuf_append_bytes(tx_buffer, free_mem, sizeof(free_mem));
}

// The first application from `index` on that GetDFNames lists, or the number of applications.
static size_t next_df_name(const DfcCredential* credential, size_t index) {
    // The second limit is for GCC, which can not see that the count respects it.
    while(index < credential->num_apps && index < DFC_MAX_APPS &&
          !credential->apps[index].has_iso_file_id)
        index++;
    return index;
}

void dfc_emulator_command_df_names_continuation(DfcEmulator* emulator, DfcByteBuf* tx_buffer) {
    const DfcCredential* credential = emulator->credential;
    size_t index = next_df_name(credential, emulator->df_names_next);
    if(index >= credential->num_apps) {
        dfc_emulator_command_clear_pending_chain(emulator);
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
        return;
    }
    size_t next = next_df_name(credential, index + 1);
    bool more = next < credential->num_apps;
    const DfcApplication* app = &credential->apps[index];
    dfc_bytebuf_append_byte(tx_buffer, more ? DFC_CMD_ADDITIONAL_FRAME : DFC_STATUS_OK);
    dfc_bytebuf_append_byte(tx_buffer, app->aid[2]);
    dfc_bytebuf_append_byte(tx_buffer, app->aid[1]);
    dfc_bytebuf_append_byte(tx_buffer, app->aid[0]);
    dfc_bytebuf_append_byte(tx_buffer, (uint8_t)(app->iso_file_id & 0xFF));
    dfc_bytebuf_append_byte(tx_buffer, (uint8_t)(app->iso_file_id >> 8));
    dfc_bytebuf_append_bytes(tx_buffer, app->iso_aid, app->iso_aid_len);
    emulator->df_names_pending = more;
    emulator->df_names_next = next;
}

void dfc_emulator_command_get_df_names(DfcEmulator* emulator, DfcByteBuf* tx_buffer) {
    if(emulator->selected_application != DfcEmulatorSelectedApplicationPicc) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return;
    }
    if(!dfc_emulator_command_require_directory_access(emulator, tx_buffer)) return;

    bool ev1 = dfc_emulator_native_authentication_active(emulator) &&
               dfc_secure_messaging_applies_ev1(emulator->secure_messaging, DFC_CMD_GET_DF_NAMES);
    // D40 does not add a response CMAC here. Every application still occupies
    // one frame, whether or not authentication is active.
    if(!ev1) {
        dfc_emulator_command_clear_pending_chain(emulator);
        emulator->df_names_next = 0;
        dfc_emulator_command_df_names_continuation(emulator, tx_buffer);
        return;
    }

    // Records contain the AID, the little-endian ISO file ID, and the DF name.
    // An application is listed when it carries an ISO file ID; the DF name is
    // whatever it has, and an application without one is listed all the same.
    uint8_t* records = emulator->pending_chain;
    uint8_t record_lengths[DFC_MAX_APPS];
    size_t record_count = 0;
    size_t records_len = 0;
    for(size_t i = 0; i < emulator->credential->num_apps; i++) {
        const DfcApplication* app = &emulator->credential->apps[i];
        if(!app->has_iso_file_id) continue;
        if(records_len + 5 + app->iso_aid_len + DFC_WORKER_CMAC_SIZE >
           sizeof(emulator->pending_chain))
            break;
        records[records_len++] = app->aid[2];
        records[records_len++] = app->aid[1];
        records[records_len++] = app->aid[0];
        records[records_len++] = (uint8_t)(app->iso_file_id & 0xFF);
        records[records_len++] = (uint8_t)(app->iso_file_id >> 8);
        memcpy(records + records_len, app->iso_aid, app->iso_aid_len);
        records_len += app->iso_aid_len;
        record_lengths[record_count++] = (uint8_t)(5 + app->iso_aid_len);
    }

    // Secure the complete logical response, then retain each application's
    // frame boundary. The final application's frame also carries the CMAC.
    size_t secured_len = dfc_secure_messaging_generate_ev1_response_in_place(
        emulator->secure_messaging,
        DFC_STATUS_OK,
        records,
        records_len,
        sizeof(emulator->pending_chain));
    if(secured_len == 0) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }
    emulator->response_secured = true;
    if(record_count <= 1) {
        dfc_emulator_command_append_status_payload(tx_buffer, DFC_STATUS_OK, records, secured_len);
        return;
    }

    dfc_emulator_command_clear_pending_chain(emulator);
    emulator->response_secured = true;
    size_t first_len = record_lengths[0];
    emulator->pending_chain_len = secured_len;
    emulator->pending_chain_offset = first_len;
    emulator->pending_chain_chunk_count = (uint8_t)(record_count - 1);
    emulator->pending_chain_chunk_index = 0;
    for(size_t index = 1; index < record_count; index++) {
        size_t chunk = record_lengths[index];
        if(index + 1 == record_count) chunk += secured_len - records_len;
        emulator->pending_chain_chunks[index - 1] = (uint8_t)chunk;
    }
    dfc_emulator_command_append_status_payload(
        tx_buffer, DFC_CMD_ADDITIONAL_FRAME, records, first_len);
}

#if DFC_ENABLE_DELEGATED_APPLICATIONS
static void format_selected_application(DfcEmulator* emulator) {
    DfcCredential* credential = emulator->credential;
    size_t app_index = emulator->selected_app_index;

    // Delete backwards because releasing a file compacts both descriptor and
    // data pools. The application record and its key pool slice stay intact.
    for(size_t i = credential->num_files; i > 0; i--) {
        DfcFile* file = &credential->files[i - 1];
        if(file->app_index == app_index) {
            (void)dfc_credential_delete_file(credential, app_index, file->number);
        }
    }
}
#endif

void dfc_emulator_command_format_picc(
    DfcEmulator* emulator,
    size_t command_length,
    DfcByteBuf* tx_buffer) {
    if(command_length != 1) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }
    if(emulator->selected_application == DfcEmulatorSelectedApplicationApp) {
#if DFC_ENABLE_DELEGATED_APPLICATIONS
        DfcApplication* app = dfc_emulator_current_app(emulator);
        if(!app || !app->delegated) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
            return;
        }
        if(!dfc_emulator_command_is_authenticated_as_master(emulator)) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_AUTHENTICATION_ERR);
            return;
        }
        if(app->delegated_format_disabled) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
            return;
        }

        // Restore pending transactional writes while file offsets still match
        // the snapshot. Formatting can then compact storage safely.
        (void)dfc_emulator_abort_transaction(emulator);
        format_selected_application(emulator);
        const uint16_t overhead = dfc_emulator_command_delegated_application_overhead_blocks(app);
        app->file_slots = 0;
        app->delegated_free_blocks =
            app->delegated_quota_limit >= overhead ? app->delegated_quota_limit - overhead : 0;
        dfc_credential_mark_dirty(emulator->credential);
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
#else
        // Application-scoped formatting is unavailable without delegated
        // application support; ordinary applications always reject it.
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
#endif
        return;
    }

    if(emulator->selected_application != DfcEmulatorSelectedApplicationPicc) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return;
    }

    // Measured: with format disabled the card answers illegal command to every
    // caller, authenticated or not, before it looks at authentication.
    if(emulator->credential->picc_format_disabled) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_ILLEGAL_COMMAND_CODE);
        return;
    }
    if(!require_picc_authentication(emulator, tx_buffer)) return;

    (void)dfc_emulator_abort_transaction(emulator);
    dfc_credential_format_picc(emulator->credential);
    emulator->credential->card.nonvolatile_memory_high_water = 0;
    emulator->credential->card.application_slots = 0;
    dfc_credential_mark_dirty(emulator->credential);
    emulator->selected_application = DfcEmulatorSelectedApplicationPicc;
    emulator->selected_app_index = 0;
    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
    // Format succeeds inside the authenticated session, so its terminal
    // response is sealed before the card forgets that session.
    dfc_emulator_command_apply_ev1_response_secure_messaging(
        emulator, DFC_CMD_FORMAT_PICC, tx_buffer);
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    if(emulator->ev2_session_active)
        emulator->ev2_retire_after_response = true;
    else
#endif
        dfc_emulator_retire_authentication(emulator);
}

void dfc_emulator_command_get_file_ids(DfcEmulator* emulator, DfcByteBuf* tx_buffer) {
    if(!dfc_emulator_command_require_directory_access(emulator, tx_buffer)) return;

    DfcCredential* credential = emulator->credential;
    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
    for(DfcFile* file = NULL;
        (file = dfc_credential_next_file_in_app(credential, emulator->selected_app_index, file));)
        dfc_bytebuf_append_byte(tx_buffer, file->number);
}

void dfc_emulator_command_get_iso_file_ids(DfcEmulator* emulator, DfcByteBuf* tx_buffer) {
    if(!dfc_emulator_command_require_directory_access(emulator, tx_buffer)) return;

    DfcApplication* app = emulator_current_app(emulator);
    if(!app || (app->key_settings_2 & DFC_KS2_ISO_FILE_IDS) == 0) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_FILE_NOT_FOUND);
        return;
    }

    DfcCredential* credential = emulator->credential;
    uint8_t fids[DFC_MAX_FILES * 2];
    size_t fids_len = 0;
    for(DfcFile* file = NULL;
        (file =
             dfc_credential_next_file_in_app(credential, emulator->selected_app_index, file));) {
        if(file->has_iso_file_id) {
            if(fids_len + 2 > sizeof(fids)) break;
            // LE 16-bit ISO file IDs (matches CreateStdDataFile optional FID).
            fids[fids_len++] = (uint8_t)(file->iso_file_id & 0xFF);
            fids[fids_len++] = (uint8_t)(file->iso_file_id >> 8);
        }
    }
    dfc_emulator_command_emit_payload_with_chaining(
        emulator, tx_buffer, DFC_CMD_GET_ISO_FILE_IDS, fids, fids_len, 2);
}

#if DFC_ENABLE_SDM
// Only the SDM GetFileSettings branch uses this helper. Keep it behind the SDM
// guard so the lean build does not trip -Werror=unused-function.
static void append_uint24_le(DfcByteBuf* tx_buffer, uint32_t value) {
    dfc_bytebuf_append_byte(tx_buffer, (uint8_t)(value & 0xFF));
    dfc_bytebuf_append_byte(tx_buffer, (uint8_t)((value >> 8) & 0xFF));
    dfc_bytebuf_append_byte(tx_buffer, (uint8_t)((value >> 16) & 0xFF));
}
#endif

void dfc_emulator_command_get_file_settings(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    DfcByteBuf* tx_buffer) {
    if(!dfc_emulator_command_require_directory_access(emulator, tx_buffer)) return;

    uint8_t file_no = 0;
    DfcFile* file = dfc_emulator_find_selected_file(emulator, apdu[1], &file_no);
    if(!file) {
        dfc_bytebuf_append_byte(
            tx_buffer, dfc_emulator_file_lookup_failure_status(file_no, false));
        return;
    }

    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
    uint8_t rights_wire[2];
    dfc_emulator_command_access_rights_to_wire(file->access_rights, rights_wire);
    if(file->type == DFC_FILE_TYPE_VALUE) {
        // Value-file settings include limits and the reusable limited-credit value.
        dfc_bytebuf_append_byte(tx_buffer, file->type);
        dfc_bytebuf_append_byte(tx_buffer, file->comm_settings);
        dfc_bytebuf_append_bytes(tx_buffer, rights_wire, sizeof(rights_wire));
        dfc_emulator_command_append_int32_le(tx_buffer, file->state.value.lower_limit);
        dfc_emulator_command_append_int32_le(tx_buffer, file->state.value.upper_limit);
        // File settings expose the committed reusable limit, not the balance
        // and not a debit that is still pending in the current transaction. On an
        // EV2 or EV3 it reads as zero while limited credit is off
        // (hardware_physical_ev3_8k_values.vec).
        dfc_emulator_command_append_int32_le(
            tx_buffer,
            emulator->credential->card.generation == DfcGenerationEv1 ||
                    (file->state.value.limited_credit & DFC_VALUE_OPTION_LIMITED_CREDIT) != 0 ?
                file->state.value.limited_credit_value :
                0);
        dfc_bytebuf_append_byte(tx_buffer, file->state.value.limited_credit);
    } else if(file->type == DFC_FILE_TYPE_LINEAR_RECORD || file->type == DFC_FILE_TYPE_CYCLIC_RECORD) {
        // Record files report their record size, how many records they can hold,
        // and how many are written now, each as three little-endian bytes
        // (measured on a genuine EV3: 03 00 F0F0 040000 040000 010000).
        dfc_bytebuf_append_byte(tx_buffer, file->type);
        dfc_bytebuf_append_byte(tx_buffer, file->comm_settings);
        dfc_emulator_command_access_rights_to_wire(file->access_rights, rights_wire);
        dfc_bytebuf_append_bytes(tx_buffer, rights_wire, sizeof(rights_wire));
        // The count is the COMMITTED one: a record staged in the open transaction is
        // not counted until CommitTransaction (measured on a genuine EV3: a staged
        // WriteRecord leaves GetFileSettings reporting zero records).
        uint32_t record_count = file->state.record.count;
#if DFC_ENABLE_TRANSACTIONAL_DATA_FILES
        if(dfc_emulator_transaction_snapshot_owns_app(emulator, file->app_index)) {
            record_count = dfc_emulator_transaction_snapshot_committed_record_count(
                emulator, dfc_emulator_command_transaction_file_index(emulator, file));
        }
#endif
        const uint32_t fields[3] = {
            file->state.record.size, file->state.record.max_records, record_count};
        for(size_t i = 0; i < 3; i++) {
            dfc_bytebuf_append_byte(tx_buffer, (uint8_t)(fields[i] & 0xFF));
            dfc_bytebuf_append_byte(tx_buffer, (uint8_t)((fields[i] >> 8) & 0xFF));
            dfc_bytebuf_append_byte(tx_buffer, (uint8_t)((fields[i] >> 16) & 0xFF));
        }
#if DFC_ENABLE_TRANSACTION_MAC
    } else if(file->type == DFC_FILE_TYPE_TRANSACTION_MAC) {
        dfc_bytebuf_append_byte(tx_buffer, file->type);
        dfc_bytebuf_append_byte(tx_buffer, file->comm_settings);
        dfc_bytebuf_append_bytes(tx_buffer, rights_wire, sizeof(rights_wire));
        dfc_bytebuf_append_byte(tx_buffer, file->state.transaction_mac.key_type);
        dfc_bytebuf_append_byte(tx_buffer, file->state.transaction_mac.key_version);
#endif
    } else {
        // Standard and backup data files include their three-byte file size.
        uint8_t settings[7];
        uint8_t comm_settings = file->comm_settings;
#if DFC_ENABLE_SDM
        // That a file was created for SDM shows only while SDM is on.
        if(!dfc_file_sdm_flag_is_set(file, DfcSdmFlagEnabled))
            comm_settings &= (uint8_t)~DFC_SDM_ENABLED_MASK;
#endif
        dfc_encode_standard_data_file_settings(
            file->type, comm_settings, file->access_rights, file->data_len, settings);
        dfc_bytebuf_append_bytes(tx_buffer, settings, sizeof(settings));
    }
    if((file->comm_settings & DFC_FILE_OPTION_ADDITIONAL_RIGHTS) != 0) {
        dfc_bytebuf_append_byte(tx_buffer, file->additional_access_rights_count);
        for(size_t i = 0; i < file->additional_access_rights_count; i++) {
            uint8_t additional_wire[2];
            dfc_emulator_command_access_rights_to_wire(
                file->additional_access_rights[i], additional_wire);
            dfc_bytebuf_append_bytes(tx_buffer, additional_wire, sizeof(additional_wire));
        }
    }
#if DFC_ENABLE_SDM
    // SDM-enabled standard files append options, access rights, and the
    // offset fields selected by those values.
    if(file->type == DFC_FILE_TYPE_STANDARD_DATA &&
       dfc_file_sdm_flag_is_set(file, DfcSdmFlagEnabled)) {
        const DfcSdmSettings* sdm = &file->state.data.sdm;
        uint16_t ar = sdm->access_rights;
        uint8_t meta_read = (uint8_t)(ar >> DFC_SDM_META_READ_SHIFT);
        uint8_t file_read = (uint8_t)((ar >> DFC_SDM_FILE_READ_SHIFT) & DFC_SDM_ACCESS_MASK);
        dfc_bytebuf_append_byte(tx_buffer, sdm->options);
        dfc_bytebuf_append_byte(tx_buffer, (uint8_t)(ar & 0xFF));
        dfc_bytebuf_append_byte(tx_buffer, (uint8_t)(ar >> 8));
        if(meta_read == DFC_SDM_FREE_ACCESS) {
            if((sdm->options & DFC_SDM_UID_MIRROR_MASK) != 0)
                append_uint24_le(tx_buffer, sdm->uid_offset);
            if((sdm->options & DFC_SDM_COUNTER_MIRROR_MASK) != 0)
                append_uint24_le(tx_buffer, sdm->counter_offset);
        } else if(meta_read < DFC_SDM_FREE_ACCESS) {
            append_uint24_le(tx_buffer, sdm->picc_data_offset);
        }
        if(file_read != DFC_SDM_DENIED_ACCESS) {
            append_uint24_le(tx_buffer, sdm->mac_input_offset);
            if((sdm->options & DFC_SDM_ENCRYPTED_FILE_MASK) != 0) {
                append_uint24_le(tx_buffer, sdm->encrypted_file_offset);
                append_uint24_le(tx_buffer, sdm->encrypted_file_length);
            }
            append_uint24_le(tx_buffer, sdm->mac_offset);
        }
        if((sdm->options & DFC_SDM_COUNTER_LIMIT_MASK) != 0)
            append_uint24_le(tx_buffer, sdm->counter_limit);
    }
#endif
}

#if DFC_ENABLE_SDM
// The optional fields that these SDM options and rights call for on the wire, one bit each.
// A meta-read key the application does not have asks for no enciphered PICC data.
static uint8_t sdm_fields_present(uint8_t options, uint16_t access_rights, size_t key_count) {
    const uint8_t meta_read = (uint8_t)(access_rights >> DFC_SDM_META_READ_SHIFT);
    const uint8_t file_read =
        (uint8_t)((access_rights >> DFC_SDM_FILE_READ_SHIFT) & DFC_SDM_ACCESS_MASK);
    uint8_t fields = 0;
    if(meta_read == DFC_SDM_FREE_ACCESS) {
        if((options & DFC_SDM_UID_MIRROR_MASK) != 0) fields |= 1u << DfcSdmFieldUidOffset;
        if((options & DFC_SDM_COUNTER_MIRROR_MASK) != 0) fields |= 1u << DfcSdmFieldCounterOffset;
    } else if(meta_read < DFC_SDM_FREE_ACCESS && meta_read < key_count) {
        fields |= 1u << DfcSdmFieldPiccDataOffset;
    }
    if(file_read != DFC_SDM_DENIED_ACCESS) {
        fields |= (1u << DfcSdmFieldMacInputOffset) | (1u << DfcSdmFieldMacOffset);
        if((options & DFC_SDM_ENCRYPTED_FILE_MASK) != 0)
            fields |= (1u << DfcSdmFieldEncryptedFileOffset) |
                      (1u << DfcSdmFieldEncryptedFileLength);
    }
    if((options & DFC_SDM_COUNTER_LIMIT_MASK) != 0) fields |= 1u << DfcSdmFieldCounterLimit;
    return fields;
}
#endif

#if DFC_ENABLE_SDM
typedef struct {
    uint32_t start;
    uint32_t length;
    bool present;
} SdmSpan;

static bool sdm_spans_overlap(SdmSpan a, SdmSpan b) {
    return a.present && b.present && a.start < b.start + b.length && b.start < a.start + a.length;
}

// Whether the offsets of these SDM settings are ones the card takes: every mirror inside the
// file and clear of the others, and the enciphered part in whole blocks between the start of
// the MAC input and the MAC (hardware_physical_ev3_8k_sdm_refused.vec).
static bool sdm_offsets_are_valid(
    const uint32_t values[DfcSdmFieldCount],
    uint8_t fields,
    uint32_t file_size,
    size_t uid_len,
    uint32_t reads_so_far) {
#define SDM_HAS(field) ((fields & (1u << (field))) != 0)
    const uint32_t mac_start = values[DfcSdmFieldMacOffset];
    const uint32_t enciphered = values[DfcSdmFieldEncryptedFileOffset];
    const uint32_t enciphered_len = values[DfcSdmFieldEncryptedFileLength];
    const SdmSpan spans[] = {
        {values[DfcSdmFieldUidOffset],
         (uint32_t)uid_len * DFC_SDM_HEX_EXPANSION,
         SDM_HAS(DfcSdmFieldUidOffset)},
        // An offset of FFFFFF counts the reads without showing the count.
        {values[DfcSdmFieldCounterOffset],
         3 * DFC_SDM_HEX_EXPANSION,
         SDM_HAS(DfcSdmFieldCounterOffset) &&
             values[DfcSdmFieldCounterOffset] != DFC_SDM_HIDDEN_COUNTER_OFFSET},
        {values[DfcSdmFieldPiccDataOffset],
         DFC_SDM_PICC_DATA_BLOCK_LENGTH * DFC_SDM_HEX_EXPANSION *
             (uid_len == DFC_DESFIRE_UID_MAX_LENGTH ? 2u : 1u),
         SDM_HAS(DfcSdmFieldPiccDataOffset)},
        {mac_start, DFC_WIRE_MAC_LENGTH * DFC_SDM_HEX_EXPANSION, SDM_HAS(DfcSdmFieldMacOffset)},
        {enciphered, enciphered_len, SDM_HAS(DfcSdmFieldEncryptedFileOffset)},
    };
    const size_t count = sizeof(spans) / sizeof(spans[0]);
    for(size_t i = 0; i < count; i++) {
        if(!spans[i].present) continue;
        if(spans[i].start > file_size || spans[i].length > file_size - spans[i].start)
            return false;
        for(size_t j = i + 1; j < count; j++)
            if(sdm_spans_overlap(spans[i], spans[j])) return false;
    }
    if(SDM_HAS(DfcSdmFieldMacInputOffset) && values[DfcSdmFieldMacInputOffset] > mac_start)
        return false;
    if(SDM_HAS(DfcSdmFieldEncryptedFileOffset) &&
       (enciphered_len == 0 ||
        enciphered_len % (DFC_AES_KEY_LENGTH * DFC_SDM_HEX_EXPANSION) != 0 ||
        enciphered < values[DfcSdmFieldMacInputOffset] || enciphered + enciphered_len > mac_start))
        return false;
    // The limit has to leave at least one read.
    return !SDM_HAS(DfcSdmFieldCounterLimit) || values[DfcSdmFieldCounterLimit] > reads_so_far;
#undef SDM_HAS
}

// What the card refuses in the option bits before it counts the octets that follow them.
static bool sdm_options_contradict(uint8_t options, uint16_t access_rights) {
    const uint8_t meta_read = (uint8_t)(access_rights >> DFC_SDM_META_READ_SHIFT);
    const uint8_t file_read =
        (uint8_t)((access_rights >> DFC_SDM_FILE_READ_SHIFT) & DFC_SDM_ACCESS_MASK);
    const uint8_t mirrors = DFC_SDM_UID_MIRROR_MASK | DFC_SDM_COUNTER_MIRROR_MASK;
    if((options & mirrors) == 0 && meta_read != DFC_SDM_DENIED_ACCESS) return true;
    // hardware_physical_ev3_8k_file_settings_original_session.vec
    if((options & DFC_SDM_UID_MIRROR_MASK) != 0 && meta_read == DFC_SDM_DENIED_ACCESS) return true;
    return (options & DFC_SDM_ENCRYPTED_FILE_MASK) != 0 && file_read == DFC_SDM_DENIED_ACCESS;
}
#endif

// How long the option bits say that new file settings are. The card goes by this before it
// looks at any value (hardware_physical_ev2_4k_file_settings.vec and
// hardware_physical_ev3_8k_file_settings.vec). SIZE_MAX when the additional access rights
// alone are longer than what was sent. An EV2 has no counter limit; it counts the SDM
// settings like an EV3, although it then refuses them (hardware_physical_ev2_4k_ev2_sdm.vec).
static size_t file_settings_length(
    DfcGeneration generation,
    size_t key_count,
    const uint8_t* body,
    size_t body_len) {
    size_t length = 3;
    if(body_len < length) return length;
    DFC_UNUSED(key_count); // read by SDM only
    const bool ev3 = generation == DfcGenerationEv3;
    const bool sdm = generation != DfcGenerationEv1 && (body[0] & DFC_SDM_ENABLED_MASK) != 0;
    if(generation != DfcGenerationEv1 && (body[0] & DFC_FILE_OPTION_ADDITIONAL_RIGHTS) != 0) {
        if(body_len <= length) return length + 1;
        length += 1 + 2 * (size_t)body[length];
        if(body_len < length && !(ev3 && sdm)) return SIZE_MAX;
    }
    if((ev3 || sdm) && (body[0] & DFC_FILE_OPTION_COUNTER_LIMIT) != 0) length += sizeof(uint32_t);
#if DFC_ENABLE_SDM
    if(sdm) {
        const size_t options = length;
        length += DFC_SDM_BASE_SETTINGS_LENGTH;
        if(body_len < length) return length;
        const uint8_t* rights = body + options + DFC_SDM_ACCESS_RIGHTS_OFFSET;
        uint8_t fields = sdm_fields_present(
            body[options + DFC_SDM_OPTIONS_OFFSET],
            (uint16_t)(rights[0] | (rights[1] << 8)),
            key_count);
        for(; fields != 0; fields >>= 1)
            if((fields & 1u) != 0) length += DFC_SDM_OFFSET_LENGTH;
    }
#endif
    return length;
}

static bool ev2_session_open(const DfcEmulator* emulator) {
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    return emulator->ev2_session_active;
#else
    DFC_UNUSED(emulator);
    return false;
#endif
}

static void apply_change_file_settings(
    DfcEmulator* emulator,
    DfcFile* file,
    const uint8_t* body,
    size_t body_len,
    DfcByteBuf* tx_buffer) {
    const DfcApplication* owner =
        dfc_credential_get_application_const(emulator->credential, file->app_index);
    size_t key_count = owner ? owner->num_keys : emulator_num_keys(emulator);

    // The comm byte and the two rights bytes are always read below, so fewer than
    // three bytes is a length error whatever else the body says.
    if(body_len < 3) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }
    size_t settings_offset = 3;
    uint8_t additional_count = 0;
    uint16_t additional_rights[DFC_MAX_ADDITIONAL_ACCESS_RIGHTS] = {0};
    bool has_additional_rights = (body[0] & DFC_FILE_OPTION_ADDITIONAL_RIGHTS) != 0;
    if(has_additional_rights && emulator->credential->card.generation < DfcGenerationEv2) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    DFC_UNUSED(settings_offset); // read by SDM only
    const size_t expected_len =
        file_settings_length(emulator->credential->card.generation, key_count, body, body_len);
#if DFC_ENABLE_SDM
    if(emulator->credential->card.generation == DfcGenerationEv3 &&
       (body[0] & DFC_SDM_ENABLED_MASK) != 0 && !has_additional_rights) {
        const size_t options_at =
            settings_offset +
            ((body[0] & DFC_FILE_OPTION_COUNTER_LIMIT) != 0 ? sizeof(uint32_t) : 0);
        const uint8_t* sdm = body + options_at;
        const bool has_options = body_len >= options_at + DFC_SDM_BASE_SETTINGS_LENGTH;
        const uint8_t meta_read = has_options ? sdm[DFC_SDM_ACCESS_RIGHTS_OFFSET + 1] >> 4 : 0;
        // Too short is said first, a contradiction next and octets left over last, but for
        // PICC data under a key that does not exist only the length counts.
        // Unknown bits beside the SDM bit come before the length only where no options follow
        // (hardware_physical_ev3_8k_file_settings.vec has the other order).
        if((body_len < settings_offset + DFC_SDM_BASE_SETTINGS_LENGTH && (body[0] & 0x1Cu) != 0) ||
           (has_options && body_len >= expected_len &&
            (meta_read >= DFC_SDM_FREE_ACCESS || meta_read < key_count) &&
            sdm_options_contradict(
                sdm[DFC_SDM_OPTIONS_OFFSET],
                (uint16_t)(sdm[DFC_SDM_ACCESS_RIGHTS_OFFSET] |
                           (sdm[DFC_SDM_ACCESS_RIGHTS_OFFSET + 1] << 8))))) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
            return;
        }
    }
#endif
    // Settings anyone may change are plain in an EV2 session too. Enciphered ones the card
    // takes for bad settings (hardware_physical_ev3_8k_pcsc_sdm_encrypted.vec).
    if(body_len != expected_len && dfc_emulator_file_access_is_free(file, DfcFileAccessChange) &&
       ev2_session_open(emulator)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    if(body_len != expected_len) {
        // Only a list of additional rights that runs past the end is called a parameter error.
        dfc_bytebuf_append_byte(
            tx_buffer,
            expected_len == SIZE_MAX ? DFC_STATUS_PARAMETER_ERROR : DFC_STATUS_LENGTH_ERROR);
        return;
    }
    if(has_additional_rights) {
        additional_count = body[3];
        settings_offset += 1u + 2u * additional_count;
        if(additional_count > DFC_MAX_ADDITIONAL_ACCESS_RIGHTS) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
            return;
        }
        for(size_t i = 0; i < additional_count; i++) {
            additional_rights[i] =
                dfc_emulator_command_access_rights_from_wire(body[4 + 2 * i], body[5 + 2 * i]);
            if(!dfc_access_rights_are_valid(additional_rights[i], key_count)) {
                dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
                return;
            }
        }
    }
    uint8_t comm_settings = body[0];
    uint16_t access_rights = dfc_emulator_command_access_rights_from_wire(body[1], body[2]);
    if(!dfc_communication_settings_is_valid(comm_settings)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    // A Transaction MAC file keeps the rights rule its creation enforced; changing
    // them must not produce a state that creation (and the credential codec)
    // would refuse.
    if(file->type == DFC_FILE_TYPE_TRANSACTION_MAC &&
       !dfc_transaction_mac_access_rights_are_valid(access_rights, key_count)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
#if DFC_ENABLE_SDM
    const uint8_t* settings = NULL;
    uint8_t sdm_options = 0;
    uint8_t sdm_fields = 0;
    uint32_t sdm_values[DfcSdmFieldCount] = {0};
    uint16_t sdm_access_rights = 0;
    if((comm_settings & DFC_SDM_ENABLED_MASK) != 0) {
        if(emulator->credential->card.generation != DfcGenerationEv3) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
            return;
        }
        // SDM may be enabled only on a standard data file other than 0x1F.
        // Reject other file types without writing through the state union.
        if((file->type != DFC_FILE_TYPE_STANDARD_DATA &&
            file->type != DFC_FILE_TYPE_BACKUP_DATA) ||
           file->number == DFC_EV1_MAX_FILE_NUMBER) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
            return;
        }
        // Only a file created for SDM takes these settings from whoever may change it.
        const bool created_for_sdm = (file->comm_settings & DFC_SDM_ENABLED_MASK) != 0;
        const bool enables_sdm = file->type != DFC_FILE_TYPE_STANDARD_DATA ||
                                 !dfc_file_sdm_flag_is_set(file, DfcSdmFlagEnabled);
        if(!created_for_sdm && !dfc_emulator_command_is_authenticated_as_master(emulator)) {
            dfc_bytebuf_append_byte(
                tx_buffer,
                has_additional_rights ? DFC_STATUS_PARAMETER_ERROR : DFC_STATUS_PERMISSION_DENIED);
            return;
        }
        settings = body + settings_offset;
        sdm_options = settings[DFC_SDM_OPTIONS_OFFSET];
        sdm_access_rights =
            (uint16_t)(settings[DFC_SDM_ACCESS_RIGHTS_OFFSET] |
                       ((uint16_t)settings[DFC_SDM_ACCESS_RIGHTS_OFFSET + 1] << 8));
        const uint8_t meta_read = (uint8_t)(sdm_access_rights >> DFC_SDM_META_READ_SHIFT);
        const uint8_t sdm_file_read =
            (uint8_t)((sdm_access_rights >> DFC_SDM_FILE_READ_SHIFT) & DFC_SDM_ACCESS_MASK);
        sdm_fields = sdm_fields_present(sdm_options, sdm_access_rights, key_count);
        const uint8_t* cursor = settings + DFC_SDM_BASE_SETTINGS_LENGTH;
        for(size_t i = 0; i < DfcSdmFieldCount; i++) {
            if((sdm_fields & (1u << i)) == 0) continue;
            sdm_values[i] = read_uint24_le(cursor);
            cursor += DFC_SDM_OFFSET_LENGTH;
        }
        if((sdm_access_rights & 0x00F0u) != 0x00F0u) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
            return;
        }
        if(((sdm_options & (DFC_SDM_UID_MIRROR_MASK | DFC_SDM_COUNTER_MIRROR_MASK)) == 0 &&
            meta_read != DFC_SDM_DENIED_ACCESS) ||
           ((sdm_options & DFC_SDM_UID_MIRROR_MASK) != 0 && meta_read == DFC_SDM_DENIED_ACCESS)) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
            return;
        }
        if((sdm_options & DFC_SDM_ASCII_ENCODING_MASK) == 0 ||
           (sdm_options & DFC_SDM_UNKNOWN_OPTIONS_MASK) != 0) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
            return;
        }
        if((sdm_options & DFC_SDM_COUNTER_MIRROR_MASK) == 0 &&
           (sdm_access_rights & DFC_SDM_ACCESS_MASK) != DFC_SDM_DENIED_ACCESS) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
            return;
        }
        if((sdm_fields & (1u << DfcSdmFieldMacInputOffset)) != 0 && sdm_file_read >= key_count) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
            return;
        }
        // Enciphering part of the file takes both the UID and the counter.
        const uint8_t mirrors = DFC_SDM_UID_MIRROR_MASK | DFC_SDM_COUNTER_MIRROR_MASK;
        if((sdm_options & DFC_SDM_ENCRYPTED_FILE_MASK) != 0 &&
           (sdm_options & mirrors) != mirrors) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
            return;
        }
        uint32_t file_size = 0;
        (void)dfc_file_get_declared_size(file, &file_size);
        if(!sdm_offsets_are_valid(
               sdm_values,
               sdm_fields,
               file_size,
               emulator->credential->uid_len,
               enables_sdm ? 0 : file->state.data.sdm_read_counter)) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
            return;
        }
    }
#endif
#if DFC_ENABLE_SDM
    // SDM exists only on standard data files; on any other kind (backup data included) the flag
    // and the settings body are refused rather than stored.
    const bool data_file = file->type == DFC_FILE_TYPE_STANDARD_DATA;
#endif
    uint32_t key_references = access_rights;
#if DFC_ENABLE_SDM
    if(settings) {
        key_references |= (uint32_t)(sdm_access_rights & 0xF000u) << 4;
        key_references |= (uint32_t)(sdm_access_rights & DFC_SDM_ACCESS_MASK) << 20;
    }
    const size_t reference_count = 6;
#else
    const size_t reference_count = 4;
#endif
    if(!dfc_emulator_command_key_references_exist(key_references, reference_count, key_count)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
#if DFC_ENABLE_SDM
    // Valid settings still need a standard file that was created for SDM, which takes an ISO
    // file id (hardware_physical_ev3_8k_ev2_sdm.vec). The stored flag remembers that.
    if(settings && (!data_file || (file->comm_settings & DFC_SDM_ENABLED_MASK) == 0)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return;
    }
    comm_settings |= file->comm_settings & DFC_SDM_ENABLED_MASK;
#endif
    file->comm_settings = comm_settings;
    file->access_rights = access_rights;
    file->additional_access_rights_count = additional_count;
    memcpy(
        file->additional_access_rights, additional_rights, sizeof(file->additional_access_rights));
#if DFC_ENABLE_SDM
    // Secure dynamic messaging belongs to data files only. A file's `state` is a
    // union, so the SDM part overlaps the record count and limits of a record
    // file and the limits and balance of a value file: clearing it for those
    // kinds would silently destroy their contents.
    const bool had_sdm = data_file && dfc_file_sdm_flag_is_set(file, DfcSdmFlagEnabled);
    if(data_file) memset(&file->state.data.sdm, 0, sizeof(file->state.data.sdm));
    // The count of reads starts again when SDM is switched on, not when its settings change.
    if(settings && !had_sdm) file->state.data.sdm_read_counter = 0;
    if(settings) {
        file->state.data.sdm.options = sdm_options;
        file->state.data.sdm.access_rights = sdm_access_rights;
        for(size_t i = 0; i < DfcSdmFieldCount; i++)
            if((sdm_fields & (1u << i)) != 0) set_sdm_field(file, i, sdm_values[i]);
        dfc_file_sdm_flag_set(file, DfcSdmFlagEnabled, true);
        // The settings take a block of their own
        // (hardware_physical_ev3_8k_pm3_delegated_sdm.vec).
        if(!had_sdm) charge_new_file(emulator, file->app_index, MEMORY_BLOCK);
        dfc_emulator_retire_sdm_read_cache(emulator);
    } else if(had_sdm) {
        dfc_emulator_retire_sdm_read_cache(emulator);
    }
#endif
    dfc_credential_mark_dirty(emulator->credential);
    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
}

void dfc_emulator_command_change_file_settings(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    size_t apdu_len,
    DfcByteBuf* tx_buffer) {
    DfcFile* file = dfc_emulator_find_selected_file(emulator, apdu[1], NULL);
    if(!file) {
        dfc_bytebuf_append_byte(
            tx_buffer, dfc_emulator_file_lookup_failure_status(apdu[1], false));
        return;
    }

    if(!dfc_emulator_file_access_is_free(file, DfcFileAccessChange) &&
       !dfc_emulator_file_access_can_authenticate(file, DfcFileAccessChange)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return;
    }
    if(!dfc_emulator_file_access_allowed(emulator, file, DfcFileAccessChange)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_AUTHENTICATION_ERR);
        return;
    }

    // Measured on a genuine EV1 (hardware_genuine_ev1_2k_file_settings.vec and
    // _file_settings_by_key.vec): settings anyone may change are taken in plain only,
    // logged in or not, and the others as exactly one enciphered block.
    if(emulator->credential->card.generation == DfcGenerationEv1) {
        size_t settings_len = 3;
        if(!dfc_emulator_file_access_is_free(file, DfcFileAccessChange))
            settings_len = dfc_block_size_for_cipher(emulator->secure_messaging->cipher);
        if(apdu_len != 2 + settings_len) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
            return;
        }
    }

    const uint8_t* body = apdu + 2;
    size_t body_len = apdu_len - 2;
    size_t clear_len = 0;
    size_t scratch_len = 0;
    if(dfc_emulator_native_authentication_active(emulator) && !ev2_session_open(emulator)) {
        // Free access stays plain; key-gated settings use the secure-write Full path.
        uint8_t protection = dfc_emulator_file_access_is_free(file, DfcFileAccessChange) ?
                                 DFC_COMM_PLAIN :
                                 DFC_COMM_ENCIPHERED;
        if(protection == DFC_COMM_ENCIPHERED &&
           (body_len == 0 ||
            body_len % dfc_block_size_for_cipher(emulator->secure_messaging->cipher) != 0)) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
            return;
        }
        // The card looks for the CRC where the option bits put it, which shows only once the
        // settings are deciphered. A CRC that ends in 00 is found one octet early without.
        const uint8_t generation = emulator->credential->card.generation;
        uint8_t prior_iv[DFC_SM_MAX_CIPHER_BLOCK_SIZE];
        memcpy(prior_iv, emulator->secure_messaging->iv, sizeof(prior_iv));
        size_t announced = SIZE_MAX;
        for(size_t attempt = 0; attempt < 2; attempt++) {
            clear_len = dfc_emulator_command_unwrap_write_payload(
                emulator,
                apdu,
                apdu_len,
                1,
                protection,
                announced,
                emulator->pending_chain,
                sizeof(emulator->pending_chain),
                &body,
                &scratch_len);
            if(clear_len == SIZE_MAX || protection == DFC_COMM_PLAIN) break;
            announced =
                file_settings_length(generation, emulator_num_keys(emulator), body, clear_len);
            if(announced != clear_len + 1 || attempt > 0) break;
            memcpy(emulator->secure_messaging->iv, prior_iv, sizeof(prior_iv));
        }
        dfc_secure_wipe(prior_iv, sizeof(prior_iv));
        if(clear_len == SIZE_MAX ||
           (protection == DFC_COMM_ENCIPHERED && clear_len != announced)) {
            dfc_secure_wipe(emulator->pending_chain, scratch_len);
            dfc_emulator_reset_session(emulator);
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_INTEGRITY_ERROR);
            return;
        }
        body_len = clear_len;
    }

    apply_change_file_settings(emulator, file, body, body_len, tx_buffer);
    dfc_secure_wipe(emulator->pending_chain, scratch_len);
}

void dfc_emulator_command_get_application_ids(DfcEmulator* emulator, DfcByteBuf* tx_buffer) {
    if(emulator->selected_application != DfcEmulatorSelectedApplicationPicc) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return;
    }
    if(!dfc_emulator_command_require_directory_access(emulator, tx_buffer)) return;

    uint8_t aids[DFC_MAX_APPS * 3];
    size_t aids_len = 0;
    for(size_t i = 0; i < emulator->credential->num_apps; i++) {
        const DfcApplication* app = &emulator->credential->apps[i];
        aids[aids_len++] = app->aid[2];
        aids[aids_len++] = app->aid[1];
        aids[aids_len++] = app->aid[0];
    }
    dfc_emulator_command_emit_payload_with_chaining(
        emulator, tx_buffer, DFC_CMD_GET_APPLICATION_IDS, aids, aids_len, 3);
}

static bool iso_file_id_in_use(
    const DfcCredential* credential,
    uint16_t iso_file_id,
    size_t excluded_app_index) {
    for(size_t i = 0; i < credential->num_apps; i++) {
        if(i == excluded_app_index) continue;
        const DfcApplication* app = &credential->apps[i];
        if(app->has_iso_file_id && app->iso_file_id == iso_file_id) return true;
    }
    return false;
}

bool dfc_emulator_command_df_name_in_use(
    const DfcCredential* credential,
    const uint8_t* df_name,
    size_t df_name_len,
    size_t excluded_app_index) {
    if(df_name_len == 0) return false;
    for(size_t i = 0; i < credential->num_apps; i++) {
        if(i == excluded_app_index) continue;
        const DfcApplication* app = &credential->apps[i];
        if(app->iso_aid_len == df_name_len && memcmp(app->iso_aid, df_name, df_name_len) == 0) {
            return true;
        }
    }
    return false;
}

// A card looks at the AID and the settings before it looks at anything on it. Every pair
// of settings was tried on a genuine EV1, EV2 and EV3
// (hardware_genuine_ev1_2k_create_application_parameters.vec).
static bool application_parameters_are_valid(uint8_t generation, const uint8_t* apdu) {
    const uint8_t keys = apdu[5] & DFC_NUM_KEYS_MASK;
    const uint8_t change_key = apdu[4] >> 4;
    return read_uint24_le(apdu + 1) != 0 && keys != 0 && keys <= DFC_EV1_MAX_KEYS_PER_APP &&
           (generation != DfcGenerationEv1 || (apdu[5] & DFC_KS2_EXTENDED_SETTINGS) == 0) &&
           (apdu[5] & DFC_KEY_TYPE_MASK) != DFC_KEY_TYPE_MASK &&
           // The key that changes keys is one the application gets, or each key
           // itself (E), or none (F).
           (change_key < keys || change_key >= 0x0E);
}

// What a card thinks of the third key settings octet, given how much follows it. Measured on
// an EV2 4K and an EV3 8K (hardware_physical_ev2_4k_ev2_key_sets.vec,
// hardware_physical_ev3_8k_ev2_key_sets.vec).
static uint8_t extended_settings_status(uint8_t generation, uint8_t settings, size_t remaining) {
    size_t key_set_len = 0;
    if((settings & DFC_EXTENDED_SETTINGS_KEY_SETS) != 0)
        key_set_len = DFC_CREATE_APPLICATION_KEY_SET_PARAMETER_COUNT;
    if(remaining < key_set_len) return DFC_STATUS_LENGTH_ERROR;
    uint8_t reserved = DFC_EXTENDED_SETTINGS_RESERVED_MASK;
    if(generation == DfcGenerationEv2)
        reserved |= DFC_EXTENDED_SETTINGS_EV3_DENIED | DFC_EXTENDED_SETTINGS_DELETE_APP_MASTER;
    if((settings & reserved) != 0) return DFC_STATUS_PARAMETER_ERROR;
    // Capability data was granted only to applications with an ISO name
    // (hardware_physical_ev3_2k_sdm_counters.vec).
    const bool named = remaining - key_set_len > sizeof(uint16_t);
    const uint8_t denied = DFC_EXTENDED_SETTINGS_VIRTUAL_CARD_KEYS |
                           DFC_EXTENDED_SETTINGS_EV3_DENIED |
                           (named ? 0 : DFC_EXTENDED_SETTINGS_APPLICATION_CAPABILITIES);
    return (settings & denied) != 0 ? DFC_STATUS_PERMISSION_DENIED : DFC_STATUS_OK;
}

static void create_application(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    size_t apdu_len,
    size_t replacement_index,
    DfcByteBuf* tx_buffer) {
    if(emulator->selected_application != DfcEmulatorSelectedApplicationPicc) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return;
    }
    if(!require_create_delete_access(emulator, tx_buffer)) return;

    // Native payload: AID(3) + KS1 + KS2 [+ ISO FID(2) [+ DF name]]
    if(apdu_len < 6) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }
    size_t payload_len = apdu_len - 1;
    // A genuine EV3 rejects the ambiguous six-byte form before checking the AID.
    if(payload_len == 6 && (apdu[5] & DFC_KS2_EXTENDED_SETTINGS) == 0) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }

    DfcCredential* credential = emulator->credential;
    const uint8_t* aid = apdu + 1;
    // The octet that announces more settings has to come with them.
    if((apdu[5] & DFC_KS2_EXTENDED_SETTINGS) != 0 && payload_len == 5) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }
    if(!application_parameters_are_valid(credential->card.generation, apdu)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    // A reserved ISO file identifier is refused before the AID is looked up
    // (hardware_physical_ev3_8k_names_and_ids.vec).
    if((apdu[5] & DFC_KS2_EXTENDED_SETTINGS) == 0 && payload_len >= 7 &&
       !dfc_credential_can_hold_iso_file_id(
           credential, (uint16_t)(apdu[6] | ((uint16_t)apdu[7] << 8)))) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    DfcApplication* duplicate = dfc_credential_find_application_desfire_order(credential, aid);
    if(duplicate && dfc_credential_application_index(credential, duplicate) != replacement_index) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_DUPLICATE_ERROR);
        return;
    }

    const size_t key_count = apdu[5] & DFC_NUM_KEYS_MASK;
    // When legacy secure messaging is disabled, restrict new application key
    // types accordingly. Only PICC-level disable settings apply at creation.
    {
        uint8_t app_key_type = apdu[5] & DFC_KEY_TYPE_MASK;
        uint8_t disabled = credential->picc_has_sm_disable ? credential->picc_sm_disable : 0;
        bool ev1_off = (disabled & DFC_SM_DISABLE_EV1) != 0;
        bool d40_off = (disabled & DFC_SM_DISABLE_D40) != 0;
        if((ev1_off && d40_off && app_key_type != DFC_KEY_TYPE_AES) ||
           (ev1_off && app_key_type == DFC_KEY_TYPE_3K3DES)) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
            return;
        }
    }
    if(replacement_index == SIZE_MAX && (credential->num_apps >= DFC_MAX_APPS ||
                                         (credential->card.generation == DfcGenerationEv1 &&
                                          credential->num_apps >= DFC_EV1_MAX_APPLICATIONS))) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_COUNT_ERROR);
        return;
    }

    size_t optional_offset = 6;
    bool delete_with_app_master = false; // KeySettings3 Bit4
#if DFC_ENABLE_APPLICATION_CAPABILITY_DATA
    bool has_application_capabilities = false;
#endif
    bool has_key_sets = false;
    uint8_t key_set_count = 1;
    uint8_t max_key_size = 0;
#if DFC_ENABLE_KEY_SETS
    uint8_t active_key_set_version = DFC_KEY_SET_INITIAL_VERSION;
    max_key_size = (uint8_t)dfc_credential_stored_key_length(dfc_credential_key_length(apdu[5]));
    uint8_t key_set_settings = 0;
#endif
    if((apdu[5] & DFC_KS2_EXTENDED_SETTINGS) != 0) {
        if(apdu_len <= optional_offset) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
            return;
        }
        const uint8_t extended_settings = apdu[optional_offset++];
        const uint8_t extended_status = extended_settings_status(
            credential->card.generation, extended_settings, apdu_len - optional_offset);
        if(extended_status != DFC_STATUS_OK) {
            dfc_bytebuf_append_byte(tx_buffer, extended_status);
            return;
        }
        delete_with_app_master = (extended_settings & DFC_EXTENDED_SETTINGS_DELETE_APP_MASTER) !=
                                 0;
#if DFC_ENABLE_APPLICATION_CAPABILITY_DATA
        has_application_capabilities =
            (extended_settings & DFC_EXTENDED_SETTINGS_APPLICATION_CAPABILITIES) != 0;
#endif
#if DFC_ENABLE_KEY_SETS
        has_key_sets = (extended_settings & DFC_EXTENDED_SETTINGS_KEY_SETS) != 0;
        if(has_key_sets) {
            active_key_set_version = apdu[optional_offset++];
            key_set_count = apdu[optional_offset++];
            max_key_size = apdu[optional_offset++];
            key_set_settings = apdu[optional_offset++];
            size_t active_key_size =
                dfc_credential_stored_key_length(dfc_credential_key_length(apdu[5]));
            if(key_set_count < DFC_KEY_SET_MINIMUM_COUNT || key_set_count > DFC_MAX_KEY_SETS ||
               (max_key_size != DFC_KEY_SET_MAXIMUM_16_BYTE &&
                max_key_size != DFC_KEY_SET_MAXIMUM_24_BYTE) ||
               max_key_size < active_key_size || key_set_settings >= key_count) {
                dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
                return;
            }
        }
#else
        if((extended_settings & DFC_EXTENDED_SETTINGS_KEY_SETS) != 0) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_ILLEGAL_COMMAND_CODE);
            return;
        }
#endif
    }
    bool has_iso_file_id = apdu_len >= optional_offset + 2;
    uint16_t iso_file_id = 0;
    const uint8_t* df_name = NULL;
    size_t df_name_len = 0;
    if(has_iso_file_id) {
        iso_file_id =
            (uint16_t)(apdu[optional_offset] | ((uint16_t)apdu[optional_offset + 1] << 8));
        // Reserved ISO file IDs must not name an application.
        if(!dfc_credential_can_hold_iso_file_id(credential, iso_file_id)) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
            return;
        }
        if(iso_file_id_in_use(credential, iso_file_id, replacement_index)) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_DUPLICATE_ERROR);
            return;
        }
        if(apdu_len > optional_offset + 2) {
            df_name = apdu + optional_offset + 2;
            df_name_len = apdu_len - (optional_offset + 2);
            if(df_name_len > sizeof(((DfcApplication*)0)->iso_aid)) {
                dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
                return;
            }
            if(dfc_emulator_command_df_name_in_use(
                   credential, df_name, df_name_len, replacement_index)) {
                dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_DUPLICATE_ERROR);
                return;
            }
        }
    }

    // No ISO FID means every optional field has been consumed; a leftover octet
    // (e.g. a 6-byte frame whose KeySettings3 does not announce key sets) is a
    // malformed command.
    if(!has_iso_file_id && optional_offset < apdu_len) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }

    uint8_t key_settings_2 = apdu[5];
    // Presence of app ISO FID implies file ISO FID support (KS2 bit 5).
    if(has_iso_file_id) {
        key_settings_2 = (uint8_t)(key_settings_2 | DFC_KS2_ISO_FILE_IDS);
    }
    size_t new_bytes = 0;
    {
        DfcApplication candidate = {0};
        candidate.num_keys = (uint8_t)key_count;
        candidate.key_len = (uint8_t)dfc_credential_key_length(key_settings_2);
        candidate.key_settings_2 = key_settings_2;
#if DFC_ENABLE_KEY_SETS
        if(has_key_sets) {
            candidate.num_key_sets = key_set_count;
            candidate.key_storage_len = max_key_size;
        }
#endif
        const uint8_t generation = credential->card.generation;
        const size_t allocation = block_application_bytes(generation, &candidate);
        size_t additional = allocation;
        if(replacement_index == SIZE_MAX)
            additional = new_bytes = new_application_bytes(credential, &candidate);
        if(replacement_index != SIZE_MAX) {
            const DfcApplication* old = &credential->apps[replacement_index];
            const size_t replaced = block_application_bytes(generation, old);
            additional = allocation > replaced ? allocation - replaced : 0;
        }
        if(!has_nonvolatile_memory_capacity(emulator, additional)) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
            return;
        }
    }
    const size_t used_before = credential->card.nonvolatile_memory_high_water;
    const size_t default_key_storage_len =
        has_key_sets ? max_key_size : dfc_credential_key_length(key_settings_2);
    if(key_count > 0 &&
       !dfc_credential_can_apply_default_key(
           credential,
           replacement_index == SIZE_MAX ? NULL : &credential->apps[replacement_index],
           default_key_storage_len)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }
    DfcApplication* app = replacement_index == SIZE_MAX ?
                              dfc_credential_create_application_desfire_order(
                                  credential, aid, apdu[4], key_settings_2) :
                              dfc_credential_replace_application_desfire_order(
                                  credential,
                                  replacement_index,
                                  aid,
                                  apdu[4],
                                  key_settings_2,
                                  has_key_sets,
                                  key_set_count,
                                  max_key_size);
    if(!app) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }
    app->has_auth_commands = true;
    app->auth_commands =
        dfc_credential_default_auth_commands(key_settings_2, credential->card.generation) |
        (DFC_ENABLE_ISO7816_AUTH ? DFC_AUTH_COMMAND_ISO7816 : 0);
    app->delete_with_app_master = delete_with_app_master;
#if DFC_ENABLE_APPLICATION_CAPABILITY_DATA
    app->has_capability_data = has_application_capabilities;
    if(has_application_capabilities) memset(app->capability_data, 0, sizeof(app->capability_data));
#endif
#if DFC_ENABLE_KEY_SETS
    if(has_key_sets) {
        if(replacement_index == SIZE_MAX && !dfc_credential_key_sets_resize(
                                                credential,
                                                app,
                                                key_set_count,
                                                key_count,
                                                dfc_credential_key_length(key_settings_2),
                                                max_key_size)) {
            size_t app_index = dfc_credential_application_index(credential, app);
            dfc_credential_delete_application_at(credential, app_index);
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
            return;
        }
        app->key_set_settings = key_set_settings;
        uint8_t* active_version = dfc_credential_key_set_version(credential, app, 0);
        uint8_t active_type =
            (uint8_t)((key_settings_2 & DFC_KEY_TYPE_MASK) >> DFC_KEY_TYPE_SHIFT);
        if(!active_version) {
            if(replacement_index == SIZE_MAX) {
                size_t app_index = dfc_credential_application_index(credential, app);
                dfc_credential_delete_application_at(credential, app_index);
            }
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
            return;
        }
        *active_version = active_key_set_version;
        for(size_t index = 0; index < app->num_key_sets; index++) {
            uint8_t* type = dfc_credential_key_set_type(credential, app, index);
            if(!type) {
                if(replacement_index == SIZE_MAX) {
                    size_t app_index = dfc_credential_application_index(credential, app);
                    dfc_credential_delete_application_at(credential, app_index);
                }
                dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
                return;
            }
            *type = active_type;
        }
    }
#endif
    if(dfc_credential_has_default_key(credential) &&
       !dfc_credential_apply_default_key(credential, app)) {
        if(replacement_index == SIZE_MAX) {
            size_t app_index = dfc_credential_application_index(credential, app);
            dfc_credential_delete_application_at(credential, app_index);
        }
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }
    if(has_iso_file_id) {
        app->has_iso_file_id = true;
        app->iso_file_id = iso_file_id;
    }
    if(df_name_len > 0) {
        memcpy(app->iso_aid, df_name, df_name_len);
        app->iso_aid_len = (uint8_t)df_name_len;
    }
    if(new_bytes != 0)
        charge_memory(emulator, used_before, new_bytes);
    else
        update_nonvolatile_memory_high_water(emulator);
    dfc_credential_mark_dirty(credential);
    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
}

void dfc_emulator_command_create_application(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    size_t apdu_len,
    DfcByteBuf* tx_buffer) {
    // An EV1 does so before it looks at the selected level.
    if(emulator->credential->card.generation == DfcGenerationEv1 && apdu_len != 7 &&
       !application_parameters_are_valid(DfcGenerationEv1, apdu)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    create_application(emulator, apdu, apdu_len, SIZE_MAX, tx_buffer);
}

void dfc_emulator_command_replace_application(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    size_t apdu_len,
    size_t replacement_index,
    DfcByteBuf* tx_buffer) {
    create_application(emulator, apdu, apdu_len, replacement_index, tx_buffer);
}

void dfc_emulator_command_delete_application(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    size_t apdu_len,
    DfcByteBuf* tx_buffer) {
    DfcCredential* credential = emulator->credential;
    if(read_uint24_le(apdu + 1) == 0) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    bool delegated_login = false;
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    delegated_login = credential->picc_has_dam_keys && emulator->ev2_session_active &&
                      emulator->ev2_authenticated_key_no == DFC_DAM_AUTH_KEY_NUMBER;
    // Only that login sends a second MAC, and it has to
    // (hardware_physical_ev3_8k_ev2_delegated_original_session.vec).
    const size_t second_mac = delegated_login ? DFC_WIRE_MAC_LENGTH : 0;
    if(emulator->ev2_session_active && apdu_len != 4 + second_mac &&
       credential->card.generation != DfcGenerationEv2) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }
#endif
    // Measured: at PICC level an unauthenticated delete answers an
    // authentication error whether or not the application exists.
    if(emulator->selected_application == DfcEmulatorSelectedApplicationPicc && !delegated_login &&
       !dfc_emulator_command_is_authenticated_as_master(emulator)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_AUTHENTICATION_ERR);
        return;
    }
    DfcApplication* app = dfc_credential_find_application_desfire_order(credential, apdu + 1);
    // From inside an application an EV1 refuses to delete any other, known or not, and
    // that one as well unless the card lets applications delete themselves. It does so
    // logged in or not (hardware_genuine_ev1_2k_format_disabled.vec and
    // hardware_physical_ev1_8k_application_deletion.vec).
    if(credential->card.generation == DfcGenerationEv1 &&
       emulator->selected_application == DfcEmulatorSelectedApplicationApp &&
       ((credential->picc_key_settings_1 & DFC_KS1_FREE_CREATE_DELETE) == 0 ||
        app != &credential->apps[emulator->selected_app_index])) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return;
    }
    if(!app) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_APPLICATION_NOT_FOUND);
        return;
    }

    size_t app_index = dfc_credential_application_index(credential, app);
    const bool app_selected = emulator->selected_application == DfcEmulatorSelectedApplicationApp;
    const bool deletes_second = app_selected && emulator->selected_secondary_application &&
                                emulator->selected_secondary_app_index == app_index;
    const bool deleting_selected_app = deletes_second ||
                                       (app_selected && emulator->selected_app_index == app_index);
    bool authorized = false;
    if(emulator->selected_application == DfcEmulatorSelectedApplicationPicc) {
        // PICCMasterKey authentication always suffices.
        authorized = dfc_emulator_command_is_authenticated_as_master(emulator);
    } else if(deleting_selected_app) {
        // AppMasterKey may delete the selected app when PICC policy allows it
        // or the application was created with its own delete permission. The second of two
        // goes by its own master key
        // (hardware_physical_ev3_8k_ev2_two_applications_original_session.vec).
        bool app_master = deletes_second ?
                              dfc_emulator_is_authenticated_with_key(
                                  emulator, DFC_FILE_SECOND_APPLICATION_MASK) :
                              dfc_emulator_command_is_authenticated_as_master(emulator);
        bool picc_allows_app_master =
            (credential->picc_key_settings_1 & DFC_KS1_FREE_CREATE_DELETE) != 0;
        authorized = app_master && (picc_allows_app_master || app->delete_with_app_master);
    }
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    // Delegated deletion uses PICCDAMAuthKey plus a command-and-AID MAC. The
    // target must itself be delegated.
    if(!authorized && delegated_login) {
        if(!app->delegated) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
            return;
        }
        if(apdu_len != 4 + DFC_WIRE_MAC_LENGTH) {
            // Without that MAC an EV2 sees a login that may not delete
            // (hardware_physical_ev2_4k_ev2_delegated.vec).
            dfc_bytebuf_append_byte(
                tx_buffer,
                apdu_len == 4 && credential->card.generation == DfcGenerationEv2 ?
                    DFC_STATUS_AUTHENTICATION_ERR :
                    DFC_STATUS_LENGTH_ERROR);
            return;
        }
        uint8_t dam_input[4] = {DFC_CMD_DELETE_APPLICATION, apdu[1], apdu[2], apdu[3]};
        uint8_t expected[DFC_WIRE_MAC_LENGTH] = {0};
        if(!dfc_aes_wire_mac(
               credential->picc_dam_mac_key, dam_input, sizeof(dam_input), expected) ||
           !dfc_ct_equal(expected, apdu + 4, sizeof(expected))) {
            dfc_secure_wipe(expected, sizeof(expected));
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_INTEGRITY_ERROR);
            return;
        }
        dfc_secure_wipe(expected, sizeof(expected));
        authorized = true;
    }
#else
    DFC_UNUSED(apdu_len);
#endif
    if(!authorized) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_AUTHENTICATION_ERR);
        return;
    }

    update_nonvolatile_memory_high_water(emulator);
    credential->card.application_slots =
        (uint8_t)application_slots_needed(credential, credential->num_apps);
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    dfc_credential_keep_delegated_slot(credential, app);
#endif
    dfc_credential_delete_application_at(credential, app_index);
    dfc_credential_mark_dirty(credential);
    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
    // An EV1 keeps the login with its own key, and only an application that deletes
    // itself takes its session along (hardware_genuine_ev1_2k_format_disabled.vec).
    if(credential->card.generation == DfcGenerationEv1 && !deleting_selected_app) return;
    // A PICC-master delete authenticates success before retiring the session.
    // Deleting the currently selected application retires its key with the
    // application and returns the success status without response protection.
    if(!deleting_selected_app) {
        dfc_emulator_command_apply_ev1_response_secure_messaging(
            emulator, DFC_CMD_DELETE_APPLICATION, tx_buffer);
    }
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    // An EV2 session goes on (hardware_physical_ev3_8k_ev2_picc_level_original_session.vec).
    if(!deleting_selected_app && emulator->ev2_session_active) return;
#endif
    dfc_emulator_select_application(emulator, DfcEmulatorSelectedApplicationPicc, 0);
}

static bool
    file_iso_id_in_use(const DfcCredential* credential, size_t app_index, uint16_t iso_file_id) {
    for(size_t i = 0; i < credential->num_files; i++) {
        const DfcFile* file = &credential->files[i];
        if(file->app_index == app_index && file->has_iso_file_id &&
           file->iso_file_id == iso_file_id)
            return true;
    }
    return false;
}

static bool new_file_number_is_available(
    DfcEmulator* emulator,
    uint8_t file_number,
    uint8_t duplicate_status,
    DfcByteBuf* tx_buffer) {
    DfcCredential* credential = emulator->credential;
    if(file_number > DFC_EV1_MAX_FILE_NUMBER) {
        // The top bit names a second application, and none is selected here.
        const bool second = credential->card.generation != DfcGenerationEv1 &&
                            (file_number & 0x7Fu) <= DFC_EV1_MAX_FILE_NUMBER;
        dfc_bytebuf_append_byte(
            tx_buffer, second ? DFC_STATUS_PERMISSION_DENIED : DFC_STATUS_PARAMETER_ERROR);
        return false;
    }
    if(dfc_credential_find_file_in_app(credential, emulator->selected_app_index, file_number)) {
        dfc_bytebuf_append_byte(tx_buffer, duplicate_status);
        return false;
    }
    return true;
}

static bool new_file_count_is_available(DfcEmulator* emulator, DfcByteBuf* tx_buffer) {
    DfcCredential* credential = emulator->credential;
    if(dfc_credential_count_files_in_app(credential, emulator->selected_app_index) >=
           DFC_EV1_MAX_FILES_PER_APP ||
       credential->num_files >= DFC_MAX_FILES) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_COUNT_ERROR);
        return false;
    }
    return true;
}

static bool new_file_allocation_is_available(
    DfcEmulator* emulator,
    const DfcFile* candidate,
    DfcByteBuf* tx_buffer) {
    const DfcCredential* credential = emulator->credential;
    size_t slots;
    const size_t files =
        dfc_credential_count_files_in_app(credential, emulator->selected_app_index);
    const size_t allocation =
        new_file_bytes(credential, emulator->selected_app_index, candidate, files, &slots);
    bool fits = allocation != SIZE_MAX;
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    if(is_delegated(credential, emulator->selected_app_index))
        fits = fits && allocation / MEMORY_BLOCK <=
                           credential->apps[emulator->selected_app_index].delegated_free_blocks;
    else
#endif
        fits = fits && has_nonvolatile_memory_capacity(emulator, allocation);
    if(!fits) dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
    return fits;
}

// Counts a file that was just added to the selected application.
static void account_created_file(DfcEmulator* emulator, const DfcFile* file) {
    DfcCredential* credential = emulator->credential;
    const size_t app_index = emulator->selected_app_index;
    size_t slots;
    const size_t files = dfc_credential_count_files_in_app(credential, app_index);
    const size_t bytes = new_file_bytes(credential, app_index, file, files - 1, &slots);
    credential->apps[app_index].file_slots = (uint8_t)slots;
    charge_new_file(emulator, app_index, bytes);
}

static void publish_created_file(DfcEmulator* emulator, DfcFile* file, DfcByteBuf* tx_buffer) {
    DfcCredential* credential = emulator->credential;
    if(!dfc_emulator_transaction_snapshot_insert_file(
           emulator, (size_t)(file - credential->files))) {
        (void)dfc_credential_delete_file(credential, emulator->selected_app_index, file->number);
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }
    dfc_emulator_transaction_snapshot_note_persistent_change(emulator);
    // The capacity check has already brought the stored count up to date.
    account_created_file(emulator, file);
    dfc_credential_mark_dirty(credential);
    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
}

// Whether a new file of the selected application may take this ISO file ID.
static uint8_t new_iso_file_id_status(
    const DfcEmulator* emulator,
    const DfcApplication* app,
    uint16_t iso_file_id) {
    // Only an application with key settings 2 bit 5 has file identifiers.
    if(!app || (app->key_settings_2 & DFC_KS2_ISO_FILE_IDS) == 0 ||
       !dfc_credential_can_hold_iso_file_id(emulator->credential, iso_file_id))
        return DFC_STATUS_PARAMETER_ERROR;
    if(file_iso_id_in_use(emulator->credential, emulator->selected_app_index, iso_file_id))
        return DFC_STATUS_DUPLICATE_ERROR;
    return DFC_STATUS_OK;
}

// A new file's communication mode and access rights may be stored only if the mode is one the
// card knows and every right is free, denied or names a key the application has. Measured for
// all 256 pairs of rights on a genuine EV1 (hardware_genuine_ev1_2k_create_file_rights.vec).
//
// The status says what is wrong with the communication mode. The SDM flag is good only on an
// EV3, on a standard data file that has an ISO file id. An EV3 calls that flag and the one
// below it a matter of permission as long as no other unknown bit is set
// (hardware_physical_ev3_8k_create_file_parameters.vec).
static uint8_t new_file_settings_status(
    DfcEmulator* emulator,
    uint8_t comm_settings,
    uint16_t access_rights,
    uint8_t file_type,
    bool has_iso_file_id) {
    const DfcGeneration generation = emulator->credential->card.generation;
    if(!dfc_access_rights_are_valid(access_rights, emulator_num_keys(emulator)))
        return DFC_STATUS_PARAMETER_ERROR;
    if(generation == DfcGenerationEv1)
        return comm_settings <= DFC_COMM_ENCIPHERED ? DFC_STATUS_OK : DFC_STATUS_PARAMETER_ERROR;
    const uint8_t flags = comm_settings &
                          (uint8_t)~(DFC_FILE_OPTION_ADDITIONAL_RIGHTS | DFC_COMM_MODE_MASK);
    if(flags == 0) return DFC_STATUS_OK;
    if(generation != DfcGenerationEv3 ||
       (flags & (uint8_t)~(DFC_SDM_ENABLED_MASK | DFC_FILE_OPTION_COUNTER_LIMIT)) != 0)
        return DFC_STATUS_PARAMETER_ERROR;
    const bool record_file = file_type == DFC_FILE_TYPE_LINEAR_RECORD ||
                             file_type == DFC_FILE_TYPE_CYCLIC_RECORD;
    if((flags & DFC_FILE_OPTION_COUNTER_LIMIT) != 0 && !record_file)
        return DFC_STATUS_PERMISSION_DENIED;
    if(file_type != DFC_FILE_TYPE_STANDARD_DATA) return DFC_STATUS_PARAMETER_ERROR;
    if(!has_iso_file_id) return DFC_STATUS_PERMISSION_DENIED;
#if DFC_ENABLE_SDM
    return DFC_STATUS_OK;
#else
    return DFC_STATUS_PARAMETER_ERROR;
#endif
}

void dfc_emulator_command_create_std_data_file(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    size_t apdu_len,
    uint8_t file_type,
    DfcByteBuf* tx_buffer) {
    if(!require_create_delete_access(emulator, tx_buffer)) return;

    DfcCredential* credential = emulator->credential;
    // Native payload: FileNo + [ISO FID LE 2] + Comm + AR(2) + Size(3)
    // Without ISO FID: 7 bytes; with ISO FID: 9 bytes.
    size_t payload_len = apdu_len - 1;
    bool has_iso_file_id = payload_len == 9;
    if(payload_len != 7 && payload_len != 9) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }

    DfcApplication* app = emulator_current_app(emulator);
    if(app && (app->key_settings_2 & DFC_KS2_ISO_FILE_IDS) != 0 && !has_iso_file_id) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }

    uint8_t file_no = apdu[1];
    size_t settings_offset = has_iso_file_id ? 4 : 2;
    uint16_t iso_file_id = 0;
    if(has_iso_file_id) {
        iso_file_id = (uint16_t)(apdu[2] | ((uint16_t)apdu[3] << 8));
        const uint8_t id_status = new_iso_file_id_status(emulator, app, iso_file_id);
        if(id_status != DFC_STATUS_OK) {
            dfc_bytebuf_append_byte(tx_buffer, id_status);
            return;
        }
    }

    if(!new_file_number_is_available(emulator, file_no, DFC_STATUS_DUPLICATE_ERROR, tx_buffer) ||
       !new_file_count_is_available(emulator, tx_buffer))
        return;

    uint8_t comm_settings = apdu[settings_offset];
    uint16_t access_rights = dfc_emulator_command_access_rights_from_wire(
        apdu[settings_offset + 1], apdu[settings_offset + 2]);
    if(!dfc_access_rights_are_valid(access_rights, emulator_num_keys(emulator))) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    uint32_t file_size = read_uint24_le(apdu + settings_offset + 3);
    if(file_size == 0) {
        // Measured: a data file of size zero is a parameter error, checked
        // before the card's free memory.
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    if(file_size > DFC_MAX_FILE_DATA || file_size > DFC_FILE_POOL_SIZE) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }
    if(file_size > dfc_credential_file_pool_free(credential)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }
    DfcFile candidate = {.type = file_type};
    if(!dfc_file_set_declared_size(&candidate, file_size) ||
       !new_file_allocation_is_available(emulator, &candidate, tx_buffer))
        return;

    // Checked after the free memory, which the card answers for first.
    const uint8_t status = new_file_settings_status(
        emulator, comm_settings, access_rights, file_type, has_iso_file_id);
    if(status != DFC_STATUS_OK) {
        dfc_bytebuf_append_byte(tx_buffer, status);
        return;
    }
    DfcFile* file = dfc_credential_create_file(credential, emulator->selected_app_index, file_no);
    if(!file) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    file->type = file_type;
    file->comm_settings = comm_settings;
    file->access_rights = access_rights;
    if(has_iso_file_id) {
        // An EV1 takes 0000 and then treats the file as one without an identifier.
        file->has_iso_file_id = iso_file_id != 0;
        file->iso_file_id = iso_file_id;
    }
    if(!dfc_file_set_data_size(credential, file, file_size)) {
        (void)dfc_credential_delete_file(credential, emulator->selected_app_index, file_no);
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }
    publish_created_file(emulator, file, tx_buffer);
}

#if DFC_ENABLE_RECORD_FILES
void dfc_emulator_command_create_record_file(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    size_t apdu_len,
    uint8_t file_type,
    DfcByteBuf* tx_buffer) {
    if(!require_create_delete_access(emulator, tx_buffer)) return;

    size_t payload_len = apdu_len - 1;
    bool has_iso_file_id = payload_len == 12;
    if(payload_len != 10 && payload_len != 12) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }

    DfcCredential* credential = emulator->credential;
    uint8_t file_no = apdu[1];
    size_t settings_offset = has_iso_file_id ? 4 : 2;
    DfcApplication* app = emulator_current_app(emulator);
    if(app && (app->key_settings_2 & DFC_KS2_ISO_FILE_IDS) != 0 && !has_iso_file_id) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }
    if(credential->card.generation == DfcGenerationEv1 &&
       (read_uint24_le(apdu + settings_offset + 3) == 0 ||
        read_uint24_le(apdu + settings_offset + 6) == 0)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    if(!new_file_number_is_available(emulator, file_no, DFC_STATUS_DUPLICATE_ERROR, tx_buffer))
        return;

    uint16_t iso_file_id = 0;
    if(has_iso_file_id) {
        iso_file_id = (uint16_t)(apdu[2] | ((uint16_t)apdu[3] << 8));
        const uint8_t id_status = new_iso_file_id_status(emulator, app, iso_file_id);
        if(id_status != DFC_STATUS_OK) {
            dfc_bytebuf_append_byte(tx_buffer, id_status);
            return;
        }
    }
    uint32_t record_size = read_uint24_le(apdu + settings_offset + 3);
    uint32_t max_records = read_uint24_le(apdu + settings_offset + 6);
    uint64_t allocation = (uint64_t)record_size * max_records;
    if(file_type == DFC_FILE_TYPE_CYCLIC_RECORD && max_records == 1) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    if(record_size == 0 || max_records == 0) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    if(allocation > DFC_MAX_FILE_DATA || allocation > dfc_credential_file_pool_free(credential)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }
    DfcFile candidate = {.type = file_type};
    candidate.state.record.size = record_size;
    candidate.state.record.max_records = max_records;
    if(!new_file_allocation_is_available(emulator, &candidate, tx_buffer)) return;
    if(!new_file_count_is_available(emulator, tx_buffer)) return;

    // Checked after the free memory, which the card answers for first.
    uint16_t access_rights = dfc_emulator_command_access_rights_from_wire(
        apdu[settings_offset + 1], apdu[settings_offset + 2]);
    const uint8_t settings_status = new_file_settings_status(
        emulator, apdu[settings_offset], access_rights, candidate.type, false);
    if(settings_status != DFC_STATUS_OK) {
        dfc_bytebuf_append_byte(tx_buffer, settings_status);
        return;
    }
    DfcFile* file = dfc_credential_create_file(credential, emulator->selected_app_index, file_no);
    if(!file) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_COUNT_ERROR);
        return;
    }
    file->type = file_type;
    file->comm_settings = apdu[settings_offset];
    file->access_rights = access_rights;
    file->state.record.size = record_size;
    file->state.record.max_records = max_records;
    file->state.record.count = 0;
    if(has_iso_file_id) {
        // An EV1 takes 0000 and then treats the file as one without an identifier.
        file->has_iso_file_id = iso_file_id != 0;
        file->iso_file_id = iso_file_id;
    }
    if(!dfc_file_resize(credential, file, (size_t)allocation)) {
        (void)dfc_credential_delete_file(credential, emulator->selected_app_index, file_no);
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }
    publish_created_file(emulator, file, tx_buffer);
}
#endif

void dfc_emulator_command_create_value_file(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    DfcByteBuf* tx_buffer) {
    if(!require_create_delete_access(emulator, tx_buffer)) return;

    DfcCredential* credential = emulator->credential;
    uint8_t file_no = apdu[1];
    if(!new_file_number_is_available(emulator, file_no, DFC_STATUS_DUPLICATE_ERROR, tx_buffer) ||
       !new_file_count_is_available(emulator, tx_buffer))
        return;

    int32_t lower_limit = dfc_emulator_command_read_int32_le(apdu + 5);
    int32_t upper_limit = dfc_emulator_command_read_int32_le(apdu + 9);
    int32_t value = dfc_emulator_command_read_int32_le(apdu + 13);
    // Bit 0 is limited credit and bit 1 free GetValue. The others are refused.
    if(lower_limit > upper_limit || value < lower_limit || value > upper_limit || apdu[17] > 3) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    uint16_t access_rights = dfc_emulator_command_access_rights_from_wire(apdu[3], apdu[4]);
    if(!dfc_access_rights_are_valid(access_rights, emulator_num_keys(emulator))) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    DfcFile candidate = {.type = DFC_FILE_TYPE_VALUE};
    if(!new_file_allocation_is_available(emulator, &candidate, tx_buffer)) return;

    // Checked after the free memory, which the card answers for first.
    const uint8_t settings_status = new_file_settings_status(
        emulator,
        apdu[2],
        dfc_emulator_command_access_rights_from_wire(apdu[3], apdu[4]),
        candidate.type,
        false);
    if(settings_status != DFC_STATUS_OK) {
        dfc_bytebuf_append_byte(tx_buffer, settings_status);
        return;
    }
    DfcFile* file = dfc_credential_create_file(credential, emulator->selected_app_index, file_no);
    if(!file) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    file->type = 0x02;
    file->comm_settings = apdu[2];
    file->access_rights = access_rights;
    file->state.value.lower_limit = lower_limit;
    file->state.value.upper_limit = upper_limit;
    file->state.value.current = value;
    file->state.value.limited_credit = apdu[17];
    file->state.value.limited_credit_value = 0;
    file->state.value.limited_credit_pending = 0;
    file->state.value.pending = false;
    file->state.value.pending_delta = 0;
    file->state.value.pending_value = 0;
    file->state.value.pending_absolute = false;
    publish_created_file(emulator, file, tx_buffer);
}

void dfc_emulator_command_delete_file(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    DfcByteBuf* tx_buffer) {
    if(!require_create_delete_access(emulator, tx_buffer)) return;

    uint8_t file_no = apdu[1];
    dfc_bytebuf_append_byte(
        tx_buffer,
        dfc_emulator_delete_file(emulator, file_no) ?
            DFC_STATUS_OK :
            dfc_emulator_file_lookup_failure_status(file_no, false));
}

bool dfc_emulator_delete_file(DfcEmulator* emulator, uint8_t file_no) {
    DfcFile* file = dfc_credential_find_file_in_app(
        emulator->credential, emulator->selected_app_index, file_no);
    bool deletes_transaction_mac = file && file->type == DFC_FILE_TYPE_TRANSACTION_MAC;
    if(file) update_nonvolatile_memory_high_water(emulator);
    if(deletes_transaction_mac) {
        (void)dfc_emulator_abort_transaction(emulator);
    } else if(file) {
        dfc_emulator_transaction_snapshot_delete_file(
            emulator, (size_t)(file - emulator->credential->files));
    }
    if(dfc_credential_delete_file(emulator->credential, emulator->selected_app_index, file_no)) {
        dfc_emulator_transaction_snapshot_note_persistent_change(emulator);
        dfc_credential_mark_dirty(emulator->credential);
        return true;
    }
    return false;
}

#if DFC_ENABLE_TRANSACTION_MAC
static bool transaction_mac_file_has_capacity(DfcEmulator* emulator, DfcByteBuf* tx_buffer) {
    DfcCredential* credential = emulator->credential;
    if(credential->file_pool_used > DFC_FILE_POOL_SIZE ||
       DFC_TRANSACTION_MAC_FILE_LENGTH > DFC_FILE_POOL_SIZE - credential->file_pool_used) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return false;
    }
    DfcFile candidate = {.type = DFC_FILE_TYPE_TRANSACTION_MAC};
    return new_file_allocation_is_available(emulator, &candidate, tx_buffer);
}

void dfc_emulator_command_create_transaction_mac_file(
    DfcEmulator* emulator,
    const uint8_t* buffer,
    size_t buffer_len,
    DfcByteBuf* tx_buffer) {
    if(!require_create_delete_access(emulator, tx_buffer)) return;

    const size_t command_length = DFC_CREATE_TRANSACTION_MAC_FILE_LENGTH;
    uint8_t clear_command[DFC_CREATE_TRANSACTION_MAC_FILE_LENGTH];
    uint8_t clear_body[2 * DFC_AES_KEY_LENGTH];
    size_t clear_body_wipe = 0;
    if(dfc_emulator_native_authentication_active(emulator)) {
        const uint8_t* clear = NULL;
        size_t clear_len = dfc_emulator_command_unwrap_write_payload(
            emulator,
            buffer,
            buffer_len,
            DfcEv2CreateTransactionMacHeaderLength,
            DFC_COMM_ENCIPHERED,
            DFC_AES_KEY_LENGTH + 1,
            clear_body,
            sizeof(clear_body),
            &clear,
            &clear_body_wipe);
        if(clear_len == SIZE_MAX) {
            dfc_secure_wipe(clear_body, clear_body_wipe);
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_INTEGRITY_ERROR);
            return;
        }
        if(1 + DfcEv2CreateTransactionMacHeaderLength + clear_len != command_length) {
            dfc_secure_wipe(clear_body, clear_body_wipe);
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
            return;
        }
        memcpy(clear_command, buffer, 1 + DfcEv2CreateTransactionMacHeaderLength);
        memcpy(clear_command + 1 + DfcEv2CreateTransactionMacHeaderLength, clear, clear_len);
        buffer = clear_command;
        buffer_len = command_length;
    }
    if(buffer_len != command_length) {
        dfc_secure_wipe(clear_body, clear_body_wipe);
        dfc_secure_wipe(clear_command, sizeof(clear_command));
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }
    if(dfc_credential_find_transaction_mac_file(
           emulator->credential, emulator->selected_app_index)) {
        dfc_secure_wipe(clear_body, clear_body_wipe);
        dfc_secure_wipe(clear_command, sizeof(clear_command));
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return;
    }
    const DfcApplication* app = &emulator->credential->apps[emulator->selected_app_index];
    uint16_t access_rights = dfc_emulator_command_access_rights_from_wire(buffer[3], buffer[4]);
    if(!dfc_communication_settings_is_valid(buffer[2]) ||
       !dfc_transaction_mac_access_rights_are_valid(access_rights, app->num_keys) ||
       !dfc_transaction_mac_key_type_is_valid(buffer[5])) {
        dfc_secure_wipe(clear_body, clear_body_wipe);
        dfc_secure_wipe(clear_command, sizeof(clear_command));
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    if(!new_file_number_is_available(emulator, buffer[1], DFC_STATUS_DUPLICATE_ERROR, tx_buffer) ||
       !new_file_count_is_available(emulator, tx_buffer) ||
       !transaction_mac_file_has_capacity(emulator, tx_buffer))
        goto cleanup;

    /* No fallible operation remains after the transaction boundary moves. */
    (void)dfc_emulator_abort_transaction(emulator);
    DfcFile* file =
        dfc_credential_create_file(emulator->credential, emulator->selected_app_index, buffer[1]);
    if(!file) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        goto cleanup;
    }
    if(!dfc_file_resize(emulator->credential, file, DFC_TRANSACTION_MAC_FILE_LENGTH)) {
        (void)dfc_credential_delete_file(
            emulator->credential, emulator->selected_app_index, buffer[1]);
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        goto cleanup;
    }
    file->number = buffer[1];
    file->type = DFC_FILE_TYPE_TRANSACTION_MAC;
    file->comm_settings = buffer[2];
    file->access_rights = access_rights;
    file->state.transaction_mac.key_type = buffer[5];
    file->contents_complete = true;
    memcpy(file->state.transaction_mac.key, buffer + 6, DFC_AES_KEY_LENGTH);
    file->state.transaction_mac.key_version = buffer[6 + DFC_AES_KEY_LENGTH];
    account_created_file(emulator, file);
    dfc_credential_mark_dirty(emulator->credential);
    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
cleanup:
    dfc_secure_wipe(clear_body, clear_body_wipe);
    dfc_secure_wipe(clear_command, sizeof(clear_command));
}
#endif

#endif
