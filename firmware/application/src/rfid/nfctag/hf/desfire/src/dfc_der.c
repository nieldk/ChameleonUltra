#include "dfc_der.h"

#include <string.h>

#include "dfc_tlv.h"

#if DFC_ENABLE_DESFIRE

#define FILE_TYPE_STANDARD 0x00u
#define FILE_TYPE_BACKUP   0x01u
#define FILE_TYPE_VALUE    0x02u
#define FILE_TYPE_LINEAR   0x03u
#define FILE_TYPE_CYCLIC   0x04u
#define FILE_TYPE_TMAC     0x05u

#define U24_MAX 16777215u

// Tag numbers, from the assignment tables in section 2.2.3. Under implicit
// tagging the identifier octet is 0x80 for a primitive component and 0xA0 for a
// constructed one, plus the tag number.

#if DFC_ENABLE_BINARY_CODEC

#define P(n) (uint8_t)(0x80u + (n))
#define C(n) (uint8_t)(0xA0u + (n))

#define TAG_CREDENTIAL 0x60u
#define TAG_SEQUENCE   0x30u
#define TAG_OCTETS     0x04u

// Credential
#define CRED_VERSION P(0)
#define CRED_CARD    C(1)
#define CRED_PICC    C(2)
#define CRED_APPS    C(3)

// Card
#define CARD_GENERATION                  P(0)
#define CARD_STORAGE                     P(1)
#define CARD_UID                         P(2)
#define CARD_PROVENANCE                  P(3)
#define CARD_SIGNATURE                   P(4)
#define CARD_HARDWARE_VERSION            P(5)
#define CARD_SOFTWARE_VERSION            P(6)
#define CARD_NONVOLATILE_HIGH_WATER      P(7)
#define CARD_EV2_NONFIRST_RESETS_COUNTER P(8)
#define CARD_PRODUCTION_DATA             P(9)

// Picc
#define PICC_KS1              P(0)
#define PICC_KS2              P(1)
#define PICC_AUTH             P(2)
#define PICC_RANDOM_ID        P(3)
#define PICC_FORMAT_DIS       P(4)
#define PICC_ATS              P(5)
#define PICC_SAK              P(6)
#define PICC_ATQA             P(7)
#define PICC_SM_DISABLE       P(8)
#define PICC_KEYS             C(9)
#define PICC_FILES            C(10)
#define PICC_EV2_CAPS         P(11)
#define PICC_PROXIMITY        C(12)
#define PICC_VCARD            C(13)
#define PICC_DAM              C(14)
#define PICC_PREFERRED_AUTH   P(15)
#define PICC_RANDOM_ID_LEGACY P(16)
#define PICC_DEFAULT_KEY      P(17)
#define PICC_CARD_KEYS        P(18)
#define PICC_DELEGATED_SLOTS  P(19)
#define PICC_PROXIMITY_REQ    P(20)

// ProximityContents
#define PROX_KEY       P(0)
#define PROX_OPTION    P(1)
#define PROX_PUBLISHED P(2)
#define PROX_BITRATE   P(3)

// VirtualCardContents
#define VC_INSTALL_ID P(0)
#define VC_INFO       P(1)
#define VC_CAPS       P(2)
#define VC_UID        P(3)
#define VC_MAC_KEY    P(4)
#define VC_ENC_KEY    P(5)
#define VC_AUTH_REQ   P(6)
#define VC_PROX_REQ   P(7)

// DamContents
#define DAM_AUTH P(0)
#define DAM_MAC  P(1)
#define DAM_ENC  P(2)

// Application
#define APP_AID              P(0)
#define APP_ISO_FID          P(1)
#define APP_DF_NAME          P(2)
#define APP_KS1              P(3)
#define APP_KS2              P(4)
#define APP_AUTH             P(5)
#define APP_KEYS             C(6)
#define APP_FILES            C(7)
#define APP_KEY_SETS         C(8)
#define APP_CAPABILITY       P(9)
#define APP_DELEGATED        C(10)
#define APP_SM_DISABLE       P(11)
#define APP_PREFERRED_AUTH   P(12)
#define APP_DELETE_APPMASTER P(13)

// KeySetsContents
#define KS_KEY_COUNT P(0)
#define KS_MAX_SIZE  P(1)
#define KS_SETTINGS  P(2)
#define KS_SETS      C(3)

// One key set inside KS_SETS
#define SET_NUMBER      P(0)
#define SET_VERSION     P(1)
#define SET_TYPE        P(2)
#define SET_INITIALIZED P(3)
#define SET_KEYS        C(4)

// DelegatedContents
#define DEL_SLOT            P(0)
#define DEL_VERSION         P(1)
#define DEL_QUOTA           P(2)
#define DEL_FREE            P(3)
#define DEL_FORMAT_DISABLED P(4)

// Key
#define KEY_SLOT    P(0)
#define KEY_VALUE   P(1)
#define KEY_VERSION P(2)

// File
#define FILE_NUMBER            P(0)
#define FILE_TYPE              P(1)
#define FILE_COMM              P(2)
#define FILE_RIGHTS            P(3)
#define FILE_ISO_FID           P(4)
#define FILE_DATA              C(5)
#define FILE_VALUE             C(6)
#define FILE_RECORD            C(7)
#define FILE_TMAC              C(8)
#define FILE_SDM               C(9)
#define FILE_ADDITIONAL_RIGHTS P(10)

// SdmContents
#define SDM_OPTIONS      P(0)
#define SDM_RIGHTS       P(1)
#define SDM_UID_OFF      P(2)
#define SDM_COUNTER_OFF  P(3)
#define SDM_PICC_OFF     P(4)
#define SDM_MAC_IN_OFF   P(5)
#define SDM_MAC_OFF      P(6)
#define SDM_ENC_OFF      P(7)
#define SDM_ENC_LEN      P(8)
#define SDM_LIMIT        P(9)
#define SDM_READ_COUNTER P(10)

// DataContents
#define DATA_SIZE     P(0)
#define DATA_KNOWN    P(1)
#define DATA_COMPLETE P(2)

// ValueContents
#define VAL_LOWER   P(0)
#define VAL_UPPER   P(1)
#define VAL_CURRENT P(2)
#define VAL_LIMITED P(3)
#define VAL_LIMIT   P(4)

// RecordContents
#define REC_SIZE     P(0)
#define REC_MAX      P(1)
#define REC_CURRENT  P(2)
#define REC_COMPLETE P(3)
#define REC_RECORDS  C(4)

// TransactionMacContents
#define TMAC_COUNTER     P(0)
#define TMAC_VALUE       P(1)
#define TMAC_KEY_TYPE    P(2)
#define TMAC_KEY_VERSION P(3)
#define TMAC_KEY         P(4)
#define TMAC_READER_ID   P(5)

static bool file_is_data(uint8_t type) {
    return type == FILE_TYPE_STANDARD || type == FILE_TYPE_BACKUP;
}

#if DFC_ENABLE_DER_ENCODER

static bool file_is_record(uint8_t type) {
    return type == FILE_TYPE_LINEAR || type == FILE_TYPE_CYCLIC;
}

typedef struct {
    const DfcCredential* c;
    const DfcApplication* app;
    const DfcFile* file;
    size_t owner;
} Ctx;

static void body_key(DfcTlvWriter* w, const void* p) {
    const Ctx* x = p;
    const DfcCredential* c = x->c;
    const DfcApplication* app = x->app;
    size_t slot = x->owner;
    const uint8_t* value = dfc_credential_key_const(c, app, slot);
    uint8_t version = app ? app->key_versions[slot] : c->picc_key_versions[slot];
    size_t key_len = app ? app->key_len : c->picc_key_len;
    // Section 1.4 fixes the stored length by key type; 8-octet DES is stored as
    // 16, which is what the model already holds.
    key_len = dfc_credential_stored_key_length(key_len);
    if(!value) {
        w->overflow = true;
        return;
    }
    dfc_tlv_put_int(w, KEY_SLOT, (int64_t)slot);
    dfc_tlv_put(w, KEY_VALUE, value, key_len);
    dfc_tlv_put(w, KEY_VERSION, &version, 1);
}

static void body_data_contents(DfcTlvWriter* w, const void* p) {
    const Ctx* x = p;
    const DfcFile* f = x->file;
    const uint8_t* known = dfc_file_data_const(x->c, f);
    uint32_t declared_size;
    if(!dfc_file_get_declared_size(f, &declared_size)) {
        w->overflow = true;
        return;
    }
    dfc_tlv_put_int(w, DATA_SIZE, (int64_t)declared_size);
    if(known && f->data_len > 0) dfc_tlv_put(w, DATA_KNOWN, known, f->data_len);
    dfc_tlv_put_bool(w, DATA_COMPLETE, f->contents_complete);
}

static void body_value_contents(DfcTlvWriter* w, const void* p) {
    const DfcFile* f = ((const Ctx*)p)->file;
    dfc_tlv_put_int(w, VAL_LOWER, f->state.value.lower_limit);
    dfc_tlv_put_int(w, VAL_UPPER, f->state.value.upper_limit);
    dfc_tlv_put_int(w, VAL_CURRENT, f->state.value.current);
    dfc_tlv_put(w, VAL_LIMITED, &f->state.value.limited_credit, 1);
    if(f->state.value.limited_credit_value != 0)
        dfc_tlv_put_int(w, VAL_LIMIT, f->state.value.limited_credit_value);
}

static void body_records(DfcTlvWriter* w, const void* p) {
    const Ctx* x = p;
    const DfcFile* f = x->file;
    const uint8_t* known = dfc_file_data_const(x->c, f);
    size_t count = f->state.record.size ? f->data_len / f->state.record.size : 0;
    if(count > f->state.record.count) count = f->state.record.count;
    for(size_t i = 0; i < count; i++) {
        dfc_tlv_put(w, TAG_OCTETS, known + i * f->state.record.size, f->state.record.size);
    }
}

static void body_record_contents(DfcTlvWriter* w, const void* p) {
    const Ctx* x = p;
    const DfcFile* f = x->file;
    dfc_tlv_put_int(w, REC_SIZE, (int64_t)f->state.record.size);
    dfc_tlv_put_int(w, REC_MAX, (int64_t)f->state.record.max_records);
    dfc_tlv_put_int(w, REC_CURRENT, (int64_t)f->state.record.count);
    dfc_tlv_put_bool(w, REC_COMPLETE, f->contents_complete);
    dfc_tlv_put_constructed(w, REC_RECORDS, body_records, x);
}

#if DFC_ENABLE_TRANSACTION_MAC
static void body_transaction_mac_contents(DfcTlvWriter* w, const void* p) {
    const DfcFile* f = ((const Ctx*)p)->file;
    dfc_tlv_put_int(w, TMAC_COUNTER, (int64_t)f->state.transaction_mac.counter);
    dfc_tlv_put(w, TMAC_VALUE, f->state.transaction_mac.mac, sizeof(f->state.transaction_mac.mac));
    dfc_tlv_put(w, TMAC_KEY_TYPE, &f->state.transaction_mac.key_type, 1);
    dfc_tlv_put(w, TMAC_KEY_VERSION, &f->state.transaction_mac.key_version, 1);
    dfc_tlv_put(w, TMAC_KEY, f->state.transaction_mac.key, sizeof(f->state.transaction_mac.key));
    dfc_tlv_put(
        w,
        TMAC_READER_ID,
        f->state.transaction_mac.previous_reader_id,
        sizeof(f->state.transaction_mac.previous_reader_id));
}
#endif

#if DFC_ENABLE_SDM
static void body_sdm(DfcTlvWriter* w, const void* p) {
    const DfcFile* f = ((const Ctx*)p)->file;
    uint8_t rights[2] = {
        (uint8_t)(f->state.data.sdm.access_rights >> 8),
        (uint8_t)(f->state.data.sdm.access_rights & 0xFF)};
    dfc_tlv_put(w, SDM_OPTIONS, &f->state.data.sdm.options, 1);
    dfc_tlv_put(w, SDM_RIGHTS, rights, 2);
    if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagUidOffset))
        dfc_tlv_put_int(w, SDM_UID_OFF, (int64_t)f->state.data.sdm.uid_offset);
    if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagCounterOffset))
        dfc_tlv_put_int(w, SDM_COUNTER_OFF, (int64_t)f->state.data.sdm.counter_offset);
    if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagPiccDataOffset))
        dfc_tlv_put_int(w, SDM_PICC_OFF, (int64_t)f->state.data.sdm.picc_data_offset);
    if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagMacInputOffset))
        dfc_tlv_put_int(w, SDM_MAC_IN_OFF, (int64_t)f->state.data.sdm.mac_input_offset);
    if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagMacOffset))
        dfc_tlv_put_int(w, SDM_MAC_OFF, (int64_t)f->state.data.sdm.mac_offset);
    if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagEncryptedFile)) {
        dfc_tlv_put_int(w, SDM_ENC_OFF, (int64_t)f->state.data.sdm.encrypted_file_offset);
        dfc_tlv_put_int(w, SDM_ENC_LEN, (int64_t)f->state.data.sdm.encrypted_file_length);
    }
    if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagCounterLimit))
        dfc_tlv_put_int(w, SDM_LIMIT, (int64_t)f->state.data.sdm.counter_limit);
    dfc_tlv_put_int(w, SDM_READ_COUNTER, (int64_t)f->state.data.sdm_read_counter);
}
#endif

static void body_file(DfcTlvWriter* w, const void* p) {
    const Ctx* x = p;
    const DfcFile* f = x->file;
    uint8_t rights[2] = {(uint8_t)(f->access_rights >> 8), (uint8_t)(f->access_rights & 0xFF)};
    dfc_tlv_put_int(w, FILE_NUMBER, f->number);
    dfc_tlv_put_int(w, FILE_TYPE, f->type);
    dfc_tlv_put(w, FILE_COMM, &f->comm_settings, 1);
    dfc_tlv_put(w, FILE_RIGHTS, rights, 2);
    if(f->has_iso_file_id) {
        uint8_t fid[2] = {(uint8_t)(f->iso_file_id >> 8), (uint8_t)(f->iso_file_id & 0xFF)};
        dfc_tlv_put(w, FILE_ISO_FID, fid, 2);
    }
    if(file_is_data(f->type)) {
        dfc_tlv_put_constructed(w, FILE_DATA, body_data_contents, x);
    } else if(f->type == FILE_TYPE_VALUE) {
        dfc_tlv_put_constructed(w, FILE_VALUE, body_value_contents, x);
    } else if(file_is_record(f->type)) {
        dfc_tlv_put_constructed(w, FILE_RECORD, body_record_contents, x);
#if DFC_ENABLE_TRANSACTION_MAC
    } else if(f->type == FILE_TYPE_TMAC) {
        dfc_tlv_put_constructed(w, FILE_TMAC, body_transaction_mac_contents, x);
#endif
    } else {
        // A type with no Contents alternative cannot be encoded.
        w->overflow = true;
    }
#if DFC_ENABLE_SDM
    if(dfc_file_sdm_flag_is_set(f, DfcSdmFlagEnabled))
        dfc_tlv_put_constructed(w, FILE_SDM, body_sdm, x);
#endif
    if(f->additional_access_rights_count > 0) {
        uint8_t additional[DFC_MAX_ADDITIONAL_ACCESS_RIGHTS * 2];
        for(size_t i = 0; i < f->additional_access_rights_count; i++) {
            additional[i * 2] = (uint8_t)(f->additional_access_rights[i] >> 8);
            additional[i * 2 + 1] = (uint8_t)f->additional_access_rights[i];
        }
        dfc_tlv_put(w, FILE_ADDITIONAL_RIGHTS, additional, f->additional_access_rights_count * 2);
    }
}

static void body_files(DfcTlvWriter* w, const void* p) {
    const Ctx* x = p;
    for(size_t i = 0; i < x->c->num_files; i++) {
        const DfcFile* f = &x->c->files[i];
        if(f->app_index != x->owner) continue;
        Ctx inner = {x->c, x->app, f, x->owner};
        dfc_tlv_put_constructed(w, TAG_SEQUENCE, body_file, &inner);
    }
}

static void body_keys(DfcTlvWriter* w, const void* p) {
    const Ctx* x = p;
    size_t n = x->app ? x->app->num_keys : x->c->picc_num_keys;
    for(size_t slot = 0; slot < n; slot++) {
        Ctx inner = {x->c, x->app, NULL, slot};
        dfc_tlv_put_constructed(w, TAG_SEQUENCE, body_key, &inner);
    }
}

static void body_card(DfcTlvWriter* w, const void* p) {
    const DfcCredential* c = ((const Ctx*)p)->c;
    dfc_tlv_put_int(w, CARD_GENERATION, (int64_t)c->card.generation);
    dfc_tlv_put_int(w, CARD_STORAGE, (int64_t)c->card.storage);
    dfc_tlv_put(w, CARD_UID, c->uid, c->uid_len);
    dfc_tlv_put_int(w, CARD_PROVENANCE, (int64_t)c->card.uid_provenance);
#if DFC_ENABLE_STATIC_SIGNATURE
    if(c->picc_has_static_signature) {
        dfc_tlv_put(w, CARD_SIGNATURE, c->picc_static_signature, sizeof(c->picc_static_signature));
    }
#endif
    if(c->card.has_hardware_version) {
        dfc_tlv_put(
            w, CARD_HARDWARE_VERSION, c->card.hardware_version, sizeof(c->card.hardware_version));
    }
    if(c->card.has_software_version) {
        dfc_tlv_put(
            w, CARD_SOFTWARE_VERSION, c->card.software_version, sizeof(c->card.software_version));
    }
    if(c->card.nonvolatile_memory_high_water != 0)
        dfc_tlv_put_int(w, CARD_NONVOLATILE_HIGH_WATER, c->card.nonvolatile_memory_high_water);
    if(c->card.ev2_nonfirst_resets_command_counter)
        dfc_tlv_put_bool(w, CARD_EV2_NONFIRST_RESETS_COUNTER, true);
    if(c->card.has_production_data)
        dfc_tlv_put(
            w, CARD_PRODUCTION_DATA, c->card.production_data, sizeof(c->card.production_data));
}

#if DFC_ENABLE_PROXIMITY_CHECK
static void body_proximity(DfcTlvWriter* w, const void* p) {
    const DfcCredential* c = ((const Ctx*)p)->c;
    dfc_tlv_put(w, PROX_KEY, c->picc_proximity_key, sizeof(c->picc_proximity_key));
    dfc_tlv_put(w, PROX_OPTION, &c->picc_proximity_option, 1);
    dfc_tlv_put_int(w, PROX_PUBLISHED, (int64_t)c->picc_proximity_published_response_time);
    if(c->picc_has_proximity_bitrate) dfc_tlv_put(w, PROX_BITRATE, &c->picc_proximity_bitrate, 1);
}
#endif

#if DFC_ENABLE_VIRTUAL_CARD
static void body_virtual_card(DfcTlvWriter* w, const void* p) {
    const DfcCredential* c = ((const Ctx*)p)->c;
    dfc_tlv_put(
        w, VC_INSTALL_ID, c->virtual_card_installation_id, c->virtual_card_installation_id_len);
    dfc_tlv_put(w, VC_INFO, &c->virtual_card_information, 1);
    dfc_tlv_put(w, VC_CAPS, c->virtual_card_capabilities, sizeof(c->virtual_card_capabilities));
    dfc_tlv_put(w, VC_UID, c->virtual_card_uid, c->virtual_card_uid_len);
    dfc_tlv_put(
        w, VC_MAC_KEY, c->virtual_card_select_mac_key, sizeof(c->virtual_card_select_mac_key));
    dfc_tlv_put(
        w,
        VC_ENC_KEY,
        c->virtual_card_select_encryption_key,
        sizeof(c->virtual_card_select_encryption_key));
    // Both flags are required, so FALSE is encoded rather than omitted.
    dfc_tlv_put_bool(w, VC_AUTH_REQ, c->virtual_card_authentication_mandatory);
    dfc_tlv_put_bool(w, VC_PROX_REQ, c->virtual_card_proximity_mandatory);
}
#endif

#if DFC_ENABLE_DELEGATED_APPLICATIONS
static void body_dam(DfcTlvWriter* w, const void* p) {
    const DfcCredential* c = ((const Ctx*)p)->c;
    dfc_tlv_put(w, DAM_AUTH, c->picc_dam_auth_key, sizeof(c->picc_dam_auth_key));
    dfc_tlv_put(w, DAM_MAC, c->picc_dam_mac_key, sizeof(c->picc_dam_mac_key));
    dfc_tlv_put(w, DAM_ENC, c->picc_dam_encryption_key, sizeof(c->picc_dam_encryption_key));
}
#endif

static void body_picc(DfcTlvWriter* w, const void* p) {
    const Ctx* x = p;
    const DfcCredential* c = x->c;
    dfc_tlv_put(w, PICC_KS1, &c->picc_key_settings_1, 1);
    dfc_tlv_put(w, PICC_KS2, &c->picc_key_settings_2, 1);
    dfc_tlv_put_int(w, PICC_AUTH, dfc_credential_picc_auth_commands(c));
    // DEFAULT FALSE: emit only when true (section 2.2.4 rule 14).
    if(c->picc_random_id) dfc_tlv_put_bool(w, PICC_RANDOM_ID, true);
    if(c->picc_format_disabled) dfc_tlv_put_bool(w, PICC_FORMAT_DIS, true);
    if(c->picc_ats_len > 0) dfc_tlv_put(w, PICC_ATS, c->picc_ats, c->picc_ats_len);
    if(c->picc_has_sak) dfc_tlv_put(w, PICC_SAK, &c->picc_sak, 1);
    if(c->picc_has_atqa) dfc_tlv_put(w, PICC_ATQA, c->picc_atqa, 2);
    if(c->picc_has_sm_disable) dfc_tlv_put(w, PICC_SM_DISABLE, &c->picc_sm_disable, 1);
    Ctx keys = {c, NULL, NULL, 0};
    dfc_tlv_put_constructed(w, PICC_KEYS, body_keys, &keys);
    Ctx files = {c, NULL, NULL, DFC_FILE_OWNER_PICC};
    dfc_tlv_put_constructed(w, PICC_FILES, body_files, &files);
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    if(c->picc_has_ev2_capabilities) {
        dfc_tlv_put(w, PICC_EV2_CAPS, c->picc_ev2_capabilities, sizeof(c->picc_ev2_capabilities));
    }
#endif
#if DFC_ENABLE_PROXIMITY_CHECK
    if(c->picc_has_proximity_key) dfc_tlv_put_constructed(w, PICC_PROXIMITY, body_proximity, x);
#endif
#if DFC_ENABLE_VIRTUAL_CARD
    if(c->virtual_card_configured) dfc_tlv_put_constructed(w, PICC_VCARD, body_virtual_card, x);
#endif
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    if(c->picc_has_dam_keys) dfc_tlv_put_constructed(w, PICC_DAM, body_dam, x);
#endif
    if(c->picc_has_preferred_auth_command) {
        dfc_tlv_put_int(w, PICC_PREFERRED_AUTH, c->picc_preferred_auth_command);
    }
    if(c->picc_random_id_legacy) dfc_tlv_put_bool(w, PICC_RANDOM_ID_LEGACY, true);
    if(dfc_credential_has_default_key(c))
        dfc_tlv_put(w, PICC_DEFAULT_KEY, c->picc_default_key, sizeof(c->picc_default_key));
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    if(c->picc_card_keys_set) {
        uint8_t state[DFC_CARD_KEY_STATE_LENGTH];
        dfc_credential_card_key_state(c, state);
        dfc_tlv_put(w, PICC_CARD_KEYS, state, sizeof(state));
        dfc_secure_wipe(state, sizeof(state));
    }
#endif
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    if(c->picc_delegated_slot_count)
        dfc_tlv_put(
            w,
            PICC_DELEGATED_SLOTS,
            c->picc_delegated_slots[0],
            (size_t)c->picc_delegated_slot_count * DFC_DELEGATED_SLOT_LENGTH);
#endif
#if DFC_ENABLE_VIRTUAL_CARD
    // An installed virtual card has the flag in its own body.
    if(c->virtual_card_proximity_mandatory && !c->virtual_card_configured)
        dfc_tlv_put_bool(w, PICC_PROXIMITY_REQ, true);
#endif
}

#if DFC_ENABLE_KEY_SETS
// A key set and the slot inside it. The writer needs both indices at once, which
// the shared Ctx cannot carry.
typedef struct {
    const DfcCredential* c;
    const DfcApplication* app;
    size_t set;
    size_t slot;
} KeySetCtx;

static void body_key_set_key(DfcTlvWriter* w, const void* p) {
    const KeySetCtx* k = p;
    const uint8_t* value = dfc_credential_key_in_set_const(k->c, k->app, k->set, k->slot);
    if(!value) {
        w->overflow = true;
        return;
    }
    // Set zero keeps its versions in the ordinary list; later sets follow it.
    const uint8_t* version_ptr =
        dfc_credential_key_version_in_set_const(k->c, k->app, k->set, k->slot);
    const uint8_t* type = dfc_credential_key_set_type_const(k->c, k->app, k->set);
    if(!version_ptr || !type) {
        w->overflow = true;
        return;
    }
    uint8_t version = *version_ptr;
    dfc_tlv_put_int(w, KEY_SLOT, (int64_t)k->slot);
    size_t key_len = dfc_key_set_type_length(*type);
    dfc_tlv_put(w, KEY_VALUE, value, key_len);
    dfc_tlv_put(w, KEY_VERSION, &version, 1);
}

static void body_key_set_keys(DfcTlvWriter* w, const void* p) {
    const KeySetCtx* k = p;
    for(size_t slot = 0; slot < k->app->num_keys; slot++) {
        KeySetCtx inner = {k->c, k->app, k->set, slot};
        dfc_tlv_put_constructed(w, TAG_SEQUENCE, body_key_set_key, &inner);
    }
}

static void body_key_set(DfcTlvWriter* w, const void* p) {
    const KeySetCtx* k = p;
    const DfcApplication* a = k->app;
    const uint8_t* version = dfc_credential_key_set_version_const(k->c, a, k->set);
    const uint8_t* type = dfc_credential_key_set_type_const(k->c, a, k->set);
    if(!version || !type) {
        w->overflow = true;
        return;
    }
    dfc_tlv_put_int(w, SET_NUMBER, (int64_t)k->set);
    dfc_tlv_put(w, SET_VERSION, version, 1);
    dfc_tlv_put_int(w, SET_TYPE, (int64_t)*type);
    // Required, so FALSE is encoded rather than omitted.
    dfc_tlv_put_bool(w, SET_INITIALIZED, dfc_credential_key_set_is_initialized(k->c, a, k->set));
    dfc_tlv_put_constructed(w, SET_KEYS, body_key_set_keys, k);
}

static void body_key_set_list(DfcTlvWriter* w, const void* p) {
    const Ctx* x = p;
    for(size_t set = 0; set < x->app->num_key_sets; set++) {
        KeySetCtx inner = {x->c, x->app, set, 0};
        dfc_tlv_put_constructed(w, TAG_SEQUENCE, body_key_set, &inner);
    }
}

static void body_key_sets(DfcTlvWriter* w, const void* p) {
    const Ctx* x = p;
    const DfcApplication* a = x->app;
    dfc_tlv_put_int(w, KS_KEY_COUNT, (int64_t)a->num_keys);
    dfc_tlv_put_int(w, KS_MAX_SIZE, (int64_t)a->max_key_size);
    dfc_tlv_put(w, KS_SETTINGS, &a->key_set_settings, 1);
    dfc_tlv_put_constructed(w, KS_SETS, body_key_set_list, x);
}
#endif

#if DFC_ENABLE_DELEGATED_APPLICATIONS
static void body_delegated(DfcTlvWriter* w, const void* p) {
    const DfcApplication* a = ((const Ctx*)p)->app;
    dfc_tlv_put_int(w, DEL_SLOT, (int64_t)a->delegated_slot_number);
    dfc_tlv_put(w, DEL_VERSION, &a->delegated_slot_version, 1);
    dfc_tlv_put_int(w, DEL_QUOTA, (int64_t)a->delegated_quota_limit);
    dfc_tlv_put_int(w, DEL_FREE, (int64_t)a->delegated_free_blocks);
    if(a->delegated_format_disabled) dfc_tlv_put_bool(w, DEL_FORMAT_DISABLED, true);
}
#endif

static void body_app(DfcTlvWriter* w, const void* p) {
    const Ctx* x = p;
    const DfcApplication* a = x->app;
    dfc_tlv_put(w, APP_AID, a->aid, 3);
    if(a->has_iso_file_id) {
        uint8_t fid[2] = {(uint8_t)(a->iso_file_id >> 8), (uint8_t)(a->iso_file_id & 0xFF)};
        dfc_tlv_put(w, APP_ISO_FID, fid, 2);
    }
    if(a->iso_aid_len > 0) dfc_tlv_put(w, APP_DF_NAME, a->iso_aid, a->iso_aid_len);
    dfc_tlv_put(w, APP_KS1, &a->key_settings_1, 1);
    dfc_tlv_put(w, APP_KS2, &a->key_settings_2, 1);
    dfc_tlv_put_int(w, APP_AUTH, dfc_credential_app_auth_commands(x->c, a));
#if DFC_ENABLE_KEY_SETS
    // Exactly one key storage alternative is encoded.
    if(a->num_key_sets < DFC_KEY_SET_MINIMUM_COUNT)
        dfc_tlv_put_constructed(w, APP_KEYS, body_keys, x);
#else
    dfc_tlv_put_constructed(w, APP_KEYS, body_keys, x);
#endif
    dfc_tlv_put_constructed(w, APP_FILES, body_files, x);
#if DFC_ENABLE_KEY_SETS
    if(a->num_key_sets >= DFC_KEY_SET_MINIMUM_COUNT) {
        dfc_tlv_put_constructed(w, APP_KEY_SETS, body_key_sets, x);
    }
#endif
#if DFC_ENABLE_APPLICATION_CAPABILITY_DATA
    if(a->has_capability_data) {
        dfc_tlv_put(w, APP_CAPABILITY, a->capability_data, sizeof(a->capability_data));
    }
#endif
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    if(a->delegated) dfc_tlv_put_constructed(w, APP_DELEGATED, body_delegated, x);
#endif
    if(a->has_sm_disable) dfc_tlv_put(w, APP_SM_DISABLE, &a->sm_disable, 1);
    if(a->has_preferred_auth_command) {
        dfc_tlv_put_int(w, APP_PREFERRED_AUTH, a->preferred_auth_command);
    }
    if(a->delete_with_app_master) dfc_tlv_put_bool(w, APP_DELETE_APPMASTER, true);
}

static void body_apps(DfcTlvWriter* w, const void* p) {
    const Ctx* x = p;
    for(size_t i = 0; i < x->c->num_apps; i++) {
        Ctx inner = {x->c, &x->c->apps[i], NULL, i};
        dfc_tlv_put_constructed(w, TAG_SEQUENCE, body_app, &inner);
    }
}

static void body_credential(DfcTlvWriter* w, const void* p) {
    const Ctx* x = p;
    dfc_tlv_put_int(w, CRED_VERSION, DFC_FORMAT_VERSION);
    dfc_tlv_put_constructed(w, CRED_CARD, body_card, x);
    dfc_tlv_put_constructed(w, CRED_PICC, body_picc, x);
    dfc_tlv_put_constructed(w, CRED_APPS, body_apps, x);
#if DFC_EXTENSION_CAPACITY > 0
    dfc_tlv_put_raw(w, x->c->extensions.data, x->c->extensions.length);
#endif
}

#endif // DFC_ENABLE_DER_ENCODER

#endif // DFC_ENABLE_BINARY_CODEC

#if DFC_ENABLE_BINARY_CODEC

DfcDerStatus dfc_der_validate_model(const DfcCredential* credential) {
    return dfc_credential_validate_model(credential);
}

#if DFC_ENABLE_DER_ENCODER

DfcDerStatus dfc_der_encoded_size(const DfcCredential* credential, size_t* len) {
    if(!credential || !len) return DfcDerMalformed;
    DfcDerStatus st = dfc_credential_validate_model(credential);
    if(st != DfcDerOk) return st;
    if(!dfc_extensions_can_be_written(&credential->extensions)) return DfcDerCapacity;
    Ctx ctx = {credential, NULL, NULL, 0};
    DfcTlvWriter probe = {NULL, 0, 0, false};
    DfcTlvWriter outer = {NULL, 0, 0, false};
    body_credential(&probe, &ctx);
    if(probe.overflow) return DfcDerMalformed;
    dfc_tlv_put_byte(&outer, TAG_CREDENTIAL);
    dfc_tlv_put_length(&outer, probe.len);
    if(outer.overflow) return DfcDerCapacity;
    size_t total = outer.len + probe.len;
    if(total > DFC_DER_MAX_SIZE) return DfcDerMalformed;
    *len = total;
    return DfcDerOk;
}

DfcDerStatus
    dfc_der_encode(const DfcCredential* credential, uint8_t* out, size_t cap, size_t* len) {
    if(!credential || !out || !len) return DfcDerMalformed;
    size_t needed = 0;
    DfcDerStatus st = dfc_der_encoded_size(credential, &needed);
    if(st != DfcDerOk) return st;
    if(needed > cap) return DfcDerCapacity;

    Ctx ctx = {credential, NULL, NULL, 0};
    DfcTlvWriter w = {out, cap, 0, false};
    dfc_tlv_put_constructed(&w, TAG_CREDENTIAL, body_credential, &ctx);
    if(w.overflow) return DfcDerCapacity;
    *len = w.len;
    return DfcDerOk;
}

#endif // DFC_ENABLE_DER_ENCODER

#if DFC_ENABLE_DER_DECODER

static uint8_t auth_command_for(uint64_t code) {
    if(code == 2) return DFC_CMD_AUTHENTICATE_AES;
    if(code == 1) return DFC_CMD_AUTHENTICATE_ISO;
    return DFC_CMD_AUTHENTICATE_LEGACY;
}

// `app` selects an application, NULL the PICC record. The pool slice has to be
// reserved before any key is copied into it, so the sequences are counted first
// and only then decoded.
#if DFC_ENABLE_SDM
// Reads one optional SDM offset. Returns false when the value is malformed.
static bool sdm_offset(const DfcTlvFields* f, uint8_t tag, bool* present, uint32_t* out) {
    const uint8_t* found = dfc_tlv_find(f, tag);
    if(!found) {
        *present = false;
        return true;
    }
    uint64_t value;
    if(!dfc_tlv_get_uint(found, U24_MAX, &value)) return false;
    *present = true;
    *out = (uint32_t)value;
    return true;
}

static DfcDerStatus decode_sdm(DfcFile* file, DfcTlvSlice body) {
    static const uint8_t order[] = {
        SDM_OPTIONS,
        SDM_RIGHTS,
        SDM_UID_OFF,
        SDM_COUNTER_OFF,
        SDM_PICC_OFF,
        SDM_MAC_IN_OFF,
        SDM_MAC_OFF,
        SDM_ENC_OFF,
        SDM_ENC_LEN,
        SDM_LIMIT,
        SDM_READ_COUNTER};
    DfcTlvFields f;
    if(!dfc_tlv_fields(body, order, DFC_TLV_ORDER_LENGTH(order), &f)) return DfcDerMalformed;
    if(!dfc_tlv_get_octets(dfc_tlv_find(&f, SDM_OPTIONS), 1, &file->state.data.sdm.options))
        return DfcDerMalformed;
    uint8_t rights[2];
    if(!dfc_tlv_get_octets(dfc_tlv_find(&f, SDM_RIGHTS), 2, rights)) return DfcDerMalformed;
    file->state.data.sdm.access_rights = (uint16_t)((rights[0] << 8) | rights[1]);
    bool has_uid = false;
    bool has_counter = false;
    bool has_picc = false;
    bool has_mac_input = false;
    bool has_mac = false;
    bool has_encrypted = false;
    if(!sdm_offset(&f, SDM_UID_OFF, &has_uid, &file->state.data.sdm.uid_offset) ||
       !sdm_offset(&f, SDM_COUNTER_OFF, &has_counter, &file->state.data.sdm.counter_offset) ||
       !sdm_offset(&f, SDM_PICC_OFF, &has_picc, &file->state.data.sdm.picc_data_offset) ||
       !sdm_offset(&f, SDM_MAC_IN_OFF, &has_mac_input, &file->state.data.sdm.mac_input_offset) ||
       !sdm_offset(&f, SDM_MAC_OFF, &has_mac, &file->state.data.sdm.mac_offset) ||
       !sdm_offset(&f, SDM_ENC_OFF, &has_encrypted, &file->state.data.sdm.encrypted_file_offset)) {
        return DfcDerMalformed;
    }
    dfc_file_sdm_flag_set(file, DfcSdmFlagUidOffset, has_uid);
    dfc_file_sdm_flag_set(file, DfcSdmFlagCounterOffset, has_counter);
    dfc_file_sdm_flag_set(file, DfcSdmFlagPiccDataOffset, has_picc);
    dfc_file_sdm_flag_set(file, DfcSdmFlagMacInputOffset, has_mac_input);
    dfc_file_sdm_flag_set(file, DfcSdmFlagMacOffset, has_mac);
    dfc_file_sdm_flag_set(file, DfcSdmFlagEncryptedFile, has_encrypted);
    const uint8_t* enc_len = dfc_tlv_find(&f, SDM_ENC_LEN);
    // The encrypted offset and its length occur together.
    if((enc_len != NULL) != has_encrypted) return DfcDerMalformed;
    if(enc_len) {
        uint64_t value;
        if(!dfc_tlv_get_uint(enc_len, U24_MAX, &value)) return DfcDerMalformed;
        file->state.data.sdm.encrypted_file_length = (uint32_t)value;
    }
    bool has_limit = false;
    if(!sdm_offset(&f, SDM_LIMIT, &has_limit, &file->state.data.sdm.counter_limit)) {
        return DfcDerMalformed;
    }
    dfc_file_sdm_flag_set(file, DfcSdmFlagCounterLimit, has_limit);
    uint64_t counter;
    if(!dfc_tlv_get_uint(dfc_tlv_find(&f, SDM_READ_COUNTER), U24_MAX, &counter))
        return DfcDerMalformed;
    file->state.data.sdm_read_counter = (uint32_t)counter;
    dfc_file_sdm_flag_set(file, DfcSdmFlagEnabled, true);
    return DfcDerOk;
}
#endif

#if DFC_ENABLE_KEY_SETS
// Returns the stored key length that a key-set type requires.
static DfcDerStatus decode_key_sets(DfcCredential* c, DfcApplication* app, DfcTlvSlice body) {
    static const uint8_t order[] = {KS_KEY_COUNT, KS_MAX_SIZE, KS_SETTINGS, KS_SETS};
    static const uint8_t sorder[] = {SET_NUMBER, SET_VERSION, SET_TYPE, SET_INITIALIZED, SET_KEYS};
    static const uint8_t korder[] = {KEY_SLOT, KEY_VALUE, KEY_VERSION};
    DfcTlvFields f;
    if(!dfc_tlv_fields(body, order, DFC_TLV_ORDER_LENGTH(order), &f)) return DfcDerMalformed;
    uint64_t key_count, max_size;
    if(!dfc_tlv_get_uint(dfc_tlv_find(&f, KS_KEY_COUNT), DFC_MAX_KEYS, &key_count) ||
       key_count == 0) {
        return DfcDerMalformed;
    }
    if(!dfc_tlv_get_uint(dfc_tlv_find(&f, KS_MAX_SIZE), 24, &max_size)) return DfcDerMalformed;
    if(max_size != 16 && max_size != 24) return DfcDerMalformed;
    uint8_t settings;
    if(!dfc_tlv_get_octets(dfc_tlv_find(&f, KS_SETTINGS), 1, &settings)) return DfcDerMalformed;
    const uint8_t* sets = dfc_tlv_find(&f, KS_SETS);
    if(!sets) return DfcDerMalformed;

    DfcTlvSlice probe = dfc_tlv_body(sets);
    DfcTlv skip;
    size_t count = 0;
    while(probe.len > 0) {
        if(!dfc_tlv_next(&probe, &skip)) return DfcDerMalformed;
        if(skip.tag != TAG_SEQUENCE) return DfcDerMalformed;
        count++;
    }
    if(count < DFC_KEY_SET_MINIMUM_COUNT) return DfcDerMalformed;
    if(count > DFC_MAX_KEY_SETS) return DfcDerCapacity;
    if(!dfc_credential_key_sets_resize(c, app, count, key_count, app->key_len, max_size)) {
        return DfcDerCapacity;
    }
    app->key_set_settings = settings;

    DfcTlvSlice walk = dfc_tlv_body(sets);
    size_t index = 0;
    DfcTlv item;
    while(walk.len > 0) {
        if(!dfc_tlv_next(&walk, &item)) return DfcDerMalformed;
        DfcTlvFields sf;
        if(!dfc_tlv_fields(item.body, sorder, DFC_TLV_ORDER_LENGTH(sorder), &sf))
            return DfcDerMalformed;
        uint64_t number, type;
        if(!dfc_tlv_get_uint(dfc_tlv_find(&sf, SET_NUMBER), DFC_MAX_KEY_SETS - 1, &number))
            return DfcDerMalformed;
        if(number != index) return DfcDerMalformed; // contiguous from zero
        if(!dfc_tlv_get_uint(dfc_tlv_find(&sf, SET_TYPE), 0xFF, &type)) return DfcDerMalformed;
        if(type > DFC_KEY_SET_TYPE_AES) return DfcDerMalformed;
        size_t required = dfc_key_set_type_length((uint8_t)type);
        if(required > max_size) return DfcDerMalformed;
        uint8_t* set_version = dfc_credential_key_set_version(c, app, index);
        uint8_t* set_type = dfc_credential_key_set_type(c, app, index);
        if(!set_version || !set_type ||
           !dfc_tlv_get_octets(dfc_tlv_find(&sf, SET_VERSION), 1, set_version)) {
            return DfcDerMalformed;
        }
        *set_type = (uint8_t)type;
        // Required, so an absent flag is malformed.
        bool initialized;
        if(!dfc_tlv_get_bool(dfc_tlv_find(&sf, SET_INITIALIZED), &initialized) ||
           !dfc_credential_key_set_set_initialized(c, app, index, initialized)) {
            return DfcDerMalformed;
        }
        const uint8_t* keys = dfc_tlv_find(&sf, SET_KEYS);
        if(!keys) return DfcDerMalformed;
        DfcTlvSlice kwalk = dfc_tlv_body(keys);
        size_t slot = 0;
        DfcTlv kitem;
        while(kwalk.len > 0) {
            if(!dfc_tlv_next(&kwalk, &kitem)) return DfcDerMalformed;
            if(kitem.tag != TAG_SEQUENCE) return DfcDerMalformed;
            if(slot >= key_count) return DfcDerMalformed;
            DfcTlvFields kf;
            if(!dfc_tlv_fields(kitem.body, korder, DFC_TLV_ORDER_LENGTH(korder), &kf))
                return DfcDerMalformed;
            uint64_t number_slot;
            if(!dfc_tlv_get_uint(dfc_tlv_find(&kf, KEY_SLOT), DFC_MAX_KEYS - 1, &number_slot)) {
                return DfcDerMalformed;
            }
            if(number_slot != slot) return DfcDerMalformed;
            const uint8_t* value = dfc_tlv_find(&kf, KEY_VALUE);
            if(!value) return DfcDerMalformed;
            DfcTlvSlice value_body = dfc_tlv_body(value);
            if(value_body.len != required) return DfcDerMalformed;
            uint8_t* version = dfc_credential_key_version_in_set(c, app, index, slot);
            if(!version ||
               !dfc_credential_set_key_in_set(c, app, index, slot, value_body.p, value_body.len))
                return DfcDerCapacity;
            if(!dfc_tlv_get_octets(dfc_tlv_find(&kf, KEY_VERSION), 1, version))
                return DfcDerMalformed;
            slot++;
        }
        index++;
    }
    if(!dfc_credential_key_set_is_initialized(c, app, 0)) return DfcDerMalformed;
    return DfcDerOk;
}
#endif

#if DFC_ENABLE_DELEGATED_APPLICATIONS
static DfcDerStatus decode_delegated(DfcApplication* app, DfcTlvSlice body, unsigned version) {
    static const uint8_t order[] = {
        DEL_SLOT, DEL_VERSION, DEL_QUOTA, DEL_FREE, DEL_FORMAT_DISABLED};
    DfcTlvFields f;
    if(!dfc_tlv_fields(body, order, DFC_TLV_ORDER_LENGTH(order), &f)) return DfcDerMalformed;
    uint64_t slot, quota, free_blocks;
    if(!dfc_tlv_get_uint(dfc_tlv_find(&f, DEL_SLOT), 0xFFFFu, &slot)) return DfcDerMalformed;
    if(!dfc_tlv_get_octets(dfc_tlv_find(&f, DEL_VERSION), 1, &app->delegated_slot_version))
        return DfcDerMalformed;
    if(!dfc_tlv_get_uint(dfc_tlv_find(&f, DEL_QUOTA), 0xFFFFu, &quota)) return DfcDerMalformed;
    if(!dfc_tlv_get_uint(dfc_tlv_find(&f, DEL_FREE), 0xFFFFu, &free_blocks))
        return DfcDerMalformed;
    if(free_blocks > quota) return DfcDerMalformed;
    app->delegated_slot_number = (uint16_t)slot;
    app->delegated_quota_limit = (uint16_t)quota;
    app->delegated_free_blocks = (uint16_t)free_blocks;
    if(version < 6 && dfc_tlv_find(&f, DEL_FORMAT_DISABLED)) return DfcDerMalformed;
    if(!dfc_tlv_get_default_false(&f, DEL_FORMAT_DISABLED, &app->delegated_format_disabled)) {
        return DfcDerMalformed;
    }
    app->delegated = true;
    return DfcDerOk;
}
#endif

static DfcDerStatus decode_proximity(DfcCredential* c, DfcTlvSlice body) {
#if DFC_ENABLE_PROXIMITY_CHECK
    static const uint8_t order[] = {PROX_KEY, PROX_OPTION, PROX_PUBLISHED, PROX_BITRATE};
    DfcTlvFields f;
    if(!dfc_tlv_fields(body, order, DFC_TLV_ORDER_LENGTH(order), &f)) return DfcDerMalformed;
    if(!dfc_tlv_get_octets(
           dfc_tlv_find(&f, PROX_KEY), sizeof(c->picc_proximity_key), c->picc_proximity_key)) {
        return DfcDerMalformed;
    }
    if(!dfc_tlv_get_octets(dfc_tlv_find(&f, PROX_OPTION), 1, &c->picc_proximity_option))
        return DfcDerMalformed;
    uint64_t published;
    if(!dfc_tlv_get_uint(dfc_tlv_find(&f, PROX_PUBLISHED), 0xFFFFu, &published))
        return DfcDerMalformed;
    c->picc_proximity_published_response_time = (uint16_t)published;
    const uint8_t* bitrate = dfc_tlv_find(&f, PROX_BITRATE);
    if(bitrate) {
        if(!dfc_tlv_get_octets(bitrate, 1, &c->picc_proximity_bitrate)) return DfcDerMalformed;
        c->picc_has_proximity_bitrate = true;
    }
    c->picc_has_proximity_key = true;
    return DfcDerOk;
#else
    (void)c;
    (void)body;
    // The field is recognized but the build omits the feature.
    return DfcDerUnsupported;
#endif
}

static DfcDerStatus decode_virtual_card(DfcCredential* c, DfcTlvSlice body) {
#if DFC_ENABLE_VIRTUAL_CARD
    static const uint8_t order[] = {
        VC_INSTALL_ID, VC_INFO, VC_CAPS, VC_UID, VC_MAC_KEY, VC_ENC_KEY, VC_AUTH_REQ, VC_PROX_REQ};
    DfcTlvFields f;
    if(!dfc_tlv_fields(body, order, DFC_TLV_ORDER_LENGTH(order), &f)) return DfcDerMalformed;
    const uint8_t* install = dfc_tlv_find(&f, VC_INSTALL_ID);
    if(!install) return DfcDerMalformed;
    DfcTlvSlice install_body = dfc_tlv_body(install);
    if(install_body.len == 0) return DfcDerMalformed;
    if(install_body.len > DFC_VIRTUAL_CARD_MAX_INSTALLATION_ID_LENGTH) return DfcDerMalformed;
    memcpy(c->virtual_card_installation_id, install_body.p, install_body.len);
    c->virtual_card_installation_id_len = (uint8_t)install_body.len;
    if(!dfc_tlv_get_octets(dfc_tlv_find(&f, VC_INFO), 1, &c->virtual_card_information))
        return DfcDerMalformed;
    if(!dfc_tlv_get_octets(
           dfc_tlv_find(&f, VC_CAPS),
           sizeof(c->virtual_card_capabilities),
           c->virtual_card_capabilities)) {
        return DfcDerMalformed;
    }
    const uint8_t* uid = dfc_tlv_find(&f, VC_UID);
    if(!uid) return DfcDerMalformed;
    DfcTlvSlice uid_body = dfc_tlv_body(uid);
    if(uid_body.len != 4 && uid_body.len != 7 && uid_body.len != 10) return DfcDerMalformed;
    memcpy(c->virtual_card_uid, uid_body.p, uid_body.len);
    c->virtual_card_uid_len = (uint8_t)uid_body.len;
    if(!dfc_tlv_get_octets(
           dfc_tlv_find(&f, VC_MAC_KEY),
           sizeof(c->virtual_card_select_mac_key),
           c->virtual_card_select_mac_key)) {
        return DfcDerMalformed;
    }
    if(!dfc_tlv_get_octets(
           dfc_tlv_find(&f, VC_ENC_KEY),
           sizeof(c->virtual_card_select_encryption_key),
           c->virtual_card_select_encryption_key)) {
        return DfcDerMalformed;
    }
    // Both flags are required, so an absent one is malformed.
    if(!dfc_tlv_get_bool(
           dfc_tlv_find(&f, VC_AUTH_REQ), &c->virtual_card_authentication_mandatory)) {
        return DfcDerMalformed;
    }
    if(!dfc_tlv_get_bool(dfc_tlv_find(&f, VC_PROX_REQ), &c->virtual_card_proximity_mandatory)) {
        return DfcDerMalformed;
    }
    c->virtual_card_configured = true;
    return DfcDerOk;
#else
    (void)c;
    (void)body;
    return DfcDerUnsupported;
#endif
}

static DfcDerStatus decode_dam(DfcCredential* c, DfcTlvSlice body) {
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    static const uint8_t order[] = {DAM_AUTH, DAM_MAC, DAM_ENC};
    DfcTlvFields f;
    if(!dfc_tlv_fields(body, order, DFC_TLV_ORDER_LENGTH(order), &f)) return DfcDerMalformed;
    if(!dfc_tlv_get_octets(
           dfc_tlv_find(&f, DAM_AUTH), sizeof(c->picc_dam_auth_key), c->picc_dam_auth_key)) {
        return DfcDerMalformed;
    }
    if(!dfc_tlv_get_octets(
           dfc_tlv_find(&f, DAM_MAC), sizeof(c->picc_dam_mac_key), c->picc_dam_mac_key)) {
        return DfcDerMalformed;
    }
    if(!dfc_tlv_get_octets(
           dfc_tlv_find(&f, DAM_ENC),
           sizeof(c->picc_dam_encryption_key),
           c->picc_dam_encryption_key)) {
        return DfcDerMalformed;
    }
    c->picc_has_dam_keys = true;
    return DfcDerOk;
#else
    (void)c;
    (void)body;
    return DfcDerUnsupported;
#endif
}

static DfcDerStatus decode_keys(
    DfcCredential* credential,
    DfcApplication* app,
    DfcTlvSlice body,
    size_t key_len,
    size_t max_keys) {
    static const uint8_t order[] = {KEY_SLOT, KEY_VALUE, KEY_VERSION};
    uint8_t* versions = app ? app->key_versions : credential->picc_key_versions;

    size_t count = 0;
    DfcTlvSlice probe = body;
    DfcTlv skip;
    while(probe.len > 0) {
        if(!dfc_tlv_next(&probe, &skip)) return DfcDerMalformed;
        if(skip.tag != TAG_SEQUENCE) return DfcDerMalformed;
        count++;
    }
    // An empty list is well formed: the slot then carries the factory default.
    if(count > max_keys) return DfcDerCapacity;
    if(count == 0) {
        // A cleared credential is seeded with a master key, so an empty list has
        // to take it away again rather than leave it standing.
        dfc_credential_keys_release(credential, app);
        return DfcDerOk;
    }
    if(!dfc_credential_keys_resize(credential, app, count, key_len)) return DfcDerCapacity;

    size_t n = 0;
    DfcTlv tlv;
    while(body.len > 0) {
        if(!dfc_tlv_next(&body, &tlv)) return DfcDerMalformed;
        if(tlv.tag != TAG_SEQUENCE) return DfcDerMalformed;
        DfcTlvFields f;
        if(!dfc_tlv_fields(tlv.body, order, DFC_TLV_ORDER_LENGTH(order), &f))
            return DfcDerMalformed;
        uint64_t slot;
        if(!dfc_tlv_get_uint(dfc_tlv_find(&f, KEY_SLOT), 13, &slot)) return DfcDerMalformed;
        if(slot != n) return DfcDerMalformed; // ascending, contiguous from 0
        const uint8_t* value = dfc_tlv_find(&f, KEY_VALUE);
        if(!value) return DfcDerMalformed;
        DfcTlvSlice value_body = dfc_tlv_body(value);
        if(value_body.len != key_len) return DfcDerMalformed;
        if(!dfc_credential_set_key(credential, app, n, value_body.p, value_body.len))
            return DfcDerCapacity;
        if(!dfc_tlv_get_octets(dfc_tlv_find(&f, KEY_VERSION), 1, &versions[n]))
            return DfcDerMalformed;
        n++;
    }
    return DfcDerOk;
}

static DfcDerStatus
    decode_file(DfcCredential* c, size_t owner, unsigned version, DfcTlvSlice body) {
    static const uint8_t order[] = {
        FILE_NUMBER,
        FILE_TYPE,
        FILE_COMM,
        FILE_RIGHTS,
        FILE_ISO_FID,
        FILE_DATA,
        FILE_VALUE,
        FILE_RECORD,
        FILE_TMAC,
        FILE_SDM,
        FILE_ADDITIONAL_RIGHTS};
    DfcTlvFields f;
    if(!dfc_tlv_fields(body, order, DFC_TLV_ORDER_LENGTH(order), &f)) return DfcDerMalformed;

    uint64_t number, type;
    if(!dfc_tlv_get_uint(dfc_tlv_find(&f, FILE_NUMBER), DFC_EV1_MAX_FILE_NUMBER, &number))
        return DfcDerMalformed;
    if(!dfc_tlv_get_uint(dfc_tlv_find(&f, FILE_TYPE), 0xFF, &type)) return DfcDerMalformed;
    if(type > FILE_TYPE_TMAC) return DfcDerMalformed;

    if(c->num_files >= DFC_MAX_FILES) return DfcDerCapacity;
    for(size_t i = 0; i < c->num_files; i++) {
        if(c->files[i].app_index == owner && c->files[i].number == (uint8_t)number) {
            return DfcDerMalformed;
        }
    }

    DfcFile* file = &c->files[c->num_files];
    memset(file, 0, sizeof(*file));
    file->app_index = (uint8_t)owner;
    file->number = (uint8_t)number;
    file->type = (uint8_t)type;
    file->data_offset = DFC_FILE_POOL_NONE;

    if(!dfc_tlv_get_octets(dfc_tlv_find(&f, FILE_COMM), 1, &file->comm_settings))
        return DfcDerMalformed;
    uint8_t rights[2];
    if(!dfc_tlv_get_octets(dfc_tlv_find(&f, FILE_RIGHTS), 2, rights)) return DfcDerMalformed;
    file->access_rights = (uint16_t)((rights[0] << 8) | rights[1]);

    const uint8_t* additional = dfc_tlv_find(&f, FILE_ADDITIONAL_RIGHTS);
    if(additional) {
        if(version < 7) return DfcDerMalformed;
        DfcTlvSlice values = dfc_tlv_body(additional);
        if(values.len == 0 || (values.len & 1u) != 0 ||
           values.len / 2 > DFC_MAX_ADDITIONAL_ACCESS_RIGHTS ||
           (file->comm_settings & DFC_FILE_OPTION_ADDITIONAL_RIGHTS) == 0) {
            return DfcDerMalformed;
        }
        file->additional_access_rights_count = (uint8_t)(values.len / 2);
        for(size_t i = 0; i < file->additional_access_rights_count; i++) {
            file->additional_access_rights[i] =
                (uint16_t)(((uint16_t)values.p[i * 2] << 8) | values.p[i * 2 + 1]);
        }
    }

    const uint8_t* fid = dfc_tlv_find(&f, FILE_ISO_FID);
    if(fid) {
        uint8_t raw[2];
        if(!dfc_tlv_get_octets(fid, 2, raw)) return DfcDerMalformed;
        uint16_t v = (uint16_t)((raw[0] << 8) | raw[1]);
        if(!dfc_credential_can_hold_iso_file_id(c, v)) return DfcDerMalformed;
        file->has_iso_file_id = true;
        file->iso_file_id = v;
    }

    const uint8_t* data = dfc_tlv_find(&f, FILE_DATA);
    const uint8_t* value = dfc_tlv_find(&f, FILE_VALUE);
    const uint8_t* record = dfc_tlv_find(&f, FILE_RECORD);
    const uint8_t* transaction_mac = dfc_tlv_find(&f, FILE_TMAC);
    size_t alternatives =
        (data ? 1 : 0) + (value ? 1 : 0) + (record ? 1 : 0) + (transaction_mac ? 1 : 0);
    if(alternatives != 1) return DfcDerMalformed;

    // The type selects the alternative (section 2.2.4 rule 5).
    if(file_is_data(file->type)) {
        if(!data) return DfcDerMalformed;
        static const uint8_t dorder[] = {DATA_SIZE, DATA_KNOWN, DATA_COMPLETE};
        DfcTlvFields d;
        if(!dfc_tlv_fields(dfc_tlv_body(data), dorder, DFC_TLV_ORDER_LENGTH(dorder), &d))
            return DfcDerMalformed;
        uint64_t size;
        if(!dfc_tlv_get_uint(dfc_tlv_find(&d, DATA_SIZE), U24_MAX, &size) || size == 0)
            return DfcDerMalformed;
        if(!dfc_file_set_declared_size(file, (uint32_t)size)) return DfcDerMalformed;
        if(!dfc_tlv_get_bool(dfc_tlv_find(&d, DATA_COMPLETE), &file->contents_complete))
            return DfcDerMalformed;
        const uint8_t* known = dfc_tlv_find(&d, DATA_KNOWN);
        if(known) {
            DfcTlvSlice known_body = dfc_tlv_body(known);
            if(known_body.len == 0 || known_body.len > size) return DfcDerMalformed;
            if(!dfc_file_resize(c, file, known_body.len)) return DfcDerCapacity;
            uint8_t* dst = dfc_file_data(c, file);
            if(!dst) return DfcDerCapacity;
            memcpy(dst, known_body.p, known_body.len);
        }
        if(file->contents_complete && file->data_len != size) return DfcDerMalformed;
    } else if(file->type == FILE_TYPE_VALUE) {
#if !DFC_ENABLE_VALUE_FILES
        return DfcDerUnsupported;
#else
        if(!value) return DfcDerMalformed;
        static const uint8_t vorder[] = {
            VAL_LOWER, VAL_UPPER, VAL_CURRENT, VAL_LIMITED, VAL_LIMIT};
        DfcTlvFields v;
        if(!dfc_tlv_fields(dfc_tlv_body(value), vorder, DFC_TLV_ORDER_LENGTH(vorder), &v))
            return DfcDerMalformed;
        int64_t lower, upper, current;
        if(!dfc_tlv_get_int(dfc_tlv_find(&v, VAL_LOWER), &lower)) return DfcDerMalformed;
        if(!dfc_tlv_get_int(dfc_tlv_find(&v, VAL_UPPER), &upper)) return DfcDerMalformed;
        if(!dfc_tlv_get_int(dfc_tlv_find(&v, VAL_CURRENT), &current)) return DfcDerMalformed;
        if(lower < INT32_MIN || upper > INT32_MAX || current < INT32_MIN || current > INT32_MAX) {
            return DfcDerMalformed;
        }
        if(lower > current || current > upper) return DfcDerMalformed;
        file->state.value.lower_limit = (int32_t)lower;
        file->state.value.upper_limit = (int32_t)upper;
        file->state.value.current = (int32_t)current;
        if(!dfc_tlv_get_octets(dfc_tlv_find(&v, VAL_LIMITED), 1, &file->state.value.limited_credit))
            return DfcDerMalformed;
        const uint8_t* limit_field = dfc_tlv_find(&v, VAL_LIMIT);
        if(limit_field) {
            int64_t limit;
            if(!dfc_tlv_get_int(limit_field, &limit) || limit < 0 || limit > INT32_MAX) {
                return DfcDerMalformed;
            }
            file->state.value.limited_credit_value = (int32_t)limit;
        }
#endif
    } else if(file->type == FILE_TYPE_TMAC) {
        if(!transaction_mac) return DfcDerMalformed;
#if DFC_ENABLE_TRANSACTION_MAC
        static const uint8_t torder[] = {
            TMAC_COUNTER, TMAC_VALUE, TMAC_KEY_TYPE, TMAC_KEY_VERSION, TMAC_KEY, TMAC_READER_ID};
        DfcTlvFields tm;
        if(!dfc_tlv_fields(
               dfc_tlv_body(transaction_mac), torder, DFC_TLV_ORDER_LENGTH(torder), &tm)) {
            return DfcDerMalformed;
        }
        uint64_t counter;
        if(!dfc_tlv_get_uint(dfc_tlv_find(&tm, TMAC_COUNTER), UINT32_MAX, &counter))
            return DfcDerMalformed;
        file->state.transaction_mac.counter = (uint32_t)counter;
        if(!dfc_tlv_get_octets(
               dfc_tlv_find(&tm, TMAC_VALUE),
               sizeof(file->state.transaction_mac.mac),
               file->state.transaction_mac.mac)) {
            return DfcDerMalformed;
        }
        if(!dfc_tlv_get_octets(
               dfc_tlv_find(&tm, TMAC_KEY_TYPE), 1, &file->state.transaction_mac.key_type)) {
            return DfcDerMalformed;
        }
        if(!dfc_tlv_get_octets(
               dfc_tlv_find(&tm, TMAC_KEY_VERSION), 1, &file->state.transaction_mac.key_version)) {
            return DfcDerMalformed;
        }
        if(!dfc_tlv_get_octets(
               dfc_tlv_find(&tm, TMAC_KEY),
               sizeof(file->state.transaction_mac.key),
               file->state.transaction_mac.key)) {
            return DfcDerMalformed;
        }
        if(!dfc_tlv_get_octets(
               dfc_tlv_find(&tm, TMAC_READER_ID),
               sizeof(file->state.transaction_mac.previous_reader_id),
               file->state.transaction_mac.previous_reader_id)) {
            return DfcDerMalformed;
        }
#else
        // The field is recognized but the build omits the feature.
        return DfcDerUnsupported;
#endif
    } else {
        if(!record) return DfcDerMalformed;
        static const uint8_t rorder[] = {
            REC_SIZE, REC_MAX, REC_CURRENT, REC_COMPLETE, REC_RECORDS};
        DfcTlvFields r;
        if(!dfc_tlv_fields(dfc_tlv_body(record), rorder, DFC_TLV_ORDER_LENGTH(rorder), &r))
            return DfcDerMalformed;
        uint64_t rsize, rmax, rcur;
        if(!dfc_tlv_get_uint(dfc_tlv_find(&r, REC_SIZE), U24_MAX, &rsize) || rsize == 0)
            return DfcDerMalformed;
        if(!dfc_tlv_get_uint(dfc_tlv_find(&r, REC_MAX), U24_MAX, &rmax) || rmax == 0)
            return DfcDerMalformed;
        if(!dfc_tlv_get_uint(dfc_tlv_find(&r, REC_CURRENT), U24_MAX, &rcur))
            return DfcDerMalformed;
        if(rcur > rmax) return DfcDerMalformed;
        if(file->type == FILE_TYPE_CYCLIC && rmax < 2) return DfcDerMalformed;
        if(!dfc_tlv_get_bool(dfc_tlv_find(&r, REC_COMPLETE), &file->contents_complete))
            return DfcDerMalformed;
        file->state.record.size = (uint32_t)rsize;
        file->state.record.max_records = (uint32_t)rmax;
        file->state.record.count = (uint32_t)rcur;

        const uint8_t* recs = dfc_tlv_find(&r, REC_RECORDS);
        if(!recs) return DfcDerMalformed;
        DfcTlvSlice walk = dfc_tlv_body(recs);
        size_t stored = 0;
        DfcTlv item;
        while(walk.len > 0) {
            if(!dfc_tlv_next(&walk, &item)) return DfcDerMalformed;
            if(item.tag != TAG_OCTETS) return DfcDerMalformed;
            if(item.body.len != rsize) return DfcDerMalformed;
            stored++;
        }
        if(stored > rcur) return DfcDerMalformed;
        if(file->contents_complete && stored != rcur) return DfcDerMalformed;
        if(stored > 0) {
            if(!dfc_file_resize(c, file, stored * rsize)) return DfcDerCapacity;
            uint8_t* dst = dfc_file_data(c, file);
            if(!dst) return DfcDerCapacity;
            walk = dfc_tlv_body(recs);
            size_t off = 0;
            while(walk.len > 0) {
                if(!dfc_tlv_next(&walk, &item)) return DfcDerMalformed;
                memcpy(dst + off, item.body.p, item.body.len);
                off += item.body.len;
            }
        }
    }

    const uint8_t* sdm = dfc_tlv_find(&f, FILE_SDM);
    if(sdm) {
#if DFC_ENABLE_SDM
        // Secure dynamic messaging belongs to a standard data file only.
        if(file->type != FILE_TYPE_STANDARD) return DfcDerMalformed;
        DfcDerStatus sdm_status = decode_sdm(file, dfc_tlv_body(sdm));
        if(sdm_status != DfcDerOk) return sdm_status;
#else
        // The field is recognized but the build omits the feature.
        return DfcDerUnsupported;
#endif
    }

    c->num_files++;
    return DfcDerOk;
}

static DfcDerStatus
    decode_files(DfcCredential* c, size_t owner, unsigned version, DfcTlvSlice body) {
    DfcTlv tlv;
    while(body.len > 0) {
        if(!dfc_tlv_next(&body, &tlv)) return DfcDerMalformed;
        if(tlv.tag != TAG_SEQUENCE) return DfcDerMalformed;
        DfcDerStatus st = decode_file(c, owner, version, tlv.body);
        if(st != DfcDerOk) return st;
    }
    return DfcDerOk;
}

// Fills `credential` in place, field by field. A failure can arrive at any
// point, so this is only reached through dfc_der_decode, which owns the
// failure contract and discards whatever was written.
static DfcDerStatus decode_credential(DfcCredential* credential, const uint8_t* in, size_t len) {
    if(!in) return DfcDerMalformed;
    // Section 2.2.1 bounds a .dfcb value at 65535 octets, so exceeding it is a
    // format violation rather than this build running out of room.
    if(len > DFC_DER_MAX_SIZE) return DfcDerMalformed;

    DfcTlvSlice top = {in, len};
    DfcTlv root;
    if(!dfc_tlv_next(&top, &root)) return DfcDerMalformed;
    if(root.tag != TAG_CREDENTIAL) return DfcDerMalformed;
    if(top.len != 0) return DfcDerMalformed; // trailing octets

    DfcFileInfo info;
    DfcDerStatus probed = dfc_file_probe(in, len, &info);
    if(probed == DfcDerUnsupported) return probed;
    if(probed != DfcDerOk) return DfcDerMalformed;
    if(!dfc_card_type_is_desfire(info.card_type)) return DfcDerUnsupported;
    unsigned version = info.version;
    DfcTlvSlice extensions = {0};
    if(version >= 8 && !dfc_extensions_split(&root.body, &extensions)) return DfcDerMalformed;

    static const uint8_t corder[] = {CRED_VERSION, CRED_CARD, CRED_PICC, CRED_APPS};
    DfcTlvFields cf;
    if(!dfc_tlv_fields(root.body, corder, DFC_TLV_ORDER_LENGTH(corder), &cf))
        return DfcDerMalformed;

    dfc_credential_clear(credential);
    credential->extensions.length = (uint16_t)extensions.len;
#if DFC_EXTENSION_CAPACITY > 0
    if(extensions.len && dfc_extensions_can_be_written(&credential->extensions))
        memcpy(credential->extensions.data, extensions.p, extensions.len);
#endif

    // Card
    static const uint8_t caorder_v4[] = {
        CARD_GENERATION, CARD_STORAGE, CARD_UID, CARD_PROVENANCE, CARD_SIGNATURE};
    static const uint8_t caorder_v5[] = {
        CARD_GENERATION,
        CARD_STORAGE,
        CARD_UID,
        CARD_PROVENANCE,
        CARD_SIGNATURE,
        CARD_HARDWARE_VERSION,
        CARD_SOFTWARE_VERSION};
    static const uint8_t caorder_v8[] = {
        CARD_GENERATION,
        CARD_STORAGE,
        CARD_UID,
        CARD_PROVENANCE,
        CARD_SIGNATURE,
        CARD_HARDWARE_VERSION,
        CARD_SOFTWARE_VERSION,
        CARD_NONVOLATILE_HIGH_WATER,
        CARD_EV2_NONFIRST_RESETS_COUNTER,
        CARD_PRODUCTION_DATA};
    const uint8_t* card = dfc_tlv_find(&cf, CRED_CARD);
    DfcTlvFields caf;
    const uint8_t* caorder = version == DFC_MIN_READ_FORMAT_VERSION ? caorder_v4 :
                             version < 7                            ? caorder_v5 :
                                                                      caorder_v8;
    size_t caorder_len = version == DFC_MIN_READ_FORMAT_VERSION ?
                             DFC_TLV_ORDER_LENGTH(caorder_v4) :
                         version < 7 ? DFC_TLV_ORDER_LENGTH(caorder_v5) :
                         version < 8 ? DFC_TLV_ORDER_LENGTH(caorder_v8) - 1 :
                                       DFC_TLV_ORDER_LENGTH(caorder_v8);
    if(!card || !dfc_tlv_fields(dfc_tlv_body(card), caorder, caorder_len, &caf))
        return DfcDerMalformed;
    uint64_t generation, storage, provenance;
    if(!dfc_tlv_get_uint(dfc_tlv_find(&caf, CARD_GENERATION), 0xFF, &generation))
        return DfcDerMalformed;
    if(generation < DfcGenerationEv1 || generation > DfcGenerationEv3) return DfcDerMalformed;
    if(!dfc_tlv_get_uint(dfc_tlv_find(&caf, CARD_STORAGE), 0xFFFFFFFFu, &storage))
        return DfcDerMalformed;
    if(!dfc_tlv_get_uint(dfc_tlv_find(&caf, CARD_PROVENANCE), 0xFF, &provenance))
        return DfcDerMalformed;
    if(provenance > DfcUidProvenanceUnknown) return DfcDerMalformed;
    const uint8_t* uid = dfc_tlv_find(&caf, CARD_UID);
    if(!uid) return DfcDerMalformed;
    DfcTlvSlice uid_body = dfc_tlv_body(uid);
    if(uid_body.len != DFC_DESFIRE_UID_SHORT_LEN && uid_body.len != DFC_DESFIRE_UID_LEN &&
       uid_body.len != DFC_DESFIRE_UID_LONG_LEN) {
        return DfcDerMalformed;
    }
    memcpy(credential->uid, uid_body.p, uid_body.len);
    credential->uid_len = (uint8_t)uid_body.len;
    credential->card.generation = (DfcGeneration)generation;
    credential->card.storage = (uint32_t)storage;
    credential->card.uid_provenance = (DfcUidProvenance)provenance;
    const uint8_t* high_water = dfc_tlv_find(&caf, CARD_NONVOLATILE_HIGH_WATER);
    if(high_water) {
        uint64_t value;
        if(!dfc_tlv_get_uint(high_water, UINT32_MAX, &value)) return DfcDerMalformed;
        credential->card.nonvolatile_memory_high_water = (uint32_t)value;
    }
    const uint8_t* nonfirst_resets = dfc_tlv_find(&caf, CARD_EV2_NONFIRST_RESETS_COUNTER);
    if(nonfirst_resets &&
       !dfc_tlv_get_bool(nonfirst_resets, &credential->card.ev2_nonfirst_resets_command_counter))
        return DfcDerMalformed;
    const uint8_t* hardware_version = dfc_tlv_find(&caf, CARD_HARDWARE_VERSION);
    if(hardware_version) {
        if(!dfc_tlv_get_octets(
               hardware_version,
               sizeof(credential->card.hardware_version),
               credential->card.hardware_version))
            return DfcDerMalformed;
        credential->card.has_hardware_version = true;
    }
    const uint8_t* software_version = dfc_tlv_find(&caf, CARD_SOFTWARE_VERSION);
    if(software_version) {
        if(!dfc_tlv_get_octets(
               software_version,
               sizeof(credential->card.software_version),
               credential->card.software_version))
            return DfcDerMalformed;
        credential->card.has_software_version = true;
    }
    const uint8_t* production_data = dfc_tlv_find(&caf, CARD_PRODUCTION_DATA);
    if(production_data) {
        if(!dfc_tlv_get_octets(
               production_data,
               sizeof(credential->card.production_data),
               credential->card.production_data))
            return DfcDerMalformed;
        credential->card.has_production_data = true;
    }
    const uint8_t* signature = dfc_tlv_find(&caf, CARD_SIGNATURE);
    if(signature) {
#if DFC_ENABLE_STATIC_SIGNATURE
        if(!dfc_tlv_get_octets(
               signature,
               sizeof(credential->picc_static_signature),
               credential->picc_static_signature)) {
            return DfcDerMalformed;
        }
        credential->picc_has_static_signature = true;
#else
        // The field is recognized but the build omits the feature.
        return DfcDerUnsupported;
#endif
    }

    // Picc
    static const uint8_t porder[] = {
        PICC_KS1,
        PICC_KS2,
        PICC_AUTH,
        PICC_RANDOM_ID,
        PICC_FORMAT_DIS,
        PICC_ATS,
        PICC_SAK,
        PICC_ATQA,
        PICC_SM_DISABLE,
        PICC_KEYS,
        PICC_FILES,
        PICC_EV2_CAPS,
        PICC_PROXIMITY,
        PICC_VCARD,
        PICC_DAM,
        PICC_PREFERRED_AUTH,
        PICC_RANDOM_ID_LEGACY,
        PICC_DEFAULT_KEY,
        PICC_CARD_KEYS,
        PICC_DELEGATED_SLOTS,
        PICC_PROXIMITY_REQ};
    const uint8_t* picc = dfc_tlv_find(&cf, CRED_PICC);
    DfcTlvFields pf;
    if(!picc || !dfc_tlv_fields(dfc_tlv_body(picc), porder, DFC_TLV_ORDER_LENGTH(porder), &pf)) {
        return DfcDerMalformed;
    }
    if(!dfc_tlv_get_octets(dfc_tlv_find(&pf, PICC_KS1), 1, &credential->picc_key_settings_1)) {
        return DfcDerMalformed;
    }
    if(!dfc_tlv_get_octets(dfc_tlv_find(&pf, PICC_KS2), 1, &credential->picc_key_settings_2)) {
        return DfcDerMalformed;
    }
    uint64_t picc_auth;
    if(!dfc_tlv_get_uint(
           dfc_tlv_find(&pf, PICC_AUTH), version >= 6 ? DFC_AUTH_COMMAND_ALL : 2, &picc_auth))
        return DfcDerMalformed;
    if(version >= 6) {
        credential->picc_auth_commands = (uint8_t)picc_auth;
        credential->picc_has_auth_commands = true;
        const uint8_t* preferred = dfc_tlv_find(&pf, PICC_PREFERRED_AUTH);
        if(preferred) {
            uint64_t value;
            if(!dfc_tlv_get_uint(preferred, DFC_AUTH_COMMAND_ALL, &value)) return DfcDerMalformed;
            credential->picc_preferred_auth_command = (uint8_t)value;
            credential->picc_has_preferred_auth_command = true;
        }
    } else {
        if(dfc_tlv_find(&pf, PICC_PREFERRED_AUTH)) return DfcDerMalformed;
        credential->picc_auth_command = auth_command_for(picc_auth);
        credential->picc_preferred_auth_command = (uint8_t)(1u << picc_auth);
        credential->picc_has_preferred_auth_command = true;
    }
    credential->picc_key_len = (uint8_t)dfc_credential_key_length(credential->picc_key_settings_2);
    if(!dfc_tlv_get_default_false(&pf, PICC_RANDOM_ID, &credential->picc_random_id)) {
        return DfcDerMalformed;
    }
    if(version < 6 && dfc_tlv_find(&pf, PICC_RANDOM_ID_LEGACY)) return DfcDerMalformed;
    if(!dfc_tlv_get_default_false(&pf, PICC_RANDOM_ID_LEGACY, &credential->picc_random_id_legacy)) {
        return DfcDerMalformed;
    }
    if(!dfc_tlv_get_default_false(&pf, PICC_FORMAT_DIS, &credential->picc_format_disabled)) {
        return DfcDerMalformed;
    }
    const uint8_t* default_key = dfc_tlv_find(&pf, PICC_DEFAULT_KEY);
    // The factory default is all zero and has one spelling: no field.
    if(default_key &&
       (version < 8 ||
        !dfc_tlv_get_octets(
            default_key, sizeof(credential->picc_default_key), credential->picc_default_key) ||
        !dfc_credential_has_default_key(credential)))
        return DfcDerMalformed;
    const uint8_t* ats = dfc_tlv_find(&pf, PICC_ATS);
    if(ats) {
        DfcTlvSlice ats_body = dfc_tlv_body(ats);
        if(ats_body.len == 0) return DfcDerMalformed;
        if(ats_body.len > DFC_PICC_ATS_MAX) return DfcDerCapacity;
        memcpy(credential->picc_ats, ats_body.p, ats_body.len);
        credential->picc_ats_len = (uint8_t)ats_body.len;
    }
    const uint8_t* sak = dfc_tlv_find(&pf, PICC_SAK);
    if(sak) {
        if(!dfc_tlv_get_octets(sak, 1, &credential->picc_sak)) return DfcDerMalformed;
        credential->picc_has_sak = true;
    }
    const uint8_t* atqa = dfc_tlv_find(&pf, PICC_ATQA);
    if(atqa) {
        if(!dfc_tlv_get_octets(atqa, 2, credential->picc_atqa)) return DfcDerMalformed;
        credential->picc_has_atqa = true;
    }
    const uint8_t* smd = dfc_tlv_find(&pf, PICC_SM_DISABLE);
    if(smd) {
        if(!dfc_tlv_get_octets(smd, 1, &credential->picc_sm_disable)) return DfcDerMalformed;
        credential->picc_has_sm_disable = true;
    }
    const uint8_t* picc_keys = dfc_tlv_find(&pf, PICC_KEYS);
    if(!picc_keys) return DfcDerMalformed;
    DfcDerStatus st = decode_keys(
        credential, NULL, dfc_tlv_body(picc_keys), credential->picc_key_len, DFC_MAX_KEYS);
    if(st != DfcDerOk) return st;

    const uint8_t* ev2_caps = dfc_tlv_find(&pf, PICC_EV2_CAPS);
    if(ev2_caps) {
#if DFC_ENABLE_EV2_SECURE_MESSAGING
        if(!dfc_tlv_get_octets(
               ev2_caps,
               sizeof(credential->picc_ev2_capabilities),
               credential->picc_ev2_capabilities)) {
            return DfcDerMalformed;
        }
        credential->picc_has_ev2_capabilities = true;
#else
        return DfcDerUnsupported;
#endif
    }
    const uint8_t* proximity = dfc_tlv_find(&pf, PICC_PROXIMITY);
    if(proximity) {
        st = decode_proximity(credential, dfc_tlv_body(proximity));
        if(st != DfcDerOk) return st;
    }
    const uint8_t* virtual_card = dfc_tlv_find(&pf, PICC_VCARD);
    if(virtual_card) {
        st = decode_virtual_card(credential, dfc_tlv_body(virtual_card));
        if(st != DfcDerOk) return st;
    }
    const uint8_t* dam = dfc_tlv_find(&pf, PICC_DAM);
    if(dam) {
        st = decode_dam(credential, dfc_tlv_body(dam));
        if(st != DfcDerOk) return st;
    }
    const uint8_t* card_keys = dfc_tlv_find(&pf, PICC_CARD_KEYS);
    if(card_keys) {
#if DFC_ENABLE_EV2_SECURE_MESSAGING
        uint8_t state[DFC_CARD_KEY_STATE_LENGTH];
        const bool restored = version >= 8 &&
                              dfc_tlv_get_octets(card_keys, sizeof(state), state) &&
                              dfc_credential_restore_card_key_state(credential, state);
        dfc_secure_wipe(state, sizeof(state));
        if(!restored) return DfcDerMalformed;
#else
        return DfcDerUnsupported;
#endif
    }

    const uint8_t* slots = dfc_tlv_find(&pf, PICC_DELEGATED_SLOTS);
    if(slots) {
#if DFC_ENABLE_DELEGATED_APPLICATIONS
        const DfcTlvSlice rows = dfc_tlv_body(slots);
        if(version < 8 || !dfc_credential_restore_delegated_slots(credential, rows.p, rows.len))
            return DfcDerMalformed;
#else
        return DfcDerUnsupported;
#endif
    }

    const uint8_t* proximity_required = dfc_tlv_find(&pf, PICC_PROXIMITY_REQ);
    if(proximity_required) {
#if DFC_ENABLE_VIRTUAL_CARD
        // One spelling only: never false, and never beside a virtual card.
        if(version < 8 || virtual_card ||
           !dfc_tlv_get_bool(proximity_required, &credential->virtual_card_proximity_mandatory) ||
           !credential->virtual_card_proximity_mandatory)
            return DfcDerMalformed;
#else
        return DfcDerUnsupported;
#endif
    }

    // Applications, before PICC files so app_index values resolve.
    const uint8_t* apps = dfc_tlv_find(&cf, CRED_APPS);
    if(!apps) return DfcDerMalformed;
    DfcTlvSlice walk = dfc_tlv_body(apps);
    DfcTlv tlv;
    // The declared order is not numeric: APP_CAPABILITY follows APP_KEY_SETS.
    static const uint8_t aorder[] = {
        APP_AID,
        APP_ISO_FID,
        APP_DF_NAME,
        APP_KS1,
        APP_KS2,
        APP_AUTH,
        APP_KEYS,
        APP_FILES,
        APP_KEY_SETS,
        APP_CAPABILITY,
        APP_DELEGATED,
        APP_SM_DISABLE,
        APP_PREFERRED_AUTH,
        APP_DELETE_APPMASTER};
    while(walk.len > 0) {
        if(!dfc_tlv_next(&walk, &tlv)) return DfcDerMalformed;
        if(tlv.tag != TAG_SEQUENCE) return DfcDerMalformed;
        if(credential->num_apps >= DFC_MAX_APPS) return DfcDerCapacity;
        DfcTlvFields af;
        if(!dfc_tlv_fields(tlv.body, aorder, DFC_TLV_ORDER_LENGTH(aorder), &af))
            return DfcDerMalformed;

        DfcApplication* app = &credential->apps[credential->num_apps];
        if(!dfc_tlv_get_octets(dfc_tlv_find(&af, APP_AID), 3, app->aid)) return DfcDerMalformed;
        for(size_t i = 0; i < credential->num_apps; i++) {
            if(memcmp(credential->apps[i].aid, app->aid, 3) == 0) return DfcDerMalformed;
        }
        const uint8_t* afid = dfc_tlv_find(&af, APP_ISO_FID);
        if(afid) {
            uint8_t raw[2];
            if(!dfc_tlv_get_octets(afid, 2, raw)) return DfcDerMalformed;
            uint16_t v = (uint16_t)((raw[0] << 8) | raw[1]);
            if(!dfc_credential_can_hold_iso_file_id(credential, v)) return DfcDerMalformed;
            app->has_iso_file_id = true;
            app->iso_file_id = v;
        }
        const uint8_t* df = dfc_tlv_find(&af, APP_DF_NAME);
        if(df) {
            DfcTlvSlice df_body = dfc_tlv_body(df);
            if(df_body.len == 0 || df_body.len > sizeof(app->iso_aid)) return DfcDerMalformed;
            memcpy(app->iso_aid, df_body.p, df_body.len);
            app->iso_aid_len = (uint8_t)df_body.len;
        }
        if(!dfc_tlv_get_octets(dfc_tlv_find(&af, APP_KS1), 1, &app->key_settings_1))
            return DfcDerMalformed;
        if(!dfc_tlv_get_octets(dfc_tlv_find(&af, APP_KS2), 1, &app->key_settings_2))
            return DfcDerMalformed;
        uint64_t app_auth;
        if(!dfc_tlv_get_uint(
               dfc_tlv_find(&af, APP_AUTH), version >= 6 ? DFC_AUTH_COMMAND_ALL : 2, &app_auth))
            return DfcDerMalformed;
        if(version >= 6) {
            app->auth_commands = (uint8_t)app_auth;
            app->has_auth_commands = true;
            const uint8_t* preferred = dfc_tlv_find(&af, APP_PREFERRED_AUTH);
            if(preferred) {
                uint64_t value;
                if(!dfc_tlv_get_uint(preferred, DFC_AUTH_COMMAND_ALL, &value))
                    return DfcDerMalformed;
                app->preferred_auth_command = (uint8_t)value;
                app->has_preferred_auth_command = true;
            }
        } else {
            if(dfc_tlv_find(&af, APP_PREFERRED_AUTH)) return DfcDerMalformed;
            app->auth_command = auth_command_for(app_auth);
            app->preferred_auth_command = (uint8_t)(1u << app_auth);
            app->has_preferred_auth_command = true;
        }
        app->key_len = (uint8_t)dfc_credential_key_length(app->key_settings_2);

        const uint8_t* akeys = dfc_tlv_find(&af, APP_KEYS);
        const uint8_t* aksets = dfc_tlv_find(&af, APP_KEY_SETS);
        // Exactly one key storage alternative is required.
        if((akeys == NULL) == (aksets == NULL)) return DfcDerMalformed;
        if(akeys) {
            st = decode_keys(credential, app, dfc_tlv_body(akeys), app->key_len, DFC_MAX_KEYS);
            if(st != DfcDerOk) return st;
        } else {
#if DFC_ENABLE_KEY_SETS
            st = decode_key_sets(credential, app, dfc_tlv_body(aksets));
            if(st != DfcDerOk) return st;
#else
            // The field is recognized but the build omits the feature.
            return DfcDerUnsupported;
#endif
        }

        const uint8_t* capability = dfc_tlv_find(&af, APP_CAPABILITY);
        if(capability) {
#if DFC_ENABLE_APPLICATION_CAPABILITY_DATA
            if(!dfc_tlv_get_octets(
                   capability, sizeof(app->capability_data), app->capability_data)) {
                return DfcDerMalformed;
            }
            app->has_capability_data = true;
#else
            return DfcDerUnsupported;
#endif
        }
        const uint8_t* delegated = dfc_tlv_find(&af, APP_DELEGATED);
        if(delegated) {
#if DFC_ENABLE_DELEGATED_APPLICATIONS
            st = decode_delegated(app, dfc_tlv_body(delegated), version);
            if(st != DfcDerOk) return st;
#else
            return DfcDerUnsupported;
#endif
        }
        const uint8_t* app_sm_disable = dfc_tlv_find(&af, APP_SM_DISABLE);
        if(app_sm_disable) {
            if(version < 6 || !dfc_tlv_get_octets(app_sm_disable, 1, &app->sm_disable)) {
                return DfcDerMalformed;
            }
            app->has_sm_disable = true;
        }
        const uint8_t* app_delete_am = dfc_tlv_find(&af, APP_DELETE_APPMASTER);
        if(app_delete_am) {
            bool v = false;
            if(version < 7 || !dfc_tlv_get_bool(app_delete_am, &v)) return DfcDerMalformed;
            app->delete_with_app_master = v;
        }

        size_t owner = credential->num_apps;
        credential->num_apps++;

        const uint8_t* afiles = dfc_tlv_find(&af, APP_FILES);
        if(!afiles) return DfcDerMalformed;
        st = decode_files(credential, owner, version, dfc_tlv_body(afiles));
        if(st != DfcDerOk) return st;
    }

    const uint8_t* pfiles = dfc_tlv_find(&pf, PICC_FILES);
    if(!pfiles) return DfcDerMalformed;
    st = decode_files(credential, DFC_FILE_OWNER_PICC, version, dfc_tlv_body(pfiles));
    if(st != DfcDerOk) return st;

    st = dfc_credential_validate_model(credential);
    if(st != DfcDerOk) return st;
    dfc_credential_reserve_records(credential);

    credential->dirty = false;
    return DfcDerOk;
}

DfcDerStatus dfc_der_decode(DfcCredential* credential, const uint8_t* in, size_t len) {
    if(!credential) return DfcDerMalformed;
    DfcDerStatus status = decode_credential(credential, in, len);
    // One exit for every failure: the credential is the empty credential, with
    // any key material decoded before the fault wiped, never a partial one.
    if(status != DfcDerOk) dfc_credential_clear(credential);
    return status;
}

#endif // DFC_ENABLE_DER_DECODER

#endif // DFC_ENABLE_BINARY_CODEC

#endif // DFC_ENABLE_DESFIRE
