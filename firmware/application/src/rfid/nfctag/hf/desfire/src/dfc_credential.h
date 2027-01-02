#pragma once

#include "dfc_file.h"
#include "dfc_port.h"

#include "dfc.h"
#include "dfc_common.h"

// Pool slices use the smallest integer that still represents every configured
// byte. Keeping the sentinel outside the usable offset range preserves custom
// host profiles without making target records pay for host-sized indices.
#if DFC_FILE_POOL_SIZE <= UINT16_MAX
typedef uint16_t DfcFilePoolSize;
#define DFC_FILE_POOL_NONE UINT16_MAX
#else
typedef uint32_t DfcFilePoolSize;
#define DFC_FILE_POOL_NONE UINT32_MAX
#endif

#if (DFC_KEY_POOL_SIZE / 16u) <= UINT8_MAX
typedef uint8_t DfcKeyRef;
#define DFC_KEY_REF_MAX UINT8_MAX
#else
typedef uint16_t DfcKeyRef;
#define DFC_KEY_REF_MAX UINT16_MAX
#endif

#if DFC_MAX_FILES <= UINT8_MAX
typedef uint8_t DfcFileCount;
#elif DFC_MAX_FILES <= UINT16_MAX
typedef uint16_t DfcFileCount;
#else
typedef uint32_t DfcFileCount;
#endif

_Static_assert(DFC_FILE_POOL_SIZE <= UINT32_MAX, "file pool offsets must fit uint32_t");
_Static_assert(DFC_KEY_POOL_SIZE <= UINT32_MAX, "key pool offsets must fit uint32_t");
_Static_assert((DFC_KEY_POOL_SIZE / 16u) <= DFC_KEY_REF_MAX, "key ref range must cover key_pool");
_Static_assert(DFC_MAX_APPS < UINT8_MAX, "file owner index must leave room for the PICC");
_Static_assert(DFC_MAX_FILES <= UINT32_MAX, "file count must fit uint32_t");
_Static_assert(DFC_MAX_KEYS <= UINT8_MAX, "application key counts must fit uint8_t");
_Static_assert(DFC_MAX_KEY_LEN <= UINT8_MAX, "application key lengths must fit uint8_t");
_Static_assert(DFC_DESFIRE_UID_MAX_LENGTH <= UINT8_MAX, "UID length must fit uint8_t");
_Static_assert(DFC_PICC_ATS_MAX <= UINT8_MAX, "ATS length must fit uint8_t");
#if DFC_ENABLE_VIRTUAL_CARD
_Static_assert(
    DFC_VIRTUAL_CARD_MAX_INSTALLATION_ID_LENGTH <= UINT8_MAX,
    "installation identifier length must fit uint8_t");
_Static_assert(DFC_VIRTUAL_CARD_UID_MAX_LENGTH <= UINT8_MAX, "virtual UID length must fit uint8_t");
#endif

// Owning container of a file. Applications are 0..num_apps-1; the PICC record
// uses this sentinel, so a PICC-level file is not mistaken for one in the first
// application.
#define DFC_FILE_OWNER_PICC UINT8_MAX

#define DFC_LIMITED_CREDIT_TRANSACTION_CONSUMED (-1)
// The open transaction debits, but by nothing. Committing it still clears the
// credit an earlier transaction left (measured on a genuine EV1).
#define DFC_LIMITED_CREDIT_TRANSACTION_ZERO     (-2)

#if DFC_ENABLE_SDM
typedef enum {
    DfcSdmFlagEnabled = 1u << 0,
    DfcSdmFlagUidOffset = 1u << 1,
    DfcSdmFlagCounterOffset = 1u << 2,
    DfcSdmFlagPiccDataOffset = 1u << 3,
    DfcSdmFlagMacInputOffset = 1u << 4,
    DfcSdmFlagEncryptedFile = 1u << 5,
    DfcSdmFlagMacOffset = 1u << 6,
    DfcSdmFlagCounterLimit = 1u << 7,
} DfcSdmFlag;

typedef struct {
    uint8_t flags;
    uint8_t options;
    uint16_t access_rights;
    uint32_t uid_offset;
    uint32_t counter_offset;
    uint32_t picc_data_offset;
    uint32_t mac_input_offset;
    uint32_t encrypted_file_offset;
    uint32_t encrypted_file_length;
    uint32_t mac_offset;
    uint32_t counter_limit;
} DfcSdmSettings;

_Static_assert(sizeof(DfcSdmSettings) == 36, "SDM settings layout must stay compact");
_Static_assert(
    (DfcSdmFlagEnabled | DfcSdmFlagUidOffset | DfcSdmFlagCounterOffset | DfcSdmFlagPiccDataOffset |
     DfcSdmFlagMacInputOffset | DfcSdmFlagEncryptedFile | DfcSdmFlagMacOffset |
     DfcSdmFlagCounterLimit) == UINT8_MAX,
    "SDM flags must cover one byte");
#endif

typedef struct {
    int32_t lower_limit;
    int32_t upper_limit;
    int32_t current;
    int32_t pending_delta;
    int32_t pending_value;
    int32_t limited_credit_value;
    int32_t limited_credit_pending;
    uint8_t limited_credit;
    bool pending;
    bool pending_absolute;
} DfcValueFileState;

typedef struct {
    uint32_t size;
    uint32_t max_records;
    uint32_t count;
} DfcRecordFileState;

#if DFC_ENABLE_TRANSACTION_MAC
typedef struct {
    uint32_t counter;
    uint8_t key[DFC_AES_KEY_LENGTH];
    uint8_t mac[DFC_WIRE_MAC_LENGTH];
    uint8_t previous_reader_id[DFC_TRANSACTION_READER_ID_LENGTH];
    uint8_t key_type;
    uint8_t key_version;
} DfcTransactionMacFileState;
#endif

typedef struct {
    uint32_t declared_size;
#if DFC_ENABLE_SDM
    DfcSdmSettings sdm;
    uint32_t sdm_read_counter;
#endif
} DfcDataFileState;

typedef union {
    DfcDataFileState data;
    DfcValueFileState value;
    DfcRecordFileState record;
#if DFC_ENABLE_TRANSACTION_MAC
    DfcTransactionMacFileState transaction_mac;
#endif
} DfcFileState;

typedef struct {
    uint8_t app_index;
    // Not on an EV2: place in the application, counted from 1. 0 until a file is
    // created or deleted there; the array order counts until then. Not saved.
    uint8_t slot;
    // Slice into DfcCredential.file_pool holding the known contents.
    DfcFilePoolSize data_offset;
    DfcFilePoolSize data_len;
    uint16_t access_rights;
    uint16_t additional_access_rights[DFC_MAX_ADDITIONAL_ACCESS_RIGHTS];
    uint16_t iso_file_id;
    uint8_t number;
    uint8_t type;
    uint8_t comm_settings;
    uint8_t additional_access_rights_count;
    bool has_iso_file_id;
    // True when data_len covers the whole declared size, or every record.
    bool contents_complete;
    bool transaction_pending;

    DfcFileState state;
} DfcFile;

static inline bool dfc_file_type_is_data(uint8_t type) {
    return type == DFC_FILE_TYPE_STANDARD_DATA || type == DFC_FILE_TYPE_BACKUP_DATA;
}

// Keep the union tag check at the write boundary so callers cannot corrupt another file state.
static inline bool dfc_file_set_declared_size(DfcFile* file, uint32_t size) {
    if(!file || !dfc_file_type_is_data(file->type)) return false;
    file->state.data.declared_size = size;
    return true;
}

static inline bool dfc_file_get_declared_size(const DfcFile* file, uint32_t* size) {
    if(!file || !size || !dfc_file_type_is_data(file->type)) return false;
    *size = file->state.data.declared_size;
    return true;
}

#if DFC_ENABLE_SDM
_Static_assert(sizeof(DfcDataFileState) <= sizeof(DfcFileState), "data state must fit file state");
#endif
#if DFC_ENABLE_TRANSACTION_MAC
_Static_assert(sizeof(DfcFileState) == 48, "transaction MAC state must bound file state");
#endif
#if DFC_BUILD_ROLE == DFC_ROLE_TARGET && SIZE_MAX == UINT32_MAX && DFC_ENABLE_TRANSACTION_MAC
_Static_assert(sizeof(DfcFile) == 80, "target file layout must stay compact");
#endif

#if DFC_ENABLE_SDM
static inline bool dfc_sdm_flag_is_set(const DfcSdmSettings* settings, DfcSdmFlag flag) {
    return settings && (settings->flags & (uint8_t)flag) != 0;
}

static inline void dfc_sdm_flag_set(DfcSdmSettings* settings, DfcSdmFlag flag, bool value) {
    if(!settings) return;
    if(value)
        settings->flags |= (uint8_t)flag;
    else
        settings->flags &= (uint8_t)~flag;
}

static inline bool dfc_file_sdm_flag_is_set(const DfcFile* file, DfcSdmFlag flag) {
    return file && file->type == DFC_FILE_TYPE_STANDARD_DATA &&
           dfc_sdm_flag_is_set(&file->state.data.sdm, flag);
}

static inline void dfc_file_sdm_flag_set(DfcFile* file, DfcSdmFlag flag, bool value) {
    if(!file || file->type != DFC_FILE_TYPE_STANDARD_DATA) return;
    dfc_sdm_flag_set(&file->state.data.sdm, flag, value);
}
#endif

typedef struct {
    // Interned references into DfcCredential.key_pool for slots 0..num_keys-1.
    // 0 represents an all-zero factory key (occupying 0 bytes in key_pool);
    // 1..N index unique non-zero keys in the 16-byte (low) or 24-byte (high)
    // zone of key_pool. Identical keys share one pool entry via copy-on-write.
    // Versions stay inline: one octet per slot is not worth pooling.
    DfcKeyRef key_refs[DFC_MAX_KEYS];
    uint8_t iso_aid_len;
    uint8_t num_keys;
    uint8_t key_len;
    // Most files the application has held while loaded. EV1 and EV3 reuse the slots
    // of deleted files, which only matters for the free memory it reports.
    uint8_t file_slots;
#if DFC_ENABLE_KEY_SETS
    uint8_t key_storage_len;
    uint16_t key_set_metadata_offset;
    uint16_t key_set_metadata_len;
#endif
    uint16_t iso_file_id;
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    uint16_t delegated_slot_number;
    uint16_t delegated_quota_limit;
    uint16_t delegated_free_blocks;
    uint8_t delegated_slot_version;
    bool delegated;
    // One-way application setting controlled by SetConfiguration option 00.
    bool delegated_format_disabled;
#endif
    uint8_t aid[3];
    uint8_t iso_aid[16];
    bool has_iso_file_id;
    uint8_t key_settings_1;
    uint8_t key_settings_2;
    uint8_t auth_command;
    // Command-mask policy. If absent, commands are inferred from key type and generation.
    bool has_auth_commands;
    uint8_t auth_commands;
    bool has_preferred_auth_command;
    uint8_t preferred_auth_command;
    bool has_sm_disable;
    uint8_t sm_disable;
    // Allow application deletion with AppMasterKey authentication regardless
    // of the PICC-level delete setting.
    bool delete_with_app_master;
    uint8_t key_versions[DFC_MAX_KEYS];
#if DFC_ENABLE_KEY_SETS
    uint8_t num_key_sets;
    uint8_t max_key_size;
    uint8_t key_set_settings;
#endif
#if DFC_ENABLE_APPLICATION_CAPABILITY_DATA
    bool has_capability_data;
    uint8_t capability_data[DFC_APPLICATION_CAPABILITY_DATA_LENGTH];
#endif
} DfcApplication;

// Card generation label.
typedef enum {
    DfcGenerationEv1 = 1,
    DfcGenerationEv2 = 2,
    DfcGenerationEv3 = 3,
} DfcGeneration;

typedef struct {
    DfcGeneration generation;
    // User memory in octets, the capacity the emulated card advertises.
    uint32_t storage;
    // Highest modeled nonvolatile allocation. Deletes do not lower this value;
    // FormatPICC resets it so GetFreeMemory remains stable across reloads.
    uint32_t nonvolatile_memory_high_water;
    // Captured card families differ on whether EV2 NonFirst starts at counter zero.
    bool ev2_nonfirst_resets_command_counter;
    // Most applications the card has held while loaded. EV1 and EV3 reuse the directory
    // slots of deleted ones, which only matters for the free memory it reports.
    uint8_t application_slots;
    // The UID itself lives on DfcCredential; this records where it came from.
    DfcUidProvenance uid_provenance;
    // Optional seven-octet GetVersion response overrides.
    bool has_hardware_version;
    bool has_software_version;
    uint8_t hardware_version[7];
    uint8_t software_version[7];
    // What ends the last frame of GetVersion: the batch and the week and year of production.
    bool has_production_data;
    uint8_t production_data[DFC_PRODUCTION_DATA_LENGTH];
} DfcCard;

typedef struct {
    uint8_t uid_len;
    // PICC keys, slot 0 first. Slot 0 is the master key; later generations
    // define further slots, so this is a list rather than one key. Interned
    // references into key_pool, addressed the same way an application's are.
    DfcKeyRef picc_key_refs[DFC_MAX_KEYS];
    uint8_t picc_num_keys;
    uint8_t picc_key_len;
    uint8_t picc_ats_len;
#if DFC_ENABLE_VIRTUAL_CARD
    uint8_t virtual_card_installation_id_len;
    uint8_t virtual_card_uid_len;
#endif
    uint8_t num_apps;
    DfcFileCount num_files;
    DfcFilePoolSize file_pool_used;
    // Dual-ended interned key pool counts: 16-byte unique keys grow up from
    // key_pool[0]; 24-byte unique keys grow down from key_pool[DFC_KEY_POOL_SIZE].
    DfcKeyRef key_pool_16_count;
    DfcKeyRef key_pool_24_count;

    DfcApplication apps[DFC_MAX_APPS];
    DfcFile files[DFC_MAX_FILES];
    DfcCard card;

#if DFC_ENABLE_PROXIMITY_CHECK
    uint16_t picc_proximity_published_response_time;
    bool picc_has_proximity_key;
    uint8_t picc_proximity_key[DFC_AES_KEY_LENGTH];
    uint8_t picc_proximity_option;
    bool picc_has_proximity_bitrate;
    uint8_t picc_proximity_bitrate;
#endif

    uint8_t uid[DFC_DESFIRE_UID_MAX_LENGTH];
    uint8_t picc_key_settings_1;
    uint8_t picc_key_settings_2;
    uint8_t picc_auth_command;
    bool picc_has_auth_commands;
    uint8_t picc_auth_commands;
    bool picc_has_preferred_auth_command;
    uint8_t picc_preferred_auth_command;
    uint8_t picc_key_versions[DFC_MAX_KEYS];

    // PICC configuration reachable through SetConfiguration.
    bool picc_random_id;
    // Selects the legacy 0x80 prefix instead of the ISO-compatible 0x08 prefix.
    bool picc_random_id_legacy;
    bool picc_format_disabled;
    // What every key of a new application starts with, key first and then its
    // version. All zero unless SetConfiguration changed it.
    uint8_t picc_default_key[DFC_DEFAULT_KEY_LENGTH];
    uint8_t picc_ats[DFC_PICC_ATS_MAX];
    bool picc_has_sak;
    uint8_t picc_sak;
    bool picc_has_atqa;
    uint8_t picc_atqa[2];
    bool picc_has_sm_disable;
    uint8_t picc_sm_disable;

#if DFC_ENABLE_EV2_SECURE_MESSAGING
    bool picc_has_ev2_capabilities;
    uint8_t picc_ev2_capabilities[DFC_EV2_CAPABILITY_LENGTH];
    // Which of the card-level keys 10-12 and 20-23 are set, lowest number in bit 0, and
    // their versions. Zero when not known: then the flags of the feature a key belongs to
    // decide. See dfc_credential_card_key_is_set.
    uint8_t picc_card_keys_set;
    uint8_t picc_card_key_versions[DFC_CARD_KEY_COUNT];
    uint8_t virtual_card_configuration_key[DFC_AES_KEY_LENGTH];
#endif

#if DFC_ENABLE_STATIC_SIGNATURE
    bool picc_has_static_signature;
    uint8_t picc_static_signature[DFC_STATIC_SIGNATURE_LENGTH];
#endif

#if DFC_ENABLE_VIRTUAL_CARD
    bool virtual_card_configured;
    uint8_t virtual_card_installation_id[DFC_VIRTUAL_CARD_MAX_INSTALLATION_ID_LENGTH];
    uint8_t virtual_card_information;
    uint8_t virtual_card_capabilities[DFC_VIRTUAL_CARD_CAPABILITY_LENGTH];
    uint8_t virtual_card_uid[DFC_VIRTUAL_CARD_UID_MAX_LENGTH];
    uint8_t virtual_card_select_mac_key[DFC_AES_KEY_LENGTH];
    uint8_t virtual_card_select_encryption_key[DFC_AES_KEY_LENGTH];
    bool virtual_card_authentication_mandatory;
    bool virtual_card_proximity_mandatory;
#endif

#if DFC_ENABLE_DELEGATED_APPLICATIONS
    bool picc_has_dam_keys;
    uint8_t picc_dam_auth_key[DFC_AES_KEY_LENGTH];
    uint8_t picc_dam_mac_key[DFC_AES_KEY_LENGTH];
    uint8_t picc_dam_encryption_key[DFC_AES_KEY_LENGTH];
    // Slots whose application was deleted. The card keeps their version and quota.
    uint8_t picc_delegated_slot_count;
    uint8_t picc_delegated_slots[DFC_DELEGATED_EMPTY_SLOTS][DFC_DELEGATED_SLOT_LENGTH];
#endif

    // Variable file payload storage. Standard-data files allocate slices here.
    uint8_t file_pool[DFC_FILE_POOL_SIZE];

    // Variable key storage, shared by every application and the PICC record.
    uint8_t key_pool[DFC_KEY_POOL_SIZE];
#if DFC_ENABLE_KEY_SETS
    // Sparse metadata for applications that actually use multiple key sets.
    // Each application owns one compact slice addressed by the fields above.
    uint8_t key_set_metadata_pool[DFC_KEY_SET_METADATA_POOL_SIZE];
    uint16_t key_set_metadata_pool_used;
#endif

    // From a newer writer. Saved again as they came.
    DfcExtensions extensions;

    // Set by every change a reader makes that is saved with the card. Cleared by
    // dfc_credential_clear_dirty and by decoding. A transaction holds writes back without
    // setting it, so read it once the transaction is over: committed or aborted by the
    // reader, or rolled back by a field loss or by freeing the session. A card whose dirty
    // is clear then saves as it did before. Whoever edits the fields calls
    // dfc_credential_mark_dirty.
    bool dirty;
} DfcCredential;

// This model owns only inline storage and offsets into its own pools. Do not
// add owning pointers without redesigning dfc_credential_copy_model.

DfcCredential* dfc_credential_alloc(void);
void dfc_credential_free(DfcCredential* dfc_credential);

// Reset `credential` to the empty credential: factory PICC settings, no
// applications, files or keys. Every octet of the previous content, key material
// included, is wiped first. This is the one state a function that fills a
// credential from outside input (dfc_der_decode, dfc_text_parse,
// dfc_credential_load, dfc_target_credential_decode) leaves behind on every
// failure; none of them ever leaves a credential partly populated.
bool dfc_credential_clear(DfcCredential* dfc_credential);
// Factory defaults and a generated UID, without applications or files. Returns
// false, leaving the credential unchanged, if randomness is unavailable.
bool dfc_credential_init_factory(DfcCredential* credential);
// Resets credential to a blank, emulatable template: random UID, a default AID, a
// single D40 DES key (all-zero, key 0), and one empty writable Standard Data file -
// enough for a DESFire reader/writer to authenticate against and WriteData into during
// emulation. Used by the "Blank Card" main menu flow (emulate -> write -> save).
// Returns false, leaving the credential unchanged, if randomness is unavailable.
bool dfc_credential_init_blank(DfcCredential* dfc_credential);

// The singular command fields are retained for existing C callers. A v6+ mask
// takes precedence whenever its corresponding has_auth_commands flag is set.
uint8_t dfc_credential_default_auth_commands(uint8_t key_settings_2, DfcGeneration generation);
uint8_t dfc_credential_possible_auth_commands(uint8_t key_settings_2, DfcGeneration generation);
uint8_t dfc_credential_compiled_auth_commands(void);
// The logins a card takes for its own key when it says nothing else.
uint8_t
    dfc_credential_default_picc_auth_commands(uint8_t key_settings_2, DfcGeneration generation);
uint8_t dfc_credential_picc_auth_commands(const DfcCredential* credential);
uint8_t
    dfc_credential_app_auth_commands(const DfcCredential* credential, const DfcApplication* app);

// Derive the per-key byte length from the Key Settings 2 crypto-type bits
// (00=DES/2K3DES 8 or 16 bytes stored as 16, 01=3K3DES 24 bytes, 10=AES 16 bytes).
size_t dfc_credential_key_length(uint8_t key_settings_2);
// Octets a key occupies in the pool. Fixed by key type: an 8-octet DES key is
// held as 16, so a slot is always 16 or 24 wide.
size_t dfc_credential_stored_key_length(size_t key_len);
bool dfc_credential_uid_is_detectable(const DfcCredential* dfc_credential);

// Whether a stored user ATS can actually be answered with. An ATS states its own
// length in its first octet, so one whose first octet disagrees with the stored
// length describes nothing the emulator could transmit. A credential carrying one
// is refused as unsupported rather than emulated with a repaired ATS. True when
// no user ATS is stored, which is the common case.
bool dfc_credential_picc_ats_is_consistent(const DfcCredential* dfc_credential);

DfcApplication* dfc_credential_get_application(DfcCredential* credential, size_t app_index);
const DfcApplication*
    dfc_credential_get_application_const(const DfcCredential* credential, size_t app_index);
DfcApplication* dfc_credential_get_primary_application(DfcCredential* credential);
const DfcApplication*
    dfc_credential_get_primary_application_const(const DfcCredential* credential);
DfcApplication* dfc_credential_find_application(DfcCredential* credential, const uint8_t aid[3]);
DfcApplication*
    dfc_credential_find_application_desfire_order(DfcCredential* credential, const uint8_t aid[3]);
size_t dfc_credential_application_index(DfcCredential* credential, DfcApplication* application);
DfcApplication* dfc_credential_create_application_desfire_order(
    DfcCredential* credential,
    const uint8_t aid[3],
    uint8_t key_settings_1,
    uint8_t key_settings_2);
DfcApplication* dfc_credential_replace_application_desfire_order(
    DfcCredential* credential,
    size_t app_index,
    const uint8_t aid[3],
    uint8_t key_settings_1,
    uint8_t key_settings_2,
    bool has_key_sets,
    size_t key_set_count,
    size_t max_key_size);
bool dfc_credential_delete_application_at(DfcCredential* credential, size_t app_index);
void dfc_credential_format_picc(DfcCredential* credential);

DfcFile* dfc_credential_find_file(DfcCredential* credential, uint8_t number);
DfcFile*
    dfc_credential_find_file_in_app(DfcCredential* credential, size_t app_index, uint8_t number);
DfcFile* dfc_credential_create_file(DfcCredential* credential, size_t app_index, uint8_t number);
bool dfc_credential_delete_file(DfcCredential* credential, size_t app_index, uint8_t number);
// The file listed after `after` in an application, or the first one for NULL.
DfcFile*
    dfc_credential_next_file_in_app(DfcCredential* credential, size_t app_index, DfcFile* after);
size_t dfc_credential_count_files_in_app(const DfcCredential* credential, size_t app_index);

// Shared-pool helpers for key material. `application` selects an application;
// NULL selects the PICC record. Reset clears an application to a blank state
// with no pool slice, and is what callers use in place of a bare memset.
void dfc_credential_reset_application(DfcApplication* application);
bool dfc_credential_has_default_key(const DfcCredential* credential);
// True if applying `credential->picc_default_key` to a new or replaced
// application with `stored_key_len` (16 or 24) will fit in key_pool without
// failing. When `replaced` is non-NULL, space uniquely owned by `replaced`
// that would be reclaimed on release is accounted for.
bool dfc_credential_can_apply_default_key(
    const DfcCredential* credential,
    const DfcApplication* replaced,
    size_t stored_key_len);
// Gives every key of an application the default key and its version.
// Returns false if the key pool cannot accommodate a new non-zero default key.
bool dfc_credential_apply_default_key(DfcCredential* credential, DfcApplication* application);
// Whether a card of this generation can hold the ISO identifier. An EV1 takes the ones
// that newer cards reserve (measured).
bool dfc_credential_can_hold_iso_file_id(const DfcCredential* credential, uint16_t value);
const uint8_t* dfc_credential_key_const(
    const DfcCredential* credential,
    const DfcApplication* application,
    size_t slot);
// Store key material in `slot` via copy-on-write interning. All-zero keys use
// 0 bytes of key_pool; identical keys share one unique entry. Returns false
// without modifying the credential if the key pool is full or arguments are invalid.
bool dfc_credential_set_key(
    DfcCredential* credential,
    DfcApplication* application,
    size_t slot,
    const uint8_t* key,
    size_t key_len);
// Allocate or resize the record's key list to hold `num_keys` keys of
// `key_len` (zero-filled). Records num_keys and key_len on the target on
// success. Returns false if num_keys exceeds DFC_MAX_KEYS or key_len is invalid.
bool dfc_credential_keys_resize(
    DfcCredential* credential,
    DfcApplication* application,
    size_t num_keys,
    size_t key_len);
#if DFC_ENABLE_KEY_SETS
bool dfc_credential_key_sets_resize(
    DfcCredential* credential,
    DfcApplication* application,
    size_t num_key_sets,
    size_t num_keys,
    size_t active_key_len,
    size_t max_key_size);
const uint8_t* dfc_credential_key_in_set_const(
    const DfcCredential* credential,
    const DfcApplication* application,
    size_t key_set_number,
    size_t slot);
bool dfc_credential_set_key_in_set(
    DfcCredential* credential,
    DfcApplication* application,
    size_t key_set_number,
    size_t slot,
    const uint8_t* key,
    size_t key_len);
// Metadata pointers are invalidated when an application's key sets are resized
// or released, or when another application's metadata is compacted.
uint8_t* dfc_credential_key_version_in_set(
    DfcCredential* credential,
    DfcApplication* application,
    size_t key_set_number,
    size_t slot);
const uint8_t* dfc_credential_key_version_in_set_const(
    const DfcCredential* credential,
    const DfcApplication* application,
    size_t key_set_number,
    size_t slot);
uint8_t* dfc_credential_key_set_version(
    DfcCredential* credential,
    DfcApplication* application,
    size_t key_set_number);
const uint8_t* dfc_credential_key_set_version_const(
    const DfcCredential* credential,
    const DfcApplication* application,
    size_t key_set_number);
uint8_t* dfc_credential_key_set_type(
    DfcCredential* credential,
    DfcApplication* application,
    size_t key_set_number);
const uint8_t* dfc_credential_key_set_type_const(
    const DfcCredential* credential,
    const DfcApplication* application,
    size_t key_set_number);
bool dfc_credential_key_set_is_initialized(
    const DfcCredential* credential,
    const DfcApplication* application,
    size_t key_set_number);
bool dfc_credential_key_set_set_initialized(
    DfcCredential* credential,
    DfcApplication* application,
    size_t key_set_number,
    bool initialized);
bool dfc_credential_roll_key_set(
    DfcCredential* credential,
    DfcApplication* application,
    size_t key_set_number);
#endif
void dfc_credential_keys_release(DfcCredential* credential, DfcApplication* application);
size_t dfc_credential_key_pool_used(const DfcCredential* credential);
size_t dfc_credential_key_pool_free(const DfcCredential* credential);

// Shared-pool helpers for standard/backup data files.
uint8_t* dfc_file_data(DfcCredential* credential, DfcFile* file);
const uint8_t* dfc_file_data_const(const DfcCredential* credential, const DfcFile* file);
// Allocate or resize the file's pool slice to `data_len` (zero-filled on grow).
// Returns false if the pool is exhausted or data_len exceeds DFC_MAX_FILE_DATA.
bool dfc_file_resize(DfcCredential* credential, DfcFile* file, size_t data_len);
void dfc_file_release(DfcCredential* credential, DfcFile* file);
// A file format stores the records there are, and a card needs room for all it may take.
// Give each record file with nothing missing that room, in order, as far as the pool goes.
// A file left out can still be read.
void dfc_credential_reserve_records(DfcCredential* credential);
size_t dfc_credential_file_pool_free(const DfcCredential* credential);

// Copy the complete pointer-free model, including both pools and their slice
// metadata. Whole-model assignment ensures future inline fields are included.
void dfc_credential_copy_model(DfcCredential* dst, const DfcCredential* src);

// Validate all semantic rules and internal pool bookkeeping before a model is
// copied, encoded, or exposed through a foreign-runtime interface.
DfcModelStatus dfc_credential_validate_model(const DfcCredential* credential);

// Sets a file's allocation to `size` and records it as complete.
bool dfc_file_set_data_size(DfcCredential* credential, DfcFile* file, uint32_t size);

#if DFC_ENABLE_DELEGATED_APPLICATIONS
// The slot in DFC_DELEGATED_SLOT_LENGTH octets, or NULL when it is not an empty one.
const uint8_t* dfc_credential_empty_delegated_slot(const DfcCredential* credential, uint16_t slot);
// Keeps the slot of an application that is about to be deleted. When all places are taken
// the one kept longest goes.
void dfc_credential_keep_delegated_slot(DfcCredential* credential, const DfcApplication* app);
void dfc_credential_forget_delegated_slot(DfcCredential* credential, uint16_t slot);
// False when the octets are not a list of different slots with a quota.
bool dfc_credential_restore_delegated_slots(
    DfcCredential* credential,
    const uint8_t* slots,
    size_t length);
#endif

#if DFC_ENABLE_EV2_SECURE_MESSAGING
// The card-level AES keys of an EV2 or EV3 besides the master key: 10-12 for delegated
// applications, 20-23 for virtual cards and the proximity check.
bool dfc_credential_card_key_is_set(const DfcCredential* credential, uint8_t key_number);
// The storage of such a key, or NULL when this build does not have the feature.
uint8_t* dfc_credential_card_key(DfcCredential* credential, uint8_t key_number);
uint8_t dfc_credential_card_key_version(const DfcCredential* credential, uint8_t key_number);
// The state above in one piece, as files store it: the keys that are set, all versions, and
// the virtual card configuration key.
void dfc_credential_card_key_state(
    const DfcCredential* credential,
    uint8_t state[DFC_CARD_KEY_STATE_LENGTH]);
// The keys whose values the credential has, one bit each as in that state.
uint8_t dfc_credential_possible_card_keys(const DfcCredential* credential);
// False when it names keys whose values the credential does not have.
bool dfc_credential_restore_card_key_state(
    DfcCredential* credential,
    const uint8_t state[DFC_CARD_KEY_STATE_LENGTH]);
// Stores a key and switches on what depends on it.
bool dfc_credential_set_card_key(
    DfcCredential* credential,
    uint8_t key_number,
    const uint8_t key[DFC_AES_KEY_LENGTH],
    uint8_t version);
#endif
#if DFC_ENABLE_PROXIMITY_CHECK
// What a genuine card of the generation publishes about its response time.
void dfc_credential_default_proximity(DfcCredential* credential);
#endif

void dfc_credential_mark_dirty(DfcCredential* credential);
void dfc_credential_clear_dirty(DfcCredential* credential);
