#include "dfc_challenge.h"
#include "dfc_emulator_commands_i.h"
#include "dfc_credential_i.h"
#include "dfc_ev2.h"
#include "dfc_ev2_crypto.h"

#if DFC_ENABLE_DESFIRE_EMULATOR

#define emulator_current_app         dfc_emulator_current_app
#define emulator_accepts_auth_cipher dfc_emulator_accepts_auth_cipher
#define emulator_key_len             dfc_emulator_key_len
#define emulator_num_keys            dfc_emulator_num_keys
#define emulator_key                 dfc_emulator_key
#define emulator_key_version         dfc_emulator_key_version
#define crc16_iso14443               dfc_crc16_iso14443
#define crc32_dfc                    dfc_crc32
#define d40_receive_plain            dfc_emulator_d40_receive_plain
#define des_key_version              dfc_emulator_des_key_version

void dfc_emulator_command_get_key_settings(DfcEmulator* emulator, DfcByteBuf* tx_buffer) {
    if(!dfc_emulator_command_require_directory_access(emulator, tx_buffer)) return;

    DfcCredential* credential = emulator->credential;
    DfcApplication* app = emulator_current_app(emulator);

    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
    if(emulator->selected_application == DfcEmulatorSelectedApplicationPicc) {
        dfc_bytebuf_append_byte(tx_buffer, credential->picc_key_settings_1);
        dfc_bytebuf_append_byte(
            tx_buffer,
            // An EV1 does not tell the type of the card's key.
            credential->card.generation == DfcGenerationEv1 ?
                0x01 :
                (credential->picc_key_settings_2 & DFC_KEY_TYPE_MASK) | 0x01);
    } else if(app) {
        dfc_bytebuf_append_byte(tx_buffer, app->key_settings_1);
        // Bit 5 is a modifier on CreateApplication rather than state an
        // application holds, so it is not reported back. It is still kept in the
        // stored settings, where the file commands read it.
        dfc_bytebuf_append_byte(
            tx_buffer, app->key_settings_2 & (DFC_KEY_TYPE_MASK | DFC_NUM_KEYS_MASK));
#if DFC_ENABLE_KEY_SETS
        if(app->num_key_sets > 1) {
            const uint8_t* version = dfc_credential_key_set_version_const(credential, app, 0);
            if(!version) {
                dfc_bytebuf_reset(tx_buffer);
                dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
                return;
            }
            dfc_bytebuf_append_byte(tx_buffer, *version);
            dfc_bytebuf_append_byte(tx_buffer, app->num_key_sets);
            dfc_bytebuf_append_byte(tx_buffer, app->max_key_size);
            dfc_bytebuf_append_byte(tx_buffer, app->key_set_settings);
        }
#endif
    }
}

void dfc_emulator_command_get_key_version(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    size_t apdu_len,
    DfcByteBuf* tx_buffer) {
    uint8_t key_no = apdu[1];
#if DFC_ENABLE_KEY_SETS
    DfcApplication* app = emulator_current_app(emulator);
    if(!app && apdu_len == 3 && emulator->credential->card.generation != DfcGenerationEv1) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    if(app && emulator->credential->card.generation != DfcGenerationEv1 &&
       (key_no & DFC_KEY_SET_NUMBER_PRESENT_MASK) != 0) {
        if(apdu_len != 3) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
            return;
        }
        uint8_t key_set_selector = apdu[2];
        if(app->num_key_sets <= 1 && (key_no & DFC_KEY_SET_SECOND_APPLICATION_MASK) == 0 &&
           (key_set_selector & DFC_KEY_SET_RETRIEVAL_MASK) == 0 &&
           (key_set_selector & DFC_KEY_SET_NUMBER_MASK) != 0) {
            // hardware_physical_ev2_4k_ev2_key_sets.vec
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_NO_SUCH_KEY);
            return;
        }
        if(app->num_key_sets <= 1 && ((key_set_selector & DFC_KEY_SET_RETRIEVAL_MASK) != 0 ||
                                      (key_set_selector & DFC_KEY_SET_NUMBER_MASK) != 0)) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
            return;
        }
        if((key_no & DFC_KEY_SET_SECOND_APPLICATION_MASK) != 0) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
            return;
        }
        if((key_set_selector & DFC_KEY_SET_RETRIEVAL_MASK) != 0) {
            if((key_no & DFC_KEY_NUMBER_MASK) != 0 ||
               (key_set_selector & DFC_KEY_SET_NUMBER_MASK) != 0) {
                dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
                return;
            }
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
            const uint8_t* versions =
                dfc_credential_key_set_version_const(emulator->credential, app, 0);
            if(!versions) {
                dfc_bytebuf_reset(tx_buffer);
                dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
                return;
            }
            dfc_bytebuf_append_bytes(tx_buffer, versions, app->num_key_sets);
            return;
        }
        size_t key_set_number = key_set_selector & DFC_KEY_SET_NUMBER_MASK;
        size_t slot = key_no & DFC_KEY_NUMBER_MASK;
        uint8_t* version =
            dfc_credential_key_version_in_set(emulator->credential, app, key_set_number, slot);
        if(!version) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_NO_SUCH_KEY);
            return;
        }
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
        dfc_bytebuf_append_byte(tx_buffer, *version);
        return;
    }
#else
    DFC_UNUSED(apdu_len);
#endif
    if(apdu_len != 2) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }
#if DFC_ENABLE_KEY_SETS
    // The second of two selected applications
    // (hardware_physical_ev3_8k_ev2_two_applications_original_session.vec).
    if(emulator->selected_secondary_application &&
       (key_no & DFC_KEY_SET_SECOND_APPLICATION_MASK) != 0) {
        const DfcApplication* second = dfc_emulator_authentication_app(emulator, key_no);
        key_no &= DFC_KEY_NUMBER_MASK;
        const bool there = second && key_no < second->num_keys;
        dfc_bytebuf_append_byte(tx_buffer, there ? DFC_STATUS_OK : DFC_STATUS_NO_SUCH_KEY);
        if(there) dfc_bytebuf_append_byte(tx_buffer, second->key_versions[key_no]);
        return;
    }
#endif
#if DFC_ENABLE_SPECIAL_KEY_STATUS
    if(dfc_emulator_command_picc_disabled_special_key(emulator, key_no, false)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return;
    }
#endif
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    if(!emulator_current_app(emulator) &&
       dfc_credential_card_key_is_set(emulator->credential, key_no)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
        dfc_bytebuf_append_byte(
            tx_buffer, dfc_credential_card_key_version(emulator->credential, key_no));
        return;
    }
#endif
    // Two keys an EV3 has and never tells about, like its login with them.
    if(!emulator_current_app(emulator) && (key_no == 0x18 || key_no == 0x19) &&
       emulator->credential->card.generation == DfcGenerationEv3) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return;
    }
    // PICC-level originality keys 1 through 4 report a fixed version of 0x00
    // even though they are not changeable.
    if(!emulator_current_app(emulator) && key_no >= 0x01 && key_no <= 0x04) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
        dfc_bytebuf_append_byte(tx_buffer, 0x00);
        return;
    }
    if(key_no >= emulator_num_keys(emulator)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_NO_SUCH_KEY);
        return;
    }

    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
    dfc_bytebuf_append_byte(tx_buffer, *emulator_key_version(emulator, key_no));
}

// Whether a session authenticated as key `auth` may change key `target_key_no`
// of the current application under that application's key settings. Key 0 (the
// master) changes only if the master-changeable bit is set and the caller IS key
// 0. Any other key follows the change-key field: frozen, "each key changes
// itself", key 0 only, or one named key.
static DfcApplication* change_key_target_app(DfcEmulator* emulator, uint8_t encoded_key_no) {
    return emulator->selected_application == DfcEmulatorSelectedApplicationApp ?
               dfc_emulator_authentication_app(emulator, encoded_key_no) :
               NULL;
}

static const uint8_t* change_key_target(DfcEmulator* emulator, uint8_t encoded_key_no) {
    uint8_t key_no = encoded_key_no & 0x3Fu;
    DfcApplication* app = change_key_target_app(emulator, encoded_key_no);
    return emulator->selected_application == DfcEmulatorSelectedApplicationApp ?
               dfc_credential_key_const(emulator->credential, app, key_no) :
               emulator_key(emulator, key_no);
}

static bool change_key_store(
    DfcEmulator* emulator,
    uint8_t encoded_key_no,
    const uint8_t* new_key,
    size_t new_key_len) {
    uint8_t key_no = encoded_key_no & 0x3Fu;
    bool in_app = emulator->selected_application == DfcEmulatorSelectedApplicationApp;
    DfcApplication* app = in_app ? change_key_target_app(emulator, encoded_key_no) : NULL;
    if(in_app && !app) return false;
    return dfc_credential_set_key(
        emulator->credential, app, in_app ? key_no : 0, new_key, new_key_len);
}

static bool change_picc_master_key_atomic(
    DfcEmulator* emulator,
    const uint8_t* new_key,
    size_t new_key_len) {
    DfcCredential* credential = emulator->credential;
    size_t current_len = emulator_key_len(emulator);
    if(new_key_len == current_len)
        return dfc_credential_set_key(credential, NULL, 0, new_key, new_key_len);
    uint8_t saved_key[DFC_MAX_KEY_LEN] = {0};
    const uint8_t* prev = dfc_credential_key_const(credential, NULL, 0);
    if(prev) memcpy(saved_key, prev, current_len);
    size_t num_keys = emulator_num_keys(emulator);
    if(!dfc_credential_keys_resize(credential, NULL, num_keys, new_key_len)) {
        dfc_secure_wipe(saved_key, sizeof(saved_key));
        return false;
    }
    if(!dfc_credential_set_key(credential, NULL, 0, new_key, new_key_len)) {
        (void)dfc_credential_keys_resize(credential, NULL, num_keys, current_len);
        (void)dfc_credential_set_key(credential, NULL, 0, saved_key, current_len);
        dfc_secure_wipe(saved_key, sizeof(saved_key));
        return false;
    }
    dfc_secure_wipe(saved_key, sizeof(saved_key));
    return true;
}

static uint8_t* change_key_target_version(DfcEmulator* emulator, uint8_t encoded_key_no) {
    uint8_t key_no = encoded_key_no & 0x3Fu;
    DfcApplication* app = change_key_target_app(emulator, encoded_key_no);
    return emulator->selected_application == DfcEmulatorSelectedApplicationApp ?
               (app ? &app->key_versions[key_no] : NULL) :
               emulator_key_version(emulator, key_no);
}

static size_t change_key_target_length(DfcEmulator* emulator, uint8_t encoded_key_no) {
    DfcApplication* app = change_key_target_app(emulator, encoded_key_no);
    return emulator->selected_application == DfcEmulatorSelectedApplicationApp ?
               (app ? app->key_len : 0) :
               emulator_key_len(emulator);
}

static bool change_key_targets_secondary_app(const DfcEmulator* emulator, uint8_t encoded_key_no) {
    return emulator->selected_application == DfcEmulatorSelectedApplicationApp &&
           (encoded_key_no & 0x80u) != 0;
}

static bool can_change_key_as(DfcEmulator* emulator, uint8_t target_key_no, uint8_t auth) {
    DfcApplication* target_app = change_key_target_app(emulator, target_key_no);
    uint8_t target_slot = target_key_no & 0x3Fu;
    uint8_t auth_slot = auth & 0x3Fu;
    bool same_application = change_key_targets_secondary_app(emulator, target_key_no) ==
                            change_key_targets_secondary_app(emulator, auth);
    uint8_t ks1 = target_app ? target_app->key_settings_1 :
                               dfc_emulator_command_current_key_settings_1(emulator);
    if(target_slot == 0x00) {
        return ((ks1 & DFC_KS1_MASTER_KEY_CHANGEABLE) != 0) && same_application &&
               auth_slot == 0x00;
    }
    const uint8_t change_access = (uint8_t)(ks1 >> DFC_KS1_CHANGE_KEY_ACCESS_SHIFT);
    if(change_access == DFC_CHANGE_KEY_ACCESS_FROZEN) return false;
    // AppChangeKey and AppRollKey require AppMasterKey authentication regardless
    // of the application's general change-key setting. Key 0 is handled above.
    if(target_app) {
        bool target_is_change_key = change_access <= 0x0D && target_slot == change_access;
        bool target_is_roll_key = false;
#if DFC_ENABLE_KEY_SETS
        uint8_t roll_key = target_app->key_set_settings & DFC_KEY_SET_NUMBER_MASK;
        target_is_roll_key = target_app->num_key_sets > 1 && target_slot == roll_key;
#endif
        if(target_is_change_key || target_is_roll_key)
            return same_application && auth_slot == 0x00;
    }
    if(change_access == DFC_CHANGE_KEY_ACCESS_SAME)
        return same_application && auth_slot == target_slot;
    if(change_access == 0x00) return same_application && auth_slot == 0x00;
    return same_application && auth_slot == change_access;
}

static bool can_change_key(DfcEmulator* emulator, uint8_t target_key_no) {
    return can_change_key_as(emulator, target_key_no, emulator->auth_key_no);
}

// What a card says to a key change it refuses: a key nobody may change is
// PERMISSION_DENIED, and one that another login could change is AUTHENTICATION_ERROR
// (hardware_genuine_ev1_2k_key_changes.vec, hardware_physical_ev3_8k_key_changes.vec).
static uint8_t change_key_refusal(DfcEmulator* emulator, uint8_t target_key_no) {
    uint8_t ks1 = dfc_emulator_command_current_key_settings_1(emulator);
    bool never = (target_key_no & 0x3Fu) == 0 ?
                     (ks1 & DFC_KS1_MASTER_KEY_CHANGEABLE) == 0 :
                     (ks1 >> DFC_KS1_CHANGE_KEY_ACCESS_SHIFT) == DFC_CHANGE_KEY_ACCESS_FROZEN;
    return never ? DFC_STATUS_PERMISSION_DENIED : DFC_STATUS_AUTHENTICATION_ERR;
}

// An EV1 takes exactly the cryptogram that the new key needs, with no spare
// padding block, and calls anything else a length error. The one exception it
// showed: 24 octets for a 24-octet key pass the length check and then fail the
// CRC. Same vector as above.
static uint8_t ev1_change_key_length_status(size_t encrypted_len, size_t needed, size_t key_len) {
    if(encrypted_len == needed) return DFC_STATUS_OK;
    return key_len == DFC_MAX_KEY_LEN && encrypted_len == key_len ? DFC_STATUS_INTEGRITY_ERROR :
                                                                    DFC_STATUS_LENGTH_ERROR;
}

static bool
    change_key_d40_padding_valid(const uint8_t* clear, size_t content_len, size_t clear_len) {
    if(content_len > clear_len) return false;
    for(size_t i = content_len; i < clear_len; i++) {
        if(clear[i] != 0) return false;
    }
    return true;
}

static void mark_key_change_dirty(DfcEmulator* emulator) {
    dfc_credential_mark_dirty(emulator->credential);
#if DFC_ENABLE_TRANSACTIONAL_DATA_FILES
    // A later file rollback must still leave this immediate key update dirty.
    if(emulator->transaction_snapshot_active) emulator->transaction_snapshot_dirty = true;
#endif
}

static void commit_picc_master_key_type(DfcEmulator* emulator, uint8_t requested_type);

static void dfc_emulator_command_change_key_d40(
    DfcEmulator* emulator,
    uint8_t encoded_key_no,
    const uint8_t* encrypted,
    size_t encrypted_len,
    DfcByteBuf* tx_buffer) {
    uint8_t key_no = encoded_key_no & 0x3F;
    size_t key_len = change_key_target_length(emulator, encoded_key_no);
    bool picc_master = !emulator_current_app(emulator) && key_no == 0;
    uint8_t requested_type = encoded_key_no & DFC_KEY_TYPE_MASK;
    if(picc_master) {
        size_t requested_len = dfc_credential_key_length(
            (uint8_t)((emulator->credential->picc_key_settings_2 & ~DFC_KEY_TYPE_MASK) |
                      requested_type));
        // A D40 login can also bring in a 3K3DES key (hardware_genuine_ev1_2k_picc_master_key.vec,
        // hardware_physical_ev3_8k_picc_master_key.vec).
        if(requested_type == DFC_KEY_TYPE_MASK) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
            return;
        }
        key_len = requested_len;
    }
    if(emulator->credential->card.generation == DfcGenerationEv1) {
        size_t needed = (key_len + 11u) & ~(size_t)7u;
        uint8_t status = ev1_change_key_length_status(encrypted_len, needed, key_len);
        if(status != DFC_STATUS_OK) {
            dfc_bytebuf_append_byte(tx_buffer, status);
            return;
        }
    }
    // An AES key for the card itself comes with its version octet
    // (hardware_genuine_ev1_2k_picc_master_key.vec).
    const bool with_version = picc_master && requested_type == DFC_KEY_TYPE_AES;
    const size_t covered_len = key_len + (with_version ? 1 : 0);
    struct {
        uint8_t clear[DFC_MAX_KEY_LEN + 8];
        uint8_t new_key[DFC_MAX_KEY_LEN];
    } s = {0};
    if((encrypted_len & 7u) != 0 || encrypted_len < covered_len + 2 ||
       encrypted_len > sizeof(s.clear)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }

    uint8_t status = DFC_STATUS_INTEGRITY_ERROR;
    if(!d40_receive_plain(
           emulator->secure_messaging->session_key,
           emulator->secure_messaging->session_key_len,
           encrypted,
           encrypted_len,
           s.clear)) {
        goto cleanup;
    }

    uint16_t expected_crc = crc16_iso14443(s.clear, covered_len);
    uint16_t actual_crc =
        (uint16_t)((uint16_t)s.clear[covered_len] | ((uint16_t)s.clear[covered_len + 1] << 8));
    if(expected_crc != actual_crc) goto cleanup;

    bool different = key_no != (emulator->auth_key_no & 0x3Fu) ||
                     change_key_targets_secondary_app(emulator, encoded_key_no) !=
                         change_key_targets_secondary_app(emulator, emulator->auth_key_no);
    if(different) {
        size_t crc2_offset = key_len + 2;
        if(encrypted_len < key_len + 4) {
            status = DFC_STATUS_LENGTH_ERROR;
            goto cleanup;
        }
        const uint8_t* old_key = change_key_target(emulator, encoded_key_no);
        if(!old_key) {
            status = DFC_STATUS_NO_SUCH_KEY;
            goto cleanup;
        }
        for(size_t i = 0; i < key_len; i++) {
            s.new_key[i] = s.clear[i] ^ old_key[i];
        }
        uint16_t expected_new_crc = crc16_iso14443(s.new_key, key_len);
        uint16_t actual_new_crc =
            (uint16_t)((uint16_t)s.clear[crc2_offset] | ((uint16_t)s.clear[crc2_offset + 1] << 8));
        if(expected_new_crc != actual_new_crc ||
           !change_key_d40_padding_valid(s.clear, key_len + 4, encrypted_len)) {
            goto cleanup;
        }
        if(!change_key_store(emulator, encoded_key_no, s.new_key, key_len)) {
            status = DFC_STATUS_OUT_OF_EEPROM;
            goto cleanup;
        }
        uint8_t* version = change_key_target_version(emulator, encoded_key_no);
        if(version) *version = des_key_version(s.new_key);
        mark_key_change_dirty(emulator);
        status = DFC_STATUS_OK;
        goto cleanup;
    }

    if(!change_key_d40_padding_valid(s.clear, covered_len + 2, encrypted_len)) goto cleanup;
    if(!change_key_target(emulator, encoded_key_no)) {
        status = DFC_STATUS_NO_SUCH_KEY;
        goto cleanup;
    }
    if(picc_master ? !change_picc_master_key_atomic(emulator, s.clear, key_len) :
                     !change_key_store(emulator, encoded_key_no, s.clear, key_len)) {
        status = DFC_STATUS_OUT_OF_EEPROM;
        goto cleanup;
    }
    dfc_emulator_retire_authentication(emulator);
    uint8_t* version = change_key_target_version(emulator, encoded_key_no);
    if(version) *version = with_version ? s.clear[key_len] : des_key_version(s.clear);
    if(picc_master) commit_picc_master_key_type(emulator, requested_type);
    mark_key_change_dirty(emulator);
    status = DFC_STATUS_OK;

cleanup:
    dfc_secure_wipe(&s, sizeof(s));
    dfc_bytebuf_append_byte(tx_buffer, status);
}

static void dfc_emulator_command_change_key_ev1(
    DfcEmulator* emulator,
    uint8_t encoded_key_no,
    const uint8_t* encrypted,
    size_t encrypted_len,
    DfcByteBuf* tx_buffer) {
    DfcSecureMessaging* sm = emulator->secure_messaging;
    uint8_t key_no = encoded_key_no & 0x3F;
    size_t current_key_len = change_key_target_length(emulator, encoded_key_no);
    size_t key_len = current_key_len;
    DfcApplication* app = change_key_target_app(emulator, encoded_key_no);
    uint8_t requested_type =
        (app ? app->key_settings_2 : emulator->credential->picc_key_settings_2) &
        DFC_KEY_TYPE_MASK;
    bool picc_master_type_change = !app && key_no == 0;
    if(picc_master_type_change) {
        requested_type = encoded_key_no & DFC_KEY_TYPE_MASK;
        if(requested_type == DFC_KEY_TYPE_MASK) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
            return;
        }
        uint8_t requested_settings =
            (uint8_t)((emulator->credential->picc_key_settings_2 & ~DFC_KEY_TYPE_MASK) |
                      requested_type);
        key_len = dfc_credential_key_length(requested_settings);
        if(key_len == 0 || key_len > DFC_MAX_KEY_LEN) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
            return;
        }
    }
    bool aes_key = requested_type == DFC_KEY_TYPE_AES;
    size_t block = dfc_block_size_for_cipher(sm->cipher);
    size_t version_len = aes_key ? 1 : 0;
    bool different = key_no != (emulator->auth_key_no & 0x3Fu) ||
                     change_key_targets_secondary_app(emulator, encoded_key_no) !=
                         change_key_targets_secondary_app(emulator, emulator->auth_key_no);
    size_t content = key_len + version_len + 4 + (different ? 4 : 0);

    if(emulator->credential->card.generation == DfcGenerationEv1) {
        size_t needed = (content + block - 1u) & ~(block - 1u);
        uint8_t status = ev1_change_key_length_status(encrypted_len, needed, key_len);
        if(status != DFC_STATUS_OK) {
            dfc_bytebuf_append_byte(tx_buffer, status);
            return;
        }
    }
    struct {
        uint8_t clear[48];
        uint8_t candidate_iv[sizeof(sm->iv)];
        uint8_t crc_input[2 + DFC_MAX_KEY_LEN + 1];
        uint8_t new_key[DFC_MAX_KEY_LEN];
    } s = {0};
    if(encrypted_len < content || encrypted_len > sizeof(s.clear) ||
       (encrypted_len & (block - 1u)) != 0) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }

    uint8_t status = DFC_STATUS_INTEGRITY_ERROR;
    memcpy(s.candidate_iv, sm->iv, sizeof(s.candidate_iv));
    // Decrypt with the current session IV; CBC mutates IV to the last CT block,
    // which is the EV1 next-IV for ChangeKey (encrypted-plain command).
    if(!dfc_cipher_cbc(
           dfc_cipher_for_authentication(sm->cipher),
           false,
           sm->session_key,
           sm->session_key_len,
           s.candidate_iv,
           encrypted,
           s.clear,
           encrypted_len)) {
        goto cleanup;
    }

    size_t cursor = key_len;
    uint8_t new_version = aes_key ? s.clear[cursor++] : 0;

    s.crc_input[0] = DFC_CMD_CHANGE_KEY;
    s.crc_input[1] = encoded_key_no;
    memcpy(s.crc_input + 2, s.clear, cursor);
    uint32_t expected_crc = crc32_dfc(s.crc_input, 2 + cursor);
    uint32_t actual_crc = (uint32_t)s.clear[cursor] | ((uint32_t)s.clear[cursor + 1] << 8) |
                          ((uint32_t)s.clear[cursor + 2] << 16) |
                          ((uint32_t)s.clear[cursor + 3] << 24);
    if(expected_crc != actual_crc) goto cleanup;
    cursor += 4;

    const uint8_t* old_key = change_key_target(emulator, encoded_key_no);
    if(!old_key) {
        status = DFC_STATUS_NO_SUCH_KEY;
        goto cleanup;
    }
    if(different) {
        if(key_len != current_key_len) {
            status = DFC_STATUS_PARAMETER_ERROR;
            goto cleanup;
        }
        for(size_t i = 0; i < key_len; i++) {
            s.new_key[i] = s.clear[i] ^ old_key[i];
        }
        uint32_t expected_new_crc = crc32_dfc(s.new_key, key_len);
        uint32_t actual_new_crc =
            (uint32_t)s.clear[cursor] | ((uint32_t)s.clear[cursor + 1] << 8) |
            ((uint32_t)s.clear[cursor + 2] << 16) | ((uint32_t)s.clear[cursor + 3] << 24);
        if(expected_new_crc != actual_new_crc) goto cleanup;
        cursor += 4;
    } else {
        memcpy(s.new_key, s.clear, key_len);
    }

    for(size_t i = cursor; i < encrypted_len; i++) {
        if(s.clear[i] != 0x00) goto cleanup;
    }

    if(!change_key_target(emulator, encoded_key_no)) {
        status = DFC_STATUS_MEMORY_ERROR;
        goto cleanup;
    }
    if(picc_master_type_change ? !change_picc_master_key_atomic(emulator, s.new_key, key_len) :
                                 !change_key_store(emulator, encoded_key_no, s.new_key, key_len)) {
        status = DFC_STATUS_MEMORY_ERROR;
        goto cleanup;
    }

    if(different) {
        memcpy(sm->iv, s.candidate_iv, sizeof(sm->iv));
    } else {
        dfc_emulator_retire_authentication(emulator);
    }
    uint8_t* version = change_key_target_version(emulator, encoded_key_no);
    if(version) *version = aes_key ? new_version : des_key_version(s.new_key);
    if(picc_master_type_change) commit_picc_master_key_type(emulator, requested_type);
    mark_key_change_dirty(emulator);
    status = DFC_STATUS_OK;

cleanup:
    dfc_secure_wipe(&s, sizeof(s));
    dfc_bytebuf_append_byte(tx_buffer, status);
    if(status == DFC_STATUS_OK && different) {
        // Keep session; response CMAC uses IV left from CBC (last cryptogram block).
        dfc_emulator_command_apply_ev1_response_secure_messaging(
            emulator, DFC_CMD_CHANGE_KEY, tx_buffer);
    }
}

static void commit_picc_master_key_type(DfcEmulator* emulator, uint8_t requested_type) {
    DfcCredential* credential = emulator->credential;
    if((credential->picc_key_settings_2 & DFC_KEY_TYPE_MASK) == requested_type) return;
    uint8_t new_ks2 =
        (uint8_t)((credential->picc_key_settings_2 & ~DFC_KEY_TYPE_MASK) | requested_type);
    credential->picc_key_settings_2 = new_ks2;
    credential->picc_has_auth_commands = true;
    credential->picc_auth_commands =
        dfc_credential_default_picc_auth_commands(new_ks2, credential->card.generation);
    if(credential->picc_has_preferred_auth_command &&
       (credential->picc_preferred_auth_command & credential->picc_auth_commands) == 0) {
        credential->picc_has_preferred_auth_command = false;
        credential->picc_preferred_auth_command = 0;
    }
    credential->picc_auth_command =
        requested_type == DFC_KEY_TYPE_AES    ? DFC_CMD_AUTHENTICATE_AES :
        requested_type == DFC_KEY_TYPE_3K3DES ? DFC_CMD_AUTHENTICATE_ISO :
                                                DFC_CMD_AUTHENTICATE_LEGACY;
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    credential->picc_has_dam_keys = false;
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    credential->picc_card_keys_set &= 0x78;
#endif
    dfc_secure_wipe(credential->picc_dam_auth_key, sizeof(credential->picc_dam_auth_key));
    dfc_secure_wipe(credential->picc_dam_mac_key, sizeof(credential->picc_dam_mac_key));
    dfc_secure_wipe(
        credential->picc_dam_encryption_key, sizeof(credential->picc_dam_encryption_key));
#endif
}

#if DFC_ENABLE_EV2_SECURE_MESSAGING
// Standard ChangeKey (0xC4) inside an EV2 (AuthenticateEV2First) session. The
// command metadata does not decrypt 0xC4, so the cryptogram arrives enciphered
// with the EV2 session key (IV from the transaction identifier and command
// counter) and ISO 0x80 padded; unlike the EV1 variant it carries NO CRC over
// the Cmd||KeyNo header (the command MAC already protects it). Format verified
// against Proxmark3 (DesfireChangeKey DACEV2): different key = (newKey XOR
// oldKey) || version || CRC32(newKey); same key = newKey || version. [ported #7]
// The card-level key a ChangeKey at card level names, other than the master key.
static uint8_t* change_key_card_key(DfcEmulator* emulator, uint8_t key_no) {
    if(emulator->selected_application != DfcEmulatorSelectedApplicationPicc) return NULL;
    return dfc_credential_card_key(emulator->credential, key_no);
}

// The master key changes the keys that open a session of their own, the virtual card
// configuration key itself and the keys behind it
// (hardware_physical_ev3_8k_ev2_picc_keys.vec).
static bool can_change_card_key(const DfcEmulator* emulator, uint8_t key_no) {
    const uint8_t login = emulator->ev2_authenticated_key_no;
    if(login == 0) return key_no <= DFC_VC_CONFIGURATION_KEY_NUMBER;
    return login == DFC_VC_CONFIGURATION_KEY_NUMBER && key_no >= DFC_VC_CONFIGURATION_KEY_NUMBER;
}

static void handle_change_key_ev2_standard(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    size_t apdu_len,
    DfcByteBuf* tx_buffer) {
    uint8_t encoded_key_no = apdu[1];
    uint8_t key_no = encoded_key_no & 0x3F;
    uint8_t* card_key = change_key_card_key(emulator, key_no);
    if(!card_key && key_no >= emulator_num_keys(emulator)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_NO_SUCH_KEY);
        return;
    }
    if(card_key && !can_change_card_key(emulator, key_no)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_AUTHENTICATION_ERR);
        return;
    }
    if(!card_key && !can_change_key_as(emulator, key_no, emulator->ev2_authenticated_key_no)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return;
    }

    const uint8_t* encrypted = apdu + 2;
    size_t encrypted_len = apdu_len - 2;
    struct {
        uint8_t clear[2 * DFC_AES_KEY_LENGTH];
        uint8_t new_key[DFC_MAX_KEY_LEN];
    } s = {0};
    if(encrypted_len != sizeof(s.clear)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }
    uint8_t status = DFC_STATUS_INTEGRITY_ERROR;
    size_t clear_len = 0;
    if(!dfc_ev2_decrypt_data(
           emulator->ev2_session_encryption_key,
           DfcEv2DirectionCommand,
           emulator->ev2_command_counter,
           emulator->ev2_transaction_identifier,
           encrypted,
           encrypted_len,
           s.clear,
           &clear_len,
           false)) {
        goto cleanup;
    }

    bool picc_master = emulator->selected_application == DfcEmulatorSelectedApplicationPicc &&
                       key_no == 0;
    DfcApplication* current_app = emulator_current_app(emulator);
    uint8_t current_type = current_app ?
                               current_app->key_settings_2 & DFC_KEY_TYPE_MASK :
                               emulator->credential->picc_key_settings_2 & DFC_KEY_TYPE_MASK;
    uint8_t requested_type = picc_master ? encoded_key_no & DFC_KEY_TYPE_MASK : current_type;
    if(picc_master && requested_type == DFC_KEY_TYPE_MASK) {
        status = DFC_STATUS_PARAMETER_ERROR;
        goto cleanup;
    }
    size_t key_len =
        picc_master ?
            dfc_credential_key_length(
                (uint8_t)((emulator->credential->picc_key_settings_2 & ~DFC_KEY_TYPE_MASK) |
                          requested_type)) :
            emulator_key_len(emulator);
    bool aes_key = card_key || requested_type == DFC_KEY_TYPE_AES;
    if(card_key) key_len = DFC_AES_KEY_LENGTH;
    size_t version_len = aes_key ? DFC_CHANGE_KEY_EV2_VERSION_LENGTH : 0;
    bool different = key_no != emulator->ev2_authenticated_key_no;
    size_t expected_len = key_len + version_len + (different ? 4 : 0);
    if(clear_len != expected_len) {
        status = DFC_STATUS_LENGTH_ERROR;
        goto cleanup;
    }

    uint8_t new_version = aes_key ? s.clear[key_len] : 0;
    const uint8_t* old_key = card_key ? card_key : emulator_key(emulator, key_no);
    if(!old_key) {
        status = DFC_STATUS_NO_SUCH_KEY;
        goto cleanup;
    }
    if(different) {
        for(size_t i = 0; i < key_len; i++) {
            s.new_key[i] = s.clear[i] ^ old_key[i];
        }
        size_t crc_offset = key_len + version_len;
        uint32_t expected_new_crc = crc32_dfc(s.new_key, key_len);
        uint32_t actual_new_crc =
            (uint32_t)s.clear[crc_offset] | ((uint32_t)s.clear[crc_offset + 1] << 8) |
            ((uint32_t)s.clear[crc_offset + 2] << 16) | ((uint32_t)s.clear[crc_offset + 3] << 24);
        if(expected_new_crc != actual_new_crc) goto cleanup;
    } else {
        memcpy(s.new_key, s.clear, key_len);
    }

    if(card_key) {
        (void)dfc_credential_set_card_key(emulator->credential, key_no, s.new_key, new_version);
    } else {
        bool stored_ok = picc_master ?
                             change_picc_master_key_atomic(emulator, s.new_key, key_len) :
                             dfc_credential_set_key(
                                 emulator->credential,
                                 emulator_current_app(emulator),
                                 emulator_current_app(emulator) ? key_no : 0,
                                 s.new_key,
                                 key_len);
        if(!stored_ok) {
            status = DFC_STATUS_OUT_OF_EEPROM;
            goto cleanup;
        }
        if(picc_master) commit_picc_master_key_type(emulator, requested_type);
        if(!aes_key) new_version = des_key_version(s.new_key);
        *emulator_key_version(emulator, key_no) = new_version;
    }
    dfc_credential_mark_dirty(emulator->credential);
    status = DFC_STATUS_OK;
    if(!different) {
        // Changing the authenticated key terminates the session; plain response.
        dfc_emulator_reset_session(emulator);
        emulator->ev2_response_plain = true;
    }
    // A different key keeps the session; the envelope MACs the response.

cleanup:
    dfc_secure_wipe(&s, sizeof(s));
    dfc_bytebuf_append_byte(tx_buffer, status);
}
#endif // DFC_ENABLE_EV2_SECURE_MESSAGING

// The later cards look at the length before the login, the key number and the right to
// change it (hardware_physical_ev3_8k_key_changes.vec).
// EV2 secure messaging checks its own lengths.
static bool change_key_length_is_plausible(
    DfcEmulator* emulator,
    uint8_t encoded_key_no,
    size_t encrypted_len) {
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    if(emulator->ev2_session_active) return true;
#endif
    const DfcApplication* app = emulator_current_app(emulator);
    const bool picc_master = !app && (encoded_key_no & 0x3Fu) == 0;
    const uint8_t settings = app         ? app->key_settings_2 :
                             picc_master ? encoded_key_no :
                                           emulator->credential->picc_key_settings_2;
    const size_t key_len = app ? app->key_len :
                                 dfc_credential_key_length(settings & DFC_KEY_TYPE_MASK);
    if(key_len == 0) return true; // refused for its type
    const bool aes = (settings & DFC_KEY_TYPE_MASK) == DFC_KEY_TYPE_AES;
    const bool authenticated = dfc_emulator_native_authentication_active(emulator);
    if(authenticated && emulator->secure_messaging->cipher == DFC_CMD_AUTHENTICATE_LEGACY) {
        // The key, its version and one or two CRC16.
        return encrypted_len == (key_len + aes + 2 * 2 + 7) / 8 * 8;
    }
    if(!authenticated)
        return encrypted_len % 8 == 0 && encrypted_len >= key_len + aes + sizeof(uint32_t);
    const size_t block = dfc_block_size_for_cipher(emulator->secure_messaging->cipher);
    const bool different = encoded_key_no % 0x40u != (emulator->auth_key_no & 0x3Fu) ||
                           change_key_targets_secondary_app(emulator, encoded_key_no) !=
                               change_key_targets_secondary_app(emulator, emulator->auth_key_no);
    const size_t content = key_len + aes + sizeof(uint32_t) + (different ? sizeof(uint32_t) : 0);
    return encrypted_len == (content + block - 1) / block * block;
}

void dfc_emulator_command_change_key(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    size_t apdu_len,
    DfcByteBuf* tx_buffer) {
    if(apdu_len < 3) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }
    bool auth_active = dfc_emulator_native_authentication_active(emulator);
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    // An EV2 session authenticates through ev2_session_active, not the legacy
    // native secure-messaging state (which AuthenticateEV2First clears). ChangeKey
    // of another key under an EV2 session (the app-personalisation step a terminal
    // runs after creating an application) must pass this guard to reach the EV2
    // branch below; without this it is rejected with AUTHENTICATION_ERROR before
    // the enciphered cryptogram is ever processed. Confirmed on a live multi-application
    // enrollment (the C4 01 app-key change) and in the host closed-loop test.
    auth_active = auth_active || emulator->ev2_session_active;
#endif
    if(emulator->credential->card.generation != DfcGenerationEv1 &&
       !change_key_length_is_plausible(emulator, apdu[1], apdu_len - 2)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }
    if(!auth_active) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_AUTHENTICATION_ERR);
        return;
    }

    uint8_t key_no = apdu[1] & 0x3F;
    DfcApplication* target_app = change_key_target_app(emulator, apdu[1]);
    size_t target_key_count = target_app ? (target_app->num_keys ? target_app->num_keys : 1) :
                                           emulator_num_keys(emulator);
    bool names_card_key = false;
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    names_card_key = emulator->ev2_session_active && change_key_card_key(emulator, key_no);
#endif
    if((emulator->selected_application == DfcEmulatorSelectedApplicationApp && !target_app) ||
       (!names_card_key && key_no >= target_key_count)) {
        // The later cards deny naming a second application where none is selected.
        const bool denied = emulator->credential->card.generation != DfcGenerationEv1 &&
                            change_key_targets_secondary_app(emulator, apdu[1]) && !target_app;
        dfc_bytebuf_append_byte(
            tx_buffer, denied ? DFC_STATUS_PERMISSION_DENIED : DFC_STATUS_NO_SUCH_KEY);
        return;
    }
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    // Under an EV2 session the cryptogram is enciphered with the EV2 session key,
    // not the legacy/EV1 secure_messaging state (NULL here). [ported #7]
    if(emulator->ev2_session_active) {
        handle_change_key_ev2_standard(emulator, apdu, apdu_len, tx_buffer);
        return;
    }
#endif
    // Reject incompatible PICCMasterKey type changes when legacy secure
    // messaging modes are disabled. Check before writing key material.
    if(!emulator_current_app(emulator) && key_no == 0) {
        uint8_t requested_type = apdu[1] & DFC_KEY_TYPE_MASK;
        uint8_t current_type = emulator->credential->picc_key_settings_2 & DFC_KEY_TYPE_MASK;
        if(requested_type != current_type) {
            uint8_t disabled = emulator->credential->picc_has_sm_disable ?
                                   emulator->credential->picc_sm_disable :
                                   0;
            bool ev1_off = (disabled & DFC_SM_DISABLE_EV1) != 0;
            bool d40_off = (disabled & DFC_SM_DISABLE_D40) != 0;
            if((ev1_off && requested_type == DFC_KEY_TYPE_3K3DES) ||
               (ev1_off && d40_off && requested_type != DFC_KEY_TYPE_AES)) {
                dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
                return;
            }
        }
    }
    if(!can_change_key(emulator, apdu[1])) {
        dfc_bytebuf_append_byte(tx_buffer, change_key_refusal(emulator, apdu[1]));
        return;
    }

    const uint8_t* encrypted = apdu + 2;
    size_t encrypted_len = apdu_len - 2;
    uint8_t cipher = emulator->secure_messaging->cipher;
    if(cipher == DFC_CMD_AUTHENTICATE_LEGACY) {
        dfc_emulator_command_change_key_d40(
            emulator, apdu[1], encrypted, encrypted_len, tx_buffer);
    } else if(cipher == DFC_CMD_AUTHENTICATE_ISO || cipher == DFC_CMD_AUTHENTICATE_AES) {
        dfc_emulator_command_change_key_ev1(
            emulator, apdu[1], encrypted, encrypted_len, tx_buffer);
    } else {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_AUTHENTICATION_ERR);
    }
}

void dfc_emulator_command_change_key_settings(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    size_t apdu_len,
    DfcByteBuf* tx_buffer) {
    if(!dfc_emulator_command_is_authenticated_as_master(emulator)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_AUTHENTICATION_ERR);
        return;
    }
    if((dfc_emulator_command_current_key_settings_1(emulator) &
        DFC_KS1_CONFIGURATION_CHANGEABLE) == 0) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return;
    }

    const uint8_t* settings = apdu + 1;
    size_t settings_len = apdu_len - 1;
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    bool ev2_active = emulator->ev2_session_active;
#else
    bool ev2_active = false;
#endif
    size_t clear_len = 0;
    size_t scratch_len = 0;
    if(!ev2_active) {
        clear_len = dfc_emulator_command_unwrap_write_payload(
            emulator,
            apdu,
            apdu_len,
            0,
            DFC_COMM_ENCIPHERED,
            1,
            emulator->pending_chain,
            sizeof(emulator->pending_chain),
            &settings,
            &scratch_len);
        if(clear_len == SIZE_MAX) {
            dfc_secure_wipe(emulator->pending_chain, scratch_len);
            dfc_emulator_reset_session(emulator);
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_INTEGRITY_ERROR);
            return;
        }
        settings_len = clear_len;
    }
    if(settings_len != 1) {
        dfc_secure_wipe(emulator->pending_chain, scratch_len);
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }

    DfcApplication* app = emulator_current_app(emulator);
    if(app) {
        app->key_settings_1 = settings[0];
    } else {
        emulator->credential->picc_key_settings_1 = settings[0];
    }
    dfc_credential_mark_dirty(emulator->credential);
    dfc_secure_wipe(emulator->pending_chain, scratch_len);
    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
}

#if DFC_ENABLE_KEY_SETS
// The key set commands take `expected_len` octets, and after an ISO or AES login a MAC. The
// length counts first (hardware_physical_ev3_8k_key_sets_by_type.vec).
static bool key_set_command_opens(
    DfcEmulator* emulator,
    const uint8_t* buffer,
    size_t buffer_len,
    size_t expected_len,
    DfcByteBuf* tx_buffer) {
    const bool has_mac = dfc_emulator_native_authentication_active(emulator) &&
                         dfc_secure_messaging_applies_ev1(emulator->secure_messaging, buffer[0]);
    if(buffer_len != expected_len + (has_mac ? DFC_WIRE_MAC_LENGTH : 0)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return false;
    }
    if(!has_mac ||
       dfc_secure_messaging_verify_ev1_transmitted_command_mac(
           emulator->secure_messaging, buffer[0], buffer + 1, buffer_len - 1) == expected_len - 1)
        return true;
    dfc_emulator_reset_session(emulator);
    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_INTEGRITY_ERROR);
    return false;
}

// Whether the login may prepare key sets, with the refusal already sent when it may not.
static bool key_set_change_allowed(
    const DfcEmulator* emulator,
    const DfcApplication* app,
    DfcByteBuf* tx_buffer) {
    const uint8_t access = (uint8_t)(app->key_settings_1 >> DFC_KS1_CHANGE_KEY_ACCESS_SHIFT);
    const bool frozen = access == DFC_CHANGE_KEY_ACCESS_FROZEN;
    const uint8_t key = access == DFC_CHANGE_KEY_ACCESS_SAME ? 0 : access;
    if(!frozen && key < app->num_keys && dfc_emulator_is_authenticated_with_key(emulator, key))
        return true;
    dfc_bytebuf_append_byte(
        tx_buffer,
        frozen && dfc_emulator_command_secure_session_open(emulator) ?
            DFC_STATUS_PERMISSION_DENIED :
            DFC_STATUS_AUTHENTICATION_ERR);
    return false;
}

static DfcApplication* key_set_target_application(
    DfcEmulator* emulator,
    uint8_t key_set_selector,
    DfcByteBuf* tx_buffer) {
    if(emulator->selected_application != DfcEmulatorSelectedApplicationApp) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return NULL;
    }
    if((key_set_selector & DFC_KEY_SET_SECOND_APPLICATION_MASK) != 0) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return NULL;
    }
    DfcApplication* app = emulator_current_app(emulator);
    if(!app || app->num_key_sets <= 1) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_NO_SUCH_KEY);
        return NULL;
    }
    size_t key_set_number = key_set_selector & DFC_KEY_SET_NUMBER_MASK;
    if(key_set_number == 0) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return NULL;
    }
    if(key_set_number >= app->num_key_sets) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_NO_SUCH_KEY);
        return NULL;
    }
    return app;
}

void dfc_emulator_command_initialize_key_set(
    DfcEmulator* emulator,
    const uint8_t* buffer,
    size_t buffer_len,
    DfcByteBuf* tx_buffer) {
    if(!key_set_command_opens(emulator, buffer, buffer_len, 3, tx_buffer)) return;
    DfcApplication* app = key_set_target_application(emulator, buffer[1], tx_buffer);
    if(!app) return;
    if(!key_set_change_allowed(emulator, app, tx_buffer)) return;
    uint8_t target_type = buffer[2];
    if((target_type & (uint8_t)~DFC_KEY_SET_TYPE_MASK) != 0 ||
       target_type > DFC_KEY_SET_TYPE_AES) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    if(dfc_key_set_type_length(target_type) > app->max_key_size) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return;
    }
    size_t key_set_number = buffer[1] & DFC_KEY_SET_NUMBER_MASK;
    size_t storage_length = dfc_credential_stored_key_length(app->key_storage_len);
    const uint8_t* active_type = dfc_credential_key_set_type_const(emulator->credential, app, 0);
    uint8_t* target_set_type =
        dfc_credential_key_set_type(emulator->credential, app, key_set_number);
    uint8_t* target_set_version =
        dfc_credential_key_set_version(emulator->credential, app, key_set_number);
    if(!active_type || !target_set_type || !target_set_version) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }
    size_t source_length = dfc_key_set_type_length(*active_type);
    size_t target_length = dfc_key_set_type_length(target_type);
    size_t copy_length = source_length < target_length ? source_length : target_length;
    uint8_t copied[DFC_MAX_KEY_LEN] = {0};
    for(size_t slot = 0; slot < app->num_keys; slot++) {
        const uint8_t* source =
            dfc_credential_key_in_set_const(emulator->credential, app, 0, slot);
        uint8_t* target_version =
            dfc_credential_key_version_in_set(emulator->credential, app, key_set_number, slot);
        if(!source || !target_version) {
            dfc_secure_wipe(copied, sizeof(copied));
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
            return;
        }
        memset(copied, 0, sizeof(copied));
        memcpy(copied, source, copy_length);
        if(!dfc_credential_set_key_in_set(
               emulator->credential, app, key_set_number, slot, copied, storage_length)) {
            dfc_secure_wipe(copied, sizeof(copied));
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
            return;
        }
        *target_version = app->key_versions[slot];
    }
    dfc_secure_wipe(copied, sizeof(copied));
    *target_set_type = target_type;
    *target_set_version = DFC_KEY_SET_INITIAL_VERSION;
    if(!dfc_credential_key_set_set_initialized(emulator->credential, app, key_set_number, true)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }
    dfc_credential_mark_dirty(emulator->credential);
    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
}

void dfc_emulator_command_finalize_key_set(
    DfcEmulator* emulator,
    const uint8_t* buffer,
    size_t buffer_len,
    DfcByteBuf* tx_buffer) {
    if(!key_set_command_opens(emulator, buffer, buffer_len, 3, tx_buffer)) return;
    DfcApplication* app = key_set_target_application(emulator, buffer[1], tx_buffer);
    if(!app) return;
    if(!key_set_change_allowed(emulator, app, tx_buffer)) return;
    size_t key_set_number = buffer[1] & DFC_KEY_SET_NUMBER_MASK;
    if(buffer[2] == DFC_KEY_SET_INITIAL_VERSION) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    uint8_t* set_version =
        dfc_credential_key_set_version(emulator->credential, app, key_set_number);
    if(!set_version) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }
    if(!dfc_credential_key_set_is_initialized(emulator->credential, app, key_set_number) ||
       *set_version != DFC_KEY_SET_INITIAL_VERSION) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return;
    }
    *set_version = buffer[2];
    dfc_credential_mark_dirty(emulator->credential);
    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
}

void dfc_emulator_command_roll_key_set(
    DfcEmulator* emulator,
    const uint8_t* buffer,
    size_t buffer_len,
    DfcByteBuf* tx_buffer) {
    if(!key_set_command_opens(emulator, buffer, buffer_len, 2, tx_buffer)) return;
    // This one asks for a login before it looks at the key sets
    // (hardware_physical_ev3_8k_native_framing_original_session.vec).
    if(emulator->selected_application == DfcEmulatorSelectedApplicationApp &&
       !dfc_emulator_command_secure_session_open(emulator)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_AUTHENTICATION_ERR);
        return;
    }
    DfcApplication* app = key_set_target_application(emulator, buffer[1], tx_buffer);
    if(!app) return;
    uint8_t roll_key = app->key_set_settings & DFC_KEY_SET_NUMBER_MASK;
    if(roll_key >= app->num_keys || !dfc_emulator_is_authenticated_with_key(emulator, roll_key)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_AUTHENTICATION_ERR);
        return;
    }
    size_t key_set_number = buffer[1] & DFC_KEY_SET_NUMBER_MASK;
    const uint8_t* target_version =
        dfc_credential_key_set_version_const(emulator->credential, app, key_set_number);
    const uint8_t* active_version =
        dfc_credential_key_set_version_const(emulator->credential, app, 0);
    const uint8_t* target_type =
        dfc_credential_key_set_type_const(emulator->credential, app, key_set_number);
    const uint8_t* active_type = dfc_credential_key_set_type_const(emulator->credential, app, 0);
    if(!target_version || !active_version || !target_type || !active_type) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }
    // Reject a 3TDEA target key set when EV1 secure messaging is disabled for
    // this application or at PICC level.
    {
        uint8_t disabled = (emulator->credential->picc_has_sm_disable ?
                                emulator->credential->picc_sm_disable :
                                0) |
                           (app->has_sm_disable ? app->sm_disable : 0);
        if((disabled & DFC_SM_DISABLE_EV1) && *target_type == DFC_KEY_SET_TYPE_3K3DES) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
            return;
        }
    }
    if(*target_version <= *active_version || *target_type < *active_type) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PERMISSION_DENIED);
        return;
    }
    if(!dfc_credential_roll_key_set(emulator->credential, app, key_set_number)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }
    dfc_emulator_command_abort_transaction(emulator, tx_buffer);
    dfc_bytebuf_reset(tx_buffer);
    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
    dfc_credential_mark_dirty(emulator->credential);
    dfc_emulator_reset_session(emulator);
    emulator->ev2_response_plain = true;
}

static bool change_key_ev2_length_valid(size_t buffer_len) {
    if(buffer_len < DFC_CHANGE_KEY_EV2_HEADER_LENGTH) return false;
    size_t cryptogram_length = buffer_len - DFC_CHANGE_KEY_EV2_HEADER_LENGTH;
    return cryptogram_length == DFC_CHANGE_KEY_EV2_AES_SHORT_CRYPTOGRAM_LENGTH ||
           cryptogram_length == DFC_CHANGE_KEY_EV2_AES_CRYPTOGRAM_LENGTH ||
           cryptogram_length == DFC_CHANGE_KEY_EV2_LONG_CRYPTOGRAM_LENGTH;
}

void dfc_emulator_command_change_key_ev2(
    DfcEmulator* emulator,
    const uint8_t* buffer,
    size_t buffer_len,
    DfcByteBuf* tx_buffer) {
    if(emulator->selected_application != DfcEmulatorSelectedApplicationApp) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }
    if(!emulator->ev2_session_active) {
        if(!change_key_ev2_length_valid(buffer_len)) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
            return;
        }
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_AUTHENTICATION_ERR);
        return;
    }
    if(buffer_len != DFC_CHANGE_KEY_EV2_SAME_KEY_CLEAR_LENGTH &&
       buffer_len != DFC_CHANGE_KEY_EV2_OTHER_KEY_CLEAR_LENGTH) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }

    uint8_t key_set_selector = buffer[1];
    uint8_t encoded_key_number = buffer[2];
    uint8_t key_number = encoded_key_number & DFC_KEY_NUMBER_MASK;
    DfcApplication* app = change_key_target_app(emulator, encoded_key_number);
    if(!app || (key_set_selector & DFC_KEY_SET_SECOND_APPLICATION_MASK) != 0 ||
       key_number >= app->num_keys) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_NO_SUCH_KEY);
        return;
    }
    size_t key_set_number = key_set_selector & DFC_KEY_SET_NUMBER_MASK;
    if(key_set_number >= app->num_key_sets ||
       !dfc_credential_key_set_is_initialized(emulator->credential, app, key_set_number)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_NO_SUCH_KEY);
        return;
    }
    // The same per-key rule native ChangeKey applies: key 0 needs the master
    // key and the master-changeable bit, and no key may be changed by one the
    // change-key field does not allow.
    if(!can_change_key_as(emulator, encoded_key_number, emulator->ev2_authenticated_key_no)) {
        dfc_bytebuf_append_byte(tx_buffer, change_key_refusal(emulator, encoded_key_number));
        return;
    }
    const uint8_t* stored_key_set_type =
        app->num_key_sets >= DFC_KEY_SET_MINIMUM_COUNT ?
            dfc_credential_key_set_type_const(emulator->credential, app, key_set_number) :
            NULL;
    uint8_t key_set_type =
        stored_key_set_type ?
            *stored_key_set_type :
            (uint8_t)((app->key_settings_2 & DFC_KEY_TYPE_MASK) >> DFC_KEY_TYPE_SHIFT);
    if(key_set_type != DFC_KEY_SET_TYPE_AES) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }

    bool changes_authenticated_key = key_set_number == 0 &&
                                     encoded_key_number == emulator->ev2_authenticated_key_no;
    size_t expected_len = changes_authenticated_key ? DFC_CHANGE_KEY_EV2_SAME_KEY_CLEAR_LENGTH :
                                                      DFC_CHANGE_KEY_EV2_OTHER_KEY_CLEAR_LENGTH;
    if(buffer_len != expected_len) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
        return;
    }

    const uint8_t* stored_key =
        dfc_credential_key_in_set_const(emulator->credential, app, key_set_number, key_number);
    uint8_t* stored_version =
        dfc_credential_key_version_in_set(emulator->credential, app, key_set_number, key_number);
    if(!stored_key || !stored_version) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }

    const uint8_t* clear_key = buffer + DFC_CHANGE_KEY_EV2_HEADER_LENGTH;
    uint8_t new_key[DFC_AES_KEY_LENGTH];
    if(changes_authenticated_key) {
        memcpy(new_key, clear_key, sizeof(new_key));
    } else {
        for(size_t i = 0; i < sizeof(new_key); i++)
            new_key[i] = clear_key[i] ^ stored_key[i];
        const uint8_t* crc_bytes =
            clear_key + DFC_AES_KEY_LENGTH + DFC_CHANGE_KEY_EV2_VERSION_LENGTH;
        uint32_t supplied_crc = (uint32_t)dfc_emulator_command_read_int32_le(crc_bytes);
        if(supplied_crc != crc32_dfc(new_key, sizeof(new_key))) {
            dfc_secure_wipe(new_key, sizeof(new_key));
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_INTEGRITY_ERROR);
            return;
        }
    }

    if(!dfc_credential_set_key_in_set(
           emulator->credential, app, key_set_number, key_number, new_key, sizeof(new_key))) {
        dfc_secure_wipe(new_key, sizeof(new_key));
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OUT_OF_EEPROM);
        return;
    }
    if(changes_authenticated_key) dfc_emulator_retire_authentication(emulator);
    *stored_version = clear_key[DFC_AES_KEY_LENGTH];
    mark_key_change_dirty(emulator);
    dfc_secure_wipe(new_key, sizeof(new_key));
    dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_OK);
    if(changes_authenticated_key) emulator->ev2_response_plain = true;
}
#endif

// Measured on a genuine EV1 (hardware_genuine_ev1_2k_configuration_options.vec):
// options 00 to 02 exist, and the content must sit exactly where the option
// expects it. The user ATS ends with an 80 in front of the padding.
static void ev1_set_configuration(
    DfcEmulator* emulator,
    const uint8_t* buffer,
    size_t buffer_len,
    DfcByteBuf* tx_buffer) {
    const uint8_t option = buffer[DFC_SET_CONFIGURATION_OPTION_OFFSET];
    if(emulator->selected_application != DfcEmulatorSelectedApplicationPicc ||
       !dfc_emulator_command_is_authenticated_as_master(emulator)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_AUTHENTICATION_ERR);
        return;
    }
    if(option > DFC_CONFIGURATION_USER_ATS) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_PARAMETER_ERROR);
        return;
    }
    DfcCredential* credential = emulator->credential;
    const uint8_t cipher = emulator->secure_messaging->cipher;
    const size_t block = dfc_block_size_for_cipher(cipher);
    const size_t wrapped_len = buffer_len - DFC_SET_CONFIGURATION_DATA_OFFSET;
    if(option != DFC_CONFIGURATION_USER_ATS) {
        const size_t content = option == DFC_CONFIGURATION_DEFAULT_KEY ? DFC_DEFAULT_KEY_LENGTH :
                                                                         1;
        const size_t crc = dfc_secure_messaging_crc_length(cipher);
        if(wrapped_len != (content + crc + block - 1) / block * block) {
            dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_LENGTH_ERROR);
            return;
        }
    }
    uint8_t clear[48] = {0};
    size_t clear_len = dfc_secure_messaging_open_command_at(
        emulator->secure_messaging,
        buffer,
        DFC_SET_CONFIGURATION_DATA_OFFSET,
        buffer + DFC_SET_CONFIGURATION_DATA_OFFSET,
        wrapped_len,
        option == DFC_CONFIGURATION_USER_ATS    ? SIZE_MAX :
        option == DFC_CONFIGURATION_DEFAULT_KEY ? DFC_DEFAULT_KEY_LENGTH :
                                                  1,
        clear,
        sizeof(clear));
    if(clear_len == SIZE_MAX) {
        // A D40 login outlives this error, like others.
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_INTEGRITY_ERROR);
        return;
    }
    uint8_t status = DFC_STATUS_OK;
    if(option == DFC_CONFIGURATION_USER_ATS) {
        // The first octet is the length the card answers with, whatever it is given.
        const size_t ats_len = clear_len ? clear[0] : 0;
        if(ats_len == 0 || clear_len > DFC_PICC_ATS_MAX) {
            status = DFC_STATUS_PARAMETER_ERROR;
        } else if(ats_len <= clear_len) {
            memcpy(credential->picc_ats, clear, ats_len);
            credential->picc_ats_len = (uint8_t)ats_len;
        }
    } else if(option == DFC_CONFIGURATION_DEFAULT_KEY) {
        memcpy(credential->picc_default_key, clear, sizeof(credential->picc_default_key));
    } else if((clear[0] & DFC_CONFIGURATION_EV1_PICC_RESERVED_MASK) != 0) {
        status = DFC_STATUS_PARAMETER_ERROR;
    } else {
        if(clear[0] & DFC_CONFIGURATION_DISABLE_FORMAT) credential->picc_format_disabled = true;
        if(clear[0] & DFC_CONFIGURATION_RANDOM_ID) credential->picc_random_id = true;
    }
    dfc_secure_wipe(clear, sizeof(clear));
    if(status == DFC_STATUS_OK) dfc_credential_mark_dirty(credential);
    dfc_bytebuf_append_byte(tx_buffer, status);
}

// Deciphers the data of a SetConfiguration on a later card. The option decides how long they
// are, and only zeros may follow; the length of a user ATS (SIZE_MAX) is found by its 80
// padding (hardware_physical_ev2_4k_configuration_padding.vec). EV2 secure messaging has
// already opened the command.
static size_t open_configuration(
    DfcEmulator* emulator,
    const uint8_t* buffer,
    size_t buffer_len,
    size_t expected_len,
    uint8_t* clear,
    size_t clear_capacity,
    const uint8_t** data) {
    if(!dfc_emulator_native_authentication_active(emulator)) {
        *data = buffer + DFC_SET_CONFIGURATION_DATA_OFFSET;
        return buffer_len - DFC_SET_CONFIGURATION_DATA_OFFSET;
    }
    *data = clear;
    return dfc_secure_messaging_open_command_at(
        emulator->secure_messaging,
        buffer,
        DFC_SET_CONFIGURATION_DATA_OFFSET,
        buffer + DFC_SET_CONFIGURATION_DATA_OFFSET,
        buffer_len - DFC_SET_CONFIGURATION_DATA_OFFSET,
        expected_len,
        clear,
        clear_capacity);
}

// Option 01: the key, with its version, that new applications start with.
static void set_default_key(
    DfcEmulator* emulator,
    const uint8_t* buffer,
    size_t buffer_len,
    DfcByteBuf* tx_buffer) {
    if(emulator->selected_application != DfcEmulatorSelectedApplicationPicc ||
       !dfc_emulator_command_is_authenticated_as_master(emulator)) {
        dfc_bytebuf_append_byte(tx_buffer, DFC_STATUS_AUTHENTICATION_ERR);
        return;
    }
    if(dfc_emulator_native_authentication_active(emulator)) {
        // Too short is called something else than too long.
        const uint8_t cipher = emulator->secure_messaging->cipher;
        const size_t block = dfc_block_size_for_cipher(cipher);
        const size_t content = DFC_DEFAULT_KEY_LENGTH + dfc_secure_messaging_crc_length(cipher);
        const size_t needed = (content + block - 1u) & ~(block - 1u);
        const size_t wrapped_len = buffer_len - DFC_SET_CONFIGURATION_DATA_OFFSET;
        if(wrapped_len != needed) {
            dfc_bytebuf_append_byte(
                tx_buffer,
                wrapped_len < needed ? DFC_STATUS_PARAMETER_ERROR : DFC_STATUS_LENGTH_ERROR);
            return;
        }
    }
    uint8_t clear[48] = {0};
    const uint8_t* data = NULL;
    const size_t clear_len = open_configuration(
        emulator, buffer, buffer_len, DFC_DEFAULT_KEY_LENGTH, clear, sizeof(clear), &data);
    uint8_t status = DFC_STATUS_OK;
    if(clear_len == SIZE_MAX) {
        dfc_emulator_reset_session(emulator);
        status = DFC_STATUS_INTEGRITY_ERROR;
    } else if(clear_len != DFC_DEFAULT_KEY_LENGTH) {
        status = DFC_STATUS_LENGTH_ERROR;
    } else {
        memcpy(emulator->credential->picc_default_key, data, DFC_DEFAULT_KEY_LENGTH);
        dfc_credential_mark_dirty(emulator->credential);
    }
    dfc_secure_wipe(clear, sizeof(clear));
    dfc_bytebuf_append_byte(tx_buffer, status);
}

#if DFC_ENABLE_EV2_SECURE_MESSAGING
// Option 06: a new ISO name, its length first and zeros after it, for an application that
// was made with one (hardware_physical_ev3_8k_application_configuration.vec).
static void set_df_name(
    DfcEmulator* emulator,
    const uint8_t* buffer,
    size_t buffer_len,
    DfcByteBuf* tx_buffer) {
    DfcApplication* app = dfc_emulator_current_app(emulator);
    const uint8_t* name = buffer + DFC_SET_CONFIGURATION_DATA_OFFSET;
    uint8_t status = DFC_STATUS_OK;
    if(!emulator->ev2_session_active || !app ||
       !dfc_emulator_command_is_authenticated_as_master(emulator)) {
        status = DFC_STATUS_AUTHENTICATION_ERR;
    } else if(app->iso_aid_len == 0) {
        status = DFC_STATUS_PERMISSION_DENIED;
    } else if(buffer_len != DFC_SET_CONFIGURATION_DATA_OFFSET + 1 + sizeof(app->iso_aid)) {
        status = DFC_STATUS_LENGTH_ERROR;
    } else if(name[0] == 0 || name[0] > sizeof(app->iso_aid)) {
        status = DFC_STATUS_PARAMETER_ERROR;
    } else {
        const size_t index = dfc_credential_application_index(emulator->credential, app);
        if(dfc_emulator_command_df_name_in_use(emulator->credential, name + 1, name[0], index)) {
            status = DFC_STATUS_DUPLICATE_ERROR;
        } else {
            memset(app->iso_aid, 0, sizeof(app->iso_aid));
            memcpy(app->iso_aid, name + 1, name[0]);
            app->iso_aid_len = name[0];
            dfc_credential_mark_dirty(emulator->credential);
        }
    }
    dfc_bytebuf_append_byte(tx_buffer, status);
}
#endif

void dfc_emulator_command_set_configuration(
    DfcEmulator* emulator,
    const uint8_t* buffer,
    size_t buffer_len,
    DfcByteBuf* tx_buffer) {
    if(emulator->credential->card.generation == DfcGenerationEv1 &&
       buffer_len > DFC_SET_CONFIGURATION_OPTION_OFFSET) {
        ev1_set_configuration(emulator, buffer, buffer_len, tx_buffer);
        return;
    }
    uint8_t option = buffer_len > DFC_SET_CONFIGURATION_OPTION_OFFSET ?
                         buffer[DFC_SET_CONFIGURATION_OPTION_OFFSET] :
                         0;
    if(option == DFC_CONFIGURATION_DEFAULT_KEY) {
        set_default_key(emulator, buffer, buffer_len, tx_buffer);
        return;
    }
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    if(option == DFC_CONFIGURATION_DF_NAME) {
        set_df_name(emulator, buffer, buffer_len, tx_buffer);
        return;
    }
#endif
    uint8_t clear[32] = {0};
    uint8_t status = DFC_STATUS_PARAMETER_ERROR;
    if(option == DFC_CONFIGURATION_CARD_OR_APPLICATION) {
        if(!dfc_emulator_command_is_authenticated_as_master(emulator)) {
            status = DFC_STATUS_AUTHENTICATION_ERR;
            goto cleanup;
        }
        const uint8_t* configuration_data = NULL;
        size_t clear_len = open_configuration(
            emulator,
            buffer,
            buffer_len,
            1,
            clear,
            DFC_SM_MAX_CIPHER_BLOCK_SIZE,
            &configuration_data);
        if(clear_len == SIZE_MAX) {
            dfc_emulator_reset_session(emulator);
            status = DFC_STATUS_INTEGRITY_ERROR;
            goto cleanup;
        }
        if(clear_len != 1) {
            status = DFC_STATUS_LENGTH_ERROR;
            goto cleanup;
        }
        uint8_t configuration = configuration_data[0];
        if(emulator->selected_application == DfcEmulatorSelectedApplicationPicc) {
            if((configuration & DFC_CONFIGURATION_PICC_RESERVED_MASK) != 0 ||
               ((configuration & DFC_CONFIGURATION_LEGACY_RANDOM_ID) != 0 &&
                (emulator->credential->card.generation != DfcGenerationEv3 ||
                 (configuration & DFC_CONFIGURATION_RANDOM_ID) == 0))) {
                goto cleanup;
            }
            if((configuration & DFC_CONFIGURATION_PROXIMITY_MANDATORY) != 0) {
#if !(DFC_ENABLE_PROXIMITY_CHECK && DFC_ENABLE_VIRTUAL_CARD)
                status = DFC_STATUS_PERMISSION_DENIED;
                goto cleanup;
#endif
            }
            if((configuration & DFC_CONFIGURATION_AUTHENTICATION_MANDATORY) != 0) {
#if DFC_ENABLE_VIRTUAL_CARD
                if(!emulator->credential->virtual_card_configured) {
                    status = DFC_STATUS_PERMISSION_DENIED;
                    goto cleanup;
                }
#else
                status = DFC_STATUS_PERMISSION_DENIED;
                goto cleanup;
#endif
            }
            bool changed = false;
            if((configuration & DFC_CONFIGURATION_DISABLE_FORMAT) != 0 &&
               !emulator->credential->picc_format_disabled) {
                emulator->credential->picc_format_disabled = true;
                changed = true;
            }
            if((configuration & DFC_CONFIGURATION_RANDOM_ID) != 0) {
                bool legacy = (configuration & DFC_CONFIGURATION_LEGACY_RANDOM_ID) != 0;
                if(!emulator->credential->picc_random_id ||
                   emulator->credential->picc_random_id_legacy != legacy) {
                    emulator->credential->picc_random_id = true;
                    emulator->credential->picc_random_id_legacy = legacy;
                    changed = true;
                }
            }
#if DFC_ENABLE_VIRTUAL_CARD
            if((configuration & DFC_CONFIGURATION_PROXIMITY_MANDATORY) != 0 &&
               !emulator->credential->virtual_card_proximity_mandatory) {
                emulator->credential->virtual_card_proximity_mandatory = true;
                changed = true;
            }
            if((configuration & DFC_CONFIGURATION_AUTHENTICATION_MANDATORY) != 0 &&
               !emulator->credential->virtual_card_authentication_mandatory) {
                emulator->credential->virtual_card_authentication_mandatory = true;
                changed = true;
            }
#endif
            if(changed) dfc_credential_mark_dirty(emulator->credential);
            status = DFC_STATUS_OK;
            goto cleanup;
        }
        status = DFC_STATUS_PERMISSION_DENIED;
        if(emulator->selected_application != DfcEmulatorSelectedApplicationApp) goto cleanup;
        DfcApplication* app = dfc_emulator_current_app(emulator);
#if DFC_ENABLE_DELEGATED_APPLICATIONS
        // Whatever is asked for (hardware_physical_ev3_8k_pm3_config_scope_aes.vec).
        if(!app || !app->delegated) goto cleanup;
        if((configuration & DFC_CONFIGURATION_APPLICATION_RESERVED_MASK) != 0) {
            status = DFC_STATUS_PARAMETER_ERROR;
            goto cleanup;
        }
        if((configuration & DFC_CONFIGURATION_DISABLE_FORMAT) != 0) {
            app->delegated_format_disabled = true;
            dfc_credential_mark_dirty(emulator->credential);
        }
        status = DFC_STATUS_OK;
#else
        DFC_UNUSED(app);
#endif
        goto cleanup;
    }
    // Option 0x02: set the user ATS (what the card answers to RATS).
    if(option == DFC_CONFIGURATION_USER_ATS) {
        if(!dfc_emulator_command_is_authenticated_as_master(emulator) ||
           emulator->selected_application != DfcEmulatorSelectedApplicationPicc) {
            status = DFC_STATUS_AUTHENTICATION_ERR;
            goto cleanup;
        }
        const uint8_t* ats_data = NULL;
        size_t clear_len = open_configuration(
            emulator, buffer, buffer_len, SIZE_MAX, clear, sizeof(clear), &ats_data);
        if(clear_len == SIZE_MAX) {
            dfc_emulator_reset_session(emulator);
            status = DFC_STATUS_INTEGRITY_ERROR;
            goto cleanup;
        }
        if(clear_len == 0 || clear_len > DFC_PICC_ATS_MAX) {
            status = DFC_STATUS_LENGTH_ERROR;
            goto cleanup;
        }
        size_t ats_len = ats_data[0]; // DESFire ATS length byte includes itself
        if(clear_len < 2 || ats_len != clear_len || (ats_data[1] & 0x0Fu) > 8) goto cleanup;
        memcpy(emulator->credential->picc_ats, ats_data, ats_len);
        emulator->credential->picc_ats_len = (uint8_t)ats_len;
        dfc_credential_mark_dirty(emulator->credential);
        status = DFC_STATUS_OK;
        goto cleanup;
    }
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    // Option 0x04: Secure Messaging Configuration (NXP Cmd.SetConfiguration,
    // supported from DESFire EV2).
    if(option == DFC_CONFIGURATION_SECURE_MESSAGING) {
        if(!dfc_emulator_command_is_authenticated_as_master(emulator)) {
            status = DFC_STATUS_AUTHENTICATION_ERR;
            goto cleanup;
        }
        const uint8_t* sm_data = NULL;
        size_t scratch_len = 0;
        size_t clear_len = dfc_emulator_command_unwrap_write_payload(
            emulator,
            buffer,
            buffer_len,
            1,
            DFC_COMM_ENCIPHERED,
            SIZE_MAX,
            clear,
            sizeof(clear),
            &sm_data,
            &scratch_len);
        if(clear_len == SIZE_MAX) {
            dfc_emulator_reset_session(emulator);
            status = DFC_STATUS_INTEGRITY_ERROR;
            goto cleanup;
        }
        if(clear_len != 2) {
            status = DFC_STATUS_LENGTH_ERROR;
            goto cleanup;
        }
        uint8_t reserved = sm_data[0];
        uint8_t mask = sm_data[1];
        if(reserved != 0x00 || (mask & (uint8_t)(UINT8_MAX ^ DFC_SM_DISABLE_VALID_MASK)) != 0)
            goto cleanup;
        DfcApplication* app = dfc_emulator_current_app(emulator);
        uint8_t key_settings_2 = app ? app->key_settings_2 :
                                       emulator->credential->picc_key_settings_2;
        uint8_t key_type = key_settings_2 & DFC_KEY_TYPE_MASK;
        size_t master_key_len = emulator_key_len(emulator);
        bool ev1_disabled = (mask & DFC_SM_DISABLE_EV1) != 0;
        bool d40_and_ev1_disabled = (mask & (DFC_SM_DISABLE_D40 | DFC_SM_DISABLE_EV1)) ==
                                    (DFC_SM_DISABLE_D40 | DFC_SM_DISABLE_EV1);
        bool supports_ev1_disable =
            key_type == DFC_KEY_TYPE_AES ||
            (key_type == DFC_KEY_TYPE_DES_2K3DES && master_key_len == DFC_AES_KEY_LENGTH);
        if((d40_and_ev1_disabled && key_type != DFC_KEY_TYPE_AES) ||
           (ev1_disabled && !supports_ev1_disable)) {
            status = DFC_STATUS_PERMISSION_DENIED;
            goto cleanup;
        }
        uint8_t* stored_mask = app ? &app->sm_disable : &emulator->credential->picc_sm_disable;
        bool* has_stored_mask = app ? &app->has_sm_disable :
                                      &emulator->credential->picc_has_sm_disable;
        uint8_t combined = (uint8_t)((*has_stored_mask ? *stored_mask : 0) | mask);
        if(!*has_stored_mask || *stored_mask != combined) {
            *stored_mask = combined;
            *has_stored_mask = true;
            dfc_credential_mark_dirty(emulator->credential);
        }
        status = DFC_STATUS_OK;
        goto cleanup;
    }
    // Option 0x03 stores user-defined SAK1 and SAK2.
    // Option 0x0C stores a user-defined little-endian ATQA.
    if(option == 0x03 || option == 0x0C) {
        if(emulator->selected_application != DfcEmulatorSelectedApplicationPicc ||
           !dfc_emulator_command_is_authenticated_as_master(emulator)) {
            status = DFC_STATUS_AUTHENTICATION_ERR;
            goto cleanup;
        }
        const uint8_t* data = NULL;
        size_t scratch_len = 0;
        size_t clear_len = dfc_emulator_command_unwrap_write_payload(
            emulator,
            buffer,
            buffer_len,
            1,
            DFC_COMM_ENCIPHERED,
            SIZE_MAX,
            clear,
            sizeof(clear),
            &data,
            &scratch_len);
        if(clear_len == SIZE_MAX) {
            dfc_emulator_reset_session(emulator);
            status = DFC_STATUS_INTEGRITY_ERROR;
            goto cleanup;
        }
        // An EV2 has no option 0x0C (hardware_physical_ev2_4k_activation_options.vec).
        if(option == 0x0C && emulator->credential->card.generation == DfcGenerationEv2)
            goto cleanup;
        if(clear_len > 2) {
            const bool ev2_session = emulator->ev2_session_active;
            dfc_emulator_reset_session(emulator);
            status = ev2_session ? DFC_STATUS_LENGTH_ERROR : DFC_STATUS_INTEGRITY_ERROR;
            goto cleanup;
        }
        if(clear_len == 0 || (clear_len == 1 && emulator->ev2_session_active)) {
            status = DFC_STATUS_LENGTH_ERROR;
            goto cleanup;
        }
        if(option == 0x03) {
            emulator->credential->picc_sak =
                (uint8_t)(data[clear_len - 1] & ~0x04u); // SAK2, b3 -> 0
            emulator->credential->picc_has_sak = true;
        } else {
            uint8_t uid_bits = emulator->credential->uid_len >= 10 ?
                                   0x80 :
                                   (emulator->credential->uid_len >= 7 ? 0x40 : 0x00);
            emulator->credential->picc_atqa[0] = (uint8_t)((data[0] & 0x3Fu) | uid_bits);
            emulator->credential->picc_atqa[1] = clear_len == 2 ? data[1] : 0x03;
            emulator->credential->picc_has_atqa = true;
        }
        dfc_credential_mark_dirty(emulator->credential);
        status = DFC_STATUS_OK;
        goto cleanup;
    }
#endif
#if DFC_ENABLE_TRANSACTION_TIMER
    if(option == DFC_CONFIGURATION_APPLICATION_CAPABILITIES) {
        if(!emulator->ev2_session_active ||
           emulator->ev2_authenticated_key_no != DFC_MASTER_KEY_NUMBER) {
            status = DFC_STATUS_AUTHENTICATION_ERR;
            goto cleanup;
        }
        // At the card level the length does not matter
        // (hardware_physical_ev3_8k_activation_options.vec).
        DfcApplication* app = dfc_emulator_current_app(emulator);
        if(!app) {
            status = DFC_STATUS_AUTHENTICATION_ERR;
            goto cleanup;
        }
        if(buffer_len != DFC_SET_CONFIGURATION_CAPABILITY_COMMAND_LENGTH) {
            status = DFC_STATUS_LENGTH_ERROR;
            goto cleanup;
        }
        if(!app->has_capability_data) {
            status = DFC_STATUS_PERMISSION_DENIED;
            goto cleanup;
        }
        // The card refused timer FF (hardware_physical_ev3_8k_session_timer.vec).
        if(buffer[DFC_SET_CONFIGURATION_DATA_OFFSET + DFC_TRANSACTION_TIMER_CAPABILITY_OFFSET] >
           DFC_TRANSACTION_TIMER_LONG)
            goto cleanup;
        memcpy(
            app->capability_data,
            buffer + DFC_SET_CONFIGURATION_DATA_OFFSET,
            DFC_APPLICATION_CAPABILITY_DATA_LENGTH);
        app->has_capability_data = true;
        dfc_credential_mark_dirty(emulator->credential);
        status = DFC_STATUS_OK;
    }
#endif

cleanup:
    dfc_secure_wipe(clear, sizeof(clear));
    dfc_bytebuf_append_byte(tx_buffer, status);
}

#endif // DFC_ENABLE_DESFIRE_EMULATOR
