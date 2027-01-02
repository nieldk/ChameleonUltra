#include "dfc_emulator_i.h"

#if DFC_ENABLE_DESFIRE_EMULATOR

bool dfc_emulator_is_authenticated_with_key(const DfcEmulator* emulator, uint8_t key_no) {
    return (dfc_emulator_native_authentication_active(emulator) && emulator->auth_key_no == key_no)
#if DFC_ENABLE_EV2_SECURE_MESSAGING
           || (emulator->ev2_session_active && emulator->ev2_authenticated_key_no == key_no)
#endif
        ;
}

bool dfc_emulator_access_nibble_allows(const DfcEmulator* emulator, uint8_t nibble) {
    if(nibble == DFC_ACCESS_FREE) return true;
    if(nibble == DFC_ACCESS_DENY) return false;
    return dfc_emulator_is_authenticated_with_key(emulator, nibble);
}

// The second right of a transaction MAC file belongs to CommitReaderID and does not open it for
// reading (hardware_physical_ev3_8k_pm3_recovery_reader_plain.vec).
static bool file_access_nibbles(
    const DfcFile* file,
    uint16_t access_rights,
    DfcFileAccess access,
    uint8_t* primary,
    uint8_t* alternate) {
    *alternate = DFC_ACCESS_DENY;
    switch(access) {
    case DfcFileAccessRead:
        *primary = dfc_access_nibble(access_rights, 12);
        if(file->type != DFC_FILE_TYPE_TRANSACTION_MAC)
            *alternate = dfc_access_nibble(access_rights, 4);
        break;
    case DfcFileAccessWrite:
        *primary = dfc_access_nibble(access_rights, 8);
        *alternate = dfc_access_nibble(access_rights, 4);
        break;
    case DfcFileAccessReadWrite:
        *primary = dfc_access_nibble(access_rights, 4);
        break;
    case DfcFileAccessChange:
        *primary = dfc_access_nibble(access_rights, 0);
        break;
    default:
        return false;
    }
    return true;
}

bool dfc_emulator_file_access_allowed(
    const DfcEmulator* emulator,
    const DfcFile* file,
    DfcFileAccess access) {
    uint8_t primary;
    uint8_t alternate;
    uint8_t key_prefix = emulator->selected_secondary_application &&
                                 file->app_index == emulator->selected_secondary_app_index ?
                             0x80u :
                             0;
    if(!file_access_nibbles(file, file->access_rights, access, &primary, &alternate)) return false;
    if(dfc_emulator_access_nibble_allows(
           emulator, primary < DFC_ACCESS_FREE ? (uint8_t)(primary | key_prefix) : primary) ||
       dfc_emulator_access_nibble_allows(
           emulator, alternate < DFC_ACCESS_FREE ? (uint8_t)(alternate | key_prefix) : alternate))
        return true;
    for(size_t i = 0; i < file->additional_access_rights_count; i++) {
        if(!file_access_nibbles(
               file, file->additional_access_rights[i], access, &primary, &alternate))
            return false;
        if(dfc_emulator_access_nibble_allows(
               emulator, primary < DFC_ACCESS_FREE ? (uint8_t)(primary | key_prefix) : primary) ||
           dfc_emulator_access_nibble_allows(
               emulator,
               alternate < DFC_ACCESS_FREE ? (uint8_t)(alternate | key_prefix) : alternate))
            return true;
    }
    return false;
}

// How a stored communication setting moves data: mode 2 is as plain as mode 0
// (hardware_physical_ev3_8k_ev2_file_modes.vec).
static uint8_t transfer_mode(uint8_t setting) {
    setting &= DFC_COMM_MODE_MASK;
    return setting == DFC_COMM_PLAIN_ALTERNATE ? DFC_COMM_PLAIN : setting;
}

uint8_t dfc_emulator_file_effective_comm_settings_for_rights(
    const DfcEmulator* emulator,
    const DfcFile* file,
    bool read,
    bool write,
    bool rw,
    uint8_t configured_comm) {
    configured_comm = transfer_mode(configured_comm);
    bool authenticated = dfc_emulator_native_authentication_active(emulator)
#if DFC_ENABLE_EV2_SECURE_MESSAGING
                         || emulator->ev2_session_active
#endif
        ;
    if(!authenticated) return configured_comm;
    bool free_access = false;
    bool authenticated_access = false;
    uint8_t key_prefix = emulator->selected_secondary_application &&
                                 file->app_index == emulator->selected_secondary_app_index ?
                             0x80u :
                             0;
    for(size_t set = 0; set <= file->additional_access_rights_count; set++) {
        uint16_t rights = set == 0 ? file->access_rights : file->additional_access_rights[set - 1];
        const uint8_t nibbles[3] = {
            read ? dfc_access_nibble(rights, 12) : DFC_ACCESS_DENY,
            write ? dfc_access_nibble(rights, 8) : DFC_ACCESS_DENY,
            rw ? dfc_access_nibble(rights, 4) : DFC_ACCESS_DENY,
        };
        for(size_t i = 0; i < 3; i++) {
            if(nibbles[i] == DFC_ACCESS_FREE)
                free_access = true;
            else if(
                nibbles[i] < DFC_ACCESS_FREE && dfc_emulator_is_authenticated_with_key(
                                                    emulator, (uint8_t)(nibbles[i] | key_prefix)))
                authenticated_access = true;
        }
    }
    return free_access && !authenticated_access ? DFC_COMM_PLAIN : configured_comm;
}

bool dfc_emulator_file_access_is_free(const DfcFile* file, DfcFileAccess access) {
    uint8_t primary;
    uint8_t alternate;
    if(!file_access_nibbles(file, file->access_rights, access, &primary, &alternate)) return false;
    if(primary == DFC_ACCESS_FREE || alternate == DFC_ACCESS_FREE) return true;
    for(size_t i = 0; i < file->additional_access_rights_count; i++) {
        if(!file_access_nibbles(
               file, file->additional_access_rights[i], access, &primary, &alternate))
            return false;
        if(primary == DFC_ACCESS_FREE || alternate == DFC_ACCESS_FREE) return true;
    }
    return false;
}

bool dfc_emulator_file_access_can_authenticate(const DfcFile* file, DfcFileAccess access) {
    uint8_t primary;
    uint8_t alternate;
    for(size_t set = 0; set <= file->additional_access_rights_count; set++) {
        uint16_t rights = set == 0 ? file->access_rights : file->additional_access_rights[set - 1];
        if(!file_access_nibbles(file, rights, access, &primary, &alternate)) return false;
        if(primary < DFC_ACCESS_FREE || alternate < DFC_ACCESS_FREE) return true;
    }
    return false;
}

uint8_t dfc_emulator_file_effective_comm_settings(
    const DfcEmulator* emulator,
    const DfcFile* file,
    DfcFileAccess access,
    uint8_t configured_comm) {
    // The stored byte also carries the SDM flag (0x40). Only its mode bits say how
    // the file is protected; comparing the whole byte would let the flag turn
    // enciphered or MACed into something else and downgrade the protection.
    configured_comm = transfer_mode(configured_comm);
    bool authenticated = dfc_emulator_native_authentication_active(emulator)
#if DFC_ENABLE_EV2_SECURE_MESSAGING
                         || emulator->ev2_session_active
#endif
        ;
    if(!authenticated) return configured_comm;
    uint8_t primary;
    uint8_t alternate;
    bool free_access = false;
    bool authenticated_access = false;
    uint8_t key_prefix = emulator->selected_secondary_application &&
                                 file->app_index == emulator->selected_secondary_app_index ?
                             0x80u :
                             0;
    for(size_t set = 0; set <= file->additional_access_rights_count; set++) {
        uint16_t rights = set == 0 ? file->access_rights : file->additional_access_rights[set - 1];
        if(!file_access_nibbles(file, rights, access, &primary, &alternate))
            return configured_comm;
        free_access = free_access || primary == DFC_ACCESS_FREE || alternate == DFC_ACCESS_FREE;
        authenticated_access =
            authenticated_access ||
            (primary < DFC_ACCESS_FREE &&
             dfc_emulator_is_authenticated_with_key(emulator, (uint8_t)(primary | key_prefix))) ||
            (alternate < DFC_ACCESS_FREE &&
             dfc_emulator_is_authenticated_with_key(emulator, (uint8_t)(alternate | key_prefix)));
    }
    return free_access && !authenticated_access ? DFC_COMM_PLAIN : configured_comm;
}

#endif
