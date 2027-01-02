#include "dfc_ev2_command.h"

#if DFC_ENABLE_DESFIRE

DfcEv2CommandMetadata dfc_ev2_command_metadata(uint8_t command) {
    DfcEv2CommandMetadata metadata = {.encrypted_header_length = DfcEv2NoEncryptedHeader};
    uint8_t base = dfc_file_command_base(command);

    switch(base) {
    case DFC_CMD_READ_DATA:
    case DFC_CMD_READ_RECORDS:
    case DFC_CMD_GET_VALUE:
        metadata.flags = DfcEv2CommandFile | DfcEv2CommandFileRead | DfcEv2CommandTargetsFile |
                         DfcEv2CommandSupportsEffectivePlain;
        break;
    case DFC_CMD_WRITE_DATA:
    case DFC_CMD_WRITE_RECORD:
        metadata.flags = DfcEv2CommandFile | DfcEv2CommandTargetsFile |
                         DfcEv2CommandSupportsEffectivePlain;
        metadata.encrypted_header_length = DfcEv2FileHeaderLength;
        break;
    case DFC_CMD_UPDATE_RECORD:
        metadata.flags = DfcEv2CommandFile | DfcEv2CommandTargetsFile |
                         DfcEv2CommandSupportsEffectivePlain;
        metadata.encrypted_header_length = DfcEv2UpdateRecordHeaderLength;
        break;
    case DFC_CMD_CREDIT:
    case DFC_CMD_DEBIT:
    case DFC_CMD_LIMITED_CREDIT:
        metadata.flags = DfcEv2CommandFile | DfcEv2CommandTargetsFile |
                         DfcEv2CommandSupportsEffectivePlain;
        metadata.encrypted_header_length = DfcEv2ValueHeaderLength;
        break;
    case DFC_CMD_GET_FILE_COUNTERS:
        metadata.flags = DfcEv2CommandTargetsFile;
        break;
    case DFC_CMD_CHANGE_FILE_SETTINGS:
        metadata.flags = DfcEv2CommandTargetsFile | DfcEv2CommandSupportsEffectivePlain;
        metadata.encrypted_header_length = DfcEv2ChangeFileSettingsHeaderLength;
        break;
    default:
        break;
    }

    switch(command) {
    case DFC_CMD_SET_CONFIGURATION:
        metadata.encrypted_header_length = DfcEv2SetConfigurationHeaderLength;
        break;
    case DFC_CMD_CREATE_TRANSACTION_MAC_FILE:
        metadata.encrypted_header_length = DfcEv2CreateTransactionMacHeaderLength;
        break;
    case DFC_CMD_CHANGE_KEY_EV2:
        metadata.encrypted_header_length = DfcEv2ChangeKeyHeaderLength;
        break;
    case DFC_CMD_CHANGE_KEY_SETTINGS:
        metadata.encrypted_header_length = 0;
        break;
    case DFC_CMD_ADDITIONAL_FRAME:
        metadata.flags |= DfcEv2CommandReaderBypass | DfcEv2CommandEmulatorBypass;
        break;
    case DFC_CMD_AUTHENTICATE_EV2_FIRST:
    case DFC_CMD_AUTHENTICATE_EV2_NON_FIRST:
        metadata.flags |= DfcEv2CommandReaderBypass | DfcEv2CommandEmulatorBypass;
        break;
    case DFC_CMD_AUTHENTICATE_LEGACY:
    case DFC_CMD_AUTHENTICATE_ISO:
    case DFC_CMD_AUTHENTICATE_AES:
        metadata.flags |= DfcEv2CommandEmulatorBypass;
        break;
    case DFC_CMD_SELECT_APPLICATION:
        // SelectApplication is always sent in CommMode.Plain and terminates any
        // active authentication; the emulator must not try to verify an EV2
        // command MAC on it. The handler resets the session.
        metadata.flags |= DfcEv2CommandReaderBypass | DfcEv2CommandEmulatorBypass;
        break;
    case DFC_CMD_CREATE_DELEGATED_APPLICATION:
        metadata.flags |= DfcEv2CommandReaderBypass;
#if DFC_ENABLE_DELEGATED_APPLICATIONS
        metadata.flags |= DfcEv2CommandEmulatorBypass;
#endif
        break;
#if DFC_ENABLE_PROXIMITY_CHECK
    case DFC_CMD_PREPARE_PROXIMITY_CHECK:
    case DFC_CMD_PROXIMITY_CHECK:
    case DFC_CMD_VERIFY_PROXIMITY_CHECK:
        // The Proximity Check (anti-relay) runs in CommMode.Plain even inside an
        // active EV2 session: it carries its own proximity-key MAC (verified in
        // VerifyPC), not a session CMAC. Without this bypass the EV2 layer tries
        // to verify a session MAC the reader never appends and rejects PreparePC
        // with INTEGRITY_ERROR (0x1E).
        metadata.flags |= DfcEv2CommandReaderBypass | DfcEv2CommandEmulatorBypass;
        break;
#endif
    default:
        break;
    }

    return metadata;
}

// The same for a genuine EV2 4K and EV3 8K. What is not listed is left to the handlers.
static const DfcCommandLength ev2_commands[] = {
    {DFC_CMD_AUTHENTICATE_LEGACY, 1, 1},
    {DFC_CMD_CREDIT, 5, 5},
    {DFC_CMD_AUTHENTICATE_ISO, 1, 1},
    {DFC_CMD_LIMITED_CREDIT, 5, 5},
    // Of these two only the bare command is refused for its length before its place.
    {DFC_CMD_GET_FILE_COUNTERS, 1, DFC_COMMAND_ANY_LENGTH},
    {DFC_CMD_CREATE_TRANSACTION_MAC_FILE, 1, DFC_COMMAND_ANY_LENGTH},
    {DFC_CMD_WRITE_RECORD, 7, DFC_COMMAND_ANY_LENGTH},
    {DFC_CMD_WRITE_RECORD_ISO, 7, DFC_COMMAND_ANY_LENGTH},
    {DFC_CMD_WRITE_DATA, 7, DFC_COMMAND_ANY_LENGTH},
    {DFC_CMD_WRITE_DATA_ISO, 7, DFC_COMMAND_ANY_LENGTH},
    {DFC_CMD_CHANGE_KEY_SETTINGS, 4, DFC_COMMAND_ANY_LENGTH},
    {DFC_CMD_SET_CONFIGURATION, 1, DFC_COMMAND_ANY_LENGTH},
    {DFC_CMD_CHANGE_FILE_SETTINGS, 4, DFC_COMMAND_ANY_LENGTH},
    {DFC_CMD_GET_KEY_VERSION, 1, 2},
    {DFC_CMD_GET_VALUE, 1, 1},
    {DFC_CMD_AUTHENTICATE_AES, 1, 1},
    {DFC_CMD_READ_RECORDS, 7, 7},
    {DFC_CMD_READ_RECORDS_ISO, 7, 7},
    {DFC_CMD_READ_DATA, 7, 7},
    {DFC_CMD_READ_DATA_ISO, 7, 7},
    {DFC_CMD_CREATE_CYCLIC_RECORD_FILE, 10, 12},
    {DFC_CMD_CREATE_LINEAR_RECORD_FILE, 10, 12},
    {DFC_CMD_CHANGE_KEY, 4, DFC_COMMAND_ANY_LENGTH},
    {DFC_CMD_CREATE_APPLICATION, 5, DFC_COMMAND_ANY_LENGTH},
    {DFC_CMD_CREATE_BACKUP_DATA_FILE, 7, 9},
    {DFC_CMD_CREATE_VALUE_FILE, 17, 17},
    {DFC_CMD_CREATE_STD_DATA_FILE, 7, 9},
    {DFC_CMD_DELETE_APPLICATION, 3, 3},
    {DFC_CMD_DEBIT, 5, 5},
    {DFC_CMD_DELETE_FILE, 1, 1},
    {DFC_CMD_CLEAR_RECORD_FILE, 1, 1},
    {DFC_CMD_GET_FILE_SETTINGS, 1, 1},
    {DFC_CMD_FORMAT_PICC, 0, 0},
#if DFC_ENABLE_TRANSACTION_MAC
    {DFC_CMD_COMMIT_READER_ID, 1, DFC_COMMAND_ANY_LENGTH},
#endif
};

const DfcCommandLength* dfc_ev2_command_length(uint8_t command) {
    for(size_t i = 0; i < sizeof(ev2_commands) / sizeof(ev2_commands[0]); i++)
        if(ev2_commands[i].command == command) return &ev2_commands[i];
    return NULL;
}

#endif // DFC_ENABLE_DESFIRE
