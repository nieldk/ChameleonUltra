#include "dfc_virtual_picc.h"
#include "dfc_credential_i.h"
#include "dfc_ev2.h"
#include "dfc_emulator_i.h"
#include "dfc_emulator_commands_i.h"
#include "dfc_iso_dep.h"

#if DFC_ENABLE_DESFIRE_EMULATOR

#define TAG "DfcVirtualPicc"

static const uint8_t DfcVirtualPiccProtocol[] = {0x02, 0x02};
// Default activation for credentials without explicit RF overrides. These bytes
// match the captured EV3 ATS used by the hardware-backed replay fixtures.
static const uint8_t DfcVirtualPiccAts[] = {0x05, 0x65, 0x81, 0x02, 0x80};
static const uint8_t DfcVirtualPiccAtqa[] = {0x44, 0x03};
static const uint8_t DfcVirtualPiccRandomIdAtqa[] = {0x04, 0x03};
static const uint8_t DfcVirtualPiccRfDetail[] = {0x01, 0x51, 0x57};
#define DFC_VIRTUAL_PICC_SAK 0x20

#define DFC_DIRECT_RESPONSE_PENDING SIZE_MAX

// The ATS this credential answers RATS with: its own if it carries one, the
// built-in default otherwise. A stored ATS reaches this point only after the
// admission check has confirmed its length octet describes it, so nothing here
// can emit a malformed answer.
static const uint8_t* picc_ats(const DfcCredential* credential, size_t* len) {
    if(credential->picc_ats_len > 0) {
        *len = credential->picc_ats_len;
        return credential->picc_ats;
    }
    *len = sizeof(DfcVirtualPiccAts);
    return DfcVirtualPiccAts;
}

typedef struct {
    uint8_t* data;
    size_t capacity;
    size_t* len;
} PiccOut;

#define PICC_SW(hi, lo) ((uint16_t)(((uint16_t)(uint8_t)(hi) << 8) | (uint8_t)(lo)))

static DFC_NOINLINE DfcVirtualPiccStatus write_sw(const PiccOut* out, uint16_t sw) {
    if(out->capacity < DFC_ISO7816_STATUS_WORD_LENGTH) return DfcVirtualPiccStatusBufferTooSmall;
    out->data[0] = (uint8_t)(sw >> 8);
    out->data[1] = (uint8_t)sw;
    *out->len = DFC_ISO7816_STATUS_WORD_LENGTH;
    return DfcVirtualPiccStatusOk;
}

static bool write_response(
    const uint8_t* data,
    size_t data_len,
    uint8_t* response,
    size_t response_capacity,
    size_t* response_len) {
    if(data_len > response_capacity) {
        return false;
    }

    memcpy(response, data, data_len);
    *response_len = data_len;
    return true;
}

static bool direct_response_is_pending(const DfcVirtualPiccSession* session) {
    return session->pending_response_offset == DFC_DIRECT_RESPONSE_PENDING;
}

static bool iso_response_is_staged(const DfcVirtualPiccSession* session) {
    return session->emulator->pending_chain_frame == DFC_ISO_DEP_RESPONSE_PENDING;
}

static uint8_t* response_storage(DfcVirtualPiccSession* session) {
    return session->pending_response_staged ? session->emulator->pending_chain :
                                              session->emulator->tx_buffer->data;
}

static void release_iso_response(DfcVirtualPiccSession* session) {
    DfcEmulator* emulator = session->emulator;
    bool emulator_lends_response = iso_response_is_staged(session);
    if(session->pending_response_staged || emulator_lends_response) {
        size_t length = sizeof(emulator->pending_chain);
        if(session->pending_response_staged && emulator_lends_response &&
           session->pending_response_len > 0 &&
           session->pending_response_len == emulator->pending_chain_len &&
           session->pending_response_len <= length)
            length = session->pending_response_len;
        dfc_secure_wipe(emulator->pending_chain, length);
        emulator->pending_chain_len = 0;
        emulator->pending_chain_offset = 0;
        emulator->pending_chain_frame = 0;
    }
    session->pending_response_staged = false;
}

// BEGIN pending-command staging
//
// Retry and reassembly storage for a command that is not complete or whose
// answer did not fit the caller's buffer. It has two parts:
//
//   * session->pending_command, a small fixed array for ordinary commands;
//   * session->pending_command_dynamic, dedicated retry storage prepared before
//     dispatch when a command outgrows the fixed array.
//
// session->pending_command_len is the length of the staged bytes in whichever
// part holds them. Rules this section enforces for the rest of the file:
//
//   * This is the ONLY code that writes those fields or the bytes behind them.
//     tests/check_virtual_picc_staging.py fails the build if any other function
//     does, which is what keeps an unbounded copy from coming back.
//   * Every write is bounded by the capacity of the part it lands in, and
//     nothing is written until all checks have passed.
//   * Bytes are wiped when they are retired, never merely forgotten.
//   * Readers use pending_command_data() and compare against the length, so
//     they cannot choose the wrong part.
//
// tests/test_dfc_iso_dep_frame_properties.c drives this section with thousands
// of frames of every length and checks the invariants after each one.
static void truncate_pending_command(DfcVirtualPiccSession* session, size_t retained_len) {
    size_t small_len = session->pending_command_len;
    if(small_len > sizeof(session->pending_command)) small_len = sizeof(session->pending_command);
    if(retained_len < small_len)
        dfc_secure_wipe(session->pending_command + retained_len, small_len - retained_len);
    // ISO reassembly borrows native command storage only outside a native chain.
    if(!session->emulator->command_chain_active && session->emulator->command_chain) {
        if(retained_len == 0) {
            dfc_emulator_discard_command_chain(session->emulator);
        } else if(retained_len < session->pending_command_len) {
            dfc_secure_wipe(
                session->emulator->command_chain + retained_len,
                session->pending_command_len - retained_len);
        }
    }
    session->pending_command_len = retained_len;
}

static const uint8_t* pending_command_data(const DfcVirtualPiccSession* session) {
    if(session->pending_command_len > sizeof(session->pending_command))
        return session->pending_command_dynamic;
    return session->pending_command;
}

static bool pending_command_is_valid(const DfcVirtualPiccSession* session) {
    if(session->pending_command_len <= sizeof(session->pending_command)) return true;
    if(session->pending_command_len > DFC_EMULATOR_CHAIN_BUFFER_SIZE) return false;
    // A completed command awaiting exact replay owns dedicated retry storage.
    // An incomplete ISO-DEP request still owns the emulator reassembly buffer.
    // Accept either valid owner here because this guard runs at every frame,
    // including between chained request fragments.
    if(session->pending_command_dynamic) return true;
    return !session->emulator->command_chain_active && session->emulator->command_chain &&
           session->emulator->command_chain_len == session->pending_command_len;
}

static void discard_prepared_pending_command(DfcVirtualPiccSession* session) {
    if(session->pending_command_dynamic) {
        dfc_secure_wipe(session->pending_command_dynamic, DFC_EMULATOR_CHAIN_BUFFER_SIZE);
        dfc_platform_free(session->pending_command_dynamic);
        session->pending_command_dynamic = NULL;
    }
    if(session->pending_command_len == 0)
        dfc_secure_wipe(session->pending_command, sizeof(session->pending_command));
    session->pending_command_prepared_len = 0;
}

static bool prepare_pending_command(
    DfcVirtualPiccSession* session,
    const uint8_t* command,
    size_t command_len) {
    if(!command || command_len == 0 || command_len > DFC_EMULATOR_CHAIN_BUFFER_SIZE ||
       session->pending_command_prepared_len != 0)
        return false;
    discard_prepared_pending_command(session);
    if(command_len <= sizeof(session->pending_command)) {
        return true;
    } else {
        session->pending_command_dynamic =
            dfc_platform_alloc(DFC_EMULATOR_CHAIN_BUFFER_SIZE, DfcAllocPendingCommand);
        if(!session->pending_command_dynamic) return false;
        memmove(session->pending_command_dynamic, command, command_len);
    }
    _Static_assert(
        DFC_EMULATOR_CHAIN_BUFFER_SIZE <= UINT16_MAX, "chain buffer size must fit uint16_t");
    session->pending_command_prepared_len = (uint16_t)command_len;
    return true;
}

static bool stage_pending_command(
    DfcVirtualPiccSession* session,
    const uint8_t* command,
    size_t command_len) {
    if(!command || command_len == 0) return false;
    if(command_len <= sizeof(session->pending_command)) {
        dfc_secure_wipe(session->pending_command, sizeof(session->pending_command));
        memmove(session->pending_command, command, command_len);
    } else {
        if(command_len != session->pending_command_prepared_len ||
           !session->pending_command_dynamic ||
           memcmp(session->pending_command_dynamic, command, command_len) != 0)
            return false;
        session->pending_command_prepared_len = 0;
    }
    session->pending_command_len = command_len;
    return true;
}

static bool command_can_use_large_iso_dep_storage(const uint8_t* command, size_t command_len) {
    if(!command || command_len < 2) return false;
    if(dfc_command_uses_iso_dep_request_chaining(command[0])) return true;
    if(command[0] == DFC_ISO7816_CLA_STANDARD)
        return command[1] == DFC_ISO7816_INS_APPEND_RECORD ||
               command[1] == DFC_ISO7816_INS_UPDATE_BINARY;
    // A genuine card takes a whole chain for WriteData and WriteRecord too, and answers it.
    return command[0] == DFC_ISO7816_CLA_WRAPPER &&
           (dfc_command_uses_iso_dep_request_chaining(command[1]) ||
            command[1] == DFC_CMD_WRITE_DATA || command[1] == DFC_CMD_WRITE_RECORD);
}

// Appends one received INF to the request being reassembled and reports the
// command to execute. Fixed storage holds the first inline-size bytes; larger
// requests that the command allow-list accepts move to the owned command
// chain buffer. Every byte written here is bounded by the capacity of the
// storage it lands in, and nothing is written until all checks pass, so a
// refused fragment leaves earlier fragments untouched.
static DfcVirtualPiccStatus reassemble_pending_command(
    DfcVirtualPiccSession* session,
    const uint8_t* inf,
    size_t inf_len,
    bool more,
    bool response_fits,
    const uint8_t** command,
    size_t* command_len) {
    // Decide whether the acknowledgement fits before anything is allocated or
    // copied: a refusal here must leave the staged request exactly as it was.
    if(more && !response_fits) return DfcVirtualPiccStatusBufferTooSmall;
    uint8_t* storage = session->pending_command;
    size_t capacity = sizeof(session->pending_command);
    if(session->pending_command_len > capacity && !session->emulator->command_chain) {
        truncate_pending_command(session, 0);
        return DfcVirtualPiccStatusProtocolError;
    }
    if(!session->emulator->command_chain_active &&
       (session->emulator->command_chain || inf_len > capacity - session->pending_command_len)) {
        if(!session->emulator->command_chain) {
            const uint8_t* header = session->pending_command_len ? session->pending_command : inf;
            size_t header_len = session->pending_command_len ? session->pending_command_len :
                                                               inf_len;
            if(!command_can_use_large_iso_dep_storage(header, header_len))
                return DfcVirtualPiccStatusBufferTooSmall;
            session->emulator->command_chain =
                dfc_platform_alloc(DFC_EMULATOR_CHAIN_BUFFER_SIZE, DfcAllocCommandChain);
            if(!session->emulator->command_chain) return DfcVirtualPiccStatusProtocolError;
            memcpy(
                session->emulator->command_chain,
                session->pending_command,
                session->pending_command_len);
            // Record the length at once: discarding the buffer wipes exactly
            // command_chain_len bytes, so any early return below still wipes it.
            session->emulator->command_chain_len = session->pending_command_len;
        }
        storage = session->emulator->command_chain;
        capacity = DFC_EMULATOR_CHAIN_BUFFER_SIZE;
    }
    if(session->pending_command_len > capacity) {
        truncate_pending_command(session, 0);
        return DfcVirtualPiccStatusProtocolError;
    }
    if((more || session->pending_command_len) && inf_len > capacity - session->pending_command_len)
        return DfcVirtualPiccStatusBufferTooSmall;
    if(more || session->pending_command_len) {
        memcpy(storage + session->pending_command_len, inf, inf_len);
        session->pending_command_len += inf_len;
        if(storage == session->emulator->command_chain)
            session->emulator->command_chain_len = session->pending_command_len;
        *command = storage;
        *command_len = session->pending_command_len;
    } else {
        *command = inf;
        *command_len = inf_len;
    }
    return DfcVirtualPiccStatusOk;
}
// Wipes all retry and reassembly storage, fixed and spilled, and empties it.
static void discard_pending_command(DfcVirtualPiccSession* session) {
    dfc_secure_wipe(session->pending_command, sizeof(session->pending_command));
    discard_prepared_pending_command(session);
    if(!session->emulator->command_chain_active && session->emulator->command_chain)
        dfc_emulator_discard_command_chain(session->emulator);
    session->pending_command_len = 0;
}
// END pending-command staging

static void clear_direct_response(DfcVirtualPiccSession* session) {
    truncate_pending_command(session, 0);
    discard_prepared_pending_command(session);
    if(!session->pending_response_staged && session->emulator->tx_buffer) {
        dfc_secure_wipe(session->emulator->tx_buffer, sizeof(*session->emulator->tx_buffer));
        dfc_bytebuf_reset(session->emulator->tx_buffer);
    }
    release_iso_response(session);
    session->pending_response_len = 0;
    session->pending_response_offset = 0;
}

static void clear_transport_storage(DfcVirtualPiccSession* session) {
    release_iso_response(session);
    discard_pending_command(session);
    if(session->emulator->tx_buffer) {
        dfc_secure_wipe(session->emulator->tx_buffer, sizeof(*session->emulator->tx_buffer));
        dfc_bytebuf_reset(session->emulator->tx_buffer);
    }
    dfc_secure_wipe(session->pending_response_prefix, sizeof(session->pending_response_prefix));
    dfc_secure_wipe(session->last_picc_block, sizeof(session->last_picc_block));
    session->pending_response_len = 0;
    session->pending_response_offset = 0;
    session->pending_response_prefix_len = 0;
    session->last_picc_block_len = 0;
}

static bool pending_response_is_valid(const DfcVirtualPiccSession* session) {
    if(!pending_command_is_valid(session) ||
       session->pending_response_prefix_len > sizeof(session->pending_response_prefix) ||
       session->last_picc_block_len > sizeof(session->last_picc_block))
        return false;
    if(!direct_response_is_pending(session) &&
       session->pending_response_offset > session->pending_response_len)
        return false;
    if(session->pending_response_staged) {
        // A reset invalidates the loan; it cannot become an inline response.
        return iso_response_is_staged(session) && session->pending_response_len > 0 &&
               session->pending_response_len == session->emulator->pending_chain_len &&
               session->pending_response_len <= sizeof(session->emulator->pending_chain);
    }
    return session->emulator->tx_buffer && session->pending_response_len <= DFC_BYTEBUF_MAX &&
           (session->pending_response_len == 0 ||
            session->emulator->tx_buffer->size_bytes == session->pending_response_len);
}

static bool validate_pending_response(DfcVirtualPiccSession* session) {
    if(pending_response_is_valid(session)) return true;
    clear_transport_storage(session);
    return false;
}

static DfcVirtualPiccStatus replay_direct_response(
    DfcVirtualPiccSession* session,
    const uint8_t* command,
    size_t command_len,
    uint8_t* response,
    size_t response_capacity,
    size_t* response_len) {
    const uint8_t* pending_command = pending_command_data(session);
    if(!pending_command || command_len != session->pending_command_len ||
       memcmp(command, pending_command, command_len) != 0) {
        return DfcVirtualPiccStatusProtocolError;
    }
    if(response_capacity < session->pending_response_len)
        return DfcVirtualPiccStatusBufferTooSmall;
    memcpy(response, response_storage(session), session->pending_response_len);
    *response_len = session->pending_response_len;
    clear_direct_response(session);
    return DfcVirtualPiccStatusOk;
}

static bool stage_direct_response(
    DfcVirtualPiccSession* session,
    const uint8_t* command,
    size_t command_len,
    const uint8_t* native_response,
    size_t native_response_len,
    bool iso_wrapped) {
    if(!command || native_response_len == 0 || !session->emulator->tx_buffer) return false;
    size_t required = native_response_len + (iso_wrapped ? 1 : 0);
    if(required > DFC_BYTEBUF_MAX) return false;

    DfcByteBuf* tx = session->emulator->tx_buffer;
    if(iso_wrapped) {
        size_t wrapped_len = 0;
        if(!dfc_wrap_native_response_as_iso7816(
               native_response, native_response_len, 0, tx->data, sizeof(tx->data), &wrapped_len) ||
           wrapped_len != required)
            return false;
    } else {
        memmove(tx->data, native_response, native_response_len);
    }
    tx->size_bytes = required;
    if(!stage_pending_command(session, command, command_len)) return false;
    session->pending_response_len = required;
    session->pending_response_offset = DFC_DIRECT_RESPONSE_PENDING;
    session->pending_response_prefix_len = 0;
    session->pending_response_staged = false;
    return true;
}

#if DFC_ENABLE_ISO7816_AUTH
static DfcVirtualPiccStatus iso_auth_fail(DfcEmulator* emulator, const PiccOut* out, uint16_t sw) {
    dfc_emulator_clear_iso_authentication(emulator);
    return write_sw(out, sw);
}

static void iso_auth_abort_on_unexpected_command(
    DfcEmulator* emulator,
    const uint8_t* command,
    size_t command_len) {
    if(emulator->iso_auth_phase == 0) return;
    uint8_t expected = emulator->iso_auth_phase == 1 ? DFC_ISO7816_INS_EXTERNAL_AUTHENTICATE :
                                                       DFC_ISO7816_INS_INTERNAL_AUTHENTICATE;
    if(command_len < 4 || command[0] != DFC_ISO7816_CLA_STANDARD || command[1] != expected)
        dfc_emulator_clear_iso_authentication(emulator);
}

// The algorithm that fits the keys of `app`, or of the card without one.
static uint8_t
    iso_auth_fitting_algorithm(const DfcCredential* credential, const DfcApplication* app) {
    switch((app ? app->key_settings_2 : credential->picc_key_settings_2) & DFC_KEY_TYPE_MASK) {
    case DFC_KEY_TYPE_AES:
        return DFC_ISO7816_AUTH_ALGORITHM_AES;
    case DFC_KEY_TYPE_3K3DES:
        return DFC_ISO7816_AUTH_ALGORITHM_3TDEA;
    default:
        return DFC_ISO7816_AUTH_ALGORITHM_2TDEA;
    }
}

static bool iso_auth_key(
    DfcEmulator* emulator,
    uint8_t algorithm,
    uint8_t reference,
    size_t challenge_len) {
    DfcCredential* credential = emulator->credential;
    DfcApplication* app = dfc_emulator_current_app(emulator);
    bool app_reference = (reference & DFC_ISO7816_AUTH_APP_REFERENCE) != 0;
    if((app != NULL) != app_reference ||
       (reference &
        (uint8_t)~(DFC_ISO7816_AUTH_APP_REFERENCE | DFC_ISO7816_AUTH_KEY_NUMBER_MASK)) != 0) {
        return false;
    }
    uint8_t key_no = reference & DFC_ISO7816_AUTH_KEY_NUMBER_MASK;
    if((app && key_no >= app->num_keys) || (!app && key_no != 0)) return false;

    const uint8_t fitting = iso_auth_fitting_algorithm(credential, app);
    if(algorithm != DFC_ISO7816_AUTH_ALGORITHM_CONTEXT && algorithm != fitting) return false;
    if(challenge_len != (fitting == DFC_ISO7816_AUTH_ALGORITHM_2TDEA ?
                             DFC_ISO7816_AUTH_CHALLENGE_2TDEA :
                             DFC_ISO7816_AUTH_CHALLENGE_LONG))
        return false;
    const uint8_t cipher = fitting == DFC_ISO7816_AUTH_ALGORITHM_AES ? DFC_CMD_AUTHENTICATE_AES :
                                                                       DFC_CMD_AUTHENTICATE_ISO;
    const size_t key_len = fitting == DFC_ISO7816_AUTH_ALGORITHM_3TDEA ? DFC_MAX_KEY_LEN :
                                                                         DFC_AES_KEY_LENGTH;
    uint8_t commands = app ? dfc_credential_app_auth_commands(credential, app) :
                             dfc_credential_picc_auth_commands(credential);
    uint8_t disabled = dfc_emulator_effective_sm_disable(emulator);
    if(!(commands & DFC_AUTH_COMMAND_ISO7816) || (disabled & DFC_SM_DISABLE_EV1)) return false;
    const uint8_t* key = dfc_credential_key_const(credential, app, key_no);
    if(key)
        memcpy(emulator->pending_authentication.iso_auth_key, key, key_len);
    else
        memset(emulator->pending_authentication.iso_auth_key, 0, key_len);
    emulator->iso_auth_key_len = key_len;
    emulator->iso_auth_cipher = cipher;
    emulator->iso_auth_key_no = key_no;
    emulator->iso_auth_reference = reference;
    return true;
}

// An unknown algorithm, or a key reference of the wrong kind, is 6A86
// (hardware_genuine_ev1_2k_iso_authentication.vec and
// hardware_physical_ev3_8k_iso_authentication.vec). On an EV1 an algorithm that does not
// fit the key is 6982 and comes before the reference.
static bool iso_auth_parameters_are_wrong(
    const DfcEmulator* emulator,
    uint8_t algorithm,
    uint8_t reference) {
    const DfcCredential* credential = emulator->credential;
    const bool ev1 = credential->card.generation == DfcGenerationEv1;
    if(algorithm != DFC_ISO7816_AUTH_ALGORITHM_CONTEXT &&
       algorithm != DFC_ISO7816_AUTH_ALGORITHM_2TDEA &&
       algorithm != DFC_ISO7816_AUTH_ALGORITHM_3TDEA &&
       algorithm != DFC_ISO7816_AUTH_ALGORITHM_AES)
        return true;
    const DfcApplication* app = dfc_emulator_current_app((DfcEmulator*)emulator);
    if(ev1 && algorithm != DFC_ISO7816_AUTH_ALGORITHM_CONTEXT &&
       algorithm != iso_auth_fitting_algorithm(credential, app))
        return false;
    if(!app) return reference != 0 && (reference & DFC_ISO7816_AUTH_APP_REFERENCE) == 0;
    return (reference & (uint8_t)~DFC_ISO7816_AUTH_KEY_NUMBER_MASK) !=
               DFC_ISO7816_AUTH_APP_REFERENCE ||
           (reference & DFC_ISO7816_AUTH_KEY_NUMBER_MASK) >= DFC_MAX_KEYS;
}

// Measured on a genuine EV1 (hardware_genuine_ev1_2k_iso_key_numbers.vec): with a
// key number the application does not have, EXTERNAL AUTHENTICATE succeeds whatever
// it is given, but no login follows: INTERNAL AUTHENTICATE is then refused.
static bool
    ev1_iso_auth_key_is_missing(const DfcEmulator* emulator, uint8_t algorithm, uint8_t reference) {
    if(emulator->credential->card.generation != DfcGenerationEv1 ||
       (algorithm != DFC_ISO7816_AUTH_ALGORITHM_CONTEXT &&
        algorithm != iso_auth_fitting_algorithm(
                         emulator->credential, dfc_emulator_current_app((DfcEmulator*)emulator))))
        return false;
    const DfcApplication* app = dfc_emulator_current_app((DfcEmulator*)emulator);
    return app && (reference & DFC_ISO7816_AUTH_KEY_NUMBER_MASK) >=
                      (app->key_settings_2 & DFC_NUM_KEYS_MASK);
}

static DfcVirtualPiccStatus handle_iso_external_authenticate(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    size_t apdu_len,
    const PiccOut* out) {
    if(emulator->iso_auth_phase != 1) {
        return write_sw(
            out, PICC_SW(DFC_ISO7816_SW_INSTRUCTION_HI, DFC_ISO7816_SW_INSTRUCTION_LO));
    }
    size_t challenge_len = emulator->iso_auth_challenge_len;
    if(apdu_len < 5 || apdu_len != (size_t)5 + apdu[4]) {
        return iso_auth_fail(
            emulator,
            out,
            PICC_SW(DFC_ISO7816_SW_WRONG_LENGTH_HI, DFC_ISO7816_SW_WRONG_LENGTH_LO));
    }
    if(iso_auth_parameters_are_wrong(emulator, apdu[2], apdu[3])) {
        return iso_auth_fail(
            emulator,
            out,
            PICC_SW(DFC_ISO7816_SW_WRONG_PARAMETERS_HI, DFC_ISO7816_SW_WRONG_PARAMETERS_LO));
    }
    if(apdu[4] == challenge_len * 2 && ev1_iso_auth_key_is_missing(emulator, apdu[2], apdu[3])) {
        return iso_auth_fail(emulator, out, PICC_SW(DFC_ISO7816_SW_OK_HI, DFC_ISO7816_SW_OK_LO));
    }
    if(apdu[4] != challenge_len * 2 || !iso_auth_key(emulator, apdu[2], apdu[3], challenge_len)) {
        return iso_auth_fail(
            emulator, out, PICC_SW(DFC_ISO7816_SW_SECURITY_HI, DFC_ISO7816_SW_SECURITY_LO));
    }

    uint8_t clear[DFC_ISO7816_AUTH_CHALLENGE_LONG * 2];
    uint8_t iv[DFC_AES_KEY_LENGTH] = {0};
    DfcVirtualPiccStatus result;
    if(!dfc_cipher_cbc(
           dfc_cipher_for_authentication(emulator->iso_auth_cipher),
           false,
           emulator->pending_authentication.iso_auth_key,
           emulator->iso_auth_key_len,
           iv,
           apdu + 5,
           clear,
           challenge_len * 2)) {
        result = DfcVirtualPiccStatusProtocolError;
        goto iso_external_cleanup;
    }
    if(!dfc_ct_equal(
           clear + challenge_len,
           emulator->pending_authentication.iso_auth_card_first,
           challenge_len)) {
        result = iso_auth_fail(
            emulator, out, PICC_SW(DFC_ISO7816_SW_SECURITY_HI, DFC_ISO7816_SW_SECURITY_LO));
        goto iso_external_cleanup;
    }
    memcpy(emulator->pending_authentication.iso_auth_host_first, clear, challenge_len);
    size_t block_len = emulator->iso_auth_cipher == DFC_CMD_AUTHENTICATE_AES ?
                           DFC_AES_KEY_LENGTH :
                           DFC_SM_LEGACY_BLOCK_SIZE;
    memcpy(
        emulator->pending_authentication.iso_auth_external_iv,
        apdu + 5 + challenge_len * 2 - block_len,
        block_len);
    emulator->iso_auth_phase = 2;
    result = write_sw(out, PICC_SW(DFC_ISO7816_SW_OK_HI, DFC_ISO7816_SW_OK_LO));

iso_external_cleanup:
    dfc_secure_wipe(clear, sizeof(clear));
    dfc_secure_wipe(iv, sizeof(iv));
    return result;
}

static DfcVirtualPiccStatus handle_iso_internal_authenticate(
    DfcEmulator* emulator,
    const uint8_t* apdu,
    size_t apdu_len,
    const PiccOut* out) {
    if(emulator->iso_auth_phase != 2) {
        return write_sw(
            out, PICC_SW(DFC_ISO7816_SW_INSTRUCTION_HI, DFC_ISO7816_SW_INSTRUCTION_LO));
    }
    size_t challenge_len = emulator->iso_auth_challenge_len;
    if(apdu_len == challenge_len + 5 && apdu[4] == challenge_len) {
        return iso_auth_fail(
            emulator, out, PICC_SW(DFC_ISO7816_SW_WRONG_LE_HI, DFC_ISO7816_SW_WRONG_LE_LO));
    }
    if(apdu_len != challenge_len + 6 || apdu[4] != challenge_len) {
        return iso_auth_fail(
            emulator,
            out,
            PICC_SW(DFC_ISO7816_SW_WRONG_LENGTH_HI, DFC_ISO7816_SW_WRONG_LENGTH_LO));
    }
    if(apdu[apdu_len - 1] != 0 && apdu[apdu_len - 1] != challenge_len * 2) {
        return iso_auth_fail(
            emulator, out, PICC_SW(DFC_ISO7816_SW_WRONG_LE_HI, DFC_ISO7816_SW_WRONG_LE_LO));
    }
    if(apdu[3] != emulator->iso_auth_reference &&
       emulator->credential->card.generation != DfcGenerationEv1) {
        return iso_auth_fail(
            emulator,
            out,
            PICC_SW(DFC_ISO7816_SW_WRONG_PARAMETERS_HI, DFC_ISO7816_SW_WRONG_PARAMETERS_LO));
    }
    if(apdu[3] != emulator->iso_auth_reference ||
       !iso_auth_key(emulator, apdu[2], apdu[3], challenge_len)) {
        return iso_auth_fail(
            emulator, out, PICC_SW(DFC_ISO7816_SW_SECURITY_HI, DFC_ISO7816_SW_SECURITY_LO));
    }
    if(out->capacity < challenge_len * 2 + DFC_ISO7816_STATUS_WORD_LENGTH)
        return DfcVirtualPiccStatusBufferTooSmall;

    uint8_t clear[DFC_ISO7816_AUTH_CHALLENGE_LONG * 2] = {0};
    uint8_t iv[DFC_AES_KEY_LENGTH] = {0};
    uint8_t session_key[DFC_MAX_KEY_LEN] = {0};
    DfcSecureMessaging candidate = {0};
    DfcVirtualPiccStatus result = DfcVirtualPiccStatusProtocolError;
    bool wipe_response = false;
    size_t session_key_len = 0;
    if(!dfc_random_fill(clear, challenge_len)) goto iso_internal_cleanup;
    memcpy(clear + challenge_len, apdu + 5, challenge_len);
    memcpy(
        iv,
        emulator->pending_authentication.iso_auth_external_iv,
        emulator->iso_auth_cipher == DFC_CMD_AUTHENTICATE_AES ? DFC_AES_KEY_LENGTH :
                                                                DFC_SM_LEGACY_BLOCK_SIZE);
    if(!dfc_cipher_cbc(
           dfc_cipher_for_authentication(emulator->iso_auth_cipher),
           true,
           emulator->pending_authentication.iso_auth_key,
           emulator->iso_auth_key_len,
           iv,
           clear,
           out->data,
           challenge_len * 2)) {
        wipe_response = true;
        goto iso_internal_cleanup;
    }
    dfc_derive_session_key(
        emulator->iso_auth_cipher,
        emulator->pending_authentication.iso_auth_key,
        emulator->iso_auth_key_len,
        emulator->pending_authentication.iso_auth_host_first,
        clear,
        session_key,
        &session_key_len);
    if(!dfc_secure_messaging_init(
           &candidate, emulator->iso_auth_cipher, session_key, session_key_len, NULL)) {
        wipe_response = true;
        goto iso_internal_cleanup;
    }
    if(!emulator->secure_messaging) {
        emulator->secure_messaging = dfc_secure_messaging_alloc(
            emulator->iso_auth_cipher, session_key, session_key_len, NULL);
        if(!emulator->secure_messaging) {
            wipe_response = true;
            goto iso_internal_cleanup;
        }
    }
    *emulator->secure_messaging = candidate;
    emulator->auth_cipher = emulator->iso_auth_cipher;
    emulator->auth_key_no = emulator->iso_auth_key_no;
    dfc_emulator_commit_auth_family(emulator, DfcEmulatorAuthFamilyNative);
    dfc_emulator_clear_iso_authentication(emulator);
    out->data[challenge_len * 2] = DFC_ISO7816_SW_OK_HI;
    out->data[challenge_len * 2 + 1] = DFC_ISO7816_SW_OK_LO;
    *out->len = challenge_len * 2 + DFC_ISO7816_STATUS_WORD_LENGTH;
    result = DfcVirtualPiccStatusOk;

iso_internal_cleanup:
    if(wipe_response) dfc_secure_wipe(out->data, challenge_len * 2);
    dfc_secure_wipe(clear, sizeof(clear));
    dfc_secure_wipe(iv, sizeof(iv));
    dfc_secure_wipe(session_key, sizeof(session_key));
    dfc_secure_wipe(&candidate, sizeof(candidate));
    return result;
}

static DFC_NOINLINE DFC_COLD_TEXT DfcVirtualPiccStatus handle_iso_authenticate(
    DfcVirtualPiccSession* session,
    const uint8_t* apdu,
    size_t apdu_len,
    const PiccOut* out) {
    DfcEmulator* emulator = session->emulator;
    if(out->capacity < DFC_ISO7816_STATUS_WORD_LENGTH) return DfcVirtualPiccStatusBufferTooSmall;
    uint8_t ins = apdu[1];
    const bool ev1 = session->credential->card.generation == DfcGenerationEv1;
    const bool wrong_le = ins == DFC_ISO7816_INS_GET_CHALLENGE ?
                              apdu_len == 4 :
                              ev1 && ins == DFC_ISO7816_INS_INTERNAL_AUTHENTICATE &&
                                  session->iso_challenge_given && apdu_len >= 6 &&
                                  apdu_len == (size_t)6 + apdu[4] && apdu[apdu_len - 1] == 0;
    if(wrong_le) {
        // GET CHALLENGE needs an Le. An EV1 also wants the exact one for INTERNAL
        // AUTHENTICATE, and says so from the first GET CHALLENGE of the activation on,
        // logged in or not.
        return iso_auth_fail(
            emulator, out, PICC_SW(DFC_ISO7816_SW_WRONG_LE_HI, DFC_ISO7816_SW_WRONG_LE_LO));
    }
    if(ins == DFC_ISO7816_INS_GET_CHALLENGE) {
        if(apdu_len != 5) return write_sw(out, 0x6700u);
        if(apdu[2] != 0 || apdu[3] != 0) return write_sw(out, 0x6A86u);
        size_t challenge_len = apdu[4];
        if(challenge_len != DFC_ISO7816_AUTH_CHALLENGE_2TDEA &&
           challenge_len != DFC_ISO7816_AUTH_CHALLENGE_LONG) {
            return write_sw(out, PICC_SW(DFC_ISO7816_SW_WRONG_LE_HI, DFC_ISO7816_SW_WRONG_LE_LO));
        }
        if(out->capacity < challenge_len + DFC_ISO7816_STATUS_WORD_LENGTH)
            return DfcVirtualPiccStatusBufferTooSmall;
        uint8_t challenge[DFC_ISO7816_AUTH_CHALLENGE_LONG] = {0};
        DfcVirtualPiccStatus result = DfcVirtualPiccStatusProtocolError;
        if(dfc_random_fill(challenge, challenge_len)) {
            dfc_emulator_clear_iso_authentication(emulator);
            dfc_emulator_clear_active_authentication(emulator);
            memcpy(emulator->pending_authentication.iso_auth_card_first, challenge, challenge_len);
            emulator->iso_auth_challenge_len = (uint8_t)challenge_len;
            emulator->iso_auth_phase = 1;
            session->iso_challenge_given = true;
            memcpy(out->data, emulator->pending_authentication.iso_auth_card_first, challenge_len);
            out->data[challenge_len] = DFC_ISO7816_SW_OK_HI;
            out->data[challenge_len + 1] = DFC_ISO7816_SW_OK_LO;
            *out->len = challenge_len + DFC_ISO7816_STATUS_WORD_LENGTH;
            result = DfcVirtualPiccStatusOk;
        }
        dfc_secure_wipe(challenge, sizeof(challenge));
        return result;
    }

    if(ins == DFC_ISO7816_INS_EXTERNAL_AUTHENTICATE)
        return handle_iso_external_authenticate(emulator, apdu, apdu_len, out);
    return handle_iso_internal_authenticate(emulator, apdu, apdu_len, out);
}
#endif

#if DFC_ENABLE_VIRTUAL_CARD
enum {
    DfcVirtualCardSelectHeaderLength = 5,
    DfcVirtualCardSelectDataOffset = 5,
    DfcVirtualCardSelectLengthOffset = 4,
    DfcVirtualCardFciTag = 0x6F,
    DfcVirtualCardFciLength = 0x22,
    DfcVirtualCardDataTag = 0x85,
    DfcVirtualCardDataLength = 0x20,
    DfcVirtualCardClearInformationOffset = 0,
    DfcVirtualCardClearCapabilityOffset = 1,
    DfcVirtualCardClearUidOffset = 3,
    DfcVirtualCardExternalAuthenticateLength = 13,
    DfcVirtualCardExternalAuthenticateDataOffset = 5,
};

// A new selection ends the session and a proximity check that was passed.
static void forget_selection(DfcEmulator* emulator) {
    dfc_emulator_select_application(emulator, DfcEmulatorSelectedApplicationPicc, 0);
    emulator->virtual_card_selected = false;
    emulator->virtual_card_hidden = false;
#if DFC_ENABLE_PROXIMITY_CHECK
    emulator->proximity_verified = false;
#endif
}

// An EV2 does not admit that it has nothing by the name asked for, when the reader wants
// data back. It answers as another virtual card would, with random data, and from then on
// refuses everything until it is selected by a name it has
// (hardware_physical_ev2_4k_iso_names.vec).
static DfcVirtualPiccStatus
    answer_as_unknown_virtual_card(DfcVirtualPiccSession* session, const PiccOut* out) {
    uint8_t made_up_card[DFC_VIRTUAL_CARD_CHALLENGE_LENGTH + DFC_VIRTUAL_CARD_CLEAR_DATA_LENGTH];
    const size_t data_len = sizeof(made_up_card);
    if(out->capacity < 4 + data_len + DFC_ISO7816_STATUS_WORD_LENGTH)
        return DfcVirtualPiccStatusBufferTooSmall;
    if(!dfc_random_fill(made_up_card, data_len)) return DfcVirtualPiccStatusProtocolError;
    memcpy(out->data + 4, made_up_card, data_len);
    out->data[0] = DfcVirtualCardFciTag;
    out->data[1] = DfcVirtualCardFciLength;
    out->data[2] = DfcVirtualCardDataTag;
    out->data[3] = DfcVirtualCardDataLength;
    out->data[4 + data_len] = DFC_ISO7816_SW_OK_HI;
    out->data[5 + data_len] = DFC_ISO7816_SW_OK_LO;
    *out->len = 4 + data_len + DFC_ISO7816_STATUS_WORD_LENGTH;
    forget_selection(session->emulator);
    session->emulator->virtual_card_hidden = true;
    return DfcVirtualPiccStatusOk;
}

static DFC_NOINLINE DFC_COLD_TEXT DfcVirtualPiccStatus handle_virtual_card_select(
    DfcVirtualPiccSession* session,
    const uint8_t* command,
    size_t command_len,
    const PiccOut* out) {
    DfcCredential* credential = session->credential;
    if(!credential->virtual_card_configured ||
       !credential->virtual_card_authentication_mandatory ||
       command_len < DfcVirtualCardSelectHeaderLength)
        return DfcVirtualPiccStatusUnsupportedProtocol;
    session->emulator->virtual_card_authentication_expected = false;
    if(command[2] != DFC_ISO7816_SELECT_BY_DF_NAME) {
        // Until it is selected by name it does not look at anything else.
        if(session->emulator->virtual_card_selected)
            return DfcVirtualPiccStatusUnsupportedProtocol;
        return write_sw(
            out, PICC_SW(DFC_ISO7816_SW_WRONG_PARAMETERS_HI, DFC_ISO7816_SW_WRONG_PARAMETERS_LO));
    }

    size_t identifier_len = command[DfcVirtualCardSelectLengthOffset];
    if(command_len < DfcVirtualCardSelectDataOffset + identifier_len ||
       identifier_len != credential->virtual_card_installation_id_len ||
       !dfc_ct_equal(
           command + DfcVirtualCardSelectDataOffset,
           credential->virtual_card_installation_id,
           identifier_len))
        return DfcVirtualPiccStatusUnsupportedProtocol;
    // The answer is all there is to this selection, so the reader has to ask for it.
    if(command[3] != 0)
        return write_sw(
            out, PICC_SW(DFC_ISO7816_SW_WRONG_PARAMETERS_HI, DFC_ISO7816_SW_WRONG_PARAMETERS_LO));
    if(command_len == DfcVirtualCardSelectDataOffset + identifier_len || command[command_len - 1])
        return write_sw(out, 0x6C00u);

    const size_t selection_len =
        DFC_VIRTUAL_CARD_CHALLENGE_LENGTH + DFC_VIRTUAL_CARD_CLEAR_DATA_LENGTH;
    const size_t fci_len = 4 + selection_len + DFC_ISO7816_STATUS_WORD_LENGTH;
    if(out->capacity < fci_len) return DfcVirtualPiccStatusBufferTooSmall;

    DfcEmulator* emulator = session->emulator;
    uint8_t virtual_card_challenge[DFC_VIRTUAL_CARD_CHALLENGE_LENGTH] = {0};
    uint8_t virtual_card_clear_data[DFC_VIRTUAL_CARD_CLEAR_DATA_LENGTH] = {0};
    uint8_t iv[DFC_AES_KEY_LENGTH] = {0};
    uint8_t encrypted[DFC_VIRTUAL_CARD_CLEAR_DATA_LENGTH] = {0};
    DfcVirtualPiccStatus result = DfcVirtualPiccStatusProtocolError;
    if(!dfc_random_fill(virtual_card_challenge, sizeof(virtual_card_challenge))) {
        goto virtual_card_select_cleanup;
    }
    virtual_card_clear_data[DfcVirtualCardClearInformationOffset] =
        credential->virtual_card_information;
    memcpy(
        virtual_card_clear_data + DfcVirtualCardClearCapabilityOffset,
        credential->virtual_card_capabilities,
        DFC_VIRTUAL_CARD_CAPABILITY_LENGTH);
    memcpy(
        virtual_card_clear_data + DfcVirtualCardClearUidOffset,
        credential->virtual_card_uid,
        credential->virtual_card_uid_len);

    // The challenge goes out in the clear and serves as the initial vector of the card
    // data (hardware_physical_ev2_4k_selection_authenticated.vec).
    memcpy(iv, virtual_card_challenge, sizeof(iv));
    if(!dfc_worker_aes_cbc_encrypt(
           credential->virtual_card_select_encryption_key,
           DFC_AES_KEY_LENGTH,
           iv,
           sizeof(virtual_card_clear_data),
           virtual_card_clear_data,
           encrypted)) {
        goto virtual_card_select_cleanup;
    }

    out->data[0] = DfcVirtualCardFciTag;
    out->data[1] = DfcVirtualCardFciLength;
    out->data[2] = DfcVirtualCardDataTag;
    out->data[3] = DfcVirtualCardDataLength;
    memcpy(out->data + 4, virtual_card_challenge, sizeof(virtual_card_challenge));
    memcpy(out->data + 4 + sizeof(virtual_card_challenge), encrypted, sizeof(encrypted));
    out->data[4 + selection_len] = DFC_ISO7816_SW_OK_HI;
    out->data[5 + selection_len] = DFC_ISO7816_SW_OK_LO;
    *out->len = fci_len;
    memcpy(
        emulator->virtual_card_challenge, virtual_card_challenge, sizeof(virtual_card_challenge));
    memcpy(
        emulator->virtual_card_clear_data,
        virtual_card_clear_data,
        sizeof(virtual_card_clear_data));
    forget_selection(emulator);
    emulator->virtual_card_authentication_expected = true;
    emulator->virtual_card_selection_pending = true;
    result = DfcVirtualPiccStatusOk;

virtual_card_select_cleanup:
    dfc_secure_wipe(encrypted, sizeof(encrypted));
    dfc_secure_wipe(iv, sizeof(iv));
    dfc_secure_wipe(virtual_card_challenge, sizeof(virtual_card_challenge));
    dfc_secure_wipe(virtual_card_clear_data, sizeof(virtual_card_clear_data));
    return result;
}

static DFC_NOINLINE DFC_COLD_TEXT DfcVirtualPiccStatus handle_virtual_card_external_authenticate(
    DfcVirtualPiccSession* session,
    const uint8_t* command,
    size_t command_len,
    const PiccOut* out) {
    DfcEmulator* emulator = session->emulator;
    if(out->capacity < DFC_ISO7816_STATUS_WORD_LENGTH) return DfcVirtualPiccStatusBufferTooSmall;
    if(!emulator->virtual_card_authentication_expected && !emulator->virtual_card_hidden)
        return write_sw(
            out,
            PICC_SW(
                DFC_ISO7816_SW_CONDITIONS_NOT_SATISFIED_HI,
                DFC_ISO7816_SW_CONDITIONS_NOT_SATISFIED_LO));
    if(command_len != DfcVirtualCardExternalAuthenticateLength) {
        emulator->virtual_card_authentication_expected = false;
        return write_sw(out, PICC_SW(DFC_ISO7816_SW_NOT_FOUND_HI, 0x87));
    }

    uint8_t input[DFC_VIRTUAL_CARD_CHALLENGE_LENGTH + DFC_VIRTUAL_CARD_CLEAR_DATA_LENGTH];
    memcpy(input, emulator->virtual_card_challenge, DFC_VIRTUAL_CARD_CHALLENGE_LENGTH);
    memcpy(
        input + DFC_VIRTUAL_CARD_CHALLENGE_LENGTH,
        emulator->virtual_card_clear_data,
        DFC_VIRTUAL_CARD_CLEAR_DATA_LENGTH);
    uint8_t full_mac[DFC_AES_CMAC_LENGTH] = {0};
    uint8_t wire_mac[DFC_WIRE_MAC_LENGTH] = {0};
    DfcVirtualPiccStatus result;
    if(!aes_cmac(
           session->credential->virtual_card_select_mac_key,
           DFC_AES_KEY_LENGTH,
           input,
           sizeof(input),
           full_mac)) {
        emulator->virtual_card_authentication_expected = false;
        emulator->virtual_card_selection_pending = false;
        emulator->virtual_card_selected = false;
        result = DfcVirtualPiccStatusProtocolError;
        goto virtual_card_auth_cleanup;
    }
    dfc_truncate_aes_wire_mac(full_mac, wire_mac);
    emulator->virtual_card_selected =
        emulator->virtual_card_selection_pending &&
        dfc_ct_equal(
            wire_mac, command + DfcVirtualCardExternalAuthenticateDataOffset, DFC_WIRE_MAC_LENGTH);
    emulator->virtual_card_authentication_expected = false;
    emulator->virtual_card_selection_pending = false;
    result = write_sw(out, PICC_SW(DFC_ISO7816_SW_OK_HI, DFC_ISO7816_SW_OK_LO));

virtual_card_auth_cleanup:
    dfc_secure_wipe(input, sizeof(input));
    dfc_secure_wipe(full_mac, sizeof(full_mac));
    dfc_secure_wipe(wire_mac, sizeof(wire_mac));
    return result;
}
#endif

DfcVirtualPiccSession* dfc_virtual_picc_session_alloc(DfcCredential* credential) {
    if(!credential) return NULL;

    DfcVirtualPiccSession* session =
        dfc_platform_alloc(sizeof(DfcVirtualPiccSession), DfcAllocSession);
    if(!session) return NULL;
    memset(session, 0, sizeof(DfcVirtualPiccSession));
    session->credential = credential;
    session->emulator = dfc_emulator_alloc(credential);
    if(!session->emulator) {
        dfc_platform_free(session);
        return NULL;
    }
    return session;
}

void dfc_virtual_picc_session_free(DfcVirtualPiccSession* session) {
    if(!session) return;
    discard_prepared_pending_command(session);
    if(session->emulator) {
        dfc_emulator_free(session->emulator);
    }
    dfc_secure_wipe(session, sizeof(*session));
    dfc_platform_free(session);
}

enum {
    PiccFramingOpen,
    PiccFramingApdu,
    PiccFramingNative,
};

static void clear_protocol(DfcVirtualPiccSession* session) {
    session->iso_dep_selected = false;
    session->iso_dep_cid = 0;
    session->iso_dep_max_inf = 0;
    session->expected_pcd_sequence = 0;
    session->picc_sequence = 0;
    clear_transport_storage(session);
    session->iso_file_selected = false;
    session->iso_file_index = 0;
    session->iso_master_file_selected = false;
    session->iso_challenge_given = false;
    session->framing = PiccFramingOpen;
}

DfcVirtualPiccStatus dfc_virtual_picc_reset_protocol(DfcVirtualPiccSession* session) {
    dfc_random_operation_begin();
    if(!session || !session->emulator) return DfcVirtualPiccStatusProtocolError;

    dfc_emulator_reset_activation(session->emulator);
    clear_protocol(session);
    session->iso_dep_halted = false;
    return DfcVirtualPiccStatusOk;
}

static void clear_activation(DfcVirtualPiccSession* session) {
    clear_protocol(session);
    session->activated = false;
    session->random_uid_valid = false;
    memset(session->random_uid, 0, sizeof(session->random_uid));
}

DfcVirtualPiccStatus
    dfc_virtual_picc_advance_time(DfcVirtualPiccSession* session, uint32_t elapsed_milliseconds) {
    dfc_random_operation_begin();
    if(!session || !session->emulator) return DfcVirtualPiccStatusProtocolError;
#if DFC_ENABLE_TRANSACTION_TIMER
    bool timer_expired = false;
    DfcEmulator* emulator = session->emulator;
    if(emulator->transaction_timer_enabled && emulator->transaction_timer_started) {
        uint32_t elapsed = emulator->transaction_timer_elapsed_milliseconds;
        uint32_t limit = emulator->transaction_timer_limit_milliseconds;
        timer_expired = elapsed >= limit || elapsed_milliseconds >= limit - elapsed;
    }
#endif
    dfc_emulator_advance_time(session->emulator, elapsed_milliseconds);
#if DFC_ENABLE_TRANSACTION_TIMER
    if(timer_expired) clear_activation(session);
#endif
    return DfcVirtualPiccStatusOk;
}

DfcVirtualPiccStatus dfc_virtual_picc_field_off(DfcVirtualPiccSession* session) {
    dfc_random_operation_begin();
    if(!session || !session->emulator) return DfcVirtualPiccStatusProtocolError;
    dfc_emulator_reset_activation(session->emulator);
    // The next physical activation generates a new random ID.
    clear_activation(session);
    return DfcVirtualPiccStatusOk;
}

static bool virtual_picc_anticollision(
    const DfcCredential* credential,
    DfcVirtualPiccActivation* activation) {
    if(!credential || !activation) return false;

    uint8_t random_uid_tail[DFC_RANDOM_UID_LEN - 1];
    if(credential->picc_random_id && !dfc_random_fill(random_uid_tail, sizeof(random_uid_tail)))
        return false;

    memset(activation, 0, sizeof(DfcVirtualPiccActivation));
    memcpy(activation->protocol, DfcVirtualPiccProtocol, sizeof(DfcVirtualPiccProtocol));
    activation->protocol_len = sizeof(DfcVirtualPiccProtocol);

    if(credential->picc_random_id) {
        // A fresh identifier per activation. The stored UID stays where it is and
        // is reachable only through GetCardUID under an authenticated session.
        // An EV1 knows only the first octet that newer cards call the legacy one
        // (hardware_genuine_ev1_2k_random_uid.vec).
        const bool legacy = credential->picc_random_id_legacy ||
                            credential->card.generation == DfcGenerationEv1;
        activation->uid[0] = legacy ? DFC_LEGACY_RANDOM_UID_FIRST_BYTE : DFC_RANDOM_UID_FIRST_BYTE;
        memcpy(activation->uid + 1, random_uid_tail, sizeof(random_uid_tail));
        activation->uid_len = DFC_RANDOM_UID_LEN;
    } else {
        memcpy(activation->uid, credential->uid, credential->uid_len);
        activation->uid_len = credential->uid_len;
    }

    size_t ats_len = 0;
    const uint8_t* ats = picc_ats(credential, &ats_len);
    memcpy(activation->ats, ats, ats_len);
    activation->ats_len = ats_len;

    activation->sak = credential->picc_has_sak ? credential->picc_sak : DFC_VIRTUAL_PICC_SAK;
    if(credential->picc_has_atqa) {
        memcpy(activation->atqa, credential->picc_atqa, sizeof(credential->picc_atqa));
    } else {
        memcpy(
            activation->atqa,
            credential->picc_random_id ? DfcVirtualPiccRandomIdAtqa : DfcVirtualPiccAtqa,
            sizeof(DfcVirtualPiccAtqa));
    }
    activation->atqa_len = sizeof(DfcVirtualPiccAtqa);
    memcpy(activation->rf_detail, DfcVirtualPiccRfDetail, sizeof(DfcVirtualPiccRfDetail));
    activation->rf_detail_len = sizeof(DfcVirtualPiccRfDetail);
    return true;
}

bool dfc_virtual_picc_anticollision(
    const DfcCredential* credential,
    DfcVirtualPiccActivation* activation) {
    dfc_random_operation_begin();
    return virtual_picc_anticollision(credential, activation);
}

DfcVirtualPiccStatus dfc_virtual_picc_scan_iso14443a(
    DfcVirtualPiccSession* session,
    DfcVirtualPiccActivation* activation) {
    dfc_random_operation_begin();
    if(!session || !activation) return DfcVirtualPiccStatusProtocolError;
    if(!dfc_credential_uid_is_detectable(session->credential)) {
        return DfcVirtualPiccStatusNoCard;
    }

    if(!virtual_picc_anticollision(session->credential, activation))
        return DfcVirtualPiccStatusProtocolError;
    if(session->credential->picc_random_id) {
        memcpy(session->random_uid, activation->uid, DFC_RANDOM_UID_LEN);
        session->random_uid_valid = true;
    } else {
        session->random_uid_valid = false;
    }
    // A new ISO 14443-3 selection ends any ISO-DEP activation, exactly as
    // DESELECT does; the reader must send RATS again.
    if(session->activated || session->iso_dep_selected) {
        dfc_emulator_reset_activation(session->emulator);
        clear_protocol(session);
    }
    session->activated = true;
    session->iso_dep_halted = false;
    return DfcVirtualPiccStatusOk;
}

static bool iso_dep_cid_matches(
    const DfcVirtualPiccSession* session,
    const uint8_t* frame,
    size_t frame_len) {
    return dfc_iso_dep_cid_matches(session->iso_dep_cid, frame, frame_len);
}

// Largest INF per response block, before optional CID overhead and the card's own
// limit are applied by iso_dep_chunk_limit. Without CID, measured EV3 responses
// use 13-byte pieces at FSDI 0 and 48-byte pieces at FSDI 8.
static uint8_t iso_dep_card_max_inf(const DfcCredential* credential) {
    if(credential->picc_ats_len < 2) return 48;
    return dfc_iso_dep_max_inf((uint8_t)(credential->picc_ats[1] & 0x0F));
}

static size_t iso_dep_chunk_limit(const DfcVirtualPiccSession* session) {
    if(!session->iso_dep_max_inf) return DFC_ISO_DEP_MAX_INF;
    size_t limit = session->pending_response_reader_frame ? session->iso_dep_reader_max_inf :
                                                            session->iso_dep_max_inf;
    // RATS reserves PCB and CRC; a CID-bearing response needs one more byte.
    if(session->pending_response_prefix_len > 1) limit--;
    return limit;
}

/*
 * ISO-DEP block layer: how the card numbers and answers blocks
 * ------------------------------------------------------------
 * Every rule below was measured on genuine EV3 silicon; the captures are in
 * tests/vectors/desfire/v6/hardware/ (the *_iso_dep_block_numbering.vec file
 * covers this whole section). tests/check_iso_dep_block_numbers.py replays every
 * vector against an independent model of the same rules.
 *
 *  1. One card block number per activation. RATS sets it to 0. It lives in
 *     session->picc_sequence and is the number the NEXT block will carry.
 *  2. The card never looks at the reader's block number. A first frame
 *     numbered 1, a repeated number and an out-of-order number are all just
 *     received blocks. session->expected_pcd_sequence is informational only.
 *  3. Every block the card sends toggles its number: each I-block, each R(ACK)
 *     answering a received I-block, and the empty I-block answering an empty
 *     I-block. Retransmissions and R(NAK) replies do not toggle.
 *  4. A repeated request fragment is a new fragment and is appended again.
 *  5. A reader R-block that repeats the card's LAST number (R(ACK) or R(NAK))
 *     gets the last block sent, whatever it was. With the other number, an
 *     R(ACK) continues a response chain (or is ignored if none is pending) and
 *     an R(NAK) is answered with an R(ACK) carrying the last number, which then
 *     is the last block (hardware_physical_ev3_8k_card_number_blocks.vec).
 *  6. Right after RATS the card answers as if its last block were an empty
 *     I-block numbered 1, so A3/B3 return 03 before any command has run.
 *  7. Only DESELECT is answered among S-blocks (and see d), and a second RATS in an
 *     active session is ignored (a new ISO 14443-3 selection starts over).
 *
 * All of them also (hardware_genuine_ev1_2k_iso_dep_blocks.vec and
 * hardware_physical_ev3_8k_iso_dep_blocks.vec):
 *
 *  8. ignore blocks whose fixed bits are wrong, an R- or S-block with anything
 *     behind it, and frames that are longer than they announced;
 *  9. answer PPS as the first block after RATS;
 * 10. are halted by any other frame before RATS, by a RATS they do not like, and
 *     by DESELECT, until the next selection.
 *
 * A genuine EV1 differs:
 *
 *  a. It ignores an I-block that does not carry its own next number.
 *  b. An empty I-block is a command of the wrong length: 6700.
 *  c. Its last block right after RATS is an R(ACK) numbered 1.
 *
 * A genuine EV3 also differs:
 *
 *  d. It answers S(PARAMETERS) right after RATS with the bit rates it offers, and
 *     its number stays. An EV2 has not been measured.
 *
 * Only the functions on the tests/check_virtual_picc_staging.py allow-list may
 * change picc_sequence, so a rule cannot be broken from somewhere unrelated.
 */
static DfcVirtualPiccStatus build_iso_dep_i_block(
    DfcVirtualPiccSession* session,
    const uint8_t* inf,
    size_t inf_len,
    bool more,
    uint8_t* response,
    size_t response_capacity,
    size_t* response_len) {
    if(response_capacity < inf_len + 1) return DfcVirtualPiccStatusBufferTooSmall;
    response[0] =
        (uint8_t)(DFC_ISO_DEP_I_BLOCK | (session->picc_sequence & DFC_ISO_DEP_SEQUENCE_BIT));
    if(more) response[0] |= DFC_ISO_DEP_MORE;
    if(inf_len > 0) {
        memcpy(response + 1, inf, inf_len);
    }
    *response_len = inf_len + 1;
    session->picc_sequence ^= DFC_ISO_DEP_SEQUENCE_BIT;
    return DfcVirtualPiccStatusOk;
}

static DfcVirtualPiccStatus build_iso_dep_r_block(
    uint8_t sequence,
    bool nak,
    bool use_cid,
    uint8_t cid,
    uint8_t* response,
    size_t response_capacity,
    size_t* response_len) {
    size_t block_len = use_cid ? 2 : 1;
    if(response_capacity < block_len) return DfcVirtualPiccStatusBufferTooSmall;
    response[0] = (uint8_t)(DFC_ISO_DEP_R_BLOCK | (sequence & DFC_ISO_DEP_SEQUENCE_BIT));
    if(nak) response[0] |= DFC_ISO_DEP_R_NAK;
    if(use_cid) {
        response[0] |= DFC_ISO_DEP_CID;
        response[1] = cid;
    }
    *response_len = block_len;
    return DfcVirtualPiccStatusOk;
}

// ISO 14443-4 block numbering. The card keeps one block number for the whole
// activation. It starts at zero and toggles each time the card transmits an
// I-block or an R(ACK) that answers a received I-block. It is never derived
// from the reader's block number and never reset between commands, because a
// duplicate or retransmitted reader block is still a received block. R(ACK)
// retransmission requests and R(NAK) replies repeat the current number
// instead of advancing it. This is the only place that advances the number
// for an R(ACK); every I-block advance goes through build_iso_dep_i_block or
// the chained-response writer below. tests/check_iso_dep_block_numbers.py
// replays every vector against an independent model of this rule.
static DfcVirtualPiccStatus build_iso_dep_r_ack_advancing(
    DfcVirtualPiccSession* session,
    bool use_cid,
    uint8_t* response,
    size_t response_capacity,
    size_t* response_len) {
    DfcVirtualPiccStatus status = build_iso_dep_r_block(
        session->picc_sequence,
        false,
        use_cid,
        session->iso_dep_cid,
        response,
        response_capacity,
        response_len);
    if(status == DfcVirtualPiccStatusOk) {
        session->picc_sequence ^= DFC_ISO_DEP_SEQUENCE_BIT;
        // A retransmission request repeats the last block the card sent, and
        // that is this R(ACK), not whatever I-block preceded it.
        memcpy(session->last_picc_block, response, *response_len);
        session->last_picc_block_len = *response_len;
    }
    return status;
}

static DfcVirtualPiccStatus build_iso_dep_empty_i_block(
    DfcVirtualPiccSession* session,
    bool use_cid,
    uint8_t* response,
    size_t response_capacity,
    size_t* response_len) {
    const bool ev1 = session->credential->card.generation == DfcGenerationEv1;
    const size_t header_len = use_cid ? 2 : 1;
    size_t block_len = header_len + (ev1 ? DFC_ISO7816_STATUS_WORD_LENGTH : 0);
    if(response_capacity < block_len) return DfcVirtualPiccStatusBufferTooSmall;
    response[0] =
        (uint8_t)(DFC_ISO_DEP_I_BLOCK | (session->picc_sequence & DFC_ISO_DEP_SEQUENCE_BIT));
    if(use_cid) {
        response[0] |= DFC_ISO_DEP_CID;
        response[1] = session->iso_dep_cid;
    }
    if(ev1) {
        response[header_len] = DFC_ISO7816_SW_WRONG_LENGTH_HI;
        response[header_len + 1] = DFC_ISO7816_SW_WRONG_LENGTH_LO;
    }
    session->picc_sequence ^= DFC_ISO_DEP_SEQUENCE_BIT;
    memcpy(session->last_picc_block, response, block_len);
    session->last_picc_block_len = block_len;
    *response_len = block_len;
    return DfcVirtualPiccStatusOk;
}

// After the last block of a response chain has been copied out, the response
// bytes are no longer needed (a retransmission uses the remembered last block).
// Wipe the transmit buffer that held them instead of leaving file or record data
// behind until the next exchange.
static void retire_finished_response_storage(DfcVirtualPiccSession* session) {
    DfcByteBuf* tx = session->emulator->tx_buffer;
    if(!session->pending_response_staged && tx) {
        dfc_secure_wipe(tx, sizeof(*tx));
        dfc_bytebuf_reset(tx);
    }
    release_iso_response(session);
}

static DfcVirtualPiccStatus write_next_iso_dep_response_block(
    DfcVirtualPiccSession* session,
    uint8_t* response,
    size_t response_capacity,
    size_t* response_len) {
    if(!validate_pending_response(session)) return DfcVirtualPiccStatusProtocolError;
    if(session->pending_response_prefix_len > 0) {
        if(session->pending_response_offset >= session->pending_response_len) {
            if(response_capacity < session->pending_response_prefix_len)
                return DfcVirtualPiccStatusBufferTooSmall;
            memcpy(
                response, session->pending_response_prefix, session->pending_response_prefix_len);
            response[0] = (uint8_t)(DFC_ISO_DEP_I_BLOCK |
                                    (session->picc_sequence & DFC_ISO_DEP_SEQUENCE_BIT) |
                                    (session->pending_response_prefix[0] & DFC_ISO_DEP_CID));
            *response_len = session->pending_response_prefix_len;
            session->pending_response_prefix_len = 0;
            session->picc_sequence ^= DFC_ISO_DEP_SEQUENCE_BIT;
            return DfcVirtualPiccStatusOk;
        }

        size_t remaining = session->pending_response_len - session->pending_response_offset;
        size_t chunk_len =
            remaining > iso_dep_chunk_limit(session) ? iso_dep_chunk_limit(session) : remaining;
        bool more = (session->pending_response_offset + chunk_len) < session->pending_response_len;
        if(response_capacity < session->pending_response_prefix_len + chunk_len)
            return DfcVirtualPiccStatusBufferTooSmall;

        memcpy(response, session->pending_response_prefix, session->pending_response_prefix_len);
        response[0] =
            (uint8_t)(DFC_ISO_DEP_I_BLOCK | (session->picc_sequence & DFC_ISO_DEP_SEQUENCE_BIT) |
                      (session->pending_response_prefix[0] & DFC_ISO_DEP_CID));
        if(more) response[0] |= DFC_ISO_DEP_MORE;
        memcpy(
            response + session->pending_response_prefix_len,
            response_storage(session) + session->pending_response_offset,
            chunk_len);
        *response_len = session->pending_response_prefix_len + chunk_len;
        session->pending_response_offset += chunk_len;
        session->picc_sequence ^= DFC_ISO_DEP_SEQUENCE_BIT;
        if(!more) {
            retire_finished_response_storage(session);
            session->pending_response_len = 0;
            session->pending_response_offset = 0;
            session->pending_response_prefix_len = 0;
        }
        return DfcVirtualPiccStatusOk;
    }

    if(session->pending_response_offset >= session->pending_response_len) {
        return build_iso_dep_i_block(
            session, NULL, 0, false, response, response_capacity, response_len);
    }

    size_t remaining = session->pending_response_len - session->pending_response_offset;
    size_t chunk_len = remaining > iso_dep_chunk_limit(session) ? iso_dep_chunk_limit(session) :
                                                                  remaining;
    bool more = (session->pending_response_offset + chunk_len) < session->pending_response_len;
    DfcVirtualPiccStatus status = build_iso_dep_i_block(
        session,
        response_storage(session) + session->pending_response_offset,
        chunk_len,
        more,
        response,
        response_capacity,
        response_len);
    if(status != DfcVirtualPiccStatusOk) return status;
    session->pending_response_offset += chunk_len;
    if(!more) {
        retire_finished_response_storage(session);
        session->pending_response_len = 0;
        session->pending_response_offset = 0;
    }
    return DfcVirtualPiccStatusOk;
}

static DfcVirtualPiccStatus write_and_remember_iso_dep_response_block(
    DfcVirtualPiccSession* session,
    uint8_t* response,
    size_t response_capacity,
    size_t* response_len) {
    DfcVirtualPiccStatus status =
        write_next_iso_dep_response_block(session, response, response_capacity, response_len);
    if(status == DfcVirtualPiccStatusOk && *response_len <= sizeof(session->last_picc_block)) {
        memcpy(session->last_picc_block, response, *response_len);
        session->last_picc_block_len = *response_len;
    }
    return status;
}

static bool iso_dep_initial_response_is_staged(const DfcVirtualPiccSession* session) {
    return session->pending_command_len > 0 && session->pending_response_len > 0 &&
           session->pending_response_offset != DFC_DIRECT_RESPONSE_PENDING;
}

static bool iso_dep_response_chain_is_pending(const DfcVirtualPiccSession* session) {
    return session->pending_response_len > 0 &&
           session->pending_response_offset != DFC_DIRECT_RESPONSE_PENDING;
}

static DfcVirtualPiccStatus replay_staged_iso_dep_response(
    DfcVirtualPiccSession* session,
    const uint8_t* frame,
    size_t frame_len,
    uint8_t* response,
    size_t response_capacity,
    size_t* response_len) {
    const uint8_t* pending_command = pending_command_data(session);
    if(!pending_command || frame_len != session->pending_command_len ||
       memcmp(frame, pending_command, frame_len) != 0) {
        return DfcVirtualPiccStatusProtocolError;
    }
    DfcVirtualPiccStatus status = write_and_remember_iso_dep_response_block(
        session, response, response_capacity, response_len);
    if(status == DfcVirtualPiccStatusOk) {
        truncate_pending_command(session, 0);
        discard_prepared_pending_command(session);
        session->expected_pcd_sequence = (frame[0] & DFC_ISO_DEP_SEQUENCE_BIT) ^
                                         DFC_ISO_DEP_SEQUENCE_BIT;
    }
    return status;
}

static bool
    standard_iso_files_blocked_by_transaction_mac(DfcCredential* credential, size_t app_index) {
    return dfc_credential_find_transaction_mac_file(credential, app_index) != NULL;
}

static DfcVirtualPiccStatus write_iso_conditions_not_satisfied(const PiccOut* out) {
    return write_sw(
        out,
        PICC_SW(
            DFC_ISO7816_SW_CONDITIONS_NOT_SATISFIED_HI,
            DFC_ISO7816_SW_CONDITIONS_NOT_SATISFIED_LO));
}

static DfcVirtualPiccStatus write_iso_security_status(const PiccOut* out);

static bool parse_iso_append_record_data(
    const uint8_t* command,
    size_t command_len,
    const uint8_t** data,
    size_t* data_len) {
    if(!command || command_len < 5 || !data || !data_len) return false;
    size_t header_len = 5;
    size_t declared_len = command[4];
    if(command[4] == 0) {
        if(command_len < 7) return false;
        header_len = 7;
        declared_len = ((size_t)command[5] << 8) | command[6];
        if(declared_len == 0) return false;
    }
    if(command_len != header_len + declared_len) return false;
    *data = command + header_len;
    *data_len = declared_len;
    return true;
}

// The file in the selected application whose ISO file id ends in `short_id`,
// or NULL. This only looks; it changes nothing.
static DfcFile*
    lookup_iso_file_by_short_id(const DfcVirtualPiccSession* session, uint8_t short_id) {
    if(!session || short_id > 0x1E ||
       session->emulator->selected_application != DfcEmulatorSelectedApplicationApp)
        return NULL;
    for(size_t i = 0; i < session->credential->num_files; i++) {
        DfcFile* file = &session->credential->files[i];
        if(file->app_index == session->emulator->selected_app_index && file->has_iso_file_id &&
           (file->iso_file_id & 0x1F) == short_id)
            return file;
    }
    return NULL;
}

// Looks the file up and, on a hit, makes it the current file. A short file
// identifier selects the file for this and later operations. This holds for
// every command that takes one, including APPEND RECORD, which interprets it
// like READ RECORD. Callers refuse what they must refuse (secure session,
// Transaction MAC application) BEFORE calling this, so a refused caller neither
// learns which identifiers exist nor moves the current file.
static DfcFile* find_iso_file_by_short_id(DfcVirtualPiccSession* session, uint8_t short_id) {
    DfcFile* file = lookup_iso_file_by_short_id(session, short_id);
    if(file) {
        session->iso_file_selected = true;
        session->iso_file_index = (size_t)(file - session->credential->files);
    }
    return file;
}

// The file ISO commands act on when they name none. It must belong to the
// application that is selected now: a file chosen in one application is never
// reachable after another application (or the card level) is selected.
static DfcFile* iso_current_file(const DfcVirtualPiccSession* session) {
    if(!session->iso_file_selected || session->iso_file_index >= session->credential->num_files)
        return NULL;
    if(session->emulator->selected_application != DfcEmulatorSelectedApplicationApp) return NULL;
    DfcFile* file = &session->credential->files[session->iso_file_index];
    return file->app_index == session->emulator->selected_app_index ? file : NULL;
}

// Without an application, a genuine EV1 answers a file command by how it got
// there: 6982 after activation or a native selection, 6A86 once the reader has
// selected the master file with an ISO command.
static DfcVirtualPiccStatus
    write_ev1_no_application(const DfcVirtualPiccSession* session, const PiccOut* out) {
    return write_sw(
        out,
        session->iso_master_file_selected ?
            0x6A86u :
            PICC_SW(DFC_ISO7816_SW_SECURITY_HI, DFC_ISO7816_SW_SECURITY_LO));
}

static DFC_NOINLINE DFC_COLD_TEXT DfcVirtualPiccStatus handle_iso_append_record(
    DfcVirtualPiccSession* session,
    const uint8_t* command,
    size_t command_len,
    const PiccOut* out) {
    const uint8_t* record_data = NULL;
    size_t record_len = 0;
    const bool ev1 = session->credential->card.generation == DfcGenerationEv1;
    if(ev1) {
        // Measured on a genuine EV1: rights first, then the command's own shape,
        // then the kind of file; the first and the last are both 6982.
        if(session->emulator->selected_application != DfcEmulatorSelectedApplicationApp)
            return write_ev1_no_application(session, out);
        const uint8_t named = command[3] >> 3;
        const bool parameters_valid = command[2] == 0 && (command[3] & 0x07) == 0 && named != 0x1F;
        const DfcFile* target = named == 0    ? iso_current_file(session) :
                                named == 0x1F ? NULL :
                                                find_iso_file_by_short_id(session, named);
        if(!target && named != 0x1F) return write_sw(out, 0x6A82u);
        if(target) {
            const bool takes_records = target->type == DFC_FILE_TYPE_LINEAR_RECORD ||
                                       target->type == DFC_FILE_TYPE_CYCLIC_RECORD;
            const bool empty = command_len == 5 && command[4] == 0;
            if((target->comm_settings & DFC_COMM_MAC) != DFC_COMM_PLAIN ||
               !dfc_emulator_file_access_allowed(session->emulator, target, DfcFileAccessWrite) ||
               (parameters_valid && !empty && !takes_records))
                return write_iso_security_status(out);
        }
    }
    if(!parse_iso_append_record_data(command, command_len, &record_data, &record_len)) {
        return write_sw(
            out, PICC_SW(DFC_ISO7816_SW_WRONG_LENGTH_HI, DFC_ISO7816_SW_WRONG_LENGTH_LO));
    }
    if(command[2] != 0 || (command[3] & 0x07) != 0 || (command[3] >> 3) == 0x1F) {
        return write_sw(
            out, PICC_SW(DFC_ISO7816_SW_WRONG_PARAMETERS_HI, DFC_ISO7816_SW_WRONG_PARAMETERS_LO));
    }
    if(out->capacity < DFC_ISO7816_STATUS_WORD_LENGTH) return DfcVirtualPiccStatusBufferTooSmall;
    if(session->emulator->selected_application != DfcEmulatorSelectedApplicationApp)
        return write_iso_conditions_not_satisfied(out);

    // Same order as READ BINARY and READ RECORD: refuse first, look up second.
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    if(session->emulator->ev2_session_active) return write_iso_security_status(out);
#endif
    if(standard_iso_files_blocked_by_transaction_mac(
           session->credential, session->emulator->selected_app_index)) {
        // What was written before is lost (hardware_physical_ev3_8k_pm3_iso_tmac.vec).
        (void)dfc_emulator_abort_transaction(session->emulator);
        return write_iso_conditions_not_satisfied(out);
    }

    uint8_t short_id = command[3] >> 3;
    DfcFile* file = NULL;
    if(short_id != 0) {
        file = find_iso_file_by_short_id(session, short_id);
        if(!file) {
            return write_sw(
                out, PICC_SW(DFC_ISO7816_SW_NOT_FOUND_HI, DFC_ISO7816_SW_NOT_FOUND_LO));
        }
    } else {
        file = iso_current_file(session);
    }
    if(!file || file->app_index != session->emulator->selected_app_index ||
       (file->type != DFC_FILE_TYPE_LINEAR_RECORD && file->type != DFC_FILE_TYPE_CYCLIC_RECORD)) {
        return write_iso_conditions_not_satisfied(out);
    }
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    if(session->emulator->ev2_session_active) return write_iso_security_status(out);
#endif
    if((file->comm_settings & DFC_COMM_MAC) != DFC_COMM_PLAIN ||
       !dfc_emulator_file_access_allowed(session->emulator, file, DfcFileAccessWrite)) {
        return write_iso_security_status(out);
    }
    if(record_len > file->state.record.size) {
        return write_iso_conditions_not_satisfied(out);
    }

#if DFC_ENABLE_TRANSACTIONAL_DATA_FILES
    uint8_t operation = dfc_emulator_command_transaction_record_operation(session->emulator, file);
    if(operation == RecordTransactionClear || operation == RecordTransactionUpdate) {
        // Refused, and what was pending is taken back
        // (hardware_physical_ev3_8k_pm3_iso_ordinary.vec).
        (void)dfc_emulator_abort_transaction(session->emulator);
        return write_iso_security_status(out);
    }
#endif

    // The append lands on the record that a native WriteRecord has staged in this file, if
    // there is one, and everything waiting in the application is published with it
    // (hardware_genuine_ev1_2k_iso_writes.vec, hardware_physical_ev2_4k_iso_writes.vec;
    // hardware_physical_ev3_2k_iso_write_transaction.vec shows the same for one file).
    bool joins_staged_record = false;
#if DFC_ENABLE_TRANSACTIONAL_DATA_FILES
    joins_staged_record = operation == RecordTransactionWrite && file->state.record.count > 0;
#endif

    size_t capacity = dfc_emulator_record_usable_capacity(file);
    if(capacity == 0 || (!joins_staged_record && file->type == DFC_FILE_TYPE_LINEAR_RECORD &&
                         file->state.record.count >= capacity)) {
        return write_iso_conditions_not_satisfied(out);
    }
    if(file->state.record.size > SIZE_MAX / capacity ||
       capacity * (size_t)file->state.record.size > file->data_len) {
        return write_sw(
            out, PICC_SW(DFC_ISO7816_SW_MEMORY_FAILURE_HI, DFC_ISO7816_SW_MEMORY_FAILURE_LO));
    }
    uint8_t* data = dfc_file_data(session->credential, file);
    if(!data) {
        return write_sw(
            out, PICC_SW(DFC_ISO7816_SW_MEMORY_FAILURE_HI, DFC_ISO7816_SW_MEMORY_FAILURE_LO));
    }

    size_t record_index = file->state.record.count;
    if(joins_staged_record) {
        record_index--;
    } else if(file->type == DFC_FILE_TYPE_CYCLIC_RECORD && record_index >= capacity) {
        size_t retained_len = (capacity - 1) * (size_t)file->state.record.size;
        if(retained_len) memmove(data, data + file->state.record.size, retained_len);
        record_index = capacity - 1;
        file->state.record.count = (uint32_t)capacity;
    } else {
        file->state.record.count++;
    }
    if(!joins_staged_record)
        memset(data + record_index * file->state.record.size, 0, file->state.record.size);
    memcpy(data + record_index * file->state.record.size, record_data, record_len);
    file->transaction_pending = true;
    dfc_emulator_publish_transaction(session->emulator);
    return write_sw(out, PICC_SW(DFC_ISO7816_SW_OK_HI, DFC_ISO7816_SW_OK_LO));
}

// Measured on a genuine EV3 (hardware_physical_ev3_2k_iso_write_transaction.vec and
// hardware_physical_ev3_2k_iso_update_binary_transaction.vec): an ISO READ RECORD or an ISO
// UPDATE BINARY that fails (6985) discards the native transaction that was waiting for
// CommitTransaction, as a failing native command does. A failure answer is exactly the two
// status-word bytes; a success carries 9000 (after any data), so only a bare non-9000 answer
// counts as a failure. A failing READ BINARY is not covered.
static DfcVirtualPiccStatus abort_transaction_after_failed_iso_data_command(
    DfcVirtualPiccSession* session,
    DfcVirtualPiccStatus status,
    const uint8_t* response,
    const size_t* response_len) {
    if(status == DfcVirtualPiccStatusOk && *response_len == 2 &&
       !(response[0] == 0x90 && response[1] == 0x00)) {
        (void)dfc_emulator_abort_transaction(session->emulator);
    }
    return status;
}

// The later cards lose the login over any failing file command
// (hardware_physical_ev3_8k_iso_authentication.vec, hardware_physical_ev3_8k_iso_in_sessions.vec).
static void end_login_after_failed_iso_file_command(
    DfcVirtualPiccSession* session,
    DfcVirtualPiccStatus status,
    const uint8_t* response,
    const size_t* response_len) {
    if(session->credential->card.generation != DfcGenerationEv1 &&
       status == DfcVirtualPiccStatusOk && *response_len >= 2 &&
       response[*response_len - 2] != DFC_ISO7816_SW_OK_HI)
        dfc_emulator_clear_active_authentication(session->emulator);
}

static DfcVirtualPiccStatus
    select_iso_master_file(DfcVirtualPiccSession* session, const PiccOut* out) {
    dfc_emulator_select_application(session->emulator, DfcEmulatorSelectedApplicationPicc, 0);
#if DFC_ENABLE_VIRTUAL_CARD
    forget_selection(session->emulator);
#endif
    session->iso_file_selected = false;
    session->iso_master_file_selected = true;
    return write_sw(out, PICC_SW(DFC_ISO7816_SW_OK_HI, DFC_ISO7816_SW_OK_LO));
}

static DFC_NOINLINE DFC_COLD_TEXT DfcVirtualPiccStatus handle_iso_select(
    DfcVirtualPiccSession* session,
    const uint8_t* command,
    size_t command_len,
    const PiccOut* out) {
    if(out->capacity < DFC_ISO7816_STATUS_WORD_LENGTH) return DfcVirtualPiccStatusBufferTooSmall;
    uint8_t p1 = command[2];
    // Measured: only P2 00 (no data requested) and 0C are accepted; the FCP and
    // FMD options (04, 08) are refused with 6A86.
    if(command[3] != 0x00 && command[3] != 0x0C) {
        return write_sw(
            out, PICC_SW(DFC_ISO7816_SW_WRONG_PARAMETERS_HI, DFC_ISO7816_SW_WRONG_PARAMETERS_LO));
    }
    const bool ev1 = session->credential->card.generation == DfcGenerationEv1;
    if(p1 > (ev1 ? 0x07 : DFC_ISO7816_SELECT_BY_DF_NAME)) return write_sw(out, 0x6A86u);
    size_t lc = (command_len > 4) ? command[4] : 0;
    size_t data_offset = 5;
    bool extended_length = false;
    if(command_len >= 7 && command[4] == 0) {
        extended_length = true;
        lc = ((size_t)command[5] << 8) | command[6];
        data_offset = 7;
    }
    size_t body_len = command_len >= data_offset ? command_len - data_offset : 0;
    if(extended_length && body_len != lc && body_len != lc + 2) {
        return write_sw(
            out, PICC_SW(DFC_ISO7816_SW_WRONG_LENGTH_HI, DFC_ISO7816_SW_WRONG_LENGTH_LO));
    }
    const uint8_t* data = (lc > 0 && body_len >= lc) ? &command[data_offset] : NULL;

    {
        // Measured on a genuine EV1 (hardware_genuine_ev1_2k_iso_commands.vec), EV2 and
        // EV3. They are particular about the data each way of selecting takes: none
        // or two octets for a file identifier (none means the master file), two
        // for a child DF or EF, none for the parent. Anything else is 6A87.
        bool by_identifier = p1 <= DFC_ISO7816_SELECT_CHILD_EF;
        bool consistent = by_identifier ? (data && lc == 2) ||
                                              (p1 == DFC_ISO7816_SELECT_BY_FILE_ID && lc == 0) :
                          p1 == DFC_ISO7816_SELECT_PARENT     ? lc == 0 :
                          p1 == DFC_ISO7816_SELECT_BY_DF_NAME ? data != NULL :
                                                                false;
        if(p1 == DFC_ISO7816_SELECT_BY_DF_NAME && lc == 0 && command_len > 5)
            return write_sw(out, 0x6700u);
        if(!consistent) return write_sw(out, 0x6A87u);
        if(lc == 0) {
            // The parent of an application is the master file, which has none.
            if(p1 == DFC_ISO7816_SELECT_PARENT &&
               session->emulator->selected_application != DfcEmulatorSelectedApplicationApp)
                return write_sw(out, 0x6A82u);
            return select_iso_master_file(session, out);
        }
    }

    // Measured on a genuine EV1 (hardware_genuine_ev1_2k_iso_names.vec): applications
    // are only found from the card level, and only when they may be listed. A
    // SELECT that finds nothing leaves the login and the selection alone.
    const bool in_application = session->emulator->selected_application ==
                                DfcEmulatorSelectedApplicationApp;
    const bool applications_visible =
        !ev1 ||
        (!in_application &&
         ((session->credential->picc_key_settings_1 & DFC_KS1_FREE_DIRECTORY_ACCESS) != 0 ||
          dfc_emulator_command_is_authenticated_as_master(session->emulator)));

    if(p1 == DFC_ISO7816_SELECT_BY_DF_NAME) {
        for(size_t i = 0; applications_visible && i < session->credential->num_apps; i++) {
            DfcApplication* app = &session->credential->apps[i];
            if(app->iso_aid_len > 0 && lc == app->iso_aid_len &&
               memcmp(data, app->iso_aid, lc) == 0) {
                dfc_emulator_select_application(
                    session->emulator, DfcEmulatorSelectedApplicationApp, i);
                session->iso_file_selected = false;
                return write_sw(out, PICC_SW(DFC_ISO7816_SW_OK_HI, DFC_ISO7816_SW_OK_LO));
            }
        }

        if(!(ev1 && in_application) && lc == sizeof(DFC_ISO_AID) &&
           memcmp(data, DFC_ISO_AID, lc) == 0) {
            return select_iso_master_file(session, out);
        }
    }

    if((p1 == DFC_ISO7816_SELECT_BY_FILE_ID || p1 == DFC_ISO7816_SELECT_CHILD_DF) &&
       lc == DFC_ISO7816_STATUS_WORD_LENGTH) {
        uint16_t file_id = (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
        if(file_id == DFC_ISO7816_MASTER_FILE_ID && p1 == DFC_ISO7816_SELECT_BY_FILE_ID) {
            return select_iso_master_file(session, out);
        }
        for(size_t i = 0; applications_visible && i < session->credential->num_apps; i++) {
            DfcApplication* app = &session->credential->apps[i];
            // From within an application an EV2 finds only that application itself, and an
            // EV1 and an EV3 find none (hardware_physical_ev3_8k_names_and_ids.vec).
            if(in_application && (session->credential->card.generation != DfcGenerationEv2 ||
                                  i != session->emulator->selected_app_index))
                continue;
            if(app->has_iso_file_id && app->iso_file_id == file_id) {
                dfc_emulator_select_application(
                    session->emulator, DfcEmulatorSelectedApplicationApp, i);
                session->iso_file_selected = false;
                return write_sw(out, PICC_SW(DFC_ISO7816_SW_OK_HI, DFC_ISO7816_SW_OK_LO));
            }
        }
    }

    if((p1 == DFC_ISO7816_SELECT_BY_FILE_ID || p1 == DFC_ISO7816_SELECT_CHILD_EF) &&
       lc == DFC_ISO7816_STATUS_WORD_LENGTH &&
       session->emulator->selected_application == DfcEmulatorSelectedApplicationApp) {
        uint16_t file_id = (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
        for(size_t i = 0; i < session->credential->num_files; i++) {
            DfcFile* file = &session->credential->files[i];
            if(file->app_index == session->emulator->selected_app_index && file->has_iso_file_id &&
               file->iso_file_id == file_id) {
                session->iso_file_selected = true;
                session->iso_file_index = i;
                return write_sw(out, PICC_SW(DFC_ISO7816_SW_OK_HI, DFC_ISO7816_SW_OK_LO));
            }
        }
    }

    if(!ev1 && p1 == DFC_ISO7816_SELECT_BY_DF_NAME) {
#if DFC_ENABLE_VIRTUAL_CARD
        // An EV3 does so only while it waits to be selected
        // (hardware_physical_ev3_8k_pm3_both_fixed_selection.vec).
        if((session->credential->card.generation == DfcGenerationEv2 ||
            dfc_emulator_waits_for_selection(session->emulator)) &&
           command[3] == 0 && body_len > lc)
            return answer_as_unknown_virtual_card(session, out);
#endif
        // An EV3 falls back to the card level.
        dfc_emulator_select_application(session->emulator, DfcEmulatorSelectedApplicationPicc, 0);
        session->iso_file_selected = false;
    } else if(!ev1) {
        dfc_emulator_reset_session(session->emulator);
    }
    return write_sw(out, PICC_SW(DFC_ISO7816_SW_NOT_FOUND_HI, DFC_ISO7816_SW_NOT_FOUND_LO));
}

static DfcVirtualPiccStatus write_iso_security_status(const PiccOut* out) {
    return write_sw(out, PICC_SW(DFC_ISO7816_SW_SECURITY_HI, DFC_ISO7816_SW_SECURITY_LO));
}

static bool
    iso_file_read_comm(DfcVirtualPiccSession* session, const DfcFile* file, uint8_t* comm) {
    if(!dfc_emulator_file_access_allowed(session->emulator, file, DfcFileAccessRead)) return false;
    if(!dfc_emulator_native_authentication_active(session->emulator) &&
       dfc_emulator_file_access_is_free(file, DfcFileAccessRead)) {
        *comm = DFC_COMM_PLAIN;
        return true;
    }
    *comm = dfc_emulator_file_effective_comm_settings(
        session->emulator, file, DfcFileAccessRead, file->comm_settings);
    if(session->emulator->secure_messaging &&
       session->emulator->secure_messaging->cipher != DFC_CMD_AUTHENTICATE_LEGACY &&
       *comm != DFC_COMM_ENCIPHERED)
        *comm = DFC_COMM_MAC;
    return *comm != DFC_COMM_ENCIPHERED &&
           (*comm != DFC_COMM_MAC || dfc_emulator_native_authentication_active(session->emulator));
}

static size_t iso_file_mac_len(const DfcSecureMessaging* sm) {
    return sm->cipher == DFC_CMD_AUTHENTICATE_LEGACY ? DFC_SM_LEGACY_MAC_LENGTH :
                                                       DFC_WIRE_MAC_LENGTH;
}

static bool iso_file_read_fits(
    const DfcVirtualPiccSession* session,
    uint8_t comm,
    size_t data_len,
    size_t response_capacity) {
    size_t mac_len = comm == DFC_COMM_MAC ? iso_file_mac_len(session->emulator->secure_messaging) :
                                            0;
    return response_capacity >= DFC_ISO7816_STATUS_WORD_LENGTH + mac_len &&
           data_len <= response_capacity - DFC_ISO7816_STATUS_WORD_LENGTH - mac_len;
}

static bool iso_file_read_length(
    const DfcVirtualPiccSession* session,
    uint8_t comm,
    size_t le,
    size_t available,
    size_t* data_len) {
    if(le == 0) {
        *data_len = available;
        return true;
    }
    size_t requested = le;
    if(comm == DFC_COMM_MAC) {
        size_t mac_len = iso_file_mac_len(session->emulator->secure_messaging);
        if(requested == mac_len && session->credential->card.generation == DfcGenerationEv1) {
            *data_len = available;
            return true;
        }
        if(requested <= mac_len) return false;
        requested -= mac_len;
    }
    *data_len = DFC_MIN(requested, available);
    return true;
}

static DfcVirtualPiccStatus write_iso_file_read_response(
    DfcVirtualPiccSession* session,
    uint8_t comm,
    const uint8_t* data,
    size_t data_len,
    uint16_t status_word,
    const PiccOut* out) {
    if(data_len && !data) {
        return write_sw(
            out, PICC_SW(DFC_ISO7816_SW_NO_DIAGNOSTIC_HI, DFC_ISO7816_SW_NO_DIAGNOSTIC_LO));
    }
    uint8_t status_hi = (uint8_t)(status_word >> 8);
    uint8_t status_lo = (uint8_t)status_word;
    size_t mac_len = comm == DFC_COMM_MAC ? iso_file_mac_len(session->emulator->secure_messaging) :
                                            0;
    size_t payload_len = data_len;
    if(comm == DFC_COMM_MAC) {
        if(data_len) memcpy(out->data, data, data_len);
        // The response MAC authenticates SW2, including warning statuses.
        payload_len = session->emulator->secure_messaging->cipher == DFC_CMD_AUTHENTICATE_LEGACY ?
                          dfc_secure_messaging_generate_d40_response_mac(
                              session->emulator->secure_messaging,
                              data,
                              data_len,
                              out->data,
                              out->capacity - DFC_ISO7816_STATUS_WORD_LENGTH) :
                          dfc_secure_messaging_generate_ev1_response_in_place(
                              session->emulator->secure_messaging,
                              status_lo,
                              out->data,
                              data_len,
                              out->capacity - DFC_ISO7816_STATUS_WORD_LENGTH);
        if(payload_len != data_len + mac_len) {
            dfc_emulator_reset_session(session->emulator);
            return write_sw(
                out, PICC_SW(DFC_ISO7816_SW_NO_DIAGNOSTIC_HI, DFC_ISO7816_SW_NO_DIAGNOSTIC_LO));
        }
    } else if(data_len) {
        memcpy(out->data, data, data_len);
    }
    out->data[payload_len] = status_hi;
    out->data[payload_len + 1] = status_lo;
    *out->len = payload_len + DFC_ISO7816_STATUS_WORD_LENGTH;
    return DfcVirtualPiccStatusOk;
}

// READ/UPDATE BINARY offset: P1||P2, or P2 alone when P1 carries a short file
// identifier.
static size_t iso_file_offset(const uint8_t* command) {
    if(command[2] & 0x80) return command[3];
    return ((size_t)command[2] << 8) | command[3];
}

// Header and Le included, in one block or several. ISO file commands may be longer.
#define EV1_MAX_WRAPPED_COMMAND (DFC_EV1_MAX_WRAPPED_DATA + 6u)

// The checks a genuine EV1 makes before it looks at a file's contents, in its
// order (hardware_genuine_ev1_2k_iso_commands.vec and _iso_writes.vec). Returns
// true with the status word when it refuses the command.
static bool ev1_refuses_iso_file_command(
    DfcVirtualPiccSession* session,
    const DfcFile* file,
    const uint8_t* command,
    size_t command_len,
    uint8_t* high,
    uint8_t* low) {
    const bool update = command[1] == DFC_ISO7816_INS_UPDATE_BINARY;
    const bool record = command[1] == DFC_ISO7816_INS_READ_RECORD;
    const bool record_file = file->type == DFC_FILE_TYPE_LINEAR_RECORD ||
                             file->type == DFC_FILE_TYPE_CYCLIC_RECORD;
    const size_t body_len = command_len > 5 ? command_len - 5 : 0;
    const size_t lc = command_len > 4 ? command[4] : 0;
    *high = DFC_ISO7816_SW_WRONG_LENGTH_HI;
    *low = DFC_ISO7816_SW_WRONG_LENGTH_LO;
    if(update) {
        if(body_len < lc) return true;
        bool allowed =
            (file->comm_settings & DFC_COMM_MAC) == DFC_COMM_PLAIN &&
            dfc_emulator_file_access_allowed(session->emulator, file, DfcFileAccessWrite);
        if(allowed && lc == 0) return true;
        if(allowed && !record_file) return body_len != lc;
    } else {
        uint8_t comm = DFC_COMM_PLAIN;
        if(iso_file_read_comm(session, file, &comm)) {
            if(record && !record_file) {
                // The card fails and loses the file, whatever P1, P2 and Le are
                // (hardware_genuine_ev1_2k_read_record_on_data_file.vec).
                (void)dfc_emulator_delete_file(session->emulator, file->number);
                *high = DFC_ISO7816_SW_NO_DIAGNOSTIC_HI;
                *low = DFC_ISO7816_SW_NO_DIAGNOSTIC_LO;
                return true;
            }
            if(command_len < 5) return true;
            if(record == record_file) return false;
        }
    }
    *high = DFC_ISO7816_SW_SECURITY_HI;
    *low = DFC_ISO7816_SW_SECURITY_LO;
    return true;
}

// 6985, but 6700 on an EV2 (hardware_physical_ev2_4k_iso_read_end.vec and _iso_writes.vec).
static DfcVirtualPiccStatus
    write_past_the_end(const DfcVirtualPiccSession* session, const PiccOut* out) {
    const bool ev2 = session->credential->card.generation == DfcGenerationEv2;
    return write_sw(
        out,
        ev2 ? PICC_SW(DFC_ISO7816_SW_WRONG_LENGTH_HI, DFC_ISO7816_SW_WRONG_LENGTH_LO) :
              PICC_SW(
                  DFC_ISO7816_SW_CONDITIONS_NOT_SATISFIED_HI,
                  DFC_ISO7816_SW_CONDITIONS_NOT_SATISFIED_LO));
}

static DFC_NOINLINE DFC_COLD_TEXT DfcVirtualPiccStatus handle_iso_file_command(
    DfcVirtualPiccSession* session,
    const uint8_t* command,
    size_t command_len,
    const PiccOut* out) {
    // Refusals that do not depend on which file is named come first. A refused
    // caller then learns nothing about which short identifiers exist, and the
    // current file does not move.
    if(session->emulator->selected_application == DfcEmulatorSelectedApplicationApp &&
       standard_iso_files_blocked_by_transaction_mac(
           session->credential, session->emulator->selected_app_index)) {
        return write_iso_conditions_not_satisfied(out);
    }
    const bool ev1 = session->credential->card.generation == DfcGenerationEv1;
    if(ev1 && session->emulator->selected_application != DfcEmulatorSelectedApplicationApp)
        return write_ev1_no_application(session, out);
    // The later cards check these lengths before they look for the file
    // (hardware_physical_ev2_4k_iso_writes.vec, hardware_physical_ev3_8k_iso_commands.vec).
    if(!ev1 && command[1] != DFC_ISO7816_INS_READ_BINARY &&
       (command_len < 5 || (command[1] == DFC_ISO7816_INS_UPDATE_BINARY &&
                            (command[4] == 0 || command_len != (size_t)5 + command[4]))))
        return write_sw(
            out, PICC_SW(DFC_ISO7816_SW_WRONG_LENGTH_HI, DFC_ISO7816_SW_WRONG_LENGTH_LO));
    // A short file identifier names the file in P1 (READ/UPDATE BINARY, bit 8
    // set) or P2 (READ RECORD, bits 8-4). All ones is reserved, zero means the
    // current file, and a hit selects the file before anything else is
    // checked. Without a current file the card answers 6985 (measured).
    const bool record_command = command[1] == DFC_ISO7816_INS_READ_RECORD;
    uint8_t short_id = 0;
    bool names_file = false;
    if(command_len >= 4) {
        if(record_command)
            short_id = (uint8_t)(command[3] >> 3);
        else if(command[2] & 0x80)
            short_id = (uint8_t)(command[2] & 0x1F);
        // The two bits between are refused. An EV1 takes P1 80 as the short identifier 0,
        // which a file with the identifier 3F00 has.
        names_file = short_id != 0 || (ev1 && !record_command && (command[2] & 0x80));
    }
    if(command_len >= 4 && !record_command && (command[2] & 0x80) && (command[2] & 0x60))
        short_id = 0x1F;
    if(short_id == 0x1F) {
        return write_sw(
            out, PICC_SW(DFC_ISO7816_SW_WRONG_PARAMETERS_HI, DFC_ISO7816_SW_WRONG_PARAMETERS_LO));
    }
    if(names_file) {
        if(!find_iso_file_by_short_id(session, short_id)) {
            return write_sw(
                out, PICC_SW(DFC_ISO7816_SW_NOT_FOUND_HI, DFC_ISO7816_SW_NOT_FOUND_LO));
        }
    }
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    // Only a file that is not there comes before this.
    if(session->emulator->ev2_session_active) return write_iso_security_status(out);
#endif
    DfcFile* file = iso_current_file(session);
    if(!file) {
        if(ev1) return write_sw(out, 0x6A82u);
        return write_iso_conditions_not_satisfied(out);
    }
    if(standard_iso_files_blocked_by_transaction_mac(session->credential, file->app_index))
        return write_iso_conditions_not_satisfied(out);
    if(ev1) {
        uint8_t high = 0, low = 0;
        if(ev1_refuses_iso_file_command(session, file, command, command_len, &high, &low))
            return write_sw(out, PICC_SW(high, low));
    }
    if(!ev1 && record_command) {
        // Checked before the file type (hardware_physical_ev3_8k_iso_commands.vec).
        const uint8_t mode = command[3] & 0x07;
        if((mode != 4 && mode != 5) || command[2] == 0xFF)
            return write_sw(
                out,
                PICC_SW(DFC_ISO7816_SW_WRONG_PARAMETERS_HI, DFC_ISO7816_SW_WRONG_PARAMETERS_LO));
    }
    uint8_t* data = dfc_file_data(session->credential, file);
    // What a READ sees. A write that is still waiting for CommitTransaction must
    // stay invisible to reads (native reads already hide it), so while a
    // transaction is open reads use the committed image and the committed record
    // count. Writes keep using `data`. A file created inside the open
    // transaction has no committed contents yet and cannot be read.
    const uint8_t* read_view = data;
    size_t committed_record_count = file->state.record.count;
#if DFC_ENABLE_TRANSACTIONAL_DATA_FILES
    if(session->emulator->transaction_snapshot_active &&
       session->emulator->transaction_snapshot_app_index ==
           session->emulator->selected_app_index) {
        size_t file_index = (size_t)(file - session->credential->files);
        bool created_in_transaction = false;
        read_view = dfc_emulator_transaction_snapshot_committed_data(
            session->emulator, file_index, &created_in_transaction);
        if(created_in_transaction) return write_iso_conditions_not_satisfied(out);
        if(file->type == DFC_FILE_TYPE_LINEAR_RECORD || file->type == DFC_FILE_TYPE_CYCLIC_RECORD)
            committed_record_count = dfc_emulator_transaction_snapshot_committed_record_count(
                session->emulator, file_index);
    }
#endif
    if(command[1] == DFC_ISO7816_INS_READ_BINARY &&
       (file->type == DFC_FILE_TYPE_STANDARD_DATA || file->type == DFC_FILE_TYPE_BACKUP_DATA)) {
        uint8_t comm = DFC_COMM_PLAIN;
        if(!iso_file_read_comm(session, file, &comm)) return write_iso_security_status(out);
        size_t le;
        if(command_len < 5) {
            return write_sw(out, PICC_SW(DFC_ISO7816_SW_WRONG_LE_HI, DFC_ISO7816_SW_WRONG_LE_LO));
        } else if(command_len == 5) {
            le = command[4];
        } else if(command_len == 7 && command[4] == 0) {
            le = ((size_t)command[5] << 8) | command[6];
            if(le == 0) le = 65536;
        } else {
            return write_sw(
                out,
                PICC_SW(DFC_ISO7816_SW_WRONG_PARAMETERS_HI, DFC_ISO7816_SW_WRONG_PARAMETERS_LO));
        }
        size_t offset = iso_file_offset(command);
        // An offset at or past the end, with or without an explicit Le.
        if(offset > file->data_len || (offset == file->data_len && file->data_len > 0)) {
#if DFC_ENABLE_SDM
            // The next read is a new one and counts.
            dfc_emulator_retire_sdm_read_cache(session->emulator);
#endif
            return write_past_the_end(session, out);
        }
        size_t available = file->data_len - offset;
        if(ev1) {
            // Measured: a read may ask for too much only from the start of the
            // file. The short Le 00 means 256 octets and always fits.
            if(offset > 0 && le > available) return write_iso_conditions_not_satisfied(out);
        }
        if(command_len == 5 && le == 0) available = DFC_MIN(available, (size_t)256);
        size_t requested;
        if(!iso_file_read_length(session, comm, le, available, &requested)) {
            return write_sw(out, PICC_SW(DFC_ISO7816_SW_WRONG_LE_HI, DFC_ISO7816_SW_WRONG_LE_LO));
        }
        if(!iso_file_read_fits(session, comm, requested, out->capacity))
            return DfcVirtualPiccStatusBufferTooSmall;
#if DFC_ENABLE_SDM
        if(dfc_file_sdm_flag_is_set(file, DfcSdmFlagEnabled)) {
            if(dfc_emulator_sdm_reads_are_used_up(session->emulator, file))
                return write_iso_security_status(out);
            DfcSdmRenderStatus render_status = dfc_emulator_render_sdm_read_status(
                session->emulator, file, DfcSdmReadFamilyIso7816);
            if(render_status == DfcSdmRenderNoResources) return DfcVirtualPiccStatusProtocolError;
            if(render_status != DfcSdmRenderOk) {
                return write_sw(
                    out,
                    PICC_SW(
                        DFC_ISO7816_SW_WRONG_PARAMETERS_HI, DFC_ISO7816_SW_WRONG_PARAMETERS_LO));
            }
            read_view = session->emulator->sdm_read_cache;
        }
#endif
        return write_iso_file_read_response(
            session,
            comm,
            read_view ? read_view + offset : NULL,
            requested,
            PICC_SW(DFC_ISO7816_SW_OK_HI, DFC_ISO7816_SW_OK_LO),
            out);
    }

    if(command[1] == DFC_ISO7816_INS_UPDATE_BINARY && command_len >= 5 &&
       (file->type == DFC_FILE_TYPE_STANDARD_DATA || file->type == DFC_FILE_TYPE_BACKUP_DATA)) {
        if(!dfc_emulator_file_access_allowed(session->emulator, file, DfcFileAccessWrite) ||
           (file->comm_settings & DFC_COMM_MAC) != DFC_COMM_PLAIN) {
            return write_iso_security_status(out);
        }
        size_t offset = iso_file_offset(command);
        size_t write_len = command[4];
        if(offset > file->data_len || write_len > file->data_len - offset)
            return write_past_the_end(session, out);
        if(out->capacity < DFC_ISO7816_STATUS_WORD_LENGTH)
            return DfcVirtualPiccStatusBufferTooSmall;
        if(write_len > 0 && !data) {
            return write_sw(
                out,
                PICC_SW(DFC_ISO7816_SW_WRONG_PARAMETERS_HI, DFC_ISO7816_SW_WRONG_PARAMETERS_LO));
        }
        if(write_len > 0) memcpy(data + offset, command + 5, write_len);
        dfc_emulator_publish_transaction(session->emulator);
        return write_sw(out, PICC_SW(DFC_ISO7816_SW_OK_HI, DFC_ISO7816_SW_OK_LO));
    }

    if(command[1] == DFC_ISO7816_INS_READ_RECORD &&
       (file->type == DFC_FILE_TYPE_LINEAR_RECORD || file->type == DFC_FILE_TYPE_CYCLIC_RECORD)) {
        uint8_t comm = DFC_COMM_PLAIN;
        if(!iso_file_read_comm(session, file, &comm)) return write_iso_security_status(out);
        if(!dfc_emulator_records_are_stored(file)) {
            // The stored bytes do not cover the declared records: never index them.
            return write_sw(
                out, PICC_SW(DFC_ISO7816_SW_MEMORY_FAILURE_HI, DFC_ISO7816_SW_MEMORY_FAILURE_LO));
        }
        // P2 bits 2-0 pick one record (100b) or P1 through the last (101b);
        // any other value is rejected (measured).
        uint8_t read_mode = (uint8_t)(command[3] & 0x07);
        if(ev1 && command_len == 7 && command[4] == 0) {
            // The two extended forms tried: a Le of 5 octets and the open one.
            const bool open = command[5] == 0 && command[6] == 0;
            return write_sw(
                out,
                PICC_SW(open ? DFC_ISO7816_SW_WRONG_LE_HI : DFC_ISO7816_SW_WRONG_LENGTH_HI, 0));
        }
        size_t asked = command[4];
        if(!ev1 && command_len == 7 && asked == 0)
            asked = ((size_t)command[5] << 8) | command[6];
        else if(command_len != 5)
            read_mode = 0;
        if(read_mode != 4 && read_mode != 5) {
            return write_sw(
                out,
                PICC_SW(DFC_ISO7816_SW_WRONG_PARAMETERS_HI, DFC_ISO7816_SW_WRONG_PARAMETERS_LO));
        }
        const size_t record_count = committed_record_count;
        const size_t record_size = file->state.record.size;
        const bool cyclic = file->type == DFC_FILE_TYPE_CYCLIC_RECORD;
        // Record 0 is the last written. Linear files number oldest first; cyclic
        // files number newest first. Stored order is oldest first.
        size_t first_number = command[2];
        if(first_number == 0) first_number = cyclic ? 1 : record_count;
        // Measured: an absent record, or any record of an empty file, is 6985.
        if(record_count == 0 || (!ev1 && first_number > record_count)) {
            return write_iso_conditions_not_satisfied(out);
        }
        // Reading "through the last" always returns the oldest of the records first.
        size_t records = 1;
        if(read_mode == 5) records = cyclic ? first_number : record_count - first_number + 1;
        // On an EV1, for linear and cyclic files alike, P1 counts back from the newest
        // record, which is 0, and "through the last" returns the newest P1 records (all
        // of them for 0).
        size_t ev1_index = 0;
        if(ev1) {
            // A short Le is refused even for records that do not exist, but not
            // when all records are asked for.
            size_t wanted = (read_mode == 5 ? command[2] : 1u) * record_size;
            if(command[4] != 0 && command[4] < wanted)
                return write_sw(
                    out, PICC_SW(DFC_ISO7816_SW_WRONG_LE_HI, DFC_ISO7816_SW_WRONG_LE_LO));
            if(command[2] >= record_count && !(read_mode == 5 && command[2] == record_count))
                return write_iso_conditions_not_satisfied(out);
            records = read_mode == 5 ? (command[2] ? command[2] : record_count) : 1;
            ev1_index = record_count - (read_mode == 5 ? records : (size_t)command[2] + 1);
        }
        size_t total = records * record_size;
        size_t requested;
        const size_t le = ev1 && read_mode == 5 && command[2] == 0 ? 0 : asked;
        if(!iso_file_read_length(session, comm, le, total, &requested)) {
            return write_sw(out, PICC_SW(DFC_ISO7816_SW_WRONG_LE_HI, DFC_ISO7816_SW_WRONG_LE_LO));
        }
        if(!iso_file_read_fits(session, comm, requested, out->capacity))
            return DfcVirtualPiccStatusBufferTooSmall;
        const uint8_t* source = NULL;
        if(read_view) {
            size_t index = ev1    ? ev1_index :
                           cyclic ? record_count - first_number :
                                    first_number - 1;
            source = read_view + index * record_size;
        }
        return write_iso_file_read_response(
            session,
            comm,
            source,
            requested,
            PICC_SW(DFC_ISO7816_SW_OK_HI, DFC_ISO7816_SW_OK_LO),
            out);
    }

    // The command exists but not for this kind of file: READ BINARY on a
    // record file, READ RECORD on a data file (measured: 6985).
    return write_iso_conditions_not_satisfied(out);
}

static DfcVirtualPiccStatus handle_native_exchange_inner(
    DfcVirtualPiccSession* session,
    const uint8_t* command,
    size_t command_len,
    uint8_t* command_scratch,
    size_t command_scratch_capacity,
    bool iso_wrapped,
    const uint8_t* retry_command,
    size_t retry_command_len,
    uint8_t* response,
    size_t response_capacity,
    size_t* response_len) {
    uint8_t* clear_command = command_scratch;
    size_t clear_capacity = command_scratch_capacity;
    size_t clear_command_len = 0;
    DfcByteBuf* tx = session->emulator->tx_buffer;
    DfcVirtualPiccStatus status = DfcVirtualPiccStatusProtocolError;
    const uint8_t integrity_error[] = {DFC_STATUS_INTEGRITY_ERROR};
    const uint8_t* tx_data = integrity_error;
    size_t tx_len = sizeof(integrity_error);
    uint8_t* owned_command_chain = NULL;
    bool borrowed_command_chain = false;
    bool reassembled = false;
    release_iso_response(session);
    session->pending_response_len = 0;
    session->pending_response_offset = 0;
    session->pending_response_prefix_len = 0;
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    {
        if(tx) {
            dfc_bytebuf_reset(tx);
            if(command_len > 0 &&
               dfc_emulator_reject_while_locked(session->emulator, command[0], tx)) {
                const uint8_t* rejected = dfc_bytebuf_get_data(tx);
                size_t rejected_len = dfc_bytebuf_get_size_bytes(tx);
                status =
                    (iso_wrapped ?
                         dfc_wrap_native_response_as_iso7816(
                             rejected, rejected_len, 0, response, response_capacity, response_len) :
                         write_response(
                             rejected, rejected_len, response, response_capacity, response_len)) ?
                        DfcVirtualPiccStatusOk :
                        DfcVirtualPiccStatusBufferTooSmall;
                goto cleanup;
            }
        }
    }
    // Join a reader->card native ADDITIONAL_FRAME command chain (a large
    // enciphered WriteData/WriteRecord/UpdateRecord under an EV2 session) before
    // the envelope verifies its MAC and decrypts over the whole secured command.
    {
        if(tx) {
            dfc_bytebuf_reset(tx);
            const uint8_t* joined = NULL;
            size_t joined_len = 0;
            DfcEv2RxChainResult rc = dfc_emulator_ev2_reassemble_command_chain(
                session->emulator, command, command_len, tx, &joined, &joined_len);
            if(rc == DfcEv2RxChainPending || rc == DfcEv2RxChainError) {
                const uint8_t* cd = dfc_bytebuf_get_data(tx);
                size_t cl = dfc_bytebuf_get_size_bytes(tx);
                status = (iso_wrapped ?
                              dfc_wrap_native_response_as_iso7816(
                                  cd, cl, 0, response, response_capacity, response_len) :
                              write_response(cd, cl, response, response_capacity, response_len)) ?
                             DfcVirtualPiccStatusOk :
                             DfcVirtualPiccStatusBufferTooSmall;
                goto cleanup;
            }
            if(rc == DfcEv2RxChainComplete) {
                command = joined;
                command_len = joined_len;
                // Detach before dispatch. Command handlers may reset the session,
                // which discards emulator-owned chain storage.
                if(session->emulator->command_chain_borrowed) {
                    borrowed_command_chain = true;
                    clear_command = session->emulator->command_chain;
                    session->emulator->command_chain = NULL;
                    session->emulator->command_chain_len = 0;
                    session->emulator->command_chain_borrowed = false;
                    session->emulator->command_chain_active = false;
                } else {
                    owned_command_chain = session->emulator->command_chain;
                    session->emulator->command_chain = NULL;
                    session->emulator->command_chain_len = 0;
                    clear_command = owned_command_chain;
                }
                clear_capacity = DFC_EMULATOR_CHAIN_BUFFER_SIZE;
                reassembled = true;
            }
        }
    }
#endif
    if(!reassembled && command_len > clear_capacity &&
       dfc_command_uses_iso_dep_request_chaining(command[0]) &&
       !session->emulator->command_chain_active && command_len <= DFC_EMULATOR_CHAIN_BUFFER_SIZE) {
        if(!session->emulator->command_chain)
            session->emulator->command_chain =
                dfc_platform_alloc(DFC_EMULATOR_CHAIN_BUFFER_SIZE, DfcAllocCommandChain);
        if(!session->emulator->command_chain) goto cleanup;
        clear_command = session->emulator->command_chain;
        clear_capacity = DFC_EMULATOR_CHAIN_BUFFER_SIZE;
        if(session->emulator->command_chain_len < command_len)
            session->emulator->command_chain_len = command_len;
    }
    if(!tx) goto cleanup;
    dfc_bytebuf_reset(tx);
    bool handled = true;
    bool proximity_round = false;
    DfcEv2CommandSecurity security;
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    security = dfc_emulator_ev2_prepare_secured_command(
        session->emulator,
        command,
        command_len,
        clear_command,
        clear_capacity,
        &clear_command_len,
        reassembled);
    proximity_round =
#if DFC_ENABLE_PROXIMITY_CHECK
        clear_command_len >= 1 && clear_command[0] == DFC_CMD_PROXIMITY_CHECK;
#else
        false;
#endif
    handled = dfc_emulator_ev2_execute_prepared_command(
        session->emulator, security, clear_command, clear_command_len, reassembled, tx, &handled);
#else
    security = dfc_ev2_prepare_command(
        session->emulator, command, command_len, clear_command, clear_capacity, &clear_command_len);
    if(security == DfcEv2CommandInvalid) {
        dfc_emulator_reset_session(session->emulator);
        dfc_bytebuf_append_byte(tx, DFC_STATUS_INTEGRITY_ERROR);
    } else {
        proximity_round =
#if DFC_ENABLE_PROXIMITY_CHECK
            clear_command_len >= 1 && clear_command[0] == DFC_CMD_PROXIMITY_CHECK;
#else
            false;
#endif
        handled = dfc_emulator_handle_transport_command(
            session->emulator, clear_command, clear_command_len, tx);
    }
#endif
    DFC_UNUSED(handled);
#if !DFC_ENABLE_EV2_SECURE_MESSAGING
    DFC_UNUSED(security);
#endif
    tx_data = dfc_bytebuf_get_data(tx);
    tx_len = dfc_bytebuf_get_size_bytes(tx);
    if(tx_len == 0) goto cleanup;
    // The emulator lends its existing chain buffer until delivery or abort.
    // Prefix status in place so EV2 can protect the complete answer once.
    bool staged_iso_response = iso_response_is_staged(session);
    if(staged_iso_response) {
        DfcEmulator* emulator = session->emulator;
        memmove(emulator->pending_chain + 1, emulator->pending_chain, emulator->pending_chain_len);
        emulator->pending_chain[0] = DFC_STATUS_OK;
        emulator->pending_chain_len++;
        tx_data = emulator->pending_chain;
        tx_len = emulator->pending_chain_len;
    }
    size_t secured_response_len = 0;
    bool protect_ev2_response = false;
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    protect_ev2_response = dfc_emulator_ev2_should_protect_response(session->emulator, security);
    if(protect_ev2_response && !staged_iso_response &&
       dfc_emulator_ev2_reseal_native_chain(
           session->emulator, clear_command, clear_command_len, tx)) {
        // A natively-chained read answer was sealed as a whole and re-split; `tx`
        // now holds the sealed first frame and pending_chain the sealed remainder.
        tx_data = tx->data;
        tx_len = tx->size_bytes;
        protect_ev2_response = false;
    }
#endif
    if(protect_ev2_response) {
        // The emulator response buffer already owns the clear response. Protect
        // it in place so the same storage can be retained for a delivery retry.
        if(!dfc_ev2_protect_response(
               session->emulator,
               clear_command,
               clear_command_len,
               tx_data,
               tx_len,
               staged_iso_response ? session->emulator->pending_chain : tx->data,
               staged_iso_response ? sizeof(session->emulator->pending_chain) : sizeof(tx->data),
               &secured_response_len)) {
            goto cleanup;
        }
        tx_data = staged_iso_response ? session->emulator->pending_chain : tx->data;
        tx_len = secured_response_len;
        if(!staged_iso_response) tx->size_bytes = tx_len;
    }
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    dfc_emulator_apply_deferred_ev2_retire(session->emulator);
#endif

    status = DfcVirtualPiccStatusOk;
    if(staged_iso_response) {
        uint8_t* staged = session->emulator->pending_chain;
        if(iso_wrapped) {
            uint8_t native_status = staged[0];
            memmove(staged, staged + 1, tx_len - 1);
            staged[tx_len - 1] = 0x91;
            staged[tx_len++] = native_status;
        }
        session->emulator->pending_chain_len = tx_len;
        session->pending_response_staged = true;
        if(retry_command && response_capacity >= tx_len) {
            memcpy(response, staged, tx_len);
            *response_len = tx_len;
            session->pending_response_len = tx_len;
            release_iso_response(session);
            session->pending_response_len = 0;
        } else if(retry_command) {
            if(!stage_pending_command(session, retry_command, retry_command_len)) goto cleanup;
            session->pending_response_len = tx_len;
            session->pending_response_offset = DFC_DIRECT_RESPONSE_PENDING;
            status = DfcVirtualPiccStatusBufferTooSmall;
        } else {
            // The frame sender reads directly from the lent chain buffer.
            *response_len = tx_len;
        }
        goto cleanup;
    }
    bool proximity_round_success = proximity_round && tx_len >= 1 &&
                                   tx_data[0] == DFC_STATUS_SPECIAL_SUCCESS;
    if(!iso_wrapped && proximity_round_success) {
        status =
            write_response(tx_data + 1, tx_len - 1, response, response_capacity, response_len) ?
                DfcVirtualPiccStatusOk :
                DfcVirtualPiccStatusBufferTooSmall;
    } else if(!iso_wrapped) {
        status = write_response(tx_data, tx_len, response, response_capacity, response_len) ?
                     DfcVirtualPiccStatusOk :
                     DfcVirtualPiccStatusBufferTooSmall;
    } else {
        status = dfc_wrap_native_response_as_iso7816(
                     tx_data, tx_len, 0, response, response_capacity, response_len) ?
                     DfcVirtualPiccStatusOk :
                     DfcVirtualPiccStatusBufferTooSmall;
    }

    if(status == DfcVirtualPiccStatusBufferTooSmall) {
        status = stage_direct_response(
                     session, retry_command, retry_command_len, tx_data, tx_len, iso_wrapped) ?
                     DfcVirtualPiccStatusBufferTooSmall :
                     DfcVirtualPiccStatusProtocolError;
    }

cleanup:
    if(status != DfcVirtualPiccStatusOk && status != DfcVirtualPiccStatusBufferTooSmall)
        release_iso_response(session);
    dfc_secure_wipe(command_scratch, command_scratch_capacity);
    if(owned_command_chain) {
        dfc_secure_wipe(owned_command_chain, DFC_EMULATOR_CHAIN_BUFFER_SIZE);
        dfc_platform_free(owned_command_chain);
    }
    if(borrowed_command_chain)
        dfc_secure_wipe(session->emulator->pending_chain, DFC_EMULATOR_CHAIN_BUFFER_SIZE);
    if(reassembled) session->emulator->command_chain_expected = 0;
    // Only a staged direct-response retry may keep the chain beyond this call;
    // every other outcome, including a failed reassembled command, retires it.
    if(!session->emulator->command_chain_active && session->emulator->command_chain &&
       !direct_response_is_pending(session))
        dfc_emulator_discard_command_chain(session->emulator);
    if(tx) {
        bool retain_tx_response =
            (!session->pending_response_staged && session->pending_response_len > 0) ||
            (status == DfcVirtualPiccStatusOk && response == tx->data);
        if(!retain_tx_response) {
            dfc_secure_wipe(tx, sizeof(*tx));
            dfc_bytebuf_reset(tx);
        }
    }
    return status;
}

// Runs one native command and drops the current ISO file if the command moved
// the selection to another application or to the card level. A real card starts
// every application with no current file, and a file chosen under one
// application must never be reachable from another.
static DfcVirtualPiccStatus handle_native_exchange(
    DfcVirtualPiccSession* session,
    const uint8_t* command,
    size_t command_len,
    uint8_t* command_scratch,
    size_t command_scratch_capacity,
    bool iso_wrapped,
    const uint8_t* retry_command,
    size_t retry_command_len,
    uint8_t* response,
    size_t response_capacity,
    size_t* response_len) {
    if(retry_command && !prepare_pending_command(session, retry_command, retry_command_len))
        return DfcVirtualPiccStatusProtocolError;
    const DfcEmulatorSelectedApplication application_before =
        session->emulator->selected_application;
    const size_t index_before = session->emulator->selected_app_index;
    const size_t files_before = session->credential->num_files;
    session->emulator->native_frames = !iso_wrapped;
    DfcVirtualPiccStatus status = handle_native_exchange_inner(
        session,
        command,
        command_len,
        command_scratch,
        command_scratch_capacity,
        iso_wrapped,
        retry_command,
        retry_command_len,
        response,
        response_capacity,
        response_len);
    // BufferTooSmall is retryable only after a complete response was staged.
    // Early refusals and incomplete native chains must not retain speculative
    // retry storage or make an unrelated direct command look like a replay.
    // Only discard storage that this direct call prepared: ISO-DEP frame
    // exchange prepares its own outer frame retry before calling here with
    // retry_command == NULL.
    if(retry_command &&
       (status != DfcVirtualPiccStatusBufferTooSmall || !direct_response_is_pending(session)))
        discard_prepared_pending_command(session);
    // The current file is remembered as a position in the credential's file array,
    // and DeleteFile compacts that array, so any change to the file set ends it too.
    if(session->emulator->selected_application != application_before ||
       session->emulator->selected_app_index != index_before ||
       session->credential->num_files != files_before)
        session->iso_file_selected = false;
    return status;
}

static DfcVirtualPiccStatus virtual_picc_iso_dep_exchange(
    DfcVirtualPiccSession* session,
    const uint8_t* command,
    size_t command_len,
    uint8_t* response,
    size_t response_capacity,
    size_t* response_len,
    bool allow_direct_retry) {
    if(!session || !command || !response || !response_len)
        return DfcVirtualPiccStatusProtocolError;
    if(!session->activated) return DfcVirtualPiccStatusNoCard;
    *response_len = 0;
    const PiccOut out = {response, response_capacity, response_len};

    // ISO wrapper assembly and native secure-command preparation happen in
    // sequence. One operation-local buffer serves both phases and is wiped by
    // handle_native_exchange after the prepared command is no longer needed.
    uint8_t command_scratch[DFC_WORKER_MAX_BUFFER_SIZE];

    if(!validate_pending_response(session)) return DfcVirtualPiccStatusProtocolError;

    if(direct_response_is_pending(session)) {
        if(!allow_direct_retry) return DfcVirtualPiccStatusProtocolError;
        return replay_direct_response(
            session, command, command_len, response, response_capacity, response_len);
    }

#if DFC_ENABLE_ISO7816_AUTH
    if(session->emulator->iso_auth_phase != 0 &&
       response_capacity < DFC_ISO7816_STATUS_WORD_LENGTH)
        return DfcVirtualPiccStatusBufferTooSmall;
    // The later cards answer a wrapped command between the two halves of an ISO login as
    // one that aborts it (hardware_physical_ev3_8k_iso_authentication.vec).
    const bool breaks_login = session->emulator->iso_auth_phase == 2 && command_len >= 5 &&
                              command[0] == DFC_ISO7816_CLA_WRAPPER &&
                              session->credential->card.generation != DfcGenerationEv1;
    iso_auth_abort_on_unexpected_command(session->emulator, command, command_len);
    if(breaks_login) {
        return write_sw(&out, PICC_SW(0x91, DFC_STATUS_COMMAND_ABORTED));
    }
#endif

    // Measured on a genuine EV1 (hardware_genuine_ev1_2k_native_framing.vec): the
    // first command of an activation decides between APDUs and plain native
    // commands. The other kind is then read as if it were the first kind.
    if(session->credential->card.generation == DfcGenerationEv1 && command_len > 0) {
        const bool apdu_class = command[0] == DFC_ISO7816_CLA_STANDARD ||
                                command[0] == DFC_ISO7816_CLA_WRAPPER;
        if(session->framing == PiccFramingOpen && !apdu_class &&
           command_len > EV1_MAX_WRAPPED_COMMAND)
            // Too long to look at, and it decides nothing.
            return write_sw(
                &out, PICC_SW(DFC_ISO7816_SW_WRONG_LENGTH_HI, DFC_ISO7816_SW_WRONG_LENGTH_LO));
        if(session->framing == PiccFramingOpen)
            session->framing = apdu_class ? PiccFramingApdu : PiccFramingNative;
        if(session->framing == PiccFramingNative) {
            return handle_native_exchange(
                session,
                command,
                command_len,
                command_scratch,
                sizeof(command_scratch),
                false,
                allow_direct_retry ? command : NULL,
                allow_direct_retry ? command_len : 0,
                response,
                response_capacity,
                response_len);
        }
        if(!apdu_class) {
            // An extended length that does not fit counts before the class, unless
            // the command is too long to look at (hardware_genuine_ev1_2k_long_commands.vec).
            const bool extended_length_is_wrong =
                command_len > 7 && command_len <= EV1_MAX_WRAPPED_COMMAND && command[4] == 0 &&
                (((size_t)command[5] << 8) | command[6]) + 7 != command_len;
            if(dfc_emulator_abort_pending_native_work(session->emulator))
                dfc_emulator_reset_session(session->emulator);
            return write_sw(
                &out,
                PICC_SW(
                    command_len < 4 || extended_length_is_wrong ?
                        DFC_ISO7816_SW_WRONG_LENGTH_HI :
                        DFC_ISO7816_SW_CLA_NOT_SUPPORTED_HI,
                    0));
        }
    }

    if(command_len > 0 && command_len < 4 && command[0] == DFC_ISO7816_CLA_STANDARD) {
        // Measured: an ISO APDU without a full header is 6700.
        return write_sw(
            &out, PICC_SW(DFC_ISO7816_SW_WRONG_LENGTH_HI, DFC_ISO7816_SW_WRONG_LENGTH_LO));
    }

#if DFC_ENABLE_TRANSACTION_TIMER
    if(command_len && session->emulator->transaction_timer_enabled &&
       !session->emulator->transaction_timer_started) {
        bool iso_select = command_len >= 4 && command[0] == DFC_ISO7816_CLA_STANDARD &&
                          command[1] == DFC_ISO7816_INS_SELECT;
        bool native_select = command[0] == DFC_CMD_SELECT_APPLICATION ||
                             (command_len >= 2 && command[0] == DFC_ISO7816_CLA_WRAPPER &&
                              command[1] == DFC_CMD_SELECT_APPLICATION);
        bool complete = command[0] == DFC_ISO7816_CLA_STANDARD ? command_len >= 4 :
                        command[0] == DFC_ISO7816_CLA_WRAPPER  ? command_len >= 5 :
                                                                 true;
        if(complete && !iso_select && !native_select) {
            session->emulator->transaction_timer_started = true;
            session->emulator->transaction_timer_elapsed_milliseconds = 0;
        }
    }
#endif
    if(command_len >= 4 && command[0] == DFC_ISO7816_CLA_STANDARD) {
#if DFC_ENABLE_EV2_SECURE_MESSAGING
        // An EV2 session does not outlive an ISO command, whatever that answers
        // (hardware_physical_ev3_8k_ev2_session_errors.vec).
        // The file commands need it for their refusal and then drop it themselves.
        if(session->emulator->ev2_session_active && command[1] != DFC_ISO7816_INS_READ_BINARY &&
           command[1] != DFC_ISO7816_INS_UPDATE_BINARY &&
           command[1] != DFC_ISO7816_INS_READ_RECORD &&
           command[1] != DFC_ISO7816_INS_APPEND_RECORD)
            dfc_emulator_reset_session(session->emulator);
#endif
        if(command[1] == DFC_ISO7816_INS_SELECT) {
#if DFC_ENABLE_VIRTUAL_CARD
            DfcVirtualPiccStatus virtual_card_status =
                handle_virtual_card_select(session, command, command_len, &out);
            if(virtual_card_status != DfcVirtualPiccStatusUnsupportedProtocol)
                return virtual_card_status;
#endif
        }
#if DFC_ENABLE_VIRTUAL_CARD
        if(command[1] == DFC_ISO7816_INS_EXTERNAL_AUTHENTICATE &&
           (session->emulator->virtual_card_authentication_expected ||
            session->emulator->virtual_card_hidden ||
            session->credential->virtual_card_authentication_mandatory))
            return handle_virtual_card_external_authenticate(session, command, command_len, &out);
#endif
        if(response_capacity < DFC_ISO7816_STATUS_WORD_LENGTH)
            return DfcVirtualPiccStatusBufferTooSmall;
        if(dfc_emulator_abort_pending_native_work(session->emulator)) {
            return write_iso_conditions_not_satisfied(&out);
        }
#if DFC_ENABLE_VIRTUAL_CARD
        // Not selecting is answered elsewhere. This is for the proximity check
        // (hardware_physical_ev3_8k_pm3_format_enabled_iso_ordinary.vec), which an EV2 does
        // not ask for here (hardware_physical_ev2_4k_proximity_mandatory.vec).
        if(session->credential->card.generation == DfcGenerationEv3 &&
           dfc_emulator_waits_for_reader(session->emulator) &&
           !dfc_emulator_waits_for_selection(session->emulator))
            return write_iso_conditions_not_satisfied(&out);
#endif
        if(command[1] == DFC_ISO7816_INS_SELECT) {
            return handle_iso_select(session, command, command_len, &out);
        }
#if DFC_ENABLE_ISO7816_AUTH
        if(command[1] == DFC_ISO7816_INS_GET_CHALLENGE ||
           command[1] == DFC_ISO7816_INS_EXTERNAL_AUTHENTICATE ||
           command[1] == DFC_ISO7816_INS_INTERNAL_AUTHENTICATE) {
            return handle_iso_authenticate(session, command, command_len, &out);
        }
#endif

        if(command[1] == DFC_ISO7816_INS_APPEND_RECORD) {
            DfcVirtualPiccStatus append_status =
                handle_iso_append_record(session, command, command_len, &out);
            end_login_after_failed_iso_file_command(
                session, append_status, response, response_len);
#if DFC_ENABLE_EV2_SECURE_MESSAGING
            if(session->emulator->ev2_session_active && append_status == DfcVirtualPiccStatusOk)
                dfc_emulator_reset_session(session->emulator);
#endif
            return append_status;
        }

        if(command[1] == DFC_ISO7816_INS_READ_BINARY ||
           command[1] == DFC_ISO7816_INS_UPDATE_BINARY ||
           command[1] == DFC_ISO7816_INS_READ_RECORD) {
            DfcVirtualPiccStatus file_status =
                handle_iso_file_command(session, command, command_len, &out);
            end_login_after_failed_iso_file_command(session, file_status, response, response_len);
            // A failing READ RECORD or UPDATE BINARY discards the open transaction.
            if(command[1] == DFC_ISO7816_INS_READ_RECORD ||
               command[1] == DFC_ISO7816_INS_UPDATE_BINARY)
                file_status = abort_transaction_after_failed_iso_data_command(
                    session, file_status, response, response_len);
            return file_status;
        }

        return write_sw(
            &out,
            PICC_SW(DFC_ISO7816_SW_INS_NOT_SUPPORTED_HI, DFC_ISO7816_SW_INS_NOT_SUPPORTED_LO));
    }

    if(command_len >= 1 && command_len < 5 && command[0] == DFC_ISO7816_CLA_WRAPPER) {
        // Measured: a wrapped APDU without a full header is a native length error.
        if(dfc_emulator_abort_pending_native_work(session->emulator))
            dfc_emulator_reset_session(session->emulator);
        return write_sw(&out, PICC_SW(0x91, DFC_STATUS_LENGTH_ERROR));
    }
    if(command_len >= 5 && command[0] == DFC_ISO7816_CLA_WRAPPER) {
        uint8_t lc = command[4];
        size_t declared_len = (size_t)5 + lc;
        // Measured on a genuine EV3: with data the final Le byte is required and
        // nothing may follow it; with Lc = 0 only the bare 5-byte header, or
        // the header plus a zero two-byte extended Le, is accepted. The Le byte
        // is fixed at 0x00. EV2 is treated alike. A genuine EV1 agrees, except
        // that it does not take the extended Le, and that it answers 6A86 when
        // P1 or P2 is not zero (hardware_genuine_ev1_2k_wrapped_apdu_errors.vec).
        const bool ev1 = session->credential->card.generation == DfcGenerationEv1;
        bool well_formed;
        if(lc == 0) {
            well_formed = command_len == 5 ||
                          (!ev1 && command_len == 7 && command[5] == 0 && command[6] == 0);
        } else {
            well_formed = command_len == declared_len + 1 && command[declared_len] == 0 &&
                          (command_len <= EV1_MAX_WRAPPED_COMMAND ||
                           (!ev1 && dfc_command_uses_iso_dep_request_chaining(command[1])));
        }
        if(!well_formed) {
            // Even a malformed wrapped APDU terminates an in-progress native
            // multipass command. It must not leave CmdState accepting a later AF.
            // It also ends an ISO, AES or EV2 login, as every error does
            // (hardware_physical_ev3_8k_protected_transfers.vec).
            bool ends_login = session->emulator->secure_messaging &&
                              session->emulator->secure_messaging->cipher !=
                                  DFC_CMD_AUTHENTICATE_LEGACY;
#if DFC_ENABLE_EV2_SECURE_MESSAGING
            ends_login = ends_login || session->emulator->ev2_session_active;
#endif
            if(dfc_emulator_abort_pending_native_work(session->emulator) || ends_login)
                dfc_emulator_reset_session(session->emulator);
            return write_sw(&out, PICC_SW(0x91, DFC_STATUS_LENGTH_ERROR));
        }
        if(command[2] != 0 || command[3] != 0) {
            if(dfc_emulator_abort_pending_native_work(session->emulator))
                dfc_emulator_reset_session(session->emulator);
            return write_sw(
                &out,
                PICC_SW(DFC_ISO7816_SW_WRONG_PARAMETERS_HI, DFC_ISO7816_SW_WRONG_PARAMETERS_LO));
        }
        uint8_t* native_command = command_scratch;
        size_t native_capacity = sizeof(command_scratch);
        if((size_t)lc + 1 > native_capacity &&
           dfc_command_uses_iso_dep_request_chaining(command[1]) &&
           !session->emulator->command_chain_active) {
            native_command = session->emulator->command_chain;
            if(!native_command) {
                native_command =
                    dfc_platform_alloc(DFC_EMULATOR_CHAIN_BUFFER_SIZE, DfcAllocCommandChain);
                session->emulator->command_chain = native_command;
            }
            if(!native_command) return DfcVirtualPiccStatusProtocolError;
            native_capacity = DFC_EMULATOR_CHAIN_BUFFER_SIZE;
            if(session->emulator->command_chain_len < (size_t)lc + 1)
                session->emulator->command_chain_len = (size_t)lc + 1;
        }
        size_t native_len = 0;
        uint8_t instruction = command[1];
        if(lc > 0) {
            if((size_t)lc + 1 > native_capacity) {
                if(!session->emulator->command_chain_active && session->emulator->command_chain)
                    dfc_emulator_discard_command_chain(session->emulator);
                return write_sw(&out, PICC_SW(0x91, DFC_STATUS_LENGTH_ERROR));
            }
            memmove(native_command + 1, command + 5, lc);
        }
        native_command[native_len++] = instruction;
        native_len += lc;
        return handle_native_exchange(
            session,
            native_command,
            native_len,
            command_scratch,
            sizeof(command_scratch),
            true,
            allow_direct_retry ? command : NULL,
            allow_direct_retry ? command_len : 0,
            response,
            response_capacity,
            response_len);
    }

    return handle_native_exchange(
        session,
        command,
        command_len,
        command_scratch,
        sizeof(command_scratch),
        false,
        allow_direct_retry ? command : NULL,
        allow_direct_retry ? command_len : 0,
        response,
        response_capacity,
        response_len);
}

#if DFC_ENABLE_SDM
// What the SDM read boundary needs to know about a command, captured before
// the exchange runs. The command bytes may live in the emulator's command
// chain buffer, which the exchange can free, so nothing may read them after
// the exchange. Only this value crosses that point.
typedef struct {
    bool standard_iso;
    bool consumed_sdm_read;
} SdmBoundaryFacts;

static bool standard_iso_command_consumes_sdm_read(
    const DfcVirtualPiccSession* session,
    const uint8_t* command,
    size_t command_len) {
    if(!session || !command || command_len < 2 || command[0] != DFC_ISO7816_CLA_STANDARD ||
       command[1] != DFC_ISO7816_INS_READ_BINARY)
        return false;
    // A short identifier in P1 names the file the read targets; otherwise it is
    // the current file. Looking up does not select, so this stays side-effect free.
    const DfcFile* file = (command_len >= 4 && (command[2] & 0x80) && (command[2] & 0x1F) != 0) ?
                              lookup_iso_file_by_short_id(session, command[2] & 0x1F) :
                              iso_current_file(session);
    if(!file) return false;
    return (file->type == DFC_FILE_TYPE_STANDARD_DATA ||
            file->type == DFC_FILE_TYPE_BACKUP_DATA) &&
           dfc_file_sdm_flag_is_set(file, DfcSdmFlagEnabled);
}

static SdmBoundaryFacts capture_sdm_boundary_facts(
    const DfcVirtualPiccSession* session,
    const uint8_t* command,
    size_t command_len) {
    SdmBoundaryFacts facts = {
        .standard_iso = command && command_len >= 2 && command[0] == DFC_ISO7816_CLA_STANDARD,
        .consumed_sdm_read = standard_iso_command_consumes_sdm_read(session, command, command_len),
    };
    return facts;
}

static void finalize_standard_iso_sdm_boundary(
    DfcVirtualPiccSession* session,
    SdmBoundaryFacts facts,
    DfcVirtualPiccStatus status,
    const uint8_t* response,
    size_t response_len) {
    if(status != DfcVirtualPiccStatusOk || !facts.standard_iso || facts.consumed_sdm_read ||
       !response || response_len < DFC_ISO7816_STATUS_WORD_LENGTH)
        return;
    if(response[response_len - 2] == DFC_ISO7816_SW_OK_HI &&
       response[response_len - 1] == DFC_ISO7816_SW_OK_LO)
        dfc_emulator_retire_sdm_read_cache(session->emulator);
}
#endif

DfcVirtualPiccStatus dfc_virtual_picc_iso_dep_exchange(
    DfcVirtualPiccSession* session,
    const uint8_t* command,
    size_t command_len,
    uint8_t* response,
    size_t response_capacity,
    size_t* response_len) {
    if(!session || !command || !response || !response_len)
        return DfcVirtualPiccStatusProtocolError;
    dfc_random_operation_begin();
    // The direct API is an alternative to ISO-DEP framing, not a continuation of
    // it, and both share one staging area and one command-chain buffer. A direct
    // call therefore abandons any frame-level transfer in progress (a request
    // being reassembled, a response chain being delivered), so a command that
    // borrows the chain buffer cannot overwrite bytes the framing layer staged
    // there. A direct retry that is still waiting to be replayed is kept.
    if(session && session->emulator && !direct_response_is_pending(session) &&
       (session->pending_command_len > 0 || iso_dep_response_chain_is_pending(session) ||
        (!session->emulator->command_chain_active && session->emulator->command_chain != NULL)))
        clear_transport_storage(session);
#if DFC_ENABLE_SDM
    SdmBoundaryFacts sdm_facts = capture_sdm_boundary_facts(session, command, command_len);
#endif
    DfcVirtualPiccStatus status = virtual_picc_iso_dep_exchange(
        session, command, command_len, response, response_capacity, response_len, true);
    if(dfc_random_failure_is_retryable()) {
        // The caller can replenish its script and repeat this command. Do not
        // expose the provisional status produced by the core handler.
        *response_len = 0;
        return DfcVirtualPiccStatusProtocolError;
    }
#if DFC_ENABLE_SDM
    if(status == DfcVirtualPiccStatusOk)
        finalize_standard_iso_sdm_boundary(session, sdm_facts, status, response, *response_len);
#endif
    return status;
}

// What counts as the last block sent when the card has just answered RATS.
#define ACTIVATION_BLOCK(ev1) \
    ((uint8_t)(((ev1) ? DFC_ISO_DEP_R_BLOCK : DFC_ISO_DEP_I_BLOCK) | DFC_ISO_DEP_SEQUENCE_BIT))

// The frames a card stays silent on. Rules 8, 10 and a above.
static bool ignores_frame(DfcVirtualPiccSession* session, const uint8_t* frame, size_t frame_len) {
    const bool ev1 = session->credential->card.generation == DfcGenerationEv1;
    if(session->iso_dep_halted) return true;
    if(!session->iso_dep_selected) {
        // The frame sizes that ISO 14443-4 reserves are too much for an EV1 only.
        const bool good_rats = dfc_iso_dep_is_rats(frame, frame_len) && frame_len == 2 &&
                               (frame[1] & 0x0F) != 0x0F && (!ev1 || (frame[1] >> 4) <= 8);
        session->iso_dep_halted = !good_rats;
        return !good_rats;
    }
    if(frame_len == 0) return true;
    const uint8_t pcb = frame[0];
    const size_t header_len = pcb & DFC_ISO_DEP_CID ? 2 : 1;
    if(dfc_iso_dep_is_i_block(pcb)) {
        size_t ats_len = 0;
        const uint8_t* ats = picc_ats(session->credential, &ats_len);
        const uint8_t max_inf = dfc_iso_dep_max_inf(ats_len > 1 ? (uint8_t)(ats[1] & 0x0F) : 2);
        return (pcb & DFC_ISO_DEP_I_BLOCK_FIXED_MASK) != DFC_ISO_DEP_I_BLOCK ||
               frame_len > (size_t)1 + max_inf ||
               (ev1 && ((pcb ^ session->picc_sequence) & DFC_ISO_DEP_SEQUENCE_BIT) != 0);
    }
    return (dfc_iso_dep_is_r_block(pcb) || dfc_iso_dep_is_deselect(pcb)) &&
           (frame_len != header_len ||
            (dfc_iso_dep_is_r_block(pcb) && (pcb & DFC_ISO_DEP_R_BLOCK) != DFC_ISO_DEP_R_BLOCK));
}

DfcVirtualPiccStatus dfc_virtual_picc_iso_dep_frame_exchange(
    DfcVirtualPiccSession* session,
    const uint8_t* frame,
    size_t frame_len,
    uint8_t* response,
    size_t response_capacity,
    size_t* response_len) {
    dfc_random_operation_begin();
    if(!session || !frame || !response || !response_len) return DfcVirtualPiccStatusProtocolError;
    if(!session->activated) return DfcVirtualPiccStatusNoCard;
    *response_len = 0;
    const bool ev1 = session->credential->card.generation == DfcGenerationEv1;
    if(ignores_frame(session, frame, frame_len)) return DfcVirtualPiccStatusProtocolError;

    if(dfc_iso_dep_is_rats(frame, frame_len)) {
        // Measured: once activated the card ignores a repeated RATS. It does
        // not answer and does not restart its block numbering. A reader
        // reaches RATS again only through a new ISO 14443-3 selection.
        if(session->iso_dep_selected) return DfcVirtualPiccStatusProtocolError;
        size_t ats_len = 0;
        const uint8_t* ats = picc_ats(session->credential, &ats_len);
        if(response_capacity < ats_len) return DfcVirtualPiccStatusBufferTooSmall;
        memcpy(response, ats, ats_len);
        *response_len = ats_len;
        session->iso_dep_selected = true;
        session->iso_dep_cid = (uint8_t)(frame[1] & 0x0F);
        uint8_t reader_max_inf = dfc_iso_dep_max_inf((uint8_t)(frame[1] >> 4));
        uint8_t card_max_inf = iso_dep_card_max_inf(session->credential);
        session->iso_dep_max_inf = reader_max_inf < card_max_inf ? reader_max_inf : card_max_inf;
        session->iso_dep_reader_max_inf = reader_max_inf;
        session->expected_pcd_sequence = 0;
        session->picc_sequence = 0;
        clear_transport_storage(session);
        // Before it has sent anything, the card answers a retransmission
        // request as if its last block were an empty I-block numbered 1
        // (measured: A3 and B3 right after RATS return 03).
        session->last_picc_block[0] = ACTIVATION_BLOCK(ev1);
        session->last_picc_block_len = 1;
        return DfcVirtualPiccStatusOk;
    }

    if(!session->iso_dep_selected || frame_len == 0) return DfcVirtualPiccStatusProtocolError;
    if(!validate_pending_response(session)) return DfcVirtualPiccStatusProtocolError;

    uint8_t pcb = frame[0];
    const bool first_block = session->picc_sequence == 0 && session->last_picc_block_len == 1 &&
                             session->last_picc_block[0] == ACTIVATION_BLOCK(ev1);
    if(dfc_iso_dep_is_pps(pcb)) {
        // Only as the first block after RATS, and only for the speed in use: a session
        // has no way to change it.
        if(!first_block || frame_len != 3 || (pcb & 0x0F) != session->iso_dep_cid ||
           frame[1] != DFC_ISO_DEP_PPS0 || frame[2] != 0)
            return DfcVirtualPiccStatusProtocolError;
        if(response_capacity < 1) return DfcVirtualPiccStatusBufferTooSmall;
        response[0] = pcb;
        *response_len = 1;
        return DfcVirtualPiccStatusOk;
    }
    // The recorded request carries no valid parameters, and the card answers it anyway.
    if(pcb == DFC_ISO_DEP_S_PARAMETERS && first_block &&
       session->credential->card.generation == DfcGenerationEv3) {
        static const uint8_t bit_rates[] = {
            DFC_ISO_DEP_S_PARAMETERS,
            0xA0,
            0x0D,
            0xA2,
            0x0B,
            0x80,
            0x02,
            0x0F,
            0x00,
            0x81,
            0x02,
            0x0F,
            0x00,
            0x82,
            0x01,
            0x00};
        if(!iso_dep_cid_matches(session, frame, frame_len))
            return DfcVirtualPiccStatusProtocolError;
        if(response_capacity < sizeof(bit_rates)) return DfcVirtualPiccStatusBufferTooSmall;
        memcpy(response, bit_rates, sizeof(bit_rates));
        *response_len = sizeof(bit_rates);
        return DfcVirtualPiccStatusOk;
    }
    // DESELECT is valid at every ISO-DEP phase, including while the first
    // response block is staged for a capacity retry. Validate and echo it
    // before retiring the response loan and activation-scoped session state.
    if(dfc_iso_dep_is_deselect(pcb)) {
        if(!iso_dep_cid_matches(session, frame, frame_len))
            return DfcVirtualPiccStatusProtocolError;
        if(response_capacity < frame_len) return DfcVirtualPiccStatusBufferTooSmall;
        memcpy(response, frame, frame_len);
        *response_len = frame_len;
        dfc_emulator_reset_activation(session->emulator);
        clear_protocol(session);
        session->iso_dep_halted = true;
        return DfcVirtualPiccStatusOk;
    }
    if(iso_dep_initial_response_is_staged(session)) {
        if(!dfc_iso_dep_is_i_block(pcb)) return DfcVirtualPiccStatusProtocolError;
        return replay_staged_iso_dep_response(
            session, frame, frame_len, response, response_capacity, response_len);
    }
    if(dfc_iso_dep_is_i_block(pcb)) {
        // The advertised ATS supports CID but not NAD.
        if(pcb & DFC_ISO_DEP_NAD) return DfcVirtualPiccStatusProtocolError;
        if(!iso_dep_cid_matches(session, frame, frame_len))
            return DfcVirtualPiccStatusProtocolError;
        uint8_t sequence = (uint8_t)(pcb & DFC_ISO_DEP_SEQUENCE_BIT);
        bool more = (pcb & DFC_ISO_DEP_MORE) != 0;
        size_t offset = 1;
        if(pcb & DFC_ISO_DEP_CID) offset++;
        if(pcb & DFC_ISO_DEP_NAD) offset++;
        if(frame_len < offset) return DfcVirtualPiccStatusProtocolError;

        const uint8_t* inf = frame + offset;
        size_t inf_len = frame_len - offset;

        // A response chain is advanced only by R-blocks. The genuine EV3 stays
        // silent for every injected I-block here; preserve the response bytes
        // and require an R-block to retransmit or continue them.
        if(iso_dep_response_chain_is_pending(session)) return DfcVirtualPiccStatusProtocolError;
        // A direct-API retry that is waiting to be replayed owns the staging area;
        // only that API's exact repeat may touch it.
        if(direct_response_is_pending(session)) return DfcVirtualPiccStatusProtocolError;

        // Measured: an I-block with no INF, outside a request chain, is
        // answered with an empty I-block that carries the card's next number.
        if(inf_len == 0 && !more && session->pending_command_len == 0) {
            DfcVirtualPiccStatus empty_status = build_iso_dep_empty_i_block(
                session, (pcb & DFC_ISO_DEP_CID) != 0, response, response_capacity, response_len);
            if(empty_status == DfcVirtualPiccStatusOk)
                session->expected_pcd_sequence = sequence ^ DFC_ISO_DEP_SEQUENCE_BIT;
            return empty_status;
        }

        size_t pending_command_len_before = session->pending_command_len;
        if(!more && !prepare_pending_command(session, frame, frame_len))
            return DfcVirtualPiccStatusProtocolError;
        // Reassembly may move the command into the chain buffer, so it updates
        // inf and inf_len in place; nothing keeps a second copy of the pointer.
        DfcVirtualPiccStatus staged = reassemble_pending_command(
            session, inf, inf_len, more, response_capacity >= offset, &inf, &inf_len);
        if(staged != DfcVirtualPiccStatusOk) {
            discard_prepared_pending_command(session);
            return staged;
        }

        if(more) {
            session->expected_pcd_sequence = sequence ^ DFC_ISO_DEP_SEQUENCE_BIT;
            return build_iso_dep_r_ack_advancing(
                session, (pcb & DFC_ISO_DEP_CID) != 0, response, response_capacity, response_len);
        }

        // A retryable random failure can only stage a native status byte or
        // its two-byte wrapped form. Preserve those bytes without copying the
        // full response buffer on every embedded exchange.
        uint8_t retry_response_before[DFC_ISO7816_STATUS_WORD_LENGTH];
        DfcByteBuf* tx = session->emulator->tx_buffer;
        if(!tx) {
            discard_prepared_pending_command(session);
            return DfcVirtualPiccStatusProtocolError;
        }
        memcpy(retry_response_before, tx->data, sizeof(retry_response_before));
        size_t apdu_response_len = 0;
        // Measured: only an ISO-chained read outgrows the card's own frame size.
        const size_t ins_at = inf_len > 1 && inf[0] == DFC_ISO7816_CLA_WRAPPER ? 1 : 0;
        session->pending_response_reader_frame =
            inf_len > ins_at && dfc_command_uses_iso_dep_response_chaining(inf[ins_at]);
#if DFC_ENABLE_SDM
        SdmBoundaryFacts sdm_facts = capture_sdm_boundary_facts(session, inf, inf_len);
#endif
        DfcVirtualPiccStatus status = virtual_picc_iso_dep_exchange(
            session, inf, inf_len, tx->data, sizeof(tx->data), &apdu_response_len, false);
        if(dfc_random_failure_is_retryable()) {
            memcpy(tx->data, retry_response_before, sizeof(retry_response_before));
            truncate_pending_command(session, pending_command_len_before);
            discard_prepared_pending_command(session);
            return DfcVirtualPiccStatusProtocolError;
        }
#if DFC_ENABLE_SDM
        finalize_standard_iso_sdm_boundary(
            session, sdm_facts, status, tx->data, apdu_response_len);
#endif
        if(status != DfcVirtualPiccStatusOk) {
            if(session->pending_command_len > sizeof(session->pending_command) &&
               !session->emulator->command_chain)
                truncate_pending_command(session, 0);
            else
                truncate_pending_command(session, pending_command_len_before);
            discard_prepared_pending_command(session);
            return status;
        }
        truncate_pending_command(session, 0);
        session->pending_response_len = apdu_response_len;
        tx->size_bytes = apdu_response_len;
        session->pending_response_offset = 0;
        if(offset > 1) {
            memcpy(session->pending_response_prefix, frame, offset);
            session->pending_response_prefix_len = offset;
        } else {
            session->pending_response_prefix_len = 0;
        }
        status = write_and_remember_iso_dep_response_block(
            session, response, response_capacity, response_len);
        if(status == DfcVirtualPiccStatusBufferTooSmall) {
            if(!stage_pending_command(session, frame, frame_len)) {
                clear_transport_storage(session);
                return DfcVirtualPiccStatusProtocolError;
            }
        } else {
            discard_prepared_pending_command(session);
            if(status == DfcVirtualPiccStatusOk)
                session->expected_pcd_sequence = sequence ^ DFC_ISO_DEP_SEQUENCE_BIT;
        }
        return status;
    }

    if(dfc_iso_dep_is_r_block(pcb)) {
        if(!iso_dep_cid_matches(session, frame, frame_len))
            return DfcVirtualPiccStatusProtocolError;
        // A direct-API retry waiting to be replayed is not a frame-level response
        // chain: an R-block must not advance the card's block number against it.
        if(direct_response_is_pending(session)) return DfcVirtualPiccStatusProtocolError;
        if(session->last_picc_block_len == 0) return DfcVirtualPiccStatusProtocolError;
        uint8_t current_sequence = (uint8_t)(session->picc_sequence ^ DFC_ISO_DEP_SEQUENCE_BIT);
        uint8_t received_sequence = (uint8_t)(pcb & DFC_ISO_DEP_SEQUENCE_BIT);
        if(received_sequence == current_sequence) {
            if(response_capacity < session->last_picc_block_len)
                return DfcVirtualPiccStatusBufferTooSmall;
            memcpy(response, session->last_picc_block, session->last_picc_block_len);
            *response_len = session->last_picc_block_len;
            return DfcVirtualPiccStatusOk;
        }
        if((pcb & DFC_ISO_DEP_R_NAK) != 0) {
            DfcVirtualPiccStatus nak_status = build_iso_dep_r_block(
                current_sequence,
                false,
                (pcb & DFC_ISO_DEP_CID) != 0,
                session->iso_dep_cid,
                response,
                response_capacity,
                response_len);
            if(nak_status == DfcVirtualPiccStatusOk) {
                memcpy(session->last_picc_block, response, *response_len);
                session->last_picc_block_len = *response_len;
            }
            return nak_status;
        }
        if(session->pending_response_len == 0) return DfcVirtualPiccStatusProtocolError;
        DfcVirtualPiccStatus status = write_and_remember_iso_dep_response_block(
            session, response, response_capacity, response_len);
        return status;
    }

    // Measured: S(DESELECT) and S(PARAMETERS) are answered above; every other
    // S-block, such as a WTX answer from the reader, is ignored.

    return DfcVirtualPiccStatusProtocolError;
}

#endif // DFC_ENABLE_DESFIRE_EMULATOR
