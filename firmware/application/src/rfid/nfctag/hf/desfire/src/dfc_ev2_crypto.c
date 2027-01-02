#include "dfc_ev2_crypto.h"

#include <string.h>

#if DFC_ENABLE_EV2_SECURE_MESSAGING

bool dfc_ev2_derive_session_keys(
    const uint8_t key[DFC_AES_KEY_LENGTH],
    const uint8_t random_a[DFC_EV2_RANDOM_LENGTH],
    const uint8_t random_b[DFC_EV2_RANDOM_LENGTH],
    uint8_t encryption_key[DFC_AES_KEY_LENGTH],
    uint8_t mac_key[DFC_AES_KEY_LENGTH]) {
    if(!key || !random_a || !random_b || !encryption_key || !mac_key) return false;
    bool success =
        dfc_aes_session_key(key, DFC_EV2_ENCRYPTION_LABEL, random_a, random_b, encryption_key) &&
        dfc_aes_session_key(key, DFC_EV2_MAC_LABEL, random_a, random_b, mac_key);
    if(!success) {
        memset(encryption_key, 0, DFC_AES_KEY_LENGTH);
        memset(mac_key, 0, DFC_AES_KEY_LENGTH);
    }
    return success;
}

bool dfc_ev2_wire_mac(
    const uint8_t key[DFC_AES_KEY_LENGTH],
    const uint8_t* input,
    size_t input_len,
    uint8_t output[DFC_WIRE_MAC_LENGTH]) {
    return dfc_aes_wire_mac(key, input, input_len, output);
}

bool dfc_ev2_mac(
    const uint8_t mac_key[DFC_AES_KEY_LENGTH],
    uint8_t lead,
    uint16_t counter,
    const uint8_t transaction_identifier[DFC_EV2_TRANSACTION_IDENTIFIER_LENGTH],
    const uint8_t* first,
    size_t first_len,
    const uint8_t* second,
    size_t second_len,
    uint8_t output[DFC_WIRE_MAC_LENGTH]) {
    if(!output) return false;
    if(first_len > DFC_EV2_MAC_DATA_MAX || second_len > DFC_EV2_MAC_DATA_MAX - first_len) {
        memset(output, 0, DFC_WIRE_MAC_LENGTH);
        return false;
    }
    return dfc_aes_session_mac(
        mac_key,
        lead,
        counter,
        transaction_identifier,
        first,
        first_len,
        second,
        second_len,
        output);
}

bool dfc_ev2_derive_iv(
    const uint8_t encryption_key[DFC_AES_KEY_LENGTH],
    DfcEv2Direction direction,
    uint16_t counter,
    const uint8_t transaction_identifier[DFC_EV2_TRANSACTION_IDENTIFIER_LENGTH],
    uint8_t iv[DFC_AES_KEY_LENGTH]) {
    if(!iv) return false;
    memset(iv, 0, DFC_AES_KEY_LENGTH);
    if(!encryption_key || !transaction_identifier) return false;
    uint8_t input[DFC_AES_KEY_LENGTH] = {0};
    uint8_t zero_iv[DFC_AES_KEY_LENGTH] = {0};
    if(direction == DfcEv2DirectionCommand) {
        input[0] = DFC_EV2_ENCRYPTION_LABEL_HIGH;
        input[1] = DFC_EV2_ENCRYPTION_LABEL_LOW;
    } else {
        input[0] = DFC_EV2_MAC_LABEL_HIGH;
        input[1] = DFC_EV2_MAC_LABEL_LOW;
    }
    memcpy(input + 2, transaction_identifier, DFC_EV2_TRANSACTION_IDENTIFIER_LENGTH);
    input[6] = (uint8_t)counter;
    input[7] = (uint8_t)(counter >> 8);
    bool ok = dfc_worker_aes_cbc_encrypt(
        encryption_key, DFC_AES_KEY_LENGTH, zero_iv, sizeof(input), input, iv);
    dfc_secure_wipe(input, sizeof(input));
    dfc_secure_wipe(zero_iv, sizeof(zero_iv));
    if(!ok) memset(iv, 0, DFC_AES_KEY_LENGTH);
    return ok;
}

bool dfc_ev2_encrypt_data(
    const uint8_t encryption_key[DFC_AES_KEY_LENGTH],
    DfcEv2Direction direction,
    uint16_t counter,
    const uint8_t transaction_identifier[DFC_EV2_TRANSACTION_IDENTIFIER_LENGTH],
    const uint8_t* clear,
    size_t clear_len,
    uint8_t* encrypted,
    size_t encrypted_capacity,
    size_t* encrypted_len) {
    if(!encrypted_len) return false;
    *encrypted_len = 0;
    if(!encryption_key || !transaction_identifier || !encrypted || (clear_len && !clear) ||
       clear_len == SIZE_MAX) {
        return false;
    }
    size_t padded_len = clear_len + 1;
    size_t remainder = padded_len % DFC_AES_KEY_LENGTH;
    size_t padding = remainder ? DFC_AES_KEY_LENGTH - remainder : 0;
    if(padded_len > SIZE_MAX - padding) return false;
    padded_len += padding;
    if(padded_len > encrypted_capacity || padded_len > DFC_EV2_MAC_DATA_MAX) return false;

    if(clear_len && encrypted != clear) memmove(encrypted, clear, clear_len);
    encrypted[clear_len] = DFC_EV2_PADDING_MARKER;
    memset(encrypted + clear_len + 1, 0, padded_len - clear_len - 1);
    uint8_t iv[DFC_AES_KEY_LENGTH];
    if(!dfc_ev2_derive_iv(encryption_key, direction, counter, transaction_identifier, iv) ||
       !dfc_worker_aes_cbc_encrypt(
           encryption_key, DFC_AES_KEY_LENGTH, iv, padded_len, encrypted, encrypted)) {
        dfc_secure_wipe(iv, sizeof(iv));
        dfc_secure_wipe(encrypted, padded_len);
        return false;
    }
    dfc_secure_wipe(iv, sizeof(iv));
    *encrypted_len = padded_len;
    return true;
}

bool dfc_ev2_decrypt_data(
    const uint8_t encryption_key[DFC_AES_KEY_LENGTH],
    DfcEv2Direction direction,
    uint16_t counter,
    const uint8_t transaction_identifier[DFC_EV2_TRANSACTION_IDENTIFIER_LENGTH],
    const uint8_t* encrypted,
    size_t encrypted_len,
    uint8_t* clear,
    size_t* clear_len,
    bool allow_unpadded) {
    if(!clear_len) return false;
    *clear_len = 0;
    if(!encryption_key || !transaction_identifier || !encrypted || !clear || encrypted_len == 0 ||
       encrypted_len > DFC_EV2_MAC_DATA_MAX || encrypted_len % DFC_AES_KEY_LENGTH != 0) {
        if(clear && encrypted_len <= DFC_EV2_MAC_DATA_MAX) dfc_secure_wipe(clear, encrypted_len);
        return false;
    }
    uint8_t iv[DFC_AES_KEY_LENGTH];
    if(!dfc_ev2_derive_iv(encryption_key, direction, counter, transaction_identifier, iv) ||
       !dfc_worker_aes_cbc_decrypt(
           encryption_key, DFC_AES_KEY_LENGTH, iv, encrypted_len, encrypted, clear)) {
        dfc_secure_wipe(iv, sizeof(iv));
        dfc_secure_wipe(clear, encrypted_len);
        return false;
    }
    dfc_secure_wipe(iv, sizeof(iv));
    size_t marker = encrypted_len;
    while(marker > 0 && clear[marker - 1] == 0)
        marker--;
    if(marker == 0 || clear[marker - 1] != DFC_EV2_PADDING_MARKER) {
        if(!allow_unpadded) {
            dfc_secure_wipe(clear, encrypted_len);
            return false;
        }
        *clear_len = encrypted_len;
        return true;
    }
    *clear_len = marker - 1;
    return true;
}

#endif // DFC_ENABLE_EV2_SECURE_MESSAGING
