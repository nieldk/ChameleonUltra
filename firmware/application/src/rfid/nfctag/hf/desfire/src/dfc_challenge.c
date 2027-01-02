/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_challenge.h"

#include <string.h>

#include "dfc_base.h"
#include "dfc_crypto.h"

bool dfc_cipher_cbc(
    DfcCipher cipher,
    bool encrypt,
    const uint8_t* key,
    size_t key_len,
    uint8_t* iv,
    const uint8_t* input,
    uint8_t* output,
    size_t length) {
    return cipher == DfcCipherAes ?
               dfc_crypto_aes_cbc(encrypt, key, key_len, iv, input, output, length) :
               dfc_crypto_des_cbc(encrypt, key, key_len, iv, input, output, length);
}

bool dfc_challenge_rotation_matches(
    const uint8_t* challenge,
    const uint8_t* rotated,
    size_t length) {
    if(length == 0) return false;
    uint8_t difference = challenge[0] ^ rotated[length - 1];
    for(size_t i = 1; i < length; i++)
        difference |= challenge[i] ^ rotated[i - 1];
    return difference == 0;
}

DfcChallengeResult dfc_challenge_open_token(
    DfcCipher cipher,
    const uint8_t* key,
    size_t key_len,
    uint8_t* iv,
    const uint8_t* random_b,
    size_t challenge_len,
    const uint8_t* token,
    uint8_t* clear) {
    if(!dfc_cipher_cbc(cipher, false, key, key_len, iv, token, clear, challenge_len * 2))
        return DfcChallengeCipherFailed;
    return dfc_challenge_rotation_matches(random_b, clear + challenge_len, challenge_len) ?
               DfcChallengeAccepted :
               DfcChallengeRejected;
}

bool dfc_challenge_seal_answer(
    DfcCipher cipher,
    const uint8_t* key,
    size_t key_len,
    uint8_t* iv,
    uint8_t* random_a,
    size_t challenge_len,
    uint8_t* answer) {
    dfc_rotate_left(random_a, challenge_len);
    return dfc_cipher_cbc(cipher, true, key, key_len, iv, random_a, answer, challenge_len);
}

bool dfc_challenge_seal_token(
    DfcCipher cipher,
    const uint8_t* key,
    size_t key_len,
    uint8_t* iv,
    const uint8_t* random_a,
    const uint8_t* random_b,
    size_t challenge_len,
    uint8_t* token) {
    memcpy(token, random_a, challenge_len);
    memcpy(token + challenge_len, random_b, challenge_len);
    dfc_rotate_left(token + challenge_len, challenge_len);
    bool sealed = dfc_cipher_cbc(cipher, true, key, key_len, iv, token, token, 2 * challenge_len);
    if(!sealed) dfc_secure_wipe(token, 2 * challenge_len);
    return sealed;
}

DfcChallengeResult dfc_challenge_check_answer(
    DfcCipher cipher,
    const uint8_t* key,
    size_t key_len,
    uint8_t* iv,
    const uint8_t* random_a,
    size_t challenge_len,
    const uint8_t* answer) {
    uint8_t rotated[DFC_CHALLENGE_MAX];
    if(challenge_len > sizeof(rotated)) return DfcChallengeCipherFailed;
    DfcChallengeResult result = DfcChallengeCipherFailed;
    if(dfc_cipher_cbc(cipher, false, key, key_len, iv, answer, rotated, challenge_len))
        result = dfc_challenge_rotation_matches(random_a, rotated, challenge_len) ?
                     DfcChallengeAccepted :
                     DfcChallengeRejected;
    dfc_secure_wipe(rotated, sizeof(rotated));
    return result;
}
