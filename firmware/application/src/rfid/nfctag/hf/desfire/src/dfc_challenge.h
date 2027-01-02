/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * The three-pass challenge handshake shared by DES and AES cards.
 *
 * The card sends E(RndB); the reader answers E(RndA || RndB'); the card proves
 * itself with E(RndA'), where ' rotates left by one octet. Cards differ in
 * cipher, challenge length and where each message's chaining value comes from,
 * so the caller owns the IV: leave it alone to keep chaining, or clear it
 * between calls to start each message from zero.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DFC_CHALLENGE_MAX 16

typedef enum {
    DfcCipherDes, // Single DES, 2K3DES or 3K3DES, by key length
    DfcCipherAes,
} DfcCipher;

typedef enum {
    DfcChallengeAccepted,
    DfcChallengeRejected, // The token does not carry the rotated challenge
    DfcChallengeCipherFailed,
} DfcChallengeResult;

// CBC in the selected cipher. `iv` holds one cipher block and is left at the
// final chaining value. Input and output may be the same buffer.
bool dfc_cipher_cbc(
    DfcCipher cipher,
    bool encrypt,
    const uint8_t* key,
    size_t key_len,
    uint8_t* iv,
    const uint8_t* input,
    uint8_t* output,
    size_t length);

// Whether `rotated` is `challenge` rotated left by one octet, in constant time.
bool dfc_challenge_rotation_matches(
    const uint8_t* challenge,
    const uint8_t* rotated,
    size_t length);

// Decrypts the reader's token into `clear` (twice `challenge_len` octets, RndA
// first) and checks the challenge in it. The caller wipes `clear`.
DfcChallengeResult dfc_challenge_open_token(
    DfcCipher cipher,
    const uint8_t* key,
    size_t key_len,
    uint8_t* iv,
    const uint8_t* random_b,
    size_t challenge_len,
    const uint8_t* token,
    uint8_t* clear);

// Rotates RndA in place and encrypts it as the card's answer.
bool dfc_challenge_seal_answer(
    DfcCipher cipher,
    const uint8_t* key,
    size_t key_len,
    uint8_t* iv,
    uint8_t* random_a,
    size_t challenge_len,
    uint8_t* answer);

// The reader's half, once it has decrypted the card's challenge. Encrypts RndA and the
// rotated RndB into `token`, twice `challenge_len` octets.
bool dfc_challenge_seal_token(
    DfcCipher cipher,
    const uint8_t* key,
    size_t key_len,
    uint8_t* iv,
    const uint8_t* random_a,
    const uint8_t* random_b,
    size_t challenge_len,
    uint8_t* token);
// Whether the card's answer proves that it knows the key.
DfcChallengeResult dfc_challenge_check_answer(
    DfcCipher cipher,
    const uint8_t* key,
    size_t key_len,
    uint8_t* iv,
    const uint8_t* random_a,
    size_t challenge_len,
    const uint8_t* answer);
