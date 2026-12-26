#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

/* EC operations for PACE. param_id is the BSI TR-03110 standardized domain
 * parameter: 12 NIST P-256 (uECC), 13 brainpoolP256r1, 15 NIST P-384,
 * 16 brainpoolP384r1 (tiny-crypto). Points are 04 || X || Y. */
#define EMRTD_EC_MAX_BYTES 48u
#define EMRTD_EC_MAX_POINT (1u + 2u * EMRTD_EC_MAX_BYTES)

/* Coordinate size, 0 if unsupported. */
size_t emrtd_ec_bytes(uint8_t param_id);
/* Random private scalar below the group order. */
bool emrtd_ec_scalar(uint8_t param_id, uint8_t *scalar);
/* scalar is emrtd_ec_bytes() long. base NULL means the generator. */
bool emrtd_ec_mul(uint8_t param_id, const uint8_t *scalar, const uint8_t *base, uint8_t *out);
bool emrtd_ec_add(uint8_t param_id, const uint8_t *a, const uint8_t *b, uint8_t *out);
