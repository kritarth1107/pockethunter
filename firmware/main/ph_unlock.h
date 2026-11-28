/*
 * PocketHunter firmware - UNLOCK token verification (Ed25519, vendor key).
 * Pure C on top of Monocypher; also built into the host tests.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Decode the base64 vendor public key (must be exactly 32 bytes). */
bool ph_unlock_parse_vendor_key(const char *b64, uint8_t out[32]);

/* RFC 8032 Ed25519 (SHA-512) verification of sig over msg with vendor_pub. */
bool ph_unlock_verify(const uint8_t vendor_pub[32], const uint8_t sig[64], const uint8_t *msg, size_t msg_len);

#ifdef __cplusplus
}
#endif
