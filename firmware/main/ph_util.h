/*
 * PocketHunter firmware - small pure-C helpers (hex, base64, field validation).
 * No ESP-IDF dependencies: compiled into the host unit tests as well.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Hex-encode len bytes into out (2*len chars + NUL). upper selects A-F vs a-f. */
void ph_hex_encode(const uint8_t *in, size_t len, char *out, bool upper);

/* Decode exactly 2*out_len hex chars (either case). Returns false on any bad char or wrong length. */
bool ph_hex_decode(const char *in, size_t in_len, uint8_t *out, size_t out_len);

/* Standard base64 (RFC 4648, with '=' padding) decoder.
 * Returns the number of decoded bytes, or -1 on malformed input / insufficient space. */
int ph_b64_decode(const char *in, uint8_t *out, size_t out_cap);

/* true if s[0..len) is non-empty and consists only of [0-9a-f]. */
bool ph_is_lower_hex(const char *s, size_t len);

/* Canonical unsigned decimal: 1..max_digits digits, no sign, no leading zero (except "0"). */
bool ph_is_canonical_decimal(const char *s, size_t len, size_t max_digits);

/* PC label: 1..64 chars from [A-Za-z0-9._-]. */
bool ph_is_valid_label(const char *s, size_t len);

/* Device ID = first 8 bytes of SHA-256(pub) as 16 upper-case hex chars (+NUL). */
void ph_device_id_from_hash(const uint8_t sha256_of_pub[32], char out[17]);

#ifdef __cplusplus
}
#endif
