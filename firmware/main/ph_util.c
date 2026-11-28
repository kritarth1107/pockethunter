/*
 * PocketHunter firmware - small pure-C helpers.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "ph_util.h"

#include <string.h>

void ph_hex_encode(const uint8_t *in, size_t len, char *out, bool upper)
{
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 0x0F];
    }
    out[2 * len] = '\0';
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

bool ph_hex_decode(const char *in, size_t in_len, uint8_t *out, size_t out_len)
{
    if (in_len != 2 * out_len) {
        return false;
    }
    for (size_t i = 0; i < out_len; i++) {
        int hi = hex_nibble(in[2 * i]);
        int lo = hex_nibble(in[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static int b64_value(char c)
{
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
        return c - '0' + 52;
    }
    if (c == '+') {
        return 62;
    }
    if (c == '/') {
        return 63;
    }
    return -1;
}

int ph_b64_decode(const char *in, uint8_t *out, size_t out_cap)
{
    size_t len = strlen(in);
    if (len == 0 || (len % 4) != 0) {
        return -1;
    }
    size_t o = 0;
    for (size_t i = 0; i < len; i += 4) {
        int v[4];
        int pad = 0;
        for (int k = 0; k < 4; k++) {
            char c = in[i + k];
            if (c == '=') {
                /* padding only allowed in the last quartet, positions 2 and 3 */
                if (i + 4 != len || k < 2) {
                    return -1;
                }
                v[k] = 0;
                pad++;
            } else {
                if (pad) {
                    return -1; /* data after padding */
                }
                v[k] = b64_value(c);
                if (v[k] < 0) {
                    return -1;
                }
            }
        }
        uint32_t triple = ((uint32_t)v[0] << 18) | ((uint32_t)v[1] << 12) | ((uint32_t)v[2] << 6) | (uint32_t)v[3];
        int nbytes = 3 - pad;
        if (o + (size_t)nbytes > out_cap) {
            return -1;
        }
        out[o++] = (uint8_t)(triple >> 16);
        if (nbytes > 1) {
            out[o++] = (uint8_t)(triple >> 8);
        }
        if (nbytes > 2) {
            out[o++] = (uint8_t)triple;
        }
    }
    return (int)o;
}

bool ph_is_lower_hex(const char *s, size_t len)
{
    if (len == 0) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

bool ph_is_canonical_decimal(const char *s, size_t len, size_t max_digits)
{
    if (len == 0 || len > max_digits) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
    }
    if (len > 1 && s[0] == '0') {
        return false;
    }
    return true;
}

bool ph_is_valid_label(const char *s, size_t len)
{
    if (len < 1 || len > 64) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

void ph_device_id_from_hash(const uint8_t sha256_of_pub[32], char out[17])
{
    ph_hex_encode(sha256_of_pub, 8, out, true);
}
