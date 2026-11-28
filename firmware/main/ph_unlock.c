/*
 * PocketHunter firmware - UNLOCK token verification (Ed25519, vendor key).
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "ph_unlock.h"

#include "monocypher-ed25519.h"
#include "ph_util.h"

bool ph_unlock_parse_vendor_key(const char *b64, uint8_t out[32])
{
    uint8_t tmp[48];
    int n = ph_b64_decode(b64, tmp, sizeof(tmp));
    if (n != 32) {
        return false;
    }
    for (int i = 0; i < 32; i++) {
        out[i] = tmp[i];
    }
    return true;
}

bool ph_unlock_verify(const uint8_t vendor_pub[32], const uint8_t sig[64], const uint8_t *msg, size_t msg_len)
{
    /* crypto_ed25519_check returns 0 for a valid signature, -1 otherwise. It rejects
     * non-canonical S (malleability) and is constant-time with respect to the signature. */
    return crypto_ed25519_check(sig, vendor_pub, msg, msg_len) == 0;
}
