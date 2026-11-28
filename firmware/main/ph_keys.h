/*
 * PocketHunter firmware - device key (ECDSA P-256).
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

/* Load the eFuse key (keysrc=efuse) or the NVS development key (keysrc=dev, created on first
 * boot), export the public key and run a sign/verify self-test. */
esp_err_t ph_keys_init(void);

const uint8_t *ph_keys_pub(void);       /* 65 bytes, 04||X||Y */
const char *ph_keys_device_id(void);    /* 16 upper-case hex chars */
const char *ph_keys_source(void);       /* "efuse" or "dev" */

/* ECDSA P-256 signature over SHA-256(msg), DER encoded. 0 on success. */
int ph_keys_sign(const uint8_t *msg, size_t msg_len, uint8_t *der, size_t der_cap, size_t *der_len);
