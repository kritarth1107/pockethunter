/*
 * PocketHunter firmware - monotonic 32-bit counter in NVS.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

/* Open the counter (creates it with 0 on first boot unless the wipe guard trips).
 * production = device signs with an eFuse key: allows burning the wipe-guard marker. */
esp_err_t ph_counter_init(bool production);

/* 0 on success. */
int ph_counter_get(uint32_t *value);

/* Increment, commit to flash, return new value. Never wraps. 0 on success. */
int ph_counter_increment(uint32_t *new_value);

/* true if the counter is usable (initialised and not tripped by the wipe guard). */
bool ph_counter_ok(void);
