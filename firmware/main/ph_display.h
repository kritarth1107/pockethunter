/*
 * PocketHunter firmware - SSD1306 OLED (esp_lcd) with the screen states from the protocol spec.
 * All setters are non-blocking (safe from the TinyUSB task); a display task does the I2C work.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#pragma once

#include "esp_err.h"

/* Initialise the panel (a missing OLED is not fatal) and start the display task. */
esp_err_t ph_display_init(void);

/* "PocketHunter" / device ID / status (e.g. "Ready", "No SD card"). */
void ph_display_boot(const char *device_id, const char *status);
/* Host configured the device: shows "Connected" unless a SHOW/DONE screen is already up. */
void ph_display_connected(void);
/* Host gone (bus reset / unplug while powered from the other port): back to the boot screen. */
void ph_display_disconnected(void);
/* SHOW: progress bar (pct 0..100, or < 0 for none) and text. */
void ph_display_show(int pct, const char *text);
/* DONE: big DONE and text. */
void ph_display_done(const char *text);
