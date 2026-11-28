/*
 * PocketHunter firmware - screen layouts rendered into a 128x64 1-bpp framebuffer
 * (SSD1306 page layout: byte index = page*128 + x, bit = y % 8).
 * Pure C (no ESP-IDF), unit-tested on the host.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PH_SCREEN_W        128
#define PH_SCREEN_H        64
#define PH_SCREEN_FB_SIZE  (PH_SCREEN_W * PH_SCREEN_H / 8)
#define PH_SCREEN_COLS     21   /* 6-px cells */
#define PH_SCREEN_TEXT_LINES 3  /* SHOW / DONE text area */

typedef char ph_screen_line_t[PH_SCREEN_COLS + 1];

/* Word-wrap text into at most max_lines lines of PH_SCREEN_COLS characters. Words longer
 * than a line are hard-split. Non-printable characters become '?'. Returns lines used. */
size_t ph_screen_wrap(const char *text, ph_screen_line_t *lines, size_t max_lines);

void ph_fb_clear(uint8_t *fb);
void ph_fb_set_pixel(uint8_t *fb, int x, int y, bool on);
bool ph_fb_get_pixel(const uint8_t *fb, int x, int y);
/* Draw text with the 5x7 font, top-left at (x, y), integer scale >= 1. */
void ph_fb_text(uint8_t *fb, int x, int y, const char *text, int scale);
void ph_fb_text_centered(uint8_t *fb, int y, const char *text, int scale);

/* Screen states (docs/DEVICE-PROTOCOL.md, "Screen states"). */
void ph_screen_render_boot(uint8_t *fb, const char *device_id, const char *status);
void ph_screen_render_connected(uint8_t *fb);
void ph_screen_render_progress(uint8_t *fb, int pct /* 0..100 or <0 for none */, const char *text);
void ph_screen_render_done(uint8_t *fb, const char *text);

#ifdef __cplusplus
}
#endif
