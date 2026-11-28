/*
 * PocketHunter firmware - embedded 5x7 font (6x8 cell).
 * SPDX-License-Identifier: AGPL-3.0-or-later (glyph data: BSD, see ph_font.c)
 */
#pragma once

#include <stdint.h>

#define PH_FONT_FIRST 0x20
#define PH_FONT_LAST  0x7E
#define PH_FONT_W     5   /* glyph width in pixels */
#define PH_FONT_CELL  6   /* advance per character */

extern const uint8_t ph_font5x7[PH_FONT_LAST - PH_FONT_FIRST + 1][5];
