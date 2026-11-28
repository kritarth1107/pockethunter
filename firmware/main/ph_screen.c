/*
 * PocketHunter firmware - screen layouts.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "ph_screen.h"

#include <stdio.h>
#include <string.h>

#include "ph_font.h"

void ph_fb_clear(uint8_t *fb)
{
    memset(fb, 0, PH_SCREEN_FB_SIZE);
}

void ph_fb_set_pixel(uint8_t *fb, int x, int y, bool on)
{
    if (x < 0 || y < 0 || x >= PH_SCREEN_W || y >= PH_SCREEN_H) {
        return;
    }
    uint8_t *b = &fb[(y / 8) * PH_SCREEN_W + x];
    uint8_t mask = (uint8_t)(1u << (y % 8));
    if (on) {
        *b |= mask;
    } else {
        *b &= (uint8_t)~mask;
    }
}

bool ph_fb_get_pixel(const uint8_t *fb, int x, int y)
{
    if (x < 0 || y < 0 || x >= PH_SCREEN_W || y >= PH_SCREEN_H) {
        return false;
    }
    return (fb[(y / 8) * PH_SCREEN_W + x] >> (y % 8)) & 1;
}

static void draw_char(uint8_t *fb, int x, int y, char c, int scale)
{
    if ((unsigned char)c < PH_FONT_FIRST || (unsigned char)c > PH_FONT_LAST) {
        c = '?';
    }
    const uint8_t *g = ph_font5x7[(unsigned char)c - PH_FONT_FIRST];
    for (int col = 0; col < PH_FONT_W; col++) {
        for (int row = 0; row < 8; row++) {
            if (!((g[col] >> row) & 1)) {
                continue;
            }
            for (int dx = 0; dx < scale; dx++) {
                for (int dy = 0; dy < scale; dy++) {
                    ph_fb_set_pixel(fb, x + col * scale + dx, y + row * scale + dy, true);
                }
            }
        }
    }
}

void ph_fb_text(uint8_t *fb, int x, int y, const char *text, int scale)
{
    if (scale < 1) {
        scale = 1;
    }
    for (; *text; text++) {
        draw_char(fb, x, y, *text, scale);
        x += PH_FONT_CELL * scale;
        if (x >= PH_SCREEN_W) {
            break;
        }
    }
}

void ph_fb_text_centered(uint8_t *fb, int y, const char *text, int scale)
{
    if (scale < 1) {
        scale = 1;
    }
    int len = (int)strlen(text);
    /* last cell has one blank column; do not count it when centring */
    int w = len * PH_FONT_CELL * scale - scale;
    int x = (PH_SCREEN_W - w) / 2;
    if (x < 0) {
        x = 0;
    }
    ph_fb_text(fb, x, y, text, scale);
}

static void fill_rect(uint8_t *fb, int x0, int y0, int x1, int y1, bool on)
{
    for (int y = y0; y <= y1; y++) {
        for (int x = x0; x <= x1; x++) {
            ph_fb_set_pixel(fb, x, y, on);
        }
    }
}

static void frame_rect(uint8_t *fb, int x0, int y0, int x1, int y1)
{
    for (int x = x0; x <= x1; x++) {
        ph_fb_set_pixel(fb, x, y0, true);
        ph_fb_set_pixel(fb, x, y1, true);
    }
    for (int y = y0; y <= y1; y++) {
        ph_fb_set_pixel(fb, x0, y, true);
        ph_fb_set_pixel(fb, x1, y, true);
    }
}

size_t ph_screen_wrap(const char *text, ph_screen_line_t *lines, size_t max_lines)
{
    size_t n = 0;
    size_t col = 0;
    if (max_lines == 0) {
        return 0;
    }
    memset(lines, 0, max_lines * sizeof(ph_screen_line_t));
    const char *p = text ? text : "";

    while (*p && n < max_lines) {
        /* skip leading spaces at the start of a line */
        if (col == 0) {
            while (*p == ' ') {
                p++;
            }
            if (!*p) {
                break;
            }
        }
        /* measure next word */
        const char *w = p;
        size_t wl = 0;
        while (w[wl] && w[wl] != ' ') {
            wl++;
        }
        size_t need = (col ? 1 : 0) + wl;
        if (col + need <= PH_SCREEN_COLS) {
            if (col) {
                lines[n][col++] = ' ';
            }
            for (size_t i = 0; i < wl; i++) {
                unsigned char c = (unsigned char)w[i];
                lines[n][col++] = (c >= 0x20 && c <= 0x7E) ? (char)c : '?';
            }
            p = w + wl;
            while (*p == ' ') {
                p++;
            }
            continue;
        }
        if (col == 0) {
            /* word longer than a whole line: hard split */
            for (size_t i = 0; i < PH_SCREEN_COLS; i++) {
                unsigned char c = (unsigned char)w[i];
                lines[n][col++] = (c >= 0x20 && c <= 0x7E) ? (char)c : '?';
            }
            p = w + PH_SCREEN_COLS;
        }
        /* next line */
        lines[n][col] = '\0';
        n++;
        col = 0;
    }
    if (col > 0 && n < max_lines) {
        lines[n][col] = '\0';
        n++;
    }
    return n;
}

static void draw_text_block(uint8_t *fb, int y, const char *text)
{
    ph_screen_line_t lines[PH_SCREEN_TEXT_LINES];
    size_t n = ph_screen_wrap(text, lines, PH_SCREEN_TEXT_LINES);
    for (size_t i = 0; i < n; i++) {
        ph_fb_text(fb, 0, y + (int)i * 8, lines[i], 1);
    }
}

void ph_screen_render_boot(uint8_t *fb, const char *device_id, const char *status)
{
    ph_fb_clear(fb);
    ph_fb_text_centered(fb, 4, "PocketHunter", 1);
    for (int x = 8; x < PH_SCREEN_W - 8; x++) {
        ph_fb_set_pixel(fb, x, 14, true);
    }
    ph_fb_text_centered(fb, 24, device_id ? device_id : "", 1);
    ph_fb_text_centered(fb, 44, status ? status : "Ready", 1);
}

void ph_screen_render_connected(uint8_t *fb)
{
    ph_fb_clear(fb);
    ph_fb_text_centered(fb, 2, "Connected", 2);
    draw_text_block(fb, 32, "Start the PC from this device, or open START-HERE");
}

void ph_screen_render_progress(uint8_t *fb, int pct, const char *text)
{
    ph_fb_clear(fb);
    if (pct >= 0) {
        if (pct > 100) {
            pct = 100;
        }
        /* bar: y 4..17, inner fill proportional to pct */
        frame_rect(fb, 0, 4, PH_SCREEN_W - 1, 17);
        int inner_w = PH_SCREEN_W - 4;
        int fill = inner_w * pct / 100;
        if (fill > 0) {
            fill_rect(fb, 2, 6, 2 + fill - 1, 15, true);
        }
        char buf[8];
        snprintf(buf, sizeof(buf), "%d%%", pct);
        ph_fb_text_centered(fb, 21, buf, 1);
        draw_text_block(fb, 40, text);
    } else {
        draw_text_block(fb, 20, text);
    }
}

void ph_screen_render_done(uint8_t *fb, const char *text)
{
    ph_fb_clear(fb);
    ph_fb_text_centered(fb, 2, "DONE", 3);
    draw_text_block(fb, 40, text);
}
