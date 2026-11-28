/*
 * PocketHunter firmware - SSD1306 128x64 OLED over I2C via the esp_lcd SSD1306 panel driver.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "ph_display.h"

#include <stdbool.h>
#include <string.h>

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "sdkconfig.h"

#if CONFIG_PH_OLED_ENABLE
#include "driver/i2c_master.h"
#include "esp_lcd_io_i2c.h"
#include "esp_lcd_panel_ops.h"
#include "esp_lcd_panel_ssd1306.h"
#endif

#include "ph_proto.h"
#include "ph_screen.h"

static const char *TAG = "ph_display";

typedef enum {
    SCR_BOOT,
    SCR_CONNECTED,
    SCR_PROGRESS,
    SCR_DONE,
} screen_t;

typedef struct {
    screen_t screen;
    int pct;
    char device_id[17];
    char status[24];
    char text[PH_PROTO_MAX_LINE + 1];
} state_t;

static SemaphoreHandle_t s_lock;
static TaskHandle_t s_task;
static state_t s_state = {.screen = SCR_BOOT, .status = "Starting"};

#if CONFIG_PH_OLED_ENABLE
static esp_lcd_panel_handle_t s_panel;
#endif

static void copy(char *dst, size_t cap, const char *src)
{
    size_t n = src ? strnlen(src, cap - 1) : 0;
    memcpy(dst, src ? src : "", n);
    dst[n] = '\0';
}

static void kick(void)
{
    if (s_task) {
        xTaskNotifyGive(s_task);
    }
}

static void update(void (*fn)(state_t *, const void *), const void *arg)
{
    if (!s_lock) {
        return;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    fn(&s_state, arg);
    xSemaphoreGive(s_lock);
    kick();
}

typedef struct {
    const char *id;
    const char *status;
} boot_arg_t;

static void do_boot(state_t *s, const void *a)
{
    const boot_arg_t *b = a;
    copy(s->device_id, sizeof(s->device_id), b->id);
    copy(s->status, sizeof(s->status), b->status);
}

static void do_connected(state_t *s, const void *a)
{
    (void)a;
    if (s->screen == SCR_BOOT) {
        s->screen = SCR_CONNECTED;
    }
}

static void do_disconnected(state_t *s, const void *a)
{
    (void)a;
    s->screen = SCR_BOOT;
}

typedef struct {
    int pct;
    const char *text;
} show_arg_t;

static void do_show(state_t *s, const void *a)
{
    const show_arg_t *sa = a;
    s->screen = SCR_PROGRESS;
    s->pct = sa->pct;
    copy(s->text, sizeof(s->text), sa->text);
}

static void do_done(state_t *s, const void *a)
{
    s->screen = SCR_DONE;
    copy(s->text, sizeof(s->text), a);
}

void ph_display_boot(const char *device_id, const char *status)
{
    boot_arg_t a = {device_id, status};
    update(do_boot, &a);
}

void ph_display_connected(void)
{
    update(do_connected, NULL);
}

void ph_display_disconnected(void)
{
    update(do_disconnected, NULL);
}

void ph_display_show(int pct, const char *text)
{
    show_arg_t a = {pct, text};
    update(do_show, &a);
}

void ph_display_done(const char *text)
{
    update(do_done, text);
}

static void render(const state_t *s, uint8_t *fb)
{
    switch (s->screen) {
    case SCR_BOOT:
        ph_screen_render_boot(fb, s->device_id, s->status);
        break;
    case SCR_CONNECTED:
        ph_screen_render_connected(fb);
        break;
    case SCR_PROGRESS:
        ph_screen_render_progress(fb, s->pct, s->text);
        break;
    case SCR_DONE:
        ph_screen_render_done(fb, s->text);
        break;
    }
}

static void display_task(void *arg)
{
    (void)arg;
    static uint8_t fb[PH_SCREEN_FB_SIZE];
    static state_t snap;
    for (;;) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        xSemaphoreTake(s_lock, portMAX_DELAY);
        snap = s_state;
        xSemaphoreGive(s_lock);
        render(&snap, fb);
#if CONFIG_PH_OLED_ENABLE
        if (s_panel) {
            esp_err_t err = esp_lcd_panel_draw_bitmap(s_panel, 0, 0, PH_SCREEN_W, PH_SCREEN_H, fb);
            if (err != ESP_OK) {
                ESP_LOGW(TAG, "draw: %s", esp_err_to_name(err));
            }
        }
#endif
    }
}

#if CONFIG_PH_OLED_ENABLE
static esp_err_t panel_init(void)
{
    i2c_master_bus_handle_t bus = NULL;
    i2c_master_bus_config_t bus_cfg = {
        .i2c_port = -1, /* any free controller */
        .sda_io_num = CONFIG_PH_OLED_SDA,
        .scl_io_num = CONFIG_PH_OLED_SCL,
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .glitch_ignore_cnt = 7,
        .flags.enable_internal_pullup = true, /* board already has 2.2k pull-ups on IO7/IO8 */
    };
    esp_err_t err = i2c_new_master_bus(&bus_cfg, &bus);
    if (err != ESP_OK) {
        return err;
    }
    err = i2c_master_probe(bus, CONFIG_PH_OLED_ADDR, 50);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "no OLED at 0x%02x (%s) - running without display", CONFIG_PH_OLED_ADDR, esp_err_to_name(err));
        i2c_del_master_bus(bus);
        return err;
    }

    esp_lcd_panel_io_handle_t io = NULL;
    esp_lcd_panel_io_i2c_config_t io_cfg = {
        .dev_addr = CONFIG_PH_OLED_ADDR,
        .scl_speed_hz = CONFIG_PH_OLED_I2C_HZ,
        .control_phase_bytes = 1, /* SSD1306 control byte */
        .lcd_cmd_bits = 8,
        .lcd_param_bits = 8,
        .dc_bit_offset = 6,       /* Co=0, D/C# = bit 6 */
    };
    err = esp_lcd_new_panel_io_i2c(bus, &io_cfg, &io);
    if (err != ESP_OK) {
        return err;
    }
    esp_lcd_panel_ssd1306_config_t ssd_cfg = {.height = PH_SCREEN_H};
    esp_lcd_panel_dev_config_t panel_cfg = {
        .bits_per_pixel = 1,
        .reset_gpio_num = -1,
        .vendor_config = &ssd_cfg,
    };
    err = esp_lcd_new_panel_ssd1306(io, &panel_cfg, &s_panel);
    if (err != ESP_OK) {
        return err;
    }
    err = esp_lcd_panel_reset(s_panel);
    if (err == ESP_OK) {
        err = esp_lcd_panel_init(s_panel);
    }
#if CONFIG_PH_OLED_ROTATE_180
    if (err == ESP_OK) {
        err = esp_lcd_panel_mirror(s_panel, true, true);
    }
#endif
    if (err == ESP_OK) {
        err = esp_lcd_panel_disp_on_off(s_panel, true);
    }
    if (err != ESP_OK) {
        esp_lcd_panel_del(s_panel);
        s_panel = NULL;
    }
    return err;
}
#endif

esp_err_t ph_display_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    if (!s_lock) {
        return ESP_ERR_NO_MEM;
    }
#if CONFIG_PH_OLED_ENABLE
    esp_err_t err = panel_init();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "OLED init failed: %s", esp_err_to_name(err));
    }
#endif
    if (xTaskCreate(display_task, "ph_disp", 4096, NULL, 2, &s_task) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    kick();
    return ESP_OK;
}
