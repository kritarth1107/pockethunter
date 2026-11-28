/*
 * PocketHunter collector device firmware - ESP32-P4 (DFRobot FireBeetle 2 ESP32-P4, DFR1172).
 *
 * USB High-Speed composite device:
 *   - MSC, one LUN = the whole SD card: MBR + partition 1 PH-SYSTEM (sectors [0, sys) refuse
 *     writes unless UNLOCKed / factory mode) + partition 2 PH-EVIDENCE (read-write)
 *   - CDC-ACM control port speaking the PH1 line protocol (docs/DEVICE-PROTOCOL.md)
 *
 * Copyright (C) PocketHunter contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include <string.h>

#include "driver/gpio.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "sdkconfig.h"

#include "ph_counter.h"
#include "ph_display.h"
#include "ph_keys.h"
#include "ph_proto.h"
#include "ph_storage.h"
#include "ph_unlock.h"
#include "ph_usb.h"
#include "ph_version.h"

static const char *TAG = "pockethunter";

static uint8_t s_vendor_pub[32];
static bool s_vendor_pub_ok;
static ph_proto_t s_proto;

/* ---- protocol callbacks ----------------------------------------------------------------- */

static int op_sign(void *ctx, const uint8_t *msg, size_t len, uint8_t *der, size_t cap, size_t *der_len)
{
    (void)ctx;
    return ph_keys_sign(msg, len, der, cap, der_len);
}

static bool op_verify_unlock(void *ctx, const uint8_t sig[64], const uint8_t *msg, size_t len)
{
    (void)ctx;
    return s_vendor_pub_ok && ph_unlock_verify(s_vendor_pub, sig, msg, len);
}

static int op_counter_get(void *ctx, uint32_t *v)
{
    (void)ctx;
    return ph_counter_get(v);
}

static int op_counter_increment(void *ctx, uint32_t *v)
{
    (void)ctx;
    return ph_counter_increment(v);
}

static void op_sys_set_unlocked(void *ctx, bool unlocked)
{
    (void)ctx;
    ph_storage_set_sys_unlocked(unlocked);
}

static bool op_sys_is_writable(void *ctx)
{
    (void)ctx;
    return ph_storage_sys_writable();
}

static void op_storage_sectors(void *ctx, uint32_t *disk, uint32_t *sys)
{
    (void)ctx;
    *disk = ph_storage_disk_sectors();
    *sys = ph_storage_sys_sectors();
}

static void op_show(void *ctx, int pct, const char *text)
{
    (void)ctx;
    ph_display_show(pct, text);
}

static void op_done(void *ctx, const char *text)
{
    (void)ctx;
    ph_display_done(text);
}

static void op_write(void *ctx, const char *line, size_t len)
{
    (void)ctx;
    ph_usb_cdc_write(line, len);
}

static const ph_proto_ops_t s_ops = {
    .sign = op_sign,
    .verify_unlock = op_verify_unlock,
    .counter_get = op_counter_get,
    .counter_increment = op_counter_increment,
    .sys_set_unlocked = op_sys_set_unlocked,
    .sys_is_writable = op_sys_is_writable,
    .storage_sectors = op_storage_sectors,
    .show = op_show,
    .done = op_done,
    .write = op_write,
};

/* ---- tasks ---------------------------------------------------------------------------- */

static void proto_task(void *arg)
{
    (void)arg;
    uint8_t buf[256];
    for (;;) {
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(100));
        if (ph_usb_take_port_closed()) {
            ph_proto_reset_line(&s_proto);
        }
        size_t n;
        while ((n = ph_usb_cdc_read(buf, sizeof(buf))) > 0) {
            ph_proto_feed(&s_proto, buf, n);
        }
    }
}

/* Keeps the boot screen status in sync with the card and handles the BOOT button
 * (hold 2 s = LOCK). */
static void housekeeping_task(void *arg)
{
    (void)arg;
    const char *last_status = NULL;
#if CONFIG_PH_BUTTON_GPIO >= 0
    int held_ms = 0;
#endif
    for (;;) {
        const char *status = ph_counter_ok() ? ph_storage_status() : "Counter error";
        if (status != last_status) {
            ph_display_boot(ph_keys_device_id(), status);
            last_status = status;
        }
#if CONFIG_PH_BUTTON_GPIO >= 0
        if (gpio_get_level((gpio_num_t)CONFIG_PH_BUTTON_GPIO) == 0) {
            held_ms += 50;
            if (held_ms == 2000) {
                ESP_LOGI(TAG, "button: protected sectors locked");
                ph_storage_set_sys_unlocked(false);
            }
        } else {
            held_ms = 0;
        }
#endif
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

/* ---- main -------------------------------------------------------------------------------- */

void app_main(void)
{
#if CONFIG_PH_FACTORY_MODE
    ESP_LOGW(TAG, "PocketHunter firmware %s - FACTORY MODE: protected sectors always writable", PH_FW_VERSION);
#else
    ESP_LOGI(TAG, "PocketHunter firmware %s", PH_FW_VERSION);
#endif

    ESP_ERROR_CHECK(ph_display_init());
    ph_display_boot("", "Starting");

    /* NVS holds the counter (and the dev key). Never erase it automatically: that would
     * reset the counter. With CONFIG_NVS_ENCRYPTION this also sets up the encryption keys. */
    esp_err_t err = nvs_flash_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "NVS init failed: %s - halting", esp_err_to_name(err));
        ph_display_boot("", "NVS error");
        vTaskDelay(portMAX_DELAY);
    }

    err = ph_keys_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "device key unavailable: %s - halting", esp_err_to_name(err));
        ph_display_boot("", "Key error");
        vTaskDelay(portMAX_DELAY);
    }

    if (ph_counter_init(strcmp(ph_keys_source(), "efuse") == 0) != ESP_OK) {
        /* keep running (storage still usable) but INFO/SEAL/UNLOCK answer "ERR counter" */
        ESP_LOGE(TAG, "counter unavailable");
    }

    s_vendor_pub_ok = ph_unlock_parse_vendor_key(CONFIG_PH_VENDOR_PUBKEY_B64, s_vendor_pub);
    if (!s_vendor_pub_ok) {
        ESP_LOGE(TAG, "PH_VENDOR_PUBKEY_B64 is not a 32-byte base64 key: UNLOCK disabled");
    }

    err = ph_storage_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "SD host init failed: %s", esp_err_to_name(err));
    }

#if CONFIG_PH_BUTTON_GPIO >= 0
    gpio_config_t btn = {
        .pin_bit_mask = 1ULL << CONFIG_PH_BUTTON_GPIO,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
    };
    gpio_config(&btn);
#endif

    ph_proto_init(&s_proto, &s_ops, NULL, ph_keys_pub(), ph_keys_device_id(), ph_keys_source(), PH_FW_VERSION);

    TaskHandle_t proto = NULL;
    if (xTaskCreatePinnedToCore(proto_task, "ph_proto", 8192, NULL, 5, &proto, 0) != pdPASS) {
        ESP_LOGE(TAG, "cannot start protocol task");
        vTaskDelay(portMAX_DELAY);
    }
    xTaskCreate(housekeeping_task, "ph_house", 3072, NULL, 2, NULL);

    ESP_ERROR_CHECK(ph_usb_init(ph_keys_device_id(), proto));
    ESP_LOGI(TAG, "ready: id=%s keysrc=%s disk=%lu sys=%lu", ph_keys_device_id(), ph_keys_source(),
             (unsigned long)ph_storage_disk_sectors(), (unsigned long)ph_storage_sys_sectors());
}
