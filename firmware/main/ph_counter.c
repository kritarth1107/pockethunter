/*
 * PocketHunter firmware - monotonic 32-bit counter in NVS.
 *
 * The counter lives in the "ph" namespace of the default NVS partition. With flash encryption
 * enabled, NVS encryption (CONFIG_NVS_ENCRYPTION) must be enabled as well so the value cannot
 * be edited offline; NVS writes are power-fail safe (an interrupted commit keeps the old value).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "ph_counter.h"

#include <string.h>

#include "esp_efuse.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"
#include "sdkconfig.h"

static const char *TAG = "ph_counter";

#define NVS_NS   "ph"
#define NVS_KEY  "ctr"

static SemaphoreHandle_t s_lock;
static nvs_handle_t s_nvs;
static uint32_t s_value;
static bool s_ok;

#if CONFIG_PH_COUNTER_WIPE_GUARD
/* "PHC1" at the start of eFuse BLOCK3 (USER_DATA) marks a production device whose counter has
 * been created. It is burned by this firmware right after the counter is first committed. */
static const uint8_t k_marker[4] = {'P', 'H', 'C', '1'};

static bool marker_present(void)
{
    uint8_t m[4] = {0};
    if (esp_efuse_read_block(EFUSE_BLK_USER_DATA, m, 0, 32) != ESP_OK) {
        return false;
    }
    return memcmp(m, k_marker, sizeof(m)) == 0;
}

static void burn_marker(void)
{
    uint8_t blk[32];
    if (esp_efuse_read_block(EFUSE_BLK_USER_DATA, blk, 0, 256) != ESP_OK) {
        return;
    }
    for (size_t i = 0; i < sizeof(blk); i++) {
        if (blk[i]) {
            /* BLOCK3 already holds other data: RS-coded blocks can only be written once */
            ESP_LOGW(TAG, "eFuse USER_DATA not empty - counter wipe guard marker not burned");
            return;
        }
    }
    esp_err_t err = esp_efuse_write_block(EFUSE_BLK_USER_DATA, k_marker, 0, 32);
    ESP_LOGW(TAG, "burned counter wipe-guard marker into eFuse USER_DATA: %s", esp_err_to_name(err));
}
#endif

esp_err_t ph_counter_init(bool production)
{
    s_lock = xSemaphoreCreateMutex();
    if (!s_lock) {
        return ESP_ERR_NO_MEM;
    }
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &s_nvs);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nvs_open: %s", esp_err_to_name(err));
        return err;
    }
    err = nvs_get_u32(s_nvs, NVS_KEY, &s_value);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
#if CONFIG_PH_COUNTER_WIPE_GUARD
        if (marker_present()) {
            ESP_LOGE(TAG, "counter missing on a provisioned device (NVS erased?) - refusing to restart at 0");
            return ESP_ERR_INVALID_STATE;
        }
#endif
        s_value = 0;
        err = nvs_set_u32(s_nvs, NVS_KEY, s_value);
        if (err == ESP_OK) {
            err = nvs_commit(s_nvs);
        }
        ESP_LOGI(TAG, "counter created");
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "counter: %s", esp_err_to_name(err));
        return err;
    }
#if CONFIG_PH_COUNTER_WIPE_GUARD
    if (production && !marker_present()) {
        burn_marker();
    }
#else
    (void)production;
#endif
    s_ok = true;
    ESP_LOGI(TAG, "counter=%lu", (unsigned long)s_value);
    return ESP_OK;
}

bool ph_counter_ok(void)
{
    return s_ok;
}

int ph_counter_get(uint32_t *value)
{
    if (!s_ok) {
        return -1;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    *value = s_value;
    xSemaphoreGive(s_lock);
    return 0;
}

int ph_counter_increment(uint32_t *new_value)
{
    if (!s_ok) {
        return -1;
    }
    int rc = -1;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_value != UINT32_MAX) {
        uint32_t next = s_value + 1;
        esp_err_t err = nvs_set_u32(s_nvs, NVS_KEY, next);
        if (err == ESP_OK) {
            err = nvs_commit(s_nvs);
        }
        if (err == ESP_OK) {
            /* read back: the value must be durable before it is used in a signature */
            uint32_t check = 0;
            err = nvs_get_u32(s_nvs, NVS_KEY, &check);
            if (err == ESP_OK && check == next) {
                s_value = next;
                *new_value = next;
                rc = 0;
            }
        }
        if (rc != 0) {
            ESP_LOGE(TAG, "counter write failed: %s", esp_err_to_name(err));
        }
    }
    xSemaphoreGive(s_lock);
    return rc;
}
