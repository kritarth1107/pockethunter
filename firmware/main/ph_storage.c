/*
 * PocketHunter firmware - microSD card (SDMMC 4-bit) as one disk with a write-protected
 * system range [0, sys) (MBR + gap + partition 1).
 *
 * FireBeetle 2 ESP32-P4: TF slot on SDMMC slot 0 (IO_MUX pins), card VDD switched by an
 * AO3401 P-MOSFET on GPIO45 (SD1_PWRN, active low), IO bank powered by on-chip LDO_VO4.
 * The board has no card-detect switch, so presence is probed: a monitor task (re)initialises
 * the card while it is absent and polls CMD13 while it is idle.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "ph_storage.h"

#include <string.h>

#include "driver/gpio.h"
#include "driver/sdmmc_host.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "sd_pwr_ctrl_by_on_chip_ldo.h"
#include "sdkconfig.h"
#include "sdmmc_cmd.h"

#include "ph_guard.h"

static const char *TAG = "ph_storage";

/* SCSI sense data */
#define SK_NOT_READY        PH_SK_NOT_READY
#define SK_MEDIUM_ERROR     PH_SK_MEDIUM_ERROR
#define SK_ILLEGAL_REQUEST  PH_SK_ILLEGAL_REQUEST
#define SK_UNIT_ATTENTION   PH_SK_UNIT_ATTENTION
#define SK_DATA_PROTECT     PH_SK_DATA_PROTECT
#define ASC_MEDIUM_NOT_PRESENT      0x3A
#define ASC_MEDIUM_CHANGED          0x28  /* NOT READY TO READY CHANGE, MEDIUM MAY HAVE CHANGED */
#define ASC_WRITE_PROTECTED         PH_ASC_WRITE_PROTECTED
#define ASC_LBA_OUT_OF_RANGE        0x21
#define ASC_UNRECOVERED_READ_ERROR  0x11
#define ASC_WRITE_ERROR             0x0C

/* Protected sectors: MBR + gap (2048) + partition 1 */
#define SYS_SECTORS  ph_guard_sys_sectors(CONFIG_PH_SYS_SIZE_MB)
/* Partition 2 (evidence) must get at least 64 MiB. */
#define EVIDENCE_MIN_SECTORS (64u * 1024u * 1024u / PH_SECTOR_SIZE)

#define MONITOR_PERIOD_MS   1000
#define IDLE_BEFORE_POLL_US (1000 * 1000)

static SemaphoreHandle_t s_lock;
static sdmmc_host_t s_host;
static sdmmc_card_t s_card;
static sd_pwr_ctrl_handle_t s_ldo;

static volatile bool s_present;
static volatile bool s_too_small;
static uint32_t s_disk_sectors;
static volatile bool s_sys_unlocked;
static volatile bool s_unit_attention;
static volatile int64_t s_last_io_us;

static void card_power(bool on)
{
#if CONFIG_PH_SD_PWR_GPIO >= 0
#if CONFIG_PH_SD_PWR_ACTIVE_LOW
    gpio_set_level((gpio_num_t)CONFIG_PH_SD_PWR_GPIO, on ? 0 : 1);
#else
    gpio_set_level((gpio_num_t)CONFIG_PH_SD_PWR_GPIO, on ? 1 : 0);
#endif
#else
    (void)on;
#endif
}

static void raise_unit_attention(void)
{
    s_unit_attention = true;
}

/* Called with s_lock held. */
static bool try_card_init(bool power_cycle)
{
    if (power_cycle) {
        card_power(false);
        vTaskDelay(pdMS_TO_TICKS(100));
        card_power(true);
        vTaskDelay(pdMS_TO_TICKS(20));
    }
    /* back to identification mode for a fresh card */
    s_host.set_bus_width(s_host.slot, 1);
    s_host.set_card_clk(s_host.slot, SDMMC_FREQ_PROBING);

    memset(&s_card, 0, sizeof(s_card));
    esp_err_t err = sdmmc_card_init(&s_host, &s_card);
    if (err != ESP_OK) {
        ESP_LOGD(TAG, "card init: %s", esp_err_to_name(err));
        return false;
    }
    if (s_card.csd.sector_size != PH_SECTOR_SIZE) {
        ESP_LOGE(TAG, "unsupported sector size %d", s_card.csd.sector_size);
        return false;
    }
    uint32_t total = (uint32_t)s_card.csd.capacity;
    if (total < SYS_SECTORS + EVIDENCE_MIN_SECTORS) {
        ESP_LOGE(TAG, "card too small: %lu sectors, layout needs > %lu", (unsigned long)total,
                 (unsigned long)(SYS_SECTORS + EVIDENCE_MIN_SECTORS));
        s_too_small = true;
        return false;
    }
    s_too_small = false;
    s_disk_sectors = total;
    ESP_LOGI(TAG, "card %s: %lu sectors (%lu MiB), %lu kHz, protected [0, %lu)",
             s_card.cid.name, (unsigned long)total, (unsigned long)(total / 2048),
             (unsigned long)s_card.real_freq_khz, (unsigned long)SYS_SECTORS);
    return true;
}

static void mark_absent(const char *why)
{
    if (s_present) {
        ESP_LOGW(TAG, "card lost (%s)", why);
    }
    s_present = false;
    s_disk_sectors = 0;
    raise_unit_attention();
}

static void monitor_task(void *arg)
{
    (void)arg;
    bool first = true;
    for (;;) {
        xSemaphoreTake(s_lock, portMAX_DELAY);
        if (!s_present) {
            if (try_card_init(!first)) {
                s_present = true;
                raise_unit_attention();
            }
            first = false;
        } else if (esp_timer_get_time() - s_last_io_us > IDLE_BEFORE_POLL_US) {
            if (sdmmc_get_status(&s_card) != ESP_OK) {
                mark_absent("no response to CMD13");
            }
        }
        xSemaphoreGive(s_lock);
        vTaskDelay(pdMS_TO_TICKS(MONITOR_PERIOD_MS));
    }
}

esp_err_t ph_storage_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    if (!s_lock) {
        return ESP_ERR_NO_MEM;
    }

#if CONFIG_PH_SD_PWR_GPIO >= 0
    gpio_config_t pwr = {
        .pin_bit_mask = 1ULL << CONFIG_PH_SD_PWR_GPIO,
        .mode = GPIO_MODE_OUTPUT,
    };
    ESP_ERROR_CHECK(gpio_config(&pwr));
    card_power(true);
#endif

    s_host = (sdmmc_host_t)SDMMC_HOST_DEFAULT();
    s_host.slot = CONFIG_PH_SD_SLOT;
    s_host.max_freq_khz = CONFIG_PH_SD_FREQ_KHZ;

#if CONFIG_PH_SD_LDO_CHAN > 0
    sd_pwr_ctrl_ldo_config_t ldo = {.ldo_chan_id = CONFIG_PH_SD_LDO_CHAN};
    esp_err_t err = sd_pwr_ctrl_new_on_chip_ldo(&ldo, &s_ldo);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "LDO_VO%d for SD IO: %s", CONFIG_PH_SD_LDO_CHAN, esp_err_to_name(err));
        return err;
    }
    s_host.pwr_ctrl_handle = s_ldo;
#else
    esp_err_t err;
#endif

    err = s_host.init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "sdmmc host init: %s", esp_err_to_name(err));
        return err;
    }

    sdmmc_slot_config_t slot = SDMMC_SLOT_CONFIG_DEFAULT();
    slot.width = 4;
#if CONFIG_PH_SD_SLOT == 1
    slot.clk = CONFIG_PH_SD_PIN_CLK;
    slot.cmd = CONFIG_PH_SD_PIN_CMD;
    slot.d0 = CONFIG_PH_SD_PIN_D0;
    slot.d1 = CONFIG_PH_SD_PIN_D1;
    slot.d2 = CONFIG_PH_SD_PIN_D2;
    slot.d3 = CONFIG_PH_SD_PIN_D3;
#endif
    /* 4-bit bus: D4..D7 unused (GPIO45 = slot-0 D4 is the card power switch on this board) */
    slot.d4 = GPIO_NUM_NC;
    slot.d5 = GPIO_NUM_NC;
    slot.d6 = GPIO_NUM_NC;
    slot.d7 = GPIO_NUM_NC;
    /* board has 51k external pull-ups; the internal ones only add margin */
    slot.flags |= SDMMC_SLOT_FLAG_INTERNAL_PULLUP;
    err = sdmmc_host_init_slot(s_host.slot, &slot);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "sdmmc slot init: %s", esp_err_to_name(err));
        return err;
    }

    /* First attempt synchronously so the boot screen and INFO are right from the start. */
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_present = try_card_init(false);
    xSemaphoreGive(s_lock);
    if (!s_present) {
        ESP_LOGW(TAG, "no usable SD card - the disk reports NOT READY until one is inserted");
    }

    if (xTaskCreate(monitor_task, "ph_sd_mon", 4096, NULL, 3, NULL) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

bool ph_storage_present(void)
{
    return s_present;
}

const char *ph_storage_status(void)
{
    if (s_present) {
        return "Ready";
    }
    return s_too_small ? "SD card too small" : "No SD card";
}

uint32_t ph_storage_disk_sectors(void)
{
    return s_present ? s_disk_sectors : 0;
}

uint32_t ph_storage_sys_sectors(void)
{
    return SYS_SECTORS;
}

void ph_storage_set_sys_unlocked(bool unlocked)
{
    if (s_sys_unlocked != unlocked) {
        s_sys_unlocked = unlocked;
        ESP_LOGW(TAG, "protected sectors %s", unlocked ? "UNLOCKED (writable)" : "locked (read-only)");
    }
}

bool ph_storage_sys_writable(void)
{
#if CONFIG_PH_FACTORY_MODE
    return true;
#else
    return s_sys_unlocked;
#endif
}

static void set_sense(ph_sense_t *s, uint8_t key, uint8_t asc)
{
    s->key = key;
    s->asc = asc;
    s->ascq = 0;
}

bool ph_storage_unit_ready(ph_sense_t *sense)
{
    if (!s_present) {
        set_sense(sense, SK_NOT_READY, ASC_MEDIUM_NOT_PRESENT);
        return false;
    }
    if (s_unit_attention) {
        s_unit_attention = false;
        set_sense(sense, SK_UNIT_ATTENTION, ASC_MEDIUM_CHANGED);
        return false;
    }
    return true;
}

/* Range / alignment checks; returns true and the sector count if [lba+offset, +size) is on the disk. */
static bool map_lba(uint32_t lba, uint32_t offset, uint32_t size, uint32_t *first, uint32_t *count)
{
    if (offset % PH_SECTOR_SIZE || size % PH_SECTOR_SIZE || size == 0) {
        return false;
    }
    uint64_t f = (uint64_t)lba + offset / PH_SECTOR_SIZE;
    uint64_t n = size / PH_SECTOR_SIZE;
    if (f >= s_disk_sectors || n > s_disk_sectors - f) {
        return false;
    }
    *first = (uint32_t)f;
    *count = (uint32_t)n;
    return true;
}

int32_t ph_storage_read(uint32_t lba, uint32_t offset, void *buf, uint32_t size, ph_sense_t *sense)
{
    if (!s_present) {
        set_sense(sense, SK_NOT_READY, ASC_MEDIUM_NOT_PRESENT);
        return -1;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    uint32_t first = 0, count = 0;
    esp_err_t err = ESP_ERR_INVALID_ARG;
    if (!s_present) {
        set_sense(sense, SK_NOT_READY, ASC_MEDIUM_NOT_PRESENT);
    } else if (!map_lba(lba, offset, size, &first, &count)) {
        set_sense(sense, SK_ILLEGAL_REQUEST, ASC_LBA_OUT_OF_RANGE);
    } else {
        err = sdmmc_read_sectors(&s_card, buf, first, count);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "read lba %lu: %s", (unsigned long)first, esp_err_to_name(err));
            set_sense(sense, SK_MEDIUM_ERROR, ASC_UNRECOVERED_READ_ERROR);
            if (sdmmc_get_status(&s_card) != ESP_OK) {
                mark_absent("read error");
                set_sense(sense, SK_NOT_READY, ASC_MEDIUM_NOT_PRESENT);
            }
        }
    }
    s_last_io_us = esp_timer_get_time();
    xSemaphoreGive(s_lock);
    return err == ESP_OK ? (int32_t)size : -1;
}

int32_t ph_storage_write(uint32_t lba, uint32_t offset, const void *buf, uint32_t size, ph_sense_t *sense)
{
    if (!s_present) {
        set_sense(sense, SK_NOT_READY, ASC_MEDIUM_NOT_PRESENT);
        return -1;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    uint32_t first = 0, count = 0;
    esp_err_t err = ESP_ERR_INVALID_ARG;
    if (!s_present) {
        set_sense(sense, SK_NOT_READY, ASC_MEDIUM_NOT_PRESENT);
    } else if (!map_lba(lba, offset, size, &first, &count)) {
        set_sense(sense, SK_ILLEGAL_REQUEST, ASC_LBA_OUT_OF_RANGE);
    } else if (!ph_guard_range_ok(first, count, SYS_SECTORS, ph_storage_sys_writable())) {
        /* TinyUSB calls us chunk by chunk with increasing LBAs; since the protected range
         * starts at sector 0, any command touching it is refused at its first chunk, before
         * anything reaches the card. */
        ESP_LOGW(TAG, "refused write to protected lba %lu (+%lu)", (unsigned long)first, (unsigned long)count);
        set_sense(sense, SK_DATA_PROTECT, ASC_WRITE_PROTECTED);
    } else {
        err = sdmmc_write_sectors(&s_card, buf, first, count);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "write lba %lu: %s", (unsigned long)first, esp_err_to_name(err));
            set_sense(sense, SK_MEDIUM_ERROR, ASC_WRITE_ERROR);
            if (sdmmc_get_status(&s_card) != ESP_OK) {
                mark_absent("write error");
                set_sense(sense, SK_NOT_READY, ASC_MEDIUM_NOT_PRESENT);
            }
        }
    }
    s_last_io_us = esp_timer_get_time();
    xSemaphoreGive(s_lock);
    return err == ESP_OK ? (int32_t)size : -1;
}
