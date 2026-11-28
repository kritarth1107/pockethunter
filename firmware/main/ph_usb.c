/*
 * PocketHunter firmware - USB composite device on the ESP32-P4 High-Speed OTG port.
 *
 *   Interface 0+1  CDC-ACM  control port (line protocol, docs/DEVICE-PROTOCOL.md)
 *   Interface 2    MSC      one LUN "PocketHn PH Collector" = the whole SD card (MBR, partition 1
 *                            PH-SYSTEM, partition 2 PH-EVIDENCE). Writes to sectors [0, sys) are
 *                            refused (DATA PROTECT / WRITE PROTECTED) unless unlocked.
 *
 * Uses the plain espressif/tinyusb component: this file provides the descriptors and every
 * TinyUSB callback, so nothing clashes with a wrapper's MSC implementation.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "ph_usb.h"

#include <string.h>

#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_private/usb_phy.h"
#include "sdkconfig.h"
#include "tusb.h"

#include "ph_display.h"
#include "ph_guard.h"
#include "ph_storage.h"
#include "ph_version.h"

static const char *TAG = "ph_usb";

/* ---- descriptors ----------------------------------------------------------------------- */

enum {
    ITF_CDC_CTRL = 0,
    ITF_CDC_DATA,
    ITF_MSC,
    ITF_COUNT,
};

enum {
    STR_LANGID = 0,
    STR_MANUFACTURER,
    STR_PRODUCT,
    STR_SERIAL,
    STR_CDC,
    STR_MSC,
    STR_COUNT,
};

#define EP_CDC_NOTIF  0x81
#define EP_CDC_OUT    0x02
#define EP_CDC_IN     0x82
#define EP_MSC_OUT    0x03
#define EP_MSC_IN     0x83

#define CONFIG_TOTAL_LEN (TUD_CONFIG_DESC_LEN + TUD_CDC_DESC_LEN + TUD_MSC_DESC_LEN)
#define BCD_DEVICE ((PH_FW_VERSION_MAJOR << 8) | PH_FW_VERSION_MINOR)

static const tusb_desc_device_t s_desc_device = {
    .bLength = sizeof(tusb_desc_device_t),
    .bDescriptorType = TUSB_DESC_DEVICE,
    .bcdUSB = 0x0200,
    /* IAD composite (CDC needs an interface association) */
    .bDeviceClass = TUSB_CLASS_MISC,
    .bDeviceSubClass = MISC_SUBCLASS_COMMON,
    .bDeviceProtocol = MISC_PROTOCOL_IAD,
    .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE,
    .idVendor = CONFIG_PH_USB_VID,
    .idProduct = CONFIG_PH_USB_PID,
    .bcdDevice = BCD_DEVICE,
    .iManufacturer = STR_MANUFACTURER,
    .iProduct = STR_PRODUCT,
    .iSerialNumber = STR_SERIAL,
    .bNumConfigurations = 1,
};

static const tusb_desc_device_qualifier_t s_desc_qualifier = {
    .bLength = sizeof(tusb_desc_device_qualifier_t),
    .bDescriptorType = TUSB_DESC_DEVICE_QUALIFIER,
    .bcdUSB = 0x0200,
    .bDeviceClass = TUSB_CLASS_MISC,
    .bDeviceSubClass = MISC_SUBCLASS_COMMON,
    .bDeviceProtocol = MISC_PROTOCOL_IAD,
    .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE,
    .bNumConfigurations = 1,
    .bReserved = 0,
};

static const uint8_t s_desc_fs_config[] = {
    TUD_CONFIG_DESCRIPTOR(1, ITF_COUNT, 0, CONFIG_TOTAL_LEN, 0x00, 500),
    TUD_CDC_DESCRIPTOR(ITF_CDC_CTRL, STR_CDC, EP_CDC_NOTIF, 16, EP_CDC_OUT, EP_CDC_IN, 64),
    TUD_MSC_DESCRIPTOR(ITF_MSC, STR_MSC, EP_MSC_OUT, EP_MSC_IN, 64),
};

static const uint8_t s_desc_hs_config[] = {
    TUD_CONFIG_DESCRIPTOR(1, ITF_COUNT, 0, CONFIG_TOTAL_LEN, 0x00, 500),
    TUD_CDC_DESCRIPTOR(ITF_CDC_CTRL, STR_CDC, EP_CDC_NOTIF, 16, EP_CDC_OUT, EP_CDC_IN, 512),
    TUD_MSC_DESCRIPTOR(ITF_MSC, STR_MSC, EP_MSC_OUT, EP_MSC_IN, 512),
};

_Static_assert(sizeof(s_desc_fs_config) == CONFIG_TOTAL_LEN, "FS config length");
_Static_assert(sizeof(s_desc_hs_config) == CONFIG_TOTAL_LEN, "HS config length");

static uint8_t s_desc_other_speed[CONFIG_TOTAL_LEN];
static char s_serial[17];

static const char *const s_strings[STR_COUNT] = {
    [STR_LANGID] = NULL,
    [STR_MANUFACTURER] = "PocketHunter",
    [STR_PRODUCT] = "PocketHunter Collector",
    [STR_SERIAL] = s_serial,
    [STR_CDC] = "PocketHunter Control",
    [STR_MSC] = "PocketHunter Storage",
};

uint8_t const *tud_descriptor_device_cb(void)
{
    return (uint8_t const *)&s_desc_device;
}

uint8_t const *tud_descriptor_device_qualifier_cb(void)
{
    return (uint8_t const *)&s_desc_qualifier;
}

uint8_t const *tud_descriptor_configuration_cb(uint8_t index)
{
    (void)index;
    return tud_speed_get() == TUSB_SPEED_HIGH ? s_desc_hs_config : s_desc_fs_config;
}

uint8_t const *tud_descriptor_other_speed_configuration_cb(uint8_t index)
{
    (void)index;
    /* the configuration we would have at the other speed */
    const uint8_t *src = tud_speed_get() == TUSB_SPEED_HIGH ? s_desc_fs_config : s_desc_hs_config;
    memcpy(s_desc_other_speed, src, CONFIG_TOTAL_LEN);
    s_desc_other_speed[1] = TUSB_DESC_OTHER_SPEED_CONFIG;
    return s_desc_other_speed;
}

uint16_t const *tud_descriptor_string_cb(uint8_t index, uint16_t langid)
{
    (void)langid;
    static uint16_t desc[1 + 32];
    size_t n;
    if (index == STR_LANGID) {
        desc[1] = 0x0409; /* English (US) */
        n = 1;
    } else if (index < STR_COUNT && s_strings[index]) {
        const char *s = s_strings[index];
        n = strlen(s);
        if (n > 32) {
            n = 32;
        }
        for (size_t i = 0; i < n; i++) {
            desc[1 + i] = (uint8_t)s[i];
        }
    } else {
        return NULL;
    }
    desc[0] = (uint16_t)((TUSB_DESC_STRING << 8) | (2 * n + 2));
    return desc;
}

/* ---- device state ---------------------------------------------------------------------- */

static void led(bool on)
{
#if CONFIG_PH_LED_GPIO >= 0
    gpio_set_level((gpio_num_t)CONFIG_PH_LED_GPIO, on ? 1 : 0);
#else
    (void)on;
#endif
}

void tud_mount_cb(void)
{
    ESP_LOGI(TAG, "configured by host (%s speed)", tud_speed_get() == TUSB_SPEED_HIGH ? "high" : "full");
    led(true);
    ph_display_connected();
}

void tud_umount_cb(void)
{
    ESP_LOGI(TAG, "host gone");
    led(false);
    /* "the protected sectors become writable until LOCK or unplug" */
    ph_storage_set_sys_unlocked(false);
    ph_display_disconnected();
}

/* ---- CDC ----------------------------------------------------------------------------- */

static TaskHandle_t s_rx_task;
static volatile bool s_port_closed;

void tud_cdc_rx_cb(uint8_t itf)
{
    (void)itf;
    if (s_rx_task) {
        xTaskNotifyGive(s_rx_task);
    }
}

void tud_cdc_line_state_cb(uint8_t itf, bool dtr, bool rts)
{
    (void)itf;
    (void)rts;
    if (!dtr) {
        s_port_closed = true;
        if (s_rx_task) {
            xTaskNotifyGive(s_rx_task);
        }
    }
}

size_t ph_usb_cdc_read(uint8_t *buf, size_t cap)
{
    if (!tud_cdc_n_available(0)) {
        return 0;
    }
    return tud_cdc_n_read(0, buf, (uint32_t)cap);
}

void ph_usb_cdc_write(const char *data, size_t len)
{
    int idle_ms = 0;
    while (len > 0 && idle_ms < 1000) {
        if (!tud_ready()) {
            return;
        }
        uint32_t n = tud_cdc_n_write(0, data, (uint32_t)len);
        tud_cdc_n_write_flush(0);
        if (n == 0) {
            vTaskDelay(pdMS_TO_TICKS(1));
            idle_ms++;
            continue;
        }
        idle_ms = 0;
        data += n;
        len -= n;
    }
    tud_cdc_n_write_flush(0);
}

bool ph_usb_take_port_closed(void)
{
    bool v = s_port_closed;
    s_port_closed = false;
    return v;
}

/* ---- MSC ------------------------------------------------------------------------------ */

/* Single LUN (0). UEFI firmware (EDK2/OVMF) did not boot from a two-LUN device in testing. */
#define MSC_LUN 0

/* TinyUSB reports every failed READ(10)/WRITE(10) as MEDIUM NOT PRESENT; keep the real reason
 * (e.g. DATA PROTECT / WRITE PROTECTED) and substitute it in REQUEST SENSE. */
static ph_sense_t s_io_sense;
static bool s_io_sense_valid;

static void pad_copy(uint8_t *dst, size_t width, const char *src)
{
    size_t n = strlen(src);
    memset(dst, ' ', width);
    memcpy(dst, src, n < width ? n : width);
}

uint8_t tud_msc_get_maxlun_cb(void)
{
    return 1;
}

uint32_t tud_msc_inquiry2_cb(uint8_t lun, scsi_inquiry_resp_t *resp, uint32_t bufsize)
{
    (void)lun;
    (void)bufsize;
    pad_copy(resp->vendor_id, sizeof(resp->vendor_id), "PocketHn");
    pad_copy(resp->product_id, sizeof(resp->product_id), "PH Collector");
    pad_copy(resp->product_rev, sizeof(resp->product_rev), PH_FW_VERSION_MAJMIN);
    return sizeof(scsi_inquiry_resp_t);
}

bool tud_msc_test_unit_ready_cb(uint8_t lun)
{
    ph_sense_t s;
    s_io_sense_valid = false;
    if (lun != MSC_LUN || !ph_storage_unit_ready(&s)) {
        if (lun != MSC_LUN) {
            s = (ph_sense_t){PH_SK_ILLEGAL_REQUEST, 0x25, 0x00}; /* LOGICAL UNIT NOT SUPPORTED */
        }
        tud_msc_set_sense(lun, s.key, s.asc, s.ascq);
        return false;
    }
    return true;
}

void tud_msc_capacity_cb(uint8_t lun, uint32_t *block_count, uint16_t *block_size)
{
    *block_count = lun == MSC_LUN ? ph_storage_disk_sectors() : 0;
    *block_size = PH_SECTOR_SIZE;
    if (*block_count == 0) {
        tud_msc_set_sense(lun, SCSI_SENSE_NOT_READY, 0x3A, 0x00);
    }
}

bool tud_msc_start_stop_cb(uint8_t lun, uint8_t power_condition, bool start, bool load_eject)
{
    (void)lun;
    (void)power_condition;
    (void)start;
    (void)load_eject;
    return true; /* "eject" is a host-side notion; the card stays available */
}

bool tud_msc_is_writable_cb(uint8_t lun)
{
    /* The medium is reported writable (no WP bit in MODE SENSE) so hosts mount the evidence
     * partition read-write; protected sectors are enforced per write in ph_storage_write(). */
    (void)lun;
    return true;
}

static int32_t io_result(int32_t r, const ph_sense_t *s)
{
    s_io_sense_valid = r < 0;
    s_io_sense = *s;
    return r < 0 ? TUD_MSC_RET_ERROR : r;
}

int32_t tud_msc_read10_cb(uint8_t lun, uint32_t lba, uint32_t offset, void *buffer, uint32_t bufsize)
{
    ph_sense_t s = {0};
    (void)lun;
    return io_result(ph_storage_read(lba, offset, buffer, bufsize, &s), &s);
}

int32_t tud_msc_write10_cb(uint8_t lun, uint32_t lba, uint32_t offset, uint8_t *buffer, uint32_t bufsize)
{
    ph_sense_t s = {0};
    (void)lun;
    return io_result(ph_storage_write(lba, offset, buffer, bufsize, &s), &s);
}

int32_t tud_msc_request_sense_cb(uint8_t lun, void *buffer, uint16_t bufsize)
{
    (void)lun;
    (void)bufsize;
    if (s_io_sense_valid) {
        scsi_sense_fixed_resp_t *r = buffer;
        if (r->sense_key == SCSI_SENSE_NOT_READY && r->add_sense_code == 0x3A) {
            r->sense_key = s_io_sense.key & 0x0F;
            r->add_sense_code = s_io_sense.asc;
            r->add_sense_qualifier = s_io_sense.ascq;
        }
        s_io_sense_valid = false;
    }
    return sizeof(scsi_sense_fixed_resp_t);
}

int32_t tud_msc_scsi_cb(uint8_t lun, uint8_t const scsi_cmd[16], void *buffer, uint16_t bufsize)
{
    uint8_t *buf = buffer;

    /* Every other medium-modifying command (WRITE(6/12/16), WRITE SAME, UNMAP, ...): refuse it
     * with DATA PROTECT if it touches a protected sector, otherwise it is simply unsupported
     * (hosts use WRITE(10) for disks below 2 TiB). */
    ph_guard_result_t g = ph_guard_check_cdb(scsi_cmd, ph_storage_sys_sectors(), ph_storage_sys_writable());
    if (g == PH_GUARD_DENY) {
        tud_msc_set_sense(lun, PH_SK_DATA_PROTECT, PH_ASC_WRITE_PROTECTED, 0x00);
        return -1;
    }

    switch (scsi_cmd[0]) {
    case 0x5A: { /* MODE SENSE(10): header only, medium writable (no WP bit) */
        if (bufsize < 8) {
            return -1;
        }
        memset(buf, 0, 8);
        buf[1] = 6;
        return 8;
    }
    case 0x35: /* SYNCHRONIZE CACHE(10): writes are synchronous */
    case 0x2F: /* VERIFY(10) */
        if (!ph_storage_disk_sectors()) {
            tud_msc_set_sense(lun, SCSI_SENSE_NOT_READY, 0x3A, 0x00);
            return -1;
        }
        return 0;
    default:
        /* INVALID COMMAND OPERATION CODE */
        tud_msc_set_sense(lun, SCSI_SENSE_ILLEGAL_REQUEST, 0x20, 0x00);
        return -1;
    }
}

/* ---- bring-up -------------------------------------------------------------------------- */

static void usb_task(void *arg)
{
    (void)arg;
    const tusb_rhport_init_t init = {
        .role = TUSB_ROLE_DEVICE,
        .speed = TUSB_SPEED_HIGH,
    };
    if (!tusb_rhport_init(PH_TUD_RHPORT, &init)) {
        ESP_LOGE(TAG, "TinyUSB init failed");
        vTaskDelete(NULL);
        return;
    }
    for (;;) {
        tud_task(); /* blocks until there is work */
    }
}

esp_err_t ph_usb_init(const char *serial, TaskHandle_t rx_task)
{
    strlcpy(s_serial, serial, sizeof(s_serial));
    s_rx_task = rx_task;

#if CONFIG_PH_LED_GPIO >= 0
    gpio_config_t io = {
        .pin_bit_mask = 1ULL << CONFIG_PH_LED_GPIO,
        .mode = GPIO_MODE_OUTPUT,
    };
    gpio_config(&io);
    led(false);
#endif

    /* OTG 2.0 controller + internal UTMI (high-speed) PHY. Bus-powered device: no VBUS
     * monitoring needed, the device has no power when VBUS is gone. */
    usb_phy_config_t phy_conf = {
        .controller = USB_PHY_CTRL_OTG,
        .target = USB_PHY_TARGET_UTMI,
        .otg_mode = USB_OTG_MODE_DEVICE,
        .otg_speed = USB_PHY_SPEED_HIGH,
    };
    usb_phy_handle_t phy;
    esp_err_t err = usb_new_phy(&phy_conf, &phy);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "USB PHY: %s", esp_err_to_name(err));
        return err;
    }
    /* TinyUSB task on core 1, high priority: MSC throughput and CDC latency */
    if (xTaskCreatePinnedToCore(usb_task, "tinyusb", 6144, NULL, 10, NULL, 1) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}
