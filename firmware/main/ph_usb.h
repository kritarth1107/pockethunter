/*
 * PocketHunter firmware - USB composite device (CDC-ACM + single-LUN MSC) on the
 * ESP32-P4 High-Speed OTG port, TinyUSB device stack.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

/* Bring up the UTMI PHY and the TinyUSB task. serial = USB serial number string (device ID).
 * rx_task is notified (xTaskNotifyGive) whenever CDC data arrives or the port is closed. */
esp_err_t ph_usb_init(const char *serial, TaskHandle_t rx_task);

/* Non-blocking read of pending CDC bytes. */
size_t ph_usb_cdc_read(uint8_t *buf, size_t cap);

/* Write a reply and flush; gives up after ~1 s if the host does not read. */
void ph_usb_cdc_write(const char *data, size_t len);

/* true once after the host dropped DTR (port closed): discard any partial command line. */
bool ph_usb_take_port_closed(void);
