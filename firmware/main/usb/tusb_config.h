/*
 * PocketHunter firmware - TinyUSB configuration (espressif/tinyusb, device only).
 * Composite device on the ESP32-P4 High-Speed OTG controller (TinyUSB rhport 1):
 *   interfaces 0+1: CDC-ACM (control port, must be if00 for /dev/serial/by-id/...-if00)
 *   interface 2:    MSC, 1 LUN (whole SD card)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#pragma once

#include "sdkconfig.h"
#include "esp_attr.h"

#ifdef __cplusplus
extern "C" {
#endif

/* CFG_TUSB_MCU is set on the command line by the tinyusb component (OPT_MCU_ESP32P4). */
#define CFG_TUSB_OS                 OPT_OS_FREERTOS
#define CFG_TUSB_DEBUG              0

#define CFG_TUD_ENABLED             1
#define CFG_TUD_MAX_SPEED           OPT_MODE_HIGH_SPEED
#define PH_TUD_RHPORT               1   /* ESP32-P4: 0 = OTG 1.1 FS, 1 = OTG 2.0 HS (UTMI PHY) */

/* DMA mode for the DWC2 core; USB buffers live in cached internal SRAM on the P4. */
#define CFG_TUD_DWC2_DMA_ENABLE         1
#define CFG_TUD_MEM_DCACHE_ENABLE       1
#define CFG_TUSB_MEM_DCACHE_LINE_SIZE   CONFIG_CACHE_L1_CACHE_LINE_SIZE
#define CFG_TUD_MEM_DCACHE_LINE_SIZE    CONFIG_CACHE_L1_CACHE_LINE_SIZE
#define CFG_TUH_MEM_DCACHE_LINE_SIZE    CONFIG_CACHE_L1_CACHE_LINE_SIZE

#define CFG_TUSB_MEM_SECTION        DRAM_DMA_ALIGNED_ATTR
#define CFG_TUSB_MEM_ALIGN          TU_ATTR_ALIGNED(4)

#define CFG_TUD_ENDPOINT0_SIZE      64

/* Classes */
#define CFG_TUD_CDC                 1
#define CFG_TUD_MSC                 1
#define CFG_TUD_HID                 0
#define CFG_TUD_MIDI                0
#define CFG_TUD_VENDOR              0
#define CFG_TUD_ECM_RNDIS           0
#define CFG_TUD_NCM                 0
#define CFG_TUD_DFU                 0
#define CFG_TUD_DFU_RUNTIME         0
#define CFG_TUD_BTH                 0
#define CFG_TUD_MTP                 0
#define CFG_TUD_AUDIO               0
#define CFG_TUD_VIDEO               0
#define CFG_TUD_PRINTER             0
#define CFG_TUD_USBTMC              0

/* CDC: protocol lines are <= 300 bytes, replies <= 512 bytes */
#define CFG_TUD_CDC_RX_BUFSIZE      1024
#define CFG_TUD_CDC_TX_BUFSIZE      1024
#define CFG_TUD_CDC_EP_BUFSIZE      512

/* MSC: 32 KiB per transfer chunk (64 sectors) keeps the SD card busy at HS rates. */
#define CFG_TUD_MSC_EP_BUFSIZE      (32 * 1024)

#ifdef __cplusplus
}
#endif
