/*
 * PocketHunter firmware - microSD card exposed as ONE disk (single MSC LUN):
 *   sectors [0, sys)      MBR + gap + partition 1 "PH-SYSTEM"  -> write-protected unless unlocked
 *   sectors [sys, end)    partition 2 "PH-EVIDENCE"            -> read-write
 * sys = 2048 + CONFIG_PH_SYS_SIZE_MB * 2048. See docs/DEVICE-PROTOCOL.md "Disk layout".
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

#define PH_SECTOR_SIZE   512

/* Set up the SDMMC host and start the card monitor task (handles absent / removed cards). */
esp_err_t ph_storage_init(void);

/* Card initialised and large enough for the layout. */
bool ph_storage_present(void);
/* Short human-readable state for the screen ("Ready", "No SD card", "SD card too small"). */
const char *ph_storage_status(void);

/* Whole card in 512-byte sectors (0 when not present). */
uint32_t ph_storage_disk_sectors(void);
/* Protected sectors from 0 (MBR + gap + partition 1); a firmware constant. */
uint32_t ph_storage_sys_sectors(void);

/* Protected-range unlock (UNLOCK / LOCK / unplug / button). */
void ph_storage_set_sys_unlocked(bool unlocked);
/* Effective writability of the protected sectors (unlocked or factory mode). */
bool ph_storage_sys_writable(void);

/* SCSI sense triple */
typedef struct {
    uint8_t key;
    uint8_t asc;
    uint8_t ascq;
} ph_sense_t;

#define PH_SK_NOT_READY        0x02
#define PH_SK_MEDIUM_ERROR     0x03
#define PH_SK_ILLEGAL_REQUEST  0x05
#define PH_SK_UNIT_ATTENTION   0x06
#define PH_SK_DATA_PROTECT     0x07
#define PH_ASC_WRITE_PROTECTED 0x27

/* SCSI backend for the single LUN. ready() fills *sense when it returns false. */
bool ph_storage_unit_ready(ph_sense_t *sense);
/* Return bytes transferred, or -1 on error (then *sense describes it). Writes touching a
 * protected sector while locked fail with DATA PROTECT / WRITE PROTECTED (07/27/00). */
int32_t ph_storage_read(uint32_t lba, uint32_t offset, void *buf, uint32_t size, ph_sense_t *sense);
int32_t ph_storage_write(uint32_t lba, uint32_t offset, const void *buf, uint32_t size, ph_sense_t *sense);
