/*
 * PocketHunter firmware - write guard for the protected sectors [0, sys) of the disk
 * (MBR + gap + partition 1 "PH-SYSTEM"), see docs/DEVICE-PROTOCOL.md "Disk layout".
 * Pure C, unit-tested on the host.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* First sector of partition 1 (fixed by the spec). */
#define PH_SYS_PART_START 2048u

typedef enum {
    PH_GUARD_NOT_A_WRITE = 0, /* command does not modify the medium */
    PH_GUARD_ALLOW,           /* write entirely outside the protected range (or unlocked) */
    PH_GUARD_DENY,            /* write touches a protected sector -> DATA PROTECT / 27h */
} ph_guard_result_t;

/* Number of protected sectors for a system partition of sys_size_mb MiB. */
uint32_t ph_guard_sys_sectors(uint32_t sys_size_mb);

/* May sectors [lba, lba+count) be written? count == 0 writes nothing and is allowed.
 * Protected sectors are [0, sys). */
bool ph_guard_range_ok(uint64_t lba, uint64_t count, uint32_t sys, bool unlocked);

/* Classify a SCSI CDB: WRITE(6/10/12/16), WRITE AND VERIFY(10/12/16), WRITE SAME(10/16) are
 * checked by LBA range (WRITE SAME with 0 blocks = up to the end of the medium); commands whose
 * range is only known from the data phase or that rewrite the whole medium (UNMAP,
 * FORMAT UNIT, COMPARE AND WRITE, WRITE BUFFER/ATOMIC/SCATTERED...) are denied while locked. */
ph_guard_result_t ph_guard_check_cdb(const uint8_t cdb[16], uint32_t sys, bool unlocked);

#ifdef __cplusplus
}
#endif
