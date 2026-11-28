/*
 * PocketHunter firmware - write guard for the protected sectors.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "ph_guard.h"

uint32_t ph_guard_sys_sectors(uint32_t sys_size_mb)
{
    return PH_SYS_PART_START + sys_size_mb * (1024u * 1024u / 512u);
}

bool ph_guard_range_ok(uint64_t lba, uint64_t count, uint32_t sys, bool unlocked)
{
    if (unlocked || count == 0) {
        return true;
    }
    /* [lba, lba+count) intersects [0, sys) iff lba < sys (the range starts at sector 0) */
    return lba >= sys;
}

static uint64_t be(const uint8_t *p, int n)
{
    uint64_t v = 0;
    for (int i = 0; i < n; i++) {
        v = (v << 8) | p[i];
    }
    return v;
}

ph_guard_result_t ph_guard_check_cdb(const uint8_t cdb[16], uint32_t sys, bool unlocked)
{
    uint64_t lba, count;
    switch (cdb[0]) {
    case 0x0A: /* WRITE(6): 21-bit LBA, 0 blocks means 256 */
        lba = be(&cdb[1], 3) & 0x1FFFFF;
        count = cdb[4] ? cdb[4] : 256;
        break;
    case 0x2A: /* WRITE(10) */
    case 0x2E: /* WRITE AND VERIFY(10) */
        lba = be(&cdb[2], 4);
        count = be(&cdb[7], 2);
        break;
    case 0x41: /* WRITE SAME(10): 0 blocks = to the end of the medium */
        lba = be(&cdb[2], 4);
        count = be(&cdb[7], 2);
        if (count == 0) {
            count = UINT64_MAX - lba;
        }
        break;
    case 0xAA: /* WRITE(12) */
    case 0xAE: /* WRITE AND VERIFY(12) */
        lba = be(&cdb[2], 4);
        count = be(&cdb[6], 4);
        break;
    case 0x8A: /* WRITE(16) */
    case 0x8E: /* WRITE AND VERIFY(16) */
        lba = be(&cdb[2], 8);
        count = be(&cdb[10], 4);
        break;
    case 0x93: /* WRITE SAME(16) */
        lba = be(&cdb[2], 8);
        count = be(&cdb[10], 4);
        if (count == 0) {
            count = UINT64_MAX - lba;
        }
        break;
    case 0x04: /* FORMAT UNIT */
    case 0x42: /* UNMAP: ranges only known from the parameter list */
    case 0x89: /* COMPARE AND WRITE */
    case 0x8B: /* ORWRITE(16) */
    case 0x9C: /* WRITE ATOMIC(16) */
        return unlocked ? PH_GUARD_ALLOW : PH_GUARD_DENY;
    default:
        return PH_GUARD_NOT_A_WRITE;
    }
    return ph_guard_range_ok(lba, count, sys, unlocked) ? PH_GUARD_ALLOW : PH_GUARD_DENY;
}
