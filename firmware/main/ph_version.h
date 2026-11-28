/*
 * PocketHunter firmware version.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#pragma once

#define PH_FW_VERSION_MAJOR 1
#define PH_FW_VERSION_MINOR 0
#define PH_FW_VERSION_PATCH 0

#define PH_STR_(x) #x
#define PH_STR(x) PH_STR_(x)

/* "1.0.0" - HELLO / INFO */
#define PH_FW_VERSION PH_STR(PH_FW_VERSION_MAJOR) "." PH_STR(PH_FW_VERSION_MINOR) "." PH_STR(PH_FW_VERSION_PATCH)
/* "1.0" - SCSI INQUIRY product revision (4 chars max) */
#define PH_FW_VERSION_MAJMIN PH_STR(PH_FW_VERSION_MAJOR) "." PH_STR(PH_FW_VERSION_MINOR)

/* Protocol identifier used in all signed messages. */
#define PH_PROTO_TAG "PH1"
