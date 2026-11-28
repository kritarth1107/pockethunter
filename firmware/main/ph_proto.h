/*
 * PocketHunter firmware - CDC line protocol (PH1), see docs/DEVICE-PROTOCOL.md.
 *
 * Pure C, no ESP-IDF dependencies. All side effects (signing, Ed25519 check, counter,
 * protected-range lock, display, output) go through ph_proto_ops_t so the state machine can be
 * unit-tested on the host (firmware/test/).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum accepted line length in bytes, excluding the terminating '\n' and any '\r'. */
#define PH_PROTO_MAX_LINE   300
/* Maximum reply length including the trailing '\n' (INFO is the longest, ~260 bytes). */
#define PH_PROTO_MAX_REPLY  512
/* Upper bound for any message the device signs or verifies. */
#define PH_PROTO_MAX_MSG    256
/* DER ECDSA P-256 signature is at most 72 bytes. */
#define PH_PROTO_MAX_DER    80

/* SHOW without a progress bar ("-"). */
#define PH_PCT_NONE (-1)

typedef struct {
    /* Sign SHA-256(msg) with the device key (ECDSA P-256). Write the DER signature into der
     * (capacity der_cap) and its length into *der_len. Return 0 on success. */
    int (*sign)(void *ctx, const uint8_t *msg, size_t msg_len, uint8_t *der, size_t der_cap, size_t *der_len);

    /* Return true if sig is a valid Ed25519 signature by the vendor key over msg. */
    bool (*verify_unlock)(void *ctx, const uint8_t sig[64], const uint8_t *msg, size_t msg_len);

    /* Read the persistent counter. Return 0 on success. */
    int (*counter_get)(void *ctx, uint32_t *value);
    /* Increment and persist the counter, return the new value. Must fail (non-zero) rather than
     * wrap around. Return 0 only once the new value is durably stored. */
    int (*counter_increment)(void *ctx, uint32_t *new_value);

    /* Unlock (true) / lock (false) the protected sectors (MBR + gap + partition 1) for writing.
     * Session-only: cleared on LOCK and on unplug. */
    void (*sys_set_unlocked)(void *ctx, bool unlocked);
    /* Effective writability of the protected sectors (unlocked or factory mode). */
    bool (*sys_is_writable)(void *ctx);
    /* disk: whole card in 512-byte sectors (0 when absent); sys: protected sectors from 0. */
    void (*storage_sectors)(void *ctx, uint32_t *disk, uint32_t *sys);

    /* Screen: progress bar at pct (0..100 or PH_PCT_NONE) and text. */
    void (*show)(void *ctx, int pct, const char *text);
    /* Screen: big DONE and text. */
    void (*done)(void *ctx, const char *text);

    /* Emit one reply line (already terminated with '\n'). */
    void (*write)(void *ctx, const char *line, size_t len);
} ph_proto_ops_t;

typedef struct {
    const ph_proto_ops_t *ops;
    void *ctx;
    char device_id[17];       /* 16 upper-case hex + NUL */
    char pub_hex[131];        /* 130 lower-case hex + NUL */
    char keysrc[8];           /* "efuse" | "dev" */
    char fw_version[16];      /* "1.0.0" */

    /* line assembly */
    char line[PH_PROTO_MAX_LINE + 1];
    size_t line_len;
    bool overflow;            /* current line exceeded PH_PROTO_MAX_LINE */
    bool bad_char;            /* current line contained a non-ASCII / control byte */
} ph_proto_t;

/* Initialise. pub is the 65-byte uncompressed P-256 point, device_id the 16-char ID. */
void ph_proto_init(ph_proto_t *p, const ph_proto_ops_t *ops, void *ctx,
                   const uint8_t pub[65], const char *device_id,
                   const char *keysrc, const char *fw_version);

/* Feed raw bytes from the serial port. Every complete line produces exactly one reply via
 * ops->write. Empty lines are ignored (no reply). */
void ph_proto_feed(ph_proto_t *p, const uint8_t *data, size_t len);

/* Discard any partial line (e.g. when the host closes the port). */
void ph_proto_reset_line(ph_proto_t *p);

/* Process one complete line (without '\n'; '\r' already removed) and write the reply into
 * reply (always NUL-terminated, ends with '\n'). Returns the reply length.
 * Exposed for unit tests; ph_proto_feed uses it internally. */
size_t ph_proto_handle_line(ph_proto_t *p, const char *line, char *reply, size_t reply_cap);

/* Build the signed message strings (exposed for tests and for tools that must match them). */
int ph_proto_challenge_msg(char *out, size_t cap, const char *device_id, const char *nonce);
int ph_proto_seal_msg(char *out, size_t cap, const char *device_id, uint32_t counter,
                      const char *seal, const char *time_str, const char *label);
int ph_proto_unlock_msg(char *out, size_t cap, const char *device_id, uint32_t counter);

#ifdef __cplusplus
}
#endif
