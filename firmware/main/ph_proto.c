/*
 * PocketHunter firmware - CDC line protocol (PH1) state machine.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "ph_proto.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "ph_util.h"
#include "ph_version.h"

#define NONCE_HEX_LEN   64
#define SEAL_HEX_LEN    64
#define TIME_MAX_DIGITS 19   /* fits a signed 64-bit Unix time */
#define TOKEN_HEX_LEN   128  /* Ed25519 signature, 64 bytes */
#define MAX_ARGS        4

static void copy_str(char *dst, size_t cap, const char *src)
{
    if (cap == 0) {
        return;
    }
    size_t n = src ? strlen(src) : 0;
    if (n >= cap) {
        n = cap - 1;
    }
    if (n) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

void ph_proto_init(ph_proto_t *p, const ph_proto_ops_t *ops, void *ctx,
                   const uint8_t pub[65], const char *device_id,
                   const char *keysrc, const char *fw_version)
{
    memset(p, 0, sizeof(*p));
    p->ops = ops;
    p->ctx = ctx;
    copy_str(p->device_id, sizeof(p->device_id), device_id);
    ph_hex_encode(pub, 65, p->pub_hex, false);
    copy_str(p->keysrc, sizeof(p->keysrc), keysrc);
    copy_str(p->fw_version, sizeof(p->fw_version), fw_version);
}

void ph_proto_reset_line(ph_proto_t *p)
{
    p->line_len = 0;
    p->overflow = false;
    p->bad_char = false;
}

/* ---- signed message builders ---------------------------------------------------------- */

static int bounded_snprintf(char *out, size_t cap, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out, cap, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap) {
        if (cap) {
            out[0] = '\0';
        }
        return -1;
    }
    return n;
}

int ph_proto_challenge_msg(char *out, size_t cap, const char *device_id, const char *nonce)
{
    return bounded_snprintf(out, cap, PH_PROTO_TAG "|challenge|%s|%s", device_id, nonce);
}

int ph_proto_seal_msg(char *out, size_t cap, const char *device_id, uint32_t counter,
                      const char *seal, const char *time_str, const char *label)
{
    return bounded_snprintf(out, cap, PH_PROTO_TAG "|seal|%s|%lu|%s|%s|%s", device_id,
                            (unsigned long)counter, seal, time_str, label);
}

int ph_proto_unlock_msg(char *out, size_t cap, const char *device_id, uint32_t counter)
{
    return bounded_snprintf(out, cap, PH_PROTO_TAG "|unlock|%s|%lu", device_id, (unsigned long)counter);
}

/* ---- reply helpers --------------------------------------------------------------------- */

static size_t reply_fmt(char *reply, size_t cap, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(reply, cap - 1, fmt, ap); /* keep one byte for '\n' */
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - 1) {
        /* cannot happen with PH_PROTO_MAX_REPLY; never emit a truncated OK line */
        n = snprintf(reply, cap, "ERR internal");
    }
    reply[n] = '\n';
    reply[n + 1] = '\0';
    return (size_t)n + 1;
}

static size_t reply_err(char *reply, size_t cap, const char *reason)
{
    return reply_fmt(reply, cap, "ERR %s", reason);
}

/* Split s (NUL-terminated, may be modified) at single spaces into at most max tokens.
 * Returns the token count, or -1 if there are empty tokens (double spaces) or too many. */
static int split_args(char *s, char **argv, int max)
{
    int argc = 0;
    if (*s == '\0') {
        return 0;
    }
    char *start = s;
    for (;;) {
        char *sp = strchr(start, ' ');
        if (sp == start) {
            return -1; /* empty token */
        }
        if (argc == max) {
            return -1;
        }
        argv[argc++] = start;
        if (!sp) {
            break;
        }
        *sp = '\0';
        start = sp + 1;
        if (*start == '\0') {
            return -1; /* trailing separator (trailing spaces are trimmed before) */
        }
    }
    return argc;
}

/* Sign msg and format "<prefix>sig=<hex>" into reply. */
static size_t sign_and_reply(ph_proto_t *p, const char *msg, size_t msg_len, char *reply, size_t cap,
                             const char *prefix)
{
    uint8_t der[PH_PROTO_MAX_DER];
    size_t der_len = 0;
    if (p->ops->sign(p->ctx, (const uint8_t *)msg, msg_len, der, sizeof(der), &der_len) != 0 ||
            der_len == 0 || der_len > sizeof(der)) {
        return reply_err(reply, cap, "sign");
    }
    char hex[2 * PH_PROTO_MAX_DER + 1];
    ph_hex_encode(der, der_len, hex, false);
    return reply_fmt(reply, cap, "OK %ssig=%s", prefix, hex);
}

/* ---- commands --------------------------------------------------------------------------- */

static size_t cmd_hello(ph_proto_t *p, char *reply, size_t cap)
{
    return reply_fmt(reply, cap, "OK POCKETHUNTER %s %s", p->fw_version, p->device_id);
}

static size_t cmd_info(ph_proto_t *p, char *reply, size_t cap)
{
    uint32_t counter = 0;
    if (p->ops->counter_get(p->ctx, &counter) != 0) {
        return reply_err(reply, cap, "counter");
    }
    uint32_t disk = 0, sys = 0;
    p->ops->storage_sectors(p->ctx, &disk, &sys);
    bool rw = p->ops->sys_is_writable(p->ctx);
    return reply_fmt(reply, cap, "OK id=%s pub=%s counter=%lu keysrc=%s disk=%lu sys=%lu sysrw=%d fw=%s",
                     p->device_id, p->pub_hex, (unsigned long)counter, p->keysrc,
                     (unsigned long)disk, (unsigned long)sys, rw ? 1 : 0, p->fw_version);
}

static size_t cmd_challenge(ph_proto_t *p, char *args, char *reply, size_t cap)
{
    char *argv[MAX_ARGS];
    if (!args || split_args(args, argv, MAX_ARGS) != 1) {
        return reply_err(reply, cap, "syntax");
    }
    const char *nonce = argv[0];
    if (strlen(nonce) != NONCE_HEX_LEN || !ph_is_lower_hex(nonce, NONCE_HEX_LEN)) {
        return reply_err(reply, cap, "nonce");
    }
    char msg[PH_PROTO_MAX_MSG];
    int n = ph_proto_challenge_msg(msg, sizeof(msg), p->device_id, nonce);
    if (n < 0) {
        return reply_err(reply, cap, "internal");
    }
    return sign_and_reply(p, msg, (size_t)n, reply, cap, "");
}

static size_t cmd_seal(ph_proto_t *p, char *args, char *reply, size_t cap)
{
    char *argv[MAX_ARGS];
    if (!args || split_args(args, argv, MAX_ARGS) != 3) {
        return reply_err(reply, cap, "syntax");
    }
    const char *seal = argv[0], *time_str = argv[1], *label = argv[2];
    if (strlen(seal) != SEAL_HEX_LEN || !ph_is_lower_hex(seal, SEAL_HEX_LEN)) {
        return reply_err(reply, cap, "seal");
    }
    if (!ph_is_canonical_decimal(time_str, strlen(time_str), TIME_MAX_DIGITS)) {
        return reply_err(reply, cap, "time");
    }
    if (!ph_is_valid_label(label, strlen(label))) {
        return reply_err(reply, cap, "label");
    }
    /* Spec: increment the counter first, then sign with the new value. A failed signature
     * still consumes the counter value (it only ever increases). */
    uint32_t counter = 0;
    if (p->ops->counter_increment(p->ctx, &counter) != 0) {
        return reply_err(reply, cap, "counter");
    }
    char msg[PH_PROTO_MAX_MSG];
    int n = ph_proto_seal_msg(msg, sizeof(msg), p->device_id, counter, seal, time_str, label);
    if (n < 0) {
        return reply_err(reply, cap, "internal");
    }
    char prefix[24];
    snprintf(prefix, sizeof(prefix), "counter=%lu ", (unsigned long)counter);
    return sign_and_reply(p, msg, (size_t)n, reply, cap, prefix);
}

static bool parse_pct(const char *s, int *pct)
{
    if (strcmp(s, "-") == 0) {
        *pct = PH_PCT_NONE;
        return true;
    }
    size_t len = strlen(s);
    if (len == 0 || len > 3) {
        return false;
    }
    int v = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        v = v * 10 + (s[i] - '0');
    }
    if (v > 100) {
        return false;
    }
    *pct = v;
    return true;
}

static size_t cmd_show(ph_proto_t *p, char *args, char *reply, size_t cap)
{
    if (!args || *args == '\0') {
        return reply_err(reply, cap, "syntax");
    }
    /* SHOW <pct> <text...>: text is the rest of the line and may contain spaces. */
    char *text = strchr(args, ' ');
    if (text) {
        *text++ = '\0';
    } else {
        text = args + strlen(args); /* empty text */
    }
    int pct;
    if (!parse_pct(args, &pct)) {
        return reply_err(reply, cap, "pct");
    }
    p->ops->show(p->ctx, pct, text);
    return reply_fmt(reply, cap, "OK");
}

static size_t cmd_done(ph_proto_t *p, char *args, char *reply, size_t cap)
{
    p->ops->done(p->ctx, args ? args : "");
    return reply_fmt(reply, cap, "OK");
}

static size_t cmd_unlock(ph_proto_t *p, char *args, char *reply, size_t cap)
{
    char *argv[MAX_ARGS];
    if (!args || split_args(args, argv, MAX_ARGS) != 1) {
        return reply_err(reply, cap, "syntax");
    }
    uint8_t sig[64];
    if (!ph_hex_decode(argv[0], strlen(argv[0]), sig, sizeof(sig))) {
        return reply_err(reply, cap, "token");
    }
    uint32_t counter = 0;
    if (p->ops->counter_get(p->ctx, &counter) != 0) {
        return reply_err(reply, cap, "counter");
    }
    char msg[PH_PROTO_MAX_MSG];
    int n = ph_proto_unlock_msg(msg, sizeof(msg), p->device_id, counter);
    if (n < 0) {
        return reply_err(reply, cap, "internal");
    }
    if (!p->ops->verify_unlock(p->ctx, sig, (const uint8_t *)msg, (size_t)n)) {
        return reply_err(reply, cap, "token");
    }
    /* Burn the token before opening the protected sectors: if the counter cannot be persisted, stay locked,
     * otherwise a token could be replayed after a power cycle. */
    uint32_t new_counter = 0;
    if (p->ops->counter_increment(p->ctx, &new_counter) != 0) {
        return reply_err(reply, cap, "counter");
    }
    p->ops->sys_set_unlocked(p->ctx, true);
    return reply_fmt(reply, cap, "OK counter=%lu", (unsigned long)new_counter);
}

static size_t cmd_lock(ph_proto_t *p, char *reply, size_t cap)
{
    p->ops->sys_set_unlocked(p->ctx, false);
    return reply_fmt(reply, cap, "OK");
}

size_t ph_proto_handle_line(ph_proto_t *p, const char *line, char *reply, size_t reply_cap)
{
    char buf[PH_PROTO_MAX_LINE + 1];
    size_t len = strlen(line);
    if (len > PH_PROTO_MAX_LINE) {
        return reply_err(reply, reply_cap, "toolong");
    }
    memcpy(buf, line, len + 1);
    /* trailing blanks carry no meaning in any command */
    while (len > 0 && buf[len - 1] == ' ') {
        buf[--len] = '\0';
    }

    char *args = NULL;
    char *sp = strchr(buf, ' ');
    if (sp) {
        *sp = '\0';
        args = sp + 1;
    }
    const char *cmd = buf;

    if (strcmp(cmd, "HELLO") == 0) {
        return args ? reply_err(reply, reply_cap, "syntax") : cmd_hello(p, reply, reply_cap);
    }
    if (strcmp(cmd, "INFO") == 0) {
        return args ? reply_err(reply, reply_cap, "syntax") : cmd_info(p, reply, reply_cap);
    }
    if (strcmp(cmd, "CHALLENGE") == 0) {
        return cmd_challenge(p, args, reply, reply_cap);
    }
    if (strcmp(cmd, "SEAL") == 0) {
        return cmd_seal(p, args, reply, reply_cap);
    }
    if (strcmp(cmd, "SHOW") == 0) {
        return cmd_show(p, args, reply, reply_cap);
    }
    if (strcmp(cmd, "DONE") == 0) {
        return cmd_done(p, args, reply, reply_cap);
    }
    if (strcmp(cmd, "UNLOCK") == 0) {
        return cmd_unlock(p, args, reply, reply_cap);
    }
    if (strcmp(cmd, "LOCK") == 0) {
        return args ? reply_err(reply, reply_cap, "syntax") : cmd_lock(p, reply, reply_cap);
    }
    return reply_err(reply, reply_cap, "unknown");
}

static void finish_line(ph_proto_t *p)
{
    char reply[PH_PROTO_MAX_REPLY];
    size_t n;
    if (p->overflow) {
        n = reply_err(reply, sizeof(reply), "toolong");
    } else if (p->bad_char) {
        n = reply_err(reply, sizeof(reply), "syntax");
    } else if (p->line_len == 0) {
        ph_proto_reset_line(p);
        return; /* empty line: ignored, no reply */
    } else {
        p->line[p->line_len] = '\0';
        n = ph_proto_handle_line(p, p->line, reply, sizeof(reply));
    }
    ph_proto_reset_line(p);
    p->ops->write(p->ctx, reply, n);
}

void ph_proto_feed(ph_proto_t *p, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        uint8_t c = data[i];
        if (c == '\n') {
            finish_line(p);
            continue;
        }
        if (c == '\r') {
            continue; /* ignored anywhere */
        }
        if (c == '\t') {
            c = ' ';
        }
        if (c < 0x20 || c > 0x7E) {
            p->bad_char = true; /* line is ASCII text by spec; reject after '\n' */
            continue;
        }
        if (p->overflow) {
            continue; /* drop until end of line */
        }
        if (p->line_len >= PH_PROTO_MAX_LINE) {
            p->overflow = true;
            continue;
        }
        p->line[p->line_len++] = (char)c;
    }
}
