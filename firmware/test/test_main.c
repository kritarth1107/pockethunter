/*
 * PocketHunter firmware - host unit tests for the protocol state machine and pure helpers.
 * Build and run: make -C firmware/test
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "monocypher-ed25519.h"
#include "ph_guard.h"
#include "ph_proto.h"
#include "ph_screen.h"
#include "ph_unlock.h"
#include "ph_util.h"
#include "ph_version.h"

/* ---- mini test framework ------------------------------------------------------------- */

static int g_checks, g_failures;
static const char *g_test = "";

#define CHECK(cond) do { \
        g_checks++; \
        if (!(cond)) { \
            g_failures++; \
            fprintf(stderr, "FAIL %s:%d [%s]: %s\n", __FILE__, __LINE__, g_test, #cond); \
        } \
    } while (0)

#define CHECK_STR(a, b) do { \
        const char *a_ = (a), *b_ = (b); \
        g_checks++; \
        if (strcmp(a_, b_) != 0) { \
            g_failures++; \
            fprintf(stderr, "FAIL %s:%d [%s]:\n   got: \"%s\"\n  want: \"%s\"\n", __FILE__, __LINE__, g_test, a_, b_); \
        } \
    } while (0)

#define CHECK_PREFIX(a, prefix) do { \
        const char *a_ = (a), *p_ = (prefix); \
        g_checks++; \
        if (strncmp(a_, p_, strlen(p_)) != 0) { \
            g_failures++; \
            fprintf(stderr, "FAIL %s:%d [%s]:\n   got: \"%s\"\n  want prefix: \"%s\"\n", __FILE__, __LINE__, g_test, a_, p_); \
        } \
    } while (0)

#define RUN(fn) do { g_test = #fn; fn(); } while (0)

/* ---- fake platform ------------------------------------------------------------------- */

#define TEST_ID "3F9A0C11D2E4B758"
static const uint8_t k_fake_der[] = {0x30, 0x06, 0x02, 0x01, 0x11, 0x02, 0x01, 0x22};
#define FAKE_DER_HEX "3006020111020122"

typedef struct {
    /* signer */
    int sign_calls;
    bool sign_fail;
    char last_signed[PH_PROTO_MAX_MSG];
    /* counter */
    uint32_t counter;
    bool counter_get_fail;
    bool counter_inc_fail;
    /* vendor key (real Ed25519) */
    uint8_t vendor_pub[32];
    uint8_t vendor_sk[64];
    /* storage */
    bool unlocked;
    bool factory;
    uint32_t disk, sys;
    /* display */
    int show_calls, done_calls;
    int last_pct;
    char last_text[PH_PROTO_MAX_LINE + 1];
    /* output */
    int replies;
    char out[8192];
    size_t out_len;
} fake_t;

static int fake_sign(void *ctx, const uint8_t *msg, size_t len, uint8_t *der, size_t cap, size_t *der_len)
{
    fake_t *f = ctx;
    f->sign_calls++;
    memcpy(f->last_signed, msg, len);
    f->last_signed[len] = '\0';
    if (f->sign_fail || cap < sizeof(k_fake_der)) {
        return -1;
    }
    memcpy(der, k_fake_der, sizeof(k_fake_der));
    *der_len = sizeof(k_fake_der);
    return 0;
}

static bool fake_verify(void *ctx, const uint8_t sig[64], const uint8_t *msg, size_t len)
{
    fake_t *f = ctx;
    return ph_unlock_verify(f->vendor_pub, sig, msg, len);
}

static int fake_counter_get(void *ctx, uint32_t *v)
{
    fake_t *f = ctx;
    if (f->counter_get_fail) {
        return -1;
    }
    *v = f->counter;
    return 0;
}

static int fake_counter_inc(void *ctx, uint32_t *v)
{
    fake_t *f = ctx;
    if (f->counter_inc_fail || f->counter == UINT32_MAX) {
        return -1;
    }
    f->counter++;
    *v = f->counter;
    return 0;
}

static void fake_set_unlocked(void *ctx, bool u)
{
    ((fake_t *)ctx)->unlocked = u;
}

static bool fake_writable(void *ctx)
{
    fake_t *f = ctx;
    return f->factory || f->unlocked;
}

static void fake_sectors(void *ctx, uint32_t *a, uint32_t *b)
{
    fake_t *f = ctx;
    *a = f->disk;
    *b = f->sys;
}

static void fake_show(void *ctx, int pct, const char *text)
{
    fake_t *f = ctx;
    f->show_calls++;
    f->last_pct = pct;
    snprintf(f->last_text, sizeof(f->last_text), "%s", text);
}

static void fake_done(void *ctx, const char *text)
{
    fake_t *f = ctx;
    f->done_calls++;
    snprintf(f->last_text, sizeof(f->last_text), "%s", text);
}

static void fake_write(void *ctx, const char *line, size_t len)
{
    fake_t *f = ctx;
    f->replies++;
    if (f->out_len + len < sizeof(f->out)) {
        memcpy(f->out + f->out_len, line, len);
        f->out_len += len;
        f->out[f->out_len] = '\0';
    }
}

static const ph_proto_ops_t k_ops = {
    .sign = fake_sign,
    .verify_unlock = fake_verify,
    .counter_get = fake_counter_get,
    .counter_increment = fake_counter_inc,
    .sys_set_unlocked = fake_set_unlocked,
    .sys_is_writable = fake_writable,
    .storage_sectors = fake_sectors,
    .show = fake_show,
    .done = fake_done,
    .write = fake_write,
};

static fake_t F;
static ph_proto_t P;
static uint8_t k_pub[65];

static void setup(void)
{
    memset(&F, 0, sizeof(F));
    uint8_t seed[32];
    for (int i = 0; i < 32; i++) {
        seed[i] = (uint8_t)(0xA0 + i);
    }
    crypto_ed25519_key_pair(F.vendor_sk, F.vendor_pub, seed); /* wipes seed */
    F.disk = 250085376;   /* 128 GB card */
    F.sys = 8390656;      /* 2048 + 4 GiB */
    F.counter = 0;
    k_pub[0] = 0x04;
    for (int i = 1; i < 65; i++) {
        k_pub[i] = (uint8_t)i;
    }
    ph_proto_init(&P, &k_ops, &F, k_pub, TEST_ID, "dev", PH_FW_VERSION);
}

/* Send one line through the byte feeder and return the single reply (without '\n'). */
static char g_reply[PH_PROTO_MAX_REPLY];
static const char *cmd(const char *line)
{
    F.out_len = 0;
    F.out[0] = '\0';
    int before = F.replies;
    ph_proto_feed(&P, (const uint8_t *)line, strlen(line));
    ph_proto_feed(&P, (const uint8_t *)"\n", 1);
    CHECK(F.replies == before + 1);              /* exactly one reply per line */
    CHECK(F.out_len > 0 && F.out[F.out_len - 1] == '\n');
    size_t n = F.out_len ? F.out_len - 1 : 0;
    CHECK(memchr(F.out, '\n', n) == NULL);       /* single line */
    memcpy(g_reply, F.out, n);
    g_reply[n] = '\0';
    return g_reply;
}

static void make_token(uint32_t counter, const char *id, char hex_out[129])
{
    char msg[128];
    int n = ph_proto_unlock_msg(msg, sizeof(msg), id, counter);
    uint8_t sig[64];
    crypto_ed25519_sign(sig, F.vendor_sk, (const uint8_t *)msg, (size_t)n);
    ph_hex_encode(sig, 64, hex_out, false);
}

static const char *k_nonce = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
static const char *k_seal = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/* ---- tests: helpers ----------------------------------------------------------------- */

static void test_util_hex(void)
{
    uint8_t in[] = {0x00, 0xAB, 0x7F, 0xFF};
    char out[9];
    ph_hex_encode(in, 4, out, false);
    CHECK_STR(out, "00ab7fff");
    ph_hex_encode(in, 4, out, true);
    CHECK_STR(out, "00AB7FFF");
    uint8_t back[4];
    CHECK(ph_hex_decode("00aB7fFF", 8, back, 4));
    CHECK(memcmp(back, in, 4) == 0);
    CHECK(!ph_hex_decode("00ab7ff", 7, back, 4));
    CHECK(!ph_hex_decode("00ab7fgf", 8, back, 4));
}

static void test_util_b64_and_vendor_key(void)
{
    uint8_t out[64];
    CHECK(ph_b64_decode("TWFu", out, sizeof(out)) == 3 && memcmp(out, "Man", 3) == 0);
    CHECK(ph_b64_decode("TWE=", out, sizeof(out)) == 2 && memcmp(out, "Ma", 2) == 0);
    CHECK(ph_b64_decode("TQ==", out, sizeof(out)) == 1 && out[0] == 'M');
    CHECK(ph_b64_decode("TQ=", out, sizeof(out)) == -1);
    CHECK(ph_b64_decode("T===", out, sizeof(out)) == -1);
    CHECK(ph_b64_decode("TQ==TWFu", out, sizeof(out)) == -1);
    CHECK(ph_b64_decode("TW!u", out, sizeof(out)) == -1);
    CHECK(ph_b64_decode("", out, sizeof(out)) == -1);
    CHECK(ph_b64_decode("TWFuTWFu", out, 5) == -1);

    /* the production vendor key from docs (Kconfig default) */
    uint8_t key[32];
    CHECK(ph_unlock_parse_vendor_key("tx/bkq1o9IfA74yUxuVu3xv04DB69PFuQAshla8ECec=", key));
    CHECK(key[0] == 0xb7 && key[1] == 0x1f && key[31] == 0xe7);
    CHECK(!ph_unlock_parse_vendor_key("TWFu", key));
}

static void test_util_validators(void)
{
    CHECK(ph_is_lower_hex("0af9", 4));
    CHECK(!ph_is_lower_hex("0aF9", 4));
    CHECK(!ph_is_lower_hex("", 0));
    CHECK(ph_is_canonical_decimal("0", 1, 19));
    CHECK(ph_is_canonical_decimal("1732875000", 10, 19));
    CHECK(!ph_is_canonical_decimal("01", 2, 19));
    CHECK(!ph_is_canonical_decimal("-1", 2, 19));
    CHECK(!ph_is_canonical_decimal("12345678901234567890", 20, 19));
    CHECK(ph_is_valid_label("PC-01_a.b", 9));
    CHECK(!ph_is_valid_label("PC/01", 5));
    CHECK(!ph_is_valid_label("", 0));
    char l64[65], l65[66];
    memset(l64, 'a', 64);
    l64[64] = 0;
    memset(l65, 'a', 65);
    l65[65] = 0;
    CHECK(ph_is_valid_label(l64, 64));
    CHECK(!ph_is_valid_label(l65, 65));

    uint8_t h[32] = {0x3F, 0x9A, 0x0C, 0x11, 0xD2, 0xE4, 0xB7, 0x58, 0xFF};
    char id[17];
    ph_device_id_from_hash(h, id);
    CHECK_STR(id, "3F9A0C11D2E4B758");
}

static void test_unlock_verify_real_ed25519(void)
{
    setup();
    char msg[64];
    int n = ph_proto_unlock_msg(msg, sizeof(msg), TEST_ID, 7);
    CHECK_STR(msg, "PH1|unlock|3F9A0C11D2E4B758|7");
    uint8_t sig[64];
    crypto_ed25519_sign(sig, F.vendor_sk, (const uint8_t *)msg, (size_t)n);
    CHECK(ph_unlock_verify(F.vendor_pub, sig, (const uint8_t *)msg, (size_t)n));
    sig[10] ^= 1;
    CHECK(!ph_unlock_verify(F.vendor_pub, sig, (const uint8_t *)msg, (size_t)n));
    sig[10] ^= 1;
    msg[n - 1] = '8';
    CHECK(!ph_unlock_verify(F.vendor_pub, sig, (const uint8_t *)msg, (size_t)n));
}

/* Vectors from independent implementations: RFC 8032 section 7.1 TEST 2, and a PH1 unlock token
 * signed with Python "cryptography" (OpenSSL) using seed 00 01 02 .. 1f. */
static void test_unlock_verify_external_vectors(void)
{
    uint8_t pub[32], sig[64], msg = 0x72;
    CHECK(ph_hex_decode("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", 64, pub, 32));
    CHECK(ph_hex_decode("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00", 128, sig, 64));
    CHECK(ph_unlock_verify(pub, sig, &msg, 1));
    msg = 0x73;
    CHECK(!ph_unlock_verify(pub, sig, &msg, 1));

    const char *m = "PH1|unlock|3F9A0C11D2E4B758|7";
    CHECK(ph_hex_decode("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8", 64, pub, 32));
    CHECK(ph_hex_decode("5f20ad906a4c273667e2e79a0f4f4d0dd9215cf9e8042ca6008e6103a59d1ab5"
                        "9f20b631a6f3d8c8f951833bc312b7ca647c85765ae2197f0f74d4dca3b89a05", 128, sig, 64));
    CHECK(ph_unlock_verify(pub, sig, (const uint8_t *)m, strlen(m)));

    /* the same token through the protocol, with this public key as the vendor key */
    setup();
    memcpy(F.vendor_pub, pub, 32);
    F.counter = 7;
    char line[200];
    snprintf(line, sizeof(line), "UNLOCK 5f20ad906a4c273667e2e79a0f4f4d0dd9215cf9e8042ca6008e6103a59d1ab5"
             "9f20b631a6f3d8c8f951833bc312b7ca647c85765ae2197f0f74d4dca3b89a05");
    CHECK_STR(cmd(line), "OK counter=8");
    CHECK(F.unlocked);
    CHECK_STR(cmd(line), "ERR token"); /* single use */
}

/* ---- tests: commands ---------------------------------------------------------------- */

static void test_hello(void)
{
    setup();
    CHECK_STR(cmd("HELLO"), "OK POCKETHUNTER 1.0.0 " TEST_ID);
    CHECK_STR(cmd("HELLO extra"), "ERR syntax");
    CHECK_STR(cmd("hello"), "ERR unknown");
    CHECK_STR(cmd("HELLO "), "OK POCKETHUNTER 1.0.0 " TEST_ID); /* trailing blank ignored */
}

static void test_info(void)
{
    setup();
    F.counter = 42;
    char want[512];
    char pubhex[131];
    ph_hex_encode(k_pub, 65, pubhex, false);
    snprintf(want, sizeof(want), "OK id=%s pub=%s counter=42 keysrc=dev disk=250085376 sys=8390656 sysrw=0 fw=1.0.0",
             TEST_ID, pubhex);
    CHECK_STR(cmd("INFO"), want);
    CHECK(strlen(pubhex) == 130 && pubhex[0] == '0' && pubhex[1] == '4');

    F.factory = true;
    CHECK(strstr(cmd("INFO"), " sysrw=1 ") != NULL);
    F.factory = false;

    F.disk = 0; /* card absent */
    CHECK(strstr(cmd("INFO"), " disk=0 sys=8390656 ") != NULL);

    F.counter_get_fail = true;
    CHECK_STR(cmd("INFO"), "ERR counter");
    CHECK_STR(cmd("INFO x"), "ERR syntax");
}

static void test_challenge(void)
{
    setup();
    char line[200];
    snprintf(line, sizeof(line), "CHALLENGE %s", k_nonce);
    CHECK_STR(cmd(line), "OK sig=" FAKE_DER_HEX);
    char want_msg[200];
    snprintf(want_msg, sizeof(want_msg), "PH1|challenge|%s|%s", TEST_ID, k_nonce);
    CHECK_STR(F.last_signed, want_msg);
    CHECK(F.counter == 0); /* challenge does not touch the counter */

    CHECK_STR(cmd("CHALLENGE"), "ERR syntax");
    CHECK_STR(cmd("CHALLENGE 00112233"), "ERR nonce");
    /* upper-case hex is not the canonical form */
    CHECK_STR(cmd("CHALLENGE 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF"), "ERR nonce");
    /* 65 chars */
    snprintf(line, sizeof(line), "CHALLENGE %s0", k_nonce);
    CHECK_STR(cmd(line), "ERR nonce");
    snprintf(line, sizeof(line), "CHALLENGE %s %s", k_nonce, k_nonce);
    CHECK_STR(cmd(line), "ERR syntax");
    snprintf(line, sizeof(line), "CHALLENGE  %s", k_nonce); /* double space */
    CHECK_STR(cmd(line), "ERR syntax");

    F.sign_fail = true;
    snprintf(line, sizeof(line), "CHALLENGE %s", k_nonce);
    CHECK_STR(cmd(line), "ERR sign");
}

static void test_seal_and_counter(void)
{
    setup();
    char line[300], want_msg[300];
    snprintf(line, sizeof(line), "SEAL %s 1732875000 PC-01", k_seal);
    CHECK_STR(cmd(line), "OK counter=1 sig=" FAKE_DER_HEX);
    snprintf(want_msg, sizeof(want_msg), "PH1|seal|%s|1|%s|1732875000|PC-01", TEST_ID, k_seal);
    CHECK_STR(F.last_signed, want_msg);
    CHECK(F.counter == 1);

    CHECK_STR(cmd(line), "OK counter=2 sig=" FAKE_DER_HEX);
    snprintf(want_msg, sizeof(want_msg), "PH1|seal|%s|2|%s|1732875000|PC-01", TEST_ID, k_seal);
    CHECK_STR(F.last_signed, want_msg);
    CHECK(strstr(cmd("INFO"), " counter=2 ") != NULL);

    /* validation errors do not consume the counter */
    int signs = F.sign_calls;
    CHECK_STR(cmd("SEAL"), "ERR syntax");
    snprintf(line, sizeof(line), "SEAL %s 1732875000", k_seal);
    CHECK_STR(cmd(line), "ERR syntax");
    snprintf(line, sizeof(line), "SEAL %s 1732875000 PC-01 extra", k_seal);
    CHECK_STR(cmd(line), "ERR syntax");
    CHECK_STR(cmd("SEAL abc 1732875000 PC-01"), "ERR seal");
    snprintf(line, sizeof(line), "SEAL %.63sA 1 PC", k_seal);
    CHECK_STR(cmd(line), "ERR seal");
    snprintf(line, sizeof(line), "SEAL %s 01732875000 PC-01", k_seal);
    CHECK_STR(cmd(line), "ERR time");
    snprintf(line, sizeof(line), "SEAL %s 17x2 PC-01", k_seal);
    CHECK_STR(cmd(line), "ERR time");
    snprintf(line, sizeof(line), "SEAL %s -5 PC-01", k_seal);
    CHECK_STR(cmd(line), "ERR time");
    snprintf(line, sizeof(line), "SEAL %s 1732875000 PC/01", k_seal);
    CHECK_STR(cmd(line), "ERR label");
    snprintf(line, sizeof(line), "SEAL %s 1732875000 %s", k_seal,
             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); /* 65 */
    CHECK_STR(cmd(line), "ERR label");
    snprintf(line, sizeof(line), "SEAL %s 0 %s", k_seal,
             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); /* 64 ok */
    CHECK_PREFIX(cmd(line), "OK counter=3 sig=");
    CHECK(F.counter == 3);
    CHECK(F.sign_calls == signs + 1);

    /* counter cannot be persisted -> nothing signed */
    F.counter_inc_fail = true;
    signs = F.sign_calls;
    snprintf(line, sizeof(line), "SEAL %s 1732875000 PC-01", k_seal);
    CHECK_STR(cmd(line), "ERR counter");
    CHECK(F.sign_calls == signs);
    F.counter_inc_fail = false;

    /* signing fails after the increment: the value is consumed (counter only increases) */
    F.sign_fail = true;
    CHECK_STR(cmd(line), "ERR sign");
    CHECK(F.counter == 4);
    F.sign_fail = false;
    CHECK_STR(cmd(line), "OK counter=5 sig=" FAKE_DER_HEX);

    /* exhausted counter never wraps */
    F.counter = UINT32_MAX - 1;
    CHECK_STR(cmd(line), "OK counter=4294967295 sig=" FAKE_DER_HEX);
    CHECK_STR(cmd(line), "ERR counter");
    CHECK(F.counter == UINT32_MAX);
}

static void test_show_done(void)
{
    setup();
    CHECK_STR(cmd("SHOW 42 Collecting browser data"), "OK");
    CHECK(F.show_calls == 1 && F.last_pct == 42);
    CHECK_STR(F.last_text, "Collecting browser data");
    CHECK_STR(cmd("SHOW - Waiting  for   host"), "OK");
    CHECK(F.last_pct == PH_PCT_NONE);
    CHECK_STR(F.last_text, "Waiting  for   host"); /* inner spacing kept */
    CHECK_STR(cmd("SHOW 0 x"), "OK");
    CHECK(F.last_pct == 0);
    CHECK_STR(cmd("SHOW 100"), "OK");
    CHECK(F.last_pct == 100);
    CHECK_STR(F.last_text, "");
    CHECK_STR(cmd("SHOW 101 x"), "ERR pct");
    CHECK_STR(cmd("SHOW -1 x"), "ERR pct");
    CHECK_STR(cmd("SHOW abc"), "ERR pct");
    CHECK_STR(cmd("SHOW 1000 x"), "ERR pct");
    CHECK_STR(cmd("SHOW"), "ERR syntax");
    CHECK(F.show_calls == 4);

    CHECK_STR(cmd("DONE Remove device"), "OK");
    CHECK(F.done_calls == 1);
    CHECK_STR(F.last_text, "Remove device");
    CHECK_STR(cmd("DONE"), "OK");
    CHECK(F.done_calls == 2);
    CHECK_STR(F.last_text, "");
}

static void test_unlock_lock(void)
{
    setup();
    F.counter = 10;
    char tok[129], line[300];
    make_token(10, TEST_ID, tok);

    CHECK(strstr(cmd("INFO"), " sysrw=0 ") != NULL);
    snprintf(line, sizeof(line), "UNLOCK %s", tok);
    CHECK_STR(cmd(line), "OK counter=11");
    CHECK(F.unlocked);
    CHECK(F.counter == 11);
    CHECK(strstr(cmd("INFO"), " counter=11 ") != NULL);
    CHECK(strstr(cmd("INFO"), " sysrw=1 ") != NULL);

    /* single use: the same token is now for a stale counter */
    CHECK_STR(cmd("LOCK"), "OK");
    CHECK(!F.unlocked);
    CHECK(strstr(cmd("INFO"), " sysrw=0 ") != NULL);
    CHECK_STR(cmd(line), "ERR token");
    CHECK(!F.unlocked);
    CHECK(F.counter == 11);

    /* fresh token for the current counter works; upper-case hex accepted for the token */
    make_token(11, TEST_ID, tok);
    for (char *c = tok; *c; c++) {
        if (*c >= 'a' && *c <= 'f') {
            *c = (char)(*c - 'a' + 'A');
        }
    }
    snprintf(line, sizeof(line), "UNLOCK %s", tok);
    CHECK_STR(cmd(line), "OK counter=12");
    CHECK(F.unlocked);
    CHECK_STR(cmd("LOCK"), "OK");

    /* token for another device */
    make_token(12, "0000000000000000", tok);
    snprintf(line, sizeof(line), "UNLOCK %s", tok);
    CHECK_STR(cmd(line), "ERR token");

    /* token for a future counter */
    make_token(13, TEST_ID, tok);
    snprintf(line, sizeof(line), "UNLOCK %s", tok);
    CHECK_STR(cmd(line), "ERR token");

    /* a SEAL in between invalidates an issued token */
    make_token(12, TEST_ID, tok);
    char seal_line[200];
    snprintf(seal_line, sizeof(seal_line), "SEAL %s 1 PC", k_seal);
    CHECK_PREFIX(cmd(seal_line), "OK counter=13 ");
    snprintf(line, sizeof(line), "UNLOCK %s", tok);
    CHECK_STR(cmd(line), "ERR token");

    /* malformed */
    CHECK_STR(cmd("UNLOCK"), "ERR syntax");
    CHECK_STR(cmd("UNLOCK abcd"), "ERR token");
    make_token(13, TEST_ID, tok);
    tok[5] = 'x';
    snprintf(line, sizeof(line), "UNLOCK %s", tok);
    CHECK_STR(cmd(line), "ERR token");
    make_token(13, TEST_ID, tok);
    snprintf(line, sizeof(line), "UNLOCK %s %s", tok, tok);
    CHECK_STR(cmd(line), "ERR syntax");
    CHECK(!F.unlocked);
    CHECK(F.counter == 13);

    /* counter cannot be persisted: stay locked so the token cannot be replayed */
    F.counter_inc_fail = true;
    snprintf(line, sizeof(line), "UNLOCK %s", tok);
    CHECK_STR(cmd(line), "ERR counter");
    CHECK(!F.unlocked);
    F.counter_inc_fail = false;
    CHECK_STR(cmd(line), "OK counter=14");
    CHECK(F.unlocked);

    /* counter read failure */
    F.counter_get_fail = true;
    CHECK_STR(cmd(line), "ERR counter");
    F.counter_get_fail = false;

    CHECK_STR(cmd("LOCK now"), "ERR syntax");
    CHECK(F.unlocked);
    CHECK_STR(cmd("LOCK"), "OK");
    CHECK(!F.unlocked);
}

static void test_unknown(void)
{
    setup();
    CHECK_STR(cmd("FOO"), "ERR unknown");
    CHECK_STR(cmd("FOO bar baz"), "ERR unknown");
    CHECK_STR(cmd("  "), "ERR unknown");
    CHECK_STR(cmd("Info"), "ERR unknown");
}

/* ---- tests: framing ----------------------------------------------------------------- */

static void feed(const char *s)
{
    ph_proto_feed(&P, (const uint8_t *)s, strlen(s));
}

static void test_framing(void)
{
    setup();
    /* CR ignored */
    F.out_len = 0;
    feed("HELLO\r\n");
    CHECK_STR(F.out, "OK POCKETHUNTER 1.0.0 " TEST_ID "\n");
    F.out_len = 0;
    feed("HEL\rLO\n");
    CHECK_STR(F.out, "OK POCKETHUNTER 1.0.0 " TEST_ID "\n");

    /* empty lines: no reply */
    int before = F.replies;
    feed("\n\r\n\n");
    CHECK(F.replies == before);

    /* several lines in one chunk, and a line split across chunks */
    F.out_len = 0;
    before = F.replies;
    feed("LOCK\nHELLO\nIN");
    CHECK(F.replies == before + 2);
    feed("FO\n");
    CHECK(F.replies == before + 3);
    CHECK_PREFIX(F.out, "OK\nOK POCKETHUNTER 1.0.0 " TEST_ID "\nOK id=");

    /* non-ASCII and control bytes -> one ERR syntax for the line */
    F.out_len = 0;
    before = F.replies;
    const uint8_t bad[] = {'H', 'E', 0xC3, 0xA4, 'L', 'O', '\n'};
    ph_proto_feed(&P, bad, sizeof(bad));
    CHECK(F.replies == before + 1);
    CHECK_STR(F.out, "ERR syntax\n");
    F.out_len = 0;
    const uint8_t nul[] = {'H', 0x00, 'I', '\n'};
    ph_proto_feed(&P, nul, sizeof(nul));
    CHECK_STR(F.out, "ERR syntax\n");

    /* tab is treated like a space in SHOW text */
    F.out_len = 0;
    feed("SHOW 5 a\tb\n");
    CHECK_STR(F.out, "OK\n");
    CHECK_STR(F.last_text, "a b");

    /* reset drops a partial line */
    F.out_len = 0;
    feed("HEL");
    ph_proto_reset_line(&P);
    feed("LOCK\n");
    CHECK_STR(F.out, "OK\n");
}

static void test_line_length_limit(void)
{
    setup();
    char line[2048];
    /* exactly 300 bytes: accepted */
    strcpy(line, "SHOW 50 ");
    size_t n = strlen(line);
    while (n < PH_PROTO_MAX_LINE) {
        line[n++] = 'x';
    }
    line[n] = '\0';
    CHECK(strlen(line) == 300);
    CHECK_STR(cmd(line), "OK");
    CHECK(strlen(F.last_text) == 300 - 8);

    /* 300 bytes + CR + LF: CR does not count */
    F.out_len = 0;
    feed(line);
    feed("\r\n");
    CHECK_STR(F.out, "OK\n");

    /* 301 bytes: rejected, exactly one reply */
    line[n++] = 'x';
    line[n] = '\0';
    int shows = F.show_calls;
    CHECK_STR(cmd(line), "ERR toolong");
    CHECK(F.show_calls == shows);

    /* 2000 bytes, fed in pieces: still one reply, and the next line works */
    memset(line, 'A', 2000);
    line[2000] = '\0';
    F.out_len = 0;
    int before = F.replies;
    feed(line);
    feed(line);
    feed("\n");
    CHECK(F.replies == before + 1);
    CHECK_STR(F.out, "ERR toolong\n");
    CHECK_STR(cmd("HELLO"), "OK POCKETHUNTER 1.0.0 " TEST_ID);

    /* direct handler also enforces the limit */
    char reply[PH_PROTO_MAX_REPLY];
    memset(line, 'B', 400);
    line[400] = '\0';
    ph_proto_handle_line(&P, line, reply, sizeof(reply));
    CHECK_STR(reply, "ERR toolong\n");
}

/* ---- tests: protected range --------------------------------------------------------- */

#define SYS 8390656u /* 2048 + 4 GiB */

static void test_guard_range(void)
{
    CHECK(ph_guard_sys_sectors(4096) == SYS);
    CHECK(ph_guard_sys_sectors(64) == 2048u + 131072u);

    /* locked */
    CHECK(!ph_guard_range_ok(0, 1, SYS, false));            /* MBR */
    CHECK(!ph_guard_range_ok(1, 2047, SYS, false));         /* gap */
    CHECK(!ph_guard_range_ok(2048, 64, SYS, false));        /* partition 1 */
    CHECK(!ph_guard_range_ok(SYS - 1, 1, SYS, false));      /* last protected sector */
    CHECK(ph_guard_range_ok(SYS, 1, SYS, false));           /* first evidence sector */
    CHECK(ph_guard_range_ok(SYS, 64, SYS, false));
    CHECK(ph_guard_range_ok(250085375, 1, SYS, false));     /* last sector of the card */
    CHECK(!ph_guard_range_ok(SYS - 1, 2, SYS, false));      /* straddles the boundary */
    CHECK(!ph_guard_range_ok(SYS - 64, 128, SYS, false));
    CHECK(!ph_guard_range_ok(0, 250085376, SYS, false));    /* whole disk */
    CHECK(ph_guard_range_ok(0, 0, SYS, false));             /* zero-length write */
    CHECK(ph_guard_range_ok(UINT64_MAX - 5, 3, SYS, false));

    /* unlocked: everything */
    CHECK(ph_guard_range_ok(0, 1, SYS, true));
    CHECK(ph_guard_range_ok(SYS - 1, 2, SYS, true));
    CHECK(ph_guard_range_ok(SYS, 1, SYS, true));
}

static void cdb10(uint8_t *c, uint8_t op, uint32_t lba, uint16_t n)
{
    memset(c, 0, 16);
    c[0] = op;
    c[2] = (uint8_t)(lba >> 24);
    c[3] = (uint8_t)(lba >> 16);
    c[4] = (uint8_t)(lba >> 8);
    c[5] = (uint8_t)lba;
    c[7] = (uint8_t)(n >> 8);
    c[8] = (uint8_t)n;
}

static void cdb16(uint8_t *c, uint8_t op, uint64_t lba, uint32_t n)
{
    memset(c, 0, 16);
    c[0] = op;
    for (int i = 0; i < 8; i++) {
        c[2 + i] = (uint8_t)(lba >> (56 - 8 * i));
    }
    for (int i = 0; i < 4; i++) {
        c[10 + i] = (uint8_t)(n >> (24 - 8 * i));
    }
}

static void test_guard_cdb(void)
{
    uint8_t c[16];
    /* WRITE(10) */
    cdb10(c, 0x2A, 0, 8);
    CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_DENY);
    CHECK(ph_guard_check_cdb(c, SYS, true) == PH_GUARD_ALLOW);
    cdb10(c, 0x2A, SYS - 4, 8);
    CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_DENY);   /* straddling */
    cdb10(c, 0x2A, SYS, 8);
    CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_ALLOW);
    cdb10(c, 0x2A, SYS - 1, 0);
    CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_ALLOW);  /* no blocks transferred */
    /* WRITE AND VERIFY(10) */
    cdb10(c, 0x2E, 100, 1);
    CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_DENY);
    /* WRITE SAME(10): 0 blocks = to the end of the medium */
    cdb10(c, 0x41, SYS, 0);
    CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_ALLOW);
    cdb10(c, 0x41, 2047, 0);
    CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_DENY);
    /* WRITE(6): 21-bit LBA, length 0 = 256 */
    memset(c, 0, 16);
    c[0] = 0x0A;
    c[3] = 5;
    CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_DENY);
    CHECK(ph_guard_check_cdb(c, SYS, true) == PH_GUARD_ALLOW);
    /* WRITE(12) */
    memset(c, 0, 16);
    c[0] = 0xAA;
    c[2] = (uint8_t)(SYS >> 24); c[3] = (uint8_t)(SYS >> 16); c[4] = (uint8_t)(SYS >> 8); c[5] = (uint8_t)SYS;
    c[9] = 16;
    CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_ALLOW);
    c[2] = (uint8_t)((SYS - 1) >> 24); c[3] = (uint8_t)((SYS - 1) >> 16);
    c[4] = (uint8_t)((SYS - 1) >> 8); c[5] = (uint8_t)(SYS - 1);       /* straddles */
    CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_DENY);
    /* WRITE(16), WRITE AND VERIFY(16), WRITE SAME(16) */
    cdb16(c, 0x8A, SYS, 1);
    CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_ALLOW);
    cdb16(c, 0x8A, SYS - 1, 1);
    CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_DENY);
    cdb16(c, 0x8A, 0x100000000ull, 1);                           /* LBA above 2^32 */
    CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_ALLOW);
    cdb16(c, 0x8E, 0, 1);
    CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_DENY);
    cdb16(c, 0x93, 0, 0);
    CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_DENY);
    CHECK(ph_guard_check_cdb(c, SYS, true) == PH_GUARD_ALLOW);
    /* range unknown / whole medium: denied while locked */
    const uint8_t whole[] = {0x42, 0x04, 0x89, 0x8B, 0x9C};
    for (size_t i = 0; i < sizeof(whole); i++) {
        memset(c, 0, 16);
        c[0] = whole[i];
        CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_DENY);
        CHECK(ph_guard_check_cdb(c, SYS, true) == PH_GUARD_ALLOW);
    }
    /* reads and other commands are not writes */
    const uint8_t reads[] = {0x28, 0xA8, 0x88, 0x08, 0x00, 0x12, 0x25, 0x1A, 0x5A, 0x35, 0x2F, 0x1E, 0x1B};
    for (size_t i = 0; i < sizeof(reads); i++) {
        memset(c, 0, 16);
        c[0] = reads[i];
        CHECK(ph_guard_check_cdb(c, SYS, false) == PH_GUARD_NOT_A_WRITE);
    }
}

/* UNLOCK/LOCK through the protocol drive the same flag the guard uses. */
static void test_guard_with_unlock_lock(void)
{
    setup();
    F.counter = 3;
    char tok[129], line[300];
    CHECK(!ph_guard_range_ok(0, 1, F.sys, fake_writable(&F)));
    CHECK(!ph_guard_range_ok(F.sys - 1, 2, F.sys, fake_writable(&F)));
    CHECK(ph_guard_range_ok(F.sys, 2, F.sys, fake_writable(&F)));

    make_token(3, TEST_ID, tok);
    snprintf(line, sizeof(line), "UNLOCK %s", tok);
    CHECK_STR(cmd(line), "OK counter=4");
    CHECK(strstr(cmd("INFO"), " sysrw=1 ") != NULL);
    CHECK(ph_guard_range_ok(0, 1, F.sys, fake_writable(&F)));
    CHECK(ph_guard_range_ok(F.sys - 1, 2, F.sys, fake_writable(&F)));

    CHECK_STR(cmd("LOCK"), "OK");
    CHECK(strstr(cmd("INFO"), " sysrw=0 ") != NULL);
    CHECK(!ph_guard_range_ok(0, 1, F.sys, fake_writable(&F)));
    CHECK(!ph_guard_range_ok(2048, 8, F.sys, fake_writable(&F)));
    CHECK(ph_guard_range_ok(F.sys, 8, F.sys, fake_writable(&F)));

    /* the spent token does not reopen the range */
    CHECK_STR(cmd(line), "ERR token");
    CHECK(!ph_guard_range_ok(0, 1, F.sys, fake_writable(&F)));

    /* factory mode: always writable, sysrw=1 */
    F.factory = true;
    CHECK(ph_guard_range_ok(0, 1, F.sys, fake_writable(&F)));
    CHECK(strstr(cmd("INFO"), " sysrw=1 ") != NULL);
}

/* ---- tests: screen ------------------------------------------------------------------ */

static void test_screen_wrap(void)
{
    ph_screen_line_t l[3];
    size_t n = ph_screen_wrap("Start the PC from this device, or open START-HERE", l, 3);
    CHECK(n == 3);
    CHECK_STR(l[0], "Start the PC from");
    CHECK_STR(l[1], "this device, or open");
    CHECK_STR(l[2], "START-HERE");

    n = ph_screen_wrap("abcdefghijklmnopqrstuvwxyz0123456789", l, 3);
    CHECK(n == 2);
    CHECK_STR(l[0], "abcdefghijklmnopqrstu");
    CHECK_STR(l[1], "vwxyz0123456789");

    n = ph_screen_wrap("", l, 3);
    CHECK(n == 0);

    n = ph_screen_wrap("one two three four five six seven eight nine ten eleven twelve thirteen", l, 3);
    CHECK(n == 3);
    for (size_t i = 0; i < n; i++) {
        CHECK(strlen(l[i]) <= PH_SCREEN_COLS);
    }

    n = ph_screen_wrap("exactly twenty-one ch", l, 3);
    CHECK(n == 1);
    CHECK_STR(l[0], "exactly twenty-one ch");

    n = ph_screen_wrap("bad\x01" "char", l, 3);
    CHECK_STR(l[0], "bad?char");
}

static int count_pixels(const uint8_t *fb)
{
    int c = 0;
    for (int i = 0; i < PH_SCREEN_FB_SIZE; i++) {
        for (int b = 0; b < 8; b++) {
            c += (fb[i] >> b) & 1;
        }
    }
    return c;
}

static void test_screen_render(void)
{
    uint8_t fb[PH_SCREEN_FB_SIZE];
    ph_screen_render_boot(fb, TEST_ID, "Ready");
    CHECK(count_pixels(fb) > 100);
    ph_screen_render_connected(fb);
    CHECK(count_pixels(fb) > 100);

    ph_screen_render_progress(fb, 0, "x");
    CHECK(!ph_fb_get_pixel(fb, 10, 10));
    ph_screen_render_progress(fb, 50, "x");
    CHECK(ph_fb_get_pixel(fb, 10, 10));
    CHECK(ph_fb_get_pixel(fb, 60, 10));
    CHECK(!ph_fb_get_pixel(fb, 100, 10));
    ph_screen_render_progress(fb, 100, "x");
    CHECK(ph_fb_get_pixel(fb, 125, 10));
    ph_screen_render_progress(fb, -1, "only text");
    CHECK(!ph_fb_get_pixel(fb, 0, 4)); /* no frame */
    CHECK(count_pixels(fb) > 20);

    ph_screen_render_done(fb, "Remove device");
    CHECK(count_pixels(fb) > 150);

    ph_fb_clear(fb);
    ph_fb_set_pixel(fb, 127, 63, true);
    CHECK(fb[PH_SCREEN_FB_SIZE - 1] == 0x80);
    ph_fb_set_pixel(fb, 128, 0, true); /* clipped */
    ph_fb_set_pixel(fb, -1, 0, true);
    CHECK(count_pixels(fb) == 1);
}

int main(void)
{
    RUN(test_util_hex);
    RUN(test_util_b64_and_vendor_key);
    RUN(test_util_validators);
    RUN(test_unlock_verify_real_ed25519);
    RUN(test_unlock_verify_external_vectors);
    RUN(test_hello);
    RUN(test_info);
    RUN(test_challenge);
    RUN(test_seal_and_counter);
    RUN(test_show_done);
    RUN(test_unlock_lock);
    RUN(test_unknown);
    RUN(test_framing);
    RUN(test_line_length_limit);
    RUN(test_guard_range);
    RUN(test_guard_cdb);
    RUN(test_guard_with_unlock_lock);
    RUN(test_screen_wrap);
    RUN(test_screen_render);

    printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
