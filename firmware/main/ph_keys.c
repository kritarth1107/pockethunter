/*
 * PocketHunter firmware - device key (ECDSA P-256).
 *
 * Production (keysrc=efuse): the private key is burned into an eFuse key block with purpose
 * ECDSA_KEY (= ECDSA_KEY_P256 on ESP32-P4). Software cannot read it; the ECDSA peripheral signs
 * with it. ESP-IDF routes mbedtls_ecdsa_* through the peripheral when the private-key MPI was
 * set up with esp_ecdsa_set_pk_context() (CONFIG_MBEDTLS_HARDWARE_ECDSA_SIGN, linker --wrap of
 * the mbedtls_ecdsa_sign and write_signature functions). The public key is read back with the peripheral's
 * "export public key" mode (esp_ecdsa_load_pubkey, SOC_ECDSA_SUPPORT_EXPORT_PUBKEY).
 * ESP-IDF only enables the peripheral on ESP32-P4 silicon v3.0 and later.
 *
 * Development (keysrc=dev): no eFuse key -> a software P-256 key generated once and kept in
 * NVS ("ph"/"devkey"). Release analyzers reject such devices.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "ph_keys.h"

#include <string.h>

#include "bootloader_random.h"
#include "esp_efuse.h"
#include "esp_log.h"
#include "esp_random.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"
#include "nvs.h"
#include "sdkconfig.h"

#if CONFIG_MBEDTLS_HARDWARE_ECDSA_SIGN
#include "ecdsa/ecdsa_alt.h"
#endif

#include "ph_util.h"

static const char *TAG = "ph_keys";

#define NVS_NS      "ph"
#define NVS_DEVKEY  "devkey"

static mbedtls_pk_context s_pk;
static uint8_t s_pub[65];
static char s_id[17];
static const char *s_src = "dev";

static int rng(void *ctx, unsigned char *buf, size_t len)
{
    (void)ctx;
    esp_fill_random(buf, len);
    return 0;
}

static int export_pub(void)
{
    size_t olen = 0;
    int ret = mbedtls_ecp_write_public_key(mbedtls_pk_ec(s_pk), MBEDTLS_ECP_PF_UNCOMPRESSED,
                                           &olen, s_pub, sizeof(s_pub));
    if (ret != 0 || olen != sizeof(s_pub) || s_pub[0] != 0x04) {
        ESP_LOGE(TAG, "public key export failed (-0x%04x)", (unsigned)-ret);
        return -1;
    }
    return 0;
}

#if CONFIG_MBEDTLS_HARDWARE_ECDSA_SIGN
static esp_err_t load_efuse_key(esp_efuse_block_t blk)
{
    if (!esp_efuse_is_ecdsa_p256_curve_supported()) {
        ESP_LOGE(TAG, "P-256 not supported by the ECDSA peripheral on this chip");
        return ESP_ERR_NOT_SUPPORTED;
    }
    esp_ecdsa_pk_conf_t conf = {
        .grp_id = MBEDTLS_ECP_DP_SECP256R1,
        .efuse_block = (uint8_t)blk,
        .load_pubkey = true,
    };
    int ret = esp_ecdsa_set_pk_context(&s_pk, &conf);
    if (ret != 0) {
        ESP_LOGE(TAG, "esp_ecdsa_set_pk_context(block %d) failed: %d", (int)blk, ret);
        return ESP_FAIL;
    }
    return ESP_OK;
}
#endif

static esp_err_t load_dev_key(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    uint8_t d[32];
    size_t len = sizeof(d);
    mbedtls_pk_init(&s_pk);
    int ret = mbedtls_pk_setup(&s_pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    if (ret != 0) {
        nvs_close(h);
        return ESP_FAIL;
    }
    mbedtls_ecp_keypair *kp = mbedtls_pk_ec(s_pk);

    err = nvs_get_blob(h, NVS_DEVKEY, d, &len);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGW(TAG, "no eFuse ECDSA key: generating a development key (keysrc=dev)");
        /* The RNG is only a true RNG while an entropy source runs; enable the SAR ADC noise
         * source for key generation (no RF on the P4). */
        bootloader_random_enable();
        ret = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, kp, rng, NULL);
        bootloader_random_disable();
        if (ret != 0) {
            nvs_close(h);
            return ESP_FAIL;
        }
        ret = mbedtls_ecp_write_key_ext(kp, &len, d, sizeof(d));
        if (ret != 0 || len != sizeof(d)) {
            nvs_close(h);
            return ESP_FAIL;
        }
        err = nvs_set_blob(h, NVS_DEVKEY, d, sizeof(d));
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
    } else if (err == ESP_OK && len == sizeof(d)) {
        ret = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, kp, d, sizeof(d));
        if (ret == 0) {
            ret = mbedtls_ecp_keypair_calc_public(kp, rng, NULL);
        }
        if (ret != 0) {
            err = ESP_FAIL;
        }
    } else if (err == ESP_OK) {
        err = ESP_ERR_INVALID_SIZE;
    }
    memset(d, 0, sizeof(d));
    nvs_close(h);
    return err;
}

static esp_err_t self_test(void)
{
    static const char msg[] = "PH1|selftest";
    uint8_t der[80];
    size_t der_len = 0;
    if (ph_keys_sign((const uint8_t *)msg, sizeof(msg) - 1, der, sizeof(der), &der_len) != 0) {
        return ESP_FAIL;
    }
    uint8_t hash[32];
    mbedtls_sha256((const unsigned char *)msg, sizeof(msg) - 1, hash, 0);
    int ret = mbedtls_pk_verify(&s_pk, MBEDTLS_MD_SHA256, hash, sizeof(hash), der, der_len);
    if (ret != 0) {
        ESP_LOGE(TAG, "self-test: signature does not verify with the exported public key (-0x%04x)", (unsigned)-ret);
        return ESP_FAIL;
    }
    return ESP_OK;
}

esp_err_t ph_keys_init(void)
{
    esp_err_t err = ESP_ERR_NOT_FOUND;
#if CONFIG_MBEDTLS_HARDWARE_ECDSA_SIGN
    esp_efuse_block_t blk;
    if (esp_efuse_find_purpose(ESP_EFUSE_KEY_PURPOSE_ECDSA_KEY, &blk)) {
        ESP_LOGI(TAG, "ECDSA P-256 key found in eFuse block %d", (int)blk);
        err = load_efuse_key(blk);
        if (err == ESP_OK) {
            s_src = "efuse";
        } else {
            /* A burned key that cannot be used: fall back to a dev key so the device stays
             * diagnosable; analyzers reject keysrc=dev, so this cannot pass as genuine. */
            ESP_LOGE(TAG, "eFuse key unusable - falling back to the development key");
            mbedtls_pk_free(&s_pk);
        }
    }
#endif
    if (err != ESP_OK) {
        s_src = "dev";
        err = load_dev_key();
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "development key: %s", esp_err_to_name(err));
            return err;
        }
    }
    if (export_pub() != 0) {
        return ESP_FAIL;
    }
    uint8_t hash[32];
    mbedtls_sha256(s_pub, sizeof(s_pub), hash, 0);
    ph_device_id_from_hash(hash, s_id);
    err = self_test();
    ESP_LOGI(TAG, "device id %s, keysrc=%s, self-test %s", s_id, s_src, err == ESP_OK ? "ok" : "FAILED");
    return err;
}

const uint8_t *ph_keys_pub(void)
{
    return s_pub;
}

const char *ph_keys_device_id(void)
{
    return s_id;
}

const char *ph_keys_source(void)
{
    return s_src;
}

int ph_keys_sign(const uint8_t *msg, size_t msg_len, uint8_t *der, size_t der_cap, size_t *der_len)
{
    uint8_t hash[32];
    if (mbedtls_sha256(msg, msg_len, hash, 0) != 0) {
        return -1;
    }
    /* mbedtls_pk_sign -> mbedtls_ecdsa_write_signature: RFC 6979 deterministic k in software
     * (CONFIG_MBEDTLS_ECDSA_DETERMINISTIC), the ECDSA peripheral for the eFuse key. DER output. */
    int ret = mbedtls_pk_sign(&s_pk, MBEDTLS_MD_SHA256, hash, sizeof(hash), der, der_cap, der_len, rng, NULL);
    if (ret != 0) {
        ESP_LOGE(TAG, "sign failed (-0x%04x)", (unsigned)-ret);
        return -1;
    }
    return 0;
}
