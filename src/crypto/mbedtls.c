/*
 * mbedTLS classic crypto provider for the ESP32/MCU profile.
 *
 * X25519, ChaCha20-Poly1305, SHA-256 and HKDF come from mbedTLS. Ed25519
 * comes from the vendored portable ref10 implementation because the mbedTLS
 * version shipped by ESP-IDF does not expose EdDSA through PSA.
 */

#include "jnet/crypto.h"

#include <mbedtls/chachapoly.h>
#include <mbedtls/hkdf.h>
#include <mbedtls/md.h>
#include <mbedtls/sha256.h>
#include <psa/crypto.h>

#include <string.h>

#define ED25519_NO_SEED 1
#include "ed25519.h"

static int g_psa_ready;

static jnet_status mt_kem_decaps(void *ctx, jnet_alg alg,
                                 const uint8_t *sk, size_t sk_len,
                                 const uint8_t *ct, size_t ct_len,
                                 uint8_t *ss, size_t *ss_len);

static jnet_status mt_psa_ready(void)
{
    if (g_psa_ready) {
        return JNET_OK;
    }
    if (psa_crypto_init() != PSA_SUCCESS) {
        return JNET_ERR_IO;
    }
    g_psa_ready = 1;
    return JNET_OK;
}

static jnet_status mt_rng_fill(void *ctx, jnet_alg alg, uint8_t *buffer,
                               size_t len)
{
    (void)ctx;
    (void)alg;
    if (buffer == NULL || len == 0) {
        return JNET_ERR_INVALID;
    }
    if (mt_psa_ready() != JNET_OK) {
        return JNET_ERR_IO;
    }
    return psa_generate_random(buffer, len) == PSA_SUCCESS ? JNET_OK
                                                           : JNET_ERR_IO;
}

static int mt_kem_keypair(void *ctx, jnet_alg alg, uint8_t *pk, size_t *pk_len,
                          uint8_t *sk, size_t *sk_len)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    mbedtls_svc_key_id_t key = 0;
    size_t out_len = 0;
    jnet_status status = JNET_ERR_IO;

    (void)ctx;
    if (alg != JNET_ALG_KEM_X25519 || pk == NULL || pk_len == NULL ||
        sk == NULL || sk_len == NULL ||
        *pk_len < 32u || *sk_len < 32u || mt_psa_ready() != JNET_OK) {
        return JNET_ERR_INVALID;
    }
    psa_set_key_type(&attr,
                     PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
    psa_set_key_bits(&attr, 255);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
    if (psa_generate_key(&attr, &key) == PSA_SUCCESS &&
        psa_export_public_key(key, pk, *pk_len, &out_len) == PSA_SUCCESS &&
        out_len == 32u) {
        *pk_len = out_len;
        out_len = 0;
        if (psa_export_key(key, sk, *sk_len, &out_len) == PSA_SUCCESS &&
            out_len == 32u) {
            *sk_len = out_len;
            status = JNET_OK;
        }
    }
    psa_reset_key_attributes(&attr);
    if (key != 0) {
        (void)psa_destroy_key(key);
    }
    return status;
}

static jnet_status mt_kem_encaps(void *ctx, jnet_alg alg,
                                 const uint8_t *pk, size_t pk_len,
                                 uint8_t *ct, size_t *ct_len,
                                 uint8_t *ss, size_t *ss_len)
{
    uint8_t eph_pk[32];
    uint8_t eph_sk[32];
    size_t eph_pk_len = sizeof(eph_pk);
    size_t eph_sk_len = sizeof(eph_sk);
    jnet_status status;

    if (alg != JNET_ALG_KEM_X25519 || pk == NULL || pk_len != 32u ||
        ct == NULL || ct_len == NULL || *ct_len < 32u || ss == NULL ||
        ss_len == NULL || *ss_len < 32u) {
        return JNET_ERR_INVALID;
    }
    status = mt_kem_keypair(ctx, alg, eph_pk, &eph_pk_len, eph_sk,
                            &eph_sk_len);
    if (status != JNET_OK) {
        return status;
    }
    {
        jnet_status key_status = mt_kem_decaps(ctx, alg, eph_sk,
                                               sizeof(eph_sk), pk, pk_len,
                                               ss, ss_len);

        if (key_status == JNET_OK) {
            memcpy(ct, eph_pk, 32u);
            *ct_len = 32u;
        }
        status = key_status;
    }
    return status;
}

static jnet_status mt_kem_decaps(void *ctx, jnet_alg alg,
                                 const uint8_t *sk, size_t sk_len,
                                 const uint8_t *ct, size_t ct_len,
                                 uint8_t *ss, size_t *ss_len)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    mbedtls_svc_key_id_t key = 0;
    size_t out_len = 0;
    jnet_status status = JNET_ERR_AUTH;

    (void)ctx;
    if (alg != JNET_ALG_KEM_X25519 || sk == NULL || sk_len != 32u ||
        ct == NULL || ct_len != 32u || ss == NULL || ss_len == NULL ||
        *ss_len < 32u || mt_psa_ready() != JNET_OK) {
        return JNET_ERR_INVALID;
    }
    psa_set_key_type(&attr,
                     PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
    psa_set_key_bits(&attr, 255);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
    if (psa_import_key(&attr, sk, 32u, &key) == PSA_SUCCESS &&
        psa_raw_key_agreement(PSA_ALG_ECDH, key, ct, ct_len, ss, *ss_len,
                              &out_len) == PSA_SUCCESS &&
        out_len == 32u) {
        *ss_len = out_len;
        status = JNET_OK;
    }
    psa_reset_key_attributes(&attr);
    if (key != 0) {
        (void)psa_destroy_key(key);
    }
    return status;
}

static int mt_sig_keypair(void *ctx, jnet_alg alg, uint8_t *pk,
                          size_t *pk_len, uint8_t *sk, size_t *sk_len)
{
    uint8_t seed[32];

    if (alg != JNET_ALG_SIG_ED25519 || pk == NULL || pk_len == NULL ||
        sk == NULL || sk_len == NULL || *pk_len < 32u || *sk_len < 96u) {
        return JNET_ERR_INVALID;
    }
    if (mt_rng_fill(ctx, JNET_ALG_NONE, seed, sizeof(seed)) != JNET_OK) {
        return JNET_ERR_IO;
    }
    ed25519_create_keypair(pk, sk, seed);
    /* ref10 needs the public key for the second hash. Keep it after the
     * 64-byte expanded private key. */
    memcpy(sk + 64u, pk, 32u);
    *pk_len = 32u;
    *sk_len = 96u;
    return JNET_OK;
}

static int mt_sig_sign(void *ctx, jnet_alg alg, const uint8_t *sk,
                       size_t sk_len, const uint8_t *msg, size_t msg_len,
                       uint8_t *sig, size_t *sig_len)
{
    (void)ctx;
    if (alg != JNET_ALG_SIG_ED25519 || sk == NULL || sk_len != 96u ||
        msg == NULL || sig == NULL || sig_len == NULL || *sig_len < 64u) {
        return JNET_ERR_INVALID;
    }
    ed25519_sign(sig, msg, msg_len, sk + 64u, sk);
    *sig_len = 64u;
    return JNET_OK;
}

static int mt_sig_verify(void *ctx, jnet_alg alg, const uint8_t *pk,
                         size_t pk_len, const uint8_t *msg, size_t msg_len,
                         const uint8_t *sig, size_t sig_len)
{
    (void)ctx;
    if (alg != JNET_ALG_SIG_ED25519 || pk == NULL || pk_len != 32u ||
        msg == NULL || sig == NULL || sig_len != 64u) {
        return JNET_ERR_INVALID;
    }
    return ed25519_verify(sig, msg, msg_len, pk) ? JNET_OK : JNET_ERR_AUTH;
}

static int mt_aead_seal(void *ctx, jnet_alg alg, const uint8_t *key,
                        size_t key_len, const uint8_t *nonce,
                        size_t nonce_len, const uint8_t *aad, size_t aad_len,
                        const uint8_t *plaintext, size_t plaintext_len,
                        uint8_t *ciphertext, size_t *ciphertext_len)
{
    mbedtls_chachapoly_context chacha;
    uint8_t tag[16];
    int rc;

    (void)ctx;
    if (alg != JNET_ALG_AEAD_CHACHA20_POLY1305 || key == NULL ||
        key_len != 32u || nonce == NULL || nonce_len != 12u ||
        ciphertext == NULL || ciphertext_len == NULL ||
        *ciphertext_len < plaintext_len + 16u) {
        return JNET_ERR_INVALID;
    }
    mbedtls_chachapoly_init(&chacha);
    rc = mbedtls_chachapoly_setkey(&chacha, key);
    if (rc == 0) {
        rc = mbedtls_chachapoly_encrypt_and_tag(
            &chacha, plaintext_len, nonce, aad, aad_len, plaintext,
            ciphertext, tag);
    }
    mbedtls_chachapoly_free(&chacha);
    if (rc != 0) {
        return JNET_ERR_AUTH;
    }
    memcpy(ciphertext + plaintext_len, tag, sizeof(tag));
    *ciphertext_len = plaintext_len + sizeof(tag);
    return JNET_OK;
}

static int mt_aead_open(void *ctx, jnet_alg alg, const uint8_t *key,
                        size_t key_len, const uint8_t *nonce,
                        size_t nonce_len, const uint8_t *aad, size_t aad_len,
                        const uint8_t *ciphertext, size_t ciphertext_len,
                        uint8_t *plaintext, size_t *plaintext_len)
{
    mbedtls_chachapoly_context chacha;
    size_t data_len;
    int rc;

    (void)ctx;
    if (alg != JNET_ALG_AEAD_CHACHA20_POLY1305 || key == NULL ||
        key_len != 32u || nonce == NULL || nonce_len != 12u ||
        ciphertext == NULL || plaintext == NULL || plaintext_len == NULL ||
        ciphertext_len < 16u) {
        return JNET_ERR_INVALID;
    }
    data_len = ciphertext_len - 16u;
    if (*plaintext_len < data_len) {
        *plaintext_len = data_len;
        return JNET_ERR_LIMIT;
    }
    mbedtls_chachapoly_init(&chacha);
    rc = mbedtls_chachapoly_setkey(&chacha, key);
    if (rc == 0) {
        rc = mbedtls_chachapoly_auth_decrypt(
            &chacha, data_len, nonce, aad, aad_len,
            ciphertext + data_len, ciphertext, plaintext);
    }
    mbedtls_chachapoly_free(&chacha);
    if (rc != 0) {
        return JNET_ERR_AUTH;
    }
    *plaintext_len = data_len;
    return JNET_OK;
}

static int mt_hash_digest(void *ctx, jnet_alg alg, const uint8_t *data,
                          size_t data_len, uint8_t *out, size_t *out_len)
{
    (void)ctx;
    if (alg != JNET_ALG_HASH_SHA256 || out == NULL || out_len == NULL ||
        *out_len < 32u) {
        return JNET_ERR_INVALID;
    }
    if (mbedtls_sha256(data, data_len, out, 0) != 0) {
        return JNET_ERR_IO;
    }
    *out_len = 32u;
    return JNET_OK;
}

static int mt_kdf_hkdf(void *ctx, jnet_alg alg, const uint8_t *salt,
                       size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *info, size_t info_len, uint8_t *out,
                       size_t *out_len)
{
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    (void)ctx;
    if (alg != JNET_ALG_KDF_HKDF_SHA256 || out == NULL || out_len == NULL ||
        md == NULL || mbedtls_hkdf(md, salt, salt_len, ikm, ikm_len, info,
                                   info_len, out, *out_len) != 0) {
        return JNET_ERR_INVALID;
    }
    return JNET_OK;
}

static int mt_kdf_argon2(void *ctx, jnet_alg alg, const uint8_t *password,
                         size_t password_len, const uint8_t *salt,
                         size_t salt_len, uint32_t iterations,
                         uint32_t memory_kib, uint32_t lanes, uint8_t *out,
                         size_t out_len)
{
    (void)ctx;
    (void)alg;
    (void)password;
    (void)password_len;
    (void)salt;
    (void)salt_len;
    (void)iterations;
    (void)memory_kib;
    (void)lanes;
    (void)out;
    (void)out_len;
    return JNET_ERR_UNSUPPORTED;
}

static int mt_supports(void *ctx, jnet_alg alg)
{
    (void)ctx;
    switch (alg) {
    case JNET_ALG_KEM_X25519:
    case JNET_ALG_SIG_ED25519:
    case JNET_ALG_AEAD_CHACHA20_POLY1305:
    case JNET_ALG_HASH_SHA256:
    case JNET_ALG_KDF_HKDF_SHA256:
    case JNET_ALG_RNG_SYSTEM:
        return 1;
    default:
        return 0;
    }
}

static const jnet_kem_ops mt_kem_ops = {
    mt_kem_keypair, mt_kem_encaps, mt_kem_decaps
};
static const jnet_sig_ops mt_sig_ops = {
    mt_sig_keypair, mt_sig_sign, mt_sig_verify
};
static const jnet_aead_ops mt_aead_ops = {
    mt_aead_seal, mt_aead_open
};
static const jnet_hash_ops mt_hash_ops = {
    mt_hash_digest
};
static const jnet_kdf_ops mt_kdf_ops = {
    mt_kdf_hkdf, mt_kdf_argon2
};
static const jnet_rng_ops mt_rng_ops = {
    mt_rng_fill
};

static const jnet_crypto_provider mt_provider = {
    "mbedtls",
    JNET_CRYPTO_ABI_VERSION,
    NULL,
    mt_supports,
    &mt_kem_ops,
    &mt_sig_ops,
    &mt_aead_ops,
    &mt_hash_ops,
    &mt_kdf_ops,
    &mt_rng_ops
};

jnet_status jnet_crypto_mbedtls_register(void)
{
    return jnet_crypto_register_priority(&mt_provider, 90);
}

const jnet_crypto_provider *jnet_crypto_mbedtls_provider(void)
{
    return &mt_provider;
}
