/*
 * Backend-independent composed hybrid KEM.
 *
 * OpenSSL exposes a native X25519MLKEM768, but its wire format is tied to the
 * OpenSSL implementation and is not available on older releases. This
 * provider defines a simple, documented composition that works across any
 * combination of X25519 and ML-KEM-768 providers:
 *
 *   public key  = X25519 public (32) || ML-KEM-768 public (1184)
 *   secret key  = X25519 secret (32) || ML-KEM-768 secret (2400)
 *   ciphertext  = X25519 ephemeral public (32) || ML-KEM-768 ciphertext (1088)
 *   shared key  = HKDF-SHA256(
 *                     ikm  = ss_x25519 || ss_mlkem,
 *                     salt = SHA256(ct_x25519 || ct_mlkem),
 *                     info = "jnet-kem-x25519-mlkem768-v1")
 *
 * Both component secrets are required, so the hybrid is at least as strong as
 * the stronger component. This is not wire-compatible with OpenSSL's native
 * JNET_ALG_KEM_HYBRID_X25519_MLKEM768; use that algorithm ID only between
 * OpenSSL peers.
 */

#include "jnet/crypto.h"

#include <string.h>

jnet_status jnet_crypto_compose_register(void);

#define COMPOSE_X_PK   32u
#define COMPOSE_X_SK   32u
#define COMPOSE_X_CT   32u
#define COMPOSE_PQ_PK  1184u
#define COMPOSE_PQ_SK  2400u
#define COMPOSE_PQ_CT  1088u
#define COMPOSE_PK     (COMPOSE_X_PK + COMPOSE_PQ_PK)
#define COMPOSE_SK     (COMPOSE_X_SK + COMPOSE_PQ_SK)
#define COMPOSE_CT     (COMPOSE_X_CT + COMPOSE_PQ_CT)
#define COMPOSE_SS     32u

static const char compose_info[] = "jnet-kem-x25519-mlkem768-v1";

static jnet_status compose_supported(void)
{
    return jnet_crypto_supports(JNET_ALG_KEM_X25519) &&
                   jnet_crypto_supports(JNET_ALG_KEM_MLKEM768) &&
                   jnet_crypto_supports(JNET_ALG_HASH_SHA256) &&
                   jnet_crypto_supports(JNET_ALG_KDF_HKDF_SHA256)
               ? JNET_OK
               : JNET_ERR_UNSUPPORTED;
}

static jnet_status compose_kem_keypair(void *ctx, jnet_alg alg,
                                       uint8_t *pk, size_t *pk_len,
                                       uint8_t *sk, size_t *sk_len)
{
    size_t x_pk_len = COMPOSE_X_PK;
    size_t x_sk_len = COMPOSE_X_SK;
    size_t pq_pk_len = COMPOSE_PQ_PK;
    size_t pq_sk_len = COMPOSE_PQ_SK;
    jnet_status status;

    (void)ctx;
    if (alg != JNET_ALG_KEM_X25519_MLKEM768_COMPOSED) {
        return JNET_ERR_UNSUPPORTED;
    }
    if (pk == NULL || sk == NULL || pk_len == NULL || sk_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (*pk_len < COMPOSE_PK || *sk_len < COMPOSE_SK) {
        *pk_len = COMPOSE_PK;
        *sk_len = COMPOSE_SK;
        return JNET_ERR_LIMIT;
    }
    status = jnet_crypto_kem_keypair(JNET_ALG_KEM_X25519,
                                     pk, &x_pk_len, sk, &x_sk_len);
    if (status != JNET_OK) {
        return status;
    }
    status = jnet_crypto_kem_keypair(JNET_ALG_KEM_MLKEM768,
                                     pk + COMPOSE_X_PK, &pq_pk_len,
                                     sk + COMPOSE_X_SK, &pq_sk_len);
    if (status != JNET_OK) {
        jnet_secure_zero(sk, COMPOSE_SK);
        return status;
    }
    *pk_len = COMPOSE_PK;
    *sk_len = COMPOSE_SK;
    return JNET_OK;
}

static jnet_status compose_combine(const uint8_t *ss_x,
                                   const uint8_t *ss_pq,
                                   const uint8_t *ct_x,
                                   const uint8_t *ct_pq,
                                   uint8_t *ss, size_t *ss_len)
{
    uint8_t ikm[COMPOSE_X_CT + COMPOSE_SS];
    uint8_t salt[JNET_HASH_MAX_DIGEST];
    uint8_t input[COMPOSE_X_CT + COMPOSE_PQ_CT];
    size_t salt_len = sizeof(salt);
    size_t out_len = COMPOSE_SS;
    jnet_status status;

    memcpy(ikm, ss_x, COMPOSE_X_CT);
    memcpy(ikm + COMPOSE_X_CT, ss_pq, COMPOSE_SS);
    memcpy(input, ct_x, COMPOSE_X_CT);
    memcpy(input + COMPOSE_X_CT, ct_pq, COMPOSE_PQ_CT);
    status = jnet_crypto_hash(JNET_ALG_HASH_SHA256, input, sizeof(input),
                              salt, &salt_len);
    if (status != JNET_OK) {
        jnet_secure_zero(ikm, sizeof(ikm));
        return status;
    }
    status = jnet_crypto_hkdf(JNET_ALG_KDF_HKDF_SHA256,
                              salt, salt_len, ikm, sizeof(ikm),
                              (const uint8_t *)compose_info,
                              sizeof(compose_info) - 1u, ss, &out_len);
    jnet_secure_zero(ikm, sizeof(ikm));
    if (status != JNET_OK) {
        return status;
    }
    *ss_len = out_len;
    return JNET_OK;
}

static jnet_status compose_kem_encaps(void *ctx, jnet_alg alg,
                                      const uint8_t *pk, size_t pk_len,
                                      uint8_t *ct, size_t *ct_len,
                                      uint8_t *ss, size_t *ss_len)
{
    uint8_t ss_x[COMPOSE_X_CT];
    uint8_t ss_pq[COMPOSE_SS];
    size_t ss_x_len = sizeof(ss_x);
    size_t ss_pq_len = sizeof(ss_pq);
    size_t x_ct_len = COMPOSE_X_CT;
    size_t pq_ct_len = COMPOSE_PQ_CT;
    jnet_status status;

    (void)ctx;
    if (alg != JNET_ALG_KEM_X25519_MLKEM768_COMPOSED) {
        return JNET_ERR_UNSUPPORTED;
    }
    if (pk == NULL || ct == NULL || ss == NULL ||
        ct_len == NULL || ss_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (pk_len != COMPOSE_PK) {
        return JNET_ERR_INVALID;
    }
    if (*ct_len < COMPOSE_CT || *ss_len < COMPOSE_SS) {
        *ct_len = COMPOSE_CT;
        *ss_len = COMPOSE_SS;
        return JNET_ERR_LIMIT;
    }
    status = jnet_crypto_kem_encaps(JNET_ALG_KEM_X25519, pk, COMPOSE_X_PK,
                                    ct, &x_ct_len, ss_x, &ss_x_len);
    if (status != JNET_OK) {
        return status;
    }
    status = jnet_crypto_kem_encaps(JNET_ALG_KEM_MLKEM768,
                                    pk + COMPOSE_X_PK, COMPOSE_PQ_PK,
                                    ct + COMPOSE_X_CT, &pq_ct_len,
                                    ss_pq, &ss_pq_len);
    if (status != JNET_OK) {
        jnet_secure_zero(ss_x, sizeof(ss_x));
        return status;
    }
    status = compose_combine(ss_x, ss_pq, ct, ct + COMPOSE_X_CT, ss, ss_len);
    jnet_secure_zero(ss_x, sizeof(ss_x));
    jnet_secure_zero(ss_pq, sizeof(ss_pq));
    if (status == JNET_OK) {
        *ct_len = COMPOSE_CT;
    }
    return status;
}

static jnet_status compose_kem_decaps(void *ctx, jnet_alg alg,
                                      const uint8_t *sk, size_t sk_len,
                                      const uint8_t *ct, size_t ct_len,
                                      uint8_t *ss, size_t *ss_len)
{
    uint8_t ss_x[COMPOSE_X_CT];
    uint8_t ss_pq[COMPOSE_SS];
    size_t ss_x_len = sizeof(ss_x);
    size_t ss_pq_len = sizeof(ss_pq);
    jnet_status status;

    (void)ctx;
    if (alg != JNET_ALG_KEM_X25519_MLKEM768_COMPOSED) {
        return JNET_ERR_UNSUPPORTED;
    }
    if (sk == NULL || ct == NULL || ss == NULL || ss_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (sk_len != COMPOSE_SK || ct_len != COMPOSE_CT) {
        return JNET_ERR_INVALID;
    }
    if (*ss_len < COMPOSE_SS) {
        *ss_len = COMPOSE_SS;
        return JNET_ERR_LIMIT;
    }
    status = jnet_crypto_kem_decaps(JNET_ALG_KEM_X25519,
                                    sk, COMPOSE_X_SK, ct, COMPOSE_X_CT,
                                    ss_x, &ss_x_len);
    if (status != JNET_OK) {
        return status;
    }
    status = jnet_crypto_kem_decaps(JNET_ALG_KEM_MLKEM768,
                                    sk + COMPOSE_X_SK, COMPOSE_PQ_SK,
                                    ct + COMPOSE_X_CT, COMPOSE_PQ_CT,
                                    ss_pq, &ss_pq_len);
    if (status != JNET_OK) {
        jnet_secure_zero(ss_x, sizeof(ss_x));
        return status;
    }
    status = compose_combine(ss_x, ss_pq, ct, ct + COMPOSE_X_CT, ss, ss_len);
    jnet_secure_zero(ss_x, sizeof(ss_x));
    jnet_secure_zero(ss_pq, sizeof(ss_pq));
    return status;
}

static int compose_supports(void *ctx, jnet_alg alg)
{
    (void)ctx;
    if (alg != JNET_ALG_KEM_X25519_MLKEM768_COMPOSED) {
        return 0;
    }
    return compose_supported() == JNET_OK;
}

static const jnet_kem_ops compose_kem = {
    compose_kem_keypair,
    compose_kem_encaps,
    compose_kem_decaps
};

static const jnet_crypto_provider compose_provider = {
    "compose",
    JNET_CRYPTO_ABI_VERSION,
    NULL,
    compose_supports,
    &compose_kem,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

const jnet_crypto_provider *jnet_crypto_compose_provider(void)
{
    return &compose_provider;
}

jnet_status jnet_crypto_compose_register(void)
{
    jnet_status status =
        jnet_crypto_register_priority(&compose_provider, 50);
    if (status == JNET_ERR_EXISTS) {
        return JNET_OK;
    }
    return status;
}
