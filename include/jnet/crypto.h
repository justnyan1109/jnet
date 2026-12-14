#ifndef JNET_CRYPTO_H
#define JNET_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/export.h"
#include "jnet/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JNET_CRYPTO_ABI_VERSION 1u

/*
 * Crypto agility layer.
 *
 * The core never calls OpenSSL/liboqs directly. A provider is registered once
 * at startup and is looked up by algorithm ID. This keeps algorithm migration
 * (classic -> hybrid -> post-quantum) independent from routing/session code.
 *
 * The registry is not thread-safe. Register providers during initialization,
 * before any worker threads start.
 */

typedef enum jnet_alg {
    JNET_ALG_NONE = 0,

    /* KEM */
    JNET_ALG_KEM_X25519                   = 0x0101,
    JNET_ALG_KEM_MLKEM768                 = 0x0102,
    JNET_ALG_KEM_MLKEM1024                = 0x0103,
    /* Native hybrid, e.g. OpenSSL X25519MLKEM768. Wire format is backend
     * specific; do not mix with the composed variant below. */
    JNET_ALG_KEM_HYBRID_X25519_MLKEM768   = 0x0104,
    /* Backend-independent hybrid: pk = X25519||ML-KEM-768,
     * sk = X25519||ML-KEM-768, ct = X25519||ML-KEM-768,
     * ss = HKDF-SHA256(ss_x||ss_pq, salt=SHA256(ct_x||ct_pq)).
     * Interoperates across OpenSSL, liboqs and libsodium-backed X25519. */
    JNET_ALG_KEM_X25519_MLKEM768_COMPOSED = 0x0105,

    /* Signatures */
    JNET_ALG_SIG_ED25519                  = 0x0201,
    JNET_ALG_SIG_MLDSA65                  = 0x0202,
    JNET_ALG_SIG_MLDSA87                  = 0x0203,

    /* AEAD */
    JNET_ALG_AEAD_CHACHA20_POLY1305       = 0x0301,
    JNET_ALG_AEAD_AES256_GCM              = 0x0302,

    /* Hash */
    JNET_ALG_HASH_SHA256                  = 0x0401,
    JNET_ALG_HASH_SHA512                  = 0x0402,
    JNET_ALG_HASH_SHA3_256                = 0x0403,

    /* KDF */
    JNET_ALG_KDF_HKDF_SHA256              = 0x0501,
    JNET_ALG_KDF_HKDF_SHA512              = 0x0502,
    JNET_ALG_KDF_ARGON2ID                 = 0x0503,

    /* RNG */
    JNET_ALG_RNG_SYSTEM                   = 0x0601
} jnet_alg;

/*
 * Buffer sizing. These are upper bounds for the algorithms above, including
 * ML-KEM-1024 and ML-DSA-87. Callers may pass larger buffers; lengths are
 * in/out parameters.
 */
#define JNET_KEM_MAX_PUBLIC_KEY   1568u
#define JNET_KEM_MAX_SECRET_KEY   3168u
#define JNET_KEM_MAX_CIPHERTEXT   1568u
#define JNET_KEM_SHARED_SECRET      32u
#define JNET_KEM_MAX_SHARED_SECRET  64u
#define JNET_SIG_MAX_PUBLIC_KEY   2592u
#define JNET_SIG_MAX_SECRET_KEY   4896u
#define JNET_SIG_MAX_SIGNATURE    4627u
#define JNET_AEAD_MAX_KEY           32u
#define JNET_AEAD_MAX_NONCE         12u
#define JNET_AEAD_MAX_TAG           16u
#define JNET_HASH_MAX_DIGEST        64u

typedef struct jnet_kem_ops {
    jnet_status (*keypair)(void *ctx, jnet_alg alg,
                           uint8_t *pk, size_t *pk_len,
                           uint8_t *sk, size_t *sk_len);
    jnet_status (*encaps)(void *ctx, jnet_alg alg,
                          const uint8_t *pk, size_t pk_len,
                          uint8_t *ct, size_t *ct_len,
                          uint8_t *ss, size_t *ss_len);
    jnet_status (*decaps)(void *ctx, jnet_alg alg,
                          const uint8_t *sk, size_t sk_len,
                          const uint8_t *ct, size_t ct_len,
                          uint8_t *ss, size_t *ss_len);
} jnet_kem_ops;

typedef struct jnet_sig_ops {
    jnet_status (*keypair)(void *ctx, jnet_alg alg,
                           uint8_t *pk, size_t *pk_len,
                           uint8_t *sk, size_t *sk_len);
    jnet_status (*sign)(void *ctx, jnet_alg alg,
                        const uint8_t *sk, size_t sk_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t *sig, size_t *sig_len);
    jnet_status (*verify)(void *ctx, jnet_alg alg,
                          const uint8_t *pk, size_t pk_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len);
} jnet_sig_ops;

typedef struct jnet_aead_ops {
    jnet_status (*seal)(void *ctx, jnet_alg alg,
                        const uint8_t *key, size_t key_len,
                        const uint8_t *nonce, size_t nonce_len,
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *plaintext, size_t plaintext_len,
                        uint8_t *ciphertext, size_t *ciphertext_len);
    jnet_status (*open)(void *ctx, jnet_alg alg,
                        const uint8_t *key, size_t key_len,
                        const uint8_t *nonce, size_t nonce_len,
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *ciphertext, size_t ciphertext_len,
                        uint8_t *plaintext, size_t *plaintext_len);
} jnet_aead_ops;

typedef struct jnet_hash_ops {
    jnet_status (*digest)(void *ctx, jnet_alg alg,
                          const uint8_t *data, size_t data_len,
                          uint8_t *out, size_t *out_len);
} jnet_hash_ops;

typedef struct jnet_kdf_ops {
    jnet_status (*hkdf)(void *ctx, jnet_alg alg,
                        const uint8_t *salt, size_t salt_len,
                        const uint8_t *ikm, size_t ikm_len,
                        const uint8_t *info, size_t info_len,
                        uint8_t *out, size_t *out_len);
    jnet_status (*argon2id)(void *ctx, jnet_alg alg,
                            const uint8_t *password, size_t password_len,
                            const uint8_t *salt, size_t salt_len,
                            uint32_t iterations, uint32_t memory_kib,
                            uint32_t lanes,
                            uint8_t *out, size_t out_len);
} jnet_kdf_ops;

typedef struct jnet_rng_ops {
    jnet_status (*fill)(void *ctx, jnet_alg alg,
                        uint8_t *buffer, size_t len);
} jnet_rng_ops;

typedef struct jnet_crypto_provider {
    const char *name;
    uint32_t abi_version;
    void *ctx;
    int (*supports)(void *ctx, jnet_alg alg);

    const jnet_kem_ops *kem;
    const jnet_sig_ops *sig;
    const jnet_aead_ops *aead;
    const jnet_hash_ops *hash;
    const jnet_kdf_ops *kdf;
    const jnet_rng_ops *rng;
} jnet_crypto_provider;

JNET_API jnet_status jnet_crypto_register(const jnet_crypto_provider *provider);
JNET_API jnet_status jnet_crypto_unregister(const jnet_crypto_provider *provider);
JNET_API const jnet_crypto_provider *jnet_crypto_provider_for(jnet_alg alg);

/*
 * Provider selection.
 *
 * provider_for() picks the registered provider with the highest priority that
 * supports the requested algorithm (ties keep registration order). The
 * compiled-in providers use: OpenSSL 100, composed 50, libsodium 40,
 * liboqs 40. This means a native OpenSSL implementation wins when available,
 * while liboqs transparently covers ML-KEM/ML-DSA on older OpenSSL versions.
 *
 * set_priority() is intended for tests and deployments that want to force a
 * specific backend, for example liboqs over a native OpenSSL ML-KEM.
 */
JNET_API jnet_status jnet_crypto_register_priority(const jnet_crypto_provider *provider,
                                                   int priority);
JNET_API jnet_status jnet_crypto_set_priority(const jnet_crypto_provider *provider,
                                              int priority);
JNET_API int jnet_crypto_supports(jnet_alg alg);

/* Compiled-in providers; NULL when that backend was not built. */
JNET_API const jnet_crypto_provider *jnet_crypto_openssl_provider(void);
JNET_API const jnet_crypto_provider *jnet_crypto_liboqs_provider(void);
JNET_API const jnet_crypto_provider *jnet_crypto_libsodium_provider(void);
JNET_API const jnet_crypto_provider *jnet_crypto_compose_provider(void);
#ifdef JNET_CRYPTO_MBEDTLS
JNET_API jnet_status jnet_crypto_mbedtls_register(void);
JNET_API const jnet_crypto_provider *jnet_crypto_mbedtls_provider(void);
#endif

/*
 * Register compiled-in backends. Idempotent. Call once before creating
 * sessions; safe to call before registering custom/mock providers.
 * jnet_crypto_reset() clears the registry and the "initialized" flag so a
 * test can build a fresh provider set.
 */
JNET_API jnet_status jnet_crypto_init(void);
JNET_API void jnet_crypto_reset(void);

JNET_API jnet_status jnet_crypto_kem_keypair(jnet_alg alg,
                                             uint8_t *pk, size_t *pk_len,
                                             uint8_t *sk, size_t *sk_len);
JNET_API jnet_status jnet_crypto_kem_encaps(jnet_alg alg,
                                            const uint8_t *pk, size_t pk_len,
                                            uint8_t *ct, size_t *ct_len,
                                            uint8_t *ss, size_t *ss_len);
JNET_API jnet_status jnet_crypto_kem_decaps(jnet_alg alg,
                                            const uint8_t *sk, size_t sk_len,
                                            const uint8_t *ct, size_t ct_len,
                                            uint8_t *ss, size_t *ss_len);

/*
 * Runtime self-test for one algorithm. For signatures it checks a sign/verify
 * round trip and that a modified signature is rejected; for KEMs it checks
 * that encaps/decaps agree; for AEADs it checks seal/open and tamper
 * rejection; for hashes it checks a fixed SHA-256 vector.
 *
 * Returns JNET_OK when the selected provider works, JNET_ERR_UNSUPPORTED when
 * the algorithm is not registered, or another error when the provider is
 * broken.
 */
JNET_API jnet_status jnet_crypto_self_test(jnet_alg alg);

JNET_API jnet_status jnet_crypto_sig_keypair(jnet_alg alg,
                                             uint8_t *pk, size_t *pk_len,
                                             uint8_t *sk, size_t *sk_len);
JNET_API jnet_status jnet_crypto_sign(jnet_alg alg,
                                      const uint8_t *sk, size_t sk_len,
                                      const uint8_t *msg, size_t msg_len,
                                      uint8_t *sig, size_t *sig_len);
JNET_API jnet_status jnet_crypto_verify(jnet_alg alg,
                                        const uint8_t *pk, size_t pk_len,
                                        const uint8_t *msg, size_t msg_len,
                                        const uint8_t *sig, size_t sig_len);

JNET_API jnet_status jnet_crypto_aead_seal(jnet_alg alg,
                                           const uint8_t *key, size_t key_len,
                                           const uint8_t *nonce, size_t nonce_len,
                                           const uint8_t *aad, size_t aad_len,
                                           const uint8_t *plaintext, size_t plaintext_len,
                                           uint8_t *ciphertext, size_t *ciphertext_len);
JNET_API jnet_status jnet_crypto_aead_open(jnet_alg alg,
                                           const uint8_t *key, size_t key_len,
                                           const uint8_t *nonce, size_t nonce_len,
                                           const uint8_t *aad, size_t aad_len,
                                           const uint8_t *ciphertext, size_t ciphertext_len,
                                           uint8_t *plaintext, size_t *plaintext_len);

JNET_API jnet_status jnet_crypto_hash(jnet_alg alg,
                                      const uint8_t *data, size_t data_len,
                                      uint8_t *out, size_t *out_len);
JNET_API jnet_status jnet_crypto_hkdf(jnet_alg alg,
                                      const uint8_t *salt, size_t salt_len,
                                      const uint8_t *ikm, size_t ikm_len,
                                      const uint8_t *info, size_t info_len,
                                      uint8_t *out, size_t *out_len);
JNET_API jnet_status jnet_crypto_argon2id(const uint8_t *password, size_t password_len,
                                          const uint8_t *salt, size_t salt_len,
                                          uint32_t iterations, uint32_t memory_kib,
                                          uint32_t lanes,
                                          uint8_t *out, size_t out_len);
JNET_API jnet_status jnet_crypto_random(uint8_t *buffer, size_t len);

/*
 * Best-effort zeroization that the compiler is not allowed to optimize away.
 * Use it for shared secrets, chain keys and private keys.
 */
JNET_API void jnet_secure_zero(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* JNET_CRYPTO_H */
