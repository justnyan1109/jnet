#include "jnet/crypto.h"

#include <stdlib.h>
#include <string.h>

#define JNET_MAX_PROVIDERS 16u

typedef struct provider_slot {
    const jnet_crypto_provider *provider;
    int priority;
} provider_slot;

static provider_slot g_providers[JNET_MAX_PROVIDERS];
static size_t g_provider_count;
static int g_initialized;

#ifdef JNET_CRYPTO_OPENSSL
jnet_status jnet_crypto_openssl_register(void);
#endif
#ifdef JNET_CRYPTO_LIBOQS
jnet_status jnet_crypto_liboqs_register(void);
#endif
#ifdef JNET_CRYPTO_LIBSODIUM
jnet_status jnet_crypto_libsodium_register(void);
#endif
jnet_status jnet_crypto_compose_register(void);

jnet_status jnet_crypto_init(void)
{
    jnet_status status;

    if (g_initialized) {
        return JNET_OK;
    }
#ifdef JNET_CRYPTO_OPENSSL
    status = jnet_crypto_openssl_register();
    if (status != JNET_OK) {
        return status;
    }
#endif
#ifdef JNET_CRYPTO_LIBSODIUM
    status = jnet_crypto_libsodium_register();
    if (status != JNET_OK) {
        return status;
    }
#endif
#ifdef JNET_CRYPTO_LIBOQS
    status = jnet_crypto_liboqs_register();
    if (status != JNET_OK) {
        return status;
    }
#endif
    /*
     * Composable hybrid last: it resolves X25519 and ML-KEM-768 through the
     * registry, so the classic and PQ providers must already be present.
     */
    status = jnet_crypto_compose_register();
    if (status != JNET_OK && status != JNET_ERR_EXISTS) {
        return status;
    }
    /*
     * Optional backend pin for A/B testing: JNET_CRYPTO_PROVIDER=liboqs
     * makes liboqs win for algorithms it implements (ML-KEM/ML-DSA), while
     * OpenSSL still supplies AEAD/hash/KDF. Unaffected by default.
     */
    {
        const char *prefer = getenv("JNET_CRYPTO_PROVIDER");
        const jnet_crypto_provider *p = NULL;

        if (prefer != NULL) {
            if (strcmp(prefer, "openssl") == 0) {
                p = jnet_crypto_openssl_provider();
            } else if (strcmp(prefer, "liboqs") == 0) {
                p = jnet_crypto_liboqs_provider();
            } else if (strcmp(prefer, "libsodium") == 0) {
                p = jnet_crypto_libsodium_provider();
            } else if (strcmp(prefer, "compose") == 0) {
                p = jnet_crypto_compose_provider();
            }
            if (p != NULL) {
                (void)jnet_crypto_set_priority(p, 1000);
            }
        }
    }
    g_initialized = 1;
    return JNET_OK;
}

void jnet_crypto_reset(void)
{
    memset(g_providers, 0, sizeof(g_providers));
    g_provider_count = 0;
    g_initialized = 0;
}

static int provider_is_valid(const jnet_crypto_provider *provider)
{
    return provider != NULL &&
           provider->abi_version == JNET_CRYPTO_ABI_VERSION &&
           provider->name != NULL &&
           provider->supports != NULL;
}

static int provider_index(const jnet_crypto_provider *provider)
{
    size_t i;

    for (i = 0; i < g_provider_count; ++i) {
        if (g_providers[i].provider == provider) {
            return (int)i;
        }
    }
    return -1;
}

jnet_status jnet_crypto_register_priority(const jnet_crypto_provider *provider,
                                          int priority)
{
    if (!provider_is_valid(provider)) {
        return JNET_ERR_INVALID;
    }
    if (provider_index(provider) >= 0) {
        return JNET_ERR_EXISTS;
    }
    if (g_provider_count >= JNET_MAX_PROVIDERS) {
        return JNET_ERR_FULL;
    }
    g_providers[g_provider_count].provider = provider;
    g_providers[g_provider_count].priority = priority;
    ++g_provider_count;
    return JNET_OK;
}

jnet_status jnet_crypto_register(const jnet_crypto_provider *provider)
{
    return jnet_crypto_register_priority(provider, 0);
}

jnet_status jnet_crypto_set_priority(const jnet_crypto_provider *provider,
                                     int priority)
{
    int index = provider_index(provider);

    if (index < 0) {
        return JNET_ERR_NOT_FOUND;
    }
    g_providers[index].priority = priority;
    return JNET_OK;
}

jnet_status jnet_crypto_unregister(const jnet_crypto_provider *provider)
{
    int index;

    if (provider == NULL) {
        return JNET_ERR_INVALID;
    }
    index = provider_index(provider);
    if (index < 0) {
        return JNET_ERR_NOT_FOUND;
    }
    {
        size_t i = (size_t)index;
        size_t j;
        for (j = i + 1; j < g_provider_count; ++j) {
            g_providers[j - 1] = g_providers[j];
        }
    }
    g_providers[--g_provider_count].provider = NULL;
    g_providers[g_provider_count].priority = 0;
    return JNET_OK;
}

const jnet_crypto_provider *jnet_crypto_provider_for(jnet_alg alg)
{
    const jnet_crypto_provider *best = NULL;
    int best_priority = 0;
    size_t i;

    if (alg == JNET_ALG_NONE) {
        return NULL;
    }
    for (i = 0; i < g_provider_count; ++i) {
        const jnet_crypto_provider *p = g_providers[i].provider;
        if (p != NULL && p->supports(p->ctx, alg) &&
            (best == NULL || g_providers[i].priority > best_priority)) {
            best = p;
            best_priority = g_providers[i].priority;
        }
    }
    return best;
}

int jnet_crypto_supports(jnet_alg alg)
{
    return jnet_crypto_provider_for(alg) != NULL;
}

jnet_status jnet_crypto_kem_keypair(jnet_alg alg,
                                    uint8_t *pk, size_t *pk_len,
                                    uint8_t *sk, size_t *sk_len)
{
    const jnet_crypto_provider *p = jnet_crypto_provider_for(alg);
    if (p == NULL || p->kem == NULL || p->kem->keypair == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return p->kem->keypair(p->ctx, alg, pk, pk_len, sk, sk_len);
}

jnet_status jnet_crypto_kem_encaps(jnet_alg alg,
                                   const uint8_t *pk, size_t pk_len,
                                   uint8_t *ct, size_t *ct_len,
                                   uint8_t *ss, size_t *ss_len)
{
    const jnet_crypto_provider *p = jnet_crypto_provider_for(alg);
    if (p == NULL || p->kem == NULL || p->kem->encaps == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return p->kem->encaps(p->ctx, alg, pk, pk_len, ct, ct_len, ss, ss_len);
}

jnet_status jnet_crypto_kem_decaps(jnet_alg alg,
                                   const uint8_t *sk, size_t sk_len,
                                   const uint8_t *ct, size_t ct_len,
                                   uint8_t *ss, size_t *ss_len)
{
    const jnet_crypto_provider *p = jnet_crypto_provider_for(alg);
    if (p == NULL || p->kem == NULL || p->kem->decaps == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return p->kem->decaps(p->ctx, alg, sk, sk_len, ct, ct_len, ss, ss_len);
}

jnet_status jnet_crypto_sig_keypair(jnet_alg alg,
                                    uint8_t *pk, size_t *pk_len,
                                    uint8_t *sk, size_t *sk_len)
{
    const jnet_crypto_provider *p = jnet_crypto_provider_for(alg);
    if (p == NULL || p->sig == NULL || p->sig->keypair == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return p->sig->keypair(p->ctx, alg, pk, pk_len, sk, sk_len);
}

jnet_status jnet_crypto_sign(jnet_alg alg,
                             const uint8_t *sk, size_t sk_len,
                             const uint8_t *msg, size_t msg_len,
                             uint8_t *sig, size_t *sig_len)
{
    const jnet_crypto_provider *p = jnet_crypto_provider_for(alg);
    if (p == NULL || p->sig == NULL || p->sig->sign == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return p->sig->sign(p->ctx, alg, sk, sk_len, msg, msg_len, sig, sig_len);
}

jnet_status jnet_crypto_verify(jnet_alg alg,
                               const uint8_t *pk, size_t pk_len,
                               const uint8_t *msg, size_t msg_len,
                               const uint8_t *sig, size_t sig_len)
{
    const jnet_crypto_provider *p = jnet_crypto_provider_for(alg);
    if (p == NULL || p->sig == NULL || p->sig->verify == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return p->sig->verify(p->ctx, alg, pk, pk_len, msg, msg_len, sig, sig_len);
}

jnet_status jnet_crypto_aead_seal(jnet_alg alg,
                                  const uint8_t *key, size_t key_len,
                                  const uint8_t *nonce, size_t nonce_len,
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *plaintext, size_t plaintext_len,
                                  uint8_t *ciphertext, size_t *ciphertext_len)
{
    const jnet_crypto_provider *p = jnet_crypto_provider_for(alg);
    if (p == NULL || p->aead == NULL || p->aead->seal == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return p->aead->seal(p->ctx, alg, key, key_len, nonce, nonce_len,
                         aad, aad_len, plaintext, plaintext_len,
                         ciphertext, ciphertext_len);
}

jnet_status jnet_crypto_aead_open(jnet_alg alg,
                                  const uint8_t *key, size_t key_len,
                                  const uint8_t *nonce, size_t nonce_len,
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *ciphertext, size_t ciphertext_len,
                                  uint8_t *plaintext, size_t *plaintext_len)
{
    const jnet_crypto_provider *p = jnet_crypto_provider_for(alg);
    if (p == NULL || p->aead == NULL || p->aead->open == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return p->aead->open(p->ctx, alg, key, key_len, nonce, nonce_len,
                         aad, aad_len, ciphertext, ciphertext_len,
                         plaintext, plaintext_len);
}

jnet_status jnet_crypto_hash(jnet_alg alg,
                             const uint8_t *data, size_t data_len,
                             uint8_t *out, size_t *out_len)
{
    const jnet_crypto_provider *p = jnet_crypto_provider_for(alg);
    if (p == NULL || p->hash == NULL || p->hash->digest == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return p->hash->digest(p->ctx, alg, data, data_len, out, out_len);
}

jnet_status jnet_crypto_hkdf(jnet_alg alg,
                             const uint8_t *salt, size_t salt_len,
                             const uint8_t *ikm, size_t ikm_len,
                             const uint8_t *info, size_t info_len,
                             uint8_t *out, size_t *out_len)
{
    const jnet_crypto_provider *p = jnet_crypto_provider_for(alg);
    if (p == NULL || p->kdf == NULL || p->kdf->hkdf == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return p->kdf->hkdf(p->ctx, alg, salt, salt_len, ikm, ikm_len,
                        info, info_len, out, out_len);
}

jnet_status jnet_crypto_argon2id(const uint8_t *password, size_t password_len,
                                 const uint8_t *salt, size_t salt_len,
                                 uint32_t iterations, uint32_t memory_kib,
                                 uint32_t lanes,
                                 uint8_t *out, size_t out_len)
{
    const jnet_crypto_provider *p =
        jnet_crypto_provider_for(JNET_ALG_KDF_ARGON2ID);
    if (p == NULL || p->kdf == NULL || p->kdf->argon2id == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return p->kdf->argon2id(p->ctx, JNET_ALG_KDF_ARGON2ID,
                            password, password_len, salt, salt_len,
                            iterations, memory_kib, lanes, out, out_len);
}

jnet_status jnet_crypto_random(uint8_t *buffer, size_t len)
{
    const jnet_crypto_provider *p = jnet_crypto_provider_for(JNET_ALG_RNG_SYSTEM);

    if (buffer == NULL && len != 0) {
        return JNET_ERR_INVALID;
    }
    if (p == NULL || p->rng == NULL || p->rng->fill == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return p->rng->fill(p->ctx, JNET_ALG_RNG_SYSTEM, buffer, len);
}

#ifndef JNET_CRYPTO_OPENSSL
const jnet_crypto_provider *jnet_crypto_openssl_provider(void)
{
    return NULL;
}
#endif

#ifndef JNET_CRYPTO_LIBOQS
const jnet_crypto_provider *jnet_crypto_liboqs_provider(void)
{
    return NULL;
}
#endif

#ifndef JNET_CRYPTO_LIBSODIUM
const jnet_crypto_provider *jnet_crypto_libsodium_provider(void)
{
    return NULL;
}
#endif
