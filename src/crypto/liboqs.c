/*
 * liboqs post-quantum backend.
 *
 * Provides ML-KEM and ML-DSA when the system OpenSSL is too old (or built
 * without the PQ provider). Keys, ciphertexts and signatures are the standard
 * FIPS 203 / FIPS 204 encodings, so they interoperate with OpenSSL 3.5+/4.x.
 *
 * Build with -DJNET_CRYPTO_LIBOQS=ON.
 */

#include "jnet/crypto.h"

#include <string.h>

#include <oqs/oqs.h>

jnet_status jnet_crypto_liboqs_register(void);

static const char *oqs_kem_name(jnet_alg alg)
{
    switch (alg) {
    case JNET_ALG_KEM_MLKEM768:  return OQS_KEM_alg_ml_kem_768;
    case JNET_ALG_KEM_MLKEM1024: return OQS_KEM_alg_ml_kem_1024;
    default:                     return NULL;
    }
}

static const char *oqs_sig_name(jnet_alg alg)
{
    switch (alg) {
    case JNET_ALG_SIG_MLDSA65: return OQS_SIG_alg_ml_dsa_65;
    case JNET_ALG_SIG_MLDSA87: return OQS_SIG_alg_ml_dsa_87;
    default:                   return NULL;
    }
}

static int oqs_kem_available(jnet_alg alg)
{
    const char *name = oqs_kem_name(alg);
    OQS_KEM *kem;

    if (name == NULL) {
        return 0;
    }
    kem = OQS_KEM_new(name);
    if (kem == NULL) {
        return 0;
    }
    OQS_KEM_free(kem);
    return 1;
}

static int oqs_sig_available(jnet_alg alg)
{
    const char *name = oqs_sig_name(alg);
    OQS_SIG *sig;

    if (name == NULL) {
        return 0;
    }
    sig = OQS_SIG_new(name);
    if (sig == NULL) {
        return 0;
    }
    OQS_SIG_free(sig);
    return 1;
}

static jnet_status oqs_kem_keypair(void *ctx, jnet_alg alg,
                                   uint8_t *pk, size_t *pk_len,
                                   uint8_t *sk, size_t *sk_len)
{
    OQS_KEM *kem;
    OQS_STATUS rc;
    size_t public_key_len;
    size_t secret_key_len;

    (void)ctx;
    if (pk == NULL || sk == NULL || pk_len == NULL || sk_len == NULL) {
        return JNET_ERR_INVALID;
    }
    kem = OQS_KEM_new(oqs_kem_name(alg));
    if (kem == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    public_key_len = kem->length_public_key;
    secret_key_len = kem->length_secret_key;
    if (*pk_len < public_key_len || *sk_len < secret_key_len) {
        *pk_len = public_key_len;
        *sk_len = secret_key_len;
        OQS_KEM_free(kem);
        return JNET_ERR_LIMIT;
    }
    rc = OQS_KEM_keypair(kem, pk, sk);
    OQS_KEM_free(kem);
    if (rc != OQS_SUCCESS) {
        jnet_secure_zero(sk, secret_key_len);
        return JNET_ERR_PROTOCOL;
    }
    *pk_len = public_key_len;
    *sk_len = secret_key_len;
    return JNET_OK;
}

static jnet_status oqs_kem_encaps(void *ctx, jnet_alg alg,
                                  const uint8_t *pk, size_t pk_len,
                                  uint8_t *ct, size_t *ct_len,
                                  uint8_t *ss, size_t *ss_len)
{
    OQS_KEM *kem;
    OQS_STATUS rc;
    size_t ciphertext_len;
    size_t shared_secret_len;

    (void)ctx;
    if (pk == NULL || ct == NULL || ss == NULL ||
        ct_len == NULL || ss_len == NULL) {
        return JNET_ERR_INVALID;
    }
    kem = OQS_KEM_new(oqs_kem_name(alg));
    if (kem == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    ciphertext_len = kem->length_ciphertext;
    shared_secret_len = kem->length_shared_secret;
    if (pk_len != kem->length_public_key) {
        OQS_KEM_free(kem);
        return JNET_ERR_INVALID;
    }
    if (*ct_len < ciphertext_len || *ss_len < shared_secret_len) {
        *ct_len = ciphertext_len;
        *ss_len = shared_secret_len;
        OQS_KEM_free(kem);
        return JNET_ERR_LIMIT;
    }
    rc = OQS_KEM_encaps(kem, ct, ss, pk);
    OQS_KEM_free(kem);
    if (rc != OQS_SUCCESS) {
        return JNET_ERR_PROTOCOL;
    }
    *ct_len = ciphertext_len;
    *ss_len = shared_secret_len;
    return JNET_OK;
}

static jnet_status oqs_kem_decaps(void *ctx, jnet_alg alg,
                                  const uint8_t *sk, size_t sk_len,
                                  const uint8_t *ct, size_t ct_len,
                                  uint8_t *ss, size_t *ss_len)
{
    OQS_KEM *kem;
    OQS_STATUS rc;
    size_t shared_secret_len;

    (void)ctx;
    if (sk == NULL || ct == NULL || ss == NULL || ss_len == NULL) {
        return JNET_ERR_INVALID;
    }
    kem = OQS_KEM_new(oqs_kem_name(alg));
    if (kem == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    shared_secret_len = kem->length_shared_secret;
    if (sk_len != kem->length_secret_key ||
        ct_len != kem->length_ciphertext) {
        OQS_KEM_free(kem);
        return JNET_ERR_INVALID;
    }
    if (*ss_len < shared_secret_len) {
        *ss_len = shared_secret_len;
        OQS_KEM_free(kem);
        return JNET_ERR_LIMIT;
    }
    rc = OQS_KEM_decaps(kem, ss, ct, sk);
    OQS_KEM_free(kem);
    if (rc != OQS_SUCCESS) {
        return JNET_ERR_AUTH;
    }
    *ss_len = shared_secret_len;
    return JNET_OK;
}

static jnet_status oqs_sig_keypair(void *ctx, jnet_alg alg,
                                   uint8_t *pk, size_t *pk_len,
                                   uint8_t *sk, size_t *sk_len)
{
    OQS_SIG *sig;
    OQS_STATUS rc;
    size_t public_key_len;
    size_t secret_key_len;

    (void)ctx;
    if (pk == NULL || sk == NULL || pk_len == NULL || sk_len == NULL) {
        return JNET_ERR_INVALID;
    }
    sig = OQS_SIG_new(oqs_sig_name(alg));
    if (sig == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    public_key_len = sig->length_public_key;
    secret_key_len = sig->length_secret_key;
    if (*pk_len < public_key_len || *sk_len < secret_key_len) {
        *pk_len = public_key_len;
        *sk_len = secret_key_len;
        OQS_SIG_free(sig);
        return JNET_ERR_LIMIT;
    }
    rc = OQS_SIG_keypair(sig, pk, sk);
    OQS_SIG_free(sig);
    if (rc != OQS_SUCCESS) {
        jnet_secure_zero(sk, secret_key_len);
        return JNET_ERR_PROTOCOL;
    }
    *pk_len = public_key_len;
    *sk_len = secret_key_len;
    return JNET_OK;
}

static jnet_status oqs_sig_sign(void *ctx, jnet_alg alg,
                                const uint8_t *sk, size_t sk_len,
                                const uint8_t *msg, size_t msg_len,
                                uint8_t *sig_out, size_t *sig_len)
{
    OQS_SIG *sig;
    OQS_STATUS rc;
    size_t need;

    (void)ctx;
    if (sk == NULL || (msg == NULL && msg_len != 0) ||
        sig_out == NULL || sig_len == NULL) {
        return JNET_ERR_INVALID;
    }
    sig = OQS_SIG_new(oqs_sig_name(alg));
    if (sig == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    if (sk_len != sig->length_secret_key) {
        OQS_SIG_free(sig);
        return JNET_ERR_INVALID;
    }
    need = sig->length_signature;
    if (*sig_len < need) {
        *sig_len = need;
        OQS_SIG_free(sig);
        return JNET_ERR_LIMIT;
    }
    rc = OQS_SIG_sign(sig, sig_out, &need, msg, msg_len, sk);
    OQS_SIG_free(sig);
    if (rc != OQS_SUCCESS) {
        return JNET_ERR_PROTOCOL;
    }
    *sig_len = need;
    return JNET_OK;
}

static jnet_status oqs_sig_verify(void *ctx, jnet_alg alg,
                                  const uint8_t *pk, size_t pk_len,
                                  const uint8_t *msg, size_t msg_len,
                                  const uint8_t *sig_in, size_t sig_len)
{
    OQS_SIG *sig;
    OQS_STATUS rc;

    (void)ctx;
    if (pk == NULL || (msg == NULL && msg_len != 0) ||
        sig_in == NULL) {
        return JNET_ERR_INVALID;
    }
    sig = OQS_SIG_new(oqs_sig_name(alg));
    if (sig == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    if (pk_len != sig->length_public_key ||
        sig_len != sig->length_signature) {
        OQS_SIG_free(sig);
        return JNET_ERR_INVALID;
    }
    rc = OQS_SIG_verify(sig, msg, msg_len, sig_in, sig_len, pk);
    OQS_SIG_free(sig);
    return rc == OQS_SUCCESS ? JNET_OK : JNET_ERR_AUTH;
}

static int liboqs_supports(void *ctx, jnet_alg alg)
{
    (void)ctx;
    switch (alg) {
    case JNET_ALG_KEM_MLKEM768:
    case JNET_ALG_KEM_MLKEM1024:
        return oqs_kem_available(alg);
    case JNET_ALG_SIG_MLDSA65:
    case JNET_ALG_SIG_MLDSA87:
        return oqs_sig_available(alg);
    default:
        return 0;
    }
}

static const jnet_kem_ops liboqs_kem = {
    oqs_kem_keypair,
    oqs_kem_encaps,
    oqs_kem_decaps
};

static const jnet_sig_ops liboqs_sig = {
    oqs_sig_keypair,
    oqs_sig_sign,
    oqs_sig_verify
};

static const jnet_crypto_provider liboqs_provider = {
    "liboqs",
    JNET_CRYPTO_ABI_VERSION,
    NULL,
    liboqs_supports,
    &liboqs_kem,
    &liboqs_sig,
    NULL,
    NULL,
    NULL,
    NULL
};

const jnet_crypto_provider *jnet_crypto_liboqs_provider(void)
{
    return &liboqs_provider;
}

jnet_status jnet_crypto_liboqs_register(void)
{
    jnet_status status =
        jnet_crypto_register_priority(&liboqs_provider, 40);
    if (status == JNET_ERR_EXISTS) {
        return JNET_OK;
    }
    return status;
}
