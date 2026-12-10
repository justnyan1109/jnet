/*
 * OpenSSL 3.x/4.x EVP backend.
 *
 * This is the only file that includes OpenSSL headers. The rest of jnet sees
 * jnet_crypto_provider, so swapping the backend does not touch routing or
 * session code.
 *
 * Build with -DJNET_CRYPTO_OPENSSL=ON.
 */

#include "jnet/crypto.h"

#include <limits.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

/* OpenSSL 3.2 added the Argon2 KDF parameters. Older 3.x headers do not
 * declare them; keep the build portable and let EVP_KDF_fetch() report
 * ARGON2ID as unsupported at runtime. */
#ifndef OSSL_KDF_PARAM_ARGON2_AD
#define OSSL_KDF_PARAM_ARGON2_AD "ad"
#endif
#ifndef OSSL_KDF_PARAM_ARGON2_LANES
#define OSSL_KDF_PARAM_ARGON2_LANES "lanes"
#endif
#ifndef OSSL_KDF_PARAM_ARGON2_MEMCOST
#define OSSL_KDF_PARAM_ARGON2_MEMCOST "memcost"
#endif
#ifndef OSSL_KDF_PARAM_ARGON2_VERSION
#define OSSL_KDF_PARAM_ARGON2_VERSION "version"
#endif

jnet_status jnet_crypto_openssl_register(void);

static const char *kem_name(jnet_alg alg)
{
    switch (alg) {
    case JNET_ALG_KEM_X25519:                 return "X25519";
    case JNET_ALG_KEM_MLKEM768:               return "ML-KEM-768";
    case JNET_ALG_KEM_MLKEM1024:              return "ML-KEM-1024";
    case JNET_ALG_KEM_HYBRID_X25519_MLKEM768: return "X25519MLKEM768";
    default:                                  return NULL;
    }
}

static const char *sig_name(jnet_alg alg)
{
    switch (alg) {
    case JNET_ALG_SIG_ED25519:  return "ED25519";
    case JNET_ALG_SIG_MLDSA65:  return "ML-DSA-65";
    case JNET_ALG_SIG_MLDSA87:  return "ML-DSA-87";
    default:                    return NULL;
    }
}

static const char *cipher_name(jnet_alg alg)
{
    switch (alg) {
    case JNET_ALG_AEAD_CHACHA20_POLY1305: return "ChaCha20-Poly1305";
    case JNET_ALG_AEAD_AES256_GCM:        return "AES-256-GCM";
    default:                              return NULL;
    }
}

static const char *md_name(jnet_alg alg)
{
    switch (alg) {
    case JNET_ALG_HASH_SHA256:   return "SHA256";
    case JNET_ALG_HASH_SHA512:   return "SHA512";
    case JNET_ALG_HASH_SHA3_256: return "SHA3-256";
    default:                     return NULL;
    }
}

static const char *kdf_md_name(jnet_alg alg)
{
    switch (alg) {
    case JNET_ALG_KDF_HKDF_SHA256: return "SHA256";
    case JNET_ALG_KDF_HKDF_SHA512: return "SHA512";
    default:                       return NULL;
    }
}

static void *ossl_unconst(const void *p)
{
    union {
        const void *c;
        void *v;
    } u;
    u.c = p;
    return u.v;
}

static jnet_status ossl_keypair(const char *name,
                                uint8_t *pk, size_t *pk_len,
                                uint8_t *sk, size_t *sk_len)
{
    EVP_PKEY_CTX *kctx = NULL;
    EVP_PKEY *pkey = NULL;
    size_t publen = 0;
    size_t privlen = 0;
    jnet_status status = JNET_OK;

    if (name == NULL || pk == NULL || sk == NULL ||
        pk_len == NULL || sk_len == NULL) {
        return JNET_ERR_INVALID;
    }
    kctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    if (kctx == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    if (EVP_PKEY_keygen_init(kctx) <= 0 || EVP_PKEY_keygen(kctx, &pkey) <= 0) {
        status = JNET_ERR_UNSUPPORTED;
        goto done;
    }
    if (EVP_PKEY_get_raw_public_key(pkey, NULL, &publen) <= 0 ||
        EVP_PKEY_get_raw_private_key(pkey, NULL, &privlen) <= 0) {
        status = JNET_ERR_UNSUPPORTED;
        goto done;
    }
    if (*pk_len < publen || *sk_len < privlen) {
        *pk_len = publen;
        *sk_len = privlen;
        status = JNET_ERR_LIMIT;
        goto done;
    }
    if (EVP_PKEY_get_raw_public_key(pkey, pk, &publen) <= 0 ||
        EVP_PKEY_get_raw_private_key(pkey, sk, &privlen) <= 0) {
        status = JNET_ERR_PROTOCOL;
        goto done;
    }
    *pk_len = publen;
    *sk_len = privlen;

done:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(kctx);
    if (status != JNET_OK) {
        ERR_clear_error();
    }
    return status;
}

static jnet_status ossl_kem_keypair(void *ctx, jnet_alg alg,
                                    uint8_t *pk, size_t *pk_len,
                                    uint8_t *sk, size_t *sk_len)
{
    (void)ctx;
    return ossl_keypair(kem_name(alg), pk, pk_len, sk, sk_len);
}

/*
 * Raw X25519 Diffie-Hellman.
 *
 * OpenSSL's EVP_PKEY_encapsulate() for X25519 applies an extra KDF, while
 * libsodium and every other X25519 implementation expose the raw RFC 7748
 * secret. To keep JNET_ALG_KEM_X25519 wire-compatible across providers, the
 * OpenSSL backend builds the KEM from a plain ephemeral DH operation:
 * ct = ephemeral public key, ss = raw shared secret. The link layer already
 * runs HKDF over the transcript.
 */
static jnet_status ossl_x25519_derive(const uint8_t *sk, size_t sk_len,
                                      const uint8_t *peer, size_t peer_len,
                                      uint8_t *out, size_t *out_len)
{
    EVP_PKEY *self = NULL;
    EVP_PKEY *peer_key = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    size_t len;
    jnet_status status = JNET_OK;

    if (sk == NULL || peer == NULL || out == NULL || out_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (sk_len != 32 || peer_len != 32) {
        return JNET_ERR_INVALID;
    }
    if (*out_len < 32) {
        *out_len = 32;
        return JNET_ERR_LIMIT;
    }
    self = EVP_PKEY_new_raw_private_key_ex(NULL, "X25519", NULL, sk, sk_len);
    peer_key = EVP_PKEY_new_raw_public_key_ex(NULL, "X25519", NULL,
                                               peer, peer_len);
    if (self == NULL || peer_key == NULL) {
        status = JNET_ERR_UNSUPPORTED;
        goto done;
    }
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, self, NULL);
    if (ctx == NULL || EVP_PKEY_derive_init(ctx) <= 0 ||
        EVP_PKEY_derive_set_peer(ctx, peer_key) <= 0) {
        status = JNET_ERR_UNSUPPORTED;
        goto done;
    }
    len = *out_len;
    if (EVP_PKEY_derive(ctx, out, &len) <= 0) {
        status = JNET_ERR_PROTOCOL;
        goto done;
    }
    *out_len = len;

done:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer_key);
    EVP_PKEY_free(self);
    if (status != JNET_OK) {
        ERR_clear_error();
    }
    return status;
}

static jnet_status ossl_kem_encaps(void *ctx, jnet_alg alg,
                                   const uint8_t *pk, size_t pk_len,
                                   uint8_t *ct, size_t *ct_len,
                                   uint8_t *ss, size_t *ss_len)
{
    const char *name = kem_name(alg);
    EVP_PKEY *peer = NULL;
    EVP_PKEY_CTX *cctx = NULL;
    size_t out_ct = 0;
    size_t out_ss = 0;
    jnet_status status = JNET_OK;

    (void)ctx;
    if (name == NULL || pk == NULL || ct == NULL || ss == NULL ||
        ct_len == NULL || ss_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (alg == JNET_ALG_KEM_X25519) {
        uint8_t eph_sk[32];
        size_t eph_sk_len = sizeof(eph_sk);
        size_t ct_cap = *ct_len;

        if (pk_len != 32 || ct_cap < 32 || *ss_len < 32) {
            *ct_len = 32;
            *ss_len = 32;
            return JNET_ERR_LIMIT;
        }
        status = ossl_keypair("X25519", ct, &ct_cap, eph_sk, &eph_sk_len);
        if (status == JNET_OK) {
            status = ossl_x25519_derive(eph_sk, eph_sk_len, pk, pk_len,
                                        ss, ss_len);
        }
        jnet_secure_zero(eph_sk, sizeof(eph_sk));
        if (status == JNET_OK) {
            *ct_len = 32;
        }
        return status;
    }
    peer = EVP_PKEY_new_raw_public_key_ex(NULL, name, NULL, pk, pk_len);
    if (peer == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    cctx = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL);
    if (cctx == NULL || EVP_PKEY_encapsulate_init(cctx, NULL) <= 0) {
        status = JNET_ERR_UNSUPPORTED;
        goto done;
    }
    if (EVP_PKEY_encapsulate(cctx, NULL, &out_ct, NULL, &out_ss) <= 0) {
        status = JNET_ERR_UNSUPPORTED;
        goto done;
    }
    if (*ct_len < out_ct || *ss_len < out_ss) {
        *ct_len = out_ct;
        *ss_len = out_ss;
        status = JNET_ERR_LIMIT;
        goto done;
    }
    if (EVP_PKEY_encapsulate(cctx, ct, &out_ct, ss, &out_ss) <= 0) {
        status = JNET_ERR_PROTOCOL;
        goto done;
    }
    *ct_len = out_ct;
    *ss_len = out_ss;

done:
    EVP_PKEY_CTX_free(cctx);
    EVP_PKEY_free(peer);
    if (status != JNET_OK) {
        ERR_clear_error();
    }
    return status;
}

static jnet_status ossl_kem_decaps(void *ctx, jnet_alg alg,
                                   const uint8_t *sk, size_t sk_len,
                                   const uint8_t *ct, size_t ct_len,
                                   uint8_t *ss, size_t *ss_len)
{
    const char *name = kem_name(alg);
    EVP_PKEY *self = NULL;
    EVP_PKEY_CTX *cctx = NULL;
    size_t out_ss = 0;
    jnet_status status = JNET_OK;

    (void)ctx;
    if (name == NULL || sk == NULL || ct == NULL || ss == NULL ||
        ss_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (alg == JNET_ALG_KEM_X25519) {
        return ossl_x25519_derive(sk, sk_len, ct, ct_len, ss, ss_len);
    }
    self = EVP_PKEY_new_raw_private_key_ex(NULL, name, NULL, sk, sk_len);
    if (self == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    cctx = EVP_PKEY_CTX_new_from_pkey(NULL, self, NULL);
    if (cctx == NULL || EVP_PKEY_decapsulate_init(cctx, NULL) <= 0) {
        status = JNET_ERR_UNSUPPORTED;
        goto done;
    }
    if (EVP_PKEY_decapsulate(cctx, NULL, &out_ss, ct, ct_len) <= 0) {
        status = JNET_ERR_UNSUPPORTED;
        goto done;
    }
    if (*ss_len < out_ss) {
        *ss_len = out_ss;
        status = JNET_ERR_LIMIT;
        goto done;
    }
    if (EVP_PKEY_decapsulate(cctx, ss, &out_ss, ct, ct_len) <= 0) {
        status = JNET_ERR_PROTOCOL;
        goto done;
    }
    *ss_len = out_ss;

done:
    EVP_PKEY_CTX_free(cctx);
    EVP_PKEY_free(self);
    if (status != JNET_OK) {
        ERR_clear_error();
    }
    return status;
}

static jnet_status ossl_sig_keypair(void *ctx, jnet_alg alg,
                                    uint8_t *pk, size_t *pk_len,
                                    uint8_t *sk, size_t *sk_len)
{
    (void)ctx;
    return ossl_keypair(sig_name(alg), pk, pk_len, sk, sk_len);
}

static jnet_status ossl_sig_sign(void *ctx, jnet_alg alg,
                                 const uint8_t *sk, size_t sk_len,
                                 const uint8_t *msg, size_t msg_len,
                                 uint8_t *sig, size_t *sig_len)
{
    const char *name = sig_name(alg);
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_MD_CTX *sctx = NULL;
    size_t out_len = 0;
    jnet_status status = JNET_OK;

    (void)ctx;
    if (name == NULL || sk == NULL || (msg == NULL && msg_len != 0) ||
        sig == NULL || sig_len == NULL) {
        return JNET_ERR_INVALID;
    }
    key = EVP_PKEY_new_raw_private_key_ex(NULL, name, NULL, sk, sk_len);
    if (key == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    mctx = EVP_MD_CTX_new();
    if (mctx == NULL) {
        status = JNET_ERR_NOMEM;
        goto done;
    }
    if (EVP_DigestSignInit(mctx, NULL, NULL, NULL, key) <= 0 ||
        EVP_DigestSign(mctx, NULL, &out_len, msg, msg_len) <= 0) {
        status = JNET_ERR_UNSUPPORTED;
        goto done;
    }
    if (*sig_len < out_len) {
        *sig_len = out_len;
        status = JNET_ERR_LIMIT;
        goto done;
    }
    sctx = EVP_MD_CTX_new();
    if (sctx == NULL) {
        status = JNET_ERR_NOMEM;
        goto done;
    }
    if (EVP_DigestSignInit(sctx, NULL, NULL, NULL, key) <= 0 ||
        EVP_DigestSign(sctx, sig, &out_len, msg, msg_len) <= 0) {
        status = JNET_ERR_PROTOCOL;
        goto done;
    }
    *sig_len = out_len;

done:
    EVP_MD_CTX_free(sctx);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(key);
    if (status != JNET_OK) {
        ERR_clear_error();
    }
    return status;
}

static jnet_status ossl_sig_verify(void *ctx, jnet_alg alg,
                                   const uint8_t *pk, size_t pk_len,
                                   const uint8_t *msg, size_t msg_len,
                                   const uint8_t *sig, size_t sig_len)
{
    const char *name = sig_name(alg);
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *mctx = NULL;
    jnet_status status = JNET_OK;

    (void)ctx;
    if (name == NULL || pk == NULL ||
        (msg == NULL && msg_len != 0) || sig == NULL) {
        return JNET_ERR_INVALID;
    }
    key = EVP_PKEY_new_raw_public_key_ex(NULL, name, NULL, pk, pk_len);
    if (key == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    mctx = EVP_MD_CTX_new();
    if (mctx == NULL) {
        status = JNET_ERR_NOMEM;
        goto done;
    }
    if (EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, key) <= 0) {
        status = JNET_ERR_UNSUPPORTED;
        goto done;
    }
    status = EVP_DigestVerify(mctx, sig, sig_len, msg, msg_len) == 1
                 ? JNET_OK
                 : JNET_ERR_AUTH;

done:
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(key);
    if (status != JNET_OK) {
        ERR_clear_error();
    }
    return status;
}

static jnet_status ossl_aead_seal(void *ctx, jnet_alg alg,
                                  const uint8_t *key, size_t key_len,
                                  const uint8_t *nonce, size_t nonce_len,
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *plaintext, size_t plaintext_len,
                                  uint8_t *ciphertext, size_t *ciphertext_len)
{
    const char *name = cipher_name(alg);
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *cctx = NULL;
    int out_len = 0;
    int total = 0;
    int final_len = 0;
    jnet_status status = JNET_OK;

    (void)ctx;
    if (name == NULL || key == NULL || nonce == NULL ||
        ciphertext == NULL || ciphertext_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (key_len != JNET_AEAD_MAX_KEY || nonce_len != JNET_AEAD_MAX_NONCE) {
        return JNET_ERR_UNSUPPORTED;
    }
    if (plaintext_len > INT_MAX || aad_len > INT_MAX) {
        return JNET_ERR_LIMIT;
    }
    if (*ciphertext_len < plaintext_len + JNET_AEAD_MAX_TAG) {
        *ciphertext_len = plaintext_len + JNET_AEAD_MAX_TAG;
        return JNET_ERR_LIMIT;
    }
    cipher = EVP_CIPHER_fetch(NULL, name, NULL);
    if (cipher == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    cctx = EVP_CIPHER_CTX_new();
    if (cctx == NULL) {
        status = JNET_ERR_NOMEM;
        goto done;
    }
    if (EVP_EncryptInit_ex(cctx, cipher, NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_SET_IVLEN, (int)nonce_len, NULL) != 1 ||
        EVP_EncryptInit_ex(cctx, NULL, NULL, key, nonce) != 1) {
        status = JNET_ERR_PROTOCOL;
        goto done;
    }
    if (aad_len != 0 &&
        EVP_EncryptUpdate(cctx, NULL, &out_len, aad, (int)aad_len) != 1) {
        status = JNET_ERR_PROTOCOL;
        goto done;
    }
    if (plaintext_len != 0) {
        if (EVP_EncryptUpdate(cctx, ciphertext, &out_len,
                              plaintext, (int)plaintext_len) != 1) {
            status = JNET_ERR_PROTOCOL;
            goto done;
        }
        total = out_len;
    }
    if (EVP_EncryptFinal_ex(cctx, ciphertext + total, &final_len) != 1) {
        status = JNET_ERR_PROTOCOL;
        goto done;
    }
    total += final_len;
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_GET_TAG,
                            JNET_AEAD_MAX_TAG, ciphertext + total) != 1) {
        status = JNET_ERR_PROTOCOL;
        goto done;
    }
    *ciphertext_len = (size_t)total + JNET_AEAD_MAX_TAG;

done:
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(cipher);
    if (status != JNET_OK) {
        ERR_clear_error();
    }
    return status;
}

static jnet_status ossl_aead_open(void *ctx, jnet_alg alg,
                                  const uint8_t *key, size_t key_len,
                                  const uint8_t *nonce, size_t nonce_len,
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *ciphertext, size_t ciphertext_len,
                                  uint8_t *plaintext, size_t *plaintext_len)
{
    const char *name = cipher_name(alg);
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *cctx = NULL;
    uint8_t tag[JNET_AEAD_MAX_TAG];
    size_t data_len;
    int out_len = 0;
    int total = 0;
    int final_len = 0;
    jnet_status status = JNET_OK;

    (void)ctx;
    if (name == NULL || key == NULL || nonce == NULL ||
        ciphertext == NULL || plaintext == NULL || plaintext_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (key_len != JNET_AEAD_MAX_KEY || nonce_len != JNET_AEAD_MAX_NONCE) {
        return JNET_ERR_UNSUPPORTED;
    }
    if (ciphertext_len < JNET_AEAD_MAX_TAG) {
        return JNET_ERR_INVALID;
    }
    data_len = ciphertext_len - JNET_AEAD_MAX_TAG;
    if (data_len > INT_MAX || aad_len > INT_MAX) {
        return JNET_ERR_LIMIT;
    }
    if (*plaintext_len < data_len) {
        *plaintext_len = data_len;
        return JNET_ERR_LIMIT;
    }
    memcpy(tag, ciphertext + data_len, JNET_AEAD_MAX_TAG);

    cipher = EVP_CIPHER_fetch(NULL, name, NULL);
    if (cipher == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    cctx = EVP_CIPHER_CTX_new();
    if (cctx == NULL) {
        status = JNET_ERR_NOMEM;
        goto done;
    }
    if (EVP_DecryptInit_ex(cctx, cipher, NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_SET_IVLEN, (int)nonce_len, NULL) != 1 ||
        EVP_DecryptInit_ex(cctx, NULL, NULL, key, nonce) != 1) {
        status = JNET_ERR_PROTOCOL;
        goto done;
    }
    if (aad_len != 0 &&
        EVP_DecryptUpdate(cctx, NULL, &out_len, aad, (int)aad_len) != 1) {
        status = JNET_ERR_PROTOCOL;
        goto done;
    }
    if (data_len != 0) {
        if (EVP_DecryptUpdate(cctx, plaintext, &out_len,
                              ciphertext, (int)data_len) != 1) {
            status = JNET_ERR_PROTOCOL;
            goto done;
        }
        total = out_len;
    }
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_SET_TAG,
                            JNET_AEAD_MAX_TAG, tag) != 1) {
        status = JNET_ERR_PROTOCOL;
        goto done;
    }
    if (EVP_DecryptFinal_ex(cctx, plaintext + total, &final_len) != 1) {
        status = JNET_ERR_AUTH;
        goto done;
    }
    total += final_len;
    *plaintext_len = (size_t)total;

done:
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(cipher);
    if (status != JNET_OK) {
        ERR_clear_error();
    }
    return status;
}

static jnet_status ossl_hash(void *ctx, jnet_alg alg,
                             const uint8_t *data, size_t data_len,
                             uint8_t *out, size_t *out_len)
{
    const char *name = md_name(alg);
    EVP_MD *md = NULL;
    int digest_size;
    unsigned int written = 0;
    jnet_status status = JNET_OK;

    (void)ctx;
    if (name == NULL || out == NULL || out_len == NULL ||
        (data == NULL && data_len != 0)) {
        return JNET_ERR_INVALID;
    }
    md = EVP_MD_fetch(NULL, name, NULL);
    if (md == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    digest_size = EVP_MD_get_size(md);
    if (digest_size <= 0) {
        status = JNET_ERR_UNSUPPORTED;
        goto done;
    }
    if (*out_len < (size_t)digest_size) {
        *out_len = (size_t)digest_size;
        status = JNET_ERR_LIMIT;
        goto done;
    }
    if (EVP_Digest(data, data_len, out, &written, md, NULL) != 1) {
        status = JNET_ERR_PROTOCOL;
        goto done;
    }
    *out_len = written;

done:
    EVP_MD_free(md);
    if (status != JNET_OK) {
        ERR_clear_error();
    }
    return status;
}

static jnet_status ossl_hkdf(void *ctx, jnet_alg alg,
                             const uint8_t *salt, size_t salt_len,
                             const uint8_t *ikm, size_t ikm_len,
                             const uint8_t *info, size_t info_len,
                             uint8_t *out, size_t *out_len)
{
    const char *md = kdf_md_name(alg);
    char md_copy[16];
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *kctx = NULL;
    OSSL_PARAM params[5];
    size_t param_count = 0;
    size_t md_len;
    jnet_status status = JNET_OK;

    (void)ctx;
    if (md == NULL || out == NULL || out_len == NULL ||
        (ikm == NULL && ikm_len != 0) ||
        (salt == NULL && salt_len != 0) ||
        (info == NULL && info_len != 0)) {
        return JNET_ERR_INVALID;
    }
    if (*out_len > INT_MAX) {
        return JNET_ERR_LIMIT;
    }
    md_len = strlen(md);
    if (md_len >= sizeof(md_copy)) {
        return JNET_ERR_LIMIT;
    }
    memcpy(md_copy, md, md_len + 1);

    kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (kdf == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    kctx = EVP_KDF_CTX_new(kdf);
    if (kctx == NULL) {
        status = JNET_ERR_NOMEM;
        goto done;
    }
    params[param_count++] = OSSL_PARAM_construct_utf8_string(
        OSSL_KDF_PARAM_DIGEST, md_copy, 0);
    if (ikm != NULL && ikm_len != 0) {
        params[param_count++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_KEY, ossl_unconst(ikm), ikm_len);
    }
    if (salt != NULL && salt_len != 0) {
        params[param_count++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_SALT, ossl_unconst(salt), salt_len);
    }
    if (info != NULL && info_len != 0) {
        params[param_count++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_INFO, ossl_unconst(info), info_len);
    }
    params[param_count] = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(kctx, out, *out_len, params) <= 0) {
        status = JNET_ERR_PROTOCOL;
        goto done;
    }

done:
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    if (status != JNET_OK) {
        ERR_clear_error();
    }
    return status;
}

static jnet_status ossl_argon2id(void *ctx, jnet_alg alg,
                                 const uint8_t *password, size_t password_len,
                                 const uint8_t *salt, size_t salt_len,
                                 uint32_t iterations, uint32_t memory_kib,
                                 uint32_t lanes,
                                 uint8_t *out, size_t out_len)
{
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *kctx = NULL;
    OSSL_PARAM params[7];
    size_t param_count = 0;
    unsigned int iter = iterations;
    unsigned int mem = memory_kib;
    unsigned int lan = lanes;
    unsigned int ver = 0x13;
    jnet_status status = JNET_OK;

    (void)ctx;
    if (alg != JNET_ALG_KDF_ARGON2ID || out == NULL ||
        (password == NULL && password_len != 0) ||
        (salt == NULL && salt_len != 0) ||
        iterations == 0 || memory_kib == 0 || lanes == 0) {
        return JNET_ERR_INVALID;
    }
    kdf = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
    if (kdf == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    kctx = EVP_KDF_CTX_new(kdf);
    if (kctx == NULL) {
        status = JNET_ERR_NOMEM;
        goto done;
    }
    params[param_count++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_PASSWORD, ossl_unconst(password), password_len);
    params[param_count++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_SALT, ossl_unconst(salt), salt_len);
    params[param_count++] = OSSL_PARAM_construct_uint32(
        OSSL_KDF_PARAM_ITER, &iter);
    params[param_count++] = OSSL_PARAM_construct_uint32(
        OSSL_KDF_PARAM_ARGON2_MEMCOST, &mem);
    params[param_count++] = OSSL_PARAM_construct_uint32(
        OSSL_KDF_PARAM_ARGON2_LANES, &lan);
    params[param_count++] = OSSL_PARAM_construct_uint32(
        OSSL_KDF_PARAM_ARGON2_VERSION, &ver);
    params[param_count] = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(kctx, out, out_len, params) <= 0) {
        status = JNET_ERR_PROTOCOL;
        goto done;
    }

done:
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    if (status != JNET_OK) {
        ERR_clear_error();
    }
    return status;
}

static jnet_status ossl_rng_fill(void *ctx, jnet_alg alg,
                                 uint8_t *buffer, size_t len){
    (void)ctx;
    if (alg != JNET_ALG_RNG_SYSTEM) {
        return JNET_ERR_UNSUPPORTED;
    }
    if (buffer == NULL && len != 0) {
        return JNET_ERR_INVALID;
    }
    if (len > INT_MAX) {
        return JNET_ERR_LIMIT;
    }
    if (len != 0 && RAND_bytes(buffer, (int)len) != 1) {
        ERR_clear_error();
        return JNET_ERR_PROTOCOL;
    }
    return JNET_OK;
}

/*
 * Runtime capability probe.
 *
 * Older OpenSSL 3.x releases build and run fine but do not implement
 * ML-KEM/ML-DSA, and Argon2 depends on the configured provider set. Claiming
 * support statically makes a node select an algorithm that fails at keygen,
 * which is much harder to diagnose than falling back to liboqs. Probe the
 * actual EVP objects once and cache the answer.
 */
typedef struct ossl_caps {
    int initialized;
    int kem_x25519;
    int kem_mlkem768;
    int kem_mlkem1024;
    int kem_hybrid;
    int sig_ed25519;
    int sig_mldsa65;
    int sig_mldsa87;
    int aead_chacha20;
    int aead_aes256gcm;
    int hash_sha256;
    int hash_sha512;
    int hash_sha3_256;
    int kdf_hkdf;
    int kdf_argon2id;
} ossl_caps;

static ossl_caps g_caps;

static int ossl_probe_pkey(const char *name)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    if (ctx == NULL) {
        ERR_clear_error();
        return 0;
    }
    EVP_PKEY_CTX_free(ctx);
    return 1;
}

static int ossl_probe_cipher(const char *name)
{
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, name, NULL);
    if (cipher == NULL) {
        ERR_clear_error();
        return 0;
    }
    EVP_CIPHER_free(cipher);
    return 1;
}

static int ossl_probe_md(const char *name)
{
    EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);
    if (md == NULL) {
        ERR_clear_error();
        return 0;
    }
    EVP_MD_free(md);
    return 1;
}

static int ossl_probe_kdf(const char *name)
{
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, name, NULL);
    if (kdf == NULL) {
        ERR_clear_error();
        return 0;
    }
    EVP_KDF_free(kdf);
    return 1;
}

static void ossl_probe_all(void)
{
    if (g_caps.initialized) {
        return;
    }
    g_caps.kem_x25519     = ossl_probe_pkey("X25519");
    g_caps.kem_mlkem768   = ossl_probe_pkey("ML-KEM-768");
    g_caps.kem_mlkem1024  = ossl_probe_pkey("ML-KEM-1024");
    g_caps.kem_hybrid     = ossl_probe_pkey("X25519MLKEM768");
    g_caps.sig_ed25519    = ossl_probe_pkey("ED25519");
    g_caps.sig_mldsa65    = ossl_probe_pkey("ML-DSA-65");
    g_caps.sig_mldsa87    = ossl_probe_pkey("ML-DSA-87");
    g_caps.aead_chacha20  = ossl_probe_cipher("ChaCha20-Poly1305");
    g_caps.aead_aes256gcm = ossl_probe_cipher("AES-256-GCM");
    g_caps.hash_sha256    = ossl_probe_md("SHA256");
    g_caps.hash_sha512    = ossl_probe_md("SHA512");
    g_caps.hash_sha3_256  = ossl_probe_md("SHA3-256");
    g_caps.kdf_hkdf       = ossl_probe_kdf("HKDF");
    g_caps.kdf_argon2id   = ossl_probe_kdf("ARGON2ID");
    g_caps.initialized    = 1;
}

static int openssl_supports(void *ctx, jnet_alg alg)
{
    (void)ctx;
    ossl_probe_all();
    switch (alg) {
    case JNET_ALG_KEM_X25519:                 return g_caps.kem_x25519;
    case JNET_ALG_KEM_MLKEM768:               return g_caps.kem_mlkem768;
    case JNET_ALG_KEM_MLKEM1024:              return g_caps.kem_mlkem1024;
    case JNET_ALG_KEM_HYBRID_X25519_MLKEM768: return g_caps.kem_hybrid;
    case JNET_ALG_SIG_ED25519:                return g_caps.sig_ed25519;
    case JNET_ALG_SIG_MLDSA65:                return g_caps.sig_mldsa65;
    case JNET_ALG_SIG_MLDSA87:                return g_caps.sig_mldsa87;
    case JNET_ALG_AEAD_CHACHA20_POLY1305:     return g_caps.aead_chacha20;
    case JNET_ALG_AEAD_AES256_GCM:            return g_caps.aead_aes256gcm;
    case JNET_ALG_HASH_SHA256:                return g_caps.hash_sha256;
    case JNET_ALG_HASH_SHA512:                return g_caps.hash_sha512;
    case JNET_ALG_HASH_SHA3_256:              return g_caps.hash_sha3_256;
    case JNET_ALG_KDF_HKDF_SHA256:
    case JNET_ALG_KDF_HKDF_SHA512:            return g_caps.kdf_hkdf;
    case JNET_ALG_KDF_ARGON2ID:               return g_caps.kdf_argon2id;
    case JNET_ALG_RNG_SYSTEM:                 return 1;
    default:                                  return 0;
    }
}

static const jnet_kem_ops openssl_kem = {
    ossl_kem_keypair,
    ossl_kem_encaps,
    ossl_kem_decaps
};

static const jnet_sig_ops openssl_sig = {
    ossl_sig_keypair,
    ossl_sig_sign,
    ossl_sig_verify
};

static const jnet_aead_ops openssl_aead = {
    ossl_aead_seal,
    ossl_aead_open
};

static const jnet_hash_ops openssl_hash = {
    ossl_hash
};

static const jnet_kdf_ops openssl_kdf = {
    ossl_hkdf,
    ossl_argon2id
};

static const jnet_rng_ops openssl_rng = {
    ossl_rng_fill
};

static const jnet_crypto_provider openssl_provider = {
    "openssl",
    JNET_CRYPTO_ABI_VERSION,
    NULL,
    openssl_supports,
    &openssl_kem,
    &openssl_sig,
    &openssl_aead,
    &openssl_hash,
    &openssl_kdf,
    &openssl_rng
};

const jnet_crypto_provider *jnet_crypto_openssl_provider(void)
{
    return &openssl_provider;
}

jnet_status jnet_crypto_openssl_register(void)
{
    jnet_status status =
        jnet_crypto_register_priority(&openssl_provider, 100);
    if (status == JNET_ERR_EXISTS) {
        return JNET_OK;
    }
    return status;
}
