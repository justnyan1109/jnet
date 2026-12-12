#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#include "data/mldsa65_verify_kat.h"
#include "data/mlkem768_decaps_kat.h"

static int mock_supports(void *ctx, jnet_alg alg)
{
    (void)ctx;
    return alg == JNET_ALG_KEM_MLKEM768 ||
           alg == JNET_ALG_AEAD_CHACHA20_POLY1305;
}

static jnet_status mock_kem_keypair(void *ctx, jnet_alg alg,
                                    uint8_t *pk, size_t *pk_len,
                                    uint8_t *sk, size_t *sk_len)
{
    (void)ctx;
    (void)alg;
    if (pk_len == NULL || sk_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (*pk_len < 32 || *sk_len < 32) {
        return JNET_ERR_LIMIT;
    }
    memset(pk, 0x11, 32);
    memset(sk, 0x22, 32);
    *pk_len = 32;
    *sk_len = 32;
    return JNET_OK;
}

static jnet_status mock_kem_encaps(void *ctx, jnet_alg alg,
                                   const uint8_t *pk, size_t pk_len,
                                   uint8_t *ct, size_t *ct_len,
                                   uint8_t *ss, size_t *ss_len)
{
    size_t i;
    (void)ctx;
    (void)alg;
    if (pk == NULL || ct == NULL || ct_len == NULL || ss == NULL || ss_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (pk_len < 32 || *ct_len < 32 || *ss_len < 32) {
        return JNET_ERR_LIMIT;
    }
    for (i = 0; i < 32; ++i) {
        ct[i] = 0x33;
        ss[i] = pk[i] ^ 0xAA;
    }
    *ct_len = 32;
    *ss_len = 32;
    return JNET_OK;
}

static jnet_status mock_kem_decaps(void *ctx, jnet_alg alg,
                                   const uint8_t *sk, size_t sk_len,
                                   const uint8_t *ct, size_t ct_len,
                                   uint8_t *ss, size_t *ss_len)
{
    size_t i;
    (void)ctx;
    (void)alg;
    if (sk == NULL || ct == NULL || ss == NULL || ss_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (sk_len < 32 || ct_len < 32 || *ss_len < 32) {
        return JNET_ERR_LIMIT;
    }
    for (i = 0; i < 32; ++i) {
        ss[i] = sk[i] ^ 0x99;
    }
    *ss_len = 32;
    return JNET_OK;
}

static jnet_status mock_aead_seal(void *ctx, jnet_alg alg,
                                  const uint8_t *key, size_t key_len,
                                  const uint8_t *nonce, size_t nonce_len,
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *plaintext, size_t plaintext_len,
                                  uint8_t *ciphertext, size_t *ciphertext_len)
{
    size_t i;
    (void)ctx;
    (void)alg;
    (void)key;
    (void)key_len;
    (void)nonce;
    (void)nonce_len;
    (void)aad;
    (void)aad_len;
    if (ciphertext == NULL || ciphertext_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (*ciphertext_len < plaintext_len + 16) {
        return JNET_ERR_LIMIT;
    }
    for (i = 0; i < plaintext_len; ++i) {
        ciphertext[i] = (uint8_t)(plaintext[i] ^ 0x55);
    }
    for (i = 0; i < 16; ++i) {
        ciphertext[plaintext_len + i] = (uint8_t)(0xA0 + i);
    }
    *ciphertext_len = plaintext_len + 16;
    return JNET_OK;
}

static jnet_status mock_aead_open(void *ctx, jnet_alg alg,
                                  const uint8_t *key, size_t key_len,
                                  const uint8_t *nonce, size_t nonce_len,
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *ciphertext, size_t ciphertext_len,
                                  uint8_t *plaintext, size_t *plaintext_len)
{
    size_t i;
    (void)ctx;
    (void)alg;
    (void)key;
    (void)key_len;
    (void)nonce;
    (void)nonce_len;
    (void)aad;
    (void)aad_len;
    if (ciphertext == NULL || plaintext == NULL || plaintext_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (ciphertext_len < 16 || *plaintext_len < ciphertext_len - 16) {
        return JNET_ERR_LIMIT;
    }
    for (i = 0; i < ciphertext_len - 16; ++i) {
        plaintext[i] = (uint8_t)(ciphertext[i] ^ 0x55);
    }
    for (i = 0; i < 16; ++i) {
        if (ciphertext[ciphertext_len - 16 + i] != (uint8_t)(0xA0 + i)) {
            return JNET_ERR_AUTH;
        }
    }
    *plaintext_len = ciphertext_len - 16;
    return JNET_OK;
}

static const jnet_kem_ops mock_kem = {
    mock_kem_keypair,
    mock_kem_encaps,
    mock_kem_decaps
};

static const jnet_aead_ops mock_aead = {
    mock_aead_seal,
    mock_aead_open
};

static const jnet_crypto_provider mock_provider = {
    "mock",
    JNET_CRYPTO_ABI_VERSION,
    NULL,
    mock_supports,
    &mock_kem,
    NULL,
    &mock_aead,
    NULL,
    NULL,
    NULL
};

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

static int argon2id_kat(uint32_t iterations, uint32_t memory_kib,
                        uint32_t lanes, const uint8_t expected[32])
{
    uint8_t out[32];

    CHECK(jnet_crypto_argon2id((const uint8_t *)"password", 8,
                               (const uint8_t *)"somesalt", 8,
                               iterations, memory_kib, lanes, out,
                               sizeof(out)) == JNET_OK);
    CHECK(memcmp(out, expected, sizeof(out)) == 0);
    return 0;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int hex_decode_chunks(const char *const *chunks, size_t chunk_count,
                             uint8_t *out, size_t out_len)
{
    size_t off = 0;
    size_t i;
    size_t j;

    for (i = 0; i < chunk_count; ++i) {
        size_t n = strlen(chunks[i]);
        if ((n % 2u) != 0u) {
            return 1;
        }
        for (j = 0; j < n; j += 2u) {
            int hi = hex_nibble(chunks[i][j]);
            int lo = hex_nibble(chunks[i][j + 1u]);
            if (hi < 0 || lo < 0 || off >= out_len) {
                return 1;
            }
            out[off++] = (uint8_t)((hi << 4) | lo);
        }
    }
    return off == out_len ? 0 : 1;
}

#define KAT_CHUNKS(array) (array), (sizeof(array) / sizeof((array)[0]))

static int mlkem768_decaps_kat(const char *const *sk_chunks, size_t sk_count,
                               const char *const *ct_chunks, size_t ct_count,
                               const char *const *ss_chunks, size_t ss_count)
{
    uint8_t sk[2400];
    uint8_t ct[1088];
    uint8_t expected[32];
    uint8_t out[32];
    size_t out_len = sizeof(out);

    CHECK(hex_decode_chunks(sk_chunks, sk_count, sk, sizeof(sk)) == 0);
    CHECK(hex_decode_chunks(ct_chunks, ct_count, ct, sizeof(ct)) == 0);
    CHECK(hex_decode_chunks(ss_chunks, ss_count,
                            expected, sizeof(expected)) == 0);
    CHECK(jnet_crypto_kem_decaps(JNET_ALG_KEM_MLKEM768,
                                 sk, sizeof(sk), ct, sizeof(ct),
                                 out, &out_len) == JNET_OK);
    CHECK(out_len == sizeof(out));
    CHECK(memcmp(out, expected, sizeof(out)) == 0);
    return 0;
}

static int mldsa65_verify_kat(const char *const *pk_chunks, size_t pk_count,
                              const char *const *msg_chunks, size_t msg_count,
                              const char *const *sig_chunks, size_t sig_count)
{
    uint8_t pk[JNET_SIG_MAX_PUBLIC_KEY];
    uint8_t msg[1554];
    uint8_t sig[JNET_SIG_MAX_SIGNATURE];

    CHECK(hex_decode_chunks(pk_chunks, pk_count, pk, 1952) == 0);
    CHECK(hex_decode_chunks(msg_chunks, msg_count, msg, sizeof(msg)) == 0);
    CHECK(hex_decode_chunks(sig_chunks, sig_count, sig, 3309) == 0);
    CHECK(jnet_crypto_verify(JNET_ALG_SIG_MLDSA65, pk, 1952,
                             msg, sizeof(msg), sig, 3309) == JNET_OK);

    sig[0] ^= 0x01u;
    CHECK(jnet_crypto_verify(JNET_ALG_SIG_MLDSA65, pk, 1952,
                             msg, sizeof(msg), sig, 3309) == JNET_ERR_AUTH);
    sig[0] ^= 0x01u;

    msg[0] ^= 0x01u;
    CHECK(jnet_crypto_verify(JNET_ALG_SIG_MLDSA65, pk, 1952,
                             msg, sizeof(msg), sig, 3309) == JNET_ERR_AUTH);
    return 0;
}

int main(void)
{
    uint8_t pk[32];
    uint8_t sk[32];
    uint8_t ct[32];
    uint8_t ss1[32];
    uint8_t ss2[32];
    uint8_t plaintext[16];
    uint8_t sealed[64];
    uint8_t opened[64];
    size_t pk_len = sizeof(pk);
    size_t sk_len = sizeof(sk);
    size_t ct_len = sizeof(ct);
    size_t ss1_len = sizeof(ss1);
    size_t ss2_len = sizeof(ss2);
    size_t sealed_len = sizeof(sealed);
    size_t opened_len = sizeof(opened);
    size_t i;

    CHECK(jnet_crypto_provider_for(JNET_ALG_KEM_MLKEM768) == NULL);
    CHECK(jnet_crypto_register(&mock_provider) == JNET_OK);
    CHECK(jnet_crypto_register(&mock_provider) == JNET_ERR_EXISTS);
    CHECK(jnet_crypto_provider_for(JNET_ALG_KEM_MLKEM768) == &mock_provider);
    CHECK(jnet_crypto_provider_for(JNET_ALG_KEM_X25519) == NULL);

    CHECK(jnet_crypto_kem_keypair(JNET_ALG_KEM_MLKEM768,
                                  pk, &pk_len, sk, &sk_len) == JNET_OK);
    CHECK(pk_len == 32);
    CHECK(sk_len == 32);
    CHECK(jnet_crypto_kem_encaps(JNET_ALG_KEM_MLKEM768,
                                 pk, pk_len, ct, &ct_len,
                                 ss1, &ss1_len) == JNET_OK);
    CHECK(jnet_crypto_kem_decaps(JNET_ALG_KEM_MLKEM768,
                                 sk, sk_len, ct, ct_len,
                                 ss2, &ss2_len) == JNET_OK);
    CHECK(ss1_len == 32);
    CHECK(ss2_len == 32);
    CHECK(memcmp(ss1, ss2, 32) == 0);

    for (i = 0; i < sizeof(plaintext); ++i) {
        plaintext[i] = (uint8_t)(i + 1);
    }
    CHECK(jnet_crypto_aead_seal(JNET_ALG_AEAD_CHACHA20_POLY1305,
                                NULL, 0, NULL, 0, NULL, 0,
                                plaintext, sizeof(plaintext),
                                sealed, &sealed_len) == JNET_OK);
    CHECK(sealed_len == sizeof(plaintext) + 16);
    CHECK(jnet_crypto_aead_open(JNET_ALG_AEAD_CHACHA20_POLY1305,
                                NULL, 0, NULL, 0, NULL, 0,
                                sealed, sealed_len,
                                opened, &opened_len) == JNET_OK);
    CHECK(opened_len == sizeof(plaintext));
    CHECK(memcmp(opened, plaintext, sizeof(plaintext)) == 0);
    sealed[sealed_len - 1] ^= 0xFF;
    CHECK(jnet_crypto_aead_open(JNET_ALG_AEAD_CHACHA20_POLY1305,
                                NULL, 0, NULL, 0, NULL, 0,
                                sealed, sealed_len,
                                opened, &opened_len) == JNET_ERR_AUTH);

    CHECK(jnet_crypto_unregister(&mock_provider) == JNET_OK);
    CHECK(jnet_crypto_provider_for(JNET_ALG_KEM_MLKEM768) == NULL);
    CHECK(jnet_crypto_init() == JNET_OK);

    if (jnet_crypto_supports(JNET_ALG_KDF_ARGON2ID)) {
        /* Reference Argon2 v19 vectors (password/somesalt, no secret/AD). */
        static const uint8_t kat_m256_p1[32] = {
            0x9d, 0xfe, 0xb9, 0x10, 0xe8, 0x0b, 0xad, 0x03,
            0x11, 0xfe, 0xe2, 0x0f, 0x9c, 0x0e, 0x2b, 0x12,
            0xc1, 0x79, 0x87, 0xb4, 0xca, 0xc9, 0x0c, 0x2e,
            0xf5, 0x4d, 0x5b, 0x30, 0x21, 0xc6, 0x8b, 0xfe
        };
        static const uint8_t kat_m256_p2[32] = {
            0x6d, 0x09, 0x3c, 0x50, 0x1f, 0xd5, 0x99, 0x96,
            0x45, 0xe0, 0xea, 0x3b, 0xf6, 0x20, 0xd7, 0xb8,
            0xbe, 0x7f, 0xd2, 0xdb, 0x59, 0xc2, 0x0d, 0x9f,
            0xff, 0x95, 0x39, 0xda, 0x2b, 0xf5, 0x70, 0x37
        };
        static const uint8_t kat_m64k_p1[32] = {
            0x09, 0x31, 0x61, 0x15, 0xd5, 0xcf, 0x24, 0xed,
            0x5a, 0x15, 0xa3, 0x1a, 0x3b, 0xa3, 0x26, 0xe5,
            0xcf, 0x32, 0xed, 0xc2, 0x47, 0x02, 0x98, 0x7c,
            0x02, 0xb6, 0x56, 0x6f, 0x61, 0x91, 0x3c, 0xf7
        };

        CHECK(argon2id_kat(2, 256, 1, kat_m256_p1) == 0);
        CHECK(argon2id_kat(2, 256, 2, kat_m256_p2) == 0);
        CHECK(argon2id_kat(2, 65536, 1, kat_m64k_p1) == 0);
    } else {
        printf("skip argon2id KAT: unavailable\n");
    }

    if (jnet_crypto_supports(JNET_ALG_KEM_MLKEM768)) {
        /* FIPS 203 vectors, including ML-KEM implicit rejection. */
        CHECK(mlkem768_decaps_kat(KAT_CHUNKS(mlkem768_val_sk),
                                  KAT_CHUNKS(mlkem768_val_ct),
                                  KAT_CHUNKS(mlkem768_val_ss)) == 0);
        CHECK(mlkem768_decaps_kat(KAT_CHUNKS(mlkem768_mod_sk),
                                  KAT_CHUNKS(mlkem768_mod_ct),
                                  KAT_CHUNKS(mlkem768_mod_ss)) == 0);
    } else {
        printf("skip ml-kem-768 decaps KAT: unavailable\n");
    }

    CHECK(jnet_crypto_self_test(JNET_ALG_NONE) == JNET_ERR_UNSUPPORTED);
    CHECK(jnet_crypto_self_test(JNET_ALG_HASH_SHA256) == JNET_OK);
    if (jnet_crypto_supports(JNET_ALG_AEAD_CHACHA20_POLY1305)) {
        CHECK(jnet_crypto_self_test(JNET_ALG_AEAD_CHACHA20_POLY1305) ==
              JNET_OK);
    }
    if (jnet_crypto_supports(JNET_ALG_KEM_X25519)) {
        CHECK(jnet_crypto_self_test(JNET_ALG_KEM_X25519) == JNET_OK);
    }
    if (jnet_crypto_supports(JNET_ALG_KEM_MLKEM768)) {
        CHECK(jnet_crypto_self_test(JNET_ALG_KEM_MLKEM768) == JNET_OK);
    }
    if (jnet_crypto_supports(JNET_ALG_SIG_ED25519)) {
        CHECK(jnet_crypto_self_test(JNET_ALG_SIG_ED25519) == JNET_OK);
    }
    if (jnet_crypto_supports(JNET_ALG_SIG_MLDSA87)) {
        CHECK(jnet_crypto_self_test(JNET_ALG_SIG_MLDSA87) == JNET_OK);
    }
    if (jnet_crypto_supports(JNET_ALG_SIG_MLDSA65)) {
        CHECK(jnet_crypto_self_test(JNET_ALG_SIG_MLDSA65) == JNET_OK);

        /* NIST ACVP sigVer sample with an empty context string. */
        CHECK(mldsa65_verify_kat(KAT_CHUNKS(mldsa65_verify_pk),
                                 KAT_CHUNKS(mldsa65_verify_msg),
                                 KAT_CHUNKS(mldsa65_verify_sig)) == 0);
    } else {
        printf("skip ml-dsa-65 verify KAT: unavailable\n");
    }

    printf("crypto tests passed\n");
    return 0;
}
