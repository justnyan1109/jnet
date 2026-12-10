#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

int main(void)
{
    uint8_t pk[JNET_KEM_MAX_PUBLIC_KEY];
    uint8_t sk[JNET_KEM_MAX_SECRET_KEY];
    uint8_t ct[JNET_KEM_MAX_CIPHERTEXT];
    uint8_t ss[JNET_KEM_MAX_SHARED_SECRET];
    uint8_t tiny_pk[1];
    uint8_t tiny_sk[1];
    uint8_t tiny_ct[1];
    uint8_t sig[JNET_SIG_MAX_SIGNATURE];
    uint8_t tiny_sig[1];
    uint8_t ciphertext[128];
    uint8_t tiny_ciphertext[1];
    uint8_t digest[JNET_HASH_MAX_DIGEST];
    uint8_t tiny_digest[1];
    size_t pk_len = sizeof(pk);
    size_t sk_len = sizeof(sk);
    size_t ct_len = sizeof(ct);
    size_t ss_len = sizeof(ss);
    size_t sig_len;
    size_t ciphertext_len;
    size_t digest_len;
    size_t tiny_len;

    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK); /* idempotent */

    if (!jnet_crypto_supports(JNET_ALG_KEM_MLKEM768)) {
        printf("crypto error tests skipped: ML-KEM-768 unavailable\n");
        return 0;
    }

    CHECK(jnet_crypto_kem_keypair((jnet_alg)0x7FFF,
                                  pk, &pk_len, sk, &sk_len) == JNET_ERR_UNSUPPORTED);
    CHECK(jnet_crypto_kem_keypair(JNET_ALG_KEM_MLKEM768,
                                  NULL, &pk_len, sk, &sk_len) == JNET_ERR_INVALID);

    CHECK(jnet_crypto_kem_keypair(JNET_ALG_KEM_MLKEM768,
                                  pk, &pk_len, sk, &sk_len) == JNET_OK);
    tiny_len = sizeof(tiny_pk);
    sk_len = sizeof(tiny_sk);
    CHECK(jnet_crypto_kem_keypair(JNET_ALG_KEM_MLKEM768,
                                  tiny_pk, &tiny_len,
                                  tiny_sk, &sk_len) == JNET_ERR_LIMIT);
    CHECK(tiny_len == 1184);
    CHECK(sk_len == 2400);

    ct_len = sizeof(ct);
    ss_len = sizeof(ss);
    CHECK(jnet_crypto_kem_encaps(JNET_ALG_KEM_MLKEM768,
                                 pk, 1184, ct, &ct_len,
                                 ss, &ss_len) == JNET_OK);
    tiny_len = sizeof(tiny_ct);
    ss_len = sizeof(ss);
    CHECK(jnet_crypto_kem_encaps(JNET_ALG_KEM_MLKEM768,
                                 pk, 1184, tiny_ct, &tiny_len,
                                 ss, &ss_len) == JNET_ERR_LIMIT);
    CHECK(tiny_len == 1088);

    sig_len = sizeof(sig);
    CHECK(jnet_crypto_sig_keypair(JNET_ALG_SIG_ED25519,
                                  pk, &pk_len, sk, &sk_len) == JNET_OK);
    CHECK(jnet_crypto_sign(JNET_ALG_SIG_ED25519,
                           sk, 32, (const uint8_t *)"x", 1,
                           sig, &sig_len) == JNET_OK);
    tiny_len = sizeof(tiny_sig);
    CHECK(jnet_crypto_sign(JNET_ALG_SIG_ED25519,
                           sk, 32, (const uint8_t *)"x", 1,
                           tiny_sig, &tiny_len) == JNET_ERR_LIMIT);
    CHECK(tiny_len == 64);

    ciphertext_len = sizeof(ciphertext);
    CHECK(jnet_crypto_aead_seal(JNET_ALG_AEAD_CHACHA20_POLY1305,
                                (const uint8_t *)"0123456789abcdef0123456789abcdef", 32,
                                (const uint8_t *)"0123456789ab", 12,
                                NULL, 0, (const uint8_t *)"hello", 5,
                                ciphertext, &ciphertext_len) == JNET_OK);
    tiny_len = sizeof(tiny_ciphertext);
    CHECK(jnet_crypto_aead_seal(JNET_ALG_AEAD_CHACHA20_POLY1305,
                                (const uint8_t *)"0123456789abcdef0123456789abcdef", 32,
                                (const uint8_t *)"0123456789ab", 12,
                                NULL, 0, (const uint8_t *)"hello", 5,
                                tiny_ciphertext, &tiny_len) == JNET_ERR_LIMIT);
    CHECK(tiny_len == 5 + JNET_AEAD_MAX_TAG);

    digest_len = sizeof(digest);
    CHECK(jnet_crypto_hash(JNET_ALG_HASH_SHA256,
                           (const uint8_t *)"x", 1,
                           digest, &digest_len) == JNET_OK);
    tiny_len = sizeof(tiny_digest);
    CHECK(jnet_crypto_hash(JNET_ALG_HASH_SHA256,
                           (const uint8_t *)"x", 1,
                           tiny_digest, &tiny_len) == JNET_ERR_LIMIT);
    CHECK(tiny_len == 32);

    printf("crypto error tests passed\n");
    return 0;
}
