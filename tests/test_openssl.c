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

static int test_kem(jnet_alg alg, size_t want_pk, size_t want_sk,
                    size_t want_ct, size_t want_ss)
{
    uint8_t pk[JNET_KEM_MAX_PUBLIC_KEY];
    uint8_t sk[JNET_KEM_MAX_SECRET_KEY];
    uint8_t ct[JNET_KEM_MAX_CIPHERTEXT];
    uint8_t ss1[JNET_KEM_MAX_SHARED_SECRET];
    uint8_t ss2[JNET_KEM_MAX_SHARED_SECRET];
    size_t pk_len = sizeof(pk);
    size_t sk_len = sizeof(sk);
    size_t ct_len = sizeof(ct);
    size_t ss1_len = sizeof(ss1);
    size_t ss2_len = sizeof(ss2);
    jnet_status status;

    status = jnet_crypto_kem_keypair(alg, pk, &pk_len, sk, &sk_len);
    if (status == JNET_ERR_UNSUPPORTED) {
        printf("skip unsupported alg 0x%04x\n", (unsigned)alg);
        return 0;
    }
    CHECK(status == JNET_OK);
    CHECK(pk_len == want_pk);
    CHECK(sk_len == want_sk);

    status = jnet_crypto_kem_encaps(alg, pk, pk_len, ct, &ct_len,
                                    ss1, &ss1_len);
    CHECK(status == JNET_OK);
    CHECK(ct_len == want_ct);
    CHECK(ss1_len == want_ss);

    status = jnet_crypto_kem_decaps(alg, sk, sk_len, ct, ct_len,
                                    ss2, &ss2_len);
    CHECK(status == JNET_OK);
    CHECK(ss2_len == ss1_len);
    CHECK(memcmp(ss1, ss2, ss1_len) == 0);

    return 0;
}

static int test_sig(jnet_alg alg, size_t want_pk, size_t want_sk,
                    size_t want_sig)
{
    const uint8_t message[] = "hello jnet";
    uint8_t pk[JNET_SIG_MAX_PUBLIC_KEY];
    uint8_t sk[JNET_SIG_MAX_SECRET_KEY];
    uint8_t sig[JNET_SIG_MAX_SIGNATURE];
    size_t pk_len = sizeof(pk);
    size_t sk_len = sizeof(sk);
    size_t sig_len = sizeof(sig);
    jnet_status status;

    status = jnet_crypto_sig_keypair(alg, pk, &pk_len, sk, &sk_len);
    if (status == JNET_ERR_UNSUPPORTED) {
        printf("skip unsupported alg 0x%04x\n", (unsigned)alg);
        return 0;
    }
    CHECK(status == JNET_OK);
    CHECK(pk_len == want_pk);
    CHECK(sk_len == want_sk);

    status = jnet_crypto_sign(alg, sk, sk_len, message, sizeof(message) - 1,
                              sig, &sig_len);
    CHECK(status == JNET_OK);
    CHECK(sig_len == want_sig);
    CHECK(jnet_crypto_verify(alg, pk, pk_len, message, sizeof(message) - 1,
                             sig, sig_len) == JNET_OK);

    sig[0] ^= 0xFF;
    CHECK(jnet_crypto_verify(alg, pk, pk_len, message, sizeof(message) - 1,
                             sig, sig_len) == JNET_ERR_AUTH);
    return 0;
}

static int test_aead(jnet_alg alg)
{
    static const uint8_t key[JNET_AEAD_MAX_KEY] = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
    };
    static const uint8_t nonce[JNET_AEAD_MAX_NONCE] = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11
    };
    static const uint8_t aad[] = "header";
    static const uint8_t plaintext[] = "secret payload";
    uint8_t ciphertext[128];
    uint8_t opened[128];
    size_t ciphertext_len = sizeof(ciphertext);
    size_t opened_len = sizeof(opened);
    jnet_status status;

    status = jnet_crypto_aead_seal(alg, key, sizeof(key),
                                   nonce, sizeof(nonce),
                                   aad, sizeof(aad) - 1,
                                   plaintext, sizeof(plaintext) - 1,
                                   ciphertext, &ciphertext_len);
    CHECK(status == JNET_OK);
    CHECK(ciphertext_len == sizeof(plaintext) - 1 + JNET_AEAD_MAX_TAG);

    status = jnet_crypto_aead_open(alg, key, sizeof(key),
                                   nonce, sizeof(nonce),
                                   aad, sizeof(aad) - 1,
                                   ciphertext, ciphertext_len,
                                   opened, &opened_len);
    CHECK(status == JNET_OK);
    CHECK(opened_len == sizeof(plaintext) - 1);
    CHECK(memcmp(opened, plaintext, opened_len) == 0);

    ciphertext[ciphertext_len - 1] ^= 0xFF;
    opened_len = sizeof(opened);
    CHECK(jnet_crypto_aead_open(alg, key, sizeof(key),
                                nonce, sizeof(nonce),
                                aad, sizeof(aad) - 1,
                                ciphertext, ciphertext_len,
                                opened, &opened_len) == JNET_ERR_AUTH);
    return 0;
}

static int test_hash(void)
{
    static const uint8_t expected_sha256[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    static const uint8_t expected_sha512[64] = {
        0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba,
        0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
        0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2,
        0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
        0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8,
        0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
        0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e,
        0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f
    };
    static const uint8_t expected_sha3_256[32] = {
        0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2,
        0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90, 0xbd,
        0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b,
        0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32
    };
    uint8_t digest[JNET_HASH_MAX_DIGEST];
    size_t digest_len;

    digest_len = sizeof(digest);
    CHECK(jnet_crypto_hash(JNET_ALG_HASH_SHA256,
                           (const uint8_t *)"abc", 3,
                           digest, &digest_len) == JNET_OK);
    CHECK(digest_len == 32);
    CHECK(memcmp(digest, expected_sha256, 32) == 0);

    digest_len = sizeof(digest);
    CHECK(jnet_crypto_hash(JNET_ALG_HASH_SHA512,
                           (const uint8_t *)"abc", 3,
                           digest, &digest_len) == JNET_OK);
    CHECK(digest_len == 64);
    CHECK(memcmp(digest, expected_sha512, 64) == 0);

    digest_len = sizeof(digest);
    CHECK(jnet_crypto_hash(JNET_ALG_HASH_SHA3_256,
                           (const uint8_t *)"abc", 3,
                           digest, &digest_len) == JNET_OK);
    CHECK(digest_len == 32);
    CHECK(memcmp(digest, expected_sha3_256, 32) == 0);
    return 0;
}

static int test_chacha_rfc8439(void)
{
    static const uint8_t key[32] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
    };
    static const uint8_t nonce[12] = {
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43,
        0x44, 0x45, 0x46, 0x47
    };
    static const uint8_t aad[12] = {
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3,
        0xc4, 0xc5, 0xc6, 0xc7
    };
    static const uint8_t plaintext[] =
        "Ladies and Gentlemen of the class of '99: If I could offer you "
        "only one tip for the future, sunscreen would be it.";
    static const uint8_t expected[] = {
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb,
        0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
        0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe,
        0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
        0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12,
        0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
        0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29,
        0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
        0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c,
        0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
        0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94,
        0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
        0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d,
        0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
        0x61, 0x16,
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
        0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91
    };
    uint8_t ciphertext[256];
    size_t ciphertext_len = sizeof(ciphertext);

    CHECK(jnet_crypto_aead_seal(JNET_ALG_AEAD_CHACHA20_POLY1305,
                                key, sizeof(key), nonce, sizeof(nonce),
                                aad, sizeof(aad),
                                plaintext, sizeof(plaintext) - 1,
                                ciphertext, &ciphertext_len) == JNET_OK);
    CHECK(ciphertext_len == sizeof(expected));
    CHECK(memcmp(ciphertext, expected, sizeof(expected)) == 0);
    return 0;
}

static int test_aes256_gcm_kat(void)
{
    static const uint8_t key[32] = { 0 };
    static const uint8_t nonce[12] = { 0 };
    static const uint8_t plaintext[16] = { 0 };
    static const uint8_t expected[16] = {
        0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e,
        0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18
    };
    static const uint8_t expected_tag[16] = {
        0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0,
        0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19
    };
    uint8_t ciphertext[64];
    size_t ciphertext_len = sizeof(ciphertext);

    CHECK(jnet_crypto_aead_seal(JNET_ALG_AEAD_AES256_GCM,
                                key, sizeof(key), nonce, sizeof(nonce),
                                NULL, 0, plaintext, sizeof(plaintext),
                                ciphertext, &ciphertext_len) == JNET_OK);
    CHECK(ciphertext_len == sizeof(plaintext) + JNET_AEAD_MAX_TAG);
    CHECK(memcmp(ciphertext, expected, sizeof(expected)) == 0);
    CHECK(memcmp(ciphertext + sizeof(plaintext), expected_tag,
                 sizeof(expected_tag)) == 0);
    return 0;
}

static int test_secure_zero(void)
{
    uint8_t buffer[32];
    size_t i;

    memset(buffer, 0xAA, sizeof(buffer));
    jnet_secure_zero(buffer, sizeof(buffer));
    for (i = 0; i < sizeof(buffer); ++i) {
        CHECK(buffer[i] == 0);
    }
    jnet_secure_zero(NULL, 0);
    return 0;
}

static int test_hkdf(void)
{
    static const uint8_t expected[42] = {
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
        0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
        0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c,
        0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
        0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18,
        0x58, 0x65
    };
    uint8_t ikm[22];
    static const uint8_t salt[13] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c
    };
    static const uint8_t info[10] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9
    };
    uint8_t out[42];
    size_t out_len = sizeof(out);

    memset(ikm, 0x0b, sizeof(ikm));
    CHECK(jnet_crypto_hkdf(JNET_ALG_KDF_HKDF_SHA256,
                           salt, sizeof(salt), ikm, sizeof(ikm),
                           info, sizeof(info), out, &out_len) == JNET_OK);
    CHECK(out_len == sizeof(expected));
    CHECK(memcmp(out, expected, sizeof(expected)) == 0);
    return 0;
}

static int test_rng(void)
{
    uint8_t random[32];
    size_t i;
    int nonzero = 0;

    memset(random, 0, sizeof(random));
    CHECK(jnet_crypto_random(random, sizeof(random)) == JNET_OK);
    for (i = 0; i < sizeof(random); ++i) {
        if (random[i] != 0) {
            nonzero = 1;
        }
    }
    CHECK(nonzero);
    return 0;
}

int main(void)
{
    int failures = 0;

    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_crypto_provider_for(JNET_ALG_KEM_X25519) != NULL);
    CHECK(jnet_crypto_provider_for(JNET_ALG_SIG_ED25519) != NULL);

    failures += test_kem(JNET_ALG_KEM_X25519, 32, 32, 32, 32);
    failures += test_kem(JNET_ALG_KEM_MLKEM768, 1184, 2400, 1088, 32);
    failures += test_kem(JNET_ALG_KEM_HYBRID_X25519_MLKEM768,
                         1216, 2432, 1120, 64);
    failures += test_sig(JNET_ALG_SIG_ED25519, 32, 32, 64);
    failures += test_sig(JNET_ALG_SIG_MLDSA65, 1952, 4032, 3309);
    failures += test_aead(JNET_ALG_AEAD_CHACHA20_POLY1305);
    failures += test_aead(JNET_ALG_AEAD_AES256_GCM);
    failures += test_chacha_rfc8439();
    failures += test_aes256_gcm_kat();
    failures += test_hash();
    failures += test_hkdf();
    failures += test_rng();
    failures += test_secure_zero();

    if (failures == 0) {
        printf("openssl backend tests passed\n");
        return 0;
    }
    fprintf(stderr, "%d openssl test(s) failed\n", failures);
    return 1;
}
