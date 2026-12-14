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
    jnet_identity_config idcfg = jnet_identity_config_classic();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_link_config ca;
    jnet_link_config cb;
    jnet_link *a = NULL;
    jnet_link *b = NULL;
    uint8_t hello[JNET_LINK_MAX_HANDSHAKE];
    uint8_t accept[JNET_LINK_MAX_HANDSHAKE];
    uint8_t finished[JNET_LINK_MAX_HANDSHAKE];
    size_t hello_len = sizeof(hello);
    size_t accept_len = sizeof(accept);
    size_t finished_len = sizeof(finished);
    size_t none_len = 0;
    uint8_t frame[JNET_LINK_MAX_FRAME];
    uint8_t opened[JNET_LINK_MAX_FRAME];
    size_t frame_len = sizeof(frame);
    size_t opened_len = sizeof(opened);

    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_crypto_supports(JNET_ALG_KEM_X25519));
    CHECK(jnet_crypto_supports(JNET_ALG_SIG_ED25519));
    CHECK(jnet_crypto_supports(JNET_ALG_AEAD_CHACHA20_POLY1305));
    CHECK(jnet_crypto_supports(JNET_ALG_HASH_SHA256));
    CHECK(jnet_crypto_supports(JNET_ALG_KDF_HKDF_SHA256));
    CHECK(jnet_identity_generate(&id_a, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&id_b, &idcfg) == JNET_OK);

    ca = jnet_link_config_classic(&id_a, 1);
    cb = jnet_link_config_classic(&id_b, 0);
    CHECK(jnet_link_create(&ca, &a) == JNET_OK);
    CHECK(jnet_link_create(&cb, &b) == JNET_OK);
    {
        uint8_t pk[2048];
        uint8_t sk[4096];
        size_t pk_len = sizeof(pk);
        size_t sk_len = sizeof(sk);
        jnet_status ks = jnet_crypto_kem_keypair(
            JNET_ALG_KEM_X25519, pk, &pk_len, sk, &sk_len);
        jnet_status st = jnet_link_start(a, hello, &hello_len);

        if (st != JNET_OK) {
            fprintf(stderr,
                    "provider=%s kem_kp=%d pk=%zu sk=%zu link_start=%d\n",
                    jnet_crypto_provider_for(JNET_ALG_KEM_X25519) != NULL
                        ? jnet_crypto_provider_for(JNET_ALG_KEM_X25519)->name
                        : "none",
                    (int)ks, pk_len, sk_len, (int)st);
        }
        CHECK(st == JNET_OK);
    }
    CHECK(jnet_link_receive(b, hello, hello_len, accept, &accept_len) ==
          JNET_OK);
    CHECK(jnet_link_receive(a, accept, accept_len, finished, &finished_len) ==
          JNET_OK);
    CHECK(jnet_link_receive(b, finished, finished_len, NULL, &none_len) ==
          JNET_OK);
    CHECK(jnet_link_get_state(a) == JNET_LINK_ESTABLISHED);
    CHECK(jnet_link_get_state(b) == JNET_LINK_ESTABLISHED);

    CHECK(jnet_link_send(a, (const uint8_t *)"mbedtls", 7u, frame,
                         &frame_len) == JNET_OK);
    CHECK(jnet_link_open(b, frame, frame_len, opened, &opened_len) == JNET_OK);
    CHECK(opened_len == 7u && memcmp(opened, "mbedtls", 7u) == 0);

    jnet_link_destroy(b);
    jnet_link_destroy(a);
    jnet_identity_clear(&id_b);
    jnet_identity_clear(&id_a);
    printf("mbedtls provider ok\n");
    return 0;
}
