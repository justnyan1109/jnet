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

static int establish(const jnet_identity *init_id,
                     const jnet_identity *resp_id, jnet_alg kem_alg,
                     jnet_link **out_init, jnet_link **out_resp)
{
    jnet_link_config ic = jnet_link_config_classic(init_id, 1);
    jnet_link_config rc = jnet_link_config_classic(resp_id, 0);
    jnet_link *init = NULL;
    jnet_link *resp = NULL;
    uint8_t hello[JNET_LINK_MAX_HANDSHAKE];
    uint8_t accept[JNET_LINK_MAX_HANDSHAKE];
    uint8_t finished[JNET_LINK_MAX_HANDSHAKE];
    size_t hello_len = sizeof(hello);
    size_t accept_len = sizeof(accept);
    size_t finished_len = sizeof(finished);
    size_t none_len = 0;

    ic.kem_alg = kem_alg;
    rc.kem_alg = kem_alg;
    CHECK(jnet_link_create(&ic, &init) == JNET_OK);
    CHECK(jnet_link_create(&rc, &resp) == JNET_OK);
    CHECK(jnet_link_start(init, hello, &hello_len) == JNET_OK);
    CHECK(jnet_link_receive(resp, hello, hello_len, accept, &accept_len) ==
          JNET_OK);
    CHECK(jnet_link_receive(init, accept, accept_len, finished,
                            &finished_len) == JNET_OK);
    CHECK(jnet_link_receive(resp, finished, finished_len, NULL, &none_len) ==
          JNET_OK);
    CHECK(jnet_link_get_state(init) == JNET_LINK_ESTABLISHED);
    CHECK(jnet_link_get_state(resp) == JNET_LINK_ESTABLISHED);
    *out_init = init;
    *out_resp = resp;
    return 0;
}

static int link_roundtrip(jnet_alg kem_alg, const char *label)
{
    jnet_identity_config idcfg = jnet_identity_config_classic();
    jnet_identity init_id;
    jnet_identity resp_id;
    jnet_link *init = NULL;
    jnet_link *resp = NULL;
    uint8_t frame[JNET_LINK_MAX_FRAME];
    uint8_t opened[JNET_LINK_MAX_FRAME];
    size_t frame_len;
    size_t opened_len;

    if (!jnet_crypto_supports(kem_alg)) {
        printf("skip %s: algorithm unavailable\n", label);
        return 0;
    }
    CHECK(jnet_identity_generate(&init_id, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&resp_id, &idcfg) == JNET_OK);
    CHECK(establish(&init_id, &resp_id, kem_alg, &init, &resp) == 0);

    frame_len = sizeof(frame);
    CHECK(jnet_link_send(init, (const uint8_t *)"classic hello", 13,
                         frame, &frame_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_link_open(resp, frame, frame_len, opened, &opened_len) ==
          JNET_OK);
    CHECK(opened_len == 13);
    CHECK(memcmp(opened, "classic hello", 13) == 0);

    jnet_link_destroy(init);
    jnet_link_destroy(resp);
    jnet_identity_clear(&init_id);
    jnet_identity_clear(&resp_id);
    printf("ok %s link handshake and data\n", label);
    return 0;
}

static int composed_kem_roundtrip(void)
{
    uint8_t pk[JNET_KEM_MAX_PUBLIC_KEY];
    uint8_t sk[JNET_KEM_MAX_SECRET_KEY];
    uint8_t ct[JNET_KEM_MAX_CIPHERTEXT];
    uint8_t ss1[64];
    uint8_t ss2[64];
    size_t pk_len = sizeof(pk);
    size_t sk_len = sizeof(sk);
    size_t ct_len = sizeof(ct);
    size_t ss1_len = sizeof(ss1);
    size_t ss2_len = sizeof(ss2);

    if (!jnet_crypto_supports(JNET_ALG_KEM_X25519_MLKEM768_COMPOSED)) {
        printf("skip composed hybrid: components unavailable\n");
        return 0;
    }
    CHECK(jnet_crypto_kem_keypair(JNET_ALG_KEM_X25519_MLKEM768_COMPOSED,
                                  pk, &pk_len, sk, &sk_len) == JNET_OK);
    CHECK(jnet_crypto_kem_encaps(JNET_ALG_KEM_X25519_MLKEM768_COMPOSED,
                                 pk, pk_len, ct, &ct_len,
                                 ss1, &ss1_len) == JNET_OK);
    CHECK(jnet_crypto_kem_decaps(JNET_ALG_KEM_X25519_MLKEM768_COMPOSED,
                                 sk, sk_len, ct, ct_len,
                                 ss2, &ss2_len) == JNET_OK);
    CHECK(ss1_len == 32 && ss2_len == 32);
    CHECK(memcmp(ss1, ss2, 32) == 0);
    {
        uint8_t small[8];
        size_t small_len = sizeof(small);

        CHECK(jnet_crypto_kem_decaps(JNET_ALG_KEM_X25519_MLKEM768_COMPOSED,
                                     sk, sk_len, ct, ct_len,
                                     small, &small_len) == JNET_ERR_LIMIT);
        CHECK(small_len == 32);
    }
    jnet_secure_zero(sk, sizeof(sk));
    printf("ok composed hybrid (%zu/%zu/%zu)\n", pk_len, sk_len, ct_len);
    return 0;
}

int main(void)
{
    int failures = 0;

    CHECK(jnet_crypto_init() == JNET_OK);

    failures += link_roundtrip(JNET_ALG_KEM_X25519, "classic");
    failures += composed_kem_roundtrip();
    failures += link_roundtrip(JNET_ALG_KEM_X25519_MLKEM768_COMPOSED,
                               "composed hybrid");

    if (failures == 0) {
        printf("compose tests passed\n");
        return 0;
    }
    return 1;
}
