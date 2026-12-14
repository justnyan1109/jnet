#include <jnet/jnet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

static int establish_cfg(jnet_link_config ic, jnet_link_config rc,
                         jnet_identity *init_id, jnet_identity *resp_id,
                         jnet_link **out_init, jnet_link **out_resp)
{
    jnet_link *init = NULL;
    jnet_link *resp = NULL;
    uint8_t hello[JNET_LINK_MAX_HANDSHAKE];
    uint8_t accept[JNET_LINK_MAX_HANDSHAKE];
    uint8_t finished[JNET_LINK_MAX_HANDSHAKE];
    size_t hello_len = sizeof(hello);
    size_t accept_len = sizeof(accept);
    size_t finished_len = sizeof(finished);
    size_t none_len = 0;

    CHECK(jnet_link_create(&ic, &init) == JNET_OK);
    CHECK(jnet_link_create(&rc, &resp) == JNET_OK);
    CHECK(jnet_link_start(init, hello, &hello_len) == JNET_OK);
    CHECK(jnet_link_get_state(init) == JNET_LINK_HELLO_SENT);
    CHECK(jnet_link_receive(resp, hello, hello_len, accept, &accept_len) == JNET_OK);
    CHECK(jnet_link_get_state(resp) == JNET_LINK_ACCEPT_SENT);
    CHECK(jnet_link_receive(init, accept, accept_len, finished, &finished_len) == JNET_OK);
    CHECK(jnet_link_get_state(init) == JNET_LINK_ESTABLISHED);
    CHECK(jnet_link_receive(resp, finished, finished_len, NULL, &none_len) == JNET_OK);
    CHECK(jnet_link_get_state(resp) == JNET_LINK_ESTABLISHED);
    CHECK(jnet_link_peer_id(init) != NULL);
    CHECK(jnet_link_peer_id(resp) != NULL);
    CHECK(jnet_node_id_equal(jnet_link_peer_id(init), &resp_id->id));
    CHECK(jnet_node_id_equal(jnet_link_peer_id(resp), &init_id->id));
    *out_init = init;
    *out_resp = resp;
    return 0;
}

static int establish(jnet_identity *init_id, jnet_identity *resp_id,
                     jnet_link **out_init, jnet_link **out_resp)
{
    jnet_link_config ic = jnet_link_config_default(init_id, 1);
    jnet_link_config rc = jnet_link_config_default(resp_id, 0);

    return establish_cfg(ic, rc, init_id, resp_id, out_init, out_resp);
}

static int test_link(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity init_id;
    jnet_identity resp_id;
    jnet_link *init = NULL;
    jnet_link *resp = NULL;
    uint8_t frame[4096];
    uint8_t opened[4096];
    size_t frame_len;
    size_t opened_len;

    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&init_id, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&resp_id, &idcfg) == JNET_OK);
    {
        const char *mode = getenv("JNET_CRYPTO");

        if (mode == NULL || strcmp(mode, "classic") != 0) {
            jnet_link_config defaults = jnet_link_config_default(&init_id, 1);

#ifdef JNET_MCU
            CHECK(defaults.kem_alg == JNET_ALG_KEM_X25519);
#else
            CHECK(defaults.kem_alg ==
                      JNET_ALG_KEM_HYBRID_X25519_MLKEM768 ||
                  defaults.kem_alg ==
                      JNET_ALG_KEM_X25519_MLKEM768_COMPOSED);
#endif
        }
    }
    if (establish(&init_id, &resp_id, &init, &resp) != 0) {
        return 1;
    }

    frame_len = sizeof(frame);
    CHECK(jnet_link_send(init, (const uint8_t *)"link hello", 10,
                         frame, &frame_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_link_open(resp, frame, frame_len, opened, &opened_len) == JNET_OK);
    CHECK(opened_len == 10);
    CHECK(memcmp(opened, "link hello", 10) == 0);

    frame_len = sizeof(frame);
    CHECK(jnet_link_send(resp, (const uint8_t *)"link reply", 10,
                         frame, &frame_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_link_open(init, frame, frame_len, opened, &opened_len) == JNET_OK);
    CHECK(opened_len == 10);
    CHECK(memcmp(opened, "link reply", 10) == 0);

    /* UDP ACK tag is keyed to the link direction. */
    {
        uint8_t ack[28];
        uint8_t tag[8];

        memset(ack, 0x5A, sizeof(ack));
        CHECK(jnet_link_ack_tag(init, ack, sizeof(ack), tag) == JNET_OK);
        CHECK(jnet_link_ack_verify(resp, ack, sizeof(ack), tag) == 1);
        tag[0] ^= 0x01;
        CHECK(jnet_link_ack_verify(resp, ack, sizeof(ack), tag) == 0);
    }

    /* Replay. */
    frame_len = sizeof(frame);
    CHECK(jnet_link_send(init, (const uint8_t *)"replay", 6,
                         frame, &frame_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_link_open(resp, frame, frame_len, opened, &opened_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_link_open(resp, frame, frame_len, opened, &opened_len) == JNET_ERR_PROTOCOL);

    /* Tamper. */
    frame_len = sizeof(frame);
    CHECK(jnet_link_send(init, (const uint8_t *)"tamper", 6,
                         frame, &frame_len) == JNET_OK);
    frame[frame_len - 1] ^= 0xFF;
    opened_len = sizeof(opened);
    CHECK(jnet_link_open(resp, frame, frame_len, opened, &opened_len) == JNET_ERR_AUTH);
    frame[frame_len - 1] ^= 0xFF;
    opened_len = sizeof(opened);
    CHECK(jnet_link_open(resp, frame, frame_len, opened, &opened_len) == JNET_OK);

    jnet_link_destroy(init);
    jnet_link_destroy(resp);
    jnet_identity_clear(&init_id);
    jnet_identity_clear(&resp_id);
    return 0;
}

static int test_payload_negotiation(jnet_identity *init_id,
                                    jnet_identity *resp_id)
{
    jnet_link_config ic = jnet_link_config_default(init_id, 1);
    jnet_link_config rc = jnet_link_config_default(resp_id, 0);
    const size_t cap = 2048;
    jnet_link *init = NULL;
    jnet_link *resp = NULL;
    uint8_t frame[JNET_LINK_MAX_FRAME];
    uint8_t opened[JNET_LINK_MAX_FRAME];
    uint8_t payload[2048];
    size_t frame_len;
    size_t opened_len;

    ic.max_payload = cap;
    if (establish_cfg(ic, rc, init_id, resp_id, &init, &resp) != 0) {
        return 1;
    }
    /* The initiator capped itself, so both directions settle on 2048. */
    CHECK(jnet_link_max_send(init) == cap);
    CHECK(jnet_link_max_send(resp) == cap);

    memset(payload, 0x42, sizeof(payload));
    frame_len = sizeof(frame);
    CHECK(jnet_link_send(init, payload, cap, frame, &frame_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_link_open(resp, frame, frame_len, opened, &opened_len) == JNET_OK);
    CHECK(opened_len == cap);

    frame_len = sizeof(frame);
    CHECK(jnet_link_send(init, payload, cap + 1u, frame, &frame_len) ==
          JNET_ERR_INVALID);

    jnet_link_destroy(init);
    jnet_link_destroy(resp);
    return 0;
}

int main(void)
{
    int failures = 0;
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity init_id;
    jnet_identity resp_id;

    failures += test_link();
    if (jnet_identity_generate(&init_id, &idcfg) == JNET_OK &&
        jnet_identity_generate(&resp_id, &idcfg) == JNET_OK) {
        failures += test_payload_negotiation(&init_id, &resp_id);
    } else {
        failures += 1;
    }
    jnet_identity_clear(&init_id);
    jnet_identity_clear(&resp_id);

    if (failures == 0) {
        printf("link tests passed\n");
        return 0;
    }
    fprintf(stderr, "%d link test(s) failed\n", failures);
    return 1;
}
