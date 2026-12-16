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

static int contains_bytes(const uint8_t *hay, size_t hay_len,
                          const uint8_t *needle, size_t needle_len)
{
    size_t i;

    if (needle_len == 0 || hay_len < needle_len) {
        return 0;
    }
    for (i = 0; i + needle_len <= hay_len; ++i) {
        if (memcmp(hay + i, needle, needle_len) == 0) {
            return 1;
        }
    }
    return 0;
}

static jnet_status test_start(jnet_session *session, uint8_t *out,
                               size_t *out_len)
{
    return jnet_session_start(session, out, out_len);
}

static int establish(jnet_identity *init_id, jnet_identity *resp_id,
                     uint64_t rekey_messages, jnet_time_ms rekey_interval_ms,
                     jnet_session **out_init, jnet_session **out_resp)
{
    jnet_session_config ic = jnet_session_config_default(init_id, 1);
    jnet_session_config rc = jnet_session_config_default(resp_id, 0);
    jnet_session *init = NULL;
    jnet_session *resp = NULL;
    uint8_t hello[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t accept[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t finished[JNET_SESSION_MAX_HANDSHAKE];
    size_t hello_len = sizeof(hello);
    size_t accept_len = sizeof(accept);
    size_t finished_len = sizeof(finished);
    size_t none_len = 0;

    ic.rekey_messages = rekey_messages;
    ic.rekey_interval_ms = rekey_interval_ms;
    rc.rekey_messages = rekey_messages;
    rc.rekey_interval_ms = rekey_interval_ms;

    CHECK(jnet_session_create(&ic, &init) == JNET_OK);
    CHECK(jnet_session_create(&rc, &resp) == JNET_OK);
    CHECK(test_start(init, hello, &hello_len) == JNET_OK);
    CHECK(jnet_session_get_state(init) == JNET_SESSION_HELLO_SENT);
    CHECK(jnet_session_receive(resp, hello, hello_len,
                               accept, &accept_len) == JNET_OK);
    CHECK(jnet_session_get_state(resp) == JNET_SESSION_ACCEPT_SENT);
    CHECK(jnet_session_receive(init, accept, accept_len,
                               finished, &finished_len) == JNET_OK);
    CHECK(jnet_session_get_state(init) == JNET_SESSION_ESTABLISHED);
    CHECK(jnet_session_receive(resp, finished, finished_len,
                               NULL, &none_len) == JNET_OK);
    CHECK(jnet_session_get_state(resp) == JNET_SESSION_ESTABLISHED);
    CHECK(jnet_session_peer_id(init) != NULL);
    CHECK(jnet_session_peer_id(resp) != NULL);
    CHECK(jnet_node_id_equal(jnet_session_peer_id(init), &resp_id->id));
    CHECK(jnet_node_id_equal(jnet_session_peer_id(resp), &init_id->id));

    *out_init = init;
    *out_resp = resp;
    return 0;
}

static int test_handshake_and_data(void)
{
    jnet_identity_config cfg = jnet_identity_config_default();
    jnet_identity init_id;
    jnet_identity resp_id;
    jnet_session *init = NULL;
    jnet_session *resp = NULL;
    uint8_t frame[4096];
    uint8_t opened[4096];
    uint8_t frames[3][4096];
    size_t frame_lengths[3];
    size_t frame_len;
    size_t opened_len;
    int i;

    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&init_id, &cfg) == JNET_OK);
    CHECK(jnet_identity_generate(&resp_id, &cfg) == JNET_OK);
    CHECK(!jnet_node_id_is_zero(&init_id.id));
    CHECK(!jnet_node_id_is_zero(&resp_id.id));

    if (establish(&init_id, &resp_id, 0, 0, &init, &resp) != 0) {
        return 1;
    }

    frame_len = sizeof(frame);
    CHECK(jnet_session_send(init, (const uint8_t *)"hello responder", 15,
                            frame, &frame_len) == JNET_OK);
    /* A relay sees only ciphertext: the plaintext must not appear on the wire. */
    CHECK(!contains_bytes(frame, frame_len,
                          (const uint8_t *)"hello responder", 15));
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(resp, frame, frame_len,
                            opened, &opened_len) == JNET_OK);
    CHECK(opened_len == 15);
    CHECK(memcmp(opened, "hello responder", 15) == 0);

    frame_len = sizeof(frame);
    CHECK(jnet_session_send(resp, (const uint8_t *)"hello initiator", 15,
                            frame, &frame_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(init, frame, frame_len,
                            opened, &opened_len) == JNET_OK);
    CHECK(opened_len == 15);
    CHECK(memcmp(opened, "hello initiator", 15) == 0);

    /* Replay of the last frame must fail: counter already consumed. */
    frame_len = sizeof(frame);
    CHECK(jnet_session_send(init, (const uint8_t *)"replay me", 9,
                            frame, &frame_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(resp, frame, frame_len,
                            opened, &opened_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(resp, frame, frame_len,
                            opened, &opened_len) == JNET_ERR_PROTOCOL);

    /* Tamper with the tag: auth failure, counter is not consumed. */
    frame_len = sizeof(frame);
    CHECK(jnet_session_send(init, (const uint8_t *)"tamper", 6,
                            frame, &frame_len) == JNET_OK);
    frame[frame_len - 1] ^= 0xFF;
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(resp, frame, frame_len,
                            opened, &opened_len) == JNET_ERR_AUTH);
    frame[frame_len - 1] ^= 0xFF;
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(resp, frame, frame_len,
                            opened, &opened_len) == JNET_OK);
    CHECK(opened_len == 6);
    CHECK(memcmp(opened, "tamper", 6) == 0);

    /* Out-of-order delivery inside the replay window. */
    for (i = 0; i < 3; ++i) {
        char text[8];
        snprintf(text, sizeof(text), "msg%d", i);
        frame_lengths[i] = sizeof(frames[i]);
        CHECK(jnet_session_send(init, (const uint8_t *)text, 4,
                                frames[i], &frame_lengths[i]) == JNET_OK);
    }
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(resp, frames[2], frame_lengths[2],
                            opened, &opened_len) == JNET_OK);
    CHECK(memcmp(opened, "msg2", 4) == 0);
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(resp, frames[0], frame_lengths[0],
                            opened, &opened_len) == JNET_OK);
    CHECK(memcmp(opened, "msg0", 4) == 0);
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(resp, frames[1], frame_lengths[1],
                            opened, &opened_len) == JNET_OK);
    CHECK(memcmp(opened, "msg1", 4) == 0);
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(resp, frames[1], frame_lengths[1],
                            opened, &opened_len) == JNET_ERR_PROTOCOL);

    jnet_session_destroy(init);
    jnet_session_destroy(resp);
    jnet_identity_clear(&init_id);
    jnet_identity_clear(&resp_id);
    return 0;
}

static int test_bad_accept(void)
{
    jnet_identity_config cfg = jnet_identity_config_default();
    jnet_identity init_id;
    jnet_identity resp_id;
    jnet_session_config ic;
    jnet_session_config rc;
    jnet_session *init = NULL;
    jnet_session *resp = NULL;
    uint8_t hello[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t accept[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t finished[JNET_SESSION_MAX_HANDSHAKE];
    size_t hello_len = sizeof(hello);
    size_t accept_len = sizeof(accept);
    size_t finished_len = sizeof(finished);

    CHECK(jnet_identity_generate(&init_id, &cfg) == JNET_OK);
    CHECK(jnet_identity_generate(&resp_id, &cfg) == JNET_OK);
    ic = jnet_session_config_default(&init_id, 1);
    rc = jnet_session_config_default(&resp_id, 0);
    CHECK(jnet_session_create(&ic, &init) == JNET_OK);
    CHECK(jnet_session_create(&rc, &resp) == JNET_OK);
    CHECK(test_start(init, hello, &hello_len) == JNET_OK);
    CHECK(jnet_session_receive(resp, hello, hello_len,
                               accept, &accept_len) == JNET_OK);

    accept[accept_len - 1] ^= 0xFF; /* finished_r */
    finished_len = sizeof(finished);
    CHECK(jnet_session_receive(init, accept, accept_len,
                               finished, &finished_len) == JNET_ERR_AUTH);

    jnet_session_destroy(init);
    jnet_session_destroy(resp);
    jnet_identity_clear(&init_id);
    jnet_identity_clear(&resp_id);
    return 0;
}

static int test_suite_mismatch_and_limits(void)
{
    jnet_identity_config cfg = jnet_identity_config_default();

    if (!jnet_crypto_supports(JNET_ALG_KEM_MLKEM768)) {
        printf("skip suite mismatch test: ML-KEM-768 unavailable\n");
        return 0;
    }
    jnet_identity init_id;
    jnet_identity resp_id;
    jnet_session_config ic;
    jnet_session_config rc;
    jnet_session *init = NULL;
    jnet_session *resp = NULL;
    jnet_session *limit_init = NULL;
    uint8_t hello[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t accept[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t small[1];
    size_t hello_len;
    size_t accept_len;
    size_t small_len;
    jnet_identity blank;

    CHECK(jnet_identity_generate(&init_id, &cfg) == JNET_OK);
    CHECK(jnet_identity_generate(&resp_id, &cfg) == JNET_OK);

    ic = jnet_session_config_default(&init_id, 1);
    rc = jnet_session_config_default(&resp_id, 0);
    rc.kem_alg = JNET_ALG_KEM_MLKEM768;
    CHECK(jnet_session_create(&ic, &init) == JNET_OK);
    CHECK(jnet_session_create(&rc, &resp) == JNET_OK);

    hello_len = sizeof(hello);
    CHECK(test_start(init, hello, &hello_len) == JNET_OK);
    accept_len = sizeof(accept);
    CHECK(jnet_session_receive(resp, hello, hello_len,
                               accept, &accept_len) == JNET_ERR_PROTOCOL);

    /* Output buffer too small: required size is reported. */
    CHECK(jnet_session_create(&ic, &limit_init) == JNET_OK);
    small_len = sizeof(small);
    CHECK(test_start(limit_init, small, &small_len) == JNET_ERR_LIMIT);
    CHECK(small_len == JNET_SESSION_MAX_HANDSHAKE);

    memset(&blank, 0, sizeof(blank));
    CHECK(jnet_node_id_is_zero(&blank.id));
    jnet_identity_clear(&blank);

    jnet_session_destroy(init);
    jnet_session_destroy(resp);
    jnet_session_destroy(limit_init);
    jnet_identity_clear(&init_id);
    jnet_identity_clear(&resp_id);
    return 0;
}

static int test_ratchet(void)
{
    jnet_identity_config cfg = jnet_identity_config_default();
    jnet_identity init_id;
    jnet_identity resp_id;
    jnet_session *init = NULL;
    jnet_session *resp = NULL;
    uint8_t frame[4096];
    uint8_t old_frame[4096];
    uint8_t ratchet_init[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t ack[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t opened[4096];
    size_t frame_len;
    size_t old_len = 0;
    size_t init_len;
    size_t ack_len;
    size_t opened_len;
    size_t none_len = 0;
    int i;

    CHECK(jnet_identity_generate(&init_id, &cfg) == JNET_OK);
    CHECK(jnet_identity_generate(&resp_id, &cfg) == JNET_OK);
    if (establish(&init_id, &resp_id, 3, 0, &init, &resp) != 0) {
        return 1;
    }

    for (i = 0; i < 3; ++i) {
        char text[8];
        snprintf(text, sizeof(text), "pre%d", i);
        frame_len = sizeof(frame);
        CHECK(jnet_session_send(init, (const uint8_t *)text, 4,
                                frame, &frame_len) == JNET_OK);
        if (i == 0) {
            memcpy(old_frame, frame, frame_len);
            old_len = frame_len;
        }
        opened_len = sizeof(opened);
        CHECK(jnet_session_open(resp, frame, frame_len,
                                opened, &opened_len) == JNET_OK);
    }
    frame_len = sizeof(frame);
    CHECK(jnet_session_send(init, (const uint8_t *)"blocked", 7,
                            frame, &frame_len) == JNET_ERR_AGAIN);
    CHECK(jnet_session_needs_ratchet(init) == 1);

    init_len = sizeof(ratchet_init);
    CHECK(jnet_session_ratchet_start(init, ratchet_init, &init_len) == JNET_OK);
    ack_len = sizeof(ack);
    CHECK(jnet_session_receive(resp, ratchet_init, init_len,
                               ack, &ack_len) == JNET_OK);
    CHECK(jnet_session_receive(init, ack, ack_len,
                               NULL, &none_len) == JNET_OK);
    CHECK(jnet_session_needs_ratchet(init) == 0);

    frame_len = sizeof(frame);
    CHECK(jnet_session_send(init, (const uint8_t *)"post", 4,
                            frame, &frame_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(resp, frame, frame_len,
                            opened, &opened_len) == JNET_OK);
    CHECK(opened_len == 4);
    CHECK(memcmp(opened, "post", 4) == 0);

    /* The pre-ratchet frame belongs to the old epoch. */
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(resp, old_frame, old_len,
                            opened, &opened_len) == JNET_ERR_PROTOCOL);

    jnet_session_destroy(init);
    jnet_session_destroy(resp);
    jnet_identity_clear(&init_id);
    jnet_identity_clear(&resp_id);
    return 0;
}

static int test_responder_ratchet(void)
{
    jnet_identity_config cfg = jnet_identity_config_default();
    jnet_identity init_id;
    jnet_identity resp_id;
    jnet_session *init = NULL;
    jnet_session *resp = NULL;
    uint8_t frame[4096];
    uint8_t opened[4096];
    uint8_t ratchet_init[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t ack[JNET_SESSION_MAX_HANDSHAKE];
    size_t init_len;
    size_t ack_len;
    size_t frame_len;
    size_t opened_len;
    size_t none_len = 0;

    CHECK(jnet_identity_generate(&init_id, &cfg) == JNET_OK);
    CHECK(jnet_identity_generate(&resp_id, &cfg) == JNET_OK);
    if (establish(&init_id, &resp_id, 0, 0, &init, &resp) != 0) {
        return 1;
    }

    /* The original responder initiates the DH ratchet. */
    init_len = sizeof(ratchet_init);
    CHECK(jnet_session_ratchet_start(resp, ratchet_init, &init_len) ==
          JNET_OK);
    ack_len = sizeof(ack);
    CHECK(jnet_session_receive(init, ratchet_init, init_len,
                               ack, &ack_len) == JNET_OK);
    CHECK(jnet_session_receive(resp, ack, ack_len,
                               NULL, &none_len) == JNET_OK);

    frame_len = sizeof(frame);
    CHECK(jnet_session_send(resp, (const uint8_t *)"resp-post", 9,
                            frame, &frame_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(init, frame, frame_len,
                            opened, &opened_len) == JNET_OK);
    CHECK(opened_len == 9);
    CHECK(memcmp(opened, "resp-post", 9) == 0);

    frame_len = sizeof(frame);
    CHECK(jnet_session_send(init, (const uint8_t *)"init-post", 9,
                            frame, &frame_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(resp, frame, frame_len,
                            opened, &opened_len) == JNET_OK);
    CHECK(opened_len == 9);
    CHECK(memcmp(opened, "init-post", 9) == 0);

    jnet_session_destroy(init);
    jnet_session_destroy(resp);
    jnet_identity_clear(&init_id);
    jnet_identity_clear(&resp_id);
    return 0;
}

static int test_simultaneous_ratchet(void)
{
    jnet_identity_config cfg = jnet_identity_config_default();
    jnet_identity init_id;
    jnet_identity resp_id;
    jnet_session *init = NULL;
    jnet_session *resp = NULL;
    jnet_session *winner;
    jnet_session *loser;
    uint8_t frame[4096];
    uint8_t opened[4096];
    uint8_t init_frame[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t resp_frame[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t ack[JNET_SESSION_MAX_HANDSHAKE];
    size_t init_len = sizeof(init_frame);
    size_t resp_len = sizeof(resp_frame);
    size_t ack_len = sizeof(ack);
    size_t frame_len;
    size_t opened_len;
    size_t none_len = 0;
    int init_wins;

    CHECK(jnet_identity_generate(&init_id, &cfg) == JNET_OK);
    CHECK(jnet_identity_generate(&resp_id, &cfg) == JNET_OK);
    if (establish(&init_id, &resp_id, 0, 0, &init, &resp) != 0) {
        return 1;
    }
    CHECK(jnet_session_ratchet_start(init, init_frame, &init_len) == JNET_OK);
    CHECK(jnet_session_ratchet_start(resp, resp_frame, &resp_len) == JNET_OK);

    init_wins = memcmp(init_id.id.bytes, resp_id.id.bytes,
                       JNET_NODE_ID_SIZE) < 0;
    winner = init_wins ? init : resp;
    loser = init_wins ? resp : init;
    {
        const uint8_t *wframe = init_wins ? init_frame : resp_frame;
        size_t wlen = init_wins ? init_len : resp_len;
        const uint8_t *lframe = init_wins ? resp_frame : init_frame;
        size_t llen = init_wins ? resp_len : init_len;

        /* Winner's INIT is accepted by the loser, which drops its own. */
        CHECK(jnet_session_receive(loser, wframe, wlen,
                                   ack, &ack_len) == JNET_OK);
        /* The loser's INIT reaches the still-pending winner and is ignored. */
        {
            uint8_t reject_ack[JNET_SESSION_MAX_HANDSHAKE];
            size_t reject_len = sizeof(reject_ack);

            CHECK(jnet_session_receive(winner, lframe, llen, reject_ack,
                                       &reject_len) == JNET_ERR_PROTOCOL);
        }
        CHECK(jnet_session_receive(winner, ack, ack_len,
                                   NULL, &none_len) == JNET_OK);
    }

    frame_len = sizeof(frame);
    CHECK(jnet_session_send(winner, (const uint8_t *)"winner", 6,
                            frame, &frame_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(loser, frame, frame_len,
                            opened, &opened_len) == JNET_OK);
    CHECK(opened_len == 6);
    CHECK(memcmp(opened, "winner", 6) == 0);

    frame_len = sizeof(frame);
    CHECK(jnet_session_send(loser, (const uint8_t *)"loser", 5,
                            frame, &frame_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(winner, frame, frame_len,
                            opened, &opened_len) == JNET_OK);
    CHECK(opened_len == 5);
    CHECK(memcmp(opened, "loser", 5) == 0);

    jnet_session_destroy(init);
    jnet_session_destroy(resp);
    jnet_identity_clear(&init_id);
    jnet_identity_clear(&resp_id);
    return 0;
}

static int test_time_ratchet(void)
{
    jnet_identity_config cfg = jnet_identity_config_default();
    jnet_identity init_id;
    jnet_identity resp_id;
    jnet_session *init = NULL;
    jnet_session *resp = NULL;
    uint8_t frame[4096];
    uint8_t ratchet_init[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t ack[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t opened[4096];
    size_t frame_len;
    size_t init_len;
    size_t ack_len;
    size_t opened_len;
    size_t none_len = 0;

    CHECK(jnet_identity_generate(&init_id, &cfg) == JNET_OK);
    CHECK(jnet_identity_generate(&resp_id, &cfg) == JNET_OK);
    if (establish(&init_id, &resp_id, 0, 1000, &init, &resp) != 0) {
        return 1;
    }

    CHECK(jnet_session_tick(init, 500) == JNET_OK);
    CHECK(jnet_session_needs_ratchet(init) == 0);
    frame_len = sizeof(frame);
    CHECK(jnet_session_send(init, (const uint8_t *)"x", 1,
                            frame, &frame_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(resp, frame, frame_len,
                            opened, &opened_len) == JNET_OK);

    CHECK(jnet_session_tick(init, 1500) == JNET_OK);
    CHECK(jnet_session_needs_ratchet(init) == 1);
    frame_len = sizeof(frame);
    CHECK(jnet_session_send(init, (const uint8_t *)"y", 1,
                            frame, &frame_len) == JNET_ERR_AGAIN);

    init_len = sizeof(ratchet_init);
    CHECK(jnet_session_ratchet_start(init, ratchet_init, &init_len) == JNET_OK);
    ack_len = sizeof(ack);
    CHECK(jnet_session_receive(resp, ratchet_init, init_len,
                               ack, &ack_len) == JNET_OK);
    CHECK(jnet_session_receive(init, ack, ack_len,
                               NULL, &none_len) == JNET_OK);
    CHECK(jnet_session_needs_ratchet(init) == 0);
    frame_len = sizeof(frame);
    CHECK(jnet_session_send(init, (const uint8_t *)"z", 1,
                            frame, &frame_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(resp, frame, frame_len,
                            opened, &opened_len) == JNET_OK);

    jnet_session_destroy(init);
    jnet_session_destroy(resp);
    jnet_identity_clear(&init_id);
    jnet_identity_clear(&resp_id);
    return 0;
}

static int test_ratchet_retransmit(void)
{
    jnet_identity_config cfg = jnet_identity_config_default();
    jnet_identity init_id;
    jnet_identity resp_id;
    jnet_session *init = NULL;
    jnet_session *resp = NULL;
    uint8_t init_frame[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t retry_frame[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t ack[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t ack_retry[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t frame[4096];
    uint8_t opened[4096];
    size_t init_len = sizeof(init_frame);
    size_t retry_len = sizeof(retry_frame);
    size_t ack_len = sizeof(ack);
    size_t ack_retry_len = sizeof(ack_retry);
    size_t frame_len;
    size_t opened_len;
    size_t none_len = 0;

    CHECK(jnet_identity_generate(&init_id, &cfg) == JNET_OK);
    CHECK(jnet_identity_generate(&resp_id, &cfg) == JNET_OK);
    if (establish(&init_id, &resp_id, 0, 1000, &init, &resp) != 0) {
        return 1;
    }

    CHECK(jnet_session_tick(init, 1000) == JNET_OK);
    CHECK(jnet_session_needs_ratchet(init) == 1);
    CHECK(jnet_session_ratchet_start(init, init_frame, &init_len) == JNET_OK);
    /* Data is blocked until the responder ACK arrives. */
    frame_len = sizeof(frame);
    CHECK(jnet_session_send(init, (const uint8_t *)"x", 1,
                            frame, &frame_len) == JNET_ERR_AGAIN);

    /* Responder derives the new epoch and produces its ACK; lose it. */
    ack_len = sizeof(ack);
    CHECK(jnet_session_receive(resp, init_frame, init_len,
                               ack, &ack_len) == JNET_OK);
    CHECK(jnet_session_ratchet_retransmit(init, retry_frame,
                                          &retry_len) == JNET_ERR_AGAIN);

    /* After the retry timeout the exact same INIT frame is returned. */
    CHECK(jnet_session_tick(init, 1250) == JNET_OK);
    retry_len = sizeof(retry_frame);
    CHECK(jnet_session_ratchet_retransmit(init, retry_frame,
                                          &retry_len) == JNET_OK);
    CHECK(retry_len == init_len);
    CHECK(memcmp(retry_frame, init_frame, init_len) == 0);

    /* Duplicate INIT reaches the responder after the epoch switch: it must
     * resend the cached ACK without changing keys again. */
    ack_retry_len = sizeof(ack_retry);
    CHECK(jnet_session_receive(resp, retry_frame, retry_len,
                               ack_retry, &ack_retry_len) == JNET_OK);
    CHECK(ack_retry_len == ack_len);
    CHECK(memcmp(ack_retry, ack, ack_len) == 0);

    /* Deliver the ACK; both directions work on the new epoch. */
    CHECK(jnet_session_receive(init, ack, ack_len,
                               NULL, &none_len) == JNET_OK);
    CHECK(jnet_session_ratchet_retransmit(init, retry_frame,
                                          &retry_len) == JNET_ERR_AGAIN);
    frame_len = sizeof(frame);
    CHECK(jnet_session_send(init, (const uint8_t *)"init-new", 8,
                            frame, &frame_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(resp, frame, frame_len,
                            opened, &opened_len) == JNET_OK);
    CHECK(opened_len == 8 && memcmp(opened, "init-new", 8) == 0);
    frame_len = sizeof(frame);
    CHECK(jnet_session_send(resp, (const uint8_t *)"resp-new", 8,
                            frame, &frame_len) == JNET_OK);
    opened_len = sizeof(opened);
    CHECK(jnet_session_open(init, frame, frame_len,
                            opened, &opened_len) == JNET_OK);
    CHECK(opened_len == 8 && memcmp(opened, "resp-new", 8) == 0);

    jnet_session_destroy(init);
    jnet_session_destroy(resp);
    jnet_identity_clear(&init_id);
    jnet_identity_clear(&resp_id);
    return 0;
}

static int test_handshake_timeout(void)
{
    jnet_identity_config cfg = jnet_identity_config_default();
    jnet_identity init_id;
    jnet_session_config ic;
    jnet_session *init = NULL;
    uint8_t hello[JNET_SESSION_MAX_HANDSHAKE];
    size_t hello_len = sizeof(hello);
    jnet_time_ms t0 = 1000;

    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&init_id, &cfg) == JNET_OK);
    ic = jnet_session_config_default(&init_id, 1);
    ic.handshake_timeout_ms = 200;
    CHECK(jnet_session_create(&ic, &init) == JNET_OK);
    CHECK(test_start(init, hello, &hello_len) == JNET_OK);
    CHECK(jnet_session_get_state(init) == JNET_SESSION_HELLO_SENT);

    /* The first tick starts the timer; the deadline is inclusive. */
    CHECK(jnet_session_tick(init, t0) == JNET_OK);
    CHECK(jnet_session_tick(init, t0 + 199) == JNET_OK);
    CHECK(jnet_session_get_state(init) == JNET_SESSION_HELLO_SENT);
    CHECK(jnet_session_tick(init, t0 + 200) == JNET_ERR_TIMEOUT);
    CHECK(jnet_session_get_state(init) == JNET_SESSION_ERROR);

    jnet_session_destroy(init);
    jnet_identity_clear(&init_id);
    return 0;
}

int main(void)
{
    int failures = 0;

    failures += test_handshake_and_data();
    failures += test_handshake_timeout();
    failures += test_bad_accept();
    failures += test_suite_mismatch_and_limits();
    failures += test_ratchet();
    failures += test_responder_ratchet();
    failures += test_simultaneous_ratchet();
    failures += test_ratchet_retransmit();
    failures += test_time_ratchet();

    if (failures == 0) {
        printf("session tests passed\n");
        return 0;
    }
    fprintf(stderr, "%d session test(s) failed\n", failures);
    return 1;
}
