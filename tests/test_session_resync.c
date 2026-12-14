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

#define FRAME_MAX 512u

static int establish(jnet_identity *init_id, jnet_identity *resp_id,
                     jnet_session **out_init, jnet_session **out_resp)
{
    jnet_session_config ic = jnet_session_config_default(init_id, 1);
    jnet_session_config rc = jnet_session_config_default(resp_id, 0);
    jnet_session *init = NULL;
    jnet_session *resp = NULL;
    static uint8_t hello[JNET_SESSION_MAX_HANDSHAKE];
    static uint8_t accept[JNET_SESSION_MAX_HANDSHAKE];
    static uint8_t finished[JNET_SESSION_MAX_HANDSHAKE];
    size_t hello_len = sizeof(hello);
    size_t accept_len = sizeof(accept);
    size_t finished_len = sizeof(finished);
    size_t none_len = 0;

    /* Keep the send chain stable while the test creates counter gaps. */
    ic.rekey_messages = 0;
    ic.rekey_interval_ms = 0;
    rc.rekey_messages = 0;
    rc.rekey_interval_ms = 0;

    CHECK(jnet_session_create(&ic, &init) == JNET_OK);
    CHECK(jnet_session_create(&rc, &resp) == JNET_OK);
    CHECK(jnet_session_start(init, hello, &hello_len) == JNET_OK);
    CHECK(jnet_session_receive(resp, hello, hello_len,
                               accept, &accept_len) == JNET_OK);
    CHECK(jnet_session_receive(init, accept, accept_len,
                               finished, &finished_len) == JNET_OK);
    CHECK(jnet_session_receive(resp, finished, finished_len,
                               NULL, &none_len) == JNET_OK);
    CHECK(jnet_session_get_state(init) == JNET_SESSION_ESTABLISHED);
    CHECK(jnet_session_get_state(resp) == JNET_SESSION_ESTABLISHED);
    *out_init = init;
    *out_resp = resp;
    return 0;
}

/* Drop `skip` frames, then deliver the next one. A gap up to the resync cap
 * must advance the receiver chain; a larger gap must be rejected. */
static int run_gap(jnet_identity *init_id, jnet_identity *resp_id,
                   size_t skip, jnet_status expected)
{
    jnet_session *init = NULL;
    jnet_session *resp = NULL;
    uint8_t frame[FRAME_MAX];
    uint8_t opened[FRAME_MAX];
    size_t i;

    CHECK(establish(init_id, resp_id, &init, &resp) == 0);

    for (i = 0; i <= skip; ++i) {
        size_t frame_len = sizeof(frame);

        CHECK(jnet_session_send(init, (const uint8_t *)"gap", 3, frame,
                                &frame_len) == JNET_OK);
        if (i == skip) {
            size_t opened_len = sizeof(opened);

            CHECK(jnet_session_open(resp, frame, frame_len, opened,
                                    &opened_len) == expected);
            if (expected == JNET_OK) {
                CHECK(opened_len == 3);
                CHECK(memcmp(opened, "gap", 3) == 0);
            }
        }
    }

    /* The chain stays usable after a successful resync. */
    if (expected == JNET_OK) {
        uint8_t next[FRAME_MAX];
        size_t next_len = sizeof(next);
        size_t opened_len = sizeof(opened);

        CHECK(jnet_session_send(init, (const uint8_t *)"next", 4, next,
                                &next_len) == JNET_OK);
        CHECK(jnet_session_open(resp, next, next_len, opened,
                                &opened_len) == JNET_OK);
        CHECK(opened_len == 4);
        CHECK(memcmp(opened, "next", 4) == 0);
    }

    jnet_session_destroy(init);
    jnet_session_destroy(resp);
    return 0;
}

static int test_resync(void)
{
    jnet_identity_config cfg = jnet_identity_config_default();
    jnet_identity init_id;
    jnet_identity resp_id;

    CHECK(jnet_identity_generate(&init_id, &cfg) == JNET_OK);
    CHECK(jnet_identity_generate(&resp_id, &cfg) == JNET_OK);

    /* Just past the 64-frame replay window: resync allowed. */
    if (run_gap(&init_id, &resp_id, 200, JNET_OK) != 0) {
        return 1;
    }
    /* Exactly at the 1024-frame cap: allowed. */
    if (run_gap(&init_id, &resp_id, 1024, JNET_OK) != 0) {
        return 1;
    }
    /* Past the cap: rejected instead of deriving unbounded keys. */
    if (run_gap(&init_id, &resp_id, 1200, JNET_ERR_PROTOCOL) != 0) {
        return 1;
    }

    jnet_identity_clear(&init_id);
    jnet_identity_clear(&resp_id);
    return 0;
}

int main(void)
{
    CHECK(jnet_crypto_init() == JNET_OK);
    if (test_resync() != 0) {
        return 1;
    }
    printf("session resync ok\n");
    return 0;
}
