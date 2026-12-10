/*
 * Deterministic mutation test for the session handshake and data plane.
 * It feeds corrupted HELLO frames, random byte strings, truncated handshake
 * frames and mutated ciphertext into a fresh responder, and checks that none
 * of them establish a session or crash.
 */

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

static uint32_t lcg(uint32_t *s)
{
    *s = *s * 1664525u + 1013904223u;
    return *s;
}

static int fuzz_handshake(const jnet_identity *init_id,
                          const jnet_identity *resp_id,
                          jnet_session *init,
                          const uint8_t *hello, size_t hello_len,
                          uint32_t seed)
{
    jnet_session_config rc = jnet_session_config_default(resp_id, 0);
    uint8_t out[JNET_SESSION_MAX_HANDSHAKE * 2u];
    uint8_t mut[JNET_SESSION_MAX_HANDSHAKE];
    uint32_t state = seed;
    int i;

    for (i = 0; i < 48; ++i) {
        jnet_session *resp = NULL;
        size_t out_len = sizeof(out);
        size_t mut_len;
        uint32_t r = lcg(&state);

        CHECK(jnet_session_create(&rc, &resp) == JNET_OK);
        if (i < 32) {
            /* Mutate one to three bytes of a valid HELLO. */
            size_t flips = 1u + (r % 3u);
            size_t k;

            memcpy(mut, hello, hello_len);
            mut_len = hello_len;
            for (k = 0; k < flips; ++k) {
                size_t at = lcg(&state) % mut_len;
                mut[at] ^= (uint8_t)(1u << (lcg(&state) % 8u));
            }
        } else if (i < 40) {
            /* Random garbage of random length. */
            size_t k;

            mut_len = lcg(&state) % (sizeof(mut) + 1u);
            for (k = 0; k < mut_len; ++k) {
                mut[k] = (uint8_t)lcg(&state);
            }
        } else {
            /* Valid prefix, truncated at random points. */
            memcpy(mut, hello, hello_len);
            mut_len = lcg(&state) % (hello_len + 1u);
        }
        (void)jnet_session_receive(resp, mut, mut_len, out, &out_len);
        CHECK(jnet_session_get_state(resp) != JNET_SESSION_ESTABLISHED);
        jnet_session_destroy(resp);
    }

    (void)init_id;
    (void)init;
    return 0;
}

static int fuzz_data(jnet_identity *init_id, jnet_identity *resp_id)
{
    jnet_session_config ic = jnet_session_config_default(init_id, 1);
    jnet_session_config rc = jnet_session_config_default(resp_id, 0);
    jnet_session *init = NULL;
    jnet_session *resp = NULL;
    uint8_t hello[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t accept[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t finished[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t frame[JNET_SESSION_MAX_HANDSHAKE * 2u];
    uint8_t mutated[JNET_SESSION_MAX_HANDSHAKE * 2u];
    uint8_t opened[JNET_SESSION_MAX_HANDSHAKE * 2u];
    size_t hello_len = sizeof(hello);
    size_t accept_len = sizeof(accept);
    size_t finished_len = sizeof(finished);
    size_t none_len = 0;
    size_t frame_len;
    uint32_t state = 0x5EED1234u;
    int i;

    CHECK(jnet_session_create(&ic, &init) == JNET_OK);
    CHECK(jnet_session_create(&rc, &resp) == JNET_OK);
    CHECK(jnet_session_start(init, hello, &hello_len) == JNET_OK);
    if (fuzz_handshake(init_id, resp_id, init, hello, hello_len,
                       0xC0FFEEu) != 0) {
        jnet_session_destroy(init);
        jnet_session_destroy(resp);
        return 1;
    }
    CHECK(jnet_session_receive(resp, hello, hello_len,
                               accept, &accept_len) == JNET_OK);
    CHECK(jnet_session_receive(init, accept, accept_len,
                               finished, &finished_len) == JNET_OK);
    CHECK(jnet_session_receive(resp, finished, finished_len,
                               NULL, &none_len) == JNET_OK);
    CHECK(jnet_session_get_state(init) == JNET_SESSION_ESTABLISHED);
    CHECK(jnet_session_get_state(resp) == JNET_SESSION_ESTABLISHED);

    frame_len = sizeof(frame);
    CHECK(jnet_session_send(init, (const uint8_t *)"payload", 7,
                            frame, &frame_len) == JNET_OK);
    for (i = 0; i < 48; ++i) {
        size_t out_len = sizeof(opened);
        size_t mut_len = frame_len;
        uint32_t r = lcg(&state);

        memcpy(mutated, frame, frame_len);
        if (i < 40 && frame_len > 8u) {
            /*
             * Skip the 8-byte frame header: bytes 2..3 are reserved and not
             * authenticated, so flipping them is expected to still open.
             * Mutations must hit the ciphertext/tag.
             */
            size_t at = 8u + (r % (frame_len - 8u));

            mutated[at] ^= (uint8_t)(1u << (lcg(&state) % 8u));
        } else if (i >= 40) {
            /* Strict truncation: never pass the original frame through. */
            mut_len = frame_len != 0 ? r % frame_len : 0u;
        }
        CHECK(jnet_session_open(resp, mutated, mut_len,
                                opened, &out_len) != JNET_OK);
    }
    /* Failed opens must not consume the counter of the real frame. */
    {
        size_t out_len = sizeof(opened);

        CHECK(jnet_session_open(resp, frame, frame_len,
                                opened, &out_len) == JNET_OK);
        CHECK(out_len == 7);
        CHECK(memcmp(opened, "payload", 7) == 0);
    }

    jnet_session_destroy(init);
    jnet_session_destroy(resp);
    return 0;
}

int main(void)
{
    jnet_identity_config cfg = jnet_identity_config_default();
    jnet_identity init_id;
    jnet_identity resp_id;

    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&init_id, &cfg) == JNET_OK);
    CHECK(jnet_identity_generate(&resp_id, &cfg) == JNET_OK);
    CHECK(fuzz_data(&init_id, &resp_id) == 0);

    jnet_identity_clear(&init_id);
    jnet_identity_clear(&resp_id);
    printf("fuzz session tests passed\n");
    return 0;
}
