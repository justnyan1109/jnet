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
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity a;
    jnet_identity b;
    jnet_link_config lc;
    jnet_link *init = NULL;
    jnet_link *resp = NULL;
    uint8_t hello[JNET_LINK_MAX_HANDSHAKE];
    uint8_t accept[JNET_LINK_MAX_HANDSHAKE];
    uint8_t finished[JNET_LINK_MAX_HANDSHAKE];
    size_t hello_len = sizeof(hello);
    size_t accept_len = sizeof(accept);
    size_t finished_len = sizeof(finished);
    uint8_t frame[JNET_LINK_MAX_FRAME];
    uint8_t frame2[JNET_LINK_MAX_FRAME];
    uint8_t ack[JNET_LINK_MAX_FRAME];
    uint8_t ack2[JNET_LINK_MAX_FRAME];
    uint8_t out[JNET_LINK_MAX_PAYLOAD];
    size_t out_len;
    size_t first_ack_len = 0;
    size_t init_len = 0;

    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&a, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&b, &idcfg) == JNET_OK);

    lc = jnet_link_config_default(&a, 1);
    CHECK(jnet_link_create(&lc, &init) == JNET_OK);
    lc = jnet_link_config_default(&b, 0);
    CHECK(jnet_link_create(&lc, &resp) == JNET_OK);

    CHECK(jnet_link_start(init, hello, &hello_len) == JNET_OK);
    CHECK(jnet_link_receive(resp, hello, hello_len, accept, &accept_len) ==
          JNET_OK);
    CHECK(jnet_link_receive(init, accept, accept_len, finished,
                            &finished_len) == JNET_OK);
    CHECK(jnet_link_receive(resp, finished, finished_len, NULL, &out_len) ==
          JNET_OK);
    CHECK(jnet_link_get_state(init) == JNET_LINK_ESTABLISHED);
    CHECK(jnet_link_get_state(resp) == JNET_LINK_ESTABLISHED);

    /* Data before rekey. */
    out_len = sizeof(out);
    CHECK(jnet_link_send(init, (const uint8_t *)"before", 6, frame,
                         &out_len) == JNET_OK);
    {
        size_t plain_len = sizeof(out);

        CHECK(jnet_link_open(resp, frame, out_len, out, &plain_len) == JNET_OK);
        CHECK(plain_len == 6 && memcmp(out, "before", 6) == 0);
    }

    /* Rekey: init -> resp, resp ACK -> init. Simulate a lost first INIT by
     * retransmitting the stored frame. */
    out_len = sizeof(frame);
    CHECK(jnet_link_rekey_start(init, frame, &out_len) == JNET_OK);
    CHECK(jnet_link_rekey_pending(init) == 1);
    init_len = out_len;
    {
        size_t again_len = sizeof(frame2);

        CHECK(jnet_link_rekey_start(init, frame2, &again_len) == JNET_OK);
        CHECK(again_len == out_len);
        CHECK(memcmp(frame, frame2, out_len) == 0);
    }
    {
        size_t plain_len = sizeof(out);

        CHECK(jnet_link_open(resp, frame2, init_len, out, &plain_len) ==
              JNET_OK);
        CHECK(plain_len == 0);
    }
    {
        size_t ack_len = sizeof(ack);

        CHECK(jnet_link_take_control(resp, ack, &ack_len) == JNET_OK);
        CHECK(ack_len != 0);
        first_ack_len = ack_len;
        out_len = sizeof(out);
        CHECK(jnet_link_open(init, ack, ack_len, out, &out_len) == JNET_OK);
        CHECK(out_len == 0);
        CHECK(jnet_link_rekey_pending(init) == 0);
    }
    /* Duplicate INIT (retransmit) must get the cached ACK, not a new epoch. */
    {
        size_t plain_len = sizeof(out);
        size_t ack_len = sizeof(ack2);

        CHECK(jnet_link_open(resp, frame2, init_len, out, &plain_len) ==
              JNET_OK);
        CHECK(plain_len == 0);
        CHECK(jnet_link_take_control(resp, ack2, &ack_len) == JNET_OK);
        CHECK(ack_len == first_ack_len);
        CHECK(memcmp(ack, ack2, ack_len) == 0);
        out_len = sizeof(out);
        CHECK(jnet_link_open(init, ack2, ack_len, out, &out_len) == JNET_OK);
        CHECK(out_len == 0);
    }
    {
        size_t again = sizeof(ack);

        CHECK(jnet_link_take_control(resp, ack, &again) == JNET_ERR_AGAIN);
    }

    /* New keys must work in both directions. */
    out_len = sizeof(frame);
    CHECK(jnet_link_send(init, (const uint8_t *)"after-i", 7, frame,
                         &out_len) == JNET_OK);
    {
        size_t plain_len = sizeof(out);

        CHECK(jnet_link_open(resp, frame, out_len, out, &plain_len) == JNET_OK);
        CHECK(plain_len == 7 && memcmp(out, "after-i", 7) == 0);
    }
    out_len = sizeof(frame);
    CHECK(jnet_link_send(resp, (const uint8_t *)"after-r", 7, frame,
                         &out_len) == JNET_OK);
    {
        size_t plain_len = sizeof(out);

        CHECK(jnet_link_open(init, frame, out_len, out, &plain_len) == JNET_OK);
        CHECK(plain_len == 7 && memcmp(out, "after-r", 7) == 0);
    }

    jnet_link_destroy(init);
    jnet_link_destroy(resp);
    jnet_identity_clear(&a);
    jnet_identity_clear(&b);
    printf("link rekey tests passed\n");
    return 0;
}
