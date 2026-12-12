#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                        \
        }                                                                    \
    } while (0)

static jnet_node_stream *g_incoming;

static void on_stream_open(void *ctx, const jnet_node_id *peer,
                           jnet_node_stream *stream)
{
    (void)ctx;
    (void)peer;
    g_incoming = stream;
    (void)jnet_node_stream_accept(stream);
}

static void wr32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

static size_t make_frame(uint8_t *frame, uint8_t type, uint32_t id,
                         uint32_t seq, uint32_t ack, const uint8_t *data,
                         size_t len)
{
    frame[0] = 'J';
    frame[1] = 'S';
    frame[2] = 'T';
    frame[3] = '1';
    frame[4] = type;
    frame[5] = 0;
    wr32(frame + 6, id);
    wr32(frame + 10, seq);
    wr32(frame + 14, ack);
    frame[18] = (uint8_t)(len >> 8);
    frame[19] = (uint8_t)len;
    if (len != 0) {
        memcpy(frame + 20, data, len);
    }
    return 20u + len;
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_node_config config;
    jnet_io *io = NULL;
    jnet_reactor *reactor = NULL;
    jnet_node *node = NULL;
    jnet_node_id peer;
    uint8_t seg0[4096];
    uint8_t seg1[4096];
    uint8_t frame[20 + 4096];
    uint8_t out[8192];
    size_t got = 0;
    size_t i;

    for (i = 0; i < sizeof(seg0); ++i) {
        seg0[i] = (uint8_t)(i * 7u + 1u);
        seg1[i] = (uint8_t)(i * 13u + 3u);
    }
    memset(&peer, 0x5A, sizeof(peer));

    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&id, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor) == JNET_OK);
    CHECK(jnet_io_create("poll", &io) == JNET_OK);

    config = jnet_node_config_default(&id);
    config.reactor = reactor;
    config.io = io;
    config.on_stream_open = on_stream_open;
    CHECK(jnet_node_create(&config, &node) == JNET_OK);

    CHECK(jnet_node_channel_input(node, &peer, JNET_NODE_CHANNEL_STREAM,
                                  frame,
                                  make_frame(frame, 1, 7, 0, 0, NULL, 0)) ==
          JNET_OK);
    CHECK(g_incoming != NULL);

    /* Out-of-order segment first: nothing is readable yet. */
    CHECK(jnet_node_channel_input(node, &peer, JNET_NODE_CHANNEL_STREAM,
                                  frame,
                                  make_frame(frame, 3, 7, 4096, 0, seg1,
                                             sizeof(seg1))) == JNET_OK);
    CHECK(jnet_node_stream_recv(g_incoming, out, sizeof(out), &got) ==
          JNET_ERR_AGAIN);

    /* Filling the hole must drain the queued segment. */
    CHECK(jnet_node_channel_input(node, &peer, JNET_NODE_CHANNEL_STREAM,
                                  frame,
                                  make_frame(frame, 3, 7, 0, 0, seg0,
                                             sizeof(seg0))) == JNET_OK);
    CHECK(jnet_node_stream_recv(g_incoming, out, sizeof(out), &got) ==
          JNET_OK);
    CHECK(got == sizeof(out));
    CHECK(memcmp(out, seg0, sizeof(seg0)) == 0);
    CHECK(memcmp(out + sizeof(seg0), seg1, sizeof(seg1)) == 0);

    /* A duplicate retransmission is acknowledged but not delivered twice. */
    CHECK(jnet_node_channel_input(node, &peer, JNET_NODE_CHANNEL_STREAM,
                                  frame,
                                  make_frame(frame, 3, 7, 0, 0, seg0,
                                             sizeof(seg0))) == JNET_OK);
    CHECK(jnet_node_stream_recv(g_incoming, out, sizeof(out), &got) ==
          JNET_ERR_AGAIN);

    jnet_node_stream_free(g_incoming);
    jnet_node_destroy(node);
    jnet_io_destroy(io);
    jnet_reactor_destroy(reactor);
    printf("stream out-of-order ok\n");
    return 0;
}
