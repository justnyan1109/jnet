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

typedef struct sink {
    int count;
    uint32_t channels;
} sink;

static void on_channel(void *ctx, const jnet_node_id *src, jnet_channel channel,
                       const uint8_t *data, size_t len)
{
    sink *s = (sink *)ctx;

    (void)src;
    (void)data;
    (void)len;
    ++s->count;
    s->channels |= (uint32_t)1u << channel;
}

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static size_t make_batch(uint8_t *out, uint16_t count)
{
    size_t pos = 6;

    memcpy(out, "JCB1", 4);
    wr16(out + 4, count);
    wr16(out + pos, 5);
    wr16(out + pos + 2, 3);
    pos += 4;
    memcpy(out + pos, "abc", 3);
    pos += 3;
    wr16(out + pos, 6);
    wr16(out + pos + 2, 2);
    pos += 4;
    memcpy(out + pos, "de", 2);
    pos += 2;
    return pos;
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity identity;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor = NULL;
    jnet_node_config config;
    jnet_node *node = NULL;
    jnet_node_id peer;
    sink got;
    uint8_t buf[128];
    size_t len;

    memset(&got, 0, sizeof(got));
    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&identity, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor) == JNET_OK);

    config = jnet_node_config_default(&identity);
    config.reactor = reactor;
    config.on_channel_message = on_channel;
    config.ctx = &got;
    CHECK(jnet_node_create(&config, &node) == JNET_OK);

    memset(&peer, 0, sizeof(peer));
    peer.bytes[0] = 0x11;

    len = make_batch(buf, 2);
    CHECK(jnet_node_channel_input(node, &peer, JNET_NODE_CHANNEL_BATCH, buf,
                                  len) == JNET_OK);
    CHECK(got.count == 2);
    CHECK((got.channels & (1u << 5)) != 0);
    CHECK((got.channels & (1u << 6)) != 0);

    /* Truncated batch is rejected before any callback. */
    got.count = 0;
    got.channels = 0;
    CHECK(jnet_node_channel_input(node, &peer, JNET_NODE_CHANNEL_BATCH, buf,
                                  len - 1u) == JNET_OK);
    CHECK(got.count == 0);

    /* Nested batch is rejected. */
    got.count = 0;
    wr16(buf + 6, (uint16_t)JNET_NODE_CHANNEL_BATCH);
    CHECK(jnet_node_channel_input(node, &peer, JNET_NODE_CHANNEL_BATCH, buf,
                                  len) == JNET_OK);
    CHECK(got.count == 0);

    /* Too many items is rejected as well. */
    got.count = 0;
    wr16(buf + 4, 65);
    CHECK(jnet_node_channel_input(node, &peer, JNET_NODE_CHANNEL_BATCH, buf,
                                  len) == JNET_OK);
    CHECK(got.count == 0);

    jnet_node_destroy(node);
    jnet_reactor_destroy(reactor);
    printf("node batch ok\n");
    return 0;
}
