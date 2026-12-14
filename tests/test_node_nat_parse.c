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

static int feed(jnet_node *node, const jnet_node_id *peer,
                const uint8_t *data, size_t len)
{
    return jnet_node_channel_input(node, peer, JNET_NODE_CHANNEL_CANDIDATE,
                                   data, len) == JNET_OK;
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
    uint8_t payload[80];
    size_t len;
    size_t i;
    int cases = 0;

    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&identity, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor) == JNET_OK);
    config = jnet_node_config_default(&identity);
    config.reactor = reactor;
    /* No listener and no auto-punch: parse and record only. */
    CHECK(jnet_node_create(&config, &node) == JNET_OK);
    CHECK(jnet_node_tick(node, 1000) == JNET_OK);

    memset(&peer, 0x5A, sizeof(peer));

    /* Truncated headers. */
    CHECK(feed(node, &peer, (const uint8_t *)"", 0));
    ++cases;
    CHECK(feed(node, &peer, (const uint8_t *)"\x01", 1));
    ++cases;
    CHECK(feed(node, &peer, (const uint8_t *)"\x01\x05""1234", 6));
    ++cases;

    /* v2 header with zero IP length. */
    memset(payload, 0, sizeof(payload));
    payload[0] = 2u;
    payload[1] = JNET_NODE_CANDIDATE_HOST;
    payload[4] = 0u;
    CHECK(feed(node, &peer, payload, 7u));
    ++cases;

    /* v2 with an IP length that overruns the payload. */
    payload[4] = 64u;
    CHECK(feed(node, &peer, payload, 8u));
    ++cases;

    /* v2 with a mismatched total length. */
    payload[4] = 9u;
    memcpy(payload + 5u, "127.0.0.1", 9u);
    payload[14] = 0x1f;
    payload[15] = 0x90;
    CHECK(feed(node, &peer, payload, 14u));
    ++cases;

    /* v2 with port zero. */
    payload[14] = 0u;
    payload[15] = 0u;
    CHECK(feed(node, &peer, payload, 16u));
    ++cases;

    /* Unknown version and a v1 candidate with an overlong IP. */
    payload[0] = 3u;
    CHECK(feed(node, &peer, payload, 16u));
    ++cases;
    payload[0] = 1u;
    payload[1] = 64u;
    CHECK(feed(node, &peer, payload, 8u));
    ++cases;

    {
        jnet_node_nat_stats stats = jnet_node_get_nat_stats(node);

        /* Inputs shorter than 4 bytes are rejected before the counter. */
        CHECK(stats.candidates_seen == (uint64_t)cases - 2u);
        CHECK(stats.candidates_received == 0);
        CHECK(jnet_node_nat_peer_state(node, &peer) == JNET_NAT_IDLE);
    }

    /* One well-formed candidate is accepted. */
    payload[0] = 1u;
    payload[1] = 9u;
    memcpy(payload + 2u, "127.0.0.1", 9u);
    len = 4u + 9u;
    payload[2u + 9u] = 0x1f;
    payload[3u + 9u] = 0x90;
    CHECK(feed(node, &peer, payload, len));
    {
        jnet_node_nat_stats stats = jnet_node_get_nat_stats(node);

        CHECK(stats.candidates_seen == (uint64_t)cases - 1u);
        CHECK(stats.candidates_received == 1u);
        CHECK(stats.candidates_dropped == 0u);
        CHECK(jnet_node_nat_peer_state(node, &peer) == JNET_NAT_CHECKING);
    }

    for (i = 0; i < 80; ++i) {
        payload[i] = (uint8_t)(i * 31u);
    }
    CHECK(feed(node, &peer, payload, sizeof(payload)));

    jnet_node_destroy(node);
    jnet_reactor_destroy(reactor);
    jnet_identity_clear(&identity);
    jnet_net_cleanup();
    printf("node nat parse ok\n");
    return 0;
}
