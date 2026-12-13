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
    jnet_identity identity;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor = NULL;
    jnet_node_config config;
    jnet_node *node = NULL;
    jnet_node_id peer;
    /* Minimal, well-formed key record header: "JKEY", version 1, full record,
     * zero-length keys. The rate limit is applied before signature checks. */
    static const uint8_t record[] = { 'J', 'K', 'E', 'Y', 1u, 0u,
                                      0u, 0u, 0u, 0u };
    size_t i;

    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&identity, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor) == JNET_OK);

    config = jnet_node_config_default(&identity);
    config.reactor = reactor;
    config.rate_limit_key_pps = 1;
    CHECK(jnet_node_create(&config, &node) == JNET_OK);
    CHECK(jnet_node_get_settings(node).rate_limit_key_pps == 1);

    memset(&peer, 0, sizeof(peer));
    peer.bytes[0] = 0xCD;

    CHECK(jnet_node_tick(node, 1000) == JNET_OK);
    for (i = 0; i < 16u; ++i) {
        CHECK(jnet_node_app_input(node, &peer, record, sizeof(record)) ==
              JNET_OK);
    }
    {
        jnet_node_rate_stats stats = jnet_node_get_rate_stats(node);

        CHECK(stats.keys_seen == 16u);
        CHECK(stats.keys_dropped == 15u);
    }

    CHECK(jnet_node_tick(node, 2000) == JNET_OK);
    CHECK(jnet_node_app_input(node, &peer, record, sizeof(record)) == JNET_OK);
    {
        jnet_node_rate_stats stats = jnet_node_get_rate_stats(node);

        CHECK(stats.keys_seen == 17u);
        CHECK(stats.keys_dropped == 15u);
    }

    jnet_node_destroy(node);
    jnet_reactor_destroy(reactor);
    printf("node key limit ok\n");
    return 0;
}
