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
    jnet_io *io = NULL;
    jnet_node_config config;
    jnet_node *node = NULL;

    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&identity, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor) == JNET_OK);
    CHECK(jnet_io_create("poll", &io) == JNET_OK);

    /* Ironwood is a pure route model backend. */
    {
        const jnet_route_algo_ops *ops = jnet_route_algo_ironwood();
        jnet_route_config rc = jnet_route_config_default(identity.id);
        jnet_route_host rh;
        jnet_route *route = NULL;

        CHECK(ops != NULL);
        CHECK(strcmp(ops->name, "ironwood") == 0);
        CHECK(ops->state_size > 0);
        memset(&rh, 0, sizeof(rh));
        CHECK(jnet_route_create(ops, &rc, &rh, &route) == JNET_ERR_INVALID);
        CHECK(route == NULL);
    }

    /* Default: Ironwood pure model; current tree+DHT remains under a flag. */
    config = jnet_node_config_default(&identity);
    config.reactor = reactor;
    config.io = io;
    CHECK(config.routing == JNET_NODE_ROUTING_IRONWOOD);
    CHECK(jnet_node_create(&config, &node) == JNET_OK);
    jnet_node_destroy(node);
    node = NULL;

    /* Current tree+DHT backend stays available under a flag. */
    config.routing = JNET_NODE_ROUTING_TREE_DHT;
    CHECK(jnet_node_create(&config, &node) == JNET_OK);
    jnet_node_destroy(node);
    node = NULL;

    /* Flood locator: same tree model, alternative lookup. */
    config.routing = JNET_NODE_ROUTING_TREE_FLOOD;
    CHECK(jnet_node_create(&config, &node) == JNET_OK);
    jnet_node_destroy(node);
    node = NULL;

    /* Ironwood backend: now a real pure model. */
    config.routing = JNET_NODE_ROUTING_IRONWOOD;
    CHECK(jnet_node_create(&config, &node) == JNET_OK);
    jnet_node_destroy(node);
    node = NULL;

    /* Unknown backend must be rejected. */
    config.routing = (jnet_node_routing)99;
    CHECK(jnet_node_create(&config, &node) == JNET_ERR_INVALID);

    jnet_io_destroy(io);
    jnet_reactor_destroy(reactor);
    jnet_identity_clear(&identity);
    jnet_net_cleanup();
    printf("node routing backend tests passed\n");
    return 0;
}
