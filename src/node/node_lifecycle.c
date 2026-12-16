#include "node_internal.h"

#include <stdlib.h>
#include <string.h>

jnet_status jnet_node_create(const jnet_node_config *config, jnet_node **out)
{
    jnet_node *node;
    jnet_route_config route_config;
    jnet_route_host host;
    const jnet_route_algo_ops *algo;
    jnet_status status;
    size_t i;

    if (config == NULL || out == NULL || config->reactor == NULL ||
        config->identity == NULL ||
        jnet_node_id_is_zero(&config->identity->id)) {
        return JNET_ERR_INVALID;
    }
    if (config->struct_size != 0 &&
        config->struct_size != (uint32_t)sizeof(*config)) {
        return JNET_ERR_INVALID;
    }
    if ((int)config->routing < JNET_NODE_ROUTING_TREE_DHT ||
        (int)config->routing > JNET_NODE_ROUTING_MESH ||
        jnet_transport_ops_for(config->transport) == NULL) {
        return JNET_ERR_INVALID;
    }
    node = (jnet_node *)calloc(1, sizeof(*node));
    if (node == NULL) {
        return JNET_ERR_NOMEM;
    }
    node->cfg = *config;
    node->self = config->identity->id;
    node->max_links = config->max_links != 0
                          ? config->max_links
                          : (uint16_t)JNET_NODE_MAX_LINKS;
    if (node->max_links == 0 || node->max_links > JNET_NODE_MAX_LINKS ||
        config->max_streams > JNET_NODE_MAX_STREAMS ||
        config->max_keys > NODE_MAX_KEYS) {
        free(node);
        return JNET_ERR_INVALID;
    }
    if (node->cfg.max_streams == 0) {
#ifdef JNET_MCU
        node->cfg.max_streams = 8;
#else
        node->cfg.max_streams = 16;
#endif
    }

    route_config = jnet_route_config_default(node->self);
    /*
     * Carry a full node fragment (frag header + chunk) in one route packet.
     * The link/frame limits are sized to match in link.h and the Ironwood
     * backends.
     */
    route_config.max_payload = (uint16_t)(NODE_FRAG_HEADER + NODE_FRAG_CHUNK);
    if (config->announce_interval_ms != 0) {
        route_config.announce_interval_ms = config->announce_interval_ms;
    }
    route_config.heartbeat_interval_ms = config->heartbeat_interval_ms;
    if (config->parent_timeout_ms != 0) {
        route_config.parent_timeout_ms = config->parent_timeout_ms;
    }
    if (config->lookup_timeout_ms != 0) {
        route_config.lookup_timeout_ms = config->lookup_timeout_ms;
    }
    if (config->lookup_ttl != 0) {
        route_config.lookup_ttl = config->lookup_ttl;
    }
    if (config->max_hops != 0) {
        route_config.max_hops = config->max_hops;
    }
    route_config.max_links = node->max_links;
    route_config.use_bloom_data = config->disable_bloom_data ? 0 : 1;
    route_config.disable_data_ack = config->disable_route_ack ? 1u : 0u;
    if (config->locator_ops != NULL) {
        route_config.locator_ops = config->locator_ops;
    } else {
        switch (config->routing) {
        case JNET_NODE_ROUTING_TREE_FLOOD:
            route_config.locator_ops = jnet_locator_flood();
            break;
        case JNET_NODE_ROUTING_TREE_DHT:
        default:
            route_config.locator_ops = jnet_locator_dht();
            break;
        }
    }
    route_config.use_locator = 1;

    memset(&host, 0, sizeof(host));
    host.ctx = node;
    host.send = node_send_cb;
    host.sign = node_route_sign;
    host.lookup_key = node_route_lookup_key;
    host.stat = node_route_stat;
    host.deliver = node_deliver_cb;
    host.lookup_result = node_lookup_cb;

    if (config->routing == JNET_NODE_ROUTING_IRONWOOD) {
        algo = node_ironwood_algo();
    } else if (config->routing == JNET_NODE_ROUTING_IRONWOOD_MESH) {
        algo = jnet_route_algo_ironwood_mesh();
    } else if (config->routing == JNET_NODE_ROUTING_MESH) {
        algo = jnet_route_algo_mesh();
    } else {
        algo = jnet_route_algo_tree();
    }
    status = jnet_route_create(algo, &route_config, &host, &node->route);
    if (status != JNET_OK) {
        free(node);
        return status;
    }
    node->key_cap = config->max_keys != 0 ? config->max_keys
                                          : NODE_DEFAULT_KEYS;
    if (node->key_cap != 0) {
        node->keys = (node_key *)calloc(node->key_cap, sizeof(*node->keys));
        if (node->keys == NULL) {
            jnet_route_destroy(node->route);
            free(node);
            return JNET_ERR_NOMEM;
        }
    }
    status = node_policy_load(node);
    if (status != JNET_OK) {
        jnet_node_destroy(node);
        return status;
    }
    if (config->listen_port != 0) {
        status = jnet_node_listen(node, config->listen_port, NULL);
        if (status != JNET_OK) {
            jnet_node_destroy(node);
            return status;
        }
    }
    for (i = 0; i < config->initial_peer_count; ++i) {
        const jnet_node_peer_config *peer = &config->initial_peers[i];

        if (peer->host == NULL || peer->port == 0) {
            jnet_node_destroy(node);
            return JNET_ERR_INVALID;
        }
        status = jnet_node_add_peer(node, peer->host, peer->port);
        if (status != JNET_OK) {
            jnet_node_destroy(node);
            return status;
        }
    }
    *out = node;
    return JNET_OK;
}

void jnet_node_destroy(jnet_node *node)
{
    size_t i;

    if (node == NULL) {
        return;
    }
    for (i = 0; i < NODE_MAX_SESSIONS; ++i) {
        node_session_release(node, &node->sessions[i], 0);
    }
    for (i = 0; i < JNET_NODE_MAX_STREAMS; ++i) {
        if (node->streams[i] != NULL) {
            node_stream_destroy(node->streams[i]);
            node->streams[i] = NULL;
        }
    }
    for (i = 0; i < JNET_NODE_MAX_DELAYED; ++i) {
        free(node->delayed[i].data);
        node->delayed[i].data = NULL;
        node->delayed[i].used = 0;
    }
    for (i = 0; i < NODE_MAX_DELIVERY; ++i) {
        memset(&node->deliveries[i], 0, sizeof(node->deliveries[i]));
        memset(&node->receipts[i], 0, sizeof(node->receipts[i]));
    }
    for (i = 0; i < NODE_MAX_E2E; ++i) {
        free(node->e2e[i].data);
        node->e2e[i].data = NULL;
        node->e2e[i].used = 0;
    }
    for (i = 0; i < NODE_MAX_RAWQ; ++i) {
        free(node->rawq[i].data);
        node->rawq[i].data = NULL;
        node->rawq[i].used = 0;
    }
    node->rawq_head = 0;
    node->rawq_tail = 0;
    node->rawq_count = 0;
    node->rawq_bytes = 0;
    node->e2e_head = 0;
    node->e2e_tail = 0;
    node->e2e_count = 0;
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        node_link *link = &node->links[i];

        if (link->conn != NULL) {
            jnet_transport_conn_destroy(link->conn);
            link->conn = NULL;
        }
        node_link_txq_clear(link);
        link->used = 0;
    }
    if (node->listener != NULL) {
        jnet_transport_listener_destroy(node->listener);
        node->listener = NULL;
    }
    jnet_route_destroy(node->route);
    node->route = NULL;
    free(node->keys);
    node->keys = NULL;
    node->key_cap = 0;
    free(node);
}
