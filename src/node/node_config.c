#include "node_internal.h"

#include <string.h>

jnet_node_config jnet_node_config_default(const jnet_identity *identity)
{
    jnet_node_config config;

    memset(&config, 0, sizeof(config));
    config.struct_size = (uint32_t)sizeof(config);
    config.identity = identity;
    config.backlog = 16;
    config.reconnect_ms = 1000;
    config.reconnect_max_ms = 5000;
    config.keepalive_ms = 5000;
    config.handshake_timeout_ms = NODE_SESSION_HANDSHAKE_TIMEOUT_MS;
    config.rekey_interval_ms = 3600000;
    config.rtt_interval_ms = 5000;
    /* Topology changes announce immediately. This interval is only a
     * low-rate refresh so an idle two-node link does not spend most of its
     * bandwidth on full Bloom-filter announces. */
    config.announce_interval_ms = 30000;
    config.heartbeat_interval_ms = 5000;
    config.parent_timeout_ms = 30000;
#ifdef JNET_MCU
    config.max_streams = 8;
#else
    config.max_streams = 16;
#endif
    config.max_keys = NODE_DEFAULT_KEYS;
    config.key_ttl_ms = NODE_KEY_TTL_MS;
    config.routing = JNET_NODE_ROUTING_IRONWOOD;
    config.delivery_timeout_ms = NODE_DELIVERY_TIMEOUT_MS;
    return config;
}

jnet_node_settings jnet_node_get_settings(const jnet_node *node)
{
    jnet_node_settings settings;

    memset(&settings, 0, sizeof(settings));
    if (node == NULL) {
        return settings;
    }
    settings.transport = node->cfg.transport;
    settings.routing = node->cfg.routing;
    settings.announce_interval_ms = node->cfg.announce_interval_ms;
    settings.heartbeat_interval_ms = node->cfg.heartbeat_interval_ms;
    settings.parent_timeout_ms = node->cfg.parent_timeout_ms;
    settings.stream_idle_ms = node->cfg.stream_idle_ms;
    settings.key_ttl_ms = node->cfg.key_ttl_ms != 0
                              ? node->cfg.key_ttl_ms
                              : (jnet_time_ms)NODE_KEY_TTL_MS;
    settings.max_links = node->max_links;
    settings.max_streams = node->cfg.max_streams;
    settings.max_keys = (uint16_t)node->key_cap;
    settings.disable_e2e = node->cfg.disable_e2e;
    settings.disable_sessions = node->cfg.disable_sessions;
    settings.disable_route_ack = node->cfg.disable_route_ack;
    settings.disable_bloom_data = node->cfg.disable_bloom_data;
    settings.auto_punch = node->cfg.auto_punch;
    settings.delivery_timeout_ms =
        node->cfg.delivery_timeout_ms != 0
            ? node->cfg.delivery_timeout_ms
            : (jnet_time_ms)NODE_DELIVERY_TIMEOUT_MS;
    settings.rate_limit_candidate_pps = node->cfg.rate_limit_candidate_pps;
    settings.rate_limit_key_pps = node->cfg.rate_limit_key_pps;
    settings.rate_limit_lookup_pps = node->cfg.rate_limit_lookup_pps;
    settings.rate_limit_announce_pps = node->cfg.rate_limit_announce_pps;
    settings.kem_alg = node->cfg.kem_alg;
    settings.aead_alg = node->cfg.aead_alg;
    settings.hash_alg = node->cfg.hash_alg;
    settings.kdf_alg = node->cfg.kdf_alg;
    return settings;
}
