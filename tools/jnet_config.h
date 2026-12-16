#ifndef JNET_TOOL_CONFIG_H
#define JNET_TOOL_CONFIG_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <lua.h>

#include <jnet/node.h>

#define JNET_TOOL_MAX_PEERS 16
#define JNET_TOOL_MAX_MAPS 64
#define JNET_TOOL_PATH_MAX 512

typedef struct jnet_tool_peer {
    char host[256];
    uint16_t port;
} jnet_tool_peer;

typedef struct jnet_tool_config {
    char identity[JNET_TOOL_PATH_MAX];
    int have_identity;

    uint16_t listen_port;
    int have_listen;

    jnet_tool_peer peers[JNET_TOOL_MAX_PEERS];
    size_t peer_count;

    int seconds;
    int have_seconds;

    int discovery;
    int have_discovery;

    char crypto_mode[16];
    int have_crypto_mode;
    char crypto_provider[32];
    int have_crypto_provider;
    char crypto_kem[32];
    int have_crypto_kem;
    char crypto_aead[32];
    int have_crypto_aead;
    char crypto_hash[32];
    int have_crypto_hash;
    char crypto_kdf[32];
    int have_crypto_kdf;

    char tun_name[64];
    uint16_t mtu;
    int have_tun_name;
    int have_mtu;
    int tun_enabled;
    int have_tun_enabled;
    int install_routes;
    int have_install_routes;
    int have_exit;
    char exit_id[65];
    char exit_secret[256];
    int have_exit_secret;
    char exit_allow[JNET_TOOL_MAX_MAPS][128];
    size_t exit_allow_count;
    char exit_deny[JNET_TOOL_MAX_MAPS][128];
    size_t exit_deny_count;

    char maps[JNET_TOOL_MAX_MAPS][128];
    size_t map_count;
    char maps4[JNET_TOOL_MAX_MAPS][128];
    size_t map4_count;

    char socks_host[256];
    uint16_t socks_port;
    int have_socks;

    char api_http_host[256];
    uint16_t api_http_port;
    int have_api_http;
    char api_unix[JNET_TOOL_PATH_MAX];
    int have_api_unix;
    char api_token[512];

    uint32_t cover_interval_ms;
    uint16_t cover_size;
    int have_cover;
    uint32_t path_delay_max_ms;
    int have_path_delay;

    uint32_t keepalive_ms;
    int have_keepalive;
    uint32_t rtt_interval_ms;
    int have_rtt_interval;
    uint32_t announce_interval_ms;
    int have_announce_interval;
    uint32_t heartbeat_interval_ms;
    int have_heartbeat_interval;
    uint32_t parent_timeout_ms;
    int have_parent_timeout;
    uint32_t stream_idle_ms;
    int have_stream_idle;
    uint32_t lookup_timeout_ms;
    int have_lookup_timeout;
    uint32_t delivery_timeout_ms;
    int have_delivery_timeout;
    uint32_t rate_limit_candidate_pps;
    int have_rate_limit_candidate;
    uint32_t rate_limit_key_pps;
    int have_rate_limit_key;
    uint32_t rate_limit_lookup_pps;
    int have_rate_limit_lookup;
    uint32_t rate_limit_announce_pps;
    int have_rate_limit_announce;
    uint32_t idle_timeout_ms;
    int have_idle_timeout;
    uint32_t handshake_timeout_ms;
    int have_handshake_timeout;
    uint32_t rekey_interval_ms;
    int have_rekey_interval;

    uint16_t max_links;
    int have_max_links;
    uint16_t max_streams;
    int have_max_streams;
    uint16_t max_keys;
    int have_max_keys;
    uint32_t key_ttl_ms;
    int have_key_ttl;
    uint8_t lookup_ttl;
    int have_lookup_ttl;
    uint8_t max_hops;
    int have_max_hops;
    uint8_t disable_bloom_data;
    int have_disable_bloom_data;
    uint8_t disable_route_ack;
    int have_disable_route_ack;
    uint8_t auto_punch;
    int have_auto_punch;
    uint8_t disable_e2e;
    int have_disable_e2e;
    uint8_t disable_sessions;
    int have_disable_sessions;

    int routing;
    int have_routing;
    int transport;
    int have_transport;
    char control_token[512];
    int have_control_token;
    char blocklist_file[512];
    int have_blocklist_file;

    uint8_t address_prefix[16];
    uint8_t address_prefix_bits;
    int have_address_prefix;
} jnet_tool_config;

void jnet_tool_config_init(jnet_tool_config *cfg);
/* Returns 1 on success; on failure writes a human-readable reason to err. */
int jnet_tool_config_load(const char *path, jnet_tool_config *cfg, char *err,
                          size_t err_cap);
/* Validate the top-level config and every entry in `instances`. */
int jnet_tool_config_check(const char *path, char *err, size_t err_cap);
/* Apply supported settings to a node config. */
void jnet_tool_config_apply_node(const jnet_tool_config *cfg,
                                 jnet_node_config *node_cfg);
/* Parse an already-evaluated config table on L's stack at absolute index
 * root into cfg. Returns 1 on success, 0 on error. */
int jnet_tool_config_from_lua(lua_State *L, int root, jnet_tool_config *cfg,
                              char *err, size_t err_cap);
/* Evaluate a Lua config file and copy the returned table into dst's stack.
 * Returns 1 on success (table pushed), 0 on error (nothing pushed). */
int jnet_tool_config_eval(const char *path, lua_State *dst, char *err,
                          size_t err_cap);
/* Print normalized config as JSON (no secrets). */
void jnet_tool_config_print_json(const jnet_tool_config *cfg, FILE *out);
/* Apply process-wide crypto selector settings (JNET_CRYPTO and
 * JNET_CRYPTO_PROVIDER) when they are not already set in the environment. */
void jnet_tool_config_apply_env(const jnet_tool_config *cfg);
/* Write a complete JSON configuration with every supported option set to
 * its default (in the spirit of `yggdrasil -genconf`). */
void jnet_tool_config_write_default(FILE *out);

#endif /* JNET_TOOL_CONFIG_H */
