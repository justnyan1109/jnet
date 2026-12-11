#ifndef JNET_TOOL_CONFIG_H
#define JNET_TOOL_CONFIG_H

#include <stddef.h>
#include <stdint.h>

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

    char tun_name[64];
    uint16_t mtu;
    int have_tun_name;
    int have_mtu;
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
} jnet_tool_config;

void jnet_tool_config_init(jnet_tool_config *cfg);
/* Returns 1 on success; on failure writes a human-readable reason to err. */
int jnet_tool_config_load(const char *path, jnet_tool_config *cfg, char *err,
                          size_t err_cap);

#endif /* JNET_TOOL_CONFIG_H */
