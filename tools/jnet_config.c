#include "jnet_config.h"

#include <jnet/jnet.h>

#include <jnet/json.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void config_error(char *err, size_t cap, const char *what)
{
    if (err != NULL && cap != 0) {
        snprintf(err, cap, "%s", what);
    }
}

void jnet_tool_config_init(jnet_tool_config *cfg)
{
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->seconds = 60;
}

static int read_file(const char *path, char **out, size_t *out_len, char *err,
                     size_t err_cap)
{
    FILE *fp;
    long size;
    char *buf;
    size_t got;

    fp = fopen(path, "rb");
    if (fp == NULL) {
        config_error(err, err_cap, "cannot open config");
        return 0;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        config_error(err, err_cap, "cannot seek config");
        return 0;
    }
    size = ftell(fp);
    if (size < 0 || size > 1024 * 1024) {
        fclose(fp);
        config_error(err, err_cap, "config too large");
        return 0;
    }
    rewind(fp);
    buf = (char *)malloc((size_t)size + 1u);
    if (buf == NULL) {
        fclose(fp);
        config_error(err, err_cap, "out of memory");
        return 0;
    }
    got = fread(buf, 1, (size_t)size, fp);
    fclose(fp);
    if (got != (size_t)size) {
        free(buf);
        config_error(err, err_cap, "cannot read config");
        return 0;
    }
    buf[got] = '\0';
    *out = buf;
    *out_len = got;
    return 1;
}

static int load_peers(const char *json, jnet_tool_config *cfg, char *err,
                      size_t err_cap)
{
    size_t count = jnet_json_array_count(json, "peers");
    size_t i;

    if (count > JNET_TOOL_MAX_PEERS) {
        config_error(err, err_cap, "too many peers");
        return 0;
    }
    for (i = 0; i < count; ++i) {
        char text[320];
        char host[256];
        uint16_t port;

        if (!jnet_json_array_string(json, "peers", i, text, sizeof(text)) ||
            !jnet_json_parse_endpoint(text, host, sizeof(host), &port)) {
            config_error(err, err_cap, "bad peers entry");
            return 0;
        }
        snprintf(cfg->peers[cfg->peer_count].host,
                 sizeof(cfg->peers[cfg->peer_count].host), "%s", host);
        cfg->peers[cfg->peer_count].port = port;
        ++cfg->peer_count;
    }
    return 1;
}

static int load_string_array(const char *json, const char *path,
                             char out[][128], size_t *count, size_t max,
                             char *err, size_t err_cap)
{
    size_t n = jnet_json_array_count(json, path);
    size_t i;

    if (n > max) {
        config_error(err, err_cap, "too many map entries");
        return 0;
    }
    for (i = 0; i < n; ++i) {
        if (!jnet_json_array_string(json, path, i, out[*count], 128)) {
            config_error(err, err_cap, "bad map entry");
            return 0;
        }
        ++*count;
    }
    return 1;
}

int jnet_tool_config_load(const char *path, jnet_tool_config *cfg, char *err,
                          size_t err_cap)
{
    char *json = NULL;
    size_t json_len = 0;
    uint64_t value;

    if (path == NULL || cfg == NULL) {
        config_error(err, err_cap, "no config path");
        return 0;
    }
    if (!read_file(path, &json, &json_len, err, err_cap)) {
        return 0;
    }
    (void)json_len;

    if (jnet_json_get_string(json, "identity", cfg->identity,
                             sizeof(cfg->identity))) {
        cfg->have_identity = 1;
    }
    if (jnet_json_get_uint64(json, "listen", &value)) {
        if (value > 65535u) {
            goto bad_listen;
        }
        cfg->listen_port = (uint16_t)value;
        cfg->have_listen = 1;
    }
    if (jnet_json_get_int(json, "seconds", &cfg->seconds)) {
        if (cfg->seconds < 0) {
            goto bad_seconds;
        }
        cfg->have_seconds = 1;
    }
    if (!load_peers(json, cfg, err, err_cap)) {
        free(json);
        return 0;
    }
    if (jnet_json_get_string(json, "tun.name", cfg->tun_name,
                             sizeof(cfg->tun_name))) {
        cfg->have_tun_name = 1;
    }
    {
        int install_routes = 0;

        if (jnet_json_get_bool(json, "tun.install_routes", &install_routes)) {
            cfg->install_routes = install_routes != 0;
            cfg->have_install_routes = 1;
        }
    }
    if (jnet_json_get_uint64(json, "tun.mtu", &value)) {
        if (value < 1280u || value > JNET_SESSION_MAX_PAYLOAD) {
            config_error(err, err_cap, "tun.mtu out of range");
            free(json);
            return 0;
        }
        cfg->mtu = (uint16_t)value;
        cfg->have_mtu = 1;
    }
    if (jnet_json_get_string(json, "tun.exit", cfg->exit_id,
                             sizeof(cfg->exit_id))) {
        if (strlen(cfg->exit_id) != 64u) {
            config_error(err, err_cap, "tun.exit must be 64 hex chars");
            free(json);
            return 0;
        }
        cfg->have_exit = 1;
    }
    if (jnet_json_get_string(json, "tun.exit_secret", cfg->exit_secret,
                             sizeof(cfg->exit_secret))) {
        cfg->have_exit_secret = 1;
    }
    if (!load_string_array(json, "tun.exit_allow", cfg->exit_allow,
                           &cfg->exit_allow_count, JNET_TOOL_MAX_MAPS, err,
                           err_cap) ||
        !load_string_array(json, "tun.exit_deny", cfg->exit_deny,
                           &cfg->exit_deny_count, JNET_TOOL_MAX_MAPS, err,
                           err_cap)) {
        free(json);
        return 0;
    }
    if (jnet_json_get_string(json, "socks", cfg->socks_host,
                             sizeof(cfg->socks_host))) {
        char *colon = strrchr(cfg->socks_host, ':');

        if (colon == NULL) {
            config_error(err, err_cap, "bad socks endpoint");
            free(json);
            return 0;
        }
        *colon = '\0';
        cfg->socks_port = (uint16_t)strtoul(colon + 1, NULL, 10);
        if (cfg->socks_port == 0 && colon[1] != '0') {
            config_error(err, err_cap, "bad socks port");
            free(json);
            return 0;
        }
        cfg->have_socks = 1;
    }
    if (jnet_json_get_string(json, "api.http", cfg->api_http_host,
                             sizeof(cfg->api_http_host))) {
        char host[256];
        uint16_t port;

        if (!jnet_json_parse_endpoint(cfg->api_http_host, host, sizeof(host),
                                      &port)) {
            config_error(err, err_cap, "bad api.http endpoint");
            free(json);
            return 0;
        }
        snprintf(cfg->api_http_host, sizeof(cfg->api_http_host), "%s", host);
        cfg->api_http_port = port;
        cfg->have_api_http = 1;
    }
    if (jnet_json_get_string(json, "api.unix", cfg->api_unix,
                             sizeof(cfg->api_unix))) {
        cfg->have_api_unix = 1;
    }
    if (jnet_json_get_string(json, "api.token", cfg->api_token,
                             sizeof(cfg->api_token))) {
        /* stored for the API server */
    }
    if (jnet_json_get_uint64(json, "cover.interval_ms", &value)) {
        if (value > 0xffffffffu) {
            config_error(err, err_cap, "cover.interval_ms out of range");
            free(json);
            return 0;
        }
        cfg->cover_interval_ms = (uint32_t)value;
        cfg->have_cover = 1;
    }
    if (jnet_json_get_uint64(json, "cover.size", &value)) {
        if (value == 0 || value > 4096u) {
            config_error(err, err_cap, "cover.size out of range");
            free(json);
            return 0;
        }
        cfg->cover_size = (uint16_t)value;
        cfg->have_cover = 1;
    }
    if (jnet_json_get_uint64(json, "path_delay_max_ms", &value)) {
        if (value > 0xffffffffu) {
            config_error(err, err_cap, "path_delay_max_ms out of range");
            free(json);
            return 0;
        }
        cfg->path_delay_max_ms = (uint32_t)value;
        cfg->have_path_delay = 1;
    }
    if (!load_string_array(json, "map", cfg->maps, &cfg->map_count,
                           JNET_TOOL_MAX_MAPS, err, err_cap) ||
        !load_string_array(json, "map4", cfg->maps4, &cfg->map4_count,
                           JNET_TOOL_MAX_MAPS, err, err_cap)) {
        free(json);
        return 0;
    }
    free(json);
    return 1;

bad_listen:
    config_error(err, err_cap, "listen out of range");
    free(json);
    return 0;
bad_seconds:
    config_error(err, err_cap, "seconds out of range");
    free(json);
    return 0;
}
