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

static int crypto_mode_valid(const char *name)
{
    return strcmp(name, "default") == 0 || strcmp(name, "classic") == 0 ||
           strcmp(name, "composed") == 0;
}

static int crypto_provider_valid(const char *name)
{
    return strcmp(name, "auto") == 0 || strcmp(name, "openssl") == 0 ||
           strcmp(name, "liboqs") == 0 || strcmp(name, "libsodium") == 0 ||
           strcmp(name, "compose") == 0;
}

static jnet_alg parse_kem_name(const char *name)
{
    if (strcmp(name, "auto") == 0) {
        return JNET_ALG_NONE;
    }
    if (strcmp(name, "x25519") == 0) {
        return JNET_ALG_KEM_X25519;
    }
    if (strcmp(name, "mlkem768") == 0) {
        return JNET_ALG_KEM_MLKEM768;
    }
    if (strcmp(name, "mlkem1024") == 0) {
        return JNET_ALG_KEM_MLKEM1024;
    }
    if (strcmp(name, "hybrid_x25519_mlkem768") == 0 ||
        strcmp(name, "hybrid-x25519-mlkem768") == 0) {
        return JNET_ALG_KEM_HYBRID_X25519_MLKEM768;
    }
    if (strcmp(name, "composed_x25519_mlkem768") == 0 ||
        strcmp(name, "composed-x25519-mlkem768") == 0 ||
        strcmp(name, "x25519_mlkem768_composed") == 0) {
        return JNET_ALG_KEM_X25519_MLKEM768_COMPOSED;
    }
    return (jnet_alg)-1;
}

static jnet_alg parse_aead_name(const char *name)
{
    if (strcmp(name, "auto") == 0) {
        return JNET_ALG_NONE;
    }
    if (strcmp(name, "chacha20-poly1305") == 0 ||
        strcmp(name, "chacha20_poly1305") == 0) {
        return JNET_ALG_AEAD_CHACHA20_POLY1305;
    }
    if (strcmp(name, "aes256-gcm") == 0 ||
        strcmp(name, "aes256_gcm") == 0) {
        return JNET_ALG_AEAD_AES256_GCM;
    }
    return (jnet_alg)-1;
}

static jnet_alg parse_hash_name(const char *name)
{
    if (strcmp(name, "auto") == 0) {
        return JNET_ALG_NONE;
    }
    if (strcmp(name, "sha256") == 0) {
        return JNET_ALG_HASH_SHA256;
    }
    if (strcmp(name, "sha512") == 0) {
        return JNET_ALG_HASH_SHA512;
    }
    if (strcmp(name, "sha3-256") == 0 || strcmp(name, "sha3_256") == 0) {
        return JNET_ALG_HASH_SHA3_256;
    }
    return (jnet_alg)-1;
}

static jnet_alg parse_kdf_name(const char *name)
{
    if (strcmp(name, "auto") == 0) {
        return JNET_ALG_NONE;
    }
    if (strcmp(name, "hkdf-sha256") == 0 ||
        strcmp(name, "hkdf_sha256") == 0) {
        return JNET_ALG_KDF_HKDF_SHA256;
    }
    if (strcmp(name, "hkdf-sha512") == 0 ||
        strcmp(name, "hkdf_sha512") == 0) {
        return JNET_ALG_KDF_HKDF_SHA512;
    }
    return (jnet_alg)-1;
}

#if defined(_WIN32)
static void set_env_if_unset(const char *name, const char *value)
{
    if (getenv(name) == NULL) {
        (void)_putenv_s(name, value);
    }
}
#else
static void set_env_if_unset(const char *name, const char *value)
{
    if (getenv(name) == NULL) {
        (void)setenv(name, value, 0);
    }
}
#endif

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

static int read_u32(const char *json, const char *path, uint32_t *out)
{
    uint64_t value;

    if (!jnet_json_get_uint64(json, path, &value)) {
        return 0;
    }
    if (value > 0xffffffffu) {
        return -1;
    }
    *out = (uint32_t)value;
    return 1;
}

static int parse_prefix(const char *text, uint8_t out[16], uint8_t *bits)
{
    char buf[80];
    char *slash;
    unsigned long n;

    if (text == NULL || strlen(text) >= sizeof(buf)) {
        return 0;
    }
    snprintf(buf, sizeof(buf), "%s", text);
    slash = strchr(buf, '/');
    if (slash == NULL) {
        return 0;
    }
    *slash = '\0';
    n = strtoul(slash + 1, NULL, 10);
    if (n == 0 || n > 128 || jnet_address_ipv6_parse(buf, out) != JNET_OK) {
        return 0;
    }
    *bits = (uint8_t)n;
    return 1;
}

static int parse_routing(const char *text, int *out)
{
    if (strcmp(text, "tree") == 0 || strcmp(text, "tree_dht") == 0) {
        *out = JNET_NODE_ROUTING_TREE_DHT;
    } else if (strcmp(text, "tree_flood") == 0) {
        *out = JNET_NODE_ROUTING_TREE_FLOOD;
    } else if (strcmp(text, "ironwood") == 0) {
        *out = JNET_NODE_ROUTING_IRONWOOD;
    } else {
        return 0;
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
        cfg->have_identity = cfg->identity[0] != '\0';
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
    {
        int discovery = 0;

        if (jnet_json_get_bool(json, "discovery", &discovery)) {
            cfg->discovery = discovery != 0;
            cfg->have_discovery = 1;
        }
    }
    if (jnet_json_get_string(json, "crypto.mode", cfg->crypto_mode,
                             sizeof(cfg->crypto_mode))) {
        if (!crypto_mode_valid(cfg->crypto_mode)) {
            config_error(err, err_cap, "bad crypto.mode");
            free(json);
            return 0;
        }
        cfg->have_crypto_mode = 1;
    }
    if (jnet_json_get_string(json, "crypto.provider", cfg->crypto_provider,
                             sizeof(cfg->crypto_provider))) {
        if (!crypto_provider_valid(cfg->crypto_provider)) {
            config_error(err, err_cap, "bad crypto.provider");
            free(json);
            return 0;
        }
        cfg->have_crypto_provider = 1;
    }
    if (jnet_json_get_string(json, "crypto.kem", cfg->crypto_kem,
                             sizeof(cfg->crypto_kem))) {
        if ((int)parse_kem_name(cfg->crypto_kem) < 0) {
            config_error(err, err_cap, "bad crypto.kem");
            free(json);
            return 0;
        }
        cfg->have_crypto_kem = 1;
    }
    if (jnet_json_get_string(json, "crypto.aead", cfg->crypto_aead,
                             sizeof(cfg->crypto_aead))) {
        if ((int)parse_aead_name(cfg->crypto_aead) < 0) {
            config_error(err, err_cap, "bad crypto.aead");
            free(json);
            return 0;
        }
        cfg->have_crypto_aead = 1;
    }
    if (jnet_json_get_string(json, "crypto.hash", cfg->crypto_hash,
                             sizeof(cfg->crypto_hash))) {
        if ((int)parse_hash_name(cfg->crypto_hash) < 0) {
            config_error(err, err_cap, "bad crypto.hash");
            free(json);
            return 0;
        }
        cfg->have_crypto_hash = 1;
    }
    if (jnet_json_get_string(json, "crypto.kdf", cfg->crypto_kdf,
                             sizeof(cfg->crypto_kdf))) {
        if ((int)parse_kdf_name(cfg->crypto_kdf) < 0) {
            config_error(err, err_cap, "bad crypto.kdf");
            free(json);
            return 0;
        }
        cfg->have_crypto_kdf = 1;
    }
    if (!load_peers(json, cfg, err, err_cap)) {
        free(json);
        return 0;
    }
    if (jnet_json_get_string(json, "tun.name", cfg->tun_name,
                             sizeof(cfg->tun_name))) {
        cfg->have_tun_name = cfg->tun_name[0] != '\0';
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
        if (cfg->exit_id[0] == '\0') {
            cfg->have_exit = 0;
        } else if (strlen(cfg->exit_id) != 64u) {
            config_error(err, err_cap, "tun.exit must be 64 hex chars");
            free(json);
            return 0;
        } else {
            cfg->have_exit = 1;
        }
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
        if (cfg->socks_host[0] == '\0') {
            cfg->have_socks = 0;
        } else {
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
    }
    if (jnet_json_get_string(json, "api.http", cfg->api_http_host,
                             sizeof(cfg->api_http_host))) {
        if (cfg->api_http_host[0] == '\0') {
            cfg->have_api_http = 0;
        } else {
            char host[256];
            uint16_t port;

            if (!jnet_json_parse_endpoint(cfg->api_http_host, host,
                                          sizeof(host), &port)) {
                config_error(err, err_cap, "bad api.http endpoint");
                free(json);
                return 0;
            }
            snprintf(cfg->api_http_host, sizeof(cfg->api_http_host), "%s",
                     host);
            cfg->api_http_port = port;
            cfg->have_api_http = 1;
        }
    }
    if (jnet_json_get_string(json, "api.unix", cfg->api_unix,
                             sizeof(cfg->api_unix))) {
        cfg->have_api_unix = cfg->api_unix[0] != '\0';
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
    if (jnet_json_get_uint64(json, "rate_limit.candidate_pps", &value)) {
        if (value > 65535u) {
            config_error(err, err_cap, "rate_limit.candidate_pps out of range");
            free(json);
            return 0;
        }
        cfg->rate_limit_candidate_pps = (uint32_t)value;
        cfg->have_rate_limit_candidate = 1;
    }
    if (jnet_json_get_uint64(json, "rate_limit.key_pps", &value)) {
        if (value > 65535u) {
            config_error(err, err_cap, "rate_limit.key_pps out of range");
            free(json);
            return 0;
        }
        cfg->rate_limit_key_pps = (uint32_t)value;
        cfg->have_rate_limit_key = 1;
    }
    if (jnet_json_get_uint64(json, "rate_limit.lookup_pps", &value)) {
        if (value > 65535u) {
            config_error(err, err_cap, "rate_limit.lookup_pps out of range");
            free(json);
            return 0;
        }
        cfg->rate_limit_lookup_pps = (uint32_t)value;
        cfg->have_rate_limit_lookup = 1;
    }
    if (jnet_json_get_uint64(json, "rate_limit.announce_pps", &value)) {
        if (value > 65535u) {
            config_error(err, err_cap, "rate_limit.announce_pps out of range");
            free(json);
            return 0;
        }
        cfg->rate_limit_announce_pps = (uint32_t)value;
        cfg->have_rate_limit_announce = 1;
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
    {
        struct {
            const char *name;
            uint32_t *value;
            int *have;
        } timers[] = {
            { "keepalive_ms", &cfg->keepalive_ms, &cfg->have_keepalive },
            { "rtt_interval_ms", &cfg->rtt_interval_ms,
              &cfg->have_rtt_interval },
            { "announce_interval_ms", &cfg->announce_interval_ms,
              &cfg->have_announce_interval },
            { "heartbeat_interval_ms", &cfg->heartbeat_interval_ms,
              &cfg->have_heartbeat_interval },
            { "key_ttl_ms", &cfg->key_ttl_ms, &cfg->have_key_ttl },
            { "parent_timeout_ms", &cfg->parent_timeout_ms,
              &cfg->have_parent_timeout },
            { "stream_idle_ms", &cfg->stream_idle_ms,
              &cfg->have_stream_idle },
            { "lookup_timeout_ms", &cfg->lookup_timeout_ms,
              &cfg->have_lookup_timeout },
            { "delivery_timeout_ms", &cfg->delivery_timeout_ms,
              &cfg->have_delivery_timeout },
            { "idle_timeout_ms", &cfg->idle_timeout_ms,
              &cfg->have_idle_timeout },
            { "handshake_timeout_ms", &cfg->handshake_timeout_ms,
              &cfg->have_handshake_timeout },
            { "rekey_interval_ms", &cfg->rekey_interval_ms,
              &cfg->have_rekey_interval }
        };
        size_t i;

        for (i = 0; i < sizeof(timers) / sizeof(timers[0]); ++i) {
            int rc = read_u32(json, timers[i].name, timers[i].value);

            if (rc < 0) {
                config_error(err, err_cap, "timer value out of range");
                free(json);
                return 0;
            }
            if (rc > 0) {
                *timers[i].have = 1;
            }
        }
    }
    if (jnet_json_get_uint64(json, "max_links", &value)) {
        if (value == 0 || value > JNET_NODE_MAX_LINKS) {
            config_error(err, err_cap, "max_links out of range");
            free(json);
            return 0;
        }
        cfg->max_links = (uint16_t)value;
        cfg->have_max_links = 1;
    }
    if (jnet_json_get_uint64(json, "max_streams", &value)) {
        if (value == 0 || value > 64u) {
            config_error(err, err_cap, "max_streams out of range");
            free(json);
            return 0;
        }
        cfg->max_streams = (uint16_t)value;
        cfg->have_max_streams = 1;
    }
    if (jnet_json_get_uint64(json, "max_keys", &value)) {
        if (value == 0 || value > 64u) {
            config_error(err, err_cap, "max_keys out of range");
            free(json);
            return 0;
        }
        cfg->max_keys = (uint16_t)value;
        cfg->have_max_keys = 1;
    }
    if (jnet_json_get_uint64(json, "lookup_ttl", &value)) {
        if (value == 0 || value > 255u) {
            config_error(err, err_cap, "lookup_ttl out of range");
            free(json);
            return 0;
        }
        cfg->lookup_ttl = (uint8_t)value;
        cfg->have_lookup_ttl = 1;
    }
    if (jnet_json_get_uint64(json, "max_hops", &value)) {
        if (value == 0 || value > 255u) {
            config_error(err, err_cap, "max_hops out of range");
            free(json);
            return 0;
        }
        cfg->max_hops = (uint8_t)value;
        cfg->have_max_hops = 1;
    }
    {
        struct {
            const char *name;
            uint8_t *value;
            int *have;
        } flags[] = {
            { "disable_bloom_data", &cfg->disable_bloom_data,
              &cfg->have_disable_bloom_data },
            { "disable_route_ack", &cfg->disable_route_ack,
              &cfg->have_disable_route_ack },
            { "auto_punch", &cfg->auto_punch, &cfg->have_auto_punch },
            { "disable_e2e", &cfg->disable_e2e, &cfg->have_disable_e2e },
            { "disable_sessions", &cfg->disable_sessions,
              &cfg->have_disable_sessions }
        };
        size_t i;

        for (i = 0; i < sizeof(flags) / sizeof(flags[0]); ++i) {
            int flag = 0;

            if (jnet_json_get_bool(json, flags[i].name, &flag)) {
                *flags[i].value = flag != 0 ? 1u : 0u;
                *flags[i].have = 1;
            }
        }
    }
    {
        char routing[32];

        if (jnet_json_get_string(json, "routing", routing, sizeof(routing))) {
            if (!parse_routing(routing, &cfg->routing)) {
                config_error(err, err_cap, "unknown routing backend");
                free(json);
                return 0;
            }
            cfg->have_routing = 1;
        }
    }
    {
        char transport[16];

        if (jnet_json_get_string(json, "transport", transport,
                                 sizeof(transport))) {
            if (strcmp(transport, "tcp") == 0) {
                cfg->transport = JNET_TRANSPORT_TCP;
            } else if (strcmp(transport, "udp") == 0) {
                cfg->transport = JNET_TRANSPORT_UDP;
            } else if (strcmp(transport, "quic") == 0 &&
                       jnet_transport_has_quic()) {
                cfg->transport = JNET_TRANSPORT_QUIC;
            } else {
                config_error(err, err_cap, "unknown transport");
                free(json);
                return 0;
            }
            cfg->have_transport = 1;
        }
    }
    if (jnet_json_get_string(json, "control_token", cfg->control_token,
                             sizeof(cfg->control_token))) {
        cfg->have_control_token = 1;
    }
    if (jnet_json_get_string(json, "blocklist_file", cfg->blocklist_file,
                             sizeof(cfg->blocklist_file))) {
        cfg->have_blocklist_file = 1;
    }
    {
        char prefix[80];

        if (jnet_json_get_string(json, "address.prefix", prefix,
                                 sizeof(prefix))) {
            if (prefix[0] == '\0') {
                cfg->have_address_prefix = 0;
            } else if (!parse_prefix(prefix, cfg->address_prefix,
                                     &cfg->address_prefix_bits)) {
                config_error(err, err_cap, "bad address.prefix");
                free(json);
                return 0;
            } else {
                cfg->have_address_prefix = 1;
            }
        }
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

void jnet_tool_config_apply_node(const jnet_tool_config *cfg,
                                 jnet_node_config *node_cfg)
{
    if (cfg == NULL || node_cfg == NULL) {
        return;
    }
    if (cfg->have_keepalive) {
        node_cfg->keepalive_ms = cfg->keepalive_ms;
    }
    if (cfg->have_rtt_interval) {
        node_cfg->rtt_interval_ms = cfg->rtt_interval_ms;
    }
    if (cfg->have_announce_interval) {
        node_cfg->announce_interval_ms = cfg->announce_interval_ms;
    }
    if (cfg->have_heartbeat_interval) {
        node_cfg->heartbeat_interval_ms = cfg->heartbeat_interval_ms;
    }
    if (cfg->have_parent_timeout) {
        node_cfg->parent_timeout_ms = cfg->parent_timeout_ms;
    }
    if (cfg->have_stream_idle) {
        node_cfg->stream_idle_ms = cfg->stream_idle_ms;
    }
    if (cfg->have_lookup_timeout) {
        node_cfg->lookup_timeout_ms = cfg->lookup_timeout_ms;
    }
    if (cfg->have_delivery_timeout) {
        node_cfg->delivery_timeout_ms = cfg->delivery_timeout_ms;
    }
    if (cfg->have_rate_limit_candidate) {
        node_cfg->rate_limit_candidate_pps =
            (uint16_t)cfg->rate_limit_candidate_pps;
    }
    if (cfg->have_rate_limit_key) {
        node_cfg->rate_limit_key_pps = (uint16_t)cfg->rate_limit_key_pps;
    }
    if (cfg->have_rate_limit_lookup) {
        node_cfg->rate_limit_lookup_pps =
            (uint16_t)cfg->rate_limit_lookup_pps;
    }
    if (cfg->have_rate_limit_announce) {
        node_cfg->rate_limit_announce_pps =
            (uint16_t)cfg->rate_limit_announce_pps;
    }
    if (cfg->have_idle_timeout) {
        node_cfg->idle_timeout_ms = cfg->idle_timeout_ms;
    }
    if (cfg->have_handshake_timeout) {
        node_cfg->handshake_timeout_ms = cfg->handshake_timeout_ms;
    }
    if (cfg->have_rekey_interval) {
        node_cfg->rekey_interval_ms = cfg->rekey_interval_ms;
    }
    if (cfg->have_max_links) {
        node_cfg->max_links = cfg->max_links;
    }
    if (cfg->have_max_streams) {
        node_cfg->max_streams = cfg->max_streams;
    }
    if (cfg->have_max_keys) {
        node_cfg->max_keys = cfg->max_keys;
    }
    if (cfg->have_key_ttl) {
        node_cfg->key_ttl_ms = cfg->key_ttl_ms;
    }
    if (cfg->have_lookup_ttl) {
        node_cfg->lookup_ttl = cfg->lookup_ttl;
    }
    if (cfg->have_max_hops) {
        node_cfg->max_hops = cfg->max_hops;
    }
    if (cfg->have_disable_bloom_data) {
        node_cfg->disable_bloom_data = cfg->disable_bloom_data;
    }
    if (cfg->have_disable_route_ack) {
        node_cfg->disable_route_ack = cfg->disable_route_ack;
    }
    if (cfg->have_auto_punch) {
        node_cfg->auto_punch = cfg->auto_punch;
    }
    if (cfg->have_disable_e2e) {
        node_cfg->disable_e2e = cfg->disable_e2e;
    }
    if (cfg->have_disable_sessions) {
        node_cfg->disable_sessions = cfg->disable_sessions;
    }
    if (cfg->have_routing) {
        node_cfg->routing = (jnet_node_routing)cfg->routing;
    }
    if (cfg->have_transport) {
        node_cfg->transport = (jnet_transport_kind)cfg->transport;
    }
    if (cfg->have_control_token) {
        node_cfg->control_token = cfg->control_token;
    }
    if (cfg->have_blocklist_file) {
        snprintf(node_cfg->blocklist_file, sizeof(node_cfg->blocklist_file),
                 "%s", cfg->blocklist_file);
    }
    if (cfg->have_address_prefix) {
        memcpy(node_cfg->address_prefix, cfg->address_prefix,
               sizeof(node_cfg->address_prefix));
        node_cfg->address_prefix_bits = cfg->address_prefix_bits;
    }
    if (cfg->have_crypto_kem) {
        node_cfg->kem_alg = parse_kem_name(cfg->crypto_kem);
    }
    if (cfg->have_crypto_aead) {
        node_cfg->aead_alg = parse_aead_name(cfg->crypto_aead);
    }
    if (cfg->have_crypto_hash) {
        node_cfg->hash_alg = parse_hash_name(cfg->crypto_hash);
    }
    if (cfg->have_crypto_kdf) {
        node_cfg->kdf_alg = parse_kdf_name(cfg->crypto_kdf);
    }
}

void jnet_tool_config_apply_env(const jnet_tool_config *cfg)
{
    if (cfg == NULL) {
        return;
    }
    if (cfg->have_crypto_mode &&
        strcmp(cfg->crypto_mode, "default") != 0) {
        set_env_if_unset("JNET_CRYPTO", cfg->crypto_mode);
    }
    if (cfg->have_crypto_provider &&
        strcmp(cfg->crypto_provider, "auto") != 0) {
        set_env_if_unset("JNET_CRYPTO_PROVIDER", cfg->crypto_provider);
    }
}

static const char *routing_name(int routing)
{
    switch (routing) {
    case JNET_NODE_ROUTING_TREE_DHT:
        return "tree_dht";
    case JNET_NODE_ROUTING_TREE_FLOOD:
        return "tree_flood";
    case JNET_NODE_ROUTING_IRONWOOD:
    default:
        return "ironwood";
    }
}

static const char *transport_name(int transport)
{
    switch (transport) {
    case JNET_TRANSPORT_UDP:
        return "udp";
    case JNET_TRANSPORT_QUIC:
        return "quic";
    case JNET_TRANSPORT_TCP:
    default:
        return "tcp";
    }
}

static const char *json_bool(int v)
{
    return v ? "true" : "false";
}

void jnet_tool_config_write_default(FILE *out)
{
    jnet_identity identity;
    jnet_node_config n;
    uint32_t max_links;
    uint32_t max_streams;
    uint32_t max_keys;
    uint32_t lookup_ttl;
    uint32_t max_hops;
    uint32_t cover_size;

    if (out == NULL) {
        return;
    }
    memset(&identity, 0, sizeof(identity));
    n = jnet_node_config_default(&identity);
    max_links = n.max_links != 0 ? n.max_links : JNET_NODE_MAX_LINKS;
    max_streams = n.max_streams != 0 ? n.max_streams : 16u;
    max_keys = n.max_keys != 0 ? n.max_keys : 16u;
    lookup_ttl = n.lookup_ttl != 0 ? n.lookup_ttl : 16u;
    max_hops = n.max_hops != 0 ? n.max_hops : 32u;
    cover_size = n.cover_size != 0 ? n.cover_size : 512u;

    fprintf(out,
            "{\n"
            "  \"identity\": \"node.id\",\n"
            "  \"listen\": 7500,\n"
            "  \"peers\": [],\n"
            "  \"discovery\": true,\n"
            "  \"seconds\": 0,\n"
            "\n"
            "  \"crypto\": {\n"
            "    \"mode\": \"default\",\n"
            "    \"provider\": \"auto\",\n"
            "    \"kem\": \"auto\",\n"
            "    \"aead\": \"chacha20-poly1305\",\n"
            "    \"hash\": \"sha256\",\n"
            "    \"kdf\": \"hkdf-sha256\"\n"
            "  },\n"
            "\n"
            "  \"tun\": {\n"
            "    \"name\": \"jnet0\",\n"
            "    \"mtu\": 1280,\n"
            "    \"install_routes\": false,\n"
            "    \"exit\": \"\",\n"
            "    \"exit_secret\": \"\",\n"
            "    \"exit_allow\": [],\n"
            "    \"exit_deny\": []\n"
            "  },\n"
            "\n"
            "  \"socks\": \"127.0.0.1:1080\",\n"
            "  \"api\": {\n"
            "    \"http\": \"\",\n"
            "    \"unix\": \"\",\n"
            "    \"token\": \"\"\n"
            "  },\n"
            "\n"
            "  \"cover\": {\n"
            "    \"interval_ms\": %llu,\n"
            "    \"size\": %u\n"
            "  },\n"
            "  \"path_delay_max_ms\": %llu,\n"
            "\n"
            "  \"keepalive_ms\": %llu,\n"
            "  \"rtt_interval_ms\": %llu,\n"
            "  \"announce_interval_ms\": %llu,\n"
            "  \"heartbeat_interval_ms\": %llu,\n"
            "  \"parent_timeout_ms\": %llu,\n"
            "  \"stream_idle_ms\": %llu,\n"
            "  \"lookup_timeout_ms\": %llu,\n"
            "  \"delivery_timeout_ms\": %llu,\n"
            "  \"idle_timeout_ms\": %llu,\n"
            "  \"handshake_timeout_ms\": %llu,\n"
            "  \"rekey_interval_ms\": %llu,\n"
            "\n"
            "  \"rate_limit\": {\n"
            "    \"candidate_pps\": %u,\n"
            "    \"key_pps\": %u,\n"
            "    \"lookup_pps\": %u,\n"
            "    \"announce_pps\": %u\n"
            "  },\n"
            "\n"
            "  \"max_links\": %lu,\n"
            "  \"max_streams\": %lu,\n"
            "  \"max_keys\": %lu,\n"
            "  \"key_ttl_ms\": %llu,\n"
            "  \"lookup_ttl\": %lu,\n"
            "  \"max_hops\": %lu,\n"
            "\n"
            "  \"disable_bloom_data\": %s,\n"
            "  \"disable_route_ack\": %s,\n"
            "  \"auto_punch\": %s,\n"
            "  \"disable_e2e\": %s,\n"
            "  \"disable_sessions\": %s,\n"
            "\n"
            "  \"routing\": \"%s\",\n"
            "  \"transport\": \"%s\",\n"
            "\n"
            "  \"control_token\": \"\",\n"
            "  \"blocklist_file\": \"\",\n"
            "  \"address\": {\n"
            "    \"prefix\": \"\"\n"
            "  },\n"
            "  \"map\": [],\n"
            "  \"map4\": []\n"
            "}\n",
            (unsigned long long)n.cover_interval_ms, (unsigned)cover_size,
            (unsigned long long)n.path_delay_max_ms,
            (unsigned long long)n.keepalive_ms,
            (unsigned long long)n.rtt_interval_ms,
            (unsigned long long)n.announce_interval_ms,
            (unsigned long long)n.heartbeat_interval_ms,
            (unsigned long long)n.parent_timeout_ms,
            (unsigned long long)n.stream_idle_ms,
            (unsigned long long)n.lookup_timeout_ms,
            (unsigned long long)n.delivery_timeout_ms,
            (unsigned long long)n.idle_timeout_ms,
            (unsigned long long)n.handshake_timeout_ms,
            (unsigned long long)n.rekey_interval_ms,
            (unsigned)n.rate_limit_candidate_pps,
            (unsigned)n.rate_limit_key_pps,
            (unsigned)n.rate_limit_lookup_pps,
            (unsigned)n.rate_limit_announce_pps, (unsigned long)max_links,
            (unsigned long)max_streams, (unsigned long)max_keys,
            (unsigned long long)n.key_ttl_ms, (unsigned long)lookup_ttl,
            (unsigned long)max_hops, json_bool(n.disable_bloom_data),
            json_bool(n.disable_route_ack), json_bool(n.auto_punch),
            json_bool(n.disable_e2e), json_bool(n.disable_sessions),
            routing_name(n.routing), transport_name(n.transport));
}
