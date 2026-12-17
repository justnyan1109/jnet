#include "jnet_config.h"
#include "lua_alloc.h"

#include <jnet/jnet.h>

#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CONFIG_MAX_FILE_SIZE   (1024u * 1024u)
#define CONFIG_MAX_INSTRUCTIONS 5000000u
#define CONFIG_HOOK_STEP       100000u
#define CONFIG_LUA_MEMORY_LIMIT (16u * 1024u * 1024u)

static void config_error(char *err, size_t cap, const char *what)
{
    if (err != NULL && cap != 0) {
        snprintf(err, cap, "%s", what);
    }
}

static void config_error_path(char *err, size_t cap, const char *path)
{
    if (err != NULL && cap != 0) {
        snprintf(err, cap, "bad %s", path);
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
    cfg->seconds = 0;
    snprintf(cfg->crypto_mode, sizeof(cfg->crypto_mode), "default");
    cfg->have_crypto_mode = 1;
}

static void config_hook(lua_State *L, lua_Debug *ar)
{
    size_t *steps = (size_t *)lua_getextraspace(L);

    (void)ar;
    *steps += CONFIG_HOOK_STEP;
    if (*steps > CONFIG_MAX_INSTRUCTIONS) {
        lua_sethook(L, NULL, 0, 0);
        luaL_error(L, "config execution limit exceeded");
    }
}

static int config_env_allowed(const char *name)
{
    return name != NULL && strncmp(name, "JNET_", 5) == 0;
}

static int lua_jnet_env(lua_State *L)
{
    const char *name = luaL_checkstring(L, 1);
    const char *value;

    if (!config_env_allowed(name)) {
        lua_pushnil(L);
        return 1;
    }
    value = getenv(name);
    if (value == NULL) {
        lua_pushnil(L);
    } else {
        lua_pushstring(L, value);
    }
    return 1;
}

static void open_sandbox(lua_State *L)
{
    static const char *const blocked[] = {
        "os", "io", "package", "debug", "coroutine", "require",
        "dofile", "loadfile", "load", "print", "warn", "collectgarbage"
    };
    size_t i;

    luaL_openlibs(L);
    for (i = 0; i < sizeof(blocked) / sizeof(blocked[0]); ++i) {
        lua_pushnil(L);
        lua_setglobal(L, blocked[i]);
    }
    lua_newtable(L);
    lua_pushcfunction(L, lua_jnet_env);
    lua_setfield(L, -2, "env");
    lua_setglobal(L, "jnet");
}

/* Config data is plain data: never invoke __index/__newindex metamethods. */
static void raw_getfield(lua_State *L, int table, const char *key)
{
    table = lua_absindex(L, table);
    lua_pushstring(L, key);
    lua_rawget(L, table);
}

static int push_path(lua_State *L, int root, const char *path)
{
    const char *dot = strchr(path, '.');
    char key[64];
    size_t key_len;
    int idx;

    if (!lua_istable(L, root)) {
        return 0;
    }
    if (dot == NULL) {
        raw_getfield(L, root, path);
        if (lua_isnil(L, -1)) {
            lua_pop(L, 1);
            return 0;
        }
        return 1;
    }
    key_len = (size_t)(dot - path);
    if (key_len == 0 || key_len >= sizeof(key)) {
        return 0;
    }
    memcpy(key, path, key_len);
    key[key_len] = '\0';
    raw_getfield(L, root, key);
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        return 0;
    }
    idx = lua_gettop(L);
    if (push_path(L, idx, dot + 1)) {
        lua_remove(L, idx);
        return 1;
    }
    lua_pop(L, 1);
    return 0;
}

static int lua_cfg_string(lua_State *L, int root, const char *path, char *out,
                          size_t cap, char *err, size_t err_cap)
{
    size_t len;
    const char *s;

    if (!push_path(L, root, path)) {
        return 0;
    }
    if (lua_type(L, -1) != LUA_TSTRING) {
        lua_pop(L, 1);
        config_error_path(err, err_cap, path);
        return -1;
    }
    s = lua_tolstring(L, -1, &len);
    if (len >= cap) {
        lua_pop(L, 1);
        config_error_path(err, err_cap, path);
        return -1;
    }
    memcpy(out, s, len + 1u);
    lua_pop(L, 1);
    return 1;
}

static int lua_cfg_bool(lua_State *L, int root, const char *path, int *out,
                        char *err, size_t err_cap)
{
    if (!push_path(L, root, path)) {
        return 0;
    }
    if (lua_type(L, -1) != LUA_TBOOLEAN) {
        lua_pop(L, 1);
        config_error_path(err, err_cap, path);
        return -1;
    }
    *out = lua_toboolean(L, -1) != 0;
    lua_pop(L, 1);
    return 1;
}

static int lua_cfg_int(lua_State *L, int root, const char *path,
                       lua_Integer min, lua_Integer max, lua_Integer *out,
                       char *err, size_t err_cap)
{
    lua_Integer value;

    if (!push_path(L, root, path)) {
        return 0;
    }
    if (!lua_isinteger(L, -1)) {
        lua_pop(L, 1);
        config_error_path(err, err_cap, path);
        return -1;
    }
    value = lua_tointeger(L, -1);
    lua_pop(L, 1);
    if (value < min || value > max) {
        if (err != NULL && err_cap != 0) {
            snprintf(err, err_cap, "%s out of range", path);
        }
        return -1;
    }
    *out = value;
    return 1;
}

static int load_string_array_lua(lua_State *L, int root, const char *path,
                                 char out[][128], size_t *count, size_t max,
                                 char *err, size_t err_cap)
{
    size_t n;
    size_t i;
    int table;
    int rc = 0;

    if (!push_path(L, root, path)) {
        return 1;
    }
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        config_error_path(err, err_cap, path);
        return 0;
    }
    table = lua_gettop(L);
    n = lua_rawlen(L, table);
    if (n > max) {
        config_error(err, err_cap, "too many map entries");
        goto done;
    }
    for (i = 0; i < n; ++i) {
        size_t len;
        const char *s;

        lua_rawgeti(L, table, (lua_Integer)(i + 1u));
        if (lua_type(L, -1) != LUA_TSTRING) {
            lua_pop(L, 1);
            config_error(err, err_cap, "bad map entry");
            goto done;
        }
        s = lua_tolstring(L, -1, &len);
        if (len >= 128u) {
            lua_pop(L, 1);
            config_error(err, err_cap, "bad map entry");
            goto done;
        }
        memcpy(out[*count], s, len + 1u);
        ++*count;
        lua_pop(L, 1);
    }
    rc = 1;
done:
    lua_pop(L, 1);
    return rc;
}

static int load_peers_lua(lua_State *L, int root, jnet_tool_config *cfg,
                          char *err, size_t err_cap)
{
    size_t n;
    size_t i;
    int table;
    int rc = 0;

    if (!push_path(L, root, "peers")) {
        return 1;
    }
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        config_error_path(err, err_cap, "peers");
        return 0;
    }
    table = lua_gettop(L);
    n = lua_rawlen(L, table);
    if (n > JNET_TOOL_MAX_PEERS) {
        config_error(err, err_cap, "too many peers");
        goto done;
    }
    for (i = 0; i < n; ++i) {
        char host[256];
        uint16_t port = 0;

        lua_rawgeti(L, table, (lua_Integer)(i + 1u));
        if (lua_type(L, -1) == LUA_TSTRING) {
            char text[320];
            size_t len;
            const char *s = lua_tolstring(L, -1, &len);

            if (len >= sizeof(text)) {
                lua_pop(L, 1);
                config_error(err, err_cap, "bad peers entry");
                goto done;
            }
            memcpy(text, s, len + 1u);
            if (!jnet_json_parse_endpoint(text, host, sizeof(host), &port)) {
                lua_pop(L, 1);
                config_error(err, err_cap, "bad peers entry");
                goto done;
            }
        } else if (lua_istable(L, -1)) {
            int entry = lua_gettop(L);
            lua_Integer p = 0;
            size_t len;

            raw_getfield(L, entry, "host");
            if (lua_type(L, -1) != LUA_TSTRING) {
                lua_pop(L, 2);
                config_error(err, err_cap, "bad peers entry");
                goto done;
            }
            {
                const char *s = lua_tolstring(L, -1, &len);

                if (len == 0 || len >= sizeof(host)) {
                    lua_pop(L, 2);
                    config_error(err, err_cap, "bad peers entry");
                    goto done;
                }
                memcpy(host, s, len + 1u);
            }
            lua_pop(L, 1);
            raw_getfield(L, entry, "port");
            if (!lua_isinteger(L, -1)) {
                lua_pop(L, 2);
                config_error(err, err_cap, "bad peers entry");
                goto done;
            }
            p = lua_tointeger(L, -1);
            if (p <= 0 || p > 65535) {
                lua_pop(L, 2);
                config_error(err, err_cap, "bad peers entry");
                goto done;
            }
            port = (uint16_t)p;
            lua_pop(L, 1);
        } else {
            lua_pop(L, 1);
            config_error(err, err_cap, "bad peers entry");
            goto done;
        }
        lua_pop(L, 1);
        snprintf(cfg->peers[cfg->peer_count].host,
                 sizeof(cfg->peers[cfg->peer_count].host), "%s", host);
        cfg->peers[cfg->peer_count].port = port;
        ++cfg->peer_count;
    }
    rc = 1;
done:
    lua_pop(L, 1);
    return rc;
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
    if (size < 0 || (unsigned long)size > CONFIG_MAX_FILE_SIZE) {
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
    } else if (strcmp(text, "ironwood_mesh") == 0) {
        *out = JNET_NODE_ROUTING_IRONWOOD_MESH;
    } else if (strcmp(text, "mesh") == 0) {
        *out = JNET_NODE_ROUTING_MESH;
    } else {
        return 0;
    }
    return 1;
}

static lua_State *open_config_state(const char *path, char *err,
                                    size_t err_cap)
{
    char *src = NULL;
    size_t src_len = 0;
    size_t off = 0;
    lua_State *L;

    if (!read_file(path, &src, &src_len, err, err_cap)) {
        return NULL;
    }
    L = jnet_lua_newstate_limited(CONFIG_LUA_MEMORY_LIMIT);
    if (L == NULL) {
        free(src);
        config_error(err, err_cap, "out of memory");
        return NULL;
    }
    *(size_t *)lua_getextraspace(L) = 0;
    open_sandbox(L);
    lua_sethook(L, config_hook, LUA_MASKCOUNT, (int)CONFIG_HOOK_STEP);
    if (src_len >= 3u && (unsigned char)src[0] == 0xefu &&
        (unsigned char)src[1] == 0xbbu && (unsigned char)src[2] == 0xbfu) {
        off = 3u;
    }
    if (luaL_loadbufferx(L, src + off, src_len - off, path, "t") != LUA_OK) {
        config_error(err, err_cap, lua_tostring(L, -1));
        jnet_lua_close_limited(L);
        free(src);
        return NULL;
    }
    free(src);
    if (lua_pcall(L, 0, 1, 0) != LUA_OK) {
        config_error(err, err_cap, lua_tostring(L, -1));
        jnet_lua_close_limited(L);
        return NULL;
    }
    if (!lua_istable(L, -1)) {
        config_error(err, err_cap, "config must return a table");
        jnet_lua_close_limited(L);
        return NULL;
    }
    return L;
}

int jnet_tool_config_from_lua(lua_State *L, int root, jnet_tool_config *cfg,
                              char *err, size_t err_cap)
{
    int ok = 0;
    int rc;
    lua_Integer value = 0;

    rc = lua_cfg_string(L, root, "identity", cfg->identity,
                        sizeof(cfg->identity), err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->have_identity = cfg->identity[0] != '\0';
    }
    rc = lua_cfg_int(L, root, "listen", 0, 65535, &value, err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->listen_port = (uint16_t)value;
        cfg->have_listen = 1;
    }
    rc = lua_cfg_int(L, root, "seconds", 0, 31536000, &value, err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->seconds = (int)value;
        cfg->have_seconds = 1;
    }
    {
        int discovery = 0;

        rc = lua_cfg_bool(L, root, "discovery", &discovery, err, err_cap);
        if (rc < 0) {
            goto done;
        }
        if (rc > 0) {
            cfg->discovery = discovery;
            cfg->have_discovery = 1;
        }
    }
    rc = lua_cfg_string(L, root, "crypto.mode", cfg->crypto_mode,
                        sizeof(cfg->crypto_mode), err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        if (!crypto_mode_valid(cfg->crypto_mode)) {
            config_error(err, err_cap, "bad crypto.mode");
            goto done;
        }
        cfg->have_crypto_mode = 1;
    }
    rc = lua_cfg_string(L, root, "crypto.provider", cfg->crypto_provider,
                        sizeof(cfg->crypto_provider), err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        if (!crypto_provider_valid(cfg->crypto_provider)) {
            config_error(err, err_cap, "bad crypto.provider");
            goto done;
        }
        cfg->have_crypto_provider = 1;
    }
    rc = lua_cfg_string(L, root, "crypto.kem", cfg->crypto_kem,
                        sizeof(cfg->crypto_kem), err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        if ((int)parse_kem_name(cfg->crypto_kem) < 0) {
            config_error(err, err_cap, "bad crypto.kem");
            goto done;
        }
        cfg->have_crypto_kem = 1;
    }
    rc = lua_cfg_string(L, root, "crypto.aead", cfg->crypto_aead,
                        sizeof(cfg->crypto_aead), err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        if ((int)parse_aead_name(cfg->crypto_aead) < 0) {
            config_error(err, err_cap, "bad crypto.aead");
            goto done;
        }
        cfg->have_crypto_aead = 1;
    }
    rc = lua_cfg_string(L, root, "crypto.hash", cfg->crypto_hash,
                        sizeof(cfg->crypto_hash), err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        if ((int)parse_hash_name(cfg->crypto_hash) < 0) {
            config_error(err, err_cap, "bad crypto.hash");
            goto done;
        }
        cfg->have_crypto_hash = 1;
    }
    rc = lua_cfg_string(L, root, "crypto.kdf", cfg->crypto_kdf,
                        sizeof(cfg->crypto_kdf), err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        if ((int)parse_kdf_name(cfg->crypto_kdf) < 0) {
            config_error(err, err_cap, "bad crypto.kdf");
            goto done;
        }
        cfg->have_crypto_kdf = 1;
    }
    if (!load_peers_lua(L, root, cfg, err, err_cap)) {
        goto done;
    }
    rc = lua_cfg_string(L, root, "tun.name", cfg->tun_name,
                        sizeof(cfg->tun_name), err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->have_tun_name = cfg->tun_name[0] != '\0';
    }
    {
        int tun_enabled = 0;

        rc = lua_cfg_bool(L, root, "tun.enabled", &tun_enabled, err,
                          err_cap);
        if (rc < 0) {
            goto done;
        }
        if (rc > 0) {
            cfg->tun_enabled = tun_enabled;
            cfg->have_tun_enabled = 1;
        }
    }
    {
        int install_routes = 0;

        rc = lua_cfg_bool(L, root, "tun.install_routes", &install_routes, err,
                          err_cap);
        if (rc < 0) {
            goto done;
        }
        if (rc > 0) {
            cfg->install_routes = install_routes;
            cfg->have_install_routes = 1;
        }
    }
    rc = lua_cfg_int(L, root, "tun.mtu", 1280, JNET_SESSION_MAX_PAYLOAD,
                     &value, err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->mtu = (uint16_t)value;
        cfg->have_mtu = 1;
    }
    rc = lua_cfg_string(L, root, "tun.exit", cfg->exit_id,
                        sizeof(cfg->exit_id), err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        if (cfg->exit_id[0] == '\0') {
            cfg->have_exit = 0;
        } else if (strlen(cfg->exit_id) != 64u) {
            config_error(err, err_cap, "tun.exit must be 64 hex chars");
            goto done;
        } else {
            cfg->have_exit = 1;
        }
    }
    rc = lua_cfg_string(L, root, "tun.exit_secret", cfg->exit_secret,
                        sizeof(cfg->exit_secret), err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->have_exit_secret = cfg->exit_secret[0] != '\0';
    }
    if (!load_string_array_lua(L, root, "tun.exit_allow", cfg->exit_allow,
                               &cfg->exit_allow_count, JNET_TOOL_MAX_MAPS, err,
                               err_cap) ||
        !load_string_array_lua(L, root, "tun.exit_deny", cfg->exit_deny,
                               &cfg->exit_deny_count, JNET_TOOL_MAX_MAPS, err,
                               err_cap)) {
        goto done;
    }
    rc = lua_cfg_string(L, root, "socks", cfg->socks_host,
                        sizeof(cfg->socks_host), err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        if (cfg->socks_host[0] == '\0') {
            cfg->have_socks = 0;
        } else {
            char *colon = strrchr(cfg->socks_host, ':');
            char *end = NULL;
            unsigned long port;

            if (colon == NULL) {
                config_error(err, err_cap, "bad socks endpoint");
                goto done;
            }
            *colon = '\0';
            port = strtoul(colon + 1, &end, 10);
            if (end == colon + 1 || *end != '\0' || port == 0 ||
                port > 65535) {
                config_error(err, err_cap, "bad socks port");
                goto done;
            }
            cfg->socks_port = (uint16_t)port;
            cfg->have_socks = 1;
        }
    }
    rc = lua_cfg_string(L, root, "api.http", cfg->api_http_host,
                        sizeof(cfg->api_http_host), err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        if (cfg->api_http_host[0] == '\0') {
            cfg->have_api_http = 0;
        } else {
            char host[256];
            uint16_t port;

            if (!jnet_json_parse_endpoint(cfg->api_http_host, host,
                                          sizeof(host), &port)) {
                config_error(err, err_cap, "bad api.http endpoint");
                goto done;
            }
            snprintf(cfg->api_http_host, sizeof(cfg->api_http_host), "%s",
                     host);
            cfg->api_http_port = port;
            cfg->have_api_http = 1;
        }
    }
    rc = lua_cfg_string(L, root, "api.unix", cfg->api_unix,
                        sizeof(cfg->api_unix), err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->have_api_unix = cfg->api_unix[0] != '\0';
    }
    rc = lua_cfg_string(L, root, "api.token", cfg->api_token,
                        sizeof(cfg->api_token), err, err_cap);
    if (rc < 0) {
        goto done;
    }
    rc = lua_cfg_int(L, root, "cover.interval_ms", 0, 0xffffffffLL, &value,
                     err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->cover_interval_ms = (uint32_t)value;
        cfg->have_cover = 1;
    }
    rc = lua_cfg_int(L, root, "cover.size", 1, 4096, &value, err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->cover_size = (uint16_t)value;
        cfg->have_cover = 1;
    }
    rc = lua_cfg_int(L, root, "rate_limit.candidate_pps", 0, 65535, &value,
                     err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->rate_limit_candidate_pps = (uint32_t)value;
        cfg->have_rate_limit_candidate = 1;
    }
    rc = lua_cfg_int(L, root, "rate_limit.key_pps", 0, 65535, &value, err,
                     err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->rate_limit_key_pps = (uint32_t)value;
        cfg->have_rate_limit_key = 1;
    }
    rc = lua_cfg_int(L, root, "rate_limit.lookup_pps", 0, 65535, &value, err,
                     err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->rate_limit_lookup_pps = (uint32_t)value;
        cfg->have_rate_limit_lookup = 1;
    }
    rc = lua_cfg_int(L, root, "rate_limit.announce_pps", 0, 65535, &value,
                     err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->rate_limit_announce_pps = (uint32_t)value;
        cfg->have_rate_limit_announce = 1;
    }
    rc = lua_cfg_int(L, root, "path_delay_max_ms", 0, 0xffffffffLL, &value,
                     err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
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
            rc = lua_cfg_int(L, root, timers[i].name, 0, 0xffffffffLL,
                             &value, err, err_cap);
            if (rc < 0) {
                goto done;
            }
            if (rc > 0) {
                *timers[i].value = (uint32_t)value;
                *timers[i].have = 1;
            }
        }
    }
    rc = lua_cfg_int(L, root, "max_links", 1, JNET_NODE_MAX_LINKS, &value,
                     err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->max_links = (uint16_t)value;
        cfg->have_max_links = 1;
    }
    rc = lua_cfg_int(L, root, "max_streams", 1, 64, &value, err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->max_streams = (uint16_t)value;
        cfg->have_max_streams = 1;
    }
    rc = lua_cfg_int(L, root, "max_keys", 1, 64, &value, err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->max_keys = (uint16_t)value;
        cfg->have_max_keys = 1;
    }
    rc = lua_cfg_int(L, root, "lookup_ttl", 1, 255, &value, err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->lookup_ttl = (uint8_t)value;
        cfg->have_lookup_ttl = 1;
    }
    rc = lua_cfg_int(L, root, "max_hops", 1, 255, &value, err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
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

            rc = lua_cfg_bool(L, root, flags[i].name, &flag, err, err_cap);
            if (rc < 0) {
                goto done;
            }
            if (rc > 0) {
                *flags[i].value = flag ? 1u : 0u;
                *flags[i].have = 1;
            }
        }
    }
    {
        char routing[32];

        rc = lua_cfg_string(L, root, "routing", routing, sizeof(routing), err,
                            err_cap);
        if (rc < 0) {
            goto done;
        }
        if (rc > 0) {
            if (!parse_routing(routing, &cfg->routing)) {
                config_error(err, err_cap, "unknown routing backend");
                goto done;
            }
            cfg->have_routing = 1;
        }
    }
    {
        char transport[16];

        rc = lua_cfg_string(L, root, "transport", transport, sizeof(transport),
                            err, err_cap);
        if (rc < 0) {
            goto done;
        }
        if (rc > 0) {
            if (strcmp(transport, "tcp") == 0) {
                cfg->transport = JNET_TRANSPORT_TCP;
            } else if (strcmp(transport, "udp") == 0) {
                cfg->transport = JNET_TRANSPORT_UDP;
            } else if (strcmp(transport, "quic") == 0 &&
                       jnet_transport_has_quic()) {
                cfg->transport = JNET_TRANSPORT_QUIC;
            } else if (strcmp(transport, "tls") == 0 &&
                       jnet_transport_has_tls()) {
                cfg->transport = JNET_TRANSPORT_TLS;
            } else {
                config_error(err, err_cap, "unknown transport");
                goto done;
            }
            cfg->have_transport = 1;
        }
    }
    rc = lua_cfg_string(L, root, "control_token", cfg->control_token,
                        sizeof(cfg->control_token), err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->have_control_token = 1;
    }
    rc = lua_cfg_string(L, root, "blocklist_file", cfg->blocklist_file,
                        sizeof(cfg->blocklist_file), err, err_cap);
    if (rc < 0) {
        goto done;
    }
    if (rc > 0) {
        cfg->have_blocklist_file = 1;
    }
    {
        char prefix[80];

        rc = lua_cfg_string(L, root, "address.prefix", prefix, sizeof(prefix),
                            err, err_cap);
        if (rc < 0) {
            goto done;
        }
        if (rc > 0) {
            if (prefix[0] == '\0') {
                cfg->have_address_prefix = 0;
            } else if (!parse_prefix(prefix, cfg->address_prefix,
                                     &cfg->address_prefix_bits)) {
                config_error(err, err_cap, "bad address.prefix");
                goto done;
            } else {
                cfg->have_address_prefix = 1;
            }
        }
    }
    if (!load_string_array_lua(L, root, "map", cfg->maps, &cfg->map_count,
                               JNET_TOOL_MAX_MAPS, err, err_cap) ||
        !load_string_array_lua(L, root, "map4", cfg->maps4,
                               &cfg->map4_count, JNET_TOOL_MAX_MAPS, err,
                               err_cap)) {
        goto done;
    }
    if ((cfg->have_api_http || cfg->have_api_unix) &&
        cfg->api_token[0] == '\0') {
        config_error(err, err_cap,
                     "api.token is required when api is enabled");
        goto done;
    }
    ok = 1;
done:
    return ok;
}

int jnet_tool_config_check(const char *path, char *err, size_t err_cap)
{
    lua_State *L;
    int root;
    jnet_tool_config tmp;

    if (path == NULL) {
        config_error(err, err_cap, "no config path");
        return 0;
    }
    L = open_config_state(path, err, err_cap);
    if (L == NULL) {
        return 0;
    }
    root = lua_absindex(L, -1);
    jnet_tool_config_init(&tmp);
    if (!jnet_tool_config_from_lua(L, root, &tmp, err, err_cap)) {
        jnet_lua_close_limited(L);
        return 0;
    }
    raw_getfield(L, root, "instances");
    if (lua_istable(L, -1)) {
        int list = lua_gettop(L);
        lua_Integer n = (lua_Integer)lua_rawlen(L, list);

        if (n > 0) {
            lua_Integer i;

            for (i = 1; i <= n; ++i) {
                lua_rawgeti(L, list, i);
                if (!lua_istable(L, -1)) {
                    config_error(err, err_cap,
                                 "instances entry must be a table");
                    jnet_lua_close_limited(L);
                    return 0;
                }
                jnet_tool_config_init(&tmp);
                if (!jnet_tool_config_from_lua(L, lua_gettop(L), &tmp, err,
                                               err_cap)) {
                    jnet_lua_close_limited(L);
                    return 0;
                }
                lua_pop(L, 1);
            }
        } else {
            lua_pushnil(L);
            while (lua_next(L, list) != 0) {
                if (!lua_istable(L, -1)) {
                    config_error(err, err_cap,
                                 "instances entry must be a table");
                    jnet_lua_close_limited(L);
                    return 0;
                }
                jnet_tool_config_init(&tmp);
                if (!jnet_tool_config_from_lua(L, lua_gettop(L), &tmp, err,
                                               err_cap)) {
                    jnet_lua_close_limited(L);
                    return 0;
                }
                lua_pop(L, 1);
            }
        }
    }
    jnet_lua_close_limited(L);
    return 1;
}

int jnet_tool_config_load(const char *path, jnet_tool_config *cfg, char *err,
                          size_t err_cap)
{
    lua_State *L;
    int root;
    int ok;
    lua_Integer value = 0;
    int rc;

    if (path == NULL || cfg == NULL) {
        config_error(err, err_cap, "no config path");
        return 0;
    }
    L = open_config_state(path, err, err_cap);
    if (L == NULL) {
        return 0;
    }
    root = lua_absindex(L, -1);
    /* Scenario configs put one instance under `instances`. Parse top-level
     * seconds first, then use the first instance for single-node tools. */
    rc = lua_cfg_int(L, root, "seconds", 0, 31536000, &value, err, err_cap);
    if (rc < 0) {
        jnet_lua_close_limited(L);
        return 0;
    }
    if (rc > 0) {
        cfg->seconds = (int)value;
        cfg->have_seconds = 1;
    }
    raw_getfield(L, root, "instances");
    if (lua_istable(L, -1)) {
        int list = lua_gettop(L);
        lua_Integer n = (lua_Integer)lua_rawlen(L, list);

        if (n > 0) {
            lua_rawgeti(L, list, 1);
            if (!lua_istable(L, -1)) {
                config_error(err, err_cap,
                             "instances entry must be a table");
                jnet_lua_close_limited(L);
                return 0;
            }
            lua_remove(L, list);
            root = lua_absindex(L, -1);
        } else {
            lua_pushnil(L);
            if (lua_next(L, list) == 0) {
                config_error(err, err_cap, "instances is empty");
                jnet_lua_close_limited(L);
                return 0;
            }
            if (!lua_istable(L, -1)) {
                config_error(err, err_cap,
                             "instances entry must be a table");
                jnet_lua_close_limited(L);
                return 0;
            }
            lua_remove(L, -2);
            lua_remove(L, list);
            root = lua_absindex(L, -1);
        }
    } else {
        lua_pop(L, 1);
    }
    ok = jnet_tool_config_from_lua(L, root, cfg, err, err_cap);
    jnet_lua_close_limited(L);
    return ok;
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

#define CONFIG_EVAL_MAX_DEPTH 16

static int copy_value(lua_State *src, int idx, lua_State *dst, int depth,
                      char *err, size_t err_cap)
{
    int type;
    int abs_idx = lua_absindex(src, idx);

    type = lua_type(src, abs_idx);
    switch (type) {
    case LUA_TNIL:
        lua_pushnil(dst);
        return 1;
    case LUA_TBOOLEAN:
        lua_pushboolean(dst, lua_toboolean(src, abs_idx));
        return 1;
    case LUA_TNUMBER:
        if (lua_isinteger(src, abs_idx)) {
            lua_pushinteger(dst, lua_tointeger(src, abs_idx));
        } else {
            lua_pushnumber(dst, lua_tonumber(src, abs_idx));
        }
        return 1;
    case LUA_TSTRING: {
        size_t len;
        const char *s = lua_tolstring(src, abs_idx, &len);

        lua_pushlstring(dst, s, len);
        return 1;
    }
    case LUA_TTABLE: {
        int base = lua_gettop(dst);
        int table_idx;

        if (depth >= CONFIG_EVAL_MAX_DEPTH) {
            config_error(err, err_cap, "config table too deep");
            return 0;
        }
        lua_newtable(dst);
        table_idx = lua_gettop(dst);
        lua_pushnil(src);
        while (lua_next(src, abs_idx) != 0) {
            if (!copy_value(src, lua_gettop(src) - 1, dst, depth + 1, err,
                            err_cap)) {
                lua_pop(src, 2);
                lua_settop(dst, base);
                return 0;
            }
            if (!copy_value(src, lua_gettop(src), dst, depth + 1, err,
                            err_cap)) {
                lua_pop(src, 2);
                lua_settop(dst, base);
                return 0;
            }
            lua_settable(dst, table_idx);
            lua_pop(src, 1);
        }
        return 1;
    }
    default:
        config_error(err, err_cap, "config contains non-data value");
        return 0;
    }
}

int jnet_tool_config_eval(const char *path, lua_State *dst, char *err,
                          size_t err_cap)
{
    lua_State *src;
    int top;
    int ok;

    if (path == NULL || dst == NULL) {
        config_error(err, err_cap, "no config path");
        return 0;
    }
    src = open_config_state(path, err, err_cap);
    if (src == NULL) {
        return 0;
    }
    top = lua_gettop(dst);
    ok = copy_value(src, lua_gettop(src), dst, 0, err, err_cap);
    lua_close(src);
    if (!ok) {
        lua_settop(dst, top);
    }
    return ok;
}

static void print_json_string(const char *s, FILE *out)
{
    const unsigned char *p = (const unsigned char *)(s != NULL ? s : "");

    fputc('"', out);
    while (*p != '\0') {
        unsigned char c = *p++;

        switch (c) {
        case '"':
            fputs("\\\"", out);
            break;
        case '\\':
            fputs("\\\\", out);
            break;
        case '\b':
            fputs("\\b", out);
            break;
        case '\f':
            fputs("\\f", out);
            break;
        case '\n':
            fputs("\\n", out);
            break;
        case '\r':
            fputs("\\r", out);
            break;
        case '\t':
            fputs("\\t", out);
            break;
        default:
            if (c < 0x20u) {
                fprintf(out, "\\u%04x", (unsigned)c);
            } else {
                fputc((int)c, out);
            }
            break;
        }
    }
    fputc('"', out);
}

void jnet_tool_config_print_json(const jnet_tool_config *cfg, FILE *out)
{
    size_t i;

    if (cfg == NULL || out == NULL) {
        return;
    }
    fprintf(out, "{\"ok\":true,\"identity\":");
    if (cfg->have_identity) {
        print_json_string(cfg->identity, out);
    } else {
        fputs("null", out);
    }
    fprintf(out, ",\"listen\":%u,\"seconds\":%d,\"peers\":[",
            (unsigned)(cfg->have_listen ? cfg->listen_port : 0), cfg->seconds);
    for (i = 0; i < cfg->peer_count; ++i) {
        char peer[320];

        snprintf(peer, sizeof(peer), "%s:%u", cfg->peers[i].host,
                 (unsigned)cfg->peers[i].port);
        if (i != 0) {
            fputc(',', out);
        }
        print_json_string(peer, out);
    }
    fputs("],\"crypto\":{\"mode\":", out);
    print_json_string(cfg->have_crypto_mode ? cfg->crypto_mode : "default",
                      out);
    fputs(",\"provider\":", out);
    print_json_string(cfg->have_crypto_provider ? cfg->crypto_provider
                                                : "auto",
                      out);
    fputs(",\"kem\":", out);
    print_json_string(cfg->have_crypto_kem ? cfg->crypto_kem : "auto", out);
    fputs(",\"aead\":", out);
    print_json_string(cfg->have_crypto_aead ? cfg->crypto_aead
                                            : "chacha20-poly1305",
                      out);
    fputs(",\"hash\":", out);
    print_json_string(cfg->have_crypto_hash ? cfg->crypto_hash : "sha256",
                      out);
    fputs(",\"kdf\":", out);
    print_json_string(cfg->have_crypto_kdf ? cfg->crypto_kdf : "hkdf-sha256",
                      out);
    fputs("},\"tun\":{\"name\":", out);
    if (cfg->have_tun_name) {
        print_json_string(cfg->tun_name, out);
    } else {
        fputs("null", out);
    }
    fprintf(out,
            ",\"mtu\":%u,\"install_routes\":%s},\"cover\":{"
            "\"interval_ms\":%u,\"size\":%u},"
            "\"path_delay_max_ms\":%u,"
            "\"keepalive_ms\":%u,\"rtt_interval_ms\":%u,"
            "\"announce_interval_ms\":%u,\"heartbeat_interval_ms\":%u,"
            "\"parent_timeout_ms\":%u,\"max_streams\":%u,\"max_keys\":%u,"
            "\"key_ttl_ms\":%u,\"routing\":%d,\"transport\":\"%s\","
            "\"auto_punch\":%s,\"blocklist_file\":",
            (unsigned)cfg->mtu, cfg->install_routes ? "true" : "false",
            cfg->cover_interval_ms, (unsigned)cfg->cover_size,
            cfg->path_delay_max_ms, cfg->keepalive_ms, cfg->rtt_interval_ms,
            cfg->announce_interval_ms, cfg->heartbeat_interval_ms,
            cfg->parent_timeout_ms, (unsigned)cfg->max_streams,
            (unsigned)cfg->max_keys, cfg->key_ttl_ms, cfg->routing,
            cfg->transport == JNET_TRANSPORT_UDP
                ? "udp"
                : (cfg->transport == JNET_TRANSPORT_QUIC
                       ? "quic"
                       : (cfg->transport == JNET_TRANSPORT_TLS ? "tls"
                                                               : "tcp")),
            cfg->auto_punch ? "true" : "false");
    print_json_string(cfg->blocklist_file, out);
    fputs("}\n", out);
}

static const char *routing_name(int routing)
{
    switch (routing) {
    case JNET_NODE_ROUTING_TREE_DHT:
        return "tree_dht";
    case JNET_NODE_ROUTING_TREE_FLOOD:
        return "tree_flood";
    case JNET_NODE_ROUTING_IRONWOOD:
        return "ironwood";
    case JNET_NODE_ROUTING_IRONWOOD_MESH:
        return "ironwood_mesh";
    case JNET_NODE_ROUTING_MESH:
        return "mesh";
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
    case JNET_TRANSPORT_TLS:
        return "tls";
    case JNET_TRANSPORT_TCP:
    default:
        return "tcp";
    }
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
    uint32_t lookup_timeout_ms;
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
    lookup_timeout_ms =
        n.lookup_timeout_ms != 0 ? n.lookup_timeout_ms : 3000u;
    cover_size = n.cover_size != 0 ? n.cover_size : 512u;

    fputs("-- jnet configuration (Lua). Сгенерировано `jnet config gen` / `jnet -genconf`.\n"
          "--\n"
          "-- Использование:\n"
          "--   jnet -c config.lua [--seconds N]        сценарий instances:\n"
          "--                                            несколько инстансов в одном процессе\n"
          "--   jnet tun   --config FLAT.lua [флаги]    одиночный плоский конфиг (без instances)\n"
          "--   jnet stack --config FLAT.lua [флаги]    одиночный плоский конфиг (без instances)\n"
          "--   jnet config check|show --config config.lua\n"
          "--\n",
          out);
    fputs("-- Реализованные команды `jnet`:\n"
          "--   tun | daemon | run, stack, sim, socks, ctl, mesh, node, identity, route,\n"
          "--   crypto, stun, config check|show|gen, -genconf, -c FILE, version, help.\n"
          "--   `jnet help` печатает краткую справку по командам.\n"
          "--\n"
          "-- Все поля ниже необязательны: пропущенные поля получают значения по\n"
          "-- умолчанию, которые здесь и указаны. Комментарии содержат допустимые\n"
          "-- значения и диапазоны. Неизвестные поля игнорируются.\n"
          "--\n"
          "-- Файл исполняется в песочнице: доступны базовые функции Lua, string,\n"
          "-- table, math, utf8 и jnet.env(\"NAME\"); os/io/package/debug/require/load*\n"
          "-- заблокированы. Флаги командной строки имеют приоритет над файлом;\n"
          "-- JNET_CRYPTO и JNET_CRYPTO_PROVIDER также имеют приоритет над crypto.*.\n",
          out);
    fputs("--\n"
          "-- Для сценария `jnet -c` доступен и императивный API (несколько инстансов,\n"
          "-- in-process через libjnet):\n"
          "--   local id = jnet.identity{ path = \"node.id\", classic = false }\n"
          "--   local a = jnet.instance{ name = \"a\", identity = id, listen = 7500,\n"
          "--                            socks = \"127.0.0.1:1080\" }\n"
          "--   local port = a:listen(0)              -- 0 = ephemeral\n"
          "--   a:connect(\"127.0.0.1\", port)\n"
          "--   a:socks(\"127.0.0.1:1081\")             -- ещё один SOCKS на инстансе\n"
          "--   jnet.run(0)                           -- 0 = до остановки процесса\n"
          "-- Доп. поля jnet.instance: name, identity (userdata или путь), bind_any\n"
          "-- (по умолчанию true), passphrase, classic. Поля этого конфига также\n"
          "-- поддерживаются в таблице opts.\n"
          "--\n"
          "-- Ниже один инстанс node1 в instances; чтобы добавить ещё, скопируйте\n"
          "-- блок под другим именем и поменяйте identity/listen/socks/api.\n"
          "return {\n"
          "  seconds = 0, -- 0..31536000; 0 = до остановки процесса\n"
          "  -- Live-симуляция реальной сети в этом же процессе (jnet -c):\n"
          "  -- true — слушать 127.0.0.1:7600, статика из docs/sim;\n"
          "  -- или таблица { listen = \"127.0.0.1:7600\", web_root = \"docs/sim\" }.\n"
          "  -- В императивном сценарии: jnet.sim{...} или jnet.sim().\n"
          "  sim = false,\n"
          "  instances = {\n"
          "    node1 = {\n",
          out);
    fputs("      -- Путь к файлу identity. Если файла нет, он создаётся при первом старте;\n"
          "      -- для jnet tun/stack пароль берётся из JNET_PASSPHRASE (или встроенный\n"
          "      -- дефолт), формат файла — зашифрованный Argon2id+ChaCha20-Poly1305.\n"
          "      -- Для нескольких инстансов используйте разные файлы identity.\n"
          "      identity = \"node1.id\",\n"
          "\n"
          "      -- TCP-порт для входящих соседей: 0..65535; 0 = не слушать (в tun/stack).\n"
          "      -- В сценарии ephemeral-порт включается методом inst:listen(0).\n"
          "      -- Для нескольких инстансов на одном хосте порты должны быть разными.\n"
          "      listen = 7500,\n"
          "\n"
          "      -- Начальные соседи. Элементы: \"host:port\" или { host = \"...\", port = 7500 }.\n"
          "      -- Максимум 16 пиров.\n"
          "      peers = {},\n"
          "\n"
          "      -- LAN discovery (UDP-маячок на порту 7602): true | false.\n"
          "      -- В шаблоне включён; отключается discovery = false или --no-discover.\n"
          "      discovery = true,\n"
          "\n",
          out);
    fputs("      -- Криптография. Все поля строковые:\n"
          "      crypto = {\n"
          "        -- default (PQ-first) | classic | composed (JNET_CRYPTO имеет приоритет)\n"
          "        mode = \"default\",\n"
          "        -- auto | openssl | liboqs | libsodium | compose\n"
          "        -- (доступность зависит от сборки; JNET_CRYPTO_PROVIDER имеет приоритет)\n"
          "        provider = \"auto\",\n"
          "        -- auto | x25519 | mlkem768 | mlkem1024 | hybrid_x25519_mlkem768\n"
          "        -- | composed_x25519_mlkem768 (auto = гибрид с fallback на composed)\n"
          "        kem = \"auto\",\n"
          "        -- auto | chacha20-poly1305 | aes256-gcm\n"
          "        aead = \"chacha20-poly1305\",\n"
          "        -- auto | sha256 | sha512 | sha3-256\n"
          "        hash = \"sha256\",\n"
          "        -- auto | hkdf-sha256 | hkdf-sha512\n"
          "        kdf = \"hkdf-sha256\",\n"
          "      },\n"
          "\n",
          out);
    fputs("      -- TUN-настройки (jnet tun; в сценарии jnet -c TUN включается\n"
          "      -- при install_routes=true, exit/map или enabled=true):\n"
          "      tun = {\n"
          "        -- true | false: явно включить/выключить TUN в jnet -c\n"
          "        -- enabled = true,\n"
          "        -- имя интерфейса (строка, обычно до 15 символов)\n"
          "        name = \"jnet0\",\n",
          out);
    fprintf(out, "        -- MTU: 1280..%u\n",
            (unsigned)JNET_SESSION_MAX_PAYLOAD);
    fputs("        mtu = 1280,\n"
          "        -- true | false: установить маршрут overlay-префикса на TUN\n"
          "        install_routes = false,\n"
          "        -- node id exit-узла для IPv4: 64 hex-символа или \"\" (выключено)\n"
          "        exit = \"\",\n"
          "        -- общий секрет с exit (строка); задайте длинный случайный\n"
          "        exit_secret = \"\",\n"
          "        -- списки node id (64 hex): кому можно/нельзя через exit; deny > allow\n"
          "        exit_allow = {},\n"
          "        exit_deny = {},\n"
          "      },\n"
          "\n",
          out);
    fputs("      -- Локальный SOCKS5 для jnet stack (и сценариев): \"host:port\" или \"\".\n"
          "      -- У каждого инстанса с SOCKS должен быть свой порт.\n"
          "      socks = \"127.0.0.1:1080\",\n"
          "      -- Локальный HTTP/Unix API (только loopback для HTTP):\n"
          "      api = {\n"
          "        -- \"127.0.0.1:7600\" / \"localhost:7600\" / \"[::1]:7600\" или \"\"\n"
          "        http = \"\",\n"
          "        -- путь Unix-сокета (POSIX) или \"\"\n"
          "        unix = \"\",\n"
          "        -- Bearer-токен для Authorization или \"\"\n"
          "        token = \"\",\n"
          "      },\n"
          "\n",
          out);
    fputs("      -- Cover-трафик (opt-in): interval_ms 0..4294967295; 0 = выключено.\n"
          "      cover = {\n",
          out);
    fprintf(out, "        interval_ms = %llu,\n",
            (unsigned long long)n.cover_interval_ms);
    fputs("        -- размер cover-пакета: 1..4096, по умолчанию 512\n",
          out);
    fprintf(out, "        size = %u,\n", (unsigned)cover_size);
    fputs("      },\n"
          "      -- Случайная задержка relay-хопа: 0..4294967295 мс; 0 = выключено.\n",
          out);
    fprintf(out, "      path_delay_max_ms = %llu,\n\n",
            (unsigned long long)n.path_delay_max_ms);
    fputs("      -- Таймеры в миллисекундах (0..4294967295):\n"
          "      -- keepalive линка\n",
          out);
    fprintf(out, "      keepalive_ms = %llu,\n",
            (unsigned long long)n.keepalive_ms);
    fputs("      -- период RTT-проб; 0 = выключить\n", out);
    fprintf(out, "      rtt_interval_ms = %llu,\n",
            (unsigned long long)n.rtt_interval_ms);
    fputs("      -- полный announce (изменения анонсируются сразу)\n", out);
    fprintf(out, "      announce_interval_ms = %llu,\n",
            (unsigned long long)n.announce_interval_ms);
    fputs("      -- лёгкий heartbeat без Bloom; 0 = выключить\n", out);
    fprintf(out, "      heartbeat_interval_ms = %llu,\n",
            (unsigned long long)n.heartbeat_interval_ms);
    fputs("      -- таймаут parent при отсутствии announce/heartbeat\n", out);
    fprintf(out, "      parent_timeout_ms = %llu,\n",
            (unsigned long long)n.parent_timeout_ms);
    fputs("      -- закрыть idle-поток; 0 = не закрывать\n", out);
    fprintf(out, "      stream_idle_ms = %llu,\n",
            (unsigned long long)n.stream_idle_ms);
    fputs("      -- таймаут поиска пути\n", out);
    fprintf(out, "      lookup_timeout_ms = %llu,\n",
            (unsigned long long)lookup_timeout_ms);
    fputs("      -- таймаут receipt для tracked channel\n", out);
    fprintf(out, "      delivery_timeout_ms = %llu,\n",
            (unsigned long long)n.delivery_timeout_ms);
    fputs("      -- idle timeout линка; 0 = выключить\n", out);
    fprintf(out, "      idle_timeout_ms = %llu,\n",
            (unsigned long long)n.idle_timeout_ms);
    fputs("      -- таймаут handshake\n", out);
    fprintf(out, "      handshake_timeout_ms = %llu,\n",
            (unsigned long long)n.handshake_timeout_ms);
    fputs("      -- период rekey\n", out);
    fprintf(out, "      rekey_interval_ms = %llu,\n\n",
            (unsigned long long)n.rekey_interval_ms);
    fputs("      -- Мягкие rate limit'ы (0..65535 пакетов/с; 0 = выключено):\n"
          "      rate_limit = {\n"
          "        -- входящие NAT candidates\n",
          out);
    fprintf(out, "        candidate_pps = %u,\n",
            (unsigned)n.rate_limit_candidate_pps);
    fputs("        -- входящие key-записи\n", out);
    fprintf(out, "        key_pps = %u,\n", (unsigned)n.rate_limit_key_pps);
    fputs("        -- lookup-кадры Ironwood на линк\n", out);
    fprintf(out, "        lookup_pps = %u,\n",
            (unsigned)n.rate_limit_lookup_pps);
    fputs("        -- announce-кадры Ironwood на линк\n", out);
    fprintf(out, "        announce_pps = %u,\n      },\n\n",
            (unsigned)n.rate_limit_announce_pps);
    fprintf(out, "      -- Максимум direct-линков: 1..%lu\n",
            (unsigned long)JNET_NODE_MAX_LINKS);
    fprintf(out, "      max_links = %lu,\n", (unsigned long)max_links);
    fputs("      -- Максимум одновременных потоков: 1..64 (MCU-профиль: 8)\n",
          out);
    fprintf(out, "      max_streams = %lu,\n", (unsigned long)max_streams);
    fputs("      -- Размер key cache: 1..64\n", out);
    fprintf(out, "      max_keys = %lu,\n", (unsigned long)max_keys);
    fputs("      -- TTL записи key cache, мс: 0..4294967295\n", out);
    fprintf(out, "      key_ttl_ms = %llu,\n",
            (unsigned long long)n.key_ttl_ms);
    fputs("      -- TTL lookup: 1..255\n", out);
    fprintf(out, "      lookup_ttl = %lu,\n", (unsigned long)lookup_ttl);
    fputs("      -- Максимум hop'ов: 1..255\n", out);
    fprintf(out, "      max_hops = %lu,\n\n", (unsigned long)max_hops);
    fputs("      -- Флаги (true | false):\n"
          "      -- отключить Bloom-подсказки\n"
          "      disable_bloom_data = false,\n"
          "      -- не ждать route-level DATA_ACK\n"
          "      disable_route_ack = false,\n"
          "      -- автоматически punch'ить по входящему candidate\n"
          "      auto_punch = false,\n"
          "      -- raw payload без E2E-сессий\n"
          "      disable_e2e = false,\n"
          "      -- не создавать E2E-сессии\n"
          "      disable_sessions = false,\n"
          "\n"
          "      -- Маршрутизация: \"ironwood\" | \"tree_dht\" | \"tree_flood\"\n"
          "      -- (legacy alias: \"tree\" = \"tree_dht\")\n",
          out);
    fprintf(out, "      routing = \"%s\",\n", routing_name(n.routing));
    fputs("      -- Транспорт: \"tcp\" | \"udp\" | \"quic\"\n"
          "      -- (quic доступен только если проект собран с ngtcp2)\n",
          out);
    fprintf(out, "      transport = \"%s\",\n\n", transport_name(n.transport));
    fputs("      -- Токен служебного JCTL-канала или \"\"\n"
          "      control_token = \"\",\n"
          "      -- Путь к файлу persistent blocklist/revocations или \"\"\n"
          "      blocklist_file = \"\",\n"
          "      -- Overlay IPv6-префикс: \"<ipv6>/<bits>\" (1..128) или \"\"\n"
          "      -- (\"\" = встроенный 600::/7)\n"
          "      address = {\n"
          "        prefix = \"\",\n"
          "      },\n"
          "      -- Статические привязки: \"<IPv6>=<64-hex-node-id>\"\n"
          "      map = {},\n"
          "      -- \"<IPv4>=<64-hex-node-id>\"\n"
          "      map4 = {},\n"
          "    }, -- node1\n"
          "    -- node2 = { ... скопируйте блок выше ... },\n"
          "  }, -- instances\n"
          "}\n"
          "\n"
          "-- Можно использовать именованные instances (как выше) или массив\n"
          "-- `instances = { { ... }, { ... } }`; также поддерживаются глобальные\n"
          "-- присваивания `instances = { a = {...}, b = {...} }` или `a = {...}`,\n"
          "-- либо императивный API jnet.identity/jnet.instance/jnet.sim/jnet.run.\n",
          out);
}
