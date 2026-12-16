/*
 * Lua scenario runner for `jnet -c config.lua`.
 *
 * The script is evaluated in a sandbox and uses the in-process jnet library
 * API: it can generate/load identities, create several node instances, start
 * SOCKS proxies/API listeners per instance, connect peers and run the shared
 * event loop. No external tool binaries are spawned.
 */

#include "jnet_scenario.h"

#include "jnet_config.h"
#include "cli_parse.h"

#include <jnet/jnet.h>
#include <jnet/address.h>
#include <jnet/api.h>
#include <jnet/discovery.h>
#include <jnet/identity_file.h>
#include <jnet/json.h>

#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <time.h>
#endif

#ifdef JNET_SCENARIO_NETSTACK
#include "netstack.h"
#include "socks.h"
#endif

#define SCENARIO_MAX_NAME 64
#define SCENARIO_MAX_FILE 512

#define IDENTITY_MT "jnet.identity"
#define INSTANCE_MT "jnet.instance"

typedef struct scenario_state scenario_state;
typedef struct scenario_instance scenario_instance;

typedef struct identity_ud {
    jnet_identity identity;
    char path[SCENARIO_MAX_FILE];
} identity_ud;

typedef struct instance_ud {
    scenario_instance *inst;
} instance_ud;

struct scenario_instance {
    scenario_state *state;
    scenario_instance *next;
    char name[SCENARIO_MAX_NAME];
    jnet_tool_config cfg;
    jnet_identity identity;
    char control_token[512];
    jnet_node *node;
    jnet_node_id self;
    uint8_t self_ipv6[16];
    int have_ipv6;
    int listening;
    uint16_t listen_bound;
    jnet_discovery *disc;
    jnet_api *api;
    char api_url[320];
#ifdef JNET_SCENARIO_NETSTACK
    jnet_netstack *ns;
    jnet_socks **socks;
    size_t socks_count;
    size_t socks_cap;
#endif
};

struct scenario_state {
    lua_State *L;
    jnet_reactor *reactor;
    jnet_io *io;
    scenario_instance *instances;
    size_t instance_count;
    int ran;
    int default_seconds;
    int have_cli_seconds;
    int cli_seconds;
    jnet_time_ms last_maps;
    char instances_file[SCENARIO_MAX_FILE];
};

static scenario_state *g_state;

static jnet_time_ms scenario_now_ms(void)
{
#ifdef _WIN32
    return (jnet_time_ms)GetTickCount64();
#else
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (jnet_time_ms)ts.tv_sec * 1000u +
           (jnet_time_ms)(ts.tv_nsec / 1000000);
#endif
}

static void scenario_id_hex(const jnet_node_id *id, char out[65])
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        out[i * 2u] = hex[id->bytes[i] >> 4];
        out[i * 2u + 1u] = hex[id->bytes[i] & 0x0fu];
    }
    out[JNET_NODE_ID_SIZE * 2u] = '\0';
}

static int scenario_file_exists(const char *path)
{
    FILE *fp;

    if (path == NULL || path[0] == '\0') {
        return 0;
    }
    fp = fopen(path, "rb");
    if (fp == NULL) {
        return 0;
    }
    fclose(fp);
    return 1;
}

/* ------------------------------------------------------------------ */
/* Option helpers                                                      */
/* ------------------------------------------------------------------ */

static int opt_string(lua_State *L, int table, const char *key, char *out,
                      size_t cap)
{
    size_t len;
    const char *s;

    lua_getfield(L, table, key);
    if (lua_isnil(L, -1)) {
        lua_pop(L, 1);
        return 0;
    }
    if (lua_type(L, -1) != LUA_TSTRING) {
        lua_pop(L, 1);
        return luaL_error(L, "%s must be a string", key);
    }
    s = lua_tolstring(L, -1, &len);
    if (len >= cap) {
        lua_pop(L, 1);
        return luaL_error(L, "%s is too long", key);
    }
    memcpy(out, s, len + 1u);
    lua_pop(L, 1);
    return 1;
}

static int opt_bool(lua_State *L, int table, const char *key, int def)
{
    int value;

    lua_getfield(L, table, key);
    if (lua_isnil(L, -1)) {
        lua_pop(L, 1);
        return def;
    }
    if (lua_type(L, -1) != LUA_TBOOLEAN) {
        lua_pop(L, 1);
        return luaL_error(L, "%s must be boolean", key);
    }
    value = lua_toboolean(L, -1) != 0;
    lua_pop(L, 1);
    return value;
}

static lua_Integer opt_int(lua_State *L, int table, const char *key,
                           lua_Integer def)
{
    lua_Integer value;

    lua_getfield(L, table, key);
    if (lua_isnil(L, -1)) {
        lua_pop(L, 1);
        return def;
    }
    if (!lua_isinteger(L, -1)) {
        lua_pop(L, 1);
        return luaL_error(L, "%s must be an integer", key);
    }
    value = lua_tointeger(L, -1);
    lua_pop(L, 1);
    return value;
}

static const char *scenario_passphrase(lua_State *L, int table, char *buf,
                                       size_t cap)
{
    const char *env = getenv("JNET_PASSPHRASE");
    const char *fallback = env != NULL ? env : "jnet";

    if (table != 0 && opt_string(L, table, "passphrase", buf, cap)) {
        return buf;
    }
    snprintf(buf, cap, "%s", fallback);
    return buf;
}

/* ------------------------------------------------------------------ */
/* Identities                                                          */
/* ------------------------------------------------------------------ */

static int scenario_prepare_identity(const char *path, const char *passphrase,
                                     int classic, int save_new,
                                     jnet_identity *out, char *err,
                                     size_t err_cap)
{
    jnet_identity_config icfg;
    jnet_identity_file_config fcfg;

    if (path != NULL && path[0] != '\0' && scenario_file_exists(path)) {
        if (jnet_identity_load(path, passphrase, out) != JNET_OK) {
            snprintf(err, err_cap,
                     "cannot load identity %s (wrong passphrase or bad file)",
                     path);
            return 0;
        }
        return 1;
    }
    if (classic) {
        icfg = jnet_identity_config_classic();
    } else {
        icfg = jnet_identity_config_default();
    }
    if (jnet_identity_generate(out, &icfg) != JNET_OK) {
        if (!classic &&
            !jnet_crypto_supports(JNET_ALG_SIG_MLDSA65)) {
            snprintf(err, err_cap,
                     "identity: ML-DSA-65 unavailable; use classic=true "
                     "or JNET_CRYPTO=classic");
        } else {
            snprintf(err, err_cap, "identity generation failed");
        }
        return 0;
    }
    if (path != NULL && path[0] != '\0' && save_new) {
        fcfg = jnet_identity_file_config_default();
        if (jnet_identity_save(path, out, passphrase, &fcfg) != JNET_OK) {
            jnet_identity_clear(out);
            snprintf(err, err_cap, "cannot save identity %s", path);
            return 0;
        }
    }
    return 1;
}

static int l_identity_gc(lua_State *L)
{
    identity_ud *ud = (identity_ud *)luaL_checkudata(L, 1, IDENTITY_MT);

    jnet_identity_clear(&ud->identity);
    return 0;
}

static int l_identity_hex(lua_State *L)
{
    identity_ud *ud = (identity_ud *)luaL_checkudata(L, 1, IDENTITY_MT);
    char hex[65];

    scenario_id_hex(&ud->identity.id, hex);
    lua_pushstring(L, hex);
    return 1;
}

static int l_identity_node(lua_State *L)
{
    identity_ud *ud = (identity_ud *)luaL_checkudata(L, 1, IDENTITY_MT);
    char text[JNET_ADDRESS_TEXT_MAX];

    if (jnet_address_format(&ud->identity.id, text, sizeof(text)) != JNET_OK) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushstring(L, text);
    return 1;
}

static int l_identity_ipv6(lua_State *L)
{
    identity_ud *ud = (identity_ud *)luaL_checkudata(L, 1, IDENTITY_MT);
    uint8_t addr[16];
    char text[64];

    if (jnet_address_ipv6(&ud->identity.id, addr) != JNET_OK ||
        jnet_address_ipv6_format(addr, text, sizeof(text)) != JNET_OK) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushstring(L, text);
    return 1;
}

static int l_identity_path(lua_State *L)
{
    identity_ud *ud = (identity_ud *)luaL_checkudata(L, 1, IDENTITY_MT);

    if (ud->path[0] == '\0') {
        lua_pushnil(L);
    } else {
        lua_pushstring(L, ud->path);
    }
    return 1;
}

static int l_identity_new(lua_State *L)
{
    identity_ud *ud;
    char path[SCENARIO_MAX_FILE] = "";
    char passphrase[256];
    char err[256];
    int classic = 0;
    int save_new = 1;
    int table = 0;

    if (!lua_isnoneornil(L, 1)) {
        if (!lua_istable(L, 1)) {
            return luaL_error(L, "jnet.identity: options must be a table");
        }
        table = lua_absindex(L, 1);
        opt_string(L, table, "path", path, sizeof(path));
        if (path[0] == '\0') {
            opt_string(L, table, "file", path, sizeof(path));
        }
        classic = opt_bool(L, table, "classic", 0);
        save_new = opt_bool(L, table, "save", 1);
    }
    scenario_passphrase(L, table, passphrase, sizeof(passphrase));
    if (table != 0) {
        char mode[16];

        if (opt_string(L, table, "mode", mode, sizeof(mode)) &&
            strcmp(mode, "classic") == 0) {
            classic = 1;
        }
    }
    ud = (identity_ud *)lua_newuserdatauv(L, sizeof(*ud), 0);
    memset(ud, 0, sizeof(*ud));
    luaL_getmetatable(L, IDENTITY_MT);
    lua_setmetatable(L, -2);
    if (!scenario_prepare_identity(path[0] != '\0' ? path : NULL, passphrase,
                                   classic, save_new, &ud->identity, err,
                                   sizeof(err))) {
        return luaL_error(L, "%s", err);
    }
    snprintf(ud->path, sizeof(ud->path), "%s", path);
    return 1;
}

/* ------------------------------------------------------------------ */
/* Instance callbacks                                                  */
/* ------------------------------------------------------------------ */

static void inst_on_message(void *ctx, const jnet_node_id *src,
                            const jnet_node_id *dst, const uint8_t *data,
                            size_t len)
{
    scenario_instance *inst = (scenario_instance *)ctx;

    (void)dst;
#ifdef JNET_SCENARIO_NETSTACK
    if (inst->ns != NULL) {
        jnet_netstack_input(inst->ns, data, len, src);
    }
#else
    (void)inst;
    (void)src;
    (void)data;
    (void)len;
#endif
}

static void inst_map_peer(scenario_instance *inst, const jnet_node_id *peer)
{
#ifdef JNET_SCENARIO_NETSTACK
    uint8_t ipv6[16];

    if (inst->ns == NULL || peer == NULL) {
        return;
    }
    if (jnet_address_ipv6(peer, ipv6) == JNET_OK) {
        (void)jnet_netstack_map(inst->ns, ipv6, peer);
    }
#else
    (void)inst;
    (void)peer;
#endif
}

static void inst_on_peer(void *ctx, const jnet_node_id *peer, int up)
{
    scenario_instance *inst = (scenario_instance *)ctx;

    if (peer != NULL) {
        char hex[65];

        scenario_id_hex(peer, hex);
        printf("[%s] peer %s %s\n", inst->name, up ? "up" : "down", hex);
        fflush(stdout);
    }
    if (up && peer != NULL) {
        inst_map_peer(inst, peer);
    }
}

static void inst_refresh_maps(scenario_instance *inst)
{
#ifdef JNET_SCENARIO_NETSTACK
    jnet_node_id ids[JNET_NODE_MAX_LINKS];
    size_t n;
    size_t i;

    if (inst->ns == NULL || inst->node == NULL) {
        return;
    }
    n = jnet_node_known_ids(inst->node, ids,
                            sizeof(ids) / sizeof(ids[0]));
    for (i = 0; i < n; ++i) {
        inst_map_peer(inst, &ids[i]);
    }
#else
    (void)inst;
#endif
}

static void inst_on_discovered(void *ctx, const jnet_discovery_peer *peer)
{
    scenario_instance *inst = (scenario_instance *)ctx;
    size_t count;
    size_t i;

    if (inst->node == NULL || peer == NULL ||
        peer->type != JNET_DISCOVERY_TYPE_FULL || peer->port == 0) {
        return;
    }
    count = jnet_node_peer_stats_count(inst->node);
    for (i = 0; i < count; ++i) {
        jnet_node_peer_stats stats;

        if (jnet_node_peer_stats_get(inst->node, i, &stats) == JNET_OK &&
            memcmp(stats.id.bytes, peer->id.bytes, JNET_NODE_ID_SIZE) == 0) {
            return;
        }
    }
    if (jnet_node_connect(inst->node, peer->ip, peer->port) == JNET_OK) {
        printf("[%s] discovered peer %s:%u\n", inst->name, peer->ip,
               (unsigned)peer->port);
        fflush(stdout);
    }
}

/* ------------------------------------------------------------------ */
/* Instance construction/lifecycle                                     */
/* ------------------------------------------------------------------ */

static int scenario_start_socks(scenario_instance *inst, const char *host,
                                uint16_t port, char *err, size_t err_cap)
{
#ifdef JNET_SCENARIO_NETSTACK
    jnet_socks *socks;
    jnet_socks **grown;

    if (inst->node == NULL) {
        snprintf(err, err_cap, "node is not created");
        return 0;
    }
    if (inst->ns == NULL) {
        if (!inst->have_ipv6 &&
            jnet_node_ipv6(inst->node, inst->self_ipv6) == JNET_OK) {
            inst->have_ipv6 = 1;
        }
        if (!inst->have_ipv6) {
            snprintf(err, err_cap, "no overlay ipv6 address");
            return 0;
        }
        inst->ns = jnet_netstack_create(inst->node, inst->self_ipv6);
        if (inst->ns == NULL) {
            snprintf(err, err_cap, "netstack create failed");
            return 0;
        }
        inst_refresh_maps(inst);
    }
    socks = jnet_socks_create(inst->ns, host, port);
    if (socks == NULL) {
        snprintf(err, err_cap, "socks listen failed on %s:%u", host,
                 (unsigned)port);
        return 0;
    }
    if (inst->socks_count == inst->socks_cap) {
        size_t next = inst->socks_cap == 0 ? 4u : inst->socks_cap * 2u;

        grown = (jnet_socks **)realloc(inst->socks, next * sizeof(*grown));
        if (grown == NULL) {
            jnet_socks_destroy(socks);
            snprintf(err, err_cap, "out of memory");
            return 0;
        }
        inst->socks = grown;
        inst->socks_cap = next;
    }
    inst->socks[inst->socks_count++] = socks;
    printf("[%s] socks=%s:%u\n", inst->name, host, (unsigned)port);
    fflush(stdout);
    return 1;
#else
    (void)inst;
    (void)host;
    (void)port;
    snprintf(err, err_cap,
             "socks support requires CMake option JNET_BUILD_NETSTACK=ON");
    return 0;
#endif
}

static void scenario_instance_destroy(scenario_instance *inst)
{
    if (inst == NULL) {
        return;
    }
#ifdef JNET_SCENARIO_NETSTACK
    if (inst->socks != NULL) {
        size_t i;

        for (i = 0; i < inst->socks_count; ++i) {
            jnet_socks_destroy(inst->socks[i]);
        }
        free(inst->socks);
    }
    jnet_netstack_destroy(inst->ns);
#endif
    if (inst->disc != NULL) {
        jnet_discovery_destroy(inst->disc);
    }
    if (inst->api != NULL) {
        jnet_api_destroy(inst->api);
    }
    if (inst->node != NULL) {
        jnet_node_destroy(inst->node);
    }
    jnet_identity_clear(&inst->identity);
    free(inst);
}

static void scenario_state_destroy(scenario_state *st)
{
    scenario_instance *inst = st->instances;

    while (inst != NULL) {
        scenario_instance *next = inst->next;

        scenario_instance_destroy(inst);
        inst = next;
    }
    st->instances = NULL;
    jnet_io_destroy(st->io);
    jnet_reactor_destroy(st->reactor);
    st->io = NULL;
    st->reactor = NULL;
}

static scenario_instance *scenario_add_instance(scenario_state *st)
{
    scenario_instance *inst = (scenario_instance *)calloc(1, sizeof(*inst));
    scenario_instance **tail;

    if (inst == NULL) {
        return NULL;
    }
    inst->state = st;
    tail = &st->instances;
    while (*tail != NULL) {
        tail = &(*tail)->next;
    }
    *tail = inst;
    st->instance_count++;
    return inst;
}

/* Create an instance from a Lua options table at absolute stack index
 * opts. Throws a Lua error on failure (already-registered partially created
 * instances are cleaned up when the scenario finishes). */
static scenario_instance *scenario_instance_from_table(lua_State *L, int opts,
                                                       const char *forced_name)
{
    scenario_state *st = g_state;
    scenario_instance *inst;
    jnet_node_config ncfg;
    identity_ud *explicit_id = NULL;
    int identity_ref = LUA_NOREF;
    char name[SCENARIO_MAX_NAME] = "";
    char passphrase[256];
    char err[512];
    char idtext[65];
    char ipv6text[64] = "";
    int bind_any;
    int opt_classic;
    int classic;
    size_t i;

    if (!lua_istable(L, opts)) {
        return luaL_error(L, "jnet.instance: options must be a table"), NULL;
    }
    opts = lua_absindex(L, opts);
    memset(name, 0, sizeof(name));
    if (opt_string(L, opts, "name", name, sizeof(name)) == 0) {
        if (forced_name != NULL) {
            snprintf(name, sizeof(name), "%s", forced_name);
        } else {
            snprintf(name, sizeof(name), "inst%u",
                     (unsigned)(st->instance_count + 1u));
        }
    }
    bind_any = opt_bool(L, opts, "bind_any", 1);
    opt_classic = opt_bool(L, opts, "classic", 0);
    scenario_passphrase(L, opts, passphrase, sizeof(passphrase));

    /* An identity userdata is copied directly; remove it before the generic
     * config parser sees the options table, then restore the user's field. */
    lua_getfield(L, opts, "identity");
    if (lua_isuserdata(L, -1)) {
        explicit_id = (identity_ud *)luaL_testudata(L, -1, IDENTITY_MT);
        if (explicit_id != NULL) {
            lua_pushvalue(L, -1);
            identity_ref = luaL_ref(L, LUA_REGISTRYINDEX);
            lua_pushnil(L);
            lua_setfield(L, opts, "identity");
        }
    }
    lua_pop(L, 1);

    inst = scenario_add_instance(st);
    if (inst == NULL) {
        if (identity_ref != LUA_NOREF) {
            luaL_unref(L, LUA_REGISTRYINDEX, identity_ref);
        }
        return luaL_error(L, "out of memory"), NULL;
    }
    snprintf(inst->name, sizeof(inst->name), "%s", name);
    jnet_tool_config_init(&inst->cfg);
    if (!jnet_tool_config_from_lua(L, opts, &inst->cfg, err, sizeof(err))) {
        if (identity_ref != LUA_NOREF) {
            luaL_unref(L, LUA_REGISTRYINDEX, identity_ref);
        }
        return luaL_error(L, "%s", err), NULL;
    }
    if (identity_ref != LUA_NOREF) {
        lua_rawgeti(L, LUA_REGISTRYINDEX, identity_ref);
        lua_setfield(L, opts, "identity");
        luaL_unref(L, LUA_REGISTRYINDEX, identity_ref);
    }
    classic = opt_classic ||
              (inst->cfg.have_crypto_mode &&
               strcmp(inst->cfg.crypto_mode, "classic") == 0);
    if (explicit_id != NULL) {
        inst->identity = explicit_id->identity;
    } else if (!scenario_prepare_identity(
                   inst->cfg.have_identity ? inst->cfg.identity : NULL,
                   passphrase, classic, 1, &inst->identity, err,
                   sizeof(err))) {
        return luaL_error(L, "%s", err), NULL;
    }
    inst->self = inst->identity.id;

    ncfg = jnet_node_config_default(&inst->identity);
    ncfg.reactor = st->reactor;
    ncfg.io = st->io;
    if (st->io == NULL) {
        ncfg.use_readiness = 1;
    }
    ncfg.bind_any = (uint8_t)(bind_any ? 1 : 0);
    ncfg.disable_route_ack = 1;
    ncfg.on_message = inst_on_message;
    ncfg.on_peer = inst_on_peer;
    ncfg.ctx = inst;
    jnet_tool_config_apply_node(&inst->cfg, &ncfg);
    if (inst->cfg.have_control_token) {
        snprintf(inst->control_token, sizeof(inst->control_token), "%s",
                 inst->cfg.control_token);
        ncfg.control_token = inst->control_token;
    }
    if (jnet_node_create(&ncfg, &inst->node) != JNET_OK) {
        return luaL_error(L, "[%s] node create failed", inst->name), NULL;
    }
    if (jnet_node_ipv6(inst->node, inst->self_ipv6) == JNET_OK) {
        inst->have_ipv6 = 1;
        (void)jnet_address_ipv6_format(inst->self_ipv6, ipv6text,
                                       sizeof(ipv6text));
    }
    if (inst->cfg.have_listen && inst->cfg.listen_port != 0) {
        uint16_t bound = 0;

        if (jnet_node_listen(inst->node, inst->cfg.listen_port, &bound) !=
            JNET_OK) {
            return luaL_error(L, "[%s] listen failed on port %u", inst->name,
                              (unsigned)inst->cfg.listen_port), NULL;
        }
        inst->listen_bound = bound;
        inst->listening = 1;
    }
    for (i = 0; i < inst->cfg.peer_count; ++i) {
        if (jnet_node_connect(inst->node, inst->cfg.peers[i].host,
                              inst->cfg.peers[i].port) != JNET_OK) {
            return luaL_error(L, "[%s] connect %s:%u failed", inst->name,
                              inst->cfg.peers[i].host,
                              (unsigned)inst->cfg.peers[i].port), NULL;
        }
    }
    if (inst->cfg.have_discovery && inst->cfg.discovery) {
        jnet_discovery_config dcfg =
            jnet_discovery_config_default(jnet_node_local_id(inst->node),
                                          inst->listening
                                              ? inst->listen_bound
                                              : 0);

        dcfg.type = JNET_DISCOVERY_TYPE_FULL;
        dcfg.on_peer = inst_on_discovered;
        dcfg.ctx = inst;
        if (jnet_discovery_create(&dcfg, &inst->disc) != JNET_OK) {
            return luaL_error(L, "[%s] discovery init failed", inst->name),
                   NULL;
        }
        printf("[%s] discovery=on udp=%u\n", inst->name,
               (unsigned)JNET_DISCOVERY_PORT);
    }
    if (inst->cfg.have_socks && inst->cfg.socks_port != 0) {
        if (!scenario_start_socks(inst, inst->cfg.socks_host,
                                  inst->cfg.socks_port, err, sizeof(err))) {
            return luaL_error(L, "[%s] %s", inst->name, err), NULL;
        }
    }
    if (inst->cfg.have_api_http || inst->cfg.have_api_unix) {
        jnet_api_config acfg;
        uint16_t bound = 0;

        memset(&acfg, 0, sizeof(acfg));
        acfg.reactor = st->reactor;
        acfg.node = inst->node;
        acfg.self = &inst->self;
        acfg.role = "scenario";
        acfg.http_host =
            inst->cfg.api_http_host[0] != '\0' ? inst->cfg.api_http_host
                                               : "127.0.0.1";
        acfg.http_port = inst->cfg.have_api_http ? inst->cfg.api_http_port : 0;
        acfg.unix_path = inst->cfg.have_api_unix ? inst->cfg.api_unix : NULL;
        acfg.token =
            inst->cfg.api_token[0] != '\0' ? inst->cfg.api_token : NULL;
        if (jnet_api_create(&acfg, &inst->api, &bound) != JNET_OK) {
            return luaL_error(L, "[%s] API listen failed", inst->name), NULL;
        }
        if (inst->cfg.have_api_http) {
            snprintf(inst->api_url, sizeof(inst->api_url),
                     "http://127.0.0.1:%u", (unsigned)bound);
            printf("[%s] api=http=%s:%u\n", inst->name, acfg.http_host,
                   (unsigned)bound);
        }
#ifndef _WIN32
        if (inst->cfg.have_api_unix) {
            printf("[%s] api=unix=%s\n", inst->name, inst->cfg.api_unix);
        }
#else
        (void)bound;
#endif
    }
    scenario_id_hex(&inst->self, idtext);
    printf("[%s] node=%s listen=%u ipv6=%s\n", inst->name, idtext,
           (unsigned)(inst->listening ? inst->listen_bound : 0),
           ipv6text[0] != '\0' ? ipv6text : "-");
    fflush(stdout);
    return inst;
}

/* ------------------------------------------------------------------ */
/* Instance methods                                                    */
/* ------------------------------------------------------------------ */

static scenario_instance *check_instance(lua_State *L, int idx)
{
    instance_ud *ud = (instance_ud *)luaL_checkudata(L, idx, INSTANCE_MT);

    if (ud->inst == NULL) {
        luaL_error(L, "instance is closed");
    }
    return ud->inst;
}

static int l_inst_connect(lua_State *L)
{
    scenario_instance *inst = check_instance(L, 1);
    char host[256];

    if (inst->node == NULL) {
        return luaL_error(L, "node is not created");
    }
    if (lua_isnoneornil(L, 3)) {
        char text[320];
        size_t len;
        const char *s;
        uint16_t port = 0;

        if (lua_type(L, 2) != LUA_TSTRING) {
            return luaL_error(L, "connect: expected host:port");
        }
        s = lua_tolstring(L, 2, &len);
        if (len >= sizeof(text)) {
            return luaL_error(L, "connect: address too long");
        }
        memcpy(text, s, len + 1u);
        if (!jnet_json_parse_endpoint(text, host, sizeof(host), &port)) {
            return luaL_error(L, "connect: bad host:port");
        }
        if (jnet_node_connect(inst->node, host, port) != JNET_OK) {
            return luaL_error(L, "connect %s:%u failed", host,
                              (unsigned)port);
        }
    } else {
        lua_Integer port;

        if (lua_type(L, 2) != LUA_TSTRING) {
            return luaL_error(L, "connect: host must be a string");
        }
        snprintf(host, sizeof(host), "%s", lua_tostring(L, 2));
        port = luaL_checkinteger(L, 3);
        if (port < 1 || port > 65535) {
            return luaL_error(L, "connect: port out of range");
        }
        if (jnet_node_connect(inst->node, host, (uint16_t)port) != JNET_OK) {
            return luaL_error(L, "connect %s:%u failed", host,
                              (unsigned)port);
        }
    }
    lua_pushboolean(L, 1);
    return 1;
}

static int l_inst_listen(lua_State *L)
{
    scenario_instance *inst = check_instance(L, 1);
    lua_Integer port = luaL_checkinteger(L, 2);
    uint16_t bound = 0;

    if (inst->node == NULL) {
        return luaL_error(L, "node is not created");
    }
    if (inst->listening) {
        return luaL_error(L, "already listening");
    }
    if (port < 0 || port > 65535) {
        return luaL_error(L, "listen: port out of range");
    }
    if (jnet_node_listen(inst->node, (uint16_t)port, &bound) != JNET_OK) {
        return luaL_error(L, "listen on port %u failed", (unsigned)port);
    }
    inst->listen_bound = bound;
    inst->listening = 1;
    lua_pushinteger(L, bound);
    return 1;
}

static int l_inst_socks(lua_State *L)
{
    scenario_instance *inst = check_instance(L, 1);
    char host[256];
    uint16_t port;
    char err[256];

    if (lua_isnoneornil(L, 3)) {
        char text[320];
        size_t len;
        const char *s;

        if (lua_type(L, 2) != LUA_TSTRING) {
            return luaL_error(L, "socks: expected host:port");
        }
        s = lua_tolstring(L, 2, &len);
        if (len >= sizeof(text)) {
            return luaL_error(L, "socks: address too long");
        }
        memcpy(text, s, len + 1u);
        if (!jnet_json_parse_endpoint(text, host, sizeof(host), &port)) {
            return luaL_error(L, "socks: bad host:port");
        }
    } else {
        lua_Integer p;

        if (lua_type(L, 2) != LUA_TSTRING) {
            return luaL_error(L, "socks: host must be a string");
        }
        snprintf(host, sizeof(host), "%s", lua_tostring(L, 2));
        p = luaL_checkinteger(L, 3);
        if (p < 1 || p > 65535) {
            return luaL_error(L, "socks: port out of range");
        }
        port = (uint16_t)p;
    }
    if (!scenario_start_socks(inst, host, port, err, sizeof(err))) {
        return luaL_error(L, "%s", err);
    }
    lua_pushboolean(L, 1);
    return 1;
}

static int l_inst_id(lua_State *L)
{
    scenario_instance *inst = check_instance(L, 1);
    char hex[65];

    scenario_id_hex(&inst->self, hex);
    lua_pushstring(L, hex);
    return 1;
}

static int l_inst_node(lua_State *L)
{
    scenario_instance *inst = check_instance(L, 1);
    char text[JNET_ADDRESS_TEXT_MAX];

    if (jnet_address_format(&inst->self, text, sizeof(text)) != JNET_OK) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushstring(L, text);
    return 1;
}

static int l_inst_ipv6(lua_State *L)
{
    scenario_instance *inst = check_instance(L, 1);
    char text[64];

    if (!inst->have_ipv6 ||
        jnet_address_ipv6_format(inst->self_ipv6, text, sizeof(text)) !=
            JNET_OK) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushstring(L, text);
    return 1;
}

static int l_inst_name(lua_State *L)
{
    scenario_instance *inst = check_instance(L, 1);

    lua_pushstring(L, inst->name);
    return 1;
}

static int l_run(lua_State *L);

static int l_instance_new(lua_State *L)
{
    scenario_instance *inst;
    instance_ud *ud;

    if (!lua_istable(L, 1)) {
        return luaL_error(L, "jnet.instance: options must be a table");
    }
    inst = scenario_instance_from_table(L, 1, NULL);
    ud = (instance_ud *)lua_newuserdatauv(L, sizeof(*ud), 0);
    ud->inst = inst;
    luaL_getmetatable(L, INSTANCE_MT);
    lua_setmetatable(L, -2);
    return 1;
}

static int l_jnet_env(lua_State *L)
{
    const char *name = luaL_checkstring(L, 1);
    const char *value = getenv(name);

    if (value == NULL) {
        lua_pushnil(L);
    } else {
        lua_pushstring(L, value);
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* Event loop                                                          */
/* ------------------------------------------------------------------ */

static void scenario_json_string(FILE *fp, const char *s)
{
    const unsigned char *p = (const unsigned char *)(s != NULL ? s : "");

    fputc('"', fp);
    while (*p != '\0') {
        unsigned char c = *p++;

        if (c == '"' || c == '\\') {
            fputc('\\', fp);
            fputc((int)c, fp);
        } else if (c == '\n') {
            fputs("\\n", fp);
        } else if (c == '\r') {
            fputs("\\r", fp);
        } else if (c == '\t') {
            fputs("\\t", fp);
        } else if (c < 0x20u) {
            fprintf(fp, "\\u%04x", (unsigned)c);
        } else {
            fputc((int)c, fp);
        }
    }
    fputc('"', fp);
}

/* Write the list of scenario instances that expose an HTTP API. jnet-sim
 * reads this file automatically to enter multi-node live mode. */
static size_t scenario_write_instances(scenario_state *st)
{
    FILE *fp;
    scenario_instance *inst;
    size_t count = 0;

    if (st->instances_file[0] == '\0') {
        return 0;
    }
    fp = fopen(st->instances_file, "wb");
    if (fp == NULL) {
        fprintf(stderr, "scenario: cannot write instances file %s\n",
                st->instances_file);
        return 0;
    }
    fputs("{\"ok\":true,\"version\":1,\"instances\":[\n", fp);
    for (inst = st->instances; inst != NULL; inst = inst->next) {
        char idhex[65];
        char ipv6[64] = "";

        if (inst->api_url[0] == '\0') {
            continue;
        }
        scenario_id_hex(&inst->self, idhex);
        if (inst->have_ipv6) {
            (void)jnet_address_ipv6_format(inst->self_ipv6, ipv6,
                                           sizeof(ipv6));
        }
        if (count != 0) {
            fputs(",\n", fp);
        }
        fputs("{\"name\":", fp);
        scenario_json_string(fp, inst->name);
        fputs(",\"node_id\":", fp);
        scenario_json_string(fp, idhex);
        fputs(",\"ipv6\":", fp);
        scenario_json_string(fp, ipv6);
        fputs(",\"url\":", fp);
        scenario_json_string(fp, inst->api_url);
        fputs(",\"token\":", fp);
        scenario_json_string(fp, inst->cfg.api_token);
        fputc('}', fp);
        ++count;
    }
    fputs("\n]}\n", fp);
    if (fclose(fp) != 0) {
        fprintf(stderr, "scenario: cannot write instances file %s\n",
                st->instances_file);
        return 0;
    }
#ifndef _WIN32
    (void)chmod(st->instances_file, 0600);
#endif
    return count;
}

static void scenario_prepare_instances(scenario_state *st)
{
    size_t count = scenario_write_instances(st);

    if (count > 0) {
        printf("[scenario] live instances (%u) -> %s\n", (unsigned)count,
               st->instances_file);
        fflush(stdout);
    }
}

static void scenario_run_loop(scenario_state *st, int seconds)
{
    jnet_time_ms start = scenario_now_ms();

    if (st->instance_count == 0) {
        return;
    }
    st->last_maps = 0;
    for (;;) {
        jnet_time_ms now = scenario_now_ms();
        scenario_instance *inst;

        if (seconds > 0 &&
            now >= start && now - start >= (jnet_time_ms)seconds * 1000u) {
            break;
        }
        for (inst = st->instances; inst != NULL; inst = inst->next) {
            if (inst->node != NULL) {
                (void)jnet_node_tick(inst->node, now);
            }
            if (inst->disc != NULL) {
                jnet_discovery_tick(inst->disc, now);
            }
        }
        if (st->reactor != NULL) {
            (void)jnet_reactor_run_once(st->reactor, 2);
        }
        for (inst = st->instances; inst != NULL; inst = inst->next) {
#ifdef JNET_SCENARIO_NETSTACK
            size_t i;

            if (inst->ns != NULL) {
                jnet_netstack_poll(inst->ns);
            }
            for (i = 0; i < inst->socks_count; ++i) {
                jnet_socks_poll(inst->socks[i]);
            }
#endif
        }
        if (st->last_maps == 0 || now - st->last_maps >= 100u) {
            st->last_maps = now;
            for (inst = st->instances; inst != NULL; inst = inst->next) {
                inst_refresh_maps(inst);
            }
        }
    }
}

static int l_run(lua_State *L)
{
    scenario_state *st = g_state;
    int seconds = st->have_cli_seconds ? st->cli_seconds : st->default_seconds;

    if (!lua_isnoneornil(L, 1)) {
        if (lua_isinteger(L, 1)) {
            lua_Integer value = lua_tointeger(L, 1);

            if (value < 0 || value > 31536000) {
                return luaL_error(L, "jnet.run: seconds out of range");
            }
            seconds = (int)value;
        } else if (lua_istable(L, 1)) {
            lua_Integer value = opt_int(L, lua_absindex(L, 1), "seconds",
                                        seconds);

            if (value < 0 || value > 31536000) {
                return luaL_error(L, "jnet.run: seconds out of range");
            }
            seconds = (int)value;
        } else {
            return luaL_error(L, "jnet.run: expected seconds or table");
        }
    }
    st->ran = 1;
    scenario_prepare_instances(st);
    scenario_run_loop(st, seconds);
    lua_pushboolean(L, 1);
    return 1;
}

/* ------------------------------------------------------------------ */
/* Lua setup / entry point                                             */
/* ------------------------------------------------------------------ */

static void scenario_register_lua(lua_State *L)
{
    static const char *const blocked[] = {
        "os", "io", "package", "debug", "coroutine", "require",
        "dofile", "loadfile", "load", "collectgarbage"
    };
    size_t i;
    static const luaL_Reg identity_methods[] = {
        { "hex", l_identity_hex },
        { "node", l_identity_node },
        { "ipv6", l_identity_ipv6 },
        { "path", l_identity_path },
        { NULL, NULL }
    };
    static const luaL_Reg instance_methods[] = {
        { "connect", l_inst_connect },
        { "listen", l_inst_listen },
        { "socks", l_inst_socks },
        { "id", l_inst_id },
        { "node", l_inst_node },
        { "ipv6", l_inst_ipv6 },
        { "name", l_inst_name },
        { NULL, NULL }
    };

    luaL_openlibs(L);
    for (i = 0; i < sizeof(blocked) / sizeof(blocked[0]); ++i) {
        lua_pushnil(L);
        lua_setglobal(L, blocked[i]);
    }
    luaL_newmetatable(L, IDENTITY_MT);
    lua_pushcfunction(L, l_identity_gc);
    lua_setfield(L, -2, "__gc");
    lua_newtable(L);
    for (i = 0; identity_methods[i].name != NULL; ++i) {
        lua_pushcfunction(L, identity_methods[i].func);
        lua_setfield(L, -2, identity_methods[i].name);
    }
    lua_setfield(L, -2, "__index");
    lua_pop(L, 1);

    luaL_newmetatable(L, INSTANCE_MT);
    lua_newtable(L);
    for (i = 0; instance_methods[i].name != NULL; ++i) {
        lua_pushcfunction(L, instance_methods[i].func);
        lua_setfield(L, -2, instance_methods[i].name);
    }
    lua_setfield(L, -2, "__index");
    lua_pop(L, 1);

    lua_newtable(L);
    lua_pushcfunction(L, l_identity_new);
    lua_setfield(L, -2, "identity");
    lua_pushcfunction(L, l_instance_new);
    lua_setfield(L, -2, "instance");
    lua_pushcfunction(L, l_jnet_env);
    lua_setfield(L, -2, "env");
    lua_pushcfunction(L, l_run);
    lua_setfield(L, -2, "run");
    lua_pushstring(L, JNET_VERSION);
    lua_setfield(L, -2, "version");
    lua_setglobal(L, "jnet");
}

static int scenario_create_instances_table(lua_State *L, int list)
{
    lua_Integer n;
    int abs_list = lua_absindex(L, list);

    n = (lua_Integer)lua_rawlen(L, abs_list);
    if (n > 0) {
        lua_Integer i;

        for (i = 1; i <= n; ++i) {
            lua_rawgeti(L, abs_list, i);
            if (!lua_istable(L, -1)) {
                lua_pop(L, 1);
                return luaL_error(L, "instances[%u] must be a table",
                                  (unsigned)i);
            }
            (void)scenario_instance_from_table(L, lua_gettop(L), NULL);
            lua_pop(L, 1);
        }
        return 1;
    }
    lua_pushnil(L);
    while (lua_next(L, abs_list) != 0) {
        const char *key;

        if (lua_type(L, -2) != LUA_TSTRING || !lua_istable(L, -1)) {
            lua_pop(L, 2);
            return luaL_error(L,
                              "instances must be a list or a map of tables");
        }
        key = lua_tostring(L, -2);
        (void)scenario_instance_from_table(L, lua_gettop(L), key);
        lua_pop(L, 1);
    }
    return 1;
}

static int scenario_looks_like_instance(lua_State *L, int table)
{
    static const char *const keys[] = {
        "identity", "listen", "socks", "api", "peers", "discovery",
        "bind_any", "classic", "routing", "transport", "crypto",
        "tun", "cover", "rate_limit", "name"
    };
    size_t i;
    int t = lua_absindex(L, table);

    for (i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i) {
        lua_getfield(L, t, keys[i]);
        if (!lua_isnil(L, -1)) {
            lua_pop(L, 1);
            return 1;
        }
        lua_pop(L, 1);
    }
    return 0;
}

static int scenario_create_declarative(lua_State *L, int table)
{
    int t = lua_absindex(L, table);
    int seconds;

    seconds = (int)opt_int(L, t, "seconds", -1);
    if (seconds >= 0) {
        g_state->default_seconds = seconds;
    }
    lua_getfield(L, t, "instances");
    if (lua_istable(L, -1)) {
        (void)scenario_create_instances_table(L, lua_gettop(L));
        lua_pop(L, 1);
        return 1;
    }
    lua_pop(L, 1);
    if (g_state->instance_count == 0) {
        (void)scenario_instance_from_table(L, t, NULL);
    }
    return 1;
}

/* Fallback for scripts that assign globals instead of returning a table:
 *   instances = { a = {...}, b = {...} }
 * or simply:
 *   a = { identity = "a.id", listen = 7500, ... }
 *   b = { identity = "b.id", listen = 7501, ... }
 */
static void scenario_load_global_instances(lua_State *L)
{
    lua_getglobal(L, "seconds");
    if (lua_isinteger(L, -1)) {
        lua_Integer value = lua_tointeger(L, -1);

        if (value >= 0 && value <= 31536000) {
            g_state->default_seconds = (int)value;
        }
    }
    lua_pop(L, 1);

    lua_getglobal(L, "instances");
    if (lua_istable(L, -1)) {
        (void)scenario_create_instances_table(L, lua_gettop(L));
        lua_pop(L, 1);
        return;
    }
    lua_pop(L, 1);
    if (g_state->instance_count != 0) {
        return;
    }
    lua_pushglobaltable(L);
    lua_pushnil(L);
    while (lua_next(L, -2) != 0) {
        if (lua_type(L, -2) == LUA_TSTRING && lua_istable(L, -1)) {
            const char *key = lua_tostring(L, -2);

            if (strcmp(key, "_G") != 0 && strcmp(key, "jnet") != 0 &&
                scenario_looks_like_instance(L, lua_gettop(L))) {
                (void)scenario_instance_from_table(L, lua_gettop(L), key);
            }
        }
        lua_pop(L, 1);
    }
    lua_pop(L, 1);
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "usage: %s -c CONFIG.lua [--seconds N] [--instances-file PATH]\n"
            "       %s CONFIG.lua [--seconds N] [--instances-file PATH]\n",
            prog, prog);
}

int jnet_scenario_run(int argc, char **argv)
{
    scenario_state st;
    const char *config_path = NULL;
    const char *err_msg = NULL;
    const char *env_file;
    lua_State *L;
    int status = 1;
    int i;

    memset(&st, 0, sizeof(st));
    env_file = getenv("JNET_INSTANCES_FILE");
    snprintf(st.instances_file, sizeof(st.instances_file), "%s",
             env_file != NULL && env_file[0] != '\0'
                 ? env_file
                 : "jnet-instances.json");
    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--seconds") == 0 && i + 1 < argc) {
            st.cli_seconds = cli_int("--seconds", argv[++i], 0, 31536000);
            st.have_cli_seconds = 1;
        } else if (strcmp(argv[i], "--instances-file") == 0 &&
                   i + 1 < argc) {
            snprintf(st.instances_file, sizeof(st.instances_file), "%s",
                     argv[++i]);
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "scenario: unknown option %s\n", argv[i]);
            usage("jnet");
            return 2;
        } else if (config_path == NULL) {
            config_path = argv[i];
        } else {
            fprintf(stderr, "scenario: unexpected argument %s\n", argv[i]);
            usage("jnet");
            return 2;
        }
    }
    if (config_path == NULL) {
        usage("jnet");
        return 2;
    }
    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "scenario: library init failed\n");
        return 1;
    }
    {
        jnet_reactor_config rcfg = jnet_reactor_config_default();

        if (jnet_reactor_create(&rcfg, &st.reactor) != JNET_OK) {
            fprintf(stderr, "scenario: reactor create failed\n");
            return 1;
        }
        if (jnet_io_create("iocp", &st.io) != JNET_OK) {
            st.io = NULL;
        }
    }
    L = luaL_newstate();
    if (L == NULL) {
        fprintf(stderr, "scenario: out of memory\n");
        scenario_state_destroy(&st);
        return 1;
    }
    st.L = L;
    g_state = &st;
    scenario_register_lua(L);

    if (luaL_loadfilex(L, config_path, "t") != LUA_OK) {
        fprintf(stderr, "scenario: %s\n", lua_tostring(L, -1));
        lua_close(L);
        scenario_state_destroy(&st);
        g_state = NULL;
        return 1;
    }
    if (lua_pcall(L, 0, 1, 0) != LUA_OK) {
        err_msg = lua_tostring(L, -1);
        fprintf(stderr, "scenario: %s\n", err_msg != NULL ? err_msg
                                                          : "unknown error");
        lua_close(L);
        scenario_state_destroy(&st);
        g_state = NULL;
        return 1;
    }
    if (lua_istable(L, -1)) {
        scenario_create_declarative(L, lua_gettop(L));
    }
    if (st.instance_count == 0) {
        scenario_load_global_instances(L);
    }
    lua_close(L);
    st.L = NULL;
    g_state = NULL;

    if (!st.ran && st.instance_count > 0) {
        int seconds = st.have_cli_seconds ? st.cli_seconds
                                          : st.default_seconds;

        scenario_prepare_instances(&st);
        scenario_run_loop(&st, seconds);
    }
    scenario_state_destroy(&st);
    status = 0;
    return status;
}
