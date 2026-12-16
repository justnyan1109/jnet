/*
 * Thin C host for the experimental Lua launcher.
 *
 * The host only embeds Lua and exposes a small process/platform API. All
 * command dispatch, configuration orchestration and future high-level
 * modules live in Lua scripts on disk, so changing them does not require
 * rebuilding C.
 */

#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>

#include "jnet_config.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <process.h>
#else
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#ifndef JNET_VERSION
#define JNET_VERSION "0.0.0-dev"
#endif
#ifndef JNET_LUA_SCRIPT_SOURCE
#define JNET_LUA_SCRIPT_SOURCE ""
#endif

static char g_bindir[4096];
static char g_script[8192];

static int file_exists(const char *path)
{
    FILE *fp = fopen(path, "rb");

    if (fp == NULL) {
        return 0;
    }
    fclose(fp);
    return 1;
}

static void init_bindir(const char *argv0)
{
    char buf[4096];
    char *slash;
    char *bslash;

#ifdef _WIN32
    DWORD n = GetModuleFileNameA(NULL, buf, (DWORD)sizeof(buf));
    if (n > 0 && n < sizeof(buf)) {
        buf[n] = '\0';
    } else {
        snprintf(buf, sizeof(buf), "%s", argv0 != NULL ? argv0 : ".");
    }
#else
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1u);
    if (n > 0) {
        buf[n] = '\0';
    } else {
        snprintf(buf, sizeof(buf), "%s", argv0 != NULL ? argv0 : ".");
    }
#endif
    slash = strrchr(buf, '/');
    bslash = strrchr(buf, '\\');
    if (bslash != NULL && (slash == NULL || bslash > slash)) {
        slash = bslash;
    }
    if (slash != NULL) {
        *slash = '\0';
        snprintf(g_bindir, sizeof(g_bindir), "%s", buf);
    } else {
        snprintf(g_bindir, sizeof(g_bindir), ".");
    }
}

static int find_script(void)
{
    const char *env = getenv("JNET_LUA_SCRIPT");
    static char path1[8192];
    static char path2[8192];
    const char *list[4];
    size_t count = 0;
    size_t i;

    if (env != NULL && env[0] != '\0') {
        list[count++] = env;
    }
    snprintf(path1, sizeof(path1), "%s/lua/jnet.lua", g_bindir);
    list[count++] = path1;
    snprintf(path2, sizeof(path2), "%s/../share/jnet/lua/jnet.lua",
             g_bindir);
    list[count++] = path2;
    if (JNET_LUA_SCRIPT_SOURCE[0] != '\0') {
        list[count++] = JNET_LUA_SCRIPT_SOURCE;
    }
    for (i = 0; i < count; ++i) {
        if (file_exists(list[i])) {
            snprintf(g_script, sizeof(g_script), "%s", list[i]);
            return 1;
        }
    }
    return 0;
}

static int find_program(const char *prog, char *out, size_t cap)
{
    char candidate[8192];
    char prog_part[256];
    const char *path_env;
    char delim;
#ifdef _WIN32
    const char *suffix = strstr(prog, ".exe") != NULL ? "" : ".exe";
    delim = ';';
#else
    const char *suffix = "";
    delim = ':';
#endif

    if (strchr(prog, '/') != NULL || strchr(prog, '\\') != NULL) {
        if (file_exists(prog)) {
            snprintf(out, cap, "%s", prog);
            return 1;
        }
        return 0;
    }
    if (strlen(prog) >= sizeof(prog_part)) {
        return 0;
    }
    memcpy(prog_part, prog, strlen(prog) + 1u);
    snprintf(candidate, sizeof(candidate), "%s/%s%s", g_bindir, prog_part,
             suffix);
    if (file_exists(candidate)) {
        snprintf(out, cap, "%s", candidate);
        return 1;
    }
    path_env = getenv("PATH");
    if (path_env == NULL) {
        return 0;
    }
    while (*path_env != '\0') {
        const char *end = strchr(path_env, delim);
        size_t len = end != NULL ? (size_t)(end - path_env)
                                 : strlen(path_env);
        char dir[4096];

        if (len > 0 && len < sizeof(dir)) {
            memcpy(dir, path_env, len);
            dir[len] = '\0';
            snprintf(candidate, sizeof(candidate), "%s/%s%s", dir,
                     prog_part, suffix);
            if (file_exists(candidate)) {
                snprintf(out, cap, "%s", candidate);
                return 1;
            }
        }
        if (end == NULL) {
            break;
        }
        path_env = end + 1;
    }
    return 0;
}

static const char *resolve_program(const char *prog, char *out, size_t cap)
{
    if (find_program(prog, out, cap)) {
        return out;
    }
    return prog;
}

static int l_jnet_version(lua_State *L)
{
    lua_pushstring(L, JNET_VERSION);
    return 1;
}

static int l_jnet_platform(lua_State *L)
{
#if defined(_WIN32)
    lua_pushstring(L, "windows");
#elif defined(__APPLE__)
    lua_pushstring(L, "macos");
#else
    lua_pushstring(L, "linux");
#endif
    return 1;
}

static int l_jnet_bindir(lua_State *L)
{
    lua_pushstring(L, g_bindir);
    return 1;
}

static int l_jnet_script_path(lua_State *L)
{
    lua_pushstring(L, g_script);
    return 1;
}

static int l_jnet_which(lua_State *L)
{
    char path[8192];
    const char *name = luaL_checkstring(L, 1);

    if (find_program(name, path, sizeof(path))) {
        lua_pushstring(L, path);
        return 1;
    }
    lua_pushnil(L);
    return 1;
}

static int l_config_check(lua_State *L)
{
    const char *path = luaL_checkstring(L, 1);
    jnet_tool_config cfg;
    char err[256];

    jnet_tool_config_init(&cfg);
    if (jnet_tool_config_load(path, &cfg, err, sizeof(err))) {
        lua_pushboolean(L, 1);
        return 1;
    }
    lua_pushnil(L);
    lua_pushstring(L, err);
    return 2;
}

static int l_config_show(lua_State *L)
{
    const char *path = luaL_checkstring(L, 1);
    jnet_tool_config cfg;
    char err[256];

    jnet_tool_config_init(&cfg);
    if (!jnet_tool_config_load(path, &cfg, err, sizeof(err))) {
        lua_pushnil(L);
        lua_pushstring(L, err);
        return 2;
    }
    jnet_tool_config_print_json(&cfg, stdout);
    lua_pushboolean(L, 1);
    return 1;
}

static int l_config_gen(lua_State *L)
{
    const char *path;
    int force;
    FILE *fp;
    char err[512];

    if (lua_isnoneornil(L, 1)) {
        path = "-";
    } else {
        path = luaL_checkstring(L, 1);
    }
    force = lua_toboolean(L, 2);
    if (strcmp(path, "-") == 0) {
        jnet_tool_config_write_default(stdout);
        lua_pushboolean(L, 1);
        return 1;
    }
    if (!force) {
        fp = fopen(path, "rb");
        if (fp != NULL) {
            fclose(fp);
            snprintf(err, sizeof(err), "%s exists (use --force to overwrite)",
                     path);
            lua_pushnil(L);
            lua_pushstring(L, err);
            return 2;
        }
    }
    fp = fopen(path, "wb");
    if (fp == NULL) {
        snprintf(err, sizeof(err), "cannot write %s", path);
        lua_pushnil(L);
        lua_pushstring(L, err);
        return 2;
    }
    jnet_tool_config_write_default(fp);
    if (fclose(fp) != 0) {
        snprintf(err, sizeof(err), "cannot write %s", path);
        lua_pushnil(L);
        lua_pushstring(L, err);
        return 2;
    }
    lua_pushboolean(L, 1);
    return 1;
}

static int l_config_eval(lua_State *L)
{
    const char *path = luaL_checkstring(L, 1);
    char err[256];

    if (!jnet_tool_config_eval(path, L, err, sizeof(err))) {
        lua_pushnil(L);
        lua_pushstring(L, err);
        return 2;
    }
    return 1;
}

static int l_jnet_exec(lua_State *L)
{
    int n = lua_gettop(L);
    int i;
    char resolved[8192];
    const char *prog;
    const char **args;

    if (n < 1) {
        return luaL_error(L, "jnet.exec: program required");
    }
    prog = luaL_checkstring(L, 1);
    prog = resolve_program(prog, resolved, sizeof(resolved));
    args = (const char **)calloc((size_t)n + 1u, sizeof(args[0]));
    if (args == NULL) {
        return luaL_error(L, "jnet.exec: out of memory");
    }
    args[0] = prog;
    for (i = 1; i < n; ++i) {
        size_t len;
        const char *s = luaL_checklstring(L, i + 1, &len);

        (void)len;
        args[i] = s;
    }
    args[n] = NULL;

#ifdef _WIN32
    {
        intptr_t rc = _spawnv(_P_WAIT, prog, args);
        int saved = errno;
        free(args);
        if (rc < 0) {
            return luaL_error(L, "jnet.exec: %s: %s", prog,
                              strerror(saved));
        }
        lua_pushinteger(L, (lua_Integer)rc);
    }
#else
    {
        pid_t pid = fork();
        int status = 0;

        if (pid < 0) {
            int saved = errno;
            free(args);
            return luaL_error(L, "jnet.exec: fork: %s", strerror(saved));
        }
        if (pid == 0) {
            execvp(prog, (char *const *)args);
            _exit(127);
        }
        while (waitpid(pid, &status, 0) < 0) {
            if (errno != EINTR) {
                int saved = errno;
                free(args);
                return luaL_error(L, "jnet.exec: waitpid: %s",
                                  strerror(saved));
            }
        }
        free(args);
        if (WIFEXITED(status)) {
            lua_pushinteger(L, WEXITSTATUS(status));
        } else if (WIFSIGNALED(status)) {
            lua_pushinteger(L, 128 + WTERMSIG(status));
        } else {
            lua_pushinteger(L, 1);
        }
    }
#endif
    return 1;
}

static void register_jnet(lua_State *L)
{
    lua_newtable(L);
    lua_pushcfunction(L, l_jnet_version);
    lua_setfield(L, -2, "version");
    lua_pushcfunction(L, l_jnet_platform);
    lua_setfield(L, -2, "platform");
    lua_pushcfunction(L, l_jnet_bindir);
    lua_setfield(L, -2, "bindir");
    lua_pushcfunction(L, l_jnet_script_path);
    lua_setfield(L, -2, "script_path");
    lua_pushcfunction(L, l_jnet_which);
    lua_setfield(L, -2, "which");
    lua_newtable(L);
    lua_pushcfunction(L, l_config_check);
    lua_setfield(L, -2, "check");
    lua_pushcfunction(L, l_config_show);
    lua_setfield(L, -2, "show");
    lua_pushcfunction(L, l_config_gen);
    lua_setfield(L, -2, "gen");
    lua_pushcfunction(L, l_config_eval);
    lua_setfield(L, -2, "eval");
    lua_setfield(L, -2, "config");
    lua_pushcfunction(L, l_jnet_exec);
    lua_setfield(L, -2, "exec");
    lua_setglobal(L, "jnet");
}

int main(int argc, char **argv)
{
    lua_State *L;
    int i;
    int status = 1;

    init_bindir(argc > 0 ? argv[0] : "jnet-lua");
    if (!find_script()) {
        fprintf(stderr,
                "jnet-lua: cannot find lua/jnet.lua near %s "
                "(set JNET_LUA_SCRIPT)\n",
                g_bindir);
        return 1;
    }
    L = luaL_newstate();
    if (L == NULL) {
        fprintf(stderr, "jnet-lua: out of memory\n");
        return 1;
    }
    luaL_openlibs(L);
    register_jnet(L);
    lua_newtable(L);
    lua_pushstring(L, g_script);
    lua_rawseti(L, -2, 0);
    for (i = 1; i < argc; ++i) {
        lua_pushstring(L, argv[i]);
        lua_rawseti(L, -2, i);
    }
    lua_setglobal(L, "arg");

    if (luaL_loadfilex(L, g_script, "t") != LUA_OK) {
        fprintf(stderr, "jnet-lua: %s\n", lua_tostring(L, -1));
        lua_close(L);
        return 1;
    }
    if (lua_pcall(L, 0, 0, 0) != LUA_OK) {
        fprintf(stderr, "jnet-lua: %s\n", lua_tostring(L, -1));
    } else {
        status = 0;
    }
    lua_close(L);
    return status;
}
