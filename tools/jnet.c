/*
 * jnet command-line interface.
 *
 * The jnet binary is the stable entry point. Subcommands run the TUN daemon,
 * userspace stack, SOCKS tool or API client from the same installation.
 */

#include <jnet/jnet.h>
#include <jnet/address.h>
#include <jnet/identity_file.h>

#include "jnet_config.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <process.h>
#include <io.h>
#define JNET_EXE_SUFFIX ".exe"
#else
#include <sys/wait.h>
#include <unistd.h>
#define JNET_EXE_SUFFIX ""
#endif

#ifndef JNET_VERSION
#define JNET_VERSION "0.1.0"
#endif

#define JNET_PATH_MAX 4096
#define JNET_MAX_ARGS 256

static void usage(const char *prog)
{
    fprintf(stderr,
        "usage: %s COMMAND [ARGS...]\n"
        "\n"
        "commands:\n"
        "  tun | daemon   run the TUN node (jnet-daemon)\n"
        "  run            alias for tun\n"
        "  stack          run the userspace TCP/IP and SOCKS5 node\n"
        "  socks          run the SOCKS tool\n"
        "  ctl            run the local API client\n"
        "  mesh           run the demo mesh tool\n"
        "  node           run the minimal node example\n"
        "  identity       create or show an identity file\n"
        "  route          install/remove the overlay route\n"
        "  config         check or show a JSON config\n"
        "  version        print version\n"
        "\n"
        "examples:\n"
        "  %s tun --config /etc/jnet/jnet.json --install-routes\n"
        "  %s identity --id /var/lib/jnet/node.id\n"
        "  %s route install --tun jnet0\n"
        "  %s ctl --http 127.0.0.1:7601 map\n",
        prog, prog, prog, prog, prog);
}

static void sibling_path(const char *argv0, const char *name, char *out,
                         size_t cap)
{
    const char *slash = strrchr(argv0, '/');
    const char *bslash = strrchr(argv0, '\\');
    const char *sep = slash != NULL ? slash : bslash;
    size_t dir_len = sep != NULL ? (size_t)(sep - argv0) + 1u : 0;

    if (dir_len != 0) {
        snprintf(out, cap, "%.*s%s%s", (int)dir_len, argv0, name,
                 JNET_EXE_SUFFIX);
    } else {
        snprintf(out, cap, "%s%s", name, JNET_EXE_SUFFIX);
    }
}

static int run_child(const char *argv0, const char *name, char **args,
                     int arg_count)
{
    char exe[JNET_PATH_MAX];
    char *child[JNET_MAX_ARGS + 2];
    int i;

    if (arg_count < 0 || arg_count > JNET_MAX_ARGS) {
        fprintf(stderr, "too many arguments\n");
        return 2;
    }
    sibling_path(argv0, name, exe, sizeof(exe));
    child[0] = exe;
    for (i = 0; i < arg_count; ++i) {
        child[i + 1] = args[i];
    }
    child[arg_count + 1] = NULL;

#ifdef _WIN32
    {
        intptr_t rc = _spawnv(_P_WAIT, exe, (const char *const *)child);

        if (rc == -1) {
            fprintf(stderr, "cannot run %s\n", exe);
            return 127;
        }
        return (int)rc;
    }
#else
    execvp(exe, child);
    fprintf(stderr, "cannot run %s\n", exe);
    return 127;
#endif
}

static int file_exists(const char *path)
{
#ifdef _WIN32
    return _access(path, 0) == 0;
#else
    return access(path, F_OK) == 0;
#endif
}

static int cmd_identity(int argc, char **argv)
{
    const char *path = NULL;
    const char *passphrase = getenv("JNET_PASSPHRASE");
    jnet_identity_config cfg;
    jnet_identity_file_config fcfg;
    jnet_identity id;
    char node[JNET_ADDRESS_TEXT_MAX];
    char ipv6[64];
    uint8_t addr[16];
    int i;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--id") == 0 && i + 1 < argc) {
            path = argv[++i];
        } else {
            fprintf(stderr, "identity: unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    if (path == NULL) {
        path = "jnet.id";
    }
    if (passphrase == NULL) {
        passphrase = "jnet";
    }
    if (jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "identity: crypto init failed\n");
        return 1;
    }
    cfg = jnet_identity_config_default();
    fcfg = jnet_identity_file_config_default();
    if (file_exists(path)) {
        if (jnet_identity_load(path, passphrase, &id) != JNET_OK) {
            fprintf(stderr,
                    "identity: cannot load %s (wrong passphrase or bad file)\n",
                    path);
            return 1;
        }
    } else {
        if (jnet_identity_generate(&id, &cfg) != JNET_OK) {
            fprintf(stderr, "identity: generation failed\n");
            return 1;
        }
        if (jnet_identity_save(path, &id, passphrase, &fcfg) != JNET_OK) {
            fprintf(stderr, "identity: cannot save %s\n", path);
            jnet_identity_clear(&id);
            return 1;
        }
    }
    (void)jnet_address_format(&id.id, node, sizeof(node));
    if (jnet_address_ipv6(&id.id, addr) == JNET_OK) {
        (void)jnet_address_ipv6_format(addr, ipv6, sizeof(ipv6));
    } else {
        ipv6[0] = '\0';
    }
    printf("identity=%s\nnode=%s\nipv6=%s\n", path, node, ipv6);
    jnet_identity_clear(&id);
    return 0;
}

#ifndef _WIN32
static int run_ip(char *const args[])
{
    pid_t pid = fork();
    int status = 0;

    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        execvp("ip", args);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0) {
        return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
#endif

static int cmd_route(int argc, char **argv)
{
    const char *action = NULL;
    const char *tun = "jnet0";
    const char *prefix = "600::/7";
    int i;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--tun") == 0 && i + 1 < argc) {
            tun = argv[++i];
        } else if (strcmp(argv[i], "--prefix") == 0 && i + 1 < argc) {
            prefix = argv[++i];
        } else if (action == NULL &&
                   (strcmp(argv[i], "install") == 0 ||
                    strcmp(argv[i], "remove") == 0)) {
            action = argv[i];
        } else {
            fprintf(stderr, "route: unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    if (action == NULL) {
        fprintf(stderr, "usage: jnet route install|remove [--tun NAME]\n");
        return 2;
    }
#ifdef _WIN32
    (void)action;
    (void)tun;
    (void)prefix;
    fprintf(stderr, "route: ip route management is POSIX-only\n");
    return 1;
#else
    {
        char *link_args[] = { "ip", "link", "set", "dev", (char *)tun, "up",
                              NULL };
        char *route_args[] = { "ip", "-6", "route",
                               (char *)(strcmp(action, "install") == 0
                                            ? "replace"
                                            : "del"),
                               (char *)prefix, "dev", (char *)tun, NULL };

        if (run_ip(link_args) != 0) {
            fprintf(stderr, "route: cannot bring %s up\n", tun);
            return 1;
        }
        if (run_ip(route_args) != 0) {
            fprintf(stderr, "route: cannot %s %s dev %s\n", action, prefix,
                    tun);
            return 1;
        }
        printf("%s %s dev %s\n", action, prefix, tun);
        return 0;
    }
#endif
}

static int cmd_config(int argc, char **argv)
{
    const char *action = NULL;
    const char *path = NULL;
    jnet_tool_config cfg;
    char err[160];
    int i;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            path = argv[++i];
        } else if (action == NULL &&
                   (strcmp(argv[i], "check") == 0 ||
                    strcmp(argv[i], "show") == 0)) {
            action = argv[i];
        } else {
            fprintf(stderr, "config: unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    if (action == NULL || path == NULL) {
        fprintf(stderr,
                "usage: jnet config check|show --config PATH\n");
        return 2;
    }
    jnet_tool_config_init(&cfg);
    if (!jnet_tool_config_load(path, &cfg, err, sizeof(err))) {
        fprintf(stderr, "config: %s\n", err);
        return 1;
    }
    if (strcmp(action, "check") == 0) {
        printf("ok %s\n", path);
        return 0;
    }
    printf("{\"ok\":true,\"identity\":");
    if (cfg.have_identity) {
        printf("\"%s\"", cfg.identity);
    } else {
        printf("null");
    }
    printf(",\"listen\":%u,\"seconds\":%d,\"peers\":[",
           (unsigned)(cfg.have_listen ? cfg.listen_port : 0), cfg.seconds);
    for (i = 0; i < (int)cfg.peer_count; ++i) {
        printf("%s\"%s:%u\"", i == 0 ? "" : ",",
               cfg.peers[i].host, (unsigned)cfg.peers[i].port);
    }
    printf("],\"tun\":{\"name\":");
    if (cfg.have_tun_name) {
        printf("\"%s\"", cfg.tun_name);
    } else {
        printf("null");
    }
    printf(",\"mtu\":%u,\"install_routes\":%s},\"cover\":{"
           "\"interval_ms\":%u,\"size\":%u},"
           "\"path_delay_max_ms\":%u,"
           "\"keepalive_ms\":%u,\"rtt_interval_ms\":%u,"
           "\"announce_interval_ms\":%u,\"parent_timeout_ms\":%u,"
           "\"routing\":%d}\n",
           (unsigned)cfg.mtu, cfg.install_routes ? "true" : "false",
           cfg.cover_interval_ms, (unsigned)cfg.cover_size,
           cfg.path_delay_max_ms, cfg.keepalive_ms, cfg.rtt_interval_ms,
           cfg.announce_interval_ms, cfg.parent_timeout_ms, cfg.routing);
    return 0;
}

int main(int argc, char **argv)
{
    const char *command;

    if (argc < 2) {
        usage(argv[0]);
        return 2;
    }
    command = argv[1];
    if (strcmp(command, "version") == 0 ||
        strcmp(command, "--version") == 0 ||
        strcmp(command, "-V") == 0) {
        printf("jnet %s\n", JNET_VERSION);
        return 0;
    }
    if (strcmp(command, "help") == 0 || strcmp(command, "--help") == 0 ||
        strcmp(command, "-h") == 0) {
        usage(argv[0]);
        return 0;
    }
    if (strcmp(command, "identity") == 0) {
        return cmd_identity(argc - 2, &argv[2]);
    }
    if (strcmp(command, "route") == 0) {
        return cmd_route(argc - 2, &argv[2]);
    }
    if (strcmp(command, "config") == 0) {
        return cmd_config(argc - 2, &argv[2]);
    }
    if (strcmp(command, "tun") == 0 || strcmp(command, "daemon") == 0 ||
        strcmp(command, "run") == 0) {
        return run_child(argv[0], "jnet-daemon", &argv[2], argc - 2);
    }
    if (strcmp(command, "stack") == 0) {
        return run_child(argv[0], "jnet-stack", &argv[2], argc - 2);
    }
    if (strcmp(command, "socks") == 0) {
        return run_child(argv[0], "jnet-socks", &argv[2], argc - 2);
    }
    if (strcmp(command, "ctl") == 0) {
        return run_child(argv[0], "jnetctl", &argv[2], argc - 2);
    }
    if (strcmp(command, "mesh") == 0) {
        return run_child(argv[0], "jnet-mesh", &argv[2], argc - 2);
    }
    if (strcmp(command, "node") == 0) {
        return run_child(argv[0], "jnet-node", &argv[2], argc - 2);
    }
    usage(argv[0]);
    return 2;
}
