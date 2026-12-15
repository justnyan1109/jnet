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
#define JNET_VERSION "0.2.7"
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
        "  crypto         run crypto provider self-tests\n"
        "  stun           discover the external IP:PORT via STUN\n"
        "  config         check, show or generate a Lua config\n"
        "  -genconf       print a default config to stdout\n"
        "  version        print version\n"
        "\n"
        "examples:\n"
        "  %s tun --config /etc/jnet/jnet.lua --install-routes\n"
        "  %s config gen /etc/jnet/jnet.lua   # write default config\n"
        "  %s identity --id /var/lib/jnet/node.id\n"
        "  %s route install --tun jnet0\n"
        "  %s ctl --http 127.0.0.1:7601 map\n",
        prog, prog, prog, prog, prog, prog);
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
    const char *action = NULL;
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
        } else if (action == NULL && strcmp(argv[i], "rotate") == 0) {
            action = argv[i];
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
    if (action != NULL && strcmp(action, "rotate") == 0) {
        jnet_identity previous;
        char backup[JNET_PATH_MAX];
        char previous_node[JNET_ADDRESS_TEXT_MAX];

        if (!file_exists(path)) {
            fprintf(stderr, "identity: %s does not exist\n", path);
            return 1;
        }
        if (jnet_identity_load(path, passphrase, &previous) != JNET_OK) {
            fprintf(stderr,
                    "identity: cannot load %s (wrong passphrase or bad file)\n",
                    path);
            return 1;
        }
        (void)jnet_address_format(&previous.id, previous_node,
                                  sizeof(previous_node));
        jnet_identity_clear(&previous);
        if (jnet_identity_rotate(path, passphrase, &fcfg, &id) != JNET_OK) {
            fprintf(stderr, "identity: rotation failed for %s\n", path);
            return 1;
        }
        (void)jnet_address_format(&id.id, node, sizeof(node));
        if (jnet_address_ipv6(&id.id, addr) == JNET_OK) {
            (void)jnet_address_ipv6_format(addr, ipv6, sizeof(ipv6));
        } else {
            ipv6[0] = '\0';
        }
        snprintf(backup, sizeof(backup), "%s.bak", path);
        printf("identity=%s\nprevious=%s\nnode=%s\nipv6=%s\nbackup=%s\n",
               path, previous_node, node, ipv6, backup);
        jnet_identity_clear(&id);
        return 0;
    }
    if (file_exists(path)) {
        if (jnet_identity_load(path, passphrase, &id) != JNET_OK) {
            fprintf(stderr,
                    "identity: cannot load %s (wrong passphrase or bad file)\n",
                    path);
            return 1;
        }
    } else {
        if (jnet_identity_generate(&id, &cfg) != JNET_OK) {
            if (!jnet_crypto_supports(JNET_ALG_SIG_MLDSA65)) {
                fprintf(stderr,
                        "identity: ML-DSA-65 unavailable; use OpenSSL 3.5+, liboqs, or JNET_CRYPTO=classic\n");
            }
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

static int cmd_route(int argc, char **argv){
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
    {
        jnet_status status =
            strcmp(action, "install") == 0
                ? jnet_route_os_install(tun, NULL, prefix)
                : jnet_route_os_remove(tun, NULL, prefix);

        if (status != JNET_OK) {
            fprintf(stderr, "route: cannot %s %s dev %s\n", action, prefix,
                    tun);
            return 1;
        }
        printf("%s %s dev %s\n", action, prefix, tun);
        return 0;
    }
}

static int cmd_stun(int argc, char **argv)
{
    const char *endpoint = NULL;
    char host[256];
    char ip[64];
    uint16_t port = 0;
    uint16_t mapped_port = 0;
    int i;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--server") == 0 && i + 1 < argc) {
            endpoint = argv[++i];
        } else {
            fprintf(stderr, "stun: unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    if (endpoint == NULL ||
        !jnet_json_parse_endpoint(endpoint, host, sizeof(host), &port)) {
        fprintf(stderr, "usage: jnet stun --server IP:PORT\n");
        return 2;
    }
    if (jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "stun: crypto init failed\n");
        return 1;
    }
    if (jnet_stun_query(host, port, 3000, ip, sizeof(ip), &mapped_port) !=
        JNET_OK) {
        fprintf(stderr, "stun: no response from %s:%u\n", host,
                (unsigned)port);
        return 1;
    }
    printf("mapped=%s:%u\n", ip, (unsigned)mapped_port);
    return 0;
}

static int cmd_crypto(int argc, char **argv)
{
    static const struct {
        const char *name;
        jnet_alg alg;
    } checks[] = {
        { "sha256",              JNET_ALG_HASH_SHA256 },
        { "x25519",              JNET_ALG_KEM_X25519 },
        { "ml-kem-768",          JNET_ALG_KEM_MLKEM768 },
        { "ed25519",             JNET_ALG_SIG_ED25519 },
        { "ml-dsa-65",           JNET_ALG_SIG_MLDSA65 },
        { "ml-dsa-87",           JNET_ALG_SIG_MLDSA87 },
        { "chacha20-poly1305",   JNET_ALG_AEAD_CHACHA20_POLY1305 }
    };
    size_t i;
    int failed = 0;

    if (argc != 1 || strcmp(argv[0], "check") != 0) {
        fprintf(stderr, "usage: jnet crypto check\n");
        return 2;
    }
    if (jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "crypto: provider initialization failed\n");
        return 1;
    }
    for (i = 0; i < sizeof(checks) / sizeof(checks[0]); ++i) {
        const jnet_crypto_provider *provider =
            jnet_crypto_provider_for(checks[i].alg);
        jnet_status status;

        if (provider == NULL) {
            printf("%-18s missing\n", checks[i].name);
            continue;
        }
        status = jnet_crypto_self_test(checks[i].alg);
        if (status == JNET_OK) {
            printf("%-18s ok      %s\n", checks[i].name, provider->name);
        } else {
            printf("%-18s FAILED  %s: %s\n", checks[i].name,
                   provider->name, jnet_status_str(status));
            failed = 1;
        }
    }
    return failed;
}

static void print_json_string(const char *s)
{
    const unsigned char *p = (const unsigned char *)(s != NULL ? s : "");

    putchar('"');
    while (*p != '\0') {
        unsigned char c = *p++;

        switch (c) {
        case '"':
            fputs("\\\"", stdout);
            break;
        case '\\':
            fputs("\\\\", stdout);
            break;
        case '\b':
            fputs("\\b", stdout);
            break;
        case '\f':
            fputs("\\f", stdout);
            break;
        case '\n':
            fputs("\\n", stdout);
            break;
        case '\r':
            fputs("\\r", stdout);
            break;
        case '\t':
            fputs("\\t", stdout);
            break;
        default:
            if (c < 0x20u) {
                printf("\\u%04x", (unsigned)c);
            } else {
                putchar((int)c);
            }
            break;
        }
    }
    putchar('"');
}

static int cmd_config(int argc, char **argv)
{
    const char *action = NULL;
    const char *path = NULL;
    int force = 0;
    jnet_tool_config cfg;
    char err[160];
    int i;

    for (i = 0; i < argc; ++i) {
        if ((strcmp(argv[i], "--config") == 0 ||
             strcmp(argv[i], "--out") == 0) &&
            i + 1 < argc) {
            path = argv[++i];
        } else if (strcmp(argv[i], "--force") == 0) {
            force = 1;
        } else if (action == NULL &&
                   (strcmp(argv[i], "check") == 0 ||
                    strcmp(argv[i], "show") == 0 ||
                    strcmp(argv[i], "gen") == 0 ||
                    strcmp(argv[i], "generate") == 0)) {
            action = argv[i];
        } else if (path == NULL && action != NULL &&
                   (strcmp(action, "gen") == 0 ||
                    strcmp(action, "generate") == 0)) {
            path = argv[i];
        } else {
            fprintf(stderr, "config: unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    if (action != NULL &&
        (strcmp(action, "gen") == 0 || strcmp(action, "generate") == 0)) {
        FILE *fp;

        if (path == NULL || strcmp(path, "-") == 0) {
            jnet_tool_config_write_default(stdout);
            return 0;
        }
        if (!force) {
            fp = fopen(path, "rb");
            if (fp != NULL) {
                fclose(fp);
                fprintf(stderr,
                        "config: %s exists (use --force to overwrite)\n",
                        path);
                return 1;
            }
        }
        fp = fopen(path, "wb");
        if (fp == NULL) {
            fprintf(stderr, "config: cannot write %s\n", path);
            return 1;
        }
        jnet_tool_config_write_default(fp);
        if (fclose(fp) != 0) {
            fprintf(stderr, "config: cannot write %s\n", path);
            return 1;
        }
        fprintf(stderr, "wrote %s\n", path);
        return 0;
    }
    if (action == NULL || path == NULL) {
        fprintf(stderr,
                "usage: jnet config check|show --config PATH\n"
                "       jnet config gen [PATH] [--force]\n");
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
        print_json_string(cfg.identity);
    } else {
        printf("null");
    }
    printf(",\"listen\":%u,\"seconds\":%d,\"peers\":[",
           (unsigned)(cfg.have_listen ? cfg.listen_port : 0), cfg.seconds);
    for (i = 0; i < (int)cfg.peer_count; ++i) {
        char peer[320];

        snprintf(peer, sizeof(peer), "%s:%u", cfg.peers[i].host,
                 (unsigned)cfg.peers[i].port);
        if (i != 0) {
            putchar(',');
        }
        print_json_string(peer);
    }
    printf("],\"crypto\":{\"mode\":");
    print_json_string(cfg.have_crypto_mode ? cfg.crypto_mode : "default");
    printf(",\"provider\":");
    print_json_string(cfg.have_crypto_provider ? cfg.crypto_provider : "auto");
    printf(",\"kem\":");
    print_json_string(cfg.have_crypto_kem ? cfg.crypto_kem : "auto");
    printf(",\"aead\":");
    print_json_string(cfg.have_crypto_aead ? cfg.crypto_aead
                                           : "chacha20-poly1305");
    printf(",\"hash\":");
    print_json_string(cfg.have_crypto_hash ? cfg.crypto_hash : "sha256");
    printf(",\"kdf\":");
    print_json_string(cfg.have_crypto_kdf ? cfg.crypto_kdf : "hkdf-sha256");
    printf("},\"tun\":{\"name\":");
    if (cfg.have_tun_name) {
        print_json_string(cfg.tun_name);
    } else {
        printf("null");
    }
    printf(",\"mtu\":%u,\"install_routes\":%s},\"cover\":{"
           "\"interval_ms\":%u,\"size\":%u},"
           "\"path_delay_max_ms\":%u,"
           "\"keepalive_ms\":%u,\"rtt_interval_ms\":%u,"
           "\"announce_interval_ms\":%u,\"heartbeat_interval_ms\":%u,"
           "\"parent_timeout_ms\":%u,\"max_streams\":%u,\"max_keys\":%u,"
           "\"key_ttl_ms\":%u,\"routing\":%d,\"transport\":",
           (unsigned)cfg.mtu, cfg.install_routes ? "true" : "false",
           cfg.cover_interval_ms, (unsigned)cfg.cover_size,
           cfg.path_delay_max_ms, cfg.keepalive_ms, cfg.rtt_interval_ms,
           cfg.announce_interval_ms, cfg.heartbeat_interval_ms,
           cfg.parent_timeout_ms, (unsigned)cfg.max_streams,
           (unsigned)cfg.max_keys, cfg.key_ttl_ms, cfg.routing);
    printf("\"%s\",\"auto_punch\":%s,\"blocklist_file\":",
           cfg.transport == JNET_TRANSPORT_UDP
               ? "udp"
               : (cfg.transport == JNET_TRANSPORT_QUIC ? "quic" : "tcp"),
           cfg.auto_punch ? "true" : "false");
    print_json_string(cfg.blocklist_file);
    printf("}\n");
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
    if (strcmp(command, "crypto") == 0) {
        return cmd_crypto(argc - 2, &argv[2]);
    }
    if (strcmp(command, "stun") == 0) {
        return cmd_stun(argc - 2, &argv[2]);
    }
    if (strcmp(command, "config") == 0) {
        return cmd_config(argc - 2, &argv[2]);
    }
    if (strcmp(command, "-genconf") == 0 ||
        strcmp(command, "--genconf") == 0) {
        jnet_tool_config_write_default(stdout);
        return 0;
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
