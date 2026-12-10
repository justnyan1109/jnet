/*
 * jnet: command-line interface for the jnet tools.
 *
 * This is a thin dispatcher: jnet-tun/jnet-stack keep owning their event
 * loops, while users get one command and one JSON config.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <process.h>
#define JNET_EXE_SUFFIX ".exe"
#else
#include <unistd.h>
#define JNET_EXE_SUFFIX ""
#endif

#define JNET_PATH_MAX 4096
#define JNET_MAX_ARGS 256

#ifndef JNET_VERSION
#define JNET_VERSION "0.1.0"
#endif

static void usage(const char *prog)
{
    fprintf(stderr,
        "usage: %s COMMAND [ARGS...]\n"
        "\n"
        "commands:\n"
        "  tun      run jnet-tun\n"
        "  access   run jnet-tun and use the local Access dashboard\n"
        "  stack    run jnet-stack (requires JNET_BUILD_NETSTACK)\n"
        "  mesh     run jnet-mesh\n"
        "  node     run jnet-node\n"
        "  socks    run jnet-socks\n"
        "  ctl      run jnetctl (HTTP/Unix API client)\n"
        "  run      run tun or stack from one config; --mode stack selects stack\n"
        "  version  print jnet version\n"
        "\n"
        "examples:\n"
        "  %s tun --config examples/jnet-tun.json\n"
        "  %s run --config examples/jnet-tun.json\n"
        "  %s ctl status\n",
        prog, prog, prog, prog);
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

static int run_mode(const char *argv0, int argc, char **argv, int start)
{
    char *args[JNET_MAX_ARGS];
    int count = 0;
    int stack = 0;
    int i;

    for (i = start; i < argc; ++i) {
        if (strcmp(argv[i], "--mode") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "--mode wants tun or stack\n");
                return 2;
            }
            if (strcmp(argv[++i], "stack") == 0) {
                stack = 1;
            } else if (strcmp(argv[i], "tun") == 0) {
                stack = 0;
            } else {
                fprintf(stderr, "unknown mode %s\n", argv[i]);
                return 2;
            }
        } else if (strcmp(argv[i], "--stack") == 0) {
            stack = 1;
        } else if (strcmp(argv[i], "--tun") == 0) {
            stack = 0;
        } else {
            if (count >= JNET_MAX_ARGS) {
                fprintf(stderr, "too many arguments\n");
                return 2;
            }
            args[count++] = argv[i];
        }
    }
    return run_child(argv0, stack ? "jnet-stack" : "jnet-tun", args, count);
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
    if (strcmp(command, "help") == 0 ||
        strcmp(command, "--help") == 0 ||
        strcmp(command, "-h") == 0) {
        usage(argv[0]);
        return 0;
    }
    if (strcmp(command, "run") == 0) {
        return run_mode(argv[0], argc, argv, 2);
    }
    if (strcmp(command, "ctl") == 0) {
        return run_child(argv[0], "jnetctl", &argv[2], argc - 2);
    }
    if (strcmp(command, "tun") == 0) {
        return run_child(argv[0], "jnet-tun", &argv[2], argc - 2);
    }
    if (strcmp(command, "access") == 0) {
        return run_child(argv[0], "jnet-tun", &argv[2], argc - 2);
    }
    if (strcmp(command, "stack") == 0) {
        return run_child(argv[0], "jnet-stack", &argv[2], argc - 2);
    }
    if (strcmp(command, "mesh") == 0) {
        return run_child(argv[0], "jnet-mesh", &argv[2], argc - 2);
    }
    if (strcmp(command, "node") == 0) {
        return run_child(argv[0], "jnet-node", &argv[2], argc - 2);
    }
    if (strcmp(command, "socks") == 0) {
        return run_child(argv[0], "jnet-socks", &argv[2], argc - 2);
    }
    usage(argv[0]);
    return 2;
}
