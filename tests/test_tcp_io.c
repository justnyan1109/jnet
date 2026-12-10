#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#include "tcp_scenario.h"

int main(int argc, char **argv)
{
    const char *backend = argc > 1 ? argv[1] : "poll";
    tcp_scenario_options options;
    tcp_scenario_result result;
    jnet_io *io = NULL;
    int failed;

    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "init failed\n");
        return 1;
    }
    if (jnet_io_create(backend, &io) != JNET_OK) {
        if (strcmp(backend, "io_uring") == 0) {
            printf("tcp io %s skipped (backend unavailable)\n", backend);
            jnet_net_cleanup();
            return 0;
        }
        fprintf(stderr, "io backend '%s' unavailable\n", backend);
        return 1;
    }
    if (strcmp(backend, "io_uring") == 0) {
        const jnet_io_ops *ops = jnet_io_get_ops(io);

        if (ops == NULL || strcmp(ops->name, "io_uring") != 0) {
            /* The runtime fell back to poll (seccomp, old kernel, ...). */
            printf("tcp io %s skipped (fallback to %s)\n", backend,
                   ops != NULL ? ops->name : "unknown");
            jnet_io_destroy(io);
            jnet_net_cleanup();
            return 0;
        }
    }

    memset(&options, 0, sizeof(options));
    memset(&result, 0, sizeof(result));
    options.io = io;
    failed = tcp_scenario_run(&options, &result) != 0;

    jnet_io_destroy(io);
    jnet_net_cleanup();
    if (failed) {
        return 1;
    }
    printf("tcp io %s tests passed\n", backend);
    return 0;
}
