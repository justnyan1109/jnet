#include <jnet/jnet.h>

#include <stdio.h>

#include "tcp_scenario.h"

int main(void)
{
    int failed;

    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "init failed\n");
        return 1;
    }
    failed = tcp_scenario_parity() != 0;
    jnet_net_cleanup();
    if (failed) {
        return 1;
    }
    printf("tcp readiness/completion parity tests passed\n");
    return 0;
}
