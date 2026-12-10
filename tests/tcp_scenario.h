#ifndef JNET_TEST_TCP_SCENARIO_H
#define JNET_TEST_TCP_SCENARIO_H

#include <jnet/jnet.h>

/*
 * One loopback scenario shared by the readiness and completion tests:
 * handshake, data in both directions, keepalive, reconnect, data again.
 * The only difference between runs is how the TCP objects select their
 * backend, so the results can be compared field by field.
 */
typedef struct tcp_scenario_options {
    /* Explicit backend (poll/IOCP). NULL uses the path selected by the
     * library: owned poll completion, or readiness when use_readiness=1. */
    jnet_io *io;
    /* 0 = library default, 1 = readiness, -1 = forced completion. */
    int use_readiness;
} tcp_scenario_options;

typedef struct tcp_scenario_result {
    int client_established;
    int server_established;
    int a_to_b;
    int b_to_a;
    int after_reconnect;
    int keepalive_timeouts;
    uint8_t a_to_b_data[64];
    size_t a_to_b_len;
    uint8_t b_to_a_data[64];
    size_t b_to_a_len;
    uint8_t after_reconnect_data[64];
    size_t after_reconnect_len;
} tcp_scenario_result;

/* Runs the scenario; returns 0 on success and fills result. */
int tcp_scenario_run(const tcp_scenario_options *options,
                     tcp_scenario_result *result);

/* Runs it twice (readiness vs default completion) and asserts parity. */
int tcp_scenario_parity(void);

#endif /* JNET_TEST_TCP_SCENARIO_H */
