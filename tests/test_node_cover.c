#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#else
#include <time.h>
#endif

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                        \
        }                                                                    \
    } while (0)

typedef struct pair {
    jnet_reactor *reactors[2];
    jnet_node *nodes[2];
} pair;

static jnet_time_ms test_now_ms(void)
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

static void pair_step(pair *p)
{
    jnet_time_ms now = test_now_ms();

    jnet_node_tick(p->nodes[0], now);
    jnet_node_tick(p->nodes[1], now);
    (void)jnet_reactor_run_once(p->reactors[0], 1);
    (void)jnet_reactor_run_once(p->reactors[1], 1);
}

static void pair_pump(pair *p, int ms)
{
    jnet_time_ms end = test_now_ms() + (jnet_time_ms)ms;

    while (test_now_ms() < end) {
        pair_step(p);
    }
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_node_config config;
    jnet_io *io_a = NULL;
    jnet_io *io_b = NULL;
    jnet_reactor *reactor_a = NULL;
    jnet_reactor *reactor_b = NULL;
    jnet_node *node_a = NULL;
    jnet_node *node_b = NULL;
    jnet_node_peer_stats before;
    jnet_node_peer_stats after;
    pair p;
    uint16_t port = 0;

    memset(&p, 0, sizeof(p));
    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&id_a, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&id_b, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor_a) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor_b) == JNET_OK);
    CHECK(jnet_io_create("poll", &io_a) == JNET_OK);
    CHECK(jnet_io_create("poll", &io_b) == JNET_OK);
    p.reactors[0] = reactor_a;
    p.reactors[1] = reactor_b;

    config = jnet_node_config_default(&id_a);
    config.reactor = reactor_a;
    config.io = io_a;
    config.rtt_interval_ms = 50;
    config.disable_e2e = 1;
    config.cover_interval_ms = 50;
    config.cover_size = 64;
    CHECK(jnet_node_create(&config, &node_a) == JNET_OK);
    p.nodes[0] = node_a;

    config = jnet_node_config_default(&id_b);
    config.reactor = reactor_b;
    config.io = io_b;
    config.rtt_interval_ms = 50;
    config.disable_e2e = 1;
    config.cover_interval_ms = 50;
    config.cover_size = 64;
    CHECK(jnet_node_create(&config, &node_b) == JNET_OK);
    p.nodes[1] = node_b;

    CHECK(jnet_node_listen(node_a, 0, &port) == JNET_OK);
    CHECK(jnet_node_connect(node_b, "127.0.0.1", port) == JNET_OK);
    {
        jnet_time_ms end = test_now_ms() + 5000;

        while (test_now_ms() < end &&
               (jnet_node_peer_count(node_a) != 1 ||
                jnet_node_peer_count(node_b) != 1)) {
            pair_step(&p);
        }
    }
    CHECK(jnet_node_peer_count(node_a) == 1);
    CHECK(jnet_node_peer_count(node_b) == 1);

    CHECK(jnet_node_peer_stats_get(node_a, 0, &before) == JNET_OK);
    pair_pump(&p, 800);
    CHECK(jnet_node_peer_stats_get(node_a, 0, &after) == JNET_OK);
    CHECK(after.bytes_sent > before.bytes_sent);
    CHECK(after.bytes_received > before.bytes_received);

    jnet_node_destroy(node_b);
    jnet_node_destroy(node_a);
    jnet_io_destroy(io_b);
    jnet_io_destroy(io_a);
    jnet_reactor_destroy(reactor_b);
    jnet_reactor_destroy(reactor_a);
    printf("cover traffic ok\n");
    return 0;
}
