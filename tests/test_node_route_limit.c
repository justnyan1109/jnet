#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#else
#include <time.h>
#endif

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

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

typedef struct pair {
    jnet_reactor *reactors[2];
    jnet_node *nodes[2];
} pair;

static void pair_step(pair *p)
{
    jnet_time_ms now = test_now_ms();

    jnet_node_tick(p->nodes[0], now);
    jnet_node_tick(p->nodes[1], now);
    (void)jnet_reactor_run_once(p->reactors[0], 1);
    (void)jnet_reactor_run_once(p->reactors[1], 1);
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_node_config config;
    jnet_reactor *reactor_a = NULL;
    jnet_reactor *reactor_b = NULL;
    jnet_node *node_a = NULL;
    jnet_node *node_b = NULL;
    jnet_node_peer_info info;
    pair p;
    uint16_t port = 0;
    jnet_time_ms end;
    jnet_time_ms now;
    static const uint8_t lookup[] = { 0xA7u, 6u };
    static const uint8_t announce[] = { 0xA7u, 4u };
    size_t i;

    memset(&p, 0, sizeof(p));
    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&id_a, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&id_b, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor_a) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor_b) == JNET_OK);

    config = jnet_node_config_default(&id_a);
    config.reactor = reactor_a;
    config.rate_limit_lookup_pps = 1;
    config.rate_limit_announce_pps = 1;
    CHECK(jnet_node_create(&config, &node_a) == JNET_OK);

    config = jnet_node_config_default(&id_b);
    config.reactor = reactor_b;
    CHECK(jnet_node_create(&config, &node_b) == JNET_OK);
    p.reactors[0] = reactor_a;
    p.reactors[1] = reactor_b;
    p.nodes[0] = node_a;
    p.nodes[1] = node_b;

    CHECK(jnet_node_listen(node_a, 0, &port) == JNET_OK);
    CHECK(jnet_node_connect(node_b, "127.0.0.1", port) == JNET_OK);
    end = test_now_ms() + 5000;
    for (;;) {
        if (jnet_node_peer_count(node_a) == 1 &&
            jnet_node_list_peers(node_a, &info, 1) == 1 && info.up) {
            break;
        }
        if (test_now_ms() >= end) {
            break;
        }
        pair_step(&p);
    }
    CHECK(jnet_node_peer_count(node_a) == 1);
    CHECK(jnet_node_list_peers(node_a, &info, 1) == 1);
    CHECK(info.up);
    CHECK(!jnet_node_id_is_zero(&info.id));

    /* Advance past one refill interval so both buckets start with exactly one
     * token, then measure deltas: the live link may have exchanged announces
     * during setup. */
    now = test_now_ms() + 1000;
    CHECK(jnet_node_tick(node_a, now) == JNET_OK);
    {
        jnet_node_rate_stats before = jnet_node_get_rate_stats(node_a);

        for (i = 0; i < 16u; ++i) {
            CHECK(jnet_node_route_input(node_a, info.link, lookup,
                                        sizeof(lookup)) == JNET_OK);
        }
        for (i = 0; i < 16u; ++i) {
            CHECK(jnet_node_route_input(node_a, info.link, announce,
                                        sizeof(announce)) == JNET_OK);
        }
        {
            jnet_node_rate_stats after = jnet_node_get_rate_stats(node_a);

            CHECK(after.lookups_seen - before.lookups_seen == 16u);
            CHECK(after.lookups_dropped - before.lookups_dropped == 15u);
            CHECK(after.announces_seen - before.announces_seen == 16u);
            CHECK(after.announces_dropped - before.announces_dropped == 15u);
        }
    }
    CHECK(jnet_node_get_settings(node_a).rate_limit_lookup_pps == 1);
    CHECK(jnet_node_get_settings(node_a).rate_limit_announce_pps == 1);

    jnet_node_destroy(node_a);
    jnet_node_destroy(node_b);
    jnet_reactor_destroy(reactor_a);
    jnet_reactor_destroy(reactor_b);
    printf("node route limit ok\n");
    return 0;
}
