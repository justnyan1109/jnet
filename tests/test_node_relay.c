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

static jnet_time_ms now_ms(void)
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

typedef struct triple {
    jnet_reactor *reactors[3];
    jnet_node *nodes[3];
} triple;

static void step(triple *t)
{
    jnet_time_ms now = now_ms();

    jnet_node_tick(t->nodes[0], now);
    jnet_node_tick(t->nodes[1], now);
    jnet_node_tick(t->nodes[2], now);
    (void)jnet_reactor_run_once(t->reactors[0], 1);
    (void)jnet_reactor_run_once(t->reactors[1], 1);
    (void)jnet_reactor_run_once(t->reactors[2], 1);
}

static jnet_node *make_node(jnet_identity *id, jnet_reactor *reactor,
                            jnet_io *io, int auto_punch)
{
    jnet_node_config cfg = jnet_node_config_default(id);
    jnet_node *node = NULL;

    cfg.reactor = reactor;
    cfg.io = io;
    cfg.transport = JNET_TRANSPORT_UDP;
    cfg.auto_punch = (uint8_t)auto_punch;
    if (jnet_node_create(&cfg, &node) != JNET_OK) {
        return NULL;
    }
    return node;
}

static size_t make_relay_candidate(uint8_t *out, uint16_t relay_port)
{
    static const char ip[] = "127.0.0.1";
    size_t len = sizeof(ip) - 1u;

    out[0] = 2u;
    out[1] = JNET_NODE_CANDIDATE_RELAY;
    out[2] = 1u;
    out[3] = 0u;
    out[4] = (uint8_t)len;
    memcpy(out + 5, ip, len);
    out[5 + len] = (uint8_t)(relay_port >> 8);
    out[6 + len] = (uint8_t)relay_port;
    return 7u + len;
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_identity ids[3];
    jnet_reactor *reactors[3] = { NULL, NULL, NULL };
    jnet_io *ios[3] = { NULL, NULL, NULL };
    jnet_node *nodes[3] = { NULL, NULL, NULL };
    uint16_t ports[3] = { 0, 0, 0 };
    uint8_t candidate[64];
    size_t candidate_len;
    triple t;
    jnet_time_ms end;
    int i;

    memset(&t, 0, sizeof(t));
    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    for (i = 0; i < 3; ++i) {
        CHECK(jnet_identity_generate(&ids[i], &idcfg) == JNET_OK);
        CHECK(jnet_reactor_create(&rcfg, &reactors[i]) == JNET_OK);
        CHECK(jnet_io_create("poll", &ios[i]) == JNET_OK);
        nodes[i] = make_node(&ids[i], reactors[i], ios[i], i < 2);
        CHECK(nodes[i] != NULL);
        t.reactors[i] = reactors[i];
        t.nodes[i] = nodes[i];
        CHECK(jnet_node_listen(nodes[i], 0, &ports[i]) == JNET_OK);
    }

    candidate_len = make_relay_candidate(candidate, ports[2]);
    CHECK(jnet_node_channel_input(nodes[0], &ids[1].id,
                                  JNET_NODE_CHANNEL_CANDIDATE, candidate,
                                  candidate_len) == JNET_OK);
    CHECK(jnet_node_channel_input(nodes[1], &ids[0].id,
                                  JNET_NODE_CHANNEL_CANDIDATE, candidate,
                                  candidate_len) == JNET_OK);

    end = now_ms() + 15000;
    while (now_ms() < end &&
           (jnet_node_peer_count(nodes[0]) != 1 ||
            jnet_node_peer_count(nodes[1]) != 1 ||
            jnet_node_peer_count(nodes[2]) != 2)) {
        step(&t);
    }
    CHECK(jnet_node_peer_count(nodes[0]) == 1);
    CHECK(jnet_node_peer_count(nodes[1]) == 1);
    CHECK(jnet_node_peer_count(nodes[2]) == 2);
    CHECK(jnet_node_get_nat_stats(nodes[0]).relay_fallbacks != 0);

    for (i = 0; i < 3; ++i) {
        jnet_node_destroy(nodes[i]);
        jnet_io_destroy(ios[i]);
        jnet_reactor_destroy(reactors[i]);
        jnet_identity_clear(&ids[i]);
    }
    jnet_net_cleanup();
    printf("relay fallback tests passed\n");
    return 0;
}
