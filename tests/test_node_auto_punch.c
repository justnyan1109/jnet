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

typedef struct pair {
    jnet_reactor *reactors[2];
    jnet_node *nodes[2];
} pair;

typedef struct candidate_state {
    int got;
    uint8_t kind;
    uint16_t priority;
} candidate_state;

static void on_candidate_ex(void *ctx, const jnet_node_candidate *cand)
{
    candidate_state *state = (candidate_state *)ctx;

    state->got = 1;
    state->kind = cand->kind;
    state->priority = cand->priority;
}

static void step(pair *p)
{
    jnet_time_ms now = now_ms();

    jnet_node_tick(p->nodes[0], now);
    jnet_node_tick(p->nodes[1], now);
    (void)jnet_reactor_run_once(p->reactors[0], 1);
    (void)jnet_reactor_run_once(p->reactors[1], 1);
}

static jnet_node *make_node(jnet_identity *id, jnet_reactor *reactor,
                            jnet_io *io, candidate_state *state)
{
    jnet_node_config cfg = jnet_node_config_default(id);
    jnet_node *node = NULL;

    cfg.reactor = reactor;
    cfg.io = io;
    cfg.transport = JNET_TRANSPORT_UDP;
    cfg.auto_punch = 1;
    cfg.on_candidate_ex = on_candidate_ex;
    cfg.ctx = state;
    if (jnet_node_create(&cfg, &node) != JNET_OK) {
        return NULL;
    }
    return node;
}

static size_t make_candidate(uint8_t *out, const char *ip, uint16_t port,
                             uint8_t kind, uint16_t priority)
{
    size_t len = strlen(ip);

    out[0] = 2u;
    out[1] = kind;
    out[2] = (uint8_t)(priority >> 8);
    out[3] = (uint8_t)priority;
    out[4] = (uint8_t)len;
    memcpy(out + 5, ip, len);
    out[5 + len] = (uint8_t)(port >> 8);
    out[6 + len] = (uint8_t)port;
    return 7u + len;
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_reactor *reactor_a = NULL;
    jnet_reactor *reactor_b = NULL;
    jnet_io *io_a = NULL;
    jnet_io *io_b = NULL;
    jnet_node *node_a = NULL;
    jnet_node *node_b = NULL;
    candidate_state state_a;
    candidate_state state_b;
    uint8_t candidate[64];
    size_t candidate_len;
    pair p;
    uint16_t port_a = 0;
    uint16_t port_b = 0;
    jnet_time_ms end;

    memset(&p, 0, sizeof(p));
    memset(&state_a, 0, sizeof(state_a));
    memset(&state_b, 0, sizeof(state_b));
    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&id_a, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&id_b, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor_a) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor_b) == JNET_OK);
    CHECK(jnet_io_create("poll", &io_a) == JNET_OK);
    CHECK(jnet_io_create("poll", &io_b) == JNET_OK);
    node_a = make_node(&id_a, reactor_a, io_a, &state_a);
    node_b = make_node(&id_b, reactor_b, io_b, &state_b);
    CHECK(node_a != NULL && node_b != NULL);
    p.reactors[0] = reactor_a;
    p.reactors[1] = reactor_b;
    p.nodes[0] = node_a;
    p.nodes[1] = node_b;

    CHECK(jnet_node_listen(node_a, 0, &port_a) == JNET_OK);
    CHECK(jnet_node_listen(node_b, 0, &port_b) == JNET_OK);
    candidate_len = make_candidate(candidate, "127.0.0.1",
                                   (uint16_t)(port_b + 1u),
                                   JNET_NODE_CANDIDATE_SRFLX, 100);
    CHECK(jnet_node_channel_input(node_a, &id_b.id,
                                  JNET_NODE_CHANNEL_CANDIDATE, candidate,
                                  candidate_len) == JNET_OK);
    candidate_len = make_candidate(candidate, "127.0.0.1", port_b,
                                   JNET_NODE_CANDIDATE_SRFLX, 10);
    CHECK(jnet_node_channel_input(node_a, &id_b.id,
                                  JNET_NODE_CHANNEL_CANDIDATE, candidate,
                                  candidate_len) == JNET_OK);
    candidate_len = make_candidate(candidate, "127.0.0.1", port_a,
                                   JNET_NODE_CANDIDATE_SRFLX, 10);
    CHECK(jnet_node_channel_input(node_b, &id_a.id,
                                  JNET_NODE_CHANNEL_CANDIDATE, candidate,
                                  candidate_len) == JNET_OK);
    CHECK(state_a.got == 1 && state_b.got == 1);
    CHECK(state_a.kind == JNET_NODE_CANDIDATE_SRFLX);
    CHECK(state_b.priority == 10);
    {
        jnet_node_candidate_info infos[4];

        CHECK(jnet_node_candidate_list(node_a, NULL, 0) == 2);
        CHECK(jnet_node_candidate_list(node_a, infos, 4) == 2);
        CHECK((infos[0].port == port_b && infos[1].port == port_b + 1u) ||
              (infos[0].port == port_b + 1u && infos[1].port == port_b));
    }

    end = now_ms() + 10000;
    while (now_ms() < end &&
           (jnet_node_peer_count(node_a) != 1 ||
            jnet_node_peer_count(node_b) != 1)) {
        step(&p);
    }
    CHECK(jnet_node_peer_count(node_a) == 1);
    CHECK(jnet_node_peer_count(node_b) == 1);
    {
        jnet_node_nat_stats stats = jnet_node_get_nat_stats(node_a);

        CHECK(stats.candidates_received >= 2);
        CHECK(stats.punch_attempts != 0);
    }

    jnet_node_destroy(node_b);
    jnet_node_destroy(node_a);
    jnet_io_destroy(io_b);
    jnet_io_destroy(io_a);
    jnet_reactor_destroy(reactor_b);
    jnet_reactor_destroy(reactor_a);
    jnet_identity_clear(&id_a);
    jnet_identity_clear(&id_b);
    jnet_net_cleanup();
    printf("auto punch tests passed\n");
    return 0;
}
