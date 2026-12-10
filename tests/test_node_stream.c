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

typedef struct endpoint {
    jnet_node_stream *incoming;
    uint8_t data[65536];
    size_t len;
} endpoint;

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

static void on_stream_open(void *ctx, const jnet_node_id *peer,
                           jnet_node_stream *stream)
{
    endpoint *ep = (endpoint *)ctx;

    (void)peer;
    ep->incoming = stream;
    if (jnet_node_stream_accept(stream) != JNET_OK) {
        ep->incoming = NULL;
    }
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
    jnet_io *io_a = NULL;
    jnet_io *io_b = NULL;
    jnet_reactor *reactor_a = NULL;
    jnet_reactor *reactor_b = NULL;
    jnet_node *node_a = NULL;
    jnet_node *node_b = NULL;
    jnet_node_stream *client = NULL;
    pair p;
    endpoint ep_a;
    endpoint ep_b;
    uint16_t port = 0;
    uint8_t out[40000];
    uint8_t in[16384];
    size_t got = 0;
    size_t i;
    jnet_time_ms end;

    memset(&p, 0, sizeof(p));
    memset(&ep_a, 0, sizeof(ep_a));
    memset(&ep_b, 0, sizeof(ep_b));
    for (i = 0; i < sizeof(out); ++i) {
        out[i] = (uint8_t)(i * 31u + 7u);
    }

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
    config.on_stream_open = on_stream_open;
    config.ctx = &ep_a;
    config.rtt_interval_ms = 50;
    CHECK(jnet_node_create(&config, &node_a) == JNET_OK);
    p.nodes[0] = node_a;

    config = jnet_node_config_default(&id_b);
    config.reactor = reactor_b;
    config.io = io_b;
    config.on_stream_open = on_stream_open;
    config.ctx = &ep_b;
    config.rtt_interval_ms = 50;
    CHECK(jnet_node_create(&config, &node_b) == JNET_OK);
    p.nodes[1] = node_b;

    CHECK(jnet_node_listen(node_a, 0, &port) == JNET_OK);
    CHECK(jnet_node_connect(node_b, "127.0.0.1", port) == JNET_OK);

    end = test_now_ms() + 5000;
    while (test_now_ms() < end &&
           (jnet_node_peer_count(node_a) != 1 ||
            jnet_node_peer_count(node_b) != 1)) {
        pair_step(&p);
    }
    CHECK(jnet_node_peer_count(node_a) == 1);
    CHECK(jnet_node_peer_count(node_b) == 1);

    CHECK(jnet_node_stream_open(node_b, jnet_node_local_id(node_a),
                                &client) == JNET_OK);
    end = test_now_ms() + 10000;
    while (test_now_ms() < end &&
           jnet_node_stream_get_state(client) != JNET_NODE_STREAM_OPEN) {
        pair_step(&p);
    }
    CHECK(jnet_node_stream_get_state(client) == JNET_NODE_STREAM_OPEN);
    CHECK(ep_a.incoming != NULL);
    CHECK(jnet_node_stream_get_state(ep_a.incoming) == JNET_NODE_STREAM_OPEN);

    {
        size_t sent = 0;

        CHECK(jnet_node_stream_send(client, out, sizeof(out), &sent) ==
              JNET_OK);
        CHECK(sent != 0);
        for (i = sent; i < sizeof(out);) {
            size_t more = 0;

            if (jnet_node_stream_send(client, out + i, sizeof(out) - i,
                                      &more) == JNET_OK &&
                more != 0) {
                i += more;
                pair_step(&p);
            } else {
                pair_step(&p);
            }
        }
    }

    end = test_now_ms() + 15000;
    while (test_now_ms() < end && ep_a.len < sizeof(out)) {
        size_t n = 0;

        if (jnet_node_stream_recv(ep_a.incoming, in, sizeof(in), &n) ==
            JNET_OK) {
            memcpy(ep_a.data + ep_a.len, in, n);
            ep_a.len += n;
        } else {
            pair_step(&p);
        }
    }
    if (ep_a.len != sizeof(out)) {
        fprintf(stderr, "got %zu/%zu client=%d server=%d\n", ep_a.len,
                sizeof(out), jnet_node_stream_get_state(client),
                jnet_node_stream_get_state(ep_a.incoming));
    }
    CHECK(ep_a.len == sizeof(out));
    CHECK(memcmp(ep_a.data, out, sizeof(out)) == 0);

    CHECK(jnet_node_stream_close(client) == JNET_OK);
    end = test_now_ms() + 5000;
    while (test_now_ms() < end &&
           jnet_node_stream_get_state(client) != JNET_NODE_STREAM_CLOSED) {
        pair_step(&p);
    }
    CHECK(jnet_node_stream_get_state(client) == JNET_NODE_STREAM_CLOSED);
    CHECK(jnet_node_stream_recv(ep_a.incoming, in, sizeof(in), &got) ==
          JNET_ERR_NOT_FOUND);

    jnet_node_stream_free(client);
    jnet_node_stream_free(ep_a.incoming);
    jnet_node_destroy(node_b);
    jnet_node_destroy(node_a);
    jnet_io_destroy(io_b);
    jnet_io_destroy(io_a);
    jnet_reactor_destroy(reactor_b);
    jnet_reactor_destroy(reactor_a);
    printf("stream ok\n");
    return 0;
}
