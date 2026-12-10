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
    int path_messages;
    jnet_node_id src;
    jnet_channel channel;
    uint8_t data[256];
    size_t len;
    int delivered;
    uint64_t delivery_id;
    jnet_status delivery_status;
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

static void on_channel(void *ctx, const jnet_node_id *src,
                       jnet_channel channel, const uint8_t *data, size_t len)
{
    endpoint *ep = (endpoint *)ctx;

    ++ep->path_messages;
    ep->src = *src;
    ep->channel = channel;
    ep->len = len > sizeof(ep->data) ? sizeof(ep->data) : len;
    if (ep->len != 0) {
        memcpy(ep->data, data, ep->len);
    }
}

static void on_delivery(void *ctx, const jnet_node_id *dst, uint64_t id,
                        jnet_status status)
{
    endpoint *ep = (endpoint *)ctx;

    (void)dst;
    ++ep->delivered;
    ep->delivery_id = id;
    ep->delivery_status = status;
}

typedef struct triple {
    jnet_reactor *reactors[3];
    jnet_node *nodes[3];
} triple;

static void triple_step(triple *t)
{
    jnet_time_ms now = test_now_ms();
    int i;

    for (i = 0; i < 3; ++i) {
        (void)jnet_node_tick(t->nodes[i], now);
    }
    for (i = 0; i < 3; ++i) {
        (void)jnet_reactor_run_once(t->reactors[i], 1);
    }
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity ids[3];
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_node_config config;
    jnet_io *ios[3] = {NULL, NULL, NULL};
    jnet_reactor *reactors[3] = {NULL, NULL, NULL};
    jnet_node *nodes[3] = {NULL, NULL, NULL};
    endpoint eps[3];
    triple t;
    uint16_t port = 0;
    int i;

    memset(&t, 0, sizeof(t));
    memset(eps, 0, sizeof(eps));
    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);

    for (i = 0; i < 3; ++i) {
        CHECK(jnet_identity_generate(&ids[i], &idcfg) == JNET_OK);
        CHECK(jnet_reactor_create(&rcfg, &reactors[i]) == JNET_OK);
        CHECK(jnet_io_create("poll", &ios[i]) == JNET_OK);
        config = jnet_node_config_default(&ids[i]);
        config.reactor = reactors[i];
        config.io = ios[i];
        config.disable_e2e = 1; /* path forwarding test; no sessions */
        config.announce_interval_ms = 200;
        config.path_delay_max_ms = 5;
        config.on_channel_message = on_channel;
        config.ctx = &eps[i];
        CHECK(jnet_node_create(&config, &nodes[i]) == JNET_OK);
        t.reactors[i] = reactors[i];
        t.nodes[i] = nodes[i];
    }

    CHECK(jnet_node_listen(nodes[1], 0, &port) == JNET_OK);
    CHECK(jnet_node_connect(nodes[0], "127.0.0.1", port) == JNET_OK);
    CHECK(jnet_node_connect(nodes[2], "127.0.0.1", port) == JNET_OK);

    {
        jnet_time_ms end = test_now_ms() + 10000;

        while (test_now_ms() < end &&
               (jnet_node_peer_count(nodes[0]) < 1 ||
                jnet_node_peer_count(nodes[2]) < 1 ||
                jnet_node_peer_count(nodes[1]) < 2)) {
            triple_step(&t);
        }
    }
    CHECK(jnet_node_peer_count(nodes[0]) == 1);
    CHECK(jnet_node_peer_count(nodes[2]) == 1);
    CHECK(jnet_node_peer_count(nodes[1]) == 2);

    {
        jnet_time_ms end = test_now_ms() + 5000;

        while (test_now_ms() < end) {
            triple_step(&t);
        }
    }

    {
        static const uint8_t payload[] = "path through B";
        jnet_node_id path[2];
        jnet_time_ms end = test_now_ms() + 10000;

        path[0] = ids[1].id;
        path[1] = ids[2].id;
        while (test_now_ms() < end && eps[2].path_messages == 0) {
            CHECK(jnet_node_send_path(nodes[0], path, 2, 9, payload,
                                      sizeof(payload) - 1) == JNET_OK);
            {
                jnet_time_ms slice = test_now_ms() + 200;

                while (test_now_ms() < slice &&
                       eps[2].path_messages == 0) {
                    triple_step(&t);
                }
            }
        }
        CHECK(eps[2].path_messages >= 1);
        CHECK(jnet_node_id_equal(&eps[2].src, &ids[0].id));
        CHECK(eps[2].channel == 9);
        CHECK(eps[2].len == sizeof(payload) - 1);
        CHECK(memcmp(eps[2].data, payload, sizeof(payload) - 1) == 0);
    }

    {
        static const uint8_t payload[] = "tracked path through B";
        jnet_node_id path[2];
        uint64_t msg_id = 0;
        int attempt;

        path[0] = ids[1].id;
        path[1] = ids[2].id;
        for (attempt = 0; attempt < 3; ++attempt) {
            jnet_time_ms end;
            int delivered_ok;

            eps[0].delivered = 0;
            eps[0].delivery_id = 0;
            eps[0].delivery_status = 0;
            CHECK(jnet_node_send_path_tracked(
                      nodes[0], path, 2, 11, payload, sizeof(payload) - 1,
                      &msg_id, on_delivery, &eps[0]) == JNET_OK);
            CHECK(msg_id != 0);
            end = test_now_ms() + 6000;
            while (test_now_ms() < end && eps[0].delivered == 0) {
                triple_step(&t);
            }
            delivered_ok = eps[0].delivered == 1 &&
                           eps[0].delivery_status == JNET_OK &&
                           eps[0].delivery_id == msg_id;
            if (delivered_ok) {
                break;
            }
        }
        CHECK(eps[0].delivered == 1);
        CHECK(eps[0].delivery_status == JNET_OK);
        CHECK(eps[0].delivery_id == msg_id);
        CHECK(eps[2].path_messages >= 2);
    }

    {
        static const uint8_t payload[] = "tracked path";
        jnet_node_id path[1];
        jnet_time_ms end = test_now_ms() + 10000;
        uint64_t msg_id = 0;

        eps[0].delivered = 0;
        eps[0].delivery_id = 0;
        eps[0].delivery_status = 0;
        path[0] = ids[2].id;
        CHECK(jnet_node_send_path_tracked(
                  nodes[0], path, 1, 10, payload, sizeof(payload) - 1,
                  &msg_id, on_delivery, &eps[0]) == JNET_OK);
        CHECK(msg_id != 0);
        while (test_now_ms() < end && eps[0].delivered == 0) {
            triple_step(&t);
        }
        CHECK(eps[0].delivered == 1);
        CHECK(eps[0].delivery_status == JNET_OK);
        CHECK(eps[0].delivery_id == msg_id);
        CHECK(eps[2].path_messages >= 2);
    }

    for (i = 0; i < 3; ++i) {
        jnet_node_destroy(nodes[i]);
        jnet_io_destroy(ios[i]);
        jnet_reactor_destroy(reactors[i]);
    }
    printf("node path test passed\n");
    return 0;
}
