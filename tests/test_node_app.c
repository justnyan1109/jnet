/*
 * Messenger-style integration smoke test.
 *
 * Two nodes talk over the public node API the way an application (a
 * messenger) would: channel datagrams over E2E sessions, replies issued from
 * inside a receive callback, map flags and snapshots, route readiness and a
 * tracked delivery receipt. The event loop uses jnet_node_poll(), so the test
 * also covers the convenience poll path.
 */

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

#define APP_CHANNEL_PING 42u
#define APP_CHANNEL_PONG 43u

typedef struct app_endpoint {
    jnet_node *node;
    jnet_node_id peer;
    int got_ping;
    int got_pong;
    int reply_status;
    int receipts;
    jnet_status receipt_status;
} app_endpoint;

typedef struct app_pair {
    jnet_reactor *reactors[2];
    jnet_node *nodes[2];
} app_pair;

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

static void on_channel(void *ctx, const jnet_node_id *src, jnet_channel channel,
                       const uint8_t *data, size_t len)
{
    app_endpoint *ep = (app_endpoint *)ctx;

    if (channel == APP_CHANNEL_PING) {
        static const uint8_t pong[] = "pong";

        ep->got_ping = 1;
        ep->peer = *src;
        /* Reply from inside the receive callback: this used to require the
         * application to build its own outbound queue. */
        ep->reply_status = (int)jnet_node_send_channel(
            ep->node, src, APP_CHANNEL_PONG, pong, sizeof(pong) - 1u);
        return;
    }
    if (channel == APP_CHANNEL_PONG) {
        ep->got_pong = 1;
        if (len == 4u && memcmp(data, "pong", 4u) == 0) {
            ep->got_pong = 2;
        }
    }
}

static void on_receipt(void *ctx, const jnet_node_id *dst, uint64_t message_id,
                       jnet_status status)
{
    app_endpoint *ep = (app_endpoint *)ctx;

    (void)dst;
    (void)message_id;
    ++ep->receipts;
    ep->receipt_status = status;
}

static void app_step(app_pair *pair)
{
    jnet_time_ms now = test_now_ms();

    (void)jnet_node_poll(pair->nodes[0], now, 4);
    (void)jnet_node_poll(pair->nodes[1], now, 4);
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
    app_endpoint ep_a;
    app_endpoint ep_b;
    app_pair pair;
    uint16_t port = 0;
    uint64_t message_id = 0;
    int ready = 0;
    jnet_time_ms end;

    memset(&ep_a, 0, sizeof(ep_a));
    memset(&ep_b, 0, sizeof(ep_b));
    memset(&pair, 0, sizeof(pair));

    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&id_a, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&id_b, &idcfg) == JNET_OK);

    CHECK(jnet_reactor_create(&rcfg, &reactor_a) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor_b) == JNET_OK);
    CHECK(jnet_io_create("poll", &io_a) == JNET_OK);
    CHECK(jnet_io_create("poll", &io_b) == JNET_OK);

    config = jnet_node_config_default(&id_a);
    config.reactor = reactor_a;
    config.io = io_a;
    config.on_channel_message = on_channel;
    config.ctx = &ep_a;
    config.rtt_interval_ms = 50;
    CHECK(jnet_node_create(&config, &node_a) == JNET_OK);

    config = jnet_node_config_default(&id_b);
    config.reactor = reactor_b;
    config.io = io_b;
    config.on_channel_message = on_channel;
    config.ctx = &ep_b;
    config.rtt_interval_ms = 50;
    CHECK(jnet_node_create(&config, &node_b) == JNET_OK);

    ep_a.node = node_a;
    ep_b.node = node_b;
    pair.reactors[0] = reactor_a;
    pair.reactors[1] = reactor_b;
    pair.nodes[0] = node_a;
    pair.nodes[1] = node_b;

    CHECK(jnet_node_listen(node_a, 0, &port) == JNET_OK);
    CHECK(port != 0);
    CHECK(jnet_node_connect(node_b, "127.0.0.1", port) == JNET_OK);

    /* Wait for the transport link. */
    end = test_now_ms() + 5000;
    while (test_now_ms() < end && !ready) {
        app_step(&pair);
        ready = jnet_node_has_route(node_a, &id_b.id) &&
                jnet_node_has_route(node_b, &id_a.id);
    }
    CHECK(ready);

    /* Open the E2E sessions that carry application channels. */
    CHECK(jnet_node_session_open(node_a, &id_b.id) == JNET_OK);
    CHECK(jnet_node_session_open(node_b, &id_a.id) == JNET_OK);
    ready = 0;
    end = test_now_ms() + 10000;
    while (test_now_ms() < end && !ready) {
        app_step(&pair);
        ready = jnet_node_session_is_established(node_a, &id_b.id) &&
                jnet_node_session_is_established(node_b, &id_a.id);
    }
    CHECK(ready);

    /* Map snapshot: self and peer, with application capability flags. */
    CHECK(jnet_node_set_map_flags(node_a, &id_a.id,
                                  JNET_MAP_FLAG_FEDERATION) == JNET_OK);
    CHECK(jnet_node_set_map_flags(node_a, &id_b.id,
                                  JNET_MAP_FLAG_RELAY |
                                      JNET_MAP_FLAG_STORAGE) == JNET_OK);
    {
        jnet_map_entry map[8];
        size_t count = jnet_node_map_snapshot(node_a, map, 8);
        size_t i;
        int saw_self = 0;
        int saw_peer = 0;

        CHECK(count >= 2);
        for (i = 0; i < count && i < 8; ++i) {
            if (jnet_node_id_equal(&map[i].id, &id_a.id)) {
                CHECK((map[i].flags & JNET_MAP_FLAG_SELF) != 0);
                CHECK((map[i].flags & JNET_MAP_FLAG_FEDERATION) != 0);
                saw_self = 1;
            }
            if (jnet_node_id_equal(&map[i].id, &id_b.id)) {
                CHECK((map[i].flags & JNET_MAP_FLAG_PEER) != 0);
                CHECK((map[i].flags & JNET_MAP_FLAG_RELAY) != 0);
                CHECK((map[i].flags & JNET_MAP_FLAG_STORAGE) != 0);
                saw_peer = 1;
            }
        }
        CHECK(saw_self);
        CHECK(saw_peer);
    }

    /* Datagram with a reply sent from the receive callback. */
    CHECK(jnet_node_send_channel(node_a, &id_b.id, APP_CHANNEL_PING,
                                 (const uint8_t *)"ping", 4u) == JNET_OK);
    end = test_now_ms() + 5000;
    while (test_now_ms() < end && (ep_b.got_ping == 0 || ep_a.got_pong == 0)) {
        app_step(&pair);
    }
    CHECK(ep_b.got_ping == 1);
    CHECK(ep_b.reply_status == (int)JNET_OK);
    CHECK(ep_a.got_pong == 2);

    /* Tracked datagram: the destination delivers a receipt. */
    CHECK(jnet_node_send_channel_tracked(
              node_a, &id_b.id, APP_CHANNEL_PING, (const uint8_t *)"ack", 3u,
              &message_id, on_receipt, &ep_a) == JNET_OK);
    end = test_now_ms() + 5000;
    while (test_now_ms() < end && ep_a.receipts == 0) {
        app_step(&pair);
    }
    CHECK(ep_a.receipts == 1);
    CHECK(ep_a.receipt_status == JNET_OK);

    /* jnet_node_poll() is a no-op-safe tick for idle applications. */
    CHECK(jnet_node_poll(node_a, test_now_ms(), 0) == JNET_OK);
    CHECK(jnet_node_poll(node_b, test_now_ms(), 0) == JNET_OK);

    jnet_node_destroy(node_b);
    jnet_node_destroy(node_a);
    jnet_reactor_destroy(reactor_b);
    jnet_reactor_destroy(reactor_a);
    jnet_io_destroy(io_b);
    jnet_io_destroy(io_a);
    printf("node app ok\n");
    return 0;
}
