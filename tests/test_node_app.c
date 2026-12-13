/*
 * Messenger-style integration smoke test.
 *
 * Two applications talk over the jnet_app facade the way a messenger would:
 * channel datagrams over E2E sessions, replies issued from inside a receive
 * callback, map flags and snapshots, route readiness and a tracked delivery
 * receipt. The event loop uses jnet_app_poll().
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
#define APP_CHANNEL_PATH 44u

typedef struct app_endpoint {
    jnet_app *app;
    jnet_node_id peer;
    int got_ping;
    int got_pong;
    int got_path;
    int reply_status;
    int receipts;
    jnet_status receipt_status;
    int batch_count;
    uint32_t batch_mask;
} app_endpoint;

typedef struct app_pair {
    jnet_app *apps[2];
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
        /* Reply from inside the receive callback: the app facade queues it
         * and flushes it on the next poll. */
        ep->reply_status = (int)jnet_app_send(ep->app, src, APP_CHANNEL_PONG,
                                              pong, sizeof(pong) - 1u);
        return;
    }
    if (channel == APP_CHANNEL_PONG) {
        ep->got_pong = 1;
        if (len == 4u && memcmp(data, "pong", 4u) == 0) {
            ep->got_pong = 2;
        }
        return;
    }
    if (channel == APP_CHANNEL_PATH) {
        ep->got_path = 1;
        return;
    }
    if (channel >= 50u && channel <= 53u) {
        ++ep->batch_count;
        ep->batch_mask |= (uint32_t)1u << (channel - 50u);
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

    (void)jnet_app_poll(pair->apps[0], now, 4);
    (void)jnet_app_poll(pair->apps[1], now, 4);
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_app_config config;
    jnet_app *app_a = NULL;
    jnet_app *app_b = NULL;
    jnet_app_peer peer;
    app_endpoint ep_a;
    app_endpoint ep_b;
    app_pair pair;
    uint16_t port;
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

    /* Listener. */
    config = jnet_app_config_default(&id_a);
    config.listen = 1;
    config.on_channel_message = on_channel;
    config.map_flags = JNET_MAP_FLAG_FEDERATION;
    config.delivery_timeout_ms = 2000;
    config.ctx = &ep_a;
    CHECK(jnet_app_create(&config, &app_a) == JNET_OK);
    port = jnet_app_bound_port(app_a);
    CHECK(port != 0);
    ep_a.app = app_a;
    CHECK(jnet_node_get_settings(jnet_app_node(app_a)).delivery_timeout_ms ==
          2000);

    /* Client with a bootstrap peer. */
    peer.host = "127.0.0.1";
    peer.port = port;
    config = jnet_app_config_default(&id_b);
    config.listen = 0;
    config.peers = &peer;
    config.peer_count = 1;
    config.on_channel_message = on_channel;
    config.ctx = &ep_b;
    CHECK(jnet_app_create(&config, &app_b) == JNET_OK);
    ep_b.app = app_b;

    pair.apps[0] = app_a;
    pair.apps[1] = app_b;
    CHECK(jnet_node_id_equal(jnet_app_local_id(app_a), &id_a.id));
    CHECK(jnet_node_id_equal(jnet_app_local_id(app_b), &id_b.id));

    /* Wait for the transport link. */
    end = test_now_ms() + 5000;
    while (test_now_ms() < end && !ready) {
        app_step(&pair);
        ready = jnet_app_has_route(app_a, &id_b.id) &&
                jnet_app_has_route(app_b, &id_a.id);
    }
    CHECK(ready);

    /* Open the E2E sessions that carry application channels. */
    CHECK(jnet_node_session_open(jnet_app_node(app_a), &id_b.id) == JNET_OK);
    CHECK(jnet_node_session_open(jnet_app_node(app_b), &id_a.id) == JNET_OK);
    ready = 0;
    end = test_now_ms() + 10000;
    while (test_now_ms() < end && !ready) {
        app_step(&pair);
        ready = jnet_node_session_is_established(jnet_app_node(app_a),
                                                 &id_b.id) &&
                jnet_node_session_is_established(jnet_app_node(app_b),
                                                 &id_a.id);
    }
    CHECK(ready);

    /* Map snapshot: self and peer, with application capability flags. */
    CHECK(jnet_node_set_map_flags(jnet_app_node(app_a), &id_b.id,
                                  JNET_MAP_FLAG_RELAY |
                                      JNET_MAP_FLAG_STORAGE) == JNET_OK);
    {
        jnet_map_entry map[8];
        size_t count = jnet_app_map_snapshot(app_a, map, 8);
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
    CHECK(jnet_app_send(app_a, &id_b.id, APP_CHANNEL_PING,
                        (const uint8_t *)"ping", 4u) == JNET_OK);
    end = test_now_ms() + 5000;
    while (test_now_ms() < end && (ep_b.got_ping == 0 || ep_a.got_pong == 0)) {
        app_step(&pair);
    }
    CHECK(ep_b.got_ping == 1);
    CHECK(ep_b.reply_status == (int)JNET_OK);
    CHECK(ep_a.got_pong == 2);

    /* Explicit one-hop path, the same primitive an onion route starts from. */
    {
        jnet_node_id path[1];

        path[0] = id_b.id;
        CHECK(jnet_app_send_path(app_a, path, 1u, APP_CHANNEL_PATH,
                                 (const uint8_t *)"path", 4u) == JNET_OK);
        end = test_now_ms() + 5000;
        while (test_now_ms() < end && ep_b.got_path == 0) {
            app_step(&pair);
        }
        CHECK(ep_b.got_path == 1);
    }

    /* Batch: four datagrams in one frame, four callbacks on the peer. */
    {
        jnet_channel_msg msgs[4];
        uint8_t data[4][2];
        size_t i;

        for (i = 0; i < 4u; ++i) {
            data[i][0] = 'b';
            data[i][1] = (uint8_t)('0' + i);
            msgs[i].channel = (jnet_channel)(50u + i);
            msgs[i].data = data[i];
            msgs[i].len = sizeof(data[i]);
        }
        CHECK(jnet_app_send_batch(app_a, &id_b.id, msgs, 4u) == JNET_OK);
        end = test_now_ms() + 5000;
        while (test_now_ms() < end && ep_b.batch_count < 4) {
            app_step(&pair);
        }
        CHECK(ep_b.batch_count == 4);
        CHECK(ep_b.batch_mask == 0xFu);
    }

    /* Tracked datagram: the destination delivers a receipt. */
    CHECK(jnet_app_send_tracked(app_a, &id_b.id, APP_CHANNEL_PING,
                                (const uint8_t *)"ack", 3u, &message_id,
                                on_receipt, &ep_a) == JNET_OK);
    end = test_now_ms() + 5000;
    while (test_now_ms() < end && ep_a.receipts == 0) {
        app_step(&pair);
    }
    CHECK(ep_a.receipts == 1);
    CHECK(ep_a.receipt_status == JNET_OK);

    /* Polling an idle app is safe. */
    CHECK(jnet_app_poll(app_a, test_now_ms(), 0) == JNET_OK);
    CHECK(jnet_app_poll(app_b, test_now_ms(), 0) == JNET_OK);

    jnet_app_destroy(app_b);
    jnet_app_destroy(app_a);
    printf("node app ok\n");
    return 0;
}
