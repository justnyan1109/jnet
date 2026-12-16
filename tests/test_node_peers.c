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

typedef struct endpoint {
    int ups;
    int downs;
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

static void on_peer(void *ctx, const jnet_node_id *peer, int up)
{
    endpoint *ep = (endpoint *)ctx;

    (void)peer;
    if (up) {
        ++ep->ups;
    } else {
        ++ep->downs;
    }
}

static void pump(jnet_node *a, jnet_node *b, jnet_reactor *ra,
                 jnet_reactor *rb, int ms)
{
    jnet_time_ms end = test_now_ms() + (jnet_time_ms)ms;

    while (test_now_ms() < end) {
        jnet_time_ms now = test_now_ms();

        (void)jnet_node_tick(a, now);
        (void)jnet_node_tick(b, now);
        (void)jnet_reactor_run_once(ra, 1);
        (void)jnet_reactor_run_once(rb, 1);
    }
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor_a = NULL;
    jnet_reactor *reactor_b = NULL;
    jnet_io *io_a = NULL;
    jnet_io *io_b = NULL;
    jnet_node *node_a = NULL;
    jnet_node *node_b = NULL;
    jnet_node_config acfg;
    jnet_node_config bcfg;
    jnet_node_peer_config initial;
    endpoint ea;
    endpoint eb;
    uint16_t port = 0;

    memset(&ea, 0, sizeof(ea));
    memset(&eb, 0, sizeof(eb));
    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&id_a, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&id_b, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor_a) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor_b) == JNET_OK);
    CHECK(jnet_io_create("poll", &io_a) == JNET_OK);
    CHECK(jnet_io_create("poll", &io_b) == JNET_OK);

    acfg = jnet_node_config_default(&id_a);
    acfg.reactor = reactor_a;
    acfg.io = io_a;
    acfg.announce_interval_ms = 200;
    acfg.on_peer = on_peer;
    acfg.ctx = &ea;
    CHECK(jnet_node_create(&acfg, &node_a) == JNET_OK);
    CHECK(jnet_node_listen(node_a, 0, &port) == JNET_OK);
    CHECK(port != 0);

    /* B must join from the config's initial peer list, not connect(). */
    initial.host = "127.0.0.1";
    initial.port = port;
    bcfg = jnet_node_config_default(&id_b);
    bcfg.reactor = reactor_b;
    bcfg.io = io_b;
    bcfg.announce_interval_ms = 200;
    bcfg.initial_peers = &initial;
    bcfg.initial_peer_count = 1;
    bcfg.on_peer = on_peer;
    bcfg.ctx = &eb;
    CHECK(jnet_node_create(&bcfg, &node_b) == JNET_OK);

    {
        jnet_time_ms end = test_now_ms() + 5000;

        while (test_now_ms() < end && eb.ups == 0) {
            pump(node_a, node_b, reactor_a, reactor_b, 10);
        }
    }
    CHECK(eb.ups >= 1);
    CHECK(jnet_node_peer_count(node_b) == 1);

    /* Runtime removal. */
    CHECK(jnet_node_remove_peer(node_b, "127.0.0.1", port) == JNET_OK);
    {
        jnet_time_ms end = test_now_ms() + 3000;

        while (test_now_ms() < end && eb.downs == 0) {
            pump(node_a, node_b, reactor_a, reactor_b, 10);
        }
    }
    CHECK(eb.downs >= 1);
    CHECK(jnet_node_peer_count(node_b) == 0);
    CHECK(jnet_node_remove_peer(node_b, "127.0.0.1", port) ==
          JNET_ERR_NOT_FOUND);

    /* Runtime add, then idempotent duplicate add. */
    CHECK(jnet_node_add_peer(node_b, "127.0.0.1", port) == JNET_OK);
    CHECK(jnet_node_add_peer(node_b, "127.0.0.1", port) == JNET_OK);
    {
        jnet_time_ms end = test_now_ms() + 5000;

        while (test_now_ms() < end && eb.ups < 2) {
            pump(node_a, node_b, reactor_a, reactor_b, 10);
        }
    }
    CHECK(eb.ups >= 2);
    CHECK(jnet_node_peer_count(node_b) == 1);

    /* Simultaneous opposite-direction connects must collapse to one direct
     * link per peer instead of producing duplicate peers. */
    {
        uint16_t port_b = 0;
        jnet_time_ms end;

        CHECK(jnet_node_listen(node_b, 0, &port_b) == JNET_OK);
        CHECK(port_b != 0);
        CHECK(jnet_node_add_peer(node_a, "127.0.0.1", port_b) == JNET_OK);
        end = test_now_ms() + 1200;
        while (test_now_ms() < end) {
            pump(node_a, node_b, reactor_a, reactor_b, 20);
        }
        CHECK(jnet_node_peer_stats_count(node_a) == 1);
        CHECK(jnet_node_peer_stats_count(node_b) == 1);
        CHECK(jnet_node_peer_count(node_a) == 1);
        CHECK(jnet_node_peer_count(node_b) == 1);
    }

    /* Remove the direct link by peer id (both sides). */
    {
        jnet_time_ms end;

        CHECK(jnet_node_remove_peer_id(node_b, jnet_node_local_id(node_a)) ==
              JNET_OK);
        CHECK(jnet_node_remove_peer_id(node_a, jnet_node_local_id(node_b)) ==
              JNET_OK);
        end = test_now_ms() + 600;
        while (test_now_ms() < end) {
            pump(node_a, node_b, reactor_a, reactor_b, 20);
        }
        CHECK(jnet_node_peer_count(node_a) == 0);
        CHECK(jnet_node_peer_count(node_b) == 0);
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
    printf("node peer bootstrap tests passed\n");
    return 0;
}
