#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
static void test_sleep(void)
{
    Sleep(1);
}
#else
#include <time.h>
static void test_sleep(void)
{
    struct timespec ts = { 0, 1000000L };

    nanosleep(&ts, NULL);
}
#endif

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

static void pump(jnet_discovery *disc, jnet_time_ms now, int iterations)
{
    int i;

    for (i = 0; i < iterations; ++i) {
        jnet_discovery_tick(disc, now);
        test_sleep();
    }
}

typedef struct capture {
    int calls;
    jnet_discovery_peer last;
} capture;

static void on_peer(void *ctx, const jnet_discovery_peer *peer)
{
    capture *c = (capture *)ctx;

    c->calls++;
    c->last = *peer;
}

static int test_codec(void)
{
    jnet_discovery_peer in;
    jnet_discovery_peer out;
    uint8_t buf[JNET_DISCOVERY_PACKET_LEN];
    size_t len = 0;
    uint32_t nonce = 0;
    size_t i;

    memset(&in, 0, sizeof(in));
    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        in.id.bytes[i] = (uint8_t)(i + 1u);
    }
    in.port = 7100;
    in.attach_port = 7610;
    in.type = JNET_DISCOVERY_TYPE_FULL;
    in.flags = JNET_DISCOVERY_FLAG_ATTACH;
    CHECK(jnet_discovery_encode(&in, 0x12345678u, buf, sizeof(buf), &len) ==
          JNET_OK);
    CHECK(len == JNET_DISCOVERY_PACKET_LEN);
    CHECK(jnet_discovery_encode(&in, 1, buf, sizeof(buf) - 1u, &len) ==
          JNET_ERR_LIMIT);
    in.type = 99;
    CHECK(jnet_discovery_encode(&in, 1, buf, sizeof(buf), &len) ==
          JNET_ERR_INVALID);

    in.type = JNET_DISCOVERY_TYPE_COMPANION;
    CHECK(jnet_discovery_encode(&in, 0xdeadbeefu, buf, sizeof(buf), &len) ==
          JNET_OK);
    CHECK(jnet_discovery_decode(buf, len, &out, &nonce) == JNET_OK);
    CHECK(nonce == 0xdeadbeefu);
    CHECK(memcmp(out.id.bytes, in.id.bytes, JNET_NODE_ID_SIZE) == 0);
    CHECK(out.port == 7100 && out.attach_port == 7610);
    CHECK(out.type == JNET_DISCOVERY_TYPE_COMPANION);
    CHECK(out.flags == JNET_DISCOVERY_FLAG_ATTACH);

    buf[0] ^= 1;
    CHECK(jnet_discovery_decode(buf, len, &out, &nonce) != JNET_OK);
    buf[0] ^= 1;
    buf[8] = 2;
    CHECK(jnet_discovery_decode(buf, len, &out, &nonce) != JNET_OK);
    CHECK(jnet_discovery_decode(buf, len - 1u, &out, &nonce) != JNET_OK);
    return 0;
}

static int test_loopback(void)
{
    static const uint16_t beacon_port = 47901;
    static const uint16_t dest_port = 47902;
    jnet_node_id self;
    jnet_node_id other;
    jnet_discovery_peer peer;
    jnet_discovery_config cfg;
    jnet_discovery *disc = NULL;
    jnet_socket raw = JNET_SOCKET_INVALID;
    jnet_socket tx = JNET_SOCKET_INVALID;
    uint16_t bound = 0;
    uint16_t bound_tx = 0;
    uint8_t buf[64];
    size_t len = 0;
    char ip[46];
    uint16_t port = 0;
    uint32_t nonce = 0;
    capture cap;
    size_t i;
    jnet_time_ms now = 1000;

    memset(&self, 0x11, sizeof(self));
    memset(&other, 0x22, sizeof(other));
    memset(&cap, 0, sizeof(cap));

    raw = jnet_socket_create_udp();
    CHECK(raw != JNET_SOCKET_INVALID);
    CHECK(jnet_socket_bind_loopback(raw, dest_port, &bound) == JNET_OK);
    CHECK(bound == dest_port);
    CHECK(jnet_socket_set_nonblock(raw, 1) == JNET_OK);
    tx = jnet_socket_create_udp();
    CHECK(tx != JNET_SOCKET_INVALID);
    CHECK(jnet_socket_bind_loopback(tx, 0, &bound_tx) == JNET_OK);

    cfg = jnet_discovery_config_default(&self, 7100);
    cfg.attach_port = 7610;
    cfg.type = JNET_DISCOVERY_TYPE_FULL;
    cfg.beacon_port = beacon_port;
    cfg.dest_port = dest_port;
    cfg.dest_ip = "127.0.0.1";
    cfg.interval_ms = 50;
    cfg.ttl_ms = 500;
    cfg.on_peer = on_peer;
    cfg.ctx = &cap;
    CHECK(jnet_discovery_create(&cfg, &disc) == JNET_OK);

    /* First tick sends our beacon; the raw socket receives it. */
    jnet_discovery_tick(disc, now);
    test_sleep();
    for (i = 0; i < 100u; ++i) {
        len = 0;
        if (jnet_socket_recvfrom_addr(raw, buf, sizeof(buf), &len, ip,
                                      sizeof(ip), &port) == JNET_OK) {
            break;
        }
        test_sleep();
    }
    CHECK(len == JNET_DISCOVERY_PACKET_LEN);
    CHECK(jnet_discovery_decode(buf, len, &peer, &nonce) == JNET_OK);
    CHECK(memcmp(peer.id.bytes, self.bytes, JNET_NODE_ID_SIZE) == 0);
    CHECK(peer.port == 7100 && peer.attach_port == 7610);
    CHECK(peer.flags == JNET_DISCOVERY_FLAG_ATTACH);

    /* Inject a beacon from another node. */
    memset(&peer, 0, sizeof(peer));
    peer.id = other;
    peer.port = 7200;
    peer.type = JNET_DISCOVERY_TYPE_FULL;
    CHECK(jnet_discovery_encode(&peer, 7, buf, sizeof(buf), &len) == JNET_OK);
    CHECK(jnet_socket_sendto(tx, buf, len, "127.0.0.1", beacon_port) ==
          JNET_OK);
    for (i = 0; i < 100u && cap.calls == 0; ++i) {
        jnet_discovery_tick(disc, now);
        test_sleep();
    }
    CHECK(cap.calls == 1);
    CHECK(memcmp(cap.last.id.bytes, other.bytes, JNET_NODE_ID_SIZE) == 0);
    CHECK(strcmp(cap.last.ip, "127.0.0.1") == 0);
    CHECK(cap.last.port == 7200);
    CHECK(jnet_discovery_peer_count(disc) == 1);

    /* Same beacon again: no callback. */
    CHECK(jnet_socket_sendto(tx, buf, len, "127.0.0.1", beacon_port) ==
          JNET_OK);
    pump(disc, now, 20);
    CHECK(cap.calls == 1);

    /* Own id is ignored. */
    memset(&peer, 0, sizeof(peer));
    peer.id = self;
    peer.port = 9999;
    peer.type = JNET_DISCOVERY_TYPE_COMPANION;
    CHECK(jnet_discovery_encode(&peer, 8, buf, sizeof(buf), &len) == JNET_OK);
    CHECK(jnet_socket_sendto(tx, buf, len, "127.0.0.1", beacon_port) ==
          JNET_OK);
    pump(disc, now, 20);
    CHECK(cap.calls == 1);
    CHECK(jnet_discovery_peer_count(disc) == 1);

    /* Changed port triggers the callback again. */
    memset(&peer, 0, sizeof(peer));
    peer.id = other;
    peer.port = 7300;
    peer.type = JNET_DISCOVERY_TYPE_FULL;
    CHECK(jnet_discovery_encode(&peer, 9, buf, sizeof(buf), &len) == JNET_OK);
    CHECK(jnet_socket_sendto(tx, buf, len, "127.0.0.1", beacon_port) ==
          JNET_OK);
    for (i = 0; i < 100u && cap.calls < 2; ++i) {
        jnet_discovery_tick(disc, now);
        test_sleep();
    }
    CHECK(cap.calls == 2);
    CHECK(cap.last.port == 7300);

    /* TTL expiry. */
    now += 1000;
    jnet_discovery_tick(disc, now);
    CHECK(jnet_discovery_peer_count(disc) == 0);

    /* Malformed datagram is ignored. */
    memset(buf, 0xAA, sizeof(buf));
    CHECK(jnet_socket_sendto(tx, buf, 10, "127.0.0.1", beacon_port) ==
          JNET_OK);
    pump(disc, now, 20);
    CHECK(jnet_discovery_peer_count(disc) == 0);

    jnet_discovery_destroy(disc);
    jnet_socket_close(raw);
    jnet_socket_close(tx);
    return 0;
}

int main(void)
{
    int failures = 0;

    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "init failed\n");
        return 1;
    }
    failures += test_codec();
    failures += test_loopback();
    if (failures == 0) {
        printf("discovery tests passed\n");
        return 0;
    }
    fprintf(stderr, "%d discovery test(s) failed\n", failures);
    return 1;
}
