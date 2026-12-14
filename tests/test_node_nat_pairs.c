#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

static size_t make_candidate(uint8_t *out, const char *ip, uint16_t port,
                             uint8_t kind, uint16_t priority)
{
    size_t ip_len = strlen(ip);

    out[0] = 2u;
    out[1] = kind;
    out[2] = (uint8_t)(priority >> 8);
    out[3] = (uint8_t)priority;
    out[4] = (uint8_t)ip_len;
    memcpy(out + 5u, ip, ip_len);
    out[5u + ip_len] = (uint8_t)(port >> 8);
    out[6u + ip_len] = (uint8_t)port;
    return 7u + ip_len;
}

static int find_pair(const jnet_node *node, const jnet_node_id *peer,
                     uint8_t kind, jnet_node_candidate_info *out)
{
    jnet_node_candidate_info infos[8];
    size_t count = jnet_node_candidate_list(node, infos, 8);
    size_t i;

    for (i = 0; i < count; ++i) {
        if (jnet_node_id_equal(&infos[i].peer, peer) &&
            infos[i].kind == kind) {
            if (out != NULL) {
                *out = infos[i];
            }
            return 1;
        }
    }
    return 0;
}

static uint16_t closed_port(void)
{
    jnet_socket sock = jnet_socket_create_tcp();
    uint16_t port = 0;

    if (sock == JNET_SOCKET_INVALID) {
        return 1;
    }
    if (jnet_socket_bind_loopback(sock, 0, &port) != JNET_OK) {
        port = 1;
    }
    jnet_socket_close(sock);
    return port;
}

static int run_case(jnet_transport_kind transport)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_identity ids[3];
    jnet_reactor *reactor_a = NULL;
    jnet_reactor *reactor_r = NULL;
    jnet_node_config cfg;
    jnet_node *node_a = NULL;
    jnet_node *node_r = NULL;
    jnet_node_candidate_info info;
    jnet_node_nat_stats stats;
    uint16_t port_r = 0;
    uint16_t dead = closed_port();
    uint8_t payload[64];
    size_t payload_len;
    jnet_time_ms now = 1000;
    int i;

    for (i = 0; i < 3; ++i) {
        CHECK(jnet_identity_generate(&ids[i], &idcfg) == JNET_OK);
    }
    CHECK(jnet_reactor_create(&rcfg, &reactor_a) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor_r) == JNET_OK);

    cfg = jnet_node_config_default(&ids[0]);
    cfg.reactor = reactor_a;
    cfg.transport = transport;
    cfg.auto_punch = 1;
    CHECK(jnet_node_create(&cfg, &node_a) == JNET_OK);
    cfg = jnet_node_config_default(&ids[2]);
    cfg.reactor = reactor_r;
    cfg.transport = transport;
    CHECK(jnet_node_create(&cfg, &node_r) == JNET_OK);

    CHECK(jnet_node_listen(node_a, 0, NULL) == JNET_OK);
    CHECK(jnet_node_listen(node_r, 0, &port_r) == JNET_OK);
    CHECK(port_r != 0);
    CHECK(jnet_node_tick(node_a, now) == JNET_OK);
    CHECK(jnet_node_tick(node_r, now) == JNET_OK);

    payload_len = make_candidate(payload, "127.0.0.1", dead,
                                 JNET_NODE_CANDIDATE_HOST, 10);
    CHECK(jnet_node_channel_input(node_a, &ids[1].id,
                                  JNET_NODE_CHANNEL_CANDIDATE, payload,
                                  payload_len) == JNET_OK);
    payload_len = make_candidate(payload, "127.0.0.1", port_r,
                                 JNET_NODE_CANDIDATE_RELAY, 1);
    CHECK(jnet_node_channel_input(node_a, &ids[1].id,
                                  JNET_NODE_CHANNEL_CANDIDATE, payload,
                                  payload_len) == JNET_OK);

    /* Both pairs are queued, neither has been checked yet. */
    CHECK(jnet_node_candidate_list(node_a, NULL, 0) == 2);
    CHECK(find_pair(node_a, &ids[1].id, JNET_NODE_CANDIDATE_HOST, &info));
    CHECK(info.state == JNET_NODE_PAIR_WAITING);
    CHECK(find_pair(node_a, &ids[1].id, JNET_NODE_CANDIDATE_RELAY, &info));
    CHECK(info.state == JNET_NODE_PAIR_WAITING);

    /* First tick starts the direct pair and leaves the relay untouched. */
    CHECK(jnet_node_tick(node_a, now) == JNET_OK);
    CHECK(find_pair(node_a, &ids[1].id, JNET_NODE_CANDIDATE_HOST, &info));
    CHECK(info.state == JNET_NODE_PAIR_CHECKING);
    CHECK(find_pair(node_a, &ids[1].id, JNET_NODE_CANDIDATE_RELAY, &info));
    CHECK(info.state == JNET_NODE_PAIR_WAITING);
    stats = jnet_node_get_nat_stats(node_a);
    CHECK(stats.punch_attempts >= 1);
    CHECK(stats.relay_fallbacks == 0);
    CHECK(stats.pairs_started == 1);
    CHECK(jnet_node_nat_peer_state(node_a, &ids[1].id) ==
          JNET_NAT_CHECKING);

    /* Past the pair deadline: the direct pair fails, then the relay is
     * armed in the same tick. */
    now += 4000;
    CHECK(jnet_node_tick(node_a, now) == JNET_OK);
    CHECK(find_pair(node_a, &ids[1].id, JNET_NODE_CANDIDATE_HOST, &info));
    CHECK(info.state == JNET_NODE_PAIR_FAILED);
    CHECK(find_pair(node_a, &ids[1].id, JNET_NODE_CANDIDATE_RELAY, &info));
    CHECK(info.state == JNET_NODE_PAIR_CHECKING);
    stats = jnet_node_get_nat_stats(node_a);
    CHECK(stats.relay_fallbacks == 1);
    CHECK(stats.pairs_started >= 2);
    CHECK(stats.pairs_failed >= 1);
    CHECK(jnet_node_nat_peer_state(node_a, &ids[1].id) == JNET_NAT_RELAY);

    /* Let the real transport complete the relay hop. */
    for (i = 0; i < 500 && jnet_node_peer_count(node_a) == 0; ++i) {
        now += 10;
        CHECK(jnet_node_tick(node_a, now) == JNET_OK);
        CHECK(jnet_node_tick(node_r, now) == JNET_OK);
        (void)jnet_reactor_run_once(reactor_a, 1);
        (void)jnet_reactor_run_once(reactor_r, 1);
    }
    CHECK(jnet_node_peer_count(node_a) == 1);
    CHECK(jnet_node_tick(node_a, now) == JNET_OK);
    CHECK(find_pair(node_a, &ids[1].id, JNET_NODE_CANDIDATE_RELAY, &info));
    CHECK(info.state == JNET_NODE_PAIR_SUCCEEDED);
    stats = jnet_node_get_nat_stats(node_a);
    CHECK(stats.pairs_succeeded >= 1);
    CHECK(stats.relay_fallbacks == 1);
    CHECK(jnet_node_nat_peer_state(node_a, &ids[1].id) == JNET_NAT_RELAY);

    jnet_node_destroy(node_r);
    jnet_node_destroy(node_a);
    jnet_reactor_destroy(reactor_r);
    jnet_reactor_destroy(reactor_a);
    for (i = 0; i < 3; ++i) {
        jnet_identity_clear(&ids[i]);
    }
    return 0;
}

int main(void)
{
    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    if (run_case(JNET_TRANSPORT_TCP) != 0 ||
        run_case(JNET_TRANSPORT_UDP) != 0) {
        return 1;
    }
    jnet_net_cleanup();
    printf("node nat pairs ok\n");
    return 0;
}
