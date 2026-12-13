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

static int candidates;

static void on_candidate(void *ctx, const jnet_node_id *peer, const char *ip,
                         uint16_t port)
{
    (void)ctx;
    (void)peer;
    (void)ip;
    (void)port;
    ++candidates;
}

static void candidate_payload(uint8_t *out, size_t *out_len)
{
    static const char ip[] = "127.0.0.1";
    size_t ip_len = sizeof(ip) - 1u;

    out[0] = 1u; /* host candidate */
    out[1] = (uint8_t)ip_len;
    memcpy(out + 2u, ip, ip_len);
    out[2u + ip_len] = 0x10u;
    out[3u + ip_len] = 0x92u;
    *out_len = 4u + ip_len;
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity identity;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor = NULL;
    jnet_node_config config;
    jnet_node *node = NULL;
    jnet_node_id peer;
    uint8_t payload[64];
    size_t payload_len = 0;
    size_t i;

    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&identity, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor) == JNET_OK);

    config = jnet_node_config_default(&identity);
    config.reactor = reactor;
    config.rate_limit_candidate_pps = 1;
    config.on_candidate = on_candidate;
    CHECK(jnet_node_create(&config, &node) == JNET_OK);

    memset(&peer, 0, sizeof(peer));
    peer.bytes[0] = 0xAB;
    candidate_payload(payload, &payload_len);

    /* Pin the node clock so refill behaviour is deterministic. */
    CHECK(jnet_node_tick(node, 1000) == JNET_OK);
    for (i = 0; i < 16u; ++i) {
        CHECK(jnet_node_channel_input(node, &peer,
                                      JNET_NODE_CHANNEL_CANDIDATE, payload,
                                      payload_len) == JNET_OK);
    }
    {
        jnet_node_nat_stats stats = jnet_node_get_nat_stats(node);

        CHECK(stats.candidates_seen == 16u);
        CHECK(stats.candidates_received == 1u);
        CHECK(stats.candidates_dropped == 15u);
        CHECK(candidates == 1);
        CHECK(jnet_node_nat_peer_state(node, &peer) == JNET_NAT_CHECKING);
    }

    /* One second later the bucket has one token again. */
    CHECK(jnet_node_tick(node, 2000) == JNET_OK);
    CHECK(jnet_node_channel_input(node, &peer, JNET_NODE_CHANNEL_CANDIDATE,
                                  payload, payload_len) == JNET_OK);
    {
        jnet_node_nat_stats stats = jnet_node_get_nat_stats(node);

        CHECK(stats.candidates_seen == 17u);
        CHECK(stats.candidates_received == 2u);
        CHECK(stats.candidates_dropped == 15u);
        CHECK(candidates == 2);
        CHECK(jnet_node_nat_peer_state(node, &peer) == JNET_NAT_CHECKING);
    }

    /* The CHECKING hint expires with the candidate TTL. */
    CHECK(jnet_node_tick(node, 18000) == JNET_OK);
    CHECK(jnet_node_nat_peer_state(node, &peer) == JNET_NAT_IDLE);

    jnet_node_destroy(node);
    jnet_reactor_destroy(reactor);
    printf("node nat limit ok\n");
    return 0;
}
