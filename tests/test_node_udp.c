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
    int channel_got;
    int candidate_got;
    int candidate_count;
    char candidate_ip[64];
    uint16_t candidate_port;
    uint8_t data[20000];
    size_t len;
} endpoint;

static void on_candidate(void *ctx, const jnet_node_id *peer, const char *ip,
                         uint16_t port)
{
    endpoint *ep = (endpoint *)ctx;

    (void)peer;
    ep->candidate_got = 1;
    ++ep->candidate_count;
    snprintf(ep->candidate_ip, sizeof(ep->candidate_ip), "%s", ip);
    ep->candidate_port = port;
}

static void on_channel_message(void *ctx, const jnet_node_id *src,
                               jnet_channel channel, const uint8_t *data,
                               size_t len)
{
    endpoint *ep = (endpoint *)ctx;

    (void)src;
    (void)channel;
    (void)data;
    (void)len;
    ep->channel_got = 1;
}

static void dump_events(const char *tag, const jnet_node *node)
{
    jnet_node_event events[256];
    uint64_t last = 0;
    size_t n = jnet_node_event_list(node, 0, events, 256, &last);
    size_t i;
    int up = 0;
    int down = 0;
    int send = 0;
    int deliver = 0;

    for (i = 0; i < n; ++i) {
        if (events[i].type == JNET_NODE_EVENT_LINK_UP) {
            ++up;
        } else if (events[i].type == JNET_NODE_EVENT_LINK_DOWN) {
            ++down;
        } else if (events[i].type == JNET_NODE_EVENT_SEND) {
            ++send;
        } else if (events[i].type == JNET_NODE_EVENT_DELIVER) {
            ++deliver;
        }
    }
    fprintf(stderr, "%s events: n=%zu up=%d down=%d send=%d deliver=%d\n",
            tag, n, up, down, send, deliver);
}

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
    uint16_t port_b = 0;
    uint8_t out[16000];
    uint8_t in[8192];
    size_t sent_total = 0;
    size_t i;
    jnet_time_ms end;

    memset(&p, 0, sizeof(p));
    memset(&ep_a, 0, sizeof(ep_a));
    memset(&ep_b, 0, sizeof(ep_b));
    for (i = 0; i < sizeof(out); ++i) {
        out[i] = (uint8_t)(i * 23u + 5u);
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
    config.transport = JNET_TRANSPORT_UDP;
    config.on_stream_open = on_stream_open;
    config.on_channel_message = on_channel_message;
    config.on_candidate = on_candidate;
    config.ctx = &ep_a;
    config.rtt_interval_ms = 50;
    CHECK(jnet_node_create(&config, &node_a) == JNET_OK);
    p.nodes[0] = node_a;

    config = jnet_node_config_default(&id_b);
    config.reactor = reactor_b;
    config.io = io_b;
    config.transport = JNET_TRANSPORT_UDP;
    config.on_stream_open = on_stream_open;
    config.on_channel_message = on_channel_message;
    config.on_candidate = on_candidate;
    config.ctx = &ep_b;
    config.rtt_interval_ms = 50;
    CHECK(jnet_node_create(&config, &node_b) == JNET_OK);
    p.nodes[1] = node_b;

    CHECK(jnet_node_listen(node_a, 0, &port) == JNET_OK);
    CHECK(jnet_node_listen(node_b, 0, &port_b) == JNET_OK);
    CHECK(jnet_node_punch(node_a, "127.0.0.1", port_b) == JNET_OK);
    CHECK(jnet_node_punch(node_b, "127.0.0.1", port) == JNET_OK);
    CHECK(jnet_node_connect(node_b, "127.0.0.1", port) == JNET_OK);

    end = test_now_ms() + 20000;
    while (test_now_ms() < end &&
           (jnet_node_peer_count(node_a) != 1 ||
            jnet_node_peer_count(node_b) != 1)) {
        pair_step(&p);
    }
    CHECK(jnet_node_peer_count(node_a) == 1);
    CHECK(jnet_node_peer_count(node_b) == 1);
    CHECK(jnet_node_nat_peer_state(node_a, jnet_node_local_id(node_b)) ==
          JNET_NAT_CONNECTED);
    CHECK(jnet_node_nat_peer_state(node_b, jnet_node_local_id(node_a)) ==
          JNET_NAT_CONNECTED);
    {
        jnet_node_peer_stats stats;

        CHECK(jnet_node_peer_stats_get(node_b, 0, &stats) == JNET_OK);
        CHECK(stats.transport == JNET_TRANSPORT_UDP);
        CHECK(stats.transport_stats.datagrams_sent != 0);
        CHECK(stats.transport_stats.datagrams_received != 0);
    }
    {
        jnet_node_transport_summary summary =
            jnet_node_get_transport_summary(node_b);

        CHECK(summary.transport == JNET_TRANSPORT_UDP);
        CHECK(summary.links == 1);
        CHECK(summary.stats.datagrams_sent != 0);
    }

    CHECK(jnet_node_send_channel(node_a, jnet_node_local_id(node_b), 7,
                                 (const uint8_t *)"udp direct", 10) == JNET_OK);
    end = test_now_ms() + 30000;
    while (test_now_ms() < end && !ep_b.channel_got) {
        pair_step(&p);
    }
    CHECK(ep_b.channel_got == 1);

    CHECK(jnet_node_session_open(node_b, jnet_node_local_id(node_a)) ==
          JNET_OK);
    end = test_now_ms() + 10000;
    while (test_now_ms() < end &&
           !(jnet_node_session_is_established(node_a,
                                              jnet_node_local_id(node_b)) &&
             jnet_node_session_is_established(node_b,
                                              jnet_node_local_id(node_a)))) {
        pair_step(&p);
    }
    CHECK(jnet_node_session_is_established(node_a,
                                           jnet_node_local_id(node_b)));
    CHECK(jnet_node_session_is_established(node_b,
                                           jnet_node_local_id(node_a)));

    CHECK(jnet_node_send_candidate(node_b, jnet_node_local_id(node_a),
                                   "203.0.113.7", 4242) == JNET_OK);
    /* UDP retransmits can stretch past 5 s under a loaded CI box. */
    end = test_now_ms() + 10000;
    while (test_now_ms() < end && !ep_a.candidate_got) {
        pair_step(&p);
    }
    if (!ep_a.candidate_got) {
        jnet_node_nat_stats sa = jnet_node_get_nat_stats(node_a);
        jnet_node_nat_stats sb = jnet_node_get_nat_stats(node_b);

        fprintf(stderr,
                "candidate diag: a_seen=%llu a_recv=%llu b_sent=%llu "
                "b_seen=%llu a_session=%d b_session=%d\n",
                (unsigned long long)sa.candidates_seen,
                (unsigned long long)sa.candidates_received,
                (unsigned long long)sb.candidates_sent,
                (unsigned long long)sb.candidates_seen,
                jnet_node_session_is_established(node_a,
                                                 jnet_node_local_id(node_b)),
                jnet_node_session_is_established(node_b,
                                                 jnet_node_local_id(node_a)));
        dump_events("a", node_a);
        dump_events("b", node_b);
    }
    CHECK(ep_a.candidate_got == 1);
    CHECK(strcmp(ep_a.candidate_ip, "203.0.113.7") == 0);
    CHECK(ep_a.candidate_port == 4242);

    /* Burst: every candidate must survive the e2e/session/UDP path. */
    for (i = 0; i < 16u; ++i) {
        char ip[32];

        snprintf(ip, sizeof(ip), "198.51.100.%u", (unsigned)(20u + i));
        CHECK(jnet_node_send_candidate(node_b, jnet_node_local_id(node_a), ip,
                                       (uint16_t)(5000u + i)) == JNET_OK);
    }
    end = test_now_ms() + 15000;
    while (test_now_ms() < end && ep_a.candidate_count < 17) {
        pair_step(&p);
    }
    if (ep_a.candidate_count < 17) {
        jnet_node_nat_stats sa = jnet_node_get_nat_stats(node_a);
        jnet_node_nat_stats sb = jnet_node_get_nat_stats(node_b);

        fprintf(stderr,
                "candidate burst diag: count=%d a_seen=%llu a_recv=%llu "
                "b_sent=%llu\n",
                ep_a.candidate_count, (unsigned long long)sa.candidates_seen,
                (unsigned long long)sa.candidates_received,
                (unsigned long long)sb.candidates_sent);
        dump_events("a", node_a);
        dump_events("b", node_b);
    }
    CHECK(ep_a.candidate_count >= 17);

    CHECK(jnet_node_stream_open(node_b, jnet_node_local_id(node_a),
                                &client) == JNET_OK);
    end = test_now_ms() + 20000;
    while (test_now_ms() < end &&
           jnet_node_stream_get_state(client) != JNET_NODE_STREAM_OPEN) {
        pair_step(&p);
    }
    if (jnet_node_stream_get_state(client) != JNET_NODE_STREAM_OPEN) {
        jnet_node_stream_stats st = jnet_node_stream_get_stats(client);

        fprintf(stderr,
                "udp open failed state=%d incoming=%p sent=%llu acked=%llu "
                "retx=%llu sack=%llu cwnd=%zu srtt=%u\n",
                jnet_node_stream_get_state(client), (void *)ep_a.incoming,
                (unsigned long long)st.bytes_sent,
                (unsigned long long)st.bytes_acked,
                (unsigned long long)st.retransmits,
                (unsigned long long)st.sacked_segments, st.cwnd, st.srtt_ms);
    }
    CHECK(jnet_node_stream_get_state(client) == JNET_NODE_STREAM_OPEN);
    CHECK(ep_a.incoming != NULL);

    end = test_now_ms() + 30000;
    {
        while (sent_total < sizeof(out) && test_now_ms() < end) {
            size_t sent = 0;

            if (jnet_node_stream_send(client, out + sent_total,
                                      sizeof(out) - sent_total,
                                      &sent) == JNET_OK &&
                sent != 0) {
                sent_total += sent;
            } else {
                pair_step(&p);
            }
        }
    }
    CHECK(sent_total == sizeof(out));

    end = test_now_ms() + 30000;
    {
        while (test_now_ms() < end && ep_a.len < sizeof(out)) {
            size_t got = 0;

            if (jnet_node_stream_recv(ep_a.incoming, in, sizeof(in), &got) ==
                JNET_OK) {
                CHECK(ep_a.len + got <= sizeof(ep_a.data));
                memcpy(ep_a.data + ep_a.len, in, got);
                ep_a.len += got;
            } else {
                pair_step(&p);
            }
        }
    }
    if (ep_a.len != sizeof(out)) {
        fprintf(stderr, "udp stream got %zu/%zu state client=%d server=%d\n",
                ep_a.len, sizeof(out), jnet_node_stream_get_state(client),
                jnet_node_stream_get_state(ep_a.incoming));
    }
    CHECK(ep_a.len == sizeof(out));
    CHECK(memcmp(ep_a.data, out, sizeof(out)) == 0);

    jnet_node_stream_free(client);
    jnet_node_stream_free(ep_a.incoming);
    jnet_node_destroy(node_b);
    jnet_node_destroy(node_a);
    jnet_io_destroy(io_b);
    jnet_io_destroy(io_a);
    jnet_reactor_destroy(reactor_b);
    jnet_reactor_destroy(reactor_a);
    printf("udp stream ok\n");
    return 0;
}
