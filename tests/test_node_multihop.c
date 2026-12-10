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
    int session_ups;
    int session_messages;
    jnet_node_id peer;
    uint8_t data[4096];
    size_t len;
    jnet_node_stream *incoming;
    uint8_t stream_data[20000];
    size_t stream_len;
    int path_messages;
    jnet_node_id path_src;
    jnet_channel path_channel;
    uint8_t path_data[256];
    size_t path_len;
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

static void on_session(void *ctx, const jnet_node_id *peer, int established)
{
    endpoint *ep = (endpoint *)ctx;

    if (established) {
        ++ep->session_ups;
        ep->peer = *peer;
    }
}

static void on_session_message(void *ctx, const jnet_node_id *peer,
                               const uint8_t *data, size_t len)
{
    endpoint *ep = (endpoint *)ctx;

    ++ep->session_messages;
    ep->peer = *peer;
    ep->len = len > sizeof(ep->data) ? sizeof(ep->data) : len;
    if (ep->len != 0) {
        memcpy(ep->data, data, ep->len);
    }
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

static void on_channel_message(void *ctx, const jnet_node_id *src,
                               jnet_channel channel, const uint8_t *data,
                               size_t len)
{
    endpoint *ep = (endpoint *)ctx;

    ++ep->path_messages;
    ep->path_src = *src;
    ep->path_channel = channel;
    ep->path_len = len > sizeof(ep->path_data) ? sizeof(ep->path_data) : len;
    if (ep->path_len != 0) {
        memcpy(ep->path_data, data, ep->path_len);
    }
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

static void triple_pump(triple *t, int ms)
{
    jnet_time_ms end = test_now_ms() + (jnet_time_ms)ms;

    while (test_now_ms() < end) {
        triple_step(t);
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
        config.announce_interval_ms = 200;
        config.on_session = on_session;
        config.on_session_message = on_session_message;
        config.on_stream_open = on_stream_open;
        config.on_channel_message = on_channel_message;
        config.path_delay_max_ms = 10;
        config.ctx = &eps[i];
        CHECK(jnet_node_create(&config, &nodes[i]) == JNET_OK);
        t.reactors[i] = reactors[i];
        t.nodes[i] = nodes[i];
    }

    /* B is the hub: A and C connect to it, so A<->C is multi-hop. */
    CHECK(jnet_node_listen(nodes[1], 0, &port) == JNET_OK);
    CHECK(port != 0);
    CHECK(jnet_node_connect(nodes[0], "127.0.0.1", port) == JNET_OK);
    CHECK(jnet_node_connect(nodes[2], "127.0.0.1", port) == JNET_OK);

    {
        jnet_time_ms end = test_now_ms() + 15000;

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

    /* Let route announcements propagate A -> B -> C. */
    triple_pump(&t, 5000);

    /* Multi-hop key directory: A learns C's self-certifying keys via B. */
    {
        uint8_t sig[JNET_SIG_MAX_PUBLIC_KEY];
        uint8_t pq[JNET_SIG_MAX_PUBLIC_KEY];
        size_t sig_len = 0;
        size_t pq_len = 0;
        jnet_time_ms end = test_now_ms() + 15000;
        jnet_status st = JNET_ERR_NOT_FOUND;

        while (test_now_ms() < end && st != JNET_OK) {
            sig_len = sizeof(sig);
            pq_len = sizeof(pq);
            st = jnet_node_key_lookup(nodes[0], &ids[2].id, sig, &sig_len,
                                      pq, &pq_len);
            if (st != JNET_OK) {
                triple_step(&t);
            }
        }
        CHECK(st == JNET_OK);
        CHECK(sig_len == ids[2].sig_pk_len);
        CHECK(pq_len == ids[2].pq_pk_len);
        CHECK(memcmp(sig, ids[2].sig_pk, sig_len) == 0);
        CHECK(memcmp(pq, ids[2].pq_pk, pq_len) == 0);

        {
            jnet_node_id ghost;

            memset(&ghost, 0, sizeof(ghost));
            ghost.bytes[0] = 0xAA;
            sig_len = sizeof(sig);
            pq_len = sizeof(pq);
            CHECK(jnet_node_key_lookup(nodes[0], &ghost, sig, &sig_len,
                                       pq, &pq_len) == JNET_ERR_NOT_FOUND);
        }
    }

    {
        int attempt;

        for (attempt = 0; attempt < 3; ++attempt) {
            jnet_time_ms end;
            int established;

            CHECK(jnet_node_session_open(nodes[0], &ids[2].id) == JNET_OK);
            end = test_now_ms() + 10000;
            while (test_now_ms() < end &&
                   !(jnet_node_session_is_established(nodes[0], &ids[2].id) &&
                     jnet_node_session_is_established(nodes[2], &ids[0].id))) {
                triple_step(&t);
            }
            established =
                jnet_node_session_is_established(nodes[0], &ids[2].id) &&
                jnet_node_session_is_established(nodes[2], &ids[0].id);
            if (established) {
                break;
            }
            (void)jnet_node_session_close(nodes[0], &ids[2].id);
            (void)jnet_node_session_close(nodes[2], &ids[0].id);
        }
    }
    CHECK(jnet_node_session_is_established(nodes[0], &ids[2].id));
    CHECK(jnet_node_session_is_established(nodes[2], &ids[0].id));
    CHECK(eps[0].session_ups >= 1);
    CHECK(eps[2].session_ups >= 1);

    {
        uint8_t payload[2000];
        jnet_time_ms end = test_now_ms() + 15000;
        int sent = 0;
        int k;

        for (k = 0; k < (int)sizeof(payload); ++k) {
            payload[k] = (uint8_t)(k * 7 + 3);
        }
        while (test_now_ms() < end && !sent) {
            jnet_status st = jnet_node_session_send(nodes[0], &ids[2].id,
                                                    payload, sizeof(payload));
            if (st == JNET_OK) {
                sent = 1;
            } else if (st != JNET_ERR_AGAIN) {
                CHECK(st == JNET_OK);
            } else {
                triple_step(&t);
            }
        }
        CHECK(sent);
        while (test_now_ms() < end && eps[2].session_messages == 0) {
            triple_step(&t);
        }
        CHECK(eps[2].session_messages >= 1);
        CHECK(jnet_node_id_equal(&eps[2].peer, &ids[0].id));
        CHECK(eps[2].len == sizeof(payload));
        CHECK(memcmp(eps[2].data, payload, sizeof(payload)) == 0);
    }

    {
        static const uint8_t reply[] = "multi-hop reply from C";
        jnet_time_ms end = test_now_ms() + 15000;
        int sent = 0;

        while (test_now_ms() < end && !sent) {
            jnet_status st = jnet_node_session_send(nodes[2], &ids[0].id,
                                                    reply, sizeof(reply) - 1);
            if (st == JNET_OK) {
                sent = 1;
            } else if (st != JNET_ERR_AGAIN) {
                CHECK(st == JNET_OK);
            } else {
                triple_step(&t);
            }
        }
        CHECK(sent);
        while (test_now_ms() < end && eps[0].session_messages == 0) {
            triple_step(&t);
        }
        CHECK(eps[0].session_messages >= 1);
        CHECK(jnet_node_id_equal(&eps[0].peer, &ids[2].id));
        CHECK(eps[0].len == sizeof(reply) - 1);
        CHECK(memcmp(eps[0].data, reply, sizeof(reply) - 1) == 0);
    }

    /* Default jnet_node_send goes through the existing E2E session. */
    {
        static const uint8_t e2e[] = "default e2e payload";
        int base = eps[2].session_messages;
        jnet_time_ms end = test_now_ms() + 15000;

        CHECK(jnet_node_send(nodes[0], &ids[2].id, e2e,
                             sizeof(e2e) - 1) == JNET_OK);
        while (test_now_ms() < end && eps[2].session_messages == base) {
            triple_step(&t);
        }
        CHECK(eps[2].session_messages > base);
        CHECK(eps[2].len == sizeof(e2e) - 1);
        CHECK(memcmp(eps[2].data, e2e, sizeof(e2e) - 1) == 0);
    }

    /* Reliable stream over the multi-hop E2E path A -> B -> C. */
    {
        uint8_t payload[16000];
        jnet_node_stream *client = NULL;
        jnet_time_ms end;
        size_t off = 0;
        int k;

        for (k = 0; k < (int)sizeof(payload); ++k) {
            payload[k] = (uint8_t)(k * 13 + 1);
        }
        CHECK(jnet_node_stream_open(nodes[0], &ids[2].id, &client) == JNET_OK);
        end = test_now_ms() + 15000;
        while (test_now_ms() < end &&
               jnet_node_stream_get_state(client) != JNET_NODE_STREAM_OPEN) {
            triple_step(&t);
        }
        CHECK(jnet_node_stream_get_state(client) == JNET_NODE_STREAM_OPEN);
        CHECK(eps[2].incoming != NULL);

        while (off < sizeof(payload)) {
            size_t sent = 0;
            jnet_status st;

            if (test_now_ms() >= end) {
                break;
            }
            st = jnet_node_stream_send(client, payload + off,
                                       sizeof(payload) - off, &sent);
            if (st == JNET_OK && sent != 0) {
                off += sent;
            } else {
                triple_step(&t);
            }
        }
        CHECK(off == sizeof(payload));

        while (test_now_ms() < end && eps[2].stream_len < sizeof(payload)) {
            size_t got = 0;
            jnet_status st = jnet_node_stream_recv(
                eps[2].incoming, eps[2].stream_data + eps[2].stream_len,
                sizeof(eps[2].stream_data) - eps[2].stream_len, &got);

            if (st == JNET_OK && got != 0) {
                eps[2].stream_len += got;
            } else {
                triple_step(&t);
            }
        }
        CHECK(eps[2].stream_len == sizeof(payload));
        CHECK(memcmp(eps[2].stream_data, payload, sizeof(payload)) == 0);

        CHECK(jnet_node_stream_close(client) == JNET_OK);
        end = test_now_ms() + 5000;
        while (test_now_ms() < end &&
               jnet_node_stream_get_state(client) !=
                   JNET_NODE_STREAM_CLOSED) {
            triple_step(&t);
        }
        CHECK(jnet_node_stream_get_state(client) == JNET_NODE_STREAM_CLOSED);
        jnet_node_stream_free(client);
        jnet_node_stream_free(eps[2].incoming);
        eps[2].incoming = NULL;
    }

    /* Explicit hop list A -> C (one hop, using the existing E2E session). */
    {
        static const uint8_t path_payload[] = "explicit path";
        jnet_node_id path[1];
        jnet_time_ms end = test_now_ms() + 5000;

        path[0] = ids[2].id;
        CHECK(jnet_node_send_path(nodes[0], path, 1, 7, path_payload,
                                  sizeof(path_payload) - 1) == JNET_OK);
        while (test_now_ms() < end && eps[2].path_messages == 0) {
            triple_step(&t);
        }
        CHECK(eps[2].path_messages == 1);
        CHECK(jnet_node_id_equal(&eps[2].path_src, &ids[0].id));
        CHECK(eps[2].path_channel == 7);
        CHECK(eps[2].path_len == sizeof(path_payload) - 1);
        CHECK(memcmp(eps[2].path_data, path_payload,
                     sizeof(path_payload) - 1) == 0);
    }

    /* A and C are not direct neighbours: one end-to-end session each, B has
     * no session for this route. */
    CHECK(jnet_node_session_count(nodes[0]) == 1);
    CHECK(jnet_node_session_count(nodes[2]) == 1);
    CHECK(jnet_node_session_count(nodes[1]) == 0);

    /*
     * Online revocation: A retires its own id and gossips a self-signed
     * advisory. B blocks it directly and C learns it through B, which shows
     * that the advisory propagates beyond one hop.
     */
    {
        uint8_t sig[JNET_SIG_MAX_PUBLIC_KEY];
        uint8_t pq[JNET_SIG_MAX_PUBLIC_KEY];
        size_t sig_len = sizeof(sig);
        size_t pq_len = sizeof(pq);
        jnet_time_ms end = test_now_ms() + 15000;
        jnet_status st = JNET_ERR_NOT_FOUND;

        /* C needs A's authenticated key to verify the advisory. */
        while (test_now_ms() < end && st != JNET_OK) {
            sig_len = sizeof(sig);
            pq_len = sizeof(pq);
            st = jnet_node_key_lookup(nodes[2], &ids[0].id, sig, &sig_len,
                                      pq, &pq_len);
            if (st != JNET_OK) {
                triple_step(&t);
            }
        }
        CHECK(st == JNET_OK);

        /*
         * A forged advisory must be rejected: A signs a "revoke C" statement
         * with its own key, but B verifies against C's authenticated key.
         */
        {
            uint8_t forged[104];
            uint8_t message[14 + 32];
            uint8_t bad_sig[64];
            size_t bad_sig_len = sizeof(bad_sig);

            memcpy(message, "jnet-revoke-v1", 14);
            memcpy(message + 14, ids[2].id.bytes, JNET_NODE_ID_SIZE);
            CHECK(jnet_crypto_sign(JNET_ALG_SIG_ED25519,
                                   ids[0].sig_sk, ids[0].sig_sk_len,
                                   message, sizeof(message),
                                   bad_sig, &bad_sig_len) == JNET_OK);
            CHECK(bad_sig_len == sizeof(bad_sig));
            forged[0] = 'J';
            forged[1] = 'R';
            forged[2] = 'E';
            forged[3] = 'V';
            forged[4] = 1;
            forged[5] = 0;
            forged[6] = 0;
            forged[7] = 64;
            memcpy(forged + 8, ids[2].id.bytes, JNET_NODE_ID_SIZE);
            memcpy(forged + 8 + JNET_NODE_ID_SIZE, bad_sig, sizeof(bad_sig));
            CHECK(jnet_node_send(nodes[0], &ids[1].id, forged,
                                 sizeof(forged)) == JNET_OK);
            end = test_now_ms() + 3000;
            while (test_now_ms() < end) {
                triple_step(&t);
            }
            CHECK(!jnet_node_peer_revoked(nodes[1], &ids[2].id));
        }

        CHECK(jnet_node_revoke_self(nodes[0]) == JNET_OK);

        end = test_now_ms() + 5000;
        while (test_now_ms() < end &&
               (!jnet_node_peer_revoked(nodes[1], &ids[0].id) ||
                !jnet_node_peer_revoked(nodes[2], &ids[0].id))) {
            triple_step(&t);
        }
        CHECK(jnet_node_peer_revoked(nodes[1], &ids[0].id));
        CHECK(jnet_node_peer_revoked(nodes[2], &ids[0].id));
        CHECK(jnet_node_peer_blocked(nodes[1], &ids[0].id));
        CHECK(!jnet_node_peer_revoked(nodes[1], &ids[2].id));
        CHECK(!jnet_node_peer_revoked(nodes[2], &ids[1].id));
    }

    for (i = 0; i < 3; ++i) {
        jnet_node_destroy(nodes[i]);
        nodes[i] = NULL;
    }
    for (i = 0; i < 3; ++i) {
        jnet_io_destroy(ios[i]);
        jnet_reactor_destroy(reactors[i]);
        jnet_identity_clear(&ids[i]);
    }
    jnet_net_cleanup();
    printf("node multi-hop session tests passed\n");
    return 0;
}
