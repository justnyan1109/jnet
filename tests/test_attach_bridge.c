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

#define MAX_STREAMS 8
#define MAX_BRIDGES 8

static jnet_time_ms test_now(void)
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

typedef struct attach_ep attach_ep;

typedef struct jnet_in {
    jnet_node_stream *stream;
    uint8_t header[160];
    size_t header_len;
    int ready;
    int used;
} jnet_in;

typedef struct attach_ep {
    jnet_node *node;
    jnet_node_id node_peer;
    jnet_attach *attach;
    attach_ep *peer;
    jnet_node_id id;
    jnet_in js_in[MAX_STREAMS];
    jnet_attach_stream *att_in[MAX_STREAMS];
    jnet_attach_bridge *bridges[MAX_BRIDGES];
    int echo;
} attach_ep;

static jnet_status ep_send(void *ctx, const uint8_t *data, size_t len)
{
    attach_ep *ep = (attach_ep *)ctx;

    if (ep->peer == NULL || ep->peer->attach == NULL) {
        return JNET_ERR_AGAIN;
    }
    jnet_attach_input(ep->peer->attach, data, len);
    return JNET_OK;
}

static size_t make_header(uint8_t *out, const char *host, uint16_t port)
{
    size_t len = strlen(host);

    out[0] = 'J';
    out[1] = 'E';
    out[2] = 'X';
    out[3] = '1';
    out[4] = (uint8_t)len;
    memcpy(out + 5u, host, len);
    out[5u + len] = (uint8_t)(port >> 8);
    out[6u + len] = (uint8_t)port;
    return 7u + len;
}

static int parse_header(const uint8_t *buf, size_t len, char *host,
                        uint16_t *port, size_t *need)
{
    size_t host_len;

    *need = 0;
    if (len < 5u) {
        *need = 5u;
        return 0;
    }
    if (buf[0] != 'J' || buf[1] != 'E' || buf[2] != 'X' || buf[3] != '1') {
        return -1;
    }
    host_len = buf[4];
    if (host_len == 0 || host_len > 127u) {
        return -1;
    }
    *need = 7u + host_len;
    if (len < *need) {
        return 0;
    }
    memcpy(host, buf + 5u, host_len);
    host[host_len] = '\0';
    *port = (uint16_t)(((uint16_t)buf[5u + host_len] << 8) |
                       buf[6u + host_len]);
    return port != 0 ? 1 : -1;
}

static void on_a_stream(void *ctx, const jnet_node_id *peer,
                        jnet_node_stream *stream)
{
    attach_ep *ep = (attach_ep *)ctx;
    size_t i;

    (void)peer;
    for (i = 0; i < MAX_STREAMS; ++i) {
        if (!ep->js_in[i].used) {
            ep->js_in[i].used = 1;
            ep->js_in[i].stream = stream;
            ep->js_in[i].header_len = 0;
            ep->js_in[i].ready = 0;
            if (jnet_node_stream_accept(stream) != JNET_OK) {
                ep->js_in[i].used = 0;
            }
            return;
        }
    }
    (void)jnet_node_stream_reject(stream);
}

static attach_ep *g_b;
static attach_ep *g_a;
static attach_ep *g_esp;

static void on_b_stream(void *ctx, const jnet_node_id *peer,
                        jnet_node_stream *stream)
{
    attach_ep *ep = (attach_ep *)ctx;
    size_t i;

    (void)peer;
    for (i = 0; i < MAX_STREAMS; ++i) {
        if (!ep->js_in[i].used) {
            ep->js_in[i].used = 1;
            ep->js_in[i].stream = stream;
            ep->js_in[i].header_len = 0;
            ep->js_in[i].ready = 0;
            if (jnet_node_stream_accept(stream) != JNET_OK) {
                ep->js_in[i].used = 0;
            }
            return;
        }
    }
    (void)jnet_node_stream_reject(stream);
}

static int on_a_attach_open(void *ctx, jnet_attach_stream *stream,
                            const char *host, uint16_t port,
                            const jnet_attach_grant *grant)
{
    attach_ep *ep = (attach_ep *)ctx;
    jnet_attach_bridge_config bcfg;
    jnet_node_stream *js = NULL;
    jnet_attach_bridge *bridge = NULL;
    size_t i;

    (void)grant;
    if (jnet_node_stream_open(ep->node, &ep->node_peer, &js) != JNET_OK) {
        return 0;
    }
    bcfg = jnet_attach_bridge_config_default();
    bcfg.attach = stream;
    bcfg.stream = js;
    bcfg.header_len = make_header(bcfg.header, host, port);
    if (jnet_attach_bridge_create(&bcfg, &bridge) != JNET_OK) {
        jnet_node_stream_free(js);
        return 0;
    }
    for (i = 0; i < MAX_BRIDGES; ++i) {
        if (ep->bridges[i] == NULL) {
            ep->bridges[i] = bridge;
            return 1;
        }
    }
    jnet_attach_bridge_destroy(bridge);
    return 0;
}

static int on_esp_attach_open(void *ctx, jnet_attach_stream *stream,
                              const char *host, uint16_t port,
                              const jnet_attach_grant *grant)
{
    attach_ep *ep = (attach_ep *)ctx;
    size_t i;

    (void)host;
    (void)port;
    (void)grant;
    for (i = 0; i < MAX_STREAMS; ++i) {
        if (ep->att_in[i] == NULL) {
            ep->att_in[i] = stream;
            return 1;
        }
    }
    return 0;
}

static void node_on_stream(void *ctx, const jnet_node_id *peer,
                           jnet_node_stream *stream)
{
    attach_ep *ep = (attach_ep *)ctx;

    if (ep == g_a) {
        on_a_stream(ctx, peer, stream);
    } else {
        on_b_stream(ctx, peer, stream);
    }
}

typedef struct pair {
    jnet_reactor *reactors[2];
    jnet_io *ios[2];
    jnet_node *nodes[2];
} pair;

static void pair_step(pair *p)
{
    jnet_time_ms now = test_now();

    jnet_node_tick(p->nodes[0], now);
    jnet_node_tick(p->nodes[1], now);
    (void)jnet_reactor_run_once(p->reactors[0], 1);
    (void)jnet_reactor_run_once(p->reactors[1], 1);
}

static void esp_echo(attach_ep *esp)
{
    uint8_t buf[1024];
    size_t i;

    for (i = 0; i < MAX_STREAMS; ++i) {
        jnet_attach_stream *stream = esp->att_in[i];
        size_t got = 0;
        size_t sent = 0;

        if (stream == NULL) {
            continue;
        }
        if (jnet_attach_recv(stream, buf, sizeof(buf), &got) == JNET_OK) {
            (void)jnet_attach_send(stream, buf, got, &sent);
        }
        if (jnet_attach_stream_get_state(stream) == JNET_ATTACH_CLOSED ||
            jnet_attach_stream_get_state(stream) == JNET_ATTACH_RESET) {
            if (jnet_attach_stream_get_state(stream) == JNET_ATTACH_RESET) {
                jnet_attach_stream_free(stream);
                esp->att_in[i] = NULL;
            }
        }
    }
}

static void b_echo(attach_ep *b)
{
    uint8_t buf[1024];
    size_t i;

    for (i = 0; i < MAX_STREAMS; ++i) {
        jnet_in *in = &b->js_in[i];
        size_t need = 0;
        size_t got = 0;
        size_t cap;
        size_t sent = 0;

        if (!in->used || in->stream == NULL) {
            continue;
        }
        if (!in->ready) {
            char host[128];
            uint16_t port = 0;
            int parsed;

            if (in->header_len >= sizeof(in->header)) {
                in->used = 0;
                continue;
            }
            cap = in->header_len < 5u ? 1u
                                      : (need > in->header_len
                                             ? need - in->header_len
                                             : 1u);
            if (cap > sizeof(in->header) - in->header_len) {
                cap = sizeof(in->header) - in->header_len;
            }
            if (jnet_node_stream_recv(in->stream, in->header + in->header_len,
                                      cap, &got) == JNET_OK) {
                in->header_len += got;
            }
            parsed = parse_header(in->header, in->header_len, host, &port,
                                  &need);
            if (parsed == 1) {
                in->ready = 1;
            } else if (parsed < 0) {
                in->used = 0;
            }
            continue;
        }
        if (jnet_node_stream_recv(in->stream, buf, sizeof(buf), &got) ==
            JNET_OK) {
            (void)jnet_node_stream_send(in->stream, buf, got, &sent);
        }
    }
}

static void a_incoming(attach_ep *a)
{
    size_t i;

    for (i = 0; i < MAX_STREAMS; ++i) {
        jnet_in *in = &a->js_in[i];
        size_t need = 0;
        size_t got = 0;
        size_t cap;
        char host[128];
        uint16_t port = 0;
        int parsed;

        if (!in->used || in->stream == NULL || in->ready) {
            continue;
        }
        cap = in->header_len < 5u ? 1u
                                  : (need > in->header_len
                                         ? need - in->header_len
                                         : 1u);
        if (cap > sizeof(in->header) - in->header_len) {
            cap = sizeof(in->header) - in->header_len;
        }
        if (jnet_node_stream_recv(in->stream, in->header + in->header_len,
                                  cap, &got) == JNET_OK) {
            in->header_len += got;
        }
        parsed = parse_header(in->header, in->header_len, host, &port, &need);
        if (parsed == 1) {
            jnet_attach_stream *as = NULL;
            jnet_attach_bridge_config bcfg;
            jnet_attach_bridge *bridge = NULL;
            size_t j;

            if (jnet_attach_open(a->attach, host, port, NULL, &as) != JNET_OK) {
                in->used = 0;
                continue;
            }
            bcfg = jnet_attach_bridge_config_default();
            bcfg.attach = as;
            bcfg.stream = in->stream;
            if (jnet_attach_bridge_create(&bcfg, &bridge) != JNET_OK) {
                jnet_attach_stream_free(as);
                in->used = 0;
                continue;
            }
            for (j = 0; j < MAX_BRIDGES; ++j) {
                if (a->bridges[j] == NULL) {
                    a->bridges[j] = bridge;
                    break;
                }
            }
            in->ready = 1;
        } else if (parsed < 0) {
            in->used = 0;
        }
    }
}

static void tick_bridges(attach_ep *ep)
{
    size_t i;

    for (i = 0; i < MAX_BRIDGES; ++i) {
        if (ep->bridges[i] != NULL) {
            jnet_attach_bridge_tick(ep->bridges[i], test_now());
            if (jnet_attach_bridge_done(ep->bridges[i])) {
                jnet_attach_bridge_destroy(ep->bridges[i]);
                ep->bridges[i] = NULL;
            }
        }
    }
}

static void pump(pair *p)
{
    jnet_time_ms now = test_now();

    pair_step(p);
    jnet_attach_tick(g_esp->attach, now);
    jnet_attach_tick(g_a->attach, now);
    tick_bridges(g_esp);
    tick_bridges(g_a);
    esp_echo(g_esp);
    b_echo(g_b);
    a_incoming(g_a);
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_classic();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_identity id_esp;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor_a = NULL;
    jnet_reactor *reactor_b = NULL;
    jnet_io *io_a = NULL;
    jnet_io *io_b = NULL;
    jnet_node_config config;
    jnet_node *node_a = NULL;
    jnet_node *node_b = NULL;
    jnet_attach_config acfg;
    attach_ep a;
    attach_ep b;
    attach_ep esp;
    pair p;
    uint16_t port = 0;
    jnet_time_ms end;
    size_t i;

    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    memset(&esp, 0, sizeof(esp));
    memset(&p, 0, sizeof(p));
    g_a = &a;
    g_b = &b;
    g_esp = &esp;

    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&id_a, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&id_b, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&id_esp, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor_a) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor_b) == JNET_OK);
    CHECK(jnet_io_create("poll", &io_a) == JNET_OK);
    CHECK(jnet_io_create("poll", &io_b) == JNET_OK);

    config = jnet_node_config_default(&id_a);
    config.reactor = reactor_a;
    config.io = io_a;
    config.kem_alg = JNET_ALG_KEM_X25519;
    config.on_stream_open = node_on_stream;
    config.ctx = &a;
    config.rtt_interval_ms = 50;
    CHECK(jnet_node_create(&config, &node_a) == JNET_OK);
    config = jnet_node_config_default(&id_b);
    config.reactor = reactor_b;
    config.io = io_b;
    config.kem_alg = JNET_ALG_KEM_X25519;
    config.on_stream_open = node_on_stream;
    config.ctx = &b;
    config.rtt_interval_ms = 50;
    CHECK(jnet_node_create(&config, &node_b) == JNET_OK);
    p.reactors[0] = reactor_a;
    p.reactors[1] = reactor_b;
    p.ios[0] = io_a;
    p.ios[1] = io_b;
    p.nodes[0] = node_a;
    p.nodes[1] = node_b;

    a.node = node_a;
    a.node_peer = id_b.id;
    a.id = id_a.id;
    b.node = node_b;
    b.id = id_b.id;
    esp.id = id_esp.id;
    a.peer = &esp;
    esp.peer = &a;
    b.peer = &a;

    CHECK(jnet_node_listen(node_a, 0, &port) == JNET_OK);
    CHECK(jnet_node_connect(node_b, "127.0.0.1", port) == JNET_OK);
    end = test_now() + 5000;
    while (test_now() < end &&
           (jnet_node_peer_count(node_a) != 1 ||
            jnet_node_peer_count(node_b) != 1)) {
        pair_step(&p);
    }
    CHECK(jnet_node_peer_count(node_a) == 1);
    CHECK(jnet_node_peer_count(node_b) == 1);

    acfg = jnet_attach_config_default();
    acfg.send = ep_send;
    acfg.ctx = &a;
    acfg.on_open = on_a_attach_open;
    CHECK(jnet_attach_create(&acfg, &a.attach) == JNET_OK);

    acfg = jnet_attach_config_default();
    acfg.send = ep_send;
    acfg.ctx = &esp;
    acfg.on_open = on_esp_attach_open;
    acfg.initiator = 1;
    CHECK(jnet_attach_create(&acfg, &esp.attach) == JNET_OK);

    /* ESP -> peer -> jnet stream -> echo node -> back. */
    {
        jnet_attach_stream *stream = NULL;
        uint8_t buf[64];
        size_t got = 0;

        CHECK(jnet_attach_open(esp.attach, "lan", 22u, NULL, &stream) ==
              JNET_OK);
        CHECK(jnet_attach_stream_get_state(stream) == JNET_ATTACH_OPEN);
        CHECK(jnet_attach_send(stream, (const uint8_t *)"ping", 4u, NULL) ==
              JNET_OK);
        for (i = 0; i < 2000; ++i) {
            pump(&p);
            got = 0;
            if (jnet_attach_recv(stream, buf, sizeof(buf), &got) == JNET_OK &&
                got == 4u) {
                break;
            }
        }
        CHECK(got == 4u && memcmp(buf, "ping", 4u) == 0);
        jnet_attach_stream_free(stream);
    }

    /* Remote jnet stream -> peer -> attach -> ESP echo -> back. */
    {
        jnet_node_stream *stream = NULL;
        uint8_t header[160];
        size_t header_len;
        uint8_t buf[64];
        size_t got = 0;
        size_t sent = 0;

        CHECK(jnet_node_stream_open(node_b, &id_a.id, &stream) == JNET_OK);
        end = test_now() + 5000;
        while (test_now() < end &&
               jnet_node_stream_get_state(stream) != JNET_NODE_STREAM_OPEN) {
            pump(&p);
        }
        CHECK(jnet_node_stream_get_state(stream) == JNET_NODE_STREAM_OPEN);
        header_len = make_header(header, "lan2", 23u);
        CHECK(jnet_node_stream_send(stream, header, header_len, &sent) ==
              JNET_OK);
        CHECK(sent == header_len);
        sent = 0;
        CHECK(jnet_node_stream_send(stream, (const uint8_t *)"pong", 4u,
                                    &sent) == JNET_OK);
        for (i = 0; i < 2000; ++i) {
            pump(&p);
            got = 0;
            if (jnet_node_stream_recv(stream, buf, sizeof(buf), &got) ==
                    JNET_OK &&
                got == 4u) {
                break;
            }
        }
        CHECK(got == 4u && memcmp(buf, "pong", 4u) == 0);
        jnet_node_stream_free(stream);
    }

    for (i = 0; i < MAX_BRIDGES; ++i) {
        if (a.bridges[i] != NULL) {
            jnet_attach_bridge_destroy(a.bridges[i]);
        }
        if (esp.bridges[i] != NULL) {
            jnet_attach_bridge_destroy(esp.bridges[i]);
        }
    }
    for (i = 0; i < MAX_STREAMS; ++i) {
        if (esp.att_in[i] != NULL) {
            jnet_attach_stream_free(esp.att_in[i]);
        }
    }
    jnet_attach_destroy(a.attach);
    jnet_attach_destroy(esp.attach);
    jnet_node_destroy(node_b);
    jnet_node_destroy(node_a);
    jnet_io_destroy(io_b);
    jnet_io_destroy(io_a);
    jnet_reactor_destroy(reactor_b);
    jnet_reactor_destroy(reactor_a);
    jnet_identity_clear(&id_esp);
    jnet_identity_clear(&id_b);
    jnet_identity_clear(&id_a);
    jnet_net_cleanup();

    printf("attach bridge tests passed\n");
    return 0;
}
