#include <jnet/jnet.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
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

static void set_test_env(const char *name, const char *value)
{
#ifdef _WIN32
    (void)_putenv_s(name, value != NULL ? value : "");
#else
    if (value == NULL) {
        (void)unsetenv(name);
    } else {
        (void)setenv(name, value, 1);
    }
#endif
}

static int contains_bytes(const uint8_t *hay, size_t hay_len,
                          const char *needle)
{
    size_t needle_len = strlen(needle);
    size_t i;

    if (needle_len == 0 || hay_len < needle_len) {
        return 0;
    }
    for (i = 0; i + needle_len <= hay_len; ++i) {
        if (memcmp(hay + i, needle, needle_len) == 0) {
            return 1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Full node pair over the TLS transport                               */
/* ------------------------------------------------------------------ */

typedef struct endpoint {
    int got;
    uint8_t data[4096];
    size_t len;
    unsigned messages;
} endpoint;

static void on_channel(void *ctx, const jnet_node_id *src,
                       jnet_channel channel, const uint8_t *data, size_t len)
{
    endpoint *ep = (endpoint *)ctx;

    (void)src;
    if (channel != 7u) {
        return;
    }
    ep->got = 1;
    ep->messages++;
    ep->len = len <= sizeof(ep->data) ? len : sizeof(ep->data);
    memcpy(ep->data, data, ep->len);
}

static void pair_step(jnet_node **nodes, jnet_reactor **reactors)
{
    jnet_time_ms now = test_now_ms();

    jnet_node_tick(nodes[0], now);
    jnet_node_tick(nodes[1], now);
    (void)jnet_reactor_run_once(reactors[0], 1);
    (void)jnet_reactor_run_once(reactors[1], 1);
}

static int test_node_pair(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_node_config ncfg;
    jnet_node *nodes[2] = {NULL, NULL};
    jnet_reactor *reactors[2] = {NULL, NULL};
    endpoint ep_a;
    endpoint ep_b;
    uint16_t port = 0;
    jnet_time_ms end;
    jnet_node_peer_stats stats;
    jnet_node_transport_summary summary;
    uint8_t big[1500];
    size_t i;

    memset(&ep_a, 0, sizeof(ep_a));
    memset(&ep_b, 0, sizeof(ep_b));
    CHECK(jnet_identity_generate(&id_a, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&id_b, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactors[0]) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactors[1]) == JNET_OK);

    ncfg = jnet_node_config_default(&id_a);
    ncfg.reactor = reactors[0];
    ncfg.transport = JNET_TRANSPORT_TLS;
    ncfg.on_channel_message = on_channel;
    ncfg.ctx = &ep_a;
    CHECK(jnet_node_create(&ncfg, &nodes[0]) == JNET_OK);

    ncfg = jnet_node_config_default(&id_b);
    ncfg.reactor = reactors[1];
    ncfg.transport = JNET_TRANSPORT_TLS;
    ncfg.on_channel_message = on_channel;
    ncfg.ctx = &ep_b;
    CHECK(jnet_node_create(&ncfg, &nodes[1]) == JNET_OK);

    CHECK(jnet_node_listen(nodes[0], 0, &port) == JNET_OK);
    CHECK(port != 0);
    CHECK(jnet_node_connect(nodes[1], "127.0.0.1", port) == JNET_OK);

    end = test_now_ms() + 30000;
    while (test_now_ms() < end &&
           (jnet_node_peer_count(nodes[0]) != 1 ||
            jnet_node_peer_count(nodes[1]) != 1)) {
        pair_step(nodes, reactors);
    }
    CHECK(jnet_node_peer_count(nodes[0]) == 1);
    CHECK(jnet_node_peer_count(nodes[1]) == 1);
    CHECK(jnet_node_peer_stats_get(nodes[1], 0, &stats) == JNET_OK);
    CHECK(stats.transport == JNET_TRANSPORT_TLS);
    summary = jnet_node_get_transport_summary(nodes[0]);
    CHECK(summary.transport == JNET_TRANSPORT_TLS);
    CHECK(summary.links == 1);

    CHECK(jnet_node_send_channel(nodes[1], jnet_node_local_id(nodes[0]), 7,
                                 (const uint8_t *)"tls hello", 9) == JNET_OK);
    end = test_now_ms() + 30000;
    while (test_now_ms() < end && !ep_a.got) {
        pair_step(nodes, reactors);
    }
    CHECK(ep_a.got == 1);
    CHECK(ep_a.len == 9);
    CHECK(memcmp(ep_a.data, "tls hello", 9) == 0);

    for (i = 0; i < sizeof(big); ++i) {
        big[i] = (uint8_t)(i * 31u + 7u);
    }
    CHECK(jnet_node_send_channel(nodes[0], jnet_node_local_id(nodes[1]), 7,
                                 big, sizeof(big)) == JNET_OK);
    end = test_now_ms() + 30000;
    while (test_now_ms() < end && !ep_b.got) {
        pair_step(nodes, reactors);
    }
    CHECK(ep_b.got == 1);
    CHECK(ep_b.len == sizeof(big));
    CHECK(memcmp(ep_b.data, big, sizeof(big)) == 0);

    jnet_node_destroy(nodes[0]);
    jnet_node_destroy(nodes[1]);
    jnet_reactor_destroy(reactors[0]);
    jnet_reactor_destroy(reactors[1]);
    jnet_identity_clear(&id_a);
    jnet_identity_clear(&id_b);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Outbound handle must reconnect after the inbound side closes        */
/* ------------------------------------------------------------------ */

typedef struct reconnect_ep {
    jnet_transport_conn *accepted;
    int accept_count;
    int established;
    int closes;
    int got;
    uint8_t data[64];
    size_t len;
} reconnect_ep;

static void *reconnect_on_accept(void *ctx, jnet_transport_conn *conn)
{
    reconnect_ep *ep = (reconnect_ep *)ctx;

    ep->accept_count++;
    ep->accepted = conn;
    return ep;
}

static void reconnect_on_state(void *ctx, const jnet_node_id *peer,
                               int established)
{
    reconnect_ep *ep = (reconnect_ep *)ctx;

    (void)peer;
    ep->established = established;
}

static void reconnect_on_message(void *ctx, const jnet_node_id *peer,
                                 const uint8_t *data, size_t len)
{
    reconnect_ep *ep = (reconnect_ep *)ctx;

    (void)peer;
    ep->got = 1;
    ep->len = len <= sizeof(ep->data) ? len : sizeof(ep->data);
    memcpy(ep->data, data, ep->len);
}

static void reconnect_on_close(void *ctx, const jnet_node_id *peer, int error)
{
    reconnect_ep *ep = (reconnect_ep *)ctx;

    (void)peer;
    (void)error;
    ep->closes++;
    ep->established = 0;
}

static int test_reconnect(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor = NULL;
    jnet_transport_listener *listener = NULL;
    jnet_transport_conn *client = NULL;
    jnet_transport_listen_config lcfg;
    jnet_transport_conn_config ccfg;
    reconnect_ep ep_a;
    reconnect_ep ep_b;
    uint16_t port = 0;
    int i;

    memset(&ep_a, 0, sizeof(ep_a));
    memset(&ep_b, 0, sizeof(ep_b));
    CHECK(jnet_identity_generate(&id_a, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&id_b, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor) == JNET_OK);

    memset(&lcfg, 0, sizeof(lcfg));
    lcfg.reactor = reactor;
    lcfg.identity = &id_a;
    lcfg.on_accept = reconnect_on_accept;
    lcfg.on_message = reconnect_on_message;
    lcfg.on_state = reconnect_on_state;
    lcfg.on_close = reconnect_on_close;
    lcfg.ctx = &ep_a;
    CHECK(jnet_transport_listen(jnet_transport_tls(), &lcfg, &listener,
                                &port) == JNET_OK);
    CHECK(port != 0);

    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.reactor = reactor;
    ccfg.identity = &id_b;
    ccfg.initiator = 1;
    ccfg.host = "127.0.0.1";
    ccfg.port = port;
    ccfg.reconnect_ms = 30;
    ccfg.reconnect_max_ms = 60;
    ccfg.handshake_timeout_ms = 5000;
    ccfg.on_message = reconnect_on_message;
    ccfg.on_state = reconnect_on_state;
    ccfg.on_close = reconnect_on_close;
    ccfg.ctx = &ep_b;
    CHECK(jnet_transport_connect(jnet_transport_tls(), &ccfg, &client) ==
          JNET_OK);

    for (i = 0; i < 1000 && (!ep_a.established || !ep_b.established); ++i) {
        CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
    }
    CHECK(ep_a.established == 1);
    CHECK(ep_b.established == 1);
    CHECK(ep_a.accepted != NULL);

    CHECK(jnet_transport_send(client, (const uint8_t *)"first", 5) == JNET_OK);
    for (i = 0; i < 500 && !ep_a.got; ++i) {
        CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
    }
    CHECK(ep_a.got == 1);
    CHECK(ep_a.len == 5 && memcmp(ep_a.data, "first", 5) == 0);

    /* Drop the inbound side; the outbound handle must reconnect itself. */
    jnet_transport_conn_destroy(ep_a.accepted);
    ep_a.accepted = NULL;
    ep_a.got = 0;

    for (i = 0; i < 2000 && (ep_b.closes == 0 || !ep_a.established ||
                             !ep_b.established || ep_a.accept_count < 2); ++i) {
        CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
    }
    CHECK(ep_b.closes >= 1);
    CHECK(ep_a.accept_count >= 2);
    CHECK(ep_a.established == 1);
    CHECK(ep_b.established == 1);

    CHECK(jnet_transport_send(client, (const uint8_t *)"reconnected", 11) ==
          JNET_OK);
    for (i = 0; i < 1000 && !ep_a.got; ++i) {
        CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
    }
    CHECK(ep_a.got == 1);
    CHECK(ep_a.len == 11 && memcmp(ep_a.data, "reconnected", 11) == 0);

    jnet_transport_conn_destroy(client);
    jnet_transport_conn_destroy(ep_a.accepted);
    jnet_transport_listener_destroy(listener);
    jnet_reactor_destroy(reactor);
    jnet_identity_clear(&id_a);
    jnet_identity_clear(&id_b);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Active HTTP probe should see a normal TLS 1.3 server, not jnet      */
/* ------------------------------------------------------------------ */

typedef struct raw_client {
    jnet_socket sock;
    SSL_CTX *ctx;
    SSL *ssl;
    BIO *rbio;
    BIO *wbio;
    uint8_t tx[65536];
    size_t tx_len;
    size_t tx_off;
} raw_client;

static void raw_flush(raw_client *c)
{
    for (;;) {
        while (BIO_pending(c->wbio) > 0) {
            size_t space = sizeof(c->tx) - c->tx_len;
            int want;
            int got;

            if (space == 0) {
                break;
            }
            if (space > 16384u) {
                space = 16384u;
            }
            want = (int)space;
            got = BIO_read(c->wbio, c->tx + c->tx_len, want);
            if (got <= 0) {
                break;
            }
            c->tx_len += (size_t)got;
        }
        while (c->tx_off < c->tx_len) {
            size_t written = 0;
            jnet_status status = jnet_socket_write(
                c->sock, c->tx + c->tx_off, c->tx_len - c->tx_off, &written);

            if (status != JNET_OK || written == 0) {
                break;
            }
            c->tx_off += written;
        }
        if (c->tx_off == c->tx_len) {
            c->tx_off = 0;
            c->tx_len = 0;
        } else {
            break;
        }
        if (BIO_pending(c->wbio) == 0) {
            break;
        }
    }
}

static void raw_read(raw_client *c)
{
    uint8_t buf[8192];

    for (;;) {
        size_t got = 0;
        jnet_status status =
            jnet_socket_read(c->sock, buf, sizeof(buf), &got);

        if (status != JNET_OK || got == 0) {
            break;
        }
        if (BIO_write(c->rbio, buf, (int)got) != (int)got) {
            break;
        }
    }
}

static void raw_client_free(raw_client *c)
{
    if (c->ssl != NULL) {
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->ctx != NULL) {
        SSL_CTX_free(c->ctx);
        c->ctx = NULL;
    }
    if (c->sock != JNET_SOCKET_INVALID) {
        jnet_socket_close(c->sock);
        c->sock = JNET_SOCKET_INVALID;
    }
}

static int build_alpn_wire(const char *list, unsigned char *out, size_t cap,
                           size_t *out_len)
{
    const char *p = list;
    size_t used = 0;

    while (p != NULL && *p != '\0') {
        const char *comma = strchr(p, ',');
        size_t len = comma != NULL ? (size_t)(comma - p) : strlen(p);

        if (len == 0 || len > 255u || used + 1u + len > cap) {
            return -1;
        }
        out[used++] = (unsigned char)len;
        memcpy(out + used, p, len);
        used += len;
        if (comma == NULL) {
            break;
        }
        p = comma + 1;
    }
    *out_len = used;
    return 0;
}

static int raw_client_connect(raw_client *c, jnet_reactor *reactor,
                              uint16_t port, const char *alpn_list)
{
    jnet_status status;
    int i;
    int done = 0;
    unsigned char alpn[128];
    size_t alpn_len = 0;

    memset(c, 0, sizeof(*c));
    c->sock = jnet_socket_create_tcp();
    if (c->sock == JNET_SOCKET_INVALID) {
        return -1;
    }
    if (jnet_socket_set_nonblock(c->sock, 1) != JNET_OK) {
        return -1;
    }
    status = jnet_socket_connect_start(c->sock, "127.0.0.1", port);
    for (i = 0; status == JNET_ERR_AGAIN && i < 500; ++i) {
        (void)jnet_reactor_run_once(reactor, 5);
        status = jnet_socket_connect_finish(c->sock);
    }
    if (status != JNET_OK) {
        return -1;
    }
    c->ctx = SSL_CTX_new(TLS_client_method());
    if (c->ctx == NULL ||
        SSL_CTX_set_min_proto_version(c->ctx, TLS1_3_VERSION) != 1) {
        return -1;
    }
    SSL_CTX_set_verify(c->ctx, SSL_VERIFY_NONE, NULL);
    c->ssl = SSL_new(c->ctx);
    c->rbio = BIO_new(BIO_s_mem());
    c->wbio = BIO_new(BIO_s_mem());
    if (c->ssl == NULL || c->rbio == NULL || c->wbio == NULL) {
        return -1;
    }
    BIO_set_mem_eof_return(c->rbio, -1);
    BIO_set_mem_eof_return(c->wbio, -1);
    SSL_set_bio(c->ssl, c->rbio, c->wbio);
    SSL_set_connect_state(c->ssl);
    (void)SSL_set_tlsext_host_name(c->ssl, "example.com");
    if (build_alpn_wire(alpn_list, alpn, sizeof(alpn), &alpn_len) != 0 ||
        (alpn_len != 0 &&
         SSL_set_alpn_protos(c->ssl, alpn, (unsigned int)alpn_len) != 0)) {
        return -1;
    }
    for (i = 0; i < 2000 && !done; ++i) {
        int ret;

        raw_read(c);
        ret = SSL_do_handshake(c->ssl);
        if (ret == 1) {
            done = 1;
        } else {
            int err = SSL_get_error(c->ssl, ret);

            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                return -1;
            }
        }
        raw_flush(c);
        (void)jnet_reactor_run_once(reactor, 5);
    }
    return done ? 0 : -1;
}

static int accept_counter_cb_calls;

static void *fallback_on_accept(void *ctx, jnet_transport_conn *conn)
{
    (void)ctx;
    (void)conn;
    accept_counter_cb_calls++;
    return NULL;
}

static int test_http_fallback(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor = NULL;
    jnet_transport_listener *listener = NULL;
    jnet_transport_listen_config lcfg;
    raw_client client;
    uint16_t port = 0;
    static const char request[] =
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    char response[4096];
    size_t response_len = 0;
    int i;

    accept_counter_cb_calls = 0;
    memset(&client, 0, sizeof(client));
    client.sock = JNET_SOCKET_INVALID;
    CHECK(jnet_identity_generate(&id, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor) == JNET_OK);
    memset(&lcfg, 0, sizeof(lcfg));
    lcfg.reactor = reactor;
    lcfg.identity = &id;
    lcfg.on_accept = fallback_on_accept;
    CHECK(jnet_transport_listen(jnet_transport_tls(), &lcfg, &listener,
                                &port) == JNET_OK);
    CHECK(port != 0);

    /* Browser-like client offering h2 gets a valid h2 refusal, not text. */
    CHECK(raw_client_connect(&client, reactor, port, "h2,http/1.1") == 0);
    {
        const unsigned char *selected = NULL;
        unsigned int selected_len = 0;

        SSL_get0_alpn_selected(client.ssl, &selected, &selected_len);
        CHECK(selected_len == 2u && selected != NULL &&
              memcmp(selected, "h2", 2) == 0);
    }
    CHECK(SSL_write(client.ssl, request, (int)(sizeof(request) - 1u)) ==
          (int)(sizeof(request) - 1u));
    raw_flush(&client);
    {
        unsigned char binary[256];
        size_t binary_len = 0;

        for (i = 0; i < 2000 && binary_len < 26u; ++i) {
            int got;

            raw_read(&client);
            got = SSL_read(client.ssl, binary + binary_len,
                           (int)(sizeof(binary) - binary_len));
            if (got > 0) {
                binary_len += (size_t)got;
                if (binary_len >= 26u) {
                    break;
                }
            } else {
                int err = SSL_get_error(client.ssl, got);

                if (err != SSL_ERROR_WANT_READ &&
                    err != SSL_ERROR_WANT_WRITE &&
                    err != SSL_ERROR_ZERO_RETURN) {
                    CHECK(0);
                }
            }
            raw_flush(&client);
            (void)jnet_reactor_run_once(reactor, 5);
        }
        CHECK(binary_len >= 26u);
        CHECK(binary[3] == 0x04u);  /* SETTINGS */
        CHECK(binary[12] == 0x07u); /* GOAWAY */
    }
    raw_client_free(&client);
    CHECK(accept_counter_cb_calls == 0);

    /* HTTP/1.1 client gets a plain, ordinary-looking HTTP response page. */
    memset(&client, 0, sizeof(client));
    client.sock = JNET_SOCKET_INVALID;
    CHECK(raw_client_connect(&client, reactor, port, "http/1.1") == 0);
    CHECK(SSL_write(client.ssl, request, (int)(sizeof(request) - 1u)) ==
          (int)(sizeof(request) - 1u));
    raw_flush(&client);

    for (i = 0; i < 2000 && response_len + 1u < sizeof(response); ++i) {
        int got;

        raw_read(&client);
        got = SSL_read(client.ssl, response + response_len,
                       (int)(sizeof(response) - 1u - response_len));
        if (got > 0) {
            response_len += (size_t)got;
            response[response_len] = '\0';
            if (strstr(response, "The service is available.") != NULL) {
                break;
            }
        } else {
            int err = SSL_get_error(client.ssl, got);

            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE &&
                err != SSL_ERROR_ZERO_RETURN) {
                CHECK(0);
            }
        }
        raw_flush(&client);
        (void)jnet_reactor_run_once(reactor, 5);
    }
    response[response_len] = '\0';
    CHECK(strncmp(response, "HTTP/1.1 200 OK\r\n", 17) == 0);
    CHECK(strstr(response, "The service is available.") != NULL);
    CHECK(accept_counter_cb_calls == 0);

    raw_client_free(&client);
    jnet_transport_listener_destroy(listener);
    jnet_reactor_destroy(reactor);
    jnet_identity_clear(&id);
    return 0;
}

/* ------------------------------------------------------------------ */
/* The ClientHello itself must look like ordinary HTTPS               */
/* ------------------------------------------------------------------ */

static int test_clienthello_camouflage(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor = NULL;
    jnet_transport_conn_config ccfg;
    jnet_transport_conn *client = NULL;
    jnet_socket listener = JNET_SOCKET_INVALID;
    jnet_socket accepted = JNET_SOCKET_INVALID;
    uint16_t port = 0;
    uint8_t hello[4096];
    size_t hello_len = 0;
    int found = 0;
    int i;

    set_test_env("JNET_TLS_SNI", "cdn.example.test");
    set_test_env("JNET_TLS_ALPN", "h2,http/1.1");
    CHECK(jnet_identity_generate(&id, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor) == JNET_OK);
    listener = jnet_socket_create_tcp();
    CHECK(listener != JNET_SOCKET_INVALID);
    CHECK(jnet_socket_bind_loopback(listener, 0, &port) == JNET_OK);
    CHECK(jnet_socket_listen(listener, 8) == JNET_OK);
    CHECK(jnet_socket_set_nonblock(listener, 1) == JNET_OK);

    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.reactor = reactor;
    ccfg.identity = &id;
    ccfg.initiator = 1;
    ccfg.host = "127.0.0.1";
    ccfg.port = port;
    ccfg.reconnect_ms = 50;
    ccfg.reconnect_max_ms = 100;
    ccfg.handshake_timeout_ms = 5000;
    CHECK(jnet_transport_connect(jnet_transport_tls(), &ccfg, &client) ==
          JNET_OK);

    for (i = 0; i < 1000 && !found; ++i) {
        (void)jnet_reactor_run_once(reactor, 5);
        if (accepted == JNET_SOCKET_INVALID) {
            jnet_socket next = JNET_SOCKET_INVALID;

            if (jnet_socket_accept(listener, &next) == JNET_OK) {
                (void)jnet_socket_set_nonblock(next, 1);
                accepted = next;
            }
        }
        if (accepted != JNET_SOCKET_INVALID && hello_len < sizeof(hello)) {
            size_t got = 0;

            if (jnet_socket_read(accepted, hello + hello_len,
                                 sizeof(hello) - hello_len, &got) == JNET_OK &&
                got != 0) {
                hello_len += got;
            }
        }
        if (hello_len >= 9u && contains_bytes(hello, hello_len,
                                              "cdn.example.test") &&
            contains_bytes(hello, hello_len, "h2") &&
            contains_bytes(hello, hello_len, "http/1.1")) {
            found = 1;
        }
    }
    CHECK(hello_len >= 9u);
    CHECK(hello[0] == 0x16u);
    CHECK(hello[1] == 0x03u);
    CHECK(hello[2] <= 0x03u);
    CHECK(hello[5] == 0x01u);
    CHECK(contains_bytes(hello, hello_len, "cdn.example.test"));
    CHECK(contains_bytes(hello, hello_len, "h2"));
    CHECK(contains_bytes(hello, hello_len, "http/1.1"));

    jnet_transport_conn_destroy(client);
    if (accepted != JNET_SOCKET_INVALID) {
        jnet_socket_close(accepted);
    }
    jnet_socket_close(listener);
    jnet_reactor_destroy(reactor);
    jnet_identity_clear(&id);
    set_test_env("JNET_TLS_SNI", NULL);
    set_test_env("JNET_TLS_ALPN", NULL);
    return 0;
}

int main(void)
{
    if (!jnet_transport_has_tls()) {
        fprintf(stderr, "tls provider not built\n");
        return 77;
    }
    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "jnet init failed\n");
        return 1;
    }
    if (test_clienthello_camouflage() != 0) {
        return 1;
    }
    if (test_http_fallback() != 0) {
        return 1;
    }
    if (test_reconnect() != 0) {
        return 1;
    }
    if (test_node_pair() != 0) {
        return 1;
    }
    printf("tls transport ok\n");
    return 0;
}
