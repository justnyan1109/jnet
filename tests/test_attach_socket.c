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

typedef struct endpoint endpoint;

typedef struct endpoint {
    jnet_attach *attach;
    endpoint *peer;
    jnet_attach_socket *relay;
    int accepted;
} endpoint;

static jnet_status ep_send(void *ctx, const uint8_t *data, size_t len)
{
    endpoint *ep = (endpoint *)ctx;

    jnet_attach_input(ep->peer->attach, data, len);
    return JNET_OK;
}

static int on_esp_open(void *ctx, jnet_attach_stream *stream, const char *host,
                       uint16_t port, const jnet_attach_grant *grant)
{
    endpoint *ep = (endpoint *)ctx;

    (void)grant;
    if (jnet_attach_socket_dial(stream, host, port, &ep->relay) != JNET_OK) {
        return 0;
    }
    ep->accepted = 1;
    return 1;
}

static int on_peer_open(void *ctx, jnet_attach_stream *stream,
                        const char *host, uint16_t port,
                        const jnet_attach_grant *grant)
{
    endpoint *ep = (endpoint *)ctx;

    (void)stream;
    (void)host;
    (void)port;
    (void)grant;
    ep->accepted = 1;
    return 1;
}

static jnet_socket echo_listener = JNET_SOCKET_INVALID;
static jnet_socket echo_client = JNET_SOCKET_INVALID;

static int echo_start(uint16_t *port)
{
    echo_listener = jnet_socket_create_tcp();
    if (echo_listener == JNET_SOCKET_INVALID) {
        return 0;
    }
    if (jnet_socket_bind_loopback(echo_listener, 0, port) != JNET_OK ||
        jnet_socket_listen(echo_listener, 4) != JNET_OK ||
        jnet_socket_set_nonblock(echo_listener, 1) != JNET_OK) {
        return 0;
    }
    return 1;
}

static void echo_tick(void)
{
    uint8_t buf[2048];
    size_t got = 0;
    size_t sent = 0;

    if (echo_client == JNET_SOCKET_INVALID) {
        jnet_socket client = JNET_SOCKET_INVALID;

        if (jnet_socket_accept(echo_listener, &client) == JNET_OK) {
            if (jnet_socket_set_nonblock(client, 1) == JNET_OK) {
                echo_client = client;
            } else {
                jnet_socket_close(client);
            }
        }
    }
    if (echo_client == JNET_SOCKET_INVALID) {
        return;
    }
    if (jnet_socket_read(echo_client, buf, sizeof(buf), &got) == JNET_OK &&
        got != 0) {
        (void)jnet_socket_write(echo_client, buf, got, &sent);
    }
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_classic();
    jnet_identity id_peer;
    jnet_identity id_esp;
    jnet_attach_config cfg;
    endpoint peer;
    endpoint esp;
    jnet_attach_stream *stream = NULL;
    uint16_t echo_port = 0;
    uint8_t out[1024];
    uint8_t in[1024];
    size_t sent = 0;
    size_t got = 0;
    size_t i;

    memset(&peer, 0, sizeof(peer));
    memset(&esp, 0, sizeof(esp));
    peer.peer = &esp;
    esp.peer = &peer;
    for (i = 0; i < sizeof(out); ++i) {
        out[i] = (uint8_t)(i * 13u + 9u);
    }

    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&id_peer, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&id_esp, &idcfg) == JNET_OK);
    CHECK(echo_start(&echo_port) && echo_port != 0);

    cfg = jnet_attach_config_default();
    cfg.send = ep_send;
    cfg.ctx = &peer;
    cfg.on_open = on_peer_open;
    cfg.initiator = 1;
    CHECK(jnet_attach_create(&cfg, &peer.attach) == JNET_OK);

    cfg = jnet_attach_config_default();
    cfg.send = ep_send;
    cfg.ctx = &esp;
    cfg.on_open = on_esp_open;
    CHECK(jnet_attach_create(&cfg, &esp.attach) == JNET_OK);

    CHECK(jnet_attach_open(peer.attach, "127.0.0.1", echo_port, NULL,
                           &stream) == JNET_OK);
    CHECK(jnet_attach_stream_get_state(stream) == JNET_ATTACH_OPEN);
    CHECK(esp.accepted == 1 && esp.relay != NULL);

    CHECK(jnet_attach_send(stream, out, sizeof(out), &sent) == JNET_OK);
    CHECK(sent == sizeof(out));
    for (i = 0; i < 2000 && got < sizeof(out); ++i) {
        size_t n = 0;

        jnet_attach_tick(peer.attach, 1);
        jnet_attach_tick(esp.attach, 1);
        if (esp.relay != NULL) {
            jnet_attach_socket_tick(esp.relay, 1);
        }
        echo_tick();
        if (jnet_attach_recv(stream, in + got, sizeof(in) - got, &n) ==
            JNET_OK) {
            got += n;
        }
    }
    CHECK(got == sizeof(out));
    CHECK(memcmp(out, in, sizeof(out)) == 0);

    jnet_attach_socket_destroy(esp.relay);
    esp.relay = NULL;
    jnet_attach_stream_free(stream);
    jnet_attach_destroy(esp.attach);
    jnet_attach_destroy(peer.attach);
    if (echo_client != JNET_SOCKET_INVALID) {
        jnet_socket_close(echo_client);
    }
    jnet_socket_close(echo_listener);
    jnet_identity_clear(&id_esp);
    jnet_identity_clear(&id_peer);
    jnet_net_cleanup();
    printf("attach socket tests passed\n");
    return 0;
}
