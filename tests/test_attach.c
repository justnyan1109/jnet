#include <jnet/jnet.h>
#include <jnet/attach.h>

#include <stdio.h>
#include <stdlib.h>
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
    jnet_identity identity;
    jnet_link *link;
    endpoint *peer;
    jnet_attach *attach;
    jnet_attach_stream *incoming;
    const jnet_identity *allowed_client;
    int open_calls;
    int deny_next;
    jnet_time_ms now;
} endpoint;

static jnet_status ep_send(void *ctx, const uint8_t *data, size_t len)
{
    endpoint *ep = (endpoint *)ctx;
    uint8_t *cipher;
    uint8_t *plain;
    size_t cipher_len = JNET_LINK_MAX_FRAME;
    size_t plain_len = JNET_LINK_MAX_FRAME;
    jnet_status status;

    cipher = (uint8_t *)malloc(cipher_len);
    plain = (uint8_t *)malloc(plain_len);
    if (cipher == NULL || plain == NULL) {
        free(cipher);
        free(plain);
        return JNET_ERR_NOMEM;
    }
    status = jnet_link_send(ep->link, data, len, cipher, &cipher_len);
    if (status == JNET_OK) {
        status = jnet_link_open(ep->peer->link, cipher, cipher_len, plain,
                                &plain_len);
    }
    if (status == JNET_OK) {
        jnet_attach_input(ep->peer->attach, plain, plain_len);
    }
    free(cipher);
    free(plain);
    return status;
}

static int on_open_esp(void *ctx, jnet_attach_stream *stream, const char *host,
                       uint16_t port, const jnet_attach_grant *grant)
{
    endpoint *ep = (endpoint *)ctx;

    ++ep->open_calls;
    if (ep->deny_next) {
        return 0;
    }
    if (grant == NULL ||
        jnet_attach_grant_verify(grant, ep->now, 60000u) != JNET_OK ||
        ep->allowed_client == NULL ||
        grant->subject_pk_len != ep->allowed_client->sig_pk_len ||
        memcmp(grant->subject_pk, ep->allowed_client->sig_pk,
               grant->subject_pk_len) != 0) {
        return 0;
    }
    if (strcmp(host, "127.0.0.1") != 0 || port != 8080u) {
        return 0;
    }
    ep->incoming = stream;
    return 1;
}

static int on_open_peer(void *ctx, jnet_attach_stream *stream,
                        const char *host, uint16_t port,
                        const jnet_attach_grant *grant)
{
    endpoint *ep = (endpoint *)ctx;

    (void)host;
    (void)port;
    (void)grant;
    ++ep->open_calls;
    ep->incoming = stream;
    return ep->deny_next ? 0 : 1;
}

static int establish(endpoint *a, endpoint *b)
{
    jnet_identity_config idcfg = jnet_identity_config_classic();
    jnet_link_config ic;
    jnet_link_config rc;
    uint8_t hello[JNET_LINK_MAX_HANDSHAKE];
    uint8_t accept[JNET_LINK_MAX_HANDSHAKE];
    uint8_t finished[JNET_LINK_MAX_HANDSHAKE];
    size_t hello_len = sizeof(hello);
    size_t accept_len = sizeof(accept);
    size_t finished_len = sizeof(finished);
    size_t none_len = 0;

    CHECK(jnet_identity_generate(&a->identity, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&b->identity, &idcfg) == JNET_OK);
    ic = jnet_link_config_classic(&a->identity, 1);
    rc = jnet_link_config_classic(&b->identity, 0);
    CHECK(jnet_link_create(&ic, &a->link) == JNET_OK);
    CHECK(jnet_link_create(&rc, &b->link) == JNET_OK);
    CHECK(jnet_link_start(a->link, hello, &hello_len) == JNET_OK);
    CHECK(jnet_link_receive(b->link, hello, hello_len, accept,
                            &accept_len) == JNET_OK);
    CHECK(jnet_link_receive(a->link, accept, accept_len, finished,
                            &finished_len) == JNET_OK);
    CHECK(jnet_link_receive(b->link, finished, finished_len, NULL,
                            &none_len) == JNET_OK);
    CHECK(jnet_link_get_state(a->link) == JNET_LINK_ESTABLISHED);
    CHECK(jnet_link_get_state(b->link) == JNET_LINK_ESTABLISHED);
    return 0;
}

static int test_peer_to_esp(endpoint *esp, endpoint *peer, endpoint *client)
{
    jnet_attach_grant grant;
    jnet_attach_stream *stream = NULL;
    uint8_t buf[64];
    size_t sent = 0;
    size_t got = 0;

    CHECK(jnet_attach_grant_sign(&grant, &client->identity, 7u, "127.0.0.1",
                                 8080u, 42u, esp->now) == JNET_OK);
    CHECK(jnet_attach_open(peer->attach, "127.0.0.1", 8080u, &grant,
                           &stream) == JNET_OK);
    CHECK(stream != NULL);
    CHECK(jnet_attach_stream_get_state(stream) == JNET_ATTACH_OPEN);
    CHECK(esp->open_calls == 1);
    CHECK(esp->incoming != NULL);
    CHECK(strcmp(jnet_attach_stream_host(esp->incoming), "127.0.0.1") == 0);
    CHECK(jnet_attach_stream_port(esp->incoming) == 8080u);

    CHECK(jnet_attach_send(stream, (const uint8_t *)"hello", 5u, &sent) ==
          JNET_OK);
    CHECK(sent == 5u);
    jnet_attach_tick(peer->attach, 1);
    CHECK(jnet_attach_recv(esp->incoming, buf, sizeof(buf), &got) == JNET_OK);
    CHECK(got == 5u && memcmp(buf, "hello", 5u) == 0);

    sent = 0;
    CHECK(jnet_attach_send(esp->incoming, (const uint8_t *)"world", 5u,
                           &sent) == JNET_OK);
    CHECK(sent == 5u);
    jnet_attach_tick(esp->attach, 1);
    got = 0;
    CHECK(jnet_attach_recv(stream, buf, sizeof(buf), &got) == JNET_OK);
    CHECK(got == 5u && memcmp(buf, "world", 5u) == 0);

    CHECK(jnet_attach_close(stream) == JNET_OK);
    jnet_attach_tick(peer->attach, 1);
    jnet_attach_stream_free(stream);
    jnet_attach_stream_free(esp->incoming);
    esp->incoming = NULL;
    return 0;
}

static int test_esp_to_peer(endpoint *esp, endpoint *peer)
{
    jnet_attach_stream *stream = NULL;
    uint8_t buf[64];
    size_t sent = 0;
    size_t got = 0;

    CHECK(jnet_attach_open(esp->attach, "192.168.1.10", 22u, NULL, &stream) ==
          JNET_OK);
    CHECK(jnet_attach_stream_get_state(stream) == JNET_ATTACH_OPEN);
    CHECK(peer->incoming != NULL);
    CHECK(strcmp(jnet_attach_stream_host(peer->incoming), "192.168.1.10") == 0);
    CHECK(jnet_attach_stream_port(peer->incoming) == 22u);

    CHECK(jnet_attach_send(stream, (const uint8_t *)"out", 3u, &sent) ==
          JNET_OK);
    jnet_attach_tick(esp->attach, 1);
    CHECK(jnet_attach_recv(peer->incoming, buf, sizeof(buf), &got) == JNET_OK);
    CHECK(got == 3u && memcmp(buf, "out", 3u) == 0);

    CHECK(jnet_attach_close(stream) == JNET_OK);
    jnet_attach_tick(esp->attach, 1);
    jnet_attach_stream_free(stream);
    jnet_attach_stream_free(peer->incoming);
    peer->incoming = NULL;
    return 0;
}

static int test_rejects(endpoint *esp, endpoint *peer, endpoint *client)
{
    jnet_identity stranger;
    jnet_identity_config idcfg = jnet_identity_config_classic();
    jnet_attach_grant grant;
    jnet_attach_stream *stream = NULL;

    /* A valid signature from a key outside the ESP allowlist is rejected. */
    CHECK(jnet_identity_generate(&stranger, &idcfg) == JNET_OK);
    CHECK(jnet_attach_grant_sign(&grant, &stranger, 7u, "127.0.0.1",
                                 8080u, 46u, esp->now) == JNET_OK);
    CHECK(jnet_attach_open(peer->attach, "127.0.0.1", 8080u, &grant,
                           &stream) == JNET_OK);
    CHECK(jnet_attach_stream_get_state(stream) == JNET_ATTACH_RESET);
    jnet_attach_stream_free(stream);
    jnet_identity_clear(&stranger);

    /* Tampered target invalidates the signature. */
    CHECK(jnet_attach_grant_sign(&grant, &client->identity, 7u, "127.0.0.1",
                                 8080u, 43u, esp->now) == JNET_OK);
    memcpy(grant.target, "127.0.0.2", 10u);
    CHECK(jnet_attach_open(peer->attach, "127.0.0.2", 8080u, &grant,
                           &stream) == JNET_OK);
    CHECK(jnet_attach_stream_get_state(stream) == JNET_ATTACH_RESET);
    jnet_attach_stream_free(stream);

    /* Expired grant is rejected by the ESP callback. */
    CHECK(jnet_attach_grant_sign(&grant, &client->identity, 7u, "127.0.0.1",
                                 8080u, 44u, esp->now - 120000u) == JNET_OK);
    CHECK(jnet_attach_open(peer->attach, "127.0.0.1", 8080u, &grant,
                           &stream) == JNET_OK);
    CHECK(jnet_attach_stream_get_state(stream) == JNET_ATTACH_RESET);
    jnet_attach_stream_free(stream);

    /* No grant when the ESP requires one. */
    CHECK(jnet_attach_open(peer->attach, "127.0.0.1", 8080u, NULL, &stream) ==
          JNET_OK);
    CHECK(jnet_attach_stream_get_state(stream) == JNET_ATTACH_RESET);
    jnet_attach_stream_free(stream);
    return 0;
}

static int test_bulk(endpoint *esp, endpoint *peer, endpoint *client)
{
    jnet_attach_grant grant;
    jnet_attach_stream *stream = NULL;
    uint8_t out[10000];
    uint8_t in[10000];
    size_t sent_total = 0;
    size_t got_total = 0;
    size_t i;

    for (i = 0; i < sizeof(out); ++i) {
        out[i] = (uint8_t)(i * 19u + 7u);
    }
    CHECK(jnet_attach_grant_sign(&grant, &client->identity, 7u, "127.0.0.1",
                                 8080u, 45u, esp->now) == JNET_OK);
    CHECK(jnet_attach_open(peer->attach, "127.0.0.1", 8080u, &grant,
                           &stream) == JNET_OK);
    CHECK(jnet_attach_stream_get_state(stream) == JNET_ATTACH_OPEN);

    for (i = 0; i < 2000 && (sent_total < sizeof(out) ||
                             got_total < sizeof(out)); ++i) {
        size_t sent = 0;
        size_t got = 0;

        if (sent_total < sizeof(out)) {
            if (jnet_attach_send(stream, out + sent_total,
                                 sizeof(out) - sent_total, &sent) == JNET_OK) {
                sent_total += sent;
            }
        }
        jnet_attach_tick(peer->attach, 1);
        jnet_attach_tick(esp->attach, 1);
        if (got_total < sizeof(out) &&
            jnet_attach_recv(esp->incoming, in + got_total,
                             sizeof(in) - got_total, &got) == JNET_OK) {
            got_total += got;
        }
        jnet_attach_tick(esp->attach, 1);
    }
    CHECK(sent_total == sizeof(out));
    CHECK(got_total == sizeof(out));
    CHECK(memcmp(out, in, sizeof(out)) == 0);

    jnet_attach_stream_free(stream);
    jnet_attach_stream_free(esp->incoming);
    esp->incoming = NULL;
    return 0;
}

int main(void)
{
    endpoint esp;
    endpoint peer;
    endpoint client;
    jnet_identity_config idcfg = jnet_identity_config_classic();
    jnet_attach_config acfg;
    int failures = 0;

    memset(&esp, 0, sizeof(esp));
    memset(&peer, 0, sizeof(peer));
    memset(&client, 0, sizeof(client));
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&client.identity, &idcfg) == JNET_OK);
    CHECK(establish(&esp, &peer) == 0);
    esp.peer = &peer;
    peer.peer = &esp;
    esp.now = 100000;
    peer.now = 100000;
    esp.allowed_client = &client.identity;

    acfg = jnet_attach_config_default();
    acfg.send = ep_send;
    acfg.ctx = &esp;
    acfg.on_open = on_open_esp;
    acfg.require_grant = 1;
    acfg.initiator = 1;
    CHECK(jnet_attach_create(&acfg, &esp.attach) == JNET_OK);

    acfg = jnet_attach_config_default();
    acfg.send = ep_send;
    acfg.ctx = &peer;
    acfg.on_open = on_open_peer;
    CHECK(jnet_attach_create(&acfg, &peer.attach) == JNET_OK);

    failures += test_peer_to_esp(&esp, &peer, &client);
    failures += test_esp_to_peer(&esp, &peer);
    failures += test_rejects(&esp, &peer, &client);
    failures += test_bulk(&esp, &peer, &client);

    jnet_attach_destroy(esp.attach);
    jnet_attach_destroy(peer.attach);
    jnet_link_destroy(esp.link);
    jnet_link_destroy(peer.link);
    jnet_identity_clear(&esp.identity);
    jnet_identity_clear(&peer.identity);
    jnet_identity_clear(&client.identity);

    if (failures != 0) {
        fprintf(stderr, "attach tests failed\n");
        return 1;
    }
    printf("attach tests passed\n");
    return 0;
}
