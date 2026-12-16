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

#define RESP_MAX 4096u

static int http_request(jnet_reactor *reactor, uint16_t port,
                        const char *request, char *response, size_t cap,
                        size_t *out_len)
{
    jnet_socket sock = jnet_socket_create_tcp();
    size_t used = 0;
    size_t sent = 0;
    size_t req_len = strlen(request);
    jnet_status status;
    int i;

    if (sock == JNET_SOCKET_INVALID) {
        return 0;
    }
    if (jnet_socket_set_nonblock(sock, 1) != JNET_OK) {
        jnet_socket_close(sock);
        return 0;
    }
    status = jnet_socket_connect_start(sock, "127.0.0.1", port);
    if (status != JNET_OK && status != JNET_ERR_AGAIN) {
        jnet_socket_close(sock);
        return 0;
    }
    for (i = 0; i < 500 && status != JNET_OK; ++i) {
        (void)jnet_reactor_run_once(reactor, 1);
        status = jnet_socket_connect_finish(sock);
    }
    if (status != JNET_OK) {
        jnet_socket_close(sock);
        return 0;
    }
    while (sent < req_len) {
        size_t written = 0;

        status = jnet_socket_write(sock, request + sent, req_len - sent,
                                   &written);
        if (status == JNET_ERR_AGAIN) {
            (void)jnet_reactor_run_once(reactor, 1);
            continue;
        }
        if (status != JNET_OK || written == 0) {
            jnet_socket_close(sock);
            return 0;
        }
        sent += written;
    }
    while (used + 1u < cap) {
        size_t got = 0;

        status = jnet_socket_read(sock, response + used, cap - 1u - used, &got);
        if (status == JNET_ERR_AGAIN) {
            (void)jnet_reactor_run_once(reactor, 1);
            continue;
        }
        if (status != JNET_OK || got == 0) {
            break;
        }
        used += got;
    }
    response[used] = '\0';
    *out_len = used;
    jnet_socket_close(sock);
    return 1;
}

static int response_has(const char *response, const char *needle)
{
    return strstr(response, needle) != NULL;
}

static uint16_t pick_port(void)
{
    jnet_socket sock = jnet_socket_create_tcp();
    uint16_t port = 0;

    if (sock == JNET_SOCKET_INVALID) {
        return 0;
    }
    if (jnet_socket_bind_loopback(sock, 0, &port) != JNET_OK) {
        port = 0;
    }
    jnet_socket_close(sock);
    return port;
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity identity;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor = NULL;
    jnet_node_config ncfg;
    jnet_node *node = NULL;
    jnet_api_config acfg;
    jnet_api *api = NULL;
    uint16_t port = 0;
    char response[RESP_MAX];
    size_t len = 0;

    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&identity, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor) == JNET_OK);

    ncfg = jnet_node_config_default(&identity);
    ncfg.reactor = reactor;
    CHECK(jnet_node_create(&ncfg, &node) == JNET_OK);

    memset(&acfg, 0, sizeof(acfg));
    acfg.reactor = reactor;
    acfg.node = node;
    acfg.self = jnet_node_local_id(node);
    acfg.role = "test";
    acfg.http_host = "127.0.0.1";
    acfg.http_port = pick_port();
    acfg.token = "secret";
    CHECK(acfg.http_port != 0);
    {
        jnet_api_config no_token = acfg;
        jnet_api *rejected = NULL;

        no_token.token = NULL;
        CHECK(jnet_api_create(&no_token, &rejected, NULL) == JNET_ERR_INVALID);
        CHECK(rejected == NULL);
        no_token.token = "";
        CHECK(jnet_api_create(&no_token, &rejected, NULL) == JNET_ERR_INVALID);
        CHECK(rejected == NULL);
    }
    CHECK(jnet_api_create(&acfg, &api, &port) == JNET_OK);
    CHECK(port != 0);

    /* No token: 401. */
    CHECK(http_request(
        reactor, port,
        "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Connection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "401"));

    /* No HTML frontend: / and /ui are not served (404 with auth, 401 without). */
    CHECK(http_request(
        reactor, port,
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Connection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "401"));
    CHECK(http_request(
        reactor, port,
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "404"));
    CHECK(response_has(response, "application/json"));
    CHECK(!response_has(response, "<html"));
    CHECK(http_request(
        reactor, port,
        "GET /ui HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "404"));

    /* Valid token from a non-browser client: 200. */
    CHECK(http_request(
        reactor, port,
        "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "200"));

    /* Public origin must not get the CORS header. */
    CHECK(http_request(
        reactor, port,
        "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Origin: https://evil.example\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "200"));
    CHECK(!response_has(response, "Access-Control-Allow-Origin"));

    /* Loopback origin is allowed. */
    CHECK(http_request(
        reactor, port,
        "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Origin: http://127.0.0.1:7613\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "200"));
    CHECK(response_has(response, "Access-Control-Allow-Origin: *"));

    /* Split endpoint modules still dispatch correctly. */
    CHECK(http_request(
        reactor, port,
        "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "200"));
    CHECK(response_has(response, "\"role\":\"test\""));

    CHECK(http_request(
        reactor, port,
        "GET /v1/peers HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "200"));
    CHECK(response_has(response, "{\"peers\":["));

    CHECK(http_request(
        reactor, port,
        "GET /v1/map?limit=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "200"));
    CHECK(response_has(response, "\"map\":["));

    CHECK(http_request(
        reactor, port,
        "GET /v1/config HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "200"));
    CHECK(response_has(response, "\"transport\""));

    CHECK(http_request(
        reactor, port,
        "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "200"));
    CHECK(response_has(response, "jnet_"));

    CHECK(http_request(
        reactor, port,
        "GET /v1/unknown HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "404"));

    CHECK(http_request(
        reactor, port,
        "POST /v1/block HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 2\r\n\r\n{}",
        response, sizeof(response), &len));
    CHECK(response_has(response, "400"));

    CHECK(http_request(
        reactor, port,
        "OPTIONS /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Connection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "204"));

    /* POST from a public web origin must be rejected (CSRF hardening). */
    CHECK(http_request(
        reactor, port,
        "POST /v1/block HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Origin: https://evil.example\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 2\r\n\r\n{}",
        response, sizeof(response), &len));
    CHECK(response_has(response, "403"));

    /* Private IPv4 prefix followed by attacker-controlled suffix is not a
     * loopback/LAN origin. */
    CHECK(http_request(
        reactor, port,
        "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Origin: http://192.168.1.1.evil.example\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "200"));
    CHECK(!response_has(response, "Access-Control-Allow-Origin"));

    /* DNS-rebinding style Host header is rejected. */
    CHECK(http_request(
        reactor, port,
        "GET /v1/status HTTP/1.1\r\nHost: evil.example\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "403"));

    /* Loopback Host without port and lowercase auth scheme are accepted. */
    CHECK(http_request(
        reactor, port,
        "GET /v1/status HTTP/1.1\r\nHost: localhost\r\n"
        "authorization: bearer secret\r\nConnection: close\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "200"));

    /* POST requires a JSON content type. */
    CHECK(http_request(
        reactor, port,
        "POST /v1/block HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n"
        "Content-Length: 2\r\n\r\n{}",
        response, sizeof(response), &len));
    CHECK(response_has(response, "415"));
    CHECK(http_request(
        reactor, port,
        "POST /v1/block HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: 2\r\n\r\n{}",
        response, sizeof(response), &len));
    CHECK(response_has(response, "415"));

    /* Invalid Content-Length is rejected instead of being coerced. */
    CHECK(http_request(
        reactor, port,
        "POST /v1/block HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: nope\r\n\r\n",
        response, sizeof(response), &len));
    CHECK(response_has(response, "400"));

    jnet_api_destroy(api);
    jnet_node_destroy(node);
    jnet_reactor_destroy(reactor);
    jnet_identity_clear(&identity);
    printf("api security ok\n");
    return 0;
}
