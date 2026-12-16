#include "jnet/tcp_client.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tcp_io_internal.h"

struct jnet_tcp_client {
    jnet_tcp_client_config cfg;
    jnet_tcp_io_ctx *io_ctx;
    int owns_io;
    char host[128];
    jnet_tcp_conn *conn;
    jnet_socket connecting;
    jnet_reactor_handle connect_handle;
    jnet_reactor_handle timer;
    jnet_reactor_handle keepalive_timer;
    jnet_time_ms backoff_ms;
    int running;
};

static jnet_status client_connect(jnet_tcp_client *client);

static void client_schedule(jnet_tcp_client *client);
static void client_schedule_keepalive(jnet_tcp_client *client);
static void client_connect_event(void *ctx, jnet_reactor_handle handle, int events);
static void client_io_complete(void *object, const jnet_completion *c,
                               const jnet_tcp_io_op *op);
static void client_io_rearm(void *object, unsigned flags);

static void client_on_state(void *ctx, const jnet_node_id *peer, int established)
{
    jnet_tcp_client *client = (jnet_tcp_client *)ctx;
    if (established) {
        client->backoff_ms = client->cfg.reconnect_ms;
        client_schedule_keepalive(client);
    }
    if (client->cfg.on_state != NULL) {
        client->cfg.on_state(client->cfg.ctx, peer, established);
    }
}

static void client_on_message(void *ctx, const jnet_node_id *peer,
                              const uint8_t *data, size_t len)
{
    jnet_tcp_client *client = (jnet_tcp_client *)ctx;
    if (client->cfg.on_message != NULL) {
        client->cfg.on_message(client->cfg.ctx, peer, data, len);
    }
}

static void client_on_close(void *ctx, const jnet_node_id *peer, int error)
{
    jnet_tcp_client *client = (jnet_tcp_client *)ctx;
    client->conn = NULL;
    if (client->keepalive_timer != 0) {
        (void)jnet_reactor_cancel_timer(client->cfg.reactor,
                                        client->keepalive_timer);
        client->keepalive_timer = 0;
    }
    if (client->cfg.on_close != NULL) {
        client->cfg.on_close(client->cfg.ctx, peer, error);
    }
    if (client->running) {
        client_schedule(client);
    }
}

static jnet_status client_create_conn(jnet_tcp_client *client, jnet_socket socket_fd)
{
    jnet_tcp_conn_config cfg;
    jnet_status status;

    memset(&cfg, 0, sizeof(cfg));
    cfg.reactor = client->cfg.reactor;
    cfg.io = client->cfg.io;
    cfg.use_readiness = client->cfg.use_readiness;
    cfg.identity = client->cfg.identity;
    cfg.initiator = 1;
    cfg.kem_alg = client->cfg.kem_alg;
    cfg.aead_alg = client->cfg.aead_alg;
    cfg.hash_alg = client->cfg.hash_alg;
    cfg.kdf_alg = client->cfg.kdf_alg;
    cfg.on_message = client_on_message;
    cfg.on_state = client_on_state;
    cfg.on_close = client_on_close;
    cfg.ctx = client;
    cfg.idle_timeout_ms = client->cfg.idle_timeout_ms;
    cfg.handshake_timeout_ms = client->cfg.handshake_timeout_ms;
    cfg.rekey_interval_ms = client->cfg.rekey_interval_ms;
    status = jnet_tcp_conn_create(&cfg, socket_fd, &client->conn);
    if (status != JNET_OK) {
        jnet_socket_close(socket_fd);
    }
    return status;
}

static jnet_status client_connect(jnet_tcp_client *client)
{
    jnet_socket socket_fd;
    jnet_status status;

    socket_fd = jnet_socket_create_tcp();
    if (socket_fd == JNET_SOCKET_INVALID) {
        return JNET_ERR_IO;
    }
    if (client->io_ctx != NULL) {
        client->connecting = socket_fd;
        status = jnet_tcp_io_submit_connect(client->io_ctx, socket_fd,
                                            client->host, client->cfg.port,
                                            client);
        if (status != JNET_OK) {
            jnet_socket_close(socket_fd);
            client->connecting = JNET_SOCKET_INVALID;
            return status;
        }
        return JNET_OK;
    }
    if (jnet_socket_set_nonblock(socket_fd, 1) != JNET_OK) {
        jnet_socket_close(socket_fd);
        return JNET_ERR_IO;
    }
    status = jnet_socket_connect_start(socket_fd, client->host, client->cfg.port);
    if (status == JNET_OK) {
        return client_create_conn(client, socket_fd);
    }
    if (status == JNET_ERR_AGAIN) {
        client->connecting = socket_fd;
        status = jnet_reactor_add(client->cfg.reactor, socket_fd,
                                  JNET_REACTOR_WRITE, client_connect_event,
                                  client, &client->connect_handle);
        if (status != JNET_OK) {
            jnet_socket_close(socket_fd);
            client->connecting = JNET_SOCKET_INVALID;
            client->connect_handle = 0;
        }
        return status;
    }
    jnet_socket_close(socket_fd);
    return JNET_ERR_IO;
}

static void client_connect_event(void *ctx, jnet_reactor_handle handle, int events)
{
    jnet_tcp_client *client = (jnet_tcp_client *)ctx;
    jnet_status status;

    (void)handle;
    if (events & JNET_REACTOR_ERROR) {
        status = JNET_ERR_IO;
    } else {
        status = jnet_socket_connect_finish(client->connecting);
    }
    if (status == JNET_ERR_AGAIN) {
        return;
    }
    (void)jnet_reactor_remove(client->cfg.reactor, client->connect_handle);
    client->connect_handle = 0;
    if (status == JNET_OK) {
        jnet_socket socket_fd = client->connecting;
        client->connecting = JNET_SOCKET_INVALID;
        if (client_create_conn(client, socket_fd) != JNET_OK) {
            client_schedule(client);
        }
    } else {
        jnet_socket_close(client->connecting);
        client->connecting = JNET_SOCKET_INVALID;
        client_schedule(client);
    }
}

static void client_io_complete(void *object, const jnet_completion *c,
                               const jnet_tcp_io_op *op)
{
    jnet_tcp_client *client = (jnet_tcp_client *)object;
    jnet_socket socket_fd;

    (void)op;
    if (c->op != JNET_COMPLETION_CONNECT) {
        return;
    }
    socket_fd = client->connecting;
    client->connecting = JNET_SOCKET_INVALID;
    if (c->status == JNET_OK && socket_fd != JNET_SOCKET_INVALID) {
        /* submit_connect needs a blocking socket on the poll backend, but
         * submit_read/write must not block once the link is up. */
        (void)jnet_socket_set_nonblock(socket_fd, 1);
        if (client_create_conn(client, socket_fd) != JNET_OK) {
            client_schedule(client);
        }
    } else {
        if (socket_fd != JNET_SOCKET_INVALID) {
            jnet_socket_close(socket_fd);
        }
        client_schedule(client);
    }
}

static void client_io_rearm(void *object, unsigned flags)
{
    jnet_tcp_client *client = (jnet_tcp_client *)object;

    if (flags & JNET_TCP_IO_REARM_CONNECT) {
        if (client_connect(client) != JNET_OK) {
            client_schedule(client);
        }
    }
}

static void client_on_timer(void *ctx, jnet_reactor_handle handle)
{
    jnet_tcp_client *client = (jnet_tcp_client *)ctx;
    (void)handle;
    client->timer = 0;
    if (!client->running) {
        return;
    }
    if (client_connect(client) != JNET_OK) {
        client_schedule(client);
    }
}

static void client_schedule(jnet_tcp_client *client)
{
    jnet_time_ms delay;

    if (client->timer != 0 || !client->running) {
        return;
    }
    delay = client->backoff_ms != 0 ? client->backoff_ms : client->cfg.reconnect_ms;
    {
        uint32_t jitter = 0;
        if (jnet_crypto_random((uint8_t *)&jitter, sizeof(jitter)) == JNET_OK &&
            delay > 0) {
            delay += jitter % (delay / 4 + 1);
        }
    }
    if (jnet_reactor_add_timer(client->cfg.reactor, delay,
                               client_on_timer, client, &client->timer) != JNET_OK) {
        client->timer = 0;
        return;
    }
    if (client->backoff_ms < client->cfg.reconnect_max_ms) {
        client->backoff_ms *= 2;
        if (client->backoff_ms > client->cfg.reconnect_max_ms) {
            client->backoff_ms = client->cfg.reconnect_max_ms;
        }
    }
}

static void client_keepalive_timer(void *ctx, jnet_reactor_handle handle)
{
    jnet_tcp_client *client = (jnet_tcp_client *)ctx;
    (void)handle;
    client->keepalive_timer = 0;
    if (!client->running || client->conn == NULL) {
        return;
    }
    (void)jnet_tcp_conn_keepalive(client->conn);
    client_schedule_keepalive(client);
}

static void client_schedule_keepalive(jnet_tcp_client *client)
{
    if (client->keepalive_timer != 0 || !client->running ||
        client->conn == NULL || client->cfg.keepalive_ms == 0) {
        return;
    }
    if (jnet_reactor_add_timer(client->cfg.reactor, client->cfg.keepalive_ms,
                               client_keepalive_timer, client,
                               &client->keepalive_timer) != JNET_OK) {
        client->keepalive_timer = 0;
    }
}

jnet_status jnet_tcp_client_start(const jnet_tcp_client_config *config,
                                  jnet_tcp_client **out)
{
    jnet_tcp_client *client;
    size_t host_len;
    jnet_status status;

    if (config == NULL || out == NULL || config->reactor == NULL ||
        config->identity == NULL || config->host == NULL || config->port == 0) {
        return JNET_ERR_INVALID;
    }
    host_len = strlen(config->host);
    if (host_len >= sizeof(((jnet_tcp_client *)0)->host)) {
        return JNET_ERR_LIMIT;
    }
    client = (jnet_tcp_client *)calloc(1, sizeof(*client));
    if (client == NULL) {
        return JNET_ERR_NOMEM;
    }
    client->cfg = *config;
    memcpy(client->host, config->host, host_len + 1);
    client->cfg.host = client->host;
    if (client->cfg.reconnect_ms == 0) {
        client->cfg.reconnect_ms = 1000;
    }
    if (client->cfg.reconnect_max_ms == 0) {
        client->cfg.reconnect_max_ms = 30000;
    }
    if (client->cfg.reconnect_max_ms < client->cfg.reconnect_ms) {
        client->cfg.reconnect_max_ms = client->cfg.reconnect_ms;
    }
    client->backoff_ms = client->cfg.reconnect_ms;
    client->connecting = JNET_SOCKET_INVALID;
    client->running = 1;
    {
        int completion = 0;
        status = jnet_tcp_io_acquire(client->cfg.use_readiness,
                                     client->cfg.io, &completion,
                                     &client->owns_io, &client->cfg.io);
        if (status != JNET_OK) {
            free(client);
            return status;
        }
        if (completion) {
            status = jnet_tcp_io_ctx_create(client->cfg.reactor,
                                            client->cfg.io, client,
                                            client_io_complete,
                                            client_io_rearm,
                                            &client->io_ctx);
            if (status != JNET_OK) {
                if (client->owns_io) {
                    jnet_tcp_io_release(client->cfg.io);
                }
                free(client);
                return status;
            }
        }
    }
    if (client_connect(client) != JNET_OK) {
        client_schedule(client);
    }
    *out = client;
    return JNET_OK;
}

void jnet_tcp_client_destroy(jnet_tcp_client *client)
{
    if (client == NULL) {
        return;
    }
    client->running = 0;
    if (client->connect_handle != 0) {
        (void)jnet_reactor_remove(client->cfg.reactor, client->connect_handle);
        client->connect_handle = 0;
    }
    if (client->connecting != JNET_SOCKET_INVALID) {
        jnet_socket_close(client->connecting);
        client->connecting = JNET_SOCKET_INVALID;
    }
    if (client->timer != 0) {
        (void)jnet_reactor_cancel_timer(client->cfg.reactor, client->timer);
        client->timer = 0;
    }
    if (client->keepalive_timer != 0) {
        (void)jnet_reactor_cancel_timer(client->cfg.reactor,
                                        client->keepalive_timer);
        client->keepalive_timer = 0;
    }
    if (client->conn != NULL) {
        jnet_tcp_conn_destroy(client->conn);
        client->conn = NULL;
    }
    jnet_tcp_io_ctx_destroy(client->io_ctx);
    if (client->owns_io) {
        jnet_tcp_io_release(client->cfg.io);
    }
    free(client);
}

jnet_status jnet_tcp_client_send(jnet_tcp_client *client,
                                 const uint8_t *data, size_t len)
{
    if (client == NULL || client->conn == NULL) {
        return JNET_ERR_AGAIN;
    }
    return jnet_tcp_conn_send(client->conn, data, len);
}

uint16_t jnet_tcp_client_epoch(const jnet_tcp_client *client)
{
    return client != NULL ? jnet_tcp_conn_epoch(client->conn) : 0;
}

const jnet_node_id *jnet_tcp_client_peer_id(const jnet_tcp_client *client)
{
    if (client == NULL || client->conn == NULL) {
        return NULL;
    }
    return jnet_tcp_conn_peer_id(client->conn);
}

jnet_status jnet_tcp_client_peer_key(const jnet_tcp_client *client,
                                     uint8_t *sig_pk, size_t *sig_len,
                                     uint8_t *pq_pk, size_t *pq_len)
{
    if (client == NULL) {
        return JNET_ERR_INVALID;
    }
    return jnet_tcp_conn_peer_key(client->conn, sig_pk, sig_len, pq_pk,
                                  pq_len);
}

jnet_status jnet_tcp_client_remote_addr(const jnet_tcp_client *client,
                                        char *ip, size_t ip_cap,
                                        uint16_t *port)
{
    if (client == NULL || ip == NULL || ip_cap == 0 || port == NULL) {
        return JNET_ERR_INVALID;
    }
    if (client->conn != NULL) {
        jnet_status status = jnet_tcp_conn_remote_addr(client->conn, ip,
                                                       ip_cap, port);

        if (status == JNET_OK) {
            return status;
        }
    }
    if (client->host[0] == '\0' || client->cfg.port == 0) {
        return JNET_ERR_NOT_FOUND;
    }
    snprintf(ip, ip_cap, "%s", client->host);
    *port = client->cfg.port;
    return JNET_OK;
}
