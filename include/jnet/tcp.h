#ifndef JNET_TCP_H
#define JNET_TCP_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/export.h"
#include "jnet/io.h"
#include "jnet/net.h"
#include "jnet/reactor.h"
#include "jnet/session.h"
#include "jnet/status.h"
#include "jnet/types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct jnet_tcp_listener jnet_tcp_listener;
typedef struct jnet_tcp_conn jnet_tcp_conn;

typedef void (*jnet_tcp_accept_cb)(void *ctx, jnet_socket accepted);
typedef void (*jnet_tcp_msg_cb)(void *ctx, const jnet_node_id *peer,
                               const uint8_t *data, size_t len);
typedef void (*jnet_tcp_state_cb)(void *ctx, const jnet_node_id *peer,
                                 int established);
typedef void (*jnet_tcp_close_cb)(void *ctx, const jnet_node_id *peer, int error);

typedef struct jnet_tcp_conn_config {
    jnet_reactor *reactor;
    /* Completion backend. Non-NULL enables submit_read/submit_write
     * completions on that backend. NULL uses a poll jnet_io owned by the
     * connection (the default completion path); set use_readiness to fall
     * back to the original readiness-reactor path. The reactor is still used
     * for the completion pump and idle timer. */
    jnet_io *io;
    /* Backend override, only meaningful when io is NULL: 0 = default
     * (completion via an owned poll io), 1 = force the legacy readiness
     * reactor, -1 = force completion. An explicitly supplied io always
     * selects completion. JNET_TCP_USE_READINESS=1 has the same effect as 1
     * for binaries that cannot be recompiled. */
    int use_readiness;
    const jnet_identity *identity;
    int initiator;
    /* Link algorithm overrides. JNET_ALG_NONE keeps the default (native
     * hybrid KEM). Both peers must be configured identically. */
    jnet_alg kem_alg;
    jnet_alg aead_alg;
    jnet_alg hash_alg;
    jnet_alg kdf_alg;
    size_t stream_capacity;
    size_t output_capacity;
    /* Explicit caps: stream/output above 1 MiB are rejected. */    jnet_time_ms idle_timeout_ms;
    /* Maximum time from conn creation to link ESTABLISHED. 0 selects the
     * default (10 s); this bounds unauthenticated half-open connections. */
    jnet_time_ms handshake_timeout_ms;
    /* Automatic link rekey cadence for the initiator; 0 disables it. */
    jnet_time_ms rekey_interval_ms;
    jnet_tcp_msg_cb on_message;
    jnet_tcp_state_cb on_state;
    jnet_tcp_close_cb on_close;
    void *ctx;
} jnet_tcp_conn_config;

typedef struct jnet_tcp_listener_config {
    jnet_reactor *reactor;
    /* Completion backend. NULL uses a poll jnet_io owned by the listener
     * (the default completion path); use_readiness restores the legacy
     * readiness-reactor path. */
    jnet_io *io;
    /* 0 = default, 1 = force readiness, -1 = force completion (io == NULL). */
    int use_readiness;
    uint16_t port;
    int backlog;
    /* 0 binds loopback (test-friendly default); 1 binds 0.0.0.0. */
    int bind_any;
    jnet_tcp_accept_cb on_accept;
    void *ctx;
} jnet_tcp_listener_config;

JNET_API jnet_status jnet_tcp_listen(jnet_reactor *reactor, uint16_t port,
                                     jnet_tcp_accept_cb cb, void *ctx,
                                     jnet_tcp_listener **out,
                                     uint16_t *bound_port);
JNET_API jnet_status jnet_tcp_listen_config(const jnet_tcp_listener_config *config,
                                            jnet_tcp_listener **out,
                                            uint16_t *bound_port);
JNET_API void jnet_tcp_listener_destroy(jnet_tcp_listener *listener);

JNET_API jnet_status jnet_tcp_conn_create(const jnet_tcp_conn_config *config,
                                          jnet_socket socket,
                                          jnet_tcp_conn **out);
JNET_API void jnet_tcp_conn_destroy(jnet_tcp_conn *conn);
JNET_API jnet_status jnet_tcp_conn_send(jnet_tcp_conn *conn,
                                        const uint8_t *data, size_t len);
JNET_API jnet_status jnet_tcp_conn_keepalive(jnet_tcp_conn *conn);
JNET_API const jnet_node_id *jnet_tcp_conn_peer_id(const jnet_tcp_conn *conn);
JNET_API uint16_t jnet_tcp_conn_epoch(const jnet_tcp_conn *conn);
JNET_API jnet_status jnet_tcp_conn_peer_key(const jnet_tcp_conn *conn,
                                            uint8_t *sig_pk, size_t *sig_len,
                                            uint8_t *pq_pk, size_t *pq_len);
/* Numeric remote IPv4/IPv6 address and port of the connected socket. */
JNET_API jnet_status jnet_tcp_conn_remote_addr(const jnet_tcp_conn *conn,
                                               char *ip, size_t ip_cap,
                                               uint16_t *port);

#ifdef __cplusplus
}
#endif

#endif /* JNET_TCP_H */
