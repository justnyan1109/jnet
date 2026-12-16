#ifndef JNET_TCP_CLIENT_H
#define JNET_TCP_CLIENT_H

#include "jnet/export.h"
#include "jnet/reactor.h"
#include "jnet/status.h"
#include "jnet/tcp.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct jnet_tcp_client jnet_tcp_client;

typedef struct jnet_tcp_client_config {
    jnet_reactor *reactor;
    /* Completion backend. NULL uses a poll jnet_io owned by the client
     * (the default completion path); use_readiness restores the legacy
     * readiness-reactor connect path. */
    jnet_io *io;
    /* 0 = default, 1 = force readiness, -1 = force completion (io == NULL). */
    int use_readiness;
    const jnet_identity *identity;
    /* Link algorithm overrides; JNET_ALG_NONE keeps the defaults. */
    jnet_alg kem_alg;
    jnet_alg aead_alg;
    jnet_alg hash_alg;
    jnet_alg kdf_alg;
    const char *host;
    uint16_t port;
    jnet_time_ms reconnect_ms;
    jnet_time_ms reconnect_max_ms;
    jnet_time_ms keepalive_ms;
    jnet_time_ms idle_timeout_ms;
    jnet_time_ms handshake_timeout_ms;
    jnet_time_ms rekey_interval_ms;
    jnet_tcp_msg_cb on_message;
    jnet_tcp_state_cb on_state;
    /* Optional: an established conn closed. The client keeps reconnecting. */
    jnet_tcp_close_cb on_close;
    void *ctx;
} jnet_tcp_client_config;

JNET_API jnet_status jnet_tcp_client_start(const jnet_tcp_client_config *config,
                                           jnet_tcp_client **out);
JNET_API void jnet_tcp_client_destroy(jnet_tcp_client *client);
JNET_API jnet_status jnet_tcp_client_send(jnet_tcp_client *client,
                                          const uint8_t *data, size_t len);
JNET_API uint16_t jnet_tcp_client_epoch(const jnet_tcp_client *client);
JNET_API const jnet_node_id *jnet_tcp_client_peer_id(
    const jnet_tcp_client *client);
JNET_API jnet_status jnet_tcp_client_peer_key(const jnet_tcp_client *client,
                                              uint8_t *sig_pk, size_t *sig_len,
                                              uint8_t *pq_pk, size_t *pq_len);
/* Numeric remote address of the active connection, or the configured host
 * and port while reconnecting. */
JNET_API jnet_status jnet_tcp_client_remote_addr(const jnet_tcp_client *client,
                                                 char *ip, size_t ip_cap,
                                                 uint16_t *port);

#ifdef __cplusplus
}
#endif

#endif /* JNET_TCP_CLIENT_H */
