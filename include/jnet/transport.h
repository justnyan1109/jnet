#ifndef JNET_TRANSPORT_H
#define JNET_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/crypto.h"
#include "jnet/export.h"
#include "jnet/identity_file.h"
#include "jnet/io.h"
#include "jnet/reactor.h"
#include "jnet/status.h"
#include "jnet/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JNET_TRANSPORT_ABI_VERSION 6u

typedef struct jnet_transport_conn jnet_transport_conn;
typedef struct jnet_transport_listener jnet_transport_listener;
typedef struct jnet_transport_ops jnet_transport_ops;

typedef enum jnet_transport_kind {
    JNET_TRANSPORT_TCP = 0,
    JNET_TRANSPORT_UDP,
    JNET_TRANSPORT_QUIC,
    JNET_TRANSPORT_TLS
} jnet_transport_kind;

typedef void (*jnet_transport_msg_cb)(void *ctx, const jnet_node_id *peer,
                                      const uint8_t *data, size_t len);
typedef void (*jnet_transport_state_cb)(void *ctx, const jnet_node_id *peer,
                                        int established);
typedef void (*jnet_transport_close_cb)(void *ctx, const jnet_node_id *peer,
                                        int error);
/* Return the context to pass to this connection's message/state/close
 * callbacks, or NULL to reject and destroy the connection. */
typedef void *(*jnet_transport_accept_cb)(void *ctx,
                                          jnet_transport_conn *conn);

typedef struct jnet_transport_stats {
    uint64_t datagrams_sent;
    uint64_t datagrams_received;
    uint64_t bytes_sent;
    uint64_t bytes_received;
    uint64_t retransmits;
    uint64_t duplicates;
    uint64_t dropped;
} jnet_transport_stats;

typedef struct jnet_transport_conn_config {
    jnet_reactor *reactor;
    jnet_io *io;
    int use_readiness;
    const jnet_identity *identity;
    int initiator;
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
    jnet_transport_msg_cb on_message;
    jnet_transport_state_cb on_state;
    jnet_transport_close_cb on_close;
    void *ctx;
} jnet_transport_conn_config;

typedef struct jnet_transport_listen_config {
    jnet_reactor *reactor;
    jnet_io *io;
    int use_readiness;
    const jnet_identity *identity;
    jnet_alg kem_alg;
    jnet_alg aead_alg;
    jnet_alg hash_alg;
    jnet_alg kdf_alg;
    uint16_t port;
    int backlog;
    int bind_any;
    jnet_time_ms idle_timeout_ms;
    jnet_time_ms handshake_timeout_ms;
    jnet_time_ms rekey_interval_ms;
    jnet_transport_accept_cb on_accept;
    jnet_transport_msg_cb on_message;
    jnet_transport_state_cb on_state;
    jnet_transport_close_cb on_close;
    void *ctx;
} jnet_transport_listen_config;

struct jnet_transport_ops {
    const char *name;
    uint32_t abi_version;
    jnet_transport_kind kind;

    jnet_status (*listen)(const jnet_transport_listen_config *config,
                          jnet_transport_listener **out,
                          uint16_t *bound_port);
    void (*listener_destroy)(jnet_transport_listener *listener);
    /* Optional: discover the listener's external address through STUN. */
    jnet_status (*listener_stun)(jnet_transport_listener *listener,
                                 const char *server, uint16_t port,
                                 jnet_time_ms timeout_ms, char *ip,
                                 size_t ip_cap, uint16_t *mapped_port);
    /* Optional: connect using the listener's existing socket/mapping. */
    jnet_status (*listener_connect)(jnet_transport_listener *listener,
                                    const jnet_transport_conn_config *config,
                                    jnet_transport_conn **out);
    /* Optional: send a NAT-opening probe from the listener socket. */
    jnet_status (*listener_punch)(jnet_transport_listener *listener,
                                  const char *ip, uint16_t port);
    jnet_status (*connect)(const jnet_transport_conn_config *config,
                           jnet_transport_conn **out);
    void (*conn_destroy)(jnet_transport_conn *conn);
    jnet_status (*conn_send)(jnet_transport_conn *conn,
                             const uint8_t *data, size_t len);
    jnet_status (*conn_keepalive)(jnet_transport_conn *conn);
    const jnet_node_id *(*conn_peer_id)(const jnet_transport_conn *conn);
    uint16_t (*conn_epoch)(const jnet_transport_conn *conn);
    jnet_status (*conn_peer_key)(const jnet_transport_conn *conn,
                                 uint8_t *sig_pk, size_t *sig_len,
                                 uint8_t *pq_pk, size_t *pq_len);
    void (*conn_stats)(const jnet_transport_conn *conn,
                       jnet_transport_stats *out);
    /* 1 when the handle stays alive and reconnects after a close. */
    int (*conn_reconnecting)(const jnet_transport_conn *conn);
    /* Optional: numeric remote IP and port of the current connection. */
    jnet_status (*conn_remote_addr)(const jnet_transport_conn *conn,
                                    char *ip, size_t ip_cap, uint16_t *port);
};

JNET_API const jnet_transport_ops *jnet_transport_tcp(void);
/* Reliable ordered message transport over UDP with fragmentation. */
JNET_API const jnet_transport_ops *jnet_transport_udp(void);
/* QUIC transport when jnet was built with ngtcp2; NULL otherwise. */
JNET_API const jnet_transport_ops *jnet_transport_quic(void);
/* 1 when this build includes the built-in QUIC provider. */
JNET_API int jnet_transport_has_quic(void);
/* TLS 1.3 outer transport carrying jnet link frames (OpenSSL); NULL when
 * the provider is not built.  Configure with JNET_TLS_SNI, JNET_TLS_ALPN,
 * JNET_TLS_CERT, JNET_TLS_KEY and JNET_TLS_FALLBACK environment variables. */
JNET_API const jnet_transport_ops *jnet_transport_tls(void);
/* 1 when this build includes the built-in TLS outer transport. */
JNET_API int jnet_transport_has_tls(void);
JNET_API const jnet_transport_ops *jnet_transport_default(void);
JNET_API const jnet_transport_ops *
jnet_transport_ops_for(jnet_transport_kind kind);

/* Optional external providers (for example QUIC). Register during startup,
 * before nodes are created. TCP/UDP built-ins cannot be replaced. */
JNET_API jnet_status jnet_transport_register(const jnet_transport_ops *ops);
JNET_API jnet_status jnet_transport_unregister(const jnet_transport_ops *ops);

JNET_API jnet_status jnet_transport_listen(const jnet_transport_ops *ops,
                                           const jnet_transport_listen_config *config,
                                           jnet_transport_listener **out,
                                           uint16_t *bound_port);
JNET_API void jnet_transport_listener_destroy(jnet_transport_listener *listener);
JNET_API jnet_status jnet_transport_listener_stun(
    jnet_transport_listener *listener, const char *server, uint16_t port,
    jnet_time_ms timeout_ms, char *ip, size_t ip_cap, uint16_t *mapped_port);
JNET_API jnet_status jnet_transport_listener_connect(
    jnet_transport_listener *listener,
    const jnet_transport_conn_config *config, jnet_transport_conn **out);
JNET_API jnet_status jnet_transport_listener_punch(
    jnet_transport_listener *listener, const char *ip, uint16_t port);
JNET_API jnet_status jnet_transport_connect(const jnet_transport_ops *ops,
                                            const jnet_transport_conn_config *config,
                                            jnet_transport_conn **out);
JNET_API void jnet_transport_conn_destroy(jnet_transport_conn *conn);
JNET_API jnet_status jnet_transport_send(jnet_transport_conn *conn,
                                         const uint8_t *data, size_t len);
JNET_API jnet_status jnet_transport_keepalive(jnet_transport_conn *conn);
JNET_API const jnet_node_id *
jnet_transport_peer_id(const jnet_transport_conn *conn);
JNET_API uint16_t jnet_transport_epoch(const jnet_transport_conn *conn);
JNET_API jnet_status jnet_transport_peer_key(const jnet_transport_conn *conn,
                                             uint8_t *sig_pk, size_t *sig_len,
                                             uint8_t *pq_pk, size_t *pq_len);
JNET_API void jnet_transport_get_stats(const jnet_transport_conn *conn,
                                       jnet_transport_stats *out);
JNET_API int jnet_transport_is_reconnecting(const jnet_transport_conn *conn);
JNET_API jnet_status jnet_transport_remote_addr(const jnet_transport_conn *conn,
                                                char *ip, size_t ip_cap,
                                                uint16_t *port);

#ifdef __cplusplus
}
#endif

#endif /* JNET_TRANSPORT_H */
