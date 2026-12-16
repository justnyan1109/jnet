/*
 * QUIC transport provider built on ngtcp2 and the OpenSSL QUIC TLS backend.
 *
 * jnet's transport contract is message oriented: the node hands complete link
 * frames to conn_send() and expects complete frames back through on_message().
 * QUIC is stream oriented, so this adapter carries one bidirectional stream
 * per connection with a 4-byte big-endian length prefix per message.  QUIC
 * supplies TLS 1.3, loss recovery, congestion control and ordering; the jnet
 * link handshake still authenticates the peers end to end on top.
 *
 * The provider is compiled only when ngtcp2 and ngtcp2_crypto_ossl are
 * available.  It is not a hard dependency of the default build.
 */

#include "jnet/link.h"
#include "jnet/net.h"
#include "jnet/reactor.h"
#include "jnet/stun.h"
#include "jnet/transport.h"

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <time.h>
#endif

#include "transport_internal.h"

#define QUIC_ALPN "\x05jnet1"
#define QUIC_ALPN_LEN 6u
#define QUIC_MAX_DATAGRAM 1500u
#define QUIC_MAX_RX 4194304u
#define QUIC_MAX_TX 4194304u
#define QUIC_DEFAULT_IDLE_MS 30000u
#define QUIC_DEFAULT_HANDSHAKE_MS 10000u
#define QUIC_DEFAULT_RECONNECT_MS 1000u
#define QUIC_MAX_RECONNECT_MS 30000u
#define QUIC_CID_LEN 16u

static const uint8_t quic_punch_magic[8] = {
    'J', 'P', 'U', 'N', 'C', 'H', '0', '1'
};

typedef struct quic_listener quic_listener;
typedef struct quic_conn quic_conn;

typedef struct quic_txchunk {
    struct quic_txchunk *next;
    uint64_t off;
    size_t len;
    size_t sent;
    uint8_t *data;
} quic_txchunk;

struct quic_conn {
    jnet_transport_conn *pub;
    quic_listener *listener;
    quic_conn *next;

    jnet_socket sock;
    jnet_reactor_handle read_handle;
    jnet_reactor_handle timer;

    jnet_transport_conn_config cfg;
    jnet_link *link;

    int outbound;
    int established;
    int handshake_done;
    int state_pending;
    int flush_pending;
    int in_callback;
    int closed;
    int failed;

    ngtcp2_pkt_hd server_hd;

    SSL_CTX *own_ssl_ctx;
    SSL *ssl;
    ngtcp2_conn *conn;
    ngtcp2_crypto_ossl_ctx *ossl_ctx;
    ngtcp2_crypto_conn_ref conn_ref;
    ngtcp2_path_storage path;
    struct sockaddr_storage local_addr;
    socklen_t local_len;
    struct sockaddr_storage remote_addr;
    socklen_t remote_len;

    char host[256];
    uint16_t port;

    int64_t stream_id;
    quic_txchunk *txq_head;
    quic_txchunk *txq_tail;
    quic_txchunk *txq_send;
    uint64_t tx_off_next;
    uint64_t tx_acked;
    size_t tx_bytes;

    uint8_t *rxbuf;
    size_t rxlen;
    size_t rxcap;

    jnet_time_ms handshake_deadline;
    jnet_time_ms retry_at;
    jnet_time_ms last_rx_ms;
    jnet_time_ms last_rekey_ms;
    unsigned reconnect_delay_ms;

    jnet_transport_stats stats;
};

struct quic_listener {
    jnet_transport_listener *pub;
    jnet_transport_listen_config cfg;
    jnet_socket sock;
    jnet_reactor_handle handle;
    quic_conn *conns;
    SSL_CTX *ssl_ctx;
    struct sockaddr_storage local_addr;
    socklen_t local_len;
    int stun_active;
    uint8_t stun_tid[JNET_STUN_TRANSACTION_SIZE];
    jnet_status stun_status;
    char stun_ip[64];
    uint16_t stun_port;
};

static int quic_crypto_ready;

static jnet_time_ms quic_now_ms(void)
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

static ngtcp2_tstamp quic_now_ts(void)
{
#ifdef _WIN32
    return (ngtcp2_tstamp)GetTickCount64() * 1000000ull;
#else
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (ngtcp2_tstamp)ts.tv_sec * 1000000000ull +
           (ngtcp2_tstamp)ts.tv_nsec;
#endif
}

static jnet_reactor *quic_reactor(quic_conn *conn)
{
    return conn->listener != NULL ? conn->listener->cfg.reactor
                                  : conn->cfg.reactor;
}

static jnet_socket quic_socket(const quic_conn *conn)
{
    return conn->listener != NULL ? conn->listener->sock : conn->sock;
}

static void quic_wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t quic_rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static int quic_sockaddr_from_ip(const char *ip, uint16_t port,
                                 struct sockaddr_storage *out,
                                 socklen_t *out_len)
{
    memset(out, 0, sizeof(*out));
    if (strchr(ip, ':') != NULL) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)out;

        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        if (inet_pton(AF_INET6, ip, &sin6->sin6_addr) != 1) {
            return -1;
        }
        *out_len = (socklen_t)sizeof(*sin6);
        return 0;
    }
    {
        struct sockaddr_in *sin = (struct sockaddr_in *)out;

        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        if (inet_pton(AF_INET, ip, &sin->sin_addr) != 1) {
            return -1;
        }
        *out_len = (socklen_t)sizeof(*sin);
    }
    return 0;
}

static int quic_resolve(const char *host, uint16_t port,
                        struct sockaddr_storage *out, socklen_t *out_len)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    char service[16];
    int rc;

    if (quic_sockaddr_from_ip(host, port, out, out_len) == 0) {
        return 0;
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    snprintf(service, sizeof(service), "%u", (unsigned)port);
    rc = getaddrinfo(host, service, &hints, &res);
    if (rc != 0 || res == NULL) {
        return -1;
    }
    if (res->ai_addrlen > sizeof(*out)) {
        freeaddrinfo(res);
        return -1;
    }
    memcpy(out, res->ai_addr, res->ai_addrlen);
    *out_len = (socklen_t)res->ai_addrlen;
    freeaddrinfo(res);
    return 0;
}

static int quic_get_sockname(jnet_socket sock, struct sockaddr_storage *addr,
                             socklen_t *len)
{
#ifdef _WIN32
    int win_len = (int)*len;
    int rc = getsockname((SOCKET)sock, (struct sockaddr *)addr, &win_len);

    *len = (socklen_t)win_len;
    return rc;
#else
    return getsockname((int)sock, (struct sockaddr *)addr, len);
#endif
}

static int quic_addr_equal(const struct sockaddr_storage *a, socklen_t alen,
                           const struct sockaddr_storage *b, socklen_t blen)
{
    (void)alen;
    (void)blen;
    if (a->ss_family != b->ss_family) {
        return 0;
    }
    if (a->ss_family == AF_INET) {
        const struct sockaddr_in *x = (const struct sockaddr_in *)a;
        const struct sockaddr_in *y = (const struct sockaddr_in *)b;

        return x->sin_port == y->sin_port &&
               memcmp(&x->sin_addr, &y->sin_addr, sizeof(x->sin_addr)) == 0;
    }
    if (a->ss_family == AF_INET6) {
        const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)b;

        return x->sin6_port == y->sin6_port &&
               memcmp(&x->sin6_addr, &y->sin6_addr, sizeof(x->sin6_addr)) == 0;
    }
    return 0;
}

static int quic_alpn_select(SSL *ssl, const unsigned char **out,
                            unsigned char *outlen, const unsigned char *in,
                            unsigned int inlen, void *arg)
{
    static const unsigned char proto[] = QUIC_ALPN;
    unsigned char *selected = NULL;

    (void)ssl;
    (void)arg;
    if (SSL_select_next_proto(&selected, outlen, proto, sizeof(proto) - 1u,
                              in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        *out = selected;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

static int quic_make_cert(SSL_CTX *ctx)
{
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    X509_NAME *name = NULL;
    int ok = 0;

    pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    cert = X509_new();
    if (pkey == NULL || cert == NULL) {
        goto done;
    }
    if (X509_set_version(cert, 2) != 1 ||
        ASN1_INTEGER_set(X509_get_serialNumber(cert),
                         (long)(quic_now_ms() & 0x7fffffff)) != 1 ||
        X509_gmtime_adj(X509_getm_notBefore(cert), 0) == NULL ||
        X509_gmtime_adj(X509_getm_notAfter(cert), 31536000L) == NULL ||
        X509_set_pubkey(cert, pkey) != 1) {
        goto done;
    }
    name = X509_NAME_new();
    if (name == NULL ||
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   (const unsigned char *)"jnet", -1, -1, 0) !=
            1 ||
        X509_set_subject_name(cert, name) != 1 ||
        X509_set_issuer_name(cert, name) != 1 ||
        X509_sign(cert, pkey, EVP_sha256()) <= 0 ||
        SSL_CTX_use_certificate(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(ctx, pkey) != 1) {
        goto done;
    }
    ok = 1;

done:
    X509_NAME_free(name);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    return ok ? 0 : -1;
}

static SSL_CTX *quic_ssl_ctx_new(int server)
{
    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());

    if (ctx == NULL) {
        return NULL;
    }
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_alpn_protos(ctx, (const unsigned char *)QUIC_ALPN,
                                QUIC_ALPN_LEN) != 0) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (server) {
        SSL_CTX_set_alpn_select_cb(ctx, quic_alpn_select, NULL);
        if (quic_make_cert(ctx) != 0) {
            SSL_CTX_free(ctx);
            return NULL;
        }
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    }
    return ctx;
}

static int quic_crypto_init(void)
{
    if (quic_crypto_ready) {
        return 0;
    }
    if (ngtcp2_crypto_ossl_init() != 0) {
        return -1;
    }
    quic_crypto_ready = 1;
    return 0;
}

static ngtcp2_conn *quic_get_conn_cb(ngtcp2_crypto_conn_ref *ref)
{
    quic_conn *conn = (quic_conn *)ref->user_data;

    return conn != NULL ? conn->conn : NULL;
}

static void quic_rand_cb(uint8_t *dest, size_t destlen,
                         const ngtcp2_rand_ctx *rand_ctx)
{
    (void)rand_ctx;
    if (jnet_crypto_random(dest, destlen) != JNET_OK) {
        memset(dest, 0, destlen);
    }
}

static int quic_new_cid_cb(ngtcp2_conn *conn, ngtcp2_cid *cid, uint8_t *token,
                           size_t cidlen, void *user_data)
{
    (void)conn;
    (void)user_data;
    if (cidlen > sizeof(cid->data)) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    cid->datalen = cidlen;
    if (jnet_crypto_random(cid->data, cidlen) != JNET_OK ||
        jnet_crypto_random(token, NGTCP2_STATELESS_RESET_TOKENLEN) != JNET_OK) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static int quic_handshake_completed_cb(ngtcp2_conn *conn, void *user_data)
{
    quic_conn *qc = (quic_conn *)user_data;

    (void)conn;
    qc->handshake_done = 1;
    qc->flush_pending = 1;
    qc->reconnect_delay_ms = 0;
    return 0;
}

static int quic_stream_open_cb(ngtcp2_conn *conn, int64_t stream_id,
                               void *user_data)
{
    quic_conn *qc = (quic_conn *)user_data;

    (void)conn;
    if (qc->stream_id < 0 && (stream_id & 0x3) == 0) {
        qc->stream_id = stream_id;
    }
    return 0;
}

static int quic_stream_close_cb(ngtcp2_conn *conn, uint32_t flags,
                                int64_t stream_id, uint64_t app_error_code,
                                void *user_data, void *stream_user_data)
{
    quic_conn *qc = (quic_conn *)user_data;

    (void)conn;
    (void)flags;
    (void)app_error_code;
    (void)stream_user_data;
    if (qc->stream_id == stream_id) {
        qc->stream_id = -1;
        qc->flush_pending = 1;
    }
    return 0;
}

static int quic_acked_cb(ngtcp2_conn *conn, int64_t stream_id, uint64_t offset,
                         uint64_t datalen, void *user_data,
                         void *stream_user_data)
{
    quic_conn *qc = (quic_conn *)user_data;
    uint64_t acked = offset + datalen;

    (void)conn;
    (void)stream_id;
    (void)stream_user_data;
    if (acked > qc->tx_acked) {
        qc->tx_acked = acked;
    }
    while (qc->txq_head != NULL &&
           qc->txq_head->off + qc->txq_head->len <= qc->tx_acked) {
        quic_txchunk *chunk = qc->txq_head;

        qc->txq_head = chunk->next;
        if (qc->txq_tail == chunk) {
            qc->txq_tail = NULL;
        }
        if (qc->txq_send == chunk) {
            qc->txq_send = qc->txq_head;
        }
        if (qc->tx_bytes >= chunk->len) {
            qc->tx_bytes -= chunk->len;
        }
        free(chunk->data);
        free(chunk);
    }
    return 0;
}

static void quic_deliver(quic_conn *conn, const uint8_t *data, size_t len);

static int quic_recv_stream_cb(ngtcp2_conn *conn, uint32_t flags,
                               int64_t stream_id, uint64_t offset,
                               const uint8_t *data, size_t datalen,
                               void *user_data, void *stream_user_data)
{
    quic_conn *qc = (quic_conn *)user_data;
    size_t need;

    (void)conn;
    (void)offset;
    (void)stream_user_data;
    qc->in_callback = 1;
    if ((flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0) {
        qc->flush_pending = 1;
    }
    if (datalen == 0) {
        qc->in_callback = 0;
        return 0;
    }
    if (qc->stream_id < 0 && (stream_id & 0x3) == 0) {
        qc->stream_id = stream_id;
    }
    if (datalen > QUIC_MAX_RX || qc->rxlen > QUIC_MAX_RX - datalen) {
        qc->in_callback = 0;
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    need = qc->rxlen + datalen;
    if (need > qc->rxcap) {
        size_t cap = qc->rxcap != 0 ? qc->rxcap : 4096u;
        uint8_t *buf;

        while (cap < need && cap < QUIC_MAX_RX) {
            cap *= 2u;
        }
        if (cap > QUIC_MAX_RX) {
            cap = QUIC_MAX_RX;
        }
        buf = (uint8_t *)realloc(qc->rxbuf, cap);
        if (buf == NULL) {
            qc->in_callback = 0;
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        qc->rxbuf = buf;
        qc->rxcap = cap;
    }
    memcpy(qc->rxbuf + qc->rxlen, data, datalen);
    qc->rxlen = need;
    while (qc->rxlen >= 4u) {
        uint32_t frame_len = quic_rd32(qc->rxbuf);

        if (frame_len > JNET_LINK_MAX_FRAME) {
            qc->in_callback = 0;
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        if (qc->rxlen < 4u + (size_t)frame_len) {
            break;
        }
        quic_deliver(qc, qc->rxbuf + 4u, frame_len);
        memmove(qc->rxbuf, qc->rxbuf + 4u + frame_len,
                qc->rxlen - 4u - frame_len);
        qc->rxlen -= 4u + frame_len;
        if (qc->failed) {
            qc->in_callback = 0;
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    qc->in_callback = 0;
    return 0;
}

static ngtcp2_callbacks quic_callbacks(void)
{
    ngtcp2_callbacks cb;

    memset(&cb, 0, sizeof(cb));
    cb.client_initial = ngtcp2_crypto_client_initial_cb;
    cb.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
    cb.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    cb.encrypt = ngtcp2_crypto_encrypt_cb;
    cb.decrypt = ngtcp2_crypto_decrypt_cb;
    cb.hp_mask = ngtcp2_crypto_hp_mask_cb;
    cb.update_key = ngtcp2_crypto_update_key_cb;
    cb.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cb.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cb.get_new_connection_id = quic_new_cid_cb;
    cb.rand = quic_rand_cb;
    cb.recv_retry = ngtcp2_crypto_recv_retry_cb;
    cb.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
    cb.handshake_completed = quic_handshake_completed_cb;
    cb.stream_open = quic_stream_open_cb;
    cb.stream_close = quic_stream_close_cb;
    cb.recv_stream_data = quic_recv_stream_cb;
    cb.acked_stream_data_offset = quic_acked_cb;
    return cb;
}

static void quic_timer_cb(void *ctx, jnet_reactor_handle handle);

static void quic_arm_timer(quic_conn *conn)
{
    ngtcp2_tstamp expiry;
    jnet_time_ms now;
    jnet_time_ms delay;
    jnet_reactor *reactor = quic_reactor(conn);

    if (conn->timer != 0) {
        (void)jnet_reactor_cancel_timer(reactor, conn->timer);
        conn->timer = 0;
    }
    if (conn->closed) {
        return;
    }
    now = quic_now_ms();
    delay = 1000u;
    if (conn->conn != NULL) {
        expiry = ngtcp2_conn_get_expiry(conn->conn);
        if (expiry != UINT64_MAX) {
            jnet_time_ms exp_ms = (jnet_time_ms)(expiry / 1000000ull);

            delay = exp_ms > now ? exp_ms - now : 1u;
            if (delay > 1000u) {
                delay = 1000u;
            }
        }
    }
    if (delay == 0) {
        delay = 1;
    }
    (void)jnet_reactor_add_timer(reactor, delay, quic_timer_cb, conn,
                                 &conn->timer);
}

static jnet_status quic_send_datagram(quic_conn *conn, const uint8_t *data,
                                      size_t len)
{
    jnet_socket sock = quic_socket(conn);
    int rc;

    if (sock == JNET_SOCKET_INVALID) {
        return JNET_ERR_IO;
    }
#ifdef _WIN32
    rc = sendto((SOCKET)sock, (const char *)data, (int)len, 0,
                (const struct sockaddr *)&conn->remote_addr, conn->remote_len);
#else
    rc = (int)sendto((int)sock, data, len, 0,
                     (const struct sockaddr *)&conn->remote_addr,
                     conn->remote_len);
#endif
    if (rc < 0 || (size_t)rc != len) {
        ++conn->stats.dropped;
        return JNET_ERR_IO;
    }
    ++conn->stats.datagrams_sent;
    conn->stats.bytes_sent += len;
    return JNET_OK;
}

static void quic_fail(quic_conn *conn, int error);

static void quic_txq_free(quic_conn *conn)
{
    while (conn->txq_head != NULL) {
        quic_txchunk *chunk = conn->txq_head;

        conn->txq_head = chunk->next;
        free(chunk->data);
        free(chunk);
    }
    conn->txq_tail = NULL;
    conn->txq_send = NULL;
    conn->tx_bytes = 0;
    conn->tx_acked = 0;
    conn->tx_off_next = 0;
}

static void quic_tls_free(quic_conn *conn)
{
    if (conn->conn != NULL) {
        ngtcp2_conn_del(conn->conn);
        conn->conn = NULL;
    }
    if (conn->ossl_ctx != NULL) {
        ngtcp2_crypto_ossl_ctx_del(conn->ossl_ctx);
        conn->ossl_ctx = NULL;
    }
    if (conn->ssl != NULL) {
        SSL_set_app_data(conn->ssl, NULL);
        SSL_free(conn->ssl);
        conn->ssl = NULL;
    }
    if (conn->own_ssl_ctx != NULL) {
        SSL_CTX_free(conn->own_ssl_ctx);
        conn->own_ssl_ctx = NULL;
    }
}

static int quic_tls_setup(quic_conn *conn, SSL_CTX *ctx)
{
    conn->ssl = SSL_new(ctx);
    if (conn->ssl == NULL) {
        return -1;
    }
    if (conn->outbound) {
        SSL_set_connect_state(conn->ssl);
    } else {
        SSL_set_accept_state(conn->ssl);
    }
    conn->conn_ref.get_conn = quic_get_conn_cb;
    conn->conn_ref.user_data = conn;
    SSL_set_app_data(conn->ssl, &conn->conn_ref);
    if (conn->outbound
            ? ngtcp2_crypto_ossl_configure_client_session(conn->ssl) != 0
            : ngtcp2_crypto_ossl_configure_server_session(conn->ssl) != 0) {
        return -1;
    }
    return 0;
}

static int quic_path_setup(quic_conn *conn)
{
    memset(&conn->path, 0, sizeof(conn->path));
    if (conn->local_len > (socklen_t)sizeof(conn->path.local_addrbuf) ||
        conn->remote_len > (socklen_t)sizeof(conn->path.remote_addrbuf)) {
        return -1;
    }
    memcpy(&conn->path.local_addrbuf, &conn->local_addr, conn->local_len);
    memcpy(&conn->path.remote_addrbuf, &conn->remote_addr, conn->remote_len);
    conn->path.path.local.addr = (ngtcp2_sockaddr *)&conn->path.local_addrbuf;
    conn->path.path.local.addrlen = (ngtcp2_socklen)conn->local_len;
    conn->path.path.remote.addr = (ngtcp2_sockaddr *)&conn->path.remote_addrbuf;
    conn->path.path.remote.addrlen = (ngtcp2_socklen)conn->remote_len;
    return 0;
}

static void quic_settings_init(ngtcp2_settings *settings)
{
    ngtcp2_settings_default(settings);
    settings->initial_ts = quic_now_ts();
}

static void quic_params_init(ngtcp2_transport_params *params,
                             const jnet_transport_conn_config *cfg,
                             const jnet_transport_listen_config *lcfg)
{
    jnet_time_ms idle = cfg != NULL ? cfg->idle_timeout_ms
                                    : (lcfg != NULL ? lcfg->idle_timeout_ms : 0);

    ngtcp2_transport_params_default(params);
    if (idle == 0) {
        idle = QUIC_DEFAULT_IDLE_MS;
    }
    params->max_idle_timeout = (ngtcp2_duration)idle * 1000000ull;
    params->initial_max_data = 8u * 1024u * 1024u;
    params->initial_max_stream_data_bidi_local = 4u * 1024u * 1024u;
    params->initial_max_stream_data_bidi_remote = 4u * 1024u * 1024u;
    params->initial_max_stream_data_uni = 0;
    params->initial_max_streams_bidi = 16;
    params->initial_max_streams_uni = 0;
    params->active_connection_id_limit = 4;
}

static int quic_conn_client_new(quic_conn *conn)
{
    ngtcp2_settings settings;
    ngtcp2_transport_params params;
    ngtcp2_cid dcid;
    ngtcp2_cid scid;

    quic_settings_init(&settings);
    quic_params_init(&params, &conn->cfg, NULL);
    dcid.datalen = QUIC_CID_LEN;
    scid.datalen = QUIC_CID_LEN;
    if (jnet_crypto_random(dcid.data, dcid.datalen) != JNET_OK ||
        jnet_crypto_random(scid.data, scid.datalen) != JNET_OK) {
        return -1;
    }
    {
        ngtcp2_callbacks cb = quic_callbacks();

        if (ngtcp2_conn_client_new(&conn->conn, &dcid, &scid,
                                   &conn->path.path, NGTCP2_PROTO_VER_V1, &cb,
                                   &settings, &params, NULL, conn) != 0) {
            return -1;
        }
    }
    return 0;
}

static int quic_conn_server_new(quic_conn *conn, const ngtcp2_pkt_hd *hd)
{
    ngtcp2_settings settings;
    ngtcp2_transport_params params;
    ngtcp2_cid scid;

    quic_settings_init(&settings);
    quic_params_init(&params, NULL, &conn->listener->cfg);
    params.original_dcid = hd->dcid;
    params.original_dcid_present = 1;
    scid.datalen = QUIC_CID_LEN;
    if (jnet_crypto_random(scid.data, scid.datalen) != JNET_OK) {
        return -1;
    }
    {
        ngtcp2_callbacks cb = quic_callbacks();

        if (ngtcp2_conn_server_new(&conn->conn, &hd->scid, &scid,
                                   &conn->path.path, hd->version, &cb,
                                   &settings, &params, NULL, conn) != 0) {
            return -1;
        }
    }
    return 0;
}

static int quic_attach_tls(quic_conn *conn)
{
    if (ngtcp2_crypto_ossl_ctx_new(&conn->ossl_ctx, conn->ssl) != 0) {
        return -1;
    }
    ngtcp2_conn_set_tls_native_handle(conn->conn, conn->ossl_ctx);
    return 0;
}

static void quic_notify_state(quic_conn *conn, int established)
{
    if (conn->cfg.on_state != NULL && conn->link != NULL) {
        conn->cfg.on_state(conn->cfg.ctx, jnet_link_peer_id(conn->link),
                           established);
    }
}

static jnet_status quic_send_message(quic_conn *conn, const uint8_t *data,
                                     size_t len)
{
    quic_txchunk *chunk;
    size_t total;

    if (len > JNET_LINK_MAX_FRAME) {
        return JNET_ERR_LIMIT;
    }
    total = 4u + len;
    if (conn->tx_bytes + total > QUIC_MAX_TX) {
        return JNET_ERR_AGAIN;
    }
    chunk = (quic_txchunk *)calloc(1, sizeof(*chunk));
    if (chunk == NULL) {
        return JNET_ERR_NOMEM;
    }
    chunk->data = (uint8_t *)malloc(total);
    if (chunk->data == NULL) {
        free(chunk);
        return JNET_ERR_NOMEM;
    }
    quic_wr32(chunk->data, (uint32_t)len);
    if (len != 0) {
        memcpy(chunk->data + 4u, data, len);
    }
    chunk->len = total;
    chunk->off = conn->tx_off_next;
    conn->tx_off_next += total;
    if (conn->txq_tail != NULL) {
        conn->txq_tail->next = chunk;
    } else {
        conn->txq_head = chunk;
    }
    conn->txq_tail = chunk;
    if (conn->txq_send == NULL) {
        conn->txq_send = chunk;
    }
    conn->tx_bytes += total;
    conn->flush_pending = 1;
    return JNET_OK;
}

static void quic_after_events(quic_conn *conn);

static void quic_flush(quic_conn *conn)
{
    uint8_t packet[QUIC_MAX_DATAGRAM];
    unsigned guard = 0;

    if (conn->closed || conn->conn == NULL) {
        return;
    }
    conn->flush_pending = 0;
    if (conn->handshake_done && conn->outbound && conn->stream_id < 0) {
        int64_t id = -1;

        if (ngtcp2_conn_open_bidi_stream(conn->conn, &id, NULL) == 0) {
            conn->stream_id = id;
        }
    }
    for (;;) {
        ngtcp2_pkt_info pi;
        ngtcp2_vec vec;
        ngtcp2_ssize datalen = 0;
        ngtcp2_ssize n;
        int64_t stream_id = -1;
        size_t datavcnt = 0;

        if (++guard > 1024u) {
            break;
        }
        memset(&pi, 0, sizeof(pi));
        while (conn->txq_send != NULL &&
               conn->txq_send->sent >= conn->txq_send->len) {
            conn->txq_send = conn->txq_send->next;
        }
        if (conn->txq_send != NULL && conn->stream_id >= 0) {
            vec.base = conn->txq_send->data + conn->txq_send->sent;
            vec.len = conn->txq_send->len - conn->txq_send->sent;
            datavcnt = 1;
            stream_id = conn->stream_id;
        }
        n = ngtcp2_conn_writev_stream(
            conn->conn, &conn->path.path, &pi, packet, sizeof(packet),
            &datalen, NGTCP2_WRITE_STREAM_FLAG_NONE, stream_id,
            datavcnt != 0 ? &vec : NULL, datavcnt, quic_now_ts());
        if (n < 0) {
            if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED ||
                n == NGTCP2_ERR_STREAM_NOT_FOUND ||
                n == NGTCP2_ERR_STREAM_SHUT_WR) {
                break;
            }
            if (n == NGTCP2_ERR_CLOSING || n == NGTCP2_ERR_DRAINING) {
                quic_fail(conn, JNET_ERR_IO);
                break;
            }
            quic_fail(conn, JNET_ERR_PROTOCOL);
            return;
        }
        if (n == 0) {
            break;
        }
        if (datalen > 0 && conn->txq_send != NULL) {
            conn->txq_send->sent += (size_t)datalen;
        }
        if (quic_send_datagram(conn, packet, (size_t)n) != JNET_OK) {
            quic_fail(conn, JNET_ERR_IO);
            return;
        }
    }
    quic_arm_timer(conn);
}

static void quic_deliver(quic_conn *conn, const uint8_t *data, size_t len)
{
    uint8_t reply[JNET_LINK_MAX_HANDSHAKE];
    size_t reply_len = sizeof(reply);
    jnet_status status;

    if (conn->link == NULL) {
        return;
    }
    if (!conn->established) {
        status = jnet_link_receive(conn->link, data, len, reply, &reply_len);
        if (status == JNET_OK && reply_len != 0) {
            (void)quic_send_message(conn, reply, reply_len);
        }
        if (status == JNET_OK &&
            jnet_link_get_state(conn->link) == JNET_LINK_ESTABLISHED) {
            conn->established = 1;
            conn->handshake_deadline = 0;
            conn->state_pending = 1;
        } else if (status != JNET_OK) {
            conn->failed = 1;
        }
        return;
    }
    {
        uint8_t plain[JNET_LINK_MAX_PAYLOAD];
        size_t plain_len = sizeof(plain);
        uint8_t control[JNET_LINK_MAX_FRAME];
        size_t control_len = sizeof(control);

        status = jnet_link_open(conn->link, data, len, plain, &plain_len);
        if (status != JNET_OK) {
            conn->failed = 1;
            return;
        }
        if (jnet_link_take_control(conn->link, control, &control_len) ==
                JNET_OK &&
            control_len != 0) {
            (void)quic_send_message(conn, control, control_len);
        }
        if (plain_len != 0 && conn->cfg.on_message != NULL) {
            conn->cfg.on_message(conn->cfg.ctx,
                                 jnet_link_peer_id(conn->link), plain,
                                 plain_len);
        }
    }
}

static void quic_after_events(quic_conn *conn)
{
    if (conn->state_pending) {
        conn->state_pending = 0;
        quic_notify_state(conn, 1);
    }
    if (conn->failed && !conn->closed) {
        quic_fail(conn, JNET_ERR_PROTOCOL);
    }
}

static void quic_process_packet(quic_conn *conn, const uint8_t *data,
                                size_t len)
{
    ngtcp2_pkt_info pi;
    int rv;

    if (conn->closed || conn->conn == NULL) {
        return;
    }
    memset(&pi, 0, sizeof(pi));
    ++conn->stats.datagrams_received;
    conn->stats.bytes_received += len;
    conn->last_rx_ms = quic_now_ms();
    rv = ngtcp2_conn_read_pkt(conn->conn, &conn->path.path, &pi, data, len,
                              quic_now_ts());
    if (rv != 0) {
        if (rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_CLOSING) {
            quic_fail(conn, JNET_ERR_IO);
        } else {
            conn->failed = 1;
        }
    }
    quic_after_events(conn);
    if (conn->closed || conn->failed) {
        return;
    }
    quic_flush(conn);
}

static jnet_status quic_create_link(quic_conn *conn)
{
    jnet_link_config config;

    config = jnet_link_config_default(conn->cfg.identity,
                                      conn->outbound ? 1 : 0);
    if (conn->cfg.kem_alg != JNET_ALG_NONE) {
        config.kem_alg = conn->cfg.kem_alg;
    }
    if (conn->cfg.aead_alg != JNET_ALG_NONE) {
        config.aead_alg = conn->cfg.aead_alg;
    }
    if (conn->cfg.hash_alg != JNET_ALG_NONE) {
        config.hash_alg = conn->cfg.hash_alg;
    }
    if (conn->cfg.kdf_alg != JNET_ALG_NONE) {
        config.kdf_alg = conn->cfg.kdf_alg;
    }
    conn->link = NULL;
    return jnet_link_create(&config, &conn->link);
}

static void quic_conn_unlink(quic_conn *conn)
{
    quic_listener *listener = conn->listener;
    quic_conn **slot;

    if (listener == NULL) {
        return;
    }
    slot = &listener->conns;
    while (*slot != NULL) {
        if (*slot == conn) {
            *slot = conn->next;
            conn->next = NULL;
            return;
        }
        slot = &(*slot)->next;
    }
}

static void quic_conn_destroy(quic_conn *conn)
{
    jnet_reactor *reactor = quic_reactor(conn);

    conn->closed = 1;
    if (conn->timer != 0) {
        (void)jnet_reactor_cancel_timer(reactor, conn->timer);
        conn->timer = 0;
    }
    if (conn->read_handle != 0) {
        (void)jnet_reactor_remove(reactor, conn->read_handle);
        conn->read_handle = 0;
    }
    if (conn->sock != JNET_SOCKET_INVALID) {
        jnet_socket_close(conn->sock);
        conn->sock = JNET_SOCKET_INVALID;
    }
    quic_txq_free(conn);
    free(conn->rxbuf);
    conn->rxbuf = NULL;
    if (conn->link != NULL) {
        jnet_link_destroy(conn->link);
        conn->link = NULL;
    }
    quic_tls_free(conn);
    if (conn->listener != NULL) {
        quic_conn_unlink(conn);
    }
    free(conn->pub);
    free(conn);
}

static jnet_status quic_start_handshake(quic_conn *conn)
{
    uint8_t hello[JNET_LINK_MAX_HANDSHAKE];
    size_t hello_len = sizeof(hello);
    jnet_status status;

    quic_txq_free(conn);
    conn->rxlen = 0;
    conn->stream_id = -1;
    conn->established = 0;
    conn->handshake_done = 0;
    conn->state_pending = 0;
    conn->failed = 0;
    if (conn->link != NULL) {
        jnet_link_destroy(conn->link);
        conn->link = NULL;
    }
    quic_tls_free(conn);
    if (conn->own_ssl_ctx == NULL && conn->listener == NULL) {
        conn->own_ssl_ctx = quic_ssl_ctx_new(0);
        if (conn->own_ssl_ctx == NULL) {
            return JNET_ERR_IO;
        }
    }
    status = quic_create_link(conn);
    if (status != JNET_OK) {
        return status;
    }
    if (quic_tls_setup(conn, conn->listener != NULL
                                 ? conn->listener->ssl_ctx
                                 : conn->own_ssl_ctx) != 0) {
        return JNET_ERR_IO;
    }
    if (quic_path_setup(conn) != 0) {
        return JNET_ERR_INVALID;
    }
    if (conn->outbound) {
        if (quic_conn_client_new(conn) != 0) {
            return JNET_ERR_IO;
        }
    } else if (quic_conn_server_new(conn, &conn->server_hd) != 0) {
        return JNET_ERR_IO;
    }
    if (quic_attach_tls(conn) != 0) {
        return JNET_ERR_IO;
    }
    conn->handshake_deadline =
        quic_now_ms() + (conn->cfg.handshake_timeout_ms != 0
                             ? conn->cfg.handshake_timeout_ms
                             : QUIC_DEFAULT_HANDSHAKE_MS);
    if (conn->outbound) {
        status = jnet_link_start(conn->link, hello, &hello_len);
        if (status != JNET_OK) {
            return status;
        }
        status = quic_send_message(conn, hello, hello_len);
        if (status != JNET_OK) {
            return status;
        }
    }
    quic_flush(conn);
    return JNET_OK;
}

static void quic_fail(quic_conn *conn, int error)
{
    if (conn->closed || conn->failed == 2) {
        return;
    }
    conn->failed = 2;
    if (conn->cfg.on_close != NULL && conn->link != NULL) {
        conn->cfg.on_close(conn->cfg.ctx, jnet_link_peer_id(conn->link), error);
    }
    if (!conn->outbound) {
        conn->closed = 1;
        return;
    }
    quic_txq_free(conn);
    free(conn->rxbuf);
    conn->rxbuf = NULL;
    conn->rxlen = 0;
    conn->rxcap = 0;
    if (conn->link != NULL) {
        jnet_link_destroy(conn->link);
        conn->link = NULL;
    }
    quic_tls_free(conn);
    conn->established = 0;
    conn->handshake_done = 0;
    conn->stream_id = -1;
    conn->failed = 0;
    if (conn->reconnect_delay_ms == 0) {
        conn->reconnect_delay_ms =
            conn->cfg.reconnect_ms != 0 ? (unsigned)conn->cfg.reconnect_ms
                                        : QUIC_DEFAULT_RECONNECT_MS;
    } else if (conn->reconnect_delay_ms < QUIC_MAX_RECONNECT_MS) {
        conn->reconnect_delay_ms *= 2u;
        if (conn->reconnect_delay_ms > QUIC_MAX_RECONNECT_MS) {
            conn->reconnect_delay_ms = QUIC_MAX_RECONNECT_MS;
        }
    }
    conn->retry_at = quic_now_ms() + conn->reconnect_delay_ms;
    quic_arm_timer(conn);
}

static void quic_timer_cb(void *ctx, jnet_reactor_handle handle)
{
    quic_conn *conn = (quic_conn *)ctx;

    (void)handle;
    conn->timer = 0;
    if (conn->closed) {
        return;
    }
    if (conn->retry_at != 0 && quic_now_ms() >= conn->retry_at) {
        conn->retry_at = 0;
        if (quic_start_handshake(conn) != JNET_OK) {
            quic_fail(conn, JNET_ERR_IO);
        }
        if (!conn->outbound && conn->closed) {
            quic_conn_destroy(conn);
        }
        return;
    }
    if (conn->conn == NULL) {
        if (!conn->outbound && conn->closed) {
            quic_conn_destroy(conn);
        }
        return;
    }
    if (!conn->established && conn->handshake_deadline != 0 &&
        quic_now_ms() >= conn->handshake_deadline) {
        quic_fail(conn, JNET_ERR_TIMEOUT);
        if (!conn->outbound && conn->closed) {
            quic_conn_destroy(conn);
        }
        return;
    }
    if (ngtcp2_conn_get_expiry(conn->conn) <= quic_now_ts()) {
        int rv = ngtcp2_conn_handle_expiry(conn->conn, quic_now_ts());

        if (rv != 0) {
            quic_fail(conn, JNET_ERR_TIMEOUT);
            if (!conn->outbound && conn->closed) {
                quic_conn_destroy(conn);
            }
            return;
        }
    }
    if (conn->established && conn->outbound) {
        jnet_time_ms now = quic_now_ms();

        if (conn->last_rekey_ms == 0) {
            conn->last_rekey_ms = now;
        } else if (conn->cfg.rekey_interval_ms != 0 &&
                   now - conn->last_rekey_ms >= conn->cfg.rekey_interval_ms) {
            uint8_t control[JNET_LINK_MAX_FRAME];
            size_t control_len = sizeof(control);

            if (jnet_link_rekey_start(conn->link, control, &control_len) ==
                    JNET_OK &&
                control_len != 0) {
                (void)quic_send_message(conn, control, control_len);
            }
            conn->last_rekey_ms = now;
        }
    }
    quic_flush(conn);
}

static void quic_read_socket(quic_conn *conn)
{
    uint8_t packet[QUIC_MAX_DATAGRAM];

    for (;;) {
        char ip[64];
        uint16_t port = 0;
        size_t len = 0;
        struct sockaddr_storage src;
        socklen_t src_len = 0;

        if (jnet_socket_recvfrom_addr(conn->sock, packet, sizeof(packet), &len,
                                      ip, sizeof(ip), &port) != JNET_OK) {
            break;
        }
        if (quic_sockaddr_from_ip(ip, port, &src, &src_len) != 0 ||
            !quic_addr_equal(&src, src_len, &conn->remote_addr,
                             conn->remote_len)) {
            continue;
        }
        quic_process_packet(conn, packet, len);
        if (conn->closed) {
            break;
        }
    }
}

static void quic_read_cb(void *ctx, jnet_reactor_handle handle, int events)
{
    quic_conn *conn = (quic_conn *)ctx;

    (void)handle;
    if (events & JNET_REACTOR_ERROR) {
        quic_fail(conn, JNET_ERR_IO);
        return;
    }
    if (events & JNET_REACTOR_READ) {
        quic_read_socket(conn);
    }
}

static quic_conn *quic_listener_find(quic_listener *listener,
                                     const struct sockaddr_storage *src,
                                     socklen_t src_len)
{
    quic_conn *conn;

    for (conn = listener->conns; conn != NULL; conn = conn->next) {
        if (quic_addr_equal(&conn->remote_addr, conn->remote_len, src,
                            src_len)) {
            return conn;
        }
    }
    return NULL;
}

static jnet_status quic_inbound_conn(quic_listener *listener,
                                     const struct sockaddr_storage *src,
                                     socklen_t src_len, const uint8_t *packet,
                                     size_t len)
{
    ngtcp2_pkt_hd hd;
    quic_conn *conn;
    jnet_transport_conn *pub;
    void *user_ctx;

    if (ngtcp2_accept(&hd, packet, len) != 0) {
        return JNET_ERR_AGAIN;
    }
    conn = (quic_conn *)calloc(1, sizeof(*conn));
    pub = (jnet_transport_conn *)calloc(1, sizeof(*pub));
    if (conn == NULL || pub == NULL) {
        free(conn);
        free(pub);
        return JNET_ERR_NOMEM;
    }
    conn->pub = pub;
    conn->listener = listener;
    conn->sock = JNET_SOCKET_INVALID;
    conn->outbound = 0;
    conn->stream_id = -1;
    conn->cfg.reactor = listener->cfg.reactor;
    conn->cfg.io = listener->cfg.io;
    conn->cfg.identity = listener->cfg.identity;
    conn->cfg.initiator = 0;
    conn->cfg.kem_alg = listener->cfg.kem_alg;
    conn->cfg.aead_alg = listener->cfg.aead_alg;
    conn->cfg.hash_alg = listener->cfg.hash_alg;
    conn->cfg.kdf_alg = listener->cfg.kdf_alg;
    conn->cfg.idle_timeout_ms = listener->cfg.idle_timeout_ms;
    conn->cfg.handshake_timeout_ms = listener->cfg.handshake_timeout_ms;
    conn->cfg.rekey_interval_ms = listener->cfg.rekey_interval_ms;
    conn->cfg.on_message = listener->cfg.on_message;
    conn->cfg.on_state = listener->cfg.on_state;
    conn->cfg.on_close = listener->cfg.on_close;
    conn->cfg.ctx = listener->cfg.ctx;
    memcpy(&conn->remote_addr, src, src_len);
    conn->remote_len = src_len;
    memcpy(&conn->local_addr, &listener->local_addr, sizeof(conn->local_addr));
    conn->local_len = listener->local_len;
    conn->server_hd = hd;
    pub->ops = jnet_transport_quic();
    pub->state = conn;
    user_ctx = listener->cfg.on_accept != NULL
                   ? listener->cfg.on_accept(listener->cfg.ctx, pub)
                   : NULL;
    if (user_ctx == NULL) {
        quic_conn_destroy(conn);
        return JNET_ERR_AGAIN;
    }
    conn->cfg.ctx = user_ctx;
    conn->next = listener->conns;
    listener->conns = conn;
    if (quic_start_handshake(conn) != JNET_OK) {
        quic_fail(conn, JNET_ERR_IO);
        quic_conn_destroy(conn);
        return JNET_ERR_IO;
    }
    quic_process_packet(conn, packet, len);
    if (conn->closed) {
        quic_conn_destroy(conn);
        return JNET_ERR_AGAIN;
    }
    return JNET_OK;
}

static void quic_listener_read(quic_listener *listener)
{
    uint8_t packet[QUIC_MAX_DATAGRAM];

    for (;;) {
        char ip[64];
        uint16_t port = 0;
        size_t len = 0;
        struct sockaddr_storage src;
        socklen_t src_len = 0;
        quic_conn *conn;

        if (jnet_socket_recvfrom_addr(listener->sock, packet, sizeof(packet),
                                      &len, ip, sizeof(ip), &port) != JNET_OK) {
            break;
        }
        if (len == sizeof(quic_punch_magic) &&
            memcmp(packet, quic_punch_magic, sizeof(quic_punch_magic)) == 0) {
            continue;
        }
        if (listener->stun_active && len >= 20u && (packet[0] & 0xC0u) == 0) {
            char mapped[64];
            uint16_t mapped_port = 0;

            if (jnet_stun_parse(packet, len, listener->stun_tid, mapped,
                                sizeof(mapped), &mapped_port) == JNET_OK) {
                snprintf(listener->stun_ip, sizeof(listener->stun_ip), "%s",
                         mapped);
                listener->stun_port = mapped_port;
                listener->stun_status = JNET_OK;
                listener->stun_active = 0;
            }
            continue;
        }
        if (quic_sockaddr_from_ip(ip, port, &src, &src_len) != 0) {
            continue;
        }
        conn = quic_listener_find(listener, &src, src_len);
        if (conn != NULL) {
            quic_process_packet(conn, packet, len);
            if (conn->closed) {
                quic_conn_destroy(conn);
            }
            continue;
        }
        (void)quic_inbound_conn(listener, &src, src_len, packet, len);
    }
}

static void quic_listener_cb(void *ctx, jnet_reactor_handle handle, int events)
{
    quic_listener *listener = (quic_listener *)ctx;

    (void)handle;
    if (events & JNET_REACTOR_READ) {
        quic_listener_read(listener);
    }
}

static jnet_status quic_listen(const jnet_transport_listen_config *config,
                               jnet_transport_listener **out,
                               uint16_t *bound_port)
{
    quic_listener *state;
    jnet_transport_listener *pub;
    jnet_status status;

    if (config == NULL || out == NULL || config->reactor == NULL ||
        config->identity == NULL) {
        return JNET_ERR_INVALID;
    }
    if (quic_crypto_init() != 0) {
        return JNET_ERR_IO;
    }
    state = (quic_listener *)calloc(1, sizeof(*state));
    pub = (jnet_transport_listener *)calloc(1, sizeof(*pub));
    if (state == NULL || pub == NULL) {
        free(state);
        free(pub);
        return JNET_ERR_NOMEM;
    }
    state->pub = pub;
    state->cfg = *config;
    pub->ops = jnet_transport_quic();
    pub->state = state;
    state->ssl_ctx = quic_ssl_ctx_new(1);
    if (state->ssl_ctx == NULL) {
        free(pub);
        free(state);
        return JNET_ERR_IO;
    }
    state->sock = jnet_socket_create_udp();
    if (state->sock == JNET_SOCKET_INVALID) {
        SSL_CTX_free(state->ssl_ctx);
        free(pub);
        free(state);
        return JNET_ERR_IO;
    }
    (void)jnet_socket_set_nonblock(state->sock, 1);
    status = config->bind_any
                 ? jnet_socket_bind_any(state->sock, config->port, bound_port)
                 : jnet_socket_bind_loopback(state->sock, config->port,
                                             bound_port);
    if (status != JNET_OK) {
        jnet_socket_close(state->sock);
        SSL_CTX_free(state->ssl_ctx);
        free(pub);
        free(state);
        return status;
    }
    state->local_len = (socklen_t)sizeof(state->local_addr);
    (void)quic_get_sockname(state->sock, &state->local_addr,
                            &state->local_len);
    status = jnet_reactor_add(config->reactor, state->sock, JNET_REACTOR_READ,
                              quic_listener_cb, state, &state->handle);
    if (status != JNET_OK) {
        jnet_socket_close(state->sock);
        SSL_CTX_free(state->ssl_ctx);
        free(pub);
        free(state);
        return status;
    }
    *out = pub;
    return JNET_OK;
}

static void quic_listener_destroy(jnet_transport_listener *listener)
{
    quic_listener *state;

    if (listener == NULL) {
        return;
    }
    state = (quic_listener *)listener->state;
    if (state == NULL) {
        free(listener);
        return;
    }
    if (state->handle != 0) {
        (void)jnet_reactor_remove(state->cfg.reactor, state->handle);
        state->handle = 0;
    }
    if (state->sock != JNET_SOCKET_INVALID) {
        jnet_socket_close(state->sock);
        state->sock = JNET_SOCKET_INVALID;
    }
    while (state->conns != NULL) {
        quic_conn_destroy(state->conns);
    }
    if (state->ssl_ctx != NULL) {
        SSL_CTX_free(state->ssl_ctx);
        state->ssl_ctx = NULL;
    }
    free(state->pub);
    free(state);
}

static jnet_status quic_listener_stun(jnet_transport_listener *pub,
                                      const char *server, uint16_t port,
                                      jnet_time_ms timeout_ms, char *ip,
                                      size_t ip_cap, uint16_t *mapped_port)
{
    quic_listener *listener;
    uint8_t request[20];
    char resolved[64];
    jnet_time_ms deadline;
    jnet_status status;

    if (pub == NULL || server == NULL || ip == NULL || mapped_port == NULL ||
        ip_cap < 16u) {
        return JNET_ERR_INVALID;
    }
    listener = (quic_listener *)pub->state;
    if (listener == NULL || listener->stun_active) {
        return JNET_ERR_AGAIN;
    }
    status = jnet_stun_resolve(server, resolved, sizeof(resolved));
    if (status != JNET_OK) {
        return status;
    }
    if (jnet_crypto_random(listener->stun_tid, sizeof(listener->stun_tid)) !=
        JNET_OK) {
        return JNET_ERR_IO;
    }
    request[0] = 0;
    request[1] = 1;
    request[2] = 0;
    request[3] = 0;
    quic_wr32(request + 4, 0x2112A442u);
    memcpy(request + 8, listener->stun_tid, sizeof(listener->stun_tid));
    listener->stun_status = JNET_ERR_AGAIN;
    listener->stun_active = 1;
    if (jnet_socket_sendto(listener->sock, request, sizeof(request), resolved,
                           port) != JNET_OK) {
        listener->stun_active = 0;
        return JNET_ERR_IO;
    }
    deadline = quic_now_ms() + (timeout_ms != 0 ? timeout_ms : 1000u);
    while (listener->stun_active && quic_now_ms() < deadline) {
        (void)jnet_reactor_run_once(listener->cfg.reactor, 50);
    }
    if (listener->stun_active) {
        listener->stun_active = 0;
        return JNET_ERR_TIMEOUT;
    }
    if (listener->stun_status != JNET_OK) {
        return listener->stun_status;
    }
    snprintf(ip, ip_cap, "%s", listener->stun_ip);
    *mapped_port = listener->stun_port;
    return JNET_OK;
}

static jnet_status quic_listener_punch(jnet_transport_listener *pub,
                                       const char *ip, uint16_t port)
{
    quic_listener *listener;

    if (pub == NULL || ip == NULL || port == 0) {
        return JNET_ERR_INVALID;
    }
    listener = (quic_listener *)pub->state;
    if (listener == NULL) {
        return JNET_ERR_INVALID;
    }
    return jnet_socket_sendto(listener->sock, quic_punch_magic,
                              sizeof(quic_punch_magic), ip, port);
}

static jnet_status quic_connect_internal(
    const jnet_transport_conn_config *config, quic_listener *listener,
    jnet_transport_conn **out)
{
    quic_conn *conn;
    jnet_transport_conn *pub;
    uint16_t bound = 0;
    jnet_reactor_handle handle = 0;
    jnet_status status;

    if (config == NULL || out == NULL || config->host == NULL ||
        config->port == 0 || config->identity == NULL) {
        return JNET_ERR_INVALID;
    }
    if (quic_crypto_init() != 0) {
        return JNET_ERR_IO;
    }
    conn = (quic_conn *)calloc(1, sizeof(*conn));
    pub = (jnet_transport_conn *)calloc(1, sizeof(*pub));
    if (conn == NULL || pub == NULL) {
        free(conn);
        free(pub);
        return JNET_ERR_NOMEM;
    }
    conn->pub = pub;
    conn->listener = listener;
    conn->cfg = *config;
    conn->outbound = 1;
    conn->sock = JNET_SOCKET_INVALID;
    conn->stream_id = -1;
    snprintf(conn->host, sizeof(conn->host), "%s", config->host);
    conn->port = config->port;
    if (quic_resolve(config->host, config->port, &conn->remote_addr,
                     &conn->remote_len) != 0) {
        quic_conn_destroy(conn);
        return JNET_ERR_IO;
    }
    if (listener == NULL) {
        conn->sock = jnet_socket_create_udp();
        if (conn->sock == JNET_SOCKET_INVALID) {
            quic_conn_destroy(conn);
            return JNET_ERR_IO;
        }
        (void)jnet_socket_set_nonblock(conn->sock, 1);
        status = jnet_socket_bind_any(conn->sock, 0, &bound);
        if (status != JNET_OK) {
            quic_conn_destroy(conn);
            return status;
        }
        conn->local_len = (socklen_t)sizeof(conn->local_addr);
        (void)quic_get_sockname(conn->sock, &conn->local_addr,
                                &conn->local_len);
        status = jnet_reactor_add(config->reactor, conn->sock,
                                  JNET_REACTOR_READ, quic_read_cb, conn,
                                  &handle);
        if (status != JNET_OK) {
            quic_conn_destroy(conn);
            return status;
        }
        conn->read_handle = handle;
    } else {
        memcpy(&conn->local_addr, &listener->local_addr,
               sizeof(conn->local_addr));
        conn->local_len = listener->local_len;
        conn->next = listener->conns;
        listener->conns = conn;
    }
    pub->ops = jnet_transport_quic();
    pub->state = conn;
    status = quic_start_handshake(conn);
    if (status != JNET_OK) {
        quic_conn_destroy(conn);
        return status;
    }
    *out = pub;
    return JNET_OK;
}

static jnet_status quic_connect(const jnet_transport_conn_config *config,
                                jnet_transport_conn **out)
{
    return quic_connect_internal(config, NULL, out);
}

static jnet_status quic_listener_connect(
    jnet_transport_listener *listener, const jnet_transport_conn_config *config,
    jnet_transport_conn **out)
{
    if (listener == NULL) {
        return JNET_ERR_INVALID;
    }
    return quic_connect_internal(config, (quic_listener *)listener->state, out);
}

static jnet_status quic_conn_send(jnet_transport_conn *pub,
                                  const uint8_t *data, size_t len)
{
    quic_conn *conn = (quic_conn *)pub->state;
    uint8_t frame[JNET_LINK_MAX_FRAME];
    size_t frame_len = sizeof(frame);
    jnet_status status;

    if (conn == NULL || conn->closed || (data == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    if (!conn->established || conn->link == NULL) {
        return JNET_ERR_AGAIN;
    }
    status = jnet_link_send(conn->link, data, len, frame, &frame_len);
    if (status != JNET_OK) {
        return status;
    }
    status = quic_send_message(conn, frame, frame_len);
    if (status == JNET_OK) {
        if (conn->in_callback) {
            quic_arm_timer(conn);
        } else {
            quic_flush(conn);
        }
    }
    return status;
}

static jnet_status quic_conn_keepalive(jnet_transport_conn *pub)
{
    quic_conn *conn = (quic_conn *)pub->state;

    if (conn == NULL || conn->conn == NULL) {
        return JNET_ERR_INVALID;
    }
    if (ngtcp2_conn_get_expiry(conn->conn) == UINT64_MAX) {
        conn->flush_pending = 1;
        quic_flush(conn);
    }
    return JNET_OK;
}

static const jnet_node_id *quic_conn_peer_id(const jnet_transport_conn *pub)
{
    const quic_conn *conn = (const quic_conn *)pub->state;

    if (conn == NULL || conn->link == NULL) {
        return NULL;
    }
    return jnet_link_peer_id(conn->link);
}

static uint16_t quic_conn_epoch(const jnet_transport_conn *pub)
{
    const quic_conn *conn = (const quic_conn *)pub->state;

    if (conn == NULL || conn->link == NULL) {
        return 0;
    }
    return jnet_link_epoch(conn->link);
}

static jnet_status quic_conn_peer_key(const jnet_transport_conn *pub,
                                      uint8_t *sig_pk, size_t *sig_len,
                                      uint8_t *pq_pk, size_t *pq_len)
{
    const quic_conn *conn = (const quic_conn *)pub->state;

    if (conn == NULL || conn->link == NULL) {
        return JNET_ERR_INVALID;
    }
    return jnet_link_peer_key(conn->link, sig_pk, sig_len, pq_pk, pq_len);
}

static void quic_conn_stats(const jnet_transport_conn *pub,
                            jnet_transport_stats *out)
{
    const quic_conn *conn = (const quic_conn *)pub->state;

    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (conn != NULL) {
        *out = conn->stats;
    }
}

static int quic_conn_reconnecting(const jnet_transport_conn *pub)
{
    const quic_conn *conn = (const quic_conn *)pub->state;

    return conn != NULL && conn->outbound;
}

static jnet_status quic_conn_remote_addr(const jnet_transport_conn *pub,
                                         char *ip, size_t ip_cap,
                                         uint16_t *port)
{
    const quic_conn *conn;

    if (pub == NULL || pub->state == NULL || ip == NULL || ip_cap == 0 ||
        port == NULL) {
        return JNET_ERR_INVALID;
    }
    conn = (const quic_conn *)pub->state;
    if (conn->remote_addr.ss_family == AF_INET) {
        const struct sockaddr_in *in =
            (const struct sockaddr_in *)&conn->remote_addr;

        if (inet_ntop(AF_INET, &in->sin_addr, ip, (socklen_t)ip_cap) == NULL) {
            return JNET_ERR_IO;
        }
        *port = ntohs(in->sin_port);
        return JNET_OK;
    }
    if (conn->remote_addr.ss_family == AF_INET6) {
        const struct sockaddr_in6 *in6 =
            (const struct sockaddr_in6 *)&conn->remote_addr;

        if (inet_ntop(AF_INET6, &in6->sin6_addr, ip,
                      (socklen_t)ip_cap) == NULL) {
            return JNET_ERR_IO;
        }
        *port = ntohs(in6->sin6_port);
        return JNET_OK;
    }
    if (conn->host[0] != '\0' && conn->port != 0) {
        snprintf(ip, ip_cap, "%s", conn->host);
        *port = conn->port;
        return JNET_OK;
    }
    return JNET_ERR_NOT_FOUND;
}

static void quic_conn_destroy_public(jnet_transport_conn *pub)
{
    if (pub != NULL && pub->state != NULL) {
        quic_conn_destroy((quic_conn *)pub->state);
    }
}

static const jnet_transport_ops quic_ops = {
    "quic",
    JNET_TRANSPORT_ABI_VERSION,
    JNET_TRANSPORT_QUIC,
    quic_listen,
    quic_listener_destroy,
    quic_listener_stun,
    quic_listener_connect,
    quic_listener_punch,
    quic_connect,
    quic_conn_destroy_public,
    quic_conn_send,
    quic_conn_keepalive,
    quic_conn_peer_id,
    quic_conn_epoch,
    quic_conn_peer_key,
    quic_conn_stats,
    quic_conn_reconnecting,
    quic_conn_remote_addr,
};

const jnet_transport_ops *jnet_transport_quic_ops(void)
{
    return &quic_ops;
}
