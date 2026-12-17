/*
 * TLS 1.3 outer transport provider.
 *
 * jnet frames are carried inside a normal TLS 1.3 byte stream, so passive
 * DPI sees an ordinary HTTPS-like handshake and encrypted application data
 * instead of the 'JN' wire signature and PQ link handshake in clear text.
 * The jnet link handshake still runs inside TLS and authenticates the peer
 * end to end; the X.509 certificate is not trusted and can be ephemeral.
 *
 * The provider is compiled only when OpenSSL SSL is available.  It keeps the
 * existing TCP transport unchanged as the default fallback.
 */

#include "jnet/link.h"
#include "jnet/net.h"
#include "jnet/reactor.h"
#include "jnet/stream.h"
#include "jnet/transport.h"
#include "jnet/wire.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "transport_internal.h"

#define TLS_OUT_CAP (256u * 1024u)
#define TLS_RX_CAP 65536u
#define TLS_STREAM_CAP (TLS_RX_CAP + 2u * JNET_LINK_MAX_FRAME)
#define TLS_DEFAULT_HANDSHAKE_MS 10000u
#define TLS_REKEY_RETRY_MS 1000u
#define TLS_DEFAULT_RECONNECT_MS 1000u
#define TLS_DEFAULT_RECONNECT_MAX_MS 30000u
#define TLS_DEFAULT_SNI "www.cloudflare.com"
#define TLS_DEFAULT_ALPN "h2,http/1.1"

typedef struct tls_listener tls_listener;
typedef struct tls_conn tls_conn;

struct tls_listener {
    jnet_transport_listener *pub;
    jnet_transport_listen_config cfg;
    jnet_socket sock;
    jnet_reactor_handle handle;
    SSL_CTX *ssl_ctx;
    int fallback;
};

struct tls_conn {
    jnet_transport_conn *pub;
    jnet_reactor *reactor;
    jnet_socket sock;
    jnet_reactor_handle handle;
    jnet_reactor_handle handshake_timer;
    jnet_reactor_handle idle_timer;
    jnet_reactor_handle rekey_timer;
    jnet_reactor_handle keepalive_timer;
    jnet_reactor_handle reconnect_timer;

    jnet_transport_conn_config cfg;
    jnet_transport_accept_cb accept_cb;
    void *accept_ctx;
    jnet_link *link;
    jnet_stream stream;
    SSL *ssl;
    BIO *rbio;
    BIO *wbio;

    uint8_t *out;
    size_t out_cap;
    size_t out_len;
    size_t out_off;
    uint8_t *rxbuf;
    uint8_t *plain;
    uint8_t *scratch;

    char host[256];
    uint16_t port;
    char sni[256];
    unsigned char alpn[256];
    size_t alpn_len;

    jnet_time_ms handshake_ms;
    jnet_time_ms idle_ms;
    jnet_time_ms rekey_ms;
    jnet_time_ms keepalive_ms;
    jnet_time_ms reconnect_ms;
    jnet_time_ms reconnect_max_ms;
    jnet_time_ms backoff_ms;

    int outbound;
    int running;
    int connecting;
    int tls_ready;
    int link_hello_sent;
    int established;
    int was_established;
    int accepted;
    int fallback;
    int fallback_enabled;
    int close_after_flush;
    int rekey_inflight;
    int failed;
    int error;
    int destroy_requested;
    int in_callback;
    int in_finish;
};

static unsigned char g_tls_server_alpn[256];
static size_t g_tls_server_alpn_len;

static void tls_set_failed(tls_conn *conn, int error);
static int tls_pump_out(tls_conn *conn);
static int tls_write_app(tls_conn *conn, const uint8_t *data, size_t len);
static void tls_update_events(tls_conn *conn);
static void tls_finish_failure(tls_conn *conn, int error);
static void tls_free_conn(tls_conn *conn);
static void tls_arm_handshake(tls_conn *conn);
static void tls_disarm_handshake(tls_conn *conn);
static void tls_arm_idle(tls_conn *conn);
static void tls_cancel_timer(tls_conn *conn, jnet_reactor_handle *timer);
static void tls_schedule_keepalive(tls_conn *conn);
static void tls_schedule_reconnect(tls_conn *conn);
static void tls_start_connect(tls_conn *conn);

static const char *tls_env(const char *name, const char *fallback)
{
    const char *value = getenv(name);

    return value != NULL && value[0] != '\0' ? value : fallback;
}

static int tls_env_enabled(const char *name, int fallback)
{
    const char *value = getenv(name);

    if (value == NULL || value[0] == '\0') {
        return fallback;
    }
    if (strcmp(value, "0") == 0 || strcmp(value, "false") == 0 ||
        strcmp(value, "off") == 0 || strcmp(value, "no") == 0) {
        return 0;
    }
    return 1;
}

static int tls_alpn_parse(const char *list, unsigned char *out, size_t cap,
                          size_t *out_len)
{
    const char *p = list;
    size_t used = 0;

    if (out == NULL || out_len == NULL || cap == 0) {
        return -1;
    }
    *out_len = 0;
    if (list == NULL || list[0] == '\0') {
        return 0;
    }
    while (*p != '\0') {
        const char *comma = strchr(p, ',');
        const char *start = p;
        size_t len = comma != NULL ? (size_t)(comma - p) : strlen(p);

        while (len > 0 && (*start == ' ' || *start == '\t')) {
            ++start;
            --len;
        }
        while (len > 0 && (start[len - 1u] == ' ' ||
                           start[len - 1u] == '\t')) {
            --len;
        }
        if (len == 0 || len > 255u || used + 1u + len > cap) {
            return -1;
        }
        out[used++] = (unsigned char)len;
        memcpy(out + used, start, len);
        used += len;
        if (comma == NULL) {
            break;
        }
        p = comma + 1;
    }
    *out_len = used;
    return 0;
}

static int tls_alpn_select_cb(SSL *ssl, const unsigned char **out,
                              unsigned char *outlen, const unsigned char *in,
                              unsigned int inlen, void *arg)
{
    unsigned char *selected = NULL;

    (void)ssl;
    (void)arg;
    if (g_tls_server_alpn_len == 0 || out == NULL || outlen == NULL ||
        in == NULL) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    if (SSL_select_next_proto(&selected, outlen, g_tls_server_alpn,
                              (unsigned int)g_tls_server_alpn_len, in,
                              inlen) == OPENSSL_NPN_NEGOTIATED) {
        *out = selected;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

static int tls_make_ephemeral_cert(SSL_CTX *ctx, const char *cn)
{
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    X509_NAME *name = NULL;
    uint32_t serial = 0;
    int ok = 0;

    if (jnet_crypto_random((uint8_t *)&serial, sizeof(serial)) != JNET_OK) {
        serial = 1;
    }
    serial &= 0x7fffffffu;
    if (serial == 0) {
        serial = 1;
    }
    if (cn == NULL || cn[0] == '\0') {
        cn = "localhost";
    }
    pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    cert = X509_new();
    if (pkey == NULL || cert == NULL) {
        goto done;
    }
    if (X509_set_version(cert, 2) != 1 ||
        ASN1_INTEGER_set(X509_get_serialNumber(cert), (long)serial) != 1 ||
        X509_gmtime_adj(X509_getm_notBefore(cert), 0) == NULL ||
        X509_gmtime_adj(X509_getm_notAfter(cert), 31536000L) == NULL ||
        X509_set_pubkey(cert, pkey) != 1) {
        goto done;
    }
    name = X509_NAME_new();
    if (name == NULL ||
        X509_NAME_add_entry_by_txt(
            name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0) !=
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

static SSL_CTX *tls_server_ctx_new(const char *sni)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    const char *cert_file = getenv("JNET_TLS_CERT");
    const char *key_file = getenv("JNET_TLS_KEY");

    if (ctx == NULL) {
        return NULL;
    }
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_alpn_select_cb(ctx, tls_alpn_select_cb, NULL);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    if ((cert_file != NULL && cert_file[0] != '\0') ||
        (key_file != NULL && key_file[0] != '\0')) {
        if (cert_file == NULL || key_file == NULL ||
            cert_file[0] == '\0' || key_file[0] == '\0' ||
            SSL_CTX_use_certificate_chain_file(ctx, cert_file) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(ctx) != 1) {
            SSL_CTX_free(ctx);
            return NULL;
        }
    } else if (tls_make_ephemeral_cert(ctx, sni) != 0) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

static SSL_CTX *tls_client_ctx_new(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());

    if (ctx == NULL) {
        return NULL;
    }
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    /* Peer authentication is done by the jnet link handshake inside TLS. */
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    return ctx;
}

static int tls_attach_ssl(tls_conn *conn, SSL_CTX *ctx, int server)
{
    SSL *ssl = SSL_new(ctx);
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());

    if (ssl == NULL || rbio == NULL || wbio == NULL) {
        SSL_free(ssl);
        BIO_free(rbio);
        BIO_free(wbio);
        return -1;
    }
    BIO_set_mem_eof_return(rbio, -1);
    BIO_set_mem_eof_return(wbio, -1);
    SSL_set_bio(ssl, rbio, wbio);
    if (server) {
        SSL_set_accept_state(ssl);
    } else {
        SSL_set_connect_state(ssl);
        if (conn->sni[0] != '\0') {
            (void)SSL_set_tlsext_host_name(ssl, conn->sni);
        }
        if (conn->alpn_len != 0 &&
            SSL_set_alpn_protos(ssl, conn->alpn,
                                (unsigned int)conn->alpn_len) != 0) {
            SSL_free(ssl);
            return -1;
        }
    }
    conn->ssl = ssl;
    conn->rbio = rbio;
    conn->wbio = wbio;
    return 0;
}

static jnet_reactor *tls_reactor(const tls_conn *conn)
{
    return conn->reactor;
}

static void tls_cancel_timer(tls_conn *conn, jnet_reactor_handle *timer)
{
    if (*timer != 0) {
        (void)jnet_reactor_cancel_timer(tls_reactor(conn), *timer);
        *timer = 0;
    }
}

static void tls_set_failed(tls_conn *conn, int error)
{
    if (!conn->failed) {
        conn->failed = 1;
        conn->error = error;
    }
}

static int tls_output_pending(const tls_conn *conn)
{
    if (conn->out_off < conn->out_len) {
        return 1;
    }
    return conn->wbio != NULL && BIO_pending(conn->wbio) > 0;
}

static void tls_update_events(tls_conn *conn)
{
    int events;

    if (conn->handle == 0 || conn->sock == JNET_SOCKET_INVALID) {
        return;
    }
    if (conn->connecting) {
        events = JNET_REACTOR_WRITE;
    } else {
        events = 0;
        if (!conn->fallback && !conn->close_after_flush) {
            events |= JNET_REACTOR_READ;
        }
        if (tls_output_pending(conn)) {
            events |= JNET_REACTOR_WRITE;
        }
        if (events == 0) {
            events = JNET_REACTOR_WRITE;
        }
    }
    (void)jnet_reactor_update(tls_reactor(conn), conn->handle, events);
}

static int tls_pump_out(tls_conn *conn)
{
    if (conn->ssl == NULL || conn->wbio == NULL ||
        conn->sock == JNET_SOCKET_INVALID) {
        return 0;
    }
    for (;;) {
        if (conn->out_off == conn->out_len) {
            conn->out_off = 0;
            conn->out_len = 0;
        } else if (conn->out_off != 0) {
            memmove(conn->out, conn->out + conn->out_off,
                    conn->out_len - conn->out_off);
            conn->out_len -= conn->out_off;
            conn->out_off = 0;
        }
        while (BIO_pending(conn->wbio) > 0) {
            size_t space = conn->out_cap - conn->out_len;
            size_t pending = BIO_pending(conn->wbio);
            int want;
            int got;

            if (space == 0) {
                break;
            }
            if (pending > space) {
                pending = space;
            }
            if (pending > (size_t)INT_MAX) {
                pending = (size_t)INT_MAX;
            }
            want = (int)pending;
            got = BIO_read(conn->wbio, conn->out + conn->out_len, want);
            if (got <= 0) {
                break;
            }
            conn->out_len += (size_t)got;
        }
        while (conn->out_off < conn->out_len) {
            size_t written = 0;
            jnet_status status = jnet_socket_write(
                conn->sock, conn->out + conn->out_off,
                conn->out_len - conn->out_off, &written);

            if (status == JNET_ERR_AGAIN) {
                break;
            }
            if (status != JNET_OK || written == 0) {
                tls_set_failed(conn, JNET_ERR_IO);
                return -1;
            }
            conn->out_off += written;
        }
        if (conn->out_off == conn->out_len) {
            conn->out_off = 0;
            conn->out_len = 0;
        }
        if (BIO_pending(conn->wbio) == 0) {
            break;
        }
        if (conn->out_off == 0 && conn->out_len >= conn->out_cap) {
            break;
        }
    }
    tls_update_events(conn);
    return 0;
}

static int tls_write_app(tls_conn *conn, const uint8_t *data, size_t len)
{
    size_t off = 0;

    if (conn->ssl == NULL) {
        tls_set_failed(conn, JNET_ERR_INVALID);
        return -1;
    }
    while (off < len) {
        size_t remaining = len - off;
        int chunk = remaining > (size_t)INT_MAX ? INT_MAX : (int)remaining;
        int written = SSL_write(conn->ssl, data + off, chunk);

        if (written > 0) {
            off += (size_t)written;
            continue;
        }
        tls_set_failed(conn, JNET_ERR_IO);
        return -1;
    }
    return tls_pump_out(conn);
}

static void tls_disarm_handshake(tls_conn *conn)
{
    tls_cancel_timer(conn, &conn->handshake_timer);
}

static void tls_handshake_event(void *ctx, jnet_reactor_handle handle)
{
    tls_conn *conn = (tls_conn *)ctx;

    (void)handle;
    conn->handshake_timer = 0;
    if (!conn->established) {
        tls_set_failed(conn, JNET_ERR_TIMEOUT);
        tls_finish_failure(conn, JNET_ERR_TIMEOUT);
    }
}

static void tls_arm_handshake(tls_conn *conn)
{
    tls_disarm_handshake(conn);
    if (conn->handshake_ms == 0) {
        return;
    }
    (void)jnet_reactor_add_timer(tls_reactor(conn), conn->handshake_ms,
                                 tls_handshake_event, conn,
                                 &conn->handshake_timer);
}

static void tls_idle_event(void *ctx, jnet_reactor_handle handle)
{
    tls_conn *conn = (tls_conn *)ctx;

    (void)handle;
    conn->idle_timer = 0;
    tls_set_failed(conn, JNET_ERR_TIMEOUT);
    tls_finish_failure(conn, JNET_ERR_TIMEOUT);
}

static void tls_arm_idle(tls_conn *conn)
{
    if (!conn->established || conn->idle_ms == 0) {
        return;
    }
    tls_cancel_timer(conn, &conn->idle_timer);
    (void)jnet_reactor_add_timer(tls_reactor(conn), conn->idle_ms,
                                 tls_idle_event, conn, &conn->idle_timer);
}

static void tls_teardown_attempt(tls_conn *conn)
{
    tls_cancel_timer(conn, &conn->handshake_timer);
    tls_cancel_timer(conn, &conn->idle_timer);
    tls_cancel_timer(conn, &conn->rekey_timer);
    tls_cancel_timer(conn, &conn->keepalive_timer);
    if (conn->handle != 0) {
        (void)jnet_reactor_remove(tls_reactor(conn), conn->handle);
        conn->handle = 0;
    }
    if (conn->sock != JNET_SOCKET_INVALID) {
        jnet_socket_close(conn->sock);
        conn->sock = JNET_SOCKET_INVALID;
    }
    if (conn->ssl != NULL) {
        SSL_free(conn->ssl);
        conn->ssl = NULL;
        conn->rbio = NULL;
        conn->wbio = NULL;
    }
    if (conn->link != NULL) {
        jnet_link_destroy(conn->link);
        conn->link = NULL;
    }
    jnet_stream_free(&conn->stream);
    conn->out_len = 0;
    conn->out_off = 0;
    conn->connecting = 0;
    conn->tls_ready = 0;
    conn->link_hello_sent = 0;
    conn->established = 0;
    conn->was_established = 0;
    conn->accepted = 0;
    conn->fallback = 0;
    conn->close_after_flush = 0;
    conn->rekey_inflight = 0;
    conn->failed = 0;
    conn->error = 0;
}

static void tls_free_buffers(tls_conn *conn)
{
    free(conn->out);
    free(conn->rxbuf);
    free(conn->plain);
    free(conn->scratch);
    conn->out = NULL;
    conn->rxbuf = NULL;
    conn->plain = NULL;
    conn->scratch = NULL;
}

static void tls_free_conn(tls_conn *conn)
{
    if (conn == NULL) {
        return;
    }
    conn->running = 0;
    tls_cancel_timer(conn, &conn->reconnect_timer);
    tls_teardown_attempt(conn);
    tls_free_buffers(conn);
    if (conn->pub != NULL) {
        conn->pub->state = NULL;
        free(conn->pub);
        conn->pub = NULL;
    }
    free(conn);
}

static int tls_alloc_buffers(tls_conn *conn)
{
    conn->out_cap = TLS_OUT_CAP;
    conn->out = (uint8_t *)malloc(conn->out_cap);
    conn->rxbuf = (uint8_t *)malloc(TLS_RX_CAP);
    conn->plain = (uint8_t *)malloc(JNET_LINK_MAX_PAYLOAD);
    conn->scratch = (uint8_t *)malloc(JNET_LINK_MAX_FRAME);
    if (conn->out == NULL || conn->rxbuf == NULL || conn->plain == NULL ||
        conn->scratch == NULL) {
        tls_free_buffers(conn);
        return JNET_ERR_NOMEM;
    }
    return JNET_OK;
}

static jnet_status tls_session_start(tls_conn *conn)
{
    jnet_link_config lc;
    jnet_status status;

    lc = jnet_link_config_default(conn->cfg.identity, conn->outbound ? 1 : 0);
    if (conn->cfg.kem_alg != JNET_ALG_NONE) {
        lc.kem_alg = conn->cfg.kem_alg;
    }
    if (conn->cfg.aead_alg != JNET_ALG_NONE) {
        lc.aead_alg = conn->cfg.aead_alg;
    }
    if (conn->cfg.hash_alg != JNET_ALG_NONE) {
        lc.hash_alg = conn->cfg.hash_alg;
    }
    if (conn->cfg.kdf_alg != JNET_ALG_NONE) {
        lc.kdf_alg = conn->cfg.kdf_alg;
    }
    status = jnet_link_create(&lc, &conn->link);
    if (status != JNET_OK) {
        return status;
    }
    status = jnet_stream_init(&conn->stream, TLS_STREAM_CAP);
    if (status != JNET_OK) {
        jnet_link_destroy(conn->link);
        conn->link = NULL;
        return status;
    }
    return JNET_OK;
}

static int tls_setup_client(tls_conn *conn)
{
    SSL_CTX *ctx;
    const char *sni = tls_env("JNET_TLS_SNI", TLS_DEFAULT_SNI);
    const char *alpn = tls_env("JNET_TLS_ALPN", TLS_DEFAULT_ALPN);

    snprintf(conn->sni, sizeof(conn->sni), "%s", sni);
    if (tls_alpn_parse(alpn, conn->alpn, sizeof(conn->alpn),
                       &conn->alpn_len) != 0) {
        return -1;
    }
    ctx = tls_client_ctx_new();
    if (ctx == NULL) {
        return -1;
    }
    if (tls_attach_ssl(conn, ctx, 0) != 0) {
        SSL_CTX_free(ctx);
        return -1;
    }
    SSL_CTX_free(ctx);
    return 0;
}

static void tls_rekey_event(void *ctx, jnet_reactor_handle handle);

static void tls_arm_rekey(tls_conn *conn, jnet_time_ms delay)
{
    tls_cancel_timer(conn, &conn->rekey_timer);
    if (!conn->outbound || !conn->established || !conn->running ||
        delay == 0) {
        return;
    }
    (void)jnet_reactor_add_timer(tls_reactor(conn), delay, tls_rekey_event,
                                 conn, &conn->rekey_timer);
}

static void tls_mark_established(tls_conn *conn)
{
    if (conn->established) {
        return;
    }
    if (jnet_link_get_state(conn->link) != JNET_LINK_ESTABLISHED) {
        return;
    }
    conn->established = 1;
    conn->was_established = 1;
    tls_disarm_handshake(conn);
    tls_arm_idle(conn);
    if (conn->outbound) {
        conn->backoff_ms = conn->reconnect_ms;
        tls_schedule_keepalive(conn);
        tls_arm_rekey(conn, conn->rekey_ms);
    }
    if (conn->cfg.on_state != NULL) {
        conn->in_callback++;
        conn->cfg.on_state(conn->cfg.ctx, jnet_link_peer_id(conn->link), 1);
        conn->in_callback--;
    }
}

static void tls_rekey_event(void *ctx, jnet_reactor_handle handle)
{
    tls_conn *conn = (tls_conn *)ctx;
    size_t frame_len = JNET_LINK_MAX_FRAME;
    jnet_status status;

    (void)handle;
    conn->rekey_timer = 0;
    if (!conn->established || !conn->outbound || !conn->running ||
        conn->link == NULL) {
        return;
    }
    if (conn->rekey_inflight && !jnet_link_rekey_pending(conn->link)) {
        conn->rekey_inflight = 0;
        tls_arm_rekey(conn, conn->rekey_ms);
        return;
    }
    status = jnet_link_rekey_start(conn->link, conn->scratch, &frame_len);
    if (status == JNET_OK) {
        if (tls_write_app(conn, conn->scratch, frame_len) != 0) {
            tls_finish_failure(conn, conn->error != 0 ? conn->error
                                                      : JNET_ERR_IO);
            return;
        }
    } else if (status != JNET_ERR_AGAIN) {
        tls_arm_rekey(conn, conn->rekey_ms != 0 ? conn->rekey_ms
                                                : TLS_REKEY_RETRY_MS);
        return;
    }
    conn->rekey_inflight = jnet_link_rekey_pending(conn->link);
    tls_arm_rekey(conn, conn->rekey_inflight ? TLS_REKEY_RETRY_MS
                                             : conn->rekey_ms);
}

static void tls_keepalive_event(void *ctx, jnet_reactor_handle handle)
{
    tls_conn *conn = (tls_conn *)ctx;
    jnet_status status;

    (void)handle;
    conn->keepalive_timer = 0;
    if (!conn->running || !conn->established || !conn->outbound) {
        return;
    }
    status = jnet_transport_keepalive(conn->pub);
    if (status != JNET_OK) {
        return;
    }
    tls_schedule_keepalive(conn);
}

static void tls_schedule_keepalive(tls_conn *conn)
{
    if (!conn->outbound || !conn->running || !conn->established ||
        conn->keepalive_ms == 0 || conn->keepalive_timer != 0) {
        return;
    }
    (void)jnet_reactor_add_timer(tls_reactor(conn), conn->keepalive_ms,
                                 tls_keepalive_event, conn,
                                 &conn->keepalive_timer);
}

static void tls_reconnect_event(void *ctx, jnet_reactor_handle handle)
{
    tls_conn *conn = (tls_conn *)ctx;

    (void)handle;
    conn->reconnect_timer = 0;
    if (!conn->running) {
        return;
    }
    tls_start_connect(conn);
}

static void tls_schedule_reconnect(tls_conn *conn)
{
    jnet_time_ms delay;
    uint32_t jitter = 0;

    if (!conn->running || conn->reconnect_timer != 0) {
        return;
    }
    delay = conn->backoff_ms != 0 ? conn->backoff_ms : conn->reconnect_ms;
    if (delay == 0) {
        delay = TLS_DEFAULT_RECONNECT_MS;
    }
    if (jnet_crypto_random((uint8_t *)&jitter, sizeof(jitter)) == JNET_OK) {
        delay += (jnet_time_ms)(jitter % (delay / 4u + 1u));
    }
    if (jnet_reactor_add_timer(tls_reactor(conn), delay, tls_reconnect_event,
                               conn, &conn->reconnect_timer) != JNET_OK) {
        conn->reconnect_timer = 0;
        return;
    }
    if (conn->backoff_ms < conn->reconnect_max_ms) {
        conn->backoff_ms *= 2;
        if (conn->backoff_ms > conn->reconnect_max_ms) {
            conn->backoff_ms = conn->reconnect_max_ms;
        }
    }
}

static void tls_finish_failure(tls_conn *conn, int error)
{
    int outbound;
    int notify_close;
    int have_peer = 0;
    jnet_node_id peer;
    void *user_ctx;
    jnet_transport_close_cb close_cb;

    if (conn == NULL || conn->in_finish) {
        return;
    }
    conn->in_finish = 1;
    outbound = conn->outbound;
    notify_close = outbound ? conn->was_established
                            : (conn->accepted && !conn->fallback);
    user_ctx = conn->cfg.ctx;
    close_cb = conn->cfg.on_close;
    memset(&peer, 0, sizeof(peer));
    if (notify_close && conn->link != NULL) {
        const jnet_node_id *peer_id = jnet_link_peer_id(conn->link);

        if (peer_id != NULL) {
            peer = *peer_id;
            have_peer = 1;
        }
    }
    tls_teardown_attempt(conn);
    if (notify_close && close_cb != NULL) {
        conn->in_callback++;
        close_cb(user_ctx, have_peer ? &peer : NULL, error);
        conn->in_callback--;
    }
    if (!outbound || conn->destroy_requested) {
        conn->in_finish = 0;
        tls_free_conn(conn);
        return;
    }
    conn->in_finish = 0;
    if (conn->running) {
        tls_schedule_reconnect(conn);
    }
}

static void tls_fail_maybe_finish(tls_conn *conn, int error)
{
    tls_set_failed(conn, error);
    if (conn->in_callback == 0 && !conn->in_finish) {
        tls_finish_failure(conn, conn->error);
    }
}

static int tls_handshake_step(tls_conn *conn)
{
    int ret = SSL_do_handshake(conn->ssl);

    if (ret == 1) {
        conn->tls_ready = 1;
        if (tls_pump_out(conn) != 0) {
            return -1;
        }
        if (conn->outbound && !conn->link_hello_sent) {
            size_t hello_len = JNET_LINK_MAX_FRAME;
            jnet_status status =
                jnet_link_start(conn->link, conn->scratch, &hello_len);

            if (status != JNET_OK) {
                tls_set_failed(conn, status);
                return -1;
            }
            conn->link_hello_sent = 1;
            if (tls_write_app(conn, conn->scratch, hello_len) != 0) {
                return -1;
            }
        }
        return 0;
    }
    {
        int err = SSL_get_error(conn->ssl, ret);

        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            return tls_pump_out(conn);
        }
    }
    tls_set_failed(conn, JNET_ERR_AUTH);
    return -1;
}

static int tls_send_fallback(tls_conn *conn)
{
    static const char page[] =
        "<!doctype html><html><head><title>Welcome</title></head>"
        "<body><h1>Welcome</h1><p>The service is available.</p></body>"
        "</html>\n";
    /* Minimal HTTP/2 server preface: empty SETTINGS + GOAWAY(NO_ERROR). */
    static const uint8_t h2_fallback[] = {
        0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x08, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    const unsigned char *alpn = NULL;
    unsigned int alpn_len = 0;
    char response[1024];
    int n;

    conn->fallback = 1;
    SSL_get0_alpn_selected(conn->ssl, &alpn, &alpn_len);
    if (alpn != NULL && alpn_len == 2u && memcmp(alpn, "h2", 2) == 0) {
        if (tls_write_app(conn, h2_fallback, sizeof(h2_fallback)) != 0) {
            return -1;
        }
        conn->close_after_flush = 1;
        return 0;
    }
    n = snprintf(response, sizeof(response),
                 "HTTP/1.1 200 OK\r\nServer: nginx\r\n"
                 "Content-Type: text/html; charset=utf-8\r\n"
                 "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 sizeof(page) - 1u, page);
    if (n <= 0 || (size_t)n >= sizeof(response)) {
        tls_set_failed(conn, JNET_ERR_LIMIT);
        return -1;
    }
    if (tls_write_app(conn, (const uint8_t *)response, (size_t)n) != 0) {
        return -1;
    }
    conn->close_after_flush = 1;
    return 0;
}

static int tls_process_frames(tls_conn *conn)
{
    for (;;) {
        const uint8_t *frame = NULL;
        size_t frame_len = 0;
        jnet_status status =
            jnet_stream_next(&conn->stream, &frame, &frame_len);

        if (status == JNET_ERR_AGAIN) {
            return 0;
        }
        if (status != JNET_OK) {
            tls_set_failed(conn, JNET_ERR_PROTOCOL);
            return -1;
        }
        if (conn->established) {
            size_t plain_len = JNET_LINK_MAX_PAYLOAD;

            status = jnet_link_open(conn->link, frame, frame_len,
                                    conn->plain, &plain_len);
            if (status == JNET_OK) {
                size_t control_len = JNET_LINK_MAX_FRAME;

                if (jnet_link_take_control(conn->link, conn->scratch,
                                           &control_len) == JNET_OK &&
                    control_len != 0) {
                    if (tls_write_app(conn, conn->scratch, control_len) != 0) {
                        return -1;
                    }
                }
            }
            if (status == JNET_OK && plain_len != 0 &&
                conn->cfg.on_message != NULL) {
                const jnet_node_id *peer = jnet_link_peer_id(conn->link);

                conn->in_callback++;
                conn->cfg.on_message(conn->cfg.ctx, peer, conn->plain,
                                     plain_len);
                conn->in_callback--;
            }
        } else {
            size_t reply_len = JNET_LINK_MAX_FRAME;

            status = jnet_link_receive(conn->link, frame, frame_len,
                                       conn->scratch, &reply_len);
            if (status == JNET_OK && reply_len != 0) {
                if (tls_write_app(conn, conn->scratch, reply_len) != 0) {
                    return -1;
                }
            }
            if (status == JNET_OK) {
                tls_mark_established(conn);
            }
        }
        if (status != JNET_OK) {
            tls_set_failed(conn, JNET_ERR_PROTOCOL);
            return -1;
        }
        tls_arm_idle(conn);
        (void)jnet_stream_consume(&conn->stream, frame_len);
        if (conn->destroy_requested) {
            return 0;
        }
        if (conn->failed) {
            return -1;
        }
    }
}

static int tls_inbound_detect(tls_conn *conn)
{
    void *user_ctx;
    uint8_t first;
    uint8_t second;
    size_t len = conn->stream.len;

    if (len == 0) {
        return 0;
    }
    first = conn->stream.buf[0];
    if (first != JNET_WIRE_MAGIC0) {
        if (!conn->fallback_enabled) {
            tls_set_failed(conn, JNET_ERR_AUTH);
            return -1;
        }
        return tls_send_fallback(conn);
    }
    if (len < 2u) {
        return 0;
    }
    second = conn->stream.buf[1];
    if (second != JNET_WIRE_MAGIC1) {
        if (!conn->fallback_enabled) {
            tls_set_failed(conn, JNET_ERR_AUTH);
            return -1;
        }
        return tls_send_fallback(conn);
    }
    user_ctx = conn->accept_cb != NULL
                   ? conn->accept_cb(conn->accept_ctx, conn->pub)
                   : NULL;
    if (user_ctx == NULL) {
        tls_set_failed(conn, JNET_ERR_AUTH);
        return -1;
    }
    conn->cfg.ctx = user_ctx;
    conn->accepted = 1;
    if (conn->destroy_requested) {
        return 0;
    }
    return tls_process_frames(conn);
}

static int tls_handle_app(tls_conn *conn, const uint8_t *data, size_t len)
{
    if (conn->fallback) {
        return 0;
    }
    if (jnet_stream_append(&conn->stream, data, len) != JNET_OK) {
        tls_set_failed(conn, JNET_ERR_LIMIT);
        return -1;
    }
    if (!conn->outbound && !conn->accepted) {
        return tls_inbound_detect(conn);
    }
    return tls_process_frames(conn);
}

static int tls_read_app(tls_conn *conn)
{
    for (;;) {
        int got = SSL_read(conn->ssl, conn->rxbuf, (int)TLS_RX_CAP);
        int err;

        if (got > 0) {
            if (tls_handle_app(conn, conn->rxbuf, (size_t)got) != 0) {
                return -1;
            }
            if (conn->destroy_requested) {
                return 0;
            }
            if (conn->failed || conn->fallback || conn->close_after_flush) {
                return conn->failed ? -1 : 0;
            }
            if (tls_pump_out(conn) != 0) {
                return -1;
            }
            continue;
        }
        err = SSL_get_error(conn->ssl, got);
        if (err == SSL_ERROR_WANT_READ) {
            return tls_pump_out(conn);
        }
        if (err == SSL_ERROR_WANT_WRITE) {
            if (tls_pump_out(conn) != 0) {
                return -1;
            }
            if (conn->wbio != NULL && BIO_pending(conn->wbio) > 0) {
                return 0;
            }
            continue;
        }
        if (err == SSL_ERROR_ZERO_RETURN) {
            tls_set_failed(conn, JNET_ERR_IO);
            return -1;
        }
        tls_set_failed(conn, JNET_ERR_PROTOCOL);
        return -1;
    }
}

static void tls_on_readable(tls_conn *conn)
{
    for (;;) {
        size_t got = 0;
        jnet_status status = jnet_socket_read(conn->sock, conn->rxbuf,
                                              TLS_RX_CAP, &got);

        if (status == JNET_ERR_AGAIN) {
            tls_update_events(conn);
            return;
        }
        if (status != JNET_OK || got == 0) {
            tls_set_failed(conn, JNET_ERR_IO);
            return;
        }
        if (BIO_write(conn->rbio, conn->rxbuf, (int)got) != (int)got) {
            tls_set_failed(conn, JNET_ERR_IO);
            return;
        }
        if (!conn->tls_ready) {
            if (tls_handshake_step(conn) != 0) {
                return;
            }
        }
        if (conn->tls_ready && !conn->fallback) {
            if (tls_read_app(conn) != 0) {
                return;
            }
        }
        if (conn->destroy_requested || conn->failed || conn->fallback ||
            conn->close_after_flush) {
            return;
        }
    }
}

static void tls_on_writable(tls_conn *conn)
{
    if (!conn->tls_ready) {
        (void)tls_handshake_step(conn);
        return;
    }
    if (tls_pump_out(conn) != 0) {
        return;
    }
    if (conn->tls_ready && !conn->failed && !conn->fallback &&
        !conn->close_after_flush && conn->ssl != NULL) {
        (void)tls_read_app(conn);
    }
}

static void tls_connect_finish(tls_conn *conn)
{
    jnet_status status = jnet_socket_connect_finish(conn->sock);

    if (status == JNET_ERR_AGAIN) {
        return;
    }
    if (status != JNET_OK) {
        tls_set_failed(conn, JNET_ERR_IO);
        return;
    }
    conn->connecting = 0;
    if (tls_setup_client(conn) != 0) {
        tls_set_failed(conn, JNET_ERR_IO);
        return;
    }
    (void)tls_handshake_step(conn);
}

static void tls_conn_event(void *ctx, jnet_reactor_handle handle, int events)
{
    tls_conn *conn = (tls_conn *)ctx;

    (void)handle;
    if (conn->in_finish || conn->destroy_requested) {
        return;
    }
    if ((events & JNET_REACTOR_ERROR) != 0) {
        tls_set_failed(conn, JNET_ERR_IO);
    } else if (conn->connecting) {
        if ((events & JNET_REACTOR_WRITE) != 0) {
            tls_connect_finish(conn);
        }
    } else {
        if ((events & JNET_REACTOR_READ) != 0 && !conn->fallback) {
            tls_on_readable(conn);
        }
        if (!conn->failed && (events & JNET_REACTOR_WRITE) != 0) {
            tls_on_writable(conn);
        }
    }
    if (conn->failed) {
        tls_finish_failure(conn, conn->error);
        return;
    }
    if (conn->destroy_requested) {
        tls_free_conn(conn);
        return;
    }
    if (conn->close_after_flush && !tls_output_pending(conn)) {
        tls_free_conn(conn);
        return;
    }
    tls_update_events(conn);
}

static void tls_start_connect(tls_conn *conn)
{
    jnet_status status;

    if (!conn->running) {
        return;
    }
    tls_teardown_attempt(conn);
    status = tls_session_start(conn);
    if (status != JNET_OK) {
        tls_fail_maybe_finish(conn, status);
        return;
    }
    conn->sock = jnet_socket_create_tcp();
    if (conn->sock == JNET_SOCKET_INVALID) {
        tls_fail_maybe_finish(conn, JNET_ERR_IO);
        return;
    }
    if (jnet_socket_set_nonblock(conn->sock, 1) != JNET_OK) {
        tls_fail_maybe_finish(conn, JNET_ERR_IO);
        return;
    }
    tls_arm_handshake(conn);
    status = jnet_socket_connect_start(conn->sock, conn->host, conn->port);
    if (status == JNET_ERR_AGAIN) {
        conn->connecting = 1;
        if (jnet_reactor_add(tls_reactor(conn), conn->sock,
                             JNET_REACTOR_WRITE, tls_conn_event, conn,
                             &conn->handle) != JNET_OK) {
            conn->handle = 0;
            tls_fail_maybe_finish(conn, JNET_ERR_IO);
        }
        return;
    }
    if (status != JNET_OK) {
        tls_fail_maybe_finish(conn, JNET_ERR_IO);
        return;
    }
    if (jnet_reactor_add(tls_reactor(conn), conn->sock, JNET_REACTOR_READ,
                         tls_conn_event, conn, &conn->handle) != JNET_OK) {
        conn->handle = 0;
        tls_fail_maybe_finish(conn, JNET_ERR_IO);
        return;
    }
    if (tls_setup_client(conn) != 0) {
        tls_fail_maybe_finish(conn, JNET_ERR_IO);
        return;
    }
    if (tls_handshake_step(conn) != 0) {
        if (conn->in_callback == 0 && !conn->in_finish) {
            tls_finish_failure(conn, conn->error != 0 ? conn->error
                                                      : JNET_ERR_IO);
        }
        return;
    }
    tls_update_events(conn);
}

static jnet_status tls_connect(const jnet_transport_conn_config *config,
                               jnet_transport_conn **out)
{
    tls_conn *conn;
    jnet_transport_conn *pub;
    jnet_status status;

    if (config == NULL || out == NULL || config->reactor == NULL ||
        config->identity == NULL || config->host == NULL ||
        config->host[0] == '\0' || config->port == 0) {
        return JNET_ERR_INVALID;
    }
    if (strlen(config->host) >= sizeof(conn->host)) {
        return JNET_ERR_LIMIT;
    }
    conn = (tls_conn *)calloc(1, sizeof(*conn));
    pub = (jnet_transport_conn *)calloc(1, sizeof(*pub));
    if (conn == NULL || pub == NULL) {
        free(conn);
        free(pub);
        return JNET_ERR_NOMEM;
    }
    conn->pub = pub;
    conn->reactor = config->reactor;
    conn->sock = JNET_SOCKET_INVALID;
    conn->cfg = *config;
    snprintf(conn->host, sizeof(conn->host), "%s", config->host);
    conn->port = config->port;
    conn->outbound = 1;
    conn->running = 1;
    conn->handshake_ms = config->handshake_timeout_ms != 0
                             ? config->handshake_timeout_ms
                             : TLS_DEFAULT_HANDSHAKE_MS;
    conn->idle_ms = config->idle_timeout_ms;
    conn->rekey_ms = config->rekey_interval_ms;
    conn->keepalive_ms = config->keepalive_ms;
    conn->reconnect_ms = config->reconnect_ms != 0
                             ? config->reconnect_ms
                             : TLS_DEFAULT_RECONNECT_MS;
    conn->reconnect_max_ms = config->reconnect_max_ms != 0
                                 ? config->reconnect_max_ms
                                 : TLS_DEFAULT_RECONNECT_MAX_MS;
    if (conn->reconnect_max_ms < conn->reconnect_ms) {
        conn->reconnect_max_ms = conn->reconnect_ms;
    }
    conn->backoff_ms = conn->reconnect_ms;
    pub->ops = jnet_transport_tls();
    pub->state = conn;
    status = tls_alloc_buffers(conn);
    if (status != JNET_OK) {
        tls_free_conn(conn);
        return status;
    }
    tls_start_connect(conn);
    *out = pub;
    return JNET_OK;
}

static void tls_conn_destroy_public(jnet_transport_conn *pub)
{
    tls_conn *conn;

    if (pub == NULL) {
        return;
    }
    conn = (tls_conn *)pub->state;
    if (conn == NULL) {
        free(pub);
        return;
    }
    if (conn->in_callback || conn->in_finish) {
        conn->destroy_requested = 1;
        conn->running = 0;
        return;
    }
    tls_free_conn(conn);
}

static jnet_status tls_conn_send(jnet_transport_conn *pub, const uint8_t *data,
                                 size_t len)
{
    tls_conn *conn;
    const uint8_t *cursor = data;
    size_t limit;
    size_t remaining;
    size_t frames;
    size_t pending;

    if (pub == NULL || pub->state == NULL) {
        return JNET_ERR_INVALID;
    }
    conn = (tls_conn *)pub->state;
    if (conn->fallback || conn->destroy_requested) {
        return JNET_ERR_INVALID;
    }
    if ((data == NULL && len != 0) || conn->link == NULL) {
        return JNET_ERR_INVALID;
    }
    if (!conn->established || conn->ssl == NULL) {
        return JNET_ERR_AGAIN;
    }
    limit = jnet_link_max_send(conn->link);
    if (limit == 0) {
        return JNET_ERR_INVALID;
    }
    frames = len == 0 ? 1u : (len + limit - 1u) / limit;
    pending = conn->out_len - conn->out_off;
    if (tls_output_pending(conn) && conn->wbio != NULL) {
        size_t wb = BIO_pending(conn->wbio);

        if (wb > conn->out_cap - pending) {
            return JNET_ERR_AGAIN;
        }
        pending += wb;
    }
    if (pending >= conn->out_cap ||
        frames > (conn->out_cap - pending) / (JNET_LINK_MAX_FRAME + 256u)) {
        return JNET_ERR_AGAIN;
    }
    remaining = len;
    do {
        size_t chunk = remaining < limit ? remaining : limit;
        size_t frame_len = JNET_LINK_MAX_FRAME;
        jnet_status status;

        status = jnet_link_send(conn->link, cursor, chunk, conn->scratch,
                                &frame_len);
        if (status != JNET_OK) {
            return status;
        }
        if (tls_write_app(conn, conn->scratch, frame_len) != 0) {
            int error = conn->error != 0 ? conn->error : JNET_ERR_IO;

            tls_fail_maybe_finish(conn, error);
            return error;
        }
        if (conn->destroy_requested) {
            return JNET_ERR_IO;
        }
        if (chunk != 0) {
            cursor += chunk;
            remaining -= chunk;
        }
    } while (remaining != 0);
    return JNET_OK;
}

static jnet_status tls_conn_keepalive(jnet_transport_conn *pub)
{
    tls_conn *conn;
    size_t frame_len = JNET_LINK_MAX_FRAME;
    jnet_status status;

    if (pub == NULL || pub->state == NULL) {
        return JNET_ERR_INVALID;
    }
    conn = (tls_conn *)pub->state;
    if (conn->link == NULL || !conn->established || conn->ssl == NULL) {
        return JNET_ERR_INVALID;
    }
    if (conn->out_len - conn->out_off >=
        conn->out_cap - JNET_LINK_MAX_FRAME) {
        return JNET_ERR_AGAIN;
    }
    status = jnet_link_send(conn->link, NULL, 0, conn->scratch, &frame_len);
    if (status != JNET_OK) {
        return status;
    }
    if (tls_write_app(conn, conn->scratch, frame_len) != 0) {
        int error = conn->error != 0 ? conn->error : JNET_ERR_IO;

        tls_fail_maybe_finish(conn, error);
        return error;
    }
    return JNET_OK;
}

static const jnet_node_id *tls_conn_peer_id(const jnet_transport_conn *pub)
{
    const tls_conn *conn;

    if (pub == NULL || pub->state == NULL) {
        return NULL;
    }
    conn = (const tls_conn *)pub->state;
    return conn->link != NULL ? jnet_link_peer_id(conn->link) : NULL;
}

static uint16_t tls_conn_epoch(const jnet_transport_conn *pub)
{
    const tls_conn *conn;

    if (pub == NULL || pub->state == NULL) {
        return 0;
    }
    conn = (const tls_conn *)pub->state;
    return conn->link != NULL ? jnet_link_epoch(conn->link) : 0;
}

static jnet_status tls_conn_peer_key(const jnet_transport_conn *pub,
                                     uint8_t *sig_pk, size_t *sig_len,
                                     uint8_t *pq_pk, size_t *pq_len)
{
    const tls_conn *conn;

    if (pub == NULL || pub->state == NULL) {
        return JNET_ERR_INVALID;
    }
    conn = (const tls_conn *)pub->state;
    if (conn->link == NULL) {
        return JNET_ERR_INVALID;
    }
    return jnet_link_peer_key(conn->link, sig_pk, sig_len, pq_pk, pq_len);
}

static void tls_conn_stats(const jnet_transport_conn *pub,
                           jnet_transport_stats *out)
{
    (void)pub;
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
}

static int tls_conn_reconnecting(const jnet_transport_conn *pub)
{
    const tls_conn *conn;

    if (pub == NULL || pub->state == NULL) {
        return 0;
    }
    conn = (const tls_conn *)pub->state;
    return conn->outbound;
}

static jnet_status tls_conn_remote_addr(const jnet_transport_conn *pub,
                                        char *ip, size_t ip_cap,
                                        uint16_t *port)
{
    const tls_conn *conn;

    if (pub == NULL || pub->state == NULL || ip == NULL || ip_cap == 0 ||
        port == NULL) {
        return JNET_ERR_INVALID;
    }
    conn = (const tls_conn *)pub->state;
    if (conn->sock != JNET_SOCKET_INVALID &&
        jnet_socket_remote_addr(conn->sock, ip, ip_cap, port) == JNET_OK) {
        return JNET_OK;
    }
    if (conn->outbound && conn->host[0] != '\0' && conn->port != 0) {
        snprintf(ip, ip_cap, "%s", conn->host);
        *port = conn->port;
        return JNET_OK;
    }
    return JNET_ERR_NOT_FOUND;
}

static jnet_status tls_inbound_new(tls_listener *listener, jnet_socket sock)
{
    tls_conn *conn;
    jnet_transport_conn *pub;
    jnet_status status;

    conn = (tls_conn *)calloc(1, sizeof(*conn));
    pub = (jnet_transport_conn *)calloc(1, sizeof(*pub));
    if (conn == NULL || pub == NULL) {
        free(conn);
        free(pub);
        jnet_socket_close(sock);
        return JNET_ERR_NOMEM;
    }
    conn->pub = pub;
    conn->reactor = listener->cfg.reactor;
    conn->sock = sock;
    conn->outbound = 0;
    conn->running = 0;
    conn->cfg.reactor = listener->cfg.reactor;
    conn->cfg.io = listener->cfg.io;
    conn->cfg.use_readiness = listener->cfg.use_readiness;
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
    conn->accept_cb = listener->cfg.on_accept;
    conn->accept_ctx = listener->cfg.ctx;
    conn->fallback_enabled = listener->fallback;
    conn->handshake_ms = listener->cfg.handshake_timeout_ms != 0
                             ? listener->cfg.handshake_timeout_ms
                             : TLS_DEFAULT_HANDSHAKE_MS;
    conn->idle_ms = listener->cfg.idle_timeout_ms;
    conn->rekey_ms = listener->cfg.rekey_interval_ms;
    pub->ops = jnet_transport_tls();
    pub->state = conn;
    status = tls_alloc_buffers(conn);
    if (status != JNET_OK) {
        tls_free_conn(conn);
        return status;
    }
    status = tls_session_start(conn);
    if (status != JNET_OK) {
        tls_free_conn(conn);
        return status;
    }
    if (tls_attach_ssl(conn, listener->ssl_ctx, 1) != 0) {
        tls_free_conn(conn);
        return JNET_ERR_IO;
    }
    status = jnet_reactor_add(conn->reactor, conn->sock, JNET_REACTOR_READ,
                              tls_conn_event, conn, &conn->handle);
    if (status != JNET_OK) {
        conn->handle = 0;
        tls_free_conn(conn);
        return status;
    }
    tls_arm_handshake(conn);
    return JNET_OK;
}

static void tls_listener_event(void *ctx, jnet_reactor_handle handle,
                               int events)
{
    tls_listener *listener = (tls_listener *)ctx;

    (void)handle;
    if ((events & JNET_REACTOR_ERROR) != 0) {
        return;
    }
    for (;;) {
        jnet_socket accepted = JNET_SOCKET_INVALID;

        if (jnet_socket_accept(listener->sock, &accepted) != JNET_OK) {
            break;
        }
        if (jnet_socket_set_nonblock(accepted, 1) != JNET_OK) {
            jnet_socket_close(accepted);
            continue;
        }
        (void)tls_inbound_new(listener, accepted);
    }
}

static jnet_status tls_listen(const jnet_transport_listen_config *config,
                              jnet_transport_listener **out,
                              uint16_t *bound_port)
{
    tls_listener *state;
    jnet_transport_listener *pub;
    const char *sni;
    const char *alpn;
    jnet_status status;

    if (config == NULL || out == NULL || config->reactor == NULL ||
        config->identity == NULL) {
        return JNET_ERR_INVALID;
    }
    sni = tls_env("JNET_TLS_SNI", TLS_DEFAULT_SNI);
    alpn = tls_env("JNET_TLS_ALPN", TLS_DEFAULT_ALPN);
    if (tls_alpn_parse(alpn, g_tls_server_alpn, sizeof(g_tls_server_alpn),
                       &g_tls_server_alpn_len) != 0) {
        return JNET_ERR_INVALID;
    }
    state = (tls_listener *)calloc(1, sizeof(*state));
    pub = (jnet_transport_listener *)calloc(1, sizeof(*pub));
    if (state == NULL || pub == NULL) {
        free(state);
        free(pub);
        return JNET_ERR_NOMEM;
    }
    state->pub = pub;
    state->cfg = *config;
    state->sock = JNET_SOCKET_INVALID;
    state->fallback = tls_env_enabled("JNET_TLS_FALLBACK", 1);
    state->ssl_ctx = tls_server_ctx_new(sni);
    if (state->ssl_ctx == NULL) {
        free(pub);
        free(state);
        return JNET_ERR_IO;
    }
    state->sock = jnet_socket_create_tcp();
    if (state->sock == JNET_SOCKET_INVALID) {
        SSL_CTX_free(state->ssl_ctx);
        free(pub);
        free(state);
        return JNET_ERR_IO;
    }
    (void)jnet_socket_set_reuseaddr(state->sock, 1);
    status = config->bind_any
                 ? jnet_socket_bind_any(state->sock, config->port, bound_port)
                 : jnet_socket_bind_loopback(state->sock, config->port,
                                             bound_port);
    if (status != JNET_OK ||
        jnet_socket_listen(state->sock, config->backlog != 0 ? config->backlog
                                                             : 16) != JNET_OK ||
        jnet_socket_set_nonblock(state->sock, 1) != JNET_OK) {
        jnet_socket_close(state->sock);
        SSL_CTX_free(state->ssl_ctx);
        free(pub);
        free(state);
        return JNET_ERR_IO;
    }
    pub->ops = jnet_transport_tls();
    pub->state = state;
    status = jnet_reactor_add(config->reactor, state->sock, JNET_REACTOR_READ,
                              tls_listener_event, state, &state->handle);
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

static void tls_listener_destroy(jnet_transport_listener *pub)
{
    tls_listener *state;

    if (pub == NULL) {
        return;
    }
    state = (tls_listener *)pub->state;
    if (state != NULL) {
        if (state->handle != 0) {
            (void)jnet_reactor_remove(state->cfg.reactor, state->handle);
            state->handle = 0;
        }
        if (state->sock != JNET_SOCKET_INVALID) {
            jnet_socket_close(state->sock);
            state->sock = JNET_SOCKET_INVALID;
        }
        if (state->ssl_ctx != NULL) {
            SSL_CTX_free(state->ssl_ctx);
            state->ssl_ctx = NULL;
        }
        free(state->pub);
        free(state);
    } else {
        free(pub);
    }
}

static const jnet_transport_ops tls_ops = {
    "tls",
    JNET_TRANSPORT_ABI_VERSION,
    JNET_TRANSPORT_TLS,
    tls_listen,
    tls_listener_destroy,
    NULL,
    NULL,
    NULL,
    tls_connect,
    tls_conn_destroy_public,
    tls_conn_send,
    tls_conn_keepalive,
    tls_conn_peer_id,
    tls_conn_epoch,
    tls_conn_peer_key,
    tls_conn_stats,
    tls_conn_reconnecting,
    tls_conn_remote_addr
};

const jnet_transport_ops *jnet_transport_tls_ops(void)
{
    return &tls_ops;
}
