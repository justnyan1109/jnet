/*
 * Lightweight link handshake (3 flights) for neighbour links.
 *
 * Unlike jnet_session (E2E), this protocol only authenticates the peer and
 * derives per-direction link keys. It uses jnet_wire frames and the same
 * hybrid KEM + Ed25519/ML-DSA identity as the session layer.
 */

#include "jnet/link.h"

#include <stdlib.h>
#include <string.h>

#include "jnet/wire.h"
#include "jnet/profile.h"

#define LINK_MSG_HELLO    1u
#define LINK_MSG_ACCEPT   2u
#define LINK_MSG_FINISHED 3u
#define LINK_MSG_DATA     4u
#define LINK_CTRL_MAGIC   0x4A52454Bu /* "JREK" */
#define LINK_CTRL_VERSION 1u
#define LINK_CTRL_INIT    1u
#define LINK_CTRL_ACK     2u
#define LINK_MAX_SIG_BLOB 4800u
/* Handshake frames are bounded by JNET_LINK_MAX_HANDSHAKE plus wire/AEAD
 * overhead; they must not be sized by the (much larger) data frame limit. */
#define JNET_LINK_CTRL_FRAME (JNET_LINK_MAX_HANDSHAKE + 1024u)

struct jnet_link {
    jnet_link_config cfg;
    jnet_allocator alloc;
    jnet_link_state state;
    int initiator;

    uint8_t eph_sk[JNET_KEM_MAX_SECRET_KEY];
    size_t eph_sk_len;
    uint8_t eph_pk[JNET_KEM_MAX_PUBLIC_KEY];
    size_t eph_pk_len;

    uint8_t th_hello[32];
    uint8_t th_finished[32];

    uint8_t send_key[JNET_LINK_KEY_SIZE];
    uint8_t recv_key[JNET_LINK_KEY_SIZE];
    uint8_t ack_send[JNET_LINK_KEY_SIZE];
    uint8_t ack_recv[JNET_LINK_KEY_SIZE];
    uint8_t conf_send[JNET_LINK_KEY_SIZE];
    uint8_t conf_recv[JNET_LINK_KEY_SIZE];

    uint64_t send_counter;
    uint64_t recv_counter;

    /* Advertised by the peer in HELLO/ACCEPT; 0 means the field was absent
     * (older peer) and only our own limit applies. */
    uint32_t peer_max_payload;

    uint8_t old_recv_key[JNET_LINK_KEY_SIZE];
    uint64_t old_recv_counter;
    int old_recv_valid;

    uint8_t rekey_pk[32];
    uint8_t rekey_sk[32];
    size_t rekey_pk_len;
    size_t rekey_sk_len;
    uint16_t rekey_epoch;
    int rekey_pending;

    uint8_t ctrl_out[JNET_LINK_CTRL_FRAME];
    size_t ctrl_len;
    uint8_t init_frame[JNET_LINK_CTRL_FRAME];
    size_t init_frame_len;
    uint8_t ack_frame[JNET_LINK_CTRL_FRAME];
    size_t ack_frame_len;

    jnet_node_id peer_id;
    uint8_t peer_sig_pk[JNET_SIG_MAX_PUBLIC_KEY];
    size_t peer_sig_pk_len;
    uint8_t peer_pq_pk[JNET_SIG_MAX_PUBLIC_KEY];
    size_t peer_pq_pk_len;
    int has_peer;
};

static jnet_status link_hash(jnet_link *link, const char *domain,
                             const uint8_t *a, size_t a_len,
                             const uint8_t *b, size_t b_len,
                             uint8_t out[32])
{
    uint8_t buf[JNET_LINK_MAX_HANDSHAKE];
    size_t d = strlen(domain);
    size_t total = d + a_len + b_len;
    size_t out_len = 32;

    if (total > sizeof(buf)) {
        return JNET_ERR_LIMIT;
    }
    memcpy(buf, domain, d);
    if (a_len != 0) {
        memcpy(buf + d, a, a_len);
    }
    if (b_len != 0) {
        memcpy(buf + d + a_len, b, b_len);
    }
    return jnet_crypto_hash(link->cfg.hash_alg, buf, total, out, &out_len);
}

static jnet_status link_put_blob(jnet_wire_writer *w,
                                 const uint8_t *data, size_t len)
{
    jnet_status status = jnet_wire_put_varint(w, (uint64_t)len);
    if (status != JNET_OK) {
        return status;
    }
    return jnet_wire_put_bytes(w, data, len);
}

static jnet_status link_get_blob(jnet_wire_reader *r,
                                 const uint8_t **data, size_t *len)
{
    uint64_t l;
    jnet_status status = jnet_wire_get_varint(r, &l);
    if (status != JNET_OK || l > (uint64_t)SIZE_MAX) {
        return JNET_ERR_PROTOCOL;
    }
    status = jnet_wire_get_bytes(r, (size_t)l, data);
    if (status != JNET_OK) {
        return status;
    }
    *len = (size_t)l;
    return JNET_OK;
}

static jnet_status link_sign(jnet_link *link, const uint8_t th[32],
                             uint8_t *blob, size_t *blob_len)
{
    const jnet_identity *id = link->cfg.identity;
    uint8_t sig[JNET_SIG_MAX_SIGNATURE];
    size_t sig_len = sizeof(sig);
    jnet_wire_writer w;
    jnet_status status;

    jnet_wire_writer_init(&w, blob, *blob_len);
    status = jnet_crypto_sign(id->sig_alg, id->sig_sk, id->sig_sk_len,
                              th, 32, sig, &sig_len);
    if (status != JNET_OK) {
        return status;
    }
    status = link_put_blob(&w, sig, sig_len);
    if (status != JNET_OK) {
        return status;
    }
    sig_len = sizeof(sig);
    if (id->pq_sig_alg != JNET_ALG_NONE) {
        status = jnet_crypto_sign(id->pq_sig_alg, id->pq_sk, id->pq_sk_len,
                                  th, 32, sig, &sig_len);
        if (status != JNET_OK) {
            return status;
        }
        status = link_put_blob(&w, sig, sig_len);
    } else {
        status = jnet_wire_put_varint(&w, 0);
    }
    if (status != JNET_OK) {
        return status;
    }
    *blob_len = w.len;
    return JNET_OK;
}

static jnet_status link_verify(jnet_link *link,
                               const uint8_t *sig_pk, size_t sig_pk_len,
                               const uint8_t *pq_pk, size_t pq_pk_len,
                               const uint8_t th[32],
                               const uint8_t *blob, size_t blob_len)
{
    const jnet_identity *id = link->cfg.identity;
    jnet_wire_reader r;
    const uint8_t *sig;
    const uint8_t *pq_sig;
    size_t sig_len;
    size_t pq_sig_len;
    jnet_status status;

    jnet_wire_reader_init(&r, blob, blob_len);
    status = link_get_blob(&r, &sig, &sig_len);
    if (status != JNET_OK) {
        return status;
    }
    status = link_get_blob(&r, &pq_sig, &pq_sig_len);
    if (status != JNET_OK || r.pos != r.len) {
        return JNET_ERR_PROTOCOL;
    }
    status = jnet_crypto_verify(id->sig_alg, sig_pk, sig_pk_len,
                                th, 32, sig, sig_len);
    if (status != JNET_OK) {
        return status;
    }
    if (id->pq_sig_alg != JNET_ALG_NONE) {
        if (pq_sig_len == 0) {
            return JNET_ERR_AUTH;
        }
        return jnet_crypto_verify(id->pq_sig_alg, pq_pk, pq_pk_len,
                                  th, 32, pq_sig, pq_sig_len);
    }
    return JNET_OK;
}

static jnet_status link_make_peer_id(const uint8_t *sig_pk, size_t sig_pk_len,
                                     const uint8_t *pq_pk, size_t pq_pk_len,
                                     jnet_node_id *out)
{
    jnet_identity tmp;
    jnet_status status;

    memset(&tmp, 0, sizeof(tmp));
    if (sig_pk_len > sizeof(tmp.sig_pk) || pq_pk_len > sizeof(tmp.pq_pk)) {
        return JNET_ERR_LIMIT;
    }
    memcpy(tmp.sig_pk, sig_pk, sig_pk_len);
    tmp.sig_pk_len = sig_pk_len;
    memcpy(tmp.pq_pk, pq_pk, pq_pk_len);
    tmp.pq_pk_len = pq_pk_len;
    status = jnet_identity_recompute_id(&tmp);
    if (status == JNET_OK) {
        *out = tmp.id;
    }
    jnet_identity_clear(&tmp);
    return status;
}

static void link_store_peer_keys(jnet_link *link, const uint8_t *sig_pk,
                                 size_t sig_pk_len, const uint8_t *pq_pk,
                                 size_t pq_pk_len)
{
    if (sig_pk_len <= sizeof(link->peer_sig_pk)) {
        memcpy(link->peer_sig_pk, sig_pk, sig_pk_len);
        link->peer_sig_pk_len = sig_pk_len;
    }
    if (pq_pk_len <= sizeof(link->peer_pq_pk)) {
        memcpy(link->peer_pq_pk, pq_pk, pq_pk_len);
        link->peer_pq_pk_len = pq_pk_len;
    }
}

static void link_update_ack_keys(jnet_link *link)
{
    static const char label[] = "jnet ack tag v1";
    static const char info[] = "ack";
    size_t len = JNET_LINK_KEY_SIZE;

    (void)jnet_crypto_hkdf(link->cfg.kdf_alg, link->send_key,
                           JNET_LINK_KEY_SIZE, (const uint8_t *)label,
                           sizeof(label) - 1u, (const uint8_t *)info,
                           sizeof(info) - 1u, link->ack_send, &len);
    len = JNET_LINK_KEY_SIZE;
    (void)jnet_crypto_hkdf(link->cfg.kdf_alg, link->recv_key,
                           JNET_LINK_KEY_SIZE, (const uint8_t *)label,
                           sizeof(label) - 1u, (const uint8_t *)info,
                           sizeof(info) - 1u, link->ack_recv, &len);
}

static jnet_status link_derive_keys(jnet_link *link, const uint8_t *ss,
                                    size_t ss_len, const uint8_t th_accept[32])
{
    uint8_t okm[128];
    size_t okm_len = sizeof(okm);
    uint8_t th_keys[32];
    static const char info[] = "jnet link keys v1";
    jnet_status status;

    status = link_hash(link, "jnet-link-keys-v1", th_accept, 32, ss, ss_len,
                       th_keys);
    if (status != JNET_OK) {
        return status;
    }
    status = jnet_crypto_hkdf(link->cfg.kdf_alg, th_accept, 32, ss, ss_len,
                              (const uint8_t *)info, sizeof(info) - 1,
                              okm, &okm_len);
    if (status != JNET_OK || okm_len != sizeof(okm)) {
        jnet_secure_zero(okm, sizeof(okm));
        return status != JNET_OK ? status : JNET_ERR_PROTOCOL;
    }
    if (link->initiator) {
        memcpy(link->send_key, okm + 0, 32);
        memcpy(link->recv_key, okm + 32, 32);
        memcpy(link->conf_send, okm + 64, 32);
        memcpy(link->conf_recv, okm + 96, 32);
    } else {
        memcpy(link->send_key, okm + 32, 32);
        memcpy(link->recv_key, okm + 0, 32);
        memcpy(link->conf_send, okm + 96, 32);
        memcpy(link->conf_recv, okm + 64, 32);
    }
    status = link_hash(link, "jnet-link-finished-v1", th_keys, 32, NULL, 0,
                       link->th_finished);
    jnet_secure_zero(okm, sizeof(okm));
    if (status == JNET_OK) {
        link_update_ack_keys(link);
    }
    return status;
}

static jnet_status link_finished(jnet_link *link, const uint8_t key[32],
                                 const char *label, uint8_t out[32])
{
    size_t out_len = 32;
    return jnet_crypto_hkdf(link->cfg.kdf_alg, key, 32,
                            link->th_finished, 32,
                            (const uint8_t *)label, strlen(label),
                            out, &out_len);
}

static jnet_status link_write_suite(jnet_wire_writer *w, const jnet_link *link)
{
    jnet_status status;
    status = jnet_wire_put_u16(w, (uint16_t)link->cfg.kem_alg);
    if (status == JNET_OK) {
        status = jnet_wire_put_u16(w, (uint16_t)link->cfg.identity->sig_alg);
    }
    if (status == JNET_OK) {
        status = jnet_wire_put_u16(w, (uint16_t)link->cfg.identity->pq_sig_alg);
    }
    if (status == JNET_OK) {
        status = jnet_wire_put_u16(w, (uint16_t)link->cfg.aead_alg);
    }
    if (status == JNET_OK) {
        status = jnet_wire_put_u16(w, (uint16_t)link->cfg.hash_alg);
    }
    if (status == JNET_OK) {
        status = jnet_wire_put_u16(w, (uint16_t)link->cfg.kdf_alg);
    }
    return status;
}

static int link_suite_matches(const jnet_link *link, uint16_t kem,
                              uint16_t sig, uint16_t pq_sig, uint16_t aead,
                              uint16_t hash, uint16_t kdf)
{
    return kem == (uint16_t)link->cfg.kem_alg &&
           sig == (uint16_t)link->cfg.identity->sig_alg &&
           pq_sig == (uint16_t)link->cfg.identity->pq_sig_alg &&
           aead == (uint16_t)link->cfg.aead_alg &&
           hash == (uint16_t)link->cfg.hash_alg &&
           kdf == (uint16_t)link->cfg.kdf_alg;
}

static jnet_status link_build_frame(uint8_t type, const uint8_t *body,
                                    size_t body_len, uint8_t *out,
                                    size_t *out_len)
{
    return jnet_wire_frame_encode(type, 0, body, body_len, out, out_len);
}

jnet_link_config jnet_link_config_default(const jnet_identity *identity,
                                          int initiator)
{
    jnet_link_config c;
    const char *mode = getenv("JNET_CRYPTO");

    memset(&c, 0, sizeof(c));
    c.initiator = initiator;
    c.identity = identity;
#ifdef JNET_MCU
    (void)mode;
    c.kem_alg = JNET_ALG_KEM_X25519;
#else
    if (mode != NULL && strcmp(mode, "classic") == 0) {
        c.kem_alg = JNET_ALG_KEM_X25519;
    } else if (mode != NULL && strcmp(mode, "composed") == 0) {
        c.kem_alg = JNET_ALG_KEM_X25519_MLKEM768_COMPOSED;
    } else if (jnet_crypto_supports(JNET_ALG_KEM_HYBRID_X25519_MLKEM768)) {
        c.kem_alg = JNET_ALG_KEM_HYBRID_X25519_MLKEM768;
    } else {
        /* Hybrid is the default. Fall back to the backend-independent
         * composition when OpenSSL does not expose the native hybrid. */
        c.kem_alg = JNET_ALG_KEM_X25519_MLKEM768_COMPOSED;
    }
#endif
    c.aead_alg = JNET_ALG_AEAD_CHACHA20_POLY1305;
    c.hash_alg = JNET_ALG_HASH_SHA256;
    c.kdf_alg = JNET_ALG_KDF_HKDF_SHA256;
    c.max_payload = JNET_LINK_MAX_PAYLOAD;
    c.alloc = jnet_allocator_default();
    return c;
}

jnet_link_config jnet_link_config_classic(const jnet_identity *identity,
                                          int initiator)
{
    jnet_link_config c = jnet_link_config_default(identity, initiator);
    c.kem_alg = JNET_ALG_KEM_X25519;
    return c;
}

jnet_status jnet_link_create(const jnet_link_config *config, jnet_link **out)
{
    jnet_link *link;
    jnet_allocator alloc;

    if (config == NULL || out == NULL || config->identity == NULL ||
        config->max_payload == 0 || config->max_payload > JNET_LINK_MAX_PAYLOAD) {
        return JNET_ERR_INVALID;
    }
    if (jnet_crypto_provider_for(config->kem_alg) == NULL ||
        jnet_crypto_provider_for(config->identity->sig_alg) == NULL ||
        jnet_crypto_provider_for(config->aead_alg) == NULL ||
        jnet_crypto_provider_for(config->hash_alg) == NULL ||
        jnet_crypto_provider_for(config->kdf_alg) == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    alloc = config->alloc;
    if (alloc.alloc == NULL || alloc.free == NULL) {
        alloc = jnet_allocator_default();
    }
    link = (jnet_link *)alloc.alloc(alloc.ctx, sizeof(*link));
    if (link == NULL) {
        return JNET_ERR_NOMEM;
    }
    memset(link, 0, sizeof(*link));
    link->cfg = *config;
    link->alloc = alloc;
    link->initiator = config->initiator ? 1 : 0;
    link->state = JNET_LINK_IDLE;
    *out = link;
    return JNET_OK;
}

void jnet_link_destroy(jnet_link *link)
{
    if (link == NULL) {
        return;
    }
    jnet_secure_zero(link->eph_sk, sizeof(link->eph_sk));
    jnet_secure_zero(link->send_key, sizeof(link->send_key));
    jnet_secure_zero(link->recv_key, sizeof(link->recv_key));
    jnet_secure_zero(link->old_recv_key, sizeof(link->old_recv_key));
    jnet_secure_zero(link->rekey_sk, sizeof(link->rekey_sk));
    jnet_secure_zero(link->conf_send, sizeof(link->conf_send));
    jnet_secure_zero(link->conf_recv, sizeof(link->conf_recv));
    link->alloc.free(link->alloc.ctx, link);
}

jnet_link_state jnet_link_get_state(const jnet_link *link)
{
    return link != NULL ? link->state : JNET_LINK_ERROR;
}

size_t jnet_link_max_send(const jnet_link *link)
{
    size_t limit;

    if (link == NULL) {
        return 0;
    }
    limit = link->cfg.max_payload;
    if (link->peer_max_payload != 0 && link->peer_max_payload < limit) {
        limit = link->peer_max_payload;
    }
    return limit;
}

jnet_status jnet_link_start(jnet_link *link, uint8_t *out, size_t *out_len)
{
    uint8_t unsigned_body[JNET_LINK_MAX_HANDSHAKE];
    uint8_t body[JNET_LINK_MAX_HANDSHAKE];
    uint8_t sig_blob[LINK_MAX_SIG_BLOB];
    size_t sig_len = sizeof(sig_blob);
    uint8_t nonce[32];
    jnet_wire_writer w;
    jnet_status status;

    if (link == NULL || out == NULL || out_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (!link->initiator || link->state != JNET_LINK_IDLE) {
        return JNET_ERR_INVALID;
    }
    if (*out_len < JNET_LINK_MAX_HANDSHAKE) {
        *out_len = JNET_LINK_MAX_HANDSHAKE;
        return JNET_ERR_LIMIT;
    }
    link->eph_pk_len = sizeof(link->eph_pk);
    link->eph_sk_len = sizeof(link->eph_sk);
    status = jnet_crypto_kem_keypair(link->cfg.kem_alg,
                                     link->eph_pk, &link->eph_pk_len,
                                     link->eph_sk, &link->eph_sk_len);
    if (status != JNET_OK) {
        return status;
    }
    status = jnet_crypto_random(nonce, sizeof(nonce));
    if (status != JNET_OK) {
        return status;
    }

    jnet_wire_writer_init(&w, unsigned_body, sizeof(unsigned_body));
    status = link_write_suite(&w, link);
    if (status == JNET_OK) {
        status = jnet_wire_put_varint(&w, (uint64_t)link->cfg.max_payload);
    }
    if (status == JNET_OK) {
        status = jnet_wire_put_bytes(&w, nonce, sizeof(nonce));
    }
    if (status == JNET_OK) {
        status = link_put_blob(&w, link->eph_pk, link->eph_pk_len);
    }
    if (status == JNET_OK) {
        status = link_put_blob(&w, link->cfg.identity->sig_pk,
                               link->cfg.identity->sig_pk_len);
    }
    if (status == JNET_OK) {
        status = link_put_blob(&w, link->cfg.identity->pq_pk,
                               link->cfg.identity->pq_pk_len);
    }
    if (status != JNET_OK) {
        return status;
    }
    status = link_hash(link, "jnet-link-hello-v2", unsigned_body, w.len,
                       NULL, 0, link->th_hello);
    if (status != JNET_OK) {
        return status;
    }
    status = link_sign(link, link->th_hello, sig_blob, &sig_len);
    if (status != JNET_OK) {
        return status;
    }
    {
        jnet_wire_writer bw;
        jnet_wire_writer_init(&bw, body, sizeof(body));
        status = jnet_wire_put_bytes(&bw, unsigned_body, w.len);
        if (status == JNET_OK) {
            status = link_put_blob(&bw, sig_blob, sig_len);
        }
        if (status != JNET_OK) {
            return status;
        }
        status = link_build_frame(LINK_MSG_HELLO, body, bw.len, out, out_len);
    }
    if (status == JNET_OK) {
        link->state = JNET_LINK_HELLO_SENT;
    }
    return status;
}

jnet_status jnet_link_receive(jnet_link *link, const uint8_t *in, size_t in_len,
                              uint8_t *out, size_t *out_len)
{
    uint8_t type;
    uint16_t flags;
    const uint8_t *body;
    size_t body_len;
    size_t consumed;
    jnet_status status;

    if (link == NULL || in == NULL || out_len == NULL) {
        return JNET_ERR_INVALID;
    }
    status = jnet_wire_frame_decode(in, in_len, &type, &flags,
                                    &body, &body_len, &consumed);
    (void)flags;
    if (status != JNET_OK || consumed != in_len) {
        link->state = JNET_LINK_ERROR;
        return JNET_ERR_PROTOCOL;
    }

    if (type == LINK_MSG_HELLO && !link->initiator &&
        link->state == JNET_LINK_IDLE) {
        jnet_wire_reader r;
        uint16_t kem, sig, pq_sig, aead, hash, kdf;
        const uint8_t *nonce, *eph_pk, *sig_pk, *pq_pk, *sig_blob;
        size_t eph_pk_len, sig_pk_len, pq_pk_len, sig_blob_len;
        uint8_t unsigned_body[JNET_LINK_MAX_HANDSHAKE];
        uint8_t th[32];
        uint8_t ct[JNET_KEM_MAX_CIPHERTEXT];
        size_t ct_len = sizeof(ct);
        uint8_t ss[JNET_KEM_MAX_SHARED_SECRET];
        size_t ss_len = sizeof(ss);
        uint8_t nonce_r[32];
        uint8_t accept_unsigned[JNET_LINK_MAX_HANDSHAKE];
        uint8_t accept_body[JNET_LINK_MAX_HANDSHAKE];
        uint8_t accept_sig[LINK_MAX_SIG_BLOB];
        size_t accept_sig_len = sizeof(accept_sig);
        uint8_t finished_r[32];
        uint8_t th_accept[32];
        jnet_wire_writer uw;
        jnet_wire_writer aw;
        uint64_t peer_payload = 0;

        if (*out_len < JNET_LINK_MAX_HANDSHAKE) {
            *out_len = JNET_LINK_MAX_HANDSHAKE;
            return JNET_ERR_LIMIT;
        }
        jnet_wire_reader_init(&r, body, body_len);
        kem = 0;
        sig = 0;
        pq_sig = 0;
        aead = 0;
        hash = 0;
        kdf = 0;
        status = jnet_wire_get_u16(&r, &kem);
        if (status == JNET_OK) status = jnet_wire_get_u16(&r, &sig);
        if (status == JNET_OK) status = jnet_wire_get_u16(&r, &pq_sig);
        if (status == JNET_OK) status = jnet_wire_get_u16(&r, &aead);
        if (status == JNET_OK) status = jnet_wire_get_u16(&r, &hash);
        if (status == JNET_OK) status = jnet_wire_get_u16(&r, &kdf);
        if (status == JNET_OK) status = jnet_wire_get_varint(&r, &peer_payload);
        if (status == JNET_OK) status = jnet_wire_get_bytes(&r, 32, &nonce);
        if (status == JNET_OK) status = link_get_blob(&r, &eph_pk, &eph_pk_len);
        if (status == JNET_OK) status = link_get_blob(&r, &sig_pk, &sig_pk_len);
        if (status == JNET_OK) status = link_get_blob(&r, &pq_pk, &pq_pk_len);
        if (status == JNET_OK) status = link_get_blob(&r, &sig_blob, &sig_blob_len);
        if (status != JNET_OK || r.pos != r.len || peer_payload == 0 ||
            peer_payload > JNET_LINK_MAX_PAYLOAD_WIRE ||
            !link_suite_matches(link, kem, sig, pq_sig, aead, hash, kdf)) {
            return JNET_ERR_PROTOCOL;
        }
        jnet_wire_writer_init(&uw, unsigned_body, sizeof(unsigned_body));
        status = link_write_suite(&uw, link);
        if (status == JNET_OK) status = jnet_wire_put_varint(&uw, peer_payload);
        if (status == JNET_OK) status = jnet_wire_put_bytes(&uw, nonce, 32);
        if (status == JNET_OK) status = link_put_blob(&uw, eph_pk, eph_pk_len);
        if (status == JNET_OK) status = link_put_blob(&uw, sig_pk, sig_pk_len);
        if (status == JNET_OK) status = link_put_blob(&uw, pq_pk, pq_pk_len);
        if (status != JNET_OK) {
            return status;
        }
        status = link_hash(link, "jnet-link-hello-v2", unsigned_body, uw.len,
                           NULL, 0, link->th_hello);
        if (status != JNET_OK) {
            return status;
        }
        status = link_verify(link, sig_pk, sig_pk_len, pq_pk, pq_pk_len,
                             link->th_hello, sig_blob, sig_blob_len);
        if (status != JNET_OK) {
            return status;
        }
        status = link_make_peer_id(sig_pk, sig_pk_len, pq_pk, pq_pk_len,
                                   &link->peer_id);
        if (status != JNET_OK) {
            return status;
        }
        link_store_peer_keys(link, sig_pk, sig_pk_len, pq_pk, pq_pk_len);
        link->peer_max_payload = (uint32_t)peer_payload;
        link->has_peer = 1;
        status = jnet_crypto_kem_encaps(link->cfg.kem_alg, eph_pk, eph_pk_len,
                                        ct, &ct_len, ss, &ss_len);
        if (status != JNET_OK) {
            return status;
        }
        status = jnet_crypto_random(nonce_r, sizeof(nonce_r));
        if (status != JNET_OK) {
            jnet_secure_zero(ss, sizeof(ss));
            return status;
        }
        jnet_wire_writer_init(&aw, accept_unsigned, sizeof(accept_unsigned));
        status = jnet_wire_put_varint(&aw, (uint64_t)link->cfg.max_payload);
        if (status == JNET_OK) status = jnet_wire_put_bytes(&aw, nonce_r, sizeof(nonce_r));
        if (status == JNET_OK) status = link_put_blob(&aw, ct, ct_len);
        if (status == JNET_OK) status = link_put_blob(&aw, link->cfg.identity->sig_pk,
                                                     link->cfg.identity->sig_pk_len);
        if (status == JNET_OK) status = link_put_blob(&aw, link->cfg.identity->pq_pk,
                                                     link->cfg.identity->pq_pk_len);
        if (status != JNET_OK) {
            jnet_secure_zero(ss, sizeof(ss));
            return status;
        }
        status = link_hash(link, "jnet-link-accept-v2", link->th_hello, 32,
                           accept_unsigned, aw.len, th_accept);
        if (status != JNET_OK) {
            jnet_secure_zero(ss, sizeof(ss));
            return status;
        }
        status = link_derive_keys(link, ss, ss_len, th_accept);
        jnet_secure_zero(ss, sizeof(ss));
        if (status != JNET_OK) {
            return status;
        }
        status = link_finished(link, link->conf_send, "jnet link finished r",
                               finished_r);
        if (status != JNET_OK) {
            return status;
        }
        status = link_sign(link, th_accept, accept_sig, &accept_sig_len);
        if (status != JNET_OK) {
            return status;
        }
        {
            jnet_wire_writer bw;
            jnet_wire_writer_init(&bw, accept_body, sizeof(accept_body));
            status = jnet_wire_put_bytes(&bw, accept_unsigned, aw.len);
            if (status == JNET_OK) status = link_put_blob(&bw, accept_sig, accept_sig_len);
            if (status == JNET_OK) status = jnet_wire_put_bytes(&bw, finished_r, 32);
            if (status != JNET_OK) {
                return status;
            }
            status = link_build_frame(LINK_MSG_ACCEPT, accept_body, bw.len,
                                      out, out_len);
        }
        if (status == JNET_OK) {
            link->state = JNET_LINK_ACCEPT_SENT;
        }
        (void)th;
        return status;
    }

    if (type == LINK_MSG_ACCEPT && link->initiator &&
        link->state == JNET_LINK_HELLO_SENT) {
        jnet_wire_reader r;
        const uint8_t *nonce_r, *ct, *sig_pk, *pq_pk, *sig_blob, *finished_r;
        size_t ct_len, sig_pk_len, pq_pk_len, sig_blob_len;
        uint8_t accept_unsigned[JNET_LINK_MAX_HANDSHAKE];
        uint8_t th_accept[32];
        uint8_t ss[JNET_KEM_MAX_SHARED_SECRET];
        size_t ss_len = sizeof(ss);
        uint8_t expected[32];
        uint8_t finished_i[32];
        jnet_wire_writer aw;
        uint64_t peer_payload = 0;

        if (*out_len < JNET_LINK_MAX_HANDSHAKE) {
            *out_len = JNET_LINK_MAX_HANDSHAKE;
            return JNET_ERR_LIMIT;
        }
        jnet_wire_reader_init(&r, body, body_len);
        status = jnet_wire_get_varint(&r, &peer_payload);
        if (status == JNET_OK) status = jnet_wire_get_bytes(&r, 32, &nonce_r);
        if (status == JNET_OK) status = link_get_blob(&r, &ct, &ct_len);
        if (status == JNET_OK) status = link_get_blob(&r, &sig_pk, &sig_pk_len);
        if (status == JNET_OK) status = link_get_blob(&r, &pq_pk, &pq_pk_len);
        if (status == JNET_OK) status = link_get_blob(&r, &sig_blob, &sig_blob_len);
        if (status == JNET_OK) status = jnet_wire_get_bytes(&r, 32, &finished_r);
        if (status != JNET_OK || r.pos != r.len || peer_payload == 0 ||
            peer_payload > JNET_LINK_MAX_PAYLOAD_WIRE) {
            return JNET_ERR_PROTOCOL;
        }
        jnet_wire_writer_init(&aw, accept_unsigned, sizeof(accept_unsigned));
        status = jnet_wire_put_varint(&aw, peer_payload);
        if (status == JNET_OK) status = jnet_wire_put_bytes(&aw, nonce_r, 32);
        if (status == JNET_OK) status = link_put_blob(&aw, ct, ct_len);
        if (status == JNET_OK) status = link_put_blob(&aw, sig_pk, sig_pk_len);
        if (status == JNET_OK) status = link_put_blob(&aw, pq_pk, pq_pk_len);
        if (status != JNET_OK) {
            return status;
        }
        status = link_hash(link, "jnet-link-accept-v2", link->th_hello, 32,
                           accept_unsigned, aw.len, th_accept);
        if (status != JNET_OK) {
            return status;
        }
        status = link_verify(link, sig_pk, sig_pk_len, pq_pk, pq_pk_len,
                             th_accept, sig_blob, sig_blob_len);
        if (status != JNET_OK) {
            return status;
        }
        status = link_make_peer_id(sig_pk, sig_pk_len, pq_pk, pq_pk_len,
                                   &link->peer_id);
        if (status != JNET_OK) {
            return status;
        }
        link_store_peer_keys(link, sig_pk, sig_pk_len, pq_pk, pq_pk_len);
        link->peer_max_payload = (uint32_t)peer_payload;
        link->has_peer = 1;
        status = jnet_crypto_kem_decaps(link->cfg.kem_alg,
                                        link->eph_sk, link->eph_sk_len,
                                        ct, ct_len, ss, &ss_len);
        jnet_secure_zero(link->eph_sk, sizeof(link->eph_sk));
        link->eph_sk_len = 0;
        if (status != JNET_OK) {
            return status;
        }
        status = link_derive_keys(link, ss, ss_len, th_accept);
        jnet_secure_zero(ss, sizeof(ss));
        if (status != JNET_OK) {
            return status;
        }
        status = link_finished(link, link->conf_recv, "jnet link finished r",
                               expected);
        if (status != JNET_OK) {
            return status;
        }
        if (memcmp(expected, finished_r, 32) != 0) {
            return JNET_ERR_AUTH;
        }
        status = link_finished(link, link->conf_send, "jnet link finished i",
                               finished_i);
        if (status != JNET_OK) {
            return status;
        }
        status = link_build_frame(LINK_MSG_FINISHED, finished_i, 32, out, out_len);
        if (status == JNET_OK) {
            link->state = JNET_LINK_ESTABLISHED;
        }
        return status;
    }

    if (type == LINK_MSG_FINISHED && !link->initiator &&
        link->state == JNET_LINK_ACCEPT_SENT) {
        uint8_t expected[32];
        if (body_len != 32) {
            return JNET_ERR_PROTOCOL;
        }
        status = link_finished(link, link->conf_recv, "jnet link finished i",
                               expected);
        if (status != JNET_OK) {
            return status;
        }
        if (memcmp(expected, body, 32) != 0) {
            link->state = JNET_LINK_ERROR;
            return JNET_ERR_AUTH;
        }
        link->state = JNET_LINK_ESTABLISHED;
        *out_len = 0;
        (void)out;
        return JNET_OK;
    }

    link->state = JNET_LINK_ERROR;
    return JNET_ERR_PROTOCOL;
}

static jnet_status link_derive_rekey(jnet_link *link, const uint8_t *ss,
                                     size_t ss_len, uint16_t epoch,
                                     uint8_t out_send[JNET_LINK_KEY_SIZE],
                                     uint8_t out_recv[JNET_LINK_KEY_SIZE])
{
    uint8_t salt[8];
    static const char info[] = "jnet link rekey v1";
    uint8_t okm[64];
    size_t okm_len = sizeof(okm);
    jnet_status status;

    salt[0] = (uint8_t)(LINK_CTRL_MAGIC >> 24);
    salt[1] = (uint8_t)(LINK_CTRL_MAGIC >> 16);
    salt[2] = (uint8_t)(LINK_CTRL_MAGIC >> 8);
    salt[3] = (uint8_t)LINK_CTRL_MAGIC;
    salt[4] = (uint8_t)(epoch >> 8);
    salt[5] = (uint8_t)epoch;
    salt[6] = 0;
    salt[7] = 0;
    status = jnet_crypto_hkdf(JNET_ALG_KDF_HKDF_SHA256, salt, sizeof(salt),
                              ss, ss_len, (const uint8_t *)info,
                              strlen(info), okm, &okm_len);
    if (status == JNET_OK && okm_len >= 64) {
        if (link->initiator) {
            memcpy(out_send, okm, JNET_LINK_KEY_SIZE);
            memcpy(out_recv, okm + JNET_LINK_KEY_SIZE, JNET_LINK_KEY_SIZE);
        } else {
            memcpy(out_send, okm + JNET_LINK_KEY_SIZE, JNET_LINK_KEY_SIZE);
            memcpy(out_recv, okm, JNET_LINK_KEY_SIZE);
        }
    } else {
        status = JNET_ERR_PROTOCOL;
    }
    jnet_secure_zero(okm, sizeof(okm));
    return status;
}

static void link_apply_rekey(jnet_link *link, uint16_t epoch,
                             const uint8_t send[JNET_LINK_KEY_SIZE],
                             const uint8_t recv[JNET_LINK_KEY_SIZE])
{
    memcpy(link->old_recv_key, link->recv_key, JNET_LINK_KEY_SIZE);
    link->old_recv_counter = link->recv_counter;
    link->old_recv_valid = 1;
    memcpy(link->send_key, send, JNET_LINK_KEY_SIZE);
    memcpy(link->recv_key, recv, JNET_LINK_KEY_SIZE);
    link->send_counter = 0;
    link->recv_counter = 0;
    link->rekey_epoch = epoch;
    link_update_ack_keys(link);
}

static jnet_status link_handle_ctrl(jnet_link *link, uint8_t *plain,
                                    size_t plain_len, size_t *out_len)
{
    uint32_t magic;
    uint16_t epoch;
    uint8_t type;

    if (plain_len < 8) {
        return JNET_ERR_PROTOCOL;
    }
    magic = ((uint32_t)plain[0] << 24) | ((uint32_t)plain[1] << 16) |
            ((uint32_t)plain[2] << 8) | plain[3];
    if (magic != LINK_CTRL_MAGIC || plain[4] != LINK_CTRL_VERSION) {
        return JNET_ERR_PROTOCOL;
    }
    type = plain[5];
    epoch = (uint16_t)(((uint16_t)plain[6] << 8) | plain[7]);
    if (type == LINK_CTRL_INIT && !link->initiator &&
        plain_len == 8 + 32) {
        uint8_t pk[32], sk[32], ct[32], ss[32];
        uint8_t new_send[JNET_LINK_KEY_SIZE], new_recv[JNET_LINK_KEY_SIZE];
        uint8_t ack[8 + 32];
        size_t pk_len = sizeof(pk), sk_len = sizeof(sk);
        size_t ct_len = sizeof(ct), ss_len = sizeof(ss);
        jnet_status status;

        if (epoch <= link->rekey_epoch && link->ack_frame_len != 0) {
            if (*out_len < link->ack_frame_len) {
                *out_len = link->ack_frame_len;
                return JNET_ERR_LIMIT;
            }
            memcpy(link->ctrl_out, link->ack_frame, link->ack_frame_len);
            link->ctrl_len = link->ack_frame_len;
            *out_len = 0;
            return JNET_OK;
        }

        status = jnet_crypto_kem_keypair(JNET_ALG_KEM_X25519, pk, &pk_len,
                                          sk, &sk_len);
        if (status == JNET_OK) {
            status = jnet_crypto_kem_encaps(JNET_ALG_KEM_X25519, plain + 8, 32,
                                             ct, &ct_len, ss, &ss_len);
        }
        if (status == JNET_OK) {
            status = link_derive_rekey(link, ss, ss_len, epoch, new_send,
                                       new_recv);
        }
        if (status == JNET_OK) {
            ack[0] = (uint8_t)(LINK_CTRL_MAGIC >> 24);
            ack[1] = (uint8_t)(LINK_CTRL_MAGIC >> 16);
            ack[2] = (uint8_t)(LINK_CTRL_MAGIC >> 8);
            ack[3] = (uint8_t)LINK_CTRL_MAGIC;
            ack[4] = LINK_CTRL_VERSION;
            ack[5] = LINK_CTRL_ACK;
            ack[6] = (uint8_t)(epoch >> 8);
            ack[7] = (uint8_t)epoch;
            memcpy(ack + 8, ct, 32);
            link->ctrl_len = sizeof(link->ctrl_out);
            status = jnet_link_send(link, ack, sizeof(ack), link->ctrl_out,
                                    &link->ctrl_len);
        }
        if (status == JNET_OK) {
            link_apply_rekey(link, epoch, new_send, new_recv);
            if (link->ctrl_len != 0) {
                memcpy(link->ack_frame, link->ctrl_out, link->ctrl_len);
                link->ack_frame_len = link->ctrl_len;
            }
            *out_len = 0;
        }
        jnet_secure_zero(sk, sizeof(sk));
        jnet_secure_zero(ss, sizeof(ss));
        jnet_secure_zero(new_send, sizeof(new_send));
        jnet_secure_zero(new_recv, sizeof(new_recv));
        return status;
    }
    if (type == LINK_CTRL_ACK && link->initiator &&
        plain_len == 8 + 32 && epoch == link->rekey_epoch) {
        uint8_t ss[32];
        uint8_t new_send[JNET_LINK_KEY_SIZE], new_recv[JNET_LINK_KEY_SIZE];
        size_t ss_len = sizeof(ss);
        jnet_status status;

        if (!link->rekey_pending) {
            *out_len = 0;
            return JNET_OK;
        }

        status = jnet_crypto_kem_decaps(JNET_ALG_KEM_X25519, link->rekey_sk,
                                         link->rekey_sk_len, plain + 8, 32,
                                         ss, &ss_len);
        if (status == JNET_OK) {
            status = link_derive_rekey(link, ss, ss_len, epoch, new_send,
                                        new_recv);
        }
        if (status == JNET_OK) {
            link_apply_rekey(link, epoch, new_send, new_recv);
            link->rekey_pending = 0;
            link->rekey_sk_len = 0;
            link->init_frame_len = 0;
            jnet_secure_zero(link->rekey_sk, sizeof(link->rekey_sk));
            *out_len = 0;
        }
        jnet_secure_zero(ss, sizeof(ss));
        jnet_secure_zero(new_send, sizeof(new_send));
        jnet_secure_zero(new_recv, sizeof(new_recv));
        return status;
    }
    return JNET_ERR_PROTOCOL;
}

jnet_status jnet_link_rekey_start(jnet_link *link, uint8_t *out,
                                  size_t *out_len)
{
    uint8_t plain[8 + 32];
    size_t pk_len = sizeof(link->rekey_pk);
    size_t sk_len = sizeof(link->rekey_sk);
    jnet_status status;

    if (link == NULL || out == NULL || out_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (!link->initiator || link->state != JNET_LINK_ESTABLISHED) {
        return JNET_ERR_INVALID;
    }
    if (link->rekey_pending) {
        if (link->init_frame_len == 0) {
            return JNET_ERR_AGAIN;
        }
        if (*out_len < link->init_frame_len) {
            *out_len = link->init_frame_len;
            return JNET_ERR_LIMIT;
        }
        memcpy(out, link->init_frame, link->init_frame_len);
        *out_len = link->init_frame_len;
        return JNET_OK;
    }
    link->rekey_epoch = (uint16_t)(link->rekey_epoch + 1u);
    if (link->rekey_epoch == 0) {
        link->rekey_epoch = 1;
    }
    status = jnet_crypto_kem_keypair(JNET_ALG_KEM_X25519, link->rekey_pk,
                                      &pk_len, link->rekey_sk, &sk_len);
    if (status != JNET_OK) {
        return status;
    }
    link->rekey_pk_len = pk_len;
    link->rekey_sk_len = sk_len;
    plain[0] = (uint8_t)(LINK_CTRL_MAGIC >> 24);
    plain[1] = (uint8_t)(LINK_CTRL_MAGIC >> 16);
    plain[2] = (uint8_t)(LINK_CTRL_MAGIC >> 8);
    plain[3] = (uint8_t)LINK_CTRL_MAGIC;
    plain[4] = LINK_CTRL_VERSION;
    plain[5] = LINK_CTRL_INIT;
    plain[6] = (uint8_t)(link->rekey_epoch >> 8);
    plain[7] = (uint8_t)link->rekey_epoch;
    memcpy(plain + 8, link->rekey_pk, 32);
    status = jnet_link_send(link, plain, sizeof(plain), out, out_len);
    if (status == JNET_OK) {
        link->rekey_pending = 1;
        if (*out_len <= sizeof(link->init_frame)) {
            memcpy(link->init_frame, out, *out_len);
            link->init_frame_len = *out_len;
        }
    }
    jnet_secure_zero(plain, sizeof(plain));
    return status;
}

int jnet_link_rekey_pending(const jnet_link *link)
{
    return link != NULL && link->rekey_pending;
}

jnet_status jnet_link_take_control(jnet_link *link, uint8_t *out,
                                   size_t *out_len)
{
    size_t len;

    if (link == NULL || out == NULL || out_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (link->ctrl_len == 0) {
        return JNET_ERR_AGAIN;
    }
    if (*out_len < link->ctrl_len) {
        *out_len = link->ctrl_len;
        return JNET_ERR_LIMIT;
    }
    len = link->ctrl_len;
    memcpy(out, link->ctrl_out, len);
    link->ctrl_len = 0;
    *out_len = len;
    return JNET_OK;
}

jnet_status jnet_link_send(jnet_link *link, const uint8_t *plaintext,
                           size_t plaintext_len, uint8_t *out, size_t *out_len)
{
    uint8_t aad[8];
    uint8_t nonce[JNET_LINK_NONCE_SIZE];
    uint8_t ct[JNET_LINK_MAX_FRAME];
    uint8_t body[JNET_LINK_MAX_FRAME];
    size_t ct_len = sizeof(ct);
    jnet_wire_writer w;
    jnet_status status;
    size_t i;
    uint64_t t0 = JNET_PROF_T0();

    if (link == NULL || out == NULL || out_len == NULL ||
        (plaintext == NULL && plaintext_len != 0)) {
        return JNET_ERR_INVALID;
    }
    if (link->state != JNET_LINK_ESTABLISHED ||
        plaintext_len > jnet_link_max_send(link) ||
        link->send_counter == UINT64_MAX) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < sizeof(aad); ++i) {
        aad[7 - i] = (uint8_t)(link->send_counter >> (i * 8));
    }
    memset(nonce, 0, 4);
    memcpy(nonce + 4, aad, 8);
    status = jnet_crypto_aead_seal(link->cfg.aead_alg,
                                   link->send_key, JNET_LINK_KEY_SIZE,
                                   nonce, sizeof(nonce), aad, sizeof(aad),
                                   plaintext, plaintext_len, ct, &ct_len);
    JNET_PROF_TIME(JNET_PROF_LINK_ENC, t0);
    JNET_PROF_ADD(JNET_PROF_LINK_ENC, 1, plaintext_len);
    if (status != JNET_OK) {
        return status;
    }
    jnet_wire_writer_init(&w, body, sizeof(body));
    status = jnet_wire_put_varint(&w, link->send_counter);
    if (status == JNET_OK) status = jnet_wire_put_bytes(&w, ct, ct_len);
    if (status != JNET_OK) {
        return status;
    }
    status = link_build_frame(LINK_MSG_DATA, body, w.len, out, out_len);
    if (status == JNET_OK) {
        ++link->send_counter;
    }
    return status;
}

jnet_status jnet_link_open(jnet_link *link, const uint8_t *ciphertext,
                           size_t ciphertext_len, uint8_t *out, size_t *out_len)
{
    uint8_t type;
    uint16_t flags;
    const uint8_t *body;
    size_t body_len;
    size_t consumed;
    jnet_wire_reader r;
    uint64_t counter;
    const uint8_t *ct;
    uint8_t aad[8];
    uint8_t nonce[JNET_LINK_NONCE_SIZE];
    size_t ct_len;
    size_t pt_len;
    size_t i;
    jnet_status status;

    if (link == NULL || ciphertext == NULL || out == NULL || out_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (link->state != JNET_LINK_ESTABLISHED) {
        return JNET_ERR_INVALID;
    }
    status = jnet_wire_frame_decode(ciphertext, ciphertext_len, &type, &flags,
                                    &body, &body_len, &consumed);
    (void)flags;
    if (status != JNET_OK || consumed != ciphertext_len || type != LINK_MSG_DATA) {
        return JNET_ERR_PROTOCOL;
    }
    jnet_wire_reader_init(&r, body, body_len);
    status = jnet_wire_get_varint(&r, &counter);
    if (status != JNET_OK) {
        return JNET_ERR_PROTOCOL;
    }
    ct_len = r.len - r.pos;
    if (ct_len < JNET_AEAD_MAX_TAG) {
        return JNET_ERR_PROTOCOL;
    }
    pt_len = ct_len - JNET_AEAD_MAX_TAG;
    if (pt_len > link->cfg.max_payload || *out_len < pt_len) {
        *out_len = pt_len;
        return JNET_ERR_LIMIT;
    }
    for (i = 0; i < sizeof(aad); ++i) {
        aad[7 - i] = (uint8_t)(counter >> (i * 8));
    }
    memset(nonce, 0, 4);
    memcpy(nonce + 4, aad, 8);
    status = jnet_wire_get_bytes(&r, ct_len, &ct);
    if (status != JNET_OK) {
        return status;
    }
    {
        int use_old = 0;
        uint64_t t0d = JNET_PROF_T0();

        if (counter == link->recv_counter) {
            use_old = 0;
        } else if (link->old_recv_valid &&
                   ((counter >= link->old_recv_counter &&
                     counter - link->old_recv_counter <= 64u) ||
                    (link->old_recv_counter > counter &&
                     link->old_recv_counter - counter == 1u))) {
            use_old = 1;
        } else {
            return JNET_ERR_PROTOCOL;
        }
        status = jnet_crypto_aead_open(link->cfg.aead_alg,
                                       use_old ? link->old_recv_key
                                               : link->recv_key,
                                       JNET_LINK_KEY_SIZE, nonce, sizeof(nonce),
                                       aad, sizeof(aad), ct, ct_len, out,
                                       &pt_len);
        if (status != JNET_OK && !use_old && link->old_recv_valid &&
            ((counter >= link->old_recv_counter &&
              counter - link->old_recv_counter <= 64u) ||
             (link->old_recv_counter > counter &&
              link->old_recv_counter - counter == 1u))) {
            use_old = 1;
            status = jnet_crypto_aead_open(
                link->cfg.aead_alg, link->old_recv_key, JNET_LINK_KEY_SIZE,
                nonce, sizeof(nonce), aad, sizeof(aad), ct, ct_len, out,
                &pt_len);
        }
        {
            JNET_PROF_TIME(JNET_PROF_LINK_DEC, t0d);
            JNET_PROF_ADD(JNET_PROF_LINK_DEC, 1, ct_len);
        }
        if (status != JNET_OK) {
            return status;
        }
        if (pt_len >= 8 && memcmp(out, "JREK", 4) == 0) {
            if (use_old) {
                if (counter >= link->old_recv_counter) {
                    link->old_recv_counter = counter + 1u;
                }
            } else {
                ++link->recv_counter;
            }
            return link_handle_ctrl(link, out, pt_len, out_len);
        }
        *out_len = pt_len;
        if (use_old) {
            if (counter >= link->old_recv_counter) {
                link->old_recv_counter = counter + 1u;
            }
        } else {
            ++link->recv_counter;
        }
    }
    return JNET_OK;
}

const jnet_node_id *jnet_link_peer_id(const jnet_link *link)
{
    if (link == NULL || !link->has_peer) {
        return NULL;
    }
    return &link->peer_id;
}

uint16_t jnet_link_epoch(const jnet_link *link)
{
    return link != NULL ? link->rekey_epoch : 0;
}

jnet_status jnet_link_peer_key(const jnet_link *link, uint8_t *sig_pk,
                               size_t *sig_len, uint8_t *pq_pk,
                               size_t *pq_len)
{
    if (link == NULL || !link->has_peer || sig_pk == NULL || sig_len == NULL ||
        pq_pk == NULL || pq_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (*sig_len < link->peer_sig_pk_len ||
        *pq_len < link->peer_pq_pk_len) {
        *sig_len = link->peer_sig_pk_len;
        *pq_len = link->peer_pq_pk_len;
        return JNET_ERR_LIMIT;
    }
    memcpy(sig_pk, link->peer_sig_pk, link->peer_sig_pk_len);
    memcpy(pq_pk, link->peer_pq_pk, link->peer_pq_pk_len);
    *sig_len = link->peer_sig_pk_len;
    *pq_len = link->peer_pq_pk_len;
    return JNET_OK;
}

/* HMAC-SHA256 for short transport control frames (UDP ACK). */
static void link_hmac_sha256(const uint8_t key[JNET_LINK_KEY_SIZE],
                             const uint8_t *data, size_t len,
                             uint8_t out[JNET_LINK_KEY_SIZE])
{
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[JNET_LINK_KEY_SIZE];
    uint8_t buf[64 + JNET_LINK_KEY_SIZE];
    size_t out_len = sizeof(inner);
    size_t i;

    memset(out, 0, JNET_LINK_KEY_SIZE);
    if (len > sizeof(buf) - 64u) {
        return;
    }
    memset(ipad, 0x36, sizeof(ipad));
    memset(opad, 0x5c, sizeof(opad));
    for (i = 0; i < JNET_LINK_KEY_SIZE; ++i) {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    memcpy(buf, ipad, sizeof(ipad));
    if (len != 0) {
        memcpy(buf + sizeof(ipad), data, len);
    }
    if (jnet_crypto_hash(JNET_ALG_HASH_SHA256, buf, sizeof(ipad) + len, inner,
                         &out_len) != JNET_OK) {
        jnet_secure_zero(inner, sizeof(inner));
        return;
    }
    memcpy(buf, opad, sizeof(opad));
    memcpy(buf + sizeof(opad), inner, sizeof(inner));
    out_len = JNET_LINK_KEY_SIZE;
    (void)jnet_crypto_hash(JNET_ALG_HASH_SHA256, buf, sizeof(opad) + sizeof(inner),
                           out, &out_len);
    jnet_secure_zero(ipad, sizeof(ipad));
    jnet_secure_zero(opad, sizeof(opad));
    jnet_secure_zero(inner, sizeof(inner));
    jnet_secure_zero(buf, sizeof(buf));
}

jnet_status jnet_link_ack_tag(const jnet_link *link, const uint8_t *packet,
                              size_t len, uint8_t out[8])
{
    uint8_t mac[JNET_LINK_KEY_SIZE];

    if (link == NULL || packet == NULL || out == NULL ||
        link->state != JNET_LINK_ESTABLISHED) {
        return JNET_ERR_INVALID;
    }
    link_hmac_sha256(link->ack_send, packet, len, mac);
    memcpy(out, mac, 8u);
    jnet_secure_zero(mac, sizeof(mac));
    return JNET_OK;
}

int jnet_link_ack_verify(const jnet_link *link, const uint8_t *packet,
                         size_t len, const uint8_t tag[8])
{
    uint8_t mac[JNET_LINK_KEY_SIZE];
    uint8_t diff = 0;
    size_t i;

    if (link == NULL || packet == NULL || tag == NULL ||
        link->state != JNET_LINK_ESTABLISHED) {
        return 0;
    }
    link_hmac_sha256(link->ack_recv, packet, len, mac);
    for (i = 0; i < 8u; ++i) {
        diff |= (uint8_t)(mac[i] ^ tag[i]);
    }
    jnet_secure_zero(mac, sizeof(mac));
    return diff == 0;
}
