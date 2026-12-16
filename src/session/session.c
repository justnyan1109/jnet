/*
 * PFS session handshake and data plane.
 *
 * Wire format is our own (no Yggdrasil/Noise compatibility):
 *   HELLO    -> initiator ephemeral KEM key + identity + signature
 *   ACCEPT   -> responder KEM ciphertext + identity + signature + finished_r
 *   FINISHED -> finished_i
 *
 * Keys are derived from the hybrid KEM secret and the full transcript.
 * Data uses per-message keys from a symmetric chain ratchet; messages may be
 * reordered inside the replay window. DH ratchet resets the chains and epoch.
 */

#include "jnet/session.h"

#include <stdlib.h>
#include <string.h>

#define SESSION_MSG_HELLO        1u
#define SESSION_MSG_ACCEPT       2u
#define SESSION_MSG_FINISHED     3u
#define SESSION_MSG_DATA         4u
#define SESSION_MSG_RATCHET_INIT 5u
#define SESSION_MSG_RATCHET_ACK  6u
#define SESSION_HEADER_SIZE      8u
#define SESSION_MAX_FRAME        (JNET_SESSION_MAX_HANDSHAKE + SESSION_HEADER_SIZE)
#define SESSION_MAX_SIG_BLOB     4800u
#define SESSION_DOMAIN_MAX       64u
/*
 * If a data frame is lost on the overlay the sender's counter advances and the
 * receiver would otherwise reject every later frame once the gap exceeds the
 * replay window, permanently deadlocking that direction. Fast-forward the
 * ratchet chain (bounded) and treat the missing frames as lost; the higher
 * layers retransmit them as new session frames.
 */
#define SESSION_RESYNC_MAX       1024u
#define SESSION_RATCHET_CTRL_NONE 0
#define SESSION_RATCHET_CTRL_INIT 1
#define SESSION_RATCHET_CTRL_ACK  2
#define SESSION_RATCHET_RETRY_MIN_MS 250u
#define SESSION_RATCHET_RETRY_MAX_MS 2000u

typedef struct session_writer {
    uint8_t *buf;
    size_t cap;
    size_t len;
    int ok;
} session_writer;

typedef struct session_reader {
    const uint8_t *buf;
    size_t len;
    size_t pos;
    int ok;
} session_reader;

typedef struct session_skipped {
    int used;
    uint64_t counter;
    uint8_t key[JNET_SESSION_KEY_SIZE];
} session_skipped;

typedef struct session_recv_state {
    uint8_t chain[JNET_SESSION_KEY_SIZE];
    uint64_t counter;
    session_skipped skipped[JNET_SESSION_REPLAY_WINDOW];
} session_recv_state;

struct jnet_session {
    jnet_session_config cfg;
    jnet_allocator alloc;
    jnet_session_state state;
    int initiator;

    uint8_t eph_sk[JNET_KEM_MAX_SECRET_KEY];
    size_t eph_sk_len;
    uint8_t eph_pk[JNET_KEM_MAX_PUBLIC_KEY];
    size_t eph_pk_len;

    uint8_t nonce_i[32];
    uint8_t th_hello[32];
    uint8_t th_finished[32];

    uint8_t send_chain[JNET_SESSION_KEY_SIZE];
    uint16_t send_epoch;
    uint64_t send_counter;
    session_recv_state recv;
    uint16_t recv_epoch;

    uint8_t conf_send[JNET_SESSION_KEY_SIZE];
    uint8_t conf_recv[JNET_SESSION_KEY_SIZE];

    uint64_t messages_since_ratchet;
    jnet_time_ms now_ms;
    jnet_time_ms handshake_start_ms;
    int handshake_timer_started;
    jnet_time_ms last_ratchet_ms;
    int ratchet_due;
    int ratchet_pending;

    uint8_t peer_sig_pk[JNET_SIG_MAX_PUBLIC_KEY];
    size_t peer_sig_pk_len;
    uint8_t peer_pq_pk[JNET_SIG_MAX_PUBLIC_KEY];
    size_t peer_pq_pk_len;

    uint8_t ratchet_sk[64];
    size_t ratchet_sk_len;
    uint8_t ratchet_pk[64];
    size_t ratchet_pk_len;
    uint8_t th_ratchet_init[32];
    uint16_t ratchet_epoch;
    uint8_t ratchet_ctrl_frame[SESSION_MAX_FRAME];
    size_t ratchet_ctrl_frame_len;
    int ratchet_ctrl_kind;
    uint8_t ratchet_init_hash[32];
    int ratchet_init_hash_set;
    jnet_time_ms ratchet_retry_at;
    unsigned ratchet_retry_delay_ms;

    jnet_node_id peer_id;
    int has_peer;
};

static void sw_u8(session_writer *w, uint8_t v)
{
    if (!w->ok || w->len + 1 > w->cap) {
        w->ok = 0;
        return;
    }
    w->buf[w->len++] = v;
}

static void sw_u16(session_writer *w, uint16_t v)
{
    sw_u8(w, (uint8_t)(v >> 8));
    sw_u8(w, (uint8_t)v);
}

static void sw_bytes(session_writer *w, const void *data, size_t len)
{
    if (!w->ok || w->len > w->cap || len > w->cap - w->len) {
        w->ok = 0;
        return;
    }
    if (len != 0) {
        memcpy(w->buf + w->len, data, len);
    }
    w->len += len;
}

static void sw_blob(session_writer *w, const uint8_t *data, size_t len)
{
    sw_u16(w, (uint16_t)len);
    sw_bytes(w, data, len);
}

static uint8_t sr_u8(session_reader *r)
{
    if (!r->ok || r->pos >= r->len) {
        r->ok = 0;
        return 0;
    }
    return r->buf[r->pos++];
}

static uint16_t sr_u16(session_reader *r)
{
    uint16_t hi = sr_u8(r);
    uint16_t lo = sr_u8(r);
    return (uint16_t)((hi << 8) | lo);
}

static const uint8_t *sr_bytes(session_reader *r, size_t len)
{
    const uint8_t *p;

    if (!r->ok || r->pos > r->len || len > r->len - r->pos) {
        r->ok = 0;
        return NULL;
    }
    p = r->buf + r->pos;
    r->pos += len;
    return p;
}

static const uint8_t *sr_blob(session_reader *r, size_t *len)
{
    *len = sr_u16(r);
    return sr_bytes(r, *len);
}

static int ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    size_t i;

    for (i = 0; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static jnet_status session_hash(jnet_session *session, const char *domain,
                                const uint8_t *a, size_t a_len,
                                const uint8_t *b, size_t b_len,
                                uint8_t out[32])
{
    uint8_t buffer[JNET_SESSION_MAX_HANDSHAKE];
    size_t domain_len = strlen(domain);
    size_t total = domain_len + a_len + b_len;
    size_t out_len = 32;

    (void)session;
    if (total > sizeof(buffer)) {
        return JNET_ERR_LIMIT;
    }
    memcpy(buffer, domain, domain_len);
    if (a_len != 0) {
        memcpy(buffer + domain_len, a, a_len);
    }
    if (b_len != 0) {
        memcpy(buffer + domain_len + a_len, b, b_len);
    }
    return jnet_crypto_hash(session->cfg.hash_alg, buffer, total, out, &out_len);
}

static jnet_status session_chain_next(jnet_session *session,
                                      uint8_t chain[JNET_SESSION_KEY_SIZE])
{
    static const char info[] = "jnet chain";
    uint8_t next[JNET_SESSION_KEY_SIZE];
    size_t out_len = sizeof(next);
    jnet_status status;

    status = jnet_crypto_hkdf(session->cfg.kdf_alg,
                              chain, JNET_SESSION_KEY_SIZE,
                              (const uint8_t *)"chain", 5,
                              (const uint8_t *)info, sizeof(info) - 1,
                              next, &out_len);
    if (status == JNET_OK && out_len == sizeof(next)) {
        memcpy(chain, next, sizeof(next));
    } else if (status == JNET_OK) {
        status = JNET_ERR_PROTOCOL;
    }
    jnet_secure_zero(next, sizeof(next));
    return status;
}

static jnet_status session_message_key(jnet_session *session,
                                       const uint8_t chain[JNET_SESSION_KEY_SIZE],
                                       uint64_t counter,
                                       uint8_t out[JNET_SESSION_KEY_SIZE])
{
    static const char info[] = "jnet message key";
    uint8_t ikm[8];
    size_t out_len = JNET_SESSION_KEY_SIZE;
    size_t i;

    for (i = 0; i < sizeof(ikm); ++i) {
        ikm[sizeof(ikm) - 1 - i] = (uint8_t)(counter >> (i * 8));
    }
    return jnet_crypto_hkdf(session->cfg.kdf_alg,
                            chain, JNET_SESSION_KEY_SIZE,
                            ikm, sizeof(ikm),
                            (const uint8_t *)info, sizeof(info) - 1,
                            out, &out_len);
}

static session_skipped *session_skipped_find(session_recv_state *state,
                                             uint64_t counter)
{
    size_t i;
    for (i = 0; i < JNET_SESSION_REPLAY_WINDOW; ++i) {
        if (state->skipped[i].used && state->skipped[i].counter == counter) {
            return &state->skipped[i];
        }
    }
    return NULL;
}

static jnet_status session_skipped_put(session_recv_state *state,
                                       uint64_t counter,
                                       const uint8_t key[JNET_SESSION_KEY_SIZE])
{
    size_t i;
    session_skipped *slot = NULL;

    for (i = 0; i < JNET_SESSION_REPLAY_WINDOW; ++i) {
        if (!state->skipped[i].used) {
            slot = &state->skipped[i];
            break;
        }
    }
    if (slot == NULL) {
        return JNET_ERR_LIMIT;
    }
    slot->used = 1;
    slot->counter = counter;
    memcpy(slot->key, key, JNET_SESSION_KEY_SIZE);
    return JNET_OK;
}

static void session_skipped_prune(session_recv_state *state)
{
    size_t i;
    for (i = 0; i < JNET_SESSION_REPLAY_WINDOW; ++i) {
        session_skipped *s = &state->skipped[i];
        if (s->used && state->counter >= s->counter &&
            state->counter - s->counter >= JNET_SESSION_REPLAY_WINDOW) {
            jnet_secure_zero(s->key, sizeof(s->key));
            s->used = 0;
        }
    }
}

static jnet_status session_recv_key(jnet_session *session,
                                    session_recv_state *state,
                                    uint64_t counter,
                                    uint8_t out[JNET_SESSION_KEY_SIZE])
{
    session_skipped *skipped;
    uint8_t key[JNET_SESSION_KEY_SIZE];
    jnet_status status;

    if (state->counter > counter &&
        state->counter - counter > JNET_SESSION_REPLAY_WINDOW) {
        return JNET_ERR_PROTOCOL;
    }
    if (counter < state->counter) {
        skipped = session_skipped_find(state, counter);
        if (skipped == NULL) {
            return JNET_ERR_PROTOCOL;
        }
        memcpy(out, skipped->key, JNET_SESSION_KEY_SIZE);
        jnet_secure_zero(skipped->key, sizeof(skipped->key));
        skipped->used = 0;
        return JNET_OK;
    }
    if (counter - state->counter >= JNET_SESSION_REPLAY_WINDOW) {
        if (counter - state->counter > SESSION_RESYNC_MAX) {
            return JNET_ERR_PROTOCOL;
        }
        while (state->counter < counter) {
            status = session_message_key(session, state->chain, state->counter,
                                         key);
            if (status != JNET_OK) {
                jnet_secure_zero(key, sizeof(key));
                return status;
            }
            jnet_secure_zero(key, sizeof(key));
            status = session_chain_next(session, state->chain);
            if (status != JNET_OK) {
                return status;
            }
            ++state->counter;
        }
        session_skipped_prune(state);
    }

    while (state->counter < counter) {
        status = session_message_key(session, state->chain, state->counter, key);
        if (status != JNET_OK) {
            jnet_secure_zero(key, sizeof(key));
            return status;
        }
        status = session_skipped_put(state, state->counter, key);
        jnet_secure_zero(key, sizeof(key));
        if (status != JNET_OK) {
            return status;
        }
        status = session_chain_next(session, state->chain);
        if (status != JNET_OK) {
            return status;
        }
        ++state->counter;
        session_skipped_prune(state);
    }

    status = session_message_key(session, state->chain, counter, out);
    if (status != JNET_OK) {
        return status;
    }
    status = session_chain_next(session, state->chain);
    if (status != JNET_OK) {
        return status;
    }
    ++state->counter;
    session_skipped_prune(state);
    return JNET_OK;
}

static jnet_status session_make_id(const uint8_t *sig_pk, size_t sig_pk_len,
                                   const uint8_t *pq_pk, size_t pq_pk_len,
                                   jnet_node_id *out)
{
    uint8_t buffer[JNET_SIG_MAX_PUBLIC_KEY * 2 + 16];
    uint8_t digest[32];
    size_t out_len = sizeof(digest);
    size_t total = 0;
    static const char domain[] = "jnet-id-v1";
    jnet_status status;

    if (strlen(domain) + sig_pk_len + pq_pk_len > sizeof(buffer)) {
        return JNET_ERR_LIMIT;
    }
    memcpy(buffer, domain, sizeof(domain) - 1);
    total = sizeof(domain) - 1;
    memcpy(buffer + total, sig_pk, sig_pk_len);
    total += sig_pk_len;
    if (pq_pk_len != 0) {
        memcpy(buffer + total, pq_pk, pq_pk_len);
        total += pq_pk_len;
    }
    status = jnet_crypto_hash(JNET_ALG_HASH_SHA256, buffer, total,
                              digest, &out_len);
    if (status != JNET_OK) {
        return status;
    }
    if (out_len != 32) {
        return JNET_ERR_PROTOCOL;
    }
    memcpy(out->bytes, digest, sizeof(out->bytes));
    jnet_secure_zero(digest, sizeof(digest));
    return JNET_OK;
}

static jnet_status session_sign(jnet_session *session, const uint8_t th[32],
                                uint8_t *blob, size_t *blob_len)
{
    const jnet_identity *id = session->cfg.identity;
    uint8_t sig[JNET_SIG_MAX_SIGNATURE];
    size_t sig_len = sizeof(sig);
    session_writer w;
    jnet_status status;

    w.buf = blob;
    w.cap = *blob_len;
    w.len = 0;
    w.ok = 1;

    status = jnet_crypto_sign(id->sig_alg, id->sig_sk, id->sig_sk_len,
                              th, 32, sig, &sig_len);
    if (status != JNET_OK) {
        return status;
    }
    sw_blob(&w, sig, sig_len);

    sig_len = sizeof(sig);
    if (id->pq_sig_alg != JNET_ALG_NONE) {
        status = jnet_crypto_sign(id->pq_sig_alg, id->pq_sk, id->pq_sk_len,
                                  th, 32, sig, &sig_len);
        if (status != JNET_OK) {
            return status;
        }
        sw_blob(&w, sig, sig_len);
    } else {
        sw_u16(&w, 0);
    }
    if (!w.ok) {
        return JNET_ERR_LIMIT;
    }
    *blob_len = w.len;
    return JNET_OK;
}

static jnet_status session_verify(jnet_session *session,
                                  const uint8_t *sig_pk, size_t sig_pk_len,
                                  const uint8_t *pq_pk, size_t pq_pk_len,
                                  const uint8_t th[32],
                                  const uint8_t *blob, size_t blob_len)
{
    const jnet_identity *id = session->cfg.identity;
    session_reader r;
    const uint8_t *sig;
    const uint8_t *pq_sig;
    size_t sig_len;
    size_t pq_sig_len;
    jnet_status status;

    r.buf = blob;
    r.len = blob_len;
    r.pos = 0;
    r.ok = 1;
    sig = sr_blob(&r, &sig_len);
    pq_sig = sr_blob(&r, &pq_sig_len);
    if (!r.ok || r.pos != r.len) {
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
        status = jnet_crypto_verify(id->pq_sig_alg, pq_pk, pq_pk_len,
                                    th, 32, pq_sig, pq_sig_len);
        if (status != JNET_OK) {
            return status;
        }
    }
    return JNET_OK;
}

static jnet_status session_kdf_finished(jnet_session *session,
                                        const uint8_t key[32],
                                        const char *label,
                                        uint8_t out[32])
{
    size_t out_len = 32;
    return jnet_crypto_hkdf(session->cfg.kdf_alg,
                            key, 32,
                            session->th_finished, 32,
                            (const uint8_t *)label, strlen(label),
                            out, &out_len);
}

static jnet_status session_derive_keys(jnet_session *session,
                                       const uint8_t *ss, size_t ss_len,
                                       const uint8_t th_accept[32])
{
    uint8_t okm[128];
    size_t okm_len = sizeof(okm);
    uint8_t th_keys[32];
    static const char info[] = "jnet session keys v1";
    jnet_status status;

    status = session_hash(session, "jnet-keys-v1", th_accept, 32,
                          ss, ss_len, th_keys);
    if (status != JNET_OK) {
        return status;
    }
    status = jnet_crypto_hkdf(session->cfg.kdf_alg,
                              th_accept, 32, ss, ss_len,
                              (const uint8_t *)info, sizeof(info) - 1,
                              okm, &okm_len);
    if (status != JNET_OK) {
        jnet_secure_zero(okm, sizeof(okm));
        return status;
    }
    if (okm_len != sizeof(okm)) {
        jnet_secure_zero(okm, sizeof(okm));
        return JNET_ERR_PROTOCOL;
    }
    status = session_hash(session, "jnet-finished-v1",
                          th_keys, sizeof(th_keys), NULL, 0,
                          session->th_finished);
    if (status != JNET_OK) {
        jnet_secure_zero(okm, sizeof(okm));
        return status;
    }

    if (session->initiator) {
        memcpy(session->send_chain, okm + 0, 32);
        memcpy(session->recv.chain, okm + 32, 32);
        memcpy(session->conf_send, okm + 64, 32);
        memcpy(session->conf_recv, okm + 96, 32);
    } else {
        memcpy(session->send_chain, okm + 32, 32);
        memcpy(session->recv.chain, okm + 0, 32);
        memcpy(session->conf_send, okm + 96, 32);
        memcpy(session->conf_recv, okm + 64, 32);
    }
    session->send_epoch = 0;
    session->recv_epoch = 0;
    session->send_counter = 0;
    session->recv.counter = 0;
    memset(session->recv.skipped, 0, sizeof(session->recv.skipped));
    session->messages_since_ratchet = 0;
    session->ratchet_due = 0;
    session->ratchet_pending = 0;
    jnet_secure_zero(okm, sizeof(okm));
    return JNET_OK;
}

static size_t session_frame(uint8_t type, const uint8_t *body, size_t body_len,
                            uint8_t *out, size_t cap)
{
    if (body_len + SESSION_HEADER_SIZE > cap) {
        return 0;
    }
    out[0] = type;
    out[1] = JNET_SESSION_VERSION;
    out[2] = 0;
    out[3] = 0;
    out[4] = (uint8_t)(body_len >> 24);
    out[5] = (uint8_t)(body_len >> 16);
    out[6] = (uint8_t)(body_len >> 8);
    out[7] = (uint8_t)body_len;
    if (body_len != 0) {
        memcpy(out + SESSION_HEADER_SIZE, body, body_len);
    }
    return body_len + SESSION_HEADER_SIZE;
}

static int session_parse_frame(const uint8_t *data, size_t len,
                               uint8_t *type, const uint8_t **body,
                               size_t *body_len)
{
    uint32_t n;

    if (data == NULL || len < SESSION_HEADER_SIZE) {
        return 0;
    }
    if (data[0] == 0 || data[1] != JNET_SESSION_VERSION) {
        return 0;
    }
    n = ((uint32_t)data[4] << 24) | ((uint32_t)data[5] << 16) |
        ((uint32_t)data[6] << 8) | (uint32_t)data[7];
    if ((size_t)n + SESSION_HEADER_SIZE != len || n > JNET_SESSION_MAX_HANDSHAKE) {
        return 0;
    }
    *type = data[0];
    *body = data + SESSION_HEADER_SIZE;
    *body_len = n;
    return 1;
}

static jnet_status session_write_suite(session_writer *w,
                                       const jnet_session *session)
{
    sw_u16(w, (uint16_t)session->cfg.kem_alg);
    sw_u16(w, (uint16_t)session->cfg.identity->sig_alg);
    sw_u16(w, (uint16_t)session->cfg.identity->pq_sig_alg);
    sw_u16(w, (uint16_t)session->cfg.aead_alg);
    sw_u16(w, (uint16_t)session->cfg.hash_alg);
    sw_u16(w, (uint16_t)session->cfg.kdf_alg);
    return w->ok ? JNET_OK : JNET_ERR_LIMIT;
}

static int session_suite_matches(const jnet_session *session, uint16_t kem,
                                 uint16_t sig, uint16_t pq_sig, uint16_t aead,
                                 uint16_t hash, uint16_t kdf)
{
    return kem == (uint16_t)session->cfg.kem_alg &&
           sig == (uint16_t)session->cfg.identity->sig_alg &&
           pq_sig == (uint16_t)session->cfg.identity->pq_sig_alg &&
           aead == (uint16_t)session->cfg.aead_alg &&
           hash == (uint16_t)session->cfg.hash_alg &&
           kdf == (uint16_t)session->cfg.kdf_alg;
}

static jnet_status session_build_hello(jnet_session *session,
                                       uint8_t *out, size_t *out_len)
{
    uint8_t unsigned_body[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t body[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t frame[SESSION_MAX_FRAME];
    uint8_t sig_blob[SESSION_MAX_SIG_BLOB];
    uint8_t nonce[32];
    size_t sig_blob_len = sizeof(sig_blob);
    size_t body_len;
    size_t frame_len;
    session_writer uw;
    session_writer bw;
    jnet_status status;

    if (*out_len < JNET_SESSION_MAX_HANDSHAKE) {
        *out_len = JNET_SESSION_MAX_HANDSHAKE;
        return JNET_ERR_LIMIT;
    }
    session->eph_pk_len = sizeof(session->eph_pk);
    session->eph_sk_len = sizeof(session->eph_sk);
    status = jnet_crypto_kem_keypair(session->cfg.kem_alg,
                                     session->eph_pk, &session->eph_pk_len,
                                     session->eph_sk, &session->eph_sk_len);
    if (status != JNET_OK) {
        return status;
    }
    status = jnet_crypto_random(nonce, sizeof(nonce));
    if (status != JNET_OK) {
        return status;
    }
    memcpy(session->nonce_i, nonce, sizeof(nonce));

    uw.buf = unsigned_body;
    uw.cap = sizeof(unsigned_body);
    uw.len = 0;
    uw.ok = 1;
    (void)session_write_suite(&uw, session);
    sw_bytes(&uw, nonce, sizeof(nonce));
    sw_blob(&uw, session->eph_pk, session->eph_pk_len);
    sw_blob(&uw, session->cfg.identity->sig_pk, session->cfg.identity->sig_pk_len);
    sw_blob(&uw, session->cfg.identity->pq_pk, session->cfg.identity->pq_pk_len);
    if (!uw.ok) {
        return JNET_ERR_LIMIT;
    }

    status = session_hash(session, "jnet-hello-v1",
                          unsigned_body, uw.len, NULL, 0,
                          session->th_hello);
    if (status != JNET_OK) {
        return status;
    }
    status = session_sign(session, session->th_hello, sig_blob, &sig_blob_len);
    if (status != JNET_OK) {
        return status;
    }

    bw.buf = body;
    bw.cap = sizeof(body);
    bw.len = 0;
    bw.ok = 1;
    sw_bytes(&bw, unsigned_body, uw.len);
    sw_blob(&bw, sig_blob, sig_blob_len);
    if (!bw.ok) {
        return JNET_ERR_LIMIT;
    }
    body_len = bw.len;
    frame_len = session_frame(SESSION_MSG_HELLO, body, body_len,
                              frame, sizeof(frame));
    if (frame_len == 0) {
        return JNET_ERR_LIMIT;
    }
    memcpy(out, frame, frame_len);
    *out_len = frame_len;
    session->state = JNET_SESSION_HELLO_SENT;
    return JNET_OK;
}

static jnet_status session_handle_hello(jnet_session *session,
                                        const uint8_t *body, size_t body_len,
                                        uint8_t *out, size_t *out_len)
{
    session_reader r;
    uint16_t kem;
    uint16_t sig_alg;
    uint16_t pq_sig_alg;
    uint16_t aead;
    uint16_t hash;
    uint16_t kdf;
    const uint8_t *nonce;
    const uint8_t *eph_pk;
    const uint8_t *sig_pk;
    const uint8_t *pq_pk;
    const uint8_t *sig_blob;
    size_t eph_pk_len;
    size_t sig_pk_len;
    size_t pq_pk_len;
    size_t sig_blob_len;
    uint8_t unsigned_body[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t unsigned_accept[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t accept_body[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t frame[SESSION_MAX_FRAME];
    uint8_t sig_blob_out[SESSION_MAX_SIG_BLOB];
    size_t sig_blob_out_len = sizeof(sig_blob_out);
    uint8_t th_accept[32];
    uint8_t ct[JNET_KEM_MAX_CIPHERTEXT];
    size_t ct_len = sizeof(ct);
    uint8_t ss[JNET_KEM_MAX_SHARED_SECRET];
    size_t ss_len = sizeof(ss);
    uint8_t nonce_r[32];
    uint8_t finished_r[32];
    size_t unsigned_accept_len;
    session_writer uw;
    session_writer aw;
    jnet_status status;

    (void)out;
    if (*out_len < JNET_SESSION_MAX_HANDSHAKE) {
        *out_len = JNET_SESSION_MAX_HANDSHAKE;
        return JNET_ERR_LIMIT;
    }
    r.buf = body;
    r.len = body_len;
    r.pos = 0;
    r.ok = 1;
    kem = sr_u16(&r);
    sig_alg = sr_u16(&r);
    pq_sig_alg = sr_u16(&r);
    aead = sr_u16(&r);
    hash = sr_u16(&r);
    kdf = sr_u16(&r);
    nonce = sr_bytes(&r, 32);
    eph_pk = sr_blob(&r, &eph_pk_len);
    sig_pk = sr_blob(&r, &sig_pk_len);
    pq_pk = sr_blob(&r, &pq_pk_len);
    sig_blob = sr_blob(&r, &sig_blob_len);
    if (!r.ok || r.pos != r.len ||
        !session_suite_matches(session, kem, sig_alg, pq_sig_alg, aead, hash, kdf) ||
        eph_pk_len == 0 || sig_pk_len == 0 ||
        sig_pk_len > sizeof(session->peer_sig_pk) ||
        pq_pk_len > sizeof(session->peer_pq_pk)) {
        return JNET_ERR_PROTOCOL;
    }
    memcpy(session->peer_sig_pk, sig_pk, sig_pk_len);
    session->peer_sig_pk_len = sig_pk_len;
    if (pq_pk_len != 0) {
        memcpy(session->peer_pq_pk, pq_pk, pq_pk_len);
    }
    session->peer_pq_pk_len = pq_pk_len;

    uw.buf = unsigned_body;
    uw.cap = sizeof(unsigned_body);
    uw.len = 0;
    uw.ok = 1;
    (void)session_write_suite(&uw, session);
    sw_bytes(&uw, nonce, 32);
    sw_blob(&uw, eph_pk, eph_pk_len);
    sw_blob(&uw, sig_pk, sig_pk_len);
    sw_blob(&uw, pq_pk, pq_pk_len);
    if (!uw.ok) {
        return JNET_ERR_LIMIT;
    }
    status = session_hash(session, "jnet-hello-v1",
                          unsigned_body, uw.len, NULL, 0,
                          session->th_hello);
    if (status != JNET_OK) {
        return status;
    }
    status = session_verify(session, sig_pk, sig_pk_len,
                            pq_pk, pq_pk_len, session->th_hello,
                            sig_blob, sig_blob_len);
    if (status != JNET_OK) {
        return status;
    }
    status = session_make_id(sig_pk, sig_pk_len, pq_pk, pq_pk_len,
                             &session->peer_id);
    if (status != JNET_OK) {
        return status;
    }
    session->has_peer = 1;

    status = jnet_crypto_kem_encaps(session->cfg.kem_alg,
                                    eph_pk, eph_pk_len,
                                    ct, &ct_len, ss, &ss_len);
    if (status != JNET_OK) {
        return status;
    }
    status = jnet_crypto_random(nonce_r, sizeof(nonce_r));
    if (status != JNET_OK) {
        jnet_secure_zero(ss, sizeof(ss));
        return status;
    }

    aw.buf = unsigned_accept;
    aw.cap = sizeof(unsigned_accept);
    aw.len = 0;
    aw.ok = 1;
    sw_bytes(&aw, nonce_r, sizeof(nonce_r));
    sw_blob(&aw, ct, ct_len);
    sw_blob(&aw, session->cfg.identity->sig_pk, session->cfg.identity->sig_pk_len);
    sw_blob(&aw, session->cfg.identity->pq_pk, session->cfg.identity->pq_pk_len);
    if (!aw.ok) {
        jnet_secure_zero(ss, sizeof(ss));
        return JNET_ERR_LIMIT;
    }
    unsigned_accept_len = aw.len;
    status = session_hash(session, "jnet-accept-v1",
                          session->th_hello, 32,
                          unsigned_accept, unsigned_accept_len, th_accept);
    if (status != JNET_OK) {
        jnet_secure_zero(ss, sizeof(ss));
        return status;
    }
    status = session_derive_keys(session, ss, ss_len, th_accept);
    jnet_secure_zero(ss, sizeof(ss));
    if (status != JNET_OK) {
        return status;
    }
    status = session_kdf_finished(session, session->conf_send,
                                  "jnet finished r", finished_r);
    if (status != JNET_OK) {
        return status;
    }
    status = session_sign(session, th_accept, sig_blob_out, &sig_blob_out_len);
    if (status != JNET_OK) {
        return status;
    }

    aw.buf = accept_body;
    aw.cap = sizeof(accept_body);
    aw.len = 0;
    aw.ok = 1;
    sw_bytes(&aw, unsigned_accept, unsigned_accept_len);
    sw_blob(&aw, sig_blob_out, sig_blob_out_len);
    sw_bytes(&aw, finished_r, sizeof(finished_r));
    if (!aw.ok) {
        return JNET_ERR_LIMIT;
    }
    {
        size_t frame_len = session_frame(SESSION_MSG_ACCEPT, accept_body, aw.len,
                                         frame, sizeof(frame));
        if (frame_len == 0) {
            return JNET_ERR_LIMIT;
        }
        memcpy(out, frame, frame_len);
        *out_len = frame_len;
    }
    session->state = JNET_SESSION_ACCEPT_SENT;
    session->last_ratchet_ms = session->now_ms;
    return JNET_OK;
}

static jnet_status session_handle_accept(jnet_session *session,
                                         const uint8_t *body, size_t body_len,
                                         uint8_t *out, size_t *out_len)
{
    session_reader r;
    const uint8_t *nonce_r;
    const uint8_t *ct;
    const uint8_t *sig_pk;
    const uint8_t *pq_pk;
    const uint8_t *sig_blob;
    const uint8_t *finished_r;
    size_t ct_len;
    size_t sig_pk_len;
    size_t pq_pk_len;
    size_t sig_blob_len;
    uint8_t unsigned_accept[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t th_accept[32];
    uint8_t ss[JNET_KEM_MAX_SHARED_SECRET];
    size_t ss_len = sizeof(ss);
    uint8_t expected[32];
    uint8_t finished_i[32];
    uint8_t frame[SESSION_MAX_FRAME];
    session_writer aw;
    jnet_status status;

    if (*out_len < JNET_SESSION_MAX_HANDSHAKE) {
        *out_len = JNET_SESSION_MAX_HANDSHAKE;
        return JNET_ERR_LIMIT;
    }
    r.buf = body;
    r.len = body_len;
    r.pos = 0;
    r.ok = 1;
    nonce_r = sr_bytes(&r, 32);
    ct = sr_blob(&r, &ct_len);
    sig_pk = sr_blob(&r, &sig_pk_len);
    pq_pk = sr_blob(&r, &pq_pk_len);
    sig_blob = sr_blob(&r, &sig_blob_len);
    finished_r = sr_bytes(&r, 32);
    if (!r.ok || r.pos != r.len || ct_len == 0 || sig_pk_len == 0 ||
        sig_pk_len > sizeof(session->peer_sig_pk) ||
        pq_pk_len > sizeof(session->peer_pq_pk)) {
        return JNET_ERR_PROTOCOL;
    }
    memcpy(session->peer_sig_pk, sig_pk, sig_pk_len);
    session->peer_sig_pk_len = sig_pk_len;
    if (pq_pk_len != 0) {
        memcpy(session->peer_pq_pk, pq_pk, pq_pk_len);
    }
    session->peer_pq_pk_len = pq_pk_len;

    aw.buf = unsigned_accept;
    aw.cap = sizeof(unsigned_accept);
    aw.len = 0;
    aw.ok = 1;
    sw_bytes(&aw, nonce_r, 32);
    sw_blob(&aw, ct, ct_len);
    sw_blob(&aw, sig_pk, sig_pk_len);
    sw_blob(&aw, pq_pk, pq_pk_len);
    if (!aw.ok) {
        return JNET_ERR_LIMIT;
    }
    status = session_hash(session, "jnet-accept-v1",
                          session->th_hello, 32,
                          unsigned_accept, aw.len, th_accept);
    if (status != JNET_OK) {
        return status;
    }
    status = session_verify(session, sig_pk, sig_pk_len,
                            pq_pk, pq_pk_len, th_accept,
                            sig_blob, sig_blob_len);
    if (status != JNET_OK) {
        return status;
    }
    status = session_make_id(sig_pk, sig_pk_len, pq_pk, pq_pk_len,
                             &session->peer_id);
    if (status != JNET_OK) {
        return status;
    }
    session->has_peer = 1;

    status = jnet_crypto_kem_decaps(session->cfg.kem_alg,
                                    session->eph_sk, session->eph_sk_len,
                                    ct, ct_len, ss, &ss_len);
    jnet_secure_zero(session->eph_sk, sizeof(session->eph_sk));
    session->eph_sk_len = 0;
    if (status != JNET_OK) {
        return status;
    }
    status = session_derive_keys(session, ss, ss_len, th_accept);
    jnet_secure_zero(ss, sizeof(ss));
    if (status != JNET_OK) {
        return status;
    }
    status = session_kdf_finished(session, session->conf_recv,
                                  "jnet finished r", expected);
    if (status != JNET_OK) {
        return status;
    }
    if (!ct_equal(expected, finished_r, 32)) {
        return JNET_ERR_AUTH;
    }
    status = session_kdf_finished(session, session->conf_send,
                                  "jnet finished i", finished_i);
    if (status != JNET_OK) {
        return status;
    }
    {
        size_t frame_len = session_frame(SESSION_MSG_FINISHED,
                                         finished_i, sizeof(finished_i),
                                         frame, sizeof(frame));
        if (frame_len == 0) {
            return JNET_ERR_LIMIT;
        }
        memcpy(out, frame, frame_len);
        *out_len = frame_len;
    }
    session->state = JNET_SESSION_ESTABLISHED;
    session->last_ratchet_ms = session->now_ms;
    return JNET_OK;
}

static jnet_status session_handle_finished(jnet_session *session,
                                           const uint8_t *body, size_t body_len,
                                           uint8_t *out, size_t *out_len)
{
    uint8_t expected[32];
    jnet_status status;

    if (body_len != 32) {
        return JNET_ERR_PROTOCOL;
    }
    status = session_kdf_finished(session, session->conf_recv,
                                  "jnet finished i", expected);
    if (status != JNET_OK) {
        return status;
    }
    if (!ct_equal(expected, body, 32)) {
        session->state = JNET_SESSION_ERROR;
        return JNET_ERR_AUTH;
    }
    session->state = JNET_SESSION_ESTABLISHED;
    session->last_ratchet_ms = session->now_ms;
    *out_len = 0;
    (void)out;
    return JNET_OK;
}

static void session_clear_ratchet_ctrl(jnet_session *session)
{
    memset(session->ratchet_ctrl_frame, 0, sizeof(session->ratchet_ctrl_frame));
    session->ratchet_ctrl_frame_len = 0;
    session->ratchet_ctrl_kind = SESSION_RATCHET_CTRL_NONE;
    memset(session->ratchet_init_hash, 0, sizeof(session->ratchet_init_hash));
    session->ratchet_init_hash_set = 0;
    session->ratchet_retry_at = 0;
    session->ratchet_retry_delay_ms = 0;
}

static jnet_status session_ratchet_init_hash(uint8_t out[32],
                                              const uint8_t *body,
                                              size_t body_len)
{
    size_t out_len = 32;

    return jnet_crypto_hash(JNET_ALG_HASH_SHA256, body, body_len, out, &out_len);
}

static jnet_status session_derive_ratchet_keys(jnet_session *session,
                                                const uint8_t *ss, size_t ss_len,
                                                const uint8_t th_ack[32],
                                                uint16_t new_epoch, int init_sender)
{
    static const char info[] = "jnet ratchet keys v1";
    uint8_t okm[64];
    size_t okm_len = sizeof(okm);
    jnet_status status;

    status = jnet_crypto_hkdf(session->cfg.kdf_alg,
                              th_ack, 32, ss, ss_len,
                              (const uint8_t *)info, sizeof(info) - 1,
                              okm, &okm_len);
    if (status != JNET_OK) {
        jnet_secure_zero(okm, sizeof(okm));
        return status;
    }
    if (okm_len != sizeof(okm)) {
        jnet_secure_zero(okm, sizeof(okm));
        return JNET_ERR_PROTOCOL;
    }
    if (init_sender) {
        memcpy(session->send_chain, okm + 0, 32);
        memcpy(session->recv.chain, okm + 32, 32);
    } else {
        memcpy(session->send_chain, okm + 32, 32);
        memcpy(session->recv.chain, okm + 0, 32);
    }
    session->send_epoch = new_epoch;
    session->recv_epoch = new_epoch;
    session->send_counter = 0;
    session->recv.counter = 0;
    jnet_secure_zero(session->recv.skipped, sizeof(session->recv.skipped));
    session->messages_since_ratchet = 0;
    session->ratchet_due = 0;
    session->ratchet_pending = 0;
    session->ratchet_epoch = new_epoch;
    session_clear_ratchet_ctrl(session);
    session->last_ratchet_ms = session->now_ms;
    jnet_secure_zero(okm, sizeof(okm));
    return JNET_OK;
}

static int session_self_lower(const jnet_session *session)
{
    const jnet_node_id *self = session->cfg.identity != NULL
                                   ? &session->cfg.identity->id
                                   : NULL;

    return self != NULL &&
           memcmp(self->bytes, session->peer_id.bytes, JNET_NODE_ID_SIZE) < 0;
}

static jnet_status session_handle_ratchet_init(jnet_session *session,
                                               const uint8_t *body, size_t body_len,
                                               uint8_t *out, size_t *out_len)
{
    session_reader r;
    uint16_t new_epoch;
    uint16_t current_epoch;
    const uint8_t *pk;
    const uint8_t *sig_blob;
    size_t pk_len;
    size_t sig_blob_len;
    uint8_t unsigned_init[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t unsigned_ack[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t body_out[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t sig_blob_out[SESSION_MAX_SIG_BLOB];
    size_t sig_blob_out_len = sizeof(sig_blob_out);
    uint8_t init_hash[32];
    uint8_t th_init[32];
    uint8_t th_ack[32];
    uint8_t ct[JNET_KEM_MAX_CIPHERTEXT];
    size_t ct_len = sizeof(ct);
    uint8_t ss[JNET_KEM_MAX_SHARED_SECRET];
    size_t ss_len = sizeof(ss);
    size_t unsigned_ack_len;
    uint8_t frame[SESSION_MAX_FRAME];
    session_writer w;
    jnet_status status;

    if (session->state != JNET_SESSION_ESTABLISHED) {
        return JNET_ERR_PROTOCOL;
    }
    if (*out_len < JNET_SESSION_MAX_HANDSHAKE) {
        *out_len = JNET_SESSION_MAX_HANDSHAKE;
        return JNET_ERR_LIMIT;
    }
    r.buf = body;
    r.len = body_len;
    r.pos = 0;
    r.ok = 1;
    new_epoch = sr_u16(&r);
    current_epoch = sr_u16(&r);
    pk = sr_blob(&r, &pk_len);
    sig_blob = sr_blob(&r, &sig_blob_len);
    if (!r.ok || r.pos != r.len || pk_len != 32) {
        return JNET_ERR_PROTOCOL;
    }
    /*
     * Retransmitted INIT after the responder already switched to the new
     * epoch: resend the cached ACK without touching keys. The hash binds the
     * ACK to the exact INIT body so a different frame cannot trigger it.
     */
    if (session->ratchet_ctrl_kind == SESSION_RATCHET_CTRL_ACK &&
        session->ratchet_ctrl_frame_len != 0 &&
        new_epoch == session->ratchet_epoch &&
        current_epoch != UINT16_MAX &&
        new_epoch == (uint16_t)(current_epoch + 1u)) {
        uint8_t body_hash[32];

        if (session->ratchet_init_hash_set &&
            session_ratchet_init_hash(body_hash, body, body_len) == JNET_OK &&
            ct_equal(body_hash, session->ratchet_init_hash, sizeof(body_hash))) {
            if (*out_len < session->ratchet_ctrl_frame_len) {
                *out_len = session->ratchet_ctrl_frame_len;
                return JNET_ERR_LIMIT;
            }
            memcpy(out, session->ratchet_ctrl_frame,
                   session->ratchet_ctrl_frame_len);
            *out_len = session->ratchet_ctrl_frame_len;
            return JNET_OK;
        }
        return JNET_ERR_PROTOCOL;
    }
    if (current_epoch != session->send_epoch ||
        current_epoch == UINT16_MAX ||
        new_epoch != (uint16_t)(current_epoch + 1u)) {
        return JNET_ERR_PROTOCOL;
    }

    w.buf = unsigned_init;
    w.cap = sizeof(unsigned_init);
    w.len = 0;
    w.ok = 1;
    sw_u16(&w, new_epoch);
    sw_u16(&w, current_epoch);
    sw_blob(&w, pk, pk_len);
    if (!w.ok) {
        return JNET_ERR_LIMIT;
    }
    status = session_hash(session, "jnet-ratchet-init-v1",
                          unsigned_init, w.len, NULL, 0, th_init);
    if (status != JNET_OK) {
        return status;
    }
    status = session_verify(session, session->peer_sig_pk, session->peer_sig_pk_len,
                            session->peer_pq_pk, session->peer_pq_pk_len,
                            th_init, sig_blob, sig_blob_len);
    if (status != JNET_OK) {
        return status;
    }
    if (session->ratchet_pending) {
        /*
         * Simultaneous ratchet: the smaller node id keeps its INIT, the other
         * accepts the peer's INIT and only now discards its own pending state.
         */
        if (session_self_lower(session)) {
            return JNET_ERR_PROTOCOL;
        }
        session->ratchet_pending = 0;
        session->ratchet_sk_len = 0;
        jnet_secure_zero(session->ratchet_sk, sizeof(session->ratchet_sk));
    }
    status = session_ratchet_init_hash(init_hash, body, body_len);
    if (status != JNET_OK) {
        return status;
    }

    status = jnet_crypto_kem_encaps(JNET_ALG_KEM_X25519, pk, pk_len,
                                    ct, &ct_len, ss, &ss_len);
    if (status != JNET_OK) {
        return status;
    }
    w.buf = unsigned_ack;
    w.cap = sizeof(unsigned_ack);
    w.len = 0;
    w.ok = 1;
    sw_u16(&w, new_epoch);
    sw_u16(&w, current_epoch);
    sw_blob(&w, ct, ct_len);
    if (!w.ok) {
        jnet_secure_zero(ss, sizeof(ss));
        return JNET_ERR_LIMIT;
    }
    unsigned_ack_len = w.len;
    status = session_hash(session, "jnet-ratchet-ack-v1",
                          th_init, sizeof(th_init),
                          unsigned_ack, unsigned_ack_len, th_ack);
    if (status != JNET_OK) {
        jnet_secure_zero(ss, sizeof(ss));
        return status;
    }
    status = session_derive_ratchet_keys(session, ss, ss_len, th_ack, new_epoch,
                                         0);
    jnet_secure_zero(ss, sizeof(ss));
    if (status != JNET_OK) {
        return status;
    }
    status = session_sign(session, th_ack, sig_blob_out, &sig_blob_out_len);
    if (status != JNET_OK) {
        return status;
    }
    w.buf = body_out;
    w.cap = sizeof(body_out);
    w.len = 0;
    w.ok = 1;
    sw_bytes(&w, unsigned_ack, unsigned_ack_len);
    sw_blob(&w, sig_blob_out, sig_blob_out_len);
    if (!w.ok) {
        return JNET_ERR_LIMIT;
    }
    {
        size_t frame_len = session_frame(SESSION_MSG_RATCHET_ACK,
                                         body_out, w.len, frame, sizeof(frame));
        if (frame_len == 0) {
            return JNET_ERR_LIMIT;
        }
        memcpy(out, frame, frame_len);
        *out_len = frame_len;
        memcpy(session->ratchet_ctrl_frame, frame, frame_len);
        session->ratchet_ctrl_frame_len = frame_len;
        session->ratchet_ctrl_kind = SESSION_RATCHET_CTRL_ACK;
        memcpy(session->ratchet_init_hash, init_hash, sizeof(init_hash));
        session->ratchet_init_hash_set = 1;
    }
    session->state = JNET_SESSION_ESTABLISHED;
    return JNET_OK;
}

static jnet_status session_handle_ratchet_ack(jnet_session *session,
                                              const uint8_t *body, size_t body_len,
                                              uint8_t *out, size_t *out_len)
{
    session_reader r;
    uint16_t new_epoch;
    uint16_t current_epoch;
    const uint8_t *ct;
    const uint8_t *sig_blob;
    size_t ct_len;
    size_t sig_blob_len;
    uint8_t unsigned_ack[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t th_ack[32];
    uint8_t ss[JNET_KEM_MAX_SHARED_SECRET];
    size_t ss_len = sizeof(ss);
    session_writer w;
    jnet_status status;

    (void)out;
    if (session->state != JNET_SESSION_ESTABLISHED ||
        !session->ratchet_pending) {
        return JNET_ERR_PROTOCOL;
    }
    r.buf = body;
    r.len = body_len;
    r.pos = 0;
    r.ok = 1;
    new_epoch = sr_u16(&r);
    current_epoch = sr_u16(&r);
    ct = sr_blob(&r, &ct_len);
    sig_blob = sr_blob(&r, &sig_blob_len);
    if (!r.ok || r.pos != r.len || ct_len != 32 ||
        new_epoch != session->ratchet_epoch ||
        current_epoch != session->send_epoch) {
        return JNET_ERR_PROTOCOL;
    }
    w.buf = unsigned_ack;
    w.cap = sizeof(unsigned_ack);
    w.len = 0;
    w.ok = 1;
    sw_u16(&w, new_epoch);
    sw_u16(&w, current_epoch);
    sw_blob(&w, ct, ct_len);
    if (!w.ok) {
        return JNET_ERR_LIMIT;
    }
    status = session_hash(session, "jnet-ratchet-ack-v1",
                          session->th_ratchet_init, 32,
                          unsigned_ack, w.len, th_ack);
    if (status != JNET_OK) {
        return status;
    }
    status = session_verify(session, session->peer_sig_pk, session->peer_sig_pk_len,
                            session->peer_pq_pk, session->peer_pq_pk_len,
                            th_ack, sig_blob, sig_blob_len);
    if (status != JNET_OK) {
        return status;
    }
    status = jnet_crypto_kem_decaps(JNET_ALG_KEM_X25519,
                                    session->ratchet_sk, session->ratchet_sk_len,
                                    ct, ct_len, ss, &ss_len);
    if (status != JNET_OK) {
        return status;
    }
    status = session_derive_ratchet_keys(session, ss, ss_len, th_ack, new_epoch,
                                         1);
    jnet_secure_zero(session->ratchet_sk, sizeof(session->ratchet_sk));
    session->ratchet_sk_len = 0;
    jnet_secure_zero(ss, sizeof(ss));
    if (status != JNET_OK) {
        return status;
    }
    session->state = JNET_SESSION_ESTABLISHED;
    *out_len = 0;
    return JNET_OK;
}

jnet_identity_config jnet_identity_config_default(void)
{
    jnet_identity_config c;
    const char *mode = getenv("JNET_CRYPTO");

    c.sig_alg = JNET_ALG_SIG_ED25519;
#ifdef JNET_MCU
    /* The reduced profile has 4 KB handshakes and no room for PQ keys. */
    (void)mode;
    c.pq_sig_alg = JNET_ALG_NONE;
#else
    /* JNET_CRYPTO=classic is the explicit opt-out used by test/deployment
     * environments whose OpenSSL predates ML-DSA. The default itself stays
     * PQ-first: no runtime downgrade happens without this variable. */
    c.pq_sig_alg = (mode != NULL && strcmp(mode, "classic") == 0)
                       ? JNET_ALG_NONE
                       : JNET_ALG_SIG_MLDSA65;
#endif
    return c;
}

jnet_identity_config jnet_identity_config_classic(void)
{
    jnet_identity_config c;
    c.sig_alg = JNET_ALG_SIG_ED25519;
    c.pq_sig_alg = JNET_ALG_NONE;
    return c;
}

jnet_status jnet_identity_generate(jnet_identity *identity,
                                   const jnet_identity_config *config)
{
    jnet_status status;

    if (identity == NULL || config == NULL ||
        config->sig_alg == JNET_ALG_NONE) {
        return JNET_ERR_INVALID;
    }
    memset(identity, 0, sizeof(*identity));
    identity->sig_alg = config->sig_alg;
    identity->pq_sig_alg = config->pq_sig_alg;
    identity->sig_pk_len = sizeof(identity->sig_pk);
    identity->sig_sk_len = sizeof(identity->sig_sk);
    status = jnet_crypto_sig_keypair(identity->sig_alg,
                                     identity->sig_pk, &identity->sig_pk_len,
                                     identity->sig_sk, &identity->sig_sk_len);
    if (status != JNET_OK) {
        jnet_identity_clear(identity);
        return status;
    }
    if (identity->pq_sig_alg != JNET_ALG_NONE) {
        identity->pq_pk_len = sizeof(identity->pq_pk);
        identity->pq_sk_len = sizeof(identity->pq_sk);
        status = jnet_crypto_sig_keypair(identity->pq_sig_alg,
                                         identity->pq_pk, &identity->pq_pk_len,
                                         identity->pq_sk, &identity->pq_sk_len);
        if (status != JNET_OK) {
            jnet_identity_clear(identity);
            return status;
        }
    }
    status = session_make_id(identity->sig_pk, identity->sig_pk_len,
                             identity->pq_pk, identity->pq_pk_len,
                             &identity->id);
    if (status != JNET_OK) {
        jnet_identity_clear(identity);
        return status;
    }
    return JNET_OK;
}

jnet_status jnet_identity_recompute_id(jnet_identity *identity)
{
    if (identity == NULL) {
        return JNET_ERR_INVALID;
    }
    return session_make_id(identity->sig_pk, identity->sig_pk_len,
                           identity->pq_pk, identity->pq_pk_len,
                           &identity->id);
}

void jnet_identity_clear(jnet_identity *identity)
{
    if (identity != NULL) {
        jnet_secure_zero(identity, sizeof(*identity));
    }
}

jnet_session_config jnet_session_config_default(const jnet_identity *identity,
                                                int initiator)
{
    jnet_session_config c;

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
    c.max_payload = JNET_SESSION_MAX_PAYLOAD;
    c.rekey_messages = 1024;
    c.rekey_interval_ms = 3600000;
    c.handshake_timeout_ms = 10000;
    c.alloc = jnet_allocator_default();
    return c;
}

jnet_status jnet_session_create(const jnet_session_config *config,
                                jnet_session **out)
{
    jnet_session *session;
    jnet_allocator alloc;

    if (config == NULL || out == NULL || config->identity == NULL ||
        config->max_payload == 0 ||
        config->max_payload > JNET_SESSION_MAX_PAYLOAD) {
        return JNET_ERR_INVALID;
    }
    if (jnet_crypto_provider_for(config->kem_alg) == NULL ||
        jnet_crypto_provider_for(config->identity->sig_alg) == NULL ||
        jnet_crypto_provider_for(config->aead_alg) == NULL ||
        jnet_crypto_provider_for(config->hash_alg) == NULL ||
        jnet_crypto_provider_for(config->kdf_alg) == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    if (config->identity->pq_sig_alg != JNET_ALG_NONE &&
        jnet_crypto_provider_for(config->identity->pq_sig_alg) == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }

    alloc = config->alloc;
    if (alloc.alloc == NULL || alloc.free == NULL) {
        alloc = jnet_allocator_default();
    }
    session = (jnet_session *)alloc.alloc(alloc.ctx, sizeof(*session));
    if (session == NULL) {
        return JNET_ERR_NOMEM;
    }
    memset(session, 0, sizeof(*session));
    session->cfg = *config;
    session->alloc = alloc;
    session->initiator = config->initiator ? 1 : 0;
    session->state = JNET_SESSION_IDLE;
    session->send_counter = 0;
    session->recv.counter = 0;
    session->now_ms = 0;
    session->last_ratchet_ms = 0;
    *out = session;
    return JNET_OK;
}

void jnet_session_destroy(jnet_session *session)
{
    if (session == NULL) {
        return;
    }
    jnet_secure_zero(session->eph_sk, sizeof(session->eph_sk));
    jnet_secure_zero(session->send_chain, sizeof(session->send_chain));
    jnet_secure_zero(&session->recv, sizeof(session->recv));
    jnet_secure_zero(session->conf_send, sizeof(session->conf_send));
    jnet_secure_zero(session->conf_recv, sizeof(session->conf_recv));
    jnet_secure_zero(session->ratchet_sk, sizeof(session->ratchet_sk));
    session->alloc.free(session->alloc.ctx, session);
}

jnet_session_state jnet_session_get_state(const jnet_session *session)
{
    if (session == NULL) {
        return JNET_SESSION_ERROR;
    }
    return session->state;
}

jnet_status jnet_session_start(jnet_session *session,
                               uint8_t *out, size_t *out_len)
{
    if (session == NULL || out == NULL || out_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (!session->initiator || session->state != JNET_SESSION_IDLE) {
        return JNET_ERR_INVALID;
    }
    return session_build_hello(session, out, out_len);
}

jnet_status jnet_session_receive(jnet_session *session,
                                 const uint8_t *in, size_t in_len,
                                 uint8_t *out, size_t *out_len)
{
    uint8_t type;
    const uint8_t *body;
    size_t body_len;
    jnet_status status;

    if (session == NULL || in == NULL || out_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (!session_parse_frame(in, in_len, &type, &body, &body_len)) {
        if (session->state != JNET_SESSION_ESTABLISHED) {
            session->state = JNET_SESSION_ERROR;
        }
        return JNET_ERR_PROTOCOL;
    }
    if (type == SESSION_MSG_RATCHET_INIT &&
        session->state == JNET_SESSION_ESTABLISHED &&
        session->ratchet_pending && session_self_lower(session)) {
        /* Benign simultaneous-ratchet collision: our own INIT wins. */
        return JNET_ERR_PROTOCOL;
    }
    if (type == SESSION_MSG_HELLO && !session->initiator &&
        session->state == JNET_SESSION_IDLE) {
        if (out == NULL) {
            return JNET_ERR_INVALID;
        }
        status = session_handle_hello(session, body, body_len, out, out_len);
    } else if (type == SESSION_MSG_ACCEPT && session->initiator &&
               session->state == JNET_SESSION_HELLO_SENT) {
        if (out == NULL) {
            return JNET_ERR_INVALID;
        }
        status = session_handle_accept(session, body, body_len, out, out_len);
    } else if (type == SESSION_MSG_FINISHED && !session->initiator &&
               session->state == JNET_SESSION_ACCEPT_SENT) {
        status = session_handle_finished(session, body, body_len, out, out_len);
    } else if (type == SESSION_MSG_RATCHET_INIT &&
               session->state == JNET_SESSION_ESTABLISHED) {
        if (out == NULL) {
            return JNET_ERR_INVALID;
        }
        status = session_handle_ratchet_init(session, body, body_len, out, out_len);
    } else if (type == SESSION_MSG_RATCHET_ACK &&
               session->state == JNET_SESSION_ESTABLISHED &&
               session->ratchet_pending) {
        status = session_handle_ratchet_ack(session, body, body_len, out, out_len);
    } else {
        /*
         * A retransmitted or duplicate handshake frame is benign once the
         * handshake has started (HELLO_SENT/ACCEPT_SENT) or completed
         * (ESTABLISHED). Only an unexpected frame while completely idle is a
         * real protocol error. This makes route-level retransmission of
         * handshake fragments harmless.
         */
        if (session->state == JNET_SESSION_IDLE) {
            session->state = JNET_SESSION_ERROR;
        }
        return JNET_ERR_PROTOCOL;
    }
    if (status != JNET_OK &&
        session->state != JNET_SESSION_ESTABLISHED) {
        session->state = JNET_SESSION_ERROR;
    }
    return status;
}

jnet_status jnet_session_send(jnet_session *session,
                              const uint8_t *plaintext, size_t plaintext_len,
                              uint8_t *out, size_t *out_len)
{
    uint8_t header[JNET_SESSION_DATA_HEADER];
    uint8_t nonce[JNET_SESSION_NONCE_SIZE];
    uint8_t msg_key[JNET_SESSION_KEY_SIZE];
    size_t needed;
    size_t ct_len;
    jnet_status status;

    if (session == NULL || out == NULL || out_len == NULL ||
        (plaintext == NULL && plaintext_len != 0)) {
        return JNET_ERR_INVALID;
    }
    if (session->state != JNET_SESSION_ESTABLISHED) {
        return JNET_ERR_INVALID;
    }
    if (session->ratchet_pending || session->ratchet_due) {
        return JNET_ERR_AGAIN;
    }
    if (plaintext_len > session->cfg.max_payload ||
        session->send_counter == UINT64_MAX) {
        return JNET_ERR_LIMIT;
    }
    needed = JNET_SESSION_DATA_HEADER + plaintext_len + JNET_AEAD_MAX_TAG;
    if (*out_len < needed) {
        *out_len = needed;
        return JNET_ERR_LIMIT;
    }
    status = session_message_key(session, session->send_chain,
                                 session->send_counter, msg_key);
    if (status != JNET_OK) {
        return status;
    }
    header[0] = SESSION_MSG_DATA;
    header[1] = JNET_SESSION_VERSION;
    header[2] = (uint8_t)(session->send_epoch >> 8);
    header[3] = (uint8_t)session->send_epoch;
    header[4] = (uint8_t)(session->send_counter >> 56);
    header[5] = (uint8_t)(session->send_counter >> 48);
    header[6] = (uint8_t)(session->send_counter >> 40);
    header[7] = (uint8_t)(session->send_counter >> 32);
    header[8] = (uint8_t)(session->send_counter >> 24);
    header[9] = (uint8_t)(session->send_counter >> 16);
    header[10] = (uint8_t)(session->send_counter >> 8);
    header[11] = (uint8_t)session->send_counter;
    nonce[0] = 0;
    nonce[1] = 0;
    nonce[2] = header[2];
    nonce[3] = header[3];
    memcpy(nonce + 4, header + 4, 8);

    memcpy(out, header, sizeof(header));
    ct_len = *out_len - JNET_SESSION_DATA_HEADER;
    status = jnet_crypto_aead_seal(session->cfg.aead_alg,
                                   msg_key, sizeof(msg_key),
                                   nonce, sizeof(nonce),
                                   header, sizeof(header),
                                   plaintext, plaintext_len,
                                   out + JNET_SESSION_DATA_HEADER, &ct_len);
    jnet_secure_zero(msg_key, sizeof(msg_key));
    if (status != JNET_OK) {
        return status;
    }
    status = session_chain_next(session, session->send_chain);
    if (status != JNET_OK) {
        return status;
    }
    *out_len = JNET_SESSION_DATA_HEADER + ct_len;
    ++session->send_counter;
    ++session->messages_since_ratchet;
    if (session->cfg.rekey_messages != 0 &&
        session->messages_since_ratchet >= session->cfg.rekey_messages) {
        session->ratchet_due = 1;
    }
    return JNET_OK;
}

jnet_status jnet_session_open(jnet_session *session,
                              const uint8_t *ciphertext, size_t ciphertext_len,
                              uint8_t *out, size_t *out_len)
{
    session_recv_state next;
    uint8_t nonce[JNET_SESSION_NONCE_SIZE];
    uint8_t msg_key[JNET_SESSION_KEY_SIZE];
    uint64_t counter;
    uint16_t epoch;
    size_t data_len;
    size_t pt_len;
    jnet_status status;

    if (session == NULL || ciphertext == NULL || out == NULL ||
        out_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (session->state != JNET_SESSION_ESTABLISHED) {
        return JNET_ERR_INVALID;
    }
    if (ciphertext_len < JNET_SESSION_DATA_HEADER + JNET_AEAD_MAX_TAG) {
        return JNET_ERR_PROTOCOL;
    }
    if (ciphertext[0] != SESSION_MSG_DATA ||
        ciphertext[1] != JNET_SESSION_VERSION) {
        return JNET_ERR_PROTOCOL;
    }
    epoch = (uint16_t)(((uint16_t)ciphertext[2] << 8) | ciphertext[3]);
    if (epoch != session->recv_epoch) {
        return JNET_ERR_PROTOCOL;
    }
    counter = ((uint64_t)ciphertext[4] << 56) |
              ((uint64_t)ciphertext[5] << 48) |
              ((uint64_t)ciphertext[6] << 40) |
              ((uint64_t)ciphertext[7] << 32) |
              ((uint64_t)ciphertext[8] << 24) |
              ((uint64_t)ciphertext[9] << 16) |
              ((uint64_t)ciphertext[10] << 8) |
              (uint64_t)ciphertext[11];
    data_len = ciphertext_len - JNET_SESSION_DATA_HEADER;
    if (data_len < JNET_AEAD_MAX_TAG ||
        data_len - JNET_AEAD_MAX_TAG > session->cfg.max_payload) {
        return JNET_ERR_LIMIT;
    }
    pt_len = data_len - JNET_AEAD_MAX_TAG;
    if (*out_len < pt_len) {
        *out_len = pt_len;
        return JNET_ERR_LIMIT;
    }
    next = session->recv;
    status = session_recv_key(session, &next, counter, msg_key);
    if (status != JNET_OK) {
        return status;
    }
    nonce[0] = 0;
    nonce[1] = 0;
    nonce[2] = ciphertext[2];
    nonce[3] = ciphertext[3];
    memcpy(nonce + 4, ciphertext + 4, 8);
    status = jnet_crypto_aead_open(session->cfg.aead_alg,
                                   msg_key, sizeof(msg_key),
                                   nonce, sizeof(nonce),
                                   ciphertext, JNET_SESSION_DATA_HEADER,
                                   ciphertext + JNET_SESSION_DATA_HEADER, data_len,
                                   out, &pt_len);
    jnet_secure_zero(msg_key, sizeof(msg_key));
    if (status != JNET_OK) {
        return status;
    }
    session->recv = next;
    *out_len = pt_len;
    return JNET_OK;
}

jnet_status jnet_session_tick(jnet_session *session, jnet_time_ms now_ms)
{
    if (session == NULL) {
        return JNET_ERR_INVALID;
    }
    session->now_ms = now_ms;
    if (session->state == JNET_SESSION_HELLO_SENT ||
        session->state == JNET_SESSION_ACCEPT_SENT) {
        if (!session->handshake_timer_started) {
            session->handshake_timer_started = 1;
            session->handshake_start_ms = now_ms;
        } else if (session->cfg.handshake_timeout_ms != 0 &&
                   now_ms >= session->handshake_start_ms &&
                   now_ms - session->handshake_start_ms >=
                       session->cfg.handshake_timeout_ms) {
            session->state = JNET_SESSION_ERROR;
            return JNET_ERR_TIMEOUT;
        }
    }
    if (session->state == JNET_SESSION_ESTABLISHED) {
        if (session->cfg.rekey_interval_ms != 0 &&
            now_ms >= session->last_ratchet_ms &&
            now_ms - session->last_ratchet_ms >= session->cfg.rekey_interval_ms) {
            session->ratchet_due = 1;
        }
        if (session->cfg.rekey_messages != 0 &&
            session->messages_since_ratchet >= session->cfg.rekey_messages) {
            session->ratchet_due = 1;
        }
    }
    return JNET_OK;
}

int jnet_session_needs_ratchet(const jnet_session *session)
{
    return session != NULL && session->ratchet_due;
}

jnet_status jnet_session_ratchet_start(jnet_session *session,
                                       uint8_t *out, size_t *out_len)
{
    uint8_t unsigned_init[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t body[JNET_SESSION_MAX_HANDSHAKE];
    uint8_t sig_blob[SESSION_MAX_SIG_BLOB];
    size_t sig_blob_len = sizeof(sig_blob);
    uint8_t frame[SESSION_MAX_FRAME];
    uint8_t th_init[32];
    uint16_t new_epoch;
    size_t pk_len = sizeof(session->ratchet_pk);
    size_t sk_len = sizeof(session->ratchet_sk);
    size_t frame_len;
    size_t unsigned_init_len;
    session_writer w;
    jnet_status status;

    if (session == NULL || out == NULL || out_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (session->state != JNET_SESSION_ESTABLISHED) {
        return JNET_ERR_INVALID;
    }
    if (session->ratchet_pending) {
        return JNET_ERR_AGAIN;
    }
    if (session->send_epoch == UINT16_MAX) {
        return JNET_ERR_LIMIT;
    }
    if (*out_len < JNET_SESSION_MAX_HANDSHAKE) {
        *out_len = JNET_SESSION_MAX_HANDSHAKE;
        return JNET_ERR_LIMIT;
    }
    status = jnet_crypto_kem_keypair(JNET_ALG_KEM_X25519,
                                     session->ratchet_pk, &pk_len,
                                     session->ratchet_sk, &sk_len);
    if (status != JNET_OK) {
        return status;
    }
    new_epoch = (uint16_t)(session->send_epoch + 1);

    w.buf = unsigned_init;
    w.cap = sizeof(unsigned_init);
    w.len = 0;
    w.ok = 1;
    sw_u16(&w, new_epoch);
    sw_u16(&w, session->send_epoch);
    sw_blob(&w, session->ratchet_pk, pk_len);
    if (!w.ok) {
        return JNET_ERR_LIMIT;
    }
    unsigned_init_len = w.len;
    status = session_hash(session, "jnet-ratchet-init-v1",
                          unsigned_init, unsigned_init_len, NULL, 0, th_init);
    if (status != JNET_OK) {
        return status;
    }
    status = session_sign(session, th_init, sig_blob, &sig_blob_len);
    if (status != JNET_OK) {
        return status;
    }
    w.buf = body;
    w.cap = sizeof(body);
    w.len = 0;
    w.ok = 1;
    sw_bytes(&w, unsigned_init, unsigned_init_len);
    sw_blob(&w, sig_blob, sig_blob_len);
    if (!w.ok) {
        return JNET_ERR_LIMIT;
    }
    frame_len = session_frame(SESSION_MSG_RATCHET_INIT, body, w.len,
                              frame, sizeof(frame));
    if (frame_len == 0) {
        return JNET_ERR_LIMIT;
    }
    memcpy(out, frame, frame_len);
    *out_len = frame_len;
    session->ratchet_pk_len = pk_len;
    session->ratchet_sk_len = sk_len;
    session->ratchet_epoch = new_epoch;
    memcpy(session->th_ratchet_init, th_init, sizeof(th_init));
    memcpy(session->ratchet_ctrl_frame, frame, frame_len);
    session->ratchet_ctrl_frame_len = frame_len;
    session->ratchet_ctrl_kind = SESSION_RATCHET_CTRL_INIT;
    memset(session->ratchet_init_hash, 0, sizeof(session->ratchet_init_hash));
    session->ratchet_init_hash_set = 0;
    session->ratchet_retry_delay_ms = SESSION_RATCHET_RETRY_MIN_MS;
    session->ratchet_retry_at =
        session->now_ms + (jnet_time_ms)session->ratchet_retry_delay_ms;
    session->ratchet_pending = 1;
    session->ratchet_due = 0;
    return JNET_OK;
}

jnet_status jnet_session_ratchet_retransmit(jnet_session *session,
                                            uint8_t *out, size_t *out_len)
{
    unsigned delay;

    if (session == NULL || out == NULL || out_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (session->state != JNET_SESSION_ESTABLISHED) {
        return JNET_ERR_INVALID;
    }
    if (!session->ratchet_pending ||
        session->ratchet_ctrl_kind != SESSION_RATCHET_CTRL_INIT ||
        session->ratchet_ctrl_frame_len == 0) {
        return JNET_ERR_AGAIN;
    }
    if (session->now_ms < session->ratchet_retry_at) {
        return JNET_ERR_AGAIN;
    }
    if (*out_len < session->ratchet_ctrl_frame_len) {
        *out_len = session->ratchet_ctrl_frame_len;
        return JNET_ERR_LIMIT;
    }
    memcpy(out, session->ratchet_ctrl_frame, session->ratchet_ctrl_frame_len);
    *out_len = session->ratchet_ctrl_frame_len;
    delay = session->ratchet_retry_delay_ms;
    if (delay < SESSION_RATCHET_RETRY_MIN_MS) {
        delay = SESSION_RATCHET_RETRY_MIN_MS;
    }
    session->ratchet_retry_at =
        session->now_ms + (jnet_time_ms)delay;
    delay *= 2u;
    if (delay > SESSION_RATCHET_RETRY_MAX_MS) {
        delay = SESSION_RATCHET_RETRY_MAX_MS;
    }
    session->ratchet_retry_delay_ms = delay;
    return JNET_OK;
}

const jnet_node_id *jnet_session_peer_id(const jnet_session *session)
{
    if (session == NULL || !session->has_peer) {
        return NULL;
    }
    return &session->peer_id;
}
