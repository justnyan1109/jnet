#ifndef JNET_SESSION_H
#define JNET_SESSION_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/alloc.h"
#include "jnet/crypto.h"
#include "jnet/export.h"
#include "jnet/status.h"
#include "jnet/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JNET_SESSION_VERSION          1u
#define JNET_SESSION_KEY_SIZE         32u
#define JNET_SESSION_NONCE_SIZE       12u
#define JNET_SESSION_FINISHED_SIZE    32u
#ifdef JNET_MCU
#define JNET_SESSION_MAX_HANDSHAKE    4096u
#define JNET_SESSION_MAX_PAYLOAD      2048u
#else
#define JNET_SESSION_MAX_HANDSHAKE    16384u
#define JNET_SESSION_MAX_PAYLOAD      65000u
#endif
#define JNET_SESSION_DATA_HEADER      12u
#define JNET_SESSION_REPLAY_WINDOW    64u

typedef enum jnet_session_state {
    JNET_SESSION_IDLE = 0,
    JNET_SESSION_HELLO_SENT,
    JNET_SESSION_ACCEPT_SENT,
    JNET_SESSION_ESTABLISHED,
    JNET_SESSION_CLOSED,
    JNET_SESSION_ERROR
} jnet_session_state;

typedef struct jnet_identity_config {
    jnet_alg sig_alg;    /* classic signature, e.g. Ed25519 */
    jnet_alg pq_sig_alg; /* PQ signature, e.g. ML-DSA-65; NONE disables */
} jnet_identity_config;

typedef struct jnet_identity {
    jnet_alg sig_alg;
    jnet_alg pq_sig_alg;
    jnet_node_id id;

    uint8_t sig_pk[JNET_SIG_MAX_PUBLIC_KEY];
    size_t sig_pk_len;
    uint8_t sig_sk[JNET_SIG_MAX_SECRET_KEY];
    size_t sig_sk_len;

    uint8_t pq_pk[JNET_SIG_MAX_PUBLIC_KEY];
    size_t pq_pk_len;
    uint8_t pq_sk[JNET_SIG_MAX_SECRET_KEY];
    size_t pq_sk_len;
} jnet_identity;

typedef struct jnet_session_config {
    int initiator;
    const jnet_identity *identity;

    jnet_alg kem_alg;
    jnet_alg aead_alg;
    jnet_alg hash_alg;
    jnet_alg kdf_alg;

    uint32_t max_payload;
    uint64_t rekey_messages;   /* 0 disables message-based rekey */
    jnet_time_ms rekey_interval_ms; /* 0 disables time-based rekey */
    jnet_time_ms handshake_timeout_ms;
    jnet_allocator alloc;
} jnet_session_config;

typedef struct jnet_session jnet_session;

/* JNET_CRYPTO=classic disables the PQ signature in the default identity. */
JNET_API jnet_identity_config jnet_identity_config_default(void);
/* Ed25519 only. Use with jnet_link_config_classic() on peers whose OpenSSL
 * predates ML-DSA, or to isolate classic/PQ interop testing. */
JNET_API jnet_identity_config jnet_identity_config_classic(void);
JNET_API jnet_status jnet_identity_generate(jnet_identity *identity,
                                            const jnet_identity_config *config);
JNET_API jnet_status jnet_identity_recompute_id(jnet_identity *identity);
JNET_API void jnet_identity_clear(jnet_identity *identity);

JNET_API jnet_session_config jnet_session_config_default(const jnet_identity *identity,
                                                         int initiator);
JNET_API jnet_status jnet_session_create(const jnet_session_config *config,
                                         jnet_session **out);
JNET_API void jnet_session_destroy(jnet_session *session);
JNET_API jnet_session_state jnet_session_get_state(const jnet_session *session);

/*
 * Handshake:
 *   initiator: start() -> HELLO
 *   responder: receive(HELLO) -> ACCEPT
 *   initiator: receive(ACCEPT) -> FINISHED, state ESTABLISHED
 *   responder: receive(FINISHED) -> no output, state ESTABLISHED
 *
 * out_len is an in/out capacity. If it is too small, JNET_ERR_LIMIT is
 * returned and *out_len is set to the required size.
 */
JNET_API jnet_status jnet_session_start(jnet_session *session,
                                        uint8_t *out, size_t *out_len);
JNET_API jnet_status jnet_session_receive(jnet_session *session,
                                          const uint8_t *in, size_t in_len,
                                          uint8_t *out, size_t *out_len);

/* Data plane. Both peers must be ESTABLISHED. */
JNET_API jnet_status jnet_session_send(jnet_session *session,
                                       const uint8_t *plaintext, size_t plaintext_len,
                                       uint8_t *out, size_t *out_len);
JNET_API jnet_status jnet_session_open(jnet_session *session,
                                       const uint8_t *ciphertext, size_t ciphertext_len,
                                       uint8_t *out, size_t *out_len);

/* Advance session time for time-based rekey policy. */
JNET_API jnet_status jnet_session_tick(jnet_session *session, jnet_time_ms now_ms);
/* 1 if a rekey is due; then the initiator calls jnet_session_ratchet_start(). */
JNET_API int jnet_session_needs_ratchet(const jnet_session *session);

/*
 * DH ratchet (initiator only in the current implementation). Produces a
 * RATCHET_INIT frame; the responder's jnet_session_receive() returns
 * RATCHET_ACK, and the initiator's jnet_session_receive() completes it.
 * Data sending is blocked (JNET_ERR_AGAIN) while a ratchet is pending.
 */
JNET_API jnet_status jnet_session_ratchet_start(jnet_session *session,
                                                uint8_t *out, size_t *out_len);
/* Called from the tick loop while a ratchet INIT is pending: returns the
 * cached INIT frame again once the retry timer expires (JNET_ERR_AGAIN when
 * not due). The responder caches its ACK and resends it on duplicate INIT. */
JNET_API jnet_status jnet_session_ratchet_retransmit(jnet_session *session,
                                                     uint8_t *out,
                                                     size_t *out_len);

/* NULL until the peer identity has been authenticated. */
JNET_API const jnet_node_id *jnet_session_peer_id(const jnet_session *session);

#ifdef __cplusplus
}
#endif

#endif /* JNET_SESSION_H */
