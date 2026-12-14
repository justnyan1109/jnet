#ifndef JNET_LINK_H
#define JNET_LINK_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/alloc.h"
#include "jnet/crypto.h"
#include "jnet/export.h"
#include "jnet/session.h"
#include "jnet/status.h"
#include "jnet/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JNET_LINK_VERSION          1u
#define JNET_LINK_KEY_SIZE         32u
#define JNET_LINK_NONCE_SIZE       12u
#ifdef JNET_MCU
/* The link layer keeps handshake and frame buffers on the stack in several
 * places; the host-sized limits do not fit an MCU task stack. Classic
 * X25519/Ed25519 handshakes are well below 4 KiB. */
#define JNET_LINK_MAX_HANDSHAKE    4096u
#define JNET_LINK_MAX_PAYLOAD      2048u
#define JNET_LINK_MAX_FRAME        2304u
#else
#define JNET_LINK_MAX_HANDSHAKE    16384u
#define JNET_LINK_MAX_PAYLOAD      67000u
#define JNET_LINK_MAX_FRAME        67584u
#endif
/* Largest payload any peer may advertise, independent of the local limit.
 * The effective send size is min(local, peer). */
#define JNET_LINK_MAX_PAYLOAD_WIRE 67000u

typedef enum jnet_link_state {
    JNET_LINK_IDLE = 0,
    JNET_LINK_HELLO_SENT,
    JNET_LINK_ACCEPT_SENT,
    JNET_LINK_ESTABLISHED,
    JNET_LINK_ERROR
} jnet_link_state;

typedef struct jnet_link_config {
    int initiator;
    const jnet_identity *identity;

    jnet_alg kem_alg;
    jnet_alg aead_alg;
    jnet_alg hash_alg;
    jnet_alg kdf_alg;

    uint32_t max_payload;
    jnet_allocator alloc;
} jnet_link_config;

typedef struct jnet_link jnet_link;

/* JNET_CRYPTO=classic|composed overrides the default KEM for environments
 * without ML-KEM or for cross-backend interop tests. */
JNET_API jnet_link_config jnet_link_config_default(const jnet_identity *identity,
                                                   int initiator);
/* X25519 + Ed25519 + ChaCha20-Poly1305 + HKDF-SHA256. Both peers must use
 * this configuration; it is the fallback for OpenSSL releases without
 * ML-KEM/ML-DSA. */
JNET_API jnet_link_config jnet_link_config_classic(const jnet_identity *identity,
                                                   int initiator);
JNET_API jnet_status jnet_link_create(const jnet_link_config *config,
                                      jnet_link **out);
JNET_API void jnet_link_destroy(jnet_link *link);
JNET_API jnet_link_state jnet_link_get_state(const jnet_link *link);
/* Largest plaintext accepted for one frame: the local limit capped by the
 * peer's advertised limit. 0 means "no link". */
JNET_API size_t jnet_link_max_send(const jnet_link *link);

JNET_API jnet_status jnet_link_start(jnet_link *link,
                                     uint8_t *out, size_t *out_len);
JNET_API jnet_status jnet_link_receive(jnet_link *link,
                                       const uint8_t *in, size_t in_len,
                                       uint8_t *out, size_t *out_len);

JNET_API jnet_status jnet_link_send(jnet_link *link,
                                    const uint8_t *plaintext, size_t plaintext_len,
                                    uint8_t *out, size_t *out_len);
JNET_API jnet_status jnet_link_open(jnet_link *link,
                                    const uint8_t *ciphertext, size_t ciphertext_len,
                                    uint8_t *out, size_t *out_len);

/* Link rekey. start() is initiator-only and emits a control frame that must
 * be sent to the peer. The peer processes it inside jnet_link_open(); the
 * responder's ACK is then available via take_control(). */
JNET_API jnet_status jnet_link_rekey_start(jnet_link *link,
                                           uint8_t *out, size_t *out_len);
/* 1 while an initiator rekey awaits the peer's ACK. Calling rekey_start()
 * again in this state returns the cached INIT frame for retransmission. */
JNET_API int jnet_link_rekey_pending(const jnet_link *link);
JNET_API jnet_status jnet_link_take_control(jnet_link *link,
                                            uint8_t *out, size_t *out_len);

JNET_API const jnet_node_id *jnet_link_peer_id(const jnet_link *link);
/* Current rekey epoch of the link's send keys. */
JNET_API uint16_t jnet_link_epoch(const jnet_link *link);
/* Copy the peer's identity public keys authenticated by the link handshake.
 * sig_len/pq_len are in/out capacities; on JNET_ERR_LIMIT they are set to the
 * required sizes. */
JNET_API jnet_status jnet_link_peer_key(const jnet_link *link,
                                        uint8_t *sig_pk, size_t *sig_len,
                                        uint8_t *pq_pk, size_t *pq_len);

/* Transport-control helper: truncated HMAC for UDP ACK frames. The tag uses
 * per-direction keys derived from the established link. */
JNET_API jnet_status jnet_link_ack_tag(const jnet_link *link,
                                       const uint8_t *packet, size_t len,
                                       uint8_t out[8]);
JNET_API int jnet_link_ack_verify(const jnet_link *link,
                                  const uint8_t *packet, size_t len,
                                  const uint8_t tag[8]);

#ifdef __cplusplus
}
#endif

#endif /* JNET_LINK_H */
