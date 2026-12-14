#ifndef JNET_ATTACH_H
#define JNET_ATTACH_H

#include <stddef.h>
#include <stdint.h>

#include <jnet/crypto.h>
#include <jnet/export.h>
#include <jnet/session.h>
#include <jnet/status.h>
#include <jnet/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * JATTACH: a small multiplexed stream protocol for an ESP-like endpoint
 * attached to a full jnet peer over one authenticated link.
 *
 * The link (classic X25519/Ed25519) provides encryption and peer
 * authentication. JATTACH adds stream ids, OPEN/DATA/WINDOW/CLOSE frames and
 * a fixed per-stream window. Both sides may open streams.
 */

#define JNET_ATTACH_VERSION       1u
#define JNET_ATTACH_HEADER        14u
#define JNET_ATTACH_MAX_FRAME     1200u
#define JNET_ATTACH_MAX_STREAMS   8u
#define JNET_ATTACH_RX_BYTES      16384u
#define JNET_ATTACH_TX_BYTES      16384u
#define JNET_ATTACH_WINDOW        16384u
#define JNET_ATTACH_IDLE_MS       30000u
#define JNET_ATTACH_PK_MAX        64u
#define JNET_ATTACH_SIG_MAX       64u
#define JNET_ATTACH_TARGET_MAX    127u

typedef enum jnet_attach_stream_state {
    JNET_ATTACH_OPENING = 0,
    JNET_ATTACH_OPEN,
    JNET_ATTACH_CLOSED,
    JNET_ATTACH_RESET
} jnet_attach_stream_state;

typedef struct jnet_attach jnet_attach;
typedef struct jnet_attach_stream jnet_attach_stream;

typedef struct jnet_attach_grant {
    /* Authorised Ed25519 key. The ESP allowlist is keyed by this public key
     * or its fingerprint; node ids are not required. */
    uint8_t subject_pk[JNET_ATTACH_PK_MAX];
    size_t subject_pk_len;
    uint64_t exit_id;
    char target[JNET_ATTACH_TARGET_MAX + 1u];
    uint16_t port;
    uint64_t nonce;
    uint64_t timestamp_ms;
    uint8_t signature[JNET_ATTACH_SIG_MAX];
    size_t signature_len;
} jnet_attach_grant;

/* Send an encoded JATTACH frame. The callback owns link encryption and
 * transport writing. It must return JNET_ERR_AGAIN if the frame should be
 * retried by jnet_attach_tick(). */
typedef jnet_status (*jnet_attach_send_cb)(void *ctx, const uint8_t *data,
                                           size_t len);
/* Return 1 to accept an incoming stream. The callback should verify the grant
 * (jnet_attach_grant_verify), allowlist, target ACL and replay cache. */
typedef int (*jnet_attach_open_cb)(void *ctx, jnet_attach_stream *stream,
                                   const char *host, uint16_t port,
                                   const jnet_attach_grant *grant);

typedef struct jnet_attach_config {
    uint32_t struct_size;
    jnet_attach_send_cb send;   /* required */
    jnet_attach_open_cb on_open;
    void *ctx;
    uint8_t require_grant;      /* reject incoming streams without a grant */
    /* Stream ids are split by parity so both sides may open streams:
     * initiator starts at 1, responder at 2. */
    uint8_t initiator;
    uint16_t max_frame;         /* 0 selects JNET_ATTACH_MAX_FRAME */
} jnet_attach_config;

JNET_API jnet_attach_config jnet_attach_config_default(void);
JNET_API jnet_status jnet_attach_create(const jnet_attach_config *config,
                                        jnet_attach **out);
JNET_API void jnet_attach_destroy(jnet_attach *attach);

/* Feed one decrypted frame from the link. */
JNET_API void jnet_attach_input(jnet_attach *attach, const uint8_t *data,
                                size_t len);
/* Retry queued data/window/close frames. */
JNET_API void jnet_attach_tick(jnet_attach *attach, jnet_time_ms now_ms);

/* Open a stream to the peer. grant may be NULL when the peer does not require
 * one. */
JNET_API jnet_status jnet_attach_open(jnet_attach *attach, const char *host,
                                      uint16_t port,
                                      const jnet_attach_grant *grant,
                                      jnet_attach_stream **out);
JNET_API jnet_status jnet_attach_send(jnet_attach_stream *stream,
                                      const uint8_t *data, size_t len,
                                      size_t *sent);
JNET_API jnet_status jnet_attach_recv(jnet_attach_stream *stream, uint8_t *data,
                                      size_t cap, size_t *got);
JNET_API jnet_status jnet_attach_close(jnet_attach_stream *stream);
JNET_API void jnet_attach_stream_free(jnet_attach_stream *stream);
JNET_API jnet_attach_stream_state jnet_attach_stream_get_state(
    const jnet_attach_stream *stream);
JNET_API const char *jnet_attach_stream_host(
    const jnet_attach_stream *stream);
JNET_API uint16_t jnet_attach_stream_port(const jnet_attach_stream *stream);

/* Ed25519 capability token: exit_id || target || port || nonce || timestamp.
 * The subject is identified by its public key; an ESP allowlist maps keys to
 * permissions. */
JNET_API jnet_status jnet_attach_grant_sign(jnet_attach_grant *grant,
                                            const jnet_identity *identity,
                                            uint64_t exit_id,
                                            const char *target, uint16_t port,
                                            uint64_t nonce,
                                            jnet_time_ms now_ms);
JNET_API jnet_status jnet_attach_grant_verify(const jnet_attach_grant *grant,
                                              jnet_time_ms now_ms,
                                              jnet_time_ms max_age_ms);
/* Wire encoding used inside OPEN frames and JEXIT requests. */
JNET_API jnet_status jnet_attach_grant_encode(const jnet_attach_grant *grant,
                                              uint8_t *out, size_t cap,
                                              size_t *out_len);
JNET_API jnet_status jnet_attach_grant_decode(jnet_attach_grant *grant,
                                              const uint8_t *in, size_t len,
                                              size_t *used);

#ifdef __cplusplus
}
#endif

#endif /* JNET_ATTACH_H */
