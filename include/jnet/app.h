#ifndef JNET_APP_H
#define JNET_APP_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/export.h"
#include "jnet/io.h"
#include "jnet/node.h"
#include "jnet/reactor.h"
#include "jnet/route.h"
#include "jnet/status.h"
#include "jnet/transport.h"
#include "jnet/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Small application facade over jnet_node.
 *
 * A messenger, agent or bot needs the same plumbing: a reactor, a node, an
 * identity, a listener, bootstrap peers, map flags and a poll loop. jnet_app
 * owns that plumbing so the application only deals with its own state.
 *
 * The app borrows the identity and any reactor/io passed in the config. If no
 * reactor is supplied, jnet_app_create() creates and owns one. The node and
 * the reactor it created are destroyed by jnet_app_destroy().
 *
 * Callbacks receive config.ctx and may call jnet_app_send() directly, including
 * from inside a receive callback: the node queues replies and flushes them on
 * the next poll.
 */

typedef struct jnet_app jnet_app;

typedef struct jnet_app_peer {
    const char *host; /* borrowed for the duration of create */
    uint16_t port;
} jnet_app_peer;

typedef struct jnet_app_config {
    /* Set by jnet_app_config_default(). A non-zero value must match the
     * library's struct size. */
    uint32_t struct_size;
    const jnet_identity *identity; /* required, borrowed */
    jnet_reactor *reactor;         /* optional; NULL creates an owned reactor */
    jnet_io *io;                   /* optional, borrowed */

    uint8_t listen;      /* 1: create a listener */
    uint8_t bind_any;    /* 1: bind 0.0.0.0 instead of loopback */
    uint16_t listen_port; /* 0 with listen=1 binds an ephemeral port */
    /* Tracked channel receipt timeout. 0 selects the default 5000 ms. */
    jnet_time_ms delivery_timeout_ms;

    jnet_transport_kind transport; /* 0 selects TCP */
    jnet_node_routing routing;     /* 0 selects Ironwood */
    /* Skip route-level DATA_ACK. Useful for app channels over TCP/QUIC or
     * when the application provides its own delivery receipt. */
    uint8_t disable_route_ack;

    /* Local capability annotation published through the map. Only
     * JNET_MAP_FLAG_CAP_MASK bits are accepted. */
    uint32_t map_flags;

    const jnet_app_peer *peers; /* borrowed only during create */
    size_t peer_count;

    jnet_node_message_cb on_message;
    jnet_node_channel_msg_cb on_channel_message;
    jnet_node_peer_cb on_peer;
    jnet_node_session_cb on_session;
    jnet_node_session_msg_cb on_session_message;
    jnet_node_map_event_cb on_map_event;
    jnet_node_stream_open_cb on_stream_open;
    jnet_node_stream_state_cb on_stream_state;
    void *ctx;
} jnet_app_config;

JNET_API jnet_app_config jnet_app_config_default(const jnet_identity *identity);

JNET_API jnet_status jnet_app_create(const jnet_app_config *config,
                                     jnet_app **out);
JNET_API void jnet_app_destroy(jnet_app *app);

/* Tick the node and run up to budget non-blocking reactor iterations. */
JNET_API jnet_status jnet_app_poll(jnet_app *app, jnet_time_ms now_ms,
                                   unsigned budget);

/* Escape hatches for advanced use (streams, explicit paths, peers, stats). */
JNET_API jnet_node *jnet_app_node(jnet_app *app);
JNET_API jnet_reactor *jnet_app_reactor(jnet_app *app);
JNET_API const jnet_node_id *jnet_app_local_id(const jnet_app *app);
JNET_API uint16_t jnet_app_bound_port(const jnet_app *app);

/* Channel datagram over an E2E session. Opens a session on demand. */
JNET_API jnet_status jnet_app_send(jnet_app *app, const jnet_node_id *dst,
                                   jnet_channel channel,
                                   const uint8_t *data, size_t len);
/* Send several datagrams in one frame; the peer still gets one callback per
 * message. */
JNET_API jnet_status jnet_app_send_batch(jnet_app *app,
                                         const jnet_node_id *dst,
                                         const jnet_channel_msg *msgs,
                                         size_t count);
/* Same, with an application-level delivery receipt. */
JNET_API jnet_status jnet_app_send_tracked(
    jnet_app *app, const jnet_node_id *dst, jnet_channel channel,
    const uint8_t *data, size_t len, uint64_t *message_id,
    jnet_node_delivery_cb cb, void *cb_ctx);

/* Explicit path (onion/source route). path[0] is the first hop. The payload
 * is forwarded as-is, without an E2E session: the application owns any
 * onion/encryption layer it needs. */
JNET_API jnet_status jnet_app_send_path(jnet_app *app,
                                        const jnet_node_id *path,
                                        size_t path_len, jnet_channel channel,
                                        const uint8_t *data, size_t len);
JNET_API jnet_status jnet_app_send_path_tracked(
    jnet_app *app, const jnet_node_id *path, size_t path_len,
    jnet_channel channel, const uint8_t *data, size_t len,
    uint64_t *message_id, jnet_node_delivery_cb cb, void *cb_ctx);

/* Reliable byte stream, useful for attachments and HTTP-like flows. */
JNET_API jnet_status jnet_app_stream_open(jnet_app *app,
                                          const jnet_node_id *dst,
                                          jnet_node_stream **out);

JNET_API size_t jnet_app_map_snapshot(const jnet_app *app,
                                      jnet_map_entry *out, size_t max);
JNET_API int jnet_app_has_route(const jnet_app *app,
                                const jnet_node_id *dst);

#ifdef __cplusplus
}
#endif

#endif /* JNET_APP_H */
