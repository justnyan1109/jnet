#ifndef JNET_NODE_H
#define JNET_NODE_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/export.h"
#include "jnet/io.h"
#include "jnet/locator.h"
#include "jnet/reactor.h"
#include "jnet/route.h"
#include "jnet/session.h"
#include "jnet/status.h"
#include "jnet/transport.h"
#include "jnet/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Minimal node facade.
 *
 * jnet_node composes the identity, the pure routing model and the TCP link
 * transport. It owns a jnet_route, maps transport connections to route link
 * IDs and forwards route payloads between them. The caller still owns the
 * reactor, the completion backend and the identity; the node borrows them.
 *
 * The node does not read the reactor loop by itself. Call jnet_node_tick()
 * periodically from the same loop that drives jnet_reactor_run_once(), or use
 * jnet_node_poll() to do both in one call. A payload sent to the local node is
 * delivered synchronously from inside the route dispatch. Replies issued from
 * callbacks are queued and flushed from the next tick, so on_message() may call
 * jnet_node_send()/jnet_node_send_channel() safely; it must not call
 * jnet_node_tick() or jnet_node_poll() re-entrantly.
 */

typedef struct jnet_node jnet_node;

#ifdef JNET_MCU
#define JNET_NODE_MAX_LINKS 8u
#else
#define JNET_NODE_MAX_LINKS 64u
#endif
#define JNET_NODE_MAX_PAYLOAD 2048u

typedef void (*jnet_node_message_cb)(void *ctx, const jnet_node_id *src,
                                     const jnet_node_id *dst,
                                     const uint8_t *data, size_t len);
typedef void (*jnet_node_peer_cb)(void *ctx, const jnet_node_id *peer, int up);
typedef void (*jnet_node_session_cb)(void *ctx, const jnet_node_id *peer,
                                     int established);
typedef void (*jnet_node_session_msg_cb)(void *ctx, const jnet_node_id *peer,
                                         const uint8_t *data, size_t len);
typedef uint16_t jnet_channel;
#define JNET_CHANNEL_RAW 0u
#define JNET_CHANNEL_HEADER_SIZE 6u
typedef void (*jnet_node_channel_msg_cb)(void *ctx,
                                         const jnet_node_id *src,
                                         jnet_channel channel,
                                         const uint8_t *data, size_t len);

#define JNET_NODE_CHANNEL_STREAM 0xFFFFu
#define JNET_NODE_CHANNEL_COVER 0xFFFEu
#define JNET_NODE_CHANNEL_PATH 0xFFFDu
#define JNET_NODE_CHANNEL_BATCH 0xFFFAu
#define JNET_NODE_CHANNEL_RECEIPT 0xFFFBu
#define JNET_NODE_CHANNEL_CANDIDATE 0xFFFCu
#define JNET_NODE_CHANNEL_PING 0xFFF9u
#define JNET_NODE_CHANNEL_PONG 0xFFF8u
#define JNET_NODE_MAX_PATH 8u
#define JNET_NODE_PATH_MAX 3072u
#define JNET_NODE_TRACKED_MAX 4096u
#ifdef JNET_MCU
#define JNET_NODE_MAX_STREAMS 8u
#else
#define JNET_NODE_MAX_STREAMS 64u
#endif
#ifdef JNET_MCU
#define JNET_NODE_STREAM_SEGMENT 1024u
#else
#define JNET_NODE_STREAM_SEGMENT 4096u
#endif
#ifdef JNET_MCU
#define JNET_NODE_MAX_DELAYED 8u
#else
#define JNET_NODE_MAX_DELAYED 32u
#endif
#define JNET_NODE_DELAY_MAX 4096u

typedef struct jnet_node_stream jnet_node_stream;

typedef enum jnet_node_stream_state {
    JNET_NODE_STREAM_CLOSED = 0,
    JNET_NODE_STREAM_SYN_SENT,
    JNET_NODE_STREAM_OPENING,
    JNET_NODE_STREAM_OPEN,
    JNET_NODE_STREAM_CLOSING,
    JNET_NODE_STREAM_RESET
} jnet_node_stream_state;

typedef void (*jnet_node_stream_open_cb)(void *ctx, const jnet_node_id *peer,
                                         jnet_node_stream *stream);
typedef void (*jnet_node_stream_state_cb)(void *ctx, jnet_node_stream *stream,
                                          jnet_node_stream_state state);
typedef enum jnet_node_candidate_kind {
    JNET_NODE_CANDIDATE_HOST = 0,
    JNET_NODE_CANDIDATE_SRFLX = 1,
    JNET_NODE_CANDIDATE_RELAY = 2
} jnet_node_candidate_kind;

typedef struct jnet_node_candidate {
    jnet_node_id peer;
    char ip[64];
    uint16_t port;
    uint8_t kind;
    uint16_t priority; /* lower is better */
} jnet_node_candidate;

typedef void (*jnet_node_candidate_cb)(void *ctx, const jnet_node_id *peer,
                                       const char *ip, uint16_t port);
typedef void (*jnet_node_candidate_ex_cb)(void *ctx,
                                          const jnet_node_candidate *cand);

/* Optional outbound filter, primarily for lossy-network tests. Return 0 to
 * drop this channel datagram; returning 1 sends it normally. */
typedef int (*jnet_node_send_filter_cb)(void *ctx, const jnet_node_id *dst,
                                        jnet_channel channel,
                                        const uint8_t *data, size_t len);

typedef enum jnet_map_event {
    JNET_MAP_NODE_ADDED = 1,
    JNET_MAP_NODE_REMOVED,
    JNET_MAP_COORDS_CHANGED,
    JNET_MAP_PARENT_CHANGED,
    JNET_MAP_NODE_UPDATED
} jnet_map_event;

typedef void (*jnet_node_map_event_cb)(void *ctx, jnet_map_event event,
                                       const jnet_map_entry *entry);
typedef void (*jnet_node_delivery_cb)(void *ctx, const jnet_node_id *dst,
                                      uint64_t message_id,
                                      jnet_status status);
typedef void (*jnet_node_lookup_cb)(void *ctx, const jnet_node_id *dst,
                                    uint64_t request_id, jnet_status status,
                                    const jnet_node_id *path, size_t path_len);

typedef enum jnet_node_routing {
    JNET_NODE_ROUTING_TREE_DHT = 0,   /* legacy reference: tree + DHT locator */
    JNET_NODE_ROUTING_TREE_FLOOD = 1, /* tree + flood locator, for comparison */
    JNET_NODE_ROUTING_IRONWOOD = 2,   /* compact Ironwood (default); the
                                       * exact behavior-port is selected with
                                       * JNET_BACKEND_FULL=1 */
    JNET_NODE_ROUTING_IRONWOOD_MESH = 3, /* separate mesh-stable Ironwood copy */
    JNET_NODE_ROUTING_MESH = 4           /* native link-state mesh backend */
} jnet_node_routing;

typedef struct jnet_node_peer_config {
    const char *host;
    uint16_t port;
} jnet_node_peer_config;

typedef struct jnet_node_config {
    /* Set by jnet_node_config_default(). Zero is accepted for legacy
     * callers; a non-zero value must match the library's struct size. */
    uint32_t struct_size;
    jnet_reactor *reactor;        /* required */
    jnet_io *io;                  /* optional, shared completion backend */
    /* Link I/O path: 0 = default (completion when io is set, readiness
     * otherwise), 1 = force readiness (reactor), -1 = force completion. */
    int use_readiness;
    const jnet_identity *identity; /* required, borrowed */

    /* Link algorithm overrides. JNET_ALG_NONE keeps the default native
     * hybrid KEM. Both peers must be configured identically; for OpenSSL
     * without ML-KEM use JNET_ALG_KEM_X25519 with a classic identity. */
    jnet_alg kem_alg;
    jnet_alg aead_alg;
    jnet_alg hash_alg;
    jnet_alg kdf_alg;

    /* Listen automatically from jnet_node_create() when non-zero. */
    uint16_t listen_port;
    int backlog;
    /* 0 binds loopback; 1 binds 0.0.0.0 for internet-facing nodes. */
    uint8_t bind_any;

    /* Static bootstrap peers, dialed from jnet_node_create(). The array is
     * borrowed for the duration of create only; peers are copied into the
     * node's outbound slots. More peers can be added at runtime with
     * jnet_node_add_peer(). */
    const jnet_node_peer_config *initial_peers;
    size_t initial_peer_count;

    /* Outbound TCP client policy. Zero selects a sensible default. */
    jnet_time_ms reconnect_ms;
    jnet_time_ms reconnect_max_ms;
    jnet_time_ms keepalive_ms;
    jnet_time_ms idle_timeout_ms;
    jnet_time_ms handshake_timeout_ms;
    jnet_time_ms rekey_interval_ms;
    /* Peer RTT probe interval. 0 disables; default 1000 ms. */
    jnet_time_ms rtt_interval_ms;

    /* Opt-in cover traffic to direct peers. Zero interval disables. Sends
     * random payloads on JNET_NODE_CHANNEL_COVER once a session is up; the
     * receiver drops them. Useful for mixnet-style constant traffic. */
    jnet_time_ms cover_interval_ms;
    uint16_t cover_size;
    /* Opt-in random delay applied by relays forwarding JNET_NODE_CHANNEL_PATH
     * datagrams. 0 disables. */
    jnet_time_ms path_delay_max_ms;
    /* Close an idle stream after this many ms. 0 disables. */
    jnet_time_ms stream_idle_ms;

    /* Route tuning. Zero selects jnet_route_config_default() values. */
    jnet_time_ms announce_interval_ms;
    jnet_time_ms heartbeat_interval_ms;
    jnet_time_ms parent_timeout_ms;
    jnet_time_ms lookup_timeout_ms;
    uint16_t max_links;
    /* Concurrent streams. 0 selects 16, hard cap JNET_NODE_MAX_STREAMS. */
    uint16_t max_streams;
    /* Self-certifying key-directory cache. 0 selects 16 entries and 5 min. */
    uint16_t max_keys;
    jnet_time_ms key_ttl_ms;
    uint8_t lookup_ttl;
    uint8_t max_hops;
    uint8_t disable_bloom_data; /* default: Bloom-guided forwarding */
    /* L3 tunnels can skip route-level DATA_ACK/pending: TCP above retransmits.
     * Keep 0 for message-based tools that rely on route delivery. */
    uint8_t disable_route_ack;
    /* Opt-in: automatically punch when a candidate arrives and no direct link
     * to that peer exists. Both sides must enable it. */
    uint8_t auto_punch;
    uint8_t disable_sessions;   /* default: E2E sessions enabled; payloads
                                 * starting with "JSES" are reserved for
                                 * session framing and "JCTL" requests for
                                 * the overlay control channel */
    uint8_t disable_e2e;        /* default 0: jnet_node_send queues payloads
                                 * until an E2E session is established. Set to
                                 * 1 for raw hop-by-hop payloads. */
    /* Shared secret for the JCTL stats channel. NULL/empty disables the
     * channel entirely; the request carries a length-prefixed token. */
    const char *control_token;
    /* Opt-in persistent local blocklist and received revocations. Empty
     * disables persistence. */
    char blocklist_file[512];
    /* Optional IPv6 overlay prefix. bits=0 selects 0600::/7. */
    uint8_t address_prefix[16];
    uint8_t address_prefix_bits;
    /* Routing backend. Current tree+DHT stays available under a flag even
     * after Ironwood becomes the default. locator_ops overrides this field
     * when non-NULL. */
    jnet_node_routing routing;
    jnet_transport_kind transport; /* default: JNET_TRANSPORT_TCP */
    const jnet_locator_ops *locator_ops; /* NULL selects from routing */

    jnet_node_message_cb on_message;
    jnet_node_peer_cb on_peer;
    jnet_node_session_cb on_session;
    jnet_node_session_msg_cb on_session_message;
    jnet_node_channel_msg_cb on_channel_message;
    jnet_node_stream_open_cb on_stream_open;
    jnet_node_stream_state_cb on_stream_state;
    jnet_node_candidate_cb on_candidate;
    jnet_node_candidate_ex_cb on_candidate_ex;
    jnet_node_map_event_cb on_map_event;
    jnet_node_lookup_cb on_lookup_done;
    jnet_node_send_filter_cb send_filter;
    void *ctx;
    /* Delivery receipt timeout for tracked channel datagrams. 0 selects the
     * default 5000 ms. Kept at the end so earlier field offsets stay stable. */
    jnet_time_ms delivery_timeout_ms;
    /* Soft per-second cap on incoming NAT candidate payloads. 0 disables. */
    uint16_t rate_limit_candidate_pps;
    /* Soft per-second cap on incoming key-directory records. 0 disables. */
    uint16_t rate_limit_key_pps;
    /* Soft per-link caps on Ironwood lookup/announce frames. 0 disables. */
    uint16_t rate_limit_lookup_pps;
    uint16_t rate_limit_announce_pps;
} jnet_node_config;

JNET_API jnet_node_config jnet_node_config_default(const jnet_identity *identity);

/* Effective non-secret settings for diagnostics. */
typedef struct jnet_node_settings {
    jnet_transport_kind transport;
    jnet_node_routing routing;
    jnet_time_ms announce_interval_ms;
    jnet_time_ms heartbeat_interval_ms;
    jnet_time_ms parent_timeout_ms;
    jnet_time_ms stream_idle_ms;
    jnet_time_ms key_ttl_ms;
    uint16_t max_links;
    uint16_t max_streams;
    uint16_t max_keys;
    uint8_t disable_e2e;
    uint8_t disable_sessions;
    uint8_t disable_route_ack;
    uint8_t disable_bloom_data;
    uint8_t auto_punch;
    jnet_alg kem_alg;
    jnet_alg aead_alg;
    jnet_alg hash_alg;
    jnet_alg kdf_alg;
    jnet_time_ms delivery_timeout_ms;
    uint16_t rate_limit_candidate_pps;
    uint16_t rate_limit_key_pps;
    uint16_t rate_limit_lookup_pps;
    uint16_t rate_limit_announce_pps;
} jnet_node_settings;

JNET_API jnet_node_settings jnet_node_get_settings(const jnet_node *node);

/* Blocking STUN discovery for a UDP listener. Returns the mapped address of
 * the listener itself, so it can be advertised for direct links. */
JNET_API jnet_status jnet_node_stun(const jnet_node *node, const char *server,
                                    uint16_t port, jnet_time_ms timeout_ms,
                                    char *ip, size_t ip_cap,
                                    uint16_t *mapped_port);

/* Send a NAT-opening probe from the UDP listener socket. This only opens the
 * local mapping; the application still coordinates candidates and decides
 * which side calls jnet_node_connect(). */
JNET_API jnet_status jnet_node_punch(jnet_node *node, const char *ip,
                                     uint16_t port);

/* Both peers call this with the other side's candidate. Both send a punch
 * probe; the lower node_id additionally starts the outbound link. */
JNET_API jnet_status jnet_node_punch_peer(jnet_node *node,
                                          const jnet_node_id *peer,
                                          const char *ip, uint16_t port);

JNET_API jnet_status jnet_node_create(const jnet_node_config *config,
                                      jnet_node **out);
JNET_API void jnet_node_destroy(jnet_node *node);

JNET_API jnet_status jnet_node_listen(jnet_node *node, uint16_t port,
                                      uint16_t *bound_port);
JNET_API jnet_status jnet_node_connect(jnet_node *node, const char *host,
                                       uint16_t port);
/* Runtime peer management. add_peer is idempotent for an existing
 * host:port; remove_peer stops the outbound client and takes the route link
 * down. Initial peers from the config use the same machinery. */
JNET_API jnet_status jnet_node_add_peer(jnet_node *node, const char *host,
                                        uint16_t port);
JNET_API jnet_status jnet_node_remove_peer(jnet_node *node, const char *host,
                                           uint16_t port);
/* Drop the direct link to a known peer id (outbound or inbound). For an
 * outbound link this also stops its reconnecting client. */
JNET_API jnet_status jnet_node_remove_peer_id(jnet_node *node,
                                              const jnet_node_id *peer);
/* Send an application payload. By default it is queued until an E2E session
 * with dst is established, then sent as JSES ciphertext (relays cannot read
 * it). Returns JNET_ERR_FULL if the bounded E2E queue is full. Set
 * disable_e2e (or disable_sessions) for raw hop-by-hop payloads. */
JNET_API jnet_status jnet_node_send(jnet_node *node, const jnet_node_id *dst,
                                    const uint8_t *data, size_t len);
/*
 * Multiplexed application datagrams. channel 0 is reserved for legacy raw
 * payloads; channels 1..65535 carry a small local header and are delivered
 * through on_channel_message instead of on_session_message/on_message.
 *
 * This is an experimental application API; the channel framing is not part of
 * the route wire.
 */
JNET_API jnet_status jnet_node_send_channel(jnet_node *node,
                                            const jnet_node_id *dst,
                                            jnet_channel channel,
                                            const uint8_t *data, size_t len);

typedef struct jnet_channel_msg {
    jnet_channel channel;
    const uint8_t *data;
    size_t len;
} jnet_channel_msg;

/* Send several application datagrams in one route/session frame. The receiver
 * still gets one on_channel_message callback per message. This amortizes the
 * per-frame overhead for short messages. */
JNET_API jnet_status jnet_node_send_channel_batch(
    jnet_node *node, const jnet_node_id *dst, const jnet_channel_msg *msgs,
    size_t count);

/* Exchange an external UDP candidate with a peer over the overlay. The peer's
 * on_candidate callback fires; this is signaling only, not hole punching. */
JNET_API jnet_status jnet_node_send_candidate(jnet_node *node,
                                              const jnet_node_id *dst,
                                              const char *ip, uint16_t port);
JNET_API jnet_status jnet_node_send_candidate_ex(
    jnet_node *node, const jnet_node_id *dst, const char *ip, uint16_t port,
    jnet_node_candidate_kind kind, uint16_t priority);

typedef enum jnet_node_pair_state {
    JNET_NODE_PAIR_WAITING = 0,
    JNET_NODE_PAIR_CHECKING = 1,
    JNET_NODE_PAIR_FAILED = 2,
    JNET_NODE_PAIR_SUCCEEDED = 3
} jnet_node_pair_state;

typedef struct jnet_node_candidate_info {
    jnet_node_id peer;
    char ip[64];
    uint16_t port;
    uint8_t kind;
    uint16_t priority;
    uint8_t attempts;
    jnet_time_ms expires_ms;
    /* Candidate-pair state; the local endpoint is this node's listener. */
    uint8_t state;
    jnet_time_ms deadline_ms;
} jnet_node_candidate_info;

/* Copy the pending auto-punch candidate queue. Returns the total count. */
JNET_API size_t jnet_node_candidate_list(const jnet_node *node,
                                         jnet_node_candidate_info *out,
                                         size_t max);

typedef struct jnet_node_nat_stats {
    uint64_t candidates_received;
    uint64_t punch_attempts;
    uint64_t relay_fallbacks;
    uint64_t candidates_sent;
    uint64_t candidates_seen;
    uint64_t candidates_dropped;
    /* Candidate-pair lifecycle counters. */
    uint64_t pairs_started;
    uint64_t pairs_succeeded;
    uint64_t pairs_failed;
} jnet_node_nat_stats;

JNET_API jnet_node_nat_stats jnet_node_get_nat_stats(const jnet_node *node);

typedef enum jnet_node_nat_state {
    JNET_NAT_IDLE = 0,
    JNET_NAT_CHECKING = 1,
    JNET_NAT_CONNECTED = 2,
    JNET_NAT_RELAY = 3,
    /* Every direct and relay pair failed; no route to the peer. */
    JNET_NAT_FAILED = 4
} jnet_node_nat_state;

/* Per-peer NAT state for UI and diagnostics. CHECKING means a direct pair is
 * still being probed; RELAY means a relay hop is up or in progress; FAILED
 * means every direct and relay pair was exhausted. */
JNET_API jnet_node_nat_state jnet_node_nat_peer_state(
    const jnet_node *node, const jnet_node_id *peer);

typedef struct jnet_node_rate_stats {
    uint64_t candidates_seen;
    uint64_t candidates_dropped;
    uint64_t keys_seen;
    uint64_t keys_dropped;
    uint64_t lookups_seen;
    uint64_t lookups_dropped;
    uint64_t announces_seen;
    uint64_t announces_dropped;
} jnet_node_rate_stats;

JNET_API jnet_node_rate_stats jnet_node_get_rate_stats(const jnet_node *node);

typedef enum jnet_node_event_type {
    JNET_NODE_EVENT_SEND = 1,
    JNET_NODE_EVENT_DELIVER,
    JNET_NODE_EVENT_LOOKUP,
    JNET_NODE_EVENT_LINK_UP,
    JNET_NODE_EVENT_LINK_DOWN,
    JNET_NODE_EVENT_LINK_SEND,
    JNET_NODE_EVENT_LINK_RECV
} jnet_node_event_type;

typedef struct jnet_node_event {
    uint64_t seq;
    jnet_time_ms at;
    uint8_t type;
    jnet_node_id src;
    jnet_node_id dst;
    uint16_t link;
    uint16_t status;
    size_t len;
    uint8_t packet_class;
} jnet_node_event;

/* Copy recent node events with seq > since. Returns the number copied and
 * stores the newest sequence in last (optional). */
JNET_API size_t jnet_node_event_list(const jnet_node *node, uint64_t since,
                                     jnet_node_event *out, size_t max,
                                     uint64_t *last);

typedef struct jnet_node_transport_summary {
    jnet_transport_kind transport;
    size_t links;
    jnet_transport_stats stats;
} jnet_node_transport_summary;

JNET_API jnet_node_transport_summary
jnet_node_get_transport_summary(const jnet_node *node);
/* Queue a small channel datagram for delayed delivery. The delay is applied
 * locally by jnet_node_tick(); useful for per-hop jitter in a mixnet relay.
 * delay_ms=0 is equivalent to jnet_node_send_channel(). */
JNET_API jnet_status jnet_node_send_channel_delayed(jnet_node *node,
                                                    const jnet_node_id *dst,
                                                    jnet_channel channel,
                                                    const uint8_t *data,
                                                    size_t len,
                                                    jnet_time_ms delay_ms);
/* Send up to 4 KB along an explicit hop list (first hop first, final node
 * last). Relays forward JNET_NODE_CHANNEL_PATH; the final node delivers the
 * inner payload to on_channel_message with src=origin. path_delay_max_ms can
 * add random jitter at each relay. */
JNET_API jnet_status jnet_node_send_path(jnet_node *node,
                                         const jnet_node_id *path,
                                         size_t path_len,
                                         jnet_channel channel,
                                         const uint8_t *data, size_t len);
/* Same as send_path(), with an application-level delivery receipt. */
JNET_API jnet_status jnet_node_send_path_tracked(
    jnet_node *node, const jnet_node_id *path, size_t path_len,
    jnet_channel channel, const uint8_t *data, size_t len,
    uint64_t *message_id, jnet_node_delivery_cb cb, void *cb_ctx);
/* Tracked channel datagram with an application-level delivery receipt.
 * The destination's on_channel_message fires, then a receipt comes back and
 * cb is called with JNET_OK. If no receipt arrives before the internal
 * timeout, cb is called with JNET_ERR_TIMEOUT. cb may be NULL. */
JNET_API jnet_status jnet_node_send_channel_tracked(
    jnet_node *node, const jnet_node_id *dst, jnet_channel channel,
    const uint8_t *data, size_t len, uint64_t *message_id,
    jnet_node_delivery_cb cb, void *cb_ctx);
/* Experimental ingress for custom transports: feed a decrypted channel
 * payload as if it arrived from src. Used by fuzzing and embedded adapters. */
JNET_API jnet_status jnet_node_channel_input(jnet_node *node,
                                            const jnet_node_id *src,
                                            jnet_channel channel,
                                            const uint8_t *data, size_t len);
/* Experimental ingress for custom transports: feed a decrypted application
 * payload (key records, control requests, revocations) as if it arrived from
 * src. Used by fuzzing and embedded adapters. */
JNET_API jnet_status jnet_node_app_input(jnet_node *node,
                                         const jnet_node_id *src,
                                         const uint8_t *data, size_t len);
/* Experimental ingress for custom transports: feed a decrypted route frame as
 * if it arrived on link_id. Used by fuzzing and embedded transports. */
JNET_API jnet_status jnet_node_route_input(jnet_node *node,
                                           jnet_link_id link_id,
                                           const uint8_t *data, size_t len);
/* Fast-path route readiness check; 1 means a direct link, cached path/coords
 * or Bloom-positive next hop exists. Not an end-to-end liveness guarantee. */
JNET_API int jnet_node_has_route(const jnet_node *node,
                                 const jnet_node_id *dst);
/* Monotonic route diagnostics counter; returns 0 for unknown/zero stats. */
JNET_API uint64_t jnet_node_route_stat(const jnet_node *node,
                                       jnet_route_stat stat);
/* Copy cached destination -> next-hop entries. Returns the total count. */
JNET_API size_t jnet_node_route_snapshot(const jnet_node *node,
                                         jnet_route_entry *out,
                                         size_t max);
/* Local capability annotation for the map (federation/relay/storage/beacon/
 * client). This is app-supplied metadata, not wire-authenticated by jnet. */
JNET_API jnet_status jnet_node_set_map_flags(jnet_node *node,
                                             const jnet_node_id *id,
                                             uint32_t flags);
/*
 * Experimental reliable byte streams over channel 0xFFFF.
 *
 * open() creates a client stream and sends OPEN; it returns immediately. The
 * stream becomes usable when state is OPEN. On the server side on_stream_open
 * is called with an OPENING stream; call accept() or reject(), and free() it
 * when done. Streams are owned by the application after creation/open
 * callback; the node never frees them by itself.
 */
JNET_API jnet_status jnet_node_stream_open(jnet_node *node,
                                           const jnet_node_id *dst,
                                           jnet_node_stream **out);
JNET_API jnet_status jnet_node_stream_accept(jnet_node_stream *stream);
JNET_API jnet_status jnet_node_stream_reject(jnet_node_stream *stream);
JNET_API jnet_status jnet_node_stream_send(jnet_node_stream *stream,
                                           const uint8_t *data, size_t len,
                                           size_t *sent);
JNET_API jnet_status jnet_node_stream_recv(jnet_node_stream *stream,
                                           uint8_t *data, size_t cap,
                                           size_t *got);
JNET_API jnet_status jnet_node_stream_close(jnet_node_stream *stream);
JNET_API void jnet_node_stream_free(jnet_node_stream *stream);
JNET_API jnet_node_stream_state
jnet_node_stream_get_state(const jnet_node_stream *stream);

typedef struct jnet_node_stream_stats {
    size_t cwnd;
    size_t ssthresh;
    size_t rwnd;
    uint32_t srtt_ms;
    uint32_t rttvar_ms;
    uint32_t rto_ms;
    uint64_t bytes_sent;
    uint64_t bytes_acked;
    uint64_t retransmits;
    uint64_t sacked_segments;
    uint32_t duplicate_acks;
    size_t out_of_order_segments;
} jnet_node_stream_stats;

JNET_API jnet_node_stream_stats
jnet_node_stream_get_stats(const jnet_node_stream *stream);

typedef struct jnet_node_stream_info {
    jnet_node_id peer;
    uint32_t id;
    jnet_node_stream_state state;
    jnet_node_stream_stats stats;
} jnet_node_stream_info;

/* Copy the current stream table. Returns the total number of streams. */
JNET_API size_t jnet_node_stream_list(const jnet_node *node,
                                      jnet_node_stream_info *out,
                                      size_t max);
JNET_API const jnet_node_id *jnet_node_stream_peer(
    const jnet_node_stream *stream);
JNET_API jnet_status jnet_node_tick(jnet_node *node, jnet_time_ms now_ms);
/* Tick the node and run up to budget non-blocking reactor iterations. This is
 * a convenience for applications (messengers, agents) that do not want to
 * drive the reactor themselves. budget=0 only ticks. */
JNET_API jnet_status jnet_node_poll(jnet_node *node, jnet_time_ms now_ms,
                                    unsigned budget);

/*
 * End-to-end PFS sessions on top of the route.
 *
 * session_open() starts a session handshake (or returns immediately if one is
 * already in progress/established). Handshake frames are fragmented into route
 * payloads, so this works across multiple hops.
 *
 * session_send() requires an established session; it returns JNET_ERR_AGAIN
 * while the handshake is still running and automatically starts one if none
 * exists. Decrypted payloads arrive in on_session_message(). A single payload
 * is limited by JNET_SESSION_MAX_PAYLOAD.
 */
JNET_API jnet_status jnet_node_session_open(jnet_node *node,
                                            const jnet_node_id *peer);
JNET_API jnet_status jnet_node_session_send(jnet_node *node,
                                            const jnet_node_id *peer,
                                            const uint8_t *data, size_t len);
JNET_API int jnet_node_session_is_established(const jnet_node *node,
                                              const jnet_node_id *peer);
JNET_API size_t jnet_node_session_count(const jnet_node *node);
JNET_API jnet_status jnet_node_session_close(jnet_node *node,
                                             const jnet_node_id *peer);

typedef struct jnet_node_peer_info {
    jnet_node_id id;
    jnet_link_id link;
    int up;
    int session_established;
} jnet_node_peer_info;

/* Enumerate current transport peers. Returns the number written, capped by
 * max. Pass out=NULL/max=0 to query the count. */
JNET_API size_t jnet_node_list_peers(const jnet_node *node,
                                     jnet_node_peer_info *out, size_t max);

/* Collect node ids already known to the routing/key layer: direct peers plus
 * gossiped key-directory entries. Used by the L3 tunnel to map an overlay
 * IPv6 back to a node id. Returns the total count; writes up to max. */
JNET_API size_t jnet_node_known_ids(const jnet_node *node,
                                    jnet_node_id *out, size_t max);

/* Snapshot the routing map: self and direct links with coords/parent/root,
 * plus known node ids that are not already direct links. ipv6 is filled when
 * the id has an overlay address. Returns the total number of entries; writes
 * at most max. */
JNET_API size_t jnet_node_map_snapshot(const jnet_node *node,
                                       jnet_map_entry *out, size_t max);

typedef struct jnet_node_peer_stats {
    jnet_node_id id;
    jnet_link_id link;
    int up;
    uint16_t epoch;
    uint64_t bytes_sent;     /* payload bytes accepted by the link */
    uint64_t bytes_received; /* payload bytes delivered by the link */
    uint32_t rtt_ms;         /* EWMA, 0 = not measured yet */
    jnet_time_ms last_rx_ms;
    jnet_transport_kind transport;
    jnet_transport_stats transport_stats;
    /* Direct transport endpoint: numeric remote IP/port and direction. */
    int inbound;
    uint16_t remote_port;
    char remote_ip[46];
} jnet_node_peer_stats;

/* Enumerate per-peer counters in the same order as jnet_node_list_peers().
 * Returns the number of peers; get() writes one entry or JNET_ERR_NOT_FOUND. */
JNET_API size_t jnet_node_peer_stats_count(const jnet_node *node);
JNET_API jnet_status jnet_node_peer_stats_get(const jnet_node *node,
                                              size_t index,
                                              jnet_node_peer_stats *out);

/* Copy the identity public keys a direct peer authenticated in the link
 * handshake. sig_len/pq_len are in/out capacities; JNET_ERR_LIMIT sets them
 * to the required sizes and JNET_ERR_NOT_FOUND means no direct link. */
JNET_API jnet_status jnet_node_peer_key(const jnet_node *node,
                                        const jnet_node_id *peer,
                                        uint8_t *sig_pk, size_t *sig_len,
                                        uint8_t *pq_pk, size_t *pq_len);

/* Look up a self-certifying (sig_pk, pq_pk) pair learned through the key
 * directory: direct peers plus bounded gossip. Lengths are in/out. */
JNET_API jnet_status jnet_node_key_lookup(const jnet_node *node,
                                          const jnet_node_id *id,
                                          uint8_t *sig_pk, size_t *sig_len,
                                          uint8_t *pq_pk, size_t *pq_len);

/* Local denylist: blocked node ids are refused on link up, their links are
 * closed on the next tick, and their keys/data are ignored. */
JNET_API jnet_status jnet_node_block_peer(jnet_node *node,
                                          const jnet_node_id *peer);
JNET_API jnet_status jnet_node_unblock_peer(jnet_node *node,
                                            const jnet_node_id *peer);
JNET_API int jnet_node_peer_blocked(const jnet_node *node,
                                    const jnet_node_id *peer);

/* Signed, best-effort online revocation. revoke_self() signs an advisory for
 * this node's own id with its Ed25519 identity key and gossips it to direct
 * peers; receivers treat the id like a local block. There is no unrevoke and
 * the set is in-memory only. This is not a transparency log: a node can only
 * revoke itself, and an attacker holding the key exclusively cannot be
 * stopped. */
JNET_API jnet_status jnet_node_revoke_self(jnet_node *node);
JNET_API int jnet_node_peer_revoked(const jnet_node *node,
                                    const jnet_node_id *peer);

/* Copy local blocks and received revocations. Returns the total count. */
JNET_API size_t jnet_node_blocked_list(const jnet_node *node,
                                       jnet_node_id *out, size_t max);
JNET_API size_t jnet_node_revoked_list(const jnet_node *node,
                                       jnet_node_id *out, size_t max);

JNET_API const jnet_node_id *jnet_node_local_id(const jnet_node *node);
JNET_API uint16_t jnet_node_bound_port(const jnet_node *node);
JNET_API size_t jnet_node_peer_count(const jnet_node *node);
JNET_API size_t jnet_node_link_count(const jnet_node *node);

/* Convenience wrappers around jnet/address.h for the local node. */
JNET_API jnet_status jnet_node_address(const jnet_node *node, char *out,
                                       size_t cap);
JNET_API jnet_status jnet_node_ipv6(const jnet_node *node, uint8_t out[16]);

#ifdef __cplusplus
}
#endif

#endif /* JNET_NODE_H */
