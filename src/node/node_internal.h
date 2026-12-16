#ifndef JNET_NODE_INTERNAL_H
#define JNET_NODE_INTERNAL_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "jnet/node.h"

typedef struct node_rate_bucket {
    uint32_t tokens;
    jnet_time_ms last_ms;
} node_rate_bucket;

typedef struct node_link {
    int used;
    int up;
    int has_peer;
    jnet_link_id id;
    jnet_node_id peer;
    jnet_transport_conn *conn;
    int outbound;
    jnet_transport_kind transport;
    char host[256];
    uint16_t port;
    jnet_node *owner;
    /*
     * Bounded per-link TX queue. The TCP connector has its own output buffer
     * and returns JNET_ERR_AGAIN when it is full; route frames are queued here
     * (plaintext, re-framed on retry) instead of being dropped.
     */
    uint8_t *txq;
    size_t txq_len;
    size_t txq_cap;
    uint64_t bytes_sent;
    uint64_t bytes_received;
    jnet_time_ms last_rx_ms;
    uint32_t rtt_ms;
    jnet_time_ms last_ping_ms;
    jnet_time_ms ping_sent_ms;
    uint64_t ping_nonce;
    int ping_pending;
    node_rate_bucket lookup_rate;
    node_rate_bucket announce_rate;
    uint8_t peer_sig_pk[JNET_SIG_MAX_PUBLIC_KEY];
    size_t peer_sig_pk_len;
    uint8_t peer_pq_pk[JNET_SIG_MAX_PUBLIC_KEY];
    size_t peer_pq_pk_len;
    int blocked;
    int duplicate;
} node_link;

#define NODE_IW_MAGIC 0xA7u
#define NODE_IW_PROTO_ANNOUNCE 4u
#define NODE_IW_PROTO_BLOOM 5u
#define NODE_IW_PROTO_PATH_LOOKUP 6u
#define NODE_IW_PROTO_PATH_NOTIFY 7u
#define NODE_IW_PROTO_PATH_BROKEN 8u
#define NODE_IW_ROUTER_INFO 11u
#define NODE_IW_ANNOUNCE_SIG 12u

#define NODE_FRAG_MAGIC0 0x4Au /* 'J' */
#define NODE_FRAG_MAGIC1 0x53u /* 'S' */
#define NODE_FRAG_MAGIC2 0x45u /* 'E' */
#define NODE_FRAG_MAGIC3 0x53u /* 'S' */
#define NODE_FRAG_VERSION 1u
#define NODE_FRAG_HEADER 12u
#ifdef JNET_MCU
/* One encrypted session frame (payload + data header + AEAD tag) must fit a
 * route packet without another fragmentation layer. */
#define NODE_FRAG_CHUNK 2112u
#define NODE_FRAG_MAX_CHUNKS 4u
#else
#define NODE_FRAG_CHUNK 65200u
#define NODE_FRAG_MAX_CHUNKS 32u
#endif
/* Largest reassembled E2E frame: an IP packet plus session framing/tag. */
#define NODE_FRAG_MAX_TOTAL (JNET_SESSION_MAX_PAYLOAD + 512u)
#define NODE_FRAG_KIND_CTRL 1u
#define NODE_FRAG_KIND_DATA 2u
#ifdef JNET_MCU
#define NODE_MAX_CTL_QUEUE 2u
#else
#define NODE_MAX_CTL_QUEUE 8u
#endif
#define NODE_CHANNEL_MAGIC0 0x4Au /* 'J' */
#define NODE_CHANNEL_MAGIC1 0x43u /* 'C' */
#define NODE_CHANNEL_MAGIC2 0x48u /* 'H' */
#define NODE_CHANNEL_MAGIC3 0x31u /* '1' */
#define NODE_CHANNEL_HEADER 6u
#define NODE_BATCH_MAGIC0 0x4Au /* 'J' */
#define NODE_BATCH_MAGIC1 0x43u /* 'C' */
#define NODE_BATCH_MAGIC2 0x42u /* 'B' */
#define NODE_BATCH_MAGIC3 0x31u /* '1' */
#define NODE_BATCH_HEADER 6u
#define NODE_BATCH_MAX 64u
#define NODE_PATH_MAGIC0 0x4Au /* 'J' */
#define NODE_PATH_MAGIC1 0x50u /* 'P' */
#define NODE_PATH_MAGIC2 0x54u /* 'T' */
#define NODE_PATH_MAGIC3 0x48u /* 'H' */
#define NODE_PATH_HEADER 64u
#define NODE_TRACK_MAGIC0 0x4Au /* 'J' */
#define NODE_TRACK_MAGIC1 0x4Eu /* 'N' */
#define NODE_TRACK_MAGIC2 0x54u /* 'T' */
#define NODE_TRACK_MAGIC3 0x44u /* 'D' */
#define NODE_RECEIPT_MAGIC0 0x4Au /* 'J' */
#define NODE_RECEIPT_MAGIC1 0x4Eu /* 'N' */
#define NODE_RECEIPT_MAGIC2 0x52u /* 'R' */
#define NODE_RECEIPT_MAGIC3 0x31u /* '1' */
#ifdef JNET_MCU
#define NODE_MAX_DELIVERY 8u
#define NODE_MAX_CANDIDATES 4u
#define NODE_MAX_NAT_SEEN 4u
#else
#define NODE_MAX_DELIVERY 32u
#define NODE_MAX_CANDIDATES 8u
#define NODE_MAX_NAT_SEEN 8u
#endif
#define NODE_DELIVERY_TIMEOUT_MS 5000u
#define NODE_CANDIDATE_TTL_MS 15000u
#define NODE_CANDIDATE_RETRY_MS 3000u
#define NODE_CANDIDATE_MAX_ATTEMPTS 3u
/* One connectivity check (punch + optional connect). A pair that does not
 * produce a link within this window is marked failed so the next pair, and
 * eventually the relay, can be tried deterministically. */
#define NODE_CANDIDATE_PAIR_TIMEOUT_MS 3000u
#ifdef JNET_MCU
#define NODE_MAX_ASSEMBLIES 4u
#define NODE_MAX_SESSIONS 4u
#define NODE_MAX_E2E 16u
#define NODE_E2E_FLUSH_BUDGET 8u
#else
#define NODE_MAX_ASSEMBLIES 16u
#define NODE_MAX_SESSIONS 16u
#define NODE_MAX_E2E 128u
#define NODE_E2E_FLUSH_BUDGET 32u
#endif
#define NODE_E2E_TTL_MS 15000u
#define NODE_CTRL_RETRY_MIN_MS 5u
#define NODE_CTRL_RETRY_MAX_MS 1000u
#ifdef JNET_MCU
#define NODE_MAX_BLOCKED 8u
#define NODE_MAX_REVOKED 8u
#else
#define NODE_MAX_BLOCKED 16u
#define NODE_MAX_REVOKED 32u
#endif
#define NODE_REV_MAGIC0 'J'
#define NODE_REV_MAGIC1 'R'
#define NODE_REV_MAGIC2 'E'
#define NODE_REV_MAGIC3 'V'
#define NODE_REV_VERSION 1u
#define NODE_REV_HDR 8u
#define NODE_REV_SIG_LEN 64u /* Ed25519 */
#ifdef JNET_MCU
#define NODE_MAX_KEYS 16u
#define NODE_DEFAULT_KEYS 8u
#else
#define NODE_MAX_KEYS 64u
#define NODE_DEFAULT_KEYS 16u
#endif
#define NODE_KEY_TTL_MS 300000u
#define NODE_KEY_BROADCAST_MS 60000u
#define NODE_KEY_HDR 10u
#define NODE_KEY_CHUNK_HDR 12u
#define NODE_KEY_CHUNK 1024u
#ifdef JNET_MCU
#define NODE_MAX_KEY_FRAGS 2u
#else
#define NODE_MAX_KEY_FRAGS 4u
#endif
#define NODE_KEY_FRAG_TTL_MS 10000u
#define NODE_ASSEMBLY_TTL_MS 5000u
#define NODE_SESSION_HANDSHAKE_TIMEOUT_MS 10000u
#ifdef JNET_MCU
#define NODE_TXQ_BYTES (16u * 1024u)
#else
#define NODE_TXQ_BYTES (256u * 1024u)
#endif
#define NODE_TXQ_HDR 4u

/* Node-level ping/pong for per-peer RTT. Route frames never start with this
 * 4-byte magic (Ironwood uses 0xA7, the tree backend uses a small type). */
#define NODE_CTRL_MAGIC0 'J'
#define NODE_CTRL_MAGIC1 'N'
#define NODE_CTRL_MAGIC2 'C'
#define NODE_CTRL_MAGIC3 'T'
#define NODE_CTRL_PING 1u
#define NODE_CTRL_PONG 2u
#define NODE_CTRL_LEN 13u /* magic(4) + type(1) + nonce(8) */

typedef struct node_frag {
    int active;
    uint16_t xid;
    uint16_t total;
    uint16_t received;
    uint16_t count;
    uint16_t off[NODE_FRAG_MAX_CHUNKS];
    uint8_t data[NODE_FRAG_MAX_TOTAL];
} node_frag;

typedef struct node_assembly {
    int used;
    uint8_t kind;
    jnet_node_id peer;
    jnet_time_ms expires;
    node_frag frag;
} node_assembly;

typedef struct node_session {
    int used;
    int initiator;
    int established;
    jnet_node_id peer;
    jnet_session *sess;
    jnet_time_ms deadline;
    unsigned recv_fail;
    int pending_valid;
    uint16_t pending_xid;
    size_t pending_len;
    uint8_t pending[JNET_SESSION_MAX_HANDSHAKE];
    int retry_active;
    jnet_time_ms retry_ms;
    unsigned retry_delay_ms;
    size_t retry_len;
    uint8_t retry[JNET_SESSION_MAX_HANDSHAKE];
} node_session;

typedef struct node_e2e {
    int used;
    jnet_node_id dst;
    uint8_t *data;
    size_t len;
    jnet_time_ms expires;
} node_e2e;

typedef struct node_key {
    int used;
    int pending; /* received from this node, still needs gossip */
    jnet_node_id id;
    jnet_node_id source;
    uint8_t sig_pk[JNET_SIG_MAX_PUBLIC_KEY];
    size_t sig_pk_len;
    uint8_t pq_pk[JNET_SIG_MAX_PUBLIC_KEY];
    size_t pq_pk_len;
    jnet_time_ms expires;
} node_key;

typedef struct node_revocation {
    jnet_node_id id;
    jnet_node_id source;
    int has_source;
    int pending; /* newly learned; forward on the next tick */
    uint8_t sig[NODE_REV_SIG_LEN];
} node_revocation;

typedef struct node_key_frag {
    int used;
    jnet_node_id src;
    uint16_t xid;
    uint16_t total;
    uint16_t received;
    uint16_t seen;
    jnet_time_ms expires;
    uint8_t data[NODE_KEY_HDR + 2u * JNET_SIG_MAX_PUBLIC_KEY];
} node_key_frag;

#ifdef JNET_MCU
#define NODE_STREAM_TX_BYTES 16384u
#define NODE_STREAM_RX_BYTES 16384u
#define NODE_STREAM_MAX_SEGMENTS 8u
#define NODE_STREAM_MAX_OOO 8u
#define NODE_STREAM_MAX_SACK 4u
#else
#define NODE_STREAM_TX_BYTES 131072u
#define NODE_STREAM_RX_BYTES 131072u
#define NODE_STREAM_MAX_SEGMENTS 32u
#define NODE_STREAM_MAX_OOO 32u
#define NODE_STREAM_MAX_SACK 4u
#endif
#define NODE_STREAM_INIT_CWND (JNET_NODE_STREAM_SEGMENT * 8u)
#define NODE_STREAM_MIN_CWND (JNET_NODE_STREAM_SEGMENT * 2u)
#define NODE_STREAM_MAX_CWND NODE_STREAM_TX_BYTES
#define NODE_STREAM_INIT_RTO_MS 1000u
#define NODE_STREAM_MIN_RTO_MS 200u
#define NODE_STREAM_MAX_RTO_MS 2000u
#define NODE_STREAM_RETRY_MS 250u
#define NODE_STREAM_OPEN_RETRY_MS 1000u
#define NODE_STREAM_OPEN_TIMEOUT_MS 10000u
#define NODE_STREAM_FRAME_HEADER 20u
#define NODE_STREAM_MAGIC0 0x4Au /* 'J' */
#define NODE_STREAM_MAGIC1 0x53u /* 'S' */
#define NODE_STREAM_MAGIC2 0x54u /* 'T' */
#define NODE_STREAM_MAGIC3 0x31u /* '1' */
#define NODE_STREAM_OPEN 1u
#define NODE_STREAM_OPEN_ACK 2u
#define NODE_STREAM_DATA 3u
#define NODE_STREAM_ACK 4u
#define NODE_STREAM_FIN 5u
#define NODE_STREAM_FIN_ACK 6u
#define NODE_STREAM_RST 7u

typedef struct node_stream_txseg {
    int used;
    size_t off;
    uint16_t len;
    int sacked;
    int retransmitted;
    jnet_time_ms sent_ms;
} node_stream_txseg;

typedef struct node_stream_ooo {
    int used;
    uint32_t seq;
    uint16_t len;
    uint8_t *data;
} node_stream_ooo;

struct jnet_node_stream {
    jnet_node *node;
    jnet_node_id peer;
    uint32_t id;
    jnet_node_stream_state state;
    int accepted;
    int remote_closed;
    int remote_fin;
    uint32_t remote_fin_seq;
    int fin_sent;
    int needs_open_ack;
    jnet_time_ms last_open_ack_ms;
    uint32_t tx_base_seq;
    size_t tx_sent_len;
    uint32_t rx_seq;
    uint8_t tx[NODE_STREAM_TX_BYTES];
    size_t tx_len;
    uint8_t rx[NODE_STREAM_RX_BYTES];
    size_t rx_len;
    jnet_time_ms last_tx_ms;
    jnet_time_ms last_rx_ms;
    node_stream_txseg txsegs[NODE_STREAM_MAX_SEGMENTS];
    node_stream_ooo ooo[NODE_STREAM_MAX_OOO];
    size_t ooo_bytes;
    size_t rwnd;
    size_t cwnd;
    size_t ssthresh;
    uint32_t srtt_ms;
    uint32_t rttvar_ms;
    uint32_t min_rtt_ms;
    uint32_t rto_ms;
    uint32_t dup_acks;
    uint32_t last_ack_seq;
    uint64_t pacing_credit;
    jnet_time_ms pacing_last_ms;
    uint64_t bytes_sent;
    uint64_t bytes_acked;
    uint64_t retransmits;
    uint64_t sacked_segments;
};

typedef struct node_delayed {
    int used;
    jnet_node_id dst;
    jnet_channel channel;
    size_t len;
    uint8_t *data;
    jnet_time_ms due_ms;
} node_delayed;

typedef struct node_delivery {
    int used;
    jnet_node_id dst;
    uint64_t id;
    jnet_time_ms expires;
    jnet_node_delivery_cb cb;
    void *ctx;
} node_delivery;

typedef struct node_receipt {
    int used;
    jnet_node_id origin;
    uint64_t id;
} node_receipt;

typedef struct node_nat_seen {
    int used;
    jnet_node_id peer;
    jnet_time_ms expires;
} node_nat_seen;

typedef struct node_candidate {
    int used;
    jnet_node_id peer;
    char ip[64];
    uint16_t port;
    uint8_t kind;
    uint16_t priority;
    jnet_time_ms expires;
    jnet_time_ms next_try;
    /* Pair state machine: WAITING -> CHECKING -> FAILED, or the peer-side
     * SUCCEEDED shortcut once any direct link exists. Relay pairs use the
     * same states and only start after every direct pair has failed. */
    jnet_time_ms deadline;
    uint8_t state;
    uint8_t attempts;
} node_candidate;


typedef struct node_map_meta {
    int used;
    jnet_node_id id;
    uint32_t flags;
} node_map_meta;

#ifdef JNET_MCU
#define NODE_EVENT_MAX 64u
#define NODE_MAX_RAWQ 8u
#define NODE_RAWQ_BYTES (64u * 1024u)
#else
#define NODE_EVENT_MAX 256u
#define NODE_MAX_RAWQ 32u
#define NODE_RAWQ_BYTES (1024u * 1024u)
#endif

typedef struct node_rawq_entry {
    int used;
    jnet_node_id dst;
    uint8_t *data;
    size_t len;
} node_rawq_entry;

typedef struct node_event {
    uint64_t seq;
    jnet_time_ms at;
    uint8_t type;
    jnet_node_id src;
    jnet_node_id dst;
    uint16_t link;
    uint16_t status;
    size_t len;
    uint8_t packet_class;
} node_event;

struct jnet_node {
    jnet_node_config cfg;
    jnet_node_id self;
    jnet_route *route;
    jnet_transport_listener *listener;
    uint16_t bound_port;
    uint16_t max_links;
    size_t peer_count;
    jnet_time_ms now_ms;
    int tick_seen;
    int dispatching;
    uint16_t xid;
    node_link links[JNET_NODE_MAX_LINKS];
    node_assembly assemblies[NODE_MAX_ASSEMBLIES];
    node_session sessions[NODE_MAX_SESSIONS];
    node_e2e e2e[NODE_MAX_E2E];
    size_t e2e_head;
    size_t e2e_tail;
    size_t e2e_count;
    jnet_node_stream *streams[JNET_NODE_MAX_STREAMS];
    uint32_t next_stream_id;
    node_delayed delayed[JNET_NODE_MAX_DELAYED];
    node_candidate candidates[NODE_MAX_CANDIDATES];
    node_nat_seen nat_seen[NODE_MAX_NAT_SEEN];
    node_delivery deliveries[NODE_MAX_DELIVERY];
    node_receipt receipts[NODE_MAX_DELIVERY];
    node_map_meta map_meta[JNET_NODE_MAX_LINKS];
    uint64_t next_delivery_id;
    uint64_t route_stats[JNET_ROUTE_STAT_SIGNED_INFO_BAD + 1];
    jnet_node_nat_stats nat_stats;
    node_rate_bucket candidate_rate;
    node_rate_bucket key_rate;
    uint64_t keys_seen;
    uint64_t keys_dropped;
    uint64_t lookups_seen;
    uint64_t lookups_dropped;
    uint64_t announces_seen;
    uint64_t announces_dropped;
    jnet_time_ms last_cover_ms;
    jnet_map_entry map_prev[JNET_NODE_MAX_LINKS];
    size_t map_prev_count;
    int map_prev_valid;
    jnet_time_ms last_map_ms;
    jnet_node_id blocked[NODE_MAX_BLOCKED];
    size_t blocked_count;
    node_revocation revoked[NODE_MAX_REVOKED];
    size_t revoked_count;
    node_key *keys;
    size_t key_cap;
    node_key_frag key_frags[NODE_MAX_KEY_FRAGS];
    uint16_t key_xid;
    jnet_time_ms last_key_ms;
    int key_gossip_all;
    /* Control responses are built inside the route deliver callback, where
     * re-entrant dispatch is rejected, so they are sent from the next tick. */
    uint8_t ctl_resp[2048];
    size_t ctl_resp_len;
    jnet_node_id ctl_resp_dst;
    int ctl_resp_pending;
    int ctl_resp_e2e;
    jnet_node_id ctl_queue_src[NODE_MAX_CTL_QUEUE];
    uint8_t ctl_queue_e2e[NODE_MAX_CTL_QUEUE];
    size_t ctl_queue_head;
    size_t ctl_queue_tail;
    size_t ctl_queue_count;
    /* Raw route payloads queued while a route dispatch is in progress. This
     * lets application callbacks reply without re-entering dispatch. */
    node_rawq_entry rawq[NODE_MAX_RAWQ];
    size_t rawq_head;
    size_t rawq_tail;
    size_t rawq_count;
    size_t rawq_bytes;
    node_event events[NODE_EVENT_MAX];
    uint64_t event_seq;
};

jnet_time_ms node_now(const jnet_node *node);
int node_rate_allow(node_rate_bucket *bucket, uint16_t pps, jnet_time_ms now);
uint8_t node_packet_class(const uint8_t *data, size_t len);
void node_deliver_cb(void *ctx, const jnet_node_id *src,
                     const jnet_node_id *dst, const uint8_t *data, size_t len);
void node_lookup_cb(void *ctx, const jnet_node_id *dst, uint64_t request_id,
                    jnet_status status, const jnet_node_id *path,
                    size_t path_len);
const jnet_route_algo_ops *node_ironwood_algo(void);
void node_route_stat(void *ctx, jnet_route_stat stat, uint64_t value);
jnet_status node_route_sign(void *ctx, const uint8_t *data, size_t len,
                            uint8_t *sig, size_t *sig_len);
jnet_status node_route_lookup_key(void *ctx, const jnet_node_id *id,
                                  uint8_t *sig_pk, size_t *sig_len,
                                  uint8_t *pq_pk, size_t *pq_len);
void node_event_emit(jnet_node *node, uint8_t type, const jnet_node_id *src,
                     const jnet_node_id *dst, uint16_t link, uint16_t status,
                     size_t len, uint8_t packet_class);
jnet_status node_dispatch(jnet_node *node, const jnet_route_event *event);
node_link *node_link_by_id(jnet_node *node, jnet_link_id id);
void node_tcp_message(void *ctx, const jnet_node_id *peer,
                      const uint8_t *data, size_t len);
void node_link_txq_clear(node_link *link);
void node_link_txq_drain(node_link *link);
void node_rawq_flush(jnet_node *node);
int node_send_ctrl(node_link *link, uint8_t type, uint64_t nonce);
jnet_status node_send_cb(void *ctx, jnet_link_id link, const uint8_t *data,
                         size_t len);
void node_close_blocked(jnet_node *node);
void node_close_duplicates(jnet_node *node);
uint16_t node_get_u16(const uint8_t *p);
int node_has_peer_link(const jnet_node *node, const jnet_node_id *peer);
void node_nat_input(jnet_node *node, const jnet_node_id *peer,
                    const uint8_t *data, size_t len);
void node_nat_tick(jnet_node *node, jnet_time_ms now);
int node_stream_input(jnet_node *node, const jnet_node_id *peer,
                      const uint8_t *data, size_t len);
void node_stream_tick(jnet_node *node, jnet_time_ms now);
void node_stream_destroy(jnet_node_stream *stream);
uint64_t node_read_u64(const uint8_t *p);
void node_write_u64(uint8_t *p, uint64_t value);
void node_delivery_tick(jnet_node *node, jnet_time_ms now);
void node_receipt_tick(jnet_node *node);
int node_path_input(jnet_node *node, const jnet_node_id *peer,
                    const uint8_t *data, size_t len);
int node_track_input(jnet_node *node, const jnet_node_id *peer,
                     const uint8_t *data, size_t len);
jnet_status node_send_raw(jnet_node *node, const jnet_node_id *dst,
                          const uint8_t *data, size_t len);
int node_is_ctl_request(const uint8_t *data, size_t len);
int node_ctl_authorized(const jnet_node *node, const uint8_t *data,
                        size_t len);
void node_ctl_stats(jnet_node *node, const jnet_node_id *src,
                    int via_session);
void node_ctl_flush(jnet_node *node);
int node_handle_app(jnet_node *node, const jnet_node_id *src,
                    const jnet_node_id *dst, const uint8_t *data, size_t len,
                    int via_session);
int node_channel_dispatch(jnet_node *node, const jnet_node_id *peer,
                          const uint8_t *data, size_t len);
int node_channel_payload(jnet_node *node, const jnet_node_id *peer,
                         jnet_channel channel, const uint8_t *data,
                         size_t len);
uint16_t node_u16(const uint8_t *p);
uint16_t node_next_xid(jnet_node *node);
void node_put_u16(uint8_t *p, uint16_t value);
void node_handle_payload(jnet_node *node, const jnet_node_id *src,
                         const uint8_t *data, size_t len, jnet_time_ms now);
void node_session_release(jnet_node *node, node_session *session,
                          int notify);
void node_sessions_tick(jnet_node *node, jnet_time_ms now);
void node_e2e_flush(jnet_node *node, jnet_time_ms now);
size_t node_build_key_record(const uint8_t *sig, size_t sig_len,
                             const uint8_t *pq, size_t pq_len, uint8_t *out,
                             size_t cap);
int node_is_key_record(const uint8_t *data, size_t len);
int node_parse_key_record(const uint8_t *data, size_t len,
                          const uint8_t **sig, size_t *sig_len,
                          const uint8_t **pq, size_t *pq_len);
void node_key_chunk(jnet_node *node, const jnet_node_id *src,
                    const uint8_t *data, size_t len, jnet_time_ms now);
int node_key_store(jnet_node *node, const uint8_t *sig, size_t sig_len,
                   const uint8_t *pq, size_t pq_len,
                   const jnet_node_id *source, jnet_time_ms now);
void node_send_key(jnet_node *node, const jnet_node_id *peer,
                   const uint8_t *sig, size_t sig_len,
                   const uint8_t *pq, size_t pq_len);
void node_policy_save(jnet_node *node);
jnet_status node_policy_load(jnet_node *node);
int node_handle_revocation(jnet_node *node, const jnet_node_id *src,
                           const uint8_t *data, size_t len);
void node_gossip_tick(jnet_node *node, jnet_time_ms now);
void node_map_tick(jnet_node *node, jnet_time_ms now);
void node_delayed_tick(jnet_node *node, jnet_time_ms now);
void node_cover_tick(jnet_node *node, jnet_time_ms now);
void node_rev_message(const jnet_node_id *id, uint8_t out[14 + 32]);
const node_key *node_find_key_entry(const jnet_node *node,
                                    const jnet_node_id *id);
node_revocation *node_revocation_find(jnet_node *node,
                                      const jnet_node_id *id);
node_revocation *node_revocation_add(jnet_node *node,
                                     const jnet_node_id *id,
                                     const uint8_t *sig,
                                     const jnet_node_id *source);
int node_send_revocation_to(jnet_node *node, const jnet_node_id *dst,
                            const node_revocation *rev);
int node_broadcast_revocation(jnet_node *node, const node_revocation *rev,
                              const jnet_node_id *skip);

#endif /* JNET_NODE_INTERNAL_H */
