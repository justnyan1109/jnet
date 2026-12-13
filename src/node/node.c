#include "jnet/node.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "jnet/address.h"
#include "jnet/tcp.h"
#include "jnet/tcp_client.h"
#include "jnet/transport.h"
#include "jnet/profile.h"
#include "jnet/trace.h"

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#else
#include <time.h>
#endif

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
    uint8_t peer_sig_pk[JNET_SIG_MAX_PUBLIC_KEY];
    size_t peer_sig_pk_len;
    uint8_t peer_pq_pk[JNET_SIG_MAX_PUBLIC_KEY];
    size_t peer_pq_pk_len;
    int blocked;
} node_link;

#define NODE_FRAG_MAGIC0 0x4Au /* 'J' */
#define NODE_FRAG_MAGIC1 0x53u /* 'S' */
#define NODE_FRAG_MAGIC2 0x45u /* 'E' */
#define NODE_FRAG_MAGIC3 0x53u /* 'S' */
#define NODE_FRAG_VERSION 1u
#define NODE_FRAG_HEADER 12u
#define NODE_FRAG_CHUNK 65200u
#define NODE_FRAG_MAX_CHUNKS 32u
/* Largest reassembled E2E frame: an IP packet plus session framing/tag. */
#define NODE_FRAG_MAX_TOTAL (JNET_SESSION_MAX_PAYLOAD + 512u)
#define NODE_FRAG_KIND_CTRL 1u
#define NODE_FRAG_KIND_DATA 2u
#define NODE_CHANNEL_MAGIC0 0x4Au /* 'J' */
#define NODE_CHANNEL_MAGIC1 0x43u /* 'C' */
#define NODE_CHANNEL_MAGIC2 0x48u /* 'H' */
#define NODE_CHANNEL_MAGIC3 0x31u /* '1' */
#define NODE_CHANNEL_HEADER 6u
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
#define NODE_MAX_DELIVERY 32u
#define NODE_DELIVERY_TIMEOUT_MS 5000u
#define NODE_MAX_CANDIDATES 8u
#define NODE_CANDIDATE_TTL_MS 15000u
#define NODE_CANDIDATE_RETRY_MS 3000u
#define NODE_CANDIDATE_MAX_ATTEMPTS 3u
#define NODE_MAX_ASSEMBLIES 16u
#define NODE_MAX_SESSIONS 16u
#define NODE_MAX_E2E 128u
#define NODE_E2E_FLUSH_BUDGET 32u
#define NODE_E2E_TTL_MS 15000u
#define NODE_CTRL_RETRY_MIN_MS 5u
#define NODE_CTRL_RETRY_MAX_MS 1000u
#define NODE_MAX_BLOCKED 16u
#define NODE_MAX_REVOKED 32u
#define NODE_REV_MAGIC0 'J'
#define NODE_REV_MAGIC1 'R'
#define NODE_REV_MAGIC2 'E'
#define NODE_REV_MAGIC3 'V'
#define NODE_REV_VERSION 1u
#define NODE_REV_HDR 8u
#define NODE_REV_SIG_LEN 64u /* Ed25519 */
#define NODE_MAX_KEYS 64u
#define NODE_DEFAULT_KEYS 16u
#define NODE_KEY_TTL_MS 300000u
#define NODE_KEY_BROADCAST_MS 60000u
#define NODE_KEY_HDR 10u
#define NODE_KEY_CHUNK_HDR 12u
#define NODE_KEY_CHUNK 1024u
#define NODE_MAX_KEY_FRAGS 4u
#define NODE_KEY_FRAG_TTL_MS 10000u
#define NODE_ASSEMBLY_TTL_MS 5000u
#define NODE_SESSION_HANDSHAKE_TIMEOUT_MS 10000u
#define NODE_TXQ_BYTES (256u * 1024u)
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

#define NODE_STREAM_TX_BYTES 131072u
#define NODE_STREAM_RX_BYTES 131072u
#define NODE_STREAM_MAX_SEGMENTS 32u
#define NODE_STREAM_MAX_OOO 32u
#define NODE_STREAM_MAX_SACK 4u
#define NODE_STREAM_INIT_CWND (JNET_NODE_STREAM_SEGMENT * 8u)
#define NODE_STREAM_MIN_CWND (JNET_NODE_STREAM_SEGMENT * 2u)
#define NODE_STREAM_MAX_CWND NODE_STREAM_TX_BYTES
#define NODE_STREAM_INIT_RTO_MS 1000u
#define NODE_STREAM_MIN_RTO_MS 200u
#define NODE_STREAM_MAX_RTO_MS 2000u
#define NODE_STREAM_RETRY_MS 250u
#define NODE_STREAM_OPEN_RETRY_MS 1000u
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

typedef struct node_candidate {
    int used;
    jnet_node_id peer;
    char ip[64];
    uint16_t port;
    uint8_t kind;
    uint16_t priority;
    jnet_time_ms expires;
    jnet_time_ms next_try;
    uint8_t attempts;
} node_candidate;

static uint32_t node_candidate_rank(const node_candidate *slot);

typedef struct node_map_meta {
    int used;
    jnet_node_id id;
    uint32_t flags;
} node_map_meta;

#define NODE_EVENT_MAX 256u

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
    node_delivery deliveries[NODE_MAX_DELIVERY];
    node_receipt receipts[NODE_MAX_DELIVERY];
    node_map_meta map_meta[JNET_NODE_MAX_LINKS];
    uint64_t next_delivery_id;
    uint64_t route_stats[JNET_ROUTE_STAT_SIGNED_INFO_BAD + 1];
    jnet_node_nat_stats nat_stats;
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
    node_event events[NODE_EVENT_MAX];
    uint64_t event_seq;
};

static jnet_time_ms node_clock_ms(void)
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

static jnet_time_ms node_now(const jnet_node *node)
{
    return node->tick_seen ? node->now_ms : node_clock_ms();
}

static uint8_t node_packet_class(const uint8_t *data, size_t len)
{
    if (data == NULL || len == 0) {
        return 0;
    }
    if (len >= 2 && data[0] == 0xA7u) {
        return (uint8_t)(0x80u | data[1]);
    }
    if (data[0] >= 1u && data[0] <= 6u) {
        return data[0];
    }
    return 0;
}

static void node_event_emit(jnet_node *node, uint8_t type,
                            const jnet_node_id *src, const jnet_node_id *dst,
                            uint16_t link, uint16_t status, size_t len,
                            uint8_t packet_class)
{
    node_event *ev;

    if (node == NULL) {
        return;
    }
    ev = &node->events[++node->event_seq % NODE_EVENT_MAX];
    memset(ev, 0, sizeof(*ev));
    ev->seq = node->event_seq;
    ev->at = node_now(node);
    ev->type = type;
    if (src != NULL) {
        ev->src = *src;
    }
    if (dst != NULL) {
        ev->dst = *dst;
    }
    ev->link = link;
    ev->status = status;
    ev->len = len;
    ev->packet_class = packet_class;
}

static node_link *node_link_by_id(jnet_node *node, jnet_link_id id)
{
    size_t i;

    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        if (node->links[i].used && node->links[i].id == id) {
            return &node->links[i];
        }
    }
    return NULL;
}

static node_link *node_link_alloc(jnet_node *node)
{
    size_t i;

    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        if (!node->links[i].used) {
            memset(&node->links[i], 0, sizeof(node->links[i]));
            node->links[i].used = 1;
            node->links[i].owner = node;
            return &node->links[i];
        }
    }
    return NULL;
}

static void node_link_txq_clear(node_link *link);

static void node_link_release(node_link *link)
{
    if (link != NULL) {
        node_link_txq_clear(link);
        memset(link, 0, sizeof(*link));
    }
}

static jnet_link_id node_alloc_link_id(jnet_node *node)
{
    jnet_link_id id;

    /* Reuse retired IDs so the route model's bounded link table does not grow
     * with connection churn. Link IDs are local to this node. */
    for (id = 1; id <= (jnet_link_id)node->max_links; ++id) {
        size_t i;
        int in_use = 0;

        for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
            if (node->links[i].used && node->links[i].id == id) {
                in_use = 1;
                break;
            }
        }
        if (!in_use) {
            return id;
        }
    }
    return JNET_LINK_NONE;
}

static jnet_status node_dispatch(jnet_node *node,
                                 const jnet_route_event *event)
{
    jnet_status status;

    if (node->dispatching) {
        return JNET_ERR_AGAIN;
    }
    node->dispatching = 1;
    status = jnet_route_dispatch(node->route, event);
    node->dispatching = 0;
    return status;
}

static jnet_status node_send_raw(jnet_node *node, const jnet_node_id *dst,
                                 const uint8_t *data, size_t len);

static jnet_status node_link_send_now(node_link *link, const uint8_t *data,
                                      size_t len)
{
    jnet_status status;

    if (link->conn != NULL) {
        status = jnet_transport_send(link->conn, data, len);
    } else {
        return JNET_ERR_INVALID;
    }
    if (status == JNET_OK && data != NULL) {
        link->bytes_sent += len;
    }
    return status;
}

static uint64_t node_read_u64(const uint8_t *p)
{
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}

static void node_write_u64(uint8_t *p, uint64_t value)
{
    p[0] = (uint8_t)(value >> 56);
    p[1] = (uint8_t)(value >> 48);
    p[2] = (uint8_t)(value >> 40);
    p[3] = (uint8_t)(value >> 32);
    p[4] = (uint8_t)(value >> 24);
    p[5] = (uint8_t)(value >> 16);
    p[6] = (uint8_t)(value >> 8);
    p[7] = (uint8_t)value;
}

static int node_is_ctrl(const uint8_t *data, size_t len)
{
    return data != NULL && len == NODE_CTRL_LEN &&
           data[0] == NODE_CTRL_MAGIC0 && data[1] == NODE_CTRL_MAGIC1 &&
           data[2] == NODE_CTRL_MAGIC2 && data[3] == NODE_CTRL_MAGIC3;
}

static int node_send_ctrl(node_link *link, uint8_t type, uint64_t nonce)
{
    uint8_t frame[NODE_CTRL_LEN];

    frame[0] = NODE_CTRL_MAGIC0;
    frame[1] = NODE_CTRL_MAGIC1;
    frame[2] = NODE_CTRL_MAGIC2;
    frame[3] = NODE_CTRL_MAGIC3;
    frame[4] = type;
    node_write_u64(frame + 5, nonce);
    return node_link_send_now(link, frame, sizeof(frame)) == JNET_OK;
}

static void node_link_txq_clear(node_link *link)
{
    if (link->txq != NULL) {
        free(link->txq);
        link->txq = NULL;
    }
    link->txq_len = 0;
    link->txq_cap = 0;
}

static int node_link_txq_push(node_link *link, const uint8_t *data, size_t len)
{
    size_t need;

    if (len > 0xffffffffu) {
        return 0;
    }
    if (link->txq == NULL) {
        link->txq = (uint8_t *)malloc(NODE_TXQ_BYTES);
        if (link->txq == NULL) {
            return 0;
        }
        link->txq_cap = NODE_TXQ_BYTES;
        link->txq_len = 0;
    }
    need = NODE_TXQ_HDR + len;
    if (link->txq_len + need > link->txq_cap) {
        return 0; /* bounded per-link queue: drop on overflow */
    }
    link->txq[link->txq_len + 0] = (uint8_t)(len & 0xffu);
    link->txq[link->txq_len + 1] = (uint8_t)((len >> 8) & 0xffu);
    link->txq[link->txq_len + 2] = (uint8_t)((len >> 16) & 0xffu);
    link->txq[link->txq_len + 3] = (uint8_t)((len >> 24) & 0xffu);
    if (len != 0) {
        memcpy(link->txq + link->txq_len + NODE_TXQ_HDR, data, len);
    }
    link->txq_len += need;
    return 1;
}

static void node_link_txq_drain(node_link *link)
{
    size_t pos = 0;

    if (link->txq_len == 0 || !link->up) {
        return;
    }
    while (pos + NODE_TXQ_HDR <= link->txq_len) {
        uint32_t len = (uint32_t)link->txq[pos] |
                       ((uint32_t)link->txq[pos + 1] << 8) |
                       ((uint32_t)link->txq[pos + 2] << 16) |
                       ((uint32_t)link->txq[pos + 3] << 24);
        jnet_status status;

        if ((size_t)len > link->txq_len - pos - NODE_TXQ_HDR) {
            pos = link->txq_len; /* corrupt entry: discard the queue */
            break;
        }
        status = node_link_send_now(link, link->txq + pos + NODE_TXQ_HDR,
                                    (size_t)len);
        if (status == JNET_ERR_AGAIN) {
            break;
        }
        if (status != JNET_OK) {
            pos = link->txq_len; /* link failed: drop the rest */
            break;
        }
        pos += NODE_TXQ_HDR + (size_t)len;
    }
    if (pos != 0) {
        memmove(link->txq, link->txq + pos, link->txq_len - pos);
        link->txq_len -= pos;
    }
}

static jnet_status node_send_cb(void *ctx, jnet_link_id link,
                                const uint8_t *data, size_t len)
{
    jnet_node *node = (jnet_node *)ctx;
    node_link *transport = node_link_by_id(node, link);

    if (transport == NULL || !transport->up) {
        return JNET_ERR_AGAIN;
    }
    if (transport->has_peer) {
        node_event_emit(node, JNET_NODE_EVENT_LINK_SEND, &node->self,
                        &transport->peer, link, 0, len,
                        node_packet_class(data, len));
    }
    /* Keep FIFO order: once queued, new frames go behind the backlog. */
    if (transport->txq_len != 0) {
        return node_link_txq_push(transport, data, len) ? JNET_OK
                                                        : JNET_ERR_AGAIN;
    }
    if (node_link_send_now(transport, data, len) != JNET_OK) {
        return node_link_txq_push(transport, data, len) ? JNET_OK
                                                        : JNET_ERR_AGAIN;
    }
    return JNET_OK;
}

static void node_handle_payload(jnet_node *node, const jnet_node_id *src,
                                const uint8_t *data, size_t len,
                                jnet_time_ms now);

static int node_is_ctl_request(const uint8_t *data, size_t len);
static int node_ctl_authorized(const jnet_node *node, const uint8_t *data,
                               size_t len);
static void node_ctl_stats(jnet_node *node, const jnet_node_id *src,
                           int via_session);

static uint16_t node_get_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void node_put_u16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static size_t node_build_key_record(const uint8_t *sig, size_t sig_len,
                                    const uint8_t *pq, size_t pq_len,
                                    uint8_t *out, size_t cap)
{
    size_t need = NODE_KEY_HDR + sig_len + pq_len;

    if (out == NULL || cap < need || sig_len > 0xFFFFu || pq_len > 0xFFFFu) {
        return 0;
    }
    memcpy(out, "JKEY", 4);
    out[4] = 1u;
    out[5] = 0u; /* whole record */
    node_put_u16(out + 6, (uint16_t)sig_len);
    node_put_u16(out + 8, (uint16_t)pq_len);
    if (sig_len != 0) {
        memcpy(out + NODE_KEY_HDR, sig, sig_len);
    }
    if (pq_len != 0) {
        memcpy(out + NODE_KEY_HDR + sig_len, pq, pq_len);
    }
    return need;
}

static int node_is_key_record(const uint8_t *data, size_t len)
{
    return data != NULL && len >= NODE_KEY_HDR &&
           memcmp(data, "JKEY", 4) == 0 && data[4] == 1u &&
           (data[5] == 0u || data[5] == 1u);
}

static int node_parse_key_record(const uint8_t *data, size_t len,
                                 const uint8_t **sig, size_t *sig_len,
                                 const uint8_t **pq, size_t *pq_len)
{
    size_t sl;
    size_t pl;

    if (!node_is_key_record(data, len) || data[5] != 0u) {
        return 0;
    }
    sl = node_get_u16(data + 6);
    pl = node_get_u16(data + 8);
    if (sl > JNET_SIG_MAX_PUBLIC_KEY || pl > JNET_SIG_MAX_PUBLIC_KEY ||
        NODE_KEY_HDR + sl + pl != len) {
        return 0;
    }
    *sig = data + NODE_KEY_HDR;
    *sig_len = sl;
    *pq = data + NODE_KEY_HDR + sl;
    *pq_len = pl;
    return 1;
}

static int node_parse_key_chunk(const uint8_t *data, size_t len, uint16_t *xid,
                                uint16_t *total, uint16_t *offset,
                                const uint8_t **chunk, size_t *chunk_len)
{
    if (!node_is_key_record(data, len) || data[5] != 1u ||
        len < NODE_KEY_CHUNK_HDR) {
        return 0;
    }
    *xid = node_get_u16(data + 6);
    *total = node_get_u16(data + 8);
    *offset = node_get_u16(data + 10);
    *chunk = data + NODE_KEY_CHUNK_HDR;
    *chunk_len = len - NODE_KEY_CHUNK_HDR;
    if (*total > NODE_KEY_HDR + 2u * JNET_SIG_MAX_PUBLIC_KEY ||
        (size_t)*offset > *total ||
        *chunk_len > (size_t)*total - *offset) {
        return 0;
    }
    return 1;
}

static int node_key_store(jnet_node *node, const uint8_t *sig, size_t sig_len,
                          const uint8_t *pq, size_t pq_len,
                          const jnet_node_id *source, jnet_time_ms now);

static int node_key_assembled(jnet_node *node, const jnet_node_id *src,
                              const uint8_t *record, size_t len,
                              jnet_time_ms now)
{
    const uint8_t *sig;
    const uint8_t *pq;
    size_t sig_len;
    size_t pq_len;

    if (!node_parse_key_record(record, len, &sig, &sig_len, &pq, &pq_len)) {
        return 0;
    }
    return node_key_store(node, sig, sig_len, pq, pq_len, src, now);
}

static void node_key_chunk(jnet_node *node, const jnet_node_id *src,
                           const uint8_t *data, size_t len, jnet_time_ms now)
{
    uint16_t xid;
    uint16_t total;
    uint16_t offset;
    const uint8_t *chunk;
    size_t chunk_len;
    size_t i;
    node_key_frag *frag = NULL;

    if (src == NULL ||
        !node_parse_key_chunk(data, len, &xid, &total, &offset, &chunk,
                              &chunk_len)) {
        return;
    }
    for (i = 0; i < NODE_MAX_KEY_FRAGS; ++i) {
        node_key_frag *f = &node->key_frags[i];

        if (f->used && jnet_node_id_equal(&f->src, src) && f->xid == xid) {
            frag = f;
            break;
        }
    }
    if (frag == NULL) {
        for (i = 0; i < NODE_MAX_KEY_FRAGS; ++i) {
            if (!node->key_frags[i].used) {
                frag = &node->key_frags[i];
                break;
            }
        }
    }
    if (frag == NULL) {
        return;
    }
    if (!frag->used || frag->total != total) {
        memset(frag, 0, sizeof(*frag));
        frag->used = 1;
        frag->src = *src;
        frag->xid = xid;
        frag->total = total;
        frag->expires = now + NODE_KEY_FRAG_TTL_MS;
    }
    i = (size_t)offset / NODE_KEY_CHUNK;
    if (i >= 16u || (frag->seen & (1u << i)) != 0) {
        return;
    }
    memcpy(frag->data + offset, chunk, chunk_len);
    frag->seen = (uint16_t)(frag->seen | (1u << i));
    frag->received = (uint16_t)(frag->received + chunk_len);
    if (frag->received == frag->total) {
        (void)node_key_assembled(node, src, frag->data, frag->total, now);
        memset(frag, 0, sizeof(*frag));
    }
}

static jnet_time_ms node_key_ttl(const jnet_node *node)
{
    return node->cfg.key_ttl_ms != 0 ? node->cfg.key_ttl_ms
                                     : (jnet_time_ms)NODE_KEY_TTL_MS;
}

/*
 * Store a self-certifying (sig_pk, pq_pk) pair. node_id is the hash of both
 * keys, so the pair is verified by recomputing it; a bad pair is discarded.
 * Returns 1 when a new entry was added (and should be gossiped).
 */
static int node_key_store(jnet_node *node, const uint8_t *sig, size_t sig_len,
                          const uint8_t *pq, size_t pq_len,
                          const jnet_node_id *source, jnet_time_ms now)
{
    jnet_identity tmp;
    size_t i;
    size_t slot = node->key_cap;

    memset(&tmp, 0, sizeof(tmp));
    if (sig_len > sizeof(tmp.sig_pk) || pq_len > sizeof(tmp.pq_pk)) {
        return 0;
    }
    if (sig_len != 0) {
        memcpy(tmp.sig_pk, sig, sig_len);
    }
    tmp.sig_pk_len = sig_len;
    if (pq_len != 0) {
        memcpy(tmp.pq_pk, pq, pq_len);
    }
    tmp.pq_pk_len = pq_len;
    if (jnet_identity_recompute_id(&tmp) != JNET_OK ||
        jnet_node_id_equal(&tmp.id, &node->self) ||
        jnet_node_peer_blocked(node, &tmp.id)) {
        return 0;
    }
    for (i = 0; i < node->key_cap; ++i) {
        node_key *key = &node->keys[i];

        if (key->used && jnet_node_id_equal(&key->id, &tmp.id)) {
            key->expires = now + node_key_ttl(node);
            return 0;
        }
    }
    for (i = 0; i < node->key_cap; ++i) {
        if (!node->keys[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == node->key_cap) {
        jnet_time_ms oldest = node->keys[0].expires;

        slot = 0;
        for (i = 1; i < node->key_cap; ++i) {
            if (node->keys[i].expires < oldest) {
                oldest = node->keys[i].expires;
                slot = i;
            }
        }
    }
    {
        node_key *key = &node->keys[slot];

        memset(key, 0, sizeof(*key));
        key->used = 1;
        key->pending = 1;
        key->id = tmp.id;
        if (source != NULL) {
            key->source = *source;
        }
        if (sig_len != 0) {
            memcpy(key->sig_pk, sig, sig_len);
        }
        key->sig_pk_len = sig_len;
        if (pq_len != 0) {
            memcpy(key->pq_pk, pq, pq_len);
        }
        key->pq_pk_len = pq_len;
        key->expires = now + node_key_ttl(node);
        JNET_TRACE_ID_AT(now, "key", &key->id);
    }
    return 1;
}

static void node_send_key(jnet_node *node, const jnet_node_id *peer,
                          const uint8_t *sig, size_t sig_len,
                          const uint8_t *pq, size_t pq_len)
{
    uint8_t record[NODE_KEY_HDR + 2u * JNET_SIG_MAX_PUBLIC_KEY];
    size_t len = node_build_key_record(sig, sig_len, pq, pq_len, record,
                                       sizeof(record));
    uint16_t xid;
    size_t offset;

    if (len == 0 || len > 0xFFFFu) {
        return;
    }
    xid = (uint16_t)(node->key_xid + 1u);
    if (xid == 0) {
        xid = 1;
    }
    node->key_xid = xid;
    for (offset = 0; offset < len; offset += NODE_KEY_CHUNK) {
        uint8_t frame[NODE_KEY_CHUNK_HDR + NODE_KEY_CHUNK];
        size_t chunk = len - offset;

        if (chunk > NODE_KEY_CHUNK) {
            chunk = NODE_KEY_CHUNK;
        }
        memcpy(frame, "JKEY", 4);
        frame[4] = 1u;
        frame[5] = 1u;
        node_put_u16(frame + 6, xid);
        node_put_u16(frame + 8, (uint16_t)len);
        node_put_u16(frame + 10, (uint16_t)offset);
        memcpy(frame + NODE_KEY_CHUNK_HDR, record + offset, chunk);
        (void)node_send_raw(node, peer, frame, NODE_KEY_CHUNK_HDR + chunk);
    }
}

static jnet_status node_send_raw(jnet_node *node, const jnet_node_id *dst,
                                 const uint8_t *data, size_t len);

/*
 * Self-signed revocation advisory. A node may permanently retire its own
 * node_id by signing "jnet-revoke-v1" || node_id with its Ed25519 identity
 * key. Peers verify the signature with the key they already authenticated
 * (link handshake or key directory) and treat the id like a local block.
 * This is best-effort and in-memory only; it is not a transparency log and
 * cannot help when an attacker has exclusive control of the key.
 */
static void node_rev_message(const jnet_node_id *id, uint8_t out[14 + 32])
{
    static const char domain[] = "jnet-revoke-v1";

    memcpy(out, domain, 14);
    memcpy(out + 14, id->bytes, JNET_NODE_ID_SIZE);
}

static size_t node_build_revocation(const jnet_node_id *id,
                                    const uint8_t *sig, size_t sig_len,
                                    uint8_t *out, size_t cap)
{
    size_t need = NODE_REV_HDR + JNET_NODE_ID_SIZE + sig_len;

    if (out == NULL || sig == NULL || sig_len != NODE_REV_SIG_LEN ||
        cap < need) {
        return 0;
    }
    out[0] = NODE_REV_MAGIC0;
    out[1] = NODE_REV_MAGIC1;
    out[2] = NODE_REV_MAGIC2;
    out[3] = NODE_REV_MAGIC3;
    out[4] = NODE_REV_VERSION;
    out[5] = 0u;
    node_put_u16(out + 6, (uint16_t)sig_len);
    memcpy(out + NODE_REV_HDR, id->bytes, JNET_NODE_ID_SIZE);
    memcpy(out + NODE_REV_HDR + JNET_NODE_ID_SIZE, sig, sig_len);
    return need;
}

static int node_parse_revocation(const uint8_t *data, size_t len,
                                  const jnet_node_id **id,
                                  const uint8_t **sig, size_t *sig_len)
{
    size_t sl;

    if (data == NULL || len < NODE_REV_HDR + JNET_NODE_ID_SIZE ||
        data[0] != NODE_REV_MAGIC0 || data[1] != NODE_REV_MAGIC1 ||
        data[2] != NODE_REV_MAGIC2 || data[3] != NODE_REV_MAGIC3 ||
        data[4] != NODE_REV_VERSION || data[5] != 0u) {
        return 0;
    }
    sl = node_get_u16(data + 6);
    if (sl != NODE_REV_SIG_LEN ||
        NODE_REV_HDR + JNET_NODE_ID_SIZE + sl != len) {
        return 0;
    }
    *id = (const jnet_node_id *)(const void *)(data + NODE_REV_HDR);
    *sig = data + NODE_REV_HDR + JNET_NODE_ID_SIZE;
    *sig_len = sl;
    return 1;
}

static const node_key *node_find_key_entry(const jnet_node *node,
                                           const jnet_node_id *id)
{
    size_t i;

    for (i = 0; i < node->key_cap; ++i) {
        const node_key *key = &node->keys[i];

        if (key->used && jnet_node_id_equal(&key->id, id)) {
            return key;
        }
    }
    return NULL;
}

static int node_find_sig_pk(const jnet_node *node, const jnet_node_id *id,
                            uint8_t *sig_pk, size_t *sig_pk_len)
{
    size_t i;

    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        const node_link *link = &node->links[i];

        if (link->used && link->has_peer &&
            jnet_node_id_equal(&link->peer, id) &&
            link->peer_sig_pk_len == 32u) {
            memcpy(sig_pk, link->peer_sig_pk, 32);
            *sig_pk_len = 32;
            return 1;
        }
    }
    for (i = 0; i < node->key_cap; ++i) {
        const node_key *key = &node->keys[i];

        if (key->used && jnet_node_id_equal(&key->id, id) &&
            key->sig_pk_len == 32u) {
            memcpy(sig_pk, key->sig_pk, 32);
            *sig_pk_len = 32;
            return 1;
        }
    }
    return 0;
}

static int node_verify_revocation(const jnet_node *node,
                                  const jnet_node_id *id,
                                  const uint8_t *sig, size_t sig_len)
{
    uint8_t sig_pk[32];
    uint8_t message[14 + 32];
    size_t sig_pk_len = 0;

    if (!node_find_sig_pk(node, id, sig_pk, &sig_pk_len)) {
        return 0;
    }
    node_rev_message(id, message);
    return jnet_crypto_verify(JNET_ALG_SIG_ED25519,
                              sig_pk, sig_pk_len,
                              message, sizeof(message),
                              sig, sig_len) == JNET_OK;
}

static node_revocation *node_revocation_find(jnet_node *node,
                                             const jnet_node_id *id)
{
    size_t i;

    for (i = 0; i < node->revoked_count; ++i) {
        if (jnet_node_id_equal(&node->revoked[i].id, id)) {
            return &node->revoked[i];
        }
    }
    return NULL;
}

static int node_hex_decode(const char *text, uint8_t *out, size_t len)
{
    size_t i;

    if (text == NULL || strlen(text) != len * 2u) {
        return 0;
    }
    for (i = 0; i < len; ++i) {
        int hi;
        int lo;
        char a = text[i * 2u];
        char b = text[i * 2u + 1u];

        hi = a >= '0' && a <= '9' ? a - '0'
             : a >= 'a' && a <= 'f' ? a - 'a' + 10
             : a >= 'A' && a <= 'F' ? a - 'A' + 10
                                    : -1;
        lo = b >= '0' && b <= '9' ? b - '0'
             : b >= 'a' && b <= 'f' ? b - 'a' + 10
             : b >= 'A' && b <= 'F' ? b - 'A' + 10
                                    : -1;
        if (hi < 0 || lo < 0) {
            return 0;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static void node_hex_encode(const uint8_t *data, size_t len, char *out)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < len; ++i) {
        out[i * 2u] = hex[data[i] >> 4];
        out[i * 2u + 1u] = hex[data[i] & 0x0Fu];
    }
    out[len * 2u] = '\0';
}

static void node_policy_save(jnet_node *node)
{
    char tmp[512];
    FILE *file;
    size_t i;

    if (node == NULL || node->cfg.blocklist_file[0] == '\0') {
        return;
    }
    if (snprintf(tmp, sizeof(tmp), "%s.tmp", node->cfg.blocklist_file) >=
        (int)sizeof(tmp)) {
        return;
    }
    file = fopen(tmp, "wb");
    if (file == NULL) {
        return;
    }
    fprintf(file, "# jnet policy v1\n");
    for (i = 0; i < node->blocked_count; ++i) {
        char id[65];

        node_hex_encode(node->blocked[i].bytes, JNET_NODE_ID_SIZE, id);
        fprintf(file, "block %s\n", id);
    }
    for (i = 0; i < node->revoked_count; ++i) {
        const node_revocation *rev = &node->revoked[i];
        char id[65];
        char sig[NODE_REV_SIG_LEN * 2u + 1u];
        char source[65];

        node_hex_encode(rev->id.bytes, JNET_NODE_ID_SIZE, id);
        node_hex_encode(rev->sig, NODE_REV_SIG_LEN, sig);
        if (rev->has_source) {
            node_hex_encode(rev->source.bytes, JNET_NODE_ID_SIZE, source);
        } else {
            snprintf(source, sizeof(source), "-");
        }
        fprintf(file, "revoke %s %s %s\n", id, sig, source);
    }
    if (fclose(file) != 0) {
        return;
    }
#ifdef _WIN32
    (void)remove(node->cfg.blocklist_file);
#endif
    (void)rename(tmp, node->cfg.blocklist_file);
}

static node_revocation *node_revocation_add(jnet_node *node,
                                            const jnet_node_id *id,
                                            const uint8_t *sig,
                                            const jnet_node_id *source);

static jnet_status node_policy_load(jnet_node *node)
{
    FILE *file;
    char line[512];

    if (node == NULL || node->cfg.blocklist_file[0] == '\0') {
        return JNET_OK;
    }
    file = fopen(node->cfg.blocklist_file, "rb");
    if (file == NULL) {
        return JNET_OK;
    }
    while (fgets(line, sizeof(line), file) != NULL) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') {
            continue;
        }
        if (strncmp(line, "block ", 6) == 0) {
            char id_text[65];
            jnet_node_id id;

            if (sscanf(line + 6, "%64s", id_text) == 1 &&
                node_hex_decode(id_text, id.bytes, JNET_NODE_ID_SIZE) &&
                node->blocked_count < NODE_MAX_BLOCKED &&
                !jnet_node_id_equal(&id, &node->self)) {
                size_t i;
                int duplicate = 0;

                for (i = 0; i < node->blocked_count; ++i) {
                    if (jnet_node_id_equal(&node->blocked[i], &id)) {
                        duplicate = 1;
                        break;
                    }
                }
                if (!duplicate) {
                    node->blocked[node->blocked_count++] = id;
                }
            }
        } else if (strncmp(line, "revoke ", 7) == 0) {
            char id_text[65];
            char sig_text[129];
            char source_text[65] = "-";
            jnet_node_id id;
            jnet_node_id source;
            uint8_t sig[NODE_REV_SIG_LEN];
            int fields;

            fields = sscanf(line + 7, "%64s %128s %64s", id_text, sig_text,
                            source_text);
            if (fields >= 2 &&
                node_hex_decode(id_text, id.bytes, JNET_NODE_ID_SIZE) &&
                node_hex_decode(sig_text, sig, sizeof(sig))) {
                node_revocation *rev;
                jnet_node_id *source_ptr = NULL;

                if (strcmp(source_text, "-") != 0 &&
                    node_hex_decode(source_text, source.bytes,
                                    JNET_NODE_ID_SIZE)) {
                    source_ptr = &source;
                }
                rev = node_revocation_add(node, &id, sig, source_ptr);
                if (rev != NULL) {
                    rev->pending = 0;
                }
            }
        }
    }
    fclose(file);
    return JNET_OK;
}

static node_revocation *node_revocation_add(jnet_node *node,
                                            const jnet_node_id *id,
                                            const uint8_t *sig,
                                            const jnet_node_id *source)
{
    node_revocation *rev;

    rev = node_revocation_find(node, id);
    if (rev != NULL || node->revoked_count >= NODE_MAX_REVOKED) {
        return NULL;
    }
    rev = &node->revoked[node->revoked_count++];
    rev->id = *id;
    rev->pending = 1;
    rev->has_source = source != NULL;
    if (source != NULL) {
        rev->source = *source;
    }
    memcpy(rev->sig, sig, NODE_REV_SIG_LEN);
    return rev;
}

static int node_send_revocation_to(jnet_node *node,
                                   const jnet_node_id *dst,
                                   const node_revocation *rev)
{
    uint8_t frame[NODE_REV_HDR + JNET_NODE_ID_SIZE + NODE_REV_SIG_LEN];
    size_t len = node_build_revocation(&rev->id, rev->sig, NODE_REV_SIG_LEN,
                                       frame, sizeof(frame));

    return len != 0 && node_send_raw(node, dst, frame, len) == JNET_OK;
}

static int node_broadcast_revocation(jnet_node *node,
                                     const node_revocation *rev,
                                     const jnet_node_id *skip)
{
    size_t i;
    int sent = 0;

    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        const node_link *link = &node->links[i];

        if (!link->used || !link->up || !link->has_peer) {
            continue;
        }
        if (skip != NULL && jnet_node_id_equal(&link->peer, skip)) {
            continue;
        }
        if (node_send_revocation_to(node, &link->peer, rev)) {
            ++sent;
        }
    }
    return sent;
}

static int node_handle_revocation(jnet_node *node, const jnet_node_id *src,
                                  const uint8_t *data, size_t len)
{
    const jnet_node_id *id;
    const uint8_t *sig;
    size_t sig_len;
    node_revocation *rev;
    size_t i;

    if (!node_parse_revocation(data, len, &id, &sig, &sig_len)) {
        return 0;
    }
    if (jnet_node_id_equal(id, &node->self) ||
        !node_verify_revocation(node, id, sig, sig_len)) {
        return 1; /* reserved frame: never deliver to the application */
    }
    rev = node_revocation_add(node, id, sig, src);
    if (rev != NULL) {
        for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
            node_link *link = &node->links[i];

            if (link->used && link->has_peer &&
                jnet_node_id_equal(&link->peer, id)) {
                link->blocked = 1;
            }
        }
        node_policy_save(node);
        /* Forwarding is deferred: the deliver callback is not re-entrant. */
    }
    return 1;
}

static void node_gossip_tick(jnet_node *node, jnet_time_ms now)
{
    size_t i;
    size_t j;

    for (i = 0; i < node->key_cap; ++i) {
        if (node->keys[i].used && now >= node->keys[i].expires) {
            memset(&node->keys[i], 0, sizeof(node->keys[i]));
        }
    }
    for (i = 0; i < NODE_MAX_KEY_FRAGS; ++i) {
        if (node->key_frags[i].used && now >= node->key_frags[i].expires) {
            memset(&node->key_frags[i], 0, sizeof(node->key_frags[i]));
        }
    }
    if (node->last_key_ms == 0 ||
        (now >= node->last_key_ms &&
         now - node->last_key_ms >= NODE_KEY_BROADCAST_MS)) {
        node->last_key_ms = now;
        node->key_gossip_all = 1;
    }
    for (j = 0; j < JNET_NODE_MAX_LINKS; ++j) {
        node_link *link = &node->links[j];

        if (!link->used || !link->up) {
            continue;
        }
        if (node->key_gossip_all) {
            const jnet_identity *self = node->cfg.identity;

            if (self != NULL) {
                node_send_key(node, &link->peer, self->sig_pk, self->sig_pk_len,
                              self->pq_pk, self->pq_pk_len);
            }
            for (i = 0; i < node->key_cap; ++i) {
                node_key *key = &node->keys[i];

                if (!key->used || jnet_node_id_equal(&key->id, &link->peer)) {
                    continue;
                }
                node_send_key(node, &link->peer, key->sig_pk,
                              key->sig_pk_len, key->pq_pk, key->pq_pk_len);
            }
        } else {
            for (i = 0; i < node->key_cap; ++i) {
                node_key *key = &node->keys[i];

                if (!key->used || !key->pending ||
                    jnet_node_id_equal(&key->id, &link->peer) ||
                    jnet_node_id_equal(&key->source, &link->peer)) {
                    continue;
                }
                node_send_key(node, &link->peer, key->sig_pk,
                              key->sig_pk_len, key->pq_pk, key->pq_pk_len);
            }
        }
    }
    for (i = 0; i < node->key_cap; ++i) {
        node->keys[i].pending = 0;
    }
    node->key_gossip_all = 0;
    for (i = 0; i < node->revoked_count; ++i) {
        node_revocation *rev = &node->revoked[i];

        if (!rev->pending) {
            continue;
        }
        if (node_broadcast_revocation(node, rev,
                                      rev->has_source ? &rev->source
                                                      : NULL) > 0) {
            rev->pending = 0;
        }
    }
}

static int node_handle_app(jnet_node *node, const jnet_node_id *src,
                           const jnet_node_id *dst, const uint8_t *data,
                           size_t len, int via_session)
{
    (void)dst;
    if (src != NULL && node_is_ctl_request(data, len)) {
        if (node_ctl_authorized(node, data, len)) {
            node_ctl_stats(node, src, via_session);
        }
        return 1;
    }
    if (node_is_key_record(data, len)) {
        if (data[5] == 1u) {
            node_key_chunk(node, src, data, len, node_now(node));
        } else {
            const uint8_t *sig;
            const uint8_t *pq;
            size_t sig_len;
            size_t pq_len;

            if (node_parse_key_record(data, len, &sig, &sig_len, &pq,
                                      &pq_len)) {
                (void)node_key_store(node, sig, sig_len, pq, pq_len, src,
                                     node_now(node));
            }
        }
        return 1;
    }
    if (node_handle_revocation(node, src, data, len)) {
        return 1;
    }
    return 0;
}

static void node_hex_id(const jnet_node_id *id,
                        char out[JNET_NODE_ID_SIZE * 2u + 1u])
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        out[i * 2u] = digits[id->bytes[i] >> 4];
        out[i * 2u + 1u] = digits[id->bytes[i] & 0x0Fu];
    }
    out[JNET_NODE_ID_SIZE * 2u] = '\0';
}

/*
 * Overlay control request: "JCTL" + version + type. Only requests (type 1)
 * are intercepted; responses (0x81) are normal payloads so the CLI receives
 * them through on_message. Stats are not secret, but any node that can send
 * a payload can query them, so this is an ops aid, not an authorization
 * boundary.
 */
#define NODE_CTL_HDR 7u

static int node_is_ctl_request(const uint8_t *data, size_t len)
{
    return data != NULL && len >= NODE_CTL_HDR && data[0] == 'J' &&
           data[1] == 'C' && data[2] == 'T' && data[3] == 'L' &&
           data[4] == 1u && data[5] == 1u;
}

static int node_ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    size_t i;

    for (i = 0; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static int node_ctl_authorized(const jnet_node *node, const uint8_t *data,
                               size_t len)
{
    const char *token = node->cfg.control_token;
    size_t token_len;

    if (token == NULL) {
        return 0; /* channel disabled by default */
    }
    token_len = strlen(token);
    if (token_len == 0 || token_len > 255u ||
        len != NODE_CTL_HDR + token_len || data[6] != token_len) {
        return 0;
    }
    return node_ct_equal(data + NODE_CTL_HDR, (const uint8_t *)token,
                         token_len);
}

static void node_ctl_stats(jnet_node *node, const jnet_node_id *src,
                           int via_session)
{
    uint8_t *resp = node->ctl_resp;
    size_t cap = sizeof(node->ctl_resp);
    size_t pos = 0;
    size_t peers = jnet_node_peer_stats_count(node);
    size_t i;
    char hex[JNET_NODE_ID_SIZE * 2u + 1u];
    int wrote;

    resp[pos++] = 'J';
    resp[pos++] = 'C';
    resp[pos++] = 'T';
    resp[pos++] = 'L';
    resp[pos++] = 1u;
    resp[pos++] = 0x81u;
    node_hex_id(&node->self, hex);
    wrote = snprintf((char *)resp + pos, cap - pos,
                     "node=%s\npeers=%zu\n", hex, peers);
    if (wrote <= 0 || (size_t)wrote >= cap - pos) {
        return;
    }
    pos += (size_t)wrote;
    for (i = 0; i < peers; ++i) {
        jnet_node_peer_stats st;

        if (jnet_node_peer_stats_get(node, i, &st) != JNET_OK) {
            continue;
        }
        node_hex_id(&st.id, hex);
        wrote = snprintf((char *)resp + pos, cap - pos,
                         "peer %s up=%d rtt=%u tx=%llu rx=%llu epoch=%u\n",
                         hex, st.up, (unsigned)st.rtt_ms,
                         (unsigned long long)st.bytes_sent,
                         (unsigned long long)st.bytes_received,
                         (unsigned)st.epoch);
        if (wrote <= 0 || (size_t)wrote >= cap - pos) {
            break;
        }
        pos += (size_t)wrote;
    }
    node->ctl_resp_dst = *src;
    node->ctl_resp_len = pos;
    node->ctl_resp_pending = 1;
    node->ctl_resp_e2e = via_session;
}

static int node_stream_input(jnet_node *node, const jnet_node_id *peer,
                             const uint8_t *data, size_t len);
static void node_stream_tick(jnet_node *node, jnet_time_ms now);
static void node_stream_destroy(jnet_node_stream *stream);
static int node_path_input(jnet_node *node, const jnet_node_id *peer,
                           const uint8_t *data, size_t len);
static int node_track_input(jnet_node *node, const jnet_node_id *peer,
                            const uint8_t *data, size_t len);

static int node_has_peer_link(const jnet_node *node,
                              const jnet_node_id *peer)
{
    size_t i;

    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        const node_link *link = &node->links[i];

        if (link->used && link->has_peer &&
            jnet_node_id_equal(&link->peer, peer)) {
            return 1;
        }
    }
    return 0;
}

static void node_candidate_input(jnet_node *node, const jnet_node_id *peer,
                                 const uint8_t *data, size_t len)
{
    jnet_node_candidate cand;
    size_t ip_len;
    size_t ip_off;

    if (node == NULL || peer == NULL || data == NULL || len < 4u) {
        return;
    }
    memset(&cand, 0, sizeof(cand));
    cand.peer = *peer;
    if (data[0] == 1u) {
        ip_off = 2u;
        ip_len = data[1];
        cand.kind = JNET_NODE_CANDIDATE_HOST;
        cand.priority = 0;
    } else if (data[0] == 2u && len >= 7u) {
        ip_off = 5u;
        ip_len = data[4];
        cand.kind = data[1];
        cand.priority = node_get_u16(data + 2u);
    } else {
        return;
    }
    if (ip_len == 0 || ip_len >= sizeof(cand.ip) ||
        len != ip_off + ip_len + 2u) {
        return;
    }
    memcpy(cand.ip, data + ip_off, ip_len);
    cand.ip[ip_len] = '\0';
    cand.port = node_get_u16(data + ip_off + ip_len);
    if (cand.port == 0) {
        return;
    }
    ++node->nat_stats.candidates_received;
    if (node->cfg.on_candidate != NULL) {
        node->cfg.on_candidate(node->cfg.ctx, peer, cand.ip, cand.port);
    }
    if (node->cfg.on_candidate_ex != NULL) {
        node->cfg.on_candidate_ex(node->cfg.ctx, &cand);
    }
    if (node->cfg.auto_punch && node->listener != NULL &&
        !node_has_peer_link(node, peer)) {
        node_candidate *slot = NULL;
        node_candidate *spare = NULL;
        node_candidate *worst = NULL;
        jnet_time_ms now = node_now(node);
        size_t i;

        for (i = 0; i < NODE_MAX_CANDIDATES; ++i) {
            node_candidate *it = &node->candidates[i];

            if (!it->used) {
                if (spare == NULL) {
                    spare = it;
                }
                continue;
            }
            if (jnet_node_id_equal(&it->peer, peer) &&
                strcmp(it->ip, cand.ip) == 0 && it->port == cand.port) {
                it->kind = cand.kind;
                it->priority = cand.priority;
                it->expires = now + NODE_CANDIDATE_TTL_MS;
                it->attempts = 0;
                it->next_try = 0;
                return;
            }
            if (jnet_node_id_equal(&it->peer, peer) &&
                (worst == NULL ||
                 node_candidate_rank(it) > node_candidate_rank(worst) ||
                 now >= it->expires ||
                 it->attempts >= NODE_CANDIDATE_MAX_ATTEMPTS)) {
                worst = it;
            }
        }
        slot = spare != NULL ? spare : worst;
        if (slot == NULL) {
            return;
        }
        {
            node_candidate fresh;

            memset(&fresh, 0, sizeof(fresh));
            fresh.kind = cand.kind;
            fresh.priority = cand.priority;
            if (slot->used &&
                node_candidate_rank(slot) <= node_candidate_rank(&fresh) &&
                now < slot->expires &&
                slot->attempts < NODE_CANDIDATE_MAX_ATTEMPTS) {
                return;
            }
        }
        memset(slot, 0, sizeof(*slot));
        slot->used = 1;
        slot->peer = *peer;
        snprintf(slot->ip, sizeof(slot->ip), "%s", cand.ip);
        slot->port = cand.port;
        slot->kind = cand.kind;
        slot->priority = cand.priority;
        slot->expires = now + NODE_CANDIDATE_TTL_MS;
    }
}

static uint32_t node_candidate_rank(const node_candidate *slot)
{
    /* Direct paths always beat relay candidates, even if the relay has a
     * numerically lower priority. */
    uint32_t base = slot->kind == JNET_NODE_CANDIDATE_RELAY ? 100000u : 0u;

    return base + slot->priority;
}

static void node_candidate_tick(jnet_node *node, jnet_time_ms now)
{
    size_t i;

    for (i = 0; i < NODE_MAX_CANDIDATES; ++i) {
        node_candidate *slot = &node->candidates[i];
        node_candidate *best = NULL;
        size_t j;

        if (!slot->used) {
            continue;
        }
        if (node_has_peer_link(node, &slot->peer)) {
            for (j = 0; j < NODE_MAX_CANDIDATES; ++j) {
                if (node->candidates[j].used &&
                    jnet_node_id_equal(&node->candidates[j].peer,
                                       &slot->peer)) {
                    node->candidates[j].used = 0;
                }
            }
            continue;
        }
        if (now >= slot->expires ||
            slot->attempts >= NODE_CANDIDATE_MAX_ATTEMPTS) {
            slot->used = 0;
            continue;
        }
        for (j = 0; j < NODE_MAX_CANDIDATES; ++j) {
            node_candidate *it = &node->candidates[j];

            if (!it->used || !jnet_node_id_equal(&it->peer, &slot->peer) ||
                it->attempts >= NODE_CANDIDATE_MAX_ATTEMPTS ||
                now >= it->expires) {
                continue;
            }
            if (best == NULL ||
                node_candidate_rank(it) < node_candidate_rank(best) ||
                (node_candidate_rank(it) == node_candidate_rank(best) &&
                 it->attempts < best->attempts)) {
                best = it;
            }
        }
        if (best == slot && now >= slot->next_try) {
            if (slot->kind == JNET_NODE_CANDIDATE_RELAY) {
                (void)jnet_node_add_peer(node, slot->ip, slot->port);
                ++node->nat_stats.relay_fallbacks;
            } else {
                for (j = 0; j < NODE_MAX_CANDIDATES; ++j) {
                    node_candidate *it = &node->candidates[j];

                    if (it->used &&
                        jnet_node_id_equal(&it->peer, &slot->peer) &&
                        it->kind != JNET_NODE_CANDIDATE_RELAY &&
                        it->attempts < NODE_CANDIDATE_MAX_ATTEMPTS &&
                        now < it->expires) {
                        (void)jnet_node_punch(node, it->ip, it->port);
                        ++node->nat_stats.punch_attempts;
                    }
                }
                if (memcmp(node->self.bytes, slot->peer.bytes,
                           JNET_NODE_ID_SIZE) < 0) {
                    (void)jnet_node_connect(node, slot->ip, slot->port);
                }
            }
            ++slot->attempts;
            slot->next_try = now + NODE_CANDIDATE_RETRY_MS;
        }
    }
}

size_t jnet_node_event_list(const jnet_node *node, uint64_t since,
                            jnet_node_event *out, size_t max, uint64_t *last)
{
    uint64_t first;
    uint64_t seq;
    size_t count = 0;

    if (last != NULL) {
        *last = node != NULL ? node->event_seq : 0;
    }
    if (node == NULL || node->event_seq == 0) {
        return 0;
    }
    first = node->event_seq >= NODE_EVENT_MAX
                ? node->event_seq - NODE_EVENT_MAX + 1u
                : 1u;
    if (since + 1u < first) {
        since = first - 1u;
    }
    for (seq = since + 1u; seq <= node->event_seq; ++seq) {
        const node_event *ev = &node->events[seq % NODE_EVENT_MAX];

        if (ev->seq != seq) {
            continue;
        }
        if (out != NULL && count < max) {
            jnet_node_event *dst = &out[count];

            memset(dst, 0, sizeof(*dst));
            dst->seq = ev->seq;
            dst->at = ev->at;
            dst->type = ev->type;
            dst->src = ev->src;
            dst->dst = ev->dst;
            dst->link = ev->link;
            dst->status = ev->status;
            dst->len = ev->len;
        }
        ++count;
    }
    return count;
}

size_t jnet_node_candidate_list(const jnet_node *node,
                                jnet_node_candidate_info *out, size_t max)
{
    size_t total = 0;
    size_t i;

    if (node == NULL) {
        return 0;
    }
    for (i = 0; i < NODE_MAX_CANDIDATES; ++i) {
        const node_candidate *slot = &node->candidates[i];

        if (!slot->used) {
            continue;
        }
        if (out != NULL && total < max) {
            jnet_node_candidate_info *info = &out[total];

            memset(info, 0, sizeof(*info));
            info->peer = slot->peer;
            snprintf(info->ip, sizeof(info->ip), "%s", slot->ip);
            info->port = slot->port;
            info->kind = slot->kind;
            info->priority = slot->priority;
            info->attempts = slot->attempts;
            info->expires_ms = slot->expires;
        }
        ++total;
    }
    return total;
}

jnet_node_nat_stats jnet_node_get_nat_stats(const jnet_node *node)
{
    jnet_node_nat_stats stats;

    memset(&stats, 0, sizeof(stats));
    if (node != NULL) {
        stats = node->nat_stats;
    }
    return stats;
}

jnet_node_transport_summary
jnet_node_get_transport_summary(const jnet_node *node)
{
    jnet_node_transport_summary summary;
    size_t i;

    memset(&summary, 0, sizeof(summary));
    if (node == NULL) {
        return summary;
    }
    summary.transport = node->cfg.transport;
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        const node_link *link = &node->links[i];
        jnet_transport_stats stats;

        if (!link->used || link->conn == NULL) {
            continue;
        }
        ++summary.links;
        jnet_transport_get_stats(link->conn, &stats);
        summary.stats.datagrams_sent += stats.datagrams_sent;
        summary.stats.datagrams_received += stats.datagrams_received;
        summary.stats.bytes_sent += stats.bytes_sent;
        summary.stats.bytes_received += stats.bytes_received;
        summary.stats.retransmits += stats.retransmits;
        summary.stats.duplicates += stats.duplicates;
        summary.stats.dropped += stats.dropped;
    }
    return summary;
}

static int node_channel_payload(jnet_node *node, const jnet_node_id *peer,
                                jnet_channel channel, const uint8_t *data,
                                size_t len)
{
    if (channel == JNET_NODE_CHANNEL_COVER) {
        return 1;
    }
    if (channel == JNET_NODE_CHANNEL_PATH) {
        (void)node_path_input(node, peer, data, len);
        return 1;
    }
    if (channel == JNET_NODE_CHANNEL_RECEIPT) {
        (void)node_track_input(node, peer, data, len);
        return 1;
    }
    if (channel == JNET_NODE_CHANNEL_STREAM) {
        (void)node_stream_input(node, peer, data, len);
        return 1;
    }
    if (channel == JNET_NODE_CHANNEL_CANDIDATE) {
        node_candidate_input(node, peer, data, len);
        return 1;
    }
    if (channel == JNET_NODE_CHANNEL_PING) {
        (void)jnet_node_send_channel(node, peer, JNET_NODE_CHANNEL_PONG, data,
                                     len);
        return 1;
    }
    if (channel == JNET_NODE_CHANNEL_PONG) {
        return 1;
    }
    if (node->cfg.on_channel_message != NULL && peer != NULL) {
        node->cfg.on_channel_message(node->cfg.ctx, peer, channel, data, len);
    }
    return 1;
}

static int node_channel_dispatch(jnet_node *node, const jnet_node_id *peer,
                                 const uint8_t *data, size_t len)
{
    jnet_channel channel;

    if (len < NODE_CHANNEL_HEADER || data == NULL ||
        data[0] != NODE_CHANNEL_MAGIC0 ||
        data[1] != NODE_CHANNEL_MAGIC1 ||
        data[2] != NODE_CHANNEL_MAGIC2 ||
        data[3] != NODE_CHANNEL_MAGIC3) {
        return 0;
    }
    channel = (jnet_channel)(((uint16_t)data[4] << 8) | data[5]);
    return node_channel_payload(node, peer, channel,
                                data + NODE_CHANNEL_HEADER,
                                len - NODE_CHANNEL_HEADER);
}

static void node_deliver_cb(void *ctx, const jnet_node_id *src,
                            const jnet_node_id *dst, const uint8_t *data,
                            size_t len)
{
    jnet_node *node = (jnet_node *)ctx;

    if (src != NULL && jnet_node_peer_blocked(node, src)) {
        return;
    }
    node_event_emit(node, JNET_NODE_EVENT_DELIVER, src, dst, 0, 0, len,
                    node_packet_class(data, len));
    if (node_channel_dispatch(node, src, data, len)) {
        return;
    }
    if (node_handle_app(node, src, dst, data, len, 0)) {
        return;
    }
    if (!node->cfg.disable_sessions && src != NULL && len >= NODE_FRAG_HEADER &&
        data[0] == NODE_FRAG_MAGIC0 && data[1] == NODE_FRAG_MAGIC1 &&
        data[2] == NODE_FRAG_MAGIC2 && data[3] == NODE_FRAG_MAGIC3) {
        node_handle_payload(node, src, data, len, node_now(node));
        return;
    }
    if (node->cfg.on_message != NULL) {
        node->cfg.on_message(node->cfg.ctx, src, dst, data, len);
    }
}

static void node_lookup_cb(void *ctx, const jnet_node_id *dst,
                           uint64_t request_id, jnet_status status,
                           const jnet_node_id *path, size_t path_len)
{
    jnet_node *node = (jnet_node *)ctx;

    node_event_emit(node, JNET_NODE_EVENT_LOOKUP, &node->self, dst, 0,
                    (uint16_t)status, path_len, 0);
    if (node->cfg.on_lookup_done != NULL) {
        node->cfg.on_lookup_done(node->cfg.ctx, dst, request_id, status, path,
                                 path_len);
    }
}

static uint16_t node_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint16_t node_next_xid(jnet_node *node)
{
    for (;;) {
        ++node->xid;
        if (node->xid != 0) {
            return node->xid;
        }
    }
}

static node_session *node_session_find(jnet_node *node,
                                       const jnet_node_id *peer)
{
    size_t i;

    for (i = 0; i < NODE_MAX_SESSIONS; ++i) {
        if (node->sessions[i].used &&
            jnet_node_id_equal(&node->sessions[i].peer, peer)) {
            return &node->sessions[i];
        }
    }
    return NULL;
}

static void node_session_release(jnet_node *node, node_session *session,
                                 int notify)
{
    if (session == NULL || !session->used) {
        return;
    }
    if (notify && session->established && node->cfg.on_session != NULL) {
        node->cfg.on_session(node->cfg.ctx, &session->peer, 0);
    }
    if (session->sess != NULL) {
        jnet_session_destroy(session->sess);
    }
    memset(session, 0, sizeof(*session));
}

static node_session *node_session_alloc(jnet_node *node,
                                        const jnet_node_id *peer,
                                        int initiator, jnet_time_ms now)
{
    node_session *session = node_session_find(node, peer);
    jnet_session_config config;
    jnet_session *sess = NULL;
    size_t i;

    if (session != NULL) {
        jnet_session_state state = jnet_session_get_state(session->sess);
        if (state == JNET_SESSION_ERROR || state == JNET_SESSION_CLOSED) {
            node_session_release(node, session, session->established);
            session = NULL;
        } else {
            return session;
        }
    }
    for (i = 0; i < NODE_MAX_SESSIONS; ++i) {
        if (!node->sessions[i].used) {
            session = &node->sessions[i];
            break;
        }
    }
    if (session == NULL) {
        return NULL;
    }
    memset(session, 0, sizeof(*session));
    config = jnet_session_config_default(node->cfg.identity, initiator);
    if (node->cfg.handshake_timeout_ms != 0) {
        config.handshake_timeout_ms = node->cfg.handshake_timeout_ms;
    }
    if (jnet_session_create(&config, &sess) != JNET_OK) {
        return NULL;
    }
    session->used = 1;
    session->initiator = initiator;
    session->peer = *peer;
    session->sess = sess;
    session->deadline =
        now + (config.handshake_timeout_ms != 0
                   ? config.handshake_timeout_ms
                   : NODE_SESSION_HANDSHAKE_TIMEOUT_MS);
    return session;
}

/* Session frames are larger than one route payload (ML-KEM/ML-DSA handshake
 * is ~6.5 KiB), so fragment them into fixed chunks and reassemble per peer. */
static jnet_status node_send_fragmented(jnet_node *node,
                                        const jnet_node_id *peer,
                                        uint8_t kind, uint16_t xid,
                                        const uint8_t *data, size_t len)
{
    uint8_t packet[NODE_FRAG_HEADER + NODE_FRAG_CHUNK];
    size_t offset = 0;
    size_t frags = 0;
    uint64_t t0 = JNET_PROF_T0();

    if (data == NULL || len == 0 || len > NODE_FRAG_MAX_TOTAL) {
        return JNET_ERR_INVALID;
    }
    while (offset < len) {
        size_t chunk = len - offset;
        jnet_status status;

        if (chunk > NODE_FRAG_CHUNK) {
            chunk = NODE_FRAG_CHUNK;
        }
        ++frags;
        packet[0] = NODE_FRAG_MAGIC0;
        packet[1] = NODE_FRAG_MAGIC1;
        packet[2] = NODE_FRAG_MAGIC2;
        packet[3] = NODE_FRAG_MAGIC3;
        packet[4] = NODE_FRAG_VERSION;
        packet[5] = kind;
        packet[6] = (uint8_t)(xid >> 8);
        packet[7] = (uint8_t)xid;
        packet[8] = (uint8_t)((uint16_t)len >> 8);
        packet[9] = (uint8_t)(uint16_t)len;
        packet[10] = (uint8_t)((uint16_t)offset >> 8);
        packet[11] = (uint8_t)(uint16_t)offset;
        memcpy(packet + NODE_FRAG_HEADER, data + offset, chunk);
        status = node_send_raw(node, peer, packet,
                               NODE_FRAG_HEADER + chunk);
        if (status != JNET_OK) {
            JNET_PROF_TIME(JNET_PROF_FRAG_SEND, t0);
            JNET_PROF_ADD(JNET_PROF_FRAG_SEND, frags, len);
            return status;
        }
        offset += chunk;
    }
    JNET_PROF_TIME(JNET_PROF_FRAG_SEND, t0);
    JNET_PROF_ADD(JNET_PROF_FRAG_SEND, frags, len);
    return JNET_OK;
}

static jnet_status node_session_flush_ctrl(jnet_node *node,
                                           node_session *session)
{
    jnet_status status;

    if (!session->pending_valid) {
        return JNET_OK;
    }
    status = node_send_fragmented(node, &session->peer, NODE_FRAG_KIND_CTRL,
                                  session->pending_xid, session->pending,
                                  session->pending_len);
    if (status == JNET_OK) {
        size_t sent_len = session->pending_len;

        session->pending_valid = 0;
        session->pending_len = 0;
        if (!session->established && sent_len != 0) {
            /* Remember the last handshake frame so the tick handler can
             * retransmit it with a fresh xid until the peer responds. */
            memcpy(session->retry, session->pending, sent_len);
            session->retry_len = sent_len;
            session->retry_ms = node_now(node);
            session->retry_delay_ms = NODE_CTRL_RETRY_MIN_MS;
            session->retry_active = 1;
        }
    }
    return status;
}

static jnet_status node_session_queue_ctrl(jnet_node *node,
                                           node_session *session,
                                           const uint8_t *data, size_t len)
{
    if (data == NULL || len == 0 || len > sizeof(session->pending)) {
        return JNET_ERR_INVALID;
    }
    if (session->pending_valid) {
        (void)node_session_flush_ctrl(node, session);
        if (session->pending_valid) {
            return JNET_ERR_AGAIN;
        }
    }
    memcpy(session->pending, data, len);
    session->pending_len = len;
    session->pending_xid = node_next_xid(node);
    session->pending_valid = 1;
    /* Sending may fail while the route is still converging; the tick handler
     * retries. Queueing itself succeeded. */
    (void)node_session_flush_ctrl(node, session);
    return JNET_OK;
}

static void node_session_mark_established(jnet_node *node,
                                          node_session *session)
{
    if (!session->established &&
        jnet_session_get_state(session->sess) == JNET_SESSION_ESTABLISHED) {
        session->established = 1;
        session->retry_active = 0;
        JNET_TRACE_ID_AT(node_now(node), "session", &session->peer);
        if (node->cfg.on_session != NULL) {
            node->cfg.on_session(node->cfg.ctx, &session->peer, 1);
        }
    }
}

static void node_session_handle_ctrl(jnet_node *node,
                                     const jnet_node_id *peer,
                                     const uint8_t *data, size_t len,
                                     jnet_time_ms now)
{
    node_session *session = node_session_find(node, peer);
    uint8_t out[JNET_SESSION_MAX_HANDSHAKE];
    size_t out_len = sizeof(out);
    int is_hello = len >= 8 && data[0] == 1 &&
                   data[1] == JNET_SESSION_VERSION;
    jnet_status status;

    /*
     * A HELLO on an established session means the peer lost or reset its side
     * (or our receive direction is stuck). Re-negotiate instead of ignoring it
     * forever: without this a one-way key mismatch never recovers.
     */
    if (session != NULL && is_hello && session->established) {
        node_session_release(node, session, 1);
        session = NULL;
    }
    /* Simultaneous open: the lower node ID keeps the initiator role. */
    if (session != NULL && is_hello &&
        jnet_session_get_state(session->sess) == JNET_SESSION_HELLO_SENT) {
        if (memcmp(node->self.bytes, peer->bytes, JNET_NODE_ID_SIZE) < 0) {
            return;
        }
        node_session_release(node, session, session->established);
        session = NULL;
    }
    if (session != NULL && is_hello && !session->established) {
        /*
         * Duplicate HELLO (our retransmit uses a fresh xid so reassembly does
         * not suppress it). It must not tear down an in-progress handshake;
         * our own ctrl retry will answer the peer.
         */
        return;
    }
    if (session == NULL) {
        if (!is_hello) {
            return;
        }
        session = node_session_alloc(node, peer, 0, now);
        if (session == NULL) {
            return;
        }
    }
    status = jnet_session_receive(session->sess, data, len, out, &out_len);
    if (status != JNET_OK) {
        /*
         * A stray or retransmitted handshake frame must not tear down a
         * session that is already established. Both peers send their final
         * handshake message, so the loser sees a duplicate here; releasing
         * forced a full re-handshake and left the first SOCKS CONNECT waiting
         * for the 10 s handshake timeout.
         */
        if (!session->established) {
            node_session_release(node, session, 0);
        }
        return;
    }
    {
        const jnet_node_id *authenticated = jnet_session_peer_id(session->sess);
        if (authenticated != NULL && !jnet_node_id_equal(authenticated, peer)) {
            node_session_release(node, session, session->established);
            return;
        }
    }
    if (out_len != 0) {
        (void)node_session_queue_ctrl(node, session, out, out_len);
    }
    if (!session->pending_valid) {
        node_session_mark_established(node, session);
    }
}

static void node_session_handle_data(jnet_node *node,
                                     const jnet_node_id *peer,
                                     const uint8_t *data, size_t len)
{
    node_session *session = node_session_find(node, peer);
    uint8_t out[JNET_SESSION_MAX_PAYLOAD];
    size_t out_len = sizeof(out);

    if (session == NULL || !session->established) {
        return;
    }
    {
        uint64_t t0 = JNET_PROF_T0();

        if (jnet_session_open(session->sess, data, len, out, &out_len) !=
            JNET_OK) {
            /*
             * If we cannot open several frames in a row the session keys are
             * probably out of sync (for example the peer reset its side). Drop
             * the session; the next send re-handshakes and the peer adopts it.
             */
            JNET_PROF_TIME(JNET_PROF_SESSION_DEC, t0);
            if (++session->recv_fail >= 8u) {
                node_session_release(node, session, session->established);
            }
            return;
        }
        JNET_PROF_TIME(JNET_PROF_SESSION_DEC, t0);
        JNET_PROF_ADD(JNET_PROF_SESSION_DEC, 1, len);
    }
    session->recv_fail = 0;
    if (node_channel_dispatch(node, peer, out, out_len)) {
        return;
    }
    if (node_handle_app(node, peer, &node->self, out, out_len, 1)) {
        return;
    }
    if (node->cfg.on_session_message != NULL) {
        node->cfg.on_session_message(node->cfg.ctx, peer, out, out_len);
    }
}

static node_assembly *node_assembly_get(jnet_node *node,
                                        const jnet_node_id *peer,
                                        uint8_t kind, uint16_t xid,
                                        uint16_t total, jnet_time_ms now)
{
    node_assembly *free_slot = NULL;
    node_assembly *victim = NULL;
    size_t i;

    for (i = 0; i < NODE_MAX_ASSEMBLIES; ++i) {
        node_assembly *a = &node->assemblies[i];

        if (!a->used) {
            if (free_slot == NULL) {
                free_slot = a;
            }
            continue;
        }
        /*
         * Assemblies must be keyed by xid as well as kind/peer. Several E2E
         * messages from the same peer can be in flight at once (windowing),
         * and their fragments interleave. Resetting the slot whenever the xid
         * changed made every concurrent message clobber the previous one, so a
         * large transfer stalled with no message ever completing.
         */
        if (a->kind == kind && jnet_node_id_equal(&a->peer, peer) &&
            a->frag.xid == xid && a->frag.total == total) {
            a->expires = now + NODE_ASSEMBLY_TTL_MS;
            return a;
        }
        if (victim == NULL || a->expires < victim->expires) {
            victim = a;
        }
    }
    if (free_slot == NULL) {
        /* Reclaim the oldest partial message instead of dropping the new
         * fragment forever. A retransmit will rebuild the evicted message. */
        free_slot = victim;
        if (free_slot == NULL) {
            return NULL;
        }
    }
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->used = 1;
    free_slot->kind = kind;
    free_slot->peer = *peer;
    free_slot->expires = now + NODE_ASSEMBLY_TTL_MS;
    free_slot->frag.active = 1;
    free_slot->frag.xid = xid;
    free_slot->frag.total = total;
    return free_slot;
}

static void node_handle_payload(jnet_node *node, const jnet_node_id *src,
                                const uint8_t *data, size_t len,
                                jnet_time_ms now)
{
    uint8_t kind;
    uint16_t xid;
    uint16_t total;
    uint16_t offset;
    size_t chunk_len;
    size_t i;
    int duplicate = 0;
    node_assembly *assembly;

    if (data == NULL || len < NODE_FRAG_HEADER) {
        return;
    }
    kind = data[5];
    xid = node_u16(data + 6);
    total = node_u16(data + 8);
    offset = node_u16(data + 10);
    chunk_len = len - NODE_FRAG_HEADER;
    if ((kind != NODE_FRAG_KIND_CTRL && kind != NODE_FRAG_KIND_DATA) ||
        total == 0 || total > NODE_FRAG_MAX_TOTAL ||
        offset >= total || chunk_len == 0 || chunk_len > NODE_FRAG_CHUNK ||
        (size_t)offset + chunk_len > total) {
        return;
    }
    assembly = node_assembly_get(node, src, kind, xid, total, now);
    if (assembly == NULL) {
        return;
    }
    /*
     * Track received offsets rather than "offset / chunk size" indices, so a
     * receiver is not tied to the sender's fragment size.
     */
    for (i = 0; i < assembly->frag.count; ++i) {
        if (assembly->frag.off[i] == offset) {
            duplicate = 1;
            break;
        }
    }
    if (duplicate) {
        return;
    }
    if (assembly->frag.count >= NODE_FRAG_MAX_CHUNKS) {
        assembly->used = 0;
        return;
    }
    memcpy(assembly->frag.data + offset, data + NODE_FRAG_HEADER, chunk_len);
    assembly->frag.off[assembly->frag.count++] = offset;
    assembly->frag.received = (uint16_t)(assembly->frag.received + chunk_len);
    if (assembly->frag.received == assembly->frag.total) {
        if (kind == NODE_FRAG_KIND_CTRL) {
            node_session_handle_ctrl(node, src, assembly->frag.data,
                                     assembly->frag.total, now);
        } else {
            node_session_handle_data(node, src, assembly->frag.data,
                                     assembly->frag.total);
        }
        assembly->used = 0;
    }
}

static void node_sessions_tick(jnet_node *node, jnet_time_ms now)
{
    size_t i;

    for (i = 0; i < NODE_MAX_ASSEMBLIES; ++i) {
        if (node->assemblies[i].used && now >= node->assemblies[i].expires) {
            node->assemblies[i].used = 0;
        }
    }
    for (i = 0; i < NODE_MAX_SESSIONS; ++i) {
        node_session *session = &node->sessions[i];

        if (!session->used) {
            continue;
        }
        if (jnet_session_tick(session->sess, now) != JNET_OK) {
            node_session_release(node, session, 0);
            continue;
        }
        if (!session->established && now >= session->deadline) {
            node_session_release(node, session, 0);
            continue;
        }
        if (session->established && !session->pending_valid &&
            jnet_session_needs_ratchet(session->sess)) {
            uint8_t out[JNET_SESSION_MAX_HANDSHAKE];
            size_t out_len = sizeof(out);

            if (jnet_session_ratchet_start(session->sess, out, &out_len) ==
                JNET_OK) {
                (void)node_session_queue_ctrl(node, session, out, out_len);
            }
        }
        (void)node_session_flush_ctrl(node, session);
        if (!session->established && session->retry_active &&
            now >= session->retry_ms + session->retry_delay_ms) {
            uint16_t xid = node_next_xid(node);

            (void)node_send_fragmented(node, &session->peer,
                                       NODE_FRAG_KIND_CTRL, xid,
                                       session->retry, session->retry_len);
            session->retry_ms = now;
            session->retry_delay_ms *= 2u;
            if (session->retry_delay_ms > NODE_CTRL_RETRY_MAX_MS) {
                session->retry_delay_ms = NODE_CTRL_RETRY_MAX_MS;
            }
        }
        if (!session->pending_valid) {
            node_session_mark_established(node, session);
        }
    }
}

static void node_link_down(jnet_node *node, node_link *link, jnet_time_ms now)
{
    jnet_route_event event;

    node_link_txq_clear(link);
    link->ping_pending = 0;
    link->last_ping_ms = 0;
    link->rtt_ms = 0;
    if (link->id != JNET_LINK_NONE) {
        memset(&event, 0, sizeof(event));
        event.kind = JNET_ROUTE_EV_LINK_DOWN;
        event.now_ms = now;
        event.link = link->id;
        (void)node_dispatch(node, &event);
    }
    if (link->up) {
        link->up = 0;
        node_event_emit(node, JNET_NODE_EVENT_LINK_DOWN,
                        link->has_peer ? &link->peer : NULL, NULL, link->id,
                        0, 0, 0);
        if (node->peer_count != 0) {
            --node->peer_count;
        }
        if (link->has_peer && node->cfg.on_peer != NULL) {
            node->cfg.on_peer(node->cfg.ctx, &link->peer, 0);
        }
    }
}

static void node_link_up(jnet_node *node, node_link *link,
                         const jnet_node_id *peer)
{
    jnet_route_event event;
    jnet_time_ms now = node_now(node);
    int was_up = link->up;

    if (peer == NULL) {
        return;
    }
    if (jnet_node_peer_blocked(node, peer)) {
        link->blocked = 1;
        return;
    }
    if (was_up && link->has_peer && !jnet_node_id_equal(&link->peer, peer)) {
        node_link_down(node, link, now);
        was_up = 0;
    }
    if (!was_up) {
        link->ping_pending = 0;
        link->last_ping_ms = 0;
    }
    link->peer = *peer;
    link->has_peer = 1;
    if (link->id == JNET_LINK_NONE) {
        link->id = node_alloc_link_id(node);
        if (link->id == JNET_LINK_NONE) {
            return;
        }
    }

    {
        size_t sig_len = sizeof(link->peer_sig_pk);
        size_t pq_len = sizeof(link->peer_pq_pk);
        jnet_status key_status = JNET_ERR_INVALID;

        if (link->conn != NULL) {
            key_status = jnet_transport_peer_key(link->conn, link->peer_sig_pk,
                                                 &sig_len, link->peer_pq_pk,
                                                 &pq_len);
        }
        link->peer_sig_pk_len = key_status == JNET_OK ? sig_len : 0;
        link->peer_pq_pk_len = key_status == JNET_OK ? pq_len : 0;
    }
    if (link->peer_sig_pk_len != 0) {
        (void)node_key_store(node, link->peer_sig_pk, link->peer_sig_pk_len,
                             link->peer_pq_pk, link->peer_pq_pk_len,
                             &link->peer, now);
    }
    node->key_gossip_all = 1;
    link->up = 1;
    memset(&event, 0, sizeof(event));
    event.kind = JNET_ROUTE_EV_LINK_UP;
    event.now_ms = now;
    event.link = link->id;
    event.peer = link->peer;
    if (node_dispatch(node, &event) != JNET_OK) {
        if (!was_up) {
            link->up = 0;
        }
        return;
    }
    if (!was_up) {
        ++node->peer_count;
        node_event_emit(node, JNET_NODE_EVENT_LINK_UP, &link->peer, NULL,
                        link->id, 0, 0, 0);
        JNET_TRACE_ID_AT(now, "link_up", &link->peer);
        if (node->cfg.on_peer != NULL) {
            node->cfg.on_peer(node->cfg.ctx, &link->peer, 1);
        }
    }
    /*
     * Bring late joiners up to date. The set is advisory and signed, so a
     * peer that already knows an id simply ignores the duplicate.
     */
    {
        size_t i;

        for (i = 0; i < node->revoked_count; ++i) {
            const node_revocation *rev = &node->revoked[i];
            const node_key *key;

            if (jnet_node_id_equal(&link->peer, &rev->id)) {
                continue;
            }
            /*
             * A late joiner may not have the revoked id's key yet, so send
             * the self-certifying key record first. Without it the advisory
             * cannot be verified and is (correctly) dropped.
             */
            key = node_find_key_entry(node, &rev->id);
            if (key != NULL) {
                node_send_key(node, &link->peer, key->sig_pk, key->sig_pk_len,
                              key->pq_pk, key->pq_pk_len);
            } else if (jnet_node_id_equal(&rev->id, &node->self) &&
                       node->cfg.identity != NULL) {
                const jnet_identity *self = node->cfg.identity;

                node_send_key(node, &link->peer, self->sig_pk,
                              self->sig_pk_len, self->pq_pk,
                              self->pq_pk_len);
            } else {
                continue;
            }
            node_send_revocation_to(node, &link->peer, rev);
        }
    }
}

static void node_tcp_state(void *ctx, const jnet_node_id *peer, int established)
{
    node_link *link = (node_link *)ctx;
    jnet_node *node = link->owner;

    if (established && peer != NULL) {
        node_link_up(node, link, peer);
    } else {
        node_link_down(node, link, node_now(node));
    }
}

static void node_tcp_message(void *ctx, const jnet_node_id *peer,
                             const uint8_t *data, size_t len)
{
    node_link *link = (node_link *)ctx;
    jnet_node *node = link->owner;
    jnet_route_event event;
    jnet_time_ms now;

    (void)peer;
    if (link->blocked ||
        (link->has_peer && jnet_node_peer_blocked(node, &link->peer))) {
        return;
    }
    if (!link->up || link->id == JNET_LINK_NONE) {
        return;
    }
    now = node_now(node);
    node_event_emit(node, JNET_NODE_EVENT_LINK_RECV,
                    link->has_peer ? &link->peer : NULL, &node->self,
                    link->id, 0, len, node_packet_class(data, len));
    link->bytes_received += len;
    link->last_rx_ms = now;
    if (node_is_ctrl(data, len)) {
        uint64_t nonce = node_read_u64(data + 5);

        if (data[4] == NODE_CTRL_PING) {
            (void)node_send_ctrl(link, NODE_CTRL_PONG, nonce);
        } else if (data[4] == NODE_CTRL_PONG && link->ping_pending &&
                   nonce == link->ping_nonce) {
            jnet_time_ms delta = now - link->ping_sent_ms;
            uint32_t rtt = delta > 0 ? (uint32_t)delta : 1u;

            link->rtt_ms = link->rtt_ms == 0
                               ? rtt
                               : (link->rtt_ms * 7u + rtt) / 8u;
            link->ping_pending = 0;
        }
        return;
    }
    memset(&event, 0, sizeof(event));
    event.kind = JNET_ROUTE_EV_RECV;
    event.now_ms = now;
    event.link = link->id;
    event.peer = link->peer;
    event.data = data;
    event.len = len;
    (void)node_dispatch(node, &event);
}

static void node_transport_close(void *ctx, const jnet_node_id *peer,
                                 int error)
{
    node_link *link = (node_link *)ctx;
    jnet_node *node = link->owner;

    (void)peer;
    (void)error;
    node_link_down(node, link, node_now(node));
    if (link->outbound) {
        /* The transport handle stays alive and reconnects. */
        return;
    }
    /* An inbound transport owns itself after this callback. */
    link->conn = NULL;
    node_link_release(link);
}

static void *node_accept(void *ctx, jnet_transport_conn *conn)
{
    jnet_node *node = (jnet_node *)ctx;
    node_link *link = node_link_alloc(node);

    if (link == NULL) {
        return NULL;
    }
    link->conn = conn;
    link->outbound = 0;
    link->transport = node->cfg.transport;
    return link;
}

jnet_node_config jnet_node_config_default(const jnet_identity *identity)
{
    jnet_node_config config;

    memset(&config, 0, sizeof(config));
    config.struct_size = (uint32_t)sizeof(config);
    config.identity = identity;
    config.backlog = 16;
    config.reconnect_ms = 1000;
    config.reconnect_max_ms = 5000;
    config.keepalive_ms = 5000;
    config.handshake_timeout_ms = NODE_SESSION_HANDSHAKE_TIMEOUT_MS;
    config.rekey_interval_ms = 3600000;
    config.rtt_interval_ms = 5000;
    /* Topology changes announce immediately. This interval is only a
     * low-rate refresh so an idle two-node link does not spend most of its
     * bandwidth on full Bloom-filter announces. */
    config.announce_interval_ms = 30000;
    config.heartbeat_interval_ms = 5000;
    config.parent_timeout_ms = 30000;
    config.max_streams = 16;
    config.max_keys = NODE_DEFAULT_KEYS;
    config.key_ttl_ms = NODE_KEY_TTL_MS;
    config.routing = JNET_NODE_ROUTING_IRONWOOD;
    return config;
}

jnet_node_settings jnet_node_get_settings(const jnet_node *node)
{
    jnet_node_settings settings;

    memset(&settings, 0, sizeof(settings));
    if (node == NULL) {
        return settings;
    }
    settings.transport = node->cfg.transport;
    settings.routing = node->cfg.routing;
    settings.announce_interval_ms = node->cfg.announce_interval_ms;
    settings.heartbeat_interval_ms = node->cfg.heartbeat_interval_ms;
    settings.parent_timeout_ms = node->cfg.parent_timeout_ms;
    settings.stream_idle_ms = node->cfg.stream_idle_ms;
    settings.key_ttl_ms = node->cfg.key_ttl_ms != 0
                              ? node->cfg.key_ttl_ms
                              : (jnet_time_ms)NODE_KEY_TTL_MS;
    settings.max_links = node->max_links;
    settings.max_streams = node->cfg.max_streams;
    settings.max_keys = (uint16_t)node->key_cap;
    settings.disable_e2e = node->cfg.disable_e2e;
    settings.disable_sessions = node->cfg.disable_sessions;
    settings.disable_route_ack = node->cfg.disable_route_ack;
    settings.disable_bloom_data = node->cfg.disable_bloom_data;
    settings.auto_punch = node->cfg.auto_punch;
    settings.kem_alg = node->cfg.kem_alg;
    settings.aead_alg = node->cfg.aead_alg;
    settings.hash_alg = node->cfg.hash_alg;
    settings.kdf_alg = node->cfg.kdf_alg;
    return settings;
}

jnet_status jnet_node_stun(const jnet_node *node, const char *server,
                           uint16_t port, jnet_time_ms timeout_ms, char *ip,
                           size_t ip_cap, uint16_t *mapped_port)
{
    if (node == NULL || node->listener == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return jnet_transport_listener_stun(node->listener, server, port,
                                        timeout_ms, ip, ip_cap, mapped_port);
}

jnet_status jnet_node_punch(jnet_node *node, const char *ip, uint16_t port)
{
    if (node == NULL || node->listener == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return jnet_transport_listener_punch(node->listener, ip, port);
}

jnet_status jnet_node_punch_peer(jnet_node *node, const jnet_node_id *peer,
                                 const char *ip, uint16_t port)
{
    jnet_status status;

    if (node == NULL || peer == NULL || ip == NULL || port == 0) {
        return JNET_ERR_INVALID;
    }
    status = jnet_node_punch(node, ip, port);
    if (status != JNET_OK) {
        return status;
    }
    if (memcmp(node->self.bytes, peer->bytes, JNET_NODE_ID_SIZE) < 0) {
        return jnet_node_connect(node, ip, port);
    }
    return JNET_OK;
}

/*
 * The exact-Ironwood backend is still experimental and wire-incompatible with
 * the compact default, so it stays behind an explicit opt-in. Tests select it
 * the same way, which makes real-network runs reproducible.
 */
static const jnet_route_algo_ops *node_ironwood_algo(void)
{
    const char *full = getenv("JNET_BACKEND_FULL");

    if (full != NULL && full[0] != '\0' && full[0] != '0') {
        return jnet_route_algo_ironwood_full();
    }
    return jnet_route_algo_ironwood();
}

static void node_route_stat(void *ctx, jnet_route_stat stat, uint64_t value)
{
    jnet_node *node = (jnet_node *)ctx;

    if (node != NULL && stat > 0 &&
        stat <= JNET_ROUTE_STAT_SIGNED_INFO_BAD) {
        node->route_stats[stat] += value;
    }
}

static jnet_status node_route_sign(void *ctx, const uint8_t *data, size_t len,
                                   uint8_t *sig, size_t *sig_len)
{
    jnet_node *node = (jnet_node *)ctx;
    const jnet_identity *identity;

    if (node == NULL || data == NULL || sig == NULL || sig_len == NULL) {
        return JNET_ERR_INVALID;
    }
    identity = node->cfg.identity;
    if (identity == NULL || identity->sig_sk_len == 0) {
        return JNET_ERR_UNSUPPORTED;
    }
    return jnet_crypto_sign(identity->sig_alg, identity->sig_sk,
                            identity->sig_sk_len, data, len, sig, sig_len);
}

static jnet_status node_route_lookup_key(void *ctx, const jnet_node_id *id,
                                         uint8_t *sig_pk, size_t *sig_len,
                                         uint8_t *pq_pk, size_t *pq_len)
{
    jnet_node *node = (jnet_node *)ctx;
    jnet_status status;

    if (node == NULL || id == NULL) {
        return JNET_ERR_INVALID;
    }
    status = jnet_node_key_lookup(node, id, sig_pk, sig_len, pq_pk, pq_len);
    if (status == JNET_OK) {
        return JNET_OK;
    }
    return jnet_node_peer_key(node, id, sig_pk, sig_len, pq_pk, pq_len);
}

jnet_status jnet_node_create(const jnet_node_config *config, jnet_node **out)
{
    jnet_node *node;
    jnet_route_config route_config;
    jnet_route_host host;
    const jnet_route_algo_ops *algo;
    jnet_status status;
    size_t i;

    if (config == NULL || out == NULL || config->reactor == NULL ||
        config->identity == NULL ||
        jnet_node_id_is_zero(&config->identity->id)) {
        return JNET_ERR_INVALID;
    }
    if (config->struct_size != 0 &&
        config->struct_size != (uint32_t)sizeof(*config)) {
        return JNET_ERR_INVALID;
    }
    if ((int)config->routing < JNET_NODE_ROUTING_TREE_DHT ||
        (int)config->routing > JNET_NODE_ROUTING_IRONWOOD ||
        jnet_transport_ops_for(config->transport) == NULL) {
        return JNET_ERR_INVALID;
    }
    node = (jnet_node *)calloc(1, sizeof(*node));
    if (node == NULL) {
        return JNET_ERR_NOMEM;
    }
    node->cfg = *config;
    node->self = config->identity->id;
    node->max_links = config->max_links != 0
                          ? config->max_links
                          : (uint16_t)JNET_NODE_MAX_LINKS;
    if (node->max_links == 0 || node->max_links > JNET_NODE_MAX_LINKS ||
        config->max_streams > JNET_NODE_MAX_STREAMS ||
        config->max_keys > NODE_MAX_KEYS) {
        free(node);
        return JNET_ERR_INVALID;
    }
    if (node->cfg.max_streams == 0) {
        node->cfg.max_streams = 16;
    }

    route_config = jnet_route_config_default(node->self);
    /*
     * Carry a full node fragment (frag header + chunk) in one route packet.
     * The link/frame limits are sized to match in link.h and the Ironwood
     * backends.
     */
    route_config.max_payload = (uint16_t)(NODE_FRAG_HEADER + NODE_FRAG_CHUNK);
    if (config->announce_interval_ms != 0) {
        route_config.announce_interval_ms = config->announce_interval_ms;
    }
    route_config.heartbeat_interval_ms = config->heartbeat_interval_ms;
    if (config->parent_timeout_ms != 0) {
        route_config.parent_timeout_ms = config->parent_timeout_ms;
    }
    if (config->lookup_timeout_ms != 0) {
        route_config.lookup_timeout_ms = config->lookup_timeout_ms;
    }
    if (config->lookup_ttl != 0) {
        route_config.lookup_ttl = config->lookup_ttl;
    }
    if (config->max_hops != 0) {
        route_config.max_hops = config->max_hops;
    }
    route_config.max_links = node->max_links;
    route_config.use_bloom_data = config->disable_bloom_data ? 0 : 1;
    route_config.disable_data_ack = config->disable_route_ack ? 1u : 0u;
    if (config->locator_ops != NULL) {
        route_config.locator_ops = config->locator_ops;
    } else {
        switch (config->routing) {
        case JNET_NODE_ROUTING_TREE_FLOOD:
            route_config.locator_ops = jnet_locator_flood();
            break;
        case JNET_NODE_ROUTING_TREE_DHT:
        default:
            route_config.locator_ops = jnet_locator_dht();
            break;
        }
    }
    route_config.use_locator = 1;

    memset(&host, 0, sizeof(host));
    host.ctx = node;
    host.send = node_send_cb;
    host.sign = node_route_sign;
    host.lookup_key = node_route_lookup_key;
    host.stat = node_route_stat;
    host.deliver = node_deliver_cb;
    host.lookup_result = node_lookup_cb;

    algo = config->routing == JNET_NODE_ROUTING_IRONWOOD
               ? node_ironwood_algo()
               : jnet_route_algo_tree();
    status = jnet_route_create(algo, &route_config, &host, &node->route);
    if (status != JNET_OK) {
        free(node);
        return status;
    }
    node->key_cap = config->max_keys != 0 ? config->max_keys
                                          : NODE_DEFAULT_KEYS;
    if (node->key_cap != 0) {
        node->keys = (node_key *)calloc(node->key_cap, sizeof(*node->keys));
        if (node->keys == NULL) {
            jnet_route_destroy(node->route);
            free(node);
            return JNET_ERR_NOMEM;
        }
    }
    status = node_policy_load(node);
    if (status != JNET_OK) {
        jnet_node_destroy(node);
        return status;
    }
    if (config->listen_port != 0) {
        status = jnet_node_listen(node, config->listen_port, NULL);
        if (status != JNET_OK) {
            jnet_node_destroy(node);
            return status;
        }
    }
    for (i = 0; i < config->initial_peer_count; ++i) {
        const jnet_node_peer_config *peer = &config->initial_peers[i];

        if (peer->host == NULL || peer->port == 0) {
            jnet_node_destroy(node);
            return JNET_ERR_INVALID;
        }
        status = jnet_node_add_peer(node, peer->host, peer->port);
        if (status != JNET_OK) {
            jnet_node_destroy(node);
            return status;
        }
    }
    *out = node;
    return JNET_OK;
}

void jnet_node_destroy(jnet_node *node)
{
    size_t i;

    if (node == NULL) {
        return;
    }
    for (i = 0; i < NODE_MAX_SESSIONS; ++i) {
        node_session_release(node, &node->sessions[i], 0);
    }
    for (i = 0; i < JNET_NODE_MAX_STREAMS; ++i) {
        if (node->streams[i] != NULL) {
            node_stream_destroy(node->streams[i]);
            node->streams[i] = NULL;
        }
    }
    for (i = 0; i < JNET_NODE_MAX_DELAYED; ++i) {
        free(node->delayed[i].data);
        node->delayed[i].data = NULL;
        node->delayed[i].used = 0;
    }
    for (i = 0; i < NODE_MAX_DELIVERY; ++i) {
        memset(&node->deliveries[i], 0, sizeof(node->deliveries[i]));
        memset(&node->receipts[i], 0, sizeof(node->receipts[i]));
    }
    for (i = 0; i < NODE_MAX_E2E; ++i) {
        free(node->e2e[i].data);
        node->e2e[i].data = NULL;
        node->e2e[i].used = 0;
    }
    node->e2e_head = 0;
    node->e2e_tail = 0;
    node->e2e_count = 0;
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        node_link *link = &node->links[i];

        if (link->conn != NULL) {
            jnet_transport_conn_destroy(link->conn);
            link->conn = NULL;
        }
        node_link_txq_clear(link);
        link->used = 0;
    }
    if (node->listener != NULL) {
        jnet_transport_listener_destroy(node->listener);
        node->listener = NULL;
    }
    jnet_route_destroy(node->route);
    node->route = NULL;
    free(node->keys);
    node->keys = NULL;
    node->key_cap = 0;
    free(node);
}

jnet_status jnet_node_listen(jnet_node *node, uint16_t port,
                             uint16_t *bound_port)
{
    jnet_transport_listen_config config;
    jnet_transport_listener *listener = NULL;
    uint16_t bound = 0;
    jnet_status status;

    if (node == NULL || node->listener != NULL) {
        return JNET_ERR_INVALID;
    }
    memset(&config, 0, sizeof(config));
    config.reactor = node->cfg.reactor;
    config.io = node->cfg.io;
    config.use_readiness = node->cfg.use_readiness;
    config.identity = node->cfg.identity;
    config.kem_alg = node->cfg.kem_alg;
    config.aead_alg = node->cfg.aead_alg;
    config.hash_alg = node->cfg.hash_alg;
    config.kdf_alg = node->cfg.kdf_alg;
    config.port = port;
    config.backlog = node->cfg.backlog;
    config.bind_any = node->cfg.bind_any;
    config.idle_timeout_ms = node->cfg.idle_timeout_ms;
    config.handshake_timeout_ms = node->cfg.handshake_timeout_ms;
    config.rekey_interval_ms = node->cfg.rekey_interval_ms;
    config.on_accept = node_accept;
    config.on_message = node_tcp_message;
    config.on_state = node_tcp_state;
    config.on_close = node_transport_close;
    config.ctx = node;
    status = jnet_transport_listen(jnet_transport_ops_for(node->cfg.transport),
                                   &config, &listener, &bound);
    if (status != JNET_OK) {
        return status;
    }
    node->listener = listener;
    node->bound_port = bound;
    if (bound_port != NULL) {
        *bound_port = bound;
    }
    return JNET_OK;
}

static jnet_status node_add_peer(jnet_node *node, const char *host,
                                 uint16_t port)
{
    node_link *link;
    jnet_transport_conn_config config;
    jnet_transport_conn *conn = NULL;
    jnet_status status;
    size_t i;

    if (node == NULL || host == NULL || port == 0 || host[0] == '\0') {
        return JNET_ERR_INVALID;
    }
    if (strlen(host) >= sizeof(node->links[0].host)) {
        return JNET_ERR_LIMIT;
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        node_link *existing = &node->links[i];

        if (existing->used && existing->outbound &&
            existing->port == port && strcmp(existing->host, host) == 0) {
            return JNET_OK;
        }
    }
    link = node_link_alloc(node);
    if (link == NULL) {
        return JNET_ERR_FULL;
    }
    memset(&config, 0, sizeof(config));
    config.reactor = node->cfg.reactor;
    config.io = node->cfg.io;
    config.use_readiness = node->cfg.use_readiness;
    config.identity = node->cfg.identity;
    config.initiator = 1;
    config.kem_alg = node->cfg.kem_alg;
    config.aead_alg = node->cfg.aead_alg;
    config.hash_alg = node->cfg.hash_alg;
    config.kdf_alg = node->cfg.kdf_alg;
    config.host = host;
    config.port = port;
    config.reconnect_ms = node->cfg.reconnect_ms;
    config.reconnect_max_ms = node->cfg.reconnect_max_ms;
    config.keepalive_ms = node->cfg.keepalive_ms;
    config.idle_timeout_ms = node->cfg.idle_timeout_ms;
    config.handshake_timeout_ms = node->cfg.handshake_timeout_ms;
    config.rekey_interval_ms = node->cfg.rekey_interval_ms;
    config.on_message = node_tcp_message;
    config.on_state = node_tcp_state;
    config.on_close = node_transport_close;
    config.ctx = link;
    if (node->listener != NULL &&
        node->cfg.transport == JNET_TRANSPORT_UDP) {
        status = jnet_transport_listener_connect(node->listener, &config,
                                                 &conn);
    } else {
        status = jnet_transport_connect(
            jnet_transport_ops_for(node->cfg.transport), &config, &conn);
    }
    if (status != JNET_OK) {
        node_link_release(link);
        return status;
    }
    link->conn = conn;
    link->outbound = 1;
    link->transport = node->cfg.transport;
    link->port = port;
    memcpy(link->host, host, strlen(host) + 1);
    return JNET_OK;
}

jnet_status jnet_node_connect(jnet_node *node, const char *host, uint16_t port)
{
    return node_add_peer(node, host, port);
}

jnet_status jnet_node_add_peer(jnet_node *node, const char *host, uint16_t port)
{
    return node_add_peer(node, host, port);
}

jnet_status jnet_node_remove_peer(jnet_node *node, const char *host,
                                  uint16_t port)
{
    size_t i;

    if (node == NULL || host == NULL || port == 0) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        node_link *link = &node->links[i];

        if (link->used && link->outbound && link->port == port &&
            strcmp(link->host, host) == 0) {
            jnet_transport_conn *conn = link->conn;

            link->conn = NULL;
            jnet_transport_conn_destroy(conn);
            node_link_down(node, link, node_now(node));
            node_link_release(link);
            return JNET_OK;
        }
    }
    return JNET_ERR_NOT_FOUND;
}

static jnet_status node_send_raw(jnet_node *node, const jnet_node_id *dst,
                                 const uint8_t *data, size_t len)
{
    jnet_route_event event;
    uint64_t t0 = JNET_PROF_T0();
    jnet_status status;

    node_event_emit(node, JNET_NODE_EVENT_SEND, &node->self, dst, 0, 0, len,
                    0);
    memset(&event, 0, sizeof(event));
    event.kind = JNET_ROUTE_EV_SEND;
    event.now_ms = node_now(node);
    event.dst = *dst;
    event.data = data;
    event.len = len;
    status = node_dispatch(node, &event);
    JNET_PROF_TIME(JNET_PROF_ROUTE_SEND, t0);
    JNET_PROF_ADD(JNET_PROF_ROUTE_SEND, 1, len);
    return status;
}

static jnet_status node_e2e_enqueue(jnet_node *node, const jnet_node_id *dst,
                                    const uint8_t *data, size_t len,
                                    jnet_time_ms now)
{
    node_e2e *entry;
    uint8_t *copy;

    JNET_PROF_ADD(JNET_PROF_E2E_ENQUEUE, 1, len);
    if (node->e2e_count >= NODE_MAX_E2E) {
        return JNET_ERR_FULL;
    }
    copy = (uint8_t *)malloc(len != 0 ? len : 1u);
    if (copy == NULL) {
        return JNET_ERR_NOMEM;
    }
    if (len != 0) {
        memcpy(copy, data, len);
    }
    entry = &node->e2e[node->e2e_tail];
    entry->used = 1;
    entry->dst = *dst;
    entry->data = copy;
    entry->len = len;
    entry->expires = now + NODE_E2E_TTL_MS;
    node->e2e_tail = (node->e2e_tail + 1u) % NODE_MAX_E2E;
    ++node->e2e_count;
    return JNET_OK;
}

jnet_status jnet_node_send(jnet_node *node, const jnet_node_id *dst,
                           const uint8_t *data, size_t len)
{
    node_session *session;

    if (node == NULL || dst == NULL || (data == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    if (node->cfg.disable_sessions || node->cfg.disable_e2e) {
        return node_send_raw(node, dst, data, len);
    }
    if (data != NULL && len >= 4u && data[0] == NODE_FRAG_MAGIC0 &&
        data[1] == NODE_FRAG_MAGIC1 && data[2] == NODE_FRAG_MAGIC2 &&
        data[3] == NODE_FRAG_MAGIC3) {
        /* Session framing/control must not be wrapped in another session. */
        return node_send_raw(node, dst, data, len);
    }
    session = node_session_find(node, dst);
    if (session == NULL) {
        (void)jnet_node_session_open(node, dst);
    }
    return node_e2e_enqueue(node, dst, data, len, node_now(node));
}

jnet_status jnet_node_send_channel(jnet_node *node, const jnet_node_id *dst,
                                   jnet_channel channel, const uint8_t *data,
                                   size_t len)
{
    uint8_t *frame;
    jnet_status status;

    if (node == NULL || dst == NULL ||
        (data == NULL && len != 0) ||
        channel == JNET_CHANNEL_RAW ||
        len > JNET_SESSION_MAX_PAYLOAD - NODE_CHANNEL_HEADER) {
        return JNET_ERR_INVALID;
    }
    if (!jnet_node_has_route(node, dst) &&
        !jnet_node_session_is_established(node, dst)) {
        return JNET_ERR_NO_ROUTE;
    }
    if (node->cfg.send_filter != NULL &&
        !node->cfg.send_filter(node->cfg.ctx, dst, channel, data, len)) {
        return JNET_OK;
    }
    frame = (uint8_t *)malloc(NODE_CHANNEL_HEADER + len);
    if (frame == NULL) {
        return JNET_ERR_NOMEM;
    }
    frame[0] = NODE_CHANNEL_MAGIC0;
    frame[1] = NODE_CHANNEL_MAGIC1;
    frame[2] = NODE_CHANNEL_MAGIC2;
    frame[3] = NODE_CHANNEL_MAGIC3;
    frame[4] = (uint8_t)(channel >> 8);
    frame[5] = (uint8_t)channel;
    if (len != 0) {
        memcpy(frame + NODE_CHANNEL_HEADER, data, len);
    }
    status = jnet_node_send(node, dst, frame, NODE_CHANNEL_HEADER + len);
    free(frame);
    return status;
}

jnet_status jnet_node_send_candidate_ex(
    jnet_node *node, const jnet_node_id *dst, const char *ip, uint16_t port,
    jnet_node_candidate_kind kind, uint16_t priority)
{
    uint8_t payload[5u + 63u + 2u];
    size_t ip_len;

    if (node == NULL || dst == NULL || ip == NULL || port == 0) {
        return JNET_ERR_INVALID;
    }
    ip_len = strlen(ip);
    if (ip_len == 0 || ip_len > 63u) {
        return JNET_ERR_LIMIT;
    }
    payload[0] = 2u;
    payload[1] = (uint8_t)kind;
    node_put_u16(payload + 2u, priority);
    payload[4] = (uint8_t)ip_len;
    memcpy(payload + 5u, ip, ip_len);
    node_put_u16(payload + 5u + ip_len, port);
    return jnet_node_send_channel(node, dst, JNET_NODE_CHANNEL_CANDIDATE,
                                  payload, 5u + ip_len + 2u);
}

jnet_status jnet_node_send_candidate(jnet_node *node,
                                     const jnet_node_id *dst, const char *ip,
                                     uint16_t port)
{
    uint8_t payload[2u + 63u + 2u];
    size_t ip_len;

    if (node == NULL || dst == NULL || ip == NULL || port == 0) {
        return JNET_ERR_INVALID;
    }
    ip_len = strlen(ip);
    if (ip_len == 0 || ip_len > 63u) {
        return JNET_ERR_LIMIT;
    }
    payload[0] = 1u;
    payload[1] = (uint8_t)ip_len;
    memcpy(payload + 2u, ip, ip_len);
    node_put_u16(payload + 2u + ip_len, port);
    return jnet_node_send_channel(node, dst, JNET_NODE_CHANNEL_CANDIDATE,
                                  payload, 2u + ip_len + 2u);
}

jnet_status jnet_node_channel_input(jnet_node *node, const jnet_node_id *src,
                                    jnet_channel channel,
                                    const uint8_t *data, size_t len)
{
    if (node == NULL || src == NULL || (data == NULL && len != 0) ||
        channel == JNET_CHANNEL_RAW) {
        return JNET_ERR_INVALID;
    }
    (void)node_channel_payload(node, src, channel, data, len);
    return JNET_OK;
}

static uint32_t node_stream_rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static void node_stream_wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void node_stream_destroy(jnet_node_stream *stream)
{
    size_t i;

    if (stream == NULL) {
        return;
    }
    for (i = 0; i < NODE_STREAM_MAX_OOO; ++i) {
        free(stream->ooo[i].data);
    }
    if (stream->node != NULL) {
        for (i = 0; i < JNET_NODE_MAX_STREAMS; ++i) {
            if (stream->node->streams[i] == stream) {
                stream->node->streams[i] = NULL;
            }
        }
    }
    free(stream);
}

static jnet_node_stream *node_stream_find(const jnet_node *node,
                                          const jnet_node_id *peer,
                                          uint32_t id)
{
    size_t i;

    for (i = 0; i < JNET_NODE_MAX_STREAMS; ++i) {
        jnet_node_stream *s = node->streams[i];

        if (s != NULL && s->id == id && jnet_node_id_equal(&s->peer, peer)) {
            return s;
        }
    }
    return NULL;
}

static jnet_node_stream *node_stream_alloc(jnet_node *node,
                                           const jnet_node_id *peer,
                                           uint32_t id,
                                           jnet_node_stream_state state)
{
    size_t i;

    for (i = 0; i < node->cfg.max_streams; ++i) {
        jnet_node_stream *s;

        if (node->streams[i] != NULL) {
            continue;
        }
        s = (jnet_node_stream *)calloc(1, sizeof(*s));
        if (s == NULL) {
            return NULL;
        }
        s->node = node;
        s->peer = *peer;
        s->id = id;
        s->state = state;
        s->last_tx_ms = node->now_ms;
        s->last_rx_ms = node->now_ms;
        s->rwnd = NODE_STREAM_RX_BYTES;
        s->cwnd = NODE_STREAM_INIT_CWND;
        s->ssthresh = NODE_STREAM_MAX_CWND;
        s->rto_ms = NODE_STREAM_INIT_RTO_MS;
        s->pacing_last_ms = node->now_ms;
        node->streams[i] = s;
        return s;
    }
    return NULL;
}

static void node_stream_notify(jnet_node_stream *stream)
{
    jnet_node *node = stream->node;

    if (node != NULL && node->cfg.on_stream_state != NULL) {
        node->cfg.on_stream_state(node->cfg.ctx, stream, stream->state);
    }
}

static jnet_status node_stream_send_raw(jnet_node_stream *stream,
                                        uint8_t type, uint32_t seq,
                                        uint32_t ack, const uint8_t *data,
                                        size_t len)
{
    uint8_t frame[NODE_STREAM_FRAME_HEADER + JNET_NODE_STREAM_SEGMENT];

    if (len > JNET_NODE_STREAM_SEGMENT) {
        return JNET_ERR_LIMIT;
    }
    frame[0] = NODE_STREAM_MAGIC0;
    frame[1] = NODE_STREAM_MAGIC1;
    frame[2] = NODE_STREAM_MAGIC2;
    frame[3] = NODE_STREAM_MAGIC3;
    frame[4] = type;
    frame[5] = 0;
    node_stream_wr32(frame + 6, stream->id);
    node_stream_wr32(frame + 10, seq);
    node_stream_wr32(frame + 14, ack);
    frame[18] = (uint8_t)(len >> 8);
    frame[19] = (uint8_t)len;
    if (len != 0) {
        memcpy(frame + NODE_STREAM_FRAME_HEADER, data, len);
    }
    return jnet_node_send_channel(stream->node, &stream->peer,
                                  JNET_NODE_CHANNEL_STREAM, frame,
                                  NODE_STREAM_FRAME_HEADER + len);
}

static node_stream_txseg *node_stream_seg_at(jnet_node_stream *stream,
                                              size_t off)
{
    size_t i;

    for (i = 0; i < NODE_STREAM_MAX_SEGMENTS; ++i) {
        if (stream->txsegs[i].used && stream->txsegs[i].off == off) {
            return &stream->txsegs[i];
        }
    }
    return NULL;
}

static int node_stream_send_segment(jnet_node_stream *stream, size_t off,
                                    int retransmit, jnet_time_ms now)
{
    size_t len;
    node_stream_txseg *seg;

    if (off >= stream->tx_len) {
        return 0;
    }
    len = stream->tx_len - off;
    if (len > JNET_NODE_STREAM_SEGMENT) {
        len = JNET_NODE_STREAM_SEGMENT;
    }
    seg = node_stream_seg_at(stream, off);
    if (seg == NULL) {
        size_t i;

        for (i = 0; i < NODE_STREAM_MAX_SEGMENTS; ++i) {
            if (!stream->txsegs[i].used) {
                seg = &stream->txsegs[i];
                memset(seg, 0, sizeof(*seg));
                seg->used = 1;
                seg->off = off;
                seg->len = (uint16_t)len;
                break;
            }
        }
        if (seg == NULL) {
            return 0;
        }
    }
    if (node_stream_send_raw(stream, NODE_STREAM_DATA,
                             stream->tx_base_seq + (uint32_t)off,
                             stream->rx_seq, stream->tx + off, len) !=
        JNET_OK) {
        return 0;
    }
    seg->sent_ms = now;
    if (retransmit) {
        seg->retransmitted = 1;
        ++stream->retransmits;
    } else {
        stream->bytes_sent += len;
    }
    return 1;
}

static size_t node_stream_rwnd(const jnet_node_stream *stream)
{
    if (stream->rx_len + stream->ooo_bytes >= NODE_STREAM_RX_BYTES) {
        return 0;
    }
    return NODE_STREAM_RX_BYTES - stream->rx_len - stream->ooo_bytes;
}

static void node_stream_build_sack(const jnet_node_stream *stream,
                                   uint8_t *payload, size_t *payload_len)
{
    const node_stream_ooo *sorted[NODE_STREAM_MAX_OOO];
    size_t count = 0;
    size_t i;
    size_t j;
    size_t blocks = 0;
    uint32_t start = 0;
    uint32_t end = 0;

    for (i = 0; i < NODE_STREAM_MAX_OOO; ++i) {
        const node_stream_ooo *seg = &stream->ooo[i];

        if (!seg->used || seg->seq <= stream->rx_seq) {
            continue;
        }
        j = count;
        while (j > 0 && sorted[j - 1]->seq > seg->seq) {
            sorted[j] = sorted[j - 1];
            --j;
        }
        sorted[j] = seg;
        ++count;
    }
    for (i = 0; i < count && blocks < NODE_STREAM_MAX_SACK; ++i) {
        uint32_t seg_start = sorted[i]->seq;
        uint32_t seg_end = seg_start + sorted[i]->len;

        if (blocks == 0 || seg_start > end) {
            if (blocks != 0) {
                node_stream_wr32(payload + 5u + (blocks - 1u) * 8u,
                                 start - stream->rx_seq);
                node_stream_wr32(payload + 9u + (blocks - 1u) * 8u,
                                 end - start);
            }
            start = seg_start;
            end = seg_end;
            ++blocks;
        } else if (seg_end > end) {
            end = seg_end;
        }
    }
    if (blocks != 0) {
        node_stream_wr32(payload + 5u + (blocks - 1u) * 8u,
                         start - stream->rx_seq);
        node_stream_wr32(payload + 9u + (blocks - 1u) * 8u, end - start);
    }
    payload[4] = (uint8_t)blocks;
    *payload_len = 5u + blocks * 8u;
}

static void node_stream_send_ack(jnet_node_stream *stream)
{
    uint8_t payload[5u + NODE_STREAM_MAX_SACK * 8u];
    size_t payload_len = 0;

    node_stream_wr32(payload, (uint32_t)node_stream_rwnd(stream));
    node_stream_build_sack(stream, payload, &payload_len);
    (void)node_stream_send_raw(stream, NODE_STREAM_ACK, 0, stream->rx_seq,
                               payload, payload_len);
}

static void node_stream_update_rtt(jnet_node_stream *stream, uint32_t sample)
{
    uint32_t delta;
    uint32_t rto;

    if (sample == 0) {
        sample = 1;
    }
    if (stream->min_rtt_ms == 0 || sample < stream->min_rtt_ms) {
        stream->min_rtt_ms = sample;
    }
    if (stream->srtt_ms == 0) {
        stream->srtt_ms = sample;
        stream->rttvar_ms = sample / 2u;
    } else {
        delta = stream->srtt_ms > sample ? stream->srtt_ms - sample
                                         : sample - stream->srtt_ms;
        stream->rttvar_ms = (3u * stream->rttvar_ms + delta) / 4u;
        stream->srtt_ms = (7u * stream->srtt_ms + sample) / 8u;
    }
    rto = stream->srtt_ms + 4u * stream->rttvar_ms;
    if (rto < NODE_STREAM_MIN_RTO_MS) {
        rto = NODE_STREAM_MIN_RTO_MS;
    }
    if (rto > NODE_STREAM_MAX_RTO_MS) {
        rto = NODE_STREAM_MAX_RTO_MS;
    }
    stream->rto_ms = rto;
}

static node_stream_txseg *node_stream_first_missing(jnet_node_stream *stream)
{
    node_stream_txseg *found = NULL;
    size_t i;

    for (i = 0; i < NODE_STREAM_MAX_SEGMENTS; ++i) {
        node_stream_txseg *seg = &stream->txsegs[i];

        if (seg->used && !seg->sacked &&
            (found == NULL || seg->off < found->off)) {
            found = seg;
        }
    }
    return found;
}

static void node_stream_fast_retransmit(jnet_node_stream *stream,
                                        jnet_time_ms now)
{
    node_stream_txseg *seg = node_stream_first_missing(stream);

    stream->ssthresh = stream->cwnd / 2u;
    if (stream->ssthresh < NODE_STREAM_MIN_CWND) {
        stream->ssthresh = NODE_STREAM_MIN_CWND;
    }
    stream->cwnd = stream->ssthresh;
    if (seg != NULL) {
        (void)node_stream_send_segment(stream, seg->off, 1, now);
    }
}

static void node_stream_check_rto(jnet_node_stream *stream, jnet_time_ms now)
{
    node_stream_txseg *seg = node_stream_first_missing(stream);
    size_t i;

    /*
     * If every outstanding segment was SACKed but the cumulative ACK was
     * lost, retransmit the oldest segment to elicit a fresh ACK.
     */
    if (seg == NULL && stream->tx_sent_len != 0) {
        for (i = 0; i < NODE_STREAM_MAX_SEGMENTS; ++i) {
            node_stream_txseg *candidate = &stream->txsegs[i];

            if (candidate->used &&
                (seg == NULL || candidate->off < seg->off)) {
                seg = candidate;
            }
        }
    }
    if (seg == NULL || now - seg->sent_ms < stream->rto_ms) {
        return;
    }
    stream->ssthresh = stream->cwnd / 2u;
    if (stream->ssthresh < NODE_STREAM_MIN_CWND) {
        stream->ssthresh = NODE_STREAM_MIN_CWND;
    }
    stream->cwnd = NODE_STREAM_MIN_CWND;
    stream->dup_acks = 0;
    (void)node_stream_send_segment(stream, seg->off, 1, now);
}

static void node_stream_pace(jnet_node_stream *stream, jnet_time_ms now)
{
    uint64_t elapsed;
    uint64_t rate;
    uint64_t credit;

    if (now <= stream->pacing_last_ms) {
        return;
    }
    elapsed = (uint64_t)(now - stream->pacing_last_ms);
    rate = (uint64_t)stream->cwnd * 1000u /
           (stream->srtt_ms != 0 ? stream->srtt_ms : 20u);
    credit = stream->pacing_credit + elapsed * rate / 1000u;
    stream->pacing_credit = credit > stream->cwnd ? stream->cwnd : credit;
    stream->pacing_last_ms = now;
}

static void node_stream_pump(jnet_node_stream *stream, jnet_time_ms now)
{
    if (stream->state == JNET_NODE_STREAM_SYN_SENT) {
        if (now - stream->last_tx_ms >= NODE_STREAM_OPEN_RETRY_MS) {
            (void)node_stream_send_raw(stream, NODE_STREAM_OPEN, 0, 0, NULL, 0);
            stream->last_tx_ms = now;
        }
        return;
    }
    if (stream->state != JNET_NODE_STREAM_OPEN &&
        stream->state != JNET_NODE_STREAM_CLOSING) {
        return;
    }
    if (stream->needs_open_ack &&
        now - stream->last_open_ack_ms >= NODE_STREAM_OPEN_RETRY_MS / 2u) {
        (void)node_stream_send_raw(stream, NODE_STREAM_OPEN_ACK, 0, 0, NULL, 0);
        stream->last_open_ack_ms = now;
    }
    node_stream_pace(stream, now);
    node_stream_check_rto(stream, now);
    while (stream->tx_sent_len < stream->tx_len &&
           stream->tx_sent_len < stream->cwnd &&
           stream->tx_sent_len < stream->rwnd) {
        size_t off = stream->tx_sent_len;
        size_t len = stream->tx_len - off;

        if (len > JNET_NODE_STREAM_SEGMENT) {
            len = JNET_NODE_STREAM_SEGMENT;
        }
        if ((uint64_t)len > stream->pacing_credit) {
            break;
        }
        if (!node_stream_send_segment(stream, off, 0, now)) {
            break;
        }
        stream->pacing_credit -= len;
        stream->tx_sent_len += len;
        stream->last_tx_ms = now;
    }
    if (stream->tx_sent_len != 0) {
        return;
    }
    if (stream->state == JNET_NODE_STREAM_CLOSING) {
        if (!stream->fin_sent) {
            (void)node_stream_send_raw(stream, NODE_STREAM_FIN, 0,
                                       stream->rx_seq, NULL, 0);
            stream->fin_sent = 1;
            stream->last_tx_ms = now;
        } else if (now - stream->last_tx_ms >= NODE_STREAM_RETRY_MS) {
            (void)node_stream_send_raw(stream, NODE_STREAM_FIN, 0,
                                       stream->rx_seq, NULL, 0);
            stream->last_tx_ms = now;
        }
    }
}

static void node_stream_drain_ooo(jnet_node_stream *stream)
{
    int progress;

    do {
        size_t i;

        progress = 0;
        for (i = 0; i < NODE_STREAM_MAX_OOO; ++i) {
            node_stream_ooo *seg = &stream->ooo[i];

            if (!seg->used) {
                continue;
            }
            if (seg->seq < stream->rx_seq) {
                stream->ooo_bytes -= seg->len;
                free(seg->data);
                memset(seg, 0, sizeof(*seg));
                progress = 1;
                continue;
            }
            if (seg->seq != stream->rx_seq) {
                continue;
            }
            if (stream->rx_len + seg->len > sizeof(stream->rx)) {
                break;
            }
            memcpy(stream->rx + stream->rx_len, seg->data, seg->len);
            stream->rx_len += seg->len;
            stream->rx_seq += seg->len;
            stream->ooo_bytes -= seg->len;
            free(seg->data);
            memset(seg, 0, sizeof(*seg));
            progress = 1;
        }
    } while (progress);
}

static void node_stream_store_ooo(jnet_node_stream *stream, uint32_t seq,
                                  const uint8_t *data, size_t len)
{
    size_t free_slot = NODE_STREAM_MAX_OOO;
    size_t i;

    if (len == 0 || seq <= stream->rx_seq ||
        seq - stream->rx_seq >= NODE_STREAM_RX_BYTES ||
        stream->ooo_bytes + len > NODE_STREAM_RX_BYTES) {
        return;
    }
    for (i = 0; i < NODE_STREAM_MAX_OOO; ++i) {
        node_stream_ooo *seg = &stream->ooo[i];

        if (!seg->used) {
            if (free_slot == NODE_STREAM_MAX_OOO) {
                free_slot = i;
            }
            continue;
        }
        if (seq >= seg->seq && seq + len <= seg->seq + seg->len) {
            return;
        }
        if (seq <= seg->seq && seq + len >= seg->seq + seg->len) {
            return;
        }
    }
    if (free_slot == NODE_STREAM_MAX_OOO) {
        return;
    }
    stream->ooo[free_slot].data = (uint8_t *)malloc(len);
    if (stream->ooo[free_slot].data == NULL) {
        return;
    }
    memcpy(stream->ooo[free_slot].data, data, len);
    stream->ooo[free_slot].used = 1;
    stream->ooo[free_slot].seq = seq;
    stream->ooo[free_slot].len = (uint16_t)len;
    stream->ooo_bytes += len;
}

static void node_stream_handle_ack(jnet_node_stream *stream, uint32_t ack_seq,
                                   const uint8_t *payload, size_t payload_len,
                                   jnet_time_ms now)
{
    size_t consumed = 0;
    size_t rwnd = NODE_STREAM_RX_BYTES;
    size_t sack_count = 0;
    size_t i;

    if (payload_len >= 5u) {
        rwnd = node_stream_rd32(payload);
        sack_count = payload[4];
        if (payload_len < 5u + sack_count * 8u) {
            sack_count = 0;
        }
    }
    stream->rwnd = rwnd;
    if (ack_seq < stream->tx_base_seq) {
        return;
    }
    if (ack_seq > stream->tx_base_seq + stream->tx_sent_len) {
        ack_seq = stream->tx_base_seq + (uint32_t)stream->tx_sent_len;
    }
    if (ack_seq > stream->tx_base_seq) {
        consumed = (size_t)(ack_seq - stream->tx_base_seq);
        for (i = 0; i < NODE_STREAM_MAX_SEGMENTS; ++i) {
            node_stream_txseg *seg = &stream->txsegs[i];

            if (!seg->used) {
                continue;
            }
            if (seg->off + seg->len <= consumed) {
                if (!seg->retransmitted) {
                    uint32_t sample = now >= seg->sent_ms
                                          ? (uint32_t)(now - seg->sent_ms)
                                          : 0;
                    node_stream_update_rtt(stream, sample);
                }
                seg->used = 0;
            } else {
                seg->off -= consumed;
            }
        }
        memmove(stream->tx, stream->tx + consumed, stream->tx_len - consumed);
        stream->tx_len -= consumed;
        stream->tx_sent_len -= consumed;
        stream->tx_base_seq = ack_seq;
        stream->bytes_acked += consumed;
        if (stream->cwnd < stream->ssthresh) {
            stream->cwnd += consumed;
        } else {
            stream->cwnd += JNET_NODE_STREAM_SEGMENT * consumed / stream->cwnd;
        }
        if (stream->cwnd > NODE_STREAM_MAX_CWND) {
            stream->cwnd = NODE_STREAM_MAX_CWND;
        }
        stream->dup_acks = 0;
        stream->last_ack_seq = ack_seq;
    } else if (ack_seq == stream->last_ack_seq) {
        ++stream->dup_acks;
    } else {
        stream->last_ack_seq = ack_seq;
        stream->dup_acks = 0;
    }
    for (i = 0; i < sack_count && i < NODE_STREAM_MAX_SACK; ++i) {
        uint32_t start = node_stream_rd32(payload + 5u + i * 8u);
        uint32_t len = node_stream_rd32(payload + 9u + i * 8u);
        size_t j;

        if (len == 0 || start > NODE_STREAM_TX_BYTES ||
            len > NODE_STREAM_TX_BYTES - start) {
            continue;
        }
        for (j = 0; j < NODE_STREAM_MAX_SEGMENTS; ++j) {
            node_stream_txseg *seg = &stream->txsegs[j];

            if (seg->used && seg->off >= start &&
                seg->off + seg->len <= (size_t)start + len) {
                if (!seg->sacked) {
                    seg->sacked = 1;
                    ++stream->sacked_segments;
                }
            }
        }
    }
    if (consumed == 0 && stream->dup_acks == 3) {
        node_stream_fast_retransmit(stream, now);
    }
    node_stream_pump(stream, now);
}

static void node_stream_tick(jnet_node *node, jnet_time_ms now)
{
    size_t i;

    for (i = 0; i < JNET_NODE_MAX_STREAMS; ++i) {
        if (node->streams[i] != NULL) {
            jnet_node_stream *stream = node->streams[i];

            if ((stream->state == JNET_NODE_STREAM_OPEN ||
                 stream->state == JNET_NODE_STREAM_CLOSING) &&
                node->cfg.stream_idle_ms != 0 &&
                now - stream->last_rx_ms > node->cfg.stream_idle_ms) {
                stream->state = JNET_NODE_STREAM_RESET;
                stream->remote_closed = 1;
                node_stream_notify(stream);
            } else {
                node_stream_pump(stream, now);
            }
        }
    }
}

static int node_stream_input(jnet_node *node, const jnet_node_id *peer,
                             const uint8_t *data, size_t len)
{
    uint8_t type;
    uint32_t id;
    uint32_t seq;
    uint32_t ack;
    size_t plen;
    jnet_node_stream *stream;

    if (peer == NULL || data == NULL || len < NODE_STREAM_FRAME_HEADER ||
        data[0] != NODE_STREAM_MAGIC0 || data[1] != NODE_STREAM_MAGIC1 ||
        data[2] != NODE_STREAM_MAGIC2 || data[3] != NODE_STREAM_MAGIC3) {
        return 1;
    }
    type = data[4];
    id = node_stream_rd32(data + 6);
    seq = node_stream_rd32(data + 10);
    ack = node_stream_rd32(data + 14);
    plen = ((size_t)data[18] << 8) | data[19];
    if (plen != len - NODE_STREAM_FRAME_HEADER ||
        plen > JNET_NODE_STREAM_SEGMENT) {
        return 1;
    }
    stream = node_stream_find(node, peer, id);
    if (stream == NULL) {
        if (type == NODE_STREAM_OPEN) {
            stream = node_stream_alloc(node, peer, id,
                                       JNET_NODE_STREAM_OPENING);
            if (stream == NULL) {
                return 1;
            }
            if (node->cfg.on_stream_open == NULL) {
                (void)node_stream_send_raw(stream, NODE_STREAM_RST, 0, 0,
                                           NULL, 0);
                node_stream_destroy(stream);
                return 1;
            }
            node->cfg.on_stream_open(node->cfg.ctx, peer, stream);
            return 1;
        }
        return 1;
    }
    stream->last_rx_ms = node->now_ms;
    switch (type) {
    case NODE_STREAM_OPEN:
        if (stream->state == JNET_NODE_STREAM_OPENING ||
            stream->state == JNET_NODE_STREAM_OPEN) {
            (void)node_stream_send_raw(stream, NODE_STREAM_OPEN_ACK, 0, 0,
                                       NULL, 0);
            stream->last_open_ack_ms = node->now_ms;
        }
        break;
    case NODE_STREAM_OPEN_ACK:
        if (stream->state == JNET_NODE_STREAM_SYN_SENT) {
            stream->state = JNET_NODE_STREAM_OPEN;
            stream->needs_open_ack = 0;
            node_stream_notify(stream);
        }
        break;
    case NODE_STREAM_DATA:
        if (stream->state != JNET_NODE_STREAM_OPEN &&
            stream->state != JNET_NODE_STREAM_CLOSING) {
            (void)node_stream_send_raw(stream, NODE_STREAM_RST, 0, 0, NULL, 0);
            break;
        }
        stream->needs_open_ack = 0;
        if (seq == stream->rx_seq) {
            if (stream->rx_len + plen <= sizeof(stream->rx)) {
                if (plen != 0) {
                    memcpy(stream->rx + stream->rx_len,
                           data + NODE_STREAM_FRAME_HEADER, plen);
                    stream->rx_len += plen;
                }
                stream->rx_seq += (uint32_t)plen;
                node_stream_drain_ooo(stream);
            }
        } else if (seq > stream->rx_seq) {
            node_stream_store_ooo(stream, seq,
                                  data + NODE_STREAM_FRAME_HEADER, plen);
        }
        node_stream_send_ack(stream);
        break;
    case NODE_STREAM_ACK:
        node_stream_handle_ack(stream, ack,
                               data + NODE_STREAM_FRAME_HEADER, plen,
                               node->now_ms);
        break;
    case NODE_STREAM_FIN:
        stream->remote_closed = 1;
        stream->state = JNET_NODE_STREAM_CLOSED;
        (void)node_stream_send_raw(stream, NODE_STREAM_FIN_ACK, 0,
                                   stream->rx_seq, NULL, 0);
        node_stream_notify(stream);
        break;
    case NODE_STREAM_FIN_ACK:
        stream->state = JNET_NODE_STREAM_CLOSED;
        stream->remote_closed = 1;
        node_stream_notify(stream);
        break;
    case NODE_STREAM_RST:
        stream->state = JNET_NODE_STREAM_RESET;
        stream->remote_closed = 1;
        node_stream_notify(stream);
        break;
    default:
        break;
    }
    (void)ack;
    return 1;
}

jnet_status jnet_node_stream_open(jnet_node *node, const jnet_node_id *dst,
                                  jnet_node_stream **out)
{
    jnet_node_stream *stream;
    uint32_t id;

    if (node == NULL || dst == NULL || out == NULL) {
        return JNET_ERR_INVALID;
    }
    id = ++node->next_stream_id;
    if (id == 0) {
        id = ++node->next_stream_id;
    }
    stream = node_stream_alloc(node, dst, id, JNET_NODE_STREAM_SYN_SENT);
    if (stream == NULL) {
        return JNET_ERR_FULL;
    }
    (void)node_stream_send_raw(stream, NODE_STREAM_OPEN, 0, 0, NULL, 0);
    stream->last_tx_ms = node->now_ms;
    *out = stream;
    return JNET_OK;
}

jnet_status jnet_node_stream_accept(jnet_node_stream *stream)
{
    if (stream == NULL || stream->state != JNET_NODE_STREAM_OPENING) {
        return JNET_ERR_INVALID;
    }
    stream->accepted = 1;
    stream->state = JNET_NODE_STREAM_OPEN;
    stream->needs_open_ack = 1;
    (void)node_stream_send_raw(stream, NODE_STREAM_OPEN_ACK, 0, 0, NULL, 0);
    stream->last_open_ack_ms = stream->node->now_ms;
    node_stream_notify(stream);
    return JNET_OK;
}

jnet_status jnet_node_stream_reject(jnet_node_stream *stream)
{
    if (stream == NULL || stream->state != JNET_NODE_STREAM_OPENING) {
        return JNET_ERR_INVALID;
    }
    (void)node_stream_send_raw(stream, NODE_STREAM_RST, 0, 0, NULL, 0);
    stream->state = JNET_NODE_STREAM_RESET;
    node_stream_notify(stream);
    return JNET_OK;
}

jnet_status jnet_node_stream_send(jnet_node_stream *stream,
                                  const uint8_t *data, size_t len,
                                  size_t *sent)
{
    size_t space;

    if (sent != NULL) {
        *sent = 0;
    }
    if (stream == NULL || data == NULL || len == 0) {
        return JNET_ERR_INVALID;
    }
    if (stream->state != JNET_NODE_STREAM_OPEN) {
        return JNET_ERR_AGAIN;
    }
    space = sizeof(stream->tx) - stream->tx_len;
    if (space == 0) {
        return JNET_ERR_AGAIN;
    }
    if (len > space) {
        len = space;
    }
    memcpy(stream->tx + stream->tx_len, data, len);
    stream->tx_len += len;
    if (sent != NULL) {
        *sent = len;
    }
    node_stream_pump(stream, stream->node->now_ms);
    return JNET_OK;
}

jnet_status jnet_node_stream_recv(jnet_node_stream *stream, uint8_t *data,
                                  size_t cap, size_t *got)
{
    size_t n;

    if (got != NULL) {
        *got = 0;
    }
    if (stream == NULL || data == NULL || cap == 0) {
        return JNET_ERR_INVALID;
    }
    if (stream->rx_len == 0) {
        return (stream->state == JNET_NODE_STREAM_CLOSED ||
                stream->state == JNET_NODE_STREAM_RESET)
                   ? JNET_ERR_NOT_FOUND
                   : JNET_ERR_AGAIN;
    }
    n = stream->rx_len < cap ? stream->rx_len : cap;
    memcpy(data, stream->rx, n);
    memmove(stream->rx, stream->rx + n, stream->rx_len - n);
    stream->rx_len -= n;
    node_stream_drain_ooo(stream);
    if (stream->state == JNET_NODE_STREAM_OPEN ||
        stream->state == JNET_NODE_STREAM_CLOSING) {
        node_stream_send_ack(stream);
    }
    if (got != NULL) {
        *got = n;
    }
    return JNET_OK;
}

jnet_status jnet_node_stream_close(jnet_node_stream *stream)
{
    if (stream == NULL) {
        return JNET_ERR_INVALID;
    }
    if (stream->state == JNET_NODE_STREAM_SYN_SENT ||
        stream->state == JNET_NODE_STREAM_OPENING) {
        (void)node_stream_send_raw(stream, NODE_STREAM_RST, 0, 0, NULL, 0);
        stream->state = JNET_NODE_STREAM_RESET;
        node_stream_notify(stream);
        return JNET_OK;
    }
    if (stream->state == JNET_NODE_STREAM_OPEN) {
        stream->state = JNET_NODE_STREAM_CLOSING;
        node_stream_pump(stream, stream->node->now_ms);
        return JNET_OK;
    }
    return JNET_ERR_INVALID;
}

void jnet_node_stream_free(jnet_node_stream *stream)
{
    node_stream_destroy(stream);
}

jnet_node_stream_state jnet_node_stream_get_state(
    const jnet_node_stream *stream)
{
    return stream != NULL ? stream->state : JNET_NODE_STREAM_CLOSED;
}

const jnet_node_id *jnet_node_stream_peer(const jnet_node_stream *stream)
{
    return stream != NULL ? &stream->peer : NULL;
}

size_t jnet_node_stream_list(const jnet_node *node,
                             jnet_node_stream_info *out, size_t max)
{
    size_t total = 0;
    size_t i;

    if (node == NULL) {
        return 0;
    }
    for (i = 0; i < node->cfg.max_streams && i < JNET_NODE_MAX_STREAMS; ++i) {
        const jnet_node_stream *stream = node->streams[i];

        if (stream == NULL) {
            continue;
        }
        if (out != NULL && total < max) {
            jnet_node_stream_info *info = &out[total];

            memset(info, 0, sizeof(*info));
            info->peer = stream->peer;
            info->id = stream->id;
            info->state = stream->state;
            info->stats = jnet_node_stream_get_stats(stream);
        }
        ++total;
    }
    return total;
}

jnet_node_stream_stats jnet_node_stream_get_stats(
    const jnet_node_stream *stream)
{
    jnet_node_stream_stats stats;
    size_t i;

    memset(&stats, 0, sizeof(stats));
    if (stream == NULL) {
        return stats;
    }
    stats.cwnd = stream->cwnd;
    stats.ssthresh = stream->ssthresh;
    stats.rwnd = stream->rwnd;
    stats.srtt_ms = stream->srtt_ms;
    stats.rttvar_ms = stream->rttvar_ms;
    stats.rto_ms = stream->rto_ms;
    stats.bytes_sent = stream->bytes_sent;
    stats.bytes_acked = stream->bytes_acked;
    stats.retransmits = stream->retransmits;
    stats.sacked_segments = stream->sacked_segments;
    stats.duplicate_acks = stream->dup_acks;
    for (i = 0; i < NODE_STREAM_MAX_OOO; ++i) {
        if (stream->ooo[i].used) {
            ++stats.out_of_order_segments;
        }
    }
    return stats;
}


jnet_status jnet_node_send_channel_delayed(jnet_node *node,
                                           const jnet_node_id *dst,
                                           jnet_channel channel,
                                           const uint8_t *data, size_t len,
                                           jnet_time_ms delay_ms)
{
    size_t i;
    node_delayed *slot = NULL;
    uint8_t *copy;

    if (node == NULL || dst == NULL || (data == NULL && len != 0) ||
        channel == JNET_CHANNEL_RAW || channel == JNET_NODE_CHANNEL_COVER ||
        len > JNET_NODE_DELAY_MAX) {
        return JNET_ERR_INVALID;
    }
    if (delay_ms == 0) {
        return jnet_node_send_channel(node, dst, channel, data, len);
    }
    for (i = 0; i < JNET_NODE_MAX_DELAYED; ++i) {
        if (!node->delayed[i].used) {
            slot = &node->delayed[i];
            break;
        }
    }
    if (slot == NULL) {
        return JNET_ERR_FULL;
    }
    copy = (uint8_t *)malloc(len != 0 ? len : 1u);
    if (copy == NULL) {
        return JNET_ERR_NOMEM;
    }
    if (len != 0) {
        memcpy(copy, data, len);
    }
    slot->used = 1;
    slot->dst = *dst;
    slot->channel = channel;
    slot->data = copy;
    slot->len = len;
    slot->due_ms = node_now(node) + delay_ms;
    return JNET_OK;
}

static node_delivery *node_delivery_find(jnet_node *node, uint64_t id)
{
    size_t i;

    for (i = 0; i < NODE_MAX_DELIVERY; ++i) {
        if (node->deliveries[i].used && node->deliveries[i].id == id) {
            return &node->deliveries[i];
        }
    }
    return NULL;
}

static void node_delivery_clear(node_delivery *d)
{
    memset(d, 0, sizeof(*d));
}

static void node_queue_receipt(jnet_node *node, const jnet_node_id *origin,
                               uint64_t id)
{
    size_t i;

    for (i = 0; i < NODE_MAX_DELIVERY; ++i) {
        if (!node->receipts[i].used) {
            node->receipts[i].used = 1;
            node->receipts[i].origin = *origin;
            node->receipts[i].id = id;
            return;
        }
    }
}

static int node_track_input(jnet_node *node, const jnet_node_id *peer,
                            const uint8_t *data, size_t len)
{
    (void)peer;
    if (data == NULL || len < 12u) {
        return 1;
    }
    if (data[0] == NODE_RECEIPT_MAGIC0 && data[1] == NODE_RECEIPT_MAGIC1 &&
        data[2] == NODE_RECEIPT_MAGIC2 && data[3] == NODE_RECEIPT_MAGIC3) {
        uint64_t id = node_read_u64(data + 4);
        node_delivery *d = node_delivery_find(node, id);

        if (d != NULL) {
            jnet_node_delivery_cb cb = d->cb;
            void *ctx = d->ctx;
            jnet_node_id dst = d->dst;

            node_delivery_clear(d);
            if (cb != NULL) {
                cb(ctx, &dst, id, JNET_OK);
            }
        }
        return 1;
    }
    if (data[0] == NODE_TRACK_MAGIC0 && data[1] == NODE_TRACK_MAGIC1 &&
        data[2] == NODE_TRACK_MAGIC2 && data[3] == NODE_TRACK_MAGIC3) {
        jnet_node_id origin;
        jnet_channel channel;
        uint64_t id;
        size_t pos = 4;
        size_t plen;

        if (len < 4u + JNET_NODE_ID_SIZE + 8u + 2u) {
            return 1;
        }
        memcpy(origin.bytes, data + pos, JNET_NODE_ID_SIZE);
        pos += JNET_NODE_ID_SIZE;
        id = node_read_u64(data + pos);
        pos += 8;
        channel = (jnet_channel)(((uint16_t)data[pos] << 8) | data[pos + 1]);
        pos += 2;
        plen = len - pos;
        if (plen > JNET_NODE_TRACKED_MAX) {
            return 1;
        }
        if (node->cfg.on_channel_message != NULL) {
            node->cfg.on_channel_message(node->cfg.ctx, &origin, channel,
                                         data + pos, plen);
        }
        node_queue_receipt(node, &origin, id);
        return 1;
    }
    return 1;
}

static void node_receipt_tick(jnet_node *node)
{
    size_t i;

    for (i = 0; i < NODE_MAX_DELIVERY; ++i) {
        node_receipt *r = &node->receipts[i];
        uint8_t receipt[12];
        jnet_status status;

        if (!r->used) {
            continue;
        }
        receipt[0] = NODE_RECEIPT_MAGIC0;
        receipt[1] = NODE_RECEIPT_MAGIC1;
        receipt[2] = NODE_RECEIPT_MAGIC2;
        receipt[3] = NODE_RECEIPT_MAGIC3;
        node_write_u64(receipt + 4, r->id);
        status = jnet_node_send_channel(node, &r->origin,
                                        JNET_NODE_CHANNEL_RECEIPT, receipt,
                                        sizeof(receipt));
        if (status == JNET_ERR_AGAIN || status == JNET_ERR_FULL) {
            continue;
        }
        memset(r, 0, sizeof(*r));
    }
}

static void node_delivery_tick(jnet_node *node, jnet_time_ms now)
{
    size_t i;

    for (i = 0; i < NODE_MAX_DELIVERY; ++i) {
        node_delivery *d = &node->deliveries[i];

        if (!d->used || now < d->expires) {
            continue;
        }
        {
            jnet_node_delivery_cb cb = d->cb;
            void *ctx = d->ctx;
            jnet_node_id dst = d->dst;
            uint64_t id = d->id;

            node_delivery_clear(d);
            if (cb != NULL) {
                cb(ctx, &dst, id, JNET_ERR_TIMEOUT);
            }
        }
    }
}

jnet_status jnet_node_send_channel_tracked(
    jnet_node *node, const jnet_node_id *dst, jnet_channel channel,
    const uint8_t *data, size_t len, uint64_t *message_id,
    jnet_node_delivery_cb cb, void *cb_ctx)
{
    uint8_t *frame;
    size_t total;
    uint64_t id;
    node_delivery *slot = NULL;
    jnet_status status;

    if (message_id != NULL) {
        *message_id = 0;
    }
    if (node == NULL || dst == NULL || (data == NULL && len != 0) ||
        len > JNET_NODE_TRACKED_MAX || channel == JNET_CHANNEL_RAW ||
        channel == JNET_NODE_CHANNEL_COVER ||
        channel == JNET_NODE_CHANNEL_PATH ||
        channel == JNET_NODE_CHANNEL_RECEIPT ||
        channel == JNET_NODE_CHANNEL_STREAM) {
        return JNET_ERR_INVALID;
    }
    id = ++node->next_delivery_id;
    if (id == 0) {
        id = ++node->next_delivery_id;
    }
    if (cb != NULL) {
        size_t i;

        for (i = 0; i < NODE_MAX_DELIVERY; ++i) {
            if (!node->deliveries[i].used) {
                slot = &node->deliveries[i];
                break;
            }
        }
        if (slot == NULL) {
            return JNET_ERR_FULL;
        }
        slot->used = 1;
        slot->dst = *dst;
        slot->id = id;
        slot->expires = node_now(node) + NODE_DELIVERY_TIMEOUT_MS;
        slot->cb = cb;
        slot->ctx = cb_ctx;
    }
    total = 4u + JNET_NODE_ID_SIZE + 8u + 2u + len;
    frame = (uint8_t *)malloc(total);
    if (frame == NULL) {
        if (slot != NULL) {
            node_delivery_clear(slot);
        }
        return JNET_ERR_NOMEM;
    }
    frame[0] = NODE_TRACK_MAGIC0;
    frame[1] = NODE_TRACK_MAGIC1;
    frame[2] = NODE_TRACK_MAGIC2;
    frame[3] = NODE_TRACK_MAGIC3;
    memcpy(frame + 4, node->self.bytes, JNET_NODE_ID_SIZE);
    node_write_u64(frame + 4 + JNET_NODE_ID_SIZE, id);
    frame[4 + JNET_NODE_ID_SIZE + 8] = (uint8_t)(channel >> 8);
    frame[4 + JNET_NODE_ID_SIZE + 9] = (uint8_t)channel;
    if (len != 0) {
        memcpy(frame + 4 + JNET_NODE_ID_SIZE + 10, data, len);
    }
    status = jnet_node_send_channel(node, dst, JNET_NODE_CHANNEL_RECEIPT,
                                    frame, total);
    free(frame);
    if (status != JNET_OK && slot != NULL) {
        node_delivery_clear(slot);
    }
    if (message_id != NULL) {
        *message_id = id;
    }
    return status;
}

static jnet_time_ms node_path_delay(const jnet_node *node)
{
    uint32_t r = 0;
    jnet_time_ms max = node->cfg.path_delay_max_ms;

    if (max == 0) {
        return 0;
    }
    if (jnet_crypto_random((uint8_t *)&r, sizeof(r)) != JNET_OK) {
        return 0;
    }
    return (jnet_time_ms)(r % (uint32_t)(max + 1u));
}

static jnet_status node_path_send(jnet_node *node,
                                  const jnet_node_id *path, size_t path_len,
                                  const jnet_node_id *origin,
                                  uint64_t track_id, jnet_channel channel,
                                  const uint8_t *data, size_t len,
                                  int allow_delay)
{
    uint8_t frame[NODE_PATH_HEADER + JNET_NODE_MAX_PATH * JNET_NODE_ID_SIZE +
                  4u + JNET_NODE_PATH_MAX];
    size_t pos = 0;
    size_t i;

    if (path_len == 0 || path_len > JNET_NODE_MAX_PATH ||
        len > JNET_NODE_PATH_MAX || (data == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    frame[pos++] = NODE_PATH_MAGIC0;
    frame[pos++] = NODE_PATH_MAGIC1;
    frame[pos++] = NODE_PATH_MAGIC2;
    frame[pos++] = NODE_PATH_MAGIC3;
    frame[pos++] = 2u;
    memcpy(frame + pos, origin->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    node_write_u64(frame + pos, track_id);
    pos += 8;
    frame[pos++] = (uint8_t)path_len;
    for (i = 0; i < path_len; ++i) {
        memcpy(frame + pos, path[i].bytes, JNET_NODE_ID_SIZE);
        pos += JNET_NODE_ID_SIZE;
    }
    frame[pos++] = (uint8_t)(channel >> 8);
    frame[pos++] = (uint8_t)channel;
    frame[pos++] = (uint8_t)(len >> 8);
    frame[pos++] = (uint8_t)len;
    if (len != 0) {
        memcpy(frame + pos, data, len);
        pos += len;
    }
    if (allow_delay) {
        jnet_time_ms delay = node_path_delay(node);

        if (delay != 0 &&
            jnet_node_send_channel_delayed(node, &path[0], JNET_NODE_CHANNEL_PATH,
                                           frame, pos, delay) == JNET_OK) {
            return JNET_OK;
        }
    }
    return jnet_node_send_channel(node, &path[0], JNET_NODE_CHANNEL_PATH,
                                  frame, pos);
}

static int node_path_input(jnet_node *node, const jnet_node_id *peer,
                           const uint8_t *data, size_t len)
{
    jnet_node_id path[JNET_NODE_MAX_PATH];
    jnet_node_id origin;
    uint64_t track_id;
    jnet_channel channel;
    size_t path_len;
    size_t pos = 0;
    size_t plen;
    size_t i;

    (void)peer;
    if (len < NODE_PATH_HEADER || data == NULL ||
        data[0] != NODE_PATH_MAGIC0 || data[1] != NODE_PATH_MAGIC1 ||
        data[2] != NODE_PATH_MAGIC2 || data[3] != NODE_PATH_MAGIC3 ||
        data[4] != 2u) {
        return 1;
    }
    pos = 5;
    memcpy(origin.bytes, data + pos, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    track_id = node_read_u64(data + pos);
    pos += 8;
    path_len = data[pos++];
    if (path_len == 0 || path_len > JNET_NODE_MAX_PATH ||
        pos + path_len * JNET_NODE_ID_SIZE + 4u > len) {
        return 1;
    }
    for (i = 0; i < path_len; ++i) {
        memcpy(path[i].bytes, data + pos, JNET_NODE_ID_SIZE);
        pos += JNET_NODE_ID_SIZE;
    }
    channel = (jnet_channel)(((uint16_t)data[pos] << 8) | data[pos + 1]);
    pos += 2;
    plen = ((size_t)data[pos] << 8) | data[pos + 1];
    pos += 2;
    if (plen != len - pos || plen > JNET_NODE_PATH_MAX) {
        return 1;
    }
    if (!jnet_node_id_equal(&path[0], &node->self)) {
        return 1;
    }
    if (path_len == 1) {
        if (node->cfg.on_channel_message != NULL) {
            node->cfg.on_channel_message(node->cfg.ctx, &origin, channel,
                                         data + pos, plen);
        }
        if (track_id != 0) {
            node_queue_receipt(node, &origin, track_id);
        }
        return 1;
    }
    (void)node_path_send(node, path + 1, path_len - 1, &origin, track_id,
                         channel, data + pos, plen, 1);
    return 1;
}

jnet_status jnet_node_send_path_tracked(
    jnet_node *node, const jnet_node_id *path, size_t path_len,
    jnet_channel channel, const uint8_t *data, size_t len,
    uint64_t *message_id, jnet_node_delivery_cb cb, void *cb_ctx)
{
    uint64_t id;
    node_delivery *slot = NULL;
    jnet_status status;

    if (message_id != NULL) {
        *message_id = 0;
    }
    if (node == NULL || path == NULL || path_len == 0 ||
        path_len > JNET_NODE_MAX_PATH ||
        channel == JNET_CHANNEL_RAW ||
        channel == JNET_NODE_CHANNEL_COVER ||
        channel == JNET_NODE_CHANNEL_PATH ||
        channel == JNET_NODE_CHANNEL_RECEIPT ||
        channel == JNET_NODE_CHANNEL_STREAM ||
        len > JNET_NODE_PATH_MAX || (data == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    id = ++node->next_delivery_id;
    if (id == 0) {
        id = ++node->next_delivery_id;
    }
    if (cb != NULL) {
        size_t i;

        for (i = 0; i < NODE_MAX_DELIVERY; ++i) {
            if (!node->deliveries[i].used) {
                slot = &node->deliveries[i];
                break;
            }
        }
        if (slot == NULL) {
            return JNET_ERR_FULL;
        }
        slot->used = 1;
        slot->dst = path[path_len - 1];
        slot->id = id;
        slot->expires = node_now(node) + NODE_DELIVERY_TIMEOUT_MS;
        slot->cb = cb;
        slot->ctx = cb_ctx;
    }
    status = node_path_send(node, path, path_len, &node->self,
                            cb != NULL ? id : 0, channel, data, len, 0);
    if (status != JNET_OK && slot != NULL) {
        node_delivery_clear(slot);
    }
    if (message_id != NULL) {
        *message_id = id;
    }
    return status;
}

jnet_status jnet_node_send_path(jnet_node *node, const jnet_node_id *path,
                                size_t path_len, jnet_channel channel,
                                const uint8_t *data, size_t len)
{
    if (node == NULL || path == NULL || path_len == 0 ||
        path_len > JNET_NODE_MAX_PATH ||
        channel == JNET_CHANNEL_RAW ||
        channel == JNET_NODE_CHANNEL_COVER ||
        channel == JNET_NODE_CHANNEL_PATH ||
        channel == JNET_NODE_CHANNEL_RECEIPT ||
        channel == JNET_NODE_CHANNEL_STREAM ||
        len > JNET_NODE_PATH_MAX || (data == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    return node_path_send(node, path, path_len, &node->self, 0, channel, data,
                          len, 0);
}

static node_e2e *node_e2e_at(jnet_node *node, size_t pos)
{
    return &node->e2e[(node->e2e_head + pos) % NODE_MAX_E2E];
}

/*
 * Flush queued overlay datagrams. A single pass compacts the ring instead of
 * shifting the whole queue for every sent/expired entry, which made the flush
 * O(n) per removal and dominated the TUN profile for 10 MB transfers.
 */
static void node_e2e_flush(jnet_node *node, jnet_time_ms now)
{
    node_e2e keep[NODE_MAX_E2E];
    size_t keep_count = 0;
    size_t attempted = 0;
    size_t count = node->e2e_count;
    size_t i;
    uint64_t t0 = JNET_PROF_T0();

    for (i = 0; i < count; ++i) {
        node_e2e *entry = node_e2e_at(node, i);
        node_session *session;

        if (now >= entry->expires) {
            free(entry->data);
            continue;
        }
        session = node_session_find(node, &entry->dst);
        if (session == NULL) {
            (void)jnet_node_session_open(node, &entry->dst);
            keep[keep_count++] = *entry;
            continue;
        }
        if (!session->established || attempted >= NODE_E2E_FLUSH_BUDGET) {
            keep[keep_count++] = *entry;
            continue;
        }
        ++attempted;
        {
            jnet_status status = jnet_node_session_send(
                node, &entry->dst, entry->data, entry->len);

            if (status == JNET_ERR_AGAIN || status == JNET_ERR_FULL) {
                keep[keep_count++] = *entry;
                continue;
            }
        }
        free(entry->data);
    }
    for (i = 0; i < keep_count; ++i) {
        node->e2e[i] = keep[i];
    }
    for (; i < NODE_MAX_E2E; ++i) {
        memset(&node->e2e[i], 0, sizeof(node->e2e[i]));
    }
    node->e2e_head = 0;
    node->e2e_count = keep_count;
    node->e2e_tail = keep_count % NODE_MAX_E2E;
    JNET_PROF_TIME(JNET_PROF_E2E_FLUSH, t0);
    JNET_PROF_ADD(JNET_PROF_E2E_FLUSH, attempted, 0);
}

jnet_status jnet_node_session_open(jnet_node *node, const jnet_node_id *peer)
{
    node_session *session;
    jnet_session_state state;
    jnet_time_ms now;

    if (node == NULL || peer == NULL) {
        return JNET_ERR_INVALID;
    }
    if (node->cfg.disable_sessions) {
        return JNET_ERR_UNSUPPORTED;
    }
    now = node_now(node);
    session = node_session_alloc(node, peer, 1, now);
    if (session == NULL) {
        return JNET_ERR_FULL;
    }
    state = jnet_session_get_state(session->sess);
    if (state == JNET_SESSION_IDLE) {
        uint8_t out[JNET_SESSION_MAX_HANDSHAKE];
        size_t out_len = sizeof(out);
        jnet_status status = jnet_session_start(session->sess, out, &out_len);

        if (status != JNET_OK) {
            node_session_release(node, session, 0);
            return status;
        }
        status = node_session_queue_ctrl(node, session, out, out_len);
        if (status != JNET_OK) {
            node_session_release(node, session, 0);
            return status;
        }
    } else {
        (void)node_session_flush_ctrl(node, session);
    }
    return JNET_OK;
}

jnet_status jnet_node_session_send(jnet_node *node, const jnet_node_id *peer,
                                   const uint8_t *data, size_t len)
{
    node_session *session;
    uint8_t frame[NODE_FRAG_HEADER + NODE_FRAG_CHUNK];
    size_t frame_len = NODE_FRAG_CHUNK;
    jnet_status status;

    if (node == NULL || peer == NULL || (data == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    if (node->cfg.disable_sessions) {
        return JNET_ERR_UNSUPPORTED;
    }
    session = node_session_find(node, peer);
    if (session == NULL || !session->established) {
        if (session == NULL) {
            status = jnet_node_session_open(node, peer);
            if (status != JNET_OK) {
                return status;
            }
        }
        return JNET_ERR_AGAIN;
    }
    {
        uint64_t t0 = JNET_PROF_T0();

        status = jnet_session_send(session->sess, data, len,
                                   frame + NODE_FRAG_HEADER, &frame_len);
        JNET_PROF_TIME(JNET_PROF_SESSION_ENC, t0);
        JNET_PROF_ADD(JNET_PROF_SESSION_ENC, 1, len);
    }
    if (status != JNET_OK) {
        return status;
    }
    if (frame_len == 0 || frame_len > NODE_FRAG_CHUNK) {
        return JNET_ERR_LIMIT;
    }
    {
        uint16_t xid = node_next_xid(node);
        size_t packet_len = NODE_FRAG_HEADER + frame_len;
        uint64_t t0 = JNET_PROF_T0();

        frame[0] = NODE_FRAG_MAGIC0;
        frame[1] = NODE_FRAG_MAGIC1;
        frame[2] = NODE_FRAG_MAGIC2;
        frame[3] = NODE_FRAG_MAGIC3;
        frame[4] = NODE_FRAG_VERSION;
        frame[5] = NODE_FRAG_KIND_DATA;
        frame[6] = (uint8_t)(xid >> 8);
        frame[7] = (uint8_t)xid;
        frame[8] = (uint8_t)((uint16_t)frame_len >> 8);
        frame[9] = (uint8_t)(uint16_t)frame_len;
        frame[10] = 0;
        frame[11] = 0;
        status = node_send_raw(node, peer, frame, packet_len);
        JNET_PROF_TIME(JNET_PROF_FRAG_SEND, t0);
        JNET_PROF_ADD(JNET_PROF_FRAG_SEND, 1, len);
        return status;
    }
}

int jnet_node_session_is_established(const jnet_node *node,
                                     const jnet_node_id *peer)
{
    size_t i;

    if (node == NULL || peer == NULL) {
        return 0;
    }
    for (i = 0; i < NODE_MAX_SESSIONS; ++i) {
        const node_session *session = &node->sessions[i];

        if (session->used && session->established &&
            jnet_node_id_equal(&session->peer, peer)) {
            return 1;
        }
    }
    return 0;
}

size_t jnet_node_session_count(const jnet_node *node)
{
    size_t count = 0;
    size_t i;

    if (node == NULL) {
        return 0;
    }
    for (i = 0; i < NODE_MAX_SESSIONS; ++i) {
        if (node->sessions[i].used) {
            ++count;
        }
    }
    return count;
}

jnet_status jnet_node_session_close(jnet_node *node,
                                    const jnet_node_id *peer)
{
    node_session *session;

    if (node == NULL || peer == NULL) {
        return JNET_ERR_INVALID;
    }
    session = node_session_find(node, peer);
    if (session == NULL) {
        return JNET_ERR_NOT_FOUND;
    }
    node_session_release(node, session, 1);
    return JNET_OK;
}

size_t jnet_node_list_peers(const jnet_node *node, jnet_node_peer_info *out,
                            size_t max)
{
    size_t count = 0;
    size_t i;

    if (node == NULL) {
        return 0;
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        const node_link *link = &node->links[i];
        jnet_node_peer_info info;
        size_t j;

        if (!link->used || !link->has_peer) {
            continue;
        }
        if (out != NULL && count < max) {
            memset(&info, 0, sizeof(info));
            info.id = link->peer;
            info.link = link->id;
            info.up = link->up;
            for (j = 0; j < NODE_MAX_SESSIONS; ++j) {
                if (node->sessions[j].used && node->sessions[j].established &&
                    jnet_node_id_equal(&node->sessions[j].peer, &link->peer)) {
                    info.session_established = 1;
                    break;
                }
            }
            out[count] = info;
        }
        ++count;
    }
    return count;
}

size_t jnet_node_peer_stats_count(const jnet_node *node)
{
    return jnet_node_list_peers(node, NULL, 0);
}

/*
 * Collect the node ids the routing/key layer already knows (direct peers plus
 * gossiped key-directory entries). The L3 tunnel uses this to map an overlay
 * IPv6 back to a node id without a separate discovery protocol.
 */
size_t jnet_node_known_ids(const jnet_node *node, jnet_node_id *out,
                           size_t max)
{
    jnet_node_id seen[JNET_NODE_MAX_LINKS + NODE_MAX_KEYS];
    size_t seen_count = 0;
    size_t i;

    if (node == NULL) {
        return 0;
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        const node_link *link = &node->links[i];
        size_t j;
        int dup = 0;

        if (!link->used || !link->has_peer) {
            continue;
        }
        for (j = 0; j < seen_count; ++j) {
            if (jnet_node_id_equal(&seen[j], &link->peer)) {
                dup = 1;
                break;
            }
        }
        if (dup || seen_count >= sizeof(seen) / sizeof(seen[0])) {
            continue;
        }
        seen[seen_count++] = link->peer;
    }
    for (i = 0; i < node->key_cap; ++i) {
        size_t j;
        int dup = 0;

        if (!node->keys[i].used) {
            continue;
        }
        for (j = 0; j < seen_count; ++j) {
            if (jnet_node_id_equal(&seen[j], &node->keys[i].id)) {
                dup = 1;
                break;
            }
        }
        if (dup || seen_count >= sizeof(seen) / sizeof(seen[0])) {
            continue;
        }
        seen[seen_count++] = node->keys[i].id;
    }
    if (out != NULL) {
        size_t n = seen_count < max ? seen_count : max;

        for (i = 0; i < n; ++i) {
            out[i] = seen[i];
        }
    }
    return seen_count;
}

int jnet_node_has_route(const jnet_node *node, const jnet_node_id *dst)
{
    if (node == NULL || dst == NULL) {
        return 0;
    }
    return jnet_route_has_route(node->route, dst);
}

uint64_t jnet_node_route_stat(const jnet_node *node, jnet_route_stat stat)
{
    if (node == NULL || stat <= 0 ||
        stat > JNET_ROUTE_STAT_SIGNED_INFO_BAD) {
        return 0;
    }
    return node->route_stats[stat];
}

size_t jnet_node_route_snapshot(const jnet_node *node, jnet_route_entry *out,
                                size_t max)
{
    if (node == NULL) {
        return 0;
    }
    return jnet_route_snapshot(node->route, out, max);
}

jnet_status jnet_node_set_map_flags(jnet_node *node, const jnet_node_id *id,
                                    uint32_t flags)
{
    size_t i;
    node_map_meta *free_slot = NULL;

    if (node == NULL || id == NULL ||
        (flags & ~(uint32_t)JNET_MAP_FLAG_CAP_MASK) != 0) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        if (node->map_meta[i].used &&
            jnet_node_id_equal(&node->map_meta[i].id, id)) {
            if (flags == 0) {
                memset(&node->map_meta[i], 0, sizeof(node->map_meta[i]));
            } else {
                node->map_meta[i].flags = flags;
            }
            return JNET_OK;
        }
        if (!node->map_meta[i].used && free_slot == NULL) {
            free_slot = &node->map_meta[i];
        }
    }
    if (flags == 0) {
        return JNET_OK;
    }
    if (free_slot == NULL) {
        return JNET_ERR_FULL;
    }
    free_slot->used = 1;
    free_slot->id = *id;
    free_slot->flags = flags;
    return JNET_OK;
}

size_t jnet_node_map_snapshot(const jnet_node *node, jnet_map_entry *out,
                              size_t max)
{
    size_t route_total;
    size_t written;
    size_t i;

    if (node == NULL) {
        return 0;
    }
    route_total = jnet_route_map_snapshot(node->route, out, max);
    if (out == NULL) {
        size_t keys = 0;

        for (i = 0; i < node->key_cap; ++i) {
            if (node->keys[i].used) {
                ++keys;
            }
        }
        return route_total + keys;
    }
    written = route_total < max ? route_total : max;
    for (i = 0; i < written; ++i) {
        (void)jnet_address_ipv6(&out[i].id, out[i].ipv6);
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        const node_map_meta *meta = &node->map_meta[i];
        jnet_map_entry *found = NULL;
        size_t j;

        if (!meta->used) {
            continue;
        }
        for (j = 0; j < written; ++j) {
            if (jnet_node_id_equal(&out[j].id, &meta->id)) {
                found = &out[j];
                break;
            }
        }
        if (found != NULL) {
            found->flags |= meta->flags;
            continue;
        }
        ++route_total;
        if (written < max) {
            jnet_map_entry *e = &out[written++];

            memset(e, 0, sizeof(*e));
            e->id = meta->id;
            e->last_seen_ms = node->now_ms;
            e->flags = JNET_MAP_FLAG_KNOWN | meta->flags;
            (void)jnet_address_ipv6(&e->id, e->ipv6);
        }
    }
    for (i = 0; i < node->key_cap; ++i) {
        size_t j;
        int dup = 0;

        if (!node->keys[i].used) {
            continue;
        }
        for (j = 0; j < written; ++j) {
            if (jnet_node_id_equal(&out[j].id, &node->keys[i].id)) {
                dup = 1;
                break;
            }
        }
        if (dup) {
            continue;
        }
        ++route_total;
        if (written < max) {
            jnet_map_entry *e = &out[written++];

            memset(e, 0, sizeof(*e));
            e->id = node->keys[i].id;
            e->last_seen_ms = node->now_ms;
            e->flags = JNET_MAP_FLAG_KNOWN;
            (void)jnet_address_ipv6(&e->id, e->ipv6);
        }
    }
    return route_total;
}

jnet_status jnet_node_peer_stats_get(const jnet_node *node, size_t index,
                                     jnet_node_peer_stats *out)
{
    size_t seen = 0;
    size_t i;

    if (node == NULL || out == NULL) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        const node_link *link = &node->links[i];

        if (!link->used || !link->has_peer) {
            continue;
        }
        if (seen++ != index) {
            continue;
        }
        memset(out, 0, sizeof(*out));
        out->id = link->peer;
        out->link = link->id;
        out->up = link->up;
        out->bytes_sent = link->bytes_sent;
        out->bytes_received = link->bytes_received;
        out->rtt_ms = link->rtt_ms;
        out->last_rx_ms = link->last_rx_ms;
        out->transport = link->transport;
        if (link->conn != NULL) {
            out->epoch = jnet_transport_epoch(link->conn);
            jnet_transport_get_stats(link->conn, &out->transport_stats);
        }
        return JNET_OK;
    }
    return JNET_ERR_NOT_FOUND;
}

jnet_status jnet_node_peer_key(const jnet_node *node, const jnet_node_id *peer,
                               uint8_t *sig_pk, size_t *sig_len, uint8_t *pq_pk,
                               size_t *pq_len)
{
    size_t i;

    if (node == NULL || peer == NULL || sig_pk == NULL || sig_len == NULL ||
        pq_pk == NULL || pq_len == NULL) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        const node_link *link = &node->links[i];

        if (!link->used || !link->has_peer || !link->up ||
            !jnet_node_id_equal(&link->peer, peer)) {
            continue;
        }
        if (link->peer_sig_pk_len == 0) {
            return JNET_ERR_NOT_FOUND;
        }
        if (*sig_len < link->peer_sig_pk_len ||
            *pq_len < link->peer_pq_pk_len) {
            *sig_len = link->peer_sig_pk_len;
            *pq_len = link->peer_pq_pk_len;
            return JNET_ERR_LIMIT;
        }
        memcpy(sig_pk, link->peer_sig_pk, link->peer_sig_pk_len);
        if (link->peer_pq_pk_len != 0) {
            memcpy(pq_pk, link->peer_pq_pk, link->peer_pq_pk_len);
        }
        *sig_len = link->peer_sig_pk_len;
        *pq_len = link->peer_pq_pk_len;
        return JNET_OK;
    }
    return JNET_ERR_NOT_FOUND;
}

jnet_status jnet_node_key_lookup(const jnet_node *node, const jnet_node_id *id,
                                 uint8_t *sig_pk, size_t *sig_len,
                                 uint8_t *pq_pk, size_t *pq_len)
{
    size_t i;

    if (node == NULL || id == NULL || sig_pk == NULL || sig_len == NULL ||
        pq_pk == NULL || pq_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (jnet_node_peer_blocked(node, id)) {
        return JNET_ERR_NOT_FOUND;
    }
    for (i = 0; i < node->key_cap; ++i) {
        const node_key *key = &node->keys[i];

        if (!key->used || !jnet_node_id_equal(&key->id, id)) {
            continue;
        }
        if (*sig_len < key->sig_pk_len || *pq_len < key->pq_pk_len) {
            *sig_len = key->sig_pk_len;
            *pq_len = key->pq_pk_len;
            return JNET_ERR_LIMIT;
        }
        if (key->sig_pk_len != 0) {
            memcpy(sig_pk, key->sig_pk, key->sig_pk_len);
        }
        if (key->pq_pk_len != 0) {
            memcpy(pq_pk, key->pq_pk, key->pq_pk_len);
        }
        *sig_len = key->sig_pk_len;
        *pq_len = key->pq_pk_len;
        return JNET_OK;
    }
    return JNET_ERR_NOT_FOUND;
}

int jnet_node_peer_blocked(const jnet_node *node, const jnet_node_id *peer)
{
    size_t i;

    if (node == NULL || peer == NULL) {
        return 0;
    }
    for (i = 0; i < node->blocked_count; ++i) {
        if (jnet_node_id_equal(&node->blocked[i], peer)) {
            return 1;
        }
    }
    for (i = 0; i < node->revoked_count; ++i) {
        if (!jnet_node_id_equal(&node->revoked[i].id, &node->self) &&
            jnet_node_id_equal(&node->revoked[i].id, peer)) {
            return 1;
        }
    }
    return 0;
}

size_t jnet_node_blocked_list(const jnet_node *node, jnet_node_id *out,
                              size_t max)
{
    size_t i;

    if (node == NULL) {
        return 0;
    }
    if (out != NULL) {
        size_t written = node->blocked_count < max ? node->blocked_count : max;

        for (i = 0; i < written; ++i) {
            out[i] = node->blocked[i];
        }
    }
    return node->blocked_count;
}

size_t jnet_node_revoked_list(const jnet_node *node, jnet_node_id *out,
                              size_t max)
{
    size_t i;

    if (node == NULL) {
        return 0;
    }
    if (out != NULL) {
        size_t written = node->revoked_count < max ? node->revoked_count : max;

        for (i = 0; i < written; ++i) {
            out[i] = node->revoked[i].id;
        }
    }
    return node->revoked_count;
}

int jnet_node_peer_revoked(const jnet_node *node, const jnet_node_id *peer)
{
    size_t i;

    if (node == NULL || peer == NULL) {
        return 0;
    }
    for (i = 0; i < node->revoked_count; ++i) {
        if (!jnet_node_id_equal(&node->revoked[i].id, &node->self) &&
            jnet_node_id_equal(&node->revoked[i].id, peer)) {
            return 1;
        }
    }
    return 0;
}

jnet_status jnet_node_revoke_self(jnet_node *node)
{
    const jnet_identity *identity;
    uint8_t message[14 + 32];
    uint8_t sig[NODE_REV_SIG_LEN];
    size_t sig_len = sizeof(sig);
    node_revocation *rev;
    jnet_status status;

    if (node == NULL) {
        return JNET_ERR_INVALID;
    }
    identity = node->cfg.identity;
    if (identity == NULL || identity->sig_alg != JNET_ALG_SIG_ED25519 ||
        identity->sig_sk_len == 0) {
        return JNET_ERR_UNSUPPORTED;
    }
    node_rev_message(&node->self, message);
    status = jnet_crypto_sign(JNET_ALG_SIG_ED25519,
                              identity->sig_sk, identity->sig_sk_len,
                              message, sizeof(message), sig, &sig_len);
    if (status != JNET_OK || sig_len != NODE_REV_SIG_LEN) {
        return status == JNET_OK ? JNET_ERR_PROTOCOL : status;
    }
    rev = node_revocation_add(node, &node->self, sig, NULL);
    if (rev == NULL) {
        rev = node_revocation_find(node, &node->self);
    }
    if (rev == NULL) {
        return JNET_ERR_FULL;
    }
    node_policy_save(node);
    /*
     * Best-effort immediate send; the normal gossip tick also re-sends the
     * advisory and link-up replays it, so a transient link outage does not
     * lose it while this process is still running.
     */
    node_broadcast_revocation(node, rev, NULL);
    return JNET_OK;
}

jnet_status jnet_node_block_peer(jnet_node *node, const jnet_node_id *peer)
{
    if (node == NULL || peer == NULL || jnet_node_id_is_zero(peer) ||
        jnet_node_id_equal(peer, &node->self)) {
        return JNET_ERR_INVALID;
    }
    if (jnet_node_peer_blocked(node, peer)) {
        return JNET_OK;
    }
    if (node->blocked_count >= NODE_MAX_BLOCKED) {
        return JNET_ERR_FULL;
    }
    node->blocked[node->blocked_count++] = *peer;
    {
        size_t i;

        for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
            if (node->links[i].used && node->links[i].has_peer &&
                jnet_node_id_equal(&node->links[i].peer, peer)) {
                node->links[i].blocked = 1;
            }
        }
    }
    node_policy_save(node);
    return JNET_OK;
}

jnet_status jnet_node_unblock_peer(jnet_node *node, const jnet_node_id *peer)
{
    size_t i;

    if (node == NULL || peer == NULL) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < node->blocked_count; ++i) {
        if (jnet_node_id_equal(&node->blocked[i], peer)) {
            if (i + 1u < node->blocked_count) {
                memmove(&node->blocked[i], &node->blocked[i + 1u],
                        (node->blocked_count - i - 1u) *
                            sizeof(node->blocked[0]));
            }
            --node->blocked_count;
            node_policy_save(node);
            return JNET_OK;
        }
    }
    return JNET_ERR_NOT_FOUND;
}

static void node_close_blocked(jnet_node *node)
{
    size_t i;

    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        node_link *link = &node->links[i];

        if (!link->used || !link->blocked) {
            continue;
        }
        if (link->conn != NULL) {
            jnet_transport_conn *conn = link->conn;

            link->conn = NULL;
            jnet_transport_conn_destroy(conn);
        }
        if (link->up) {
            node_link_down(node, link, node_now(node));
        }
        node_link_release(link);
    }
}

static const jnet_map_entry *node_map_find(const jnet_map_entry *entries,
                                           size_t count,
                                           const jnet_node_id *id)
{
    size_t i;

    for (i = 0; i < count; ++i) {
        if (jnet_node_id_equal(&entries[i].id, id)) {
            return &entries[i];
        }
    }
    return NULL;
}

static void node_map_tick(jnet_node *node, jnet_time_ms now)
{
    jnet_map_entry cur[JNET_NODE_MAX_LINKS];
    size_t count;
    size_t i;

    if (node->cfg.on_map_event == NULL) {
        return;
    }
    if (node->last_map_ms != 0 && now - node->last_map_ms < 500u) {
        return;
    }
    node->last_map_ms = now;
    count = jnet_node_map_snapshot(node, cur, JNET_NODE_MAX_LINKS);
    if (count > JNET_NODE_MAX_LINKS) {
        count = JNET_NODE_MAX_LINKS;
    }
    if (!node->map_prev_valid) {
        for (i = 0; i < count; ++i) {
            node->cfg.on_map_event(node->cfg.ctx, JNET_MAP_NODE_ADDED, &cur[i]);
        }
    } else {
        for (i = 0; i < count; ++i) {
            const jnet_map_entry *old =
                node_map_find(node->map_prev, node->map_prev_count, &cur[i].id);

            if (old == NULL) {
                node->cfg.on_map_event(node->cfg.ctx, JNET_MAP_NODE_ADDED,
                                       &cur[i]);
                continue;
            }
            if (old->coords_len != cur[i].coords_len ||
                memcmp(old->coords, cur[i].coords,
                       (size_t)cur[i].coords_len * sizeof(uint64_t)) != 0) {
                node->cfg.on_map_event(node->cfg.ctx,
                                       JNET_MAP_COORDS_CHANGED, &cur[i]);
            }
            if (!jnet_node_id_equal(&old->parent, &cur[i].parent) ||
                !jnet_node_id_equal(&old->root, &cur[i].root)) {
                node->cfg.on_map_event(node->cfg.ctx,
                                       JNET_MAP_PARENT_CHANGED, &cur[i]);
            }
            if ((old->flags & (JNET_MAP_FLAG_PEER | JNET_MAP_FLAG_UP |
                               JNET_MAP_FLAG_KNOWN |
                               JNET_MAP_FLAG_CAP_MASK)) !=
                (cur[i].flags & (JNET_MAP_FLAG_PEER | JNET_MAP_FLAG_UP |
                                 JNET_MAP_FLAG_KNOWN |
                                 JNET_MAP_FLAG_CAP_MASK))) {
                node->cfg.on_map_event(node->cfg.ctx, JNET_MAP_NODE_UPDATED,
                                       &cur[i]);
            }
        }
        for (i = 0; i < node->map_prev_count; ++i) {
            if (node_map_find(cur, count, &node->map_prev[i].id) == NULL) {
                node->cfg.on_map_event(node->cfg.ctx, JNET_MAP_NODE_REMOVED,
                                       &node->map_prev[i]);
            }
        }
    }
    memcpy(node->map_prev, cur, count * sizeof(cur[0]));
    node->map_prev_count = count;
    node->map_prev_valid = 1;
}

static void node_delayed_tick(jnet_node *node, jnet_time_ms now)
{
    size_t i;

    for (i = 0; i < JNET_NODE_MAX_DELAYED; ++i) {
        node_delayed *d = &node->delayed[i];
        jnet_status status;

        if (!d->used || now < d->due_ms) {
            continue;
        }
        status = jnet_node_send_channel(node, &d->dst, d->channel, d->data,
                                        d->len);
        if (status == JNET_ERR_AGAIN || status == JNET_ERR_FULL) {
            d->due_ms = now + 20u;
            continue;
        }
        if (d->data != NULL) {
            free(d->data);
        }
        memset(d, 0, sizeof(*d));
    }
}

static void node_cover_tick(jnet_node *node, jnet_time_ms now)
{
    size_t interval = (size_t)node->cfg.cover_interval_ms;
    size_t size;
    size_t i;

    if (interval == 0) {
        return;
    }
    if (node->last_cover_ms != 0 && now - node->last_cover_ms < interval) {
        return;
    }
    size = node->cfg.cover_size != 0 ? node->cfg.cover_size : 512u;
    if (size > JNET_SESSION_MAX_PAYLOAD - JNET_CHANNEL_HEADER_SIZE) {
        size = JNET_SESSION_MAX_PAYLOAD - JNET_CHANNEL_HEADER_SIZE;
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        node_link *link = &node->links[i];
        uint8_t *payload;

        if (!link->used || !link->up || !link->has_peer ||
            (!node->cfg.disable_e2e &&
             !jnet_node_session_is_established(node, &link->peer))) {
            continue;
        }
        payload = (uint8_t *)malloc(size != 0 ? size : 1u);
        if (payload == NULL) {
            continue;
        }
        if (jnet_crypto_random(payload, size) != JNET_OK) {
            memset(payload, 0, size);
        }
        (void)jnet_node_send_channel(node, &link->peer,
                                     JNET_NODE_CHANNEL_COVER, payload, size);
        free(payload);
    }
    node->last_cover_ms = now;
}

jnet_status jnet_node_tick(jnet_node *node, jnet_time_ms now_ms)
{
    jnet_route_event event;
    jnet_status status;
    size_t i;
    uint64_t t0 = JNET_PROF_T0();

    if (node == NULL) {
        return JNET_ERR_INVALID;
    }
    node->now_ms = now_ms;
    node->tick_seen = 1;
    node_close_blocked(node);
    memset(&event, 0, sizeof(event));
    event.kind = JNET_ROUTE_EV_TICK;
    event.now_ms = now_ms;
    status = node_dispatch(node, &event);
    if (status != JNET_OK) {
        JNET_PROF_TIME(JNET_PROF_TICK, t0);
        JNET_PROF_ADD(JNET_PROF_TICK, 1, 0);
        return status;
    }
    if (node->ctl_resp_pending) {
        jnet_status send_status =
            node->ctl_resp_e2e
                ? jnet_node_send(node, &node->ctl_resp_dst, node->ctl_resp,
                                 node->ctl_resp_len)
                : node_send_raw(node, &node->ctl_resp_dst, node->ctl_resp,
                                node->ctl_resp_len);
        if (send_status != JNET_ERR_AGAIN) {
            node->ctl_resp_pending = 0;
        }
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        node_link *link = &node->links[i];

        if (!link->used || !link->up) {
            continue;
        }
        node_link_txq_drain(link);
        if (node->cfg.rtt_interval_ms == 0) {
            continue;
        }
        if (link->ping_pending) {
            if (now_ms >= link->ping_sent_ms &&
                now_ms - link->ping_sent_ms >
                    3u * node->cfg.rtt_interval_ms) {
                link->ping_pending = 0;
            }
        } else if (now_ms >= link->last_ping_ms &&
                   now_ms - link->last_ping_ms >=
                       node->cfg.rtt_interval_ms) {
            link->ping_nonce = (uint64_t)now_ms * 1000u + i;
            link->ping_sent_ms = now_ms;
            link->last_ping_ms = now_ms;
            if (node_send_ctrl(link, NODE_CTRL_PING, link->ping_nonce)) {
                link->ping_pending = 1;
            }
        }
    }
    node_sessions_tick(node, now_ms);
    node_map_tick(node, now_ms);
    node_stream_tick(node, now_ms);
    node_delayed_tick(node, now_ms);
    node_delivery_tick(node, now_ms);
    node_receipt_tick(node);
    node_cover_tick(node, now_ms);
    node_e2e_flush(node, now_ms);
    node_candidate_tick(node, now_ms);
    node_gossip_tick(node, now_ms);
    JNET_PROF_TIME(JNET_PROF_TICK, t0);
    JNET_PROF_ADD(JNET_PROF_TICK, 1, 0);
    return JNET_OK;
}

const jnet_node_id *jnet_node_local_id(const jnet_node *node)
{
    return node != NULL ? &node->self : NULL;
}

uint16_t jnet_node_bound_port(const jnet_node *node)
{
    return node != NULL ? node->bound_port : 0;
}

size_t jnet_node_peer_count(const jnet_node *node)
{
    return node != NULL ? node->peer_count : 0;
}

size_t jnet_node_link_count(const jnet_node *node)
{
    size_t count = 0;
    size_t i;

    if (node == NULL) {
        return 0;
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        if (node->links[i].used) {
            ++count;
        }
    }
    return count;
}

jnet_status jnet_node_address(const jnet_node *node, char *out, size_t cap)
{
    if (node == NULL) {
        return JNET_ERR_INVALID;
    }
    return jnet_address_format(&node->self, out, cap);
}

jnet_status jnet_node_ipv6(const jnet_node *node, uint8_t out[16])
{
    if (node == NULL) {
        return JNET_ERR_INVALID;
    }
    if (node->cfg.address_prefix_bits == 0) {
        return jnet_address_ipv6(&node->self, out);
    }
    return jnet_address_ipv6_ex(&node->self, node->cfg.address_prefix,
                                node->cfg.address_prefix_bits, out);
}
