#include "jnet/link.h"
#include "jnet/net.h"
#include "jnet/reactor.h"
#include "jnet/stun.h"
#include "jnet/transport.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

#include "transport_internal.h"

#define UDP_MAGIC0 'J'
#define UDP_MAGIC1 'U'
#define UDP_MAGIC2 'D'
#define UDP_MAGIC3 '1'
#define UDP_VERSION 1u
#define UDP_TYPE_DATA 1u
#define UDP_TYPE_ACK 2u
#define UDP_HEADER 28u
#define UDP_FRAG_SIZE 1150u
#define UDP_MAX_MESSAGE JNET_LINK_MAX_FRAME
#define UDP_WINDOW 8u
#define UDP_REASM_SLOTS 16u
#define UDP_MAX_FRAGS 64u
#define UDP_INIT_RTO_MS 300u
#define UDP_MIN_RTO_MS 120u
#define UDP_MAX_RTO_MS 2000u
#define UDP_TICK_MS 50u
#define UDP_ACK_DELAY_MS 2u
#define UDP_ACK_TAG 8u
#define UDP_ACK_AUTH_FLAG 1u
#define UDP_REASM_TTL_MS 5000u
#define UDP_MAX_DATAGRAM 2048u

static const uint8_t udp_punch_magic[8] = {
    'J', 'P', 'U', 'N', 'C', 'H', '0', '1'
};

typedef struct udp_msg {
    int used;
    int acked;
    uint32_t seq;
    size_t len;
    uint16_t frag_count;
    uint8_t *data;
    jnet_time_ms sent_ms;
    unsigned retries;
} udp_msg;

typedef struct udp_reasm {
    int used;
    int complete;
    uint32_t seq;
    size_t total_len;
    uint16_t frag_count;
    uint16_t frags;
    uint64_t mask;
    uint8_t *data;
    jnet_time_ms last_ms;
    jnet_time_ms ready_ms;
} udp_reasm;

typedef struct udp_conn udp_conn;

typedef struct udp_listener {
    jnet_transport_listener *pub;
    jnet_transport_listen_config cfg;
    jnet_socket sock;
    jnet_reactor_handle handle;
    udp_conn *conns;
    int stun_active;
    uint8_t stun_tid[JNET_STUN_TRANSACTION_SIZE];
    jnet_status stun_status;
    char stun_ip[64];
    uint16_t stun_port;
} udp_listener;

struct udp_conn {
    jnet_transport_conn *pub;
    udp_listener *listener;
    udp_conn *next;
    jnet_socket sock;
    jnet_reactor_handle read_handle;
    jnet_reactor_handle timer;
    jnet_reactor_handle ack_timer;
    uint32_t ack_value;
    uint32_t ack_sack;
    int ack_pending;
    char host[128];
    uint16_t port;
    uint64_t conn_id;
    jnet_transport_conn_config cfg;
    jnet_link *link;
    int outbound;
    int established;
    int closed;
    int failed;
    uint32_t tx_next;
    uint32_t tx_ack;
    uint32_t rx_next;
    udp_msg tx[UDP_WINDOW];
    udp_reasm reasm[UDP_REASM_SLOTS];
    size_t tx_count;
    uint32_t rto_ms;
    jnet_time_ms handshake_deadline;
    jnet_time_ms retry_at;
    jnet_time_ms last_rx_ms;
    jnet_time_ms last_rekey_ms;
    unsigned reconnect_delay_ms;
    jnet_transport_stats stats;
};

static void udp_arm_timer(udp_conn *conn);

static jnet_time_ms udp_now_ms(void)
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

static void udp_wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void udp_wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void udp_wr64(uint8_t *p, uint64_t v)
{
    udp_wr32(p, (uint32_t)(v >> 32));
    udp_wr32(p + 4, (uint32_t)v);
}

static uint16_t udp_rd16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t udp_rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static uint64_t udp_rd64(const uint8_t *p)
{
    return ((uint64_t)udp_rd32(p) << 32) | udp_rd32(p + 4);
}

static uint32_t udp_test_rng;
static int udp_test_loaded;
static uint32_t udp_test_loss_ppm;
static uint32_t udp_test_dup_ppm;
static uint32_t udp_test_reorder_ppm;
static uint32_t udp_test_delay_ms;

static uint32_t udp_test_random(void)
{
    udp_test_rng = udp_test_rng * 1664525u + 1013904223u;
    return udp_test_rng;
}

static void udp_test_load(void)
{
    const char *loss;
    const char *dup;
    const char *reorder;
    const char *delay;

    if (udp_test_loaded) {
        return;
    }
    udp_test_loaded = 1;
    udp_test_rng = 0x12345678u;
    loss = getenv("JNET_UDP_LOSS_PPM");
    dup = getenv("JNET_UDP_DUP_PPM");
    reorder = getenv("JNET_UDP_REORDER_PPM");
    delay = getenv("JNET_UDP_DELAY_MS");
    udp_test_loss_ppm = loss != NULL ? (uint32_t)strtoul(loss, NULL, 10) : 0;
    udp_test_dup_ppm = dup != NULL ? (uint32_t)strtoul(dup, NULL, 10) : 0;
    udp_test_reorder_ppm = reorder != NULL
                               ? (uint32_t)strtoul(reorder, NULL, 10)
                               : 0;
    udp_test_delay_ms = delay != NULL ? (uint32_t)strtoul(delay, NULL, 10) : 0;
}

static jnet_status udp_send_raw(udp_conn *conn, const uint8_t *data, size_t len)
{
    jnet_status status;

    if (conn->listener != NULL) {
        status = jnet_socket_sendto(conn->listener->sock, data, len, conn->host,
                                    conn->port);
    } else if (conn->sock == JNET_SOCKET_INVALID) {
        return JNET_ERR_IO;
    } else {
        size_t written = 0;
        jnet_status write_status =
            jnet_socket_write(conn->sock, data, len, &written);

        status = write_status == JNET_OK && written == len ? JNET_OK
                                                           : JNET_ERR_IO;
    }
    if (status == JNET_OK) {
        ++conn->stats.datagrams_sent;
        conn->stats.bytes_sent += len;
    } else {
        ++conn->stats.dropped;
    }
    return status;
}

static jnet_status udp_send_datagram(udp_conn *conn, const uint8_t *data,
                                     size_t len)
{
    jnet_status status;

    udp_test_load();
    if (udp_test_loss_ppm != 0 &&
        udp_test_random() % 1000000u < udp_test_loss_ppm) {
        ++conn->stats.dropped;
        return JNET_OK;
    }
    status = udp_send_raw(conn, data, len);
    if (status == JNET_OK && udp_test_dup_ppm != 0 &&
        udp_test_random() % 1000000u < udp_test_dup_ppm) {
        (void)udp_send_raw(conn, data, len);
    }
    return status;
}

static uint32_t udp_build_sack(const udp_conn *conn, uint32_t ack)
{
    uint32_t sack = 0;
    size_t i;

    for (i = 0; i < UDP_REASM_SLOTS; ++i) {
        const udp_reasm *seg = &conn->reasm[i];

        if (seg->used && seg->complete && seg->seq > ack &&
            seg->seq - ack <= 32u) {
            sack |= (uint32_t)1u << (seg->seq - ack - 1u);
        }
    }
    return sack;
}

static jnet_status udp_send_ack(udp_conn *conn, uint32_t ack, uint32_t sack)
{
    uint8_t packet[UDP_HEADER + UDP_ACK_TAG];

    packet[0] = UDP_MAGIC0;
    packet[1] = UDP_MAGIC1;
    packet[2] = UDP_MAGIC2;
    packet[3] = UDP_MAGIC3;
    packet[4] = UDP_VERSION;
    packet[5] = UDP_TYPE_ACK;
    packet[7] = 0;
    udp_wr64(packet + 8, conn->conn_id);
    udp_wr32(packet + 16, ack);
    udp_wr32(packet + 20, sack);
    udp_wr32(packet + 24, 0);
    if (conn->established && conn->link != NULL) {
        packet[6] = UDP_ACK_AUTH_FLAG;
        if (jnet_link_ack_tag(conn->link, packet, UDP_HEADER,
                              packet + UDP_HEADER) == JNET_OK) {
            return udp_send_datagram(conn, packet, sizeof(packet));
        }
    }
    /* Handshake ACKs are not under link keys yet; they are still covered by
     * the link handshake signatures. Authenticate once established. */
    packet[6] = 0;
    return udp_send_datagram(conn, packet, UDP_HEADER);
}

static void udp_ack_timer_cb(void *ctx, jnet_reactor_handle handle)
{
    udp_conn *conn = (udp_conn *)ctx;

    (void)handle;
    conn->ack_timer = 0;
    if (conn->ack_pending && !conn->closed) {
        conn->ack_pending = 0;
        (void)udp_send_ack(conn, conn->ack_value, conn->ack_sack);
    }
}

static void udp_queue_ack(udp_conn *conn, uint32_t ack, uint32_t sack)
{
    jnet_reactor *reactor;

    if (conn == NULL || conn->closed) {
        return;
    }
    if (!conn->ack_pending || ack > conn->ack_value) {
        conn->ack_value = ack;
        conn->ack_sack = sack;
    } else if (ack == conn->ack_value) {
        conn->ack_sack |= sack;
    }
    conn->ack_pending = 1;
    if (conn->ack_timer != 0) {
        return;
    }
    reactor = conn->listener != NULL ? conn->listener->cfg.reactor
                                     : conn->cfg.reactor;
    if (jnet_reactor_add_timer(reactor, UDP_ACK_DELAY_MS, udp_ack_timer_cb, conn,
                               &conn->ack_timer) != JNET_OK) {
        conn->ack_timer = 0;
        conn->ack_pending = 0;
        (void)udp_send_ack(conn, conn->ack_value, conn->ack_sack);
    }
}

static void udp_notify_state(udp_conn *conn, int established)
{
    if (conn->cfg.on_state != NULL) {
        conn->cfg.on_state(conn->cfg.ctx, jnet_link_peer_id(conn->link),
                           established);
    }
}

static void udp_free_msg(udp_msg *msg)
{
    free(msg->data);
    memset(msg, 0, sizeof(*msg));
}

static void udp_free_reasm(udp_reasm *seg)
{
    free(seg->data);
    memset(seg, 0, sizeof(*seg));
}

static void udp_clear_queues(udp_conn *conn)
{
    size_t i;

    for (i = 0; i < UDP_WINDOW; ++i) {
        udp_free_msg(&conn->tx[i]);
    }
    for (i = 0; i < UDP_REASM_SLOTS; ++i) {
        udp_free_reasm(&conn->reasm[i]);
    }
    conn->tx_count = 0;
    conn->tx_next = 1;
    conn->tx_ack = 0;
    conn->rx_next = 1;
}

static jnet_status udp_send_fragments(udp_conn *conn, udp_msg *msg)
{
    uint8_t packet[UDP_HEADER + UDP_FRAG_SIZE];
    uint16_t count = msg->frag_count != 0 ? msg->frag_count : 1;
    uint16_t k;
    int reverse;

    udp_test_load();
    reverse = count > 1u && udp_test_reorder_ppm != 0 &&
              udp_test_random() % 1000000u < udp_test_reorder_ppm;
    for (k = 0; k < count; ++k) {
        uint16_t frag = reverse ? (uint16_t)(count - 1u - k) : k;
        size_t off = (size_t)frag * UDP_FRAG_SIZE;
        size_t chunk = msg->len > off ? msg->len - off : 0;

        if (chunk > UDP_FRAG_SIZE) {
            chunk = UDP_FRAG_SIZE;
        }
        packet[0] = UDP_MAGIC0;
        packet[1] = UDP_MAGIC1;
        packet[2] = UDP_MAGIC2;
        packet[3] = UDP_MAGIC3;
        packet[4] = UDP_VERSION;
        packet[5] = UDP_TYPE_DATA;
        udp_wr16(packet + 6, 0);
        udp_wr64(packet + 8, conn->conn_id);
        udp_wr32(packet + 16, msg->seq);
        udp_wr16(packet + 20, frag);
        udp_wr16(packet + 22, count);
        udp_wr32(packet + 24, (uint32_t)msg->len);
        if (chunk != 0) {
            memcpy(packet + UDP_HEADER, msg->data + off, chunk);
        }
        if (udp_send_datagram(conn, packet, UDP_HEADER + chunk) != JNET_OK) {
            return JNET_ERR_IO;
        }
    }
    return JNET_OK;
}

static udp_msg *udp_oldest_unacked(udp_conn *conn)
{
    size_t i;
    udp_msg *found = NULL;

    for (i = 0; i < UDP_WINDOW; ++i) {
        udp_msg *msg = &conn->tx[i];

        if (msg->used && msg->seq == conn->tx_ack + 1u &&
            (found == NULL || msg->seq < found->seq)) {
            found = msg;
        }
    }
    return found;
}

static void udp_pump_tx(udp_conn *conn)
{
    jnet_time_ms now = udp_now_ms();
    uint32_t base = conn->tx_ack + 1u;
    size_t i;
    int sent = 0;

    /*
     * Keep the whole window in flight instead of waiting for each cumulative
     * ACK. The receiver reassembles out of order and delivers in sequence, so
     * this removes the RTT-per-message limit without changing the wire format.
     */
    for (i = 0; i < UDP_WINDOW; ++i) {
        udp_msg *msg = &conn->tx[i];

        if (!msg->used || msg->sent_ms != 0 || msg->seq < base ||
            msg->seq - base >= UDP_WINDOW) {
            continue;
        }
        msg->sent_ms = now;
        (void)udp_send_fragments(conn, msg);
        sent = 1;
    }
    if (sent) {
        udp_arm_timer(conn);
    }
}

static jnet_status udp_queue_message(udp_conn *conn, const uint8_t *data,
                                     size_t len)
{
    size_t i;
    udp_msg *msg = NULL;

    if (len > UDP_MAX_MESSAGE) {
        return JNET_ERR_LIMIT;
    }
    if (conn->tx_count >= UDP_WINDOW) {
        return JNET_ERR_AGAIN;
    }
    for (i = 0; i < UDP_WINDOW; ++i) {
        if (!conn->tx[i].used) {
            msg = &conn->tx[i];
            break;
        }
    }
    if (msg == NULL) {
        return JNET_ERR_AGAIN;
    }
    memset(msg, 0, sizeof(*msg));
    msg->data = (uint8_t *)malloc(len != 0 ? len : 1u);
    if (msg->data == NULL) {
        return JNET_ERR_NOMEM;
    }
    if (len != 0) {
        memcpy(msg->data, data, len);
    }
    msg->used = 1;
    msg->seq = conn->tx_next++;
    msg->len = len;
    msg->frag_count = (uint16_t)((len + UDP_FRAG_SIZE - 1u) / UDP_FRAG_SIZE);
    if (msg->frag_count == 0) {
        msg->frag_count = 1;
    }
    msg->sent_ms = 0;
    ++conn->tx_count;
    udp_pump_tx(conn);
    udp_arm_timer(conn);
    return JNET_OK;
}

static void udp_ack_sent(udp_conn *conn, uint32_t ack, uint32_t sack)
{
    size_t i;
    int advanced = 0;

    /* Reject ACKs for messages that were never sent and stale cumulative
     * ACKs that would move the window backwards. */
    if (ack >= conn->tx_next || ack < conn->tx_ack) {
        ++conn->stats.dropped;
        return;
    }
    if (ack > conn->tx_ack) {
        conn->tx_ack = ack;
    }
    for (i = 0; i < UDP_WINDOW; ++i) {
        udp_msg *msg = &conn->tx[i];

        if (!msg->used) {
            continue;
        }
        if (msg->seq <= ack) {
            msg->acked = 1;
        } else if (msg->seq - ack <= 32u &&
                   (sack & ((uint32_t)1u << (msg->seq - ack - 1u))) != 0) {
            msg->acked = 1;
        }
    }
    /* Advance the cumulative ACK over the contiguous acked prefix. A missing
     * entry below tx_next was already SACKed and freed, so skip the hole. */
    for (;;) {
        udp_msg *next = NULL;

        for (i = 0; i < UDP_WINDOW; ++i) {
            if (conn->tx[i].used && conn->tx[i].seq == conn->tx_ack + 1u) {
                next = &conn->tx[i];
                break;
            }
        }
        if (next != NULL) {
            if (!next->acked) {
                break;
            }
            udp_free_msg(next);
            if (conn->tx_count != 0) {
                --conn->tx_count;
            }
            ++conn->tx_ack;
            advanced = 1;
            continue;
        }
        if (conn->tx_ack + 1u < conn->tx_next) {
            ++conn->tx_ack;
            advanced = 1;
            continue;
        }
        break;
    }
    /* Out-of-order SACKed messages can be freed too: the receiver buffers
     * them and will deliver them once the gap fills. */
    for (i = 0; i < UDP_WINDOW; ++i) {
        udp_msg *msg = &conn->tx[i];

        if (msg->used && msg->acked) {
            udp_free_msg(msg);
            if (conn->tx_count != 0) {
                --conn->tx_count;
            }
            advanced = 1;
        }
    }
    if (advanced) {
        conn->rto_ms = UDP_MIN_RTO_MS;
    }
    udp_pump_tx(conn);
}

static void udp_deliver(udp_conn *conn, const uint8_t *data, size_t len)
{
    uint8_t reply[JNET_LINK_MAX_HANDSHAKE];
    size_t reply_len = sizeof(reply);
    jnet_status status;

    if (!conn->established) {
        status = jnet_link_receive(conn->link, data, len, reply, &reply_len);
        if (status == JNET_OK && reply_len != 0) {
            (void)udp_queue_message(conn, reply, reply_len);
        }
        if (status == JNET_OK &&
            jnet_link_get_state(conn->link) == JNET_LINK_ESTABLISHED) {
            conn->established = 1;
            conn->handshake_deadline = 0;
            conn->last_rx_ms = udp_now_ms();
            udp_notify_state(conn, 1);
        } else if (status != JNET_OK) {
            conn->failed = 1;
        }
        return;
    }
    {
        uint8_t plain[JNET_LINK_MAX_PAYLOAD];
        size_t plain_len = sizeof(plain);
        uint8_t control[JNET_LINK_MAX_FRAME];
        size_t control_len = sizeof(control);

        status = jnet_link_open(conn->link, data, len, plain, &plain_len);
        if (status != JNET_OK) {
            conn->failed = 1;
            return;
        }
        if (jnet_link_take_control(conn->link, control, &control_len) ==
                JNET_OK &&
            control_len != 0) {
            (void)udp_queue_message(conn, control, control_len);
        }
        if (plain_len != 0 && conn->cfg.on_message != NULL) {
            conn->cfg.on_message(conn->cfg.ctx, jnet_link_peer_id(conn->link),
                                 plain, plain_len);
        }
    }
}

static void udp_drain_reasm(udp_conn *conn)
{
    jnet_time_ms now = udp_now_ms();
    int progress;

    do {
        size_t i;
        uint32_t ack = 0;

        progress = 0;
        for (i = 0; i < UDP_REASM_SLOTS; ++i) {
            udp_reasm *seg = &conn->reasm[i];

            if (!seg->used || !seg->complete) {
                continue;
            }
            if (now < seg->ready_ms) {
                continue;
            }
            if (seg->seq < conn->rx_next) {
                udp_free_reasm(seg);
                progress = 1;
                continue;
            }
            if (seg->seq != conn->rx_next) {
                continue;
            }
            udp_deliver(conn, seg->data, seg->total_len);
            udp_free_reasm(seg);
            ++conn->rx_next;
            ack = conn->rx_next - 1u;
            progress = 1;
        }
        if (ack != 0) {
            udp_queue_ack(conn, ack, udp_build_sack(conn, ack));
        }
    } while (progress);
}

static void udp_handle_fragment(udp_conn *conn, const uint8_t *packet,
                                size_t len)
{
    uint32_t seq;
    uint16_t frag_idx;
    uint16_t frag_count;
    uint32_t total_len;
    const uint8_t *payload;
    size_t payload_len;
    size_t slot = UDP_REASM_SLOTS;
    udp_reasm *seg;
    size_t i;
    jnet_time_ms now = udp_now_ms();

    if (len < UDP_HEADER) {
        return;
    }
    seq = udp_rd32(packet + 16);
    frag_idx = udp_rd16(packet + 20);
    frag_count = udp_rd16(packet + 22);
    total_len = udp_rd32(packet + 24);
    payload = packet + UDP_HEADER;
    payload_len = len - UDP_HEADER;
    {
        uint32_t expected_frags = total_len == 0
                                      ? 1u
                                      : (total_len + UDP_FRAG_SIZE - 1u) /
                                            UDP_FRAG_SIZE;
        size_t off = (size_t)frag_idx * UDP_FRAG_SIZE;
        size_t expected_len;

        if (frag_count == 0 || frag_count > UDP_MAX_FRAGS ||
            frag_idx >= frag_count || total_len > UDP_MAX_MESSAGE ||
            frag_count != expected_frags) {
            return;
        }
        expected_len = total_len > off ? total_len - off : 0;
        if (expected_len > UDP_FRAG_SIZE) {
            expected_len = UDP_FRAG_SIZE;
        }
        if (payload_len != expected_len) {
            return;
        }
    }
    if (seq < conn->rx_next ||
        seq - conn->rx_next >= UDP_WINDOW) {
        if (seq < conn->rx_next) {
            ++conn->stats.duplicates;
            udp_queue_ack(conn, conn->rx_next - 1u,
                          udp_build_sack(conn, conn->rx_next - 1u));
        } else {
            ++conn->stats.dropped;
        }
        return;
    }
    for (i = 0; i < UDP_REASM_SLOTS; ++i) {
        if (conn->reasm[i].used && conn->reasm[i].seq == seq) {
            slot = i;
            break;
        }
    }
    if (slot == UDP_REASM_SLOTS) {
        for (i = 0; i < UDP_REASM_SLOTS; ++i) {
            if (!conn->reasm[i].used) {
                slot = i;
                break;
            }
        }
    }
    if (slot == UDP_REASM_SLOTS) {
        return;
    }
    seg = &conn->reasm[slot];
    if (!seg->used) {
        memset(seg, 0, sizeof(*seg));
        seg->used = 1;
        seg->seq = seq;
        seg->total_len = total_len;
        seg->frag_count = frag_count;
        seg->data = (uint8_t *)malloc(total_len != 0 ? total_len : 1u);
        if (seg->data == NULL) {
            memset(seg, 0, sizeof(*seg));
            return;
        }
    } else if (seg->total_len != total_len || seg->frag_count != frag_count) {
        return;
    }
    seg->last_ms = now;
    if ((seg->mask & ((uint64_t)1u << frag_idx)) != 0) {
        ++conn->stats.duplicates;
        if (seg->complete) {
            udp_queue_ack(conn, conn->rx_next - 1u,
                          udp_build_sack(conn, conn->rx_next - 1u));
        }
        return;
    }
    memcpy(seg->data + (size_t)frag_idx * UDP_FRAG_SIZE, payload, payload_len);
    seg->mask |= (uint64_t)1u << frag_idx;
    ++seg->frags;
    if (seg->frags == frag_count) {
        seg->complete = 1;
        udp_test_load();
        if (udp_test_delay_ms != 0) {
            seg->ready_ms = now + udp_test_delay_ms;
        }
        udp_drain_reasm(conn);
        if (seg->used && seg->complete && seg->seq > conn->rx_next) {
            udp_queue_ack(conn, conn->rx_next - 1u,
                          udp_build_sack(conn, conn->rx_next - 1u));
        }
        if (seg->ready_ms > now) {
            udp_arm_timer(conn);
        }
    }
}

static void udp_handle_ack(udp_conn *conn, const uint8_t *packet, size_t len)
{
    if (len < UDP_HEADER) {
        return;
    }
    if (conn->established) {
        if (len < UDP_HEADER + UDP_ACK_TAG ||
            packet[6] != UDP_ACK_AUTH_FLAG ||
            !jnet_link_ack_verify(conn->link, packet, UDP_HEADER,
                                  packet + UDP_HEADER)) {
            ++conn->stats.dropped;
            return;
        }
    }
    udp_ack_sent(conn, udp_rd32(packet + 16), udp_rd32(packet + 20));
}

#ifdef JNET_FUZZING
void jnet_udp_fuzz_ack(const uint8_t *data, size_t len)
{
    udp_conn conn;
    uint8_t packet[UDP_MAX_DATAGRAM];
    size_t i;

    if (len > sizeof(packet)) {
        len = sizeof(packet);
    }
    memset(&conn, 0, sizeof(conn));
    memset(packet, 0, sizeof(packet));
    if (data != NULL && len != 0) {
        memcpy(packet, data, len);
    }
    /* Populate a small TX window so arbitrary ACK/SACK values exercise the
     * cumulative and out-of-order bookkeeping, not just the length check. */
    for (i = 0; i < UDP_WINDOW; ++i) {
        conn.tx[i].used = 1;
        conn.tx[i].seq = (uint32_t)(i + 1u);
    }
    conn.tx_count = UDP_WINDOW;
    conn.tx_next = UDP_WINDOW;
    udp_handle_ack(&conn, packet, len);
}
#endif

static int udp_header_ok(udp_conn *conn, const uint8_t *packet, size_t len)
{
    if (len < UDP_HEADER || packet[0] != UDP_MAGIC0 ||
        packet[1] != UDP_MAGIC1 || packet[2] != UDP_MAGIC2 ||
        packet[3] != UDP_MAGIC3 || packet[4] != UDP_VERSION) {
        return 0;
    }
    return udp_rd64(packet + 8) == conn->conn_id;
}

static void udp_process_packet(udp_conn *conn, const uint8_t *packet,
                               size_t len)
{
    if (!udp_header_ok(conn, packet, len)) {
        ++conn->stats.dropped;
        return;
    }
    ++conn->stats.datagrams_received;
    conn->stats.bytes_received += len;
    conn->last_rx_ms = udp_now_ms();
    switch (packet[5]) {
    case UDP_TYPE_DATA:
        udp_handle_fragment(conn, packet, len);
        break;
    case UDP_TYPE_ACK:
        udp_handle_ack(conn, packet, len);
        break;
    default:
        break;
    }
}

static jnet_status udp_create_link(udp_conn *conn, int initiator)
{
    jnet_link_config config;

    config = jnet_link_config_default(conn->cfg.identity, initiator);
    if (conn->cfg.kem_alg != JNET_ALG_NONE) {
        config.kem_alg = conn->cfg.kem_alg;
    }
    if (conn->cfg.aead_alg != JNET_ALG_NONE) {
        config.aead_alg = conn->cfg.aead_alg;
    }
    if (conn->cfg.hash_alg != JNET_ALG_NONE) {
        config.hash_alg = conn->cfg.hash_alg;
    }
    if (conn->cfg.kdf_alg != JNET_ALG_NONE) {
        config.kdf_alg = conn->cfg.kdf_alg;
    }
    conn->link = NULL;
    return jnet_link_create(&config, &conn->link);
}

static void udp_new_conn_id(udp_conn *conn)
{
    if (jnet_crypto_random((uint8_t *)&conn->conn_id,
                           sizeof(conn->conn_id)) != JNET_OK ||
        conn->conn_id == 0) {
        conn->conn_id = (uint64_t)udp_now_ms() ^ (uint64_t)(uintptr_t)conn;
    }
    if (conn->conn_id == 0) {
        conn->conn_id = 1;
    }
}

static jnet_status udp_start_handshake(udp_conn *conn)
{
    uint8_t hello[JNET_LINK_MAX_HANDSHAKE];
    size_t hello_len = sizeof(hello);
    jnet_status status;

    if (conn->link != NULL) {
        jnet_link_destroy(conn->link);
        conn->link = NULL;
    }
    if (conn->outbound) {
        udp_new_conn_id(conn);
    }
    status = udp_create_link(conn, conn->outbound ? 1 : 0);
    if (status != JNET_OK) {
        return status;
    }
    conn->established = 0;
    conn->handshake_deadline = conn->cfg.handshake_timeout_ms != 0
                                   ? udp_now_ms() + conn->cfg.handshake_timeout_ms
                                   : 0;
    if (conn->outbound) {
        status = jnet_link_start(conn->link, hello, &hello_len);
        if (status != JNET_OK) {
            return status;
        }
        return udp_queue_message(conn, hello, hello_len);
    }
    return JNET_OK;
}

static void udp_conn_destroy(udp_conn *conn);

static void udp_cancel_ack(udp_conn *conn)
{
    jnet_reactor *reactor;

    if (conn == NULL) {
        return;
    }
    reactor = conn->listener != NULL ? conn->listener->cfg.reactor
                                     : conn->cfg.reactor;
    if (conn->ack_timer != 0) {
        (void)jnet_reactor_cancel_timer(reactor, conn->ack_timer);
        conn->ack_timer = 0;
    }
    conn->ack_pending = 0;
}

static void udp_fail(udp_conn *conn, int error)
{
    if (conn->closed) {
        return;
    }
    udp_cancel_ack(conn);
    conn->closed = 1;
    if (conn->cfg.on_close != NULL) {
        conn->cfg.on_close(conn->cfg.ctx, jnet_link_peer_id(conn->link), error);
    }
    if (conn->outbound) {
        conn->closed = 0;
        conn->failed = 0;
        conn->established = 0;
        udp_clear_queues(conn);
        conn->reconnect_delay_ms = conn->cfg.reconnect_ms != 0
                                       ? conn->cfg.reconnect_ms
                                       : 1000u;
        conn->retry_at = udp_now_ms() + conn->reconnect_delay_ms;
        udp_arm_timer(conn);
        return;
    }
    udp_conn_destroy(conn);
}

static void udp_timer_cb(void *ctx, jnet_reactor_handle handle);

static void udp_arm_timer(udp_conn *conn)
{
    if (conn->timer != 0 || conn->closed) {
        return;
    }
    (void)jnet_reactor_add_timer(conn->listener != NULL
                                     ? conn->listener->cfg.reactor
                                     : conn->cfg.reactor,
                                 UDP_TICK_MS, udp_timer_cb, conn, &conn->timer);
}

static void udp_tick(udp_conn *conn)
{
    jnet_time_ms now = udp_now_ms();
    size_t i;
    int pending = 0;

    if (conn->closed) {
        return;
    }
    if (conn->failed) {
        udp_fail(conn, JNET_ERR_PROTOCOL);
        return;
    }
    if (conn->outbound && conn->retry_at != 0 && now >= conn->retry_at) {
        conn->retry_at = 0;
        (void)udp_start_handshake(conn);
    }
    if (!conn->established && conn->handshake_deadline != 0 &&
        now >= conn->handshake_deadline) {
        udp_fail(conn, JNET_ERR_TIMEOUT);
        return;
    }
    if (conn->established && conn->cfg.idle_timeout_ms != 0 &&
        conn->last_rx_ms != 0 && now >= conn->last_rx_ms &&
        now - conn->last_rx_ms >= conn->cfg.idle_timeout_ms) {
        udp_fail(conn, JNET_ERR_TIMEOUT);
        return;
    }
    udp_drain_reasm(conn);
    for (i = 0; i < UDP_REASM_SLOTS; ++i) {
        const udp_reasm *seg = &conn->reasm[i];

        if (seg->used && seg->complete && now < seg->ready_ms) {
            pending = 1;
        }
    }
    if (conn->tx_count != 0) {
        udp_msg *msg;

        udp_pump_tx(conn);
        msg = udp_oldest_unacked(conn);
        pending = 1;
        if (msg != NULL && msg->sent_ms != 0 &&
            now - msg->sent_ms >= conn->rto_ms) {
            (void)udp_send_fragments(conn, msg);
            msg->sent_ms = now;
            ++msg->retries;
            ++conn->stats.retransmits;
            conn->rto_ms = conn->rto_ms * 2u;
            if (conn->rto_ms > UDP_MAX_RTO_MS) {
                conn->rto_ms = UDP_MAX_RTO_MS;
            }
        }
    }
    for (i = 0; i < UDP_REASM_SLOTS; ++i) {
        udp_reasm *seg = &conn->reasm[i];

        if (seg->used && now - seg->last_ms > UDP_REASM_TTL_MS) {
            if (!seg->complete) {
                ++conn->stats.dropped;
            }
            udp_free_reasm(seg);
        }
    }
    if (conn->established && conn->outbound &&
        conn->cfg.rekey_interval_ms != 0 && conn->last_rekey_ms != 0 &&
        now - conn->last_rekey_ms >= conn->cfg.rekey_interval_ms) {
        uint8_t control[JNET_LINK_MAX_FRAME];
        size_t control_len = sizeof(control);

        if (jnet_link_rekey_start(conn->link, control, &control_len) ==
                JNET_OK &&
            control_len != 0) {
            (void)udp_queue_message(conn, control, control_len);
        }
        conn->last_rekey_ms = now;
    }
    if (conn->established && conn->last_rekey_ms == 0) {
        conn->last_rekey_ms = now;
    }
    if (pending || !conn->established ||
        (conn->established && conn->cfg.idle_timeout_ms != 0)) {
        udp_arm_timer(conn);
    } else {
        conn->timer = 0;
    }
}

static void udp_timer_cb(void *ctx, jnet_reactor_handle handle)
{
    udp_conn *conn = (udp_conn *)ctx;

    (void)handle;
    conn->timer = 0;
    udp_tick(conn);
}

static void udp_read_socket(udp_conn *conn)
{
    uint8_t packet[UDP_MAX_DATAGRAM];

    for (;;) {
        size_t len = 0;
        jnet_status status;

        if (conn->listener != NULL) {
            break;
        }
        status = jnet_socket_read(conn->sock, packet, sizeof(packet), &len);
        if (status != JNET_OK) {
            break;
        }
        udp_process_packet(conn, packet, len);
    }
}

static void udp_read_cb(void *ctx, jnet_reactor_handle handle, int events)
{
    udp_conn *conn = (udp_conn *)ctx;

    (void)handle;
    if (events & JNET_REACTOR_ERROR) {
        udp_fail(conn, JNET_ERR_IO);
        return;
    }
    if (events & JNET_REACTOR_READ) {
        udp_read_socket(conn);
    }
}

static udp_conn *udp_conn_find(udp_listener *listener, const char *host,
                               uint16_t port)
{
    udp_conn *conn;

    for (conn = listener->conns; conn != NULL; conn = conn->next) {
        if (conn->port == port && strcmp(conn->host, host) == 0) {
            return conn;
        }
    }
    return NULL;
}

static void udp_conn_unlink(udp_conn *conn)
{
    udp_listener *listener = conn->listener;
    udp_conn **link;

    if (listener == NULL) {
        return;
    }
    link = &listener->conns;
    while (*link != NULL) {
        if (*link == conn) {
            *link = conn->next;
            conn->next = NULL;
            return;
        }
        link = &(*link)->next;
    }
}

static void udp_conn_destroy(udp_conn *conn)
{
    jnet_reactor *reactor = conn->listener != NULL ? conn->listener->cfg.reactor
                                                   : conn->cfg.reactor;

    conn->closed = 1;
    udp_cancel_ack(conn);
    if (conn->timer != 0) {
        (void)jnet_reactor_cancel_timer(reactor, conn->timer);
        conn->timer = 0;
    }
    if (conn->read_handle != 0) {
        (void)jnet_reactor_remove(reactor, conn->read_handle);
        conn->read_handle = 0;
    }
    if (conn->sock != JNET_SOCKET_INVALID) {
        jnet_socket_close(conn->sock);
        conn->sock = JNET_SOCKET_INVALID;
    }
    udp_clear_queues(conn);
    if (conn->link != NULL) {
        jnet_link_destroy(conn->link);
        conn->link = NULL;
    }
    if (conn->listener != NULL) {
        udp_conn_unlink(conn);
    }
    free(conn->pub);
    free(conn);
}

static jnet_status udp_inbound_conn(udp_listener *listener, const char *host,
                                    uint16_t port, uint64_t conn_id,
                                    const uint8_t *packet, size_t len)
{
    udp_conn *conn;
    jnet_transport_conn *pub;
    void *user_ctx;

    conn = (udp_conn *)calloc(1, sizeof(*conn));
    pub = (jnet_transport_conn *)calloc(1, sizeof(*pub));
    if (conn == NULL || pub == NULL) {
        free(conn);
        free(pub);
        return JNET_ERR_NOMEM;
    }
    conn->pub = pub;
    conn->listener = listener;
    conn->sock = JNET_SOCKET_INVALID;
    conn->conn_id = conn_id;
    conn->outbound = 0;
    conn->tx_next = 1;
    conn->rx_next = 1;
    conn->rto_ms = UDP_INIT_RTO_MS;
    conn->cfg.reactor = listener->cfg.reactor;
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
    snprintf(conn->host, sizeof(conn->host), "%s", host);
    conn->port = port;
    conn->handshake_deadline = listener->cfg.handshake_timeout_ms != 0
                                   ? udp_now_ms() + listener->cfg.handshake_timeout_ms
                                   : 0;
    if (udp_create_link(conn, 0) != JNET_OK) {
        udp_conn_destroy(conn);
        return JNET_ERR_IO;
    }
    pub->ops = jnet_transport_udp();
    pub->state = conn;
    user_ctx = listener->cfg.on_accept != NULL
                   ? listener->cfg.on_accept(listener->cfg.ctx, pub)
                   : NULL;
    if (user_ctx == NULL) {
        udp_conn_destroy(conn);
        return JNET_ERR_AGAIN;
    }
    conn->cfg.ctx = user_ctx;
    conn->next = listener->conns;
    listener->conns = conn;
    udp_arm_timer(conn);
    (void)packet;
    (void)len;
    return JNET_OK;
}

static void udp_listener_read(udp_listener *listener)
{
    uint8_t packet[UDP_MAX_DATAGRAM];

    for (;;) {
        char host[64];
        uint16_t port = 0;
        size_t len = 0;
        udp_conn *conn;
        uint64_t conn_id;
        jnet_status status = jnet_socket_recvfrom_addr(
            listener->sock, packet, sizeof(packet), &len, host, sizeof(host),
            &port);

        if (status != JNET_OK) {
            break;
        }
        if (len == sizeof(udp_punch_magic) &&
            memcmp(packet, udp_punch_magic, sizeof(udp_punch_magic)) == 0) {
            continue;
        }
        if (listener->stun_active && len >= 20u && (packet[0] & 0xC0u) == 0) {
            char mapped[64];
            uint16_t mapped_port = 0;

            if (jnet_stun_parse(packet, len, listener->stun_tid, mapped,
                                sizeof(mapped), &mapped_port) == JNET_OK) {
                snprintf(listener->stun_ip, sizeof(listener->stun_ip), "%s",
                         mapped);
                listener->stun_port = mapped_port;
                listener->stun_status = JNET_OK;
                listener->stun_active = 0;
            }
            continue;
        }
        if (len < UDP_HEADER || packet[0] != UDP_MAGIC0 ||
            packet[1] != UDP_MAGIC1 || packet[2] != UDP_MAGIC2 ||
            packet[3] != UDP_MAGIC3 || packet[4] != UDP_VERSION) {
            continue;
        }
        conn_id = udp_rd64(packet + 8);
        conn = udp_conn_find(listener, host, port);
        if (conn != NULL && conn_id != conn->conn_id &&
            packet[5] != UDP_TYPE_ACK) {
            udp_fail(conn, JNET_ERR_IO);
            conn = NULL;
        }
        if (packet[5] == UDP_TYPE_ACK) {
            if (conn != NULL) {
                udp_process_packet(conn, packet, len);
            }
            continue;
        }
        if (conn == NULL) {
            if (udp_inbound_conn(listener, host, port, conn_id, packet, len) !=
                JNET_OK) {
                continue;
            }
            conn = udp_conn_find(listener, host, port);
        }
        if (conn != NULL) {
            udp_process_packet(conn, packet, len);
        }
    }
}

static void udp_listener_cb(void *ctx, jnet_reactor_handle handle, int events)
{
    udp_listener *listener = (udp_listener *)ctx;

    (void)handle;
    if (events & JNET_REACTOR_READ) {
        udp_listener_read(listener);
    }
}

static jnet_status udp_listen(const jnet_transport_listen_config *config,
                              jnet_transport_listener **out,
                              uint16_t *bound_port)
{
    udp_listener *state;
    jnet_transport_listener *pub;
    jnet_status status;

    if (config == NULL || out == NULL) {
        return JNET_ERR_INVALID;
    }
    state = (udp_listener *)calloc(1, sizeof(*state));
    pub = (jnet_transport_listener *)calloc(1, sizeof(*pub));
    if (state == NULL || pub == NULL) {
        free(state);
        free(pub);
        return JNET_ERR_NOMEM;
    }
    state->pub = pub;
    state->cfg = *config;
    pub->ops = jnet_transport_udp();
    pub->state = state;
    state->sock = jnet_socket_create_udp();
    if (state->sock == JNET_SOCKET_INVALID) {
        free(pub);
        free(state);
        return JNET_ERR_IO;
    }
    (void)jnet_socket_set_nonblock(state->sock, 1);
    status = config->bind_any
                 ? jnet_socket_bind_any(state->sock, config->port, bound_port)
                 : jnet_socket_bind_loopback(state->sock, config->port,
                                             bound_port);
    if (status != JNET_OK) {
        jnet_socket_close(state->sock);
        free(pub);
        free(state);
        return status;
    }
    status = jnet_reactor_add(config->reactor, state->sock, JNET_REACTOR_READ,
                              udp_listener_cb, state, &state->handle);
    if (status != JNET_OK) {
        jnet_socket_close(state->sock);
        free(pub);
        free(state);
        return status;
    }
    *out = pub;
    return JNET_OK;
}

static jnet_status udp_listener_stun(jnet_transport_listener *pub,
                                     const char *server, uint16_t port,
                                     jnet_time_ms timeout_ms, char *ip,
                                     size_t ip_cap, uint16_t *mapped_port)
{
    udp_listener *listener;
    uint8_t request[20];
    char resolved[64];
    jnet_time_ms deadline;
    jnet_status status;

    if (pub == NULL || server == NULL || ip == NULL || mapped_port == NULL ||
        ip_cap < 16u) {
        return JNET_ERR_INVALID;
    }
    listener = (udp_listener *)pub->state;
    if (listener == NULL || listener->stun_active) {
        return JNET_ERR_AGAIN;
    }
    status = jnet_stun_resolve(server, resolved, sizeof(resolved));
    if (status != JNET_OK) {
        return status;
    }
    if (jnet_crypto_random(listener->stun_tid, sizeof(listener->stun_tid)) !=
        JNET_OK) {
        return JNET_ERR_IO;
    }
    request[0] = 0;
    request[1] = 1;
    request[2] = 0;
    request[3] = 0;
    udp_wr32(request + 4, 0x2112A442u);
    memcpy(request + 8, listener->stun_tid, sizeof(listener->stun_tid));
    listener->stun_status = JNET_ERR_AGAIN;
    listener->stun_active = 1;
    if (jnet_socket_sendto(listener->sock, request, sizeof(request), resolved,
                           port) != JNET_OK) {
        listener->stun_active = 0;
        return JNET_ERR_IO;
    }
    deadline = udp_now_ms() + (timeout_ms != 0 ? timeout_ms : 1000u);
    while (listener->stun_active && udp_now_ms() < deadline) {
        (void)jnet_reactor_run_once(listener->cfg.reactor, 50);
    }
    if (listener->stun_active) {
        listener->stun_active = 0;
        return JNET_ERR_TIMEOUT;
    }
    if (listener->stun_status != JNET_OK) {
        return listener->stun_status;
    }
    snprintf(ip, ip_cap, "%s", listener->stun_ip);
    *mapped_port = listener->stun_port;
    return JNET_OK;
}

static jnet_status udp_listener_punch(jnet_transport_listener *pub,
                                      const char *ip, uint16_t port)
{
    udp_listener *listener;

    if (pub == NULL || ip == NULL || port == 0) {
        return JNET_ERR_INVALID;
    }
    listener = (udp_listener *)pub->state;
    if (listener == NULL) {
        return JNET_ERR_INVALID;
    }
    return jnet_socket_sendto(listener->sock, udp_punch_magic,
                              sizeof(udp_punch_magic), ip, port);
}

static void udp_listener_destroy(jnet_transport_listener *listener)
{
    udp_listener *state;

    if (listener == NULL) {
        return;
    }
    state = (udp_listener *)listener->state;
    if (state == NULL) {
        free(listener);
        return;
    }
    if (state->handle != 0) {
        (void)jnet_reactor_remove(state->cfg.reactor, state->handle);
        state->handle = 0;
    }
    if (state->sock != JNET_SOCKET_INVALID) {
        jnet_socket_close(state->sock);
        state->sock = JNET_SOCKET_INVALID;
    }
    while (state->conns != NULL) {
        udp_conn_destroy(state->conns);
    }
    free(state->pub);
    free(state);
}

static jnet_status udp_connect_internal(
    const jnet_transport_conn_config *config, udp_listener *listener,
    jnet_transport_conn **out)
{
    udp_conn *conn;
    jnet_transport_conn *pub;
    jnet_reactor_handle handle = 0;
    uint16_t bound = 0;
    jnet_status status;

    if (config == NULL || out == NULL || config->host == NULL ||
        config->port == 0 || config->identity == NULL) {
        return JNET_ERR_INVALID;
    }
    conn = (udp_conn *)calloc(1, sizeof(*conn));
    pub = (jnet_transport_conn *)calloc(1, sizeof(*pub));
    if (conn == NULL || pub == NULL) {
        free(conn);
        free(pub);
        return JNET_ERR_NOMEM;
    }
    conn->pub = pub;
    conn->listener = listener;
    conn->cfg = *config;
    conn->outbound = 1;
    conn->sock = JNET_SOCKET_INVALID;
    conn->tx_next = 1;
    conn->rx_next = 1;
    conn->rto_ms = UDP_INIT_RTO_MS;
    snprintf(conn->host, sizeof(conn->host), "%s", config->host);
    conn->port = config->port;
    if (jnet_crypto_random((uint8_t *)&conn->conn_id,
                           sizeof(conn->conn_id)) != JNET_OK) {
        conn->conn_id = (uint64_t)udp_now_ms() ^ (uint64_t)(uintptr_t)conn;
    }
    if (conn->conn_id == 0) {
        conn->conn_id = 1;
    }
    if (listener != NULL) {
        conn->next = listener->conns;
        listener->conns = conn;
    } else {
        conn->sock = jnet_socket_create_udp();
        if (conn->sock == JNET_SOCKET_INVALID) {
            free(pub);
            free(conn);
            return JNET_ERR_IO;
        }
        (void)jnet_socket_set_nonblock(conn->sock, 1);
        status = jnet_socket_bind_any(conn->sock, 0, &bound);
        if (status == JNET_OK) {
            status = jnet_socket_connect(conn->sock, config->host,
                                         config->port);
        }
        if (status != JNET_OK) {
            jnet_socket_close(conn->sock);
            free(pub);
            free(conn);
            return status;
        }
        status = jnet_reactor_add(config->reactor, conn->sock,
                                  JNET_REACTOR_READ, udp_read_cb, conn,
                                  &handle);
        if (status != JNET_OK) {
            jnet_socket_close(conn->sock);
            free(pub);
            free(conn);
            return status;
        }
        conn->read_handle = handle;
    }
    pub->ops = jnet_transport_udp();
    pub->state = conn;
    status = udp_create_link(conn, 1);
    if (status != JNET_OK) {
        udp_conn_destroy(conn);
        return status;
    }
    {
        uint8_t hello[JNET_LINK_MAX_HANDSHAKE];
        size_t hello_len = sizeof(hello);

        if (jnet_link_start(conn->link, hello, &hello_len) != JNET_OK ||
            udp_queue_message(conn, hello, hello_len) != JNET_OK) {
            udp_conn_destroy(conn);
            return JNET_ERR_IO;
        }
    }
    conn->handshake_deadline = config->handshake_timeout_ms != 0
                                   ? udp_now_ms() + config->handshake_timeout_ms
                                   : 0;
    udp_arm_timer(conn);
    *out = pub;
    return JNET_OK;
}

static jnet_status udp_connect(const jnet_transport_conn_config *config,
                               jnet_transport_conn **out)
{
    return udp_connect_internal(config, NULL, out);
}

static jnet_status udp_listener_connect(jnet_transport_listener *listener,
                                        const jnet_transport_conn_config *config,
                                        jnet_transport_conn **out)
{
    if (listener == NULL || listener->state == NULL) {
        return JNET_ERR_INVALID;
    }
    return udp_connect_internal(config, (udp_listener *)listener->state, out);
}

static void udp_conn_destroy_public(jnet_transport_conn *conn)
{
    if (conn != NULL && conn->state != NULL) {
        udp_conn_destroy((udp_conn *)conn->state);
    }
}

static jnet_status udp_conn_send(jnet_transport_conn *conn, const uint8_t *data,
                                 size_t len)
{
    udp_conn *state;

    if (conn == NULL || conn->state == NULL ||
        (data == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    state = (udp_conn *)conn->state;
    if (!state->established || state->closed) {
        return JNET_ERR_AGAIN;
    }
    /* Do not advance the link send counter unless the encrypted frame can be
     * queued. The node retries the plaintext on AGAIN; re-encrypting after a
     * failed queue would leave a counter gap and the peer would reject every
     * later frame as a protocol violation. */
    if (state->tx_count >= UDP_WINDOW) {
        return JNET_ERR_AGAIN;
    }
    {
        uint8_t frame[JNET_LINK_MAX_FRAME];
        size_t frame_len = sizeof(frame);
        jnet_status status = jnet_link_send(state->link, data, len, frame,
                                            &frame_len);

        if (status != JNET_OK) {
            return status;
        }
        return udp_queue_message(state, frame, frame_len);
    }
}

static jnet_status udp_conn_keepalive(jnet_transport_conn *conn)
{
    udp_conn *state;
    uint8_t frame[JNET_LINK_MAX_FRAME];
    size_t frame_len = sizeof(frame);
    jnet_status status;

    if (conn == NULL || conn->state == NULL) {
        return JNET_ERR_INVALID;
    }
    state = (udp_conn *)conn->state;
    if (!state->established || state->closed || state->link == NULL) {
        return JNET_ERR_AGAIN;
    }
    if (state->tx_count >= UDP_WINDOW) {
        return JNET_ERR_AGAIN;
    }
    status = jnet_link_send(state->link, NULL, 0, frame, &frame_len);
    if (status != JNET_OK) {
        return status;
    }
    return udp_queue_message(state, frame, frame_len);
}

static const jnet_node_id *udp_conn_peer_id(const jnet_transport_conn *conn)
{
    const udp_conn *state;

    if (conn == NULL || conn->state == NULL) {
        return NULL;
    }
    state = (const udp_conn *)conn->state;
    return state->link != NULL ? jnet_link_peer_id(state->link) : NULL;
}

static uint16_t udp_conn_epoch(const jnet_transport_conn *conn)
{
    const udp_conn *state;

    if (conn == NULL || conn->state == NULL) {
        return 0;
    }
    state = (const udp_conn *)conn->state;
    return state->link != NULL ? jnet_link_epoch(state->link) : 0;
}

static jnet_status udp_conn_peer_key(const jnet_transport_conn *conn,
                                     uint8_t *sig_pk, size_t *sig_len,
                                     uint8_t *pq_pk, size_t *pq_len)
{
    const udp_conn *state;

    if (conn == NULL || conn->state == NULL) {
        return JNET_ERR_INVALID;
    }
    state = (const udp_conn *)conn->state;
    if (state->link == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return jnet_link_peer_key(state->link, sig_pk, sig_len, pq_pk, pq_len);
}

static void udp_conn_stats(const jnet_transport_conn *conn,
                           jnet_transport_stats *out)
{
    const udp_conn *state;

    memset(out, 0, sizeof(*out));
    if (conn == NULL || conn->state == NULL) {
        return;
    }
    state = (const udp_conn *)conn->state;
    *out = state->stats;
}

static int udp_conn_reconnecting(const jnet_transport_conn *conn)
{
    const udp_conn *state;

    if (conn == NULL || conn->state == NULL) {
        return 0;
    }
    state = (const udp_conn *)conn->state;
    return state->outbound;
}

static jnet_status udp_conn_remote_addr(const jnet_transport_conn *conn,
                                        char *ip, size_t ip_cap,
                                        uint16_t *port)
{
    const udp_conn *state;

    if (conn == NULL || conn->state == NULL || ip == NULL || ip_cap == 0 ||
        port == NULL) {
        return JNET_ERR_INVALID;
    }
    state = (const udp_conn *)conn->state;
    if (state->host[0] == '\0' || state->port == 0) {
        return JNET_ERR_NOT_FOUND;
    }
    snprintf(ip, ip_cap, "%s", state->host);
    *port = state->port;
    return JNET_OK;
}

static const jnet_transport_ops udp_ops = {
    "udp",
    JNET_TRANSPORT_ABI_VERSION,
    JNET_TRANSPORT_UDP,
    udp_listen,
    udp_listener_destroy,
    udp_listener_stun,
    udp_listener_connect,
    udp_listener_punch,
    udp_connect,
    udp_conn_destroy_public,
    udp_conn_send,
    udp_conn_keepalive,
    udp_conn_peer_id,
    udp_conn_epoch,
    udp_conn_peer_key,
    udp_conn_stats,
    udp_conn_reconnecting,
    udp_conn_remote_addr
};

const jnet_transport_ops *jnet_transport_udp(void)
{
    return &udp_ops;
}
