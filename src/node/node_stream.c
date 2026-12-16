#include "node_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

void node_stream_destroy(jnet_node_stream *stream)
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
    if (stream->tx_sent_len != 0 || stream->tx_len != 0) {
        return;
    }
    if (stream->state == JNET_NODE_STREAM_CLOSING) {
        if (!stream->fin_sent) {
            (void)node_stream_send_raw(stream, NODE_STREAM_FIN,
                                       stream->tx_base_seq, stream->rx_seq,
                                       NULL, 0);
            stream->fin_sent = 1;
            stream->last_tx_ms = now;
        } else if (now - stream->last_tx_ms >= NODE_STREAM_RETRY_MS) {
            (void)node_stream_send_raw(stream, NODE_STREAM_FIN,
                                       stream->tx_base_seq, stream->rx_seq,
                                       NULL, 0);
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

typedef struct node_stream_gap {
    uint32_t seq;
    size_t off;
    size_t len;
} node_stream_gap;

static void node_stream_store_ooo(jnet_node_stream *stream, uint32_t seq,
                                  const uint8_t *data, size_t len)
{
    node_stream_gap gaps[NODE_STREAM_MAX_OOO + 1u];
    uint8_t *allocs[NODE_STREAM_MAX_OOO + 1u];
    size_t gap_count = 0;
    size_t free_slots = 0;
    size_t total = 0;
    uint64_t cursor;
    uint64_t end;
    size_t i;

    if (len == 0 || seq <= stream->rx_seq ||
        seq - stream->rx_seq >= NODE_STREAM_RX_BYTES ||
        stream->ooo_bytes > NODE_STREAM_RX_BYTES ||
        len > NODE_STREAM_RX_BYTES - stream->ooo_bytes) {
        return;
    }
    cursor = seq;
    end = (uint64_t)seq + (uint64_t)len;
    while (cursor < end) {
        int covered = 0;
        uint64_t next_stop = end;

        for (i = 0; i < NODE_STREAM_MAX_OOO; ++i) {
            const node_stream_ooo *seg = &stream->ooo[i];
            uint64_t s;
            uint64_t e;

            if (!seg->used) {
                continue;
            }
            s = seg->seq;
            e = s + seg->len;
            if (e <= cursor) {
                continue;
            }
            if (s <= cursor) {
                if (e > cursor) {
                    cursor = e;
                    covered = 1;
                    break;
                }
            } else if (s < next_stop) {
                next_stop = s;
            }
        }
        if (covered) {
            continue;
        }
        if (next_stop > end) {
            next_stop = end;
        }
        if (next_stop > cursor) {
            size_t n = (size_t)(next_stop - cursor);

            if (gap_count >= NODE_STREAM_MAX_OOO + 1u ||
                n > NODE_STREAM_RX_BYTES - total) {
                return;
            }
            gaps[gap_count].seq = (uint32_t)cursor;
            gaps[gap_count].off = (size_t)(cursor - seq);
            gaps[gap_count].len = n;
            total += n;
            ++gap_count;
        }
        cursor = next_stop;
    }
    if (gap_count == 0) {
        return;
    }
    for (i = 0; i < NODE_STREAM_MAX_OOO; ++i) {
        if (!stream->ooo[i].used) {
            ++free_slots;
        }
    }
    if (free_slots < gap_count || total > NODE_STREAM_RX_BYTES - stream->ooo_bytes) {
        return;
    }
    for (i = 0; i < gap_count; ++i) {
        allocs[i] = (uint8_t *)malloc(gaps[i].len);
        if (allocs[i] == NULL) {
            size_t j;

            for (j = 0; j < i; ++j) {
                free(allocs[j]);
            }
            return;
        }
        memcpy(allocs[i], data + gaps[i].off, gaps[i].len);
    }
    for (i = 0; i < gap_count; ++i) {
        size_t slot = NODE_STREAM_MAX_OOO;

        for (size_t j = 0; j < NODE_STREAM_MAX_OOO; ++j) {
            if (!stream->ooo[j].used) {
                slot = j;
                break;
            }
        }
        if (slot == NODE_STREAM_MAX_OOO) {
            /* Delivery of previous gaps may have changed occupancy. Store what
             * still fits; a sender retransmission fills the rest. */
            free(allocs[i]);
            continue;
        }
        stream->ooo[slot].used = 1;
        stream->ooo[slot].seq = gaps[i].seq;
        stream->ooo[slot].len = (uint16_t)gaps[i].len;
        stream->ooo[slot].data = allocs[i];
        stream->ooo_bytes += gaps[i].len;
    }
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
    if (rwnd > NODE_STREAM_TX_BYTES) {
        rwnd = NODE_STREAM_TX_BYTES;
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
        /*
         * Segments are acknowledged as whole units. If a peer ACKs in the
         * middle of an outstanding segment, pull the cumulative ACK back to
         * that segment's start instead of shifting it below zero.
         */
        for (i = 0; i < NODE_STREAM_MAX_SEGMENTS; ++i) {
            node_stream_txseg *seg = &stream->txsegs[i];

            if (seg->used && seg->off < consumed &&
                seg->off + seg->len > consumed) {
                consumed = seg->off;
                break;
            }
        }
        if (consumed == 0) {
            return;
        }
        ack_seq = stream->tx_base_seq + (uint32_t)consumed;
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
            } else if (seg->off >= consumed) {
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

static void node_stream_maybe_finish_remote(jnet_node_stream *stream)
{
    if (!stream->remote_fin || stream->remote_closed ||
        stream->state == JNET_NODE_STREAM_RESET) {
        return;
    }
    if (stream->rx_seq < stream->remote_fin_seq) {
        node_stream_drain_ooo(stream);
        if (stream->rx_seq < stream->remote_fin_seq) {
            return;
        }
    }
    stream->remote_closed = 1;
    stream->state = JNET_NODE_STREAM_CLOSED;
    (void)node_stream_send_raw(stream, NODE_STREAM_FIN_ACK, 0,
                               stream->rx_seq, NULL, 0);
    node_stream_notify(stream);
}

void node_stream_tick(jnet_node *node, jnet_time_ms now)
{
    size_t i;

    for (i = 0; i < JNET_NODE_MAX_STREAMS; ++i) {
        if (node->streams[i] != NULL) {
            jnet_node_stream *stream = node->streams[i];

            if (stream->state == JNET_NODE_STREAM_SYN_SENT ||
                stream->state == JNET_NODE_STREAM_OPENING) {
                if (now >= stream->last_rx_ms &&
                    now - stream->last_rx_ms >= NODE_STREAM_OPEN_TIMEOUT_MS) {
                    (void)node_stream_send_raw(stream, NODE_STREAM_RST, 0, 0,
                                               NULL, 0);
                    stream->state = JNET_NODE_STREAM_RESET;
                    stream->remote_closed = 1;
                    node_stream_notify(stream);
                } else {
                    node_stream_pump(stream, now);
                }
                continue;
            }
            if ((stream->state == JNET_NODE_STREAM_OPEN ||
                 stream->state == JNET_NODE_STREAM_CLOSING) &&
                node->cfg.stream_idle_ms != 0 &&
                now >= stream->last_rx_ms &&
                now - stream->last_rx_ms > node->cfg.stream_idle_ms) {
                (void)node_stream_send_raw(stream, NODE_STREAM_RST, 0, 0,
                                           NULL, 0);
                stream->state = JNET_NODE_STREAM_RESET;
                stream->remote_closed = 1;
                node_stream_notify(stream);
            } else {
                node_stream_maybe_finish_remote(stream);
                node_stream_pump(stream, now);
            }
        }
    }
}

int node_stream_input(jnet_node *node, const jnet_node_id *peer,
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
        node_stream_maybe_finish_remote(stream);
        break;
    case NODE_STREAM_ACK:
        node_stream_handle_ack(stream, ack,
                               data + NODE_STREAM_FRAME_HEADER, plen,
                               node->now_ms);
        node_stream_maybe_finish_remote(stream);
        break;
    case NODE_STREAM_FIN:
        if (stream->state == JNET_NODE_STREAM_RESET) {
            break;
        }
        if (stream->state == JNET_NODE_STREAM_CLOSED) {
            (void)node_stream_send_raw(stream, NODE_STREAM_FIN_ACK, 0,
                                       stream->rx_seq, NULL, 0);
            break;
        }
        stream->remote_fin = 1;
        stream->remote_fin_seq = seq;
        if (stream->rx_seq >= seq) {
            node_stream_maybe_finish_remote(stream);
        } else {
            /* FIN arrived before a trailing data segment; wait for the gap
             * and only then acknowledge the close. */
            node_stream_send_ack(stream);
        }
        break;
    case NODE_STREAM_FIN_ACK:
        if (stream->state == JNET_NODE_STREAM_CLOSING) {
            stream->state = JNET_NODE_STREAM_CLOSED;
            stream->remote_closed = 1;
            node_stream_notify(stream);
        }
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
    uint32_t parity;

    if (node == NULL || dst == NULL || out == NULL) {
        return JNET_ERR_INVALID;
    }
    /* Both directions may open streams at the same time. Split ids by the
     * deterministic lower-id role so an incoming OPEN cannot collide with an
     * outgoing stream that happens to use the same number. */
    parity = memcmp(node->self.bytes, dst->bytes, JNET_NODE_ID_SIZE) < 0
                 ? 0u
                 : 1u;
    id = node->next_stream_id + 1u;
    while (id == 0 || (id & 1u) != parity) {
        ++id;
    }
    node->next_stream_id = id;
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
