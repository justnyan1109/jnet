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
#endif

#include "node_internal.h"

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

jnet_time_ms node_now(const jnet_node *node)
{
    return node->tick_seen ? node->now_ms : node_clock_ms();
}

uint8_t node_packet_class(const uint8_t *data, size_t len)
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

jnet_status node_dispatch(jnet_node *node,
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


uint64_t node_read_u64(const uint8_t *p)
{
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}

void node_write_u64(uint8_t *p, uint64_t value)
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

uint16_t node_get_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

void node_put_u16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

size_t node_build_key_record(const uint8_t *sig, size_t sig_len,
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

int node_handle_app(jnet_node *node, const jnet_node_id *src,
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
        ++node->keys_seen;
        if (!node_rate_allow(&node->key_rate, node->cfg.rate_limit_key_pps,
                             node_now(node))) {
            ++node->keys_dropped;
            return 1;
        }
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

int node_has_peer_link(const jnet_node *node,
                       const jnet_node_id *peer)
{
    size_t i;

    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        const node_link *link = &node->links[i];

        if (link->used && link->up && link->has_peer &&
            jnet_node_id_equal(&link->peer, peer)) {
            return 1;
        }
    }
    return 0;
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

uint16_t node_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

uint16_t node_next_xid(jnet_node *node)
{
    for (;;) {
        ++node->xid;
        if (node->xid != 0) {
            return node->xid;
        }
    }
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

static jnet_status node_rawq_push(jnet_node *node, const jnet_node_id *dst,
                                  const uint8_t *data, size_t len)
{
    node_rawq_entry *entry;
    uint8_t *copy;

    if (node->rawq_count >= NODE_MAX_RAWQ ||
        node->rawq_bytes > NODE_RAWQ_BYTES ||
        len > NODE_RAWQ_BYTES - node->rawq_bytes) {
        return JNET_ERR_FULL;
    }
    copy = (uint8_t *)malloc(len != 0 ? len : 1u);
    if (copy == NULL) {
        return JNET_ERR_NOMEM;
    }
    if (len != 0) {
        memcpy(copy, data, len);
    }
    entry = &node->rawq[node->rawq_tail];
    entry->used = 1;
    entry->dst = *dst;
    entry->data = copy;
    entry->len = len;
    node->rawq_tail = (node->rawq_tail + 1u) % NODE_MAX_RAWQ;
    ++node->rawq_count;
    node->rawq_bytes += len;
    return JNET_OK;
}

jnet_status node_send_raw(jnet_node *node, const jnet_node_id *dst,
                                 const uint8_t *data, size_t len)
{
    jnet_route_event event;
    uint64_t t0 = JNET_PROF_T0();
    jnet_status status;

    if (node->dispatching) {
        return node_rawq_push(node, dst, data, len);
    }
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

void node_rawq_flush(jnet_node *node)
{
    while (node->rawq_count != 0) {
        node_rawq_entry *entry = &node->rawq[node->rawq_head];
        jnet_status status;
        size_t len;

        if (node->dispatching) {
            return;
        }
        status = node_send_raw(node, &entry->dst, entry->data, entry->len);
        if (status == JNET_ERR_AGAIN) {
            return;
        }
        len = entry->len;
        free(entry->data);
        memset(entry, 0, sizeof(*entry));
        node->rawq_bytes -= len;
        node->rawq_head = (node->rawq_head + 1u) % NODE_MAX_RAWQ;
        --node->rawq_count;
    }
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
        out->inbound = link->outbound ? 0 : 1;
        if (link->conn != NULL) {
            out->epoch = jnet_transport_epoch(link->conn);
            jnet_transport_get_stats(link->conn, &out->transport_stats);
            if (jnet_transport_remote_addr(link->conn, out->remote_ip,
                                           sizeof(out->remote_ip),
                                           &out->remote_port) != JNET_OK) {
                out->remote_ip[0] = '\0';
                out->remote_port = 0;
            }
        }
        if (out->remote_ip[0] == '\0' && link->host[0] != '\0') {
            size_t n = strlen(link->host);

            if (n >= sizeof(out->remote_ip)) {
                n = sizeof(out->remote_ip) - 1;
            }
            memcpy(out->remote_ip, link->host, n);
            out->remote_ip[n] = '\0';
            out->remote_port = link->port;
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
