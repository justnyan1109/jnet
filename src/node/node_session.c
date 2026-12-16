#include "node_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "jnet/profile.h"
#include "jnet/trace.h"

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

void node_session_release(jnet_node *node, node_session *session,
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

void node_handle_payload(jnet_node *node, const jnet_node_id *src,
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

    if (data == NULL || len < NODE_FRAG_HEADER ||
        data[0] != NODE_FRAG_MAGIC0 || data[1] != NODE_FRAG_MAGIC1 ||
        data[2] != NODE_FRAG_MAGIC2 || data[3] != NODE_FRAG_MAGIC3 ||
        data[4] != NODE_FRAG_VERSION) {
        return;
    }
    kind = data[5];
    xid = node_u16(data + 6);
    total = node_u16(data + 8);
    offset = node_u16(data + 10);
    chunk_len = len - NODE_FRAG_HEADER;
    {
        size_t expected_len;

        if ((kind != NODE_FRAG_KIND_CTRL && kind != NODE_FRAG_KIND_DATA) ||
            total == 0 || total > NODE_FRAG_MAX_TOTAL ||
            offset >= total || chunk_len == 0 ||
            chunk_len > NODE_FRAG_CHUNK ||
            offset % NODE_FRAG_CHUNK != 0) {
            return;
        }
        expected_len = total - offset;
        if (expected_len > NODE_FRAG_CHUNK) {
            expected_len = NODE_FRAG_CHUNK;
        }
        /* Sender uses fixed-size, non-overlapping chunks. Requiring exact
         * lengths turns malformed partial overlaps into drops instead of
         * corrupting or double-counting reassembly bytes. */
        if (chunk_len != expected_len) {
            return;
        }
    }
    assembly = node_assembly_get(node, src, kind, xid, total, now);
    if (assembly == NULL) {
        return;
    }
    for (i = 0; i < assembly->frag.count; ++i) {
        if (assembly->frag.off[i] == offset) {
            duplicate = 1;
            break;
        }
    }
    if (duplicate) {
        return;
    }
    if (offset / NODE_FRAG_CHUNK >= NODE_FRAG_MAX_CHUNKS ||
        assembly->frag.count >= NODE_FRAG_MAX_CHUNKS) {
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

void node_sessions_tick(jnet_node *node, jnet_time_ms now)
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
        if (session->established && !session->pending_valid) {
            uint8_t out[JNET_SESSION_MAX_HANDSHAKE];
            size_t out_len = sizeof(out);

            if (jnet_session_ratchet_retransmit(session->sess, out, &out_len) ==
                    JNET_OK &&
                out_len != 0) {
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

jnet_status jnet_node_send_channel_batch(jnet_node *node,
                                         const jnet_node_id *dst,
                                         const jnet_channel_msg *msgs,
                                         size_t count)
{
    const size_t cap = JNET_SESSION_MAX_PAYLOAD - NODE_CHANNEL_HEADER;
    uint8_t *frame;
    size_t total = NODE_BATCH_HEADER;
    size_t i;
    jnet_status status;

    if (node == NULL || dst == NULL || msgs == NULL || count == 0 ||
        count > NODE_BATCH_MAX) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < count; ++i) {
        const jnet_channel_msg *msg = &msgs[i];

        if (msg->channel == JNET_CHANNEL_RAW ||
            msg->channel == JNET_NODE_CHANNEL_BATCH ||
            (msg->data == NULL && msg->len != 0) ||
            msg->len > 0xffffu || total > cap ||
            4u + msg->len > cap - total) {
            return JNET_ERR_LIMIT;
        }
        total += 4u + msg->len;
    }
    frame = (uint8_t *)malloc(total);
    if (frame == NULL) {
        return JNET_ERR_NOMEM;
    }
    frame[0] = NODE_BATCH_MAGIC0;
    frame[1] = NODE_BATCH_MAGIC1;
    frame[2] = NODE_BATCH_MAGIC2;
    frame[3] = NODE_BATCH_MAGIC3;
    node_put_u16(frame + 4, (uint16_t)count);
    {
        size_t pos = NODE_BATCH_HEADER;

        for (i = 0; i < count; ++i) {
            const jnet_channel_msg *msg = &msgs[i];

            node_put_u16(frame + pos, msg->channel);
            node_put_u16(frame + pos + 2u, (uint16_t)msg->len);
            pos += 4u;
            if (msg->len != 0) {
                memcpy(frame + pos, msg->data, msg->len);
                pos += msg->len;
            }
        }
    }
    status = jnet_node_send_channel(node, dst, JNET_NODE_CHANNEL_BATCH, frame,
                                    total);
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
    {
        jnet_status status = jnet_node_send_channel(
            node, dst, JNET_NODE_CHANNEL_CANDIDATE, payload,
            5u + ip_len + 2u);

        if (status == JNET_OK) {
            ++node->nat_stats.candidates_sent;
        }
        return status;
    }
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
    {
        jnet_status status = jnet_node_send_channel(
            node, dst, JNET_NODE_CHANNEL_CANDIDATE, payload,
            2u + ip_len + 2u);

        if (status == JNET_OK) {
            ++node->nat_stats.candidates_sent;
        }
        return status;
    }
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

jnet_status jnet_node_app_input(jnet_node *node, const jnet_node_id *src,
                                const uint8_t *data, size_t len)
{
    if (node == NULL || src == NULL || (data == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    (void)node_handle_app(node, src, &node->self, data, len, 0);
    return JNET_OK;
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
void node_e2e_flush(jnet_node *node, jnet_time_ms now)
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

            /* A transient route/session state must not drop an application
             * message. Keep it until the e2e TTL expires. */
            if (status == JNET_ERR_AGAIN || status == JNET_ERR_FULL ||
                status == JNET_ERR_NO_ROUTE || status == JNET_ERR_TIMEOUT ||
                status == JNET_ERR_IO) {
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
