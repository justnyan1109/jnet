#include "node_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

int node_is_ctl_request(const uint8_t *data, size_t len)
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

int node_ctl_authorized(const jnet_node *node, const uint8_t *data,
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

static int node_ctl_build(jnet_node *node)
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
        return 0;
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
    node->ctl_resp_len = pos;
    return 1;
}

void node_ctl_stats(jnet_node *node, const jnet_node_id *src,
                           int via_session)
{
    size_t tail;

    if (node == NULL || src == NULL ||
        node->ctl_queue_count >= NODE_MAX_CTL_QUEUE) {
        return;
    }
    tail = node->ctl_queue_tail;
    node->ctl_queue_src[tail] = *src;
    node->ctl_queue_e2e[tail] = via_session ? 1u : 0u;
    node->ctl_queue_tail = (tail + 1u) % NODE_MAX_CTL_QUEUE;
    ++node->ctl_queue_count;
}

/* Build one queued response into the single response buffer when free. */
void node_ctl_flush(jnet_node *node)
{
    if (node == NULL) {
        return;
    }
    while (!node->ctl_resp_pending && node->ctl_queue_count != 0) {
        size_t head = node->ctl_queue_head;

        node->ctl_resp_dst = node->ctl_queue_src[head];
        node->ctl_resp_e2e = node->ctl_queue_e2e[head] != 0;
        node->ctl_queue_head = (head + 1u) % NODE_MAX_CTL_QUEUE;
        --node->ctl_queue_count;
        if (node_ctl_build(node)) {
            node->ctl_resp_pending = 1;
            return;
        }
    }
}
