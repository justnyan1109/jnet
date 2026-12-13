#include "node_internal.h"

#include <stdio.h>
#include <string.h>

static uint32_t node_candidate_rank(const node_candidate *slot)
{
    /* Direct paths always beat relay candidates, even if the relay has a
     * numerically lower priority. */
    uint32_t base = slot->kind == JNET_NODE_CANDIDATE_RELAY ? 100000u : 0u;

    return base + slot->priority;
}

static int node_nat_rate_allow(jnet_node *node, jnet_time_ms now)
{
    uint32_t pps = node->cfg.rate_limit_candidate_pps;

    if (pps == 0) {
        return 1;
    }
    if (node->candidate_last_ms == 0) {
        node->candidate_last_ms = now;
        node->candidate_tokens = pps;
    } else if (now > node->candidate_last_ms) {
        uint64_t elapsed = now - node->candidate_last_ms;
        uint64_t add = (elapsed * pps) / 1000u;

        if (add != 0) {
            uint64_t total = (uint64_t)node->candidate_tokens + add;

            node->candidate_tokens = total > pps ? pps : (uint32_t)total;
            node->candidate_last_ms += (jnet_time_ms)((add * 1000u) / pps);
        }
    }
    if (node->candidate_tokens == 0) {
        return 0;
    }
    --node->candidate_tokens;
    return 1;
}

static void node_nat_seen_mark(jnet_node *node, const jnet_node_id *peer,
                               jnet_time_ms now)
{
    node_nat_seen *spare = NULL;
    node_nat_seen *oldest = NULL;
    size_t i;

    for (i = 0; i < NODE_MAX_NAT_SEEN; ++i) {
        node_nat_seen *seen = &node->nat_seen[i];

        if (!seen->used) {
            if (spare == NULL) {
                spare = seen;
            }
            continue;
        }
        if (jnet_node_id_equal(&seen->peer, peer)) {
            seen->expires = now + NODE_CANDIDATE_TTL_MS;
            return;
        }
        if (oldest == NULL || seen->expires < oldest->expires) {
            oldest = seen;
        }
    }
    if (spare == NULL) {
        spare = oldest;
    }
    if (spare == NULL) {
        return;
    }
    spare->used = 1;
    spare->peer = *peer;
    spare->expires = now + NODE_CANDIDATE_TTL_MS;
}

jnet_node_nat_state jnet_node_nat_peer_state(const jnet_node *node,
                                             const jnet_node_id *peer)
{
    jnet_time_ms now;
    size_t i;

    if (node == NULL || peer == NULL) {
        return JNET_NAT_IDLE;
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        const node_link *link = &node->links[i];

        if (link->used && link->up && link->has_peer &&
            jnet_node_id_equal(&link->peer, peer)) {
            return JNET_NAT_CONNECTED;
        }
    }
    now = node_now(node);
    for (i = 0; i < NODE_MAX_NAT_SEEN; ++i) {
        const node_nat_seen *seen = &node->nat_seen[i];

        if (seen->used && now < seen->expires &&
            jnet_node_id_equal(&seen->peer, peer)) {
            return JNET_NAT_CHECKING;
        }
    }
    if (jnet_node_has_route(node, peer)) {
        return JNET_NAT_RELAY;
    }
    return JNET_NAT_IDLE;
}

void node_nat_input(jnet_node *node, const jnet_node_id *peer,
                                 const uint8_t *data, size_t len)
{
    jnet_node_candidate cand;
    size_t ip_len;
    size_t ip_off;

    if (node == NULL || peer == NULL || data == NULL || len < 4u) {
        return;
    }
    ++node->nat_stats.candidates_seen;
    if (!node_nat_rate_allow(node, node_now(node))) {
        ++node->nat_stats.candidates_dropped;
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
    node_nat_seen_mark(node, peer, node_now(node));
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

void node_nat_tick(jnet_node *node, jnet_time_ms now)
{
    size_t i;

    for (i = 0; i < NODE_MAX_NAT_SEEN; ++i) {
        if (node->nat_seen[i].used && now >= node->nat_seen[i].expires) {
            node->nat_seen[i].used = 0;
        }
    }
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
