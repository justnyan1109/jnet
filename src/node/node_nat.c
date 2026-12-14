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

static int node_pair_direct(const node_candidate *pair);
static int node_pair_active(const node_candidate *pair);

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
    int have_pair = 0;
    int direct_active = 0;
    int relay_active = 0;
    int relay_succeeded = 0;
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
    for (i = 0; i < NODE_MAX_CANDIDATES; ++i) {
        const node_candidate *pair = &node->candidates[i];

        if (!pair->used || !jnet_node_id_equal(&pair->peer, peer)) {
            continue;
        }
        have_pair = 1;
        if (node_pair_active(pair)) {
            if (node_pair_direct(pair)) {
                direct_active = 1;
            } else {
                relay_active = 1;
            }
        } else if (!node_pair_direct(pair) &&
                   pair->state == JNET_NODE_PAIR_SUCCEEDED) {
            relay_succeeded = 1;
        }
    }
    if (direct_active) {
        return JNET_NAT_CHECKING;
    }
    if (relay_active || relay_succeeded) {
        return JNET_NAT_RELAY;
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
    if (have_pair) {
        return JNET_NAT_FAILED;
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
    if (!node_rate_allow(&node->candidate_rate,
                         node->cfg.rate_limit_candidate_pps, node_now(node))) {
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
                memcmp(it->ip, cand.ip, sizeof(cand.ip)) == 0 &&
                it->port == cand.port) {
                it->kind = cand.kind;
                it->priority = cand.priority;
                it->expires = now + NODE_CANDIDATE_TTL_MS;
                /* A fresh announcement restarts a failed or stale pair, but
                 * does not interrupt a check that is already in flight. */
                if (it->state == JNET_NODE_PAIR_FAILED) {
                    it->state = JNET_NODE_PAIR_WAITING;
                    it->attempts = 0;
                    it->deadline = 0;
                    it->next_try = 0;
                }
                return;
            }
            if (jnet_node_id_equal(&it->peer, peer) &&
                (worst == NULL ||
                 it->state == JNET_NODE_PAIR_FAILED ||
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
                slot->state != JNET_NODE_PAIR_FAILED &&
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
        slot->state = JNET_NODE_PAIR_WAITING;
        slot->deadline = 0;
        slot->next_try = 0;
    }
}

static int node_pair_direct(const node_candidate *pair)
{
    return pair->kind != JNET_NODE_CANDIDATE_RELAY;
}

static int node_pair_active(const node_candidate *pair)
{
    return pair->state == JNET_NODE_PAIR_WAITING ||
           pair->state == JNET_NODE_PAIR_CHECKING;
}

static int node_has_endpoint_link(const jnet_node *node, const char *ip,
                                  uint16_t port)
{
    size_t i;

    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        const node_link *link = &node->links[i];

        if (link->used && link->up && link->port == port &&
            strcmp(link->host, ip) == 0) {
            return 1;
        }
    }
    return 0;
}

static void node_pair_fail(jnet_node *node, node_candidate *pair)
{
    if (pair->state == JNET_NODE_PAIR_FAILED) {
        return;
    }
    pair->state = JNET_NODE_PAIR_FAILED;
    ++node->nat_stats.pairs_failed;
}

static node_candidate *node_pair_best(jnet_node *node, const jnet_node_id *peer,
                                      int direct)
{
    node_candidate *best = NULL;
    size_t i;

    for (i = 0; i < NODE_MAX_CANDIDATES; ++i) {
        node_candidate *it = &node->candidates[i];

        if (!it->used || !jnet_node_id_equal(&it->peer, peer) ||
            !node_pair_active(it) || node_pair_direct(it) != direct) {
            continue;
        }
        if (best == NULL ||
            node_candidate_rank(it) < node_candidate_rank(best) ||
            (node_candidate_rank(it) == node_candidate_rank(best) &&
             it->attempts < best->attempts)) {
            best = it;
        }
    }
    return best;
}

void node_nat_tick(jnet_node *node, jnet_time_ms now)
{
    size_t i;

    for (i = 0; i < NODE_MAX_NAT_SEEN; ++i) {
        if (node->nat_seen[i].used && now >= node->nat_seen[i].expires) {
            node->nat_seen[i].used = 0;
        }
    }

    /* Phase 1: expire pairs, enforce per-pair timeouts, and clear pairs for
     * peers that already have a direct link. */
    for (i = 0; i < NODE_MAX_CANDIDATES; ++i) {
        node_candidate *pair = &node->candidates[i];
        size_t j;

        if (!pair->used) {
            continue;
        }
        if (now >= pair->expires) {
            pair->used = 0;
            continue;
        }
        if (node_has_peer_link(node, &pair->peer)) {
            int counted = 0;

            for (j = 0; j < NODE_MAX_CANDIDATES; ++j) {
                node_candidate *it = &node->candidates[j];

                if (it->used &&
                    jnet_node_id_equal(&it->peer, &pair->peer)) {
                    if (it->state != JNET_NODE_PAIR_SUCCEEDED) {
                        counted = 1;
                    }
                    it->used = 0;
                }
            }
            if (counted) {
                ++node->nat_stats.pairs_succeeded;
            }
            continue;
        }
        if (!node_pair_direct(pair) &&
            node_has_endpoint_link(node, pair->ip, pair->port)) {
            /* The relay hop is up; keep the pair as a marker until its TTL
             * expires instead of dialing it again. */
            if (pair->state != JNET_NODE_PAIR_SUCCEEDED) {
                ++node->nat_stats.pairs_succeeded;
            }
            pair->state = JNET_NODE_PAIR_SUCCEEDED;
            continue;
        }
        if (pair->state == JNET_NODE_PAIR_CHECKING && pair->deadline != 0 &&
            now >= pair->deadline) {
            node_pair_fail(node, pair);
        }
    }

    /* Phase 2: drive one state machine per peer. Direct pairs are checked
     * first; the relay pair is only armed once every direct pair failed. */
    for (i = 0; i < NODE_MAX_CANDIDATES; ++i) {
        node_candidate *pair = &node->candidates[i];
        node_candidate *best_direct;
        node_candidate *best_relay;
        size_t j;

        if (!pair->used) {
            continue;
        }
        for (j = 0; j < i; ++j) {
            if (node->candidates[j].used &&
                jnet_node_id_equal(&node->candidates[j].peer, &pair->peer)) {
                break;
            }
        }
        if (j != i) {
            continue;
        }

        best_direct = node_pair_best(node, &pair->peer, 1);
        best_relay = node_pair_best(node, &pair->peer, 0);

        if (best_direct != NULL) {
            int attempted_direct = 0;

            for (j = 0; j < NODE_MAX_CANDIDATES; ++j) {
                node_candidate *it = &node->candidates[j];

                if (!it->used ||
                    !jnet_node_id_equal(&it->peer, &pair->peer) ||
                    !node_pair_active(it) || !node_pair_direct(it) ||
                    now < it->next_try) {
                    continue;
                }
                attempted_direct = 1;
                if (it->state == JNET_NODE_PAIR_WAITING) {
                    it->state = JNET_NODE_PAIR_CHECKING;
                    it->deadline = now + NODE_CANDIDATE_PAIR_TIMEOUT_MS;
                    ++node->nat_stats.pairs_started;
                }
                (void)jnet_node_punch(node, it->ip, it->port);
                ++node->nat_stats.punch_attempts;
                ++it->attempts;
                it->next_try = now + NODE_CANDIDATE_RETRY_MS;
                if (it->attempts >= NODE_CANDIDATE_MAX_ATTEMPTS) {
                    node_pair_fail(node, it);
                }
            }
            /* Deterministic tie-break: the lower id dials the best pair. */
            if (attempted_direct &&
                best_direct->state == JNET_NODE_PAIR_CHECKING &&
                memcmp(node->self.bytes, pair->peer.bytes,
                       JNET_NODE_ID_SIZE) < 0) {
                (void)jnet_node_connect(node, best_direct->ip,
                                        best_direct->port);
            }
        } else if (best_relay != NULL && now >= best_relay->next_try) {
            if (best_relay->state == JNET_NODE_PAIR_WAITING) {
                best_relay->state = JNET_NODE_PAIR_CHECKING;
                best_relay->deadline = now + NODE_CANDIDATE_PAIR_TIMEOUT_MS;
                ++node->nat_stats.pairs_started;
                ++node->nat_stats.relay_fallbacks;
            }
            (void)jnet_node_add_peer(node, best_relay->ip, best_relay->port);
            ++best_relay->attempts;
            best_relay->next_try = now + NODE_CANDIDATE_RETRY_MS;
            if (best_relay->attempts >= NODE_CANDIDATE_MAX_ATTEMPTS) {
                node_pair_fail(node, best_relay);
            }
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
            info->state = slot->state;
            info->deadline_ms = slot->deadline;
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
