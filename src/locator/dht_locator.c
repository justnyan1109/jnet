#include "jnet/locator.h"
#include "jnet/dht.h"
#include "jnet/dht_lookup.h"
#include "jnet/dht_msg.h"

#include <string.h>

#define DHT_LOC_MAX_LINKS 64u
#define DHT_LOC_MAX_PENDING 8u
#define DHT_LOC_ALPHA 3u
#define DHT_LOC_SEEN 64u
#define DHT_LOC_MAX_ATTEMPTS 3u

typedef struct dht_seen {
    int used;
    jnet_node_id origin;
    jnet_node_id target;
    jnet_time_ms expires;
    jnet_time_ms last_reply;
} dht_seen;

typedef struct dht_link {
    jnet_link_id id;
    jnet_node_id peer;
    int up;
} dht_link;

typedef struct dht_pending {
    int used;
    jnet_node_id dst;
    uint64_t request_id;
    jnet_time_ms expires;
    jnet_time_ms retry_at;
    unsigned int attempts;
    jnet_dht_lookup lookup;
} dht_pending;

typedef struct dht_state {
    jnet_locator_config cfg;
    jnet_locator_host host;
    dht_link links[DHT_LOC_MAX_LINKS];
    size_t link_count;
    jnet_dht table;
    dht_seen seen[DHT_LOC_SEEN];
    dht_pending pending[DHT_LOC_MAX_PENDING];
    jnet_time_ms now;
} dht_state;

struct jnet_locator {
    const jnet_locator_ops *ops;
    void *state;
    jnet_allocator alloc;
};

static jnet_time_ms retry_window(const dht_state *s)
{
    jnet_time_ms window = s->cfg.timeout_ms / DHT_LOC_MAX_ATTEMPTS;
    return window == 0 ? 1 : window;
}

/*
 * Returns non-zero when a FIND_NODE should get a NODES answer.
 *
 * Duplicate requests used to be dropped entirely. That also suppressed the
 * answer to a retransmitted request, which made retries useless. We now allow
 * one answer per retry window, so a retried lookup gets a fresh answer while
 * duplicate floods stay rate-limited.
 */
static int seen_allow_reply(dht_state *s, const jnet_node_id *origin,
                            const jnet_node_id *target)
{
    size_t i;
    size_t free_slot = DHT_LOC_SEEN;

    for (i = 0; i < DHT_LOC_SEEN; ++i) {
        dht_seen *e = &s->seen[i];
        if (!e->used) {
            if (free_slot == DHT_LOC_SEEN) {
                free_slot = i;
            }
            continue;
        }
        if (e->expires <= s->now) {
            e->used = 0;
            if (free_slot == DHT_LOC_SEEN) {
                free_slot = i;
            }
            continue;
        }
        if (jnet_node_id_equal(&e->origin, origin) &&
            jnet_node_id_equal(&e->target, target)) {
            if (s->now >= e->last_reply &&
                s->now - e->last_reply >= retry_window(s)) {
                e->last_reply = s->now;
                return 1;
            }
            return 0;
        }
    }
    if (free_slot == DHT_LOC_SEEN) {
        /* Table is full: answering is safer for lookup correctness. */
        return 1;
    }
    s->seen[free_slot].used = 1;
    s->seen[free_slot].origin = *origin;
    s->seen[free_slot].target = *target;
    s->seen[free_slot].expires = s->now + s->cfg.timeout_ms;
    s->seen[free_slot].last_reply = s->now;
    return 1;
}

static dht_link *link_by_id(dht_state *s, jnet_link_id id)
{
    size_t i;
    for (i = 0; i < s->link_count; ++i) {
        if (s->links[i].id == id) {
            return &s->links[i];
        }
    }
    return NULL;
}

static dht_link *link_by_peer(dht_state *s, const jnet_node_id *peer)
{
    size_t i;
    for (i = 0; i < s->link_count; ++i) {
        if (s->links[i].up && jnet_node_id_equal(&s->links[i].peer, peer)) {
            return &s->links[i];
        }
    }
    return NULL;
}

static void send_msg(dht_state *s, jnet_link_id link,
                     const uint8_t *data, size_t len)
{
    if (link != JNET_LINK_NONE && len != 0) {
        s->host.send(s->host.ctx, link, data, len);
    }
}

static void send_find_node(dht_state *s, dht_pending *p,
                           const jnet_node_id *node)
{
    uint8_t msg[128];
    size_t len = sizeof(msg);
    dht_link *l = link_by_peer(s, node);
    if (jnet_dht_msg_find_node(&s->cfg.self, &p->dst, msg, &len) != JNET_OK) {
        return;
    }
    if (s->host.send_to_node != NULL) {
        s->host.send_to_node(s->host.ctx, node, msg, len);
        return;
    }
    if (l != NULL) {
        send_msg(s, l->id, msg, len);
    }
}

static int lookup_init_seed(dht_state *s, dht_pending *p, int include_existing)
{
    jnet_node_id seed[JNET_DHT_LOOKUP_MAX + DHT_LOC_MAX_LINKS];
    size_t n = 0;
    size_t i;

    if (include_existing) {
        for (i = 0; i < p->lookup.count &&
                    n < sizeof(seed) / sizeof(seed[0]); ++i) {
            seed[n++] = p->lookup.candidates[i];
        }
    }
    for (i = 0; i < s->link_count && n < sizeof(seed) / sizeof(seed[0]); ++i) {
        if (s->links[i].up) {
            seed[n++] = s->links[i].peer;
        }
    }
    return jnet_dht_lookup_init(&p->lookup, &p->dst, seed, n) == JNET_OK;
}

static void pump_lookup(dht_state *s, dht_pending *p)
{
    unsigned int alpha = 0;

    while (alpha < DHT_LOC_ALPHA) {
        const jnet_node_id *next = jnet_dht_lookup_next(&p->lookup);
        if (next == NULL) {
            break;
        }
        send_find_node(s, p, next);
        ++alpha;
    }
    if (alpha != 0) {
        return;
    }
    {
        const jnet_node_id *best = jnet_dht_lookup_best(&p->lookup);
        if (best != NULL && jnet_node_id_equal(best, &p->dst)) {
            jnet_node_id path[2];
            path[0] = s->cfg.self;
            path[1] = p->dst;
            s->host.result(s->host.ctx, &p->dst, p->request_id, JNET_OK,
                           path, 2);
            p->used = 0;
        } else if (p->attempts >= DHT_LOC_MAX_ATTEMPTS) {
            s->host.result(s->host.ctx, &p->dst, p->request_id,
                           JNET_ERR_NO_ROUTE, NULL, 0);
            p->used = 0;
        }
        /* Otherwise a retry is already scheduled by the tick handler. */
    }
}

static jnet_status dht_init(void *state_ptr, const jnet_locator_config *cfg,
                            const jnet_locator_host *host)
{
    dht_state *s = (dht_state *)state_ptr;
    if (s == NULL || cfg == NULL || host == NULL ||
        jnet_node_id_is_zero(&cfg->self) ||
        cfg->max_links == 0 || cfg->max_links > DHT_LOC_MAX_LINKS ||
        cfg->timeout_ms == 0 ||
        host->send == NULL || host->result == NULL) {
        return JNET_ERR_INVALID;
    }
    memset(s, 0, sizeof(*s));
    s->cfg = *cfg;
    s->host = *host;
    return jnet_dht_init(&s->table, cfg->self);
}

static void dht_fini(void *state)
{
    (void)state;
}

static jnet_status dht_event(void *state_ptr, const jnet_route_event *ev)
{
    dht_state *s = (dht_state *)state_ptr;
    size_t i;

    if (s == NULL || ev == NULL) {
        return JNET_ERR_INVALID;
    }
    s->now = ev->now_ms;

    if (ev->kind == JNET_ROUTE_EV_LINK_UP) {
        dht_link *l = link_by_id(s, ev->link);
        if (l == NULL) {
            if (s->link_count >= s->cfg.max_links) {
                return JNET_ERR_FULL;
            }
            l = &s->links[s->link_count++];
            memset(l, 0, sizeof(*l));
            l->id = ev->link;
        }
        l->peer = ev->peer;
        l->up = 1;
        (void)jnet_dht_add(&s->table, &ev->peer);
        return JNET_OK;
    }
    if (ev->kind == JNET_ROUTE_EV_LINK_DOWN) {
        dht_link *l = link_by_id(s, ev->link);
        if (l != NULL) {
            l->up = 0;
        }
        return JNET_OK;
    }
    if (ev->kind == JNET_ROUTE_EV_LOOKUP) {
        dht_pending *p = NULL;
        for (i = 0; i < DHT_LOC_MAX_PENDING; ++i) {
            if (!s->pending[i].used) {
                p = &s->pending[i];
                break;
            }
        }
        if (p == NULL) {
            return JNET_ERR_FULL;
        }
        if (jnet_node_id_equal(&ev->dst, &s->cfg.self)) {
            jnet_node_id path[1] = { s->cfg.self };
            s->host.result(s->host.ctx, &ev->dst, ev->request_id,
                           JNET_OK, path, 1);
            return JNET_OK;
        }
        memset(p, 0, sizeof(*p));
        p->used = 1;
        p->dst = ev->dst;
        p->request_id = ev->request_id;
        p->attempts = 1;
        p->expires = s->now + s->cfg.timeout_ms;
        p->retry_at = s->now + retry_window(s);
        if (!lookup_init_seed(s, p, 0)) {
            p->used = 0;
            return JNET_ERR_NOMEM;
        }
        pump_lookup(s, p);
        return JNET_OK;
    }
    if (ev->kind == JNET_ROUTE_EV_RECV) {
        uint8_t type;
        jnet_node_id origin;
        jnet_node_id target;
        jnet_node_id ids[JNET_DHT_MSG_MAX_NODES];
        size_t count = 0;
        dht_link *in = link_by_id(s, ev->link);
        if (in == NULL || ev->data == NULL ||
            jnet_dht_msg_parse(ev->data, ev->len, &type, &origin, &target,
                               ids, &count) != JNET_OK) {
            return JNET_ERR_PROTOCOL;
        }
        if (type == JNET_DHT_MSG_FIND_NODE) {
            if (!seen_allow_reply(s, &origin, &target)) {
                return JNET_OK;
            }
            uint8_t msg[2048];
            size_t len = sizeof(msg);
            size_t n = jnet_dht_closest(&s->table, &target, ids,
                                        JNET_DHT_MSG_MAX_NODES);
            if (jnet_dht_msg_nodes(&origin, &target, ids, n, msg, &len) == JNET_OK) {
                if (s->host.send_to_node != NULL) {
                    s->host.send_to_node(s->host.ctx, &origin, msg, len);
                } else {
                    send_msg(s, in->id, msg, len);
                }
            }
            return JNET_OK;
        }
        if (!jnet_node_id_equal(&origin, &s->cfg.self)) {
            return JNET_OK;
        }
        for (i = 0; i < count; ++i) {
            if (!jnet_node_id_equal(&ids[i], &s->cfg.self)) {
                (void)jnet_dht_add(&s->table, &ids[i]);
            }
        }
        for (i = 0; i < DHT_LOC_MAX_PENDING; ++i) {
            dht_pending *p = &s->pending[i];
            if (p->used && jnet_node_id_equal(&p->dst, &target)) {
                jnet_node_id filtered[JNET_DHT_MSG_MAX_NODES];
                size_t m = 0;
                size_t k;
                for (k = 0; k < count; ++k) {
                    if (!jnet_node_id_equal(&ids[k], &s->cfg.self)) {
                        filtered[m++] = ids[k];
                    }
                }
                (void)jnet_dht_lookup_add(&p->lookup, filtered, m);
                pump_lookup(s, p);
                if (p->used) {
                    /* Progress: give the attempt another full window. */
                    p->retry_at = s->now + retry_window(s);
                }
                break;
            }
        }
        return JNET_OK;
    }
    if (ev->kind == JNET_ROUTE_EV_TICK) {
        for (i = 0; i < DHT_LOC_MAX_PENDING; ++i) {
            dht_pending *p = &s->pending[i];
            if (!p->used) {
                continue;
            }
            if (s->now >= p->expires) {
                p->used = 0;
                s->host.result(s->host.ctx, &p->dst, p->request_id,
                               JNET_ERR_TIMEOUT, NULL, 0);
                continue;
            }
            if (p->attempts < DHT_LOC_MAX_ATTEMPTS &&
                p->retry_at != 0 && s->now >= p->retry_at) {
                ++p->attempts;
                p->retry_at = s->now + retry_window(s);
                if (!lookup_init_seed(s, p, 1)) {
                    p->used = 0;
                    s->host.result(s->host.ctx, &p->dst, p->request_id,
                                   JNET_ERR_NOMEM, NULL, 0);
                    continue;
                }
                pump_lookup(s, p);
            }
        }
        return JNET_OK;
    }
    return JNET_OK;
}

static const jnet_locator_ops dht_ops = {
    "dht",
    JNET_LOCATOR_ABI_VERSION,
    sizeof(dht_state),
    dht_init,
    dht_fini,
    dht_event
};

const jnet_locator_ops *jnet_locator_dht(void)
{
    return &dht_ops;
}


