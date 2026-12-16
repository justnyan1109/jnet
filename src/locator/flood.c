#include "jnet/locator.h"

#include <string.h>

#define FLOOD_MAX_LINKS   64u
#define FLOOD_MAX_DEPTH   32u
#define FLOOD_MAX_ROUTE   64u
#define FLOOD_MAX_PENDING 16u
#define FLOOD_MAX_SEEN    128u
#define FLOOD_MAX_FRAME   4096u

enum { FLOOD_LOOKUP = 1, FLOOD_REPLY = 2 };

typedef struct flood_link {
    jnet_link_id id;
    jnet_node_id peer;
    int up;
} flood_link;

typedef struct flood_pending {
    int used;
    int retry;
    jnet_node_id dst;
    uint64_t request_id;
    jnet_time_ms expires;
} flood_pending;

typedef struct flood_seen {
    int used;
    jnet_node_id origin;
    uint64_t request_id;
    jnet_time_ms expires;
} flood_seen;

typedef struct flood_state {
    jnet_locator_config cfg;
    jnet_locator_host host;
    flood_link links[FLOOD_MAX_LINKS];
    size_t link_count;
    flood_pending pending[FLOOD_MAX_PENDING];
    flood_seen seen[FLOOD_MAX_SEEN];
    size_t seen_next;
    jnet_time_ms now;
} flood_state;

struct jnet_locator {
    const jnet_locator_ops *ops;
    void *state;
    jnet_allocator alloc;
};

typedef struct fw {
    uint8_t *buf;
    size_t cap;
    size_t len;
    int ok;
} fw;

typedef struct fr {
    const uint8_t *buf;
    size_t len;
    size_t pos;
    int ok;
} fr;

static void fw_u8(fw *w, uint8_t v)
{
    if (!w->ok || w->len + 1 > w->cap) {
        w->ok = 0;
        return;
    }
    w->buf[w->len++] = v;
}

static void fw_u64(fw *w, uint64_t v)
{
    fw_u8(w, (uint8_t)(v >> 56));
    fw_u8(w, (uint8_t)(v >> 48));
    fw_u8(w, (uint8_t)(v >> 40));
    fw_u8(w, (uint8_t)(v >> 32));
    fw_u8(w, (uint8_t)(v >> 24));
    fw_u8(w, (uint8_t)(v >> 16));
    fw_u8(w, (uint8_t)(v >> 8));
    fw_u8(w, (uint8_t)v);
}

static void fw_bytes(fw *w, const void *p, size_t n)
{
    if (!w->ok || w->len > w->cap || n > w->cap - w->len) {
        w->ok = 0;
        return;
    }
    if (n != 0) {
        memcpy(w->buf + w->len, p, n);
    }
    w->len += n;
}

static void fw_node(fw *w, const jnet_node_id *id)
{
    fw_bytes(w, id->bytes, JNET_NODE_ID_SIZE);
}

static uint8_t fr_u8(fr *r)
{
    if (!r->ok || r->pos + 1 > r->len) {
        r->ok = 0;
        return 0;
    }
    return r->buf[r->pos++];
}

static uint64_t fr_u64(fr *r)
{
    uint64_t v = 0;
    size_t i;
    for (i = 0; i < 8; ++i) {
        v = (v << 8) | fr_u8(r);
    }
    return v;
}

static jnet_node_id fr_node(fr *r)
{
    jnet_node_id id;
    if (!r->ok || r->pos + JNET_NODE_ID_SIZE > r->len) {
        r->ok = 0;
        memset(id.bytes, 0, sizeof(id.bytes));
        return id;
    }
    memcpy(id.bytes, r->buf + r->pos, sizeof(id.bytes));
    r->pos += sizeof(id.bytes);
    return id;
}

static int coords_contains(const jnet_node_id *c, size_t n,
                           const jnet_node_id *id)
{
    size_t i;
    for (i = 0; i < n; ++i) {
        if (jnet_node_id_equal(&c[i], id)) {
            return 1;
        }
    }
    return 0;
}

static flood_link *link_by_id(flood_state *s, jnet_link_id id)
{
    size_t i;
    for (i = 0; i < s->link_count; ++i) {
        if (s->links[i].id == id) {
            return &s->links[i];
        }
    }
    return NULL;
}

static void send_frame(flood_state *s, jnet_link_id link,
                       const uint8_t *frame, size_t len)
{
    if (link != JNET_LINK_NONE && len != 0) {
        s->host.send(s->host.ctx, link, frame, len);
    }
}

static size_t build_lookup(flood_state *s, const jnet_node_id *origin,
                           const jnet_node_id *dst, uint64_t request_id,
                           uint8_t ttl, uint8_t flags,
                           const jnet_node_id *route,
                           size_t route_len, uint8_t *out)
{
    fw w;
    if (route_len > FLOOD_MAX_ROUTE) {
        return 0;
    }
    w.buf = out;
    w.cap = FLOOD_MAX_FRAME;
    w.len = 0;
    w.ok = 1;
    fw_u8(&w, FLOOD_LOOKUP);
    fw_u8(&w, ttl);
    fw_u8(&w, flags);
    fw_u64(&w, request_id);
    fw_node(&w, origin);
    fw_node(&w, dst);
    fw_u8(&w, (uint8_t)route_len);
    fw_bytes(&w, route, route_len * sizeof(jnet_node_id));
    (void)s;
    return w.ok ? w.len : 0;
}

static size_t build_reply(flood_state *s, const jnet_node_id *dst,
                          uint64_t request_id, uint8_t cursor,
                          const jnet_node_id *route, size_t route_len,
                          uint8_t *out)
{
    fw w;
    if (route_len > FLOOD_MAX_ROUTE || cursor >= route_len) {
        return 0;
    }
    w.buf = out;
    w.cap = FLOOD_MAX_FRAME;
    w.len = 0;
    w.ok = 1;
    fw_u8(&w, FLOOD_REPLY);
    fw_u64(&w, request_id);
    fw_node(&w, dst);
    fw_u8(&w, cursor);
    fw_u8(&w, (uint8_t)route_len);
    fw_bytes(&w, route, route_len * sizeof(jnet_node_id));
    (void)s;
    return w.ok ? w.len : 0;
}

static int seen_test(flood_state *s, const jnet_node_id *origin, uint64_t req)
{
    size_t i;
    for (i = 0; i < FLOOD_MAX_SEEN; ++i) {
        flood_seen *e = &s->seen[i];
        if (!e->used) {
            continue;
        }
        if (e->expires <= s->now) {
            e->used = 0;
            continue;
        }
        if (e->request_id == req && jnet_node_id_equal(&e->origin, origin)) {
            return 1;
        }
    }
    return 0;
}

static void seen_put(flood_state *s, const jnet_node_id *origin, uint64_t req)
{
    size_t i;
    flood_seen *slot = NULL;
    for (i = 0; i < FLOOD_MAX_SEEN; ++i) {
        if (!s->seen[i].used || s->seen[i].expires <= s->now) {
            slot = &s->seen[i];
            break;
        }
    }
    if (slot == NULL) {
        slot = &s->seen[s->seen_next];
        s->seen_next = (s->seen_next + 1) % FLOOD_MAX_SEEN;
    }
    slot->used = 1;
    slot->origin = *origin;
    slot->request_id = req;
    slot->expires = s->now + s->cfg.timeout_ms * 2;
}

static void emit(flood_state *s, const jnet_node_id *dst, uint64_t req,
                 jnet_status status, const jnet_node_id *path, size_t n)
{
    s->host.result(s->host.ctx, dst, req, status, path, n);
}

static void handle_lookup(flood_state *s, flood_link *in,
                          const uint8_t *body, size_t len)
{
    fr r;
    jnet_node_id origin;
    jnet_node_id dst;
    jnet_node_id route[FLOOD_MAX_ROUTE];
    uint64_t req;
    uint8_t ttl;
    uint8_t flags;
    uint8_t route_len;
    size_t i;
    uint8_t frame[FLOOD_MAX_FRAME];
    size_t flen;

    r.buf = body;
    r.len = len;
    r.pos = 0;
    r.ok = 1;
    ttl = fr_u8(&r);
    flags = fr_u8(&r);
    req = fr_u64(&r);
    origin = fr_node(&r);
    dst = fr_node(&r);
    route_len = fr_u8(&r);
    if (!r.ok || route_len == 0 || route_len > FLOOD_MAX_ROUTE ||
        r.pos + route_len * sizeof(jnet_node_id) != r.len) {
        return;
    }
    for (i = 0; i < route_len; ++i) {
        route[i] = fr_node(&r);
    }
    if (!r.ok || !jnet_node_id_equal(&route[route_len - 1], &in->peer) ||
        coords_contains(route, route_len, &s->cfg.self) ||
        (!(flags & 1u) && seen_test(s, &origin, req))) {
        return;
    }
    seen_put(s, &origin, req);

    if (jnet_node_id_equal(&s->cfg.self, &dst)) {
        jnet_node_id full[FLOOD_MAX_ROUTE];
        size_t full_len = route_len;
        if (full_len >= FLOOD_MAX_ROUTE) {
            return;
        }
        memcpy(full, route, route_len * sizeof(jnet_node_id));
        full[full_len++] = s->cfg.self;
        flen = build_reply(s, &dst, req, (uint8_t)(full_len - 2),
                           full, full_len, frame);
        if (flen != 0) {
            for (i = 0; i < s->link_count; ++i) {
                if (s->links[i].up &&
                    jnet_node_id_equal(&s->links[i].peer, &full[full_len - 2])) {
                    send_frame(s, s->links[i].id, frame, flen);
                    break;
                }
            }
        }
        return;
    }
    if (ttl <= 1 || route_len >= FLOOD_MAX_ROUTE) {
        return;
    }
    route[route_len++] = s->cfg.self;
    flen = build_lookup(s, &origin, &dst, req, (uint8_t)(ttl - 1), flags,
                        route, route_len, frame);
    if (flen == 0) {
        return;
    }
    if (!(flags & 1u) && s->host.bloom_contains != NULL &&
        !s->host.bloom_contains(s->host.ctx, &dst)) {
        jnet_link_id parent = s->host.parent_link != NULL
                                  ? s->host.parent_link(s->host.ctx)
                                  : JNET_LINK_NONE;
        if (parent != JNET_LINK_NONE && parent != in->id) {
            send_frame(s, parent, frame, flen);
        }
        return;
    }
    if (!(flags & 1u) && s->host.best_child != NULL) {
        jnet_link_id child = s->host.best_child(s->host.ctx, &dst);
        jnet_link_id parent = s->host.parent_link != NULL
                                  ? s->host.parent_link(s->host.ctx)
                                  : JNET_LINK_NONE;
        if (child != JNET_LINK_NONE && child != in->id) {
            send_frame(s, child, frame, flen);
        }
        if (parent != JNET_LINK_NONE && parent != in->id && parent != child) {
            send_frame(s, parent, frame, flen);
        }
        return;
    }
    for (i = 0; i < s->link_count; ++i) {
        if (s->links[i].up && s->links[i].id != in->id) {
            send_frame(s, s->links[i].id, frame, flen);
        }
    }
}

static void handle_reply(flood_state *s, const uint8_t *body, size_t len)
{
    fr r;
    jnet_node_id dst;
    jnet_node_id route[FLOOD_MAX_ROUTE];
    uint64_t req;
    uint8_t cursor;
    uint8_t route_len;
    size_t i;
    uint8_t frame[FLOOD_MAX_FRAME];
    size_t flen;

    r.buf = body;
    r.len = len;
    r.pos = 0;
    r.ok = 1;
    req = fr_u64(&r);
    dst = fr_node(&r);
    cursor = fr_u8(&r);
    route_len = fr_u8(&r);
    if (!r.ok || route_len == 0 || route_len > FLOOD_MAX_ROUTE ||
        cursor >= route_len ||
        r.pos + route_len * sizeof(jnet_node_id) != r.len) {
        return;
    }
    for (i = 0; i < route_len; ++i) {
        route[i] = fr_node(&r);
    }
    if (!r.ok || !jnet_node_id_equal(&route[cursor], &s->cfg.self)) {
        return;
    }
    if (cursor == 0) {
        for (i = 0; i < FLOOD_MAX_PENDING; ++i) {
            flood_pending *p = &s->pending[i];
            if (p->used && p->request_id == req &&
                jnet_node_id_equal(&p->dst, &dst)) {
                p->used = 0;
                emit(s, &dst, req, JNET_OK, route, route_len);
                return;
            }
        }
        return;
    }
    flen = build_reply(s, &dst, req, (uint8_t)(cursor - 1),
                       route, route_len, frame);
    if (flen == 0) {
        return;
    }
    for (i = 0; i < s->link_count; ++i) {
        if (s->links[i].up &&
            jnet_node_id_equal(&s->links[i].peer, &route[cursor - 1])) {
            send_frame(s, s->links[i].id, frame, flen);
            break;
        }
    }
}

static jnet_status flood_init(void *state_ptr, const jnet_locator_config *cfg,
                              const jnet_locator_host *host)
{
    flood_state *s = (flood_state *)state_ptr;
    if (s == NULL || cfg == NULL || host == NULL ||
        jnet_node_id_is_zero(&cfg->self) ||
        cfg->max_links == 0 || cfg->max_links > FLOOD_MAX_LINKS ||
        cfg->ttl == 0 || cfg->timeout_ms == 0 ||
        host->send == NULL || host->result == NULL) {
        return JNET_ERR_INVALID;
    }
    memset(s, 0, sizeof(*s));
    s->cfg = *cfg;
    s->host = *host;
    if (s->host.alloc.alloc == NULL || s->host.alloc.free == NULL) {
        s->host.alloc = jnet_allocator_default();
    }
    return JNET_OK;
}

static void flood_fini(void *state)
{
    (void)state;
}

static jnet_status flood_event(void *state_ptr, const jnet_route_event *ev)
{
    flood_state *s = (flood_state *)state_ptr;
    if (s == NULL || ev == NULL) {
        return JNET_ERR_INVALID;
    }
    s->now = ev->now_ms;

    if (ev->kind == JNET_ROUTE_EV_LINK_UP) {
        flood_link *l = link_by_id(s, ev->link);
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
        return JNET_OK;
    }
    if (ev->kind == JNET_ROUTE_EV_LINK_DOWN) {
        flood_link *l = link_by_id(s, ev->link);
        if (l != NULL) {
            l->up = 0;
        }
        return JNET_OK;
    }
    if (ev->kind == JNET_ROUTE_EV_LOOKUP) {
        uint8_t frame[FLOOD_MAX_FRAME];
        jnet_node_id route[1];
        size_t flen;
        size_t i;
        flood_pending *p = NULL;
        if (jnet_node_id_equal(&ev->dst, &s->cfg.self)) {
            route[0] = s->cfg.self;
            emit(s, &ev->dst, ev->request_id, JNET_OK, route, 1);
            return JNET_OK;
        }
        for (i = 0; i < FLOOD_MAX_PENDING; ++i) {
            if (!s->pending[i].used) {
                p = &s->pending[i];
                break;
            }
        }
        if (p == NULL) {
            return JNET_ERR_FULL;
        }
        p->used = 1;
        p->dst = ev->dst;
        p->request_id = ev->request_id;
        p->expires = s->now + s->cfg.timeout_ms;
        route[0] = s->cfg.self;
        seen_put(s, &s->cfg.self, ev->request_id);
        flen = build_lookup(s, &s->cfg.self, &ev->dst, ev->request_id,
                            s->cfg.ttl, 0, route, 1, frame);
        if (flen == 0) {
            p->used = 0;
            return JNET_ERR_LIMIT;
        }
        for (i = 0; i < s->link_count; ++i) {
            if (s->links[i].up) {
                send_frame(s, s->links[i].id, frame, flen);
            }
        }
        return JNET_OK;
    }
    if (ev->kind == JNET_ROUTE_EV_RECV) {
        uint8_t type;
        if (ev->data == NULL || ev->len == 0) {
            return JNET_ERR_PROTOCOL;
        }
        type = ev->data[0];
        if (type == FLOOD_LOOKUP) {
            flood_link *l = link_by_id(s, ev->link);
            if (l != NULL) {
                handle_lookup(s, l, ev->data + 1, ev->len - 1);
            }
            return JNET_OK;
        }
        if (type == FLOOD_REPLY) {
            handle_reply(s, ev->data + 1, ev->len - 1);
            return JNET_OK;
        }
        return JNET_ERR_PROTOCOL;
    }
    if (ev->kind == JNET_ROUTE_EV_TICK) {
        size_t i;
        for (i = 0; i < FLOOD_MAX_PENDING; ++i) {
            flood_pending *p = &s->pending[i];
            if (p->used && p->expires <= s->now) {
                if (!p->retry) {
                    jnet_node_id route[1];
                    uint8_t frame[FLOOD_MAX_FRAME];
                    size_t flen;
                    size_t j;
                    p->retry = 1;
                    p->expires = s->now + s->cfg.timeout_ms;
                    route[0] = s->cfg.self;
                    flen = build_lookup(s, &s->cfg.self, &p->dst,
                                        p->request_id, s->cfg.ttl, 1,
                                        route, 1, frame);
                    if (flen != 0) {
                        for (j = 0; j < s->link_count; ++j) {
                            if (s->links[j].up) {
                                send_frame(s, s->links[j].id, frame, flen);
                            }
                        }
                        continue;
                    }
                }
                p->used = 0;
                emit(s, &p->dst, p->request_id, JNET_ERR_TIMEOUT, NULL, 0);
            }
        }
        for (i = 0; i < FLOOD_MAX_SEEN; ++i) {
            if (s->seen[i].used && s->seen[i].expires <= s->now) {
                s->seen[i].used = 0;
            }
        }
        return JNET_OK;
    }
    return JNET_OK;
}

static const jnet_locator_ops flood_ops = {
    "flood",
    JNET_LOCATOR_ABI_VERSION,
    sizeof(flood_state),
    flood_init,
    flood_fini,
    flood_event
};

const jnet_locator_ops *jnet_locator_flood(void)
{
    return &flood_ops;
}

const jnet_locator_ops *jnet_locator_by_name(const char *name)
{
    if (name == NULL) {
        return NULL;
    }
    if (strcmp(name, "flood") == 0) {
        return jnet_locator_flood();
    }
    if (strcmp(name, "dht") == 0) {
        return jnet_locator_dht();
    }
    return NULL;
}

jnet_locator_config jnet_locator_config_default(jnet_node_id self)
{
    jnet_locator_config c;
    memset(&c, 0, sizeof(c));
    c.self = self;
    c.timeout_ms = 3000;
    c.max_links = FLOOD_MAX_LINKS;
    c.max_depth = FLOOD_MAX_DEPTH;
    c.ttl = 16;
    c.alloc = jnet_allocator_default();
    return c;
}

jnet_status jnet_locator_create(const jnet_locator_ops *ops,
                                const jnet_locator_config *config,
                                const jnet_locator_host *host,
                                jnet_locator **out)
{
    jnet_allocator alloc;
    jnet_locator *locator;
    jnet_status status;

    if (ops == NULL || config == NULL || host == NULL || out == NULL) {
        return JNET_ERR_INVALID;
    }
    if (ops->abi_version != JNET_LOCATOR_ABI_VERSION ||
        ops->state_size == 0 || ops->init == NULL || ops->event == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    alloc = config->alloc;
    if (alloc.alloc == NULL || alloc.free == NULL) {
        alloc = jnet_allocator_default();
    }
    locator = (jnet_locator *)alloc.alloc(alloc.ctx, sizeof(*locator));
    if (locator == NULL) {
        return JNET_ERR_NOMEM;
    }
    memset(locator, 0, sizeof(*locator));
    locator->ops = ops;
    locator->alloc = alloc;
    locator->state = alloc.alloc(alloc.ctx, ops->state_size);
    if (locator->state == NULL) {
        alloc.free(alloc.ctx, locator);
        return JNET_ERR_NOMEM;
    }
    memset(locator->state, 0, ops->state_size);
    status = ops->init(locator->state, config, host);
    if (status != JNET_OK) {
        alloc.free(alloc.ctx, locator->state);
        alloc.free(alloc.ctx, locator);
        return status;
    }
    *out = locator;
    return JNET_OK;
}

void jnet_locator_destroy(jnet_locator *locator)
{
    if (locator == NULL) {
        return;
    }
    if (locator->ops->fini != NULL) {
        locator->ops->fini(locator->state);
    }
    locator->alloc.free(locator->alloc.ctx, locator->state);
    locator->alloc.free(locator->alloc.ctx, locator);
}

jnet_status jnet_locator_event(jnet_locator *locator,
                               const jnet_route_event *event)
{
    if (locator == NULL || event == NULL) {
        return JNET_ERR_INVALID;
    }
    return locator->ops->event(locator->state, event);
}
