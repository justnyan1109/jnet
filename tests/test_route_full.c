/*
 * Smoke/parity test for the separate exact-Ironwood backend slot.
 * It currently uses the copied compact implementation; the point is that the
 * backend is registered, isolated and works through the normal route/sim API.
 */

#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

static int lookup_done;
static int lookup_ok;
static int delivered_node = -1;

static void on_lookup(void *ctx, int node, const jnet_node_id *dst,
                      uint64_t req, jnet_status status,
                      const jnet_node_id *path, size_t path_len)
{
    (void)ctx;
    (void)node;
    (void)dst;
    (void)req;
    (void)status;
    (void)path;
    (void)path_len;
    lookup_done = 1;
    lookup_ok = status == JNET_OK;
}

static void on_deliver(void *ctx, int node, const jnet_node_id *src,
                       const jnet_node_id *dst, const uint8_t *data, size_t len)
{
    (void)ctx;
    (void)src;
    (void)dst;
    (void)data;
    (void)len;
    delivered_node = node;
}

typedef struct signed_host {
    jnet_identity self;
    jnet_identity peer;
    jnet_identity victim;
    int info_ok;
    int info_bad;
    uint8_t last_frame[512];
    size_t last_len;
} signed_host;

static jnet_status sh_send(void *ctx, jnet_link_id link, const uint8_t *data,
                           size_t len)
{
    signed_host *h = (signed_host *)ctx;

    (void)link;
    h->last_len = len <= sizeof(h->last_frame) ? len : 0;
    if (h->last_len != 0) {
        memcpy(h->last_frame, data, len);
    }
    return JNET_OK;
}

static void sh_deliver(void *ctx, const jnet_node_id *src,
                       const jnet_node_id *dst, const uint8_t *data, size_t len)
{
    (void)ctx;
    (void)src;
    (void)dst;
    (void)data;
    (void)len;
}

static void sh_lookup_result(void *ctx, const jnet_node_id *dst,
                             uint64_t request_id, jnet_status status,
                             const jnet_node_id *path, size_t path_len)
{
    (void)ctx;
    (void)dst;
    (void)request_id;
    (void)status;
    (void)path;
    (void)path_len;
}

static void sh_parent(void *ctx, jnet_link_id link,
                      const jnet_node_id *parent)
{
    (void)ctx;
    (void)link;
    (void)parent;
}

static void sh_stat(void *ctx, jnet_route_stat stat, uint64_t value)
{
    signed_host *h = (signed_host *)ctx;

    if (stat == JNET_ROUTE_STAT_SIGNED_INFO_OK) {
        h->info_ok += (int)value;
    } else if (stat == JNET_ROUTE_STAT_SIGNED_INFO_BAD) {
        h->info_bad += (int)value;
    }
}

static jnet_status sh_sign(void *ctx, const uint8_t *data, size_t len,
                           uint8_t *sig, size_t *sig_len)
{
    signed_host *h = (signed_host *)ctx;

    return jnet_crypto_sign(JNET_ALG_SIG_ED25519, h->self.sig_sk,
                            h->self.sig_sk_len, data, len, sig, sig_len);
}

static jnet_status sh_lookup_key(void *ctx, const jnet_node_id *id,
                                 uint8_t *sig_pk, size_t *sig_len,
                                 uint8_t *pq_pk, size_t *pq_len)
{
    signed_host *h = (signed_host *)ctx;
    const jnet_identity *match = NULL;

    (void)pq_pk;
    if (memcmp(id->bytes, h->self.id.bytes, JNET_NODE_ID_SIZE) == 0) {
        match = &h->self;
    } else if (memcmp(id->bytes, h->peer.id.bytes, JNET_NODE_ID_SIZE) == 0) {
        match = &h->peer;
    } else if (memcmp(id->bytes, h->victim.id.bytes,
                      JNET_NODE_ID_SIZE) == 0) {
        match = &h->victim;
    }
    if (match == NULL) {
        return JNET_ERR_NOT_FOUND;
    }
    if (*sig_len < match->sig_pk_len) {
        *sig_len = match->sig_pk_len;
        return JNET_ERR_LIMIT;
    }
    memcpy(sig_pk, match->sig_pk, match->sig_pk_len);
    *sig_len = match->sig_pk_len;
    *pq_len = 0;
    return JNET_OK;
}

static size_t info_message(const jnet_node_id *key,
                           const jnet_node_id *parent, uint64_t port,
                           uint64_t seq, uint32_t depth, uint8_t *out)
{
    static const char domain[] = "jnet-router-info-v1";
    size_t pos = 0;
    size_t i;

    memcpy(out + pos, domain, sizeof(domain) - 1u);
    pos += sizeof(domain) - 1u;
    memcpy(out + pos, key->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    memcpy(out + pos, parent->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    for (i = 8u; i > 0u; --i) {
        out[pos++] = (uint8_t)(port >> ((i - 1u) * 8u));
    }
    for (i = 8u; i > 0u; --i) {
        out[pos++] = (uint8_t)(seq >> ((i - 1u) * 8u));
    }
    for (i = 4u; i > 0u; --i) {
        out[pos++] = (uint8_t)(depth >> ((i - 1u) * 8u));
    }
    return pos;
}

static size_t put_varint(uint8_t *out, uint64_t value)
{
    size_t pos = 0;

    while (value >= 0x80u) {
        out[pos++] = (uint8_t)(value | 0x80u);
        value >>= 7u;
    }
    out[pos++] = (uint8_t)value;
    return pos;
}

static size_t build_info_frame(uint8_t *out, size_t cap,
                               const jnet_identity *signer,
                               const jnet_identity *parent_signer,
                               const jnet_node_id *key,
                               const jnet_node_id *parent, uint64_t port,
                               uint64_t seq, uint32_t depth)
{
    uint8_t message[128];
    uint8_t sig[64];
    uint8_t psig[64];
    size_t message_len;
    size_t sig_len = sizeof(sig);
    size_t psig_len = 0;
    size_t pos = 0;

    message_len = info_message(key, parent, port, seq, depth, message);
    if (jnet_crypto_sign(JNET_ALG_SIG_ED25519, signer->sig_sk,
                         signer->sig_sk_len, message, message_len,
                         sig, &sig_len) != JNET_OK ||
        sig_len != sizeof(sig)) {
        return 0;
    }
    if (parent_signer != NULL &&
        memcmp(key->bytes, parent->bytes, JNET_NODE_ID_SIZE) != 0) {
        psig_len = sizeof(psig);
        if (jnet_crypto_sign(JNET_ALG_SIG_ED25519, parent_signer->sig_sk,
                             parent_signer->sig_sk_len, message, message_len,
                             psig, &psig_len) != JNET_OK ||
            psig_len != sizeof(psig)) {
            return 0;
        }
    }
    if (cap < 2u + 10u + 2u * JNET_NODE_ID_SIZE + 5u * 10u +
                  sig_len + psig_len) {
        return 0;
    }
    out[pos++] = 0xA7u;
    out[pos++] = 11u; /* IW_PKT_ROUTER_INFO */
    pos += put_varint(out + pos, 1u);
    memcpy(out + pos, key->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    memcpy(out + pos, parent->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    pos += put_varint(out + pos, seq);
    pos += put_varint(out + pos, depth);
    pos += put_varint(out + pos, port);
    pos += put_varint(out + pos, sig_len);
    pos += put_varint(out + pos, psig_len);
    memcpy(out + pos, sig, sig_len);
    pos += sig_len;
    if (psig_len != 0) {
        memcpy(out + pos, psig, psig_len);
        pos += psig_len;
    }
    return pos;
}

static size_t get_varint(const uint8_t *in, size_t len, size_t *pos,
                         uint64_t *value)
{
    uint64_t out = 0;
    unsigned shift = 0;

    while (*pos < len && shift < 64u) {
        uint8_t byte = in[(*pos)++];

        out |= (uint64_t)(byte & 0x7fu) << shift;
        if ((byte & 0x80u) == 0u) {
            *value = out;
            return 1;
        }
        shift += 7u;
    }
    return 0;
}

static size_t build_sig_req_frame(uint8_t *out, size_t cap,
                                  const jnet_identity *child,
                                  const jnet_node_id *parent, uint64_t port,
                                  uint64_t seq, uint32_t depth)
{
    uint8_t message[128];
    uint8_t sig[64];
    size_t message_len;
    size_t sig_len = sizeof(sig);
    size_t pos = 0;

    message_len = info_message(&child->id, parent, port, seq, depth, message);
    if (jnet_crypto_sign(JNET_ALG_SIG_ED25519, child->sig_sk,
                         child->sig_sk_len, message, message_len,
                         sig, &sig_len) != JNET_OK ||
        sig_len != sizeof(sig) ||
        cap < 2u + 2u * JNET_NODE_ID_SIZE + 4u * 10u + sig_len) {
        return 0;
    }
    out[pos++] = 0xA7u;
    out[pos++] = 2u; /* IW_PKT_PROTO_SIG_REQ */
    memcpy(out + pos, child->id.bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    memcpy(out + pos, parent->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    pos += put_varint(out + pos, port);
    pos += put_varint(out + pos, seq);
    pos += put_varint(out + pos, depth);
    pos += put_varint(out + pos, sig_len);
    memcpy(out + pos, sig, sig_len);
    pos += sig_len;
    return pos;
}

static int signed_info_test(void)
{
    jnet_identity_config idcfg = jnet_identity_config_classic();
    signed_host h;
    jnet_route_config cfg;
    jnet_route_host host;
    jnet_route *route = NULL;
    jnet_route_event event;
    uint8_t frame[512];
    size_t len;

    memset(&h, 0, sizeof(h));
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&h.self, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&h.peer, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&h.victim, &idcfg) == JNET_OK);

    memset(&host, 0, sizeof(host));
    host.ctx = &h;
    host.send = sh_send;
    host.deliver = sh_deliver;
    host.lookup_result = sh_lookup_result;
    host.parent_changed = sh_parent;
    host.stat = sh_stat;
    host.sign = sh_sign;
    host.lookup_key = sh_lookup_key;
    cfg = jnet_route_config_default(h.self.id);
    CHECK(jnet_route_create(jnet_route_algo_ironwood_full(), &cfg, &host,
                            &route) == JNET_OK);

    memset(&event, 0, sizeof(event));
    event.kind = JNET_ROUTE_EV_LINK_UP;
    event.now_ms = 1;
    event.link = 1;
    event.peer = h.peer.id;
    CHECK(jnet_route_dispatch(route, &event) == JNET_OK);

    /* Forged: victim's row signed by the wrong identity must be rejected. */
    len = build_info_frame(frame, sizeof(frame), &h.peer, &h.peer,
                           &h.victim.id, &h.peer.id, 7, 10, 2);
    CHECK(len != 0);
    memset(&event, 0, sizeof(event));
    event.kind = JNET_ROUTE_EV_RECV;
    event.now_ms = 2;
    event.link = 1;
    event.data = frame;
    event.len = len;
    CHECK(jnet_route_dispatch(route, &event) == JNET_OK);
    CHECK(h.info_bad > 0);
    CHECK(h.info_ok == 0);

    /* Forged parent consent: node sig is valid but psig is the wrong key. */
    len = build_info_frame(frame, sizeof(frame), &h.victim, &h.self,
                           &h.victim.id, &h.peer.id, 7, 11, 2);
    CHECK(len != 0);
    event.now_ms = 3;
    event.data = frame;
    event.len = len;
    CHECK(jnet_route_dispatch(route, &event) == JNET_OK);
    CHECK(h.info_bad > 1);
    CHECK(h.info_ok == 0);

    /* Valid: node sig by the victim and psig by the claimed parent. */
    len = build_info_frame(frame, sizeof(frame), &h.victim, &h.peer,
                           &h.victim.id, &h.peer.id, 7, 12, 2);
    CHECK(len != 0);
    event.now_ms = 4;
    event.data = frame;
    event.len = len;
    CHECK(jnet_route_dispatch(route, &event) == JNET_OK);
    CHECK(h.info_ok > 0);

    /* Parent side: a valid SIG_REQ must produce a verifiable SIG_RES. */
    h.last_len = 0;
    len = build_sig_req_frame(frame, sizeof(frame), &h.peer, &h.self.id,
                              9, 20, 2);
    CHECK(len != 0);
    event.now_ms = 5;
    event.data = frame;
    event.len = len;
    CHECK(jnet_route_dispatch(route, &event) == JNET_OK);
    CHECK(h.last_len > 2u);
    CHECK(h.last_frame[0] == 0xA7u);
    CHECK(h.last_frame[1] == 3u); /* IW_PKT_PROTO_SIG_RES */
    {
        jnet_node_id key;
        jnet_node_id parent;
        uint64_t port;
        uint64_t seq;
        uint64_t depth;
        uint64_t psig_len;
        uint8_t message[128];
        size_t message_len;
        size_t pos = 2;
        const uint8_t *psig;

        CHECK(h.last_len >= pos + 2u * JNET_NODE_ID_SIZE);
        memcpy(key.bytes, h.last_frame + pos, JNET_NODE_ID_SIZE);
        pos += JNET_NODE_ID_SIZE;
        memcpy(parent.bytes, h.last_frame + pos, JNET_NODE_ID_SIZE);
        pos += JNET_NODE_ID_SIZE;
        CHECK(get_varint(h.last_frame, h.last_len, &pos, &port));
        CHECK(get_varint(h.last_frame, h.last_len, &pos, &seq));
        CHECK(get_varint(h.last_frame, h.last_len, &pos, &depth));
        CHECK(get_varint(h.last_frame, h.last_len, &pos, &psig_len));
        CHECK(port == 9 && seq == 20 && depth == 2 &&
              psig_len == 64u && pos + psig_len <= h.last_len);
        CHECK(memcmp(key.bytes, h.peer.id.bytes, JNET_NODE_ID_SIZE) == 0);
        CHECK(memcmp(parent.bytes, h.self.id.bytes, JNET_NODE_ID_SIZE) == 0);
        psig = h.last_frame + pos;
        message_len = info_message(&h.peer.id, &h.self.id, 9, 20, 2,
                                   message);
        CHECK(jnet_crypto_verify(JNET_ALG_SIG_ED25519,
                                 h.self.sig_pk, h.self.sig_pk_len,
                                 message, message_len,
                                 psig, (size_t)psig_len) == JNET_OK);
    }

    jnet_route_destroy(route);
    jnet_identity_clear(&h.self);
    jnet_identity_clear(&h.peer);
    jnet_identity_clear(&h.victim);
    return 0;
}

int main(void)
{
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id ids[5];
    const jnet_route_algo_ops *algo = jnet_route_algo_ironwood_full();
    jnet_time_ms deadline;
    int i;

    CHECK(algo != NULL);
    CHECK(strcmp(algo->name, "ironwood_full") == 0);

    memset(&cb, 0, sizeof(cb));
    cb.lookup = on_lookup;
    cb.deliver = on_deliver;
    sim = jnet_sim_create(10, 5, &cb);
    CHECK(sim != NULL);

    for (i = 0; i < 5; ++i) {
        jnet_route_config cfg;

        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(70 + i);
        cfg = jnet_route_config_default(ids[i]);
        CHECK(jnet_sim_add_node_config(sim, ids[i], algo, &cfg) == i);
    }
    for (i = 0; i < 4; ++i) {
        CHECK(jnet_sim_add_link(sim, i, i + 1) > 0);
    }
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 3000);

    lookup_done = 0;
    lookup_ok = 0;
    CHECK(jnet_sim_lookup(sim, 0, &ids[4], 1) == JNET_OK);
    deadline = jnet_sim_now(sim) + 2000;
    while (!lookup_done && jnet_sim_now(sim) < deadline) {
        jnet_sim_run_until(sim, jnet_sim_now(sim) + 20);
    }
    CHECK(lookup_done);
    CHECK(lookup_ok);

    delivered_node = -1;
    CHECK(jnet_sim_send(sim, 0, &ids[4], (const uint8_t *)"f", 1) == JNET_OK);
    deadline = jnet_sim_now(sim) + 2000;
    while (delivered_node != 4 && jnet_sim_now(sim) < deadline) {
        jnet_sim_run_until(sim, jnet_sim_now(sim) + 20);
    }
    CHECK(delivered_node == 4);

    jnet_sim_destroy(sim);
    CHECK(signed_info_test() == 0);
    return 0;
}
