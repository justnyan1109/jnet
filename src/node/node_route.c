#include "node_internal.h"

#include <stdlib.h>

/*
 * The exact-Ironwood backend is still experimental and wire-incompatible with
 * the compact default, so it stays behind an explicit opt-in. Tests select it
 * the same way, which makes real-network runs reproducible.
 */
const jnet_route_algo_ops *node_ironwood_algo(void)
{
    const char *full = getenv("JNET_BACKEND_FULL");
    const char *mesh = getenv("JNET_BACKEND_MESH");

    if (full != NULL && full[0] != '\0' && full[0] != '0') {
        return jnet_route_algo_ironwood_full();
    }
    if (mesh != NULL && mesh[0] != '\0' && mesh[0] != '0') {
        return jnet_route_algo_ironwood_mesh();
    }
    return jnet_route_algo_ironwood();
}

void node_route_stat(void *ctx, jnet_route_stat stat, uint64_t value)
{
    jnet_node *node = (jnet_node *)ctx;

    if (node != NULL && stat > 0 &&
        stat <= JNET_ROUTE_STAT_SIGNED_INFO_BAD) {
        node->route_stats[stat] += value;
    }
}

jnet_status node_route_sign(void *ctx, const uint8_t *data, size_t len,
                                   uint8_t *sig, size_t *sig_len)
{
    jnet_node *node = (jnet_node *)ctx;
    const jnet_identity *identity;

    if (node == NULL || data == NULL || sig == NULL || sig_len == NULL) {
        return JNET_ERR_INVALID;
    }
    identity = node->cfg.identity;
    if (identity == NULL || identity->sig_sk_len == 0) {
        return JNET_ERR_UNSUPPORTED;
    }
    return jnet_crypto_sign(identity->sig_alg, identity->sig_sk,
                            identity->sig_sk_len, data, len, sig, sig_len);
}

jnet_status node_route_lookup_key(void *ctx, const jnet_node_id *id,
                                         uint8_t *sig_pk, size_t *sig_len,
                                         uint8_t *pq_pk, size_t *pq_len)
{
    jnet_node *node = (jnet_node *)ctx;
    jnet_status status;

    if (node == NULL || id == NULL) {
        return JNET_ERR_INVALID;
    }
    status = jnet_node_key_lookup(node, id, sig_pk, sig_len, pq_pk, pq_len);
    if (status == JNET_OK) {
        return JNET_OK;
    }
    return jnet_node_peer_key(node, id, sig_pk, sig_len, pq_pk, pq_len);
}

void node_lookup_cb(void *ctx, const jnet_node_id *dst,
                           uint64_t request_id, jnet_status status,
                           const jnet_node_id *path, size_t path_len)
{
    jnet_node *node = (jnet_node *)ctx;

    node_event_emit(node, JNET_NODE_EVENT_LOOKUP, &node->self, dst, 0,
                    (uint16_t)status, path_len, 0);
    if (node->cfg.on_lookup_done != NULL) {
        node->cfg.on_lookup_done(node->cfg.ctx, dst, request_id, status, path,
                                 path_len);
    }
}
