#ifndef JNET_TYPES_H
#define JNET_TYPES_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "jnet/export.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JNET_NODE_ID_SIZE 32u

/*
 * Routing identity. It is intentionally opaque to the model: the mapping
 * between a node ID and a public key is a policy of the crypto/identity layer.
 */
typedef struct jnet_node_id {
    uint8_t bytes[JNET_NODE_ID_SIZE];
} jnet_node_id;

typedef uint32_t jnet_link_id;
typedef uint64_t jnet_time_ms;

#define JNET_LINK_NONE ((jnet_link_id)0)

typedef struct jnet_link_metrics {
    jnet_time_ms latency_ms;
    uint32_t loss_ppm;      /* parts per million, 0..1000000 */
    uint64_t bandwidth_bps; /* 0 means unknown */
} jnet_link_metrics;

static inline int jnet_node_id_cmp(const jnet_node_id *a, const jnet_node_id *b)
{
    return memcmp(a->bytes, b->bytes, JNET_NODE_ID_SIZE);
}

static inline int jnet_node_id_equal(const jnet_node_id *a, const jnet_node_id *b)
{
    return memcmp(a->bytes, b->bytes, JNET_NODE_ID_SIZE) == 0;
}

static inline int jnet_node_id_is_zero(const jnet_node_id *id)
{
    size_t i;
    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        if (id->bytes[i] != 0) {
            return 0;
        }
    }
    return 1;
}

static inline void jnet_node_id_set_zero(jnet_node_id *id)
{
    memset(id->bytes, 0, sizeof(id->bytes));
}

#ifdef __cplusplus
}
#endif

#endif /* JNET_TYPES_H */
