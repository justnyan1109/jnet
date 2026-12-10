#include "jnet/dht_lookup.h"

#include <string.h>

static int xor_less(const jnet_node_id *a, const jnet_node_id *b,
                    const jnet_node_id *target)
{
    size_t i;
    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        uint8_t da = (uint8_t)(a->bytes[i] ^ target->bytes[i]);
        uint8_t db = (uint8_t)(b->bytes[i] ^ target->bytes[i]);
        if (da != db) {
            return da < db;
        }
    }
    return 0;
}

jnet_status jnet_dht_lookup_init(jnet_dht_lookup *lookup,
                                 const jnet_node_id *target,
                                 const jnet_node_id *initial,
                                 size_t initial_count)
{
    if (lookup == NULL || target == NULL) {
        return JNET_ERR_INVALID;
    }
    memset(lookup, 0, sizeof(*lookup));
    lookup->target = *target;
    if (initial != NULL && initial_count != 0) {
        return jnet_dht_lookup_add(lookup, initial, initial_count);
    }
    return JNET_OK;
}

jnet_status jnet_dht_lookup_add(jnet_dht_lookup *lookup,
                                const jnet_node_id *ids, size_t count)
{
    size_t i;
    if (lookup == NULL || (ids == NULL && count != 0)) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < count; ++i) {
        size_t pos;
        size_t j;
        int seen = 0;
        for (j = 0; j < lookup->count; ++j) {
            if (jnet_node_id_equal(&lookup->candidates[j], &ids[i])) {
                seen = 1;
                break;
            }
        }
        if (seen) {
            continue;
        }
        pos = 0;
        while (pos < lookup->count &&
               !xor_less(&ids[i], &lookup->candidates[pos], &lookup->target)) {
            ++pos;
        }
        if (pos >= JNET_DHT_LOOKUP_MAX) {
            continue;
        }
        if (lookup->count < JNET_DHT_LOOKUP_MAX) {
            ++lookup->count;
        }
        for (j = lookup->count - 1; j > pos; --j) {
            lookup->candidates[j] = lookup->candidates[j - 1];
            lookup->queried[j] = lookup->queried[j - 1];
        }
        lookup->candidates[pos] = ids[i];
        lookup->queried[pos] = 0;
        lookup->done = 0;
    }
    return JNET_OK;
}

const jnet_node_id *jnet_dht_lookup_next(jnet_dht_lookup *lookup)
{
    size_t i;
    size_t limit;
    if (lookup == NULL || lookup->done) {
        return NULL;
    }
    limit = lookup->count < JNET_DHT_LOOKUP_K ? lookup->count
                                              : JNET_DHT_LOOKUP_K;
    for (i = 0; i < limit; ++i) {
        if (!lookup->queried[i]) {
            lookup->queried[i] = 1;
            return &lookup->candidates[i];
        }
    }
    lookup->done = 1;
    return NULL;
}

void jnet_dht_lookup_finish(jnet_dht_lookup *lookup)
{
    if (lookup != NULL) {
        lookup->done = 1;
    }
}

int jnet_dht_lookup_done(const jnet_dht_lookup *lookup)
{
    return lookup != NULL && lookup->done;
}

size_t jnet_dht_lookup_count(const jnet_dht_lookup *lookup)
{
    return lookup != NULL ? lookup->count : 0;
}

const jnet_node_id *jnet_dht_lookup_best(const jnet_dht_lookup *lookup)
{
    if (lookup == NULL || lookup->count == 0) {
        return NULL;
    }
    return &lookup->candidates[0];
}
