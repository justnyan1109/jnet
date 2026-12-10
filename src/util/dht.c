#include "jnet/dht.h"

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

jnet_status jnet_dht_init(jnet_dht *dht, jnet_node_id self)
{
    if (dht == NULL) {
        return JNET_ERR_INVALID;
    }
    memset(dht, 0, sizeof(*dht));
    dht->self = self;
    return JNET_OK;
}

jnet_status jnet_dht_add(jnet_dht *dht, const jnet_node_id *id)
{
    size_t i;
    if (dht == NULL || id == NULL) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < dht->count; ++i) {
        if (jnet_node_id_equal(&dht->nodes[i], id)) {
            return JNET_ERR_EXISTS;
        }
    }
    if (dht->count >= JNET_DHT_MAX_NODES) {
        return JNET_ERR_FULL;
    }
    dht->nodes[dht->count++] = *id;
    return JNET_OK;
}

jnet_status jnet_dht_remove(jnet_dht *dht, const jnet_node_id *id)
{
    size_t i;
    if (dht == NULL || id == NULL) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < dht->count; ++i) {
        if (jnet_node_id_equal(&dht->nodes[i], id)) {
            dht->nodes[i] = dht->nodes[--dht->count];
            return JNET_OK;
        }
    }
    return JNET_ERR_NOT_FOUND;
}

size_t jnet_dht_closest(const jnet_dht *dht, const jnet_node_id *target,
                        jnet_node_id *out, size_t max)
{
    size_t count = 0;
    size_t i;
    size_t j;

    if (dht == NULL || target == NULL || out == NULL || max == 0) {
        return 0;
    }
    for (i = 0; i < dht->count; ++i) {
        size_t pos = 0;
        while (pos < count && !xor_less(&dht->nodes[i], &out[pos], target)) {
            ++pos;
        }
        if (pos >= max) {
            continue;
        }
        if (count < max) {
            ++count;
        }
        for (j = count - 1; j > pos; --j) {
            out[j] = out[j - 1];
        }
        out[pos] = dht->nodes[i];
    }
    return count;
}

size_t jnet_dht_count(const jnet_dht *dht)
{
    return dht != NULL ? dht->count : 0;
}
