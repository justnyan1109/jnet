#ifndef JNET_DHT_H
#define JNET_DHT_H

#include <stddef.h>

#include "jnet/export.h"
#include "jnet/status.h"
#include "jnet/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JNET_DHT_MAX_NODES 64u

typedef struct jnet_dht {
    jnet_node_id self;
    jnet_node_id nodes[JNET_DHT_MAX_NODES];
    size_t count;
} jnet_dht;

JNET_API jnet_status jnet_dht_init(jnet_dht *dht, jnet_node_id self);
JNET_API jnet_status jnet_dht_add(jnet_dht *dht, const jnet_node_id *id);
JNET_API jnet_status jnet_dht_remove(jnet_dht *dht, const jnet_node_id *id);
JNET_API size_t jnet_dht_closest(const jnet_dht *dht,
                                 const jnet_node_id *target,
                                 jnet_node_id *out, size_t max);
JNET_API size_t jnet_dht_count(const jnet_dht *dht);

#ifdef __cplusplus
}
#endif

#endif /* JNET_DHT_H */
