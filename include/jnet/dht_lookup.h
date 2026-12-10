#ifndef JNET_DHT_LOOKUP_H
#define JNET_DHT_LOOKUP_H

#include <stddef.h>

#include "jnet/export.h"
#include "jnet/status.h"
#include "jnet/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JNET_DHT_LOOKUP_MAX 64u
/* Standard Kademlia: iterative lookup only needs to query the k closest
 * known nodes. Querying every discovered candidate makes convergence
 * needlessly slow on larger graphs. */
#define JNET_DHT_LOOKUP_K 16u

typedef struct jnet_dht_lookup {
    jnet_node_id target;
    jnet_node_id candidates[JNET_DHT_LOOKUP_MAX];
    uint8_t queried[JNET_DHT_LOOKUP_MAX];
    size_t count;
    int done;
} jnet_dht_lookup;

JNET_API jnet_status jnet_dht_lookup_init(jnet_dht_lookup *lookup,
                                          const jnet_node_id *target,
                                          const jnet_node_id *initial,
                                          size_t initial_count);
JNET_API jnet_status jnet_dht_lookup_add(jnet_dht_lookup *lookup,
                                         const jnet_node_id *ids, size_t count);
JNET_API const jnet_node_id *jnet_dht_lookup_next(jnet_dht_lookup *lookup);
JNET_API void jnet_dht_lookup_finish(jnet_dht_lookup *lookup);
JNET_API int jnet_dht_lookup_done(const jnet_dht_lookup *lookup);
JNET_API size_t jnet_dht_lookup_count(const jnet_dht_lookup *lookup);
JNET_API const jnet_node_id *jnet_dht_lookup_best(const jnet_dht_lookup *lookup);

#ifdef __cplusplus
}
#endif

#endif /* JNET_DHT_LOOKUP_H */

