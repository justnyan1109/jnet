#ifndef JNET_DHT_MSG_H
#define JNET_DHT_MSG_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/export.h"
#include "jnet/status.h"
#include "jnet/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JNET_DHT_MSG_FIND_NODE 1u
#define JNET_DHT_MSG_NODES     2u
#define JNET_DHT_MSG_MAX_NODES 32u

JNET_API jnet_status jnet_dht_msg_find_node(const jnet_node_id *origin,
                                            const jnet_node_id *target,
                                            uint8_t *out, size_t *out_len);
JNET_API jnet_status jnet_dht_msg_nodes(const jnet_node_id *origin,
                                        const jnet_node_id *target,
                                        const jnet_node_id *ids, size_t count,
                                        uint8_t *out, size_t *out_len);
JNET_API jnet_status jnet_dht_msg_parse(const uint8_t *data, size_t len,
                                        uint8_t *type,
                                        jnet_node_id *origin,
                                        jnet_node_id *target,
                                        jnet_node_id *ids, size_t *count);

#ifdef __cplusplus
}
#endif

#endif /* JNET_DHT_MSG_H */
