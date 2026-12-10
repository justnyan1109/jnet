#ifndef JNET_LOCATOR_H
#define JNET_LOCATOR_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/alloc.h"
#include "jnet/export.h"
#include "jnet/route.h"
#include "jnet/status.h"
#include "jnet/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JNET_LOCATOR_ABI_VERSION 1u

/*
 * Destination lookup is independent from packet forwarding. A locator gets
 * link events and opaque bytes, and returns a node-ID path.
 */
typedef struct jnet_locator_config {
    jnet_node_id self;
    jnet_time_ms timeout_ms;
    uint16_t max_links;
    uint16_t max_depth;
    uint8_t ttl;
    jnet_allocator alloc;
} jnet_locator_config;

typedef struct jnet_locator_host {
    void *ctx;
    jnet_allocator alloc;
    void (*send)(void *ctx, jnet_link_id link, const uint8_t *data, size_t len);
    void (*send_to_node)(void *ctx, const jnet_node_id *dst,
                         const uint8_t *data, size_t len);
    void (*result)(void *ctx, const jnet_node_id *dst, uint64_t request_id,
                   jnet_status status, const jnet_node_id *path,
                   size_t path_len);
    int (*bloom_contains)(void *ctx, const jnet_node_id *dst);
    jnet_link_id (*parent_link)(void *ctx);
    jnet_link_id (*best_child)(void *ctx, const jnet_node_id *dst);
} jnet_locator_host;

typedef struct jnet_locator_ops {
    const char *name;
    uint32_t abi_version;
    size_t state_size;
    jnet_status (*init)(void *state, const jnet_locator_config *config,
                        const jnet_locator_host *host);
    void (*fini)(void *state);
    jnet_status (*event)(void *state, const jnet_route_event *event);
} jnet_locator_ops;

typedef struct jnet_locator jnet_locator;

JNET_API jnet_locator_config jnet_locator_config_default(jnet_node_id self);
JNET_API jnet_status jnet_locator_create(const jnet_locator_ops *ops,
                                         const jnet_locator_config *config,
                                         const jnet_locator_host *host,
                                         jnet_locator **out);
JNET_API void jnet_locator_destroy(jnet_locator *locator);
JNET_API jnet_status jnet_locator_event(jnet_locator *locator,
                                        const jnet_route_event *event);

JNET_API const jnet_locator_ops *jnet_locator_flood(void);
JNET_API const jnet_locator_ops *jnet_locator_dht(void);
JNET_API const jnet_locator_ops *jnet_locator_by_name(const char *name);

#ifdef __cplusplus
}
#endif

#endif /* JNET_LOCATOR_H */
