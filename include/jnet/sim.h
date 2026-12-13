#ifndef JNET_SIM_H
#define JNET_SIM_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/export.h"
#include "jnet/route.h"
#include "jnet/status.h"
#include "jnet/types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct jnet_sim jnet_sim;

typedef void (*jnet_sim_deliver_cb)(void *ctx, int node,
                                    const jnet_node_id *src,
                                    const jnet_node_id *dst,
                                    const uint8_t *data, size_t len);
typedef void (*jnet_sim_lookup_cb)(void *ctx, int node,
                                   const jnet_node_id *dst,
                                   uint64_t request_id, jnet_status status,
                                   const jnet_node_id *path, size_t path_len);
typedef void (*jnet_sim_parent_cb)(void *ctx, int node,
                                   const jnet_node_id *parent);

typedef struct jnet_sim_callbacks {
    void *ctx;
    jnet_sim_deliver_cb deliver;
    jnet_sim_lookup_cb lookup;
    jnet_sim_parent_cb parent;
} jnet_sim_callbacks;

typedef enum jnet_sim_event_type {
    JNET_SIM_EVENT_NODE_ADDED = 1,
    JNET_SIM_EVENT_NODE_REMOVED,
    JNET_SIM_EVENT_LINK_ADDED,
    JNET_SIM_EVENT_LINK_REMOVED,
    JNET_SIM_EVENT_LINK_DOWN,
    JNET_SIM_EVENT_PACKET_SENT,
    JNET_SIM_EVENT_PACKET_DELIVERED,
    JNET_SIM_EVENT_PACKET_DROPPED,
    JNET_SIM_EVENT_PACKET_DUPLICATED,
    JNET_SIM_EVENT_LOOKUP,
    JNET_SIM_EVENT_PARENT_CHANGED
} jnet_sim_event_type;

typedef struct jnet_sim_event {
    uint64_t seq;
    jnet_time_ms at;
    jnet_sim_event_type type;
    int from;
    int to;
    jnet_link_id link;
    uint64_t request_id;
    jnet_status status;
    size_t len;
    /* 0 = unknown; 1..6 = tree frame type; 0x80|type = Ironwood frame. */
    uint8_t packet_class;
} jnet_sim_event;

typedef void (*jnet_sim_event_cb)(void *ctx, const jnet_sim_event *event);

typedef struct jnet_sim_node_info {
    jnet_node_id id;
    int parent; /* -1 when the node has no parent */
} jnet_sim_node_info;

typedef struct jnet_sim_link_info {
    jnet_link_id id;
    int a;
    int b;
    int up;
    jnet_time_ms latency_ms;
    uint32_t loss_ppm;
} jnet_sim_link_info;

typedef struct jnet_sim_stats {
    uint64_t packets_enqueued;
    uint64_t packets_delivered;
    uint64_t packets_dropped;
    uint64_t packets_duplicated;
    uint64_t packets_queue_dropped;
    uint64_t parent_changes;
    /* Route diagnostics. */
    uint64_t lookup_started;
    uint64_t lookup_ok;
    uint64_t lookup_timeout;
    uint64_t lookup_no_route;
    uint64_t lookup_broken;
    uint64_t lookup_dead_end;
    uint64_t lookup_ttl;
    uint64_t lookup_path_full;
    uint64_t notify_reverse_miss;
    uint64_t data_broken;
    uint64_t lookup_hits;
    uint64_t lookup_dead_root;
    uint64_t lookup_dead_incoming;
    uint64_t path_stale;
    uint64_t coord_data;
    uint64_t coord_route;
    uint64_t coord_fallback;
    uint64_t coord_no_root;
    uint64_t coord_no_child;
    uint64_t coord_no_parent;
    uint64_t data_rumor;
    uint64_t announce_stale;
    uint64_t lookup_throttled;
    uint64_t nodes_without_parent;
} jnet_sim_stats;

JNET_API jnet_sim *jnet_sim_create(jnet_time_ms tick_ms,
                                   jnet_time_ms latency_ms,
                                   const jnet_sim_callbacks *callbacks);
JNET_API void jnet_sim_destroy(jnet_sim *sim);

JNET_API int jnet_sim_add_node(jnet_sim *sim, jnet_node_id id,
                               const jnet_route_algo_ops *algo);
JNET_API int jnet_sim_add_node_config(jnet_sim *sim, jnet_node_id id,
                                      const jnet_route_algo_ops *algo,
                                      const jnet_route_config *config);
/* Per-node allocator injection: route state and dynamic Bloom/payload for
 * this node are allocated through this allocator, not a shared heap. */
JNET_API int jnet_sim_add_node_config_alloc(jnet_sim *sim, jnet_node_id id,
                                            const jnet_route_algo_ops *algo,
                                            const jnet_route_config *config,
                                            jnet_allocator alloc);
JNET_API int jnet_sim_add_link(jnet_sim *sim, int a, int b);
JNET_API int jnet_sim_add_link_ex(jnet_sim *sim, int a, int b,
                                  jnet_time_ms latency_ms, uint32_t loss_ppm);
JNET_API jnet_status jnet_sim_remove_link(jnet_sim *sim, int link_id);
JNET_API jnet_status jnet_sim_remove_node(jnet_sim *sim, int index);
JNET_API void jnet_sim_link_down(jnet_sim *sim, int link_id);

JNET_API jnet_status jnet_sim_send(jnet_sim *sim, int from,
                                   const jnet_node_id *dst,
                                   const uint8_t *data, size_t len);
JNET_API jnet_status jnet_sim_lookup(jnet_sim *sim, int from,
                                     const jnet_node_id *dst,
                                     uint64_t request_id);
JNET_API void jnet_sim_run_until(jnet_sim *sim, jnet_time_ms until_ms);
JNET_API jnet_time_ms jnet_sim_now(const jnet_sim *sim);
JNET_API void jnet_sim_set_loss(jnet_sim *sim, uint32_t loss_ppm);
JNET_API void jnet_sim_set_jitter(jnet_sim *sim, jnet_time_ms jitter_ms);
JNET_API void jnet_sim_set_duplicate(jnet_sim *sim, uint32_t duplicate_ppm);
JNET_API void jnet_sim_set_latency(jnet_sim *sim, jnet_time_ms latency_ms);
/* Extra per-packet delay and on-wire overhead used by UI profiles. */
JNET_API void jnet_sim_set_crypto(jnet_sim *sim, jnet_time_ms delay_ms,
                                  size_t overhead);
JNET_API void jnet_sim_set_event_cb(jnet_sim *sim, jnet_sim_event_cb cb,
                                    void *ctx);
JNET_API int jnet_sim_node_count(const jnet_sim *sim);
/* High-water mark of allocated node slots, including deleted holes. */
JNET_API int jnet_sim_node_slots(const jnet_sim *sim);
JNET_API int jnet_sim_link_count(const jnet_sim *sim);
JNET_API int jnet_sim_get_node(const jnet_sim *sim, int index,
                               jnet_sim_node_info *out);
JNET_API int jnet_sim_get_link(const jnet_sim *sim, int index,
                               jnet_sim_link_info *out);
JNET_API int jnet_sim_find_node(const jnet_sim *sim,
                                const jnet_node_id *id);
JNET_API jnet_sim_stats jnet_sim_get_stats(const jnet_sim *sim);
JNET_API jnet_status jnet_sim_converge(jnet_sim *sim, jnet_time_ms quiet_ms,
                                       jnet_time_ms timeout_ms,
                                       jnet_time_ms *elapsed_ms);

#ifdef __cplusplus
}
#endif

#endif /* JNET_SIM_H */
