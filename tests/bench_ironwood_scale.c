#include <jnet/jnet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#define NOW_MS() ((unsigned long long)GetTickCount64())
#else
#include <time.h>
static unsigned long long NOW_MS(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000ull +
           (unsigned long long)(ts.tv_nsec / 1000000);
}
#endif

static uint32_t rng_state = 0x12345678u;

static uint32_t rnd(void)
{
    rng_state = rng_state * 1664525u + 1013904223u;
    return rng_state;
}

static int lookup_ok;
static int lookup_done;
static int lookup_timeout;
static int lookup_noroute;
static int lookup_other;
static int delivered_node = -1;

static void on_lookup(void *ctx, int node, const jnet_node_id *dst,
                      uint64_t req, jnet_status status,
                      const jnet_node_id *path, size_t path_len)
{
    (void)ctx; (void)node; (void)dst; (void)req; (void)path; (void)path_len;
    lookup_ok = status == JNET_OK;
    lookup_done = 1;
    if (status == JNET_ERR_TIMEOUT) {
        ++lookup_timeout;
    } else if (status == JNET_ERR_NO_ROUTE) {
        ++lookup_noroute;
    } else if (status != JNET_OK) {
        ++lookup_other;
    }
}

static void on_deliver(void *ctx, int node, const jnet_node_id *src,
                       const jnet_node_id *dst, const uint8_t *data, size_t len)
{
    (void)ctx; (void)src; (void)dst; (void)data; (void)len;
    delivered_node = node;
}

int main(int argc, char **argv)
{
    int n = argc > 1 ? atoi(argv[1]) : 500;
    int extra = argc > 2 ? atoi(argv[2]) : n / 10;
    int lookups = argc > 3 ? atoi(argv[3]) : 100;
    int sends = argc > 4 ? atoi(argv[4]) : 20;
    int warmup = argc > 5 ? atoi(argv[5]) : 5000;
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id *ids;
    uint8_t *adj;
    unsigned long long start;
    unsigned long long setup_ms;
    unsigned long long run_ms;
    int links = 0;
    int lookups_ok = 0;
    int sends_ok = 0;
    int lookup_lat_count = 0;
    int lookup_unfinished = 0;
    uint64_t lookup_lat_sum = 0;
    uint64_t lookup_lat_max = 0;
    int *pair_a = NULL;
    int *pair_b = NULL;
    int send_looked_up = getenv("JNET_SEND_LOOKED_UP") != NULL;
    const jnet_route_algo_ops *algo =
        getenv("JNET_BACKEND_FULL") != NULL ? jnet_route_algo_ironwood_full()
                                            : jnet_route_algo_ironwood();
    int i;

    if (n < 2 || n > 16384) {
        fprintf(stderr, "nodes must be 2..16384\n");
        return 2;
    }
    ids = (jnet_node_id *)calloc((size_t)n, sizeof(*ids));
    adj = (uint8_t *)calloc((size_t)n * (size_t)n, 1);
    pair_a = (int *)calloc((size_t)lookups, sizeof(int));
    pair_b = (int *)calloc((size_t)lookups, sizeof(int));
    if (ids == NULL || adj == NULL || pair_a == NULL || pair_b == NULL) {
        fprintf(stderr, "oom\n");
        return 2;
    }
    memset(&cb, 0, sizeof(cb));
    cb.lookup = on_lookup;
    cb.deliver = on_deliver;
    sim = jnet_sim_create(10, 5, &cb);
    if (sim == NULL) {
        fprintf(stderr, "sim create failed\n");
        return 2;
    }
    {
        const char *loss = getenv("JNET_LOSS_PPM");
        const char *jitter = getenv("JNET_JITTER_MS");
        const char *dup = getenv("JNET_DUP_PPM");

        if (loss != NULL) {
            jnet_sim_set_loss(sim, (uint32_t)strtoul(loss, NULL, 10));
        }
        if (jitter != NULL) {
            jnet_sim_set_jitter(sim, (jnet_time_ms)strtoul(jitter, NULL, 10));
        }
        if (dup != NULL) {
            jnet_sim_set_duplicate(sim, (uint32_t)strtoul(dup, NULL, 10));
        }
    }
    start = NOW_MS();
    for (i = 0; i < n; ++i) {
        jnet_route_config cfg;

        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(i + 1);
        ids[i].bytes[1] = (uint8_t)((i + 1) >> 8);
        cfg = jnet_route_config_default(ids[i]);
        if (getenv("JNET_NO_PATH_CACHE") != NULL) {
            cfg.cache_ttl_ms = 0;
        }
        if (getenv("JNET_COORDS") != NULL) {
            cfg.use_coords = 1;
        } else if (getenv("JNET_NO_COORDS") != NULL) {
            cfg.use_coords = 0;
        }
        if (jnet_sim_add_node_config(sim, ids[i], algo,
                                     &cfg) != i) {
            fprintf(stderr, "add node %d failed\n", i);
            return 2;
        }
    }
    for (i = 1; i < n; ++i) {
        int parent = (int)(rnd() % (uint32_t)i);

        if (jnet_sim_add_link(sim, i, parent) > 0) {
            adj[(size_t)i * (size_t)n + (size_t)parent] = 1;
            adj[(size_t)parent * (size_t)n + (size_t)i] = 1;
            ++links;
        }
    }
    for (i = 0; i < extra * 20 && links < n + extra; ++i) {
        int a = (int)(rnd() % (uint32_t)n);
        int b = (int)(rnd() % (uint32_t)n);

        if (a == b || adj[(size_t)a * (size_t)n + (size_t)b]) {
            continue;
        }
        if (jnet_sim_add_link(sim, a, b) > 0) {
            adj[(size_t)a * (size_t)n + (size_t)b] = 1;
            adj[(size_t)b * (size_t)n + (size_t)a] = 1;
            ++links;
        }
    }
    setup_ms = NOW_MS() - start;
    start = NOW_MS();
    jnet_sim_run_until(sim, jnet_sim_now(sim) + (jnet_time_ms)warmup);
    run_ms = NOW_MS() - start;
    if (getenv("JNET_DEBUG_WARMUP") != NULL) {
        jnet_sim_stats ws = jnet_sim_get_stats(sim);

        fprintf(stderr, "after warmup: parent_changes=%llu\n",
                (unsigned long long)ws.parent_changes);
    }

    for (i = 0; i < lookups; ++i) {
        int a = (int)(rnd() % (uint32_t)n);
        int b = (int)(rnd() % (uint32_t)n);

        if (a == b) {
            --i;
            continue;
        }
        pair_a[i] = a;
        pair_b[i] = b;
        lookup_ok = 0;
        lookup_done = 0;
        if (jnet_sim_lookup(sim, a, &ids[b], (uint64_t)(i + 1)) != JNET_OK) {
            ++lookup_unfinished;
            continue;
        }
        {
            jnet_time_ms lookup_start = jnet_sim_now(sim);
            jnet_time_ms deadline = lookup_start + 2000;

            while (!lookup_done && jnet_sim_now(sim) < deadline) {
                jnet_sim_run_until(sim, jnet_sim_now(sim) + 20);
            }
            if (lookup_done) {
                uint64_t lat = (uint64_t)(jnet_sim_now(sim) - lookup_start);

                lookup_lat_sum += lat;
                ++lookup_lat_count;
                if (lat > lookup_lat_max) {
                    lookup_lat_max = lat;
                }
            } else {
                ++lookup_unfinished;
            }
        }
        if (lookup_ok) {
            ++lookups_ok;
        } else {
            fprintf(stderr, "lookup failed: a=%d b=%d\n", a, b);
        }
    }
    for (i = 0; i < sends; ++i) {
        int a;
        int b;

        if (send_looked_up && lookups > 0) {
            int idx = (int)(rnd() % (uint32_t)lookups);

            a = pair_a[idx];
            b = pair_b[idx];
        } else {
            a = (int)(rnd() % (uint32_t)n);
            b = (int)(rnd() % (uint32_t)n);
        }
        if (a == b) {
            --i;
            continue;
        }
        delivered_node = -1;
        if (jnet_sim_send(sim, a, &ids[b], (const uint8_t *)"x", 1) !=
            JNET_OK) {
            continue;
        }
        {
            jnet_time_ms deadline = jnet_sim_now(sim) + 2000;

            while (delivered_node != b && jnet_sim_now(sim) < deadline) {
                jnet_sim_run_until(sim, jnet_sim_now(sim) + 20);
            }
        }
        if (delivered_node == b) {
            ++sends_ok;
        }
    }
    {
        jnet_sim_stats st = jnet_sim_get_stats(sim);

        printf("nodes=%d links=%d setup=%llums run=%llums "
               "lookups=%d/%d sends=%d/%d (t=%d nr=%d o=%d)\n",
               n, links, setup_ms, run_ms, lookups_ok, lookups, sends_ok,
               sends, lookup_timeout, lookup_noroute, lookup_other);
        printf("packets: enq=%llu delivered=%llu dropped=%llu qdrop=%llu "
               "parent_changes=%llu\n",
               (unsigned long long)st.packets_enqueued,
               (unsigned long long)st.packets_delivered,
               (unsigned long long)st.packets_dropped,
               (unsigned long long)st.packets_queue_dropped,
               (unsigned long long)st.parent_changes);
        printf("lookup latency: avg=%llums max=%llums unfinished=%d\n",
               lookup_lat_count != 0
                   ? (unsigned long long)(lookup_lat_sum /
                                          (uint64_t)lookup_lat_count)
                   : 0ull,
               (unsigned long long)lookup_lat_max, lookup_unfinished);
        printf("route stats: started=%llu ok=%llu timeout=%llu no_route=%llu "
               "broken=%llu dead_end=%llu ttl=%llu path_full=%llu "
               "reverse_miss=%llu data_broken=%llu hits=%llu "
               "dead_root=%llu dead_in=%llu stale=%llu cdata=%llu "
               "croute=%llu cfall=%llu cno_root=%llu cno_child=%llu "
               "cno_parent=%llu rumor=%llu astale=%llu thr=%llu "
               "no_parent=%llu\n",
               (unsigned long long)st.lookup_started,
               (unsigned long long)st.lookup_ok,
               (unsigned long long)st.lookup_timeout,
               (unsigned long long)st.lookup_no_route,
               (unsigned long long)st.lookup_broken,
               (unsigned long long)st.lookup_dead_end,
               (unsigned long long)st.lookup_ttl,
               (unsigned long long)st.lookup_path_full,
               (unsigned long long)st.notify_reverse_miss,
               (unsigned long long)st.data_broken,
               (unsigned long long)st.lookup_hits,
               (unsigned long long)st.lookup_dead_root,
               (unsigned long long)st.lookup_dead_incoming,
               (unsigned long long)st.path_stale,
               (unsigned long long)st.coord_data,
               (unsigned long long)st.coord_route,
               (unsigned long long)st.coord_fallback,
               (unsigned long long)st.coord_no_root,
               (unsigned long long)st.coord_no_child,
               (unsigned long long)st.coord_no_parent,
               (unsigned long long)st.data_rumor,
               (unsigned long long)st.announce_stale,
               (unsigned long long)st.lookup_throttled,
               (unsigned long long)st.nodes_without_parent);
    }
    jnet_sim_destroy(sim);
    free(pair_a);
    free(pair_b);
    free(adj);
    free(ids);
    return (lookups_ok == lookups && sends_ok == sends) ? 0 : 1;
}
