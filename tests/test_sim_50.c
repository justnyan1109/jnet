#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#define N 50
#define EXTRA_LINKS 40
#define LOOKUPS 100
#define SENDS 20

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

static uint32_t lcg(uint32_t *s)
{
    *s = *s * 1664525u + 1013904223u;
    return *s;
}

static int last_lookup_ok;
static jnet_status last_lookup_status;
static size_t last_path_len;
static int delivered;
static int delivered_node;
static uint8_t delivered_data[64];
static size_t delivered_len;

static void on_lookup(void *ctx, int node, const jnet_node_id *dst,
                      uint64_t req, jnet_status status,
                      const jnet_node_id *path, size_t path_len)
{
    (void)ctx; (void)node; (void)dst; (void)req; (void)path;
    last_lookup_ok = status == JNET_OK;
    last_lookup_status = status;
    last_path_len = path_len;
}

static void on_deliver(void *ctx, int node, const jnet_node_id *src,
                       const jnet_node_id *dst, const uint8_t *data, size_t len)
{
    (void)ctx; (void)src; (void)dst;
    delivered = 1;
    delivered_node = node;
    delivered_len = len > sizeof(delivered_data) ? sizeof(delivered_data) : len;
    memcpy(delivered_data, data, delivered_len);
}

/*
 * Builds a 50-node heterogeneous topology: a random spanning tree with
 * per-link latency/loss plus 40 extra cross edges. Then runs DHT locator
 * lookups and data sends between random pairs.
 */
static int run_seed(uint32_t seed, int verbose)
{
    static uint8_t adj[N][N];
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id ids[N];
    uint32_t rng = seed;
    jnet_time_ms conv = 0;
    jnet_sim_stats st;
    int links = 0;
    int i;
    int lookups_ok = 0;
    int sends_ok = 0;
    int lookups_timeout = 0;
    int lookups_noroute = 0;
    int lookups_other = 0;

    memset(adj, 0, sizeof(adj));
    memset(&cb, 0, sizeof(cb));
    cb.lookup = on_lookup;
    cb.deliver = on_deliver;
    sim = jnet_sim_create(10, 5, &cb);
    CHECK(sim != NULL);

    for (i = 0; i < N; ++i) {
        jnet_route_config cfg;
        int added;
        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(i + 1);
        ids[i].bytes[1] = (uint8_t)((i + 1) >> 8);
        cfg = jnet_route_config_default(ids[i]);
        cfg.locator_ops = jnet_locator_dht();
        cfg.use_bloom_data = 1;
        cfg.max_links = 64;
        added = jnet_sim_add_node_config(sim, ids[i], jnet_route_algo_tree(),
                                         &cfg);
        if (added != i) {
            fprintf(stderr, "add node %d failed (got %d)\n", i, added);
            jnet_sim_destroy(sim);
            return 1;
        }
    }

    /* Heterogeneous spanning tree: guaranteed connected. */
    for (i = 1; i < N; ++i) {
        int parent = (int)(lcg(&rng) % (uint32_t)i);
        jnet_time_ms lat = (jnet_time_ms)(1 + lcg(&rng) % 40);
        uint32_t loss = lcg(&rng) % 400;
        CHECK(jnet_sim_add_link_ex(sim, i, parent, lat, loss) > 0);
        adj[i][parent] = adj[parent][i] = 1;
        ++links;
    }
    /* Extra edges: degree/heterogeneity. */
    i = 0;
    while (i < EXTRA_LINKS) {
        int a = (int)(lcg(&rng) % N);
        int b = (int)(lcg(&rng) % N);
        if (a == b || adj[a][b]) {
            continue;
        }
        CHECK(jnet_sim_add_link_ex(sim, a, b,
                                   (jnet_time_ms)(1 + lcg(&rng) % 60),
                                   lcg(&rng) % 800) > 0);
        adj[a][b] = adj[b][a] = 1;
        ++links;
        ++i;
    }

    CHECK(jnet_sim_converge(sim, 500, 30000, &conv) == JNET_OK);

    for (i = 0; i < LOOKUPS; ++i) {
        int a = (int)(lcg(&rng) % N);
        int b = (int)(lcg(&rng) % N);
        if (a == b) {
            --i;
            continue;
        }
        last_lookup_ok = 0;
        last_lookup_status = JNET_OK;
        last_path_len = 0;
        CHECK(jnet_sim_lookup(sim, a, &ids[b], (uint64_t)(1000 + i)) == JNET_OK);
        jnet_sim_run_until(sim, jnet_sim_now(sim) + 4000);
        if (last_lookup_ok) {
            ++lookups_ok;
        } else if (last_lookup_status == JNET_ERR_TIMEOUT) {
            ++lookups_timeout;
        } else if (last_lookup_status == JNET_ERR_NO_ROUTE) {
            ++lookups_noroute;
        } else {
            ++lookups_other;
        }
    }

    for (i = 0; i < SENDS; ++i) {
        int a = (int)(lcg(&rng) % N);
        int b = (int)(lcg(&rng) % N);
        char text[16];
        if (a == b) {
            --i;
            continue;
        }
        snprintf(text, sizeof(text), "msg-%d", i);
        delivered = 0;
        delivered_node = -1;
        CHECK(jnet_sim_send(sim, a, &ids[b],
                            (const uint8_t *)text, strlen(text)) == JNET_OK);
        jnet_sim_run_until(sim, jnet_sim_now(sim) + 4000);
        if (delivered && delivered_node == b) {
            ++sends_ok;
        }
    }

    st = jnet_sim_get_stats(sim);
    if (verbose) {
        printf("50-node topology seed=0x%08x: nodes=%d links=%d "
               "convergence=%llu ms\n",
               (unsigned)seed, N, links, (unsigned long long)conv);
        printf("  lookups: %d/%d ok; sends: %d/%d delivered\n",
               lookups_ok, LOOKUPS, sends_ok, SENDS);
        if (lookups_ok < LOOKUPS) {
            printf("  note: %d lookup(s) failed after retries (timeout=%d, "
                   "no_route=%d, other=%d)\n",
                   LOOKUPS - lookups_ok, lookups_timeout, lookups_noroute,
                   lookups_other);
        }
        printf("  packets: enqueued=%llu delivered=%llu dropped=%llu "
               "duplicated=%llu parent_changes=%llu\n",
               (unsigned long long)st.packets_enqueued,
               (unsigned long long)st.packets_delivered,
               (unsigned long long)st.packets_dropped,
               (unsigned long long)st.packets_duplicated,
               (unsigned long long)st.parent_changes);
    }

    jnet_sim_destroy(sim);
    if (lookups_ok < LOOKUPS * 98 / 100 || sends_ok < SENDS * 9 / 10) {
        fprintf(stderr, "integrity threshold failed for seed 0x%08x "
                "(lookups %d/%d, sends %d/%d)\n",
                (unsigned)seed, lookups_ok, LOOKUPS, sends_ok, SENDS);
        return 1;
    }
    return 0;
}

int main(void)
{
    static const uint32_t seeds[] = {0x51EED, 0xBADF00D, 0xC0FFEE};
    size_t i;

    for (i = 0; i < sizeof(seeds) / sizeof(seeds[0]); ++i) {
        if (run_seed(seeds[i], 1) != 0) {
            return 1;
        }
    }
    printf("50-node integrity test passed (%u seeds)\n",
           (unsigned)(sizeof(seeds) / sizeof(seeds[0])));
    return 0;
}





