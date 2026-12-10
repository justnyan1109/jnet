#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#define N 8
#define MAX_LINKS 20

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

typedef struct lookup_result {
    jnet_status status;
    jnet_node_id path[64];
    size_t path_len;
} lookup_result;

static lookup_result g_result;

static void on_lookup(void *ctx, int node, const jnet_node_id *dst,
                      uint64_t request_id, jnet_status status,
                      const jnet_node_id *path, size_t path_len)
{
    (void)ctx; (void)node; (void)dst; (void)request_id;
    g_result.status = status;
    g_result.path_len = path_len > 64 ? 64 : path_len;
    if (status == JNET_OK && path != NULL) {
        memcpy(g_result.path, path, g_result.path_len * sizeof(jnet_node_id));
    }
}

static int bfs_hops(const uint8_t *adj, int src, int dst)
{
    int dist[N];
    int queue[N];
    int head = 0;
    int tail = 0;
    int i;
    for (i = 0; i < N; ++i) {
        dist[i] = -1;
    }
    dist[src] = 0;
    queue[tail++] = src;
    while (head < tail) {
        int v = queue[head++];
        for (i = 0; i < N; ++i) {
            if (adj[v * N + i] && dist[i] < 0) {
                dist[i] = dist[v] + 1;
                queue[tail++] = i;
            }
        }
    }
    return dist[dst];
}

int main(void)
{
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id ids[N];
    uint8_t adj[N][N];
    uint32_t rng = 0xABCD1234u;
    uint32_t req = 100;
    double stretch_sum = 0.0;
    int samples = 0;
    int i;
    int s;
    int d;

    memset(adj, 0, sizeof(adj));
    memset(&cb, 0, sizeof(cb));
    cb.lookup = on_lookup;
    sim = jnet_sim_create(10, 5, &cb);
    CHECK(sim != NULL);

    for (i = 0; i < N; ++i) {
        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(i + 1);
    }
    for (i = 0; i < N; ++i) {
        jnet_route_config cfg = jnet_route_config_default(ids[i]);
        cfg.locator_ops = jnet_locator_dht();
        cfg.use_bloom_data = 1;
        CHECK(jnet_sim_add_node_config(sim, ids[i], jnet_route_algo_tree(),
                                       &cfg) == i);
    }

    /* Spanning tree: connected by construction. */
    for (i = 1; i < N; ++i) {
        int parent = (i - 1) / 2;
        CHECK(jnet_sim_add_link(sim, i, parent) > 0);
        adj[i][parent] = adj[parent][i] = 1;
    }
    /* Extra random edges. */
    for (i = 0; i < 5; ++i) {
        int a = (int)(lcg(&rng) % N);
        int b = (int)(lcg(&rng) % N);
        if (a == b || adj[a][b]) {
            continue;
        }
        CHECK(jnet_sim_add_link(sim, a, b) > 0);
        adj[a][b] = adj[b][a] = 1;
    }

    jnet_sim_run_until(sim, 3000);

    {
        jnet_time_ms conv = 0;
        CHECK(jnet_sim_converge(sim, 200, 5000, &conv) == JNET_OK);
        printf("convergence: %llu ms\n", (unsigned long long)conv);
    }

    for (s = 0; s < N; ++s) {
        for (d = 0; d < N; ++d) {
            int hops;
            if (s == d) {
                continue;
            }
            hops = bfs_hops(adj[0], s, d);
            CHECK(hops > 0);
            memset(&g_result, 0, sizeof(g_result));
            CHECK(jnet_sim_lookup(sim, s, &ids[d], req++) == JNET_OK);
            jnet_sim_run_until(sim, jnet_sim_now(sim) + 1200);
            CHECK(g_result.status == JNET_OK);
            CHECK(g_result.path_len >= 2);
            CHECK(jnet_node_id_equal(&g_result.path[0], &ids[s]));
            CHECK(jnet_node_id_equal(&g_result.path[g_result.path_len - 1], &ids[d]));
            stretch_sum += (double)(g_result.path_len - 1) / (double)hops;
            ++samples;
        }
    }

    printf("random graph: %d lookups, avg stretch %.2f\n", samples,
           stretch_sum / (double)samples);
    {
        jnet_sim_stats st = jnet_sim_get_stats(sim);
        double overhead = samples != 0
                              ? (double)st.packets_enqueued / (double)samples
                              : 0.0;
        printf("sim: enqueued=%llu delivered=%llu dropped=%llu "
               "duplicated=%llu parent_changes=%llu overhead=%.2f\n",
               (unsigned long long)st.packets_enqueued,
               (unsigned long long)st.packets_delivered,
               (unsigned long long)st.packets_dropped,
               (unsigned long long)st.packets_duplicated,
               (unsigned long long)st.parent_changes, overhead);
    }
    jnet_sim_destroy(sim);
    return 0;
}
