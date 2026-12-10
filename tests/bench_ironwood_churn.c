/*
 * Churn benchmark: cut and heal non-tree (extra) links while lookups and data
 * are running. The base random tree stays up, so every cut is a topology
 * change without a partition. The path cache is invalidated on link down;
 * coordinates and a fresh lookup must keep traffic flowing.
 */

#include <jnet/jnet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t rng_state = 0x51ed270bu;

static uint32_t rnd(void)
{
    rng_state = rng_state * 1664525u + 1013904223u;
    return rng_state;
}

static int lookup_done;
static int lookup_ok;
static int delivered_node = -1;

static void on_lookup(void *ctx, int node, const jnet_node_id *dst,
                      uint64_t req, jnet_status status,
                      const jnet_node_id *path, size_t path_len)
{
    (void)ctx;
    (void)node;
    (void)dst;
    (void)req;
    (void)path;
    (void)path_len;
    lookup_done = 1;
    lookup_ok = status == JNET_OK;
}

static void on_deliver(void *ctx, int node, const jnet_node_id *src,
                       const jnet_node_id *dst, const uint8_t *data, size_t len)
{
    (void)ctx;
    (void)src;
    (void)dst;
    (void)data;
    (void)len;
    delivered_node = node;
}

static int uf_find(int *uf, int x)
{
    while (uf[x] != x) {
        uf[x] = uf[uf[x]];
        x = uf[x];
    }
    return x;
}

static int graph_connected_without(const int *la, const int *lb,
                                   const int *up, int count, int skip, int n,
                                   int *uf)
{
    int i;
    int root;

    for (i = 0; i < n; ++i) {
        uf[i] = i;
    }
    for (i = 0; i < count; ++i) {
        int a;
        int b;

        if (i == skip || !up[i]) {
            continue;
        }
        a = uf_find(uf, la[i]);
        b = uf_find(uf, lb[i]);
        if (a != b) {
            uf[a] = b;
        }
    }
    root = uf_find(uf, 0);
    for (i = 1; i < n; ++i) {
        if (uf_find(uf, i) != root) {
            return 0;
        }
    }
    return 1;
}

int main(int argc, char **argv)
{
    int n = argc > 1 ? atoi(argv[1]) : 3000;
    int cycles = argc > 2 ? atoi(argv[2]) : 20;
    int extra = n / 10;
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id *ids;
    uint8_t *adj;
    int *aa;
    int *ab;
    int *alid;
    int *aup;
    int *uf;
    int all_count = 0;
    int cut_any = getenv("JNET_CHURN_TREE") != NULL;
    const jnet_route_algo_ops *algo =
        getenv("JNET_BACKEND_FULL") != NULL ? jnet_route_algo_ironwood_full()
                                            : jnet_route_algo_ironwood();
    int extra_count = 0;
    int lookups_ok = 0;
    int sends_ok = 0;
    int down_sends_ok = 0;
    int down_total = 0;
    int i;
    if (n < 10 || n > 12000 || cycles <= 0) {
        fprintf(stderr, "bad arguments\n");
        return 2;
    }
    ids = (jnet_node_id *)calloc((size_t)n, sizeof(*ids));
    adj = (uint8_t *)calloc((size_t)n * (size_t)n, 1);
    aa = (int *)calloc((size_t)(2 * n), sizeof(int));
    ab = (int *)calloc((size_t)(2 * n), sizeof(int));
    alid = (int *)calloc((size_t)(2 * n), sizeof(int));
    aup = (int *)calloc((size_t)(2 * n), sizeof(int));
    uf = (int *)calloc((size_t)n, sizeof(int));
    if (ids == NULL || adj == NULL || aa == NULL || ab == NULL ||
        alid == NULL || aup == NULL || uf == NULL) {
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
    for (i = 0; i < n; ++i) {
        jnet_route_config cfg;

        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(i + 1);
        ids[i].bytes[1] = (uint8_t)((i + 1) >> 8);
        cfg = jnet_route_config_default(ids[i]);
        if (getenv("JNET_NO_COORDS") != NULL) {
            cfg.use_coords = 0;
        }
        if (jnet_sim_add_node_config(sim, ids[i], algo, &cfg) != i) {
            fprintf(stderr, "add node %d failed\n", i);
            return 2;
        }
    }
    for (i = 1; i < n; ++i) {
        int parent = (int)(rnd() % (uint32_t)i);
        int id = jnet_sim_add_link(sim, i, parent);

        if (id <= 0) {
            fprintf(stderr, "tree link failed\n");
            return 2;
        }
        adj[(size_t)i * n + (size_t)parent] = 1;
        adj[(size_t)parent * n + (size_t)i] = 1;
        aa[all_count] = i;
        ab[all_count] = parent;
        alid[all_count] = id;
        aup[all_count] = 1;
        ++all_count;
    }
    for (i = 0; i < extra * 20 && extra_count < extra; ++i) {
        int a = (int)(rnd() % (uint32_t)n);
        int b = (int)(rnd() % (uint32_t)n);
        int id;

        if (a == b || adj[(size_t)a * n + (size_t)b]) {
            continue;
        }
        id = jnet_sim_add_link(sim, a, b);
        if (id <= 0) {
            continue;
        }
        adj[(size_t)a * n + (size_t)b] = 1;
        adj[(size_t)b * n + (size_t)a] = 1;
        aa[all_count] = a;
        ab[all_count] = b;
        alid[all_count] = id;
        aup[all_count] = 1;
        ++all_count;
        ++extra_count;
    }

    jnet_sim_run_until(sim, jnet_sim_now(sim) + 5000);

    for (i = 0; i < cycles; ++i) {
        int a;
        int b;
        int k = -1;
        int tries;
        jnet_time_ms deadline;
        int tree_links = n - 1;

        if (cut_any) {
            for (tries = 0; tries < all_count * 2; ++tries) {
                int cand = (int)(rnd() % (uint32_t)all_count);

                if (!aup[cand]) {
                    continue;
                }
                if (graph_connected_without(aa, ab, aup, all_count, cand, n,
                                            uf)) {
                    k = cand;
                    break;
                }
            }
        } else {
            for (tries = 0; tries < extra_count * 2; ++tries) {
                int cand = tree_links + (int)(rnd() % (uint32_t)extra_count);

                if (aup[cand]) {
                    k = cand;
                    break;
                }
            }
        }
        if (k >= 0) {
            jnet_sim_link_down(sim, alid[k]);
            aup[k] = 0;
            ++down_total;
        }
        jnet_sim_run_until(sim, jnet_sim_now(sim) + 300);

        a = (int)(rnd() % (uint32_t)n);
        b = (int)(rnd() % (uint32_t)n);
        if (a == b) {
            --i;
            continue;
        }
        lookup_done = 0;
        lookup_ok = 0;
        if (jnet_sim_lookup(sim, a, &ids[b], (uint64_t)(i + 1)) == JNET_OK) {
            deadline = jnet_sim_now(sim) + 2000;
            while (!lookup_done && jnet_sim_now(sim) < deadline) {
                jnet_sim_run_until(sim, jnet_sim_now(sim) + 20);
            }
        }
        if (lookup_ok) {
            ++lookups_ok;
        }

        if (k >= 0) {
            delivered_node = -1;
            if (jnet_sim_send(sim, a, &ids[b], (const uint8_t *)"d", 1) ==
                JNET_OK) {
                deadline = jnet_sim_now(sim) + 3000;
                while (delivered_node != b && jnet_sim_now(sim) < deadline) {
                    jnet_sim_run_until(sim, jnet_sim_now(sim) + 20);
                }
            }
            if (delivered_node == b) {
                ++down_sends_ok;
            } else {
                fprintf(stderr, "down send failed: %d -> %d (cycle %d)\n", a,
                        b, i);
            }
        }

        if (k >= 0) {
            alid[k] = jnet_sim_add_link(sim, aa[k], ab[k]);
            if (alid[k] > 0) {
                aup[k] = 1;
            }
        }
        jnet_sim_run_until(sim, jnet_sim_now(sim) + 300);

        delivered_node = -1;
        if (jnet_sim_send(sim, a, &ids[b], (const uint8_t *)"x", 1) ==
            JNET_OK) {
            deadline = jnet_sim_now(sim) + 3000;
            while (delivered_node != b && jnet_sim_now(sim) < deadline) {
                jnet_sim_run_until(sim, jnet_sim_now(sim) + 20);
            }
        }
        if (delivered_node == b) {
            ++sends_ok;
        } else {
            fprintf(stderr, "send failed: %d -> %d (cycle %d)\n", a, b, i);
        }
    }

    {
        jnet_sim_stats st = jnet_sim_get_stats(sim);

        printf("nodes=%d extra=%d cycles=%d lookups=%d/%d sends=%d/%d "
               "down_sends=%d/%d\n",
               n, extra_count, cycles, lookups_ok, cycles, sends_ok, cycles,
               down_sends_ok, down_total);
        printf("route stats: broken=%llu dead_end=%llu reverse_miss=%llu "
               "data_broken=%llu rumor=%llu cfall=%llu thr=%llu "
               "parent_changes=%llu\n",
               (unsigned long long)st.lookup_broken,
               (unsigned long long)st.lookup_dead_end,
               (unsigned long long)st.notify_reverse_miss,
               (unsigned long long)st.data_broken,
               (unsigned long long)st.data_rumor,
               (unsigned long long)st.coord_fallback,
               (unsigned long long)st.lookup_throttled,
               (unsigned long long)st.parent_changes);
    }
    jnet_sim_destroy(sim);
    free(uf);
    free(aup);
    free(alid);
    free(ab);
    free(aa);
    free(adj);
    free(ids);
    return (lookups_ok == cycles && sends_ok == cycles &&
            down_sends_ok == down_total)
               ? 0
               : 1;
}
