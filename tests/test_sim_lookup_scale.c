/*
 * Regression for Bloom-pruned lookup multicast.
 *
 * The old forwarding rule treated child Bloom matches as an exclusive
 * alternative to the parent: if any child matched (including a false positive)
 * the lookup never went up toward the root. Large child subtrees
 * false-positive often, so a few cross-branch lookups were stranded even
 * though the destination was reachable.
 *
 * The tree is built exactly like bench_ironwood_scale (same RNG sequence and
 * link count). The hard-coded pairs below are the ones that timed out under
 * the old rule at this size with the fixed seed; reverse lookups and lookups
 * from other origins to the same destination succeeded, which pinpointed
 * upward-branch pruning rather than a partition.
 */

#include <jnet/jnet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

#define NODES 8000
#define LOOKUPS 4

static uint32_t rng_state = 0x12345678u;

static uint32_t rnd(void)
{
    rng_state = rng_state * 1664525u + 1013904223u;
    return rng_state;
}

static int lookup_done;
static int lookup_ok;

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

int main(void)
{
    static const int pairs[LOOKUPS][2] = {
        { 2116, 2323 },
        { 1826, 5977 },
        { 2976, 6783 },
        { 322, 7993 },
    };
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id *ids;
    uint8_t *adj;
    int extra = NODES / 10;
    int links = 0;
    int i;

    ids = (jnet_node_id *)calloc(NODES, sizeof(*ids));
    adj = (uint8_t *)calloc((size_t)NODES * (size_t)NODES, 1);
    if (ids == NULL || adj == NULL) {
        fprintf(stderr, "oom\n");
        return 2;
    }

    memset(&cb, 0, sizeof(cb));
    cb.lookup = on_lookup;
    sim = jnet_sim_create(10, 5, &cb);
    CHECK(sim != NULL);

    for (i = 0; i < NODES; ++i) {
        jnet_route_config cfg;

        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(i + 1);
        ids[i].bytes[1] = (uint8_t)((i + 1) >> 8);
        cfg = jnet_route_config_default(ids[i]);
        CHECK(jnet_sim_add_node_config(sim, ids[i],
                                       jnet_route_algo_ironwood(),
                                       &cfg) == i);
    }
    for (i = 1; i < NODES; ++i) {
        int parent = (int)(rnd() % (uint32_t)i);

        CHECK(jnet_sim_add_link(sim, i, parent) > 0);
        adj[(size_t)i * NODES + (size_t)parent] = 1;
        adj[(size_t)parent * NODES + (size_t)i] = 1;
        ++links;
    }
    for (i = 0; i < extra * 20 && links < NODES + extra; ++i) {
        int a = (int)(rnd() % NODES);
        int b = (int)(rnd() % NODES);

        if (a == b || adj[(size_t)a * NODES + (size_t)b]) {
            continue;
        }
        CHECK(jnet_sim_add_link(sim, a, b) > 0);
        adj[(size_t)a * NODES + (size_t)b] = 1;
        adj[(size_t)b * NODES + (size_t)a] = 1;
        ++links;
    }

    jnet_sim_run_until(sim, jnet_sim_now(sim) + 5000);

    for (i = 0; i < LOOKUPS; ++i) {
        jnet_time_ms deadline;

        lookup_done = 0;
        lookup_ok = 0;
        CHECK(jnet_sim_lookup(sim, pairs[i][0], &ids[pairs[i][1]],
                              (uint64_t)(i + 1)) == JNET_OK);
        deadline = jnet_sim_now(sim) + 2000;
        while (!lookup_done && jnet_sim_now(sim) < deadline) {
            jnet_sim_run_until(sim, jnet_sim_now(sim) + 20);
        }
        CHECK(lookup_done);
        CHECK(lookup_ok);
    }

    jnet_sim_destroy(sim);
    free(adj);
    free(ids);
    return 0;
}
