/*
 * PATH_NOTIFY sequence regression.
 *
 * Multicast lookup can deliver several copies to the destination, and
 * duplicated/jittered links can return the corresponding NOTIFYs out of
 * order. A stale NOTIFY must not overwrite a fresher path. The test creates
 * duplicate/jittered delivery on a small tree and requires both successful
 * lookup and at least one rejected stale path update.
 */

#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

#define NODES 5
#define LOOKUPS 10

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
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id ids[NODES];
    jnet_sim_stats st;
    int i;
    int ok = 0;

    memset(&cb, 0, sizeof(cb));
    cb.lookup = on_lookup;
    sim = jnet_sim_create(10, 5, &cb);
    CHECK(sim != NULL);

    for (i = 0; i < NODES; ++i) {
        jnet_route_config cfg;

        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(40 + i);
        cfg = jnet_route_config_default(ids[i]);
        CHECK(jnet_sim_add_node_config(sim, ids[i],
                                       jnet_route_algo_ironwood(),
                                       &cfg) == i);
    }
    for (i = 0; i < NODES - 1; ++i) {
        CHECK(jnet_sim_add_link(sim, i, i + 1) > 0);
    }
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 3000);
    jnet_sim_set_duplicate(sim, 500000);
    jnet_sim_set_jitter(sim, 40);

    for (i = 0; i < LOOKUPS; ++i) {
        int a = i % 2 == 0 ? 0 : NODES - 1;
        int b = i % 2 == 0 ? NODES - 1 : 0;
        jnet_time_ms deadline;

        lookup_done = 0;
        lookup_ok = 0;
        CHECK(jnet_sim_lookup(sim, a, &ids[b], (uint64_t)(i + 1)) == JNET_OK);
        deadline = jnet_sim_now(sim) + 2000;
        while (!lookup_done && jnet_sim_now(sim) < deadline) {
            jnet_sim_run_until(sim, jnet_sim_now(sim) + 20);
        }
        CHECK(lookup_done);
        CHECK(lookup_ok);
        ++ok;
    }
    st = jnet_sim_get_stats(sim);
    CHECK(ok == LOOKUPS);
    CHECK(st.path_stale > 0);
    CHECK(st.announce_stale > 0);

    jnet_sim_destroy(sim);
    return 0;
}
