/*
 * Coordinate fallback regression.
 *
 * The next-hop path cache is disabled, so data can only be forwarded by the
 * destination coordinates learned from PATH_NOTIFY. This exercises the
 * tree-guided lookup and catches the startup bug where a node picked its
 * parent before that parent's coordinate was valid and then kept a shallow
 * fallback path forever.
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

#define NODES 3000
#define PAIRS 8

static uint32_t rng_state = 0x1a2b3c4du;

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

int main(void)
{
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id *ids;
    uint8_t *adj;
    int a[PAIRS];
    int b[PAIRS];
    int i;
    int extra = NODES / 10;
    int links = 0;

    ids = (jnet_node_id *)calloc(NODES, sizeof(*ids));
    adj = (uint8_t *)calloc((size_t)NODES * (size_t)NODES, 1);
    if (ids == NULL || adj == NULL) {
        fprintf(stderr, "oom\n");
        return 2;
    }

    memset(&cb, 0, sizeof(cb));
    cb.lookup = on_lookup;
    cb.deliver = on_deliver;
    sim = jnet_sim_create(10, 5, &cb);
    CHECK(sim != NULL);

    for (i = 0; i < NODES; ++i) {
        jnet_route_config cfg;

        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(i + 1);
        ids[i].bytes[1] = (uint8_t)((i + 1) >> 8);
        cfg = jnet_route_config_default(ids[i]);
        cfg.use_coords = 1;
        cfg.cache_ttl_ms = 0; /* force coordinate forwarding */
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
        int x = (int)(rnd() % NODES);
        int y = (int)(rnd() % NODES);

        if (x == y || adj[(size_t)x * NODES + (size_t)y]) {
            continue;
        }
        CHECK(jnet_sim_add_link(sim, x, y) > 0);
        adj[(size_t)x * NODES + (size_t)y] = 1;
        adj[(size_t)y * NODES + (size_t)x] = 1;
        ++links;
    }

    jnet_sim_run_until(sim, jnet_sim_now(sim) + 5000);

    for (i = 0; i < PAIRS; ++i) {
        jnet_time_ms deadline;

        a[i] = (int)(rnd() % NODES);
        b[i] = (int)(rnd() % NODES);
        if (a[i] == b[i]) {
            --i;
            continue;
        }
        lookup_done = 0;
        lookup_ok = 0;
        CHECK(jnet_sim_lookup(sim, a[i], &ids[b[i]],
                              (uint64_t)(i + 1)) == JNET_OK);
        deadline = jnet_sim_now(sim) + 2000;
        while (!lookup_done && jnet_sim_now(sim) < deadline) {
            jnet_sim_run_until(sim, jnet_sim_now(sim) + 20);
        }
        CHECK(lookup_done);
        CHECK(lookup_ok);
    }
    for (i = 0; i < PAIRS; ++i) {
        jnet_time_ms deadline;

        delivered_node = -1;
        CHECK(jnet_sim_send(sim, a[i], &ids[b[i]],
                            (const uint8_t *)"c", 1) == JNET_OK);
        deadline = jnet_sim_now(sim) + 2000;
        while (delivered_node != b[i] && jnet_sim_now(sim) < deadline) {
            jnet_sim_run_until(sim, jnet_sim_now(sim) + 20);
        }
        CHECK(delivered_node == b[i]);
    }
    {
        int c;
        int d;
        int used;
        jnet_time_ms deadline;

        do {
            c = (int)(rnd() % NODES);
            d = (int)(rnd() % NODES);
            used = c == d;
            for (i = 0; i < PAIRS; ++i) {
                if ((c == a[i] && d == b[i]) || (c == b[i] && d == a[i])) {
                    used = 1;
                }
            }
        } while (used);

        delivered_node = -1;
        CHECK(jnet_sim_send(sim, c, &ids[d], (const uint8_t *)"r", 1) ==
              JNET_OK);
        deadline = jnet_sim_now(sim) + 3000;
        while (delivered_node != d && jnet_sim_now(sim) < deadline) {
            jnet_sim_run_until(sim, jnet_sim_now(sim) + 20);
        }
        CHECK(delivered_node == d);
    }
    CHECK(jnet_sim_get_stats(sim).coord_route > 0);
    CHECK(jnet_sim_get_stats(sim).data_rumor > 0);

    jnet_sim_destroy(sim);
    free(adj);
    free(ids);
    return 0;
}
