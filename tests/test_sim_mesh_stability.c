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

static int get_parent(const jnet_sim *sim, int index)
{
    jnet_sim_node_info info;

    if (!jnet_sim_get_node(sim, index, &info)) {
        return -2;
    }
    return info.parent;
}

static int run_mesh_parent_stability(void)
{
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id ids[4];
    jnet_route_config cfg;
    jnet_link_id chord;
    int i;

    memset(&cb, 0, sizeof(cb));
    sim = jnet_sim_create(10, 2, &cb);
    CHECK(sim != NULL);
    for (i = 0; i < 4; ++i) {
        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(1 + i);
        cfg = jnet_route_config_default(ids[i]);
        cfg.latency_hysteresis_ms = 10;
        CHECK(jnet_sim_add_node_config(sim, ids[i],
                                       jnet_route_algo_ironwood_mesh(),
                                       &cfg) == i);
    }
    CHECK(jnet_sim_add_link_ex(sim, 0, 1, 1, 0) > 0);
    CHECK(jnet_sim_add_link_ex(sim, 0, 2, 1, 0) > 0);
    CHECK(jnet_sim_add_link_ex(sim, 1, 3, 20, 0) > 0);
    jnet_sim_run_until(sim, 2000);
    CHECK(get_parent(sim, 0) == -1);
    CHECK(get_parent(sim, 1) == 0);
    CHECK(get_parent(sim, 2) == 0);
    CHECK(get_parent(sim, 3) == 1);

    /* Slightly faster equal-depth alternative (5 ms < hysteresis 10 ms) must
     * not cause a parent switch. */
    chord = jnet_sim_add_link_ex(sim, 2, 3, 15, 0);
    CHECK(chord > 0);
    jnet_sim_run_until(sim, 3500);
    CHECK(get_parent(sim, 3) == 1);

    /* A clearly faster alternative after hold expiry is adopted. */
    jnet_sim_link_down(sim, chord);
    jnet_sim_run_until(sim, 4000);
    CHECK(jnet_sim_add_link_ex(sim, 2, 3, 5, 0) > 0);
    jnet_sim_run_until(sim, 5000);
    CHECK(get_parent(sim, 3) == 2);
    jnet_sim_destroy(sim);
    return 0;
}

typedef struct delivery_ctx {
    int delivered;
    int node;
    int lookup_ok;
} delivery_ctx;

static void on_deliver(void *ctx, int node, const jnet_node_id *src,
                       const jnet_node_id *dst, const uint8_t *data, size_t len)
{
    delivery_ctx *d = (delivery_ctx *)ctx;

    (void)src;
    (void)dst;
    if (data != NULL && len == 4u && memcmp(data, "mesh", 4u) == 0) {
        d->delivered = 1;
        d->node = node;
    }
}

static void on_lookup(void *ctx, int node, const jnet_node_id *dst,
                      uint64_t req, jnet_status status,
                      const jnet_node_id *path, size_t path_len)
{
    delivery_ctx *d = (delivery_ctx *)ctx;

    (void)node;
    (void)dst;
    (void)req;
    (void)path;
    (void)path_len;
    d->lookup_ok = status == JNET_OK;
}

static int run_mesh_route_smoke(const jnet_route_algo_ops *algo)
{
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id ids[6];
    delivery_ctx ctx;
    int i;

    memset(&ctx, 0, sizeof(ctx));
    memset(&cb, 0, sizeof(cb));
    cb.ctx = &ctx;
    cb.deliver = on_deliver;
    cb.lookup = on_lookup;
    sim = jnet_sim_create(10, 5, &cb);
    CHECK(sim != NULL);
    for (i = 0; i < 6; ++i) {
        jnet_route_config cfg;

        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(30 + i);
        cfg = jnet_route_config_default(ids[i]);
        CHECK(jnet_sim_add_node_config(sim, ids[i], algo, &cfg) == i);
    }
    /* A sparse degree-3-ish ring with chords. */
    for (i = 0; i < 6; ++i) {
        CHECK(jnet_sim_add_link_ex(sim, i, (i + 1) % 6, 5, 0) > 0);
        if (i < 3) {
            CHECK(jnet_sim_add_link_ex(sim, i, (i + 3) % 6, 7, 0) > 0);
        }
    }
    jnet_sim_run_until(sim, 3000);
    CHECK(jnet_sim_lookup(sim, 0, &ids[5], 1u) == JNET_OK);
    jnet_sim_run_until(sim, 4500);
    CHECK(ctx.lookup_ok == 1);
    CHECK(jnet_sim_send(sim, 0, &ids[5], (const uint8_t *)"mesh", 4u) ==
          JNET_OK);
    jnet_sim_run_until(sim, 6500);
    CHECK(ctx.delivered == 1);
    CHECK(ctx.node == 5);
    jnet_sim_destroy(sim);
    return 0;
}

int main(void)
{
    CHECK(run_mesh_parent_stability() == 0);
    CHECK(run_mesh_route_smoke(jnet_route_algo_ironwood_mesh()) == 0);
    CHECK(run_mesh_route_smoke(jnet_route_algo_mesh()) == 0);
    printf("mesh routing stability and smoke tests passed\n");
    return 0;
}
