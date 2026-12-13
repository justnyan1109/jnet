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

typedef struct sim_ctx {
    int delivered;
    int lookup_ok;
    int events;
    uint8_t data[64];
    size_t len;
} sim_ctx;

static void on_event(void *ctx, const jnet_sim_event *ev)
{
    sim_ctx *c = (sim_ctx *)ctx;

    (void)ev;
    ++c->events;
}

static void on_deliver(void *ctx, int node, const jnet_node_id *src,
                       const jnet_node_id *dst, const uint8_t *data, size_t len)
{
    sim_ctx *c = (sim_ctx *)ctx;
    (void)node;
    (void)src;
    (void)dst;
    c->delivered = 1;
    c->len = len > sizeof(c->data) ? sizeof(c->data) : len;
    memcpy(c->data, data, c->len);
}

static void on_lookup(void *ctx, int node, const jnet_node_id *dst,
                      uint64_t request_id, jnet_status status,
                      const jnet_node_id *path, size_t path_len)
{
    sim_ctx *c = (sim_ctx *)ctx;
    (void)node;
    (void)dst;
    (void)request_id;
    (void)path;
    (void)path_len;
    if (status == JNET_OK) {
        c->lookup_ok = 1;
    }
}

int main(void)
{
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id ids[4];
    sim_ctx ctx;
    int n0;
    int n1;
    int n2;
    int n3;
    int i;

    memset(&ctx, 0, sizeof(ctx));
    memset(&cb, 0, sizeof(cb));
    cb.ctx = &ctx;
    cb.deliver = on_deliver;
    cb.lookup = on_lookup;
    sim = jnet_sim_create(10, 5, &cb);
    CHECK(sim != NULL);
    jnet_sim_set_event_cb(sim, on_event, &ctx);

    for (i = 0; i < 4; ++i) {
        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(i + 1);
    }
    {
        jnet_route_config rcfg = jnet_route_config_default(ids[0]);
        rcfg.locator_ops = jnet_locator_dht();
        rcfg.use_bloom_data = 1;
        n0 = jnet_sim_add_node_config(sim, ids[0], jnet_route_algo_tree(), &rcfg);
        n1 = jnet_sim_add_node_config(sim, ids[1], jnet_route_algo_tree(), &rcfg);
        n2 = jnet_sim_add_node_config(sim, ids[2], jnet_route_algo_tree(), &rcfg);
        n3 = jnet_sim_add_node_config(sim, ids[3], jnet_route_algo_tree(), &rcfg);
    }    CHECK(n0 == 0 && n1 == 1 && n2 == 2 && n3 == 3);
    CHECK(jnet_sim_add_link(sim, n0, n1) > 0);
    CHECK(jnet_sim_add_link(sim, n1, n2) > 0);
    CHECK(jnet_sim_add_link(sim, n2, n3) > 0);
    CHECK(jnet_sim_node_count(sim) == 4);
    CHECK(jnet_sim_link_count(sim) == 3);
    CHECK(jnet_sim_find_node(sim, &ids[2]) == n2);
    {
        jnet_sim_node_info info;
        jnet_sim_link_info link;

        CHECK(jnet_sim_get_node(sim, n2, &info) == 1);
        CHECK(jnet_node_id_equal(&info.id, &ids[2]));
        CHECK(jnet_sim_get_link(sim, 0, &link) == 1);
        CHECK(link.a == n0 && link.b == n1 && link.up == 1);
    }

    {
        jnet_time_ms converged = 0;
        CHECK(jnet_sim_converge(sim, 200, 5000, &converged) == JNET_OK);
        CHECK(converged < 5000);
    }
    jnet_sim_run_until(sim, 2000);
    CHECK(jnet_sim_lookup(sim, n3, &ids[0], 7) == JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 1000);
    CHECK(ctx.lookup_ok == 1);

    CHECK(jnet_sim_send(sim, n3, &ids[0], (const uint8_t *)"sim", 3) == JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 1000);
    CHECK(ctx.delivered == 1);
    CHECK(ctx.len == 3);
    CHECK(memcmp(ctx.data, "sim", 3) == 0);
    CHECK(ctx.events > 0);
    CHECK(jnet_sim_add_link(sim, n0, n1) < 0); /* no parallel links */
    CHECK(jnet_sim_remove_link(sim, 1) == JNET_OK);
    CHECK(jnet_sim_link_count(sim) == 2);
    CHECK(jnet_sim_remove_node(sim, n2) == JNET_OK);
    CHECK(jnet_sim_node_count(sim) == 3);
    CHECK(jnet_sim_node_slots(sim) == 4);
    CHECK(jnet_sim_find_node(sim, &ids[3]) == 3);
    CHECK(jnet_sim_find_node(sim, &ids[2]) < 0);
    {
        int root = -1;
        int k;

        for (k = 0; k < jnet_sim_node_slots(sim); ++k) {
            jnet_sim_node_info info;

            if (jnet_sim_get_node(sim, k, &info) && info.parent < 0) {
                root = k;
                break;
            }
        }
        CHECK(root >= 0);
        CHECK(jnet_sim_remove_node(sim, root) == JNET_OK);
        CHECK(jnet_sim_node_count(sim) == 2);
    }

    jnet_sim_destroy(sim);
    printf("sim tests passed\n");
    return 0;
}
