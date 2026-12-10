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

typedef struct ctx {
    int lookup_ok;
    int delivered;
    uint8_t data[32];
    size_t len;
} ctx;

static void on_lookup(void *c, int node, const jnet_node_id *dst,
                      uint64_t req, jnet_status status,
                      const jnet_node_id *path, size_t path_len)
{
    ctx *x = (ctx *)c;
    (void)node; (void)dst; (void)req; (void)path; (void)path_len;
    if (status == JNET_OK) {
        x->lookup_ok = 1;
    }
}

static void on_deliver(void *c, int node, const jnet_node_id *src,
                       const jnet_node_id *dst, const uint8_t *data, size_t len)
{
    ctx *x = (ctx *)c;
    (void)node; (void)src; (void)dst;
    x->delivered = 1;
    x->len = len > sizeof(x->data) ? sizeof(x->data) : len;
    memcpy(x->data, data, x->len);
}

int main(void)
{
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id ids[4];
    ctx c;
    int i;

    memset(&c, 0, sizeof(c));
    memset(&cb, 0, sizeof(cb));
    cb.ctx = &c;
    cb.lookup = on_lookup;
    cb.deliver = on_deliver;
    sim = jnet_sim_create(10, 5, &cb);
    CHECK(sim != NULL);
    for (i = 0; i < 4; ++i) {
        jnet_route_config cfg;
        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(i + 1);
        cfg = jnet_route_config_default(ids[i]);
        cfg.locator_ops = jnet_locator_dht();
        cfg.use_bloom_data = 1;
        CHECK(jnet_sim_add_node_config(sim, ids[i], jnet_route_algo_tree(),
                                       &cfg) == i);
    }
    CHECK(jnet_sim_add_link(sim, 0, 1) > 0);
    CHECK(jnet_sim_add_link(sim, 0, 2) > 0);
    CHECK(jnet_sim_add_link(sim, 0, 3) > 0);
    CHECK(jnet_sim_converge(sim, 200, 5000, NULL) == JNET_OK);

    CHECK(jnet_sim_lookup(sim, 1, &ids[2], 1) == JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 1000);
    CHECK(c.lookup_ok == 1);

    CHECK(jnet_sim_send(sim, 1, &ids[2], (const uint8_t *)"star", 4) == JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 1000);
    CHECK(c.delivered == 1);
    CHECK(c.len == 4);
    CHECK(memcmp(c.data, "star", 4) == 0);

    jnet_sim_destroy(sim);
    printf("dht star tests passed\n");
    return 0;
}
