/*
 * Repeated sends to an immediate no-route destination must not start a lookup
 * for every packet. The first one starts a lookup, it fails immediately, and
 * the next one within the throttle window must be rejected. Run the same
 * scenario for both Ironwood backends.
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

static void on_lookup(void *ctx, int node, const jnet_node_id *dst,
                      uint64_t req, jnet_status status,
                      const jnet_node_id *path, size_t n)
{
    (void)ctx;
    (void)node;
    (void)dst;
    (void)req;
    (void)status;
    (void)path;
    (void)n;
}

static int run_case(const jnet_route_algo_ops *algo)
{
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id self;
    jnet_node_id ghost;
    jnet_route_config cfg;
    jnet_sim_stats st;
    int i;

    memset(&cb, 0, sizeof(cb));
    cb.lookup = on_lookup;
    sim = jnet_sim_create(10, 5, &cb);
    CHECK(sim != NULL);

    memset(&self, 0, sizeof(self));
    self.bytes[0] = 1;
    cfg = jnet_route_config_default(self);
    cfg.lookup_timeout_ms = 200;
    cfg.pending_ttl_ms = 1000;
    CHECK(jnet_sim_add_node_config(sim, self, algo, &cfg) == 0);

    memset(&ghost, 0, sizeof(ghost));
    ghost.bytes[0] = 0xAA;
    ghost.bytes[JNET_NODE_ID_SIZE - 1] = 0x55;

    for (i = 0; i < 4; ++i) {
        CHECK(jnet_sim_send(sim, 0, &ghost, (const uint8_t *)"x", 1) ==
              JNET_OK);
    }
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 20);

    st = jnet_sim_get_stats(sim);
    if (st.lookup_throttled == 0) {
        fprintf(stderr, "no throttle for %s\n", algo->name);
    }
    CHECK(st.lookup_throttled > 0);

    jnet_sim_destroy(sim);
    return 0;
}

int main(void)
{
    if (run_case(jnet_route_algo_ironwood()) != 0) {
        return 1;
    }
    if (run_case(jnet_route_algo_ironwood_full()) != 0) {
        return 1;
    }
    return 0;
}
