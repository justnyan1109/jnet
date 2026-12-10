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

static int delivered;
static int delivered_node;
static uint8_t delivered_data[64];
static size_t delivered_len;
static int lookup_ok;
static size_t lookup_path_len;

static void on_deliver(void *ctx, int node, const jnet_node_id *src,
                       const jnet_node_id *dst, const uint8_t *data, size_t len)
{
    (void)ctx;
    (void)src;
    (void)dst;
    delivered = 1;
    delivered_node = node;
    delivered_len = len > sizeof(delivered_data) ? sizeof(delivered_data) : len;
    memcpy(delivered_data, data, delivered_len);
}

static void on_lookup(void *ctx, int node, const jnet_node_id *dst,
                      uint64_t req, jnet_status status,
                      const jnet_node_id *path, size_t path_len)
{
    (void)ctx;
    (void)node;
    (void)dst;
    (void)req;
    (void)path;
    lookup_ok = status == JNET_OK;
    lookup_path_len = path_len;
}

static int run_line5(void)
{
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id ids[5];
    int i;

    memset(&cb, 0, sizeof(cb));
    cb.deliver = on_deliver;
    cb.lookup = on_lookup;
    sim = jnet_sim_create(10, 5, &cb);
    CHECK(sim != NULL);
    for (i = 0; i < 5; ++i) {
        jnet_route_config cfg;

        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(10 + i);
        cfg = jnet_route_config_default(ids[i]);
        CHECK(jnet_sim_add_node_config(sim, ids[i],
                                       jnet_route_algo_ironwood(),
                                       &cfg) == i);
    }
    for (i = 0; i < 4; ++i) {
        CHECK(jnet_sim_add_link(sim, i, i + 1) > 0);
    }
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 3000);

    lookup_ok = 0;
    lookup_path_len = 0;
    CHECK(jnet_sim_lookup(sim, 0, &ids[4], 10) == JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 2000);
    CHECK(lookup_ok);
    CHECK(lookup_path_len == 5);

    delivered = 0;
    delivered_node = -1;
    CHECK(jnet_sim_send(sim, 0, &ids[4], (const uint8_t *)"line", 4) ==
          JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 2000);
    CHECK(delivered && delivered_node == 4 && delivered_len == 4);
    CHECK(memcmp(delivered_data, "line", 4) == 0);

    delivered = 0;
    delivered_node = -1;
    CHECK(jnet_sim_send(sim, 4, &ids[0], (const uint8_t *)"back", 4) ==
          JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 2000);
    CHECK(delivered && delivered_node == 0 && delivered_len == 4);
    CHECK(memcmp(delivered_data, "back", 4) == 0);

    jnet_sim_destroy(sim);
    return 0;
}

static int run_star5(void)
{
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id ids[5];
    int i;

    memset(&cb, 0, sizeof(cb));
    cb.deliver = on_deliver;
    cb.lookup = on_lookup;
    sim = jnet_sim_create(10, 5, &cb);
    CHECK(sim != NULL);
    for (i = 0; i < 5; ++i) {
        jnet_route_config cfg;

        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(20 + i);
        cfg = jnet_route_config_default(ids[i]);
        cfg.use_coords = 1; /* exercise coordinate-based data forwarding */
        CHECK(jnet_sim_add_node_config(sim, ids[i],
                                       jnet_route_algo_ironwood(),
                                       &cfg) == i);
    }
    for (i = 1; i < 5; ++i) {
        CHECK(jnet_sim_add_link(sim, 0, i) > 0);
    }
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 3000);

    lookup_ok = 0;
    lookup_path_len = 0;
    CHECK(jnet_sim_lookup(sim, 1, &ids[4], 11) == JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 2000);
    CHECK(lookup_ok);
    CHECK(lookup_path_len == 3);

    delivered = 0;
    delivered_node = -1;
    CHECK(jnet_sim_send(sim, 1, &ids[4], (const uint8_t *)"star", 4) ==
          JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 2000);
    CHECK(delivered && delivered_node == 4 && delivered_len == 4);
    CHECK(memcmp(delivered_data, "star", 4) == 0);

    delivered = 0;
    delivered_node = -1;
    CHECK(jnet_sim_send(sim, 4, &ids[1], (const uint8_t *)"back", 4) ==
          JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 2000);
    CHECK(delivered && delivered_node == 1 && delivered_len == 4);
    CHECK(memcmp(delivered_data, "back", 4) == 0);

    jnet_sim_destroy(sim);
    return 0;
}

static uint32_t iw_rng(uint32_t *s)
{
    *s = *s * 1664525u + 1013904223u;
    return *s;
}

static int run_random50(void)
{
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id ids[50];
    uint32_t rng = 0x1A0Du;
    int lookups_ok = 0;
    int sends_ok = 0;
    int i;

    memset(&cb, 0, sizeof(cb));
    cb.deliver = on_deliver;
    cb.lookup = on_lookup;
    sim = jnet_sim_create(10, 5, &cb);
    CHECK(sim != NULL);
    for (i = 0; i < 50; ++i) {
        jnet_route_config cfg;

        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(i + 1);
        ids[i].bytes[1] = (uint8_t)((i + 1) >> 8);
        cfg = jnet_route_config_default(ids[i]);
        CHECK(jnet_sim_add_node_config(sim, ids[i],
                                       jnet_route_algo_ironwood(),
                                       &cfg) == i);
    }
    for (i = 1; i < 50; ++i) {
        int parent = (int)(iw_rng(&rng) % (uint32_t)i);

        CHECK(jnet_sim_add_link(sim, i, parent) > 0);
    }
    for (i = 0; i < 20; ++i) {
        int a = (int)(iw_rng(&rng) % 50u);
        int b = (int)(iw_rng(&rng) % 50u);

        if (a != b) {
            (void)jnet_sim_add_link(sim, a, b);
        }
    }
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 4000);

    for (i = 0; i < 50; ++i) {
        int a = (int)(iw_rng(&rng) % 50u);
        int b = (int)(iw_rng(&rng) % 50u);

        if (a == b) {
            --i;
            continue;
        }
        lookup_ok = 0;
        CHECK(jnet_sim_lookup(sim, a, &ids[b], (uint64_t)(100 + i)) ==
              JNET_OK);
        jnet_sim_run_until(sim, jnet_sim_now(sim) + 2000);
        if (lookup_ok) {
            ++lookups_ok;
        }
    }
    for (i = 0; i < 20; ++i) {
        int a = (int)(iw_rng(&rng) % 50u);
        int b = (int)(iw_rng(&rng) % 50u);

        if (a == b) {
            --i;
            continue;
        }
        delivered = 0;
        delivered_node = -1;
        CHECK(jnet_sim_send(sim, a, &ids[b], (const uint8_t *)"x", 1) ==
              JNET_OK);
        jnet_sim_run_until(sim, jnet_sim_now(sim) + 2000);
        if (delivered && delivered_node == b) {
            ++sends_ok;
        }
    }
    jnet_sim_destroy(sim);
    if (lookups_ok < 45 || sends_ok < 18) {
        fprintf(stderr, "ironwood 50: lookups=%d sends=%d\n", lookups_ok,
                sends_ok);
        return 1;
    }
    printf("ironwood 50-node: lookups=%d/50 sends=%d/20\n", lookups_ok,
           sends_ok);
    return 0;
}

static int run_partition(void)
{
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id ids[4];
    int link;
    int i;

    memset(&cb, 0, sizeof(cb));
    cb.deliver = on_deliver;
    cb.lookup = on_lookup;
    sim = jnet_sim_create(10, 5, &cb);
    CHECK(sim != NULL);
    for (i = 0; i < 4; ++i) {
        jnet_route_config cfg;

        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(30 + i);
        cfg = jnet_route_config_default(ids[i]);
        CHECK(jnet_sim_add_node_config(sim, ids[i],
                                       jnet_route_algo_ironwood(),
                                       &cfg) == i);
    }
    CHECK(jnet_sim_add_link(sim, 0, 1) > 0);
    link = jnet_sim_add_link(sim, 1, 2);
    CHECK(link > 0);
    CHECK(jnet_sim_add_link(sim, 2, 3) > 0);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 3000);

    lookup_ok = 0;
    CHECK(jnet_sim_lookup(sim, 0, &ids[3], 20) == JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 2000);
    CHECK(lookup_ok);

    jnet_sim_link_down(sim, link);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 1500);
    lookup_ok = 1;
    CHECK(jnet_sim_lookup(sim, 0, &ids[3], 21) == JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 1500);
    CHECK(!lookup_ok);

    CHECK(jnet_sim_add_link(sim, 1, 2) > 0);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 3000);
    lookup_ok = 0;
    CHECK(jnet_sim_lookup(sim, 0, &ids[3], 22) == JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 2000);
    CHECK(lookup_ok);

    jnet_sim_destroy(sim);
    return 0;
}

int main(void)
{
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id ids[3];
    int i;

    memset(&cb, 0, sizeof(cb));
    cb.deliver = on_deliver;
    cb.lookup = on_lookup;
    sim = jnet_sim_create(10, 5, &cb);
    CHECK(sim != NULL);

    for (i = 0; i < 3; ++i) {
        jnet_route_config cfg;

        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(i + 1);
        cfg = jnet_route_config_default(ids[i]);
        CHECK(jnet_sim_add_node_config(sim, ids[i],
                                       jnet_route_algo_ironwood(),
                                       &cfg) == i);
    }
    CHECK(jnet_sim_add_link(sim, 0, 1) > 0);
    CHECK(jnet_sim_add_link(sim, 1, 2) > 0);

    jnet_sim_run_until(sim, jnet_sim_now(sim) + 3000);

    lookup_ok = 0;
    lookup_path_len = 0;
    CHECK(jnet_sim_lookup(sim, 0, &ids[2], 1) == JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 2000);
    CHECK(lookup_ok);
    CHECK(lookup_path_len == 3);

    delivered = 0;
    delivered_node = -1;
    CHECK(jnet_sim_send(sim, 0, &ids[2], (const uint8_t *)"iw", 2) == JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 2000);
    CHECK(delivered);
    CHECK(delivered_node == 2);
    CHECK(delivered_len == 2);
    CHECK(memcmp(delivered_data, "iw", 2) == 0);

    delivered = 0;
    delivered_node = -1;
    CHECK(jnet_sim_send(sim, 2, &ids[0], (const uint8_t *)"back", 4) ==
          JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 2000);
    CHECK(delivered);
    CHECK(delivered_node == 0);
    CHECK(delivered_len == 4);
    CHECK(memcmp(delivered_data, "back", 4) == 0);

    lookup_ok = 0;
    CHECK(jnet_sim_lookup(sim, 2, &ids[0], 2) == JNET_OK);
    jnet_sim_run_until(sim, jnet_sim_now(sim) + 2000);
    CHECK(lookup_ok);

    jnet_sim_destroy(sim);
    CHECK(run_line5() == 0);
    CHECK(run_star5() == 0);
    CHECK(run_random50() == 0);
    CHECK(run_partition() == 0);
    printf("ironwood model sim tests passed\n");
    return 0;
}
