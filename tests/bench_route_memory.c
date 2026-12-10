#include <jnet/jnet.h>

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct mem_ctx {
    size_t live;
    size_t peak;
} mem_ctx;

typedef union mem_hdr {
    size_t size;
    max_align_t align;
} mem_hdr;

static void *track_alloc(void *ctx, size_t size)
{
    mem_ctx *m = (mem_ctx *)ctx;
    mem_hdr *h = (mem_hdr *)malloc(sizeof(*h) + size);

    if (h == NULL) {
        return NULL;
    }
    h->size = size;
    m->live += size;
    if (m->live > m->peak) {
        m->peak = m->live;
    }
    return h + 1;
}

static void track_free(void *ctx, void *ptr)
{
    mem_ctx *m = (mem_ctx *)ctx;
    mem_hdr *h;

    if (ptr == NULL) {
        return;
    }
    h = (mem_hdr *)ptr - 1;
    if (m->live >= h->size) {
        m->live -= h->size;
    } else {
        m->live = 0;
    }
    free(h);
}

static uint32_t rng_state = 0x51EEDu;

static uint32_t rnd(void)
{
    rng_state = rng_state * 1664525u + 1013904223u;
    return rng_state;
}

int main(int argc, char **argv)
{
    int n = argc > 1 ? atoi(argv[1]) : 1000;
    int extra = argc > 2 ? atoi(argv[2]) : n / 10;
    int warmup = argc > 3 ? atoi(argv[3]) : 10000;
    jnet_sim_callbacks cb;
    jnet_sim *sim;
    jnet_node_id *ids;
    mem_ctx *mem;
    size_t live_total = 0;
    size_t peak_total = 0;
    size_t min_peak = (size_t)-1;
    size_t max_peak = 0;
    int i;

    if (n < 2 || n > 16384) {
        fprintf(stderr, "nodes 2..16384\n");
        return 2;
    }
    memset(&cb, 0, sizeof(cb));
    ids = (jnet_node_id *)calloc((size_t)n, sizeof(*ids));
    mem = (mem_ctx *)calloc((size_t)n, sizeof(*mem));
    if (ids == NULL || mem == NULL) {
        return 2;
    }
    sim = jnet_sim_create(10, 5, &cb);
    if (sim == NULL) {
        return 2;
    }
    for (i = 0; i < n; ++i) {
        jnet_route_config cfg;
        jnet_allocator alloc;

        memset(&ids[i], 0, sizeof(ids[i]));
        ids[i].bytes[0] = (uint8_t)(i + 1);
        ids[i].bytes[1] = (uint8_t)((i + 1) >> 8);
        ids[i].bytes[2] = (uint8_t)((i + 1) >> 16);
        cfg = jnet_route_config_default(ids[i]);
        if (getenv("JNET_COORDS") != NULL) {
            cfg.use_coords = 1;
        } else if (getenv("JNET_NO_COORDS") != NULL) {
            cfg.use_coords = 0;
        }
        alloc.ctx = &mem[i];
        alloc.alloc = track_alloc;
        alloc.free = track_free;
        if (jnet_sim_add_node_config_alloc(sim, ids[i],
                                           getenv("JNET_BACKEND_FULL") != NULL
                                               ? jnet_route_algo_ironwood_full()
                                               : jnet_route_algo_ironwood(),
                                           &cfg,
                                           alloc) != i) {
            fprintf(stderr, "add node %d failed\n", i);
            return 2;
        }
    }
    for (i = 1; i < n; ++i) {
        int parent = (int)(rnd() % (uint32_t)i);

        (void)jnet_sim_add_link(sim, i, parent);
    }
    for (i = 0; i < extra * 20; ++i) {
        int a = (int)(rnd() % (uint32_t)n);
        int b = (int)(rnd() % (uint32_t)n);

        if (a != b) {
            (void)jnet_sim_add_link(sim, a, b);
        }
    }
    jnet_sim_run_until(sim, jnet_sim_now(sim) + (jnet_time_ms)warmup);

    for (i = 0; i < n; ++i) {
        live_total += mem[i].live;
        peak_total += mem[i].peak;
        if (mem[i].peak < min_peak) {
            min_peak = mem[i].peak;
        }
        if (mem[i].peak > max_peak) {
            max_peak = mem[i].peak;
        }
    }
    printf("nodes=%d extra=%d live=%.1fMB peak=%.1fMB per_node_peak=%.1fKB "
           "min=%.1fKB max=%.1fKB\n",
           n, extra, (double)live_total / (1024.0 * 1024.0),
           (double)peak_total / (1024.0 * 1024.0),
           (double)peak_total / (double)n / 1024.0,
           (double)min_peak / 1024.0, (double)max_peak / 1024.0);

    jnet_sim_destroy(sim);
    for (i = 0; i < n; ++i) {
        if (mem[i].live != 0) {
            fprintf(stderr, "node %d leaked %zu bytes\n", i, mem[i].live);
            return 1;
        }
    }
    free(mem);
    free(ids);
    return 0;
}
