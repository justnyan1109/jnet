#include <jnet/jnet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#define NOW_MS() ((unsigned long long)GetTickCount64())
#define YIELD() Sleep(0)
#else
#include <sched.h>
#include <time.h>
static unsigned long long NOW_MS(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000ull +
           (unsigned long long)(ts.tv_nsec / 1000000);
}
#define YIELD() sched_yield()
#endif

#define MAX_NODES 1024
#define MAX_EDGES 1024

typedef struct node_ctx {
    jnet_identity identity;
    jnet_reactor *reactor;
    jnet_io *io;
    jnet_node *node;
    uint16_t port;
} node_ctx;

typedef struct edge {
    int a;
    int b;
    int active;
} edge;

static int delivered;

static void on_message(void *ctx, const jnet_node_id *src,
                       const jnet_node_id *dst, const uint8_t *data, size_t len)
{
    (void)ctx; (void)src; (void)dst; (void)data; (void)len;
    ++delivered;
}

static void pump(node_ctx *nodes, int n, int ms)
{
    unsigned long long end = NOW_MS() + (unsigned long long)ms;

    while (NOW_MS() < end) {
        int i;
        jnet_time_ms now = (jnet_time_ms)NOW_MS();

        for (i = 0; i < n; ++i) {
            (void)jnet_node_tick(nodes[i].node, now);
            (void)jnet_reactor_run_once(nodes[i].reactor, 1);
        }
        YIELD();
    }
}

static int total_peers(node_ctx *nodes, int n)
{
    int total = 0;
    int i;

    for (i = 0; i < n; ++i) {
        total += (int)jnet_node_peer_count(nodes[i].node);
    }
    return total;
}

static uint32_t next_rand(uint32_t *state)
{
    *state = *state * 1664525u + 1013904223u;
    return *state;
}

int main(int argc, char **argv)
{
    int n = argc > 1 ? atoi(argv[1]) : 50;
    int extra = argc > 2 ? atoi(argv[2]) : n / 5;
    int sends = argc > 3 ? atoi(argv[3]) : 30;
    static node_ctx nodes[MAX_NODES];
    static edge edges[MAX_EDGES];
    static uint8_t adj[MAX_NODES][MAX_NODES];
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_node_config ncfg;
    uint32_t rng = 0x51EEDu;
    int edge_count = 0;
    int i;
    unsigned long long start;
    int sends_ok = 0;
    int removed = -1;

    if (n < 2 || n > MAX_NODES) {
        fprintf(stderr, "nodes 2..%d\n", MAX_NODES);
        return 2;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    memset(nodes, 0, sizeof(nodes));
    memset(edges, 0, sizeof(edges));
    memset(adj, 0, sizeof(adj));
    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "init failed\n");
        return 2;
    }
    start = NOW_MS();
    for (i = 0; i < n; ++i) {
        printf("creating node %d\n", i);
        if (jnet_identity_generate(&nodes[i].identity, &idcfg) != JNET_OK ||
            jnet_reactor_create(&rcfg, &nodes[i].reactor) != JNET_OK ||
            jnet_io_create("poll", &nodes[i].io) != JNET_OK) {
            fprintf(stderr, "node setup %d failed\n", i);
            return 2;
        }
        ncfg = jnet_node_config_default(&nodes[i].identity);
        ncfg.reactor = nodes[i].reactor;
        ncfg.io = nodes[i].io;
        ncfg.announce_interval_ms = 200;
        ncfg.parent_timeout_ms = 2000;
        ncfg.lookup_timeout_ms = 3000;
        ncfg.on_message = on_message;
        ncfg.disable_e2e = 1; /* this bench measures raw payload delivery */
        ncfg.rekey_interval_ms = 0;
        if (jnet_node_create(&ncfg, &nodes[i].node) != JNET_OK ||
            jnet_node_listen(nodes[i].node, 0, &nodes[i].port) != JNET_OK) {
            fprintf(stderr, "node create %d failed\n", i);
            return 2;
        }
        printf("node %d port=%u\n", i, nodes[i].port);
    }
    for (i = 1; i < n; ++i) {
        int parent = (int)(next_rand(&rng) % (uint32_t)i);

        edges[edge_count].a = i;
        edges[edge_count].b = parent;
        edges[edge_count].active = 1;
        adj[i][parent] = adj[parent][i] = 1;
        ++edge_count;
    }
    for (i = 0; i < extra * 20 && edge_count < MAX_EDGES; ++i) {
        int a = (int)(next_rand(&rng) % (uint32_t)n);
        int b = (int)(next_rand(&rng) % (uint32_t)n);

        if (a == b || adj[a][b]) {
            continue;
        }
        edges[edge_count].a = a;
        edges[edge_count].b = b;
        edges[edge_count].active = 1;
        adj[a][b] = adj[b][a] = 1;
        ++edge_count;
    }
    for (i = 0; i < edge_count; ++i) {
        if (jnet_node_connect(nodes[edges[i].a].node, "127.0.0.1",
                              nodes[edges[i].b].port) != JNET_OK) {
            fprintf(stderr, "connect %d->%d failed\n", edges[i].a,
                    edges[i].b);
            return 2;
        }
    }
    printf("connected %d edges, waiting for peers\n", edge_count);
    {
        unsigned long long end = NOW_MS() + 60000;

        while (NOW_MS() < end &&
               total_peers(nodes, n) < edge_count * 2) {
            pump(nodes, n, 50);
        }
    }
    printf("setup=%llums nodes=%d edges=%d peers=%d\n", NOW_MS() - start, n,
           edge_count, total_peers(nodes, n));
    fflush(stdout);

    for (i = 0; i < sends; ++i) {
        int a = (int)(next_rand(&rng) % (uint32_t)n);
        int b = (int)(next_rand(&rng) % (uint32_t)n);
        unsigned long long end;
        uint8_t payload[512];

        if (a == b) {
            --i;
            continue;
        }
        memset(payload, i & 0xff, sizeof(payload));
        delivered = 0;
        fprintf(stderr, "before send %d: %d -> %d\n", i, a, b);
        if (jnet_node_send(nodes[a].node, &nodes[b].identity.id, payload,
                           sizeof(payload)) != JNET_OK) {
            fprintf(stderr, "send %d: no route\n", i);
            continue;
        }
        fprintf(stderr, "after send %d\n", i);
        end = NOW_MS() + 2000;
        while (NOW_MS() < end && delivered == 0) {
            pump(nodes, n, 20);
        }
        printf("send %d: %s\n", i, delivered ? "ok" : "timeout");
        fflush(stdout);
        if (delivered) {
            ++sends_ok;
        }
    }
    printf("sends=%d/%d\n", sends_ok, sends);

    /* Take one tree link down, then add a replacement edge and re-test. */
    for (i = 0; i < edge_count; ++i) {
        if (edges[i].active && edges[i].a != 0) {
            removed = i;
            break;
        }
    }
    if (removed >= 0) {
        (void)jnet_node_remove_peer(nodes[edges[removed].a].node,
                                    "127.0.0.1", nodes[edges[removed].b].port);
        edges[removed].active = 0;
        pump(nodes, n, 1000);
        {
            int a = (int)(next_rand(&rng) % (uint32_t)n);
            int b = (int)(next_rand(&rng) % (uint32_t)n);
            uint8_t payload[512];
            unsigned long long end;

            if (a == b) {
                b = (b + 1) % n;
            }
            memset(payload, 0xAA, sizeof(payload));
            delivered = 0;
            if (jnet_node_send(nodes[a].node, &nodes[b].identity.id, payload,
                               sizeof(payload)) == JNET_OK) {
                end = NOW_MS() + 2000;
                while (NOW_MS() < end && delivered == 0) {
                    pump(nodes, n, 20);
                }
            }
            printf("after-cut send=%s\n", delivered ? "ok" : "fail");
        }
        /* Add a direct backup edge from the removed child to a random node. */
        {
            int a = edges[removed].a;
            int b = (int)(next_rand(&rng) % (uint32_t)n);
            uint8_t payload[512];
            unsigned long long end;

            if (b == a) {
                b = (b + 1) % n;
            }
            if (jnet_node_add_peer(nodes[a].node, "127.0.0.1",
                                   nodes[b].port) == JNET_OK) {
                pump(nodes, n, 3000);
                memset(payload, 0xBB, sizeof(payload));
                delivered = 0;
                if (jnet_node_send(nodes[b].node, &nodes[a].identity.id,
                                   payload, sizeof(payload)) == JNET_OK) {
                    end = NOW_MS() + 2000;
                    while (NOW_MS() < end && delivered == 0) {
                        pump(nodes, n, 20);
                    }
                }
                printf("after-heal send=%s\n", delivered ? "ok" : "fail");
            }
        }
    }

    for (i = 0; i < n; ++i) {
        jnet_node_destroy(nodes[i].node);
        jnet_io_destroy(nodes[i].io);
        jnet_reactor_destroy(nodes[i].reactor);
        jnet_identity_clear(&nodes[i].identity);
    }
    jnet_net_cleanup();
    printf("realistic topology done in %llums\n", NOW_MS() - start);
    return sends_ok == sends ? 0 : 1;
}




