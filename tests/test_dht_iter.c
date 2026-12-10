#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#define N 16

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

static jnet_node_id mk(int v)
{
    jnet_node_id id;
    memset(&id, 0, sizeof(id));
    id.bytes[0] = (uint8_t)v;
    return id;
}

int main(void)
{
    jnet_dht tables[N];
    jnet_node_id ids[N];
    jnet_node_id target;
    jnet_dht_lookup lookup;
    jnet_node_id seed;
    const jnet_node_id *next;
    int i;
    int steps = 0;

    for (i = 0; i < N; ++i) {
        ids[i] = mk(i);
    }
    target = ids[N - 1];

    /* Ring routing tables: each node knows next 4 nodes. */
    for (i = 0; i < N; ++i) {
        int j;
        CHECK(jnet_dht_init(&tables[i], ids[i]) == JNET_OK);
        for (j = 1; j <= 4; ++j) {
            CHECK(jnet_dht_add(&tables[i], &ids[(i + j) % N]) == JNET_OK);
        }
    }

    seed = ids[0];
    CHECK(jnet_dht_lookup_init(&lookup, &target, &seed, 1) == JNET_OK);
    while ((next = jnet_dht_lookup_next(&lookup)) != NULL) {
        jnet_node_id candidates[8];
        size_t n;
        int node = next->bytes[0];
        CHECK(node >= 0 && node < N);
        n = jnet_dht_closest(&tables[node], &target, candidates, 8);
        CHECK(jnet_dht_lookup_add(&lookup, candidates, n) == JNET_OK);
        ++steps;
        CHECK(steps < 100);
    }
    CHECK(jnet_dht_lookup_done(&lookup));
    CHECK(jnet_dht_lookup_best(&lookup) != NULL);
    CHECK(jnet_node_id_equal(jnet_dht_lookup_best(&lookup), &target));

    printf("iterative dht lookup passed (%d steps)\n", steps);
    return 0;
}
