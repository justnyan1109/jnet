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

static jnet_node_id mk(uint8_t v)
{
    jnet_node_id id;
    memset(&id, 0, sizeof(id));
    id.bytes[0] = v;
    return id;
}

int main(void)
{
    jnet_dht dht;
    jnet_node_id self = mk(1);
    jnet_node_id ids[8];
    jnet_node_id out[4];
    size_t n;
    int i;

    CHECK(jnet_dht_init(&dht, self) == JNET_OK);
    for (i = 0; i < 8; ++i) {
        ids[i] = mk((uint8_t)(i + 10));
        CHECK(jnet_dht_add(&dht, &ids[i]) == JNET_OK);
    }
    CHECK(jnet_dht_count(&dht) == 8);
    CHECK(jnet_dht_add(&dht, &ids[0]) == JNET_ERR_EXISTS);

    n = jnet_dht_closest(&dht, &ids[3], out, 4);
    CHECK(n == 4);
    CHECK(jnet_node_id_equal(&out[0], &ids[3]));
    CHECK(jnet_dht_remove(&dht, &ids[3]) == JNET_OK);
    CHECK(jnet_dht_remove(&dht, &ids[3]) == JNET_ERR_NOT_FOUND);
    CHECK(jnet_dht_count(&dht) == 7);
    printf("dht tests passed\n");
    return 0;
}
