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
    jnet_dht_lookup lookup;
    jnet_node_id target = mk(0x10);
    jnet_node_id initial[3];
    jnet_node_id more[3];
    const jnet_node_id *next;
    int i;

    for (i = 0; i < 3; ++i) {
        initial[i] = mk((uint8_t)(0x20 + i));
        more[i] = mk((uint8_t)(0x30 + i));
    }
    CHECK(jnet_dht_lookup_init(&lookup, &target, initial, 3) == JNET_OK);
    CHECK(jnet_dht_lookup_count(&lookup) == 3);
    CHECK(jnet_dht_lookup_add(&lookup, more, 3) == JNET_OK);
    CHECK(jnet_dht_lookup_add(&lookup, initial, 3) == JNET_OK);
    CHECK(jnet_dht_lookup_count(&lookup) == 6);

    next = jnet_dht_lookup_next(&lookup);
    CHECK(next != NULL);
    CHECK(jnet_node_id_equal(next, &more[0])); /* XOR closest to 0x10 */
    for (i = 0; i < 5; ++i) {
        CHECK(jnet_dht_lookup_next(&lookup) != NULL);
    }
    CHECK(jnet_dht_lookup_next(&lookup) == NULL);
    CHECK(jnet_dht_lookup_done(&lookup));
    printf("dht lookup tests passed\n");
    return 0;
}
