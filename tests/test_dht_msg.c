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

int main(void)
{
    jnet_node_id target;
    jnet_node_id ids[3];
    jnet_node_id parsed[3];
    jnet_node_id got_target;
    jnet_node_id got_origin;
    uint8_t buf[256];
    size_t len;
    size_t count;
    uint8_t type;
    int i;

    memset(&target, 0xAA, sizeof(target));
    for (i = 0; i < 3; ++i) {
        memset(&ids[i], (uint8_t)(i + 1), sizeof(ids[i]));
    }
    len = sizeof(buf);
    CHECK(jnet_dht_msg_find_node(&target, &target, buf, &len) == JNET_OK);
    CHECK(jnet_dht_msg_parse(buf, len, &type, &got_origin, &got_target,
                             parsed, &count) == JNET_OK);
    CHECK(type == JNET_DHT_MSG_FIND_NODE);
    CHECK(jnet_node_id_equal(&got_target, &target));
    CHECK(count == 0);

    len = sizeof(buf);
    CHECK(jnet_dht_msg_nodes(&target, &target, ids, 3, buf, &len) == JNET_OK);
    CHECK(jnet_dht_msg_parse(buf, len, &type, &got_origin, &got_target,
                             parsed, &count) == JNET_OK);
    CHECK(type == JNET_DHT_MSG_NODES);
    CHECK(count == 3);
    CHECK(memcmp(parsed, ids, sizeof(ids)) == 0);
    printf("dht msg tests passed\n");
    return 0;
}
