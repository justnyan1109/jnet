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
    jnet_node_id a;
    jnet_node_id b;
    jnet_node_id zero;

    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    memset(&zero, 0, sizeof(zero));

    CHECK(jnet_node_id_is_zero(&a));
    CHECK(jnet_node_id_cmp(&a, &b) == 0);
    CHECK(jnet_node_id_equal(&a, &b));

    a.bytes[0] = 1;
    CHECK(!jnet_node_id_is_zero(&a));
    CHECK(jnet_node_id_cmp(&a, &b) > 0);
    CHECK(!jnet_node_id_equal(&a, &b));

    b.bytes[0] = 1;
    CHECK(jnet_node_id_equal(&a, &b));

    printf("types tests passed\n");
    return 0;
}
