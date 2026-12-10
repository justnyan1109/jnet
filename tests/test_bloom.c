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
    jnet_bloom b;
    CHECK(jnet_bloom_init(&b, 64, 4) == JNET_OK);
    jnet_bloom_add(&b, "alpha", 5);
    jnet_bloom_add(&b, "beta", 4);
    jnet_bloom_add(&b, "gamma", 5);
    CHECK(jnet_bloom_test(&b, "alpha", 5));
    CHECK(jnet_bloom_test(&b, "beta", 4));
    CHECK(jnet_bloom_test(&b, "gamma", 5));
    CHECK(!jnet_bloom_test(&b, "delta", 5));
    jnet_bloom_clear(&b);
    CHECK(!jnet_bloom_test(&b, "alpha", 5));
    jnet_bloom_free(&b);
    printf("bloom tests passed\n");
    return 0;
}
