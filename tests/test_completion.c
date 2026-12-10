#include <jnet/jnet.h>

#include <stdio.h>

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

int main(void)
{
    jnet_completion_queue q;
    jnet_completion c;
    jnet_completion out;
    int i;

    CHECK(jnet_completion_queue_init(&q, 4) == JNET_OK);
    for (i = 0; i < 4; ++i) {
        c.id = (uint64_t)i;
        c.op = JNET_COMPLETION_READ;
        c.status = JNET_OK;
        c.bytes = (size_t)i;
        c.user = NULL;
        CHECK(jnet_completion_queue_push(&q, &c) == JNET_OK);
    }
    c.id = 99;
    CHECK(jnet_completion_queue_push(&q, &c) == JNET_ERR_FULL);
    CHECK(jnet_completion_queue_count(&q) == 4);
    for (i = 0; i < 4; ++i) {
        CHECK(jnet_completion_queue_pop(&q, &out) == JNET_OK);
        CHECK(out.id == (uint64_t)i);
    }
    CHECK(jnet_completion_queue_pop(&q, &out) == JNET_ERR_AGAIN);
    jnet_completion_queue_free(&q);
    printf("completion tests passed\n");
    return 0;
}
