#include "jnet/completion.h"

#include <stdlib.h>

jnet_status jnet_completion_queue_init(jnet_completion_queue *q, size_t capacity)
{
    if (q == NULL || capacity == 0) {
        return JNET_ERR_INVALID;
    }
    q->items = (jnet_completion *)calloc(capacity, sizeof(*q->items));
    if (q->items == NULL) {
        return JNET_ERR_NOMEM;
    }
    q->capacity = capacity;
    q->head = 0;
    q->count = 0;
    return JNET_OK;
}

void jnet_completion_queue_free(jnet_completion_queue *q)
{
    if (q == NULL) {
        return;
    }
    free(q->items);
    q->items = NULL;
    q->capacity = 0;
    q->head = 0;
    q->count = 0;
}

jnet_status jnet_completion_queue_push(jnet_completion_queue *q,
                                       const jnet_completion *c)
{
    size_t index;
    if (q == NULL || c == NULL || q->items == NULL) {
        return JNET_ERR_INVALID;
    }
    if (q->count >= q->capacity) {
        return JNET_ERR_FULL;
    }
    index = (q->head + q->count) % q->capacity;
    q->items[index] = *c;
    ++q->count;
    return JNET_OK;
}

jnet_status jnet_completion_queue_pop(jnet_completion_queue *q,
                                      jnet_completion *out)
{
    if (q == NULL || out == NULL || q->items == NULL) {
        return JNET_ERR_INVALID;
    }
    if (q->count == 0) {
        return JNET_ERR_AGAIN;
    }
    *out = q->items[q->head];
    q->head = (q->head + 1) % q->capacity;
    --q->count;
    return JNET_OK;
}

size_t jnet_completion_queue_count(const jnet_completion_queue *q)
{
    return q != NULL ? q->count : 0;
}
