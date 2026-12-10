#ifndef JNET_COMPLETION_H
#define JNET_COMPLETION_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/export.h"
#include "jnet/status.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum jnet_completion_op {
    JNET_COMPLETION_READ = 1,
    JNET_COMPLETION_WRITE = 2,
    JNET_COMPLETION_ACCEPT = 3,
    JNET_COMPLETION_CONNECT = 4,
    JNET_COMPLETION_TIMER = 5
} jnet_completion_op;

typedef struct jnet_completion {
    uint64_t id;
    jnet_completion_op op;
    jnet_status status;
    size_t bytes;
    void *user;
} jnet_completion;

typedef struct jnet_completion_queue {
    jnet_completion *items;
    size_t capacity;
    size_t head;
    size_t count;
} jnet_completion_queue;

JNET_API jnet_status jnet_completion_queue_init(jnet_completion_queue *q,
                                                size_t capacity);
JNET_API void jnet_completion_queue_free(jnet_completion_queue *q);
JNET_API jnet_status jnet_completion_queue_push(jnet_completion_queue *q,
                                                const jnet_completion *c);
JNET_API jnet_status jnet_completion_queue_pop(jnet_completion_queue *q,
                                               jnet_completion *out);
JNET_API size_t jnet_completion_queue_count(const jnet_completion_queue *q);

#ifdef __cplusplus
}
#endif

#endif /* JNET_COMPLETION_H */
