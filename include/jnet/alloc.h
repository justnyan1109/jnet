#ifndef JNET_ALLOC_H
#define JNET_ALLOC_H

#include <stddef.h>

#include "jnet/export.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Allocator injection keeps the model testable and embeddable. If a host
 * leaves allocator callbacks NULL, jnet_allocator_default() is used.
 */
typedef struct jnet_allocator {
    void *ctx;
    void *(*alloc)(void *ctx, size_t size);
    void *(*realloc)(void *ctx, void *ptr, size_t size);
    void (*free)(void *ctx, void *ptr);
} jnet_allocator;

JNET_API jnet_allocator jnet_allocator_default(void);

#ifdef __cplusplus
}
#endif

#endif /* JNET_ALLOC_H */
