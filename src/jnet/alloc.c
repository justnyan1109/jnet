#include "jnet/alloc.h"

#include <stdlib.h>

static void *default_alloc(void *ctx, size_t size)
{
    (void)ctx;
    return malloc(size);
}

static void *default_realloc(void *ctx, void *ptr, size_t size)
{
    (void)ctx;
    return realloc(ptr, size);
}

static void default_free(void *ctx, void *ptr)
{
    (void)ctx;
    free(ptr);
}

jnet_allocator jnet_allocator_default(void)
{
    jnet_allocator a;
    a.ctx = NULL;
    a.alloc = default_alloc;
    a.realloc = default_realloc;
    a.free = default_free;
    return a;
}
