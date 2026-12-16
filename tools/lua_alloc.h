#ifndef JNET_TOOLS_LUA_ALLOC_H
#define JNET_TOOLS_LUA_ALLOC_H

#include <lua.h>

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

typedef struct jnet_lua_alloc {
    size_t used;
    size_t limit;
} jnet_lua_alloc;

typedef union jnet_lua_block {
    struct {
        size_t size;
    } s;
    long double align_ld;
    void *align_ptr;
    uint64_t align_u64;
} jnet_lua_block;

static inline void *jnet_lua_alloc_fn(void *ud, void *ptr, size_t osize,
                                       size_t nsize)
{
    jnet_lua_alloc *st = (jnet_lua_alloc *)ud;

    (void)osize;
    if (ptr == NULL) {
        jnet_lua_block *block;

        if (nsize == 0) {
            return NULL;
        }
        if (st->limit != 0 &&
            (st->used > st->limit || nsize > st->limit - st->used)) {
            return NULL;
        }
        block = (jnet_lua_block *)malloc(sizeof(*block) + nsize);
        if (block == NULL) {
            return NULL;
        }
        block->s.size = nsize;
        st->used += nsize;
        return (void *)(block + 1);
    }
    {
        jnet_lua_block *block = ((jnet_lua_block *)ptr) - 1;
        size_t old = block->s.size;

        if (nsize == 0) {
            st->used -= old;
            free(block);
            return NULL;
        }
        if (nsize > old) {
            size_t grow = nsize - old;

            if (st->limit != 0 &&
                (st->used > st->limit || grow > st->limit - st->used)) {
                return NULL;
            }
            block = (jnet_lua_block *)realloc(block, sizeof(*block) + nsize);
            if (block == NULL) {
                return NULL;
            }
            block->s.size = nsize;
            st->used += grow;
            return (void *)(block + 1);
        }
        block = (jnet_lua_block *)realloc(block, sizeof(*block) + nsize);
        if (block == NULL) {
            /* Shrinking is optional for Lua; keep the old block on failure. */
            return ptr;
        }
        block->s.size = nsize;
        st->used -= old - nsize;
        return (void *)(block + 1);
    }
}

static inline lua_State *jnet_lua_newstate_limited(size_t limit)
{
    jnet_lua_alloc *st = (jnet_lua_alloc *)calloc(1, sizeof(*st));
    lua_State *L;

    if (st == NULL) {
        return NULL;
    }
    st->limit = limit;
    L = lua_newstate(jnet_lua_alloc_fn, st);
    if (L == NULL) {
        free(st);
        return NULL;
    }
    return L;
}

static inline void jnet_lua_close_limited(lua_State *L)
{
    void *ud = NULL;

    if (L == NULL) {
        return;
    }
    (void)lua_getallocf(L, &ud);
    lua_close(L);
    free(ud);
}

#endif /* JNET_TOOLS_LUA_ALLOC_H */
