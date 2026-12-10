#include "jnet/bloom.h"

#include <stdlib.h>
#include <string.h>

static uint64_t fnv1a(const void *data, size_t len, uint64_t seed)
{
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = seed;
    size_t i;
    for (i = 0; i < len; ++i) {
        h ^= p[i];
        h *= 1099511628211ull;
    }
    return h;
}

jnet_status jnet_bloom_init(jnet_bloom *bloom, size_t bytes, uint8_t hashes)
{
    if (bloom == NULL || bytes == 0 || hashes == 0) {
        return JNET_ERR_INVALID;
    }
    bloom->bits = (uint8_t *)calloc(bytes, 1);
    if (bloom->bits == NULL) {
        return JNET_ERR_NOMEM;
    }
    bloom->bytes = bytes;
    bloom->hashes = hashes;
    return JNET_OK;
}

void jnet_bloom_free(jnet_bloom *bloom)
{
    if (bloom == NULL) {
        return;
    }
    free(bloom->bits);
    bloom->bits = NULL;
    bloom->bytes = 0;
    bloom->hashes = 0;
}

void jnet_bloom_clear(jnet_bloom *bloom)
{
    if (bloom != NULL && bloom->bits != NULL) {
        memset(bloom->bits, 0, bloom->bytes);
    }
}

static uint64_t bit_index(const jnet_bloom *bloom, uint64_t h1, uint64_t h2,
                          unsigned int i)
{
    uint64_t bits = (uint64_t)bloom->bytes * 8u;
    return (h1 + (uint64_t)i * h2) % bits;
}

void jnet_bloom_add(jnet_bloom *bloom, const void *data, size_t len)
{
    uint64_t h1;
    uint64_t h2;
    unsigned int i;

    if (bloom == NULL || bloom->bits == NULL || (data == NULL && len != 0)) {
        return;
    }
    h1 = fnv1a(data, len, 1469598103934665603ull);
    h2 = fnv1a(data, len, 1099511628211ull) | 1u;
    for (i = 0; i < bloom->hashes; ++i) {
        uint64_t bit = bit_index(bloom, h1, h2, i);
        bloom->bits[bit / 8u] |= (uint8_t)(1u << (bit % 8u));
    }
}

int jnet_bloom_test(const jnet_bloom *bloom, const void *data, size_t len)
{
    uint64_t h1;
    uint64_t h2;
    unsigned int i;

    if (bloom == NULL || bloom->bits == NULL || (data == NULL && len != 0)) {
        return 0;
    }
    h1 = fnv1a(data, len, 1469598103934665603ull);
    h2 = fnv1a(data, len, 1099511628211ull) | 1u;
    for (i = 0; i < bloom->hashes; ++i) {
        uint64_t bit = bit_index(bloom, h1, h2, i);
        if ((bloom->bits[bit / 8u] & (uint8_t)(1u << (bit % 8u))) == 0) {
            return 0;
        }
    }
    return 1;
}
