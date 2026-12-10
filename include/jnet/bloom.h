#ifndef JNET_BLOOM_H
#define JNET_BLOOM_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/export.h"
#include "jnet/status.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct jnet_bloom {
    uint8_t *bits;
    size_t bytes;
    uint8_t hashes;
} jnet_bloom;

JNET_API jnet_status jnet_bloom_init(jnet_bloom *bloom, size_t bytes,
                                     uint8_t hashes);
JNET_API void jnet_bloom_free(jnet_bloom *bloom);
JNET_API void jnet_bloom_clear(jnet_bloom *bloom);
JNET_API void jnet_bloom_add(jnet_bloom *bloom, const void *data, size_t len);
JNET_API int jnet_bloom_test(const jnet_bloom *bloom, const void *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* JNET_BLOOM_H */
