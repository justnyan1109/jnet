/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Port/adaptation of Arceliar/ironwood network/bloomfilter.go.
 */

#ifndef IW_BLOOM_H
#define IW_BLOOM_H

#include <stddef.h>
#include <stdint.h>

#define IW_BLOOM_BITS 12288u
#define IW_BLOOM_WORDS (IW_BLOOM_BITS / 64u)
#define IW_BLOOM_HASHES 8u
#define IW_BLOOM_FLAG_BYTES (IW_BLOOM_WORDS / 8u)
#define IW_BLOOM_ENCODED_MAX (IW_BLOOM_FLAG_BYTES * 2u + IW_BLOOM_WORDS * 8u)

typedef struct iw_bloom {
    uint64_t words[IW_BLOOM_WORDS];
} iw_bloom;

void iw_bloom_init(iw_bloom *bloom);
void iw_bloom_add(iw_bloom *bloom, const uint8_t *key, size_t key_len);
int iw_bloom_test(const iw_bloom *bloom, const uint8_t *key, size_t key_len);
void iw_bloom_merge(iw_bloom *dst, const iw_bloom *src);

size_t iw_bloom_encoded_size(const iw_bloom *bloom);
int iw_bloom_encode(const iw_bloom *bloom, uint8_t *out, size_t cap,
                    size_t *out_len);
int iw_bloom_decode(iw_bloom *bloom, const uint8_t *in, size_t len);

#endif /* IW_BLOOM_H */
