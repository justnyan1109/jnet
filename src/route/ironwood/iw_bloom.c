/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Port/adaptation of Arceliar/ironwood network/bloomfilter.go.
 * Hashing is jnet's own; wire format keeps ironwood's flags compression.
 */

#include "iw_bloom.h"

#include <string.h>

static uint64_t iw_hash(const uint8_t *data, size_t len)
{
    uint64_t h = 1469598103934665603ull;
    size_t i;

    for (i = 0; i < len; ++i) {
        h ^= data[i];
        h *= 1099511628211ull;
    }
    return h;
}

static uint64_t iw_splitmix(uint64_t x)
{
    x += 0x9e3779b97f4a7c15ull;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
    return x ^ (x >> 31);
}

static void iw_set_bit(iw_bloom *bloom, uint64_t bit)
{
    uint64_t word = (bit / 64u) % IW_BLOOM_WORDS;
    unsigned int off = (unsigned int)(bit % 64u);

    bloom->words[word] |= 1ull << (63u - off);
}

void iw_bloom_init(iw_bloom *bloom)
{
    if (bloom != NULL) {
        memset(bloom, 0, sizeof(*bloom));
    }
}

void iw_bloom_add(iw_bloom *bloom, const uint8_t *key, size_t key_len)
{
    uint64_t h1;
    uint64_t h2;
    unsigned int i;

    if (bloom == NULL || key == NULL) {
        return;
    }
    h1 = iw_hash(key, key_len);
    h2 = iw_splitmix(h1) | 1ull;
    for (i = 0; i < IW_BLOOM_HASHES; ++i) {
        iw_set_bit(bloom, (h1 + (uint64_t)i * h2) % IW_BLOOM_BITS);
    }
}

int iw_bloom_test(const iw_bloom *bloom, const uint8_t *key, size_t key_len)
{
    uint64_t h1;
    uint64_t h2;
    unsigned int i;

    if (bloom == NULL || key == NULL) {
        return 0;
    }
    h1 = iw_hash(key, key_len);
    h2 = iw_splitmix(h1) | 1ull;
    for (i = 0; i < IW_BLOOM_HASHES; ++i) {
        uint64_t bit = (h1 + (uint64_t)i * h2) % IW_BLOOM_BITS;
        uint64_t word = (bit / 64u) % IW_BLOOM_WORDS;
        unsigned int off = (unsigned int)(bit % 64u);

        if ((bloom->words[word] & (1ull << (63u - off))) == 0) {
            return 0;
        }
    }
    return 1;
}

void iw_bloom_merge(iw_bloom *dst, const iw_bloom *src)
{
    size_t i;

    if (dst == NULL || src == NULL) {
        return;
    }
    for (i = 0; i < IW_BLOOM_WORDS; ++i) {
        dst->words[i] |= src->words[i];
    }
}

size_t iw_bloom_encoded_size(const iw_bloom *bloom)
{
    size_t size = IW_BLOOM_FLAG_BYTES * 2u;
    size_t i;

    if (bloom == NULL) {
        return 0;
    }
    for (i = 0; i < IW_BLOOM_WORDS; ++i) {
        uint64_t word = bloom->words[i];

        if (word != 0 && word != ~0ull) {
            size += 8;
        }
    }
    return size;
}

int iw_bloom_encode(const iw_bloom *bloom, uint8_t *out, size_t cap,
                    size_t *out_len)
{
    uint8_t flags0[IW_BLOOM_FLAG_BYTES];
    uint8_t flags1[IW_BLOOM_FLAG_BYTES];
    size_t pos = 0;
    size_t i;

    if (bloom == NULL || out == NULL || out_len == NULL) {
        return 0;
    }
    memset(flags0, 0, sizeof(flags0));
    memset(flags1, 0, sizeof(flags1));
    for (i = 0; i < IW_BLOOM_WORDS; ++i) {
        uint64_t word = bloom->words[i];

        if (word == 0) {
            flags0[i / 8u] |= (uint8_t)(0x80u >> (i % 8u));
        } else if (word == ~0ull) {
            flags1[i / 8u] |= (uint8_t)(0x80u >> (i % 8u));
        }
    }
    if (cap < IW_BLOOM_FLAG_BYTES * 2u) {
        return 0;
    }
    memcpy(out + pos, flags0, sizeof(flags0));
    pos += sizeof(flags0);
    memcpy(out + pos, flags1, sizeof(flags1));
    pos += sizeof(flags1);
    for (i = 0; i < IW_BLOOM_WORDS; ++i) {
        uint64_t word = bloom->words[i];

        if (word == 0 || word == ~0ull) {
            continue;
        }
        if (cap < pos + 8u) {
            return 0;
        }
        out[pos++] = (uint8_t)(word >> 56);
        out[pos++] = (uint8_t)(word >> 48);
        out[pos++] = (uint8_t)(word >> 40);
        out[pos++] = (uint8_t)(word >> 32);
        out[pos++] = (uint8_t)(word >> 24);
        out[pos++] = (uint8_t)(word >> 16);
        out[pos++] = (uint8_t)(word >> 8);
        out[pos++] = (uint8_t)word;
    }
    *out_len = pos;
    return pos == iw_bloom_encoded_size(bloom);
}

int iw_bloom_decode(iw_bloom *bloom, const uint8_t *in, size_t len)
{
    const uint8_t *flags0;
    const uint8_t *flags1;
    size_t pos;
    size_t i;

    if (bloom == NULL || in == NULL || len < IW_BLOOM_FLAG_BYTES * 2u) {
        return 0;
    }
    flags0 = in;
    flags1 = in + IW_BLOOM_FLAG_BYTES;
    pos = IW_BLOOM_FLAG_BYTES * 2u;
    memset(bloom, 0, sizeof(*bloom));
    for (i = 0; i < IW_BLOOM_WORDS; ++i) {
        int f0 = (flags0[i / 8u] & (0x80u >> (i % 8u))) != 0;
        int f1 = (flags1[i / 8u] & (0x80u >> (i % 8u))) != 0;

        if (f0 && f1) {
            return 0;
        }
        if (f0) {
            bloom->words[i] = 0;
        } else if (f1) {
            bloom->words[i] = ~0ull;
        } else {
            uint64_t word;

            if (len - pos < 8u) {
                return 0;
            }
            word = ((uint64_t)in[pos] << 56) |
                   ((uint64_t)in[pos + 1] << 48) |
                   ((uint64_t)in[pos + 2] << 40) |
                   ((uint64_t)in[pos + 3] << 32) |
                   ((uint64_t)in[pos + 4] << 24) |
                   ((uint64_t)in[pos + 5] << 16) |
                   ((uint64_t)in[pos + 6] << 8) |
                   (uint64_t)in[pos + 7];
            bloom->words[i] = word;
            pos += 8;
        }
    }
    return pos == len;
}
