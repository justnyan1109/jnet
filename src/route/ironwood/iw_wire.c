/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Port/adaptation of Arceliar/ironwood network/wire.go.
 */

#include "iw_wire.h"

size_t iw_varint_size(uint64_t value)
{
    size_t size = 1;

    while (value >= 0x80u) {
        value >>= 7;
        ++size;
    }
    return size;
}

int iw_put_varint(uint8_t *out, size_t cap, size_t *pos, uint64_t value)
{
    size_t at;

    if (out == NULL || pos == NULL) {
        return 0;
    }
    at = *pos;
    while (value >= 0x80u) {
        if (at >= cap) {
            return 0;
        }
        out[at++] = (uint8_t)(value | 0x80u);
        value >>= 7;
    }
    if (at >= cap) {
        return 0;
    }
    out[at++] = (uint8_t)value;
    *pos = at;
    return 1;
}

int iw_get_varint(const uint8_t *in, size_t len, size_t *pos, uint64_t *value)
{
    uint64_t result = 0;
    unsigned int shift = 0;
    size_t at;

    if (in == NULL || pos == NULL || value == NULL) {
        return 0;
    }
    at = *pos;
    while (at < len && shift < 64) {
        uint8_t byte = in[at++];
        uint64_t part = (uint64_t)(byte & 0x7fu);

        if (shift == 63 && part > 1) {
            return 0;
        }
        result |= part << shift;
        if ((byte & 0x80u) == 0) {
            *pos = at;
            *value = result;
            return 1;
        }
        shift += 7;
    }
    return 0;
}

size_t iw_path_size(const uint64_t *path, size_t count)
{
    size_t size = 1; /* terminator */
    size_t i;

    if (path == NULL) {
        return 0;
    }
    for (i = 0; i < count; ++i) {
        size += iw_varint_size(path[i]);
    }
    return size;
}

int iw_put_path(uint8_t *out, size_t cap, size_t *pos, const uint64_t *path,
                size_t count)
{
    size_t i;

    if (out == NULL || pos == NULL || (path == NULL && count != 0) ||
        count > IW_PATH_MAX) {
        return 0;
    }
    for (i = 0; i < count; ++i) {
        if (!iw_put_varint(out, cap, pos, path[i])) {
            return 0;
        }
    }
    return iw_put_varint(out, cap, pos, 0);
}

int iw_get_path(const uint8_t *in, size_t len, size_t *pos, uint64_t *path,
                size_t cap, size_t *count)
{
    size_t n = 0;

    if (in == NULL || pos == NULL || count == NULL ||
        (path == NULL && cap != 0)) {
        return 0;
    }
    for (;;) {
        uint64_t value;

        if (!iw_get_varint(in, len, pos, &value)) {
            return 0;
        }
        if (value == 0) {
            *count = n;
            return 1;
        }
        if (n >= cap || n >= IW_PATH_MAX) {
            return 0;
        }
        path[n++] = value;
    }
}
