/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Port/adaptation of Arceliar/ironwood network/wire.go.
 */

#ifndef IW_WIRE_H
#define IW_WIRE_H

#include <stddef.h>
#include <stdint.h>

#define IW_PATH_MAX 128u

typedef enum iw_packet_type {
    IW_PKT_DUMMY = 0,
    IW_PKT_KEEPALIVE = 1,
    IW_PKT_PROTO_SIG_REQ = 2,
    IW_PKT_PROTO_SIG_RES = 3,
    IW_PKT_PROTO_ANNOUNCE = 4,
    IW_PKT_PROTO_BLOOM = 5,
    IW_PKT_PROTO_PATH_LOOKUP = 6,
    IW_PKT_PROTO_PATH_NOTIFY = 7,
    IW_PKT_PROTO_PATH_BROKEN = 8,
    IW_PKT_TRAFFIC = 9,
    IW_PKT_DATA_ACK = 10,
    IW_PKT_ROUTER_INFO = 11,
    IW_PKT_ANNOUNCE_SIG = 12
} iw_packet_type;

/* Go binary.Uvarint-compatible unsigned varint. */
size_t iw_varint_size(uint64_t value);
int iw_put_varint(uint8_t *out, size_t cap, size_t *pos, uint64_t value);
int iw_get_varint(const uint8_t *in, size_t len, size_t *pos,
                  uint64_t *value);

/* Path = sequence of varint ports terminated by 0. */
size_t iw_path_size(const uint64_t *path, size_t count);
int iw_put_path(uint8_t *out, size_t cap, size_t *pos, const uint64_t *path,
                size_t count);
int iw_get_path(const uint8_t *in, size_t len, size_t *pos, uint64_t *path,
                size_t cap, size_t *count);

#endif /* IW_WIRE_H */
