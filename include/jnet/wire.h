#ifndef JNET_WIRE_H
#define JNET_WIRE_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/export.h"
#include "jnet/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JNET_WIRE_VERSION 1u
#define JNET_WIRE_MAGIC0  'J'
#define JNET_WIRE_MAGIC1  'N'
#define JNET_WIRE_MAX_FRAME (64u * 1024u)
#define JNET_WIRE_MAX_VARINT 10u

/*
 * Minimal TLV + LEB128 wire primitives.
 *
 * Frame:
 *   'J' 'N' | version u8 | type u8 | flags u16 | body_len varint | body
 *
 * TLV:
 *   type varint | len varint | value[len]
 *
 * All integers are little-endian. The reader is bounded and never reads past
 * the supplied buffer. Unknown TLV types are skipped by the caller.
 */
typedef struct jnet_wire_writer {
    uint8_t *buf;
    size_t cap;
    size_t len;
    int ok;
} jnet_wire_writer;

typedef struct jnet_wire_reader {
    const uint8_t *buf;
    size_t len;
    size_t pos;
    int ok;
} jnet_wire_reader;

JNET_API void jnet_wire_writer_init(jnet_wire_writer *w, uint8_t *buf, size_t cap);
JNET_API void jnet_wire_reader_init(jnet_wire_reader *r, const uint8_t *buf, size_t len);

JNET_API jnet_status jnet_wire_put_u8(jnet_wire_writer *w, uint8_t v);
JNET_API jnet_status jnet_wire_put_u16(jnet_wire_writer *w, uint16_t v);
JNET_API jnet_status jnet_wire_put_u32(jnet_wire_writer *w, uint32_t v);
JNET_API jnet_status jnet_wire_put_u64(jnet_wire_writer *w, uint64_t v);
JNET_API jnet_status jnet_wire_put_varint(jnet_wire_writer *w, uint64_t v);
JNET_API jnet_status jnet_wire_put_bytes(jnet_wire_writer *w,
                                         const void *data, size_t len);
JNET_API jnet_status jnet_wire_put_tlv(jnet_wire_writer *w, uint64_t type,
                                       const void *value, size_t len);

JNET_API jnet_status jnet_wire_get_u8(jnet_wire_reader *r, uint8_t *v);
JNET_API jnet_status jnet_wire_get_u16(jnet_wire_reader *r, uint16_t *v);
JNET_API jnet_status jnet_wire_get_u32(jnet_wire_reader *r, uint32_t *v);
JNET_API jnet_status jnet_wire_get_u64(jnet_wire_reader *r, uint64_t *v);
JNET_API jnet_status jnet_wire_get_varint(jnet_wire_reader *r, uint64_t *v);
JNET_API jnet_status jnet_wire_get_bytes(jnet_wire_reader *r, size_t len,
                                         const uint8_t **out);
JNET_API jnet_status jnet_wire_get_tlv(jnet_wire_reader *r, uint64_t *type,
                                       const uint8_t **value, size_t *len);

JNET_API jnet_status jnet_wire_frame_encode(uint8_t type, uint16_t flags,
                                            const uint8_t *body, size_t body_len,
                                            uint8_t *out, size_t *out_len);
JNET_API jnet_status jnet_wire_frame_need(const uint8_t *in, size_t in_len,
                                          size_t *frame_len);
JNET_API jnet_status jnet_wire_frame_decode(const uint8_t *in, size_t in_len,
                                            uint8_t *type, uint16_t *flags,
                                            const uint8_t **body, size_t *body_len,
                                            size_t *consumed);

#ifdef __cplusplus
}
#endif

#endif /* JNET_WIRE_H */
