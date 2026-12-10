#include <jnet/jnet.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t type;
    uint16_t flags;
    const uint8_t *body;
    size_t body_len;
    size_t consumed;
    size_t need = 0;
    jnet_wire_reader r;
    uint64_t tlv_type;
    const uint8_t *value;
    size_t value_len;
    jnet_stream stream;
    const uint8_t *frame;
    size_t frame_len;

    if (size > 4096) {
        return 0;
    }
    (void)jnet_wire_frame_need(data, size, &need);
    (void)jnet_wire_frame_decode(data, size, &type, &flags, &body,
                                 &body_len, &consumed);
    jnet_wire_reader_init(&r, data, size);
    (void)jnet_wire_get_tlv(&r, &tlv_type, &value, &value_len);

    if (jnet_stream_init(&stream, 4096) == JNET_OK) {
        if (jnet_stream_append(&stream, data, size) == JNET_OK) {
            while (jnet_stream_next(&stream, &frame, &frame_len) == JNET_OK) {
                if (frame_len == 0 || frame_len > stream.len) {
                    break;
                }
                if (jnet_stream_consume(&stream, frame_len) != JNET_OK) {
                    break;
                }
            }
        }
        jnet_stream_free(&stream);
    }
    return 0;
}
