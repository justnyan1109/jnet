#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

static uint32_t lcg_next(uint32_t *state)
{
    *state = *state * 1664525u + 1013904223u;
    return *state;
}

int main(void)
{
    uint32_t state = 0x12345678u;
    uint8_t buf[256];
    int i;

    for (i = 0; i < 5000; ++i) {
        size_t len = lcg_next(&state) % sizeof(buf);
        size_t j;
        size_t need = 0;
        uint8_t type;
        uint16_t flags;
        const uint8_t *body;
        size_t body_len;
        size_t consumed;
        jnet_wire_reader wr;
        uint64_t tlv_type;
        const uint8_t *value;
        size_t value_len;
        jnet_stream stream;
        const uint8_t *frame;
        size_t frame_len;

        for (j = 0; j < len; ++j) {
            buf[j] = (uint8_t)lcg_next(&state);
        }
        (void)jnet_wire_frame_need(buf, len, &need);
        (void)jnet_wire_frame_decode(buf, len, &type, &flags, &body,
                                     &body_len, &consumed);
        jnet_wire_reader_init(&wr, buf, len);
        (void)jnet_wire_get_tlv(&wr, &tlv_type, &value, &value_len);

        if (jnet_stream_init(&stream, sizeof(buf)) != JNET_OK) {
            return 1;
        }
        if (jnet_stream_append(&stream, buf, len) == JNET_OK) {
            while (jnet_stream_next(&stream, &frame, &frame_len) == JNET_OK) {
                if (frame_len == 0 || frame_len > stream.len) {
                    jnet_stream_free(&stream);
                    return 1;
                }
                if (jnet_stream_consume(&stream, frame_len) != JNET_OK) {
                    jnet_stream_free(&stream);
                    return 1;
                }
            }
        }
        jnet_stream_free(&stream);
    }

    printf("fuzz wire tests passed\n");
    return 0;
}
