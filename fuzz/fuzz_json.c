#include <jnet/json.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char buf[8192];
    char out[256];
    uint64_t number;
    int boolean;
    size_t i;

    if (size > sizeof(buf) - 1u) {
        return 0;
    }
    memcpy(buf, data, size);
    buf[size] = '\0';
    (void)jnet_json_get_string(buf, "api.http", out, sizeof(out));
    (void)jnet_json_get_string(buf, "tun.name", out, sizeof(out));
    (void)jnet_json_get_uint64(buf, "listen", &number);
    (void)jnet_json_get_bool(buf, "enabled", &boolean);
    (void)jnet_json_array_count(buf, "peers");
    for (i = 0; i < 4; ++i) {
        (void)jnet_json_array_string(buf, "peers", i, out, sizeof(out));
    }
    (void)jnet_json_get_string(buf, "a.b.c.d", out, sizeof(out));
    return 0;
}
