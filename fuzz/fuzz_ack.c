#include <stddef.h>
#include <stdint.h>

/* Provided by the library only in JNET_BUILD_FUZZERS builds. */
void jnet_udp_fuzz_ack(const uint8_t *data, size_t len);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    jnet_udp_fuzz_ack(data, size);
    return 0;
}
