#include <jnet/jnet.h>

#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t transaction[JNET_STUN_TRANSACTION_SIZE];
    char ip[64];
    uint16_t port = 0;

    if (size < sizeof(transaction)) {
        return 0;
    }
    memcpy(transaction, data, sizeof(transaction));
    (void)jnet_stun_parse(data + sizeof(transaction),
                          size - sizeof(transaction), transaction, ip,
                          sizeof(ip), &port);
    return 0;
}
