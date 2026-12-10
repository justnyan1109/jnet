#include "jnet/crypto.h"

void jnet_secure_zero(void *ptr, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)ptr;

    if (p == NULL) {
        return;
    }
    while (len != 0) {
        *p++ = 0;
        --len;
    }
}
