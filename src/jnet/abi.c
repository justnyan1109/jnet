#include "jnet/abi.h"

uint32_t jnet_abi_version(void)
{
    return JNET_ABI_VERSION;
}

const char *jnet_abi_policy(void)
{
    return "experimental-before-1.0";
}
