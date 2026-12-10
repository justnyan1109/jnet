#if !defined(__linux__)

/*
 * Portable placeholder backend. Windows needs a Wintun backend and macOS a
 * utun backend; both plug into the same jnet_tun_ops table. Until then the
 * module reports JNET_ERR_UNSUPPORTED instead of failing the build.
 */

#include "tun_internal.h"

static jnet_status stub_open(jnet_tun *tun, void **impl)
{
    (void)tun;
    (void)impl;
    return JNET_ERR_UNSUPPORTED;
}

static const jnet_tun_ops stub_ops = {
    stub_open, NULL, NULL, NULL, NULL
};

const jnet_tun_ops *jnet_tun_platform_ops(void)
{
    return &stub_ops;
}

#endif /* !__linux__ */
