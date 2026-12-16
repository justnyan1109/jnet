#ifndef JNET_TUN_INTERNAL_H
#define JNET_TUN_INTERNAL_H

#include "jnet/tun.h"

#define JNET_TUN_NAME_MAX 32u

typedef struct jnet_tun_ops {
    /* Attach the device. `tun->name` / `tun->mtu` hold the requested values;
     * the backend records the actual ones with jnet_tun_record(). */
    jnet_status (*open)(jnet_tun *tun, void **impl);
    void (*close)(void *impl);
    jnet_status (*read)(void *impl, void *buf, size_t cap, size_t *len);
    jnet_status (*write)(void *impl, const void *buf, size_t len);
    int (*fd)(void *impl);
} jnet_tun_ops;

struct jnet_tun {
    const jnet_tun_ops *ops;
    void *impl;
    uint16_t mtu;
    uint8_t no_configure;
    char name[JNET_TUN_NAME_MAX];
};

/* Provided by the selected platform backend. */
const jnet_tun_ops *jnet_tun_platform_ops(void);

/* Record the interface name/MTU reported by the OS. */
void jnet_tun_record(jnet_tun *tun, const char *name, uint16_t mtu);

#endif /* JNET_TUN_INTERNAL_H */
