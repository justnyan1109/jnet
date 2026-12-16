#if defined(__linux__)

/* struct ifreq is hidden by _POSIX_C_SOURCE alone; TUNSETIFF needs it. */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "tun_internal.h"

typedef struct linux_tun {
    int fd;
} linux_tun;

static void linux_ifname(char dst[IFNAMSIZ], const char *name)
{
    size_t n = name != NULL ? strlen(name) : 0;

    if (n >= IFNAMSIZ) {
        n = IFNAMSIZ - 1u;
    }
    memset(dst, 0, IFNAMSIZ);
    if (n != 0) {
        memcpy(dst, name, n);
    }
}

static jnet_status linux_set_mtu_up(const char *name, uint16_t mtu)
{
    struct ifreq ifr;
    int s = socket(AF_INET, SOCK_DGRAM, 0);

    if (s < 0) {
        return JNET_ERR_IO;
    }
    memset(&ifr, 0, sizeof(ifr));
    linux_ifname(ifr.ifr_name, name);
    ifr.ifr_mtu = (int)mtu;
    if (ioctl(s, SIOCSIFMTU, &ifr) != 0) {
        close(s);
        return JNET_ERR_IO;
    }
    memset(&ifr, 0, sizeof(ifr));
    linux_ifname(ifr.ifr_name, name);
    if (ioctl(s, SIOCGIFFLAGS, &ifr) != 0) {
        close(s);
        return JNET_ERR_IO;
    }
    ifr.ifr_flags = (short)(ifr.ifr_flags | IFF_UP | IFF_RUNNING);
    if (ioctl(s, SIOCSIFFLAGS, &ifr) != 0) {
        close(s);
        return JNET_ERR_IO;
    }
    close(s);
    return JNET_OK;
}

static jnet_status linux_open(jnet_tun *tun, void **impl)
{
    struct ifreq ifr;
    linux_tun *lt;
    const char *req;
    int fd;

    if (impl == NULL) {
        return JNET_ERR_INVALID;
    }
    fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) {
        return JNET_ERR_IO;
    }
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    req = tun->name[0] != '\0' ? tun->name : "jnet%d";
    linux_ifname(ifr.ifr_name, req);
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        close(fd);
        return JNET_ERR_IO;
    }
    if (fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK) < 0) {
        close(fd);
        return JNET_ERR_IO;
    }
    if (!tun->no_configure) {
        jnet_status status = linux_set_mtu_up(ifr.ifr_name, tun->mtu);

        if (status != JNET_OK) {
            close(fd);
            return status;
        }
    }
    lt = (linux_tun *)calloc(1, sizeof(*lt));
    if (lt == NULL) {
        close(fd);
        return JNET_ERR_NOMEM;
    }
    lt->fd = fd;
    *impl = lt;
    jnet_tun_record(tun, ifr.ifr_name, tun->mtu);
    return JNET_OK;
}

static void linux_close(void *impl)
{
    linux_tun *lt = (linux_tun *)impl;

    if (lt != NULL) {
        if (lt->fd >= 0) {
            close(lt->fd);
        }
        free(lt);
    }
}

static jnet_status linux_read(void *impl, void *buf, size_t cap, size_t *len)
{
    linux_tun *lt = (linux_tun *)impl;
    ssize_t n;

    if (lt == NULL || buf == NULL || cap == 0 || len == NULL) {
        return JNET_ERR_INVALID;
    }
    n = read(lt->fd, buf, cap);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return JNET_ERR_AGAIN;
        }
        return JNET_ERR_IO;
    }
    *len = (size_t)n;
    return JNET_OK;
}

static jnet_status linux_write(void *impl, const void *buf, size_t len)
{
    linux_tun *lt = (linux_tun *)impl;
    ssize_t n;

    if (lt == NULL || (buf == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    n = write(lt->fd, buf, len);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return JNET_ERR_AGAIN;
        }
        return JNET_ERR_IO;
    }
    return (size_t)n == len ? JNET_OK : JNET_ERR_IO;
}

static int linux_fd(void *impl)
{
    linux_tun *lt = (linux_tun *)impl;

    return lt != NULL ? lt->fd : -1;
}

static const jnet_tun_ops linux_ops = {
    linux_open, linux_close, linux_read, linux_write, linux_fd
};

const jnet_tun_ops *jnet_tun_platform_ops(void)
{
    return &linux_ops;
}

#endif /* __linux__ */
