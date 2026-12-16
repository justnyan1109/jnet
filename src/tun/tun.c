#include "jnet/tun.h"

#include <jnet/session.h>

#include <stdlib.h>
#include <string.h>

#include "tun_internal.h"

jnet_status jnet_tun_open(const jnet_tun_config *config, jnet_tun **out)
{
    jnet_tun *tun;
    jnet_status status;

    if (out == NULL) {
        return JNET_ERR_INVALID;
    }
    *out = NULL;
    tun = (jnet_tun *)calloc(1, sizeof(*tun));
    if (tun == NULL) {
        return JNET_ERR_NOMEM;
    }
    tun->ops = jnet_tun_platform_ops();
    if (tun->ops == NULL || tun->ops->open == NULL) {
        free(tun);
        return JNET_ERR_UNSUPPORTED;
    }
    tun->mtu = (config != NULL && config->mtu != 0) ? config->mtu : 1280u;
    if (tun->mtu < 1280u || tun->mtu > JNET_SESSION_MAX_PAYLOAD) {
        free(tun);
        return JNET_ERR_LIMIT;
    }
    tun->no_configure = config != NULL ? (config->no_configure ? 1u : 0u) : 0u;
    if (config != NULL && config->name != NULL) {
        size_t n = strlen(config->name);

        if (n >= sizeof(tun->name)) {
            free(tun);
            return JNET_ERR_LIMIT;
        }
        memcpy(tun->name, config->name, n + 1u);
    }
    status = tun->ops->open(tun, &tun->impl);
    if (status != JNET_OK) {
        free(tun);
        return status;
    }
    *out = tun;
    return JNET_OK;
}

void jnet_tun_destroy(jnet_tun *tun)
{
    if (tun == NULL) {
        return;
    }
    if (tun->ops != NULL && tun->ops->close != NULL) {
        tun->ops->close(tun->impl);
    }
    free(tun);
}

jnet_status jnet_tun_read(jnet_tun *tun, void *buf, size_t cap, size_t *len)
{
    if (tun == NULL || tun->ops == NULL || tun->ops->read == NULL) {
        return JNET_ERR_INVALID;
    }
    return tun->ops->read(tun->impl, buf, cap, len);
}

jnet_status jnet_tun_write(jnet_tun *tun, const void *buf, size_t len)
{
    if (tun == NULL || tun->ops == NULL || tun->ops->write == NULL) {
        return JNET_ERR_INVALID;
    }
    return tun->ops->write(tun->impl, buf, len);
}

jnet_status jnet_tun_name(const jnet_tun *tun, char *out, size_t cap)
{
    size_t n;

    if (tun == NULL || out == NULL || cap == 0) {
        return JNET_ERR_INVALID;
    }
    n = strlen(tun->name);
    if (n + 1u > cap) {
        return JNET_ERR_LIMIT;
    }
    memcpy(out, tun->name, n + 1u);
    return JNET_OK;
}

uint16_t jnet_tun_mtu(const jnet_tun *tun)
{
    return tun != NULL ? tun->mtu : 0;
}

int jnet_tun_fd(const jnet_tun *tun)
{
    if (tun == NULL || tun->ops == NULL || tun->ops->fd == NULL) {
        return -1;
    }
    return tun->ops->fd(tun->impl);
}

void jnet_tun_record(jnet_tun *tun, const char *name, uint16_t mtu)
{
    if (tun == NULL) {
        return;
    }
    if (name != NULL) {
        size_t n = strlen(name);

        if (n >= sizeof(tun->name)) {
            n = sizeof(tun->name) - 1u;
        }
        memcpy(tun->name, name, n);
        tun->name[n] = '\0';
    }
    if (mtu != 0) {
        tun->mtu = mtu;
    }
}
