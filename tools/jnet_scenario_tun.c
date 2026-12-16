/*
 * TUN data plane wrapper for `jnet -c` instances.
 *
 * Device setup, route installation and lifetime stay here; maps, exit
 * auth/ACL, forwarding and backpressure live in the shared jnet_tun_plane.
 */

#include "jnet_scenario_tun.h"

#include <jnet/address.h>
#include <jnet/route_os.h>
#include <jnet/tun.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "jnet_tun_plane.h"

struct scenario_tun {
    jnet_reactor *reactor;
    jnet_node *node;
    jnet_node_id self;
    uint8_t self_ipv6[16];
    int have_ipv6;
    jnet_tun *dev;
    jnet_tun_plane *plane;
    char tun_name[32];
    char label[64];
    char route_prefix[80];
    int install_routes;
    int routes_installed;
};

static void sc_remove_routes(scenario_tun *t)
{
#if !defined(_WIN32)
    if (t->routes_installed && t->tun_name[0] != '\0') {
        (void)jnet_route_os_remove(t->tun_name,
                                   t->have_ipv6 ? t->self_ipv6 : NULL,
                                   t->route_prefix);
        t->routes_installed = 0;
    }
#else
    (void)t;
#endif
}

void scenario_tun_destroy(scenario_tun *t)
{
    if (t == NULL) {
        return;
    }
    jnet_tun_plane_destroy(t->plane);
    sc_remove_routes(t);
    jnet_tun_destroy(t->dev);
    free(t);
}

int scenario_tun_configured(const jnet_tool_config *cfg)
{
    if (cfg == NULL) {
        return 0;
    }
    if (cfg->have_tun_enabled) {
        return cfg->tun_enabled;
    }
    /* Generated configs carry a default tun block with install_routes=false;
     * do not open TUN for those unless the script actually asks for it. */
    return (cfg->have_install_routes && cfg->install_routes) ||
           cfg->have_exit || cfg->have_exit_secret ||
           cfg->exit_allow_count != 0 || cfg->exit_deny_count != 0 ||
           cfg->map_count != 0 || cfg->map4_count != 0;
}

scenario_tun *scenario_tun_start(jnet_reactor *reactor, jnet_node *node,
                                 const jnet_tool_config *cfg,
                                 const jnet_node_id *self,
                                 const uint8_t self_ipv6[16], int have_ipv6,
                                 const char *label, char *err, size_t err_cap)
{
    scenario_tun *t;
    jnet_tun_config tcfg;
    jnet_tun_plane_cfg pcfg;
    const char *tun_name;
    uint16_t mtu;
    size_t i;

    if (cfg == NULL || node == NULL || self == NULL) {
        snprintf(err, err_cap, "bad TUN configuration");
        return NULL;
    }
    t = (scenario_tun *)calloc(1, sizeof(*t));
    if (t == NULL) {
        snprintf(err, err_cap, "out of memory");
        return NULL;
    }
    t->reactor = reactor;
    t->node = node;
    t->self = *self;
    if (self_ipv6 != NULL && have_ipv6) {
        memcpy(t->self_ipv6, self_ipv6, sizeof(t->self_ipv6));
        t->have_ipv6 = 1;
    }
    snprintf(t->label, sizeof(t->label), "%s",
             label != NULL ? label : "inst");
    snprintf(t->route_prefix, sizeof(t->route_prefix), "600::/7");
    if (cfg->have_address_prefix &&
        jnet_route_os_format_prefix(cfg->address_prefix,
                                    cfg->address_prefix_bits, t->route_prefix,
                                    sizeof(t->route_prefix)) != JNET_OK) {
        snprintf(t->route_prefix, sizeof(t->route_prefix), "600::/7");
    }
    jnet_tun_plane_cfg_init(&pcfg);
    pcfg.reactor = reactor;
    pcfg.node = node;
    if (cfg->have_exit && !jnet_tun_plane_cfg_set_exit(&pcfg, cfg->exit_id)) {
        snprintf(err, err_cap, "bad tun.exit");
        goto fail;
    }
    if (cfg->have_exit_secret &&
        !jnet_tun_plane_cfg_set_exit_secret(&pcfg, cfg->exit_secret)) {
        snprintf(err, err_cap, "bad tun.exit_secret");
        goto fail;
    }
    for (i = 0; i < cfg->exit_allow_count; ++i) {
        if (!jnet_tun_plane_cfg_add_exit_rule(&pcfg, cfg->exit_allow[i], 0)) {
            snprintf(err, err_cap, "bad tun.exit_allow");
            goto fail;
        }
    }
    for (i = 0; i < cfg->exit_deny_count; ++i) {
        if (!jnet_tun_plane_cfg_add_exit_rule(&pcfg, cfg->exit_deny[i], 1)) {
            snprintf(err, err_cap, "bad tun.exit_deny");
            goto fail;
        }
    }
    for (i = 0; i < cfg->map_count; ++i) {
        if (!jnet_tun_plane_cfg_add_map(&pcfg, cfg->maps[i], 6)) {
            snprintf(err, err_cap, "bad map entry");
            goto fail;
        }
    }
    for (i = 0; i < cfg->map4_count; ++i) {
        if (!jnet_tun_plane_cfg_add_map(&pcfg, cfg->maps4[i], 4)) {
            snprintf(err, err_cap, "bad map4 entry");
            goto fail;
        }
    }

    tun_name = cfg->have_tun_name ? cfg->tun_name : NULL;
    mtu = cfg->have_mtu ? cfg->mtu : 1280u;
    memset(&tcfg, 0, sizeof(tcfg));
    tcfg.name = tun_name;
    tcfg.mtu = mtu;
    if (jnet_tun_open(&tcfg, &t->dev) != JNET_OK) {
        snprintf(err, err_cap, "tun open failed (needs root/CAP_NET_ADMIN)");
        goto fail;
    }
    if (jnet_tun_name(t->dev, t->tun_name, sizeof(t->tun_name)) != JNET_OK) {
        snprintf(t->tun_name, sizeof(t->tun_name), "%.*s",
                 (int)sizeof(t->tun_name) - 1,
                 tun_name != NULL ? tun_name : "jnet");
    }
    printf("[%s] tun=%s mtu=%u\n", t->label, t->tun_name,
           (unsigned)jnet_tun_mtu(t->dev));
#if !defined(_WIN32)
    if (cfg->install_routes && t->tun_name[0] != '\0') {
        t->install_routes = 1;
        if (jnet_route_os_install(t->tun_name,
                                  t->have_ipv6 ? t->self_ipv6 : NULL,
                                  t->route_prefix) == JNET_OK) {
            t->routes_installed = 1;
            printf("[%s] route=%s dev %s\n", t->label, t->route_prefix,
                   t->tun_name);
        } else {
            fprintf(stderr,
                    "[%s] warning: cannot install route %s on %s "
                    "(needs root/CAP_NET_ADMIN)\n",
                    t->label, t->route_prefix, t->tun_name);
        }
    }
#else
    (void)cfg->install_routes;
#endif
    pcfg.tun = t->dev;
    t->plane = jnet_tun_plane_create(&pcfg, self, self_ipv6, have_ipv6,
                                      err, err_cap);
    if (t->plane == NULL) {
        goto fail;
    }
    jnet_tun_plane_refresh_maps(t->plane);
    fflush(stdout);
    return t;

fail:
    scenario_tun_destroy(t);
    return NULL;
}

void scenario_tun_on_message(scenario_tun *tun, const jnet_node_id *src,
                             const uint8_t *data, size_t len)
{
    if (tun != NULL && tun->plane != NULL) {
        jnet_tun_plane_on_message(tun->plane, src, data, len);
    }
}

void scenario_tun_on_peer(scenario_tun *tun, const jnet_node_id *peer, int up)
{
    if (tun != NULL && tun->plane != NULL) {
        jnet_tun_plane_on_peer(tun->plane, peer, up);
    }
}

void scenario_tun_refresh_maps(scenario_tun *tun)
{
    if (tun != NULL && tun->plane != NULL) {
        jnet_tun_plane_refresh_maps(tun->plane);
    }
}

void scenario_tun_poll(scenario_tun *tun)
{
    if (tun != NULL && tun->plane != NULL) {
        jnet_tun_plane_poll(tun->plane);
    }
}
