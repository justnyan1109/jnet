#ifndef JNET_SCENARIO_TUN_H
#define JNET_SCENARIO_TUN_H

#include <stddef.h>
#include <stdint.h>

#include <jnet/node.h>
#include <jnet/reactor.h>
#include <jnet/types.h>

#include "jnet_config.h"

typedef struct scenario_tun scenario_tun;

/* True when the instance config asks for a TUN device (tun table fields,
 * maps, or exit settings). */
int scenario_tun_configured(const jnet_tool_config *cfg);

/* Open the TUN device, optionally install overlay routes, register the fd on
 * the scenario reactor and load map/exit policy. Prints "[label] tun=..." on
 * success; returns NULL and fills err on failure. */
scenario_tun *scenario_tun_start(jnet_reactor *reactor, jnet_node *node,
                                 const jnet_tool_config *cfg,
                                 const jnet_node_id *self,
                                 const uint8_t self_ipv6[16], int have_ipv6,
                                 const char *label, char *err, size_t err_cap);
void scenario_tun_destroy(scenario_tun *tun);

void scenario_tun_on_message(scenario_tun *tun, const jnet_node_id *src,
                             const uint8_t *data, size_t len);
void scenario_tun_on_peer(scenario_tun *tun, const jnet_node_id *peer, int up);
void scenario_tun_refresh_maps(scenario_tun *tun);
void scenario_tun_poll(scenario_tun *tun);

#endif /* JNET_SCENARIO_TUN_H */
