#ifndef JNET_TOOLS_TUN_PLANE_H
#define JNET_TOOLS_TUN_PLANE_H

#include <stddef.h>
#include <stdint.h>

#include <jnet/jnet.h>
#include <jnet/tun.h>

#ifdef __cplusplus
extern "C" {
#endif

#define JNET_TUN_PLANE_MAX_MAPS 64u
#define JNET_TUN_PLANE_MAX_EXIT_RULES 64u
#define JNET_TUN_PLANE_MAX_PEERS 16u

typedef struct jnet_tun_plane_map {
    uint8_t family; /* 4 or 6 */
    uint8_t addr[16];
    jnet_node_id id;
} jnet_tun_plane_map;

typedef struct jnet_tun_plane_cfg {
    jnet_reactor *reactor;
    jnet_node *node;
    jnet_tun *tun;
    int trace;
    int verbose;

    int have_exit;
    jnet_node_id exit_id;
    int have_exit_secret;
    char exit_secret[256];
    jnet_node_id exit_allow[JNET_TUN_PLANE_MAX_EXIT_RULES];
    size_t exit_allow_count;
    jnet_node_id exit_deny[JNET_TUN_PLANE_MAX_EXIT_RULES];
    size_t exit_deny_count;

    jnet_tun_plane_map maps[JNET_TUN_PLANE_MAX_MAPS];
    size_t map_count;
} jnet_tun_plane_cfg;

typedef struct jnet_tun_plane_stats {
    uint64_t rx;
    uint64_t tx;
    uint64_t drop_unmapped;
    uint64_t drop_full;
    uint64_t drop_oversize;
    uint64_t drop_exit_acl;
} jnet_tun_plane_stats;

typedef struct jnet_tun_plane jnet_tun_plane;

void jnet_tun_plane_cfg_init(jnet_tun_plane_cfg *cfg);
int jnet_tun_plane_cfg_set_exit(jnet_tun_plane_cfg *cfg, const char *text);
int jnet_tun_plane_cfg_set_exit_secret(jnet_tun_plane_cfg *cfg,
                                        const char *secret);
int jnet_tun_plane_cfg_add_exit_rule(jnet_tun_plane_cfg *cfg,
                                      const char *text, int deny);
int jnet_tun_plane_cfg_add_map(jnet_tun_plane_cfg *cfg, const char *spec,
                                int family);

jnet_tun_plane *jnet_tun_plane_create(const jnet_tun_plane_cfg *cfg,
                                      const jnet_node_id *self,
                                      const uint8_t self_ipv6[16],
                                      int have_ipv6,
                                      char *err, size_t err_cap);
void jnet_tun_plane_destroy(jnet_tun_plane *plane);
void jnet_tun_plane_poll(jnet_tun_plane *plane);
void jnet_tun_plane_on_message(jnet_tun_plane *plane,
                               const jnet_node_id *src,
                               const uint8_t *data, size_t len);
void jnet_tun_plane_on_peer(jnet_tun_plane *plane,
                            const jnet_node_id *peer, int up);
void jnet_tun_plane_refresh_maps(jnet_tun_plane *plane);
jnet_tun_plane_stats jnet_tun_plane_get_stats(const jnet_tun_plane *plane);
size_t jnet_tun_plane_map_count(const jnet_tun_plane *plane);

#ifdef __cplusplus
}
#endif

#endif /* JNET_TOOLS_TUN_PLANE_H */
