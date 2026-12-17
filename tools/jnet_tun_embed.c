/*
 * Embed the TUN tool entry point into the main `jnet` CLI so that
 * `jnet tun` works without a separate sibling jnet-daemon binary.
 */
#define main jnet_tun_main
#include "jnet-tun.c"
