#ifndef JNET_ESP_SOCKS_H
#define JNET_ESP_SOCKS_H

#include <stdint.h>

#include <jnet/attach.h>
#include <jnet/types.h>

/* SOCKS5 CONNECT relay for LAN -> jnet. Each accepted client is opened as a
 * JATTACH stream to the companion peer and then handed to
 * jnet_attach_socket_adopt(). port 0 disables the listener. */
void jnet_esp_socks_start(uint16_t port);
void jnet_esp_socks_stop(void);
/* Drop clients and relays; call before destroying the jnet_attach object. */
void jnet_esp_socks_link_down(void);
void jnet_esp_socks_tick(jnet_attach *attach, jnet_time_ms now_ms);
int jnet_esp_socks_active(void);
size_t jnet_esp_socks_relays(void);
size_t jnet_esp_socks_clients(void);

#endif /* JNET_ESP_SOCKS_H */
