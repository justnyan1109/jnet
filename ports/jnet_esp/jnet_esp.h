#ifndef JNET_ESP_PORT_H
#define JNET_ESP_PORT_H

#include <jnet/jnet.h>

int jnet_esp_netif_start(void);
int jnet_esp_wifi_start(void);
int jnet_esp_wifi_connected(void);
int jnet_esp_sntp_start(const char *server);
jnet_status jnet_esp_identity_load(jnet_identity *identity);
typedef struct jnet_esp_stats {
    uint32_t tx_frames;
    uint32_t rx_frames;
    uint32_t connects;
    uint32_t loops;
    uint32_t last_loop_age_ms;
    uint32_t attached;
} jnet_esp_stats;

void jnet_esp_attach_stats(jnet_esp_stats *out);
void jnet_esp_attach_start(void);

#endif /* JNET_ESP_PORT_H */
