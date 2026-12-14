#ifndef JNET_ESP_PORT_H
#define JNET_ESP_PORT_H

#include <jnet/jnet.h>

void jnet_esp_wifi_start(void);
jnet_status jnet_esp_identity_load(jnet_identity *identity);
void jnet_esp_attach_start(void);

#endif /* JNET_ESP_PORT_H */
