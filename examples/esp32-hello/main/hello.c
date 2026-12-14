#include <stdio.h>

#include "esp_chip_info.h"
#include "esp_flash.h"
#include "esp_idf_version.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

void app_main(void)
{
    esp_chip_info_t chip;
    uint32_t flash_size = 0;

    esp_chip_info(&chip);
    (void)esp_flash_get_size(NULL, &flash_size);
    printf("\n");
    printf("jnet ESP32 hello\n");
    printf("idf=%s\n", esp_get_idf_version());
    printf("chip=ESP32-C6 cores=%d rev=%d\n", chip.cores, chip.revision);
    printf("flash=%lu bytes free_heap=%lu\n",
           (unsigned long)flash_size,
           (unsigned long)esp_get_free_heap_size());
    fflush(stdout);
    for (;;) {
        printf("tick free_heap=%lu\n",
               (unsigned long)esp_get_free_heap_size());
        fflush(stdout);
        vTaskDelay(pdMS_TO_TICKS(5000));
    }
}
