#include "jnet_esp_console.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "esp_heap_caps.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "jnet_esp.h"
#include "jnet_esp_config.h"
#include "jnet_esp_grants.h"
#include "jnet_esp_led.h"
#include "jnet_esp_socks.h"

#define CONSOLE_LINE_MAX 160

/* The socket layer only takes numeric IPv4, so validate it here instead of
 * pulling in more lwIP headers for inet_pton(). */
static int is_ipv4(const char *text)
{
    int part = 0;
    int value = 0;
    int digits = 0;
    const char *p = text;

    for (;;) {
        if (*p >= '0' && *p <= '9') {
            value = value * 10 + (*p - '0');
            if (value > 255 || ++digits > 3) {
                return 0;
            }
            ++p;
            continue;
        }
        if (*p == '.' || *p == 0) {
            if (digits == 0) {
                return 0;
            }
            ++part;
            if (*p == 0) {
                break;
            }
            if (part == 4) {
                return 0;
            }
            value = 0;
            digits = 0;
            ++p;
            continue;
        }
        return 0;
    }
    return part == 4;
}

static void prompt(void)
{
    printf("jnet> ");
}

static void print_settings(void)
{
    const jnet_esp_settings *s = jnet_esp_settings_get();
    esp_netif_t *netif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    esp_netif_ip_info_t info;

    printf("ssid:        %s\r\n", s->ssid[0] != 0 ? s->ssid : "(unset)");
    printf("password:    %s\r\n", s->password[0] != 0 ? "(set)" : "(unset)");
    printf("peer:        %s:%u\r\n",
           s->peer_host[0] != 0 ? s->peer_host : "(unset)",
           (unsigned)s->peer_port);
    if (netif != NULL && esp_netif_get_ip_info(netif, &info) == ESP_OK &&
        info.ip.addr != 0) {
        printf("ip:          " IPSTR "\r\n", IP2STR(&info.ip));
    } else {
        printf("ip:          (none)\r\n");
    }
    printf("ntp:         %s\r\n", s->ntp_server);
    printf("socks:       %u%s%s\r\n", (unsigned)s->socks_port,
           s->socks_port == 0 ? " (disabled)"
                              : (jnet_esp_socks_active() ? " (listening)"
                                                         : " (not listening)"),
           s->socks_user[0] != 0 ? " +auth" : "");
    printf("grants:      %u issuer(s)\r\n",
           (unsigned)jnet_esp_grants_count());
    printf("relays:      %u/%u  clients: %u/%u\r\n",
           (unsigned)jnet_esp_socks_relays(), 4u,
           (unsigned)jnet_esp_socks_clients(), 4u);
    printf("brightness:  %u%%\r\n", (unsigned)s->led_brightness);
    {
        time_t now = time(NULL);

        printf("epoch:       %lld (%s)\r\n", (long long)now,
               now >= 1700000000 ? "synced" : "not synced");
    }
    printf("allow in:    %s\r\n", s->allow_inbound ? "on" : "off");
    printf("allow tcp:   %s\r\n", s->allow_tcp ? "on" : "off");
    printf("free heap:   %u bytes\r\n",
           (unsigned)esp_get_free_heap_size());
    {
        jnet_esp_stats st;

        jnet_esp_attach_stats(&st);
        printf("link:        %s, connects=%lu, loops=%lu, loop_age=%lums\r\n",
               st.attached ? "up" : "down", (unsigned long)st.connects,
               (unsigned long)st.loops, (unsigned long)st.last_loop_age_ms);
        printf("frames:      tx=%lu rx=%lu\r\n", (unsigned long)st.tx_frames,
               (unsigned long)st.rx_frames);
    }
}

static void save_note(const jnet_esp_settings *s)
{
    if (jnet_esp_settings_save(s) != 0) {
        printf("error: could not save settings\r\n");
        return;
    }
    printf("saved\r\n");
}

static void cmd_wifi(char *args)
{
    jnet_esp_settings s = *jnet_esp_settings_get();
    char *password;
    char *ssid = args;

    while (*ssid == ' ') {
        ++ssid;
    }
    password = strchr(ssid, ' ');
    if (password != NULL) {
        *password++ = 0;
        while (*password == ' ') {
            ++password;
        }
    }
    if (*ssid == 0) {
        printf("usage: wifi <ssid> [password]\r\n");
        return;
    }
    snprintf(s.ssid, sizeof(s.ssid), "%s", ssid);
    snprintf(s.password, sizeof(s.password), "%s",
             password != NULL ? password : "");
    save_note(&s);
    printf("reboot to apply the new Wi-Fi settings\r\n");
}

static void cmd_peer(char *args)
{
    jnet_esp_settings s = *jnet_esp_settings_get();
    char *host = args;
    char *port_text;
    char *end;
    long port;

    while (*host == ' ') {
        ++host;
    }
    port_text = strchr(host, ' ');
    if (port_text != NULL) {
        *port_text++ = 0;
        while (*port_text == ' ') {
            ++port_text;
        }
    }
    if (*host == 0 || port_text == NULL || *port_text == 0) {
        printf("usage: peer <ipv4> <port>\r\n");
        return;
    }
    port = strtol(port_text, &end, 10);
    if (*end != 0 || port < 1 || port > 65535) {
        printf("error: port must be 1..65535\r\n");
        return;
    }
    if (!is_ipv4(host)) {
        printf("error: host must be an IPv4 address\r\n");
        return;
    }
    snprintf(s.peer_host, sizeof(s.peer_host), "%s", host);
    s.peer_port = (uint16_t)port;
    save_note(&s);
    printf("reboot to apply the new peer\r\n");
}

static void cmd_brightness(char *args)
{
    jnet_esp_settings s = *jnet_esp_settings_get();
    char *end;
    long value = strtol(args, &end, 10);

    if (end == args || *end != 0 || value < 1 || value > 100) {
        printf("usage: brightness <1-100>\r\n");
        return;
    }
    s.led_brightness = (uint8_t)value;
    if (jnet_esp_settings_save(&s) != 0) {
        printf("error: could not save settings\r\n");
        return;
    }
    jnet_esp_led_set_brightness((int)value);
    printf("brightness = %ld%%\r\n", value);
}

static void cmd_ntp(char *args)
{
    jnet_esp_settings s = *jnet_esp_settings_get();

    if (*args == 0) {
        printf("usage: ntp <server>\r\n");
        return;
    }
    snprintf(s.ntp_server, sizeof(s.ntp_server), "%s", args);
    if (jnet_esp_settings_save(&s) != 0) {
        printf("error: could not save settings\r\n");
        return;
    }
    if (jnet_esp_sntp_start(s.ntp_server) != 0) {
        printf("saved, but SNTP restart failed\r\n");
        return;
    }
    printf("SNTP restarted (%s)\r\n", s.ntp_server);
}

static void cmd_socks(char *args)
{
    jnet_esp_settings s = *jnet_esp_settings_get();
    char *what = args;
    char *pass;
    char *end;
    long port;

    while (*what == ' ') {
        ++what;
    }
    if (strncmp(what, "auth", 4) == 0 && (what[4] == ' ' || what[4] == 0)) {
        char *user = what + 4;

        while (*user == ' ') {
            ++user;
        }
        if (*user == 0) {
            printf("usage: socks auth <user> <password> | socks auth off\r\n");
            return;
        }
        if (strcmp(user, "off") == 0) {
            s.socks_user[0] = 0;
            s.socks_password[0] = 0;
            save_note(&s);
            printf("reboot to apply\r\n");
            return;
        }
        pass = strchr(user, ' ');
        if (pass == NULL) {
            printf("usage: socks auth <user> <password> | socks auth off\r\n");
            return;
        }
        *pass++ = 0;
        while (*pass == ' ') {
            ++pass;
        }
        snprintf(s.socks_user, sizeof(s.socks_user), "%s", user);
        snprintf(s.socks_password, sizeof(s.socks_password), "%s", pass);
        save_note(&s);
        printf("reboot to apply\r\n");
        return;
    }
    port = strtol(what, &end, 10);
    if (end == what || *end != 0 || port < 0 || port > 65535) {
        printf("usage: socks <port> | socks auth <user> <password> | "
               "socks auth off\r\n");
        return;
    }
    s.socks_port = (uint16_t)port;
    save_note(&s);
    printf("reboot to apply the new SOCKS port\r\n");
}

static int parse_on_off(const char *text, int *value)
{
    if (strcmp(text, "on") == 0) {
        *value = 1;
        return 1;
    }
    if (strcmp(text, "off") == 0) {
        *value = 0;
        return 1;
    }
    return 0;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int parse_hex32(const char *text, uint8_t out[32])
{
    size_t i;

    if (strlen(text) != 64u) {
        return -1;
    }
    for (i = 0; i < 32u; ++i) {
        int hi = hex_nibble(text[i * 2u]);
        int lo = hex_nibble(text[i * 2u + 1u]);

        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void print_hex32(const uint8_t pk[32])
{
    size_t i;

    for (i = 0; i < 32u; ++i) {
        printf("%02x", pk[i]);
    }
}

static void cmd_grant(char *args)
{
    uint8_t pk[32];
    char *what = args;
    char *value;
    size_t i;

    while (*what == ' ') {
        ++what;
    }
    if (strcmp(what, "list") == 0) {
        printf("%u allowlisted issuer(s)\r\n",
               (unsigned)jnet_esp_grants_count());
        for (i = 0; i < jnet_esp_grants_count(); ++i) {
            print_hex32(jnet_esp_grants_at(i));
            printf("\r\n");
        }
        return;
    }
    if (strcmp(what, "clear") == 0) {
        printf("%s", jnet_esp_grants_clear() == 0 ? "allowlist cleared\r\n"
                                                  : "clear failed\r\n");
        return;
    }
    value = strchr(what, ' ');
    if (value != NULL) {
        *value++ = 0;
        while (*value == ' ') {
            ++value;
        }
    }
    if (value == NULL || parse_hex32(value, pk) != 0) {
        printf("usage: grant add|del <64 hex chars>, grant list|clear\r\n");
        return;
    }
    if (strcmp(what, "add") == 0) {
        printf("%s", jnet_esp_grants_add(pk) == 0 ? "issuer added\r\n"
                                                  : "add failed (list full?)\r\n");
    } else if (strcmp(what, "del") == 0) {
        printf("%s", jnet_esp_grants_remove(pk) == 0 ? "issuer removed\r\n"
                                                     : "remove failed\r\n");
    } else {
        printf("usage: grant add|del <64 hex chars>, grant list|clear\r\n");
    }
}

static void cmd_allow(char *args)
{
    jnet_esp_settings s = *jnet_esp_settings_get();
    char *what = args;
    char *value_text;
    int value;

    while (*what == ' ') {
        ++what;
    }
    value_text = strchr(what, ' ');
    if (value_text != NULL) {
        *value_text++ = 0;
        while (*value_text == ' ') {
            ++value_text;
        }
    }
    if (value_text == NULL || !parse_on_off(value_text, &value)) {
        printf("usage: allow <inbound|tcp> <on|off>\r\n");
        return;
    }
    if (strcmp(what, "inbound") == 0) {
        s.allow_inbound = (uint8_t)value;
    } else if (strcmp(what, "tcp") == 0) {
        s.allow_tcp = (uint8_t)value;
    } else {
        printf("usage: allow <inbound|tcp> <on|off>\r\n");
        return;
    }
    save_note(&s);
}

static void dispatch(char *line)
{
    char *args = strchr(line, ' ');
    char *end;

    if (args != NULL) {
        *args++ = 0;
        while (*args == ' ') {
            ++args;
        }
    } else {
        args = line + strlen(line);
    }
    end = args + strlen(args);
    while (end > args && (end[-1] == ' ' || end[-1] == '\t')) {
        *--end = 0;
    }

    if (strcmp(line, "help") == 0 || strcmp(line, "?") == 0) {
        printf("commands:\r\n");
        printf("  show                       print current settings\r\n");
        printf("  wifi <ssid> [password]     save Wi-Fi credentials\r\n");
        printf("  peer <ipv4> <port>         save the companion peer\r\n");
        printf("  ntp <server>               set the SNTP server\r\n");
        printf("  socks <port>               SOCKS5 listen port (0 disables)\r\n");
        printf("  socks auth <user> <pass>   require SOCKS5 user/password\r\n");
        printf("  socks auth off             disable SOCKS5 authentication\r\n");
        printf("  grant add|del <hex>        allowlist an Ed25519 issuer\r\n");
        printf("  grant list|clear           show or clear issuers\r\n");
        printf("  brightness <1-100>         set LED brightness now\r\n");
        printf("  allow inbound <on|off>     accept jnet -> LAN streams\r\n");
        printf("  allow tcp <on|off>         let inbound streams dial TCP\r\n");
        printf("  reboot                     restart the board\r\n");
        printf("settings live in NVS: Wi-Fi and peer apply after reboot\r\n");
    } else if (strcmp(line, "show") == 0) {
        print_settings();
    } else if (strcmp(line, "wifi") == 0) {
        cmd_wifi(args);
    } else if (strcmp(line, "peer") == 0) {
        cmd_peer(args);
    } else if (strcmp(line, "ntp") == 0) {
        cmd_ntp(args);
    } else if (strcmp(line, "socks") == 0) {
        cmd_socks(args);
    } else if (strcmp(line, "grant") == 0) {
        cmd_grant(args);
    } else if (strcmp(line, "brightness") == 0) {
        cmd_brightness(args);
    } else if (strcmp(line, "allow") == 0) {
        cmd_allow(args);
    } else if (strcmp(line, "reboot") == 0) {
        printf("rebooting\r\n");
        vTaskDelay(pdMS_TO_TICKS(50));
        esp_restart();
    } else if (*line != 0) {
        printf("unknown command: %s (try 'help')\r\n", line);
    }
}

static void console_task(void *arg)
{
    char line[CONSOLE_LINE_MAX];
    size_t len = 0;
    int ch;

    (void)arg;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("\r\njnet console ready, type 'help'\r\n");
    prompt();
    for (;;) {
        ch = getchar();
        if (ch == EOF) {
            vTaskDelay(pdMS_TO_TICKS(20));
            continue;
        }
        if (ch == '\r' || ch == '\n') {
            printf("\r\n");
            if (len > 0) {
                line[len] = 0;
                dispatch(line);
                len = 0;
            }
            prompt();
            continue;
        }
        if (ch == 0x08 || ch == 0x7f) {
            if (len > 0) {
                --len;
                printf("\b \b");
            }
            continue;
        }
        if (ch >= 0x20 && ch < 0x7f && len + 1 < sizeof(line)) {
            line[len++] = (char)ch;
            putchar(ch);
        }
    }
}

void jnet_esp_console_start(void)
{
    (void)xTaskCreate(console_task, "jnet_console", 4096, NULL, 3, NULL);
}
