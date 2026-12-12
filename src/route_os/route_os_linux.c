#include <jnet/route_os.h>

#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "jnet/address.h"

static int run_ip(char *const argv[])
{
    pid_t pid = fork();
    int status = 0;

    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        execvp("ip", argv);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0) {
        return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void self_text(const uint8_t self_ipv6[16], char *out, size_t cap)
{
    char addr[64];

    out[0] = '\0';
    if (self_ipv6 != NULL &&
        jnet_address_ipv6_format(self_ipv6, addr, sizeof(addr)) == JNET_OK) {
        snprintf(out, cap, "%s/128", addr);
    }
}

jnet_status jnet_route_os_install(const char *ifname,
                                  const uint8_t self_ipv6[16],
                                  const char *prefix)
{
    char ip[] = "ip";
    char link[] = "link";
    char set[] = "set";
    char dev[] = "dev";
    char up[] = "up";
    char v6[] = "-6";
    char addr_cmd[] = "addr";
    char route_cmd[] = "route";
    char replace[] = "replace";
    char ifbuf[128];
    char self[80];
    char prefixbuf[128];
    char *link_args[] = { ip, link, set, dev, ifbuf, up, NULL };
    char *addr_args[] = { ip, v6, addr_cmd, replace, self, dev, ifbuf, NULL };
    char *route_args[] = { ip, v6, route_cmd, replace, prefixbuf, dev,
                           ifbuf, NULL };

    if (ifname == NULL || prefix == NULL) {
        return JNET_ERR_INVALID;
    }
    snprintf(ifbuf, sizeof(ifbuf), "%s", ifname);
    snprintf(prefixbuf, sizeof(prefixbuf), "%s", prefix);
    if (run_ip(link_args) != 0) {
        return JNET_ERR_IO;
    }
    self_text(self_ipv6, self, sizeof(self));
    if (self[0] != '\0' && run_ip(addr_args) != 0) {
        return JNET_ERR_IO;
    }
    if (run_ip(route_args) != 0) {
        return JNET_ERR_IO;
    }
    return JNET_OK;
}

jnet_status jnet_route_os_remove(const char *ifname,
                                 const uint8_t self_ipv6[16],
                                 const char *prefix)
{
    char ip[] = "ip";
    char v6[] = "-6";
    char route_cmd[] = "route";
    char del[] = "del";
    char addr_cmd[] = "addr";
    char dev[] = "dev";
    char ifbuf[128];
    char self[80];
    char prefixbuf[128];
    char *route_args[] = { ip, v6, route_cmd, del, prefixbuf, dev, ifbuf,
                           NULL };
    char *addr_args[] = { ip, v6, addr_cmd, del, self, dev, ifbuf, NULL };

    if (ifname == NULL || prefix == NULL) {
        return JNET_ERR_INVALID;
    }
    snprintf(ifbuf, sizeof(ifbuf), "%s", ifname);
    snprintf(prefixbuf, sizeof(prefixbuf), "%s", prefix);
    if (run_ip(route_args) != 0) {
        return JNET_ERR_IO;
    }
    self_text(self_ipv6, self, sizeof(self));
    if (self[0] != '\0') {
        (void)run_ip(addr_args);
    }
    return JNET_OK;
}
