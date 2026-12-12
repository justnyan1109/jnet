/*
 * jnetctl: small client for the local jnet HTTP/Unix API.
 */

#include <jnet/jnet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#define CTL_RESP_MAX (128u * 1024u)

static void usage(const char *prog)
{
    fprintf(stderr,
        "usage: %s [--http HOST:PORT] [--unix PATH] [--token TOKEN] COMMAND\n"
        "\n"
        "commands:\n"
        "  health | status | identity | peers | sessions | streams\n"
        "  map | routes | policy | candidates | transport\n"
        "  settings | metrics\n"
        "  add-peer HOST:PORT\n"
        "  close-session NODE_ID\n"
        "  block NODE_ID | unblock NODE_ID\n"
        "\n"
        "default: --http 127.0.0.1:7600; token also from JNET_API_TOKEN\n",
        prog);
}

static int parse_id(const char *text, jnet_node_id *id)
{
    size_t i;

    if (text == NULL || strlen(text) != 64u) {
        return 0;
    }
    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        int hi;
        int lo;
        int a = text[i * 2u];
        int b = text[i * 2u + 1u];

        hi = a >= '0' && a <= '9' ? a - '0'
             : a >= 'a' && a <= 'f' ? a - 'a' + 10
             : a >= 'A' && a <= 'F' ? a - 'A' + 10
                                    : -1;
        lo = b >= '0' && b <= '9' ? b - '0'
             : b >= 'a' && b <= 'f' ? b - 'a' + 10
             : b >= 'A' && b <= 'F' ? b - 'A' + 10
                                    : -1;
        if (hi < 0 || lo < 0) {
            return 0;
        }
        id->bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static jnet_socket ctl_connect_http(const char *host, uint16_t port)
{
    jnet_socket fd = jnet_socket_create_tcp();

    if (fd == JNET_SOCKET_INVALID) {
        return JNET_SOCKET_INVALID;
    }
    if (jnet_socket_connect(fd, host, port) != JNET_OK) {
        jnet_socket_close(fd);
        return JNET_SOCKET_INVALID;
    }
    return fd;
}

#ifndef _WIN32
static int ctl_connect_unix(const char *path)
{
    int fd;
    struct sockaddr_un addr;

    if (strlen(path) >= sizeof(addr.sun_path)) {
        return -1;
    }
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}
#endif

static int ctl_send(jnet_socket fd, const char *data, size_t len)
{
    while (len != 0) {
        size_t written = 0;

        if (jnet_socket_write(fd, data, len, &written) != JNET_OK ||
            written == 0) {
            return 0;
        }
        data += written;
        len -= written;
    }
    return 1;
}

static int ctl_http(const char *method, const char *path, const char *body,
                    const char *host, uint16_t port, const char *unix_path,
                    const char *token)
{
    jnet_socket fd;
    char request[8192];
    char *response;
    size_t used = 0;
    size_t got;
    int status_code = 0;

    if (unix_path == NULL) {
        fd = ctl_connect_http(host, port);
    } else {
#ifndef _WIN32
        fd = (jnet_socket)ctl_connect_unix(unix_path);
#else
        fprintf(stderr, "unix sockets are not supported on Windows\n");
        return 2;
#endif
    }
    if (fd == JNET_SOCKET_INVALID || fd < 0) {
        fprintf(stderr, "connect failed\n");
        return 1;
    }

    {
        int n = snprintf(request, sizeof(request),
                         "%s %s HTTP/1.1\r\n"
                         "Host: localhost\r\n"
                         "Connection: close\r\n"
                         "Content-Type: application/json\r\n"
                         "%s%s%s"
                         "Content-Length: %zu\r\n"
                         "\r\n"
                         "%s",
                         method, path,
                         token != NULL && token[0] != '\0'
                             ? "Authorization: Bearer " : "",
                         token != NULL && token[0] != '\0' ? token : "",
                         token != NULL && token[0] != '\0' ? "\r\n" : "",
                         body != NULL ? strlen(body) : 0,
                         body != NULL ? body : "");
        if (n < 0 || (size_t)n >= sizeof(request)) {
            fprintf(stderr, "request too large\n");
            jnet_socket_close(fd);
            return 1;
        }
        if (!ctl_send(fd, request, (size_t)n)) {
            fprintf(stderr, "send failed\n");
            jnet_socket_close(fd);
            return 1;
        }
    }

    response = (char *)malloc(CTL_RESP_MAX + 1u);
    if (response == NULL) {
        fprintf(stderr, "out of memory\n");
        jnet_socket_close(fd);
        return 1;
    }
    while (used < CTL_RESP_MAX) {
        if (jnet_socket_read(fd, response + used, CTL_RESP_MAX - used,
                             &got) != JNET_OK ||
            got == 0) {
            break;
        }
        used += got;
    }
    jnet_socket_close(fd);
    response[used] = '\0';

    if (used >= 12u && strncmp(response, "HTTP/1.", 7) == 0) {
        status_code = atoi(response + 9);
    }
    {
        char *body_start = strstr(response, "\r\n\r\n");

        if (body_start != NULL) {
            fputs(body_start + 4, stdout);
            if (body_start[4] != '\0' && body_start[strlen(body_start + 4) - 1] != '\n') {
                fputc('\n', stdout);
            }
        } else {
            fputs(response, stderr);
        }
    }
    free(response);
    return status_code == 200 ? 0 : 1;
}

int main(int argc, char **argv)
{
    const char *http = "127.0.0.1:7600";
    const char *unix_path = NULL;
    const char *token = getenv("JNET_API_TOKEN");
    char host[256] = "127.0.0.1";
    uint16_t port = 7600;
    const char *command = NULL;
    const char *arg = NULL;
    const char *method = "GET";
    const char *path = NULL;
    char body[1024] = "";
    int i;
    jnet_status init;

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--http") == 0 && i + 1 < argc) {
            http = argv[++i];
        } else if (strcmp(argv[i], "--unix") == 0 && i + 1 < argc) {
            unix_path = argv[++i];
        } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            token = argv[++i];
        } else if (argv[i][0] == '-') {
            usage(argv[0]);
            return 2;
        } else if (command == NULL) {
            command = argv[i];
        } else if (arg == NULL) {
            arg = argv[i];
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (command == NULL) {
        usage(argv[0]);
        return 2;
    }
    if (unix_path == NULL &&
        !jnet_json_parse_endpoint(http, host, sizeof(host), &port)) {
        fprintf(stderr, "bad --http endpoint\n");
        return 2;
    }

    if (strcmp(command, "health") == 0) {
        path = "/v1/health";
    } else if (strcmp(command, "status") == 0) {
        path = "/v1/status";
    } else if (strcmp(command, "identity") == 0) {
        path = "/v1/identity";
    } else if (strcmp(command, "peers") == 0) {
        path = "/v1/peers";
    } else if (strcmp(command, "sessions") == 0) {
        path = "/v1/sessions";
    } else if (strcmp(command, "streams") == 0) {
        path = "/v1/streams";
    } else if (strcmp(command, "map") == 0) {
        path = "/v1/map";
    } else if (strcmp(command, "routes") == 0) {
        path = "/v1/routes";
    } else if (strcmp(command, "policy") == 0) {
        path = "/v1/policy";
    } else if (strcmp(command, "settings") == 0) {
        path = "/v1/config";
    } else if (strcmp(command, "candidates") == 0) {
        path = "/v1/candidates";
    } else if (strcmp(command, "transport") == 0) {
        path = "/v1/transport";
    } else if (strcmp(command, "block") == 0 ||
               strcmp(command, "unblock") == 0) {
        jnet_node_id id;
        char idtext[65];

        if (arg == NULL || !parse_id(arg, &id)) {
            fprintf(stderr, "%s wants 64-hex NODE_ID\n", command);
            return 2;
        }
        memcpy(idtext, arg, 64u);
        idtext[64] = '\0';
        method = "POST";
        path = strcmp(command, "block") == 0 ? "/v1/block" : "/v1/unblock";
        snprintf(body, sizeof(body), "{\"peer\":\"%s\"}", idtext);
    } else if (strcmp(command, "metrics") == 0) {
        path = "/metrics";
    } else if (strcmp(command, "add-peer") == 0) {
        char peer_host[256];
        uint16_t peer_port = 0;

        if (arg == NULL ||
            !jnet_json_parse_endpoint(arg, peer_host, sizeof(peer_host),
                                      &peer_port)) {
            fprintf(stderr, "add-peer wants HOST:PORT\n");
            return 2;
        }
        method = "POST";
        path = "/v1/peers";
        snprintf(body, sizeof(body),
                 "{\"host\":\"%s\",\"port\":%u}", peer_host,
                 (unsigned)peer_port);
    } else if (strcmp(command, "close-session") == 0) {
        jnet_node_id id;
        char idtext[65];

        if (arg == NULL || !parse_id(arg, &id)) {
            fprintf(stderr, "close-session wants 64-hex NODE_ID\n");
            return 2;
        }
        memcpy(idtext, arg, 64u);
        idtext[64] = '\0';
        method = "POST";
        path = "/v1/sessions/close";
        snprintf(body, sizeof(body), "{\"peer\":\"%s\"}", idtext);
    } else {
        usage(argv[0]);
        return 2;
    }

    init = jnet_net_init();
    if (init != JNET_OK) {
        fprintf(stderr, "network init failed\n");
        return 1;
    }
    i = ctl_http(method, path, body[0] != '\0' ? body : NULL, host, port,
                 unix_path, token);
    jnet_net_cleanup();
    return i;
}
