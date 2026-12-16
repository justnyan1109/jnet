#include "jnet/net.h"

#include <errno.h>
#include <string.h>

#include "jnet/profile.h"
#include "jnet/trace.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET jnet_os_socket;
typedef int jnet_socklen_t;
#define JNET_OS_SOCKET(s) ((SOCKET)(s))
#define JNET_CONST_OS_SOCKET(s) ((SOCKET)(s))
#define JNET_CLOSE_SOCKET(s) closesocket((SOCKET)(s))
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int jnet_os_socket;
typedef socklen_t jnet_socklen_t;
#define JNET_OS_SOCKET(s) ((int)(s))
#define JNET_CONST_OS_SOCKET(s) ((int)(s))
#define JNET_CLOSE_SOCKET(s) close((int)(s))
#endif

#ifdef _WIN32
static int g_wsa_initialized;
#endif

jnet_status jnet_net_init(void)
{
    jnet_profile_init();
    jnet_trace_init();
#ifdef _WIN32
    WSADATA data;
    if (g_wsa_initialized) {
        return JNET_OK;
    }
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
        return JNET_ERR_IO;
    }
    g_wsa_initialized = 1;
#endif
    return JNET_OK;
}

void jnet_net_cleanup(void)
{
#ifdef _WIN32
    if (g_wsa_initialized) {
        WSACleanup();
        g_wsa_initialized = 0;
    }
#endif
}

jnet_socket jnet_socket_create_udp(void)
{
    return (jnet_socket)socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
}

jnet_socket jnet_socket_create_tcp(void)
{
    jnet_socket s = (jnet_socket)socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s != JNET_SOCKET_INVALID) {
        int on = 1;
        (void)setsockopt(JNET_OS_SOCKET(s), SOL_SOCKET, SO_KEEPALIVE,
                         (const char *)&on, sizeof(on));
#ifdef TCP_NODELAY
        /* Overlay frames are small control/data units; Nagle would add tens
         * of milliseconds per hop and collapse interactive throughput. */
        (void)setsockopt(JNET_OS_SOCKET(s), IPPROTO_TCP, TCP_NODELAY,
                         (const char *)&on, sizeof(on));
#endif
#ifndef _WIN32
        /* Allow a listener to rebind right after a restart even with
         * accepted connections still in TIME_WAIT. */
        (void)setsockopt(JNET_OS_SOCKET(s), SOL_SOCKET, SO_REUSEADDR,
                         (const char *)&on, sizeof(on));
#endif
#ifdef SO_NOSIGPIPE
        (void)setsockopt(JNET_OS_SOCKET(s), SOL_SOCKET, SO_NOSIGPIPE,
                         (const char *)&on, sizeof(on));
#endif
    }
    return s;
}

static jnet_status bind_ipv4(jnet_socket socket_fd, uint32_t address,
                             uint16_t port, uint16_t *bound_port)
{
    struct sockaddr_in addr;
    jnet_socklen_t len = sizeof(addr);
    jnet_os_socket fd = JNET_OS_SOCKET(socket_fd);

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(address);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        return JNET_ERR_IO;
    }
    if (bound_port != NULL) {
        if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0) {
            return JNET_ERR_IO;
        }
        *bound_port = ntohs(addr.sin_port);
    }
    return JNET_OK;
}

jnet_status jnet_socket_bind_loopback(jnet_socket socket_fd, uint16_t port,
                                      uint16_t *bound_port)
{
    return bind_ipv4(socket_fd, INADDR_LOOPBACK, port, bound_port);
}

jnet_status jnet_socket_bind_any(jnet_socket socket_fd, uint16_t port,
                                 uint16_t *bound_port)
{
    return bind_ipv4(socket_fd, INADDR_ANY, port, bound_port);
}

jnet_status jnet_socket_listen(jnet_socket socket_fd, int backlog)
{
    if (listen(JNET_OS_SOCKET(socket_fd), backlog) != 0) {
        return JNET_ERR_IO;
    }
    return JNET_OK;
}

jnet_status jnet_socket_connect_start(jnet_socket socket_fd, const char *ip,
                                      uint16_t port)
{
    struct sockaddr_in addr;
    int rc;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        return JNET_ERR_INVALID;
    }
    rc = connect(JNET_OS_SOCKET(socket_fd), (struct sockaddr *)&addr,
                 sizeof(addr));
    if (rc == 0) {
        return JNET_OK;
    }
#ifdef _WIN32
    if (WSAGetLastError() == WSAEWOULDBLOCK) {
        return JNET_ERR_AGAIN;
    }
#else
    if (errno == EINPROGRESS || errno == EWOULDBLOCK) {
        return JNET_ERR_AGAIN;
    }
#endif
    return JNET_ERR_IO;
}

jnet_status jnet_socket_connect_finish(jnet_socket socket_fd)
{
    int err = 0;
    jnet_socklen_t len = sizeof(err);
    if (getsockopt(JNET_OS_SOCKET(socket_fd), SOL_SOCKET, SO_ERROR,
                   (char *)&err, &len) != 0) {
        return JNET_ERR_IO;
    }
    if (err == 0) {
        return JNET_OK;
    }
#ifdef _WIN32
    if (err == WSAEINPROGRESS || err == WSAEWOULDBLOCK) {
        return JNET_ERR_AGAIN;
    }
#else
    if (err == EINPROGRESS || err == EWOULDBLOCK) {
        return JNET_ERR_AGAIN;
    }
#endif
    return JNET_ERR_IO;
}

jnet_status jnet_socket_connect(jnet_socket socket_fd, const char *ip,
                                uint16_t port)
{
    struct sockaddr_in addr;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        return JNET_ERR_INVALID;
    }
    if (connect(JNET_OS_SOCKET(socket_fd), (struct sockaddr *)&addr,
                sizeof(addr)) != 0) {
        return JNET_ERR_IO;
    }
    return JNET_OK;
}

jnet_status jnet_socket_set_nonblock(jnet_socket socket_fd, int enabled)
{
#ifdef _WIN32
    u_long mode = enabled ? 1UL : 0UL;
    if (ioctlsocket(JNET_OS_SOCKET(socket_fd), FIONBIO, &mode) != 0) {
        return JNET_ERR_IO;
    }
#else
    int flags = fcntl(JNET_OS_SOCKET(socket_fd), F_GETFL, 0);
    if (flags < 0) {
        return JNET_ERR_IO;
    }
    if (enabled) {
        flags |= O_NONBLOCK;
    } else {
        flags &= ~O_NONBLOCK;
    }
    if (fcntl(JNET_OS_SOCKET(socket_fd), F_SETFL, flags) < 0) {
        return JNET_ERR_IO;
    }
#endif
    return JNET_OK;
}

jnet_status jnet_socket_set_nodelay(jnet_socket socket_fd, int enabled)
{
#ifdef TCP_NODELAY
    int on = enabled ? 1 : 0;

    if (setsockopt(JNET_OS_SOCKET(socket_fd), IPPROTO_TCP, TCP_NODELAY,
                   (const char *)&on, sizeof(on)) != 0) {
        return JNET_ERR_IO;
    }
    return JNET_OK;
#else
    (void)socket_fd;
    (void)enabled;
    return JNET_ERR_UNSUPPORTED;
#endif
}

jnet_status jnet_socket_set_broadcast(jnet_socket socket_fd, int enabled)
{
    int on = enabled ? 1 : 0;

    if (setsockopt(JNET_OS_SOCKET(socket_fd), SOL_SOCKET, SO_BROADCAST,
                   (const char *)&on, sizeof(on)) != 0) {
        return JNET_ERR_IO;
    }
    return JNET_OK;
}

jnet_status jnet_socket_set_reuseaddr(jnet_socket socket_fd, int enabled)
{
    int on = enabled ? 1 : 0;

    if (setsockopt(JNET_OS_SOCKET(socket_fd), SOL_SOCKET, SO_REUSEADDR,
                   (const char *)&on, sizeof(on)) != 0) {
        return JNET_ERR_IO;
    }
    return JNET_OK;
}

jnet_status jnet_socket_sendto(jnet_socket socket_fd, const void *data,
                               size_t len, const char *ip, uint16_t port)
{
    struct sockaddr_in addr;
    int sent;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        return JNET_ERR_INVALID;
    }
    sent = (int)sendto(JNET_OS_SOCKET(socket_fd), (const char *)data, (int)len, 0,
                       (struct sockaddr *)&addr, sizeof(addr));
    if (sent < 0 || (size_t)sent != len) {
        return JNET_ERR_IO;
    }
    return JNET_OK;
}

jnet_status jnet_socket_recvfrom(jnet_socket socket_fd, void *data, size_t cap,
                                 size_t *len)
{
    struct sockaddr_storage addr;
    jnet_socklen_t addr_len = sizeof(addr);
    int received;

    received = (int)recvfrom(JNET_OS_SOCKET(socket_fd), (char *)data, (int)cap, 0,
                             (struct sockaddr *)&addr, &addr_len);
    if (received < 0) {
        return JNET_ERR_AGAIN;
    }
    *len = (size_t)received;
    return JNET_OK;
}

jnet_status jnet_socket_recvfrom_addr(jnet_socket socket_fd, void *data,
                                      size_t cap, size_t *len, char *ip,
                                      size_t ip_cap, uint16_t *port)
{
    struct sockaddr_in addr;
    jnet_socklen_t addr_len = sizeof(addr);
    int received;

    if (data == NULL || len == NULL || ip == NULL || ip_cap < 16u ||
        port == NULL) {
        return JNET_ERR_INVALID;
    }
    memset(&addr, 0, sizeof(addr));
    received = (int)recvfrom(JNET_OS_SOCKET(socket_fd), (char *)data, (int)cap,
                             0, (struct sockaddr *)&addr, &addr_len);
    if (received < 0) {
        return JNET_ERR_AGAIN;
    }
    if (addr.sin_family != AF_INET ||
        inet_ntop(AF_INET, &addr.sin_addr, ip, (socklen_t)ip_cap) == NULL) {
        return JNET_ERR_PROTOCOL;
    }
    *port = ntohs(addr.sin_port);
    *len = (size_t)received;
    return JNET_OK;
}

jnet_status jnet_socket_accept(jnet_socket listener, jnet_socket *accepted)
{
    jnet_os_socket fd = accept(JNET_OS_SOCKET(listener), NULL, NULL);
#ifdef _WIN32
    if (fd == INVALID_SOCKET) {
        return JNET_ERR_AGAIN;
    }
#else
    if (fd < 0) {
        return JNET_ERR_AGAIN;
    }
#endif
    *accepted = (jnet_socket)fd;
#ifdef TCP_NODELAY
    {
        int on = 1;

        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY,
                         (const char *)&on, sizeof(on));
    }
#endif
    return JNET_OK;
}

jnet_status jnet_socket_remote_addr(jnet_socket socket_fd, char *ip,
                                    size_t ip_cap, uint16_t *port)
{
    struct sockaddr_storage addr;
    jnet_socklen_t len = sizeof(addr);

    if (ip == NULL || ip_cap < 2u || port == NULL) {
        return JNET_ERR_INVALID;
    }
    memset(&addr, 0, sizeof(addr));
    if (getpeername(JNET_OS_SOCKET(socket_fd), (struct sockaddr *)&addr,
                    &len) != 0) {
        return JNET_ERR_IO;
    }
    if (addr.ss_family == AF_INET) {
        struct sockaddr_in *in = (struct sockaddr_in *)&addr;

        if (inet_ntop(AF_INET, &in->sin_addr, ip,
                      (socklen_t)ip_cap) == NULL) {
            return JNET_ERR_IO;
        }
        *port = ntohs(in->sin_port);
        return JNET_OK;
    }
    if (addr.ss_family == AF_INET6) {
        struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&addr;

        if (inet_ntop(AF_INET6, &in6->sin6_addr, ip,
                      (socklen_t)ip_cap) == NULL) {
            return JNET_ERR_IO;
        }
        *port = ntohs(in6->sin6_port);
        return JNET_OK;
    }
    return JNET_ERR_UNSUPPORTED;
}

jnet_status jnet_socket_read(jnet_socket socket_fd, void *data, size_t cap,
                             size_t *len)
{
    int received = (int)recv(JNET_OS_SOCKET(socket_fd), (char *)data, (int)cap, 0);
    if (received < 0) {
        return JNET_ERR_AGAIN;
    }
    *len = (size_t)received;
    return JNET_OK;
}

jnet_status jnet_socket_write(jnet_socket socket_fd, const void *data,
                              size_t len, size_t *written)
{
#if defined(MSG_NOSIGNAL)
    /* A peer reset must not raise SIGPIPE in the process. The completion
     * io_uring path already uses MSG_NOSIGNAL; keep the readiness path
     * consistent. */
    int flags = MSG_NOSIGNAL;
#else
    int flags = 0;
#endif
    int sent = (int)send(JNET_OS_SOCKET(socket_fd), (const char *)data,
                         (int)len, flags);
    if (sent < 0) {
        return JNET_ERR_AGAIN;
    }
    *written = (size_t)sent;
    return JNET_OK;
}

void jnet_socket_close(jnet_socket socket_fd)
{
    if (socket_fd != JNET_SOCKET_INVALID) {
        JNET_CLOSE_SOCKET(socket_fd);
    }
}
