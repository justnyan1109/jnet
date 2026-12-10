#if defined(_WIN32)

/*
 * Wintun backend. The DLL is loaded dynamically so the binary still builds and
 * runs without it until a TUN device is actually opened. Place wintun.dll next
 * to the executable (CMake copies it) or on PATH.
 */

#include <winsock2.h>
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "tun_internal.h"
#include "wintun.h"

typedef struct win_tun {
    HMODULE lib;
    WINTUN_ADAPTER_HANDLE adapter;
    WINTUN_SESSION_HANDLE session;
    WINTUN_END_SESSION_FUNC *EndSession;
    WINTUN_CLOSE_ADAPTER_FUNC *CloseAdapter;
    WINTUN_RECEIVE_PACKET_FUNC *ReceivePacket;
    WINTUN_RELEASE_RECEIVE_PACKET_FUNC *ReleaseReceivePacket;
    WINTUN_ALLOCATE_SEND_PACKET_FUNC *AllocateSendPacket;
    WINTUN_SEND_PACKET_FUNC *SendPacket;
} win_tun;

static jnet_status win_open(jnet_tun *tun, void **impl)
{
    WINTUN_CREATE_ADAPTER_FUNC *create_adapter;
    WINTUN_OPEN_ADAPTER_FUNC *open_adapter;
    WINTUN_START_SESSION_FUNC *start_session;
    WINTUN_SET_LOGGER_FUNC *set_logger;
    wchar_t wname[128];
    win_tun *wt;
    HMODULE lib;

    if (impl == NULL) {
        return JNET_ERR_INVALID;
    }
    lib = LoadLibraryW(L"wintun.dll");
    if (lib == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    create_adapter = (WINTUN_CREATE_ADAPTER_FUNC *)GetProcAddress(
        lib, "WintunCreateAdapter");
    open_adapter = (WINTUN_OPEN_ADAPTER_FUNC *)GetProcAddress(
        lib, "WintunOpenAdapter");
    start_session = (WINTUN_START_SESSION_FUNC *)GetProcAddress(
        lib, "WintunStartSession");
    set_logger = (WINTUN_SET_LOGGER_FUNC *)GetProcAddress(
        lib, "WintunSetLogger");
    if (create_adapter == NULL || open_adapter == NULL ||
        start_session == NULL) {
        FreeLibrary(lib);
        return JNET_ERR_UNSUPPORTED;
    }
    if (set_logger != NULL) {
        set_logger(NULL); /* keep the console quiet */
    }
    if (MultiByteToWideChar(CP_UTF8, 0, tun->name[0] != '\0' ? tun->name
                                                             : "jnet",
                            -1, wname, 128) <= 0) {
        FreeLibrary(lib);
        return JNET_ERR_INVALID;
    }
    wt = (win_tun *)calloc(1, sizeof(*wt));
    if (wt == NULL) {
        FreeLibrary(lib);
        return JNET_ERR_NOMEM;
    }
    wt->lib = lib;
    wt->CloseAdapter = (WINTUN_CLOSE_ADAPTER_FUNC *)GetProcAddress(
        lib, "WintunCloseAdapter");
    wt->EndSession = (WINTUN_END_SESSION_FUNC *)GetProcAddress(
        lib, "WintunEndSession");
    wt->ReceivePacket = (WINTUN_RECEIVE_PACKET_FUNC *)GetProcAddress(
        lib, "WintunReceivePacket");
    wt->ReleaseReceivePacket =
        (WINTUN_RELEASE_RECEIVE_PACKET_FUNC *)GetProcAddress(
            lib, "WintunReleaseReceivePacket");
    wt->AllocateSendPacket =
        (WINTUN_ALLOCATE_SEND_PACKET_FUNC *)GetProcAddress(
            lib, "WintunAllocateSendPacket");
    wt->SendPacket = (WINTUN_SEND_PACKET_FUNC *)GetProcAddress(
        lib, "WintunSendPacket");
    if (wt->CloseAdapter == NULL || wt->EndSession == NULL ||
        wt->ReceivePacket == NULL || wt->ReleaseReceivePacket == NULL ||
        wt->AllocateSendPacket == NULL || wt->SendPacket == NULL) {
        FreeLibrary(lib);
        free(wt);
        return JNET_ERR_UNSUPPORTED;
    }
    wt->adapter = create_adapter(wname, L"jnet", NULL);
    if (wt->adapter == NULL) {
        wt->adapter = open_adapter(wname);
    }
    if (wt->adapter == NULL) {
        FreeLibrary(lib);
        free(wt);
        return JNET_ERR_IO;
    }
    wt->session = start_session(wt->adapter, 0x400000);
    if (wt->session == NULL) {
        wt->CloseAdapter(wt->adapter);
        FreeLibrary(lib);
        free(wt);
        return JNET_ERR_IO;
    }
    {
        char narrow[128];

        if (WideCharToMultiByte(CP_UTF8, 0, wname, -1, narrow,
                                (int)sizeof(narrow), NULL, NULL) > 0) {
            jnet_tun_record(tun, narrow, tun->mtu);
        }
    }
    *impl = wt;
    return JNET_OK;
}

static void win_close(void *impl)
{
    win_tun *wt = (win_tun *)impl;

    if (wt != NULL) {
        if (wt->session != NULL) {
            wt->EndSession(wt->session);
        }
        if (wt->adapter != NULL) {
            wt->CloseAdapter(wt->adapter);
        }
        if (wt->lib != NULL) {
            FreeLibrary(wt->lib);
        }
        free(wt);
    }
}

static jnet_status win_read(void *impl, void *buf, size_t cap, size_t *len)
{
    win_tun *wt = (win_tun *)impl;
    DWORD size = 0;
    BYTE *packet;

    if (wt == NULL || buf == NULL || cap == 0 || len == NULL) {
        return JNET_ERR_INVALID;
    }
    packet = wt->ReceivePacket(wt->session, &size);
    if (packet == NULL) {
        DWORD err = GetLastError();

        if (err == ERROR_NO_MORE_ITEMS) {
            return JNET_ERR_AGAIN;
        }
        return JNET_ERR_IO;
    }
    if ((size_t)size > cap) {
        wt->ReleaseReceivePacket(wt->session, packet);
        return JNET_ERR_LIMIT;
    }
    memcpy(buf, packet, size);
    wt->ReleaseReceivePacket(wt->session, packet);
    *len = (size_t)size;
    return JNET_OK;
}

static jnet_status win_write(void *impl, const void *buf, size_t len)
{
    win_tun *wt = (win_tun *)impl;
    BYTE *packet;

    if (wt == NULL || (buf == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    if (len > WINTUN_MAX_IP_PACKET_SIZE) {
        return JNET_ERR_LIMIT;
    }
    packet = wt->AllocateSendPacket(wt->session, (DWORD)len);
    if (packet == NULL) {
        DWORD err = GetLastError();

        if (err == ERROR_BUFFER_OVERFLOW) {
            return JNET_ERR_AGAIN;
        }
        return JNET_ERR_IO;
    }
    memcpy(packet, buf, len);
    wt->SendPacket(wt->session, packet);
    return JNET_OK;
}

static int win_fd(void *impl)
{
    (void)impl;
    return -1; /* polled through jnet_tun_read */
}

static const jnet_tun_ops win_ops = {
    win_open, win_close, win_read, win_write, win_fd
};

const jnet_tun_ops *jnet_tun_platform_ops(void)
{
    return &win_ops;
}

#endif /* _WIN32 */
