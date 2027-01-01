#include "doh_proxy.h"
#include <ws2tcpip.h>
#include <mswsock.h>
#include <winhttp.h>
#include <stdlib.h>
#include <string.h>

#define DNS_PORT 53
#define MAX_QUERY_BYTES 4096
#define MAX_UDP_RESPONSE 4096
#define MAX_TCP_RESPONSE 16384
#define MAX_INFLIGHT 64
#define UPSTREAM_COUNT 4

static const wchar_t *const upstreams[UPSTREAM_COUNT] = {
    L"1.1.1.1",
    L"1.0.0.1",
    L"2606:4700:4700::1111",
    L"2606:4700:4700::1001"
};

static struct {
    BOOL running;
    BOOL has_ipv6;
    BOOL wsa_started;
    volatile LONG stopping;
    volatile LONG inflight;
    volatile LONG preferred;
    SOCKET udp4, tcp4, udp6, tcp6;
    HINTERNET session;
    HINTERNET connect[UPSTREAM_COUNT];
    HANDLE listener;
    TP_CALLBACK_ENVIRON env;
    PTP_CLEANUP_GROUP cleanup;
    BOOL env_ready;
} proxy = {
    .udp4 = INVALID_SOCKET,
    .tcp4 = INVALID_SOCKET,
    .udp6 = INVALID_SOCKET,
    .tcp6 = INVALID_SOCKET
};

typedef struct {
    BOOL is_tcp;
    SOCKET socket;
    struct sockaddr_storage peer;
    int peer_len;
    DWORD query_len;
    BYTE query[MAX_QUERY_BYTES];
} QueryWork;

static DWORD forward_one(HINTERNET conn, const BYTE *query, DWORD query_len,
    BYTE *response, DWORD capacity, DWORD *response_len)
{
    if (!conn) return ERROR_NOT_READY;
    HINTERNET req = WinHttpOpenRequest(conn, L"POST", L"/dns-query", NULL,
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE | WINHTTP_FLAG_REFRESH);
    if (!req) return GetLastError();

    DWORD disable = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES |
        WINHTTP_DISABLE_AUTHENTICATION;
    WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &disable, sizeof disable);

    static const wchar_t headers[] =
        L"Content-Type: application/dns-message\r\n"
        L"Accept: application/dns-message\r\n";
    DWORD error = ERROR_SUCCESS;
    if (!WinHttpSendRequest(req, headers, (DWORD)-1L, (LPVOID)query, query_len, query_len, 0) ||
        !WinHttpReceiveResponse(req, NULL)) {
        error = GetLastError();
        goto done;
    }

    DWORD status = 0, status_size = sizeof status;
    if (!WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size, WINHTTP_NO_HEADER_INDEX) ||
        status != 200) {
        error = ERROR_BAD_NET_RESP;
        goto done;
    }

    DWORD total = 0;
    for (;;) {
        if (InterlockedCompareExchange(&proxy.stopping, 0, 0)) {
            error = ERROR_OPERATION_ABORTED;
            goto done;
        }
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(req, &avail)) {
            error = GetLastError();
            goto done;
        }
        if (!avail) break;
        if (avail > capacity - total) {
            error = ERROR_INSUFFICIENT_BUFFER;
            goto done;
        }
        DWORD got = 0;
        if (!WinHttpReadData(req, response + total, avail, &got)) {
            error = GetLastError();
            goto done;
        }
        if (!got) break;
        total += got;
    }

    if (total < 12 || response[0] != query[0] || response[1] != query[1]) {
        error = ERROR_INVALID_DATA;
        goto done;
    }
    *response_len = total;

done:
    WinHttpCloseHandle(req);
    return error;
}

static DWORD doh_forward(const BYTE *query, DWORD query_len,
    BYTE *response, DWORD capacity, DWORD *response_len)
{
    if (query_len < 12 || query_len > MAX_QUERY_BYTES) return ERROR_INVALID_DATA;
    LONG start = InterlockedCompareExchange(&proxy.preferred, 0, 0);
    if (start < 0 || start >= UPSTREAM_COUNT) start = 0;

    DWORD last_error = ERROR_NOT_READY;
    for (int step = 0; step < UPSTREAM_COUNT; ++step) {
        if (InterlockedCompareExchange(&proxy.stopping, 0, 0))
            return ERROR_OPERATION_ABORTED;
        int idx = (int)((start + step) % UPSTREAM_COUNT);
        last_error = forward_one(proxy.connect[idx], query, query_len,
            response, capacity, response_len);
        if (!last_error) {
            if (idx != start) InterlockedExchange(&proxy.preferred, idx);
            return ERROR_SUCCESS;
        }
    }
    return last_error;
}

static DWORD make_servfail(const BYTE *query, DWORD query_len, BYTE out[512])
{
    if (query_len < 12) return 0;
    BOOL keep_question = query_len <= 512 &&
        query[4] == 0 && query[5] == 1 &&
        query[6] == 0 && query[7] == 0 &&
        query[8] == 0 && query[9] == 0 &&
        query[10] == 0 && query[11] == 0;
    DWORD len = keep_question ? query_len : 12;
    memcpy(out, query, len);
    out[2] = (BYTE)((out[2] | 0x80u) & ~0x02u); /* QR=1, TC=0 */
    out[3] = (BYTE)((out[3] & 0x70u) | 0x82u);  /* RA=1, RCODE=SERVFAIL */
    if (!keep_question) ZeroMemory(out + 4, 8);
    return len;
}

static BOOL recv_exact(SOCKET s, BYTE *buf, DWORD len)
{
    DWORD got = 0;
    while (got < len) {
        int n = recv(s, (char *)(buf + got), (int)(len - got), 0);
        if (n <= 0) return FALSE;
        got += (DWORD)n;
    }
    return TRUE;
}

static BOOL send_exact(SOCKET s, const BYTE *buf, DWORD len)
{
    DWORD sent = 0;
    while (sent < len) {
        int n = send(s, (const char *)(buf + sent), (int)(len - sent), 0);
        if (n <= 0) return FALSE;
        sent += (DWORD)n;
    }
    return TRUE;
}

static void handle_udp(QueryWork *work)
{
    BYTE response[MAX_UDP_RESPONSE];
    DWORD resp_len = 0;
    DWORD error = doh_forward(work->query, work->query_len, response, sizeof response, &resp_len);
    if (error) {
        resp_len = make_servfail(work->query, work->query_len, response);
    } else {
        /* If the client did not send EDNS0 (ARCOUNT == 0) and the answer exceeds
         * 512 bytes, set TC=1 so the client retries over TCP on loopback. */
        BOOL has_additional = work->query[10] || work->query[11];
        if (!has_additional && resp_len > 512) {
            resp_len = 512;
            response[2] |= 0x02u;
        }
    }
    if (resp_len >= 12)
        sendto(work->socket, (const char *)response, (int)resp_len, 0,
            (const struct sockaddr *)&work->peer, work->peer_len);
}

static void handle_tcp(SOCKET client)
{
    DWORD timeout = 3000;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof timeout);
    setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout, sizeof timeout);

    BYTE *response = malloc(MAX_TCP_RESPONSE);
    if (!response) {
        closesocket(client);
        return;
    }

    BYTE prefix[2];
    for (int count = 0; count < 8 && recv_exact(client, prefix, 2); ++count) {
        DWORD query_len = ((DWORD)prefix[0] << 8) | prefix[1];
        if (query_len < 12 || query_len > MAX_QUERY_BYTES) break;
        BYTE query[MAX_QUERY_BYTES];
        if (!recv_exact(client, query, query_len)) break;
        DWORD resp_len = 0;
        if (doh_forward(query, query_len, response, MAX_TCP_RESPONSE, &resp_len))
            resp_len = make_servfail(query, query_len, response);
        if (resp_len < 12 || resp_len > 0xffffu) break;
        BYTE out_prefix[2] = {(BYTE)(resp_len >> 8), (BYTE)(resp_len & 0xffu)};
        if (!send_exact(client, out_prefix, 2) || !send_exact(client, response, resp_len))
            break;
    }

    free(response);
    closesocket(client);
}

static VOID CALLBACK worker_callback(PTP_CALLBACK_INSTANCE instance, PVOID context)
{
    (void)instance;
    QueryWork *work = context;
    if (work->is_tcp) handle_tcp(work->socket);
    else handle_udp(work);
    free(work);
    InterlockedDecrement(&proxy.inflight);
}

static void dispatch_work(QueryWork *work)
{
    if (InterlockedIncrement(&proxy.inflight) > MAX_INFLIGHT) {
        InterlockedDecrement(&proxy.inflight);
        if (work->is_tcp) closesocket(work->socket);
        free(work);
        return;
    }
    if (!TrySubmitThreadpoolCallback(worker_callback, work, &proxy.env)) {
        InterlockedDecrement(&proxy.inflight);
        if (work->is_tcp) closesocket(work->socket);
        free(work);
    }
}

static DWORD WINAPI listener_loop(void *unused)
{
    (void)unused;
    while (!InterlockedCompareExchange(&proxy.stopping, 0, 0)) {
        fd_set readable;
        FD_ZERO(&readable);
        if (proxy.udp4 != INVALID_SOCKET) FD_SET(proxy.udp4, &readable);
        if (proxy.tcp4 != INVALID_SOCKET) FD_SET(proxy.tcp4, &readable);
        if (proxy.udp6 != INVALID_SOCKET) FD_SET(proxy.udp6, &readable);
        if (proxy.tcp6 != INVALID_SOCKET) FD_SET(proxy.tcp6, &readable);

        struct timeval tv = {.tv_sec = 0, .tv_usec = 200000};
        int ready = select(0, &readable, NULL, NULL, &tv);
        if (ready <= 0) continue;
        if (InterlockedCompareExchange(&proxy.stopping, 0, 0)) break;

        SOCKET udp_sockets[2] = {proxy.udp4, proxy.udp6};
        for (int i = 0; i < 2; ++i) {
            SOCKET s = udp_sockets[i];
            if (s == INVALID_SOCKET || !FD_ISSET(s, &readable)) continue;
            QueryWork *work = calloc(1, sizeof *work);
            if (!work) continue;
            work->is_tcp = FALSE;
            work->socket = s;
            work->peer_len = sizeof work->peer;
            int n = recvfrom(s, (char *)work->query, sizeof work->query, 0,
                (struct sockaddr *)&work->peer, &work->peer_len);
            if (n < 12) {
                free(work);
                continue;
            }
            work->query_len = (DWORD)n;
            dispatch_work(work);
        }

        SOCKET tcp_sockets[2] = {proxy.tcp4, proxy.tcp6};
        for (int i = 0; i < 2; ++i) {
            SOCKET s = tcp_sockets[i];
            if (s == INVALID_SOCKET || !FD_ISSET(s, &readable)) continue;
            SOCKET client = accept(s, NULL, NULL);
            if (client == INVALID_SOCKET) continue;
            QueryWork *work = calloc(1, sizeof *work);
            if (!work) {
                closesocket(client);
                continue;
            }
            work->is_tcp = TRUE;
            work->socket = client;
            dispatch_work(work);
        }
    }
    return 0;
}

static SOCKET bind_loopback(int family, int type, int protocol, DWORD *error)
{
    SOCKET s = socket(family, type, protocol);
    if (s == INVALID_SOCKET) {
        *error = (DWORD)WSAGetLastError();
        return INVALID_SOCKET;
    }
    BOOL exclusive = TRUE;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&exclusive, sizeof exclusive);
    if (family == AF_INET6) {
        DWORD v6only = 1;
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&v6only, sizeof v6only);
    }
    if (type == SOCK_DGRAM) {
        /* Ignore ICMP Port Unreachable resets from closed local clients. */
        BOOL report_reset = FALSE;
        DWORD ignored = 0;
        WSAIoctl(s, SIO_UDP_CONNRESET, &report_reset, sizeof report_reset,
            NULL, 0, &ignored, NULL, NULL);
    }

    int bound;
    if (family == AF_INET) {
        struct sockaddr_in addr = {0};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(DNS_PORT);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bound = bind(s, (const struct sockaddr *)&addr, sizeof addr);
    } else {
        struct sockaddr_in6 addr = {0};
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons(DNS_PORT);
        addr.sin6_addr = in6addr_loopback;
        bound = bind(s, (const struct sockaddr *)&addr, sizeof addr);
    }
    if (bound != 0) {
        *error = (DWORD)WSAGetLastError();
        closesocket(s);
        return INVALID_SOCKET;
    }
    if (type == SOCK_STREAM && listen(s, SOMAXCONN) != 0) {
        *error = (DWORD)WSAGetLastError();
        closesocket(s);
        return INVALID_SOCKET;
    }
    *error = ERROR_SUCCESS;
    return s;
}

static void close_socket(SOCKET *s)
{
    if (*s != INVALID_SOCKET) {
        closesocket(*s);
        *s = INVALID_SOCKET;
    }
}

static void wake_listener(void)
{
    SOCKET poke = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (poke == INVALID_SOCKET) return;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(DNS_PORT);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    BYTE b = 0;
    sendto(poke, (const char *)&b, 1, 0, (const struct sockaddr *)&addr, sizeof addr);
    closesocket(poke);
}

DWORD doh_proxy_start(BOOL *ipv6_ready)
{
    if (proxy.running) {
        if (ipv6_ready) *ipv6_ready = proxy.has_ipv6;
        return ERROR_SUCCESS;
    }

    WSADATA wsa;
    DWORD error = (DWORD)WSAStartup(MAKEWORD(2, 2), &wsa);
    if (error) return error;
    proxy.wsa_started = TRUE;
    InterlockedExchange(&proxy.stopping, 0);
    InterlockedExchange(&proxy.inflight, 0);
    InterlockedExchange(&proxy.preferred, 0);

    proxy.session = WinHttpOpen(L"Ferry/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!proxy.session) {
        error = GetLastError();
        goto fail;
    }
    WinHttpSetTimeouts(proxy.session, 2000, 3000, 3000, 4000);
    DWORD http2 = WINHTTP_PROTOCOL_FLAG_HTTP2;
    WinHttpSetOption(proxy.session, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, &http2, sizeof http2);
    DWORD tls = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    if (!WinHttpSetOption(proxy.session, WINHTTP_OPTION_SECURE_PROTOCOLS, &tls, sizeof tls)) {
        tls = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        WinHttpSetOption(proxy.session, WINHTTP_OPTION_SECURE_PROTOCOLS, &tls, sizeof tls);
    }
    for (int i = 0; i < UPSTREAM_COUNT; ++i) {
        proxy.connect[i] = WinHttpConnect(proxy.session, upstreams[i],
            INTERNET_DEFAULT_HTTPS_PORT, 0);
        if (!proxy.connect[i] && i < 2) {
            error = GetLastError();
            goto fail;
        }
    }

    proxy.udp4 = bind_loopback(AF_INET, SOCK_DGRAM, IPPROTO_UDP, &error);
    if (proxy.udp4 == INVALID_SOCKET) goto fail;
    proxy.tcp4 = bind_loopback(AF_INET, SOCK_STREAM, IPPROTO_TCP, &error);
    if (proxy.tcp4 == INVALID_SOCKET) goto fail;

    DWORD v6_error = ERROR_SUCCESS;
    proxy.udp6 = bind_loopback(AF_INET6, SOCK_DGRAM, IPPROTO_UDP, &v6_error);
    if (proxy.udp6 != INVALID_SOCKET) {
        proxy.tcp6 = bind_loopback(AF_INET6, SOCK_STREAM, IPPROTO_TCP, &v6_error);
        if (proxy.tcp6 == INVALID_SOCKET) close_socket(&proxy.udp6);
    }
    /* If IPv6 is unavailable on loopback (e.g., disabled host stack), continue
     * with IPv4 loopback. If port 53 is occupied on ::1, surface the error. */
    if (proxy.udp6 == INVALID_SOCKET && v6_error &&
        v6_error != WSAEAFNOSUPPORT && v6_error != WSAEADDRNOTAVAIL &&
        v6_error != WSAEPROTONOSUPPORT) {
        error = v6_error;
        goto fail;
    }
    proxy.has_ipv6 = proxy.udp6 != INVALID_SOCKET && proxy.tcp6 != INVALID_SOCKET;

    InitializeThreadpoolEnvironment(&proxy.env);
    proxy.env_ready = TRUE;
    proxy.cleanup = CreateThreadpoolCleanupGroup();
    if (!proxy.cleanup) {
        error = GetLastError();
        goto fail;
    }
    SetThreadpoolCallbackCleanupGroup(&proxy.env, proxy.cleanup, NULL);

    proxy.listener = CreateThread(NULL, 0, listener_loop, NULL, 0, NULL);
    if (!proxy.listener) {
        error = GetLastError();
        goto fail;
    }
    proxy.running = TRUE;
    if (ipv6_ready) *ipv6_ready = proxy.has_ipv6;
    return ERROR_SUCCESS;

fail:
    doh_proxy_stop();
    return error ? error : ERROR_GEN_FAILURE;
}

void doh_proxy_stop(void)
{
    InterlockedExchange(&proxy.stopping, 1);
    if (proxy.listener) {
        wake_listener();
        WaitForSingleObject(proxy.listener, 5000);
        CloseHandle(proxy.listener);
        proxy.listener = NULL;
    }
    if (proxy.cleanup) {
        CloseThreadpoolCleanupGroupMembers(proxy.cleanup, FALSE, NULL);
        CloseThreadpoolCleanupGroup(proxy.cleanup);
        proxy.cleanup = NULL;
    }
    if (proxy.env_ready) {
        DestroyThreadpoolEnvironment(&proxy.env);
        proxy.env_ready = FALSE;
    }
    close_socket(&proxy.udp4);
    close_socket(&proxy.tcp4);
    close_socket(&proxy.udp6);
    close_socket(&proxy.tcp6);
    for (int i = 0; i < UPSTREAM_COUNT; ++i) {
        if (proxy.connect[i]) {
            WinHttpCloseHandle(proxy.connect[i]);
            proxy.connect[i] = NULL;
        }
    }
    if (proxy.session) {
        WinHttpCloseHandle(proxy.session);
        proxy.session = NULL;
    }
    if (proxy.wsa_started) {
        WSACleanup();
        proxy.wsa_started = FALSE;
    }
    proxy.has_ipv6 = FALSE;
    proxy.running = FALSE;
}

BOOL doh_proxy_running(void)
{
    return proxy.running;
}

BOOL doh_proxy_has_ipv6(void)
{
    return proxy.running && proxy.has_ipv6;
}

DWORD doh_proxy_probe(void)
{
    if (!proxy.running) return ERROR_NOT_READY;
    /* Standard RFC 1035 A query for cloudflare-dns.com. */
    static const BYTE query[] = {
        0x46, 0x52, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        14, 'c','l','o','u','d','f','l','a','r','e','-','d','n','s',
        3, 'c','o','m', 0,
        0x00, 0x01, 0x00, 0x01
    };
    BYTE response[MAX_UDP_RESPONSE];
    DWORD resp_len = 0;
    DWORD error = doh_forward(query, sizeof query, response, sizeof response, &resp_len);
    if (error) return error;
    if ((response[2] & 0x80u) == 0 || (response[3] & 0x0fu) != 0)
        return ERROR_BAD_NET_RESP;
    return ERROR_SUCCESS;
}
