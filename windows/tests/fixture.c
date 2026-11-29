/* Tiny TCP fixture for an isolated, two-host Windows test network. */
#include "../app/ferry.h"
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char request[] = "GET /ferry-test HTTP/1.1\r\nHost: ferry.test\r\nConnection: close\r\n\r\n";
static const char response[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";

static unsigned read_headers(SOCKET socket, char *buffer, unsigned capacity)
{
    unsigned used = 0;
    DWORD timeout = 3000;
    if (setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof timeout) == SOCKET_ERROR)
        return 0;
    while (used < capacity - 1) {
        int n = recv(socket, buffer + used, capacity - 1 - used, 0);
        if (n <= 0) return 0;
        used += n;
        buffer[used] = 0;
        if (strstr(buffer, "\r\n\r\n")) return used;
    }
    return 0;
}

static int server(const struct addrinfoW *address)
{
    SOCKET s = socket(address->ai_family, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET || bind(s, address->ai_addr, (int)address->ai_addrlen) ||
        listen(s, SOMAXCONN))
        return EXIT_FAILURE;
    puts("Fixture listening on TCP port 80.");
    for (;;) {
        SOCKET accepted = accept(s, NULL, NULL);
        if (accepted == INVALID_SOCKET) break;
        char buffer[512];
        if (read_headers(accepted, buffer, sizeof buffer) &&
            !memcmp(buffer, request, sizeof request - 1))
            send(accepted, response, sizeof response - 1, 0);
        closesocket(accepted);
    }
    closesocket(s);
    return EXIT_FAILURE;
}

static int client(const struct addrinfoW *address, unsigned repetitions)
{
    uint64_t start = ticks_now();
    for (unsigned i = 0; i < repetitions; ++i) {
        SOCKET s = socket(address->ai_family, SOCK_STREAM, IPPROTO_TCP);
        char buffer[512];
        if (s == INVALID_SOCKET || connect(s, address->ai_addr, (int)address->ai_addrlen) ||
            send(s, request, sizeof request - 1, 0) != sizeof request - 1 ||
            !read_headers(s, buffer, sizeof buffer) || strncmp(buffer, "HTTP/1.1 200 OK", 15))
            return EXIT_FAILURE;
        closesocket(s);
    }
    printf("{\"requests\":%u,\"meanMs\":%.3f}\n", repetitions,
        1000.0 * (ticks_now() - start) / ticks_frequency() / repetitions);
    return EXIT_SUCCESS;
}

int wmain(int argc, wchar_t **argv)
{
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (argc < 3 || argc > 4) {
        fputs("fixture server <address> | fixture client <address> [repetitions]\n", stderr);
        return EXIT_FAILURE;
    }
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data)) return EXIT_FAILURE;
    struct addrinfoW hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM,
        .ai_protocol = IPPROTO_TCP, .ai_flags = AI_NUMERICHOST};
    struct addrinfoW *address = NULL;
    int result = EXIT_FAILURE;
    if (!GetAddrInfoW(argv[2], L"80", &hints, &address)) {
        if (equal_text(argv[1], L"server") && argc == 3) result = server(address);
        if (equal_text(argv[1], L"client")) {
            unsigned repetitions = argc == 4 ? wcstoul(argv[3], NULL, 10) : 1;
            if (repetitions >= 1 && repetitions <= 10000) result = client(address, repetitions);
        }
        FreeAddrInfoW(address);
    }
    WSACleanup();
    return result;
}
