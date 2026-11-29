/*
 * Records the TTL of inbound HTTPS/HTTP SYN-ACKs, so Discord's TTL decoy can
 * expire before it reaches the server (GoodbyeDPI's auto-TTL idea). The
 * handle sniffs copies and never delays or modifies traffic. It reads only
 * IP and TCP headers.
 */
#include "engine.h"
#include <string.h>

const char hop_filter[] =
    "inbound and !loopback and !impostor and tcp and tcp.Syn and tcp.Ack "
    "and (tcp.SrcPort == 443 or tcp.SrcPort == 80)";

#define HOP_SLOTS 4096
#define HOP_PROBE 4
#define HOP_LIFETIME_MS 60000

typedef struct {
    Tuple key;
    uint64_t tick;
    BYTE ttl;
} HopEntry;

static struct {
    const Divert *api;
    HANDLE handle, thread;
    void (*fail)(DWORD);
    volatile LONG stopping;
    SRWLOCK lock;
    CONDITION_VARIABLE recorded;
    HopEntry slots[HOP_SLOTS];
} hops = {.handle = INVALID_HANDLE_VALUE, .lock = SRWLOCK_INIT,
          .recorded = CONDITION_VARIABLE_INIT};

static size_t slot_of(const Tuple *key)
{
    const BYTE *p = (const BYTE *)key;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < sizeof *key; ++i) h = (h ^ p[i]) * 16777619u;
    return h & (HOP_SLOTS - 1);
}

void hops_record(const Tuple *key, BYTE ttl)
{
    size_t base = slot_of(key), victim = base;
    uint64_t now = GetTickCount64();
    AcquireSRWLockExclusive(&hops.lock);
    for (size_t i = 0; i < HOP_PROBE; ++i) {
        HopEntry *e = &hops.slots[(base + i) & (HOP_SLOTS - 1)];
        if (!memcmp(&e->key, key, sizeof *key)) { victim = (base + i) & (HOP_SLOTS - 1); break; }
        if (e->tick < hops.slots[victim].tick) victim = (base + i) & (HOP_SLOTS - 1);
    }
    hops.slots[victim] = (HopEntry){.key = *key, .tick = now ? now : 1, .ttl = ttl};
    ReleaseSRWLockExclusive(&hops.lock);
    WakeAllConditionVariable(&hops.recorded);
}

static BYTE find(const Tuple *key, uint64_t now)
{
    size_t base = slot_of(key);
    for (size_t i = 0; i < HOP_PROBE; ++i) {
        const HopEntry *e = &hops.slots[(base + i) & (HOP_SLOTS - 1)];
        if (e->tick && now - e->tick < HOP_LIFETIME_MS && !memcmp(&e->key, key, sizeof *key))
            return e->ttl;
    }
    return 0;
}

/* The sniffed SYN-ACK copy can arrive slightly after the ClientHello is
 * diverted, so wait briefly for it. 0 means unknown. */
BYTE hops_lookup(const Tuple *key, DWORD wait_ms)
{
    uint64_t deadline = GetTickCount64() + wait_ms;
    AcquireSRWLockShared(&hops.lock);
    BYTE ttl = find(key, GetTickCount64());
    while (!ttl && hops.handle != INVALID_HANDLE_VALUE) {
        uint64_t now = GetTickCount64();
        if (now >= deadline ||
            !SleepConditionVariableSRW(&hops.recorded, &hops.lock, (DWORD)(deadline - now),
                CONDITION_VARIABLE_LOCKMODE_SHARED))
            break;
        ttl = find(key, GetTickCount64());
    }
    ReleaseSRWLockShared(&hops.lock);
    return ttl;
}

static DWORD WINAPI hop_loop(void *unused)
{
    (void)unused;
    BYTE packet[1600];
    WINDIVERT_ADDRESS addr;
    UINT size;
    for (;;) {
        if (!hops.api->recv(hops.handle, packet, sizeof packet, &size, &addr)) {
            DWORD error = GetLastError();
            /* An oversized SYN-ACK (TCP Fast Open) is skipped. */
            if (error == ERROR_INSUFFICIENT_BUFFER) continue;
            if (!InterlockedCompareExchange(&hops.stopping, 0, 0)) hops.fail(error);
            return 0;
        }
        PWINDIVERT_IPHDR ip = NULL;
        PWINDIVERT_IPV6HDR ip6 = NULL;
        PWINDIVERT_TCPHDR tcp = NULL;
        if (!hops.api->parse(packet, size, &ip, &ip6, NULL, NULL, NULL, &tcp,
                NULL, NULL, NULL, NULL, NULL) || !tcp)
            continue;
        Tuple key = {.local_port = tcp->DstPort, .remote_port = tcp->SrcPort};
        BYTE ttl;
        if (ip) {
            memcpy(key.local, &ip->DstAddr, 4);
            memcpy(key.remote, &ip->SrcAddr, 4);
            ttl = ip->TTL;
        } else if (ip6) {
            key.ipv6 = 1;
            memcpy(key.local, ip6->DstAddr, 16);
            memcpy(key.remote, ip6->SrcAddr, 16);
            ttl = ip6->HopLimit;
        } else {
            continue;
        }
        hops_record(&key, ttl);
    }
}

BOOL hops_running(void)
{
    return hops.handle != INVALID_HANDLE_VALUE;
}

DWORD hops_start(const Divert *api, void (*fail)(DWORD))
{
    if (hops_running()) return ERROR_SUCCESS;
    hops.api = api;
    hops.fail = fail;
    InterlockedExchange(&hops.stopping, 0);
    AcquireSRWLockExclusive(&hops.lock);
    ZeroMemory(hops.slots, sizeof hops.slots);
    ReleaseSRWLockExclusive(&hops.lock);
    HANDLE h = api->open(hop_filter, WINDIVERT_LAYER_NETWORK, 0,
        WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY | WINDIVERT_FLAG_NO_INSTALL);
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    hops.handle = h;
    hops.thread = CreateThread(NULL, 0, hop_loop, NULL, 0, NULL);
    if (!hops.thread) {
        DWORD error = GetLastError();
        hops_stop();
        return error;
    }
    return ERROR_SUCCESS;
}

void hops_stop(void)
{
    if (!hops_running()) return;
    InterlockedExchange(&hops.stopping, 1);
    if (hops.thread) {
        if (!hops.api->shutdown(hops.handle, WINDIVERT_SHUTDOWN_RECV)) {
            CancelIoEx(hops.handle, NULL);
            CancelSynchronousIo(hops.thread);
        }
        if (WaitForSingleObject(hops.thread, 5000) != WAIT_OBJECT_0) {
            log_event(L"Hop tracker shutdown timeout", ERROR_TIMEOUT);
            ExitProcess(ERROR_TIMEOUT);
        }
        CloseHandle(hops.thread);
        hops.thread = NULL;
    }
    AcquireSRWLockExclusive(&hops.lock);
    hops.api->close(hops.handle);
    hops.handle = INVALID_HANDLE_VALUE;
    ReleaseSRWLockExclusive(&hops.lock);
    WakeAllConditionVariable(&hops.recorded);
}
