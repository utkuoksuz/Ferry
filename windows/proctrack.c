/*
 * Ferry connection ownership tracking for the native GoodbyeDPI engine.
 * FLOW events provide hints. Only a unique, current Windows TCP table row
 * and a live process object can authorize a candidate for modification.
 */
#include "app/engine.h"
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <strsafe.h>
#include <stdlib.h>

#define FLOW_BUCKETS 4096u
#define FLOWS_PER_BUCKET 4
#define PROCESS_SLOTS 128u
#define MAX_TCP_TABLE (16u * 1024u * 1024u)
#define FLOW_QUEUE_MS 1000
#define FLOW_HORIZON_SECONDS 30

const char flow_filter[] =
    "outbound and !loopback and protocol == 6 and (remotePort == 80 or remotePort == 443) "
    "and (event == ESTABLISHED or event == DELETED)";

typedef struct {
    HANDLE handle;
    DWORD pid;
    uint64_t birth;
    wchar_t image[RULE_PATH];
} Process;

struct Tracker {
    const Divert *api;
    HANDLE handle;
    void (*fail)(DWORD);
    SRWLOCK lock;
    uint64_t frequency;
    Flow buckets[FLOW_BUCKETS][FLOWS_PER_BUCKET];
    Process process[PROCESS_SLOTS]; /* NETWORK thread only */
    BYTE *tcp_table;
    DWORD tcp_capacity;
    volatile LONG64 evictions, queries, query_ticks;
    volatile LONG64 reject[CONFIRM_REASONS], repeated, other_pid, other_endpoint;
};

Tracker *tracker_create(const Divert *api, HANDLE handle, void (*fail)(DWORD))
{
    Tracker *t = calloc(1, sizeof *t);
    if (t) {
        t->api = api;
        t->handle = handle;
        t->fail = fail;
        t->frequency = ticks_frequency();
        InitializeSRWLock(&t->lock);
    }
    return t;
}

void tracker_destroy(Tracker *t)
{
    if (!t) return;
    for (size_t i = 0; i < PROCESS_SLOTS; ++i)
        if (t->process[i].handle) CloseHandle(t->process[i].handle);
    free(t->tcp_table);
    free(t);
}

static Flow *bucket_for(Tracker *t, const Tuple *key)
{
    const BYTE *bytes = (const BYTE *)key;
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < sizeof *key; ++i)
        hash = (hash ^ bytes[i]) * 16777619u;
    return t->buckets[hash & (FLOW_BUCKETS - 1)];
}

static void record(Tracker *t, const Flow *event, BOOL deleted)
{
    AcquireSRWLockExclusive(&t->lock);
    Flow *bucket = bucket_for(t, &event->key);
    Flow *oldest = bucket;
    Flow *match = NULL;
    for (size_t i = 0; i < FLOWS_PER_BUCKET; ++i) {
        Flow *f = &bucket[i];
        if (f->stamp && !memcmp(&f->key, &event->key, sizeof(Tuple))) {
            match = f;
            break;
        }
        if (f->stamp < oldest->stamp) oldest = f;
    }
    if (match) {
        if (event->stamp >= match->stamp) {
            if (!deleted) {
                *match = *event;
            } else if (event->endpoint == match->endpoint) {
                /* Keep a tombstone so a delayed ESTABLISHED cannot resurrect it. */
                match->stamp = event->stamp;
                match->pid = 0;
            }
        }
    } else if (!deleted) {
        if (oldest->pid) InterlockedIncrement64(&t->evictions);
        *oldest = *event;
    }
    ReleaseSRWLockExclusive(&t->lock);
}

static Tuple flow_tuple(const Tracker *t, const WINDIVERT_ADDRESS *addr)
{
    Tuple key = {0};
    UINT network_local[4], network_remote[4];
    t->api->host_to_network6(addr->Flow.LocalAddr, network_local);
    t->api->host_to_network6(addr->Flow.RemoteAddr, network_remote);
    key.ipv6 = addr->IPv6;
    if (addr->IPv6) {
        memcpy(key.local, network_local, 16);
        memcpy(key.remote, network_remote, 16);
    } else {
        memcpy(key.local, (BYTE *)network_local + 12, 4);
        memcpy(key.remote, (BYTE *)network_remote + 12, 4);
    }
    key.local_port = htons(addr->Flow.LocalPort);
    key.remote_port = htons(addr->Flow.RemotePort);
    return key;
}

DWORD WINAPI tracker_run(void *opaque)
{
    Tracker *t = opaque;
    WINDIVERT_ADDRESS addr;
    while (t->api->recv(t->handle, NULL, 0, NULL, &addr)) {
        if (addr.Layer != WINDIVERT_LAYER_FLOW || addr.Flow.Protocol != IPPROTO_TCP ||
            (addr.Event != WINDIVERT_EVENT_FLOW_ESTABLISHED &&
             addr.Event != WINDIVERT_EVENT_FLOW_DELETED) ||
            addr.Timestamp <= 0) {
            t->fail(ERROR_INVALID_DATA);
            return 0;
        }
        FILETIME time;
        GetSystemTimePreciseAsFileTime(&time);
        uint64_t now = ticks_now(), stamp = addr.Timestamp;
        if (stamp > now || now - stamp > t->frequency * FLOW_QUEUE_MS / 1000) {
            t->fail(ERROR_TIMEOUT);
            return 0;
        }
        /* Estimate the event's wall time from its monotonic queue age. */
        uint64_t event_time = file_time(time) - (now - stamp) * 10000000 / t->frequency;
        Flow event = {.key = flow_tuple(t, &addr), .endpoint = addr.Flow.EndpointId,
            .stamp = stamp, .pid = addr.Flow.EndpointId ? addr.Flow.ProcessId : 0,
            .observed_filetime = event_time};
        record(t, &event, addr.Event == WINDIVERT_EVENT_FLOW_DELETED);
    }
    t->fail(GetLastError());
    return 0;
}

BOOL tracker_lookup(Tracker *t, const Tuple *key, uint64_t stamp, Flow *out)
{
    BOOL found = FALSE;
    AcquireSRWLockShared(&t->lock);
    const Flow *bucket = bucket_for(t, key);
    for (size_t i = 0; i < FLOWS_PER_BUCKET; ++i) {
        const Flow *f = &bucket[i];
        if (f->pid && f->stamp < stamp && stamp - f->stamp <= t->frequency * FLOW_HORIZON_SECONDS &&
            !memcmp(&f->key, key, sizeof *key)) {
            *out = *f;
            found = TRUE;
            break;
        }
    }
    ReleaseSRWLockShared(&t->lock);
    return found;
}

static const Process *process_at(Tracker *t, const Flow *flow)
{
    Process *p = &t->process[flow->pid % PROCESS_SLOTS];
    if (p->handle && (p->pid != flow->pid || WaitForSingleObject(p->handle, 0) != WAIT_TIMEOUT)) {
        CloseHandle(p->handle);
        p->handle = NULL;
    }
    if (!p->handle) {
        if (flow->pid <= 4) return NULL;
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, flow->pid);
        if (!process) return NULL;
        FILETIME birth, ignored, kernel, user;
        wchar_t path[RULE_PATH];
        DWORD n = RULE_PATH;
        if (!GetProcessTimes(process, &birth, &ignored, &kernel, &user) ||
            !QueryFullProcessImageNameW(process, 0, path, &n) ||
            !normalize_path(path, p->image) ||
            WaitForSingleObject(process, 0) != WAIT_TIMEOUT) {
            CloseHandle(process);
            return NULL;
        }
        p->pid = flow->pid;
        p->birth = file_time(birth);
        p->handle = process;
    }
    return p->birth && p->birth <= flow->observed_filetime ? p : NULL;
}

enum TargetMatch tracker_match(Tracker *t, const Flow *flow, const Settings *s)
{
    const Process *p = process_at(t, flow);
    if (!p) return TARGET_UNRESOLVED;
    for (uint32_t i = 0; i < s->count; ++i)
        if (rule_matches(&s->rules[i], p->image))
            return discord_executable(p->image) ? TARGET_DISCORD : TARGET_ENABLED;
    return TARGET_UNLISTED;
}

static void reject(Tracker *t, enum ConfirmReason reason)
{
    InterlockedIncrement64(&t->reject[reason]);
}

static uint64_t current_connection(Tracker *t, const Flow *flow, enum ConfirmReason *why)
{
    *why = CONFIRM_NO_ROW;
    DWORD size = t->tcp_capacity, result;
    const Tuple *key = &flow->key;
    for (unsigned attempt = 0; ; ++attempt) {
        result = GetExtendedTcpTable(t->tcp_table, &size, FALSE, key->ipv6 ? AF_INET6 : AF_INET,
            TCP_TABLE_OWNER_MODULE_CONNECTIONS, 0);
        if (result != ERROR_INSUFFICIENT_BUFFER || attempt == 2 ||
            size <= t->tcp_capacity || size > MAX_TCP_TABLE)
            break;
        BYTE *allocation = realloc(t->tcp_table, size);
        if (!allocation) return 0;
        t->tcp_table = allocation;
        t->tcp_capacity = size;
    }
    if (result != NO_ERROR || !t->tcp_table) {
        *why = CONFIRM_TABLE;
        return 0;
    }

    uint64_t birth = 0;
    if (key->ipv6) {
        const MIB_TCP6TABLE_OWNER_MODULE *v6 = (const void *)t->tcp_table;
        for (DWORD i = 0; i < v6->dwNumEntries; ++i) {
            const MIB_TCP6ROW_OWNER_MODULE *r = &v6->table[i];
            if ((WORD)r->dwLocalPort != key->local_port || (WORD)r->dwRemotePort != key->remote_port ||
                memcmp(r->ucLocalAddr, key->local, 16) || memcmp(r->ucRemoteAddr, key->remote, 16))
                continue;
            if (birth || r->dwOwningPid != flow->pid || r->dwLocalScopeId || r->dwRemoteScopeId) {
                *why = CONFIRM_OWNER;
                return 0;
            }
            if (r->dwState != MIB_TCP_STATE_ESTAB || r->liCreateTimestamp.QuadPart <= 0) {
                *why = CONFIRM_STATE;
                return 0;
            }
            birth = r->liCreateTimestamp.QuadPart;
        }
    } else {
        const MIB_TCPTABLE_OWNER_MODULE *v4 = (const void *)t->tcp_table;
        for (DWORD i = 0; i < v4->dwNumEntries; ++i) {
            const MIB_TCPROW_OWNER_MODULE *r = &v4->table[i];
            if ((WORD)r->dwLocalPort != key->local_port || (WORD)r->dwRemotePort != key->remote_port ||
                memcmp(&r->dwLocalAddr, key->local, 4) || memcmp(&r->dwRemoteAddr, key->remote, 4))
                continue;
            if (birth || r->dwOwningPid != flow->pid) {
                *why = CONFIRM_OWNER;
                return 0;
            }
            if (r->dwState != MIB_TCP_STATE_ESTAB || r->liCreateTimestamp.QuadPart <= 0) {
                *why = CONFIRM_STATE;
                return 0;
            }
            birth = r->liCreateTimestamp.QuadPart;
        }
    }
    return birth;
}

BOOL tracker_confirm(Tracker *t, const Flow *flow)
{
    const Process *p = process_at(t, flow);
    if (!p) return FALSE;
    uint64_t start = ticks_now();
    enum ConfirmReason why;
    uint64_t birth = current_connection(t, flow, &why);
    InterlockedIncrement64(&t->queries);
    InterlockedAdd64(&t->query_ticks, ticks_now() - start);
    if (!birth) {
        reject(t, why);
        return FALSE;
    }
    /* The TCP row's creation stamp and the FLOW event's estimated wall time
     * come from different clocks and can land in either order around
     * connection establishment. Accept a row created up to the FLOW queue
     * bound after the event. A reused tuple in that window also needs a
     * DELETED and a new ESTABLISHED event, which the final check rejects. */
    uint64_t slack = (uint64_t)FLOW_QUEUE_MS * 10000;
    if (birth < p->birth || birth > flow->observed_filetime + slack) {
        reject(t, CONFIRM_TIME);
        return FALSE;
    }
    if (WaitForSingleObject(p->handle, 0) != WAIT_TIMEOUT) {
        reject(t, CONFIRM_EXITED);
        return FALSE;
    }
    /* The live TCP table above is authoritative: the tuple is established
     * and owned by flow->pid right now. A DELETED tombstone recorded since
     * the lookup still rejects. Field diagnostics showed later ESTABLISHED
     * events for Discord tuples carrying a different endpoint or PID while
     * the table confirmed the owner, so such events are counted, not
     * treated as a new owner. */
    Flow latest;
    if (!tracker_lookup(t, &flow->key, ticks_now(), &latest)) {
        reject(t, CONFIRM_CLOSED);
        return FALSE;
    }
    if (latest.pid != flow->pid) InterlockedIncrement64(&t->other_pid);
    else if (latest.endpoint != flow->endpoint) InterlockedIncrement64(&t->other_endpoint);
    else if (latest.stamp != flow->stamp) InterlockedIncrement64(&t->repeated);
    return TRUE;
}

uint64_t tracker_repeated_events(const Tracker *t, int kind)
{
    if (!t) return 0;
    const volatile LONG64 *p = kind == 0 ? &t->repeated : kind == 1 ? &t->other_endpoint : &t->other_pid;
    return InterlockedCompareExchange64((volatile LONG64 *)p, 0, 0);
}

uint64_t tracker_rejections(const Tracker *t, enum ConfirmReason reason)
{
    return t ? InterlockedCompareExchange64((volatile LONG64 *)&t->reject[reason], 0, 0) : 0;
}

static uint64_t read_counter(const volatile LONG64 *p)
{
    return InterlockedCompareExchange64((volatile LONG64 *)p, 0, 0);
}

uint64_t tracker_evictions(const Tracker *t) { return t ? read_counter(&t->evictions) : 0; }
uint64_t tracker_owner_queries(const Tracker *t) { return t ? read_counter(&t->queries) : 0; }
uint64_t tracker_owner_ticks(const Tracker *t) { return t ? read_counter(&t->query_ticks) : 0; }

BOOL tracker_selftest(void)
{
    Tracker *t = tracker_create(NULL, NULL, NULL);
    if (!t) return FALSE;
    Flow found;
    Flow flow = {.key = {.local = {1}, .remote = {2}, .local_port = 7, .remote_port = 8},
        .endpoint = 10, .stamp = 100, .pid = 9};
    record(t, &flow, FALSE);
    BOOL ok = !tracker_lookup(t, &flow.key, 100, &found) &&
        tracker_lookup(t, &flow.key, 101, &found) && found.pid == 9;
    Flow reused = flow;
    reused.endpoint = 11;
    reused.stamp = 120;
    reused.pid = 19;
    record(t, &reused, FALSE);
    flow.stamp = 130;
    record(t, &flow, TRUE);
    ok = ok && !tracker_lookup(t, &flow.key, 119, &found) &&
        tracker_lookup(t, &flow.key, 131, &found) && found.endpoint == 11;
    reused.stamp = 150;
    record(t, &reused, TRUE);
    reused.stamp = 140;
    record(t, &reused, FALSE);
    ok = ok && !tracker_lookup(t, &flow.key, 151, &found);
    reused.stamp = 160;
    reused.key.ipv6 = 1;
    record(t, &reused, FALSE);
    ok = ok && tracker_lookup(t, &reused.key, 161, &found) &&
        !tracker_lookup(t, &flow.key, 161, &found) &&
        !tracker_lookup(t, &reused.key, 161 + t->frequency * FLOW_HORIZON_SECONDS, &found);
    tracker_destroy(t);
    return ok;
}
