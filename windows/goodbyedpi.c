/*
 * Ferry native bypass engine, derived from ValdikSS's GoodbyeDPI.
 * Keeps GoodbyeDPI's normal and reverse native TCP segmentation.
 */
#include "app/engine.h"
#include <string.h>
#include <wchar.h>

#define MAX_PACKET 65575
#define MAX_CANDIDATE 16384

/* WinDivert's NETWORK layer has no process identifier. Select a small
 * transport/payload subset here and require process ownership in user mode. */
const char network_filter[] =
    "outbound and !loopback and !impostor and !fragment and tcp and tcp.Ack "
    "and !tcp.Syn and !tcp.Fin and !tcp.Rst and !tcp.Urg "
    "and tcp.PayloadLength >= 6 and tcp.PayloadLength <= 16384 "
    "and ((ip and ip.DstAddr >= 1.0.0.0 and ip.DstAddr < 224.0.0.0 "
    "and (ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) "
    "and (ip.DstAddr < 100.64.0.0 or ip.DstAddr > 100.127.255.255) "
    "and (ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255) "
    "and (ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255) "
    "and (ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) "
    "and (ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255)) "
    "or (ipv6 and ipv6.DstAddr >= 2000:: and ipv6.DstAddr < 4000::)) "
    "and ((tcp.DstPort == 443 and tcp.Payload[0] == 22 and tcp.Payload[1] == 3 and tcp.Payload[5] == 1) "
    "or (tcp.DstPort == 80 and (tcp.Payload32[0] == 0x47455420 or tcp.Payload32[0] == 0x504f5354 "
    "or tcp.Payload32[0] == 0x48454144 or tcp.Payload32[0] == 0x50555420 "
    "or tcp.Payload32[0] == 0x44454c45 or tcp.Payload32[0] == 0x4f505449 "
    "or tcp.Payload32[0] == 0x434f4e4e or tcp.Payload32[0] == 0x50415443)))";

static struct {
    Divert api;
    HANDLE network, flow, network_thread, flow_thread, fault_event;
    Tracker *tracker;
    volatile LONG error, stopping;
    volatile LONG64 captured, unmodified, split, send_errors;
    volatile LONG64 flow_unavailable, rule_unmatched, owner_unconfirmed, decoys, ttl_decoys;
    volatile LONG64 owner_unresolved;
    Metrics finished;
    Settings rules;
    SRWLOCK rules_lock;
} engine = {.network = INVALID_HANDLE_VALUE, .flow = INVALID_HANDLE_VALUE,
            .rules_lock = SRWLOCK_INIT};

static void fault(DWORD error)
{
    if (InterlockedCompareExchange(&engine.stopping, 0, 0)) return;
    if (InterlockedCompareExchange(&engine.error, error ? error : ERROR_GEN_FAILURE, 0) == 0)
        SetEvent(engine.fault_event);
}

DWORD engine_fault(void)
{
    return (DWORD)InterlockedCompareExchange(&engine.error, 0, 0);
}

static BOOL send_packet(HANDLE destination, const BYTE *data, UINT size, const WINDIVERT_ADDRESS *addr)
{
    UINT sent = 0;
    if (engine.api.send(destination, data, size, &sent, addr) && sent == size)
        return TRUE;
    DWORD error = GetLastError();
    InterlockedIncrement64(&engine.send_errors);
    fault(error ? error : ERROR_WRITE_FAULT);
    return FALSE;
}

BOOL hello_or_http(const BYTE *payload, UINT length, WORD port)
{
    if (length < 6 || length > MAX_CANDIDATE) return FALSE;
    if (port == htons(443)) {
        /* The TLS handshake may span TCP segments. The record header and
         * handshake type are sufficient to classify its initial segment. */
        unsigned record_length = ((unsigned)payload[3] << 8) | payload[4];
        return payload[0] == 22 && payload[1] == 3 && payload[2] <= 4 &&
            record_length >= 4 && record_length <= MAX_CANDIDATE && payload[5] == 1;
    }
    static const char *methods[] = {"GET ", "HEAD ", "POST ", "PUT ", "DELETE ",
        "CONNECT ", "OPTIONS ", "PATCH "};
    if (port != htons(80)) return FALSE;
    for (size_t i = 0; i < ARRAYSIZE(methods); ++i) {
        size_t n = strlen(methods[i]);
        if (length > n && memcmp(payload, methods[i], n) == 0) return TRUE;
    }
    return FALSE;
}

/* Use a TCP header offset from the validated original packet. Configure
 * both replacement segments before sending either. */
BOOL prepare_segments(const Divert *api, const BYTE *src, UINT len,
    UINT data_len, UINT split, const WINDIVERT_ADDRESS *original,
    BYTE *first, BYTE *second, WINDIVERT_ADDRESS *first_addr, WINDIVERT_ADDRESS *second_addr)
{
    if (!split || split >= data_len || len > MAX_PACKET || data_len >= len)
        return FALSE;

    PWINDIVERT_IPHDR ip = NULL;
    PWINDIVERT_IPV6HDR ip6 = NULL;
    PWINDIVERT_TCPHDR tcp = NULL;
    PVOID payload = NULL;
    UINT parsed_len = 0, trailing = 0;
    if (!api->parse(src, len, &ip, &ip6, NULL, NULL, NULL, &tcp, NULL,
        &payload, &parsed_len, NULL, &trailing) || !tcp || !payload || trailing ||
        parsed_len != data_len || (BYTE *)payload != src + len - data_len)
        return FALSE;
    /* TCP options such as MD5/TCP-AO cannot be valid on generated segments.
     * Accept only padding, timestamps, and SACK blocks on established TCP. */
    const BYTE *options = (const BYTE *)(tcp + 1);
    const BYTE *end = (const BYTE *)payload;
    while (options < end) {
        BYTE kind = *options++;
        if (!kind) break;
        if (kind == 1) continue;
        if (options == end) return FALSE;
        unsigned n = *options++;
        if (n < 2 || (size_t)(end - options) < n - 2 ||
            !((kind == 8 && n == 10) || (kind == 5 && n >= 10 && (n - 2) % 8 == 0)))
            return FALSE;
        options += n - 2;
    }

    UINT header = len - data_len;
    UINT first_len = header + split, second_len = len - split;
    memcpy(first, src, first_len);
    memcpy(second, src, header);
    memcpy(second + header, src + first_len, data_len - split);
    size_t tcp_offset = (const BYTE *)tcp - src;
    PWINDIVERT_TCPHDR tcp1 = (void *)(first + tcp_offset);
    PWINDIVERT_TCPHDR tcp2 = (void *)(second + tcp_offset);
    tcp1->Psh = 0;
    tcp1->Fin = 0;
    tcp2->SeqNum = htonl(ntohl(tcp->SeqNum) + split);
    if (ip) {
        PWINDIVERT_IPHDR a = (void *)first, b = (void *)second;
        a->Length = htons((WORD)first_len);
        b->Length = htons((WORD)second_len);
    } else if (ip6) {
        PWINDIVERT_IPV6HDR a = (void *)first, b = (void *)second;
        a->Length = htons((WORD)(first_len - sizeof *a));
        b->Length = htons((WORD)(second_len - sizeof *b));
    } else {
        return FALSE;
    }
    *first_addr = *original;
    *second_addr = *original;
    first_addr->IPChecksum = second_addr->IPChecksum = 0;
    first_addr->TCPChecksum = second_addr->TCPChecksum = 0;
    return api->checksum(first, first_len, first_addr, 0) &&
           api->checksum(second, second_len, second_addr, 0);
}

/* Discord connections get GoodbyeDPI-Turkey's default (`-5 --set-ttl 5`)
 * when enabled: a TTL 5 fake ClientHello with real sequence numbers, then
 * reverse 2-byte split. */
static BOOL transmit_selected(const BYTE *packet, UINT size, UINT payload_length,
    const WINDIVERT_ADDRESS *addr, const Flow *flow, const Settings *settings, BOOL discord)
{
    BOOL boost = discord && settings->discord_decoys;
    UINT split = !boost && settings->strategy == STRATEGY_CUSTOM ? settings->split : 2;
    BOOL reverse = boost || settings->strategy == STRATEGY_REVERSE ||
        settings->strategy == STRATEGY_TLS_DECOY ||
        (settings->strategy == STRATEGY_CUSTOM && settings->reverse);
    BYTE first[MAX_PACKET], second[MAX_PACKET];
    BYTE decoy[MAX_TLS_DECOY_PACKET], ttl_decoy[MAX_TLS_DECOY_PACKET];
    WINDIVERT_ADDRESS first_addr, second_addr, decoy_addr, ttl_decoy_addr;
    if (!prepare_segments(&engine.api, packet, size, payload_length, split, addr,
        first, second, &first_addr, &second_addr))
        return FALSE;
    UINT decoy_size = 0, ttl_decoy_size = 0;
    if (!boost && settings->strategy == STRATEGY_TLS_DECOY)
        decoy_size = prepare_tls_decoy(&engine.api, packet, size, addr, 0, decoy, &decoy_addr);
    if (boost) {
        BYTE ttl = decoy_ttl(hops_lookup(&flow->key, 10));
        if (ttl) ttl_decoy_size = prepare_tls_decoy(&engine.api, packet, size, addr, ttl,
            ttl_decoy, &ttl_decoy_addr);
    }
    if (!tracker_confirm(engine.tracker, flow)) {
        InterlockedIncrement64(&engine.owner_unconfirmed);
        return FALSE;
    }
    if (engine_fault() || InterlockedCompareExchange(&engine.stopping, 0, 0)) return FALSE;

    if (ttl_decoy_size) {
        if (!send_packet(engine.network, ttl_decoy, ttl_decoy_size, &ttl_decoy_addr)) return FALSE;
        InterlockedIncrement64(&engine.ttl_decoys);
    }
    if (decoy_size) {
        if (!send_packet(engine.network, decoy, decoy_size, &decoy_addr)) return FALSE;
        InterlockedIncrement64(&engine.decoys);
    }
    UINT first_len = size - payload_length + split, second_len = size - split;
    /* If injection fails partway through, the caller tries the original. */
    BOOL sent = reverse ?
        send_packet(engine.network, second, second_len, &second_addr) &&
        send_packet(engine.network, first, first_len, &first_addr) :
        send_packet(engine.network, first, first_len, &first_addr) &&
        send_packet(engine.network, second, second_len, &second_addr);
    if (sent) InterlockedIncrement64(&engine.split);
    return sent;
}

static BOOL process_candidate(const BYTE *packet, UINT size, const WINDIVERT_ADDRESS *addr)
{
    PWINDIVERT_IPHDR ip = NULL;
    PWINDIVERT_IPV6HDR ip6 = NULL;
    PWINDIVERT_TCPHDR tcp = NULL;
    PVOID payload = NULL;
    UINT payload_length = 0, remaining = 0;
    if (engine_fault() || InterlockedCompareExchange(&engine.stopping, 0, 0) ||
        addr->Timestamp <= 0 || !addr->Outbound || addr->Loopback || addr->Impostor ||
        addr->Layer != WINDIVERT_LAYER_NETWORK ||
        !engine.api.parse(packet, size, &ip, &ip6, NULL, NULL, NULL, &tcp,
            NULL, &payload, &payload_length, NULL, &remaining) ||
        remaining || !tcp || !payload || !tcp->Ack || tcp->Syn || tcp->Rst ||
        tcp->Fin || tcp->Urg ||
        !hello_or_http(payload, payload_length, tcp->DstPort))
        return FALSE;

    Tuple key = {.local_port = tcp->SrcPort, .remote_port = tcp->DstPort};
    if (ip) {
        if (ip->HdrLength != 5 || (ntohs(ip->FragOff0) & 0x3fff)) return FALSE;
        memcpy(key.local, &ip->SrcAddr, 4);
        memcpy(key.remote, &ip->DstAddr, 4);
    } else if (ip6) {
        if (ip6->NextHdr != IPPROTO_TCP) return FALSE;
        key.ipv6 = 1;
        memcpy(key.local, ip6->SrcAddr, 16);
        memcpy(key.remote, ip6->DstAddr, 16);
    } else {
        return FALSE;
    }
    Flow flow;
    if (!tracker_lookup(engine.tracker, &key, addr->Timestamp, &flow)) {
        InterlockedIncrement64(&engine.flow_unavailable);
        return FALSE;
    }

    BOOL delivered = FALSE;
    AcquireSRWLockShared(&engine.rules_lock);
    const Settings *s = &engine.rules;
    if (s->enabled) {
        enum TargetMatch match = tracker_match(engine.tracker, &flow, s);
        if (match == TARGET_ENABLED || match == TARGET_DISCORD)
            delivered = transmit_selected(packet, size, payload_length, addr, &flow, s,
                match == TARGET_DISCORD);
        else if (match == TARGET_UNLISTED)
            InterlockedIncrement64(&engine.rule_unmatched);
        else
            InterlockedIncrement64(&engine.owner_unresolved);
    }
    ReleaseSRWLockShared(&engine.rules_lock);
    return delivered;
}

static DWORD WINAPI packet_loop(void *unused)
{
    (void)unused;
    BYTE packet[MAX_PACKET];
    WINDIVERT_ADDRESS addr;
    UINT size;
    while (engine.api.recv(engine.network, packet, sizeof packet, &size, &addr)) {
        InterlockedIncrement64(&engine.captured);
        if (!process_candidate(packet, size, &addr) &&
            send_packet(engine.network, packet, size, &addr))
            InterlockedIncrement64(&engine.unmodified);
    }
    fault(GetLastError());
    return 0;
}

/* The SYN-ACK sniffer exists only while Discord decoys are in use. A
 * failure is logged and leaves the main split engine running. */
static void apply_discord(const Settings *s)
{
    if (!(s->enabled && s->discord_decoys && settings_discord_enabled(s))) {
        hops_stop();
    } else if (!hops_running()) {
        DWORD error = hops_start(&engine.api, fault);
        if (error) log_event(L"Discord hop tracker startup", error);
    }
}

void engine_update(const Settings *s)
{
    AcquireSRWLockExclusive(&engine.rules_lock);
    engine.rules = *s;
    ReleaseSRWLockExclusive(&engine.rules_lock);
    if (engine.network != INVALID_HANDLE_VALUE) apply_discord(s);
}

static DWORD start_driver(void)
{
    /* Opening an already running device does not change its registration.
     * Never ask the vendor DLL to start and mark someone else's SCM entry
     * for deletion. Use only an entry we successfully create ourselves. */
    wchar_t path[MAX_PATH];
    if (!app_path(L"WinDivert64.sys", path)) return ERROR_BAD_PATHNAME;
    SC_HANDLE sc = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!sc) return GetLastError();
    SC_HANDLE entry = CreateServiceW(sc, L"WinDivert", L"WinDivert",
        SERVICE_START | DELETE, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
        SERVICE_ERROR_NORMAL, path, NULL, NULL, NULL, NULL, NULL);
    DWORD error = entry ? ERROR_SUCCESS : GetLastError();
    if (entry) {
        if (!StartServiceW(entry, 0, NULL) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
            error = GetLastError();
        if (!DeleteService(entry) && !error) error = GetLastError();
        CloseServiceHandle(entry);
    }
    CloseServiceHandle(sc);
    return error;
}

static HANDLE open_flow(void)
{
    UINT64 flags = WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY | WINDIVERT_FLAG_NO_INSTALL;
    HANDLE flow = engine.api.open(flow_filter, WINDIVERT_LAYER_FLOW, 0, flags);
    if (flow != INVALID_HANDLE_VALUE || GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST)
        return flow;
    DWORD error = start_driver();
    if (error && error != ERROR_SERVICE_EXISTS && error != ERROR_SERVICE_MARKED_FOR_DELETE) {
        SetLastError(error);
        return INVALID_HANDLE_VALUE;
    }
    flow = engine.api.open(flow_filter, WINDIVERT_LAYER_FLOW, 0, flags);
    if (flow == INVALID_HANDLE_VALUE && error && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST)
        SetLastError(error);
    return flow;
}

DWORD engine_start(const Settings *s, HANDLE fault_event)
{
    engine.fault_event = fault_event;
    ResetEvent(fault_event);
    InterlockedExchange(&engine.error, 0);
    InterlockedExchange(&engine.stopping, 0);
    engine_update(s);
    DWORD error = load_divert(&engine.api, TRUE);
    if (error) return error;
    engine.flow = open_flow();
    if (engine.flow == INVALID_HANDLE_VALUE) goto fail;
    if (!engine.api.set_param(engine.flow, WINDIVERT_PARAM_QUEUE_TIME, 1000)) goto fail;
    engine.tracker = tracker_create(&engine.api, engine.flow, fault);
    if (!engine.tracker) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        goto fail;
    }
    engine.flow_thread = CreateThread(NULL, 0, tracker_run, engine.tracker, 0, NULL);
    if (!engine.flow_thread) goto fail;
    engine.network = engine.api.open(network_filter, WINDIVERT_LAYER_NETWORK, 0, WINDIVERT_FLAG_NO_INSTALL);
    if (engine.network == INVALID_HANDLE_VALUE) goto fail;
    engine.network_thread = CreateThread(NULL, 0, packet_loop, NULL, 0, NULL);
    if (!engine.network_thread) goto fail;
    apply_discord(s);
    return ERROR_SUCCESS;

fail:
    error = GetLastError();
    engine_stop();
    return error ? error : ERROR_GEN_FAILURE;
}

static DWORD shutdown_handle(HANDLE h, HANDLE thread)
{
    if (h == INVALID_HANDLE_VALUE || !thread) return ERROR_SUCCESS;
    if (engine.api.shutdown(h, WINDIVERT_SHUTDOWN_RECV)) return ERROR_SUCCESS;
    DWORD error = GetLastError();
    CancelIoEx(h, NULL);
    CancelSynchronousIo(thread);
    return error;
}

DWORD engine_stop(void)
{
    InterlockedExchange(&engine.stopping, 1);
    hops_stop();
    DWORD result = shutdown_handle(engine.network, engine.network_thread);
    DWORD flow_error = shutdown_handle(engine.flow, engine.flow_thread);
    if (!result) result = flow_error;

    HANDLE threads[] = {engine.network_thread, engine.flow_thread};
    for (size_t i = 0; i < ARRAYSIZE(threads); ++i) {
        if (!threads[i]) continue;
        if (WaitForSingleObject(threads[i], 5000) != WAIT_OBJECT_0) {
            /* Returning to callers with live workers would destroy their
             * state. SCM can recover a stopped/unresponsive driver session. */
            log_event(L"Packet worker shutdown timeout", ERROR_TIMEOUT);
            ExitProcess(ERROR_TIMEOUT);
        }
        CloseHandle(threads[i]);
    }
    engine.network_thread = engine.flow_thread = NULL;

    if (engine.network != INVALID_HANDLE_VALUE && !engine.api.close(engine.network) && !result)
        result = GetLastError();
    if (engine.flow != INVALID_HANDLE_VALUE && !engine.api.close(engine.flow) && !result)
        result = GetLastError();
    engine.network = engine.flow = INVALID_HANDLE_VALUE;

    engine.finished.owner_queries += tracker_owner_queries(engine.tracker);
    engine.finished.owner_ticks += tracker_owner_ticks(engine.tracker);
    engine.finished.flow_evictions += tracker_evictions(engine.tracker);
    for (int i = 0; i < CONFIRM_REASONS; ++i)
        engine.finished.confirm_rejected[i] += tracker_rejections(engine.tracker, i);
    for (int i = 0; i < 3; ++i)
        engine.finished.repeated_events[i] += tracker_repeated_events(engine.tracker, i);
    tracker_destroy(engine.tracker);
    engine.tracker = NULL;
    if (engine.api.module) FreeLibrary(engine.api.module);
    ZeroMemory(&engine.api, sizeof engine.api);
    return result;
}

void engine_metrics(Metrics *out)
{
    *out = engine.finished;
    out->captured = InterlockedCompareExchange64(&engine.captured, 0, 0);
    out->unmodified = InterlockedCompareExchange64(&engine.unmodified, 0, 0);
    out->split = InterlockedCompareExchange64(&engine.split, 0, 0);
    out->send_errors = InterlockedCompareExchange64(&engine.send_errors, 0, 0);
    out->flow_unavailable = InterlockedCompareExchange64(&engine.flow_unavailable, 0, 0);
    out->rule_unmatched = InterlockedCompareExchange64(&engine.rule_unmatched, 0, 0);
    out->owner_unconfirmed = InterlockedCompareExchange64(&engine.owner_unconfirmed, 0, 0);
    out->decoys = InterlockedCompareExchange64(&engine.decoys, 0, 0);
    out->ttl_decoys = InterlockedCompareExchange64(&engine.ttl_decoys, 0, 0);
    out->owner_ticks += tracker_owner_ticks(engine.tracker);
    out->owner_queries += tracker_owner_queries(engine.tracker);
    out->flow_evictions += tracker_evictions(engine.tracker);
    out->owner_unresolved = InterlockedCompareExchange64(&engine.owner_unresolved, 0, 0);
    for (int i = 0; i < CONFIRM_REASONS; ++i)
        out->confirm_rejected[i] += tracker_rejections(engine.tracker, i);
    for (int i = 0; i < 3; ++i)
        out->repeated_events[i] += tracker_repeated_events(engine.tracker, i);
}
