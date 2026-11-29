#ifndef FERRY_ENGINE_H
#define FERRY_ENGINE_H

#include "divert.h"

DWORD engine_start(const Settings *s, HANDLE fault_event);
DWORD engine_stop(void);
void engine_update(const Settings *s);
DWORD engine_fault(void);
void engine_metrics(Metrics *out);

extern const char network_filter[];
extern const char flow_filter[];

typedef struct {
    BYTE local[16], remote[16];
    WORD local_port, remote_port;  /* network order */
    BYTE ipv6;
    BYTE reserved[3];
} Tuple;

typedef struct {
    Tuple key;
    uint64_t endpoint, stamp, observed_filetime;
    DWORD pid;
} Flow;

typedef struct Tracker Tracker;
enum TargetMatch { TARGET_UNRESOLVED, TARGET_UNLISTED, TARGET_ENABLED, TARGET_DISCORD };
Tracker *tracker_create(const Divert *api, HANDLE handle, void (*fail)(DWORD));
void tracker_destroy(Tracker *t);
DWORD WINAPI tracker_run(void *opaque);
BOOL tracker_lookup(Tracker *t, const Tuple *key, uint64_t stamp, Flow *out);
enum TargetMatch tracker_match(Tracker *t, const Flow *flow, const Settings *s);
BOOL tracker_confirm(Tracker *t, const Flow *flow);
enum ConfirmReason {
    CONFIRM_TABLE, CONFIRM_NO_ROW, CONFIRM_OWNER, CONFIRM_STATE, CONFIRM_TIME,
    CONFIRM_EXITED, CONFIRM_SUPERSEDED, CONFIRM_CLOSED, CONFIRM_REASONS
};
_Static_assert(CONFIRM_REASONS == sizeof(((Metrics *)0)->confirm_rejected) / sizeof(uint64_t), "reasons");
/* kind 0: same endpoint, 1: other endpoint, 2: other PID */
uint64_t tracker_repeated_events(const Tracker *t, int kind);
uint64_t tracker_rejections(const Tracker *t, enum ConfirmReason reason);
uint64_t tracker_evictions(const Tracker *t);
uint64_t tracker_owner_queries(const Tracker *t);
uint64_t tracker_owner_ticks(const Tracker *t);
BOOL tracker_selftest(void);

BOOL hello_or_http(const BYTE *payload, UINT length, WORD port);

#define MAX_TLS_DECOY_PACKET 640
/* ttl 0 selects an out-of-window sequence number instead of a TTL limit. */
UINT prepare_tls_decoy(const Divert *api, const BYTE *original, UINT size,
    const WINDIVERT_ADDRESS *addr, BYTE ttl, BYTE output[MAX_TLS_DECOY_PACKET],
    WINDIVERT_ADDRESS *output_addr);
BYTE decoy_ttl(BYTE observed);

/* Inbound SYN-ACK TTLs, sniffed for Discord TTL decoys. */
extern const char hop_filter[];
DWORD hops_start(const Divert *api, void (*fail)(DWORD));
void hops_stop(void);
BOOL hops_running(void);
BYTE hops_lookup(const Tuple *key, DWORD wait_ms);
void hops_record(const Tuple *key, BYTE ttl);
BOOL prepare_segments(const Divert *api, const BYTE *src, UINT len,
    UINT data_len, UINT split, const WINDIVERT_ADDRESS *original,
    BYTE *first, BYTE *second, WINDIVERT_ADDRESS *first_addr, WINDIVERT_ADDRESS *second_addr);
#endif
