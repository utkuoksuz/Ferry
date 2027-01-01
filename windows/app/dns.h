#ifndef FERRY_DNS_H
#define FERRY_DNS_H
#include "ferry.h"

typedef struct {
    GUID id;
    wchar_t name[128];
    BOOL connected;
} Adapter;

typedef struct {
    DWORD supported, error, verified, pending;
} DnsStatus;

DWORD dns_list(Adapter *output, size_t capacity, size_t *count);
BOOL dns_supported(void);
void dns_verify(const Settings *settings, DnsStatus *status);
void dns_sync(const Settings *settings, DnsStatus *status);
void dns_shutdown(void);
DWORD dns_uninstall(void);
DWORD dns_watch(HANDLE event, HANDLE *notification);
void dns_unwatch(HANDLE notification);
#endif
