#include "dns.h"
#include "doh_proxy.h"
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <lm.h>
#include <objbase.h>
#include <strsafe.h>
#include <stdlib.h>
#include <wchar.h>

/* Windows SDK netioapi.h v1/v3 ABI. Load the functions dynamically so packet
 * bypass can also run on Windows versions without the interface DNS API.
 * Windows 11 (build >= 22000) uses native v3 DoH. Windows 10 (build >= 19041)
 * uses v1 interface DNS pointing to Ferry's local Cloudflare DoH proxy. */
#define DNS_V1 1
#define DNS_V3 3
#define DNS_IPV6 0x0001u
#define DNS_NAMESERVER 0x0002u
#define DNS_DOH 0x1000u
#define DOH_ENABLE 0x0002u
#define DNS_PROPERTY_DOH 1
#define MAX_SERVERS 16
#define SERVER_TEXT 768
#define TEMPLATE_TEXT 384
#define JOURNAL_VERSION 2

typedef struct { PWSTR url; ULONG64 flags; } NativeDoh;
typedef struct {
    ULONG version, index;
    int type;
    union { NativeDoh *doh; void *reserved; } property;
} NativeProperty;
typedef struct {
    ULONG version;
    ULONG64 flags;
    PWSTR domain, names, search;
    ULONG registration, register_name, llmnr, query_name;
    PWSTR profile;
    ULONG unconstrained;
    PWSTR supplementary;
    ULONG property_count;
    NativeProperty *properties;
    ULONG profile_count;
    NativeProperty *profile_properties;
} NativeSettings;

typedef DWORD (WINAPI *DnsGet)(GUID, NativeSettings *);
typedef DWORD (WINAPI *DnsSet)(GUID, const NativeSettings *);
typedef void (WINAPI *DnsFree)(NativeSettings *);

typedef struct {
    DnsGet get;
    DnsSet set;
    DnsFree release;
} DnsApi;

typedef struct {
    ULONG index;
    ULONG64 flags;
    wchar_t url[TEMPLATE_TEXT];
} Encryption;

typedef struct {
    wchar_t names[SERVER_TEXT]; /* empty string is automatic DNS assignment */
    ULONG count;
    Encryption entries[MAX_SERVERS];
} Family;

typedef struct {
    GUID id;
    DWORD valid, applied;
    Family original[2];
} Backup;

typedef struct {
    DWORD version;
    Backup backups[MAX_ADAPTERS];
} Journal;

static const wchar_t endpoint[] = L"https://cloudflare-dns.com/dns-query";
static const wchar_t *resolvers[] = {
    L"1.1.1.1,1.0.0.1", L"2606:4700:4700::1111,2606:4700:4700::1001"
};
static const wchar_t *proxy_resolvers[] = {L"127.0.0.1", L"::1"};

static DnsApi dns_api(void)
{
    HMODULE lib = GetModuleHandleW(L"iphlpapi.dll");
    if (!lib) return (DnsApi){0};
    return (DnsApi){
        (DnsGet)(void *)GetProcAddress(lib, "GetInterfaceDnsSettings"),
        (DnsSet)(void *)GetProcAddress(lib, "SetInterfaceDnsSettings"),
        (DnsFree)(void *)GetProcAddress(lib, "FreeInterfaceDnsSettings")
    };
}

static BOOL dns_native(void)
{
    OSVERSIONINFOW info = {.dwOSVersionInfoSize = sizeof info};
    typedef LONG (WINAPI *VersionFn)(OSVERSIONINFOW *);
    VersionFn version = (VersionFn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
    DnsApi api = dns_api();
    return version && version(&info) == 0 && info.dwBuildNumber >= 22000 &&
        api.get && api.set && api.release;
}

BOOL dns_supported(void)
{
    DnsApi api = dns_api();
    return api.get && api.set && api.release;
}

static void flush_resolver_cache(void)
{
    HMODULE lib = LoadLibraryExW(L"dnsapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!lib) return;
    typedef BOOL (WINAPI *FlushFn)(void);
    FlushFn flush = (FlushFn)(void *)GetProcAddress(lib, "DnsFlushResolverCache");
    if (flush) flush();
    FreeLibrary(lib);
}

static BOOL physical(const MIB_IF_ROW2 *row)
{
    return row->InterfaceAndOperStatusFlags.HardwareInterface &&
        row->TunnelType == TUNNEL_TYPE_NONE &&
        (row->Type == IF_TYPE_IEEE80211 ||
        (row->Type == IF_TYPE_ETHERNET_CSMACD && row->InterfaceAndOperStatusFlags.ConnectorPresent));
}

DWORD dns_list(Adapter *output, size_t capacity, size_t *count)
{
    *count = 0;
    MIB_IF_TABLE2 *table;
    DWORD error = GetIfTable2(&table);
    if (error) return error;
    for (ULONG i = 0; i < table->NumEntries && *count < capacity; ++i) {
        const MIB_IF_ROW2 *row = &table->Table[i];
        if (!physical(row)) continue;
        Adapter *item = &output[(*count)++];
        item->id = row->InterfaceGuid;
        item->connected = row->OperStatus == IfOperStatusUp;
        StringCchCopyNW(item->name, ARRAYSIZE(item->name), row->Alias, ARRAYSIZE(item->name) - 1);
    }
    FreeMibTable(table);
    return ERROR_SUCCESS;
}

static BOOL has_policy(const wchar_t *path)
{
    HKEY key;
    LONG error = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &key);
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return FALSE;
    if (error) return TRUE;
    DWORD children = 0, values = 0;
    error = RegQueryInfoKeyW(key, NULL, NULL, NULL, &children, NULL, NULL, &values,
        NULL, NULL, NULL, NULL);
    RegCloseKey(key);
    return error || children || values;
}

static BOOL managed(void)
{
    LPWSTR name = NULL;
    NETSETUP_JOIN_STATUS state;
    DWORD error = NetGetJoinInformation(NULL, &name, &state);
    if (name) NetApiBufferFree(name);
    if (error || state != NetSetupWorkgroupName) return TRUE;

    /* Avoid DNS changes on managed or policy-configured machines. */
    HMODULE netapi = GetModuleHandleW(L"netapi32.dll");
    typedef HRESULT (WINAPI *AadJoin)(LPCWSTR, void **);
    typedef void (WINAPI *AadFree)(void *);
    AadJoin aad = (AadJoin)(void *)GetProcAddress(netapi, "NetGetAadJoinInformation");
    AadFree release = (AadFree)(void *)GetProcAddress(netapi, "NetFreeAadJoinInformation");
    void *join = NULL;
    if (!aad || !release || FAILED(aad(NULL, &join))) return TRUE;
    if (join) {
        release(join);
        return TRUE;
    }
    return has_policy(L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient") ||
           has_policy(L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig") ||
           has_policy(L"SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\ADMX_DnsClient");
}

static DWORD canon_names(const wchar_t *names, unsigned family,
    wchar_t out[SERVER_TEXT], ULONG *count)
{
    wchar_t copy[SERVER_TEXT], *context;
    *count = 0;
    out[0] = 0;
    if (!names || !*names) return ERROR_SUCCESS;
    if (FAILED(StringCchCopyW(copy, ARRAYSIZE(copy), names))) return ERROR_BUFFER_OVERFLOW;
    for (wchar_t *part = wcstok_s(copy, L", \t", &context); part;
        part = wcstok_s(NULL, L", \t", &context)) {
        wchar_t buf[64];
        BYTE address[16];
        INT af = family ? AF_INET6 : AF_INET;
        if (InetPtonW(af, part, address) != 1 || !InetNtopW(af, address, buf, ARRAYSIZE(buf)))
            return ERROR_INVALID_DATA;
        if (++*count > MAX_SERVERS ||
            (*count > 1 && FAILED(StringCchCatW(out, SERVER_TEXT, L","))) ||
            FAILED(StringCchCatW(out, SERVER_TEXT, buf)))
            return ERROR_BUFFER_OVERFLOW;
    }
    return ERROR_SUCCESS;
}

static DWORD registry_names(GUID adapter, unsigned family, wchar_t out[SERVER_TEXT])
{
    wchar_t id[40], path[160], names[SERVER_TEXT];
    if (!StringFromGUID2(&adapter, id, ARRAYSIZE(id)) ||
        FAILED(StringCchPrintfW(path, ARRAYSIZE(path),
            L"SYSTEM\\CurrentControlSet\\Services\\%ls\\Parameters\\Interfaces\\%ls",
            family ? L"Tcpip6" : L"Tcpip", id)))
        return ERROR_INVALID_DATA;
    DWORD size = sizeof names;
    LONG error = RegGetValueW(HKEY_LOCAL_MACHINE, path, L"NameServer", RRF_RT_REG_SZ,
        NULL, names, &size);
    out[0] = 0;
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return ERROR_SUCCESS;
    if (error) return error;
    ULONG count;
    return canon_names(names, family, out, &count);
}

static DWORD read_family(const DnsApi *api, BOOL native, GUID adapter, unsigned family, Family *out)
{
    ZeroMemory(out, sizeof *out);
    NativeSettings data = {.version = native ? DNS_V3 : DNS_V1, .flags = family ? DNS_IPV6 : 0};
    DWORD error = api->get(adapter, &data);
    if (error) return error;

    ULONG count;
    error = canon_names(data.names, family, out->names, &count);
    if (!error) {
        wchar_t registry[SERVER_TEXT];
        error = registry_names(adapter, family, registry);
        if (!error && !equal_text(registry, out->names)) error = ERROR_INVALID_DATA;
    }
    if (!error && ((data.profile && *data.profile) || (native && data.profile_count)))
        error = ERROR_ACCESS_DISABLED_BY_POLICY;
    if (native) {
        if (!error && (data.property_count > count || (data.property_count && !data.properties)))
            error = ERROR_INVALID_DATA;
        for (ULONG i = 0; !error && i < data.property_count; ++i) {
            const NativeProperty *p = &data.properties[i];
            if (p->type != DNS_PROPERTY_DOH || p->version != 1 || !p->property.doh ||
                p->index >= count)
                error = ERROR_INVALID_DATA;
            else {
                /* Store by resolver order to make verification independent of API order. */
                Encryption *entry = &out->entries[p->index];
                if (entry->flags || entry->url[0]) {
                    error = ERROR_INVALID_DATA;
                    break;
                }
                entry->index = p->index;
                entry->flags = p->property.doh->flags;
                if (!entry->flags || (p->property.doh->url &&
                    FAILED(StringCchCopyW(entry->url, ARRAYSIZE(entry->url), p->property.doh->url))))
                    error = ERROR_INVALID_DATA;
                ++out->count;
            }
        }
    }
    api->release(&data);
    return error;
}

static void cloudflare_native(Family *state, unsigned family)
{
    ZeroMemory(state, sizeof *state);
    ULONG count;
    canon_names(resolvers[family], family, state->names, &count);
    state->count = 2;
    for (ULONG i = 0; i < state->count; ++i) {
        state->entries[i].index = i;
        state->entries[i].flags = DOH_ENABLE;
        StringCchCopyW(state->entries[i].url, TEMPLATE_TEXT, endpoint);
    }
}

static void cloudflare_proxy(Family *state, unsigned family)
{
    ZeroMemory(state, sizeof *state);
    ULONG count;
    canon_names(proxy_resolvers[family], family, state->names, &count);
}

static void desired_family(Family *state, BOOL native, unsigned family)
{
    if (native) cloudflare_native(state, family);
    else cloudflare_proxy(state, family);
}

static BOOL same_family(const Family *a, const Family *b)
{
    if (!equal_text(a->names, b->names) || a->count != b->count) return FALSE;
    for (size_t i = 0; i < MAX_SERVERS; ++i)
        if (a->entries[i].flags != b->entries[i].flags ||
            wcscmp(a->entries[i].url, b->entries[i].url))
            return FALSE;
    return TRUE;
}

static DWORD write_family(const DnsApi *api, BOOL native, GUID adapter, unsigned family,
    Family *want, const Family *previous)
{
    NativeProperty properties[MAX_SERVERS] = {0};
    NativeDoh doh[MAX_SERVERS] = {0};
    ULONG n = 0;
    if (native) {
        for (size_t i = 0; i < MAX_SERVERS; ++i) {
            Encryption *entry = &want->entries[i];
            if (!entry->flags) continue;
            doh[n] = (NativeDoh){entry->url[0] ? entry->url : NULL, entry->flags};
            properties[n].version = 1;
            properties[n].index = entry->index;
            properties[n].type = DNS_PROPERTY_DOH;
            properties[n].property.doh = &doh[n];
            ++n;
        }
    }
    NativeSettings data = {.version = native ? DNS_V3 : DNS_V1,
        .flags = DNS_NAMESERVER | (family ? DNS_IPV6 : 0) |
            (native && *want->names ? DNS_DOH : 0),
        .names = want->names,
        .property_count = native ? n : 0,
        .properties = native && n ? properties : NULL};
    DWORD error = api->set(adapter, &data);
    if (error) return error;
    Family observed;
    error = read_family(api, native, adapter, family, &observed);
    if (!error && !same_family(want, &observed)) error = ERROR_INVALID_DATA;
    if (error && previous) {
        /* If the native write succeeded but verification could not read back
         * the family, check the independent static assignment before an
         * immediate rollback. Avoid overwriting a different resolver list. */
        wchar_t current[SERVER_TEXT];
        if (!registry_names(adapter, family, current) && equal_text(current, want->names)) {
            if (read_family(api, native, adapter, family, &observed) ||
                !same_family(&observed, want)) {
                Family prior = *previous;
                DWORD rollback = write_family(api, native, adapter, family, &prior, NULL);
                if (rollback) log_event(L"DNS write verification rollback", rollback);
            }
        }
    }
    return error;
}

static BOOL journal_valid(const Journal *j)
{
    if (j->version != JOURNAL_VERSION) return FALSE;
    for (size_t i = 0; i < MAX_ADAPTERS; ++i) {
        const Backup *b = &j->backups[i];
        if (b->valid > 1 || b->applied > 1) return FALSE;
        if (!b->valid) continue;
        static const GUID zero = {0};
        if (same_guid(&b->id, &zero)) return FALSE;
        for (size_t k = 0; k < i; ++k)
            if (j->backups[k].valid && same_guid(&j->backups[k].id, &b->id)) return FALSE;
        for (unsigned family = 0; family < 2; ++family) {
            const Family *f = &b->original[family];
            wchar_t normalized[SERVER_TEXT];
            ULONG n, properties = 0;
            if (!wmemchr(f->names, 0, SERVER_TEXT) ||
                canon_names(f->names, family, normalized, &n))
                return FALSE;
            for (ULONG k = 0; k < MAX_SERVERS; ++k) {
                const Encryption *p = &f->entries[k];
                if (!wmemchr(p->url, 0, TEMPLATE_TEXT)) return FALSE;
                if (p->flags) {
                    if (k >= n || p->index != k) return FALSE;
                    ++properties;
                }
            }
            if (f->count != properties) return FALSE;
        }
    }
    return TRUE;
}

static DWORD read_journal(Journal *j)
{
    ZeroMemory(j, sizeof *j);
    DWORD error = read_state(JOURNAL_FILE, j, sizeof *j);
    if (error == ERROR_FILE_NOT_FOUND) {
        j->version = JOURNAL_VERSION;
        return ERROR_SUCCESS;
    }
    return error ? error : journal_valid(j) ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}

static DWORD save_journal(const Journal *j)
{
    for (size_t i = 0; i < MAX_ADAPTERS; ++i)
        if (j->backups[i].valid) return write_state(JOURNAL_FILE, j, sizeof *j);
    wchar_t path[MAX_PATH];
    if (!app_path(JOURNAL_FILE, path)) return ERROR_BAD_PATHNAME;
    if (DeleteFileW(path) || GetLastError() == ERROR_FILE_NOT_FOUND) return ERROR_SUCCESS;
    return GetLastError();
}

static DWORD restore_adapter(const DnsApi *api, BOOL native, Backup *backup)
{
    DWORD first_error = ERROR_SUCCESS;
    for (unsigned family = 0; family < 2; ++family) {
        Family current, native_want, proxy_want;
        cloudflare_native(&native_want, family);
        cloudflare_proxy(&proxy_want, family);
        Family *prior = &backup->original[family];
        DWORD error = read_family(api, native, backup->id, family, &current);
        if (!error && !same_family(&current, prior)) {
            if (same_family(&current, &native_want) || same_family(&current, &proxy_want))
                error = write_family(api, native, backup->id, family, prior, NULL);
            else
                error = ERROR_REVISION_MISMATCH;
        }
        if (!first_error) first_error = error;
    }
    return first_error;
}

static DWORD apply_adapter(const DnsApi *api, BOOL native, BOOL apply_ipv6,
    Journal *j, const Adapter *adapter, DWORD *verified)
{
    Backup *backup = NULL, *empty = NULL;
    for (size_t i = 0; i < MAX_ADAPTERS; ++i) {
        Backup *candidate = &j->backups[i];
        if (candidate->valid && same_guid(&adapter->id, &candidate->id)) backup = candidate;
        if (!candidate->valid && !empty) empty = candidate;
    }
    if (!backup && !empty) return ERROR_TOO_MANY_NAMES;
    if (!adapter->connected) return ERROR_SUCCESS;

    Family current[2], wanted[2];
    for (unsigned family = 0; family < 2; ++family) {
        DWORD error = read_family(api, native, adapter->id, family, &current[family]);
        if (error) return error;
        if (family == 1 && !apply_ipv6)
            wanted[family] = current[family];
        else
            desired_family(&wanted[family], native, family);
        if (backup && !same_family(&current[family], &wanted[family]) &&
            (backup->applied || !same_family(&current[family], &backup->original[family])))
            return ERROR_REVISION_MISMATCH;
    }
    if (!backup) {
        backup = empty;
        *backup = (Backup){.valid = 1, .id = adapter->id};
        memcpy(backup->original, current, sizeof current);
        DWORD error = save_journal(j);
        if (error) {
            backup->valid = 0;
            return error;
        }
    }

    for (int family = 1; family >= 0; --family) {
        if (same_family(&current[family], &wanted[family])) continue;
        if (!adapter->connected) return ERROR_NOT_READY;
        /* Check again immediately before writing to reduce the chance of
         * overwriting concurrent edits from the Windows settings UI. */
        Family observed;
        DWORD error = read_family(api, native, adapter->id, family, &observed);
        if (!error && !same_family(&observed, &current[family])) error = ERROR_REVISION_MISMATCH;
        if (!error) error = write_family(api, native, adapter->id, family, &wanted[family], &current[family]);
        if (error) {
            DWORD rollback = restore_adapter(api, native, backup);
            if (rollback) log_event(L"DNS rollback pending", rollback);
            return error;
        }
    }
    if (!backup->applied) {
        backup->applied = 1;
        DWORD error = save_journal(j);
        if (error) {
            backup->applied = 0;
            DWORD rollback = restore_adapter(api, native, backup);
            if (rollback) log_event(L"DNS rollback pending", rollback);
            return error;
        }
    }
    ++*verified;
    return ERROR_SUCCESS;
}

static BOOL selected(const Settings *settings, const GUID *id)
{
    if (!settings->doh) return FALSE;
    for (DWORD i = 0; i < settings->adapter_count; ++i)
        if (same_guid(&settings->adapters[i], id)) return TRUE;
    return FALSE;
}

void dns_sync(const Settings *settings, DnsStatus *status)
{
    ZeroMemory(status, sizeof *status);
    status->supported = dns_supported();
    BOOL native = dns_native();
    Journal *journal = malloc(sizeof *journal);
    if (!journal) {
        status->error = ERROR_NOT_ENOUGH_MEMORY;
        return;
    }
    DWORD error = read_journal(journal);
    if (error) {
        status->error = error;
        status->pending = 1;
        goto done;
    }
    DnsApi api = dns_api();
    BOOL changed = FALSE;
    for (size_t i = 0; i < MAX_ADAPTERS; ++i) {
        Backup *backup = &journal->backups[i];
        if (!backup->valid || selected(settings, &backup->id)) continue;
        error = status->supported ? restore_adapter(&api, native, backup) : ERROR_NOT_SUPPORTED;
        if (error) {
            ++status->pending;
            if (!status->error) status->error = error;
        } else {
            backup->valid = 0;
            changed = TRUE;
        }
    }
    if (changed && (error = save_journal(journal))) {
        status->error = error;
        ++status->pending;
    }
    if (settings->doh && !status->error) {
        if (!status->supported) status->error = ERROR_NOT_SUPPORTED;
        else if (managed()) status->error = ERROR_ACCESS_DISABLED_BY_POLICY;
        else {
            BOOL apply_ipv6 = TRUE;
            if (!native) status->error = doh_proxy_start(&apply_ipv6);
            Adapter adapters[64];
            size_t count = 0;
            if (!status->error) status->error = dns_list(adapters, ARRAYSIZE(adapters), &count);
            for (DWORD i = 0; !status->error && i < settings->adapter_count; ++i) {
                const Adapter *adapter = NULL;
                for (size_t k = 0; k < count; ++k)
                    if (same_guid(&adapters[k].id, &settings->adapters[i])) {
                        adapter = &adapters[k];
                        break;
                    }
                status->error = adapter ?
                    apply_adapter(&api, native, apply_ipv6, journal, adapter, &status->verified) :
                    ERROR_NOT_FOUND;
            }
            if (!status->error && status->verified) flush_resolver_cache();
        }
    } else if (!settings->doh) {
        if (changed) flush_resolver_cache();
        if (!native && !status->pending) doh_proxy_stop();
    }

done:
    free(journal);
}

void dns_verify(const Settings *settings, DnsStatus *status)
{
    status->verified = 0;
    if (!settings->doh) return;
    status->supported = dns_supported();
    if (!status->supported) {
        status->error = ERROR_NOT_SUPPORTED;
        return;
    }
    if (managed()) {
        status->error = ERROR_ACCESS_DISABLED_BY_POLICY;
        return;
    }

    BOOL native = dns_native();
    BOOL check_ipv6 = TRUE;
    if (!native) {
        if (!doh_proxy_running()) {
            status->error = ERROR_NOT_READY;
            return;
        }
        status->error = doh_proxy_probe();
        if (status->error) return;
        check_ipv6 = doh_proxy_has_ipv6();
    }

    Adapter adapters[64];
    size_t count = 0;
    status->error = dns_list(adapters, ARRAYSIZE(adapters), &count);
    DnsApi api = dns_api();
    for (DWORD i = 0; !status->error && i < settings->adapter_count; ++i) {
        const Adapter *adapter = NULL;
        for (size_t j = 0; j < count; ++j)
            if (same_guid(&settings->adapters[i], &adapters[j].id)) {
                adapter = &adapters[j];
                break;
            }
        if (!adapter || !adapter->connected) continue;
        for (unsigned family = 0; family < 2; ++family) {
            if (family == 1 && !check_ipv6) continue;
            Family current, expected;
            desired_family(&expected, native, family);
            status->error = read_family(&api, native, adapter->id, family, &current);
            if (!status->error && !same_family(&current, &expected))
                status->error = ERROR_REVISION_MISMATCH;
            if (status->error) break;
        }
        if (!status->error) ++status->verified;
    }
}

void dns_shutdown(void)
{
    if (dns_native()) return;
    if (doh_proxy_running()) {
        Settings off = {0};
        DnsStatus status;
        dns_sync(&off, &status);
        if (status.error) log_event(L"DNS shutdown restore", status.error);
        doh_proxy_stop();
    }
}

DWORD dns_uninstall(void)
{
    Settings off = {0};
    DnsStatus status;
    dns_sync(&off, &status);
    doh_proxy_stop();
    return status.error;
}

static VOID CALLBACK interface_changed(void *opaque, PMIB_IPINTERFACE_ROW row,
    MIB_NOTIFICATION_TYPE notification)
{
    (void)row;
    (void)notification;
    SetEvent(opaque);
}

DWORD dns_watch(HANDLE event, HANDLE *notification)
{
    return NotifyIpInterfaceChange(AF_UNSPEC, interface_changed, event, FALSE, notification);
}

void dns_unwatch(HANDLE notification)
{
    if (notification) CancelMibChangeNotify2(notification);
}
