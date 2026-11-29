#ifndef FERRY_H
#define FERRY_H

#include <winsock2.h>
#include <windows.h>
#include <stdint.h>
#include <stddef.h>

#define PRODUCT L"Ferry"
#define VERSION L"1.0.0"
#define SERVICE_NAME L"Ferry.Service"
#define PIPE_NAME L"\\\\.\\pipe\\Ferry.Service.v1"
#define INSTALL_FOLDER L"Ferry"
#define EXE_NAME L"Ferry.exe"
#define MAX_RULES 24
#define RULE_PATH 1024
#define MAX_ADAPTERS 8
#define FORMAT_VERSION 1
#define REQUEST_MAGIC 0x47504944u
#define STATE_FILE L"settings.bin"
#define JOURNAL_FILE L"dns-restore.bin"
#define OWNER_FILE L"controller.sid"
#define LOG_FILE L"events.log"

enum RuleKind { RULE_PATH_EXACT = 1, RULE_NAME_EXACT };
enum Strategy { STRATEGY_COMPATIBLE, STRATEGY_REVERSE, STRATEGY_CUSTOM, STRATEGY_TLS_DECOY };
enum EngineState { ENGINE_OFF, ENGINE_ACTIVE, ENGINE_ERROR, ENGINE_PAUSED };
enum Command {
    CMD_STATUS = 1, CMD_APPLY, CMD_DNS, CMD_LOG, CMD_STOP, CMD_RESTORE_DEFAULTS, CMD_VERIFY_DNS
};

typedef struct {
    uint32_t kind;
    uint32_t enabled;
    wchar_t match[RULE_PATH];
} Rule;

typedef struct {
    uint32_t version;
    uint32_t enabled;
    uint32_t strategy;
    uint32_t split;
    uint32_t reverse;
    uint32_t verbose;
    uint32_t autostart;
    uint32_t count;
    Rule rules[MAX_RULES];
    uint32_t doh;
    uint32_t adapter_count;
    GUID adapters[MAX_ADAPTERS];
    uint32_t discord_decoys;
} Settings;

typedef struct {
    uint64_t captured;
    uint64_t unmodified;
    uint64_t split;
    uint64_t send_errors;
    uint64_t owner_queries;
    uint64_t owner_ticks;
    uint64_t flow_evictions;
    uint64_t flow_unavailable;
    uint64_t rule_unmatched;
    uint64_t owner_unconfirmed;
    uint64_t decoys;
    uint64_t ttl_decoys;
    uint64_t owner_unresolved;
    uint64_t confirm_rejected[8];
    uint64_t repeated_events[3];
} Metrics;

typedef struct {
    uint32_t magic, command;
    uint64_t revision;
    Settings settings;
} Request;

typedef struct {
    uint32_t magic, error;
    uint64_t revision;
    Settings settings;
    uint32_t engine, engine_error, dns_error, dns_supported;
    uint32_t dns_verified, dns_pending;
    uint64_t qpc_frequency;
    Metrics metrics;
    wchar_t events[3072];
} Reply;

_Static_assert(sizeof(Request) < 65536 && sizeof(Reply) < 65536, "IPC size");

BOOL equal_text(const wchar_t *a, const wchar_t *b);
const wchar_t *basename_w(const wchar_t *path);
BOOL ends_exe(const wchar_t *s);
BOOL normalize_path(const wchar_t *path, wchar_t out[RULE_PATH]);
BOOL selected_path(const wchar_t *path, wchar_t out[RULE_PATH]);
BOOL rule_matches(const Rule *rule, const wchar_t *path);
void settings_default(Settings *settings);
BOOL settings_valid(const Settings *settings);
BOOL settings_have_rules(const Settings *settings);
BOOL discord_executable(const wchar_t *path);
BOOL settings_discord_enabled(const Settings *settings);
BOOL same_guid(const GUID *a, const GUID *b);
uint64_t ticks_now(void);
uint64_t ticks_frequency(void);
uint64_t file_time(FILETIME time);
BOOL program_files_path(const wchar_t *folder, const wchar_t *leaf, wchar_t out[MAX_PATH]);
BOOL app_path(const wchar_t *leaf, wchar_t out[MAX_PATH]);
BOOL module_path(wchar_t out[MAX_PATH]);
BOOL protected_directory(BOOL create);
DWORD read_state(const wchar_t *name, void *data, DWORD size);
DWORD write_state(const wchar_t *name, const void *data, DWORD size);
void read_events(wchar_t *output, DWORD count);
void log_event(const wchar_t *event, DWORD code);
BOOL is_elevated(void);
BOOL token_user_sid(wchar_t *value, size_t count);
BOOL launch_elevated(HWND owner, const wchar_t *command, BOOL wait, DWORD *result);

int service_dispatch(void);
DWORD service_client(const Request *request, Reply *reply);
DWORD setup_apply(const wchar_t *controller, BOOL uninstall);
int ui_main(BOOL background);
#endif
