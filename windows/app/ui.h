#ifndef FERRY_UI_H
#define FERRY_UI_H

#include "ferry.h"
#include <commctrl.h>

#define UI_DPI_LAYOUT (WM_APP + 4)

enum {
    DLG_MAIN = 200,
    DLG_ADVANCED = 201,
    DLG_RUNNING = 202,
    DLG_PROPERTIES = 203,
    DLG_LOGS = 204
};

enum {
    UI_DPI = 1000, UI_STATE, UI_ADD, UI_APPS, UI_NETWORK, UI_DOH, UI_DNS_STATE,
    UI_PREFS, UI_START, UI_TRAY, UI_VERSION, UI_LOGS, UI_SETTINGS,
    UI_DIVIDER1, UI_DIVIDER2, UI_DIVIDER3, UI_APPS_HEADER, UI_HEADING
};

enum {
    ADV_SPLIT = 1101, ADV_REVERSE, ADV_VERBOSE, ADV_ADAPTERS, ADV_START,
    ADV_TRAY, ADV_RESTORE, ADV_UNINSTALL, ADV_EXPORT, ADV_VERIFY,
    ADV_COMPATIBLE, ADV_REVERSE_SPLIT, ADV_CUSTOM, ADV_TLS_DECOY, ADV_DIVIDER,
    ADV_DISCORD_DECOYS,
    RUN_LIST = 1200, PROP_PATH = 1300, PROP_KIND, PROP_RUNNING, PROP_SWITCH,
    LOG_COPIES = 1400, LOG_EXPORT
};

typedef struct {
    wchar_t path[RULE_PATH];
    wchar_t name[128];
} RunningApp;

#define DISCORD_EDITIONS 3
typedef struct {
    const wchar_t *name;
    wchar_t path[RULE_PATH];
} DiscordUpdater;

typedef struct {
    Settings settings;
    BOOL minimize;
    BOOL connected;
    BOOL uninstall;
    BOOL restore;
    BOOL export;
    BOOL verify_dns;
} Advanced;

BOOL ui_browse(HWND owner, wchar_t path[RULE_PATH]);
BOOL ui_running(HWND owner, wchar_t path[RULE_PATH]);
BOOL ui_resolve(const wchar_t *input, wchar_t path[RULE_PATH]);
size_t ui_discord_updaters(DiscordUpdater updaters[DISCORD_EDITIONS]);
RunningApp *ui_processes(size_t *count);
void ui_friendly_name(const wchar_t *path, wchar_t name[128]);
HICON ui_app_icon(const wchar_t *path);
void ui_find_image(const Rule *rule, const RunningApp *apps, size_t count,
    wchar_t path[RULE_PATH], BOOL *running);
BOOL ui_advanced(HWND owner, Advanced *value);
BOOL ui_properties(HWND owner, const Rule *rule, const wchar_t *path, BOOL running);
void ui_logs(HWND owner, const Reply *reply);
void ui_export(HWND owner, const Reply *reply);
void ui_init_theme(void);
void ui_theme(HWND dialog);
INT_PTR ui_colors(UINT message, WPARAM w, LPARAM l);
BOOL ui_custom_draw(HWND dialog, NMHDR *notice);
BOOL ui_draw_divider(const DRAWITEMSTRUCT *item);
void ui_column(HWND list, int column, wchar_t *text, int width);
void ui_error(HWND owner, const wchar_t *action, DWORD code);
#endif
