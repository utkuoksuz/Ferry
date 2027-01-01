#include "ui.h"
#include "setup.h"
#include <shellapi.h>
#include <objbase.h>
#include <strsafe.h>
#include <stdlib.h>
#include <wchar.h>

#define TRAY_MESSAGE (WM_APP + 1)
#define UI_COMPLETE (WM_APP + 2)
#define UI_OPEN (WM_APP + 3)
#define TIMER_STATUS 1
#define WINDOW_MARKER L"Ferry.Service.Main"
#define PREFS_KEY L"Software\\Ferry"
#define NOTIFY_GUID {0xc524e6a4,0xf1fd,0x4b0c,{0x9d,0x11,0xd5,0x8a,0x98,0xc9,0xf2,0x54}}

enum TrayCommand { OPEN_UI = 2000, TOGGLE_ENGINE, RESTART_SERVICE, EXIT_UI, STOP_EXIT,
    REPAIR, APP_TOGGLE = 2100 };
enum AppCommand { APP_PROPERTIES = 2200, APP_REMOVE };
enum AddCommand { ADD_BROWSE = 2300, ADD_RUNNING };
enum JobAction { JOB_QUIET, JOB_EDIT, JOB_LOGS, JOB_EXPORT, JOB_VERIFY_DNS, JOB_STOP };

typedef struct {
    HWND window;
    Request request;
    Reply reply;
    DWORD transport_error;
    enum JobAction action;
    BOOL sync_startup;
} Job;

typedef struct {
    wchar_t path[RULE_PATH];
    wchar_t name[128];
    BOOL running;
} AppRow;

static struct {
    HWND window, list;
    HIMAGELIST images;
    HICON tray_icons[3];
    HFONT heading;
    UINT taskbar_created;
    Reply status;
    AppRow apps[MAX_RULES];
    uint64_t shown_revision;
    UINT last_dpi;
    DWORD service_error;
    BOOL online, pending, editing, updating, minimize, background, tray_present, modal;
} ui;

static void toggle_engine(void);
static void show_window(void);

static DWORD preferences(BOOL set, BOOL *minimize)
{
    if (set) {
        HKEY key;
        DWORD error = RegCreateKeyExW(HKEY_CURRENT_USER, PREFS_KEY, 0, NULL, 0,
            KEY_SET_VALUE, NULL, &key, NULL);
        if (error) return error;
        DWORD value = *minimize != FALSE;
        error = RegSetValueExW(key, L"MinimizeToTray", 0, REG_DWORD, (BYTE *)&value, sizeof value);
        RegCloseKey(key);
        return error;
    }
    DWORD value = 1, size = sizeof value;
    DWORD error = RegGetValueW(HKEY_CURRENT_USER, PREFS_KEY, L"MinimizeToTray",
        RRF_RT_REG_DWORD, NULL, &value, &size);
    *minimize = value != 0;
    return error == ERROR_FILE_NOT_FOUND ? ERROR_SUCCESS : error;
}

static void set_minimize(BOOL enabled)
{
    DWORD error = preferences(TRUE, &enabled);
    if (error) ui_error(ui.window, L"Couldn't save the tray preference", error);
    else ui.minimize = enabled;
    CheckDlgButton(ui.window, UI_TRAY, ui.minimize ? BST_CHECKED : BST_UNCHECKED);
}

static HICON state_icon(COLORREF badge)
{
    /* Draw a small state mark over the product icon at notification-area size. */
    HICON base = LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(1), IMAGE_ICON,
        16, 16, LR_DEFAULTCOLOR);
    if (!base) return NULL;
    if (!badge) return base;
    BITMAPINFO info = {.bmiHeader = {.biSize = sizeof(BITMAPINFOHEADER),
        .biWidth = 16, .biHeight = -16, .biPlanes = 1, .biBitCount = 32}};
    DWORD *pixels;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP color = dc ? CreateDIBSection(dc, &info, DIB_RGB_COLORS, (void **)&pixels, NULL, 0) : NULL;
    const BYTE mask_bits[32] = {0};
    HBITMAP mask = color ? CreateBitmap(16, 16, 1, 1, mask_bits) : NULL;
    HICON result = NULL;
    if (mask) {
        HGDIOBJ previous = SelectObject(dc, color);
        ZeroMemory(pixels, 16 * 16 * sizeof *pixels);
        DrawIconEx(dc, 0, 0, base, 16, 16, 0, NULL, DI_NORMAL);
        GdiFlush();
        DWORD bgra = 0xff000000u | (DWORD)GetRValue(badge) << 16 |
            (DWORD)GetGValue(badge) << 8 | GetBValue(badge);
        for (int y = 8; y < 16; ++y) for (int x = 8; x < 16; ++x) {
            int distance = (x - 12) * (x - 12) + (y - 12) * (y - 12);
            if (distance <= 13) pixels[y * 16 + x] = distance <= 9 ? bgra : 0xfff5f5f5u;
        }
        SelectObject(dc, previous);
        ICONINFO icon = {.fIcon = TRUE, .hbmMask = mask, .hbmColor = color};
        result = CreateIconIndirect(&icon);
    }
    if (mask) DeleteObject(mask);
    if (color) DeleteObject(color);
    if (dc) DeleteDC(dc);
    if (!result) return base;
    DestroyIcon(base);
    return result;
}

static const wchar_t *status_text(void)
{
    if (ui.online) {
        switch (ui.status.engine) {
            case ENGINE_ACTIVE: return L"Active";
            case ENGINE_OFF: return L"Disabled";
            case ENGINE_PAUSED: return L"No enabled applications";
            case ENGINE_ERROR: return L"Engine error";
        }
    }
    if (ui.service_error == ERROR_SERVICE_NOT_ACTIVE) return L"Service stopped";
    if (ui.service_error == ERROR_ACCESS_DENIED) return L"Access denied";
    if (ui.service_error == ERROR_SERVICE_DOES_NOT_EXIST) return L"Service missing";
    return ui.service_error ? L"Service unavailable" : L"Connecting…";
}

static void update_tray(void)
{
    NOTIFYICONDATAW tray = {.cbSize = sizeof tray, .hWnd = ui.window, .uID = 1,
        .uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP | NIF_GUID,
        .uCallbackMessage = TRAY_MESSAGE, .guidItem = NOTIFY_GUID};
    unsigned state = ui.online && ui.status.engine == ENGINE_ACTIVE ? 0 :
        (ui.online && ui.status.engine != ENGINE_ERROR) ||
        ui.service_error == ERROR_SERVICE_NOT_ACTIVE ? 1 : 2;
    tray.hIcon = ui.tray_icons[state];
    StringCchPrintfW(tray.szTip, ARRAYSIZE(tray.szTip), L"Ferry — %ls", status_text());
    ui.tray_present = Shell_NotifyIconW(ui.tray_present ? NIM_MODIFY : NIM_ADD, &tray);
    if (ui.tray_present) {
        tray.uVersion = NOTIFYICON_VERSION_4;
        Shell_NotifyIconW(NIM_SETVERSION, &tray);
    }
}

static void remove_tray(void)
{
    NOTIFYICONDATAW tray = {.cbSize = sizeof tray, .hWnd = ui.window, .uID = 1,
        .uFlags = NIF_GUID, .guidItem = NOTIFY_GUID};
    Shell_NotifyIconW(NIM_DELETE, &tray);
}

static const wchar_t *dns_text(void)
{
    if (!ui.online) return L"";
    if (ui.status.dns_pending) return L"Restore pending";
    if (!ui.status.dns_supported) return L"Windows version unsupported";
    if (ui.status.dns_error) return L"Configuration error";
    if (ui.status.settings.doh && ui.status.dns_verified) return L"Verified";
    if (ui.status.settings.doh) return L"Waiting for adapter";
    return L"";
}

static void update_label(int id, const wchar_t *text)
{
    wchar_t current[128] = L"";
    GetDlgItemTextW(ui.window, id, current, ARRAYSIZE(current));
    if (wcscmp(current, text)) SetDlgItemTextW(ui.window, id, text);
}

static void update_controls(void)
{
    BOOL ready = ui.online && !ui.editing;
    update_label(UI_STATE, status_text());
    update_label(UI_DNS_STATE, dns_text());
    CheckDlgButton(ui.window, UI_DPI, ui.status.settings.enabled ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(ui.window, UI_START, ui.status.settings.autostart ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(ui.window, UI_DOH, ui.status.settings.doh ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(ui.window, UI_TRAY, ui.minimize ? BST_CHECKED : BST_UNCHECKED);
    EnableWindow(GetDlgItem(ui.window, UI_DPI), ready || ui.service_error == ERROR_SERVICE_NOT_ACTIVE);
    EnableWindow(GetDlgItem(ui.window, UI_START), ready);
    EnableWindow(GetDlgItem(ui.window, UI_DOH), ready && ui.status.dns_supported);
    EnableWindow(GetDlgItem(ui.window, UI_ADD), ready && ui.status.settings.count < MAX_RULES);
    EnableWindow(ui.list, ready);
    EnableWindow(GetDlgItem(ui.window, UI_LOGS), ready);
    EnableWindow(GetDlgItem(ui.window, UI_SETTINGS), !ui.editing);
}

static void columns(void)
{
    RECT area;
    GetClientRect(ui.list, &area);
    UINT dpi = GetDpiForWindow(ui.window);
    int width = area.right;
    int menu = MulDiv(30, dpi, 96);
    int status = MulDiv(76, dpi, 96);
    int sizes[] = {width - status - menu, status, menu};
    if (Header_GetItemCount(ListView_GetHeader(ui.list)) == 0) {
        ui_column(ui.list, 0, L"Application", sizes[0]);
        ui_column(ui.list, 1, L"Status", sizes[1]);
        ui_column(ui.list, 2, L"Menu", sizes[2]);
        LVCOLUMNW alignment = {.mask = LVCF_FMT, .fmt = LVCFMT_CENTER};
        ListView_SetColumn(ui.list, 2, &alignment);
    } else for (int i = 0; i < 3; ++i)
        ListView_SetColumnWidth(ui.list, i, sizes[i]);
}

static void refresh_rows(void)
{
    if (!IsWindowVisible(ui.window)) return;
    const Settings *s = &ui.status.settings;
    int selected = ListView_GetNextItem(ui.list, -1, LVNI_SELECTED);
    UINT dpi = GetDpiForWindow(ui.window);
    BOOL rebuild = ui.shown_revision != ui.status.revision || dpi != ui.last_dpi ||
        ListView_GetItemCount(ui.list) != (int)s->count;
    size_t count;
    RunningApp *apps = ui_processes(&count);
    AppRow next[MAX_RULES] = {0};
    for (DWORD i = 0; i < s->count; ++i) {
        const Rule *r = &s->rules[i];
        if (apps) ui_find_image(r, apps, count, next[i].path, &next[i].running);
        else if (r->kind == RULE_PATH_EXACT) StringCchCopyW(next[i].path, RULE_PATH, r->match);
        if (!equal_text(ui.apps[i].path, next[i].path)) rebuild = TRUE;
        if (rebuild)
            ui_friendly_name(*next[i].path ? next[i].path : r->match, next[i].name);
        else
            StringCchCopyW(next[i].name, ARRAYSIZE(next[i].name), ui.apps[i].name);
    }
    free(apps);

    ui.updating = TRUE;
    if (rebuild) {
        SendMessageW(ui.list, WM_SETREDRAW, FALSE, 0);
        ListView_DeleteAllItems(ui.list);
        int pixels = GetSystemMetricsForDpi(SM_CXSMICON, dpi);
        HIMAGELIST images = ImageList_Create(pixels, pixels, ILC_COLOR32 | ILC_MASK, MAX_RULES, 0);
        ListView_SetImageList(ui.list, images, LVSIL_SMALL);
        if (ui.images) ImageList_Destroy(ui.images);
        ui.images = images;
        for (DWORD i = 0; i < s->count; ++i) {
            const Rule *r = &s->rules[i];
            if (!*next[i].name) ui_friendly_name(*next[i].path ? next[i].path : r->match, next[i].name);
            HICON icon = ui_app_icon(next[i].path);
            int image = ui.images && icon ? ImageList_AddIcon(ui.images, icon) : -1;
            if (icon) DestroyIcon(icon);
            LVITEMW row = {.mask = LVIF_TEXT | LVIF_IMAGE, .iItem = (int)i, .iImage = image,
                .pszText = next[i].name};
            ListView_InsertItem(ui.list, &row);
            ListView_SetCheckState(ui.list, (int)i, r->enabled);
            ListView_SetItemText(ui.list, (int)i, 1, next[i].running ? L"Running" : L"Stopped");
            ListView_SetItemText(ui.list, (int)i, 2, L"...");
        }
        if (selected >= 0 && selected < (int)s->count)
            ListView_SetItemState(ui.list, selected, LVIS_SELECTED | LVIS_FOCUSED,
                LVIS_SELECTED | LVIS_FOCUSED);
        columns();
        SendMessageW(ui.list, WM_SETREDRAW, TRUE, 0);
        InvalidateRect(ui.list, NULL, TRUE);
    } else {
        for (DWORD i = 0; i < s->count; ++i)
            if (ui.apps[i].running != next[i].running)
                ListView_SetItemText(ui.list, (int)i, 1, next[i].running ? L"Running" : L"Stopped");
    }
    memcpy(ui.apps, next, sizeof ui.apps);
    ui.shown_revision = ui.status.revision;
    ui.last_dpi = dpi;
    ui.updating = FALSE;
}

static DWORD WINAPI request_worker(void *data)
{
    Job *job = data;
    job->transport_error = service_client(&job->request, &job->reply);
    if (!PostMessageW(job->window, UI_COMPLETE, 0, (LPARAM)job)) free(job);
    return 0;
}

static BOOL submit(enum Command command, const Settings *settings, enum JobAction action, BOOL sync_startup)
{
    if (ui.pending || (command != CMD_STATUS && !ui.online)) return FALSE;
    Job *job = calloc(1, sizeof *job);
    if (!job) return FALSE;
    job->window = ui.window;
    job->request.magic = REQUEST_MAGIC;
    job->request.command = command;
    job->request.revision = ui.status.revision;
    if (settings) job->request.settings = *settings;
    job->action = action;
    job->sync_startup = sync_startup;
    HANDLE thread = CreateThread(NULL, 0, request_worker, job, 0, NULL);
    if (!thread) {
        free(job);
        return FALSE;
    }
    CloseHandle(thread);
    ui.pending = TRUE;
    ui.editing = action != JOB_QUIET;
    update_controls();
    return TRUE;
}

static void reset_checks(void)
{
    ui.updating = TRUE;
    DWORD rows = (DWORD)ListView_GetItemCount(ui.list);
    for (DWORD i = 0; i < rows && i < ui.status.settings.count; ++i) {
        BOOL enabled = ui.status.settings.rules[i].enabled;
        if ((ListView_GetCheckState(ui.list, (int)i) != 0) != enabled)
            ListView_SetCheckState(ui.list, (int)i, enabled);
    }
    ui.updating = FALSE;
    update_controls();
}

static BOOL submit_edit(enum Command command, const Settings *settings, BOOL sync_startup)
{
    if (!submit(command, settings, JOB_EDIT, sync_startup)) {
        reset_checks();
        ui_error(ui.window, L"Couldn't update settings", ui.pending ? ERROR_BUSY : ERROR_SERVICE_NOT_ACTIVE);
        return FALSE;
    }
    return TRUE;
}

static void completed(Job *job)
{
    ui.pending = ui.editing = FALSE;
    ui.service_error = job->transport_error;
    if (!job->transport_error) {
        BOOL denied = job->reply.error == ERROR_ACCESS_DENIED && !job->reply.revision;
        ui.online = !denied;
        if (denied) ui.service_error = ERROR_ACCESS_DENIED;
        else ui.status = job->reply;
    } else
        ui.online = FALSE;
    DWORD error = job->transport_error ? job->transport_error : job->reply.error;
    if (job->sync_startup && ui.online &&
        ui.status.settings.autostart == job->request.settings.autostart) {
        DWORD result = update_startup(ui.status.settings.autostart);
        if (result && !error) error = result;
    }
    if (!ui.modal) refresh_rows();
    reset_checks();
    update_tray();
    if (error && job->action != JOB_QUIET)
        ui_error(ui.window, L"Ferry couldn't complete the request", error);
    else if (job->action == JOB_VERIFY_DNS) {
        wchar_t message[160];
        if (job->reply.dns_verified)
            StringCchPrintfW(message, ARRAYSIZE(message), L"Cloudflare DoH verified on %u selected adapter(s).",
                job->reply.dns_verified);
        else
            StringCchCopyW(message, ARRAYSIZE(message), L"No selected adapter is connected.");
        MessageBoxW(ui.window, message, L"Cloudflare DoH", MB_OK | MB_ICONINFORMATION);
    } else if (job->action == JOB_STOP)
        DestroyWindow(ui.window);
    else if (job->action == JOB_LOGS || job->action == JOB_EXPORT) {
        ui.modal = TRUE;
        if (job->action == JOB_LOGS) ui_logs(ui.window, &job->reply);
        else ui_export(ui.window, &job->reply);
        ui.modal = FALSE;
    }
    free(job);
}

static void add_path(const wchar_t *path, Settings *settings)
{
    if (settings->count >= MAX_RULES) {
        ui_error(ui.window, L"The application list is full", ERROR_TOO_MANY_NAMES);
        return;
    }
    for (DWORD i = 0; i < settings->count; ++i) {
        const Rule *r = &settings->rules[i];
        if ((r->kind == RULE_PATH_EXACT && equal_text(path, r->match)) ||
            (r->kind == RULE_NAME_EXACT && equal_text(basename_w(path), r->match))) {
            MessageBoxW(ui.window, L"This executable already has a matching rule.",
                PRODUCT, MB_OK | MB_ICONINFORMATION);
            return;
        }
    }
    Rule *rule = &settings->rules[settings->count++];
    rule->kind = RULE_PATH_EXACT;
    rule->enabled = 1;
    StringCchCopyW(rule->match, RULE_PATH, path);
}

static void add_menu(void)
{
    if (!ui.online || ui.editing) return;
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, ADD_BROWSE, L"Browse…");
    AppendMenuW(menu, MF_STRING, ADD_RUNNING, L"Running applications…");
    RECT rect;
    GetWindowRect(GetDlgItem(ui.window, UI_ADD), &rect);
    UINT command = TrackPopupMenuEx(menu, TPM_RETURNCMD | TPM_RIGHTALIGN,
        rect.right, rect.bottom, ui.window, NULL);
    DestroyMenu(menu);
    if (!command) return;
    Settings settings = ui.status.settings;
    wchar_t path[RULE_PATH];
    ui.modal = TRUE;
    BOOL selected = command == ADD_RUNNING ? ui_running(ui.window, path) : ui_browse(ui.window, path);
    ui.modal = FALSE;
    if (!selected) return;
    add_path(path, &settings);
    if (settings.count != ui.status.settings.count) submit_edit(CMD_APPLY, &settings, FALSE);
}

static void handle_drop(HDROP drop)
{
    if (ui.online && !ui.editing) {
        Settings settings = ui.status.settings;
        UINT n = DragQueryFileW(drop, 0xffffffffu, NULL, 0);
        BOOL invalid = FALSE;
        for (UINT i = 0; i < n && settings.count < MAX_RULES; ++i) {
            wchar_t input[RULE_PATH], path[RULE_PATH];
            if (DragQueryFileW(drop, i, NULL, 0) >= ARRAYSIZE(input) ||
                !DragQueryFileW(drop, i, input, ARRAYSIZE(input)) || !ui_resolve(input, path)) {
                invalid = TRUE;
                continue;
            }
            add_path(path, &settings);
        }
        if (settings.count != ui.status.settings.count) submit_edit(CMD_APPLY, &settings, FALSE);
        if (invalid) ui_error(ui.window, L"Couldn't resolve one or more executables", ERROR_BAD_EXE_FORMAT);
    }
    DragFinish(drop);
}

static void app_menu(int row, POINT point)
{
    if (row < 0 || (DWORD)row >= ui.status.settings.count || !ui.online || ui.editing) return;
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, APP_PROPERTIES, L"Properties…");
    AppendMenuW(menu, MF_STRING, APP_REMOVE, L"Remove");
    UINT command = TrackPopupMenuEx(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, point.x, point.y, ui.window, NULL);
    DestroyMenu(menu);
    if (!command) return;

    Settings settings = ui.status.settings;
    Rule *rule = &settings.rules[row];
    if (command == APP_REMOVE) {
        memmove(rule, rule + 1, (settings.count - (DWORD)row - 1) * sizeof *rule);
        ZeroMemory(&settings.rules[--settings.count], sizeof *rule);
    } else {
        ui.modal = TRUE;
        BOOL change = ui_properties(ui.window, rule, ui.apps[row].path, ui.apps[row].running);
        ui.modal = FALSE;
        if (!change) return;
        if (rule->kind == RULE_PATH_EXACT) {
            const wchar_t *name = basename_w(rule->match);
            memmove(rule->match, name, (wcslen(name) + 1) * sizeof(wchar_t));
            rule->kind = RULE_NAME_EXACT;
        } else {
            wchar_t path[RULE_PATH];
            if (!selected_path(ui.apps[row].path, path)) {
                ui_error(ui.window, L"Couldn't open the executable", ERROR_FILE_NOT_FOUND);
                return;
            }
            StringCchCopyW(rule->match, RULE_PATH, path);
            rule->kind = RULE_PATH_EXACT;
        }
        if (!settings_valid(&settings)) {
            ui_error(ui.window, L"Couldn't change the matching rule", ERROR_ALREADY_EXISTS);
            return;
        }
    }
    submit_edit(CMD_APPLY, &settings, FALSE);
}

static void toggle_rule(int row, BOOL enabled)
{
    if (row < 0 || (DWORD)row >= ui.status.settings.count || !ui.online || ui.editing) return;
    Settings settings = ui.status.settings;
    if (settings.rules[row].enabled == (uint32_t)enabled) return;
    settings.rules[row].enabled = enabled;
    submit_edit(CMD_APPLY, &settings, FALSE);
}

static void elevated_operation(const wchar_t *arguments)
{
    DWORD result = 0;
    if (!launch_elevated(ui.window, arguments, TRUE, &result)) {
        DWORD error = GetLastError();
        if (error != ERROR_CANCELLED) ui_error(ui.window, L"Couldn't start the elevated operation", error);
        return;
    }
    if (!result) submit(CMD_STATUS, NULL, JOB_QUIET, FALSE);
}

static BOOL install_command(HWND owner, DWORD *result)
{
    wchar_t sid[CONTROLLER_CHARS], command[CONTROLLER_CHARS + 16];
    return token_user_sid(sid, ARRAYSIZE(sid)) &&
        SUCCEEDED(StringCchPrintfW(command, ARRAYSIZE(command), L"--install %ls", sid)) &&
        launch_elevated(owner, command, TRUE, result);
}

static void toggle_engine(void)
{
    if (!ui.online && ui.service_error == ERROR_SERVICE_NOT_ACTIVE) {
        elevated_operation(L"--start-service");
        return;
    }
    Settings settings = ui.status.settings;
    settings.enabled = !settings.enabled;
    submit_edit(CMD_APPLY, &settings, FALSE);
}

static BOOL dns_consent(HWND owner)
{
    return MessageBoxW(owner,
        L"Enable Cloudflare DNS over HTTPS on the selected adapters?\n\n"
        L"This system-wide change affects DNS for every application using Windows DNS on those adapters. "
        L"DNS queries may fail if Cloudflare cannot be reached. Ferry saves the current settings for restoration.",
        L"Cloudflare DoH", MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) == IDYES;
}

static void open_settings(void)
{
    ui.modal = TRUE;
    Advanced value = {.settings = ui.status.settings, .minimize = ui.minimize, .connected = ui.online};
    BOOL changed = ui_advanced(ui.window, &value);
    ui.modal = FALSE;
    if (!changed) return;
    if (value.uninstall) {
        if (MessageBoxW(ui.window, L"Uninstall Ferry and restore its DNS changes?",
            PRODUCT, MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) == IDYES) {
            DWORD result;
            if (launch_elevated(ui.window, L"--uninstall", TRUE, &result)) {
                if (!result) {
                    clear_ui_preferences();
                    DestroyWindow(ui.window);
                }
            } else if (GetLastError() != ERROR_CANCELLED) {
                ui_error(ui.window, L"Couldn't start uninstallation", GetLastError());
            }
        }
    } else if (value.verify_dns) {
        submit(CMD_VERIFY_DNS, NULL, JOB_VERIFY_DNS, FALSE);
    } else if (value.export) {
        submit(CMD_LOG, NULL, JOB_EXPORT, FALSE);
    } else if (value.restore) {
        if (MessageBoxW(ui.window, L"Restore default application rules, bypass strategy, and DNS settings?",
            PRODUCT, MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) == IDYES) {
            Settings defaults;
            settings_default(&defaults);
            if (submit_edit(CMD_RESTORE_DEFAULTS, &defaults, TRUE)) set_minimize(TRUE);
        }
    } else {
        if (value.minimize != ui.minimize) set_minimize(value.minimize);
        if (ui.online && memcmp(&value.settings, &ui.status.settings, sizeof value.settings)) {
            BOOL dns_change = value.settings.doh != ui.status.settings.doh ||
                value.settings.adapter_count != ui.status.settings.adapter_count ||
                memcmp(value.settings.adapters, ui.status.settings.adapters, sizeof value.settings.adapters);
            if (!dns_change || !value.settings.doh || dns_consent(ui.window))
                submit_edit(dns_change ? CMD_DNS : CMD_APPLY, &value.settings,
                    value.settings.autostart != ui.status.settings.autostart);
        }
    }
}

static void toggle_doh(void)
{
    Settings settings = ui.status.settings;
    settings.doh = !settings.doh;
    if (settings.doh && !settings.adapter_count) {
        reset_checks();
        MessageBoxW(ui.window, L"Select the adapters in Settings first.", L"Cloudflare DoH",
            MB_OK | MB_ICONINFORMATION);
        open_settings();
        return;
    }
    if (!settings.doh || dns_consent(ui.window)) submit_edit(CMD_DNS, &settings, FALSE);
    else reset_checks();
}

static void tray_menu(POINT point)
{
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    wchar_t status[120];
    StringCchPrintfW(status, ARRAYSIZE(status), L"Service · %ls", status_text());
    AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, status);
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING, OPEN_UI, L"Open Ferry");
    AppendMenuW(menu, MF_STRING | (ui.online && !ui.editing ? 0 : MF_GRAYED), TOGGLE_ENGINE,
        ui.status.settings.enabled ? L"Disable DPI bypass" : L"Enable DPI bypass");
    if (ui.online && ui.status.settings.count) {
        HMENU apps = CreatePopupMenu();
        if (apps) {
            for (DWORD i = 0; i < ui.status.settings.count; ++i) {
                const Rule *rule = &ui.status.settings.rules[i];
                wchar_t name[128];
                StringCchCopyW(name, ARRAYSIZE(name), *ui.apps[i].name ? ui.apps[i].name : basename_w(rule->match));
                /* Ampersands in executable names must not become accelerators. */
                for (wchar_t *p = name; *p; ++p) if (*p == L'&') *p = L'＆';
                AppendMenuW(apps, MF_STRING | (rule->enabled ? MF_CHECKED : 0), APP_TOGGLE + i, name);
            }
            AppendMenuW(menu, MF_POPUP | (ui.editing ? MF_GRAYED : 0), (UINT_PTR)apps, L"Applications");
        }
    }
    AppendMenuW(menu, MF_STRING, ui.service_error == ERROR_SERVICE_DOES_NOT_EXIST ? REPAIR : RESTART_SERVICE,
        ui.service_error == ERROR_SERVICE_DOES_NOT_EXIST ? L"Repair installation…" :
        ui.online ? L"Restart service…" : L"Start service…");
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING, EXIT_UI, L"Exit UI");
    AppendMenuW(menu, MF_STRING | (ui.online && !ui.editing ? 0 : MF_GRAYED), STOP_EXIT, L"Stop service and exit");
    SetForegroundWindow(ui.window);
    UINT command = TrackPopupMenuEx(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, point.x, point.y, ui.window, NULL);
    DestroyMenu(menu);
    PostMessageW(ui.window, WM_NULL, 0, 0);
    switch (command) {
        case OPEN_UI: show_window(); break;
        case TOGGLE_ENGINE: toggle_engine(); break;
        case RESTART_SERVICE: elevated_operation(ui.online ? L"--restart-service" : L"--start-service"); break;
        case REPAIR: {
            DWORD result;
            if (install_command(ui.window, &result) && !result) submit(CMD_STATUS, NULL, JOB_QUIET, FALSE);
            break;
        }
        case EXIT_UI: DestroyWindow(ui.window); break;
        case STOP_EXIT:
            if (!submit(CMD_STOP, NULL, JOB_STOP, FALSE)) ui_error(ui.window, L"Couldn't stop the service", ERROR_BUSY);
            break;
        default:
            if (command >= APP_TOGGLE && command < APP_TOGGLE + ui.status.settings.count) {
                DWORD row = command - APP_TOGGLE;
                toggle_rule((int)row, !ui.status.settings.rules[row].enabled);
            }
    }
}

static void status_timer(DWORD milliseconds)
{
    SetTimer(ui.window, TIMER_STATUS, milliseconds, NULL);
}

static void show_window(void)
{
    ShowWindow(ui.window, IsIconic(ui.window) ? SW_RESTORE : SW_SHOW);
    SetForegroundWindow(ui.window);
    refresh_rows();
    status_timer(5000);
    submit(CMD_STATUS, NULL, JOB_QUIET, FALSE);
}

static void headings(void)
{
    HFONT original = (HFONT)SendMessageW(ui.window, WM_GETFONT, 0, 0);
    LOGFONTW font;
    if (!original || !GetObjectW(original, sizeof font, &font)) return;
    font.lfWeight = FW_SEMIBOLD;
    HFONT bold = CreateFontIndirectW(&font);
    if (!bold) return;
    const int ids[] = {UI_HEADING, UI_APPS_HEADER, UI_NETWORK, UI_PREFS};
    for (size_t i = 0; i < ARRAYSIZE(ids); ++i)
        SendDlgItemMessageW(ui.window, ids[i], WM_SETFONT, (WPARAM)bold, TRUE);
    if (ui.heading) DeleteObject(ui.heading);
    ui.heading = bold;
}

static void center_window(HWND window)
{
    RECT rect;
    GetWindowRect(window, &rect);
    POINT pointer;
    GetCursorPos(&pointer);
    MONITORINFO monitor = {.cbSize = sizeof monitor};
    if (GetMonitorInfoW(MonitorFromPoint(pointer, MONITOR_DEFAULTTONEAREST), &monitor)) {
        RECT area = monitor.rcWork;
        SetWindowPos(window, NULL, (area.left + area.right - (rect.right - rect.left)) / 2,
            (area.top + area.bottom - (rect.bottom - rect.top)) / 2, 0, 0,
            SWP_NOZORDER | SWP_NOSIZE | SWP_NOACTIVATE);
    }
}

static INT_PTR list_notification(NMHDR *notice)
{
    if (notice->idFrom != UI_APPS || ui.updating) return FALSE;
    if (notice->code == LVN_ITEMCHANGED) {
        const NMLISTVIEW *item = (const void *)notice;
        UINT changed = (item->uNewState ^ item->uOldState) & LVIS_STATEIMAGEMASK;
        if (changed && (item->uChanged & LVIF_STATE) && item->iItem >= 0)
            toggle_rule(item->iItem, ((item->uNewState & LVIS_STATEIMAGEMASK) >> 12) == 2);
    } else if (notice->code == NM_CLICK || notice->code == NM_DBLCLK || notice->code == NM_RCLICK) {
        const NMITEMACTIVATE *item = (const void *)notice;
        if ((notice->code != NM_CLICK || item->iSubItem == 2) && item->iItem >= 0) {
            POINT point = item->ptAction;
            ClientToScreen(ui.list, &point);
            app_menu(item->iItem, point);
        }
    }
    return FALSE;
}

static INT_PTR CALLBACK main_proc(HWND window, UINT message, WPARAM w, LPARAM l)
{
    if (ui.taskbar_created && message == ui.taskbar_created) {
        ui.tray_present = FALSE;
        update_tray();
        return TRUE;
    }
    switch (message) {
        case WM_INITDIALOG:
            ui.window = window;
            ui.list = GetDlgItem(window, UI_APPS);
            SetPropW(window, WINDOW_MARKER, (HANDLE)(UINT_PTR)1);
            ui.taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");
            DragAcceptFiles(window, TRUE);
            ListView_SetExtendedListViewStyle(ui.list, LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT |
                LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP);
            columns();
            SetDlgItemTextW(window, UI_VERSION, L"v" VERSION);
            SendMessageW(window, WM_SETICON, ICON_BIG, (LPARAM)LoadIconW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(1)));
            ui.tray_icons[0] = state_icon(RGB(17, 125, 68));
            ui.tray_icons[1] = state_icon(RGB(113, 113, 122));
            ui.tray_icons[2] = state_icon(RGB(181, 72, 46));
            SendMessageW(window, WM_SETICON, ICON_SMALL, (LPARAM)ui.tray_icons[1]);
            ui_theme(window);
            headings();
            update_controls();
            center_window(window);
            update_tray();
            status_timer(ui.background ? 15000 : 5000);
            submit(CMD_STATUS, NULL, JOB_QUIET, FALSE);
            return TRUE;
        case WM_TIMER:
            if (w == TIMER_STATUS && !ui.modal) submit(CMD_STATUS, NULL, JOB_QUIET, FALSE);
            return TRUE;
        case UI_COMPLETE:
            completed((Job *)l);
            return TRUE;
        case UI_OPEN:
            show_window();
            return TRUE;
        case WM_DROPFILES:
            handle_drop((HDROP)w);
            return TRUE;
        case WM_SETTINGCHANGE: case WM_THEMECHANGED: case WM_SYSCOLORCHANGE:
            ui_theme(window);
            return FALSE;
        case WM_DPICHANGED:
            /* Let the PerMonitorV2 dialog manager resize the frame and controls. */
            PostMessageW(window, UI_DPI_LAYOUT, 0, 0);
            return FALSE;
        case UI_DPI_LAYOUT:
            headings();
            refresh_rows();
            return TRUE;
        case WM_NOTIFY:
            if (ui_custom_draw(window, (NMHDR *)l)) return TRUE;
            return list_notification((NMHDR *)l);
        case WM_DRAWITEM:
            if (w == UI_DIVIDER1 || w == UI_DIVIDER2 || w == UI_DIVIDER3)
                return ui_draw_divider((const DRAWITEMSTRUCT *)l);
            return FALSE;
        case WM_CONTEXTMENU:
            if ((HWND)w == ui.list && l == (LPARAM)-1) {
                int row = ListView_GetNextItem(ui.list, -1, LVNI_SELECTED);
                RECT rect;
                if (row >= 0 && ListView_GetItemRect(ui.list, row, &rect, LVIR_BOUNDS)) {
                    POINT screen = {rect.left + 16, rect.bottom};
                    ClientToScreen(ui.list, &screen);
                    app_menu(row, screen);
                }
                return TRUE;
            }
            return FALSE;
        case TRAY_MESSAGE:
            if (LOWORD(l) == NIN_SELECT || LOWORD(l) == NIN_KEYSELECT ||
                LOWORD(l) == WM_LBUTTONDBLCLK) show_window();
            else if (LOWORD(l) == WM_CONTEXTMENU) {
                POINT point = {(short)LOWORD(w), (short)HIWORD(w)};
                tray_menu(point);
            }
            return TRUE;
        case WM_COMMAND:
            switch (LOWORD(w)) {
                case UI_DPI: toggle_engine(); return TRUE;
                case UI_ADD: add_menu(); return TRUE;
                case UI_DOH: toggle_doh(); return TRUE;
                case UI_START: {
                    Settings settings = ui.status.settings;
                    settings.autostart = !settings.autostart;
                    submit_edit(CMD_APPLY, &settings, TRUE);
                    return TRUE;
                }
                case UI_TRAY:
                    set_minimize(IsDlgButtonChecked(window, UI_TRAY) == BST_CHECKED);
                    return TRUE;
                case UI_SETTINGS: open_settings(); return TRUE;
                case UI_LOGS: submit(CMD_LOG, NULL, JOB_LOGS, FALSE); return TRUE;
                case IDCANCEL: SendMessageW(window, WM_CLOSE, 0, 0); return TRUE;
            }
            return FALSE;
        case WM_CLOSE:
            if (ui.minimize && ui.tray_present) {
                ShowWindow(window, SW_HIDE);
                status_timer(15000);
            } else
                DestroyWindow(window);
            return TRUE;
        case WM_DESTROY:
            KillTimer(window, TIMER_STATUS);
            remove_tray();
            RemovePropW(window, WINDOW_MARKER);
            if (ui.images) ImageList_Destroy(ui.images);
            if (ui.heading) DeleteObject(ui.heading);
            for (size_t i = 0; i < ARRAYSIZE(ui.tray_icons); ++i)
                if (ui.tray_icons[i]) DestroyIcon(ui.tray_icons[i]);
            PostQuitMessage(0);
            return TRUE;
        case WM_CTLCOLORDLG: case WM_CTLCOLORSTATIC: case WM_CTLCOLORBTN:
            return ui_colors(message, w, l);
    }
    return FALSE;
}

static BOOL CALLBACK open_existing(HWND window, LPARAM unused)
{
    (void)unused;
    if (GetPropW(window, WINDOW_MARKER)) {
        PostMessageW(window, UI_OPEN, 0, 0);
        return FALSE;
    }
    return TRUE;
}

int ui_main(BOOL background)
{
    INITCOMMONCONTROLSEX controls = {.dwSize = sizeof controls,
        .dwICC = ICC_STANDARD_CLASSES | ICC_LISTVIEW_CLASSES};
    if (!InitCommonControlsEx(&controls)) return ERROR_DLL_INIT_FAILED;
    HRESULT com = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    if (FAILED(com)) return HRESULT_CODE(com);
    wchar_t self[MAX_PATH], target[MAX_PATH];
    DWORD result = ERROR_SUCCESS;
    if (!module_path(self) || !app_path(EXE_NAME, target) || !equal_text(self, target))
        result = ERROR_ACCESS_DENIED;
    if (!result) {
        HANDLE mutex = CreateMutexW(NULL, FALSE, L"Local\\Ferry.Service.UI");
        DWORD error = GetLastError();
        if (!mutex) result = error;
        else if (error == ERROR_ALREADY_EXISTS) {
            if (!background) EnumWindows(open_existing, 0);
        } else {
            preferences(FALSE, &ui.minimize);
            settings_default(&ui.status.settings);
            ui.background = background;
            ui_init_theme();
            HWND window = CreateDialogParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(DLG_MAIN),
                NULL, main_proc, 0);
            if (!window) result = GetLastError();
            else {
                if (!background || !ui.tray_present) show_window();
                MSG message;
                int received;
                while ((received = GetMessageW(&message, NULL, 0, 0)) > 0) {
                    if (!IsDialogMessageW(window, &message)) {
                        TranslateMessage(&message);
                        DispatchMessageW(&message);
                    }
                }
                if (received < 0) result = GetLastError();
            }
        }
        if (mutex) CloseHandle(mutex);
    }
    CoUninitialize();
    return result;
}
