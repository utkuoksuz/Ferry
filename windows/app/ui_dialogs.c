#define COBJMACROS
#include "ui.h"
#include "dns.h"
#include <commdlg.h>
#include <dwmapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shellapi.h>
#include <strsafe.h>
#include <tlhelp32.h>
#include <uxtheme.h>
#include <stdlib.h>
#include <wchar.h>

static BOOL dark_theme(void)
{
    HIGHCONTRASTW contrast = {.cbSize = sizeof contrast};
    if (SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof contrast, &contrast, 0) &&
        (contrast.dwFlags & HCF_HIGHCONTRASTON)) return FALSE;
    DWORD light = 1, size = sizeof light;
    RegGetValueW(HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        L"AppsUseLightTheme", RRF_RT_REG_DWORD, NULL, &light, &size);
    return !light;
}

static BOOL CALLBACK theme_child(HWND child, LPARAM dark)
{
    wchar_t class_name[32];
    if (GetClassNameW(child, class_name, ARRAYSIZE(class_name))) {
        if (equal_text(class_name, WC_LISTVIEWW)) {
            SetWindowTheme(child, dark ? L"DarkMode_Explorer" : L"Explorer", NULL);
            ListView_SetBkColor(child, dark ? RGB(30, 30, 30) : GetSysColor(COLOR_WINDOW));
            ListView_SetTextBkColor(child, dark ? RGB(30, 30, 30) : GetSysColor(COLOR_WINDOW));
            ListView_SetTextColor(child, dark ? RGB(245, 245, 245) : GetSysColor(COLOR_WINDOWTEXT));
        } else if (equal_text(class_name, L"Button") || equal_text(class_name, L"Edit") ||
                   equal_text(class_name, L"ComboBox"))
            SetWindowTheme(child, dark ? L"DarkMode_Explorer" : NULL, NULL);
    }
    return TRUE;
}

void ui_theme(HWND dialog)
{
    BOOL dark = dark_theme();
    if (FAILED(DwmSetWindowAttribute(dialog, 20, &dark, sizeof dark)))
        DwmSetWindowAttribute(dialog, 19, &dark, sizeof dark);
    EnumChildWindows(dialog, theme_child, dark);
    RedrawWindow(dialog, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
}

INT_PTR ui_colors(UINT message, WPARAM param)
{
    if (!dark_theme()) return FALSE;
    HDC dc = (HDC)param;
    SetTextColor(dc, RGB(241, 241, 241));
    SetBkColor(dc, RGB(32, 32, 32));
    SetDCBrushColor(dc, RGB(32, 32, 32));
    return message == WM_CTLCOLORDLG || message == WM_CTLCOLORSTATIC ||
        message == WM_CTLCOLOREDIT || message == WM_CTLCOLORBTN ||
        message == WM_CTLCOLORLISTBOX ? (INT_PTR)GetStockObject(DC_BRUSH) : FALSE;
}

BOOL ui_draw_divider(const DRAWITEMSTRUCT *item)
{
    if (item->CtlType != ODT_STATIC) return FALSE;
    RECT area = item->rcItem;
    BOOL dark = dark_theme();
    HBRUSH brush = (HBRUSH)GetStockObject(DC_BRUSH);
    COLORREF previous = SetDCBrushColor(item->hDC, dark ? RGB(32, 32, 32) : GetSysColor(COLOR_3DFACE));
    FillRect(item->hDC, &area, brush);
    area.top += (area.bottom - area.top) / 2;
    area.bottom = area.top + 1;
    SetDCBrushColor(item->hDC, dark ? RGB(68, 68, 68) : GetSysColor(COLOR_3DSHADOW));
    FillRect(item->hDC, &area, brush);
    SetDCBrushColor(item->hDC, previous);
    return TRUE;
}

void ui_error(HWND owner, const wchar_t *action, DWORD code)
{
    wchar_t message[420], system[240] = L"";
    const wchar_t *detail = system;
    if (code == ERROR_REVISION_MISMATCH)
        detail = L"Settings changed elsewhere, or Windows DNS settings no longer match the saved configuration.";
    else if (code == ERROR_ACCESS_DISABLED_BY_POLICY)
        detail = L"Windows policy or device management controls this adapter.";
    else if (code == ERROR_NOT_SUPPORTED)
        detail = L"This version of Windows does not support this action.";
    else if (code == ERROR_SERVICE_NOT_ACTIVE)
        detail = L"The Ferry service is stopped.";
    else if (code == ERROR_SERVICE_DOES_NOT_EXIST)
        detail = L"The Ferry service is missing. Repair the installation.";
    else
        FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            NULL, code, 0, system, ARRAYSIZE(system), NULL);
    StringCchPrintfW(message, ARRAYSIZE(message), L"%ls (%lu)\n\n%ls", action, code, detail);
    MessageBoxW(owner, message, PRODUCT, MB_OK | MB_ICONERROR);
}

BOOL ui_resolve(const wchar_t *input, wchar_t path[RULE_PATH])
{
    if (ends_exe(input)) return selected_path(input, path);
    const wchar_t *extension = wcsrchr(input, L'.');
    if (!extension || !equal_text(extension, L".lnk")) return FALSE;
    IShellLinkW *link;
    HRESULT hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER,
        &IID_IShellLinkW, (void **)&link);
    if (FAILED(hr)) return FALSE;
    IPersistFile *file;
    hr = IShellLinkW_QueryInterface(link, &IID_IPersistFile, (void **)&file);
    BOOL ok = FALSE;
    if (SUCCEEDED(hr)) {
        wchar_t raw[RULE_PATH] = L"", expanded[RULE_PATH];
        hr = IPersistFile_Load(file, input, STGM_READ);
        if (SUCCEEDED(hr) &&
            SUCCEEDED(IShellLinkW_GetPath(link, raw, ARRAYSIZE(raw), NULL, SLGP_RAWPATH)) && *raw) {
            DWORD n = ExpandEnvironmentStringsW(raw, expanded, ARRAYSIZE(expanded));
            ok = n && n <= ARRAYSIZE(expanded) && selected_path(expanded, path);
        }
        IPersistFile_Release(file);
    }
    IShellLinkW_Release(link);
    return ok;
}

BOOL ui_browse(HWND owner, wchar_t path[RULE_PATH])
{
    IFileOpenDialog *dialog = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER,
        &IID_IFileOpenDialog, (void **)&dialog);
    if (SUCCEEDED(hr)) {
        const COMDLG_FILTERSPEC formats[] = {{L"Executables and shortcuts", L"*.exe;*.lnk"}};
        IFileOpenDialog_SetFileTypes(dialog, ARRAYSIZE(formats), formats);
        DWORD options;
        IFileOpenDialog_GetOptions(dialog, &options);
        IFileOpenDialog_SetOptions(dialog, options | FOS_FORCEFILESYSTEM |
            FOS_FILEMUSTEXIST | FOS_NODEREFERENCELINKS | FOS_NOCHANGEDIR);
        hr = IFileOpenDialog_Show(dialog, owner);
        if (SUCCEEDED(hr)) {
            IShellItem *item = NULL;
            hr = IFileOpenDialog_GetResult(dialog, &item);
            if (SUCCEEDED(hr)) {
                PWSTR filename = NULL;
                hr = IShellItem_GetDisplayName(item, SIGDN_FILESYSPATH, &filename);
                if (SUCCEEDED(hr)) {
                    hr = ui_resolve(filename, path) ? S_OK : HRESULT_FROM_WIN32(ERROR_BAD_EXE_FORMAT);
                    CoTaskMemFree(filename);
                }
                IShellItem_Release(item);
            }
        }
        IFileOpenDialog_Release(dialog);
    }
    if (FAILED(hr) && hr != HRESULT_FROM_WIN32(ERROR_CANCELLED))
        ui_error(owner, L"Couldn't select the executable", HRESULT_CODE(hr));
    return SUCCEEDED(hr);
}

RunningApp *ui_processes(size_t *count)
{
    *count = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return NULL;
    size_t capacity = 64;
    RunningApp *list = calloc(capacity, sizeof *list);
    PROCESSENTRY32W entry = {.dwSize = sizeof entry};
    if (list && Process32FirstW(snap, &entry)) do {
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID);
        if (!process) continue;
        wchar_t path[RULE_PATH], normalized[RULE_PATH];
        DWORD size = ARRAYSIZE(path);
        BOOL ok = QueryFullProcessImageNameW(process, 0, path, &size);
        CloseHandle(process);
        if (!ok || !normalize_path(path, normalized)) continue;
        BOOL seen = FALSE;
        for (size_t i = 0; i < *count; ++i)
            if (equal_text(normalized, list[i].path)) {
                seen = TRUE;
                break;
            }
        if (seen) continue;
        if (*count == capacity) {
            if (capacity >= 4096) break;
            size_t n = capacity * 2;
            RunningApp *next = realloc(list, n * sizeof *next);
            if (!next) break;
            capacity = n;
            list = next;
        }
        RunningApp *item = &list[(*count)++];
        StringCchCopyW(item->path, RULE_PATH, normalized);
    } while (Process32NextW(snap, &entry));
    CloseHandle(snap);
    return list;
}

void ui_friendly_name(const wchar_t *path, wchar_t name[128])
{
    const wchar_t *base = basename_w(path);
    size_t length = wcslen(base);
    StringCchCopyNW(name, 128, base, ends_exe(base) ? length - 4 : length);
    if (equal_text(name, L"DiscordPTB")) StringCchCopyW(name, 128, L"Discord PTB");
    if (equal_text(name, L"DiscordCanary")) StringCchCopyW(name, 128, L"Discord Canary");
    if (base == path) return;
    DWORD reserved, size = GetFileVersionInfoSizeW(path, &reserved);
    if (!size || size > 1048576) return;
    void *data = malloc(size);
    if (!data) return;
    if (GetFileVersionInfoW(path, 0, size, data)) {
        struct {WORD language, codepage;} *translation = NULL;
        UINT size_translation;
        if (VerQueryValueW(data, L"\\VarFileInfo\\Translation", (void **)&translation, &size_translation) &&
            size_translation >= sizeof *translation) {
            wchar_t key[100], *value;
            UINT n;
            StringCchPrintfW(key, ARRAYSIZE(key), L"\\StringFileInfo\\%04x%04x\\FileDescription",
                translation->language, translation->codepage);
            if (VerQueryValueW(data, key, (void **)&value, &n) && n > 1 && *value)
                StringCchCopyNW(name, 128, value, 127);
        }
    }
    free(data);
}

HICON ui_app_icon(const wchar_t *path)
{
    HICON icon = NULL;
    if (path && *path && basename_w(path) != path)
        ExtractIconExW(path, 0, NULL, &icon, 1);
    if (!icon) icon = CopyIcon(LoadIconW(NULL, IDI_APPLICATION));
    return icon;
}

static void discord_image(const wchar_t *name, wchar_t path[RULE_PATH])
{
    const wchar_t *dir = equal_text(name, L"Discord.exe") ? L"Discord" :
        equal_text(name, L"DiscordPTB.exe") ? L"DiscordPTB" :
        equal_text(name, L"DiscordCanary.exe") ? L"DiscordCanary" : NULL;
    if (!dir) return;
    wchar_t local[MAX_PATH], pattern[RULE_PATH];
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, SHGFP_TYPE_CURRENT, local)) ||
        FAILED(StringCchPrintfW(pattern, RULE_PATH, L"%ls\\%ls\\app-*", local, dir))) return;
    WIN32_FIND_DATAW data;
    HANDLE search = FindFirstFileW(pattern, &data);
    if (search == INVALID_HANDLE_VALUE) return;
    uint64_t newest = 0;
    do {
        uint64_t write_time = file_time(data.ftLastWriteTime);
        if (!(data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || write_time < newest) continue;
        wchar_t candidate[RULE_PATH];
        if (FAILED(StringCchPrintfW(candidate, RULE_PATH, L"%ls\\%ls\\%ls\\%ls",
            local, dir, data.cFileName, name))) continue;
        DWORD attributes = GetFileAttributesW(candidate);
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        StringCchCopyW(path, RULE_PATH, candidate);
        newest = write_time;
    } while (FindNextFileW(search, &data));
    FindClose(search);
}

void ui_find_image(const Rule *rule, const RunningApp *apps, size_t count,
    wchar_t path[RULE_PATH], BOOL *running)
{
    Rule enabled = *rule;
    enabled.enabled = 1;
    path[0] = 0;
    *running = FALSE;
    for (size_t i = 0; i < count; ++i) {
        if (rule_matches(&enabled, apps[i].path)) {
            *running = TRUE;
            StringCchCopyW(path, RULE_PATH, apps[i].path);
            return;
        }
    }
    if (rule->kind == RULE_PATH_EXACT)
        StringCchCopyW(path, RULE_PATH, rule->match);
    else
        discord_image(rule->match, path);
}

void ui_column(HWND list, int column, wchar_t *text, int width)
{
    LVCOLUMNW value = {.mask = LVCF_WIDTH | LVCF_TEXT, .cx = width, .pszText = text};
    ListView_InsertColumn(list, column, &value);
}

static int compare_apps(const void *a, const void *b)
{
    const RunningApp *left = a, *right = b;
    return (int)CompareStringOrdinal(left->name, -1, right->name, -1, TRUE) - CSTR_EQUAL;
}

typedef struct {
    RunningApp *apps;
    size_t count;
    wchar_t *selection;
    HIMAGELIST images;
} Picker;

static void fill_picker(HWND dialog, Picker *p)
{
    HWND list = GetDlgItem(dialog, RUN_LIST);
    ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP);
    RECT area;
    GetClientRect(list, &area);
    ui_column(list, 0, L"Application", area.right / 3);
    ui_column(list, 1, L"Executable", area.right * 2 / 3 - GetSystemMetrics(SM_CXVSCROLL));
    int size = GetSystemMetricsForDpi(SM_CXSMICON, GetDpiForWindow(dialog));
    p->images = ImageList_Create(size, size, ILC_COLOR32 | ILC_MASK, 8, 8);
    ListView_SetImageList(list, p->images, LVSIL_SMALL);
    for (size_t i = 0; i < p->count; ++i) {
        HICON icon = ui_app_icon(p->apps[i].path);
        int image = icon ? ImageList_AddIcon(p->images, icon) : -1;
        if (icon) DestroyIcon(icon);
        LVITEMW row = {.mask = LVIF_IMAGE | LVIF_TEXT, .iItem = (int)i,
            .iImage = image, .pszText = p->apps[i].name};
        ListView_InsertItem(list, &row);
        ListView_SetItemText(list, (int)i, 1, p->apps[i].path);
    }
    if (p->count) ListView_SetItemState(list, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    EnableWindow(GetDlgItem(dialog, IDOK), p->count != 0);
}

static INT_PTR CALLBACK picker_proc(HWND dialog, UINT message, WPARAM w, LPARAM l)
{
    Picker *p = (void *)GetWindowLongPtrW(dialog, DWLP_USER);
    switch (message) {
        case WM_INITDIALOG:
            p = (void *)l;
            SetWindowLongPtrW(dialog, DWLP_USER, l);
            fill_picker(dialog, p);
            ui_theme(dialog);
            return TRUE;
        case WM_NOTIFY:
            if (((NMHDR *)l)->idFrom == RUN_LIST && ((NMHDR *)l)->code == NM_DBLCLK)
                SendMessageW(dialog, WM_COMMAND, IDOK, 0);
            return FALSE;
        case WM_COMMAND:
            if (LOWORD(w) == IDCANCEL) {
                EndDialog(dialog, IDCANCEL);
                return TRUE;
            }
            if (LOWORD(w) == IDOK) {
                int i = ListView_GetNextItem(GetDlgItem(dialog, RUN_LIST), -1, LVNI_SELECTED);
                if (i >= 0 && (size_t)i < p->count) {
                    if (selected_path(p->apps[i].path, p->selection)) EndDialog(dialog, IDOK);
                    else ui_error(dialog, L"Couldn't open the executable", ERROR_FILE_NOT_FOUND);
                }
                return TRUE;
            }
            break;
        case WM_CTLCOLORDLG: case WM_CTLCOLORSTATIC: case WM_CTLCOLORBTN:
            return ui_colors(message, w);
    }
    return FALSE;
}

BOOL ui_running(HWND owner, wchar_t path[RULE_PATH])
{
    Picker p = {.selection = path};
    p.apps = ui_processes(&p.count);
    if (!p.apps) {
        ui_error(owner, L"Couldn't list running applications", ERROR_GEN_FAILURE);
        return FALSE;
    }
    for (size_t i = 0; i < p.count; ++i) ui_friendly_name(p.apps[i].path, p.apps[i].name);
    qsort(p.apps, p.count, sizeof *p.apps, compare_apps);
    INT_PTR result = DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(DLG_RUNNING),
        owner, picker_proc, (LPARAM)&p);
    if (p.images) ImageList_Destroy(p.images);
    free(p.apps);
    return result == IDOK;
}

typedef struct {
    Advanced *value;
    Adapter adapters[64];
    size_t count;
} AdvancedDialog;

static void enable_custom(HWND dialog)
{
    BOOL custom = IsDlgButtonChecked(dialog, ADV_CUSTOM) == BST_CHECKED;
    EnableWindow(GetDlgItem(dialog, ADV_SPLIT), custom);
    EnableWindow(GetDlgItem(dialog, ADV_REVERSE), custom);
}

static void adapter_columns(HWND list)
{
    RECT area;
    GetClientRect(list, &area);
    int status = area.right / 4;
    ListView_SetColumnWidth(list, 0, area.right - status);
    ListView_SetColumnWidth(list, 1, status);
}

static void fill_advanced(HWND dialog, AdvancedDialog *data)
{
    Advanced *v = data->value;
    CheckRadioButton(dialog, ADV_COMPATIBLE, ADV_TLS_DECOY, ADV_COMPATIBLE + v->settings.strategy);
    SendDlgItemMessageW(dialog, ADV_SPLIT, EM_SETLIMITTEXT, 2, 0);
    SetDlgItemInt(dialog, ADV_SPLIT, v->settings.split, FALSE);
    CheckDlgButton(dialog, ADV_REVERSE, v->settings.reverse ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dialog, ADV_VERBOSE, v->settings.verbose ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dialog, ADV_DISCORD_DECOYS, v->settings.discord_decoys ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dialog, ADV_START, v->settings.autostart ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dialog, ADV_TRAY, v->minimize ? BST_CHECKED : BST_UNCHECKED);
    HWND list = GetDlgItem(dialog, ADV_ADAPTERS);
    ListView_SetExtendedListViewStyle(list, LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    ui_column(list, 0, L"Adapter", 0);
    ui_column(list, 1, L"Status", 0);
    size_t count = 0;
    DWORD result = dns_list(data->adapters, ARRAYSIZE(data->adapters), &count);
    if (result) {
        ui_error(dialog, L"Couldn't list network adapters", result);
    }
    /* Keep a disconnected/removed selection visible until explicitly unchecked. */
    for (DWORD i = 0; i < v->settings.adapter_count; ++i) {
        BOOL found = FALSE;
        for (size_t j = 0; j < count; ++j)
            if (same_guid(&v->settings.adapters[i], &data->adapters[j].id)) found = TRUE;
        if (!found && count < ARRAYSIZE(data->adapters)) {
            Adapter *a = &data->adapters[count++];
            *a = (Adapter){.id = v->settings.adapters[i]};
            StringFromGUID2(&a->id, a->name, ARRAYSIZE(a->name));
        }
    }
    data->count = count;
    for (size_t i = 0; i < count; ++i) {
        Adapter *a = &data->adapters[i];
        LVITEMW item = {.mask = LVIF_TEXT, .iItem = (int)i, .pszText = a->name};
        ListView_InsertItem(list, &item);
        ListView_SetItemText(list, (int)i, 1, a->connected ? L"Connected" : L"Disconnected");
        for (DWORD k = 0; k < v->settings.adapter_count; ++k)
            if (same_guid(&a->id, &v->settings.adapters[k])) ListView_SetCheckState(list, (int)i, TRUE);
    }
    adapter_columns(list);
    const int service_controls[] = {ADV_START, ADV_COMPATIBLE, ADV_REVERSE_SPLIT, ADV_CUSTOM, ADV_TLS_DECOY,
        ADV_DISCORD_DECOYS, ADV_VERBOSE, ADV_ADAPTERS, ADV_RESTORE, ADV_EXPORT};
    enable_custom(dialog);
    EnableWindow(GetDlgItem(dialog, ADV_VERIFY), v->connected && v->settings.doh);
    if (!v->connected) {
        for (size_t i = 0; i < ARRAYSIZE(service_controls); ++i)
            EnableWindow(GetDlgItem(dialog, service_controls[i]), FALSE);
        EnableWindow(GetDlgItem(dialog, ADV_SPLIT), FALSE);
        EnableWindow(GetDlgItem(dialog, ADV_REVERSE), FALSE);
    }
}

static BOOL advanced_save(HWND dialog, AdvancedDialog *data)
{
    Advanced *v = data->value;
    v->minimize = IsDlgButtonChecked(dialog, ADV_TRAY) == BST_CHECKED;
    if (!v->connected) return TRUE;
    uint32_t strategy = STRATEGY_COMPATIBLE;
    if (IsDlgButtonChecked(dialog, ADV_REVERSE_SPLIT) == BST_CHECKED) strategy = STRATEGY_REVERSE;
    if (IsDlgButtonChecked(dialog, ADV_CUSTOM) == BST_CHECKED) strategy = STRATEGY_CUSTOM;
    if (IsDlgButtonChecked(dialog, ADV_TLS_DECOY) == BST_CHECKED) strategy = STRATEGY_TLS_DECOY;
    if (strategy == STRATEGY_CUSTOM) {
        BOOL valid = FALSE;
        UINT split = GetDlgItemInt(dialog, ADV_SPLIT, &valid, FALSE);
        if (!valid || split < 1 || split > 64) {
            MessageBoxW(dialog, L"Enter a split size from 1 to 64 bytes.", PRODUCT, MB_OK | MB_ICONWARNING);
            SetFocus(GetDlgItem(dialog, ADV_SPLIT));
            return FALSE;
        }
        v->settings.split = split;
        v->settings.reverse = IsDlgButtonChecked(dialog, ADV_REVERSE) == BST_CHECKED;
    }
    HWND list = GetDlgItem(dialog, ADV_ADAPTERS);
    GUID selected[MAX_ADAPTERS] = {0};
    DWORD count = 0;
    for (size_t i = 0; i < data->count; ++i) {
        if (!ListView_GetCheckState(list, (int)i)) continue;
        if (count == MAX_ADAPTERS) {
            MessageBoxW(dialog, L"Select up to eight adapters.", PRODUCT, MB_OK | MB_ICONWARNING);
            return FALSE;
        }
        selected[count++] = data->adapters[i].id;
    }
    v->settings.strategy = strategy;
    v->settings.verbose = IsDlgButtonChecked(dialog, ADV_VERBOSE) == BST_CHECKED;
    v->settings.discord_decoys = IsDlgButtonChecked(dialog, ADV_DISCORD_DECOYS) == BST_CHECKED;
    v->settings.autostart = IsDlgButtonChecked(dialog, ADV_START) == BST_CHECKED;
    v->settings.adapter_count = count;
    memcpy(v->settings.adapters, selected, sizeof selected);
    if (!count) v->settings.doh = 0;
    return TRUE;
}

static INT_PTR CALLBACK advanced_proc(HWND dialog, UINT message, WPARAM w, LPARAM l)
{
    AdvancedDialog *data = (void *)GetWindowLongPtrW(dialog, DWLP_USER);
    switch (message) {
        case WM_INITDIALOG:
            data = (void *)l;
            SetWindowLongPtrW(dialog, DWLP_USER, l);
            fill_advanced(dialog, data);
            ui_theme(dialog);
            return TRUE;
        case WM_DRAWITEM:
            if (w == ADV_DIVIDER) return ui_draw_divider((const DRAWITEMSTRUCT *)l);
            return FALSE;
        case WM_DPICHANGED:
            PostMessageW(dialog, UI_DPI_LAYOUT, 0, 0);
            return FALSE;
        case UI_DPI_LAYOUT:
            adapter_columns(GetDlgItem(dialog, ADV_ADAPTERS));
            return TRUE;
        case WM_SETTINGCHANGE: case WM_THEMECHANGED: case WM_SYSCOLORCHANGE:
            ui_theme(dialog);
            return FALSE;
        case WM_COMMAND:
            switch (LOWORD(w)) {
                case ADV_COMPATIBLE: case ADV_REVERSE_SPLIT: case ADV_CUSTOM: case ADV_TLS_DECOY:
                    if (HIWORD(w) == BN_CLICKED && data->value->connected) enable_custom(dialog);
                    return TRUE;
                case ADV_UNINSTALL:
                    data->value->uninstall = TRUE;
                    EndDialog(dialog, IDOK);
                    return TRUE;
                case ADV_VERIFY:
                    data->value->verify_dns = TRUE;
                    EndDialog(dialog, IDOK);
                    return TRUE;
                case ADV_EXPORT:
                    data->value->export = TRUE;
                    EndDialog(dialog, IDOK);
                    return TRUE;
                case ADV_RESTORE:
                    data->value->restore = TRUE;
                    EndDialog(dialog, IDOK);
                    return TRUE;
                case IDOK:
                    if (advanced_save(dialog, data)) EndDialog(dialog, IDOK);
                    return TRUE;
                case IDCANCEL:
                    EndDialog(dialog, IDCANCEL);
                    return TRUE;
            }
            break;
        case WM_CTLCOLORDLG: case WM_CTLCOLORSTATIC: case WM_CTLCOLOREDIT:
        case WM_CTLCOLORBTN: case WM_CTLCOLORLISTBOX:
            return ui_colors(message, w);
    }
    return FALSE;
}

BOOL ui_advanced(HWND owner, Advanced *value)
{
    AdvancedDialog data = {.value = value};
    return DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(DLG_ADVANCED),
        owner, advanced_proc, (LPARAM)&data) == IDOK;
}

typedef struct {
    const Rule *rule;
    const wchar_t *path;
    BOOL running;
} Properties;

static INT_PTR CALLBACK properties_proc(HWND dialog, UINT message, WPARAM w, LPARAM l)
{
    Properties *p = (void *)GetWindowLongPtrW(dialog, DWLP_USER);
    switch (message) {
        case WM_INITDIALOG:
            p = (void *)l;
            SetWindowLongPtrW(dialog, DWLP_USER, l);
            SetDlgItemTextW(dialog, PROP_KIND, p->rule->kind == RULE_PATH_EXACT ?
                L"Exact executable path" : L"Exact executable name");
            SetDlgItemTextW(dialog, PROP_PATH, *p->path ? p->path : p->rule->match);
            SetDlgItemTextW(dialog, PROP_RUNNING, p->running ? L"Running" : L"Stopped");
            EnableWindow(GetDlgItem(dialog, PROP_SWITCH), p->rule->kind == RULE_PATH_EXACT || *p->path);
            ui_theme(dialog);
            return TRUE;
        case WM_COMMAND:
            if (LOWORD(w) == IDCANCEL || LOWORD(w) == IDOK) {
                EndDialog(dialog, IDCANCEL);
                return TRUE;
            }
            if (LOWORD(w) == PROP_SWITCH) {
                if (MessageBoxW(dialog, p->rule->kind == RULE_PATH_EXACT ?
                    L"Match every executable with this exact file name?" :
                    L"Match only the executable at the displayed path?",
                    PRODUCT, MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) == IDYES)
                    EndDialog(dialog, IDOK);
                return TRUE;
            }
            break;
        case WM_CTLCOLORDLG: case WM_CTLCOLORSTATIC: case WM_CTLCOLOREDIT: case WM_CTLCOLORBTN:
            return ui_colors(message, w);
    }
    return FALSE;
}

BOOL ui_properties(HWND owner, const Rule *rule, const wchar_t *path, BOOL running)
{
    Properties value = {rule, path, running};
    return DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(DLG_PROPERTIES),
        owner, properties_proc, (LPARAM)&value) == IDOK;
}

static void diagnostic_text(const Reply *reply, wchar_t *lines, size_t size)
{
    const Metrics *m = &reply->metrics;
    unsigned long long average_us = m->owner_queries && reply->qpc_frequency ?
        (unsigned long long)((double)m->owner_ticks * 1000000.0 /
        reply->qpc_frequency / m->owner_queries) : 0;
    StringCchPrintfW(lines, size,
        L"Ferry %ls\r\n"
        L"Engine status %u (error %u)\r\n"
        L"DNS adapters verified %u (error %u, pending restorations %u)\r\n"
        L"TCP candidates intercepted %llu\r\n"
        L"Original packets reinjected %llu\r\n"
        L"Packets split %llu\r\n"
        L"TLS decoys sent %llu\r\n"
        L"Discord TTL decoys sent %llu\r\n"
        L"Skipped, application not enabled %llu\r\n"
        L"Skipped, connection owner unknown %llu\r\n"
        L"Skipped, owner not confirmed %llu\r\n"
        L"Skipped, owner process unavailable %llu\r\n"
        L"Owner check failures: table %llu, no row %llu, owner %llu, state %llu, "
        L"time %llu, exited %llu, superseded %llu, closed %llu\r\n"
        L"Later connection events: same socket %llu, other socket %llu, other process %llu\r\n"
        L"Reinjection errors %llu\r\n"
        L"TCP owner queries %llu\r\n"
        L"Mean owner table query %llu microseconds\r\n"
        L"Flow table evictions %llu\r\n\r\n%ls",
        VERSION, reply->engine, reply->engine_error, reply->dns_verified, reply->dns_error,
        reply->dns_pending, (unsigned long long)m->captured, (unsigned long long)m->unmodified,
        (unsigned long long)m->split, (unsigned long long)m->decoys,
        (unsigned long long)m->ttl_decoys,
        (unsigned long long)m->rule_unmatched, (unsigned long long)m->flow_unavailable,
        (unsigned long long)m->owner_unconfirmed, (unsigned long long)m->owner_unresolved,
        (unsigned long long)m->confirm_rejected[0], (unsigned long long)m->confirm_rejected[1],
        (unsigned long long)m->confirm_rejected[2], (unsigned long long)m->confirm_rejected[3],
        (unsigned long long)m->confirm_rejected[4], (unsigned long long)m->confirm_rejected[5],
        (unsigned long long)m->confirm_rejected[6], (unsigned long long)m->confirm_rejected[7],
        (unsigned long long)m->repeated_events[0], (unsigned long long)m->repeated_events[1],
        (unsigned long long)m->repeated_events[2], (unsigned long long)m->send_errors,
        (unsigned long long)m->owner_queries, average_us, (unsigned long long)m->flow_evictions,
        reply->events);
}

void ui_export(HWND owner, const Reply *reply)
{
    wchar_t name[MAX_PATH] = L"Ferry-diagnostics.txt";
    OPENFILENAMEW save = {.lStructSize = sizeof save, .hwndOwner = owner, .lpstrFile = name,
        .nMaxFile = ARRAYSIZE(name), .lpstrFilter = L"Text files\0*.txt\0",
        .lpstrDefExt = L"txt", .Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST |
        OFN_NOCHANGEDIR | OFN_EXPLORER};
    if (!GetSaveFileNameW(&save)) return;
    wchar_t lines[6144];
    diagnostic_text(reply, lines, ARRAYSIZE(lines));
    char utf8[24576];
    int n = WideCharToMultiByte(CP_UTF8, 0, lines, -1, utf8, sizeof utf8, NULL, NULL);
    if (n <= 1) {
        ui_error(owner, L"Couldn't encode diagnostics", ERROR_INVALID_DATA);
        return;
    }
    HANDLE file = CreateFileW(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD done;
    if (file == INVALID_HANDLE_VALUE || !WriteFile(file, utf8, n - 1, &done, NULL) || done != (DWORD)n - 1)
        ui_error(owner, L"Couldn't export diagnostics", GetLastError());
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
}

static INT_PTR CALLBACK logs_proc(HWND dialog, UINT message, WPARAM w, LPARAM l)
{
    const Reply *reply = (void *)GetWindowLongPtrW(dialog, DWLP_USER);
    switch (message) {
        case WM_INITDIALOG: {
            SetWindowLongPtrW(dialog, DWLP_USER, l);
            wchar_t lines[6144];
            diagnostic_text((const Reply *)l, lines, ARRAYSIZE(lines));
            SetDlgItemTextW(dialog, LOG_COPIES, lines);
            SendDlgItemMessageW(dialog, LOG_COPIES, EM_SETSEL, 0, 0);
            ui_theme(dialog);
            return TRUE;
        }
        case WM_COMMAND:
            if (LOWORD(w) == LOG_EXPORT) {
                ui_export(dialog, reply);
                return TRUE;
            }
            if (LOWORD(w) == IDCANCEL) {
                EndDialog(dialog, IDCANCEL);
                return TRUE;
            }
            break;
        case WM_CTLCOLORDLG: case WM_CTLCOLORSTATIC: case WM_CTLCOLOREDIT: case WM_CTLCOLORBTN:
            return ui_colors(message, w);
    }
    return FALSE;
}

void ui_logs(HWND owner, const Reply *reply)
{
    DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(DLG_LOGS), owner, logs_proc, (LPARAM)reply);
}
