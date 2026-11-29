#include "setup.h"
#include <strsafe.h>
#include <wchar.h>

#define RUN_KEY L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
#define RUN_NAME L"Ferry.Service"

DWORD update_startup(BOOL enabled)
{
    HKEY key;
    DWORD error = RegCreateKeyExW(HKEY_CURRENT_USER, RUN_KEY, 0, NULL, 0,
        KEY_SET_VALUE, NULL, &key, NULL);
    if (error) return error;
    if (enabled) {
        wchar_t path[MAX_PATH], command[MAX_PATH + 32];
        if (app_path(EXE_NAME, path) && SUCCEEDED(StringCchPrintfW(command, ARRAYSIZE(command),
            L"\"%ls\" --background", path)))
            error = RegSetValueExW(key, RUN_NAME, 0, REG_SZ, (BYTE *)command,
                (DWORD)((wcslen(command) + 1) * sizeof(wchar_t)));
        else
            error = ERROR_BAD_PATHNAME;
    } else {
        error = RegDeleteValueW(key, RUN_NAME);
        if (error == ERROR_FILE_NOT_FOUND) error = ERROR_SUCCESS;
    }
    RegCloseKey(key);
    return error;
}

void clear_ui_preferences(void)
{
    update_startup(FALSE);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Ferry");
}
