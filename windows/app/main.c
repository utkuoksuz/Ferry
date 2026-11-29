#include "ferry.h"
#include "setup.h"
#include <strsafe.h>
#include <shellapi.h>
#include <wchar.h>

static void show_setup_error(DWORD error)
{
    wchar_t message[400], detail[250] = L"";
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL, error, 0, detail, ARRAYSIZE(detail), NULL);
    StringCchPrintfW(message, ARRAYSIZE(message), L"Ferry setup failed (%lu).\n%ls", error, detail);
    MessageBoxW(NULL, message, PRODUCT, MB_OK | MB_ICONERROR);
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR command, int show)
{
    (void)instance;
    (void)previous;
    (void)command;
    (void)show;
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)) return ERROR_DLL_INIT_FAILED;
    int count;
    wchar_t **args = CommandLineToArgvW(GetCommandLineW(), &count);
    if (!args) return ERROR_INVALID_PARAMETER;
    DWORD result = ERROR_INVALID_PARAMETER;
    if (count == 2 && wcscmp(args[1], L"--service") == 0)
        result = service_dispatch();
    else if (count == 2 && !wcscmp(args[1], L"--uninstall") && !is_elevated()) {
        result = ERROR_SUCCESS;
        if (MessageBoxW(NULL, L"Uninstall Ferry and restore its DNS changes?",
            PRODUCT, MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) == IDYES) {
            if (launch_elevated(NULL, L"--uninstall", TRUE, &result)) {
                if (!result) clear_ui_preferences();
            } else
                result = GetLastError();
        }
    } else if ((count == 3 && !wcscmp(args[1], L"--install")) ||
             (count == 2 && !wcscmp(args[1], L"--uninstall"))) {
        result = is_elevated() ? setup_apply(count == 3 ? args[2] : NULL, count == 2) : ERROR_ELEVATION_REQUIRED;
        if (result) show_setup_error(result);
    } else if (count == 2 && (!wcscmp(args[1], L"--start-service") ||
                              !wcscmp(args[1], L"--restart-service"))) {
        result = is_elevated() ? service_manage(!wcscmp(args[1], L"--restart-service")) :
            ERROR_ELEVATION_REQUIRED;
        if (result) show_setup_error(result);
    } else if (count == 1 || (count == 2 && !wcscmp(args[1], L"--background"))) {
        if (is_elevated()) {
            if (count == 1)
                MessageBoxW(NULL, L"Open Ferry from the Start menu as a standard desktop application.",
                    PRODUCT, MB_ICONINFORMATION | MB_OK);
            result = ERROR_ACCESS_DENIED;
        } else
            result = ui_main(count == 2);
    }
    LocalFree(args);
    return result;
}
