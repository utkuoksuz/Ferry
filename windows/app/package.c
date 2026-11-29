#include "setup.h"
#include "package_hash.h"
#include <bcrypt.h>
#include <commctrl.h>
#include <shellapi.h>
#include <strsafe.h>
#include <wchar.h>
#include <stdlib.h>

static void error_dialog(DWORD code)
{
    if (!code || code == ERROR_CANCELLED) return;
    wchar_t text[350], system[250] = L"";
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL, code, 0, system, ARRAYSIZE(system), NULL);
    StringCchPrintfW(text, ARRAYSIZE(text), L"Ferry setup failed (%lu).\n\n%ls", code, system);
    MessageBoxW(NULL, text, PRODUCT, MB_OK | MB_ICONERROR);
}

static DWORD stage_package(const wchar_t *path)
{
    HRSRC resource = FindResourceW(NULL, MAKEINTRESOURCEW(150), RT_RCDATA);
    if (!resource) return ERROR_RESOURCE_DATA_NOT_FOUND;
    DWORD size = SizeofResource(NULL, resource);
    HGLOBAL loaded = LoadResource(NULL, resource);
    const void *image = loaded ? LockResource(loaded) : NULL;
    BYTE digest[32];
    if (!image || !size || BCryptHash(BCRYPT_SHA256_ALG_HANDLE, NULL, 0, (PUCHAR)image,
        size, digest, sizeof digest) || memcmp(digest, package_sha256, sizeof digest))
        return ERROR_CRC;

    if (!DeleteFileW(path) && GetLastError() != ERROR_FILE_NOT_FOUND) return GetLastError();
    HANDLE file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, NULL);
    if (file == INVALID_HANDLE_VALUE) return GetLastError();
    DWORD done;
    DWORD error = ERROR_SUCCESS;
    if (!WriteFile(file, image, size, &done, NULL) || !FlushFileBuffers(file))
        error = GetLastError();
    else if (done != size)
        error = ERROR_WRITE_FAULT;
    if (!error) {
        HANDLE map = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
        const void *disk = map ? MapViewOfFile(map, FILE_MAP_READ, 0, 0, size) : NULL;
        if (!disk || BCryptHash(BCRYPT_SHA256_ALG_HANDLE, NULL, 0, (PUCHAR)disk,
            size, digest, sizeof digest) || memcmp(digest, package_sha256, sizeof digest))
            error = ERROR_CRC;
        if (disk) UnmapViewOfFile(disk);
        if (map) CloseHandle(map);
    }
    CloseHandle(file);
    if (error) DeleteFileW(path);
    return error;
}

static DWORD install_package(const wchar_t *controller)
{
    if (!is_elevated()) return ERROR_ELEVATION_REQUIRED;
    if (!protected_directory(TRUE)) return GetLastError();
    wchar_t path[MAX_PATH], lock_path[MAX_PATH], directory[MAX_PATH], command[512];
    if (!app_path(STAGED_PACKAGE, path) || !app_path(L"package.lock", lock_path) ||
        !app_path(NULL, directory) || !*controller ||
        wcsspn(controller, L"S-0123456789") != wcslen(controller) ||
        FAILED(StringCchPrintfW(command, ARRAYSIZE(command), L"\"%ls\" --install %ls", path, controller)))
        return ERROR_INVALID_DATA;

    HANDLE lock = CreateFileW(lock_path, GENERIC_WRITE, 0, NULL,
        OPEN_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (lock == INVALID_HANDLE_VALUE) return GetLastError();
    DWORD error = stage_package(path);
    if (!error) {
        STARTUPINFOW startup = {.cb = sizeof startup};
        PROCESS_INFORMATION child;
        if (!CreateProcessW(path, command, NULL, NULL, FALSE, 0, NULL, directory, &startup, &child))
            error = GetLastError();
        else {
            if (WaitForSingleObject(child.hProcess, INFINITE) != WAIT_OBJECT_0 ||
                !GetExitCodeProcess(child.hProcess, &error))
                error = GetLastError();
            CloseHandle(child.hThread);
            CloseHandle(child.hProcess);
            /* The protected runtime displays installation errors. */
            if (error) error |= 0x80000000u;
        }
        DeleteFileW(path);
    }
    CloseHandle(lock);
    return error;
}

static uint64_t executable_version(const wchar_t *path)
{
    DWORD ignored, length = GetFileVersionInfoSizeW(path, &ignored);
    if (!length || length > 1048576) return 0;
    void *bytes = malloc(length);
    if (!bytes) return 0;
    VS_FIXEDFILEINFO *data;
    UINT size;
    uint64_t version = 0;
    if (GetFileVersionInfoW(path, 0, length, bytes) &&
        VerQueryValueW(bytes, L"\\", (void **)&data, &size) &&
        size >= sizeof *data && data->dwSignature == 0xfeef04bd)
        version = (uint64_t)data->dwFileVersionMS << 32 | data->dwFileVersionLS;
    free(bytes);
    return version;
}

static DWORD open_installed(const wchar_t *path)
{
    wchar_t directory[MAX_PATH];
    if (!app_path(NULL, directory)) return ERROR_BAD_PATHNAME;
    HINSTANCE result = ShellExecuteW(NULL, L"open", path, NULL, directory, SW_SHOWNORMAL);
    return (INT_PTR)result > 32 ? ERROR_SUCCESS : ERROR_OPEN_FAILED;
}

/* DPIGate 2.x, the predecessor of Ferry, runs its own WinDivert packet
 * engine and DNS management. Two engines must not run together, so its own
 * uninstaller runs first. It restores the DNS settings DPIGate changed. */
#define DPIGATE_SERVICE L"DPIGate.Native"

static BOOL dpigate_service_exists(void)
{
    SC_HANDLE sc = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!sc) return FALSE;
    SC_HANDLE service = OpenServiceW(sc, DPIGATE_SERVICE, SERVICE_QUERY_STATUS);
    if (service) CloseServiceHandle(service);
    CloseServiceHandle(sc);
    return service != NULL;
}

static BOOL remove_dpigate(void)
{
    wchar_t old[MAX_PATH], directory[MAX_PATH];
    if (!program_files_path(L"DPIGate Native", L"DPIGate.exe", old) ||
        !program_files_path(L"DPIGate Native", NULL, directory))
        return FALSE;
    BOOL uninstaller = GetFileAttributesW(old) != INVALID_FILE_ATTRIBUTES;
    if (!dpigate_service_exists() && !uninstaller) return TRUE;
    if (!uninstaller) {
        MessageBoxW(NULL, L"DPIGate is installed but its uninstaller is missing. Remove DPIGate "
            L"in Settings > Apps > Installed apps, then open this package again.",
            PRODUCT, MB_OK | MB_ICONWARNING);
        return FALSE;
    }
    if (MessageBoxW(NULL, L"DPIGate is installed. Ferry replaces it, so DPIGate will be "
        L"uninstalled first and its DNS changes restored.",
        PRODUCT, MB_OKCANCEL | MB_ICONINFORMATION) != IDOK)
        return FALSE;
    SHELLEXECUTEINFOW run = {.cbSize = sizeof run, .fMask = SEE_MASK_NOCLOSEPROCESS,
        .lpVerb = L"open", .lpFile = old, .lpParameters = L"--uninstall",
        .lpDirectory = directory, .nShow = SW_SHOWNORMAL};
    if (!ShellExecuteExW(&run) || !run.hProcess) return FALSE;
    WaitForSingleObject(run.hProcess, INFINITE);
    CloseHandle(run.hProcess);
    /* SCM removes a service marked for deletion once its handles close. */
    for (int i = 0; i < 20 && dpigate_service_exists(); ++i) Sleep(250);
    if (!dpigate_service_exists()) return TRUE;
    MessageBoxW(NULL, L"DPIGate is still installed. Uninstall it, then open this package again.",
        PRODUCT, MB_OK | MB_ICONWARNING);
    return FALSE;
}

static DWORD choose_operation(void)
{
    if (!remove_dpigate()) return ERROR_SUCCESS;
    wchar_t own[MAX_PATH], target[MAX_PATH];
    if (!module_path(own) || !app_path(EXE_NAME, target)) return ERROR_BAD_PATHNAME;
    BOOL exists = GetFileAttributesW(target) != INVALID_FILE_ATTRIBUTES;
    uint64_t version = executable_version(own), installed = exists ? executable_version(target) : 0;
    BOOL upgrade = exists && version > installed;
    if (exists && !upgrade) {
        const TASKDIALOG_BUTTON buttons[] = {
            {IDYES, L"Open Ferry"}, {IDRETRY, L"Repair"}, {IDCANCEL, L"Cancel"}
        };
        TASKDIALOGCONFIG choice = {.cbSize = sizeof choice,
            .dwFlags = TDF_ALLOW_DIALOG_CANCELLATION,
            .pszWindowTitle = PRODUCT, .pszMainInstruction = L"Ferry is already installed",
            .cButtons = ARRAYSIZE(buttons), .pButtons = buttons, .nDefaultButton = IDYES};
        int selected = IDCANCEL;
        if (FAILED(TaskDialogIndirect(&choice, &selected, NULL, NULL))) return ERROR_GEN_FAILURE;
        if (selected == IDYES) return open_installed(target);
        if (selected != IDRETRY) return ERROR_SUCCESS;
        if (version < installed) return ERROR_PRODUCT_VERSION;
    } else if (MessageBoxW(NULL, upgrade ? L"Upgrade Ferry?" : L"Install Ferry?",
        PRODUCT, MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES)
        return ERROR_SUCCESS;

    wchar_t sid[CONTROLLER_CHARS], args[CONTROLLER_CHARS + 20];
    if (!token_user_sid(sid, ARRAYSIZE(sid)) ||
        FAILED(StringCchPrintfW(args, ARRAYSIZE(args), L"--install %ls", sid)))
        return ERROR_INVALID_SID;
    DWORD result;
    if (!launch_elevated(NULL, args, TRUE, &result)) return GetLastError();
    if (result) return result | 0x80000000u;
    if (!exists) {
        DWORD error = update_startup(TRUE);
        if (error) error_dialog(error);
    }
    return open_installed(target);
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR argument, int show)
{
    (void)instance;
    (void)previous;
    (void)argument;
    (void)show;
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)) return ERROR_DLL_INIT_FAILED;
    int count;
    wchar_t **args = CommandLineToArgvW(GetCommandLineW(), &count);
    if (!args) return GetLastError();
    INITCOMMONCONTROLSEX controls = {.dwSize = sizeof controls, .dwICC = ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&controls);
    DWORD result = ERROR_INVALID_PARAMETER;
    if (count == 1 && is_elevated()) {
        MessageBoxW(NULL, L"Open the downloaded package normally. Windows will prompt for administrator approval during installation.",
            PRODUCT, MB_ICONINFORMATION | MB_OK);
        result = ERROR_SUCCESS;
    } else if (count == 1) result = choose_operation();
    else if (count == 3 && !wcscmp(args[1], L"--install")) result = install_package(args[2]);
    LocalFree(args);
    if (!(result & 0x80000000u)) error_dialog(result);
    return result & 0x7fffffffu;
}
