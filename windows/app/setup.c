#define COBJMACROS
#include "setup.h"
#include "dns.h"
#include "divert.h"
#include <sddl.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <strsafe.h>
#include <wchar.h>
#include <bcrypt.h>

static BOOL expected_command(wchar_t command[MAX_PATH + 20])
{
    wchar_t path[MAX_PATH];
    return app_path(EXE_NAME, path) &&
        SUCCEEDED(StringCchPrintfW(command, MAX_PATH + 20, L"\"%ls\" --service", path));
}

static DWORD check_service(SC_HANDLE service)
{
    wchar_t command[MAX_PATH + 20];
    union {
        QUERY_SERVICE_CONFIGW config;
        BYTE storage[8192];
    } data;
    DWORD needed;
    if (!expected_command(command)) return ERROR_BAD_PATHNAME;
    if (!QueryServiceConfigW(service, &data.config, sizeof data, &needed)) return GetLastError();
    return data.config.dwServiceType == SERVICE_WIN32_OWN_PROCESS &&
        equal_text(data.config.lpServiceStartName, L"LocalSystem") &&
        equal_text(data.config.lpBinaryPathName, command) ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
}

static DWORD query(SC_HANDLE service, SERVICE_STATUS_PROCESS *status)
{
    DWORD n;
    return QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
        (BYTE *)status, sizeof *status, &n) ? ERROR_SUCCESS : GetLastError();
}

DWORD service_query(SERVICE_STATUS_PROCESS *status)
{
    SC_HANDLE sc = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!sc) return GetLastError();
    SC_HANDLE service = OpenServiceW(sc, SERVICE_NAME, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    DWORD error = service ? check_service(service) : GetLastError();
    if (!error) error = query(service, status);
    if (service) CloseServiceHandle(service);
    CloseServiceHandle(sc);
    return error;
}

static DWORD wait_state(SC_HANDLE service, DWORD desired)
{
    uint64_t until = GetTickCount64() + 20000;
    do {
        SERVICE_STATUS_PROCESS status;
        DWORD error = query(service, &status);
        if (error) return error;
        if (status.dwCurrentState == desired) return ERROR_SUCCESS;
        if (desired == SERVICE_RUNNING && status.dwCurrentState == SERVICE_STOPPED)
            return status.dwWin32ExitCode ? status.dwWin32ExitCode : ERROR_SERVICE_NOT_ACTIVE;
        Sleep(100);
    } while (GetTickCount64() < until);
    return ERROR_TIMEOUT;
}

static DWORD start_service(SC_HANDLE service)
{
    if (!StartServiceW(service, 0, NULL) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
        return GetLastError();
    return wait_state(service, SERVICE_RUNNING);
}

static DWORD stop_service(SC_HANDLE service)
{
    SERVICE_STATUS status;
    if (!ControlService(service, SERVICE_CONTROL_STOP, &status)) {
        DWORD error = GetLastError();
        if (error == ERROR_SERVICE_NOT_ACTIVE) return ERROR_SUCCESS;
        if (error != ERROR_SERVICE_CANNOT_ACCEPT_CTRL) return error;
    }
    return wait_state(service, SERVICE_STOPPED);
}

DWORD service_manage(BOOL restart)
{
    SC_HANDLE sc = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!sc) return GetLastError();
    SC_HANDLE service = OpenServiceW(sc, SERVICE_NAME, SERVICE_QUERY_CONFIG |
        SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP);
    DWORD error = service ? check_service(service) : GetLastError();
    if (!error && restart) error = stop_service(service);
    if (!error) error = start_service(service);
    if (service) CloseServiceHandle(service);
    CloseServiceHandle(sc);
    return error;
}

DWORD service_start_mode(BOOL enabled)
{
    SC_HANDLE sc = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!sc) return GetLastError();
    SC_HANDLE service = OpenServiceW(sc, SERVICE_NAME, SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG);
    DWORD error = service ? check_service(service) : GetLastError();
    if (!error && !ChangeServiceConfigW(service, SERVICE_NO_CHANGE,
        enabled ? SERVICE_AUTO_START : SERVICE_DEMAND_START, SERVICE_NO_CHANGE,
        NULL, NULL, NULL, NULL, NULL, NULL, NULL))
        error = GetLastError();
    if (service) CloseServiceHandle(service);
    CloseServiceHandle(sc);
    return error;
}

static DWORD configure_service(SC_HANDLE service)
{
    SERVICE_DESCRIPTIONW desc = {L"Per-application DPI bypass and optional Windows encrypted DNS."};
    SERVICE_SID_INFO sid = {SERVICE_SID_TYPE_UNRESTRICTED};
    SC_ACTION actions[] = {{SC_ACTION_RESTART, 2000}, {SC_ACTION_RESTART, 10000},
                           {SC_ACTION_RESTART, 30000}, {SC_ACTION_NONE, 0}};
    SERVICE_FAILURE_ACTIONSW recovery = {86400, NULL, NULL, ARRAYSIZE(actions), actions};
    SERVICE_FAILURE_ACTIONS_FLAG on_error = {TRUE};
    if (!ChangeServiceConfigW(service, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
            NULL, NULL, NULL, NULL, NULL, NULL, PRODUCT) ||
        !ChangeServiceConfig2W(service, SERVICE_CONFIG_DESCRIPTION, &desc) ||
        !ChangeServiceConfig2W(service, SERVICE_CONFIG_SERVICE_SID_INFO, &sid) ||
        !ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS, &recovery) ||
        !ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &on_error))
        return GetLastError();
    return ERROR_SUCCESS;
}

static DWORD register_uninstall(void)
{
    wchar_t location[MAX_PATH], exe[MAX_PATH], command[MAX_PATH + 32];
    if (!app_path(NULL, location) || !app_path(EXE_NAME, exe) ||
        FAILED(StringCchPrintfW(command, ARRAYSIZE(command), L"\"%ls\" --uninstall", exe)))
        return ERROR_BAD_PATHNAME;
    HKEY key;
    DWORD error = RegCreateKeyExW(HKEY_LOCAL_MACHINE, UNINSTALL_KEY, 0, NULL,
        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, NULL, &key, NULL);
    if (error) return error;
    struct {const wchar_t *name, *value;} values[] = {
        {L"DisplayName", PRODUCT}, {L"DisplayVersion", VERSION}, {L"Publisher", L"Selman Sonmez"},
        {L"DisplayIcon", exe}, {L"InstallLocation", location}, {L"UninstallString", command}
    };
    for (size_t i = 0; !error && i < ARRAYSIZE(values); ++i)
        error = RegSetValueExW(key, values[i].name, 0, REG_SZ, (const BYTE *)values[i].value,
            (DWORD)((wcslen(values[i].value) + 1) * sizeof(wchar_t)));
    RegCloseKey(key);
    return error;
}

static DWORD start_menu_link(BOOL remove)
{
    wchar_t folder[MAX_PATH], link[MAX_PATH], exe[MAX_PATH];
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_COMMON_PROGRAMS, NULL, SHGFP_TYPE_CURRENT, folder)) ||
        FAILED(StringCchPrintfW(link, MAX_PATH, L"%ls\\Ferry.lnk", folder)) ||
        !app_path(EXE_NAME, exe))
        return ERROR_BAD_PATHNAME;
    if (remove) {
        if (DeleteFileW(link) || GetLastError() == ERROR_FILE_NOT_FOUND) return ERROR_SUCCESS;
        return GetLastError();
    }
    HRESULT initialized = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(initialized)) return HRESULT_CODE(initialized);
    IShellLinkW *shortcut = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER,
        &IID_IShellLinkW, (void **)&shortcut);
    if (SUCCEEDED(hr)) {
        IPersistFile *persist = NULL;
        hr = IShellLinkW_SetPath(shortcut, exe);
        if (SUCCEEDED(hr))
            hr = IShellLinkW_QueryInterface(shortcut, &IID_IPersistFile, (void **)&persist);
        if (SUCCEEDED(hr)) {
            hr = IPersistFile_Save(persist, link, TRUE);
            IPersistFile_Release(persist);
        }
        IShellLinkW_Release(shortcut);
    }
    CoUninitialize();
    return SUCCEEDED(hr) ? ERROR_SUCCESS : HRESULT_CODE(hr);
}

static DWORD replace_executable(BOOL *replaced)
{
    wchar_t self[MAX_PATH], target[MAX_PATH], staged[MAX_PATH], previous[MAX_PATH];
    if (!module_path(self) || !app_path(EXE_NAME, target) ||
        !app_path(L"Ferry.new", staged) || !app_path(L"Ferry.previous", previous))
        return ERROR_BAD_PATHNAME;
    *replaced = FALSE;
    if (equal_text(self, target)) return ERROR_SUCCESS;
    wchar_t package[MAX_PATH];
    if (!app_path(STAGED_PACKAGE, package) || !equal_text(self, package))
        return ERROR_ACCESS_DENIED;

    DeleteFileW(staged);
    /* Hold the running image file open without write/delete sharing through
     * staging. Setup never stages a path supplied as an installer argument. */
    HANDLE source = CreateFileW(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (source == INVALID_HANDLE_VALUE) return GetLastError();
    BY_HANDLE_FILE_INFORMATION identity;
    DWORD error = ERROR_SUCCESS;
    if (!GetFileInformationByHandle(source, &identity) ||
        (identity.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) {
        CloseHandle(source);
        return ERROR_ACCESS_DENIED;
    }
    HANDLE output = CreateFileW(staged, GENERIC_WRITE, 0, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, NULL);
    if (output == INVALID_HANDLE_VALUE) {
        error = GetLastError();
    } else {
        BYTE buffer[65536];
        DWORD count, written;
        for (;;) {
            if (!ReadFile(source, buffer, sizeof buffer, &count, NULL)) {
                error = GetLastError();
                break;
            }
            if (!count) break;
            if (!WriteFile(output, buffer, count, &written, NULL) || written != count) {
                error = ERROR_WRITE_FAULT;
                break;
            }
        }
        if (!error && !FlushFileBuffers(output)) error = GetLastError();
        CloseHandle(output);
    }
    CloseHandle(source);
    if (!error) {
        if (!MoveFileExW(target, previous, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) &&
            GetLastError() != ERROR_FILE_NOT_FOUND)
            error = GetLastError();
        else if (!MoveFileExW(staged, target, MOVEFILE_WRITE_THROUGH)) {
            error = GetLastError();
            MoveFileExW(previous, target, MOVEFILE_WRITE_THROUGH);
        } else
            *replaced = TRUE;
    }
    if (error) DeleteFileW(staged);
    return error;
}

static DWORD remove_file(const wchar_t *leaf)
{
    wchar_t path[MAX_PATH];
    if (!app_path(leaf, path)) return ERROR_BAD_PATHNAME;
    if (DeleteFileW(path) || GetLastError() == ERROR_FILE_NOT_FOUND) return ERROR_SUCCESS;

    /* Loaded images may stay locked through uninstall. Retire under a
     * unique name so a queued reboot deletion cannot target a reinstall. */
    if (GetLastError() == ERROR_ACCESS_DENIED || GetLastError() == ERROR_SHARING_VIOLATION) {
        UINT64 number;
        if (BCryptGenRandom(NULL, (PUCHAR)&number, sizeof number, BCRYPT_USE_SYSTEM_PREFERRED_RNG))
            return ERROR_GEN_FAILURE;
        wchar_t retired[MAX_PATH], name[64];
        StringCchPrintfW(name, ARRAYSIZE(name), L"retired-%016llx", (unsigned long long)number);
        if (!app_path(name, retired)) return ERROR_BAD_PATHNAME;
        if (!MoveFileExW(path, retired, MOVEFILE_WRITE_THROUGH)) return GetLastError();
        if (!DeleteFileW(retired) && !MoveFileExW(retired, NULL, MOVEFILE_DELAY_UNTIL_REBOOT))
            return GetLastError();
        return ERROR_SUCCESS;
    }
    return GetLastError();
}

static void remove_controller_preferences(void)
{
    wchar_t controller[CONTROLLER_CHARS], key_path[300];
    if (read_state(OWNER_FILE, controller, sizeof controller) ||
        !wmemchr(controller, 0, ARRAYSIZE(controller)) ||
        wcsspn(controller, L"S-0123456789") != wcslen(controller))
        return;
    HKEY key;
    if (SUCCEEDED(StringCchPrintfW(key_path, ARRAYSIZE(key_path),
        L"%ls\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", controller)) &&
        !RegOpenKeyExW(HKEY_USERS, key_path, 0, KEY_SET_VALUE, &key)) {
        RegDeleteValueW(key, L"Ferry.Service");
        RegCloseKey(key);
    }
    if (SUCCEEDED(StringCchPrintfW(key_path, ARRAYSIZE(key_path),
        L"%ls\\Software\\Ferry", controller)))
        RegDeleteKeyW(HKEY_USERS, key_path);
}

static DWORD uninstall_product(SC_HANDLE service)
{
    DWORD error = service ? stop_service(service) : ERROR_SUCCESS;
    if (error) return error;
    error = dns_uninstall();
    if (error) return error;
    if (service && !DeleteService(service) && GetLastError() != ERROR_SERVICE_MARKED_FOR_DELETE)
        return GetLastError();
    remove_controller_preferences();
    static const wchar_t *owned[] = {L"WinDivert.dll", L"WinDivert64.sys", L"LICENSE.txt",
        L"NOTICE.txt", L"WinDivert-LICENSE.txt", L"WinDivert-source.zip", STATE_FILE,
        OWNER_FILE, LOG_FILE, L"Ferry.new", L"Ferry.previous", EXE_NAME};
    for (size_t i = 0; i < ARRAYSIZE(owned); ++i) {
        error = remove_file(owned[i]);
        if (error) return error;
    }
    error = start_menu_link(TRUE);
    if (error) return error;
    error = RegDeleteKeyW(HKEY_LOCAL_MACHINE, UNINSTALL_KEY);
    if (error != ERROR_SUCCESS && error != ERROR_FILE_NOT_FOUND) return error;
    wchar_t directory[MAX_PATH];
    if (app_path(NULL, directory) && !RemoveDirectoryW(directory) &&
        GetLastError() == ERROR_DIR_NOT_EMPTY)
        MoveFileExW(directory, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
    return ERROR_SUCCESS;
}

DWORD setup_apply(const wchar_t *controller, BOOL uninstall)
{
    wchar_t self[MAX_PATH], target[MAX_PATH], package[MAX_PATH];
    if (!module_path(self) || !app_path(EXE_NAME, target) ||
        !app_path(STAGED_PACKAGE, package) ||
        (!equal_text(self, target) && (uninstall || !equal_text(self, package))))
        return ERROR_ACCESS_DENIED;
    if (!protected_directory(FALSE)) return GetLastError();
    wchar_t lock_path[MAX_PATH];
    if (!app_path(L"setup.lock", lock_path)) return ERROR_BAD_PATHNAME;
    HANDLE setup_lock = CreateFileW(lock_path, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (setup_lock == INVALID_HANDLE_VALUE) return GetLastError();
    DWORD error = ERROR_SUCCESS;
    SC_HANDLE sc = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT |
        (uninstall ? 0 : SC_MANAGER_CREATE_SERVICE));
    SC_HANDLE service = NULL;
    if (!sc) {
        error = GetLastError();
        goto finish;
    }
    DWORD rights = SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG |
        SERVICE_START | SERVICE_STOP | DELETE;
    service = OpenServiceW(sc, SERVICE_NAME, rights);
    if (service) error = check_service(service);
    else if (GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST) error = GetLastError();
    if (error) goto finish;
    if (uninstall) {
        error = uninstall_product(service);
        goto finish;
    }

    wchar_t sid[CONTROLLER_CHARS] = {0};
    PSID parsed = NULL;
    if (!controller || !ConvertStringSidToSidW(controller, &parsed) ||
        FAILED(StringCchCopyW(sid, ARRAYSIZE(sid), controller))) {
        if (parsed) LocalFree(parsed);
        error = ERROR_INVALID_SID;
        goto finish;
    }
    LocalFree(parsed);
    wchar_t existing[CONTROLLER_CHARS];
    DWORD owner_error = read_state(OWNER_FILE, existing, sizeof existing);
    if (owner_error == ERROR_FILE_NOT_FOUND) error = write_state(OWNER_FILE, sid, sizeof sid);
    else if (owner_error) error = owner_error;
    if (error) goto finish;

    BOOL replaced = FALSE, created = FALSE, restart_old = FALSE;
    if (service) {
        SERVICE_STATUS_PROCESS status;
        error = query(service, &status);
        if (error) goto finish;
        restart_old = status.dwCurrentState != SERVICE_STOPPED;
        error = stop_service(service);
        if (error) goto finish;
    }
    error = verify_resources();
    if (!error) error = install_resources();
    if (!error) error = replace_executable(&replaced);
    if (!error && !service) {
        wchar_t command[MAX_PATH + 20];
        if (!expected_command(command)) error = ERROR_BAD_PATHNAME;
        else {
            service = CreateServiceW(sc, SERVICE_NAME, PRODUCT, rights,
                SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                command, NULL, NULL, NULL, NULL, NULL);
            if (service) created = TRUE;
            else error = GetLastError();
        }
    }
    if (!error) error = configure_service(service);
    if (!error) error = start_service(service);
    if (!error) error = register_uninstall();
    if (!error) error = start_menu_link(FALSE);
    if (error && (created || replaced)) {
        if (service) stop_service(service);
        if (created) DeleteService(service);
        if (replaced) {
            wchar_t previous[MAX_PATH], target[MAX_PATH];
            if (app_path(L"Ferry.previous", previous) && app_path(EXE_NAME, target)) {
                if (created && GetFileAttributesW(previous) == INVALID_FILE_ATTRIBUTES)
                    DeleteFileW(target);
                else
                    MoveFileExW(previous, target, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
            }
        }
    } else if (!error) {
        wchar_t previous[MAX_PATH];
        if (app_path(L"Ferry.previous", previous)) DeleteFileW(previous);
    }
    if (error && restart_old && service) start_service(service);

finish:
    if (service) CloseServiceHandle(service);
    if (sc) CloseServiceHandle(sc);
    CloseHandle(setup_lock);
    return error;
}
