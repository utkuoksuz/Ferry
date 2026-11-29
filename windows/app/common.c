#include "ferry.h"
#include <bcrypt.h>
#include <sddl.h>
#include <aclapi.h>
#include <shlobj.h>
#include <shellapi.h>
#include <strsafe.h>
#include <wchar.h>

static const wchar_t directory_acl[] = L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

BOOL equal_text(const wchar_t *a, const wchar_t *b)
{
    return CompareStringOrdinal(a, -1, b, -1, TRUE) == CSTR_EQUAL;
}

const wchar_t *basename_w(const wchar_t *path)
{
    const wchar_t *slash = wcsrchr(path, L'\\');
    return slash ? slash + 1 : path;
}

BOOL ends_exe(const wchar_t *s)
{
    size_t length = wcslen(s);
    return length > 4 && equal_text(s + length - 4, L".exe");
}

BOOL normalize_path(const wchar_t *path, wchar_t out[RULE_PATH])
{
    wchar_t source[RULE_PATH];
    if (wcsncmp(path, L"\\\\?\\", 4) == 0 && path[4] && path[5] == L':') path += 4;
    if (FAILED(StringCchCopyW(source, RULE_PATH, path))) return FALSE;
    for (wchar_t *p = source; *p; ++p) {
        if (*p == L'/') *p = L'\\';
        if (*p < 32 || wcschr(L"<>|\"?*", *p)) return FALSE;
        if (*p == L':' && p != source + 1) return FALSE;
    }
    if (!((source[0] >= L'A' && source[0] <= L'Z') ||
          (source[0] >= L'a' && source[0] <= L'z')) ||
        source[1] != L':' || source[2] != L'\\')
        return FALSE;
    DWORD length = GetFullPathNameW(source, RULE_PATH, out, NULL);
    return length > 0 && length < RULE_PATH && ends_exe(basename_w(out));
}

BOOL selected_path(const wchar_t *path, wchar_t out[RULE_PATH])
{
    wchar_t normalized[RULE_PATH], final_path[RULE_PATH];
    if (!normalize_path(path, normalized)) return FALSE;
    HANDLE file = CreateFileW(normalized, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    DWORD n = GetFinalPathNameByHandleW(file, final_path, RULE_PATH, VOLUME_NAME_DOS);
    CloseHandle(file);
    return n && n < RULE_PATH && normalize_path(final_path, out);
}

BOOL rule_matches(const Rule *rule, const wchar_t *path)
{
    const wchar_t *value = rule->kind == RULE_NAME_EXACT ? basename_w(path) : path;
    return rule->enabled && equal_text(rule->match, value);
}

BOOL same_guid(const GUID *a, const GUID *b)
{
    return memcmp(a, b, sizeof *a) == 0;
}

static const wchar_t *const discord_names[] = {L"Discord.exe", L"DiscordPTB.exe", L"DiscordCanary.exe"};

BOOL discord_executable(const wchar_t *path)
{
    const wchar_t *name = basename_w(path);
    for (size_t i = 0; i < ARRAYSIZE(discord_names); ++i)
        if (equal_text(name, discord_names[i])) return TRUE;
    return FALSE;
}

BOOL settings_discord_enabled(const Settings *s)
{
    for (uint32_t i = 0; i < s->count && i < MAX_RULES; ++i)
        if (s->rules[i].enabled && discord_executable(s->rules[i].match)) return TRUE;
    return FALSE;
}

void settings_default(Settings *s)
{
    ZeroMemory(s, sizeof *s);
    s->version = FORMAT_VERSION;
    s->enabled = 1;
    s->autostart = 1;
    s->split = 2;
    s->discord_decoys = 1;
    const wchar_t *const *names = discord_names;
    s->count = ARRAYSIZE(discord_names);
    for (uint32_t index = 0; index < s->count; ++index) {
        s->rules[index].kind = RULE_NAME_EXACT;
        s->rules[index].enabled = 1;
        StringCchCopyW(s->rules[index].match, RULE_PATH, names[index]);
    }
}

BOOL settings_valid(const Settings *s)
{
    if (s->version != FORMAT_VERSION || s->enabled > 1 || s->verbose > 1 || s->autostart > 1 ||
        s->count > MAX_RULES || s->strategy > STRATEGY_TLS_DECOY ||
        s->split < 1 || s->split > 64 || s->reverse > 1 || s->doh > 1 ||
        s->discord_decoys > 1 ||
        s->adapter_count > MAX_ADAPTERS || (s->doh && !s->adapter_count))
        return FALSE;

    for (uint32_t i = 0; i < s->count; ++i) {
        const Rule *r = &s->rules[i];
        if (r->enabled > 1 || !wmemchr(r->match, 0, RULE_PATH) || !ends_exe(r->match))
            return FALSE;
        if (r->kind == RULE_PATH_EXACT) {
            wchar_t normal[RULE_PATH];
            if (!normalize_path(r->match, normal) || !equal_text(r->match, normal))
                return FALSE;
        } else {
            if (r->kind != RULE_NAME_EXACT || wcslen(r->match) > 255 ||
                wcspbrk(r->match, L"\\/:<>|\"?*") || r->match[0] < 33)
                return FALSE;
            for (const wchar_t *p = r->match; *p; ++p)
                if (*p < 32) return FALSE;
        }
        for (uint32_t j = 0; j < i; ++j) {
            const Rule *other = &s->rules[j];
            if (r->kind == other->kind ? equal_text(r->match, other->match) :
                equal_text(basename_w(r->match), basename_w(other->match)))
                return FALSE;
        }
    }
    static const GUID zero = {0};
    for (uint32_t i = 0; i < s->adapter_count; ++i) {
        if (same_guid(&zero, &s->adapters[i])) return FALSE;
        for (uint32_t j = 0; j < i; ++j)
            if (same_guid(&s->adapters[i], &s->adapters[j])) return FALSE;
    }
    return TRUE;
}

BOOL settings_have_rules(const Settings *s)
{
    for (uint32_t i = 0; i < s->count; ++i)
        if (s->rules[i].enabled) return TRUE;
    return FALSE;
}

uint64_t ticks_now(void)
{
    LARGE_INTEGER ticks;
    QueryPerformanceCounter(&ticks);
    return ticks.QuadPart;
}

uint64_t ticks_frequency(void)
{
    LARGE_INTEGER ticks;
    QueryPerformanceFrequency(&ticks);
    return ticks.QuadPart;
}

uint64_t file_time(FILETIME time)
{
    return ((uint64_t)time.dwHighDateTime << 32) | time.dwLowDateTime;
}

BOOL app_path(const wchar_t *leaf, wchar_t out[MAX_PATH])
{
    return program_files_path(INSTALL_FOLDER, leaf, out);
}

BOOL program_files_path(const wchar_t *folder, const wchar_t *leaf, wchar_t out[MAX_PATH])
{
    wchar_t base[MAX_PATH] = {0};
    DWORD bytes = sizeof base;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion",
        L"ProgramFilesDir", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, base, &bytes) ||
        !base[0] || base[1] != L':' || base[2] != L'\\' ||
        wcspbrk(base + 3, L":*/?<>|\"") || base[wcslen(base) - 1] == L'\\')
        return FALSE;
    return SUCCEEDED(leaf ?
        StringCchPrintfW(out, MAX_PATH, L"%ls\\%ls\\%ls", base, folder, leaf) :
        StringCchPrintfW(out, MAX_PATH, L"%ls\\%ls", base, folder));
}

BOOL module_path(wchar_t out[MAX_PATH])
{
    DWORD n = GetModuleFileNameW(NULL, out, MAX_PATH);
    return n > 0 && n < MAX_PATH;
}

static BOOL plain_parents(const wchar_t *directory)
{
    wchar_t path[MAX_PATH];
    if (FAILED(StringCchCopyW(path, MAX_PATH, directory))) return FALSE;
    for (wchar_t *slash = wcschr(path + 3, L'\\'); slash;
        slash = wcschr(slash + 1, L'\\')) {
        *slash = 0;
        DWORD attributes = GetFileAttributesW(path);
        *slash = L'\\';
        if (attributes == INVALID_FILE_ATTRIBUTES ||
            (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) !=
                FILE_ATTRIBUTE_DIRECTORY)
            return FALSE;
    }
    return TRUE;
}

BOOL protected_directory(BOOL create)
{
    wchar_t path[MAX_PATH];
    PSECURITY_DESCRIPTOR expected = NULL, actual = NULL;
    PACL expected_acl = NULL, actual_acl = NULL;
    PSID expected_owner = NULL, owner = NULL;
    BOOL present, defaulted;
    if (!app_path(NULL, path) || !plain_parents(path)) {
        SetLastError(ERROR_BAD_PATHNAME);
        return FALSE;
    }
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        directory_acl, SDDL_REVISION_1, &expected, NULL))
        return FALSE;
    SECURITY_ATTRIBUTES sa = {sizeof sa, expected, FALSE};
    if (create && !CreateDirectoryW(path, &sa) && GetLastError() != ERROR_ALREADY_EXISTS) {
        DWORD error = GetLastError();
        LocalFree(expected);
        SetLastError(error);
        return FALSE;
    }
    HANDLE dir = CreateFileW(path, READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    BOOL ok = FALSE;
    DWORD error = GetLastError();
    if (dir != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION info;
        SECURITY_DESCRIPTOR_CONTROL control;
        DWORD revision;
        if (GetFileInformationByHandle(dir, &info) &&
            (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ==
            FILE_ATTRIBUTE_DIRECTORY &&
            GetSecurityInfo(dir, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION |
                DACL_SECURITY_INFORMATION, &owner, NULL, &actual_acl, NULL, &actual) == ERROR_SUCCESS &&
            GetSecurityDescriptorControl(actual, &control, &revision) &&
            (control & SE_DACL_PROTECTED) &&
            GetSecurityDescriptorOwner(expected, &expected_owner, &defaulted) &&
            EqualSid(owner, expected_owner) &&
            GetSecurityDescriptorDacl(expected, &present, &expected_acl, &defaulted) &&
            actual_acl && actual_acl->AceCount == expected_acl->AceCount) {
            ok = TRUE;
            for (DWORD i = 0; i < actual_acl->AceCount; ++i) {
                PVOID have, want;
                if (!GetAce(actual_acl, i, &have) || !GetAce(expected_acl, i, &want) ||
                    ((PACE_HEADER)have)->AceSize != ((PACE_HEADER)want)->AceSize ||
                    memcmp(have, want, ((PACE_HEADER)want)->AceSize)) {
                    ok = FALSE;
                    break;
                }
            }
        }
        CloseHandle(dir);
        error = ERROR_ACCESS_DENIED;
    }
    if (actual) LocalFree(actual);
    LocalFree(expected);
    if (!ok) SetLastError(error);
    return ok;
}

DWORD read_state(const wchar_t *name, void *data, DWORD size)
{
    wchar_t path[MAX_PATH];
    if (!app_path(name, path)) return ERROR_BAD_PATHNAME;
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) return GetLastError();
    BY_HANDLE_FILE_INFORMATION info;
    DWORD n;
    DWORD result = ERROR_INVALID_DATA;
    if (GetFileInformationByHandle(file, &info) &&
        !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
        info.nNumberOfLinks == 1 && !info.nFileSizeHigh && info.nFileSizeLow == size &&
        ReadFile(file, data, size, &n, NULL) && n == size)
        result = ERROR_SUCCESS;
    CloseHandle(file);
    return result;
}

DWORD write_state(const wchar_t *name, const void *data, DWORD size)
{
    wchar_t path[MAX_PATH], temp[MAX_PATH], leaf[48];
    ULONG64 random;
    if (BCryptGenRandom(NULL, (PUCHAR)&random, sizeof random, BCRYPT_USE_SYSTEM_PREFERRED_RNG))
        return ERROR_GEN_FAILURE;
    StringCchPrintfW(leaf, ARRAYSIZE(leaf), L"write-%016llx.tmp", (unsigned long long)random);
    if (!app_path(name, path) || !app_path(leaf, temp)) return ERROR_BAD_PATHNAME;
    PSECURITY_DESCRIPTOR acl;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &acl, NULL))
        return GetLastError();
    SECURITY_ATTRIBUTES sa = {sizeof sa, acl, FALSE};
    HANDLE file = CreateFileW(temp, GENERIC_WRITE, 0, &sa, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, NULL);
    LocalFree(acl);
    if (file == INVALID_HANDLE_VALUE) return GetLastError();
    DWORD n;
    DWORD error = ERROR_SUCCESS;
    if (!WriteFile(file, data, size, &n, NULL) || !FlushFileBuffers(file))
        error = GetLastError();
    else if (n != size)
        error = ERROR_WRITE_FAULT;
    CloseHandle(file);
    if (!error && !MoveFileExW(temp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        error = GetLastError();
    if (error) DeleteFileW(temp);
    return error;
}

void log_event(const wchar_t *event, DWORD code)
{
    wchar_t path[MAX_PATH];
    if (!app_path(LOG_FILE, path)) return;
    PSECURITY_DESCRIPTOR acl;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &acl, NULL)) return;
    SECURITY_ATTRIBUTES sa = {sizeof sa, acl, FALSE};
    HANDLE log = CreateFileW(path, FILE_APPEND_DATA | FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
        &sa, OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    LocalFree(acl);
    if (log == INVALID_HANDLE_VALUE) return;
    SYSTEMTIME now;
    BY_HANDLE_FILE_INFORMATION info;
    GetSystemTime(&now);
    if (GetFileInformationByHandle(log, &info) && info.nNumberOfLinks == 1 &&
        !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        !info.nFileSizeHigh && info.nFileSizeLow < 131072) {
        wchar_t line[200];
        char utf8[600];
        StringCchPrintfW(line, ARRAYSIZE(line), L"%04u-%02u-%02uT%02u:%02u:%02uZ %ls (%lu)\r\n",
            now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond, event, code);
        int n = WideCharToMultiByte(CP_UTF8, 0, line, -1, utf8, sizeof utf8, NULL, NULL);
        DWORD done;
        if (n > 1) WriteFile(log, utf8, n - 1, &done, NULL);
    }
    CloseHandle(log);
}

void read_events(wchar_t *output, DWORD count)
{
    wchar_t path[MAX_PATH];
    output[0] = 0;
    if (!app_path(LOG_FILE, path)) return;
    HANDLE log = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (log == INVALID_HANDLE_VALUE) return;
    BY_HANDLE_FILE_INFORMATION info;
    if (GetFileInformationByHandle(log, &info) && info.nNumberOfLinks == 1 &&
        !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        char lines[3072];
        LARGE_INTEGER offset = {0};
        if (info.nFileSizeLow >= sizeof lines)
            offset.QuadPart = info.nFileSizeLow - sizeof lines + 1;
        DWORD read;
        if (SetFilePointerEx(log, offset, NULL, FILE_BEGIN) &&
            ReadFile(log, lines, sizeof lines - 1, &read, NULL) && read) {
            lines[read] = 0;
            char *start = offset.QuadPart ? strchr(lines, '\n') : lines;
            if (start) MultiByteToWideChar(CP_UTF8, 0, start + !!offset.QuadPart,
                -1, output, count);
        }
    }
    CloseHandle(log);
}

BOOL is_elevated(void)
{
    HANDLE token;
    TOKEN_ELEVATION elevation;
    DWORD n;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return FALSE;
    BOOL ok = GetTokenInformation(token, TokenElevation, &elevation, sizeof elevation, &n);
    CloseHandle(token);
    return ok && elevation.TokenIsElevated;
}

BOOL token_user_sid(wchar_t *value, size_t count)
{
    HANDLE token;
    union { TOKEN_USER user; BYTE bytes[256]; } data;
    DWORD n;
    LPWSTR sid = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return FALSE;
    BOOL ok = GetTokenInformation(token, TokenUser, &data, sizeof data, &n) &&
        ConvertSidToStringSidW(data.user.User.Sid, &sid);
    CloseHandle(token);
    if (ok) {
        ok = SUCCEEDED(StringCchCopyW(value, count, sid));
        LocalFree(sid);
    }
    return ok;
}

BOOL launch_elevated(HWND owner, const wchar_t *command, BOOL wait, DWORD *result)
{
    wchar_t path[MAX_PATH], system[MAX_PATH];
    if (!module_path(path) || !GetSystemDirectoryW(system, MAX_PATH)) return FALSE;
    SHELLEXECUTEINFOW launch = {.cbSize = sizeof launch, .fMask = SEE_MASK_NOCLOSEPROCESS,
        .hwnd = owner, .lpVerb = L"runas", .lpFile = path, .lpParameters = command,
        .lpDirectory = system, .nShow = SW_SHOWNORMAL};
    if (!ShellExecuteExW(&launch)) return FALSE;
    BOOL ok = TRUE;
    if (launch.hProcess) {
        if (wait) ok = WaitForSingleObject(launch.hProcess, INFINITE) == WAIT_OBJECT_0 &&
            (!result || GetExitCodeProcess(launch.hProcess, result));
        CloseHandle(launch.hProcess);
    }
    return ok;
}
