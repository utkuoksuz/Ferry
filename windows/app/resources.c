#include "divert.h"
#include <bcrypt.h>
#include <strsafe.h>
#include "resource_hashes.h"

typedef struct {
    WORD id;
    const wchar_t *name;
    const BYTE *digest;
} Resource;

static const Resource resources[] = {
    {RESOURCE_DLL, L"WinDivert.dll", hash_dll},
    {RESOURCE_DRIVER, L"WinDivert64.sys", hash_driver},
    {RESOURCE_LICENSE, L"LICENSE.txt", hash_license},
    {RESOURCE_NOTICE, L"NOTICE.txt", hash_notice},
    {RESOURCE_DIVERT_LICENSE, L"WinDivert-LICENSE.txt", hash_divert_license},
    {106, L"WinDivert-source.zip", hash_divert_source}
};

static BOOL authentic(const void *data, ULONG size, const BYTE *expected)
{
    BYTE digest[32];
    return BCryptHash(BCRYPT_SHA256_ALG_HANDLE, NULL, 0, (PUCHAR)data, size,
        digest, sizeof digest) == 0 && !memcmp(digest, expected, sizeof digest);
}

static const void *resource_data(const Resource *resource, DWORD *size)
{
    HRSRC found = FindResourceW(NULL, MAKEINTRESOURCEW(resource->id), RT_RCDATA);
    if (!found) return NULL;
    HGLOBAL loaded = LoadResource(NULL, found);
    *size = SizeofResource(NULL, found);
    const void *data = loaded ? LockResource(loaded) : NULL;
    return data && *size && authentic(data, *size, resource->digest) ? data : NULL;
}

DWORD verify_resources(void)
{
    for (size_t i = 0; i < ARRAYSIZE(resources); ++i) {
        DWORD size;
        if (!resource_data(&resources[i], &size)) return ERROR_CRC;
    }
    return ERROR_SUCCESS;
}

static BOOL authentic_file(const wchar_t *path, const Resource *resource)
{
    BY_HANDLE_FILE_INFORMATION info;
    DWORD size;
    const void *expected = resource_data(resource, &size);
    if (!expected) return FALSE;
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    BOOL ok = FALSE;
    if (GetFileInformationByHandle(file, &info) &&
        !(info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) &&
        info.nNumberOfLinks == 1 && !info.nFileSizeHigh && info.nFileSizeLow == size) {
        HANDLE map = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
        if (map) {
            const void *data = MapViewOfFile(map, FILE_MAP_READ, 0, 0, size);
            if (data) {
                ok = authentic(data, size, resource->digest);
                UnmapViewOfFile(data);
            }
            CloseHandle(map);
        }
    }
    CloseHandle(file);
    return ok;
}

DWORD install_resources(void)
{
    DWORD error = verify_resources();
    if (error) return error;
    for (size_t i = 0; i < ARRAYSIZE(resources); ++i) {
        const Resource *resource = &resources[i];
        DWORD size;
        wchar_t path[MAX_PATH], staged[MAX_PATH], leaf[64];
        if (!app_path(resource->name, path)) return ERROR_BAD_PATHNAME;
        if (authentic_file(path, resource)) continue;
        const void *data = resource_data(resource, &size);
        if (!data) return ERROR_CRC;
        StringCchPrintfW(leaf, ARRAYSIZE(leaf), L"resource-%u.new", resource->id);
        if (!app_path(leaf, staged)) return ERROR_BAD_PATHNAME;
        DeleteFileW(staged);
        HANDLE file = CreateFileW(staged, GENERIC_WRITE, 0, NULL, CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, NULL);
        if (file == INVALID_HANDLE_VALUE) return GetLastError();
        DWORD written;
        if (!WriteFile(file, data, size, &written, NULL) || !FlushFileBuffers(file))
            error = GetLastError();
        else if (written != size)
            error = ERROR_WRITE_FAULT;
        CloseHandle(file);
        if (!error && !authentic_file(staged, resource)) error = ERROR_CRC;
        if (!error && !MoveFileExW(staged, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            error = GetLastError();
        if (error) {
            DeleteFileW(staged);
            return error;
        }
    }
    return ERROR_SUCCESS;
}

DWORD load_divert(Divert *api, BOOL installed)
{
    wchar_t path[MAX_PATH], driver[MAX_PATH];
    ZeroMemory(api, sizeof *api);
    if (installed) {
        if (!protected_directory(FALSE) || !app_path(resources[0].name, path) ||
            !app_path(resources[1].name, driver))
            return ERROR_ACCESS_DENIED;
    } else {
#ifdef FERRY_TEST
        if (!module_path(path)) return ERROR_BAD_PATHNAME;
        wchar_t *slash = wcsrchr(path, L'\\');
        if (!slash || FAILED(StringCchCopyW(slash + 1, MAX_PATH - (slash + 1 - path), resources[0].name)))
            return ERROR_BAD_PATHNAME;
        if (FAILED(StringCchCopyW(driver, MAX_PATH, path))) return ERROR_BAD_PATHNAME;
        slash = wcsrchr(driver, L'\\');
        if (!slash || FAILED(StringCchCopyW(slash + 1, MAX_PATH - (slash + 1 - driver), resources[1].name)))
            return ERROR_BAD_PATHNAME;
#else
        return ERROR_ACCESS_DENIED;
#endif
    }
    if (!authentic_file(path, &resources[0]) || !authentic_file(driver, &resources[1]))
        return ERROR_CRC;

    api->module = LoadLibraryExW(path, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!api->module) return GetLastError();
#define LOAD(field, function) \
    do { \
        api->field = (__typeof__(api->field))(void *)GetProcAddress(api->module, #function); \
        if (!api->field) goto missing_export; \
    } while (0)
    LOAD(open, WinDivertOpen);
    LOAD(recv, WinDivertRecv);
    LOAD(send, WinDivertSend);
    LOAD(shutdown, WinDivertShutdown);
    LOAD(close, WinDivertClose);
    LOAD(set_param, WinDivertSetParam);
    LOAD(checksum, WinDivertHelperCalcChecksums);
    LOAD(parse, WinDivertHelperParsePacket);
    LOAD(host_to_network6, WinDivertHelperHtonIPv6Address);
    LOAD(compile, WinDivertHelperCompileFilter);
    LOAD(evaluate, WinDivertHelperEvalFilter);
#undef LOAD
    return ERROR_SUCCESS;

missing_export:
    FreeLibrary(api->module);
    ZeroMemory(api, sizeof *api);
    return ERROR_PROC_NOT_FOUND;
}
