#include "ipc.h"
#include <sddl.h>
#include <strsafe.h>

enum { SERVER_IO_TIMEOUT = 2500, CLIENT_IO_TIMEOUT = 15000 };

static DWORD finish_io(HANDLE pipe, OVERLAPPED *operation, HANDLE stop, DWORD timeout, DWORD *size)
{
    HANDLE events[] = {operation->hEvent, stop};
    DWORD ready = WaitForMultipleObjects(stop ? 2 : 1, events, FALSE, timeout);
    if (ready == WAIT_OBJECT_0)
        return GetOverlappedResult(pipe, operation, size, FALSE) ? ERROR_SUCCESS : GetLastError();
    DWORD result = ready == WAIT_TIMEOUT ? ERROR_TIMEOUT :
        ready == WAIT_OBJECT_0 + 1 ? ERROR_OPERATION_ABORTED : GetLastError();
    CancelIoEx(pipe, operation);
    GetOverlappedResult(pipe, operation, size, TRUE);
    return result;
}

static DWORD transfer(HANDLE pipe, HANDLE event, HANDLE stop, BOOL write, void *data, DWORD length,
    DWORD timeout)
{
    ResetEvent(event);
    OVERLAPPED operation = {.hEvent = event};
    DWORD size = 0;
    BOOL done = write ? WriteFile(pipe, data, length, &size, &operation) :
        ReadFile(pipe, data, length, &size, &operation);
    DWORD result = done ? ERROR_SUCCESS : GetLastError();
    if (result == ERROR_IO_PENDING)
        result = finish_io(pipe, &operation, stop, timeout, &size);
    if (result) return result;
    return size == length ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}

HANDLE ipc_create(const wchar_t *controller)
{
    wchar_t acl[440];
    /* Grant read/write data explicitly. FILE_CREATE_PIPE_INSTANCE shares a
     * bit with FILE_APPEND_DATA and must stay outside the controller ACE. */
    if (FAILED(StringCchPrintfW(acl, ARRAYSIZE(acl),
        L"O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x100083;;;%ls)", controller))) {
        SetLastError(ERROR_INVALID_SID);
        return INVALID_HANDLE_VALUE;
    }
    PSECURITY_DESCRIPTOR descriptor;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(acl, SDDL_REVISION_1, &descriptor, NULL))
        return INVALID_HANDLE_VALUE;
    SECURITY_ATTRIBUTES sa = {sizeof sa, descriptor, FALSE};
    HANDLE pipe = CreateNamedPipeW(PIPE_NAME, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
        FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1, sizeof(Reply), sizeof(Request), SERVER_IO_TIMEOUT, &sa);
    DWORD error = GetLastError();
    LocalFree(descriptor);
    SetLastError(error);
    return pipe;
}

static BOOL allowed(HANDLE pipe, PSID controller)
{
    ULONG session;
    if (!GetNamedPipeClientSessionId(pipe, &session) || !session ||
        !ImpersonateNamedPipeClient(pipe)) return FALSE;
    HANDLE token;
    BOOL opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token);
    BOOL ok = FALSE;
    if (opened) {
        union { TOKEN_USER user; BYTE buffer[256]; } user;
        DWORD size;
        BYTE sid[SECURITY_MAX_SID_SIZE];
        DWORD sid_size = sizeof sid;
        BOOL admin = FALSE, interactive = FALSE;
        if (CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, sid, &sid_size))
            CheckTokenMembership(token, sid, &admin);
        sid_size = sizeof sid;
        if (CreateWellKnownSid(WinInteractiveSid, NULL, sid, &sid_size))
            CheckTokenMembership(token, sid, &interactive);
        if (GetTokenInformation(token, TokenUser, &user, sizeof user, &size))
            ok = admin || (interactive && EqualSid(controller, user.user.User.Sid));
        CloseHandle(token);
    }
    if (!RevertToSelf()) ExitProcess(ERROR_CANNOT_IMPERSONATE);
    return ok;
}

DWORD ipc_listen(HANDLE pipe, HANDLE stop, const wchar_t *controller, IpcHandler handler)
{
    PSID sid;
    if (!ConvertStringSidToSidW(controller, &sid)) return GetLastError();
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!event) {
        DWORD error = GetLastError();
        LocalFree(sid);
        return error;
    }

    DWORD error = ERROR_SUCCESS;
    while (WaitForSingleObject(stop, 0) == WAIT_TIMEOUT) {
        ResetEvent(event);
        OVERLAPPED connected = {.hEvent = event};
        if (!ConnectNamedPipe(pipe, &connected)) {
            error = GetLastError();
            if (error == ERROR_IO_PENDING) {
                DWORD ignored;
                error = finish_io(pipe, &connected, stop, INFINITE, &ignored);
            }
            if (error == ERROR_PIPE_CONNECTED) error = ERROR_SUCCESS;
            else if (error == ERROR_NO_DATA || error == ERROR_PIPE_NOT_CONNECTED ||
                     error == ERROR_BROKEN_PIPE) {
                DisconnectNamedPipe(pipe);
                error = ERROR_SUCCESS;
                continue;
            }
            if (error) break;
        }

        Request request;
        Reply reply = {.magic = REQUEST_MAGIC, .error = ERROR_ACCESS_DENIED};
        if (!transfer(pipe, event, stop, FALSE, &request, sizeof request, SERVER_IO_TIMEOUT)) {
            if (allowed(pipe, sid))
                reply.error = request.magic == REQUEST_MAGIC ? handler(&request, &reply) : ERROR_INVALID_DATA;
            DWORD result = transfer(pipe, event, stop, TRUE, &reply, sizeof reply, SERVER_IO_TIMEOUT);
            if (result && result != ERROR_BROKEN_PIPE && result != ERROR_NO_DATA &&
                result != ERROR_OPERATION_ABORTED && result != ERROR_TIMEOUT)
                log_event(L"Service response write", result);
            if (!result) {
                /* DisconnectNamedPipe discards unread data. The bounded
                 * acknowledgment ensures the client has consumed the reply. */
                BYTE ack;
                transfer(pipe, event, stop, FALSE, &ack, sizeof ack, SERVER_IO_TIMEOUT);
            }
            if (!reply.error && request.command == CMD_STOP) SetEvent(stop);
        }
        DisconnectNamedPipe(pipe);
    }

    CloseHandle(event);
    LocalFree(sid);
    return error == ERROR_OPERATION_ABORTED ? ERROR_SUCCESS : error;
}

DWORD service_client(const Request *request, Reply *reply)
{
    SERVICE_STATUS_PROCESS status;
    DWORD error = service_query(&status);
    if (error) return error;
    if (status.dwCurrentState != SERVICE_RUNNING || !status.dwProcessId)
        return ERROR_SERVICE_NOT_ACTIVE;
    HANDLE pipe = CreateFileW(PIPE_NAME, FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT |
        SECURITY_IDENTIFICATION, NULL);
    if (pipe == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY &&
        WaitNamedPipeW(PIPE_NAME, SERVER_IO_TIMEOUT))
        pipe = CreateFileW(PIPE_NAME, FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE, 0, NULL,
            OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT |
            SECURITY_IDENTIFICATION, NULL);
    if (pipe == INVALID_HANDLE_VALUE) return GetLastError();

    ULONG pid;
    HANDLE event = NULL;
    if (!GetNamedPipeServerProcessId(pipe, &pid) || pid != status.dwProcessId)
        error = ERROR_ACCESS_DENIED;
    else {
        /*
         * Read the fixed reply as a byte stream. The client requests no
         * WRITE_ATTRIBUTES right and may have only read/write-data rights.
         * A short success is rejected by transfer().
         */
        event = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!event) error = GetLastError();
    }
    if (!error) error = transfer(pipe, event, NULL, TRUE, (void *)request, sizeof *request,
        SERVER_IO_TIMEOUT);
    if (!error) error = transfer(pipe, event, NULL, FALSE, reply, sizeof *reply, CLIENT_IO_TIMEOUT);
    if (!error && reply->magic != REQUEST_MAGIC) error = ERROR_INVALID_DATA;
    if (!error) {
        BYTE ack = 1;
        transfer(pipe, event, NULL, TRUE, &ack, sizeof ack, SERVER_IO_TIMEOUT);
    }
    if (event) CloseHandle(event);
    CloseHandle(pipe);
    return error;
}
