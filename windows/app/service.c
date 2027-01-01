#include "ipc.h"
#include "dns.h"
#include "engine.h"
#include <sddl.h>
#include <bcrypt.h>
#include <wchar.h>

static struct {
    SERVICE_STATUS_HANDLE status;
    HANDLE stop, fault, dns_changed, resume, pipe, ipc_thread;
    SRWLOCK lock;
    Settings settings;
    uint64_t revision;
    DWORD engine_state, engine_error, ipc_error, retries;
    BOOL running;
    DnsStatus dns;
    wchar_t controller[CONTROLLER_CHARS];
} service = {.lock = SRWLOCK_INIT};

static void report(DWORD state, DWORD error)
{
    SERVICE_STATUS status = {.dwServiceType = SERVICE_WIN32_OWN_PROCESS,
        .dwCurrentState = state, .dwWin32ExitCode = error};
    if (state == SERVICE_RUNNING)
        status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN |
            SERVICE_ACCEPT_POWEREVENT;
    else if (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) {
        status.dwCheckPoint = 1;
        status.dwWaitHint = 20000;
    }
    SetServiceStatus(service.status, &status);
}

static DWORD WINAPI control(DWORD code, DWORD event, LPVOID data, LPVOID context)
{
    (void)data;
    (void)context;
    switch (code) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
            report(SERVICE_STOP_PENDING, ERROR_SUCCESS);
            if (service.stop) SetEvent(service.stop);
            return ERROR_SUCCESS;
        case SERVICE_CONTROL_POWEREVENT:
            if ((event == PBT_APMRESUMEAUTOMATIC || event == PBT_APMRESUMESUSPEND) && service.resume)
                SetEvent(service.resume);
            return ERROR_SUCCESS;
        case SERVICE_CONTROL_INTERROGATE:
            return ERROR_SUCCESS;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static void stop_engine(void)
{
    if (!service.running) return;
    DWORD error = engine_stop();
    if (error) log_event(L"Packet worker shutdown", error);
    service.running = FALSE;
}

static void run_engine(void)
{
    if (!service.settings.enabled || !settings_have_rules(&service.settings)) {
        stop_engine();
        service.engine_state = service.settings.enabled ? ENGINE_PAUSED : ENGINE_OFF;
        service.engine_error = 0;
        return;
    }
    if (service.running) {
        engine_update(&service.settings);
        return;
    }
    DWORD result = engine_start(&service.settings, service.fault);
    service.engine_error = result;
    service.engine_state = result ? ENGINE_ERROR : ENGINE_ACTIVE;
    service.running = !result;
    if (result) log_event(L"Packet engine startup", result);
    else if (service.settings.verbose) log_event(L"Packet engine active", 0);
}

static void refresh_dns(void)
{
    DWORD previous = service.dns.error;
    dns_sync(&service.settings, &service.dns);
    if (service.dns.error && service.dns.error != previous)
        log_event(L"DNS configuration", service.dns.error);
    else if (service.settings.verbose && service.dns.verified)
        log_event(L"DNS adapters verified", service.dns.verified);
}

static DWORD commit(const Settings *settings)
{
    BOOL change_start = settings->autostart != service.settings.autostart;
    DWORD error = change_start ? service_start_mode(settings->autostart) : ERROR_SUCCESS;
    if (error) return error;
    error = write_state(STATE_FILE, settings, sizeof *settings);
    if (error) {
        if (change_start) service_start_mode(service.settings.autostart);
        log_event(L"Save settings", error);
        return error;
    }
    service.settings = *settings;
    ++service.revision;
    return ERROR_SUCCESS;
}

static DWORD update_dns(const Settings *requested)
{
    Settings old = service.settings, candidate = *requested;
    if (!settings_valid(&candidate)) return ERROR_INVALID_DATA;
    DWORD error = commit(&candidate);
    if (error) return error;
    refresh_dns();
    if (candidate.doh && service.dns.error) {
        DWORD original = service.dns.error;
        error = commit(&old);
        if (error) return error;
        refresh_dns();
        return original;
    }
    service.retries = 0;
    run_engine();
    return service.dns.error;
}

static void snapshot(Reply *reply)
{
    reply->revision = service.revision;
    reply->settings = service.settings;
    DWORD fault = service.running ? engine_fault() : 0;
    reply->engine = fault ? ENGINE_ERROR : service.engine_state;
    reply->engine_error = fault ? fault : service.engine_error;
    reply->dns_error = service.dns.error;
    reply->dns_supported = service.dns.supported;
    reply->dns_verified = service.dns.verified;
    reply->dns_pending = service.dns.pending;
    reply->qpc_frequency = ticks_frequency();
    engine_metrics(&reply->metrics);
}

static DWORD handle_request(const Request *request, Reply *reply)
{
    DWORD error = ERROR_SUCCESS;
    AcquireSRWLockExclusive(&service.lock);
    if (WaitForSingleObject(service.stop, 0) == WAIT_OBJECT_0)
        error = ERROR_SHUTDOWN_IN_PROGRESS;
    else if (request->command != CMD_STATUS && request->command != CMD_LOG && request->command != CMD_VERIFY_DNS &&
        request->command != CMD_STOP &&
        request->revision != service.revision)
        error = ERROR_REVISION_MISMATCH;
    else switch (request->command) {
        case CMD_VERIFY_DNS:
            dns_verify(&service.settings, &service.dns);
            error = service.dns.error;
            break;
        case CMD_LOG:
            read_events(reply->events, ARRAYSIZE(reply->events));
            break;
        case CMD_STATUS:
            break;
        case CMD_APPLY: {
            Settings candidate = request->settings;
            candidate.doh = service.settings.doh;
            candidate.adapter_count = service.settings.adapter_count;
            memcpy(candidate.adapters, service.settings.adapters, sizeof candidate.adapters);
            if (!settings_valid(&candidate)) error = ERROR_INVALID_DATA;
            else if (!(error = commit(&candidate))) {
                service.retries = 0;
                run_engine();
            }
            break;
        }
        case CMD_DNS:
            if (!settings_valid(&request->settings)) error = ERROR_INVALID_DATA;
            else error = update_dns(&request->settings);
            break;
        case CMD_RESTORE_DEFAULTS: {
            Settings defaults;
            settings_default(&defaults);
            error = commit(&defaults);
            if (!error) {
                refresh_dns();
                service.retries = 0;
                run_engine();
                error = service.dns.error;
            }
            break;
        }
        case CMD_STOP:
            stop_engine();
            service.engine_state = ENGINE_OFF;
            break;
        default:
            error = ERROR_INVALID_FUNCTION;
            break;
    }
    snapshot(reply);
    ReleaseSRWLockExclusive(&service.lock);
    return error;
}

static DWORD WINAPI ipc_worker(void *unused)
{
    (void)unused;
    service.ipc_error = ipc_listen(service.pipe, service.stop, service.controller, handle_request);
    SetEvent(service.stop);
    return 0;
}

static DWORD load_configuration(void)
{
    if (!protected_directory(FALSE)) return GetLastError();
    DWORD error = read_state(OWNER_FILE, service.controller, sizeof service.controller);
    if (error) return error;
    PSID controller;
    if (!wmemchr(service.controller, 0, ARRAYSIZE(service.controller)) ||
        !ConvertStringSidToSidW(service.controller, &controller))
        return ERROR_INVALID_SID;
    LocalFree(controller);
    error = read_state(STATE_FILE, &service.settings, sizeof service.settings);
    if (error == ERROR_FILE_NOT_FOUND) {
        settings_default(&service.settings);
        error = write_state(STATE_FILE, &service.settings, sizeof service.settings);
    }
    if (error) return error;
    if (!settings_valid(&service.settings)) return ERROR_INVALID_DATA;
    return BCryptGenRandom(NULL, (PUCHAR)&service.revision, sizeof service.revision,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? ERROR_SUCCESS : ERROR_GEN_FAILURE;
}

static DWORD serve(void)
{
    DWORD result = load_configuration();
    if (result) return result;
    service.stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    service.fault = CreateEventW(NULL, FALSE, FALSE, NULL);
    service.dns_changed = CreateEventW(NULL, FALSE, FALSE, NULL);
    service.resume = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!service.stop || !service.fault || !service.dns_changed || !service.resume)
        return ERROR_NOT_ENOUGH_MEMORY;
    service.pipe = ipc_create(service.controller);
    if (service.pipe == INVALID_HANDLE_VALUE) return GetLastError();

    HANDLE notification = NULL;
    DWORD watch_error = dns_watch(service.dns_changed, &notification);
    if (watch_error) log_event(L"DNS interface notifications", watch_error);

    run_engine();
    refresh_dns();
    service.ipc_thread = CreateThread(NULL, 0, ipc_worker, NULL, 0, NULL);
    if (!service.ipc_thread) {
        result = GetLastError();
        goto finish;
    }
    report(SERVICE_RUNNING, ERROR_SUCCESS);
    log_event(L"Service started", 0);

    HANDLE events[] = {service.stop, service.fault, service.dns_changed, service.resume};
    ULONGLONG retry_at = 0;
    for (;;) {
        DWORD timeout = INFINITE;
        AcquireSRWLockShared(&service.lock);
        BOOL retry = service.engine_state == ENGINE_ERROR && service.retries < 4;
        ReleaseSRWLockShared(&service.lock);
        if (retry) {
            ULONGLONG now = GetTickCount64();
            if (!retry_at) retry_at = now + 2000;
            timeout = retry_at > now ? (DWORD)(retry_at - now) : 0;
        } else
            retry_at = 0;

        DWORD ready = WaitForMultipleObjects(ARRAYSIZE(events), events, FALSE, timeout);
        if (ready == WAIT_OBJECT_0) break;
        if (ready == WAIT_FAILED) {
            result = GetLastError();
            break;
        }

        AcquireSRWLockExclusive(&service.lock);
        if (ready == WAIT_OBJECT_0 + 1 && service.running && engine_fault()) {
            service.engine_error = engine_fault();
            service.engine_state = ENGINE_ERROR;
            stop_engine();
            log_event(L"Packet processing halted", service.engine_error);
        } else if (ready == WAIT_OBJECT_0 + 2) {
            if (service.settings.doh || service.dns.pending) refresh_dns();
        } else if (ready == WAIT_OBJECT_0 + 3) {
            stop_engine();
            service.retries = 0;
            run_engine();
            if (service.settings.doh || service.dns.pending) refresh_dns();
        } else if (ready == WAIT_TIMEOUT && service.engine_state == ENGINE_ERROR && service.retries < 4) {
            ++service.retries;
            run_engine();
            retry_at = GetTickCount64() + (2000ULL << service.retries);
        }
        ReleaseSRWLockExclusive(&service.lock);
    }

finish:
    report(SERVICE_STOP_PENDING, ERROR_SUCCESS);
    SetEvent(service.stop);
    dns_unwatch(notification);
    if (service.ipc_thread && WaitForSingleObject(service.ipc_thread, 15000) != WAIT_OBJECT_0)
        ExitProcess(ERROR_TIMEOUT);
    AcquireSRWLockExclusive(&service.lock);
    stop_engine();
    dns_shutdown();
    ReleaseSRWLockExclusive(&service.lock);
    if (!result) result = service.ipc_error;
    log_event(L"Service stopped", result);
    return result;
}

static void WINAPI service_main(DWORD argc, LPWSTR *argv)
{
    (void)argc;
    (void)argv;
    service.status = RegisterServiceCtrlHandlerExW(SERVICE_NAME, control, NULL);
    if (!service.status) return;
    report(SERVICE_START_PENDING, ERROR_SUCCESS);
    wchar_t own[MAX_PATH], expected[MAX_PATH];
    DWORD result = ERROR_ACCESS_DENIED;
    if (module_path(own) && app_path(EXE_NAME, expected) && equal_text(own, expected))
        result = serve();
    if (service.ipc_thread) CloseHandle(service.ipc_thread);
    if (service.pipe && service.pipe != INVALID_HANDLE_VALUE) CloseHandle(service.pipe);
    if (service.resume) CloseHandle(service.resume);
    if (service.dns_changed) CloseHandle(service.dns_changed);
    if (service.fault) CloseHandle(service.fault);
    if (service.stop) CloseHandle(service.stop);
    report(SERVICE_STOPPED, result);
}

int service_dispatch(void)
{
    SERVICE_TABLE_ENTRYW table[] = {{SERVICE_NAME, service_main}, {NULL, NULL}};
    return StartServiceCtrlDispatcherW(table) ? ERROR_SUCCESS : GetLastError();
}
