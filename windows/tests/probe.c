#include "../app/ferry.h"
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <strsafe.h>

static DWORD request(Request *r, Reply *reply)
{
    DWORD error = service_client(r, reply);
    return error ? error : reply->error;
}

static void print_status(const Reply *reply)
{
    const Settings *s = &reply->settings;
    const Metrics *m = &reply->metrics;
    printf("{\"engine\":%u,\"engineError\":%u,\"enabled\":%u,\"rules\":%u,"
        "\"doh\":%u,\"dohSupported\":%u,\"dnsVerified\":%u,\"dnsError\":%u,"
        "\"dnsPending\":%u,\"captured\":%llu,\"unmodified\":%llu,\"split\":%llu,"
        "\"sendErrors\":%llu,\"ownerQueries\":%llu,\"ownerTicks\":%llu,"
        "\"qpcFrequency\":%llu,\"flowEvictions\":%llu,\"decoys\":%llu,"
        "\"ruleUnmatched\":%llu,\"flowUnavailable\":%llu,\"ownerUnconfirmed\":%llu,"
        "\"ttlDecoys\":%llu,\"ownerUnresolved\":%llu,\"confirmTime\":%llu,"
        "\"strategy\":%u,\"discordDecoys\":%u}\n",
        reply->engine, reply->engine_error, s->enabled, s->count, s->doh, reply->dns_supported,
        reply->dns_verified, reply->dns_error, reply->dns_pending,
        (unsigned long long)m->captured, (unsigned long long)m->unmodified,
        (unsigned long long)m->split, (unsigned long long)m->send_errors,
        (unsigned long long)m->owner_queries, (unsigned long long)m->owner_ticks,
        (unsigned long long)reply->qpc_frequency, (unsigned long long)m->flow_evictions,
        (unsigned long long)m->decoys, (unsigned long long)m->rule_unmatched,
        (unsigned long long)m->flow_unavailable, (unsigned long long)m->owner_unconfirmed,
        (unsigned long long)m->ttl_decoys, (unsigned long long)m->owner_unresolved,
        (unsigned long long)m->confirm_rejected[4], s->strategy, s->discord_decoys);
}

static DWORD update(Request *r, int argc, wchar_t **argv)
{
    const wchar_t *verb = argv[1];
    if (argc == 2 && equal_text(verb, L"off")) r->settings.enabled = 0;
    else if (argc == 2 && equal_text(verb, L"on")) r->settings.enabled = 1;
    else if (argc == 2 && equal_text(verb, L"defaults")) r->command = CMD_RESTORE_DEFAULTS;
    else if (argc == 2 && equal_text(verb, L"stop")) r->command = CMD_STOP;
    else if (argc == 2 && equal_text(verb, L"dns-off")) {
        r->command = CMD_DNS;
        r->settings.doh = 0;
    } else if (argc == 3 && equal_text(verb, L"dns-on")) {
        GUID id;
        if (FAILED(CLSIDFromString(argv[2], &id))) return ERROR_INVALID_PARAMETER;
        r->command = CMD_DNS;
        r->settings.doh = 1;
        r->settings.adapter_count = 1;
        r->settings.adapters[0] = id;
    } else if (argc == 3 && (equal_text(verb, L"add") || equal_text(verb, L"remove"))) {
        wchar_t path[RULE_PATH];
        if (!normalize_path(argv[2], path)) return ERROR_BAD_PATHNAME;
        DWORD i = 0;
        for (; i < r->settings.count; ++i) {
            Rule *rule = &r->settings.rules[i];
            if (rule->kind == RULE_PATH_EXACT && equal_text(rule->match, path)) break;
        }
        if (equal_text(verb, L"add")) {
            if (i != r->settings.count) return ERROR_ALREADY_EXISTS;
            if (i >= MAX_RULES) return ERROR_TOO_MANY_NAMES;
            Rule *rule = &r->settings.rules[r->settings.count++];
            *rule = (Rule){.kind = RULE_PATH_EXACT, .enabled = 1};
            StringCchCopyW(rule->match, RULE_PATH, path);
        } else {
            if (i == r->settings.count) return ERROR_NOT_FOUND;
            Rule *rule = &r->settings.rules[i];
            memmove(rule, rule + 1, (--r->settings.count - i) * sizeof *rule);
            ZeroMemory(&r->settings.rules[r->settings.count], sizeof *rule);
        }
    } else return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

int wmain(int argc, wchar_t **argv)
{
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (argc == 2 && equal_text(argv[1], L"denied")) {
        Request r = {.magic = REQUEST_MAGIC, .command = CMD_STATUS};
        Reply reply;
        DWORD error = request(&r, &reply);
        if (error != ERROR_ACCESS_DENIED) {
            fprintf(stderr, "Expected unauthorized access to be denied, result %lu\n", error);
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }
    if (argc < 2) {
        fputs("probe <status|on|off|add path|remove path|defaults|dns-on {GUID}|dns-off|stop|denied>\n", stderr);
        return EXIT_FAILURE;
    }
    Request r = {.magic = REQUEST_MAGIC, .command = CMD_STATUS};
    Reply reply = {0};
    DWORD error = request(&r, &reply);
    if (!error && !(argc == 2 && equal_text(argv[1], L"status"))) {
        r.command = CMD_APPLY;
        r.revision = reply.revision;
        r.settings = reply.settings;
        error = update(&r, argc, argv);
        if (!error) error = request(&r, &reply);
    }
    if (error) {
        fprintf(stderr, "Service command error %lu\n", error);
        return EXIT_FAILURE;
    }
    print_status(&reply);
    return EXIT_SUCCESS;
}
