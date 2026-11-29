#include "../app/engine.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #test); \
    return FALSE; \
} } while (0)

static BOOL rules(void)
{
    Settings settings;
    settings_default(&settings);
    CHECK(settings_valid(&settings));
    CHECK(settings_have_rules(&settings));
    CHECK(rule_matches(&settings.rules[0], L"C:\\Apps\\app-2.1\\DISCORD.EXE"));
    CHECK(!rule_matches(&settings.rules[0], L"C:\\Apps\\Discord.exe.bak"));
    CHECK(!rule_matches(&settings.rules[0], L"C:\\Apps\\OtherDiscord.exe"));
    CHECK(rule_matches(&settings.rules[1], L"C:\\Apps\\DISCORDPTB.exe"));
    CHECK(rule_matches(&settings.rules[2], L"C:\\Apps\\DiscordCanary.exe"));
    Rule path = {.kind = RULE_PATH_EXACT, .enabled = 1, .match = L"C:\\Apps\\Example.exe"};
    CHECK(rule_matches(&path, L"c:\\apps\\Example.exe"));
    CHECK(!rule_matches(&path, L"C:\\Apps\\Old\\Example.exe"));
    CHECK(!rule_matches(&path, L"C:\\Copy\\C:\\Apps\\Example.exe"));
    path.enabled = 0;
    CHECK(!rule_matches(&path, path.match));

    wchar_t normalized[RULE_PATH];
    CHECK(normalize_path(L"C:/Apps/../HOME/Éxämple.exe", normalized));
    CHECK(equal_text(normalized, L"c:\\home\\éxämple.EXE"));
    CHECK(!normalize_path(L"C:Example.exe", normalized));
    CHECK(!normalize_path(L"\\\\remote\\share\\Example.exe", normalized));
    CHECK(!normalize_path(L"C:\\Apps\\Example.exe:other", normalized));

    settings.rules[1] = settings.rules[0];
    CHECK(!settings_valid(&settings));
    settings_default(&settings);
    settings.split = 65;
    CHECK(!settings_valid(&settings));
    settings_default(&settings);
    settings.doh = 1;
    CHECK(!settings_valid(&settings));
    settings.adapter_count = 1;
    settings.adapters[0].Data1 = 42;
    CHECK(settings_valid(&settings));
    settings.adapter_count = 2;
    settings.adapters[1] = settings.adapters[0];
    CHECK(!settings_valid(&settings));
    return TRUE;
}

static UINT tcp_packet(BYTE *packet, BOOL ipv6, const BYTE *payload, UINT size, WORD port)
{
    UINT offset;
    ZeroMemory(packet, 256);
    if (ipv6) {
        PWINDIVERT_IPV6HDR h = (void *)packet;
        h->Version = 6;
        h->Length = htons(sizeof(WINDIVERT_TCPHDR) + size);
        h->NextHdr = IPPROTO_TCP;
        h->HopLimit = 64;
        ((BYTE *)h->SrcAddr)[0] = 0x26;
        ((BYTE *)h->SrcAddr)[15] = 1;
        ((BYTE *)h->DstAddr)[0] = 0x26;
        ((BYTE *)h->DstAddr)[15] = 2;
        offset = sizeof *h;
    } else {
        PWINDIVERT_IPHDR h = (void *)packet;
        h->Version = 4;
        h->HdrLength = 5;
        h->Length = htons(sizeof *h + sizeof(WINDIVERT_TCPHDR) + size);
        h->Protocol = IPPROTO_TCP;
        h->TTL = 64;
        h->SrcAddr = htonl(0xc6336402);
        h->DstAddr = htonl(0xc633640a);
        offset = sizeof *h;
    }

    PWINDIVERT_TCPHDR tcp = (void *)(packet + offset);
    tcp->HdrLength = 5;
    tcp->SrcPort = htons(50000);
    tcp->DstPort = htons(port);
    tcp->SeqNum = htonl(0xfffffffe);
    tcp->Ack = 1;
    tcp->Psh = 1;
    tcp->Window = htons(4096);
    memcpy(packet + offset + sizeof *tcp, payload, size);
    return offset + sizeof *tcp + size;
}

static BOOL segment(const Divert *api, BOOL ipv6)
{
    const BYTE hello[] = {22, 3, 1, 0, 7, 1, 0, 0, 3, 1, 2, 3};
    BYTE packet[256], first[256], second[256], original[256];
    UINT size = tcp_packet(packet, ipv6, hello, sizeof hello, 443);
    memcpy(original, packet, sizeof packet);
    WINDIVERT_ADDRESS addr = {.Outbound = 1, .IPv6 = ipv6};
    WINDIVERT_ADDRESS first_addr, second_addr;
    CHECK(hello_or_http(hello, sizeof hello, htons(443)));
    CHECK(api->evaluate(network_filter, packet, size, &addr));
    CHECK(prepare_segments(api, packet, size, sizeof hello, 2, &addr,
        first, second, &first_addr, &second_addr));
    CHECK(memcmp(original, packet, sizeof packet) == 0);

    BYTE decoy[MAX_TLS_DECOY_PACKET];
    WINDIVERT_ADDRESS decoy_addr;
    UINT decoy_size = prepare_tls_decoy(api, packet, size, &addr, 0, decoy, &decoy_addr);
    CHECK(decoy_size > size && memcmp(original, packet, sizeof packet) == 0);
    PWINDIVERT_TCPHDR fake = NULL;
    PVOID fake_data = NULL;
    UINT fake_len = 0;
    CHECK(api->parse(decoy, decoy_size, NULL, NULL, NULL, NULL, NULL,
        &fake, NULL, &fake_data, &fake_len, NULL, NULL));
    CHECK(fake && fake_len == decoy_size - (size - sizeof hello));
    CHECK(ntohl(fake->SeqNum) == 0xfffffffeu - 10000u);
    CHECK(hello_or_http(fake_data, fake_len, htons(443)));
    CHECK(decoy_addr.TCPChecksum && (ipv6 || decoy_addr.IPChecksum));
    UINT header = size - sizeof hello;
    WORD saved_port = ((PWINDIVERT_TCPHDR)(packet + header - sizeof *fake))->DstPort;
    ((PWINDIVERT_TCPHDR)(packet + header - sizeof *fake))->DstPort = htons(80);
    CHECK(!prepare_tls_decoy(api, packet, size, &addr, 0, decoy, &decoy_addr));
    ((PWINDIVERT_TCPHDR)(packet + header - sizeof *fake))->DstPort = saved_port;

    /* The TTL decoy keeps the real sequence number and lowers only TTL. */
    decoy_size = prepare_tls_decoy(api, packet, size, &addr, 4, decoy, &decoy_addr);
    CHECK(decoy_size > size);
    CHECK(api->parse(decoy, decoy_size, NULL, NULL, NULL, NULL, NULL,
        &fake, NULL, NULL, NULL, NULL, NULL) && fake);
    CHECK(ntohl(fake->SeqNum) == 0xfffffffe);
    CHECK(ipv6 ? ((PWINDIVERT_IPV6HDR)decoy)->HopLimit == 4 : ((PWINDIVERT_IPHDR)decoy)->TTL == 4);
    CHECK(memcmp(original, packet, sizeof packet) == 0);

    PWINDIVERT_TCPHDR tcp1 = NULL, tcp2 = NULL;
    PVOID data1 = NULL, data2 = NULL;
    UINT len1 = 0, len2 = 0;
    CHECK(api->parse(first, header + 2, NULL, NULL, NULL, NULL, NULL,
        &tcp1, NULL, &data1, &len1, NULL, NULL));
    CHECK(api->parse(second, size - 2, NULL, NULL, NULL, NULL, NULL,
        &tcp2, NULL, &data2, &len2, NULL, NULL));
    CHECK(tcp1 && tcp2 && tcp1->Ack && tcp2->Ack && !tcp1->Psh && tcp2->Psh);
    CHECK(ntohl(tcp1->SeqNum) == 0xfffffffe && ntohl(tcp2->SeqNum) == 0);
    CHECK(len1 == 2 && len2 == sizeof hello - 2);
    CHECK(!memcmp(data1, hello, len1) && !memcmp(data2, hello + len1, len2));
    CHECK(first_addr.TCPChecksum && second_addr.TCPChecksum);
    CHECK(ipv6 || (first_addr.IPChecksum && second_addr.IPChecksum));
    CHECK(!prepare_segments(api, packet, size, sizeof hello, sizeof hello, &addr,
        first, second, &first_addr, &second_addr));
    CHECK(!prepare_segments(api, packet, size - 1, sizeof hello, 2, &addr,
        first, second, &first_addr, &second_addr));

    addr.Outbound = 0;
    CHECK(!api->evaluate(network_filter, packet, size, &addr));
    addr.Outbound = addr.Loopback = 1;
    CHECK(!api->evaluate(network_filter, packet, size, &addr));
    addr.Loopback = 0;
    addr.Impostor = 1;
    CHECK(!api->evaluate(network_filter, packet, size, &addr));
    addr.Impostor = 0;
    if (!ipv6) ((PWINDIVERT_IPHDR)packet)->DstAddr = htonl(0xc0a80001);
    else ((BYTE *)((PWINDIVERT_IPV6HDR)packet)->DstAddr)[0] = 0xfe;
    CHECK(!api->evaluate(network_filter, packet, size, &addr));
    return TRUE;
}

static BOOL discord_settings(void)
{
    Settings s;
    settings_default(&s);
    CHECK(s.discord_decoys && settings_discord_enabled(&s));
    CHECK(discord_executable(L"C:\\Users\\a\\AppData\\Local\\Discord\\app-1.0.9\\discordcanary.EXE"));
    CHECK(!discord_executable(L"C:\\Apps\\DiscordHelper.exe"));
    s.rules[0].enabled = s.rules[1].enabled = s.rules[2].enabled = 0;
    CHECK(!settings_discord_enabled(&s));
    settings_default(&s);
    s.discord_decoys = 2;
    CHECK(!settings_valid(&s));

    CHECK(decoy_ttl(0) == 5 && decoy_ttl(64) == 0 && decoy_ttl(62) == 0);
    CHECK(decoy_ttl(61) == 5 && decoy_ttl(50) == 5 && decoy_ttl(35) == 5 && decoy_ttl(34) == 0);
    CHECK(decoy_ttl(118) == 5 && decoy_ttl(126) == 0 && decoy_ttl(128) == 0 && decoy_ttl(240) == 0);

    Tuple key = {.local_port = 1, .remote_port = 2};
    hops_record(&key, 57);
    CHECK(hops_lookup(&key, 0) == 57);
    key.local_port = 3;
    CHECK(hops_lookup(&key, 0) == 0);
    return TRUE;
}

static BOOL filters(const Divert *api)
{
    const char *error = NULL;
    UINT position = 0;
    if (!api->compile(network_filter, WINDIVERT_LAYER_NETWORK, NULL, 0, &error, &position)) {
        fprintf(stderr, "NETWORK filter at %u: %s\n", position, error);
        return FALSE;
    }
    if (!api->compile(flow_filter, WINDIVERT_LAYER_FLOW, NULL, 0, &error, &position)) {
        fprintf(stderr, "FLOW filter at %u: %s\n", position, error);
        return FALSE;
    }
    if (!api->compile(hop_filter, WINDIVERT_LAYER_NETWORK, NULL, 0, &error, &position)) {
        fprintf(stderr, "Hop filter at %u: %s\n", position, error);
        return FALSE;
    }
    CHECK(segment(api, FALSE));
    CHECK(segment(api, TRUE));

    BYTE packet[1400];
    const BYTE http[] = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    const BYTE bulk[] = {23, 3, 3, 0, 7, 1, 0, 0, 3, 1, 2, 3};
    WINDIVERT_ADDRESS addr = {.Outbound = 1};
    UINT length = tcp_packet(packet, FALSE, http, sizeof http - 1, 80);
    CHECK(hello_or_http(http, sizeof http - 1, htons(80)));
    CHECK(api->evaluate(network_filter, packet, length, &addr));
    length = tcp_packet(packet, FALSE, bulk, sizeof bulk, 443);
    CHECK(!hello_or_http(bulk, sizeof bulk, htons(443)));
    CHECK(!api->evaluate(network_filter, packet, length, &addr));

    PWINDIVERT_IPHDR ip = (void *)packet;
    PWINDIVERT_UDPHDR udp = (void *)(packet + sizeof *ip);
    ip->Length = htons(1228);
    ip->Protocol = IPPROTO_UDP;
    udp->SrcPort = htons(50001);
    udp->DstPort = htons(443);
    udp->Length = htons(1208);
    ZeroMemory(udp + 1, 1200);
    ((BYTE *)(udp + 1))[0] = 0xc0;
    ((BYTE *)(udp + 1))[4] = 1;
    CHECK(!api->evaluate(network_filter, packet, 1228, &addr));

    addr.Layer = WINDIVERT_LAYER_FLOW;
    addr.Event = WINDIVERT_EVENT_FLOW_ESTABLISHED;
    addr.Flow.Protocol = IPPROTO_TCP;
    addr.Flow.RemotePort = 443;
    CHECK(api->evaluate(flow_filter, NULL, 0, &addr));
    addr.Event = WINDIVERT_EVENT_FLOW_DELETED;
    CHECK(api->evaluate(flow_filter, NULL, 0, &addr));
    addr.Flow.Protocol = IPPROTO_UDP;
    CHECK(!api->evaluate(flow_filter, NULL, 0, &addr));
    return TRUE;
}

static BOOL benchmark(const Divert *api)
{
    BYTE payload[128] = {22, 3, 1, 0, 123, 1};
    BYTE packet[256], first[256], second[256];
    WINDIVERT_ADDRESS addr = {.Outbound = 1};
    WINDIVERT_ADDRESS first_addr, second_addr;
    const unsigned samples = 200000;
    for (int ipv6 = 0; ipv6 <= 1; ++ipv6) {
        UINT length = tcp_packet(packet, ipv6, payload, sizeof payload, 443);
        addr.IPv6 = ipv6;
        uint64_t begin = ticks_now();
        for (unsigned i = 0; i < samples; ++i)
            CHECK(prepare_segments(api, packet, length, sizeof payload, 2, &addr,
                first, second, &first_addr, &second_addr));
        double elapsed = (double)(ticks_now() - begin) / ticks_frequency();
        printf("IPv%d synthetic segmentation and checksums: %u samples, %.3f us/candidate\n",
            ipv6 ? 6 : 4, samples, 1000000.0 * elapsed / samples);
    }
    return TRUE;
}

int wmain(int argc, wchar_t **argv)
{
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)) return EXIT_FAILURE;
    if (!rules() || !discord_settings() || !tracker_selftest()) return EXIT_FAILURE;
    if (verify_resources()) {
        fputs("Resource SHA-256 verification failed.\n", stderr);
        return EXIT_FAILURE;
    }
    Divert api;
    DWORD error = load_divert(&api, FALSE);
    if (error) {
        fprintf(stderr, "Failed to load the pinned test DLL (%lu)\n", error);
        return EXIT_FAILURE;
    }
    BOOL ok = filters(&api);
    if (ok && argc == 2 && equal_text(argv[1], L"--benchmark")) ok = benchmark(&api);
    FreeLibrary(api.module);
    if (!ok) return EXIT_FAILURE;
    puts("Rule, settings, connection lifecycle, WinDivert filter, packet segmentation, "
        "and decoy tests passed.");
    return EXIT_SUCCESS;
}
