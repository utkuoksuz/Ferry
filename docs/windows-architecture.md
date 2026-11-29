# Windows architecture and source audit

## Original Windows implementation

Ferry derives from DPIGate, a fork of GoodbyeDPI. The audit examined DPIGate's Windows sources at commit `4bd2f42`. This table records the observed behaviors and their replacements.

| Area | Verified behavior | Ferry implementation |
| --- | --- | --- |
| QUIC | `-9` and `-q` opened a NETWORK handle with `WINDIVERT_FLAG_DROP` before process filtering. | UDP is outside the packet filter. |
| Passive DPI | `-p` and older presets opened a second global drop filter for inbound IPv4 RSTs. | Inbound packets and TCP RSTs are outside the packet filter. |
| Resolver traffic | DNS redirection was explicitly exempt from the application gate. | The engine has no resolver or DNS redirection. |
| Connection reuse | The cache stored a Boolean keyed by tuple. Seeded UDP entries could match a local endpoint without the remote endpoint. TCP table fallback cached an owner decision with no endpoint generation or expiry. | A bounded timestamped FLOW table stores endpoint IDs. Matching TCP candidates require a live process object and a unique established connection in the OS TCP table. |
| Monitor lifetime | Repeated FLOW receive failures terminated its thread without transferring ownership or health information to the packet loop. | The service transitions the engine to an error state and drains queued originals before bounded recovery. |
| Injection | The original reinjection and both native fragments discarded `WinDivertSend` results. | Every send checks the return value and byte count. A partial split attempts to send the original, records the error, and stops modifications. |
| Rule matching | Rules with path separators used substring matching. | Rules use case-insensitive exact paths or exact basenames. |
| Reload | The rule array was swapped under a lock, then the tuple cache was cleared and seeded separately. Concurrent FLOW results could publish decisions made under old rules. | The tracker stores ownership hints. The packet worker takes the current rule lock through the final ownership and send decision. |
| Interception overhead | The NETWORK filter received general outbound TCP ACK traffic, with or without an eligible payload. | The kernel filter checks direction, ports, IP scope, and a small set of payload signatures. |
| Service and setup | The service used the generic `GoodbyeDPI` name and reported stopped from its control handler. Launcher and uninstall scripts killed processes by name. | SCM owns the lifetime of the unique service. Setup manages only Ferry's service and fixed owned resources. |

## Executable and privilege boundaries

`Ferry.exe` is the single file to distribute. Its embedded, SHA-256-verified runtime is staged under protected Program Files by the integrated elevated helper. The installed runtime has three roles. Its default desktop entry point runs the Win32 dialog and notification icon with the user's token. SCM starts the same runtime with `--service` as LocalSystem. Installation, repair, service start or restart, and uninstall use explicit elevated operations.

Win32 common controls keep the package small and provide standard Windows focus, list navigation, DPI behavior, and shell integration. Self-contained WPF would simplify some theming but bundle a separate managed runtime and require interop for shell, service, and networking APIs. There is no UI server or foreground networking dependency.

## Packet decision

WinDivert cannot include process IDs in a NETWORK-layer filter. A passive FLOW handle observes outbound TCP lifecycle events for the candidate ports. The NETWORK handle diverts a small subset of web requests and initial ClientHello segments. A candidate must have a recent earlier FLOW event for its exact tuple. The network worker checks executable rules, process creation time, process liveness, and the current owner and creation time of the unique established Windows TCP row. Deletion, ambiguous addresses, process exit, incompatible timestamps, and missing ownership all withhold modifications. Existing connections are left alone until observable lifecycle events arrive. [WinDivert layer and timestamp documentation](https://www.reqrypt.org/windivert-doc.html) · [Windows TCP ownership](https://learn.microsoft.com/en-us/windows/win32/api/tcpmib/ns-tcpmib-mib_tcprow_owner_module)

Only the GoodbyeDPI native TCP segmentation strategies are exposed, plus an opt-in TLS decoy. The decoy is a fixed `www.w3.org` ClientHello carried in a copy of the selected packet, with its sequence number decremented by 10000 and its acknowledgment decremented by 66000. It is sent only for a confirmed enabled flow, immediately before reverse split segments. The engine counts decoys and each reason it left a candidate unchanged, and exposes these counts in diagnostics.

Flows owned by `Discord.exe`, `DiscordPTB.exe`, or `DiscordCanary.exe` under an enabled rule are classified as Discord flows (`TARGET_DISCORD`). With **Discord decoys** on, the engine reproduces GoodbyeDPI-Turkey's `-5 --set-ttl 5`. It sends a copy of the fixed decoy ClientHello with the real sequence numbers and TTL/hop limit 5, then reverse 2-byte split segments. Earlier development builds also sent the out-of-window decoy for Discord and computed the TTL. Both were removed to match the configuration known to work in the field. `app/hops.c` uses a `SNIFF | RECV_ONLY` NETWORK handle to copy inbound SYN-ACKs from ports 443 and 80, and records their TTL in a 4096-slot tuple table with 60-second entries. The packet loop waits up to 10 ms for a SYN-ACK copy that arrives after its ClientHello. Following GoodbyeDPI's hop estimate, a TTL in 99–127 means 128 − TTL hops, a TTL in 35–63 means 64 − TTL hops, and any other value is unusable. The fake is suppressed for unusable values or fewer than 3 hops (`--min-ttl 3`). It is sent when no SYN-ACK was observed.

DNS has no separate Discord path. It is handled only by the system-wide Cloudflare DoH option.

`tracker_confirm` accepts a TCP table row whose creation stamp is up to the FLOW queue bound (1 s) after the FLOW event's estimated wall time. The two clocks race at connection establishment, and a strict comparison rejected most Discord handshakes in field diagnostics. The final check rejects only a tuple whose FLOW record became a DELETED tombstone (closed). The live TCP table row, which is established and owned by the flow's PID, is authoritative. Field diagnostics showed later ESTABLISHED events for Discord tuples carrying a different endpoint or PID while the table confirmed ownership. Those events are counted in diagnostics and don't block the decision. Each rejection is counted by reason (table, no row, owner, state, time, exited, superseded, closed) and shown in diagnostics.

Settings format 2 adds `discord_decoys`. The service upgrades a format 1 file in place with it enabled. The engine prepares both segments before injecting either and retains the original bytes for fallback. Payloads are never logged. The bounded cache evicts old records under load, reducing bypass coverage when ownership cannot be proved. The kernel usually handles non-candidate traffic without sending packets to user mode. FLOW metadata observations do not divert packets.

## DNS transaction

The service uses Windows interface DNS APIs and saves the original per-family automatic or static DNS configuration and per-server DoH settings before the first write. It only applies to explicitly selected, eligible physical adapters. Adapter notifications and resume trigger revalidation. A previously selected adapter can be configured on reconnect. New adapters appear in Settings for separate selection. The service checks managed-device and DNS policy state before attempting to configure an adapter. Rollback and uninstall compare the live state to the saved original and the intended configuration. A conflict retains the journal. [Windows DNS interface settings](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-dns_interface_settings3)
