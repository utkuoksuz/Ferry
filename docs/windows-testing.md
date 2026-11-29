# Windows test and release checks

The x64 build and driverless unit tests were run in a Linux development environment. The tests executed as Windows binaries under Wine with the actual pinned WinDivert DLL. They cover exact path/name rules, invalid configuration, tuple lifecycle and freshness, IPv4 and IPv6 packet splitting, TCP sequence wraparound, WinDivert filter compilation, and exclusion of UDP/QUIC, inbound, private, loopback, and impostor traffic. Wine does not establish the behavior of the WinDivert kernel driver, SYSTEM service, or native DoH. Windows results and production traffic measurements remain pending.

The dialog regression test checks the native Close command, control bounds, and Unicode labels of the five application dialogs. It passed under Wine at 96, 144, and 192 DPI. Dark-mode checks in a Wine virtual desktop also confirmed that the main window's caption showed the X and that the native Close command dismissed both the main window and Settings at those display scales.

Two clean MinGW-w64 builds produced byte-identical release executables. The package's runtime, WinDivert DLL, signed driver, license, and source archive also matched the expected embedded files. The installer smoke test under Wine stopped at the protected-directory check because Wine returned a different owner and ACL from the requested Windows descriptor.

Run `unit.exe --benchmark` to time the driverless packet construction path. The development run under Wine measured 0.085 microseconds per IPv4 candidate and 0.087 microseconds per IPv6 candidate across 200,000 synthetic candidates per family. Those figures cover segmentation and checksums for a 128-byte payload. The Windows integration test measures live ownership and request times separately.

## Automated integration on Windows

Build with `make -C windows all test-binary integration-binaries`. On a disposable x64 Windows 11 system, run the tests in an elevated interactive PowerShell session. These scripts and test binaries are for development only.

```powershell
.\windows\tests\integration.ps1 -Build .\dist\windows
```

For IPv4 and IPv6 isolation checks, configure a separate lab peer with addresses in the documentation ranges, for example `198.51.100.10` and `2001:db8::10`. Start `fixture.exe server <address>` on each test address and permit inbound TCP 80 to that peer. Close unrelated apps so the diagnostic counters can be attributed to the fixture during the test.

```powershell
.\windows\tests\integration.ps1 -Build .\dist\windows -FixtureAddresses 198.51.100.10,2001:db8::10
```

The fixture compares enabled and unlisted copies of the same executable in different directories. It asserts that only the configured path increments the split counter. It also checks that unrelated candidates increment the original-reinjection counter. It reports baseline and enabled request times, average TCP owner lookup cost, startup, and idle CPU and working set without the UI. Use `-DohAdapter '{GUID}'` only when you consent to changing DNS on that disposable adapter. Use `-UpgradePackage <path>` to check a later compatible package.

For wire-level verification, capture outbound traffic on the peer during each fixture phase with Wireshark or Packet Monitor. Compare request payloads, TCP sequence numbers, and segment boundaries. The selected request should have two contiguous payload segments. The unlisted request should retain its original segment boundaries. The total payload and byte order must agree in both cases. Avoid host capture or TCP offload artifacts when deciding whether the segments actually crossed the wire.

## Windows release matrix

| Scenario | Evidence to record |
| --- | --- |
| Discord stable, PTB and Canary | Log in, exchange messages, upload and download attachments, and load embedded media. Repeat across an update that changes the executable directory. Record ISP and active strategy. |
| Discord decoys | On the target ISP with default settings, start Discord and capture outbound traffic. Confirm one TTL 5 fake ClientHello (real sequence numbers) before reverse split segments for Discord only, and no fakes for a browser connecting to the same host. Check **Discord TTL decoys sent** increases and **Owner check failures** stay near zero. Toggle the setting and confirm the sniff handle closes. Install over an existing DPIGate and confirm its uninstaller runs first and restores DNS. |
| Voice and screen sharing | Join a voice session and share a screen with a second client. Capture UDP to confirm it runs outside the DPI filter. Record any ISP restrictions. |
| Application rules | Add by picker, running list, and drop for an executable and a shortcut; check icon and running status; disable, re-enable, remove, and try duplicates. Test a same-basename unlisted copy and changed exact path. |
| PID and tuple reuse | Repeatedly launch and terminate fixture processes, alternate selected and unlisted owners, and capture on the peer. Force reconnects from fixed local ports where permitted by Windows. Exercise missed and delayed FLOW events and compare split and original counters. |
| Browser HTTP/3 and Steam | Confirm QUIC HTTP/3 still negotiates and compare UDP capture with bypass disabled. Test Steam downloads, game updates, and a multiplayer session. Compare original and split counters for unrelated TCP candidates. |
| Load and cache | Run a large TCP transfer and a concurrent churn benchmark plus the fixture. Compare throughput and p50/p95 packet latency with bypass off/on, CPU, working set, owner lookup cost and flow evictions. Repeat with the frontend closed. |
| Reconnect and power | Switch Wi-Fi and Ethernet, attach a new physical adapter, sleep/resume and reboot. Confirm unselected adapters retain DNS, selected adapters reverify, and service/GUI start preferences persist. |
| Recovery | Terminate only the Ferry service PID in a test VM, check SCM recovery, monitor unknown traffic during restart, and verify current settings. Exercise Windows driver start/receive/send failure paths. |
| DNS and conflict | Test automatic and static IPv4/IPv6 DNS, existing encryption, disconnected adapter restores and aborted writes. Confirm HTTPS traffic to Cloudflare with no UDP fallback on the selected adapter under resolver failure. Change DNS externally and verify the conflict is preserved. Repeat on a managed device and with a VPN. |
| Shared driver | Start another legitimate WinDivert user first. Install, restart and uninstall Ferry and ensure the other program and its driver registration continue working. Test a blocked or incompatible driver without changing Windows security settings. |
| Installer and ACL | Install from a standard account with UAC, repair, upgrade and uninstall. During operation, attempt to modify the privileged directory and files as standard user. Test a pre-existing reparse point in an isolated test installation. Confirm that only owned paths are removed. |
| IPC authorization | Run `probe.exe status` as the designated standard user and `probe.exe denied` from a separate standard account. Test a wrong server PID, malformed or oversized messages, stale revisions, and remote pipe connection rejection. |
| UI and accessibility | Check both system themes and high contrast, keyboard-only navigation, screen-reader labels, Explorer restart, high DPI, drag-and-drop, and notification-area controls. |
