# Ferry on Windows

## Install, upgrade, or repair

Open the x64 `Ferry.exe` distribution package. Windows asks for administrator approval to set up the service and install files under `Program Files\Ferry`. Open the installed app from Start. The desktop app runs with your normal account.

Open a newer package to upgrade. The package for the installed version offers **Repair**. Both preserve settings and the DNS restoration journal. Close the open Ferry window using **Exit UI** before an upgrade if Windows reports an executable in use.

Ferry replaces DPIGate. If DPIGate is installed, Ferry setup runs DPIGate's uninstaller first, which restores the DNS settings DPIGate changed, so two packet engines never run together. DPIGate settings aren't migrated. Re-add any applications other than Discord.

## Applications and tray

Discord, PTB, and Canary use exact executable-name rules so version-directory changes do not break the rules. The file picker, running-app list, and drag-and-drop create exact-path rules. Use the row menu to see a rule, change its match type, or remove it. Rule changes apply without restarting the app. Reconnect existing sessions if they were established before filtering began.

**Start with Windows** controls the service's automatic startup and starts the notification-area app at sign-in for your account. **Minimize to tray** controls the window's close action. **Exit UI** exits the window and tray icon. **Stop service and exit** stops packet filtering as well. Any explicitly enabled system DNS configuration remains in effect until you turn it off or uninstall.

The **Compatible** strategy splits a TCP handshake packet in order. **Reverse split** sends the second segment first. **Custom** accepts a split size from 1 to 64 bytes with optional reverse order. **TLS decoy** sends reverse split segments after a fake `www.w3.org` ClientHello whose TCP sequence number lies outside the server's receive window. The strategy applies to applications other than Discord. Results depend on how the ISP inspects TCP connections.

### Discord

**Discord decoys** is on by default and needs no setup. It applies only while a Discord rule is enabled. It reproduces GoodbyeDPI-Turkey's default `turkey_dnsredir.cmd` packet handling (`-5 --set-ttl 5`): a fake ClientHello with real sequence numbers and TTL 5, then the real ClientHello split at byte 2 and sent in reverse order. As with GoodbyeDPI's implied `--min-ttl 3`, the fake is skipped when the server's SYN-ACK shows fewer than 3 hops. It overrides the selected strategy for Discord only.

For DNS, turn on **Cloudflare DoH**. Ferry doesn't redirect DNS to any other resolver.

### When an application still can't connect

1. Open **Logs**. Look for an increasing **Packets split** count. For Discord, also check **Discord TTL decoys sent**. If these counts stay at zero, Ferry isn't modifying the application's traffic. **Skipped, application not enabled** means the connection belongs to an executable outside the enabled rules. **Skipped, connection owner unknown** means Ferry couldn't identify the owner, so it left the packet unchanged. **Skipped, owner not confirmed** means Windows' TCP table didn't confirm the owner when the packet was sent. **Owner check failures** lists which check failed.
2. Turn on **Cloudflare DoH**, then fully exit Discord from its tray icon and restart it so it drops connections and DNS answers from before Ferry started. Check `C:\Windows\System32\drivers\etc\hosts` for Discord entries added by other tools, because the hosts file overrides DNS.
3. For other applications, try **TLS decoy**, then **Custom** with different split sizes.

Ferry only modifies outbound TCP handshakes. It doesn't change UDP traffic, so it can't bypass blocks on Discord voice or QUIC.

### Check that other applications are unaffected

Use a packet capture, not the counters, to see what leaves the PC. Npcap, used by Wireshark, captures below WinDivert, so it shows packets after Ferry has changed them.

1. Install Wireshark and capture on the Wi-Fi or Ethernet adapter with this display filter. It matches only packets Ferry creates, the fake ClientHello and the 2-byte first segment of a split handshake:

   ```
   tls.handshake.extensions_server_name == "www.w3.org" || (tcp.dstport == 443 && tcp.len <= 2 && tcp.len > 0)
   ```

2. Fully exit Discord. In a browser, open `https://discord.com` and other sites, and use other networked applications. The filter must show nothing.
3. Start Discord. Matches appear, all going to Discord's addresses.
4. To check which process owns a matched packet, read its source port in Wireshark and run `Get-NetTCPConnection -LocalPort <port> | ForEach-Object { Get-Process -Id $_.OwningProcess }` while the connection is open.

Step 2 is the isolation test: the browser reaches the same servers as Discord, so this shows Ferry selects traffic by application, not by destination. Ferry still reads other applications' handshake packets and reinjects them unchanged, as **Skipped, application not enabled** in Logs shows.

## Cloudflare DoH

In Settings, choose the physical Wi-Fi or Ethernet adapters that should use encrypted DNS. Enable **Cloudflare DoH** and confirm that Windows DNS resolution on those adapters will change for all applications. On Windows 11, Ferry configures native Windows DoH with `1.1.1.1`, `1.0.0.1`, `2606:4700:4700::1111`, and `2606:4700:4700::1001` using `https://cloudflare-dns.com/dns-query` without UDP fallback. On Windows 10 (2004 and later), Ferry runs a local DNS-over-HTTPS proxy on `127.0.0.1` / `::1` forwarding queries over HTTPS to Cloudflare (`1.1.1.1` / `1.0.0.1` / IPv6), points the selected adapters to loopback while the service runs, and restores the original adapter DNS automatically if the service stops. Other adapters, applications using their own DNS client, and Windows policies can make separate DNS decisions. [Microsoft DNS client documentation](https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-encryption-dns-over-https)

Use **Verify DNS** in Settings to check the current resolver and encryption settings. Turn off the switch to restore previous DNS. If you see **Restore pending**, reconnect the adapter if necessary and check Windows DNS settings for changes made since Ferry was enabled. Ferry retains its journal when it encounters a conflict. **Logs** includes error codes and adapter verification counts. Devices with unsupported APIs, management restrictions, or settings that Ferry cannot safely capture can decline DNS changes.

## Uninstall

Choose **Settings → Uninstall** or **Settings → Apps → Installed apps → Ferry**. Uninstall restores DNS before removing the service. If a conflict prevents restoration, resolve the adapter configuration and retry. Windows may defer removal of an in-use Ferry file until reboot. Existing WinDivert registrations from other products are left alone.

## Build

Use GNU Make, Python 3 and x86-64 MinGW-w64 GCC, binutils and headers. On Windows, an MSYS2 cross-build uses the same makefile with the x86-64 target tools on `PATH`. On Arch, install `mingw-w64-gcc`, which CI also uses. Ubuntu 24.04's MinGW-w64 headers are too old to build Ferry.

```sh
make -C windows -j2 all test-binary integration-binaries
```

Distribute only `dist/windows/Ferry.exe`. The binaries under `installed` and `tests` are build intermediates and test tools. The build verifies the [pinned WinDivert package](../windows/vendor/README.md) before embedding it. The Windows CI job compares two clean builds on the same toolchain and runs driverless tests on Windows. Build output varies with toolchain version and publisher signing. The included WinDivert driver is upstream-signed. The local Ferry package has no publisher signature.

## Limits

The Windows engine targets outbound TCP HTTP request and TLS ClientHello segments on ports 80 and 443. UDP, including QUIC/HTTP3 and Discord UDP voice or screen-share media, never enters the NETWORK interception queue. An enabled Discord rule may help login, messaging, and media served over TCP. Voice and streaming success depends on whether the underlying UDP path works. A TCP candidate from an unrelated or unresolved application is reinjected with its original bytes, so its path still incurs capture and reinjection overhead. See the [architecture](windows-architecture.md) and [test status](windows-testing.md).
