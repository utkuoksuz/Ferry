# Windows security model

## Trust boundaries

- The release package is the input trusted by the administrator at UAC. The installed executable comes from its verified embedded resource. Download the source and binaries from the same trusted publisher. The local build has no Authenticode publisher signature for Ferry.
- The installer creates an explicit, protected Program Files ACL. Administrators and SYSTEM can write. Users can read and execute installed program files. The controller SID, DNS journal, service settings, and event log have administrator and SYSTEM ACLs. The service refuses an installation root with a different owner, a changed ACL, or a reparse point. State writes use new files and atomic replacement.
- The package and runtime restrict static and dynamic DLL loading to System32, except for the verified WinDivert DLL loaded by absolute path. WinDivert dependencies are pinned and runtime SHA-256 checked. Windows applies kernel signature policy to the upstream driver. Ferry can use a compatible WinDivert device already running. It creates and marks for deletion only a driver registration it successfully created itself.
- The SCM service runs as LocalSystem with the `Ferry.Service` service SID. Kernel driver and DNS management need elevated access. The UI has no service token or writable privileged paths.

## IPC

The first-instance named pipe is local only with remote clients rejected. Its access control list grants the installer-selected controller account message data rights, and grants SYSTEM and administrators full control. It does not grant the controller the right to create server instances. The server reads one fixed-size message with a timeout, validates the interactive client token and user SID or enabled administrator group, then reverts impersonation before handling the request. The client checks the pipe server PID against the expected SCM service configuration. Revision checks reject stale updates. Requests contain typed settings only, without command lines or arbitrary file I/O. [Named pipe access rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights) · [Dependent DLL load flags](https://learn.microsoft.com/en-us/cpp/build/reference/dependentloadflag)

The installation controller and elevated administrators can change machine-wide rules. An application running under the controller's identity can make the same changes as the controller. The controller identity is retained through repair and upgrade.

## Traffic and DNS risks

Process rules select traffic. A filename rule covers any matching executable name, and Windows attributes TCP sockets to their recorded owner, including shared or brokered sockets. NETWORK events lack a kernel process label. The correlation requires matching timestamps and a live TCP ownership check, but remains limited by asynchronous event delivery, operating-system attribution, wall-clock adjustments, and WinDivert queue loss. The tests must establish practical isolation under workload on Windows. Unknown ownership and monitor errors withhold changes. A driver or injection failure can delay or lose a candidate packet before transmission resumes.

Discord decoys add a sniff-only handle that copies inbound SYN-ACK headers for ports 443 and 80, holding only tuples and TTL values in memory. The TTL decoy carries real sequence numbers. If a router miscounts or the path is asymmetric, the decoy can reach the server and break that Discord connection. Discord then reconnects. GoodbyeDPI-Turkey's fixed TTL of 5 has the same risk.

Cloudflare DoH is an explicit, system-wide option for selected adapters. It changes only the DNS fields in the journal. Conflicts preserve external settings and the journal, which can temporarily block uninstall. Machine administrators and Windows policy can change DNS independently. Ferry does not transmit diagnostics or log packet payloads, DNS queries, addresses, or executable paths in its diagnostic export.
