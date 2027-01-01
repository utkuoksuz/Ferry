# Ferry

Per-app DPI bypass for Windows. Discord works out of the box, and you can add any other app.

No VPN, no proxy. Only the apps you pick are touched; everything else goes out as normal.

## Install

Download `Ferry.exe` from the latest [build](../../actions/workflows/build.yml), run it, and accept the admin prompt. If DPIGate is installed, Ferry removes it first.

Discord, Discord PTB and Discord Canary are on by default. To add another app, click **Add**, pick it from the running apps list, or drag its .exe or shortcut onto the window.

If your ISP also blocks DNS, turn on **Cloudflare DoH**. This changes DNS for the whole system, not just the selected apps.

To uninstall, use **Settings → Uninstall** or Windows **Installed apps**. Any DNS changes are restored.

## Limits

- Windows 10 (2004+) and Windows 11 x64. Windows 11 uses native Windows DoH; Windows 10 uses Ferry's built-in local Cloudflare DoH proxy while the service is running.
- TCP only. Discord voice and anything using QUIC isn't touched.
- Not code-signed yet, so SmartScreen will warn on first run.

If an app still won't connect, see [troubleshooting](docs/windows.md#when-an-application-still-cant-connect).

## Building

Run `make -C windows` with MinGW-w64. See [docs/windows.md](docs/windows.md#build) for details, plus the [architecture](docs/windows-architecture.md), [security](docs/windows-security.md) and [testing](docs/windows-testing.md) notes.

## Credits

Based on [DPIGate](https://github.com/MSelmanSonmez/DPIGate) by Selman Sönmez and [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) by ValdikSS. The Discord settings follow [GoodbyeDPI-Turkey](https://github.com/cagritaskn/GoodbyeDPI-Turkey). Uses [WinDivert](https://github.com/basil00/Divert). Apache 2.0; see [NOTICE](NOTICE) and [LICENSE](LICENSE).
