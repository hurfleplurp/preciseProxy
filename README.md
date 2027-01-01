# PreciseProxy

A small Windows desktop app (WPF) that sends **one chosen process's TCP & UDP traffic** through a **SOCKS proxy**, while everything else on the PC stays on your normal connection.

## Download

Grab the latest ready-to-run build from [GitHub Releases](https://github.com/hurfleplurp/preciseProxy/releases/latest):

1. Download `PreciseProxy-<version>-win-x64.zip` (verify with `SHA256SUMS.txt` if desired).
2. Extract the archive to a folder — keep `PreciseProxy.exe`, `WinDivert.dll` and `WinDivert64.sys` together.
3. Run `PreciseProxy.exe` (accept the Administrator prompt).

- Save as many SOCKS5 / SOCKS4(a) proxies as you like (SOCKS5 username/password supported). Passwords are encrypted with Windows DPAPI for your account.
- Pick any running process and choose a proxy for it. Different apps can use different proxies at the same time.
- Full **TCP and UDP tunnelling** (UDP via SOCKS5 `UDP ASSOCIATE`). Per-rule UDP modes: **Tunnel (SOCKS5)** (default, fail-closed), **Block**, or **Direct**.
- Choose a scope for each tunnel:
  - **This process only**: just the exact process you picked.
  - **Process + children**: the process plus anything it launches. Use this for browsers, launchers and Electron apps, which do their networking in child processes.
  - **All instances**: any process started from the same `.exe`. This is remembered and restored the next time the app starts.
- Live per-tunnel stats (open/total connections, bytes sent/received, UDP sessions/packets/drops) and an activity log.
- Test button for each proxy (checks both TCP connectivity and SOCKS5 UDP relay support). Tray icon. No installer, and no runtime to install: it targets .NET Framework 4.8, which comes with Windows 10 and 11.

## Requirements

- Windows 10 or 11, 64-bit
- Administrator rights. The app loads the signed [WinDivert](https://github.com/basil00/WinDivert) 2.2.2 driver, and it asks for elevation when it starts.

## Building

On a Windows machine with the [.NET SDK](https://dotnet.microsoft.com/download) (6 or later) or Visual Studio 2022:

```
build.cmd
```

or run `dotnet build src\PreciseProxy\PreciseProxy.csproj -c Release -o dist`.

The `dist` folder then contains `PreciseProxy.exe`, `WinDivert.dll` and `WinDivert64.sys`. Keep these three files together.

**Building with GitHub:** push to `main` to build a CI artifact, or push a tag like `v1.1.0` to build and automatically publish a GitHub Release with `PreciseProxy-v1.1.0-win-x64.zip` and `SHA256SUMS.txt`.

## Using it

1. Click **+ Add proxy** and enter the host, port and (optionally) a username and password. Click **Test** to check TCP and SOCKS5 UDP support.
2. Find the app in **Running processes**. You can search by name, PID or path.
3. Pick a **Proxy**, **Scope** and **UDP** mode, then click **Tunnel selected**. Double-clicking a process does the same.
4. Remove a tunnel with **✕**. **Stop** turns off all tunnelling at once.

Leave **Reset existing connections** ticked so the app's open connections are closed and it reconnects through the proxy straight away. Without it, only new connections are tunnelled.

## How it works

```
 TCP:
   app ──SYN──▶ [WinDivert: socket owned by a tunnelled PID?]
                   │ yes: rewrite C:cp→S:sp into S:cp→C:relay and re-inject as inbound
                   ▼
           local relay (inside PreciseProxy) accepts, looks up S:sp
                   ▼
           SOCKS CONNECT S:sp through the rule's proxy ──▶ internet

 UDP (when mode = Tunnel):
   app ──UDP──▶ [WinDivert: socket owned by a tunnelled PID?]
                   │ yes: drop direct packet, hand payload to UdpRelay
                   ▼
           SOCKS5 UDP ASSOCIATE relay ◀──▶ remote server
                   │ reply datagrams wrapped in IP+UDP headers
                   ▼
           WinDivert re-injects inbound to app
```

- **Redirector** (`Core/Redirector.cs`): diverts outbound TCP/UDP with WinDivert. For TCP, it NATs each new connection to the local relay (same technique as WinDivert's `streamdump` sample). For UDP, it identifies the owning PID via WinDivert socket-layer events (with Windows UDP table fallback) and either tunnels via `UdpRelay`, blocks, or passes through.
- **Local relay** (`Core/LocalRelay.cs`): accepts only TCP connections the redirector created, so it can't be used as an open proxy from your LAN. It does the SOCKS handshake to the original destination and pipes the data.
- **UDP relay** (`Core/UdpRelay.cs`): maintains per-socket SOCKS5 `UDP ASSOCIATE` sessions, tracks its own relay sockets to prevent loops, queues initial datagrams while the association connects, enforces fail-closed cooldowns if the proxy rejects UDP, and injects reply packets back via WinDivert.
- **Rule matching** (`Core/TunnelEngine.cs`): matches by PID plus process start time, so a reused PID never inherits a tunnel. It also matches by process-tree ancestry or by exe path, and caches results.
- On first start, the app adds a Windows Firewall rule named *"PreciseProxy local relay"* that allows inbound TCP to the app's own exe. Redirected TCP connections reach the relay as inbound traffic, so this rule is needed.

## Limitations and things to know

- **UDP modes:**
  - **Tunnel (SOCKS5)** (default): sends UDP over SOCKS5 `UDP ASSOCIATE`. If a proxy is SOCKS4 or rejects/fails UDP association, UDP is **dropped (fail-closed)** so nothing leaks around the proxy, and a cooldown avoids hammering the proxy.
  - **Block**: drops outbound UDP so apps fall back to TCP (e.g. browsers fall back from QUIC/HTTP3 to HTTPS). Plain DNS on UDP port 53 remains allowed so name lookups keep working.
  - **Direct**: leaves UDP unproxied on your normal connection.
- **DNS lookups are not proxied.** Windows resolves names through its own DNS service before the app connects, so your normal DNS server sees which hostnames you look up. The connections themselves go through the proxy.
- **SOCKS4 is TCP-only and IPv4-only.** Use SOCKS5 if the app needs UDP or IPv6.
- **IPv6 connections can't be force-reset** (Windows limitation). Already-open IPv6 connections stay direct until the app reconnects. New ones are tunnelled.
- Some antivirus products flag WinDivert because it is a packet-capture driver. Some anti-cheat systems refuse to run while it is loaded.
- **Bypass LAN** (on by default) keeps traffic to private addresses (192.168.x.x, 10.x.x.x, link-local, etc.) direct.

## Troubleshooting

| Message | Fix |
|---|---|
| *must be run as Administrator* | Right-click → Run as administrator (the manifest normally asks for elevation). |
| *driver files … not found* | Keep `WinDivert.dll` and `WinDivert64.sys` next to the exe. |
| *driver was blocked* | Your antivirus quarantined or blocked `WinDivert64.sys`. Allow it. |
| *incompatible version … already loaded* | Another tool is using a different WinDivert version. Close it or reboot. |
| Tunnel shows failures in red | Check the Activity log. The proxy may be refusing the destination or the login may be wrong. |

## Files

```
src/PreciseProxy/
  Core/          engine: WinDivert interop, NAT redirector, relay, SOCKS client, config, process info
  Views/         proxy add/edit dialog
  MainWindow.*   main UI
  lib/WinDivert/ WinDivert 2.2.2 x64 binaries (LGPLv3 / GPLv2, see LICENSE)
```

Settings are stored in `%APPDATA%\PreciseProxy\config.json`.
