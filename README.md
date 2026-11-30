# PreciseProxy

A small Windows desktop app (WPF) that sends **one chosen process's traffic** through a **SOCKS proxy**, while everything else on the PC stays on your normal connection.

- Save as many SOCKS5 / SOCKS4(a) proxies as you like (SOCKS5 username/password supported). Passwords are encrypted with Windows DPAPI for your account.
- Pick any running process and choose a proxy for it. Different apps can use different proxies at the same time.
- Choose a scope for each tunnel:
  - **This process only**: just the exact process you picked.
  - **Process + children**: the process plus anything it launches. Use this for browsers, launchers and Electron apps, which do their networking in child processes.
  - **All instances**: any process started from the same `.exe`. This is remembered and restored the next time the app starts.
- Live per-tunnel stats (open/total connections, bytes sent/received, blocked UDP) and an activity log.
- Test button for each proxy. Tray icon. No installer, and no runtime to install: it targets .NET Framework 4.8, which comes with Windows 10 and 11.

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

**Building with GitHub:** push this folder to a GitHub repo. The included workflow (`.github/workflows/build.yml`) builds it on a Windows runner and attaches a ready-to-run zip as the **PreciseProxy** artifact.

## Using it

1. Click **+ Add proxy** and enter the host, port and (optionally) a username and password. Click **Test** to check it works.
2. Find the app in **Running processes**. You can search by name, PID or path.
3. Pick a **Proxy** and a **Scope**, then click **Tunnel selected**. Double-clicking a process does the same.
4. Remove a tunnel with **✕**. **Stop** turns off all tunnelling at once.

Leave **Reset existing connections** ticked so the app's open connections are closed and it reconnects through the proxy straight away. Without it, only new connections are tunnelled.

## How it works

```
 app ──SYN──▶ [WinDivert: is this socket owned by a tunnelled PID?]
                 │ yes: rewrite C:cp→S:sp  into  S:cp→C:relay and re-inject as inbound
                 ▼
         local relay (inside PreciseProxy) accepts, looks up S:sp
                 │
                 ▼
         SOCKS CONNECT S:sp through the rule's proxy ──▶ internet
```

- **Redirector** (`Core/Redirector.cs`): diverts outbound TCP/UDP with WinDivert. On each new outbound connection (SYN), it finds the owning PID. First it checks WinDivert's socket-layer events, and if those miss, the Windows TCP table. If a rule matches, it NATs the connection to the local relay, using the same technique as WinDivert's `streamdump` sample. Replies are rewritten back, so the app thinks it is talking to the real server.
- **Local relay** (`Core/LocalRelay.cs`): accepts only connections the redirector created, so it can't be used as an open proxy from your LAN. It does the SOCKS handshake to the original destination and pipes the data.
- **Rule matching** (`Core/TunnelEngine.cs`): matches by PID plus process start time, so a reused PID never inherits a tunnel. It also matches by process-tree ancestry or by exe path, and caches results.
- On first start, the app adds a Windows Firewall rule named *"PreciseProxy local relay"* that allows inbound TCP to the app's own exe. Redirected connections reach the relay as inbound traffic, so this rule is needed.

## Limitations and things to know

- **UDP is not tunnelled.** SOCKS UDP support is rare and patchy. The **Block UDP** option (on by default) drops the tunnelled app's UDP so nothing leaks around the proxy. Browsers fall back from QUIC/HTTP3 to normal HTTPS automatically. Apps that *need* UDP (games, voice calls) won't work with Block UDP on. With it off, their UDP goes direct.
- **DNS lookups are not proxied.** Windows resolves names through its own DNS service before the app connects, so your normal DNS server sees which hostnames you look up. The connections themselves go through the proxy. Plain DNS on UDP port 53 is always allowed, so name lookups keep working.
- **IPv6 connections can't be force-reset** (Windows limitation). Already-open IPv6 connections stay direct until the app reconnects. New ones are tunnelled.
- **SOCKS4 cannot carry IPv6 destinations.** Use SOCKS5 if the app uses IPv6.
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
