# My DHCP

A small local web app that shows your DHCP servers, the offers they make, and **all DHCP related activity** in one place. It can renew the lease on the PC it runs on. Every button, heading, status and event ID has a hover explanation.

- Version 1.4.11, for Windows 10/11 and Windows Server 2022, PowerShell 5.1
- Runs only on `127.0.0.1`. Nothing is exposed to the network.
- Read-only toward DHCP servers. The only change it can make is renew or release the lease of an adapter on this PC.

## What you see

| Page | Shows |
|---|---|
| Dashboard | Your lease, servers up, fullest scope, failover state, problem count, activity chart, recent problems |
| My lease | This PC's lease, T1/T2 timeline, **Renew** and **Release and renew** buttons |
| Servers & offers | Authorized servers, reachability, and **Discover offers** with a choice of scanner: Built-in (no install), Automatic, or Nmap. Flags unrecognized servers |
| Scopes & leases | Every scope with usage, every lease, search, CSV export |
| Live capture | Every DHCP packet this PC can see, live, from all servers and clients, flagging unrecognized servers. Needs Administrator |
| Client details | In the client lists: name and kind of device when it says them, who made its network card, and a Find names button |
| Activity | One merged timeline: DHCP audit log, DHCP Server events, DHCP Client events, System authorization events, NPS accept/deny. Filters, search, CSV export, explanation for each ID |
| Failover & stats | Failover relationships, server statistics, live counters |
| Help | How DHCP works, glossary, audit log ID table |

## Install and run

**The app:** download `MyDHCP.exe` from [nesiam.com](https://nesiam.com) or the [release](https://github.com/jaykaluza/iT-Toolset/releases/tag/mydhcp-v1.4.11) and run it. Windows asks for Administrator rights, and your browser opens the page. Close it with **Exit** on the page, or close the tab.

The app needs no server names: it watches the network and finds DHCP servers by itself. To also read scopes, leases, failover and server logs, add the servers to `%LOCALAPPDATA%\MyDHCP\mydhcp.config.json` and start the app again:

```json
{ "servers": ["dhcp1.corp.example"], "defaultServer": "dhcp1.corp.example", "npsServer": "" }
```

Optional: install the DHCP management tools (RSAT) so servers are checked against the Active Directory authorized list. Optional: Nmap from [nmap.org](https://nmap.org/download.html); the built-in scanner works without it.

In management mode you need read access to the DHCP servers (member of **DHCP Users**) and to their audit log share (`\\dhcp1\C$\Windows\System32\dhcp`, or run on the server itself). Reading the System, DHCP and Security logs of a remote server needs membership of **Event Log Readers** there.

**From the source** (PowerShell, as Administrator, in this folder):

```powershell
powershell -ExecutionPolicy Bypass -File .\src\Start-MyDhcp.ps1
```

That uses `config\mydhcp.config.json` and serves the page at `http://127.0.0.1:8787/#token=...`. Press Ctrl+C to stop.

## Demo mode

Open `src\web\index.html` directly (or the hosted demo page) and the app shows sample data. The green/amber dot at the bottom of the sidebar tells you which mode you are in.

## Your logo

The file `src\web\assets\logo.svg` is a placeholder. Replace it with your own logo (SVG or PNG; for PNG also set `logoFile` in the config and change the extension).

## Layout

```
MyDHCP/
  README.md  CHANGELOG.md  LICENSE.txt
  MyDHCP.py  build_exe.py     the exe's launcher and how it is built
  config/mydhcp.config.json
  src/Start-MyDhcp.ps1          launcher
  src/MyDhcp.Server.psm1        local server and data functions
  src/web/                      the browser app (index.html, css/, js/, assets/)
  docs/USER-GUIDE.md  docs/SECURITY.md
  tests/Test-MyDhcp.ps1         smoke tests
```

## Test

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\Test-MyDhcp.ps1
```

Expected: a `PASS` line per test, then `All N tests passed.`
