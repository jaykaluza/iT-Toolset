# My DHCP - Security notes

## Design
- Listens on 127.0.0.1 only. Not reachable from other computers.
- A random token is generated at every start and passed in the URL fragment (`#token=`), which browsers do not send to servers or in Referer headers. Every API call must send it in the `X-MyDhcp-Token` header.
- Host and Origin headers are checked, which blocks DNS-rebinding and calls from other web sites.
- Static files come from a whitelist of extensions inside `src\web` only; path traversal is rejected.
- Strict Content-Security-Policy: scripts only from the app itself, no inline scripts, no outside connections.
- The server name must be in `servers` in the config; scope IDs and adapter names are validated before use. No user input is placed into a command line without validation.
- Read-only toward DHCP servers. The only write action is `ipconfig /renew` or `/release` on a validated local adapter, and only when running as Administrator.

- Live capture uses a Windows raw socket (needs Administrator) and keeps only DHCP packets (UDP 67/68) in memory, at most 5000. It never sends anything and stores nothing on disk.

## MyDHCP.exe
- Always runs as Administrator. The PowerShell module and the page are carried inside the exe and handed to Windows PowerShell in memory; no script is written to disk.
- PowerShell is run by its full System32 path and looks for modules only in Windows' own folders.
- From the user's settings file only DHCP server names, the row limit and autoCapture are used. It cannot choose a program to run or a folder to read.
- Install Nmap does not run winget in the exe; it points to nmap.org.
- The page's token is passed to the browser through a short-lived local file, not on its command line.
- The nesiam.com website may ask whether the app is running and stop it. It cannot read any data.

## Client details
- To name makers, the app downloads the public manufacturer list from wireshark.org when it starts and the saved copy is missing or a month old (`%LOCALAPPDATA%\MyDHCP\manufacturers.txt`). Only the list is fetched; no addresses or MACs are sent.
- Find names runs only when pressed, asks only about private (local) addresses, and may use your DNS server.
- Host names, device classes and names found are untrusted text and are shown as text.

## Operating advice
- Run as Administrator only when you need Renew or discovery. Reading works without it if your account has the rights listed in the README.
- Use a normal admin account that is a member of **DHCP Users** and **Event Log Readers**, not Domain Admins.
- Do not change `Start-MyDhcp.ps1` or the config to listen on `0.0.0.0` or a LAN address. There is no user login in this app.
- Activity data contains MAC addresses and host names. Treat CSV exports as internal data.
- The Install Nmap button runs one fixed command (`winget install --id Insecure.Nmap`), takes no user input, needs Administrator, and asks for confirmation because it connects to the internet.
- Offer discovery sends one broadcast DHCP Discover (twice during a scan). Use it only on networks you administer.
- Running from the source: keep the folder writable only by administrators so nobody can replace the scripts.

## Known limits
- One request is handled at a time. A slow discovery briefly blocks other calls.
- Not Windows-event-forwarding aware: it reads the servers you list, not a collector.
- NPS events come from the Security log of `npsServer` only.
