# My DHCP - User guide

## 1. Start it
Run `MyDHCP.exe` and approve the Administrator prompt; your browser opens the page. The dot at the bottom left says **Live** or **Demo**. **Exit** at the top, or closing the tab, stops the app. (From the source: run `.\src\Start-MyDhcp.ps1` in an Administrator PowerShell and use the link it prints.)

## 1b. Observer mode (default)
The app needs no server names. It listens to the network (Live capture) and scans for offers, so every DHCP server on this VLAN appears by itself. Press **Mark as mine** on servers that belong to you; anything else stays highlighted. Scopes, Failover and server-log Activity are hidden in this mode. To enable them, list servers in `config\mydhcp.config.json`.

## 2. Top bar
- **Server**: which DHCP server's data to read (from `servers` in the config).
- **Period**: how far back activity is read: 1 hour to 7 days.
- **Auto**: refresh every 30 seconds (paused while a detail panel is open).
- **Refresh**, **Theme** (light/dark).

## 3. See all DHCP activity
Go to **Activity**. Tick the sources you want:
- **Audit log**: every lease, renew, release, conflict, DNS update (the server's DhcpSrvLog files).
- **DHCP Server events**: service, scope, failover, DNS messages in Event Viewer.
- **DHCP Client events**: Discover/Offer/Ack seen by this PC.
- **System**: IDs 1041, 1044, 1046 (static IP, authorized, not authorized).
- **NPS**: 6272 granted, 6273 denied (set `npsServer`).

Filter by level or category, or type a MAC, IP or host name to follow one device. Click a row for the full message and a plain explanation. **Export CSV** saves what you see.

## 3b. Live capture
Live capture > **Start capture** (Administrator). It listens passively and lists every DHCP packet it can see: type, who sent it, client MAC, address, server ID, transaction ID. Packets from servers not in the authorized list are marked **Unrecognized** and raise a red alert. On a switched network you only see broadcasts and traffic addressed to this PC; to see all traffic run it on the DHCP server or use a switch mirror (SPAN) port. See the explanation on the page.

## 3c. Who is a client?
Client lists show, when it can be known:
- **Name and kind of device**: what the device itself sends in its DHCP messages. `MSFT 5.0` is shown as Windows, `android-dhcp-13` as Android 13. Many small devices send neither.
- **Made by**: who made the network card or chip, looked up from the MAC address. It may differ from the maker of the product. **Private (random) address** means the device made up its address to hide its maker, as phones and laptops often do.
- **Find names** (on "Who is talking to whom") asks your network for names of clients that sent none: the router's DNS, or the device itself. Only local addresses are asked, and only when you press it.

## 4. Follow one device (example)
1. Activity, period 24 h, type the MAC (no dashes) in the search box.
2. Read bottom to top: NPS access granted, DHCP Discover (client), Offer, lease (ID 10), DNS update (ID 32), later renews (ID 11).
3. A denial (6273) followed by a lease in a restricted scope means the switch moved the device to that network.

## 5. Renew a lease
My lease > **Renew lease** asks the same server to extend your lease; nothing is interrupted. **Release and renew** gives the address back and starts again with a Discover; the connection drops for a few seconds. Both ask you to confirm. They need Administrator rights and only act on this PC.

## 6. Check for rogue servers
Servers & offers > choose a scanner, then **Discover offers**. The Built-in scanner needs nothing installed. If it reports that it cannot listen on UDP port 68, switch to Nmap (press **Install Nmap**, which uses winget and asks first, or install from nmap.org). A scan only reaches the VLAN the PC is on. Every answering server is listed. **Unrecognized** means it is not in the Active Directory authorized list: find its switch port and shut it down. Run it only on networks you manage.

## 7. Scopes
Scopes & leases shows usage per scope. Over 80% (amber) or 90% (red) needs action: shorten the lease, enlarge the range, or clean old leases. Click a scope to list its leases.

## 8. Troubleshooting the app
| Symptom | Fix |
|---|---|
| Page says Demo mode | The launcher is not running, or you opened the file directly. Use the printed link. |
| "Missing or wrong token" | Use the full link from the PowerShell window; it changes each run. |
| Scopes empty, error mentions DhcpServer | Install RSAT DHCP tools; make sure you are in DHCP Users on the server. |
| Audit log error | Check `auditLogPath`, the C$ share, and that audit logging is on (Server properties > General). |
| Built-in scanner cannot listen | Port 68 is held by another program. Switch to Nmap. |
| Offers say Nmap missing | Use the Built-in scanner, or install Nmap and Npcap, or set `nmapPath`. |
| Renew fails | Run PowerShell as Administrator. |
| Port in use | Change `port` in the config, or stop the other copy. |
