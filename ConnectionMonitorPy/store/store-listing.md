# Microsoft Store listing: My Connections (Store edition, no Administrator rights)

**Name:** My Connections
**Publisher display name:** Nesiam.com
**Category:** Utilities & tools (or Security)
**Privacy policy URL:** https://nesiam.com/privacy.html

## Short description (up to 100 characters)
See which programs on your PC are talking to the internet, in plain English.

## Description
My Connections shows you, in plain English, the programs on your PC that are connected to the internet right now, who they are talking to, and whether anything looks unusual.

- A live list of connections, with the program name and who made it
- Browser connections are matched to the website they belong to
- Warnings for programs that look unusual or risky
- Close a program you opened, with one click
- A log of what you closed

Everything stays on your PC. There are no accounts, no ads and no tracking, and nothing about your connections is sent to us.

Runs without Administrator permission. Windows hides the file location of some system programs from apps without it, and this app does not block programs.

Part of the My X tools from Nesiam.com.

## What's new (this version)
First Microsoft Store release.

## Search terms (up to 7)
network monitor, connections, netstat, internet activity, open ports, security, privacy

## runFullTrust answer (Submission options)
My Connections is a classic Windows desktop program (a Win32 .exe) packaged as MSIX. It runs outside the app sandbox because it has to read the PC's network connections and the details of the programs that own them (name, publisher, file location), which a sandboxed app cannot do. It does not ask for Administrator rights and sends no data to the publisher.

## Notes for certification
This version no longer asks for Administrator rights: the package no longer declares allowElevation, and the program runs as the signed-in user, so there is no UAC prompt at launch.

How to test:
1. Launch My Connections from the Start menu.
2. After a few seconds a dashboard opens in the default browser (a local address, http://localhost:8765) showing the live list of connections. No sign-in needed.
3. Press Exit on the dashboard to close the app.

Privacy: the app sends no data to the publisher. It makes ordinary DNS lookups. Policy: https://nesiam.com/privacy.html

## Screenshots
At least 1 PNG, 1366x768 or larger, showing this edition (no Block buttons or Blocked tab). The pictures in docs/shots show the full version, so they need replacing for this listing.
