# Changelog

## 1.4.11 - 2026-11-29
- White background by default. The Theme button switches to dark, as before.

## 1.4.10 - 2026-11-29
- Client lists show the name and kind of device when it says them, and who made its network card (from the MAC address).
- Find names button asks the local network for names of clients that sent none.
- nesiam.com logo; it opens the website in a new tab.

## 1.4.9 - 2026-11-29
- The side panel can be collapsed to icons; it starts collapsed in windows narrower than 1500 pixels until you choose.
- Tables fit the window instead of being cut off on the right.
- The browser's forced dark mode no longer recolours the page; the Theme button still switches to dark.

## 1.4.8 - 2026-11-29
- Same background as My Active Directory Traffic: light grey page, white cards, black sidebar.
- The page stays light when Windows is in dark mode; the Theme button still switches to dark.

## 1.4.7 - 2026-11-29
- First public release, as MyDHCP.exe from Nesiam.com.
- Security: CSV export can no longer be run as a formula; the token check is case-sensitive and constant-time; server names and scope IDs reject a trailing newline; ipconfig is run by full path; request bodies over 4 KB are refused.
- Exit button; the app stops when its tab is closed.

## 1.4.6 - 2026-11-23
- Summary boxes smaller again; My lease now shows the server in its title ("My lease from 192.168.1.1") so the box is one value row like the others.

## 1.4.5 - 2026-11-23
- Reverted the two-column Dashboard; back to the stacked full-width layout (offers, servers, conversations).
- Only the top summary boxes changed: slimmer, with the number and its note on one line.

## 1.4.4 - 2026-11-23
- One-screen Dashboard: slim summary strip, offers and servers on the left, conversations on the right (scrolls inside its box), fewer columns on the Dashboard (full columns stay on Live capture), narrower sidebar.

## 1.4.3 - 2026-11-23
- Auto refresh now updates the boxes in place every 15 s (lease, summary boxes, offers, other pages) without reloading the page, flashing Loading or losing scroll position.

## 1.4.2 - 2026-11-23
- Compact density: smaller summary boxes, text, spacing and sidebar; status chip and Mark/Unmark button aligned as one unit; card header buttons aligned.

## 1.4.1 - 2026-11-23
- Design pass: one type scale, aligned table columns, equal-height controls, compact Mark as mine button, consistent chips, repeated messages collapsed (Discover x4), page width limit on large monitors, singular/plural fixes.

## 1.4.0 - 2026-11-23
- Observer mode (default): no server names needed. Servers are discovered from live capture and scans; server-management pages (Scopes, Failover, Activity from server logs) are hidden unless `servers` is set in the config.
- Mark as mine: mark discovered servers as yours (saved in the browser); unmarked servers stay highlighted.

## 1.3.0 - 2026-11-23
- Live capture starts automatically with the app (Administrator) and when the Dashboard or Live capture page opens. No buttons needed.
- New views on the Dashboard and Live capture: DHCP servers seen on the network (authorized or not, with offers, acks, naks, clients) and Who is talking to whom (client, server, steps, result).
- Config option autoCapture (default true).

## 1.2.1 - 2026-11-23
- Dashboard now shows "Offers on this network" and scans automatically when opened (Scan now to repeat).

## 1.2.0 - 2026-11-23
- Live capture page: every DHCP packet this PC can see (Discover, Offer, Request, Ack, Nak, Decline, Release, Inform) from all servers and clients, with Unrecognized-server alert, filters, CSV export. Needs Administrator.
- Clear message when the DHCP management tools (RSAT) are missing.
- Fixed audit log time filter (UTC vs local) that could hide entries.
- Activity page shows source errors and a no-data hint at the top.

## 1.1.0 - 2026-11-23
- Built-in offer scanner (no Nmap needed). Scanner choice: Built-in, Automatic, Nmap, with an in-app explanation and an Install Nmap button (winget, asks first).
- Network card selector for the scanner.

## 1.0.0 - 2026-11-23
- First release.
- Dashboard, My lease (renew / release and renew), Servers & offers, Scopes & leases, Activity, Failover & stats, Help.
- Merged activity timeline from DHCP audit log, DHCP Server and Client events, System authorization events and NPS decisions.
- Hover explanations on every element; detail drawer with an explanation for each event ID.
- Demo mode with sample data when the local server is not running.
- Local-only server with per-run token, Host/Origin checks, strict Content-Security-Policy.
