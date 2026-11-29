# My Active Directory Traffic

Shows what this computer says to domain controllers and DNS servers, call by call, and every other protocol and broadcast on its network connections. Legacy or unsafe protocols are red, potentially unsafe ones yellow. Hover any protocol to read what it is, why the PC uses it, whether it is safe, how to disable or remedy it, and what may break.

Version 0.4, for Windows 10/11 and Windows Server. Standard library only. Works whether or not the computer is joined to a domain.

## What you see

| Page | Shows |
| --- | --- |
| Overview | Domain membership, domain controllers found, DNS servers, and the red and yellow protocols seen |
| AD & DC calls | Every call: DNS SRV queries and answers, DC locator (CLDAP, NetBIOS, mailslot), Kerberos, Netlogon, LDAP, NTLM, SMB (Group Policy), RPC, connections opened and closed |
| Netlogon & Kerberos | The calls on the network, the secure channel to the domain, Kerberos tickets held, Netlogon and Kerberos events, `netlogon.log` |
| DNS | Every DNS, LLMNR and mDNS question and answer, with the Active Directory meaning |
| All protocols | One row per protocol: rating, port, who it talks to, programs, amounts |
| Broadcast & multicast | Messages sent to many devices at once |
| Live traffic | The latest messages of every protocol |
| Protocol library | Every protocol the app knows, seen or not |

Lists can be searched and most can be saved as CSV.

## Run

```powershell
py MyActiveDirectoryTraffic.py
```

It asks for Administrator rights (packet capture needs them) and opens the page in your browser. To try it with a made-up domain:

```powershell
py MyActiveDirectoryTraffic.py --demo
```

## What can be seen

| With | You get |
| --- | --- |
| [Npcap](https://npcap.com/#download) installed | IPv4, IPv6, ARP and switch protocols (LLDP, CDP, Spanning Tree, 802.1X) |
| Administrator, no Npcap | IPv4 packets. Windows Firewall may hide some incoming ones |
| Neither | Open TCP connections only |

- Signed or encrypted traffic (most LDAP after sign-in, SMB 3 encryption, TLS, sealed RPC) shows who, when and sometimes which function, not the contents.
- Names answered from the Windows DNS cache never reach the network. `ipconfig /flushdns` makes them be asked again.
- Traffic between two other devices doesn't reach this computer.
- Messages are read packet by packet, so the later parts of a long reply show as data.

To make some domain traffic: `gpupdate /force`, `klist purge` then open a file share, or `nltest /dsgetdc:yourdomain /force`.

## Privacy and safety

- Scan results stay on your PC. Nothing is saved unless you export it.
- It only listens. It sends nothing to domain controllers; Windows looks up the name of the domain controller already configured on the PC.
- Passwords and ticket contents are never shown.
- The page is served on `127.0.0.1` only, with a private address and token for each run.
- It changes nothing on the PC. The fix commands are for you to run, after trying them on one computer.

## Files

- `MyActiveDirectoryTraffic.py`: the app, capture and local web server (capture code shared with `../MyNetworkPy/My_network.py`)
- `adcalls.py`: reads DNS, LDAP, Kerberos, SMB, RPC and NetBIOS messages
- `protocols.py`: the explanations and ratings
- `winlogs.py`: tickets, secure channel, events and `netlogon.log`
- `my_active_directory_traffic.html`: the page
- `demo.py`: the made-up domain
- `test_my_active_directory_traffic.py`: tests (`py test_my_active_directory_traffic.py`)
- `build_exe.py`: builds `MyActiveDirectoryTraffic.exe`
