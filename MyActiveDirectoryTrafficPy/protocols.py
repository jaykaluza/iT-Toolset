r"""
What every protocol My Active Directory Traffic can name is for, how safe it is, how to remedy it and what that may break.

Ratings: 'bad'  legacy or not safe (red)
         'warn' potentially unsafe: fine when set up well, risky otherwise (yellow)
         'ok'   safe as normally used (green)
         'unknown' not recognised (grey)

Each entry: key -> name, rating, group, ports, what (what it is), here (why this PC uses it), risk (why that rating),
fix (list of steps; a step starting with "PS> " is a PowerShell command, run as Administrator), breaks (what may stop working).
"""

LIBRARY = {}
GROUPS = ('Domain controller', 'DNS and names', 'Broadcast and discovery', 'Network basics', 'File, print and remote control', 'Web and mail', 'VPN and tunnels', 'Management and data', 'Other')


def _p(key, name, rating, group, ports, what, here, risk, fix, breaks):
    LIBRARY[key] = {'key': key, 'name': name, 'rating': rating, 'group': group, 'ports': ports, 'what': what, 'here': here, 'risk': risk,
                    'fix': fix, 'breaks': breaks}


def _block(label, proto, port):
    return f'PS> New-NetFirewallRule -DisplayName "Block {label} out" -Direction Outbound -Protocol {proto} -RemotePort {port} -Action Block'


DC, NAMES, CAST, BASIC, FILES, WEB, VPN, MGMT, OTHER = GROUPS

# ---------------------------------------------------------------- domain controller and Active Directory

_p('kerberos', 'Kerberos', 'ok', DC, 'TCP/UDP 88',
   'The main sign-in protocol of Active Directory. Your PC asks the domain controller for a ticket once, then shows tickets to file servers, web apps and databases. The password itself is never sent.',
   'Every domain sign-in, unlock, mapped drive and most internal apps use it. Frequent small exchanges with the domain controller are normal.',
   'Modern Kerberos with AES encryption is the safest sign-in Windows offers. The weak spots are old RC4 or DES encryption (tickets can be cracked offline, "Kerberoasting") and accounts with pre-authentication turned off.',
   ['Do not disable it.', 'Allow AES only: Group Policy > Computer Configuration > Windows Settings > Security Settings > Local Policies > Security Options > "Network security: Configure encryption types allowed for Kerberos" = AES128 and AES256.',
    'Give service accounts long random passwords or use group managed service accounts.', 'PS> klist   (shows your tickets and their encryption type)'],
   'Turning off RC4 can stop sign-in to old servers, old NAS boxes, old printers and accounts whose password has not changed since AES arrived. Check domain controller events 4768 and 4769 for RC4 (0x17) first.')

_p('kpasswd', 'Kerberos password change', 'ok', DC, 'TCP/UDP 464',
   'The part of Kerberos used to change or reset a domain password.', 'Used when you change your password and when this PC changes its own machine account password (about every 30 days).',
   'The exchange is encrypted by Kerberos.', ['Leave it open to your domain controllers only.', 'Block it at the internet firewall.'],
   'Blocking it stops password changes and can break the trust between this PC and the domain.')

_p('ntlm', 'NTLM sign-in', 'bad', DC, 'inside SMB, HTTP, LDAP, RPC',
   'The old Windows challenge-and-response sign-in that came before Kerberos. It travels inside other protocols.',
   'Windows falls back to it when Kerberos cannot be used: connecting by IP address, to a PC outside the domain, with a local account, or to an old device.',
   'Legacy and deprecated by Microsoft. A captured exchange can be cracked offline, or relayed live to another server to act as you. NTLMv1 and LM are broken outright.',
   ['First find who uses it. Security Options > "Network security: Restrict NTLM: Audit NTLM authentication in this domain" and "...Outgoing NTLM traffic to remote servers" = Audit all, then read the log Microsoft-Windows-NTLM/Operational.',
    'Refuse the weakest forms (NTLMv2 only):', 'PS> reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v LmCompatibilityLevel /t REG_DWORD /d 5 /f',
    'Connect to servers by name, not IP address, so Kerberos is used, and register missing SPNs.', 'Require SMB signing and LDAP signing so relayed NTLM is rejected.',
    'Only after the audit is clean, set the Restrict NTLM policies to Deny, with exceptions where needed.'],
   'Blocking NTLM breaks access by IP address, local-account file shares, many NAS devices and printers/scanners, older applications, some VPN and Wi-Fi sign-ins, and access to PCs outside the domain.')

_p('ldap', 'LDAP', 'warn', DC, 'TCP 389',
   'Lightweight Directory Access Protocol: reading and changing Active Directory (users, groups, computers, policies).',
   'Windows and domain apps look up accounts, group membership and Group Policy on the domain controller.',
   'Potentially unsafe: plain port 389 is only protected if signing or sealing is negotiated. Windows normally does that, but some apps do not, and an unsigned session can be read or changed on the way.',
   ['On this PC require signing:', 'PS> reg add HKLM\\SYSTEM\\CurrentControlSet\\Services\\ldap /v LDAPClientIntegrity /t REG_DWORD /d 2 /f',
    'On domain controllers set "Domain controller: LDAP server signing requirements" = Require signing, and turn on LDAP channel binding.', 'Move applications to LDAPS (636).',
    'Find unsigned clients first: Directory Service log events 2886 to 2889 on the domain controller.'],
   'Requiring signing breaks old applications, appliances, printers and Linux services that use simple unsigned binds. Do not block port 389: sign-in and Group Policy stop working.')

_p('ldap-simple', 'LDAP password in clear text', 'bad', DC, 'TCP 389 / 3268',
   'An LDAP "simple bind": the program signs in to the directory by sending the user name and password as readable text.',
   'An application on this PC is configured to sign in to Active Directory this way.',
   'Not safe. Anyone who can see the traffic can read the password.',
   ['Find the program in the Program column and change its settings to LDAPS (port 636), StartTLS, or Windows integrated (Kerberos) sign-in.', 'Change the exposed password now.',
    'On domain controllers require LDAP signing, which refuses simple binds without TLS.'],
   'The application stops signing in until it is reconfigured. Some old appliances cannot do TLS and need an update or replacement.')

_p('cldap', 'LDAP ping (CLDAP)', 'ok', DC, 'UDP 389',
   'A single connectionless LDAP question used to find a working domain controller in your site.', 'Windows uses it at start-up, sign-in and when the network changes ("DC locator").',
   'It carries no password. Exposed to the internet it can be abused for traffic amplification, so it belongs inside the network only.',
   ['Leave it on inside the network.', 'Never allow UDP 389 in from the internet.'], 'Blocking it makes the PC fail to find a domain controller: slow or failed sign-ins and Group Policy.')

_p('kerberos-weak', 'Kerberos with weak encryption (RC4 / DES)', 'bad', DC, 'TCP/UDP 88',
   'A Kerberos ticket encrypted with the old RC4 or DES methods.', 'The domain controller issued such a ticket to this PC, usually because the account or the service has no AES keys or only old types are allowed.',
   'Legacy and unsafe: these tickets can be cracked offline to recover the service account password ("Kerberoasting"). DES is broken.',
   ['Open the call on the Domain controller page to see which service it was for.', 'Set the account to support AES (account properties: "This account supports Kerberos AES 128/256 bit encryption") and reset its password.',
    'Then allow only AES with "Network security: Configure encryption types allowed for Kerberos".', 'Domain controller events 4768 and 4769 show who still uses RC4 (0x17).'],
   'Old servers, NAS boxes, Java keytabs and trusts without AES stop signing in until updated.')

_p('dcsync', 'Directory replication from this PC', 'bad', DC, 'RPC (DRSUAPI)',
   'The protocol domain controllers use to copy the whole directory, password hashes included, to each other.',
   'This computer used it. Expected only if it is a domain controller or runs an approved sync tool such as Entra Connect.',
   'Serious warning: this is the "DCSync" attack used to steal every password in a domain.',
   ['If this PC is not a domain controller or sync server: disconnect it, treat the account used as stolen and start incident response.',
    'Remove "Replicating Directory Changes (All)" rights from accounts that do not need them.', 'Monitor domain controller event 4662 for replication from non-DC accounts.'],
   'Removing the right breaks directory sync tools that legitimately need it.')

_p('ldaps', 'LDAPS', 'ok', DC, 'TCP 636', 'LDAP inside TLS encryption.', 'Applications and tools that read the directory securely.',
   'Encrypted and the server proves its identity with a certificate. Safe when certificates are valid.',
   ['Keep it.', 'Make sure domain controller certificates are current and applications do not skip certificate checks.', 'Turn on LDAP channel binding on domain controllers.'],
   'Applications fail if the certificate expires or is not trusted.')

_p('gc', 'Global Catalog', 'warn', DC, 'TCP 3268',
   'A forest-wide search index in Active Directory, spoken in LDAP.', 'Used to look up people and groups across all domains, for example by Outlook address lookups and sign-in with a user@domain name.',
   'Potentially unsafe, like plain LDAP: protected only if signing or sealing is negotiated.', ['Require LDAP signing.', 'Move applications to port 3269 (encrypted).'],
   'Blocking it breaks cross-domain sign-in, universal group lookups and address book searches.')

_p('gcs', 'Global Catalog over TLS', 'ok', DC, 'TCP 3269', 'The Global Catalog inside TLS encryption.', 'Secure forest-wide directory searches.', 'Encrypted.',
   ['Keep it, with valid certificates.'], 'Applications fail if the certificate is invalid.')

_p('adws', 'AD Web Services', 'ok', DC, 'TCP 9389', 'The web service behind the Active Directory PowerShell module and the AD Administrative Center.',
   'Seen when someone on this PC runs Get-ADUser and similar commands. On an ordinary user PC it is unusual: the same commands are used to map a domain during an attack.',
   'Encrypted and authenticated.', ['Expected on admin workstations only.', 'If this is not an admin PC, find the program responsible and check it.', 'Restrict TCP 9389 on domain controllers to admin machines.'],
   'AD PowerShell cmdlets and AD Administrative Center stop working where blocked.')

_p('smb', 'SMB 2/3 file sharing', 'warn', FILES, 'TCP 445',
   'Windows file and printer sharing. Also how the PC downloads Group Policy and logon scripts from the SYSVOL share on a domain controller.',
   'Mapped drives, shared folders, Group Policy, and many management tools.',
   'Potentially unsafe: SMB 3 is strong when signing and encryption are on, but it is the main route attackers use to spread between PCs, and unsigned sessions can be relayed.',
   ['Require signing:', 'PS> Set-SmbClientConfiguration -RequireSecuritySignature $true -Force', 'PS> Set-SmbServerConfiguration -RequireSecuritySignature $true -Force',
    'Encrypt sensitive shares: Set-SmbShare -Name <share> -EncryptData $true on the file server.', 'Block TCP 445 to and from the internet, and between workstations.',
    'If this PC shares nothing, stop the Server service:', 'PS> Set-Service LanmanServer -StartupType Disabled; Stop-Service LanmanServer -Force'],
   'Requiring signing breaks guest access and some old NAS devices and scanners, and can slow large transfers. Blocking 445 to domain controllers stops Group Policy. Stopping the Server service removes this PC\'s shares and remote administration.')

_p('smb1', 'SMB version 1', 'bad', FILES, 'TCP 445 / 139',
   'The first version of Windows file sharing, from the 1980s.', 'An old server, NAS, scanner or application on one end only speaks, or still allows, SMB 1.',
   'Legacy and dangerous: no modern protection, and the flaw used by WannaCry and NotPetya (EternalBlue). Microsoft removes it by default.',
   ['Remove it from this PC and restart:', 'PS> Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart', 'On servers: Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force',
    'Update the device at the other end or replace it. Check who still uses it first: Set-SmbServerConfiguration -AuditSmb1Access $true.'],
   'Windows XP / Server 2003, old NAS boxes, old multifunction scanners ("scan to folder") and some industrial equipment lose file sharing.')

_p('rpc', 'RPC endpoint mapper', 'warn', DC, 'TCP 135',
   'The directory service for Windows Remote Procedure Call: a program asks here which port a Windows service listens on.',
   'Domain sign-in, Group Policy, certificate enrolment and remote management start here.',
   'Potentially unsafe: needed inside a domain, but it lets attackers list services and is part of remote execution through WMI and DCOM.',
   ['Keep it between this PC and domain controllers and management servers.', 'Block inbound 135 from other workstations with Windows Firewall.', 'Never allow it from the internet.'],
   'Blocking it breaks domain functions, remote management, WMI, many backup and monitoring agents.')

_p('rpc-dynamic', 'RPC service (high port)', 'warn', DC, 'TCP 49152-65535',
   'The actual conversation of a Windows RPC service, on the port handed out by the endpoint mapper.',
   'Talking to a domain controller on a high port is usually Netlogon, directory replication tools or management.',
   'Potentially unsafe: normal inside a domain, but the same channel carries remote execution and the Zerologon family of attacks against unpatched domain controllers.',
   ['Keep domain controllers fully patched.', 'Do not block towards domain controllers. Limit inbound high ports on workstations with Windows Firewall.'],
   'Domain sign-in, Group Policy and remote administration fail if the range is blocked.')

_p('ntp', 'NTP time sync', 'warn', DC, 'UDP 123',
   'Network Time Protocol: keeps the clock correct. In a domain the time comes from a domain controller.',
   'Kerberos sign-in fails if clocks differ by more than 5 minutes, so Windows checks the time regularly.',
   'Potentially unsafe: ordinary NTP is not authenticated, so a faked reply can shift your clock. Domain time from a DC is signed.',
   ['Domain PCs should follow the domain:', 'PS> w32tm /config /syncfromflags:domhier /update', 'PS> w32tm /query /source', 'Home PCs: use a trusted source such as time.windows.com.'],
   'Blocking time sync eventually breaks Kerberos sign-in, certificates and one-time codes.')

# ---------------------------------------------------------------- DNS and names

_p('dns', 'DNS (not encrypted)', 'warn', NAMES, 'UDP/TCP 53',
   'Domain Name System: turns a name such as server.company.local or example.com into an address. In Active Directory it also finds domain controllers through SRV records.',
   'Almost everything starts with a DNS question. Domain PCs must use the domain\'s DNS servers (often the domain controllers).',
   'Potentially unsafe: questions and answers are readable and can be faked by someone on the path. It is also used to smuggle data out ("DNS tunnelling"). Inside a managed network with trusted servers it is expected.',
   ['Domain PCs: use only the domain DNS servers. Do not add a public DNS as a second server.', 'Home PCs: turn on encrypted DNS in Settings > Network & internet > your adapter > DNS server assignment > Edit > DNS over HTTPS.',
    'On DNS servers: enable DNSSEC validation, query logging and a block list; allow outbound port 53 only from the DNS servers.',
    'Investigate very long or random-looking names, and large numbers of TXT questions.'],
   'Blocking port 53 stops nearly everything. Switching a domain PC to public or encrypted DNS breaks domain sign-in, Group Policy and internal names.')

_p('dot', 'DNS over TLS', 'ok', NAMES, 'TCP 853', 'DNS questions inside TLS encryption.', 'An encrypted resolver is configured on this PC or in an app.',
   'Private and tamper resistant. On a company network it can bypass company DNS filtering and logging.',
   ['Keep it on home PCs.', 'In a company, block TCP 853 at the firewall if all lookups must go through company DNS.'], 'If blocked, apps that require it cannot resolve names.')

_p('doh', 'DNS over HTTPS', 'ok', NAMES, 'TCP/UDP 443', 'DNS questions sent inside ordinary encrypted web traffic to a public resolver.',
   'A browser or Windows setting is using a public resolver such as Cloudflare, Google or Quad9. (Recognised here by the resolver\'s address.)',
   'Encrypted and safe for privacy. In a company it can bypass DNS filtering and miss internal names.',
   ['Keep it on home PCs.', 'In a company, control it by policy: browser setting DnsOverHttpsMode = off, and Windows policy "Configure DNS over HTTPS (DoH) name resolution".'],
   'Turning it off makes lookups readable on the local network again.')

_p('llmnr', 'LLMNR', 'bad', NAMES, 'UDP 5355 (multicast 224.0.0.252, ff02::1:3)',
   'Link-Local Multicast Name Resolution: when DNS does not know a name, the PC shouts to the whole local network "who is this?" and believes the first answer.',
   'Typically triggered by a mistyped server name, an old mapped drive or a printer that no longer exists.',
   'Legacy and unsafe. Any device can answer. Attack tools (Responder) do exactly that and collect your NTLM sign-in, which can be cracked or relayed.',
   ['Turn it off with Group Policy: Computer Configuration > Administrative Templates > Network > DNS Client > "Turn off multicast name resolution" = Enabled.',
    'Or on one PC:', 'PS> reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient" /v EnableMulticast /t REG_DWORD /d 0 /f', 'Make sure the names you need are in DNS.'],
   'Finding other PCs by name on a network without a DNS server (small home or workgroup networks) may stop. Use IP addresses or fix DNS.')

_p('netbios-ns', 'NetBIOS name service', 'bad', NAMES, 'UDP 137 (broadcast)',
   'The 1980s Windows way of finding computer names, by broadcasting to everyone or asking a WINS server.',
   'Sent when a short name is not found in DNS, and to announce this PC\'s own names.',
   'Legacy and unsafe: anyone can answer and capture your sign-in (the same attack as LLMNR), and it reveals computer, user and domain names.',
   ['Turn off NetBIOS over TCP/IP on every network card:',
    'PS> Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=true" | Invoke-CimMethod -MethodName SetTcpipNetbios -Arguments @{TcpipNetbiosOptions=2}',
    'For a domain, DHCP option 001 (Microsoft) can disable it on all clients.'],
   'Very old systems and devices that only know NetBIOS names, WINS-dependent applications, and "Network" browsing of old computers stop working.')

_p('netbios-dgm', 'NetBIOS datagram', 'bad', CAST, 'UDP 138 (broadcast)', 'Old broadcast messages between Windows computers, used by the Computer Browser service to build lists of shared machines.',
   'Announcements from this PC or its neighbours.', 'Legacy. It leaks computer and workgroup names and is not authenticated.',
   ['Turn off NetBIOS over TCP/IP (see NetBIOS name service).'], 'Old network browsing lists and legacy messaging stop.')

_p('netbios-ssn', 'NetBIOS file sharing', 'bad', FILES, 'TCP 139', 'File and printer sharing carried over NetBIOS, the form used before SMB moved to port 445.',
   'An old device or an explicit connection to port 139.', 'Legacy, usually paired with SMB 1, and exposes sharing on an extra door.',
   ['Turn off NetBIOS over TCP/IP (see NetBIOS name service).', _block('NetBIOS session', 'TCP', 139)], 'Devices that only offer sharing on port 139 become unreachable.')

_p('mdns', 'mDNS (Bonjour)', 'warn', CAST, 'UDP 5353 (multicast 224.0.0.251, ff02::fb)',
   'Multicast DNS: devices announce their names and services to the local network, and look each other up without a DNS server.',
   'Used to find printers, Chromecast, AirPlay speakers and smart devices; Windows, Chrome and Edge all send it.',
   'Potentially unsafe: any device can answer, so names can be faked to capture sign-ins, and announcements reveal what you have. Normal on home networks.',
   ['Keep it at home. On a company network turn Windows\' own responder off and restart:', 'PS> reg add HKLM\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters /v EnableMDNS /t REG_DWORD /d 0 /f',
    'Browsers have their own: disable casting with the Edge/Chrome policy EnableMediaRouter = 0.', 'Set the network profile to Public on untrusted networks.'],
   'Wireless printing discovery, Chromecast, AirPlay, wireless displays and meeting-room devices may no longer be found.')

_p('wpad', 'WPAD proxy auto-discovery', 'bad', NAMES, 'DNS name "wpad", HTTP /wpad.dat',
   'Web Proxy Auto-Discovery: the PC asks the network where a proxy settings file is, then follows it.',
   'On because "Automatically detect settings" is enabled in proxy settings.',
   'Unsafe: whoever answers for "wpad" can route your web traffic through their machine and ask for your Windows sign-in.',
   ['Settings > Network & internet > Proxy > turn off "Automatically detect settings".', 'PS> reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\WinHttp" /v DisableWpad /t REG_DWORD /d 1 /f',
    'In a company, publish proxy settings by Group Policy, or create the wpad DNS record yourself so nobody else can claim it. Do not disable the WinHTTP Auto-Proxy service.'],
   'Networks that rely on automatic proxy detection lose web access until the proxy is set by hand or policy.')

# ---------------------------------------------------------------- broadcast and discovery

_p('ssdp', 'SSDP / UPnP', 'warn', CAST, 'UDP 1900 (multicast 239.255.255.250)',
   'Simple Service Discovery Protocol: the "is anyone there?" of Universal Plug and Play. TVs, speakers, routers and media apps use it to find each other.',
   'Sent by Windows, browsers (for casting) and media players.', 'Potentially unsafe: no authentication. UPnP on routers can open ports to the internet without asking, and fake devices can lure you to a web page.',
   ['Turn off UPnP on your router.', 'PS> Stop-Service SSDPSRV -Force; Set-Service SSDPSRV -StartupType Disabled', 'Browsers: policy EnableMediaRouter = 0.'],
   'Casting, media streaming, some game consoles and automatic port opening stop working.')

_p('wsd', 'WS-Discovery', 'warn', CAST, 'UDP/TCP 3702 (multicast)', 'Web Services Discovery: how Windows finds network printers, scanners, cameras and the PCs shown under "Network".',
   'Sent by the Function Discovery services and by printer software.', 'Potentially unsafe: unauthenticated, reveals devices, and exposed to the internet it is used for traffic amplification.',
   ['Settings > Network & internet > Advanced sharing settings > turn off network discovery.', 'PS> Stop-Service FDResPub, fdPHost -Force; Set-Service FDResPub -StartupType Disabled; Set-Service fdPHost -StartupType Disabled'],
   'PCs vanish from the "Network" folder and WSD printers/scanners may need adding by IP address.')

_p('wsd-http', 'Web Services on Devices', 'warn', CAST, 'TCP 5357 / 5358', 'The follow-up web connection after WS-Discovery, to read a device\'s details.', 'Windows reading a printer, scanner or PC found on the network.',
   'Potentially unsafe: port 5357 is not encrypted.', ['Turn off network discovery if not needed (see WS-Discovery).'], 'Device details, some printing and scanning stop working.')

_p('lltd', 'Link-Layer Topology Discovery', 'warn', CAST, 'Ethernet type 0x88D9', 'The Windows Vista era protocol that draws the "network map".', 'Sent by the LLTD components bound to your network card.',
   'Legacy discovery that reveals this PC to the local segment. Low risk, rarely needed.', ['PS> Disable-NetAdapterBinding -Name * -ComponentID ms_lltdio, ms_rspndr'], 'The old network map and some quality-of-service detection stop.')

_p('lldp', 'LLDP', 'warn', CAST, 'Ethernet type 0x88CC', 'Link Layer Discovery Protocol: switches, phones and PCs tell their direct neighbour who they are.', 'Usually announcements from the switch you are plugged into.',
   'Potentially unsafe: reveals device model, software version, port and VLAN to anyone plugged in.', ['On this PC:', 'PS> Disable-NetAdapterBinding -Name * -ComponentID ms_lldp', 'On switches, turn off LLDP transmit on user ports unless phones need it.'],
   'IP phones may lose their voice VLAN; network management tools lose their maps.')

_p('cdp', 'Cisco Discovery Protocol', 'warn', CAST, 'Layer 2, 01:00:0c:cc:cc:cc', 'Cisco\'s version of LLDP, sent by Cisco switches and phones.', 'Received from the switch.',
   'Potentially unsafe: gives away model, software version, management address and VLANs.', ['On the switch port: no cdp enable (keep it where IP phones need it).'], 'Cisco phones may lose their voice VLAN or power negotiation.')

_p('stp', 'Spanning Tree', 'warn', CAST, 'Layer 2, 01:80:c2:00:00:00', 'Switches talking to each other to prevent network loops.', 'Heard from your switch; the PC itself normally sends none.',
   'Normal, but seeing it on a user port means a fake switch could try to take over as "root" and redirect traffic.', ['On access ports enable PortFast with BPDU Guard on the switch.'], 'A switch plugged into a guarded port is shut off.')

_p('eapol', '802.1X port sign-in (EAPOL)', 'ok', BASIC, 'Ethernet type 0x888E', 'How a PC proves who it is before a switch or Wi-Fi lets it on the network. Wi-Fi WPA2/WPA3 key exchange uses it too.',
   'Seen when connecting to Wi-Fi or an 802.1X wired network.', 'A security control. Safety depends on the method: certificate based (EAP-TLS) is strongest; password methods without certificate checking are weak.',
   ['Keep it.', 'Prefer EAP-TLS, and make clients verify the server certificate.'], 'Disabling it removes access to protected networks.')

_p('wol', 'Wake-on-LAN', 'warn', CAST, 'UDP 7 / 9 (broadcast)', 'A "magic packet" that switches on a sleeping computer.', 'Sent by management or remote-access tools.',
   'Potentially unsafe: no password; anyone on the network can wake a machine.', ['If unused, turn off Wake-on-LAN in the BIOS and the network card\'s Power Management tab.'], 'Remote power-on and overnight patching stop.')

_p('dropbox', 'Dropbox LAN sync', 'warn', CAST, 'UDP/TCP 17500 (broadcast)', 'Dropbox announcing itself so files can sync directly between PCs on the network.', 'Dropbox is installed here or nearby.',
   'Potentially unsafe: reveals the software and listens on the local network.', ['Dropbox > Preferences > Sync (or Network) > turn off LAN sync.'], 'Syncing between your own PCs goes through the internet and is slower.')

_p('spotify', 'Spotify discovery', 'warn', CAST, 'UDP 57621 (broadcast)', 'Spotify looking for other Spotify players on the network.', 'Spotify is running here or nearby.',
   'Low risk; it announces that the app is running.', ['Block it in Windows Firewall if unwanted.', _block('Spotify discovery', 'UDP', 57621)], 'Finding local files and nearby players may stop.')

_p('delivery', 'Delivery Optimization', 'warn', CAST, 'TCP 7680 (UDP 3544 used for Teredo)', 'Windows sharing downloaded updates between PCs.', 'Windows Update getting or serving pieces of updates.',
   'Updates are signed and verified, so the content is safe, but it opens a listening port.', ['Settings > Windows Update > Advanced options > Delivery Optimization > turn off "Allow downloads from other PCs".'], 'More internet bandwidth is used for updates.')

_p('cdp-windows', 'Windows Connected Devices', 'warn', CAST, 'UDP 5050, TCP 5040', 'The Windows platform for Phone Link, Nearby sharing and continuing work between devices.', 'The Connected Devices Platform service.',
   'Potentially unsafe: a listening service not needed on most work PCs.', ['Settings > System > Nearby sharing = Off.', 'PS> reg add HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System /v EnableCdp /t REG_DWORD /d 0 /f'], 'Nearby sharing, clipboard sync and some Phone Link features stop.')

_p('broadcast-other', 'Other broadcast', 'warn', CAST, 'various', 'A message sent to every device on the local network, on a port My Active Directory Traffic does not recognise.', 'Often a vendor\'s device finder, a game or a backup agent.',
   'Potentially unsafe: every device hears it. Check which program or device sends it.', ['Look at the Program column or the sender, and disable the discovery feature in that product.'], 'That product may no longer find its devices.')

_p('multicast-other', 'Other multicast', 'warn', CAST, 'various', 'A message sent to a group of devices that asked for it, on a port not recognised here.', 'Streaming, cluster, vendor discovery or conferencing software.',
   'Potentially unsafe until identified.', ['Identify the sender from the address and port.'], 'Disabling it affects whatever feature uses the group.')

# ---------------------------------------------------------------- network basics

_p('arp', 'ARP', 'warn', BASIC, 'Ethernet type 0x0806 (broadcast)', 'Address Resolution Protocol: asks the local network "who has this IP address?" to learn the hardware (MAC) address.',
   'Essential for all IPv4 traffic on the local network. Constant small broadcasts are normal.', 'Potentially unsafe: answers are never verified, so another device can pretend to be your router or domain controller (ARP spoofing).',
   ['It cannot be turned off.', 'On managed switches enable DHCP snooping and Dynamic ARP Inspection.', 'Watch for one MAC address claiming several IP addresses:', 'PS> Get-NetNeighbor -AddressFamily IPv4'],
   'Strict ARP inspection can cut off devices with fixed addresses that are missing from the switch\'s table.')

_p('dhcp', 'DHCP', 'warn', BASIC, 'UDP 67 / 68 (broadcast)', 'Dynamic Host Configuration Protocol: gives this PC its address, router and DNS servers.', 'At connect time and when the lease is renewed.',
   'Potentially unsafe: a rogue server can hand out a false router or DNS server.', ['Do not disable on normal networks.', 'On switches enable DHCP snooping.', 'Authorize DHCP servers in Active Directory and watch for unknown ones (My DHCP does this).'],
   'Without DHCP the PC needs a manually set address, router and DNS.')

_p('dhcpv6', 'DHCPv6', 'warn', BASIC, 'UDP 546 / 547 (multicast ff02::1:2)', 'The IPv6 version of DHCP.', 'Windows asks for it even on networks that never set up IPv6.',
   'Potentially unsafe: on networks without an IPv6 server an attacker can answer and become your DNS server (the "mitm6" attack), then relay your sign-in to the domain controller.',
   ['Best: on switches use DHCPv6 Guard and RA Guard.', 'If your network has no IPv6, block it:', 'PS> New-NetFirewallRule -DisplayName "Block DHCPv6 in" -Direction Inbound -Protocol UDP -LocalPort 546 -Action Block',
    'Also require LDAP signing and channel binding. Do not disable IPv6 altogether: Microsoft does not support that.'], 'IPv6 addresses and DNS from DHCPv6 are lost on networks that really use it.')

_p('icmp', 'ICMP (ping and errors)', 'ok', BASIC, 'IP protocol 1', 'Internet Control Message Protocol: ping, "destination unreachable", and path size discovery.', 'Network tests and error reports.',
   'Safe and necessary. Very large or constant pings can hide data.', ['Leave it on. If wanted, restrict who may ping this PC in Windows Firewall.'], 'Blocking all ICMP breaks path MTU discovery (some sites and VPNs hang) and troubleshooting.')

_p('icmp-redirect', 'ICMP redirect', 'bad', BASIC, 'IP protocol 1, type 5', 'A router telling the PC to send traffic through a different gateway.', 'Rare on a correctly designed network.',
   'Legacy and unsafe: can be faked to steer your traffic through another machine.', ['PS> reg add HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters /v EnableICMPRedirect /t REG_DWORD /d 0 /f', 'PS> netsh interface ipv4 set global icmpredirects=disabled', 'Turn off redirects on routers.'],
   'Networks with two routers on one segment may need proper static routes.')

_p('irdp', 'ICMP router discovery', 'bad', BASIC, 'IP protocol 1, type 9 / 10', 'An old way for hosts to find routers.', 'Router solicitations or advertisements on the segment.',
   'Legacy and unsafe: anyone can advertise themselves as the router.', ['PS> Set-NetIPInterface -AddressFamily IPv4 -RouterDiscovery Disabled'], 'Nothing on networks that use DHCP for the gateway.')

_p('icmpv6', 'ICMPv6 neighbor discovery', 'warn', BASIC, 'IP protocol 58', 'IPv6\'s equivalent of ARP, plus router advertisements, ping and errors.', 'Required whenever IPv6 is on.',
   'Potentially unsafe: fake router advertisements can redirect traffic.', ['Do not block it.', 'Enable RA Guard on switches.'], 'Blocking ICMPv6 breaks IPv6 completely.')

_p('igmp', 'IGMP / MLD group membership', 'ok', BASIC, 'IP protocol 2 (IPv4), ICMPv6 (IPv6)', 'A device telling the router and switch which multicast groups it wants to hear.', 'Follows from mDNS, SSDP and streaming.',
   'Low risk and normal.', ['Leave it on. Switches use it to limit multicast flooding (IGMP snooping).'], 'Blocking it breaks multicast video and discovery.')

_p('vrrp', 'VRRP router redundancy', 'warn', BASIC, 'IP protocol 112', 'Two routers sharing one gateway address.', 'Heard from the network equipment.', 'Potentially unsafe without authentication: a fake router could take over.',
   ['Network admin: enable authentication and limit it to router ports.'], 'Misconfiguration breaks gateway failover.')

_p('hsrp', 'HSRP router redundancy', 'warn', BASIC, 'UDP 1985', 'Cisco\'s shared gateway protocol.', 'Heard from the network equipment.', 'Potentially unsafe: version 1 sends a readable password.',
   ['Network admin: use HSRP version 2 with MD5 or SHA authentication.'], 'Routers with mismatched settings lose failover.')

_p('ospf', 'OSPF routing', 'warn', BASIC, 'IP protocol 89', 'Routers exchanging routes.', 'Should not reach a user PC.', 'Potentially unsafe: a user port that hears it could inject routes.',
   ['Network admin: make user ports passive interfaces and require authentication.'], 'Routing breaks if applied to real router links.')

# ---------------------------------------------------------------- file, print, remote control

_p('rdp', 'Remote Desktop', 'warn', FILES, 'TCP/UDP 3389', 'Windows remote control with a screen, keyboard and mouse.', 'You are connected to another PC, or someone is connected to this one.',
   'Potentially unsafe: encrypted, but a favourite target for password guessing and ransomware.', ['Require Network Level Authentication.', 'Never expose 3389 to the internet; use a VPN or Remote Desktop Gateway.', 'If not needed: Settings > System > Remote Desktop = Off.'],
   'Remote support and working from another PC stop.')

_p('winrm', 'WinRM over HTTP', 'warn', FILES, 'TCP 5985', 'Windows Remote Management: remote PowerShell.', 'Management tools or an administrator running commands remotely.',
   'Potentially unsafe: messages are encrypted inside a domain, but it gives full remote command execution to anyone with admin rights.', ['Limit to admin machines in Windows Firewall.', 'If unused:', 'PS> Disable-PSRemoting -Force; Stop-Service WinRM; Set-Service WinRM -StartupType Disabled'],
   'Remote PowerShell, Server Manager and some management products stop.')

_p('winrms', 'WinRM over HTTPS', 'ok', FILES, 'TCP 5986', 'Remote PowerShell inside TLS.', 'Remote management.', 'Encrypted and the server is verified.', ['Keep, limited to admin machines.'], 'Remote management stops if disabled.')

_p('ssh', 'SSH', 'ok', FILES, 'TCP 22', 'Secure Shell: encrypted remote command line and file copy.', 'A terminal, Git, or file transfer tool.', 'Strongly encrypted. Use keys, not passwords.',
   ['Use key sign-in, and check host fingerprints.'], 'Blocking it stops remote shells, SFTP and Git over SSH.')

_p('telnet', 'Telnet', 'bad', FILES, 'TCP 23', 'The oldest remote command line, from 1969.', 'Managing old network gear, or a tool using port 23.', 'Not safe: everything, including passwords, is readable.',
   ['Use SSH instead.', 'PS> Disable-WindowsOptionalFeature -Online -FeatureName TelnetClient -NoRestart', _block('Telnet', 'TCP', 23)], 'Old switches, serial servers and industrial devices that only offer Telnet.')

_p('rlogin', 'rexec / rlogin / rsh', 'bad', FILES, 'TCP 512-514', 'Ancient Unix remote commands.', 'Very old systems or scripts.', 'Not safe: no encryption and weak or no authentication.',
   ['Replace with SSH.', _block('r-services', 'TCP', '512-514')], 'Legacy Unix scripts and some old backup jobs.')

_p('ftp', 'FTP', 'bad', FILES, 'TCP 20 / 21', 'File Transfer Protocol.', 'A program uploading or downloading files.', 'Not safe: passwords and files travel unencrypted.',
   ['Use SFTP (over SSH) or FTPS.', _block('FTP', 'TCP', 21)], 'Old upload tools, scanners ("scan to FTP") and some vendor update sites.')

_p('tftp', 'TFTP', 'bad', FILES, 'UDP 69', 'Trivial FTP: file transfer with no sign-in at all.', 'Network boot (PXE) or equipment firmware.', 'Not safe: no password, no encryption. Attackers use it to copy tools.',
   ['PS> Disable-WindowsOptionalFeature -Online -FeatureName TFTP -NoRestart', 'Allow it only on the imaging or management network.'], 'PXE network installation and firmware loading for switches and phones.')

_p('nfs', 'NFS file sharing', 'warn', FILES, 'TCP/UDP 2049, 111', 'Unix-style network file sharing.', 'Connecting to a NAS or Linux server.', 'Potentially unsafe: older versions trust the client and do not encrypt.',
   ['Use NFSv4 with Kerberos, and restrict which machines may mount.'], 'Mounted NFS folders disappear.')

_p('vnc', 'VNC', 'bad', FILES, 'TCP 5900-5903', 'Cross-platform screen sharing.', 'A remote-control program.', 'Usually not safe: classic VNC has weak 8-character passwords and often no encryption.',
   ['Use Remote Desktop with NLA, or tunnel VNC through SSH or a VPN.', 'Uninstall unused VNC servers.', _block('VNC', 'TCP', '5900-5903')], 'Remote support with VNC stops.')

_p('lpd', 'LPD printing', 'bad', FILES, 'TCP 515', 'The 1980s Unix printing protocol.', 'A printer port set up as LPR.', 'Legacy: no sign-in or encryption.',
   ['Change the printer port to IPP over TLS, or at least Standard TCP/IP.', 'PS> Disable-WindowsOptionalFeature -Online -FeatureName Printing-Foundation-LPRPortMonitor -NoRestart'], 'Printers configured only with LPR stop printing until changed.')

_p('ipp', 'IPP printing', 'warn', FILES, 'TCP 631', 'Internet Printing Protocol.', 'Printing or checking a printer.', 'Potentially unsafe: often unencrypted.', ['Use IPPS (TLS) where the printer supports it. Update printer firmware.'], 'Printers without TLS cannot print if plain IPP is blocked.')

_p('raw-print', 'Raw printing', 'warn', FILES, 'TCP 9100', 'Documents sent straight to the printer.', 'Printing through a Standard TCP/IP port.', 'Potentially unsafe: no sign-in or encryption; documents are readable on the network.',
   ['Put printers on their own network segment, or print through a print server.'], 'Direct printing stops if blocked.')

# ---------------------------------------------------------------- web and mail

_p('https', 'HTTPS (TLS)', 'ok', WEB, 'TCP 443', 'Encrypted web traffic.', 'Websites, apps, Windows updates, cloud sign-in.', 'Encrypted and server verified. Malware uses it too, so the destination still matters.',
   ['Keep it. Do not click through certificate warnings.'], 'Blocking it stops most of the internet.')

_p('quic', 'QUIC / HTTP/3', 'ok', WEB, 'UDP 443', 'The newer, faster encrypted web protocol over UDP.', 'Browsers talking to Google, Cloudflare, Microsoft and others.', 'Encrypted. Some company firewalls cannot inspect it.',
   ['Fine at home. In a company, block UDP 443 if traffic must be inspected.'], 'Browsers fall back to HTTPS over TCP; slightly slower.')

_p('tls-old', 'TLS 1.0 / 1.1', 'bad', WEB, 'inside TCP', 'Outdated versions of web encryption.', 'A server or program agreed on an old version.', 'Legacy and withdrawn: known weaknesses.',
   ['Update the server or program named here.', 'Internet Options > Advanced > untick "Use TLS 1.0" and "Use TLS 1.1".', 'Servers: disable them under SCHANNEL\\Protocols in the registry.'],
   'Old appliances, old line-of-business apps and old database drivers fail to connect.')

_p('http', 'HTTP (not encrypted)', 'warn', WEB, 'TCP 80', 'Plain web traffic.', 'Certificate revocation checks and some update downloads use it safely because the content is signed. Router and printer pages use it too.',
   'Potentially unsafe: anyone on the path can read and change it. Never sign in over it.', ['Use https:// addresses; turn on "Always use secure connections" in the browser.', 'Enable HTTPS on device web pages.'], 'Blocking port 80 breaks certificate checks, some updates and old device pages.')

_p('http-basic', 'HTTP password in clear text', 'bad', WEB, 'TCP 80 and others', 'A web sign-in (Basic authentication) sent without encryption.', 'A program or browser sent a user name and password this way.', 'Not safe: the password is readable by anyone on the path.',
   ['Switch the address to https://.', 'Change that password.'], 'Devices without HTTPS cannot be signed in to safely until updated.')

_p('http-alt', 'Web on another port', 'warn', WEB, 'TCP 8000, 8008, 8080, 8888, 3128', 'Web traffic or a proxy on a non-standard port.', 'Device admin pages, proxies, development servers.', 'Potentially unsafe: usually not encrypted.',
   ['Check what the server is. Prefer HTTPS.'], 'Proxy users lose web access if the proxy port is blocked.')

_p('https-alt', 'HTTPS on another port', 'ok', WEB, 'TCP 8443', 'Encrypted web traffic on a side port.', 'Device or application admin pages.', 'Encrypted.', ['Verify the certificate warning, if any, is expected.'], 'That admin page becomes unreachable.')

_p('smtp', 'SMTP (port 25)', 'warn', WEB, 'TCP 25', 'Mail transfer between mail servers.', 'A PC sending directly on port 25 is unusual: scanners, scripts, or spam malware.', 'Potentially unsafe: encryption is optional.',
   ['Mail apps should use port 587 or 465.', _block('SMTP', 'TCP', 25)], 'Old scripts and devices that mail directly stop sending.')

_p('submission', 'SMTP submission', 'ok', WEB, 'TCP 587 / 465', 'A mail program sending mail.', 'Your email app.', 'Encrypted on 465, and by STARTTLS on 587.', ['Set the mail app to require TLS.'], 'Sending mail stops if blocked.')

_p('pop3', 'POP3 (not encrypted)', 'bad', WEB, 'TCP 110', 'An old way to download mail.', 'A mail app configured without encryption.', 'Not safe unless the app upgrades with STARTTLS: passwords may be readable.',
   ['Change the account to POP3 SSL (995) or better IMAP SSL / Exchange.', _block('POP3', 'TCP', 110)], 'Mail accounts not updated stop receiving.')

_p('imap', 'IMAP (not encrypted)', 'bad', WEB, 'TCP 143', 'Reading mail kept on the server.', 'A mail app configured without encryption.', 'Not safe unless STARTTLS is used.',
   ['Change the account to IMAP SSL (993).', _block('IMAP', 'TCP', 143)], 'Mail accounts not updated stop receiving.')

_p('mail-tls', 'Encrypted mail (IMAPS / POP3S)', 'ok', WEB, 'TCP 993 / 995', 'Mail over TLS.', 'Your email app.', 'Encrypted.', ['Keep it.'], 'Mail stops if blocked.')

# ---------------------------------------------------------------- VPN and tunnels

_p('ike', 'IPsec key exchange (IKE)', 'ok', VPN, 'UDP 500 / 4500', 'Setting up an IPsec VPN, and carrying it through home routers (4500).', 'A VPN, Always On VPN or Wi-Fi calling.', 'Safe with IKEv2 and strong settings. IKEv1 with a shared password is weak.',
   ['Prefer IKEv2 with certificates.'], 'The VPN stops connecting.')
_p('esp', 'IPsec encrypted data (ESP)', 'ok', VPN, 'IP protocol 50', 'The encrypted content of an IPsec VPN.', 'A VPN or IPsec between servers.', 'Encrypted.', ['Keep.'], 'VPN traffic stops.')
_p('ah', 'IPsec authentication (AH)', 'warn', VPN, 'IP protocol 51', 'IPsec that proves who sent data but does not encrypt it.', 'Specialised IPsec setups.', 'Potentially unsafe: contents are readable.', ['Use ESP with encryption.'], 'Peers expecting AH stop talking.')
_p('pptp', 'PPTP VPN', 'bad', VPN, 'TCP 1723, IP protocol 47', 'Microsoft\'s 1990s VPN.', 'An old VPN connection.', 'Broken encryption: traffic and password can be recovered.',
   ['Remove the connection and use IKEv2, SSTP, WireGuard or OpenVPN.', _block('PPTP', 'TCP', 1723)], 'That VPN stops until the server is upgraded.')
_p('gre', 'GRE tunnel', 'warn', VPN, 'IP protocol 47', 'A wrapper that carries other traffic. It does not encrypt.', 'A VPN (often PPTP) or router tunnel.', 'Potentially unsafe on its own.', ['Use it only inside IPsec.'], 'Tunnels that depend on it stop.')
_p('l2tp', 'L2TP', 'warn', VPN, 'UDP 1701', 'A VPN tunnel that relies on IPsec for encryption.', 'A VPN connection.', 'Potentially unsafe: unencrypted if seen outside IPsec; often uses a shared password.', ['Prefer IKEv2.'], 'The VPN stops.')
_p('openvpn', 'OpenVPN', 'ok', VPN, 'UDP/TCP 1194', 'A widely used encrypted VPN.', 'A VPN client.', 'Encrypted.', ['Keep it updated.'], 'The VPN stops.')
_p('wireguard', 'WireGuard', 'ok', VPN, 'UDP 51820', 'A modern encrypted VPN.', 'A VPN client.', 'Strong encryption.', ['Keep it updated.'], 'The VPN stops.')
_p('teredo', 'Teredo tunnel', 'bad', VPN, 'UDP 3544', 'An old transition method carrying IPv6 inside IPv4 through home routers.', 'Windows or Xbox networking.', 'Legacy: can bypass firewalls and reach this PC from outside.',
   ['PS> netsh interface teredo set state disabled'], 'Some Xbox Live party chat and peer-to-peer game connections.')
_p('6in4', '6to4 / ISATAP tunnel', 'bad', VPN, 'IP protocol 41', 'Older methods of tunnelling IPv6 over IPv4.', 'Transition features left on.', 'Legacy: hides traffic from firewalls.',
   ['PS> netsh interface 6to4 set state disabled', 'PS> netsh interface isatap set state disabled'], 'IPv6 reached only through these tunnels is lost.')
_p('socks', 'SOCKS proxy', 'warn', VPN, 'TCP 1080', 'A general relay for connections.', 'A proxy setting, or software tunnelling traffic.', 'Potentially unsafe: no encryption of its own and used by malware to hide.',
   ['Check which program uses it.'], 'Apps configured for the proxy lose access.')
_p('tor', 'Tor', 'warn', VPN, 'TCP 9001 / 9030 / 9050', 'An anonymity network.', 'Tor Browser, or software hiding where it connects.', 'Potentially unsafe: legitimate for privacy, but common in malware and against most company rules.',
   ['If you did not install Tor, scan the PC for malware.', _block('Tor', 'TCP', '9001,9030,9050')], 'Tor Browser stops.')

# ---------------------------------------------------------------- management and data

_p('snmp-old', 'SNMP version 1 / 2c', 'bad', MGMT, 'UDP 161', 'Monitoring printers and network equipment with a "community string" as the password.', 'Printer software or a monitoring tool.', 'Not safe: the password is sent in clear text and is often "public".',
   ['Move devices to SNMPv3 with authentication and privacy.', 'Printer port: Configure Port > untick "SNMP Status Enabled".', 'PS> Get-Service SNMP -ErrorAction SilentlyContinue | Stop-Service -PassThru | Set-Service -StartupType Disabled'], 'Printer ink/status reporting and monitoring of old devices.')
_p('snmp3', 'SNMP version 3', 'ok', MGMT, 'UDP 161', 'SNMP with real users and encryption.', 'Monitoring.', 'Safe when authentication and privacy are both on.', ['Use AES privacy and SHA authentication.'], 'Monitoring stops if blocked.')
_p('snmp-trap', 'SNMP alerts (traps)', 'warn', MGMT, 'UDP 162', 'Devices sending alerts.', 'A monitoring station, or a device broadcasting alerts.', 'Potentially unsafe: versions 1 and 2c are readable and can be faked.', ['Use SNMPv3 informs.'], 'Alerts are no longer received.')
_p('syslog', 'Syslog', 'warn', MGMT, 'UDP/TCP 514', 'Sending log messages to a collector.', 'Logging agents and devices.', 'Potentially unsafe: unencrypted and easy to fake.', ['Use syslog over TLS (6514).'], 'Central logging stops.')
_p('syslog-tls', 'Syslog over TLS', 'ok', MGMT, 'TCP 6514', 'Encrypted log delivery.', 'Logging agents.', 'Encrypted.', ['Keep.'], 'Central logging stops.')
_p('radius', 'RADIUS', 'warn', MGMT, 'UDP 1812 / 1813', 'Central sign-in checking for Wi-Fi, VPN and switches.', 'Unusual on a user PC: normally between network gear and a server.', 'Potentially unsafe: only partly protected unless message authenticators or TLS are used.',
   ['Require Message-Authenticator, use RadSec or IPsec.'], 'Network sign-ins fail if blocked on the server path.')
_p('tacacs', 'TACACS+', 'warn', MGMT, 'TCP 49', 'Sign-in control for network equipment administrators.', 'Management software.', 'Potentially unsafe: weak obfuscation rather than strong encryption.', ['Limit to a management network.'], 'Device admin sign-ins.')
_p('mssql', 'SQL Server', 'warn', MGMT, 'TCP 1433, UDP 1434', 'Microsoft SQL Server database traffic and its browser service.', 'A business application.', 'Potentially unsafe unless encryption is forced.', ['Set "Force Encryption" on the server; use Windows authentication.', 'Never expose to the internet.'], 'Old drivers fail with forced encryption.')
_p('database', 'Database (MySQL / PostgreSQL / Oracle)', 'warn', MGMT, 'TCP 3306, 5432, 1521', 'Database connections.', 'An application or developer tool.', 'Potentially unsafe unless TLS is required.', ['Require TLS on the server.'], 'Clients without TLS cannot connect.')
_p('mqtt', 'MQTT (not encrypted)', 'warn', MGMT, 'TCP 1883', 'Messaging for smart-home and industrial devices.', 'Automation software or a device app.', 'Potentially unsafe: readable, often without a password.', ['Use port 8883 (TLS) with sign-in.'], 'Devices that cannot do TLS go offline.')
_p('mqtt-tls', 'MQTT over TLS', 'ok', MGMT, 'TCP 8883', 'Encrypted device messaging.', 'Automation software.', 'Encrypted.', ['Keep.'], 'Devices go offline if blocked.')
_p('irc', 'IRC', 'warn', MGMT, 'TCP 6660-6669, 6697', 'Old internet chat.', 'A chat program, or malware taking orders.', 'Potentially unsafe: a classic botnet control channel.', ['If you do not use IRC, scan for malware.', _block('IRC', 'TCP', '6660-6669,6697')], 'IRC chat stops.')
_p('simple-tcp', 'Echo / Daytime / Chargen', 'bad', MGMT, 'TCP/UDP 13, 17, 19', 'Ancient test services.', 'The "Simple TCP/IP Services" feature or an old tool.', 'Legacy: used for traffic amplification; no purpose today.', ['PS> Disable-WindowsOptionalFeature -Online -FeatureName SimpleTCP -NoRestart'], 'Nothing in normal use.')
_p('bad-port', 'Known hacking-tool port', 'bad', OTHER, 'TCP 1337, 4444, 12345, 31337', 'A port that attack tools and old trojans use by default.', 'Something connected on this port.', 'Treat as suspicious until you know the program.',
   ['Check the Program column. If unknown, disconnect the network and run a full Microsoft Defender scan and an Offline scan.', _block('suspicious ports', 'TCP', '1337,4444,12345,31337')], 'A legitimate program that happens to use the port.')

# ---------------------------------------------------------------- everything else

_p('tcp-other', 'Other TCP', 'unknown', OTHER, 'any', 'A reliable connection on a port that is not on My Active Directory Traffic\'s list, so its purpose cannot be told from outside.', 'See the Program column: that is the best clue.',
   'Not rated. Judge it by the program and the destination.', ['Look up the port number and the program. Block it in Windows Firewall if it is unwanted.'], 'Whatever the program does with that connection.')
_p('udp-other', 'Other UDP', 'unknown', OTHER, 'any', 'Connectionless messages on a port that is not on the list: games, video calls, VPNs and vendor tools.', 'See the Program column.', 'Not rated.',
   ['Look up the port and program before blocking.'], 'Calls, games or that program may fail.')
_p('ip-other', 'Other IP protocol', 'unknown', OTHER, 'various', 'An IP protocol that is not TCP, UDP or one of the listed ones.', 'Rare on a user PC.', 'Not rated; worth identifying.', ['Look up the protocol number shown in the details.'], 'Depends on the sender.')
_p('l2-other', 'Other network frame', 'unknown', OTHER, 'Ethernet', 'A low-level frame that is not IP, ARP or a listed protocol: often vendor-specific.', 'Heard on the local segment.', 'Not rated.', ['Identify the sender by its MAC address.'], 'Depends on the device.')

# ---------------------------------------------------------------- which port means what

TCP_PORTS = {7: 'wol', 13: 'simple-tcp', 17: 'simple-tcp', 19: 'simple-tcp', 20: 'ftp', 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 49: 'tacacs', 53: 'dns', 80: 'http', 88: 'kerberos',
             110: 'pop3', 111: 'nfs', 135: 'rpc', 139: 'netbios-ssn', 143: 'imap', 389: 'ldap', 443: 'https', 445: 'smb', 464: 'kpasswd', 465: 'submission', 512: 'rlogin',
             513: 'rlogin', 514: 'rlogin', 515: 'lpd', 587: 'submission', 631: 'ipp', 636: 'ldaps', 853: 'dot', 993: 'mail-tls', 995: 'mail-tls', 1080: 'socks', 1194: 'openvpn',
             1337: 'bad-port', 1433: 'mssql', 1521: 'database', 1723: 'pptp', 1883: 'mqtt', 2049: 'nfs', 3128: 'http-alt', 3268: 'gc', 3269: 'gcs', 3306: 'database', 3389: 'rdp',
             3702: 'wsd', 4444: 'bad-port', 5040: 'cdp-windows', 5355: 'llmnr', 5357: 'wsd-http', 5358: 'wsd-http', 5432: 'database', 5900: 'vnc', 5901: 'vnc', 5902: 'vnc', 5903: 'vnc',
             5985: 'winrm', 5986: 'winrms', 6514: 'syslog-tls', 7680: 'delivery', 8000: 'http-alt', 8008: 'http-alt', 8080: 'http-alt', 8443: 'https-alt', 8883: 'mqtt-tls',
             8888: 'http-alt', 9001: 'tor', 9030: 'tor', 9050: 'tor', 9100: 'raw-print', 9389: 'adws', 12345: 'bad-port', 17500: 'dropbox', 31337: 'bad-port',
             **{p: 'irc' for p in (6660, 6661, 6662, 6663, 6664, 6665, 6666, 6667, 6668, 6669, 6697)}}
UDP_PORTS = {7: 'wol', 9: 'wol', 13: 'simple-tcp', 17: 'simple-tcp', 19: 'simple-tcp', 53: 'dns', 67: 'dhcp', 68: 'dhcp', 69: 'tftp', 88: 'kerberos', 111: 'nfs', 123: 'ntp',
             137: 'netbios-ns', 138: 'netbios-dgm', 161: 'snmp-old', 162: 'snmp-trap', 389: 'cldap', 443: 'quic', 464: 'kpasswd', 500: 'ike', 514: 'syslog', 546: 'dhcpv6',
             547: 'dhcpv6', 853: 'dot', 1194: 'openvpn', 1434: 'mssql', 1701: 'l2tp', 1812: 'radius', 1813: 'radius', 1900: 'ssdp', 1985: 'hsrp', 2049: 'nfs', 3389: 'rdp',
             3544: 'teredo', 3702: 'wsd', 4500: 'ike', 5050: 'cdp-windows', 5353: 'mdns', 5355: 'llmnr', 17500: 'dropbox', 51820: 'wireguard', 57621: 'spotify'}
IP_PROTOCOLS = {1: 'icmp', 2: 'igmp', 41: '6in4', 47: 'gre', 50: 'esp', 51: 'ah', 58: 'icmpv6', 89: 'ospf', 112: 'vrrp'}

# protocols that mean "talking to a domain controller", used for the Domain controller page when the DC isn't known yet
DC_PROTOCOLS = {'kerberos', 'kerberos-weak', 'dcsync', 'kpasswd', 'ldap', 'ldap-simple', 'cldap', 'ldaps', 'gc', 'gcs', 'adws'}
NAME_PROTOCOLS = {'dns', 'dot', 'doh', 'llmnr', 'netbios-ns', 'mdns', 'wpad'}
