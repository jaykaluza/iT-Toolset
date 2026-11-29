#Requires -Version 5.1
<# Smoke tests for the pure functions. No network, no DHCP server needed.
   Run:  powershell -ExecutionPolicy Bypass -File .\tests\Test-MyDhcp.ps1
   Expected output: a line "PASS ..." for each test and "All N tests passed." at the end. #>
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\src\MyDhcp.Server.psm1') -Force
$script:n = 0; $script:fail = 0
function Assert-Equal($name, $actual, $expected) {
    $script:n++
    if ("$actual" -eq "$expected") { Write-Host "PASS $name" -ForegroundColor Green }
    else { $script:fail++; Write-Host "FAIL $name  expected [$expected] got [$actual]" -ForegroundColor Red }
}

# Server name validation
Assert-Equal 'name: normal'        (Test-MyDhcpName 'dhcp1.corp.example') 'True'
Assert-Equal 'name: semicolon'     (Test-MyDhcpName 'a;calc') 'False'
Assert-Equal 'name: space'         (Test-MyDhcpName 'a b') 'False'
Assert-Equal 'name: empty'         (Test-MyDhcpName '') 'False'

# Audit fixes
Assert-Equal 'name: trailing newline'  (Test-MyDhcpName "dhcp1.corp.example`n") 'False'
Assert-Equal 'scope: trailing newline' (Test-MyDhcpScopeId "192.168.1.0`n") 'False'
Assert-Equal 'token: right'            (Test-MyDhcpToken 'abc123' 'abc123') 'True'
Assert-Equal 'token: wrong'            (Test-MyDhcpToken 'abc124' 'abc123') 'False'
Assert-Equal 'token: upper case'       (Test-MyDhcpToken 'ABC123' 'abc123') 'False'
Assert-Equal 'token: shorter'          (Test-MyDhcpToken 'abc12' 'abc123') 'False'
Assert-Equal 'token: missing'          (Test-MyDhcpToken $null 'abc123') 'False'

# Who is a client
$makers = ConvertFrom-MyDhcpMakerList -Lines @("# comment", "00:00:0C`tCisco`tCisco Systems, Inc", "14:33:5C`tEspressif`tEspressif Inc.", "00:1B:C5:00:00:00/36`tSmall`tSmall Block Ltd", "bad line", "ZZ:ZZ:ZZ`tx`ty")
Assert-Equal 'maker: normal'       (Find-MyDhcpMaker -Mac '14335C0CDDE0' -Table $makers) 'Espressif Inc.'
Assert-Equal 'maker: with dashes'  (Find-MyDhcpMaker -Mac '00-00-0c-12-34-56' -Table $makers) 'Cisco Systems, Inc'
Assert-Equal 'maker: long prefix'  (Find-MyDhcpMaker -Mac '001BC5000ABC' -Table $makers) 'Small Block Ltd'
Assert-Equal 'maker: private'      (Find-MyDhcpMaker -Mac 'C2DB703FB74E' -Table $makers) 'private'
Assert-Equal 'maker: unknown'      (Find-MyDhcpMaker -Mac '001122334455' -Table $makers) ''
Assert-Equal 'maker: not a mac'    (Find-MyDhcpMaker -Mac 'hello' -Table $makers) ''
Assert-Equal 'maker: no list yet'  (Find-MyDhcpMaker -Mac '14335C0CDDE0' -Table $null) ''
Assert-Equal 'lan: home'           (Test-MyDhcpLanAddress '192.168.1.80') 'True'
Assert-Equal 'lan: 172 private'    (Test-MyDhcpLanAddress '172.20.0.4') 'True'
Assert-Equal 'lan: 172 public'     (Test-MyDhcpLanAddress '172.32.0.4') 'False'
Assert-Equal 'lan: internet'       (Test-MyDhcpLanAddress '8.8.8.8') 'False'
Assert-Equal 'lan: text'           (Test-MyDhcpLanAddress '192.168.1.1; calc') 'False'
Assert-Equal 'names: internet is never asked' (Get-MyDhcpClientNames '8.8.8.8,evil.example').asked '0'

# Scope validation
Assert-Equal 'scope: valid'        (Test-MyDhcpScopeId '192.168.1.0') 'True'
Assert-Equal 'scope: out of range' (Test-MyDhcpScopeId '192.168.1.256') 'False'
Assert-Equal 'scope: text'         (Test-MyDhcpScopeId '1.1.1.1; ls') 'False'

# Audit log line (renew, ID 11)
$line = '11,11/23/26,10:15:30,Renew,192.168.1.57,PC-001.corp.example,00155D010203,,123456,0,,,,,,,,,0'
$r = ConvertFrom-MyDhcpAuditLine $line
Assert-Equal 'audit: id'       $r.id 11
Assert-Equal 'audit: category' $r.category 'Renew'
Assert-Equal 'audit: ip'       $r.ip '192.168.1.57'
Assert-Equal 'audit: mac'      $r.mac '00155D010203'
Assert-Equal 'audit: host'     $r.host 'PC-001.corp.example'
Assert-Equal 'audit: header ignored' ($null -eq (ConvertFrom-MyDhcpAuditLine 'ID,Date,Time,Description,IP Address,Host Name,MAC Address')) 'True'
Assert-Equal 'audit: blank ignored'  ($null -eq (ConvertFrom-MyDhcpAuditLine '')) 'True'
$e = ConvertFrom-MyDhcpAuditLine '31,11/23/26,10:16:00,DNS Update Failed,192.168.1.63,PC-014,00155D011400,,0,0,,,,,,,,,9005'
Assert-Equal 'audit: dns failed level' $e.level 'Error'
Assert-Equal 'audit: dns error code'   ($e.details -match '9005') 'True'
Assert-Equal 'category: 14' (Get-MyDhcpAuditCategory 14) 'Capacity'

# Nmap output
$nmap = @'
| broadcast-dhcp-discover:
|   Response 1 of 2:
|     Interface: Ethernet
|     IP Offered: 192.168.1.57
|     DHCP Message Type: DHCPOFFER
|     Server Identifier: 192.168.1.10
|     IP Address Lease Time: 8d00h00m00s
|     Subnet Mask: 255.255.255.0
|     Router: 192.168.1.1
|     Domain Name Server: 192.168.1.10
|     Domain Name: corp.example
|   Response 2 of 2:
|     Interface: Ethernet
|     IP Offered: 192.168.1.200
|     DHCP Message Type: DHCPOFFER
|     Server Identifier: 192.168.1.250
|     IP Address Lease Time: 1d00h00m00s
|     Router: 192.168.1.250
|_    Domain Name Server: 8.8.8.8
'@
$o = @(ConvertFrom-MyDhcpNmap -Text $nmap -AuthorizedIps @('192.168.1.10', '192.168.1.11'))
Assert-Equal 'nmap: offer count'        $o.Count 2
Assert-Equal 'nmap: first server'       $o[0].serverId '192.168.1.10'
Assert-Equal 'nmap: first authorized'   $o[0].authorized 'True'
Assert-Equal 'nmap: second authorized'  $o[1].authorized 'False'
Assert-Equal 'nmap: second dns'         $o[1].dns '8.8.8.8'
$o2 = @(ConvertFrom-MyDhcpNmap -Text $nmap -AuthorizedIps $null)
Assert-Equal 'nmap: unknown when no AD list' ($null -eq $o2[0].authorized) 'True'
Assert-Equal 'nmap: empty text' @(ConvertFrom-MyDhcpNmap -Text '').Count 0

# Built-in scanner: packet building and reply parsing
$xid = [byte[]](1, 2, 3, 4); $mac = [byte[]](0, 0x15, 0x5D, 1, 2, 3)
$pkt = New-MyDhcpDiscoverPacket -Mac $mac -Xid $xid
Assert-Equal 'packet: length'       $pkt.Length 300
Assert-Equal 'packet: op'           $pkt[0] 1
Assert-Equal 'packet: xid'          ($pkt[4..7] -join ',') '1,2,3,4'
Assert-Equal 'packet: broadcast flag' $pkt[10] 128
Assert-Equal 'packet: chaddr'       ($pkt[28..33] -join ',') '0,21,93,1,2,3'
Assert-Equal 'packet: cookie'       ($pkt[236..239] -join ',') '99,130,83,99'
Assert-Equal 'packet: msg type'     ($pkt[240..242] -join ',') '53,1,1'
# Build a fake OFFER: yiaddr 192.168.1.57, server 192.168.1.10, lease 691200 s (8 days), mask, router, dns, domain
$r = New-Object byte[] 400
$r[0] = 2; [Array]::Copy($xid, 0, $r, 4, 4)
$r[16] = 192; $r[17] = 168; $r[18] = 1; $r[19] = 57
$r[236] = 99; $r[237] = 130; $r[238] = 83; $r[239] = 99
$o = 240
foreach ($b in 53, 1, 2, 54, 4, 192, 168, 1, 10, 51, 4, 0, 10, 0x8C, 0x00, 1, 4, 255, 255, 255, 0, 3, 4, 192, 168, 1, 1, 6, 8, 192, 168, 1, 10, 192, 168, 1, 11, 15, 12, 99, 111, 114, 112, 46, 101, 120, 97, 109, 112, 108, 101, 255) { $r[$o++] = $b }
$offer = ConvertFrom-MyDhcpReply -Data $r -Xid $xid -AuthorizedIps @('192.168.1.10')
Assert-Equal 'reply: offered ip' $offer.offeredIp '192.168.1.57'
Assert-Equal 'reply: server id'  $offer.serverId '192.168.1.10'
Assert-Equal 'reply: lease'      $offer.lease '8d00h00m00s'
Assert-Equal 'reply: mask'       $offer.mask '255.255.255.0'
Assert-Equal 'reply: router'     $offer.router '192.168.1.1'
Assert-Equal 'reply: dns'        $offer.dns '192.168.1.10, 192.168.1.11'
Assert-Equal 'reply: domain'     $offer.domain 'corp.example'
Assert-Equal 'reply: authorized' $offer.authorized 'True'
Assert-Equal 'reply: wrong xid ignored' ($null -eq (ConvertFrom-MyDhcpReply -Data $r -Xid ([byte[]](9, 9, 9, 9)))) 'True'
$r2 = $r.Clone(); $r2[242] = 5   # ACK, not OFFER
Assert-Equal 'reply: non-offer ignored' ($null -eq (ConvertFrom-MyDhcpReply -Data $r2 -Xid $xid)) 'True'

# Live capture decoder: a Request (type 3) from a client that names server 192.168.1.10 and asks for 192.168.1.57
$q = New-Object byte[] 320
$q[0] = 1; $q[1] = 1; $q[2] = 6; $q[4] = 0xAB; $q[5] = 0xCD; $q[6] = 0xEF; $q[7] = 0x01
$q[28] = 0; $q[29] = 0x15; $q[30] = 0x5D; $q[31] = 1; $q[32] = 2; $q[33] = 3
$q[236] = 99; $q[237] = 130; $q[238] = 83; $q[239] = 99
$o = 240
foreach ($b in 53, 1, 3, 50, 4, 192, 168, 1, 57, 54, 4, 192, 168, 1, 10, 12, 6, 80, 67, 45, 48, 48, 49, 255) { $q[$o++] = $b }
$pk = ConvertFrom-MyDhcpPacket -Data $q
Assert-Equal 'packet decode: type'      $pk.type 'Request'
Assert-Equal 'packet decode: from'      $pk.from 'client'
Assert-Equal 'packet decode: mac'       $pk.mac '00155D010203'
Assert-Equal 'packet decode: xid'       $pk.xid 'ABCDEF01'
Assert-Equal 'packet decode: requested' $pk.requestedIp '192.168.1.57'
Assert-Equal 'packet decode: server id' $pk.serverId '192.168.1.10'
Assert-Equal 'packet decode: hostname'  $pk.hostname 'PC-001'
Assert-Equal 'packet decode: offer type' (ConvertFrom-MyDhcpPacket -Data $r).type 'Offer'
Assert-Equal 'packet decode: not dhcp'  ($null -eq (ConvertFrom-MyDhcpPacket -Data (New-Object byte[] 300))) 'True'

if ($script:fail -eq 0) { Write-Host "All $script:n tests passed." -ForegroundColor Green; exit 0 }
else { Write-Host "$script:fail of $script:n tests failed." -ForegroundColor Red; exit 1 }
