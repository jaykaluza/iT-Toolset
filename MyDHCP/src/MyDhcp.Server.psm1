#Requires -Version 5.1
<#
  My DHCP - local web server module.
  Serves the browser app from src\web and a small JSON API on 127.0.0.1 only.
  Read-only against DHCP servers. The only change it can make is renewing or
  releasing the lease of a network adapter on THIS computer.
#>
Set-StrictMode -Version 2.0
$script:AppMode = $false    # true when started by MyDHCP.exe
$script:Cap = $null
Add-Type -AssemblyName System.Web

$script:Version = '1.4.10'

# ------------------------------------------------------------------ pure helper functions (unit tested)

function Test-MyDhcpName {
    # A DNS host name or IPv4 address. Nothing else is allowed into a command.
    param([string]$Name)
    return [bool]($Name -match '^[A-Za-z0-9]([A-Za-z0-9\-\.]{0,251}[A-Za-z0-9])?\z')
}

function Test-MyDhcpScopeId {
    param([string]$Scope)
    return [bool]($Scope -match '^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\z')
}

function Test-MyDhcpToken {
    # Case-sensitive, and takes the same time wherever the first difference is.
    param([string]$Given, [string]$Expected)
    if (-not $Expected -or $null -eq $Given -or $Given.Length -ne $Expected.Length) { return $false }
    $diff = 0
    for ($i = 0; $i -lt $Expected.Length; $i++) { $diff = $diff -bor ([int]$Given[$i] -bxor [int]$Expected[$i]) }
    return ($diff -eq 0)
}

function Read-MyDhcpBody {
    # Request bodies are tiny; anything over 4 KB is refused without being read in full.
    param($Request, [int]$Limit = 4096)
    if ($Request.ContentLength64 -gt $Limit) { throw 'Request body too large.' }
    $buffer = New-Object char[] ($Limit + 1)
    $reader = New-Object IO.StreamReader($Request.InputStream, [Text.Encoding]::UTF8)
    $count = $reader.ReadBlock($buffer, 0, $buffer.Length)
    if ($count -gt $Limit) { throw 'Request body too large.' }
    return (New-Object string($buffer, 0, $count))
}

function ConvertTo-MyDhcpIso {
    param($Date)
    if ($null -eq $Date) { return $null }
    try { return ([datetime]$Date).ToUniversalTime().ToString('o') } catch { return $null }
}

function Get-MyDhcpAuditCategory {
    param([int]$Id)
    switch ($Id) {
        { $_ -in 0, 1, 2 }            { return 'Service' }
        10                            { return 'Lease' }
        11                            { return 'Renew' }
        { $_ -in 12, 16, 17, 18 }     { return $(if ($Id -eq 12) { 'Release' } else { 'Cleanup' }) }
        13                            { return 'Conflict' }
        14                            { return 'Capacity' }
        15                            { return 'Denied' }
        { $_ -in 24, 25 }             { return 'Cleanup' }
        { $_ -in 30, 31, 32 }         { return 'DNS' }
        { $_ -ge 50 -and $_ -le 64 }  { return 'Authorization' }
        default                       { return 'Other' }
    }
}

function Get-MyDhcpAuditLevel {
    param([int]$Id)
    if ($Id -in 14, 31) { return 'Error' }
    if ($Id -in 13, 15, 2) { return 'Warning' }
    return 'Information'
}

function ConvertFrom-MyDhcpAuditLine {
    <# Parses one DhcpSrvLog line.
       Columns: ID,Date,Time,Description,IP Address,Host Name,MAC Address,User Name,TransactionID,QResult,Probationtime,CorrelationID,Dhcid,... DnsRegError
       Returns $null for header, comment and blank lines. #>
    param([string]$Line)
    if ([string]::IsNullOrWhiteSpace($Line)) { return $null }
    $f = $Line.Split(',')
    if ($f.Count -lt 7) { return $null }
    $id = 0
    if (-not [int]::TryParse($f[0].Trim(), [ref]$id)) { return $null }
    $when = [datetime]::MinValue
    $ok = [datetime]::TryParseExact(($f[1].Trim() + ' ' + $f[2].Trim()), 'MM/dd/yy HH:mm:ss',
        [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$when)
    if (-not $ok) { return $null }
    $dnsErr = ''
    if ($f.Count -ge 19) { $dnsErr = $f[18].Trim() }
    $desc = $f[3].Trim()
    $details = "$desc"
    if ($dnsErr -and $dnsErr -ne '0') { $details += " (DnsRegError $dnsErr)" }
    [pscustomobject][ordered]@{
        time     = ConvertTo-MyDhcpIso $when
        source   = 'Audit log'
        id       = $id
        level    = Get-MyDhcpAuditLevel $id
        category = Get-MyDhcpAuditCategory $id
        title    = $desc
        details  = $details
        ip       = $f[4].Trim()
        mac      = $f[6].Trim()
        host     = $f[5].Trim()
    }
}

function ConvertFrom-MyDhcpNmap {
    <# Parses the text output of: nmap --script broadcast-dhcp-discover
       Returns one object per "Response N of M" block. #>
    param([string]$Text, [string[]]$AuthorizedIps = $null)
    $offers = @()
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }
    $blocks = [regex]::Split($Text, 'Response\s+\d+\s+of\s+\d+\s*:')
    for ($i = 1; $i -lt $blocks.Count; $i++) {
        $b = $blocks[$i]
        $get = {
            param($key)
            $m = [regex]::Match($b, '(?m)^[\|\s_]*' + [regex]::Escape($key) + '\s*:\s*(.+?)\s*$')
            if ($m.Success) { $m.Groups[1].Value } else { '' }
        }
        $sid = & $get 'Server Identifier'
        $authorized = $null
        if ($null -ne $AuthorizedIps) { $authorized = ($AuthorizedIps -contains $sid) }
        $offers += [pscustomobject][ordered]@{
            serverId   = $sid
            offeredIp  = & $get 'IP Offered'
            lease      = & $get 'IP Address Lease Time'
            mask       = & $get 'Subnet Mask'
            router     = & $get 'Router'
            dns        = & $get 'Domain Name Server'
            domain     = & $get 'Domain Name'
            authorized = $authorized
        }
    }
    return $offers
}

# ------------------------------------------------------------------ configuration and environment

function Get-MyDhcpConfig {
    param([string]$Path)
    $cfg = [ordered]@{ port = 8787; defaultServer = ''; servers = @(); npsServer = ''; nmapPath = 'C:\Program Files (x86)\Nmap\nmap.exe'
        auditLogPath = 'C:\Windows\System32\dhcp'; maxActivityRows = 2000; logoFile = 'logo.svg'; autoCapture = $true }
    if ($Path -and (Test-Path -LiteralPath $Path)) {
        $j = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        foreach ($p in $j.PSObject.Properties) { $cfg[$p.Name] = $p.Value }
    }
    $cfg.servers = @($cfg.servers | Where-Object { $_ })
    return [pscustomobject]$cfg
}

function Test-MyDhcpAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-MyDhcpModule {
    if (-not (Get-Module -ListAvailable -Name DhcpServer)) {
        throw 'The DHCP management tools (RSAT) are not installed on this PC, so scopes, leases, failover and statistics cannot be read. Open PowerShell as Administrator and run: Add-WindowsCapability -Online -Name Rsat.DHCP.Tools~~~~0.0.1.0   then stop and restart My DHCP. (On Windows Server: Install-WindowsFeature RSAT-DHCP.)'
    }
}

function Assert-MyDhcpServer {
    # Only servers listed in the configuration file can be queried.
    param([string]$Name, $Config)
    if (-not (Test-MyDhcpName $Name)) { throw "Invalid server name." }
    if ($Config.servers -notcontains $Name) { throw "Server '$Name' is not listed in the configuration file." }
}

function Test-MyDhcpLocalServer {
    param([string]$Name)
    $short = $Name.Split('.')[0]
    return ($Name -eq 'localhost' -or $short -ieq $env:COMPUTERNAME)
}

# ------------------------------------------------------------------ data functions

function Get-MyDhcpClientInfo {
    $out = @()
    $cfgs = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE')
    foreach ($c in $cfgs) {
        $na = $null
        try { $na = Get-NetAdapter -InterfaceIndex $c.InterfaceIndex -ErrorAction Stop } catch { }
        $out += [pscustomobject][ordered]@{
            alias        = $(if ($na) { $na.Name } else { $c.Description })
            description  = $c.Description
            mac          = $c.MACAddress
            dhcpEnabled  = [bool]$c.DHCPEnabled
            ip           = @($c.IPAddress | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
            mask         = @($c.IPSubnet | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
            gateway      = @($c.DefaultIPGateway)
            dns          = @($c.DNSServerSearchOrder)
            dhcpServer   = [string]$c.DHCPServer
            status       = $(if ($na) { [string]$na.Status } else { '' })
            leaseObtained = ConvertTo-MyDhcpIso $c.DHCPLeaseObtained
            leaseExpires  = ConvertTo-MyDhcpIso $c.DHCPLeaseExpires
        }
    }
    return [pscustomobject]@{ adapters = $out }
}

function Get-MyDhcpServers {
    param($Config)
    $module = [bool](Get-Module -ListAvailable -Name DhcpServer)
    $list = @()
    if ($module) {
        try {
            foreach ($s in @(Get-DhcpServerInDC -ErrorAction Stop)) {
                $list += [pscustomobject]@{ name = [string]$s.DnsName; ip = [string]$s.IPAddress }
            }
        } catch { }
    }
    if ($list.Count -eq 0) {
        foreach ($n in $Config.servers) {
            $ip = ''
            try { $ip = [string](@([Net.Dns]::GetHostAddresses($n) | Where-Object { $_.AddressFamily -eq 'InterNetwork' })[0]) } catch { }
            $list += [pscustomobject]@{ name = $n; ip = $ip }
        }
    }
    $result = @()
    foreach ($s in $list) {
        $up = $false
        try { $up = [bool](Test-Connection -ComputerName $s.name -Count 1 -Quiet -ErrorAction Stop) } catch { }
        $result += [pscustomobject][ordered]@{ name = $s.name; ip = $s.ip; reachable = $up }
    }
    return [pscustomobject]@{ moduleAvailable = $module; servers = $result }
}

function Get-MyDhcpAuthorizedIps {
    $ips = @()
    try { foreach ($s in @(Get-DhcpServerInDC -ErrorAction Stop)) { $ips += [string]$s.IPAddress } } catch { return $null }
    return $ips
}

# ------------------------------------------------------------------ offer discovery (built-in scanner and Nmap)

function New-MyDhcpDiscoverPacket {
    # Builds a standard DHCPDISCOVER (RFC 2131) with the broadcast flag set, so servers broadcast their offers back.
    param([byte[]]$Mac, [byte[]]$Xid)
    $p = New-Object byte[] 300
    $p[0] = 1; $p[1] = 1; $p[2] = 6; $p[3] = 0          # op=BOOTREQUEST, htype=Ethernet, hlen=6, hops=0
    [Array]::Copy($Xid, 0, $p, 4, 4)                    # transaction id
    $p[10] = 0x80; $p[11] = 0x00                        # flags: broadcast
    [Array]::Copy($Mac, 0, $p, 28, 6)                   # client hardware address
    $p[236] = 99; $p[237] = 130; $p[238] = 83; $p[239] = 99   # magic cookie
    $o = 240
    $p[$o++] = 53; $p[$o++] = 1; $p[$o++] = 1           # option 53 message type = Discover
    $p[$o++] = 55; $p[$o++] = 6                         # option 55 parameter request list
    foreach ($c in 1, 3, 6, 15, 51, 54) { $p[$o++] = $c }
    $p[$o++] = 255                                      # end
    return , $p
}

function Format-MyDhcpIp {
    param([byte[]]$Bytes, [int]$Offset = 0)
    return ('{0}.{1}.{2}.{3}' -f $Bytes[$Offset], $Bytes[$Offset + 1], $Bytes[$Offset + 2], $Bytes[$Offset + 3])
}

function ConvertFrom-MyDhcpReply {
    <# Parses a DHCP packet. Returns an offer object only for a DHCPOFFER with a matching transaction id, else $null. #>
    param([byte[]]$Data, [byte[]]$Xid, [string[]]$AuthorizedIps = $null)
    if ($null -eq $Data -or $Data.Length -lt 241) { return $null }
    if ($Data[0] -ne 2) { return $null }
    for ($k = 0; $k -lt 4; $k++) { if ($Data[4 + $k] -ne $Xid[$k]) { return $null } }
    if ($Data[236] -ne 99 -or $Data[237] -ne 130 -or $Data[238] -ne 83 -or $Data[239] -ne 99) { return $null }
    $opt = @{}
    $i = 240
    while ($i -lt $Data.Length) {
        $code = [int]$Data[$i]
        if ($code -eq 255) { break }
        if ($code -eq 0) { $i++; continue }
        if ($i + 1 -ge $Data.Length) { break }
        $len = [int]$Data[$i + 1]
        if ($i + 2 + $len -gt $Data.Length) { break }
        if ($len -gt 0) { $opt[$code] = [byte[]]$Data[($i + 2)..($i + 1 + $len)] } else { $opt[$code] = [byte[]]@() }
        $i += 2 + $len
    }
    if (-not $opt.ContainsKey(53) -or $opt[53].Length -lt 1 -or $opt[53][0] -ne 2) { return $null }
    $serverId = ''
    if ($opt.ContainsKey(54) -and $opt[54].Length -ge 4) { $serverId = Format-MyDhcpIp $opt[54] 0 }
    $mask = ''; if ($opt.ContainsKey(1) -and $opt[1].Length -ge 4) { $mask = Format-MyDhcpIp $opt[1] 0 }
    $router = ''; if ($opt.ContainsKey(3) -and $opt[3].Length -ge 4) { $router = Format-MyDhcpIp $opt[3] 0 }
    $dns = @()
    if ($opt.ContainsKey(6)) { for ($d = 0; $d + 3 -lt $opt[6].Length; $d += 4) { $dns += (Format-MyDhcpIp $opt[6] $d) } }
    $domain = ''; if ($opt.ContainsKey(15)) { $domain = ([Text.Encoding]::ASCII.GetString($opt[15])).Trim([char]0) }
    $lease = ''
    if ($opt.ContainsKey(51) -and $opt[51].Length -ge 4) {
        $b = $opt[51]; $secs = ([uint64]$b[0] * 16777216) + ([uint64]$b[1] * 65536) + ([uint64]$b[2] * 256) + [uint64]$b[3]
        if ($secs -ge 4294967295) { $lease = 'infinite' }
        else { $lease = '{0}d{1:00}h{2:00}m{3:00}s' -f [math]::Floor($secs / 86400), [math]::Floor(($secs % 86400) / 3600), [math]::Floor(($secs % 3600) / 60), ($secs % 60) }
    }
    $authorized = $null
    if ($null -ne $AuthorizedIps) { $authorized = ($AuthorizedIps -contains $serverId) }
    return [pscustomobject][ordered]@{
        serverId = $serverId; offeredIp = (Format-MyDhcpIp $Data 16); lease = $lease; mask = $mask
        router = $router; dns = ($dns -join ', '); domain = $domain; authorized = $authorized
    }
}

function Get-MyDhcpScanAdapters {
    # Adapters that are up and have an IPv4 address. Returns name, ip (string) and mac (bytes).
    $out = @()
    foreach ($na in @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $_.MacAddress })) {
        $ip = @(Get-NetIPAddress -InterfaceIndex $na.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1)
        if ($ip.Count -eq 0) { continue }
        $mac = [byte[]]@($na.MacAddress.Split('-') | ForEach-Object { [Convert]::ToByte($_, 16) })
        if ($mac.Length -ne 6) { continue }
        $out += [pscustomobject]@{ name = [string]$na.Name; ip = [string]$ip[0].IPAddress; mac = $mac }
    }
    return $out
}

function Invoke-MyDhcpNativeDiscover {
    param([string]$Adapter, [int]$Seconds = 4, [string[]]$AuthorizedIps = $null)
    $adapters = @(Get-MyDhcpScanAdapters)
    if ($Adapter) { $adapters = @($adapters | Where-Object { $_.name -eq $Adapter }) }
    if ($adapters.Count -eq 0) {
        return [pscustomobject]@{ available = $false; method = 'builtin'; message = 'No network adapter that is up and has an IPv4 address was found.'; offers = @() }
    }
    $xid = New-Object byte[] 4
    $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider; $rng.GetBytes($xid); $rng.Dispose()
    $level = [Net.Sockets.SocketOptionLevel]::Socket
    $reuse = [Net.Sockets.SocketOptionName]::ReuseAddress
    $recv = $null
    $offers = @(); $seen = @{}; $notes = New-Object System.Collections.ArrayList
    try {
        try {
            $recv = New-Object Net.Sockets.Socket([Net.Sockets.AddressFamily]::InterNetwork, [Net.Sockets.SocketType]::Dgram, [Net.Sockets.ProtocolType]::Udp)
            $recv.SetSocketOption($level, $reuse, $true)
            $recv.Bind((New-Object Net.IPEndPoint([Net.IPAddress]::Any, 68)))
        } catch {
            return [pscustomobject]@{ available = $false; method = 'builtin'; offers = @()
                message = 'The built-in scanner could not listen on UDP port 68, usually because the Windows DHCP Client service or another program holds it exclusively. Switch to the Nmap scanner (it reads packets at a lower level), or run this from a PC where the port is free. Details: ' + $_.Exception.Message }
        }
        $target = New-Object Net.IPEndPoint([Net.IPAddress]::Broadcast, 67)
        $send = {
            foreach ($a in $adapters) {
                $pkt = New-MyDhcpDiscoverPacket -Mac $a.mac -Xid $xid
                $s = $null
                try {
                    $s = New-Object Net.Sockets.Socket([Net.Sockets.AddressFamily]::InterNetwork, [Net.Sockets.SocketType]::Dgram, [Net.Sockets.ProtocolType]::Udp)
                    $s.SetSocketOption($level, $reuse, $true)
                    $s.EnableBroadcast = $true
                    $s.Bind((New-Object Net.IPEndPoint([Net.IPAddress]::Parse($a.ip), 68)))
                    [void]$s.SendTo($pkt, 0, $pkt.Length, [Net.Sockets.SocketFlags]::None, $target)
                } catch { [void]$notes.Add("Adapter $($a.name): $($_.Exception.Message)") }
                finally { if ($s) { $s.Close() } }
            }
        }
        & $send
        $start = Get-Date; $resent = $false
        while (((Get-Date) - $start).TotalSeconds -lt $Seconds) {
            if (-not $resent -and ((Get-Date) - $start).TotalSeconds -gt ($Seconds / 2)) { & $send; $resent = $true }
            if ($recv.Poll(200000, [Net.Sockets.SelectMode]::SelectRead)) {
                $buf = New-Object byte[] 1500
                $n = $recv.Receive($buf)
                if ($n -gt 0) {
                    $data = [byte[]]$buf[0..($n - 1)]
                    $o = ConvertFrom-MyDhcpReply -Data $data -Xid $xid -AuthorizedIps $AuthorizedIps
                    if ($o) { $key = $o.serverId + '|' + $o.offeredIp; if (-not $seen.ContainsKey($key)) { $seen[$key] = $true; $offers += $o } }
                }
            }
        }
    } finally { if ($recv) { $recv.Close() } }
    $msg = ''
    if ($offers.Count -eq 0) { $msg = 'No offers were received. Either no DHCP server is on this network segment, the replies were blocked by a firewall, or a server only answers known MAC addresses. A broadcast only reaches the VLAN this PC is on.' }
    if ($notes.Count -gt 0) { $msg = ($msg + ' ' + ($notes -join ' ')).Trim() }
    return [pscustomobject]@{ available = $true; method = 'builtin'; message = $msg; offers = $offers }
}

function Get-MyDhcpNmapPath {
    param($Config)
    foreach ($p in @($Config.nmapPath, 'C:\Program Files (x86)\Nmap\nmap.exe', 'C:\Program Files\Nmap\nmap.exe')) {
        if ($p -and [IO.Path]::IsPathRooted($p) -and (Test-Path -LiteralPath $p -PathType Leaf)) { return $p }
    }
    $cmd = Get-Command 'nmap.exe' -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

function Invoke-MyDhcpNmapDiscover {
    param($Config, [string[]]$AuthorizedIps = $null)
    $nmap = Get-MyDhcpNmapPath $Config
    if (-not $nmap) {
        return [pscustomobject]@{ available = $false; method = 'nmap'; offers = @()
            message = 'Nmap is not installed. Use the Install Nmap button, install it from nmap.org (with Npcap), or switch to the Built-in scanner.' }
    }
    $text = & $nmap --script broadcast-dhcp-discover -n 2>&1 | Out-String
    $offers = @(ConvertFrom-MyDhcpNmap -Text $text -AuthorizedIps $AuthorizedIps)
    $msg = ''
    if ($offers.Count -eq 0) {
        if ($text -match 'requires root|administrator|WinPcap|Npcap') { $msg = 'Nmap could not send the packet. Run the launcher as Administrator and make sure Npcap is installed.' }
        else { $msg = 'No offers were received. A broadcast only reaches the VLAN this PC is on.' }
    }
    return [pscustomobject]@{ available = $true; method = 'nmap'; message = $msg; offers = $offers }
}

function Invoke-MyDhcpDiscover {
    param($Config, [string]$Method = 'builtin', [string]$Adapter = '')
    if ($Method -notin 'builtin', 'nmap', 'auto') { throw 'Unknown scan method.' }
    $auth = Get-MyDhcpAuthorizedIps
    if ($Method -eq 'nmap') { return Invoke-MyDhcpNmapDiscover -Config $Config -AuthorizedIps $auth }
    $r = Invoke-MyDhcpNativeDiscover -Adapter $Adapter -AuthorizedIps $auth
    if ($Method -eq 'auto' -and (@($r.offers).Count -eq 0 -or -not $r.available) -and (Get-MyDhcpNmapPath $Config)) {
        $n = Invoke-MyDhcpNmapDiscover -Config $Config -AuthorizedIps $auth
        $n.message = ('Built-in scanner found nothing, so Nmap was used. ' + $n.message).Trim()
        return $n
    }
    return $r
}

function Get-MyDhcpScannerInfo {
    param($Config)
    $nmap = Get-MyDhcpNmapPath $Config
    return [pscustomobject]@{
        nmapInstalled = [bool]$nmap; nmapPath = [string]$nmap
        wingetAvailable = (-not $script:AppMode) -and [bool](Get-Command winget.exe -ErrorAction SilentlyContinue)
        isAdmin = (Test-MyDhcpAdmin)
        adapters = @(Get-MyDhcpScanAdapters | ForEach-Object { [pscustomobject]@{ name = $_.name; ip = $_.ip } })
    }
}

function Invoke-MyDhcpInstallNmap {
    # Fixed command, no user input. Downloads Nmap from the internet through winget, so the app asks the user first.
    param($Config)
    # winget is found through the user's own folders, so the packaged app (always Administrator) never runs it
    if ($script:AppMode) { throw 'Download Nmap from https://nmap.org/download.html, install it (accept Npcap), then press Refresh.' }
    if (-not (Test-MyDhcpAdmin)) { throw 'Installing needs Administrator rights. Restart the launcher from an elevated PowerShell.' }
    if (-not (Get-Command winget.exe -ErrorAction SilentlyContinue)) {
        throw 'winget is not available on this PC (it is missing on many servers). Download the installer from https://nmap.org/download.html, install it (accept Npcap), then press Refresh.'
    }
    $text = & winget.exe install --id Insecure.Nmap --exact --accept-source-agreements --accept-package-agreements 2>&1 | Out-String
    $info = Get-MyDhcpScannerInfo $Config
    return [pscustomobject]@{ ok = $info.nmapInstalled; output = $text.Trim(); scanner = $info }
}

function Get-MyDhcpScopes {
    param([string]$Server)
    $out = @()
    foreach ($s in @(Get-DhcpServerv4Scope -ComputerName $Server -ErrorAction Stop)) {
        $st = $null
        try { $st = Get-DhcpServerv4ScopeStatistics -ComputerName $Server -ScopeId $s.ScopeId -ErrorAction Stop } catch { }
        $out += [pscustomobject][ordered]@{
            scopeId = [string]$s.ScopeId; name = [string]$s.Name; state = [string]$s.State
            start = [string]$s.StartRange; end = [string]$s.EndRange; mask = [string]$s.SubnetMask
            leaseHours = [math]::Round($s.LeaseDuration.TotalHours, 2)
            inUse = $(if ($st) { [int]$st.InUse } else { 0 }); free = $(if ($st) { [int]$st.Free } else { 0 })
            pct = $(if ($st) { [math]::Round([double]$st.PercentageInUse, 1) } else { 0 })
        }
    }
    return [pscustomobject]@{ scopes = $out }
}

function Get-MyDhcpLeases {
    param([string]$Server, [string]$Scope)
    $ids = @()
    if ($Scope) { $ids = @($Scope) } else { $ids = @(Get-DhcpServerv4Scope -ComputerName $Server -ErrorAction Stop | ForEach-Object { [string]$_.ScopeId }) }
    $out = @()
    foreach ($id in $ids) {
        foreach ($l in @(Get-DhcpServerv4Lease -ComputerName $Server -ScopeId $id -ErrorAction SilentlyContinue)) {
            $out += [pscustomobject][ordered]@{
                ip = [string]$l.IPAddress; scopeId = [string]$l.ScopeId
                mac = ([string]$l.ClientId -replace '-', '').ToLower()
                hostname = [string]$l.HostName; state = [string]$l.AddressState
                expires = ConvertTo-MyDhcpIso $l.LeaseExpiryTime
                type = $(if ([string]$l.AddressState -match 'Reservation') { 'Reservation' } else { 'DHCP' })
            }
        }
    }
    return [pscustomobject]@{ leases = $out }
}

function Get-MyDhcpFailover {
    param([string]$Server)
    $out = @()
    foreach ($f in @(Get-DhcpServerv4Failover -ComputerName $Server -ErrorAction SilentlyContinue)) {
        $out += [pscustomobject][ordered]@{
            name = [string]$f.Name; primary = [string]$f.PrimaryServerName; secondary = [string]$f.SecondaryServerName
            mode = [string]$f.Mode; lbPercent = $f.LoadBalancePercent; state = [string]$f.State
            mclt = [string]$f.MaxClientLeadTime; auth = [bool]($f.PSObject.Properties['EnableAuth'] -and $f.EnableAuth); scopes = @($f.ScopeId | ForEach-Object { [string]$_ })
        }
    }
    return [pscustomobject]@{ relationships = $out }
}

function Get-MyDhcpStats {
    param([string]$Server)
    $s = Get-DhcpServerv4Statistics -ComputerName $Server -ErrorAction Stop
    $out = @()
    foreach ($n in 'ServerStartTime', 'TotalScopes', 'TotalAddresses', 'AddressesInUse', 'AddressesAvailable', 'PercentageInUse', 'Discovers', 'Offers', 'Requests', 'Acks', 'Naks', 'Declines', 'Releases') {
        $v = $null
        if ($s.PSObject.Properties[$n]) { $v = $s.$n }
        if ($v -is [datetime]) { $v = ConvertTo-MyDhcpIso $v }
        $out += [pscustomobject]@{ name = $n; value = $v }
    }
    return [pscustomobject]@{ stats = $out }
}

function Get-MyDhcpCounters {
    param([string]$Server)
    $names = 'Packets Received/sec', 'Discovers/sec', 'Offers/sec', 'Requests/sec', 'Acks/sec', 'Nacks/sec', 'Declines/sec', 'Informs/sec', 'Releases/sec', 'Active Queue Length', 'Milliseconds per packet (Avg)'
    $paths = $names | ForEach-Object { '\DHCP Server\' + $_ }
    $args2 = @{ Counter = $paths; ErrorAction = 'Stop' }
    if (-not (Test-MyDhcpLocalServer $Server)) { $args2.ComputerName = $Server }
    $c = Get-Counter @args2
    $out = @()
    foreach ($s in $c.CounterSamples) {
        $out += [pscustomobject]@{ name = ($s.Path -replace '^.*\\dhcp server\\', ''); value = [math]::Round($s.CookedValue, 2) }
    }
    return [pscustomobject]@{ counters = $out }
}

# ------------------------------------------------------------------ activity (all DHCP related logs)

function ConvertTo-MyDhcpWinEvent {
    param($Event, [string]$Source)
    $level = switch ([int]$Event.Level) { 1 { 'Critical' } 2 { 'Error' } 3 { 'Warning' } default { 'Information' } }
    $msg = ''
    try { $msg = [string]$Event.Message } catch { }
    $first = ($msg -split "`r?`n")[0]
    $cat = 'Other'
    if ($Source -eq 'DHCP Client') { $cat = 'Client' }
    elseif ($Source -eq 'NPS') { $cat = 'Network access' }
    elseif ($Event.Id -in 1041, 1044, 1046) { $cat = 'Authorization' }
    elseif ($msg -match 'failover|partner') { $cat = 'Failover' }
    elseif ($msg -match 'DNS') { $cat = 'DNS' }
    elseif ($msg -match 'percent full|no free|exhaust') { $cat = 'Capacity' }
    elseif ($Source -eq 'DHCP Server') { $cat = 'Service' }
    $ip = ''; $mac = ''; $m = [regex]::Match($msg, '\b(\d{1,3}(?:\.\d{1,3}){3})\b'); if ($m.Success) { $ip = $m.Groups[1].Value }
    [pscustomobject][ordered]@{
        time = ConvertTo-MyDhcpIso $Event.TimeCreated; source = $Source; id = [int]$Event.Id; level = $level; category = $cat
        title = $first; details = $msg; ip = $ip; mac = $mac; host = ''
    }
}

function Get-MyDhcpNpsEvents {
    param([string]$Server, [datetime]$Since)
    $args2 = @{ FilterHashtable = @{ LogName = 'Security'; Id = 6272, 6273; StartTime = $Since }; ErrorAction = 'Stop' }
    if (-not (Test-MyDhcpLocalServer $Server)) { $args2.ComputerName = $Server }
    $out = @()
    foreach ($e in @(Get-WinEvent @args2)) {
        $xml = [xml]$e.ToXml(); $d = @{}
        foreach ($n in $xml.Event.EventData.Data) { if ($n.Name) { $d[$n.Name] = [string]$n.'#text' } }
        $mac = ([string]$d['CallingStationID'] -replace '[^0-9A-Fa-f]', '')
        $user = [string]$d['SubjectUserName']
        $nas = [string]$d['NASIPv4Address']; $port = [string]$d['NASPortType']
        $verb = $(if ($e.Id -eq 6272) { 'Access granted' } else { 'Access denied' })
        $reason = [string]$d['ReasonCode']; $rtext = [string]$d['Reason']
        $det = "$verb`nUser/Device: $user`nMAC: $mac`nSwitch: $nas ($port)`nPolicy: $($d['NetworkPolicyName'])`nReason code: $reason $rtext"
        $out += [pscustomobject][ordered]@{
            time = ConvertTo-MyDhcpIso $e.TimeCreated; source = 'NPS'; id = [int]$e.Id; level = $(if ($e.Id -eq 6273) { 'Warning' } else { 'Information' })
            category = 'Network access'; title = "$verb`: $(if ($mac) { $mac } else { $user }) on $nas"; details = $det; ip = ''; mac = $mac.ToUpper(); host = ''
        }
    }
    return $out
}

function Get-MyDhcpActivity {
    param([string]$Server, [int]$Hours, [string[]]$Sources, $Config)
    $since = (Get-Date).AddHours(-$Hours)
    $items = New-Object System.Collections.ArrayList
    $errors = New-Object System.Collections.ArrayList
    $local = Test-MyDhcpLocalServer $Server

    if ($Sources -contains 'audit') {
        try {
            $days = [math]::Min(7, [math]::Ceiling($Hours / 24.0) + 1)
            for ($i = 0; $i -lt $days; $i++) {
                $day = (Get-Date).AddDays(-$i).ToString('ddd', [Globalization.CultureInfo]::InvariantCulture)
                $dir = $Config.auditLogPath
                if (-not $local) { $dir = '\\' + $Server + '\' + ($dir -replace '^([A-Za-z]):', '$1$') }
                $file = Join-Path $dir ("DhcpSrvLog-$day.log")
                if (-not (Test-Path -LiteralPath $file)) { continue }
                # The file is shared with the DHCP service. Open it for reading with sharing allowed.
                $fs = New-Object IO.FileStream($file, 'Open', 'Read', 'ReadWrite')
                $sr = New-Object IO.StreamReader($fs)
                try {
                    while ($null -ne ($line = $sr.ReadLine())) {
                        $r = ConvertFrom-MyDhcpAuditLine $line
                        if ($r -and ([datetime]$r.time) -ge $since) { [void]$items.Add($r) }   # both local time
                    }
                } finally { $sr.Dispose(); $fs.Dispose() }
            }
        } catch { [void]$errors.Add("Audit log: $($_.Exception.Message)") }
    }
    if ($Sources -contains 'server') {
        try {
            $a = @{ FilterHashtable = @{ LogName = 'Microsoft-Windows-DHCP-Server/Admin', 'Microsoft-Windows-DHCP-Server/Operational'; StartTime = $since }; ErrorAction = 'Stop' }
            if (-not $local) { $a.ComputerName = $Server }
            foreach ($e in @(Get-WinEvent @a)) { [void]$items.Add((ConvertTo-MyDhcpWinEvent $e 'DHCP Server')) }
        } catch { if ($_.Exception.Message -notmatch 'No events were found') { [void]$errors.Add("DHCP Server events: $($_.Exception.Message)") } }
    }
    if ($Sources -contains 'client') {
        try {
            $a = @{ FilterHashtable = @{ LogName = 'Microsoft-Windows-Dhcp-Client/Admin', 'Microsoft-Windows-Dhcp-Client/Operational'; StartTime = $since }; ErrorAction = 'Stop' }
            foreach ($e in @(Get-WinEvent @a)) { [void]$items.Add((ConvertTo-MyDhcpWinEvent $e 'DHCP Client')) }
        } catch { if ($_.Exception.Message -notmatch 'No events were found') { [void]$errors.Add("DHCP Client events: $($_.Exception.Message)") } }
    }
    if ($Sources -contains 'system') {
        try {
            $a = @{ FilterHashtable = @{ LogName = 'System'; Id = 1041, 1044, 1046; StartTime = $since }; ErrorAction = 'Stop' }
            if (-not $local) { $a.ComputerName = $Server }
            foreach ($e in @(Get-WinEvent @a)) { [void]$items.Add((ConvertTo-MyDhcpWinEvent $e 'System')) }
        } catch { if ($_.Exception.Message -notmatch 'No events were found') { [void]$errors.Add("System events: $($_.Exception.Message)") } }
    }
    if ($Sources -contains 'nps') {
        if ([string]::IsNullOrWhiteSpace($Config.npsServer)) { [void]$errors.Add('NPS: npsServer is not set in the configuration file.') }
        else {
            try { foreach ($r in @(Get-MyDhcpNpsEvents -Server $Config.npsServer -Since $since)) { [void]$items.Add($r) } }
            catch { if ($_.Exception.Message -notmatch 'No events were found') { [void]$errors.Add("NPS events: $($_.Exception.Message)") } }
        }
    }
    $sorted = @($items | Sort-Object { [datetime]$_.time } -Descending | Select-Object -First ([int]$Config.maxActivityRows))
    return [pscustomobject]@{ items = $sorted; errors = @($errors); sources = $Sources }
}

function Invoke-MyDhcpRenew {
    param([string]$Adapter, [string]$Mode)
    if (-not (Test-MyDhcpAdmin)) { throw 'Renewing needs Administrator rights. Restart the launcher from an elevated PowerShell.' }
    $valid = @(Get-NetAdapter -ErrorAction Stop | ForEach-Object { $_.Name })
    if ($valid -notcontains $Adapter) { throw "Unknown adapter '$Adapter'." }
    $text = ''
    $ipconfig = Join-Path ([Environment]::SystemDirectory) 'ipconfig.exe'   # by full path, so a planted copy is never run
    if ($Mode -eq 'release-renew') { $text += (& $ipconfig /release $Adapter 2>&1 | Out-String) }
    elseif ($Mode -ne 'renew') { throw 'Unknown mode.' }
    $text += (& $ipconfig /renew $Adapter 2>&1 | Out-String)
    Start-Sleep -Seconds 2
    return [pscustomobject]@{ ok = $true; output = $text.Trim(); adapters = (Get-MyDhcpClientInfo).adapters }
}

# ------------------------------------------------------------------ live capture (all DHCP packets seen on this network segment)

$script:Cap = $null
$script:MsgTypes = @{ 1 = 'Discover'; 2 = 'Offer'; 3 = 'Request'; 4 = 'Decline'; 5 = 'Ack'; 6 = 'Nak'; 7 = 'Release'; 8 = 'Inform' }

function Get-MyDhcpOptionTable {
    param([byte[]]$Data)
    $opt = @{}
    $i = 240
    while ($i -lt $Data.Length) {
        $code = [int]$Data[$i]
        if ($code -eq 255) { break }
        if ($code -eq 0) { $i++; continue }
        if ($i + 1 -ge $Data.Length) { break }
        $len = [int]$Data[$i + 1]
        if ($i + 2 + $len -gt $Data.Length) { break }
        if ($len -gt 0) { $opt[$code] = [byte[]]$Data[($i + 2)..($i + 1 + $len)] } else { $opt[$code] = [byte[]]@() }
        $i += 2 + $len
    }
    return $opt
}

function ConvertFrom-MyDhcpPacket {
    <# Decodes any DHCP/BOOTP packet (Discover, Offer, Request, Decline, Ack, Nak, Release, Inform). #>
    param([byte[]]$Data)
    if ($null -eq $Data -or $Data.Length -lt 241) { return $null }
    if ($Data[236] -ne 99 -or $Data[237] -ne 130 -or $Data[238] -ne 83 -or $Data[239] -ne 99) { return $null }
    $opt = Get-MyDhcpOptionTable $Data
    $type = 0; if ($opt.ContainsKey(53) -and $opt[53].Length -ge 1) { $type = [int]$opt[53][0] }
    $name = 'Unknown'; if ($script:MsgTypes.ContainsKey($type)) { $name = $script:MsgTypes[$type] }
    $hlen = [int]$Data[2]; if ($hlen -lt 1 -or $hlen -gt 16) { $hlen = 6 }
    $mac = -join ($Data[28..(28 + $hlen - 1)] | ForEach-Object { $_.ToString('X2') })
    $xid = -join ($Data[4..7] | ForEach-Object { $_.ToString('X2') })
    $ip = { param($o, $off) if ($Data[$off] -eq 0 -and $Data[$off + 1] -eq 0 -and $Data[$off + 2] -eq 0 -and $Data[$off + 3] -eq 0) { '' } else { Format-MyDhcpIp $Data $off } }
    $opt4 = { param($c) if ($opt.ContainsKey($c) -and $opt[$c].Length -ge 4) { Format-MyDhcpIp $opt[$c] 0 } else { '' } }
    $text = { param($c) if ($opt.ContainsKey($c)) { ([Text.Encoding]::ASCII.GetString($opt[$c])).Trim([char]0).Trim() } else { '' } }
    $lease = ''
    if ($opt.ContainsKey(51) -and $opt[51].Length -ge 4) {
        $b = $opt[51]; $secs = ([uint64]$b[0] * 16777216) + ([uint64]$b[1] * 65536) + ([uint64]$b[2] * 256) + [uint64]$b[3]
        if ($secs -ge 4294967295) { $lease = 'infinite' } else { $lease = '{0}d{1:00}h{2:00}m{3:00}s' -f [math]::Floor($secs / 86400), [math]::Floor(($secs % 86400) / 3600), [math]::Floor(($secs % 3600) / 60), ($secs % 60) }
    }
    $dns = @(); if ($opt.ContainsKey(6)) { for ($d = 0; $d + 3 -lt $opt[6].Length; $d += 4) { $dns += (Format-MyDhcpIp $opt[6] $d) } }
    $msg = ''; if ($type -eq 6 -or $type -eq 4) { $msg = & $text 56 }
    return [pscustomobject][ordered]@{
        type = $name; typeId = $type; from = $(if ($Data[0] -eq 2) { 'server' } else { 'client' })
        xid = $xid; mac = $mac; clientIp = (& $ip $null 12); yourIp = (& $ip $null 16); relay = (& $ip $null 24)
        requestedIp = (& $opt4 50); serverId = (& $opt4 54); hostname = (& $text 12); vendor = (& $text 60)
        lease = $lease; mask = (& $opt4 1); router = (& $opt4 3); dns = ($dns -join ', '); domain = (& $text 15); message = $msg
    }
}

$script:CaptureScript = {
    param($state, [string[]]$ips)
    $socks = New-Object System.Collections.ArrayList
    try {
        foreach ($ip in $ips) {
            try {
                $s = New-Object Net.Sockets.Socket([Net.Sockets.AddressFamily]::InterNetwork, [Net.Sockets.SocketType]::Raw, [Net.Sockets.ProtocolType]::IP)
                $s.Bind((New-Object Net.IPEndPoint([Net.IPAddress]::Parse($ip), 0)))
                $s.SetSocketOption([Net.Sockets.SocketOptionLevel]::IP, [Net.Sockets.SocketOptionName]::HeaderIncluded, $true)
                [void]$s.IOControl([Net.Sockets.IOControlCode]::ReceiveAll, [byte[]](1, 0, 0, 0), [byte[]](0, 0, 0, 0))
                [void]$socks.Add($s)
            } catch { [void]$state.Errors.Add("Could not start capture on ${ip}: " + $_.Exception.Message) }
        }
        if ($socks.Count -eq 0) { return }
        $buf = New-Object byte[] 65535
        while (-not $state.Stop) {
            $list = New-Object System.Collections.ArrayList
            $list.AddRange($socks)
            [Net.Sockets.Socket]::Select($list, $null, $null, 250000)
            foreach ($s in $list) {
                $n = $s.Receive($buf)
                if ($n -lt 28 -or $buf[9] -ne 17) { continue }
                $ihl = ($buf[0] -band 0x0F) * 4
                if ($n -lt $ihl + 8) { continue }
                $sp = $buf[$ihl] * 256 + $buf[$ihl + 1]; $dp = $buf[$ihl + 2] * 256 + $buf[$ihl + 3]
                if (($sp -ne 67 -and $sp -ne 68) -and ($dp -ne 67 -and $dp -ne 68)) { continue }
                $plen = $n - $ihl - 8
                if ($plen -lt 240) { continue }
                $payload = New-Object byte[] $plen
                [Array]::Copy($buf, $ihl + 8, $payload, 0, $plen)
                $state.Queue.Enqueue(@{
                        ticks = [DateTime]::UtcNow.Ticks; sport = $sp; dport = $dp; data = $payload
                        src = ('{0}.{1}.{2}.{3}' -f $buf[12], $buf[13], $buf[14], $buf[15])
                        dst = ('{0}.{1}.{2}.{3}' -f $buf[16], $buf[17], $buf[18], $buf[19])
                    })
            }
        }
    } catch { [void]$state.Errors.Add($_.Exception.Message) }
    finally { foreach ($s in $socks) { try { $s.Close() } catch { } }; $state.Running = $false }
}

function Start-MyDhcpCapture {
    param([string]$Adapter)
    if (-not (Test-MyDhcpAdmin)) { throw 'Live capture needs Administrator rights. Restart the launcher from an elevated PowerShell.' }
    if ($script:Cap -and $script:Cap.State.Running) { return Get-MyDhcpCaptureData -Since 0 }
    $ads = @(Get-MyDhcpScanAdapters)
    if ($Adapter) { $ads = @($ads | Where-Object { $_.name -eq $Adapter }) }
    if ($ads.Count -eq 0) { throw 'No network adapter that is up and has an IPv4 address was found.' }
    $state = [hashtable]::Synchronized(@{ Stop = $false; Running = $true
            Queue = (New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]')
            Errors = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList)) })
    $rs = [runspacefactory]::CreateRunspace(); $rs.Open()
    $ps = [powershell]::Create(); $ps.Runspace = $rs
    [void]$ps.AddScript($script:CaptureScript).AddArgument($state).AddArgument([string[]]@($ads | ForEach-Object { $_.ip }))
    $handle = $ps.BeginInvoke()
    $script:Cap = @{ State = $state; PS = $ps; RS = $rs; Handle = $handle; Packets = (New-Object System.Collections.ArrayList); Seq = 0
        Auth = $null; AuthTime = [datetime]::MinValue; Adapters = @($ads | ForEach-Object { $_.name }) }
    Start-Sleep -Milliseconds 400
    return Get-MyDhcpCaptureData -Since 0
}

function Stop-MyDhcpCapture {
    if (-not $script:Cap) { return [pscustomobject]@{ running = $false; packets = @(); last = 0; errors = @(); adapters = @() } }
    $script:Cap.State.Stop = $true
    try { [void]$script:Cap.Handle.AsyncWaitHandle.WaitOne(2000) } catch { }
    try { $script:Cap.PS.Dispose(); $script:Cap.RS.Close() } catch { }
    $script:Cap.State.Running = $false
    return Get-MyDhcpCaptureData -Since 0
}

function Get-MyDhcpCaptureData {
    param([long]$Since = 0)
    if (-not $script:Cap) { return [pscustomobject]@{ running = $false; packets = @(); last = 0; errors = @(); adapters = @() } }
    $c = $script:Cap
    if (((Get-Date) - $c.AuthTime).TotalSeconds -gt 60) { $c.Auth = Get-MyDhcpAuthorizedIps; $c.AuthTime = Get-Date }
    $item = $null
    while ($c.State.Queue.TryDequeue([ref]$item)) {
        $p = ConvertFrom-MyDhcpPacket -Data $item.data
        if (-not $p) { continue }
        $c.Seq++
        $authorized = $null
        if ($p.from -eq 'server' -and $null -ne $c.Auth) {
            $id = $p.serverId; if (-not $id) { $id = $item.src }
            $authorized = ($c.Auth -contains $id)
        }
        $row = [pscustomobject][ordered]@{
            seq = $c.Seq; time = ([datetime]::new([long]$item.ticks, [DateTimeKind]::Utc)).ToString('o'); src = $item.src; dst = $item.dst
            type = $p.type; from = $p.from; xid = $p.xid; mac = $p.mac; clientIp = $p.clientIp; yourIp = $p.yourIp; requestedIp = $p.requestedIp
            serverId = $p.serverId; hostname = $p.hostname; vendor = $p.vendor; lease = $p.lease; mask = $p.mask; router = $p.router
            dns = $p.dns; domain = $p.domain; relay = $p.relay; message = $p.message; authorized = $authorized
        }
        [void]$c.Packets.Add($row)
        $item = $null
    }
    if ($c.Packets.Count -gt 5000) { $c.Packets.RemoveRange(0, $c.Packets.Count - 5000) }
    $rows = @($c.Packets | Where-Object { $_.seq -gt $Since })
    return [pscustomobject]@{ running = [bool]$c.State.Running; packets = $rows; last = $c.Seq; errors = @($c.State.Errors); adapters = @($c.Adapters) }
}

# ------------------------------------------------------------------ who is a client: maker of the network card, and its name

$script:MakerUrl = 'https://www.wireshark.org/download/automated/data/manuf'   # Wireshark's copy of the public IEEE register
$script:Makers = $null          # @{ 24 = @{prefix = name}; 28 = ...; 36 = ... }
$script:MakerJob = $null
$script:MakerFile = ''

# Downloads the list when it is missing or a month old. Only the list is fetched; nothing about this network is sent.
# The folder can be changed by programs without Administrator rights, so the file is created under a new random name
# (never opened if something is already there) and then moved into place.
$script:MakerDownload = {
    param([string]$Url, [string]$File)
    try {
        $folder = Split-Path -Parent $File
        if (-not (Test-Path -LiteralPath $folder)) { [void][IO.Directory]::CreateDirectory($folder) }
        if ([IO.File]::GetAttributes($folder) -band [IO.FileAttributes]::ReparsePoint) { return }
        if ((Test-Path -LiteralPath $File) -and ((Get-Date) - (Get-Item -LiteralPath $File).LastWriteTime).TotalDays -lt 30) { return }
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $request = [Net.HttpWebRequest]::Create($Url); $request.UserAgent = 'network-tool'; $request.Timeout = 60000
        $response = $request.GetResponse()
        try {
            $stream = $response.GetResponseStream(); $memory = New-Object IO.MemoryStream; $buffer = New-Object byte[] 65536
            while (($n = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) { $memory.Write($buffer, 0, $n); if ($memory.Length -gt 16MB) { return } }
        } finally { $response.Close() }
        if ($memory.Length -lt 500KB) { return }    # a damaged or partial answer is ignored
        $temp = Join-Path $folder ([guid]::NewGuid().ToString('N') + '.tmp')
        $out = [IO.File]::Open($temp, [IO.FileMode]::CreateNew)
        try { $bytes = $memory.ToArray(); $out.Write($bytes, 0, $bytes.Length) } finally { $out.Close() }
        Move-Item -LiteralPath $temp -Destination $File -Force
    } catch { }
}

function Start-MyDhcpMakerList {
    param([string]$Folder)
    $script:MakerFile = Join-Path $Folder 'manufacturers.txt'
    $script:Makers = $null
    $rs = [runspacefactory]::CreateRunspace(); $rs.Open()
    $ps = [powershell]::Create(); $ps.Runspace = $rs
    [void]$ps.AddScript($script:MakerDownload).AddArgument($script:MakerUrl).AddArgument($script:MakerFile)
    $script:MakerJob = @{ PS = $ps; RS = $rs; Handle = $ps.BeginInvoke() }
}

function ConvertFrom-MyDhcpMakerList {
    # Lines look like "00:00:0C<tab>Cisco<tab>Cisco Systems, Inc" or "00:1B:C5:00:00:00/36<tab>...".
    param([string[]]$Lines)
    $table = @{ 24 = @{}; 28 = @{}; 36 = @{} }
    foreach ($line in $Lines) {
        $parts = $line.Split([char]9)
        if ($parts.Count -lt 2 -or $line.StartsWith('#')) { continue }
        $prefix = $parts[0].Trim(); $bits = 24
        $slash = $prefix.IndexOf('/')
        if ($slash -ge 0) { if (-not [int]::TryParse($prefix.Substring($slash + 1), [ref]$bits)) { continue }; $prefix = $prefix.Substring(0, $slash) }
        if (-not $table.ContainsKey($bits)) { continue }
        $hex = $prefix.Replace(':', '').Replace('-', '').ToUpperInvariant()
        $digits = [int]($bits / 4)
        if ($hex.Length -lt $digits -or $hex -notmatch '^[0-9A-F]+\z') { continue }
        $name = $parts[$parts.Count - 1].Trim(); if (-not $name) { $name = $parts[1].Trim() }
        $name = ($name -replace '[\x00-\x1F\x7F]', '')
        if ($name.Length -gt 80) { $name = $name.Substring(0, 80) }
        $table[$bits][$hex.Substring(0, $digits)] = $name
    }
    return $table
}

function Find-MyDhcpMaker {
    # The maker's name, 'private' for a randomised address, or ''.
    param([string]$Mac, $Table)
    $hex = ($Mac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ($hex.Length -ne 12) { return '' }
    if ([Convert]::ToInt32($hex.Substring(1, 1), 16) -band 2) { return 'private' }
    if ($Table) { foreach ($bits in 36, 28, 24) { $key = $hex.Substring(0, [int]($bits / 4)); if ($Table[$bits].ContainsKey($key)) { return $Table[$bits][$key] } } }
    return ''
}

function Get-MyDhcpMakers {
    param([string]$Macs)
    $loading = [bool]($script:MakerJob -and -not $script:MakerJob.Handle.IsCompleted)
    if (-not $script:Makers -and $script:MakerFile -and (Test-Path -LiteralPath $script:MakerFile -PathType Leaf)) {
        try {
            if ((Get-Item -LiteralPath $script:MakerFile).Length -le 16MB) {
                $table = ConvertFrom-MyDhcpMakerList -Lines ([IO.File]::ReadAllLines($script:MakerFile, [Text.Encoding]::UTF8))
                if ($table[24].Count -gt 10000) { $script:Makers = $table }
            }
        } catch { }
    }
    $found = @{}
    foreach ($mac in @($Macs.Split(',') | Where-Object { $_ } | Select-Object -First 300)) { $found[$mac] = Find-MyDhcpMaker -Mac $mac -Table $script:Makers }
    $state = if ($script:Makers) { 'ok' } elseif ($loading) { 'loading' } else { 'unavailable' }
    return [pscustomobject]@{ state = $state; makers = $found }
}

function Test-MyDhcpLanAddress {
    param([string]$Address)
    return [bool]((Test-MyDhcpScopeId $Address) -and $Address -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)')
}

function Get-MyDhcpClientNames {
    # Asks Windows for the names of addresses on the local network (the router's DNS, or the device itself). Only when the button is pressed.
    param([string]$Addresses)
    $ips = @($Addresses.Split(',') | Where-Object { Test-MyDhcpLanAddress $_ } | Select-Object -Unique -First 64)
    $found = @{}
    if ($ips.Count) {
        $tasks = @($ips | ForEach-Object { [Net.Dns]::GetHostEntryAsync([string]$_) })
        try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]$tasks, 5000) } catch { }    # an address without a name is an error
        for ($i = 0; $i -lt $ips.Count; $i++) {
            if ($tasks[$i].Status -ne 'RanToCompletion') { continue }
            $name = ([string]$tasks[$i].Result.HostName) -replace '[\x00-\x1F\x7F]', ''
            if ($name -and $name -ne $ips[$i]) { if ($name.Length -gt 100) { $name = $name.Substring(0, 100) }; $found[$ips[$i]] = $name }
        }
    }
    return [pscustomobject]@{ names = $found; asked = $ips.Count }
}

# ------------------------------------------------------------------ http server

function Send-MyDhcpResponse {
    param($Context, [int]$Status, [string]$Type, [byte[]]$Bytes, [hashtable]$Extra)
    $r = $Context.Response
    if ($Extra) { foreach ($k in $Extra.Keys) { $r.Headers[$k] = $Extra[$k] } }
    $r.StatusCode = $Status
    $r.ContentType = $Type
    $r.Headers['Cache-Control'] = 'no-store'
    $r.Headers['X-Content-Type-Options'] = 'nosniff'
    $r.Headers['X-Frame-Options'] = 'DENY'
    $r.Headers['Referrer-Policy'] = 'no-referrer'
    $r.Headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    $r.ContentLength64 = $Bytes.Length
    $r.OutputStream.Write($Bytes, 0, $Bytes.Length)
    $r.OutputStream.Close()
}

function Send-MyDhcpJson {
    param($Context, [int]$Status, $Object)
    $json = ConvertTo-Json -InputObject $Object -Depth 6 -Compress
    Send-MyDhcpResponse $Context $Status 'application/json; charset=utf-8' ([Text.Encoding]::UTF8.GetBytes($json))
}

function Invoke-MyDhcpApi {
    param($Context, [string]$Route, $Query, $Config, [string]$LogoPath)
    $server = [string]$Query['server']
    if (-not $server) { $server = $Config.defaultServer }
    switch ($Route) {
        'alive' { return [pscustomobject]@{ stopping = [bool]$script:Life.StopAt } }
        'exit' {
            if ($Context.Request.HttpMethod -ne 'POST') { throw 'POST required.' }
            $script:Life.StopAt = (Get-Date).AddSeconds(1)
            return [pscustomobject]@{ ok = $true }
        }
        'makers' { return Get-MyDhcpMakers ([string]$Query['macs']) }
        'names'  { return Get-MyDhcpClientNames ([string]$Query['ips']) }
        'ping' {
            return [pscustomobject]@{ app = 'mydhcp'; demo = $false; version = $script:Version; computer = $env:COMPUTERNAME
                user = "$env:USERDOMAIN\$env:USERNAME"; isAdmin = (Test-MyDhcpAdmin); servers = @($Config.servers); defaultServer = $Config.defaultServer }
        }
        'client'   { return Get-MyDhcpClientInfo }
        'servers'  { return Get-MyDhcpServers $Config }
        'scanner'  { return Get-MyDhcpScannerInfo $Config }
        'discover' {
            $m = [string]$Query['method']; if (-not $m) { $m = 'builtin' }
            $ad = [string]$Query['adapter']
            return Invoke-MyDhcpDiscover -Config $Config -Method $m -Adapter $ad
        }
        'capture' {
            $since = 0; [void][long]::TryParse([string]$Query['since'], [ref]$since)
            return Get-MyDhcpCaptureData -Since $since
        }
        'capture-start' {
            if ($Context.Request.HttpMethod -ne 'POST') { throw 'POST required.' }
            $body = Read-MyDhcpBody $Context.Request
            $ad = ''; if ($body) { $ad = [string](($body | ConvertFrom-Json).adapter) }
            return Start-MyDhcpCapture -Adapter $ad
        }
        'capture-stop' {
            if ($Context.Request.HttpMethod -ne 'POST') { throw 'POST required.' }
            return Stop-MyDhcpCapture
        }
        'install-nmap' {
            if ($Context.Request.HttpMethod -ne 'POST') { throw 'POST required.' }
            return Invoke-MyDhcpInstallNmap $Config
        }
        'scopes'   { Assert-MyDhcpModule; Assert-MyDhcpServer $server $Config; return Get-MyDhcpScopes $server }
        'leases'   {
            Assert-MyDhcpModule
            Assert-MyDhcpServer $server $Config
            $sc = [string]$Query['scope']
            if ($sc -and -not (Test-MyDhcpScopeId $sc)) { throw 'Invalid scope.' }
            return Get-MyDhcpLeases $server $sc
        }
        'failover' { Assert-MyDhcpModule; Assert-MyDhcpServer $server $Config; return Get-MyDhcpFailover $server }
        'stats'    { Assert-MyDhcpModule; Assert-MyDhcpServer $server $Config; return Get-MyDhcpStats $server }
        'counters' { Assert-MyDhcpServer $server $Config; return Get-MyDhcpCounters $server }
        'activity' {
            Assert-MyDhcpServer $server $Config
            $hours = 24; [void][int]::TryParse([string]$Query['hours'], [ref]$hours)
            $hours = [math]::Min([math]::Max($hours, 1), 168)
            $allowed = 'audit', 'server', 'client', 'system', 'nps'
            $src = @(([string]$Query['sources']).Split(',') | Where-Object { $_ -in $allowed })
            return Get-MyDhcpActivity -Server $server -Hours $hours -Sources $src -Config $Config
        }
        'renew' {
            if ($Context.Request.HttpMethod -ne 'POST') { throw 'POST required.' }
            $body = Read-MyDhcpBody $Context.Request
            $o = $body | ConvertFrom-Json
            return Invoke-MyDhcpRenew -Adapter ([string]$o.adapter) -Mode ([string]$o.mode)
        }
        default { throw 'Unknown API route.' }
    }
}

function Test-MyDhcpShouldStop {
    # The page's Exit button, the website's STOP button, a closed tab, or (packaged app) nobody looking.
    param([int]$ParentId)
    $now = Get-Date
    $l = $script:Life
    if ($l.StopAt -and $now -ge $l.StopAt) { return $true }
    if ($l.TabClosed -and $l.TabClosed -gt $l.Seen -and ($now - $l.TabClosed).TotalSeconds -gt 8) { return $true }   # a reload asks again straight away
    if ($script:AppMode -and ($now - $l.Seen).TotalMinutes -gt 3) { return $true }
    if ($ParentId -and -not (Get-Process -Id $ParentId -ErrorAction SilentlyContinue)) { return $true }
    return $false
}

function Invoke-MyDhcpSiteRequest {
    # Lets the Nesiam.com website, and only it, ask whether the app is running, and stop it.
    param($Context, [string]$Path)
    $req = $Context.Request
    $origin = $req.Headers['Origin']
    if (@('https://nesiam.com', 'https://www.nesiam.com', 'https://jaykaluza.github.io') -cnotcontains $origin) { Send-MyDhcpJson $Context 403 @{ ok = $false }; return }
    $cors = @{ 'Access-Control-Allow-Origin' = $origin; 'Vary' = 'Origin' }
    if ($req.HttpMethod -eq 'OPTIONS') {
        $cors['Access-Control-Allow-Methods'] = 'GET, POST'; $cors['Access-Control-Allow-Headers'] = 'Content-Type'
        $cors['Access-Control-Allow-Private-Network'] = 'true'; $cors['Access-Control-Max-Age'] = '600'
        Send-MyDhcpResponse $Context 204 'text/plain' (New-Object byte[] 0) $cors
        return
    }
    if ($Path -eq '/site-stop') {
        if ($req.HttpMethod -ne 'POST') { Send-MyDhcpJson $Context 405 @{ ok = $false }; return }
        $script:Life.StopAt = (Get-Date).AddSeconds(7)   # time for the open page to see it and close
        $body = @{ ok = $true }
    } else { $body = @{ app = 'My DHCP'; version = $script:Version; stopping = [bool]$script:Life.StopAt } }
    Send-MyDhcpResponse $Context 200 'application/json; charset=utf-8' ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $body -Compress))) $cors
}

function Start-MyDhcpServer {
    param(
        [string]$WebRoot,
        [string]$ConfigPath,
        [switch]$NoBrowser,
        # used by MyDHCP.exe: the page files and settings are handed over in memory instead of read from disk
        [hashtable]$Assets,
        $Config,
        [string]$Token,
        [int]$ParentId,
        [switch]$AppMode,
        [string]$DataDir
    )
    $script:AppMode = [bool]$AppMode
    if (-not $DataDir) { $DataDir = Join-Path $env:LOCALAPPDATA 'MyDHCP' }
    if (-not $Config) { $Config = Get-MyDhcpConfig -Path $ConfigPath }
    $port = [int]$Config.port
    if (-not $Token) {
        $bytes = New-Object byte[] 32
        $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
        $rng.GetBytes($bytes); $rng.Dispose()
        $Token = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    }
    $hostOk = @("127.0.0.1:$port", "localhost:$port")
    $originOk = @("http://127.0.0.1:$port", "http://localhost:$port")
    $types = @{ '.html' = 'text/html; charset=utf-8'; '.css' = 'text/css; charset=utf-8'; '.js' = 'application/javascript; charset=utf-8'; '.svg' = 'image/svg+xml'; '.png' = 'image/png'; '.ico' = 'image/x-icon' }
    $rootFull = ''; $logo = ''
    if (-not $Assets) {
        $rootFull = (Resolve-Path -LiteralPath $WebRoot).Path.TrimEnd('\') + '\'
        $logo = Join-Path $rootFull ('assets\' + $Config.logoFile)
    }

    $listener = New-Object Net.HttpListener
    $listener.Prefixes.Add("http://127.0.0.1:$port/")
    if ($script:AppMode) { $listener.Prefixes.Add("http://localhost:$port/") }   # the website asks on localhost
    try { $listener.Start() } catch { throw "Could not listen on port $port. Is another copy running? $($_.Exception.Message)" }
    $script:Life = @{ Seen = Get-Date; TabClosed = $null; StopAt = $null }
    Start-MyDhcpMakerList -Folder $DataDir
    $url = "http://127.0.0.1:$port/#token=$Token"
    Write-Host ''
    Write-Host "My DHCP $script:Version is running." -ForegroundColor Green
    if (-not $script:AppMode) { Write-Host "Open: $url"; Write-Host 'Press Ctrl+C to stop.' }
    if (-not (Test-MyDhcpAdmin)) { Write-Warning 'Not running as Administrator. You can read data, but Renew will fail and discovery may not work.' }
    if ($Config.autoCapture -and (Test-MyDhcpAdmin)) {
        try { [void](Start-MyDhcpCapture); Write-Host 'Live capture started (listening for all DHCP packets on this network segment).' -ForegroundColor Green }
        catch { Write-Warning "Live capture was not started: $($_.Exception.Message)" }
    }
    if ($script:AppMode) { [Console]::Out.WriteLine('MYDHCP-READY'); [Console]::Out.Flush() }
    if (-not $NoBrowser) { Start-Process $url }

    try {
        $quit = $false
        while ($listener.IsListening -and -not $quit) {
            $task = $listener.GetContextAsync()
            while (-not $task.Wait(500)) {       # wake up twice a second so Ctrl+C and the stop checks work
                if (Test-MyDhcpShouldStop $ParentId) { $quit = $true; break }
            }
            if ($quit) { break }
            $ctx = $task.Result
            try {
                $req = $ctx.Request
                # Defence against DNS rebinding and other web sites calling this API.
                if ($hostOk -notcontains $req.Headers['Host']) { Send-MyDhcpJson $ctx 403 @{ error = 'Bad host.' }; continue }
                $path = $req.Url.AbsolutePath
                if ($path -eq '/status' -or $path -eq '/site-stop') { Invoke-MyDhcpSiteRequest $ctx $path; continue }
                $origin = $req.Headers['Origin']
                if ($origin -and ($originOk -notcontains $origin)) { Send-MyDhcpJson $ctx 403 @{ error = 'Bad origin.' }; continue }
                if ($path -eq '/tab-closed' -and $req.HttpMethod -eq 'POST') {
                    # a closing tab can't add the usual header, so the token is the body
                    if (-not (Test-MyDhcpToken (Read-MyDhcpBody $req 200) $Token)) { Send-MyDhcpJson $ctx 403 @{ error = 'No.' }; continue }
                    $script:Life.TabClosed = Get-Date
                    Send-MyDhcpJson $ctx 200 @{ ok = $true }
                    continue
                }
                if ($path.StartsWith('/api/')) {
                    if (-not (Test-MyDhcpToken $req.Headers['X-MyDhcp-Token'] $Token)) { Send-MyDhcpJson $ctx 401 @{ error = 'Missing or wrong token. Start My DHCP again.' }; continue }
                    $script:Life.Seen = Get-Date
                    $route = $path.Substring(5)
                    $query = [Web.HttpUtility]::ParseQueryString($req.Url.Query)
                    try {
                        $result = Invoke-MyDhcpApi -Context $ctx -Route $route -Query $query -Config $Config -LogoPath $logo
                        Send-MyDhcpJson $ctx 200 $result
                    } catch {
                        Send-MyDhcpJson $ctx 400 @{ error = $_.Exception.Message }
                    }
                    $script:Life.Seen = Get-Date      # a long scan must not count as nobody looking
                    continue
                }
                if ($req.HttpMethod -ne 'GET') { Send-MyDhcpJson $ctx 405 @{ error = 'GET only.' }; continue }
                $rel = $(if ($path -eq '/') { 'index.html' } else { $path.TrimStart('/') -replace '/', '\' })
                $ext = [IO.Path]::GetExtension($rel).ToLower()
                if (-not $types.ContainsKey($ext)) { Send-MyDhcpJson $ctx 404 @{ error = 'Not found.' }; continue }
                if ($Assets) {
                    if (-not $Assets.ContainsKey($rel)) { Send-MyDhcpJson $ctx 404 @{ error = 'Not found.' }; continue }
                    Send-MyDhcpResponse $ctx 200 $types[$ext] ([byte[]]$Assets[$rel])
                    continue
                }
                if ($rel -eq 'assets\logo.svg' -and (Test-Path -LiteralPath $logo)) { $full = $logo } else { $full = Join-Path $rootFull $rel }
                $full = [IO.Path]::GetFullPath($full)
                if (-not $full.StartsWith($rootFull, [StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $full -PathType Leaf)) { Send-MyDhcpJson $ctx 404 @{ error = 'Not found.' }; continue }
                Send-MyDhcpResponse $ctx 200 $types[$ext] ([IO.File]::ReadAllBytes($full))
            } catch {
                try { Send-MyDhcpJson $ctx 500 @{ error = 'Server error.' } } catch { }
            }
        }
    } finally {
        try { [void](Stop-MyDhcpCapture) } catch { }
        $listener.Stop(); $listener.Close()
        Write-Host 'My DHCP stopped.'
    }
}

Export-ModuleMember -Function Start-MyDhcpServer, Test-MyDhcpToken, ConvertFrom-MyDhcpMakerList, Find-MyDhcpMaker, Test-MyDhcpLanAddress, Get-MyDhcpClientNames, Get-MyDhcpConfig, Test-MyDhcpName, Test-MyDhcpScopeId, ConvertFrom-MyDhcpAuditLine, ConvertFrom-MyDhcpNmap, Get-MyDhcpAuditCategory, New-MyDhcpDiscoverPacket, ConvertFrom-MyDhcpReply, ConvertFrom-MyDhcpPacket
