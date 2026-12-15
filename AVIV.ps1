﻿# AVIV - IP management: address plan, scan, ping, conflict detection, set IP, device access.
# Windows PowerShell 5.1+, no installation. Start with AVIV.bat.
# This script is the engine: it serves AVIV.html on a private localhost port and opens it
# as an app window (Microsoft Edge / Chrome in app mode). It exits when the window closes.
# Keep this file saved as UTF-8 with BOM (it contains Hebrew dialog text).

$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

Add-Type @"
using System;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

public class AvivHost {
    public string Ip;
    public bool Alive;
    public long Rtt;
    public string Mac;
}

public static class AvivNet {
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    static extern int SendARP(uint destIp, uint srcIp, byte[] macAddr, ref uint macLen);

    public static string GetMac(string ip) {
        try {
            uint dest = BitConverter.ToUInt32(IPAddress.Parse(ip).GetAddressBytes(), 0);
            byte[] mac = new byte[6];
            uint len = 6;
            if (SendARP(dest, 0, mac, ref len) != 0 || len < 6) return null;
            string s = BitConverter.ToString(mac, 0, 6);
            if (s == "00-00-00-00-00-00" || s == "FF-FF-FF-FF-FF-FF") return null;
            return s;
        } catch { return null; }
    }

    public static AvivHost Probe(string ip, int timeout, bool arp) {
        AvivHost h = new AvivHost();
        h.Ip = ip;
        try {
            using (Ping p = new Ping()) {
                PingReply r = p.Send(ip, timeout);
                if (r.Status == IPStatus.Success) { h.Alive = true; h.Rtt = r.RoundtripTime; }
            }
        } catch { }
        if (arp) h.Mac = GetMac(ip);
        return h;
    }

    static void EnsureThreads() {
        int w, c;
        ThreadPool.GetMinThreads(out w, out c);
        if (w < 96) ThreadPool.SetMinThreads(96, c);
    }

    public static AvivHost[] Scan(string[] ips, bool[] arp, int timeout) {
        EnsureThreads();
        AvivHost[] res = new AvivHost[ips.Length];
        ParallelOptions o = new ParallelOptions();
        o.MaxDegreeOfParallelism = 96;
        Parallel.For(0, ips.Length, o, i => { res[i] = Probe(ips[i], timeout, arp[i]); });
        return res;
    }

    public static bool TcpOpen(string ip, int port, int timeout) {
        using (TcpClient c = new TcpClient()) {
            try {
                IAsyncResult ar = c.BeginConnect(ip, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeout)) return false;
                c.EndConnect(ar);
                return true;
            } catch { return false; }
        }
    }

    public static bool[] Ports(string ip, int[] ports, int timeout) {
        EnsureThreads();
        bool[] res = new bool[ports.Length];
        Parallel.For(0, ports.Length, i => { res[i] = TcpOpen(ip, ports[i], timeout); });
        return res;
    }
}
"@

$Root        = $PSScriptRoot
$PlanFile    = Join-Path $Root "aviv_plan.csv"
$UiFile      = Join-Path $Root "AVIV.html"
$FreeIpStart = 10          # automatic allocation starts at x.x.x.10
$IsAdmin     = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                   [Security.Principal.WindowsBuiltInRole]::Administrator)
$script:LastSeen = @{}

# Management ports probed for the device panel: port -> service
$MgmtPorts = [ordered]@{
    80 = "http"; 443 = "https"; 8080 = "http"; 8443 = "https"; 8000 = "http"; 81 = "http"
    22 = "ssh"; 23 = "telnet"; 3389 = "rdp"; 5900 = "vnc"; 554 = "rtsp"; 502 = "modbus"; 445 = "smb"
}

# ------------------------------------------------------------ Helpers ----

function ConvertTo-UInt32([string]$ip) {
    $b = ([System.Net.IPAddress]::Parse($ip)).GetAddressBytes()
    [Array]::Reverse($b)
    return [BitConverter]::ToUInt32($b, 0)
}

function ConvertFrom-UInt32([uint32]$n) {
    $b = [BitConverter]::GetBytes($n)
    [Array]::Reverse($b)
    return (New-Object System.Net.IPAddress -ArgumentList (,$b)).ToString()
}

function Test-IPv4([string]$ip) {
    $a = $null
    return ($ip -match '^\d{1,3}(\.\d{1,3}){3}$') -and [System.Net.IPAddress]::TryParse($ip, [ref]$a)
}

function Format-Mac([string]$m) {
    if ([string]::IsNullOrWhiteSpace($m)) { return "" }
    $h = ($m -replace '[^0-9A-Fa-f]', '').ToUpper()
    if ($h.Length -ne 12) { return $null }
    return (($h -split '(..)') | Where-Object { $_ }) -join '-'
}

function Get-MaskUInt([int]$prefix) {
    return [uint32]([Math]::Pow(2, 32) - [Math]::Pow(2, 32 - $prefix))
}

function Get-PrefixLength([string]$text) {
    $text = "$text".Trim()
    if ($text -match '^\d{1,2}$' -and [int]$text -ge 1 -and [int]$text -le 32) { return [int]$text }
    if (Test-IPv4 $text) {
        $bits = [Convert]::ToString([int64](ConvertTo-UInt32 $text), 2).PadLeft(32, '0')
        if ($bits -match '^1+0*$') { return ($bits.TrimEnd('0')).Length }
    }
    return $null
}

function Get-SubnetHosts([string]$ip, [int]$prefix) {
    # Networks larger than /24 are scanned only in the 254 addresses around this PC, to keep it fast.
    $prefix = [Math]::Max($prefix, 24)
    $network = [uint32]((ConvertTo-UInt32 $ip) -band (Get-MaskUInt $prefix))
    $count = [int]([Math]::Pow(2, 32 - $prefix) - 2)
    for ($i = 1; $i -le $count; $i++) { ConvertFrom-UInt32 ([uint32]($network + $i)) }
}

function Get-ActiveConfigs {
    try {
        Get-NetIPConfiguration -ErrorAction Stop | Where-Object { $_.NetAdapter.Status -eq "Up" -and $_.IPv4Address }
    } catch { }
}

function Get-Config([int]$index) {
    $c = Get-ActiveConfigs | Where-Object { $_.InterfaceIndex -eq $index } | Select-Object -First 1
    if (-not $c) { throw "כרטיס הרשת לא נמצא או לא מחובר. רענן את הרשימה." }
    return $c
}

function Get-Adapters {
    foreach ($c in Get-ActiveConfigs) {
        $ip = $c.IPv4Address | Select-Object -First 1
        $dhcp = (Get-NetIPInterface -InterfaceIndex $c.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp
        [ordered]@{
            index       = $c.InterfaceIndex
            name        = $c.InterfaceAlias
            description = [string]$c.NetAdapter.InterfaceDescription
            mac         = [string]$c.NetAdapter.MacAddress
            speed       = [string]$c.NetAdapter.LinkSpeed
            ip          = $ip.IPAddress
            prefix      = [int]$ip.PrefixLength
            mask        = ConvertFrom-UInt32 (Get-MaskUInt $ip.PrefixLength)
            gateway     = $(if ($c.IPv4DefaultGateway) { $c.IPv4DefaultGateway[0].NextHop } else { "" })
            dns         = @($c.DNSServer | Where-Object AddressFamily -eq 2 | ForEach-Object { $_.ServerAddresses })
            dhcp        = ([string]$dhcp -eq "Enabled")
        }
    }
}

function New-Owner {
    # Invisible top-most owner, so file dialogs open in front of the app window.
    $f = New-Object System.Windows.Forms.Form
    $f.TopMost = $true; $f.ShowInTaskbar = $false; $f.Opacity = 0
    $f.StartPosition = "CenterScreen"; $f.Size = New-Object System.Drawing.Size(1, 1)
    $f.Show(); $f.Activate()
    return $f
}

# --------------------------------------------------------------- Plan ----

function ConvertTo-PlanRow($v) {
    [ordered]@{ name = "$($v[0])".Trim(); type = "$($v[1])".Trim(); mac = "$($v[2])".Trim(); ip = "$($v[3])".Trim(); notes = "$($v[4])".Trim() }
}

function Read-PlanCsv([string]$path) {
    # Columns by position: name, type, MAC, IP, notes. The first row is headers.
    foreach ($o in (Import-Csv -LiteralPath $path -Encoding UTF8)) {
        $v = @($o.PSObject.Properties | ForEach-Object { [string]$_.Value })
        while ($v.Count -lt 5) { $v += "" }
        if (($v -join "").Trim()) { ConvertTo-PlanRow $v }
    }
}

function Read-PlanExcel([string]$path) {
    $excel = $null; $wb = $null
    try {
        $excel = New-Object -ComObject Excel.Application
        $excel.Visible = $false; $excel.DisplayAlerts = $false
        $wb = $excel.Workbooks.Open($path, 0, $true)
        $ws = $wb.Worksheets.Item(1)
        $n = $ws.UsedRange.Rows.Count
        for ($r = 2; $r -le $n; $r++) {
            $v = 1..5 | ForEach-Object { [string]$ws.Cells.Item($r, $_).Value2 }
            if (($v -join "").Trim()) { ConvertTo-PlanRow $v }
        }
    } finally {
        if ($wb) { $wb.Close($false); [void][Runtime.InteropServices.Marshal]::ReleaseComObject($wb) }
        if ($excel) { $excel.Quit(); [void][Runtime.InteropServices.Marshal]::ReleaseComObject($excel) }
    }
}

function Write-Csv([string]$path, $rows) {
    $sb = New-Object System.Text.StringBuilder
    foreach ($r in $rows) {
        $cells = foreach ($c in $r) { '"' + ("$c" -replace '"', '""') + '"' }
        [void]$sb.Append(($cells -join ",") + "`r`n")
    }
    [IO.File]::WriteAllText($path, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))
}

function Save-Plan($plan) {
    $rows = @(, @("Name", "Type", "MAC", "IP", "Notes"))
    foreach ($p in @($plan)) {
        if ("$($p.name)$($p.mac)$($p.ip)$($p.notes)".Trim()) { $rows += , @($p.name, $p.type, $p.mac, $p.ip, $p.notes) }
    }
    Write-Csv $PlanFile $rows
}

# --------------------------------------------------------------- Scan ----

$KindOrder = @{ conflict = 0; taken = 1; planErr = 2; wrongIp = 3; offline = 4; unknown = 5; ok = 6; self = 7; gateway = 8 }

function New-Result([string]$kind, [string]$ip, [string]$name, $macs, $rtt) {
    [ordered]@{ kind = $kind; ip = $ip; name = $name; type = ""; macs = @($macs | Where-Object { $_ }); rtt = $rtt
                foundAt = @(); takenBy = ""; errors = @(); flags = @(); planIndex = -1 }
}

function Invoke-Scan([int]$adapterIndex, $planIn) {
    $cfg = Get-Config $adapterIndex
    $own = $cfg.IPv4Address | Select-Object -First 1
    $ownIp = $own.IPAddress
    $gwIp = if ($cfg.IPv4DefaultGateway) { $cfg.IPv4DefaultGateway[0].NextHop } else { "" }

    # ---- plan validation
    $plan = @()
    $i = -1
    foreach ($p in @($planIn)) {
        $i++
        $o = [pscustomobject]@{ i = $i; name = "$($p.name)".Trim(); type = "$($p.type)".Trim(); ip = "$($p.ip)".Trim()
                                mac = ""; errors = (New-Object System.Collections.ArrayList) }
        $macRaw = "$($p.mac)".Trim()
        if (-not ($o.name -or $o.ip -or $macRaw)) { continue }
        $m = Format-Mac $macRaw
        if ($null -eq $m) { [void]$o.errors.Add("badMac") } else { $o.mac = $m }
        if ($o.ip -and -not (Test-IPv4 $o.ip)) { [void]$o.errors.Add("badIp") }
        if (-not $o.ip -and -not $o.mac) { [void]$o.errors.Add("missing") }
        if ($o.ip -and $o.ip -eq $ownIp) { [void]$o.errors.Add("selfIp") }
        $plan += $o
    }
    foreach ($g in ($plan | Where-Object { $_.ip -and (Test-IPv4 $_.ip) } | Group-Object ip | Where-Object Count -gt 1)) {
        foreach ($p in $g.Group) { [void]$p.errors.Add("dupIp") }
    }
    foreach ($g in ($plan | Where-Object { $_.mac } | Group-Object mac | Where-Object Count -gt 1)) {
        foreach ($p in $g.Group) { [void]$p.errors.Add("dupMac") }
    }

    # ---- targets: the whole local subnet + plan addresses
    $local = @(Get-SubnetHosts $ownIp $own.PrefixLength)
    $localSet = New-Object 'System.Collections.Generic.HashSet[string]' (, [string[]]$local)
    $targets = New-Object System.Collections.Generic.List[string]
    $targets.AddRange([string[]]$local)
    foreach ($p in $plan) { if ($p.ip -and (Test-IPv4 $p.ip) -and -not $localSet.Contains($p.ip) -and -not $targets.Contains($p.ip)) { $targets.Add($p.ip) } }
    $arpFlags = [bool[]]@($targets | ForEach-Object { $localSet.Contains($_) })

    $seen = @{}
    foreach ($h in [AvivNet]::Scan($targets.ToArray(), $arpFlags, 800)) {
        if ($h.Alive -or $h.Mac) {
            $set = New-Object 'System.Collections.Generic.HashSet[string]'
            if ($h.Mac) { [void]$set.Add($h.Mac) }
            $seen[$h.Ip] = @{ Alive = $h.Alive; Rtt = $(if ($h.Alive) { [int]$h.Rtt } else { $null }); Macs = $set }
        }
    }

    # ---- extra ARP rounds: when two devices answer the same IP, the MAC changes between rounds
    $arpTargets = [string[]]@($seen.Keys | Where-Object { $_ -ne $ownIp -and $localSet.Contains($_) })
    if ($arpTargets.Count -gt 0) {
        $all = [bool[]]@($arpTargets | ForEach-Object { $true })
        for ($round = 2; $round -le 3; $round++) {
            if ($IsAdmin) {
                Remove-NetNeighbor -InterfaceIndex $cfg.InterfaceIndex -AddressFamily IPv4 -State Reachable, Stale, Delay, Probe `
                    -Confirm:$false -ErrorAction SilentlyContinue
            }
            foreach ($h in [AvivNet]::Scan($arpTargets, $all, 400)) {
                if ($h.Mac) { [void]$seen[$h.Ip].Macs.Add($h.Mac) }
                if ($h.Alive -and -not $seen[$h.Ip].Alive) { $seen[$h.Ip].Alive = $true; $seen[$h.Ip].Rtt = [int]$h.Rtt }
            }
        }
    }

    $dupSelf = @(Get-NetIPAddress -InterfaceIndex $cfg.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object AddressState -eq "Duplicate").Count -gt 0

    $macAt = @{}
    foreach ($ip in $seen.Keys) { foreach ($m in $seen[$ip].Macs) { if (-not $macAt[$m]) { $macAt[$m] = @() }; $macAt[$m] += $ip } }

    # ---- plan rows
    $results = New-Object System.Collections.Generic.List[object]
    $explained = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($p in $plan) {
        $s = if ($p.ip) { $seen[$p.ip] } else { $null }
        $macs = if ($s) { @($s.Macs) } else { @() }
        $rtt = if ($s) { $s.Rtt } else { $null }
        if ($p.ip) { [void]$explained.Add($p.ip) }

        $r = New-Result "ok" $p.ip $p.name $(if ($macs) { $macs } else { @($p.mac) }) $rtt
        $r.type = $p.type
        $r.planIndex = $p.i
        if ($s -and -not $s.Alive) { $r.flags += "noPing" }

        if ($p.errors.Count) {
            $r.kind = "planErr"; $r.errors = @($p.errors | Select-Object -Unique)
        } elseif ($macs.Count -gt 1) {
            $r.kind = "conflict"
        } elseif ($p.mac) {
            $where = @($macAt[$p.mac] | Where-Object { $_ -and $_ -ne $p.ip })
            foreach ($w in $where) { [void]$explained.Add($w) }
            $r.foundAt = $where
            if ($macs.Count -eq 1 -and $macs[0] -eq $p.mac) {
                $r.kind = "ok"
            } elseif ($macs.Count -eq 1) {
                $r.kind = "taken"; $r.takenBy = $macs[0]
            } elseif ($where) {
                $r.kind = "wrongIp"; $r.macs = @($p.mac)
            } elseif ($s -and $s.Alive) {
                $r.kind = "ok"; $r.flags += "remote"
            } else {
                $r.kind = "offline"
            }
        } else {
            if ($s) {
                $r.kind = "ok"
                if ($macs) { $r.flags += "suggestMac" } else { $r.flags += "remote" }
            } else {
                $r.kind = "offline"
            }
        }
        $results.Add($r)
    }

    # ---- devices found that are not in the plan
    foreach ($ip in $seen.Keys) {
        if ($explained.Contains($ip)) { continue }
        $s = $seen[$ip]
        $macs = @($s.Macs)
        $r = New-Result "unknown" $ip "" $macs $s.Rtt
        if (-not $s.Alive) { $r.flags += "noPing" }
        if ($ip -eq $ownIp) {
            $r.name = $env:COMPUTERNAME; $r.rtt = $null; $r.flags = @()
            $r.kind = if ($dupSelf) { "conflict" } else { "self" }
            if ($dupSelf) { $r.flags += "selfDup" }
        } elseif ($macs.Count -gt 1) {
            $r.kind = "conflict"
        } elseif ($ip -eq $gwIp) {
            $r.kind = "gateway"
        }
        $results.Add($r)
    }
    if ($dupSelf -and -not ($results | Where-Object { $_.ip -eq $ownIp })) {
        $r = New-Result "conflict" $ownIp $env:COMPUTERNAME @() $null
        $r.flags += "selfDup"
        $results.Add($r)
    }

    $script:LastSeen = $seen
    $sorted = $results | Sort-Object @{ e = { $KindOrder[$_.kind] } }, @{ e = { if (Test-IPv4 $_.ip) { ConvertTo-UInt32 $_.ip } else { [uint32]::MaxValue } } }
    return [ordered]@{
        results = @($sorted)
        scanned = $targets.Count
        alive   = $seen.Count
        at      = (Get-Date).ToString("HH:mm:ss")
        subnet  = "{0}/{1}" -f (ConvertFrom-UInt32 ([uint32]((ConvertTo-UInt32 $ownIp) -band (Get-MaskUInt ([Math]::Max($own.PrefixLength, 24)))))), [Math]::Max($own.PrefixLength, 24)
    }
}

# ---------------------------------------------------- Free IP assign ----

function Invoke-Assign([int]$adapterIndex, $planIn) {
    $cfg = Get-Config $adapterIndex
    $own = $cfg.IPv4Address | Select-Object -First 1
    $used = New-Object 'System.Collections.Generic.HashSet[string]'
    [void]$used.Add($own.IPAddress)
    if ($cfg.IPv4DefaultGateway) { [void]$used.Add($cfg.IPv4DefaultGateway[0].NextHop) }
    foreach ($ip in $script:LastSeen.Keys) { [void]$used.Add($ip) }
    $plan = @($planIn)
    foreach ($p in $plan) { if ("$($p.ip)".Trim()) { [void]$used.Add("$($p.ip)".Trim()) } }

    $free = @(Get-SubnetHosts $own.IPAddress $own.PrefixLength | Select-Object -Skip ($FreeIpStart - 1) | Where-Object { -not $used.Contains($_) })
    $n = 0; $short = $false
    foreach ($p in $plan) {
        if ("$($p.ip)".Trim()) { continue }
        if (-not "$($p.name)$($p.mac)".Trim()) { continue }
        if ($n -ge $free.Count) { $short = $true; break }
        $p.ip = $free[$n]; $n++
    }
    return [ordered]@{ plan = $plan; assigned = $n; short = $short; scanned = ($script:LastSeen.Count -gt 0) }
}

# ------------------------------------------------------------- Set IP ----

function Invoke-SetIp($b) {
    if (-not $IsAdmin) { return @{ ok = $false; error = "notAdmin" } }
    $cfg = Get-Config ([int]$b.adapter)
    $own = $cfg.IPv4Address | Select-Object -First 1
    $idx = $cfg.InterfaceIndex

    if (-not $b.dhcp) {
        $ip = "$($b.ip)".Trim(); $gw = "$($b.gateway)".Trim()
        $prefix = Get-PrefixLength $b.mask
        $dns = @(@("$($b.dns1)".Trim(), "$($b.dns2)".Trim()) | Where-Object { $_ })
        if (-not (Test-IPv4 $ip)) { return @{ ok = $false; error = "badIp" } }
        if ($null -eq $prefix) { return @{ ok = $false; error = "badMask" } }
        if ($gw -and -not (Test-IPv4 $gw)) { return @{ ok = $false; error = "badGw" } }
        foreach ($d in $dns) { if (-not (Test-IPv4 $d)) { return @{ ok = $false; error = "badDns"; detail = $d } } }
        $mask = Get-MaskUInt $prefix
        if ($gw -and (((ConvertTo-UInt32 $ip) -band $mask) -ne ((ConvertTo-UInt32 $gw) -band $mask))) { return @{ ok = $false; error = "gwSubnet" } }
        if ($b.checkFree -and $ip -ne $own.IPAddress) {
            $h = [AvivNet]::Scan([string[]]@($ip), [bool[]]@($true), 1000)[0]
            if ($h.Alive -or $h.Mac) { return @{ ok = $false; error = "taken"; detail = "$($h.Mac)" } }
        }
    }

    try {
        Remove-NetRoute -InterfaceIndex $idx -DestinationPrefix "0.0.0.0/0" -Confirm:$false -ErrorAction SilentlyContinue
        if ($b.dhcp) {
            Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -PrefixOrigin Manual -ErrorAction SilentlyContinue |
                Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
            Set-NetIPInterface -InterfaceIndex $idx -Dhcp Enabled
            Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses
            ipconfig /renew "$($cfg.InterfaceAlias)" | Out-Null
            $mode = "DHCP"
        } else {
            Set-NetIPInterface -InterfaceIndex $idx -Dhcp Disabled
            Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
            $ipArgs = @{ InterfaceIndex = $idx; IPAddress = $ip; PrefixLength = $prefix; AddressFamily = "IPv4" }
            if ($gw) { $ipArgs.DefaultGateway = $gw }
            New-NetIPAddress @ipArgs | Out-Null
            if ($dns.Count) { Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses $dns }
            else { Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses }
            $mode = "$ip/$prefix"
        }
        Start-Sleep -Seconds 2
        return @{ ok = $true; mode = $mode }
    } catch {
        return @{ ok = $false; error = "failed"; detail = $_.Exception.Message }
    }
}

# ------------------------------------------------------ Device access ----

function Invoke-Ports([string]$ip) {
    if (-not (Test-IPv4 $ip)) { throw "כתובת לא תקינה" }
    $ports = [int[]]@($MgmtPorts.Keys)
    $open = [AvivNet]::Ports($ip, $ports, 700)
    $list = for ($i = 0; $i -lt $ports.Count; $i++) {
        [ordered]@{ port = $ports[$i]; service = $MgmtPorts[$ports[$i]]; open = $open[$i] }
    }
    $p = [AvivNet]::Probe($ip, 1000, $false)
    return [ordered]@{ ip = $ip; ports = @($list); alive = $p.Alive; rtt = $(if ($p.Alive) { [int]$p.Rtt } else { $null }) }
}

function Invoke-Open($b) {
    $ip = "$($b.ip)".Trim()
    if (-not (Test-IPv4 $ip)) { throw "כתובת לא תקינה" }
    $port = [int]$b.port
    switch ("$($b.kind)") {
        "http"   { Start-Process ("http://{0}{1}/" -f $ip, $(if ($port -and $port -ne 80) { ":$port" } else { "" })) }
        "https"  { Start-Process ("https://{0}{1}/" -f $ip, $(if ($port -and $port -ne 443) { ":$port" } else { "" })) }
        "rdp"    { Start-Process "mstsc.exe" -ArgumentList "/v:$ip$(if ($port -and $port -ne 3389) { ":$port" })" }
        "ssh"    {
            $user = "$($b.user)" -replace '[^A-Za-z0-9._\-]', ''
            $target = if ($user) { "$user@$ip" } else { $ip }
            Start-Process "cmd.exe" -ArgumentList "/k ssh $target$(if ($port -and $port -ne 22) { " -p $port" })"
        }
        "telnet" {
            if (-not (Get-Command telnet.exe -ErrorAction SilentlyContinue)) { return @{ ok = $false; error = "noTelnet" } }
            Start-Process "cmd.exe" -ArgumentList "/k telnet $ip$(if ($port -and $port -ne 23) { " $port" })"
        }
        "ping"   { Start-Process "cmd.exe" -ArgumentList "/k ping -t $ip" }
        "share"  { Start-Process "explorer.exe" -ArgumentList "\\$ip" }
        default  { throw "Unknown action" }
    }
    return @{ ok = $true }
}

# ------------------------------------------------------ File dialogs ----

function Invoke-Import {
    $owner = New-Owner
    try {
        $ofd = New-Object System.Windows.Forms.OpenFileDialog
        $ofd.Filter = "Excel / CSV|*.xlsx;*.xls;*.xlsm;*.csv|All files|*.*"
        $ofd.Title = "בחר קובץ: עמודות שם, סוג, MAC, IP, הערות (שורה ראשונה = כותרות)"
        if ($ofd.ShowDialog($owner) -ne "OK") { return @{ cancel = $true } }
        $path = $ofd.FileName
    } finally { $owner.Dispose() }
    try {
        $rows = if ($path -match '\.(xlsx|xls|xlsm)$') { @(Read-PlanExcel $path) } else { @(Read-PlanCsv $path) }
    } catch {
        return @{ error = "importFailed"; detail = $_.Exception.Message }
    }
    return [ordered]@{ plan = @($rows); file = (Split-Path $path -Leaf) }
}

function Invoke-Export($b) {
    $owner = New-Owner
    try {
        $sfd = New-Object System.Windows.Forms.SaveFileDialog
        $sfd.Filter = "CSV (Excel)|*.csv"
        $sfd.FileName = "AVIV_report_{0}_{1:yyyyMMdd_HHmm}.csv" -f $env:COMPUTERNAME, (Get-Date)
        $sfd.InitialDirectory = $Root
        if ($sfd.ShowDialog($owner) -ne "OK") { return @{ cancel = $true } }
        Write-Csv $sfd.FileName @($b.rows)
        return @{ ok = $true; path = $sfd.FileName }
    } finally { $owner.Dispose() }
}

function Invoke-Elevate($b) {
    if ($b.plan) { Save-Plan $b.plan }
    try {
        Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File `"$PSCommandPath`""
    } catch {
        return @{ ok = $false; error = "cancelled" }
    }
    $script:Quit = $true
    return @{ ok = $true }
}

# ------------------------------------------------------------- Server ----

function Send-Bytes($ctx, [int]$code, [byte[]]$bytes, [string]$type) {
    $res = $ctx.Response
    $res.StatusCode = $code
    $res.ContentType = $type
    $res.Headers["Cache-Control"] = "no-store"
    $res.ContentLength64 = $bytes.Length
    $res.OutputStream.Write($bytes, 0, $bytes.Length)
    $res.OutputStream.Close()
}

function Send-Json($ctx, $obj, [int]$code = 200) {
    $json = ConvertTo-Json -InputObject $obj -Depth 8 -Compress
    Send-Bytes $ctx $code ([Text.Encoding]::UTF8.GetBytes($json)) "application/json; charset=utf-8"
}

function Invoke-Request($ctx) {
    $req = $ctx.Request
    $path = $req.Url.AbsolutePath

    if ($req.HttpMethod -eq "GET" -and $path -eq "/") {
        Send-Bytes $ctx 200 ([IO.File]::ReadAllBytes($UiFile)) "text/html; charset=utf-8"
        return
    }
    if ($req.HttpMethod -ne "POST" -or -not $path.StartsWith("/api/")) {
        Send-Bytes $ctx 404 ([Text.Encoding]::UTF8.GetBytes("Not found")) "text/plain"
        return
    }
    # Every API call carries the per-run token, so other web pages cannot drive AVIV.
    $tok = $req.Headers["X-Aviv-Token"]
    if (-not $tok) { $tok = $req.QueryString["t"] }
    if ($tok -ne $Token) { Send-Json $ctx @{ error = "forbidden" } 403; return }

    $b = $null
    if ($req.HasEntityBody) {
        $sr = New-Object IO.StreamReader($req.InputStream, [Text.Encoding]::UTF8)
        $txt = $sr.ReadToEnd(); $sr.Close()
        if ($txt.Trim()) { $b = ConvertFrom-Json $txt }
    }

    $out =
        if     ($path -eq "/api/state")    { [ordered]@{ adapters = @(Get-Adapters); admin = $IsAdmin; computer = $env:COMPUTERNAME
                                                         plan = @(if (Test-Path -LiteralPath $PlanFile) { Read-PlanCsv $PlanFile }); freeStart = $FreeIpStart } }
        elseif ($path -eq "/api/adapters") { [ordered]@{ adapters = @(Get-Adapters) } }
        elseif ($path -eq "/api/plan")     { Save-Plan $b.plan; @{ ok = $true } }
        elseif ($path -eq "/api/scan")     { Invoke-Scan ([int]$b.adapter) $b.plan }
        elseif ($path -eq "/api/assign")   { Invoke-Assign ([int]$b.adapter) $b.plan }
        elseif ($path -eq "/api/setip")    { Invoke-SetIp $b }
        elseif ($path -eq "/api/ports")    { Invoke-Ports "$($b.ip)" }
        elseif ($path -eq "/api/open")     { Invoke-Open $b }
        elseif ($path -eq "/api/import")   { Invoke-Import }
        elseif ($path -eq "/api/export")   { Invoke-Export $b }
        elseif ($path -eq "/api/elevate")  { Invoke-Elevate $b }
        elseif ($path -eq "/api/ping")     { @{ ok = $true } }
        elseif ($path -eq "/api/bye")      { $script:ByeAt = (Get-Date).AddSeconds(6); @{ ok = $true } }
        else                               { $null }

    if ($null -eq $out) { Send-Json $ctx @{ error = "notFound" } 404 } else { Send-Json $ctx $out }
}

function Start-AppWindow([string]$url) {
    $candidates = @(
        "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
        "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
        "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
        "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe"
    )
    $browser = $candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
    if ($browser) {
        $profileDir = Join-Path $env:LOCALAPPDATA "AVIV\browser"
        Start-Process $browser -ArgumentList "--app=$url", "--window-size=1440,900", "--user-data-dir=`"$profileDir`"", "--no-first-run", "--no-default-browser-check"
    } else {
        Start-Process $url
    }
}

try {
    if (-not (Test-Path -LiteralPath $UiFile)) { throw "הקובץ AVIV.html חסר. שמור אותו באותה תיקייה עם AVIV.ps1." }

    $probe = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $probe.Start(); $port = $probe.LocalEndpoint.Port; $probe.Stop()
    $Token = [guid]::NewGuid().ToString("N")

    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add("http://localhost:$port/")
    $listener.Start()

    Start-AppWindow "http://localhost:$port/?t=$Token"

    # The page pings every 30 s and says goodbye when it closes. Exit shortly after goodbye
    # (a reload says goodbye too, then reconnects at once), or if it goes silent for 5 minutes.
    $script:Quit = $false
    $script:ByeAt = $null
    $lastSeen = (Get-Date).AddMinutes(1)
    while (-not $script:Quit) {
        $task = $listener.GetContextAsync()
        while (-not $task.Wait(500)) {
            $now = Get-Date
            if (($script:ByeAt -and $now -gt $script:ByeAt) -or ($now -gt $lastSeen.AddMinutes(5))) { $script:Quit = $true; break }
        }
        if ($script:Quit) { break }
        $ctx = $task.Result
        $lastSeen = Get-Date
        $script:ByeAt = $null
        try { Invoke-Request $ctx }
        catch {
            try { Send-Json $ctx @{ error = "server"; detail = $_.Exception.Message } 500 } catch { }
        }
    }
    $listener.Stop()
} catch {
    [System.Windows.Forms.MessageBox]::Show("AVIV לא הצליח לעלות:`r`n`r`n$($_.Exception.Message)", "AVIV",
        [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error) | Out-Null
    exit 1
}
