# Network diagnostics tool (Windows PowerShell 5.1+, no installation required).
# Run: right-click > "Run with PowerShell", or:
#   powershell -ExecutionPolicy Bypass -File .\Network_Diagnostics.ps1

$ErrorActionPreference = "Continue"

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$AppTitle = "Network diagnostics"
$TargetsFile = Join-Path $PSScriptRoot "network_targets.txt"
$DefaultTargets = @"
# One target per line: host or host:port. Lines starting with # are ignored.
# Examples:
# 192.168.1.100
# 192.168.1.100:502
google.com:443
"@

# ---------------------------------------------------------------- UI ----

$form = New-Object System.Windows.Forms.Form
$form.Text = $AppTitle
$form.Size = New-Object System.Drawing.Size(1000, 720)
$form.StartPosition = "CenterScreen"
$form.MinimumSize = New-Object System.Drawing.Size(800, 500)

$panelTop = New-Object System.Windows.Forms.Panel
$panelTop.Dock = "Top"
$panelTop.Height = 130

$lblTargets = New-Object System.Windows.Forms.Label
$lblTargets.Text = "Custom targets (host or host:port, one per line):"
$lblTargets.Location = New-Object System.Drawing.Point(10, 8)
$lblTargets.AutoSize = $true

$txtTargets = New-Object System.Windows.Forms.TextBox
$txtTargets.Multiline = $true
$txtTargets.ScrollBars = "Vertical"
$txtTargets.Location = New-Object System.Drawing.Point(10, 28)
$txtTargets.Size = New-Object System.Drawing.Size(420, 95)
$txtTargets.Font = New-Object System.Drawing.Font("Consolas", 9)
if (Test-Path -LiteralPath $TargetsFile) {
    $txtTargets.Text = [IO.File]::ReadAllText($TargetsFile)
} else {
    $txtTargets.Text = $DefaultTargets -replace "`r?`n", "`r`n"
}

function New-Button([string]$text, [int]$x, [int]$y) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $text
    $b.Location = New-Object System.Drawing.Point($x, $y)
    $b.Size = New-Object System.Drawing.Size(170, 34)
    $panelTop.Controls.Add($b)
    return $b
}

$btnRun    = New-Button "Run full diagnostics" 450 28
$btnScan   = New-Button "Scan local subnet"   630 28
$btnSave   = New-Button "Save report"          450 70
$btnClear  = New-Button "Clear"                630 70
$btnRun.Font = New-Object System.Drawing.Font($btnRun.Font, [System.Drawing.FontStyle]::Bold)

$lblStatus = New-Object System.Windows.Forms.Label
$lblStatus.Location = New-Object System.Drawing.Point(812, 36)
$lblStatus.Size = New-Object System.Drawing.Size(170, 60)
$lblStatus.Text = "Ready."

$panelTop.Controls.AddRange(@($lblTargets, $txtTargets, $lblStatus))

$out = New-Object System.Windows.Forms.RichTextBox
$out.Dock = "Fill"
$out.ReadOnly = $true
$out.BackColor = [System.Drawing.Color]::FromArgb(24, 24, 24)
$out.ForeColor = [System.Drawing.Color]::Gainsboro
$out.Font = New-Object System.Drawing.Font("Consolas", 10)
$out.WordWrap = $false

$form.Controls.Add($out)
$form.Controls.Add($panelTop)

# ----------------------------------------------------------- Output ----

$script:Summary = New-Object System.Collections.ArrayList

function Write-Out([string]$text, [string]$color = "Gainsboro") {
    $out.SelectionStart = $out.TextLength
    $out.SelectionLength = 0
    $out.SelectionColor = [System.Drawing.Color]::FromName($color)
    $out.AppendText($text + "`r`n")
    $out.SelectionColor = $out.ForeColor
    $out.ScrollToCaret()
    [System.Windows.Forms.Application]::DoEvents()
}

function Write-Header([string]$text) {
    Write-Out ""
    Write-Out ("=== " + $text + " " + ("=" * [Math]::Max(0, 60 - $text.Length))) "DeepSkyBlue"
}

function Write-Result([string]$name, [bool]$ok, [string]$detail = "", [switch]$Warn) {
    if ($ok) { $tag = "[ OK ]"; $color = "LimeGreen" }
    elseif ($Warn) { $tag = "[WARN]"; $color = "Gold" }
    else { $tag = "[FAIL]"; $color = "Tomato" }
    $line = "{0} {1,-34} {2}" -f $tag, $name, $detail
    Write-Out $line $color
    if (-not $ok) { [void]$script:Summary.Add($line) }
}

function Set-Status([string]$text) {
    $lblStatus.Text = $text
    [System.Windows.Forms.Application]::DoEvents()
}

function Set-Busy([bool]$busy) {
    foreach ($b in @($btnRun, $btnScan, $btnSave, $btnClear)) { $b.Enabled = -not $busy }
    $form.Cursor = if ($busy) { [System.Windows.Forms.Cursors]::WaitCursor } else { [System.Windows.Forms.Cursors]::Default }
}

# ----------------------------------------------------------- Probes ----

function Test-Ping([string]$target, [int]$count = 4, [int]$timeout = 1000) {
    $ping = New-Object System.Net.NetworkInformation.Ping
    $times = @()
    $lost = 0
    for ($i = 0; $i -lt $count; $i++) {
        try {
            $r = $ping.Send($target, $timeout)
            if ($r.Status -eq "Success") { $times += $r.RoundtripTime } else { $lost++ }
        } catch { $lost++ }
        [System.Windows.Forms.Application]::DoEvents()
    }
    $ping.Dispose()
    $avg = if ($times.Count) { [Math]::Round(($times | Measure-Object -Average).Average, 1) } else { $null }
    $max = if ($times.Count) { ($times | Measure-Object -Maximum).Maximum } else { $null }
    return [pscustomobject]@{ Sent = $count; Lost = $lost; Avg = $avg; Max = $max }
}

function Write-PingResult([string]$name, [string]$target) {
    $p = Test-Ping $target
    $loss = [Math]::Round(100 * $p.Lost / $p.Sent)
    if ($p.Lost -eq $p.Sent) {
        Write-Result $name $false "$target  no reply (100% loss)"
    } elseif ($p.Lost -gt 0 -or $p.Avg -gt 150) {
        Write-Result $name $false "$target  avg $($p.Avg) ms, max $($p.Max) ms, loss $loss%" -Warn
    } else {
        Write-Result $name $true "$target  avg $($p.Avg) ms, max $($p.Max) ms, loss 0%"
    }
}

function Test-TcpPort([string]$hostName, [int]$port, [int]$timeout = 2000) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $iar = $client.BeginConnect($hostName, $port, $null, $null)
        while (-not $iar.AsyncWaitHandle.WaitOne(50)) {
            [System.Windows.Forms.Application]::DoEvents()
            if ($sw.ElapsedMilliseconds -gt $timeout) { return $null }
        }
        $client.EndConnect($iar)
        return $sw.ElapsedMilliseconds
    } catch {
        return $null
    } finally {
        $client.Close()
    }
}

function Get-ActiveConfigs {
    try {
        return @(Get-NetIPConfiguration -ErrorAction Stop | Where-Object {
            $_.NetAdapter.Status -eq "Up" -and $_.IPv4Address
        })
    } catch {
        return @()
    }
}

# ------------------------------------------------------ Diagnostics ----

function Invoke-Diagnostics {
    $script:Summary.Clear()
    $started = Get-Date
    Write-Out ("Network diagnostics - {0:yyyy-MM-dd HH:mm:ss} - {1}" -f $started, $env:COMPUTERNAME) "White"

    # 1. Adapters
    Set-Status "Checking adapters..."
    Write-Header "Network adapters"
    try {
        $adapters = @(Get-NetAdapter -ErrorAction Stop | Sort-Object Status, Name)
        foreach ($a in $adapters) {
            $detail = "{0}  {1}  MAC {2}  {3}" -f $a.Status, $a.LinkSpeed, $a.MacAddress, $a.InterfaceDescription
            if ($a.Status -eq "Up") { Write-Out ("  [UP]   {0,-28} {1}" -f $a.Name, $detail) "LimeGreen" }
            else { Write-Out ("  [--]   {0,-28} {1}" -f $a.Name, $detail) "Gray" }
        }
        if (-not ($adapters | Where-Object Status -eq "Up")) {
            Write-Result "Active adapter" $false "No network adapter is connected (cable / Wi-Fi)."
        }
    } catch {
        Write-Result "Adapter list" $false $_.Exception.Message
    }

    # 2. IP configuration
    Set-Status "Reading IP configuration..."
    Write-Header "IP configuration"
    $configs = Get-ActiveConfigs
    $gateways = @()
    $dnsServers = @()
    foreach ($c in $configs) {
        $ip = $c.IPv4Address | Select-Object -First 1
        $gw = $c.IPv4DefaultGateway | Select-Object -First 1
        $dns = @($c.DNSServer | Where-Object AddressFamily -eq 2 | ForEach-Object { $_.ServerAddresses })
        $dhcp = (Get-NetIPInterface -InterfaceIndex $c.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp
        Write-Out ("  {0}" -f $c.InterfaceAlias) "White"
        Write-Out ("     IPv4     : {0}/{1}   (DHCP: {2})" -f $ip.IPAddress, $ip.PrefixLength, $dhcp)
        Write-Out ("     Gateway  : {0}" -f $(if ($gw) { $gw.NextHop } else { "(none)" }))
        Write-Out ("     DNS      : {0}" -f $(if ($dns) { $dns -join ", " } else { "(none)" }))
        if ($ip.IPAddress -like "169.254.*") {
            Write-Result "DHCP address" $false "$($c.InterfaceAlias) got APIPA 169.254.x.x - DHCP server not reachable."
        }
        if ($gw) { $gateways += $gw.NextHop }
        $dnsServers += $dns
    }
    if (-not $configs) { Write-Result "IPv4 configuration" $false "No active adapter with an IPv4 address." }
    $gateways = @($gateways | Select-Object -Unique)
    $dnsServers = @($dnsServers | Select-Object -Unique)

    # 3. Connectivity
    Set-Status "Pinging..."
    Write-Header "Connectivity (ping)"
    Write-PingResult "Loopback" "127.0.0.1"
    if ($gateways) {
        foreach ($g in $gateways) { Write-PingResult "Default gateway" $g }
    } else {
        Write-Result "Default gateway" $false "No default gateway configured." -Warn
    }
    Write-PingResult "Internet (Google DNS)" "8.8.8.8"
    Write-PingResult "Internet (Cloudflare DNS)" "1.1.1.1"

    # 4. DNS
    Set-Status "Testing DNS..."
    Write-Header "DNS resolution"
    foreach ($name in @("google.com", "microsoft.com")) {
        try {
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $addr = [System.Net.Dns]::GetHostAddresses($name) | Where-Object AddressFamily -eq "InterNetwork" | Select-Object -First 1
            Write-Result "Resolve $name" $true ("{0}  ({1} ms, system resolver)" -f $addr, $sw.ElapsedMilliseconds)
        } catch {
            Write-Result "Resolve $name" $false "System resolver failed: $($_.Exception.GetBaseException().Message)"
        }
    }
    foreach ($d in $dnsServers) {
        try {
            $r = Resolve-DnsName -Name "google.com" -Server $d -Type A -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object Type -eq "A" | Select-Object -First 1
            Write-Result "DNS server $d" $true "answers ($($r.IPAddress))"
        } catch {
            Write-Result "DNS server $d" $false "does not answer: $($_.Exception.Message)"
        }
    }

    # 5. Internet (HTTP / HTTPS)
    Set-Status "Testing web access..."
    Write-Header "Web access"
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $webTests = @(
        @{ Name = "HTTP (msftconnecttest)"; Url = "http://www.msftconnecttest.com/connecttest.txt"; Expect = "Microsoft Connect Test" },
        @{ Name = "HTTPS (google.com)";     Url = "https://www.google.com/generate_204"; Expect = $null }
    )
    foreach ($t in $webTests) {
        try {
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $resp = Invoke-WebRequest -Uri $t.Url -UseBasicParsing -TimeoutSec 8 -ErrorAction Stop
            $ms = $sw.ElapsedMilliseconds
            if ($t.Expect -and ($resp.Content -notmatch [regex]::Escape($t.Expect))) {
                Write-Result $t.Name $false "Unexpected content - captive portal or proxy?" -Warn
            } else {
                Write-Result $t.Name $true "HTTP $($resp.StatusCode)  ($ms ms)"
            }
        } catch {
            Write-Result $t.Name $false $_.Exception.Message
        }
    }
    try {
        $proxy = [System.Net.WebRequest]::GetSystemWebProxy().GetProxy([Uri]"https://www.google.com")
        if ($proxy.Host -ne "www.google.com") { Write-Out "  System proxy in use: $proxy" "Gold" }
    } catch {}

    # 6. Custom targets
    $targets = @($txtTargets.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith("#") })
    if ($targets) {
        Set-Status "Testing custom targets..."
        Write-Header "Custom targets"
        foreach ($t in $targets) {
            if ($t -match '^(?<h>[^:\s]+):(?<p>\d{1,5})$') {
                $h = $Matches.h; $p = [int]$Matches.p
                $ms = Test-TcpPort $h $p
                if ($null -ne $ms) { Write-Result "TCP $h`:$p" $true "port open ($ms ms)" }
                else { Write-Result "TCP $h`:$p" $false "port closed / filtered / host unreachable" }
            } else {
                Write-PingResult "Ping $t" $t
            }
        }
    }

    # 7. Summary
    Write-Header "Summary"
    if ($script:Summary.Count -eq 0) {
        Write-Out "  All checks passed." "LimeGreen"
    } else {
        Write-Out ("  {0} problem(s) found:" -f $script:Summary.Count) "Tomato"
        foreach ($s in $script:Summary) { Write-Out "  $s" "Tomato" }
        Write-Out ""
        Write-Out "  Hints:" "White"
        $text = $script:Summary -join "`n"
        if ($text -match "No network adapter|No active adapter") { Write-Out "  - Check the cable / Wi-Fi connection and that the adapter is enabled." }
        if ($text -match "APIPA") { Write-Out "  - Run 'ipconfig /renew', or set a static IP in the panel's subnet." }
        if ($text -match "Default gateway") { Write-Out "  - Gateway not reachable: check the switch / router, or the IP / subnet mask." }
        if ($text -match "Internet \(") { Write-Out "  - Gateway OK but no Internet: problem at the router / ISP / firewall." }
        if ($text -match "Resolve|DNS server") { Write-Out "  - Ping to 8.8.8.8 works but names don't resolve: set DNS to 8.8.8.8 / 1.1.1.1." }
        if ($text -match "TCP ") { Write-Out "  - Port closed: check the device is on, its IP / port, and the Windows / device firewall." }
    }
    Write-Out ("Finished in {0:N1} s." -f ((Get-Date) - $started).TotalSeconds) "Gray"
}

# ------------------------------------------------------ Subnet scan ----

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

function Invoke-SubnetScan {
    $configs = Get-ActiveConfigs
    if (-not $configs) { Write-Out "No active IPv4 adapter to scan from." "Tomato"; return }

    foreach ($c in $configs) {
        $ip = $c.IPv4Address | Select-Object -First 1
        if ($ip.IPAddress -like "169.254.*") { continue }
        # Large subnets are limited to the local /24 to keep the scan fast.
        $prefix = [Math]::Max([int]$ip.PrefixLength, 24)
        $mask = [uint32]([Math]::Pow(2, 32) - [Math]::Pow(2, 32 - $prefix))
        $network = (ConvertTo-UInt32 $ip.IPAddress) -band $mask
        $hostCount = [int]([Math]::Pow(2, 32 - $prefix) - 2)
        if ($hostCount -lt 1) { continue }

        Write-Header ("Subnet scan {0}/{1} on {2}" -f (ConvertFrom-UInt32 $network), $prefix, $c.InterfaceAlias)
        Set-Status "Scanning $hostCount addresses..."

        $tasks = @{}
        for ($i = 1; $i -le $hostCount; $i++) {
            $addr = ConvertFrom-UInt32 ([uint32]($network + $i))
            $p = New-Object System.Net.NetworkInformation.Ping
            $tasks[$addr] = @{ Ping = $p; Task = $p.SendPingAsync($addr, 1000) }
        }
        $deadline = (Get-Date).AddSeconds(5)
        while ((Get-Date) -lt $deadline -and ($tasks.Values | Where-Object { -not $_.Task.IsCompleted })) {
            Start-Sleep -Milliseconds 100
            [System.Windows.Forms.Application]::DoEvents()
        }

        # MAC addresses from the ARP / neighbor table, filled by the pings above.
        $macs = @{}
        Get-NetNeighbor -InterfaceIndex $c.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.LinkLayerAddress -and $_.LinkLayerAddress -ne "00-00-00-00-00-00" -and $_.State -notin @("Unreachable", "Incomplete") } |
            ForEach-Object { $macs[$_.IPAddress] = $_.LinkLayerAddress }

        $found = 0
        $sorted = $tasks.Keys | Sort-Object { ConvertTo-UInt32 $_ }
        foreach ($addr in $sorted) {
            $t = $tasks[$addr].Task
            $alive = $t.IsCompleted -and -not $t.IsFaulted -and $t.Result.Status -eq "Success"
            if ($alive -or $macs.ContainsKey($addr)) {
                $found++
                $rtt = if ($alive) { "{0,4} ms" -f $t.Result.RoundtripTime } else { "no ping" }
                $mac = if ($macs.ContainsKey($addr)) { $macs[$addr] } else { "" }
                $note = ""
                if ($addr -eq $ip.IPAddress) { $note = "(this PC)" }
                elseif ($c.IPv4DefaultGateway -and $addr -eq $c.IPv4DefaultGateway[0].NextHop) { $note = "(gateway)" }
                $color = if ($alive) { "LimeGreen" } else { "Gold" }
                Write-Out ("  {0,-16} {1,-8} {2,-18} {3}" -f $addr, $rtt, $mac, $note) $color
            }
            $tasks[$addr].Ping.Dispose()
        }
        Write-Out ("  {0} device(s) found. Devices that block ping but answer ARP are shown as 'no ping'." -f $found) "Gray"
    }
}

# ---------------------------------------------------------- Actions ----

$btnRun.Add_Click({
    Set-Busy $true
    try {
        [IO.File]::WriteAllText($TargetsFile, $txtTargets.Text)
        Invoke-Diagnostics
    } catch {
        Write-Out "Error: $($_.Exception.Message)" "Tomato"
    } finally {
        Set-Busy $false
        Set-Status "Done."
    }
})

$btnScan.Add_Click({
    Set-Busy $true
    try { Invoke-SubnetScan }
    catch { Write-Out "Error: $($_.Exception.Message)" "Tomato" }
    finally { Set-Busy $false; Set-Status "Done." }
})

$btnSave.Add_Click({
    if ($out.TextLength -eq 0) { Set-Status "Nothing to save."; return }
    $path = Join-Path $PSScriptRoot ("NetworkReport_{0}_{1:yyyyMMdd_HHmmss}.txt" -f $env:COMPUTERNAME, (Get-Date))
    [IO.File]::WriteAllText($path, $out.Text, [Text.Encoding]::UTF8)
    Set-Status "Saved: $(Split-Path $path -Leaf)"
    [System.Windows.Forms.MessageBox]::Show("Report saved:`r`n$path", $AppTitle) | Out-Null
})

$btnClear.Add_Click({ $out.Clear(); Set-Status "Ready." })

$form.Add_Shown({ $form.Activate() })
[void]$form.ShowDialog()
