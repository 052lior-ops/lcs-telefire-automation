# AVIV - ניהול כתובות IP ברשת: תוכנית כתובות, סריקה, פינג, איתור התנגשויות והגדרת IP.
# Windows PowerShell 5.1+, ללא התקנה. להפעלה: AVIV.bat (או קליק ימני > Run with PowerShell).
# הקובץ חייב להישמר כ-UTF-8 עם BOM, אחרת העברית תשתבש ב-PowerShell 5.1.

$ErrorActionPreference = "Continue"

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

Add-Type @"
using System;
using System.Net;
using System.Net.NetworkInformation;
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

    public static Task<AvivHost[]> ScanAsync(string[] ips, bool[] arp, int timeout) {
        int w, c;
        ThreadPool.GetMinThreads(out w, out c);
        if (w < 96) ThreadPool.SetMinThreads(96, c);
        return Task.Run(() => {
            AvivHost[] res = new AvivHost[ips.Length];
            ParallelOptions o = new ParallelOptions();
            o.MaxDegreeOfParallelism = 96;
            Parallel.For(0, ips.Length, o, i => { res[i] = Probe(ips[i], timeout, arp[i]); });
            return res;
        });
    }
}
"@

$AppTitle  = "AVIV - ניהול כתובות IP"
$PlanFile  = Join-Path $PSScriptRoot "aviv_plan.csv"
$FreeIpStart = 10          # הקצאה אוטומטית מתחילה מהכתובת ה-10 ברשת (x.x.x.10)
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$script:LastSeen = @{}     # ip -> host info from the last scan
$script:LastResults = @()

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

function Get-PrefixLength([string]$text) {
    $text = $text.Trim()
    if ($text -match '^\d{1,2}$' -and [int]$text -ge 1 -and [int]$text -le 32) { return [int]$text }
    if (Test-IPv4 $text) {
        $n = ConvertTo-UInt32 $text
        $bits = [Convert]::ToString([int64]$n, 2).PadLeft(32, '0')
        if ($bits -match '^1+0*$') { return ($bits.TrimEnd('0')).Length }
    }
    return $null
}

function Get-SubnetHosts([string]$ip, [int]$prefix) {
    # רשת גדולה מ-/24 נסרקת רק ב-254 הכתובות הסמוכות למחשב, כדי שהסריקה תהיה מהירה.
    $prefix = [Math]::Max($prefix, 24)
    $mask = [uint32]([Math]::Pow(2, 32) - [Math]::Pow(2, 32 - $prefix))
    $network = [uint32]((ConvertTo-UInt32 $ip) -band $mask)
    $count = [int]([Math]::Pow(2, 32 - $prefix) - 2)
    $list = New-Object System.Collections.Generic.List[string]
    for ($i = 1; $i -le $count; $i++) { $list.Add((ConvertFrom-UInt32 ([uint32]($network + $i)))) }
    return ,$list.ToArray()
}

function Wait-Task($task) {
    while (-not $task.IsCompleted) {
        Start-Sleep -Milliseconds 80
        [System.Windows.Forms.Application]::DoEvents()
    }
    if ($task.IsFaulted) { throw $task.Exception.GetBaseException() }
    return $task.Result
}

function Get-ActiveConfigs {
    try {
        return @(Get-NetIPConfiguration -ErrorAction Stop | Where-Object {
            $_.NetAdapter.Status -eq "Up" -and $_.IPv4Address
        })
    } catch { return @() }
}

function Show-Msg([string]$text, [string]$icon = "Information", [string]$buttons = "OK") {
    return [System.Windows.Forms.MessageBox]::Show($text, $AppTitle,
        [System.Windows.Forms.MessageBoxButtons]::$buttons,
        [System.Windows.Forms.MessageBoxIcon]::$icon,
        [System.Windows.Forms.MessageBoxDefaultButton]::Button1,
        [System.Windows.Forms.MessageBoxOptions]::RtlReading -bor [System.Windows.Forms.MessageBoxOptions]::RightAlign)
}

# ----------------------------------------------------------------- UI ----

$form = New-Object System.Windows.Forms.Form
$form.Text = $AppTitle
$form.Size = New-Object System.Drawing.Size(1200, 800)
$form.MinimumSize = New-Object System.Drawing.Size(900, 600)
$form.StartPosition = "CenterScreen"
$form.RightToLeft = "Yes"
$form.RightToLeftLayout = $true
$form.Font = New-Object System.Drawing.Font("Segoe UI", 9.5)

# Toolbar
$bar = New-Object System.Windows.Forms.FlowLayoutPanel
$bar.Dock = "Top"
$bar.Height = 48
$bar.Padding = New-Object System.Windows.Forms.Padding(6, 8, 6, 4)
$bar.WrapContents = $false

$lblAdapter = New-Object System.Windows.Forms.Label
$lblAdapter.Text = "כרטיס רשת:"
$lblAdapter.AutoSize = $true
$lblAdapter.Margin = New-Object System.Windows.Forms.Padding(3, 8, 3, 0)

$cmbAdapter = New-Object System.Windows.Forms.ComboBox
$cmbAdapter.DropDownStyle = "DropDownList"
$cmbAdapter.Width = 300

function New-ToolButton([string]$text, [int]$width = 120) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $text
    $b.Width = $width
    $b.Height = 30
    return $b
}

$btnScan    = New-ToolButton "▶  סרוק ובדוק" 150
$btnScan.Font = New-Object System.Drawing.Font($form.Font, [System.Drawing.FontStyle]::Bold)
$btnScan.BackColor = [System.Drawing.Color]::FromArgb(0, 120, 215)
$btnScan.ForeColor = [System.Drawing.Color]::White
$btnSetIp   = New-ToolButton "הגדר IP למחשב" 130
$btnRefresh = New-ToolButton "רענן כרטיסים" 110
$btnAdmin   = New-ToolButton "הפעל כמנהל" 110
$btnAdmin.Visible = -not $IsAdmin

$bar.Controls.AddRange(@($lblAdapter, $cmbAdapter, $btnRefresh, $btnScan, $btnSetIp, $btnAdmin))

# Split: plan (top) / results (bottom)
$split = New-Object System.Windows.Forms.SplitContainer
$split.Dock = "Fill"
$split.Orientation = "Horizontal"
$split.SplitterWidth = 6

function New-Grid {
    $g = New-Object System.Windows.Forms.DataGridView
    $g.Dock = "Fill"
    $g.AutoSizeColumnsMode = "Fill"
    $g.RowHeadersWidth = 30
    $g.BackgroundColor = [System.Drawing.Color]::White
    $g.SelectionMode = "FullRowSelect"
    return $g
}

# --- Plan section
$grpPlan = New-Object System.Windows.Forms.GroupBox
$grpPlan.Text = "תוכנית כתובות (שם, סוג, MAC, IP מתוכנן) - ניתן לערוך ישירות בטבלה"
$grpPlan.Dock = "Fill"

$planBar = New-Object System.Windows.Forms.FlowLayoutPanel
$planBar.Dock = "Bottom"
$planBar.Height = 40
$planBar.WrapContents = $false

$btnImport  = New-ToolButton "ייבוא מאקסל / CSV" 140
$btnSave    = New-ToolButton "שמור תוכנית" 110
$btnAssign  = New-ToolButton "הקצה כתובות פנויות" 150
$btnDelRow  = New-ToolButton "מחק שורות מסומנות" 150
$planBar.Controls.AddRange(@($btnImport, $btnSave, $btnAssign, $btnDelRow))

$gridPlan = New-Grid
$gridPlan.AllowUserToAddRows = $true
foreach ($c in @(@("Name", "שם ההתקן", 30), @("Type", "סוג", 15), @("MAC", "MAC", 20), @("IP", "IP מתוכנן", 15), @("Notes", "הערות", 20))) {
    $i = $gridPlan.Columns.Add($c[0], $c[1])
    $gridPlan.Columns[$i].FillWeight = $c[2]
}

$grpPlan.Controls.Add($gridPlan)
$grpPlan.Controls.Add($planBar)
$split.Panel1.Controls.Add($grpPlan)

# --- Results section
$grpRes = New-Object System.Windows.Forms.GroupBox
$grpRes.Text = "תוצאות סריקה"
$grpRes.Dock = "Fill"

$resBar = New-Object System.Windows.Forms.FlowLayoutPanel
$resBar.Dock = "Bottom"
$resBar.Height = 40
$resBar.WrapContents = $false
$btnAddUnknown = New-ToolButton "הוסף התקנים לא מוכרים לתוכנית" 230
$btnExport     = New-ToolButton "ייצוא דוח" 110
$resBar.Controls.AddRange(@($btnAddUnknown, $btnExport))

$lblSummary = New-Object System.Windows.Forms.Label
$lblSummary.Dock = "Top"
$lblSummary.Height = 26
$lblSummary.Font = New-Object System.Drawing.Font($form.Font, [System.Drawing.FontStyle]::Bold)
$lblSummary.Text = "לחץ על 'סרוק ובדוק' כדי להתחיל."

$gridRes = New-Grid
$gridRes.ReadOnly = $true
$gridRes.AllowUserToAddRows = $false
foreach ($c in @(@("Status", "סטטוס", 16), @("IP", "IP", 13), @("MAC", "MAC", 17), @("Name", "שם", 20), @("Rtt", "זמן תגובה", 9), @("Details", "פירוט", 35))) {
    $i = $gridRes.Columns.Add($c[0], $c[1])
    $gridRes.Columns[$i].FillWeight = $c[2]
}

$grpRes.Controls.Add($gridRes)
$grpRes.Controls.Add($lblSummary)
$grpRes.Controls.Add($resBar)
$split.Panel2.Controls.Add($grpRes)

$status = New-Object System.Windows.Forms.StatusStrip
$statusLbl = New-Object System.Windows.Forms.ToolStripStatusLabel
$statusLbl.Spring = $true
$statusLbl.TextAlign = "MiddleRight"
$adminLbl = New-Object System.Windows.Forms.ToolStripStatusLabel
$adminLbl.Text = if ($IsAdmin) { "מצב מנהל ✔" } else { "ללא הרשאות מנהל - הגדרת IP ואיתור התנגשויות מוגבלים" }
[void]$status.Items.Add($statusLbl)
[void]$status.Items.Add($adminLbl)

$form.Controls.Add($split)
$form.Controls.Add($bar)
$form.Controls.Add($status)

function Set-Status([string]$text) {
    $statusLbl.Text = $text
    [System.Windows.Forms.Application]::DoEvents()
}

function Set-Busy([bool]$busy) {
    foreach ($b in @($btnScan, $btnSetIp, $btnRefresh, $btnImport, $btnSave, $btnAssign, $btnDelRow, $btnAddUnknown, $btnExport)) {
        $b.Enabled = -not $busy
    }
    $form.UseWaitCursor = $busy
    [System.Windows.Forms.Application]::DoEvents()
}

# ----------------------------------------------------------- Adapters ----

$script:Configs = @()

function Update-Adapters {
    $script:Configs = Get-ActiveConfigs
    $cmbAdapter.Items.Clear()
    foreach ($c in $script:Configs) {
        $ip = $c.IPv4Address | Select-Object -First 1
        [void]$cmbAdapter.Items.Add(("{0}  -  {1}/{2}" -f $c.InterfaceAlias, $ip.IPAddress, $ip.PrefixLength))
    }
    if ($cmbAdapter.Items.Count -gt 0) { $cmbAdapter.SelectedIndex = 0 }
    else { Set-Status "לא נמצא כרטיס רשת מחובר עם כתובת IPv4." }
}

function Get-SelectedConfig {
    if ($cmbAdapter.SelectedIndex -lt 0) { return $null }
    return $script:Configs[$cmbAdapter.SelectedIndex]
}

# --------------------------------------------------------------- Plan ----

function Get-PlanRows {
    $rows = @()
    foreach ($r in $gridPlan.Rows) {
        if ($r.IsNewRow) { continue }
        $v = { param($n) $x = $r.Cells[$n].Value; if ($null -eq $x) { "" } else { ([string]$x).Trim() } }
        $o = [pscustomobject]@{
            Row = $r; Name = (& $v "Name"); Type = (& $v "Type"); MAC = (& $v "MAC"); IP = (& $v "IP"); Notes = (& $v "Notes")
        }
        if ($o.Name -or $o.MAC -or $o.IP) { $rows += $o }
    }
    return $rows
}

function Add-PlanRow([string]$name, [string]$type, [string]$mac, [string]$ip, [string]$notes) {
    [void]$gridPlan.Rows.Add($name, $type, $mac, $ip, $notes)
}

function Import-Plan([string]$path) {
    $records = @()
    if ($path -match '\.xlsx?$|\.xlsm$') {
        $excel = $null; $wb = $null
        try {
            $excel = New-Object -ComObject Excel.Application
            $excel.Visible = $false; $excel.DisplayAlerts = $false
            $wb = $excel.Workbooks.Open($path, 0, $true)
            $ws = $wb.Worksheets.Item(1)
            $n = $ws.UsedRange.Rows.Count
            for ($r = 2; $r -le $n; $r++) {
                $vals = 1..5 | ForEach-Object { [string]$ws.Cells.Item($r, $_).Value2 }
                $records += ,$vals
            }
        } catch {
            Show-Msg "לא ניתן לפתוח את קובץ האקסל (האם Excel מותקן?).`r`nאפשר לשמור אותו כ-CSV ולייבא.`r`n`r`n$($_.Exception.Message)" "Warning" | Out-Null
            return
        } finally {
            if ($wb) { $wb.Close($false); [void][Runtime.InteropServices.Marshal]::ReleaseComObject($wb) }
            if ($excel) { $excel.Quit(); [void][Runtime.InteropServices.Marshal]::ReleaseComObject($excel) }
        }
    } else {
        # עמודות לפי הסדר: שם, סוג, MAC, IP, הערות. השורה הראשונה היא כותרות.
        foreach ($o in (Import-Csv -LiteralPath $path -Encoding UTF8)) {
            $vals = @($o.PSObject.Properties | ForEach-Object { [string]$_.Value })
            while ($vals.Count -lt 5) { $vals += "" }
            $records += ,$vals
        }
    }
    $gridPlan.Rows.Clear()
    foreach ($v in $records) {
        if (($v -join "").Trim()) { Add-PlanRow $v[0] $v[1] $v[2] $v[3] $v[4] }
    }
    Set-Status ("יובאו {0} התקנים מ-{1}" -f $gridPlan.Rows.Count, (Split-Path $path -Leaf))
}

function Save-Plan([string]$path = $PlanFile) {
    $gridPlan.EndEdit() | Out-Null
    Get-PlanRows | Select-Object Name, Type, MAC, IP, Notes |
        Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8
    Set-Status "התוכנית נשמרה: $path"
}

# --------------------------------------------------------------- Scan ----

$StatusInfo = @{
    Conflict = @{ Text = "התנגשות IP";          Color = [System.Drawing.Color]::FromArgb(255, 110, 110); Order = 0 }
    Taken    = @{ Text = "IP תפוס ע""י אחר";     Color = [System.Drawing.Color]::FromArgb(255, 150, 130); Order = 1 }
    PlanErr  = @{ Text = "שגיאה בתוכנית";       Color = [System.Drawing.Color]::Plum;                    Order = 2 }
    WrongIp  = @{ Text = "כתובת שגויה";          Color = [System.Drawing.Color]::FromArgb(255, 205, 140); Order = 3 }
    Offline  = @{ Text = "לא עונה";              Color = [System.Drawing.Color]::FromArgb(250, 200, 200); Order = 4 }
    Unknown  = @{ Text = "לא בתוכנית";           Color = [System.Drawing.Color]::FromArgb(255, 245, 170); Order = 5 }
    OK       = @{ Text = "תקין";                 Color = [System.Drawing.Color]::FromArgb(190, 240, 190); Order = 6 }
    Self     = @{ Text = "המחשב הזה";            Color = [System.Drawing.Color]::FromArgb(190, 220, 255); Order = 7 }
    Gateway  = @{ Text = "Gateway (נתב)";        Color = [System.Drawing.Color]::FromArgb(200, 240, 250); Order = 8 }
}

function New-Result([string]$kind, [string]$ip, [string]$mac, [string]$name, $rtt, [string]$details) {
    $rttText = if ($null -ne $rtt) { "$rtt ms" } else { "" }
    return [pscustomobject]@{ Kind = $kind; IP = $ip; MAC = $mac; Name = $name; Rtt = $rttText; Details = $details }
}

function Invoke-Scan {
    $cfg = Get-SelectedConfig
    if (-not $cfg) { Show-Msg "בחר כרטיס רשת מחובר." "Warning" | Out-Null; return }
    $gridPlan.EndEdit() | Out-Null

    $own = $cfg.IPv4Address | Select-Object -First 1
    $ownIp = $own.IPAddress
    $gwIp = if ($cfg.IPv4DefaultGateway) { $cfg.IPv4DefaultGateway[0].NextHop } else { $null }
    $plan = @(Get-PlanRows)
    $results = New-Object System.Collections.Generic.List[object]

    # ---- בדיקות תקינות התוכנית
    $badRows = @{}
    $byIp = @{}; $byMac = @{}
    foreach ($p in $plan) {
        $errs = @()
        if ($p.IP -and -not (Test-IPv4 $p.IP)) { $errs += "IP לא תקין" }
        $m = Format-Mac $p.MAC
        if ($null -eq $m) { $errs += "MAC לא תקין" } else { $p.MAC = $m }
        if (-not $p.IP -and -not $p.MAC) { $errs += "חסר IP ו-MAC" }
        if ($p.IP -and $p.IP -eq $ownIp) { $errs += "זו הכתובת של המחשב הזה" }
        if ($errs) { $badRows[$p.Row.Index] = $errs -join ", " }
        if ($p.IP -and (Test-IPv4 $p.IP)) { if (-not $byIp[$p.IP]) { $byIp[$p.IP] = @() }; $byIp[$p.IP] += $p }
        if ($p.MAC) { if (-not $byMac[$p.MAC]) { $byMac[$p.MAC] = @() }; $byMac[$p.MAC] += $p }
    }
    foreach ($k in $byIp.Keys) { if ($byIp[$k].Count -gt 1) { foreach ($p in $byIp[$k]) { $badRows[$p.Row.Index] = (@($badRows[$p.Row.Index], "אותו IP מופיע $($byIp[$k].Count) פעמים בתוכנית") | Where-Object { $_ }) -join ", " } } }
    foreach ($k in $byMac.Keys) { if ($byMac[$k].Count -gt 1) { foreach ($p in $byMac[$k]) { $badRows[$p.Row.Index] = (@($badRows[$p.Row.Index], "אותו MAC מופיע $($byMac[$k].Count) פעמים בתוכנית") | Where-Object { $_ }) -join ", " } } }

    # ---- רשימת כתובות לסריקה: כל הרשת המקומית + כתובות מהתוכנית
    $local = Get-SubnetHosts $ownIp $own.PrefixLength
    $localSet = New-Object 'System.Collections.Generic.HashSet[string]' (,[string[]]$local)
    $targets = New-Object System.Collections.Generic.List[string]
    $targets.AddRange([string[]]$local)
    foreach ($ip in $byIp.Keys) { if (-not $localSet.Contains($ip)) { $targets.Add($ip) } }
    $arpFlags = [bool[]]@($targets | ForEach-Object { $localSet.Contains($_) })

    Set-Status ("סורק {0} כתובות... (בערך 15-30 שניות)" -f $targets.Count)
    $first = Wait-Task ([AvivNet]::ScanAsync($targets.ToArray(), $arpFlags, 800))

    $seen = @{}
    foreach ($h in $first) {
        if ($h.Alive -or $h.Mac) {
            $set = New-Object 'System.Collections.Generic.HashSet[string]'
            if ($h.Mac) { [void]$set.Add($h.Mac) }
            $seen[$h.Ip] = @{ Alive = $h.Alive; Rtt = $(if ($h.Alive) { $h.Rtt } else { $null }); Macs = $set }
        }
    }

    # ---- סבבים נוספים לאיתור התנגשויות: אם שני התקנים עונים לאותו IP, ה-MAC שמתקבל מתחלף בין סבבים.
    $arpTargets = [string[]]@($seen.Keys | Where-Object { $_ -ne $ownIp -and $localSet.Contains($_) })
    if ($arpTargets.Count -gt 0) {
        for ($round = 2; $round -le 3; $round++) {
            Set-Status "בודק התנגשויות (סבב $round מתוך 3)..."
            if ($IsAdmin) {
                Remove-NetNeighbor -InterfaceIndex $cfg.InterfaceIndex -AddressFamily IPv4 -State Reachable, Stale, Delay, Probe `
                    -Confirm:$false -ErrorAction SilentlyContinue
            }
            $again = Wait-Task ([AvivNet]::ScanAsync($arpTargets, [bool[]]@($arpTargets | ForEach-Object { $true }), 400))
            foreach ($h in $again) {
                if ($h.Mac) { [void]$seen[$h.Ip].Macs.Add($h.Mac) }
                if ($h.Alive -and -not $seen[$h.Ip].Alive) { $seen[$h.Ip].Alive = $true; $seen[$h.Ip].Rtt = $h.Rtt }
            }
        }
    }

    # Windows מסמן כתובת כפולה של המחשב עצמו
    $dupSelf = Get-NetIPAddress -InterfaceIndex $cfg.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object AddressState -eq "Duplicate"

    $macAt = @{}   # mac -> list of IPs where it was seen
    foreach ($ip in $seen.Keys) { foreach ($m in $seen[$ip].Macs) { if (-not $macAt[$m]) { $macAt[$m] = @() }; $macAt[$m] += $ip } }

    # ---- ניתוח שורות התוכנית
    $explained = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($p in $plan) {
        $s = if ($p.IP) { $seen[$p.IP] } else { $null }
        $macs = if ($s) { @($s.Macs) } else { @() }
        $rtt = if ($s) { $s.Rtt } else { $null }
        $macShown = if ($macs) { $macs -join " / " } else { $p.MAC }
        if ($p.IP) { [void]$explained.Add($p.IP) }

        if ($badRows.ContainsKey($p.Row.Index)) {
            $results.Add((New-Result "PlanErr" $p.IP $p.MAC $p.Name $rtt $badRows[$p.Row.Index])); continue
        }
        if ($macs.Count -gt 1) {
            $results.Add((New-Result "Conflict" $p.IP $macShown $p.Name $rtt "כמה התקנים עונים לאותה כתובת (MAC שונים). יש לנתק אחד מהם ולשנות לו IP.")); continue
        }
        if ($p.MAC) {
            $where = @($macAt[$p.MAC] | Where-Object { $_ -ne $p.IP })
            foreach ($w in $where) { [void]$explained.Add($w) }
            if ($macs.Count -eq 1 -and $macs[0] -eq $p.MAC) {
                $results.Add((New-Result "OK" $p.IP $p.MAC $p.Name $rtt $(if ($s.Alive) { "" } else { "עונה ל-ARP אבל חוסם פינג" })))
            } elseif ($macs.Count -eq 1) {
                $extra = if ($where) { " ההתקן עצמו נמצא בכתובת $($where -join ', ')." } else { " ההתקן עצמו לא נמצא ברשת." }
                $results.Add((New-Result "Taken" $p.IP $macShown $p.Name $rtt ("הכתובת תפוסה ע""י התקן אחר (MAC $($macs[0]))." + $extra)))
            } elseif ($where) {
                $results.Add((New-Result "WrongIp" $p.IP $p.MAC $p.Name $null ("ההתקן נמצא בכתובת $($where -join ', ') במקום $($p.IP).")))
            } elseif ($s -and $s.Alive) {
                $results.Add((New-Result "OK" $p.IP $p.MAC $p.Name $rtt "עונה לפינג (מחוץ לרשת המקומית - MAC לא נבדק)"))
            } elseif ($p.IP) {
                $results.Add((New-Result "Offline" $p.IP $p.MAC $p.Name $null "לא עונה. בדוק חשמל, כבל, ושהכתובת הוגדרה בהתקן."))
            } else {
                $results.Add((New-Result "Offline" "" $p.MAC $p.Name $null "ה-MAC לא נמצא ברשת, ואין IP מתוכנן."))
            }
        } else {
            if ($s) {
                $d = if ($macs) { "תקין. מומלץ להוסיף לתוכנית את ה-MAC $($macs[0]) כדי לזהות התנגשויות." } else { "עונה לפינג." }
                $results.Add((New-Result "OK" $p.IP $macShown $p.Name $rtt $d))
            } else {
                $results.Add((New-Result "Offline" $p.IP "" $p.Name $null "לא עונה. בדוק חשמל, כבל, ושהכתובת הוגדרה בהתקן."))
            }
        }
    }

    # ---- התקנים שנמצאו ולא מופיעים בתוכנית
    foreach ($ip in $seen.Keys) {
        if ($explained.Contains($ip)) { continue }
        $s = $seen[$ip]
        $macs = @($s.Macs)
        $macShown = $macs -join " / "
        if ($ip -eq $ownIp) {
            $d = if ($dupSelf) { "Windows מדווח שהכתובת של המחשב הזה כפולה ברשת!" } else { $cfg.InterfaceAlias }
            $results.Add((New-Result $(if ($dupSelf) { "Conflict" } else { "Self" }) $ip $macShown $env:COMPUTERNAME $null $d))
        } elseif ($macs.Count -gt 1) {
            $results.Add((New-Result "Conflict" $ip $macShown "" $s.Rtt "כמה התקנים עונים לאותה כתובת (MAC שונים)."))
        } elseif ($ip -eq $gwIp) {
            $results.Add((New-Result "Gateway" $ip $macShown "" $s.Rtt ""))
        } else {
            $d = if ($s.Alive) { "" } else { "עונה ל-ARP אבל חוסם פינג" }
            $results.Add((New-Result "Unknown" $ip $macShown "" $s.Rtt $d))
        }
    }
    if ($dupSelf -and -not ($results | Where-Object { $_.IP -eq $ownIp })) {
        $results.Add((New-Result "Conflict" $ownIp "" $env:COMPUTERNAME $null "Windows מדווח שהכתובת של המחשב הזה כפולה ברשת!"))
    }

    $script:LastSeen = $seen
    $script:LastResults = @($results | Sort-Object @{ e = { $StatusInfo[$_.Kind].Order } }, @{ e = { if (Test-IPv4 $_.IP) { ConvertTo-UInt32 $_.IP } else { [uint32]::MaxValue } } })
    Show-Results
    Set-Status ("הסריקה הסתיימה {0:HH:mm:ss}. נסרקו {1} כתובות, נמצאו {2} התקנים פעילים." -f (Get-Date), $targets.Count, $seen.Count)
}

function Show-Results {
    $gridRes.Rows.Clear()
    $counts = @{}
    foreach ($r in $script:LastResults) {
        $info = $StatusInfo[$r.Kind]
        $i = $gridRes.Rows.Add($info.Text, $r.IP, $r.MAC, $r.Name, $r.Rtt, $r.Details)
        $gridRes.Rows[$i].DefaultCellStyle.BackColor = $info.Color
        $counts[$r.Kind] = 1 + [int]$counts[$r.Kind]
    }
    $parts = foreach ($k in @("Conflict", "Taken", "PlanErr", "WrongIp", "Offline", "Unknown", "OK")) {
        if ($counts[$k]) { "{0}: {1}" -f $StatusInfo[$k].Text, $counts[$k] }
    }
    $problems = 0
    foreach ($k in @("Conflict", "Taken", "PlanErr", "WrongIp", "Offline")) { $problems += [int]$counts[$k] }
    $lblSummary.Text = if ($problems -eq 0) { "✔ אין בעיות.   " + ($parts -join "   |   ") } else { "⚠ $problems בעיות.   " + ($parts -join "   |   ") }
    $lblSummary.ForeColor = if ($problems -eq 0) { [System.Drawing.Color]::DarkGreen } else { [System.Drawing.Color]::DarkRed }
}

# -------------------------------------------------- Free IP allocation ----

function Invoke-AssignFree {
    $cfg = Get-SelectedConfig
    if (-not $cfg) { Show-Msg "בחר כרטיס רשת מחובר." "Warning" | Out-Null; return }
    if ($script:LastSeen.Count -eq 0) {
        if ((Show-Msg "עדיין לא בוצעה סריקה, ולכן אי אפשר לדעת אילו כתובות תפוסות בפועל.`r`nלסרוק עכשיו?" "Question" "YesNo") -eq "Yes") {
            Invoke-Scan
        }
    }
    $own = $cfg.IPv4Address | Select-Object -First 1
    $used = New-Object 'System.Collections.Generic.HashSet[string]'
    [void]$used.Add($own.IPAddress)
    if ($cfg.IPv4DefaultGateway) { [void]$used.Add($cfg.IPv4DefaultGateway[0].NextHop) }
    foreach ($ip in $script:LastSeen.Keys) { [void]$used.Add($ip) }
    $plan = @(Get-PlanRows)
    foreach ($p in $plan) { if ($p.IP) { [void]$used.Add($p.IP) } }

    $free = @(Get-SubnetHosts $own.IPAddress $own.PrefixLength | Select-Object -Skip ($FreeIpStart - 1) | Where-Object { -not $used.Contains($_) })
    $n = 0
    foreach ($p in $plan) {
        if ($p.IP) { continue }
        if ($n -ge $free.Count) { Show-Msg "אין מספיק כתובות פנויות ברשת." "Warning" | Out-Null; break }
        $p.Row.Cells["IP"].Value = $free[$n]
        $n++
    }
    Set-Status $(if ($n) { "הוקצו $n כתובות פנויות. אל תשכח לשמור את התוכנית." } else { "אין שורות בלי IP בתוכנית." })
}

# ---------------------------------------------------- Set this PC IP ----

function Show-SetIpDialog {
    $cfg = Get-SelectedConfig
    if (-not $cfg) { Show-Msg "בחר כרטיס רשת מחובר." "Warning" | Out-Null; return }
    if (-not $IsAdmin) {
        if ((Show-Msg "שינוי כתובת IP דורש הרשאות מנהל.`r`nלהפעיל מחדש את AVIV כמנהל?" "Question" "YesNo") -eq "Yes") { Restart-AsAdmin }
        return
    }
    $own = $cfg.IPv4Address | Select-Object -First 1
    $iface = Get-NetIPInterface -InterfaceIndex $cfg.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    $dns = @($cfg.DNSServer | Where-Object AddressFamily -eq 2 | ForEach-Object { $_.ServerAddresses })

    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = "הגדרת IP - $($cfg.InterfaceAlias)"
    $dlg.Size = New-Object System.Drawing.Size(420, 380)
    $dlg.StartPosition = "CenterParent"
    $dlg.FormBorderStyle = "FixedDialog"
    $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    $dlg.RightToLeft = "Yes"; $dlg.RightToLeftLayout = $true
    $dlg.Font = $form.Font

    $rbDhcp = New-Object System.Windows.Forms.RadioButton
    $rbDhcp.Text = "קבל כתובת אוטומטית (DHCP)"
    $rbDhcp.Location = New-Object System.Drawing.Point(20, 15); $rbDhcp.AutoSize = $true
    $rbStatic = New-Object System.Windows.Forms.RadioButton
    $rbStatic.Text = "כתובת קבועה (סטטית)"
    $rbStatic.Location = New-Object System.Drawing.Point(20, 42); $rbStatic.AutoSize = $true
    $dlg.Controls.AddRange(@($rbDhcp, $rbStatic))

    $fields = @{}
    $y = 80
    foreach ($f in @(@("IP", "כתובת IP:", $own.IPAddress),
                     @("Mask", "מסכת רשת:", (ConvertFrom-UInt32 ([uint32]([Math]::Pow(2, 32) - [Math]::Pow(2, 32 - $own.PrefixLength))))),
                     @("Gw", "Gateway:", $(if ($cfg.IPv4DefaultGateway) { $cfg.IPv4DefaultGateway[0].NextHop } else { "" })),
                     @("Dns1", "DNS ראשי:", $(if ($dns.Count -gt 0) { $dns[0] } else { "" })),
                     @("Dns2", "DNS משני:", $(if ($dns.Count -gt 1) { $dns[1] } else { "" })))) {
        $l = New-Object System.Windows.Forms.Label
        $l.Text = $f[1]; $l.Location = New-Object System.Drawing.Point(20, ($y + 3)); $l.Width = 100
        $t = New-Object System.Windows.Forms.TextBox
        $t.Location = New-Object System.Drawing.Point(130, $y); $t.Width = 240; $t.Text = $f[2]
        $t.RightToLeft = "No"
        $dlg.Controls.AddRange(@($l, $t))
        $fields[$f[0]] = $t
        $y += 34
    }

    $chkFree = New-Object System.Windows.Forms.CheckBox
    $chkFree.Text = "בדוק שהכתובת פנויה לפני השינוי"
    $chkFree.Checked = $true; $chkFree.AutoSize = $true
    $chkFree.Location = New-Object System.Drawing.Point(20, ($y + 4))
    $dlg.Controls.Add($chkFree)

    $btnOk = New-Object System.Windows.Forms.Button
    $btnOk.Text = "החל"; $btnOk.Size = New-Object System.Drawing.Size(100, 32)
    $btnOk.Location = New-Object System.Drawing.Point(20, ($y + 40))
    $btnCancel = New-Object System.Windows.Forms.Button
    $btnCancel.Text = "ביטול"; $btnCancel.Size = New-Object System.Drawing.Size(100, 32)
    $btnCancel.Location = New-Object System.Drawing.Point(130, ($y + 40))
    $btnCancel.DialogResult = "Cancel"
    $dlg.Controls.AddRange(@($btnOk, $btnCancel))
    $dlg.CancelButton = $btnCancel

    $toggle = { foreach ($t in $fields.Values) { $t.Enabled = $rbStatic.Checked } }
    $rbStatic.Add_CheckedChanged($toggle)
    if ($iface -and $iface.Dhcp -eq "Enabled") { $rbDhcp.Checked = $true } else { $rbStatic.Checked = $true }
    & $toggle

    $btnOk.Add_Click({
        if ($rbStatic.Checked) {
            $ip = $fields.IP.Text.Trim(); $gw = $fields.Gw.Text.Trim()
            $prefix = Get-PrefixLength $fields.Mask.Text
            $dnsList = @($fields.Dns1.Text.Trim(), $fields.Dns2.Text.Trim()) | Where-Object { $_ }
            if (-not (Test-IPv4 $ip)) { Show-Msg "כתובת IP לא תקינה." "Warning" | Out-Null; return }
            if ($null -eq $prefix) { Show-Msg "מסכת רשת לא תקינה (למשל 255.255.255.0 או 24)." "Warning" | Out-Null; return }
            if ($gw -and -not (Test-IPv4 $gw)) { Show-Msg "Gateway לא תקין." "Warning" | Out-Null; return }
            foreach ($d in $dnsList) { if (-not (Test-IPv4 $d)) { Show-Msg "DNS לא תקין: $d" "Warning" | Out-Null; return } }
            if ($gw) {
                $mask = [uint32]([Math]::Pow(2, 32) - [Math]::Pow(2, 32 - $prefix))
                if (((ConvertTo-UInt32 $ip) -band $mask) -ne ((ConvertTo-UInt32 $gw) -band $mask)) {
                    Show-Msg "ה-Gateway לא נמצא באותה רשת כמו כתובת ה-IP." "Warning" | Out-Null; return
                }
            }
            if ($chkFree.Checked -and $ip -ne $own.IPAddress) {
                Set-Status "בודק שהכתובת $ip פנויה..."
                $h = Wait-Task ([AvivNet]::ScanAsync([string[]]@($ip), [bool[]]@($true), 1000))
                if ($h[0].Alive -or $h[0].Mac) {
                    $who = if ($h[0].Mac) { " (MAC $($h[0].Mac))" } else { "" }
                    Show-Msg "הכתובת $ip כבר תפוסה ע""י התקן אחר$who.`r`nבחר כתובת אחרת." "Warning" | Out-Null
                    Set-Status "הכתובת $ip תפוסה."
                    return
                }
            }
        }
        $dlg.Tag = @{ Dhcp = $rbDhcp.Checked; IP = $fields.IP.Text.Trim(); Prefix = (Get-PrefixLength $fields.Mask.Text)
                      Gw = $fields.Gw.Text.Trim(); Dns = @(@($fields.Dns1.Text.Trim(), $fields.Dns2.Text.Trim()) | Where-Object { $_ }) }
        $dlg.DialogResult = "OK"
        $dlg.Close()
    })

    if ($dlg.ShowDialog($form) -ne "OK") { return }
    $s = $dlg.Tag
    $idx = $cfg.InterfaceIndex
    Set-Status "מחיל הגדרות..."
    try {
        Remove-NetRoute -InterfaceIndex $idx -DestinationPrefix "0.0.0.0/0" -Confirm:$false -ErrorAction SilentlyContinue
        if ($s.Dhcp) {
            Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -PrefixOrigin Manual -ErrorAction SilentlyContinue |
                Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
            Set-NetIPInterface -InterfaceIndex $idx -Dhcp Enabled -ErrorAction Stop
            Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses -ErrorAction Stop
            Set-Status "מבקש כתובת מ-DHCP..."
            ipconfig /renew "$($cfg.InterfaceAlias)" | Out-Null
        } else {
            Set-NetIPInterface -InterfaceIndex $idx -Dhcp Disabled -ErrorAction Stop
            Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
            $ipArgs = @{ InterfaceIndex = $idx; IPAddress = $s.IP; PrefixLength = $s.Prefix; AddressFamily = "IPv4"; ErrorAction = "Stop" }
            if ($s.Gw) { $ipArgs.DefaultGateway = $s.Gw }
            New-NetIPAddress @ipArgs | Out-Null
            if ($s.Dns.Count) { Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses $s.Dns -ErrorAction Stop }
            else { Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses -ErrorAction Stop }
        }
        Start-Sleep -Seconds 2
        Update-Adapters
        $mode = if ($s.Dhcp) { "DHCP" } else { "$($s.IP)/$($s.Prefix)" }
        Set-Status "הכתובת עודכנה: $mode"
        Show-Msg "ההגדרות הוחלו בהצלחה ($mode)." | Out-Null
    } catch {
        Set-Status "שגיאה בהגדרת IP."
        Show-Msg "שגיאה בהגדרת הכתובת:`r`n$($_.Exception.Message)" "Error" | Out-Null
    }
}

function Restart-AsAdmin {
    try {
        Save-Plan
        Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -STA -File `"$PSCommandPath`""
        $btnAdmin.Tag = $true   # skip the save prompt on close; the plan was just saved
        $form.Close()
    } catch {
        Show-Msg "ההפעלה כמנהל בוטלה." "Warning" | Out-Null
    }
}

# ------------------------------------------------------------ Actions ----

function Invoke-Safe([scriptblock]$action) {
    Set-Busy $true
    try { & $action }
    catch { Set-Status "שגיאה."; Show-Msg "שגיאה:`r`n$($_.Exception.Message)" "Error" | Out-Null }
    finally { Set-Busy $false }
}

$btnRefresh.Add_Click({ Invoke-Safe { Update-Adapters; Set-Status "רשימת הכרטיסים עודכנה." } })
$btnScan.Add_Click({ Invoke-Safe { Invoke-Scan } })
$btnSetIp.Add_Click({ Invoke-Safe { Show-SetIpDialog } })
$btnAdmin.Add_Click({ Restart-AsAdmin })
$btnAssign.Add_Click({ Invoke-Safe { Invoke-AssignFree } })
$btnSave.Add_Click({ Invoke-Safe { Save-Plan } })

$btnImport.Add_Click({
    $ofd = New-Object System.Windows.Forms.OpenFileDialog
    $ofd.Filter = "Excel / CSV|*.xlsx;*.xls;*.xlsm;*.csv|כל הקבצים|*.*"
    $ofd.Title = "בחר קובץ: עמודות שם, סוג, MAC, IP, הערות (שורה ראשונה = כותרות)"
    if ($ofd.ShowDialog($form) -eq "OK") { Invoke-Safe { Import-Plan $ofd.FileName } }
})

$btnDelRow.Add_Click({
    foreach ($r in @($gridPlan.SelectedRows)) { if (-not $r.IsNewRow) { $gridPlan.Rows.Remove($r) } }
})

$btnAddUnknown.Add_Click({
    $n = 0
    foreach ($r in $script:LastResults) {
        if ($r.Kind -eq "Unknown") { Add-PlanRow "" "" $r.MAC $r.IP "נוסף מסריקה $(Get-Date -Format 'dd/MM/yyyy')"; $n++ }
    }
    Set-Status $(if ($n) { "נוספו $n התקנים לתוכנית. מלא להם שם ושמור." } else { "אין התקנים לא מוכרים להוספה." })
})

$btnExport.Add_Click({
    if (-not $script:LastResults) { Set-Status "אין תוצאות לייצוא. בצע סריקה קודם."; return }
    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Filter = "CSV (נפתח באקסל)|*.csv"
    $sfd.FileName = "AVIV_report_{0}_{1:yyyyMMdd_HHmm}.csv" -f $env:COMPUTERNAME, (Get-Date)
    $sfd.InitialDirectory = $PSScriptRoot
    if ($sfd.ShowDialog($form) -eq "OK") {
        $script:LastResults | Select-Object @{ n = "סטטוס"; e = { $StatusInfo[$_.Kind].Text } }, @{ n = "IP"; e = { $_.IP } },
            @{ n = "MAC"; e = { $_.MAC } }, @{ n = "שם"; e = { $_.Name } }, @{ n = "זמן תגובה"; e = { $_.Rtt } }, @{ n = "פירוט"; e = { $_.Details } } |
            Export-Csv -LiteralPath $sfd.FileName -NoTypeInformation -Encoding UTF8
        Set-Status "הדוח נשמר: $($sfd.FileName)"
    }
})

$form.Add_Shown({
    $split.SplitterDistance = [int]($split.Height * 0.42)
    Update-Adapters
    if (Test-Path -LiteralPath $PlanFile) { Import-Plan $PlanFile }
    $form.Activate()
})

$form.Add_FormClosing({
    param($s, $e)
    $gridPlan.EndEdit() | Out-Null
    if ($gridPlan.Rows.Count -gt 1 -and -not $btnAdmin.Tag) {
        $a = Show-Msg "לשמור את תוכנית הכתובות לפני היציאה?" "Question" "YesNoCancel"
        if ($a -eq "Cancel") { $e.Cancel = $true; return }
        if ($a -eq "Yes") { Save-Plan }
    }
})

[void]$form.ShowDialog()
