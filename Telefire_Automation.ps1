<#
    Telefire automation - enters device descriptions and types into the
    Telefire device list from an Excel (or CSV) sheet.

    Sheet layout (data starts at row 3, as before):
        Column B = address (1..N)
        Column C = description (blank = skip this address)
        Column D = device type (optional; overrides the built-in mapping)
                   accepted: photo / switch / siren / lamp, the Hebrew names
                   (גלאי / לחצן / צופר / מנורה) or the list index number.

    Press ESC at any time to stop. A log file is written next to the script.
#>

$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Clipboard access needs a single-threaded apartment. Relaunch if needed.
# ---------------------------------------------------------------------------
if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    $exe = (Get-Process -Id $PID).Path
    Start-Process -FilePath $exe -ArgumentList @('-STA', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    exit 0
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName Microsoft.VisualBasic

# ===========================================================================
# SETTINGS - edit here for a different screen layout or a different loop.
# ===========================================================================

# Screen coordinates (1920x1080, 100% scaling)
$DescriptionX     = 775;  $DescriptionY     = 288
$DeviceTypeX      = 1240; $DeviceTypeY      = 288
$SaveX            = 1095; $SaveY            = 844
$Address1X        = 1340; $Address1Y        = 293
$ProgrammedCheckX = 1050; $ProgrammedCheckY = 288
$NextAddressX     = 965;  $NextAddressY     = 844

# Optional: part of the Telefire window title. When set, the window is
# brought to the front before the automation starts.
$TelefireWindowTitle = ""

# Timing multiplier. Use 1.5 or 2 on a slow computer.
$SpeedFactor = 1.0

# Index of each device type in the Telefire "device type" drop-down list.
$TypeIndex = @{ 'photo' = 0; 'switch' = 4; 'siren' = 6; 'lamp' = 7 }

# Default mapping of address -> device type (used when column D is empty).
$PhotoAddresses  = @(1,5,6,7,10,14,15,18,19,20,21,22,28,29,30,31,37,38,39,40,46,47,51,56,57,58,59,65,66,67,68)
$SwitchAddresses = @(2,11,23,32,41,48,60,69)
$SirenAddresses  = @(3,4,12,13,26,27,35,36,44,45,49,50,63,64,72,73)
$LampAddresses   = @(8,9,16,17,24,25,33,34,42,43,52,61,62,70,71)

$MaxDescriptionLength = 60
$FirstDataRow         = 3

# ===========================================================================

Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class MouseNative {
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extraInfo);
    [DllImport("user32.dll")] public static extern short GetAsyncKeyState(int key);
    [DllImport("user32.dll")] public static extern void keybd_event(byte key, byte scan, uint flags, UIntPtr extraInfo);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern int GetDpiForSystem();
}
"@

[MouseNative]::SetProcessDPIAware() | Out-Null

$Title   = "Telefire automation"
$LogPath = Join-Path $PSScriptRoot ("Telefire_log_{0:yyyyMMdd_HHmmss}.csv" -f (Get-Date))

function Show-Message([string]$text, [string]$icon = "Information") {
    [System.Windows.Forms.MessageBox]::Show($text, $Title,
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::$icon) | Out-Null
}

function Write-Log([int]$address, [string]$description, [string]$type, [string]$status) {
    [pscustomobject]@{
        Time        = (Get-Date).ToString("HH:mm:ss")
        Address     = $address
        Description = $description
        Type        = $type
        Status      = $status
    } | Export-Csv -LiteralPath $LogPath -Append -NoTypeInformation -Encoding UTF8
}

function Stop-Requested {
    return (([MouseNative]::GetAsyncKeyState(0x1B) -band 0x8000) -ne 0)
}

# Sleep that keeps checking ESC, scaled by $SpeedFactor.
function Wait-Ms([int]$ms) {
    $end = [DateTime]::UtcNow.AddMilliseconds($ms * $SpeedFactor)
    while ([DateTime]::UtcNow -lt $end) {
        if (Stop-Requested) { throw "Stopped by user (ESC)." }
        Start-Sleep -Milliseconds 25
    }
}

function Click-At([int]$x, [int]$y) {
    [MouseNative]::SetCursorPos($x, $y) | Out-Null
    Wait-Ms 120
    [MouseNative]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
    [MouseNative]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
}

function DoubleClick-At([int]$x, [int]$y) {
    Click-At $x $y
    Start-Sleep -Milliseconds 110
    Click-At $x $y
}

function Press-Key([byte]$key) {
    [MouseNative]::keybd_event($key, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 35
    [MouseNative]::keybd_event($key, 0, 2, [UIntPtr]::Zero)
}

function Press-ShiftKey([byte]$key) {
    [MouseNative]::keybd_event(0x10, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 60
    Press-Key $key
    Start-Sleep -Milliseconds 60
    [MouseNative]::keybd_event(0x10, 0, 2, [UIntPtr]::Zero)
}

function Resolve-Type([int]$address, $override) {
    $o = ([string]$override).Trim().ToLower()
    if ($o -ne "") {
        if ($o -match '^\d+$') { return @{ Name = "index $o"; Index = [int]$o } }
        $aliases = @{
            'photo' = 'photo'; 'smoke' = 'photo'; 'גלאי' = 'photo'; 'גלאי עשן' = 'photo'
            'switch' = 'switch'; 'button' = 'switch'; 'לחצן' = 'switch'
            'siren' = 'siren'; 'צופר' = 'siren'
            'lamp' = 'lamp'; 'light' = 'lamp'; 'מנורה' = 'lamp'; 'נורה' = 'lamp'
        }
        if ($aliases.ContainsKey($o)) { $n = $aliases[$o]; return @{ Name = $n; Index = $TypeIndex[$n] } }
        return $null
    }
    if ($PhotoAddresses  -contains $address) { return @{ Name = 'photo';  Index = $TypeIndex['photo'] } }
    if ($SwitchAddresses -contains $address) { return @{ Name = 'switch'; Index = $TypeIndex['switch'] } }
    if ($SirenAddresses  -contains $address) { return @{ Name = 'siren';  Index = $TypeIndex['siren'] } }
    if ($LampAddresses   -contains $address) { return @{ Name = 'lamp';   Index = $TypeIndex['lamp'] } }
    return $null
}

function Select-DeviceType([int]$index) {
    Click-At $DeviceTypeX $DeviceTypeY
    Wait-Ms 250
    Press-Key 0x24                      # Home
    Wait-Ms 100
    for ($i = 0; $i -lt $index; $i++) { Press-Key 0x28; Wait-Ms 65 }   # Down
    Press-Key 0x0D                      # Enter
}

function Clear-And-TypeDescription([string]$text) {
    Click-At $DescriptionX $DescriptionY
    Press-Key 0x23                                              # End
    for ($i = 0; $i -lt $MaxDescriptionLength; $i++) { Press-Key 0x08 }   # Backspace
    Press-Key 0x24                                              # Home
    for ($i = 0; $i -lt $MaxDescriptionLength; $i++) { Press-Key 0x2E }   # Delete
    [System.Windows.Forms.Clipboard]::SetText($text)
    Wait-Ms 150
    Press-ShiftKey 0x2D                                         # Shift+Insert = paste
}

# Moves the Telefire form from $script:CurrentAddress to $target using "Next".
function Go-ToAddress([int]$target) {
    while ($script:CurrentAddress -lt $target) {
        Click-At $NextAddressX $NextAddressY
        Wait-Ms 550
        $script:CurrentAddress++
    }
}

# ---------------------------------------------------------------------------
# Reads rows from the first .xlsx (via Excel) or, if there is none, the first .csv.
# Excel is closed before any mouse automation starts.
# ---------------------------------------------------------------------------
function Read-Rows {
    $rows = New-Object System.Collections.Generic.List[object]
    $xlsx = Get-ChildItem -LiteralPath $PSScriptRoot -Filter "*.xlsx" |
            Where-Object { -not $_.Name.StartsWith('~$') } | Select-Object -First 1
    if ($xlsx) {
        $excel = $null; $workbook = $null; $sheet = $null
        try {
            $excel = New-Object -ComObject Excel.Application
            $excel.Visible = $false
            $excel.DisplayAlerts = $false
            $workbook = $excel.Workbooks.Open($xlsx.FullName, 0, $true)
            $sheet = $workbook.Worksheets.Item(1)
            $last = $sheet.UsedRange.Row + $sheet.UsedRange.Rows.Count - 1
            for ($r = $FirstDataRow; $r -le $last; $r++) {
                $a = $sheet.Cells.Item($r, 2).Value2
                if ($null -eq $a -or "$a".Trim() -eq "") { continue }
                $rows.Add([pscustomobject]@{
                    Row = $r; Address = "$a".Trim()
                    Description = ([string]$sheet.Cells.Item($r, 3).Value2).Trim()
                    Type = [string]$sheet.Cells.Item($r, 4).Value2
                })
            }
        }
        finally {
            if ($workbook) { $workbook.Close($false) }
            if ($excel) { $excel.Quit() }
            foreach ($o in @($sheet, $workbook, $excel)) {
                if ($o) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($o) }
            }
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        }
        return @{ Source = $xlsx.Name; Rows = $rows }
    }

    $csv = Get-ChildItem -LiteralPath $PSScriptRoot -Filter "*.csv" |
           Where-Object { $_.Name -notlike 'Telefire_log_*' } | Select-Object -First 1
    if ($csv) {
        $lines = Get-Content -LiteralPath $csv.FullName -Encoding UTF8
        for ($i = $FirstDataRow - 1; $i -lt $lines.Count; $i++) {
            $c = $lines[$i] -split ','
            if ($c.Count -lt 2 -or $c[1].Trim() -eq "") { continue }
            $rows.Add([pscustomobject]@{
                Row = $i + 1; Address = $c[1].Trim()
                Description = $(if ($c.Count -gt 2) { $c[2].Trim().Trim('"') } else { "" })
                Type = $(if ($c.Count -gt 3) { $c[3] } else { "" })
            })
        }
        return @{ Source = $csv.Name; Rows = $rows }
    }
    return $null
}

# ===========================================================================
# Pre-flight checks
# ===========================================================================
$screen = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
if (($screen.Width -ne 1920) -or ($screen.Height -ne 1080)) {
    Show-Message "Required screen resolution: 1920x1080. Current: $($screen.Width)x$($screen.Height)." "Warning"
    exit 1
}
try {
    $dpi = [MouseNative]::GetDpiForSystem()
    if ($dpi -ne 96) {
        Show-Message ("Windows display scaling must be 100% (current: {0}%).`r`nSettings > Display > Scale." -f [int]($dpi / 96 * 100)) "Warning"
        exit 1
    }
} catch { }   # GetDpiForSystem is missing on very old Windows - skip the check

$data = $null
try { $data = Read-Rows }
catch { Show-Message "Could not read the Excel file:`r`n$($_.Exception.Message)" "Error"; exit 1 }
if (-not $data) {
    Show-Message "No Excel (.xlsx) or CSV file was found in this folder:`r`n$PSScriptRoot" "Warning"
    exit 1
}

# Validate every row before touching the mouse.
$problems = New-Object System.Collections.Generic.List[string]
$plan     = New-Object System.Collections.Generic.List[object]
$seen     = @{}
foreach ($r in $data.Rows) {
    $addr = 0
    if (-not [int]::TryParse(($r.Address -replace '^0+(?=\d)', ''), [ref]$addr) -or $addr -lt 1) {
        $problems.Add("Row $($r.Row): address '$($r.Address)' is not a number."); continue
    }
    if ($seen.ContainsKey($addr)) { $problems.Add("Row $($r.Row): address $addr appears twice (also row $($seen[$addr]))."); continue }
    $seen[$addr] = $r.Row
    if ($r.Description -eq "") { continue }
    if ($r.Description.Length -gt $MaxDescriptionLength) {
        $problems.Add("Row $($r.Row): description for address $addr is longer than $MaxDescriptionLength characters.")
    }
    $t = Resolve-Type $addr $r.Type
    if (-not $t) { $problems.Add("Row $($r.Row): no device type for address $addr (column D: '$($r.Type)')."); continue }
    $plan.Add([pscustomobject]@{ Address = $addr; Description = $r.Description; Type = $t })
}
$plan = @($plan | Sort-Object Address)

if ($problems.Count -gt 0) {
    $shown = ($problems | Select-Object -First 15) -join "`r`n"
    if ($problems.Count -gt 15) { $shown += "`r`n... and $($problems.Count - 15) more." }
    Show-Message "Please fix the sheet ($($data.Source)) first:`r`n`r`n$shown" "Warning"
    exit 1
}
if ($plan.Count -eq 0) { Show-Message "There are no rows with a description in $($data.Source)." "Warning"; exit 1 }

# ===========================================================================
# Choose mode
# ===========================================================================
$summary = "File: $($data.Source)`r`nAddresses to enter: $($plan.Count) (from $($plan[0].Address) to $($plan[-1].Address))`r`n`r`n"
$choice = [System.Windows.Forms.MessageBox]::Show(
    $summary +
    "YES = test the first address only.`r`nNO = enter all addresses (you can resume from a given address).`r`nCANCEL = exit.`r`n`r`n" +
    "Keep the Telefire device list open with address 001 visible. Press ESC at any time to stop.",
    $Title,
    [System.Windows.Forms.MessageBoxButtons]::YesNoCancel,
    [System.Windows.Forms.MessageBoxIcon]::Question)

if ($choice -eq [System.Windows.Forms.DialogResult]::Cancel) { exit 0 }
$testOnly = ($choice -eq [System.Windows.Forms.DialogResult]::Yes)

$startAddress = $plan[0].Address
if (-not $testOnly) {
    $answer = [Microsoft.VisualBasic.Interaction]::InputBox(
        "Start from which address?`r`n(Keep the default to run everything. Type a later address to resume after a stop.)",
        $Title, "$startAddress")
    if ($answer -eq "") { exit 0 }
    if (-not [int]::TryParse($answer, [ref]$startAddress) -or $startAddress -lt 1) {
        Show-Message "'$answer' is not a valid address." "Warning"; exit 1
    }
}

$work = if ($testOnly) { @($plan[0]) } else { @($plan | Where-Object { $_.Address -ge $startAddress }) }
if ($work.Count -eq 0) { Show-Message "No addresses to enter from address $startAddress." "Warning"; exit 1 }

# Keep the user's clipboard so it can be restored at the end.
$savedClipboard = $null
try { if ([System.Windows.Forms.Clipboard]::ContainsText()) { $savedClipboard = [System.Windows.Forms.Clipboard]::GetText() } } catch { }

$done = 0
$lastAddress = $null
try {
    Show-Message "Click OK, then do not touch the mouse or keyboard.`r`nAutomation starts in 5 seconds. Press ESC to stop."
    if ($TelefireWindowTitle -ne "") {
        $shell = New-Object -ComObject WScript.Shell
        if (-not $shell.AppActivate($TelefireWindowTitle)) { throw "Telefire window '$TelefireWindowTitle' was not found." }
    }
    Wait-Ms 5000

    DoubleClick-At $Address1X $Address1Y
    Wait-Ms 1100
    $script:CurrentAddress = 1

    foreach ($item in $work) {
        $lastAddress = $item.Address
        # Navigation follows the address number, so gaps or blank rows in the
        # sheet can no longer put the form out of step with the sheet.
        Go-ToAddress $item.Address

        Select-DeviceType $item.Type.Index
        Wait-Ms 250

        # Address 001 is programmed in test mode; full mode assumes it passed
        # the test, so its "programmed" box is not toggled a second time.
        if ($testOnly -or $item.Address -gt 1) {
            Click-At $ProgrammedCheckX $ProgrammedCheckY
            Wait-Ms 300
        }

        Clear-And-TypeDescription $item.Description
        Wait-Ms 300

        Click-At $SaveX $SaveY
        Wait-Ms 650

        $done++
        Write-Log $item.Address $item.Description $item.Type.Name "saved"
    }

    if ($testOnly) {
        Show-Message "Test completed for address $($work[0].Address).`r`nCheck the description and device type before running FULL mode.`r`n`r`nLog: $LogPath"
    } else {
        Show-Message "Full entry completed: $done addresses saved.`r`nAddresses with blank descriptions were skipped.`r`n`r`nLog: $LogPath"
    }
}
catch {
    if ($lastAddress) { Write-Log $lastAddress "" "" ("stopped: " + $_.Exception.Message) }
    $resume = if ($lastAddress) { "`r`n`r`nSaved: $done. Stopped at address $lastAddress - check it, then run again and resume from address $lastAddress." } else { "" }
    Show-Message ($_.Exception.Message + $resume) "Warning"
}
finally {
    try {
        if ($null -ne $savedClipboard) { [System.Windows.Forms.Clipboard]::SetText($savedClipboard) }
    } catch { }
}
