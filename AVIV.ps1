# AVIV - IP management: address plan, scan, ping, conflict detection, set IP, device access.
# Windows PowerShell 5.1+, no installation. Start with AVIV.bat.
# This script is the engine: it serves AVIV.html on a private localhost port and opens it
# as an app window (Microsoft Edge / Chrome in app mode). It exits when the window closes.
# Keep this file saved as UTF-8 with BOM (it contains Hebrew dialog text).
#
# Network equipment (routers / switches) is read with SNMP v2c or the MikroTik REST API, to see
# hosts on other VLANs. Their passwords are kept in aviv_devices.json, encrypted with Windows DPAPI
# (readable only by this Windows user on this PC). The optional AI assistant sends scan data, never
# passwords, to the Claude API; its API key is stored the same way in aviv_settings.json.

$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

Add-Type @"
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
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

    // Every (ip, port) pair in parallel; result[i * ports.Length + j] = ips[i] has ports[j] open.
    public static bool[] PortsMany(string[] ips, int[] ports, int timeout) {
        EnsureThreads();
        int n = ips.Length * ports.Length;
        bool[] res = new bool[n];
        ParallelOptions o = new ParallelOptions();
        o.MaxDegreeOfParallelism = 96;
        Parallel.For(0, n, o, k => { res[k] = TcpOpen(ips[k / ports.Length], ports[k % ports.Length], timeout); });
        return res;
    }

    public static bool[] Ports(string ip, int[] ports, int timeout) {
        EnsureThreads();
        bool[] res = new bool[ports.Length];
        Parallel.For(0, ports.Length, i => { res[i] = TcpOpen(ip, ports[i], timeout); });
        return res;
    }
}

public class SnmpVar {
    public string Oid;
    public byte Type;
    public byte[] Raw;
    public long Num;
    public string Text;
}

// Minimal SNMP v2c client: GET and GETBULK walks over UDP 161.
public static class AvivSnmp {
    static int reqId = new Random().Next(1, 1 << 28);

    static void WriteLen(List<byte> b, int len) {
        if (len < 0x80) b.Add((byte)len);
        else if (len < 0x100) { b.Add(0x81); b.Add((byte)len); }
        else { b.Add(0x82); b.Add((byte)(len >> 8)); b.Add((byte)(len & 0xFF)); }
    }
    static byte[] Tlv(byte tag, byte[] val) {
        List<byte> b = new List<byte>();
        b.Add(tag); WriteLen(b, val.Length); b.AddRange(val);
        return b.ToArray();
    }
    static byte[] Cat(params byte[][] parts) {
        List<byte> b = new List<byte>();
        foreach (byte[] p in parts) b.AddRange(p);
        return b.ToArray();
    }
    static byte[] Int(long v) {
        List<byte> bytes = new List<byte>();
        while (true) {
            bytes.Insert(0, (byte)(v & 0xFF));
            v >>= 8;
            if ((v == 0 && (bytes[0] & 0x80) == 0) || (v == -1 && (bytes[0] & 0x80) != 0)) break;
        }
        return Tlv(0x02, bytes.ToArray());
    }
    static byte[] OidBytes(string oid) {
        string[] parts = oid.Split('.');
        List<byte> b = new List<byte>();
        b.Add((byte)(int.Parse(parts[0]) * 40 + int.Parse(parts[1])));
        for (int i = 2; i < parts.Length; i++) {
            uint v = uint.Parse(parts[i]);
            List<byte> tmp = new List<byte>();
            tmp.Add((byte)(v & 0x7F));
            v >>= 7;
            while (v > 0) { tmp.Insert(0, (byte)((v & 0x7F) | 0x80)); v >>= 7; }
            b.AddRange(tmp);
        }
        return Tlv(0x06, b.ToArray());
    }
    static byte[] Build(string community, byte pdu, string oid, int id, int a, int b) {
        byte[] vb = Tlv(0x30, Tlv(0x30, Cat(OidBytes(oid), new byte[] { 0x05, 0x00 })));
        byte[] body = Tlv(pdu, Cat(Int(id), Int(a), Int(b), vb));
        return Tlv(0x30, Cat(Int(1), Tlv(0x04, Encoding.ASCII.GetBytes(community)), body));
    }

    static int ReadLen(byte[] d, ref int p) {
        int l = d[p++];
        if ((l & 0x80) == 0) return l;
        int n = l & 0x7F;
        l = 0;
        for (int i = 0; i < n; i++) l = (l << 8) | d[p++];
        return l;
    }
    static byte ReadTlv(byte[] d, ref int p, out int start, out int len) {
        byte t = d[p++];
        len = ReadLen(d, ref p);
        start = p;
        p += len;
        return t;
    }
    static long ReadInt(byte[] d, int s, int l, bool signed) {
        long v = (signed && l > 0 && (d[s] & 0x80) != 0) ? -1 : 0;
        for (int i = s; i < s + l; i++) v = (v << 8) | d[i];
        return v;
    }
    static string DecodeOid(byte[] d, int s, int len) {
        StringBuilder sb = new StringBuilder();
        int first = d[s];
        int a = first < 80 ? first / 40 : 2;
        sb.Append(a).Append('.').Append(first - a * 40);
        ulong v = 0;
        for (int i = s + 1; i < s + len; i++) {
            v = (v << 7) | (uint)(d[i] & 0x7F);
            if ((d[i] & 0x80) == 0) { sb.Append('.').Append(v); v = 0; }
        }
        return sb.ToString();
    }
    static string Printable(byte[] raw) {
        foreach (byte c in raw) if (c != 9 && c != 10 && c != 13 && (c < 32 || c > 126)) return null;
        return Encoding.ASCII.GetString(raw);
    }

    static List<SnmpVar> Parse(byte[] d, int expectId) {
        int p = 0, s, l;
        ReadTlv(d, ref p, out s, out l); p = s;          // message
        ReadTlv(d, ref p, out s, out l);                 // version
        ReadTlv(d, ref p, out s, out l);                 // community
        ReadTlv(d, ref p, out s, out l); p = s;          // response PDU
        ReadTlv(d, ref p, out s, out l); long id = ReadInt(d, s, l, true);
        ReadTlv(d, ref p, out s, out l); long err = ReadInt(d, s, l, true);
        ReadTlv(d, ref p, out s, out l);                 // error index
        if (id != expectId) return null;
        if (err != 0) throw new Exception("SNMP error-status " + err);
        ReadTlv(d, ref p, out s, out l);
        int end = s + l;
        p = s;
        List<SnmpVar> list = new List<SnmpVar>();
        while (p < end) {
            int vs, vl, os, ol, xs, xl;
            ReadTlv(d, ref p, out vs, out vl);
            int q = vs;
            ReadTlv(d, ref q, out os, out ol);
            byte t = ReadTlv(d, ref q, out xs, out xl);
            SnmpVar v = new SnmpVar();
            v.Oid = DecodeOid(d, os, ol);
            v.Type = t;
            v.Raw = new byte[xl];
            Array.Copy(d, xs, v.Raw, 0, xl);
            if (t == 0x02) v.Num = ReadInt(d, xs, xl, true);
            else if (t == 0x41 || t == 0x42 || t == 0x43 || t == 0x46) v.Num = ReadInt(d, xs, xl, false);
            else if (t == 0x04) v.Text = Printable(v.Raw);
            else if (t == 0x40 && xl == 4) v.Text = v.Raw[0] + "." + v.Raw[1] + "." + v.Raw[2] + "." + v.Raw[3];
            else if (t == 0x06) v.Text = DecodeOid(d, xs, xl);
            list.Add(v);
        }
        return list;
    }

    static List<SnmpVar> Request(UdpClient udp, byte[] req, int id) {
        for (int attempt = 0; attempt < 3; attempt++) {
            udp.Send(req, req.Length);
            DateTime until = DateTime.UtcNow.AddMilliseconds(udp.Client.ReceiveTimeout);
            while (DateTime.UtcNow < until) {
                try {
                    IPEndPoint ep = null;
                    byte[] resp = udp.Receive(ref ep);
                    List<SnmpVar> vars = Parse(resp, id);
                    if (vars != null) return vars;
                } catch (SocketException) { break; }
            }
        }
        return null;
    }

    public static SnmpVar Get(string host, string community, string oid, int timeout) {
        using (UdpClient udp = new UdpClient()) {
            udp.Client.ReceiveTimeout = timeout;
            udp.Connect(host, 161);
            int id = Interlocked.Increment(ref reqId);
            List<SnmpVar> vars = Request(udp, Build(community, 0xA0, oid, id, 0, 0), id);
            if (vars == null) throw new TimeoutException("אין תשובת SNMP מ-" + host + " (בדקו כתובת, community ושהשירות מופעל)");
            if (vars.Count == 0 || vars[0].Type >= 0x80) return null;
            return vars[0];
        }
    }

    public static List<SnmpVar> Walk(string host, string community, string root, int timeout, int maxRows) {
        List<SnmpVar> res = new List<SnmpVar>();
        using (UdpClient udp = new UdpClient()) {
            udp.Client.ReceiveTimeout = timeout;
            udp.Connect(host, 161);
            string cur = root;
            while (res.Count < maxRows) {
                int id = Interlocked.Increment(ref reqId);
                List<SnmpVar> vars = Request(udp, Build(community, 0xA5, cur, id, 0, 30), id);
                if (vars == null) throw new TimeoutException("אין תשובת SNMP מ-" + host);
                bool done = vars.Count == 0;
                foreach (SnmpVar v in vars) {
                    if (v.Type >= 0x80 || !v.Oid.StartsWith(root + ".") || v.Oid == cur) { done = true; break; }
                    res.Add(v);
                    cur = v.Oid;
                }
                if (done) break;
            }
        }
        return res;
    }
}

// Accept self-signed HTTPS certificates only for network equipment the user added.
public static class AvivTls {
    static HashSet<string> hosts = new HashSet<string>();
    static bool installed;
    public static void Allow(string host) {
        lock (hosts) { hosts.Add(host); }
        if (!installed) { installed = true; ServicePointManager.ServerCertificateValidationCallback = Check; }
    }
    static bool Check(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
        if (errors == SslPolicyErrors.None) return true;
        HttpWebRequest req = sender as HttpWebRequest;
        if (req == null) return false;
        lock (hosts) { return hosts.Contains(req.RequestUri.Host); }
    }
}

// HTTP with UTF-8 bodies (Windows PowerShell 5.1 mis-decodes JSON without a charset).
public static class AvivHttp {
    public static string[] Send(string method, string url, string body, string[] headers, string user, string pass, int timeoutMs) {
        HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
        req.Method = method;
        req.Timeout = timeoutMs;
        req.ReadWriteTimeout = timeoutMs;
        req.Accept = "application/json";
        if (user != null) req.Headers["Authorization"] = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(user + ":" + pass));
        for (int i = 0; i + 1 < headers.Length; i += 2) req.Headers[headers[i]] = headers[i + 1];
        if (body != null) {
            req.ContentType = "application/json";
            byte[] b = Encoding.UTF8.GetBytes(body);
            req.ContentLength = b.Length;
            using (Stream s = req.GetRequestStream()) s.Write(b, 0, b.Length);
        }
        HttpWebResponse res;
        try { res = (HttpWebResponse)req.GetResponse(); }
        catch (WebException ex) { res = ex.Response as HttpWebResponse; if (res == null) throw; }
        using (res)
        using (StreamReader sr = new StreamReader(res.GetResponseStream(), Encoding.UTF8)) {
            return new string[] { ((int)res.StatusCode).ToString(), sr.ReadToEnd() };
        }
    }
}
"@
Add-Type -AssemblyName System.Security
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Root        = $PSScriptRoot
$PlanFile    = Join-Path $Root "aviv_plan.csv"
$UiFile      = Join-Path $Root "AVIV.html"
$FreeIpStart = 10          # automatic allocation starts at x.x.x.10
$IsAdmin     = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                   [Security.Principal.WindowsBuiltInRole]::Administrator)
$script:LastSeen = @{}
$SettingsFile = Join-Path $Root "aviv_settings.json"
$DevicesFile  = Join-Path $Root "aviv_devices.json"
$script:DeviceData = @{}       # device id -> last collected tables
$script:LastScan = $null       # last scan output, for the AI assistant
$script:LastAudit = $null      # last security check, for the AI assistant
$script:AiMessages = $null     # AI conversation, kept exactly as the API returned it

$AiModel = "claude-opus-5-5"
$AuditPorts = @(21, 22, 23, 80, 443, 445, 554, 3389, 5900, 8080, 8443, 1883, 502)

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
                foundAt = @(); takenBy = ""; errors = @(); flags = @(); planIndex = -1
                vlan = $null; port = ""; sw = ""; via = "" }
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
    # Other subnets / VLANs from the settings: reachable only through a router, so ping only (no MAC).
    $extra = @((Get-Settings).extraSubnets)
    $targetSet = New-Object 'System.Collections.Generic.HashSet[string]' (, [string[]]$targets.ToArray())
    foreach ($c in $extra) {
        $parts = "$c".Split('/')
        foreach ($h in @(Get-SubnetHosts $parts[0] ([int]$parts[1]))) { if ($targetSet.Add($h)) { $targets.Add($h) } }
    }
    $arpFlags = [bool[]]@($targets | ForEach-Object { $localSet.Contains($_) })

    $seen = @{}
    foreach ($h in [AvivNet]::Scan($targets.ToArray(), $arpFlags, 800)) {
        if ($h.Alive -or $h.Mac) {
            $set = New-Object 'System.Collections.Generic.HashSet[string]'
            if ($h.Mac) { [void]$set.Add($h.Mac) }
            $seen[$h.Ip] = @{ Alive = $h.Alive; Rtt = $(if ($h.Alive) { [int]$h.Rtt } else { $null }); Macs = $set
                              Via = $(if ($localSet.Contains($h.Ip)) { "local" } else { "ping" }) }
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

    # ---- network equipment: ARP tables show hosts on other VLANs (with MAC), MAC tables show VLAN and port
    $macInfo = @{}
    foreach ($d in Get-DeviceList) {
        $data = Invoke-CollectDevice $d
        if (-not $data.ok) { continue }
        foreach ($e in @($data.arp)) {
            if ($localSet.Contains($e.ip) -or $e.ip -eq $ownIp) { continue }   # the local segment is already measured directly
            if (-not $seen[$e.ip]) {
                $seen[$e.ip] = @{ Alive = $false; Rtt = $null; Macs = (New-Object 'System.Collections.Generic.HashSet[string]'); Via = "router" }
            }
            [void]$seen[$e.ip].Macs.Add($e.mac)
            if ($seen[$e.ip].Via -eq "ping") { $seen[$e.ip].Via = "router" }
        }
        foreach ($e in @($data.fdb)) {
            if (-not $macInfo[$e.mac] -or ($null -eq $macInfo[$e.mac].vlan -and $null -ne $e.vlan)) {
                $macInfo[$e.mac] = @{ vlan = $e.vlan; port = $e.port; sw = $d.name }
            }
        }
    }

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

    foreach ($r in $results) {
        if ($r.ip -and $seen[$r.ip]) {
            $r.via = $seen[$r.ip].Via
            if ($r.via -eq "router") { $r.flags += "viaRouter" }
            elseif ($r.via -eq "ping" -and $r.kind -in @("unknown", "ok") -and "remote" -notin $r.flags) { $r.flags += "remote" }
        }
        foreach ($m in @($r.macs)) {
            $mi = $macInfo[$m]
            if ($mi) { $r.vlan = $mi.vlan; $r.port = $mi.port; $r.sw = $mi.sw; break }
        }
    }

    $script:LastSeen = $seen
    $sorted = $results | Sort-Object @{ e = { $KindOrder[$_.kind] } }, @{ e = { if (Test-IPv4 $_.ip) { ConvertTo-UInt32 $_.ip } else { [uint32]::MaxValue } } }
    $out = [ordered]@{
        results = @($sorted)
        adapter = $adapterIndex
        extraSubnets = $extra
        equipment = @(foreach ($d in Get-DeviceList) { $x = $script:DeviceData[$d.id]; [ordered]@{ name = $d.name; ok = [bool]$x.ok; error = [string]$x.error } })
        scanned = $targets.Count
        alive   = $seen.Count
        at      = (Get-Date).ToString("HH:mm:ss")
        subnet  = "{0}/{1}" -f (ConvertFrom-UInt32 ([uint32]((ConvertTo-UInt32 $ownIp) -band (Get-MaskUInt ([Math]::Max($own.PrefixLength, 24)))))), [Math]::Max($own.PrefixLength, 24)
    }
    $script:LastScan = $out
    $script:LastPlan = @($planIn | Where-Object { "$($_.name)$($_.ip)$($_.mac)".Trim() })
    $script:LastAudit = $null
    return $out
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

# ------------------------------------------------ Secrets & settings ----

function Protect-Secret([string]$text) {
    if (-not $text) { return "" }
    $bytes = [Text.Encoding]::UTF8.GetBytes($text)
    return [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect($bytes, $null, "CurrentUser"))
}

function Unprotect-Secret([string]$blob) {
    if (-not $blob) { return "" }
    try {
        return [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($blob), $null, "CurrentUser"))
    } catch { return "" }   # encrypted by another Windows user or PC
}

function Get-Settings {
    $s = [ordered]@{ extraSubnets = @(); aiKey = ""; aiConsent = $false }
    if (Test-Path -LiteralPath $SettingsFile) {
        try {
            $j = [IO.File]::ReadAllText($SettingsFile) | ConvertFrom-Json
            if ($j.extraSubnets) { $s.extraSubnets = @($j.extraSubnets) }
            if ($j.aiKey) { $s.aiKey = [string]$j.aiKey }
            $s.aiConsent = [bool]$j.aiConsent
        } catch { }
    }
    return $s
}

function Save-SettingsFile($s) {
    [IO.File]::WriteAllText($SettingsFile, (ConvertTo-Json -InputObject $s -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
}

function Test-Cidr([string]$c) {
    if ($c -notmatch '^(\d{1,3}(\.\d{1,3}){3})/(\d{1,2})$') { return $false }
    return (Test-IPv4 $Matches[1]) -and [int]$Matches[3] -ge 16 -and [int]$Matches[3] -le 30
}

function Get-PublicSettings {
    $s = Get-Settings
    return [ordered]@{ extraSubnets = @($s.extraSubnets); aiConsent = $s.aiConsent; hasKey = [bool](Unprotect-Secret $s.aiKey); model = $AiModel }
}

function Invoke-SaveSettings($b) {
    $s = Get-Settings
    $subs = @(@($b.extraSubnets) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $bad = @($subs | Where-Object { -not (Test-Cidr $_) })
    if ($bad) { return @{ ok = $false; error = "badSubnet"; detail = ($bad -join ", ") } }
    $s.extraSubnets = $subs
    $s.aiConsent = [bool]$b.aiConsent
    if ($b.clearKey) { $s.aiKey = "" }
    elseif ("$($b.aiKey)".Trim()) { $s.aiKey = Protect-Secret "$($b.aiKey)".Trim() }
    Save-SettingsFile $s
    return [ordered]@{ ok = $true; settings = (Get-PublicSettings) }
}

# --------------------------------------------- Network equipment ----

function Get-DeviceList {
    if (-not (Test-Path -LiteralPath $DevicesFile)) { return @() }
    try { return @([IO.File]::ReadAllText($DevicesFile) | ConvertFrom-Json) } catch { return @() }
}

function Save-DeviceList($list) {
    $json = ConvertTo-Json -InputObject @($list) -Depth 5
    [IO.File]::WriteAllText($DevicesFile, $json, (New-Object System.Text.UTF8Encoding($false)))
}

function Get-PublicDevices {
    foreach ($d in Get-DeviceList) {
        $data = $script:DeviceData[$d.id]
        [ordered]@{
            id = $d.id; name = $d.name; ip = $d.ip; kind = $d.kind; user = $d.user; https = [bool]$d.https
            hasSecret = [bool]$d.secret
            info = $(if ($data) { [ordered]@{ ok = $data.ok; error = $data.error; sysName = $data.sysName; descr = $data.descr; at = $data.at
                                              arp = @($data.arp).Count; fdb = @($data.fdb).Count; vlans = @($data.vlans) } } else { $null })
        }
    }
}

function Invoke-SaveDevice($b) {
    $ip = "$($b.ip)".Trim()
    if (-not (Test-IPv4 $ip)) { return @{ ok = $false; error = "badIp" } }
    if ("$($b.kind)" -notin @("snmp", "mikrotik")) { return @{ ok = $false; error = "badKind" } }
    $list = New-Object System.Collections.ArrayList
    foreach ($d in Get-DeviceList) { [void]$list.Add($d) }
    $existing = $list | Where-Object { $_.id -eq $b.id } | Select-Object -First 1
    $secret = if ("$($b.secret)") { Protect-Secret "$($b.secret)" } elseif ($existing) { [string]$existing.secret } else { "" }
    $d = [pscustomobject][ordered]@{
        id = $(if ($existing) { $existing.id } else { [guid]::NewGuid().ToString("N").Substring(0, 10) })
        name = "$($b.name)".Trim(); ip = $ip; kind = "$($b.kind)"; user = "$($b.user)".Trim(); https = [bool]$b.https; secret = $secret
    }
    $at = -1
    for ($k = 0; $k -lt $list.Count; $k++) { if ($list[$k].id -eq $d.id) { $at = $k } }   # by id: PS objects compare equal
    if ($at -ge 0) { $list[$at] = $d } else { [void]$list.Add($d) }
    Save-DeviceList $list
    return @{ ok = $true; id = $d.id }
}

function Invoke-DeleteDevice($b) {
    Save-DeviceList @(Get-DeviceList | Where-Object { $_.id -ne $b.id })
    $script:DeviceData.Remove("$($b.id)")
    return @{ ok = $true }
}

function Get-OidSuffix([string]$oid, [string]$root) { return $oid.Substring($root.Length + 1).Split('.') }

function Format-MacBytes([byte[]]$raw) {
    if (-not $raw -or $raw.Length -ne 6) { return "" }
    return [BitConverter]::ToString($raw)
}

function Read-SnmpDevice($d) {
    $c = Unprotect-Secret $d.secret
    if (-not $c) { $c = "public" }
    $t = 1500
    $out = [ordered]@{ sysName = ""; descr = ""; arp = @(); fdb = @(); vlans = @() }
    $v = [AvivSnmp]::Get($d.ip, $c, "1.3.6.1.2.1.1.5.0", $t); if ($v) { $out.sysName = $v.Text }
    $v = [AvivSnmp]::Get($d.ip, $c, "1.3.6.1.2.1.1.1.0", $t); if ($v) { $out.descr = $v.Text }

    # interface names: ifName, falling back to ifDescr
    $ifName = @{}
    foreach ($root in @("1.3.6.1.2.1.31.1.1.1.1", "1.3.6.1.2.1.2.2.1.2")) {
        foreach ($x in [AvivSnmp]::Walk($d.ip, $c, $root, $t, 2000)) {
            $k = (Get-OidSuffix $x.Oid $root)[-1]
            if (-not $ifName[$k] -and $x.Text) { $ifName[$k] = $x.Text }
        }
        if ($ifName.Count) { break }
    }

    # ARP table (ipNetToMediaPhysAddress): index = ifIndex.a.b.c.d
    $root = "1.3.6.1.2.1.4.22.1.2"
    $out.arp = @(foreach ($x in [AvivSnmp]::Walk($d.ip, $c, $root, $t, 5000)) {
        $sfx = Get-OidSuffix $x.Oid $root
        $mac = Format-MacBytes $x.Raw
        if ($mac -and $sfx.Count -ge 5) { [ordered]@{ ip = ($sfx[-4..-1] -join "."); mac = $mac; iface = [string]$ifName[$sfx[0]] } }
    })

    # bridge port -> ifIndex
    $portIf = @{}
    $root = "1.3.6.1.2.1.17.1.4.1.2"
    foreach ($x in [AvivSnmp]::Walk($d.ip, $c, $root, $t, 2000)) { $portIf[(Get-OidSuffix $x.Oid $root)[-1]] = [string]$x.Num }

    # MAC table with VLAN (Q-BRIDGE dot1qTpFdbPort: index = vlan.m1..m6), else plain dot1dTpFdbPort
    $root = "1.3.6.1.2.1.17.7.1.2.2.1.2"
    $rows = [AvivSnmp]::Walk($d.ip, $c, $root, $t, 8000)
    $withVlan = $rows.Count -gt 0
    if (-not $withVlan) { $root = "1.3.6.1.2.1.17.4.3.1.2"; $rows = [AvivSnmp]::Walk($d.ip, $c, $root, $t, 8000) }
    $out.fdb = @(foreach ($x in $rows) {
        $sfx = Get-OidSuffix $x.Oid $root
        if ($sfx.Count -lt 6) { continue }
        $mac = ($sfx[-6..-1] | ForEach-Object { ([int]$_).ToString("X2") }) -join "-"
        $bp = [string]$x.Num
        $port = if ($portIf[$bp] -and $ifName[$portIf[$bp]]) { $ifName[$portIf[$bp]] } else { "port $bp" }
        [ordered]@{ mac = $mac; vlan = $(if ($withVlan -and $sfx.Count -ge 7) { [int]$sfx[-7] } else { $null }); port = $port }
    })

    # VLAN names (dot1qVlanStaticName)
    $root = "1.3.6.1.2.1.17.7.1.4.3.1.1"
    $out.vlans = @(foreach ($x in [AvivSnmp]::Walk($d.ip, $c, $root, $t, 4096)) {
        [ordered]@{ id = [int](Get-OidSuffix $x.Oid $root)[-1]; name = [string]$x.Text }
    })
    if (-not $out.vlans.Count) {
        $out.vlans = @($out.fdb | Where-Object { $null -ne $_.vlan } | ForEach-Object { $_.vlan } | Sort-Object -Unique | ForEach-Object { [ordered]@{ id = $_; name = "" } })
    }
    return $out
}

function Invoke-MikroTik($d, [string]$path) {
    $scheme = if ($d.https) { "https" } else { "http" }
    if ($d.https) { [AvivTls]::Allow($d.ip) }
    $user = if ($d.user) { [string]$d.user } else { "admin" }
    $r = [AvivHttp]::Send("GET", "${scheme}://$($d.ip)/rest/$path", $null, [string[]]@(), $user, (Unprotect-Secret $d.secret), 8000)
    if ($r[0] -eq "401") { throw "שם משתמש או סיסמה שגויים" }
    if ($r[0] -eq "404") { throw "ה-REST API לא זמין (נדרש RouterOS 7 עם שירות www או www-ssl פעיל)" }
    if ([int]$r[0] -ge 400) { throw "HTTP $($r[0])" }
    $o = ConvertFrom-Json $r[1]
    return , $o
}

function Read-MikroTikDevice($d) {
    $out = [ordered]@{ sysName = ""; descr = ""; arp = @(); fdb = @(); vlans = @() }
    $out.sysName = [string](Invoke-MikroTik $d "system/identity").name
    $res = Invoke-MikroTik $d "system/resource"
    $out.descr = "MikroTik $($res.'board-name') RouterOS $($res.version)"
    $out.arp = @(foreach ($x in (Invoke-MikroTik $d "ip/arp")) {
        $mac = Format-Mac ([string]$x.'mac-address')
        if ($mac -and $x.address) { [ordered]@{ ip = [string]$x.address; mac = $mac; iface = [string]$x.interface } }
    })
    try {
        $out.fdb = @(foreach ($x in (Invoke-MikroTik $d "interface/bridge/host")) {
            if ("$($x.local)" -eq "true") { continue }
            $mac = Format-Mac ([string]$x.'mac-address')
            if ($mac) { [ordered]@{ mac = $mac; vlan = $(if ($x.vid) { [int]$x.vid } else { $null }); port = [string]$(if ($x.'on-interface') { $x.'on-interface' } else { $x.interface }) } }
        })
    } catch { }
    try {
        $out.vlans = @(foreach ($x in (Invoke-MikroTik $d "interface/vlan")) { [ordered]@{ id = [int]$x.'vlan-id'; name = [string]$x.name } })
    } catch { }
    return $out
}

function Invoke-CollectDevice($d) {
    try {
        $data = if ($d.kind -eq "mikrotik") { Read-MikroTikDevice $d } else { Read-SnmpDevice $d }
        $data.ok = $true; $data.error = ""
    } catch {
        $data = [ordered]@{ ok = $false; error = $_.Exception.Message; sysName = ""; descr = ""; arp = @(); fdb = @(); vlans = @() }
    }
    $data.at = (Get-Date).ToString("HH:mm:ss")
    $data.device = $d.name
    $script:DeviceData[$d.id] = $data
    return $data
}

function Invoke-DeviceCollect($b) {
    $d = Get-DeviceList | Where-Object { $_.id -eq $b.id } | Select-Object -First 1
    if (-not $d) { throw "הציוד לא נמצא" }
    return Invoke-CollectDevice $d
}

# ------------------------------------------------- Security check ----

function Invoke-Audit {
    if (-not $script:LastScan) { return @{ error = "noScan" } }
    $ips = [string[]]@($script:LastScan.results | Where-Object { $_.ip -and (Test-IPv4 $_.ip) -and $_.kind -notin @("offline", "planErr", "self") } |
        ForEach-Object { $_.ip } | Select-Object -Unique)
    $ports = [int[]]$AuditPorts
    $open = if ($ips.Count) { [AvivNet]::PortsMany($ips, $ports, 700) } else { @() }
    $hosts = for ($i = 0; $i -lt $ips.Count; $i++) {
        $list = @(for ($j = 0; $j -lt $ports.Count; $j++) { if ($open[$i * $ports.Count + $j]) { $ports[$j] } })
        [ordered]@{ ip = $ips[$i]; open = $list }
    }
    $script:LastAudit = [ordered]@{ hosts = @($hosts); ports = $ports; at = (Get-Date).ToString("HH:mm:ss") }
    return $script:LastAudit
}

# ------------------------------------------------------- AI assistant ----

$AiSystemPrompt = @"
You are the network assistant built into AVIV, a tool used by field technicians who install and maintain
fire-alarm, security, CCTV and building-management systems in Israel. The technician is working on a network
they are responsible for, and AVIV gives you its scan data.

Always answer in Hebrew, clearly and practically, for a technician rather than a network engineer.
Structure answers as: a short summary; then the urgent problems first (IP conflicts, devices in the wrong place,
unencrypted or exposed management, unknown devices); then concrete next steps. Use short headings, lists and small tables.

The data, in <network_data>, is JSON: the scan results (kind is one of conflict, taken, planErr, wrongIp, offline,
unknown, ok, self, gateway; via says whether a host was seen on the local segment, only by ping, or through a
router's ARP table on another VLAN), the address plan, network equipment read over SNMP or the MikroTik API
(ARP and MAC tables, VLANs, ports), and the open ports from the last security check. Some of it may be missing
or stale: say what you could not verify instead of guessing, and suggest how to check it.

When you suggest configuration changes for routers, switches or devices, give the exact commands or menu paths in
code blocks, say what each one changes and its risk, and tell the technician to back up the configuration first
and to apply changes themselves during a maintenance window. AVIV never sends you passwords; never ask the
technician to paste a password or key into the chat. For passwords, recommend AVIV's password generator and
unique strong passwords per device.
"@

function Get-AiContext {
    $a = $null
    $cfg = $null
    if ($script:LastScan) { try { $cfg = Get-Config $script:LastScan.adapter } catch { } }
    if ($cfg) {
        $ip = $cfg.IPv4Address | Select-Object -First 1
        $a = [ordered]@{ ip = "$($ip.IPAddress)/$($ip.PrefixLength)"; gateway = $(if ($cfg.IPv4DefaultGateway) { $cfg.IPv4DefaultGateway[0].NextHop } else { "" })
                         dns = @($cfg.DNSServer | Where-Object AddressFamily -eq 2 | ForEach-Object { $_.ServerAddresses }) }
    }
    $devices = @(foreach ($d in Get-DeviceList) {
        $x = $script:DeviceData[$d.id]
        [ordered]@{ name = $d.name; ip = $d.ip; access = $d.kind
                    data = $(if ($x) { [ordered]@{ ok = $x.ok; error = $x.error; sysName = $x.sysName; descr = $x.descr; vlans = @($x.vlans)
                                                    arp = @($x.arp | Select-Object -First 400); macTable = @($x.fdb | Select-Object -First 600) } } else { "not read yet" }) }
    })
    $ctx = [ordered]@{
        technicianPc = $a
        scan = $(if ($script:LastScan) { [ordered]@{ at = $script:LastScan.at; subnet = $script:LastScan.subnet; scanned = $script:LastScan.scanned
                                                       extraSubnets = @($script:LastScan.extraSubnets); results = @($script:LastScan.results) } } else { "no scan yet" })
        plan = @($script:LastPlan)
        equipment = $devices
        securityCheck = $(if ($script:LastAudit) { $script:LastAudit } else { "not run yet" })
    }
    return ConvertTo-Json -InputObject $ctx -Depth 8 -Compress
}

function Invoke-Ai($b) {
    $s = Get-Settings
    $key = Unprotect-Secret $s.aiKey
    if (-not $key) { return @{ error = "noKey" } }
    if (-not $s.aiConsent) { return @{ error = "noConsent" } }
    if ($b.reset -or $null -eq $script:AiMessages) { $script:AiMessages = New-Object System.Collections.ArrayList }
    $q = "$($b.message)".Trim()
    if (-not $q) { return @{ error = "empty" } }

    # The network data goes into the first question, and again whenever the technician asks to refresh it.
    $text = if ($script:AiMessages.Count -eq 0 -or $b.withData) { "<network_data>`n$(Get-AiContext)`n</network_data>`n`n$q" } else { $q }
    [void]$script:AiMessages.Add([ordered]@{ role = "user"; content = $text })

    $body = [ordered]@{
        model = $AiModel; max_tokens = 16000; system = $AiSystemPrompt
        output_config = @{ effort = "high" }
        fallbacks = "default"
        messages = @($script:AiMessages)
    }
    $json = ConvertTo-Json -InputObject $body -Depth 50 -Compress
    $headers = [string[]]@("x-api-key", $key, "anthropic-version", "2026-10-21", "anthropic-beta", "server-side-fallback-2026-07-01")
    try {
        $r = [AvivHttp]::Send("POST", "https://api.anthropic.com/v1/messages", $json, $headers, $null, $null, 600000)
    } catch {
        $script:AiMessages.RemoveAt($script:AiMessages.Count - 1)
        return @{ error = "network"; detail = $_.Exception.Message }
    }
    if ([int]$r[0] -ge 400) {
        $script:AiMessages.RemoveAt($script:AiMessages.Count - 1)
        $msg = $r[1]
        try { $msg = (ConvertFrom-Json $r[1]).error.message } catch { }
        return @{ error = "api"; status = [int]$r[0]; detail = "$msg" }
    }
    $resp = ConvertFrom-Json $r[1]
    if ($resp.stop_reason -eq "refusal") {
        $script:AiMessages.RemoveAt($script:AiMessages.Count - 1)
        return @{ error = "refusal"; detail = "$($resp.stop_details.explanation)" }
    }
    # Keep the assistant turn unchanged (thinking blocks included) so the conversation can continue.
    [void]$script:AiMessages.Add([ordered]@{ role = "assistant"; content = $resp.content })
    $answer = (@($resp.content) | Where-Object { $_.type -eq "text" } | ForEach-Object { $_.text }) -join "`n"
    return [ordered]@{ text = $answer; stop = $resp.stop_reason; model = $resp.model
                       usage = [ordered]@{ input = $resp.usage.input_tokens; output = $resp.usage.output_tokens } }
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
        if     ($path -eq "/api/state")    { [ordered]@{ adapters = @(Get-Adapters); admin = $IsAdmin; computer = $env:COMPUTERNAME; settings = (Get-PublicSettings)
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
        elseif ($path -eq "/api/settings") { Get-PublicSettings }
        elseif ($path -eq "/api/settings-save") { Invoke-SaveSettings $b }
        elseif ($path -eq "/api/devices")  { [ordered]@{ devices = @(Get-PublicDevices) } }
        elseif ($path -eq "/api/device-save")    { Invoke-SaveDevice $b }
        elseif ($path -eq "/api/device-delete")  { Invoke-DeleteDevice $b }
        elseif ($path -eq "/api/device-collect") { Invoke-DeviceCollect $b }
        elseif ($path -eq "/api/audit")    { Invoke-Audit }
        elseif ($path -eq "/api/ai")       { Invoke-Ai $b }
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
