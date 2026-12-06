@echo off
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "BAT_PATH=%~f0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $t=[IO.File]::ReadAllText($env:BAT_PATH); $m='###PS_'+'START###'; $i=$t.IndexOf($m); if($i -lt 0){throw 'Marker not found'}; Invoke-Expression $t.Substring($i) } catch { Write-Host ''; Write-Host ('[FATAL ERROR] ' + $_.Exception.Message) -ForegroundColor Red; exit 1 }"
if %errorlevel% neq 0 (
    echo.
    pause
)
exit /b

###PS_START###
# === Antigravity All-in-One v4: Ineligible Patch + Binary Patch + Tray Watchdog + VPN/SmartDNS ===
$ErrorActionPreference = "Continue"
$Host.UI.RawUI.WindowTitle = "Antigravity All-in-One v4"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
[Net.ServicePointManager]::DefaultConnectionLimit = 32

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$csharp = @"
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public class ConsoleHelper {
    [DllImport("kernel32.dll")]
    public static extern IntPtr GetConsoleWindow();

    [DllImport("user32.dll")]
    public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    public static bool IsVisible = true;

    public static void Hide() {
        IntPtr h = GetConsoleWindow();
        if (h != IntPtr.Zero) { ShowWindow(h, 0); IsVisible = false; }
    }

    public static void Show() {
        IntPtr h = GetConsoleWindow();
        if (h != IntPtr.Zero) { ShowWindow(h, 5); IsVisible = true; }
    }
}

public class AgPatcherV5 {
    private static readonly byte[] IneligibleBytes = Encoding.ASCII.GetBytes("ineligible");
    private static readonly byte[] InexigibleBytes = Encoding.ASCII.GetBytes("inexigible");

    private static bool MatchPrefix(byte[] d, int i) {
        return d[i]   == 0x48 && d[i+1] == 0x85 && d[i+2] == 0xC0 &&
               d[i+3] == 0x0F && d[i+4] == 0x84 &&
               d[i+7] == 0x00 && d[i+8] == 0x00;
    }

    public static List<int> FindBinaryPattern(byte[] d) {
        var res = new List<int>();
        int limit = d.Length - 15;
        for (int i = 0; i <= limit; i++) {
            if (MatchPrefix(d, i) &&
                d[i+9] == 0x80 && d[i+10] == 0x78 && d[i+11] == 0x08 && d[i+12] == 0x00 && d[i+13] == 0x74) {
                res.Add(i + 9);
            }
        }
        return res;
    }

    public static bool HasBinaryPatch(byte[] d) {
        int limit = d.Length - 15;
        for (int i = 0; i <= limit; i++) {
            if (MatchPrefix(d, i) &&
                d[i+9] == 0xC6 && d[i+10] == 0x40 && d[i+11] == 0x08 && d[i+12] == 0x01 && d[i+13] == 0x90 && d[i+14] == 0x90) {
                return true;
            }
        }
        return false;
    }

    public static List<int> FindAscii(byte[] d, byte[] needle) {
        var res = new List<int>();
        int nLen = needle.Length;
        int limit = d.Length - nLen;
        byte first = needle[0];
        for (int i = 0; i <= limit; i++) {
            if (d[i] != first) continue;
            bool ok = true;
            for (int j = 1; j < nLen; j++) {
                if (d[i + j] != needle[j]) { ok = false; break; }
            }
            if (ok) res.Add(i);
        }
        return res;
    }

    public static List<int> FindIneligible(byte[] d) {
        return FindAscii(d, IneligibleBytes);
    }

    public static bool HasInexigible(byte[] d) {
        return FindAscii(d, InexigibleBytes).Count > 0;
    }

    public static int PatchIneligibleInPlace(byte[] d, List<int> offsets) {
        int count = 0;
        foreach (int off in offsets) {
            // Change 'l' (0x6C) at offset+3 to 'x' (0x78): ineligible -> inexigible
            d[off + 3] = 0x78;
            count++;
        }
        return count;
    }
}

public class EnvBroadcast {
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern IntPtr SendMessageTimeout(
        IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam,
        uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);

    public static void Refresh() {
        UIntPtr res;
        SendMessageTimeout((IntPtr)0xffff, 0x001A, UIntPtr.Zero, "Environment", 0x0002, 2000, out res);
    }
}

public class LocalDohRelay {
    private UdpClient _udp;
    private volatile bool _running;
    private Thread _thread;
    private readonly object _sendLock = new object();

    public string UpstreamUrl = "";
    public string BindIp = "";
    public bool IsRunning { get { return _running; } }
    public int ProxiedQueries;
    public int BlockedIPv6;
    public int Errors;

    public static byte[] BuildAQuery(string domain) {
        var list = new List<byte>();
        list.AddRange(new byte[] { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 });
        foreach (var label in domain.Split('.')) {
            byte[] b = Encoding.ASCII.GetBytes(label);
            list.Add((byte)b.Length);
            list.AddRange(b);
        }
        list.AddRange(new byte[] { 0x00, 0x00, 0x01, 0x00, 0x01 });
        return list.ToArray();
    }

    public static List<string> ParseARecords(byte[] data) {
        var ips = new List<string>();
        if (data == null || data.Length < 12) return ips;
        int qd = (data[4] << 8) | data[5];
        int an = (data[6] << 8) | data[7];
        if (an <= 0) return ips;

        int pos = 12;
        for (int q = 0; q < qd && pos < data.Length; q++) {
            pos = SkipName(data, pos);
            pos += 4;
        }
        for (int a = 0; a < an && pos + 10 < data.Length; a++) {
            pos = SkipName(data, pos);
            if (pos + 10 > data.Length) break;
            int rtype = (data[pos] << 8) | data[pos + 1];
            int rdlen = (data[pos + 8] << 8) | data[pos + 9];
            pos += 10;
            if (rtype == 1 && rdlen == 4 && pos + 4 <= data.Length) {
                ips.Add(string.Format("{0}.{1}.{2}.{3}", data[pos], data[pos+1], data[pos+2], data[pos+3]));
            }
            pos += rdlen;
        }
        return ips;
    }

    private static int SkipName(byte[] data, int pos) {
        while (pos < data.Length) {
            int len = data[pos];
            if (len == 0) return pos + 1;
            if ((len & 0xC0) == 0xC0) return pos + 2;
            pos += len + 1;
        }
        return pos;
    }

    private static void ParseQuestion(byte[] data, out string qname, out int qtype, out int qEnd) {
        qname = "";
        qtype = 0;
        qEnd = 12;
        if (data == null || data.Length < 17) return;
        int pos = 12;
        var sb = new StringBuilder();
        while (pos < data.Length) {
            int len = data[pos];
            if (len == 0) { pos++; break; }
            if ((len & 0xC0) == 0xC0) { pos += 2; break; }
            if (pos + 1 + len > data.Length) break;
            if (sb.Length > 0) sb.Append('.');
            sb.Append(Encoding.ASCII.GetString(data, pos + 1, len));
            pos += len + 1;
        }
        qname = sb.ToString();
        if (pos + 4 <= data.Length) {
            qtype = (data[pos] << 8) | data[pos + 1];
            qEnd = pos + 4;
        }
    }

    private static byte[] BuildEmptyNoError(byte[] req, int qEnd) {
        if (qEnd < 12 || qEnd > req.Length) qEnd = req.Length;
        byte[] resp = new byte[qEnd];
        Array.Copy(req, 0, resp, 0, qEnd);
        resp[2] = (byte)((req[2] | 0x80) & 0xFD);
        resp[3] = 0x80;
        resp[6] = 0; resp[7] = 0;
        resp[8] = 0; resp[9] = 0;
        resp[10] = 0; resp[11] = 0;
        return resp;
    }

    public static byte[] QueryDoh(string url, byte[] wireQuery, int timeoutMs) {
        var req = (HttpWebRequest)WebRequest.Create(url);
        req.Method = "POST";
        req.ContentType = "application/dns-message";
        req.Accept = "application/dns-message";
        req.Timeout = timeoutMs;
        req.ReadWriteTimeout = timeoutMs;
        req.Proxy = null;
        req.ContentLength = wireQuery.Length;
        using (var rs = req.GetRequestStream()) {
            rs.Write(wireQuery, 0, wireQuery.Length);
        }
        using (var resp = (HttpWebResponse)req.GetResponse())
        using (var s = resp.GetResponseStream())
        using (var ms = new MemoryStream()) {
            s.CopyTo(ms);
            return ms.ToArray();
        }
    }

    public static bool TestTcpPort(string ip, int port, int timeoutMs) {
        try {
            using (var client = new TcpClient()) {
                var ar = client.BeginConnect(ip, port, null, null);
                bool ok = ar.AsyncWaitHandle.WaitOne(timeoutMs, false);
                if (!ok) return false;
                client.EndConnect(ar);
                return true;
            }
        } catch {
            return false;
        }
    }

    public bool Start(string bindIp, int port, string upstreamUrl) {
        Stop();
        BindIp = bindIp;
        UpstreamUrl = upstreamUrl;
        try {
            _udp = new UdpClient(new IPEndPoint(IPAddress.Parse(bindIp), port));
            const int SIO_UDP_CONNRESET = -1744830452;
            _udp.Client.IOControl((IOControlCode)SIO_UDP_CONNRESET, new byte[] { 0, 0, 0, 0 }, null);
        } catch {
            return false;
        }
        _running = true;
        _thread = new Thread(ListenLoop);
        _thread.IsBackground = true;
        _thread.Start();
        return true;
    }

    private void ListenLoop() {
        while (_running) {
            try {
                IPEndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                byte[] req = _udp.Receive(ref remote);
                ThreadPool.QueueUserWorkItem(_ => HandlePacket(req, remote));
            } catch {
                if (!_running) break;
            }
        }
    }

    private void HandlePacket(byte[] req, IPEndPoint remote) {
        string qname;
        int qtype, qEnd;
        ParseQuestion(req, out qname, out qtype, out qEnd);

        if (qtype == 28 || qtype == 65) {
            Interlocked.Increment(ref BlockedIPv6);
            SendSafe(BuildEmptyNoError(req, qEnd), remote);
            return;
        }

        try {
            byte[] resp = QueryDoh(UpstreamUrl, req, 4000);
            if (resp != null && resp.Length >= 12) {
                resp[0] = req[0];
                resp[1] = req[1];
                SendSafe(resp, remote);
                Interlocked.Increment(ref ProxiedQueries);
            }
        } catch {
            Interlocked.Increment(ref Errors);
        }
    }

    private void SendSafe(byte[] data, IPEndPoint remote) {
        lock (_sendLock) {
            try {
                if (_running && _udp != null) _udp.Send(data, data.Length, remote);
            } catch {}
        }
    }

    public void Stop() {
        _running = false;
        try { if (_udp != null) _udp.Close(); } catch {}
        _udp = null;
    }
}
"@
Add-Type -TypeDefinition $csharp -Language CSharp

# Prevent duplicate tray instances
$createdNew = $false
$script:Mutex = New-Object System.Threading.Mutex($true, "Global\AntigravityAllInOneMutex", [ref]$createdNew)
if (-not $createdNew) {
    Write-Host "[!] Antigravity All-in-One is already running in the system tray." -ForegroundColor Yellow
    Start-Sleep -Seconds 2
    exit 0
}

$script:NrptComment    = "AntigravityBypassNRPT_v3"
$script:TestDomain     = "daily-cloudcode-pa.googleapis.com"
$script:BaseDir        = Join-Path $env:LOCALAPPDATA "Programs\antigravity"
$script:AgSettingsPath = Join-Path $env:APPDATA "Antigravity\User\settings.json"
$script:Relay          = New-Object LocalDohRelay
$script:CurrentMode    = "Initializing..."
$script:PatchStatus    = "Checking..."
$script:WaitingForVpn  = $false

$script:TargetDomains = @(
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "generativelanguage.googleapis.com",
    "antigravity.google",
    ".antigravity.google",
    "aistudio.google.com",
    "gemini.google.com",
    "alkalimakersuite-pa.clients6.google.com"
)

$script:DohProviders = @(
    "https://dns.dns-ai.ru/dns-query",
    "https://dns.malw.link/dns-query",
    "https://dns.zapret.moe/dns-query",
    "https://eu.geohide.ru/dns-query",
    "https://dns.bezmezhau.com/dns-query",
    "https://dns.dagami.ru/dns-query",
    "https://dns.geodema.love/dns-query",
    "https://dns.magicdns.ru/dns-query",
    "https://dns.wlrus.cfd/dns-query",
    "https://d.webshiftvpn.ru/dns-query",
    "https://w.quic.best/dns-query"
)

function Show-TrayNotice {
    param([string]$Title, [string]$Text, [string]$IconType = "Info")
    if ($script:TrayIcon) {
        $script:TrayIcon.BalloonTipTitle = $Title
        $script:TrayIcon.BalloonTipText  = $Text
        $script:TrayIcon.BalloonTipIcon  = [System.Windows.Forms.ToolTipIcon]::$IconType
        $script:TrayIcon.ShowBalloonTip(4000)
    }
}

function Update-TrayText {
    if ($script:ItemStatus) {
        $script:ItemStatus.Text = "Mode: $($script:CurrentMode) | Patch: $($script:PatchStatus)"
    }
    if ($script:TrayIcon) {
        $tip = "Antigravity: $($script:CurrentMode) ($($script:PatchStatus))"
        if ($tip.Length -gt 63) { $tip = $tip.Substring(0, 63) }
        $script:TrayIcon.Text = $tip
    }
}

function Is-GoogleDirectIp {
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip)) { return $false }
    return ($Ip -match '^(142\.250\.|142\.251\.|172\.217\.|172\.253\.|216\.58\.|216\.239\.|64\.233\.|74\.125\.|108\.177\.|209\.85\.|173\.194\.)')
}

function Remove-BypassNrptRules {
    try {
        Get-DnsClientNrptRule -ErrorAction SilentlyContinue |
            Where-Object { $_.Comment -eq $script:NrptComment } |
            Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue
        Clear-DnsClientCache -ErrorAction SilentlyContinue
    } catch {}
}

function Stop-SmartDnsMode {
    if ($script:Relay.IsRunning) { $script:Relay.Stop() }
    Remove-BypassNrptRules
}

function Get-ActiveVpnName {
    try {
        $winVpn = Get-VpnConnection -ErrorAction SilentlyContinue | Where-Object { $_.ConnectionStatus -eq "Connected" } | Select-Object -First 1
        if ($winVpn) { return "Windows VPN ($($winVpn.Name))" }
    } catch {}

    $vpnRegex = 'wintun|wireguard|tap-windows|openvpn|sing-box|singbox|tun\d*|vpn|warp|cloudflare|amnezia|hiddify|nekobox|happ|outline|mullvad|proton|v2ray|xray|tailscale|zerotier'
    try {
        $adapters = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" }
        foreach ($a in $adapters) {
            if ($a.Name -match $vpnRegex -or $a.InterfaceDescription -match $vpnRegex) {
                return $a.Name
            }
        }
    } catch {}
    return $null
}

function Get-ExternalGeo {
    try {
        $info = Invoke-RestMethod -Uri "https://ipinfo.io/json" -TimeoutSec 4 -ErrorAction Stop
        return [PSCustomObject]@{ Ip = $info.ip; Country = $info.country }
    } catch {
        return $null
    }
}

function Test-DohProvider {
    param([string]$Url)
    try {
        $q = [LocalDohRelay]::BuildAQuery($script:TestDomain)
        $resp = [LocalDohRelay]::QueryDoh($Url, $q, 2000)
        $ips = [LocalDohRelay]::ParseARecords($resp)
        if ($ips.Count -eq 0) { return [PSCustomObject]@{ Ok = $false; Reason = "No A-record" } }
        $ip = $ips[0]
        if (Is-GoogleDirectIp $ip) { return [PSCustomObject]@{ Ok = $false; Reason = "Direct Google IP ($ip)" } }
        if (-not [LocalDohRelay]::TestTcpPort($ip, 443, 1800)) { return [PSCustomObject]@{ Ok = $false; Reason = "Proxy $ip:443 unreachable" } }
        return [PSCustomObject]@{ Ok = $true; Url = $Url; Ip = $ip; Host = ([Uri]$Url).Host; Reason = "OK ($ip)" }
    } catch {
        return [PSCustomObject]@{ Ok = $false; Reason = "Timeout / Blocked" }
    }
}

function Find-AgFiles {
    $res = @{ Targets = @(); Client = $null }
    if (Test-Path $script:BaseDir) {
        $bins = @(Get-ChildItem -Path $script:BaseDir -Recurse -File -ErrorAction SilentlyContinue |
                  Where-Object { ($_.Name -like "language_server*.exe" -or $_.Name -eq "agy.exe") -and $_.Name -notlike "*.orig" })
        $cli  = Get-ChildItem -Path $script:BaseDir -Depth 2 -Filter "Antigravity.exe" -File -ErrorAction SilentlyContinue |
                Select-Object -First 1
        $res.Targets = @($bins | Select-Object -ExpandProperty FullName)
        if ($cli) { $res.Client = $cli.FullName }
    }
    return $res
}

function Launch-AntigravityClean {
    $f = Find-AgFiles
    if ($f.Client) {
        $env:AG_LS_PROXY = ""
        $env:HTTP_PROXY  = ""
        $env:HTTPS_PROXY = ""
        $env:ALL_PROXY   = ""
        Start-Process -FilePath "explorer.exe" -ArgumentList "`"$($f.Client)`""
        return $true
    }
    return $false
}

function Clean-StaleProxy {
    $fixed = @()

    foreach ($scope in @("User", "Machine")) {
        $agProxy = [Environment]::GetEnvironmentVariable("AG_LS_PROXY", $scope)
        if (-not [string]::IsNullOrWhiteSpace($agProxy)) {
            [Environment]::SetEnvironmentVariable("AG_LS_PROXY", $null, $scope)
            $fixed += "Removed $scope AG_LS_PROXY"
        }
        foreach ($varName in @("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")) {
            $val = [Environment]::GetEnvironmentVariable($varName, $scope)
            if ($val -and ($val -match '127\.0\.0\.1:53129' -or $val -match 'localhost:53129')) {
                [Environment]::SetEnvironmentVariable($varName, $null, $scope)
                $fixed += "Removed $scope $varName"
            }
        }
    }

    if (Test-Path $script:AgSettingsPath) {
        try {
            $raw = [IO.File]::ReadAllText($script:AgSettingsPath, [Text.Encoding]::UTF8)
            if ($raw -match '"http\.proxy"\s*:\s*"[^"]*53129[^"]*"') {
                $newRaw = [regex]::Replace($raw, '("http\.proxy"\s*:\s*)"[^"]*53129[^"]*"', '$1""')
                [IO.File]::WriteAllText($script:AgSettingsPath, $newRaw, (New-Object Text.UTF8Encoding($false)))
                $fixed += "Cleared settings.json http.proxy"
            }
        } catch {}
    }

    $inetKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    $wp = Get-ItemProperty -Path $inetKey -ErrorAction SilentlyContinue
    if ($wp -and $wp.ProxyEnable -eq 1 -and $wp.ProxyServer -match '53129') {
        Set-ItemProperty -Path $inetKey -Name "ProxyEnable" -Value 0 -ErrorAction SilentlyContinue
        $fixed += "Disabled WinProxy (53129)"
    }

    if ($fixed.Count -gt 0) { [EnvBroadcast]::Refresh() }
    return $fixed
}

function Ensure-BinaryPatch {
    param([bool]$Verbose = $false)
    $files = Find-AgFiles
    if ($files.Targets.Count -eq 0) {
        $script:PatchStatus = "Not found"
        if ($Verbose) { Write-Host "      [!] language_server.exe / agy.exe not found in $($script:BaseDir)" -ForegroundColor Yellow }
        return $false
    }

    if ($Verbose -and $files.Client) {
        Write-Host "      Client: $($files.Client)" -ForegroundColor Gray
    }

    $patchedAny = $false
    $allOk      = $true
    $stopped    = $false

    foreach ($binPath in $files.Targets) {
        $binName = Split-Path $binPath -Leaf
        if ($Verbose) { Write-Host "      Target: $binPath" -ForegroundColor Gray }

        try {
            $bytes = [IO.File]::ReadAllBytes($binPath)
            $binMatches  = [AgPatcherV5]::FindBinaryPattern($bytes)
            $strMatches  = [AgPatcherV5]::FindIneligible($bytes)

            $needWrite = ($binMatches.Count -gt 0) -or ($strMatches.Count -gt 0)

            if ($needWrite) {
                if (-not $stopped) {
                    Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like "*antigravity*" -or $_.ProcessName -like "*language_server*" -or $_.ProcessName -eq "agy" } | Stop-Process -Force -ErrorAction SilentlyContinue
                    Start-Sleep -Milliseconds 1200
                    $stopped = $true
                }

                $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
                $bak = "$binPath.$stamp.orig"
                Copy-Item -LiteralPath $binPath -Destination $bak -Force

                if ($binMatches.Count -gt 0) {
                    $patch = [byte[]](0xC6, 0x40, 0x08, 0x01, 0x90, 0x90)
                    foreach ($offset in $binMatches) {
                        for ($j = 0; $j -lt 6; $j++) { $bytes[$offset + $j] = $patch[$j] }
                    }
                }

                $strCount = 0
                if ($strMatches.Count -gt 0) {
                    $strCount = [AgPatcherV5]::PatchIneligibleInPlace($bytes, $strMatches)
                }

                [IO.File]::WriteAllBytes($binPath, $bytes)
                $patchedAny = $true
                if ($Verbose) {
                    Write-Host "      [OK] Patched $binName (ineligible->inexigible: $strCount, bin: $($binMatches.Count))" -ForegroundColor Green
                }
            } else {
                $hasInex = [AgPatcherV5]::HasInexigible($bytes)
                $hasBin  = [AgPatcherV5]::HasBinaryPatch($bytes)
                if ($hasInex -or $hasBin) {
                    if ($Verbose) {
                        Write-Host "      [OK] $binName already patched (inexigible=$hasInex, bin=$hasBin)." -ForegroundColor Green
                    }
                } else {
                    $allOk = $false
                    if ($Verbose) {
                        Write-Host "      [!] ${binName}: no known patterns found." -ForegroundColor Yellow
                    }
                }
            }
        } catch {
            $allOk = $false
            if ($Verbose) { Write-Host "      [ERROR] $binName : $($_.Exception.Message)" -ForegroundColor Red }
        }
    }

    if ($patchedAny) {
        $script:PatchStatus = "Patched"
    } elseif ($allOk) {
        $script:PatchStatus = "OK"
    } else {
        $script:PatchStatus = "Partial"
    }
    return $patchedAny
}

function Setup-NetworkRouting {
    param([bool]$AutoLaunch = $false, [bool]$Verbose = $false)

    $vpn = Get-ActiveVpnName
    if ($vpn) {
        Stop-SmartDnsMode
        $script:WaitingForVpn = $false
        if ($Verbose) { Write-Host "      [OK] Active VPN detected: $vpn" -ForegroundColor Green }
        $geo = Get-ExternalGeo
        if ($geo -and ($geo.Country -in @("RU", "BY"))) {
            $script:CurrentMode = "VPN ($($geo.Country) LEAK!)"
            if ($Verbose) {
                Write-Host "      [WARN] External IP is still $($geo.Ip) ($($geo.Country))!" -ForegroundColor Red
                Write-Host "             Enable TUN mode in VPN or switch server to US/DE/NL." -ForegroundColor Yellow
            }
            Update-TrayText
            Show-TrayNotice -Title "Antigravity: VPN IP Leak!" -Text "VPN '$vpn' is ON, but IP is still $($geo.Country). Enable TUN mode or switch server." -IconType "Warning"
        } else {
            $cStr = if ($geo) { "$($geo.Country)" } else { "ON" }
            $script:CurrentMode = "VPN ($cStr)"
            if ($Verbose) {
                if ($geo) { Write-Host "      [OK] External IP: $($geo.Ip) ($cStr)" -ForegroundColor Green }
                Write-Host "      [OK] Skipping SmartDNS check." -ForegroundColor Green
            }
            Update-TrayText
            if ($AutoLaunch) {
                if ($Verbose) { Write-Host "      [OK] Launching Antigravity..." -ForegroundColor Green }
                Launch-AntigravityClean | Out-Null
            }
        }
        return
    }

    if ($Verbose) { Write-Host "      No VPN detected. Scanning SmartDNS servers..." -ForegroundColor Gray }
    $selected = $null
    foreach ($url in $script:DohProviders) {
        $h = ([Uri]$url).Host
        if ($Verbose) { Write-Host ("      -> {0,-24} " -f $h) -NoNewline -ForegroundColor Gray }
        $res = Test-DohProvider -Url $url
        if ($res.Ok) {
            if ($Verbose) { Write-Host "[SELECTED] $($res.Reason)" -ForegroundColor Green }
            $selected = $res
            break
        } else {
            if ($Verbose) { Write-Host "[SKIP] $($res.Reason)" -ForegroundColor DarkGray }
        }
    }

    if ($selected) {
        $bindIp = ""
        foreach ($cand in @("127.0.0.53", "127.0.0.54", "127.0.0.55")) {
            if ($script:Relay.Start($cand, 53, $selected.Url)) { $bindIp = $cand; break }
        }
        if ($bindIp) {
            Remove-BypassNrptRules
            foreach ($dom in $script:TargetDomains) {
                Add-DnsClientNrptRule -Namespace $dom -NameServers $bindIp -Comment $script:NrptComment -ErrorAction SilentlyContinue | Out-Null
            }
            Clear-DnsClientCache -ErrorAction SilentlyContinue
            $script:WaitingForVpn = $false
            $script:CurrentMode = "SmartDNS ($($selected.Host))"
            if ($Verbose) {
                Write-Host "      [OK] Local DoH relay active on ${bindIp}:53 -> $($selected.Host)" -ForegroundColor Green
                Write-Host "      [OK] NRPT rules applied for Google AI domains." -ForegroundColor Green
            }
            Update-TrayText
            if ($AutoLaunch) {
                if ($Verbose) { Write-Host "      [OK] Launching Antigravity..." -ForegroundColor Green }
                Launch-AntigravityClean | Out-Null
            }
            return
        }
    }

    Stop-SmartDnsMode
    $script:WaitingForVpn = $true
    $script:CurrentMode = "Need VPN"
    if ($Verbose) {
        Write-Host ""
        Write-Host "      [!] All SmartDNS servers are unreachable (blocked by ISP)." -ForegroundColor Yellow
        Write-Host "      >>> Please TURN ON your VPN (TUN mode, US/DE/NL)." -ForegroundColor Cyan
        Write-Host "      >>> Watchdog will detect VPN automatically and launch Antigravity." -ForegroundColor Gray
    }
    Update-TrayText
    Show-TrayNotice -Title "Antigravity: Turn ON VPN!" -Text "All SmartDNS blocked. Patch is OK - turn on your VPN and IDE will launch automatically." -IconType "Warning"
}

function Invoke-WatchdogTick {
    param([bool]$Manual = $false)

    $actions = @()
    $wasRunning = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like "*antigravity*" }).Count -gt 0
    $needRestart = $false

    $proxyFixes = Clean-StaleProxy
    if ($proxyFixes.Count -gt 0) {
        $actions += $proxyFixes
        if ($wasRunning) { $needRestart = $true }
    }

    $patchedNow = Ensure-BinaryPatch -Verbose $false
    if ($patchedNow) {
        $actions += "Patched Antigravity (ineligible->inexigible)"
        if ($wasRunning) { $needRestart = $true }
    }

    $vpnNow = Get-ActiveVpnName
    if ($vpnNow -and ($script:Relay.IsRunning -or $script:WaitingForVpn)) {
        $shouldLaunch = $script:WaitingForVpn -and (-not $wasRunning)
        Setup-NetworkRouting -AutoLaunch $shouldLaunch -Verbose $false
    } elseif ($Manual) {
        Setup-NetworkRouting -AutoLaunch $false -Verbose $false
    }

    if ($needRestart) {
        Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like "*antigravity*" -or $_.ProcessName -like "*language_server*" -or $_.ProcessName -eq "agy" } | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 1000
        Launch-AntigravityClean | Out-Null
        $actions += "Restarted Antigravity"
    }

    if ($actions.Count -gt 0) {
        Show-TrayNotice -Title "Antigravity Watchdog: Fixed!" -Text ($actions -join "; ") -IconType "Info"
    } elseif ($Manual) {
        Show-TrayNotice -Title "Antigravity Watchdog" -Text "Check complete. Mode: $($script:CurrentMode) | Patch: $($script:PatchStatus)." -IconType "Info"
    }

    Update-TrayText
}

# ======================================================================
# VISIBLE STARTUP SEQUENCE IN CONSOLE
# ======================================================================
Write-Host "======================================================================" -ForegroundColor DarkCyan
Write-Host "  ANTIGRAVITY ALL-IN-ONE v4  (INELIGIBLE PATCH + WATCHDOG + VPN/DNS)" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor DarkCyan

Write-Host "[1/5] Cleaning old NRPT rules and checking stale 53129 proxy..."
Remove-BypassNrptRules
$pFixes = Clean-StaleProxy
if ($pFixes.Count -gt 0) {
    foreach ($f in $pFixes) { Write-Host "      [FIXED] $f" -ForegroundColor Green }
} else {
    Write-Host "      [OK] No stale 53129 proxy found." -ForegroundColor Green
}

Write-Host "[2/5] Checking files and applying patches (ineligible->inexigible + bin)..."
Ensure-BinaryPatch -Verbose $true | Out-Null

# Build System Tray UI
$script:TrayIcon = New-Object System.Windows.Forms.NotifyIcon
$script:TrayIcon.Icon = [System.Drawing.SystemIcons]::Shield
$script:TrayIcon.Text = "Antigravity All-in-One v4"
$script:TrayIcon.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip

$script:ItemStatus = $menu.Items.Add("Mode: Starting...")
$script:ItemStatus.Enabled = $false

$menu.Items.Add("-") | Out-Null

$itemLaunch = $menu.Items.Add("Launch Antigravity")
$itemLaunch.Add_Click({
    if (-not (Launch-AntigravityClean)) {
        Show-TrayNotice -Title "Antigravity" -Text "Antigravity.exe not found." -IconType "Warning"
    }
})

$itemFix = $menu.Items.Add("Force Fix, Patch & Re-check Network")
$itemFix.Add_Click({ Invoke-WatchdogTick -Manual $true })

$itemConsole = $menu.Items.Add("Show / Hide Console")
$itemConsole.Add_Click({
    if ([ConsoleHelper]::IsVisible) { [ConsoleHelper]::Hide() } else { [ConsoleHelper]::Show() }
})

$menu.Items.Add("-") | Out-Null

$itemExit = $menu.Items.Add("Exit (Stop Relay & Clean NRPT)")
$itemExit.Add_Click({
    $timer.Stop()
    Stop-SmartDnsMode
    $script:TrayIcon.Visible = $false
    $script:TrayIcon.Dispose()
    try { $script:Mutex.ReleaseMutex() } catch {}
    [System.Windows.Forms.Application]::Exit()
})

$script:TrayIcon.ContextMenuStrip = $menu

Write-Host "[3/5] Checking VPN / SmartDNS routing..."
$alreadyOpen = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like "*antigravity*" }).Count -gt 0
Setup-NetworkRouting -AutoLaunch (-not $alreadyOpen) -Verbose $true

Write-Host "[4/5] Background watchdog armed (checks every 15s)." -ForegroundColor Green
Write-Host "----------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "[5/5] Done! Hiding to system tray in 3 seconds..." -ForegroundColor Cyan
Write-Host "      (Right-click the shield icon near the clock for menu / exit)" -ForegroundColor DarkGray
Start-Sleep -Seconds 3

[ConsoleHelper]::Hide()
Show-TrayNotice -Title "Antigravity All-in-One v4" -Text "Running in tray. Mode: $($script:CurrentMode) | Patch: $($script:PatchStatus)." -IconType "Info"

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 15000
$timer.Add_Tick({ Invoke-WatchdogTick -Manual $false })
$timer.Start()

[System.Windows.Forms.Application]::Run()