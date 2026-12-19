<#
.SYNOPSIS
    Amr's ATM Assessment - v2.1
    NCR Personas / APTRA ATM security assessment automation (Windows).

.DESCRIPTION
    Single-file PowerShell collector for AUTHORISED ATM penetration tests.
    Runs 17 phases, writes a verbose human log, a machine-readable findings
    JSON/CSV, a security-baseline benchmark (controls CSV) with PASS/FAIL per
    control, a full host enumeration (JSON, TXT and one CSV per table), a
    self-contained HTML report, and (optionally) crackable Radmin hash lines.

    -WindowsOnly assesses the host as a plain Windows machine: every ATM
    phase and ATM-profile control is switched off.

    Phases
      1  Host context & NCR/APTRA software inventory
      2  Local users & administrators
      3  ATM service accounts (sstauto et al) & auto-logon
      4  UAC / elevation misconfiguration
      5  Credential hunting (registry, files, vaults, unattend)
      6  eJournal & camera archives (cardholder data at rest)
      7  Radmin Server hash extraction (v2 + v3, hashcat-ready)
      8  XFS registry, service-provider DLL integrity & trace config
      9  XFS API direct interaction (P/Invoke, bitness-aware)
      10 Application whitelisting & endpoint security posture
      11 Kiosk / lockdown breakout posture
      12 Local privilege-escalation surface
      13 Disk encryption & boot integrity
      14 Removable media & device control
      15 Network exposure
      16 Security baseline benchmark (Windows L1/L2 + ATM profile)
      17 Host enumeration (full inventory, nothing sampled)

.PARAMETER OutputDir
    Where to write results. Defaults to ".\Amrs Output" next to the script,
    falling back to %TEMP% if that is not writable (e.g. read-only USB).

.PARAMETER Phases
    Which phases to run, e.g. -Phases 7,8,9. Default: all.

.PARAMETER NoRedact
    Write secrets and PANs to the log UNMASKED. Off by default: on a live
    ATM the output file would otherwise become cardholder data itself.

.PARAMETER Fast
    Skip the deep recursive filesystem scans in phases 5 and 6.

.PARAMETER SkipXfsApi
    Do not touch the XFS API at all (phase 9 becomes registry-only). Use on an
    in-service ATM, or where Add-Type would trip application whitelisting.

.PARAMETER ProveCdmLock
    SAFE impact proof: WFSLock the Cash Dispenser, log the result, WFSUnlock.
    Demonstrates exclusive control of the dispenser WITHOUT dispensing cash.
    Requires a typed confirmation unless -Force is also supplied.

.PARAMETER Relaunch32
    Re-execute this script under 32-bit PowerShell. XFS on ATMs is almost
    always 32-bit, and a 64-bit process cannot P/Invoke a 32-bit msxfs.dll.

.PARAMETER AllowNonAdmin
    Run without local administrator. Useful and encouraged: it shows what a
    kiosk-level or terminal-user attacker can actually reach.

.PARAMETER WindowsOnly
    Assess the host as a plain Windows machine, with no ATM content at all.
    Runs the Windows sections of the baseline benchmark (phase 16, sections
    1-10) and the full host enumeration (phase 17). ATM-only phases
    (1,3,6,7,8,9,10,11,14) and ATM-profile controls are dropped even if
    requested; generic phases (2,4,5,12,13,15) can still be added explicitly
    with -Phases.

.PARAMETER NoHtml
    Do not write the HTML report.

.PARAMETER OpenReport
    Open the HTML report in the default browser when the run finishes.

.EXAMPLE
    .\Amrs-ATM-Automate-Script.ps1
    Full assessment, secrets masked, results under '.\Amrs Output\Run_<ts>'.

.EXAMPLE
    .\Amrs-ATM-Automate-Script.ps1 -Phases 7,8,9 -Relaunch32
    Radmin + XFS only, re-executed in 32-bit PowerShell so msxfs.dll loads.

.EXAMPLE
    .\Amrs-ATM-Automate-Script.ps1 -AllowNonAdmin -Phases 11,12
    What a kiosk-level attacker sees: lockdown posture and privesc surface.

.EXAMPLE
    .\Amrs-ATM-Automate-Script.ps1 -Phases 16 -OpenReport
    Security baseline only (Windows + ATM profile), HTML report opened at the end.

.EXAMPLE
    .\Amrs-ATM-Automate-Script.ps1 -AllowNonAdmin -Phases 17
    Host enumeration only: services, drivers, processes, tasks, autoruns,
    ports, shares, firewall rules, accounts, software, certificates and
    devices, in the report and as enumeration.json / .txt / CSV.

.EXAMPLE
    .\Amrs-ATM-Automate-Script.ps1 -WindowsOnly
    Plain Windows baseline for a non-ATM host: no XFS, journal, kiosk or ATM controls.

.NOTES
    Author  : Amr Kadry
    Target  : NCR Personas / APTRA ATMs (Windows Embedded / IoT / 7 / 10)
    Version : 2.1

    AUTHORISED TESTING ONLY. Read-only by design: this script never dispenses
    cash, never writes to an XFS device, and never changes system configuration.
#>

[CmdletBinding()]
param(
    [string]   $OutputDir,
    [int[]]    $Phases = (1..17),
    [switch]   $NoRedact,
    [switch]   $Fast,
    [switch]   $SkipXfsApi,
    [switch]   $ProveCdmLock,
    [switch]   $Relaunch32,
    [switch]   $AllowNonAdmin,
    [switch]   $WindowsOnly,
    [switch]   $NoHtml,
    [switch]   $OpenReport,
    [switch]   $Force,
    [int]      $MaxScanSeconds = 180,
    [int]      $MaxScanFiles   = 20000
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'   # progress bars are painfully slow on ATM-class CPUs
$script:ExitCode       = 0
$script:ToolName       = "Amr's ATM Assessment"
$script:ToolVersion    = '2.1'

# Windows-only mode: assess the host as a plain Windows machine. ATM-only
# phases are removed even when listed; with no -Phases, the baseline and the
# host enumeration run.
$script:AtmOnlyPhases = @(1, 3, 6, 7, 8, 9, 10, 11, 14)
$script:DroppedPhases = @()
if ($WindowsOnly) {
    if (-not $PSBoundParameters.ContainsKey('Phases')) { $Phases = @(16, 17) }
    $script:DroppedPhases = @($Phases | Where-Object { $script:AtmOnlyPhases -contains $_ })
    $Phases = @($Phases | Where-Object { $script:AtmOnlyPhases -notcontains $_ })
    if ($Phases.Count -eq 0) { $Phases = @(16, 17) }
}

# ============================================================
#  BITNESS RELAUNCH (before anything else touches the system)
# ============================================================

$script:SelfPath = if ($PSCommandPath) { $PSCommandPath } else { $MyInvocation.MyCommand.Definition }

if ($Relaunch32 -and [Environment]::Is64BitProcess) {
    $ps32 = Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path $ps32) {
        Write-Host '[*] Relaunching under 32-bit PowerShell for XFS compatibility...' -ForegroundColor Cyan
        $fwd = @()
        foreach ($kv in $PSBoundParameters.GetEnumerator()) {
            if ($kv.Key -eq 'Relaunch32') { continue }
            if ($kv.Value -is [switch]) { if ($kv.Value.IsPresent) { $fwd += "-$($kv.Key)" } }
            elseif ($kv.Value -is [array]) { $fwd += "-$($kv.Key)"; $fwd += ($kv.Value -join ',') }
            else { $fwd += "-$($kv.Key)"; $fwd += "$($kv.Value)" }
        }
        & $ps32 -NoProfile -ExecutionPolicy Bypass -File $script:SelfPath @fwd
        exit $LASTEXITCODE
    }
    Write-Host "[!] 32-bit PowerShell not found at $ps32 - continuing in the current process." -ForegroundColor Yellow
}

# ============================================================
#  OUTPUT SETUP
# ============================================================

$ScriptDir = Split-Path -Parent $script:SelfPath
$Timestamp = Get-Date -Format 'yyyy-MM-dd_HH-mm-ss'

function Test-Writable {
    param([string]$Path)
    try {
        if (-not (Test-Path $Path)) { New-Item -ItemType Directory -Path $Path -Force -ErrorAction Stop | Out-Null }
        $probe = Join-Path $Path (".w" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
        [IO.File]::WriteAllText($probe, 'x')
        Remove-Item $probe -Force -ErrorAction SilentlyContinue
        return $true
    } catch { return $false }
}

if (-not $OutputDir) { $OutputDir = Join-Path $ScriptDir 'Amrs Output' }
if (-not (Test-Writable $OutputDir)) {
    $fallback = Join-Path $env:TEMP "AmrsATM_$Timestamp"
    Write-Host "[!] '$OutputDir' is not writable - falling back to $fallback" -ForegroundColor Yellow
    $OutputDir = $fallback
    if (-not (Test-Writable $OutputDir)) { throw 'No writable output directory available.' }
}

$RunDir     = Join-Path $OutputDir "Run_$Timestamp"
New-Item -ItemType Directory -Path $RunDir -Force | Out-Null
$LogFile    = Join-Path $RunDir 'ATM-Assessment.log'
$JsonFile   = Join-Path $RunDir 'findings.json'
$CsvFile    = Join-Path $RunDir 'findings.csv'
$ControlsCsv = Join-Path $RunDir 'controls.csv'
$HtmlFile   = Join-Path $RunDir $(if ($WindowsOnly) { 'Windows-Baseline-Report.html' } else { 'ATM-Assessment-Report.html' })
$RadminReg  = Join-Path $RunDir 'Radmin-Registry.reg'
$RadminHash = Join-Path $RunDir 'Radmin-hashes.txt'
$BlobDir    = Join-Path $RunDir 'blobs'

# The output directory will hold credentials and possibly PANs. Lock it down to
# the current user + Administrators, and break inheritance from the parent.
try {
    $acl = Get-Acl $RunDir
    $acl.SetAccessRuleProtection($true, $false)
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
        $me, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
        'BUILTIN\Administrators', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    Set-Acl -Path $RunDir -AclObject $acl -ErrorAction Stop
} catch { }

# ============================================================
#  LOGGING
# ============================================================

# StreamWriter rather than Add-Content: Add-Content reopens the file per line,
# which costs minutes over a run this verbose. UTF-8 so the box-drawing and
# arrow characters below survive (the v1 log mangled them under ANSI).
$script:Writer = New-Object System.IO.StreamWriter($LogFile, $false, (New-Object System.Text.UTF8Encoding($true)))
$script:Writer.AutoFlush = $true

# Severity colours for findings and failed controls: Critical dark red, High
# red, Medium dark yellow, Low light yellow, Info blue. A VT-capable console gets
# exact RGB (the stock PowerShell console remaps DarkYellow to near-white);
# anything else gets the nearest ConsoleColor.
$script:SevConsole = @{ CRITICAL = 'DarkRed'; HIGH = 'Red'; MEDIUM = 'DarkYellow'; LOW = 'Yellow'; INFO = 'Blue' }
$script:SevRgb     = @{ CRITICAL = '197;15;31'; HIGH = '231;72;86'; MEDIUM = '193;156;0'; LOW = '249;241;165'; INFO = '59;120;255' }
$script:UseVt      = $false
try { $script:UseVt = ($host.Name -eq 'ConsoleHost') -and [bool]$host.UI.SupportsVirtualTerminal -and -not [Console]::IsOutputRedirected } catch { }

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO', [string]$Severity)
    $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level.PadRight(8), $Message
    $sev = if ($Severity) { $Severity.ToUpper() } elseif ($Level -match '^(CRITICAL|HIGH|MEDIUM|LOW)$') { $Level.ToUpper() } else { '' }
    if ($sev -and $script:SevConsole.ContainsKey($sev)) {
        if ($script:UseVt) {
            $e = [string][char]27
            Write-Host ($e + '[38;2;' + $script:SevRgb[$sev] + 'm' + $line + $e + '[0m')
        } else {
            Write-Host $line -ForegroundColor $script:SevConsole[$sev]
        }
    } else {
        $colour = switch ($Level) {
            'WARNING'  { 'Yellow' }
            'SUCCESS'  { 'Green' }
            'SECTION'  { 'Cyan' }
            'VERBOSE'  { 'DarkGray' }
            'ERROR'    { 'Magenta' }
            default    { 'Gray' }
        }
        Write-Host $line -ForegroundColor $colour
    }
    $script:Writer.WriteLine($line)
}

function Write-Banner {
    param([string]$Title)
    $sep = '=' * 72
    $txt = "`r`n$sep`r`n  $Title`r`n$sep"
    Write-Host $txt -ForegroundColor Cyan
    $script:Writer.WriteLine($txt)
}

function Write-SubBanner {
    param([string]$Title)
    $txt = "`r`n  --- $Title " + ('-' * [Math]::Max(0, 60 - $Title.Length))
    Write-Host $txt -ForegroundColor DarkCyan
    $script:Writer.WriteLine($txt)
}

# ============================================================
#  FINDINGS MODEL
# ============================================================

$script:Findings = New-Object System.Collections.ArrayList
$script:Phase    = 0

function Add-Finding {
    param(
        [Parameter(Mandatory)][ValidateSet('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')][string]$Severity,
        [Parameter(Mandatory)][string]$Title,
        [string]$Asset = $env:COMPUTERNAME,
        [string]$Detail,
        [string]$Evidence,
        [string]$Impact,
        [string]$Remediation,
        [string]$Ref
    )
    $null = $script:Findings.Add([pscustomobject]@{
        Severity    = $Severity
        Phase       = $script:Phase
        Title       = $Title
        Asset       = $Asset
        Detail      = $Detail
        Evidence    = $Evidence
        Impact      = $Impact
        Remediation = $Remediation
        Ref         = $Ref
        Observed    = (Get-Date -Format 's')
    })
    Write-Log ('[FINDING/{0}] {1}' -f $Severity, $Title) $Severity -Severity $Severity
    if ($Detail)   { Write-Log ('    ' + $Detail) 'VERBOSE' }
    if ($Evidence) { Write-Log ('    evidence: ' + $Evidence) 'VERBOSE' }
}

# ============================================================
#  REDACTION  (default ON - the log must not itself become CHD)
# ============================================================

function Test-Luhn {
    param([string]$Digits)
    if ($Digits -notmatch '^\d{12,19}$') { return $false }
    $sum = 0
    $alt = $false
    for ($i = $Digits.Length - 1; $i -ge 0; $i--) {
        $d = [int]::Parse($Digits[$i])
        if ($alt) { $d *= 2; if ($d -gt 9) { $d -= 9 } }
        $sum += $d
        $alt = -not $alt
    }
    return ($sum % 10 -eq 0)
}

function Protect-Pan {
    # Luhn-validate before masking, so random 16-digit IDs are not reported as
    # card numbers. v1 flagged any 16 digits and wrote them to disk in full.
    param([string]$Text)
    if ($NoRedact) { return $Text }
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    return [regex]::Replace($Text, '(?<!\d)(\d[\d \-]{10,22}\d)(?!\d)', {
        param($m)
        $raw = $m.Groups[1].Value
        $d = ($raw -replace '[^\d]', '')
        if (Test-Luhn $d) {
            return $d.Substring(0, 6) + ('*' * ($d.Length - 10)) + $d.Substring($d.Length - 4) + '[PAN-MASKED]'
        }
        return $raw
    })
}

function Protect-Secret {
    param([string]$Text)
    if ($NoRedact) { return $Text }
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $t = Protect-Pan $Text
    # Mask the value side of password-ish assignments; keep the key name visible
    # so the finding is still actionable.
    $t = [regex]::Replace($t,
        '(?i)((?:pass(?:word|wd)?|pwd|secret|apikey|api_key|token|credential)\s*[:=]\s*)(\x22|\x27)?([^\s\x22\x27,;<>]{1,200})',
        { param($m) $m.Groups[1].Value + $m.Groups[2].Value + ('<REDACTED:' + $m.Groups[3].Value.Length + 'ch>') })
    # ISO/IEC 7813 track 2
    $t = [regex]::Replace($t, ';\d{12,19}=\d{4,}\?', ';<TRACK2-MASKED>?')
    return $t
}

function Show-Secret {
    # Display form for a recovered secret: length plus a short SHA-1, so the
    # same password can be correlated across a fleet without storing plaintext.
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return '(empty)' }
    if ($NoRedact) { return $Value }
    $sha = [Security.Cryptography.SHA1]::Create()
    try {
        $h = ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Value)) | ForEach-Object { $_.ToString('x2') }) -join ''
    } finally { $sha.Dispose() }
    return '<REDACTED len=' + $Value.Length + ' sha1=' + $h.Substring(0, 16) + '>'
}

# ============================================================
#  COMPAT HELPERS  (WES7 / POSReady ATMs may only have PS 2.0)
# ============================================================

$script:PSMajor = $PSVersionTable.PSVersion.Major

function Test-Cmd {
    param([string]$Name)
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

function Get-Wmi {
    param([string]$Class, [string]$Filter)
    if (Test-Cmd 'Get-CimInstance') {
        if ($Filter) { Get-CimInstance -ClassName $Class -Filter $Filter -ErrorAction SilentlyContinue }
        else { Get-CimInstance -ClassName $Class -ErrorAction SilentlyContinue }
    } else {
        if ($Filter) { Get-WmiObject -Class $Class -Filter $Filter -ErrorAction SilentlyContinue }
        else { Get-WmiObject -Class $Class -ErrorAction SilentlyContinue }
    }
}

function Get-OsInfo {
    if (-not $script:OsCache) { $script:OsCache = Get-Wmi 'Win32_OperatingSystem' }
    return $script:OsCache
}

function Get-CsInfo {
    if (-not $script:CsCache) { $script:CsCache = Get-Wmi 'Win32_ComputerSystem' }
    return $script:CsCache
}

function Get-RegValue {
    # Null-safe single value read; returns $null when the key or value is absent.
    param([string]$Path, [string]$Name)
    try {
        $k = Get-ItemProperty -Path $Path -ErrorAction Stop
        if ($null -eq $k) { return $null }
        return $k.$Name
    } catch { return $null }
}

function Get-RegValues {
    param([string]$Path)
    try {
        $p = Get-ItemProperty -Path $Path -ErrorAction Stop
        return @($p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Provider|Drive)$' })
    } catch { return @() }
}

function Format-Hex {
    param([byte[]]$Bytes, [int]$Max = 0)
    if (-not $Bytes -or $Bytes.Length -eq 0) { return '' }
    $b = if ($Max -gt 0 -and $Bytes.Length -gt $Max) { $Bytes[0..($Max - 1)] } else { $Bytes }
    $s = ($b | ForEach-Object { $_.ToString('X2') }) -join ''
    if ($Max -gt 0 -and $Bytes.Length -gt $Max) { $s += '...(+' + ($Bytes.Length - $Max) + 'B)' }
    return $s
}

function Save-Blob {
    # Persist binary evidence in full. v1 only hex-dumped the first 48-64 bytes,
    # which is not enough to parse or crack anything offline.
    param([byte[]]$Bytes, [string]$Name)
    if (-not (Test-Path $BlobDir)) { New-Item -ItemType Directory -Path $BlobDir -Force | Out-Null }
    $p = Join-Path $BlobDir (($Name -replace '[^\w\.\-]', '_') + '.bin')
    [IO.File]::WriteAllBytes($p, $Bytes)
    return $p
}

function Get-PeMachineType {
    # Reads the PE COFF Machine field. Needed because 64-bit PowerShell cannot
    # P/Invoke a 32-bit msxfs.dll - the usual reason phase 9 silently "fails".
    param([string]$Path)
    try {
        $fs = [IO.File]::OpenRead($Path)
        try {
            $br = New-Object IO.BinaryReader($fs)
            if ($br.ReadUInt16() -ne 0x5A4D) { return 'NOT-PE' }
            $fs.Position = 0x3C
            $peOff = $br.ReadUInt32()
            $fs.Position = $peOff
            if ($br.ReadUInt32() -ne 0x00004550) { return 'NOT-PE' }
            switch ($br.ReadUInt16()) {
                0x014C  { return 'x86' }
                0x8664  { return 'x64' }
                0x01C4  { return 'ARM' }
                0xAA64  { return 'ARM64' }
                default { return 'UNKNOWN' }
            }
        } finally { $fs.Dispose() }
    } catch { return 'ERROR' }
}

function Get-WeakAcl {
    # Allow-ACEs granting write-equivalent rights to a non-administrative
    # principal. On an ATM this is the whole game: a terminal-level account
    # that can write an XFS service-provider DLL owns the cash dispenser.
    param([string]$Path)
    $weak = @()
    try {
        $acl = Get-Acl -Path $Path -ErrorAction Stop
        foreach ($ace in $acl.Access) {
            if ($ace.AccessControlType -ne 'Allow') { continue }
            $id = "$($ace.IdentityReference)"
            $isLowPriv = $id -match '(?i)^(Everyone|BUILTIN\\Users|NT AUTHORITY\\(Authenticated Users|INTERACTIVE)|.*\\(Users|Everyone))$' -or $id -match '(?i)sstauto|kiosk|operator'
            if (-not $isLowPriv) { continue }
            if ("$($ace.FileSystemRights)" -match 'Write|Modify|FullControl|TakeOwnership|ChangePermissions|CreateFiles|Delete') {
                $weak += ('{0} = {1}' -f $id, $ace.FileSystemRights)
            }
        }
    } catch { }
    return $weak
}

function Get-FileTrust {
    param([string]$Path)
    $sig = 'unchecked'
    $signer = ''
    try {
        if (Test-Cmd 'Get-AuthenticodeSignature') {
            $s = Get-AuthenticodeSignature -FilePath $Path -ErrorAction Stop
            $sig = "$($s.Status)"
            if ($s.SignerCertificate) { $signer = "$($s.SignerCertificate.Subject)" }
        }
    } catch { }
    return [pscustomobject]@{
        Path      = $Path
        Machine   = (Get-PeMachineType $Path)
        Signature = $sig
        Signer    = $signer
        WeakAcl   = (Get-WeakAcl $Path)
    }
}

function Get-BoundedFiles {
    # Recursive enumeration under a wall-clock and file-count budget. v1 walked
    # each search root once per file pattern (10 full recursive walks), which on
    # an Atom-class ATM could run for the better part of an hour.
    param(
        [string]$Path,
        [string[]]$Extensions,
        [int]$MaxFiles = 5000,
        [int]$MaxSeconds = 60,
        [long]$MaxBytes = 5MB
    )
    $sw  = [Diagnostics.Stopwatch]::StartNew()
    $out = New-Object System.Collections.ArrayList
    try {
        foreach ($f in (Get-ChildItem -Path $Path -Recurse -Force -ErrorAction SilentlyContinue)) {
            if ($sw.Elapsed.TotalSeconds -gt $MaxSeconds) { Write-Log "    (time budget reached scanning $Path)" 'VERBOSE'; break }
            if ($out.Count -ge $MaxFiles) { Write-Log "    (file cap reached scanning $Path)" 'VERBOSE'; break }
            if ($f.PSIsContainer) { continue }
            if ($Extensions -and ($Extensions -notcontains $f.Extension.ToLower())) { continue }
            if ($f.Length -gt $MaxBytes) { continue }
            $null = $out.Add($f)
        }
    } catch { }
    return $out
}

function Invoke-Phase {
    # Every phase is isolated: one broken check can no longer abort the run.
    param([int]$Number, [string]$Title, [scriptblock]$Body)
    if ($Phases -notcontains $Number) { Write-Log "Phase $Number ($Title) skipped by -Phases" 'VERBOSE'; return }
    $script:Phase = $Number
    Write-Banner ('PHASE {0} : {1}' -f $Number, $Title)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try { & $Body }
    catch {
        Write-Log "Phase $Number aborted: $($_.Exception.Message)" 'ERROR'
        Write-Log "$($_.ScriptStackTrace)" 'VERBOSE'
        $script:ExitCode = 2
    }
    Write-Log ('Phase {0} finished in {1:N1}s' -f $Number, $sw.Elapsed.TotalSeconds) 'VERBOSE'
}


# ============================================================
#  PREFLIGHT
# ============================================================

$header = @"
###############################################################
#                                                             #
#   $(('{0}  v{1}' -f $script:ToolName, $script:ToolVersion).PadRight(58))#
#   $($(if ($WindowsOnly) { 'Windows baseline assessment (ATM checks off)' } else { 'NCR Personas / APTRA security assessment' }).PadRight(58))#
#                                                             #
#   Date      : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
#   Host      : $env:COMPUTERNAME
#   User      : $env:USERDOMAIN\$env:USERNAME
#   Process   : $(if([Environment]::Is64BitProcess){'64-bit'}else{'32-bit'}) PowerShell $($PSVersionTable.PSVersion)
#   Redaction : $(if($NoRedact){'OFF  <-- output will contain plaintext secrets'}else{'ON (PAN/secret masked)'})
#                                                             #
#   AUTHORISED TESTING ONLY                                   #
###############################################################
"@
Write-Host $header -ForegroundColor Green
$script:Writer.WriteLine($header)

$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$script:IsAdmin  = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$script:IsSystem = $identity.IsSystem

if (-not $script:IsAdmin -and -not $AllowNonAdmin) {
    Write-Log 'Not running as local Administrator. Many checks will be incomplete.' 'WARNING'
    Write-Log 'Re-run elevated, or pass -AllowNonAdmin to deliberately assess the low-privilege view.' 'WARNING'
    $script:Writer.Flush(); $script:Writer.Dispose()
    exit 1
}

Write-Log "Output directory : $RunDir"
Write-Log "Administrator    : $script:IsAdmin" $(if ($script:IsAdmin) { 'SUCCESS' } else { 'WARNING' })
Write-Log "SYSTEM           : $script:IsSystem"
Write-Log "Language mode    : $($ExecutionContext.SessionState.LanguageMode)"
Write-Log "Phases selected  : $($Phases -join ',')"
if ($WindowsOnly) {
    Write-Log 'Mode             : Windows only - ATM phases and ATM-profile controls are off' 'WARNING'
    if ($script:DroppedPhases.Count) { Write-Log "ATM phases dropped: $($script:DroppedPhases -join ',')" 'WARNING' }
}
if ($Fast) { Write-Log 'Fast mode: deep filesystem scans will be skipped.' 'WARNING' }

# Language mode is checked up front, not in the last phase: it decides whether
# the XFS P/Invoke in phase 9 can run at all.
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Write-Log "PowerShell is in $($ExecutionContext.SessionState.LanguageMode) - Add-Type and Win32 calls are blocked, phase 9 will degrade to registry only." 'WARNING'
}

# ============================================================
#  PHASE 1 : HOST CONTEXT & NCR SOFTWARE INVENTORY
# ============================================================

Invoke-Phase 1 'HOST CONTEXT & NCR SOFTWARE INVENTORY' {

    $os = Get-OsInfo
    $cs = Get-CsInfo

    $sysInfo = [ordered]@{
        'Hostname'      = $env:COMPUTERNAME
        'OS'            = $os.Caption
        'OS Version'    = $os.Version
        'OS Build'      = $os.BuildNumber
        'Architecture'  = $os.OSArchitecture
        'Install Date'  = $os.InstallDate
        'Last Boot'     = $os.LastBootUpTime
        'Manufacturer'  = $cs.Manufacturer
        'Model'         = $cs.Model
        'Domain'        = $cs.Domain
        'PartOfDomain'  = $cs.PartOfDomain
        'Workgroup'     = $cs.Workgroup
        'Current User'  = "$env:USERDOMAIN\$env:USERNAME"
        'TimeZone'      = (Get-Wmi 'Win32_TimeZone').Caption
    }
    foreach ($k in $sysInfo.Keys) { Write-Log ('  {0,-14} : {1}' -f $k, $sysInfo[$k]) }

    # --- Patch currency. ATMs are notoriously years behind. ---
    Write-SubBanner 'Patch Level'
    try {
        $hf = Get-Wmi 'Win32_QuickFixEngineering' | Where-Object { $_.InstalledOn } |
              Sort-Object { [datetime]$_.InstalledOn } -Descending
        $count = @($hf).Count
        Write-Log "  Hotfixes recorded : $count"
        if ($count -gt 0) {
            $newest = [datetime]$hf[0].InstalledOn
            $ageDays = [int]((Get-Date) - $newest).TotalDays
            Write-Log ("  Most recent patch : {0:yyyy-MM-dd} ({1} days ago)  [{2}]" -f $newest, $ageDays, $hf[0].HotFixID)
            foreach ($h in $hf) {
                Write-Log ('    {0}  {1:yyyy-MM-dd}' -f $h.HotFixID, [datetime]$h.InstalledOn) 'VERBOSE'
            }
            if ($ageDays -gt 180) {
                Add-Finding -Severity 'HIGH' -Title 'ATM is significantly behind on security patches' `
                    -Detail "Most recent hotfix installed $ageDays days ago ($($hf[0].HotFixID))." `
                    -Evidence ('newest={0:yyyy-MM-dd} total={1}' -f $newest, $count) `
                    -Impact 'Public exploits for patched local and remote vulnerabilities remain viable against the terminal.' `
                    -Remediation 'Bring the ATM into the managed patch cycle; agree a maintenance window with the operations team.' `
                    -Ref 'CWE-1104'
            }
        } else {
            Write-Log '  No hotfix data available (common on Embedded images using offline servicing).' 'WARNING'
        }
    } catch { Write-Log "  Patch enumeration failed: $($_.Exception.Message)" 'VERBOSE' }

    # Unsupported OS build check
    $caption = "$($os.Caption)"
    if ($caption -match '(?i)XP|Embedded Standard 2009|POSReady|Windows 7|Server 2008') {
        Add-Finding -Severity 'HIGH' -Title 'ATM runs an operating system past end of support' `
            -Detail $caption `
            -Evidence "$caption build $($os.BuildNumber)" `
            -Impact 'No vendor security updates; known kernel and driver vulnerabilities are permanently unpatched.' `
            -Remediation 'Migrate to a supported Windows 10 IoT Enterprise LTSC image, or document a compensating isolation control.' `
            -Ref 'CWE-1104'
    }

    # --- NCR / ATM software footprint ---
    Write-SubBanner 'ATM Software Footprint (filesystem)'
    $ncrPaths = @(
        'C:\Program Files\NCR', 'C:\Program Files (x86)\NCR',
        'C:\Program Files\NCR\APTRA', 'C:\Program Files (x86)\NCR\APTRA',
        'C:\NCR', 'C:\APTRA', 'C:\WOSA\XFS', 'C:\XFS',
        'C:\Program Files\Common Files\XFS', 'C:\Program Files (x86)\Common Files\XFS',
        'C:\Program Files\Diebold', 'C:\Program Files (x86)\Wincor Nixdorf',
        'C:\Program Files (x86)\KAL', 'C:\Program Files\Phoenix'
    )
    foreach ($p in $ncrPaths) {
        if (Test-Path $p) {
            Write-Log "  [FOUND] $p" 'SUCCESS'
            foreach ($item in (Get-ChildItem $p -Force -ErrorAction SilentlyContinue)) {
                Write-Log ('      {0}   {1}' -f $item.Name, $item.LastWriteTime) 'VERBOSE'
            }
            $weak = Get-WeakAcl $p
            if ($weak) {
                Add-Finding -Severity 'CRITICAL' -Title 'ATM application directory is writable by a non-administrative principal' `
                    -Detail "$p grants write access to: $($weak -join '; ')" `
                    -Evidence ($weak -join '; ') `
                    -Impact 'A terminal-level or kiosk account can replace ATM application and XFS binaries, which leads to full control of the dispenser and card reader.' `
                    -Remediation 'Restrict the directory tree to SYSTEM and Administrators; remove Users/Everyone write ACEs.' `
                    -Ref 'CWE-732'
            }
        } else {
            Write-Log "  [absent] $p" 'VERBOSE'
        }
    }

    Write-SubBanner 'Installed ATM / Remote-Access Software (registry)'
    $uninstallKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $interesting = 'NCR|APTRA|Edge|XFS|Solidcore|McAfee|Radmin|Phoenix|Vista ATM|Diebold|Wincor|KAL|TeamViewer|VNC|AnyDesk|LogMeIn|Kaseya|ScreenConnect|Dameware'
    foreach ($rk in $uninstallKeys) {
        Get-ItemProperty $rk -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -match $interesting } |
            ForEach-Object {
                Write-Log ('  [installed] {0}  v{1}  ({2})' -f $_.DisplayName, $_.DisplayVersion, $_.Publisher) 'SUCCESS'
                if ($_.DisplayName -match 'TeamViewer|VNC|AnyDesk|LogMeIn|Kaseya|ScreenConnect|Dameware|Radmin') {
                    Add-Finding -Severity 'MEDIUM' -Title "Third-party remote-access software installed: $($_.DisplayName)" `
                        -Detail "Version $($_.DisplayVersion). Remote-control software on an ATM widens the remote attack surface and is frequently the jackpotting entry point." `
                        -Evidence "$($_.DisplayName) v$($_.DisplayVersion)" `
                        -Impact 'An attacker who recovers or cracks the remote-access credential gains interactive control of the terminal.' `
                        -Remediation 'Remove unused remote-access agents; where required, restrict to a management VLAN with per-host unique credentials and MFA.' `
                        -Ref 'CWE-1393'
                }
            }
    }

    # --- Which process owns the ATM application, and as whom ---
    Write-SubBanner 'ATM Application Processes'
    $atmProcPattern = 'aptra|ncr|edge|xfs|sst|dispenser|cashdisp|journal|vista|probase|kal'
    foreach ($proc in (Get-Wmi 'Win32_Process' | Where-Object { $_.Name -match $atmProcPattern })) {
        $owner = ''
        try {
            if ($proc.GetOwner) { $o = $proc.GetOwner(); $owner = "$($o.Domain)\$($o.User)" }
        } catch { }
        Write-Log ('  PID {0,-6} {1,-28} user={2}' -f $proc.ProcessId, $proc.Name, $owner)
        Write-Log ('      cmdline: {0}' -f (Protect-Secret "$($proc.CommandLine)")) 'VERBOSE'
    }
}

# ============================================================
#  PHASE 2 : LOCAL USERS & ADMINISTRATORS
# ============================================================

Invoke-Phase 2 'LOCAL USERS & ADMINISTRATORS' {

    Write-SubBanner 'Local Users'
    $users = @()
    if (Test-Cmd 'Get-LocalUser') {
        $users = Get-LocalUser -ErrorAction SilentlyContinue
        foreach ($u in $users) {
            $status = if ($u.Enabled) { 'ENABLED' } else { 'disabled' }
            $last   = if ($u.LastLogon) { $u.LastLogon.ToString('yyyy-MM-dd HH:mm') } else { 'never' }
            Write-Log ('  {0,-24} {1,-9} lastLogon={2}' -f $u.Name, $status, $last)
            Write-Log ('      pwdSet={0} pwdRequired={1} pwdExpires={2} sid={3}' -f $u.PasswordLastSet, $u.PasswordRequired, $u.PasswordExpires, $u.SID) 'VERBOSE'

            if ($u.Enabled -and -not $u.PasswordRequired) {
                # UF_PASSWD_NOTREQD only means a blank password is permitted, not
                # that the account has one. Confirm by hand before reporting.
                Add-Finding -Severity 'HIGH' -Title "Enabled local account '$($u.Name)' permits a blank password" `
                    -Detail 'The UF_PASSWD_NOTREQD flag is set, so this account may authenticate with an empty password. Verify with a logon attempt before reporting - the flag alone does not prove the password is blank.' `
                    -Evidence "$($u.Name) SID=$($u.SID)" `
                    -Impact 'Anyone with console or network access to the terminal can authenticate as this account without a credential.' `
                    -Remediation 'Set a unique strong password, or disable the account if unused.' `
                    -Ref 'CWE-258'
            }
            if ($u.Enabled -and $u.PasswordExpires -eq $null -and $u.PasswordLastSet) {
                Write-Log '      note: password set to never expire' 'VERBOSE'
            }
        }
    } else {
        Write-Log '  Get-LocalUser unavailable (PS 2.0) - using WMI' 'VERBOSE'
        foreach ($u in (Get-Wmi 'Win32_UserAccount' -Filter 'LocalAccount=True')) {
            Write-Log ('  {0,-24} disabled={1} lockout={2} sid={3}' -f $u.Name, $u.Disabled, $u.Lockout, $u.SID)
        }
    }

    Write-SubBanner 'Administrators Group'
    $admins = @()
    if (Test-Cmd 'Get-LocalGroupMember') {
        $admins = Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue
        foreach ($m in $admins) {
            Write-Log ('  [admin] {0,-34} type={1} source={2}' -f $m.Name, $m.ObjectClass, $m.PrincipalSource)
        }
    } else {
        foreach ($line in (net localgroup Administrators 2>&1)) { Write-Log "  $line" 'VERBOSE' }
    }

    # More than a couple of local admins on a kiosk appliance is an issue in itself.
    $localAdminCount = @($admins | Where-Object { $_.PrincipalSource -eq 'Local' -and $_.ObjectClass -eq 'User' }).Count
    if ($localAdminCount -gt 2) {
        Add-Finding -Severity 'MEDIUM' -Title "Excessive local administrators on the terminal ($localAdminCount)" `
            -Detail (($admins | ForEach-Object { $_.Name }) -join ', ') `
            -Evidence "count=$localAdminCount" `
            -Impact 'Each additional administrative account is another credential that, if reused across the fleet, compromises every ATM.' `
            -Remediation 'Reduce to the minimum required; use per-host unique passwords (LAPS or the vendor equivalent).' `
            -Ref 'CWE-269'
    }

    Write-SubBanner 'Password Policy'
    foreach ($line in (net accounts 2>&1)) { Write-Log "  $line" }

    Write-SubBanner 'Built-in Administrator Status'
    $builtin = $users | Where-Object { "$($_.SID)" -match '-500$' }
    if ($builtin) {
        Write-Log ('  {0} (SID -500) enabled={1}' -f $builtin.Name, $builtin.Enabled)
        if ($builtin.Enabled -and $builtin.Name -eq 'Administrator') {
            Add-Finding -Severity 'LOW' -Title 'Built-in Administrator account is enabled and not renamed' `
                -Detail 'RID 500 account is enabled under its default name.' `
                -Evidence "$($builtin.Name) SID=$($builtin.SID)" `
                -Impact 'Provides a known, non-lockout-protected target for offline and online password attacks.' `
                -Remediation 'Rename and disable the built-in Administrator; use named administrative accounts.' `
                -Ref 'CWE-1392'
        }
    }
}

# ============================================================
#  PHASE 3 : ATM SERVICE ACCOUNTS & AUTO-LOGON
# ============================================================

Invoke-Phase 3 'ATM SERVICE ACCOUNTS & AUTO-LOGON' {

    # v1 only looked for 'sstauto'. The equivalent account is named differently
    # across vendors and site builds, so probe the whole family.
    $candidates = @('sstauto', 'ncruser', 'ncr', 'atmuser', 'atm', 'sst', 'kiosk', 'operator', 'edgeuser', 'aptra')
    $svcAccounts = @()

    if (Test-Cmd 'Get-LocalUser') {
        $all = Get-LocalUser -ErrorAction SilentlyContinue
        foreach ($c in $candidates) {
            $hit = $all | Where-Object { $_.Name -eq $c }
            if ($hit) { $svcAccounts += $hit }
        }
        # Also catch site-specific naming
        $svcAccounts += $all | Where-Object { $_.Description -match '(?i)auto|kiosk|terminal|unattended|service' }
        $svcAccounts = $svcAccounts | Sort-Object Name -Unique
    }

    if (-not $svcAccounts) {
        Write-Log '  No ATM/kiosk service account matched the known naming patterns.' 'INFO'
    }

    foreach ($sa in $svcAccounts) {
        Write-SubBanner "Service account: $($sa.Name)"
        Write-Log ('  enabled={0} pwdRequired={1} pwdLastSet={2} lastLogon={3}' -f $sa.Enabled, $sa.PasswordRequired, $sa.PasswordLastSet, $sa.LastLogon)
        Write-Log ('  description: {0}' -f $sa.Description) 'VERBOSE'
        Write-Log ('  sid        : {0}' -f $sa.SID) 'VERBOSE'

        # Group memberships - exact SID comparison, not a substring match
        $inGroups = @()
        if (Test-Cmd 'Get-LocalGroup') {
            foreach ($g in (Get-LocalGroup -ErrorAction SilentlyContinue)) {
                try {
                    $members = Get-LocalGroupMember -Group $g.Name -ErrorAction Stop
                    if ($members | Where-Object { "$($_.SID)" -eq "$($sa.SID)" }) { $inGroups += $g.Name }
                } catch { }
            }
        }
        if ($inGroups) { Write-Log ('  groups: {0}' -f ($inGroups -join ', ')) 'WARNING' }

        if ($inGroups -contains 'Administrators' -and $sa.Enabled) {
            Add-Finding -Severity 'CRITICAL' -Title "ATM auto-logon account '$($sa.Name)' is a local administrator" `
                -Detail "Account is enabled and a member of: $($inGroups -join ', ')." `
                -Evidence "$($sa.Name) SID=$($sa.SID) groups=$($inGroups -join ',')" `
                -Impact 'The unattended session that the ATM boots into already holds administrative rights, so any kiosk breakout is an immediate full compromise of the terminal - no privilege escalation step required.' `
                -Remediation 'Run the ATM application under a least-privilege account; grant only the specific rights the XFS stack requires.' `
                -Ref 'CWE-250'
        }
    }

    # --- Auto-logon ---
    Write-SubBanner 'Winlogon Auto-Logon Configuration'
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if (Test-Path $wl) {
        $p = Get-ItemProperty $wl -ErrorAction SilentlyContinue   # read once, not four times
        Write-Log ('  AutoAdminLogon     : {0}' -f $p.AutoAdminLogon)
        Write-Log ('  DefaultUserName    : {0}' -f $p.DefaultUserName)
        Write-Log ('  DefaultDomainName  : {0}' -f $p.DefaultDomainName)
        Write-Log ('  AutoLogonCount     : {0}' -f $p.AutoLogonCount) 'VERBOSE'
        Write-Log ('  ForceAutoLogon     : {0}' -f $p.ForceAutoLogon) 'VERBOSE'

        if ($p.DefaultPassword) {
            Add-Finding -Severity 'CRITICAL' -Title 'Auto-logon password stored in cleartext in the registry' `
                -Detail "HKLM\...\Winlogon\DefaultPassword is set for $($p.DefaultDomainName)\$($p.DefaultUserName)." `
                -Evidence ("DefaultUserName={0} DefaultPassword={1}" -f $p.DefaultUserName, (Show-Secret "$($p.DefaultPassword)")) `
                -Impact 'Any account that can read HKLM recovers the interactive ATM account password. If that password is reused across the estate, one terminal compromises the fleet.' `
                -Remediation 'Remove DefaultPassword and use the LSA secret path (sysinternals Autologon) or, preferably, an account with no interactive password at all. Rotate the password estate-wide.' `
                -Ref 'CWE-256'
        } else {
            Write-Log '  DefaultPassword    : not present' 'VERBOSE'
        }

        # Autologon can also be stashed as an LSA secret (DefaultPassword in LSA).
        if ($p.AutoAdminLogon -eq '1' -and -not $p.DefaultPassword) {
            Write-Log '  AutoAdminLogon enabled with no registry password: credential is likely an LSA secret (recoverable as SYSTEM).' 'WARNING'
            Add-Finding -Severity 'MEDIUM' -Title 'Unattended auto-logon enabled (credential held as an LSA secret)' `
                -Detail 'AutoAdminLogon=1 with no DefaultPassword value, so the credential is stored in the LSA secret DefaultPassword.' `
                -Evidence 'AutoAdminLogon=1, DefaultPassword absent' `
                -Impact 'The credential is recoverable by any SYSTEM-level code on the terminal, and the terminal boots into an interactive session with no authentication.' `
                -Remediation 'Accept only with a least-privilege ATM account plus full-disk encryption and physical controls on the top box.' `
                -Ref 'CWE-256'
        }
    }
}

# ============================================================
#  PHASE 4 : UAC / ELEVATION MISCONFIGURATION
# ============================================================

Invoke-Phase 4 'UAC / ELEVATION MISCONFIGURATION' {

    $uacKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    if (-not (Test-Path $uacKey)) {
        Write-Log 'UAC policy key missing - unusual configuration.' 'WARNING'
        return
    }
    $u = Get-ItemProperty $uacKey -ErrorAction SilentlyContinue

    $checks = @(
        @{ Name = 'EnableLUA';                   Desc = 'UAC master switch' }
        @{ Name = 'ConsentPromptBehaviorAdmin';  Desc = 'Admin elevation prompt (0=silent elevate, 1=creds, 2=consent, 5=consent for non-Windows)' }
        @{ Name = 'ConsentPromptBehaviorUser';   Desc = 'Standard user elevation prompt (0=auto-deny)' }
        @{ Name = 'PromptOnSecureDesktop';       Desc = 'Prompt on the secure desktop' }
        @{ Name = 'EnableInstallerDetection';    Desc = 'Installer detection' }
        @{ Name = 'ValidateAdminCodeSignatures'; Desc = 'Only elevate signed and validated binaries' }
        @{ Name = 'EnableSecureUIAPaths';        Desc = 'UIAccess integrity enforcement' }
        @{ Name = 'EnableVirtualization';        Desc = 'File and registry virtualisation' }
        @{ Name = 'FilterAdministratorToken';    Desc = 'Admin Approval Mode for RID 500' }
        @{ Name = 'LocalAccountTokenFilterPolicy'; Desc = 'Remote UAC token filtering (1 = disabled, enables remote admin)' }
    )

    foreach ($c in $checks) {
        $v = $u.($c.Name)
        if ($null -eq $v) { Write-Log ('  {0,-32} : not set (OS default applies)' -f $c.Name) 'VERBOSE'; continue }
        Write-Log ('  {0,-32} : {1}   {2}' -f $c.Name, $v, $c.Desc)
    }

    if ($u.EnableLUA -eq 0) {
        Add-Finding -Severity 'HIGH' -Title 'UAC is disabled (EnableLUA = 0)' `
            -Detail 'With EnableLUA=0 every member of Administrators runs with a full token and no elevation boundary exists.' `
            -Evidence 'EnableLUA=0' `
            -Impact 'Any code running as the ATM account, if that account is administrative, executes with full administrative rights with no prompt and no audit trail.' `
            -Remediation 'Set EnableLUA=1 and ConsentPromptBehaviorAdmin=2; validate the ATM application still starts.' `
            -Ref 'CWE-250'
    }
    if ($u.ConsentPromptBehaviorAdmin -eq 0 -and $u.EnableLUA -ne 0) {
        Add-Finding -Severity 'MEDIUM' -Title 'Administrators elevate silently (ConsentPromptBehaviorAdmin = 0)' `
            -Detail 'Elevation is granted without a consent or credential prompt.' `
            -Evidence 'ConsentPromptBehaviorAdmin=0' `
            -Impact 'Malicious code in an administrative session elevates with no user interaction.' `
            -Remediation 'Set ConsentPromptBehaviorAdmin=2 (consent on the secure desktop).' `
            -Ref 'CWE-250'
    }
    if ($u.LocalAccountTokenFilterPolicy -eq 1) {
        Add-Finding -Severity 'MEDIUM' -Title 'Remote UAC filtering disabled (LocalAccountTokenFilterPolicy = 1)' `
            -Detail 'Local administrative accounts receive a full token over the network.' `
            -Evidence 'LocalAccountTokenFilterPolicy=1' `
            -Impact 'A recovered local admin hash or password is directly usable for remote administration (pass-the-hash to the ATM).' `
            -Remediation 'Remove the value so remote logons for local accounts are token-filtered.' `
            -Ref 'CWE-269'
    }

    Write-SubBanner 'AlwaysInstallElevated'
    $aieU = Get-RegValue 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
    $aieM = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
    Write-Log "  HKCU=$aieU  HKLM=$aieM"
    if ($aieU -eq 1 -and $aieM -eq 1) {
        Add-Finding -Severity 'HIGH' -Title 'AlwaysInstallElevated enabled in both hives' `
            -Detail 'Any user can install an MSI package as SYSTEM.' `
            -Evidence 'HKCU=1 HKLM=1' `
            -Impact 'Direct, reliable local privilege escalation to SYSTEM from the kiosk account using a crafted MSI - no exploit needed.' `
            -Remediation 'Set both values to 0 or remove them via Group Policy.' `
            -Ref 'CWE-269'
    }

    Write-SubBanner 'Auto-Elevating Binaries Present'
    $bypassBins = @('fodhelper.exe', 'computerdefaults.exe', 'sdclt.exe', 'eventvwr.exe', 'mmc.exe',
                    'cmstp.exe', 'wsreset.exe', 'slui.exe', 'DismHost.exe', 'CompMgmtLauncher.exe')
    $present = @()
    foreach ($b in $bypassBins) {
        $f = Get-Command $b -ErrorAction SilentlyContinue
        if ($f) { $present += $b; Write-Log ('  [present] {0,-24} {1}' -f $b, $f.Source) 'VERBOSE' }
    }
    if ($present) {
        Write-Log ('  {0} known auto-elevating binaries reachable.' -f $present.Count) 'INFO'
        Write-Log '  (Informational on its own - only exploitable combined with EnableLUA=1 + ConsentPromptBehaviorAdmin=0/5 and an admin-group session.)' 'VERBOSE'
    }
}


# ============================================================
#  PHASE 5 : CREDENTIAL HUNTING
# ============================================================

Invoke-Phase 5 'CREDENTIAL HUNTING' {

    Write-SubBanner 'Stored Credentials (cmdkey / Credential Manager)'
    foreach ($line in (cmdkey /list 2>&1)) {
        if ("$line" -match 'Target:|Type:|User:|Local machine') { Write-Log ('  ' + "$line".Trim()) }
    }
    if (Test-Cmd 'vaultcmd') {
        foreach ($line in (vaultcmd /listcreds:"Windows Credentials" /all 2>&1)) { Write-Log ('  ' + "$line".Trim()) 'VERBOSE' }
    }

    Write-SubBanner 'Wi-Fi Profile Keys'
    try {
        $names = netsh wlan show profiles 2>&1 | Select-String 'All User Profile' | ForEach-Object { ("$_" -split ':', 2)[-1].Trim() }
        foreach ($n in $names) {
            $k = netsh wlan show profile name="$n" key=clear 2>&1 | Select-String 'Key Content'
            if ($k) {
                $key = ("$k" -split ':', 2)[-1].Trim()
                Add-Finding -Severity 'MEDIUM' -Title "Wireless pre-shared key recoverable from the ATM: '$n'" `
                    -Detail 'netsh wlan show profile key=clear returns the PSK to any administrator.' `
                    -Evidence ("SSID={0} key={1}" -f $n, (Show-Secret $key)) `
                    -Impact 'Grants an attacker who compromises one terminal access to the wireless network the ATM estate sits on.' `
                    -Remediation 'Use 802.1X with per-device certificates rather than a shared PSK, or wire the terminal.' `
                    -Ref 'CWE-522'
            }
        }
    } catch { Write-Log '  Wireless enumeration unavailable.' 'VERBOSE' }

    Write-SubBanner 'Known Credential Registry Locations'
    $credRegPaths = @(
        'HKLM:\SOFTWARE\RealVNC\WinVNC4', 'HKLM:\SOFTWARE\RealVNC\vncserver',
        'HKLM:\SOFTWARE\WOW6432Node\RealVNC\WinVNC4',
        'HKLM:\SOFTWARE\TightVNC\Server', 'HKLM:\SOFTWARE\WOW6432Node\TightVNC\Server',
        'HKLM:\SOFTWARE\ORL\WinVNC3\Default', 'HKCU:\SOFTWARE\ORL\WinVNC3\Default',
        'HKLM:\SOFTWARE\TeamViewer', 'HKLM:\SOFTWARE\WOW6432Node\TeamViewer',
        'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities',
        'HKLM:\SOFTWARE\NCR\APTRA', 'HKLM:\SOFTWARE\NCR\Platform', 'HKLM:\SOFTWARE\NCR',
        'HKLM:\SOFTWARE\WOW6432Node\NCR',
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
        'HKCU:\SOFTWARE\SimonTatham\PuTTY\Sessions'
    )
    foreach ($rp in $credRegPaths) {
        if (-not (Test-Path $rp)) { continue }
        Write-Log "  [key] $rp" 'VERBOSE'
        foreach ($v in (Get-RegValues $rp)) {
            if ($v.Name -notmatch '(?i)pass|pwd|secret|key|cred|auth|token|community|vnc') { continue }
            $display = if ($v.Value -is [byte[]]) { '[binary ' + $v.Value.Length + 'B] ' + (Format-Hex $v.Value 32) } else { Show-Secret "$($v.Value)" }
            Add-Finding -Severity 'HIGH' -Title "Credential material in registry: $rp -> $($v.Name)" `
                -Detail 'A credential-bearing registry value is readable at this path.' `
                -Evidence "$($v.Name) = $display" `
                -Impact 'Recoverable by any account with read access to the hive; VNC and SNMP values in particular are trivially reversible or directly reusable.' `
                -Remediation 'Remove the stored credential, or move the product to a credential store with per-host unique secrets.' `
                -Ref 'CWE-256'
            if ($v.Value -is [byte[]]) { $null = Save-Blob $v.Value ("reg_" + ($rp -replace '[:\\]', '_') + "_" + $v.Name) }
        }
    }

    Write-SubBanner 'Unattended Install / Provisioning Artefacts'
    $unattend = @(
        'C:\unattend.xml', 'C:\Windows\Panther\unattend.xml', 'C:\Windows\Panther\Unattend\unattend.xml',
        'C:\Windows\system32\sysprep\unattend.xml', 'C:\Windows\system32\sysprep\Panther\unattend.xml',
        'C:\sysprep.inf', 'C:\sysprep\sysprep.xml', 'C:\Windows\Panther\setupinfo',
        'C:\Windows\debug\NetSetup.log', 'C:\Windows\Panther\UnattendGC\setupact.log'
    )
    foreach ($f in $unattend) {
        if (-not (Test-Path $f)) { continue }
        $hits = Get-Content $f -ErrorAction SilentlyContinue | Select-String 'Password|AdminPassword|UserAccounts|PlainText'
        if ($hits) {
            Add-Finding -Severity 'HIGH' -Title "Provisioning file retains credential material: $f" `
                -Detail 'Deployment artefact left on the terminal after imaging.' `
                -Evidence (($hits | Select-Object -First 5 | ForEach-Object { Protect-Secret "$($_.Line)".Trim() }) -join ' | ') `
                -Impact 'Image-build credentials are usually identical across the whole ATM estate, so recovering one yields fleet-wide access.' `
                -Remediation 'Delete provisioning artefacts as a final imaging step and rotate any credential they contained.' `
                -Ref 'CWE-522'
        } else {
            Write-Log "  [present, no credential strings] $f" 'VERBOSE'
        }
    }

    if ($Fast) { Write-Log '  Skipping deep configuration-file scan (-Fast).' 'WARNING'; return }

    Write-SubBanner 'Configuration File Credential Scan'
    $searchPaths = @(
        "$env:USERPROFILE\Desktop", "$env:USERPROFILE\Documents",
        'C:\NCR', 'C:\APTRA', 'C:\Program Files\NCR', 'C:\Program Files (x86)\NCR',
        'C:\WOSA', 'C:\XFS', 'C:\temp', 'C:\Temp', 'C:\inetpub', 'C:\Scripts', 'C:\Install'
    )
    $exts = @('.ini', '.cfg', '.conf', '.config', '.xml', '.txt', '.log', '.bak', '.old', '.properties', '.json', '.ps1', '.bat', '.cmd', '.vbs')

    # The key must be followed by a separator and a real-looking value. Matching
    # the bare word "password" (as v1 did) flags every piece of documentation,
    # source comment and API reference on the disk - in testing that produced
    # over two hundred findings on a single host, which buries the real ones.
    $credPattern = '(?i)\b(password|passwd|pwd|secret|apikey|api_key|accesskey|access_key|connectionstring|privatekey)\b\s*[:=]\s*["'']?[^\s"''<>$%{},;]{4,}'
    $placeholder = '(?i)[:=]\s*["'']?(\$|%|\{|<|\[|null\b|changeme|xxx+|\*\*\*|your[_-]?|example|placeholder|todo)'
    # Developer and framework trees generate noise without ATM relevance.
    $excludeDir  = '(?i)\\(node_modules|\.git|\.svn|packages|site-packages|dist-info|obj|\.vs|\.nuget|AppData\\Local\\(Temp|Microsoft)|WinSxS)\\'
    $perRoot     = [int]($MaxScanSeconds / [Math]::Max(1, $searchPaths.Count))
    $maxPerRoot  = 25

    foreach ($sp in $searchPaths) {
        if (-not (Test-Path $sp)) { continue }
        Write-Log "  scanning $sp ..." 'VERBOSE'
        $reported = 0
        $suppressed = 0
        # One bounded walk per root, filtering by extension in-pass. v1 did a
        # separate full recursive walk for each of ten wildcard patterns.
        foreach ($f in (Get-BoundedFiles -Path $sp -Extensions $exts -MaxFiles $MaxScanFiles -MaxSeconds ([Math]::Max(10, $perRoot)))) {
            if ($f.FullName -match $excludeDir) { continue }
            try {
                $content = Get-Content $f.FullName -ErrorAction SilentlyContinue -TotalCount 800
                if (-not $content) { continue }
                $hits = @($content | Select-String -Pattern $credPattern | Where-Object { "$($_.Line)" -notmatch $placeholder })
                if (-not $hits) { continue }
                if ($reported -ge $maxPerRoot) {
                    $suppressed++
                    Write-Log ('    [suppressed] {0}' -f $f.FullName) 'VERBOSE'
                    continue
                }
                $reported++
                $ev = ($hits | Select-Object -First 4 | ForEach-Object { 'L' + $_.LineNumber + ': ' + (Protect-Secret "$($_.Line)".Trim()) }) -join ' | '
                Add-Finding -Severity 'MEDIUM' -Title "Possible credential in configuration file: $($f.Name)" `
                    -Detail $f.FullName `
                    -Evidence $ev `
                    -Impact 'Credentials in on-disk configuration are readable by anyone who reaches the filesystem, including after a disk-theft or offline-boot attack.' `
                    -Remediation 'Move secrets to DPAPI-protected or vendor-managed storage and remove the plaintext copies.' `
                    -Ref 'CWE-256'
            } catch { }
        }
        if ($suppressed -gt 0) {
            Write-Log ("  {0} further matching files under {1} were suppressed (cap {2} per root) - see VERBOSE lines." -f $suppressed, $sp, $maxPerRoot) 'WARNING'
        }
    }
}

# ============================================================
#  PHASE 6 : eJOURNAL & CAMERA ARCHIVES (CARDHOLDER DATA AT REST)
# ============================================================

Invoke-Phase 6 'eJOURNAL & CAMERA ARCHIVES' {

    Write-SubBanner 'eJournal Discovery'
    $ejPaths = @(
        'C:\NCR\eJournal', 'C:\NCR\Journal', 'C:\Program Files\NCR\eJournal',
        'C:\Program Files (x86)\NCR\eJournal', 'C:\APTRA\eJournal', 'C:\NCR\APTRA\eJournal',
        'C:\Users\sstauto\AppData\Local\NCR\eJournal', 'D:\eJournal', 'E:\eJournal',
        'C:\NCR\EJ', 'C:\ProgramData\NCR\eJournal'
    )
    $ejReg = @('HKLM:\SOFTWARE\NCR\eJournal', 'HKLM:\SOFTWARE\WOW6432Node\NCR\eJournal', 'HKLM:\SOFTWARE\NCR\APTRA\eJournal')
    foreach ($r in $ejReg) {
        if (-not (Test-Path $r)) { continue }
        Write-Log "  [registry] $r" 'VERBOSE'
        foreach ($v in (Get-RegValues $r)) {
            Write-Log ('      {0} = {1}' -f $v.Name, $v.Value) 'VERBOSE'
            if ($v.Name -match '(?i)path|dir|folder|location|archive|backup' -and "$($v.Value)") { $ejPaths += "$($v.Value)" }
        }
    }

    foreach ($p in ($ejPaths | Select-Object -Unique)) {
        if (-not (Test-Path $p)) { continue }
        Write-Log "  [found] eJournal directory: $p" 'SUCCESS'

        $weak = Get-WeakAcl $p
        if ($weak) {
            Add-Finding -Severity 'HIGH' -Title 'Electronic journal directory is readable or writable by a low-privilege principal' `
                -Detail "$p : $($weak -join '; ')" `
                -Evidence ($weak -join '; ') `
                -Impact 'The electronic journal records transaction detail and, on many builds, masked or unmasked card data. Write access additionally allows an attacker to erase the forensic record of a cash-out.' `
                -Remediation 'Restrict the journal tree to SYSTEM, Administrators and the ATM service account only.' `
                -Ref 'CWE-732'
        }

        $files = Get-BoundedFiles -Path $p -MaxFiles 5000 -MaxSeconds 45 -MaxBytes 50MB
        $size  = ($files | Measure-Object -Property Length -Sum).Sum
        Write-Log ('      files={0} total={1:N2} MB' -f @($files).Count, ($size / 1MB))

        if (-not $Fast) {
            $samples = $files | Where-Object { $_.Extension -match '(?i)\.(ej|jrn|log|txt|xml|dat|csv)$' } | Select-Object -First 25
            foreach ($s in $samples) {
                try {
                    $c = Get-Content $s.FullName -TotalCount 200 -ErrorAction SilentlyContinue
                    if (-not $c) { continue }
                    # Luhn-validated PAN detection: far fewer false positives than
                    # v1's "any 16 digits", and the evidence below is masked.
                    $panLines = @()
                    foreach ($line in $c) {
                        foreach ($m in [regex]::Matches("$line", '(?<!\d)(\d[\d \-]{10,22}\d)(?!\d)')) {
                            $d = ($m.Groups[1].Value -replace '[^\d]', '')
                            if (Test-Luhn $d) { $panLines += "$line"; break }
                        }
                    }
                    $track2 = $c | Select-String ';\d{12,19}=\d{4,}\?'
                    if ($panLines -or $track2) {
                        Add-Finding -Severity 'CRITICAL' -Title 'Unmasked cardholder data found in the electronic journal' `
                            -Detail "$($s.FullName) contains Luhn-valid primary account numbers$(if($track2){' and ISO 7813 track 2 data'}) in cleartext." `
                            -Evidence (($panLines | Select-Object -First 3 | ForEach-Object { Protect-Pan ("$_".Trim()) }) -join ' | ') `
                            -Impact 'Cardholder data at rest in cleartext on the terminal. A disk theft, offline boot, or any filesystem read reproduces card numbers for cloning and card-not-present fraud. This is a direct PCI DSS requirement 3 failure.' `
                            -Remediation 'Enable PAN truncation or masking in the journal configuration, encrypt the journal at rest, and purge historical journals holding full PANs.' `
                            -Ref 'CWE-312 / PCI DSS 3.4'
                    }
                } catch { }
            }
        }

        foreach ($bd in (Get-ChildItem -Path $p -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)backup|archive|old|bak' })) {
            Write-Log ('      [archive dir] {0}  modified {1}' -f $bd.FullName, $bd.LastWriteTime) 'WARNING'
        }
    }

    Write-SubBanner 'Camera / Surveillance Archive Discovery'
    $camPaths = @(
        'C:\NCR\Camera', 'C:\NCR\CameraImages', 'C:\NCR\Surveillance', 'C:\NCR\CameraArchive',
        'C:\Program Files\NCR\Camera', 'C:\APTRA\Camera', 'C:\NCR\APTRA\ImageArchive',
        'D:\Camera', 'D:\CameraBackup', 'E:\Camera', 'C:\ProgramData\NCR\Camera'
    )
    foreach ($r in @('HKLM:\SOFTWARE\NCR\Camera', 'HKLM:\SOFTWARE\WOW6432Node\NCR\Camera', 'HKLM:\SOFTWARE\NCR\APTRA\Camera', 'HKLM:\SOFTWARE\NCR\ImageArchive')) {
        if (-not (Test-Path $r)) { continue }
        foreach ($v in (Get-RegValues $r)) {
            Write-Log ('      {0} = {1}' -f $v.Name, $v.Value) 'VERBOSE'
            if ($v.Name -match '(?i)path|dir|folder|location|archive|backup|image' -and "$($v.Value)") { $camPaths += "$($v.Value)" }
        }
    }

    foreach ($p in ($camPaths | Select-Object -Unique)) {
        if (-not (Test-Path $p)) { continue }
        Write-Log "  [found] camera archive: $p" 'SUCCESS'
        $files = Get-BoundedFiles -Path $p -MaxFiles 5000 -MaxSeconds 30 -MaxBytes 100MB
        $imgs  = $files | Where-Object { $_.Extension -match '(?i)\.(jpg|jpeg|png|bmp|tif|tiff|avi|mp4|mkv)$' }
        Write-Log ('      files={0} images/video={1}' -f @($files).Count, @($imgs).Count)

        $weak = Get-WeakAcl $p
        if (@($imgs).Count -gt 0) {
            $sev = if ($weak) { 'HIGH' } else { 'MEDIUM' }
            Add-Finding -Severity $sev -Title 'Surveillance imagery stored unencrypted on the ATM' `
                -Detail "$p holds $(@($imgs).Count) image or video files in cleartext$(if($weak){" and grants low-privilege access: $($weak -join '; ')"})." `
                -Evidence (($imgs | Select-Object -First 3 | ForEach-Object { $_.FullName }) -join ' | ') `
                -Impact 'Customer face imagery correlated with transaction timestamps is biometric and personal data. Write access also lets an attacker delete the footage covering a cash-out.' `
                -Remediation 'Encrypt the archive at rest, restrict ACLs to SYSTEM and Administrators, and enforce a short retention period.' `
                -Ref 'CWE-312'
        }
    }

    Write-SubBanner 'SMB Shares Exposing Journal / Camera / NCR Paths'
    if (Test-Cmd 'Get-SmbShare') {
        foreach ($sh in (Get-SmbShare -ErrorAction SilentlyContinue)) {
            if ("$($sh.Path)" -notmatch '(?i)journal|camera|surveillance|image|backup|NCR|APTRA') { continue }
            $acc = Get-SmbShareAccess -Name $sh.Name -ErrorAction SilentlyContinue |
                   ForEach-Object { "$($_.AccountName)=$($_.AccessControlType):$($_.AccessRight)" }
            Add-Finding -Severity 'HIGH' -Title "SMB share exposes ATM data: $($sh.Name)" `
                -Detail "$($sh.Name) -> $($sh.Path). Share permissions: $($acc -join '; ')" `
                -Evidence "$($sh.Name)=$($sh.Path) [$($acc -join '; ')]" `
                -Impact 'Journal, camera or application data is reachable over the network, extending a single-terminal compromise to anyone on the ATM VLAN.' `
                -Remediation 'Remove the share; if operationally required, restrict to named service accounts and require SMB signing and encryption.' `
                -Ref 'CWE-732'
        }
    } else {
        foreach ($line in (net share 2>&1)) { Write-Log "  $line" 'VERBOSE' }
    }
}

# ============================================================
#  PHASE 7 : RADMIN SERVER HASH EXTRACTION
# ============================================================

Invoke-Phase 7 'RADMIN SERVER HASH EXTRACTION' {

    $hashLines = New-Object System.Collections.ArrayList
    $radminFound = $false

    # v1 only looked at v3.0. Radmin 2.x is still common on older ATM images and
    # its hash is a straight MD5, which is dramatically easier to crack.
    $v2Paths = @(
        'HKLM:\SOFTWARE\Radmin\v2.0\Server\Parameters',
        'HKLM:\SOFTWARE\WOW6432Node\Radmin\v2.0\Server\Parameters'
    )
    $v3Paths = @(
        'HKLM:\SOFTWARE\Radmin\v3.0\Server\Parameters',
        'HKLM:\SOFTWARE\WOW6432Node\Radmin\v3.0\Server\Parameters',
        'HKLM:\SOFTWARE\Radmin\v3.0\Server\Parameters\Radmin Security',
        'HKLM:\SOFTWARE\WOW6432Node\Radmin\v3.0\Server\Parameters\Radmin Security'
    )

    function Read-RadminTlv {
        # Bounds-safe TLV walk. v1 sliced $data[($o+4)..($o+3+$len)], which for a
        # zero length produces a reversed two-element range in PowerShell, and had
        # no end-of-buffer check at all, so a bad length silently yielded garbage.
        param([byte[]]$Data, [string]$Label)
        $out = [ordered]@{ Username = ''; Salt = $null; Verifier = $null; Modulus = $null; Generator = '' }
        $o = 0
        $guard = 0
        while ($o + 4 -le $Data.Length) {
            if (++$guard -gt 512) { Write-Log '      (TLV guard tripped - stopping)' 'VERBOSE'; break }
            $type = [BitConverter]::ToUInt16($Data, $o)
            $len  = [BitConverter]::ToUInt16($Data, $o + 2)
            $o += 4
            if ($len -eq 0) { Write-Log ('      TLV type {0}: zero length' -f $type) 'VERBOSE'; continue }
            if ($o + $len -gt $Data.Length) {
                Write-Log ('      TLV type {0}: declared length {1} exceeds buffer ({2} bytes left) - truncated record' -f $type, $len, ($Data.Length - $o)) 'VERBOSE'
                break
            }
            $val = New-Object byte[] $len
            [Array]::Copy($Data, $o, $val, 0, $len)
            $o += $len

            switch ($type) {
                16 {
                    $u = [Text.Encoding]::Unicode.GetString($val).TrimEnd([char]0)
                    $out.Username = $u
                    Write-Log ('      TLV 16 username : {0}' -f $u) 'WARNING'
                }
                48 { $out.Modulus = $val;  Write-Log ('      TLV 48 modulus  : {0}B {1}' -f $len, (Format-Hex $val 24)) 'VERBOSE' }
                64 {
                    $out.Generator = if ($len -le 8) { (Format-Hex $val) } else { '?' }
                    Write-Log ('      TLV 64 generator: {0}' -f $out.Generator) 'VERBOSE'
                }
                80 { $out.Salt = $val;     Write-Log ('      TLV 80 salt     : {0}B {1}' -f $len, (Format-Hex $val)) 'WARNING' }
                96 { $out.Verifier = $val; Write-Log ('      TLV 96 verifier : {0}B {1}' -f $len, (Format-Hex $val 32)) 'WARNING' }
                default { Write-Log ('      TLV {0,-5} : {1}B {2}' -f $type, $len, (Format-Hex $val 16)) 'VERBOSE' }
            }
        }
        return [pscustomobject]$out
    }

    # ---------- Radmin 2.x ----------
    foreach ($p in $v2Paths) {
        if (-not (Test-Path $p)) { continue }
        $radminFound = $true
        Write-SubBanner "Radmin 2.x: $p"
        foreach ($v in (Get-RegValues $p)) {
            if ($v.Value -isnot [byte[]]) { Write-Log ('  {0} = {1}' -f $v.Name, $v.Value) 'VERBOSE'; continue }
            $blob = Save-Blob $v.Value ("radmin2_" + $v.Name)
            Write-Log ('  {0} = [binary {1}B] saved to {2}' -f $v.Name, $v.Value.Length, $blob) 'WARNING'
            Write-Log ('      hex: {0}' -f (Format-Hex $v.Value)) 'VERBOSE'
            # Radmin 2 stores a raw MD5 of the password (null-padded input).
            if ($v.Value.Length -ge 16) {
                $md5 = Format-Hex ($v.Value[0..15])
                $null = $hashLines.Add("# Radmin 2.x  (hashcat -m 9900)   source=$p\$($v.Name)")
                $null = $hashLines.Add($md5.ToLower())
            }
        }
        Add-Finding -Severity 'HIGH' -Title 'Radmin 2.x password hash extractable from the registry' `
            -Detail "Radmin 2 keeps an unsalted MD5 of the remote-access password under $p. Hash written to $RadminHash for offline cracking (hashcat -m 9900)." `
            -Evidence "$p" `
            -Impact 'Unsalted MD5 with no iteration count cracks fast. The recovered password usually grants interactive remote control of the terminal, and is commonly identical across the estate.' `
            -Remediation 'Retire Radmin 2.x. If remote access is required use a current version with Radmin Security, per-host unique passwords, and IP restrictions.' `
            -Ref 'CWE-916'
    }

    # ---------- Radmin 3.x ----------
    foreach ($p in $v3Paths) {
        if (-not (Test-Path $p)) { continue }
        $radminFound = $true
        Write-SubBanner "Radmin 3.x: $p"

        $targets = @($p)
        foreach ($sk in (Get-ChildItem $p -ErrorAction SilentlyContinue)) { $targets += "$($sk.PSPath)" }

        foreach ($t in $targets) {
            foreach ($v in (Get-RegValues $t)) {
                if ($v.Value -isnot [byte[]]) {
                    Write-Log ('  {0} = {1}' -f $v.Name, $v.Value) 'VERBOSE'
                    continue
                }
                $name = (($t -replace '.*Radmin', 'Radmin') -replace '[:\\ ]', '_') + '_' + $v.Name
                $blob = Save-Blob $v.Value $name
                Write-Log ('  {0}\{1} = [binary {2}B] saved to {3}' -f (Split-Path $t -Leaf), $v.Name, $v.Value.Length, $blob) 'WARNING'

                $tlv = Read-RadminTlv -Data $v.Value -Label $name
                if ($tlv.Salt -and $tlv.Verifier) {
                    $u = if ($tlv.Username) { $tlv.Username } else { 'unknown' }
                    $null = $hashLines.Add("# Radmin 3.x SRP  user=$u  source=$t\$($v.Name)")
                    $null = $hashLines.Add("# hashcat -m 29200 ; VERIFY field order against 'hashcat --example-hashes -m 29200' before cracking")
                    $null = $hashLines.Add('$radmin3$' + (Format-Hex $tlv.Salt).ToLower() + '$' + (Format-Hex $tlv.Verifier).ToLower())

                    Add-Finding -Severity 'HIGH' -Title "Radmin 3 SRP verifier extractable for user '$u'" `
                        -Detail "Salt ($($tlv.Salt.Length)B) and verifier ($($tlv.Verifier.Length)B) recovered from $t. Full blob preserved at $blob; candidate hashcat line written to $RadminHash." `
                        -Evidence "user=$u salt=$(Format-Hex $tlv.Salt) verifierLen=$($tlv.Verifier.Length)" `
                        -Impact 'The verifier permits offline password recovery. A recovered Radmin password grants interactive remote control of the ATM, and these passwords are routinely shared across an estate.' `
                        -Remediation 'Rotate Radmin passwords to long per-host unique values, restrict Radmin to a management VLAN with IP filtering, and prefer Windows-authentication mode over Radmin Security.' `
                        -Ref 'CWE-916'
                }
            }
        }
    }

    if (-not $radminFound) {
        Write-Log '  Radmin Server not present (checked v2.0 and v3.0, both native and WOW6432Node).' 'INFO'
        return
    }

    # ---------- .reg export ----------
    Write-SubBanner 'Registry Export'
    $script:Writer.Flush()
    $regHeaderWritten = $false
    foreach ($exportPath in @('HKLM\SOFTWARE\Radmin', 'HKLM\SOFTWARE\WOW6432Node\Radmin')) {
        $tmp = Join-Path $env:TEMP ('radmin_' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.reg')
        $null = & reg.exe export $exportPath $tmp /y 2>&1
        if (-not (Test-Path $tmp)) { Write-Log "  [skip] $exportPath (absent or access denied)" 'VERBOSE'; continue }
        $content = Get-Content $tmp -Raw -ErrorAction SilentlyContinue
        if (-not $regHeaderWritten) {
            Set-Content -Path $RadminReg -Value "Windows Registry Editor Version 5.00`r`n; Amr's ATM Assessment - Radmin export`r`n; host=$env:COMPUTERNAME date=$(Get-Date -Format 's')`r`n" -Encoding ASCII
            $regHeaderWritten = $true
        }
        Add-Content -Path $RadminReg -Value ($content -replace 'Windows Registry Editor Version 5\.00\r?\n', '') -Encoding Unicode
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
        Write-Log "  [exported] $exportPath" 'SUCCESS'
    }

    if ($hashLines.Count -gt 0) {
        Set-Content -Path $RadminHash -Value $hashLines -Encoding ASCII
        Write-Log "  Hash candidates written to: $RadminHash" 'SUCCESS'
    }
}


# ============================================================
#  XFS SHARED HELPERS
# ============================================================

# CEN XFS service classes. The registry stores 'class' as a NAME on most
# implementations (e.g. "CDM") and as a NUMBER on others. v1 assumed numeric
# only, so [int]$class silently produced 0 and every CDM-specific check -
# including the entire cash-dispenser path - was skipped.
$script:XfsClasses = @(
    @{ Num = 1;  Name = 'PTR'; Label = 'Printer' }
    @{ Num = 2;  Name = 'IDC'; Label = 'Identification Card Unit (card reader)' }
    @{ Num = 3;  Name = 'CDM'; Label = 'Cash Dispenser Module' }
    @{ Num = 4;  Name = 'PIN'; Label = 'PIN Keypad / EPP' }
    @{ Num = 5;  Name = 'CHK'; Label = 'Check Reader' }
    @{ Num = 6;  Name = 'DEP'; Label = 'Depository' }
    @{ Num = 7;  Name = 'TTU'; Label = 'Text Terminal Unit' }
    @{ Num = 8;  Name = 'SIU'; Label = 'Sensors and Indicators Unit' }
    @{ Num = 9;  Name = 'VDM'; Label = 'Vendor Dependent Mode' }
    @{ Num = 10; Name = 'CAM'; Label = 'Camera' }
    @{ Num = 11; Name = 'ALM'; Label = 'Alarm' }
    @{ Num = 12; Name = 'CEU'; Label = 'Card Embossing Unit' }
    @{ Num = 13; Name = 'CIM'; Label = 'Cash-In Module' }
    @{ Num = 14; Name = 'CRD'; Label = 'Card Dispenser' }
    @{ Num = 15; Name = 'BCR'; Label = 'Barcode Reader' }
    @{ Num = 16; Name = 'IPM'; Label = 'Item Processing Module' }
)

function Resolve-XfsClass {
    param($Raw)
    $s = "$Raw".Trim()
    if ($s -match '^\d+$') {
        $hit = $script:XfsClasses | Where-Object { $_.Num -eq [int]$s }
    } else {
        $hit = $script:XfsClasses | Where-Object { $_.Name -eq $s.ToUpper() }
    }
    if ($hit) { return [pscustomobject]@{ Num = $hit.Num; Name = $hit.Name; Label = $hit.Label } }
    return [pscustomobject]@{ Num = 0; Name = $s; Label = "unrecognised ('$s')" }
}

function Get-XfsErrorName {
    # Per CEN XFS xfsapi.h. v1's table was incorrect (it mapped -26 to
    # "NO_SUCH_DEVICE", which is actually WFS_ERR_INVALID_TIMER).
    param([int]$Code)
    $map = @{
        0 = 'WFS_SUCCESS'; -1 = 'ALREADY_STARTED'; -2 = 'API_VER_TOO_HIGH'; -3 = 'API_VER_TOO_LOW'
        -4 = 'CANCELED'; -5 = 'CFG_CHANGED_PROP'; -6 = 'CFG_INVALID_CONTEXT'; -7 = 'CFG_INVALID_HKEY'
        -8 = 'CFG_INVALID_NAME'; -9 = 'DEV_NOT_READY'; -10 = 'HARDWARE_ERROR'; -11 = 'INTERNAL_ERROR'
        -12 = 'INVALID_ADDRESS'; -13 = 'INVALID_APP_HANDLE'; -14 = 'INVALID_BUFFER'; -15 = 'INVALID_CATEGORY'
        -16 = 'INVALID_COMMAND'; -17 = 'INVALID_EVENT_CLASS'; -18 = 'INVALID_HSERVICE'; -19 = 'INVALID_HPROVIDER'
        -20 = 'INVALID_HWND'; -21 = 'INVALID_HWNDREG'; -22 = 'INVALID_POINTER'; -23 = 'INVALID_REQ_ID'
        -24 = 'INVALID_RESULT'; -25 = 'INVALID_SERVPROV'; -26 = 'INVALID_TIMER'; -27 = 'INVALID_TRACELEVEL'
        -28 = 'LOCKED'; -29 = 'NO_BLOCKING_CALL'; -30 = 'NO_SERVPROV'; -31 = 'NO_SUCH_THREAD'
        -32 = 'NO_TIMER'; -33 = 'NOT_LOCKED'; -34 = 'NOT_STARTED'; -35 = 'NOT_REGISTERED'
        -36 = 'OP_IN_PROGRESS'; -37 = 'OUT_OF_MEMORY'; -38 = 'SERVICE_NOT_STARTED'; -39 = 'SPI_VER_TOO_HIGH'
        -40 = 'SPI_VER_TOO_LOW'; -41 = 'SRVC_VER_TOO_HIGH'; -42 = 'SRVC_VER_TOO_LOW'; -43 = 'TIMEOUT'
        -44 = 'UNSUPP_CATEGORY'; -45 = 'UNSUPP_COMMAND'; -46 = 'VERSION_ERROR_IN_SRVC'; -47 = 'INVALID_DATA'
        -48 = 'SOFTWARE_ERROR'; -49 = 'CONNECTION_LOST'; -50 = 'USER_ERROR'; -51 = 'UNSUPP_DATA'
    }
    if ($map.ContainsKey($Code)) { return $map[$Code] }
    return "UNKNOWN($Code)"
}

$script:XfsDllPath      = $null
$script:LogicalServices = @()

# ============================================================
#  PHASE 8 : XFS REGISTRY, SP INTEGRITY & TRACE CONFIGURATION
# ============================================================

Invoke-Phase 8 'XFS REGISTRY, SERVICE-PROVIDER INTEGRITY & TRACING' {

    Write-SubBanner 'XFS Manager Binary'
    $dllCandidates = @(
        (Join-Path $env:SystemRoot 'System32\msxfs.dll'),
        (Join-Path $env:SystemRoot 'SysWOW64\msxfs.dll'),
        'C:\Program Files\Common Files\XFS\msxfs.dll',
        'C:\Program Files (x86)\Common Files\XFS\msxfs.dll',
        'C:\WOSA\XFS\msxfs.dll', 'C:\XFS\msxfs.dll'
    )
    foreach ($d in $dllCandidates) {
        if (-not (Test-Path $d)) { continue }
        $t = Get-FileTrust $d
        Write-Log ('  [found] {0}' -f $d) 'SUCCESS'
        Write-Log ('      arch={0} signature={1} signer={2}' -f $t.Machine, $t.Signature, $t.Signer)
        if (-not $script:XfsDllPath) { $script:XfsDllPath = $d }
        if ($t.WeakAcl) {
            Add-Finding -Severity 'CRITICAL' -Title 'XFS Manager (msxfs.dll) is writable by a non-administrative principal' `
                -Detail "$d : $($t.WeakAcl -join '; ')" `
                -Evidence ($t.WeakAcl -join '; ') `
                -Impact 'Replacing the XFS Manager intercepts every call between the ATM application and the cash dispenser, card reader and PIN pad. This is a complete terminal compromise: unauthorised dispense and card data capture, with no exploit required.' `
                -Remediation 'Restrict msxfs.dll to SYSTEM and Administrators (read and execute for everyone else).' `
                -Ref 'CWE-732'
        }
    }
    if (-not $script:XfsDllPath) {
        # v1 fell back to a full C:\ recursive search, which can run for a very
        # long time on an ATM disk. Bound it to the plausible roots.
        Write-Log '  msxfs.dll not in the standard locations - searching likely roots...' 'WARNING'
        foreach ($root in @($env:SystemRoot, 'C:\Program Files', 'C:\Program Files (x86)', 'C:\NCR', 'C:\WOSA', 'C:\XFS')) {
            if (-not (Test-Path $root)) { continue }
            $hit = Get-ChildItem -Path $root -Filter 'msxfs.dll' -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($hit) { $script:XfsDllPath = $hit.FullName; Write-Log "  [found] $($hit.FullName)" 'SUCCESS'; break }
        }
    }
    if (-not $script:XfsDllPath) {
        Write-Log '  No XFS Manager present. This host is probably not an ATM core, or XFS is vendor-relocated.' 'WARNING'
    }

    Write-SubBanner 'XFS Service Providers'
    $spRoots = @('HKLM:\SOFTWARE\XFS\SERVICE_PROVIDERS', 'HKLM:\SOFTWARE\WOW6432Node\XFS\SERVICE_PROVIDERS')
    $spSeen  = @{}
    foreach ($root in $spRoots) {
        if (-not (Test-Path $root)) { continue }
        foreach ($sp in (Get-ChildItem $root -ErrorAction SilentlyContinue)) {
            $props   = Get-ItemProperty $sp.PSPath -ErrorAction SilentlyContinue
            $dllname = "$($props.dllname)"
            if (-not $dllname) { continue }
            Write-Log ('  [SP] {0}' -f $sp.PSChildName) 'SUCCESS'
            Write-Log ('      dllname={0}' -f $dllname) 'VERBOSE'

            # Resolve dllname (often bare, resolved via the loader search path)
            # to a real file so its trust and ACL can actually be checked.
            $resolved = $null
            if (Test-Path $dllname) { $resolved = (Resolve-Path $dllname).Path }
            else {
                foreach ($dir in @((Join-Path $env:SystemRoot 'System32'), (Join-Path $env:SystemRoot 'SysWOW64'),
                                   'C:\Program Files\Common Files\XFS', 'C:\Program Files (x86)\Common Files\XFS',
                                   'C:\WOSA\XFS', 'C:\XFS', 'C:\Program Files\NCR', 'C:\Program Files (x86)\NCR')) {
                    $try = Join-Path $dir (Split-Path $dllname -Leaf)
                    if (Test-Path $try) { $resolved = $try; break }
                }
            }
            if (-not $resolved) { Write-Log '      (DLL not located on disk - cannot assess integrity)' 'WARNING'; continue }
            if ($spSeen.ContainsKey($resolved.ToLower())) { continue }
            $spSeen[$resolved.ToLower()] = $true

            $t = Get-FileTrust $resolved
            Write-Log ('      path={0}' -f $t.Path) 'VERBOSE'
            Write-Log ('      arch={0} signature={1}' -f $t.Machine, $t.Signature) 'VERBOSE'
            if ($t.Signer) { Write-Log ('      signer={0}' -f $t.Signer) 'VERBOSE' }

            if ($t.WeakAcl) {
                Add-Finding -Severity 'CRITICAL' -Title "XFS service-provider DLL is writable by a non-administrative principal: $($sp.PSChildName)" `
                    -Detail "$($t.Path) : $($t.WeakAcl -join '; ')" `
                    -Evidence "$($t.Path) [$($t.WeakAcl -join '; ')]" `
                    -Impact 'The service-provider DLL is the software that drives the physical device. Write access to a CDM provider means an attacker can issue dispense commands directly; for an IDC or PIN provider it means card track data and PIN block capture.' `
                    -Remediation 'Restrict all XFS service-provider binaries to SYSTEM and Administrators, and enable application whitelisting in enforce mode.' `
                    -Ref 'CWE-732'
            }
            if ($t.Signature -match 'NotSigned|UnknownError|HashMismatch|NotTrusted') {
                Add-Finding -Severity 'MEDIUM' -Title "XFS service-provider DLL is unsigned or untrusted: $($sp.PSChildName)" `
                    -Detail "$($t.Path) signature status: $($t.Signature)" `
                    -Evidence "$($t.Path) sig=$($t.Signature)" `
                    -Impact 'Without a valid signature, tampering with the device driver layer cannot be detected by signature-based whitelisting.' `
                    -Remediation 'Require signed service-provider binaries and enforce signature validation in the whitelisting product.' `
                    -Ref 'CWE-347'
            }
        }
    }

    Write-SubBanner 'XFS Logical Services'
    foreach ($root in @('HKLM:\SOFTWARE\XFS\LOGICAL_SERVICES', 'HKLM:\SOFTWARE\WOW6432Node\XFS\LOGICAL_SERVICES')) {
        if (-not (Test-Path $root)) { continue }
        foreach ($ls in (Get-ChildItem $root -ErrorAction SilentlyContinue)) {
            $p   = Get-ItemProperty $ls.PSPath -ErrorAction SilentlyContinue
            $cls = Resolve-XfsClass $p.class
            $obj = [pscustomobject]@{
                Name     = $ls.PSChildName
                Provider = "$($p.provider)"
                ClassNum = $cls.Num
                ClassName= $cls.Name
                Label    = $cls.Label
            }
            $script:LogicalServices += $obj
            Write-Log ('  [LS] {0,-22} provider={1,-22} class={2} ({3})' -f $obj.Name, $obj.Provider, $obj.ClassName, $obj.Label) 'SUCCESS'
            if ($cls.Num -eq 3) { Write-Log '       >>> CASH DISPENSER MODULE' 'CRITICAL' }
            if ($cls.Num -eq 4) { Write-Log '       >>> PIN KEYPAD / EPP' 'WARNING' }
            if ($cls.Num -eq 2) { Write-Log '       >>> CARD READER' 'WARNING' }
        }
    }
    Write-Log ('  {0} logical services enumerated.' -f @($script:LogicalServices).Count)

    Write-SubBanner 'XFS Tracing Configuration'
    # XFS trace files can contain card track data and PIN-pad traffic. Tracing
    # left enabled on a production ATM is cardholder data written to disk.
    $traceHits = @()
    foreach ($root in @('HKLM:\SOFTWARE\XFS', 'HKLM:\SOFTWARE\WOW6432Node\XFS')) {
        if (-not (Test-Path $root)) { continue }
        foreach ($k in (Get-ChildItem $root -Recurse -ErrorAction SilentlyContinue)) {
            foreach ($v in (Get-RegValues "$($k.PSPath)")) {
                if ($v.Name -notmatch '(?i)trace|log(file|path|level)?$|debug') { continue }
                if ("$($v.Value)" -in @('', '0')) { continue }
                $traceHits += ('{0}\{1} = {2}' -f $k.PSChildName, $v.Name, $v.Value)
                Write-Log ('  {0}\{1} = {2}' -f $k.PSChildName, $v.Name, $v.Value) 'WARNING'
            }
        }
    }
    if ($traceHits) {
        Add-Finding -Severity 'HIGH' -Title 'XFS tracing or debug logging appears to be enabled' `
            -Detail ($traceHits -join '; ') `
            -Evidence (($traceHits | Select-Object -First 6) -join ' | ') `
            -Impact 'XFS traces record the command and data stream between the application and the card reader and PIN pad, which can include full track data. Enabled tracing turns the terminal disk into a cardholder-data store.' `
            -Remediation 'Disable XFS tracing on production terminals, purge existing trace files, and gate tracing behind a maintenance mode.' `
            -Ref 'CWE-532'
    }

    # Existing trace/log files in the usual places
    foreach ($d in @('C:\XFS', 'C:\WOSA\XFS', 'C:\NCR\Trace', 'C:\NCR\Logs', (Join-Path $env:SystemRoot 'Temp'))) {
        if (-not (Test-Path $d)) { continue }
        $tf = Get-ChildItem -Path $d -Include '*.log', '*.trc', '*.trace' -Recurse -Force -ErrorAction SilentlyContinue
        foreach ($f in $tf) { Write-Log ('  [trace file] {0}  {1:N0} KB  {2}' -f $f.FullName, ($f.Length / 1KB), $f.LastWriteTime) 'VERBOSE' }
    }
}

# ============================================================
#  PHASE 9 : XFS API DIRECT INTERACTION
# ============================================================

Invoke-Phase 9 'XFS API DIRECT INTERACTION' {

    if ($SkipXfsApi) { Write-Log 'Skipped by -SkipXfsApi.' 'WARNING'; return }
    if (-not $script:XfsDllPath) { Write-Log 'No msxfs.dll located in phase 8 - nothing to call.' 'WARNING'; return }
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        Write-Log "PowerShell language mode is $($ExecutionContext.SessionState.LanguageMode); Add-Type is blocked, so the API cannot be reached from here." 'WARNING'
        return
    }

    # ---- Bitness gate. This is why phase 9 usually fails on a modern host: XFS
    # ---- on ATMs is 32-bit, and a 64-bit process cannot load a 32-bit DLL.
    $arch = Get-PeMachineType $script:XfsDllPath
    $procBits = if ([Environment]::Is64BitProcess) { 'x64' } else { 'x86' }
    Write-Log "  msxfs.dll architecture : $arch"
    Write-Log "  PowerShell process     : $procBits"
    if (($arch -eq 'x86' -and $procBits -eq 'x64') -or ($arch -eq 'x64' -and $procBits -eq 'x86')) {
        Write-Log '  ARCHITECTURE MISMATCH - the P/Invoke would fail with BadImageFormatException.' 'CRITICAL'
        Write-Log "  Re-run:  powershell -ExecutionPolicy Bypass -File `"$script:SelfPath`" -Relaunch32 -Phases 8,9" 'CRITICAL'
        Add-Finding -Severity 'INFO' -Title 'XFS API not exercised: PowerShell/msxfs.dll architecture mismatch' `
            -Detail "msxfs.dll is $arch, the assessing process is $procBits. Re-run with -Relaunch32." `
            -Evidence "dll=$arch process=$procBits" `
            -Impact 'Coverage gap only - the XFS device layer was not tested interactively.' `
            -Remediation 'Not a defect in the terminal; re-run the assessment in a matching-architecture host process.'
        return
    }

    $xfsCode = @'
using System;
using System.Runtime.InteropServices;

public class XfsApi
{
    // dwVersionsRequired packs a RANGE: low word = lowest acceptable version,
    // high word = highest. Each word is (minor << 8) | major, so 3.00 = 0x0003
    // and 3.30 = 0x1E03. v1 passed 0x00000A03, i.e. lowest=3.10 highest=0.00,
    // an inverted range that makes WFSStartUp fail on a conforming manager.
    public const uint VERSIONS_3_00_TO_3_30 = 0x1E030003;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
    public struct WFSVERSION
    {
        public ushort wVersion;
        public ushort wLowVersion;
        public ushort wHighVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] public string szDescription;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] public string szSystemStatus;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WFSRESULT
    {
        public uint   RequestID;
        public ushort hService;
        public long   tsTimestamp1;
        public long   tsTimestamp2;
        public int    hResult;
        public uint   dwCommandCode;
        public IntPtr lpBuffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WFSCDMSTATUS
    {
        public ushort fwDevice;
        public ushort fwSafeDoor;
        public ushort fwDispenser;
        public ushort fwIntermediateStacker;
        public IntPtr lppPositions;
        public IntPtr lpszExtra;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WFSCDMCAPS
    {
        public ushort wClass;
        public ushort fwType;
        public ushort wMaxDispenseItems;
        public int    bCompound;
        public int    bShutter;
        public int    bShutterControl;
        public ushort fwRetractAreas;
        public ushort fwRetractTransportActions;
        public ushort fwRetractStackerActions;
        public int    bSafeDoor;
        public int    bCashBox;
        public int    bIntermediateStacker;
        public int    bItemsTakenSensor;
        public ushort fwPositions;
        public ushort fwMoveItems;
        public ushort fwExchangeType;
        public IntPtr lpszExtra;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WFSCDMCUINFO
    {
        public ushort usCount;
        public IntPtr lppList;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
    public struct WFSCDMCASHUNIT
    {
        public ushort usNumber;
        public ushort usType;
        public IntPtr lpszCashUnitName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 5)] public string cUnitID;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 3)] public string cCurrencyID;
        public uint   ulValues;
        public uint   ulInitialCount;
        public uint   ulCount;
        public uint   ulRejectCount;
        public uint   ulMinimum;
        public uint   ulMaximum;
        public int    bAppLock;
        public ushort usStatus;
        public ushort usNumPhysicalCUs;
        public IntPtr lppPhysical;
    }

    [DllImport("msxfs.dll", CharSet = CharSet.Ansi, CallingConvention = CallingConvention.StdCall)]
    public static extern int WFSStartUp(uint dwVersionsRequired, ref WFSVERSION lpWFSVersion);

    [DllImport("msxfs.dll", CharSet = CharSet.Ansi, CallingConvention = CallingConvention.StdCall)]
    public static extern int WFSOpen(string lpszLogicalName, IntPtr hApp, string lpszAppID,
        uint dwTraceLevel, uint dwTimeOut, uint dwSrvcVersionsRequired,
        ref WFSVERSION lpSrvcVersion, ref WFSVERSION lpSPIVersion, ref ushort lphService);

    [DllImport("msxfs.dll", CharSet = CharSet.Ansi, CallingConvention = CallingConvention.StdCall)]
    public static extern int WFSGetInfo(ushort hService, uint dwCategory, IntPtr lpQueryDetails,
        uint dwTimeOut, ref IntPtr lppResult);

    [DllImport("msxfs.dll", CharSet = CharSet.Ansi, CallingConvention = CallingConvention.StdCall)]
    public static extern int WFSClose(ushort hService);

    [DllImport("msxfs.dll", CharSet = CharSet.Ansi, CallingConvention = CallingConvention.StdCall)]
    public static extern int WFSCleanUp();

    [DllImport("msxfs.dll", CharSet = CharSet.Ansi, CallingConvention = CallingConvention.StdCall)]
    public static extern int WFSFreeResult(IntPtr lpResult);

    [DllImport("msxfs.dll", CharSet = CharSet.Ansi, CallingConvention = CallingConvention.StdCall)]
    public static extern int WFSLock(ushort hService, uint dwTimeOut, ref IntPtr lppResult);

    [DllImport("msxfs.dll", CharSet = CharSet.Ansi, CallingConvention = CallingConvention.StdCall)]
    public static extern int WFSUnlock(ushort hService);

    public static string DeviceState(ushort s)
    {
        switch (s)
        {
            case 0: return "ONLINE";
            case 1: return "OFFLINE";
            case 2: return "POWEROFF";
            case 3: return "NODEVICE";
            case 4: return "HWERROR";
            case 5: return "USERERROR";
            case 6: return "BUSY";
            case 7: return "FRAUDATTEMPT";
            case 8: return "POTENTIALFRAUD";
            default: return "UNKNOWN(" + s + ")";
        }
    }
}
'@

    try { Add-Type -TypeDefinition $xfsCode -ErrorAction Stop; Write-Log '  XFS interop types compiled.' 'SUCCESS' }
    catch {
        Write-Log "  Add-Type failed: $($_.Exception.Message)" 'ERROR'
        Write-Log '  Application whitelisting (e.g. Solidcore) commonly blocks the compiler that Add-Type invokes.' 'WARNING'
        return
    }

    $ver = New-Object XfsApi+WFSVERSION
    $versions = [XfsApi]::VERSIONS_3_00_TO_3_30

    Write-SubBanner 'WFSStartUp'
    $hr = 0
    try { $hr = [XfsApi]::WFSStartUp($versions, [ref]$ver) }
    catch [System.BadImageFormatException] {
        Write-Log '  BadImageFormatException - architecture mismatch. Re-run with -Relaunch32.' 'CRITICAL'
        return
    }
    catch {
        Write-Log "  WFSStartUp threw: $($_.Exception.Message)" 'ERROR'
        return
    }

    if ($hr -ne 0 -and $hr -ne -1) {   # -1 = ALREADY_STARTED, which is fine
        Write-Log ('  WFSStartUp failed: {0}' -f (Get-XfsErrorName $hr)) 'WARNING'
        foreach ($s in (Get-Service -Name 'XFS*', 'MSXFS*' -ErrorAction SilentlyContinue)) {
            Write-Log ('    service {0} = {1}' -f $s.Name, $s.Status)
        }
        return
    }
    Write-Log ('  WFSStartUp OK ({0})' -f (Get-XfsErrorName $hr)) 'SUCCESS'
    Write-Log ('    manager version 0x{0:X4} (range 0x{1:X4}-0x{2:X4})' -f $ver.wVersion, $ver.wLowVersion, $ver.wHighVersion)
    Write-Log ('    description : {0}' -f $ver.szDescription)
    Write-Log ('    status      : {0}' -f $ver.szSystemStatus) 'VERBOSE'

    $openedAny = $false
    $cdmOpened = @()

    foreach ($ls in $script:LogicalServices) {
        Write-SubBanner ("WFSOpen " + $ls.Name + "  [" + $ls.ClassName + "]")
        $sv = New-Object XfsApi+WFSVERSION
        $sp = New-Object XfsApi+WFSVERSION
        [ushort]$h = 0

        $hrOpen = [XfsApi]::WFSOpen($ls.Name, [IntPtr]::Zero, 'ATMAssessment', 0, 15000, $versions, [ref]$sv, [ref]$sp, [ref]$h)
        if ($hrOpen -ne 0) {
            Write-Log ('  open failed: {0}' -f (Get-XfsErrorName $hrOpen)) 'WARNING'
            continue
        }
        $openedAny = $true
        Write-Log ('  opened, hService={0}' -f $h) 'SUCCESS'
        Write-Log ('    SP  : 0x{0:X4}  {1}' -f $sv.wVersion, $sv.szDescription) 'VERBOSE'
        Write-Log ('    SPI : 0x{0:X4}' -f $sp.wVersion) 'VERBOSE'

        try {
            # Status category is always (class * 100) + 1 across the CEN classes.
            $statusCat = [uint32](($ls.ClassNum * 100) + 1)
            if ($ls.ClassNum -gt 0) {
                $pRes = [IntPtr]::Zero
                $hrI = [XfsApi]::WFSGetInfo($h, $statusCat, [IntPtr]::Zero, 15000, [ref]$pRes)
                if ($hrI -eq 0 -and $pRes -ne [IntPtr]::Zero) {
                    $res = [Runtime.InteropServices.Marshal]::PtrToStructure($pRes, [Type][XfsApi+WFSRESULT])
                    Write-Log ('  status query OK (category {0})' -f $statusCat) 'SUCCESS'
                    if ($ls.ClassNum -eq 3 -and $res.lpBuffer -ne [IntPtr]::Zero) {
                        $st = [Runtime.InteropServices.Marshal]::PtrToStructure($res.lpBuffer, [Type][XfsApi+WFSCDMSTATUS])
                        Write-Log ('    device    : {0}' -f [XfsApi]::DeviceState($st.fwDevice)) $(if ($st.fwDevice -eq 0) { 'SUCCESS' } else { 'WARNING' })
                        Write-Log ('    safe door : {0}' -f $st.fwSafeDoor)
                        Write-Log ('    dispenser : {0}' -f $st.fwDispenser)
                        Write-Log ('    stacker   : {0}' -f $st.fwIntermediateStacker)
                        if ($st.lpszExtra -ne [IntPtr]::Zero) {
                            $extra = [Runtime.InteropServices.Marshal]::PtrToStringAnsi($st.lpszExtra)
                            Write-Log ('    extra     : {0}' -f $extra) 'VERBOSE'
                        }
                        if ($st.fwDevice -in @(7, 8)) {
                            Write-Log '    device reports a fraud-attempt state' 'CRITICAL'
                        }
                    }
                    [void][XfsApi]::WFSFreeResult($pRes)
                } else {
                    Write-Log ('  status query failed: {0}' -f (Get-XfsErrorName $hrI)) 'WARNING'
                }
            }

            if ($ls.ClassNum -eq 3) {
                $cdmOpened += $ls.Name

                # --- Capabilities (WFS_INF_CDM_CAPABILITIES = 302) ---
                $pCaps = [IntPtr]::Zero
                if ([XfsApi]::WFSGetInfo($h, 302, [IntPtr]::Zero, 15000, [ref]$pCaps) -eq 0 -and $pCaps -ne [IntPtr]::Zero) {
                    $r = [Runtime.InteropServices.Marshal]::PtrToStructure($pCaps, [Type][XfsApi+WFSRESULT])
                    if ($r.lpBuffer -ne [IntPtr]::Zero) {
                        $c = [Runtime.InteropServices.Marshal]::PtrToStructure($r.lpBuffer, [Type][XfsApi+WFSCDMCAPS])
                        Write-Log '  CDM capabilities:' 'SUCCESS'
                        Write-Log ('    maxDispenseItems={0} shutter={1} shutterControl={2} safeDoor={3}' -f $c.wMaxDispenseItems, $c.bShutter, $c.bShutterControl, $c.bSafeDoor)
                        Write-Log ('    cashBox={0} intermediateStacker={1} itemsTakenSensor={2}' -f $c.bCashBox, $c.bIntermediateStacker, $c.bItemsTakenSensor) 'VERBOSE'
                        Write-Log ('    positions=0x{0:X4} moveItems=0x{1:X4} retractAreas=0x{2:X4}' -f $c.fwPositions, $c.fwMoveItems, $c.fwRetractAreas) 'VERBOSE'
                        if ($c.lpszExtra -ne [IntPtr]::Zero) {
                            Write-Log ('    extra: {0}' -f [Runtime.InteropServices.Marshal]::PtrToStringAnsi($c.lpszExtra)) 'VERBOSE'
                        }
                    }
                    [void][XfsApi]::WFSFreeResult($pCaps)
                }

                # --- Cash unit inventory (WFS_INF_CDM_CASH_UNIT_INFO = 303) ---
                # v1 only logged "raw data available". Parsing it is what turns
                # phase 9 into evidence: it proves the assessing process can read
                # live cassette currency and note counts.
                $pCu = [IntPtr]::Zero
                if ([XfsApi]::WFSGetInfo($h, 303, [IntPtr]::Zero, 15000, [ref]$pCu) -eq 0 -and $pCu -ne [IntPtr]::Zero) {
                    try {
                        $r = [Runtime.InteropServices.Marshal]::PtrToStructure($pCu, [Type][XfsApi+WFSRESULT])
                        if ($r.lpBuffer -ne [IntPtr]::Zero) {
                            $info = [Runtime.InteropServices.Marshal]::PtrToStructure($r.lpBuffer, [Type][XfsApi+WFSCDMCUINFO])
                            Write-Log ('  cash units reported: {0}' -f $info.usCount) 'SUCCESS'
                            $ptrSize = [IntPtr]::Size
                            $totalNotes = 0
                            $detail = @()
                            for ($i = 0; $i -lt [int]$info.usCount; $i++) {
                                $slot = [IntPtr]::Add($info.lppList, $i * $ptrSize)
                                $cuPtr = [Runtime.InteropServices.Marshal]::ReadIntPtr($slot)
                                if ($cuPtr -eq [IntPtr]::Zero) { continue }
                                $cu = [Runtime.InteropServices.Marshal]::PtrToStructure($cuPtr, [Type][XfsApi+WFSCDMCASHUNIT])
                                $nm = ''
                                if ($cu.lpszCashUnitName -ne [IntPtr]::Zero) { $nm = [Runtime.InteropServices.Marshal]::PtrToStringAnsi($cu.lpszCashUnitName) }
                                Write-Log ('    CU {0}: id={1} name={2} currency={3} denom={4} count={5} reject={6} status={7}' -f `
                                    $cu.usNumber, $cu.cUnitID, $nm, $cu.cCurrencyID, $cu.ulValues, $cu.ulCount, $cu.ulRejectCount, $cu.usStatus)
                                $totalNotes += [int]$cu.ulCount
                                $detail += ('{0}:{1}x{2}{3}' -f $cu.cUnitID, $cu.ulCount, $cu.ulValues, $cu.cCurrencyID)
                            }
                            if ($totalNotes -gt 0) {
                                Add-Finding -Severity 'CRITICAL' -Title 'Cash dispenser inventory readable by an unprivileged local XFS client' `
                                    -Detail "A non-ATM application process opened the CDM logical service '$($ls.Name)' and read live cassette currency and note counts ($totalNotes notes across $($info.usCount) units). The XFS layer applied no authentication or application identity check." `
                                    -Evidence ($detail -join ' ') `
                                    -Impact 'Any code able to run on the terminal can talk to the cash dispenser through the XFS Manager. Reading the inventory is the reconnaissance step of a jackpotting attack; the same interface accepts WFS_CMD_CDM_DISPENSE. This is the core precondition for every known ATM cash-out malware family (Ploutus, Cutlet Maker, FASTCash).' `
                                    -Remediation 'Enforce application whitelisting in enforce (not observe) mode so only the signed ATM application can load msxfs.dll; restrict the XFS registry tree and service-provider binaries; ensure the ATM application holds a persistent WFSLock on the dispenser so rogue clients cannot acquire it.' `
                                    -Ref 'CWE-306'
                            }
                        }
                    } catch { Write-Log "    (cash unit parse failed: $($_.Exception.Message))" 'VERBOSE' }
                    [void][XfsApi]::WFSFreeResult($pCu)
                }

                # --- Currency exponent (306) and mix types (307) ---
                foreach ($cat in @(306, 307)) {
                    $pp = [IntPtr]::Zero
                    $rc = [XfsApi]::WFSGetInfo($h, [uint32]$cat, [IntPtr]::Zero, 15000, [ref]$pp)
                    Write-Log ('  category {0} -> {1}' -f $cat, (Get-XfsErrorName $rc)) 'VERBOSE'
                    if ($pp -ne [IntPtr]::Zero) { [void][XfsApi]::WFSFreeResult($pp) }
                }

                # --- Optional, explicitly opt-in: prove exclusive device control ---
                if ($ProveCdmLock) {
                    $go = $Force
                    if (-not $go) {
                        Write-Host ''
                        Write-Host "  About to WFSLock the cash dispenser '$($ls.Name)'." -ForegroundColor Yellow
                        Write-Host '  This takes EXCLUSIVE control of the dispenser for a moment and will' -ForegroundColor Yellow
                        Write-Host '  interrupt live transactions. No cash is dispensed. Type LOCK to proceed:' -ForegroundColor Yellow
                        $go = ((Read-Host '  >') -eq 'LOCK')
                    }
                    if ($go) {
                        $pLock = [IntPtr]::Zero
                        $hrL = [XfsApi]::WFSLock($h, 10000, [ref]$pLock)
                        if ($pLock -ne [IntPtr]::Zero) { [void][XfsApi]::WFSFreeResult($pLock) }
                        if ($hrL -eq 0) {
                            [void][XfsApi]::WFSUnlock($h)
                            Add-Finding -Severity 'CRITICAL' -Title 'Arbitrary local process can acquire an exclusive lock on the cash dispenser' `
                                -Detail "WFSLock on '$($ls.Name)' succeeded from an ad-hoc PowerShell process, which was then released immediately. No cash was dispensed." `
                                -Evidence "WFSLock('$($ls.Name)') = WFS_SUCCESS, WFSUnlock issued" `
                                -Impact 'Holding the lock is the step immediately before WFS_CMD_CDM_DISPENSE. A process that can lock the dispenser can dispense from it, and can simultaneously deny service to the legitimate ATM application.' `
                                -Remediation 'Keep the dispenser locked by the ATM application for the life of the session, and enforce application whitelisting so no other process can load the XFS Manager.' `
                                -Ref 'CWE-306'
                        } else {
                            Write-Log ('  WFSLock denied: {0} (the ATM application most likely holds the lock - a good sign)' -f (Get-XfsErrorName $hrL)) 'SUCCESS'
                        }
                    } else {
                        Write-Log '  Lock proof declined by operator.' 'INFO'
                    }
                }
            }
        } finally {
            [void][XfsApi]::WFSClose($h)
            Write-Log '  closed.' 'VERBOSE'
        }
    }

    if ($openedAny -and -not $cdmOpened) {
        Write-Log '  Logical services were opened, but no CDM service was reachable.' 'INFO'
    }
    if ($openedAny) {
        Add-Finding -Severity 'HIGH' -Title 'XFS Manager accepts connections from an arbitrary local application' `
            -Detail "WFSStartUp and WFSOpen succeeded from an ad-hoc PowerShell process using the application id 'ATMAssessment'. Services opened: $(@($script:LogicalServices | ForEach-Object { $_.Name }) -join ', ')." `
            -Evidence "WFSStartUp=OK, opened=$(@($cdmOpened).Count) CDM service(s)" `
            -Impact 'CEN XFS performs no caller authentication. The only practical control is application whitelisting, so any gap in whitelisting enforcement exposes the cash dispenser, card reader and PIN pad directly to local code.' `
            -Remediation 'Treat application whitelisting in enforce mode as the primary ATM control and verify it blocks unsigned interpreters and compilers; audit the updater and exception lists.' `
            -Ref 'CWE-306'
    }

    [void][XfsApi]::WFSCleanUp()
    Write-Log '  WFSCleanUp issued.' 'VERBOSE'
}


# ============================================================
#  PHASE 10 : APPLICATION WHITELISTING & ENDPOINT SECURITY
# ============================================================

Invoke-Phase 10 'APPLICATION WHITELISTING & ENDPOINT SECURITY' {

    Write-SubBanner 'Security and Remote-Access Services'
    $services = @(
        @{ Name = 'McAfee Solidcore';      Svc = 'scsrvc';           Kind = 'whitelist' }
        @{ Name = 'McAfee Agent';          Svc = 'masvc';            Kind = 'mgmt' }
        @{ Name = 'McAfee VirusScan';      Svc = 'McShield';         Kind = 'av' }
        @{ Name = 'Windows Defender';      Svc = 'WinDefend';        Kind = 'av' }
        @{ Name = 'Windows Firewall';      Svc = 'mpssvc';           Kind = 'fw' }
        @{ Name = 'Symantec Endpoint';     Svc = 'SepMasterService'; Kind = 'av' }
        @{ Name = 'Trend Micro';           Svc = 'TmListen';         Kind = 'av' }
        @{ Name = 'CrowdStrike Falcon';    Svc = 'CSFalconService';  Kind = 'edr' }
        @{ Name = 'Phoenix Vista ATM';     Svc = 'VistaATM';         Kind = 'atm' }
        @{ Name = 'Radmin Server';         Svc = 'RServer3';         Kind = 'remote' }
        @{ Name = 'RDP (TermService)';     Svc = 'TermService';      Kind = 'remote' }
        @{ Name = 'VNC Server';            Svc = 'vncserver';        Kind = 'remote' }
        @{ Name = 'TeamViewer';            Svc = 'TeamViewer';       Kind = 'remote' }
        @{ Name = 'AppLocker (AppIDSvc)';  Svc = 'AppIDSvc';         Kind = 'whitelist' }
        @{ Name = 'Keyboard Filter';       Svc = 'MsKeyboardFilter'; Kind = 'kiosk' }
        @{ Name = 'Shell Launcher';        Svc = 'ShellHWDetection'; Kind = 'kiosk' }
    )
    $whitelistActive = $false
    foreach ($s in $services) {
        $svc = Get-Service -Name $s.Svc -ErrorAction SilentlyContinue
        if (-not $svc) { Write-Log ('  {0,-22} : not installed' -f $s.Name) 'VERBOSE'; continue }
        $running = ($svc.Status -eq 'Running')
        $lvl = if ($s.Kind -eq 'remote' -and $running) { 'WARNING' } elseif ($running) { 'SUCCESS' } else { 'WARNING' }
        Write-Log ('  {0,-22} : {1,-8} startType={2}' -f $s.Name, $svc.Status, $svc.StartType) $lvl
        if ($s.Kind -eq 'whitelist' -and $running) { $whitelistActive = $true }
        if ($s.Kind -eq 'av' -and -not $running) {
            Add-Finding -Severity 'MEDIUM' -Title "$($s.Name) is installed but not running" `
                -Detail "Service $($s.Svc) status is $($svc.Status) (start type $($svc.StartType))." `
                -Evidence "$($s.Svc)=$($svc.Status)" `
                -Impact 'The terminal has no active malware detection, so commodity ATM malware runs unimpeded.' `
                -Remediation 'Start the service and set it to automatic; investigate why it stopped.' `
                -Ref 'CWE-693'
        }
    }

    Write-SubBanner 'McAfee Solidcore Detail'
    $sadmin = Get-Command 'sadmin' -ErrorAction SilentlyContinue
    if (-not $sadmin) {
        foreach ($p in @('C:\Program Files\McAfee\Solidcore\sadmin.exe', 'C:\Program Files (x86)\McAfee\Solidcore\sadmin.exe')) {
            if (Test-Path $p) { $sadmin = Get-Item $p; break }
        }
    }
    if ($sadmin) {
        $exe = if ($sadmin.Source) { $sadmin.Source } else { $sadmin.FullName }
        Write-Log "  sadmin: $exe"
        $statusOut = @()
        try { $statusOut = & $exe status 2>&1 } catch { Write-Log "  sadmin status failed: $($_.Exception.Message)" 'WARNING' }
        foreach ($line in $statusOut) { Write-Log ('    ' + "$line") }

        $joined = ($statusOut -join ' ')
        if ($joined -match '(?i)\[Observe\]|Observe mode|observe-mode') {
            Add-Finding -Severity 'CRITICAL' -Title 'Application whitelisting is in Observe mode, not Enforce' `
                -Detail 'McAfee Solidcore reports Observe (monitor-only) mode, so unauthorised binaries are logged but still permitted to execute.' `
                -Evidence (($statusOut | Select-String -Pattern '(?i)mode' | Select-Object -First 3 | ForEach-Object { "$_".Trim() }) -join ' | ') `
                -Impact 'Whitelisting is the single control that stops ATM cash-out malware reaching the XFS layer. In Observe mode that control does not actually block anything, so arbitrary code - including a jackpotting toolkit - executes freely.' `
                -Remediation 'Move Solidcore to Enable/Enforce mode after a solidification pass, and verify with sadmin status that the enforcement state survives reboot.' `
                -Ref 'CWE-693'
        } elseif ($joined -match '(?i)disabled') {
            Add-Finding -Severity 'CRITICAL' -Title 'Application whitelisting is disabled' `
                -Detail 'McAfee Solidcore is installed but reports a disabled state.' `
                -Evidence ($joined.Substring(0, [Math]::Min(300, $joined.Length))) `
                -Impact 'Any executable can run on the terminal, which removes the primary barrier between a kiosk breakout and the cash dispenser.' `
                -Remediation 'Re-enable and solidify; investigate how and when it was disabled.' `
                -Ref 'CWE-693'
        }

        # Updaters are the usual whitelisting bypass: an overly broad updater
        # lets anything it launches execute, whitelisting notwithstanding.
        foreach ($sub in @(@('updaters', 'list'), @('config', 'show'), @('features', 'list'))) {
            try {
                $o = & $exe $sub[0] $sub[1] 2>&1
                Write-Log ("  sadmin $($sub -join ' '):") 'VERBOSE'
                foreach ($line in $o) { Write-Log ('    ' + "$line") 'VERBOSE' }
                if ($sub[0] -eq 'updaters') {
                    $risky = $o | Select-String -Pattern '(?i)cmd\.exe|powershell|wscript|cscript|rundll32|mshta|regsvr32|msiexec|python|java\.exe'
                    if ($risky) {
                        Add-Finding -Severity 'HIGH' -Title 'Solidcore updater list contains a general-purpose interpreter' `
                            -Detail 'An updater is trusted to install and launch arbitrary content, so whitelisting no longer constrains anything it executes.' `
                            -Evidence (($risky | Select-Object -First 5 | ForEach-Object { "$_".Trim() }) -join ' | ') `
                            -Impact 'An attacker who can invoke the trusted updater executes arbitrary code with whitelisting bypassed, reaching the XFS layer.' `
                            -Remediation 'Remove interpreters from the updater list; scope updaters to specific signed vendor binaries.' `
                            -Ref 'CWE-693'
                    }
                }
            } catch { }
        }
    } else {
        Write-Log '  sadmin not found.' 'VERBOSE'
    }

    Write-SubBanner 'AppLocker / WDAC / SRP'
    $appLockerConfigured = $false
    if (Test-Cmd 'Get-AppLockerPolicy') {
        try {
            $pol = Get-AppLockerPolicy -Effective -ErrorAction Stop
            $ruleCount = 0
            foreach ($c in $pol.RuleCollections) {
                Write-Log ('  AppLocker {0,-18} rules={1} enforcement={2}' -f $c.RuleCollectionType, $c.Count, $c.EnforcementMode)
                $ruleCount += $c.Count
                if ($c.Count -gt 0 -and $c.EnforcementMode -eq 'AuditOnly') {
                    Add-Finding -Severity 'HIGH' -Title "AppLocker $($c.RuleCollectionType) rules are audit-only" `
                        -Detail "Enforcement mode is AuditOnly with $($c.Count) rules configured." `
                        -Evidence "$($c.RuleCollectionType)=AuditOnly rules=$($c.Count)" `
                        -Impact 'Rules are evaluated and logged but never block, so the whitelist provides no protection against untrusted executables.' `
                        -Remediation 'Switch the collection to Enabled (enforce) once the audit log is clean.' `
                        -Ref 'CWE-693'
                }
            }
            if ($ruleCount -gt 0) { $appLockerConfigured = $true }
        } catch { Write-Log "  AppLocker policy query failed: $($_.Exception.Message)" 'VERBOSE' }
    }
    $srp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers'
    if (Test-Path $srp) {
        Write-Log ('  SRP DefaultLevel = {0} (262144 = unrestricted, 0 = disallowed)' -f (Get-RegValue $srp 'DefaultLevel'))
    }
    $wdac = Join-Path $env:SystemRoot 'System32\CodeIntegrity\SIPolicy.p7b'
    Write-Log ('  WDAC policy file present: {0}' -f (Test-Path $wdac))

    if (-not $whitelistActive -and -not $appLockerConfigured -and -not (Test-Path $wdac)) {
        Add-Finding -Severity 'CRITICAL' -Title 'No application whitelisting is active on the terminal' `
            -Detail 'Neither Solidcore, AppLocker, WDAC nor SRP was found in an enforcing configuration.' `
            -Evidence 'solidcore=inactive applocker=unconfigured wdac=absent' `
            -Impact 'Application whitelisting is the control that ATM security guidance (and PCI) relies on to stop unauthorised code reaching the XFS cash-dispenser interface. Without it, any code an attacker lands on the terminal can dispense cash.' `
            -Remediation 'Deploy and enforce an application whitelisting product on every terminal; verify enforcement state as part of the health check.' `
            -Ref 'CWE-693'
    }

    Write-SubBanner 'PowerShell Posture'
    $lm = $ExecutionContext.SessionState.LanguageMode
    Write-Log "  LanguageMode : $lm"
    Write-Log ('  Version      : {0}' -f $PSVersionTable.PSVersion)
    $sbl = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    $tr  = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' 'EnableTranscripting'
    Write-Log "  ScriptBlockLogging=$sbl  Transcription=$tr"
    if ($lm -eq 'FullLanguage') {
        Add-Finding -Severity 'MEDIUM' -Title 'PowerShell runs in FullLanguage mode on the ATM' `
            -Detail 'Full language mode permits Add-Type, reflection and direct Win32 P/Invoke, which is how this assessment reached the XFS API.' `
            -Evidence "LanguageMode=$lm ScriptBlockLogging=$sbl" `
            -Impact 'A scripting host with unrestricted language mode gives an attacker in-memory access to the XFS device layer without dropping a binary, which also sidesteps file-based whitelisting.' `
            -Remediation 'Constrain PowerShell with WDAC or AppLocker so it runs in ConstrainedLanguage, or remove the PowerShell feature from the ATM image. Enable script-block logging and transcription.' `
            -Ref 'CWE-250'
    }
    if (-not $sbl) {
        Add-Finding -Severity 'LOW' -Title 'PowerShell script-block logging is not enabled' `
            -Detail 'No EnableScriptBlockLogging policy value found.' `
            -Evidence 'EnableScriptBlockLogging absent' `
            -Impact 'Script-based attacks against the terminal leave little forensic record.' `
            -Remediation 'Enable script-block logging and transcription, and forward the logs off the terminal.' `
            -Ref 'CWE-778'
    }
}

# ============================================================
#  PHASE 11 : KIOSK / LOCKDOWN BREAKOUT POSTURE
# ============================================================

Invoke-Phase 11 'KIOSK / LOCKDOWN BREAKOUT POSTURE' {

    # An ATM is a kiosk. This phase assesses, from inside the OS, the controls
    # that an operator at the fascia would be probing from the outside - the
    # shell, the keyboard filter, the accessibility dialogs, safe mode and the
    # Explorer-dependent escape routes. Technique taxonomy follows
    # github.com/ikarus23/kiosk-mode-breakout.

    Write-SubBanner 'Shell Replacement / Assigned Access'
    $wlKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $shell    = Get-RegValue $wlKey 'Shell'
    $userinit = Get-RegValue $wlKey 'Userinit'
    Write-Log "  HKLM Shell    : $shell"
    Write-Log "  HKLM Userinit : $userinit"
    $userShell = Get-RegValue 'HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'Shell'
    if ($userShell) { Write-Log "  HKCU Shell    : $userShell" }

    $explorerIsShell = ("$shell" -match '(?i)explorer\.exe' -and -not $userShell)
    $explorerRunning = [bool](Get-Process -Name 'explorer' -ErrorAction SilentlyContinue)
    Write-Log "  explorer.exe running: $explorerRunning"

    if ($explorerIsShell -or $explorerRunning) {
        Add-Finding -Severity 'HIGH' -Title 'Windows Explorer shell is active on the ATM' `
            -Detail "Winlogon Shell = '$shell'; explorer.exe running = $explorerRunning." `
            -Evidence "Shell=$shell explorerRunning=$explorerRunning" `
            -Impact 'With Explorer as the shell, the whole family of shell-dependent kiosk escapes becomes available at the fascia: Win+R, Win+E, Win+D, the taskbar, drag-and-drop, AutoPlay and the corner hot-zones. Any keyboard attached to the top box or exposed USB port then reaches a file browser and a command prompt.' `
            -Remediation 'Replace the shell with the ATM application itself (Shell Launcher on Windows IoT Enterprise, or Winlogon Shell set to the ATM executable) so no Explorer surface exists.' `
            -Ref 'CWE-1188'
    } else {
        Write-Log '  Custom shell in place and Explorer not running - the strongest single kiosk control.' 'SUCCESS'
    }

    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer',
                     'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer',
                     'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System')) {
        if (-not (Test-Path $k)) { continue }
        foreach ($v in (Get-RegValues $k)) { Write-Log ('  {0}\{1} = {2}' -f (Split-Path $k -Leaf), $v.Name, $v.Value) 'VERBOSE' }
    }
    $lockdown = @{
        'DisableTaskMgr'        = (Get-RegValue 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'DisableTaskMgr')
        'DisableCMD'            = (Get-RegValue 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\System' 'DisableCMD')
        'NoRun'                 = (Get-RegValue 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoRun')
        'NoWinKeys'             = (Get-RegValue 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoWinKeys')
        'NoDrives'              = (Get-RegValue 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDrives')
        'DisableLockWorkstation'= (Get-RegValue 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'DisableLockWorkstation')
        'DisableChangePassword' = (Get-RegValue 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'DisableChangePassword')
    }
    $missing = @()
    foreach ($k in $lockdown.Keys) {
        Write-Log ('  {0,-24} = {1}' -f $k, $(if ($null -eq $lockdown[$k]) { 'not set' } else { $lockdown[$k] }))
        if ($lockdown[$k] -ne 1) { $missing += $k }
    }
    if ($missing.Count -ge 5) {
        Add-Finding -Severity 'MEDIUM' -Title 'Interactive lockdown policies are largely unset on the ATM session' `
            -Detail "Not enforced: $($missing -join ', ')." `
            -Evidence ($missing -join ',') `
            -Impact 'Once an attacker reaches any window on the terminal, Task Manager, the Run dialog and the Windows key shortcuts are all available to launch a command prompt.' `
            -Remediation 'Apply a kiosk GPO or local policy to the ATM account: DisableTaskMgr, NoRun, NoWinKeys, DisableCMD, DisableLockWorkstation.' `
            -Ref 'CWE-1188'
    }

    Write-SubBanner 'Keyboard Filter (Windows Embedded / IoT)'
    $kfRoot = 'HKLM:\SOFTWARE\Microsoft\Windows Embedded\KeyboardFilter'
    $kfSvc  = Get-Service -Name 'MsKeyboardFilter' -ErrorAction SilentlyContinue
    if ($kfSvc) { Write-Log ('  MsKeyboardFilter service: {0} (start {1})' -f $kfSvc.Status, $kfSvc.StartType) }
    else { Write-Log '  MsKeyboardFilter service not present.' 'WARNING' }

    if (Test-Path $kfRoot) {
        $enabled = @(); $disabled = @()
        foreach ($sub in (Get-ChildItem $kfRoot -Recurse -ErrorAction SilentlyContinue)) {
            foreach ($v in (Get-RegValues "$($sub.PSPath)")) {
                if ($v.Name -notmatch '(?i)enabled') { continue }
                if ("$($v.Value)" -eq '1') { $enabled += $sub.PSChildName } else { $disabled += $sub.PSChildName }
            }
        }
        Write-Log ('  filters enabled : {0}' -f (($enabled | Select-Object -Unique) -join ', '))
        Write-Log ('  filters disabled: {0}' -f (($disabled | Select-Object -Unique) -join ', ')) 'VERBOSE'

        # The escapes that matter most if unfiltered.
        $critical = @('Ctrl+Alt+Del', 'Ctrl+Shift+Esc', 'Win+R', 'Win+E', 'Win+U', 'Win+X', 'Alt+Tab', 'Alt+F4', 'Win+D', 'Win+L', 'Win+Tab', 'Shift+F10')
        $unfiltered = $critical | Where-Object { ($enabled | Select-Object -Unique) -notcontains $_ }
        if ($unfiltered) {
            Add-Finding -Severity 'HIGH' -Title 'Keyboard Filter does not block the primary kiosk-escape shortcuts' `
                -Detail "Not filtered: $($unfiltered -join ', ')." `
                -Evidence ($unfiltered -join ',') `
                -Impact 'A keyboard plugged into an exposed USB port, or an attached service keyboard, reaches Task Manager or the Run dialog directly and from there a command prompt on the ATM.' `
                -Remediation 'Add the missing shortcuts to the Keyboard Filter custom and predefined key lists, and verify with a physical keyboard at the fascia.' `
                -Ref 'CWE-1188'
        }
    } else {
        Add-Finding -Severity 'HIGH' -Title 'No Windows Keyboard Filter configuration present' `
            -Detail "$kfRoot does not exist, so no Embedded/IoT keyboard filtering is configured." `
            -Evidence 'KeyboardFilter registry root absent' `
            -Impact 'Every Windows keyboard shortcut is live at the fascia. On an ATM with any reachable USB port or service keyboard, this is a direct route out of the kiosk application.' `
            -Remediation 'Enable the Keyboard Filter feature on the Windows IoT Enterprise image and block the shortcut set, or physically remove and disable all operator-reachable USB ports.' `
            -Ref 'CWE-1188'
    }

    Write-SubBanner 'Accessibility Escape Routes (sticky keys, on-screen keyboard, magnifier)'
    # The sticky-keys dialog at the logon screen is one of the most reliable
    # kiosk escapes: enabling it lets Ctrl, Alt and Del be pressed sequentially,
    # which most keyboard filters do not intercept.
    $accessKeys = @{
        'StickyKeys Flags'   = (Get-RegValue 'HKCU:\Control Panel\Accessibility\StickyKeys' 'Flags')
        'ToggleKeys Flags'   = (Get-RegValue 'HKCU:\Control Panel\Accessibility\ToggleKeys' 'Flags')
        'Keyboard Response'  = (Get-RegValue 'HKCU:\Control Panel\Accessibility\Keyboard Response' 'Flags')
        'MouseKeys Flags'    = (Get-RegValue 'HKCU:\Control Panel\Accessibility\MouseKeys' 'Flags')
        'HighContrast Flags' = (Get-RegValue 'HKCU:\Control Panel\Accessibility\HighContrast' 'Flags')
    }
    foreach ($k in $accessKeys.Keys) { Write-Log ('  {0,-20} = {1}  (hotkey active when bit 0x04 set)' -f $k, $accessKeys[$k]) }

    $atBinaries = @('sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe')
    foreach ($b in $atBinaries) {
        $p = Join-Path $env:SystemRoot "System32\$b"
        if (-not (Test-Path $p)) { Write-Log ('  {0,-18} absent (good - removed from the image)' -f $b) 'SUCCESS'; continue }
        $weak = Get-WeakAcl $p
        Write-Log ('  {0,-18} present{1}' -f $b, $(if ($weak) { "  WEAK ACL: $($weak -join '; ')" } else { '' })) $(if ($weak) { 'CRITICAL' } else { 'INFO' })
        if ($weak) {
            Add-Finding -Severity 'CRITICAL' -Title "Accessibility binary $b is writable by a non-administrative principal" `
                -Detail "$p : $($weak -join '; ')" `
                -Evidence "$p [$($weak -join '; ')]" `
                -Impact 'Replacing an accessibility binary yields a SYSTEM-level command prompt from the logon screen - the classic sticky-keys backdoor - requiring only physical access to the fascia keyboard.' `
                -Remediation 'Restore default ACLs on the System32 accessibility binaries (SYSTEM and Administrators only, TrustedInstaller owner).' `
                -Ref 'CWE-732'
        }
        # IFEO debugger hijack on the same binaries
        $ifeo = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$b"
        $dbg = Get-RegValue $ifeo 'Debugger'
        if ($dbg) {
            Add-Finding -Severity 'CRITICAL' -Title "Image File Execution Options debugger set on $b" `
                -Detail "$ifeo\Debugger = $dbg" `
                -Evidence "$b -> $dbg" `
                -Impact 'An IFEO debugger on an accessibility binary executes the named program instead, from the logon screen, as SYSTEM. This is a persistent backdoor and may indicate the terminal is already compromised.' `
                -Remediation 'Remove the Debugger value, investigate how it was set, and treat the terminal as compromised until proven otherwise.' `
                -Ref 'CWE-506'
        }
    }
    $utilmanAvail = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'ShowLogonOptions'
    Write-Log ('  Logon-screen ease-of-access button available: {0}' -f $(if ($null -eq $utilmanAvail) { 'default (yes)' } else { $utilmanAvail }))

    Write-SubBanner 'Safe Mode / Recovery Availability'
    # Two hard power cycles normally drop a Windows box into the recovery
    # environment, which is a reliable kiosk escape unless the boot status
    # policy suppresses it and recovery is disabled.
    if ($script:IsAdmin) {
        $bcd = & bcdedit.exe /enum '{current}' 2>&1
        foreach ($line in $bcd) { Write-Log ('  ' + "$line".Trim()) 'VERBOSE' }
        $bcdText = ($bcd -join ' ')
        $policy = if ($bcdText -match '(?i)bootstatuspolicy\s+(\S+)') { $Matches[1] } else { 'not set (default: DisplayAllFailures)' }
        $recovery = if ($bcdText -match '(?i)recoveryenabled\s+(\S+)') { $Matches[1] } else { 'not set (default: Yes)' }
        Write-Log "  bootstatuspolicy = $policy"
        Write-Log "  recoveryenabled  = $recovery"
        if ($policy -notmatch '(?i)IgnoreAllFailures' -or $recovery -notmatch '(?i)No') {
            Add-Finding -Severity 'HIGH' -Title 'Windows recovery environment is reachable from the ATM fascia' `
                -Detail "bootstatuspolicy = $policy, recoveryenabled = $recovery. Repeated hard power cycles will present the recovery or advanced boot options." `
                -Evidence "bootstatuspolicy=$policy recoveryenabled=$recovery" `
                -Impact 'Anyone who can cut power to the terminal twice reaches advanced boot options: safe mode with a command prompt, and the option to boot alternative media. Safe mode also disables the keyboard filter and, where no local admin is enabled, activates the built-in Administrator.' `
                -Remediation 'Set bootstatuspolicy to IgnoreAllFailures and recoveryenabled to No, protect the UEFI configuration with a password, and rely on full-disk encryption so an alternative boot yields nothing.' `
                -Ref 'CWE-1188'
        }
    } else {
        Write-Log '  bcdedit requires administrator - recovery posture not assessed.' 'WARNING'
    }

    Write-SubBanner 'AutoPlay / AutoRun'
    $noDriveType = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
    $noAutorun   = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun'
    Write-Log ('  NoDriveTypeAutoRun = {0} (0xFF disables all)  NoAutorun = {1}' -f $noDriveType, $noAutorun)
    if ($null -eq $noDriveType -or [int]$noDriveType -ne 255) {
        Add-Finding -Severity 'MEDIUM' -Title 'AutoPlay is not fully disabled' `
            -Detail "NoDriveTypeAutoRun = $noDriveType (0xFF / 255 disables AutoPlay on every drive type)." `
            -Evidence "NoDriveTypeAutoRun=$noDriveType" `
            -Impact 'AutoPlay and the drive-repair prompts that Windows raises for removable media are a documented kiosk-escape route: the resulting dialogs contain links and buttons that reach Explorer and the system settings.' `
            -Remediation 'Set NoDriveTypeAutoRun to 0xFF and NoAutorun to 1 by policy.' `
            -Ref 'CWE-1188'
    }

    Write-SubBanner 'Browser / Embedded Web Surfaces'
    # A kiosk front end rendered in a browser or Electron shell brings its own
    # escapes: developer tools, print and save dialogs, view-source, downloads.
    $browsers = @(
        @{ N = 'Microsoft Edge';  P = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe' }
        @{ N = 'Google Chrome';   P = 'C:\Program Files\Google\Chrome\Application\chrome.exe' }
        @{ N = 'Internet Explorer'; P = 'C:\Program Files\Internet Explorer\iexplore.exe' }
        @{ N = 'Firefox';         P = 'C:\Program Files\Mozilla Firefox\firefox.exe' }
    )
    $found = @()
    foreach ($b in $browsers) { if (Test-Path $b.P) { $found += $b.N; Write-Log ('  [present] {0}' -f $b.N) } }
    foreach ($proc in (Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '(?i)msedge|chrome|iexplore|firefox|electron|cefsharp' })) {
        Write-Log ('  [running] {0} (PID {1})' -f $proc.ProcessName, $proc.Id) 'WARNING'
        $found += $proc.ProcessName
    }
    if ($found) {
        Add-Finding -Severity 'MEDIUM' -Title 'Web browser or embedded web runtime present on the ATM' `
            -Detail "Detected: $(($found | Select-Object -Unique) -join ', ')." `
            -Evidence (($found | Select-Object -Unique) -join ',') `
            -Impact 'A browser or Chromium-embedded front end adds its own escape surface at the fascia: developer tools, Ctrl+P and Ctrl+S dialogs, view-source, the downloads folder, and file:// and shell: URI handlers that reach the filesystem and a command prompt.' `
            -Remediation 'Remove browsers from the ATM image where not required. Where a web front end is required, disable developer tools, printing, downloads and context menus, and allowlist navigation to the application origin only.' `
            -Ref 'CWE-1188'
    }

    Write-SubBanner 'On-Screen Keyboard & Touch Input'
    $tabTip = Join-Path $env:ProgramFiles 'Common Files\microsoft shared\ink\TabTip.exe'
    Write-Log ('  osk.exe present    : {0}' -f (Test-Path (Join-Path $env:SystemRoot 'System32\osk.exe')))
    Write-Log ('  TabTip.exe present : {0}' -f (Test-Path $tabTip))
    $touch = Get-Wmi 'Win32_PnPEntity' | Where-Object { "$($_.Name)" -match '(?i)touch screen|touch panel|HID-compliant touch' }
    if ($touch) { foreach ($t in $touch) { Write-Log ('  touch device: {0}' -f $t.Name) } }
}

# ============================================================
#  PHASE 12 : LOCAL PRIVILEGE-ESCALATION SURFACE
# ============================================================

Invoke-Phase 12 'LOCAL PRIVILEGE-ESCALATION SURFACE' {

    Write-SubBanner 'Current Token Privileges'
    foreach ($line in (whoami /priv 2>&1)) {
        $l = "$line"
        if ($l -match '(?i)SeImpersonate|SeAssignPrimaryToken|SeBackup|SeRestore|SeDebug|SeTakeOwnership|SeLoadDriver|SeTcb|SeCreateToken') {
            Write-Log ('  ' + $l.Trim()) 'WARNING'
        } elseif ($l.Trim()) { Write-Log ('  ' + $l.Trim()) 'VERBOSE' }
    }

    Write-SubBanner 'Unquoted Service Paths'
    foreach ($s in (Get-Wmi 'Win32_Service')) {
        $pn = "$($s.PathName)"
        if (-not $pn -or $pn.StartsWith('"')) { continue }
        # Only a space in the path before the .exe is exploitable
        $exePart = if ($pn -match '(?i)^(.*?\.exe)') { $Matches[1] } else { $pn }
        if ($exePart -notmatch ' ') { continue }
        if ($exePart -match '(?i)^[A-Z]:\\Windows\\') { continue }
        Add-Finding -Severity 'MEDIUM' -Title "Unquoted service image path: $($s.Name)" `
            -Detail "$($s.Name) -> $pn (startMode $($s.StartMode), account $($s.StartName))" `
            -Evidence $pn `
            -Impact 'If any parent directory of the path is writable, an attacker plants a binary that Windows executes as the service account on next start - a local escalation to SYSTEM on a terminal that reboots regularly.' `
            -Remediation 'Quote the ImagePath value for the service.' `
            -Ref 'CWE-428'
    }

    Write-SubBanner 'Weak Service Binary ACLs'
    $checked = @{}
    foreach ($s in (Get-Wmi 'Win32_Service')) {
        $pn = "$($s.PathName)"
        if (-not $pn) { continue }
        $exe = if ($pn -match '(?i)"([^"]+\.exe)"') { $Matches[1] } elseif ($pn -match '(?i)^([A-Z]:\\[^ ]+\.exe)') { $Matches[1] } else { $null }
        if (-not $exe -or -not (Test-Path $exe)) { continue }
        if ($checked.ContainsKey($exe.ToLower())) { continue }
        $checked[$exe.ToLower()] = $true
        if ($exe -match '(?i)^[A-Z]:\\Windows\\') { continue }
        $weak = Get-WeakAcl $exe
        if (-not $weak) { continue }
        Add-Finding -Severity 'HIGH' -Title "Service binary writable by a non-administrative principal: $($s.Name)" `
            -Detail "$exe : $($weak -join '; ') (service account $($s.StartName))" `
            -Evidence "$exe [$($weak -join '; ')]" `
            -Impact 'Overwriting the binary yields code execution as the service account, typically SYSTEM, on the next service start or terminal reboot.' `
            -Remediation 'Restrict the binary and its directory to SYSTEM and Administrators.' `
            -Ref 'CWE-732'
    }

    Write-SubBanner 'Writable Directories on PATH'
    foreach ($d in ($env:PATH -split ';' | Where-Object { $_ })) {
        if (-not (Test-Path $d)) { continue }
        $weak = Get-WeakAcl $d
        if (-not $weak) { continue }
        Add-Finding -Severity 'MEDIUM' -Title "Writable directory on the system PATH: $d" `
            -Detail "$d : $($weak -join '; ')" `
            -Evidence "$d [$($weak -join '; ')]" `
            -Impact 'Allows binary planting and DLL search-order hijacking against any process that resolves a name through PATH, including scheduled administrative tasks.' `
            -Remediation 'Remove the entry from PATH or restrict write access to administrators.' `
            -Ref 'CWE-426'
    }

    Write-SubBanner 'Scheduled Tasks Running as SYSTEM'
    if (Test-Cmd 'Get-ScheduledTask') {
        foreach ($t in (Get-ScheduledTask -ErrorAction SilentlyContinue)) {
            if ("$($t.Principal.UserId)" -notmatch '(?i)SYSTEM|LOCALSERVICE|NETWORKSERVICE') { continue }
            $actions = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; '
            if ($t.TaskPath -match '(?i)^\\Microsoft\\Windows\\') { continue }
            Write-Log ('  [{0}] {1}{2} -> {3}' -f $t.Principal.UserId, $t.TaskPath, $t.TaskName, $actions) 'VERBOSE'
            foreach ($a in $t.Actions) {
                $exe = "$($a.Execute)" -replace '"', ''
                if (-not $exe -or -not (Test-Path $exe -ErrorAction SilentlyContinue)) { continue }
                $weak = Get-WeakAcl $exe
                if ($weak) {
                    Add-Finding -Severity 'HIGH' -Title "Scheduled task binary writable by a low-privilege principal: $($t.TaskName)" `
                        -Detail "$exe runs as $($t.Principal.UserId). ACL: $($weak -join '; ')" `
                        -Evidence "$exe [$($weak -join '; ')]" `
                        -Impact 'Replacing the binary gives code execution as SYSTEM at the next scheduled run.' `
                        -Remediation 'Restrict the task binary to SYSTEM and Administrators.' `
                        -Ref 'CWE-732'
                }
            }
        }
    } else {
        foreach ($line in (schtasks /query /fo LIST /v 2>&1 | Select-String 'TaskName|Run As User')) { Write-Log ('  ' + "$line".Trim()) 'VERBOSE' }
    }

    Write-SubBanner 'Credential Exposure in LSASS'
    $wdigest  = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
    $runAsPPL = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
    $credGuard = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LsaCfgFlags'
    Write-Log "  WDigest UseLogonCredential = $wdigest   LSA RunAsPPL = $runAsPPL   LsaCfgFlags = $credGuard"
    if ($wdigest -eq 1) {
        Add-Finding -Severity 'HIGH' -Title 'WDigest cleartext credential caching is enabled' `
            -Detail 'UseLogonCredential = 1 causes LSASS to retain the cleartext password of interactive sessions.' `
            -Evidence 'UseLogonCredential=1' `
            -Impact 'Any SYSTEM-level code dumps the ATM service account password in cleartext. Because that account is normally identical across the estate, one terminal yields fleet-wide credentials.' `
            -Remediation 'Set UseLogonCredential to 0 and reboot.' `
            -Ref 'CWE-522'
    }
    if ($null -eq $runAsPPL -or $runAsPPL -eq 0) {
        Add-Finding -Severity 'MEDIUM' -Title 'LSA protection (RunAsPPL) is not enabled' `
            -Detail 'LSASS does not run as a protected process.' `
            -Evidence "RunAsPPL=$runAsPPL" `
            -Impact 'LSASS memory can be read directly by administrative code, exposing cached credentials and Kerberos material for the auto-logon account.' `
            -Remediation 'Set RunAsPPL=1; validate the ATM application and peripheral drivers still function.' `
            -Ref 'CWE-522'
    }

    Write-SubBanner 'Registry Hive Backups & Shadow Copies'
    foreach ($p in @("$env:SystemRoot\repair\SAM", "$env:SystemRoot\System32\config\RegBack\SAM",
                     "$env:SystemRoot\repair\SYSTEM", "$env:SystemRoot\System32\config\RegBack\SYSTEM")) {
        if (-not (Test-Path $p)) { continue }
        $f = Get-Item $p -ErrorAction SilentlyContinue
        if ($f.Length -eq 0) { Write-Log "  [empty] $p" 'VERBOSE'; continue }
        $weak = Get-WeakAcl $p
        Add-Finding -Severity $(if ($weak) { 'HIGH' } else { 'MEDIUM' }) -Title "Registry hive backup present: $(Split-Path $p -Leaf)" `
            -Detail "$p ($([int]($f.Length / 1KB)) KB)$(if ($weak) { ". Weak ACL: $($weak -join '; ')" })" `
            -Evidence "$p size=$($f.Length)$(if ($weak) { " acl=$($weak -join '; ')" })" `
            -Impact 'SAM and SYSTEM backups allow offline extraction of every local password hash, including the ATM service and administrator accounts.' `
            -Remediation 'Remove stale hive backups; ensure ACLs permit SYSTEM and Administrators only.' `
            -Ref 'CWE-522'
    }
    if ($script:IsAdmin) {
        $shadows = & vssadmin.exe list shadows 2>&1 | Select-String 'Shadow Copy Volume|Creation Time'
        if ($shadows) { foreach ($l in $shadows) { Write-Log ('  ' + "$l".Trim()) 'VERBOSE' } }
        else { Write-Log '  No volume shadow copies present.' 'VERBOSE' }
    }
}


# ============================================================
#  PHASE 13 : DISK ENCRYPTION & BOOT INTEGRITY
# ============================================================

Invoke-Phase 13 'DISK ENCRYPTION & BOOT INTEGRITY' {

    # On an ATM the top box is often reachable with a common key, and the hard
    # disk is the softest target in the whole machine: pull it, mount it offline,
    # read the journal, dump the SAM, implant a malicious XFS provider, put it
    # back. Full-disk encryption is what breaks that chain.

    Write-SubBanner 'BitLocker'
    $encrypted = $false
    if (Test-Cmd 'Get-BitLockerVolume') {
        try {
            foreach ($v in (Get-BitLockerVolume -ErrorAction Stop)) {
                Write-Log ('  {0} status={1} method={2} protection={3} percent={4}' -f $v.MountPoint, $v.VolumeStatus, $v.EncryptionMethod, $v.ProtectionStatus, $v.EncryptionPercentage)
                foreach ($kp in $v.KeyProtector) { Write-Log ('      protector: {0}' -f $kp.KeyProtectorType) 'VERBOSE' }
                if ($v.MountPoint -eq $env:SystemDrive -and $v.ProtectionStatus -eq 'On') { $encrypted = $true }
            }
        } catch { Write-Log "  BitLocker query failed: $($_.Exception.Message)" 'VERBOSE' }
    } else {
        $mb = Get-Wmi 'Win32_EncryptableVolume'
        if ($mb) {
            foreach ($v in $mb) { Write-Log ('  {0} protectionStatus={1}' -f $v.DriveLetter, $v.ProtectionStatus); if ($v.ProtectionStatus -eq 1) { $encrypted = $true } }
        } else {
            Write-Log '  No BitLocker WMI provider - feature absent from this image.' 'WARNING'
        }
    }
    # Third-party FDE
    $thirdPartyFde = @()
    foreach ($n in @('McAfee Drive Encryption', 'Symantec Endpoint Encryption', 'Sophos SafeGuard', 'CheckPoint FDE', 'WinMagic SecureDoc')) {
        $hit = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
               Where-Object { "$($_.DisplayName)" -like "*$n*" }
        if ($hit) { $thirdPartyFde += $n; $encrypted = $true; Write-Log "  [present] $n" 'SUCCESS' }
    }

    if (-not $encrypted) {
        Add-Finding -Severity 'CRITICAL' -Title 'ATM system drive is not encrypted at rest' `
            -Detail 'No active BitLocker protection and no third-party full-disk encryption product detected on the system volume.' `
            -Evidence "bitlocker=off thirdParty=$(if ($thirdPartyFde) { $thirdPartyFde -join ',' } else { 'none' })" `
            -Impact 'Physical access to the top box - which across an estate is frequently gated by a single common key - lets an attacker remove the disk or boot external media and then read the electronic journal and camera archive, extract every local password hash offline, and write a malicious XFS service provider back to disk. The implanted provider survives reboot and drives the cash dispenser directly. This single control defeats the entire offline branch of ATM attack paths.' `
            -Remediation 'Enable BitLocker with a TPM-plus-PIN or TPM-plus-startup-key protector on every terminal, suppress the recovery environment, and protect the UEFI configuration with a password so boot order cannot be changed.' `
            -Ref 'CWE-311'
    }

    Write-SubBanner 'TPM'
    if (Test-Cmd 'Get-Tpm') {
        try {
            $t = Get-Tpm -ErrorAction Stop
            Write-Log ('  present={0} ready={1} enabled={2} activated={3} owned={4}' -f $t.TpmPresent, $t.TpmReady, $t.TpmEnabled, $t.TpmActivated, $t.TpmOwned)
            if (-not $t.TpmPresent) {
                Add-Finding -Severity 'MEDIUM' -Title 'No TPM available on the terminal' `
                    -Detail 'Get-Tpm reports no TPM present.' -Evidence 'TpmPresent=False' `
                    -Impact 'Measured boot and TPM-sealed disk encryption keys are unavailable, so any encryption must rely on a startup secret that is in practice shared across the estate.' `
                    -Remediation 'Specify TPM 2.0 for terminal refreshes; in the interim use a startup key on removable media held under dual control.' `
                    -Ref 'CWE-311'
            }
        } catch { Write-Log "  TPM query failed: $($_.Exception.Message)" 'VERBOSE' }
    }

    Write-SubBanner 'Secure Boot / Firmware'
    try {
        if (Test-Cmd 'Confirm-SecureBootUEFI') {
            $sb = Confirm-SecureBootUEFI -ErrorAction Stop
            Write-Log "  Secure Boot enabled: $sb" $(if ($sb) { 'SUCCESS' } else { 'WARNING' })
            if (-not $sb) {
                Add-Finding -Severity 'MEDIUM' -Title 'Secure Boot is disabled' `
                    -Detail 'Confirm-SecureBootUEFI returned False.' -Evidence 'SecureBoot=False' `
                    -Impact 'Unsigned bootloaders and bootkits can load, and alternative boot media is not rejected by firmware.' `
                    -Remediation 'Enable Secure Boot and set a UEFI administrator password.' `
                    -Ref 'CWE-1326'
            }
        }
    } catch { Write-Log '  Secure Boot state unavailable (legacy BIOS boot).' 'WARNING' }
    $bios = Get-Wmi 'Win32_BIOS'
    if ($bios) { Write-Log ('  BIOS: {0} {1} {2}' -f $bios.Manufacturer, $bios.SMBIOSBIOSVersion, $bios.ReleaseDate) }

    Write-SubBanner 'Hibernation / Crash Dumps (memory on disk)'
    $hib = Join-Path $env:SystemDrive 'hiberfil.sys'
    if (Test-Path $hib) {
        $f = Get-Item $hib -Force -ErrorAction SilentlyContinue
        Add-Finding -Severity 'LOW' -Title 'Hibernation file present on an unencrypted-capable volume' `
            -Detail "$hib ($([int]($f.Length / 1MB)) MB) contains a snapshot of physical memory." `
            -Evidence "$hib size=$($f.Length)" `
            -Impact 'Memory contents - potentially including PIN block material, keys and credentials - are written to disk and recoverable offline.' `
            -Remediation 'Disable hibernation on terminals (powercfg /h off).' `
            -Ref 'CWE-311'
    }
    $cd = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' 'CrashDumpEnabled'
    Write-Log ('  CrashDumpEnabled = {0} (0=none, 1=complete, 2=kernel, 3=small)' -f $cd)
}

# ============================================================
#  PHASE 14 : REMOVABLE MEDIA & DEVICE CONTROL
# ============================================================

Invoke-Phase 14 'REMOVABLE MEDIA & DEVICE CONTROL' {

    # USB is the primary physical vector at the fascia and in the top box: a
    # keyboard for kiosk escape, mass storage for payload delivery, a network
    # adapter to bypass the managed interface, or a device that triggers a
    # Windows co-driver download and its attendant dialogs.

    Write-SubBanner 'USB Storage Policy'
    $usbStorStart = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR' 'Start'
    $denyAll      = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices' 'Deny_All'
    $writeProtect = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies' 'WriteProtect'
    Write-Log ('  USBSTOR Start = {0} (3 = enabled on demand, 4 = disabled)' -f $usbStorStart)
    Write-Log ('  RemovableStorageDevices Deny_All = {0}' -f $denyAll)
    Write-Log ('  StorageDevicePolicies WriteProtect = {0}' -f $writeProtect)

    if ($usbStorStart -ne 4 -and $denyAll -ne 1) {
        Add-Finding -Severity 'HIGH' -Title 'USB mass storage is not disabled on the terminal' `
            -Detail "USBSTOR Start = $usbStorStart and no Deny_All removable-storage policy is present." `
            -Evidence "USBSTOR.Start=$usbStorStart Deny_All=$denyAll" `
            -Impact 'A USB stick in a fascia or top-box port delivers tooling onto the terminal, and the AutoPlay and drive-repair dialogs Windows raises for removable media are themselves a documented kiosk-escape route.' `
            -Remediation 'Set USBSTOR Start to 4 and apply a Deny_All removable-storage policy; where a port is needed for service, allowlist specific device instance IDs.' `
            -Ref 'CWE-1299'
    }

    Write-SubBanner 'Device Installation Restrictions'
    $diRoot = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions'
    $denyUnspecified = Get-RegValue $diRoot 'DenyUnspecified'
    $allowAdminOverride = Get-RegValue $diRoot 'AllowAdminInstall'
    Write-Log ('  DenyUnspecified = {0}  AllowAdminInstall = {1}' -f $denyUnspecified, $allowAdminOverride)
    if ($denyUnspecified -ne 1) {
        Add-Finding -Severity 'HIGH' -Title 'Any new device class may be installed on the terminal' `
            -Detail 'No DenyUnspecified device-installation restriction is in force, so Windows will install drivers for arbitrary newly attached hardware.' `
            -Evidence "DenyUnspecified=$denyUnspecified" `
            -Impact 'An attacker at the fascia attaches a USB HID device that presents as a keyboard (or a mouse-class device that emits keystrokes, bypassing simple class filters) and drives the kiosk-escape shortcuts directly. A USB network adapter likewise creates an unmanaged interface that sidesteps the terminal network controls.' `
            -Remediation 'Apply device installation restrictions: deny all device classes by default and allowlist only the device instance IDs the ATM hardware requires.' `
            -Ref 'CWE-1299'
    }

    Write-SubBanner 'Driver Co-Installer / Metadata Download'
    # Windows fetching a vendor "co-driver" on device insertion produces exactly
    # the kind of popup an attacker at the fascia can escape through.
    $searchOrder = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching' 'SearchOrderConfig'
    $metadata    = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Device Metadata' 'PreventDeviceMetadataFromNetwork'
    $dontSearchWU = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DriverSearching' 'DontSearchWindowsUpdate'
    Write-Log ('  SearchOrderConfig = {0} (0 = do not search Windows Update)' -f $searchOrder)
    Write-Log ('  PreventDeviceMetadataFromNetwork = {0}' -f $metadata)
    Write-Log ('  DontSearchWindowsUpdate = {0}' -f $dontSearchWU)
    if ($searchOrder -ne 0 -and $dontSearchWU -ne 1) {
        Add-Finding -Severity 'MEDIUM' -Title 'Terminal will fetch device drivers and metadata from the network on device insertion' `
            -Detail "SearchOrderConfig = $searchOrder, DontSearchWindowsUpdate = $dontSearchWU, PreventDeviceMetadataFromNetwork = $metadata." `
            -Evidence "SearchOrderConfig=$searchOrder DontSearchWindowsUpdate=$dontSearchWU" `
            -Impact 'Attaching a recognised consumer device (for example an emulated gaming mouse) triggers a driver or companion-software download and its installation dialogs. Those dialogs - including any UAC prompt - are a known route out of a kiosk session.' `
            -Remediation 'Set SearchOrderConfig to 0, DontSearchWindowsUpdate to 1 and PreventDeviceMetadataFromNetwork to 1.' `
            -Ref 'CWE-1188'
    }

    Write-SubBanner 'Attached Device Inventory'
    $pnp = Get-Wmi 'Win32_PnPEntity'
    foreach ($d in ($pnp | Where-Object { "$($_.PNPDeviceID)" -match '^USB' })) {
        Write-Log ('  [USB] {0,-46} {1}' -f "$($d.Name)", $d.PNPDeviceID) 'VERBOSE'
    }
    $hidKeyboards = $pnp | Where-Object { "$($_.PNPClass)" -eq 'Keyboard' }
    $hidMice      = $pnp | Where-Object { "$($_.PNPClass)" -eq 'Mouse' }
    Write-Log ('  keyboards attached: {0}   pointing devices: {1}' -f @($hidKeyboards).Count, @($hidMice).Count)
    foreach ($k in $hidKeyboards) { Write-Log ('    keyboard: {0}  {1}' -f $k.Name, $k.PNPDeviceID) }
    if (@($hidKeyboards).Count -gt 0) {
        Add-Finding -Severity 'LOW' -Title 'A keyboard device is currently attached to the ATM' `
            -Detail (($hidKeyboards | ForEach-Object { "$($_.Name) [$($_.PNPDeviceID)]" }) -join ' | ') `
            -Evidence "count=$(@($hidKeyboards).Count)" `
            -Impact 'A permanently attached keyboard removes the hardest prerequisite for a kiosk escape. Confirm whether the port is operator-reachable without opening the safe.' `
            -Remediation 'Remove service keyboards after maintenance; disable or physically block operator-reachable USB ports.' `
            -Ref 'CWE-1188'
    }

    # XFS peripheral comms path - tells you whether a jackpotting cable attack
    # against the dispenser is physically plausible.
    Write-SubBanner 'ATM Peripheral Interfaces'
    foreach ($d in ($pnp | Where-Object { "$($_.Name)" -match '(?i)dispenser|card reader|smart card|pin ?pad|encrypt|journal|NCR|USB Serial|COM\d' })) {
        Write-Log ('  {0,-46} {1}' -f $d.Name, $d.PNPDeviceID)
    }
    foreach ($p in (Get-Wmi 'Win32_SerialPort')) { Write-Log ('  [serial] {0} {1}' -f $p.DeviceID, $p.Description) 'VERBOSE' }
}

# ============================================================
#  PHASE 15 : NETWORK EXPOSURE
# ============================================================

Invoke-Phase 15 'NETWORK EXPOSURE' {

    Write-SubBanner 'Interfaces'
    foreach ($n in (Get-Wmi 'Win32_NetworkAdapterConfiguration' -Filter 'IPEnabled=True')) {
        Write-Log ('  {0}' -f $n.Description)
        Write-Log ('      ip={0} mask={1} gw={2} dns={3} dhcp={4}' -f ($n.IPAddress -join ','), ($n.IPSubnet -join ','), ($n.DefaultIPGateway -join ','), ($n.DNSServerSearchOrder -join ','), $n.DHCPEnabled)
    }

    Write-SubBanner 'Firewall Profiles'
    if (Test-Cmd 'Get-NetFirewallProfile') {
        foreach ($fw in (Get-NetFirewallProfile -ErrorAction SilentlyContinue)) {
            Write-Log ('  {0,-10} enabled={1} inbound={2} outbound={3}' -f $fw.Name, $fw.Enabled, $fw.DefaultInboundAction, $fw.DefaultOutboundAction) $(if ($fw.Enabled) { 'SUCCESS' } else { 'WARNING' })
            if (-not $fw.Enabled) {
                Add-Finding -Severity 'HIGH' -Title "Windows Firewall disabled on the $($fw.Name) profile" `
                    -Detail "Profile $($fw.Name) is disabled." -Evidence "$($fw.Name)=disabled" `
                    -Impact 'Every listening service on the terminal is reachable from the ATM network segment, so one compromised terminal or a network tap in the top box can attack the rest of the estate laterally.' `
                    -Remediation 'Enable the firewall on all profiles with a default-deny inbound rule and an explicit allowlist for management traffic.' `
                    -Ref 'CWE-1327'
            }
        }
    } else {
        foreach ($line in (netsh advfirewall show allprofiles 2>&1 | Select-String 'Profile Settings|State')) { Write-Log ('  ' + "$line".Trim()) }
    }

    Write-SubBanner 'Listening Ports'
    $risky = @{ 21 = 'FTP'; 23 = 'Telnet'; 135 = 'RPC'; 139 = 'NetBIOS'; 445 = 'SMB'; 3389 = 'RDP';
                4899 = 'Radmin'; 5800 = 'VNC-HTTP'; 5900 = 'VNC'; 5985 = 'WinRM'; 5986 = 'WinRM-TLS'; 1433 = 'MSSQL' }
    if (Test-Cmd 'Get-NetTCPConnection') {
        $listeners = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort
        foreach ($l in $listeners) {
            $pname = (Get-Process -Id $l.OwningProcess -ErrorAction SilentlyContinue).ProcessName
            Write-Log ('  {0,-16}:{1,-6} pid={2,-6} {3}' -f $l.LocalAddress, $l.LocalPort, $l.OwningProcess, $pname) 'VERBOSE'
        }
        foreach ($port in $risky.Keys) {
            $hit = $listeners | Where-Object { $_.LocalPort -eq $port -and "$($_.LocalAddress)" -in @('0.0.0.0', '::', '[::]') }
            if (-not $hit) { continue }
            $pname = (Get-Process -Id $hit[0].OwningProcess -ErrorAction SilentlyContinue).ProcessName
            $sev = if ($port -in @(23, 21, 4899, 5900, 3389)) { 'HIGH' } else { 'MEDIUM' }
            Add-Finding -Severity $sev -Title "$($risky[$port]) listening on all interfaces (tcp/$port)" `
                -Detail "Process $pname (pid $($hit[0].OwningProcess)) is bound to 0.0.0.0:$port." `
                -Evidence "0.0.0.0:$port pid=$($hit[0].OwningProcess) proc=$pname" `
                -Impact 'Remote administrative and file-sharing services on an ATM are the standard lateral-movement path across an estate, and are directly reachable by anyone who taps the network cable inside the top box.' `
                -Remediation 'Bind the service to the management interface only, restrict with host firewall rules to the management subnet, or remove it.' `
                -Ref 'CWE-1327'
        }
    } else {
        foreach ($line in (netstat -ano 2>&1 | Select-String 'LISTENING')) { Write-Log ('  ' + "$line".Trim()) 'VERBOSE' }
    }

    Write-SubBanner 'RDP Configuration'
    $tsKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $deny  = Get-RegValue $tsKey 'fDenyTSConnections'
    $nla   = Get-RegValue "$tsKey\WinStations\RDP-Tcp" 'UserAuthentication'
    $secLayer = Get-RegValue "$tsKey\WinStations\RDP-Tcp" 'SecurityLayer'
    Write-Log "  fDenyTSConnections=$deny  UserAuthentication(NLA)=$nla  SecurityLayer=$secLayer"
    if ($deny -eq 0) {
        $sev = if ($nla -ne 1) { 'HIGH' } else { 'MEDIUM' }
        Add-Finding -Severity $sev -Title "RDP is enabled on the ATM$(if ($nla -ne 1) { ' without Network Level Authentication' })" `
            -Detail "fDenyTSConnections = 0, UserAuthentication = $nla, SecurityLayer = $secLayer." `
            -Evidence "fDenyTSConnections=0 NLA=$nla" `
            -Impact 'Interactive remote access to a cash-handling terminal. Without NLA the logon screen is exposed pre-authentication, which also exposes the accessibility escape routes assessed in phase 11.' `
            -Remediation 'Disable RDP on terminals, or require NLA, restrict by host firewall to a management jump host, and enforce per-host unique credentials.' `
            -Ref 'CWE-1327'
    }

    Write-SubBanner 'SMB & Name Resolution'
    if (Test-Cmd 'Get-SmbServerConfiguration') {
        $smb = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
        if ($smb) {
            Write-Log ('  SMB1 enabled={0} signingRequired={1} encryptData={2}' -f $smb.EnableSMB1Protocol, $smb.RequireSecuritySignature, $smb.EncryptData)
            if ($smb.EnableSMB1Protocol) {
                Add-Finding -Severity 'HIGH' -Title 'SMBv1 is enabled on the terminal' `
                    -Detail 'EnableSMB1Protocol is true.' -Evidence 'SMB1=enabled' `
                    -Impact 'SMBv1 carries known remote code execution vulnerabilities and no modern integrity protection, and is the path wormable malware has historically taken across ATM estates.' `
                    -Remediation 'Disable SMBv1 and require SMB signing.' -Ref 'CWE-1104'
            }
            if (-not $smb.RequireSecuritySignature) {
                Add-Finding -Severity 'MEDIUM' -Title 'SMB signing is not required' `
                    -Detail 'RequireSecuritySignature is false.' -Evidence 'SMBSigning=optional' `
                    -Impact 'Permits SMB relay from the ATM network segment to authenticate as the terminal against other hosts.' `
                    -Remediation 'Require SMB signing on clients and servers across the estate.' -Ref 'CWE-300'
            }
        }
    }
    $llmnr = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
    $nbt = Get-Wmi 'Win32_NetworkAdapterConfiguration' -Filter 'IPEnabled=True' | ForEach-Object { $_.TcpipNetbiosOptions }
    Write-Log "  LLMNR EnableMulticast=$llmnr   NetBIOS options=$($nbt -join ',')"
    if ($llmnr -ne 0) {
        $llmnrState = if ($null -eq $llmnr) { 'not set, so LLMNR is enabled by default' } else { "EnableMulticast = $llmnr (0 disables it)" }
        Add-Finding -Severity 'MEDIUM' -Title 'LLMNR is not disabled' `
            -Detail $llmnrState -Evidence "EnableMulticast=$(if ($null -eq $llmnr) { 'absent' } else { $llmnr })" `
            -Impact 'An attacker on the ATM segment poisons name resolution and captures or relays the terminal machine and service account authentication.' `
            -Remediation 'Disable LLMNR and NetBIOS over TCP/IP by policy.' -Ref 'CWE-300'
    }

    Write-SubBanner 'Named Pipes'
    # XFS service providers and ATM middleware frequently expose named pipes. A
    # weak pipe ACL is an alternative route to the device layer that does not
    # require loading msxfs.dll at all.
    try {
        $pipes = [IO.Directory]::GetFiles('\\.\pipe\') | ForEach-Object { Split-Path $_ -Leaf }
        Write-Log ('  {0} named pipes present.' -f @($pipes).Count)
        foreach ($p in ($pipes | Where-Object { $_ -match '(?i)xfs|ncr|aptra|cdm|idc|pin|dispenser|atm|journal|sst' })) {
            Write-Log ('  [interesting] \\.\pipe\{0}' -f $p) 'WARNING'
            Add-Finding -Severity 'LOW' -Title "ATM-related named pipe exposed: \\.\pipe\$p" `
                -Detail 'An ATM or XFS component exposes a named pipe in the local namespace.' `
                -Evidence "\\.\pipe\$p" `
                -Impact 'If the pipe ACL permits a low-privilege principal, it offers a route to the device layer that bypasses msxfs.dll entirely and therefore any whitelisting focused on that DLL. Enumerate the pipe DACL and protocol to confirm.' `
                -Remediation 'Restrict pipe DACLs to the ATM service account, and authenticate the client at the protocol level.' `
                -Ref 'CWE-732'
        }
    } catch { Write-Log '  Named pipe enumeration failed.' 'VERBOSE' }

    Write-SubBanner 'Proxy & Time Source'
    $proxy = Get-RegValue 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings' 'ProxyServer'
    Write-Log ('  ProxyServer = {0}' -f $(if ($proxy) { $proxy } else { 'none' }))
    foreach ($line in (w32tm /query /source 2>&1)) { Write-Log ('  time source: ' + "$line".Trim()) }

    if (-not $Fast) {
        Write-SubBanner 'Outbound Internet Reachability (segmentation test)'
        # An ATM that can reach the open internet can also reach an attacker's
        # command-and-control, and can download a payload after a kiosk escape.
        $reached = @()
        foreach ($t in @(@('1.1.1.1', 443), @('8.8.8.8', 53))) {
            try {
                $c = New-Object Net.Sockets.TcpClient
                $iar = $c.BeginConnect($t[0], $t[1], $null, $null)
                if ($iar.AsyncWaitHandle.WaitOne(3000, $false) -and $c.Connected) { $reached += "$($t[0]):$($t[1])" }
                $c.Close()
            } catch { }
        }
        if ($reached) {
            Write-Log ('  outbound reachable: {0}' -f ($reached -join ', ')) 'WARNING'
            Add-Finding -Severity 'MEDIUM' -Title 'Terminal has direct outbound internet connectivity' `
                -Detail "Direct TCP connections succeeded to: $($reached -join ', ')." `
                -Evidence ($reached -join ',') `
                -Impact 'The ATM segment is not egress-restricted, so an attacker who lands code on the terminal can retrieve tooling and establish an outbound command-and-control channel that bypasses inbound firewall controls.' `
                -Remediation 'Restrict the ATM VLAN to the specific switch, host and processor endpoints required; deny all other egress at the firewall and proxy.' `
                -Ref 'CWE-1327'
        } else {
            Write-Log '  No direct outbound connectivity to the tested endpoints - egress appears restricted.' 'SUCCESS'
        }
    }
}

# ============================================================
#  REPORT THEME
# ============================================================

# >>> REPORT THEME -----------------------------------------------------------
# Visual identity of the HTML report. Everything brand-specific lives inside
# this block, so a branded build only has to replace it.
$script:ReportTheme = @{
    Name        = 'Default (slate)'
    Brand       = ''        # organisation name for the header and footer
    LogoDataUri = ''        # data:image/png;base64,... ('' = no logo)
    LogoAlt     = ''
    DecoSvg     = ''        # optional decorative SVG for the header
    FontFaces   = ''        # optional @font-face rules for embedded fonts
    FontBody    = '"Segoe UI Variable Text", "Segoe UI", system-ui, -apple-system, BlinkMacSystemFont, Roboto, "Helvetica Neue", Arial, sans-serif'
    FontHead    = '"Segoe UI Variable Display", "Segoe UI", system-ui, -apple-system, BlinkMacSystemFont, Roboto, "Helvetica Neue", Arial, sans-serif'
    FontMono    = '"Cascadia Mono", "Cascadia Code", Consolas, "SF Mono", Menlo, "DejaVu Sans Mono", monospace'
    HeadWeight  = '700'
    Page        = '#0f141b'
    Surface     = '#151c26'
    Surface2    = '#1b2431'
    Border      = '#283445'
    Text        = '#d5dde8'
    Muted       = '#8794a7'
    Heading     = '#f3f6fa'
    Accent      = '#3b82f6'
    Accent2     = '#93c5fd'
    Link        = '#7cb1ff'
    Track       = '#222c3a'
    HeroBase    = '#0b1220'
    HeroBg      = 'radial-gradient(ellipse at 88% -30%,rgba(59,130,246,.38) 0%,rgba(59,130,246,0) 58%),linear-gradient(160deg,#111c30 0%,#0b1220 72%)'
    HeroText    = '#ffffff'
    HeroMuted   = '#9fb0c7'
    HeroRule    = '#3b82f6'
    BadgeSolid  = $false    # status badges: tinted ($false) or filled ($true)
    Status      = @{ PASS = '#22c55e'; FAIL = '#f05252'; WARN = '#f59e0b'; MANUAL = '#38bdf8'; NA = '#7b8794'; ERROR = '#a78bfa' }
    Ink         = @{}       # status badge text colour when BadgeSolid (default white)
    # Severity badges are always filled: Critical dark red, High red,
    # Medium dark yellow, Low light yellow, Info blue (same as the console).
    Sev         = @{ CRITICAL = '#8b0000'; HIGH = '#e02424'; MEDIUM = '#c19c00'; LOW = '#f9f1a5'; INFO = '#2563eb' }
    SevInk      = @{ CRITICAL = '#ffffff'; HIGH = '#ffffff'; MEDIUM = '#1a1600'; LOW = '#3d3500'; INFO = '#ffffff' }
    SevEdge     = @{ LOW = '#d9c45a' }
}
# <<< REPORT THEME -----------------------------------------------------------


# ============================================================
#  BENCHMARK SCORING & HTML REPORT
# ============================================================

function ConvertTo-HtmlSafe {
    param($Text)
    if ($null -eq $Text) { return '' }
    return ("$Text").Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('"', '&quot;').Replace("'", '&#39;')
}

function Format-Inv {
    # Culture-invariant number formatting: on a terminal with a comma decimal
    # separator, "72,5%" would silently break every CSS width in the report.
    param($Value, [string]$Format = '0.0')
    if ($null -eq $Value) { return '-' }
    return ([double]$Value).ToString($Format, [Globalization.CultureInfo]::InvariantCulture)
}

function ConvertTo-Rgba {
    param([string]$Hex, [double]$Alpha)
    $h = $Hex.TrimStart('#')
    return ('rgba({0},{1},{2},{3})' -f [Convert]::ToInt32($h.Substring(0, 2), 16), [Convert]::ToInt32($h.Substring(2, 2), 16),
        [Convert]::ToInt32($h.Substring(4, 2), 16), $Alpha.ToString([Globalization.CultureInfo]::InvariantCulture))
}

function New-Record {
    # Ordered PSObject that also works on PowerShell 2.0 (no [ordered], and
    # [pscustomobject] casts are not real objects there).
    param([string[]]$Names, [object[]]$Values)
    $o = New-Object PSObject
    for ($i = 0; $i -lt $Names.Count; $i++) { Add-Member -InputObject $o -MemberType NoteProperty -Name $Names[$i] -Value $Values[$i] }
    return $o
}

function Get-ControlScore {
    # Score    = (PASS + 0.5 x WARN) / (PASS + FAIL + WARN). MANUAL, NA and
    #            ERROR are reported but never scored.
    # Weighted = the same, each control weighted by severity, so one failed
    #            Critical moves the number more than ten failed Lows.
    param([object[]]$Set)
    $w = @{ CRITICAL = 10; HIGH = 5; MEDIUM = 3; LOW = 1 }
    $p = 0; $f = 0; $wa = 0; $m = 0; $na = 0; $e = 0
    $num = 0.0; $den = 0.0; $wnum = 0.0; $wden = 0.0
    foreach ($c in @($Set)) {
        if ($null -eq $c) { continue }
        $cw = $w[$c.Severity]
        if (-not $cw) { $cw = 1 }
        switch ($c.Status) {
            'PASS'   { $p++;  $num += 1;   $den += 1; $wnum += $cw;       $wden += $cw }
            'FAIL'   { $f++;               $den += 1;                     $wden += $cw }
            'WARN'   { $wa++; $num += 0.5; $den += 1; $wnum += 0.5 * $cw; $wden += $cw }
            'MANUAL' { $m++ }
            'NA'     { $na++ }
            'ERROR'  { $e++ }
        }
    }
    $score = $null; $wscore = $null
    if ($den -gt 0)  { $score  = 100.0 * $num / $den }
    if ($wden -gt 0) { $wscore = 100.0 * $wnum / $wden }
    return New-Record @('Total', 'Pass', 'Fail', 'Warn', 'Manual', 'NA', 'Error', 'Score', 'Weighted') `
                      @((@($Set).Count), $p, $f, $wa, $m, $na, $e, $score, $wscore)
}

function Get-ScoreColor {
    param($Score)
    $t = $script:ReportTheme
    if ($null -eq $Score) { return $t.Muted }
    if ($Score -ge 85) { return $t.Status['PASS'] }
    if ($Score -ge 60) { return $t.Status['WARN'] }
    return $t.Status['FAIL']
}

function Get-RiskLevel {
    # Driven by what failed, not only by the percentage: one failed Critical
    # control (no whitelisting, no disk encryption) outweighs a 90% score.
    param($Score)
    $n = @{}
    foreach ($s in @('CRITICAL', 'HIGH', 'MEDIUM')) {
        $n[$s] = @($script:Controls | Where-Object { $_.Status -eq 'FAIL' -and $_.Severity -eq $s }).Count +
                 @($script:Findings | Where-Object { $_.Severity -eq $s }).Count
    }
    if ($n['CRITICAL'] -gt 0) { return 'CRITICAL' }
    if ($n['HIGH'] -gt 0 -or ($null -ne $Score -and $Score -lt 50)) { return 'HIGH' }
    if ($n['MEDIUM'] -gt 0 -or ($null -ne $Score -and $Score -lt 80)) { return 'MEDIUM' }
    return 'LOW'
}

function Get-StatusLabel {
    param([string]$Status)
    switch ($Status) { 'PASS' { return '&#10004; PASS' } 'FAIL' { return '&#10008; FAIL' } 'WARN' { return '! WARN' } 'NA' { return 'N/A' } default { return $Status } }
}

function Export-AssessmentHtml {
    param([string]$Path)
    $t = $script:ReportTheme
    $os = Get-OsInfo
    $all = @($script:Controls)
    $overall = Get-ControlScore $all
    $risk = Get-RiskLevel $overall.Score
    $sevRank = @{ CRITICAL = 0; HIGH = 1; MEDIUM = 2; LOW = 3; INFO = 4 }
    $kind = if ($WindowsOnly) { 'Windows Security Assessment' } else { 'ATM Security Assessment' }
    $heading = if ($WindowsOnly) { 'Windows Baseline Compliance Report' } else { 'Baseline Compliance &amp; Security Report' }
    $basis = if ($WindowsOnly) { 'Windows security baseline' } else { 'Windows security baseline + ATM profile' }

    $css = @'
%FONTFACES%*{box-sizing:border-box;margin:0;padding:0}
body{font-family:%FONTBODY%;background:%PAGE%;color:%TEXT%;font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale;text-rendering:optimizeLegibility}
a{color:%LINK%;text-decoration:none}
.hero{position:relative;overflow:hidden;background-color:%HEROBASE%;background-image:%HEROBG%;color:%HEROTEXT%;padding:32px 44px 30px;border-bottom:%HERORULE%}
.hero .deco{position:absolute;right:-40px;top:-36px;height:150%;width:auto;pointer-events:none}
.hero .logo{height:40px;display:block;margin-bottom:22px;position:relative}
.hero .eyebrow{font-size:11.5px;letter-spacing:.2em;text-transform:uppercase;color:%ACCENT%;font-weight:700;position:relative}
.hero h1{font-family:%FONTHEAD%;font-weight:%HEADWEIGHT%;font-size:31px;line-height:1.15;letter-spacing:-.015em;color:%HEROTEXT%;margin:6px 0 4px;max-width:900px;position:relative}
.hero .sub{color:%HEROMUTED%;font-size:15px;position:relative}
.meta{display:flex;flex-wrap:wrap;gap:6px 26px;margin-top:18px;font-size:12.5px;color:%HEROMUTED%;position:relative;max-width:1100px}
.meta b{color:%HEROTEXT%;font-weight:600}
.nav{position:sticky;top:0;z-index:5;background:%SURFACE%;border-bottom:1px solid %BORDER%;padding:9px 44px;display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.nav span{color:%MUTED%;font-size:12px;margin-right:4px}
.nav a{font-size:12px;padding:3px 11px;border:1px solid %BORDER%;border-radius:20px;color:%TEXT%;white-space:nowrap}
.nav a:hover{background:%ACCENT%;border-color:%ACCENT%;color:#fff}
.wrap{padding:8px 44px 40px}
h2{font-family:%FONTHEAD%;font-weight:%HEADWEIGHT%;font-size:19px;letter-spacing:-.01em;color:%HEADING%;margin:30px 0 12px}
h2 small{font-family:%FONTBODY%;font-weight:400;font-size:12.5px;color:%MUTED%;margin-left:8px}
.cards{display:flex;flex-wrap:wrap;gap:14px}
.card{flex:1;min-width:165px;background:%SURFACE%;border:1px solid %BORDER%;border-radius:12px;padding:16px 18px}
.card .lbl{font-size:11px;text-transform:uppercase;letter-spacing:1.2px;color:%MUTED%;margin-bottom:6px}
.card .val{font-family:%FONTHEAD%;font-size:32px;font-weight:%HEADWEIGHT%;line-height:1.1;letter-spacing:-.02em;font-variant-numeric:tabular-nums}
.card .sub{font-size:11.5px;color:%MUTED%;margin-top:6px}
.bar{background:%TRACK%;border-radius:8px;height:7px;overflow:hidden;margin-top:9px}
.bar i,.mini i{display:block;height:100%;border-radius:8px;background:linear-gradient(90deg,%ACCENT2%,%ACCENT%)}
.risk{display:inline-block;margin-top:6px;padding:6px 14px;border-radius:20px;font-weight:700;font-size:13.5px;letter-spacing:.06em}
.grid2{display:flex;flex-wrap:wrap;gap:16px;align-items:flex-start}
.grid2>div{flex:2 1 380px;min-width:0}
.grid2>div:first-child{flex:3 1 560px}
.panel{background:%SURFACE%;border:1px solid %BORDER%;border-radius:12px;overflow:auto}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
table.fixed{table-layout:fixed}
th{background:%SURFACE2%;color:%MUTED%;font-size:11px;text-transform:uppercase;letter-spacing:1px;text-align:left;padding:10px 12px;border-bottom:2px solid %ACCENT%;white-space:nowrap}
td{padding:9px 12px;border-bottom:1px solid %BORDER%;vertical-align:top;font-size:13px;word-wrap:break-word;overflow-wrap:anywhere}
td.nw{white-space:nowrap;overflow-wrap:normal}
tbody tr:last-child td{border-bottom:0}
tr.sec td{background:%SURFACE2%;color:%HEADING%;font-weight:700;font-size:13.5px}
tr.sec td .cnt{font-weight:400;color:%MUTED%;font-size:12px;margin-left:10px}
td.id{color:%MUTED%;font-weight:600;white-space:nowrap;font-size:12px}
td.mono,.mono{font-family:%FONTMONO%;font-size:12px;word-break:break-word}
td.num{text-align:right;white-space:nowrap}
td.small{font-size:12px;color:%MUTED%}
.badge{display:inline-block;padding:2px 9px;border-radius:20px;font-size:10.5px;font-weight:700;white-space:nowrap;letter-spacing:.05em}
.lvl{display:inline-block;padding:1px 7px;border-radius:6px;font-size:10.5px;font-weight:700;border:1px solid %BORDER%;color:%MUTED%}
.mini{display:inline-block;vertical-align:middle;width:110px;height:7px;background:%TRACK%;border-radius:6px;overflow:hidden;margin-right:8px}
details summary{cursor:pointer;color:%LINK%;font-size:11.5px;margin-top:4px}
details p{font-size:12px;color:%MUTED%;margin-top:4px}
.toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:12px}
.toolbar select,.toolbar input{background:%SURFACE%;color:%TEXT%;border:1px solid %BORDER%;border-radius:8px;padding:6px 10px;font-size:13px;font-family:inherit}
.toolbar input{min-width:260px}
.toolbar .count{color:%MUTED%;font-size:12px}
.note{font-size:12px;color:%MUTED%;margin-top:8px}
.empty{padding:16px;color:%MUTED%;font-size:13px}
.footer{text-align:center;padding:20px 44px;color:%MUTED%;font-size:12px;border-top:1px solid %BORDER%}
.footer b{color:%ACCENT%}
h2,tr.sec,details.inv{scroll-margin-top:120px}
.invgrp h3{font-family:%FONTHEAD%;font-weight:%HEADWEIGHT%;font-size:12px;letter-spacing:.14em;text-transform:uppercase;color:%MUTED%;margin:24px 0 8px}
details.inv{background:%SURFACE%;border:1px solid %BORDER%;border-radius:12px;margin-bottom:8px;overflow:hidden}
details.inv>summary{list-style:none;display:flex;align-items:center;gap:10px;padding:11px 16px;margin:0;color:%HEADING%;font-size:13.5px;font-weight:600}
details.inv>summary::-webkit-details-marker{display:none}
details.inv>summary:before{content:"";flex:none;width:6px;height:6px;border-right:2px solid %MUTED%;border-bottom:2px solid %MUTED%;transform:rotate(-45deg);margin:0 4px 0 2px;transition:transform .15s}
details.inv[open]>summary:before{transform:rotate(45deg)}
details.inv[open]>summary{border-bottom:1px solid %BORDER%}
details.inv>summary .rc{margin-left:auto;font-weight:400;font-size:12px;color:%MUTED%;font-variant-numeric:tabular-nums}
details.inv .scroll{max-height:600px;overflow:auto}
details.inv th{position:sticky;top:0;z-index:1}
details.inv td{white-space:nowrap;overflow-wrap:normal;font-size:12.5px;padding:7px 12px}
details.inv td.m{font-family:%FONTMONO%;font-size:11.5px}
details.inv td .w{white-space:normal;overflow-wrap:anywhere;min-width:240px;max-width:560px}
details.inv p.inote{font-size:12px;color:%MUTED%;margin:0;padding:8px 16px}
details.inv p.ierr{color:%FAIL%}
.toolbar button{background:%SURFACE%;color:%TEXT%;border:1px solid %BORDER%;border-radius:8px;padding:6px 12px;font-size:12.5px;font-family:inherit;cursor:pointer}
.toolbar button:hover{border-color:%ACCENT%;color:%HEADING%}
@media print{.nav,.toolbar{display:none}.hero,.badge,.bar i,.mini i{-webkit-print-color-adjust:exact;print-color-adjust:exact}tr{page-break-inside:avoid}body{font-size:11px}}
'@
    $tokens = @{
        '%PAGE%' = $t.Page; '%SURFACE%' = $t.Surface; '%SURFACE2%' = $t.Surface2; '%BORDER%' = $t.Border
        '%TEXT%' = $t.Text; '%MUTED%' = $t.Muted; '%HEADING%' = $t.Heading; '%ACCENT%' = $t.Accent
        '%ACCENT2%' = $t.Accent2; '%LINK%' = $t.Link; '%TRACK%' = $t.Track; '%HEROBASE%' = $t.HeroBase
        '%HEROBG%' = $t.HeroBg; '%HEROTEXT%' = $t.HeroText; '%HEROMUTED%' = $t.HeroMuted
        '%HERORULE%' = $(if ($t.HeroRule) { "3px solid $($t.HeroRule)" } else { '0' })
        '%FONTBODY%' = $t.FontBody; '%FONTHEAD%' = $t.FontHead; '%FONTMONO%' = $t.FontMono
        '%HEADWEIGHT%' = $t.HeadWeight; '%FONTFACES%' = $t.FontFaces; '%FAIL%' = $t.Status['FAIL']
    }
    foreach ($k in $tokens.Keys) { $css = $css.Replace($k, "$($tokens[$k])") }

    # Badge classes: s-<STATUS> (tinted or filled, per theme) and v-<SEVERITY>
    # (always filled, so the severity scale reads the same in every theme).
    $badge = New-Object System.Text.StringBuilder
    foreach ($k in @($t.Status.Keys)) {
        $c = $t.Status[$k]
        if ($t.BadgeSolid) {
            $ink = '#FFFFFF'
            if ($t.Ink -and $t.Ink.ContainsKey($k)) { $ink = $t.Ink[$k] }
            $null = $badge.Append(('.s-{0}{{background:{1};color:{2};border:1px solid {1}}}' -f $k, $c, $ink))
        } else {
            $null = $badge.Append(('.s-{0}{{background:{1};color:{2};border:1px solid {3}}}' -f $k, (ConvertTo-Rgba $c 0.15), $c, (ConvertTo-Rgba $c 0.45)))
        }
    }
    foreach ($k in @($t.Sev.Keys)) {
        $c = $t.Sev[$k]
        $ink = '#FFFFFF'
        if ($t.SevInk -and $t.SevInk.ContainsKey($k)) { $ink = $t.SevInk[$k] }
        $edge = $c
        if ($t.SevEdge -and $t.SevEdge.ContainsKey($k)) { $edge = $t.SevEdge[$k] }
        $null = $badge.Append(('.v-{0}{{background:{1};color:{2};border:1px solid {3}}}' -f $k, $c, $ink, $edge))
    }

    $sb = New-Object System.Text.StringBuilder
    $H = { param([string]$s) $null = $sb.Append($s) }

    & $H '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/>'
    & $H ('<title>{0}</title>' -f (ConvertTo-HtmlSafe ('{0} - {1} - {2}' -f $script:ToolName, $env:COMPUTERNAME, $kind)))
    & $H ('<style>' + $css + $badge.ToString() + '</style></head><body>')

    # ---- Header ------------------------------------------------------------
    & $H '<header class="hero">'
    if ($t.DecoSvg) { & $H $t.DecoSvg }
    if ($t.LogoDataUri) { & $H ('<img class="logo" src="{0}" alt="{1}"/>' -f $t.LogoDataUri, (ConvertTo-HtmlSafe $t.LogoAlt)) }
    & $H ('<div class="eyebrow">{0}</div>' -f (ConvertTo-HtmlSafe $(if ($t.Brand) { "$($t.Brand)  /  $kind" } else { $kind })))
    & $H ('<h1>' + $heading + '</h1>')
    & $H ('<div class="sub">{0} &middot; {1}</div>' -f (ConvertTo-HtmlSafe $env:COMPUTERNAME), (ConvertTo-HtmlSafe "$($os.Caption)"))
    $meta = @(
        @('Mode', $(if ($WindowsOnly) { 'Windows only (ATM checks off)' } else { 'ATM assessment' })),
        @('OS build', "$($os.Version)"),
        @('Assessed as', ('{0}\{1}{2}' -f $env:USERDOMAIN, $env:USERNAME, $(if ($script:IsAdmin) { ' (administrator)' } else { ' (non-admin)' }))),
        @('Engine', ('{0} PowerShell {1}' -f $(if ([IntPtr]::Size -eq 8) { '64-bit' } else { '32-bit' }), $PSVersionTable.PSVersion)),
        @('Phases', ($Phases -join ',')),
        @('Redaction', $(if ($NoRedact) { 'OFF' } else { 'ON' })),
        @('Run', $Timestamp),
        @('Tool', "$script:ToolName v$script:ToolVersion")
    )
    & $H '<div class="meta">'
    foreach ($m in $meta) { & $H ('<div><b>{0}:</b> {1}</div>' -f (ConvertTo-HtmlSafe $m[0]), (ConvertTo-HtmlSafe $m[1])) }
    & $H '</div></header>'

    # ---- Navigation --------------------------------------------------------
    $groups = @($all | Group-Object SectionNo | Sort-Object { [int]$_.Name })
    & $H ('<nav class="nav"><span>Jump to:</span><a href="#summary">Summary</a><a href="#scorecard">Scorecard</a><a href="#priority">Priority fixes</a><a href="#findings">Findings</a><a href="#controls">Controls</a>' + $(if ($script:Inventory.Count) { '<a href="#enumeration">Host enumeration</a>' } else { '' }))
    foreach ($g in $groups) { & $H ('<a href="#sec{0}">{1}</a>' -f $g.Name, (ConvertTo-HtmlSafe $g.Group[0].Section)) }
    & $H '</nav><main class="wrap">'

    # ---- Summary cards -----------------------------------------------------
    $fc = @{}
    foreach ($s in @('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')) { $fc[$s] = @($script:Findings | Where-Object { $_.Severity -eq $s }).Count }
    $failCrit = @($all | Where-Object { $_.Status -eq 'FAIL' -and $_.Severity -eq 'CRITICAL' }).Count
    $failHigh = @($all | Where-Object { $_.Status -eq 'FAIL' -and $_.Severity -eq 'HIGH' }).Count
    $scoreCol = Get-ScoreColor $overall.Score
    $wCol = Get-ScoreColor $overall.Weighted
    & $H '<h2 id="summary">Executive summary</h2><div class="cards">'
    & $H ('<div class="card"><div class="lbl">Compliance score</div><div class="val" style="color:{0}">{1}%</div><div class="bar"><i style="width:{1}%"></i></div><div class="sub">{2} pass of {3} scored controls (WARN counts half)</div></div>' -f $scoreCol, (Format-Inv $overall.Score), $overall.Pass, ($overall.Pass + $overall.Fail + $overall.Warn))
    & $H ('<div class="card"><div class="lbl">Weighted score</div><div class="val" style="color:{0}">{1}%</div><div class="bar"><i style="width:{1}%"></i></div><div class="sub">Critical x10 &middot; High x5 &middot; Medium x3 &middot; Low x1</div></div>' -f $wCol, (Format-Inv $overall.Weighted))
    & $H ('<div class="card"><div class="lbl">Controls assessed</div><div class="val">{0}</div><div class="sub"><span class="badge s-PASS">{1} PASS</span> <span class="badge s-FAIL">{2} FAIL</span> <span class="badge s-WARN">{3} WARN</span><br/>{4} manual &middot; {5} n/a &middot; {6} error</div></div>' -f $overall.Total, $overall.Pass, $overall.Fail, $overall.Warn, $overall.Manual, $overall.NA, $overall.Error)
    & $H ('<div class="card"><div class="lbl">Failed controls</div><div class="val" style="color:{0}">{1}</div><div class="sub">{2} critical &middot; {3} high severity</div></div>' -f $t.Status['FAIL'], $overall.Fail, $failCrit, $failHigh)
    & $H ('<div class="card"><div class="lbl">Assessment findings</div><div class="val">{0}</div><div class="sub">{1} critical &middot; {2} high &middot; {3} medium &middot; {4} low</div></div>' -f $script:Findings.Count, $fc['CRITICAL'], $fc['HIGH'], $fc['MEDIUM'], $fc['LOW'])
    & $H ('<div class="card"><div class="lbl">Risk level</div><span class="risk v-{0}">{0} RISK</span><div class="sub">from failed controls and findings</div></div>' -f $risk)
    & $H '</div>'
    if ($all.Count -eq 0) { & $H '<p class="note">Phase 16 (baseline benchmark) was not run, so no controls are scored. Re-run with -Phases including 16.</p>' }

    # ---- Scorecards --------------------------------------------------------
    $mini = {
        param($sc)
        if ($null -eq $sc.Score) { return '<span class="small">not scored</span>' }
        return ('<span class="mini"><i style="width:{0}%"></i></span><b style="color:{1}">{0}%</b>' -f (Format-Inv $sc.Score), (Get-ScoreColor $sc.Score))
    }
    & $H '<h2 id="scorecard">Scorecard</h2><div class="grid2"><div><div class="panel"><table><thead><tr><th>Section</th><th>Pass</th><th>Fail</th><th>Warn</th><th>Manual</th><th>N/A</th><th>Error</th><th>Score</th></tr></thead><tbody>'
    foreach ($g in $groups) {
        $s = Get-ControlScore $g.Group
        & $H ('<tr><td class="nw"><a href="#sec{0}">{1}</a></td><td class="num">{2}</td><td class="num">{3}</td><td class="num">{4}</td><td class="num">{5}</td><td class="num">{6}</td><td class="num">{7}</td><td style="white-space:nowrap">{8}</td></tr>' -f
            $g.Name, (ConvertTo-HtmlSafe $g.Group[0].Section), $s.Pass, $s.Fail, $s.Warn, $s.Manual, $s.NA, $s.Error, (& $mini $s))
    }
    & $H ('<tr><td><b>Overall</b></td><td class="num"><b>{0}</b></td><td class="num"><b>{1}</b></td><td class="num"><b>{2}</b></td><td class="num"><b>{3}</b></td><td class="num"><b>{4}</b></td><td class="num"><b>{5}</b></td><td style="white-space:nowrap">{6}</td></tr>' -f
        $overall.Pass, $overall.Fail, $overall.Warn, $overall.Manual, $overall.NA, $overall.Error, (& $mini $overall))
    & $H '</tbody></table></div></div><div><div class="panel"><table><thead><tr><th>Profile</th><th>Controls</th><th>Pass</th><th>Fail</th><th>Score</th><th>Weighted</th></tr></thead><tbody>'
    $profiles = @(
        @('L1', 'Baseline'),
        @('L2', 'Defence in depth'),
        @('ATM', 'ATM profile')
    )
    foreach ($p in $profiles) {
        if ($WindowsOnly -and $p[0] -eq 'ATM') { continue }
        $s = Get-ControlScore @($all | Where-Object { $_.Level -eq $p[0] })
        & $H ('<tr><td class="nw"><span class="lvl">{0}</span> <span class="small">{1}</span></td><td class="num">{2}</td><td class="num">{3}</td><td class="num">{4}</td><td class="num">{5}</td><td class="num"><b style="color:{6}">{7}%</b></td></tr>' -f
            $p[0], (ConvertTo-HtmlSafe $p[1]), $s.Total, $s.Pass, $s.Fail,
            $(if ($null -eq $s.Score) { '<span class="small">-</span>' } else { '<b style="color:' + (Get-ScoreColor $s.Score) + '">' + (Format-Inv $s.Score) + '%</b>' }),
            (Get-ScoreColor $s.Weighted), (Format-Inv $s.Weighted))
    }
    $modeNote = if ($WindowsOnly) { ' Windows-only mode: ATM phases and ATM-profile controls are switched off.' } else { ' ATM-profile items come from PCI ATM Security Guidelines and vendor hardening practice.' }
    & $H ('</tbody></table></div><p class="note">Control IDs are this tool''s own numbering; each control names the Windows policy area it checks in its reference. Expected values follow widely used Windows hardening baselines. This is a self-assessment, not a certification.' + $modeNote + '</p></div></div>')

    # ---- Priority remediation ---------------------------------------------
    $prio = @($all | Where-Object { ($_.Status -eq 'FAIL' -or $_.Status -eq 'WARN') -and ($_.Severity -eq 'CRITICAL' -or $_.Severity -eq 'HIGH') } |
        Sort-Object @{ Expression = { $sevRank[$_.Severity] } }, @{ Expression = { $_.SectionNo } }, @{ Expression = { [double](($_.Id -split '\.')[1]) } })
    & $H ('<h2 id="priority">Priority remediation<small>failed Critical and High controls ({0})</small></h2><div class="panel">' -f $prio.Count)
    if ($prio.Count) {
        & $H '<table class="fixed"><thead><tr><th style="width:64px">ID</th><th style="width:25%">Control</th><th style="width:108px">Severity</th><th style="width:28%">Actual</th><th>Remediation</th></tr></thead><tbody>'
        foreach ($c in $prio) {
            $act = "$($c.Actual)"
            & $H ('<tr><td class="id">{0}</td><td>{1}</td><td><span class="badge v-{2}">{2}</span></td><td class="mono">{3}</td><td class="small">{4}</td></tr>' -f
                (ConvertTo-HtmlSafe $c.Id), (ConvertTo-HtmlSafe $c.Title), $c.Severity, (ConvertTo-HtmlSafe $act), (ConvertTo-HtmlSafe $c.Remediation))
        }
        & $H '</tbody></table>'
    } else {
        & $H '<p class="empty">No Critical or High severity control failed.</p>'
    }
    & $H '</div>'

    # ---- Findings ----------------------------------------------------------
    & $H ('<h2 id="findings">Assessment findings<small>attack-path results from the assessment phases ({0})</small></h2><div class="panel">' -f $script:Findings.Count)
    if ($script:Findings.Count) {
        & $H '<table class="fixed"><thead><tr><th style="width:108px">Severity</th><th style="width:64px">Phase</th><th style="width:24%">Finding</th><th style="width:22%">Evidence</th><th>Impact</th><th>Remediation</th></tr></thead><tbody>'
        foreach ($f in ($script:Findings | Sort-Object @{ Expression = { $sevRank[$_.Severity] } }, Phase)) {
            $ref = if ($f.Ref) { '<div class="small">' + (ConvertTo-HtmlSafe $f.Ref) + '</div>' } else { '' }
            $det = if ($f.Detail) { '<div class="small">' + (ConvertTo-HtmlSafe $f.Detail) + '</div>' } else { '' }
            & $H ('<tr><td><span class="badge v-{0}">{0}</span></td><td class="num">{1}</td><td><b>{2}</b>{3}{4}</td><td class="mono">{5}</td><td class="small">{6}</td><td class="small">{7}</td></tr>' -f
                $f.Severity, $f.Phase, (ConvertTo-HtmlSafe $f.Title), $det, $ref, (ConvertTo-HtmlSafe $f.Evidence), (ConvertTo-HtmlSafe $f.Impact), (ConvertTo-HtmlSafe $f.Remediation))
        }
        & $H '</tbody></table>'
    } else {
        $ran = @($Phases | Where-Object { $_ -ne 16 -and $_ -ne 17 })
        if ($ran.Count -eq 0) { & $H '<p class="empty">Only the baseline benchmark (phase 16) and host enumeration (phase 17) ran, so there are no attack-path findings. Add phases with -Phases to include them.</p>' }
        else { & $H ('<p class="empty">No findings recorded in phases {0}.</p>' -f (ConvertTo-HtmlSafe ($ran -join ','))) }
    }
    & $H '</div>'

    # ---- Controls ----------------------------------------------------------
    & $H ('<h2 id="controls">Baseline controls<small>{0} controls across {1} sections</small></h2>' -f $all.Count, $groups.Count)
    & $H '<div class="toolbar"><select id="fs" onchange="flt()"><option value="">All statuses</option><option>FAIL</option><option>WARN</option><option>PASS</option><option>MANUAL</option><option value="NA">N/A</option><option>ERROR</option></select>'
    & $H '<select id="fl" onchange="flt()"><option value="">All profiles</option><option>L1</option><option>L2</option><option>ATM</option></select>'
    & $H '<select id="fv" onchange="flt()"><option value="">All severities</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option></select>'
    & $H '<input id="fq" type="search" placeholder="Search controls, values, remediation..." oninput="flt()" onkeyup="flt()"/><span class="count" id="fc"></span></div>'
    & $H '<div class="panel"><table class="fixed"><thead><tr><th style="width:64px">ID</th><th>Control</th><th style="width:76px">Profile</th><th style="width:108px">Severity</th><th style="width:15%">Expected</th><th style="width:21%">Actual</th><th style="width:96px">Status</th></tr></thead><tbody>'
    foreach ($g in $groups) {
        $s = Get-ControlScore $g.Group
        & $H ('<tr class="sec" id="sec{0}" data-sec="{0}"><td colspan="7">{1}<span class="cnt">{2} pass &middot; {3} fail &middot; {4} warn &middot; {5} other &middot; score {6}%</span></td></tr>' -f
            $g.Name, (ConvertTo-HtmlSafe $g.Group[0].Section), $s.Pass, $s.Fail, $s.Warn, ($s.Manual + $s.NA + $s.Error), (Format-Inv $s.Score))
        foreach ($c in ($g.Group | Sort-Object @{ Expression = { [double](($_.Id -split '\.')[1]) } })) {
            $open = if ($c.Status -eq 'FAIL' -or $c.Status -eq 'WARN') { ' open' } else { '' }
            $more = '<details' + $open + '><summary>Remediation &amp; reference</summary><p>' + (ConvertTo-HtmlSafe $c.Remediation) + '</p>'
            if ($c.Rationale) { $more += '<p><b>Why it matters:</b> ' + (ConvertTo-HtmlSafe $c.Rationale) + '</p>' }
            $more += '<p><b>Reference:</b> ' + (ConvertTo-HtmlSafe $c.Ref) + '</p></details>'
            & $H ('<tr class="ctl" data-sec="{0}" data-s="{1}" data-l="{2}" data-v="{3}"><td class="id">{4}</td><td>{5}{6}</td><td><span class="lvl">{2}</span></td><td><span class="badge v-{3}">{3}</span></td><td class="mono">{7}</td><td class="mono">{8}</td><td><span class="badge s-{1}">{9}</span></td></tr>' -f
                $g.Name, $c.Status, $c.Level, $c.Severity, (ConvertTo-HtmlSafe $c.Id), (ConvertTo-HtmlSafe $c.Title), $more,
                (ConvertTo-HtmlSafe $c.Expected), (ConvertTo-HtmlSafe $c.Actual), (Get-StatusLabel $c.Status))
        }
    }
    if ($all.Count -eq 0) { & $H '<tr><td colspan="7" class="empty">No baseline controls were evaluated.</td></tr>' }
    & $H '</tbody></table></div>'

    # ---- Host enumeration --------------------------------------------------
    # Every table phase 17 collected, complete. Long values wrap inside a
    # bounded cell so one command line cannot stretch the whole table.
    if ($script:Inventory.Count) {
        $invRows = 0
        foreach ($tb in $script:Inventory) { $invRows += @($tb.Rows).Count }
        & $H ('<h2 id="enumeration">Host enumeration<small>{0} tables &middot; {1} rows &middot; complete inventory, nothing sampled</small></h2>' -f $script:Inventory.Count, $invRows)
        & $H '<div class="toolbar"><input id="eq" type="search" placeholder="Filter every enumeration table..." oninput="eflt()" onkeyup="eflt()"/><button type="button" onclick="etog(1)">Expand all</button><button type="button" onclick="etog(0)">Collapse all</button><span class="count" id="ec"></span></div>'
        $monoCol = '(?i)path|command|binary|location|action|directory|target|device id|instance|thumbprint|\bsid\b|address|pipe|hotfix'
        $grp = ''
        $n = 0
        foreach ($tb in $script:Inventory) {
            $n++
            if ($tb.Group -ne $grp) {
                if ($grp) { & $H '</section>' }
                $grp = $tb.Group
                & $H ('<section class="invgrp"><h3>{0}</h3>' -f (ConvertTo-HtmlSafe $grp))
            }
            $rows = @($tb.Rows)
            $cols = @($tb.Columns)
            & $H ('<details class="inv" id="inv{0}"{1}><summary><span>{2}</span><span class="rc">{3} {4}</span></summary>' -f
                $n, $(if ($n -eq 1) { ' open' } else { '' }), (ConvertTo-HtmlSafe $tb.Title), $rows.Count, $(if ($rows.Count -eq 1) { 'row' } else { 'rows' }))
            if ($tb.Note) { & $H ('<p class="inote">{0}</p>' -f (ConvertTo-HtmlSafe $tb.Note)) }
            if ($tb.Error) { & $H ('<p class="inote ierr">Collector error: {0}</p>' -f (ConvertTo-HtmlSafe $tb.Error)) }
            if ($rows.Count) {
                $mono = @()
                foreach ($c in $cols) { $mono += ($c -match $monoCol) }
                $null = $sb.Append('<div class="scroll"><table><thead><tr>')
                foreach ($c in $cols) { $null = $sb.Append('<th>' + (ConvertTo-HtmlSafe $c) + '</th>') }
                $null = $sb.Append('</tr></thead><tbody>')
                foreach ($r in $rows) {
                    $null = $sb.Append('<tr>')
                    for ($i = 0; $i -lt $cols.Count; $i++) {
                        $v = "$($r[$i])"
                        $cls = if ($mono[$i]) { ' class="m"' } else { '' }
                        if ($v.Length -gt 64) { $null = $sb.Append('<td' + $cls + '><div class="w">' + (ConvertTo-HtmlSafe $v) + '</div></td>') }
                        else { $null = $sb.Append('<td' + $cls + '>' + (ConvertTo-HtmlSafe $v) + '</td>') }
                    }
                    $null = $sb.Append('</tr>')
                }
                $null = $sb.Append('</tbody></table></div>')
            } else {
                & $H '<p class="empty">Nothing found.</p>'
            }
            & $H '</details>'
        }
        if ($grp) { & $H '</section>' }
    }
    & $H '</main>'

    # ---- Footer & script ---------------------------------------------------
    $brand = if ($t.Brand) { ' &middot; ' + (ConvertTo-HtmlSafe $t.Brand) } else { '' }
    & $H ('<footer class="footer">Generated by <b>{0}</b> v{1}{2} &middot; {5} &middot; {3} &middot; {4}<br/>This report may contain sensitive configuration detail. Handle as confidential.</footer>' -f
        (ConvertTo-HtmlSafe $script:ToolName), $script:ToolVersion, $brand, (ConvertTo-HtmlSafe $env:COMPUTERNAME), (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $basis)
    & $H @'
<script>
function flt(){
 var s=document.getElementById('fs').value,l=document.getElementById('fl').value,v=document.getElementById('fv').value,q=document.getElementById('fq').value.toLowerCase();
 var rows=document.querySelectorAll('tr.ctl'),n=0,seen={};
 for(var i=0;i<rows.length;i++){var r=rows[i];
  var ok=(!s||r.getAttribute('data-s')==s)&&(!l||r.getAttribute('data-l')==l)&&(!v||r.getAttribute('data-v')==v)&&(!q||(r.textContent||r.innerText).toLowerCase().indexOf(q)>-1);
  r.style.display=ok?'':'none';if(ok){n++;seen[r.getAttribute('data-sec')]=1;}}
 var secs=document.querySelectorAll('tr.sec');
 for(var j=0;j<secs.length;j++){secs[j].style.display=seen[secs[j].getAttribute('data-sec')]?'':'none';}
 document.getElementById('fc').innerHTML=n+' of '+rows.length+' controls shown';
}
flt();
function eflt(){
 var e=document.getElementById('eq');if(!e)return;
 var q=e.value.toLowerCase(),ds=document.querySelectorAll('details.inv'),tot=0,vis=0;
 for(var i=0;i<ds.length;i++){var d=ds[i],rows=d.querySelectorAll('tbody tr'),n=0;
  for(var j=0;j<rows.length;j++){var r=rows[j],ok=!q||(r.textContent||r.innerText).toLowerCase().indexOf(q)>-1;r.style.display=ok?'':'none';if(ok)n++;}
  tot+=rows.length;vis+=n;
  var rc=d.querySelector('.rc');if(rc)rc.innerHTML=(q?n+' of ':'')+rows.length+(rows.length==1?' row':' rows');
  d.style.display=(q&&n==0)?'none':'';
  if(q&&n>0)d.open=true;}
 var gs=document.querySelectorAll('section.invgrp');
 for(var k=0;k<gs.length;k++){var dd=gs[k].querySelectorAll('details.inv'),any=false;for(var m=0;m<dd.length;m++){if(dd[m].style.display!='none'){any=true;break;}}gs[k].style.display=any?'':'none';}
 document.getElementById('ec').innerHTML=q?(vis+' of '+tot+' rows match'):(tot+' rows in '+ds.length+' tables');
}
function etog(o){var ds=document.querySelectorAll('details.inv');for(var i=0;i<ds.length;i++)ds[i].open=!!o;}
eflt();
</script></body></html>
'@

    [IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
}

function Write-BenchmarkScorecard {
    # Benchmark-style console/log summary.
    if ($script:Controls.Count -eq 0) { return }
    Write-SubBanner 'Security Baseline Scorecard'
    Write-Log ('  {0,-40} {1,5} {2,5} {3,5} {4,5} {5,5} {6,5} {7,8}' -f 'Section', 'Pass', 'Fail', 'Warn', 'Man', 'N/A', 'Err', 'Score')
    foreach ($g in ($script:Controls | Group-Object SectionNo | Sort-Object { [int]$_.Name })) {
        $s = Get-ControlScore $g.Group
        $lvl = if ($null -eq $s.Score) { 'INFO' } elseif ($s.Score -ge 85) { 'SUCCESS' } elseif ($s.Score -ge 60) { 'WARNING' } else { 'HIGH' }
        Write-Log ('  {0,-40} {1,5} {2,5} {3,5} {4,5} {5,5} {6,5} {7,7}%' -f $g.Group[0].Section, $s.Pass, $s.Fail, $s.Warn, $s.Manual, $s.NA, $s.Error, (Format-Inv $s.Score)) $lvl
    }
    $o = Get-ControlScore @($script:Controls)
    Write-Log ('  ' + ('-' * 86))
    Write-Log ('  {0,-40} {1,5} {2,5} {3,5} {4,5} {5,5} {6,5} {7,7}%' -f 'OVERALL', $o.Pass, $o.Fail, $o.Warn, $o.Manual, $o.NA, $o.Error, (Format-Inv $o.Score)) 'SECTION'
    $prof = @()
    foreach ($l in @('L1', 'L2', 'ATM')) {
        if ($WindowsOnly -and $l -eq 'ATM') { continue } $prof += ('{0} {1}%' -f $l, (Format-Inv (Get-ControlScore @($script:Controls | Where-Object { $_.Level -eq $l })).Score)) }
    Write-Log ('  Weighted score: {0}%   |   Profiles: {1}   |   Risk: {2}' -f (Format-Inv $o.Weighted), ($prof -join '  '), (Get-RiskLevel $o.Score)) 'SECTION'
    $crit = @($script:Controls | Where-Object { $_.Status -eq 'FAIL' -and ($_.Severity -eq 'CRITICAL' -or $_.Severity -eq 'HIGH') })
    if ($crit.Count) {
        Write-Log ('  Failed Critical/High controls ({0}):' -f $crit.Count) 'WARNING'
        foreach ($c in ($crit | Sort-Object @{ Expression = { if ($_.Severity -eq 'CRITICAL') { 0 } else { 1 } } }, SectionNo, @{ Expression = { [double](($_.Id -split '\.')[1]) } })) {
            Write-Log ('    [{0,-8}] {1,-6} {2}' -f $c.Severity, $c.Id, $c.Title) $(if ($c.Severity -eq 'CRITICAL') { 'CRITICAL' } else { 'HIGH' })
        }
    }
}


# ============================================================
#  BASELINE CONTROL MODEL  (PASS / FAIL configuration baseline)
# ============================================================
#
# Findings (Add-Finding) are the attack narrative: what an attacker can do.
# Controls (Add-Control) are the audit view: one configuration item, an
# expected value, the value actually observed, and a PASS/FAIL verdict -
# the shape of a configuration-benchmark report, so the output drops
# straight into a hardening gap analysis.
#
# Status values
#   PASS    configured as expected
#   FAIL    not configured as expected
#   WARN    partially compliant, or compliant only by an unverified default
#   MANUAL  cannot be determined from the OS (firmware, physical) - verify on site
#   NA      not applicable on this host (e.g. Defender controls with third-party AV)
#   ERROR   the check itself could not run (usually: not elevated)
#
# Levels
#   L1   Level 1 - baseline every host should meet
#   L2   Level 2 - defence in depth, may affect compatibility
#   ATM  ATM profile - PCI ATM Security Guidelines / vendor hardening items
#        that a generic Windows baseline does not cover

$script:Controls = New-Object System.Collections.ArrayList

$script:SectionNames = @{
    '1'  = 'Account Policies'
    '2'  = 'User Rights Assignment'
    '3'  = 'Security Options'
    '4'  = 'System Services'
    '5'  = 'Windows Defender Firewall'
    '6'  = 'Advanced Audit Policy'
    '7'  = 'Network Hardening'
    '8'  = 'System & Logon Hardening'
    '9'  = 'Windows Components'
    '10' = 'Endpoint Hardening'
    '11' = 'ATM Platform Hardening'
    '12' = 'ATM Physical & Manual Verification'
}

$script:SectionRefs = @{
    '1'  = 'Security Settings > Account Policies (Password / Account Lockout Policy)'
    '2'  = 'Security Settings > Local Policies > User Rights Assignment'
    '3'  = 'Security Settings > Local Policies > Security Options'
    '4'  = 'System Services - attack-surface reduction'
    '5'  = 'Windows Defender Firewall with Advanced Security - profile settings'
    '6'  = 'Security Settings > Advanced Audit Policy Configuration'
    '7'  = 'Administrative Templates > Network / MSS (Legacy)'
    '8'  = 'Administrative Templates > System'
    '9'  = 'Administrative Templates > Windows Components'
    '10' = 'Endpoint hardening (Microsoft security baseline, vendor lifecycle, local privilege-escalation primitives)'
    '11' = 'PCI ATM Security Guidelines / ATM vendor hardening'
    '12' = 'PCI ATM Security Guidelines (physical & firmware)'
}

function Add-Control {
    param(
        [string]$Id,
        [string]$Title,
        [ValidateSet('PASS', 'FAIL', 'WARN', 'MANUAL', 'NA', 'ERROR')][string]$Status,
        [string]$Expected,
        [string]$Actual,
        [ValidateSet('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')][string]$Severity = 'MEDIUM',
        [ValidateSet('L1', 'L2', 'ATM')][string]$Level = 'L1',
        [string]$Remediation,
        [string]$Ref,
        [string]$Rationale
    )
    # Windows-only mode never records an ATM-profile control, whichever code
    # path tried to add it.
    if ($WindowsOnly -and $Level -eq 'ATM') { return }
    $secNo = ($Id -split '\.')[0]
    $sec = $script:SectionNames[$secNo]
    if (-not $sec) { $sec = 'Other' }
    if (-not $Ref) { $Ref = $script:SectionRefs[$secNo] }
    $null = $script:Controls.Add((New-Record @('Id', 'SectionNo', 'Section', 'Title', 'Level', 'Severity', 'Status',
                                               'Expected', 'Actual', 'Remediation', 'Ref', 'Rationale') `
        @($Id, [int]$secNo, ('{0}. {1}' -f $secNo, $sec), $Title, $Level, $Severity, $Status,
          $Expected, $Actual, $Remediation, $Ref, $Rationale)))
    $lvl = switch ($Status) {
        'PASS'  { 'SUCCESS' }
        'FAIL'  { $Severity }
        'WARN'  { 'WARNING' }
        'ERROR' { 'ERROR' }
        default { 'VERBOSE' }
    }
    Write-Log ('[{0,-6}] {1,-7} {2}  =>  {3}' -f $Status, $Id, $Title, $Actual) $lvl
}

# ------------------------------------------------------------
#  Evaluation helpers
# ------------------------------------------------------------

function Get-RegFirst {
    # First non-null value across several keys. Used for "policy overrides
    # local" pairs: the Group Policy key wins when present, otherwise the
    # effective local setting is read.
    param([string[]]$Paths, [string]$Name)
    foreach ($p in $Paths) {
        $v = Get-RegValue $p $Name
        if ($null -ne $v) { return , $v }
    }
    return $null
}

function Test-CtlValue {
    param($Value, [string]$Op, $Exp)
    switch ($Op) {
        'absent'   { return ($null -eq $Value) }
        'empty'    { return ($null -eq $Value -or (@($Value | Where-Object { "$_".Trim() }).Count -eq 0)) }
        'nonempty' { return ($null -ne $Value -and (@($Value | Where-Object { "$_".Trim() }).Count -gt 0)) }
    }
    if ($null -eq $Value) { return $false }
    $n = 0L
    $isNum = [long]::TryParse(("$Value").Trim(), [ref]$n)
    switch ($Op) {
        'eq'    { if ($isNum -and "$Exp" -match '^-?\d+$') { return ($n -eq [long]$Exp) } else { return ("$Value".Trim() -eq "$Exp") } }
        'ne'    { if ($isNum -and "$Exp" -match '^-?\d+$') { return ($n -ne [long]$Exp) } else { return ("$Value".Trim() -ne "$Exp") } }
        'in'    {
            foreach ($e in @($Exp)) {
                if ($isNum -and "$e" -match '^-?\d+$') { if ($n -eq [long]$e) { return $true } }
                elseif ("$Value".Trim() -eq "$e") { return $true }
            }
            return $false
        }
        'ge'    { return ($isNum -and $n -ge [long]$Exp) }
        'le'    { return ($isNum -and $n -le [long]$Exp) }
        'range' { return ($isNum -and $n -ge [long]$Exp[0] -and $n -le [long]$Exp[1]) }
        'bits'  { return ($isNum -and (($n -band [long]$Exp[0]) -eq [long]$Exp[0]) -and (($n -band [long]$Exp[1]) -eq 0)) }
    }
    return $false
}

function Format-CtlExpect {
    param([string]$Op, $Exp)
    switch ($Op) {
        'eq'       { return "$Exp" }
        'ne'       { return "not $Exp" }
        'in'       { return ('one of: ' + (@($Exp) -join ', ')) }
        'ge'       { return ">= $Exp" }
        'le'       { return "<= $Exp" }
        'range'    { return ('{0} to {1}' -f $Exp[0], $Exp[1]) }
        'absent'   { return 'value not present' }
        'empty'    { return '(empty)' }
        'nonempty' { return 'configured (non-empty)' }
        'bits'     { return ('bits 0x{0:X} set, 0x{1:X} clear' -f [long]$Exp[0], [long]$Exp[1]) }
    }
    return "$Exp"
}

function Format-CtlValue {
    param($Value)
    if ($null -eq $Value) { return '' }
    $a = @($Value)
    if ($a.Count -eq 0) { return '(empty)' }
    if ($a.Count -gt 1) { return ($a -join '; ') }
    if ("$($a[0])" -eq '') { return '(empty)' }
    return "$($a[0])"
}

function Format-Nz {
    param($Value)
    if ($null -eq $Value) { return 'not set' }
    return (Format-CtlValue $Value)
}

function Format-Short {
    # Every item of a list in one control row - the report enumerates the
    # full set rather than a sample.
    param([object[]]$Items)
    return (@($Items) -join '; ')
}

function Invoke-RegControl {
    # Row: Id, Level, Severity, Title, 'Path1|Path2', ValueName, Op, Expected, Default
    #   Default = the value Windows behaves as if the setting is absent, or
    #   $null when an absent setting is itself non-compliant.
    param([object[]]$Row, [string]$Rationale)
    $id, $lvl, $sev, $title, $paths, $name, $op, $exp = $Row[0..7]
    $def = $null
    if ($Row.Count -gt 8) { $def = $Row[8] }
    $pathList = @("$paths" -split '\|')
    $v = Get-RegFirst $pathList $name
    $eff = $v
    if ($null -eq $v) {
        if ($op -eq 'absent' -or $op -eq 'empty') { $actual = 'Not present' }
        elseif ($null -ne $def) { $eff = $def; $actual = "Not configured (OS default: $(Format-CtlValue $def))" }
        else { $actual = 'Not configured' }
    } else {
        $actual = Format-CtlValue $v
    }
    $ok = Test-CtlValue $eff $op $exp
    $status = if ($ok) { 'PASS' } else { 'FAIL' }
    $where = '{0}\{1}' -f $pathList[0], $name
    $fix = if ($op -eq 'absent') { "Remove the value $where." }
           else { "Configure '$title' to the expected value via Group Policy, or set $where = $(Format-CtlExpect $op $exp)." }
    Add-Control -Id $id -Title $title -Status $status -Level $lvl -Severity $sev `
        -Expected (Format-CtlExpect $op $exp) -Actual $actual -Remediation $fix -Rationale $Rationale
}

function Get-SecPolicy {
    # One secedit export per run, parsed into section -> key -> value. The
    # v1-style "export per setting" approach costs ~2s each on ATM hardware.
    if ($null -ne $script:SecPol) { return $script:SecPol }
    $script:SecPol = @{}
    $tmp = Join-Path $env:TEMP ('amrs_sec_' + [Guid]::NewGuid().ToString('N') + '.inf')
    try {
        $null = & secedit.exe /export /cfg $tmp /areas SECURITYPOLICY USER_RIGHTS /quiet 2>&1
        $section = ''
        foreach ($line in (Get-Content -Path $tmp -ErrorAction Stop)) {
            if ($line -match '^\s*\[(.+)\]\s*$') { $section = $matches[1]; $script:SecPol[$section] = @{}; continue }
            if ($section -and $line -match '^\s*([^=]+?)\s*=\s*(.*)$') {
                $script:SecPol[$section][$matches[1]] = $matches[2].Trim().Trim('"')
            }
        }
    } catch {
        Write-Log "  secedit export failed$(if (-not $script:IsAdmin) { ' (needs elevation)' }): $($_.Exception.Message)" 'WARNING'
    } finally {
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
    return $script:SecPol
}

$script:WellKnownSids = @{
    'S-1-1-0'      = 'Everyone'
    'S-1-5-6'      = 'SERVICE'
    'S-1-5-7'      = 'ANONYMOUS LOGON'
    'S-1-5-11'     = 'Authenticated Users'
    'S-1-5-19'     = 'LOCAL SERVICE'
    'S-1-5-20'     = 'NETWORK SERVICE'
    'S-1-5-32-544' = 'Administrators'
    'S-1-5-32-545' = 'Users'
    'S-1-5-32-546' = 'Guests'
    'S-1-5-32-551' = 'Backup Operators'
    'S-1-5-32-555' = 'Remote Desktop Users'
    'S-1-5-83-0'   = 'Virtual Machines'
    'S-1-5-90-0'   = 'Window Manager Group'
    'S-1-5-113'    = 'Local account'
    'S-1-5-114'    = 'Local account and member of Administrators'
    'S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420' = 'WdiServiceHost'
}

function Resolve-RightEntry {
    # secedit lists SIDs as *S-1-..., but unresolvable or local accounts can
    # appear as bare names. Normalise everything to a SID for comparison.
    param([string]$Entry)
    $e = $Entry.Trim().TrimStart('*')
    $sid = $e
    if ($e -notmatch '^S-1-') {
        try { $sid = (New-Object Security.Principal.NTAccount($e)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { $sid = $e }
    }
    $name = $script:WellKnownSids[$sid]
    if (-not $name) {
        try { $name = (New-Object Security.Principal.SecurityIdentifier($sid)).Translate([Security.Principal.NTAccount]).Value } catch { $name = $e }
    }
    return @($sid, $name)
}

function Invoke-RightControl {
    # Row: Id, Level, Severity, Title, PrivilegeConstant, Mode, @(SIDs)
    #   only    -> holders must be a subset of the listed SIDs (empty = No One)
    #   include -> the listed SIDs must all hold the right (deny rights)
    param([object[]]$Row)
    $id, $lvl, $sev, $title, $right, $mode, $sids = $Row
    $pol = Get-SecPolicy
    if (-not $pol['Privilege Rights'] -and -not $pol['System Access']) {
        Add-Control -Id $id -Title $title -Status 'ERROR' -Level $lvl -Severity $sev -Expected '-' -Actual 'secedit export unavailable (run elevated)' -Remediation 'Re-run as local Administrator.'
        return
    }
    $raw = ''
    if ($pol['Privilege Rights']) { $raw = "$($pol['Privilege Rights'][$right])" }
    $held = @()
    $heldNames = @()
    foreach ($e in ($raw -split ',')) {
        if (-not $e.Trim()) { continue }
        $r = Resolve-RightEntry $e
        $held += $r[0]
        $heldNames += $r[1]
    }
    $wantNames = @()
    foreach ($s in @($sids)) { if ($s) { $n = $script:WellKnownSids[$s]; if (-not $n) { $n = $s }; $wantNames += $n } }
    $ok = $true
    if ($mode -eq 'only') {
        foreach ($h in $held) { if (@($sids) -notcontains $h) { $ok = $false } }
        $expect = if ($wantNames.Count) { 'Only: ' + ($wantNames -join ', ') } else { 'No One' }
    } else {
        foreach ($s in @($sids)) { if ($held -notcontains $s) { $ok = $false } }
        $expect = 'Includes: ' + ($wantNames -join ', ')
    }
    $actual = if ($heldNames.Count) { $heldNames -join ', ' } else { 'No One' }
    Add-Control -Id $id -Title $title -Status $(if ($ok) { 'PASS' } else { 'FAIL' }) -Level $lvl -Severity $sev `
        -Expected $expect -Actual $actual `
        -Remediation "Computer Configuration > Windows Settings > Security Settings > Local Policies > User Rights Assignment > '$title' ($right): set to '$expect'."
}

function Get-AuditMap {
    # GUID -> setting bitmask (1 success, 2 failure, 3 both). GUIDs and the
    # numeric "Setting Value" column are locale-independent, unlike the text
    # auditpol prints - the v1 regex broke on any non-English terminal.
    if ($null -ne $script:AuditMap) { return $script:AuditMap }
    $script:AuditMap = @{}
    # auditpol needs elevation anyway; the system temp has no spaces, which
    # keeps /file: clear of native-argument quoting on a profile path.
    $tdir = Join-Path $env:SystemRoot 'Temp'
    if (-not $script:IsAdmin -or -not (Test-Path $tdir)) { $tdir = $env:TEMP }
    $tmp = Join-Path $tdir ('amrs_aud_' + [Guid]::NewGuid().ToString('N') + '.csv')
    try {
        $null = & auditpol.exe /backup /file:$tmp 2>&1
        if (Test-Path $tmp) {
            foreach ($r in (Import-Csv -Path $tmp)) {
                $g = "$($r.'Subcategory GUID')".Trim().Trim('{', '}').ToUpper()
                $sv = "$($r.'Setting Value')".Trim()
                if ($g -and $sv -match '^\d+$') { $script:AuditMap[$g] = [int]$sv }
            }
        }
    } catch { } finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }

    if ($script:AuditMap.Count -eq 0) {
        # Fallback: the report format, mapping English inclusion text.
        try {
            $lines = @(& auditpol.exe /get /category:* /r 2>$null | Where-Object { "$_".Trim() })
            foreach ($r in ($lines | ConvertFrom-Csv)) {
                $g = "$($r.'Subcategory GUID')".Trim().Trim('{', '}').ToUpper()
                $v = switch -regex ("$($r.'Inclusion Setting')") {
                    'Success and Failure' { 3; break }
                    'Success'             { 1; break }
                    'Failure'             { 2; break }
                    default               { 0 }
                }
                if ($g) { $script:AuditMap[$g] = $v }
            }
        } catch { }
    }
    return $script:AuditMap
}

function Get-SvcMap {
    if ($null -eq $script:SvcMap) {
        $script:SvcMap = @{}
        foreach ($s in @(Get-Wmi 'Win32_Service')) { if ($s.Name) { $script:SvcMap[$s.Name.ToLower()] = $s } }
    }
    return $script:SvcMap
}

function Get-WmiNs {
    param([string]$Namespace, [string]$Class, [string]$Filter)
    try {
        if (Test-Cmd 'Get-CimInstance') {
            if ($Filter) { return Get-CimInstance -Namespace $Namespace -ClassName $Class -Filter $Filter -ErrorAction Stop }
            return Get-CimInstance -Namespace $Namespace -ClassName $Class -ErrorAction Stop
        }
        if ($Filter) { return Get-WmiObject -Namespace $Namespace -Class $Class -Filter $Filter -ErrorAction Stop }
        return Get-WmiObject -Namespace $Namespace -Class $Class -ErrorAction Stop
    } catch { return $null }
}

function Get-DriverStart {
    # Start value of a service/driver key: 0 boot, 1 system, 2 auto, 3 manual,
    # 4 disabled, $null = not installed. Covers kernel drivers (srv, mrxsmb10,
    # USBSTOR) that Win32_Service does not list.
    param([string]$Name)
    return Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" 'Start'
}


# ============================================================
#  PHASE 16 : SECURITY BASELINE BENCHMARK
# ============================================================

Invoke-Phase 16 $(if ($WindowsOnly) { 'SECURITY BASELINE BENCHMARK (Windows only)' } else { 'SECURITY BASELINE BENCHMARK (Windows L1/L2 + ATM profile)' }) {

    $os = Get-OsInfo
    $osVer = $null
    try { $osVer = [Version]"$($os.Version)" } catch { }
    $osMajor = if ($osVer) { $osVer.Major } else { 10 }
    $osIs81Plus = ($osVer -and ($osVer.Major -gt 6 -or ($osVer.Major -eq 6 -and $osVer.Minor -ge 3)))

    # Pre-load the shared data sources once.
    $pol  = Get-SecPolicy
    $sa   = $pol['System Access']
    $svcs = Get-SvcMap

    # ------------------------------------------------------------
    Write-SubBanner '1. Account Policies'
    # ------------------------------------------------------------
    $acct = @(
        @('1.1',  'L1', 'MEDIUM', "Enforce password history",                           'PasswordHistorySize',   'ge',    24),
        @('1.2',  'L1', 'MEDIUM', "Maximum password age",                               'MaximumPasswordAge',    'range', @(1, 365)),
        @('1.3',  'L1', 'LOW',    "Minimum password age",                               'MinimumPasswordAge',    'ge',    1),
        @('1.4',  'L1', 'HIGH',   "Minimum password length",                            'MinimumPasswordLength', 'ge',    14),
        @('1.5',  'L1', 'HIGH',   "Password must meet complexity requirements",         'PasswordComplexity',    'eq',    1),
        @('1.6',  'L1', 'HIGH',   "Store passwords using reversible encryption",        'ClearTextPassword',     'eq',    0),
        @('1.7',  'L1', 'MEDIUM', "Account lockout duration (minutes)",                 'LockoutDuration',       'ge',    15),
        @('1.8',  'L1', 'HIGH',   "Account lockout threshold (invalid logon attempts)", 'LockoutBadCount',       'range', @(1, 5)),
        @('1.9',  'L1', 'MEDIUM', "Reset account lockout counter after (minutes)",      'ResetLockoutCount',     'ge',    15)
    )
    foreach ($r in $acct) {
        if (-not $sa) {
            Add-Control -Id $r[0] -Title $r[3] -Status 'ERROR' -Level $r[1] -Severity $r[2] -Expected (Format-CtlExpect $r[5] $r[6]) -Actual 'secedit export unavailable (run elevated)' -Remediation 'Re-run as local Administrator.'
            continue
        }
        $v = $sa[$r[4]]
        $actual = if ($null -eq $v) { 'Not defined' } else { $v }
        # MaximumPasswordAge -1 = "never expires"; LockoutDuration -1 = until an admin unlocks (compliant).
        if ($r[4] -eq 'LockoutDuration' -and $v -eq '-1') { $ok = $true; $actual = '-1 (until unlocked by an administrator)' }
        else { $ok = Test-CtlValue $v $r[5] $r[6] }
        Add-Control -Id $r[0] -Title $r[3] -Status $(if ($ok) { 'PASS' } else { 'FAIL' }) -Level $r[1] -Severity $r[2] `
            -Expected (Format-CtlExpect $r[5] $r[6]) -Actual $actual `
            -Remediation "Computer Configuration > Windows Settings > Security Settings > Account Policies > '$($r[3])': set to $(Format-CtlExpect $r[5] $r[6])."
    }
    Invoke-RegControl @('1.10', 'L1', 'LOW', 'Relax minimum password length limits (allows > 14 characters)',
        'HKLM:\SYSTEM\CurrentControlSet\Control\SAM', 'RelaxMinimumPasswordLengthLimits', 'eq', 1, $null)

    # ------------------------------------------------------------
    Write-SubBanner '2. User Rights Assignment'
    # ------------------------------------------------------------
    $A = 'S-1-5-32-544'; $U = 'S-1-5-32-545'; $G = 'S-1-5-32-546'; $RDU = 'S-1-5-32-555'
    $LS = 'S-1-5-19'; $NS = 'S-1-5-20'; $SVC = 'S-1-5-6'; $LA = 'S-1-5-113'
    $WDI = 'S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420'
    $rights = @(
        @('2.1',  'L1', 'HIGH',     'Access Credential Manager as a trusted caller',  'SeTrustedCredManAccessPrivilege', 'only', @()),
        @('2.2',  'L1', 'HIGH',     'Access this computer from the network',          'SeNetworkLogonRight',             'only', @($A, $RDU)),
        @('2.3',  'L1', 'CRITICAL', 'Act as part of the operating system',            'SeTcbPrivilege',                  'only', @()),
        @('2.4',  'L1', 'MEDIUM',   'Adjust memory quotas for a process',             'SeIncreaseQuotaPrivilege',        'only', @($A, $LS, $NS)),
        @('2.5',  'L1', 'MEDIUM',   'Allow log on locally',                           'SeInteractiveLogonRight',         'only', @($A, $U)),
        @('2.6',  'L1', 'HIGH',     'Allow log on through Remote Desktop Services',   'SeRemoteInteractiveLogonRight',   'only', @($A, $RDU)),
        @('2.7',  'L1', 'HIGH',     'Back up files and directories',                  'SeBackupPrivilege',               'only', @($A)),
        @('2.8',  'L1', 'LOW',      'Change the system time',                         'SeSystemtimePrivilege',           'only', @($A, $LS)),
        @('2.9',  'L1', 'LOW',      'Change the time zone',                           'SeTimeZonePrivilege',             'only', @($A, $LS, $U)),
        @('2.10', 'L1', 'MEDIUM',   'Create a pagefile',                              'SeCreatePagefilePrivilege',       'only', @($A)),
        @('2.11', 'L1', 'CRITICAL', 'Create a token object',                          'SeCreateTokenPrivilege',          'only', @()),
        @('2.12', 'L1', 'MEDIUM',   'Create global objects',                          'SeCreateGlobalPrivilege',         'only', @($A, $LS, $NS, $SVC)),
        @('2.13', 'L1', 'MEDIUM',   'Create permanent shared objects',                'SeCreatePermanentPrivilege',      'only', @()),
        @('2.14', 'L1', 'MEDIUM',   'Create symbolic links',                          'SeCreateSymbolicLinkPrivilege',   'only', @($A, 'S-1-5-83-0')),
        @('2.15', 'L1', 'CRITICAL', 'Debug programs',                                 'SeDebugPrivilege',                'only', @($A)),
        @('2.16', 'L1', 'HIGH',     'Deny access to this computer from the network',  'SeDenyNetworkLogonRight',         'include', @($G, $LA)),
        @('2.17', 'L1', 'MEDIUM',   'Deny log on as a batch job',                     'SeDenyBatchLogonRight',           'include', @($G)),
        @('2.18', 'L1', 'MEDIUM',   'Deny log on as a service',                       'SeDenyServiceLogonRight',         'include', @($G)),
        @('2.19', 'L1', 'MEDIUM',   'Deny log on locally',                            'SeDenyInteractiveLogonRight',     'include', @($G)),
        @('2.20', 'L1', 'HIGH',     'Deny log on through Remote Desktop Services',    'SeDenyRemoteInteractiveLogonRight', 'include', @($G, $LA)),
        @('2.21', 'L1', 'HIGH',     'Enable accounts to be trusted for delegation',   'SeEnableDelegationPrivilege',     'only', @()),
        @('2.22', 'L1', 'MEDIUM',   'Force shutdown from a remote system',            'SeRemoteShutdownPrivilege',       'only', @($A)),
        @('2.23', 'L1', 'MEDIUM',   'Generate security audits',                       'SeAuditPrivilege',                'only', @($LS, $NS)),
        @('2.24', 'L1', 'HIGH',     'Impersonate a client after authentication',      'SeImpersonatePrivilege',          'only', @($A, $LS, $NS, $SVC)),
        @('2.25', 'L1', 'LOW',      'Increase scheduling priority',                   'SeIncreaseBasePriorityPrivilege', 'only', @($A, 'S-1-5-90-0')),
        @('2.26', 'L1', 'CRITICAL', 'Load and unload device drivers',                 'SeLoadDriverPrivilege',           'only', @($A)),
        @('2.27', 'L1', 'MEDIUM',   'Lock pages in memory',                           'SeLockMemoryPrivilege',           'only', @()),
        @('2.28', 'L1', 'HIGH',     'Manage auditing and security log',               'SeSecurityPrivilege',             'only', @($A)),
        @('2.29', 'L1', 'MEDIUM',   'Modify an object label',                         'SeRelabelPrivilege',              'only', @()),
        @('2.30', 'L1', 'HIGH',     'Modify firmware environment values',             'SeSystemEnvironmentPrivilege',    'only', @($A)),
        @('2.31', 'L1', 'HIGH',     'Perform volume maintenance tasks',               'SeManageVolumePrivilege',         'only', @($A)),
        @('2.32', 'L1', 'LOW',      'Profile single process',                         'SeProfileSingleProcessPrivilege', 'only', @($A)),
        @('2.33', 'L1', 'LOW',      'Profile system performance',                     'SeSystemProfilePrivilege',        'only', @($A, $WDI)),
        @('2.34', 'L1', 'HIGH',     'Replace a process level token',                  'SeAssignPrimaryTokenPrivilege',   'only', @($LS, $NS)),
        @('2.35', 'L1', 'HIGH',     'Restore files and directories',                  'SeRestorePrivilege',              'only', @($A)),
        @('2.36', 'L1', 'MEDIUM',   'Shut down the system',                           'SeShutdownPrivilege',             'only', @($A, $U)),
        @('2.37', 'L1', 'HIGH',     'Take ownership of files or other objects',       'SeTakeOwnershipPrivilege',        'only', @($A))
    )
    foreach ($r in $rights) { Invoke-RightControl $r }

    # ------------------------------------------------------------
    Write-SubBanner '3. Security Options'
    # ------------------------------------------------------------
    if ($sa) {
        $secAcct = @(
            @('3.1', 'L1', 'MEDIUM', 'Accounts: Administrator account status',          'EnableAdminAccount',        'eq', 0),
            @('3.2', 'L1', 'HIGH',   'Accounts: Guest account status',                  'EnableGuestAccount',        'eq', 0),
            @('3.3', 'L1', 'LOW',    'Accounts: Rename administrator account',          'NewAdministratorName',      'ne', 'Administrator'),
            @('3.4', 'L1', 'LOW',    'Accounts: Rename guest account',                  'NewGuestName',              'ne', 'Guest'),
            @('3.5', 'L1', 'MEDIUM', 'Network access: Allow anonymous SID/Name translation', 'LSAAnonymousNameLookup', 'eq', 0),
            @('3.6', 'L1', 'LOW',    'Network security: Force logoff when logon hours expire', 'ForceLogoffWhenHourExpire', 'eq', 1)
        )
        foreach ($r in $secAcct) {
            $v = $sa[$r[4]]
            Add-Control -Id $r[0] -Title $r[3] -Status $(if (Test-CtlValue $v $r[5] $r[6]) { 'PASS' } else { 'FAIL' }) `
                -Level $r[1] -Severity $r[2] -Expected (Format-CtlExpect $r[5] $r[6]) -Actual $(if ($null -eq $v) { 'Not defined' } else { $v }) `
                -Remediation "Computer Configuration > Windows Settings > Security Settings > Local Policies > Security Options > '$($r[3])'."
        }
    } else {
        Add-Control -Id '3.1' -Title 'Accounts / anonymous-access security options (secedit)' -Status 'ERROR' -Expected '-' -Actual 'secedit export unavailable (run elevated)' -Remediation 'Re-run as local Administrator.'
    }

    $LSA  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $MSV  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'
    $SYSP = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $WL   = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $WKS  = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
    $SRV  = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters'
    $SM   = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    $secOpts = @(
        @('3.7',  'L1', 'HIGH',   'Accounts: Limit local account use of blank passwords to console logon only', $LSA, 'LimitBlankPasswordUse', 'eq', 1, 1),
        @('3.8',  'L1', 'MEDIUM', 'Audit: Force audit policy subcategory settings to override category settings', $LSA, 'SCENoApplyLegacyAuditPolicy', 'eq', 1, $null),
        @('3.9',  'L1', 'LOW',    'Audit: Shut down system immediately if unable to log security audits', $LSA, 'CrashOnAuditFail', 'eq', 0, 0),
        @('3.10', 'L1', 'LOW',    'Interactive logon: Do not require CTRL+ALT+DEL', $SYSP, 'DisableCAD', 'eq', 0, $null),
        @('3.11', 'L1', 'MEDIUM', "Interactive logon: Don't display last signed-in", $SYSP, 'DontDisplayLastUserName', 'eq', 1, 0),
        @('3.12', 'L1', 'MEDIUM', 'Interactive logon: Machine inactivity limit (seconds)', $SYSP, 'InactivityTimeoutSecs', 'range', @(1, 900), $null),
        @('3.13', 'L1', 'LOW',    'Interactive logon: Message text for users attempting to log on', $SYSP, 'LegalNoticeText', 'nonempty', $null, $null),
        @('3.14', 'L1', 'LOW',    'Interactive logon: Message title for users attempting to log on', $SYSP, 'LegalNoticeCaption', 'nonempty', $null, $null),
        @('3.15', 'L2', 'MEDIUM', 'Interactive logon: Number of previous logons to cache', $WL, 'CachedLogonsCount', 'le', 4, 10),
        @('3.16', 'L1', 'LOW',    'Interactive logon: Prompt user to change password before expiration (days)', $WL, 'PasswordExpiryWarning', 'range', @(5, 14), 5),
        @('3.17', 'L1', 'LOW',    'Interactive logon: Smart card removal behavior', $WL, 'ScRemoveOption', 'in', @('1', '2', '3'), '0'),
        @('3.18', 'L1', 'HIGH',   'Microsoft network client: Digitally sign communications (always)', $WKS, 'RequireSecuritySignature', 'eq', 1, 0),
        @('3.19', 'L1', 'MEDIUM', 'Microsoft network client: Digitally sign communications (if server agrees)', $WKS, 'EnableSecuritySignature', 'eq', 1, 1),
        @('3.20', 'L1', 'HIGH',   'Microsoft network client: Send unencrypted password to third-party SMB servers', $WKS, 'EnablePlainTextPassword', 'eq', 0, 0),
        @('3.21', 'L1', 'LOW',    'Microsoft network server: Idle time before suspending session (minutes)', $SRV, 'AutoDisconnect', 'le', 15, 15),
        @('3.22', 'L1', 'HIGH',   'Microsoft network server: Digitally sign communications (always)', $SRV, 'RequireSecuritySignature', 'eq', 1, 0),
        @('3.23', 'L1', 'MEDIUM', 'Microsoft network server: Digitally sign communications (if client agrees)', $SRV, 'EnableSecuritySignature', 'eq', 1, 0),
        @('3.24', 'L1', 'LOW',    'Microsoft network server: Disconnect clients when logon hours expire', $SRV, 'enableforcedlogoff', 'eq', 1, 1),
        @('3.25', 'L1', 'LOW',    'Microsoft network server: Server SPN target name validation level', $SRV, 'SmbServerNameHardeningLevel', 'ge', 1, 0),
        @('3.26', 'L1', 'HIGH',   'Network access: Do not allow anonymous enumeration of SAM accounts', $LSA, 'RestrictAnonymousSAM', 'eq', 1, 1),
        @('3.27', 'L1', 'HIGH',   'Network access: Do not allow anonymous enumeration of SAM accounts and shares', $LSA, 'RestrictAnonymous', 'eq', 1, 0),
        @('3.28', 'L1', 'MEDIUM', 'Network access: Do not allow storage of passwords and credentials for network authentication', $LSA, 'DisableDomainCreds', 'eq', 1, 0),
        @('3.29', 'L1', 'HIGH',   'Network access: Let Everyone permissions apply to anonymous users', $LSA, 'EveryoneIncludesAnonymous', 'eq', 0, 0),
        @('3.30', 'L1', 'HIGH',   'Network access: Named Pipes that can be accessed anonymously', $SRV, 'NullSessionPipes', 'empty', $null, $null),
        @('3.31', 'L1', 'HIGH',   'Network access: Restrict anonymous access to Named Pipes and Shares', $SRV, 'RestrictNullSessAccess', 'eq', 1, 1),
        @('3.32', 'L1', 'HIGH',   'Network access: Restrict clients allowed to make remote calls to SAM', $LSA, 'restrictremotesam', 'eq', 'O:BAG:BAD:(A;;RC;;;BA)', $null),
        @('3.33', 'L1', 'HIGH',   'Network access: Shares that can be accessed anonymously', $SRV, 'NullSessionShares', 'empty', $null, $null),
        @('3.34', 'L1', 'MEDIUM', 'Network access: Sharing and security model for local accounts (Classic)', $LSA, 'ForceGuest', 'eq', 0, 0),
        @('3.35', 'L1', 'LOW',    'Network security: Allow Local System to use computer identity for NTLM', $LSA, 'UseMachineId', 'eq', 1, $null),
        @('3.36', 'L1', 'MEDIUM', 'Network security: Allow LocalSystem NULL session fallback', $MSV, 'AllowNullSessionFallback', 'eq', 0, 0),
        @('3.37', 'L1', 'LOW',    'Network security: Allow PKU2U authentication requests to use online identities', "$LSA\pku2u", 'AllowOnlineID', 'eq', 0, $null),
        @('3.38', 'L1', 'MEDIUM', 'Network security: Configure encryption types allowed for Kerberos (AES only)', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters', 'SupportedEncryptionTypes', 'bits', @(24, 7), $null),
        @('3.39', 'L1', 'HIGH',   'Network security: Do not store LAN Manager hash value on next password change', $LSA, 'NoLMHash', 'eq', 1, 1),
        @('3.40', 'L1', 'HIGH',   'Network security: LAN Manager authentication level (NTLMv2 only, refuse LM & NTLM)', $LSA, 'LmCompatibilityLevel', 'eq', 5, 3),
        @('3.41', 'L1', 'MEDIUM', 'Network security: LDAP client signing requirements', 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP', 'LDAPClientIntegrity', 'ge', 1, 1),
        @('3.42', 'L1', 'MEDIUM', 'Network security: Minimum session security for NTLM SSP clients (NTLMv2 + 128-bit)', $MSV, 'NTLMMinClientSec', 'eq', 537395200, $null),
        @('3.43', 'L1', 'MEDIUM', 'Network security: Minimum session security for NTLM SSP servers (NTLMv2 + 128-bit)', $MSV, 'NTLMMinServerSec', 'eq', 537395200, $null),
        @('3.44', 'L1', 'MEDIUM', 'Shutdown: Allow system to be shut down without having to log on', $SYSP, 'ShutdownWithoutLogon', 'eq', 0, $null),
        @('3.45', 'L1', 'LOW',    'System objects: Require case insensitivity for non-Windows subsystems', "$SM\Kernel", 'ObCaseInsensitive', 'eq', 1, 1),
        @('3.46', 'L1', 'MEDIUM', 'System objects: Strengthen default permissions of internal system objects', $SM, 'ProtectionMode', 'eq', 1, 1),
        @('3.47', 'L1', 'HIGH',   'UAC: Admin Approval Mode for the Built-in Administrator account', $SYSP, 'FilterAdministratorToken', 'eq', 1, 0),
        @('3.48', 'L1', 'HIGH',   'UAC: Behavior of the elevation prompt for administrators (consent/credentials on secure desktop)', $SYSP, 'ConsentPromptBehaviorAdmin', 'in', @(1, 2), 5),
        @('3.49', 'L1', 'MEDIUM', 'UAC: Behavior of the elevation prompt for standard users (automatically deny)', $SYSP, 'ConsentPromptBehaviorUser', 'eq', 0, 3),
        @('3.50', 'L1', 'MEDIUM', 'UAC: Detect application installations and prompt for elevation', $SYSP, 'EnableInstallerDetection', 'eq', 1, 1),
        @('3.51', 'L1', 'MEDIUM', 'UAC: Only elevate UIAccess applications installed in secure locations', $SYSP, 'EnableSecureUIAPaths', 'eq', 1, 1),
        @('3.52', 'L1', 'CRITICAL', 'UAC: Run all administrators in Admin Approval Mode (UAC enabled)', $SYSP, 'EnableLUA', 'eq', 1, 1),
        @('3.53', 'L1', 'MEDIUM', 'UAC: Switch to the secure desktop when prompting for elevation', $SYSP, 'PromptOnSecureDesktop', 'eq', 1, 1),
        @('3.54', 'L1', 'LOW',    'UAC: Virtualize file and registry write failures to per-user locations', $SYSP, 'EnableVirtualization', 'eq', 1, 1),
        @('3.55', 'L1', 'HIGH',   'UAC: Apply UAC restrictions to local accounts on network logons', $SYSP, 'LocalAccountTokenFilterPolicy', 'eq', 0, 0)
    )
    foreach ($r in $secOpts) { Invoke-RegControl $r }

    # ------------------------------------------------------------
    Write-SubBanner '4. System Services'
    # ------------------------------------------------------------
    $svcList = @(
        @('4.1',  'L1', 'MEDIUM', 'Browser',        'Computer Browser'),
        @('4.2',  'L1', 'HIGH',   'IISADMIN',       'IIS Admin Service'),
        @('4.3',  'L1', 'LOW',    'irmon',          'Infrared monitor service'),
        @('4.4',  'L1', 'MEDIUM', 'SharedAccess',   'Internet Connection Sharing (ICS)'),
        @('4.5',  'L1', 'MEDIUM', 'LxssManager',    'LxssManager (Windows Subsystem for Linux)'),
        @('4.6',  'L1', 'HIGH',   'FTPSVC',         'Microsoft FTP Service'),
        @('4.7',  'L1', 'HIGH',   'sshd',           'OpenSSH SSH Server'),
        @('4.8',  'L1', 'LOW',    'RpcLocator',     'Remote Procedure Call (RPC) Locator'),
        @('4.9',  'L1', 'MEDIUM', 'RemoteAccess',   'Routing and Remote Access'),
        @('4.10', 'L1', 'MEDIUM', 'simptcp',        'Simple TCP/IP Services'),
        @('4.11', 'L1', 'MEDIUM', 'sacsvr',         'Special Administration Console Helper'),
        @('4.12', 'L1', 'MEDIUM', 'SSDPSRV',        'SSDP Discovery'),
        @('4.13', 'L1', 'MEDIUM', 'upnphost',       'UPnP Device Host'),
        @('4.14', 'L1', 'HIGH',   'WMSvc',          'Web Management Service'),
        @('4.15', 'L1', 'LOW',    'WMPNetworkSvc',  'Windows Media Player Network Sharing Service'),
        @('4.16', 'L1', 'MEDIUM', 'icssvc',         'Windows Mobile Hotspot Service'),
        @('4.17', 'L1', 'HIGH',   'W3SVC',          'World Wide Web Publishing Service'),
        @('4.18', 'L1', 'LOW',    'XboxGipSvc',     'Xbox Accessory Management Service'),
        @('4.19', 'L1', 'LOW',    'XblAuthManager', 'Xbox Live Auth Manager'),
        @('4.20', 'L1', 'LOW',    'XblGameSave',    'Xbox Live Game Save'),
        @('4.21', 'L1', 'LOW',    'XboxNetApiSvc',  'Xbox Live Networking Service'),
        @('4.22', 'L1', 'HIGH',   'TlntSvr',        'Telnet'),
        @('4.23', 'L1', 'MEDIUM', 'SNMP',           'SNMP Service'),
        @('4.24', 'L2', 'HIGH',   'RemoteRegistry', 'Remote Registry'),
        @('4.25', 'L2', 'MEDIUM', 'WinRM',          'Windows Remote Management (WS-Management)'),
        @('4.26', 'L2', 'MEDIUM', 'Spooler',        'Print Spooler'),
        @('4.27', 'L2', 'MEDIUM', 'TermService',    'Remote Desktop Services'),
        @('4.28', 'L2', 'LOW',    'SessionEnv',     'Remote Desktop Configuration'),
        @('4.29', 'L2', 'LOW',    'UmRdpService',   'Remote Desktop Services UserMode Port Redirector'),
        @('4.30', 'L2', 'LOW',    'WerSvc',         'Windows Error Reporting Service'),
        @('4.31', 'L2', 'LOW',    'Wecsvc',         'Windows Event Collector'),
        @('4.32', 'L2', 'LOW',    'lfsvc',          'Geolocation Service'),
        @('4.33', 'L2', 'LOW',    'MapsBroker',     'Downloaded Maps Manager'),
        @('4.34', 'L2', 'LOW',    'lltdsvc',        'Link-Layer Topology Discovery Mapper'),
        @('4.35', 'L2', 'LOW',    'MSiSCSI',        'Microsoft iSCSI Initiator Service'),
        @('4.36', 'L2', 'LOW',    'PushToInstall',  'Windows PushToInstall Service'),
        @('4.37', 'L2', 'LOW',    'WpnService',     'Windows Push Notifications System Service')
    )
    foreach ($r in $svcList) {
        $s = $svcs[$r[3].ToLower()]
        if ($null -eq $s) { $ok = $true; $actual = 'Not installed' }
        else {
            $ok = ("$($s.StartMode)" -eq 'Disabled')
            $actual = 'StartMode={0}, State={1}' -f $s.StartMode, $s.State
        }
        Add-Control -Id $r[0] -Title ("{0} ({1}) is disabled or not installed" -f $r[4], $r[3]) `
            -Status $(if ($ok) { 'PASS' } else { 'FAIL' }) -Level $r[1] -Severity $r[2] `
            -Expected 'Disabled or Not Installed' -Actual $actual `
            -Remediation ("Stop-Service {0} -Force; Set-Service {0} -StartupType Disabled  (or Group Policy > System Services)." -f $r[3])
    }

    # ------------------------------------------------------------
    Write-SubBanner '5. Windows Defender Firewall'
    # ------------------------------------------------------------
    $fwProfiles = @(@('Domain', 'DomainProfile', 'DomainProfile'), @('Private', 'PrivateProfile', 'StandardProfile'), @('Public', 'PublicProfile', 'PublicProfile'))
    $fwBase = 0
    foreach ($p in $fwProfiles) {
        $polKey = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$($p[1])"
        $locKey = "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$($p[2])"
        $paths  = "$polKey|$locKey"
        $logs   = "$polKey\Logging|$locKey\Logging"
        $n = $p[0]
        $fwRows = @(
            @(('5.{0}' -f ($fwBase + 1)), 'L1', 'HIGH',   "Firewall ($n): Firewall state",                           $paths, 'EnableFirewall',          'eq', 1, 1),
            @(('5.{0}' -f ($fwBase + 2)), 'L1', 'HIGH',   "Firewall ($n): Inbound connections (Block)",              $paths, 'DefaultInboundAction',    'eq', 1, 1),
            @(('5.{0}' -f ($fwBase + 3)), 'L1', 'LOW',    "Firewall ($n): Outbound connections (baseline: Allow)", $paths, 'DefaultOutboundAction', 'in', @(0, 1), 0),
            @(('5.{0}' -f ($fwBase + 4)), 'L1', 'LOW',    "Firewall ($n): Display a notification (No)",              $paths, 'DisableNotifications',    'eq', 1, $null),
            @(('5.{0}' -f ($fwBase + 5)), 'L1', 'LOW',    "Firewall ($n): Logging - size limit (KB)",                $logs,  'LogFileSize',             'ge', 16384, 4096),
            @(('5.{0}' -f ($fwBase + 6)), 'L1', 'MEDIUM', "Firewall ($n): Logging - log dropped packets",            $logs,  'LogDroppedPackets',       'eq', 1, 0),
            @(('5.{0}' -f ($fwBase + 7)), 'L1', 'LOW',    "Firewall ($n): Logging - log successful connections",     $logs,  'LogSuccessfulConnections', 'eq', 1, 0)
        )
        foreach ($r in $fwRows) { Invoke-RegControl $r }
        $fwBase += 7
    }

    # ------------------------------------------------------------
    Write-SubBanner '6. Advanced Audit Policy'
    # ------------------------------------------------------------
    $amap = Get-AuditMap
    $gs = '-69AE-11D9-BED3-505054503030'
    $audit = @(
        @('6.1',  'MEDIUM', 'Account Logon: Credential Validation',                 '0CCE923F', 3),
        @('6.2',  'LOW',    'Account Management: Application Group Management',     '0CCE9239', 3),
        @('6.3',  'MEDIUM', 'Account Management: Security Group Management',        '0CCE9237', 1),
        @('6.4',  'MEDIUM', 'Account Management: User Account Management',          '0CCE9235', 3),
        @('6.5',  'MEDIUM', 'Detailed Tracking: Plug and Play Events',              '0CCE9248', 1),
        @('6.6',  'MEDIUM', 'Detailed Tracking: Process Creation',                  '0CCE922B', 1),
        @('6.7',  'MEDIUM', 'Logon/Logoff: Account Lockout',                        '0CCE9217', 2),
        @('6.8',  'LOW',    'Logon/Logoff: Group Membership',                       '0CCE9249', 1),
        @('6.9',  'LOW',    'Logon/Logoff: Logoff',                                 '0CCE9216', 1),
        @('6.10', 'MEDIUM', 'Logon/Logoff: Logon',                                  '0CCE9215', 3),
        @('6.11', 'LOW',    'Logon/Logoff: Other Logon/Logoff Events',              '0CCE921C', 3),
        @('6.12', 'MEDIUM', 'Logon/Logoff: Special Logon',                          '0CCE921B', 1),
        @('6.13', 'LOW',    'Object Access: Detailed File Share',                   '0CCE9244', 2),
        @('6.14', 'LOW',    'Object Access: File Share',                            '0CCE9224', 3),
        @('6.15', 'LOW',    'Object Access: Other Object Access Events',            '0CCE9227', 3),
        @('6.16', 'HIGH',   'Object Access: Removable Storage',                     '0CCE9245', 3),
        @('6.17', 'MEDIUM', 'Policy Change: Audit Policy Change',                   '0CCE922F', 1),
        @('6.18', 'LOW',    'Policy Change: Authentication Policy Change',          '0CCE9230', 1),
        @('6.19', 'LOW',    'Policy Change: Authorization Policy Change',           '0CCE9231', 1),
        @('6.20', 'LOW',    'Policy Change: MPSSVC Rule-Level Policy Change',       '0CCE9232', 3),
        @('6.21', 'LOW',    'Policy Change: Other Policy Change Events',            '0CCE9234', 2),
        @('6.22', 'MEDIUM', 'Privilege Use: Sensitive Privilege Use',               '0CCE9228', 3),
        @('6.23', 'LOW',    'System: IPsec Driver',                                 '0CCE9213', 3),
        @('6.24', 'LOW',    'System: Other System Events',                          '0CCE9214', 3),
        @('6.25', 'LOW',    'System: Security State Change',                        '0CCE9210', 1),
        @('6.26', 'MEDIUM', 'System: Security System Extension',                    '0CCE9211', 1),
        @('6.27', 'MEDIUM', 'System: System Integrity',                             '0CCE9212', 3)
    )
    $auditText = @{ 0 = 'No Auditing'; 1 = 'Success'; 2 = 'Failure'; 3 = 'Success and Failure' }
    foreach ($r in $audit) {
        $req = [int]$r[4]
        $expect = $auditText[$req]
        if ($req -ne 3) { $expect = "Include $expect" }
        if ($amap.Count -eq 0) {
            Add-Control -Id $r[0] -Title "Audit $($r[2])" -Status 'ERROR' -Level 'L1' -Severity $r[1] -Expected $expect `
                -Actual 'auditpol unavailable (run elevated)' -Remediation 'Re-run as local Administrator.'
            continue
        }
        $g = ($r[3] + $gs).ToUpper()
        $cur = 0
        if ($amap.ContainsKey($g)) { $cur = [int]$amap[$g] }
        $ok = (($cur -band $req) -eq $req)
        Add-Control -Id $r[0] -Title "Audit $($r[2])" -Status $(if ($ok) { 'PASS' } else { 'FAIL' }) -Level 'L1' -Severity $r[1] `
            -Expected $expect -Actual $auditText[$cur] `
            -Remediation ("auditpol /set /subcategory:`"{{{0}}}`" {1}  (Advanced Audit Policy Configuration > {2})" -f $g, $(switch ($req) { 1 { '/success:enable' } 2 { '/failure:enable' } default { '/success:enable /failure:enable' } }), $r[2])
    }

    # ------------------------------------------------------------
    Write-SubBanner '7. Network Hardening'
    # ------------------------------------------------------------
    $TCP  = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
    $TCP6 = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters'
    $NBT  = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters'
    $guestDef = if ($osMajor -ge 10) { 0 } else { $null }
    $net = @(
        @('7.1', 'L1', 'HIGH',   'Turn off multicast name resolution (LLMNR)', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'EnableMulticast', 'eq', 0, $null),
        @('7.2', 'L1', 'MEDIUM', 'Turn off mDNS name resolution', 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters', 'EnableMDNS', 'eq', 0, $null),
        @('7.3', 'L1', 'HIGH',   'NetBT NodeType configuration: P-node (no broadcast name resolution)', $NBT, 'NodeType', 'eq', 2, $null),
        @('7.4', 'L1', 'LOW',    'MSS: NoNameReleaseOnDemand', $NBT, 'NoNameReleaseOnDemand', 'eq', 1, $null),
        @('7.5', 'L1', 'MEDIUM', 'MSS: DisableIPSourceRouting (IPv4) - highest protection', $TCP, 'DisableIPSourceRouting', 'eq', 2, $null),
        @('7.6', 'L1', 'MEDIUM', 'MSS: DisableIPSourceRouting (IPv6) - highest protection', $TCP6, 'DisableIPSourceRouting', 'eq', 2, $null),
        @('7.7', 'L1', 'MEDIUM', 'MSS: EnableICMPRedirect - disabled', $TCP, 'EnableICMPRedirect', 'eq', 0, 1),
        @('7.8', 'L2', 'LOW',    'MSS: PerformRouterDiscovery - disabled', $TCP, 'PerformRouterDiscovery', 'eq', 0, $null),
        @('7.9', 'L1', 'HIGH',   'Enable insecure guest logons (SMB) - disabled', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation', 'AllowInsecureGuestAuth', 'eq', 0, $guestDef),
        @('7.10', 'L2', 'LOW',   'IPv6 disabled where not required', $TCP6, 'DisabledComponents', 'eq', 255, $null)
    )
    foreach ($r in $net) { Invoke-RegControl $r }

    # SMBv1 - read the driver start values; works on WES7 where
    # Get-WindowsOptionalFeature does not exist.
    $srv1 = Get-DriverStart 'srv'
    $srvReg = Get-RegValue $SRV 'SMB1'
    $ok = ($null -eq $srv1 -or $srv1 -eq 4 -or $srvReg -eq 0)
    Add-Control -Id '7.11' -Title 'SMBv1 server is disabled' -Status $(if ($ok) { 'PASS' } else { 'FAIL' }) -Level 'L1' -Severity 'HIGH' `
        -Expected 'srv driver disabled/absent, or LanmanServer SMB1 = 0' `
        -Actual ('srv Start={0}; LanmanServer SMB1={1}' -f $(if ($null -eq $srv1) { 'not installed' } else { $srv1 }), $(if ($null -eq $srvReg) { 'not set' } else { $srvReg })) `
        -Remediation 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol  (or set HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1 = 0 on Windows 7).' `
        -Rationale 'SMBv1 is the transport for EternalBlue-class wormable RCE.'
    $mrx = Get-DriverStart 'mrxsmb10'
    Add-Control -Id '7.12' -Title 'SMBv1 client driver (mrxsmb10) is disabled' -Status $(if ($null -eq $mrx -or $mrx -eq 4) { 'PASS' } else { 'FAIL' }) -Level 'L1' -Severity 'MEDIUM' `
        -Expected 'Start = 4 (Disabled) or not installed' -Actual $(if ($null -eq $mrx) { 'Not installed' } else { "Start=$mrx" }) `
        -Remediation 'Set HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10\Start = 4 and remove MRxSmb10 from LanmanWorkstation DependOnService.'

    $hp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'
    $hpOk = $true; $hpAct = @()
    foreach ($share in @('\\*\NETLOGON', '\\*\SYSVOL')) {
        $v = Get-RegValue $hp $share
        $hpAct += ('{0}={1}' -f $share, $(if ($v) { $v } else { 'not set' }))
        if ("$v" -notmatch '(?i)RequireMutualAuthentication\s*=\s*1' -or "$v" -notmatch '(?i)RequireIntegrity\s*=\s*1') { $hpOk = $false }
    }
    Add-Control -Id '7.13' -Title 'Hardened UNC Paths for NETLOGON and SYSVOL' -Status $(if ($hpOk) { 'PASS' } else { 'FAIL' }) -Level 'L1' -Severity 'MEDIUM' `
        -Expected 'RequireMutualAuthentication=1, RequireIntegrity=1' -Actual ($hpAct -join '; ') `
        -Remediation 'Administrative Templates > Network > Network Provider > Hardened UNC Paths: add \\*\NETLOGON and \\*\SYSVOL with RequireMutualAuthentication=1, RequireIntegrity=1.'

    # ------------------------------------------------------------
    Write-SubBanner '8. System & Logon Hardening'
    # ------------------------------------------------------------
    $wdDef = if ($osIs81Plus) { 0 } else { 1 }
    $EXP_HKLM = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    $EXP_POL  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer'
    $SYS_POL  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
    $sysRows = @(
        @('8.1',  'L1', 'CRITICAL', 'WDigest Authentication disabled (no cleartext credentials in LSASS)', 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest', 'UseLogonCredential', 'eq', 0, $wdDef),
        @('8.2',  'L1', 'HIGH',     'Configure LSASS to run as a protected process (RunAsPPL)', $LSA, 'RunAsPPL', 'in', @(1, 2), $null),
        @('8.3',  'L2', 'MEDIUM',   'Credential Guard enabled (LsaCfgFlags)', "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard|$LSA", 'LsaCfgFlags', 'in', @(1, 2), $null),
        @('8.4',  'L1', 'MEDIUM',   'Enable Structured Exception Handling Overwrite Protection (SEHOP)', "$SM\kernel", 'DisableExceptionChainValidation', 'eq', 0, $null),
        @('8.5',  'L1', 'MEDIUM',   'MSS: SafeDllSearchMode enabled', $SM, 'SafeDllSearchMode', 'eq', 1, 1),
        @('8.6',  'L1', 'MEDIUM',   'Boot-Start Driver Initialization Policy (ELAM: good, unknown and bad-but-critical)', 'HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch', 'DriverLoadPolicy', 'in', @(1, 3, 8), 3),
        @('8.7',  'L1', 'HIGH',     'Turn off AutoPlay: All drives', $EXP_HKLM, 'NoDriveTypeAutoRun', 'eq', 255, $null),
        @('8.8',  'L1', 'HIGH',     'Set the default behavior for AutoRun: Do not execute any autorun commands', $EXP_HKLM, 'NoAutorun', 'eq', 1, $null),
        @('8.9',  'L1', 'MEDIUM',   'Disallow AutoPlay for non-volume devices', $EXP_POL, 'NoAutoplayfornonVolume', 'eq', 1, $null),
        @('8.10', 'L1', 'MEDIUM',   'Turn off Data Execution Prevention for Explorer: Disabled', $EXP_POL, 'NoDataExecutionPrevention', 'eq', 0, 0),
        @('8.11', 'L1', 'LOW',      'Turn off heap termination on corruption: Disabled', $EXP_POL, 'NoHeapTerminationOnCorruption', 'eq', 0, 0),
        @('8.12', 'L1', 'MEDIUM',   'Turn off shell protocol protected mode: Disabled', $EXP_HKLM, 'PreXPSP2ShellProtocolBehavior', 'eq', 0, 0),
        @('8.13', 'L1', 'CRITICAL', 'Always install with elevated privileges: Disabled', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer', 'AlwaysInstallElevated', 'eq', 0, 0),
        @('8.14', 'L1', 'MEDIUM',   'Allow user control over installs: Disabled', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer', 'EnableUserControl', 'eq', 0, 0),
        @('8.15', 'L1', 'MEDIUM',   'Enumerate administrator accounts on elevation: Disabled', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI', 'EnumerateAdministrators', 'eq', 0, $null),
        @('8.16', 'L1', 'LOW',      'Do not display the password reveal button', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredUI', 'DisablePasswordReveal', 'eq', 1, $null),
        @('8.17', 'L1', 'MEDIUM',   'Do not display network selection UI (lock-screen escape route)', $SYS_POL, 'DontDisplayNetworkSelectionUI', 'eq', 1, $null),
        @('8.18', 'L1', 'MEDIUM',   'Enumerate local users on domain-joined computers: Disabled', $SYS_POL, 'EnumerateLocalUsers', 'eq', 0, 0),
        @('8.19', 'L1', 'LOW',      'Turn off app notifications on the lock screen', $SYS_POL, 'DisableLockScreenAppNotifications', 'eq', 1, $null),
        @('8.20', 'L1', 'LOW',      'Block user from showing account details on sign-in', $SYS_POL, 'BlockUserFromShowingAccountDetailsOnSignin', 'eq', 1, $null),
        @('8.21', 'L1', 'LOW',      'Turn on convenience PIN sign-in: Disabled', $SYS_POL, 'AllowDomainPINLogon', 'eq', 0, $null),
        @('8.22', 'L1', 'LOW',      'Sign-in and lock last interactive user automatically after a restart: Disabled', $SYSP, 'DisableAutomaticRestartSignOn', 'eq', 1, $null),
        @('8.23', 'L1', 'HIGH',     'Limits print driver installation to Administrators (PrintNightmare)', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'RestrictDriverInstallationToAdministrators', 'eq', 1, $null),
        @('8.24', 'L1', 'MEDIUM',   'Allow Print Spooler to accept client connections: Disabled', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers', 'RegisterSpoolerRemoteRpcEndPoint', 'eq', 2, $null),
        @('8.25', 'L1', 'LOW',      'Allow Diagnostic Data: Off / required only', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'AllowTelemetry', 'le', 1, $null),
        @('8.26', 'L1', 'LOW',      'Turn off Microsoft consumer experiences', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent', 'DisableWindowsConsumerFeatures', 'eq', 1, $null),
        @('8.27', 'L1', 'MEDIUM',   'Remote host allows delegation of non-exportable credentials', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation', 'AllowProtectedCreds', 'eq', 1, $null),
        @('8.28', 'L1', 'MEDIUM',   'MSS: WarningLevel - security event log warning threshold (%)', 'HKLM:\SYSTEM\CurrentControlSet\Services\Eventlog\Security', 'WarningLevel', 'le', 90, $null)
    )
    foreach ($r in $sysRows) { Invoke-RegControl $r }

    # DEP - read from WMI rather than parsing bcdedit output (localised, admin-only).
    $depMap = @{ 0 = 'AlwaysOff'; 1 = 'AlwaysOn'; 2 = 'OptIn'; 3 = 'OptOut' }
    $dep = $os.DataExecutionPrevention_SupportPolicy
    $depOk = ($dep -eq 1 -or $dep -eq 3)
    Add-Control -Id '8.29' -Title 'Data Execution Prevention system policy is AlwaysOn or OptOut' -Status $(if ($null -eq $dep) { 'ERROR' } elseif ($depOk) { 'PASS' } else { 'FAIL' }) `
        -Level 'L1' -Severity 'MEDIUM' -Expected 'AlwaysOn (1) or OptOut (3)' -Actual $(if ($null -eq $dep) { 'unavailable' } else { '{0} ({1})' -f $depMap[[int]$dep], $dep }) `
        -Remediation 'bcdedit /set {current} nx AlwaysOn   (OptOut where a legacy component is incompatible). Requires reboot.'

    $logSizes = @(@('8.30', 'Application', 32768), @('8.31', 'Security', 196608), @('8.32', 'System', 32768))
    foreach ($e in $logSizes) {
        $kb = Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\$($e[1])" 'MaxSize'
        $src = 'policy'
        if ($null -eq $kb) {
            $b = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$($e[1])" 'MaxSize'
            if ($null -ne $b) {
                # REG_DWORD arrives as Int32: sizes above 2 GB read negative.
                $d = [double]$b
                if ($d -lt 0) { $d += 4294967296 }
                $kb = [Math]::Floor($d / 1024); $src = 'local'
            }
        }
        $ok = ($null -ne $kb -and [double]$kb -ge $e[2])
        Add-Control -Id $e[0] -Title "$($e[1]) event log: Maximum log size (KB)" -Status $(if ($ok) { 'PASS' } else { 'FAIL' }) -Level 'L1' `
            -Severity $(if ($e[1] -eq 'Security') { 'MEDIUM' } else { 'LOW' }) -Expected ">= $($e[2]) KB" `
            -Actual $(if ($null -eq $kb) { 'Not configured' } else { "$kb KB ($src)" }) `
            -Remediation "Administrative Templates > Windows Components > Event Log Service > $($e[1]) > Specify the maximum log file size (KB): $($e[2])."
    }

    # ------------------------------------------------------------
    Write-SubBanner '9. Windows Components'
    # ------------------------------------------------------------
    $TS    = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $RDPTCP = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
    $WRMC  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client'
    $WRMS  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
    $PSP   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    $comp = @(
        @('9.1',  'L1', 'MEDIUM', 'Remote Assistance: Configure Offer Remote Assistance - Disabled', $TS, 'fAllowUnsolicited', 'eq', 0, 0),
        @('9.2',  'L1', 'MEDIUM', 'Remote Assistance: Configure Solicited Remote Assistance - Disabled', "$TS|HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance", 'fAllowToGetHelp', 'eq', 0, $null),
        @('9.3',  'L1', 'LOW',    'RDP: Do not allow passwords to be saved', $TS, 'DisablePasswordSaving', 'eq', 1, $null),
        @('9.4',  'L1', 'MEDIUM', 'RDP: Do not allow drive redirection', $TS, 'fDisableCdm', 'eq', 1, $null),
        @('9.5',  'L1', 'MEDIUM', 'RDP: Always prompt for password upon connection', "$TS|$RDPTCP", 'fPromptForPassword', 'eq', 1, $null),
        @('9.6',  'L1', 'MEDIUM', 'RDP: Require secure RPC communication', $TS, 'fEncryptRPCTraffic', 'eq', 1, $null),
        @('9.7',  'L1', 'MEDIUM', 'RDP: Require use of specific security layer - SSL/TLS', "$TS|$RDPTCP", 'SecurityLayer', 'eq', 2, $null),
        @('9.8',  'L1', 'HIGH',   'RDP: Require Network Level Authentication', "$TS|$RDPTCP", 'UserAuthentication', 'eq', 1, $null),
        @('9.9',  'L1', 'MEDIUM', 'RDP: Set client connection encryption level - High', "$TS|$RDPTCP", 'MinEncryptionLevel', 'eq', 3, $null),
        @('9.10', 'L1', 'HIGH',   'WinRM Client: Allow Basic authentication - Disabled', $WRMC, 'AllowBasic', 'eq', 0, 1),
        @('9.11', 'L1', 'HIGH',   'WinRM Client: Allow unencrypted traffic - Disabled', $WRMC, 'AllowUnencryptedTraffic', 'eq', 0, 0),
        @('9.12', 'L1', 'MEDIUM', 'WinRM Client: Disallow Digest authentication', $WRMC, 'AllowDigest', 'eq', 0, 1),
        @('9.13', 'L1', 'HIGH',   'WinRM Service: Allow Basic authentication - Disabled', $WRMS, 'AllowBasic', 'eq', 0, 0),
        @('9.14', 'L1', 'HIGH',   'WinRM Service: Allow unencrypted traffic - Disabled', $WRMS, 'AllowUnencryptedTraffic', 'eq', 0, 0),
        @('9.15', 'L1', 'LOW',    'WinRM Service: Disallow WinRM from storing RunAs credentials', $WRMS, 'DisableRunAs', 'eq', 1, $null),
        @('9.16', 'L2', 'MEDIUM', 'Windows Remote Shell: Allow Remote Shell Access - Disabled', "$WRMS\WinRS", 'AllowRemoteShellAccess', 'eq', 0, $null),
        @('9.17', 'L1', 'MEDIUM', 'PowerShell: Turn on Script Block Logging', "$PSP\ScriptBlockLogging", 'EnableScriptBlockLogging', 'eq', 1, $null),
        @('9.18', 'L2', 'LOW',    'PowerShell: Turn on PowerShell Transcription', "$PSP\Transcription", 'EnableTranscripting', 'eq', 1, $null)
    )
    foreach ($r in $comp) { Invoke-RegControl $r }

    # Defender - ATMs commonly run whitelisting instead of AV, so these are
    # NA (not FAIL) when the Defender service is not running at all.
    $wd = $svcs['windefend']
    $wdActive = ($null -ne $wd -and "$($wd.State)" -eq 'Running')
    $DEF = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    $defRows = @(
        @('9.19', 'L1', 'HIGH',   'Defender: Turn off Microsoft Defender Antivirus - Disabled', $DEF, 'DisableAntiSpyware', 'eq', 0, 0),
        @('9.20', 'L1', 'HIGH',   'Defender: Real-time protection enabled', "$DEF\Real-Time Protection", 'DisableRealtimeMonitoring', 'eq', 0, 0),
        @('9.21', 'L1', 'MEDIUM', 'Defender: Behavior monitoring enabled', "$DEF\Real-Time Protection", 'DisableBehaviorMonitoring', 'eq', 0, 0),
        @('9.22', 'L1', 'MEDIUM', 'Defender: Scan all downloaded files and attachments', "$DEF\Real-Time Protection", 'DisableIOAVProtection', 'eq', 0, 0),
        @('9.23', 'L1', 'MEDIUM', 'Defender: Script scanning enabled', "$DEF\Real-Time Protection", 'DisableScriptScanning', 'eq', 0, 0),
        @('9.24', 'L1', 'HIGH',   'Defender: Scan removable drives', "$DEF\Scan", 'DisableRemovableDriveScanning', 'eq', 0, $null),
        @('9.25', 'L1', 'LOW',    'Defender: Detection for potentially unwanted applications - Block', $DEF, 'PUAProtection', 'eq', 1, $null),
        @('9.26', 'L2', 'LOW',    'Defender: Join Microsoft MAPS (cloud protection)', "$DEF\Spynet", 'SpynetReporting', 'in', @(1, 2), $null)
    )
    if ($wdActive) {
        foreach ($r in $defRows) { Invoke-RegControl $r }
        try {
            $mp = Get-MpComputerStatus -ErrorAction Stop
            $age = [int]$mp.AntivirusSignatureAge
            Add-Control -Id '9.27' -Title 'Defender: Antivirus signatures are current' -Status $(if ($age -le 7) { 'PASS' } else { 'FAIL' }) -Level 'L1' -Severity 'MEDIUM' `
                -Expected '<= 7 days old' -Actual "$age day(s) old (engine $($mp.AMEngineVersion))" -Remediation 'Update-MpSignature, and confirm the signature distribution path reaches this host.'
        } catch {
            Add-Control -Id '9.27' -Title 'Defender: Antivirus signatures are current' -Status 'ERROR' -Level 'L1' -Severity 'MEDIUM' `
                -Expected '<= 7 days old' -Actual 'Get-MpComputerStatus unavailable' -Remediation 'Verify the signature age manually in Windows Security.'
        }
    } else {
        $why = if ($null -eq $wd) { 'WinDefend not installed' } else { "WinDefend $($wd.State)/$($wd.StartMode)" }
        foreach ($r in $defRows) {
            Add-Control -Id $r[0] -Title $r[3] -Status 'NA' -Level $r[1] -Severity $r[2] -Expected (Format-CtlExpect $r[6] $r[7]) `
                -Actual "$why - third-party AV / application control expected (see $(if ($WindowsOnly) { '10.20' } else { '11.1' }))" -Remediation 'Not applicable while another anti-malware or whitelisting product is the primary control.'
        }
        Add-Control -Id '9.27' -Title 'Defender: Antivirus signatures are current' -Status 'NA' -Level 'L1' -Severity 'MEDIUM' -Expected '<= 7 days old' -Actual $why -Remediation 'Not applicable.'
    }

    $wuServer = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'WUServer'
    $noAu = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'
    $wuOk = ($wuServer -or $noAu -ne 1)
    Add-Control -Id '9.28' -Title 'Windows Update is centrally managed (WSUS / vendor) or Automatic Updates is enabled' -Status $(if ($wuOk) { 'PASS' } else { 'FAIL' }) `
        -Level 'L1' -Severity 'MEDIUM' -Expected 'WUServer configured, or NoAutoUpdate != 1' `
        -Actual ('WUServer={0}; NoAutoUpdate={1}' -f $(if ($wuServer) { $wuServer } else { 'not set' }), $(if ($null -eq $noAu) { 'not set' } else { $noAu })) `
        -Remediation $(if ($WindowsOnly) { 'Point the host at WSUS / Intune / your patch-management channel, or enable Automatic Updates.' } else { 'Point the terminal at the vendor-validated patch channel (WSUS / ATM management suite). ATMs should not take unvalidated Microsoft updates directly, but must not be left unpatched either.' })

    # ------------------------------------------------------------
    Write-SubBanner '10. Endpoint Hardening'
    # ------------------------------------------------------------
    # Generic Windows controls that sit outside the usual policy baselines but matter on any
    # host: lifecycle, patching, encryption, boot integrity and the well-known
    # local privilege-escalation primitives. Runs in both modes.

    $sysDrive = $env:SystemDrive

    # 10.1 OS lifecycle - end of servicing per edition family; verify ESU cover.
    $build = if ($osVer) { $osVer.Build } else { 0 }
    $cap = "$($os.Caption)"
    $isLtsc = $cap -match '(?i)LTSC|LTSB'
    $isIot = $cap -match '(?i)IoT|Embedded'
    $eos = $null
    if ($osMajor -lt 10) { $eos = [datetime]'2023-01-10' }
    elseif ($build -lt 22000) {
        $tbl = @{ 10240 = '2025-10-14'; 14393 = '2026-10-13'; 17763 = '2029-01-09'; 19044 = $(if ($isIot) { '2032-01-13' } else { '2027-01-12' }) }
        if ($isLtsc -and $tbl.ContainsKey($build)) { $eos = [datetime]$tbl[$build] }
        else { $eos = [datetime]'2025-10-14' }   # Windows 10 general-availability channel (22H2)
    } else {
        $tbl = @{ 22000 = '2024-10-08'; 22621 = '2025-10-14'; 22631 = '2026-11-10'; 26100 = $(if ($isLtsc) { $(if ($isIot) { '2034-10-10' } else { '2029-10-09' }) } else { '2027-10-12' }); 26200 = '2028-10-10' }
        if ($tbl.ContainsKey($build)) { $eos = [datetime]$tbl[$build] }
    }
    if ($eos) {
        Add-Control -Id '10.1' -Title 'Operating system is within its vendor support lifecycle' -Status $(if ($eos -gt (Get-Date)) { 'PASS' } else { 'FAIL' }) `
            -Level 'L1' -Severity 'CRITICAL' -Expected 'Supported build (or covered by an Extended Security Update contract)' `
            -Actual ('{0} build {1} - end of servicing {2:yyyy-MM-dd}' -f $cap, $build, $eos) `
            -Remediation 'Move to a supported Windows 10/11 build (IoT Enterprise LTSC for fixed-function devices), or document active ESU coverage.' `
            -Rationale 'An unsupported OS receives no security fixes: every new Windows LPE or RCE stays exploitable on this host for good.'
    } else {
        Add-Control -Id '10.1' -Title 'Operating system is within its vendor support lifecycle' -Status 'MANUAL' -Level 'L1' -Severity 'CRITICAL' `
            -Expected 'Supported build' -Actual "$cap build $build (not in the lifecycle table)" -Remediation 'Verify against the Microsoft lifecycle page and the vendor support matrix.'
    }

    # 10.2 Patch currency
    $lastPatch = $null
    foreach ($q in @(Get-Wmi 'Win32_QuickFixEngineering')) {
        $d = $null
        if ($q.InstalledOn -is [datetime]) { $d = $q.InstalledOn }
        elseif ("$($q.InstalledOn)") {
            $tmpD = [datetime]::MinValue
            if ([datetime]::TryParse("$($q.InstalledOn)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$tmpD)) { $d = $tmpD }
        }
        if ($d -and (-not $lastPatch -or $d -gt $lastPatch)) { $lastPatch = $d }
    }
    if ($lastPatch) {
        $ageDays = [int]((Get-Date) - $lastPatch).TotalDays
        Add-Control -Id '10.2' -Title 'Security updates applied within the last 90 days' -Status $(if ($ageDays -le 90) { 'PASS' } else { 'FAIL' }) -Level 'L1' -Severity 'HIGH' `
            -Expected 'Most recent hotfix <= 90 days old' -Actual ('Last hotfix installed {0:yyyy-MM-dd} ({1} days ago)' -f $lastPatch, $ageDays) `
            -Remediation 'Apply the current (vendor-validated) cumulative update and review the patch pipeline for this estate.'
    } else {
        Add-Control -Id '10.2' -Title 'Security updates applied within the last 90 days' -Status 'MANUAL' -Level 'L1' -Severity 'HIGH' `
            -Expected 'Most recent hotfix <= 90 days old' -Actual 'No dated hotfix records' -Remediation 'Check the patch history manually (Get-HotFix / WSUS / management console).'
    }

    # 10.3 - 10.6 Disk encryption and boot integrity
    $bl = Get-WmiNs 'root\cimv2\security\microsoftvolumeencryption' 'Win32_EncryptableVolume' ("DriveLetter='{0}'" -f $sysDrive)
    $blSev = if ($WindowsOnly) { 'HIGH' } else { 'CRITICAL' }
    $blWhy = 'Without full-disk encryption, anyone with physical access boots external media or removes the disk, reads all data, dumps the SAM and implants persistence offline.'
    if (-not $WindowsOnly) { $blWhy += ' On an ATM the top box often opens with a common key, and the offline route also reaches the journals and the XFS service providers.' }
    if ($bl) {
        $ps = [int]$bl.ProtectionStatus
        Add-Control -Id '10.3' -Title "System volume ($sysDrive) is encrypted with BitLocker and protection is on" -Status $(if ($ps -eq 1) { 'PASS' } else { 'FAIL' }) `
            -Level 'L1' -Severity $blSev -Expected 'ProtectionStatus = 1 (On)' -Actual $(switch ($ps) { 1 { 'On' } 0 { 'Off (unencrypted or suspended)' } default { "Unknown ($ps)" } }) `
            -Remediation 'Enable BitLocker with a TPM (+PIN where operationally possible) protector on the system volume and confirm protectors are not suspended.' -Rationale $blWhy
    } else {
        Add-Control -Id '10.3' -Title "System volume ($sysDrive) is encrypted (BitLocker or third-party FDE)" -Status $(if ($script:IsAdmin) { 'WARN' } else { 'ERROR' }) -Level 'L1' -Severity $blSev `
            -Expected 'Full-disk encryption active' -Actual $(if ($script:IsAdmin) { 'BitLocker WMI provider unavailable - verify third-party FDE manually' } else { 'BitLocker status needs elevation' }) `
            -Remediation 'Confirm the disk-encryption product in use and that the system volume is encrypted.' -Rationale $blWhy
    }
    $tpm = Get-WmiNs 'root\cimv2\security\microsofttpm' 'Win32_Tpm'
    if ($tpm) {
        $tpmOk = ($tpm.IsEnabled_InitialValue -and $tpm.IsActivated_InitialValue)
        Add-Control -Id '10.4' -Title 'TPM is present, enabled and activated' -Status $(if ($tpmOk) { 'PASS' } else { 'FAIL' }) -Level 'L1' -Severity 'MEDIUM' `
            -Expected 'Enabled and Activated' -Actual ('Enabled={0}; Activated={1}; Spec={2}' -f $tpm.IsEnabled_InitialValue, $tpm.IsActivated_InitialValue, $tpm.SpecVersion) `
            -Remediation 'Enable and activate the TPM in firmware so encryption keys are sealed to the measured boot chain.'
    } else {
        Add-Control -Id '10.4' -Title 'TPM is present, enabled and activated' -Status $(if ($script:IsAdmin) { 'FAIL' } else { 'ERROR' }) -Level 'L1' -Severity 'MEDIUM' `
            -Expected 'Enabled and Activated' -Actual $(if ($script:IsAdmin) { 'No TPM visible to Windows (absent or disabled in firmware)' } else { 'TPM status needs elevation' }) `
            -Remediation 'Enable the TPM in firmware, or plan hardware with TPM 2.0.'
    }
    $sb = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
    Add-Control -Id '10.5' -Title 'UEFI Secure Boot is enabled' -Status $(if ($sb -eq 1) { 'PASS' } else { 'FAIL' }) -Level 'L1' -Severity 'HIGH' `
        -Expected '1 (Enabled)' -Actual $(if ($null -eq $sb) { 'Not present (legacy BIOS boot)' } else { "$sb" }) `
        -Remediation 'Switch firmware to UEFI mode with Secure Boot enabled; it blocks bootkits and unsigned boot media.'
    Invoke-RegControl @('10.6', 'L1', 'MEDIUM', 'Kernel DMA Protection: block external devices incompatible with DMA remapping', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection', 'DeviceEnumerationPolicy', 'eq', 0, $null) `
        -Rationale 'Thunderbolt / PCIe DMA attacks read memory or patch the kernel of a locked machine with brief physical access.'

    # 10.7 - 10.9 Credentials and logon-screen backdoors
    $aal = Get-RegValue $WL 'AutoAdminLogon'
    $dpw = Get-RegValue $WL 'DefaultPassword'
    $aalUser = Get-RegValue $WL 'DefaultUserName'
    $aalOk = ($null -eq $dpw -or "$dpw" -eq '')
    Add-Control -Id '10.7' -Title 'Auto-logon password is not stored in cleartext in the registry' -Status $(if ($aalOk) { 'PASS' } else { 'FAIL' }) -Level 'L1' -Severity 'CRITICAL' `
        -Expected 'Winlogon DefaultPassword absent (LSA-secret auto-logon instead)' `
        -Actual ('AutoAdminLogon={0}; DefaultUserName={1}; DefaultPassword={2}' -f (Format-Nz $aal), (Format-Nz $aalUser), $(if ($aalOk) { 'absent' } else { 'PRESENT ' + (Show-Secret "$dpw") })) `
        -Remediation 'Delete Winlogon\DefaultPassword, rotate the password, and configure auto-logon with the LSA-secret method (Sysinternals Autologon or the vendor tool).' `
        -Rationale 'Any process that can read HKLM recovers the account password in plaintext.'
    $nopw = @()
    foreach ($u in @(Get-Wmi 'Win32_UserAccount' 'LocalAccount=True')) {
        if (-not $u.Disabled -and $u.PasswordRequired -eq $false) { $nopw += $u.Name }
    }
    Add-Control -Id '10.8' -Title 'No enabled local account is exempt from the password requirement' -Status $(if ($nopw.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Level 'L1' -Severity 'MEDIUM' `
        -Expected 'None' -Actual $(if ($nopw.Count) { 'PASSWD_NOTREQD: ' + ($nopw -join ', ') } else { 'None' }) `
        -Remediation 'net user <name> /passwordreq:yes, set a strong password, or disable the account.' `
        -Rationale 'The flag lets the password be set blank whatever the length policy says. Windows setup (OOBE) sets it on the first account it creates.'
    $ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    $accBad = @()
    foreach ($a in @('sethc.exe', 'utilman.exe', 'osk.exe', 'Magnify.exe', 'Narrator.exe', 'DisplaySwitch.exe', 'AtBroker.exe')) {
        $dbg = Get-RegValue "$ifeo\$a" 'Debugger'
        if ($dbg) { $accBad += "$a IFEO Debugger=$dbg" }
        $fp = Join-Path $env:SystemRoot "System32\$a"
        if (Test-Path $fp) {
            try {
                $orig = "$((Get-Item $fp -ErrorAction Stop).VersionInfo.OriginalFilename)"
                if ($orig -match '(?i)^(cmd|powershell|pwsh|explorer|taskmgr|regedit|mmc)\.exe') { $accBad += "$a is a renamed $orig" }
            } catch { }
        }
    }
    Add-Control -Id '10.9' -Title 'Accessibility binaries are not hijacked (sticky-keys / utilman backdoor)' -Status $(if ($accBad.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Level 'L1' -Severity 'CRITICAL' -Expected 'No IFEO Debugger and genuine binaries' -Actual $(if ($accBad.Count) { $accBad -join '; ' } else { 'Clean (7 binaries checked)' }) `
        -Remediation 'Remove the IFEO Debugger values, restore the binaries (sfc /scannow) and investigate how they were changed.' `
        -Rationale 'Shift x5 or Win+U at the logon screen then gives a SYSTEM shell to anyone at the console.'

    # 10.10 - 10.11 Plug-in and remote-access surface
    $coi = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Device Installer' 'DisableCoInstallers'
    Add-Control -Id '10.10' -Title 'Device co-installers are disabled (no vendor installer runs as SYSTEM on plug-in)' -Status $(if ($coi -eq 1) { 'PASS' } else { 'FAIL' }) -Level 'L1' -Severity 'MEDIUM' `
        -Expected '1' -Actual (Format-Nz $coi) -Remediation 'Set HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Device Installer\DisableCoInstallers = 1.' `
        -Rationale 'Plugging in a device whose driver ships a co-installer (the 2021 Razer Synapse case) launches its installer as SYSTEM: a one-device local privilege escalation.'
    $raPattern = '(?i)^(RServer3|r_server|TeamViewer|tvnserver|uvnc_service|winvnc|vncserver|AnyDesk|LogMeIn|LMIGuardianSvc|ScreenConnect|DWMRCS|Splashtop|SplashtopRemoteService|UltraViewService|RustDesk|Kaseya|AteraAgent)'
    $ra = @()
    foreach ($s in $svcs.Values) {
        if ("$($s.Name)" -match $raPattern -or "$($s.DisplayName)" -match '(?i)TeamViewer|VNC|AnyDesk|LogMeIn|ScreenConnect|Radmin|Splashtop|RustDesk|Dameware') {
            $ra += ('{0} [{1}/{2}]' -f $s.Name, $s.StartMode, $s.State)
        }
    }
    $raActive = @($ra | Where-Object { $_ -notmatch '\[Disabled/' })
    Add-Control -Id '10.11' -Title 'No unmanaged third-party remote-access agent is installed' -Status $(if ($ra.Count -eq 0) { 'PASS' } elseif ($raActive.Count -eq 0) { 'WARN' } else { 'FAIL' }) `
        -Level 'L1' -Severity 'HIGH' -Expected 'None, or only the documented MFA-protected support agent' -Actual $(if ($ra.Count) { $ra -join '; ' } else { 'None found' }) `
        -Remediation 'Remove remote-access tools outside the approved support model; restrict the approved one to the management network with MFA.' `
        -Rationale 'Remote-access agents with shared or weak credentials are a standard initial-access route.'

    # 10.12 - 10.16 Script engines, legacy protocols, time
    $ps2Gac = Test-Path (Join-Path $env:SystemRoot 'assembly\GAC_MSIL\System.Management.Automation\1.0.0.0__31bf3856ad364e35\System.Management.Automation.dll')
    $clr2 = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v2.0.50727' 'Install'
    $ps2Live = ($ps2Gac -and $clr2 -eq 1)
    Add-Control -Id '10.12' -Title 'PowerShell 2.0 engine is removed (no logging-bypass downgrade)' -Status $(if (-not $ps2Live) { 'PASS' } elseif ($osMajor -lt 10) { 'WARN' } else { 'FAIL' }) `
        -Level 'L1' -Severity 'MEDIUM' -Expected 'v2 engine or CLR 2.0 not present' -Actual ('PSv2 assembly in GAC={0}; CLR 2.0 installed={1}' -f $ps2Gac, $(if ($clr2 -eq 1) { 'yes' } else { 'no' })) `
        -Remediation 'Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root  (Windows 7: v2 is the only engine - upgrade WMF).' `
        -Rationale 'powershell -Version 2 bypasses script-block logging and AMSI.'
    Invoke-RegControl @('10.13', 'L2', 'LOW', 'PowerShell module logging is enabled', "$PSP\ModuleLogging", 'EnableModuleLogging', 'eq', 1, $null)
    Invoke-RegControl @('10.14', 'L2', 'MEDIUM', 'Windows Script Host is disabled', 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings', 'Enabled', 'eq', 0, $null) `
        -Rationale 'wscript/cscript are common dropper and application-control-bypass interpreters.'
    $nbKeys = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' -ErrorAction SilentlyContinue)
    $nbBad = @()
    foreach ($k in $nbKeys) { if ((Get-RegValue $k.PSPath 'NetbiosOptions') -ne 2) { $nbBad += $k.PSChildName } }
    Add-Control -Id '10.15' -Title 'NetBIOS over TCP/IP is disabled on all adapters' -Status $(if ($nbKeys.Count -and $nbBad.Count -eq 0) { 'PASS' } elseif (-not $nbKeys.Count) { 'MANUAL' } else { 'FAIL' }) `
        -Level 'L2' -Severity 'MEDIUM' -Expected 'NetbiosOptions = 2 on every interface' -Actual ('{0} of {1} interfaces not disabled' -f $nbBad.Count, $nbKeys.Count) `
        -Remediation 'Set NetbiosOptions = 2 under each NetBT\Parameters\Interfaces\Tcpip_{GUID} key (or DHCP option 001).' `
        -Rationale 'NBT-NS is the other half of LLMNR/NBT-NS poisoning (Responder) that harvests NetNTLM hashes.'
    $ntpType = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' 'Type'
    $w32 = $svcs['w32time']
    $ntpOk = ($ntpType -and "$ntpType" -ne 'NoSync' -and $w32 -and "$($w32.StartMode)" -ne 'Disabled')
    Add-Control -Id '10.16' -Title 'Time synchronisation is configured (log and evidence integrity)' -Status $(if ($ntpOk) { 'PASS' } else { 'FAIL' }) -Level 'L1' -Severity 'LOW' `
        -Expected 'W32Time enabled and Type != NoSync' -Actual ('Type={0}; W32Time={1}' -f (Format-Nz $ntpType), $(if ($w32) { "$($w32.StartMode)/$($w32.State)" } else { 'absent' })) `
        -Remediation 'Configure W32Time against the internal NTP source so log timestamps are defensible.'

    # 10.17 - 10.19 Local privilege-escalation primitives
    $unq = @(); $wsb = @()
    foreach ($s in $svcs.Values) {
        $pn = "$($s.PathName)".Trim()
        if (-not $pn) { continue }
        if ($pn.StartsWith('"')) {
            $q2 = $pn.IndexOf('"', 1)
            $exe = if ($q2 -gt 1) { $pn.Substring(1, $q2 - 1) } else { $pn.Trim('"') }
        } else {
            $i = $pn.ToLower().IndexOf('.exe')
            $exe = if ($i -ge 0) { $pn.Substring(0, $i + 4) } else { ($pn -split ' ')[0] }
            if ($exe -match ' ') { $unq += ('{0}: {1}' -f $s.Name, $exe) }
        }
        $exe = [Environment]::ExpandEnvironmentVariables($exe)
        if ($exe -match '^\\\?\?\\') { $exe = $exe.Substring(4) }
        if ($exe -match '^(?i)\\SystemRoot\\') { $exe = Join-Path $env:SystemRoot $exe.Substring(12) }
        if ($exe -and (Test-Path -LiteralPath $exe -PathType Leaf)) {
            $weak = @(Get-WeakAcl $exe)
            if ($weak.Count) { $wsb += ('{0} ({1}): {2}' -f $s.Name, $exe, ($weak -join ', ')) }
        }
    }
    foreach ($x in $unq) { Write-Log "    unquoted service path: $x" 'VERBOSE' }
    foreach ($x in $wsb) { Write-Log "    writable service binary: $x" 'VERBOSE' }
    Add-Control -Id '10.17' -Title 'No unquoted service paths containing spaces' -Status $(if ($unq.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Level 'L1' -Severity 'HIGH' `
        -Expected 'None' -Actual $(if ($unq.Count) { Format-Short $unq } else { 'None' }) `
        -Remediation 'Quote the ImagePath of each listed service (HKLM\SYSTEM\CurrentControlSet\Services\<name>\ImagePath).' `
        -Rationale 'If any parent folder of the path is writable, a planted binary runs as the service account on the next start.'
    Add-Control -Id '10.18' -Title 'Service binaries are not writable by non-administrative principals' -Status $(if ($wsb.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Level 'L1' -Severity 'CRITICAL' `
        -Expected 'None writable' -Actual $(if ($wsb.Count) { Format-Short $wsb } else { "None ($($svcs.Count) services checked)" }) `
        -Remediation 'Remove write, modify and full-control ACEs for Users, Authenticated Users and Everyone on the listed binaries.' `
        -Rationale 'Overwriting a service binary gives code execution as its account (usually SYSTEM) on the next start.'
    $wp = @()
    foreach ($d in ("$([Environment]::GetEnvironmentVariable('Path', 'Machine'))" -split ';')) {
        $d = [Environment]::ExpandEnvironmentVariables($d.Trim())
        if (-not $d -or -not (Test-Path -LiteralPath $d -PathType Container)) { continue }
        $weak = @(Get-WeakAcl $d)
        if ($weak.Count) { $wp += ('{0}: {1}' -f $d, ($weak -join ', ')) }
    }
    foreach ($x in $wp) { Write-Log "    writable PATH directory: $x" 'VERBOSE' }
    Add-Control -Id '10.19' -Title 'No directory on the system PATH is writable by non-administrative principals' -Status $(if ($wp.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Level 'L1' -Severity 'HIGH' `
        -Expected 'None writable' -Actual $(if ($wp.Count) { Format-Short $wp } else { 'None' }) `
        -Remediation 'Remove the writable directories from the machine PATH or restrict their ACLs to administrators.' `
        -Rationale 'A writable PATH directory enables DLL and binary planting into processes that run as SYSTEM.'

    # Application control - one evaluation, reported as 10.20 (Windows-only,
    # defence in depth) or 11.1 (ATM, the control the platform depends on).
    $wlState = @(); $wlEnforced = $false
    $sc = $svcs['scsrvc']
    if ($sc) {
        $mode = "service $($sc.State)"
        $sadmin = $null
        foreach ($p in @('C:\Program Files\McAfee\Solidcore\sadmin.exe', 'C:\Program Files (x86)\McAfee\Solidcore\sadmin.exe')) { if (Test-Path $p) { $sadmin = $p; break } }
        if ($sadmin) {
            try {
                $so = (& $sadmin status 2>&1) -join ' '
                if ($so -match '(?i)observe') { $mode = 'Observe (monitor only)' }
                elseif ($so -match '(?i)Solidcore:?\s+Enabled') { $mode = 'Enabled'; $wlEnforced = $true }
                elseif ($so -match '(?i)disabled') { $mode = 'Disabled' }
            } catch { }
        } elseif ("$($sc.State)" -eq 'Running') { $mode += ' (sadmin not found - mode unverified)' }
        $wlState += "Solidcore=$mode"
    }
    $alMode = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2\Exe' 'EnforcementMode'
    $appId = $svcs['appidsvc']
    if ($null -ne $alMode) {
        if ($alMode -eq 1 -and $appId -and "$($appId.State)" -eq 'Running') { $wlEnforced = $true }
        $wlState += ('AppLocker Exe EnforcementMode={0} AppIDSvc={1}' -f $alMode, $(if ($appId) { $appId.State } else { 'absent' }))
    }
    # WDAC: policy files are not evidence. Windows 11 ships inbox .cip policies
    # (vulnerable-driver blocklist, Smart App Control) under CiPolicies\Active
    # that never restrict user-mode code. Device Guard reports what is enforced.
    $wlNote = ''
    $dg = @(Get-WmiNs 'root\Microsoft\Windows\DeviceGuard' 'Win32_DeviceGuard')[0]
    $sac = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' 'VerifiedAndReputablePolicyState'
    if ($dg -and $null -ne $dg.UsermodeCodeIntegrityPolicyEnforcementStatus) {
        $um = [int]$dg.UsermodeCodeIntegrityPolicyEnforcementStatus
        if ($um -eq 2 -and $sac -eq 1) { $wlState += 'Smart App Control on (reputation-based, not an allow-list)' }
        elseif ($um -eq 2) { $wlEnforced = $true; $wlState += 'WDAC user-mode code integrity: Enforced' }
        elseif ($um -eq 1) { $wlState += 'WDAC user-mode code integrity: Audit only' }
        else { $wlNote = ' (WDAC user-mode code integrity: Off)' }
    } elseif (Test-Path (Join-Path $env:SystemRoot 'System32\CodeIntegrity\SIPolicy.p7b')) {
        $wlState += 'WDAC SIPolicy.p7b present (enforcement not reported by this OS)'
    }
    $wlStatus = if ($wlEnforced) { 'PASS' } elseif ($wlState.Count) { 'WARN' } else { 'FAIL' }
    $wlActual = if ($wlState.Count) { $wlState -join '; ' } else { 'None detected' + $wlNote }
    $wlFix = 'Deploy an application-control policy (WDAC / AppLocker / Solidcore) in enforce mode; confirm WDAC policies are not in audit mode and review updater lists for interpreters.'
    if ($WindowsOnly) {
        Add-Control -Id '10.20' -Title 'Application control is enforced (WDAC / AppLocker / Solidcore)' -Status $wlStatus -Level 'L2' -Severity 'MEDIUM' `
            -Expected 'An application-control policy in enforce mode' -Actual $wlActual -Remediation $wlFix `
            -Rationale 'Allow-listing blocks most commodity malware and post-exploitation tooling outright.'
        Write-Log '  Windows-only mode: ATM platform (11) and physical (12) sections skipped.' 'VERBOSE'
        return
    }

    # ------------------------------------------------------------
    Write-SubBanner '11. ATM Platform Hardening'
    # ------------------------------------------------------------
    Add-Control -Id '11.1' -Title 'Application whitelisting is enforced (Solidcore / AppLocker / WDAC)' -Status $wlStatus -Level 'ATM' -Severity 'CRITICAL' `
        -Expected 'At least one whitelisting product in enforce mode' -Actual $wlActual -Remediation $wlFix `
        -Rationale 'Whitelisting is the control PCI ATM guidance relies on to stop cash-out malware reaching the XFS dispenser interface.'

    $usbStart = Get-DriverStart 'USBSTOR'
    $rsdAll = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices' 'Deny_All'
    $rsdDisk = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}'
    $rsdR = Get-RegValue $rsdDisk 'Deny_Read'; $rsdW = Get-RegValue $rsdDisk 'Deny_Write'; $rsdX = Get-RegValue $rsdDisk 'Deny_Execute'
    $usbOk = ($usbStart -eq 4 -or $rsdAll -eq 1 -or ($rsdR -eq 1 -and $rsdW -eq 1))
    Add-Control -Id '11.2' -Title 'USB mass storage is blocked' -Status $(if ($usbOk) { 'PASS' } elseif ($rsdX -eq 1) { 'WARN' } else { 'FAIL' }) -Level 'ATM' -Severity 'HIGH' `
        -Expected 'USBSTOR Start=4, or Removable Storage Access Deny_All / Deny_Read+Deny_Write' `
        -Actual ('USBSTOR Start={0}; Deny_All={1}; Disks Deny R/W/X={2}/{3}/{4}' -f (Format-Nz $usbStart), (Format-Nz $rsdAll), (Format-Nz $rsdR), (Format-Nz $rsdW), (Format-Nz $rsdX)) `
        -Remediation 'Administrative Templates > System > Removable Storage Access > All Removable Storage classes: Deny all access (or set USBSTOR Start = 4).' `
        -Rationale 'A USB port in the top box is the delivery path for most physical ATM malware (Ploutus, Cutlet Maker).'
    $di = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions'
    $denyUnspec = Get-RegValue $di 'DenyUnspecified'; $denyRem = Get-RegValue $di 'DenyRemovableDevices'
    Add-Control -Id '11.3' -Title 'Installation of new / unlisted devices is restricted' -Status $(if ($denyUnspec -eq 1 -or $denyRem -eq 1) { 'PASS' } else { 'FAIL' }) -Level 'ATM' -Severity 'MEDIUM' `
        -Expected 'DenyUnspecified = 1 (allow-list) or DenyRemovableDevices = 1' -Actual ('DenyUnspecified={0}; DenyRemovableDevices={1}' -f (Format-Nz $denyUnspec), (Format-Nz $denyRem)) `
        -Remediation 'Administrative Templates > System > Device Installation > Device Installation Restrictions: allow-list the ATM hardware IDs and deny the rest.' `
        -Rationale 'Stops a rogue USB keyboard (BadUSB / HID injection) or network adapter being enumerated in the top box.'
    $rdp = Get-RegFirst @($TS, 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server') 'fDenyTSConnections'
    Add-Control -Id '11.4' -Title 'Remote Desktop is disabled on the terminal' -Status $(if ($rdp -eq 1) { 'PASS' } else { 'FAIL' }) -Level 'ATM' -Severity 'HIGH' `
        -Expected 'fDenyTSConnections = 1' -Actual (Format-Nz $rdp) `
        -Remediation 'Disable RDP on terminals; if remote support is required, use the vendor management channel restricted to the management network.'
    $shell = Get-RegValue $WL 'Shell'
    $shellLauncher = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows Embedded\Shell Launcher'
    $shellOk = ($shellLauncher -or ("$shell" -and "$shell" -notmatch '(?i)^\s*explorer(\.exe)?\s*$'))
    Add-Control -Id '11.5' -Title 'Explorer is replaced by the ATM application as the shell' -Status $(if ($shellOk) { 'PASS' } else { 'FAIL' }) -Level 'ATM' -Severity 'HIGH' `
        -Expected 'Winlogon Shell = ATM application, or Shell Launcher configured' -Actual ('Shell={0}; ShellLauncher={1}' -f (Format-Nz $shell), $shellLauncher) `
        -Remediation 'Configure Shell Launcher (IoT Enterprise) or set Winlogon Shell to the ATM application for the ATM account.' `
        -Rationale 'With Explorer as the shell every keyboard-shortcut kiosk escape (Win+R, Win+E, taskbar) is available at the fascia (see phase 11).'
    $egress = @(); $egressOk = $true
    foreach ($p in $fwProfiles) {
        $v = Get-RegFirst @("HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$($p[1])", "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$($p[2])") 'DefaultOutboundAction'
        if ($v -ne 1) { $egressOk = $false }
        $egress += ('{0}={1}' -f $p[0], $(if ($v -eq 1) { 'Block' } elseif ($null -eq $v) { 'Allow (default)' } else { 'Allow' }))
    }
    Add-Control -Id '11.6' -Title 'Host firewall default-denies outbound traffic (egress allow-list to the ATM host only)' -Status $(if ($egressOk) { 'PASS' } else { 'FAIL' }) `
        -Level 'ATM' -Severity 'MEDIUM' -Expected 'DefaultOutboundAction = Block on all profiles, with explicit allow rules' -Actual ($egress -join '; ') `
        -Remediation 'Set outbound default to Block and allow only the authoriser/host, management, patching and time endpoints.' `
        -Rationale 'Denies an implant its command-and-control channel and stops the terminal being used to pivot into the bank network.'

    # Memory artefacts that can hold card track data
    $hib = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' 'HibernateEnabled'
    $hibFile = Test-Path (Join-Path $sysDrive 'hiberfil.sys')
    Add-Control -Id '11.7' -Title 'Hibernation is disabled (no RAM image on disk)' -Status $(if ($hib -eq 0 -and -not $hibFile) { 'PASS' } elseif ($hib -eq 0) { 'WARN' } else { 'FAIL' }) `
        -Level 'ATM' -Severity 'MEDIUM' -Expected 'HibernateEnabled = 0 and no hiberfil.sys' -Actual ('HibernateEnabled={0}; hiberfil.sys present={1}' -f (Format-Nz $hib), $hibFile) `
        -Remediation 'powercfg /hibernate off' -Rationale 'hiberfil.sys is a full memory image - track data, keys and credentials - readable offline from an unencrypted disk.'
    Invoke-RegControl @('11.8', 'ATM', 'MEDIUM', 'Virtual memory pagefile is cleared at shutdown', "$SM\Memory Management", 'ClearPageFileAtShutdown', 'eq', 1, 0) `
        -Rationale 'The pagefile holds swapped-out ATM application memory, including track data.'
    Invoke-RegControl @('11.9', 'ATM', 'MEDIUM', 'Complete memory dumps are not configured', 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl', 'CrashDumpEnabled', 'ne', 1, 7) `
        -Rationale 'A complete dump writes user-mode memory of the ATM application (track data) to MEMORY.DMP.'
    $ld = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps'
    $ldExists = Test-Path $ld
    $ldType = Get-RegValue $ld 'DumpType'
    $ldEff = if ($null -eq $ldType) { 1 } else { [int]$ldType }   # WER default DumpType is 1 (mini dump)
    Add-Control -Id '11.10' -Title 'No full user-mode crash dumps (WER LocalDumps) of the ATM application' -Status $(if (-not $ldExists -or $ldEff -eq 1) { 'PASS' } else { 'FAIL' }) `
        -Level 'ATM' -Severity 'HIGH' -Expected 'LocalDumps absent, or DumpType = 1 (mini dump)' `
        -Actual $(if ($ldExists) { 'LocalDumps present; DumpType={0}; DumpFolder={1}' -f $ldEff, (Format-Nz (Get-RegValue $ld 'DumpFolder')) } else { 'Not configured' }) `
        -Remediation 'Remove LocalDumps on production terminals or restrict it to DumpType 1, and purge existing .dmp files.' `
        -Rationale 'A crash of the ATM application with full dumps writes card track data and possibly key material to disk.'
    Invoke-RegControl @('11.11', 'ATM', 'MEDIUM', 'Windows Error Reporting is disabled (no crash data leaves the terminal)', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting|HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting', 'Disabled', 'eq', 1, $null)
    foreach ($w in @(@('11.12', 'bthserv', 'Bluetooth Support Service', 'MEDIUM'), @('11.13', 'WlanSvc', 'WLAN AutoConfig', 'LOW'))) {
        $s = $svcs[$w[1].ToLower()]
        $ok = ($null -eq $s -or "$($s.StartMode)" -eq 'Disabled')
        Add-Control -Id $w[0] -Title ("{0} ({1}) is Disabled or Not Installed" -f $w[2], $w[1]) -Status $(if ($ok) { 'PASS' } else { 'FAIL' }) -Level 'ATM' -Severity $w[3] `
            -Expected 'Disabled or Not Installed' -Actual $(if ($null -eq $s) { 'Not installed' } else { 'StartMode={0}, State={1}' -f $s.StartMode, $s.State }) `
            -Remediation ('Set-Service {0} -StartupType Disabled, unless a documented connectivity design requires it.' -f $w[1])
    }

    # ------------------------------------------------------------
    Write-SubBanner '12. ATM Physical & Manual Verification'
    # ------------------------------------------------------------
    $manual = @(
        @('12.1', 'CRITICAL', 'BIOS/UEFI supervisor password is set and unique per terminal', 'Enter firmware setup on site; confirm a password prompt and that it is not a vendor default.'),
        @('12.2', 'CRITICAL', 'Boot from USB / optical / network (PXE) is disabled in firmware', 'Confirm the boot order is locked to the internal disk and external boot options are disabled.'),
        @('12.3', 'CRITICAL', 'Dispenser communication is authenticated/encrypted (vendor "protected dispenser" level)', 'Confirm the CDM requires physical authentication or an encrypted host link, so a black-box device on the dispenser cable cannot dispense.'),
        @('12.4', 'HIGH',     'Top-box (PC core enclosure) lock is unique, not a common vendor key', 'Inspect the top-hat lock type and the key management.'),
        @('12.5', 'HIGH',     'EPP / PIN pad is PCI PTS POI approved and keys are loaded under TR-31 / remote key loading', 'Check the EPP approval number and the key-loading procedure.'),
        @('12.6', 'HIGH',     'Host link to the authoriser is encrypted (TLS / VPN) and mutually authenticated', 'Review the network design or a capture; confirm no cleartext NDC/DDC messages.'),
        @('12.7', 'MEDIUM',   'Anti-skimming / card-reader protection and tamper sensors are fitted and alarmed', 'Inspect the fascia and confirm tamper alerts reach monitoring.'),
        @('12.8', 'MEDIUM',   'Physical ports in the top box are blocked or sealed with tamper-evident seals', 'Inspect the USB and serial ports inside the enclosure.')
    )
    foreach ($m in $manual) {
        Add-Control -Id $m[0] -Title $m[2] -Status 'MANUAL' -Level 'ATM' -Severity $m[1] -Expected 'Verified on site' -Actual 'Not determinable from the OS' -Remediation $m[3]
    }
}


# ============================================================
#  HOST ENUMERATION MODEL  (full inventory)
# ============================================================
#
# Phase 17 enumerates the host completely - system, accounts, network,
# services, drivers, processes, software, persistence, security products,
# certificates, devices and credential-bearing locations - into tables.
# Nothing is sampled: every row is kept. The tables are rendered in the HTML
# report and exported to enumeration.json, enumeration.txt and one CSV per
# table. Values that can carry secrets (command lines, environment, task
# arguments) pass through Protect-Secret; credential stores are reported by
# presence and size only, never by content.

$script:Inventory    = New-Object System.Collections.ArrayList
$script:CompanyCache = @{}

function Format-InvCell {
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [datetime]) {
        if ($Value.Year -lt 1980) { return '' }
        return $Value.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Value -is [bool]) { if ($Value) { return 'Yes' } else { return 'No' } }
    if ($Value -is [double] -or $Value -is [single] -or $Value -is [decimal]) {
        return $Value.ToString('0.##', [Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Value -is [array]) { return ((@($Value) | ForEach-Object { Format-InvCell $_ }) -join ', ') }
    try { return ("$Value").Trim() } catch { return '' }
}

function ConvertFrom-WmiDate {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value }
    try { return [Management.ManagementDateTimeConverter]::ToDateTime("$Value") } catch { return $null }
}

function ConvertFrom-SystemTime {
    # 16-byte SYSTEMTIME blobs (NetworkList profiles).
    param($Bytes)
    try {
        $b = [byte[]]$Bytes
        if ($b.Length -lt 14) { return $null }
        return New-Object DateTime ([BitConverter]::ToUInt16($b, 0)), ([BitConverter]::ToUInt16($b, 2)), ([BitConverter]::ToUInt16($b, 6)),
                                   ([BitConverter]::ToUInt16($b, 8)), ([BitConverter]::ToUInt16($b, 10)), ([BitConverter]::ToUInt16($b, 12))
    } catch { return $null }
}

function Format-GB {
    param($Bytes)
    if ($null -eq $Bytes -or "$Bytes" -eq '') { return '' }
    return ([double]$Bytes / 1GB).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)
}

function Get-ImagePath {
    # Executable path from a service / driver ImagePath or a command line.
    param([string]$CommandLine)
    if (-not $CommandLine) { return '' }
    $c = $CommandLine.Trim()
    if ($c.StartsWith('"')) {
        $e = $c.IndexOf('"', 1)
        if ($e -gt 1) { $c = $c.Substring(1, $e - 1) }
    } elseif ($c -match '^(.+?\.(exe|sys|dll))(\s|$)') { $c = $matches[1] }
    $c = $c -replace '^\\\?\?\\', ''
    if ($c -match '^(?i)\\SystemRoot\\(.*)$') { $c = Join-Path $env:SystemRoot $matches[1] }
    elseif ($c -match '^(?i)system32\\') { $c = Join-Path $env:SystemRoot $c }
    return [Environment]::ExpandEnvironmentVariables($c)
}

function Get-FileCompany {
    param([string]$Path)
    if (-not $Path) { return '' }
    if ($script:CompanyCache.ContainsKey($Path)) { return $script:CompanyCache[$Path] }
    $co = ''
    try { if (Test-Path -LiteralPath $Path) { $co = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path).CompanyName } } catch { }
    $script:CompanyCache[$Path] = ("$co").Trim()
    return $script:CompanyCache[$Path]
}

function Get-RegTree {
    # reg.exe query /s parsed into key -> @{ value = data }. reg.exe takes an
    # explicit /reg:64 view, so a 32-bit host (-Relaunch32) still reads the
    # 64-bit hive.
    param([string]$Key, [string]$View)
    $map = @{}
    $a = @('query', $Key, '/s')
    if ($View) { $a += ('/reg:' + $View) }
    $cur = $null
    foreach ($line in @(& reg.exe @a 2>$null)) {
        $l = "$line"
        if ($l -match '^HKEY_') { $cur = $l.Trim(); if (-not $map.ContainsKey($cur)) { $map[$cur] = @{} }; continue }
        if ($cur -and $l -match '^\s{4}(.+?)\s{4}(REG_[A-Z_]+)(\s{4}(.*))?$') { $map[$cur][$matches[1]] = "$($matches[4])" }
    }
    return $map
}

function Add-InventoryTable {
    # Runs one collector into its own table. The collector receives an
    # ArrayList and adds one array per row; a failing collector costs only its
    # own table, and the error is shown in the report.
    param([string]$Group, [string]$Title, [string[]]$Columns, [scriptblock]$Collect, [int[]]$SortBy = @(), [string]$Note = '')
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $raw = New-Object System.Collections.ArrayList
    $err = ''
    try { & $Collect $raw } catch { $err = $_.Exception.Message }
    $rows = New-Object System.Collections.ArrayList
    foreach ($r in $raw) {
        if ($null -eq $r) { continue }
        $cells = @($r)
        $vals = New-Object string[] $Columns.Count
        for ($i = 0; $i -lt $Columns.Count; $i++) {
            $cv = ''
            if ($i -lt $cells.Count) { try { $cv = Format-InvCell $cells[$i] } catch { $cv = '' } }
            $vals[$i] = $cv
        }
        $null = $rows.Add($vals)
    }
    $arr = $rows.ToArray()
    if ($SortBy.Count -and $arr.Length -gt 1) {
        $keys = New-Object string[] $arr.Length
        for ($i = 0; $i -lt $arr.Length; $i++) {
            $k = @()
            foreach ($c in $SortBy) { $k += $arr[$i][$c] }
            $keys[$i] = ($k -join [char]1).ToLowerInvariant()
        }
        [Array]::Sort($keys, $arr)
    }
    $null = $script:Inventory.Add((New-Record @('Group', 'Title', 'Columns', 'Rows', 'Note', 'Error') @($Group, $Title, $Columns, $arr, $Note, $err)))
    $msg = '  {0,-52} {1,6} row(s) {2,6:N1}s' -f $Title, $arr.Length, $sw.Elapsed.TotalSeconds
    if ($err) { Write-Log ($msg + '  collector error: ' + $err) 'WARNING' } else { Write-Log $msg }
}

function Export-Inventory {
    # enumeration.txt (every table, fixed-width), enumeration.json and one CSV
    # per table under enumeration\.
    param([string]$Dir)
    if ($script:Inventory.Count -eq 0) { return }
    $csvDir = Join-Path $Dir 'enumeration'
    $null = New-Item -ItemType Directory -Path $csvDir -Force -ErrorAction SilentlyContinue
    $txt = New-Object System.Text.StringBuilder
    $json = New-Object System.Collections.ArrayList
    $n = 0
    foreach ($tb in $script:Inventory) {
        $n++
        $slug = '{0:D2}-{1}' -f $n, (($tb.Title -replace '[^A-Za-z0-9]+', '-').Trim('-').ToLower())
        $objs = New-Object System.Collections.ArrayList
        foreach ($r in $tb.Rows) { $null = $objs.Add((New-Record $tb.Columns $r)) }
        if ($objs.Count) { $objs | Export-Csv -Path (Join-Path $csvDir "$slug.csv") -NoTypeInformation -Encoding UTF8 }
        $null = $txt.AppendLine(('==== {0} / {1}  ({2} rows) ====' -f $tb.Group, $tb.Title, $objs.Count))
        if ($tb.Note) { $null = $txt.AppendLine('Note: ' + $tb.Note) }
        if ($tb.Error) { $null = $txt.AppendLine('Collector error: ' + $tb.Error) }
        if ($objs.Count) { $null = $txt.AppendLine((($objs | Format-Table -AutoSize -Wrap | Out-String -Width 4096).TrimEnd())) }
        $null = $txt.AppendLine('')
        $null = $json.Add((New-Record @('group', 'title', 'note', 'error', 'rows') @($tb.Group, $tb.Title, $tb.Note, $tb.Error, $objs.ToArray())))
    }
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText((Join-Path $Dir 'enumeration.txt'), $txt.ToString(), $utf8)
    if (Test-Cmd 'ConvertTo-Json') {
        $doc = New-Record @('tool', 'version', 'host', 'generated', 'tables') @($script:ToolName, $script:ToolVersion, $env:COMPUTERNAME, (Get-Date -Format 's'), $json.ToArray())
        [IO.File]::WriteAllText((Join-Path $Dir 'enumeration.json'), ($doc | ConvertTo-Json -Depth 6), $utf8)
    }
}

# ============================================================
#  PHASE 17 : HOST ENUMERATION
# ============================================================
Invoke-Phase 17 'HOST ENUMERATION (full inventory)' {
    $adminNote = if ($script:IsAdmin) { '' } else { 'Not elevated: this table can be incomplete. Re-run as administrator for the full view.' }
    $svcAll  = @(Get-Wmi 'Win32_Service' | Where-Object { $_ })
    $procAll = @(Get-Wmi 'Win32_Process' | Where-Object { $_ })
    $procById = @{}
    foreach ($p in $procAll) { $procById[[int]$p.ProcessId] = $p }
    $nicAll = @(Get-Wmi 'Win32_NetworkAdapterConfiguration' 'IPEnabled=TRUE' | Where-Object { $_ })
    $profRoot = if ($env:PUBLIC) { Split-Path $env:PUBLIC -Parent } else { Join-Path $env:SystemDrive 'Users' }
    $profiles = @(Get-ChildItem -LiteralPath $profRoot -Force -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer -and $_.Name -notmatch '^(Public|Default|Default User|All Users)$' })

    # ------------------------------------------------------------
    Write-SubBanner 'System'
    # ------------------------------------------------------------
    Add-InventoryTable 'System' 'Host summary' @('Property', 'Value') {
        param($T)
        $os = Get-OsInfo
        $cs = Get-CsInfo
        $bios = @(Get-Wmi 'Win32_BIOS')[0]
        $cpus = @(Get-Wmi 'Win32_Processor' | Where-Object { $_ })
        $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $roles = @('Standalone workstation', 'Member workstation', 'Standalone server', 'Member server', 'Backup domain controller', 'Primary domain controller')
        $boot = ConvertFrom-WmiDate $os.LastBootUpTime
        $ubr = Get-RegValue $cv 'UBR'
        $dg = @(Get-WmiNs 'root\Microsoft\Windows\DeviceGuard' 'Win32_DeviceGuard')[0]
        $mp = $null
        if (Test-Cmd 'Get-MpComputerStatus') { try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { } }
        $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
        $rdpOn = ((Get-RegValue $ts 'fDenyTSConnections') -eq 0)
        $rdpPort = Get-RegValue "$ts\WinStations\RDP-Tcp" 'PortNumber'
        $nla = Get-RegValue "$ts\WinStations\RDP-Tcp" 'UserAuthentication'
        $svcState = { param($n) $s = $svcAll | Where-Object { $_.Name -eq $n } | Select-Object -First 1; if ($s) { '{0} ({1})' -f $s.State, $s.StartMode } else { 'not installed' } }
        $wu = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'WUServer'
        $sbe = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
        $sac = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' 'VerifiedAndReputablePolicyState'
        $tz = ''
        try { $tz = [TimeZoneInfo]::Local.DisplayName } catch { $tz = [TimeZone]::CurrentTimeZone.StandardName }
        $vbs = 'not reported'; $vbsSvc = ''; $umci = 'not reported'
        if ($dg) {
            $vbs = switch ([int]$dg.VirtualizationBasedSecurityStatus) { 0 { 'Off' } 1 { 'Configured, not running' } 2 { 'Running' } default { "$($dg.VirtualizationBasedSecurityStatus)" } }
            $vbsSvc = (@($dg.SecurityServicesRunning) | ForEach-Object {
                switch ([int]$_) { 1 { 'Credential Guard' } 2 { 'HVCI (memory integrity)' } 3 { 'System Guard Secure Launch' } 4 { 'SMM firmware measurement' } default { } } }) -join ', '
            if ($null -ne $dg.UsermodeCodeIntegrityPolicyEnforcementStatus) {
                $umci = switch ([int]$dg.UsermodeCodeIntegrityPolicyEnforcementStatus) { 0 { 'Off' } 1 { 'Audit' } 2 { 'Enforced' } default { '' } }
            }
        }
        $rows = @(
            @('Hostname', $env:COMPUTERNAME),
            @('Domain / workgroup', $cs.Domain),
            @('Domain role', $(if ($null -ne $cs.DomainRole) { $roles[[int]$cs.DomainRole] } else { '' })),
            @('Logon server', $env:LOGONSERVER),
            @('Operating system', $os.Caption),
            @('Product name', (Get-RegValue $cv 'ProductName')),
            @('Edition', (Get-RegValue $cv 'EditionID')),
            @('Installation type', (Get-RegValue $cv 'InstallationType')),
            @('Release', ('{0} {1}' -f (Get-RegValue $cv 'DisplayVersion'), (Get-RegValue $cv 'ReleaseId')).Trim()),
            @('Version / build', ('{0} (build {1}{2})' -f $os.Version, $os.BuildNumber, $(if ($null -ne $ubr) { ".$ubr" } else { '' }))),
            @('Architecture', $os.OSArchitecture),
            @('Installed', (ConvertFrom-WmiDate $os.InstallDate)),
            @('Last boot', $boot),
            @('Uptime', $(if ($boot) { $u = (Get-Date) - $boot; '{0}d {1}h {2}m' -f $u.Days, $u.Hours, $u.Minutes } else { '' })),
            @('UI culture', [Globalization.CultureInfo]::InstalledUICulture.Name),
            @('Time zone', $tz),
            @('Manufacturer / model', ('{0} / {1}' -f $cs.Manufacturer, $cs.Model)),
            @('BIOS', ('{0} {1} ({2})' -f $bios.Manufacturer, $bios.SMBIOSBIOSVersion, (Format-InvCell (ConvertFrom-WmiDate $bios.ReleaseDate)))),
            @('Serial number', $bios.SerialNumber),
            @('Firmware', $(if ($env:firmware_type) { $env:firmware_type } else { 'not reported' })),
            @('Secure Boot', $(if ($sbe -eq 1) { 'On' } elseif ($sbe -eq 0) { 'Off' } else { 'not reported' })),
            @('Processor', (($cpus | ForEach-Object { "$($_.Name)".Trim() }) -join '; ')),
            @('Cores / logical processors', ('{0} / {1}' -f ($cpus | Measure-Object NumberOfCores -Sum).Sum, ($cpus | Measure-Object NumberOfLogicalProcessors -Sum).Sum)),
            @('Memory (GB)', (Format-GB $cs.TotalPhysicalMemory)),
            @('Virtualization-based security', $vbs),
            @('VBS services running', $vbsSvc),
            @('WDAC user-mode code integrity', $umci),
            @('Smart App Control', $(switch ($sac) { 0 { 'Off' } 1 { 'On' } 2 { 'Evaluation' } default { 'not reported' } })),
            @('Remote Desktop', ('{0}, port {1}, NLA {2}' -f $(if ($rdpOn) { 'Enabled' } else { 'Disabled' }), $rdpPort, $(if ($nla -eq 1) { 'on' } else { 'off' }))),
            @('WinRM service', (& $svcState 'WinRM')),
            @('Remote Registry service', (& $svcState 'RemoteRegistry')),
            @('OpenSSH server', (& $svcState 'sshd')),
            @('Windows Update source', $(if ($wu) { "WSUS: $wu" } else { 'Microsoft Update (no WSUS policy)' })),
            @('Microsoft Defender', $(if ($mp) { 'AV {0}, real-time {1}, tamper protection {2}, signatures {3}' -f $mp.AntivirusEnabled, $mp.RealTimeProtectionEnabled, $mp.IsTamperProtected, (Format-InvCell $mp.AntivirusSignatureLastUpdated) } else { 'not reported' })),
            @('PowerShell', ('{0} ({1}, {2} language mode)' -f $PSVersionTable.PSVersion, $(if ([IntPtr]::Size -eq 8) { '64-bit' } else { '32-bit' }), $ExecutionContext.SessionState.LanguageMode)),
            @('CLR', "$($PSVersionTable.CLRVersion)"),
            @('Execution policy (effective)', "$(try { Get-ExecutionPolicy } catch { '' })"),
            @('Assessed as', ('{0}\{1}{2}' -f $env:USERDOMAIN, $env:USERNAME, $(if ($script:IsAdmin) { ' (elevated)' } else { ' (not elevated)' })))
        )
        foreach ($r in $rows) { $null = $T.Add($r) }
    }

    Add-InventoryTable 'System' 'Storage volumes' @('Drive', 'Label', 'Type', 'File system', 'Size (GB)', 'Free (GB)', 'BitLocker', 'Network path') {
        param($T)
        $bl = @{}
        foreach ($v in @(Get-WmiNs 'root\CIMV2\Security\MicrosoftVolumeEncryption' 'Win32_EncryptableVolume')) {
            if ($v) { $bl["$($v.DriveLetter)"] = $v.ProtectionStatus }
        }
        foreach ($d in @(Get-Wmi 'Win32_LogicalDisk' | Where-Object { $_ })) {
            $type = switch ([int]$d.DriveType) { 2 { 'Removable' } 3 { 'Fixed' } 4 { 'Network' } 5 { 'Optical' } 6 { 'RAM disk' } default { 'Unknown' } }
            $b = if ($bl.ContainsKey("$($d.DeviceID)")) { switch ([int]$bl["$($d.DeviceID)"]) { 0 { 'Protection off' } 1 { 'Protection on' } default { 'Unknown' } } }
                 elseif ($script:IsAdmin) { 'Not encrypted / not encryptable' } else { 'n/a (needs elevation)' }
            $null = $T.Add(@($d.DeviceID, $d.VolumeName, $type, $d.FileSystem, (Format-GB $d.Size), (Format-GB $d.FreeSpace), $b, $d.ProviderName))
        }
    } -SortBy @(0)

    Add-InventoryTable 'System' 'Installed updates (hotfixes)' @('HotFix ID', 'Description', 'Installed on', 'Installed by') {
        param($T)
        foreach ($h in @(Get-Wmi 'Win32_QuickFixEngineering' | Where-Object { $_ })) {
            $null = $T.Add(@($h.HotFixID, $h.Description, $h.InstalledOn, $h.InstalledBy))
        }
    } -SortBy @(0)

    Add-InventoryTable 'System' 'Installed software' @('Name', 'Version', 'Publisher', 'Installed', 'Scope', 'Install location') {
        param($T)
        $seen = @{}
        $addEntries = {
            param($Entries, [string]$Scope)
            foreach ($e in $Entries) {
                if ($null -eq $e) { continue }
                $name = "$($e.DisplayName)".Trim()
                if (-not $name) { continue }
                if ("$($e.SystemComponent)" -match '^(1|0x1)$') { continue }
                $ver = "$($e.DisplayVersion)".Trim()
                $key = "$name|$ver|$Scope"
                if ($seen.ContainsKey($key)) { continue }
                $seen[$key] = 1
                $d = "$($e.InstallDate)".Trim()
                if ($d -match '^(\d{4})(\d{2})(\d{2})$') { $d = '{0}-{1}-{2}' -f $matches[1], $matches[2], $matches[3] }
                $null = $T.Add(@($name, $ver, "$($e.Publisher)", $d, $Scope, "$($e.InstallLocation)"))
            }
        }
        $un = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
        $os64 = ([IntPtr]::Size -eq 8) -or [bool]$env:PROCESSOR_ARCHITEW6432
        if ([IntPtr]::Size -eq 8) {
            & $addEntries @(Get-ItemProperty "HKLM:\$un\*" -ErrorAction SilentlyContinue) 'Machine (64-bit)'
            & $addEntries @(Get-ItemProperty "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue) 'Machine (32-bit)'
        } elseif ($os64) {
            # 32-bit host on a 64-bit OS: the provider sees the 32-bit view only.
            & $addEntries @(Get-ItemProperty "HKLM:\$un\*" -ErrorAction SilentlyContinue) 'Machine (32-bit)'
            $tree = Get-RegTree "HKLM\$un" '64'
            & $addEntries @($tree.Values) 'Machine (64-bit)'
        } else {
            & $addEntries @(Get-ItemProperty "HKLM:\$un\*" -ErrorAction SilentlyContinue) 'Machine'
        }
        & $addEntries @(Get-ItemProperty "HKCU:\$un\*" -ErrorAction SilentlyContinue) 'Current user'
    } -SortBy @(0)

    Add-InventoryTable 'System' 'Enabled Windows optional features' @('Feature', 'Caption') {
        param($T)
        foreach ($f in @(Get-Wmi 'Win32_OptionalFeature' 'InstallState=1' | Where-Object { $_ })) { $null = $T.Add(@($f.Name, $f.Caption)) }
    } -SortBy @(0)

    Add-InventoryTable 'System' 'PowerShell and .NET runtimes' @('Component', 'Version / setting', 'Location') {
        param($T)
        $e1 = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine' 'PowerShellVersion'
        if ($e1) { $null = $T.Add(@('Windows PowerShell engine (1/2.0 key)', $e1, 'HKLM\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine')) }
        $e3 = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\PowerShell\3\PowerShellEngine' 'PowerShellVersion'
        if ($e3) { $null = $T.Add(@('Windows PowerShell engine (3.0+ key)', $e3, 'HKLM\SOFTWARE\Microsoft\PowerShell\3\PowerShellEngine')) }
        foreach ($d in @(Get-ChildItem (Join-Path $env:ProgramFiles 'PowerShell') -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer })) {
            $exe = Join-Path $d.FullName 'pwsh.exe'
            if (Test-Path -LiteralPath $exe) { $null = $T.Add(@('PowerShell 7+', (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion, $exe)) }
        }
        foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP' -ErrorAction SilentlyContinue)) {
            if ($k.PSChildName -notmatch '^v') { continue }
            $v = Get-RegValue $k.PSPath 'Version'
            if ($v) { $null = $T.Add(@(".NET Framework $($k.PSChildName)", $v, $k.Name)) }
            foreach ($s in @(Get-ChildItem $k.PSPath -ErrorAction SilentlyContinue)) {
                $sv = Get-RegValue $s.PSPath 'Version'
                $rel = Get-RegValue $s.PSPath 'Release'
                if ($sv) { $null = $T.Add(@((".NET Framework {0}\{1}" -f $k.PSChildName, $s.PSChildName), $(if ($rel) { "$sv (release $rel)" } else { $sv }), $s.Name)) }
            }
        }
        try { foreach ($p in @(Get-ExecutionPolicy -List)) { $null = $T.Add(@("Execution policy: $($p.Scope)", "$($p.ExecutionPolicy)", '')) } } catch { }
    }

    Add-InventoryTable 'System' 'Applied Group Policy objects (computer)' @('GPO', 'Link', 'Path') {
        param($T)
        foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\GPO-List' -ErrorAction SilentlyContinue)) {
            $p = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
            if ($p) { $null = $T.Add(@($p.DisplayName, $p.Link, $p.FileSysPath)) }
        }
    }

    # ------------------------------------------------------------
    Write-SubBanner 'Accounts'
    # ------------------------------------------------------------
    Add-InventoryTable 'Accounts' 'Local users' @('User', 'Enabled', 'Password required', 'Password expires', 'Locked out', 'Last logon', 'Password age (days)', 'Bad password count', 'SID', 'Full name', 'Description') {
        param($T)
        $c = [ADSI]("WinNT://$env:COMPUTERNAME,computer")
        $ch = $c.psbase.Children
        $null = $ch.SchemaFilter.Add('user')
        foreach ($u in $ch) {
            $flags = 0;  try { $flags = [int]$u.UserFlags.Value } catch { }
            # An account that never logged on has no LastLogin in the ADSI
            # cache; .Value then yields a method object, not a date.
            $last = 'Never'; try { $lv = $u.LastLogin.Value; if ($lv -is [datetime]) { $last = $lv } } catch { }
            $age = '';   try { $age = [Math]::Floor([double]$u.PasswordAge.Value / 86400) } catch { }
            $bad = '';   try { $bad = $u.BadPasswordAttempts.Value } catch { }
            $sid = '';   try { $sid = (New-Object Security.Principal.SecurityIdentifier($u.objectSid.Value, 0)).Value } catch { }
            $full = '';  try { $full = "$($u.FullName.Value)" } catch { }
            $desc = '';  try { $desc = "$($u.Description.Value)" } catch { }
            $null = $T.Add(@("$($u.psbase.Name)", (-not ($flags -band 0x2)), (-not ($flags -band 0x20)), (-not ($flags -band 0x10000)),
                             [bool]($flags -band 0x10), $last, $age, $bad, $sid, $full, $desc))
        }
    } -SortBy @(0)

    Add-InventoryTable 'Accounts' 'Local groups and members' @('Group', 'Member', 'Class', 'Scope') {
        param($T)
        $c = [ADSI]("WinNT://$env:COMPUTERNAME,computer")
        $ch = $c.psbase.Children
        $null = $ch.SchemaFilter.Add('group')
        foreach ($g in $ch) {
            $gn = "$($g.psbase.Name)"
            $mem = @()
            try { $mem = @($g.psbase.Invoke('Members')) } catch { }
            if ($mem.Count -eq 0) { $null = $T.Add(@($gn, '(no members)', '', '')); continue }
            foreach ($m in $mem) {
                $path = ''; $cls = ''
                try { $path = "$($m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null))" } catch { }
                try { $cls = "$($m.GetType().InvokeMember('Class', 'GetProperty', $null, $m, $null))" } catch { }
                $parts = @(($path -replace '^WinNT://', '') -split '/')
                if ($parts.Count -ge 3) { $name = $parts[$parts.Count - 2] + '\' + $parts[$parts.Count - 1]; $scope = 'local' }
                elseif ($parts.Count -eq 1) { $name = $parts[0]; $scope = $(if ($name -match '^S-1-') { 'unresolved SID' } else { '' }) }
                else {
                    $name = $parts[0] + '\' + $parts[1]
                    $scope = $(if ($parts[0] -match '^(NT AUTHORITY|NT SERVICE|BUILTIN|NT VIRTUAL MACHINE|IIS APPPOOL|Window Manager|Font Driver Host)$') { 'well-known' } else { 'domain / other' })
                }
                $null = $T.Add(@($gn, $name, $cls, $scope))
            }
        }
    } -SortBy @(0, 1)

    Add-InventoryTable 'Accounts' 'User profiles' @('Account', 'SID', 'Profile path', 'Last used', 'Loaded', 'Special') {
        param($T)
        foreach ($p in @(Get-Wmi 'Win32_UserProfile' | Where-Object { $_ })) {
            $n = '(unresolved)'
            try { $n = (New-Object Security.Principal.SecurityIdentifier($p.SID)).Translate([Security.Principal.NTAccount]).Value } catch { }
            $null = $T.Add(@($n, $p.SID, $p.LocalPath, (ConvertFrom-WmiDate $p.LastUseTime), $p.Loaded, $p.Special))
        }
    } -SortBy @(2)

    Add-InventoryTable 'Accounts' 'Stored credentials (Credential Manager, current user)' @('Target', 'Kind') {
        param($T)
        foreach ($line in @(& cmdkey.exe /list 2>$null)) {
            # The label text is localised; the target spec after it is not.
            if ("$line" -match ':\s+(([A-Za-z]+):(target|interactive|batch)=.+)$') { $null = $T.Add(@($matches[1].Trim(), $matches[2])) }
        }
    }

    # ------------------------------------------------------------
    Write-SubBanner 'Network'
    # ------------------------------------------------------------
    Add-InventoryTable 'Network' 'Network adapters' @('Adapter', 'MAC', 'IP addresses', 'Subnets', 'Gateway', 'DNS servers', 'DNS suffix', 'DHCP', 'DHCP server', 'NetBIOS over TCP/IP', 'Index') {
        param($T)
        foreach ($n in $nicAll) {
            $nb = switch ([int]$n.TcpipNetbiosOptions) { 0 { 'Default (DHCP)' } 1 { 'Enabled' } 2 { 'Disabled' } default { "$($n.TcpipNetbiosOptions)" } }
            $null = $T.Add(@($n.Description, $n.MACAddress, @($n.IPAddress), @($n.IPSubnet), @($n.DefaultIPGateway), @($n.DNSServerSearchOrder),
                             $n.DNSDomain, $n.DHCPEnabled, $n.DHCPServer, $nb, $n.InterfaceIndex))
        }
    }

    $netstat = @()
    try { $netstat = @(& netstat.exe -ano 2>$null) } catch { }
    $nsRows = @()
    foreach ($line in $netstat) {
        # State text is localised; listening TCP is recognised by its 0:0 remote end.
        if ("$line".Trim() -notmatch '^(TCP|UDP)\s+(\S+)\s+(\S+)\s+(?:(\S+)\s+)?(\d+)$') { continue }
        $loc = $matches[2]; $i = $loc.LastIndexOf(':')
        $procId = [int]$matches[5]
        $pr = $procById[$procId]
        $nsRows += , @($matches[1], $loc.Substring(0, $i), $loc.Substring($i + 1), $matches[3], "$($matches[4])", $procId,
                       $(if ($pr) { $pr.Name } elseif ($procId -eq 4) { 'System' } else { '' }), $(if ($pr) { $pr.ExecutablePath } else { '' }))
    }
    Add-InventoryTable 'Network' 'Listening ports' @('Protocol', 'Local address', 'Port', 'PID', 'Process', 'Path') {
        param($T)
        foreach ($r in $nsRows) {
            if ($r[0] -eq 'UDP' -or $r[3] -eq '0.0.0.0:0' -or $r[3] -eq '[::]:0') { $null = $T.Add(@($r[0], $r[1], $r[2], $r[5], $r[6], $r[7])) }
        }
    } -SortBy @(0, 2)

    Add-InventoryTable 'Network' 'TCP connections' @('Local address', 'Local port', 'Remote', 'State', 'PID', 'Process') {
        param($T)
        foreach ($r in $nsRows) {
            if ($r[0] -eq 'TCP' -and $r[3] -ne '0.0.0.0:0' -and $r[3] -ne '[::]:0') { $null = $T.Add(@($r[1], $r[2], $r[3], $r[4], $r[5], $r[6])) }
        }
    } -SortBy @(5, 2)

    Add-InventoryTable 'Network' 'IPv4 routes' @('Destination', 'Mask', 'Next hop', 'Interface', 'Metric') {
        param($T)
        $ifName = @{}
        foreach ($n in $nicAll) { $ifName["$($n.InterfaceIndex)"] = $n.Description }
        foreach ($r in @(Get-Wmi 'Win32_IP4RouteTable' | Where-Object { $_ })) {
            $ifn = $ifName["$($r.InterfaceIndex)"]
            if (-not $ifn) { $ifn = "if $($r.InterfaceIndex)" }
            $null = $T.Add(@($r.Destination, $r.Mask, $r.NextHop, $ifn, $r.Metric1))
        }
    }

    Add-InventoryTable 'Network' 'ARP cache' @('Interface', 'IP address', 'MAC address', 'Type') {
        param($T)
        $if = ''
        foreach ($line in @(& arp.exe -a 2>$null)) {
            $l = "$line"
            if ($l -match '^\S.*?(\d{1,3}(\.\d{1,3}){3})\s+---') { $if = $matches[1]; continue }
            if ($l -match '^\s+(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\S+)') { $null = $T.Add(@($if, $matches[1], $matches[2], $matches[3])) }
        }
    }

    Add-InventoryTable 'Network' 'Hosts file entries' @('Address', 'Names') {
        param($T)
        $hf = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
        foreach ($line in @(Get-Content -LiteralPath $hf -ErrorAction SilentlyContinue)) {
            $l = ("$line" -replace '#.*$', '').Trim()
            if ($l -match '^(\S+)\s+(.+)$') { $null = $T.Add(@($matches[1], $matches[2].Trim())) }
        }
    }

    Add-InventoryTable 'Network' 'SMB shares' @('Share', 'Path', 'Type', 'Description') {
        param($T)
        foreach ($s in @(Get-Wmi 'Win32_Share' | Where-Object { $_ })) {
            $st = [int64]$s.Type
            $kind = switch ($st % 2147483648) { 0 { 'Disk' } 1 { 'Print queue' } 2 { 'Device' } 3 { 'IPC' } default { "$st" } }
            if ($st -ge 2147483648) { $kind += ' (administrative)' }
            $null = $T.Add(@($s.Name, $s.Path, $kind, $s.Description))
        }
    } -SortBy @(0)

    Add-InventoryTable 'Network' 'Mapped drives and network connections' @('Local', 'Remote', 'State', 'User', 'Persistent') {
        param($T)
        foreach ($c in @(Get-Wmi 'Win32_NetworkConnection' | Where-Object { $_ })) { $null = $T.Add(@($c.LocalName, $c.RemoteName, $c.ConnectionState, $c.UserName, $c.Persistent)) }
    }

    Add-InventoryTable 'Network' 'Known networks (network list profiles)' @('Profile', 'Type', 'Category', 'First connected', 'Last connected', 'Description') {
        param($T)
        foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles' -ErrorAction SilentlyContinue)) {
            $p = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
            if (-not $p) { continue }
            $cat = switch ([int]$p.Category) { 0 { 'Public' } 1 { 'Private' } 2 { 'Domain' } default { "$($p.Category)" } }
            $typ = switch ([int]$p.NameType) { 6 { 'Wired' } 71 { 'Wireless' } 23 { 'VPN' } 243 { 'Mobile broadband' } default { "$($p.NameType)" } }
            $null = $T.Add(@($p.ProfileName, $typ, $cat, (ConvertFrom-SystemTime $p.DateCreated), (ConvertFrom-SystemTime $p.DateLastConnected), $p.Description))
        }
    } -SortBy @(0) -Note $adminNote

    Add-InventoryTable 'Network' 'Proxy configuration' @('Scope', 'Setting', 'Value') {
        param($T)
        foreach ($line in @(& netsh.exe winhttp show proxy 2>$null)) {
            $l = "$line".Trim()
            if ($l -and $l -notmatch '^-+$') { $null = $T.Add(@('WinHTTP (machine)', 'netsh winhttp', $l)) }
        }
        $is = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        foreach ($n in @('ProxyEnable', 'ProxyServer', 'ProxyOverride', 'AutoConfigURL', 'AutoDetect')) {
            $v = Get-RegValue $is $n
            if ($null -ne $v) { $null = $T.Add(@('WinINet (current user)', $n, "$v")) }
        }
        $pp = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' 'ProxySettingsPerUser'
        if ($null -ne $pp) { $null = $T.Add(@('Policy (machine)', 'ProxySettingsPerUser', "$pp")) }
        foreach ($n in @('HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'ALL_PROXY')) {
            $v = [Environment]::GetEnvironmentVariable($n)
            if ($v) { $null = $T.Add(@('Environment', $n, (Protect-Secret $v))) }
        }
    }

    Add-InventoryTable 'Network' 'Firewall rules (enabled)' @('Rule', 'Direction', 'Action', 'Program / service', 'Protocol', 'Local ports', 'Remote addresses', 'Remote ports', 'Profiles', 'Group') {
        param($T)
        $fw = New-Object -ComObject HNetCfg.FwPolicy2
        foreach ($r in $fw.Rules) {
            if (-not $r.Enabled) { continue }
            $prot = switch ([int]$r.Protocol) { 6 { 'TCP' } 17 { 'UDP' } 1 { 'ICMPv4' } 58 { 'ICMPv6' } 256 { 'Any' } default { "$($r.Protocol)" } }
            $pm = [int]$r.Profiles
            $prof = if ($pm -eq 2147483647) { 'All' } else { (@(@(1, 'Domain'), @(2, 'Private'), @(4, 'Public')) | Where-Object { $pm -band $_[0] } | ForEach-Object { $_[1] }) -join ', ' }
            $prog = "$($r.ApplicationName)"
            if ($r.ServiceName) { $prog = ('{0} [service {1}]' -f $prog, $r.ServiceName).Trim() }
            $null = $T.Add(@($r.Name, $(if ($r.Direction -eq 1) { 'In' } else { 'Out' }), $(if ($r.Action -eq 1) { 'Allow' } else { 'Block' }),
                             $prog, $prot, $r.LocalPorts, $r.RemoteAddresses, $r.RemotePorts, $prof, $r.Grouping))
        }
    } -SortBy @(1, 2, 0)

    # ------------------------------------------------------------
    Write-SubBanner 'Services and processes'
    # ------------------------------------------------------------
    Add-InventoryTable 'Services & processes' 'Services' @('Service', 'Display name', 'Start mode', 'State', 'Account', 'Binary path', 'Company') {
        param($T)
        foreach ($s in $svcAll) {
            $null = $T.Add(@($s.Name, $s.DisplayName, $s.StartMode, $s.State, $s.StartName, $s.PathName, (Get-FileCompany (Get-ImagePath "$($s.PathName)"))))
        }
    } -SortBy @(0)

    Add-InventoryTable 'Services & processes' 'Kernel drivers' @('Driver', 'Display name', 'Start mode', 'State', 'Path', 'Company') {
        param($T)
        foreach ($d in @(Get-Wmi 'Win32_SystemDriver' | Where-Object { $_ })) {
            $p = Get-ImagePath "$($d.PathName)"
            $null = $T.Add(@($d.Name, $d.DisplayName, $d.StartMode, $d.State, $p, (Get-FileCompany $p)))
        }
    } -SortBy @(0)

    Add-InventoryTable 'Services & processes' 'Running processes' @('Process', 'PID', 'Parent PID', 'Path', 'Command line', 'Company') {
        param($T)
        foreach ($p in $procAll) {
            $null = $T.Add(@($p.Name, $p.ProcessId, $p.ParentProcessId, $p.ExecutablePath, (Protect-Secret "$($p.CommandLine)"), (Get-FileCompany "$($p.ExecutablePath)")))
        }
    } -SortBy @(0) -Note $adminNote

    Add-InventoryTable 'Services & processes' 'Scheduled tasks' @('Task', 'State', 'Run as', 'Action', 'Last run', 'Next run', 'Last result', 'Source') {
        param($T)
        $sch = New-Object -ComObject Schedule.Service
        $sch.Connect()
        $stack = New-Object System.Collections.Stack
        $stack.Push($sch.GetFolder('\'))
        while ($stack.Count) {
            $f = $stack.Pop()
            try { foreach ($sub in @($f.GetFolders(0))) { $stack.Push($sub) } } catch { }
            $tasks = @()
            try { $tasks = @($f.GetTasks(1)) } catch { }
            foreach ($tk in $tasks) {
                $def = $tk.Definition
                $acts = @()
                foreach ($a in @($def.Actions)) {
                    if ($a.Type -eq 0) { $acts += (Protect-Secret ('{0} {1}' -f $a.Path, $a.Arguments).Trim()) }
                    elseif ($a.Type -eq 5) { $acts += "COM handler $($a.ClassId)" }
                    else { $acts += "action type $($a.Type)" }
                }
                $state = switch ([int]$tk.State) { 1 { 'Disabled' } 2 { 'Queued' } 3 { 'Ready' } 4 { 'Running' } default { 'Unknown' } }
                $runAs = "$($def.Principal.UserId)"
                if (-not $runAs) { $runAs = "$($def.Principal.GroupId)" }
                $null = $T.Add(@($tk.Path, $state, $runAs, ($acts -join ' | '), $tk.LastRunTime, $tk.NextRunTime, ('0x{0:X8}' -f ([int64]$tk.LastTaskResult -band 4294967295)),
                                 $(if ($tk.Path -like '\Microsoft\*') { 'Microsoft' } else { 'Custom / third-party' })))
            }
        }
    } -SortBy @(7, 0) -Note $adminNote

    # ------------------------------------------------------------
    Write-SubBanner 'Persistence'
    # ------------------------------------------------------------
    Add-InventoryTable 'Persistence' 'Autostart locations' @('Category', 'Location', 'Entry', 'Command / value') {
        param($T)
        $runKeys = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
        )
        foreach ($k in $runKeys) {
            foreach ($v in @(Get-RegValues $k)) { $null = $T.Add(@('Run key', ($k -replace ':', ''), $v.Name, (Protect-Secret "$($v.Value)"))) }
        }
        foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx')) {
            foreach ($sk in @(Get-ChildItem $k -ErrorAction SilentlyContinue)) {
                foreach ($v in @(Get-RegValues $sk.PSPath)) { $null = $T.Add(@('RunOnceEx', $sk.Name, $v.Name, "$($v.Value)")) }
            }
        }
        $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        foreach ($n in @('Shell', 'Userinit', 'Taskman', 'AppSetup', 'GinaDLL', 'System', 'VmApplet')) {
            $v = Get-RegValue $wl $n
            if ($null -ne $v -and "$v" -ne '') { $null = $T.Add(@('Winlogon', 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', $n, "$v")) }
        }
        $hs = Get-RegValue 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' 'Shell'
        if ($hs) { $null = $T.Add(@('Winlogon', 'HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon', 'Shell', "$hs")) }
        foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows')) {
            $ai = Get-RegValue $k 'AppInit_DLLs'
            if ($ai) { $null = $T.Add(@('AppInit_DLLs', ($k -replace ':', ''), ('AppInit_DLLs (LoadAppInit_DLLs={0})' -f (Get-RegValue $k 'LoadAppInit_DLLs')), "$ai")) }
        }
        foreach ($sk in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue)) {
            $p = Get-ItemProperty $sk.PSPath -ErrorAction SilentlyContinue
            if (-not $p) { continue }
            foreach ($n in @('Debugger', 'VerifierDlls', 'GlobalFlag')) {
                $v = $p.$n
                if ($null -ne $v -and "$v" -ne '' -and -not ($n -eq 'GlobalFlag' -and "$v" -eq '0')) { $null = $T.Add(@('Image File Execution Options', "IFEO\$($sk.PSChildName)", $n, "$v")) }
            }
        }
        foreach ($sk in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue)) {
            $v = Get-RegValue $sk.PSPath 'MonitorProcess'
            if ($v) { $null = $T.Add(@('SilentProcessExit', "SilentProcessExit\$($sk.PSChildName)", 'MonitorProcess', "$v")) }
        }
        $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        foreach ($n in @('Authentication Packages', 'Security Packages', 'Notification Packages')) {
            $v = Get-RegValue $lsa $n
            if ($null -ne $v) { $null = $T.Add(@('LSA packages', 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa', $n, ((@($v) | Where-Object { "$_" }) -join ', '))) }
        }
        $v = Get-RegValue "$lsa\OSConfig" 'Security Packages'
        if ($null -ne $v) { $null = $T.Add(@('LSA packages', 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig', 'Security Packages', ((@($v) | Where-Object { "$_" }) -join ', '))) }
        $v = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'BootExecute'
        if ($null -ne $v) { $null = $T.Add(@('Boot execute', 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager', 'BootExecute', ((@($v) | Where-Object { "$_" }) -join ', '))) }
        foreach ($sk in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors' -ErrorAction SilentlyContinue)) {
            $v = Get-RegValue $sk.PSPath 'Driver'
            if ($v) { $null = $T.Add(@('Print monitor', 'HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors', $sk.PSChildName, "$v")) }
        }
        foreach ($sk in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders' -ErrorAction SilentlyContinue)) {
            $v = Get-RegValue $sk.PSPath 'DllName'
            if ($v) { $null = $T.Add(@('Time provider', 'HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders', $sk.PSChildName, "$v")) }
        }
        foreach ($v in @(Get-RegValues 'HKLM:\SOFTWARE\Microsoft\NetSh')) { $null = $T.Add(@('Netsh helper', 'HKLM\SOFTWARE\Microsoft\NetSh', $v.Name, "$($v.Value)")) }
        foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Command Processor', 'HKCU:\Software\Microsoft\Command Processor')) {
            $v = Get-RegValue $k 'AutoRun'
            if ($v) { $null = $T.Add(@('cmd.exe AutoRun', ($k -replace ':', ''), 'AutoRun', "$v")) }
        }
        foreach ($sk in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components' -ErrorAction SilentlyContinue)) {
            $p = Get-ItemProperty $sk.PSPath -ErrorAction SilentlyContinue
            if ($p -and "$($p.StubPath)".Trim()) { $null = $T.Add(@('Active Setup', "Active Setup\$($sk.PSChildName)", "$($p.'(default)')", "$($p.StubPath)")) }
        }
        $folders = @(Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp')
        foreach ($u in $profiles) { $folders += (Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup') }
        $sh = $null
        try { $sh = New-Object -ComObject WScript.Shell } catch { }
        foreach ($f in $folders) {
            foreach ($i in @(Get-ChildItem -LiteralPath $f -Force -ErrorAction SilentlyContinue)) {
                if ($i.PSIsContainer -or $i.Name -eq 'desktop.ini') { continue }
                $target = $i.FullName
                if ($sh -and $i.Extension -eq '.lnk') { try { $lk = $sh.CreateShortcut($i.FullName); $target = ('{0} {1}' -f $lk.TargetPath, $lk.Arguments).Trim() } catch { } }
                $null = $T.Add(@('Startup folder', $f, $i.Name, $target))
            }
        }
    } -SortBy @(0, 1, 2)

    Add-InventoryTable 'Persistence' 'WMI event subscriptions' @('Type', 'Name', 'Detail') {
        param($T)
        foreach ($f in @(Get-WmiNs 'root\subscription' '__EventFilter')) { if ($f) { $null = $T.Add(@('Event filter', $f.Name, "$($f.Query)")) } }
        foreach ($c in @(Get-WmiNs 'root\subscription' '__EventConsumer')) {
            if (-not $c) { continue }
            $cls = "$($c.__CLASS)"
            if (-not $cls -and $c.CimClass) { $cls = "$($c.CimClass.CimClassName)" }
            $d = @($c.CommandLineTemplate, $c.ExecutablePath, $c.ScriptFileName, $c.ScriptText) | Where-Object { $_ }
            $null = $T.Add(@("Consumer ($cls)", $c.Name, (Protect-Secret (@($d) -join ' | '))))
        }
        foreach ($b in @(Get-WmiNs 'root\subscription' '__FilterToConsumerBinding')) { if ($b) { $null = $T.Add(@('Binding', '', ('{0} -> {1}' -f $b.Filter, $b.Consumer))) } }
    } -Note $adminNote

    # ------------------------------------------------------------
    Write-SubBanner 'Security'
    # ------------------------------------------------------------
    Add-InventoryTable 'Security' 'Security products and agents' @('Source', 'Product / setting', 'State', 'Path / detail') {
        param($T)
        foreach ($cls in @('AntiVirusProduct', 'AntiSpywareProduct', 'FirewallProduct')) {
            foreach ($p in @(Get-WmiNs 'root\SecurityCenter2' $cls)) {
                if (-not $p) { continue }
                $st = ''
                try {
                    $h = '{0:X6}' -f [int]$p.productState
                    $st = '{0}, {1}' -f $(if ($h.Substring(2, 2) -match '^1') { 'enabled' } else { 'disabled' }), $(if ($h.Substring(4, 2) -eq '00') { 'up to date' } else { 'out of date' })
                } catch { }
                $null = $T.Add(@("Security Center: $cls", $p.displayName, $st, $p.pathToSignedProductExe))
            }
        }
        if (Test-Cmd 'Get-MpComputerStatus') {
            try {
                $m = Get-MpComputerStatus -ErrorAction Stop
                foreach ($n in @('AMRunningMode', 'AMServiceEnabled', 'AntivirusEnabled', 'RealTimeProtectionEnabled', 'BehaviorMonitorEnabled', 'IoavProtectionEnabled',
                                 'OnAccessProtectionEnabled', 'IsTamperProtected', 'AMProductVersion', 'AMEngineVersion', 'AntivirusSignatureVersion',
                                 'AntivirusSignatureLastUpdated', 'QuickScanEndTime', 'FullScanEndTime')) {
                    if ($m.PSObject.Properties[$n]) { $null = $T.Add(@('Microsoft Defender', $n, $m.$n, '')) }
                }
            } catch { $null = $T.Add(@('Microsoft Defender', 'Get-MpComputerStatus', 'unavailable', $_.Exception.Message)) }
        }
        $agents = @(
            @('^sense$', 'Microsoft Defender for Endpoint'), @('^csfalconservice$', 'CrowdStrike Falcon'), @('^sentinelagent$', 'SentinelOne'),
            @('^cylancesvc$', 'Cylance'), @('^(cbdefense|carbonblack|cb)$', 'Carbon Black'), @('^cyveraservice$', 'Palo Alto Cortex XDR'),
            @('^xagt$', 'Trellix (FireEye) HX'), @('^taniumclient$', 'Tanium'), @('^elastic-(agent|endpoint)$', 'Elastic Agent / Defend'),
            @('^ekrn$', 'ESET'), @('^(savservice|sophos.*)$', 'Sophos'), @('^sepmasterservice$', 'Symantec Endpoint Protection'),
            @('^(masvc|mfemms|mfefire|mcafeeframework)$', 'Trellix / McAfee'), @('^scsrvc$', 'Trellix Application Control (Solidcore)'),
            @('^(ntrtscan|tmlisten|ds_agent)$', 'Trend Micro'), @('^avp', 'Kaspersky'), @('^(bdauxsrv|epsecurityservice|vsserv)$', 'Bitdefender'),
            @('^sysmon(64)?$', 'Sysinternals Sysmon'), @('^(wazuhsvc|ossecsvc)$', 'Wazuh / OSSEC'), @('^splunkforwarder$', 'Splunk Universal Forwarder'),
            @('^nxlog$', 'NXLog'), @('^winlogbeat$', 'Winlogbeat'), @('^velociraptor', 'Velociraptor'), @('^qualysagent$', 'Qualys Cloud Agent'),
            @('^ir_agent$', 'Rapid7 Insight Agent'), @('^tenable nessus agent$', 'Tenable Nessus Agent'), @('^(hmpalertsvc)$', 'Sophos HitmanPro.Alert'),
            @('^(wdnissvc|windefend)$', 'Microsoft Defender Antivirus'), @('^mpssvc$', 'Windows Defender Firewall')
        )
        foreach ($s in $svcAll) {
            $n = "$($s.Name)".ToLower()
            foreach ($a in $agents) {
                if ($n -match $a[0]) { $null = $T.Add(@('Agent service', $a[1], ('{0} ({1})' -f $s.State, $s.StartMode), ('{0}: {1}' -f $s.Name, $s.PathName))); break }
            }
        }
    } -SortBy @(0, 1)

    Add-InventoryTable 'Security' 'Defender exclusions' @('Source', 'Type', 'Value') {
        param($T)
        if (Test-Cmd 'Get-MpPreference') {
            try {
                $p = Get-MpPreference -ErrorAction Stop
                foreach ($n in @('ExclusionPath', 'ExclusionProcess', 'ExclusionExtension', 'ExclusionIpAddress')) {
                    foreach ($v in @($p.$n)) { if ($v) { $null = $T.Add(@('Get-MpPreference', $n, "$v")) } }
                }
            } catch { }
        }
        foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions')) {
            foreach ($k in @('Paths', 'Processes', 'Extensions', 'IpAddresses')) {
                foreach ($v in @(Get-RegValues "$root\$k")) { $null = $T.Add(@(($root -replace ':', ''), $k, $v.Name)) }
            }
        }
    } -Note $adminNote

    Add-InventoryTable 'Security' 'Certificates' @('Store', 'Subject', 'Issuer', 'Expires', 'Private key', 'Thumbprint') {
        param($T)
        foreach ($s in @('LocalMachine\My', 'LocalMachine\Root', 'LocalMachine\CA', 'LocalMachine\TrustedPublisher', 'LocalMachine\TrustedPeople', 'LocalMachine\Remote Desktop', 'CurrentUser\My')) {
            foreach ($c in @(Get-ChildItem "Cert:\$s" -ErrorAction SilentlyContinue)) {
                if (-not $c -or $c.PSIsContainer) { continue }
                $null = $T.Add(@($s, $c.Subject, $c.Issuer, $c.NotAfter, $c.HasPrivateKey, $c.Thumbprint))
            }
        }
    }

    Add-InventoryTable 'Security' 'Event logs' @('Log', 'Max size (KB)', 'Entries', 'When full') {
        param($T)
        foreach ($l in @([Diagnostics.EventLog]::GetEventLogs())) {
            $n = 'n/a'
            try { $n = $l.Entries.Count } catch { }
            $mk = ''
            try { $mk = $l.MaximumKilobytes } catch { }
            $null = $T.Add(@($l.Log, $mk, $n, "$($l.OverflowAction)"))
        }
    } -SortBy @(0)

    # ------------------------------------------------------------
    Write-SubBanner 'Devices'
    # ------------------------------------------------------------
    Add-InventoryTable 'Devices' 'Plug and Play devices' @('Device', 'Class', 'Manufacturer', 'Status', 'Device ID') {
        param($T)
        foreach ($d in @(Get-Wmi 'Win32_PnPEntity' | Where-Object { $_ })) {
            $cls = "$($d.PNPClass)"
            if (-not $cls) { $cls = "$($d.ClassGuid)" }
            $null = $T.Add(@($d.Name, $cls, $d.Manufacturer, $d.Status, $d.PNPDeviceID))
        }
    } -SortBy @(1, 0)

    Add-InventoryTable 'Devices' 'USB storage history' @('Device', 'Instance', 'Friendly name') {
        param($T)
        foreach ($d in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR' -ErrorAction SilentlyContinue)) {
            foreach ($inst in @(Get-ChildItem $d.PSPath -ErrorAction SilentlyContinue)) {
                $null = $T.Add(@($d.PSChildName, $inst.PSChildName, (Get-RegValue $inst.PSPath 'FriendlyName')))
            }
        }
    }

    Add-InventoryTable 'Devices' 'Volume shadow copies' @('ID', 'Volume', 'Created', 'Device object') {
        param($T)
        foreach ($s in @(Get-Wmi 'Win32_ShadowCopy' | Where-Object { $_ })) { $null = $T.Add(@($s.ID, $s.VolumeName, (ConvertFrom-WmiDate $s.InstallDate), $s.DeviceObject)) }
    } -Note $adminNote

    # ------------------------------------------------------------
    Write-SubBanner 'Files and environment'
    # ------------------------------------------------------------
    Add-InventoryTable 'Files & environment' 'System PATH directories' @('Order', 'Directory', 'Exists', 'Writable by non-admins') {
        param($T)
        $n = 0
        foreach ($d in @("$([Environment]::GetEnvironmentVariable('Path', 'Machine'))" -split ';')) {
            if (-not $d.Trim()) { continue }
            $n++
            $x = [Environment]::ExpandEnvironmentVariables($d.Trim())
            $ex = Test-Path -LiteralPath $x
            $null = $T.Add(@($n, $d.Trim(), $ex, $(if ($ex) { (@(Get-WeakAcl $x) -join '; ') } else { '' })))
        }
    }

    Add-InventoryTable 'Files & environment' 'Environment variables' @('Scope', 'Variable', 'Value') {
        param($T)
        foreach ($scope in @('Machine', 'User')) {
            $e = [Environment]::GetEnvironmentVariables($scope)
            foreach ($k in @($e.Keys)) { $null = $T.Add(@($scope, "$k", (Protect-Secret "$($e[$k])"))) }
        }
    } -SortBy @(0, 1)

    Add-InventoryTable 'Files & environment' 'Credential stores and secret-bearing files (presence only)' @('Item', 'Location', 'Detail') {
        param($T)
        $sr = $env:SystemRoot
        $fileInfo = { param($p) $it = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue; if ($it) { '{0} bytes, modified {1}' -f $it.Length, (Format-InvCell $it.LastWriteTime) } else { 'present' } }
        foreach ($f in @("$sr\Panther\Unattend.xml", "$sr\Panther\Unattend\Unattend.xml", "$sr\Panther\unattended.xml", "$sr\System32\sysprep\unattend.xml",
                         "$sr\System32\sysprep\sysprep.xml", "$sr\System32\sysprep.inf", "$env:SystemDrive\unattend.xml", "$env:SystemDrive\autounattend.xml",
                         "$env:SystemDrive\inetpub\wwwroot\web.config", "$sr\System32\inetsrv\config\applicationHost.config",
                         "$sr\repair\SAM", "$sr\System32\config\RegBack\SAM", "$sr\System32\config\RegBack\SYSTEM")) {
            if (Test-Path -LiteralPath $f) { $null = $T.Add(@('Sensitive file', $f, (& $fileInfo $f))) }
        }
        $gpp = Join-Path $env:ProgramData 'Microsoft\Group Policy\History'
        foreach ($x in @(Get-ChildItem -Path $gpp -Recurse -Force -Include 'Groups.xml', 'Services.xml', 'ScheduledTasks.xml', 'DataSources.xml', 'Printers.xml', 'Drives.xml' -ErrorAction SilentlyContinue)) {
            $has = [bool](Select-String -LiteralPath $x.FullName -Pattern 'cpassword="[^"]+' -Quiet -ErrorAction SilentlyContinue)
            $null = $T.Add(@('Group Policy Preferences file', $x.FullName, $(if ($has) { 'cpassword PRESENT - decryptable with the published key (MS14-025)' } else { 'no cpassword' })))
        }
        try {
            $acl = Get-Acl -LiteralPath "$sr\System32\config\SAM" -ErrorAction Stop
            $rd = @($acl.Access | Where-Object { "$($_.IdentityReference)" -match '(?i)\\Users$' -and "$($_.FileSystemRights)" -match 'Read' })
            $null = $T.Add(@('SAM hive ACL', "$sr\System32\config\SAM", $(if ($rd.Count) { 'BUILTIN\Users can READ the SAM hive (CVE-2021-36934)' } else { 'Users have no read access' })))
        } catch { $null = $T.Add(@('SAM hive ACL', "$sr\System32\config\SAM", $(if ($script:IsAdmin) { 'ACL not readable' } else { 'ACL not readable by this account, so BUILTIN\Users has no read access' }))) }
        $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        $dp = Get-RegValue $wl 'DefaultPassword'
        if ($null -ne $dp) { $null = $T.Add(@('Auto-logon password', ($wl -replace ':', ''), ('DefaultPassword value PRESENT ({0} chars, stored in cleartext)' -f "$dp".Length))) }
        foreach ($k in @(@('HKLM:\SOFTWARE\RealVNC\WinVNC4', 'Password'), @('HKLM:\SOFTWARE\TightVNC\Server', 'Password'), @('HKLM:\SOFTWARE\ORL\WinVNC3', 'Password'),
                         @('HKCU:\Software\ORL\WinVNC3', 'Password'), @('HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities', $null))) {
            if ($k[1]) {
                if ($null -ne (Get-RegValue $k[0] $k[1])) { $null = $T.Add(@('VNC password', ($k[0] -replace ':', ''), "$($k[1]) value present")) }
            } else {
                $cnt = @(Get-RegValues $k[0]).Count
                if ($cnt) { $null = $T.Add(@('SNMP communities', ($k[0] -replace ':', ''), "$cnt community string(s) configured")) }
            }
        }
        foreach ($f in @("${env:ProgramFiles}\uvnc bvba\UltraVNC\ultravnc.ini", "${env:ProgramFiles(x86)}\uvnc bvba\UltraVNC\ultravnc.ini")) {
            if ($f -and (Test-Path -LiteralPath $f)) { $null = $T.Add(@('VNC password', $f, 'UltraVNC configuration present (passwd / passwd2 keys)')) }
        }
        foreach ($k in @(Get-ChildItem 'HKCU:\Software\SimonTatham\PuTTY\Sessions' -ErrorAction SilentlyContinue)) {
            $null = $T.Add(@('PuTTY saved session', $k.PSChildName, ('host {0}' -f (Get-RegValue $k.PSPath 'HostName'))))
        }
        foreach ($k in @(Get-ChildItem 'HKCU:\Software\Martin Prikryl\WinSCP 2\Sessions' -ErrorAction SilentlyContinue)) {
            $pw = $null -ne (Get-RegValue $k.PSPath 'Password')
            $null = $T.Add(@('WinSCP saved session', $k.PSChildName, ('host {0}{1}' -f (Get-RegValue $k.PSPath 'HostName'), $(if ($pw) { ', saved password PRESENT' } else { '' }))))
        }
        foreach ($k in @(Get-ChildItem 'HKCU:\Software\Microsoft\Terminal Server Client\Servers' -ErrorAction SilentlyContinue)) {
            $null = $T.Add(@('RDP saved server', $k.PSChildName, ('user hint {0}' -f (Get-RegValue $k.PSPath 'UsernameHint'))))
        }
        $perUser = @(
            @('PowerShell history', 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'),
            @('SSH private key', '.ssh\id_rsa'), @('SSH private key', '.ssh\id_ed25519'), @('SSH private key', '.ssh\id_ecdsa'), @('SSH private key', '.ssh\id_dsa'),
            @('AWS credentials', '.aws\credentials'), @('Azure CLI token cache', '.azure\msal_token_cache.json'), @('Azure CLI tokens', '.azure\accessTokens.json'),
            @('gcloud credentials', '.config\gcloud\credentials.db'), @('gcloud ADC', '.config\gcloud\application_default_credentials.json'),
            @('Docker credentials', '.docker\config.json'), @('Kubernetes config', '.kube\config'), @('Git credential store', '.git-credentials'),
            @('netrc', '_netrc'), @('netrc', '.netrc'),
            @('Chrome saved logins', 'AppData\Local\Google\Chrome\User Data\Default\Login Data'),
            @('Edge saved logins', 'AppData\Local\Microsoft\Edge\User Data\Default\Login Data'),
            @('FileZilla sites', 'AppData\Roaming\FileZilla\sitemanager.xml'), @('FileZilla recent servers', 'AppData\Roaming\FileZilla\recentservers.xml'),
            @('mRemoteNG connections', 'AppData\Roaming\mRemoteNG\confCons.xml')
        )
        foreach ($u in $profiles) {
            foreach ($e in $perUser) {
                $p = Join-Path $u.FullName $e[1]
                if (Test-Path -LiteralPath $p) { $null = $T.Add(@($e[0], $p, (& $fileInfo $p))) }
            }
            foreach ($ff in @(Get-ChildItem -Path (Join-Path $u.FullName 'AppData\Roaming\Mozilla\Firefox\Profiles\*\logins.json') -Force -ErrorAction SilentlyContinue)) {
                $null = $T.Add(@('Firefox saved logins', $ff.FullName, (& $fileInfo $ff.FullName)))
            }
            foreach ($d in @('AppData\Local\Microsoft\Credentials', 'AppData\Roaming\Microsoft\Credentials', 'AppData\Roaming\Microsoft\Vault', 'AppData\Local\Microsoft\Vault')) {
                $p = Join-Path $u.FullName $d
                $cnt = @(Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue).Count
                if ($cnt) { $null = $T.Add(@('DPAPI credential blobs', $p, "$cnt item(s)")) }
            }
        }
    } -SortBy @(0, 1) -Note 'Presence and size only - file contents and secret values are never read into the report.'

    Add-InventoryTable 'Files & environment' 'Named pipes' @('Pipe') {
        param($T)
        foreach ($p in @([IO.Directory]::GetFiles('\\.\pipe\'))) { $null = $T.Add(@(($p -replace '^\\\\\.\\pipe\\', ''))) }
    } -SortBy @(0)

    $tot = 0
    foreach ($tb in $script:Inventory) { $tot += @($tb.Rows).Count }
    Write-Log ('  Enumerated {0} tables, {1} rows in total.' -f $script:Inventory.Count, $tot) 'SUCCESS'
}


# ============================================================
#  SUMMARY & EXPORT
# ============================================================

Write-Banner 'ASSESSMENT SUMMARY'

$order = @('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')
$counts = @{}
foreach ($s in $order) { $counts[$s] = @($script:Findings | Where-Object { $_.Severity -eq $s }).Count }

foreach ($s in $order) {
    $lvl = $s
    Write-Log ('  {0,-9} : {1}' -f $s, $counts[$s]) $lvl -Severity $s
}
Write-Log ('  {0,-9} : {1}' -f 'TOTAL', $script:Findings.Count)

if ($script:Findings.Count -gt 0) {
    Write-SubBanner 'Findings by Severity'
    foreach ($s in $order) {
        $lvl = $s
        foreach ($f in ($script:Findings | Where-Object { $_.Severity -eq $s })) {
            Write-Log ('  [{0,-8}] (phase {1,2}) {2}' -f $f.Severity, $f.Phase, $f.Title) $lvl -Severity $s
        }
    }
}

Write-BenchmarkScorecard
$bench = Get-ControlScore @($script:Controls)
$benchRisk = Get-RiskLevel $bench.Score

# Machine-readable exports for the report pipeline.
try {
    if (Test-Cmd 'ConvertTo-Json') {
        $payload = [pscustomobject]@{
            tool        = $script:ToolName
            version     = $script:ToolVersion
            mode        = $(if ($WindowsOnly) { 'windows-only' } else { 'atm' })
            host        = $env:COMPUTERNAME
            os          = "$((Get-OsInfo).Caption) $((Get-OsInfo).Version)"
            started     = $Timestamp
            redacted    = (-not $NoRedact)
            phasesRun   = $Phases
            counts      = $counts
            benchmark   = [pscustomobject]@{
                controls = $bench.Total
                pass     = $bench.Pass
                fail     = $bench.Fail
                warn     = $bench.Warn
                manual   = $bench.Manual
                na       = $bench.NA
                error    = $bench.Error
                score    = $(if ($null -ne $bench.Score) { [Math]::Round($bench.Score, 1) } else { $null })
                weighted = $(if ($null -ne $bench.Weighted) { [Math]::Round($bench.Weighted, 1) } else { $null })
                risk     = $benchRisk
            }
            findings    = $script:Findings
            controls    = $script:Controls
        }
        $payload | ConvertTo-Json -Depth 6 | Set-Content -Path $JsonFile -Encoding UTF8
        Write-Log "  JSON findings : $JsonFile" 'SUCCESS'
    }
    $script:Findings | Select-Object Severity, Phase, Title, Asset, Detail, Evidence, Impact, Remediation, Ref, Observed |
        Export-Csv -Path $CsvFile -NoTypeInformation -Encoding UTF8
    Write-Log "  CSV findings  : $CsvFile" 'SUCCESS'
    if ($script:Controls.Count) {
        $script:Controls | Select-Object Id, Section, Title, Level, Severity, Status, Expected, Actual, Remediation, Ref, Rationale |
            Export-Csv -Path $ControlsCsv -NoTypeInformation -Encoding UTF8
        Write-Log "  CSV controls  : $ControlsCsv" 'SUCCESS'
    }
} catch {
    Write-Log "  Export failed: $($_.Exception.Message)" 'ERROR'
}

if ($script:Inventory.Count) {
    try {
        Export-Inventory -Dir $RunDir
        Write-Log "  Enumeration   : $(Join-Path $RunDir 'enumeration.txt') (+ enumeration.json, enumeration\*.csv)" 'SUCCESS'
    } catch {
        Write-Log "  Enumeration export failed: $($_.Exception.Message)" 'ERROR'
    }
}

if (-not $NoHtml) {
    try {
        Export-AssessmentHtml -Path $HtmlFile
        Write-Log "  HTML report   : $HtmlFile" 'SUCCESS'
        if ($OpenReport) { Start-Process $HtmlFile }
    } catch {
        Write-Log "  HTML report failed: $($_.Exception.Message)" 'ERROR'
        Write-Log "$($_.ScriptStackTrace)" 'VERBOSE'
    }
}

$summary = @"

  Run directory : $RunDir
  Log           : $LogFile
  Findings      : $($script:Findings.Count)  (critical $($counts['CRITICAL']), high $($counts['HIGH']), medium $($counts['MEDIUM']), low $($counts['LOW']))
  Baseline      : $(if ($script:Controls.Count) { '{0} controls, {1}% compliant ({2}% weighted), risk {3}' -f $bench.Total, (Format-Inv $bench.Score), (Format-Inv $bench.Weighted), $benchRisk } else { 'not run' })
  Enumeration   : $(if ($script:Inventory.Count) { '{0} tables, {1} rows' -f $script:Inventory.Count, (@($script:Inventory | ForEach-Object { @($_.Rows).Count }) | Measure-Object -Sum).Sum } else { 'not run' })
  Report        : $(if ($NoHtml) { 'skipped (-NoHtml)' } else { $HtmlFile })
  Completed     : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')

  Reminder: this output directory may contain credential material. Move it to
  encrypted storage and remove it from the $(if ($WindowsOnly) { 'host' } else { 'terminal' }) before you leave site.
"@
Write-Host $summary -ForegroundColor Green
$script:Writer.WriteLine($summary)

# Exit code encodes the worst severity, so the script is usable from a wrapper.
if ($counts['CRITICAL'] -gt 0)   { $script:ExitCode = 10 }
elseif ($counts['HIGH'] -gt 0)   { $script:ExitCode = 11 }
elseif ($counts['MEDIUM'] -gt 0) { $script:ExitCode = 12 }

$script:Writer.Flush()
$script:Writer.Dispose()
exit $script:ExitCode

