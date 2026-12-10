<#
    {{ORG}} - device data collection agent v{{VERSION}}
    One script for all of the company's Windows PCs. It reports to {{SERVER}}
    (with fallback addresses; the list updates itself from the server).
    It holds the company enrolment key - keep it inside the company.

    Each PC is matched to its asset by its computer name: the asset's "{{ID_NAME}}"
    must equal the Windows computer name. On its first report the PC receives its
    own device key (kept in the program folder) and uses that from then on.

    INSTALL (once on each PC):
        Right-click the file > Run with PowerShell, and allow the administrator prompt.
        Or from a command prompt:
            powershell -ExecutionPolicy Bypass -File .\{{FILE_NAME}}

        It copies itself to C:\ProgramData\{{DIR_NAME}}, creates the scheduled task
        "{{TASK_NAME}}" (runs as SYSTEM twice a day at times picked for each PC, and at
        start-up) and sends a first report. Each run first updates the agent when the server has
        a newer version.

    OTHER SWITCHES:
        -Collect     show what would be sent, send nothing
        -Run         collect and send now (what the scheduled task runs)
        -CheckIn     a quick check with the server (the "check-in" task, every 15 minutes):
                     applies policy changes, sends a short status update when one is due
                     (Windows, disks, network, security) and a full report when one is overdue

    REPORTS send only what changed: each part of the report (hardware, disks,
    software...) is compared with what was sent last time (report-state.json) and an
    unchanged part is left out - the server keeps its copy of it.
        -Listen      keep the "check in now" connection to the server (its own task, when the
                     server has the live channel on)
        -Uninstall   remove the scheduled task and the program folder

    LOW IMPACT (agent 1.16.0): every run works at below-normal priority in Windows'
    background mode (lowest disk and memory priority), reads Windows' data without
    loading PowerShell modules, and - while a microphone is in use (a call) - puts the
    full report, status updates and software installs off until the call ends (at most
    the hours set on the server). Installs sent to many PCs at once start at random
    moments, so the PCs do not all download at the same time.

    LOGS: C:\ProgramData\{{DIR_NAME}}\logs\agent.log - readable without administrator rights:
            Get-Content C:\ProgramData\{{DIR_NAME}}\logs\agent.log -Tail 30
        Send a report now (as administrator):
            powershell -ExecutionPolicy Bypass -File C:\ProgramData\{{DIR_NAME}}\agent.ps1 -Run -Force

    What is collected: hardware, Windows version and updates, disks and free space,
    battery, monitors, network addresses, antivirus / firewall / BitLocker state,
    crash and error counts from the event logs (last 30 days), installed programs,
    how the PC is managed (Windows edition, domain / Entra join, MDM, Group Policy,
    password and lockout rules) and the registry settings the company checks for its
    security policies (read only) and, when the company has it switched on, the PC's
    Windows location (Wi-Fi based).
    No files, documents, browsing or passwords are read.

    POLICIES: when the company's Endpoint Manager gives this PC settings (registry
    values, password / lockout rules, firewall on), the agent applies them - only
    when the list is signed with this PC's own key. It keeps every value it replaces
    in policy-state.json and puts it back when a setting is withdrawn. Settings that
    the domain's Group Policy manages are left to the domain. User settings (HKCU)
    go into every user profile on the PC and the default profile (new users).

    SOFTWARE: the company can ask for a program to be uninstalled, or a winget
    package installed / updated. These come signed with this PC's key and run at the
    next check-in. An uninstall uses the PC's own uninstall entry (never a command
    from the server), silently in the way the program was installed (MSI, NSIS, Inno
    Setup, WiX, Squirrel...), stopping any attempt that waits at a hidden prompt;
    an install / update runs winget (machine-wide, silent).

    LOCAL ADMIN PASSWORD (LAPS): when a LAPS policy (signed with this PC's key) applies,
    the agent manages one local administrator account - the built-in Administrator or
    an account of its own - and changes its password on schedule, on request, and after
    it was used. Each new random password is made here, sent to the server first (kept
    there encrypted), then set and checked; it is never written to disk or to the log.
    Domain controllers and PCs managed by Microsoft LAPS are left alone. The same policy can
    audit or control who else is in the local Administrators group (agent 1.15.0).

    UPDATES: the agent replaces itself only with code signed by the publisher's own keys
    (listed in this script, kept off the inventory server) and only with a newer version.
    The server cannot change the code; it only supplies the addresses and names filled
    into it. An update that does not verify is refused and this version keeps running
    (agent 1.23.0).

    # INVENTORY-AGENT
#>
[CmdletBinding()]
param(
    [switch]$Run,
    [switch]$CheckIn,
    [switch]$Listen,     # the "check in now" listener (its own scheduled task, agent 1.21.0)
    [switch]$Wake,       # internal: a check-in started by the listener (no interval, no wait)
    [switch]$Collect,
    [switch]$Uninstall,
    [switch]$Force,
    [switch]$Quiet,
    [switch]$NoPause,
    [switch]$Updated,     # internal: this run was started by a self-update, do not update again
    [switch]$Pause,       # application control: lift it on this PC for -Hours (local administrator; agent 1.32.0)
    [double]$Hours = 4,
    [switch]$Resume,      # end a pause early
    [string]$Notice,      # apply an emergency notice file (made with the kit's emergency.ps1)
    [switch]$Blocked,     # internal: App control blocked something - show the person a "Request access" notice (agent 1.39.0)
    [switch]$WebGuard,    # web control: run and watch the DNS filter (its own scheduled task, agent 1.48.0)
    [string]$Setup,       # the Windows installer (MSI): install from a setup file - server + enrolment token (agent 1.50.0)
    [switch]$Service      # internal: a check-in started by the Windows agent service (agent 1.52.0)
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
$AgentVersion = '{{VERSION}}'
$Cfg = @{
    Servers  = @({{SERVERS}})
    FleetKey = '{{FLEET_KEY}}'
    IdName   = '{{ID_NAME}}'
    TaskName = '{{TASK_NAME}}'
    Org      = '{{ORG}}'
    Dir      = (Join-Path $env:ProgramData '{{DIR_NAME}}')
}
# Publisher keys for agent updates (agent 1.23.0). This copy replaces itself only with
# code signed by one of these keys (Test-AgentCode); the inventory server does not hold
# them, so a server that is broken into cannot push its own agent. A new list arrives
# only inside an update signed by a key on this list.
# CODE-KEYS-BEGIN (tools/agent-signing/agent-signing.ps1 keeps this list)
$CodeKeys = @(
    'MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEA7ZnZG87q4/aY54tuUm89XebMW3naqDBof1+79oERbEq6MwKWKA0sVVUI1FTSOdqiTx4l8LUm9k6d8FUNNr2Rqa6gTFiQbbfm89/rUrZx3WkcGMqnRlqr35u1GHUAz465jJFV+rDDaBBw2VqKxGqDKorvw1iH+DWfF73SKQYDfqZk47r1vUvjwbCG7umauvoWiYIw0dnDeAn2F9NATDIqYpJkZyj66N9IpXZXv8LOC8x1L8oZpg/YaXGVbJpAqD1VjzAkPMgDDRyhP9CNAX0AVgnvcEBksI4o/4WyyFWJBfaI/je8VVfKi4mokh1nnN8Hlozi3W/95d7gkN+y38+os1YOIIsYiW1mP6sDySGRGYSZmjcOqYZ9DjZhsBXQc9TvLaVmHBesO8tx4gSV3xO6XkSJNwuzecpMY3HnnaxJvKE3V4kiezKpus6Bp/R9JJoFnuDTmwyzCfkAXCmq3R0q45KxvXNQoxnEVo9S/WqiuZGXlnh4wBxQJo23I8R6GcD1AgMBAAE='   # 1c0842e793eb3b71 primary, made 2026-11-13
    'MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAzLs8UuBWKZXrkV1O7XPoHwkosRz0So51ZbVethfNO+oUbK7hL9kLkhWrOEL8cLnYVEk7y9kI9epPCT1m9pCbBN0GarQoOxwL0i7H9ciREA4IccpvbQtdkQIISyHteA0wN6zHFglK3zmin62845KC0XuApmOmMTgzI9GN8WDffrqT+N7f4zqJABfm6+TsTkkhUm7ftb5BpZNZIC6LzXCbAqH5zfnEgNB72c3ZWX5LsnvbA3BpTIRFJoAj2dpw9uM85iVRF0d5dyBuI0miDGpHtULJ+XJm3KaCNkAxCsIMEp7jq6I909Xgs5ka0vt3r67LdFUe9EgUwOfBGB7EjeRr8rBdhFS9sCOYOi1lh/JOFGTe/Z5QVJ/rwTXpkjv5AO8oqzSBzUU4bkoih3kcqz5QqgTqlUJBDRe6NX1wwQKIL7UKmcER1df1f0cinSI/eXj9XMNi9kGxicVeXs23bXOKr+W7HRgUe0ebeooVhaUwCdXf5qJtFYSV0hokKS9Uz9clAgMBAAE='   # b2d4a459d14a6a77 backup (offline), made 2026-11-13
)
# CODE-KEYS-END
# An installed copy keeps using its own folder and task, even if the company name
# (which names them) changes and a self-update brings different names
if ($PSCommandPath -and (Split-Path -Leaf $PSCommandPath) -eq 'agent.ps1') {
    $Cfg.Dir = Split-Path -Parent $PSCommandPath
    $tn = Join-Path $Cfg.Dir 'task.txt'
    if (Test-Path $tn) { $Cfg.TaskName = ([string](Get-Content $tn -Raw)).Trim() }
}
# The Windows installer (agent 1.50.0): its service runs this script as the publisher's TEMPLATE
# (the {{...}} values above not filled in) with -Setup <file>. That file, written by the installer
# and readable by SYSTEM / administrators only, gives the server address(es) and the enrolment
# token; the setup then fetches the current publisher-signed agent from the server and installs
# it exactly as a pasted install does (Invoke-Setup). Its own log goes next to the file.
if ($Setup) {
    $su = Get-Content -LiteralPath $Setup -Raw | ConvertFrom-Json
    $Cfg.Servers  = @(@($su.servers) | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ -match '^https?://[^\s]+$' })
    $Cfg.FleetKey = ([string]$su.enrol).Trim()
    $Cfg.Dir      = Split-Path -Parent ([IO.Path]::GetFullPath($Setup))
    if ($Cfg.Org -match '^\{\{') { $Cfg.Org = 'the inventory' }
    $AgentVersion = '0.0.0'   # the template has no version of its own: any signed version is newer
}
$LogDir    = Join-Path $Cfg.Dir 'logs'
$KeyFile   = Join-Path $Cfg.Dir 'device.key'     # this PC's own key, given by the server on its first report
$Installed = Join-Path $Cfg.Dir 'agent.ps1'
$StateFile = Join-Path $Cfg.Dir 'state.json'
$MinHoursBetweenReports = 1      # a run is skipped if a report went out recently (start-up + scheduled run); -Force sends anyway
$ScheduleVersion = 4             # bump when the scheduled task or folder permissions change: installed agents redo them
$CheckInJitter   = 90            # check-ins wait a random 0-90 s
$JitterSeconds   = 600           # scheduled runs wait a random 0-10 minutes so PCs do not all call the server at once

# ---------------------------------------------------------------- helpers ---

function Write-Log([string]$Msg, [string]$Level = 'INFO') {
    $line = '{0} {1,-5} {2}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Level, $Msg
    try {
        if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
        $f = Join-Path $LogDir 'agent.log'
        if ((Test-Path $f) -and ((Get-Item $f).Length -gt 1MB)) {
            Move-Item -Path $f -Destination (Join-Path $LogDir 'agent.1.log') -Force   # keep one older file
        }
        Add-Content -Path $f -Value $line -Encoding UTF8
    } catch { }
    if (-not $Quiet) {
        $c = @{ 'INFO' = 'Gray'; 'OK' = 'Green'; 'WARN' = 'Yellow'; 'ERROR' = 'Red' }[$Level]
        if (-not $c) { $c = 'Gray' }
        Write-Host $line -ForegroundColor $c
    }
}

function Pause-IfInteractive {
    if (-not $Quiet -and -not $NoPause -and [Environment]::UserInteractive -and $Host.Name -eq 'ConsoleHost') {
        try { [void](Read-Host 'Press Enter to close') } catch { }
    }
}

function Try-Get([scriptblock]$Block, $Default = $null) {
    try { & $Block } catch { $Default }
}

function Iso($d) {
    if ($null -eq $d -or $d -eq '') { return $null }
    try { return ([datetime]$d).ToString('yyyy-MM-ddTHH:mm:ss') } catch { return $null }
}

function Cim([string]$Class, [string]$Ns = 'root\cimv2', [string]$Filter = '') {
    try {
        if ($Filter) { return @(Get-CimInstance -Namespace $Ns -ClassName $Class -Filter $Filter -ErrorAction Stop) }
        return @(Get-CimInstance -Namespace $Ns -ClassName $Class -ErrorAction Stop)
    } catch { return @() }
}

function Str($v) {
    if ($null -eq $v) { return $null }
    $s = ([string]$v).Trim()
    if ($s -eq '') { return $null }
    return $s
}

function Test-Admin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ------------------------------------------------------------- low impact ---
#
# The agent keeps out of the way of the person using the PC (a softphone call must
# not stutter): it runs at below-normal CPU priority - programs it starts get that
# too - in Windows' background mode (lowest disk and memory priority), reads its
# data from WMI directly rather than loading PowerShell modules, and puts heavy work
# (full report, status update, software installs) off while a call is in progress.

function Set-LowImpact {
    # Background mode first: starting it puts the priority class back to Normal, so
    # BelowNormal is set after it (programs the agent starts inherit BelowNormal).
    try {
        $ab = [AppDomain]::CurrentDomain.DefineDynamicAssembly((New-Object Reflection.AssemblyName('ItInvLowImpact')), [Reflection.Emit.AssemblyBuilderAccess]::Run)
        $tb = $ab.DefineDynamicModule('ItInvLowImpact').DefineType('ItInvLowImpact.Native', 'Public, Class')
        $mb = $tb.DefinePInvokeMethod('SetPriorityClass', 'kernel32.dll', 'Public, Static, PinvokeImpl', [Reflection.CallingConventions]::Standard,
                [bool], [Type[]]@([IntPtr], [uint32]), [Runtime.InteropServices.CallingConvention]::Winapi, [Runtime.InteropServices.CharSet]::Auto)
        $mb.SetImplementationFlags([Reflection.MethodImplAttributes]::PreserveSig)
        $t = $tb.CreateType()
        $Script:BackgroundMode = [bool]$t::SetPriorityClass([IntPtr](-1), [uint32]0x00100000)     # PROCESS_MODE_BACKGROUND_BEGIN
    } catch { }
    try { [Diagnostics.Process]::GetCurrentProcess().PriorityClass = [Diagnostics.ProcessPriorityClass]::BelowNormal } catch { }
}

# A call in progress: a microphone in use right now (any program, any signed-in user).
# Windows notes each program's microphone use in the registry; an entry left open for
# more than 12 hours belongs to a program that ended without saying so and is ignored.
function Test-InCall {
    $cs = 'SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone'
    $roots = @('HKLM:\' + $cs)
    foreach ($u in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
        if ($u.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$') { $roots += ('Registry::HKEY_USERS\{0}\{1}' -f $u.PSChildName, $cs) }
    }
    $since = (Get-Date).AddHours(-12).ToFileTimeUtc()
    foreach ($r in $roots) {
        foreach ($k in @(Get-ChildItem -LiteralPath $r -Recurse -ErrorAction SilentlyContinue)) {
            try {
                $stop = $k.GetValue('LastUsedTimeStop')
                if ($null -ne $stop -and [int64]$stop -eq 0 -and [int64]$k.GetValue('LastUsedTimeStart') -gt $since) { return $true }
            } catch { }
        }
    }
    return $false
}

# Should heavy work ($What) wait because a call is in progress? At most for the hours the
# server allows (a softphone that keeps the microphone open all day would stop it for
# good); -Force never waits. Logged once per call, not at every check-in.
function Test-Postpone([string]$What) {
    if ($Force) { return $false }
    $h = $Script:Hello
    if ($h -and $null -ne $h.calls -and -not $h.calls) { return $false }
    $max = 4
    if ($h -and $h.call_max_hours) { $max = [int]$h.call_max_hours }
    if (-not (Test-InCall)) {
        $st = Read-State
        if ($st['call_since']) { Save-State @{ call_since = $null; call_over = $null } }
        return $false
    }
    $st = Read-State
    if (-not $st['call_since']) {
        Save-State @{ call_since = (Get-Date).ToString('s') }
        Write-Log ('A call is in progress: {0} waits until it ends (at most {1} h).' -f $What, $max)
        return $true
    }
    if (((Get-Date) - [datetime]$st['call_since']).TotalHours -lt $max) { return $true }
    if (-not $st['call_over']) {
        Save-State @{ call_over = $true }
        Write-Log ('The microphone has been in use for {0} h: heavy work goes ahead anyway, at low priority.' -f $max) 'WARN'
    }
    return $false
}

# ------------------------------------------------------------- collectors ---

$StorageNs = 'root\Microsoft\Windows\Storage'

# Physical disks as Get-PhysicalDisk shows them, read from WMI (no Storage module to load)
function Get-PhysicalDiskCim {
    $media  = @{ 3 = 'HDD'; 4 = 'SSD'; 5 = 'SCM' }
    $bus    = @('Unknown', 'SCSI', 'ATAPI', 'ATA', '1394', 'SSA', 'Fibre Channel', 'USB', 'RAID', 'iSCSI', 'SAS', 'SATA', 'SD', 'MMC',
                'Virtual', 'File Backed Virtual', 'Spaces', 'NVMe', 'SCM', 'UFS')
    $health = @{ 0 = 'Healthy'; 1 = 'Warning'; 2 = 'Unhealthy' }
    $ops    = @{ 1 = 'Other'; 2 = 'OK'; 3 = 'Degraded'; 4 = 'Stressed'; 5 = 'Predictive Failure'; 6 = 'Error'; 7 = 'Non-Recoverable Error'
                 8 = 'Starting'; 9 = 'Stopping'; 10 = 'Stopped'; 11 = 'In Service'; 12 = 'No Contact'; 13 = 'Lost Communication'; 14 = 'Aborted'
                 15 = 'Dormant'; 16 = 'Supporting Entity in Error'; 17 = 'Completed'; 18 = 'Power Mode'; 19 = 'Relocating'; 53252 = 'Failed Media'
                 53253 = 'Split'; 53254 = 'Stale Metadata'; 53255 = 'IO Error'; 53256 = 'Unrecognized Metadata'; 53269 = 'Removing From Pool'
                 53270 = 'In Maintenance Mode'; 53271 = 'Updating Firmware'; 53272 = 'Device Hardware Error'; 53273 = 'Not Usable'; 53274 = 'Transient Error'
                 53276 = 'Starting Maintenance Mode'; 53277 = 'Stopping Maintenance Mode'; 53285 = 'Threshold Exceeded'; 53286 = 'Abnormal Latency' }
    $out = New-Object System.Collections.ArrayList
    foreach ($d in @(Get-CimInstance -Namespace $StorageNs -ClassName MSFT_PhysicalDisk -ErrorAction Stop)) {
        $m = $media[[int]$d.MediaType]; if (-not $m) { $m = 'Unspecified' }
        $b = $null
        if ($null -ne $d.BusType) { $b = $(if ([int]$d.BusType -lt $bus.Count) { $bus[[int]$d.BusType] } else { 'Unknown' }) }
        $hs = $health[[int]$d.HealthStatus]; if (-not $hs) { $hs = 'Unknown' }
        $os = @(@($d.OperationalStatus) | Where-Object { $null -ne $_ } | ForEach-Object { $x = $ops[[int]$_]; if ($x) { $x } else { 'Unknown' } })
        $rc = Try-Get { Get-CimAssociatedInstance -InputObject $d -ResultClassName MSFT_StorageReliabilityCounter -ErrorAction Stop | Select-Object -First 1 }
        [void]$out.Add([pscustomobject]@{ DeviceId = $d.DeviceId; FriendlyName = $d.FriendlyName; SerialNumber = $d.SerialNumber; MediaType = $m; BusType = $b
                                          Size = $d.Size; HealthStatus = $hs; OperationalStatus = $os; Rc = $rc })
    }
    return ,@($out)
}

function Get-Disks {
    $out = New-Object System.Collections.ArrayList
    $pds = Try-Get { Get-PhysicalDiskCim } $null
    $viaCim = $null -ne $pds
    if (-not $viaCim) { $pds = Try-Get { @(Get-PhysicalDisk -ErrorAction Stop) } @() }
    foreach ($d in $pds) {
        $rc = $(if ($viaCim) { $d.Rc } else { Try-Get { $d | Get-StorageReliabilityCounter -ErrorAction Stop } })
        [void]$out.Add([ordered]@{
            number         = Str $d.DeviceId
            name           = Str $d.FriendlyName
            serial         = Str $d.SerialNumber
            media          = Str $d.MediaType
            bus            = Str $d.BusType
            size_bytes     = [int64]$d.Size
            health         = Str $d.HealthStatus
            status         = Str (@($d.OperationalStatus) -join ', ')
            wear_pct       = $rc.Wear
            temp_c         = $rc.Temperature
            power_on_hours = $rc.PowerOnHours
            read_errors    = $rc.ReadErrorsUncorrected
            write_errors   = $rc.WriteErrorsUncorrected
        })
    }
    if ($out.Count -eq 0) {
        foreach ($d in (Cim Win32_DiskDrive)) {
            [void]$out.Add([ordered]@{
                name = Str $d.Model; serial = Str $d.SerialNumber; media = Str $d.MediaType; bus = Str $d.InterfaceType
                size_bytes = [int64]$d.Size; health = $(if ($d.Status -eq 'OK') { 'Healthy' } else { Str $d.Status })
            })
        }
    }
    return ,@($out)
}

function Get-Volumes {
    $onDisk = @{}   # drive letter -> physical disk number
    foreach ($p in (Cim MSFT_Partition $StorageNs)) {
        if ($p.DriveLetter -and [int][char]$p.DriveLetter -gt 64) { $onDisk[([string]$p.DriveLetter + ':')] = [string]$p.DiskNumber }
    }
    $out = New-Object System.Collections.ArrayList
    foreach ($v in (Cim Win32_LogicalDisk 'root\cimv2' 'DriveType=3')) {
        [void]$out.Add([ordered]@{
            drive      = $v.DeviceID
            label      = Str $v.VolumeName
            fs         = Str $v.FileSystem
            size_bytes = [int64]$v.Size
            free_bytes = [int64]$v.FreeSpace
            system     = ($v.DeviceID -eq $env:SystemDrive)
            disk       = $onDisk[[string]$v.DeviceID]
        })
    }
    return ,@($out)
}

# BitLocker, per volume: protection, method, progress and the recovery passwords
# (48 digits) so IT can unlock a disk that asks for one. The server keeps the keys
# encrypted and never stores them in the report itself.
# Get-BitLockerVolume when the module is there, else the Win32_EncryptableVolume class.
function Get-BitLocker {
    $out = New-Object System.Collections.ArrayList
    $vols = Try-Get { @(Get-BitLockerVolume -ErrorAction Stop) } $null
    if ($null -ne $vols) {
        foreach ($v in $vols) {
            $rec = New-Object System.Collections.ArrayList
            $types = New-Object System.Collections.ArrayList
            foreach ($k in @($v.KeyProtector)) {
                if (-not $k) { continue }
                [void]$types.Add([string]$k.KeyProtectorType)
                if ([string]$k.KeyProtectorType -eq 'RecoveryPassword' -and $k.RecoveryPassword) {
                    [void]$rec.Add([ordered]@{ id = [string]$k.KeyProtectorId; key = [string]$k.RecoveryPassword })
                }
            }
            [void]$out.Add([ordered]@{
                mount      = [string]$v.MountPoint
                type       = [string]$v.VolumeType
                protection = [string]$v.ProtectionStatus
                status     = [string]$v.VolumeStatus
                method     = [string]$v.EncryptionMethod
                pct        = $v.EncryptionPercentage
                lock       = [string]$v.LockStatus
                capacity_gb = $v.CapacityGB
                protectors = @($types | Select-Object -Unique)
                recovery   = @($rec)
            })
        }
        return ,@($out)
    }
    # No BitLocker module (some editions): the WMI provider, as SYSTEM
    $ns = 'root\cimv2\security\microsoftvolumeencryption'
    $methods = @{ 0 = 'None'; 1 = 'Aes128Diffuser'; 2 = 'Aes256Diffuser'; 3 = 'Aes128'; 4 = 'Aes256'; 5 = 'Hardware'; 6 = 'XtsAes128'; 7 = 'XtsAes256' }
    $ptypes  = @{ 0 = 'Unknown'; 1 = 'Tpm'; 2 = 'ExternalKey'; 3 = 'RecoveryPassword'; 4 = 'TpmPin'; 5 = 'TpmStartupKey'; 6 = 'TpmPinStartupKey'; 7 = 'PublicKey'; 8 = 'Password'; 9 = 'TpmNetworkKey'; 10 = 'AdAccountOrGroup' }
    $vtypes  = @{ 0 = 'OperatingSystem'; 1 = 'Data'; 2 = 'Removable' }
    $states  = @{ 0 = 'FullyDecrypted'; 1 = 'FullyEncrypted'; 2 = 'EncryptionInProgress'; 3 = 'DecryptionInProgress'; 4 = 'EncryptionPaused'; 5 = 'DecryptionPaused' }
    foreach ($v in (Cim Win32_EncryptableVolume $ns)) {
        $conv = Try-Get { Invoke-CimMethod -InputObject $v -MethodName GetConversionStatus -ErrorAction Stop }
        $meth = Try-Get { Invoke-CimMethod -InputObject $v -MethodName GetEncryptionMethod -ErrorAction Stop }
        $lock = Try-Get { Invoke-CimMethod -InputObject $v -MethodName GetLockStatus -ErrorAction Stop }
        $rec = New-Object System.Collections.ArrayList
        $types = New-Object System.Collections.ArrayList
        $ids = Try-Get { (Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectors -Arguments @{ KeyProtectorType = [uint32]0 } -ErrorAction Stop).VolumeKeyProtectorID } @()
        foreach ($id in @($ids)) {
            if (-not $id) { continue }
            $t = Try-Get { [int](Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectorType -Arguments @{ VolumeKeyProtectorID = [string]$id } -ErrorAction Stop).KeyProtectorType } 0
            $tn = $ptypes[$t]; if (-not $tn) { $tn = 'Unknown' }
            [void]$types.Add($tn)
            if ($t -eq 3) {
                $pw = Try-Get { (Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectorNumericalPassword -Arguments @{ VolumeKeyProtectorID = [string]$id } -ErrorAction Stop).NumericalPassword }
                if ($pw) { [void]$rec.Add([ordered]@{ id = [string]$id; key = [string]$pw }) }
            }
        }
        $mount = Str $v.DriveLetter
        if (-not $mount) { $mount = [string]$v.DeviceID }
        $prot = @{ 0 = 'Off'; 1 = 'On'; 2 = 'Unknown' }[[int]$v.ProtectionStatus]
        [void]$out.Add([ordered]@{
            mount      = $mount
            type       = $vtypes[[int]$v.VolumeType]
            protection = $prot
            status     = $(if ($conv) { $states[[int]$conv.ConversionStatus] } else { $null })
            method     = $(if ($meth) { $methods[[int]$meth.EncryptionMethod] } else { $null })
            pct        = $(if ($conv) { $conv.EncryptionPercentage } else { $null })
            lock       = $(if ($lock) { @{ 0 = 'Unlocked'; 1 = 'Locked' }[[int]$lock.LockStatus] } else { $null })
            capacity_gb = $null
            protectors = @($types | Select-Object -Unique)
            recovery   = @($rec)
        })
    }
    return ,@($out)
}

# Physical network adapters as Get-NetAdapter -Physical shows them, read from WMI
# (no NetAdapter module to load): Name, InterfaceDescription, ifIndex, Status,
# LinkSpeed, MacAddress, PhysicalMediaType - worked out the way that module does.
function Get-NetAdapterCim {
    $media = @{ 0 = 'Unspecified'; 1 = 'Wireless LAN'; 2 = 'Cable Modem'; 8 = 'Wireless WAN'; 9 = 'Native 802.11'; 10 = 'BlueTooth'; 11 = 'Infiniband'
                12 = 'WiMAX'; 13 = 'UWB'; 14 = '802.3'; 16 = 'IRDA'; 17 = 'Wired WAN'; 18 = 'Wired Connection Oriented WAN'; 19 = 'Other' }
    $oper  = @{ 1 = 'Up'; 3 = 'Testing'; 4 = 'Unknown'; 5 = 'Dormant'; 6 = 'Not Present'; 7 = 'Lower Layer Down' }
    $out = New-Object System.Collections.ArrayList
    foreach ($a in @(Get-CimInstance -Namespace 'root\StandardCimv2' -ClassName MSFT_NetAdapter -ErrorAction Stop)) {
        if (-not $a.HardwareInterface -or -not $a.ConnectorPresent -or $a.Virtual) { continue }
        $st = $oper[[int]$a.InterfaceOperationalStatus]
        if ([int]$a.InterfaceOperationalStatus -eq 2) {
            if ([int]$a.InterfaceAdminStatus -eq 2) { $st = 'Disabled' }
            else {
                $parts = @()
                if ($a.OperationalStatusDownDefaultPortNotAuthenticated) { $parts += 'Not Authenticated' }
                if ($a.OperationalStatusDownMediaDisconnected) { $parts += 'Disconnected' }
                if ($a.OperationalStatusDownLowPowerState) { $parts += 'Low Power State' }
                $st = $parts -join ', '
            }
        }
        $speed = 'Unknown'
        if ($null -ne $a.TransmitLinkSpeed) {
            $v = [decimal]$a.TransmitLinkSpeed; $u = @('', 'K', 'M', 'G', 'T'); $i = 0
            while ($v -ge 1000 -and $i -lt 4) { $v /= 1000; $i++ }
            $speed = ('{0} {1}bps' -f [string][Math]::Round($v, 1), $u[$i])
        }
        $mac = ''
        $raw = @($a.NetworkAddresses | Where-Object { $_ })
        if ($raw.Count) { $mac = ([string]$raw[0] -replace '(..)(?!$)', '$1-') }
        $pm = $media[[int]$a.NdisPhysicalMedium]; if (-not $pm) { $pm = 'Unknown' }
        [void]$out.Add([pscustomobject]@{ Name = $a.Name; InterfaceDescription = $a.InterfaceDescription; ifIndex = $a.InterfaceIndex; Status = $st
                                          LinkSpeed = $speed; MacAddress = $mac; PhysicalMediaType = $pm })
    }
    return ,@($out)
}

function Get-Network {
    # Physical adapters (connected or not), joined with their IP settings
    $cfg = @{}
    foreach ($n in (Cim Win32_NetworkAdapterConfiguration)) { if ($null -ne $n.InterfaceIndex) { $cfg[[int]$n.InterfaceIndex] = $n } }
    $ssid = $null
    try {
        $line = (& netsh.exe wlan show interfaces 2>$null) | Where-Object { $_ -match '^\s*SSID\s*:\s*(.+)$' } | Select-Object -First 1
        if ($line -match '^\s*SSID\s*:\s*(.+)$') { $ssid = $Matches[1].Trim() }
    } catch { }
    $out  = New-Object System.Collections.ArrayList
    $seen = @{}
    $adapters = Try-Get { Get-NetAdapterCim } $null
    if ($null -eq $adapters) { $adapters = Try-Get { @(Get-NetAdapter -Physical -ErrorAction Stop) } @() }
    foreach ($a in $adapters) {
        $n = $cfg[[int]$a.ifIndex]
        $seen[[int]$a.ifIndex] = 1
        $wifi = ([string]$a.PhysicalMediaType -match '802\.11') -or ([string]$a.InterfaceDescription -match 'Wireless|Wi-?Fi|WLAN')
        $up   = [string]$a.Status -eq 'Up'
        [void]$out.Add([ordered]@{
            name        = Str $a.Name
            description = Str $a.InterfaceDescription
            kind        = $(if ($wifi) { 'wifi' } elseif ([string]$a.InterfaceDescription -match 'Bluetooth') { 'bluetooth' } else { 'ethernet' })
            status      = Str $a.Status
            speed       = $(if ($up) { Str $a.LinkSpeed } else { $null })
            mac         = Str ($a.MacAddress -replace '-', ':')
            ipv4        = $(if ($n -and $up) { @($n.IPAddress | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' }) } else { @() })
            gateway     = $(if ($n -and $up) { @($n.DefaultIPGateway | Where-Object { $_ }) } else { @() })
            dns         = $(if ($n -and $up) { @($n.DNSServerSearchOrder | Where-Object { $_ }) } else { @() })
            dhcp        = $(if ($n) { [bool]$n.DHCPEnabled } else { $null })
            ssid        = $(if ($wifi -and $up) { $ssid } else { $null })
        })
    }
    # Anything else carrying an address (VPNs, virtual switches, or no Get-NetAdapter)
    foreach ($k in $cfg.Keys) {
        $n = $cfg[$k]
        if ($seen.ContainsKey($k) -or -not $n.IPEnabled) { continue }
        $ip = @($n.IPAddress | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' -and $_ -notmatch '^169\.254\.' })
        if (-not $ip.Count) { continue }
        [void]$out.Add([ordered]@{
            name = Str $n.Description; description = Str $n.Description; kind = 'virtual'; status = 'Up'; speed = $null
            mac = Str $n.MACAddress; ipv4 = $ip; gateway = @($n.DefaultIPGateway | Where-Object { $_ })
            dns = @($n.DNSServerSearchOrder | Where-Object { $_ }); dhcp = [bool]$n.DHCPEnabled; ssid = $null
        })
    }
    return ,@($out)
}

function Get-BatteryInfo {
    $b = Cim Win32_Battery | Select-Object -First 1
    if (-not $b) { return $null }
    $design = $null; $full = $null; $cycles = $null; $maker = $null; $chem = $null; $source = 'wmi'
    # Capacities and cycles change slowly: worked out at most once a day (powercfg's
    # battery report takes seconds), the charge every time
    $st = Read-State
    $c = $st['battery_static']
    if ($c -and $st['battery_at'] -and ((Get-Date) - [datetime]$st['battery_at']).TotalHours -lt 20) {
        return [ordered]@{
            name = Str $b.Name; manufacturer = $c.manufacturer; chemistry = $c.chemistry; charge_pct = $b.EstimatedChargeRemaining
            design_mwh = $c.design_mwh; full_mwh = $c.full_mwh; health_pct = $c.health_pct; cycles = $c.cycles; source = $c.source
        }
    }
    # powercfg's battery report has the design / full-charge capacities even where WMI does not
    $x = Join-Path $env:TEMP ('battery-' + [guid]::NewGuid().ToString('N') + '.xml')
    try {
        & powercfg.exe /batteryreport /xml /output $x 2>&1 | Out-Null
        if (Test-Path $x) {
            [xml]$r = Get-Content $x -Raw
            $bb = @($r.BatteryReport.Batteries.Battery)[0]
            if ($bb) {
                $design = [int64]$bb.DesignCapacity; $full = [int64]$bb.FullChargeCapacity
                $cycles = [int]$bb.CycleCount; $maker = Str $bb.Manufacturer; $chem = Str $bb.Chemistry; $source = 'powercfg'
            }
        }
    } catch { } finally { Remove-Item $x -Force -ErrorAction SilentlyContinue }
    if (-not ($design -gt 0)) { $design = (Cim BatteryStaticData 'root\wmi' | Select-Object -First 1).DesignedCapacity; $source = 'wmi' }
    if (-not ($full -gt 0))   { $full   = (Cim BatteryFullChargedCapacity 'root\wmi' | Select-Object -First 1).FullChargedCapacity }
    if (-not ($cycles -gt 0)) { $c = (Cim BatteryCycleCount 'root\wmi' | Select-Object -First 1).CycleCount; if ($c -gt 0) { $cycles = $c } }
    $health = $null
    if ($design -gt 0 -and $full -gt 0) { $health = [math]::Min(100, [math]::Round($full * 100 / $design)) }
    Save-State @{ battery_at = (Get-Date).ToString('s'); battery_static = [ordered]@{ manufacturer = $maker; chemistry = $chem; design_mwh = $design
                  full_mwh = $full; health_pct = $health; cycles = $cycles; source = $source } }
    return [ordered]@{
        name         = Str $b.Name
        manufacturer = $maker
        chemistry    = $chem
        charge_pct   = $b.EstimatedChargeRemaining
        design_mwh   = $design
        full_mwh     = $full
        health_pct   = $health
        cycles       = $cycles
        source       = $source
    }
}

function Get-Gpus {
    # Real video memory is in the driver's registry key (Win32_VideoController stops at 4 GB)
    $vram = @{}
    foreach ($k in (Try-Get { @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -ErrorAction Stop) } @())) {
        $p = Try-Get { Get-ItemProperty $k.PSPath -ErrorAction Stop }
        if ($p -and $p.DriverDesc) {
            $q = $p.'HardwareInformation.qwMemorySize'
            if ($q) { $vram[[string]$p.DriverDesc] = [int64]$q }
        }
    }
    $out = New-Object System.Collections.ArrayList
    foreach ($g in (Cim Win32_VideoController)) {
        if ([string]$g.Name -match 'Remote Display|Basic Render|Mirror|Virtual Display|Parsec|Citrix') { continue }
        $mem = $vram[[string]$g.Name]
        if (-not $mem -and $g.AdapterRAM -gt 0) { $mem = [int64][uint32]$g.AdapterRAM }
        [void]$out.Add([ordered]@{
            name        = Str $g.Name
            vram_bytes  = $mem
            driver      = Str $g.DriverVersion
            driver_date = Iso $g.DriverDate
            resolution  = $(if ($g.CurrentHorizontalResolution) { '{0}x{1}' -f $g.CurrentHorizontalResolution, $g.CurrentVerticalResolution } else { $null })
        })
    }
    return ,@($out)
}

function Get-Accounts {
    # Members of Administrators (by SID, so it works on any language of Windows)
    $admins = @{}
    try {
        foreach ($m in @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)) { if ($m.SID) { $admins[$m.SID.Value] = $true } }
    } catch {
        # Get-LocalGroupMember fails on orphaned / Entra members: read the group with ADSI instead
        try {
            $gname = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
            foreach ($m in @(([ADSI]("WinNT://./$gname,group")).Invoke('Members'))) {
                $sb = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
                $admins[(New-Object Security.Principal.SecurityIdentifier($sb, 0)).Value] = $true
            }
        } catch { }
    }
    # Signed in now: owners of explorer.exe (covers several sessions / remote desktop)
    $now = @{}
    foreach ($p in (Cim Win32_Process 'root\cimv2' "Name='explorer.exe'")) {
        $o = Try-Get { Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop }
        if ($o -and $o.User) { $now[('{0}\{1}' -f $o.Domain, $o.User).ToLower()] = $true }
    }
    $profiles = @{}
    foreach ($p in (Cim Win32_UserProfile 'root\cimv2' 'Special=False')) { $profiles[[string]$p.SID] = $p }

    $out  = New-Object System.Collections.ArrayList
    $seen = @{}
    foreach ($u in (Try-Get { @(Get-LocalUser -ErrorAction Stop) } @())) {
        $sid = [string]$u.SID.Value
        $seen[$sid] = 1
        $acct = ('{0}\{1}' -f $env:COMPUTERNAME, $u.Name)
        [void]$out.Add([ordered]@{
            name        = $acct
            display     = Str $u.FullName
            type        = $(if ([string]$u.PrincipalSource -eq 'MicrosoftAccount') { 'microsoft' } else { 'local' })
            enabled     = [bool]$u.Enabled
            admin       = [bool]$admins[$sid]
            last_logon  = Iso $u.LastLogon
            has_profile = $profiles.ContainsKey($sid)
            signed_in   = [bool]$now[$acct.ToLower()]
            builtin     = ($sid -match '-(500|501|503|504)$')
        })
    }
    # Domain / Entra ID users who have signed in here (they have a profile)
    foreach ($sid in $profiles.Keys) {
        if ($seen.ContainsKey($sid) -or $sid -notmatch '^S-1-(5-21|12-1)-') { continue }
        $p = $profiles[$sid]
        $acct = Try-Get { (New-Object Security.Principal.SecurityIdentifier($sid)).Translate([Security.Principal.NTAccount]).Value }
        if (-not $acct) { $acct = Split-Path -Leaf ([string]$p.LocalPath) }
        [void]$out.Add([ordered]@{
            name        = $acct
            display     = $null
            type        = $(if ($sid -like 'S-1-12-1-*') { 'entra' } else { 'domain' })
            enabled     = $true
            admin       = [bool]$admins[$sid]
            last_logon  = Iso $p.LastUseTime
            has_profile = $true
            signed_in   = [bool]$now[([string]$acct).ToLower()]
            builtin     = $false
        })
    }
    return ,@($out)
}

function Get-Monitors {
    $dec = { param($a) if ($a) { (-join ($a | Where-Object { $_ -gt 0 } | ForEach-Object { [char]$_ })).Trim() } }
    $out = New-Object System.Collections.ArrayList
    foreach ($m in (Cim WmiMonitorID 'root\wmi')) {
        [void]$out.Add([ordered]@{
            manufacturer = Str (& $dec $m.ManufacturerName)
            model        = Str (& $dec $m.UserFriendlyName)
            serial       = Str (& $dec $m.SerialNumberID)
            product_code = Str (& $dec $m.ProductCodeID)
            year         = $m.YearOfManufacture
        })
    }
    return ,@($out)
}

function Get-Security {
    $av = New-Object System.Collections.ArrayList
    foreach ($p in (Cim AntiVirusProduct 'root\SecurityCenter2')) {
        $hex = '{0:X6}' -f [int]$p.productState
        [void]$av.Add([ordered]@{
            name       = Str $p.displayName
            enabled    = ($hex.Substring(2, 2) -eq '10' -or $hex.Substring(2, 2) -eq '11')
            up_to_date = ($hex.Substring(4, 2) -eq '00')
        })
    }
    # Defender, firewall and BitLocker straight from WMI: loading their PowerShell modules
    # costs more CPU than the reading itself
    $mp = Cim MSFT_MpComputerStatus 'root\Microsoft\Windows\Defender' | Select-Object -First 1
    $defender = $null
    if ($mp) {
        $defender = [ordered]@{
            enabled            = [bool]$mp.AntivirusEnabled
            realtime           = [bool]$mp.RealTimeProtectionEnabled
            signatures_updated = Iso $mp.AntivirusSignatureLastUpdated
            quick_scan         = Iso $mp.QuickScanEndTime
        }
    }
    $fw = New-Object System.Collections.ArrayList
    foreach ($f in (Cim MSFT_NetFirewallProfile 'root\StandardCimv2')) {
        [void]$fw.Add([ordered]@{ name = [string]$f.Name; enabled = [bool]$f.Enabled })
    }
    $bl = $null
    $ev = Cim Win32_EncryptableVolume 'root\cimv2\security\microsoftvolumeencryption' ("DriveLetter='{0}'" -f $env:SystemDrive) | Select-Object -First 1
    if ($ev) {
        $conv = Try-Get { Invoke-CimMethod -InputObject $ev -MethodName GetConversionStatus -ErrorAction Stop }
        $bl = [pscustomobject]@{ ProtectionStatus = @{ 0 = 'Off'; 1 = 'On'; 2 = 'Unknown' }[[int]$ev.ProtectionStatus]
                                 EncryptionPercentage = $(if ($conv) { $conv.EncryptionPercentage } else { $null }) }
    }
    $tpm = Cim Win32_Tpm 'root\cimv2\security\microsofttpm' | Select-Object -First 1
    return [ordered]@{
        antivirus     = @($av)
        defender      = $defender
        firewall      = @($fw)
        bitlocker     = $(if ($bl) { [string]$bl.ProtectionStatus } else { $null })
        bitlocker_pct = $(if ($bl) { $bl.EncryptionPercentage } else { $null })
        tpm           = $(if ($tpm) { [ordered]@{ enabled = [bool]$tpm.IsEnabled_InitialValue; version = Str (([string]$tpm.SpecVersion) -split ',')[0] } } else { $null })
        secure_boot   = Try-Get { Confirm-SecureBootUEFI -ErrorAction Stop }
    }
}

function Get-UpdateInfo {
    $last = $null; $title = $null
    try {
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $n = $searcher.GetTotalHistoryCount()
        if ($n -gt 0) {
            $h = @($searcher.QueryHistory(0, [math]::Min($n, 100))) |
                 Where-Object { $_.ResultCode -eq 2 -and $_.Operation -eq 1 -and $_.Title -match 'KB\d{6,}' -and $_.Title -notmatch 'Security Intelligence|Definition Update' } |
                 Sort-Object Date -Descending | Select-Object -First 1
            if ($h) { $last = $h.Date; $title = $h.Title }
        }
    } catch { }
    if (-not $last) {
        $hf = Try-Get { Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1 }
        if ($hf) { $last = $hf.InstalledOn; $title = $hf.HotFixID }
    }
    $wu  = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    $cbs = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    return [ordered]@{
        last_installed = Iso $last
        last_title     = Str $title
        reboot_pending = ((Test-Path $wu) -or (Test-Path $cbs))
    }
}

# ------------------------------------------------------------- management ---
#
# How the PC is managed, for the company's policy compliance checks. All READ ONLY:
# nothing here changes a setting.

# Domain / Entra ID join (dsregcmd prints the same English labels on every language)
function Get-JoinState {
    $out = [ordered]@{ ad = $false; entra = $false; workplace = $false; domain = $null; tenant = $null }
    $txt = Try-Get { & "$env:SystemRoot\System32\dsregcmd.exe" /status 2>$null } @()
    foreach ($l in @($txt)) {
        if ([string]$l -match '^\s*(AzureAdJoined|DomainJoined|WorkplaceJoined|DomainName|TenantName)\s*:\s*(.*?)\s*$') {
            $k = $Matches[1]; $v = $Matches[2]
            if ($k -eq 'AzureAdJoined')   { $out.entra = ($v -eq 'YES') }
            if ($k -eq 'DomainJoined')    { $out.ad = ($v -eq 'YES') }
            if ($k -eq 'WorkplaceJoined') { $out.workplace = ($v -eq 'YES') }
            if ($k -eq 'DomainName' -and $v) { $out.domain = $v }
            if ($k -eq 'TenantName' -and $v) { $out.tenant = $v }
        }
    }
    return $out
}

# MDM enrolments (Intune or another device management service)
function Get-MdmEnrollments {
    $out = New-Object System.Collections.ArrayList
    foreach ($k in (Try-Get { @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction Stop) } @())) {
        $p = Try-Get { Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction Stop }
        if (-not $p -or -not $p.ProviderID) { continue }
        # Windows' own placeholders, present on every PC - not a management service
        if (@('Deploy Authority', 'Cloud Authority', 'Local Authority', 'WMI_Bridge_Server') -contains [string]$p.ProviderID) { continue }
        if ($null -ne $p.EnrollmentState -and [int]$p.EnrollmentState -ne 1) { continue }
        [void]$out.Add([ordered]@{ provider = Str $p.ProviderID; upn = Str $p.UPN })
    }
    return ,@($out)
}

# Group Policy that applies to the computer: the GPOs (domain and local) and, for
# each registry policy, which GPO set it - from the last policy refresh (RSoP).
function Get-GroupPolicy {
    $names = @{}
    $gpos  = New-Object System.Collections.ArrayList
    foreach ($g in (Cim RSOP_GPO 'root\rsop\computer')) {
        $names[[string]$g.id] = [string]$g.name
        if ($g.enabled -and $g.filterAllowed -and -not $g.accessDenied) {
            [void]$gpos.Add([ordered]@{ name = Str $g.name; local = ([string]$g.id -eq 'LocalGPO') })
        }
    }
    $reg = New-Object System.Collections.ArrayList
    foreach ($s in @(Cim RSOP_RegistryPolicySetting 'root\rsop\computer' 'precedence=1' | Select-Object -First 3000)) {
        if (-not $s.registryKey) { continue }
        [void]$reg.Add([ordered]@{ key = Str $s.registryKey; name = Str $s.valueName; gpo = Str $names[[string]$s.GPOID] })
    }
    $pol = "$env:SystemRoot\System32\GroupPolicy\Machine\Registry.pol"
    return [ordered]@{
        gpos         = @($gpos)
        registry     = @($reg)
        local_policy = [bool](Test-Path -LiteralPath $pol)
    }
}

# Password, lockout and account rules (secedit's export is the same on every language)
function Get-SecurityPolicy {
    if (-not (Test-Admin)) { return $null }
    $f = Join-Path $env:TEMP ('secpol-' + [guid]::NewGuid().ToString('N') + '.inf')
    try {
        $null = & "$env:SystemRoot\System32\secedit.exe" /export /cfg $f /areas SECURITYPOLICY /quiet 2>$null
        if (-not (Test-Path -LiteralPath $f)) { return $null }
        $out = [ordered]@{}
        foreach ($l in (Get-Content -LiteralPath $f)) {
            if ($l -match '^\s*(MinimumPasswordLength|MaximumPasswordAge|MinimumPasswordAge|PasswordComplexity|PasswordHistorySize|LockoutBadCount|LockoutDuration|ResetLockoutCount|ClearTextPassword|EnableGuestAccount|EnableAdminAccount)\s*=\s*(-?\d+)') {
                $out[$Matches[1]] = [int]$Matches[2]
            }
        }
        return $out
    } catch { return $null }
    finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
}

# The registry values the server asked about (its policy checks). Read only, and only
# under HKLM\SOFTWARE and HKLM\SYSTEM\CurrentControlSet - nothing else is read.
function Get-PolicyProbes($Probes) {
    $out = New-Object System.Collections.ArrayList
    if (-not $Probes) { return ,@($out) }
    $hklm = Try-Get { [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64') }
    if (-not $hklm) { return ,@($out) }
    foreach ($p in @($Probes | Select-Object -First 300)) {
        $k = [string]$p.k; $v = [string]$p.v
        if ($k -notmatch '^HKLM\\(SOFTWARE|SYSTEM\\CurrentControlSet)\\' -or $k.Length -gt 300 -or $v.Length -gt 200) { continue }
        $r = [ordered]@{ k = $k; v = $v; exists = $false; type = $null; data = $null }
        try {
            $key = $hklm.OpenSubKey($k.Substring(5), $false)
            if ($key) {
                if (@($key.GetValueNames()) -contains $v) {
                    $r.exists = $true
                    $r.type   = [string]$key.GetValueKind($v)
                    $d = $key.GetValue($v, $null, 'DoNotExpandEnvironmentNames')
                    if ($d -is [byte[]]) { $d = $(if ($d.Length) { [Convert]::ToBase64String($d, 0, [math]::Min($d.Length, 64)) } else { '' }) }
                    elseif ($d -is [string[]]) { $d = @($d | Select-Object -First 20) }
                    elseif ($d -is [string] -and $d.Length -gt 500) { $d = $d.Substring(0, 500) }
                    $r.data = $d
                }
                $key.Close()
            }
        } catch { }
        [void]$out.Add($r)
    }
    $hklm.Close()
    return ,@($out)
}

function Get-Management {
    $probes = $null
    if ($Script:Hello -and $Script:Hello.probes) { $probes = $Script:Hello.probes }
    return [ordered]@{
        join            = Get-JoinState
        mdm             = Get-MdmEnrollments
        group_policy    = Try-Get { Get-GroupPolicy }
        security_policy = Get-SecurityPolicy
        probes          = Get-PolicyProbes $probes
    }
}

# --------------------------------------------------------------- policies ---
#
# Settings the company's policies give this PC (Endpoint Manager). The list comes in
# the server's hello, signed with this PC's key; without a valid signature nothing
# is changed. Every value the agent replaces is kept in policy-state.json (in the
# program folder, which only SYSTEM and administrators can write) so it can be put
# back: a setting that is no longer in the list is undone. A value the domain's
# Group Policy manages is left to the domain. Only HKLM\SOFTWARE and
# HKLM\SYSTEM\CurrentControlSet are written - never places that start programs.

$PolicyStateFile = Join-Path $Cfg.Dir 'policy-state.json'
$SecPolNames = @('MinimumPasswordLength', 'PasswordComplexity', 'PasswordHistorySize', 'MaximumPasswordAge', 'MinimumPasswordAge',
                 'LockoutBadCount', 'LockoutDuration', 'ResetLockoutCount', 'EnableGuestAccount', 'EnableAdminAccount')

# Registry places where a value can start a program or load code: a policy never writes
# there, whatever the server sends (the list is part of the signed code; agent 1.23.0
# widened it and applies it to user settings too). api: ep_registry_problem() mirrors it.
$PolicyCodeKeys = '\\(' + (@(
    'CurrentVersion\\Run(Once|OnceEx|Services|ServicesOnce)?', 'Policies\\Explorer\\Run', 'Image File Execution Options',
    'SilentProcessExit', 'Winlogon\\(Notify|GPExtensions|AlternateShells)', 'Session Manager\\(KnownDLLs|AppCertDlls|SubSystems|Environment)',
    'Control\\SafeBoot', 'Explorer\\(Browser Helper Objects|ShellExecuteHooks|SharedTaskScheduler|ShellServiceObjects|ShellIconOverlayIdentifiers)',
    'ShellServiceObjectDelayLoad', 'Shell Extensions', 'Classes', 'Control\\Class', 'Command Processor', 'Active Setup\\Installed Components',
    'App Paths', 'Windows NT\\CurrentVersion\\(Windows|AeDebug|Svchost|Drivers32|Schedule\\TaskCache)', 'Authentication\\(Credential Providers|Credential Provider Filters|PLAP Providers)',
    'Control\\Print\\(Monitors|Environments|Providers)', 'Control\\NetworkProvider', 'Control\\Lsa\\OSConfig',
    'Control\\BootVerificationProgram', 'Services\\WinSock2', 'Services\\[^\\]+\\(Parameters\\)?Performance', 'Netsh', 'Office Test', 'Addins',
    '(Group Policy|System)\\Scripts', 'Windows Error Reporting\\RuntimeExceptionHelperModules', 'AMSI\\Providers', 'Cryptography\\(OID|Providers)',
    'Internet Explorer\\Extensions', 'Environment', 'it-inventory-agent'
) -join '|') + ')(\\|$)'
$PolicyCodeNames = @('imagepath', 'servicedll', 'appinit_dlls', 'loadappinit_dlls', 'userinit', 'shell', 'bootexecute', 'bootexecutenopnpsync',
    'setupexecute', 'execute', 's0initialcommand', 'platformexecute', 'pendingfilerenameoperations', 'pendingfilerenameoperations2',
    'excludefromknowndlls', 'debugger', 'reflectdebugger', 'dbgmanageddebugger', 'security packages', 'authentication packages',
    'notification packages', 'gpextensiondlls', 'dllname', 'library', 'providerpath', 'serverlevelplugindll', 'failurecommand',
    'failureactions', 'upperfilters', 'lowerfilters', 'vmapplet', 'appsetup', 'taskman', 'ginadll', 'uihost', 'initialprogram',
    'startupprograms', 'securityproviders', 'scrnsave.exe', 'load', 'run')

function Test-PolicyPath([string]$Key, [string]$Name) {
    if ($Key -match '^HKCU\\') {
        # user settings: under Software or Control Panel, never places that start programs or move a user's folders
        if ($Key -notmatch '^HKCU\\(Software|Control Panel)\\[^\\]') { return $false }
        if ($Key -match '\\(CurrentVersion\\Explorer\\(Shell Folders|User Shell Folders)|Windows NT\\CurrentVersion\\Winlogon)(\\|$)') { return $false }
    } elseif ($Key -notmatch '^HKLM\\(SOFTWARE|SYSTEM\\CurrentControlSet)\\[^\\]') { return $false }
    if ($Key -match $PolicyCodeKeys) { return $false }
    return ($PolicyCodeNames -notcontains $Name.ToLower())
}

# Browser extensions (agent 1.24.0). A policy may force-install an extension only from an
# official store (Chrome Web Store, Edge Add-ons, addons.mozilla.org) and only when its ID is
# on the list the company signed with the offline recovery key (Get-ExtensionApproval). Places
# that let the browser install or open files from anywhere are never written. The server
# checks the same (includes/browser_extensions.php), but this is the check that counts.
$ExtChromium = '^HK(LM|CU)\\SOFTWARE\\Policies\\(Google\\Chrome|Microsoft\\Edge|BraveSoftware\\Brave|Chromium)(\\Recommended)?'
$ExtFirefox  = '^HK(LM|CU)\\SOFTWARE\\Policies\\Mozilla\\Firefox'
$ExtStoreUrl = '^https://(clients2\.google\.com/service/update2/crx|edge\.microsoft\.com/extensionwebstorebase/v1/crx)/?$'
$ExtAmoUrl   = '^https://addons\.mozilla\.org/'

# Browser extensions the company approved with the offline recovery key: @{ ok; why; ids }.
# Checked once per run (Test-RecoveryStatement).
function Get-ExtensionApproval {
    if ($Script:ExtApproval) { return $Script:ExtApproval }
    $p = $null
    if ($Script:Hello -and $Script:Hello.ext_json) { $p = $Script:Hello }
    else { $c = Read-HelloCache; if ($c -and $c.parts -and $c.parts.ext -and $c.parts.ext.ext_json) { $p = $c.parts.ext } }
    $a = @{ ok = $false; why = 'no browser extensions are approved with the recovery key yet'; ids = @{} }
    if ($p) {
        $t = Test-RecoveryStatement ([string]$p.ext_json) ([string]$p.ext_sig) $p.ext_keys 'itinv-extensions-1' 'ext_issued'
        if ($t.ok) {
            $a.ok = $true; $a.why = $null
            foreach ($i in @($t.data.ids)) { if ($i) { $a.ids[([string]$i).Trim().ToLower()] = $true } }
        } else { $a.why = 'the extension approval was refused (' + $t.why + ')' }
    }
    $Script:ExtApproval = $a
    return $a
}

# $null when this extension ID is approved, else why not
function Test-ExtensionApproved([string]$Id) {
    $Id = $Id.Trim()
    if (-not $Id -or $Id -eq '*') { return 'A force-installed extension needs its own ID.' }
    $a = Get-ExtensionApproval
    if ($a.ids.ContainsKey($Id.ToLower())) { return $null }
    if (-not $a.ok) { return ('Extension {0} is not installed: {1}.' -f $Id, $a.why) }
    return ('Extension {0} is not on the list approved with the recovery key.' -f $Id)
}

# The ExtensionSettings JSON (Chrome, Edge, Brave, Chromium; Firefox): $null or why not
function Get-ExtensionSettingsProblem($Data, [bool]$Firefox) {
    $text = $(if ($Data -is [array]) { (@($Data) | ForEach-Object { [string]$_ }) -join "`n" } else { [string]$Data })
    if (-not $text.Trim()) { return $null }
    $v = Try-Get { $text | ConvertFrom-Json }
    if ($null -eq $v -or $v -isnot [pscustomobject]) { return 'ExtensionSettings is not a JSON object.' }
    foreach ($p in @($v.PSObject.Properties)) {
        $id = [string]$p.Name; $s = $p.Value
        if ($s -isnot [pscustomobject]) { continue }
        if ($s.PSObject.Properties['install_sources']) { return 'ExtensionSettings: install_sources lets people install extensions from outside the official stores.' }
        $u = $(if ($Firefox) { [string]$s.install_url } else { [string]$s.update_url })
        if ($u -and $u -notmatch $(if ($Firefox) { $ExtAmoUrl } else { $ExtStoreUrl })) {
            return ('ExtensionSettings: {0} would come from {1}, not an official store.' -f $id, $u)
        }
        if (@('force_installed', 'normal_installed') -contains [string]$s.installation_mode) {
            $why = Test-ExtensionApproved $id
            if ($why) { return $why }
        }
    }
    return $null
}

# Can a policy write this browser value? $null = yes (not a browser place, or allowed), else why not
function Get-ExtensionProblem([string]$Key, [string]$Name, $Data) {
    $k = $Key.TrimEnd('\')
    if ($k -match ($ExtChromium + '(\\|$)')) {
        $sub = ($k -replace $ExtChromium, '').TrimStart('\')
        if ($sub -match '^(ExtensionInstallSources|AutoOpenFileTypes|AutoOpenAllowedForURLs)$') {
            return ('{0} lets the browser install or open files from anywhere - a policy cannot set it.' -f $sub)
        }
        if ($sub -eq 'ExtensionInstallForcelist') {
            $e = ([string]$Data).Trim() -split ';', 2
            $url = $(if ($e.Count -gt 1) { $e[1].Trim() } else { '' })
            if ($url -and $url -notmatch $ExtStoreUrl) { return ('Extension {0} would come from {1}, not an official store.' -f $e[0].Trim(), $url) }
            return (Test-ExtensionApproved $e[0])
        }
        if ($sub -eq '' -and $Name -eq 'ExtensionSettings') { return (Get-ExtensionSettingsProblem $Data $false) }
        return $null
    }
    if ($k -match ($ExtFirefox + '(\\|$)')) {
        $sub = ($k -replace $ExtFirefox, '').TrimStart('\')
        if ($sub -match '^Extensions\\Install$') { return 'Firefox Extensions\Install takes any download link - use ExtensionSettings with an addons.mozilla.org install_url.' }
        if ($sub -eq '' -and $Name -eq 'Extensions') {
            $v = Try-Get { ($(if ($Data -is [array]) { @($Data) -join "`n" } else { [string]$Data })) | ConvertFrom-Json }
            if ($v -and @($v.Install | Where-Object { $_ }).Count) { return 'Firefox Extensions.Install takes any download link - use ExtensionSettings with an addons.mozilla.org install_url.' }
            return $null
        }
        if ($sub -eq '' -and $Name -eq 'ExtensionSettings') { return (Get-ExtensionSettingsProblem $Data $true) }
        if ($sub -match '^ExtensionSettings\\([^\\]+)(\\(.*))?$') {
            # the same settings written as registry keys: ExtensionSettings\<id>\install_url ...
            $id = $Matches[1]; $deeper = [string]$Matches[3]
            if ($deeper -match '^install_sources' -or $Name -eq 'install_sources') { return 'ExtensionSettings: install_sources lets people install extensions from outside the official stores.' }
            if ($Name -eq 'install_url') {
                if ([string]$Data -notmatch $ExtAmoUrl) { return ('ExtensionSettings: {0} would come from {1}, not an official store.' -f $id, $Data) }
                return (Test-ExtensionApproved $id)
            }
            if ($Name -eq 'installation_mode' -and @('force_installed', 'normal_installed') -contains [string]$Data) { return (Test-ExtensionApproved $id) }
        }
    }
    return $null
}

# A setting this PC no longer accepts: put back what was there before the agent wrote it
function Undo-RegItem($Base, $State, [string]$StateId) {
    if (-not $State.ContainsKey($StateId)) { return $false }
    $e = $State[$StateId]
    if ([string]$e.kind -eq 'reglist') { Set-RegKeyValues $Base ([string]$e.key) (ConvertTo-ValueMap $e.prev) }
    elseif ($e.prev -and $e.prev.exists) { Set-RegValue $Base ([string]$e.key) ([string]$e.name) ([string]$e.prev.type) $e.prev.data }
    else { Remove-RegValue $Base ([string]$e.key) ([string]$e.name) }
    $State.Remove($StateId)
    return $true
}

function Get-RegValue($Hklm, [string]$Key, [string]$Name) {
    $k = $Hklm.OpenSubKey($Key.Substring(5), $false)
    if (-not $k) { return @{ exists = $false } }
    try {
        if (@($k.GetValueNames()) -notcontains $Name) { return @{ exists = $false } }
        $d = $k.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
        if ($d -is [byte[]]) { $d = [Convert]::ToBase64String($d) }
        return @{ exists = $true; type = [string]$k.GetValueKind($Name); data = $d }
    } finally { $k.Close() }
}

function Set-RegValue($Hklm, [string]$Key, [string]$Name, [string]$Type, $Data) {
    $k = $Hklm.CreateSubKey($Key.Substring(5), $true)
    try {
        switch ($Type) {
            'DWord'        { $k.SetValue($Name, [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32][int64]$Data), 0), 'DWord') }
            'QWord'        { $k.SetValue($Name, [int64]$Data, 'QWord') }
            'MultiString'  { $k.SetValue($Name, [string[]]@($Data), 'MultiString') }
            'ExpandString' { $k.SetValue($Name, [string]$Data, 'ExpandString') }
            'Binary'       { $k.SetValue($Name, [Convert]::FromBase64String([string]$Data), 'Binary') }
            default        { $k.SetValue($Name, [string]$Data, 'String') }
        }
    } finally { $k.Close() }
}

function Remove-RegValue($Hklm, [string]$Key, [string]$Name) {
    $k = $Hklm.OpenSubKey($Key.Substring(5), $true)
    if ($k) { try { $k.DeleteValue($Name, $false) } finally { $k.Close() } }
}

# Every value of a key: name -> @{ type; data } (an Administrative Template list)
function Get-RegKeyValues($Hklm, [string]$Key) {
    $out = [ordered]@{}
    $k = $Hklm.OpenSubKey($Key.Substring(5), $false)
    if (-not $k) { return $out }
    try {
        foreach ($n in @($k.GetValueNames())) {
            if ($n -eq '') { continue }
            $d = $k.GetValue($n, $null, 'DoNotExpandEnvironmentNames')
            if ($d -is [byte[]]) { $d = [Convert]::ToBase64String($d) }
            $out[$n] = @{ type = [string]$k.GetValueKind($n); data = $d }
        }
    } finally { $k.Close() }
    return $out
}

# Replace every value of a key with these (name -> @{ type; data })
function Set-RegKeyValues($Hklm, [string]$Key, $Values) {
    $k = $Hklm.CreateSubKey($Key.Substring(5), $true)
    try { foreach ($n in @($k.GetValueNames())) { if ($n -ne '') { $k.DeleteValue($n, $false) } } } finally { $k.Close() }
    foreach ($n in @($Values.Keys)) { Set-RegValue $Hklm $Key $n ([string]$Values[$n].type) $Values[$n].data }
}

# name -> @{ type; data } from a JSON object (or a dictionary)
function ConvertTo-ValueMap($Obj, [switch]$Pairs) {
    $m = [ordered]@{}
    if ($null -eq $Obj) { return $m }
    $props = $(if ($Obj -is [System.Collections.IDictionary]) { @($Obj.Keys | ForEach-Object { @{ Name = $_; Value = $Obj[$_] } }) } else { @($Obj.PSObject.Properties) })
    foreach ($p in $props) {
        $v = $p.Value
        if ($Pairs) { $m[[string]$p.Name] = @{ type = [string]@($v)[0]; data = @($v)[1] } }
        else        { $m[[string]$p.Name] = @{ type = [string]$v.type; data = $v.data } }
    }
    return $m
}

function Test-ListSame($Cur, $Want) {
    if (@($Cur.Keys).Count -ne @($Want.Keys).Count) { return $false }
    foreach ($n in @($Want.Keys)) {
        if (-not $Cur.Contains($n)) { return $false }
        if (-not (Test-RegSame (@{ exists = $true; type = $Cur[$n].type; data = $Cur[$n].data }) ([string]$Want[$n].type) $Want[$n].data)) { return $false }
    }
    return $true
}

function Test-RegSame($Cur, [string]$Type, $Want) {
    if (-not $Cur.exists -or [string]$Cur.type -ne $Type) { return $false }
    switch ($Type) {
        'DWord'       { return (([int64]$Cur.data -band [int64]4294967295) -eq [int64]$Want) }
        'QWord'       { return ([int64]$Cur.data -eq [int64]$Want) }
        'MultiString' { return ((@($Cur.data) -join "`n") -ceq (@($Want) -join "`n")) }
        default       { return ([string]$Cur.data -ceq [string]$Want) }
    }
}

# What the domain's Group Policy sets (registry values and security settings), by GPO name
function Get-GpoManaged {
    $set = @{}; $names = @{}
    foreach ($g in (Cim RSOP_GPO 'root\rsop\computer')) { $names[[string]$g.id] = [string]$g.name }
    foreach ($s in (Cim RSOP_RegistryPolicySetting 'root\rsop\computer' 'precedence=1')) {
        if ([string]$s.GPOID -eq 'LocalGPO' -or -not $s.registryKey) { continue }
        $set[('hklm\' + [string]$s.registryKey + '|' + [string]$s.valueName).ToLower()] = $names[[string]$s.GPOID]
    }
    foreach ($cls in @('RSOP_SecuritySettingNumeric', 'RSOP_SecuritySettingBoolean')) {
        foreach ($s in (Cim $cls 'root\rsop\computer' 'precedence=1')) {
            if ([string]$s.GPOID -eq 'LocalGPO' -or -not $s.KeyName) { continue }
            $set[('sec:' + [string]$s.KeyName).ToLower()] = $names[[string]$s.GPOID]
        }
    }
    return $set
}

function Set-SecPol([hashtable]$Values) {
    $base = Join-Path $env:TEMP ('secpol-' + [guid]::NewGuid().ToString('N'))
    try {
        $lines = @('[Unicode]', 'Unicode=yes', '[System Access]')
        foreach ($k in $Values.Keys) { $lines += ('{0} = {1}' -f $k, [int]$Values[$k]) }
        $lines += @('[Version]', 'signature="$CHICAGO$"', 'Revision=1')
        Set-Content -LiteralPath "$base.inf" -Value $lines -Encoding Unicode
        $null = & "$env:SystemRoot\System32\secedit.exe" /configure /db "$base.sdb" /cfg "$base.inf" /areas SECURITYPOLICY /quiet 2>$null
        return $LASTEXITCODE
    } finally { Remove-Item -LiteralPath "$base.inf", "$base.sdb", "$base.jfm" -Force -ErrorAction SilentlyContinue }
}

# Another enabled administrator besides the built-in one (so disabling it cannot lock everyone out)
function Test-OtherAdmin {
    foreach ($a in (Get-Accounts)) { if ($a.admin -and $a.enabled -and -not $a.builtin) { return $true } }
    return $false
}

function Read-PolicyState {
    $h = @{}
    $o = Try-Get { Get-Content -LiteralPath $PolicyStateFile -Raw -ErrorAction Stop | ConvertFrom-Json }
    if ($o -and $o.items) { foreach ($p in $o.items.PSObject.Properties) { $h[$p.Name] = $p.Value } }
    return $h
}

function Save-PolicyState([hashtable]$Items) {
    try { Set-Content -LiteralPath $PolicyStateFile -Value ([ordered]@{ items = $Items } | ConvertTo-Json -Depth 6) -Encoding UTF8 }
    catch { Write-Log ('Could not save the policy state: {0}' -f $_) 'WARN' }
}

# The real reason, without PowerShell's "Exception calling ..." wrapper
function Get-InnerMessage($Err) {
    $e = $Err.Exception
    while ($e.InnerException) { $e = $e.InnerException }
    return ([string]$e.Message).Trim()
}

# ---------------------------------------------------------- user settings ---
#
# User Configuration settings (keys under HKCU\) go into every user profile on the
# PC and into the default profile, so new users get them at their first sign-in -
# as Group Policy does. A signed-in user's hive is already loaded (HKEY_USERS\<SID>);
# the others are loaded for the moment (reg load) and unloaded again afterwards.
# What a setting replaces is kept per profile, so it can be put back.

function Get-UserProfiles {
    $out = New-Object System.Collections.ArrayList
    $pl  = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    foreach ($k in @(Get-ChildItem -LiteralPath $pl -ErrorAction SilentlyContinue)) {
        $sid = [string]$k.PSChildName
        if ($sid -notmatch '^S-1-(5-21|12-1)-[0-9-]+$') { continue }      # local, domain and Entra ID users
        $path = [string](Try-Get { (Get-ItemProperty -LiteralPath $k.PSPath -Name ProfileImagePath -ErrorAction Stop).ProfileImagePath })
        if (-not $path) { continue }
        $hive = Join-Path ([Environment]::ExpandEnvironmentVariables($path)) 'NTUSER.DAT'
        if (-not (Test-Path -LiteralPath $hive)) { continue }
        [void]$out.Add(@{ sid = $sid; name = (Split-Path -Leaf $path); hive = $hive; key = $null; mount = $null; error = $null })
    }
    $def = [string](Try-Get { (Get-ItemProperty -LiteralPath $pl -Name Default -ErrorAction Stop).Default })
    if ($def) {
        $dh = Join-Path ([Environment]::ExpandEnvironmentVariables($def)) 'NTUSER.DAT'
        if (Test-Path -LiteralPath $dh) { [void]$out.Add(@{ sid = 'default'; name = 'Default profile'; hive = $dh; key = $null; mount = $null; error = $null }) }
    }
    return ,@($out)
}

function Open-UserHive($P) {
    if (-not $Script:UsersRoot) { $Script:UsersRoot = [Microsoft.Win32.RegistryKey]::OpenBaseKey('Users', 'Registry64') }
    if ($P.sid -ne 'default') {
        $k = Try-Get { $Script:UsersRoot.OpenSubKey($P.sid, $true) }
        if ($k) { $P.key = $k; return }                                     # signed in: already loaded
    }
    $m = 'itinv_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $null = cmd.exe /c ('reg.exe load "HKU\{0}" "{1}" >nul 2>&1' -f $m, $P.hive)
    if ($LASTEXITCODE -ne 0) { $P.error = 'the profile could not be opened (in use?)'; return }
    $P.mount = $m
    $P.key = Try-Get { $Script:UsersRoot.OpenSubKey($m, $true) }
    if (-not $P.key) { $P.error = 'the profile could not be opened'; Close-UserHive $P }
}

function Close-UserHive($P) {
    if ($P.key) { try { $P.key.Close() } catch { } ; $P.key = $null }
    if ($P.mount) {
        for ($i = 0; $i -lt 5; $i++) {
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
            $null = cmd.exe /c ('reg.exe unload "HKU\{0}" >nul 2>&1' -f $P.mount)
            if ($LASTEXITCODE -eq 0) { break }
            Start-Sleep -Milliseconds 500
        }
        if ($LASTEXITCODE -ne 0) { Write-Log ('Could not unload the registry of {0} (HKU\{1}); Windows unloads it at restart.' -f $P.name, $P.mount) 'WARN' }
        $P.mount = $null
    }
}

# The user profiles, opened once per run (only when a user setting needs them)
function Get-OpenUserHives {
    if ($null -eq $Script:UserHives) {
        $Script:UserHives = Get-UserProfiles
        foreach ($P in $Script:UserHives) { Open-UserHive $P }
    }
    return ,@($Script:UserHives)
}

function Close-UserHives {
    if ($Script:UserHives) { foreach ($P in $Script:UserHives) { Close-UserHive $P } }
    $Script:UserHives = $null
    if ($Script:UsersRoot) { try { $Script:UsersRoot.Close() } catch { } ; $Script:UsersRoot = $null }
}

# What the domain's Group Policy sets for one user (RSoP), by GPO name
function Get-UserGpo([string]$Sid) {
    if (-not $Script:UserGpo) { $Script:UserGpo = @{} }
    if ($Script:UserGpo.ContainsKey($Sid)) { return $Script:UserGpo[$Sid] }
    $set = @{}
    if ($Sid -ne 'default') {
        $ns = 'root\rsop\user\' + $Sid.Replace('-', '_')
        $names = @{}
        foreach ($g in (Cim RSOP_GPO $ns)) { $names[[string]$g.id] = [string]$g.name }
        foreach ($x in (Cim RSOP_RegistryPolicySetting $ns 'precedence=1')) {
            if ([string]$x.GPOID -eq 'LocalGPO' -or -not $x.registryKey) { continue }
            $set[('hkcu\' + [string]$x.registryKey + '|' + [string]$x.valueName).ToLower()] = $names[[string]$x.GPOID]
        }
    }
    $Script:UserGpo[$Sid] = $set
    return $set
}

# One registry setting on one hive: $Base = HKLM, or a user's hive for HKCU\ keys.
# Records what it replaced in $State[$StateId]. Returns @{ status; message; before }.
function Invoke-RegItem($Base, $It, [string]$StateId, $Gpo, $State, [string]$Sid) {
    $r = @{ status = 'failed'; message = $null; before = $null }
    $key = [string]$It.key; $name = [string]$It.name; $type = [string]$It.type
    $op = $(if ($It.op) { [string]$It.op } else { 'set' })
    if (-not (Test-PolicyPath $key $(if ($op -eq 'list') { 'list' } else { $name }))) { throw 'This registry location is not allowed.' }
    if ($op -eq 'list') {
        # an Administrative Template list: the key holds exactly these values
        $pre = ($key + '|').ToLower(); $g = $null
        foreach ($gk in @($Gpo.Keys)) { if ($gk.StartsWith($pre)) { $g = $Gpo[$gk]; break } }
        if ($g) { $r.status = 'managed_by_gpo'; $r.message = ('Set by Group Policy "{0}" - left to the domain.' -f $g); return $r }
        $vals = ConvertTo-ValueMap $It.values -Pairs
        foreach ($n in @($vals.Keys)) { if (-not (Test-PolicyPath $key $n)) { throw 'This registry location is not allowed.' } }
        foreach ($n in @($vals.Keys)) {
            $bad = Get-ExtensionProblem $key $n $vals[$n].data
            if ($bad) { if (Undo-RegItem $Base $State $StateId) { $bad += ' What this setting had put on the PC was taken back.' }; throw $bad }
        }
        $cur = Get-RegKeyValues $Base $key
        if (Test-ListSame $cur $vals) { $r.status = 'compliant'; return $r }
        $r.before = ('{0} value(s)' -f @($cur.Keys).Count)
        Set-RegKeyValues $Base $key $vals
        if (-not $State.ContainsKey($StateId)) { $State[$StateId] = [ordered]@{ kind = 'reglist'; key = $key; prev = $cur; policy = $It.policy; sid = $Sid } }
        if (-not (Test-ListSame (Get-RegKeyValues $Base $key) $vals)) { throw 'The values did not stick.' }
        $r.status = 'applied'
        return $r
    }
    if ($op -ne 'delete') {
        $bad = Get-ExtensionProblem $key $name $It.data
        if ($bad) { if (Undo-RegItem $Base $State $StateId) { $bad += ' What this setting had put on the PC was taken back.' }; throw $bad }
    }
    $g = $Gpo[($key + '|' + $name).ToLower()]
    if ($g) { $r.status = 'managed_by_gpo'; $r.message = ('Set by Group Policy "{0}" - left to the domain.' -f $g); return $r }
    $cur = Get-RegValue $Base $key $name
    if ($op -eq 'delete') {
        if (-not $cur.exists) { $r.status = 'compliant'; return $r }
        $r.before = [string]$cur.data
        Remove-RegValue $Base $key $name
        if (-not $State.ContainsKey($StateId)) { $State[$StateId] = [ordered]@{ kind = 'registry'; key = $key; name = $name; prev = $cur; policy = $It.policy; sid = $Sid } }
        if ((Get-RegValue $Base $key $name).exists) { throw 'The value could not be removed.' }
        $r.status = 'applied'
        return $r
    }
    if (Test-RegSame $cur $type $It.data) { $r.status = 'compliant'; return $r }
    if (-not $cur.exists -and $It.ok_if_absent) { $r.status = 'compliant'; $r.message = 'Not set; the Windows default already meets the policy.'; return $r }
    $r.before = $(if ($cur.exists) { [string]$cur.data } else { '(not set)' })
    Set-RegValue $Base $key $name $type $It.data
    # remember what was there (first change only) - only once the write went through
    if (-not $State.ContainsKey($StateId)) { $State[$StateId] = [ordered]@{ kind = 'registry'; key = $key; name = $name; prev = $cur; policy = $It.policy; sid = $Sid } }
    if (-not (Test-RegSame (Get-RegValue $Base $key $name) $type $It.data)) { throw 'The value did not stick.' }
    $r.status = 'applied'
    return $r
}

# A user setting (HKCU\...) in every user profile; one result for all of them
function Invoke-UserItem($It, [string]$Id, $State) {
    $chk = $(if ([string]$It.op -eq 'list') { 'list' } else { [string]$It.name })
    if (-not (Test-PolicyPath ([string]$It.key) $chk)) { throw 'This registry location is not allowed.' }
    $hives = Get-OpenUserHives
    if (-not $hives.Count) { return @{ status = 'compliant'; message = 'No user profiles on this PC yet.'; before = $null } }
    $n = @{}; $msgs = New-Object System.Collections.ArrayList; $before = $null
    foreach ($P in $hives) {
        if (-not $P.key) { $n['failed'] = 1 + [int]$n['failed']; [void]$msgs.Add(('{0}: {1}' -f $P.name, $P.error)); continue }
        try {
            $x = Invoke-RegItem $P.key $It ($Id + '#u#' + $P.sid) (Get-UserGpo $P.sid) $State $P.sid
            $n[$x.status] = 1 + [int]$n[$x.status]
            if ($x.status -eq 'managed_by_gpo') { [void]$msgs.Add(('{0}: {1}' -f $P.name, $x.message)) }
            if ($x.before -and -not $before) { $before = $x.before }
        } catch {
            $n['failed'] = 1 + [int]$n['failed']
            [void]$msgs.Add(('{0}: {1}' -f $P.name, (Get-InnerMessage $_)))
        }
    }
    $status = 'compliant'
    if ($n['failed']) { $status = 'failed' }
    elseif ($n['applied']) { $status = 'applied' }
    elseif ($n['managed_by_gpo'] -and -not $n['compliant']) { $status = 'managed_by_gpo' }
    $msg = ('{0} user profile(s): {1} changed, {2} already set' -f $hives.Count, [int]$n['applied'], [int]$n['compliant'])
    if ($n['managed_by_gpo']) { $msg += (', {0} left to Group Policy' -f $n['managed_by_gpo']) }
    if ($n['failed']) { $msg += (', {0} failed' -f $n['failed']) }
    if ($msgs.Count) { $msg += ' - ' + ((@($msgs) | Select-Object -First 3) -join '; ') }
    return @{ status = $status; message = $msg; before = $before }
}

# A unix time as local time for the log
function ConvertFrom-UnixTime([long]$T) { return ([DateTime]'1970-01-01').AddSeconds($T).ToLocalTime().ToString('ddd d MMM HH:mm') }

# A settings pause whose time is up while no server answers (or the check-in is not due): apply the
# settings again from the last signed policy block this PC received (agent 1.51.0)
function Invoke-SettingsPauseEnd {
    $pu = [long](Read-State)['settings_pause']
    if (-not $pu -or $pu -gt (Get-UnixNow) -or -not (Test-Admin)) { return }
    $c = Read-HelloCache
    $part = $(if ($c -and $c.parts) { $c.parts.policy } else { $null })
    if (-not $part -or -not $part.policy_json) { return }
    $keep = $Script:Hello
    try {
        $Script:Hello = [pscustomobject]@{ auth = 'device'; policy_json = [string]$part.policy_json; policy_sig = [string]$part.policy_sig }
        $res = Invoke-Policies
        if ($res -and -not $res.error) { Save-State @{ policy_rev = '' } }    # the results go at the next check-in with a server
    } finally { $Script:Hello = $keep }
}

function Invoke-Policies {
    $h = $Script:Hello
    if (-not $h -or $h.auth -ne 'device' -or $null -eq $h.policy_json) { return $null }   # older server, or not enrolled yet
    if ([string]$h.policy_sig -ne (Get-HmacHex (Get-SignKey) ([string]$h.policy_json))) {
        Write-Log 'Policy settings ignored: the signature does not match.' 'WARN'
        return [ordered]@{ error = 'signature' }
    }
    if (-not (Test-Admin)) { return [ordered]@{ error = 'not_admin' } }
    $Script:ExtApproval = $null                                     # extension approvals: checked again each run
    $P       = ConvertFrom-Json ([string]$h.policy_json)
    $want    = @($P.items | Where-Object { $_ })
    # paused on this PC from the inventory (agent 1.51.0): its settings are put back until then,
    # and applied again when the time is up (Invoke-SettingsPauseEnd when no server answers)
    $pu = [long]$P.pause
    $had = [long](Read-State)['settings_pause']
    if ($pu -gt (Get-UnixNow)) {
        $want = @()
        if ($had -ne $pu) { Write-Log ('Settings: paused from the inventory until {0} - the settings its policies made are put back.' -f (ConvertFrom-UnixTime $pu)) 'WARN'; Save-State @{ settings_pause = $pu } }
    } elseif ($had) {
        Save-State @{ settings_pause = $null }
        Write-Log 'Settings: the pause is over - the policies are applied again.' 'OK'
    }
    $state   = Read-PolicyState
    $gpo     = Try-Get { Get-GpoManaged } @{}
    $hk      = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $sec     = $null
    $seen    = @{}
    $results = New-Object System.Collections.ArrayList

    foreach ($it in $want) {
        $id = [string]$it.id
        $seen[$id] = $true
        $r = [ordered]@{ id = $id; policy = $it.policy; status = 'failed'; message = $null; before = $null }
        try {
            switch ([string]$it.kind) {
                'registry' {
                    if (([string]$it.key) -match '^HKCU\\') { $x = Invoke-UserItem $it $id $state }          # every user profile
                    else { $x = Invoke-RegItem $hk $it $id $gpo $state '' }
                    $r.status = $x.status; $r.message = $x.message; $r.before = $x.before
                }
                'secpol' {
                    $name = [string]$it.name; $val = [int]$it.data
                    if ($SecPolNames -notcontains $name) { throw 'This security setting is not allowed.' }
                    $g = $gpo[('sec:' + $name).ToLower()]
                    if ($g) { $r.status = 'managed_by_gpo'; $r.message = ('Set by Group Policy "{0}" - left to the domain.' -f $g); break }
                    if ($null -eq $sec) { $sec = Get-SecurityPolicy }
                    if ($null -eq $sec) { throw 'The security policy could not be read.' }
                    $cur = $sec[$name]
                    if ($null -ne $cur -and [int]$cur -eq $val) { $r.status = 'compliant'; break }
                    if ($name -eq 'EnableAdminAccount' -and $val -eq 0 -and -not (Test-OtherAdmin)) {
                        throw 'Left enabled: there is no other administrator account on this PC.'
                    }
                    $r.before = [string]$cur
                    $code = Set-SecPol @{ $name = $val }
                    $sec = Get-SecurityPolicy
                    if (-not $state.ContainsKey($id) -and $null -ne $sec -and [string]$sec[$name] -ne [string]$cur) {
                        $state[$id] = [ordered]@{ kind = 'secpol'; name = $name; prev = $cur; policy = $it.policy }
                    }
                    if ($null -eq $sec -or $null -eq $sec[$name] -or [int]$sec[$name] -ne $val) { throw ('secedit could not set it (exit code {0}).' -f $code) }
                    $r.status = 'applied'
                }
                'action' {
                    if ([string]$it.name -ne 'firewall_on') { throw 'Unknown action.' }
                    $off = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { -not [bool]$_.Enabled } | ForEach-Object { [string]$_.Name })
                    if (-not $off.Count) { $r.status = 'compliant'; break }
                    $r.before = 'Off for: ' + ($off -join ', ')
                    Set-NetFirewallProfile -Profile $off -Enabled True -ErrorAction Stop
                    if (-not $state.ContainsKey($id)) { $state[$id] = [ordered]@{ kind = 'action'; name = 'firewall_on'; prev = $off; policy = $it.policy } }
                    $still = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { -not [bool]$_.Enabled } | ForEach-Object { [string]$_.Name })
                    if ($still.Count) { $r.status = 'managed_by_gpo'; $r.message = 'Turned on, but Group Policy keeps it off for: ' + ($still -join ', '); break }
                    $r.status = 'applied'
                }
                default { throw 'Unknown kind of setting.' }
            }
        } catch { $r.status = 'failed'; $r.message = Get-InnerMessage $_ }
        [void]$results.Add($r)
    }

    # Settings no longer given to this PC: put back what was there before (a user
    # setting per profile - "<id>#u#<sid>" - with one result for the setting)
    $undo = [ordered]@{}
    foreach ($sk in @($state.Keys)) {
        $id = ($sk -split '#u#')[0]
        if ($seen.ContainsKey($id)) { continue }
        $e = $state[$sk]
        if (-not $undo.Contains($id)) { $undo[$id] = @{ policy = $e.policy; failed = 0; msgs = New-Object System.Collections.ArrayList } }
        $u = $undo[$id]
        try {
            $base = $hk
            if ($e.sid) {
                $P = @(Get-OpenUserHives | Where-Object { $_.sid -eq [string]$e.sid })[0]
                if (-not $P) { $state.Remove($sk); continue }                    # that user profile is gone
                if (-not $P.key) { throw ('{0}: {1}' -f $P.name, $P.error) }
                $base = $P.key
            }
            switch ([string]$e.kind) {
                'registry' {
                    if (-not (Test-PolicyPath ([string]$e.key) ([string]$e.name))) { throw 'This registry location is not allowed.' }
                    if ($e.prev -and $e.prev.exists) { Set-RegValue $base ([string]$e.key) ([string]$e.name) ([string]$e.prev.type) $e.prev.data }
                    else { Remove-RegValue $base ([string]$e.key) ([string]$e.name) }
                }
                'reglist' {
                    if (-not (Test-PolicyPath ([string]$e.key) 'list')) { throw 'This registry location is not allowed.' }
                    Set-RegKeyValues $base ([string]$e.key) (ConvertTo-ValueMap $e.prev)
                }
                'secpol' {
                    if ($null -ne $e.prev -and $SecPolNames -contains [string]$e.name) { $null = Set-SecPol @{ ([string]$e.name) = [int]$e.prev } }
                }
                'action' {
                    $p = @(@($e.prev) | Where-Object { $_ } | ForEach-Object { [string]$_ })
                    if ($p.Count) { Set-NetFirewallProfile -Profile $p -Enabled False -ErrorAction Stop }
                }
            }
            $state.Remove($sk)
        } catch { $u.failed++; [void]$u.msgs.Add('Could not put it back: ' + (Get-InnerMessage $_)) }
    }
    foreach ($id in @($undo.Keys)) {
        $u = $undo[$id]
        $r = [ordered]@{ id = $id; policy = $u.policy; status = 'removed'; message = 'Put back as it was.'; before = $null }
        if ($u.failed) { $r.status = 'failed'; $r.message = ((@($u.msgs) | Select-Object -First 3) -join '; ') }
        [void]$results.Add($r)
    }
    $hk.Close()
    Close-UserHives
    Save-PolicyState $state
    # settings Windows takes only through Group Policy processing: into the local Group Policy too (1.28.0)
    try { Sync-LocalGpo $want $results } catch { Write-Log ('Local Group Policy: {0}' -f (Get-InnerMessage $_)) 'WARN' }

    $n = @{}; foreach ($x in $results) { $n[$x.status] = 1 + [int]$n[$x.status] }
    if ($results.Count) {
        Write-Log ('Policies: {0} applied, {1} already as required, {2} put back, {3} left to Group Policy, {4} failed' -f
            [int]$n['applied'], [int]$n['compliant'], [int]$n['removed'], [int]$n['managed_by_gpo'], [int]$n['failed']) $(if ($n['failed']) { 'WARN' } else { 'INFO' })
    }
    return [ordered]@{ items = @($results) }
}

# ---------------------------------------------------- local Group Policy ---
#
# Some Administrative Template policies are read by their own Group Policy extension
# (clientExtension in the ADMX: Delivery Optimization business hours, Windows Search, TCP/IP,
# Offline Files...). Windows takes those only from a Group Policy object, not from the
# registry alone. So (agent 1.28.0) they are also written into the PC's local Group Policy -
# Registry.pol and gpt.ini, as gpedit.msc does - and a policy refresh is started. The server
# names the extension ('gp'); the PC also looks the policy up in its own Windows policy
# definitions ('admx'), so a policy that gets an extension in a later Windows release is
# caught too. The entries written are remembered (state lgpo_owned) and taken out again
# when the setting is removed; anything else in the local Group Policy is left as it is.

$GpRegistryCse = '{35378EAC-683F-11D2-A89A-00C04FBBCFA2}'
$GpToolMachine = '{D02B1F72-3407-48AE-BA88-E8213C6761F1}'
$GpToolUser    = '{D02B1F73-3407-48AE-BA88-E8213C6761F1}'

function Get-GpRoot {
    $sys = Join-Path $env:SystemRoot 'System32'
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $sys = Join-Path $env:SystemRoot 'Sysnative' }
    return (Join-Path $sys 'GroupPolicy')
}

# This PC's own policy definitions: "namespace:policy" (lower case) -> extension GUID.
# Worked out again only when the definitions change (a Windows update adds new ones).
function Get-LocalCseMap {
    if ($null -ne $Script:LocalCse) { return $Script:LocalCse }
    $map = @{}
    $dir = Join-Path $env:SystemRoot 'PolicyDefinitions'
    $files = @(Get-ChildItem -LiteralPath $dir -Filter '*.admx' -File -ErrorAction SilentlyContinue)
    $last = @($files | Sort-Object LastWriteTimeUtc | Select-Object -Last 1)
    $stamp = '{0}|{1}' -f $files.Count, $(if ($last.Count) { $last[0].LastWriteTimeUtc.ToString('o') } else { '' })
    $cache = Join-Path $Cfg.Dir 'admx-cse.json'
    $c = Try-Get { Get-Content -LiteralPath $cache -Raw -ErrorAction Stop | ConvertFrom-Json }
    if ($c -and [string]$c.stamp -eq $stamp -and $c.map) {
        foreach ($p in $c.map.PSObject.Properties) { $map[$p.Name] = [string]$p.Value }
    } else {
        foreach ($f in $files) {
            $t = Try-Get { [IO.File]::ReadAllText($f.FullName) }
            if (-not $t -or $t.IndexOf('clientExtension') -lt 0) { continue }        # most files have none
            $x = Try-Get { [xml]$t }
            if (-not $x) { continue }
            $ns = [string]$x.policyDefinitions.policyNamespaces.target.namespace
            foreach ($p in @($x.policyDefinitions.policies.policy)) {
                $g = ([string]$p.clientExtension).ToUpper()
                if ($g -and $g -ne $GpRegistryCse) { $map[($ns + ':' + [string]$p.name).ToLower()] = $g }
            }
        }
        try { Set-Content -LiteralPath $cache -Value (@{ stamp = $stamp; map = $map } | ConvertTo-Json -Compress) -Encoding UTF8 } catch { }
    }
    $Script:LocalCse = $map
    return $map
}

# Registry.pol: "PReg" + version 1, then [key;name;type;size;data] in UTF-16
function Read-RegistryPol([string]$Path) {
    $list = New-Object System.Collections.ArrayList
    if (-not (Test-Path -LiteralPath $Path)) { return ,$list }
    $b = [IO.File]::ReadAllBytes($Path)
    if ($b.Length -lt 8) { return ,$list }
    if ([BitConverter]::ToUInt32($b, 0) -ne 0x67655250) { throw ('{0} is not a Registry.pol file.' -f $Path) }
    $u = [Text.Encoding]::Unicode
    $i = 8
    $str = {
        param([int]$At)
        $e = $At
        while ($e + 1 -lt $b.Length -and -not ($b[$e] -eq 0 -and $b[$e + 1] -eq 0)) { $e += 2 }
        return @($u.GetString($b, $At, $e - $At), ($e + 2))
    }
    while ($i + 1 -lt $b.Length) {
        if ($b[$i] -ne 0x5B -or $b[$i + 1] -ne 0) { throw ('{0}: unexpected data at byte {1}.' -f $Path, $i) }    # [
        $i += 2
        $r = & $str $i; $key = $r[0]; $i = $r[1] + 2                                  # ;
        $r = & $str $i; $name = $r[0]; $i = $r[1] + 2                                 # ;
        $type = [BitConverter]::ToUInt32($b, $i); $i += 6
        $size = [int][BitConverter]::ToUInt32($b, $i); $i += 6
        $data = New-Object byte[] $size
        if ($size) { [Array]::Copy($b, $i, $data, 0, $size) }
        $i += $size + 2                                                                # ]
        [void]$list.Add([pscustomobject]@{ key = $key; name = $name; type = [uint32]$type; data = $data })
    }
    return ,$list
}

function Write-RegistryPol([string]$Path, $List) {
    $ms = New-Object IO.MemoryStream
    $w  = New-Object IO.BinaryWriter($ms)
    $u  = [Text.Encoding]::Unicode
    $w.Write([uint32]0x67655250); $w.Write([uint32]1)
    $semi = [byte[]]$u.GetBytes(';')
    foreach ($e in $List) {
        $w.Write([byte[]]$u.GetBytes('['))
        $w.Write([byte[]]$u.GetBytes([string]$e.key + [char]0)); $w.Write($semi)
        $w.Write([byte[]]$u.GetBytes([string]$e.name + [char]0)); $w.Write($semi)
        $w.Write([uint32]$e.type); $w.Write($semi)
        $w.Write([uint32]([byte[]]$e.data).Length); $w.Write($semi)
        if (([byte[]]$e.data).Length) { $w.Write([byte[]]$e.data) }
        $w.Write([byte[]]$u.GetBytes(']'))
    }
    $w.Flush()
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [IO.File]::WriteAllBytes($Path, $ms.ToArray())
}

# A value as Registry.pol keeps it: @(type, bytes)
function ConvertTo-PolData([string]$Type, $Data) {
    $u = [Text.Encoding]::Unicode
    switch ($Type) {
        'DWord'        { return @(4, [BitConverter]::GetBytes([uint32][int64]$Data)) }
        'QWord'        { return @(11, [BitConverter]::GetBytes([int64]$Data)) }
        'MultiString'  { return @(7, $u.GetBytes((@($Data | ForEach-Object { [string]$_ }) -join [char]0) + [char]0 + [char]0)) }
        'ExpandString' { return @(2, $u.GetBytes([string]$Data + [char]0)) }
        'Binary'       { return @(3, [Convert]::FromBase64String([string]$Data)) }
        default        { return @(1, $u.GetBytes([string]$Data + [char]0)) }
    }
}

# The local Group Policy entries for one registry operation of a setting
function Get-PolEntries($It) {
    $key = ([string]$It.key).Substring(5)
    $op = $(if ($It.op) { [string]$It.op } else { 'set' })
    $sp = [Text.Encoding]::Unicode.GetBytes(' ' + [char]0)
    $out = @()
    if ($op -eq 'set') {
        $d = ConvertTo-PolData ([string]$It.type) $It.data
        $out += [pscustomobject]@{ key = $key; name = [string]$It.name; type = [uint32]$d[0]; data = [byte[]]$d[1] }
    } elseif ($op -eq 'delete') {
        $out += [pscustomobject]@{ key = $key; name = ('**del.' + [string]$It.name); type = [uint32]1; data = $sp }
    } elseif ($op -eq 'list') {
        $out += [pscustomobject]@{ key = $key; name = '**delvals.'; type = [uint32]1; data = $sp }
        if ($It.values) {
            foreach ($p in $It.values.PSObject.Properties) {
                $d = ConvertTo-PolData ([string]@($p.Value)[0]) (@($p.Value)[1])
                $out += [pscustomobject]@{ key = $key; name = [string]$p.Name; type = [uint32]$d[0]; data = [byte[]]$d[1] }
            }
        }
    }
    return $out
}

# gpt.ini helpers
function Get-IniValue([string[]]$Lines, [string]$Name) {
    foreach ($l in $Lines) { if ($l -match ('^\s*' + $Name + '\s*=')) { return ($l -split '=', 2)[1].Trim() } }
    return $null
}
function Set-IniValue([string[]]$Lines, [string]$Name, [string]$Value) {
    $out = New-Object System.Collections.ArrayList
    $found = $false
    foreach ($l in $Lines) {
        if ($l -match ('^\s*' + $Name + '\s*=')) { [void]$out.Add($Name + '=' + $Value); $found = $true } else { [void]$out.Add($l) }
    }
    if (-not $found) { [void]$out.Add($Name + '=' + $Value) }
    return ,([string[]]$out.ToArray())
}
# "[{CSE}{tool}][{CSE}{tool}]" with the extensions given added (sorted, as Group Policy keeps it)
function Merge-GpExtensions([string]$Cur, [string[]]$Need, [string]$Tool) {
    $map = @{}
    foreach ($m in [regex]::Matches([string]$Cur, '\[([^\]]*)\]')) {
        $g = @([regex]::Matches($m.Groups[1].Value, '\{[0-9A-Fa-f-]{36}\}') | ForEach-Object { $_.Value.ToUpper() })
        if (-not $g.Count) { continue }
        if (-not $map.ContainsKey($g[0])) { $map[$g[0]] = @{} }
        foreach ($t in @($g | Select-Object -Skip 1)) { $map[$g[0]][$t] = 1 }
    }
    foreach ($n in $Need) {
        $n = $n.ToUpper()
        if (-not $map.ContainsKey($n)) { $map[$n] = @{} }
        $map[$n][$Tool.ToUpper()] = 1
    }
    return (($map.Keys | Sort-Object | ForEach-Object { '[' + $_ + ((@($map[$_].Keys) | Sort-Object) -join '') + ']' }) -join '')
}

# gpt.ini: the extensions each part needs, and a new version so Group Policy reads it again
function Update-GptIni([hashtable]$Cses, [bool]$Machine, [bool]$User) {
    $p = Join-Path (Get-GpRoot) 'gpt.ini'
    $lines = [string[]]@()
    if (Test-Path -LiteralPath $p) { $lines = [string[]]@(Get-Content -LiteralPath $p -ErrorAction Stop) }
    if (-not @($lines | Where-Object { $_ -match '^\s*\[General\]' }).Count) { $lines = [string[]](@('[General]') + $lines) }
    $v = [int64](Get-IniValue $lines 'Version')
    if ($Machine) {
        $lines = Set-IniValue $lines 'gPCMachineExtensionNames' (Merge-GpExtensions (Get-IniValue $lines 'gPCMachineExtensionNames') ([string[]](@($GpRegistryCse) + @($Cses['machine'].Keys))) $GpToolMachine)
        $v = ($v -band 0xFFFF0000L) -bor ((($v -band 0xFFFF) + 1) -band 0xFFFF)
    }
    if ($User) {
        $lines = Set-IniValue $lines 'gPCUserExtensionNames' (Merge-GpExtensions (Get-IniValue $lines 'gPCUserExtensionNames') ([string[]](@($GpRegistryCse) + @($Cses['user'].Keys))) $GpToolUser)
        $v = ($v -band 0xFFFF) -bor (((($v -shr 16) + 1) -band 0xFFFF) -shl 16)
    }
    $lines = Set-IniValue $lines 'Version' ([string]$v)
    [IO.File]::WriteAllLines($p, $lines, [Text.Encoding]::ASCII)
}

function Get-PolSignature($List) {
    return ((@($List) | ForEach-Object { $_.key + '|' + $_.name + '|' + $_.type + '|' + [Convert]::ToBase64String([byte[]]$_.data) }) -join "`n")
}

# After the settings were applied: put the ones with their own extension into the local
# Group Policy (and take out those no longer given), then refresh. $Results: what was applied.
function Sync-LocalGpo($Want, $Results) {
    $ok = @{}
    foreach ($r in @($Results)) { if (@('applied', 'compliant') -contains [string]$r.status) { $ok[[string]$r.id] = 1 } }
    $need = @{ machine = New-Object System.Collections.ArrayList; user = New-Object System.Collections.ArrayList }
    $cses = @{ machine = @{}; user = @{} }
    $local = $null
    foreach ($it in @($Want)) {
        if ([string]$it.kind -ne 'registry' -or -not $ok.ContainsKey([string]$it.id)) { continue }
        $g = [string]$it.gp
        if (-not $g -and $it.admx) {
            if ($null -eq $local) { $local = Get-LocalCseMap }
            $g = [string]$local[([string]$it.admx).ToLower()]
        }
        if (-not $g) { continue }
        $key = [string]$it.key
        if ($key -notmatch '^(HKLM|HKCU)\\') { continue }
        $part = $(if ($key -match '^HKCU\\') { 'user' } else { 'machine' })
        $cses[$part][$g.ToUpper()] = 1
        foreach ($e in @(Get-PolEntries $it)) { [void]$need[$part].Add($e) }
    }
    $st = Read-State
    $owned = @{ machine = @(); user = @() }
    if ($st['lgpo_owned']) { foreach ($k in 'machine', 'user') { $owned[$k] = @($st['lgpo_owned'].$k | Where-Object { $_ }) } }
    if (-not $need.machine.Count -and -not $need.user.Count -and -not $owned.machine.Count -and -not $owned.user.Count) { return }

    $changed = @{ machine = $false; user = $false }
    $nowOwned = @{ machine = @(); user = @() }
    $root = Get-GpRoot
    foreach ($part in 'machine', 'user') {
        $path = Join-Path $root ($(if ($part -eq 'machine') { 'Machine' } else { 'User' }) + '\Registry.pol')
        try {
            $list = Read-RegistryPol $path
            $drop = @{}
            foreach ($o in $owned[$part]) { $drop[([string]$o).ToLower()] = 1 }
            foreach ($e in $need[$part]) { $drop[($e.key + '|' + $e.name).ToLower()] = 1 }
            $keep = New-Object System.Collections.ArrayList
            foreach ($e in $list) { if (-not $drop.ContainsKey(($e.key + '|' + $e.name).ToLower())) { [void]$keep.Add($e) } }
            foreach ($e in $need[$part]) { [void]$keep.Add($e) }
            if ((Get-PolSignature $keep) -ne (Get-PolSignature $list)) {
                if ($keep.Count -or (Test-Path -LiteralPath $path)) { Write-RegistryPol $path $keep; $changed[$part] = $true }
            }
            $nowOwned[$part] = @($need[$part] | ForEach-Object { $_.key + '|' + $_.name })
        } catch {
            Write-Log ('Local Group Policy ({0}) could not be updated: {1}' -f $part, (Get-InnerMessage $_)) 'WARN'
            $nowOwned[$part] = $owned[$part]
        }
    }
    Save-State @{ lgpo_owned = @{ machine = @($nowOwned.machine); user = @($nowOwned.user) } }
    if (-not $changed.machine -and -not $changed.user) { return }
    try { Update-GptIni $cses $changed.machine $changed.user }
    catch { Write-Log ('Local Group Policy: gpt.ini could not be updated: {0}' -f (Get-InnerMessage $_)) 'WARN'; return }
    if ($changed.machine) {
        try { Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\gpupdate.exe') -ArgumentList '/target:computer' -WindowStyle Hidden | Out-Null } catch { }
    }
    Write-Log ('Local Group Policy updated ({0} computer, {1} user entries for settings with their own Group Policy extension){2}.' -f
        $need.machine.Count, $need.user.Count, $(if ($changed.user) { '; user settings apply at each user''s next policy refresh or sign-in' } else { '' })) 'OK'
}

function Get-EventSummary {
    $since = (Get-Date).AddDays(-30)
    $find = {
        param([hashtable]$F)
        $F['StartTime'] = $since
        try { return ,@(Get-WinEvent -FilterHashtable $F -MaxEvents 500 -ErrorAction Stop) } catch { return ,@() }
    }
    $sum = {
        param($List)
        $List = @($List | Where-Object { $null -ne $_ })
        $o = [ordered]@{ count = $List.Count; last = $null }
        if ($List.Count) { $o.last = Iso $List[0].TimeCreated }
        return $o
    }
    $bsod  = & $find @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; Id = 1001 }
    $kp    = & $find @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41 }
    $unexp = & $find @{ LogName = 'System'; ProviderName = 'EventLog'; Id = 6008 }
    $bad   = & $find @{ LogName = 'System'; ProviderName = 'disk'; Id = 7 }                 # bad blocks
    $disk  = & $find @{ LogName = 'System'; ProviderName = 'disk'; Id = 11, 51, 153 }       # controller errors / I-O retries
    # file-system corruption (errors and warnings only: Ntfs 98 is also "volume is healthy")
    $ntfs1 = & $find @{ LogName = 'System'; ProviderName = 'Ntfs'; Id = 55, 98; Level = 1, 2, 3 }
    $ntfs2 = & $find @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Ntfs'; Id = 55, 98; Level = 1, 2, 3 }
    $ntfs  = @($ntfs1) + @($ntfs2)
    $whea  = & $find @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger'; Level = 1, 2, 3 }
    # (agent 1.26.0) fatal / uncorrected errors apart from corrected ones, and how many in the
    # last 7 days, so the server sees a sudden rise
    $wk = (Get-Date).AddDays(-7)
    $wFatal = @($whea | Where-Object { $_.Level -le 2 })
    $wCorr  = @($whea | Where-Object { $_.Level -eq 3 })
    $crash = & $find @{ LogName = 'Application'; ProviderName = 'Application Error'; Id = 1000 }
    $hang  = & $find @{ LogName = 'Application'; ProviderName = 'Application Hang'; Id = 1002 }

    $b = & $sum $bsod
    $b['recent'] = @($bsod | Select-Object -First 5 | ForEach-Object {
        $code = $null
        if ($_.Message -match '0x[0-9a-fA-F]{8}') { $code = $Matches[0] }
        [ordered]@{ at = Iso $_.TimeCreated; code = $code }
    })
    $c = & $sum $crash
    $c['top'] = @($crash | ForEach-Object { Try-Get { [string]$_.Properties[0].Value } } | Where-Object { $_ } |
                  Group-Object | Sort-Object Count -Descending | Select-Object -First 5 |
                  ForEach-Object { [ordered]@{ app = $_.Name; count = $_.Count } })
    return [ordered]@{
        days                = 30
        bsod                = $b
        kernel_power        = & $sum $kp
        unexpected_shutdown = & $sum $unexp
        disk_bad_blocks     = & $sum $bad
        disk_errors         = & $sum $disk
        ntfs_errors         = & $sum $ntfs
        whea                = & $sum $whea
        whea_fatal          = [ordered]@{ count = $wFatal.Count; last = $(if ($wFatal.Count) { Iso $wFatal[0].TimeCreated } else { $null })
                                          last7 = @($wFatal | Where-Object { $_.TimeCreated -ge $wk }).Count }
        whea_corrected      = [ordered]@{ count = $wCorr.Count; last = $(if ($wCorr.Count) { Iso $wCorr[0].TimeCreated } else { $null })
                                          last7 = @($wCorr | Where-Object { $_.TimeCreated -ge $wk }).Count }
        app_crash           = $c
        app_hang            = & $sum $hang
    }
}

# Windows' own diagnostics (agent 1.26.0): is the Diagnostic Policy Service running (it detects
# problems and runs the troubleshooters), and how long start-ups take (Diagnostics-Performance
# log: event 100 = a start-up with its time, 101-110 = Windows found a slow one, 201-210 = slow shut-downs)
function Get-Diagnostics {
    $svc = Cim Win32_Service 'root\cimv2' "Name='DPS'" | Select-Object -First 1
    $out = [ordered]@{ dps = $(if ($svc) { [ordered]@{ state = Str $svc.State; start = Str $svc.StartMode } } else { $null }); boot = $null }
    $since = (Get-Date).AddDays(-30)
    $log = 'Microsoft-Windows-Diagnostics-Performance/Operational'
    $boots = Try-Get { @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 100; StartTime = $since } -MaxEvents 60 -ErrorAction Stop) }
    $times = @()
    foreach ($e in @($boots)) {
        if (-not $e) { continue }
        $ms = Try-Get { [long](@(([xml]$e.ToXml()).Event.EventData.Data | Where-Object { $_.Name -eq 'BootTime' })[0].'#text') }
        if ($ms -gt 0 -and $ms -lt 3600000) { $times += [ordered]@{ at = $e.TimeCreated; ms = $ms } }
    }
    # (a log that cannot be read gives $null: @($null).Count would be 1)
    $slow  = @(Try-Get { @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 101..110; StartTime = $since } -MaxEvents 300 -ErrorAction Stop) } | Where-Object { $_ }).Count
    $slowS = @(Try-Get { @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 201..210; StartTime = $since } -MaxEvents 300 -ErrorAction Stop) } | Where-Object { $_ }).Count
    if ($times.Count -or $slow -or $slowS) {
        $avg = $null
        if ($times.Count) { $avg = [long](($times | ForEach-Object { $_.ms } | Measure-Object -Average).Average) }
        $out.boot = [ordered]@{
            count = $times.Count; avg_ms = $avg
            last_ms = $(if ($times.Count) { $times[0].ms } else { $null }); last_at = $(if ($times.Count) { Iso $times[0].at } else { $null })
            slow_boots = $slow; slow_shutdowns = $slowS
        }
    }
    return $out
}

function Get-StabilityIndex {
    $m = Try-Get { Get-CimInstance -ClassName Win32_ReliabilityStabilityMetrics -ErrorAction Stop |
                   Sort-Object TimeGenerated -Descending | Select-Object -First 1 }
    if ($m) { return [math]::Round([double]$m.SystemStabilityIndex, 2) }
    return $null
}

# Where a program is installed: InstallLocation, else the folder of its icon (agent 1.36.0, so
# app control can tell which installed app a running file belongs to)
function Get-SoftwareLocation($S) {
    $l = Str $S.InstallLocation
    if (-not $l -and $S.DisplayIcon) {
        $i = (([string]$S.DisplayIcon).Trim().Trim('"') -replace ',\s*-?\d+$', '').Trim('"')
        if ($i -match '\.(exe|ico|dll)$') { $l = Try-Get { Split-Path -Parent $i } }
    }
    if ($l) { $l = ([string]$l).Trim().Trim('"').TrimEnd('\') }
    if ($l -and $l.Length -gt 3 -and $l.Length -le 300) { return $l }
    return $null
}

function Get-Software {
    $paths = @(@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', $false, $null),
               @('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', $true, $null))
    # programs installed per user (AppData: Teams, Zoom, Chrome per user...) of the users signed in now
    foreach ($u in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[0-9-]+$' })) {
        $paths += ,@(('Registry::HKEY_USERS\' + $u.PSChildName + '\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'), $false, $u.PSChildName)
    }
    $seen = @{}
    $out  = New-Object System.Collections.ArrayList
    foreach ($pw in $paths) {
        foreach ($s in @(Get-ItemProperty -Path $pw[0] -ErrorAction SilentlyContinue)) {
            if (-not $s.DisplayName -or $s.SystemComponent -eq 1 -or $s.ParentKeyName -or $s.ReleaseType) { continue }
            $name = ([string]$s.DisplayName).Trim()
            $k = $name + '|' + [string]$s.DisplayVersion
            if ($seen.ContainsKey($k)) { continue }
            $seen[$k] = 1
            [void]$out.Add([ordered]@{
                name      = $name
                version   = Str $s.DisplayVersion
                publisher = Str $s.Publisher
                installed = Str $s.InstallDate
                key       = [string]$s.PSChildName                  # its Uninstall entry (for an uninstall)
                wow       = [bool]$pw[1]
                msi       = ($s.WindowsInstaller -eq 1)
                quiet     = [bool]$s.QuietUninstallString
                location  = (Get-SoftwareLocation $s)
                user      = $pw[2]                                  # per-user install: the user's SID
            })
        }
    }
    return ,@($out | Sort-Object { $_.name } | Select-Object -First 600)
}

# ---------------------------------------------------------- remote access ---
#
# Remote desktop / remote support tools installed on the PC, with the ID people
# connect to where the tool keeps it in a file or the registry (AnyDesk, TeamViewer,
# RustDesk, Chrome Remote Desktop, ScreenConnect), whether its service runs, and
# whether Windows Remote Desktop is on. Read only; nothing is started except
# "rustdesk --get-id" when a newer RustDesk keeps its ID encrypted.

function Read-ConfValue([string]$Path, [string]$Name) {
    try {
        foreach ($l in [IO.File]::ReadAllLines($Path)) {
            if ($l -match ('^\s*' + [regex]::Escape($Name) + '\s*=\s*[''"]?([^''"]*)[''"]?\s*$')) { return $Matches[1].Trim() }
        }
    } catch { }
    return $null
}

function Get-RustDeskId([string]$Dir) {
    $cfgs = @("$env:WINDIR\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk.toml",
              "$env:WINDIR\System32\config\systemprofile\AppData\Roaming\RustDesk\config\RustDesk.toml")
    foreach ($c in $cfgs) {
        if (Test-Path -LiteralPath $c) { $id = Read-ConfValue $c 'id'; if ($id -match '^[A-Za-z0-9_-]{6,32}$') { return $id } }
    }
    $exe = $null
    if ($Dir) { $exe = Join-Path $Dir 'rustdesk.exe' }
    if (-not $exe -or -not (Test-Path -LiteralPath $exe)) { $exe = Join-Path $env:ProgramFiles 'RustDesk\rustdesk.exe' }
    if (-not (Test-Path -LiteralPath $exe)) { return $null }
    $tmp = [IO.Path]::GetTempFileName()
    try {
        $p = Start-Process -FilePath $exe -ArgumentList '--get-id' -RedirectStandardOutput $tmp -WindowStyle Hidden -PassThru -ErrorAction Stop
        if (-not $p.WaitForExit(15000)) { try { $p.Kill() } catch { } }
        $out = ([string](Get-Content -LiteralPath $tmp -Raw -ErrorAction SilentlyContinue)).Trim()
        if ($out -match '^[A-Za-z0-9_-]{6,32}$') { return $out }
    } catch { } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    return $null
}

function Get-RemoteAccess {
    # code, name, DisplayName pattern (Uninstall entries), service name pattern
    $catalog = @(
        @('anydesk',          'AnyDesk',                 '^AnyDesk',                                 '^AnyDesk'),
        @('teamviewer',       'TeamViewer',              '^TeamViewer(?! Meeting)',                  '^TeamViewer'),
        @('rustdesk',         'RustDesk',                '^RustDesk',                                '^RustDesk'),
        @('chrome_rd',        'Chrome Remote Desktop',   '^Chrome Remote Desktop Host',              '^chromoting'),
        @('screenconnect',    'ScreenConnect',           '^(ScreenConnect|ConnectWise Control) Client', '^ScreenConnect Client'),
        @('splashtop',        'Splashtop',               '^Splashtop Streamer',                      '^SplashtopRemoteService'),
        @('realvnc',          'RealVNC Server',          '^(RealVNC|VNC) Server|^VNC Connect',       '^vncserver'),
        @('tightvnc',         'TightVNC',                '^TightVNC',                                '^tvnserver'),
        @('ultravnc',         'UltraVNC',                '^UltraVNC',                                '^uvnc_service'),
        @('tigervnc',         'TigerVNC',                '^TigerVNC',                                '^TigerVNC'),
        @('zoho_assist',      'Zoho Assist',             '^Zoho Assist',                             '^Zoho ?Assist'),
        @('logmein',          'LogMeIn',                 '^LogMeIn(?! Rescue Technician)',           '^LogMeIn'),
        @('goto_resolve',     'GoTo Resolve',            '^GoTo Resolve',                            '^GoTo ?Resolve'),
        @('beyondtrust',      'BeyondTrust Remote Support', '^(BeyondTrust|Bomgar)',                 '^(bomgar|BeyondTrust)'),
        @('supremo',          'Supremo',                 '^Supremo',                                 '^Supremo'),
        @('remote_utilities', 'Remote Utilities Host',   '^Remote Utilities - Host',                 '^RManService'),
        @('ultraviewer',      'UltraViewer',             '^UltraViewer',                             '^UltraViewService'),
        @('dwservice',        'DWService',               '^DWAgent',                                 '^DWAgent'),
        @('meshcentral',      'MeshCentral agent',       '^Mesh Agent',                              '^Mesh Agent'),
        @('nomachine',        'NoMachine',               '^NoMachine',                               '^nxservice'),
        @('parsec',           'Parsec',                  '^Parsec',                                  '^Parsec'),
        @('radmin',           'Radmin Server',           '^Radmin Server',                           '^RServer3'),
        @('jump_desktop',     'Jump Desktop Connect',    '^Jump Desktop Connect',                    '^JumpConnect'),
        @('netsupport',       'NetSupport Manager',      '^NetSupport',                              '^Client32'),
        @('remotepc',         'RemotePC',                '^RemotePC',                                '^RPCService'),
        @('dameware',         'DameWare Mini Remote Control', '^Dame[Ww]are',                        '^dwmrcs')
    )
    $entries = New-Object System.Collections.ArrayList
    foreach ($p in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        foreach ($s in @(Get-ItemProperty -Path $p -ErrorAction SilentlyContinue)) { if ($s.DisplayName) { [void]$entries.Add($s) } }
    }
    $services = @(Try-Get { @(Get-Service -ErrorAction Stop) } @())
    # one pass over the programs and services (pipelines per tool are slow)
    $hitE = @{}; $hitS = @{}
    $anyE = ($catalog | ForEach-Object { '(?:' + $_[2] + ')' }) -join '|'
    $anyS = ($catalog | ForEach-Object { '(?:' + $_[3] + ')' }) -join '|'
    foreach ($s in $entries) {
        $dn = [string]$s.DisplayName
        if ($dn -notmatch $anyE) { continue }
        foreach ($c in $catalog) { if (-not $hitE.ContainsKey($c[0]) -and $dn -match $c[2]) { $hitE[$c[0]] = $s } }
    }
    foreach ($v in $services) {
        $sn = [string]$v.Name; $sd = [string]$v.DisplayName
        if ($sn -notmatch $anyS -and $sd -notmatch $anyS) { continue }
        foreach ($c in $catalog) { if (-not $hitS.ContainsKey($c[0]) -and ($sn -match $c[3] -or $sd -match $c[3])) { $hitS[$c[0]] = $v } }
    }
    $out = New-Object System.Collections.ArrayList
    foreach ($c in $catalog) {
        $e = $hitE[$c[0]]
        $svc = $hitS[$c[0]]
        if (-not $e -and -not $svc) { continue }
        $t = [ordered]@{
            code    = $c[0]
            name    = $c[1]
            version = $(if ($e) { Str ([string]$e.DisplayVersion -replace '^ad\s+', '') } else { $null })
            service = $(if ($svc) { [string]$svc.Status } else { $null })
            id      = $null
        }
        $dir = $(if ($e) { Str $e.InstallLocation } else { $null })
        switch ($c[0]) {
            'anydesk' {
                # the installed service's ID first, then a per-user (portable) copy
                $confs = @()
                foreach ($d in @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Filter 'AnyDesk*' -ErrorAction SilentlyContinue)) {
                    $pc = Join-Path $d.FullName 'system.conf'
                    if (Test-Path -LiteralPath $pc) { $confs += Get-Item -LiteralPath $pc }
                }
                foreach ($u in (Get-UserProfiles)) {
                    if ($u.sid -eq 'default') { continue }
                    $pc = Join-Path (Split-Path -Parent $u.hive) 'AppData\Roaming\AnyDesk\system.conf'
                    if (Test-Path -LiteralPath $pc) { $confs += Get-Item -LiteralPath $pc }
                }
                foreach ($f in $confs) {
                    $id = Read-ConfValue $f.FullName 'ad.anynet.id'
                    if ($id -match '^\d{6,12}$') { $t.id = $id; $t.alias = Read-ConfValue $f.FullName 'ad.anynet.alias'; break }
                }
            }
            'teamviewer' {
                foreach ($k in @('HKLM:\SOFTWARE\TeamViewer', 'HKLM:\SOFTWARE\WOW6432Node\TeamViewer')) {
                    $v = Try-Get { (Get-ItemProperty -Path $k -ErrorAction Stop).ClientID }
                    if ($null -ne $v) { $t.id = [string]([int64]$v -band 0xFFFFFFFFL); break }
                }
            }
            'rustdesk' { $t.id = Get-RustDeskId $dir }
            'chrome_rd' {
                $hj = Try-Get { Get-Content -LiteralPath "$env:ProgramData\Google\Chrome Remote Desktop\host.json" -Raw -ErrorAction Stop | ConvertFrom-Json }
                if ($hj -and [string]$hj.host_id -match '^[0-9a-fA-F-]{36}$') { $t.id = [string]$hj.host_id; $t.owner = Str $hj.host_owner }
            }
            'screenconnect' {
                $ip = Try-Get { (Get-ItemProperty -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $svc.Name) -ErrorAction Stop).ImagePath }
                if ([string]$ip -match '[?&]s=([0-9a-fA-F-]{36})') { $t.id = $Matches[1] }
                if ([string]$ip -match '[?&]h=([A-Za-z0-9.-]+)') { $t.relay = $Matches[1] }
            }
        }
        [void]$out.Add($t)
    }
    # Windows Remote Desktop (built in)
    $ts  = Try-Get { Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop }
    $rdp = Try-Get { Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction Stop }
    if ($ts) {
        [void]$out.Add([ordered]@{
            code    = 'rdp'
            name    = 'Windows Remote Desktop'
            enabled = ($ts.fDenyTSConnections -eq 0)
            port    = $(if ($rdp -and $rdp.PortNumber) { [int]$rdp.PortNumber } else { 3389 })
            nla     = $(if ($rdp) { $rdp.UserAuthentication -eq 1 } else { $null })
            service = Try-Get { [string](Get-Service -Name TermService -ErrorAction Stop).Status }
        })
    }
    return ,@($out)
}

# What the report says about network use: check-in interval and the QoS result
function Get-AgentNetInfo {
    $st = Read-State
    return [ordered]@{ checkin_minutes = $(if ($st['net_checkin']) { [int]$st['net_checkin'] } else { 15 }); qos = $(if ($st['qos_status']) { [string]$st['qos_status'] } else { $null }) }
}

# -Quick: the parts of a report that change during the day (a status update from the
# check-in); the full report adds hardware, software, accounts, events and location.
function Get-DeviceData([switch]$Quick) {
    $now  = Get-Date
    $cs   = Cim Win32_ComputerSystem | Select-Object -First 1
    $os   = Cim Win32_OperatingSystem | Select-Object -First 1
    $bios = Cim Win32_BIOS | Select-Object -First 1
    $enc  = Cim Win32_SystemEnclosure | Select-Object -First 1
    $cv   = Try-Get { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop }
    $boot = $null
    if ($os) { $boot = $os.LastBootUpTime }

    $agentInfo = [ordered]@{
        version      = $AgentVersion
        ps_version   = $PSVersionTable.PSVersion.ToString()
        collected_at = Iso $now
        utc_offset   = [TimeZoneInfo]::Local.GetUtcOffset($now).TotalMinutes
        run_as       = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        health       = (Read-State)['health']
        net          = $(if ($Script:NetInfo) { $Script:NetInfo } else { $Script:NetInfo = (Get-AgentNetInfo); $Script:NetInfo })
    }
    $systemInfo = [ordered]@{
        hostname       = $env:COMPUTERNAME
        domain         = Str $cs.Domain
        part_of_domain = [bool]$cs.PartOfDomain
        manufacturer   = Str $cs.Manufacturer
        model          = Str $cs.Model
        sku            = Str $cs.SystemSKUNumber
        serial         = Str $bios.SerialNumber
        bios_version   = Str $bios.SMBIOSBIOSVersion
        bios_date      = Iso $bios.ReleaseDate
        chassis        = $(if ($enc -and $enc.ChassisTypes) { [int]@($enc.ChassisTypes)[0] } else { $null })
        logged_on_user = Str $cs.UserName
        ram_bytes      = [int64]$cs.TotalPhysicalMemory
    }
    $osInfo = [ordered]@{
        caption         = Str $os.Caption
        version         = Str $os.Version
        build           = [int]$os.BuildNumber
        ubr             = $cv.UBR
        display_version = Str $cv.DisplayVersion
        edition_id      = Str $cv.EditionID
        architecture    = Str $os.OSArchitecture
        install_date    = Iso $os.InstallDate
        last_boot       = Iso $boot
        uptime_hours    = $(if ($boot) { [math]::Round(($now - $boot).TotalHours, 1) } else { $null })
        free_ram_bytes  = [int64]$os.FreePhysicalMemory * 1024
    }
    if ($Quick) {
        return [ordered]@{
            agent      = $agentInfo
            system     = $systemInfo
            os         = $osInfo
            volumes    = Get-Volumes
            network    = Get-Network
            battery    = Get-BatteryInfo
            security   = Get-Security
            management = Get-Management
        }
    }

    $cpu = New-Object System.Collections.ArrayList
    foreach ($p in (Cim Win32_Processor)) {
        [void]$cpu.Add([ordered]@{ name = Str $p.Name; cores = $p.NumberOfCores; threads = $p.NumberOfLogicalProcessors; max_mhz = $p.MaxClockSpeed })
    }
    $mem = New-Object System.Collections.ArrayList
    foreach ($m in (Cim Win32_PhysicalMemory)) {
        [void]$mem.Add([ordered]@{ slot = Str $m.DeviceLocator; bytes = [int64]$m.Capacity; speed = $m.Speed
                                  manufacturer = Str $m.Manufacturer; part = Str $m.PartNumber; serial = Str $m.SerialNumber })
    }
    $arr   = @(Cim Win32_PhysicalMemoryArray | Where-Object { $_.Use -eq 3 -or $null -eq $_.Use })   # 3 = system memory
    $slots = [ordered]@{
        total     = ($arr | Measure-Object -Property MemoryDevices -Sum).Sum
        max_bytes = ($arr | ForEach-Object { [int64]$(if ($_.MaxCapacityEx) { $_.MaxCapacityEx } else { $_.MaxCapacity }) * 1024 } | Measure-Object -Sum).Sum
    }
    $disks = Get-Disks
    $smart = @(Cim MSStorageDriver_FailurePredictStatus 'root\wmi' | Where-Object { $_.PredictFailure }).Count

    return [ordered]@{
        agent                 = $agentInfo
        system                = $systemInfo
        os                    = $osInfo
        cpu                   = @($cpu)
        memory                = @($mem)
        memory_slots          = $slots
        gpu                   = Get-Gpus
        accounts              = Get-Accounts
        disks                 = $disks
        smart_predict_failure = $smart
        volumes               = Get-Volumes
        bitlocker             = Get-BitLocker
        network               = Get-Network
        battery               = Get-BatteryInfo
        monitors              = Get-Monitors
        security              = Get-Security
        updates               = Get-UpdateInfo
        events                = Get-EventSummary
        stability_index       = Get-StabilityIndex
        diagnostics           = Get-Diagnostics
        software              = Get-Software
        remote_access         = Get-RemoteAccess
        location              = Get-AgentLocation
        management            = Get-Management
        policy                = $Script:PolicyResult
    }
}

# --------------------------------------------------------------- location ---
#
# The PC's Windows location (Wi-Fi / GPS based, usually within 20-100 m), when the
# server asks for it (System Parameters -> Device data collection). Windows gives
# the location to a signed-in user's session, not to SYSTEM, so a scheduled run
# asks the signed-in user's session through a one-off hidden task that writes the
# fix to that user's AppData and is removed again. The server adds the city of
# the public address the report comes from, so a PC without a fix still shows
# roughly where it is. The log records only whether a fix was found, not where.

$LocProbe = @'
$o=@{status='no_fix'};try{Add-Type -AssemblyName System.Device;$w=New-Object System.Device.Location.GeoCoordinateWatcher(1);[void]$w.TryStart($false,[TimeSpan]::FromSeconds(5));$e=[datetime]::Now.AddSeconds(20);$b=$null;while([datetime]::Now -lt $e){if($w.Permission -eq 'Denied'){$o.status='denied';break};if($w.Status -eq 'Disabled'){$o.status='off';break};$l=$w.Position.Location;if($w.Status -eq 'Ready' -and -not $l.IsUnknown){if(-not $b){$e=[datetime]::Now.AddSeconds(5)};if(-not $b -or $l.HorizontalAccuracy -lt $b.HorizontalAccuracy){$b=$l;$t=$w.Position.Timestamp};if($b.HorizontalAccuracy -le 50){break}};Start-Sleep -m 250};$w.Stop();if($b){$o=@{status='ok';lat=$b.Latitude;lon=$b.Longitude;accuracy=$b.HorizontalAccuracy;at=$t.UtcDateTime.ToString('o')}}}catch{$o=@{status='error';error="$_"}};$o|ConvertTo-Json -Compress|Set-Content -LiteralPath '__OUT__.part' -Encoding UTF8;Move-Item -LiteralPath '__OUT__.part' -Destination '__OUT__' -Force
'@

function Read-LocFile([string]$Path) {
    $t = Try-Get { ([IO.File]::ReadAllText($Path)).TrimStart([char]0xFEFF) }
    Try-Get { Remove-Item -LiteralPath $Path -Force -ErrorAction Stop } | Out-Null
    if ($t) { return (Try-Get { $t | ConvertFrom-Json }) }
    return $null
}

function Get-LocationHere {
    $file = Join-Path ([IO.Path]::GetTempPath()) ('it-inventory-loc-' + [guid]::NewGuid().ToString('N') + '.json')
    try { & ([scriptblock]::Create($LocProbe.Replace('__OUT__', $file.Replace("'", "''")))) | Out-Null } catch { }
    return (Read-LocFile $file)
}

# The user signed in at the console (or any signed-in user): name, SID, profile folder
function Get-SignedInUser {
    foreach ($p in (Cim Win32_Process 'root\cimv2' "Name='explorer.exe'" | Sort-Object SessionId)) {
        $o   = Try-Get { Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop }
        $sid = Try-Get { (Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid -ErrorAction Stop).Sid }
        if (-not ($o -and $o.User -and $sid)) { continue }
        $prof = Cim Win32_UserProfile 'root\cimv2' ("SID='{0}'" -f $sid) | Select-Object -First 1
        if ($prof -and $prof.LocalPath) { return @{ name = ('{0}\{1}' -f $o.Domain, $o.User); sid = [string]$sid; home = [string]$prof.LocalPath } }
    }
    return $null
}

# A helper script for the signed-in person: written into the agent's folder (allowed by App control,
# not writable by users), readable by that one account only. Returns the -File arguments, or the
# -EncodedCommand ones when that fails. Remove-AcUserScript deletes it afterwards.
function Get-UserScriptArgs($User, [string]$Code, [string]$Tag) {
    $enc = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Code))
    if (-not $User.sid -or [string]$User.sid -notmatch '^S-1-[0-9-]+$') { return @{ args = $enc; file = $null } }
    try {
        $f = Join-Path $Cfg.Dir ('user-' + $Tag + '-' + [guid]::NewGuid().ToString('N') + '.ps1')
        [IO.File]::WriteAllText($f, $Code, (New-Object Text.UTF8Encoding $true))
        & icacls.exe $f /grant ('*' + [string]$User.sid + ':(RX)') /C /Q 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'icacls failed' }
        return @{ args = ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}"' -f $f); file = $f }
    } catch {
        if ($f) { Try-Get { Remove-Item -LiteralPath $f -Force -ErrorAction Stop } | Out-Null }
        return @{ args = $enc; file = $null }
    }
}
function Remove-AcUserScript($U) { if ($U -and $U.file) { Try-Get { Remove-Item -LiteralPath $U.file -Force -ErrorAction Stop } | Out-Null } }

function Get-LocationViaUser($User) {
    $name = 'it-inventory-loc-' + [guid]::NewGuid().ToString('N') + '.json'
    $file = Join-Path $User.home ('AppData\Local\' + $name)
    $code = $LocProbe.Replace('__OUT__', $file.Replace("'", "''"))
    $ps   = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $us   = Get-UserScriptArgs $User $code 'loc'
    $arg  = $us.args
    $con  = Join-Path $env:SystemRoot 'System32\conhost.exe'
    # conhost --headless runs it with no window at all (Windows 10 1809 and later)
    if ([Environment]::OSVersion.Version.Build -ge 17763 -and (Test-Path $con)) {
        $act = New-ScheduledTaskAction -Execute $con -Argument ('--headless "{0}" {1}' -f $ps, $arg)
    } else {
        $act = New-ScheduledTaskAction -Execute $ps -Argument $arg
    }
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Hidden -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
    $tn  = $Cfg.TaskName + ' - location'
    $err = ''
    try {
        $made = $false
        foreach ($uid in @($User.name, $User.sid)) {
            try {
                $pr = New-ScheduledTaskPrincipal -UserId $uid -LogonType Interactive -RunLevel Limited
                Register-ScheduledTask -TaskName $tn -Action $act -Principal $pr -Settings $set -Force -ErrorAction Stop | Out-Null
                $made = $true
                break
            } catch { $err = $_.Exception.Message }
        }
        if (-not $made) { return @{ status = 'error'; error = ('could not ask the signed-in session: ' + $err) } }
        Start-ScheduledTask -TaskName $tn
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while (-not (Test-Path -LiteralPath $file) -and $sw.Elapsed.TotalSeconds -lt 45) { Start-Sleep -Milliseconds 500 }
        $r = Read-LocFile $file
        if ($r) { return $r }
        return @{ status = 'error'; error = 'the signed-in session did not answer in time' }
    } finally {
        Try-Get { Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction Stop } | Out-Null
        Try-Get { Remove-Item -LiteralPath ($file + '.part') -Force -ErrorAction Stop } | Out-Null
        Remove-AcUserScript $us
    }
}

# Turns Windows location on (System Parameters -> Device data collection -> "Turn
# Windows location on"): the PC-wide Location services switch, the Geolocation
# service, and - for every user signed in now - their own location switch and
# "Let desktop apps access your location". Needs administrator / SYSTEM. A Group
# Policy or Intune "Turn off location" is left alone and reported instead.
# Returns what was changed (empty when everything was already on).
function Enable-WindowsLocation {
    $done = New-Object System.Collections.ArrayList
    if (-not (Test-Admin)) { return @($done) }
    $cs = 'SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'
    $allow = {
        param([string]$Key, [string]$What)
        try {
            if (-not (Test-Path $Key)) { New-Item -Path $Key -Force | Out-Null }
            if ([string](Get-ItemProperty -Path $Key -Name Value -ErrorAction SilentlyContinue).Value -ne 'Allow') {
                Set-ItemProperty -Path $Key -Name Value -Value 'Allow' -Type String -ErrorAction Stop
                [void]$done.Add($What)
            }
        } catch { Write-Log ('Location: could not turn on {0}: {1}' -f $What, $_.Exception.Message) 'WARN' }
    }
    & $allow ('HKLM:\' + $cs) 'location services'
    try {
        $svc = Get-Service -Name lfsvc -ErrorAction Stop
        if ([string]$svc.StartType -eq 'Disabled') { Set-Service -Name lfsvc -StartupType Manual -ErrorAction Stop; [void]$done.Add('the Geolocation service') }
    } catch { }
    # Users signed in now (their registry is loaded); others get it at a later run
    foreach ($u in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
        $sid = $u.PSChildName
        if ($sid -notmatch '^S-1-(5-21|12-1)-[\d-]+$') { continue }
        $name = Try-Get { (New-Object Security.Principal.SecurityIdentifier($sid)).Translate([Security.Principal.NTAccount]).Value } $sid
        & $allow ('Registry::HKEY_USERS\{0}\{1}' -f $sid, $cs) ('location for ' + $name)
        & $allow ('Registry::HKEY_USERS\{0}\{1}\NonPackaged' -f $sid, $cs) ('desktop-app location for ' + $name)
        # Windows 11 also keeps a switch per desktop program (set when the user answers its
        # "allow location?" prompt): the agent asks through Windows PowerShell
        & $allow ('Registry::HKEY_USERS\{0}\{1}\NonPackaged\{2}' -f $sid, $cs, $Script:LocExeKey) ('PowerShell location for ' + $name)
    }
    return @($done)
}

# The program that asks Windows for the location, as Windows names it under NonPackaged
$Script:LocExeKey = (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe').Replace('\', '#')

# After Windows said "denied": which switch is off (for the asset page). $Sid = the user
# whose session asked; empty = this session.
function Get-LocationBlocker([string]$Sid) {
    $pol = Try-Get { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' -ErrorAction Stop).LetAppsAccessLocation }
    if ([string]$pol -eq '2') { return 'policy_apps' }
    $cs   = 'SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'
    $root = $(if ($Sid) { 'Registry::HKEY_USERS\{0}\{1}' -f $Sid, $cs } else { 'HKCU:\' + $cs })
    $val  = { param([string]$P) Try-Get { [string](Get-ItemProperty -Path $P -Name Value -ErrorAction Stop).Value } '' }
    if ((& $val $root) -eq 'Deny') { return 'user_off' }
    if ((& $val ($root + '\NonPackaged')) -eq 'Deny') { return 'desktop_off' }
    if ((& $val ($root + '\NonPackaged\' + $Script:LocExeKey)) -eq 'Deny') { return 'app_denied' }
    return 'unknown'
}

function Get-AgentLocation {
    $mode = 'precise'
    if ($Script:Hello -and $Script:Hello.location) { $mode = [string]$Script:Hello.location }
    if ($mode -ne 'precise') { return [ordered]@{ status = 'disabled' } }
    $pol = Try-Get { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors' -ErrorAction Stop).DisableLocation }
    if ($pol -eq 1) { return [ordered]@{ status = 'policy_off' } }
    $turnedOn = @()
    if ($Script:Hello -and $Script:Hello.location_force) {
        $turnedOn = @(Enable-WindowsLocation)
        if ($turnedOn.Count) {
            Write-Log ('Location: turned on {0}.' -f ($turnedOn -join ', '))
            Start-Sleep -Seconds 2    # let Windows pick the change up
        }
    }
    $dev = Try-Get { (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location' -ErrorAction Stop).Value }
    if ($dev -eq 'Deny') { return [ordered]@{ status = 'off' } }

    $sw  = [Diagnostics.Stopwatch]::StartNew()
    $via = 'agent'
    $r   = $null
    $u   = $null
    $tries = $(if ($turnedOn.Count) { 2 } else { 1 })      # a switch just turned on can take a moment
    for ($i = 1; $i -le $tries; $i++) {
        if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18') {
            $u = Get-SignedInUser
            if ($u) {
                $via = 'user'
                $r = Get-LocationViaUser $u
            } else {
                $r = Get-LocationHere
                if (-not $r -or $r.status -ne 'ok') { $r = @{ status = 'no_user' } }
            }
        } else {
            $r = Get-LocationHere
        }
        if (-not ($r -and $r.status -eq 'denied') -or $i -eq $tries) { break }
        Start-Sleep -Seconds 8
    }
    if (-not $r) { $r = @{ status = 'error'; error = 'no result' } }
    $out = [ordered]@{ status = [string]$r.status; via = $via; seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) }
    if ($turnedOn.Count) { $out.turned_on = @($turnedOn) }
    if ($out.status -eq 'denied') {
        $out.blocked = Get-LocationBlocker $(if ($u) { $u.sid } else { '' })
        # could the agent have turned it on? (needs the setting and administrator / SYSTEM)
        $out.can_fix = [bool]($Script:Hello -and $Script:Hello.location_force -and (Test-Admin))
    }
    if ($out.status -eq 'ok') {
        $out.lat      = [double]$r.lat
        $out.lon      = [double]$r.lon
        $out.accuracy = [math]::Round([double]$r.accuracy)
        $out.at       = [string]$r.at
        Write-Log ('Location: found (within {0} m, {1} s).' -f $out.accuracy, $out.seconds)
    } else {
        if ($r.error) { $out.error = [string]$r.error }
        Write-Log ('Location: none ({0}{1}).' -f $out.status, $(if ($r.error) { ': ' + $r.error } else { '' }))
    }
    return $out
}

# ------------------------------------------------------------------ server ---
#
# Several server addresses can be configured (System Parameters -> Network access).
# The agent tries them in order. When the first one does not answer it uses the next,
# and tries the first again an hour later (agent 1.46.0; before, it stayed on the one
# that worked last). A changed list comes with the hello and with every report
# (saved in servers.json), so moving
# to a new domain needs no visit to the PCs. Before sending anything the agent
# makes the server prove it knows this PC's key (or the company key), and the
# address list and script updates are signed the same way - a lapsed domain
# taken over by someone else gets no data and cannot push anything.

$ServersFile = Join-Path $Cfg.Dir 'servers.json'
$Script:Base = $null       # the server in use for this run

function Get-DeviceKey {
    # Try-Get: Test-Path itself throws when the folder is not readable
    return (Try-Get { if (Test-Path $KeyFile) { ([string](Get-Content $KeyFile -Raw)).Trim() } })
}

function Get-Sha256Hex([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    return (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)) | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Get-HmacHex([string]$Key, $Data) {
    $h = New-Object Security.Cryptography.HMACSHA256 -ArgumentList (,[Text.Encoding]::UTF8.GetBytes($Key))
    if ($Data -isnot [byte[]]) { $Data = [Text.Encoding]::UTF8.GetBytes([string]$Data) }
    return (($h.ComputeHash($Data) | ForEach-Object { $_.ToString('x2') }) -join '')
}

# The key replies are signed with: sha256 of this PC's key once enrolled, else the company key
function Get-SignKey {
    $dk = Get-DeviceKey
    if ($dk) { return (Get-Sha256Hex $dk) }
    return $Cfg.FleetKey
}

# The list the server sent last
function Get-SavedServers {
    $out = @()
    $j = Try-Get { Get-Content $ServersFile -Raw -ErrorAction Stop | ConvertFrom-Json }
    foreach ($s in $j) { if ($s) { $out += [string]$s } }          # PS 5.1 hands a JSON array over as one object
    return ,$out
}

# The addresses in the order to try. -Order: the configured order, whatever worked last
function Get-ServerList([switch]$Order) {
    $list = New-Object System.Collections.ArrayList
    $saved = Get-SavedServers
    # the list the server sent last, then the addresses built into this script as a fallback
    foreach ($s in (@($saved) + @($Cfg.Servers))) {
        $s = ([string]$s).Trim()
        if ($s -notmatch '^https?://') { continue }
        if (-not $s.EndsWith('/')) { $s += '/' }
        if (-not $list.Contains($s)) { [void]$list.Add($s) }
    }
    # an address before it did not answer less than an hour ago: the one that worked goes first until then
    $st = Read-State
    $left = [long](Try-Get { [long]$st['server_retry'] } 0) - (Get-UnixNow)
    if (-not $Order -and $left -gt 0 -and $left -le 3600 -and $st['last_server'] -and $list.Contains([string]$st['last_server'])) {
        $list.Remove([string]$st['last_server'])
        $list.Insert(0, [string]$st['last_server'])
    }
    return ,@($list)
}

function Invoke-Server([string]$Path, [string]$Method = 'GET', $Body = $null, [string]$Base = $Script:Base, [int]$Timeout = 90, [hashtable]$Extra = @{}) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    try { [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultNetworkCredentials } catch { }
    $p = @{
        Uri             = $Base + $Path
        Method          = $Method
        Headers         = @{ 'X-Fleet-Key' = $Cfg.FleetKey; 'X-Agent-Version' = $AgentVersion; 'X-Agent-Gzip' = '1' }
        TimeoutSec      = $Timeout
        UseBasicParsing = $true
    }
    $dk = Get-DeviceKey
    if ($dk) { $p.Headers['X-Agent-Key'] = $dk }
    foreach ($k in $Extra.Keys) { $p.Headers[$k] = $Extra[$k] }
    if ($null -ne $Body) {
        # gzip: a report is ~15 KB of JSON, ~4 KB compressed
        $raw = [Text.Encoding]::UTF8.GetBytes($Body)
        $ms  = New-Object IO.MemoryStream
        $gz  = New-Object IO.Compression.GZipStream($ms, [IO.Compression.CompressionMode]::Compress)
        $gz.Write($raw, 0, $raw.Length)
        $gz.Close()
        $p['Body']        = $ms.ToArray()
        $p['ContentType'] = 'application/json; charset=utf-8'
        $p.Headers['Content-Encoding'] = 'gzip'
    }
    return Invoke-WebRequest @p
}

# The body of an answer as bytes / text; the server gzips some answers when asked (X-Body-Gzip)
function Expand-Gzip([byte[]]$Bytes) {
    $in  = New-Object IO.MemoryStream(,$Bytes)
    $gz  = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress)
    $out = New-Object IO.MemoryStream
    $gz.CopyTo($out)
    $gz.Close()
    return ,$out.ToArray()
}
function Get-ResponseBytes($R) {
    $b = $R.RawContentStream.ToArray()
    if ([string]$R.Headers['X-Body-Gzip'] -eq '1') { $b = Expand-Gzip $b }
    return ,$b
}
function Get-ResponseText($R) {
    if ([string]$R.Headers['X-Body-Gzip'] -ne '1') { return [string]$R.Content }
    return [Text.Encoding]::UTF8.GetString((Get-ResponseBytes $R))
}

# ------------------------------------------------------------- hello cache ---
# Parts of the hello answer that rarely change are kept here with their revision; the
# server leaves out the ones that did not change (agent 1.20.0). Each part stays signed
# and is checked where it is used, as before.
$HelloCacheFile = Join-Path $Cfg.Dir 'hello-cache.json'
$HelloParts = @{ policy = @('policy_json', 'policy_sig'); actions = @('actions_json', 'actions_sig'); probes = @('probes'); net = @('net_json', 'net_sig'); live = @('live_json', 'live_sig'); console = @('console_json', 'console_sig', 'console_keys'); ext = @('ext_json', 'ext_sig', 'ext_keys'); scripts = @('scripts_json', 'scripts_sig'); appctl = @('appctl_json', 'appctl_sig'); web = @('web_json', 'web_sig'); wa = @('wa_json', 'wa_sig'); app = @('app_json', 'app_sig') }

function Read-HelloCache {
    return (Try-Get { Get-Content -LiteralPath $HelloCacheFile -Raw -ErrorAction Stop | ConvertFrom-Json })
}

# Put the parts the server left out back from the cache; $false when one is missing
function Restore-HelloParts($H, $Cache) {
    foreach ($p in @($H.same | Where-Object { $_ })) {
        $part = $null
        if ($Cache -and $Cache.parts) { $part = $Cache.parts.([string]$p) }
        if (-not $part) { return $false }
        foreach ($k in $HelloParts[[string]$p]) {
            if ($part.PSObject.Properties[$k]) { $H | Add-Member -NotePropertyName $k -NotePropertyValue $part.$k -Force }
        }
    }
    return $true
}

function Save-HelloCache([string]$Base, $H) {
    if (-not $H.revs) { return }
    $sent = @($H.revs.PSObject.Properties).Count - @($H.same | Where-Object { $_ }).Count
    if ($sent -le 0 -and (Test-Path -LiteralPath $HelloCacheFile)) { return }        # nothing new
    $parts = @{}
    foreach ($pr in @($H.revs.PSObject.Properties)) {
        $vals = @{}
        foreach ($k in $HelloParts[[string]$pr.Name]) { if ($H.PSObject.Properties[$k]) { $vals[$k] = $H.$k } }
        $parts[[string]$pr.Name] = $vals
    }
    try { Set-Content -LiteralPath $HelloCacheFile -Value (@{ base = $Base; revs = $H.revs; parts = $parts } | ConvertTo-Json -Depth 12 -Compress) -Encoding UTF8 } catch { }
}

function Get-ErrorText($Err) {
    $msg = $Err.Exception.Message
    $detail = $Err.ErrorDetails.Message
    if ($detail) { try { $msg = ($detail | ConvertFrom-Json).message } catch { $msg = $detail } }
    $code = 0
    if ($Err.Exception.Response) { $code = [int]$Err.Exception.Response.StatusCode }
    return @{ code = $code; message = $msg }
}

# The first server, in order, that answers and proves it is ours
function Find-Server {
    $order = Get-ServerList -Order
    $first = $order[0]
    $tried = @()
    foreach ($base in (Get-ServerList)) {
        $tried += $base
        try {
            $cache = Read-HelloCache
            if ($cache -and [string]$cache.base -ne $base) { $cache = $null }
            for ($try = 1; $try -le 2; $try++) {
                $nonce = [guid]::NewGuid().ToString('N')
                # which server list this PC has: the answer brings the current one when it differs
                $extra = @{ 'X-Nonce' = $nonce; 'X-Servers' = (Get-Sha256Hex ((Get-SavedServers) -join "`n")).Substring(0, 16) }
                # the Windows agent service on this PC (agent 1.53.0)
                try { $extra['X-Agent-Service'] = Get-AgentServiceHeader } catch { }
                if ($cache -and $cache.revs -and (Get-DeviceKey)) {
                    $extra['X-Have'] = (@($cache.revs.PSObject.Properties | ForEach-Object { $_.Name + '=' + [string]$_.Value }) -join ',')
                }
                $r = Invoke-Server 'api/agent/hello.php' 'GET' $null $base 20 $extra
                $h = (Get-ResponseText $r) | ConvertFrom-Json
                if ($h.PSObject.Properties['same'] -and @($h.same | Where-Object { $_ }).Count -and -not (Restore-HelloParts $h $cache)) { $cache = $null; continue }   # ask for everything
                break
            }
            $key = $Cfg.FleetKey
            if ($h.auth -eq 'device') { $key = Get-SignKey }
            if ($h.proof -and $h.proof -eq (Get-HmacHex $key $nonce)) {
                $Script:Hello = $h
                $st = Read-State
                if ($base -ne [string]$st['last_server']) { Save-State @{ last_server = $base } }
                if ($base -eq $first) { if ($st['server_retry']) { Save-State @{ server_retry = $null } } }
                elseif ($tried -contains $first) { Save-State @{ server_retry = ((Get-UnixNow) + 3600) } }
                if ($h.auth -eq 'device') {
                    try { Save-ServerList $h } catch { }
                    Save-HelloCache $base $h
                    Save-State @{ hello_at = (Get-Date).ToString('s') }
                    try { Set-AgentNetwork $h } catch { Write-Log ('Network settings: {0}' -f (Get-InnerMessage $_)) 'WARN' }
                    try { Set-LiveTask $h } catch { Write-Log ('Live channel: {0}' -f (Get-InnerMessage $_)) 'WARN' }
                }
                return $base
            }
            if (-not $Script:QuietNet) { Write-Log ('{0} answered but could not prove it is the {1} server - skipped.' -f $base, $Cfg.Org) 'WARN' }
        } catch {
            $e = Get-ErrorText $_
            if ($e.code -eq 401) {
                Write-Log ('{0}: {1}' -f $base, $e.message) 'ERROR'
            } elseif (-not $Script:QuietNet) {
                Write-Log ('{0} is not available: {1}' -f $base, $e.message) 'WARN'
            }
        }
    }
    return $null
}

function Send-Report([string]$Json) {
    for ($try = 1; ; $try++) {
        try {
            $r = Invoke-Server 'api/agent/report.php' 'POST' $Json
            return ($r.Content | ConvertFrom-Json)
        } catch {
            $e = Get-ErrorText $_
            # The server refused us for a reason a retry will not fix
            if (@(400, 401, 403, 404, 409, 410, 412, 413, 429, 503) -contains $e.code -or $try -ge 3) {
                throw ('Server said HTTP {0}: {1}' -f $e.code, $e.message)
            }
            Write-Log ('Sending failed (attempt {0}): {1} - trying again shortly' -f $try, $e.message) 'WARN'
            Start-Sleep -Seconds (20 * $try)
        }
    }
}

# ------------------------------------------------------- software actions ---
#
# Uninstall / install / update asked for in Endpoint Manager -> Software. The list
# comes in the hello, signed with this PC's key. An uninstall names the program's
# Uninstall entry; the command comes from this PC's own registry. An install or
# update names a winget package id. What ran is kept in actions-state.json, so an
# action the server sends again (its result got lost) is reported, not run twice.

$ActionsStateFile = Join-Path $Cfg.Dir 'actions-state.json'
$WingetCodes = @{
    '-1978335212' = 'No package with that id was found (winget).'
    '-1978335189' = 'Already up to date.'
    '-1978334975' = 'Already installed.'
    '-2147012867' = 'Could not reach the Microsoft Store (usual for the SYSTEM account).'
    '-1978335216' = 'No installer for this scope (the app installs for one person only).'
    '3010'        = 'Done - a restart is needed to finish.'
    '1641'        = 'Done - the PC is restarting to finish.'
}

function Read-ActionsState {
    $h = @{}
    $o = Try-Get { Get-Content -LiteralPath $ActionsStateFile -Raw -ErrorAction Stop | ConvertFrom-Json }
    if ($o) { foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $p.Value } }
    return $h
}

function Save-ActionsState([hashtable]$H) {
    $keep = [ordered]@{}
    foreach ($k in @($H.Keys | Sort-Object { [int]$_ } | Select-Object -Last 100)) { $keep[$k] = $H[$k] }
    try { Set-Content -LiteralPath $ActionsStateFile -Value ($keep | ConvertTo-Json -Depth 4) -Encoding UTF8 } catch { }
}

# Output for the console: printable text only, the last lines
function Get-CleanOutput([string]$Text) {
    $lines = New-Object System.Collections.ArrayList
    foreach ($l in ($Text -split "`n")) {
        $l = ($l.TrimEnd("`r") -split "`r")[-1]                     # progress bars redraw with CR
        $l = ($l -replace '[^\x09\x20-\x7E]', '').Trim()
        if ($l -and $l -notmatch '^[\-\\|/ ]+$') { [void]$lines.Add($l) }
    }
    $t = (@($lines) | Select-Object -Last 25) -join "`n"
    if ($t.Length -gt 3500) { $t = $t.Substring($t.Length - 3500) }
    return $t
}

# Run a program, wait at most $Minutes, keep its output. Returns @{ code; timeout; output }
function Invoke-Process([string]$File, [string]$Arguments, [int]$Minutes = 30, [string]$WorkDir = '') {
    $out = Join-Path $env:TEMP ('itinv-' + [guid]::NewGuid().ToString('N') + '.txt')
    $err = $out + '.err'
    $p = @{ FilePath = $File; PassThru = $true; NoNewWindow = $true; RedirectStandardOutput = $out; RedirectStandardError = $err }
    if ($Arguments) { $p.ArgumentList = $Arguments }
    if ($WorkDir)   { $p.WorkingDirectory = $WorkDir }
    $proc = Start-Process @p
    $null = $proc.Handle                                            # so ExitCode is kept
    $ok = $proc.WaitForExit($Minutes * 60000)
    if (-not $ok) { try { $proc.Kill() } catch { } }
    $text = ''
    foreach ($fl in @($out, $err)) {
        if (Test-Path -LiteralPath $fl) { $text += [string](Get-Content -LiteralPath $fl -Raw -ErrorAction SilentlyContinue) + "`n"; Remove-Item -LiteralPath $fl -Force -ErrorAction SilentlyContinue }
    }
    return @{ code = $(if ($ok) { [int]$proc.ExitCode } else { -1 }); timeout = (-not $ok); output = (Get-CleanOutput $text) }
}

# winget.exe for SYSTEM: the newest App Installer under WindowsApps that starts. A newer
# App Installer that Windows has downloaded but not finished installing has a folder whose
# files are locked ("being used by another process"), so each is tried, newest first.
function Find-Winget {
    if ($Script:WingetPath) { return $Script:WingetPath }
    $base = Join-Path $env:ProgramFiles 'WindowsApps'
    $dirs = @(Try-Get { Get-ChildItem -LiteralPath $base -Directory -Filter 'Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe' -ErrorAction Stop } @())
    $cands = @($dirs | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'winget.exe') } |
               Sort-Object { Try-Get { [version](($_.Name -split '_')[1]) } ([version]'0.0') } -Descending |
               ForEach-Object { Join-Path $_.FullName 'winget.exe' })
    $best = $null
    foreach ($exe in $cands) {
        $r = Try-Get { Invoke-Process $exe '--version' 1 (Split-Path -Parent $exe) }
        if ($r -and -not $r.timeout -and $r.code -eq 0) { $best = $exe; break }
        Write-Log ('winget: {0} does not start (an App Installer update not finished yet?) - trying an older one.' -f (Split-Path -Leaf (Split-Path -Parent $exe))) 'WARN'
    }
    if (-not $best) { $c = Get-Command winget.exe -ErrorAction SilentlyContinue; if ($c) { $best = $c.Source } }
    $Script:WingetPath = $best
    return $best
}

# winget's version (e.g. 1.29.380), or $null when it does not run
function Get-WingetVersion {
    $wg = Find-Winget
    if (-not $wg) { return $null }
    $r = Try-Get { Invoke-Process $wg '--version' 2 (Split-Path -Parent $wg) }
    if ($r -and $r.code -eq 0 -and $r.output -match 'v?(\d+\.\d+(\.\d+)?)') { return [version]$Matches[1] }
    return $null
}

# App Installer (winget) brought up to date - only when winget is missing or older than
# 1.7, or (at most once a day) after a winget action failed for no known reason:
#  1. through winget itself (the Store's certificate pinning relaxed for the moment) -
#     works where the Microsoft Store can be reached, usually not for SYSTEM;
#  2. otherwise Microsoft's App Installer package (aka.ms/getwinget), provisioned for
#     the whole PC - the way winget is repaired for SYSTEM.
# Returns $true when a repair ran.
function Initialize-Winget([switch]$Force) {
    if ($Script:WingetReady -and -not $Force) { return $false }
    $Script:WingetReady = $true
    $v   = Get-WingetVersion
    $old = (-not $v) -or ($v -lt [version]'1.7')
    $st  = Read-State
    $at  = $(if ($st['winget_prep_at']) { [datetime]$st['winget_prep_at'] } else { $null })
    $recent = $at -and ((Get-Date) - $at).TotalHours -lt 24
    if ($recent -or -not ($old -or $Force)) { return $false }
    Save-State @{ winget_prep_at = (Get-Date).ToString('s') }
    Write-Log ('winget: bringing App Installer up to date ({0}).' -f $(if ($v) { 'now v' + $v } else { 'winget does not run' }))
    $wg = Find-Winget
    if ($wg) {
        $dir = Split-Path -Parent $wg
        try {
            $null = Invoke-Process $wg 'settings --enable BypassCertificatePinningForMicrosoftStore' 2 $dir
            $r = Invoke-Process $wg 'upgrade Microsoft.AppInstaller --accept-source-agreements --accept-package-agreements --disable-interactivity' 5 $dir
            Write-Log ('winget: App Installer through winget - {0}' -f (ConvertTo-ActionResult $r 'updated.').message)
        } finally {
            $null = Invoke-Process $wg 'settings --disable BypassCertificatePinningForMicrosoftStore' 2 $dir
        }
        $Script:WingetPath = $null                                  # a newer App Installer lives in a new folder
        $nv = Get-WingetVersion
        if ($nv -and $nv -ge [version]'1.7' -and (-not $v -or $nv -gt $v -or -not $Force)) { return $true }
    }
    # 2. Microsoft's package, for the whole PC
    $pkg = Join-Path $env:TEMP ('AppInstaller-' + [guid]::NewGuid().ToString('N') + '.msixbundle')
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri 'https://aka.ms/getwinget' -OutFile $pkg -UseBasicParsing -TimeoutSec 600
        $sig = Get-AuthenticodeSignature -LiteralPath $pkg
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'the download is not signed by Microsoft' }
        $null = Add-AppxProvisionedPackage -Online -PackagePath $pkg -SkipLicense -ErrorAction Stop
        $Script:WingetPath = $null
        Write-Log ('winget: App Installer installed from Microsoft (winget now v{0}).' -f (Get-WingetVersion)) 'OK'
    } catch {
        Write-Log ('winget: App Installer could not be installed: {0}' -f (Get-InnerMessage $_)) 'WARN'
    } finally { Remove-Item -LiteralPath $pkg -Force -ErrorAction SilentlyContinue }
    return $true
}

function Invoke-Winget([string]$Arguments, [int]$Minutes = 45) {
    $null = Initialize-Winget
    $wg = Find-Winget
    if (-not $wg) { throw 'winget (App Installer) is not installed on this PC.' }
    return Invoke-Process $wg ($Arguments + ' --accept-source-agreements --disable-interactivity') $Minutes (Split-Path -Parent $wg)
}

# A winget run that failed for no known reason: repair App Installer (once a day) and try again
function Invoke-WingetRetry([string]$Arguments, [string]$Ok, [int]$Minutes = 45) {
    $res = ConvertTo-ActionResult (Invoke-Winget $Arguments $Minutes) $Ok
    $known = @('-1978335212', '-1978335189', '-1978334975') -contains [string]$res.code
    if ($res.status -eq 'failed' -and -not $known -and (Initialize-Winget -Force)) {
        Write-Log 'winget: trying again after the App Installer update.'
        $res = ConvertTo-ActionResult (Invoke-Winget $Arguments $Minutes) $Ok
    }
    return $res
}

function ConvertTo-ActionResult($Run, [string]$Ok) {
    $c = [string]$Run.code
    if ($Run.timeout) { return @{ status = 'failed'; code = $Run.code; message = 'Stopped: it did not finish in time.'; output = $Run.output } }
    if ($c -eq '0') { return @{ status = 'done'; code = 0; message = $Ok; output = $Run.output } }
    if (@('-1978335189', '-1978334975', '3010', '1641') -contains $c) { return @{ status = 'done'; code = $Run.code; message = $WingetCodes[$c]; output = $Run.output } }
    $hex = '0x{0:X8}' -f [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$Run.code), 0)
    $m = $(if ($WingetCodes.ContainsKey($c)) { $WingetCodes[$c] } else { ('Failed with exit code {0} ({1}).' -f $Run.code, $hex) })
    return @{ status = 'failed'; code = $Run.code; message = $m; output = $Run.output }
}

# "C:\Program Files\X\uninst.exe" /S  ->  @(file, arguments)
function Split-CommandLine([string]$Cmd) {
    $Cmd = $Cmd.Trim()
    if ($Cmd -match '^"([^"]+)"\s*(.*)$') { return @($Matches[1], $Matches[2]) }
    if ($Cmd -match '^([^"]+?\.exe)(?:\s+(.*))?$') { return @($Matches[1], [string]$Matches[2]) }   # unquoted path with spaces
    if ($Cmd -match '^(\S+)\s+(.*)$') { return @($Matches[1], $Matches[2]) }                      # RunDll32 C:\x.dll,Entry ...
    return @($Cmd, '')
}

# The Uninstall entry of a program by its name (and version) in both registry views:
# for programs last reported by an agent older than 1.11.0 (no entry name), or an
# entry that moved (reinstalled / updated). @{ key; wow } or $null.
function Find-UninstallEntry($Hk, [string]$Name, [string]$Version) {
    $Name = $Name.Trim()
    if (-not $Name) { return $null }
    $any = $null
    foreach ($w in @($false, $true)) {
        $root = $(if ($w) { 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' } else { 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' })
        $base = $Hk.OpenSubKey($root, $false)
        if (-not $base) { continue }
        try {
            foreach ($sk in $base.GetSubKeyNames()) {
                $s = Try-Get { $base.OpenSubKey($sk, $false) }
                if (-not $s) { continue }
                try { $dn = ([string]$s.GetValue('DisplayName')).Trim(); $dv = [string]$s.GetValue('DisplayVersion') } finally { $s.Close() }
                if ($dn -ne $Name) { continue }
                if (-not $Version -or $dv -eq $Version) { return @{ key = $sk; wow = $w } }
                if (-not $any) { $any = @{ key = $sk; wow = $w } }       # same program, other version
            }
        } finally { $base.Close() }
    }
    return $any
}

# -- Uninstall: the way the program was installed decides how it is removed -----
# The agent runs as SYSTEM, where nobody can see or answer a window: an uninstaller
# started without its silent switch sits at an invisible "Are you sure?" for ever.
# So each program gets a plan of silent attempts, best first, from its Uninstall
# entry and the uninstaller file itself:
#   QuietUninstallString (the vendor's own silent command) , MSI (msiexec /x {code} /qn)
#   , WiX bundles (/uninstall /quiet) , Squirrel (--uninstall -s) , Chromium setups
#   (--force-uninstall) , Inno Setup (/VERYSILENT) , NSIS (/S) , known vendors
#   (WinRAR, Firefox, TeamViewer, AnyDesk...) , common silent switches , winget.
# Each attempt is watched: one that sits idle (no CPU, no disk) is waiting at a hidden
# prompt - it and its child processes are stopped and the next attempt runs.
# The program counts as removed when its Uninstall entry is gone.

# What the uninstaller file says about itself: its maker's tool (NSIS, Inno Setup...)
function Get-UninstallerTech([string]$Exe) {
    $t = @{ nsis = $false; inno = $false; ishield = $false; wix = $false; squirrel = $false; advinst = $false; desc = '' }
    if (-not $Exe -or -not (Test-Path -LiteralPath $Exe -PathType Leaf)) { return $t }
    try {
        $vi = (Get-Item -LiteralPath $Exe -ErrorAction Stop).VersionInfo
        $t.desc = (@($vi.FileDescription, $vi.ProductName, $vi.Comments, $vi.CompanyName) -join ' ')
        $fs = [IO.File]::Open($Exe, 'Open', 'Read', 'ReadWrite')
        try {
            # the start and the end of the file (the manifest and the installer's own data are there)
            $len = $fs.Length; $take = [int][math]::Min($len, 6MB)
            $buf = New-Object byte[] $take
            [void]$fs.Read($buf, 0, [int][math]::Min($len, 3MB))
            if ($len -gt 3MB) { [void]$fs.Seek([math]::Max(3MB, $len - 3MB), 'Begin'); [void]$fs.Read($buf, 3MB, $take - 3MB) }
        } finally { $fs.Close() }
        $s = [Text.Encoding]::ASCII.GetString($buf) + ' ' + $t.desc
        $t.nsis     = $s -match 'Nullsoft\.NSIS|NullsoftInst|Nullsoft Install System'
        $t.inno     = $s -match 'Inno Setup'
        $t.ishield  = $s -match 'InstallShield'
        $t.wix      = $s -match 'WixBundle|WiX Toolset|Windows Installer XML'
        $t.squirrel = $s -match 'Squirrel'
        $t.advinst  = $s -match 'Advanced Installer|Caphyon'
    } catch { }
    return $t
}

# The silent attempts for one Uninstall entry, best first: @(@{ how; file; args })
function Get-UninstallPlan($Sub, [string]$Key) {
    $plan = New-Object System.Collections.ArrayList
    $add = { param($how, $file, $arg) if ($file) { [void]$plan.Add(@{ how = $how; file = $file; args = ([string]$arg).Trim() }) } }
    $dn  = [string]$Sub.GetValue('DisplayName')
    $us  = [string]$Sub.GetValue('UninstallString')
    $qs  = [string]$Sub.GetValue('QuietUninstallString')
    $isMsi = ($Sub.GetValue('WindowsInstaller') -eq 1)
    $code = $null
    if ($Key -match '^\{[0-9A-Fa-f\-]{36}\}$') { $code = $Key }
    elseif ($us -match 'msiexec' -and $us -match '(\{[0-9A-Fa-f\-]{36}\})') { $code = $Matches[1] }

    # 1. the vendor's own silent command
    if ($qs) { $c = Split-CommandLine $qs; & $add 'its silent uninstall command' $c[0] $c[1] }
    # 2. Windows Installer
    if (($isMsi -or $us -match 'msiexec') -and $code) {
        & $add 'Windows Installer (MSI)' 'msiexec.exe' ('/x {0} /qn /norestart REBOOT=ReallySuppress' -f $code)
    }
    # 3. WiX / Burn bundles: their cached setup
    $bundle = [string]$Sub.GetValue('BundleCachePath')
    if ($bundle) { & $add 'setup bundle (WiX)' $bundle '/uninstall /quiet /norestart' }
    if (-not $us) { return ,@($plan) }

    $c = Split-CommandLine $us; $exe = $c[0]; $arg = $c[1]
    if ($exe -match 'msiexec') { return ,@($plan) }                 # MSI without a product code: nothing better to add
    $leaf = [string](Try-Get { [IO.Path]::GetFileName($exe) } '')
    # INF / RunDll32 entries (old runtimes, drivers): no switch of ours means anything to them
    $infLike = ($leaf -match '^rundll32(\.exe)?$') -or ($arg -match 'LaunchINFSection|InstallHinfSection|LaunchSetup')
    # 4. Squirrel (Teams classic, Slack, Discord...)
    if ($leaf -ieq 'Update.exe' -and $arg -match '--uninstall') { & $add 'Squirrel' $exe ($arg + ' -s') }
    # 5. Chromium-style setups (Chrome, Brave, Edge, Copilot...)
    if ($arg -match '--uninstall' -and ($leaf -ieq 'setup.exe' -or $arg -match '--system-level')) { & $add 'Chromium setup' $exe ($arg + ' --force-uninstall') }
    # Microsoft 365 / Office Click-to-Run
    if ($leaf -ieq 'OfficeClickToRun.exe') { & $add 'Office Click-to-Run' $exe ($arg + ' DisplayLevel=False') }
    # an application-compatibility database
    if ($leaf -ieq 'sdbinst.exe') { & $add 'sdbinst' $exe ('-q ' + $arg) }

    $tech = Get-UninstallerTech $exe
    $inno = $tech.inno -or $Key -match '_is1$' -or $Sub.GetValue('Inno Setup: App Path') -or $leaf -match '^unins\d{3}\.exe$'
    # 6. Inno Setup
    if ($inno) { & $add 'Inno Setup' $exe ($arg + ' /VERYSILENT /SUPPRESSMSGBOXES /NORESTART') }
    # 7. NSIS
    if ($tech.nsis) { & $add 'NSIS' $exe ($arg + ' /S') }
    # 8. WiX bundle found by its file
    if ($tech.wix -and -not $bundle) { & $add 'setup bundle (WiX)' $exe (($arg -replace '/uninstall', '') + ' /uninstall /quiet /norestart') }
    # 9. known vendors whose uninstallers have their own switches
    if ($dn -match '^WinRAR' -or ($leaf -ieq 'uninstall.exe' -and $exe -match '\\WinRAR\\')) { & $add 'WinRAR uninstaller' $exe '/S' }
    if ($leaf -ieq 'helper.exe' -and $exe -match 'Mozilla|Firefox|Thunderbird') { & $add 'Mozilla uninstaller' $exe '/S' }
    if ($dn -match '^TeamViewer')  { & $add 'TeamViewer uninstaller' $exe '/S' }
    if ($dn -match '^AnyDesk')     { & $add 'AnyDesk' $exe '--remove --silent' }
    if ($dn -match '^Zoom' -and $leaf -ieq 'Installer.exe') { & $add 'Zoom uninstaller' $exe '/uninstall' }
    # 10. InstallShield (not MSI): its setup.exe removes with -s when it allows it
    if (-not $infLike -and ($tech.ishield -or $arg -match '-runfromtemp|-removeonly')) {
        & $add 'InstallShield' $exe ((($arg -replace '(?i)\s*-(removeonly|remove|runfromtemp|s)\b', '') + ' -remove -s -runfromtemp').Trim())
    }
    # 11. common silent switches (each is stopped if it only opens a window)
    if (-not $inno -and -not $tech.nsis -and -not $infLike) {
        & $add 'silent switch /S' $exe ($arg + ' /S')
        & $add 'silent switch /VERYSILENT' $exe ($arg + ' /VERYSILENT /SUPPRESSMSGBOXES /NORESTART')
        & $add 'silent switch /quiet' $exe ($arg + ' /quiet /norestart')
    }
    # 12. winget last: for a program it does not know it runs the same (visible) uninstaller
    if (Find-Winget) {
        $wg = Find-Winget
        [void]$plan.Add(@{ how = 'winget'; file = $wg; args = ('uninstall --product-code "{0}" --silent --scope machine --accept-source-agreements --disable-interactivity' -f $Key); dir = (Split-Path -Parent $wg) })
    }
    # the same command twice is tried once
    $seen = @{}; $out = New-Object System.Collections.ArrayList
    foreach ($p in $plan) { $k = ($p.file + ' ' + $p.args).ToLower(); if (-not $seen.ContainsKey($k)) { $seen[$k] = 1; [void]$out.Add($p) } }
    return ,@($out)
}

# A process and everything it started (also children whose parent has already exited)
function Get-ProcessTree([int]$RootId, [datetime]$Since) {
    $all = @(Try-Get { Get-CimInstance Win32_Process -ErrorAction Stop } @())
    $ids = @{ $RootId = $true }; $grew = $true
    while ($grew) {
        $grew = $false
        foreach ($p in $all) {
            if ($ids.ContainsKey([int]$p.ProcessId)) { continue }
            # started after the attempt (not an older process that reused a parent id)
            if ($ids.ContainsKey([int]$p.ParentProcessId) -and $p.CreationDate -and $p.CreationDate -ge $Since.AddSeconds(-2)) { $ids[[int]$p.ProcessId] = $true; $grew = $true }
        }
    }
    return @($all | Where-Object { $ids.ContainsKey([int]$_.ProcessId) })
}

# Work being done: CPU and disk of the attempt's processes, and of Windows Installer
# (an EXE that hands over to MSI waits while the msiexec service works)
function Get-TreeActivity($Tree) {
    $msi = @(Try-Get { Get-CimInstance Win32_Process -Filter "Name = 'msiexec.exe'" -ErrorAction Stop } @())
    $sum = [double]0
    foreach ($p in @($Tree) + $msi) {
        $sum += ([double]$p.KernelModeTime + [double]$p.UserModeTime) / 10000 + ([double]$p.ReadTransferCount + [double]$p.WriteTransferCount) / 65536
    }
    return $sum
}

function Test-UninstallEntry($Hk, [string]$Path) {
    return [bool](Try-Get { $t = $Hk.OpenSubKey($Path, $false); if ($t) { $t.Close(); $true } else { $false } } $false)
}

# One attempt, watched: @{ code; timeout; stuck; gone; output }
function Invoke-UninstallAttempt($Step, $Hk, [string]$EntryPath, [int]$Minutes = 20) {
    $out = Join-Path $env:TEMP ('itinv-' + [guid]::NewGuid().ToString('N') + '.txt'); $err = $out + '.err'
    $p = @{ FilePath = $Step.file; PassThru = $true; NoNewWindow = $true; RedirectStandardOutput = $out; RedirectStandardError = $err }
    if ($Step.args) { $p.ArgumentList = $Step.args }
    $p.WorkingDirectory = $(if ($Step.dir) { $Step.dir } else { $env:TEMP })
    $since = Get-Date
    $res = @{ code = -1; timeout = $false; stuck = $false; gone = $false; output = '' }
    try { $proc = Start-Process @p } catch { $res.output = Get-InnerMessage $_; return $res }
    $null = $proc.Handle
    $rootId = $proc.Id
    $lastWork = Get-Date; $lastAct = -1; $exited = $false
    while ($true) {
        Start-Sleep -Seconds 3
        $tree = @(Get-ProcessTree $rootId $since | Where-Object { $_.ProcessId -ne $rootId -or -not $proc.HasExited })
        if ($proc.HasExited -and -not $exited) { $exited = $true; $res.code = [int]$proc.ExitCode }
        if (-not $tree.Count) { break }                              # it and its helpers are done
        $act = Get-TreeActivity $tree
        if ($act -gt $lastAct + 2) { $lastWork = Get-Date }          # still working (a little noise allowed)
        $lastAct = $act
        $idle = ((Get-Date) - $lastWork).TotalSeconds
        $age  = ((Get-Date) - $since).TotalSeconds
        if ($age -gt 30 -and $idle -gt 90) { $res.stuck = $true }   # waiting at a window nobody can see
        if ($age -gt $Minutes * 60) { $res.timeout = $true }
        if ($res.stuck -or $res.timeout) {
            foreach ($t in $tree) { try { Stop-Process -Id ([int]$t.ProcessId) -Force -ErrorAction Stop } catch { } }
            break
        }
    }
    if (-not $exited) { try { $proc.WaitForExit(5000) | Out-Null; if ($proc.HasExited -and -not $res.stuck -and -not $res.timeout) { $res.code = [int]$proc.ExitCode } } catch { } }
    foreach ($fl in @($out, $err)) {
        if (Test-Path -LiteralPath $fl) { $res.output += [string](Get-Content -LiteralPath $fl -Raw -ErrorAction SilentlyContinue) + "`n"; Remove-Item -LiteralPath $fl -Force -ErrorAction SilentlyContinue }
    }
    # some uninstallers remove the entry a moment after they end
    for ($i = 0; $i -lt 10; $i++) {
        if (-not (Test-UninstallEntry $Hk $EntryPath)) { $res.gone = $true; break }
        if ($res.stuck -or $res.timeout -or (($i -ge 4) -and ($res.code -ne 0))) { break }
        Start-Sleep -Seconds 3
    }
    $res.output = Get-CleanOutput $res.output
    return $res
}

# The program's own running copies are closed first (an open program makes many
# uninstallers ask to close it - a question nobody can answer here)
function Stop-ProgramProcesses([string]$Dir) {
    if (-not $Dir) { return }
    $Dir = $Dir.Trim().Trim('"').TrimEnd('\')
    if ($Dir.Length -lt 6 -or -not (Test-Path -LiteralPath $Dir -PathType Container)) { return }
    $full = (Resolve-Path -LiteralPath $Dir).ProviderPath.TrimEnd('\')
    # only a program's own folder, never Windows or a whole Program Files
    $roots = @($env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:SystemDrive + '\') | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') }
    if ($roots -contains $full -or $full -like ($env:windir + '*')) { return }
    foreach ($p in @(Try-Get { Get-CimInstance Win32_Process -ErrorAction Stop } @())) {
        if ($p.ExecutablePath -and $p.ExecutablePath.StartsWith($full + '\', [StringComparison]::OrdinalIgnoreCase)) {
            try { Stop-Process -Id ([int]$p.ProcessId) -Force -ErrorAction Stop } catch { }
        }
    }
}

function Invoke-SwUninstall($A) {
    $hk = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $msgs = New-Object System.Collections.ArrayList; $outs = New-Object System.Collections.ArrayList
    $failed = 0; $last = 0
    try {
        foreach ($e in @($A.target.entries)) {
            $k = [string]$e.key; $nm = [string]$e.name; $wow = [bool]$e.wow
            $root = $(if ($wow) { 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\' } else { 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\' })
            $sub = $null
            # (a "/" is allowed: entries such as "Canon Laser Printer/Scanner/Fax ..." have one)
            if ($k -and $k -notmatch '\\' -and $k.Length -le 255) { $sub = $hk.OpenSubKey($root + $k, $false) }
            if (-not $sub) {
                # no entry name from the server, or not there: look the program up by its name
                $f = Find-UninstallEntry $hk $nm ([string]$e.version)
                if (-not $f) { [void]$msgs.Add(('{0}: already gone' -f $nm)); continue }
                $k = [string]$f.key; $wow = [bool]$f.wow
                $root = $(if ($wow) { 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\' } else { 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\' })
                $sub = $hk.OpenSubKey($root + $k, $false)
                if (-not $sub) { [void]$msgs.Add(('{0}: already gone' -f $nm)); continue }
            }
            $dn = [string]$sub.GetValue('DisplayName')
            if (-not $dn) { $sub.Close(); [void]$msgs.Add(('{0}: already gone' -f $nm)); continue }
            $loc = [string]$sub.GetValue('InstallLocation')
            if (-not $loc) { $ic = [string]$sub.GetValue('DisplayIcon'); if ($ic) { $loc = Split-Path -Parent ((Split-CommandLine ($ic -replace ',\s*-?\d+$', ''))[0]) } }
            try { $plan = Get-UninstallPlan $sub $k } finally { $sub.Close() }
            if (-not $plan.Count) { $failed++; [void]$msgs.Add(('{0}: it has no uninstaller on this PC - remove it by hand' -f $dn)); continue }

            Stop-ProgramProcesses $loc
            $tried = New-Object System.Collections.ArrayList; $done = $false; $restart = $false
            foreach ($step in $plan) {
                Write-Log ('Uninstall {0}: {1} ({2} {3})' -f $dn, $step.how, $step.file, $step.args)
                $r = Invoke-UninstallAttempt $step $hk ($root + $k)
                if ($r.output) { [void]$outs.Add($r.output) }
                $last = $r.code
                if ($step.how -like 'Windows Installer*' -and $r.code -eq 1605) { $r.gone = $true }   # not installed any more
                if ($r.gone) {
                    $restart = @(3010, 1641) -contains $r.code
                    [void]$msgs.Add(('{0}: uninstalled ({1}){2}' -f $dn, $step.how, $(if ($restart) { ' - a restart finishes it' } else { '' })))
                    $done = $true; break
                }
                if (@(3010, 1641) -contains $r.code) {
                    [void]$msgs.Add(('{0}: uninstalled ({1}) - a restart is needed to finish' -f $dn, $step.how)); $done = $true; break
                }
                $why = $(if ($r.stuck) { 'stopped: it was waiting at a prompt' } elseif ($r.timeout) { 'stopped: took too long' }
                         elseif ($r.code -eq 0) { 'finished, but the program is still installed' } else { 'exit code ' + $r.code })
                [void]$tried.Add(('{0} - {1}' -f $step.how, $why))
                if (-not (Test-UninstallEntry $hk ($root + $k))) { [void]$msgs.Add(('{0}: uninstalled' -f $dn)); $done = $true; break }
            }
            if (-not $done) { $failed++; [void]$msgs.Add(('{0}: could not be removed silently. Tried: {1}' -f $dn, (@($tried) -join '; '))) }
        }
    } finally { $hk.Close() }
    return @{ status = $(if ($failed) { 'failed' } else { 'done' }); code = $last; message = (@($msgs) -join '; '); output = ((@($outs) -join "`n") | ForEach-Object { Get-CleanOutput $_ }) }
}

# ---- Microsoft Store apps (agent 1.30.0) ----
# A Store ID (9NT1R1C2HH7J, XP89DCGQ3K6VLD) installs from winget's msstore source. As SYSTEM
# that needs the Store certificate pinning bypassed for the run (as for App Installer
# itself), and works for apps that offer a whole-PC install. Apps that install for one
# person only are installed as the person signed in, through a one-off scheduled task.

function Test-StoreId([string]$Id) { return ($Id -cmatch '^(9[A-Z0-9]{11}|XP[A-Z0-9]{12})$') }

# Run winget as SYSTEM with the Store pinning bypass on for the run
function Invoke-WingetStore([string]$Arguments, [int]$Minutes = 45) {
    $null = Initialize-Winget
    $wg = Find-Winget
    if (-not $wg) { throw 'winget (App Installer) is not installed on this PC.' }
    $dir = Split-Path -Parent $wg
    try {
        $null = Invoke-Process $wg 'settings --enable BypassCertificatePinningForMicrosoftStore' 2 $dir
        return (Invoke-Process $wg ($Arguments + ' --source msstore --accept-source-agreements --accept-package-agreements --disable-interactivity') $Minutes $dir)
    } finally {
        $null = Invoke-Process $wg 'settings --disable BypassCertificatePinningForMicrosoftStore' 2 $dir
    }
}

# Run winget as the signed-in person (their own winget, no window). Returns @{ code; timeout; output }
function Invoke-WingetAsUser($User, [string]$Arguments, [int]$Minutes = 30) {
    $name = 'it-inventory-wg-' + [guid]::NewGuid().ToString('N') + '.json'
    $file = Join-Path $User.home ('AppData\Local\' + $name)
    $f    = $file.Replace("'", "''")
    $code = @'
$ErrorActionPreference = 'Continue'
$o = '__OUT__'
$wg = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winget.exe'
if (Test-Path -LiteralPath $wg) {
    $t = (& $wg __ARGS__ 2>&1 | Out-String)
    $r = @{ code = $LASTEXITCODE; output = $t }
} else { $r = @{ code = -1; output = 'winget is not available for this user (App Installer is not registered for them yet).' } }
Set-Content -LiteralPath ($o + '.part') -Value ($r | ConvertTo-Json -Compress) -Encoding UTF8
Move-Item -LiteralPath ($o + '.part') -Destination $o -Force
'@
    $code = $code.Replace('__OUT__', $f).Replace('__ARGS__', $Arguments)
    $ps   = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $us   = Get-UserScriptArgs $User $code 'wg'
    $arg  = $us.args
    $con  = Join-Path $env:SystemRoot 'System32\conhost.exe'
    if ([Environment]::OSVersion.Version.Build -ge 17763 -and (Test-Path $con)) {
        $act = New-ScheduledTaskAction -Execute $con -Argument ('--headless "{0}" {1}' -f $ps, $arg)
    } else {
        $act = New-ScheduledTaskAction -Execute $ps -Argument $arg
    }
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Hidden -ExecutionTimeLimit (New-TimeSpan -Minutes ($Minutes + 5))
    $tn  = $Cfg.TaskName + ' - store app'
    $err = ''
    try {
        $made = $false
        foreach ($uid in @($User.name, $User.sid)) {
            try {
                $pr = New-ScheduledTaskPrincipal -UserId $uid -LogonType Interactive -RunLevel Limited
                Register-ScheduledTask -TaskName $tn -Action $act -Principal $pr -Settings $set -Force -ErrorAction Stop | Out-Null
                $made = $true
                break
            } catch { $err = $_.Exception.Message }
        }
        if (-not $made) { return @{ code = -1; timeout = $false; output = ('Could not start it as ' + $User.name + ': ' + $err) } }
        Start-ScheduledTask -TaskName $tn
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while (-not (Test-Path -LiteralPath $file) -and $sw.Elapsed.TotalMinutes -lt $Minutes) { Start-Sleep -Seconds 2 }
        if (-not (Test-Path -LiteralPath $file)) { return @{ code = -1; timeout = $true; output = '' } }
        $r = Try-Get { ([IO.File]::ReadAllText($file)).TrimStart([char]0xFEFF) | ConvertFrom-Json }
        if (-not $r) { return @{ code = -1; timeout = $false; output = 'No result from the user session.' } }
        return @{ code = [int]$r.code; timeout = $false; output = (Get-CleanOutput ([string]$r.output)) }
    } finally {
        Try-Get { Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction Stop } | Out-Null
        foreach ($x in @($file, ($file + '.part'))) { Try-Get { Remove-Item -LiteralPath $x -Force -ErrorAction Stop } | Out-Null }
        Remove-AcUserScript $us
    }
}

function Invoke-StoreInstall([string]$Id, [string]$Kind) {
    $verb = $(if ($Kind -eq 'upgrade') { 'upgrade' } else { 'install' })
    $ok   = $(if ($Kind -eq 'upgrade') { 'Updated.' } else { 'Installed.' })
    # 1. for the whole PC, as SYSTEM
    $r = ConvertTo-ActionResult (Invoke-WingetStore ('{0} --id "{1}" --exact --silent --scope machine' -f $verb, $Id)) $ok
    if ($r.status -eq 'done') { $r.message = $r.message + ' (for every user of this PC)'; return $r }
    # 2. the app installs for one person only (or the Store does not answer SYSTEM): as the person signed in
    $userOnly = @('-1978335216', '-2147012867') -contains [string]$r.code -or [string]$r.output -match '(?i)scope|applicable installer'
    if (-not $userOnly) { return $r }
    $u = Get-SignedInUser
    if (-not $u) {
        return @{ status = 'failed'; code = $r.code; output = $r.output
                  message = 'This Store app installs for one person only, and nobody is signed in on the PC. Run it again when someone is signed in.' }
    }
    Write-Log ('Software: {0} installs for one person - running it as {1}.' -f $Id, $u.name)
    $ur = ConvertTo-ActionResult (Invoke-WingetAsUser $u ('{0} --id "{1}" --exact --source msstore --scope user --silent --accept-source-agreements --accept-package-agreements --disable-interactivity' -f $verb, $Id)) $ok
    if ($ur.status -eq 'done') { $ur.message = ('{0} (for {1})' -f $ur.message, $u.name) }
    return $ur
}

function Invoke-SwInstall($A, [string]$Kind) {
    $id = [string]$A.winget
    if ($id -notmatch '^[A-Za-z0-9][A-Za-z0-9.\-_+]{1,127}$') { throw 'Not a winget package id.' }
    if (Test-StoreId $id) { return (Invoke-StoreInstall $id $Kind) }
    # winget packages: the winget source (Store apps go above)
    if ($Kind -eq 'upgrade') {
        return (Invoke-WingetRetry ('upgrade --id "{0}" --exact --source winget --silent --scope machine --accept-package-agreements' -f $id) 'Updated.')
    }
    $v = ''
    if ($A.version) {
        if ([string]$A.version -notmatch '^[A-Za-z0-9][A-Za-z0-9.\-_+ ]{0,63}$') { throw 'Not a valid version.' }
        $v = (' --version "{0}"' -f [string]$A.version)
    }
    return (Invoke-WingetRetry ('install --id "{0}" --exact --source winget --silent --scope machine --accept-package-agreements{1}' -f $id, $v) 'Installed.')
}

# Run the actions the server gave this PC; send what happened. $true when any ran.
function Invoke-SoftwareActions {
    $h = $Script:Hello
    if (-not $h -or $h.auth -ne 'device' -or -not $h.actions_json) { return $false }
    if ([string]$h.actions_sig -ne (Get-HmacHex (Get-SignKey) ([string]$h.actions_json))) {
        Write-Log 'Software actions ignored: the signature does not match.' 'WARN'
        return $false
    }
    if (-not (Test-Admin)) { return $false }
    $list  = @((ConvertFrom-Json ([string]$h.actions_json)).actions | Where-Object { $_ })
    $state = Read-ActionsState
    $results = New-Object System.Collections.ArrayList
    $ran = $false
    # An install sent to many PCs at once (spread > 0) starts at a random moment within that
    # many minutes, so the PCs do not all download at the same time
    $due = @{}
    $o = (Read-State)['sw_due']
    if ($o) { foreach ($p in $o.PSObject.Properties) { $due[$p.Name] = [string]$p.Value } }
    $dueChanged = $false
    foreach ($k in @($due.Keys)) { if (-not @($list | Where-Object { [string]$_.id -eq $k }).Count) { $due.Remove($k); $dueChanged = $true } }
    $postponed = $null
    foreach ($a in $list) {
        $id = [string]$a.id
        if ($state.ContainsKey($id)) { [void]$results.Add($state[$id]); continue }        # ran before; the result went missing
        if ([int]$a.spread -gt 0 -and [string]$a.kind -ne 'uninstall') {
            if (-not $due[$id]) { $due[$id] = (Get-Date).AddMinutes((Get-Random -Minimum 0 -Maximum ([int]$a.spread + 1))).ToString('s'); $dueChanged = $true }
            if ((Get-Date) -lt [datetime]$due[$id]) { continue }
        }
        # installs and uninstalls are heavy (downloads, installers): not during a call
        if ($null -eq $postponed) { $postponed = Test-Postpone 'software installs' }
        if ($postponed) { break }
        # recorded first: if the PC restarts mid-way, the server hears it was interrupted
        $state[$id] = @{ id = [int]$a.id; status = 'failed'; code = $null; message = 'Interrupted: the PC restarted or the agent stopped while it ran.'; output = '' }
        Save-ActionsState $state
        Write-Log ('Software: {0}...' -f [string]$a.label)
        try {
            switch ([string]$a.kind) {
                'uninstall' { $r = Invoke-SwUninstall $a }
                'install'   { $r = Invoke-SwInstall $a 'install' }
                'upgrade'   { $r = Invoke-SwInstall $a 'upgrade' }
                default     { $r = @{ status = 'failed'; code = $null; message = 'Unknown action.'; output = '' } }
            }
        } catch { $r = @{ status = 'failed'; code = $null; message = (Get-InnerMessage $_); output = '' } }
        $r.id = [int]$a.id
        $state[$id] = $r
        Save-ActionsState $state
        [void]$results.Add($r)
        $ran = $true
        Write-Log ('Software: {0} - {1}' -f [string]$a.label, $r.message) $(if ($r.status -eq 'done') { 'OK' } else { 'WARN' })
        if ($due.ContainsKey($id)) { $due.Remove($id); $dueChanged = $true }
    }
    if ($dueChanged) { Save-State @{ sw_due = $due } }
    if ($results.Count) {
        try { $null = Invoke-Server 'api/agent/actions.php' 'POST' (@{ results = @($results) } | ConvertTo-Json -Depth 5 -Compress) $Script:Base 60 }
        catch { Write-Log ('Software: the results could not be sent ({0}); they go with the next check-in.' -f (Get-ErrorText $_).message) 'WARN' }
    }
    return $ran
}

# ------------------------------------------------------------------ scripts ---
#
# Scripts from the library (Endpoint Manager -> Scripts, agent 1.25.0). Each run carries
# its approval: a statement (itinv-script-1) signed with the offline recovery key in the
# browser. This PC checks that signature against the key it trusts (the same one the live
# console uses: state console_pin; the first signed thing it sees names it), checks that
# the script text and its parameter definitions are the approved ones, and checks the
# values against those definitions. Only then does the script run, as SYSTEM, in its own
# PowerShell process with the approved time limit; the result goes to api/agent/scripts.php.

$ScriptStateFile = Join-Path $Cfg.Dir 'script-state.json'

function Read-ScriptState {
    $h = @{}
    $o = Try-Get { Get-Content -LiteralPath $ScriptStateFile -Raw -ErrorAction Stop | ConvertFrom-Json }
    if ($o) { foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $p.Value } }
    return $h
}

function Save-ScriptState([hashtable]$H) {
    $keep = [ordered]@{}
    foreach ($k in @($H.Keys | Sort-Object { [int]$_ } | Select-Object -Last 100)) { $keep[$k] = $H[$k] }
    try { Set-Content -LiteralPath $ScriptStateFile -Value ($keep | ConvertTo-Json -Depth 4) -Encoding UTF8 } catch { }
}

# @{ ok; why; stmt } - is this run's script the approved one, signed with the trusted key?
function Test-ScriptApproval($Run, [hashtable]$Keys) {
    $json = [string]$Run.approval
    $d = Try-Get { $json | ConvertFrom-Json }
    if (-not $d -or [string]$d.format -ne 'itinv-script-1') { return @{ ok = $false; why = 'it has no script approval' } }
    $sig = Try-Get { [Convert]::FromBase64String([string]$Run.sig) }
    if (-not $sig) { return @{ ok = $false; why = 'the approval has no signature' } }
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    $st  = Read-State
    $pin = [string]$st['console_pin']
    $der = $null
    if ($pin) {
        $der = $Keys[$pin]
        if (-not $der -and $st['console_pin_der']) { $der = [Convert]::FromBase64String([string]$st['console_pin_der']) }
        if (-not $der -or -not (Test-RsaSignature $der $bytes $sig)) { return @{ ok = $false; why = 'it is not approved with the recovery key this PC trusts' } }
    } else {
        # first time: trust the key that signed it (like the live console switch-on)
        foreach ($fp in @($Keys.Keys)) { if (Test-RsaSignature $Keys[$fp] $bytes $sig) { $der = $Keys[$fp]; break } }
        if (-not $der) { return @{ ok = $false; why = 'the approval signature does not verify' } }
        Save-State @{ console_pin = (Get-Sha256HexBytes $der); console_pin_der = [Convert]::ToBase64String($der) }
        Write-Log ('Scripts: trusting the recovery key {0}.' -f (Get-Sha256HexBytes $der).Substring(0, 16)) 'OK'
    }
    if ((Get-Sha256Hex ([string]$Run.body)) -ne [string]$d.sha256) { return @{ ok = $false; why = 'the script text is not the approved one' } }
    if ((Get-Sha256Hex ([string]$Run.params)) -ne [string]$d.params_sha256) { return @{ ok = $false; why = 'the parameters are not the approved ones' } }
    if ([int]$d.timeout -lt 1 -or [int]$d.timeout -gt 60) { return @{ ok = $false; why = 'the approved time limit is out of range' } }
    return @{ ok = $true; why = $null; stmt = $d }
}

# @{ ok; why; params } - the values typed for this run, checked against the approved definitions
function Test-ScriptValues([string]$ParamsJson, $Values) {
    # (Windows PowerShell passes a JSON array on as one object: foreach takes it apart)
    $defs = @()
    $parsed = Try-Get { ConvertFrom-Json $ParamsJson }
    foreach ($x in @($parsed)) { foreach ($y in @($x)) { if ($y) { $defs += $y } } }
    $vals = @{}
    if ($Values) { foreach ($p in $Values.PSObject.Properties) { $vals[$p.Name] = $p.Value } }
    $names = @($defs | ForEach-Object { [string]$_.name })
    foreach ($k in $vals.Keys) { if ($names -notcontains $k) { return @{ ok = $false; why = ('"{0}" is not one of its parameters' -f $k) } } }
    $out = @{}
    foreach ($d in $defs) {
        $n = [string]$d.name
        if (-not $vals.ContainsKey($n) -or $null -eq $vals[$n]) {
            if ($d.required) { return @{ ok = $false; why = ('{0} is needed' -f $n) } }
            continue
        }
        $v = $vals[$n]
        switch ([string]$d.type) {
            'number' {
                if ([string]$v -notmatch '^-?\d{1,15}$') { return @{ ok = $false; why = ('{0} is not a whole number' -f $n) } }
                $v = [long]$v
                if ($null -ne $d.min -and $v -lt [long]$d.min) { return @{ ok = $false; why = ('{0} is below its lowest value' -f $n) } }
                if ($null -ne $d.max -and $v -gt [long]$d.max) { return @{ ok = $false; why = ('{0} is above its highest value' -f $n) } }
                if ($v -ge [int]::MinValue -and $v -le [int]::MaxValue) { $v = [int]$v }
            }
            'bool' {
                if ($v -isnot [bool]) { return @{ ok = $false; why = ('{0} is not yes / no' -f $n) } }
            }
            'choice' {
                if (@($d.options | ForEach-Object { [string]$_ }) -cnotcontains [string]$v) { return @{ ok = $false; why = ('{0} is not one of its choices' -f $n) } }
                $v = [string]$v
            }
            default {
                $v = [string]$v
                $max = $(if ($d.max) { [int]$d.max } else { 200 })
                if ($v.Length -gt $max) { return @{ ok = $false; why = ('{0} is too long' -f $n) } }
                if ($v -match '[\x00-\x08\x0B\x0C\x0E-\x1F]') { return @{ ok = $false; why = ('{0} has control characters' -f $n) } }
                if ($d.pattern -and -not [regex]::IsMatch($v, '^(?:' + [string]$d.pattern + ')$')) { return @{ ok = $false; why = ('{0} is not in the allowed form' -f $n) } }
            }
        }
        $out[$n] = $v
    }
    return @{ ok = $true; why = $null; params = $out }
}

# Run one approved script: its own powershell.exe as SYSTEM, below-normal priority, killed
# (with everything it started) at the time limit. @{ status done|failed|timeout; code; output; ms }
function Invoke-ScriptRun($Run, [int]$TimeoutMin, [hashtable]$Params) {
    $dir = Join-Path $Cfg.Dir ('run-' + [int]$Run.id)
    if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $utf8 = New-Object Text.UTF8Encoding $true
    [IO.File]::WriteAllText((Join-Path $dir 'script.ps1'), ([string]$Run.body -replace "`r?`n", "`r`n"), $utf8)
    [IO.File]::WriteAllText((Join-Path $dir 'params.json'), ($Params | ConvertTo-Json -Compress -Depth 3), $utf8)
    $wrap = @'
$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { }
$p = @{}
$j = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'params.json') -Raw -Encoding UTF8 | ConvertFrom-Json
if ($j) { foreach ($x in $j.PSObject.Properties) { $p[$x.Name] = $x.Value } }
$global:LASTEXITCODE = 0
$code = 0
try {
    & (Join-Path $PSScriptRoot 'script.ps1') @p *>&1 | ForEach-Object {
        if ($_ -is [Management.Automation.ErrorRecord]) { 'ERROR: ' + $_.ToString() }
        elseif ($_ -is [Management.Automation.WarningRecord]) { 'WARNING: ' + $_.Message }
        else { $_ }
    } | Out-String -Stream -Width 220
    $code = $LASTEXITCODE
} catch {
    'ERROR: ' + $_.ToString()
    $code = 1
}
if ($null -eq $code) { $code = 0 }
exit $code
'@
    [IO.File]::WriteAllText((Join-Path $dir 'run.ps1'), $wrap, $utf8)
    $of = Join-Path $dir 'out.txt'; $ef = Join-Path $dir 'err.txt'
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath $ps -ArgumentList ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f (Join-Path $dir 'run.ps1')) `
            -WorkingDirectory $dir -RedirectStandardOutput $of -RedirectStandardError $ef -WindowStyle Hidden -PassThru
    $null = $p.Handle                                                       # keeps the exit code readable
    try { $p.PriorityClass = 'BelowNormal' } catch { }
    $timedOut = -not $p.WaitForExit($TimeoutMin * 60000)
    if ($timedOut) {
        & taskkill.exe /PID $p.Id /T /F 2>&1 | Out-Null
        $null = $p.WaitForExit(15000)
    }
    $ms = [int]$sw.ElapsedMilliseconds
    $text = ''
    foreach ($f in @($of, $ef)) {
        $b = Try-Get { [IO.File]::ReadAllBytes($f) }
        if (-not $b -or -not $b.Length) { continue }
        # keep the start and the end of a long output (the server keeps 64 KB)
        if ($b.Length -gt 60000) {
            $t = [Text.Encoding]::UTF8.GetString($b, 0, 12000) + "`n... (" + ($b.Length - 60000) + " bytes left out) ...`n" + [Text.Encoding]::UTF8.GetString($b, $b.Length - 48000, 48000)
        } else { $t = [Text.Encoding]::UTF8.GetString($b) }
        $text += $t
    }
    $code = $null
    if (-not $timedOut) { $code = Try-Get { [int]$p.ExitCode } }
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    if ($timedOut) { return @{ status = 'timeout'; code = $null; output = ($text.TrimEnd() + "`n(Stopped: it ran longer than " + $TimeoutMin + ' min.)'); ms = $ms } }
    return @{ status = $(if ($code -eq 0) { 'done' } else { 'failed' }); code = $code; output = $text.TrimEnd(); ms = $ms }
}

function Send-ScriptResults($Results) {
    try { $null = Invoke-Server 'api/agent/scripts.php' 'POST' (@{ results = @($Results) } | ConvertTo-Json -Depth 5 -Compress) $Script:Base 60; return $true }
    catch { Write-Log ('Scripts: the results could not be sent ({0}); they go with the next check-in.' -f (Get-ErrorText $_).message) 'WARN'; return $false }
}

# The runs in hello (scripts_json, signed with this PC's key): check, run, report
function Invoke-ScriptRuns {
    $h = $Script:Hello
    if (-not $h -or $h.auth -ne 'device' -or -not $h.scripts_json) { return $false }
    if ([string]$h.scripts_sig -ne (Get-HmacHex (Get-SignKey) ([string]$h.scripts_json))) {
        Write-Log 'Scripts ignored: the signature does not match.' 'WARN'
        return $false
    }
    if (-not (Test-Admin)) { return $false }
    $d = Try-Get { ([string]$h.scripts_json) | ConvertFrom-Json }
    if (-not $d) { return $false }
    $keys = @{}
    foreach ($k in @($d.keys)) { $b = Try-Get { [Convert]::FromBase64String([string]$k) }; if ($b) { $keys[(Get-Sha256HexBytes $b)] = $b } }
    $state = Read-ScriptState
    $old = New-Object System.Collections.ArrayList
    $ran = $false
    # sent to many PCs with a spread: each starts at a random moment within that many minutes
    $due = @{}
    $o = (Read-State)['sc_due']
    if ($o) { foreach ($p in $o.PSObject.Properties) { $due[$p.Name] = [string]$p.Value } }
    $runs = @($d.runs | Where-Object { $_ })
    $dueChanged = $false
    foreach ($k in @($due.Keys)) { if (-not @($runs | Where-Object { [string]$_.id -eq $k }).Count) { $due.Remove($k); $dueChanged = $true } }
    $budget = [Diagnostics.Stopwatch]::StartNew()
    foreach ($r in $runs) {
        $id = [string]$r.id
        if ($state.ContainsKey($id)) { [void]$old.Add($state[$id]); continue }        # ran before; the result went missing
        if ([long]$r.exp -gt 0 -and (Get-UnixNow) -ge [long]$r.exp) { continue }
        if ($budget.Elapsed.TotalMinutes -ge 90) { break }                          # the rest at the next check-in
        if ([int]$r.spread -gt 0) {
            if (-not $due[$id]) { $due[$id] = (Get-Date).AddMinutes((Get-Random -Minimum 0 -Maximum ([int]$r.spread + 1))).ToString('s'); $dueChanged = $true }
            if ((Get-Date) -lt [datetime]$due[$id]) { continue }
        }
        $ok = Test-ScriptApproval $r $keys
        $vals = $null
        if ($ok.ok) { $vals = Test-ScriptValues ([string]$r.params) $r.values; if (-not $vals.ok) { $ok = @{ ok = $false; why = $vals.why } } }
        if (-not $ok.ok) {
            Write-Log ('Script "{0}" refused: {1}.' -f [string]$r.name, $ok.why) 'WARN'
            $res = @{ id = [int]$r.id; status = 'refused'; code = $null; output = [string]$ok.why; ms = 0 }
            $state[$id] = $res; Save-ScriptState $state
            $null = Send-ScriptResults @($res)
            continue
        }
        if ($r.wait_calls -and (Test-Postpone 'scripts')) { break }
        # recorded first: if the PC restarts mid-way, the server hears it was interrupted
        $state[$id] = @{ id = [int]$r.id; status = 'failed'; code = $null; output = 'Interrupted: the PC restarted or the agent stopped while it ran.'; ms = 0 }
        Save-ScriptState $state
        $null = Send-ScriptResults @(@{ id = [int]$r.id; status = 'running' })
        Write-Log ('Script "{0}" running (time limit {1} min)...' -f [string]$r.name, [int]$ok.stmt.timeout)
        try { $res = Invoke-ScriptRun $r ([int]$ok.stmt.timeout) $vals.params }
        catch { $res = @{ status = 'failed'; code = $null; output = ('The script could not be started: ' + (Get-InnerMessage $_)); ms = 0 } }
        $res.id = [int]$r.id
        $state[$id] = $res
        Save-ScriptState $state
        $ran = $true
        Write-Log ('Script "{0}": {1} (exit code {2}, {3:N1} s).' -f [string]$r.name, $res.status, $res.code, ($res.ms / 1000)) $(if ($res.status -eq 'done') { 'OK' } else { 'WARN' })
        $null = Send-ScriptResults @($res)
        if ($due.ContainsKey($id)) { $due.Remove($id); $dueChanged = $true }
    }
    if ($dueChanged) { Save-State @{ sc_due = $due } }
    if ($old.Count) { $null = Send-ScriptResults @($old) }
    return $ran
}

# ------------------------------------------------- local admin password ---
#
# LAPS: a policy (signed laps_json in hello) names the account this PC manages - the
# built-in Administrator (by its SID ...-500) or an account of its own - and when its
# password changes. A change never loses the password:
#   1. a new random password is made here and sent to the server first (stage);
#   2. only then is it set on the account and checked with LogonUser;
#   3. the server is told it is set (confirm) - or that it failed, or (after a crash
#      in between) that the outcome is unknown, and then it changes again.
# The password is never written to disk or to the log; laps-state.json keeps only
# the id of a change in progress. Domain controllers and PCs already managed by
# Microsoft LAPS are left alone.

$LapsStateFile = Join-Path $Cfg.Dir 'laps-state.json'

function Read-LapsState {
    $h = @{}
    $o = Try-Get { Get-Content -LiteralPath $LapsStateFile -Raw -ErrorAction Stop | ConvertFrom-Json }
    if ($o) { foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $p.Value } }
    return $h
}
function Save-LapsState([hashtable]$H) {
    try { Set-Content -LiteralPath $LapsStateFile -Value ($H | ConvertTo-Json -Depth 4) -Encoding UTF8 } catch { Write-Log ('LAPS: could not save its state: {0}' -f $_) 'WARN' }
}

function Initialize-LapsNative {
    if ('ItInvLapsNative' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class ItInvLapsNative {
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool LogonUser(string user, string domain, string pass, int type, int provider, out IntPtr token);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr h);
    public static int Check(string user, string pass, int type) {
        IntPtr t;
        if (LogonUser(user, ".", pass, type, 0, out t)) { CloseHandle(t); return 0; }
        return Marshal.GetLastWin32Error();
    }
}
'@
}

# 0 = the password works. Network logon first, interactive as a second opinion.
function Test-LapsPassword([string]$User, [string]$Pass) {
    Initialize-LapsNative
    $n = [ItInvLapsNative]::Check($User, $Pass, 3)
    if ($n -eq 0) { return 0 }
    $i = [ItInvLapsNative]::Check($User, $Pass, 2)
    if ($i -eq 0) { return 0 }
    if ($n -eq 1326 -or $i -eq 1326) { return 1326 }     # wrong password
    return $n
}

# EFF word lists for passphrases (levels 6-8). The server sends them once; the PC keeps a
# copy and only uses a list whose SHA-256 matches the one pinned here.
$LapsWordLists = @{
    6 = @{ name = 'eff_large';        sha = 'abae49761b88f3f1ba31ef944bea1f61b795a3cd7e1cfb7d276ed45bf77967ba' }
    7 = @{ name = 'eff_short';        sha = '3680fb8483e03eab3067f20ef8b8848a086006b25981b0df6c8bdc603c4ed55e' }
    8 = @{ name = 'eff_short_prefix'; sha = '7869e4a279a3f019df21fa2b28985656a2ee936dadad9aedc87759dab54aef4f' }
}

function Get-Sha256Hex([string]$Text) {
    $h = [Security.Cryptography.SHA256]::Create()
    try { return (($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)) | ForEach-Object { $_.ToString('x2') }) -join '') }
    finally { $h.Dispose() }
}

# The words of a level's list, or $null when no good copy can be had
function Get-LapsWords([int]$Level) {
    $wl = $LapsWordLists[$Level]
    if (-not $wl) { return $null }
    $f = Join-Path $Cfg.Dir ('words-{0}.txt' -f $wl.name)
    $t = Try-Get { [IO.File]::ReadAllText($f) }
    if (-not $t -or (Get-Sha256Hex $t) -ne $wl.sha) {
        $t = Try-Get { [string](Invoke-LapsStep @{ op = 'words'; list = $wl.name }).text }
        if (-not $t -or (Get-Sha256Hex $t) -ne $wl.sha) { Write-Log ('LAPS: the word list {0} could not be had or does not match.' -f $wl.name) 'WARN'; return $null }
        try { [IO.File]::WriteAllText($f, $t) } catch { }
    }
    return ,($t -split "`n")
}

# Level 1-8, numbered as Windows LAPS: 1 A-Z, 2 A-Z a-z, 3 + 0-9, 4 + all symbols,
# 5 + easy symbols without look-alikes, 6-8 passphrases (capitalised words, no separator)
function New-LapsPassword([int]$Len, [int]$Level, [int]$Words) {
    $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
    $b   = New-Object byte[] 4
    $pick = {
        param([int]$n)
        $max = [uint32]::MaxValue - ([uint32]::MaxValue % [uint32]$n)
        do { $rng.GetBytes($b); $v = [BitConverter]::ToUInt32($b, 0) } while ($v -ge $max)
        return [int]($v % [uint32]$n)
    }
    try {
        if ($Level -ge 6) {
            $w = Get-LapsWords $Level
            if ($w -and $w.Count -ge 1000) {
                if ($Words -lt 5) { $Words = 5 }
                $sb = New-Object Text.StringBuilder
                for ($i = 0; $i -lt $Words; $i++) {
                    $x = $w[(& $pick $w.Count)]
                    [void]$sb.Append($x.Substring(0, 1).ToUpperInvariant() + $x.Substring(1))
                }
                return $sb.ToString()
            }
            $Level = 5
        }
        $U = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'; $L = 'abcdefghijklmnopqrstuvwxyz'; $D = '0123456789'
        switch ($Level) {
            1 { $sets = @($U) }
            2 { $sets = @($U, $L) }
            3 { $sets = @($U, $L, $D) }
            4 { $sets = @($U, $L, $D, '!"#$%&''()*+,-./:;<=>?@[\]^_{|}~') }
            default { $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnpqrstuvwxyz', '23456789', '!#%+-=?@_') }
        }
        if ($Len -lt 14) { $Len = 14 }
        $all = -join $sets
        do {
            $sb = New-Object Text.StringBuilder
            for ($i = 0; $i -lt $Len; $i++) { [void]$sb.Append($all[(& $pick $all.Length)]) }
            $p = $sb.ToString()
            $ok = $true
            foreach ($s in $sets) { if ($p.IndexOfAny($s.ToCharArray()) -lt 0) { $ok = $false } }
        } while (-not $ok)
        return $p
    } finally { $rng.Dispose() }
}

# The level to use on this PC: Windows' "must meet complexity requirements" rule wants 3 kinds
# of character, which levels 1, 2 and 6-8 do not have - then level 5. Returns @{ level; note }
function Get-LapsLevel($Lp) {
    $lv = [int]$Lp.level
    if ($lv -lt 1 -or $lv -gt 8) { $lv = @{ full = 4; alnum = 3 }[[string]$Lp.complexity]; if (-not $lv) { $lv = 5 } }
    if (@(1, 2, 6, 7, 8) -contains $lv) {
        $sp = Get-SecurityPolicy
        if ($sp -and [int]$sp['PasswordComplexity'] -eq 1) {
            return @{ level = 5; note = ('level {0} cannot meet the Windows password complexity rule here, so level 5 was used' -f $lv) }
        }
    }
    if ($lv -ge 6 -and -not (Get-LapsWords $lv)) { return @{ level = 5; note = ('the word list for level {0} could not be had, so level 5 was used' -f $lv) } }
    return @{ level = $lv; note = $null }
}

# Microsoft LAPS (Windows LAPS or the old AdmPwd add-on) already manages a password here
function Get-MsLapsManager {
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config')) {
        $v = Try-Get { (Get-ItemProperty -LiteralPath $k -ErrorAction Stop).BackupDirectory }
        if ($null -ne $v -and [int]$v -ne 0) { return ('Windows LAPS (backs up to {0})' -f $(if ([int]$v -eq 1) { 'Entra ID' } else { 'Active Directory' })) }
    }
    $a = Try-Get { (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' -ErrorAction Stop).AdmPwdEnabled }
    if ($null -ne $a -and [int]$a -eq 1) { return 'Microsoft LAPS (AdmPwd)' }
    return $null
}

function Get-LapsAdminsGroup {
    $n = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    return [ADSI]('WinNT://{0}/{1},group' -f $env:COMPUTERNAME, $n)
}
function Get-LapsAdminSids {
    $out = @{}
    foreach ($m in @((Get-LapsAdminsGroup).psbase.Invoke('Members'))) {
        $raw = Try-Get { $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null) }
        if ($raw) { $out[(New-Object Security.Principal.SecurityIdentifier([byte[]]$raw, 0)).Value] = $true }
    }
    return $out
}

# A local account by name: @{ name; sid; enabled; adsi } or $null
function Get-LapsLocalAccount([string]$Name) {
    $path = 'WinNT://{0}/{1},user' -f $env:COMPUTERNAME, $Name
    if (-not (Try-Get { [ADSI]::Exists($path) } $false)) { return $null }
    $u = [ADSI]$path
    $sid = Try-Get { (New-Object Security.Principal.SecurityIdentifier([byte[]]$u.objectSid.Value, 0)).Value }
    return @{ name = [string]$u.Name.Value; sid = $sid; enabled = -not ([int]$u.Get('UserFlags') -band 0x2); adsi = $u }
}
function Get-LapsBuiltinAdmin {
    $w = @(Cim Win32_UserAccount 'root\cimv2' 'LocalAccount=True') | Where-Object { [string]$_.SID -match '^S-1-5-21-.+-500$' } | Select-Object -First 1
    if (-not $w) { return $null }
    return Get-LapsLocalAccount ([string]$w.Name)
}
function Set-LapsEnabled($Acct, [bool]$On) {
    $u = $Acct.adsi
    $f = [int]$u.Get('UserFlags')
    $nf = $(if ($On) { $f -band (-bnot 0x2) } else { $f -bor 0x2 })
    if ($nf -ne $f) { [void]$u.Put('UserFlags', $nf); [void]$u.SetInfo() }
}

# Last sign-in with the account (Security log 4624) after $Since, or $null
function Get-LapsLastUse([string]$Sid, [datetime]$Since) {
    if (-not $Sid) { return $null }
    $t = $Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.000Z')
    $xp = "*[System[(EventID=4624) and TimeCreated[@SystemTime>='$t']] and EventData[Data[@Name='TargetUserSid']='$Sid']]"
    $e = Try-Get { Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 1 -ErrorAction Stop }
    if ($e) { return $e.TimeCreated }
    return $null
}

function Invoke-LapsStep([hashtable]$Body) {
    $r = Invoke-Server 'api/agent/laps.php' 'POST' ($Body | ConvertTo-Json -Depth 5 -Compress) $Script:Base 60
    return ($r.Content | ConvertFrom-Json)
}

# Set the password on the account (creating a named one), check it. Returns @{ ok; sid; error; note }
function Set-LapsPassword($Want, $Acct, [string]$Pw) {
    try {
        if (-not $Acct) {
            $c = [ADSI]('WinNT://{0},computer' -f $env:COMPUTERNAME)
            $u = $c.Create('user', [string]$Want.name)
            [void]$u.SetPassword($Pw)
            [void]$u.SetInfo()
            $u = [ADSI]('WinNT://{0}/{1},user' -f $env:COMPUTERNAME, [string]$Want.name)
            [void]$u.Put('Description', ('Local administrator managed by {0}' -f $Cfg.Org))
            [void]$u.Put('UserFlags', ([int]$u.Get('UserFlags') -bor 0x10000))       # password never expires: the agent changes it
            [void]$u.SetInfo()
            $Acct = Get-LapsLocalAccount ([string]$Want.name)
            Write-Log ('LAPS: created the local account {0}.' -f $Acct.name) 'OK'
        } else {
            [void]$Acct.adsi.SetPassword($Pw)
        }
    } catch { return @{ ok = $false; error = (Get-InnerMessage $_) } }
    $code = Test-LapsPassword $Acct.name $Pw
    if ($code -eq 1326) { return @{ ok = $false; sid = $Acct.sid; error = 'The new password was not accepted when checked (it was not set).' } }
    $note = $(if ($code -eq 0) { '' } elseif ($code -eq 1331) { 'set; not checked because the account is disabled' } else { 'set; could not be checked (error {0})' -f $code })
    return @{ ok = $true; sid = $Acct.sid; acct = $Acct; note = $note }
}

# ---- Administrators group control (LAPS policy, agent 1.15.0) ----
# Audit: report who would be removed. Enforce: remove everyone not kept, but only when the
# managed LAPS account works on this PC. Kept: the managed account, the built-in
# Administrator, Windows' own accounts, allowed names / SIDs, Domain Admins and Entra ID
# admin roles (presets), and granted accounts. A grant adds its account and takes it out
# again when it ends - also offline (Invoke-AdminGrantExpiry).

function Get-UnixNow { return [long][Math]::Floor(([DateTime]::UtcNow - [DateTime]'1970-01-01').TotalSeconds) }

function Get-LapsAdminMembers {
    $machine = $null
    $b = Get-LapsBuiltinAdmin
    if ($b -and $b.sid) { $machine = $b.sid -replace '-500$', '' }
    $out = @()
    foreach ($m in @((Get-LapsAdminsGroup).psbase.Invoke('Members'))) {
        $path = [string](Try-Get { $m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null) })
        $cls  = [string](Try-Get { $m.GetType().InvokeMember('Class', 'GetProperty', $null, $m, $null) })
        $raw  = Try-Get { $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null) }
        $sid  = $(if ($raw) { [string](Try-Get { (New-Object Security.Principal.SecurityIdentifier([byte[]]$raw, 0)).Value }) } else { '' })
        $name = [string](Try-Get { (New-Object Security.Principal.SecurityIdentifier($sid)).Translate([Security.Principal.NTAccount]).Value })
        $kind = 'other'
        if ($path -match '^WinNT://S-1-')                                       { $kind = 'orphaned' }
        elseif ($machine -and $sid.StartsWith($machine + '-'))                  { $kind = 'local' }
        elseif ($sid -like 'S-1-12-1-*')                                        { $kind = 'entra' }
        elseif ($sid -like 'S-1-5-21-*')                                        { $kind = 'domain' }
        elseif ($sid)                                                           { $kind = 'system' }
        $out += [pscustomobject]@{ sid = $sid; name = $name; kind = $kind; path = $path; cls = $cls }
    }
    return ,$out
}

function Resolve-AccountSid([string]$Name) {
    if ($Name -match '^S-1-\d+(-\d+)+$') { return $Name }
    $n = $Name
    if ($n -like '.\*') { $n = $env:COMPUTERNAME + $n.Substring(1) }
    return [string](Try-Get { (New-Object Security.Principal.NTAccount($n)).Translate([Security.Principal.SecurityIdentifier]).Value })
}

# ADSI path to add an account to Administrators: local by name, others by SID
function Get-MemberPath([string]$Account, [string]$Sid) {
    $local = $Account -and (($Account -notmatch '\\') -or ($Account -like ($env:COMPUTERNAME + '\*')))
    if ($local) { return ('WinNT://{0}/{1},user' -f $env:COMPUTERNAME, ($Account -replace '^.*\\', '')) }
    if ($Sid) { return ('WinNT://' + $Sid) }
    return ('WinNT://' + ($Account -replace '\\', '/'))
}

function Add-AdminEvent($St, [string]$Action, [string]$Source, [string]$Sid, [string]$Account, $GrantId) {
    $list = @(); if ($St['admin_events']) { $list = @($St['admin_events']) }
    $list += [ordered]@{ key = ('{0}-{1}-{2}' -f $Action, ($Sid -replace '[^0-9-]', ''), (Get-UnixNow)); action = $Action; source = $Source
                         sid = $Sid; account = $Account; grant_id = $GrantId; at = (Get-Date).ToString('s') }
    $St['admin_events'] = @($list | Select-Object -Last 100)
}

# Grants that ended while the server could not be reached: take their accounts out again
function Invoke-AdminGrantExpiry {
    if (-not (Test-Admin)) { return }
    $st = Read-LapsState
    if (-not $st['grant_added']) { return }
    $now = Get-UnixNow
    $keep = @(); $changed = $false
    foreach ($g in @($st['grant_added'])) {
        if ([long]$g.until -gt 0 -and [long]$g.until -le $now) {
            try { [void](Get-LapsAdminsGroup).Remove((Get-MemberPath ([string]$g.account) ([string]$g.sid))); Write-Log ('Admins: grant for {0} ended - removed from Administrators.' -f $g.account) 'OK' } catch { }
            Add-AdminEvent $st 'expired' 'grant' ([string]$g.sid) ([string]$g.account) $g.id
            $changed = $true
        } else { $keep += $g }
    }
    if ($changed) { $st['grant_added'] = $keep; Save-LapsState $st }
}

# $A: the policy's admins block; $Managed: the managed LAPS account (or $null); $LapsOk: it works here
function Invoke-AdminControl($A, $Managed, [bool]$LapsOk, [hashtable]$St) {
    $mode = [string]$A.mode
    $grants = @($A.grants | Where-Object { $_ })
    if ($mode -eq 'off' -and -not $grants.Count -and -not $St['grant_added']) { return $null }
    $now = Get-UnixNow
    $g = Get-LapsAdminsGroup
    $res = [ordered]@{ mode = $mode; members = @(); n_remove = 0; message = $(if ($A.note) { [string]$A.note } else { $null }); events = @() }

    # 1. grants: add the active ones, take out those that ended / were withdrawn
    $active = @{}
    foreach ($gr in $grants) {
        if ([long]$gr.until -gt 0 -and [long]$gr.until -le $now) { continue }
        $sid = $(if ([string]$gr.sid) { [string]$gr.sid } else { Resolve-AccountSid ([string]$gr.account) })
        if (-not $sid) { $res.message = ('Granted account {0} was not found on this PC.' -f $gr.account); continue }
        $active[$sid] = $gr
    }
    $members = Get-LapsAdminMembers
    $have = @{}; foreach ($m in $members) { if ($m.sid) { $have[$m.sid] = $true } }
    $added = @(); if ($St['grant_added']) { $added = @($St['grant_added']) }
    foreach ($sid in @($active.Keys)) {
        $gr = $active[$sid]
        if (-not $have[$sid]) {
            try {
                [void]$g.Add((Get-MemberPath ([string]$gr.account) $sid))
                $added = @($added | Where-Object { [string]$_.sid -ne $sid }) + @([ordered]@{ id = [int]$gr.id; sid = $sid; account = [string]$gr.account; until = [long]$gr.until })
                Add-AdminEvent $St 'added' 'grant' $sid ([string]$gr.account) $gr.id
                Write-Log ('Admins: {0} added to Administrators (granted{1}).' -f $gr.account, $(if ([long]$gr.until -gt 0) { ' until ' + ([DateTime]'1970-01-01').AddSeconds([long]$gr.until).ToLocalTime().ToString('g') } else { '' })) 'OK'
            } catch { $res.message = ('Could not add {0}: {1}' -f $gr.account, (Get-InnerMessage $_)) }
        } else {
            # already there: keep its end time, but only take it out later if the grant added it
            $added = @($added | ForEach-Object { if ([string]$_.sid -eq $sid) { $_.until = [long]$gr.until; $_.id = [int]$gr.id }; $_ })
        }
    }
    $still = @()
    foreach ($x in $added) {
        if ($active.ContainsKey([string]$x.sid)) { $still += $x; continue }
        try { [void]$g.Remove((Get-MemberPath ([string]$x.account) ([string]$x.sid))); Write-Log ('Admins: grant for {0} ended - removed from Administrators.' -f $x.account) 'OK' } catch { }
        Add-AdminEvent $St 'expired' 'grant' ([string]$x.sid) ([string]$x.account) $x.id
    }
    $St['grant_added'] = $still

    # 2. who stays, who goes
    $allowSid = @{}; $allowName = @{}
    foreach ($e in @($A.allow | Where-Object { $_ })) {
        $s = Resolve-AccountSid ([string]$e)
        if ($s) { $allowSid[$s] = $true }
        $allowName[([string]$e).ToLower()] = $true
    }
    $members = Get-LapsAdminMembers
    $list = @()
    foreach ($m in $members) {
        $v = 'remove'
        if ($Managed -and $m.sid -and $m.sid -eq $Managed.sid)                     { $v = 'managed' }
        elseif ($m.kind -eq 'local' -and $m.sid -match '-500$')                     { $v = 'builtin' }
        elseif ($m.kind -eq 'system')                                               { $v = 'system' }
        elseif ($m.sid -and $active.ContainsKey($m.sid))                            { $v = 'grant' }
        elseif (($m.sid -and $allowSid[$m.sid]) -or ($m.name -and $allowName[$m.name.ToLower()])) { $v = 'allowed' }
        elseif ($A.domain_admins -and $m.kind -eq 'domain' -and $m.sid -match '-512$')   { $v = 'allowed' }
        elseif ($A.entra_roles -and $m.kind -eq 'entra' -and -not $m.name)               { $v = 'allowed' }
        $list += [pscustomobject]@{ sid = $m.sid; name = $(if ($m.name) { $m.name } else { $m.path -replace '^WinNT://', '' }); kind = $m.kind; verdict = $v; path = $m.path }
    }

    # 3. Enforce: take out the rest - only while the managed account works here
    $toGo = @($list | Where-Object { $_.verdict -eq 'remove' })
    if ($mode -eq 'enforce' -and $toGo.Count) {
        $okToRemove = $LapsOk -and $Managed -and $Managed.enabled -and @($list | Where-Object { $_.verdict -eq 'managed' }).Count -eq 1
        if (-not $okToRemove) {
            foreach ($x in $toGo) { $x.verdict = 'held' }
            $res.message = 'Nobody was removed: the managed LAPS account must work on this PC first (enabled, an administrator, password set).'
        } else {
            foreach ($x in $toGo) {
                try {
                    [void]$g.Remove($x.path)
                    $x.verdict = 'removed'
                    Add-AdminEvent $St 'removed' 'enforce' $x.sid $x.name $null
                    Write-Log ('Admins: {0} removed from Administrators (policy).' -f $x.name) 'OK'
                } catch { $x.verdict = 'held'; $res.message = ('Could not remove {0}: {1}' -f $x.name, (Get-InnerMessage $_)) }
            }
        }
    }
    $res.n_remove = @($list | Where-Object { $_.verdict -eq 'remove' -or $_.verdict -eq 'held' }).Count
    $res.members  = @($list | ForEach-Object { [ordered]@{ sid = $_.sid; name = $_.name; kind = $_.kind; verdict = $_.verdict } })
    $res.events   = @($St['admin_events'] | Where-Object { $_ })
    Save-LapsState $St
    return $res
}

# Returns the LAPS status for the report (or $null when the server sends no LAPS block)
function Invoke-Laps {
    $h = $Script:Hello
    if (-not $h -or $h.auth -ne 'device' -or -not $h.laps_json) { return $null }
    if ([string]$h.laps_sig -ne (Get-HmacHex (Get-SignKey) ([string]$h.laps_json))) {
        Write-Log 'LAPS settings ignored: the signature does not match.' 'WARN'
        return $null
    }
    if (-not (Test-Admin)) { return $null }
    $L  = ConvertFrom-Json ([string]$h.laps_json)
    $st = Read-LapsState
    $out = [ordered]@{ status = 'unmanaged'; account = $null; sid = $null; enabled = $null; last_used = $null; message = $null }

    # A change left half-way by an earlier run: tell the server what is known
    $justConfirmed = $false
    if ($st['pending_id']) {
        try {
            $res = $(if ($st['pending_set']) { 'set' } else { 'unknown' })
            $r = Invoke-LapsStep @{ op = 'confirm'; id = [int]$st['pending_id']; result = $res; sid = [string]$st['pending_sid'] }
            if ($r.ok -or $r.message -eq 'Unknown password.') {
                if ($res -eq 'set') { $st['set_local'] = $st['pending_at']; $justConfirmed = $true }   # this hello still has the old one
                $st.Remove('pending_id'); $st.Remove('pending_set'); $st.Remove('pending_sid'); $st.Remove('pending_at')
                if ($res -eq 'unknown') { $st['recover'] = $true }
                Save-LapsState $st
            }
        } catch { Write-Log ('LAPS: the server could not be told about the last change ({0}).' -f (Get-ErrorText $_).message) 'WARN'; return $null }
    }

    if (-not $L.policy) {
        # No LAPS policy (any more): put the built-in Administrator back if we switched it off
        if ($st['builtin_off_by_us']) {
            $b = Get-LapsBuiltinAdmin
            if ($b) { try { Set-LapsEnabled $b $true; Write-Log 'LAPS: no policy any more - the built-in Administrator is switched on again.' 'OK' } catch { } }
            $st.Remove('builtin_off_by_us'); Save-LapsState $st
        }
        return $out
    }
    $lp = $L.cfg
    # static: one password chosen by IT (fetched from the server when its revision changes), never rotated here
    $static = ([string]$lp.mode -eq 'static')
    $role = Try-Get { [int](Cim Win32_ComputerSystem)[0].DomainRole } 0
    if ($role -ge 4) { $out.status = 'skipped_dc'; $out.message = 'Domain controller: its built-in Administrator is the domain''s, so LAPS leaves it alone.'; return $out }
    $ms = Get-MsLapsManager
    if ($ms) { $out.status = 'skipped_mslaps'; $out.message = ('{0} manages a password on this PC; this one leaves it alone.' -f $ms); return $out }

    $named = ([string]$lp.account -eq 'named')
    $acct  = $(if ($named) { Get-LapsLocalAccount ([string]$lp.name) } else { Get-LapsBuiltinAdmin })
    if (-not $acct -and -not $named) { $out.status = 'no_account'; $out.message = 'The built-in Administrator account was not found.'; return $out }
    if ($acct) { $out.account = $acct.name; $out.sid = $acct.sid; $out.enabled = $acct.enabled }
    else { $out.account = [string]$lp.name }

    # Why change it now?
    $cur = $L.cur
    $now = [long]$L.now
    $reason = $null
    if ($justConfirmed)                                   { $reason = $null }
    elseif ($st['recover'])                               { $reason = 'recover' }
    elseif (-not $cur)                                    { $reason = 'first' }
    elseif (-not $acct)                                   { $reason = 'account' }
    elseif (([string]$cur.sid -and $acct.sid -and [string]$cur.sid -ne $acct.sid) -or (-not [string]$cur.sid -and [string]$cur.name -ne $acct.name)) { $reason = 'account' }
    elseif ($static -and [string]$lp.static_rev -ne [string]$st['static_rev']) { $reason = 'static' }
    elseif (-not $static -and $now - [long]$cur.set -ge [long]$lp.age_days * 86400) { $reason = 'age' }
    elseif ([long]$L.rotate_after -gt 0 -and [long]$L.rotate_after -gt [long]$cur.set -and $now -ge [long]$L.rotate_after) { $reason = 'requested' }
    if ($acct -and $cur -and -not $justConfirmed) {
        # signed in with it since it last changed (not counting the check right after setting it)
        $setLocal = $(if ($st['set_local']) { [datetime]$st['set_local'] } else { (Get-Date).AddSeconds(-($now - [long]$cur.set)) })
        # only the Security log entries since the last look (a big log is not read again every 15 minutes)
        $key  = $setLocal.ToString('s') + '|' + [string]$acct.sid
        if ([string]$st['use_for'] -ne $key) { $st['use_for'] = $key; $st.Remove('use_at'); $st.Remove('use_scan') }
        $from = $setLocal.AddMinutes(2)
        if ($st['use_scan']) { $f2 = ([datetime]$st['use_scan']).AddMinutes(-5); if ($f2 -gt $from) { $from = $f2 } }
        $scanAt = Get-Date
        $found = Get-LapsLastUse $acct.sid $from
        if ($found) { $st['use_at'] = $found.ToString('o') }
        $st['use_scan'] = $scanAt.ToString('s')
        Save-LapsState $st
        $used = $(if ($st['use_at']) { [datetime]$st['use_at'] } else { $null })
        if ($used) {
            $out.last_used = Iso $used
            if (-not $reason -and -not $static -and [int]$lp.after_use_hours -gt 0 -and (Get-Date) -ge $used.AddHours([int]$lp.after_use_hours)) { $reason = 'after_use' }
        }
    }

    if ($reason) {
        $stage = $null
        if ($static) {
            # the server keeps the policy's password as this PC's pending one and hands it over
            $lvl = @{ note = $null }
            $pw = $null
            try {
                $stage = Invoke-LapsStep @{ op = 'static'; account = $out.account; sid = [string]$out.sid; reason = $reason }
                if ($stage -and $stage.ok) { $pw = [string]$stage.password; $stage.password = $null }
            } catch { $stage = $null; $out.message = ('The static password could not be fetched ({0}); the password was not changed.' -f (Get-ErrorText $_).message) }
            if ($stage -and $stage.ok -and -not $pw) { $stage = $null }
        } else {
            $lvl = Get-LapsLevel $lp
            $pw = New-LapsPassword ([int]$lp.length) ([int]$lvl.level) ([int]$lp.words)
            try { $stage = Invoke-LapsStep @{ op = 'stage'; account = $out.account; sid = [string]$out.sid; reason = $reason; password = $pw } }
            catch { $stage = $null; $out.message = ('The server could not keep the new password ({0}); the password was not changed.' -f (Get-ErrorText $_).message) }
        }
        if (-not $stage -or -not $stage.ok) {
            $pw = $null
            if (-not $out.message) { $out.message = 'The server did not take the new password; the password was not changed.' }
            $out.status = 'failed'
            Write-Log ('LAPS: {0}' -f $out.message) 'WARN'
            return $out
        }
        $st['pending_id'] = [int]$stage.id; $st['pending_set'] = $false; $st['pending_at'] = (Get-Date).ToString('s'); $st.Remove('recover')
        Save-LapsState $st
        $set = Set-LapsPassword $lp $acct $pw
        $pw = $null
        if ($set.ok) {
            $acct = $set.acct
            $st['pending_set'] = $true; $st['pending_sid'] = [string]$set.sid
            if ($static) { $st['static_rev'] = [string]$stage.rev } else { $st.Remove('static_rev') }
            Save-LapsState $st
            $out.account = $acct.name; $out.sid = $acct.sid; $out.enabled = $acct.enabled
            $msg = @($set.note, $lvl.note) | Where-Object { $_ }
            $out.status = 'ok'; $out.message = $(if ($msg) { (@($msg) -join '; ') } else { $null }); $out.last_used = $null
            try {
                $r = Invoke-LapsStep @{ op = 'confirm'; id = [int]$stage.id; result = 'set'; sid = [string]$set.sid; laps = $out }
                if ($r.ok) {
                    $st['set_local'] = $st['pending_at']
                    $st.Remove('pending_id'); $st.Remove('pending_set'); $st.Remove('pending_sid'); $st.Remove('pending_at')
                    Save-LapsState $st
                }
            } catch { Write-Log ('LAPS: the password is changed, but the server could not be told yet ({0}); it is told at the next check-in.' -f (Get-ErrorText $_).message) 'WARN' }
            Write-Log ('LAPS: password of {0} changed ({1}).' -f $acct.name, $reason) 'OK'
        } else {
            $out.status = 'failed'; $out.message = [string]$set.error
            try {
                $r = Invoke-LapsStep @{ op = 'confirm'; id = [int]$stage.id; result = 'failed'; error = [string]$set.error; laps = $out }
                if ($r.ok) { $st.Remove('pending_id'); $st.Remove('pending_set'); $st.Remove('pending_at'); Save-LapsState $st }
            } catch { }
            Write-Log ('LAPS: the password of {0} could not be changed: {1}' -f $out.account, $set.error) 'WARN'
            return $out
        }
    } elseif ($acct) {
        $out.status = 'ok'
    }

    # A named account stays an enabled administrator; the built-in one goes off when asked
    if ($named -and $acct) {
        try {
            if (-not $acct.enabled) { Set-LapsEnabled $acct $true; $acct.enabled = $true; $out.enabled = $true; Write-Log ('LAPS: {0} switched on again.' -f $acct.name) 'OK' }
            if ($acct.sid -and -not (Get-LapsAdminSids)[$acct.sid]) {
                [void](Get-LapsAdminsGroup).Add(('WinNT://{0}/{1},user' -f $env:COMPUTERNAME, $acct.name))
                Write-Log ('LAPS: {0} added to Administrators.' -f $acct.name) 'OK'
            }
        } catch { $out.message = ('Could not keep {0} an enabled administrator: {1}' -f $acct.name, (Get-InnerMessage $_)) }
        $b = Get-LapsBuiltinAdmin
        if ($b) {
            if ($lp.disable_builtin -and $b.enabled -and $out.status -eq 'ok' -and $acct.enabled -and (Get-LapsAdminSids)[$acct.sid]) {
                try { Set-LapsEnabled $b $false; $st['builtin_off_by_us'] = $true; Save-LapsState $st; Write-Log 'LAPS: the built-in Administrator is switched off (policy).' 'OK' }
                catch { $out.message = ('Could not switch the built-in Administrator off: {0}' -f (Get-InnerMessage $_)) }
            } elseif (-not $lp.disable_builtin -and $st['builtin_off_by_us']) {
                try { Set-LapsEnabled $b $true; $st.Remove('builtin_off_by_us'); Save-LapsState $st; Write-Log 'LAPS: the built-in Administrator is switched on again (policy changed).' 'OK' } catch { }
            }
        }
    }
    # Who else is in Administrators (audit / enforce / grants)
    if ($L.admins) {
        try {
            if ($acct -and $acct.adsi) { $acct.enabled = -not ([int]$acct.adsi.Get('UserFlags') -band 0x2) }
            $adm = Invoke-AdminControl $L.admins $acct ($out.status -eq 'ok') $st
            if ($adm) { $out.admins = $adm }
        } catch { Write-Log ('Admins: {0}' -f (Get-InnerMessage $_)) 'WARN' }
    }
    return $out
}

# Run LAPS and tell the server when something changed (or every 6 hours)
function Invoke-LapsCycle {
    $res = $null
    try { $res = Invoke-Laps } catch { Write-Log ('LAPS: {0}' -f (Get-InnerMessage $_)) 'WARN'; return $null }
    # a stray value written by a COM call would turn the result into an array: keep the status itself
    if ($res -is [array]) { $res = @($res | Where-Object { $_ -is [Collections.IDictionary] })[-1] }
    if ($null -eq $res) { return $null }
    $Script:LapsStatus = $res
    $st  = Read-LapsState
    $sig = Get-Sha256Hex (($res | ConvertTo-Json -Compress))
    $due = -not $st['status_at'] -or ((Get-Date) - [datetime]$st['status_at']).TotalHours -ge 6
    if ($sig -ne [string]$st['status_sig'] -or $due) {
        if ($res.status -eq 'unmanaged' -and -not $st['status_sig']) { return $res }     # never managed: nothing to say
        try {
            $r = Invoke-LapsStep @{ op = 'status'; laps = $res }
            if ($r.ok) {
                $st = Read-LapsState; $st['status_sig'] = $sig; $st['status_at'] = (Get-Date).ToString('s')
                # Administrators changes the server now has: no need to send them again
                if ($res.admins -and $res.admins.events -and $st['admin_events']) {
                    $sent = @{}; foreach ($e in @($res.admins.events)) { $sent[[string]$e.key] = $true }
                    $st['admin_events'] = @($st['admin_events'] | Where-Object { -not $sent[[string]$_.key] })
                }
                Save-LapsState $st
            }
        } catch { }
    }
    return $res
}

# ---------------------------------------------------- application control ---
#
# Endpoint Manager -> Application control (agent 1.31.0). The server sends one signed
# block (appctl_json): AppLocker rule collections and/or the revisions of the App Control
# for Business policies, with the "Block everywhere" rules compiled in. AppLocker goes
# through Windows' MDM bridge (WMI root\cimv2\mdm\dmmap) as SYSTEM - the one way that
# works on Home too, and invisible to Get-AppLockerPolicy, so the agent keeps its own
# record. App Control policies are compiled by the server (Home cannot compile them) and
# applied with CiTool. A block with neither takes away whatever this agent applied.
# The agent then reads the AppLocker / CodeIntegrity logs from where it stopped, hashes
# new files itself (AppLocker logs no hash) and sends what ran to api/agent/appctl.php.
#
# Safety: in this version the agent refuses any AppLocker collection that does not let
# everything run (an allow-everyone "*" rule) or that denies anything but exact file
# hashes, and any App Control policy that is not an audit policy or an allow-all policy
# with hash denies only - so a bad or forged policy can never lock users or Windows out.

$AcStateFile = Join-Path $Cfg.Dir 'appctl-state.json'
$AcMdmNs     = 'root\cimv2\mdm\dmmap'
$AcMdmClass  = @{ Exe = 'MDM_AppLocker_ApplicationLaunchRestrictions01_EXE03'; Script = 'MDM_AppLocker_Script03'; Msi = 'MDM_AppLocker_MSI03'; Dll = 'MDM_AppLocker_DLL03'; Appx = 'MDM_AppLocker_ApplicationLaunchRestrictions01_StoreApps03' }
$AcMdmInst   = @{ Exe = 'EXE'; Script = 'Script'; Msi = 'MSI'; Dll = 'DLL'; Appx = 'StoreApps' }
$AcLogExe    = 'Microsoft-Windows-AppLocker/EXE and DLL'
$AcLogScr    = 'Microsoft-Windows-AppLocker/MSI and Script'
$AcLogCi     = 'Microsoft-Windows-CodeIntegrity/Operational'
$DcLogPnp    = 'Microsoft-Windows-Kernel-PnP/Configuration'
$AcCiTool    = Join-Path $env:WINDIR 'System32\CiTool.exe'

function ConvertTo-AcHash($O) {
    $h = @{}
    if ($O -is [hashtable]) { return $O }
    if ($O) { foreach ($p in $O.PSObject.Properties) { $h[$p.Name] = $p.Value } }
    return $h
}
function Read-AcState {
    $h = ConvertTo-AcHash (Try-Get { Get-Content -LiteralPath $AcStateFile -Raw -ErrorAction Stop | ConvertFrom-Json })
    foreach ($k in @('cursor', 'files', 'wdac')) { $h[$k] = ConvertTo-AcHash $h[$k] }
    return $h
}
function Save-AcState([hashtable]$H) {
    # the file cache stays small: the 3000 newest entries
    if ($H['files'].Count -gt 3000) {
        $keep = @{}
        foreach ($k in @($H['files'].Keys | Sort-Object { [string](ConvertTo-AcHash $H['files'][$_])['at'] } -Descending | Select-Object -First 2500)) { $keep[$k] = $H['files'][$k] }
        $H['files'] = $keep
    }
    try { Set-Content -LiteralPath $AcStateFile -Value ($H | ConvertTo-Json -Depth 6 -Compress) -Encoding UTF8 } catch { Write-Log ('App control: could not save its state: {0}' -f $_) 'WARN' }
}

# ---- AppLocker through the MDM bridge

function Get-AcMdmParent([string]$Group) { return ('./Vendor/MSFT/AppLocker/ApplicationLaunchRestrictions/' + $Group) }
function Get-AcMdmTypes([string]$Group) {
    $parent = Get-AcMdmParent $Group
    $out = @()
    foreach ($t in @($AcMdmClass.Keys)) {
        if (@(Get-CimInstance -Namespace $AcMdmNs -ClassName $AcMdmClass[$t] -ErrorAction SilentlyContinue | Where-Object { $_.ParentID -eq $parent }).Count) { $out += $t }
    }
    return $out
}
function Remove-AcMdm([string]$Group, [string[]]$Types = @()) {
    $parent = Get-AcMdmParent $Group
    $n = 0
    foreach ($t in @($AcMdmClass.Keys)) {
        if ($Types.Count -and $Types -notcontains $t) { continue }
        foreach ($i in @(Get-WmiObject -Namespace $AcMdmNs -Class $AcMdmClass[$t] -ErrorAction SilentlyContinue | Where-Object { $_.ParentID -eq $parent })) { [void]$i.Delete(); $n++ }
    }
    return $n
}
function Set-AcMdmCollection([string]$Group, [string]$Type, [string]$Xml) {
    $cls = $AcMdmClass[$Type]
    if (-not $cls) { throw ('unknown rule collection ' + $Type) }
    [void](Remove-AcMdm $Group @($Type))
    $enc = $Xml.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace("'", '&apos;').Replace('"', '&quot;')
    $c = [wmiclass]('\\.\' + $AcMdmNs + ':' + $cls)
    $i = $c.CreateInstance()
    $i.ParentID = (Get-AcMdmParent $Group); $i.InstanceID = $AcMdmInst[$Type]; $i.Policy = $enc
    [void]$i.Put()
}
# Never blockable, whatever a policy says (agent 1.34.0): the programs the agent and Windows'
# own management need, and the agent's own scripts. Checked by hash on THIS PC (a copy of a
# Windows program has the same hash, so blocking "a copy" would block the real one too).
function Get-AcProtectedHashes {
    if ($Script:AcProtected) { return $Script:AcProtected }
    $h = @{}
    $files = @('System32\WindowsPowerShell\v1.0\powershell.exe', 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe', 'System32\conhost.exe',
               'System32\cmd.exe', 'System32\CiTool.exe', 'System32\taskhostw.exe', 'System32\schtasks.exe', 'System32\svchost.exe',
               'System32\wbem\WmiPrvSE.exe', 'System32\auditpol.exe', 'System32\net.exe', 'System32\net1.exe', 'System32\icacls.exe',
               'System32\sc.exe', 'System32\takeown.exe', 'System32\msiexec.exe', 'explorer.exe', 'System32\winlogon.exe', 'System32\userinit.exe') |
             ForEach-Object { Join-Path $env:WINDIR $_ }
    $files += @(Get-ChildItem -Path (Join-Path $env:ProgramFiles 'PowerShell\*\pwsh.exe') -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    foreach ($f in $files) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        $p = Try-Get { Get-AcPeHashes $f }
        if ($p) { $h[$p.sha256] = $f; $h[$p.sha1] = $f }
    }
    foreach ($f in @(Get-ChildItem -LiteralPath $Cfg.Dir -Include '*.ps1', '*.psm1', '*.cmd', '*.bat' -Recurse -File -ErrorAction SilentlyContinue)) {
        $x = Try-Get { (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpper() }
        if ($x) { $h[$x] = $f.FullName }
    }
    # the web filter (agent 1.48.0): blocking it would leave the PC with no DNS until the guard fails open
    foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $Cfg.Dir 'webctl') -Filter '*.exe' -File -ErrorAction SilentlyContinue)) {
        $p = Try-Get { Get-AcPeHashes $f.FullName }
        if ($p) { $h[$p.sha256] = $f.FullName; $h[$p.sha1] = $f.FullName }
    }
    $Script:AcProtected = $h
    return $h
}

# This PC's exemption group SIDs in an Allowlist (the server writes ITINV:exempt / ITINV:learning).
# A group this PC does not have (yet) loses its rule - never a rule for an unknown account.
function Set-AcGroupSids([string]$Xml, [hashtable]$St) {
    if ($Xml -notmatch 'ITINV:') { return $Xml }
    $gs = ConvertTo-AcHash $St['group_sids']
    try { $d = [xml]$Xml } catch { return $Xml }
    foreach ($r in @($d.DocumentElement.ChildNodes)) {
        if ($r.NodeType -ne 'Element') { continue }
        $u = [string]$r.UserOrGroupSid
        if ($u -notmatch '^ITINV:(exempt|learning)$') { continue }
        $sid = [string]$gs[$Matches[1]]
        if ($sid -match '^S-1-5-21-[0-9-]+$') { $r.SetAttribute('UserOrGroupSid', $sid) } else { [void]$d.DocumentElement.RemoveChild($r) }
    }
    return $d.DocumentElement.OuterXml
}

# Learning / block-list collections must keep everything allowed for everyone (a "*" allow rule for
# Everyone). An Allowlist (agent 1.38.0) must keep Windows and the agent's own folder allowed for
# everyone (installers: Windows' installer cache). Only exact file hashes may ever be denied.
function Test-AcCollection([string]$Type, [string]$Xml, [string]$Mode = '') {
    try { $d = [xml]$Xml } catch { return 'it is not valid XML' }
    $rc = $d.DocumentElement
    if (-not $rc -or $rc.LocalName -ne 'RuleCollection' -or [string]$rc.Type -ne $Type) { return 'it is not a ' + $Type + ' rule collection' }
    if ([string]$rc.EnforcementMode -ne 'Enabled') { return 'its enforcement mode is not Enabled' }
    $all = $false; $win = $false; $agentDir = $false; $inst = $false
    $prot = Get-AcProtectedHashes
    foreach ($r in @($rc.ChildNodes)) {
        if ($r.NodeType -ne 'Element') { continue }
        if ([string]$r.UserOrGroupSid -notmatch '^S-1-[0-9-]+$') { return 'a rule names an account that is not a SID' }
        if ($r.LocalName -eq 'FilePathRule' -and [string]$r.Action -eq 'Allow' -and [string]$r.UserOrGroupSid -eq 'S-1-1-0') {
            $pth = [string]$r.Conditions.FilePathCondition.Path
            if ($pth -eq '%WINDIR%\*') { $win = $true }
            if ($pth -eq '%WINDIR%\Installer\*') { $inst = $true }
            if ($pth -like '*\it-inventory-agent\*' -and -not $r.Exceptions) { $agentDir = $true }
        }
        # the one path that may be denied: USB drives (%HOT%, device control - agent 1.41.0)
        # ... and (agent 1.44.0) CDs / DVDs (%REMOVABLE%)
        $pathDeny = $r.LocalName -eq 'FilePathRule' -and [string]$r.Action -eq 'Deny' -and [string]$r.UserOrGroupSid -eq 'S-1-1-0' -and -not $r.Exceptions
        $usbDeny = $pathDeny -and [string]$r.Conditions.FilePathCondition.Path -eq '%HOT%\*'
        $discDeny = $pathDeny -and [string]$r.Conditions.FilePathCondition.Path -eq '%REMOVABLE%\*'
        if ($usbDeny -and (Test-DcSystemOnUsb)) { return 'it blocks programs on USB drives, and Windows runs from a USB drive here' }
        if ([string]$r.Action -eq 'Deny' -and $r.LocalName -ne 'FileHashRule' -and -not $usbDeny -and -not $discDeny) { return 'it denies something other than a file hash' }
        if ([string]$r.Action -eq 'Deny') {
            foreach ($fh in @($r.Conditions.FileHashCondition.FileHash)) {
                $hx = ([string]$fh.Data -replace '^0x', '').ToUpper()
                if ($prot[$hx]) { return ('it would block {0}, which the agent and Windows need' -f $prot[$hx]) }
            }
        }
        if ($r.LocalName -eq 'FilePathRule' -and [string]$r.Action -eq 'Allow' -and [string]$r.UserOrGroupSid -eq 'S-1-1-0' -and
            [string]$r.Conditions.FilePathCondition.Path -eq '*' -and -not $r.Exceptions) { $all = $true }
    }
    if ($Mode -eq 'allowlist') {
        if ($all) { return $null }      # a collection the policy does not check (here only for USB drives): everything else runs
        if ($Type -eq 'Msi') { if (-not $inst) { return 'the allowlist does not allow Windows'' installer cache' } }
        elseif (-not $win -or -not $agentDir) { return 'the allowlist does not allow Windows and the agent''s own folder for everyone' }
        return $null
    }
    if (-not $all) { return 'it would not let everything else run' }
    return $null
}
function Set-AcAppIdSvc {
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Services\AppIDSvc'
    try {
        if ([int](Get-ItemProperty -Path $k -Name Start -ErrorAction Stop).Start -ne 2) {
            & sc.exe config AppIDSvc start= auto 2>&1 | Out-Null
            if ([int](Get-ItemProperty -Path $k -Name Start).Start -ne 2) { Set-ItemProperty -Path $k -Name Start -Value 2 -Type DWord }
        }
    } catch { }
    try { $s = Get-Service -Name AppIDSvc -ErrorAction Stop; if ($s.Status -ne 'Running') { Start-Service -Name AppIDSvc -ErrorAction Stop } } catch { }
    try {
        $s = Get-Service -Name AppIDSvc -ErrorAction Stop
        $st = [int](Get-ItemProperty -Path $k -Name Start).Start
        return ('{0}, {1}' -f $s.Status, $(if ($st -eq 2) { 'automatic' } elseif ($st -eq 3) { 'manual' } else { 'start ' + $st }))
    } catch { return 'not found' }
}
# The AppLocker logs are 1 MB by default: a few minutes of program starts on a busy PC, so events
# could roll over between two looks (agent 1.40.0). While AppLocker rules are in place they are made
# bigger; the sizes they had are put back when the rules go.
$AcLogSizes = @{ 'Microsoft-Windows-AppLocker/EXE and DLL' = 16MB; 'Microsoft-Windows-AppLocker/MSI and Script' = 8MB }
function Set-AcLogSizes([hashtable]$St) {
    $orig = ConvertTo-AcHash $St['log_orig']
    foreach ($lg in @($AcLogSizes.Keys)) {
        try {
            $c = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration $lg
            if ([long]$c.MaximumSizeInBytes -lt [long]$AcLogSizes[$lg]) {
                if (-not $orig.ContainsKey($lg)) { $orig[$lg] = [long]$c.MaximumSizeInBytes }
                $c.MaximumSizeInBytes = [long]$AcLogSizes[$lg]; $c.SaveChanges()
                Write-Log ('App control: the log "{0}" can now hold {1} MB.' -f $lg, ([long]$AcLogSizes[$lg] / 1MB)) 'OK'
            }
        } catch { }
    }
    $St['log_orig'] = $orig
}
function Restore-AcLogSizes([hashtable]$St) {
    $orig = ConvertTo-AcHash $St['log_orig']
    foreach ($lg in @($orig.Keys)) {
        try { $c = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration $lg; $c.MaximumSizeInBytes = [long]$orig[$lg]; $c.SaveChanges() } catch { }
    }
    $St.Remove('log_orig')
}
function Test-AcGpoAppLocker {
    foreach ($t in 'Exe', 'Script', 'Msi', 'Dll', 'Appx') {
        if (@(Get-ChildItem -Path ('HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2\' + $t) -ErrorAction SilentlyContinue).Count) { return $true }
    }
    return $false
}

# ---- App Control for Business (CiTool)

function Invoke-CiTool([string[]]$CiArgs) {
    $o = ('y' | & $AcCiTool @CiArgs 2>&1 | Out-String).Trim()
    return @{ code = $LASTEXITCODE; out = ($o -replace '\s+', ' ') }
}
function Test-CiListed([string]$Id) { return ((Invoke-CiTool @('--list-policies')).out -match [regex]::Escape($Id.Trim('{', '}'))) }

# A compiled policy is checked before it is applied: our ID, and either an audit policy
# (logs only) or an allow-all policy whose only other rules deny exact hashes.
function Test-AcCip([byte[]]$B, [string]$Role, [string]$Id) {
    try {
        $o = 0
        $u32 = { $v = [BitConverter]::ToUInt32($B, $script:acO); $script:acO += 4; return $v }
        $script:acO = 0
        $fmt = & $u32
        $g = New-Object byte[] 16; [Array]::Copy($B, 4, $g, 0, 16)
        if ((New-Object Guid (, $g)).ToString() -ne $Id.Trim('{', '}').ToLower()) { return 'it is not the expected policy' }
        $flags = [BitConverter]::ToUInt32($B, 36)
        $nEku = [BitConverter]::ToUInt32($B, 40); $nFile = [BitConverter]::ToUInt32($B, 44); $nSig = [BitConverter]::ToUInt32($B, 48); $nScen = [BitConverter]::ToUInt32($B, 52)
        if ($fmt -lt 7 -or ($flags -band 0x80000000) -eq 0) { return 'it is not a policy this agent knows' }
        if ($Role -eq 'audit') {
            if (($flags -band 0x10000) -eq 0) { return 'the learning policy is not in audit mode' }
            return $null
        }
        # deny role: no signers, allow-all rules referenced in every scenario, everything else a hash deny
        if ($nSig -ne 0 -or $nEku -ne 0 -or ($flags -band 0x10000)) { return 'the blocked-programs policy is not an allow-all policy' }
        $script:acO = 68
        $pad = { param($n) $script:acO += (4 - $n % 4) -band 3 }
        $allowAll = @{}
        for ($i = 0; $i -lt $nFile; $i++) {
            $type = & $u32
            $sl = & $u32; $name = [Text.Encoding]::Unicode.GetString($B, $script:acO, $sl); $script:acO += $sl; & $pad $sl; [void](& $u32)
            $script:acO += 8
            $hl = & $u32
            if ($hl -gt 0) {
                $hx = (($B[$script:acO..($script:acO + $hl - 1)] | ForEach-Object { $_.ToString('X2') }) -join '')
                $pf = (Get-AcProtectedHashes)[$hx]
                if ($pf) { return ('the blocked-programs policy would block {0}, which the agent and Windows need' -f $pf) }
            }
            $script:acO += $hl; & $pad $hl
            if ($type -eq 1 -and $name -eq '*' -and $hl -eq 0) { $allowAll[$i] = $true }
            elseif (-not ($type -eq 0 -and $hl -gt 0 -and $name -eq '')) { return 'the blocked-programs policy has rules other than hash denies' }
        }
        [void](& $u32); [void](& $u32)                 # update policy signers, CI signers (0: no signers)
        for ($s = 0; $s -lt $nScen; $s++) {
            [void](& $u32); $ni = & $u32; $script:acO += 4 * $ni; [void](& $u32)
            $ok = $false
            for ($grp = 0; $grp -lt 3; $grp++) {
                if ((& $u32) -ne 0 -or (& $u32) -ne 0) { return 'the blocked-programs policy names signers' }
                $nr = & $u32
                for ($j = 0; $j -lt $nr; $j++) { if ($allowAll[[int](& $u32)] -and $grp -eq 0) { $ok = $true } }
            }
            if (-not $ok) { return 'the blocked-programs policy does not allow everything else' }
        }
        return $null
    } catch { return 'it could not be read (' + $_.Exception.Message + ')' }
}

# ---- what ran: the logs since the last look

function Get-AcEventData($E) {
    $h = @{}
    try {
        $x = [xml]$E.ToXml()
        if ($x.Event.UserData -and $x.Event.UserData.FirstChild) { foreach ($n in $x.Event.UserData.FirstChild.ChildNodes) { $h[$n.LocalName] = $n.InnerText } }
        elseif ($x.Event.EventData) { foreach ($d in @($x.Event.EventData.Data)) { if ($d.Name) { $h[[string]$d.Name] = [string]$d.InnerText } } }
    } catch { }
    return $h
}
# Events after record $After (none yet: the last 24 hours); $Skip = rule ids not worth reading.
# Returns @{ events; last } - last = where to start next time.
function Get-AcNewEvents([string]$Log, [int[]]$Ids, [long]$After, [int]$Max, [string[]]$Skip = @()) {
    $newest = 0
    try { $n = @(Get-WinEvent -LogName $Log -MaxEvents 1 -ErrorAction Stop); if ($n.Count) { $newest = [long]$n[0].RecordId } } catch { }
    if ($After -gt $newest) { $After = 0 }                                    # the log was cleared
    $base = '(' + (($Ids | ForEach-Object { 'EventID=' + $_ }) -join ' or ') + ')' +
            $(if ($After -gt 0) { ' and EventRecordID > ' + $After } else { ' and TimeCreated[timediff(@SystemTime) <= 86400000]' })
    $q = '*[System[' + $base + ']]'
    $qs = $q
    if ($Skip.Count) {
        $not = @(foreach ($r in $Skip) { "RuleId!='{" + $r.ToLower() + "}' and RuleId!='{" + $r.ToUpper() + "}'" }) -join ' and '
        $qs = $q + ' and *[UserData[RuleAndFileData[' + $not + ']]]'
    }
    $ev = @()
    $done = $false
    foreach ($try in @($qs, $q) | Select-Object -Unique) {
        try { $ev = @(Get-WinEvent -LogName $Log -FilterXPath $try -Oldest -MaxEvents $Max -ErrorAction Stop); $done = $true; break }
        catch { if ([string]$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $ev = @(); $done = $true; break } }
    }
    if (-not $done) { return @{ events = @(); last = $After } }
    $last = $After
    foreach ($e in $ev) { if ([long]$e.RecordId -gt $last) { $last = [long]$e.RecordId } }
    if ($ev.Count -lt $Max -and $newest -gt $last) { $last = $newest }      # read everything that matched
    return @{ events = $ev; last = $last }
}

# \Device\HarddiskVolume3\... (CodeIntegrity) -> C:\...
function Get-AcDosMap {
    if ($Script:AcDosMap) { return $Script:AcDosMap }
    $map = @{}
    try {
        $ab = [AppDomain]::CurrentDomain.DefineDynamicAssembly((New-Object Reflection.AssemblyName('ItInvDos')), [Reflection.Emit.AssemblyBuilderAccess]::Run)
        $tb = $ab.DefineDynamicModule('ItInvDos').DefineType('ItInvDos.Native', 'Public, Class')
        $mb = $tb.DefinePInvokeMethod('QueryDosDeviceW', 'kernel32.dll', 'Public, Static, PinvokeImpl', [Reflection.CallingConventions]::Standard,
                [uint32], [Type[]]@([string], [Text.StringBuilder], [uint32]), [Runtime.InteropServices.CallingConvention]::Winapi, [Runtime.InteropServices.CharSet]::Unicode)
        $mb.SetImplementationFlags([Reflection.MethodImplAttributes]::PreserveSig)
        $t = $tb.CreateType()
        foreach ($d in [IO.DriveInfo]::GetDrives()) {
            $l = $d.Name.Substring(0, 2)
            $sb = New-Object Text.StringBuilder 1024
            if ($t::QueryDosDeviceW($l, $sb, 1024) -gt 0) { $map[$sb.ToString()] = $l }
        }
    } catch { }
    $Script:AcDosMap = $map
    return $map
}
function ConvertFrom-AcNtPath([string]$P) {
    if ($P.StartsWith('\SystemRoot\', [StringComparison]::OrdinalIgnoreCase)) { return $env:SystemRoot + $P.Substring(11) }
    if ($P -match '^\\\?\?\\[A-Za-z]:\\') { return $P.Substring(4) }
    foreach ($k in (Get-AcDosMap).Keys) { if ($P.StartsWith($k + '\', [StringComparison]::OrdinalIgnoreCase)) { return (Get-AcDosMap)[$k] + $P.Substring($k.Length) } }
    return $P
}
function Get-AcUserName([string]$Sid) {
    if (-not $Sid) { return $null }
    if (-not $Script:AcNames) { $Script:AcNames = @{} }
    if (-not $Script:AcNames.ContainsKey($Sid)) {
        $Script:AcNames[$Sid] = Try-Get { (New-Object Security.Principal.SecurityIdentifier($Sid)).Translate([Security.Principal.NTAccount]).Value }
    }
    return $Script:AcNames[$Sid]
}

# ---- the files themselves

# Authenticode SHA-256 and SHA-1 of a PE file (what AppLocker and App Control match), read
# as a stream; $null for files that are not programs. Windows pads what it hashes with zeros to
# a multiple of 8 bytes (agent 1.44.1): before that, programs whose size is not a multiple of 8
# (e.g. GNU-built ones with a symbol table at the end) got another hash than AppLocker's.
function Get-AcPeHashes([string]$Path) {
    $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        $len = $fs.Length
        $hd = New-Object byte[] ([Math]::Min(4096, $len))
        [void]$fs.Read($hd, 0, $hd.Length)
        if ($hd.Length -lt 0x40 -or $hd[0] -ne 0x4D -or $hd[1] -ne 0x5A) { return $null }
        $pe = [BitConverter]::ToInt32($hd, 0x3C)
        if ($pe -le 0 -or $pe + 160 -gt $hd.Length -or [BitConverter]::ToUInt32($hd, $pe) -ne 0x00004550) { return $null }
        $opt = $pe + 24; $magic = [BitConverter]::ToUInt16($hd, $opt); $ck = $opt + 64
        $dd = $(if ($magic -eq 0x20b) { $opt + 112 } else { $opt + 96 }); $sec = $dd + 32
        if ($sec + 8 -gt $hd.Length) { return $null }
        $cOff = [BitConverter]::ToUInt32($hd, $sec); $cLen = [BitConverter]::ToUInt32($hd, $sec + 4)
        $end = $(if ($cOff -gt 0 -and $cLen -gt 0 -and $cOff -le $len) { [long]$cOff } else { $len })
        $h2 = [Security.Cryptography.SHA256]::Create(); $h1 = [Security.Cryptography.SHA1]::Create()
        $buf = New-Object byte[] 1048576
        foreach ($r in @(@(0, $ck), @(($ck + 4), $sec), @(($sec + 8), $end))) {
            [void]$fs.Seek([long]$r[0], 'Begin')
            $left = [long]$r[1] - [long]$r[0]
            while ($left -gt 0) {
                $n = $fs.Read($buf, 0, [int][Math]::Min($buf.Length, $left))
                if ($n -le 0) { break }
                [void]$h2.TransformBlock($buf, 0, $n, $null, 0); [void]$h1.TransformBlock($buf, 0, $n, $null, 0)
                $left -= $n
            }
        }
        $pad = [int]((8 - ($end % 8)) % 8)
        if ($pad) { $z = New-Object byte[] $pad; [void]$h2.TransformBlock($z, 0, $pad, $null, 0); [void]$h1.TransformBlock($z, 0, $pad, $null, 0) }
        [void]$h2.TransformFinalBlock($buf, 0, 0); [void]$h1.TransformFinalBlock($buf, 0, 0)
        return @{ sha256 = (($h2.Hash | ForEach-Object { $_.ToString('X2') }) -join ''); sha1 = (($h1.Hash | ForEach-Object { $_.ToString('X2') }) -join '') }
    } finally { $fs.Dispose() }
}
# What the console needs to know about a file: hashes, signature, product - once per
# path + size + time (the cache is in the state file)
# The signer as AppLocker writes a publisher: O=, L=, S=, C= of the certificate subject, in
# that order, in capitals, quotes removed (agent 1.37.0; approved apps get publisher rules)
function Get-AcPublisherName($Cert) {
    if (-not $Cert) { return $null }
    $f = @{}
    foreach ($m in [regex]::Matches([string]$Cert.Subject, '(?:^|,\s*)([A-Za-z0-9.]+)=("(?:[^"]|"")*"|[^,]*)')) {
        $k = $m.Groups[1].Value.ToUpperInvariant()
        $v = $m.Groups[2].Value
        if ($v.StartsWith('"') -and $v.EndsWith('"') -and $v.Length -ge 2) { $v = $v.Substring(1, $v.Length - 2).Replace('""', '"') }
        if (-not $f.ContainsKey($k)) { $f[$k] = $v.Trim() }
    }
    if (-not $f['O']) { return $null }
    $p = @()
    foreach ($k in 'O', 'L', 'S', 'C') { if ($f[$k]) { $p += ($k + '=' + $f[$k].ToUpperInvariant()) } }
    return ($p -join ', ')
}

function Get-AcFileInfo([string]$Path, [hashtable]$St) {
    try { $fi = Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { return $null }
    if ($fi.PSIsContainer) { return $null }
    $key = ('{0}|{1}|{2}' -f $Path.ToLower(), $fi.Length, $fi.LastWriteTimeUtc.Ticks)
    $c = $St['files'][$key]
    if ($c) { $c = ConvertTo-AcHash $c }
    if ($c -and $c.ContainsKey('pubx') -and $c.ContainsKey('h8')) { $c['at'] = (Get-Date).ToString('s'); $St['files'][$key] = $c; $x = $c.Clone(); $x.Remove('at'); $x.Remove('h8'); return $x }
    $o = [ordered]@{ name = $fi.Name; size = $fi.Length; hash = $null; flat = $null; sha1 = $null; signed = $null; publisher = $null; pubx = $null; product = $null; desc = $null; version = $null; original = $null }
    if ($fi.Length -le 512MB) {
        try {
            $pe = Get-AcPeHashes $Path
            if ($pe) { $o.hash = $pe.sha256; $o.sha1 = $pe.sha1 }
            $o.flat = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpper()
            if (-not $o.hash) { $o.hash = $o.flat }        # scripts and installers: AppLocker uses the flat hash
        } catch { }
    }
    try {
        $sg = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $o.signed = [bool]($sg.Status -eq 'Valid')
        if ($sg.SignerCertificate) {
            $sub = [string]$sg.SignerCertificate.Subject
            if ($sub -match '(^|,\s*)O="?([^",]+)') { $o.publisher = $Matches[2] } elseif ($sub -match 'CN="?([^",]+)') { $o.publisher = $Matches[1] }
            if ($o.signed) { $o.pubx = Get-AcPublisherName $sg.SignerCertificate }
        }
    } catch { }
    try {
        $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
        $o.product = Str $v.ProductName; $o.desc = Str $v.FileDescription; $o.version = Str $v.FileVersion; $o.original = Str $v.OriginalFilename
    } catch { }
    $c = @{ at = (Get-Date).ToString('s'); h8 = 1 }      # h8: hashed with the padding (1.44.1)
    foreach ($k in @($o.Keys)) { $c[$k] = $o[$k] }
    $St['files'][$key] = $c
    return $o
}

# ---- the whole cycle

function Invoke-AppControl {
    $h = $Script:Hello
    if (-not $h -or $h.auth -ne 'device' -or -not $h.appctl_json) { return $null }
    if ([string]$h.appctl_sig -ne (Get-HmacHex (Get-SignKey) ([string]$h.appctl_json))) {
        Write-Log 'App control: the settings were ignored - the signature does not match.' 'WARN'
        return $null
    }
    if (-not (Test-Admin)) { return $null }
    $A  = ConvertFrom-Json ([string]$h.appctl_json)
    Add-StepTime 'app control: start'
    $St = Read-AcState
    Add-StepTime 'app control: reading its state'
    $state = [ordered]@{ applocker = [ordered]@{ status = 'none'; hash = $null; message = $null }; wdac = [ordered]@{ status = 'none'; rev = $null; message = $null }
                         appidsvc = $null; gpo_applocker = (Test-AcGpoAppLocker); windows = $null }
    try {
        $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        $state.windows = ('{0} {1}.{2}' -f $cv.EditionID, $cv.CurrentBuild, $cv.UBR)
    } catch { }

    # anti-replay: never a block older than the last one applied (agent 1.32.0)
    if ([long]$A.issued -gt 0 -and [long]$A.issued -lt [long]$St['issued']) {
        Write-Log 'App control: an older settings block was refused.' 'WARN'
        return $null
    }
    if ([long]$A.issued -gt 0) { $St['issued'] = [long]$A.issued }
    # emergency: the recovery keys a notice must be signed with, where to look for one, the longest pause
    if ($A.emergency) {
        $St['rkeys'] = @($A.emergency.keys | Where-Object { $_ }); $St['urls'] = @($A.emergency.urls | Where-Object { $_ }); $St['max_pause'] = [int]$A.emergency.max_pause
        $ms = Read-State
        $first = @($A.emergency.keys | Where-Object { $_ })[0]
        if (-not $ms['console_pin'] -and $first) {
            $der = Try-Get { [Convert]::FromBase64String([string]$first) }
            if ($der) { Save-State @{ console_pin = (Get-Sha256HexBytes $der); console_pin_der = [string]$first }; Write-Log ('Trusting the offline recovery key {0}.' -f (Get-Sha256HexBytes $der).Substring(0, 16)) 'OK' }
        }
    }
    # paused on this PC from the inventory (agent 1.51.0): program rules / device control, each until then
    $St['srv_app'] = [long]$A.pause.app
    $St['srv_dev'] = [long]$A.pause.dev
    $paused = Sync-AcPause $St
    $appOff = [bool]$St['lift_app']
    $devOff = [bool]$St['lift_dev']
    if ($paused) { $state.pause = [ordered]@{ until = [long]$St['pause_until']; how = [string]$St['pause_how']; by = [string]$St['pause_by'] } }

    # Exemption groups (agent 1.33.0): members from the inventory, local additions, who changed them
    try {
        if ($A.groups) { $state.groups = Sync-AcGroups $St $A.groups }
        elseif ($St['groups_cfg']) {
            # no application control policy here any more: take out the accounts the inventory added
            $g0 = ConvertTo-AcHash $St['groups_cfg']
            [void](Sync-AcGroups $St ([pscustomobject]@{ exempt = $g0['exempt']; learning = $g0['learning']; devexempt = $g0['devexempt']; max_local_hours = 0; members = @() }))
            $St.Remove('groups_cfg')
        }
        Read-AcGroupAudit $St
    } catch { Write-Log ('App control: exemption groups: {0}' -f (Get-InnerMessage $_)) 'WARN' }
    Add-StepTime 'app control: exemption groups'
    # (before the rules: an Allowlist names this PC's group SIDs - agent 1.38.0)
    $al = $A.applocker
    $wd = $A.wdac
    if ($appOff) {
        if ($al) { $state.applocker.status = 'paused' }
        if ($wd) { $state.wdac.status = 'paused' }
    } else {

    # AppLocker
    $al = $A.applocker
    $grp = $(if ($al -and $al.group) { [string]$al.group } elseif ($St['al_group']) { [string]$St['al_group'] } else { 'ITInventoryAppControl' })
    if ($al) {
        $state.appidsvc = Set-AcAppIdSvc
        Set-AcLogSizes $St
        $want = @(); foreach ($p in $al.collections.PSObject.Properties) { $want += $p.Name }
        $have = @(Get-AcMdmTypes $grp)
        $drift = (@($want | Where-Object { $have -notcontains $_ }).Count -gt 0) -or (@($have | Where-Object { $want -notcontains $_ }).Count -gt 0)
        $cols = @{}
        foreach ($t in $want) { $cols[$t] = Set-AcGroupSids ([string]$al.collections.$t) $St }
        $usbIds = @(); if ($al.rules) { foreach ($p in $al.rules.PSObject.Properties) { if ([string]$p.Value -eq 'usb') { $usbIds += $p.Name.ToLower() } } }
        if ($usbIds.Count -and (Test-DcSystemOnUsb)) {
            foreach ($t in $want) { $cols[$t] = Remove-AcRules $cols[$t] $usbIds }
            Write-Log 'Device control: Windows runs from a USB drive here - programs on USB drives are not blocked.' 'WARN'
        }
        $St['al_usb'] = $usbIds
        $discIds = @(); if ($al.rules) { foreach ($p in $al.rules.PSObject.Properties) { if ([string]$p.Value -eq 'disc') { $discIds += $p.Name.ToLower() } } }
        $St['al_disc'] = $discIds
        $gs = ConvertTo-AcHash $St['group_sids']
        $sidKey = ('{0}|{1}' -f [string]$gs['exempt'], [string]$gs['learning'])
        if ([string]$al.hash -ne [string]$St['al_hash'] -or $drift -or ([string]$al.mode -eq 'allowlist' -and $sidKey -ne [string]$St['al_sids'])) {
            $bad = $null
            foreach ($t in $want) { $why = Test-AcCollection $t $cols[$t] ([string]$al.mode); if ($why) { $bad = ('{0} rules refused: {1}.' -f $t, $why); break } }
            if ($bad) {
                $state.applocker.status = 'failed'; $state.applocker.message = $bad
                Write-Log ('App control: ' + $bad) 'WARN'
            } else {
                try {
                    foreach ($t in $want) { Set-AcMdmCollection $grp $t $cols[$t] }
                    $extra = @($have | Where-Object { $want -notcontains $_ })
                    if ($extra.Count) { [void](Remove-AcMdm $grp $extra) }
                    $St['al_hash'] = [string]$al.hash; $St['al_group'] = $grp; $St['al_at'] = (Get-Date).ToString('s'); $St['al_sids'] = $sidKey
                    if ([string]$al.mode -ne [string]$St['al_mode']) { $St['al_mode'] = [string]$al.mode; $St['al_mode_at'] = (Get-Date).ToString('s') }
                    $St['al_policy'] = $al.collections
                    Write-Log ('App control: AppLocker {0} rules applied ({1}){2}.' -f [string]$al.mode, ($want -join ', '), $(if ($drift -and $have.Count) { ' - they had been changed on the PC' } else { '' })) 'OK'
                } catch {
                    $state.applocker.status = 'failed'; $state.applocker.message = 'The MDM bridge refused the rules: ' + (Get-InnerMessage $_)
                    Write-Log ('App control: ' + $state.applocker.message) 'WARN'
                }
            }
        }
        # an agent updated while its rules were in place: the mode it had applied with them
        if (-not $St['al_mode'] -and $St['al_hash'] -and [string]$al.hash -eq [string]$St['al_hash']) { $St['al_mode'] = [string]$al.mode; $St['al_mode_at'] = [string]$St['al_at'] }
        if ($state.applocker.status -ne 'failed') { $state.applocker.status = 'applied'; $state.applocker.hash = [string]$St['al_hash']; $state.applocker.mode = [string]$St['al_mode']; $state.applocker.mode_at = [string]$St['al_mode_at'] }
    } else {
        # nothing to apply: take away what this agent applied (and, once a day, anything of
        # ours left behind - e.g. after its state file was deleted)
        $look = [bool]$St['al_hash']
        if (-not $look -and (-not $St['al_scan'] -or ((Get-Date) - [datetime]$St['al_scan']).TotalHours -ge 24)) {
            $St['al_scan'] = (Get-Date).ToString('s')
            $look = @(Get-AcMdmTypes $grp).Count -gt 0
        }
        if ($look) {
        try {
            $n = Remove-AcMdm $grp
            $St.Remove('al_hash'); $St.Remove('al_policy'); $St.Remove('al_mode'); $St.Remove('al_sids'); $St['al_at'] = (Get-Date).ToString('s')
            Restore-AcLogSizes $St
            $state.applocker.status = 'removed'
            Write-Log ('App control: AppLocker rules removed ({0}).' -f $n) 'OK'
        } catch { $state.applocker.status = 'failed'; $state.applocker.message = 'Could not remove the rules: ' + (Get-InnerMessage $_) }
        }
    }

    Add-StepTime 'app control: AppLocker'
    # App Control for Business
    $wd = $A.wdac
    $roles = @{}
    if ($wd) { foreach ($r in 'audit', 'deny') { if ($wd.$r) { $roles[$r] = $wd.$r } } }
    $had = $St['wdac']
    if ($roles.Count -or $had.Count) {
        if (-not (Test-Path $AcCiTool)) {
            $state.wdac.status = $(if ($roles.Count) { 'unsupported' } else { 'none' })
            if ($roles.Count) { $state.wdac.message = 'This Windows has no CiTool (App Control needs Windows 11 22H2 or later).' }
        } else {
            $due = -not $St['wd_check'] -or ((Get-Date) - [datetime]$St['wd_check']).TotalHours -ge 6
            $need = @($roles.Keys | Where-Object { [string]$roles[$_].rev -ne [string](ConvertTo-AcHash $had[$_])['rev'] })
            if ($due -and -not $need.Count) {
                foreach ($r in @($roles.Keys)) { if (-not (Test-CiListed ([string]$roles[$r].id))) { $need += $r } }
                $St['wd_check'] = (Get-Date).ToString('s')
            }
            $err = $null
            if ($need.Count) {
                try {
                    $resp = (Invoke-Server 'api/agent/appctl.php' 'POST' (@{ op = 'wdac' } | ConvertTo-Json -Compress) $Script:Base 90).Content | ConvertFrom-Json
                    if (-not $resp.ok -or [string]$resp.sig -ne (Get-HmacHex (Get-SignKey) ([string]$resp.json))) { throw 'the compiled policies were not signed by this server' }
                    $bin = ConvertFrom-Json ([string]$resp.json)
                    $dir = Join-Path $Cfg.Dir 'appcontrol'
                    New-Item -ItemType Directory -Force -Path $dir | Out-Null
                    foreach ($r in $need) {
                        $p = $bin.$r
                        if (-not $p -or [string]$p.id -ne [string]$roles[$r].id) { throw ('the server sent no ' + $r + ' policy') }
                        $bytes = [Convert]::FromBase64String([string]$p.cip)
                        $why = Test-AcCip $bytes $r ([string]$p.id)
                        if ($why) { throw ('the ' + $r + ' policy was refused: ' + $why) }
                        $f = Join-Path $dir ([string]$p.id + '.cip')
                        [IO.File]::WriteAllBytes($f, $bytes)
                        $ci = Invoke-CiTool @('--update-policy', $f)
                        if (-not (Test-CiListed ([string]$p.id))) { throw ('CiTool did not take the ' + $r + ' policy: ' + $ci.out) }
                        $had[$r] = @{ id = [string]$p.id; rev = [string]$p.rev; at = (Get-Date).ToString('s') }
                        Write-Log ('App control: App Control for Business {0} policy applied.' -f $(if ($r -eq 'audit') { 'learning' } else { 'blocked-programs' })) 'OK'
                    }
                } catch { $err = [string]$(if ($_.Exception) { $_.Exception.Message } else { $_ }) }
            }
            foreach ($r in @($had.Keys)) {
                if ($roles.ContainsKey($r)) { continue }
                $id = [string](ConvertTo-AcHash $had[$r])['id']
                [void](Invoke-CiTool @('--remove-policy', $id))
                if (Test-CiListed $id) { $err = 'CiTool did not remove the ' + $r + ' policy.' }
                else { $had.Remove($r); Write-Log ('App control: App Control for Business {0} policy removed.' -f $r) 'OK' }
            }
            $St['wdac'] = $had
            if ($err) { $state.wdac.status = 'failed'; $state.wdac.message = $err; Write-Log ('App control: ' + $err) 'WARN' }
            elseif ($roles.Count) { $state.wdac.status = 'applied' }
            elseif ($had.Count -eq 0) { $state.wdac.status = 'removed' }
            $state.wdac.rev = $(if ($had['audit']) { [string](ConvertTo-AcHash $had['audit'])['rev'] } else { $null })
        }
    }

    }   # program rules not paused

    Add-StepTime 'app control: App Control for Business'
    # Device control (agent 1.41.0): USB drives
    if ($devOff) {
        if ($A.devctl) { $state.devctl = [ordered]@{ status = 'paused'; mode = [string]$A.devctl.storage } }
    } else {
        try { $state.devctl = Invoke-DeviceControl $A.devctl $St $state.groups }
        catch { $state.devctl = [ordered]@{ status = 'failed'; message = (Get-InnerMessage $_) }; Write-Log ('Device control: {0}' -f $state.devctl.message) 'WARN' }
    }

    Add-StepTime 'device control'
    # Trusted folders (agent 1.45.0): who besides administrators may write to them
    if ($A.folders) {
        try { $state.folders = @(Get-AcFolderChecks $A.folders $St) }
        catch { Write-Log ('App control: the trusted folders could not be checked ({0}).' -f (Get-InnerMessage $_)) 'WARN' }
    } else { $St.Remove('folders_chk') }

    Add-StepTime 'app control: trusted folders'
    # "Blocked - request access" notice (agent 1.39.0): where its link goes, and the task that shows it
    try {
        $dcBlock = [bool]($state.devctl -and $state.devctl.status -eq 'applied' -and (Test-DcRefuses $A.devctl))
        if ($A.request -and $A.request.url -and [int]$A.request.id -gt 0 -and -not $paused -and ($state.applocker.status -eq 'applied' -or $state.wdac.status -eq 'applied' -or $dcBlock)) {
            $St['req_url'] = [string]$A.request.url; $St['req_asset'] = [int]$A.request.id
            Register-AcNoticeTask -Usb:$dcBlock
            if ($dcBlock -and $Script:DcDevices) { Show-DcBlockedNotices $St $A.devctl $Script:DcDevices }
        } else {
            $St.Remove('req_url'); $St.Remove('req_asset')
            Unregister-AcNoticeTask
        }
    } catch { Write-Log ('App control: the blocked-program notice: {0}' -f (Get-InnerMessage $_)) 'WARN' }
    # The Start menu entry "<organisation> - Endpoint Agent" on every PC with the agent (agent 1.47.0; before, only
    # once a PC had shown a "blocked" notice). It opens the Service Desk portal (else Windows' notification list).
    try {
        if ($A.notice) { $St['notice_look'] = $A.notice; $Script:AcNoticeLook = $A.notice }
        Sync-AcNoticeShortcut $St
    } catch { Write-Log ('Start menu entry: {0}' -f (Get-InnerMessage $_)) 'WARN' }

    Add-StepTime 'app control: notice + Start menu entry'
    # What ran since the last look
    $entries = @{}
    $max = [Math]::Max(50, [Math]::Min(1000, [int]$A.max))
    $rules = @{}
    if ($al -and $al.rules) { foreach ($p in $al.rules.PSObject.Properties) { $rules[$p.Name.ToLower()] = [string]$p.Value } }
    $quiet = @($rules.Keys | Where-Object { $rules[$_] -eq 'quiet' })
    $learning = $al -and [string]$al.mode -eq 'learning'
    $add = {
        param([string]$Src, [string]$Res, [string]$Coll, [string]$Path, [string]$Sid, [datetime]$T, [string]$Rule, $File, [string]$FullHash)
        if (-not $Path) { return }
        $k = $Res + '|' + $Path.ToLower() + '|' + $Sid
        $e = $entries[$k]
        if (-not $e) {
            if ($entries.Count -ge 2000) { return }
            $e = [ordered]@{ src = $Src; res = $Res; coll = $Coll; path = $Path; sid = $Sid; user = (Get-AcUserName $Sid); n = 0; first = $T.ToString('s'); last = $T.ToString('s'); rule = $Rule; rm = $false; file = $File }
            $entries[$k] = $e
        }
        $e.n++
        if ($T.ToString('s') -gt $e.last) { $e.last = $T.ToString('s'); $e.rule = $Rule }
    }
    $cur = $St['cursor']
    $newCur = @{}
    if ($A.read -and $A.read.applocker) {
        # 8003 / 8006 (another policy in audit mode) are not read (agent 1.40.0): our own rules already log
        # every start, and those doubled each one and could hide its real result
        foreach ($lg in @(@($AcLogExe, @(8002, 8004)), @($AcLogScr, @(8005, 8007)))) {
            $got = Get-AcNewEvents $lg[0] $lg[1] ([long]$cur[$lg[0]]) 3000 $quiet
            foreach ($ev in $got.events) {
                $d = Get-AcEventData $ev
                $path = ConvertFrom-AcNtPath ([string]$d['FullFilePath'])
                if (-not $path -or $path -match '\\__PSScriptPolicyTest_[^\\]+$') { continue }
                $rid = ([string]$d['RuleId']).Trim('{', '}').ToLower()
                $cls = $rules[$rid]
                $id = [int]$ev.Id
                if ($id -in 8004, 8007)     { $res = 'blocked' }
                elseif ($cls -eq 'quiet')   { continue }
                elseif ($cls -eq 'catchall') { $res = 'would_block' }
                elseif ($cls -eq 'admin')   { $res = 'admin' }
                elseif ($cls -eq 'exempt')  { $res = 'exempt' }
                elseif ($cls -eq 'allowed') { $res = 'allowed' }
                elseif ($learning)          { $res = 'other' }
                else { continue }
                & $add 'applocker' $res $(if ($lg[0] -eq $AcLogScr) { 'script' } else { 'exe' }) $path ([string]$d['TargetUser']) $ev.TimeCreated ([string]$d['RuleName']) $null ''
            }
            $newCur[$lg[0]] = $got.last
        }
    }
    if ($A.read -and $A.read.wdac) {
        $ours = @(); foreach ($r in 'audit', 'deny') { if ($wd -and $wd.$r) { $ours += ([string]$wd.$r.id).Trim('{', '}').ToLower() } }
        $got = Get-AcNewEvents $AcLogCi @(3076, 3077) ([long]$cur[$AcLogCi]) 3000
        foreach ($ev in $got.events) {
            $d = Get-AcEventData $ev
            $pid_ = ([string]$(if ($d['PolicyGUID']) { $d['PolicyGUID'] } else { $d['PolicyID'] })).Trim('{', '}').ToLower()
            if ($ours -notcontains $pid_) { continue }
            $path = ConvertFrom-AcNtPath ([string]$d['File Name'])
            $f = [ordered]@{ name = (Split-Path -Leaf $path); size = $null; hash = (Str ([string]$d['SHA256 Hash'] -replace '^0x', '')); flat = (Str ([string]$d['SHA256 Flat Hash'] -replace '^0x', ''))
                             sha1 = (Str ([string]$d['SHA1 Hash'] -replace '^0x', '')); signed = $null; publisher = $null
                             product = (Str $d['ProductName']); desc = (Str $d['FileDescription']); version = (Str $d['FileVersion']); original = (Str $d['OriginalFileName']) }
            $sid = $(if ($ev.UserId) { [string]$ev.UserId } else { '' })
            & $add 'wdac' $(if ([int]$ev.Id -eq 3077) { 'blocked' } else { 'would_block' }) '' $path $sid $ev.TimeCreated ([string]$d['PolicyName']) $f ''
        }
        $newCur[$AcLogCi] = $got.last
    }

    Add-StepTime 'app control: reading what ran'
    # the files: hash / signature once per build; the most important entries first
    $order = @{ blocked = 0; would_block = 1; admin = 2; other = 3; allowed = 4 }
    $list = @($entries.Values | Sort-Object { $order[[string]$_.res] }, { $_.last } | Select-Object -First $max)
    foreach ($e in $list) {
        try { $e.rm = ((New-Object IO.DriveInfo ($e.path.Substring(0, 1))).DriveType -eq 'Removable') } catch { }
        $info = Get-AcFileInfo $e.path $St
        if ($e.file) {
            if ($info) { foreach ($k in 'signed', 'publisher', 'pubx', 'size') { $e.file[$k] = $info[$k] }; if (-not $e.file.flat) { $e.file.flat = $info.flat } }
        } elseif ($info) { $e.file = $info }
        else { $e.file = [ordered]@{ name = (Split-Path -Leaf $e.path) } }
    }

    Add-StepTime 'app control: checking the files'
    # tell the server (what was applied: when it changed, or every 6 hours; what ran: always)
    $usb = $null; $usbSig = $null
    if ($state.devctl -and $state.devctl.Contains('devices')) { $usb = @($state.devctl.devices); $usbSig = $state.devctl.dev_sig; $state.devctl.Remove('devices'); $state.devctl.Remove('dev_sig') }
    $sig = Get-Sha256Hex (($state | ConvertTo-Json -Compress -Depth 4))
    $due = -not $St['sent_at'] -or ((Get-Date) - [datetime]$St['sent_at']).TotalHours -ge 6
    $gev = @($St['group_events'] | Where-Object { $_ })
    if ($list.Count -or $gev.Count -or $sig -ne [string]$St['sent_sig'] -or $due -or $null -ne $usb) {
        if (-not $A.policies.Count -and -not $al -and -not $wd -and -not $A.devctl -and -not $St['sent_sig'] -and -not $list.Count) { Save-AcState $St; return $state }   # never used: nothing to say
        try {
            $bh = @{ op = 'report'; state = $state; events = @($list); group_events = $gev }
            if ($null -ne $usb) { $bh.usb = @($usb) }
            $body = $bh | ConvertTo-Json -Depth 6 -Compress
            $r = (Invoke-Server 'api/agent/appctl.php' 'POST' $body $Script:Base 90).Content | ConvertFrom-Json
            if ($r.ok) {
                if ($null -ne $usb) { $St['dc_dev_sig'] = $usbSig; $St['dc_dev_at'] = Get-UnixNow }
                foreach ($k in $newCur.Keys) { $cur[$k] = $newCur[$k] }
                $St['cursor'] = $cur; $St['sent_sig'] = $sig; $St['sent_at'] = (Get-Date).ToString('s')
                if ($gev.Count) { $sent = @{}; foreach ($x in $gev) { $sent[[string]$x.key] = $true }; $St['group_events'] = @($St['group_events'] | Where-Object { $_ -and -not $sent[[string]$_.key] }) }
                if ($list.Count) { Write-Log ('App control: {0} program entr{1} sent.' -f $list.Count, $(if ($list.Count -eq 1) { 'y' } else { 'ies' })) }
            }
        } catch { Write-Log ('App control: the report could not be sent ({0}); it goes with the next check-in.' -f (Get-ErrorText $_).message) 'WARN' }
    } else {
        foreach ($k in $newCur.Keys) { $cur[$k] = $newCur[$k] }      # nothing to report from those
        $St['cursor'] = $cur
    }
    Add-StepTime 'app control: sending'
    Save-AcState $St
    return $state
}

# ---- trusted folders (agent 1.45.0)
#
# IT can trust a folder (everything in it may run). That is only safe while nobody but
# administrators can put or change files there, so the agent checks the folder and what is
# inside it (folders and files, up to 600 items, junctions not followed) and reports who else
# may create or change files there. Shares are not checked (their share permissions count too).

$AcAdminSidRx = '^(S-1-5-6|S-1-5-18|S-1-5-19|S-1-5-20|S-1-5-32-544|S-1-5-32-549|S-1-5-32-551|S-1-3-0|S-1-5-80-[0-9-]+|S-1-5-21-[0-9-]+-(500|512|518|519))$'

# The accounts besides administrators that may create, write, or change the permissions of an item
function Get-AcWriters([string]$Path) {
    $who = @()
    $acl = (Get-Item -LiteralPath $Path -Force -ErrorAction Stop).GetAccessControl('Access')
    foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ([string]$r.AccessControlType -ne 'Allow') { continue }
        $m = [int64]([int]$r.FileSystemRights)
        if ($m -lt 0) { $m += 4294967296 }
        # write data / create files, append / create folders, change permissions, take ownership, generic write / all
        if (-not ($m -band 0x500C0006)) { continue }
        $sid = [string]$r.IdentityReference.Value
        if ($sid -match $AcAdminSidRx) { continue }
        $who += $sid
    }
    return @($who | Select-Object -Unique)
}

# One trusted folder: @{ status = ok | writable | missing | share | error; who; at }
function Test-AcFolderTrust([string]$Path) {
    if ($Path -like '\\*') { return @{ status = 'share' } }
    $p = $Path
    if ($p -match '^%OSDRIVE%') { $p = $env:SystemDrive + $p.Substring(9) }
    elseif ($p -match '^%PROGRAMFILES%') { $p = $env:ProgramFiles + $p.Substring(14) }
    if (-not (Test-Path -LiteralPath $p -PathType Container)) { return @{ status = 'missing' } }
    $queue = New-Object Collections.Queue
    $queue.Enqueue($p)
    $n = 0
    while ($queue.Count -and $n -lt 600) {
        $d = [string]$queue.Dequeue(); $n++
        $w = @(Get-AcWriters $d)
        if ($w.Count) { return @{ status = 'writable'; who = (Get-AcSidNames $w); at = $d } }
        $items = @(Try-Get { Get-ChildItem -LiteralPath $d -Force -ErrorAction Stop })
        foreach ($i in $items) {
            if ($n -ge 600) { break }
            if ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            if ($i.PSIsContainer) { $queue.Enqueue($i.FullName); continue }
            $n++
            $w = @(Try-Get { Get-AcWriters $i.FullName })
            if ($w.Count) { return @{ status = 'writable'; who = (Get-AcSidNames $w); at = $i.FullName } }
        }
    }
    return @{ status = 'ok' }
}
function Get-AcSidNames($Sids) {
    return ((@($Sids) | ForEach-Object { $nm = Get-AcUserName ([string]$_); if ($nm) { $nm } else { [string]$_ } }) -join ', ')
}

# The trusted folders of this PC, checked when the list changes and every 6 hours
function Get-AcFolderChecks($Folders, [hashtable]$St) {
    $list = @($Folders | Where-Object { $_ -and $_.path })
    $sig = Get-Sha256Hex ((@($list | ForEach-Object { [string]$_.id + '|' + [string]$_.path })) -join "`n")
    $prev = ConvertTo-AcHash $St['folders_chk']
    if ([string]$prev['sig'] -eq $sig -and $prev['at'] -and ((Get-UnixNow) - [long]$prev['at']) -lt 21600) { return @($prev['res']) }
    $res = @(foreach ($f in $list) {
        $r = try { Test-AcFolderTrust ([string]$f.path) } catch { @{ status = 'error'; who = (Get-InnerMessage $_) } }
        if ($r.status -eq 'writable') { Write-Log ('App control: others than administrators ({0}) can write to the trusted folder {1} ({2}) - anyone could put a program there and run it.' -f $r.who, [string]$f.path, $r.at) 'WARN' }
        [ordered]@{ id = [int]$f.id; status = [string]$r.status; who = $r.who; at = $r.at }
    })
    $St['folders_chk'] = @{ sig = $sig; at = (Get-UnixNow); res = $res }
    return $res
}

# ---- emergency: pause, emergency notices, offline (agent 1.32.0)
#
# The controls live in Windows, so an inventory outage freezes them; it does not lift them.
# Ways out without the inventory:
#   - a local administrator runs  agent.ps1 -Pause -Hours N  (admin rights are the proof;
#     capped by the server's maximum) - the agent, as SYSTEM, lifts its controls and puts them
#     back by itself when the time is up, with or without a server; -Resume ends it early;
#   - an emergency notice signed offline with the recovery key (the kit's emergency.ps1),
#     picked up from the emergency locations when no inventory server answers, or applied on
#     one PC with  agent.ps1 -Notice <file>.  Only a key this PC already trusts is accepted.

$AcRequestFile = Join-Path $Cfg.Dir 'appctl-request.json'

# Lift the program rules this agent applied (records kept, to put them back)
function Suspend-AcApps([hashtable]$St) {
    $grp = $(if ($St['al_group']) { [string]$St['al_group'] } else { 'ITInventoryAppControl' })
    try { [void](Remove-AcMdm $grp) } catch { Write-Log ('App control: could not lift the AppLocker rules: {0}' -f (Get-InnerMessage $_)) 'WARN' }
    if (Test-Path $AcCiTool) {
        foreach ($r in @($St['wdac'].Keys)) {
            $id = [string](ConvertTo-AcHash $St['wdac'][$r])['id']
            if ($id) { [void](Invoke-CiTool @('--remove-policy', $id)) }
        }
    }
}
# Lift device control (records kept)
function Suspend-AcDevices([hashtable]$St) {
    try { [void](Remove-DeviceControl $St) } catch { Write-Log ('Device control: could not lift it: {0}' -f (Get-InnerMessage $_)) 'WARN' }
}
# Put back the program rules that were lifted, from this PC's own records (works with no server)
function Resume-AcApps([hashtable]$St) {
    $grp = $(if ($St['al_group']) { [string]$St['al_group'] } else { 'ITInventoryAppControl' })
    if ($St['al_policy']) {
        foreach ($p in $St['al_policy'].PSObject.Properties) {
            try {
                if (-not (Test-AcCollection $p.Name ([string]$p.Value))) { Set-AcMdmCollection $grp $p.Name ([string]$p.Value) }
            } catch { Write-Log ('App control: could not put the {0} rules back: {1}' -f $p.Name, (Get-InnerMessage $_)) 'WARN' }
        }
    }
    if (Test-Path $AcCiTool) {
        foreach ($r in @($St['wdac'].Keys)) {
            $id = [string](ConvertTo-AcHash $St['wdac'][$r])['id']
            $f = Join-Path (Join-Path $Cfg.Dir 'appcontrol') ($id + '.cip')
            if ($id -and (Test-Path $f) -and -not (Test-AcCip ([IO.File]::ReadAllBytes($f)) $r $id)) { [void](Invoke-CiTool @('--update-policy', $f)) }
        }
    }
    $St['wd_check'] = $null
}
# Put back device control, from the last block this PC applied (also with no server)
function Resume-AcDevices([hashtable]$St) {
    if ($St['dc_cfg']) {
        try { [void](Set-DeviceControl $St['dc_cfg'] $St (Get-DcExemptSids $St) $null) }
        catch { Write-Log ('Device control: could not put it back: {0}' -f (Get-InnerMessage $_)) 'WARN' }
    }
}

# An emergency notice (text of the file): pauses this PC when it is valid and meant for it.
# Returns what happened (for the log / the administrator), $null for "the same notice again".
function Use-AcNotice([string]$Text, [hashtable]$St, [string]$Source) {
    $n = Try-Get { $Text.TrimStart([char]0xFEFF) | ConvertFrom-Json }
    if (-not $n -or [string]$n.format -ne 'itinv-emergency-notice-1' -or -not $n.statement) { return 'refused: it is not an emergency notice' }
    $der = Try-Get { [Convert]::FromBase64String([string]$n.key) }
    $sig = Try-Get { [Convert]::FromBase64String([string]$n.sig) }
    if (-not $der -or -not $sig) { return 'refused: the notice is damaged' }
    $fp = Get-Sha256HexBytes $der
    $trusted = @{}
    foreach ($k in @($St['rkeys'])) { $b = Try-Get { [Convert]::FromBase64String([string]$k) }; if ($b) { $trusted[(Get-Sha256HexBytes $b)] = $true } }
    $ms = Read-State
    if ($ms['console_pin']) { $trusted[[string]$ms['console_pin']] = $true }
    if (-not $trusted[$fp]) { return ('refused: signed with key {0}, which this PC does not trust' -f $fp.Substring(0, 16)) }
    if (-not (Test-RsaSignature $der ([Text.Encoding]::UTF8.GetBytes([string]$n.statement)) $sig)) { return 'refused: the signature does not verify' }
    $d = Try-Get { [string]$n.statement | ConvertFrom-Json }
    if (-not $d -or [string]$d.format -ne 'itinv-emergency-1') { return 'refused: unknown kind of statement' }
    $iss = [long]$d.issued
    if ($iss -lt [long]$St['notice_issued']) { return 'ignored: a newer notice was already used' }
    if ($iss -eq [long]$St['notice_issued'] -and [string]$d.serial -eq [string]$St['notice_serial']) { return $null }
    $St['notice_issued'] = $iss; $St['notice_serial'] = [string]$d.serial
    $mine = [bool]$d.all -or (@($d.pcs | Where-Object { ([string]$_).Trim() -ieq $env:COMPUTERNAME }).Count -gt 0)
    if (-not $mine) { return ('emergency notice {0} is not for this PC' -f $d.serial) }
    $until = [Math]::Min([long]$d.until, $iss + 7 * 86400)
    $St['pause_until'] = $until; $St['pause_how'] = 'notice'; $St['pause_by'] = ('{0} ({1})' -f [string]$d.serial, [string]$d.by)
    $m = $(if ($until -le (Get-UnixNow)) { 'emergency notice {0}: pause ended' -f $d.serial }
           else { 'emergency notice {0} ({1}): application control paused until {2}' -f $d.serial, $Source, ([DateTime]'1970-01-01').AddSeconds($until).ToLocalTime().ToString('ddd d MMM HH:mm') })
    Write-Log ('App control: ' + $m) 'WARN'
    return $m
}

# Requests from a local administrator, the pause time, putting controls back. $true = paused now.
function Sync-AcPause([hashtable]$St) {
    $now = Get-UnixNow
    if (Test-Path $AcRequestFile) {
        $r = Try-Get { Get-Content -LiteralPath $AcRequestFile -Raw | ConvertFrom-Json }
        Remove-Item -LiteralPath $AcRequestFile -Force -ErrorAction SilentlyContinue
        $msg = 'the request could not be read'
        if ($r -and $r.notice) { $msg = Use-AcNotice ([string]$r.notice) $St ('file applied by ' + [string]$r.by); if (-not $msg) { $msg = 'this notice was already applied' } }
        elseif ($r -and $r.resume) {
            if ([long]$St['pause_until'] -gt $now) { $St['pause_until'] = $now; $msg = 'resumed: application control is back on' } else { $msg = 'it was not paused' }
            Write-Log ('App control: ' + $msg + ' (asked by ' + [string]$r.by + ').') 'OK'
        } elseif ($r) {
            $max = $(if ([int]$St['max_pause'] -gt 0) { [int]$St['max_pause'] } else { 24 })
            $h = [Math]::Max(0.1, [Math]::Min([double]$r.hours, $max))
            $St['pause_until'] = $now + [long]($h * 3600); $St['pause_how'] = 'local'; $St['pause_by'] = [string]$r.by
            $msg = ('paused for {0} hour(s), until {1}{2}' -f $h, (Get-Date).AddHours($h).ToString('ddd d MMM HH:mm'), $(if ([double]$r.hours -gt $max) { ' (the most this inventory allows)' } else { '' }))
            Write-Log ('App control: ' + $msg + ' - asked by local administrator ' + [string]$r.by + '.') 'WARN'
        }
        $St['request_result'] = @{ at = $now; message = $msg }
    }
    $local = [long]$St['pause_until'] -gt $now
    if (-not $local -and [long]$St['pause_until'] -gt 0) { $St['pause_until'] = 0 }
    Sync-AcLift $St $local
    return $local
}

# Lift or put back the program rules and device control, each on its own (agent 1.51.0): a local
# pause / emergency notice lifts both; a pause from the inventory (srv_app / srv_dev, unix time,
# from the signed block) lifts one. Both end on time with or without a server.
function Sync-AcLift([hashtable]$St, [bool]$Local) {
    $now = Get-UnixNow
    if ($St['paused_applied']) { $St.Remove('paused_applied'); $St['lift_app'] = $true; $St['lift_dev'] = $true }   # lifted by agent 1.50 or older
    $app = $Local -or [long]$St['srv_app'] -gt $now
    $dev = $Local -or [long]$St['srv_dev'] -gt $now
    $why = { param($t) $(if ($Local) { 'for the pause' } else { 'paused from the inventory until ' + (ConvertFrom-UnixTime $t) }) }
    if ($app -and -not $St['lift_app']) {
        Suspend-AcApps $St; $St['lift_app'] = $true
        Write-Log ('App control: program rules lifted ({0}).' -f (& $why ([long]$St['srv_app']))) 'WARN'
    } elseif (-not $app -and $St['lift_app']) {
        $St.Remove('lift_app'); Resume-AcApps $St
        Write-Log 'App control: the pause is over - program rules applied again.' 'OK'
    }
    if ($dev -and -not $St['lift_dev']) {
        Suspend-AcDevices $St; $St['lift_dev'] = $true
        Write-Log ('Device control: lifted ({0}).' -f (& $why ([long]$St['srv_dev']))) 'WARN'
    } elseif (-not $dev -and $St['lift_dev']) {
        $St.Remove('lift_dev'); Resume-AcDevices $St
        Write-Log 'Device control: the pause is over - applied again.' 'OK'
    }
}

# No inventory server answers (or the check-in is not due): pause time, requests and, when
# no server answered, the emergency locations (about every 10 minutes)
function Invoke-AcOffline([switch]$NoUrls) {
    if (-not (Test-Admin)) { return }
    if (-not (Test-Path $AcStateFile) -and -not (Test-Path $AcRequestFile)) { return }   # never used here
    $St = Read-AcState
    if (-not $NoUrls -and @($St['urls']).Count -and ((Get-UnixNow) - [long]$St['urls_at']) -ge 540) {
        $St['urls_at'] = Get-UnixNow
        foreach ($u in @($St['urls'])) {
            try {
                $r = Invoke-WebRequest -Uri ([string]$u) -UseBasicParsing -TimeoutSec 15 -MaximumRedirection 2
                $t = $(if ($r.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($r.Content) } else { [string]$r.Content })
                if ($t.Length -le 65536) { [void](Use-AcNotice $t $St ('emergency location ' + $u)) }
            } catch { }
        }
    }
    [void](Sync-AcPause $St)
    try { if ($St['groups_cfg']) { [void](Sync-AcGroups $St $null) } } catch { }
    Save-AcState $St
}

# agent.ps1 -Pause [-Hours N] | -Resume | -Notice <file>, by a local administrator
function Invoke-AcLocalRequest {
    if (-not (Test-Admin)) { throw 'Run this as administrator (right-click PowerShell -> Run as administrator).' }
    if (-not (Test-Path $Installed)) { throw 'The agent is not installed on this PC.' }
    $req = [ordered]@{ at = (Get-UnixNow); by = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
    if ($Notice) {
        if (-not (Test-Path -LiteralPath $Notice)) { throw ('Notice file not found: ' + $Notice) }
        $req.notice = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $Notice).ProviderPath)
        if ($req.notice.Length -gt 65536) { throw 'That is not an emergency notice file.' }
    } elseif ($Resume) { $req.resume = $true }
    else { $req.hours = $Hours }
    Set-Content -LiteralPath $AcRequestFile -Value ($req | ConvertTo-Json -Compress) -Encoding UTF8
    # SYSTEM does it, now (a woken check-in: with a server it also reports; without one it works offline)
    $tn = $Cfg.TaskName + ' - app control now'
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -CheckIn -Wake -Quiet' -f $Installed)
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
    Register-ScheduledTask -TaskName $tn -Action $act -Principal (New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest) -Settings $set -Force | Out-Null
    Start-ScheduledTask -TaskName $tn
    Write-Host 'Working (the agent does it as SYSTEM)...' -ForegroundColor DarkGray
    $t0 = Get-Date
    while ((Test-Path $AcRequestFile) -and ((Get-Date) - $t0).TotalSeconds -lt 180) { Start-Sleep -Seconds 1 }
    Start-Sleep -Seconds 2
    Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue
    if (Test-Path $AcRequestFile) { Remove-Item $AcRequestFile -Force -ErrorAction SilentlyContinue; throw 'The agent did not pick the request up within 3 minutes (is another run busy?). Try again.' }
    $St = Read-AcState
    $res = ConvertTo-AcHash $St['request_result']
    Write-Host ('Application control: {0}.' -f [string]$res['message']) -ForegroundColor $(if ([string]$res['message'] -like 'refused*') { 'Red' } else { 'Green' })
    if ([long]$St['pause_until'] -gt (Get-UnixNow)) {
        Write-Host ('Paused until {0}; it comes back on by itself. End it early: agent.ps1 -Resume' -f ([DateTime]'1970-01-01').AddSeconds([long]$St['pause_until']).ToLocalTime().ToString('ddd d MMM HH:mm'))
    }
}

# ---- exemption groups (agent 1.33.0)
#
# Two local groups on every PC under an application control policy (names from the
# server): members of "Exempt" may run anything once a policy allowlists, members of
# "Learning" are not blocked but logged. Block-everywhere rules still apply to them.
#   - Exemptions given in the inventory: the agent adds the account and takes it out at the
#     end time, also offline.
#   - Accounts added on the PC by someone (break-glass): reported with who did it (Security
#     events 4732/4733) and taken out after the server's maximum time (0 = left alone).

function Get-AcGroup([string]$Name, [string]$Sid, [string]$Desc) {
    $g = $null
    if ($Sid) {
        $n = Try-Get { (New-Object Security.Principal.SecurityIdentifier($Sid)).Translate([Security.Principal.NTAccount]).Value }
        if ($n) { $g = Try-Get { [ADSI]('WinNT://{0}/{1},group' -f $env:COMPUTERNAME, ($n -replace '^.*\\', '')) }; if ($g -and -not $g.Path) { $g = $null } }
        if ($g -and ($n -replace '^.*\\', '') -ne $Name) {
            try { [void]$g.psbase.Rename($Name); $g = [ADSI]('WinNT://{0}/{1},group' -f $env:COMPUTERNAME, $Name); Write-Log ('App control: group renamed to "{0}".' -f $Name) 'OK' } catch { }
        }
    }
    if (-not $g) {
        $g = Try-Get { $x = [ADSI]('WinNT://{0}/{1},group' -f $env:COMPUTERNAME, $Name); [void]$x.Name; $x }
        if ($g -and -not $g.Path) { $g = $null }
    }
    if (-not $g) {
        $c = [ADSI]('WinNT://{0},computer' -f $env:COMPUTERNAME)
        $g = $c.Create('group', $Name)
        [void]$g.SetInfo()
        Write-Log ('App control: local group "{0}" created.' -f $Name) 'OK'
    }
    try { if ([string]$g.Description -ne $Desc) { [void]$g.Put('Description', $Desc); [void]$g.SetInfo() } } catch { }
    $raw = Try-Get { $g.objectSid.Value }
    $gs = $(if ($raw) { [string](Try-Get { (New-Object Security.Principal.SecurityIdentifier([byte[]]$raw, 0)).Value }) } else { '' })
    return @{ adsi = $g; sid = $gs }
}
function Get-AcGroupMembers($G) {
    $out = @()
    foreach ($m in @($G.psbase.Invoke('Members'))) {
        $path = [string](Try-Get { $m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null) })
        $raw  = Try-Get { $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null) }
        $sid  = $(if ($raw) { [string](Try-Get { (New-Object Security.Principal.SecurityIdentifier([byte[]]$raw, 0)).Value }) } else { '' })
        $name = [string](Try-Get { (New-Object Security.Principal.SecurityIdentifier($sid)).Translate([Security.Principal.NTAccount]).Value })
        $out += [pscustomobject]@{ sid = $sid; name = $(if ($name) { $name } else { $path -replace '^WinNT://', '' }); path = $path }
    }
    return ,$out
}
function Add-AcGroupEvent([hashtable]$St, [string]$Grp, [string]$Action, [string]$Source, [string]$Sid, [string]$Account, [string]$By, $Id) {
    $list = @(); if ($St['group_events']) { $list = @($St['group_events']) }
    $list += [ordered]@{ key = ('{0}-{1}-{2}-{3}' -f $Grp, $Action, ($Sid -replace '[^0-9-]', ''), (Get-UnixNow)); grp = $Grp; action = $Action; source = $Source
                         sid = $Sid; account = $Account; by = $By; exemption = $Id; at = (Get-Date).ToString('s') }
    $St['group_events'] = @($list | Select-Object -Last 100)
}

# Make the groups and their members what the server says (or, offline, end what has ended).
# $G: the block's groups part, or $null offline (uses the last one kept in the state). Returns the report part.
function Sync-AcGroups([hashtable]$St, $G) {
    if ($G) { $St['groups_cfg'] = $G } else { $G = $St['groups_cfg'] }
    if (-not $G) { return $null }
    $now = Get-UnixNow
    $maxLocal = [long]$G.max_local_hours * 3600
    $out = [ordered]@{}
    $known = ConvertTo-AcHash $St['group_sids']
    $added = ConvertTo-AcHash $St['group_added']             # "grp|sid" -> {until, id, account} that WE added
    $localSeen = ConvertTo-AcHash $St['group_local']         # "grp|sid" -> first seen (unix)
    foreach ($grp in 'exempt', 'learning', 'devexempt') {
        $name = [string]$G.$grp
        if (-not $name) { continue }
        $desc = $(if ($grp -eq 'exempt') { 'Application control: members may run any program (IT inventory agent). Block-everywhere rules still apply.' }
                  elseif ($grp -eq 'devexempt') { 'Device control: members may write to USB drives where they are read-only (IT inventory agent).' }
                  else { 'Application control: members are not blocked; what they run is logged for review (IT inventory agent).' })
        try { $gr = Get-AcGroup $name ([string]$known[$grp]) $desc } catch { Write-Log ('App control: group "{0}": {1}' -f $name, (Get-InnerMessage $_)) 'WARN'; continue }
        $known[$grp] = $gr.sid
        # who should be in it (the inventory's exemptions still running)
        $want = @{}
        foreach ($m in @($G.members | Where-Object { $_ -and [string]$_.grp -eq $grp })) {
            if ([long]$m.until -gt 0 -and [long]$m.until -le $now) { continue }
            $sid = $(if ([string]$m.sid) { [string]$m.sid } else { Resolve-AccountSid ([string]$m.account) })
            if ($sid) { $want[$sid] = $m } else { Write-Log ('App control: exempted account {0} was not found on this PC.' -f $m.account) 'WARN' }
        }
        $members = Get-AcGroupMembers $gr.adsi
        $have = @{}; foreach ($m in $members) { if ($m.sid) { $have[$m.sid] = $m } }
        foreach ($sid in @($want.Keys)) {
            $m = $want[$sid]
            $k = $grp + '|' + $sid
            if (-not $have[$sid]) {
                try {
                    [void]$gr.adsi.Add((Get-MemberPath ([string]$m.account) $sid))
                    Add-AcGroupEvent $St $grp 'added' 'inventory' $sid ([string]$m.account) $null $m.id
                    Write-Log ('App control: {0} added to "{1}"{2}.' -f $m.account, $name, $(if ([long]$m.until -gt 0) { ' until ' + ([DateTime]'1970-01-01').AddSeconds([long]$m.until).ToLocalTime().ToString('g') } else { '' })) 'OK'
                } catch { Write-Log ('App control: could not add {0} to "{1}": {2}' -f $m.account, $name, (Get-InnerMessage $_)) 'WARN'; continue }
            }
            $added[$k] = @{ until = [long]$m.until; id = [int]$m.id; account = [string]$m.account }
        }
        # ours that ended or were withdrawn: out again
        foreach ($k in @($added.Keys | Where-Object { $_ -like ($grp + '|*') })) {
            $sid = $k.Substring($grp.Length + 1)
            if ($want.ContainsKey($sid)) { continue }
            $x = ConvertTo-AcHash $added[$k]
            if ($have[$sid]) {
                try { [void]$gr.adsi.Remove($have[$sid].path); Write-Log ('App control: exemption of {0} ended - removed from "{1}".' -f $x['account'], $name) 'OK' } catch { continue }
            }
            Add-AcGroupEvent $St $grp 'expired' 'inventory' $sid ([string]$x['account']) $null $x['id']
            $added.Remove($k)
        }
        # added on the PC by someone: report, and take out after the maximum time
        $members = Get-AcGroupMembers $gr.adsi
        $rep = @()
        foreach ($m in $members) {
            $k = $grp + '|' + $m.sid
            if ($added.ContainsKey($k)) { $rep += [ordered]@{ sid = $m.sid; name = $m.name; source = 'inventory'; until = [long](ConvertTo-AcHash $added[$k])['until'] }; continue }
            if (-not $localSeen.ContainsKey($k)) { $localSeen[$k] = $now; Add-AcGroupEvent $St $grp 'found' 'local' $m.sid $m.name $null $null }
            $since = [long]$localSeen[$k]
            if ($maxLocal -gt 0 -and $now -ge $since + $maxLocal) {
                try {
                    [void]$gr.adsi.Remove($m.path)
                    Add-AcGroupEvent $St $grp 'local_removed' 'agent' $m.sid $m.name $null $null
                    Write-Log ('App control: {0} was added to "{1}" on this PC and not confirmed in the inventory within {2} h - removed.' -f $m.name, $name, [long]$G.max_local_hours) 'WARN'
                    $localSeen.Remove($k); continue
                } catch { }
            }
            $rep += [ordered]@{ sid = $m.sid; name = $m.name; source = 'local'; since = $since; until = $(if ($maxLocal -gt 0) { $since + $maxLocal } else { 0 }) }
        }
        foreach ($k in @($localSeen.Keys | Where-Object { $_ -like ($grp + '|*') })) { if (-not @($members | Where-Object { ($grp + '|' + $_.sid) -eq $k }).Count) { $localSeen.Remove($k) } }
        $out[$grp] = [ordered]@{ name = $name; sid = $gr.sid; members = $rep }
    }
    $St['group_sids'] = $known; $St['group_added'] = $added; $St['group_local'] = $localSeen
    return $out
}

# Who added / removed members of our groups (Security log 4732 / 4733; the agent switches
# on the "Security Group Management" audit once). Kept in the state until the server has them.
function Read-AcGroupAudit([hashtable]$St) {
    $sids = ConvertTo-AcHash $St['group_sids']
    $bySid = @{}; foreach ($k in $sids.Keys) { if ($sids[$k]) { $bySid[[string]$sids[$k]] = $k } }
    if (-not $bySid.Count) { return }
    if (-not $St['audit_on']) {
        & auditpol.exe /set /subcategory:'{0CCE9237-69AE-11D9-BED3-505054503030}' /success:enable 2>&1 | Out-Null    # Security Group Management
        if ($LASTEXITCODE -eq 0) { $St['audit_on'] = $true }
    }
    $cur = ConvertTo-AcHash $St['cursor']
    $got = Get-AcNewEvents 'Security' @(4732, 4733) ([long]$cur['Security']) 500
    foreach ($ev in $got.events) {
        $d = Get-AcEventData $ev
        $grp = $bySid[[string]$d['TargetSid']]
        if (-not $grp) { continue }
        $who = ('{0}\{1}' -f $d['SubjectDomainName'], $d['SubjectUserName'])
        if ([string]$d['SubjectUserSid'] -eq 'S-1-5-18') { continue }      # the agent itself
        $msid = [string]$d['MemberSid']
        Add-AcGroupEvent $St $grp $(if ([int]$ev.Id -eq 4732) { 'added' } else { 'removed' }) 'local' $msid (Get-AcUserName $msid) $who $null
    }
    $cur['Security'] = $got.last
    $St['cursor'] = $cur
}

# Uninstall: take away what this agent applied (its MDM AppLocker rules, its App Control policies)
function Remove-AppControl {
    Remove-Item -LiteralPath $AcRequestFile -Force -ErrorAction SilentlyContinue
    Unregister-AcNoticeTask
    Remove-AcNoticeShortcut
    $St = Read-AcState
    $grp = $(if ($St['al_group']) { [string]$St['al_group'] } else { 'ITInventoryAppControl' })
    try { [void](Remove-AcMdm $grp) } catch { }
    Restore-AcLogSizes $St
    if (Test-Path $AcCiTool) {
        foreach ($r in @($St['wdac'].Keys)) { $id = [string](ConvertTo-AcHash $St['wdac'][$r])['id']; if ($id) { [void](Invoke-CiTool @('--remove-policy', $id)) } }
    }
    try { [void](Remove-DeviceControl $St); $St.Remove('dc_cfg'); $St.Remove('dc_local'); Save-AcState $St } catch { }
}

# ---- "Blocked - request access" (agent 1.39.0)
#
# A task fires on each AppLocker block (8004 programs, 8007 scripts). As SYSTEM it signs a link
# to the inventory's request page with this PC's own key (so nobody can make one for another
# PC, or change what it says), and shows the person who was blocked a Windows notice with a
# Request access button - in their own session, from a script only they may read.

$AcNoticeFile = Join-Path $Cfg.Dir 'appctl-notices.json'
$AcNoticeAppId = 'ITInventory.EndpointAgent'
# What the notices are signed as in their header: "<organisation> - Endpoint Agent" (plain text, capped)
function Get-AcNoticeAppName {
    $org = (([string]$Cfg.Org) -replace '[\x00-\x1F<>]', '').Trim()
    if ($org.Length -gt 60) { $org = $org.Substring(0, 60).Trim() }
    if (-not $org) { return 'Endpoint Agent' }
    return ($org + ' - Endpoint Agent')
}
function Get-AcNoticeTaskName { return ($Cfg.TaskName + ' - blocked') }

function Register-AcNoticeTask([switch]$Usb) {
    $tn = Get-AcNoticeTaskName
    $want = ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Blocked -Quiet' -f $Installed)
    # also a USB drive Windows refused (agent 1.41.1): Kernel-PnP 402 "configuration blocked by policy"
    # (logged for every refused drive, also one this PC knew before), and Security 6423 (new drives,
    # "Plug and Play Events" audit)
    $sub = '<QueryList><Query Id="0" Path="' + $AcLogExe + '"><Select Path="' + $AcLogExe + '">*[System[(EventID=8004)]]</Select>' +
           '<Select Path="' + $AcLogScr + '">*[System[(EventID=8007)]]</Select>' +
           $(if ($Usb) { '<Select Path="' + $DcLogPnp + '">*[System[(EventID=402)]]</Select><Select Path="Security">*[System[(EventID=6423)]]</Select>' } else { '' }) + '</Query></QueryList>'
    # (the description says which events it reacts to: Task Scheduler may store the query reformatted)
    $desc = ('Shows a "Request access" notice when application control blocks a program{1} ({0}).' -f $Cfg.Org, $(if ($Usb) { ' or a USB drive is refused by policy' } else { '' }))
    $t = Try-Get { Get-ScheduledTask -TaskName $tn -ErrorAction Stop }
    if ($t -and (@($t.Actions)[0].Arguments -eq $want) -and [string]$t.State -ne 'Disabled' -and [string]$t.Description -eq $desc) { return }
    $trg = Get-CimClass -ClassName MSFT_TaskEventTrigger -Namespace Root/Microsoft/Windows/TaskScheduler | New-CimInstance -ClientOnly
    $trg.Enabled = $true
    $trg.Subscription = $sub
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $want
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 3) -MultipleInstances Queue
    Register-ScheduledTask -TaskName $tn -Trigger $trg -Action $act -Settings $set -Principal (New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest) `
        -Description $desc -Force | Out-Null
    Write-Log ('Scheduled task "{0}": a notice when a program is blocked.' -f $tn) 'OK'
}
function Unregister-AcNoticeTask {
    $tn = Get-AcNoticeTaskName
    if (Try-Get { Get-ScheduledTask -TaskName $tn -ErrorAction Stop }) {
        Try-Get { Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction Stop } | Out-Null
        Write-Log ('Scheduled task "{0}" removed.' -f $tn) 'OK'
    }
}

# ---- the name on the notices (agent 1.42.0)
# A Start menu shortcut for all users, "<organisation> - Endpoint Agent", that carries the app id the notices
# are sent under (System.AppUserModel.ID): Windows then shows that name, not "Windows PowerShell". Clicking it
# opens the Service Desk portal (else Windows' notification list); its icon is the organisation's branding
# icon. Made only when missing or changed; one with another name (the organisation was renamed) is replaced.
# Our shortcuts are recognised by their description, the app id.
$AcNoticeLnkDir = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'
function Get-AcNoticeShortcuts {
    $sh = Try-Get { New-Object -ComObject WScript.Shell }
    if (-not $sh) { return }
    foreach ($f in @(Get-ChildItem -LiteralPath $AcNoticeLnkDir -Filter '*.lnk' -File -ErrorAction SilentlyContinue)) {
        if ([string](Try-Get { $sh.CreateShortcut($f.FullName).Description }) -eq $AcNoticeAppId) { $f.FullName }
    }
}

# How the notices look: the portal clicking them opens, and the branding icon as files everyone can read
# (a folder only SYSTEM / administrators can write). The icon is fetched from the inventory server the
# requests go to, checked to be a PNG, made square (256 px) and kept until its version changes.
$AcNoticeArtDir = Join-Path $env:ProgramData 'IT Inventory Agent Notices'
function Get-AcNoticeLook {
    $L = $Script:AcNoticeLook
    $fallback = Join-Path $env:WINDIR 'System32\SecurityHealthSystray.exe'
    if (-not (Test-Path -LiteralPath $fallback)) { $fallback = Join-Path $env:WINDIR 'System32\shell32.dll' }
    $out = @{ portal = $null; ico = $null; png = $null; fallback = $fallback }
    if (-not $L) { return $out }
    $portal = [string]$L.portal
    if ($portal -match '^https?://[^\s"''<>]{1,280}$') { $out.portal = $portal }
    $icon = [string]$L.icon; $v = [long]$L.icon_v
    # only from the inventory server itself: the request page's, or one of this PC's server addresses
    $hosts = @()
    foreach ($u in @([string]$Script:AcNoticeReq, [string]$Script:Base) + @(Get-ServerList)) { $hh = Try-Get { ([Uri][string]$u).Host }; if ($hh) { $hosts += $hh.ToLower() } }
    $same = $false
    try { $same = $icon -match '^https?://' -and ($hosts -contains ([Uri]$icon).Host.ToLower()) } catch { }
    if (-not $same) { return $out }
    $png = Join-Path $AcNoticeArtDir ('icon-' + $v + '.png'); $ico = Join-Path $AcNoticeArtDir ('icon-' + $v + '.ico')
    if ((Test-Path -LiteralPath $png) -and (Test-Path -LiteralPath $ico)) { $out.png = $png; $out.ico = $ico; return $out }
    try {
        if (-not (Test-Path -LiteralPath $AcNoticeArtDir)) { New-Item -ItemType Directory -Force -Path $AcNoticeArtDir | Out-Null }
        & icacls.exe $AcNoticeArtDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
        $r = Invoke-WebRequest -Uri $icon -UseBasicParsing -TimeoutSec 15 -MaximumRedirection 0
        $b = [byte[]]$r.Content
        if ($b.Length -lt 32 -or $b.Length -gt 524288 -or $b[0] -ne 0x89 -or $b[1] -ne 0x50 -or $b[2] -ne 0x4E -or $b[3] -ne 0x47) { throw 'it is not a PNG picture' }
        Add-Type -AssemblyName System.Drawing
        $ms = New-Object IO.MemoryStream (, $b)
        $src = [Drawing.Image]::FromStream($ms)
        $bmp = New-Object Drawing.Bitmap 256, 256
        $g = [Drawing.Graphics]::FromImage($bmp)
        $g.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $g.Clear([Drawing.Color]::Transparent)
        $sc = [Math]::Min(256.0 / $src.Width, 256.0 / $src.Height)
        $w = [int]($src.Width * $sc); $h = [int]($src.Height * $sc)
        $g.DrawImage($src, [int]((256 - $w) / 2), [int]((256 - $h) / 2), $w, $h)
        $g.Dispose(); $src.Dispose(); $ms.Dispose()
        $pm = New-Object IO.MemoryStream
        $bmp.Save($pm, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
        $pb = $pm.ToArray(); $pm.Dispose()
        # an .ico holding the PNG (Windows Vista and later read PNG icons): header, one entry, the picture
        $hd = New-Object IO.MemoryStream
        $bw = New-Object IO.BinaryWriter $hd
        $bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]1)
        $bw.Write([byte]0); $bw.Write([byte]0); $bw.Write([byte]0); $bw.Write([byte]0)
        $bw.Write([uint16]1); $bw.Write([uint16]32); $bw.Write([uint32]$pb.Length); $bw.Write([uint32]22)
        $bw.Write($pb); $bw.Flush()
        foreach ($f in @(Get-ChildItem -LiteralPath $AcNoticeArtDir -Filter 'icon-*' -File -ErrorAction SilentlyContinue)) { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue }
        [IO.File]::WriteAllBytes($png, $pb)
        [IO.File]::WriteAllBytes($ico, $hd.ToArray())
        $bw.Dispose()
        $out.png = $png; $out.ico = $ico
    } catch { Write-Log ('The notices'' icon could not be made ({0}); a Windows icon is used.' -f (Get-InnerMessage $_)) 'WARN' }
    return $out
}
function Set-AcNoticeShortcut {
    try {
        $name = (Get-AcNoticeAppName) -replace '[\\/:*?"<>|]', ''
        $want = Join-Path $AcNoticeLnkDir ($name + '.lnk')
        $look = Get-AcNoticeLook
        $target = Join-Path $env:WINDIR 'explorer.exe'
        $args_ = $(if ($look.portal) { $look.portal } else { 'ms-actioncenter:' })
        $icon = $(if ($look.ico) { $look.ico } else { $look.fallback })
        $have = @(Get-AcNoticeShortcuts)
        if ($have -contains $want) {
            $cur = Try-Get { (New-Object -ComObject WScript.Shell).CreateShortcut($want) }
            if ($cur -and [string]$cur.Arguments -eq $args_ -and [string]$cur.IconLocation -eq ($icon + ',0')) { return $true }
        }
        foreach ($f in $have) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
        if (-not ('ItInvLnk.Lnk' -as [type])) {
            Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
namespace ItInvLnk {
  [ComImport, Guid("00021401-0000-0000-C000-000000000046")] class CShellLink { }
  [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("000214F9-0000-0000-C000-000000000046")]
  interface IShellLinkW {
    void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder f, int c, IntPtr d, uint fl);
    void GetIDList(out IntPtr p); void SetIDList(IntPtr p);
    void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder n, int c);
    void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string n);
    void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder d, int c);
    void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string d);
    void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder a, int c);
    void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string a);
    void GetHotkey(out short h); void SetHotkey(short h);
    void GetShowCmd(out int s); void SetShowCmd(int s);
    void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder p, int c, out int i);
    void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string p, int i);
    void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string p, uint r);
    void Resolve(IntPtr h, uint f);
    void SetPath([MarshalAs(UnmanagedType.LPWStr)] string f);
  }
  [StructLayout(LayoutKind.Sequential, Pack = 4)] public struct PropertyKey { public Guid fmtid; public uint pid; }
  [StructLayout(LayoutKind.Explicit)] public struct PropVariant { [FieldOffset(0)] public ushort vt; [FieldOffset(8)] public IntPtr p; }
  [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99")]
  interface IPropertyStore {
    void GetCount(out uint c); void GetAt(uint i, out PropertyKey k);
    void GetValue(ref PropertyKey k, out PropVariant v); void SetValue(ref PropertyKey k, ref PropVariant v); void Commit();
  }
  public static class Lnk {
    public static void Make(string path, string target, string args, string icon, int iconIndex, string appId) {
      var l = (IShellLinkW)new CShellLink();
      l.SetPath(target); l.SetArguments(args); l.SetIconLocation(icon, iconIndex); l.SetDescription(appId);
      var ps = (IPropertyStore)l;
      var k = new PropertyKey { fmtid = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"), pid = 5 };
      var v = new PropVariant { vt = 31, p = Marshal.StringToCoTaskMemUni(appId) };
      try { ps.SetValue(ref k, ref v); ps.Commit(); } finally { Marshal.FreeCoTaskMem(v.p); }
      ((IPersistFile)l).Save(path, true);
    }
  }
}
'@
        }
        [ItInvLnk.Lnk]::Make($want, $target, $args_, $icon, 0, $AcNoticeAppId)
        if (-not (Test-Path -LiteralPath $want)) { return $false }
        Write-Log ('Start menu entry "{0}" made.' -f $name) 'OK'
        if ($Script:AcNoticeSoon) { Start-Sleep -Seconds 2 }    # a notice right after: Windows picks a new shortcut up within a moment
        return $true
    } catch {
        Write-Log ('The notices'' name could not be set up ({0}); they show as Windows PowerShell.' -f (Get-InnerMessage $_)) 'WARN'
        return $false
    }
}
# Keep the entry, at most once every 6 hours unless it is missing or how it should look changed
function Sync-AcNoticeShortcut($St) {
    $L = $Script:AcNoticeLook
    $key = Get-Sha256Hex ((Get-AcNoticeAppName) + '|' + $(if ($L) { [string]$L.portal + '|' + [string]$L.icon + '|' + [string]$L.icon_v } else { '' }))
    $want = Join-Path $AcNoticeLnkDir (((Get-AcNoticeAppName) -replace '[\\/:*?"<>|]', '') + '.lnk')
    $at = [long](Try-Get { [long]$St['lnk_at'] } 0)
    if ([string]$St['lnk_key'] -eq $key -and (Test-Path -LiteralPath $want) -and ((Get-UnixNow) - $at) -lt 21600) { return }
    if (Set-AcNoticeShortcut) { $St['lnk_key'] = $key; $St['lnk_at'] = (Get-UnixNow) }
}
function Remove-AcNoticeShortcut {
    foreach ($f in @(Get-AcNoticeShortcuts)) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue; Write-Log ('Start menu shortcut "{0}" removed.' -f [IO.Path]::GetFileNameWithoutExtension($f)) 'OK' }
    if (Test-Path -LiteralPath $AcNoticeArtDir) { Remove-Item -LiteralPath $AcNoticeArtDir -Recurse -Force -ErrorAction SilentlyContinue }
}

# base64url of a string's UTF-8 bytes
function ConvertTo-B64Url([string]$S) { return ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($S)).TrimEnd('=').Replace('+', '-').Replace('/', '_')) }

# The signed link for one block: the request page with ?r=payload.signature
function Get-AcRequestLink([string]$Url, [int]$Asset, [string]$Sid, [string]$Path, [string]$Coll, $Info) {
    $p = [ordered]@{ v = 1; a = $Asset; s = $Sid; u = [string](Get-AcUserName $Sid); p = $Path; n = (Split-Path -Leaf $Path); c = $Coll
                     h = $(if ($Info) { $Info.hash } else { $null }); s1 = $(if ($Info) { $Info.sha1 } else { $null }); f = $(if ($Info) { $Info.flat } else { $null })
                     z = $(if ($Info) { $Info.size } else { $null }); t = (Get-UnixNow) }
    $b = ConvertTo-B64Url ($p | ConvertTo-Json -Compress)
    return ($Url + '?r=' + $b + '.' + (Get-HmacHex (Get-SignKey) ('appctl-request|' + $b)))
}

# Shows the notice in the blocked person's session (a one-off task as them, no window)
function Show-AcBlockedToast([string]$Sid, [string]$Name, [string]$Link, [string]$Text = '', [switch]$Stay) {
    $x = [Security.SecurityElement]
    if (-not $Text) { $Text = $Cfg.Org + ' IT has not allowed this program.' + $(if ($Link) { ' You can ask for access.' } else { '' }) }
    $look = Get-AcNoticeLook
    # -Stay (a refused USB device, agent 1.43.0): on screen until the person closes it, not gone after
    # 25 seconds; either way it stays in Windows' notification list (Win+N) afterwards
    $xml = '<toast duration="long"' + $(if ($Stay) { ' scenario="reminder"' } else { '' }) + $(if ($look.portal) { ' launch="' + $x::Escape($look.portal) + '" activationType="protocol"' } else { '' }) + '><visual><binding template="ToastGeneric">' +
           $(if ($look.png) { '<image placement="appLogoOverride" src="' + $x::Escape(([Uri]$look.png).AbsoluteUri) + '"/>' } else { '' }) +
           '<text>' + $x::Escape($Name) + ' was blocked</text>' +
           '<text>' + $x::Escape($Text) + '</text></binding></visual><actions>' +
           $(if ($Link) { '<action content="Request access" activationType="protocol" arguments="' + $x::Escape($Link) + '"/>' } else { '' }) +
           '<action content="Dismiss" activationType="system" arguments="dismiss"/></actions></toast>'
    # The notice's header names "<organisation> - Endpoint Agent" (agent 1.42.0): Windows shows a desktop program's
    # name on its notices when a Start menu shortcut carries the program's app id. Without that shortcut:
    # Windows PowerShell's own id, so a notice is never lost
    $Script:AcNoticeSoon = $true
    $app = $(if (Set-AcNoticeShortcut) { $AcNoticeAppId } else { '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe' })
    $code = @'
try {
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$d = New-Object Windows.Data.Xml.Dom.XmlDocument
$d.LoadXml('__XML__')
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('__APP__').Show((New-Object Windows.UI.Notifications.ToastNotification $d))
} catch { }
'@
    $code = $code.Replace('__XML__', $xml.Replace("'", "''")).Replace('__APP__', $app.Replace("'", "''"))
    $us = Get-UserScriptArgs @{ sid = $Sid } $code 'notice'
    if (-not $us.file) { return $false }      # never a notice through -EncodedCommand (it runs restricted under a script allowlist)
    $ps  = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $con = Join-Path $env:SystemRoot 'System32\conhost.exe'
    $act = $(if ([Environment]::OSVersion.Version.Build -ge 17763 -and (Test-Path $con)) { New-ScheduledTaskAction -Execute $con -Argument ('--headless "{0}" {1}' -f $ps, $us.args) }
             else { New-ScheduledTaskAction -Execute $ps -Argument $us.args })
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Hidden -ExecutionTimeLimit (New-TimeSpan -Minutes 1)
    $tn  = $Cfg.TaskName + ' - notice'
    try {
        $made = $false
        foreach ($uid in @((Get-AcUserName $Sid), $Sid)) {
            if (-not $uid) { continue }
            try { Register-ScheduledTask -TaskName $tn -Action $act -Settings $set -Principal (New-ScheduledTaskPrincipal -UserId $uid -LogonType Interactive -RunLevel Limited) -Force -ErrorAction Stop | Out-Null; $made = $true; break } catch { }
        }
        if (-not $made) { return $false }
        Start-ScheduledTask -TaskName $tn
        $sw = [Diagnostics.Stopwatch]::StartNew()
        do { Start-Sleep -Milliseconds 500; $s = [string](Try-Get { (Get-ScheduledTask -TaskName $tn -ErrorAction Stop).State }) } while ($s -eq 'Running' -and $sw.Elapsed.TotalSeconds -lt 20)
        Start-Sleep -Seconds 1
        return $true
    } finally {
        Try-Get { Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction Stop } | Out-Null
        Remove-AcUserScript $us
    }
}

# Run by the event task (SYSTEM): the blocks of the last few minutes, each person and file once an hour
function Invoke-AcBlockedNotice {
    if (-not (Test-Admin)) { return }
    $St = Read-AcState
    $url = [string]$St['req_url']; $aid = [int]$St['req_asset']
    $Script:AcNoticeLook = $St['notice_look']; $Script:AcNoticeReq = $url
    if ($url -notmatch '^https?://' -or $aid -le 0) { return }
    $shown = ConvertTo-AcHash (Try-Get { Get-Content -LiteralPath $AcNoticeFile -Raw -ErrorAction Stop | ConvertFrom-Json })
    $now = Get-UnixNow
    foreach ($k in @($shown.Keys)) { if ($now - [long]$shown[$k] -gt 3600) { $shown.Remove($k) } }
    $since = (Get-Date).AddMinutes(-3)
    $evs = New-Object System.Collections.ArrayList
    foreach ($lg in @(@($AcLogExe, 8004), @($AcLogScr, 8007))) {
        foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = $lg[0]; Id = $lg[1]; StartTime = $since } -MaxEvents 25 -ErrorAction SilentlyContinue)) { [void]$evs.Add($e) }
    }
    $cache = @{ files = @{} }
    $n = 0
    foreach ($ev in @($evs | Sort-Object TimeCreated -Descending)) {
        $d = Get-AcEventData $ev
        $path = ConvertFrom-AcNtPath ([string]$d['FullFilePath'])
        $sid = [string]$d['TargetUser']
        if (-not $path -or $path -match '\\__PSScriptPolicyTest_' -or $sid -notmatch '^S-1-(5-21|12-1)-[0-9-]+$') { continue }
        $k = $sid + '|' + $path.ToLower()
        if ($shown.ContainsKey($k)) { continue }
        $shown[$k] = $now
        $coll = $(if ([int]$ev.Id -eq 8007) { $(if ($path -match '\.(msi|msp)$') { 'msi' } else { 'script' }) } else { 'exe' })
        # blocked because it is on a USB drive (device control): asking for this file would not help
        $rid = ([string]$d['RuleId']).Trim('{', '}').ToLower()
        $disc = @($St['al_disc']) -contains $rid
        $usb = $disc -or (@($St['al_usb']) -contains $rid)
        $info = $(if ($usb) { $null } else { Try-Get { Get-AcFileInfo $path $cache } })
        $link = $(if ($usb) { '' } else { Get-AcRequestLink $url $aid $sid $path $coll $info })
        $txt = $(if ($disc) { 'Programs on CDs and DVDs cannot run on this PC. Copy it to the PC first, or ask IT.' }
                 elseif ($usb) { 'Programs on USB drives cannot run on this PC. Copy it to the PC first, or ask IT.' } else { '' })
        if (Show-AcBlockedToast $sid (Split-Path -Leaf $path) $link $txt) { Write-Log ('App control: told {0} that {1} was blocked.' -f (Get-AcUserName $sid), (Split-Path -Leaf $path)) 'OK' }
        if (++$n -ge 3) { break }
    }
    try { Set-Content -LiteralPath $AcNoticeFile -Value ($shown | ConvertTo-Json -Compress) -Encoding UTF8 } catch { }
}

# ---------------------------------------------------------- device control ---
#
# Device control (agent 1.41.0) - USB storage: drives, and (agent 1.42.0, the block's 'phones') phones
# and cameras that transfer files (MTP) or photos (PTP). The server's devctl part of the signed App
# control block says what USB storage may do here:
#   allow     nothing written (the devices this PC sees are still reported)
#   readonly  Deny_Write for removable disks, CD/DVD and (phones) portable devices in every user
#             profile (HKCU policy keys), except members of the "IT DeviceControl Exempt" group;
#             Windows takes it at the next restart / sign-in
#   block     Windows' device installation restrictions, layered: the USB mass-storage class (and
#             MTP / still-image devices) is denied, also what is plugged in already; approved devices
#             are allowed by instance id. Charging, tethering, webcams are not affected
# plus blocked drives / models (any mode). Programs on USB drives are blocked by an AppLocker deny
# %HOT%\* in the App control rules. What was in those keys before is kept and put back when the
# policy goes, a pause lifts it all, and keys left empty are deleted.

$DcKey    = 'SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions'
$DcRsKey  = 'Software\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}'
$DcRsBase = 'Software\Policies\Microsoft\Windows\RemovableStorageDevices'
$DcRsDisk = '{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}'                # removable disks (USB drives, card readers)
$DcRsCd   = '{53f56308-b6bf-11d0-94f2-00a0c91efb8b}'                # CD and DVD
$DcRsWpd  = @('{6AC27878-A6FA-4155-BA85-F98F491D4F33}', '{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}')   # portable devices (phones, cameras)
# Which device types a phone or camera presents (USB compatible ids): file transfer, still image (photo import)
$DcPhoneIds = @('USB\MS_COMP_MTP', 'USB\Class_06')
$DcCdClass  = '{4d36e965-e325-11ce-bfc1-08002be10318}'          # Windows' CD-ROM device setup class (agent 1.44.0)

# What each device category may do here (agent 1.44.0): storage / phones / optical -> allow | readonly |
# approved | block, or $null (not managed). A block from an older server (storage + phones only) is read
# the same way: its 'block' is Approved only, phones follow the drives, read-only covered CDs / DVDs too.
function Get-DcCats($Dc) {
    $c = @{ storage = $null; phones = $null; optical = $null }
    if (-not $Dc) { return $c }
    if ($Dc.cats) {
        foreach ($k in @('storage', 'phones', 'optical')) { $m = [string]$Dc.cats.$k; if (@('allow', 'readonly', 'approved', 'block') -contains $m) { $c[$k] = $m } }
        return $c
    }
    $m = @{ allow = 'allow'; readonly = 'readonly'; block = 'approved' }[[string]$Dc.storage]
    if (-not $m) { $m = 'allow' }
    $c.storage = $m
    if ($Dc.phones) { $c.phones = $m }
    if ($m -eq 'readonly') { $c.optical = 'readonly' }
    return $c
}
# Does any category refuse devices (Approved only / Blocked)?
function Test-DcRefuses($Dc) {
    $c = Get-DcCats $Dc
    foreach ($k in @($c.Keys)) { if (@('approved', 'block') -contains [string]$c[$k]) { return $true } }
    return $false
}
# The category of a device kind (storage | phone | optical)
function Get-DcCatOf([string]$Kind) { return $(switch ($Kind) { 'phone' { 'phones' } 'optical' { 'optical' } default { 'storage' } }) }
$DcStop   = 'Software\Policies\Microsoft\Windows'                # empty keys are deleted up to (not including) this one
$DcUserStop = 'Software\Policies\Microsoft\Windows'              # the same in a user profile

# Is Windows itself on a USB / hot-pluggable drive (Windows To Go, an external boot disk)?
# Then nothing that blocks USB storage or programs on USB drives is applied here.
function Test-DcSystemOnUsb {
    if ($null -ne $Script:DcSysUsb) { return $Script:DcSysUsb }
    $r = $false
    try {
        if ((New-Object IO.DriveInfo ($env:SystemDrive)).DriveType -eq 'Removable') { $r = $true }
        $ld = Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $env:SystemDrive) -ErrorAction Stop
        foreach ($p in @(Get-CimAssociatedInstance -InputObject $ld -ResultClassName Win32_DiskPartition -ErrorAction Stop)) {
            foreach ($d in @(Get-CimAssociatedInstance -InputObject $p -ResultClassName Win32_DiskDrive -ErrorAction Stop)) {
                if ([string]$d.InterfaceType -eq 'USB' -or [string]$d.PNPDeviceID -like 'USBSTOR\*' -or [string]$d.MediaType -match 'Removable|External') { $r = $true }
            }
        }
    } catch { }
    $Script:DcSysUsb = $r
    return $r
}

# A rule collection without the rules with these ids
function Remove-AcRules([string]$Xml, [string[]]$Ids) {
    try { $d = [xml]$Xml } catch { return $Xml }
    foreach ($r in @($d.DocumentElement.ChildNodes)) {
        if ($r.NodeType -eq 'Element' -and $Ids -contains ([string]$r.Id).ToLower()) { [void]$d.DocumentElement.RemoveChild($r) }
    }
    return $d.DocumentElement.OuterXml
}

# Members of "IT DeviceControl Exempt" on this PC (SIDs), read from the group itself (works offline)
function Get-DcExemptSids([hashtable]$St) {
    $ex = @{}
    $sid = [string](ConvertTo-AcHash $St['group_sids'])['devexempt']
    $name = [string](ConvertTo-AcHash $St['groups_cfg'])['devexempt']
    if (-not $sid -or -not $name) { return $ex }
    $gr = Try-Get { Get-AcGroup $name $sid 'Device control: members may write to USB drives where they are read-only (IT inventory agent).' }
    if ($gr) { foreach ($m in (Get-AcGroupMembers $gr.adsi)) { if ($m.sid) { $ex[[string]$m.sid] = $true } } }
    return $ex
}

# The registry key as data: @{ values = name -> @{type; data}; subs = name -> (name -> @{type; data}) }, $null when absent
function Get-DcSnapshot($Base, [string]$Key) {
    $k = $Base.OpenSubKey($Key, $false)
    if (-not $k) { return $null }
    try {
        $o = [ordered]@{ values = (Get-RegKeyValues $Base ('HKLM\' + $Key)); subs = [ordered]@{} }
        foreach ($s in @($k.GetSubKeyNames() | Sort-Object)) { $o.subs[$s] = Get-RegKeyValues $Base ('HKLM\' + $Key + '\' + $s) }
        return $o
    } finally { $k.Close() }
}
# name/value pairs of a dictionary or of an object read back from JSON
function Get-DcPairs($O) {
    if ($null -eq $O) { return @() }
    if ($O -is [System.Collections.IDictionary]) { return @($O.Keys | ForEach-Object { ,@([string]$_, $O[$_]) }) }
    return @($O.PSObject.Properties | ForEach-Object { ,@([string]$_.Name, $_.Value) })
}
# The same key content gives the same signature, whatever the order of its values
function Get-DcSnapSig($Snap) {
    if (-not $Snap) { return '' }
    $l = New-Object System.Collections.ArrayList
    foreach ($p in (Get-DcPairs $Snap.values)) { [void]$l.Add(('|{0}|{1}|{2}' -f $p[0], $p[1].type, (@($p[1].data) -join "`n"))) }
    foreach ($s in (Get-DcPairs $Snap.subs)) { foreach ($p in (Get-DcPairs $s[1])) { [void]$l.Add(('{0}|{1}|{2}|{3}' -f $s[0], $p[0], $p[1].type, (@($p[1].data) -join "`n"))) } }
    return (Get-Sha256Hex ((@($l) | Sort-Object) -join "`r"))
}
# Delete a key and, going up, every parent left empty (never $DcStop or above)
function Remove-DcEmptyKeys($Base, [string]$Key, [string]$Stop = $DcStop) {
    $k = $Key
    while ($k.Length -gt $Stop.Length -and $k.StartsWith($Stop + '\', [StringComparison]::OrdinalIgnoreCase)) {
        $h = $Base.OpenSubKey($k, $false)
        if ($h) {
            $empty = ($h.ValueCount -eq 0 -and $h.SubKeyCount -eq 0)
            $h.Close()
            if (-not $empty) { break }
            try { $Base.DeleteSubKey($k, $false) } catch { break }
        }
        $k = $k.Substring(0, $k.LastIndexOf('\'))
    }
}
# Write the restrictions key exactly as $Snap (values + lists); $null = the key goes
function Set-DcSnapshot($Base, [string]$Key, $Snap) {
    try { $Base.DeleteSubKeyTree($Key, $false) } catch { }
    if ($Snap) {
        $vals = ConvertTo-ValueMap $Snap.values
        [void]$Base.CreateSubKey($Key, $true).Close()
        foreach ($n in @($vals.Keys)) { Set-RegValue $Base ('HKLM\' + $Key) $n ([string]$vals[$n].type) $vals[$n].data }
        foreach ($s in (Get-DcPairs $Snap.subs)) {
            $sv = ConvertTo-ValueMap $s[1]
            [void]$Base.CreateSubKey($Key + '\' + $s[0], $true).Close()
            foreach ($n in @($sv.Keys)) { Set-RegValue $Base ('HKLM\' + $Key + '\' + $s[0]) $n ([string]$sv[$n].type) $sv[$n].data }
        }
    }
    Remove-DcEmptyKeys $Base ($Key.Substring(0, $Key.LastIndexOf('\')))
}

# Does Group Policy (the domain's, or this PC's own local policy) set device installation rules?
function Get-DcGpoOwner {
    try {
        $g = Try-Get { Get-GpoManaged } @{}
        foreach ($k in @($g.Keys)) { if ($k -like ('hklm\' + $DcKey.ToLower() + '*')) { return ('Group Policy "{0}"' -f $g[$k]) } }
        $pol = Join-Path (Get-GpRoot) 'Machine\Registry.pol'
        foreach ($e in @(Read-RegistryPol $pol)) { if (([string]$e.key).StartsWith($DcKey, [StringComparison]::OrdinalIgnoreCase)) { return 'this PC''s local Group Policy' } }
    } catch { }
    return $null
}

# The USB storage devices Windows knows on this PC (also unplugged ones, and the ones it refused):
# from the device registry. kind: storage (USB mass storage) | phone (MTP / still image: phones,
# cameras, media players). state: used (a driver was installed) | blocked (never installed, or refused now)
function Get-DcDevices {
    $out = New-Object System.Collections.ArrayList
    $present = @{}
    foreach ($p in @(Get-CimInstance -ClassName Win32_PnPEntity -Filter "DeviceID LIKE 'USB%'" -ErrorAction SilentlyContinue)) { $present[([string]$p.DeviceID).ToUpper()] = $p }
    $disks = @{}
    foreach ($d in @(Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction SilentlyContinue)) { if ($d.PNPDeviceID) { $disks[([string]$d.PNPDeviceID).ToUpper()] = $d } }
    $clean = { param($s) $t = [string]$s; if ($t.Contains(';')) { $t = $t.Substring($t.LastIndexOf(';') + 1) }; return $t.Trim() }
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Enum\USB'
    foreach ($m in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
        # VID_x&PID_y = a device; anything after it (&MI_00, &MS_COMP_MTP&...) = one function of a composite device
        if ($m.PSChildName -notmatch '^VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})(&.+)?$') { continue }
        $vid = $Matches[1].ToUpper(); $pid_ = $Matches[2].ToUpper(); $mi = [bool]$Matches[3]
        foreach ($i in @(Get-ChildItem -LiteralPath $m.PSPath -ErrorAction SilentlyContinue)) {
            $v = Try-Get { Get-ItemProperty -LiteralPath $i.PSPath -ErrorAction Stop }
            if (-not $v) { continue }
            $cids = @($v.CompatibleIDs | ForEach-Object { [string]$_ })
            $kind = $(if ($cids | Where-Object { $_ -like 'USB\Class_08*' }) { 'storage' }
                      elseif ($cids | Where-Object { $_ -like 'USB\MS_COMP_MTP*' -or $_ -like 'USB\Class_06*' }) { 'phone' } else { $null })
            if (-not $kind) { continue }
            $iid = ('USB\' + $m.PSChildName + '\' + $i.PSChildName).ToUpper()
            $sn = $null
            if (-not $mi -and [string]$i.PSChildName -notmatch '^\d+&[0-9A-Fa-f]+&') { $sn = ([string]$i.PSChildName).ToUpper() }
            $p = $present[$iid]
            # plugged in: refused = Windows reports a problem; unplugged: refused = it never got a driver
            $state = $(if ($p) { $(if ([int]$p.ConfigManagerErrorCode -ne 0) { 'blocked' } else { 'used' }) } elseif (-not [string]$v.Service) { 'blocked' } else { 'used' })
            [void]$out.Add([ordered]@{ iid = $iid; disk = $null; vid = $vid; pid = $pid_; serial = $sn; name = (& $clean $v.DeviceDesc); vendor = (& $clean $v.Mfg)
                                       size = $null; state = $state; present = [bool]$p; at = $null; sid = $null; user = $null; kind = $kind; sub = $mi })
        }
    }
    if (-not $out.Count) { return ,@() }
    # their disks (USBSTOR\Disk&Ven_..&Prod_..\<serial>&0): the drive's own name, also when it is unplugged
    $byDisk = @{}
    foreach ($m in @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR' -ErrorAction SilentlyContinue)) {
        foreach ($i in @(Get-ChildItem -LiteralPath $m.PSPath -ErrorAction SilentlyContinue)) {
            if ([string]$i.PSChildName -notmatch '^(.+)&\d+$') { continue }
            $fn = [string](Try-Get { (Get-ItemProperty -LiteralPath $i.PSPath -Name FriendlyName -ErrorAction Stop).FriendlyName })
            $byDisk[$Matches[1].ToUpper()] = @{ id = ('USBSTOR\' + $m.PSChildName + '\' + $i.PSChildName).ToUpper(); name = $fn }
        }
    }
    foreach ($e in $out) {
        $x = $(if ($e.serial -and $e.kind -eq 'storage') { $byDisk[$e.serial] } else { $null })
        if ($x) { $e.disk = $x.id; if ($x.name) { $e.name = $x.name } }
        if ($e.vendor -match '^\(?(Compatible|Standard) ') { $e.vendor = $null }
    }
    # when each was last plugged in, its disk (a better name) - one call for all of them
    $ids = @($out | ForEach-Object { $_.iid })
    try {
        foreach ($pp in @(Get-PnpDeviceProperty -InstanceId $ids -KeyName 'DEVPKEY_Device_LastArrivalDate', 'DEVPKEY_Device_Children', 'DEVPKEY_Device_Parent' -ErrorAction SilentlyContinue)) {
            $e = @($out | Where-Object { $_.iid -eq ([string]$pp.InstanceId).ToUpper() })[0]
            if (-not $e -or $null -eq $pp.Data) { continue }
            switch ([string]$pp.KeyName) {
                'DEVPKEY_Device_LastArrivalDate' { try { $e.at = ([datetime]$pp.Data).ToString('s') } catch { } }
                'DEVPKEY_Device_Children' { $c = ([string]@($pp.Data)[0]).ToUpper(); if ($e.kind -eq 'storage' -and $c -match '^(USBSTOR|SCSI)\\' -and -not $e.disk) { $e.disk = $c } }
                'DEVPKEY_Device_Parent' {
                    # one function of a composite device (a drive, a phone's file transfer): the serial is the parent's
                    $par = [string]$pp.Data
                    if ($e.sub) {
                        for ($up = 0; $up -lt 3 -and $par; $up++) {
                            if ($par -match '^USB\\VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}\\([^\\&]+)$') { $e.serial = $Matches[1].ToUpper(); break }
                            if ($par -notmatch '^USB\\VID_') { break }
                            $par = [string](Try-Get { (Get-PnpDeviceProperty -InstanceId $par -KeyName 'DEVPKEY_Device_Parent' -ErrorAction Stop).Data })
                        }
                    }
                }
            }
        }
    } catch { }
    $usedKeys = @{}
    foreach ($e in $out) { if ($e.state -eq 'used' -and $e.serial) { $usedKeys[$e.vid + '|' + $e.pid + '|' + $e.serial] = $true } }
    foreach ($e in $out) { if ($e.state -eq 'blocked' -and -not $e.present -and $e.serial -and $usedKeys[$e.vid + '|' + $e.pid + '|' + $e.serial]) { $e.state = 'used' } }
    $who = $null
    foreach ($e in $out) {
        if ($e.disk -and $disks[$e.disk]) { $d = $disks[$e.disk]; if ($d.Model) { $e.name = [string]$d.Model }; if ($d.Size) { $e.size = [long]$d.Size } }
        if ($e.present) {
            if ($null -eq $who) { $who = Get-SignedInUser; if (-not $who) { $who = $false } }
            if ($who) { $e.sid = $who.sid; $e.user = $who.name }
        }
    }
    # Windows' generic names ("MTP", "USB Mass Storage Device"): the model name another part of the same
    # device has (a phone's file-transfer function vs the phone), else what kind of device it is
    $generic = '^(MTP|MTP USB Device|USB Mass Storage Device|USB Device|USB Composite Device|Digital Still Camera)$'
    $names = @{}
    foreach ($e in $out) { if ($e.serial -and $e.name -and $e.name -notmatch $generic) { $names[$e.vid + '|' + $e.pid + '|' + $e.serial] = $e.name } }
    foreach ($e in $out) {
        if ($e.name -and $e.name -notmatch $generic) { continue }
        $n = $(if ($e.serial) { $names[$e.vid + '|' + $e.pid + '|' + $e.serial] } else { $null })
        $e.name = $(if ($n) { $n } elseif ($e.kind -eq 'phone') { 'Phone or camera' } else { 'USB drive' })
    }
    return ,@($out | Sort-Object { [string]$_.at } -Descending | Select-Object -First 200)
}

# Drives the server allows by model or serial number only (a model, a company drive recorded as an
# asset) are allowed here by their exact instance id once this PC has seen them. Returns $true when
# that list changed.
function Resolve-DcLocal($Dc, [hashtable]$St, $Devices) {
    $now = Get-UnixNow
    $rules = @(@($Dc.allow) | Where-Object { $_ -and ([long]$_.until -le 0 -or [long]$_.until -gt $now) })
    $local = ConvertTo-AcHash $St['dc_local']
    $before = (@($local.Keys | Sort-Object) -join '|')
    $keys = @{}; foreach ($r in $rules) { $keys[[string]$r.k] = $r }
    foreach ($k in @($local.Keys)) { if (-not $keys.ContainsKey([string]$local[$k])) { $local.Remove($k) } }
    $norm = { param($s) return (([string]$s) -replace '[\s\-.]', '').ToUpperInvariant() }
    $cats = Get-DcCats $Dc
    $lk = ConvertTo-AcHash $St['dc_lkind']
    foreach ($k in @($lk.Keys)) { if (-not $local.ContainsKey($k)) { $lk.Remove($k) } }
    foreach ($d in @($Devices)) {
        if ($d.state -ne 'blocked' -or -not $d.vid) { continue }
        if ([string]$cats[(Get-DcCatOf ([string]$d.kind))] -ne 'approved') { continue }      # agent 1.44.0: Blocked = none
        foreach ($r in $rules) {
            if ($r.kind -and [string]$r.kind -ne [string]$d.kind) { continue }
            $snOk = (-not [string]$r.serial) -or ($d.serial -and (& $norm $r.serial) -eq (& $norm $d.serial))
            $mOk  = (-not [string]$r.vid) -or (([string]$r.vid).ToUpper() -eq $d.vid -and ([string]$r.pid).ToUpper() -eq $d.pid)
            if ($snOk -and $mOk -and ([string]$r.serial -or [string]$r.vid)) { $local[$d.iid] = [string]$r.k; $lk[$d.iid] = [string]$d.kind; break }
        }
    }
    $St['dc_local'] = $local
    $St['dc_lkind'] = $lk
    return ((@($local.Keys | Sort-Object) -join '|') -ne $before)
}

# What the restrictions key should hold for this block (values + lists, as a snapshot), or $null
function Get-DcWant($Dc, [hashtable]$St, [hashtable]$Cats = $null) {
    $vals = [ordered]@{}; $subs = [ordered]@{}
    $list = { param([string]$Name, $Items) $m = [ordered]@{}; $n = 0; foreach ($x in @($Items | Where-Object { $_ } | Select-Object -Unique)) { $n++; $m[[string]$n] = @{ type = 'String'; data = [string]$x } }; $subs[$Name] = $m }
    $dw = { param([string]$Name) $vals[$Name] = @{ type = 'DWord'; data = 1 } }
    $denyIds = @(@($Dc.deny_ids) | Where-Object { $_ })
    $denyModels = @(@($Dc.deny_models) | Where-Object { $_ })
    if (-not $Cats) { $Cats = Get-DcCats $Dc }
    $refuse = { param($m) return (@('approved', 'block') -contains [string]$m) }
    # the kinds refused: USB mass storage, phones' file transfer / photo import; models blocked by rule
    $denyDev = @()
    if (& $refuse $Cats.storage) { $denyDev += 'USB\Class_08' }
    if (& $refuse $Cats.phones) { $denyDev += $DcPhoneIds }
    $denyDev += $denyModels
    if ($denyDev.Count) { & $dw 'DenyDeviceIDs'; & $dw 'DenyDeviceIDsRetroactive'; & $list 'DenyDeviceIDs' $denyDev }
    # CD / DVD drives blocked: their whole device class (agent 1.44.0)
    if ([string]$Cats.optical -eq 'block') { & $dw 'DenyDeviceClasses'; & $dw 'DenyDeviceClassesRetroactive'; & $list 'DenyDeviceClasses' @($DcCdClass) }
    # approved devices let in by their exact id (only where their category is Approved only)
    if ([string]$Cats.storage -eq 'approved' -or [string]$Cats.phones -eq 'approved') {
        & $dw 'AllowDenyLayered'
        $lk = ConvertTo-AcHash $St['dc_lkind']
        $loc = @((ConvertTo-AcHash $St['dc_local']).Keys | Where-Object { [string]$Cats[(Get-DcCatOf ([string]$lk[$_]))] -eq 'approved' })
        $allow = @(@($Dc.allow_ids) | Where-Object { $_ }) + $loc
        $allow = @($allow | ForEach-Object { ([string]$_).ToUpper() } | Where-Object { $denyIds -notcontains $_ } | Sort-Object -Unique)
        if ($allow.Count) { & $dw 'AllowInstanceIDs'; & $list 'AllowInstanceIDs' $allow }
    }
    if ($denyIds.Count) { & $dw 'DenyInstanceIDs'; & $dw 'DenyInstanceIDsRetroactive'; & $list 'DenyInstanceIDs' $denyIds }
    if (-not $vals.Count) { return $null }
    $subs['DeniedPolicy'] = [ordered]@{ SimpleText = @{ type = 'String'; data = [string]$Dc.title }; DetailText = @{ type = 'String'; data = [string]$Dc.detail } }
    # values in the order Windows' own tools list them: sorted
    $sv = [ordered]@{}; foreach ($n in @($vals.Keys | Sort-Object)) { $sv[$n] = $vals[$n] }
    $ss = [ordered]@{}; foreach ($n in @($subs.Keys | Sort-Object)) { $ss[$n] = $subs[$n] }
    return [ordered]@{ values = $sv; subs = $ss }
}

# How many entries a list of the restrictions key holds (0 when it is not there - @($null).Count is 1)
function Get-DcCount($Want, [string]$List) {
    if (-not $Want -or -not $Want.subs -or -not $Want.subs.Contains($List) -or -not $Want.subs[$List]) { return 0 }
    return [int]$Want.subs[$List].Count
}

# Windows picks the change up: a policy refresh (retroactive rules remove drives already plugged in)
# and a device rescan (newly allowed drives install)
function Update-DcWindows {
    try { $null = Invoke-Process (Join-Path $env:SystemRoot 'System32\gpupdate.exe') '/target:computer /force' 3 } catch { }
    try { $null = Invoke-Process (Join-Path $env:SystemRoot 'System32\pnputil.exe') '/scan-devices' 2 } catch { }
}

# The machine part: the restrictions key as $Want (the first time, what was there is kept)
function Set-DcMachine($Want, [hashtable]$St) {
    if (-not $Want -and -not $St['dc_machine']) { return $false }        # never wrote anything: nothing of ours to take away
    $hk = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $cur = Get-DcSnapshot $hk $DcKey
        if ($Want -and (Get-DcSnapSig $cur) -eq (Get-DcSnapSig $Want)) { $St['dc_machine'] = $true; return $false }
        if (-not $St['dc_machine']) { $St['dc_prev'] = $cur; $St['dc_machine'] = $true }     # first write: keep what was there
        if ($Want) {
            Set-DcSnapshot $hk $DcKey $Want
            if ((Get-DcSnapSig (Get-DcSnapshot $hk $DcKey)) -ne (Get-DcSnapSig $Want)) { throw 'the device installation rules did not stick' }
        } else {
            Set-DcSnapshot $hk $DcKey $St['dc_prev']                  # what was there before (usually nothing: the key goes)
            $St.Remove('dc_prev'); $St.Remove('dc_machine')
        }
        return $true
    } finally { $hk.Close() }
}

# The device types read-only covers: removable disks and CD/DVD, and (phones) portable devices
function Get-DcRsClasses($Dc, [hashtable]$Cats = $null) {
    if (-not $Cats) { $Cats = Get-DcCats $Dc }
    $c = @()
    if ([string]$Cats.storage -eq 'readonly') { $c += $DcRsDisk }
    if ([string]$Cats.phones -eq 'readonly') { $c += $DcRsWpd }
    if ([string]$Cats.optical -eq 'readonly') { $c += $DcRsCd }
    return ,$c
}

# The per-person part (read-only): Deny_Write for each device type in each profile that should have
# it; what was there before is kept per profile and type ("sid|{class}") and put back. $Exempt: SIDs
# of the exemption group's members. (Records of agent 1.41 are by SID alone: removable disks.)
function Set-DcUsers([bool]$ReadOnly, [hashtable]$Exempt, [hashtable]$St, [string[]]$Classes = @($DcRsDisk)) {
    $rec = ConvertTo-AcHash $St['dc_users']
    foreach ($k in @($rec.Keys)) { if ([string]$k -notmatch '\|') { $rec[([string]$k + '|' + $DcRsDisk)] = $rec[$k]; $rec.Remove($k) } }
    if (-not $ReadOnly -and -not $rec.Count) { return @{ changed = 0; profiles = 0; failed = 0; exempt = 0 } }
    $r = @{ changed = 0; profiles = 0; failed = 0; exempt = 0 }
    try {
        foreach ($P in (Get-OpenUserHives)) {
            if (-not $P.key) { if ($ReadOnly) { $r.failed++ }; continue }
            $isEx = $Exempt.ContainsKey([string]$P.sid)
            if ($ReadOnly -and $isEx) { $r.exempt++ }
            if ($ReadOnly -and -not $isEx) { $r.profiles++ }
            # every type in play: the ones wanted now, and the ones recorded before
            $types = @($Classes) + @($rec.Keys | Where-Object { ([string]$_).StartsWith([string]$P.sid + '|') } | ForEach-Object { ([string]$_).Substring(([string]$P.sid).Length + 1) })
            foreach ($cls in @($types | Select-Object -Unique)) {
                $key = $DcRsBase + '\' + $cls
                $rk = [string]$P.sid + '|' + $cls
                $want = $ReadOnly -and -not $isEx -and (@($Classes) -contains $cls)
                $cur = Get-RegValue $P.key ('HKLM\' + $key) 'Deny_Write'
                if ($want) {
                    if ($cur.exists -and [string]$cur.type -eq 'DWord' -and [int64]$cur.data -eq 1) { if (-not $rec.ContainsKey($rk)) { $rec[$rk] = @{ prev = $cur; ours = $false } }; continue }
                    if (-not $rec.ContainsKey($rk)) { $rec[$rk] = @{ prev = $cur; ours = $true } }
                    Set-RegValue $P.key ('HKLM\' + $key) 'Deny_Write' 'DWord' 1
                    $r.changed++
                } elseif ($rec.ContainsKey($rk)) {
                    $x = ConvertTo-AcHash $rec[$rk]
                    $prev = $x['prev']
                    if ([bool]$x['ours']) {
                        if ($prev -and $prev.exists) { Set-RegValue $P.key ('HKLM\' + $key) 'Deny_Write' ([string]$prev.type) $prev.data }
                        else { Remove-RegValue $P.key ('HKLM\' + $key) 'Deny_Write'; Remove-DcEmptyKeys $P.key $key $DcUserStop }
                        $r.changed++
                    }
                    $rec.Remove($rk)
                }
            }
        }
        # profiles that are gone: nothing to put back
        $have = @{}; foreach ($P in (Get-OpenUserHives)) { $have[[string]$P.sid] = $true }
        foreach ($k in @($rec.Keys)) { if (-not $have.ContainsKey(([string]$k -split '\|')[0])) { $rec.Remove($k) } }
    } finally { Close-UserHives }
    $St['dc_users'] = $rec
    if ($r.changed) { $St['dc_ro_at'] = Get-UnixNow }
    return $r
}

# Take away everything device control wrote (the pause, a policy that went, uninstall).
function Remove-DeviceControl([hashtable]$St) {
    $changed = $false
    try { if ($St['dc_machine']) { $changed = Set-DcMachine $null $St } } catch { Write-Log ('Device control: could not remove the device installation rules: {0}' -f (Get-InnerMessage $_)) 'WARN' }
    try { [void](Set-DcUsers $false @{} $St) } catch { Write-Log ('Device control: could not remove the read-only setting: {0}' -f (Get-InnerMessage $_)) 'WARN' }
    if ($changed) { Update-DcWindows }
    return $changed
}

# Apply a devctl block (from the server, or the last one kept here when resuming offline)
function Set-DeviceControl($Dc, [hashtable]$St, [hashtable]$Exempt, $Devices) {
    $cats = Get-DcCats $Dc
    $res = [ordered]@{ status = 'applied'; mode = $cats.storage; cats = $cats; message = $null; allowed = 0; denied = 0; profiles = 0; exempt = 0; restart = $false }
    $sysUsb = $false
    if ((@('approved', 'block') -contains [string]$cats.storage -or @($Dc.deny_models).Count) -and (Test-DcSystemOnUsb)) {
        $res.status = 'failed'; $res.message = 'Windows runs from a USB drive on this PC: USB drives are not blocked here.'
        $cats = $cats.Clone(); $cats.storage = 'allow'; $sysUsb = $true
    }
    $owner = Get-DcGpoOwner
    $want = $null
    if ($owner) {
        $res.status = 'gpo'; $res.message = ('Device installation rules are set by {0} - left to it.' -f $owner)
    } else {
        $d2 = $Dc
        if ($sysUsb) { $d2 = $Dc | Select-Object *; $d2.deny_models = @() }
        if ((@('approved') -contains [string]$cats.storage -or [string]$cats.phones -eq 'approved') -and $Devices) { [void](Resolve-DcLocal $Dc $St $Devices) }
        $want = Get-DcWant $d2 $St $cats
        if (Set-DcMachine $want $St) {
            Update-DcWindows
            $words = @{ allow = 'allowed'; readonly = 'read-only'; approved = 'approved only'; block = 'blocked' }
            $what = @(foreach ($k in @('storage', 'phones', 'optical')) { if ($cats[$k]) { '{0}: {1}' -f @{ storage = 'USB drives'; phones = 'phones'; optical = 'CD / DVD' }[$k], $words[[string]$cats[$k]] } }) -join ', '
            Write-Log ('Device control: {0} ({1} allowed, {2} blocked by rule).' -f $(if ($what) { $what } else { 'nothing set' }),
                (Get-DcCount $want 'AllowInstanceIDs'), ((Get-DcCount $want 'DenyInstanceIDs') + @(@($Dc.deny_models) | Where-Object { $_ }).Count)) 'OK'
        }
        $res.allowed = Get-DcCount $want 'AllowInstanceIDs'; $res.denied = (Get-DcCount $want 'DenyInstanceIDs') + @(@($Dc.deny_models) | Where-Object { $_ }).Count
    }
    $rsc = Get-DcRsClasses $Dc $cats
    $u = Set-DcUsers ($rsc.Count -gt 0) $Exempt $St $rsc
    $res.profiles = $u.profiles; $res.exempt = $u.exempt
    if ($u.failed) { $res.message = ('{0} user profile(s) could not be opened (in use?); they get it at the next check-in.' -f $u.failed) }
    if ($u.changed) { Write-Log ('Device control: read-only - {0} profile(s) changed; it takes effect at the next restart / sign-in.' -f $u.changed) 'OK' }
    # read-only waits for a restart (sign-in for HKCU)
    if ($rsc.Count -and [long]$St['dc_ro_at'] -gt 0) {
        $boot = Try-Get { [long][Math]::Floor(((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime() - [DateTime]'1970-01-01').TotalSeconds) }
        $res.restart = [bool]($boot -and $boot -lt [long]$St['dc_ro_at'])
    }
    $St['dc_cfg'] = $Dc
    return $res
}

# The whole device control step of a check-in: returns the report part, or $null
function Invoke-DeviceControl($Dc, [hashtable]$St, $Groups) {
    if (-not $Dc) {
        if ($St['dc_machine'] -or (ConvertTo-AcHash $St['dc_users']).Count) {
            $ch = Remove-DeviceControl $St
            $St.Remove('dc_cfg'); $St.Remove('dc_local')
            Write-Log ('Device control: removed{0}.' -f $(if ($ch) { ' - USB drives work as before' } else { '' })) 'OK'
            return [ordered]@{ status = 'removed' }
        }
        $St.Remove('dc_cfg')
        return $null
    }
    # who is exempt from read-only (members of the "IT DeviceControl Exempt" group)
    $ex = @{}
    if ($Groups -and $Groups.devexempt) { foreach ($m in @($Groups.devexempt.members)) { if ($m.sid) { $ex[[string]$m.sid] = $true } } }
    $devs = Try-Get { Get-DcDevices } @()
    $Script:DcDevices = $devs
    if (Test-DcRefuses $Dc) { Set-DcRetry $devs }
    # their names, for the quick notice (agent 1.43.0): kept, as Windows forgets the records of refused devices
    $nm = ConvertTo-AcHash $St['dc_names']
    foreach ($d in @($devs)) { if ($d -and $d.name -and $d.vid) { $nm[$d.vid + '|' + $d.pid + '|' + [string]$d.serial] = [string]$d.name } }
    if ($nm.Count -gt 300) { foreach ($k in @($nm.Keys | Select-Object -First ($nm.Count - 300))) { $nm.Remove($k) } }
    $St['dc_names'] = $nm
    $res = Set-DeviceControl $Dc $St $ex $devs
    $res.hot = [bool]$Dc.hot -and -not (Test-DcSystemOnUsb)
    $res.disc = [bool]$Dc.disc
    # refused drives: the Security log says so at once when "Plug and Play Events" is audited
    if ((Test-DcRefuses $Dc) -and -not $St['dc_audit']) {
        & auditpol.exe /set /subcategory:'{0CCE9248-69AE-11D9-BED3-505054503030}' /success:enable 2>&1 | Out-Null    # Plug and Play Events (6416, 6423)
        if ($LASTEXITCODE -eq 0) { $St['dc_audit'] = $true }
    }
    $res.audit = [bool]$St['dc_audit']
    # the drives: when the list changed, or once a day
    $sig = Get-Sha256Hex ((@($devs) | ForEach-Object { $_.iid + '|' + $_.state + '|' + $_.at }) -join "`n")
    if ($sig -ne [string]$St['dc_dev_sig'] -or -not $St['dc_dev_at'] -or ((Get-UnixNow) - [long]$St['dc_dev_at']) -ge 86400) {
        $res.devices = @($devs); $res.dev_sig = $sig
    }
    return $res
}

# A blocked drive: link to the request page, signed with this PC's key (like a blocked program)
function Get-DcRequestLink([string]$Url, [int]$Asset, $User, $D) {
    $p = [ordered]@{ v = 1; k = 'd'; a = $Asset; s = [string]$User.sid; u = [string]$User.name; n = $(if ($D.name) { [string]$D.name } else { 'USB drive' })
                     vid = $D.vid; pid = $D.pid; sn = $D.serial; iid = $D.iid; t = (Get-UnixNow) }
    $b = ConvertTo-B64Url ($p | ConvertTo-Json -Compress)
    return ($Url + '?r=' + $b + '.' + (Get-HmacHex (Get-SignKey) ('appctl-request|' + $b)))
}

# The devices Windows refused in the last two minutes, read from its own events (agent 1.43.0): Kernel-PnP
# 402 (status "disabled by policy") and Security 6423 name the device, so the notice needs no full look
# at every USB device (that takes seconds). Only USB storage / phones; the rest of each record comes from
# the device's Enum key, the serial number of one function of a composite device from its parent.
function Get-DcRefusedNow([hashtable]$St) {
    $since = (Get-Date).AddMinutes(-2)
    $refs = [ordered]@{}; $when = @{}; $clsOf = @{}
    # when Windows refused each one (the newest time): a notice per plug-in, not one per hour (agent 1.43.1)
    $stamp = { param($i, $e) $t = [long]([DateTimeOffset]$e.TimeCreated).ToUnixTimeSeconds(); if ($t -gt [long]$when[$i]) { $when[$i] = $t } }
    foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = $DcLogPnp; Id = 402; StartTime = $since } -MaxEvents 20 -ErrorAction SilentlyContinue)) {
        $d = Get-AcEventData $e
        if ([string]$d['Status'] -notmatch '^0x[cC]000036[1-4]$') { continue }
        $iid = ([string]$d['DeviceInstanceId']).ToUpper()
        if ($iid -notmatch '^(USB|USBSTOR|SCSI|IDE)\\') { continue }
        & $stamp $iid $e
        if ($d['ClassGuid']) { $clsOf[$iid] = ([string]$d['ClassGuid']).ToLower() }
        if (-not $refs.Contains($iid)) { $refs[$iid] = ([string]$d['ParentDeviceInstanceId']).ToUpper() }
    }
    foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 6423; StartTime = $since } -MaxEvents 20 -ErrorAction SilentlyContinue)) {
        $d6 = Get-AcEventData $e
        $iid = ([string]$d6['DeviceId']).ToUpper()
        if ($iid -notmatch '^(USB|USBSTOR|SCSI|IDE)\\') { continue }
        & $stamp $iid $e
        if ($d6['ClassId'] -and -not $clsOf[$iid]) { $clsOf[$iid] = ([string]$d6['ClassId']).ToLower() }
        if (-not $refs.Contains($iid)) { $refs[$iid] = '' }
    }
    $names = ConvertTo-AcHash $St['dc_names']
    $out = New-Object System.Collections.ArrayList
    foreach ($iid in @($refs.Keys)) {
        if ($iid -notmatch '^USB\\VID_') {
            # a CD / DVD drive (built-in, or the drive inside a USB one): Windows' CD-ROM device class - from the
            # event (a refused drive's own record has no class: it was never installed), else its compatible ids
            $v = Try-Get { Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Enum\' + $iid) -ErrorAction Stop }
            if (-not $v) { continue }
            $isCd = [string]$clsOf[$iid] -eq $DcCdClass -or [string]$v.ClassGUID -eq $DcCdClass -or
                    [bool](@($v.CompatibleIDs | ForEach-Object { [string]$_ }) | Where-Object { $_ -match '\\CdRom$' -or $_ -eq 'GenCdRom' })
            if (-not $isCd) { continue }
            $nm = $(if ($v.FriendlyName) { [string]$v.FriendlyName } else { [string]$v.DeviceDesc })
            if ($nm.Contains(';')) { $nm = $nm.Substring($nm.LastIndexOf(';') + 1) }
            if (-not $nm.Trim()) { $nm = 'CD or DVD drive' }
            [void]$out.Add([ordered]@{ iid = $iid; vid = $null; pid = $null; serial = $null; name = $nm.Trim(); kind = 'optical'; state = 'blocked'; present = $true; ev = [long]$when[$iid] })
            continue
        }
        if ($iid -notmatch '^USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})(&[^\\]+)?\\([^\\]+)$') { continue }
        $vid = $Matches[1]; $pid_ = $Matches[2]; $mi = [bool]$Matches[3]; $inst = $Matches[4]
        $v = Try-Get { Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Enum\' + $iid) -ErrorAction Stop }
        $cids = @($(if ($v) { $v.CompatibleIDs }) | ForEach-Object { [string]$_ })
        $kind = $(if ($cids | Where-Object { $_ -like 'USB\Class_08*' }) { 'storage' }
                  elseif ($cids | Where-Object { $_ -like 'USB\MS_COMP_MTP*' -or $_ -like 'USB\Class_06*' }) { 'phone' } else { $null })
        if (-not $kind) { continue }
        $sn = $null
        if (-not $mi -and $inst -notmatch '^\d+&[0-9A-F]+&') { $sn = $inst }
        else {
            $par = [string]$refs[$iid]
            for ($up = 0; $up -lt 3 -and $par; $up++) {
                if ($par -match '^USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}\\([^\\&]+)$') { $sn = $Matches[1]; break }
                if ($par -notmatch '^USB\\VID_') { break }
                $par = ([string](Try-Get { (Get-PnpDeviceProperty -InstanceId $par -KeyName 'DEVPKEY_Device_Parent' -ErrorAction Stop).Data })).ToUpper()
            }
        }
        $nm = [string]$names[$vid + '|' + $pid_ + '|' + [string]$sn]
        if (-not $nm -and $v) { $nm = [string]$v.DeviceDesc; if ($nm.Contains(';')) { $nm = $nm.Substring($nm.LastIndexOf(';') + 1) } }
        if ($nm -match '^(MTP|MTP USB Device|USB Mass Storage Device|USB Device|USB Composite Device|Digital Still Camera)?$') { $nm = $(if ($kind -eq 'phone') { 'Phone or camera' } else { 'USB drive' }) }
        [void]$out.Add([ordered]@{ iid = $iid; vid = $vid; pid = $pid_; serial = $sn; name = $nm.Trim(); kind = $kind; state = 'blocked'; present = $true; ev = [long]$when[$iid] })
    }
    return ,@($out)
}

# Run by the event task (SYSTEM) after a refused drive (Kernel-PnP 402 / Security 6423), and from -Blocked:
# a drive the server allows by model / serial number is allowed now; any other one gets the notice
function Invoke-DcBlockedNotice {
    if (-not (Test-Admin)) { return }
    $St = Read-AcState
    $Dc = $St['dc_cfg']
    if (-not $Dc -or -not (Test-DcRefuses $Dc) -or [long]$St['pause_until'] -gt (Get-UnixNow)) { return }
    # first what Windows' events name (well under a second); else a full look, a few times: the task can
    # start before the device has settled (Get-DcDevices returns one array: assign it, then filter)
    $quick = Try-Get { Get-DcRefusedNow $St } @()
    $devs = @($quick | Where-Object { $_ })
    for ($i = 0; $i -lt 6 -and -not $devs.Count; $i++) {
        $all = Get-DcDevices
        $devs = @($all | Where-Object { $_.present -and $_.state -eq 'blocked' })
        if ($devs.Count) { break }
        Start-Sleep -Seconds 3
    }
    if (-not $devs.Count) { Write-Log 'Device control: a USB device was refused, but no refused device is plugged in now.'; return }
    # allowed by model / serial: write it at once (under the agent's lock, so no check-in runs meanwhile)
    if ((Resolve-DcLocal $Dc $St $devs) -and (Enter-AgentLock 60)) {
        try {
            $St2 = Read-AcState; $St2['dc_local'] = $St['dc_local']; $St2['dc_lkind'] = $St['dc_lkind']
            if (Set-DcMachine (Get-DcWant $Dc $St2) $St2) { Update-DcWindows; Write-Log 'Device control: an approved USB drive was allowed.' 'OK' }
            Save-AcState $St2
            $St = $St2
        } finally { Exit-AgentLock }
    }
    Show-DcBlockedNotices $St $Dc $devs
}

# Windows marks a refused device "install failed" (ConfigFlags 0x40) and from then on does not try it again
# when it is plugged in: no event, so no notice. Marked "reinstall" (0x20) instead, Windows tries it at the
# next plug-in, the policy refuses it, logs it, and the person gets the notice (agent 1.43.3). Only refused
# USB storage / phones; SYSTEM owns the Enum keys.
function Set-DcRetry($Devs) {
    foreach ($d in @($Devs)) {
        if (-not $d -or $d.state -ne 'blocked' -or [string]$d.iid -notmatch '^(USB|USBSTOR|SCSI|IDE)\\[^\\]+\\[^\\]+$') { continue }
        try {
            $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Enum\' + $d.iid, $true)
            if (-not $k) { continue }
            try {
                $old = [int]$k.GetValue('ConfigFlags', 0)
                $new = ($old -band (-bnot 0x40)) -bor 0x20
                if ($new -ne $old) { $k.SetValue('ConfigFlags', $new, [Microsoft.Win32.RegistryValueKind]::DWord) }
            } finally { $k.Close() }
        } catch { }
    }
}

# The notice for refused drives that are plugged in (each drive once an hour): from the event task,
# and from the check-in (agent 1.41.1) so it never depends on the event alone
function Show-DcBlockedNotices([hashtable]$St, $Dc, $Devs) {
    $local = ConvertTo-AcHash $St['dc_local']
    $cats = Get-DcCats $Dc
    $url = [string]$St['req_url']; $aid = [int]$St['req_asset']
    if ($St['notice_look']) { $Script:AcNoticeLook = $St['notice_look'] }; $Script:AcNoticeReq = $url
    $devs = @(@($Devs) | Where-Object { $_ -and $_.present -and $_.state -eq 'blocked' -and -not $local.ContainsKey([string]$_.iid) })
    if (-not $devs.Count) { return }
    Set-DcRetry $devs                    # the next plug-in is tried (and refused, and told) again
    $who = Get-SignedInUser
    if (-not $who) { Write-Log 'Device control: a USB device is refused; nobody is signed in to tell.'; return }
    $shown = ConvertTo-AcHash (Try-Get { Get-Content -LiteralPath $AcNoticeFile -Raw -ErrorAction Stop | ConvertFrom-Json })
    $now = Get-UnixNow
    foreach ($d in $devs) {
        $k = 'usb|' + $d.iid
        # a refusal Windows just logged (d.ev): a notice unless this plug-in was already told about (Windows logs
        # two events for one plug-in); otherwise (the check-in's look) once an hour
        if ($d.ev) {
            if ($shown.ContainsKey($k) -and [long]$shown[$k] -ge [long]$d.ev - 2) { continue }
            # at most 5 notices for one device in 5 minutes (a loose plug, someone trying again and again;
            # agent 1.43.2): five slots per device, each the time of a notice (plain numbers, like the rest of the file)
            $slots = @(0..4 | ForEach-Object { [long]$shown[('usbn|' + $d.iid + '|' + $_)] })
            if (@($slots | Where-Object { $now - $_ -lt 300 }).Count -ge 5) {
                $shown[$k] = [long]$d.ev
                Write-Log ('Device control: {0} was refused again - no notice, it had 5 in the last 5 minutes.' -f $(if ($d.name) { $d.name } else { 'a USB device' }))
                continue
            }
            $old = [long]($slots | Measure-Object -Minimum).Minimum
            $shown[('usbn|' + $d.iid + '|' + [array]::IndexOf($slots, $old))] = $now
        }
        elseif ($shown.ContainsKey($k) -and $now - [long]$shown[$k] -lt 3600) { continue }
        $shown[$k] = $now
        $cm = [string]$cats[(Get-DcCatOf ([string]$d.kind))]
        $link = $(if ($cm -eq 'approved' -and $d.vid -and $url -match '^https?://' -and $aid -gt 0) { Get-DcRequestLink $url $aid $who $d } else { $null })
        $nm = $(if ($d.name) { [string]$d.name } elseif ($d.kind -eq 'phone') { 'Phone or camera' } elseif ($d.kind -eq 'optical') { 'CD or DVD drive' } else { 'USB drive' })
        $txt = $(if ($cm -eq 'approved') { [string]$Dc.detail }
                 else { ('{0} cannot be used on this PC.' -f $(switch ([string]$d.kind) { 'phone' { 'Phones and cameras' } 'optical' { 'CD and DVD drives' } default { 'USB drives' } })) })
        if (Show-AcBlockedToast $who.sid $nm $link $txt -Stay) { Write-Log ('Device control: told {0} that the USB device {1} is blocked.' -f $who.name, $nm) 'OK' }
        else { Write-Log ('Device control: the notice about the USB device {0} could not be shown to {1}.' -f $nm, $who.name) 'WARN' }
    }
    try { Set-Content -LiteralPath $AcNoticeFile -Value ($shown | ConvertTo-Json -Compress) -Encoding UTF8 } catch { }
}

# ---------------------------------------------------- self-repair / integrity ---
#
# About once an hour (agent 1.35.0), as SYSTEM, the installed agent checks that it is still
# whole and puts back what is not: its scheduled tasks (missing, pointing elsewhere, or one of
# the two switched off), its folder's permissions (standard users must never be able to write
# there), and its own script (changed outside a signed update -> the publisher-signed copy is
# fetched again). What it found and repaired goes into the report (agent.health), where the
# server turns it into a device problem and a notification. Both tasks switched off = stopped
# on purpose (e.g. remove-controls.ps1 -StopAgent): reported, left alone.

function Get-AgentFileHash { return (Try-Get { (Get-FileHash -LiteralPath $Installed -Algorithm SHA256 -ErrorAction Stop).Hash }) }

# Accounts other than SYSTEM / Administrators / TrustedInstaller that may change the folder or agent.ps1
# (any group or single user account), and whether the owner is someone else. Such an account could
# change the script that runs as SYSTEM.
function Get-AgentAclProblems {
    $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    # WriteData, AppendData, WriteEA, DeleteChild, WriteAttributes, Delete, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE
    $mask = 0x500D0156
    $sids = @(); $owner = $false
    foreach ($p in @($Cfg.Dir, $Installed)) {
        $acl = Try-Get { Get-Acl -LiteralPath $p -ErrorAction Stop }
        if (-not $acl) { continue }
        $o = [string](Try-Get { $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value })
        if ($o -and $trusted -notcontains $o) { $owner = $true }
        foreach ($r in @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))) {
            if ([string]$r.AccessControlType -ne 'Allow') { continue }
            $sid = [string]$r.IdentityReference.Value
            if ($trusted -notcontains $sid -and ([long][int]$r.FileSystemRights -band $mask) -and $sids -notcontains $sid) { $sids += $sid }
        }
    }
    return @{ sids = $sids; owner = $owner }
}

# $true when only SYSTEM / Administrators may change the agent folder and agent.ps1
function Test-AgentAcl {
    $p = Get-AgentAclProblems
    return (-not $p.owner -and $p.sids.Count -eq 0)
}

function Test-AgentTasks {
    $out = [ordered]@{}; $bad = @(); $off = @()
    foreach ($n in @($Cfg.TaskName, ($Cfg.TaskName + ' - check-in'))) {
        $t = Try-Get { Get-ScheduledTask -TaskName $n -ErrorAction Stop }
        if (-not $t) { $out[$n] = 'missing'; $bad += $n; continue }
        $acts = (@($t.Actions) | ForEach-Object { [string]$_.Execute + ' ' + [string]$_.Arguments }) -join ' '
        $who = [string]$t.Principal.UserId
        if ($acts -notlike ('*' + $Installed + '*') -or ($who -and @('SYSTEM', 'S-1-5-18', 'NT AUTHORITY\SYSTEM') -notcontains $who)) { $out[$n] = 'changed'; $bad += $n; continue }
        if ([string]$t.State -eq 'Disabled') { $out[$n] = 'disabled'; $off += $n } else { $out[$n] = 'ok' }
    }
    return @{ state = $out; bad = $bad; off = $off }
}

function Add-HealthEvent([hashtable]$H, [string]$Code, [string]$Text) {
    $list = @($H['events'] | Where-Object { $_ -and ((Get-UnixNow) - [long]$_.at) -lt 7 * 86400 })
    $list += [ordered]@{ code = $Code; text = $Text; at = (Get-UnixNow) }
    $H['events'] = @($list | Select-Object -Last 20)
    Write-Log ('Self-check: ' + $Text) 'WARN'
}

function Invoke-AgentHealth([switch]$Force) {
    $self = $(if ($Script:AgentSelf) { $Script:AgentSelf } else { $PSCommandPath })
    if (-not (Test-Admin) -or $self -ne $Installed) { return }
    $st = Read-State
    $h = ConvertTo-AcHash $st['health']
    if (-not $Force -and $h['at'] -and ((Get-UnixNow) - [long]$h['at']) -lt 3300) { return }
    $h['at'] = Get-UnixNow

    # 1. scheduled tasks
    $t = Test-AgentTasks
    if ($t.bad.Count) {
        try { Register-AgentTask; Add-HealthEvent $h 'tasks_repaired' ('scheduled task(s) {0} were {1} - registered again' -f ($t.bad -join ', '), ((@($t.bad | ForEach-Object { $t.state[$_] }) | Select-Object -Unique) -join '/')) }
        catch { Add-HealthEvent $h 'tasks_failed' ('scheduled task(s) {0} are {1} and could not be registered again: {2}' -f ($t.bad -join ', '), ((@($t.bad | ForEach-Object { $t.state[$_] }) | Select-Object -Unique) -join '/'), (Get-InnerMessage $_)) }
    }
    if ($t.off.Count -eq 1) {
        try { Enable-ScheduledTask -TaskName $t.off[0] -ErrorAction Stop | Out-Null; Add-HealthEvent $h 'tasks_repaired' ('scheduled task "{0}" was switched off - switched on again' -f $t.off[0]) } catch { }
    } elseif ($t.off.Count -ge 2) { $h['stopped'] = $true } else { $h.Remove('stopped') }
    $h['tasks'] = (Test-AgentTasks).state

    # 2. folder permissions
    $ap = Get-AgentAclProblems
    if (-not $ap.owner -and $ap.sids.Count -eq 0) { $h['acl'] = 'ok' }
    else {
        $who = @($ap.sids | ForEach-Object { $s = $_; $n = Try-Get { ([Security.Principal.SecurityIdentifier]$s).Translate([Security.Principal.NTAccount]).Value }; if ($n) { $n } else { $s } })
        if ($ap.owner) { $who += 'the folder owner' }
        & icacls.exe $Cfg.Dir /setowner '*S-1-5-32-544' /C /Q 2>&1 | Out-Null
        & icacls.exe $Cfg.Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /C /Q 2>&1 | Out-Null
        foreach ($s in @($ap.sids) + @('S-1-5-32-545', 'S-1-1-0', 'S-1-5-11', 'S-1-5-4')) { & icacls.exe $Cfg.Dir /remove:g ('*' + $s) /C /Q 2>&1 | Out-Null }
        & icacls.exe $Installed /setowner '*S-1-5-32-544' /C /Q 2>&1 | Out-Null
        & icacls.exe $Installed /reset /C /Q 2>&1 | Out-Null
        try { Set-LogAccess } catch { }
        if (Test-AgentAcl) { $h['acl'] = 'repaired'; Add-HealthEvent $h 'acl_repaired' ('other accounts could change the agent folder ({0}) - permissions reset to SYSTEM and Administrators only' -f ($who -join ', ')) }
        else { $h['acl'] = 'failed'; Add-HealthEvent $h 'acl_failed' ('other accounts can change the agent folder ({0}) and the permissions could not be reset' -f ($who -join ', ')) }
    }

    # 3. the agent's own script: changed outside a signed update -> the publisher-signed copy again
    $hash = Get-AgentFileHash
    if (-not $st['agent_hash']) { Save-State @{ agent_hash = $hash }; $h['file'] = 'ok' }
    elseif ($hash -and $hash -ne [string]$st['agent_hash']) {
        $fixed = $false
        if ($Script:Base) {
            try {
                $text = Get-ServerScript -AllowSame
                Set-Content -Path ($Installed + '.new') -Value $text -Encoding UTF8
                Move-Item -Path ($Installed + '.new') -Destination $Installed -Force
                Save-State @{ agent_hash = (Get-AgentFileHash) }
                $fixed = $true
            } catch { Remove-Item -Path ($Installed + '.new') -Force -ErrorAction SilentlyContinue }
        }
        if ($fixed) { $h['file'] = 'repaired'; Add-HealthEvent $h 'agent_modified' 'the agent script was changed outside a signed update - replaced with the publisher-signed copy' }
        else { $h['file'] = 'modified'; Add-HealthEvent $h 'agent_modified' 'the agent script was changed outside a signed update and could not be replaced yet (no server or no signed copy)' }
    } else { $h['file'] = 'ok' }
    Save-State @{ health = $h }
}

# ---------------------------------------------------------- network use ---
#
# The server's network settings for this PC (signed): check-in interval, low-priority
# marking (DSCP 8 / CS1, so routers that honour it put calls first) and a speed cap for
# agent traffic and winget downloads. Set as Windows QoS policies named "ITInvAgent ...",
# changed only when the settings or the server's address change.

function Set-AgentNetwork($H) {
    if (-not $H.net_json) { return }
    if ([string]$H.net_sig -ne (Get-HmacHex (Get-SignKey) ([string]$H.net_json))) { Write-Log 'Network settings ignored: the signature does not match.' 'WARN'; return }
    $n = ConvertFrom-Json ([string]$H.net_json)
    $st = Read-State
    if ([int]$st['net_checkin'] -ne [int]$n.checkin_minutes) { Save-State @{ net_checkin = [int]$n.checkin_minutes } }
    if (-not (Test-Admin)) { return }
    $dscp = [bool]$n.dscp
    $cap  = [int]$n.cap_kbps
    $ips = New-Object System.Collections.ArrayList
    foreach ($b in (Get-ServerList)) {
        $hn = Try-Get { ([uri]$b).Host }
        if (-not $hn) { continue }
        foreach ($a in @(Try-Get { [Net.Dns]::GetHostAddresses($hn) } @())) {
            if ([Net.IPAddress]::IsLoopback($a)) { continue }
            $t = [string]$a
            if (-not $ips.Contains($t) -and $ips.Count -lt 6) { [void]$ips.Add($t) }
        }
    }
    $key = '{0}|{1}|{2}' -f $dscp, $cap, (@($ips | Sort-Object) -join ',')
    if ([string]$st['qos_key'] -eq $key) { return }
    $status = 'ok'
    try {
        foreach ($q in @(Get-NetQosPolicy -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'ITInvAgent*' })) {
            Remove-NetQosPolicy -Name $q.Name -Confirm:$false -ErrorAction SilentlyContinue
        }
        $nla = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\QoS'
        if ($dscp -or $cap -gt 0) {
            $act = @{}
            if ($dscp) { $act['DSCPAction'] = 8 }
            if ($cap -gt 0) { $act['ThrottleRateActionBitsPerSecond'] = [uint64]$cap * 1000 }
            $i = 0
            foreach ($ip in $ips) {
                $i++
                $pfx = $(if ($ip -match ':') { $ip + '/128' } else { $ip + '/32' })
                [void](New-NetQosPolicy -Name ('ITInvAgent server {0}' -f $i) -AppPathNameMatchCondition 'powershell.exe' -IPDstPrefixMatchCondition $pfx @act -ErrorAction Stop)
            }
            foreach ($app in @('winget.exe', 'WindowsPackageManagerServer.exe')) {
                [void](New-NetQosPolicy -Name ('ITInvAgent ' + $app) -AppPathNameMatchCondition $app @act -ErrorAction Stop)
            }
            # marking on a PC outside a domain needs Windows to use QoS on every network
            if ($dscp -and -not (Test-Path -LiteralPath $nla)) { [void](New-Item -Path $nla -Force) }
            if ($dscp -and [string](Try-Get { (Get-ItemProperty -LiteralPath $nla -ErrorAction Stop).'Do not use NLA' }) -ne '1') {
                Set-ItemProperty -LiteralPath $nla -Name 'Do not use NLA' -Value '1' -Type String
                Save-State @{ qos_nla_by_us = $true }
            }
            $status = ('ok: ' + (@($(if ($dscp) { 'low priority (DSCP 8)' }), $(if ($cap -gt 0) { 'cap ' + $cap + ' kbit/s' })) | Where-Object { $_ }) -join ', ')
        } else {
            $status = 'ok: off'
        }
        if (-not $dscp -and $st['qos_nla_by_us']) {
            Remove-ItemProperty -LiteralPath $nla -Name 'Do not use NLA' -ErrorAction SilentlyContinue
            Save-State @{ qos_nla_by_us = $false }
        }
        Write-Log ('Network use: {0}.' -f $status) 'OK'
    } catch {
        $status = 'error: ' + (Get-InnerMessage $_)
        Write-Log ('Network use could not be set: {0}' -f (Get-InnerMessage $_)) 'WARN'
        $key = ''                                                     # try again next time
    }
    Save-State @{ qos_key = $key; qos_status = $status }
}

# ------------------------------------------------------------ live channel ---
#
# "Check in now" (agent 1.21.0): one quiet WebSocket to the server's relay through 443.
# The server only ever sends {"t":"wake","d":<seconds to wait>}; the listener then starts
# the normal check-in, which fetches and checks everything as before. Keep-alives every
# few minutes (a few bytes). A PC with the channel off runs no listener at all.

$LiveFile = Join-Path $Cfg.Dir 'live.json'

# The signed live block from the last hello (hello-cache.json), or $null
function Get-LiveConfig {
    $c = Read-HelloCache
    if (-not $c -or -not $c.parts -or -not $c.parts.live -or -not $c.parts.live.live_json) { return $null }
    $j = [string]$c.parts.live.live_json
    if ([string]$c.parts.live.live_sig -ne (Get-HmacHex (Get-SignKey) $j)) { return $null }
    $L = Try-Get { $j | ConvertFrom-Json }
    if (-not $L -or -not $L.url -or -not $L.ticket) { return $null }
    $parts = ([string]$L.ticket).Split('.')
    if ($parts.Count -ne 3 -or [long]$parts[1] -lt (Get-UnixNow)) { return $null }      # expired: the next check-in brings a new one
    return $L
}

# Written by the listener every minute while connected: {at, poll}. $null when not connected.
function Get-LiveHeartbeat {
    $o = Try-Get { Get-Content -LiteralPath $LiveFile -Raw -ErrorAction Stop | ConvertFrom-Json }
    if (-not $o -or -not $o.at) { return $null }
    $age = ((Get-Date) - [datetime]$o.at).TotalMinutes
    if ($age -lt 0 -or $age -gt 3) { return $null }
    return $o
}

# The listener's scheduled task follows the server: there while the channel is on, gone when off
function Set-LiveTask($H) {
    if (-not (Test-Admin) -or $PSCommandPath -ne $Installed) { return }
    $on = [bool]$H.live_json
    $st = Read-State
    $tn = $Cfg.TaskName + ' - live'
    if ($on -and -not $st['live_task']) {
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
            -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Listen -Quiet' -f $Installed)
        $t1 = New-ScheduledTaskTrigger -AtStartup
        $t1.Delay = 'PT2M'
        $t2 = New-ScheduledTaskTrigger -Daily -At '00:00'
        $t2.Repetition = (New-ScheduledTaskTrigger -Once -At '00:00' -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Hours 24)).Repetition
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -Priority 7
        Register-ScheduledTask -TaskName $tn -Action $action -Trigger @($t1, $t2) -Principal $principal -Settings $settings `
            -Description ('Keeps a quiet connection to {0} so changes reach this PC within seconds. Remove: {1} -Uninstall' -f $Cfg.Org, $Installed) `
            -Force | Out-Null
        Try-Get { Start-ScheduledTask -TaskName $tn -ErrorAction Stop } | Out-Null
        Save-State @{ live_task = $true }
        Write-Log ('Scheduled task "{0}": the live channel is on.' -f $tn) 'OK'
    } elseif (-not $on -and $st['live_task']) {
        Try-Get { Stop-ScheduledTask -TaskName $tn -ErrorAction Stop } | Out-Null
        Try-Get { Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction Stop } | Out-Null
        Remove-Item -LiteralPath $LiveFile -Force -ErrorAction SilentlyContinue
        Save-State @{ live_task = $false }
        Write-Log 'The live channel is off on the server: its scheduled task is removed.' 'OK'
    }
}

# A check-in in its own process (the listener stays light); not twice within 20 seconds.
# $false = too soon: the caller keeps the wake and tries again (1.27.0: it was dropped before)
function Start-WakeCheckIn {
    if ($Script:LastWake -and ((Get-Date) - $Script:LastWake).TotalSeconds -lt 20) { return $false }
    $Script:LastWake = Get-Date
    $script = $(if ($PSCommandPath) { $PSCommandPath } else { $Installed })
    Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden `
        -ArgumentList ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -CheckIn -Wake -Quiet' -f $script) | Out-Null
    return $true
}

# One connection, until it drops. Returns $true when it was connected for a while.
function Connect-Live($L) {
    $ws = New-Object System.Net.WebSockets.ClientWebSocket
    $ws.Options.SetRequestHeader('X-Live-Ticket', [string]$L.ticket)
    $ws.Options.KeepAliveInterval = [TimeSpan]::FromSeconds([Math]::Max(30, [int]$L.ping))
    try {
        $px = [Net.WebRequest]::DefaultWebProxy
        if ($px) { $px.Credentials = [Net.CredentialCache]::DefaultNetworkCredentials; $ws.Options.Proxy = $px }
    } catch { }
    $none = [Threading.CancellationToken]::None
    $began = Get-Date
    try {
        $t = $ws.ConnectAsync([Uri]([string]$L.url), $none)
        if (-not $t.Wait(20000) -or $ws.State -ne 'Open') { throw 'no answer' }
    } catch {
        if (-not $Script:LiveWarned) { Write-Log ('Live channel: could not connect to {0} ({1}); retrying in the background.' -f $L.url, (Get-InnerMessage $_)) 'WARN'; $Script:LiveWarned = $true }
        try { $ws.Dispose() } catch { }
        return $false
    }
    $Script:LiveWarned = $false
    Write-Log ('Live channel: connected to {0}.' -f $L.url) 'OK'
    $buf = New-Object byte[] 4096
    $seg = New-Object 'ArraySegment[byte]' -ArgumentList @(, $buf)
    $recv = $null; $wakeAt = $null; $beat = [datetime]::MinValue
    try {
        while ($ws.State -eq 'Open') {
            if ($null -eq $recv) { $recv = $ws.ReceiveAsync($seg, $none) }
            $wait = 30000
            if ($Script:Con) { $wait = 300 }                                    # a console session: look after it often
            if ($wakeAt) { $wait = [Math]::Max(0, [Math]::Min($wait, [int]($wakeAt - (Get-Date)).TotalMilliseconds)) }
            if ($recv.Wait($wait)) {
                $res = $recv.Result; $recv = $null
                if ($res.MessageType -eq [Net.WebSockets.WebSocketMessageType]::Close) { break }
                if ($res.MessageType -eq [Net.WebSockets.WebSocketMessageType]::Text -and $res.Count -gt 0) {
                    $m = Try-Get { [Text.Encoding]::UTF8.GetString($buf, 0, $res.Count) | ConvertFrom-Json }
                    if ($m -and [string]$m.t -eq 'wake') {
                        $d = [Math]::Max(0, [Math]::Min(3600, [int]$m.d))
                        $at = (Get-Date).AddSeconds($d)
                        if (-not $wakeAt -or $at -lt $wakeAt) { $wakeAt = $at }
                    } elseif ($m -and $m.d -and $m.s) {
                        try { Invoke-ConsoleOrder ([string]$m.d) ([string]$m.s) } catch { Write-Log ('Console: {0}' -f (Get-InnerMessage $_)) 'WARN' }
                    }
                }
            }
            if ($wakeAt -and (Get-Date) -ge $wakeAt) {
                if (Start-WakeCheckIn) { $wakeAt = $null } else { $wakeAt = $Script:LastWake.AddSeconds(21) }
            }
            if ($Script:Con) { try { Step-Console } catch { Write-Log ('Console: {0}' -f (Get-InnerMessage $_)) 'WARN' } }
            if (((Get-Date) - $beat).TotalSeconds -ge 60) {
                $beat = Get-Date
                try { Set-Content -LiteralPath $LiveFile -Value (@{ at = $beat.ToString('s'); poll = [int]$L.poll } | ConvertTo-Json -Compress) -Encoding UTF8 } catch { }
                # new code (a self-update), a channel switched off or a new ticket: start over
                if ((Test-LiveRestart) -or -not (Get-LiveConfig) -or [string](Get-LiveConfig).ticket -ne [string]$L.ticket) { break }
            }
        }
    } catch {
        Write-Log ('Live channel: the connection dropped ({0}).' -f (Get-InnerMessage $_)) 'WARN'
    } finally {
        if ($wakeAt) {                                                      # a wake still waiting
            if (-not (Start-WakeCheckIn)) { Start-Sleep -Seconds 21; $null = Start-WakeCheckIn }
        }
        if ($Script:Con) { Close-ConsoleSession 'the connection to the server ended' }
        try { if ($ws.State -eq 'Open') { [void]$ws.CloseAsync([Net.WebSockets.WebSocketCloseStatus]::NormalClosure, 'bye', $none).Wait(3000) } } catch { }
        try { $ws.Dispose() } catch { }
        Remove-Item -LiteralPath $LiveFile -Force -ErrorAction SilentlyContinue
    }
    return (((Get-Date) - $began).TotalMinutes -ge 2)
}

# The listener's own code changed (self-update) or it has run a day: exit, the task starts it again
function Test-LiveRestart {
    $now = Try-Get { (Get-Item -LiteralPath $Script:LiveSelf).LastWriteTimeUtc }
    return ($now -ne $Script:LiveStamp) -or (((Get-Date) - $Script:LiveStarted).TotalHours -ge 24)
}

function Invoke-Listen {
    if (-not (Get-DeviceKey)) { return }
    $mx = New-Object Threading.Mutex($false, 'Global\it-inventory-agent-live')
    try { if (-not $mx.WaitOne(0)) { return } } catch [Threading.AbandonedMutexException] { }
    $Script:LiveSelf    = $(if ($PSCommandPath) { $PSCommandPath } else { $Installed })
    $Script:LiveStamp   = Try-Get { (Get-Item -LiteralPath $Script:LiveSelf).LastWriteTimeUtc }
    $Script:LiveStarted = Get-Date
    $hc = Read-HelloCache
    if ($hc -and $hc.base) { $Script:Base = [string]$hc.base }                   # where console output goes
    $backoff = 5
    try {
        while (-not (Test-LiveRestart)) {
            $L = Get-LiveConfig
            if (-not $L) { return }                                     # channel off, or no ticket yet: the next check-in sorts it out
            if (Connect-Live $L) { $backoff = 5 } else { $backoff = [Math]::Min(600, $backoff * 2) }
            if (Test-LiveRestart) { break }
            Start-Sleep -Seconds ($backoff + (Get-Random -Minimum 0 -Maximum $backoff))   # no reconnect storm after an outage
        }
    } finally { try { $mx.ReleaseMutex() } catch { } }
}

# ------------------------------------------------------------ web control ---
#
# Agent 1.48.0. A Web control policy sends the categories and sites to block and browser options
# (the signed "web" block, includes/web_control.php). The check-in (Invoke-WebControl) applies the
# browser options, downloads the filter program (Blocky) and the category lists from the inventory -
# each checked against the sha256 in the signed block - writes what the filter should do
# (webctl-want.json) and keeps the guard task "<Task> - web filter" in place.
# The guard (agent.ps1 -WebGuard, SYSTEM) runs the filter on 127.0.0.1 or 127.0.0.2 and one Windows
# DNS routing rule (NRPT ".") that sends every name to it. The filter forwards to the DNS the PC would
# use anyway (the VPN's while connected; each connection's own domain to that connection's DNS). On a
# network or VPN change it starts a new filter on the other address and moves the rule once that one
# answers, so lookups never stop. When the filter stops answering the rule goes at once: the PC fails
# open, never offline. An application control pause (or emergency notice) lifts web filtering too.
# Agent 1.49.0: the blocked-sites log. The guard reads the filter's output through a pipe (never a
# file) and keeps only BLOCKED lookups: per site, category, hour and signed-in person, a count with the
# first and last time. Every other lookup is dropped as it is read and never stored. The counts go to
# the inventory with the report, in batches (at most every 10 minutes).

$WebDir         = Join-Path $Cfg.Dir 'webctl'
$WebStateFile   = Join-Path $Cfg.Dir 'webctl-state.json'    # check-in: browser values it replaced, what it applied
$WebWantFile    = Join-Path $Cfg.Dir 'webctl-want.json'     # check-in -> guard: filter, lists
$WebStatusFile  = Join-Path $Cfg.Dir 'webctl-status.json'   # guard -> reports: what the filter does now
$WebReportFile  = Join-Path $Cfg.Dir 'webctl-report.json'   # what was last reported, and when
$WebSeenFile    = Join-Path $Cfg.Dir 'webctl-blocked.json'  # guard: blocked-site counts not sent yet (nothing else)
$WebSeenMax     = 2000                                        # counts kept on the PC while the inventory cannot be reached
$WebSeenBatch   = 300                                         # counts per report
$WebNrptComment = 'IT Inventory web filter'
$WebSlots       = @('127.0.0.1', '127.0.0.2')
$WebProbe       = 'filter-check.itinv-agent.internal'         # the filter answers it itself (blocked: 0.0.0.0)
# Browser options (machine policies Chrome, Edge and Firefox read): key, value, type, data
$WebBrowserValues = @{
    doh_off     = @(@('SOFTWARE\Policies\Google\Chrome', 'DnsOverHttpsMode', 'String', 'off'), @('SOFTWARE\Policies\Microsoft\Edge', 'DnsOverHttpsMode', 'String', 'off'),
                    @('SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS', 'Enabled', 'DWord', 0), @('SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS', 'Locked', 'DWord', 1))
    safesearch  = @(@('SOFTWARE\Policies\Google\Chrome', 'ForceGoogleSafeSearch', 'DWord', 1), @('SOFTWARE\Policies\Microsoft\Edge', 'ForceGoogleSafeSearch', 'DWord', 1),
                    @('SOFTWARE\Policies\Microsoft\Edge', 'ForceBingSafeSearch', 'DWord', 2))
    youtube     = @(@('SOFTWARE\Policies\Google\Chrome', 'ForceYouTubeRestrict', 'DWord', 1), @('SOFTWARE\Policies\Microsoft\Edge', 'ForceYouTubeRestrict', 'DWord', 1))
    private_off = @(@('SOFTWARE\Policies\Google\Chrome', 'IncognitoModeAvailability', 'DWord', 1), @('SOFTWARE\Policies\Microsoft\Edge', 'InPrivateModeAvailability', 'DWord', 1),
                    @('SOFTWARE\Policies\Mozilla\Firefox', 'DisablePrivateBrowsing', 'DWord', 1))
}

function Read-WebJson([string]$Path) { return (ConvertTo-AcHash (Try-Get { Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json })) }
function Save-WebJson([string]$Path, $H) {
    try { Set-Content -LiteralPath $Path -Value ($H | ConvertTo-Json -Depth 6 -Compress) -Encoding UTF8 } catch { Write-Log ('Web control: could not save {0}: {1}' -f $Path, $_) 'WARN' }
}
function Test-WebName([string]$N) { return ($N -match '^[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9])?$' -and $N.Contains('.')) }

# Browser options on / off; what a value was before it is put back when no policy wants it any more.
# Returns the options in force (key -> $true).
function Set-WebBrowser($Want, [hashtable]$St) {
    $hk = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $prev = ConvertTo-AcHash $St['br_prev']
    $done = @{}
    $wanted = @{}
    try {
        foreach ($k in @($WebBrowserValues.Keys)) {
            $on = [bool]($Want -and $Want.PSObject.Properties[$k] -and $Want.$k)
            if (-not $on) { continue }
            $ok = $true
            foreach ($v in $WebBrowserValues[$k]) {
                $key = 'HKLM\' + $v[0]; $id = $key + '|' + $v[1]
                $wanted[$id] = $true
                try {
                    $cur = Get-RegValue $hk $key $v[1]
                    if (-not $prev.ContainsKey($id)) { $prev[$id] = $cur }
                    if (-not $cur.exists -or [string]$cur.data -ne [string]$v[3]) { Set-RegValue $hk $key $v[1] $v[2] $v[3] }
                } catch { $ok = $false; Write-Log ('Web control: browser setting {0}: {1}' -f $id, (Get-InnerMessage $_)) 'WARN' }
            }
            if ($ok) { $done[$k] = $true }
        }
        foreach ($id in @($prev.Keys)) {
            if ($wanted[$id]) { continue }
            $p = ConvertTo-AcHash $prev[$id]; $kn = $id.Split('|')
            try {
                if ($p['exists']) { Set-RegValue $hk $kn[0] $kn[1] ([string]$p['type']) $p['data'] } else { Remove-RegValue $hk $kn[0] $kn[1] }
                $prev.Remove($id)
            } catch { Write-Log ('Web control: could not put back {0}: {1}' -f $id, (Get-InnerMessage $_)) 'WARN' }
        }
    } finally { $hk.Close() }
    $St['br_prev'] = $prev
    return $done
}

# Download one file of the web block (gzip from the server); kept only when its sha256 is the signed one
function Get-WebFile([hashtable]$Body, [string]$Sha, [string]$Out) {
    $r = Invoke-Server 'api/agent/webctl.php' 'POST' ($Body | ConvertTo-Json -Compress) $Script:Base 600
    $raw = Expand-Gzip ($r.RawContentStream.ToArray())
    if ((Get-Sha256HexBytes $raw) -ne $Sha.ToLower()) { Write-Log ('Web control: a downloaded file did not match its fingerprint ({0}) - not used.' -f [string]$Body.op) 'WARN'; return $false }
    [IO.File]::WriteAllBytes($Out + '.part', $raw)
    Move-Item -LiteralPath ($Out + '.part') -Destination $Out -Force
    return $true
}

# The filter program and lists of the signed block, on this PC and checked; writes webctl-want.json.
# Returns $null when the guard has what it needs, else a status for the report.
function Update-WebFiles($W, [hashtable]$St) {
    $ld = Join-Path $WebDir 'lists'
    foreach ($d in @($WebDir, $ld)) { if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null } }
    $sha = ([string]$W.filter.sha).ToLower()
    if ($sha -notmatch '^[0-9a-f]{64}$') { return @{ state = 'waiting'; message = 'The settings name no valid filter program.' } }
    $exe = Join-Path $WebDir ('blocky-' + $sha.Substring(0, 12) + '.exe')
    if ([string]$St['exe_ok'] -ne $exe -or -not (Test-Path -LiteralPath $exe)) {
        $have = (Test-Path -LiteralPath $exe) -and ((Try-Get { (Get-FileHash -LiteralPath $exe -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() }) -eq $sha)
        if (-not $have) {
            try { if (-not (Get-WebFile @{ op = 'filter' } $sha $exe)) { return @{ state = 'waiting'; message = 'The filter program did not match its fingerprint; trying again at the next check-in.' } } }
            catch { return @{ state = 'waiting'; message = ('Could not download the filter program: {0}' -f (Get-ErrorText $_).message) } }
            Write-Log ('Web control: filter {0} downloaded and checked.' -f [string]$W.filter.ver) 'OK'
        }
        $St['exe_ok'] = $exe
    }
    $lists = @(); $entries = 0; $missing = @()
    foreach ($l in @($W.lists | Where-Object { $_ })) {
        $k = [string]$l.k; $ls = ([string]$l.sha).ToLower()
        if ($k -notmatch '^[a-z0-9_]{1,40}$' -or $k -eq 'own' -or $ls -notmatch '^[0-9a-f]{64}$') { continue }
        $f = Join-Path $ld ($k + '-' + $ls.Substring(0, 16) + '.txt')
        if (-not (Test-Path -LiteralPath $f)) {
            try { if (-not (Get-WebFile @{ op = 'list'; k = $k } $ls $f)) { $missing += $k; continue } }
            catch { Write-Log ('Web control: list {0}: {1}' -f $k, (Get-ErrorText $_).message) 'WARN'; $missing += $k; continue }
        }
        $lists += @{ k = $k; file = $f }
        $entries += [int]$l.n
    }
    # IT's own sites (and the check name the guard asks the filter); allowed ones and the never-blocked
    $own = @($WebProbe) + @($W.block | Where-Object { Test-WebName ([string]$_) } | ForEach-Object { '*.' + [string]$_ })
    $allow = @(@($W.allow) + @($W.never) | Where-Object { Test-WebName ([string]$_) } | ForEach-Object { '*.' + [string]$_ } | Select-Object -Unique)
    if (-not $allow) { $allow = @('*.' + $WebProbe.Replace('filter-check.', 'allow-check.')) }
    Set-Content -LiteralPath (Join-Path $ld 'own.txt') -Value $own -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $ld 'allow.txt') -Value $allow -Encoding ASCII
    # files no longer used
    $keep = @{}; foreach ($x in $lists) { $keep[[string]$x.file] = $true }
    foreach ($f in @(Get-ChildItem -LiteralPath $ld -Filter '*-*.txt' -File -ErrorAction SilentlyContinue)) { if (-not $keep[$f.FullName]) { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue } }
    foreach ($f in @(Get-ChildItem -LiteralPath $WebDir -Filter 'blocky-*.exe' -File -ErrorAction SilentlyContinue)) { if ($f.FullName -ne $exe) { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue } }
    $want = [ordered]@{ exe = $exe; ver = [string]$W.filter.ver; lists = $lists; entries = $entries; issued = [long]$W.issued
                        own = (Get-Sha256Hex ($own -join "`n")); allow = (Get-Sha256Hex ($allow -join "`n")); missing = $missing }
    $text = $want | ConvertTo-Json -Depth 5 -Compress
    if ((Try-Get { Get-Content -LiteralPath $WebWantFile -Raw -ErrorAction Stop }) -ne $text) { Set-Content -LiteralPath $WebWantFile -Value $text -Encoding UTF8 -NoNewline }
    return $null
}

# The check-in part: browser options, files, the guard task, the report
function Invoke-WebControl {
    $h = $Script:Hello
    if (-not $h -or $h.auth -ne 'device' -or -not $h.web_json) { return }
    if ([string]$h.web_sig -ne (Get-HmacHex (Get-SignKey) ([string]$h.web_json))) { Write-Log 'Web control: the settings were ignored - the signature does not match.' 'WARN'; return }
    if (-not (Test-Admin)) { return }
    $W  = ConvertFrom-Json ([string]$h.web_json)
    $St = Read-WebJson $WebStateFile
    if ([long]$W.issued -gt 0 -and [long]$W.issued -lt [long]$St['issued']) { Write-Log 'Web control: an older settings block was refused.' 'WARN'; return }
    $St['issued'] = [long]$W.issued
    # paused on this PC from the inventory (agent 1.51.0): the guard stops filtering until then and
    # starts again by itself when the time is up (browser settings stay)
    $wp = [long]$W.pause; $wn = Get-UnixNow
    if ($wp -gt $wn -and $wp -ne [long]$St['pause_until']) { Write-Log ('Web control: paused from the inventory until {0}.' -f (ConvertFrom-UnixTime $wp)) 'WARN' }
    elseif ($wp -le $wn -and [long]$St['pause_until'] -gt $wn) { Write-Log 'Web control: resumed from the inventory.' 'OK' }
    $St['pause_until'] = $wp
    $bro = @{}
    try { $bro = Set-WebBrowser $W.browser $St } catch { Write-Log ('Web control: browser settings: {0}' -f (Get-InnerMessage $_)) 'WARN' }
    $St['browser'] = $bro
    $note = $null
    if (-not $W.on) {
        if ($St['on'] -or (Test-Path -LiteralPath $WebWantFile)) { Remove-WebFilter; Write-Log 'Web control: no policy blocks sites on this PC any more - the filter is removed.' 'OK' }
        $St['on'] = $false
        Save-WebJson $WebStatusFile @{ state = $(if ($bro.Count) { 'browser' } else { 'off' }); at = (Get-UnixNow) }
    } elseif (-not $W.filter) {
        $note = @{ state = 'waiting'; message = 'The inventory has not downloaded the filter program yet.' }
    } else {
        $note = Update-WebFiles $W $St
        if (-not $note) {
            if (-not $St['on']) { Write-Log 'Web control: on - the filter starts now.' 'OK' }
            $St['on'] = $true
            Set-WebGuardTask $true
        }
    }
    if ($note) { $note['at'] = Get-UnixNow; Save-WebJson $WebStatusFile $note }
    Save-WebJson $WebStateFile $St
    Send-WebReport
}

# Report what the filter does now, when it changed (or every 6 hours); at most once a minute.
# The guard adds blocked-site counts ($Blocked); $Script:WebSent is $true when the server took them.
function Send-WebReport([switch]$Force, $Blocked = $null) {
    $Script:WebSent = $false
    if (-not $Script:Base) { return }
    $s = Read-WebJson $WebStatusFile
    if (-not $s['state']) { return }
    $st = Read-WebJson $WebStateFile
    $want = Read-WebJson $WebWantFile
    $rep = [ordered]@{ state = [string]$s['state']; message = [string]$s['message']; filter = [string]$want['ver']; issued = [long]$st['issued']
                       entries = $(if ($s['state'] -eq 'running') { [int]$want['entries'] } else { 0 }); upstreams = @($s['up']); vpn = @($s['vpn'])
                       switched = [long]$s['switched']; browser = (ConvertTo-AcHash $st['browser']) }
    $hash = Get-Sha256Hex ($rep | ConvertTo-Json -Depth 4 -Compress)
    $last = Read-WebJson $WebReportFile
    $age = (Get-UnixNow) - [long]$last['at']
    if (-not $Force -and -not $Blocked -and $hash -eq [string]$last['hash'] -and $age -lt 6 * 3600) { return }
    if ($age -lt 60 -and $age -ge 0) { return }
    $body = @{ op = 'report'; state = $rep }
    if ($Blocked) { $body['blocked'] = @($Blocked) }
    try {
        $r = (Invoke-Server 'api/agent/webctl.php' 'POST' ($body | ConvertTo-Json -Depth 5 -Compress) $Script:Base 30).Content | ConvertFrom-Json
        if ($r.ok) { Save-WebJson $WebReportFile @{ hash = $hash; at = (Get-UnixNow) }; $Script:WebSent = [bool]$Blocked }
    } catch {
        $e = Get-ErrorText $_
        if ([string]$e.message -notmatch 'Too soon') { Write-Log ('Web control: the report could not be sent: {0}' -f $e.message) 'WARN' }
    }
}

# ---- the blocked-sites log (agent 1.49.0)

# Reads the filter's output on its own threads. A line is either a lookup ("query resolved") or the
# filter's own message: a lookup that was not blocked is dropped at once; a blocked one only adds to
# a count (site + category -> n, first, last). The last few messages are kept to tell why a filter
# stopped. Never more than $Max sites; nothing is written anywhere.
$WebLogCode = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;
public class ItInvWebLog {
    public const int Max = 3000;
    readonly object lk = new object();
    Dictionary<string, long[]> agg = new Dictionary<string, long[]>(StringComparer.Ordinal);
    readonly Queue<string> tail = new Queue<string>();
    public long Dropped;
    public ItInvWebLog(Process p) { Begin(p.StandardOutput); Begin(p.StandardError); }
    void Begin(StreamReader r) {
        Thread t = new Thread(delegate () { try { string l; while ((l = r.ReadLine()) != null) Line(l); } catch { } });
        t.IsBackground = true; t.Priority = ThreadPriority.BelowNormal; t.Start();
    }
    static long Now() { return (DateTime.UtcNow.Ticks - 621355968000000000L) / TimeSpan.TicksPerSecond; }
    static string Field(string l, string name) {
        string k = "\"" + name + "\":\"";
        int i = l.IndexOf(k, StringComparison.Ordinal);
        if (i < 0) return null;
        i += k.Length;
        int j = l.IndexOf('"', i);
        return j < 0 ? null : l.Substring(i, j - i);
    }
    public void Line(string l) {
        if (l.IndexOf("\"msg\":\"query resolved\"", StringComparison.Ordinal) >= 0) {
            if (l.IndexOf("\"response_type\":\"BLOCKED\"", StringComparison.Ordinal) < 0) return;
            string q = Field(l, "question_name"), why = Field(l, "response_reason");
            if (q == null || why == null) return;
            q = q.TrimEnd('.').ToLowerInvariant();
            if (q.Length < 3 || q.Length > 253 || q.IndexOf('.') < 0 || q.EndsWith(".itinv-agent.internal", StringComparison.Ordinal)) return;
            foreach (char c in q) if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_')) return;
            int a = why.IndexOf('('), b = a + 1;
            if (a < 0) return;
            while (b < why.Length && ((why[b] >= 'a' && why[b] <= 'z') || (why[b] >= '0' && why[b] <= '9') || why[b] == '_')) b++;
            if (b - a - 1 < 1 || b - a - 1 > 40) return;
            string key = q + "\t" + why.Substring(a + 1, b - a - 1);
            long now = Now();
            lock (lk) {
                long[] v;
                if (agg.TryGetValue(key, out v)) { v[0]++; v[2] = now; }
                else if (agg.Count < Max) agg[key] = new long[] { 1, now, now };
                else Dropped++;
            }
            return;
        }
        if (l.IndexOf("\"level\":\"info\"", StringComparison.Ordinal) >= 0 || l.IndexOf("\"level\":\"debug\"", StringComparison.Ordinal) >= 0) return;
        lock (lk) { tail.Enqueue(l.Length > 300 ? l.Substring(0, 300) : l); while (tail.Count > 6) tail.Dequeue(); }
    }
    // "site <tab> category <tab> n <tab> first <tab> last" per counted site; the counts start again
    public string[] Drain() {
        Dictionary<string, long[]> d;
        lock (lk) { d = agg; agg = new Dictionary<string, long[]>(StringComparer.Ordinal); }
        List<string> o = new List<string>(d.Count);
        foreach (KeyValuePair<string, long[]> x in d) o.Add(x.Key + "\t" + x.Value[0] + "\t" + x.Value[1] + "\t" + x.Value[2]);
        return o.ToArray();
    }
    public string Tail() { lock (lk) { return string.Join(" ", tail.ToArray()); } }
}
'@

# The same reader in PowerShell, on a thread of its own (a runspace), for PCs where the compiled one
# cannot load (application control refusing the DLL Add-Type writes to a temp folder). Same rules.
$WebLogScript = {
    param($R, $S)
    $max = 3000
    try {
        while ($null -ne ($l = $R.ReadLine())) {
            if ($l.IndexOf('"msg":"query resolved"', [StringComparison]::Ordinal) -ge 0) {
                if ($l.IndexOf('"response_type":"BLOCKED"', [StringComparison]::Ordinal) -lt 0) { continue }
                if ($l -notmatch '"question_name":"([a-z0-9_.-]{3,254})"' ) { continue }
                $q = $Matches[1].TrimEnd('.')
                if ($q.IndexOf('.') -lt 0 -or $q.EndsWith('.itinv-agent.internal')) { continue }
                if ($l -notmatch '"response_reason":"BLOCKED \(([a-z0-9_]{1,40})') { continue }
                $k = $q + "`t" + $Matches[1]
                $now = [long][Math]::Floor(([DateTime]::UtcNow - [DateTime]'1970-01-01').TotalSeconds)
                [Threading.Monitor]::Enter($S.SyncRoot)
                try {
                    $v = $S.agg[$k]
                    if ($v) { $v[0]++; $v[2] = $now } elseif ($S.agg.Count -lt $max) { $S.agg[$k] = [long[]]@(1, $now, $now) } else { $S.dropped++ }
                } finally { [Threading.Monitor]::Exit($S.SyncRoot) }
                continue
            }
            if ($l.Contains('"level":"info"') -or $l.Contains('"level":"debug"')) { continue }
            [Threading.Monitor]::Enter($S.SyncRoot)
            try { [void]$S.tail.Add($(if ($l.Length -gt 300) { $l.Substring(0, 300) } else { $l })); while ($S.tail.Count -gt 6) { $S.tail.RemoveAt(0) } }
            finally { [Threading.Monitor]::Exit($S.SyncRoot) }
        }
    } catch { }
}
function New-WebLogRunspace($Proc) {
    # readers of filters that stopped: their thread has ended, free it
    $Script:WebLogRs = @(@($Script:WebLogRs) | Where-Object { $_ } | ForEach-Object { if ($_.Run.IsCompleted) { Try-Get { $_.Ps.Dispose() } | Out-Null } else { $_ } })
    $st = [hashtable]::Synchronized(@{ agg = @{}; tail = New-Object Collections.ArrayList; dropped = 0 })
    $ps = [powershell]::Create([Management.Automation.Runspaces.InitialSessionState]::CreateDefault2())
    [void]$ps.AddScript($WebLogScript.ToString()).AddArgument($Proc.StandardOutput).AddArgument($st)
    $o = [pscustomobject]@{ St = $st; Ps = $ps; Run = $ps.BeginInvoke(); Proc = $Proc }
    $Script:WebLogRs = @(@($Script:WebLogRs) | Where-Object { $_ }) + @($o)
    $o | Add-Member -MemberType ScriptMethod -Name Drain -Value {
        [Threading.Monitor]::Enter($this.St.SyncRoot)
        try { $d = $this.St.agg; $this.St.agg = @{} } finally { [Threading.Monitor]::Exit($this.St.SyncRoot) }
        $out = foreach ($k in @($d.Keys)) { $v = $d[$k]; $k + "`t" + $v[0] + "`t" + $v[1] + "`t" + $v[2] }
        return ,[string[]]@($out)
    }
    $o | Add-Member -MemberType ScriptMethod -Name Tail -Value {
        [Threading.Monitor]::Enter($this.St.SyncRoot)
        try { return ($this.St.tail.ToArray() -join ' ') } finally { [Threading.Monitor]::Exit($this.St.SyncRoot) }
    }
    return $o
}

# Which reader this PC uses: 'cs' (compiled), 'ps' (runspace), or $null (no log). Once per guard.
function Initialize-WebLog {
    if ('ItInvWebLog' -as [type]) { return 'cs' }
    try { Add-Type -TypeDefinition $WebLogCode -Language CSharp -ErrorAction Stop; return 'cs' }
    catch { $why = Get-InnerMessage $_ }
    try { $ps = [powershell]::Create(); [void]$ps.AddScript('1').Invoke(); $ps.Dispose(); return 'ps' }
    catch { Write-Log ('Web control: the blocked-sites log is off on this PC (no reader could start: {0}).' -f $why) 'WARN'; return $null }
}

# The signed-in person, looked up at most every 5 minutes
function Get-WebSeenUser {
    if (-not $Script:WebUserAt -or ((Get-Date) - $Script:WebUserAt).TotalMinutes -ge 5) {
        $u = Try-Get { Get-SignedInUser }
        $Script:WebUser = $(if ($u -and $u.name) { [string]$u.name } else { '' })
        $Script:WebUserAt = Get-Date
    }
    return $Script:WebUser
}

# The counts not sent yet: key "hour|site|category|person" -> @{ d; c; n; f; l; u }
function Read-WebSeen {
    $h = @{}
    $arr = Try-Get { ConvertFrom-Json ([string](Get-Content -LiteralPath $WebSeenFile -Raw -ErrorAction Stop)) }
    foreach ($x in @($arr)) {
        if (-not $x -or -not (Test-WebName ([string]$x.d))) { continue }
        $f = [long]$x.f
        $h[('{0}|{1}|{2}|{3}' -f [long]($f - $f % 3600), [string]$x.d, [string]$x.c, [string]$x.u)] = @{ d = [string]$x.d; c = [string]$x.c; n = [long]$x.n; f = $f; l = [long]$x.l; u = [string]$x.u }
    }
    return $h
}
function Save-WebSeen([hashtable]$Seen) {
    try {
        $j = $(if ($Seen.Count) { ConvertTo-Json -InputObject @($Seen.Values | Sort-Object { $_.f }) -Depth 3 -Compress } else { '[]' })
        Set-Content -LiteralPath ($WebSeenFile + '.part') -Value $j -Encoding UTF8 -NoNewline
        Move-Item -LiteralPath ($WebSeenFile + '.part') -Destination $WebSeenFile -Force
    } catch { Write-Log ('Web control: could not save the blocked-site counts: {0}' -f (Get-InnerMessage $_)) 'WARN' }
}

# Add what a filter's reader counted since the last time; $true when something was added
function Add-WebSeen([hashtable]$Seen, $Log) {
    if (-not $Log) { return $false }
    $lines = $Log.Drain()
    if (-not $lines.Count) { return $false }
    $u = Get-WebSeenUser
    foreach ($ln in $lines) {
        $p = $ln.Split("`t")
        if ($p.Count -ne 5) { continue }
        $f = [long]$p[3]
        $k = '{0}|{1}|{2}|{3}' -f [long]($f - $f % 3600), $p[0], $p[1], $u
        $x = $Seen[$k]
        if ($x) { $x.n += [long]$p[2]; if ([long]$p[4] -gt $x.l) { $x.l = [long]$p[4] } }
        else { $Seen[$k] = @{ d = $p[0]; c = $p[1]; n = [long]$p[2]; f = $f; l = [long]$p[4]; u = $u } }
    }
    # kept on the PC only while the inventory cannot be reached: a week at most, the newest $WebSeenMax
    $old = (Get-UnixNow) - 7 * 86400
    foreach ($k in @($Seen.Keys)) { if ($Seen[$k].l -lt $old) { $Seen.Remove($k) } }
    if ($Seen.Count -gt $WebSeenMax) { foreach ($k in @($Seen.Keys | Sort-Object { $Seen[$_].l } | Select-Object -First ($Seen.Count - $WebSeenMax))) { $Seen.Remove($k) } }
    return $true
}

# Send the oldest counts with the report: every 10 minutes, sooner when many are waiting
function Send-WebSeen([hashtable]$Seen) {
    if (-not $Seen.Count -or ($Script:WebSeenRetry -and (Get-Date) -lt $Script:WebSeenRetry)) { return }
    if ($Script:WebSeenSentAt -and ((Get-Date) - $Script:WebSeenSentAt).TotalMinutes -lt 10 -and $Seen.Count -lt 200) { return }
    $keys = @($Seen.Keys | Sort-Object { $Seen[$_].f } | Select-Object -First $WebSeenBatch)
    $batch = @(foreach ($k in $keys) { $x = $Seen[$k]; [ordered]@{ d = $x.d; c = $x.c; n = $x.n; f = $x.f; l = $x.l; u = $x.u } })
    try { Send-WebReport -Blocked $batch } catch { }
    if ($Script:WebSent) {
        foreach ($k in $keys) { $Seen.Remove($k) }
        Save-WebSeen $Seen
        $Script:WebSeenSentAt = Get-Date; $Script:WebSeenRetry = $null
    } else {
        $Script:WebSeenRetry = (Get-Date).AddMinutes(2)                    # too soon after another report, or no server: later
    }
}

# ---- the routing rule and the filter processes

function Get-WebRules { return @(Try-Get { Get-DnsClientNrptRule -ErrorAction Stop } | Where-Object { $_ -and $_.Comment -eq $WebNrptComment }) }
function Remove-WebRule {
    $r = Get-WebRules
    foreach ($x in $r) { Try-Get { Remove-DnsClientNrptRule -Name $x.Name -Force -ErrorAction Stop } | Out-Null }
    if ($r) { Try-Get { Clear-DnsClientCache } | Out-Null }
    return [bool]$r
}
# Point the rule at a filter; $null when Windows uses it, else why not
function Set-WebRule([string]$Slot) {
    $r = Get-WebRules
    foreach ($x in @($r | Select-Object -Skip 1)) { Try-Get { Remove-DnsClientNrptRule -Name $x.Name -Force -ErrorAction Stop } | Out-Null }
    if ($r) { if ((@($r[0].NameServers) -join ',') -ne $Slot) { Set-DnsClientNrptRule -Name $r[0].Name -NameServers $Slot -ErrorAction Stop } }
    else { Add-DnsClientNrptRule -Namespace '.' -NameServers $Slot -Comment $WebNrptComment -ErrorAction Stop | Out-Null }
    Try-Get { Clear-DnsClientCache } | Out-Null
    # Group Policy rules (DirectAccess, Always On VPN) make Windows ignore local ones
    $eff = @(Try-Get { Get-DnsClientNrptPolicy -ErrorAction Stop } | Where-Object { $_ -and [string]$_.Namespace -eq '.' })
    if (-not ($eff | Where-Object { @($_.NameServers) -contains $Slot })) { return 'Windows does not use the local DNS routing rule (DNS routing rules from Group Policy are in force on this PC).' }
    return $null
}
# Does the filter on this address answer (the check name -> 0.0.0.0)? Asked straight over UDP (agent
# 1.49.0): Resolve-DnsName -Server goes through the DNS routing rule while one is in force, so it would
# ask the filter the rule points at, not this one.
function Test-WebAnswer([string]$Slot) {
    $u = $null
    try {
        $id = Get-Random -Minimum 1 -Maximum 65535
        $q = New-Object Collections.Generic.List[byte]
        $q.AddRange([byte[]]@([byte]($id -shr 8), [byte]($id -band 255), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        foreach ($l in $WebProbe.Split('.')) { $q.Add([byte]$l.Length); $q.AddRange([Text.Encoding]::ASCII.GetBytes($l)) }
        $q.AddRange([byte[]]@(0, 0, 1, 0, 1))
        $u = New-Object Net.Sockets.UdpClient
        $u.Client.ReceiveTimeout = 1500
        $u.Connect([Net.IPAddress]::Parse($Slot), 53)
        [void]$u.Send($q.ToArray(), $q.Count)
        $ep = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
        $r = $u.Receive([ref]$ep)
        # this question's answer, with a record, the last one A 0.0.0.0
        return ($r.Length -ge 16 -and [int]$r[0] -eq ($id -shr 8) -and [int]$r[1] -eq ($id -band 255) -and ([int]$r[6] * 256 + [int]$r[7]) -ge 1 -and
                $r[-4] -eq 0 -and $r[-3] -eq 0 -and $r[-2] -eq 0 -and $r[-1] -eq 0)
    } catch { return $false }
    finally { if ($u) { $u.Close() } }
}
# Our filter processes: @{ pid; slot; path }
function Get-WebProcs {
    $out = @()
    foreach ($p in @(Try-Get { Get-CimInstance Win32_Process -Filter "Name LIKE 'blocky-%.exe'" -ErrorAction Stop })) {
        if (-not $p -or -not ([string]$p.ExecutablePath).StartsWith($WebDir, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $slot = $null
        foreach ($s in $WebSlots) { if ([string]$p.CommandLine -like ('*config-' + $s + '.yml*')) { $slot = $s } }
        $out += @{ pid = [int]$p.ProcessId; slot = $slot; path = [string]$p.ExecutablePath }
    }
    return $out
}
function Stop-WebProcs([string]$Slot = '') {
    foreach ($p in Get-WebProcs) { if (-not $Slot -or $p.slot -eq $Slot) { Try-Get { Stop-Process -Id $p.pid -Force -ErrorAction Stop } | Out-Null } }
}

# The policy is gone: the rule, the filter, the guard task and the files go
function Remove-WebFilter {
    Set-WebGuardTask $false
    Remove-Item -LiteralPath $WebWantFile, $WebSeenFile -Force -ErrorAction SilentlyContinue
    [void](Remove-WebRule)
    Stop-WebProcs
    Start-Sleep -Milliseconds 500
    Remove-Item -LiteralPath $WebDir -Recurse -Force -ErrorAction SilentlyContinue
}

# The guard's scheduled task: there while a policy wants the filter, gone when not
function Set-WebGuardTask([bool]$On) {
    if (-not (Test-Admin) -or $PSCommandPath -ne $Installed) { return }
    $tn = $Cfg.TaskName + ' - web filter'
    $t = Try-Get { Get-ScheduledTask -TaskName $tn -ErrorAction Stop }
    if ($On -and -not $t) {
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
            -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -WebGuard -Quiet' -f $Installed)
        $t1 = New-ScheduledTaskTrigger -AtStartup
        $t2 = New-ScheduledTaskTrigger -Daily -At '00:00'
        $t2.Repetition = (New-ScheduledTaskTrigger -Once -At '00:00' -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Hours 24)).Repetition
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -Priority 4
        Register-ScheduledTask -TaskName $tn -Action $action -Trigger @($t1, $t2) -Principal $principal -Settings $settings `
            -Description ('Runs the web filter for {0} (Web control). Remove: {1} -Uninstall' -f $Cfg.Org, $Installed) -Force | Out-Null
        Write-Log ('Scheduled task "{0}": web control is on.' -f $tn) 'OK'
        $t = $true
    } elseif (-not $On -and $t) {
        Try-Get { Stop-ScheduledTask -TaskName $tn -ErrorAction Stop } | Out-Null
        Try-Get { Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction Stop } | Out-Null
        Write-Log ('Scheduled task "{0}" removed.' -f $tn) 'OK'
        return
    }
    # not running (it should be, all the time): start it
    if ($On -and -not (Get-WebGuardAlive)) { Try-Get { Start-ScheduledTask -TaskName $tn -ErrorAction Stop } | Out-Null }
}
function Get-WebGuardAlive {
    $s = Read-WebJson $WebStatusFile
    return ([long]$s['beat'] -gt (Get-UnixNow) - 120)
}

# Before the check-in looks for the server: a rule pointing at a filter that does not answer (the guard
# died, or a restart before it began) goes, so the PC is never left without DNS
function Repair-WebRule {
    if (-not (Test-Path -LiteralPath $WebStateFile)) { return }
    $r = Get-WebRules
    if (-not $r) { return }
    $slot = [string]@($r[0].NameServers)[0]
    if (Test-WebAnswer $slot) { return }
    Start-Sleep -Seconds 2
    if (Test-WebAnswer $slot) { return }
    [void](Remove-WebRule)
    Write-Log 'Web control: the DNS routing rule pointed at a filter that does not answer - removed (the PC browses unfiltered until the filter is back).' 'WARN'
}

# ---- the guard

# Cheap fingerprint of the networks (pure .NET, every few seconds): up interfaces, their DNS and addresses
function Get-WebNetSig {
    $parts = foreach ($n in @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces())) {
        if ([string]$n.OperationalStatus -ne 'Up' -or [string]$n.NetworkInterfaceType -eq 'Loopback') { continue }
        $p = $n.GetIPProperties()
        $n.Id + '=' + ((@($p.DnsAddresses) | ForEach-Object { $_.ToString() }) -join ',') + '/' + $p.DnsSuffix + '/' + ((@($p.UnicastAddresses) | ForEach-Object { $_.Address.ToString() }) -join ',')
    }
    return ((@($parts) | Sort-Object) -join ';')
}

# Where the filter forwards: the DNS of the connected network Windows prefers (lowest metric, the VPN
# while connected), each connection's own domain to its DNS, and the VPN servers (never blocked)
function Get-WebNetwork {
    $rows = @()
    foreach ($i in @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { [string]$_.ConnectionState -eq 'Connected' -and [string]$_.InterfaceAlias -notmatch 'Loopback' })) {
        $dns = @(@(Try-Get { (Get-DnsClientServerAddress -InterfaceIndex $i.ifIndex -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses }) |
                 Where-Object { $_ -and ([string]$_) -match '^\d{1,3}(\.\d{1,3}){3}$' -and ([string]$_) -notlike '127.*' } | ForEach-Object { [string]$_ })
        if (-not $dns) { continue }
        $c = Try-Get { Get-DnsClient -InterfaceIndex $i.ifIndex -ErrorAction Stop }
        $sfx = @(@($c.ConnectionSpecificSuffix) + @($c.ConnectionSpecificSuffixSearchList) | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLower().Trim('.') } |
                 Where-Object { $_ -match '^[a-z0-9]([a-z0-9.-]{0,250}[a-z0-9])?$' } | Select-Object -Unique)
        $rows += [pscustomobject]@{ Metric = [int]$i.InterfaceMetric; Dns = $dns; Suffix = $sfx }
    }
    $rows = @($rows | Sort-Object Metric)
    $up = @(); if ($rows) { $up = @($rows[0].Dns | Select-Object -First 4) }
    $map = [ordered]@{}
    foreach ($r in $rows) { foreach ($s in $r.Suffix) { if (-not $map.Contains($s)) { $map[$s] = @($r.Dns | Select-Object -First 4) } } }
    $vpn = @(); $servers = @()
    foreach ($v in @(Try-Get { Get-VpnConnection -AllUserConnection -ErrorAction Stop })) {
        if (-not $v) { continue }
        $sa = ([string]$v.ServerAddress).Trim().ToLower()
        if ((Test-WebName $sa) -and $sa -match '[a-z]') { $servers += $sa }
        if ([string]$v.ConnectionStatus -eq 'Connected') { $vpn += [string]$v.Name }
    }
    return [pscustomobject]@{ Up = $up; Map = $map; Vpn = $vpn; Servers = @($servers | Sort-Object -Unique) }
}

# The filter's settings (no web interface / API: nothing on the PC can switch blocking off through it).
# $Log: one line per lookup on its output (JSON), which only the guard's reader sees (Start-WebFilter).
function Get-WebConfigText($Want, $Net, [string]$Slot, [bool]$Log = $false) {
    $q = { param($p) "'" + ([string]$p).Replace('\', '/').Replace("'", "''") + "'" }
    $ld = Join-Path $WebDir 'lists'
    $y = New-Object System.Collections.Generic.List[string]
    $y.Add('# written by the IT Inventory agent (web control); changes here are overwritten')
    $y.Add('ports:'); $y.Add('  dns: ' + $Slot + ':53')
    $y.Add('log:'); $y.Add('  level: ' + $(if ($Log) { 'info' } else { 'warn' })); if ($Log) { $y.Add('  format: json') }
    $y.Add('specialUseDomains:'); $y.Add('  enable: false')
    $y.Add('bootstrapDns:'); foreach ($s in $Net.Up) { $y.Add('  - ' + $s) }
    $y.Add('upstreams:'); $y.Add('  groups:'); $y.Add('    default:'); foreach ($s in $Net.Up) { $y.Add('      - ' + $s) }
    if ($Net.Map.Count) { $y.Add('conditional:'); $y.Add('  mapping:'); foreach ($k in @($Net.Map.Keys)) { $y.Add('    ' + $k + ': ' + (@($Net.Map[$k]) -join ',')) } }
    $groups = @(@{ k = 'own'; file = (Join-Path $ld 'own.txt') }) + @($Want.lists | Where-Object { $_ } | ForEach-Object { @{ k = [string]$_.k; file = [string]$_.file } })
    $allow = @((Join-Path $ld 'allow.txt'), (Join-Path $ld 'allow-net.txt'))
    $y.Add('blocking:'); $y.Add('  denylists:')
    foreach ($g in $groups) { $y.Add('    ' + $g.k + ':'); $y.Add('      - ' + (& $q $g.file)) }
    $y.Add('  allowlists:')
    foreach ($g in $groups) { $y.Add('    ' + $g.k + ':'); foreach ($a in $allow) { $y.Add('      - ' + (& $q $a)) } }
    $y.Add('  clientGroupsBlock:'); $y.Add('    default:'); foreach ($g in $groups) { $y.Add('      - ' + $g.k) }
    $y.Add('  blockType: zeroIp'); $y.Add('  blockTTL: 1m')
    $y.Add('  loading:'); $y.Add('    refreshPeriod: 24h'); $y.Add('    strategy: blocking')
    $y.Add('queryLog:'); $y.Add('  type: ' + $(if ($Log) { 'console' } else { 'none' }))
    return ($y -join "`r`n")
}

# Start a filter on a slot; @{ proc; log } once it answers, else @{ error }. With $Log ('cs' | 'ps',
# Initialize-WebLog) its output goes through a pipe to a reader (blocked lookups counted, the rest
# dropped); without, to a small file (warnings only).
function Start-WebFilter([string]$Slot, $Want, [string]$Text, [string]$Log = '') {
    Stop-WebProcs $Slot
    $cfg = Join-Path $WebDir ('config-' + $Slot + '.yml')
    Set-Content -LiteralPath $cfg -Value $Text -Encoding ASCII
    $file = Join-Path $WebDir ('filter-' + $Slot + '.log')
    $rd = $null
    if ($Log) {
        Remove-Item -LiteralPath $file, ($file + '.err') -Force -ErrorAction SilentlyContinue
        $psi = New-Object Diagnostics.ProcessStartInfo
        $psi.FileName = [string]$Want.exe; $psi.Arguments = '--config "' + $cfg + '"'; $psi.WorkingDirectory = $WebDir
        $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
        $psi.StandardOutputEncoding = [Text.Encoding]::UTF8; $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
        $p = [Diagnostics.Process]::Start($psi)
        $rd = $(if ($Log -eq 'cs') { New-Object ItInvWebLog -ArgumentList $p } else { New-WebLogRunspace $p })
    } else {
        $p = Start-Process -FilePath ([string]$Want.exe) -ArgumentList @('--config', ('"' + $cfg + '"')) -WorkingDirectory $WebDir -WindowStyle Hidden -PassThru `
                -RedirectStandardOutput $file -RedirectStandardError ($file + '.err')
    }
    try { $p.PriorityClass = 'Normal' } catch { }
    $until = (Get-Date).AddSeconds(90)
    while ((Get-Date) -lt $until) {
        Start-Sleep -Milliseconds 400
        if ($p.HasExited) {
            if ($rd) { Start-Sleep -Milliseconds 200; $why = $rd.Tail() }
            else { $why = (@(Get-Content -LiteralPath $file -Tail 3 -ErrorAction SilentlyContinue) + @(Get-Content -LiteralPath ($file + '.err') -Tail 3 -ErrorAction SilentlyContinue)) -join ' ' }
            $why = $why -replace '\s+', ' '
            if ($why -match 'bind|address already in use|Only one usage|forbidden by its access permissions') { return @{ error = 'Another program already answers DNS on this PC (port 53).'; conflict = $true } }
            return @{ error = ('The filter stopped at start: {0}' -f $why.Substring(0, [Math]::Min(300, $why.Length))) }
        }
        if (Test-WebAnswer $Slot) { return @{ proc = $p; log = $rd } }
    }
    Try-Get { $p.Kill() } | Out-Null
    return @{ error = 'The filter did not answer within 90 seconds.' }
}

function Set-WebStatus([hashtable]$S) {
    $S['beat'] = Get-UnixNow
    $old = Read-WebJson $WebStatusFile
    if (-not $S.ContainsKey('switched')) { $S['switched'] = $old['switched'] }
    Save-WebJson $WebStatusFile $S
    if ([string]$old['state'] -ne [string]$S['state'] -or [string]$old['message'] -ne [string]$S['message']) {
        if ($S['state'] -ne 'running' -and $S['message']) { Write-Log ('Web control: {0} - {1}' -f $S['state'], $S['message']) 'WARN' }
        try { Send-WebReport } catch { }
    }
}

function Invoke-WebGuard {
    if (-not (Test-Admin)) { return }
    $mx = New-Object Threading.Mutex($false, 'Global\it-inventory-agent-web')
    try { if (-not $mx.WaitOne(0)) { return } } catch [Threading.AbandonedMutexException] { }
    $self = $(if ($PSCommandPath) { $PSCommandPath } else { $Installed })
    $stamp = Try-Get { (Get-Item -LiteralPath $self).LastWriteTimeUtc }
    $born = Get-Date
    $hc = Read-HelloCache
    if ($hc -and $hc.base) { $Script:Base = [string]$hc.base }               # where reports go
    $cur = $null; $netSig = ''; $recheck = @(); $wantText = ''; $retryAt = [datetime]::MinValue; $backoff = 5; $lastNet = $null; $beatAt = [datetime]::MinValue
    # the blocked-sites log (agent 1.49.0): a reader for the filter's output, and the counts not sent yet
    $logOk = Initialize-WebLog
    $seen = Read-WebSeen
    # a filter still running from before (the guard restarted after an update): keep it until a new
    # one, whose output this guard reads, answers on the other address
    foreach ($p in Get-WebProcs) {
        if (-not $cur -and $p.slot -and (Test-WebAnswer $p.slot)) {
            $cur = @{ slot = $p.slot; proc = (Get-Process -Id $p.pid -ErrorAction SilentlyContinue); log = $null; old = $true
                      text = (([string](Try-Get { Get-Content -LiteralPath (Join-Path $WebDir ('config-' + $p.slot + '.yml')) -Raw })).TrimEnd() -replace [regex]::Escape($p.slot + ':53'), 'SLOT:53') }
            if (-not $cur.proc) { $cur = $null }
        } elseif (-not $cur -or $p.slot -ne $cur.slot) { Try-Get { Stop-Process -Id $p.pid -Force -ErrorAction Stop } | Out-Null }
    }
    if ($cur) { $wantText = [string](Try-Get { Get-Content -LiteralPath $WebWantFile -Raw }) } else { [void](Remove-WebRule) }
    # what the current filter's reader counted goes to the counts not sent yet
    $flush = { if ($cur -and $cur.log) { if (Add-WebSeen $seen $cur.log) { Save-WebSeen $seen } } }
    try {
        while ($true) {
            $now = Get-Date
            if (((Try-Get { (Get-Item -LiteralPath $self).LastWriteTimeUtc }) -ne $stamp) -or ($now - $born).TotalHours -ge 24) { & $flush; break }   # updated: the task starts the new copy
            $wt = [string](Try-Get { Get-Content -LiteralPath $WebWantFile -Raw -ErrorAction Stop })
            if (-not $wt) {
                # no policy any more (the check-in tidies up the rest, counts not sent included)
                & $flush; $Script:WebSeenSentAt = $null; Send-WebSeen $seen
                [void](Remove-WebRule); Stop-WebProcs; Set-WebStatus @{ state = 'off' }; break
            }
            $want = $wt | ConvertFrom-Json
            # an application control pause / emergency notice, or a web control pause from the
            # inventory (agent 1.51.0): no filtering until it ends
            $un = Get-UnixNow
            $wp = [long](Read-WebJson $WebStateFile)['pause_until']
            if ([long](Read-AcState)['pause_until'] -gt $un -or $wp -gt $un) {
                if ($cur -or (Get-WebRules)) { & $flush; [void](Remove-WebRule); Stop-WebProcs; $cur = $null; $wantText = '' }
                Set-WebStatus @{ state = 'paused'; message = $(if ($wp -gt $un) { 'Paused from the inventory until ' + (ConvertFrom-UnixTime $wp) + '.' } else { 'Paused with application control on this PC.' }) }
                Start-Sleep -Seconds 10; continue
            }
            $need = $false
            $sig = Get-WebNetSig
            if ($sig -ne $netSig) { $netSig = $sig; $recheck = @($now.AddSeconds(5), $now.AddSeconds(20)); $need = $true }
            elseif ($recheck.Count -and $now -ge $recheck[0]) { $recheck = @($recheck | Select-Object -Skip 1); $need = $true }
            if ($wt -ne $wantText) { $need = $true }
            # the running filter must answer; if it does not (twice), the rule goes at once
            if ($cur -and ($cur.proc.HasExited -or -not (Test-WebAnswer $cur.slot))) {
                if ($cur.proc.HasExited -or -not (Test-WebAnswer $cur.slot)) {
                    [void](Remove-WebRule)
                    & $flush
                    Try-Get { if (-not $cur.proc.HasExited) { $cur.proc.Kill() } } | Out-Null
                    $cur = $null; $wantText = ''
                    Set-WebStatus @{ state = 'failopen'; message = 'The filter stopped answering: DNS routing removed, starting it again.' }
                    $need = $true
                }
            }
            if (-not $cur -or ($cur.old -and $logOk)) { $need = $true }        # a filter from before: its output goes nowhere
            if ($need -and $now -ge $retryAt) {
                $net = Get-WebNetwork
                if (-not $net.Up.Count) {
                    if (-not $cur) { [void](Remove-WebRule); Set-WebStatus @{ state = 'starting'; message = 'No network with a DNS server yet.' } }
                } else {
                    Set-Content -LiteralPath (Join-Path (Join-Path $WebDir 'lists') 'allow-net.txt') -Value (@('*.' + $WebProbe.Replace('filter-check.', 'net-check.')) + @($net.Servers | ForEach-Object { '*.' + $_ })) -Encoding ASCII
                    $text = Get-WebConfigText $want $net 'SLOT' ([bool]$logOk)
                    if (-not $cur -or $text -ne $cur.text -or $wt -ne $wantText -or ($cur.old -and $logOk)) {
                        $slot = $(if ($cur -and $cur.slot -eq $WebSlots[0]) { $WebSlots[1] } else { $WebSlots[0] })
                        $t0 = Get-Date
                        $res = Start-WebFilter $slot $want ($text -replace 'SLOT:53', ($slot + ':53')) $logOk
                        if ($res.proc) {
                            $why = $null
                            try { $why = Set-WebRule $slot } catch { $why = 'Could not set the DNS routing rule: ' + (Get-InnerMessage $_) }
                            if ($cur) { & $flush; Try-Get { if (-not $cur.proc.HasExited) { $cur.proc.Kill() } } | Out-Null }
                            $cur = @{ slot = $slot; proc = $res.proc; log = $res.log; text = $text }
                            $wantText = $wt; $backoff = 5; $retryAt = [datetime]::MinValue; $lastNet = $net
                            if ($why) { [void](Remove-WebRule); Set-WebStatus @{ state = 'conflict'; message = $why; up = $net.Up; vpn = $net.Vpn } }
                            else {
                                Write-Log ('Web control: filtering on {0}, forwarding to {1}{2} ({3:n1} s).' -f $slot, ($net.Up -join ', '), $(if ($net.Vpn) { ' (VPN ' + ($net.Vpn -join ', ') + ')' } else { '' }), ((Get-Date) - $t0).TotalSeconds) 'OK'
                                Set-WebStatus @{ state = 'running'; message = $(if (@($want.missing).Count) { 'Some lists could not be downloaded yet: ' + (@($want.missing) -join ', ') } else { '' }); up = $net.Up; vpn = $net.Vpn; switched = (Get-UnixNow) }
                            }
                        } else {
                            $retryAt = (Get-Date).AddSeconds($backoff); $backoff = [Math]::Min(300, $backoff * 2)
                            if (-not $cur) {
                                [void](Remove-WebRule)
                                Set-WebStatus @{ state = $(if ($res.conflict) { 'conflict' } else { 'failopen' }); message = [string]$res.error; up = $net.Up; vpn = $net.Vpn }
                            }
                        }
                    } elseif ($cur) {
                        $wantText = $wt
                    }
                }
            }
            # heartbeat: the check-in sees the guard is alive
            if (($now - $beatAt).TotalSeconds -ge 60) {
                $beatAt = $now
                $s = Read-WebJson $WebStatusFile; $s['beat'] = Get-UnixNow; Save-WebJson $WebStatusFile $s
                if ($cur -and [string]$s['state'] -eq 'running') { try { Send-WebReport } catch { } }
                & $flush
                Send-WebSeen $seen
            }
            Start-Sleep -Seconds 3
        }
    } finally { try { $mx.ReleaseMutex() } catch { } }
}

# ---------------------------------------------------------- live console ---
#
# Agent 1.22.0. Works only while a statement signed with the company's offline recovery
# key says so; the key is remembered here the first time (state console_pin) and only a
# statement signed with it can move trust to another key. Every order (open / run / stop /
# close) is signed with this PC's device key by the server and must be newer than the last.
# Restricted sessions run only the commands on $ConsoleAllow, checked before they run.

$ConsoleAllow = @(
    'Get-Process','Get-Service','Get-ChildItem','Get-Item','Get-ItemProperty','Get-Content','Get-WinEvent','Get-EventLog',
    'Get-CimInstance','Get-HotFix','Get-ComputerInfo','Get-NetIPAddress','Get-NetIPConfiguration','Get-NetAdapter',
    'Get-NetTCPConnection','Get-NetRoute','Get-DnsClientServerAddress','Get-DnsClientCache','Resolve-DnsName',
    'Test-NetConnection','Test-Connection','Get-Volume','Get-Disk','Get-PhysicalDisk','Get-PSDrive','Get-LocalUser',
    'Get-LocalGroup','Get-LocalGroupMember','Get-ScheduledTask','Get-ScheduledTaskInfo','Get-Printer','Get-PrintJob',
    'Get-Date','Get-Location','Set-Location','Get-MpComputerStatus','Get-NetFirewallProfile',
    'Restart-Service','Start-Service','Stop-Service','Stop-Process','Clear-DnsClientCache','Remove-PrintJob',
    'Restart-PrintJob','Start-MpScan','Update-MpSignature',
    'Where-Object','Select-Object','Sort-Object','Group-Object','Measure-Object','Format-Table','Format-List',
    'Format-Wide','Out-String','Select-String','ConvertTo-Json','ConvertTo-Csv')
$ConsoleModules = @('Microsoft.PowerShell.Utility','Microsoft.PowerShell.Management','CimCmdlets','NetTCPIP','DnsClient',
    'NetAdapter','Storage','ScheduledTasks','PrintManagement','Defender','NetSecurity','Microsoft.PowerShell.LocalAccounts')

function Get-Sha256HexBytes([byte[]]$B) {
    $sha = [Security.Cryptography.SHA256]::Create()
    return (($sha.ComputeHash($B) | ForEach-Object { $_.ToString('x2') }) -join '')
}

# RSA PKCS#1 v1.5 SHA-256 signature check with a public key in DER (SubjectPublicKeyInfo)
function Test-RsaSignature([byte[]]$Der, [byte[]]$Data, [byte[]]$Sig) {
    $rd = {
        param([byte[]]$B, [int]$I)
        $t = $B[$I]; $I++; $l = [int]$B[$I]; $I++
        if ($l -band 0x80) { $nb = $l -band 0x7F; $l = 0; for ($k = 0; $k -lt $nb; $k++) { $l = ($l -shl 8) -bor [int]$B[$I]; $I++ } }
        return @{ tag = $t; at = $I; len = $l }
    }
    $o  = & $rd $Der 0
    $al = & $rd $Der $o.at
    $bs = & $rd $Der ($al.at + $al.len)
    $sq = & $rd $Der ($bs.at + 1)
    $n  = & $rd $Der $sq.at
    $e  = & $rd $Der ($n.at + $n.len)
    $mod = $Der[$n.at..($n.at + $n.len - 1)]
    while ($mod.Count -gt 1 -and $mod[0] -eq 0) { $mod = $mod[1..($mod.Count - 1)] }
    $p = New-Object Security.Cryptography.RSAParameters
    $p.Modulus  = [byte[]]$mod
    $p.Exponent = [byte[]]$Der[$e.at..($e.at + $e.len - 1)]
    $rsa = New-Object Security.Cryptography.RSACng
    $rsa.ImportParameters($p)
    try { return $rsa.VerifyData($Data, $Sig, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1) }
    finally { $rsa.Dispose() }
}

# A statement signed in the browser with the company's offline recovery key: the live console
# switch-on, and browser extension approvals (agent 1.24.0). It must be signed with the key
# this PC pinned (state console_pin, one key for both), or - the first time - with the key it
# names; only a statement signed with the pinned key can move trust to another key it names.
# One older than the last of its kind ($IssuedKey) is refused. @{ ok; why; data }
function Test-RecoveryStatement([string]$Json, [string]$SigB64, $KeyList, [string]$Format, [string]$IssuedKey) {
    $d = Try-Get { $Json | ConvertFrom-Json }
    if (-not $d -or [string]$d.format -ne $Format) { return @{ ok = $false; why = 'not a signed statement of this kind' } }
    $keys = @{}
    foreach ($k in @($KeyList)) { $b = Try-Get { [Convert]::FromBase64String([string]$k) }; if ($b) { $keys[(Get-Sha256HexBytes $b)] = $b } }
    $st  = Read-State
    $pin = [string]$st['console_pin']
    $der = $null
    if ($pin) {
        $der = $keys[$pin]
        if (-not $der -and $st['console_pin_der']) { $der = [Convert]::FromBase64String([string]$st['console_pin_der']) }
    } else {
        $der = $keys[[string]$d.pin]                                         # first time: trust the key that signed it
    }
    if (-not $der) { return @{ ok = $false; why = 'the statement is not signed with the key this PC trusts' } }
    $sig = Try-Get { [Convert]::FromBase64String($SigB64) }
    if (-not $sig -or -not (Test-RsaSignature $der ([Text.Encoding]::UTF8.GetBytes($Json)) $sig)) { return @{ ok = $false; why = 'the statement signature does not verify' } }
    if ([long]$d.issued -lt [long]$st[$IssuedKey]) { return @{ ok = $false; why = 'an older statement' } }
    $save = @{ $IssuedKey = [long]$d.issued }
    if (-not $pin) {
        $save['console_pin'] = Get-Sha256HexBytes $der; $save['console_pin_der'] = [Convert]::ToBase64String($der)
        Write-Log ('Trusting the offline recovery key {0}.' -f (Get-Sha256HexBytes $der).Substring(0, 16)) 'OK'
    } elseif ([string]$d.pin -ne $pin -and $keys[[string]$d.pin]) {
        $save['console_pin'] = [string]$d.pin; $save['console_pin_der'] = [Convert]::ToBase64String($keys[[string]$d.pin])
        Write-Log ('Trust moved to the offline recovery key {0}.' -f ([string]$d.pin).Substring(0, 16)) 'OK'
    }
    Save-State $save
    return @{ ok = $true; why = $null; data = $d }
}

# Is the console switched on for this PC? @{ ok; why }. Pins the key the first time.
function Test-ConsoleStatement {
    $c = Read-HelloCache
    $part = $(if ($c -and $c.parts) { $c.parts.console } else { $null })
    if (-not $part -or -not $part.console_json) { return @{ ok = $false; why = 'the live console is not switched on' } }
    $t = Test-RecoveryStatement ([string]$part.console_json) ([string]$part.console_sig) $part.console_keys 'itinv-console-1' 'console_issued'
    if (-not $t.ok) { return @{ ok = $false; why = $t.why } }
    $d = $t.data
    if (-not $d.enabled) { return @{ ok = $false; why = 'the live console is switched off' } }
    if ((Get-UnixNow) -ge [long]$d.until) { return @{ ok = $false; why = 'the live console switch-on has ended' } }
    return @{ ok = $true; why = $null }
}

# Restricted sessions: only named commands from the list, no .NET methods, nothing built at run time
function Test-RestrictedScript([string]$Cmd) {
    $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($Cmd, [ref]$tok, [ref]$err)
    if ($err -and $err.Count) { return ('Syntax error: ' + $err[0].Message) }
    if (@($ast.FindAll({ param($a) $a -is [Management.Automation.Language.InvokeMemberExpressionAst] }, $true)).Count) {
        return 'Calling .NET methods is not allowed in the restricted console.'
    }
    foreach ($c in $ast.FindAll({ param($a) $a -is [Management.Automation.Language.CommandAst] }, $true)) {
        $n = $c.GetCommandName()
        if (-not $n -or $c.InvocationOperator -eq 'Dot') { return 'Only commands named directly can run in the restricted console.' }
        if ($ConsoleAllow -notcontains $n) { return ('"' + $n + '" is not allowed in the restricted console.') }
    }
    return $null
}

function Send-ConsoleEvent([int]$Sid, [int]$N, [string]$Kind, [string]$Body) {
    try { $null = Invoke-Server 'api/agent/console.php' 'POST' (@{ sid = $Sid; n = $N; kind = $Kind; body = $Body } | ConvertTo-Json -Compress) $Script:Base 60 }
    catch { Write-Log ('Console: output could not be sent: {0}' -f (Get-ErrorText $_).message) 'WARN' }
}

function Open-ConsoleSession($O) {
    $mode = $(if ([string]$O.mode -eq 'full') { 'full' } else { 'restricted' })
    $iss = [Management.Automation.Runspaces.InitialSessionState]::CreateDefault2()
    # restricted: every command is checked against the list before it runs (Test-RestrictedScript);
    # constrained language and hidden commands are a second wall. The modules of the listed commands
    # are loaded here (hidden commands cannot load modules later); a module the PC lacks is skipped.
    if ($mode -eq 'restricted') {
        $iss.LanguageMode = 'ConstrainedLanguage'
        $iss.ImportPSModule([string[]]$ConsoleModules)
    }
    $rs = [RunspaceFactory]::CreateRunspace($iss)
    $rs.Open()
    if ($mode -eq 'restricted') {
        foreach ($c in $rs.SessionStateProxy.InvokeCommand.GetCommands('*', 'All', $true)) { if ($ConsoleAllow -notcontains $c.Name) { try { $c.Visibility = 'Private' } catch { } } }
    }
    $rs.SessionStateProxy.Path.SetLocation($env:SystemRoot + '\System32') | Out-Null
    $Script:Con = @{ sid = [int]$O.sid; mode = $mode; rs = $rs; ps = $null; h = $null; n = 0; started = $null; exp = [long]$O.exp; last = Get-Date }
    Send-ConsoleEvent $Script:Con.sid 0 'ready' ('{0} - Windows PowerShell {1} as {2}, {3} PowerShell{4}.' -f $env:COMPUTERNAME, $PSVersionTable.PSVersion,
        [Security.Principal.WindowsIdentity]::GetCurrent().Name, $mode, $(if ($mode -eq 'restricted') { ' (' + $ConsoleAllow.Count + ' commands)' } else { '' }))
    Write-Log ('Console session #{0} opened ({1}).' -f $Script:Con.sid, $mode) 'OK'
}

function Close-ConsoleSession([string]$Why, [switch]$Quietly) {
    $c = $Script:Con
    if (-not $c) { return }
    $Script:Con = $null
    try { if ($c.ps) { $c.ps.Stop(); $c.ps.Dispose() } } catch { }
    try { $c.rs.Dispose() } catch { }
    if (-not $Quietly) { Send-ConsoleEvent $c.sid $c.n 'closed' $Why }
    Write-Log ('Console session #{0} ended: {1}.' -f $c.sid, $Why) 'OK'
}

# One signed order from the server: open / run / stop / close
function Invoke-ConsoleOrder([string]$Data, [string]$Sig) {
    if ($Sig -ne (Get-HmacHex (Get-SignKey) $Data)) { Write-Log 'Console: an order with a wrong signature was ignored.' 'WARN'; return }
    $o = $Data | ConvertFrom-Json
    if ([string]$o.t -ne 'con') { return }
    $now = Get-UnixNow
    if ([Math]::Abs($now - [long]$o.ts) -gt 600 -or $now -ge [long]$o.exp) { Write-Log 'Console: an old order was ignored.' 'WARN'; return }
    $sid = [int]$o.sid
    switch ([string]$o.op) {
        'open' {
            if ($Script:Con) { Close-ConsoleSession 'another session was opened' }
            $t = Test-ConsoleStatement
            if (-not $t.ok) { Send-ConsoleEvent $sid 0 'closed' ('Refused on the PC: ' + $t.why); return }
            Open-ConsoleSession $o
        }
        'run' {
            $c = $Script:Con
            if (-not $c -or $c.sid -ne $sid) { Send-ConsoleEvent $sid ([int]$o.n) 'closed' 'No such session on the PC.'; return }
            if ([int]$o.n -le $c.n) { return }                                  # replayed or out of order
            $c.n = [int]$o.n; $c.last = Get-Date
            if ($c.ps) { Send-ConsoleEvent $sid $c.n 'err' 'The previous command is still running (use Stop).'; return }
            $cmd = [string]$o.cmd
            if ($c.mode -eq 'restricted') {
                $why = Test-RestrictedScript $cmd
                if ($why) { Send-ConsoleEvent $sid $c.n 'err' $why; Send-ConsoleEvent $sid $c.n 'done' 'refused'; return }
            }
            $ps = [PowerShell]::Create()
            $ps.Runspace = $c.rs
            [void]$ps.AddScript($cmd)
            [void]$ps.AddCommand('Out-String').AddParameter('Width', 160)
            $c.ps = $ps; $c.started = Get-Date
            $c.h = $ps.BeginInvoke()
        }
        'stop'  { if ($Script:Con -and $Script:Con.sid -eq $sid -and $Script:Con.ps) { try { $Script:Con.ps.BeginStop($null, $null) | Out-Null } catch { } } }
        'close' { if ($Script:Con -and $Script:Con.sid -eq $sid) { Close-ConsoleSession 'closed from the console' -Quietly } }
    }
}

# Called every loop while a session is open: collect a finished command, end idle / expired sessions
function Step-Console {
    $c = $Script:Con
    if (-not $c) { return }
    if ($c.ps -and ($c.h.IsCompleted -or ((Get-Date) - $c.started).TotalMinutes -ge 10)) {
        $ps = $c.ps; $c.ps = $null
        $out = ''; $errs = New-Object System.Collections.ArrayList
        if (-not $c.h.IsCompleted) { try { $ps.Stop() } catch { }; [void]$errs.Add('Stopped after 10 minutes.') }
        try { $out = (@($ps.EndInvoke($c.h)) -join '') } catch { [void]$errs.Add((Get-InnerMessage $_)) }
        foreach ($e in @($ps.Streams.Error)) { [void]$errs.Add(($e.ToString() + $(if ($e.InvocationInfo -and $e.InvocationInfo.PositionMessage) { "`n" + $e.InvocationInfo.PositionMessage } else { '' }))) }
        foreach ($w in @($ps.Streams.Warning)) { $out = 'WARNING: ' + $w.Message + "`n" + $out }
        $secs = ((Get-Date) - $c.started).TotalSeconds
        $ps.Dispose()
        if ($out.Trim()) { Send-ConsoleEvent $c.sid $c.n 'out' $out.TrimEnd() }
        if ($errs.Count) { Send-ConsoleEvent $c.sid $c.n 'err' (($errs | Select-Object -First 20) -join "`n") }
        Send-ConsoleEvent $c.sid $c.n 'done' ('done in {0:N1} s' -f $secs)
        $c.last = Get-Date
    }
    if (-not $c.ps -and ((Get-Date) - $c.last).TotalMinutes -ge 15) { Close-ConsoleSession 'no command for 15 minutes' }
    elseif ($Script:Con -and (Get-UnixNow) -ge $c.exp) { Close-ConsoleSession 'the session time limit' }
}

# ---------------------------------------------------------- delta reports ---
#
# A report is made of parts (system, os, disks, software...). The agent keeps a hash
# of each part it sent last and the server's revision of that report
# (report-state.json); the next report leaves out the parts that did not change and
# names the revision it builds on (_delta). A server that does not have that
# revision (database restored, PC linked again) answers 412 and gets everything.

$ReportStateFile = Join-Path $Cfg.Dir 'report-state.json'

function Read-ReportState {
    $o = Try-Get { Get-Content -LiteralPath $ReportStateFile -Raw | ConvertFrom-Json }
    $h = @{}
    if ($o -and $o.hashes) { foreach ($p in $o.hashes.PSObject.Properties) { $h[$p.Name] = [string]$p.Value } }
    $rev = ''
    if ($o -and $o.rev) { $rev = [string]$o.rev }
    return @{ rev = $rev; hashes = $h }
}

function Save-ReportState([string]$Rev, [hashtable]$Hashes) {
    try { Set-Content -LiteralPath $ReportStateFile -Value (@{ rev = $Rev; hashes = $Hashes } | ConvertTo-Json -Depth 3) -Encoding UTF8 } catch { }
}

function Get-SectionHashes($Data) {
    $h = @{}
    foreach ($k in @($Data.Keys)) { $h[[string]$k] = Get-Sha256Hex ([string](ConvertTo-Json -InputObject $Data[$k] -Depth 8 -Compress)) }
    return $h
}

# Send a report ($Kind full) or a status update ($Kind quick): only the parts that
# changed when the server takes deltas. A status update always builds on a full
# report; without one it is skipped. Returns the server's answer ($null = skipped).
function Send-DeviceData($Data, [string]$Kind = 'full') {
    $st     = Read-ReportState
    $hashes = Get-SectionHashes $Data
    $delta  = [bool]($Script:Hello -and $Script:Hello.delta -and $st.rev)
    if ($Kind -eq 'quick' -and -not $delta) { return $null }
    $body = $Data
    $same = New-Object System.Collections.ArrayList
    if ($delta) {
        $body = [ordered]@{}
        foreach ($k in @($Data.Keys)) {
            if ($k -eq 'agent' -or $st.hashes[[string]$k] -ne $hashes[[string]$k]) { $body[$k] = $Data[$k] } else { [void]$same.Add($k) }
        }
        $body['_delta'] = [ordered]@{ base = $st.rev; kind = $Kind }
    }
    $json = $body | ConvertTo-Json -Depth 8 -Compress
    try {
        $resp = Send-Report $json
    } catch {
        if (-not ($delta -and ([string]$_.Exception.Message) -match 'HTTP 412')) { throw }
        Save-ReportState '' @{}
        if ($Kind -eq 'quick') { Write-Log 'Status update: the server needs a full report first - it goes with the next report.' 'WARN'; return $null }
        Write-Log 'The server needs a full report - sending all of it.' 'WARN'
        $delta = $false
        $same.Clear()
        $json = $Data | ConvertTo-Json -Depth 8 -Compress
        $resp = Send-Report $json
    }
    if ($resp -and $resp.ok) {
        $keep = @{}
        if ($Kind -eq 'quick') { foreach ($k in $st.hashes.Keys) { $keep[$k] = $st.hashes[$k] } }   # parts a status update does not carry
        foreach ($k in $hashes.Keys) { $keep[$k] = $hashes[$k] }
        $rev = ''
        if ($resp.data_rev) { $rev = [string]$resp.data_rev }                                         # an older server: no deltas
        Save-ReportState $rev $keep
        $Script:SentInfo = ('{0:N0} KB sent' -f ($json.Length / 1KB))
        if ($same.Count) { $Script:SentInfo += ('; unchanged, not sent: {0}' -f ($same -join ', ')) }
    }
    return $resp
}

# Keep the server list the server sent, when it is signed with our key
function Save-ServerList($Resp) {
    if (-not $Resp.servers -or -not $Resp.servers_sig) { return }
    $list = @($Resp.servers | ForEach-Object { [string]$_ })
    if ($Resp.servers_sig -ne (Get-HmacHex (Get-SignKey) ($list -join "`n"))) {
        Write-Log 'Ignored a server list with a wrong signature.' 'WARN'
        return
    }
    if (((Get-SavedServers) -join "`n") -ne ($list -join "`n")) {
        Set-Content -Path $ServersFile -Value (ConvertTo-Json -InputObject $list) -Encoding UTF8
        Save-State @{ server_retry = $null }          # a new order: start with its first address
        Write-Log ('Server addresses updated: {0}' -f ($list -join ', ')) 'OK'
    }
}

function Read-State {
    $h = @{}
    $o = Try-Get { Get-Content $StateFile -Raw | ConvertFrom-Json }
    if ($o) { foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $p.Value } }
    return $h
}

function Save-State([hashtable]$Changes) {
    $h = Read-State
    foreach ($k in $Changes.Keys) { $h[$k] = $Changes[$k] }
    try { Set-Content -Path $StateFile -Value ($h | ConvertTo-Json -Depth 6) -Encoding UTF8 } catch { }
}

# ------------------------------------------------------ signed agent code ---
#
# Agent 1.23.0. An update is the publisher's TEMPLATE (this script with its {{...}} values
# left open) plus the publisher's signature over it and its version, and the site's values
# (servers, company key, names) as data. The template must be signed by a key in
# $CodeKeys (this copy's own list, see the top) and be newer than this copy; the agent then
# fills in the values itself, escaped so that they can never become code. The server only
# passes the signed template on, so it cannot change a single character of the code.

# A site value inside the script: printable ASCII only, no line breaks, cannot end the
# comment block or a single-quoted string. The same rule as da_literal() on the server.
function ConvertTo-AgentLiteral($V) {
    $s = [regex]::Replace([string]$V, '[\r\n\t]+', ' ')
    $s = [regex]::Replace($s, '[^\x20-\x7E]', '')
    return $s.Replace('#>', '# >').Replace('<#', '< #').Replace("'", "''")
}

# The script from a template, a version and the site values (as da_build() on the server)
function Build-AgentScript([string]$Template, [string]$Version, $V) {
    if ($Version -notmatch '^\d{1,4}\.\d{1,4}\.\d{1,4}$') { throw 'bad version' }
    $servers = @(@($V.servers) | Where-Object { $_ } | ForEach-Object { [string]$_ })
    if (-not $servers.Count) { $servers = @($Cfg.Servers) }
    $map = @{
        'ORG'       = (ConvertTo-AgentLiteral $V.org)
        'VERSION'   = $Version
        'SERVER'    = (ConvertTo-AgentLiteral $servers[0])
        'SERVERS'   = ((@($servers) | ForEach-Object { "'" + (ConvertTo-AgentLiteral $_) + "'" }) -join ', ')
        'FLEET_KEY' = (ConvertTo-AgentLiteral $V.fleet_key)
        'ID_NAME'   = (ConvertTo-AgentLiteral $V.id_name)
        'TASK_NAME' = (ConvertTo-AgentLiteral $V.task)
        'DIR_NAME'  = (ConvertTo-AgentLiteral $V.dir)
        'FILE_NAME' = (ConvertTo-AgentLiteral $V.file)
    }
    # one pass, so a value is never read again as a placeholder
    $rx = New-Object Text.RegularExpressions.Regex('\{\{(ORG|VERSION|SERVERS|SERVER|FLEET_KEY|ID_NAME|TASK_NAME|DIR_NAME|FILE_NAME)\}\}')
    $out = New-Object Text.StringBuilder
    $at = 0
    foreach ($m in $rx.Matches($Template)) {
        [void]$out.Append($Template, $at, $m.Index - $at)
        [void]$out.Append($map[$m.Groups[1].Value])
        $at = $m.Index + $m.Length
    }
    [void]$out.Append($Template, $at, $Template.Length - $at)
    return $out.ToString()
}

# Is this template the publisher's code, signed by a key this copy trusts, and newer than
# this copy? Returns @{ version; key }, throws otherwise. -AllowSame: a fresh install.
function Test-AgentCode([byte[]]$Template, [string]$SigJson, [switch]$AllowSame) {
    $s = Try-Get { $SigJson | ConvertFrom-Json }
    if (-not $s -or -not $s.manifest) { throw 'the update carries no publisher signature' }
    $trusted = @{}
    foreach ($k in @($CodeKeys)) { $b = Try-Get { [Convert]::FromBase64String([string]$k) }; if ($b) { $trusted[(Get-Sha256HexBytes $b)] = $b } }
    if (-not $trusted.Count) { throw 'this copy of the agent has no publisher key to check updates with' }
    $mb = [Text.Encoding]::UTF8.GetBytes([string]$s.manifest)
    $by = $null
    foreach ($x in @($s.sigs)) {
        $der = $trusted[[string]$x.key]
        if (-not $der) { continue }
        $sig = Try-Get { [Convert]::FromBase64String([string]$x.sig) }
        if ($sig -and (Try-Get { Test-RsaSignature $der $mb $sig } $false)) { $by = [string]$x.key; break }
    }
    if (-not $by) { throw 'the update is not signed with a publisher key this PC trusts' }
    $m = Try-Get { [string]$s.manifest | ConvertFrom-Json }
    if (-not $m -or [string]$m.format -ne 'itinv-agent-code-1' -or [string]$m.product -ne 'it-inventory-agent') { throw 'unknown signature format' }
    if ([string]$m.version -notmatch '^\d{1,4}\.\d{1,4}\.\d{1,4}$') { throw 'the signed version is not valid' }
    if ([string]$m.sha256 -ne (Get-Sha256HexBytes $Template)) { throw 'the code does not match its signature' }
    $nv = [version][string]$m.version; $cv = [version]$AgentVersion
    if ($nv -lt $cv -or ($nv -eq $cv -and -not $AllowSame)) { throw ('the signed version v{0} is not newer than this one (v{1})' -f $m.version, $AgentVersion) }
    return @{ version = [string]$m.version; key = $by }
}

# The current agent from the server: the publisher-signed template, checked here, filled in
# here. Returns the script text. -AllowSame: a fresh install may take the same version.
function Get-ServerScript([switch]$AllowSame) {
    $r = Invoke-Server 'api/agent/script.php' -Extra @{ 'X-Agent-Code' = '1' }
    if ([string]$r.Headers['X-Code-Format'] -ne '1') { throw 'the server did not send publisher-signed agent code' }
    $bytes = Get-ResponseBytes $r
    $vals  = [string]$r.Headers['X-Script-Values']
    $sig   = [string]$r.Headers['X-Script-Sig']
    $key = $Cfg.FleetKey
    if ([string]$r.Headers['X-Sig-Auth'] -eq 'device') { $key = Get-SignKey }
    # the site values come from our server (as before); the code itself is checked below
    if (-not $sig -or $sig -ne (Get-HmacHex $key ("itinv-agent-values-1`n" + $vals + "`n" + (Get-Sha256HexBytes $bytes)))) { throw 'the download is not signed by our server' }
    $code = Test-AgentCode $bytes ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$r.Headers['X-Code-Sig']))) -AllowSame:$AllowSame
    $v = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($vals)) | ConvertFrom-Json
    $text = Build-AgentScript ([Text.Encoding]::UTF8.GetString($bytes)) $code.version $v
    if ($text -notmatch '# INVENTORY-AGENT') { throw 'the download is not an agent script' }
    $errs = $null
    [void][Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errs)
    if ($errs -and $errs.Count) { throw 'the new script has syntax errors' }
    $Script:CodeSignedBy = $code.key
    $Script:CodeVersion  = $code.version
    $Script:CodeValues   = $v
    return $text
}

# A newer version on the server: fetch it (signed), replace the installed copy and
# let the NEW copy do this run. Returns $null when there is nothing to do.
# One agent run at a time on this PC: a check-in never overlaps a full run
# Check-in step times (agent 1.55.0): a slow check-in logs which steps took the time
$Script:StepLog = $null
function Start-StepTimes {
    $Script:StepLog = New-Object System.Collections.ArrayList
    $Script:StepSw  = [Diagnostics.Stopwatch]::StartNew()
    $Script:StepAll = [Diagnostics.Stopwatch]::StartNew()
}
function Add-StepTime([string]$Name) {
    if ($null -eq $Script:StepLog) { return }
    $t = $Script:StepSw.Elapsed.TotalSeconds
    $Script:StepSw.Restart()
    if ($t -ge 0.5) { [void]$Script:StepLog.Add(('{0} {1:N1} s' -f $Name, $t)) }
}
function Write-StepTimes([string]$What) {
    if ($null -eq $Script:StepLog) { return }
    $all = $Script:StepAll.Elapsed.TotalSeconds
    if ($all -ge 20) { Write-Log ('{0} took {1:N0} s: {2}.' -f $What, $all, ($Script:StepLog -join ', ')) }
    $Script:StepLog = $null
}

function Enter-AgentLock([int]$WaitSeconds) {
    if (-not $Script:AgentMutex) { $Script:AgentMutex = New-Object Threading.Mutex($false, 'Global\it-inventory-agent') }
    try { $Script:HaveLock = $Script:AgentMutex.WaitOne([TimeSpan]::FromSeconds($WaitSeconds)) }
    catch [Threading.AbandonedMutexException] { $Script:HaveLock = $true }   # an earlier run was killed
    return $Script:HaveLock
}
function Exit-AgentLock {
    if ($Script:HaveLock) { try { $Script:AgentMutex.ReleaseMutex() } catch { } ; $Script:HaveLock = $false }
}

function Update-BeforeRun([bool]$ForceRun, [bool]$AsCheckIn = $false) {
    if ($Updated -or -not $Script:Hello -or -not $Script:Hello.update) { return $null }
    if (-not (Test-Path $Installed)) { return $null }
    # an update this copy refused is tried again after 6 hours, not at every check-in
    $st = Read-State
    if ([string]$st['update_refused'] -eq [string]$Script:Hello.version -and ((Get-UnixNow) - [long]$st['update_refused_at']) -lt 21600) { return $null }
    try {
        $text = Get-ServerScript
        Set-Content -Path ($Installed + '.new') -Value $text -Encoding UTF8
        Move-Item -Path ($Installed + '.new') -Destination $Installed -Force
        Save-State @{ update_refused = $null; update_refused_at = $null; agent_hash = (Get-AgentFileHash) }
        Write-Log ('Updated the agent from v{0} to v{1} (code signed by publisher key {2}); the new version does this run.' -f $AgentVersion, $Script:CodeVersion, ([string]$Script:CodeSignedBy).Substring(0, 16)) 'OK'
    } catch {
        Remove-Item -Path ($Installed + '.new') -Force -ErrorAction SilentlyContinue
        Save-State @{ update_refused = [string]$Script:Hello.version; update_refused_at = (Get-UnixNow) }
        Write-Log ('Self-update to v{0} refused, carrying on with v{1}: {2}' -f $Script:Hello.version, $AgentVersion, $_.Exception.Message) 'WARN'
        return $null
    }
    $a = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $Installed, '-Run', '-Updated')
    # from a check-in: the new version does that check-in (its work was not done yet)
    if ($AsCheckIn) { $a = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $Installed, '-CheckIn', '-Wake', '-Updated') }
    if ($Quiet)    { $a += '-Quiet' }
    if ($ForceRun) { $a += '-Force' }
    & powershell.exe @a
    return ($LASTEXITCODE -eq 0)
}

# -CheckIn (every 15 minutes): say hello; apply the policy settings when they changed
# (and every 6 hours anyway, to put back anything changed by hand); send a full report
# when the last one is overdue (the PC was off at its times). Quiet unless something
# happens - an unreachable server is logged at most once an hour.
# The Windows agent service (the MSI) is alive and runs the check-ins: it writes service.json in this
# folder (SYSTEM / administrators only) about every minute, with its process id
# ---- the Windows agent service (MSI, agent 1.53.0) ----
# The inventory may roll the service out (System Settings -> Network access): the signed "wa" block names the
# pinned installer per processor type (sha256, size). The PC downloads it from its own server, checks it and
# installs it; the service then takes this agent over. A PC with an older service upgrades it the same way.
# Each version is tried at most 5 times, waiting longer after each failure. Nothing is removed here.
$SvcName = 'ItInvAgent'
$SvcDir  = Join-Path $Cfg.Dir 'msi'

# The installed service: @{ version; running } or $null
function Get-AgentServiceInfo {
    $s = Try-Get { Get-Service -Name $SvcName -ErrorAction Stop }
    if (-not $s) { return $null }
    $ver = ''   # the MSI's version, from its Settings -> Apps entry
    foreach ($k in @(Try-Get { Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' -ErrorAction Stop } @())) {
        $p = Try-Get { Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction Stop }
        if ($p -and [string]$p.DisplayName -eq 'IT Inventory Agent' -and [string]$p.DisplayVersion -match '^(\d{1,4}\.\d{1,4}\.\d{1,6})') { $ver = $Matches[1]; break }
    }
    return @{ version = $ver; running = ([string]$s.Status -eq 'Running') }
}

# What the hello tells the server (X-Agent-Service): "<version>|<state>|<note>", ASCII only
function Get-AgentServiceHeader {
    $i = Get-AgentServiceInfo
    $st = Read-State
    $note = [string]$st['svc_note']
    if ($i) { $h = '{0}|{1}|{2}' -f $i.version, $(if ($i.running) { 'running' } else { 'stopped' }), $note }
    elseif (Test-ServiceInstalling $st) { $h = '|installing|' }
    elseif ($note) { $h = '|failed|' + $note }
    else { $h = '|none|' }
    $h = $h -replace '[^\x20-\x7E]', ' '
    return $h.Substring(0, [Math]::Min(240, $h.Length))
}

# The desktop app's view of this PC (agent 1.54.0): the signed "app" block (its record, the IT controls on it,
# how to reach IT) is kept in app-info.json in this folder (SYSTEM and administrators only). The Windows service
# reads it for the app; the app never reads this folder itself. No block from the server = the file goes.
$AppInfoFile = Join-Path $Cfg.Dir 'app-info.json'
# Self-service tools (agent 1.56.0): the Windows service runs the ones IT switched on (the "tools" list in the
# signed app block above) for the person at the PC, and leaves one small record per run in tool-runs\ (this
# folder: SYSTEM and administrators only). They go to the inventory with the check-in, then are deleted.
$ToolRunsDir = Join-Path $Cfg.Dir 'tool-runs'
function Send-ToolRuns {
    if (-not (Test-Path -LiteralPath $ToolRunsDir)) { return }
    $files = @(Get-ChildItem -LiteralPath $ToolRunsDir -Filter '*.json' -File -ErrorAction SilentlyContinue |
               Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Sort-Object Name | Select-Object -First 50)
    if (-not $files.Count) { return }
    $runs = @(); $done = @()
    foreach ($f in $files) {
        if ($f.Length -le 4096) {
            $r = Try-Get { Get-Content -LiteralPath $f.FullName -Raw -ErrorAction Stop | ConvertFrom-Json }
            if ($r -and $r.tool -and $r.key) { $runs += $r }
        }
        $done += $f.FullName
    }
    if ($runs.Count) {
        $resp = (Invoke-Server 'api/agent/checkin.php' 'POST' (@{ tool_runs = @($runs) } | ConvertTo-Json -Depth 4 -Compress) $Script:Base 60).Content | ConvertFrom-Json
        if (-not $resp.ok) { return }
    }
    foreach ($p in $done) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
}

function Update-AppInfo {
    $h = $Script:Hello
    if (-not $h -or $h.auth -ne 'device' -or -not (Test-Admin)) { return }
    if (-not $h.app_json) {
        if (Test-Path -LiteralPath $AppInfoFile) { Remove-Item -LiteralPath $AppInfoFile -Force -ErrorAction SilentlyContinue }
        return
    }
    $j = [string]$h.app_json
    if ([string]$h.app_sig -ne (Get-HmacHex (Get-SignKey) $j)) { Write-Log 'Desktop app: the block was ignored - the signature does not match.' 'WARN'; return }
    if ($j.Length -gt 65536) { return }
    $old = Try-Get { [IO.File]::ReadAllText($AppInfoFile) } ''
    if ($old -eq $j) { return }
    $tmp = $AppInfoFile + '.tmp'
    [IO.File]::WriteAllText($tmp, $j, (New-Object Text.UTF8Encoding $false))
    Move-Item -LiteralPath $tmp -Destination $AppInfoFile -Force
}

# The installer started earlier is still running (for at most an hour: a process id can be reused)
function Test-ServiceInstalling($St) {
    if (-not [long]$St['svc_pid'] -or ((Get-UnixNow) - [long]$St['svc_started']) -gt 3600) { return $false }
    return [bool](Try-Get { Get-Process -Id ([int]$St['svc_pid']) -ErrorAction Stop })
}

# msiexec's result in plain words
function Get-MsiExitText([int]$Code) {
    switch ($Code) {
        1603 { return 'The installer stopped with an error (1603); see msi\install.log in the agent folder.' }
        1618 { return 'Another installation was running (1618); trying again later.' }
        1619 { return 'The installer file could not be opened (1619).' }
        1625 { return 'A policy on this PC does not allow installing (1625).' }
        1638 { return 'Another version of the service is installed (1638).' }
        default { return ('The installer stopped with code {0}.' -f $Code) }
    }
}

function Invoke-ServiceMove {
    $h = $Script:Hello
    if (-not $h -or $h.auth -ne 'device' -or -not $h.wa_json) { return }
    if ([string]$h.wa_sig -ne (Get-HmacHex (Get-SignKey) ([string]$h.wa_json))) { Write-Log 'Windows service: the rollout block was ignored - the signature does not match.' 'WARN'; return }
    if (-not (Test-Admin)) { return }
    $W = ConvertFrom-Json ([string]$h.wa_json)
    $target = [string]$W.version
    if ($target -notmatch '^\d{1,4}\.\d{1,4}\.\d{1,6}$') { return }
    $arch = [string]$env:PROCESSOR_ARCHITEW6432; if (-not $arch) { $arch = [string]$env:PROCESSOR_ARCHITECTURE }
    $a = switch ($arch) { 'AMD64' { 'x64' } 'ARM64' { 'arm64' } default { '' } }
    if (-not $a -or -not $W.msi.$a) { return }
    $sha = ([string]$W.msi.$a.sha).ToLower(); $size = [long]$W.msi.$a.size
    if ($sha -notmatch '^[0-9a-f]{64}$' -or $size -le 0 -or $size -gt 200MB) { return }

    $i = Get-AgentServiceInfo
    $st = Read-State
    if ($i -and $i.version -and ([version]$i.version -ge [version]$target)) {
        if ($st['svc_note'] -or $st['svc_pid'] -or $st['svc_tries']) { Save-State @{ svc_note = $null; svc_pid = $null; svc_started = $null; svc_tries = $null; svc_next = $null; svc_for = $null } }
        return
    }
    # an install started earlier: still running, or how did it end
    if ([long]$st['svc_pid']) {
        if (Test-ServiceInstalling $st) { return }
        $log = Join-Path $SvcDir 'install.log'
        $code = Try-Get { if ((Get-Content -LiteralPath $log -ErrorAction Stop | Out-String) -match 'success or error status: (\d+)') { [int]$Matches[1] } else { -1 } } -1
        if ($code -eq 0 -or $code -eq 3010) { Save-State @{ svc_pid = $null; svc_started = $null; svc_note = $null }; return }
        $note = $(if ($code -ge 0) { Get-MsiExitText $code } else { 'The installer ended without installing the service.' })
        Save-State @{ svc_pid = $null; svc_started = $null; svc_note = $note }
        Write-Log ('Windows service: {0}' -f $note) 'WARN'
        return   # the next try waits for its time (set when this one started)
    }
    # a new version: start counting again, at a random moment within the spread
    $now = Get-UnixNow
    if ([string]$st['svc_for'] -ne $target) {
        $wait = [int]$W.spread; if ($wait -lt 0 -or $wait -gt 240) { $wait = 0 }
        Save-State @{ svc_for = $target; svc_tries = 0; svc_note = $null; svc_next = ($now + 60 * (Get-Random -Minimum 0 -Maximum ($wait + 1))) }
        $st = Read-State
    }
    if ([int]$st['svc_tries'] -ge 5 -or $now -lt [long]$st['svc_next']) { return }
    $tries = [int]$st['svc_tries'] + 1
    $after = @(3600, 21600, 86400, 86400)[[Math]::Min($tries - 1, 3)]   # 1 h, 6 h, then daily
    Save-State @{ svc_tries = $tries; svc_next = ($now + $after) }

    # the installer, from this PC's own server; kept only when it is exactly the signed one
    if (-not (Test-Path -LiteralPath $SvcDir)) { New-Item -ItemType Directory -Path $SvcDir -Force | Out-Null }
    $msi = Join-Path $SvcDir ('itinv-agent-' + $target + '-' + $a + '.msi')
    $have = (Test-Path -LiteralPath $msi) -and ((Try-Get { (Get-FileHash -LiteralPath $msi -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() }) -eq $sha)
    if (-not $have) {
        try {
            $r = Invoke-Server ('api/agent/msi.php?arch=' + $a) 'GET' $null $Script:Base 600
            $bytes = $r.RawContentStream.ToArray()
        } catch { Save-State @{ svc_note = ('Could not download the installer: {0}' -f (Get-ErrorText $_).message) }; return }
        if ($bytes.Length -ne $size -or (Get-Sha256HexBytes $bytes) -ne $sha) {
            Save-State @{ svc_note = 'The downloaded installer did not match its fingerprint - not used.' }
            Write-Log 'Windows service: the downloaded installer did not match its fingerprint - not used.' 'WARN'
            return
        }
        foreach ($f in @(Get-ChildItem -LiteralPath $SvcDir -Filter '*.msi' -File -ErrorAction SilentlyContinue)) { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue }
        [IO.File]::WriteAllBytes($msi + '.part', $bytes)
        Move-Item -LiteralPath ($msi + '.part') -Destination $msi -Force
    }
    $log = Join-Path $SvcDir 'install.log'
    Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue
    $margs = @('/i', ('"{0}"' -f $msi), '/qn', '/norestart', '/l*', ('"{0}"' -f $log))
    Write-Log ('Windows service: installing {0} ({1}).' -f $target, $(if ($i) { 'upgrade from ' + $i.version } else { 'first install' })) 'OK'
    $p = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') -ArgumentList $margs -PassThru -WindowStyle Hidden
    if ($i) {
        # an upgrade stops the service, which may have started this run: the next check-in reads the result
        Save-State @{ svc_pid = $p.Id; svc_started = $now; svc_note = $null }
        return
    }
    if (-not $p.WaitForExit(600000)) { Save-State @{ svc_pid = $p.Id; svc_started = $now; svc_note = $null }; return }
    $code = [int]$p.ExitCode
    if ($code -eq 0 -or $code -eq 3010) {
        Save-State @{ svc_note = $null; svc_pid = $null }
        Write-Log ('Windows service {0} installed; it takes the agent over now.' -f $target) 'OK'
    } else {
        if ($code -eq 1618) { Save-State @{ svc_tries = $tries - 1; svc_next = ($now + 900) } }
        Save-State @{ svc_note = (Get-MsiExitText $code); svc_pid = $null }
        Write-Log ('Windows service: {0}' -f (Get-MsiExitText $code)) 'WARN'
    }
}

function Test-ServiceSupervisor {
    $s = Try-Get { Get-Content -LiteralPath (Join-Path $Cfg.Dir 'service.json') -Raw -ErrorAction Stop | ConvertFrom-Json }
    if (-not $s -or -not $s.checkins) { return $false }
    $age = (Get-UnixNow) - [long]$s.at
    if ($age -lt 0 -or $age -gt 180) { return $false }
    $p = Try-Get { Get-Process -Id ([int]$s.pid) -ErrorAction Stop }
    return [bool]($p -and $p.ProcessName -eq 'ItInv.Agent.Service')
}

function Invoke-CheckIn {
    if (-not (Get-DeviceKey)) {
        # not enrolled yet: the full run enrols. While IT has not approved this PC (agent 1.34.0),
        # try about once an hour so an approval takes effect within the hour, not at the next daily run
        if (-not (Test-Path $Installed)) { return $true }
        $st0 = Read-State
        $last = $(if ($st0['enrol_try_at']) { [datetime]$st0['enrol_try_at'] } else { [datetime]::MinValue })
        if (((Get-Date) - $last).TotalMinutes -lt 55) { return $true }
        Save-State @{ enrol_try_at = (Get-Date).ToString('s') }
        if (-not (Enter-AgentLock 0)) { return $true }
        Exit-AgentLock
        return (Invoke-Report -Now)
    }
    # the Windows agent service runs the check-ins (agent 1.52.0): the scheduled task's run steps aside
    # while the service is alive, and takes over again by itself when it is not
    if (-not $Wake -and -not $Service -and (Test-ServiceSupervisor)) { return $true }
    if ($Quiet -and -not $Wake) { Start-Sleep -Seconds (Get-Random -Minimum 0 -Maximum $CheckInJitter) }
    if ($Wake) {
        # Woken by the server (1.27.0): something new is waiting. When the agent is busy (a report,
        # an install, a script), wait for it instead of giving up - its check-in started before
        # the change, so it would not pick it up. One woken check-in waits; wakes meanwhile are its.
        if (-not $Script:WakeMutex) { $Script:WakeMutex = New-Object Threading.Mutex($false, 'Global\it-inventory-agent-wake') }
        $waiter = $false
        try { $waiter = $Script:WakeMutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $waiter = $true }
        if (-not $waiter) { return $true }
        $got = $false
        try { $got = Enter-AgentLock 3600 } finally { try { $Script:WakeMutex.ReleaseMutex() } catch { } }
        if (-not $got) { return $true }
    } elseif (-not (Enter-AgentLock 0)) { return $true }        # a full run is busy - it does the work
    try {
        Start-StepTimes
        $st = Read-State
        # A longer check-in interval for this PC's site (Settings): not due yet = no network at all
        $ci = [int]$st['net_checkin']
        # connected live: the server wakes this PC when something changes, so poll less often
        $lv = Get-LiveHeartbeat
        if ($lv -and $lv.poll) { $ci = [Math]::Max($ci, [int]$lv.poll) }
        if (-not $Wake -and $ci -gt 15 -and $st['hello_at']) {
            $since = ((Get-Date) - [datetime]$st['hello_at']).TotalMinutes
            if ($since -ge 0 -and $since -lt ($ci - 3)) { try { Invoke-AdminGrantExpiry } catch { }; try { Invoke-AcOffline -NoUrls } catch { }; try { Invoke-SettingsPauseEnd } catch { }; return $true }
        }
        # web control: a DNS routing rule must never point at a filter that does not answer (agent 1.48.0)
        try { Repair-WebRule } catch { }
        $Script:QuietNet = $true
        $Script:Base = Find-Server
        $Script:QuietNet = $false
        Add-StepTime 'contacting the server'
        if (-not $Script:Base) {
            # offline: admin rights granted until a time still end on time; application control
            # pauses end on time too, and emergency notices are looked for at the emergency locations
            try { Invoke-AdminGrantExpiry } catch { }
            try { Invoke-AcOffline } catch { Write-Log ('App control (offline): {0}' -f (Get-InnerMessage $_)) 'WARN' }
            try { Invoke-SettingsPauseEnd } catch { Write-Log ('Settings (offline): {0}' -f (Get-InnerMessage $_)) 'WARN' }
            $last = $(if ($st['net_warn_at']) { [datetime]$st['net_warn_at'] } else { [datetime]::MinValue })
            if (((Get-Date) - $last).TotalMinutes -ge 60) {
                Write-Log ('Check-in: no server could be reached ({0}).' -f ((Get-ServerList) -join ', ')) 'WARN'
                Save-State @{ net_warn_at = (Get-Date).ToString('s') }
            }
            return $false
        }
        # a newer agent, or a full report overdue: hand over to a full run
        # (a full report waits while a call is in progress; the light work below still runs)
        $overdue = -not $st['last_ok'] -or ((Get-Date) - [datetime]$st['last_ok']).TotalHours -ge 20 -or $st['full_pending']
        if ($overdue -and (Test-Postpone 'the full report')) { $overdue = $false; Save-State @{ full_pending = $true } }
        if ($Script:Hello.update) {
            Exit-AgentLock
            $h = Update-BeforeRun $false $true
            if ($null -ne $h) { $Script:StepLog = $null; return $h }
            # not updated (refused, or tried less than 6 hours ago): carry on with this version
            if (-not (Enter-AgentLock 120)) { return $true }
        }
        if ($overdue) {
            Exit-AgentLock
            Write-Log $(if ($st['full_pending']) { 'Check-in: sending the full report that was put off.' } else { 'Check-in: the last full report is overdue - sending one now.' })
            $Script:StepLog = $null
            return (Invoke-Report -Now)
        }
        $ok      = $true
        $changed = $false
        $rev = $(if ($null -ne $Script:Hello.policy_json) { Get-Sha256Hex ([string]$Script:Hello.policy_json) } else { '' })
        $due = -not $st['policy_at'] -or ((Get-Date) - [datetime]$st['policy_at']).TotalHours -ge 6
        if ($rev -ne [string]$st['policy_rev'] -or $due) {
            $res = Invoke-Policies
            if ($null -eq $res) {
                # an older server: nothing to apply
            } elseif ($res.error) {
                Write-Log ('Check-in: policies not applied ({0}).' -f $res.error) 'WARN'
                $ok = $false
            } else {
                $changed = @($res.items | Where-Object { $_.status -eq 'applied' -or $_.status -eq 'removed' }).Count -gt 0
                try {
                    $r = (Invoke-Server 'api/agent/checkin.php' 'POST' (@{ policy = $res } | ConvertTo-Json -Depth 8 -Compress) $Script:Base 60).Content | ConvertFrom-Json
                    if ($r.ok) { Save-State @{ policy_rev = $rev; policy_at = (Get-Date).ToString('s') } } else { $ok = $false }
                } catch {
                    Write-Log ('Check-in: the results could not be sent: {0}' -f (Get-ErrorText $_).message) 'WARN'
                    $ok = $false
                }
            }
        }
        Add-StepTime 'policies'
        # Local admin password: change it when due, asked for, or used (agent 1.14.0)
        $null = Invoke-LapsCycle
        Add-StepTime 'LAPS'
        # Application control: apply / undo its rules, send what ran (agent 1.31.0)
        try { $null = Invoke-AppControl } catch { Write-Log ('App control: {0}' -f (Get-InnerMessage $_)) 'WARN' }
        Add-StepTime 'app control: saving its state'
        # Web control: browser options, the filter and its lists, the guard task (agent 1.48.0)
        try { Invoke-WebControl } catch { Write-Log ('Web control: {0}' -f (Get-InnerMessage $_)) 'WARN' }
        Add-StepTime 'web control'
        # The Windows agent service, when the inventory rolls it out to this PC (agent 1.53.0)
        try { Invoke-ServiceMove } catch { Write-Log ('Windows service: {0}' -f (Get-InnerMessage $_)) 'WARN' }
        Add-StepTime 'Windows service'
        # The desktop app's view of this PC, for the Windows service (agent 1.54.0)
        try { Update-AppInfo } catch { Write-Log ('Desktop app: {0}' -f (Get-InnerMessage $_)) 'WARN' }
        # ... and the records of the tools it ran (agent 1.56.0)
        try { Send-ToolRuns } catch { Write-Log ('Desktop app tools: the records could not be sent ({0}); they go with the next check-in.' -f (Get-InnerMessage $_)) 'WARN' }
        Add-StepTime 'desktop app'
        # a local administrator's request the server block did not cover (older server)
        if (Test-Path $AcRequestFile) { try { Invoke-AcOffline -NoUrls } catch { } }
        # self-check about once an hour: tasks, folder permissions, its own script (agent 1.35.0)
        try { Invoke-AgentHealth } catch { Write-Log ('Self-check: {0}' -f (Get-InnerMessage $_)) 'WARN' }
        Add-StepTime 'self-check'
        # Software actions (uninstall / install / update) - then the software list goes too
        $sw = $false
        try { $sw = Invoke-SoftwareActions } catch { Write-Log ('Software actions: {0}' -f $_.Exception.Message) 'WARN' }
        Add-StepTime 'software actions'
        # Scripts from the library, approved with the offline recovery key (agent 1.25.0)
        try { if (Invoke-ScriptRuns) { $sw = $true } } catch { Write-Log ('Scripts: {0}' -f $_.Exception.Message) 'WARN' }
        Add-StepTime 'scripts'
        # A status update (only what changed): every quick_minutes, and straight after a
        # policy or a software action changed something, so the console shows it
        $qm = [int]$Script:Hello.quick_minutes
        if ($qm -gt 0 -or $sw) {
            $st   = Read-State
            $last = [datetime]::MinValue
            foreach ($k in @('quick_at', 'last_ok')) { if ($st[$k]) { $t = [datetime]$st[$k]; if ($t -gt $last) { $last = $t } } }
            if ($changed -or $sw -or ((Get-Date) - $last).TotalMinutes -ge ($qm - 2)) {
                if (-not (Test-Postpone 'the status update')) {
                    if (-not (Invoke-QuickReport -WithSoftware:$sw)) { $ok = $false }
                }
            }
        }
        Add-StepTime 'status update'
        return $ok
    } finally { Write-StepTimes 'Check-in'; Exit-AgentLock }
}

# The status update from the check-in (Windows, disks, network, security, management)
function Invoke-QuickReport([switch]$WithSoftware) {
    try {
        $data = Get-DeviceData -Quick
        if ($WithSoftware) { $data['software'] = Get-Software }
        $resp = Send-DeviceData $data 'quick'
    } catch {
        Write-Log ('Status update not sent: {0}' -f $_.Exception.Message) 'WARN'
        return $false
    }
    if ($null -eq $resp) { return $true }                        # no full report to build on yet
    if (-not $resp.ok) { Write-Log ('Status update not accepted: {0}' -f $resp.message) 'WARN'; return $false }
    Save-State @{ quick_at = (Get-Date).ToString('s') }
    return $true
}

# The check-in task: every 15 minutes, all day, as SYSTEM
function Register-CheckInTask {
    $tn = $Cfg.TaskName + ' - check-in'
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -CheckIn -Quiet' -f $Installed)
    $trigger = New-ScheduledTaskTrigger -Daily -At '00:00'
    $trigger.Repetition = (New-ScheduledTaskTrigger -Once -At '00:00' -RepetitionInterval (New-TimeSpan -Minutes 15) -RepetitionDuration (New-TimeSpan -Hours 24)).Repetition
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                    -ExecutionTimeLimit (New-TimeSpan -Hours 2) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $tn -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
        -Description ('Checks in with {0} every 15 minutes for policy changes. Remove: {1} -Uninstall' -f $Cfg.Org, $Installed) `
        -Force | Out-Null
    Write-Log ('Scheduled task "{0}": every 15 minutes.' -f $tn) 'OK'
}

# Scheduled task: each PC gets its own times (spread over a morning and an afternoon
# window) so the whole company does not report in the same minute.
function Register-AgentTask {
    $m = Get-Random -Minimum 0 -Maximum 180      # 09:00 - 11:59
    $e = Get-Random -Minimum 0 -Maximum 240      # 13:00 - 16:59
    $t1 = (Get-Date).Date.AddHours(9).AddMinutes($m)
    $t2 = (Get-Date).Date.AddHours(13).AddMinutes($e)
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Run -Quiet' -f $Installed)
    $triggers = @(
        (New-ScheduledTaskTrigger -Daily -At $t1 -RandomDelay (New-TimeSpan -Minutes 20)),
        (New-ScheduledTaskTrigger -Daily -At $t2 -RandomDelay (New-TimeSpan -Minutes 20)),
        (New-ScheduledTaskTrigger -AtStartup)
    )
    $triggers[2].Delay = 'PT10M'
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                    -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $Cfg.TaskName -Action $action -Trigger $triggers -Principal $principal -Settings $settings `
        -Description ('Sends this PC''s hardware and health details to {0} ({1}). Remove: {2} -Uninstall' -f $Cfg.Org, ($Cfg.Servers -join ', '), $Installed) `
        -Force | Out-Null
    Write-Log ('Scheduled task "{0}": daily around {1} and {2}, and after start-up.' -f $Cfg.TaskName, $t1.ToString('HH:mm'), $t2.ToString('HH:mm')) 'OK'
    Register-CheckInTask
}

# Logs readable by every user on the PC (no secrets in them); the rest of the folder stays admin-only
function Set-LogAccess {
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
    & icacls.exe $LogDir /grant '*S-1-5-32-545:(OI)(CI)RX' /C /Q 2>&1 | Out-Null
}

# An installed agent that updated itself brings its task and folder up to date too
function Update-Installation {
    if ($PSCommandPath -ne $Installed -or -not (Test-Admin)) { return }
    $st = Read-State
    if ([int]$st['schedule'] -ge $ScheduleVersion) { return }
    try {
        Register-AgentTask
        Set-LogAccess
        Save-State @{ schedule = $ScheduleVersion }
    } catch {
        Write-Log ('Could not update the scheduled task: {0}' -f $_.Exception.Message) 'WARN'
    }
}
function Invoke-Report([switch]$Now) {
    if (-not ($Force -or $Now) -and (Test-Path $StateFile)) {
        $s = Try-Get { Get-Content $StateFile -Raw | ConvertFrom-Json }
        if ($s -and $s.last_ok) {
            $ago = ((Get-Date) - [datetime]$s.last_ok).TotalHours
            if ($ago -lt $MinHoursBetweenReports) {
                # just updated by a check-in (older agents hand over as a report run): the check-in's
                # work - policies, scripts, software - is still to do, so do it now (1.29.0)
                if ($Updated) {
                    Write-Log 'Updated: the last report is recent, so this run does the check-in instead.'
                    $script:Wake = $true
                    return (Invoke-CheckIn)
                }
                Write-Log ('Skipped: the last report went {0:N0} minutes ago (run with -Force to send anyway).' -f ($ago * 60))
                return $true
            }
        }
    }
    # Scheduled runs: wait a random moment so PCs switched on together do not all call at once
    if ($Run -and $Quiet -and -not $Force -and -not $Updated) {
        $wait = Get-Random -Minimum 0 -Maximum $JitterSeconds
        Write-Log ('Waiting {0} s before contacting the server.' -f $wait)
        Start-Sleep -Seconds $wait
    }
    $Script:Base = Find-Server
    if (-not $Script:Base) {
        Write-Log ('No server could be reached ({0}). Trying again at the next run.' -f ((Get-ServerList) -join ', ')) 'ERROR'
        try { Invoke-AdminGrantExpiry } catch { }
        return $false
    }
    # A newer version first: it does this run instead of us
    $handed = Update-BeforeRun ([bool]($Force -or $Now))
    if ($null -ne $handed) { return $handed }
    Update-Installation
    # A call in progress: a scheduled run waits for it to end (up to 15 minutes, at no cost);
    # otherwise the report goes at the first check-in after the call
    if (($Run -or $CheckIn) -and (Test-Postpone 'the full report')) {
        $clear = $false
        if ($Run -and $Quiet -and -not $Now -and -not $Updated) {
            for ($i = 0; $i -lt 30; $i++) { Start-Sleep -Seconds 30; if (-not (Test-Postpone 'the full report')) { $clear = $true; break } }
        }
        if (-not $clear) {
            Save-State @{ full_pending = $true }
            Write-Log 'Full report put off: a call is in progress. It goes at a check-in after the call.'
            return $true
        }
    }
    # One run at a time: wait for a check-in that is busy (they take seconds)
    if (-not (Enter-AgentLock 120)) { Write-Log 'Another agent run is still busy - going ahead anyway.' 'WARN' }
    # Policy settings first, so the report (and its compliance checks) shows the result
    try { $Script:PolicyResult = Invoke-Policies } catch { Write-Log ('Policies could not be applied: {0}' -f $_) 'ERROR'; $Script:PolicyResult = [ordered]@{ error = [string]$_ } }
    # Software actions too, so the report's software list shows the result
    try { $null = Invoke-SoftwareActions } catch { Write-Log ('Software actions: {0}' -f $_.Exception.Message) 'WARN' }
    try { $null = Invoke-ScriptRuns } catch { Write-Log ('Scripts: {0}' -f $_.Exception.Message) 'WARN' }
    # Local admin password (LAPS), so the report shows its state
    $lapsNow = Invoke-LapsCycle
    try { $null = Invoke-AppControl } catch { Write-Log ('App control: {0}' -f (Get-InnerMessage $_)) 'WARN' }
    try { Invoke-AgentHealth } catch { Write-Log ('Self-check: {0}' -f (Get-InnerMessage $_)) 'WARN' }
    Write-Log ('Collecting device data (agent v{0}, as {1})' -f $AgentVersion, [Security.Principal.WindowsIdentity]::GetCurrent().Name)
    $sw   = [Diagnostics.Stopwatch]::StartNew()
    $data = Get-DeviceData
    if ($null -ne $lapsNow) { $data['laps'] = $lapsNow }
    $json = $data | ConvertTo-Json -Depth 8 -Compress
    try { Set-Content -Path (Join-Path $Cfg.Dir 'last-report.json') -Value ($data | ConvertTo-Json -Depth 8) -Encoding UTF8 } catch { }
    Write-Log ('Collected in {0:N1} s ({1:N0} KB). Sending to {2}' -f $sw.Elapsed.TotalSeconds, ($json.Length / 1KB), $Script:Base)
    # the server takes one report per PC every 2 minutes: wait if a status update just went
    $qs = Read-State
    if ($qs['quick_at']) {
        $ago = ((Get-Date) - [datetime]$qs['quick_at']).TotalSeconds
        if ($ago -ge 0 -and $ago -lt 125) { Start-Sleep -Seconds ([int](125 - $ago)) }
    }
    try {
        $resp = Send-DeviceData $data 'full'
    } catch {
        Write-Log $_.Exception.Message 'ERROR'
        return $false
    }
    if (-not $resp.ok) {
        Write-Log ('The server did not accept the report: {0}' -f $resp.message) 'ERROR'
        return $false
    }
    if ($resp.device_key) {
        # Enrolled (or re-enrolled): keep this PC's own key next to the agent
        New-Item -ItemType Directory -Path $Cfg.Dir -Force | Out-Null
        Set-Content -Path $KeyFile -Value $resp.device_key -Encoding ASCII
        Write-Log ('Linked to asset #{0} ({1}).' -f $resp.asset_id, $resp.asset_label) 'OK'
    }
    Write-Log ('Sent ({0}). {1}' -f $Script:SentInfo, $resp.message) 'OK'
    Save-State @{ last_ok = (Get-Date).ToString('s'); version = $AgentVersion; last_server = $Script:Base; full_pending = $null }
    if ($Script:Hello -and $null -ne $Script:Hello.policy_json -and $Script:PolicyResult -and -not $Script:PolicyResult.error) {
        Save-State @{ policy_rev = (Get-Sha256Hex ([string]$Script:Hello.policy_json)); policy_at = (Get-Date).ToString('s') }
    }
    Save-ServerList $resp
    return $true
}

# ------------------------------------------------------- install / remove ---

function Install-Agent {
    if (-not (Test-Admin)) {
        Write-Host 'Administrator rights are needed - Windows will ask for them now...' -ForegroundColor Yellow
        try {
            Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $PSCommandPath)
        } catch {
            Write-Host 'Not installed: the administrator prompt was cancelled.' -ForegroundColor Red
            Pause-IfInteractive
        }
        return
    }
    Write-Host ''
    Write-Host ('  {0} - device agent v{1}' -f $Cfg.Org, $AgentVersion) -ForegroundColor Cyan
    Write-Host ('  This computer: {0}   (must match the asset''s {1})' -f $env:COMPUTERNAME, $Cfg.IdName) -ForegroundColor Cyan
    Write-Host ''
    # Run by a deployment tool (Action1, Intune, GPO...) as SYSTEM: no window, nobody to answer
    $unattended = -not [Environment]::UserInteractive

    # Already installed (a deployment job running again): leave it, or only bring the file up to date
    $task = Try-Get { Get-ScheduledTask -TaskName $Cfg.TaskName -ErrorAction Stop }
    if (-not $Force -and $task -and (Test-Path $Installed) -and $PSCommandPath -ne $Installed) {
        $iv = Try-Get { if ([string](Get-Content $Installed -Raw) -match "AgentVersion = '([0-9.]+)'") { $Matches[1] } }
        if ($PSCommandPath -and $iv -and ([version]$AgentVersion -gt [version]$iv)) {
            Copy-Item -Path $PSCommandPath -Destination $Installed -Force
            Write-Log ('Already installed; updated it from v{0} to v{1}.' -f $iv, $AgentVersion) 'OK'
        } else {
            Write-Log ('Already installed (v{0}) with its scheduled task - nothing to do. Run with -Force to reinstall.' -f $iv) 'OK'
        }
        return
    }

    # Run from pasted text rather than a file (some deployment tools do): fetch a signed copy
    $source = $null
    if (-not $PSCommandPath) {
        $Script:Base = Find-Server
        if (-not $Script:Base) { throw ('No server could be reached ({0}).' -f ((Get-ServerList) -join ', ')) }
        $source = Get-ServerScript -AllowSame
    }

    # A folder left by an earlier attempt or install: stop the task, take the folder
    # back and reset its permissions, so a re-install never hits "access denied"
    if (Test-Path $Cfg.Dir) { Reset-AgentFolder }
    New-Item -ItemType Directory -Path $Cfg.Dir -Force | Out-Null
    # The folder holds this PC's key: SYSTEM and administrators only. Set on the folder
    # before anything is written into it, so the files simply inherit it.
    & icacls.exe $Cfg.Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /C /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw ('Could not set the permissions of {0} (icacls exit code {1}).' -f $Cfg.Dir, $LASTEXITCODE) }
    & icacls.exe $Cfg.Dir /setowner '*S-1-5-32-544' /C /Q 2>&1 | Out-Null
    Set-LogAccess
    if ($source) {
        Set-Content -Path $Installed -Value $source -Encoding UTF8
    } elseif ($PSCommandPath -ne $Installed) {
        try { Copy-Item -Path $PSCommandPath -Destination $Installed -Force }
        catch { throw ('Could not copy the agent to {0}: {1}' -f $Installed, $_.Exception.Message) }
    }
    Try-Get { Unblock-File -Path $Installed } | Out-Null
    Set-Content -Path (Join-Path $Cfg.Dir 'task.txt') -Value $Cfg.TaskName -Encoding UTF8
    Save-State @{ agent_hash = (Get-AgentFileHash) }
    Write-Log ('Installed to {0}' -f $Cfg.Dir) 'OK'

    Register-AgentTask
    Save-State @{ schedule = $ScheduleVersion }

    if ($unattended) {
        # Deployed to many PCs at once: let the task send the first report, after its random wait
        Try-Get { Start-ScheduledTask -TaskName $Cfg.TaskName -ErrorAction Stop } | Out-Null
        Write-Log 'Installed. The first report goes out within about 10 minutes (each PC waits a random moment).' 'OK'
        return
    }
    Write-Log 'Sending the first report...'
    if (Invoke-Report -Now) {
        Write-Host ''
        Write-Host 'Done. The data now shows on the asset page.' -ForegroundColor Green
    } else {
        Write-Host ''
        Write-Host ('Installed, but the first report did not go through (see the message above and {0}\agent.log).' -f $LogDir) -ForegroundColor Yellow
        Write-Host ('If no asset has the {0} "{1}" yet, add it to the asset - the task keeps trying twice a day.' -f $Cfg.IdName, $env:COMPUTERNAME) -ForegroundColor Yellow
    }
    Pause-IfInteractive
}

# -Setup (agent 1.50.0): the Windows installer's service runs the template with a setup file. Fetch the
# current agent - publisher-signed, checked against the keys in this template - fill in this site's
# values and run its normal install (unattended: folder, permissions, tasks; an agent that is already
# installed is left as it is). setup-result.json next to the setup file tells the service where it went.
function Invoke-Setup {
    if (-not (Test-Admin)) { throw 'The setup must run as SYSTEM or as an administrator.' }
    if (-not @($Cfg.Servers).Count) { throw 'The setup file gives no server address (https://...).' }
    if (-not $Cfg.FleetKey) { throw 'The setup file gives no enrolment token.' }
    $result = Join-Path $Cfg.Dir 'setup-result.json'
    Remove-Item -LiteralPath $result -Force -ErrorAction SilentlyContinue
    $Script:Base = Find-Server
    if (-not $Script:Base) { throw ('No server could be reached ({0}).' -f ((Get-ServerList) -join ', ')) }
    $text = Get-ServerScript -AllowSame
    $v = $Script:CodeValues
    $f = Join-Path $Cfg.Dir 'agent-setup.ps1'
    Set-Content -Path $f -Value $text -Encoding UTF8
    Write-Log ('Fetched agent v{0} from {1} (code signed by publisher key {2}); installing it.' -f $Script:CodeVersion, $Script:Base, ([string]$Script:CodeSignedBy).Substring(0, 16)) 'OK'
    try {
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $f -Quiet -NoPause
        $code = $LASTEXITCODE
    } finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    $dir = Join-Path $env:ProgramData ([string]$v.dir)
    $ok = ($code -eq 0 -and (Test-Path -LiteralPath (Join-Path $dir 'agent.ps1')))
    $out = [ordered]@{ ok = $ok; version = $Script:CodeVersion; dir = $dir; task = [string]$v.task; server = $Script:Base; exit = $code; at = (Get-Date).ToString('s') }
    Set-Content -Path $result -Value ($out | ConvertTo-Json) -Encoding UTF8
    if (-not $ok) { throw ('The agent install did not finish (exit code {0}); see the agent log in {1}.' -f $code, (Join-Path $dir 'logs')) }
    Write-Log ('Installed agent v{0} in {1}.' -f $Script:CodeVersion, $dir) 'OK'
}

# Stop the task and give administrators the folder back with default permissions
function Reset-AgentFolder {
    Try-Get { Stop-ScheduledTask -TaskName $Cfg.TaskName -ErrorAction Stop } | Out-Null
    Try-Get { Stop-ScheduledTask -TaskName ($Cfg.TaskName + ' - check-in') -ErrorAction Stop } | Out-Null
    & takeown.exe /F $Cfg.Dir /R /A /D Y 2>&1 | Out-Null
    & icacls.exe $Cfg.Dir /reset /T /C /Q 2>&1 | Out-Null
}

function Uninstall-Agent {
    if (-not (Test-Admin)) { throw 'Run this as administrator to uninstall.' }
    Try-Get { Unregister-ScheduledTask -TaskName $Cfg.TaskName -Confirm:$false -ErrorAction Stop } | Out-Null
    Try-Get { Unregister-ScheduledTask -TaskName ($Cfg.TaskName + ' - check-in') -Confirm:$false -ErrorAction Stop } | Out-Null
    Try-Get { Stop-ScheduledTask -TaskName ($Cfg.TaskName + ' - live') -ErrorAction Stop } | Out-Null
    Try-Get { Unregister-ScheduledTask -TaskName ($Cfg.TaskName + ' - live') -Confirm:$false -ErrorAction Stop } | Out-Null
    Try-Get { Unregister-ScheduledTask -TaskName ($Cfg.TaskName + ' - blocked') -Confirm:$false -ErrorAction Stop } | Out-Null
    Try-Get { Stop-ScheduledTask -TaskName ($Cfg.TaskName + ' - web filter') -ErrorAction Stop } | Out-Null
    Try-Get { Unregister-ScheduledTask -TaskName ($Cfg.TaskName + ' - web filter') -Confirm:$false -ErrorAction Stop } | Out-Null
    # the application control rules this agent applied go with it
    try { Remove-AppControl } catch { }
    # web control: the DNS routing rule, the filter and the browser options it set
    try { [void](Remove-WebRule); Stop-WebProcs; $wst = Read-WebJson $WebStateFile; [void](Set-WebBrowser $null $wst) } catch { }
    if (Test-Path $Cfg.Dir) {
        Reset-AgentFolder
        Remove-Item -Path $Cfg.Dir -Recurse -Force
    }
    Write-Host ('Removed the scheduled tasks "{0}" and "{0} - check-in", and {1}.' -f $Cfg.TaskName, $Cfg.Dir) -ForegroundColor Green
}

# -------------------------------------------------------------------- main ---

try {
    if ($Uninstall)   { Uninstall-Agent }
    elseif ($Pause -or $Resume -or $Notice) { Invoke-AcLocalRequest }
    elseif ($Blocked) {
        try { Invoke-AcBlockedNotice } catch { Write-Log ('App control: the blocked-program notice: {0}' -f (Get-InnerMessage $_)) 'WARN' }
        try { Invoke-DcBlockedNotice } catch { Write-Log ('Device control: the blocked-drive notice: {0}' -f (Get-InnerMessage $_)) 'WARN' }
    }
    elseif ($Collect) { Get-DeviceData | ConvertTo-Json -Depth 8 }
    elseif ($WebGuard) { Invoke-WebGuard }          # not low impact: every name on the PC goes through its filter
    elseif ($CheckIn) { Set-LowImpact; if (-not (Invoke-CheckIn)) { exit 1 } }
    elseif ($Listen)  { Set-LowImpact; Invoke-Listen }
    elseif ($Run)     { Set-LowImpact; if (-not (Invoke-Report)) { exit 1 } }
    elseif ($Setup)   { Invoke-Setup }
    else              { Install-Agent }
} catch {
    Write-Log $_.Exception.Message 'ERROR'
    if (-not $Run) { Pause-IfInteractive }
    exit 1
}
