# EagleEye endpoint inventory for Windows (PowerShell 5.1+). Read-only: it only queries
# CIM/WMI, the registry and built-in cmdlets. Prints one JSON document on stdout.
# Each section is independent; a failing section is reported in "errors" and left null.
#
# Per-user software (every signed-in user's hive under HKEY_USERS; the agent always asks for
# it) and local administrator account names (the agent never asks: only their count is sent)
# are read only when requested with the switches below.
param(
    [switch]$IncludeUserSoftware,
    [switch]$IncludeAdminNames
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$errors = New-Object System.Collections.Generic.List[string]

function Section([string]$name, [scriptblock]$block) {
    try { & $block } catch { $errors.Add("${name}: $($_.Exception.Message)"); $null }
}
function Iso($value) {
    if ($null -eq $value -or "$value" -eq '') { return $null }
    try { return ([datetime]$value).ToUniversalTime().ToString('o') } catch { return $null }
}
function RegValue([string]$path, [string]$name) {
    try { return (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name } catch { return $null }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

$cs   = Section 'computer_system'  { Get-CimInstance Win32_ComputerSystem }
$csp  = Section 'computer_product' { Get-CimInstance Win32_ComputerSystemProduct }
$bios = Section 'bios'             { Get-CimInstance Win32_BIOS }
$os   = Section 'os'               { Get-CimInstance Win32_OperatingSystem }
$encl = Section 'enclosure'        { Get-CimInstance Win32_SystemEnclosure | Select-Object -First 1 }
$cv   = Section 'os_registry'      { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' }

$cpus = Section 'cpu' {
    ,@(Get-CimInstance Win32_Processor | ForEach-Object {
        [ordered]@{ name = "$($_.Name)".Trim(); cores = [int]$_.NumberOfCores; threads = [int]$_.NumberOfLogicalProcessors }
    })
}
$disks = Section 'disks' {
    ,@(Get-PhysicalDisk | ForEach-Object {
        [ordered]@{ model = "$($_.FriendlyName)".Trim(); media = [string]$_.MediaType; bus = [string]$_.BusType; size_bytes = [int64]$_.Size }
    })
}
$volumes = Section 'volumes' {
    ,@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
        [ordered]@{ drive = $_.DeviceID; filesystem = $_.FileSystem; size_bytes = [int64]$_.Size; free_bytes = [int64]$_.FreeSpace }
    })
}

$hotfixes = Section 'hotfixes' {
    ,@(Get-HotFix | ForEach-Object {
        [ordered]@{ id = $_.HotFixID; description = $_.Description; installed_on = (Iso $_.InstalledOn) }
    })
}
$pendingReboot = Section 'pending_reboot' {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )
    [bool](@($keys | Where-Object { Test-Path $_ }).Count)
}

$software = Section 'software' {
    $roots = @(
        @{ path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*';             scope = 'machine'; arch = 'x64' },
        @{ path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; scope = 'machine'; arch = 'x86' }
    )
    # Per-user installs of every signed-in user (their registry hives are loaded under HKEY_USERS).
    # Not HKCU: the agent service runs as SYSTEM, whose own HKCU holds no one's programs.
    if ($IncludeUserSoftware) {
        Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
            Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' } | ForEach-Object {
                $roots += @{ path = "Registry::HKEY_USERS\$($_.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"; scope = 'user'; arch = $null }
            }
    }
    ,@(foreach ($root in $roots) {
        Get-ItemProperty -Path $root.path -ErrorAction SilentlyContinue | Where-Object {
            $_.DisplayName -and $_.SystemComponent -ne 1 -and -not $_.ParentKeyName -and
            $_.ReleaseType -notin @('Update', 'Hotfix', 'Security Update') -and
            [string]$_.UninstallString -notmatch '--uninstall-app-id='      # a Chrome/Edge web-app shortcut, not a program
        } | ForEach-Object {
            [ordered]@{
                name = [string]$_.DisplayName; version = [string]$_.DisplayVersion; publisher = [string]$_.Publisher
                install_date = [string]$_.InstallDate; scope = $root.scope; arch = $root.arch
            }
        }
    })
}

$interfaces = Section 'interfaces' {
    $ips = @(Get-NetIPAddress -ErrorAction SilentlyContinue)
    ,@(Get-NetAdapter | ForEach-Object {
        $index = $_.ifIndex
        [ordered]@{
            name = $_.Name; description = $_.InterfaceDescription; mac = $_.MacAddress; status = [string]$_.Status
            virtual = [bool]$_.Virtual; hardware = [bool]$_.HardwareInterface; speed_bps = [int64]$_.ReceiveLinkSpeed
            ipv4 = @($ips | Where-Object { $_.InterfaceIndex -eq $index -and $_.AddressFamily -eq 'IPv4' } | ForEach-Object { $_.IPAddress })
            ipv6 = @($ips | Where-Object { $_.InterfaceIndex -eq $index -and $_.AddressFamily -eq 'IPv6' } | ForEach-Object { $_.IPAddress })
        }
    })
}

$listening = Section 'listening' {
    $names = @{}
    Get-Process | ForEach-Object { $names[[int]$_.Id] = $_.ProcessName }
    $tcp = @(Get-NetTCPConnection -State Listen | ForEach-Object {
        [ordered]@{ protocol = 'tcp'; address = $_.LocalAddress; port = [int]$_.LocalPort; pid = [int]$_.OwningProcess; process = $names[[int]$_.OwningProcess] }
    })
    $udp = @(Get-NetUDPEndpoint | Where-Object { $_.LocalPort -lt 49152 } | ForEach-Object {
        [ordered]@{ protocol = 'udp'; address = $_.LocalAddress; port = [int]$_.LocalPort; pid = [int]$_.OwningProcess; process = $names[[int]$_.OwningProcess] }
    })
    ,@($tcp + $udp)
}

$firewall = Section 'firewall' {
    ,@(Get-NetFirewallProfile | ForEach-Object { [ordered]@{ profile = [string]$_.Name; enabled = ([string]$_.Enabled -eq 'True') } })
}
$defender = Section 'defender' {
    $mp = Get-MpComputerStatus
    [ordered]@{
        service_enabled = [bool]$mp.AMServiceEnabled; antivirus_enabled = [bool]$mp.AntivirusEnabled
        realtime_enabled = [bool]$mp.RealTimeProtectionEnabled; signature_age_days = [int]$mp.AntivirusSignatureAge
        signature_updated = (Iso $mp.AntivirusSignatureLastUpdated); product_version = [string]$mp.AMProductVersion
    }
}
$antivirus = Section 'antivirus_products' {
    ,@(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct | ForEach-Object {
        [ordered]@{ name = [string]$_.displayName; product_state = [int]$_.productState }
    })
}
$bitlocker = $null
if ($isAdmin) {
    $bitlocker = Section 'bitlocker' {
        ,@(Get-BitLockerVolume | ForEach-Object {
            [ordered]@{ drive = $_.MountPoint; protection = [string]$_.ProtectionStatus; status = [string]$_.VolumeStatus }
        })
    }
}
$tpm = $null
if ($isAdmin) {
    $tpm = Section 'tpm' { $t = Get-Tpm; [ordered]@{ present = [bool]$t.TpmPresent; ready = [bool]$t.TpmReady } }
}
$smb1 = $null
if ($isAdmin) {
    $smb1 = Section 'smb1' { [bool](Get-SmbServerConfiguration).EnableSMB1Protocol }
}
$adminMembers = Section 'local_admins' { ,@(Get-LocalGroupMember -SID 'S-1-5-32-544') }
$localAdminCount = if ($null -eq $adminMembers) { $null } else { @($adminMembers).Count }
$localAdmins = $null
if ($IncludeAdminNames -and $null -ne $adminMembers) {
    $localAdmins = @($adminMembers | ForEach-Object {
        [ordered]@{ name = [string]$_.Name; kind = [string]$_.ObjectClass; source = [string]$_.PrincipalSource }
    })
}

$secureBoot = RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
$enableLua  = RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
$denyRdp    = RegValue 'HKLM:\System\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'

# Security baseline facts: raw values only, judged by the server (workers/src/lib/baseline.ts,
# CIS Level 1). Unreadable stays null. Local security policy, SMB signing, the audit policy and
# the Security log need Administrator (the service runs as SYSTEM).
$secpol = $null; $smbSigning = $null; $auditLogon = $null; $securityLogKb = $null
if ($isAdmin) {
    $secpol = Section 'baseline_secpol' {
        $cfg = Join-Path $env:TEMP "eagleeye-secpol-$PID.inf"
        try {
            $null = & secedit.exe /export /cfg $cfg /areas SECURITYPOLICY /quiet
            $kv = @{}
            foreach ($line in Get-Content -LiteralPath $cfg -Encoding Unicode) {
                if ($line -match '^\s*(\w+)\s*=\s*(.*?)\s*$') { $kv[$Matches[1]] = $Matches[2].Trim('"') }
            }
            function IntOf($key) { if ($kv.ContainsKey($key) -and $kv[$key] -match '^-?\d+$') { [int]$kv[$key] } else { $null } }
            [ordered]@{
                min_password_length = (IntOf 'MinimumPasswordLength'); password_complexity = (IntOf 'PasswordComplexity')
                max_password_age = (IntOf 'MaximumPasswordAge'); lockout_threshold = (IntOf 'LockoutBadCount')
                lockout_duration = (IntOf 'LockoutDuration'); guest_enabled = (IntOf 'EnableGuestAccount')
                admin_enabled = (IntOf 'EnableAdminAccount'); admin_name = $kv['NewAdministratorName']
            }
        } finally { Remove-Item -LiteralPath $cfg -ErrorAction SilentlyContinue }
    }
    $smbSigning = Section 'baseline_smb_signing' { [bool](Get-SmbServerConfiguration).RequireSecuritySignature }
    # Logon subcategory by GUID (the name is translated); the setting text may be translated too.
    $auditLogon = Section 'baseline_audit' {
        $csv = & auditpol.exe /get '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}' /r | Where-Object { $_ } | ConvertFrom-Csv
        [string]@($csv)[0].'Inclusion Setting'
    }
    $securityLogKb = Section 'baseline_security_log' { [int64]((Get-WinEvent -ListLog Security).MaximumSizeInBytes / 1KB) }
}
# Time sync (RMiT App 5 A.5): the Windows Time service, where it syncs from, and when it last did. No
# Administrator needed. w32tm answers only while the service runs (Windows 11 starts it on demand), and its
# labels are English on an English Windows: otherwise source and last_sync stay null and the server judges
# the setup (service start type, sync type). Its date is in the computer's own format, parsed as such.
$timeSync = Section 'baseline_time' {
    $ErrorActionPreference = 'Continue'      # w32tm writes to stderr when it cannot answer: not an error here
    $svc = Get-Service -Name W32Time -ErrorAction SilentlyContinue
    $source = $null; $last = $null
    if ($svc -and [string]$svc.Status -eq 'Running') {
        $out = & w32tm.exe /query /status 2>$null
        if ($LASTEXITCODE -eq 0) {
            foreach ($line in @($out)) {
                if ($line -match '^\s*Source:\s*(.+?)\s*$') { $source = $Matches[1] }
                elseif ($line -match '^\s*Last Successful Sync Time:\s*(.+?)\s*$') {
                    try { $last = [datetime]::Parse($Matches[1], [Globalization.CultureInfo]::CurrentCulture).ToUniversalTime().ToString('o') } catch { $last = $null }
                }
            }
        }
    }
    $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
    [ordered]@{
        service    = $(if ($svc) { [string]$svc.Status } else { $null })
        start_type = $(if ($svc) { [string]$svc.StartType } else { $null })
        type       = (RegValue $p 'Type')
        ntp_server = (RegValue $p 'NtpServer')
        source     = $source
        last_sync  = $last
    }
}
$baseline = Section 'baseline' {
    $wu = Get-Service -Name wuauserv -ErrorAction SilentlyContinue
    [ordered]@{
        no_auto_update        = (RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate')
        update_service_disabled = $(if ($wu) { [string]$wu.StartType -eq 'Disabled' } else { $null })
        secpol                = $secpol
        firewall_inbound      = (Section 'baseline_firewall' { ,@(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
                                    [ordered]@{ profile = [string]$_.Name; action = [string]$_.DefaultInboundAction } }) })
        rdp_nla               = $(
                                    $p = RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'UserAuthentication'
                                    if ($null -ne $p) { $p } else { RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication' })
        smb_signing_required  = $smbSigning
        llmnr_policy          = (RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast')
        winrm_basic_policy    = (RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowBasic')
        winrm_basic_local     = (RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service' 'auth_basic')
        uac_secure_desktop    = (RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'PromptOnSecureDesktop')
        autorun_drive_types   = (RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun')
        ps_scriptblock_logging = (RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging')
        smartscreen_policy    = (RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen')
        smartscreen_level     = (RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'ShellSmartScreenLevel')
        # Set by Group Policy (or the registry values the CIS Benchmark reads), apart from what is in
        # effect: a setting on only by Windows default is not locked in (step-5 comparison with CIS-CAT).
        firewall_policy       = @(foreach ($p in 'Domain', 'Private', 'Public') {
                                    $k = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\${p}Profile"
                                    [ordered]@{ profile = $p; enabled = (RegValue $k 'EnableFirewall'); inbound = (RegValue $k 'DefaultInboundAction') } })
        rdp_nla_policy        = (RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'UserAuthentication')
        smb1_registry         = (RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1')
        smb_signing_registry  = (RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'RequireSecuritySignature')
        smartscreen_local     = (RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled')
        audit_logon           = $auditLogon
        security_log_kb       = $securityLogKb
        time_sync             = $timeSync
        # USB storage controls (PDP Standard 2015 items 4.1(9), 6.1(7)): policy values only, no device or file is
        # read; the server judges blocked / encryption required / allowed (workers/src/lib/removableMedia.ts)
        removable_media       = [ordered]@{
            deny_all             = (RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices' 'Deny_All')
            disk_deny_read       = (RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}' 'Deny_Read')
            disk_deny_write      = (RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}' 'Deny_Write')
            # "Deny write access to removable drives not protected by BitLocker": as set by policy, and as applied
            bitlocker_deny_write = (RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\FVE' 'RDVDenyWriteAccess')
            bitlocker_deny_write_applied = (RegValue 'HKLM:\SYSTEM\CurrentControlSet\Policies\Microsoft\FVE' 'RDVDenyWriteAccess')
            usbstor_start        = (RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR' 'Start')   # 4 = driver disabled
        }
    }
}

$result = [ordered]@{
    schema   = 1
    is_admin = $isAdmin
    options  = [ordered]@{ user_software = [bool]$IncludeUserSoftware; admin_names = [bool]$IncludeAdminNames }
    identity = [ordered]@{
        hostname     = $env:COMPUTERNAME
        dns_hostname = $cs.DNSHostName
        domain       = $cs.Domain
        part_of_domain = [bool]$cs.PartOfDomain
        workgroup    = $cs.Workgroup
        machine_guid = (RegValue 'HKLM:\SOFTWARE\Microsoft\Cryptography' 'MachineGuid')
        smbios_uuid  = $csp.UUID
        serial_number = $bios.SerialNumber
    }
    hardware = [ordered]@{
        manufacturer   = $cs.Manufacturer
        model          = $cs.Model
        system_type    = [int]$cs.PCSystemType
        chassis_types  = @($encl.ChassisTypes)
        memory_bytes   = [int64]$cs.TotalPhysicalMemory
        cpus           = $cpus
        disks          = $disks
        volumes        = $volumes
        bios = [ordered]@{ vendor = $bios.Manufacturer; version = $bios.SMBIOSBIOSVersion; release_date = (Iso $bios.ReleaseDate) }
    }
    os = [ordered]@{
        name          = $os.Caption
        version       = $os.Version
        build         = $os.BuildNumber
        ubr           = $cv.UBR
        display_version = $cv.DisplayVersion
        edition       = $cv.EditionID
        architecture  = $os.OSArchitecture
        product_type  = [int]$os.ProductType
        install_date  = (Iso $os.InstallDate)
        last_boot     = (Iso $os.LastBootUpTime)
    }
    patches = [ordered]@{ hotfixes = $hotfixes; pending_reboot = $pendingReboot }
    security = [ordered]@{
        firewall           = $firewall
        defender           = $defender
        antivirus_products = $antivirus
        bitlocker          = $bitlocker
        tpm                = $tpm
        secure_boot        = $(if ($null -eq $secureBoot) { $null } else { [bool]$secureBoot })
        uac_enabled        = $(if ($null -eq $enableLua) { $null } else { [bool]$enableLua })
        rdp_enabled        = $(if ($null -eq $denyRdp) { $null } else { -not [bool]$denyRdp })
        smb1_enabled       = $smb1
        local_admins       = $localAdmins
        local_admin_count  = $localAdminCount
    }
    baseline = $baseline
    network  = [ordered]@{ interfaces = $interfaces; listening = $listening }
    software = $software
    errors   = @($errors)
}
$result | ConvertTo-Json -Depth 6 -Compress
