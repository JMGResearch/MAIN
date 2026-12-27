<#
.SYNOPSIS
    Windows triage: collects evidence, ranks suspicious files, checks the top
    ones on VirusTotal by hash, and compares the machine with a saved baseline.

.DESCRIPTION
    Every check is reported as OK, PARTIAL, FAILED or SKIPPED. The report never
    says "clean": it only says what was found by the checks that completed.

    Changes made to the machine: files are written under -OutputRoot, and
    Sysinternals autorunsc records its EULA acceptance in the registry.
    Nothing is deleted, quarantined or uploaded. VirusTotal only receives
    SHA256 hashes, never files.

    The output contains command lines and event logs, which can include
    secrets. Treat the output folder as sensitive.

.PARAMETER OutputRoot
    Where run folders, the baseline and the VirusTotal cache are kept. Use an
    external drive if you suspect the machine is compromised.

.PARAMETER AcceptLastRun
    Run no checks. Mark everything in the newest report as reviewed and make
    that run the baseline, so later runs only count what is new.

.PARAMETER Iocs
    A text file, or a folder of them, with your own indicators: one hash, IP
    address, domain, web address or name:FILENAME per line.

.PARAMETER UpdateBaseline
    Replace the saved baseline with this run. The first run always creates one.

.EXAMPLE
    # In an elevated PowerShell window:
    powershell -ExecutionPolicy Bypass -File .\Invoke-ThorTriage.ps1

.EXAMPLE
    # When you have read the report and everything in it is yours:
    powershell -ExecutionPolicy Bypass -File .\Invoke-ThorTriage.ps1 -AcceptLastRun

.EXAMPLE
    # Save the VirusTotal key once, then open a new elevated window:
    [Environment]::SetEnvironmentVariable('VT_API_KEY', (Read-Host 'VT key'), 'User')

.NOTES
    Exit codes: 0 = all checks completed, no High findings
                1 = at least one High finding
                2 = no High findings, but coverage was incomplete
                3 = could not run
    Written for Windows PowerShell 5.1 and later. Keep this file ASCII only.
#>
[CmdletBinding()]
param(
    [string]$OutputRoot,
    [string]$Iocs,
    [switch]$AcceptLastRun,
    [switch]$UpdateBaseline,
    [ValidateRange(1, 365)][int]$EventDays = 14,
    [ValidateRange(1, 365)][int]$RecentDays = 14,
    [ValidateRange(1, 365)][int]$TimelineDays = 30,
    [ValidateRange(100, 100000)][int]$MaxFiles = 20000,
    [ValidateRange(1, 240)][int]$MaxWalkMinutes = 15,
    [ValidateRange(1, 240)][int]$MaxHashMinutes = 15,
    [ValidateRange(0, 500)][int]$MaxVTLookups = 60,
    [ValidateRange(1, 1000)][int]$VTPerMinute = 4,
    [ValidateRange(1, 1000000)][int]$VTPerDay = 500,
    [switch]$SkipVirusTotal,
    [switch]$SkipEventExport,
    [switch]$NoOpen
)

# Do not inherit these from the window that started the script.
Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$PSNativeCommandUseErrorActionPreference = $false

$script:ToolVersion = '2.1.1'
$script:ScriptDir = $PSScriptRoot
$script:Coverage = New-Object System.Collections.ArrayList
$script:Findings = New-Object System.Collections.ArrayList
$script:Reviewed = @()
$script:Events = New-Object System.Collections.ArrayList
$script:Evidence = @{}
$script:Candidates = @{}
$script:Partial = New-Object System.Collections.ArrayList
$script:Note = ''
$script:SlowSeconds = 0
$script:Indicators = $null
$script:RunDir = $null
$script:EvidenceDir = $null
$script:LogFile = $null
$script:WinDir = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
$script:TaskCache = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache'
$script:SysDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }

$script:PeExtensions = @('.exe', '.dll', '.sys', '.scr', '.ocx', '.cpl', '.com', '.pif', '.efi', '.msi', '.xll', '.wll', '.node', '.pyd')
$script:RarePeExtensions = @('.drv', '.acm', '.ax', '.tsp', '.ime', '.mui', '.rll', '.winmd', '.tlb', '.olb')   # Programs too, but only checked when something uses them.
$script:ScriptExtensions = @('.ps1', '.vbs', '.vbe', '.jse', '.wsf', '.hta', '.bat', '.cmd')
$script:Persistent = @('autorun', 'service', 'task', 'driver', 'wmi', 'com')

# Windows process names that malware likes to copy. They belong under C:\Windows.
$script:SystemNames = @('svchost.exe', 'lsass.exe', 'csrss.exe', 'winlogon.exe', 'services.exe',
    'smss.exe', 'wininit.exe', 'explorer.exe', 'taskhostw.exe', 'spoolsv.exe', 'dllhost.exe',
    'conhost.exe', 'rundll32.exe', 'regsvr32.exe', 'runtimebroker.exe', 'sihost.exe')
# Folders that are closed to administrators too.
$script:ClosedFolders = '(?i)^[a-z]:\\(System Volume Information|Config\.Msi|Recovery|\$SysReset|\$WinREAgent|ProgramData\\Microsoft\\(Windows Defender|Windows Defender Advanced Threat Protection|Windows Security Health|Diagnosis|Crypto|UOPProviders|Windows\\(LfSvc|SystemData|WER|CapabilityAccessManager))|' +
    'Program Files\\WindowsApps\\(Deleted|MutableBackup)|Windows\\(CSC|System32\\(LogFiles\\WMI|config\\systemprofile)|ServiceProfiles|Temp\\MpSigStub))(\\|$)'
# Windows tools that run other people's code. Attackers use them because Microsoft signed them.
$script:ScriptHosts = @('powershell.exe', 'pwsh.exe', 'cmd.exe', 'mshta.exe', 'wscript.exe', 'cscript.exe', 'rundll32.exe',
    'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe', 'msbuild.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe')
# This script and its tests contain the patterns that it looks for. It knows them by their hashes, which tests/own_hashes.py writes.
$script:OwnTexts = @(
    '0eafdcb2d212541e9800a45aa6e3b3c20086c9578cb8fca370c6023e80ea883e'  # 1.0 Invoke-ThorTriage.ps1
    '4fa6e77939bb4c8d0f19be312572693359cea1a7d8eeebc0e4c26d68772d4d6d'  # 1.1 Invoke-ThorTriage.ps1
    '75bc2cfc65e7eacea6445541f4d2eb8e0643bb044acbeb6cc8ec373df912c0e1'  # 2.0 Invoke-ThorTriage.ps1
    '90ebc8fb55a00d83fad2e61f3cf3b0058e226e06ca79630c745832a72ef5fdcd'  # 2.0 tests/Test-WindowsTriage.ps1
    'fa601e624972153d8567be97d566f916199b9db68a6824773f4830d99133ec84'  # 2.1 Invoke-ThorTriage.ps1
    '3bd9f9c1fff2292bae8432870e69dc4dde2820e24e7b583b6c348f7f4a670895'  # 2.1 tests/Test-WindowsTriage.ps1
    '95a449f45813d08dfe88df91178e4671fb0aaa7f81666dc263d9556e8488c048'  # tests/Test-WindowsTriage.ps1
)
# Libraries that many normal programs bring along under a name that Windows uses too.
$script:SharedLibraries = @('vulkan-1.dll', 'opengl32.dll', 'd3dcompiler_47.dll', 'concrt140.dll', 'msvcp140.dll', 'vcruntime140.dll',
    'vcruntime140_1.dll', 'ucrtbase.dll', 'dbghelp.dll', 'libcrypto.dll', 'curl.exe', 'tar.exe', 'ssh.exe', 'sftp.exe', 'scp.exe', 'openssl.exe')
# Programs that let someone use this PC from elsewhere, or open a tunnel into its network.
$script:RemoteTools = '^(anydesk|teamviewer|tv_w32|tv_x64|rustdesk|screenconnect|connectwise ?control|connectwisecontrol|splashtop|srserver|srservice|' +
    'atera|ateraagent|netsupport|client32|ultraviewer|supremo|logmein|lmi_rescue|gotoassist|g2|dwagent|dwagsvc|meshagent|ngrok|cloudflared|' +
    'frpc|chisel|ligolo|remotepc|zohoassist|zoho assist|za_connect|action1|simplehelp|simpleservice|tacticalrmm|syncro|ninjarmm|fleetdeck|' +
    'hoptodesk|getscreen|bomgar|ammyy|aa_v3|winvnc|tvnserver|vncserver|uvnc|radmin|rserver3|remoteutilities|rutserv|rfusclient|playit|bore)'

# Drivers with a known hole that attackers bring along most often.
$script:WeakDrivers = 'rtcore(32|64)|gdrv\d?|dbutil_2_3|dbutildrv2|winring0(x64)?|zam(64|guard64)?|truesight|iqvw64e?|naldrv|asio\d*|asrdrv\d*|kprocesshacker|mhyprot\d?|' +
    'aswarpot|rwdrv|hlpdrv|pdfwkrnl|echo_driver|capcom|inpoutx64|glckio2|viragt64|bdapiutil(64)?|wsftprm|k7rkscan|amsdk|throttlestop|ene|msio64|winio(64)?|physmem|procexp152|hwrwdrv|nseckrnl'

# Command lines that abuse trusted Windows programs: pattern, reason, score, ATT&CK technique.
# The program itself is signed by Microsoft, so signature checks alone would miss these.
$script:CommandRules = @(
    @('\b(powershell|pwsh)(\.exe)?\b.*\s[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s+["'']?[A-Za-z0-9+/=]{20,}', 'encoded PowerShell command', 40, 'T1027'),
    @('(downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|start-bitstransfer|\bcurl\b|\bwget\b).*(\biex\b|invoke-expression)|(\biex\b|invoke-expression).*(downloadstring|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|\bcurl\b)', 'downloads and runs code', 70, 'T1059.001'),
    @('(?m)^(?=.*\b(curl|certutil|bitsadmin|powershell|iwr|wget)\b)(?=.*https?:).*(\\temp\\|\\public\\|\\appdata\\|%temp%|%appdata%|\$env:(temp|appdata|public)).*(&&?|;|\|)\s*("|start\b|cmd\b|call\b|%|\$env)', 'downloads a program to a user folder and runs it', 60, 'T1105'),
    @('\bmshta(\.exe)?\b.*(https?:|javascript:|vbscript:)', 'mshta runs remote or inline script', 80, 'T1218.005'),
    @('\bregsvr32(\.exe)?\b.*/i:\s*["'']?https?:', 'regsvr32 loads a remote scriptlet', 80, 'T1218.010'),
    @('\brundll32(\.exe)?\b.*(javascript:|https?:|\\\\[\w.\-]+@)', 'rundll32 runs script or remote content', 80, 'T1218.011'),
    @('\\\\[\w.\-]+@(ssl|\d+)(@\d+)?\\|\\davwwwroot\\', 'opens files on a website as if it were a folder', 70, 'T1105'),
    @('\bcertutil(\.exe)?\b.*(-|/)(urlcache|decode|decodehex)\b', 'certutil downloads or decodes a file', 60, 'T1140'),
    @('\bbitsadmin(\.exe)?\b.*/transfer\b', 'bitsadmin transfers a file', 50, 'T1197'),
    @('\bmsiexec(\.exe)?\b.*[-/](i|package|q\w*)\b.*https?:', 'installs a program straight from the internet', 60, 'T1218.007'),
    @('\bconhost(\.exe)?\b.*--headless\b', 'hides the window with conhost', 50, 'T1564.003'),
    @('\bfinger(\.exe)?\b.*@.*\|\s*cmd', 'fetches commands with finger', 80, 'T1105'),
    @('\bnslookup(\.exe)?\b.*\|\s*(cmd|powershell|findstr)\b', 'fetches commands through DNS', 60, 'T1071.004'),
    @('\b(powershell|pwsh)(\.exe)?\b.*\s-(w|wi|win|wind|windo|window|windowstyle)\s+(h|hidden|1)\b', 'hidden PowerShell window', 30, 'T1564.003'),
    @('(?m)^(?=.*\b(powershell|pwsh)\b).*(frombase64string|-join\s*\(|\[char\]\s*\d+|-bxor\b|gzipstream|deflatestream|\.replace\()', 'PowerShell command that hides its content', 40, 'T1027'),
    @('\b(wscript|cscript)(\.exe)?\b.*\\(temp|public|downloads|appdata)\\', 'script host runs a file from a user folder', 50, 'T1059.005'),
    @('\bvssadmin(\.exe)?\b.*\b(delete|resize)\b.*\bshadow|\bwmic(\.exe)?\b.*\bshadowcopy\b.*\bdelete\b|win32_shadowcopy.*(delete|remove)', 'deletes shadow copies', 90, 'T1490'),
    @('\bbcdedit(\.exe)?\b.*(recoveryenabled\s+no|ignoreallfailures)|\bwbadmin(\.exe)?\b.*\bdelete\b', 'turns off Windows recovery', 80, 'T1490'),
    @('\bcomsvcs(\.dll)?\b.*(minidump|#\+?24)', 'dumps process memory with comsvcs.dll', 90, 'T1003.001'),
    @('\bprocdump(64)?(\.exe)?\b.*\blsass\b|\brdrleakdiag(\.exe)?\b.*/fullmemdmp', 'dumps the memory that holds passwords', 90, 'T1003.001'),
    @('\breg(\.exe)?\s+save\b.*\b(hklm|hkey_local_machine)\\(sam|security|system)\b|\bntdsutil(\.exe)?\b.*\bifm\b|harddiskvolumeshadowcopy\d*\\\S*\\(sam|security|system|ntds\.dit)\b', 'copies the password database', 90, 'T1003.002'),
    @('\bwevtutil(\.exe)?\s+(cl|clear-log)\b|\bclear-eventlog\b|\bfsutil(\.exe)?\s+usn\s+deletejournal\b', 'clears logs', 80, 'T1070.001'),
    @('\badd-mppreference\b.*-exclusion|\bset-mppreference\b.*-disable\w+\s+(\$?true|1)|windows defender.*disable(antispyware|realtimemonitoring)', 'weakens Defender', 80, 'T1562.001'),
    @('\bnet1?(\.exe)?\s+(user\s+\S+\s+.*/add|localgroup\s+\S+\s+.*/add)', 'adds an account or administrator', 60, 'T1136.001'),
    @('\bschtasks(\.exe)?\b.*/create\b.*(\\temp\\|\\appdata\\|\\public\\|\\programdata\\|powershell|mshta|https?:)', 'creates a scheduled task for a file in a user folder', 50, 'T1053.005'),
    @('\bwmic(\.exe)?\b.*(process\s+call\s+create|/format:\s*["'']?https?:)', 'starts a program through WMI', 60, 'T1047'),
    @('\.\w{1,5}:[^\\/\s:"'']+\.(exe|dll|ps1|vbs|js|bat|cmd|hta)\b', 'runs something hidden inside another file', 70, 'T1564.004'),
    @('\becho\b[^>\r\n]*>\s*\\\\\.\\pipe\\', 'takes over a SYSTEM account through a pipe', 95, 'T1134.001'),
    @('\bsc(\.exe)?\s+sdset\b', 'hides or locks a service', 60, 'T1564'),
    @('\bodbcconf(\.exe)?\b.*regsvr|\bmsbuild(\.exe)?\b.*\\(temp|appdata|public)\\|\binstallutil(\.exe)?\b.*\\(temp|appdata|public)\\|\bhh(\.exe)?\b.*https?:', 'uses a Windows tool to run other code', 60, 'T1218'),
    @('\b(xmrig|cpuminer|nbminer|phoenixminer)\b|stratum\+(tcp|ssl)|--donate-level', 'cryptocurrency miner', 80, 'T1496'),
    @('\b(ngrok|chisel|frpc|ligolo\S*)(\.exe)?\b.*\b(tcp|client|http|-c|connect)\b|\bplink(\.exe)?\b.*\s-R\s|\bssh(\.exe)?\b.*\s-\w*R\s*\S*:\S+:\d+', 'opens a tunnel into this network', 50, 'T1572'),
    @('api\.telegram\.org/bot|discord(app)?\.com/api/webhooks', 'sends data to a chat service', 50, 'T1567')
) | ForEach-Object {
    # A time limit, so that one crafted command line cannot stall the whole run.
    [pscustomobject]@{
        Regex = New-Object regex($_[0], [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant', [TimeSpan]::FromSeconds(2))
        Reason = $_[1]; Score = $_[2]; Attack = $_[3]
    }
}

# MITRE ATT&CK technique for each kind of finding. Some findings name a closer one themselves.
$script:Attack = @{
    'Process' = 'T1059'; 'Service' = 'T1543.003'; 'Scheduled task' = 'T1053.005'; 'Autorun' = 'T1547.001'; 'Shortcut' = 'T1204.002'; 'WMI persistence' = 'T1546.003'
    'Defender' = 'T1562.001'; 'Boot' = 'T1542'; 'Hosts file' = 'T1562'; 'Account' = 'T1078.003'; 'Remote access' = 'T1219'; 'Browser' = 'T1176'
    'Command history' = 'T1059.001'; 'Log' = 'T1070.001'; 'Setting' = 'T1112'; 'Sign-in' = 'T1110'; 'SSH key' = 'T1098.004'
}
# What to do about each kind of finding. Fixed text only: a copied command must never contain a name an attacker chose.
$script:Advice = [ordered]@{
    'Process' = 'Note the path and connections before you end the program. Then check the file under File.'
    'Service' = 'Look at the file the service starts. Disable the service only after you have a copy of the file.'
    'Scheduled task' = 'Open Task Scheduler and look at the program the task starts. Disable the task only after you have a copy.'
    'Autorun' = 'Look at the program the entry starts. Remove the entry only after you have a copy of the file.'
    'Shortcut' = 'Do not open it. Delete the shortcut, and find out where it came from.'
    'WMI persistence' = 'Find out which program installed it. If you cannot, treat the PC as compromised.'
    'Defender' = 'Open Windows Security, remove exclusions you did not add, turn protection back on and run a full scan.'
    'Account' = 'Remove accounts you did not create. Change passwords from another device.'
    'Command history' = 'If a web page told you to paste this, change your passwords from another device and run a full scan.'
    'Log' = 'If you did not clear the log yourself, treat the PC as compromised.'
    'Setting' = 'Change the setting back if you did not make it. Then look for what changed it.'
    'Remote access' = 'If you did not install it, someone else may be able to use this PC. Disconnect it from the network first.'
    'Browser' = "Open the browser's extension page and remove what you did not install."
    'File' = 'Look the SHA256 up on VirusTotal. A file nobody has seen is not proof either way.'
    'Sign-in' = 'Change the password from another device and turn off Remote Desktop if you do not use it.'
    'SSH key' = 'Remove keys you do not recognise. Whoever has the matching key can sign in without a password.'
    'Hosts file' = 'Open C:\Windows\System32\drivers\etc\hosts in Notepad as administrator and remove lines you did not add.'
    'Boot' = 'Check the disk from another system before you trust this PC again: linux-triage.py --disk.'
    'Your indicators' = 'This matches a list you supplied. Follow the advice of whoever published it.'
}

# =====================================================================
# Helpers
# =====================================================================
function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message
    $color = switch ($Level) {
        'ERROR' { 'Red' } 'WARN' { 'Yellow' } 'OK' { 'Green' } default { 'Cyan' }
    }
    Write-Host $line -ForegroundColor $color
    if ($script:LogFile) { Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 -ErrorAction SilentlyContinue }
}

function Write-TextFile {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Save-Json {
    param([string]$Path, $Data, [int]$Depth = 6)
    Write-TextFile -Path $Path -Text (ConvertTo-Json -InputObject $Data -Depth $Depth)
}

function Format-Time {
    param($Value)
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-dd HH:mm:ss') }
    return [string]$Value
}

function Read-TextAuto {
    # Sysinternals tools write UTF-16, sometimes without a byte order mark.
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
        return [System.Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2)
    }
    if ($bytes.Length -ge 4 -and $bytes[1] -eq 0 -and $bytes[3] -eq 0) {
        return [System.Text.Encoding]::Unicode.GetString($bytes)
    }
    return [System.Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF)
}

function Get-LeafName {
    param([string]$Path)
    if ($Path -match '[^\\/]+$') { return $Matches[0] }
    return $Path
}

function Get-Ext {
    param([string]$Path)
    $leaf = Get-LeafName $Path
    if ($leaf -match '\.[^.]+$') { return $Matches[0].ToLowerInvariant() }
    return ''
}

function Protect-Secret {
    # Hides passwords and keys in anything shown in the report.
    param([string]$Text)
    if ($Text.Length -gt 4000) { $Text = $Text.Substring(0, 4000) + ' [cut]' }
    $t = $Text -replace '\beyJ[\w\-]+\.[\w\-]+\.[\w\-]*', '[hidden]'
    $t = $t -replace '(?i)\b(bearer|basic)\s+[\w.+/=\-]{8,}', '$1 [hidden]'
    $t = $t -replace '(?i)(?<![\w\-])([\w\-]*(?:api_?key|token|secret|passw(?:or)?d|pwd)[\w\-]*["'']?\s*[=:]\s*)("[^"]*"|''[^'']*''|[^\s&;|]+)', '$1[hidden]'
    $t = $t -replace '(?i)([-/](?:password|passwd|token|secret|api-?key)\s+)("[^"]*"|''[^'']*''|\S+)', '$1[hidden]'
    $t = $t -replace '(?i)(\bnet1?(?:\.exe)?\s+user\s+\S+\s+)(?!/)\S+', '$1[hidden]'
    $t = $t -replace '(?i)(\bnet1?(?:\.exe)?\s+use\s.{0,200}?\s)(?!/|\\\\|[a-z]:)\S+(?=\s+/user)', '$1[hidden]'
    $t = $t -replace '(?i)(\s[/-](?:pass|rp|p)[: ]\s*|\bcurl(?:\.exe)?\b.{0,200}?\s(?:-u|--user)\s+[^\s:]+:|\bapi\.telegram\.org/bot|/api/webhooks/\d+/)[^\s/"]+', '$1[hidden]'
    $t = $t -creplace '\b(AKIA[0-9A-Z]{16}|gh[pousr]_\w{30,}|github_pat_\w{30,}|xox[abprs]-[\w\-]{10,}|glpat-[\w\-]{20,}|sk-[\w\-]{20,})', '[hidden]'
    return ($t -replace '(://[^/\s:@]+:)[^@\s/]+@', '$1[hidden]@')
}

function Get-Severity {
    param([int]$Score)
    if ($Score -ge 80) { return 'High' }
    if ($Score -ge 50) { return 'Medium' }
    return 'Low'
}

function Add-Finding {
    param([int]$Score, [string]$Category, [string]$Title, [string]$Target, [string]$Reason, [string]$Attack, [string]$Sha256)
    if (-not $Attack) { $Attack = [string]$script:Attack[$Category] }
    if ($Title.Length -gt 300) { $Title = $Title.Substring(0, 300) }
    [void]$script:Findings.Add([pscustomobject]@{
            Severity = Get-Severity $Score; Score = $Score; Category = $Category; Title = (Protect-Secret $Title)
            Target = (Protect-Secret $Target); Reason = (Protect-Secret ($Reason -replace '\s+', ' ')); Attack = $Attack; Sha256 = $Sha256; Id = ''
        })
}

function Add-Partial { param([string]$Message) [void]$script:Partial.Add($Message) }

function Add-Event {
    # Remembers something for the timeline.
    param($Time, [string]$What, [string]$Detail)
    if ($Time -isnot [datetime]) { return }
    if ($Detail.Length -gt 500) { $Detail = $Detail.Substring(0, 500) }
    [void]$script:Events.Add([pscustomobject]@{ Time = $Time; What = $What; Detail = (Protect-Secret ($Detail -replace '\s+', ' ')) })
}

function Add-Coverage {
    param([string]$Name, [string]$Status, [int]$Items, [double]$Seconds, [string]$Detail, [bool]$Gap)
    [void]$script:Coverage.Add([pscustomobject]@{
            Check = $Name; Status = $Status; Items = $Items
            Seconds = [math]::Round($Seconds, 1); Detail = $Detail; Gap = $Gap
        })
    $level = if ($Status -eq 'OK') { 'OK' } elseif ($Status -eq 'FAILED') { 'ERROR' } elseif ($Gap) { 'WARN' } else { 'INFO' }
    $text = '{0}: {1} ({2} items)' -f $Name, $Status, $Items
    if ($Detail) { $text += " - $Detail" }
    Write-Log $text $level
}

function Invoke-Check {
    # Runs one check and records how it went. A check throws to fail, calls Add-Partial when it only
    # half worked, and throws 'SKIP: reason' when it could not run or 'NONE: reason' when it was not
    # needed. The last one leaves no gap.
    param([string]$Name, [scriptblock]$Script)
    Write-Log "$Name ..."
    $script:Partial.Clear(); $script:Note = ''
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $items = @(); $status = 'OK'; $detail = ''
    try { $items = @(& $Script) }
    catch {
        $detail = $_.Exception.Message
        if ($detail -match '^(SKIP|NONE): ') { $status = 'SKIPPED' } else { $status = 'FAILED'; $detail += " (line $($_.InvocationInfo.ScriptLineNumber))" }
    }
    $gap = $status -ne 'OK' -and $detail -notlike 'NONE: *'
    $detail = $detail -replace '^(SKIP|NONE): ', ''
    if ($status -eq 'OK' -and $script:Partial.Count -gt 0) {
        $status = 'PARTIAL'; $gap = $true
        $detail = (@($script:Partial | Select-Object -First 3) -join '; ')
        if ($script:Partial.Count -gt 3) { $detail += '; and {0} more' -f ($script:Partial.Count - 3) }
    } elseif ($status -eq 'OK') { $detail = $script:Note }
    $script:Evidence[$Name] = $items
    if ($script:EvidenceDir -and $status -in @('OK', 'PARTIAL')) {
        try {
            $file = ($Name -replace '[^A-Za-z0-9]+', '-').Trim('-').ToLowerInvariant() + '.json'
            Save-Json -Path (Join-Path $script:EvidenceDir $file) -Data $items
        } catch {
            $status = 'PARTIAL'; $gap = $true
            $detail = "evidence file not saved: $($_.Exception.Message)"
        }
    }
    Add-Coverage -Name $Name -Status $status -Items $items.Count -Seconds $sw.Elapsed.TotalSeconds -Detail $detail -Gap $gap
}

function Get-CheckStatus {
    param([string]$Name)
    $c = @($script:Coverage | Where-Object { $_.Check -eq $Name })
    if ($c.Count -eq 0) { return 'MISSING' }
    return $c[0].Status
}

function ConvertTo-PlainPath {
    # A command with C:\x.exe in its usual form. Windows accepts several others, which malware uses to look different.
    param([string]$Text)
    $longest = 32767   # Windows cannot start a longer command.
    $t = [Environment]::ExpandEnvironmentVariables($Text.Substring(0, [math]::Min($Text.Length, $longest)))
    $t = $t.Substring(0, [math]::Min($t.Length, $longest)) -replace '(\\\?\?|\\\\[?.])\\(?=[A-Za-z]:)', '' -replace '\\\\(\?\\UNC\\)?(localhost|127\.0\.0\.1|\.)\\([a-z])\$\\', '$3:\'
    $t = $t -replace '(\\\\[?.]\\GLOBALROOT|\\\?\?)?\\Device\\HarddiskVolume\d+\\', ($script:WinDir.Substring(0, 2) + '\')
    if (-not $t.Contains('/')) { return $t }
    $turn = { param($m) $m.Value.Replace('/', '\') }; $cut = $t.LastIndexOf('"') + 1
    return [regex]::Replace($t.Substring(0, $cut), '(?i)\b[a-z]:[\\/][^"]*', $turn) + [regex]::Replace($t.Substring($cut), '(?i)\b[a-z]:[\\/][^\s,]*', $turn)
}

function Resolve-CommandPath {
    # Turns a command line or service path into the file it starts.
    param([string]$Command)
    if (-not $Command) { return $null }
    $c = ConvertTo-PlainPath $Command.Trim()
    if ($c -match '^"([^"]+)"') { $p = $Matches[1] }
    elseif ($c -match '(?i)^(.+?\.(exe|dll|sys|com|scr|bat|cmd|ps1|vbs|js|hta|cpl|msi))(?=$|[\s,"])') { $p = $Matches[1] }
    else { $p = ($c -split '\s+')[0] }
    $p = $p.Trim().Trim('"')
    $p = $p -replace '(?i)^\\SystemRoot\\', ($script:WinDir + '\')
    if ($p -match '(?i)^(system32|syswow64)\\') { $p = $script:WinDir + '\' + $p }
    if ($p -and $p -notmatch '[\\/]') {
        $leaf = $p
        if (-not (Get-Ext $leaf)) { $leaf += '.exe' }
        $p = if ($leaf -ieq 'explorer.exe') { $script:WinDir + '\' + $leaf } else { $script:WinDir + '\System32\' + $leaf }
    }
    return $p
}

function Get-CommandTargets {
    # The started file, plus any script or DLL named in the arguments. This is
    # what catches "powershell.exe -File C:\Users\x\evil.ps1".
    param([string]$Command)
    if (-not $Command) { return @() }
    $out = @()
    $first = Resolve-CommandPath $Command
    if ($first) { $out += $first }
    $expanded = ConvertTo-PlainPath $Command
    $types = 'exe|dll|ps1|psm1|vbs|vbe|js|jse|wsf|hta|bat|cmd|cpl|scr|msi|msc|py|pyw|jar|a3x|au3|ahk|lnk|sys|dat|tmp|bin'
    foreach ($m in [regex]::Matches($expanded, "(?i)`"([a-z]:\\[^`"]+\.(?:$types))`"|[a-z]:\\[^\s`",]+")) {
        if ($m.Groups[1].Success) { $out += $m.Groups[1].Value } elseif ($m.Value -match "\.(?:$types)`$") { $out += $m.Value }
    }
    return @($out | Select-Object -Unique)
}

function Add-Candidate {
    param([string]$Path, [string]$Origin)
    if (-not $Path -or $Path -notmatch '^[A-Za-z]:\\') { return }
    if ($Path.Contains('~') -or $Path.Contains('\.')) { try { $Path = [System.IO.Path]::GetFullPath($Path) } catch { return } }
    $key = $Path.ToLowerInvariant()
    if (-not $script:Candidates.ContainsKey($key)) {
        $script:Candidates[$key] = [pscustomobject]@{ Path = $Path; Origins = @{} }
    }
    $script:Candidates[$key].Origins[$Origin] = $true
}

function Get-Readings {
    # A command as it is written, the way Windows reads it, and the same for what its Base64 says.
    # To Windows p^owershell, pow""ershell and pow`ershell are all powershell, and 'Down'+'load' is one word.
    param([string]$Command)
    $texts = @($Command)
    $start = $Command.Substring(0, [math]::Min($Command.Length, 100000))
    foreach ($m in @([regex]::Matches($start, '[A-Za-z0-9+/]{40,}') | Select-Object -First 20)) {
        try { $bytes = [Convert]::FromBase64String($m.Value + '=' * ((4 - $m.Length % 4) % 4)) } catch { continue }
        foreach ($coding in [System.Text.Encoding]::Unicode, [System.Text.Encoding]::UTF8) {
            $t = $coding.GetString($bytes)
            if ($t.Length -gt 8 -and [regex]::Matches($t, '[\x20-\x7e\r\n\t]').Count -gt 0.9 * $t.Length) { $texts += $t; break }
        }
    }
    foreach ($t in $texts) {
        $read = $t -replace '(?<=\w)(["''])\s*\+\s*\1(?=\w)', '' -replace '[\^`](?=[\w"''./\\:\-])', ''
        $read = $read -replace '(?<=\w)(["''])([\w.\-]*)\1|(["''])([\w.\-]*)\3(?=\w)|(?<=\s)(["''])([-/]\w+)\5(?=\s|$)', '$2$4$6'
        $decoded = $t -cne $Command
        [pscustomobject]@{ Text = $t; Decoded = $decoded; Broken = $false }
        if ($read -cne $t) { [pscustomobject]@{ Text = $read; Decoded = $decoded; Broken = $t -match '[A-Za-z]([\^`]|["'']{1,2}|["'']\s*\+\s*["''])[A-Za-z]' } }
    }
}

function Get-CommandLineFlags {
    param([string]$Command)
    if (-not $Command) { return @() }
    # Long text is checked in overlapping pieces, which keeps the rules fast.
    $pieces = @(foreach ($r in @(Get-Readings $Command)) {
            if ($r.Text.Length -le 4000) { $r; continue }
            for ($i = 0; $i -lt [math]::Min($r.Text.Length, 400000); $i += 3600) {
                [pscustomobject]@{ Text = $r.Text.Substring($i, [math]::Min(4000, $r.Text.Length - $i)); Decoded = $r.Decoded; Broken = $r.Broken }
            }
        })
    $hits = @(); $broken = $null; $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $longest = if ($script:SlowSeconds -gt 180) { 1 } else { 10 }   # Many crafted commands together must not hold up the report either.
    foreach ($r in $script:CommandRules) {
        foreach ($p in $pieces) {
            if ($clock.Elapsed.TotalSeconds -gt $longest) {
                $script:SlowSeconds += $clock.Elapsed.TotalSeconds
                # No ordinary command takes this long, so say so instead of skipping it quietly.
                return @($hits) + [pscustomobject]@{ Reason = 'could not be checked fully, because it is built in a way that slows this down'; Score = 40; Attack = 'T1027'; Shown = $Command.Substring(0, [math]::Min(1000, $Command.Length)) }
            }
            try { $m = $r.Regex.Match($p.Text) } catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { continue }
            if ($m.Success) {
                $from = [math]::Max(0, $m.Index - 200)
                $around = $p.Text.Substring($from, [math]::Min(1200, $p.Text.Length - $from))
                $shown = if ($p.Decoded) { $Command.Substring(0, [math]::Min(300, $Command.Length)) + " ... decoded: $around" } elseif ($Command.Length -gt 1500) { "... $around ..." } else { $Command }
                $hits += [pscustomobject]@{ Reason = $r.Reason; Score = $r.Score; Attack = $r.Attack; Shown = $shown }
                if ($p.Broken) { $broken = $shown }
                break
            }
        }
    }
    if ($clock.Elapsed.TotalSeconds -gt 3) { $script:SlowSeconds += $clock.Elapsed.TotalSeconds }
    if ($broken) { $hits += [pscustomobject]@{ Reason = 'breaks up its words, so that a search does not find them'; Score = 60; Attack = 'T1027.010'; Shown = $broken } }
    return $hits
}

function Test-CommandLine {
    # Reports a suspicious command. $Extra is for places where it runs again by itself.
    param([string]$Command, [string]$Category, [string]$Name, [int]$Extra = 20, [string]$Attack)
    $hits = @(Get-CommandLineFlags $Command | Sort-Object Score -Descending)
    if ($hits.Count -eq 0) { return $false }
    $score = [math]::Min(100, $hits[0].Score + 10 * ($hits.Count - 1) + $Extra)
    if (-not $Attack) { $Attack = $hits[0].Attack }
    Add-Finding $score $Category "Suspicious command: $Name" $hits[0].Shown (@($hits | ForEach-Object { $_.Reason } | Select-Object -Unique) -join '; ') $Attack
    return $true
}

function Invoke-Native {
    # Runs a program with a timeout and captures its output in a file.
    param([string]$Exe, [string]$Arguments, [string]$OutFile, [int]$TimeoutSeconds = 600)
    $p = Start-Process -FilePath $Exe -ArgumentList $Arguments -NoNewWindow -PassThru `
        -RedirectStandardOutput $OutFile -RedirectStandardError "$OutFile.err"
    $null = $p.Handle   # Without this, PowerShell 5.1 loses the exit code.
    if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
        try { $p.Kill() } catch { Write-Log "could not stop $Exe" 'WARN' }
        throw "$(Get-LeafName $Exe) did not finish within $TimeoutSeconds seconds"
    }
    $p.WaitForExit()
    $errFile = "$OutFile.err"
    if ((Test-Path -LiteralPath $errFile) -and (Get-Item -LiteralPath $errFile).Length -eq 0) {
        Remove-Item -LiteralPath $errFile -ErrorAction SilentlyContinue
    }
    return $p.ExitCode
}

$script:Hives = @{ 'HKLM:' = 'LocalMachine'; 'HKEY_LOCAL_MACHINE' = 'LocalMachine'; 'HKCU:' = 'CurrentUser'; 'HKEY_CURRENT_USER' = 'CurrentUser'; 'HKEY_USERS' = 'Users' }

function Get-RegKey {
    # A registry key, or nothing if it does not exist. Get-Item can need half a second for each part of a name that does
    # not exist, and some keys are named in the value of another one, which malware can fill with anything.
    param([string]$Key)
    $top, $path = ($Key -replace '^(Microsoft\.PowerShell\.Core\\)?Registry::', '') -split '\\', 2
    if (-not $script:Hives[$top]) { throw "not a registry key: $($Key.Substring(0, [math]::Min(100, $Key.Length)))" }
    if ($path.Length -gt 2000) { return }
    $hive = [Microsoft.Win32.Registry]::($script:Hives[$top])
    if (-not $hive) { throw "$top could not be opened" }
    try { return $hive.OpenSubKey($path) } catch { }   # No access, or a name that is longer than Windows allows.
}

function Get-RegValue {
    # One registry value, or $null if the key or the value does not exist.
    param([string]$Key, [string]$Name)
    $value = $null; $item = Get-RegKey $Key
    if ($item) { try { $value = $item.GetValue($Name) } catch { } finally { $item.Close() } }
    if ($value -is [array] -and $value.Count -eq 0) { $value = $null }
    return $value
}

function Test-OnThisPC {
    # Opening a folder on another computer would send it a proof of who runs this script. Malware could set such a folder.
    param([string]$Folder, [string]$What)
    if ($Folder -match '^[A-Za-z]:\\') { return $true }
    if ($Folder) { Add-Partial "a $What folder is not on this PC and was not checked: $Folder" }
    return $false
}

function Get-People {
    # Every person with a profile on this PC. Registry is empty for those who are not signed in.
    if ($script:People) { return $script:People }
    $list = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $script:People = @(foreach ($k in @(Get-ChildItem -LiteralPath $list -ErrorAction SilentlyContinue)) {
            # S-1-12-1 is a work or school account.
            if ($k.PSChildName -notmatch '^S-1-(5-21|12-1)-[\d-]+$') { continue }
            $folder = [Environment]::ExpandEnvironmentVariables([string]$k.GetValue('ProfileImagePath'))
            $hive = "Registry::HKEY_USERS\$($k.PSChildName)"
            if (-not $folder) { continue }
            $name = Get-LeafName $folder
            if ($folder.Length -gt 260 -or $folder -notmatch '^[A-Za-z]:(\\[^\\/\[\]*?"<>|:]+){1,20}\\?$') {
                Add-Finding 50 'Account' "The folder of a person is not a usual path: $($k.PSChildName)" $folder 'Windows never sets such a path. Files in it could not be checked'
                $folder = "$($script:WinDir)\no folder"; $name = $k.PSChildName
            }
            [pscustomobject]@{ Sid = $k.PSChildName; Name = $name; Folder = $folder; Registry = $(if (Test-Path -LiteralPath $hive) { $hive } else { '' }) }
        })
    return $script:People
}

function ConvertFrom-JsonText {
    # Browser settings hold keys that differ only in upper and lower case, which ConvertFrom-Json refuses.
    param([string]$Text)
    if ($PSVersionTable.PSVersion.Major -ge 6) { return (ConvertFrom-Json -InputObject $Text -AsHashtable) }
    Add-Type -AssemblyName System.Web.Extensions
    $reader = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $reader.MaxJsonLength = [int]::MaxValue
    return $reader.DeserializeObject($Text)
}

function Test-External {
    # True for an address outside this PC and its local network.
    param([string]$Address)
    return ($Address -and $Address -notmatch '^(0\.0\.0\.0|::|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|169\.254\.|::1$|fe80|f[cd]|::ffff:(127|10|192\.168)\.|-|LOCAL)')
}


function Get-ComLibrary {
    # The library or program behind a component ID.
    param([string]$Id)
    foreach ($root in 'HKLM:\SOFTWARE\Classes\CLSID', 'HKLM:\SOFTWARE\Classes\WOW6432Node\CLSID') {
        foreach ($sub in 'InprocServer32', 'LocalServer32') {
            $v = [string](Get-RegValue "$root\$Id\$sub" '')
            if ($v) { return (Resolve-CommandPath $v) }
        }
    }
}

function Get-ValueNames {
    # The names of all values in a registry key, or nothing if there is no such key.
    param([string]$Key)
    $item = Get-RegKey $Key
    if ($item) { try { return $item.GetValueNames() } finally { $item.Close() } }
}

function Get-AutorunEvidence {
    $exe = $null
    foreach ($n in 'autorunsc64.exe', 'autorunsc.exe') {
        $p = Join-Path (Join-Path $script:ScriptDir 'tools') $n
        if (Test-Path -LiteralPath $p) { $exe = $p; break }
    }
    if ($exe) {
        # This runs with admin rights, so make sure nobody swapped the file.
        $sig = Get-AuthenticodeSignature -LiteralPath $exe
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
            Add-Finding 80 'File' 'autorunsc is not validly signed by Microsoft' $exe "Signature: $($sig.Status). It was not run"
            Add-Partial 'autorunsc failed its signature check, so only the built-in checks were used'
            $exe = $null
        }
    } else { $script:Note = 'built-in checks used. For a second opinion, put autorunsc64.exe into the tools folder' }
    if ($exe) {
        $raw = Join-Path $script:EvidenceDir 'autoruns-raw.csv'
        $code = Invoke-Native -Exe $exe -Arguments '-accepteula -nobanner -a * -c -h -s *' -OutFile $raw -TimeoutSeconds 900
        $rows = @(ConvertFrom-AutorunsCsv (Read-TextAuto $raw))
        if ($rows.Count -eq 0) { Add-Partial "autorunsc returned no entries (exit code $code), so only the built-in checks were used" }
        foreach ($r in $rows) {
            if ($r.Enabled) {
                if ($r.Path) { Add-Candidate $r.Path $(if ($r.Location -match '(?i)shellex|ShellIconOverlay|\\Addins\\|Drivers32|\\CLSID\\') { 'add-on' } else { 'autorun' }) }
                foreach ($t in @(Get-CommandTargets $r.Command)) { Add-Candidate $t 'autorun' }
                [void](Test-CommandLine $r.Command 'Autorun' $r.Entry)
            }
            $r
        }
    }

    $row = {
        param($Place, $Name, $Command, $Origin = 'autorun', $On = $true)
        if ($On) {
            foreach ($t in @(Get-CommandTargets $Command)) { Add-Candidate $t $Origin }
            if ($Origin -eq 'autorun') { [void](Test-CommandLine $Command 'Autorun' $Name) }
        }
        [pscustomobject]@{ Location = ($Place -replace '^Registry::', ''); Entry = $Name; Enabled = $On; Profile = ''; Signer = ''; Path = Resolve-CommandPath $Command; Command = $Command; Sha256 = '' }
    }
    $people = @(Get-People)
    $here = @($people | Where-Object { $_.Registry } | ForEach-Object { $_.Registry })
    $current = 'Microsoft\Windows\CurrentVersion'
    $isOff = {
        # Task Manager notes here which entries a person switched off.
        param($Root, $Kind, $Name)
        $v = @(Get-RegValue "$Root\Software\$current\Explorer\StartupApproved\$Kind" $Name)
        return ($v.Count -gt 1 -and $v[0] -is [byte] -and ($v[0] -band 1))
    }

    # Programs that start at sign-in.
    foreach ($root in @('HKLM:') + $here) {
        foreach ($part in 'SOFTWARE', 'SOFTWARE\WOW6432Node') {
            foreach ($sub in 'Run', 'RunOnce', 'RunOnceEx', 'RunServices', 'RunServicesOnce', 'Policies\Explorer\Run') {
                foreach ($n in @(Get-ValueNames "$root\$part\$current\$sub")) {
                    $off = $sub -eq 'Run' -and (& $isOff $root $(if ($part -like '*Node') { 'Run32' } else { 'Run' }) $n)
                    & $row "$root\$part\$current\$sub" $n ([string](Get-RegValue "$root\$part\$current\$sub" $n)) 'autorun' (-not $off)
                }
            }
        }
        foreach ($k in @(Get-ChildItem -LiteralPath "$root\SOFTWARE\$current\Group Policy\Scripts" -Recurse -ErrorAction SilentlyContinue)) {
            $v = [string]$k.GetValue('Script')
            if ($v) {
                & $row $k.Name 'Group Policy script' "$v $($k.GetValue('Parameters'))"
                Add-Finding 45 'Autorun' 'A script runs at start or sign-in through Group Policy' "$v $($k.GetValue('Parameters'))" 'Normal on a company PC, unusual at home' 'T1037.001'
            }
        }
        foreach ($n in 'COR_PROFILER_PATH', 'COR_PROFILER_PATH_64', 'CORECLR_PROFILER_PATH', 'CORECLR_PROFILER_PATH_64') {
            $place = if ($root -eq 'HKLM:') { 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' } else { "$root\Environment" }
            $v = [string](Get-RegValue $place $n)
            if ($v) { & $row $place $n $v; Add-Finding 70 'Autorun' 'A library is loaded into every .NET program' $v "Set in $n. Monitoring tools for servers use this, home PCs do not" 'T1574.012' }
        }
    }
    $folders = @([pscustomobject]@{ Root = 'HKLM:'; Path = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup" }) +
    @($people | ForEach-Object { [pscustomobject]@{ Root = $_.Registry; Path = "$($_.Folder)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" } })
    foreach ($dir in $folders) {
        foreach ($f in @(Get-ChildItem -LiteralPath $dir.Path -File -Force -ErrorAction SilentlyContinue)) {
            if ($f.Name -ieq 'desktop.ini') { continue }
            $command = $f.FullName
            if ($f.Extension -ieq '.lnk') { try { $command = Get-ShortcutTarget $f.FullName } catch { Add-Partial "$($f.FullName): $($_.Exception.Message)" } }
            if ($command.StartsWith('""')) { $command = $f.FullName }   # Some shortcuts name no file.
            Add-Event $f.LastWriteTime 'Startup folder changed' "$($f.FullName) | $command"
            & $row $dir.Path $f.Name $command 'autorun' (-not ($dir.Root -and (& $isOff $dir.Root 'StartupFolder' $f.Name)))
        }
    }

    # Libraries that Windows asks at sign-in. They see the password.
    foreach ($kind in 'Credential Providers', 'Credential Provider Filters', 'PLAP Providers') {
        foreach ($k in @(Get-ChildItem -LiteralPath "HKLM:\SOFTWARE\$current\Authentication\$kind" -ErrorAction SilentlyContinue)) {
            $dll = Get-ComLibrary $k.PSChildName
            if ($dll) { & $row $k.Name ([string]$k.GetValue('')) $dll }
        }
    }
    $services = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    $order = @([string](Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order' 'ProviderOrder') -split ',' | Where-Object { $_ })
    if ($order.Count -gt 100) { Add-Partial "Windows asks $($order.Count) network libraries at sign-in, only the first 100 were checked" }
    foreach ($n in @($order | Select-Object -First 100)) {
        $dll = [string](Get-RegValue "$services\$n\NetworkProvider" 'ProviderPath')
        if (-not $dll) { continue }
        & $row "$services\$n\NetworkProvider" $n $dll
        if ($n -notin 'RDPNP', 'LanmanWorkstation', 'webclient', 'P9NP', 'P9NPClient', 'VBoxSF', 'vmhgfs', 'hgfs', 'NfsNp', 'PrlSF', 'WinFsp.Np') {
            Add-Finding 55 'Autorun' "Extra network library sees passwords at sign-in: $n" $dll 'Some VPN and file sharing products add one. Attackers do it to record passwords' 'T1556.008'
        }
    }
    # Libraries on the path of all network traffic.
    foreach ($k in @(Get-ChildItem -LiteralPath "$services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries64" -ErrorAction SilentlyContinue)) {
        $raw = $k.GetValue('PackedCatalogItem')
        if ($raw -is [byte[]] -and $raw.Length -ge 260) { & $row $k.Name 'network layer' ([System.Text.Encoding]::ASCII.GetString($raw, 0, 260) -replace '\x00.*$', '') }
    }
    foreach ($k in @(Get-ChildItem -LiteralPath "$services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries64" -ErrorAction SilentlyContinue)) { & $row $k.Name ([string]$k.GetValue('DisplayString')) ([string]$k.GetValue('LibraryPath')) }

    # Add-ons of File Explorer, browsers and Office. Normal programs add these too, so they weigh less.
    foreach ($type in '*', 'AllFilesystemObjects', 'Directory', 'Directory\Background', 'Folder', 'Drive', 'DesktopBackground', 'lnkfile') {
        foreach ($kind in 'ContextMenuHandlers', 'PropertySheetHandlers', 'CopyHookHandlers', 'DragDropHandlers', 'ColumnHandlers') {
            foreach ($k in @(Get-ChildItem -LiteralPath "HKLM:\SOFTWARE\Classes\$type\shellex\$kind" -ErrorAction SilentlyContinue)) {
                $dll = Get-ComLibrary $(if ($k.PSChildName -like '{*') { $k.PSChildName } else { $k.GetValue('') })
                if ($dll) { & $row $k.Name $k.PSChildName $dll 'add-on' }
            }
        }
    }
    foreach ($part in 'SOFTWARE', 'SOFTWARE\WOW6432Node') {
        foreach ($k in @(Get-ChildItem -LiteralPath "HKLM:\$part\$current\Explorer\ShellIconOverlayIdentifiers", "HKLM:\$part\$current\Explorer\Browser Helper Objects" -ErrorAction SilentlyContinue)) {
            $dll = Get-ComLibrary $(if ($k.PSChildName -like '{*') { $k.PSChildName } else { $k.GetValue('') })
            if ($dll) { & $row $k.Name $k.PSChildName.Trim() $dll 'add-on' }
        }
        foreach ($sub in 'ShellExecuteHooks', 'ShellServiceObjectDelayLoad') {
            foreach ($n in @(Get-ValueNames "HKLM:\$part\$current\Explorer\$sub")) {
                $dll = Get-ComLibrary $(if ($n -like '{*') { $n } else { [string](Get-RegValue "HKLM:\$part\$current\Explorer\$sub" $n) })
                if ($dll) { & $row "HKLM:\$part\$current\Explorer\$sub" $n $dll }
            }
        }
        foreach ($n in @(Get-ValueNames "HKLM:\$part\Microsoft\Windows NT\CurrentVersion\Drivers32")) {
            $v = [string](Get-RegValue "HKLM:\$part\Microsoft\Windows NT\CurrentVersion\Drivers32" $n)
            if ($v -match '\.\w+$') { & $row "HKLM:\$part\Microsoft\Windows NT\CurrentVersion\Drivers32" $n $v 'add-on' }
        }
    }
    foreach ($root in @('HKLM:') + $here) {
        foreach ($app in @(Get-ChildItem -LiteralPath "$root\SOFTWARE\Microsoft\Office" -ErrorAction SilentlyContinue)) {
            foreach ($k in @(Get-ChildItem -LiteralPath "$($app.PSPath)\Addins" -ErrorAction SilentlyContinue)) {
                $dll = Get-ComLibrary ([string](Get-RegValue "HKLM:\SOFTWARE\Classes\$($k.PSChildName)\CLSID" ''))
                if ($dll) { & $row $k.Name $k.PSChildName $dll 'add-on' }
            }
            foreach ($n in @(Get-ValueNames "$($app.PSPath)\Excel\Options" | Where-Object { $_ -like 'OPEN*' })) { & $row "$($app.Name)\Excel\Options" $n ([string](Get-RegValue "$($app.PSPath)\Excel\Options" $n) -replace '^/\w\s+', '') }
            if ((Get-RegValue "$($app.PSPath)\Outlook" 'LoadMacroProviderOnBoot') -eq 1) { Add-Finding 60 'Autorun' 'Outlook runs macros by itself' "$($app.Name)\Outlook" 'Hardly anyone uses this' 'T1137' }
            foreach ($k in @(Get-ChildItem -LiteralPath "$($app.PSPath)\Outlook\WebView" -ErrorAction SilentlyContinue)) {
                if ($k.GetValue('URL')) { Add-Finding 80 'Autorun' 'An Outlook folder opens a web page' ([string]$k.GetValue('URL')) 'Attackers use this to run code whenever Outlook opens' 'T1137.004' }
            }
        }
    }
    foreach ($u in $people) {
        foreach ($f in @(Get-ChildItem -Path "$($u.Folder)\AppData\Roaming\Microsoft\Word\STARTUP\*", "$($u.Folder)\AppData\Roaming\Microsoft\Excel\XLSTART\*", "$($u.Folder)\AppData\Roaming\Microsoft\Outlook\VbaProject.OTM" -File -Force -ErrorAction SilentlyContinue)) {
            & $row $f.DirectoryName $f.Name $f.FullName
            Add-Finding 40 'Autorun' "Office opens this file by itself: $($f.Name)" $f.FullName 'It can contain macros. Confirm you put it there' 'T1137.001'
        }
    }
}

function ConvertFrom-AutorunsCsv {
    param([string]$Text)
    $start = $Text.IndexOf('Time,Entry Location')
    if ($start -lt 0) { $start = $Text.IndexOf('"Time","Entry Location"') }
    if ($start -lt 0) { return }
    foreach ($r in @($Text.Substring($start) | ConvertFrom-Csv)) {
        if (-not $r.Entry) { continue }   # Location header rows have no entry.
        $signer = if ($r.PSObject.Properties['Signer']) { $r.Signer } else { $r.Company }
        $path = [string]$r.'Image Path'
        if ($path -match '(?i)^file not found') { $path = '' }
        [pscustomobject]@{
            Location = $r.'Entry Location'; Entry = $r.Entry; Enabled = ($r.Enabled -ine 'disabled')
            Profile = $r.Profile; Signer = $signer; Path = $path
            Command = $r.'Launch String'; Sha256 = $r.'SHA-256'
        }
    }
}

# ---------------------------------------------------------------- shortcuts
$script:Browsers = @('chrome.exe', 'chrome_proxy.exe', 'msedge.exe', 'msedge_proxy.exe', 'firefox.exe', 'brave.exe', 'vivaldi.exe', 'opera.exe', 'launcher.exe', 'iexplore.exe')
$script:BrowserIcon = '(?i)^((google chrome|microsoft edge)( beta| dev| canary)?|(mozilla )?firefox|brave|vivaldi|opera( gx)?( browser)?|internet explorer)$'
$script:AnotherComputer = '(?i)^(file:)?(\\\\|//)(?!localhost\b|127\.0\.0\.1\b|wsl(\$|\.localhost)|tsclient\b|[?.][\\/]|/)[\w.\-]+(@\w+)*[\\/]'

function Read-Shortcut {
    # Every program that a .lnk file names, and its arguments. Windows itself only hands out one of the names and
    # cuts long arguments, and malware uses both.
    param([string]$Path)
    $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
    try {
        $data = New-Object byte[] ([math]::Min($stream.Length, 1MB)); $got = 0
        while ($got -lt $data.Length) { $n = $stream.Read($data, $got, $data.Length - $got); if ($n -le 0) { break }; $got += $n }
    } finally { $stream.Dispose() }
    if ($data.Length -lt 76 -or [BitConverter]::ToInt32($data, 0) -ne 76) { throw 'not a shortcut' }
    $text = {
        # What stands between two places, up to the first zero.
        param([int]$From, [int]$To, [bool]$Wide)
        $To = [math]::Min($To, $data.Length)
        if ($From -ge $To) { return '' }
        $t = if ($Wide) { [System.Text.Encoding]::Unicode.GetString($data, $From, ($To - $From) -band -2) } else { [System.Text.Encoding]::GetEncoding(28591).GetString($data, $From, $To - $From) }
        $end = $t.IndexOf([char]0)
        if ($end -ge 0) { return $t.Substring(0, $end) }
        return $t
    }
    $flags = [BitConverter]::ToInt32($data, 20); $at = 76
    $listed = ''; $linked = ''; $named = ''; $relative = ''; $arguments = ''
    if ($flags -band 1) {
        # A list in which every folder on the way is one entry.
        $i = $at + 2; $at += 2 + [BitConverter]::ToUInt16($data, $at); $parts = @()
        while ($i + 2 -le [math]::Min($at, $data.Length)) {
            $size = [int][BitConverter]::ToUInt16($data, $i); $start = $i + 2; $i += $size
            if ($size -lt 3 -or $i -gt [math]::Min($at, $data.Length)) { break }
            $kind = $data[$start]
            if (($kind -band 0x70) -eq 0x20) { $parts = @((& $text ($start + 1) $i $false).TrimEnd('\')) }
            elseif (($kind -band 0x70) -eq 0x30 -and $size -gt 16) {
                $name = & $text ($start + 12) $i ([bool]($kind -band 4))
                for ($n = $start + 4; $n + 4 -le $i; $n++) {
                    # Newer versions of Windows add the long name in a block of its own, marked 0xBEEF0004.
                    if ($data[$n] -ne 4 -or [BitConverter]::ToInt32($data, $n) -ne -1091633148) { continue }
                    $version = [int][BitConverter]::ToUInt16($data, $n - 2)
                    $skip = if ($version -gt 8) { 42 } else { [int]@{ 3 = 16; 7 = 34; 8 = 38 }[$version] }
                    if ($skip) { $name = & $text ($n + $skip) $i $true }
                    break
                }
                $parts += $name
            }
        }
        if ($parts.Count -and $parts[0] -match '^[A-Za-z]:$') { $listed = $parts -join '\' }
    }
    if ($flags -band 2) {
        $size = [BitConverter]::ToInt32($data, $at); $base = [BitConverter]::ToInt32($data, $at + 16)
        if (($data[$at + 8] -band 1) -and $base -lt $size) {
            $linked = & $text ($at + $base) ($at + $size) $false
            if ([BitConverter]::ToInt32($data, $at + 4) -ge 0x24) {
                $wide = & $text ($at + [BitConverter]::ToInt32($data, $at + 28)) ($at + $size) $true
                if ($wide) { $linked = $wide }
            }
        }
        $at += $size
    }
    # The same name in the old alphabet of another country cannot be compared.
    if ($listed -match '[^\x00-\x7f]' -and $linked -match '[^\x00-\x7f]') { $linked = '' }
    foreach ($bit in 4, 8, 16, 32, 64) {
        if (-not ($flags -band $bit)) { continue }
        $size = [int][BitConverter]::ToUInt16($data, $at) * $(if ($flags -band 128) { 2 } else { 1 })
        $part = & $text ($at + 2) ($at + 2 + $size) ([bool]($flags -band 128))
        if ($bit -eq 8) { $relative = $part } elseif ($bit -eq 32) { $arguments = $part }
        $at += 2 + $size
    }
    while ($at + 8 -le $data.Length) {
        # An extra block, marked 0xA0000001, can name the target with variables in it. Windows then uses that one.
        $size = [BitConverter]::ToInt32($data, $at)
        if ($size -lt 8) { break }
        if ($size -eq 788 -and [BitConverter]::ToInt32($data, $at + 4) -eq -1610612735) { $named = (& $text ($at + 268) ($at + 788) $true).Trim('"') }
        $at += $size
    }
    $targets = @($(if ($flags -band 0x200) { $named, $listed, $linked } else { $listed, $linked, $named }) | Where-Object { $_ } | Select-Object -Unique)
    if (-not $targets.Count -and $relative) { $targets = @($relative) }
    return [pscustomobject]@{ Targets = $targets; Arguments = $arguments }
}

function Get-ShortcutTarget {
    # The command a .lnk file runs.
    param([string]$Path)
    $link = Read-Shortcut $Path
    return ('"{0}" {1}' -f [string]@($link.Targets)[0], $link.Arguments).Trim()
}

function Test-Shortcut {
    # What is wrong with a .lnk file. $Name is without .lnk, $Place is desktop, menu, downloads, usb or startup.
    param([string]$Name, [string]$Place, [string[]]$Targets, [string]$Arguments, [long]$Size)
    $say = { param($Score, $Title, $Reason, $Attack) [pscustomobject]@{ Score = $Score; Title = $Title; Reason = $Reason; Attack = $Attack } }
    $Targets = @($Targets | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) })
    $first = [string]@($Targets)[0]
    $program = (Get-LeafName $first).ToLowerInvariant()
    $hits = @(Get-CommandLineFlags ('"{0}" {1}' -f $first, ($Arguments -replace '\s+', ' ').Trim()) | Sort-Object Score -Descending)
    $tool = $script:ScriptHosts -contains $program -or $program -in 'conhost.exe', 'forfiles.exe', 'ssh.exe', 'msiexec.exe', 'finger.exe'
    if ($Arguments -match '\s{40,}\S') { & $say 90 'Shortcut hides its command behind blanks' 'Windows only shows the start of a command, so this one looks harmless' 'T1027' }
    if (@($Targets | Where-Object { $_ -notlike '*~*' } | ForEach-Object { (Get-LeafName $_).ToLowerInvariant() } | Select-Object -Unique).Count -gt 1) {
        & $say 75 'Shortcut names different programs' "It can show another program than the one it starts: $($Targets -join ', ')" 'T1036'
    }
    if ($Size -gt 256KB) { & $say 80 'Shortcut carries hidden data' "A shortcut has a few KB. This one has $([math]::Floor($Size / 1KB)) KB, which is how programs are smuggled in" 'T1027.009' }
    if ($hits.Count -and $Place -ne 'startup') {   # The check of the Startup folders reports those.
        & $say ([math]::Min(100, $hits[0].Score + 10 * ($hits.Count - 1) + 20)) 'Shortcut runs a suspicious command' (@($hits | ForEach-Object { $_.Reason } | Select-Object -Unique) -join '; ') $hits[0].Attack
    }
    if ($tool -and $Name -match '(?i)\.(pdf|docx?|xlsx?|pptx?|rtf|txt|csv|jpe?g|png|gif|mp[34]|zip|rar|7z)\s*$') {
        & $say 90 'Shortcut pretends to be a document' "Windows does not show that it is a shortcut, and it starts $program" 'T1036.007'
    } elseif ($tool -and $Place -eq 'usb') {
        & $say 85 "Shortcut on a USB drive starts $program" 'Worms spread this way. They hide the real folders and leave shortcuts in their place' 'T1091'
    } elseif ($tool -and $Place -eq 'downloads' -and -not $hits.Count) {
        & $say 60 "Shortcut among downloads starts $program" 'Real downloads are not shortcuts. Fake documents are' 'T1204.002'
    }
    if ($script:Browsers -contains $program) {
        if ($Arguments -match '--load-extension=') { & $say 75 'Browser shortcut loads an extension from a folder' 'It never came through a store. Developers do this, and so does adware' 'T1176' }
        if ($Arguments -match '--proxy-(server|pac-url)=') { & $say 60 'Browser shortcut sends web traffic through a proxy' 'Whoever runs the proxy can see and change that traffic' 'T1090' }
        if ($Arguments -match '--remote-debugging-(port|pipe)') { & $say 55 'Browser shortcut lets other programs control the browser' 'Developers use this. Thieves use it to copy signed-in sessions' 'T1539' }
        if ($Arguments -match '--(disable-web-security|ignore-certificate-errors(?!-spki))') { & $say 55 'Browser shortcut switches off a protection of the browser' 'Only developers need this' 'T1562.001' }
        if ($Name -match $script:BrowserIcon -and $Arguments -match '(^|\s)["'']?(https?://|www\.)' -and $Arguments -notmatch '--app(-id)?=') {
            & $say 60 'Browser shortcut always opens the same website' 'Adware adds one. Confirm you set it' 'T1547.009'
        }
    } elseif ($Name -match $script:BrowserIcon -and $program -and $program -notmatch 'chrom|edge|firefox|brave|vivaldi|opera|iexplore|private_browsing') {
        & $say 70 'Browser shortcut starts another program' "It has the name of a browser but starts $program" 'T1036'
    }
}

function Test-LinkFile {
    # The same for the small text files that Windows treats like shortcuts: .url, .scf, .library-ms and .searchconnector-ms.
    param([string]$Kind, [string]$Text)
    $say = { param($Score, $Title, $Reason, $Attack) [pscustomobject]@{ Score = $Score; Title = $Title; Reason = $Reason; Attack = $Attack } }
    $fields = @{}
    foreach ($m in [regex]::Matches($Text, '(?m)^\s*(\w+)\s*=\s*(.*?)\s*$')) { $fields[$m.Groups[1].Value] = $m.Groups[2].Value }
    $url = [string]$fields['URL']
    if ($Kind -eq '.url' -and $fields['WorkingDirectory'] -match $script:AnotherComputer) {
        return (& $say 90 'Internet shortcut runs a program with files from another computer' 'Windows looks for parts of the program there first' 'T1218')
    }
    if ($Kind -eq '.url' -and $url -match $script:AnotherComputer -and ($url.Contains('@') -or $url -match '\.(exe|scr|com|pif|cpl|msi|lnk|url|js|jse|vbs|vbe|wsf|hta|cmd|bat|ps1|jar|zip|library-ms)$')) {
        return (& $say 85 'Internet shortcut opens a program on another computer' 'It looks like a link to a website' 'T1204.002')
    }
    if (($Kind -in '.url', '.scf' -and $fields['IconFile'] -match $script:AnotherComputer) -or
        ($Kind -like '*-ms' -and @([regex]::Matches($Text, '(?i)<url>\s*([^<]+)') | Where-Object { $_.Groups[1].Value -match $script:AnotherComputer -or $_.Groups[1].Value -match '^https?:' }).Count)) {
        return (& $say 70 'A link contacts another computer as soon as its folder is opened' 'That sends a hash of your Windows password there' 'T1187')
    }
}

function Get-ShortcutEvidence {
    # What people click on: the desktop, the taskbar, the start menu, downloads and USB drives.
    $places = New-Object System.Collections.ArrayList
    $add = {
        param($Folder, $Place, $Depth)
        if (Test-OnThisPC $Folder $Place) { [void]$places.Add([pscustomobject]@{ Folder = [string]$Folder; Place = $Place; Depth = $Depth }) }
    }
    & $add "$env:PUBLIC\Desktop" 'desktop' 3
    & $add "$env:ProgramData\Microsoft\Windows\Start Menu" 'menu' 8
    foreach ($u in @(Get-People)) {
        # People and OneDrive can move the first two somewhere else.
        $moved = "$($u.Registry)\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"
        foreach ($x in @('desktop', 'Desktop', 'Desktop'), @('downloads', 'Downloads', '{374DE290-123F-4565-9164-39C4925E467B}')) {
            & $add "$($u.Folder)\$($x[1])" $x[0] 3
            if ($u.Registry) { & $add ([string](Get-RegValue $moved $x[2])) $x[0] 3 }
        }
        & $add "$($u.Folder)\AppData\Roaming\Microsoft\Windows\Start Menu" 'menu' 8
        & $add "$($u.Folder)\AppData\Roaming\Microsoft\Internet Explorer\Quick Launch" 'menu' 8
        & $add "$($u.Folder)\AppData\Local\Temp" 'downloads' 3
    }
    foreach ($d in @([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Removable' -and $_.IsReady })) { & $add $d.Name 'usb' 0 }

    $seen = @{}; $online = 0; $closed = @(); $damaged = @()
    foreach ($p in $places) {
        $stack = New-Object System.Collections.Stack
        if ([System.IO.Directory]::Exists($p.Folder)) { $stack.Push(@($p.Folder.TrimEnd('\'), 0)) }
        while ($stack.Count) {
            $dir, $level = $stack.Pop()
            if ($seen[$dir]) { continue }
            $seen[$dir] = $true
            try {
                $info = New-Object System.IO.DirectoryInfo($dir + '\')
                $files = @($info.GetFiles())
                if ($level -lt $p.Depth) { foreach ($d in $info.GetDirectories()) { if (-not ($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { $stack.Push(@($d.FullName, ($level + 1))) } } }
            } catch { $closed += $dir; continue }
            foreach ($f in $files) {
                $kind = $f.Extension.ToLowerInvariant()
                if ($kind -notin '.lnk', '.url', '.scf', '.library-ms', '.searchconnector-ms' -or $f.Length -eq 0) { continue }
                if ([int]$f.Attributes -band 0x441000) { $online++; continue }
                try {
                    if ($kind -eq '.lnk') {
                        $link = Read-Shortcut $f.FullName
                        $command = ('"{0}" {1}' -f [Environment]::ExpandEnvironmentVariables([string]@($link.Targets)[0]), ($link.Arguments -replace '\s+', ' ').Trim()).Trim()
                        $place = if ($dir -like '*\Startup') { 'startup' } else { $p.Place }
                        $found = @(Test-Shortcut ([System.IO.Path]::GetFileNameWithoutExtension($f.Name)) $place $link.Targets $link.Arguments $f.Length)
                        foreach ($t in @($link.Targets) + @(Get-CommandTargets $command)) {
                            $t = [Environment]::ExpandEnvironmentVariables([string]$t)
                            if ($t -match '^[A-Za-z]:\\' -and [System.IO.File]::Exists($t)) { Add-Candidate $t 'shortcut' }   # Never touch a path on another computer.
                        }
                    } else {
                        if ($f.Length -gt 1MB) { throw 'too large for a link' }
                        $command = Read-TextAuto $f.FullName
                        $found = @(Test-LinkFile $kind $command)
                        $command = ($command -replace '\s+', ' ').Trim()
                    }
                } catch { $damaged += "$($f.FullName) ($($_.Exception.Message))"; continue }
                if ($found.Count) {
                    $hash = try { Get-Sha256 $f.FullName } catch { '' }
                    $shown = "$($f.FullName)`n$($command.Substring(0, [math]::Min(1500, $command.Length)))"
                    # One finding for each file, whatever is wrong with it.
                    $top = $found[0]
                    foreach ($x in $found) { if ($x.Score -gt $top.Score) { $top = $x } }
                    $reasons = @($top.Reason) + @($found | Where-Object { $_ -ne $top } | ForEach-Object { "$($_.Title): $($_.Reason)" })
                    Add-Finding ([math]::Min(100, $top.Score + 5 * ($found.Count - 1))) 'Shortcut' "$($top.Title): $($f.Name)" $shown ($reasons -join '. ') $top.Attack $hash
                    Add-Event $f.LastWriteTime 'suspicious shortcut' "$($f.FullName) | $command"
                }
                [pscustomobject]@{ File = $f.FullName; Command = $command.Substring(0, [math]::Min(2000, $command.Length)) }
            }
        }
    }
    if ($online) { Write-Log "$online shortcuts are only in the cloud, so they were not checked" 'WARN' }
    if ($closed.Count) { Add-Partial "$($closed.Count) folders could not be read, e.g. $($closed[0])" }
    if ($damaged.Count) { Add-Partial "$($damaged.Count) shortcuts could not be read, e.g. $($damaged[0])" }
}

# =====================================================================
# Stage 1: collection
# =====================================================================
function Get-SystemFacts {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $secureBoot = 'unknown'
    try { $secureBoot = if (Confirm-SecureBootUEFI -ErrorAction Stop) { 'on' } else { 'off' } }
    catch {
        # An older PC without this feature is a fact, not a failed check.
        if ($_.Exception -is [System.PlatformNotSupportedException] -or $_.FullyQualifiedErrorId -match 'NotSupported') { $secureBoot = 'not supported' }
        else { Add-Partial "Secure Boot state unknown: $($_.Exception.Message)" }
    }
    if ($secureBoot -eq 'off') { Add-Finding 50 'Boot' 'Secure Boot is off' $env:COMPUTERNAME 'Unsigned boot code could load before Windows' }
    Add-Event $os.LastBootUpTime 'PC started' ''
    Add-Event $os.InstallDate 'Windows installed or upgraded' ''
    [pscustomobject]@{
        Computer = $env:COMPUTERNAME; OS = $os.Caption; Version = $os.Version; Build = $os.BuildNumber
        LastBoot = Format-Time $os.LastBootUpTime; Installed = Format-Time $os.InstallDate
        SecureBoot = $secureBoot; RunAs = "$env:USERDOMAIN\$env:USERNAME"
        PowerShell = $PSVersionTable.PSVersion.ToString()
    }
}

function Get-ProcessEvidence {
    $procs = @(Get-CimInstance Win32_Process -ErrorAction Stop)
    $byPid = @{}
    foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }
    $readers = 'winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'onenote.exe', 'mspub.exe', 'visio.exe', 'msaccess.exe', 'eqnedt32.exe',
        'acrord32.exe', 'acrobat.exe', 'foxitpdfreader.exe', 'hh.exe'
    $servers = 'w3wp.exe', 'httpd.exe', 'nginx.exe', 'php-cgi.exe', 'sqlservr.exe', 'umworkerprocess.exe'
    foreach ($p in $procs) {
        $owner = ''
        try {
            $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop
            if ($o.User) { $owner = '{0}\{1}' -f $o.Domain, $o.User }
        } catch { $owner = '' }   # Short-lived processes exit before we ask.
        $label = '{0} (PID {1})' -f $p.Name, $p.ProcessId
        if ($p.ExecutablePath) { Add-Candidate $p.ExecutablePath 'running' }
        foreach ($t in @(Get-CommandTargets $p.CommandLine)) { Add-Candidate $t 'running' }
        # Process IDs are used again, so a parent only counts if it is older than its child.
        $parent = $byPid[[int]$p.ParentProcessId]
        if ($parent -and $parent.CreationDate -gt $p.CreationDate) { $parent = $null }
        if ($p.ProcessId -ne $PID) { [void](Test-CommandLine $p.CommandLine 'Process' $label 0) }
        if ($parent -and $script:ScriptHosts -contains $p.Name) {
            if ($readers -contains $parent.Name) {
                Add-Finding 75 'Process' "$($parent.Name) started $label" $p.CommandLine 'Documents that run commands are a common way in' 'T1566.001'
            } elseif ($servers -contains $parent.Name) {
                Add-Finding 75 'Process' "$($parent.Name) started $label" $p.CommandLine 'A web or database server that runs commands can mean a backdoor' 'T1505.003'
            } elseif ($parent.Name -ieq 'wmiprvse.exe') {
                Add-Finding 55 'Process' "Started through WMI: $label" $p.CommandLine 'Management tools do this, and so do attackers on the same network' 'T1047'
            }
        }
        if ($p.Name -ieq 'svchost.exe') {
            if ($p.CommandLine -and $p.CommandLine -notmatch '\s-k\s') {
                Add-Finding 85 'Process' "Pretends to be a Windows service: $label" $p.CommandLine 'The real svchost.exe always starts with -k and a group name' 'T1036.005'
            } elseif ($parent -and $parent.Name -ne 'services.exe') {
                Add-Finding 60 'Process' "$($parent.Name) started $label" $p.CommandLine 'The real svchost.exe is started by services.exe. Malware starts its own copy to hide in it' 'T1055.012'
            }
        }
        [pscustomobject]@{
            Pid = [int]$p.ProcessId; Name = $p.Name; ParentPid = [int]$p.ParentProcessId
            Parent = $(if ($parent) { $parent.Name } else { '' }); Path = $p.ExecutablePath
            CommandLine = $p.CommandLine; Owner = $owner; Started = Format-Time $p.CreationDate
        }
    }
    foreach ($name in 'lsass.exe', 'services.exe', 'wininit.exe') {
        $copies = @($procs | Where-Object { $_.Name -ieq $name })
        if ($copies.Count -gt 1) {
            Add-Finding 65 'Process' "$($copies.Count) copies of $name are running" (@($copies | ForEach-Object { "PID $($_.ProcessId) $($_.ExecutablePath)" }) -join "`n") `
                'Windows runs exactly one, unless you use Windows containers. A second one can be malware or a password stealer at work' 'T1036.005'
        }
    }
}

function Get-LoadedLibraries {
    # Libraries that running programs have loaded from outside the Windows folder.
    $seen = @{}; $denied = 0
    foreach ($p in [System.Diagnostics.Process]::GetProcesses()) {
        try { foreach ($m in $p.Modules) { if ($m.FileName) { $seen[$m.FileName] = $p.ProcessName } } }
        catch { $denied++ }   # Protected processes and those that just ended.
        finally { $p.Dispose() }
    }
    if ($seen.Count -eq 0) { throw 'no process could be read' }
    foreach ($path in $seen.Keys) {
        if ($path.StartsWith($script:WinDir + '\', [StringComparison]::OrdinalIgnoreCase)) { continue }
        Add-Candidate $path 'loaded'
        [pscustomobject]@{ Path = $path; Process = $seen[$path] }
    }
}

function Get-NetworkEvidence {
    $byPid = @{}
    foreach ($p in @($script:Evidence['Processes'])) { if ($p) { $byPid[$p.Pid] = $p } }
    if ($byPid.Count -eq 0) { Add-Partial 'no process list, so connections have no program names' }
    $rows = @()
    foreach ($c in @(Get-NetTCPConnection -ErrorAction Stop)) {
        $rows += [pscustomobject]@{
            Protocol = 'TCP'; Local = $c.LocalAddress; LocalPort = [int]$c.LocalPort
            Remote = $c.RemoteAddress; RemotePort = [int]$c.RemotePort; State = [string]$c.State
            Pid = [int]$c.OwningProcess; Process = ''; Path = ''
        }
    }
    try {
        foreach ($u in @(Get-NetUDPEndpoint -ErrorAction Stop)) {
            $rows += [pscustomobject]@{
                Protocol = 'UDP'; Local = $u.LocalAddress; LocalPort = [int]$u.LocalPort
                Remote = ''; RemotePort = 0; State = 'Listen'
                Pid = [int]$u.OwningProcess; Process = ''; Path = ''
            }
        }
    } catch { Add-Partial "UDP endpoints: $($_.Exception.Message)" }
    $told = @{}
    foreach ($r in $rows) {
        $p = $byPid[$r.Pid]
        if ($p) { $r.Process = $p.Name; $r.Path = $p.Path }
        if ($r.State -eq 'Established' -and (Test-External $r.Remote)) {
            Add-Candidate $r.Path 'network'
            if ($script:ScriptHosts -contains $r.Process -and $r.Pid -ne $PID -and -not $told[$r.Pid]) {
                $told[$r.Pid] = $true
                Add-Finding 60 'Process' "Windows tool is connected to the internet: $($r.Process) (PID $($r.Pid))" "$($r.Remote):$($r.RemotePort) | $($p.CommandLine)" `
                    'Attackers use these tools to download or to control a PC. Confirm you started it' 'T1059'
            }
        } elseif ($r.State -eq 'Listen' -and $r.Protocol -eq 'TCP' -and $r.Local -notmatch '^(127\.|::1$)') { Add-Candidate $r.Path 'listening' }
        $r
    }
}

function Get-DnsEvidence {
    foreach ($d in @(Get-DnsClientCache -ErrorAction Stop)) {
        [pscustomobject]@{ Name = $d.Entry; Type = [string]$d.Type; Data = $d.Data }
    }
}

function Get-PipeEvidence {
    # Attack tools talk to their parts through named pipes, and many keep the default names.
    $names = @()
    try { $names = @([System.IO.Directory]::GetFiles('\\.\pipe\') | ForEach-Object { $_ -replace '^\\\\\.\\pipe\\', '' }) }
    catch { $names = @(Get-ChildItem '\\.\pipe\' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) }
    if ($names.Count -eq 0) { throw 'the list of pipes could not be read' }
    foreach ($n in $names) {
        if ($n -match '(?i)^(msagent_[0-9a-f]{2}|MSSE-\d+-server|postex_(ssh_)?[0-9a-f]{4}|status_[0-9a-f]{2}|gsecdump|lsadump|cachedump|wceservicepipe|isapi_http|sliver)') {
            Add-Finding 90 'Process' "Named pipe of a known attack tool: $n" "\\.\pipe\$n" 'Remote control tools for attackers use this name by default' 'T1559'
        } elseif ($n -match '(?i)^(PSEXESVC|paexec|remcom_|csexec)') {
            Add-Finding 55 'Process' "A program runs commands from another computer: $n" "\\.\pipe\$n" 'PsExec and similar tools. Confirm you or your administrator uses them' 'T1569.002'
        }
        [pscustomobject]@{ Pipe = $n }
    }
}

function Get-ServiceEvidence {
    $listed = @{}
    $root = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction Stop)) {
        $listed[$s.Name] = $true
        $dll = ''
        if ($s.PathName -match '(?i)svchost\.exe') {
            foreach ($key in "$root\$($s.Name)\Parameters", "$root\$($s.Name)", "$root\$($s.Name -replace '_[0-9a-f]{4,8}$', '')\Parameters") {
                $value = Get-RegValue $key 'ServiceDll'
                if ($value) { $dll = [Environment]::ExpandEnvironmentVariables([string]$value); break }
            }
        }
        $auto = $s.StartMode -ne 'Disabled'
        foreach ($t in @(Get-CommandTargets $s.PathName)) { Add-Candidate $t $(if ($auto) { 'service' } else { 'disabled-service' }) }
        if ($dll) { Add-Candidate $dll 'service' }
        [void](Test-CommandLine $s.PathName 'Service' $s.Name 20 'T1543.003')
        if ($s.Name -ieq 'TermService' -and $dll -and $dll -notmatch '(?i)\\windows\\system32\\termsrv\.dll$') {
            Add-Finding 90 'Service' 'Remote Desktop uses a replaced library' $dll 'Lets several people use this PC at once without anyone noticing. RDP Wrapper does this too' 'T1505.005'
        }
        [pscustomobject]@{
            Name = $s.Name; Display = $s.DisplayName; State = $s.State; Start = $s.StartMode
            Account = $s.StartName; Command = $s.PathName; ServiceDll = $dll
        }
    }
    # A service can be locked so that Windows no longer lists it, but it stays in the registry.
    foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
        if ($listed[$k.PSChildName] -or $k.GetValue('DeleteFlag') -or -not $k.GetValue('ImagePath')) { continue }
        if ($k.GetValue('Type') -in 16, 32, 272, 288 -and -not (Get-Service -Name $k.PSChildName -ErrorAction SilentlyContinue)) {
            $command = [string]$k.GetValue('ImagePath')
            foreach ($t in @(Get-CommandTargets $command)) { Add-Candidate $t 'service' }
            Add-Finding 80 'Service' "Service is hidden from the service list: $($k.PSChildName)" $command 'It is in the registry, but Windows does not show it. A service added since the last restart can look like this too' 'T1564'
            [pscustomobject]@{ Name = $k.PSChildName; Display = '(hidden)'; State = ''; Start = ''; Account = ''; Command = $command; ServiceDll = '' }
        }
    }
}

function Get-DriverEvidence {
    foreach ($d in @(Get-CimInstance Win32_SystemDriver -ErrorAction Stop)) {
        $path = Resolve-CommandPath $d.PathName
        if ($d.State -eq 'Running' -or $d.StartMode -in @('Boot', 'System', 'Auto')) { Add-Candidate $path 'driver' }
        [pscustomobject]@{ Name = $d.Name; Display = $d.DisplayName; State = $d.State; Start = $d.StartMode; Path = $path }
    }
}

function Get-TaskEvidence {
    foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
        $name = "$($t.TaskPath)$($t.TaskName)"
        $on = [string]$t.State -ne 'Disabled'
        $commands = @()
        foreach ($a in @($t.Actions)) {
            if ($a.Execute) {
                $exe = [string]$a.Execute
                if ($exe -match '\s' -and $exe -notmatch '^"') { $exe = '"' + $exe + '"' }
                $cmd = ('{0} {1}' -f $exe, $a.Arguments).Trim()
                $commands += $cmd
                if ($on) { foreach ($p in @(Get-CommandTargets $cmd)) { Add-Candidate $p 'task' } }
                [void](Test-CommandLine $cmd 'Scheduled task' $name)
            } elseif ($a.ClassId) {
                $commands += "COM $($a.ClassId)"
                $dll = Get-RegValue "HKLM:\SOFTWARE\Classes\CLSID\$($a.ClassId)\InprocServer32" ''
                if ($dll -and $on) { Add-Candidate (Resolve-CommandPath $dll) 'task' }
            }
        }
        [pscustomobject]@{
            Task = $name; State = [string]$t.State; Author = $t.Author
            User = $t.Principal.UserId; RunLevel = [string]$t.Principal.RunLevel
            Hidden = [bool]$t.Settings.Hidden; Commands = ($commands -join ' && ')
        }
    }
    Find-HiddenTask
}

function Find-HiddenTask {
    # Deleting a task's security setting hides it from every tool, but it still runs.
    $keys = @(Get-ChildItem -LiteralPath "$($script:TaskCache)\Tree" -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.GetValue('Id') })
    if ($keys.Count -eq 0) { Add-Partial 'the task list in the registry could not be read' }
    foreach ($k in $keys) {
        if ($null -ne $k.GetValue('SD') -and $k.GetValue('Index') -ne 0) { continue }
        # Windows keeps empty entries like this for tasks it has removed. They have nothing left to run.
        if (-not (Get-RegValue "$($script:TaskCache)\Tasks\$($k.GetValue('Id'))" 'Actions')) { continue }
        $name = $k.Name -replace '^.*?\\TaskCache\\Tree', ''
        Add-Finding 90 'Scheduled task' "Task is hidden from Windows: $name" $k.Name 'Its security setting or index was removed. Attackers do this to keep a task invisible' 'T1564'
    }
}

function Get-WmiEvidence {
    foreach ($space in 'root\subscription', 'root\default') {
        foreach ($class in '__EventFilter', '__EventConsumer', '__FilterToConsumerBinding') {
            foreach ($i in @(Get-CimInstance -Namespace $space -ClassName $class -ErrorAction Stop)) {
                $type = if ($i.CimClass) { $i.CimClass.CimClassName } else { $class }
                $text = switch ($type) {
                    '__EventFilter' { [string]$i.Query }
                    'CommandLineEventConsumer' { ('{0} {1}' -f $i.ExecutablePath, $i.CommandLineTemplate).Trim() }
                    'ActiveScriptEventConsumer' { ('{0} {1}' -f $i.ScriptFileName, $i.ScriptText).Trim() }
                    '__FilterToConsumerBinding' { '{0} -> {1}' -f $i.Filter, $i.Consumer }
                    default { [string]$i.Name }
                }
                if ($type -in @('CommandLineEventConsumer', 'ActiveScriptEventConsumer')) {
                    Add-Finding 85 'WMI persistence' "WMI runs code by itself: $($i.Name)" $text `
                        'Legitimate software rarely uses this, and it is a known way to stay hidden. Confirm what installed it'
                    foreach ($t in @(Get-CommandTargets $text)) { Add-Candidate $t 'wmi' }
                }
                [pscustomobject]@{ Type = $type; Name = [string]$i.Name; Detail = $text }
            }
        }
    }
}

function Get-DefenderEvidence {
    $s = Get-MpComputerStatus -ErrorAction Stop
    if (-not $s.RealTimeProtectionEnabled) {
        if ($s.AMRunningMode -match 'Passive') { Add-Partial 'Defender is in passive mode, so another antivirus is in charge' }
        else { Add-Finding 80 'Defender' 'Real-time protection is off' $env:COMPUTERNAME 'Turned off by a person, a policy or malware' }
    }
    if ($null -ne $s.IsTamperProtected -and -not $s.IsTamperProtected) {
        Add-Finding 50 'Defender' 'Tamper protection is off' $env:COMPUTERNAME 'Programs with admin rights can change Defender settings'
    }
    if ($s.AntivirusSignatureAge -gt 14 -and $s.AntivirusSignatureAge -lt 10000) {
        Add-Finding 50 'Defender' "Defender has not been updated for $($s.AntivirusSignatureAge) days" $env:COMPUTERNAME 'Malware blocks updates so that it is not recognised'
    }
    [pscustomobject]@{ Type = 'Status'; Value = "RealTime=$($s.RealTimeProtectionEnabled); Tamper=$($s.IsTamperProtected); Mode=$($s.AMRunningMode)"; Time = Format-Time $s.AntivirusSignatureLastUpdated }
    $pref = Get-MpPreference -ErrorAction Stop
    foreach ($kind in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension', 'ExclusionIpAddress') {
        foreach ($v in @($pref.$kind)) {
            if (-not $v) { continue }
            if ($v -match '^N/A') { Add-Partial "$kind not readable"; continue }
            # Ignoring one program folder is common. Ignoring a whole drive or the places malware uses is not.
            $wide = $kind -eq 'ExclusionPath' -and $v -match '(?i)^([a-z]:\\?\*?|[a-z]:\\(users|windows|programdata|temp)(\\[^\\]*)?\\?|%?.*\\?(temp|tmp|appdata|public|downloads)%?\\?\*?)$' -or $kind -eq 'ExclusionExtension' -and $v -match '(?i)^\.?(exe|dll|ps1|vbs|js|bat|cmd|scr)$'
            Add-Finding $(if ($wide) { 80 } else { 50 }) 'Defender' "Defender ignores: $v" $v "$kind setting. Malware adds these to avoid scanning; confirm you added it"
            [pscustomobject]@{ Type = $kind; Value = [string]$v; Time = '' }
        }
    }
    foreach ($kind in 'DisableBehaviorMonitoring', 'DisableIOAVProtection', 'DisableScriptScanning', 'DisableBlockAtFirstSeen') {
        if ($pref.$kind -eq $true) { Add-Finding 55 'Defender' "Part of Defender is off: $($kind -replace '^Disable')" $kind 'Turned off by a person, a policy or malware' }
    }
    $ids = @($pref.ThreatIDDefaultAction_Ids); $actions = @($pref.ThreatIDDefaultAction_Actions)
    for ($i = 0; $i -lt $ids.Count; $i++) {
        if ($ids[$i] -and $actions[$i] -in 6, 9) { Add-Finding 65 'Defender' "Defender was told to allow threat $($ids[$i])" "ThreatID $($ids[$i])" 'Confirm you allowed it' }
    }
    try {
        $names = @{}
        foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { if ($t) { $names[[string]$t.ThreatID] = $t.ThreatName } }
        foreach ($d in @(Get-MpThreatDetection -ErrorAction Stop)) {
            if (-not $d) { continue }
            $n = $names[[string]$d.ThreatID]
            if (-not $n) { $n = "Threat $($d.ThreatID)" }
            $res = @($d.Resources) -join '; '
            Add-Finding $(if ($d.ActionSuccess) { 50 } else { 80 }) 'Defender' "Defender detected $n" $res "Detected $(Format-Time $d.InitialDetectionTime); action succeeded: $($d.ActionSuccess)" 'T1204'
            Add-Event $d.InitialDetectionTime 'Defender detection' "$n | $res"
            [pscustomobject]@{ Type = 'Detection'; Value = "$n | $res"; Time = Format-Time $d.InitialDetectionTime }
        }
    } catch { Add-Partial "detection history: $($_.Exception.Message)" }
}

function Get-AccountEvidence {
    foreach ($u in @(Get-LocalUser -ErrorAction Stop)) {
        if ($u.Enabled -and $u.Name -match '\$$') {
            Add-Finding 80 'Account' "Account name is made to stay hidden: $($u.Name)" $u.Name 'A $ at the end keeps it out of some lists' 'T1564.002'
        }
        if ($u.Enabled -and [string]$u.SID -match '-501$') { Add-Finding 60 'Account' 'The guest account is on' $u.Name 'Anyone can use it without a password' }
        if ($u.Enabled -and -not $u.PasswordRequired) { Add-Finding 40 'Account' "Account may have no password: $($u.Name)" $u.Name 'Windows does not require one for it' }
        Add-Event $u.PasswordLastSet 'password last changed' $u.Name
        [pscustomobject]@{ Type = 'User'; Name = $u.Name; Enabled = [bool]$u.Enabled; Detail = "Last logon: $(Format-Time $u.LastLogon)" }
    }
    $hidden = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' -ErrorAction SilentlyContinue
    foreach ($n in $(if ($hidden) { $hidden.GetValueNames() })) {
        if ($hidden.GetValue($n) -eq 0) { Add-Finding 65 'Account' "Account is hidden from the sign-in screen: $n" $hidden.Name 'Confirm you set this up' 'T1564.002' }
    }
    try {
        foreach ($m in @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)) {
            [pscustomobject]@{ Type = 'Administrator'; Name = $m.Name; Enabled = $true; Detail = [string]$m.SID }
        }
    } catch {
        # Get-LocalGroupMember breaks when the group holds a deleted account.
        $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
        $group = Get-LeafName ($sid.Translate([System.Security.Principal.NTAccount]).Value)
        $lines = @(& net.exe localgroup $group 2>&1)
        if ($LASTEXITCODE -ne 0) { throw "administrators group could not be read: $($_.Exception.Message)" }
        Add-Partial 'administrators read with net.exe, so account IDs are missing'
        $inList = $false
        foreach ($l in $lines) {
            if ($l -match '^-{10,}') { $inList = $true; continue }
            if ($inList -and "$l".Trim() -and $l -notmatch '\.$') {
                [pscustomobject]@{ Type = 'Administrator'; Name = "$l".Trim(); Enabled = $true; Detail = '' }
            }
        }
    }
    # Keys that let someone sign in over SSH without a password.
    $files = @("$env:ProgramData\ssh\administrators_authorized_keys") + @(Get-People | ForEach-Object { "$($_.Folder)\.ssh\authorized_keys" })
    foreach ($f in $files) {
        if (-not [System.IO.File]::Exists($f)) { continue }
        try { $keys = @(Get-Content -LiteralPath $f -ErrorAction Stop | Where-Object { $_.Trim() -and $_ -notmatch '^\s*#' }) } catch { Add-Partial "${f}: $($_.Exception.Message)"; continue }
        if ($keys.Count -eq 0) { continue }
        Add-Finding $(if ($f -like '*administrators_*') { 55 } else { 30 }) 'SSH key' "$($keys.Count) SSH key(s) can sign in to this PC" "${f}: $(@($keys | ForEach-Object { ($_ -split '\s+')[-1] } | Select-Object -First 10) -join ', ')" `
            'Whoever holds these keys can use this account. Confirm each one is yours'
        foreach ($k in $keys) { [pscustomobject]@{ Type = 'SSH key'; Name = ($k -split '\s+')[-1]; Enabled = $true; Detail = $f } }
    }
}

function Get-RegistryAutostarts {
    # Less known registry places that start a program or load a library by themselves.
    $nt = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $control = 'HKLM:\SYSTEM\CurrentControlSet\Control'
    $rows = New-Object System.Collections.ArrayList
    $keep = {
        param($Place, $Name, $Value)
        [void]$rows.Add([pscustomobject]@{ Place = ($Place -replace '^Registry::', ''); Name = $Name; Value = [string]$Value })
        foreach ($t in @(Get-CommandTargets ([string]$Value))) { Add-Candidate $t 'autorun' }
        [void](Test-CommandLine ([string]$Value) 'Autorun' "$Name in $($Place -replace '^Registry::', '')")
    }

    # What Windows itself starts at sign-in.
    foreach ($root in @($nt) + @(Get-People | Where-Object { $_.Registry } | ForEach-Object { "$($_.Registry)\Software\Microsoft\Windows NT\CurrentVersion" })) {
        foreach ($n in 'Shell', 'Userinit', 'Taskman', 'AppSetup', 'VmApplet') {
            $v = [string](Get-RegValue "$root\Winlogon" $n)
            if (-not $v) { continue }
            & $keep "$root\Winlogon" $n $v
            $normal = switch ($n) { 'Shell' { '^explorer\.exe$' } 'Userinit' { '^(.*\\)?userinit\.exe,?$' } 'VmApplet' { '^SystemPropertiesPerformance\.exe( /pagefile)?$' } default { '^$' } }
            if ($v.Trim() -notmatch "(?i)$normal") { Add-Finding 80 'Autorun' "Windows starts something else at sign-in: $n" "$n = $v" 'The normal value is only a Windows program' 'T1547.004' }
        }
        $load = [string](Get-RegValue "$root\Windows" 'Load') + [string](Get-RegValue "$root\Windows" 'Run')
        if ($load.Trim()) { & $keep "$root\Windows" 'Load/Run' $load; Add-Finding 65 'Autorun' 'Old-style autostart entry' $load 'Programs have not used this for decades' }
    }
    $boot = @(Get-RegValue "$control\Session Manager" 'BootExecute') -join ' | '
    [void]$rows.Add([pscustomobject]@{ Place = "$control\Session Manager"; Name = 'BootExecute'; Value = $boot })
    if ($boot -and $boot -notmatch '^autocheck autochk( /\S+)*( \*)?$') { Add-Finding 65 'Autorun' 'A program runs before Windows starts' $boot 'Disk tools use this for a while. Confirm you set it up' 'T1547' }

    # Libraries that Windows loads into other programs or into its password service.
    foreach ($root in $nt, 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion') {
        $v = [string](Get-RegValue "$root\Windows" 'AppInit_DLLs')
        if ($v.Trim()) {
            & $keep "$root\Windows" 'AppInit_DLLs' $v
            Add-Finding $(if ((Get-RegValue "$root\Windows" 'LoadAppInit_DLLs') -eq 1) { 80 } else { 40 }) 'Autorun' 'A library is loaded into every program' $v 'Set in AppInit_DLLs, which normal software no longer uses' 'T1546.010'
        }
    }
    $certs = Get-Item -LiteralPath "$control\Session Manager\AppCertDlls" -ErrorAction SilentlyContinue
    foreach ($n in $(if ($certs) { $certs.GetValueNames() })) {
        & $keep $certs.Name $n $certs.GetValue($n)
        Add-Finding 80 'Autorun' 'A library is loaded whenever a program starts' ([string]$certs.GetValue($n)) 'Set in AppCertDlls, which normal software does not use' 'T1546.009'
    }
    $packages = @{ 'Authentication Packages' = @('msv1_0'); 'Notification Packages' = @('rassfm', 'scecli')
        'Security Packages' = @('kerberos', 'msv1_0', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'livessp', 'negoexts', '""') }
    foreach ($place in "$control\Lsa", "$control\Lsa\OSConfig") {
        foreach ($n in $packages.Keys) {
            foreach ($v in @(Get-RegValue $place $n)) {
                if (-not $v) { continue }
                [void]$rows.Add([pscustomobject]@{ Place = $place; Name = $n; Value = $v })
                if ($packages[$n] -contains ([string]$v).Trim()) { continue }
                $dll = if ($v -match '\\') { $v } else { "$($script:WinDir)\System32\$v" }
                if ($dll -notmatch '(?i)\.dll$') { $dll += '.dll' }
                Add-Candidate $dll 'autorun'
                Add-Finding 65 'Autorun' "Extra library in the Windows password service: $v" $dll 'It sees passwords at sign-in. Some security and VPN products add one' 'T1547.005'
            }
        }
    }
    $lists = @(
        @("$control\Print\Monitors", 'Driver'), @("$control\Print\Providers", 'Name'), @('HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders', 'DllName'),
        @("$nt\Winlogon\GPExtensions", 'DllName'), @("$nt\AppCompatFlags\TelemetryController", 'Command'), @("$nt\AppCompatFlags\InstalledSDB", 'DatabasePath')
    )
    foreach ($l in $lists) {
        foreach ($k in @(Get-ChildItem -LiteralPath $l[0] -ErrorAction SilentlyContinue)) {
            $v = [string]$k.GetValue($l[1])
            if (-not $v) { continue }
            [void]$rows.Add([pscustomobject]@{ Place = $k.Name; Name = $l[1]; Value = $v })
            Add-Candidate (Resolve-CommandPath $v) 'autorun'
            [void](Test-CommandLine $v 'Autorun' $k.Name)
            if ($l[1] -eq 'DatabasePath') {
                # Windows itself and IIS Express bring these four.
                $usual = $k.PSChildName -in '{11111111-1111-1111-1111-111111111111}', '{22221111-1111-1111-1111-111111111111}', '{08274920-8908-45c2-9258-8ad67ff77b09}', '{ad846bae-d44b-4722-abad-f7420e08bcd9}'
                if (-not $usual) { Add-Finding 55 'Autorun' 'A compatibility patch changes other programs' "$($k.GetValue('DatabaseDescription')) | $v" 'Attackers use these to add code to a program. Confirm what installed it' 'T1546.011' }
            }
        }
    }
    foreach ($place in 'HKLM:\SOFTWARE\Microsoft\NetSh', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\NetSh') {
        $item = Get-Item -LiteralPath $place -ErrorAction SilentlyContinue
        foreach ($n in $(if ($item) { $item.GetValueNames() })) { & $keep $place $n $item.GetValue($n) }
    }

    # A "debugger" that starts in place of another program.
    foreach ($root in "$nt\Image File Execution Options", 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
        foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            $v = [string]$k.GetValue('Debugger')
            if ($v) {
                & $keep $root $k.PSChildName $v
                Add-Finding $(if ($k.PSChildName -match '^(sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)\.exe$') { 95 } else { 65 }) 'Autorun' `
                    "Another program starts in place of $($k.PSChildName)" $v 'Set as its debugger. Task Manager replacements do this too' 'T1546.012'
            }
        }
    }
    foreach ($k in @(Get-ChildItem -LiteralPath "$nt\SilentProcessExit" -ErrorAction SilentlyContinue)) {
        $v = [string]$k.GetValue('MonitorProcess')
        if ($v) { & $keep $k.Name 'MonitorProcess' $v; Add-Finding 75 'Autorun' "A program starts whenever $($k.PSChildName) ends" $v 'Almost only used to hide an autostart' 'T1546.012' }
    }
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components' -ErrorAction SilentlyContinue)) {
        $v = [string]$k.GetValue('StubPath')
        if ($v) { & $keep $k.Name 'StubPath' $v }
    }
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction SilentlyContinue)) {
        $dll = Get-RegValue "HKLM:\SOFTWARE\Classes\CLSID\$($k.PSChildName)\InprocServer32" ''
        [void]$rows.Add([pscustomobject]@{ Place = 'AMSI provider'; Name = $k.PSChildName; Value = [string]$dll })
        if ($dll) { Add-Candidate (Resolve-CommandPath $dll) 'autorun' }
    }

    # Settings of each person who is signed in.
    foreach ($u in @([pscustomobject]@{ Name = 'every user'; Registry = 'HKLM:' }) + @(Get-People | Where-Object { $_.Registry })) {
        $v = [string](Get-RegValue "$($u.Registry)\Software\Microsoft\Command Processor" 'AutoRun')
        if ($v) { & $keep "$($u.Registry)\Software\Microsoft\Command Processor" 'AutoRun' $v; Add-Finding 55 'Autorun' "A command runs whenever a command window opens ($($u.Name))" $v 'Tools such as Clink use this. Confirm you added it' 'T1546' }
        if ($u.Registry -eq 'HKLM:') { continue }
        $v = [string](Get-RegValue "$($u.Registry)\Environment" 'UserInitMprLogonScript')
        if ($v) { & $keep "$($u.Registry)\Environment" 'UserInitMprLogonScript' $v; Add-Finding 75 'Autorun' "A sign-in script is set for $($u.Name)" $v 'Home PCs do not use this' 'T1037.001' }
        $v = [string](Get-RegValue "$($u.Registry)\Control Panel\Desktop" 'SCRNSAVE.EXE')
        if ($v) { & $keep "$($u.Registry)\Control Panel\Desktop" 'SCRNSAVE.EXE' $v }
        $v = [string](Get-RegValue "$($u.Registry)\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" 'Startup')
        if ($v -and $v -notmatch '(?i)\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup$') { Add-Finding 65 'Autorun' "The Startup folder of $($u.Name) was moved" $v 'Programs in the new folder start at sign-in' 'T1547.001' }
        $v = [string](Get-RegValue "$($u.Registry)\Software\Microsoft\Office test\Special\Perf" '')
        if ($v) { & $keep "$($u.Registry)\Software\Microsoft\Office test\Special\Perf" '(Default)' $v; Add-Finding 85 'Autorun' 'A library is loaded whenever Office starts' $v 'Only attackers use this setting' 'T1137.002' }
        # Libraries that take the place of a Windows component for this person.
        foreach ($k in @(Get-ChildItem -LiteralPath "$($u.Registry)_Classes\CLSID" -ErrorAction SilentlyContinue)) {
            foreach ($sub in 'InprocServer32', 'LocalServer32') {
                $v = [string](Get-RegValue "$($k.PSPath)\$sub" '')
                if (-not $v) { continue }
                Add-Candidate (Resolve-CommandPath $v) 'com'
                [void](Test-CommandLine $v 'Autorun' "$($k.PSChildName) in $($u.Name)'s components" 20 'T1546.015')
            }
        }
    }
    $away = @(Get-People | Where-Object { -not $_.Registry }).Count
    if ($away) { $script:Note = "$away $(if ($away -eq 1) { 'person is' } else { 'people are' }) not signed in, so their own registry settings were not checked" }

    # The parts of Windows that check signatures. If they were swapped, every file looks properly signed.
    foreach ($part in 'SOFTWARE', 'SOFTWARE\WOW6432Node') {
        $checks = @(
            @("HKLM:\$part\Microsoft\Cryptography\OID\EncodingType 0\CryptSIPDllVerifyIndirectData\{C689AAB8-8E78-11D0-8C47-00C04FC295EE}", 'Dll', 'FuncName', 'wintrust.dll', 'CryptSIPVerifyIndirectData'),
            @("HKLM:\$part\Microsoft\Cryptography\OID\EncodingType 0\CryptSIPDllVerifyIndirectData\{603BCC1F-4B59-4E08-B724-D2C6297EF351}", 'Dll', 'FuncName', 'pwrshsip.dll', 'PsVerifyHash'),
            @("HKLM:\$part\Microsoft\Cryptography\Providers\Trust\FinalPolicy\{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}", '$DLL', '$Function', 'wintrust.dll', 'SoftpubAuthenticode')
        )
        foreach ($c in $checks) {
            $dll = [string](Get-RegValue $c[0] $c[1]); $function = [string](Get-RegValue $c[0] $c[2])
            if (-not $dll) { continue }
            [void]$rows.Add([pscustomobject]@{ Place = $c[0]; Name = 'signature check'; Value = "$dll $function" })
            if ((Get-LeafName $dll) -ne $c[3] -or $function -ne $c[4] -or ($dll -match '\\' -and $dll -notmatch '(?i)^(%SystemRoot%|C:\\Windows)\\(System32|SysWOW64)(\\WindowsPowerShell\\v1\.0)?\\[^\\]+$')) {
                Add-Finding 95 'Setting' 'The signature check of Windows was changed' "$dll $function" 'Files can now look signed when they are not, also in this report' 'T1553.003'
            }
        }
    }
    $rows
}

function Get-SettingEvidence {
    # Settings that attackers change to weaken a PC or to watch it.
    $row = { param($Name, $Value) [pscustomobject]@{ Setting = $Name; Value = [string]$Value } }
    $system = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $control = 'HKLM:\SYSTEM\CurrentControlSet\Control'

    $v = Get-RegValue "$control\SecurityProviders\WDigest" 'UseLogonCredential'
    & $row 'Passwords kept readable in memory (WDigest)' $v
    if ($v -eq 1) { Add-Finding 80 'Setting' 'Windows keeps passwords readable in memory' 'WDigest UseLogonCredential = 1' 'Off by default. Attackers turn it on to collect passwords' 'T1003.001' }
    & $row 'Password service protected (RunAsPPL)' (Get-RegValue "$control\Lsa" 'RunAsPPL')
    if (Test-Path -LiteralPath "$control\MiniNt") { Add-Finding 85 'Setting' 'Event logging is switched off by a trick' "$control\MiniNt" 'This key makes Windows believe it runs from setup media, which stops the Security log' 'T1562.002' }
    if ((Get-RegValue "$control\CI\Config" 'VulnerableDriverBlocklistEnable') -eq 0) { Add-Finding 50 'Setting' 'Windows does not block known bad drivers' 'VulnerableDriverBlocklistEnable = 0' 'Attackers load such drivers to switch off security programs' 'T1068' }

    $v = Get-RegValue $system 'EnableLUA'
    & $row 'User Account Control' $v
    if ($v -eq 0) { Add-Finding 60 'Setting' 'User Account Control is off' 'EnableLUA = 0' 'Every program runs with full rights' 'T1548.002' }
    elseif ((Get-RegValue $system 'ConsentPromptBehaviorAdmin') -eq 0) { Add-Finding 50 'Setting' 'Programs get administrator rights without asking' 'ConsentPromptBehaviorAdmin = 0' 'Confirm you set this' 'T1548.002' }
    if ((Get-RegValue $system 'LocalAccountTokenFilterPolicy') -eq 1) { Add-Finding 35 'Setting' 'Local accounts can manage this PC over the network' 'LocalAccountTokenFilterPolicy is set to 1' 'Remote management tools set this, and so do attackers' 'T1550.002' }

    if ((Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled') -eq 'Off' -or (Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen') -eq 0) {
        & $row 'SmartScreen' 'off'
        Add-Finding 45 'Setting' 'Windows does not warn about unknown downloads' 'SmartScreen is off' 'On by default. Confirm you turned it off' 'T1562.001'
    }

    $rdp = (Get-RegValue "$control\Terminal Server" 'fDenyTSConnections') -eq 0
    & $row 'Remote Desktop' $(if ($rdp) { 'on' } else { 'off' })
    if ($rdp) {
        Add-Finding 40 'Setting' 'Remote Desktop is on' 'fDenyTSConnections = 0' 'Turn it off if you do not use it' 'T1021.001'
        if ((Get-RegValue "$control\Terminal Server\WinStations\RDP-Tcp" 'UserAuthentication') -eq 0) { Add-Finding 55 'Setting' 'Remote Desktop accepts connections before a password' 'UserAuthentication = 0' 'Network Level Authentication is off' 'T1021.001' }
    }
    if ((Get-RegValue "$control\Terminal Server" 'fSingleSessionPerUser') -eq 0 -and $rdp) { & $row 'Several Remote Desktop sessions per user' 'allowed' }
    $login = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if ((Get-RegValue $login 'AutoAdminLogon') -eq 1 -and $null -ne (Get-RegValue $login 'DefaultPassword')) { Add-Finding 50 'Setting' 'A sign-in password is stored in plain text' 'Winlogon DefaultPassword' 'Set by automatic sign-in. Any program can read it' 'T1552.002' }

    $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    foreach ($p in @($policy, 'DisableAntiSpyware'), @($policy, 'DisableAntiVirus'), @("$policy\Real-Time Protection", 'DisableRealtimeMonitoring'),
        @("$policy\Real-Time Protection", 'DisableBehaviorMonitoring'), @("$policy\Real-Time Protection", 'DisableOnAccessProtection')) {
        if ((Get-RegValue $p[0] $p[1]) -eq 1) { Add-Finding 80 'Defender' 'A policy turns Defender off' "$($p[1]) = 1" 'Home PCs have no such policy unless someone or something added it' }
    }
    try {
        foreach ($f in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
            & $row "Firewall, $($f.Name) networks" $f.Enabled
            if ([string]$f.Enabled -eq 'False') { Add-Finding 55 'Setting' "Windows Firewall is off for $($f.Name) networks" $f.Name 'Normal only if another firewall is in charge' 'T1562.004' }
        }
    } catch { Add-Partial "firewall state: $($_.Exception.Message)" }

    # Places that quietly send traffic somewhere else.
    foreach ($kind in 'v4tov4', 'v4tov6', 'v6tov4', 'v6tov6') {
        $item = Get-Item -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy\$kind\tcp" -ErrorAction SilentlyContinue
        foreach ($n in $(if ($item) { $item.GetValueNames() })) {
            & $row 'Port forwarding' "$n -> $($item.GetValue($n))"
            Add-Finding 60 'Setting' 'This PC forwards network traffic' "$n -> $($item.GetValue($n))" 'Set with netsh portproxy. People do this for WSL; attackers do it to reach other computers' 'T1090.001'
        }
    }
    foreach ($u in @(Get-People | Where-Object { $_.Registry })) {
        $net = "$($u.Registry)\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        $server = Get-RegValue $net 'ProxyServer'; $pac = Get-RegValue $net 'AutoConfigURL'
        if ($server -and (Get-RegValue $net 'ProxyEnable') -eq 1) { & $row "Proxy of $($u.Name)" $server; Add-Finding 55 'Setting' "Web traffic of $($u.Name) goes through a proxy" $server 'Whoever runs it can see and change that traffic. Confirm you set it' 'T1090' }
        if ($pac) { & $row "Proxy script of $($u.Name)" $pac; Add-Finding 55 'Setting' "A script decides where web traffic of $($u.Name) goes" $pac 'Confirm you or your company set it' 'T1090' }
    }
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig', 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig' -ErrorAction SilentlyContinue)) {
        $text = "$(@($k.GetValue('Name')) -join ', ') -> $($k.GetValue('GenericDNSServers'))"
        & $row 'DNS rule' $text
        Add-Finding 45 'Setting' 'Some web addresses are looked up on another DNS server' $text 'VPN programs do this. Confirm you use one' 'T1557'
    }
    # Only servers that were set by hand. Those from the router change with the network.
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces', 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces' -ErrorAction SilentlyContinue)) {
        if ($k.GetValue('NameServer')) { & $row "DNS servers set by hand for $($k.PSChildName)" $k.GetValue('NameServer') }
    }
    foreach ($log in 'Security', 'System', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Windows Defender/Operational') {
        $state = try { (Get-WinEvent -ListLog $log -ErrorAction Stop).IsEnabled } catch { 'unknown' }
        & $row "Event log $log" $(if ($state -eq $true) { 'on' } elseif ($state -eq $false) { 'off' } else { $state })
        if ($state -eq $false) { Add-Finding 65 'Log' "The event log $log is switched off" $log 'It is on by default, and it is what shows an attack afterwards' 'T1562.002' }
    }
    foreach ($u in @([pscustomobject]@{ Name = 'every user'; Registry = 'HKLM:' }) + @(Get-People | Where-Object { $_.Registry })) {
        $v = Get-RegValue "$($u.Registry)\Software\Microsoft\Windows Script\Settings" 'AmsiEnable'
        if ($null -ne $v -and $v -eq 0) { Add-Finding 85 'Defender' "Scripts are hidden from the antivirus ($($u.Name))" 'AmsiEnable = 0' 'Only malware sets this' }
    }
    if ((Get-RegValue 'HKLM:\SOFTWARE\Microsoft\.NETFramework' 'ETWEnabled') -eq 0) { Add-Finding 75 'Defender' 'Programs written in .NET are hidden from the antivirus' 'ETWEnabled = 0' 'Only malware sets this' 'T1562.006' }
    foreach ($s in @(Get-CimInstance Win32_Share -ErrorAction SilentlyContinue)) { & $row "Shared folder $($s.Name)" $s.Path }

    # Sign-in screen helpers that were swapped for something else open a full-rights window without a password.
    foreach ($n in 'sethc', 'utilman', 'osk', 'magnify', 'narrator', 'displayswitch', 'atbroker') {
        $path = "$($script:WinDir)\System32\$n.exe"
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $real = [string][System.Diagnostics.FileVersionInfo]::GetVersionInfo($path).OriginalFilename -replace '(?i)\.mui$', ''
        & $row "Original name of $n.exe" $real
        if ($real -match '(?i)^(cmd|powershell|pwsh|explorer|taskmgr|mmc|regedit|conhost|rundll32)\.exe$') {
            Add-Finding 95 'Setting' "A sign-in screen helper was replaced: $n.exe" "$path is really $real" 'Anyone at the sign-in screen gets full control without a password' 'T1546.008'
        } elseif (-not $real) { Add-Candidate $path 'autorun' }
    }
}

function Get-CommandHistory {
    # What people typed, and what a web page may have tricked them into pasting.
    foreach ($u in @(Get-People)) {
        $dir = "$($u.Folder)\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine"
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter '*_history.txt' -File -Force -ErrorAction SilentlyContinue)) {
            try { $lines = @([System.IO.File]::ReadAllLines($f.FullName) | Select-Object -Unique -Last 20000) }
            catch { Add-Partial "$($f.FullName): $($_.Exception.Message)"; continue }
            $shown = 0
            foreach ($l in $lines) {
                $hits = @(Get-CommandLineFlags $l); $matched = @(Find-Indicator $l)
                if ($matched.Count) { Add-Finding 90 'Command history' "$($u.Name) typed something on your indicator list" $l ($matched -join '; ') }
                if ($hits.Count) {
                    $shown++
                    # People use such commands on purpose too, so this stays Low.
                    if ($shown -le 40) { Add-Finding 35 'Command history' "$($u.Name) typed a risky command" $l (@($hits | ForEach-Object { $_.Reason }) -join '; ') }
                }
                if ($hits.Count -or $matched.Count) { [pscustomobject]@{ User = $u.Name; Place = $f.FullName; Command = (Protect-Secret $l) } }
            }
            if ($shown -gt 40) { Add-Finding 35 'Command history' "$($shown - 40) more risky commands typed by $($u.Name)" $f.FullName 'Listed in evidence\command-history.json' }
        }
        if (-not $u.Registry) { continue }
        foreach ($place in @('RunMRU', 'the Run box'), @('TypedPaths', 'the address bar of File Explorer')) {
            $item = Get-Item -LiteralPath "$($u.Registry)\Software\Microsoft\Windows\CurrentVersion\Explorer\$($place[0])" -ErrorAction SilentlyContinue
            foreach ($n in $(if ($item) { $item.GetValueNames() })) {
                if ($n -eq 'MRUList') { continue }
                $typed = ([string]$item.GetValue($n)) -replace '\\1$', ''
                if (Test-PastedCommand $typed) {
                    Add-Finding 90 'Command history' "$($u.Name) ran a command from $($place[1]) that looks pasted from a web page" $typed `
                        'Fake "I am not a robot" and "fix this error" pages ask people to do this. It usually installs a password stealer' 'T1204.004'
                }
                [pscustomobject]@{ User = $u.Name; Place = $place[1]; Command = (Protect-Secret $typed) }
            }
        }
    }
}

function Test-PastedCommand {
    # True for something nobody types into the Run box by hand.
    param([string]$Text)
    if (@(Get-CommandLineFlags $Text | Where-Object { $_.Score -ge 30 }).Count) { return $true }
    if ($Text.Length -gt 4000) { return $true }
    if ($Text -match '(?i)\b(powershell|pwsh|mshta|curl|msiexec|cmd|wscript|cscript|rundll32|regsvr32|bitsadmin|certutil|finger|nslookup|conhost|ssh)(\.exe)?["'']?\s.*(https?:|\\\\\d|\bhidden\b|-enc|\bverif|captcha|robot|cloudflare|[|&^]{1,2}\s*\S)') { return $true }
    return $false
}

function Get-ProfileEvidence {
    # Scripts that run whenever PowerShell starts.
    $folders = @("$($script:WinDir)\System32\WindowsPowerShell\v1.0", "$($script:WinDir)\SysWOW64\WindowsPowerShell\v1.0", "$env:ProgramFiles\PowerShell\7")
    foreach ($u in @(Get-People)) {
        $documents = @("$($u.Folder)\Documents")
        if ([System.IO.Directory]::Exists($u.Folder)) { $documents += @(Get-ChildItem -LiteralPath $u.Folder -Directory -Filter 'OneDrive*' -Force -ErrorAction SilentlyContinue | ForEach-Object { "$($_.FullName)\Documents" }) }
        # People and OneDrive can move this folder somewhere else.
        if ($u.Registry) { $documents += [string](Get-RegValue "$($u.Registry)\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" 'Personal') }
        foreach ($d in $documents) { if (Test-OnThisPC $d 'documents') { $folders += "$d\WindowsPowerShell", "$d\PowerShell" } }
    }
    foreach ($dir in @($folders | Select-Object -Unique)) {
        if (-not [System.IO.Directory]::Exists($dir)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter '*profile.ps1' -File -Force -ErrorAction SilentlyContinue)) {
            Add-Candidate $f.FullName 'autorun'
            try { $lines = @(Get-Content -LiteralPath $f.FullName -ErrorAction Stop); $hash = Get-Sha256 $f.FullName } catch { Add-Partial "$($f.FullName): $($_.Exception.Message)"; continue }
            $told = 0
            foreach ($l in $lines) {
                if ($told -lt 20 -and $l -notmatch '^\s*#' -and (Test-CommandLine $l 'Autorun' $f.FullName 20 'T1546.013')) { $told++ }
            }
            Add-Event $f.LastWriteTime 'PowerShell profile changed' $f.FullName
            [pscustomobject]@{ File = $f.FullName; Modified = Format-Time $f.LastWriteTime; Sha256 = $hash }
        }
    }
}

function Get-BrowserEvidence {
    # Extensions that did not come from the browser's own store. They can read every page, password and cookie.
    $browsers = 'Google\Chrome', 'Google\Chrome Beta', 'Microsoft\Edge', 'BraveSoftware\Brave-Browser', 'Vivaldi', 'Chromium', 'Yandex\YandexBrowser'
    $origins = @{ 2 = 'added by another program'; 3 = 'added through the registry'; 4 = 'loaded from a folder in developer mode'; 6 = 'added by another program'
        7 = 'forced by a policy'; 8 = 'loaded from the command line'; 9 = 'forced by a policy' }
    foreach ($u in @(Get-People)) {
        $files = @(foreach ($b in $browsers) { Get-ChildItem -Path "$($u.Folder)\AppData\Local\$b\User Data\*\*Preferences" -File -Force -ErrorAction SilentlyContinue })
        $files += @(Get-ChildItem -Path "$($u.Folder)\AppData\Roaming\Opera Software\*\*Preferences" -File -Force -ErrorAction SilentlyContinue)
        foreach ($f in $files) {
            if ($f.Name -notin 'Preferences', 'Secure Preferences') { continue }
            try { $all = (ConvertFrom-JsonText ([System.IO.File]::ReadAllText($f.FullName)))['extensions'] }
            catch { Add-Partial "$($f.FullName): $($_.Exception.Message)"; continue }
            # Any program can write there, so any piece can be of another type.
            $list = if ($all -is [System.Collections.IDictionary]) { $all['settings'] }
            foreach ($id in @(if ($list -is [System.Collections.IDictionary]) { $list.Keys })) {
                $x = $list[$id]
                if ($x -isnot [System.Collections.IDictionary] -or $x['location'] -in 5, 10) { continue }
                $manifest = if ($x['manifest'] -is [System.Collections.IDictionary]) { $x['manifest'] }
                if (-not $manifest -and -not $x['path']) { continue }
                $name = if ($manifest -and $manifest['name']) { [string]$manifest['name'] } else { $id }
                $odd = $origins[[int]($x['location'] -as [int])]
                if ($odd) { Add-Finding 50 'Browser' "Browser extension was ${odd}: $name" "$id | $($x['path'])" "User $($u.Name). Extensions like this skip the store's checks. Confirm you added it" }
                [pscustomobject]@{ User = $u.Name; Browser = $f.FullName; Id = $id; Name = $name; Origin = $(if ($odd) { $odd } else { 'store' }); Rights = $(if ($manifest) { @($manifest['permissions']) -join ', ' } else { '' }) }
            }
        }
        foreach ($f in @(Get-ChildItem -Path "$($u.Folder)\AppData\Roaming\Mozilla\Firefox\Profiles\*\extensions.json", "$($u.Folder)\AppData\Roaming\Thunderbird\Profiles\*\extensions.json" -File -Force -ErrorAction SilentlyContinue)) {
            try { $addons = @((ConvertFrom-JsonText ([System.IO.File]::ReadAllText($f.FullName)))['addons']) }
            catch { Add-Partial "$($f.FullName): $($_.Exception.Message)"; continue }
            foreach ($x in $addons) {
                if ($x -isnot [System.Collections.IDictionary] -or $x['type'] -ne 'extension' -or $x['location'] -like 'app-builtin*' -or $x['location'] -like 'app-system*') { continue }
                $name = if ($x['defaultLocale'] -is [System.Collections.IDictionary] -and $x['defaultLocale']['name']) { [string]$x['defaultLocale']['name'] } else { [string]$x['id'] }
                $odd = if ([int]($x['signedState'] -as [int]) -notin 1, 2, 3, 4) { 'not signed by Mozilla' } elseif ($x['foreignInstall']) { 'added by another program' } else { '' }
                if ($odd) { Add-Finding 50 'Browser' "Browser extension is ${odd}: $name" "$($x['id']) | $($x['path'])" "User $($u.Name). Confirm you added it" }
                $since = [double]($x['installDate'] -as [double])
                if ($since -gt 0 -and $since -lt 1e14) { Add-Event ([datetime]'1970-01-01').AddMilliseconds($since).ToLocalTime() 'browser extension installed' "$name ($($u.Name))" }
                [pscustomobject]@{ User = $u.Name; Browser = $f.FullName; Id = [string]$x['id']; Name = $name; Origin = $(if ($odd) { $odd } else { 'store' }); Rights = '' }
            }
        }
    }
    foreach ($root in @('HKLM:') + @(Get-People | Where-Object { $_.Registry } | ForEach-Object { $_.Registry })) {
        foreach ($b in 'Google\Chrome', 'Microsoft\Edge', 'BraveSoftware\Brave', 'Chromium', 'Mozilla\Firefox') {
            $item = Get-Item -LiteralPath "$root\SOFTWARE\Policies\$b\ExtensionInstallForcelist" -ErrorAction SilentlyContinue
            foreach ($n in $(if ($item) { $item.GetValueNames() })) {
                Add-Finding 50 'Browser' "A policy forces an extension into $b" ([string]$item.GetValue($n)) 'Normal on a company PC, unusual at home'
                [pscustomobject]@{ User = ''; Browser = $b; Id = [string]$item.GetValue($n); Name = 'policy'; Origin = 'forced by a policy'; Rights = '' }
            }
        }
    }
}

function Get-SoftwareEvidence {
    # Installed programs, programs allowed through the firewall, and remote control tools.
    $roots = @('HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node') + @(Get-People | Where-Object { $_.Registry } | ForEach-Object { "$($_.Registry)\Software" })
    $remote = @{}
    foreach ($r in $roots) {
        foreach ($k in @(Get-ChildItem -LiteralPath "$r\Microsoft\Windows\CurrentVersion\Uninstall" -ErrorAction SilentlyContinue)) {
            $name = [string]$k.GetValue('DisplayName')
            if (-not $name) { continue }
            $day = [string]$k.GetValue('InstallDate'); $when = [datetime]::MinValue
            if ([datetime]::TryParseExact($day, 'yyyyMMdd', [cultureinfo]::InvariantCulture, 'None', [ref]$when)) { Add-Event $when 'program installed (day only)' "$name $($k.GetValue('DisplayVersion'))" }
            if ($name -match "(?i)$($script:RemoteTools)") { $remote[$name] = "installed, $($k.GetValue('Publisher'))" }
            [pscustomobject]@{ Kind = 'Program'; Name = $name; Detail = "$($k.GetValue('Publisher'))"; Where = [string]$k.GetValue('InstallLocation'); Date = $day }
        }
    }
    foreach ($p in @($script:Evidence['Processes'])) { if ($p -and $p.Name -match "(?i)$($script:RemoteTools)") { $remote[$p.Name] = "running, $($p.Path)" } }
    foreach ($s in @($script:Evidence['Services'])) { if ($s -and $s.Name -match "(?i)$($script:RemoteTools)") { $remote[$s.Name] = "service, $($s.Command)" } }
    foreach ($n in $remote.Keys) { Add-Finding 50 'Remote access' "Remote access or tunnel program: $n" $remote[$n] 'Fake support callers and attackers install these. Confirm you did' }

    $rules = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules' -ErrorAction SilentlyContinue
    if (-not $rules) { Add-Partial 'firewall rules could not be read'; return }
    $seen = @{}
    foreach ($n in $rules.GetValueNames()) {
        $f = @{}
        foreach ($part in ([string]$rules.GetValue($n)) -split '\|') { $k, $v = $part -split '=', 2; if ($v) { $f[$k] = $v } }
        if ($f['Action'] -ne 'Allow' -or $f['Active'] -ne 'TRUE' -or $f['Dir'] -ne 'In' -or -not $f['App'] -or $f['App'] -eq 'System') { continue }
        $app = [Environment]::ExpandEnvironmentVariables($f['App'])
        if ($seen[$app]) { continue }
        $seen[$app] = $true
        if ($app -notlike "$($script:WinDir)\*") { [pscustomobject]@{ Kind = 'Allowed through the firewall'; Name = (Get-LeafName $app); Detail = [string]$f['Name']; Where = $app; Date = '' } }
    }
}

function Test-CanSign {
    # True if a certificate may be used to sign others. Windows also trusts its own for remote management, and those may not.
    param($Certificate)
    foreach ($x in $Certificate.Extensions) {
        if ($x -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] -and -not $x.CertificateAuthority) { return $false }
        if ($x -is [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension] -and -not ($x.KeyUsages -band [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign)) { return $false }
    }
    return $true
}

function Get-RootCertEvidence {
    $seen = @{}
    foreach ($store in 'LocalMachine', 'CurrentUser') {
        foreach ($c in @(Get-ChildItem "Cert:\$store\Root" -ErrorAction Stop)) {
            if ($seen[$c.Thumbprint]) { continue }   # The second list repeats the first one.
            $seen[$c.Thumbprint] = $true
            if ($c.HasPrivateKey -and (Test-CanSign $c)) {
                Add-Finding 55 'Setting' 'A program on this PC can pose as any website' $c.Subject 'Its certificate is trusted, and the key to it is on this PC. Debugging proxies and some antivirus programs do this' 'T1553.004'
            }
            [pscustomobject]@{ Store = $store; Thumbprint = $c.Thumbprint; Subject = $c.Subject; Expires = Format-Time $c.NotAfter }
        }
    }
}

function Get-HostsEvidence {
    $usual = "$($script:WinDir)\System32\drivers\etc"
    $folder = [Environment]::ExpandEnvironmentVariables([string](Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'DataBasePath')).TrimEnd('\')
    if ($folder -and $folder -ine $usual) { Add-Finding 85 'Hosts file' 'Windows uses a hosts file from another folder' $folder 'Only malware changes this' }
    if ($folder -notmatch '^[A-Za-z]:\\' -or -not [System.IO.File]::Exists("$folder\hosts")) { $folder = $usual }
    if (-not [System.IO.File]::Exists("$folder\hosts")) { throw 'NONE: there is no hosts file' }
    foreach ($l in @(Get-Content -LiteralPath "$folder\hosts" -ErrorAction Stop)) {
        $line = ($l -replace '#.*$', '').Trim()
        if (-not $line) { continue }
        if ($line -match '(?i)(microsoft|windowsupdate|defender|virustotal|malwarebytes|kaspersky|bitdefender|sophos|eset|symantec|mcafee)\.') {
            Add-Finding 80 'Hosts file' 'Hosts file redirects a security or update site' $line 'Malware does this to block updates and scanners. Some privacy tools do it too'
        }
        [pscustomobject]@{ Entry = ($line -replace '\s+', ' ') }
    }
}

function Get-BootEvidence {
    # Read from the registry, because bcdedit answers in the language of Windows.
    $options = @{ '16000049' = 'testsigning'; '16000048' = 'nointegritychecks'; '16000010' = 'debug' }
    $found = 0
    foreach ($o in @(Get-ChildItem -LiteralPath 'HKLM:\BCD00000000\Objects' -ErrorAction SilentlyContinue)) {
        $found++
        foreach ($id in $options.Keys) {
            $v = Get-RegValue "$($o.PSPath)\Elements\$id" 'Element'
            if ($v -and @($v)[0] -eq 1) {
                Add-Finding $(if ($id -eq '16000010') { 45 } else { 80 }) 'Boot' "Boot option $($options[$id]) is on" $o.PSChildName $(if ($id -eq '16000010') { 'Kernel debugging weakens protection. Developers use it' } else { 'Windows will load drivers without a trusted signature' }) 'T1553.006'
            }
        }
    }
    if ($found -eq 0) { Add-Partial 'boot options could not be read' }
    $bcd = Join-Path $script:EvidenceDir 'bcdedit.txt'
    $code = Invoke-Native -Exe "$($script:WinDir)\System32\bcdedit.exe" -Arguments '/enum all' -OutFile $bcd -TimeoutSeconds 60
    if ($code -ne 0) { Add-Partial "bcdedit exit code $code" }

    $esp = @(Get-Partition -ErrorAction Stop | Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' })
    if ($esp.Count -eq 0) { Add-Partial 'no EFI system partition found (older BIOS boot, or not readable)' }
    foreach ($part in $esp) {
        $root = @($part.AccessPaths | Where-Object { $_ -like '\\?\Volume*' })[0]
        if (-not $root) { Add-Partial 'EFI partition has no volume path'; continue }
        # Read by volume path, so no drive letter has to be assigned.
        $dirErr = @()
        $files = @(Get-ChildItem -LiteralPath $root -Recurse -Force -File -ErrorAction SilentlyContinue -ErrorVariable dirErr |
                Where-Object { $_.Extension -ieq '.efi' })
        if ($files.Count -eq 0) { Add-Partial "no .efi files readable on $root"; continue }
        if ($dirErr.Count -gt 0) { Add-Partial "$($dirErr.Count) EFI folders not readable" }
        foreach ($f in $files) {
            $hash = ''; $status = 'Unknown'; $signer = ''
            try {
                $hash = Get-Sha256 $f.FullName
                $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction Stop
                $status = [string]$sig.Status
                if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject }
            } catch { Add-Partial "$($f.Name): $($_.Exception.Message)" }
            if ($status -in @('NotSigned', 'HashMismatch')) {
                Add-Finding 50 'Boot' "EFI file is not validly signed: $($f.Name)" $f.FullName "Signature: $status. Linux boot loaders and vendor tools can also cause this" 'T1542.003'
            }
            [pscustomobject]@{ Path = $f.FullName; Size = $f.Length; Modified = Format-Time $f.LastWriteTime; Sha256 = $hash; Signature = $status; Signer = $signer }
        }
    }
}

function Read-Events {
    # Events that match a query, newest first. A missing log or an empty answer is not an error here.
    param([string]$Log, [string]$Condition, [int]$Most = 2000, [switch]$Optional)
    $ms = [int64]$EventDays * 86400000
    try {
        $events = @(Get-WinEvent -LogName $Log -FilterXPath "*[System[($Condition) and TimeCreated[timediff(@SystemTime) <= $ms]]]" -MaxEvents $Most -ErrorAction Stop)
        if ($events.Count -ge $Most) { Write-Log "${Log}: only the newest $Most events of one kind were read" 'WARN' }
        return $events
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $Optional) { return @() }
        Add-Partial "${Log}: $($_.Exception.Message)"
        return @()
    }
}

function Get-EventField {
    # Field N of an event, as text.
    param($Event, [int]$Number)
    if ($Event.Properties.Count -gt $Number) { return [string]$Event.Properties[$Number].Value }
    return ''
}

function Get-EventEvidence {
    $row = {
        param($Event, $Title, $Text)
        $Text = ([string]$Text -replace '\s+', ' ').Trim()
        if ($Text.Length -gt 1000) { $Text = $Text.Substring(0, 1000) + '...' }
        Add-Event $Event.TimeCreated $Title $Text
        [pscustomobject]@{ Time = Format-Time $Event.TimeCreated; Id = $Event.Id; Title = $Title; Message = $Text }
    }
    # Logs that were wiped or switched off.
    foreach ($e in @(Read-Events 'Security' 'EventID=1102')) {
        Add-Finding 80 'Log' 'Security event log was cleared' "$(Format-Time $e.TimeCreated) event 1102" $e.Message 'T1070.001'
        & $row $e 'Security event log was cleared' $e.Message
    }
    $cleared = @(Read-Events 'System' 'EventID=104')
    foreach ($e in $cleared) { & $row $e 'event log cleared' $e.Message }
    if ($cleared.Count) {
        Add-Finding 55 'Log' "$($cleared.Count) other event log(s) were cleared" (@($cleared | Select-Object -First 8 | ForEach-Object { "$(Format-Time $_.TimeCreated) $($_.Message)" }) -join "`n") 'Confirm you or a cleaning program did this' 'T1070.001'
    }

    # New services and tasks.
    foreach ($e in @(Read-Events 'System' 'EventID=7045')) {
        $name = Get-EventField $e 0; $command = Get-EventField $e 1
        foreach ($t in @(Get-CommandTargets $command)) { Add-Candidate $t 'event' }
        if (-not (Test-CommandLine $command 'Service' "$name (installed $(Format-Time $e.TimeCreated))" 20 'T1543.003')) {
            if ($command -match '(?i)\\(temp|public|appdata|downloads)\\|^%?comspec|\\\\127\.0\.0\.1\\|\\admin\$\\|^\\\\') {
                Add-Finding 70 'Service' "Service ran from an unusual place: $name" "$command (installed $(Format-Time $e.TimeCreated))" 'Attack tools install a service for a moment to run a command' 'T1569.002'
            }
        }
        & $row $e 'new service' "$name | $command"
    }
    foreach ($e in @(Read-Events 'Security' 'EventID=4698')) {
        $name = Get-EventField $e 4; $xml = Get-EventField $e 5
        $command = (@([regex]::Matches($xml, '(?s)<Command>(.*?)</Command>|<Arguments>(.*?)</Arguments>') | ForEach-Object { [System.Net.WebUtility]::HtmlDecode($_.Groups[1].Value + $_.Groups[2].Value) }) -join ' ')
        [void](Test-CommandLine $command 'Scheduled task' "$name (created $(Format-Time $e.TimeCreated))")
        & $row $e 'new scheduled task' "$name | $command"
    }

    # Accounts.
    foreach ($e in @(Read-Events 'Security' 'EventID=4720 or EventID=4732 or EventID=4728')) {
        if ($e.Id -eq 4720) {
            Add-Finding 50 'Account' "User account created: $(Get-EventField $e 0)" "$(Format-Time $e.TimeCreated) by $(Get-EventField $e 4)" 'Confirm you created it' 'T1136.001'
            & $row $e 'account created' "$(Get-EventField $e 0) by $(Get-EventField $e 4)"
        } else {
            $group = Get-EventField $e 2
            $admin = (Get-EventField $e 4) -eq 'S-1-5-32-544'
            if ($admin) { Add-Finding 55 'Account' 'An account was made administrator' "$(Format-Time $e.TimeCreated) $(Get-EventField $e 1), by $(Get-EventField $e 6)" 'Confirm you did this' 'T1098' }
            & $row $e 'account added to a group' "$(Get-EventField $e 1) to $group by $(Get-EventField $e 6)"
        }
    }
    Get-SignInEvidence

    # Defender.
    $defender = 'Microsoft-Windows-Windows Defender/Operational'
    $weaker = @()
    foreach ($e in @(Read-Events $defender 'EventID=5001 or EventID=5010 or EventID=5012 or EventID=5007' 1000)) {
        if ($e.Id -eq 5007) {
            $new = Get-EventField $e 3
            if ($new -notmatch '(?i)\\Exclusions\\(Paths|Processes|Extensions|IpAddresses)\\|\\Disable(AntiSpyware|AntiVirus|RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning|OnAccessProtection|BlockAtFirstSeen|ArchiveScanning|IntrusionPreventionSystem) = 0x1') { continue }
            $weaker += "$(Format-Time $e.TimeCreated) $($new -replace '(?i)^HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\')"
            & $row $e 'Defender setting changed' $new
        } else {
            Add-Finding 70 'Defender' 'Defender protection was turned off' "$(Format-Time $e.TimeCreated) event $($e.Id)" $e.Message
            & $row $e 'Defender turned off' $e.Message
        }
    }
    if ($weaker.Count) { Add-Finding 50 'Defender' "Defender was weakened by $($weaker.Count) change(s)" (@($weaker | Select-Object -First 10) -join "`n") 'Confirm you did this' }

    # Programs that WMI was told to start by itself.
    foreach ($e in @(Read-Events 'Microsoft-Windows-WMI-Activity/Operational' 'EventID=5861' 200)) {
        # One is part of Windows. Malware uses its name too, but that one runs code.
        if ($e.Message -match 'NTEventLogEventConsumer="SCM Event Log Consumer"' -and $e.Message -notmatch 'CommandLineEventConsumer|ActiveScriptEventConsumer') { continue }
        Add-Finding 65 'WMI persistence' 'A program was set to start through WMI' "$(Format-Time $e.TimeCreated)" $e.Message
        & $row $e 'WMI autostart added' $e.Message
    }
    foreach ($e in @(Read-Events 'Microsoft-Windows-Bits-Client/Operational' 'EventID=59' 1000 -Optional)) {
        $text = (@($e.Properties | ForEach-Object { [string]$_.Value }) -match '^https?:') -join ' '
        if ($text -match '(?i)://[\d.]+[:/]|\.(exe|dll|ps1|bat|cmd|vbs|hta|msi|scr|zip)(\?|$)' -and $text -notmatch '(?i)://[^/]*\.(microsoft|windowsupdate|gvt1|google|office|mozilla)\.(com|net)[:/]') {
            & $row $e 'background download' $text
        }
    }

    # Commands that Windows recorded, if that is turned on.
    foreach ($e in @(Read-Events 'Security' 'EventID=4688' 5000)) {
        $command = Get-EventField $e 8
        if ($command -and (Test-CommandLine $command 'Process' "$(Get-LeafName (Get-EventField $e 5)) (ran $(Format-Time $e.TimeCreated))" 0)) { & $row $e 'suspicious command' $command }
    }
    foreach ($e in @(Read-Events 'Microsoft-Windows-Sysmon/Operational' 'EventID=1' 5000 -Optional)) {
        $command = Get-EventField $e 10
        if ($command -and (Test-CommandLine $command 'Process' "$(Get-LeafName (Get-EventField $e 4)) (ran $(Format-Time $e.TimeCreated))" 0)) { & $row $e 'suspicious command' $command }
    }
    Get-ScriptBlockEvidence
}

function Get-SignInEvidence {
    # Password guessing, and sign-ins from other computers.
    $failed = @{}; $total = 0
    foreach ($e in @(Read-Events 'Security' 'EventID=4625' 5000)) {
        $total++
        $from = Get-EventField $e 19
        $failed[$from] = 1 + $failed[$from]
    }
    if ($total -ge 50) {
        $top = @($failed.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Key) ($($_.Value))" }) -join ', '
        Add-Finding 50 'Sign-in' "$total failed sign-ins in $EventDays days" $top 'Could be password guessing, or a saved password that is out of date'
    }
    foreach ($k in $failed.Keys) { [pscustomobject]@{ Time = ''; Id = 4625; Title = 'failed sign-ins'; Message = "$k ($($failed[$k]))" } }
    $seen = @{}
    $ms = [int64]$EventDays * 86400000
    $query = "*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= $ms]] and EventData[Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10']]"
    try { $events = @(Get-WinEvent -LogName Security -FilterXPath $query -MaxEvents 5000 -ErrorAction Stop) }
    catch { $events = @(); if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { Add-Partial "sign-ins: $($_.Exception.Message)" } }
    foreach ($e in $events) {
        $user = Get-EventField $e 5; $type = Get-EventField $e 8; $from = Get-EventField $e 18
        if (-not $from -or $from -in '-', '127.0.0.1', '::1' -or $user -eq 'ANONYMOUS LOGON' -or $user -match '\$$') { continue }
        $how = if ($type -eq '10') { 'Remote Desktop' } else { 'network' }
        $key = "$user|$from|$type"
        # One line an hour is enough for the timeline.
        if (-not $seen[$key + $e.TimeCreated.ToString('yyyyMMddHH')]) { Add-Event $e.TimeCreated "$how sign-in" "$user from $from"; $seen[$key + $e.TimeCreated.ToString('yyyyMMddHH')] = $true }
        if ($seen[$key]) { continue }
        $seen[$key] = $true
        if ($failed[$from] -ge 10) { Add-Finding 90 'Sign-in' "Sign-in worked after many failures: $user" "$from ($how), $(Format-Time $e.TimeCreated)" "$($failed[$from]) tries from there failed" 'T1110' }
        elseif (Test-External $from) { Add-Finding $(if ($type -eq '10') { 70 } else { 60 }) 'Sign-in' "$user signed in from the internet" "$from ($how), $(Format-Time $e.TimeCreated)" 'This PC can be reached from outside. Confirm it was you' 'T1021.001' }
        [pscustomobject]@{ Time = Format-Time $e.TimeCreated; Id = 4624; Title = "$how sign-in"; Message = "$user from $from" }
    }
}

function Test-OwnText {
    # Whether a text is this script, a part of it, an earlier version or its tests. A name proves nothing, anyone can use it.
    param([string]$Text)
    $plain = $Text.Replace("`r", '').Trim()
    if ($plain.Length -lt 200) { return $false }
    if ($null -eq $script:OwnScript) { $script:OwnScript = if ($PSCommandPath) { [System.IO.File]::ReadAllText($PSCommandPath).Replace("`r", '') } else { '' } }
    if ($script:OwnScript.Contains($plain)) { return $true }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return $script:OwnTexts -contains ([BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($plain))) -replace '-', '') } finally { $sha.Dispose() }
}

function Get-ScriptBlockEvidence {
    # PowerShell writes down scripts that look suspicious, in parts. Put the parts together and test the text.
    $parts = @{}; $first = @{}
    foreach ($e in @(Read-Events 'Microsoft-Windows-PowerShell/Operational' 'EventID=4104' 4000)) {
        $id = Get-EventField $e 3
        if (-not $parts[$id]) { $parts[$id] = New-Object 'System.Collections.Generic.SortedDictionary[int,string]' }
        $parts[$id][[int](Get-EventField $e 0)] = Get-EventField $e 2
        $first[$id] = $e
    }
    $same = @{}; $shown = 0; $sw = [System.Diagnostics.Stopwatch]::StartNew()
    foreach ($id in $parts.Keys) {
        if ($sw.Elapsed.TotalSeconds -gt 120) { Add-Partial 'not all recorded PowerShell scripts were checked, there are too many'; break }
        $e = $first[$id]; $path = Get-EventField $e 4
        $text = -join $parts[$id].Values
        $key = $text.GetHashCode()
        if ($same[$key]) { continue }
        $same[$key] = $true
        if (Test-OwnText $text) { continue }
        $hits = @(Get-CommandLineFlags $text | Sort-Object Score -Descending)
        # Modules of PowerShell do such things too. Their signature tells whether it is one.
        if ($hits.Count -and $path -match '(?i)^c:\\(windows\\system32\\windowspowershell|program files\\(windows)?powershell)(\\.*)?\\modules\\' -and
            [System.IO.File]::Exists($path) -and (Get-AuthenticodeSignature -LiteralPath $path).Status -eq 'Valid') { continue }
        $place = if ($path) { $path } else { 'typed or passed on the command line' }
        if ($hits.Count) {
            $shown++
            # Scripts of administrators do these things too, so the score stays below that of a running command.
            if ($shown -le 30) { Add-Finding ([math]::Min(75, $hits[0].Score)) 'Command history' "PowerShell ran a suspicious script ($(Format-Time $e.TimeCreated))" "$place`n$($hits[0].Shown)" (@($hits | ForEach-Object { $_.Reason }) -join '; ') $hits[0].Attack }
        } elseif ($e.Level -ne 3 -or $text.Contains('__cmdletization_')) { continue }   # The last one: modules that Windows generates.
        Add-Event $e.TimeCreated 'PowerShell script' "$place $($text.Substring(0, [math]::Min(300, $text.Length)))"
        [pscustomobject]@{ Time = Format-Time $e.TimeCreated; Id = 4104; Title = 'PowerShell script'; Message = "$place | $($text.Substring(0, [math]::Min(2000, $text.Length)))" }
    }
}

function Export-EventLogs {
    if ($SkipEventExport) { throw 'NONE: turned off' }
    $dir = Join-Path $script:EvidenceDir 'eventlogs'
    [void](New-Item -ItemType Directory -Path $dir -Force)
    $ms = [int64]$EventDays * 86400000
    $query = "/q:*[System[TimeCreated[timediff(@SystemTime) <= $ms]]]"
    $logs = @('Security', 'System', 'Application', 'Microsoft-Windows-PowerShell/Operational',
        'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-TaskScheduler/Operational',
        'Microsoft-Windows-WMI-Activity/Operational', 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
        'Microsoft-Windows-Sysmon/Operational')
    foreach ($log in $logs) {
        $file = Join-Path $dir (($log -replace '[\\/ ]', '_') + '.evtx')
        # Messages go to a text file, because PowerShell 5.1 can turn them into errors that stop the check.
        $code = Invoke-Native -Exe "$($script:WinDir)\System32\wevtutil.exe" -Arguments "epl `"$log`" `"$file`" `"$query`" /ow:true" -OutFile "$file.txt" -TimeoutSeconds 300
        $out = @(foreach ($t in "$file.txt", "$file.txt.err") { if ([System.IO.File]::Exists($t)) { [System.IO.File]::ReadAllText($t); [System.IO.File]::Delete($t) } })
        if ($code -eq 0) {
            [pscustomobject]@{ Log = $log; File = $file; Bytes = (Get-Item -LiteralPath $file).Length }
        } elseif ($log -like '*Sysmon*') {
            Write-Log 'Sysmon log not present (Sysmon is probably not installed)'
        } else { Add-Partial "$log not exported: $(($out -join ' ').Trim())" }
    }
}

function Get-AccountName {
    param([string]$Sid)
    try { return (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { return $Sid }
}

function ConvertFrom-FileTime {
    # Anyone can write a time that no calendar has. It must not stop the check.
    param([long]$Value)
    if ($Value -gt 0 -and $Value -lt 2650467743999999999) { return [datetime]::FromFileTime($Value) }
    return '?'
}

function Get-ExecutionEvidence {
    # Programs that ran lately, even if they have been deleted since. Windows keeps this list for its own use.
    $names = @{}; $letters = @([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' } | ForEach-Object { $_.Name.Substring(0, 2) })
    $found = @()
    foreach ($place in 'State\UserSettings', 'UserSettings') {
        foreach ($k in @(Get-ChildItem -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\bam\$place" -ErrorAction SilentlyContinue)) {
            $who = Get-AccountName $k.PSChildName
            foreach ($n in $k.GetValueNames()) {
                $raw = $k.GetValue($n)
                if ($n -notlike '\Device\HarddiskVolume*' -or $raw -isnot [byte[]] -or $raw.Length -lt 8) { continue }
                $volume = ($n -split '\\')[2]; $rest = $n.Substring(8 + $volume.Length)
                # Work out which drive letter a volume has by looking for a file that is still there.
                if (-not $names[$volume]) { foreach ($l in $letters) { if ([System.IO.File]::Exists($l + $rest)) { $names[$volume] = $l; break } } }
                $found += , @($volume, $rest, (ConvertFrom-FileTime ([BitConverter]::ToInt64($raw, 0))), $who)
            }
        }
    }
    # Programs that people started themselves. Windows writes these names with every letter moved by 13 places.
    $known = @{ '{6D809377-6AF0-444B-8957-A3773F02200E}' = $env:ProgramFiles; '{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}' = ${env:ProgramFiles(x86)}
        '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}' = "$($script:WinDir)\System32"; '{F38BF404-1D43-42F2-9305-67DE0B28FC23}' = $script:WinDir }
    foreach ($u in @(Get-People | Where-Object { $_.Registry })) {
        foreach ($k in @(Get-ChildItem -Path "$($u.Registry)\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\*\Count" -ErrorAction SilentlyContinue)) {
            foreach ($n in $k.GetValueNames()) {
                $raw = $k.GetValue($n)
                if ($raw -isnot [byte[]] -or $raw.Length -lt 68) { continue }
                $time = [BitConverter]::ToInt64($raw, 60)
                $name = -join @($n.ToCharArray() | ForEach-Object { if ($_ -cmatch '[A-Ma-m]') { [char]([int]$_ + 13) } elseif ($_ -cmatch '[N-Zn-z]') { [char]([int]$_ - 13) } else { $_ } })
                foreach ($g in $known.Keys) { $name = $name.Replace($g, $known[$g]) }
                if ($time -ne 0 -and $name -match '^[A-Za-z]:\\') { $found += , @('', $name, (ConvertFrom-FileTime $time), $u.Name) }
            }
        }
    }
    foreach ($f in $found) {
        $path = if (-not $f[0]) { $f[1] } elseif ($names[$f[0]]) { $names[$f[0]] + $f[1] } else { "\$($f[0])$($f[1])" }
        $there = [System.IO.File]::Exists($path)
        if ($path -match '(?i)\\(temp|tmp|public|downloads|appdata|programdata|perflogs)\\') {
            if ($there) { Add-Candidate $path 'ran' }
            elseif ($path -match '^[A-Za-z]:' -and $path -match '(?i)\\(temp|public|perflogs)\\' -and $path -notmatch '(?i)\\(is-\w+\.tmp|nsis?\w+\.tmp|\{[\w\-]+\}|_mei\d+|chocolatey|winget)\\|setup|install|update') {
                Add-Finding 35 'Process' "Program ran from a temporary folder and is gone: $(Get-LeafName $path)" $path "Last run $(Format-Time $f[2]) by $($f[3]). Installers do this too" 'T1070.004'
            }
        }
        Add-Event $f[2] 'program last ran' "$path ($($f[3]))"
        [pscustomobject]@{ Path = $path; LastRun = Format-Time $f[2]; User = $f[3]; Exists = $there }
    }
    foreach ($p in @(Get-ChildItem -LiteralPath "$($script:WinDir)\Prefetch" -Filter '*.pf' -File -ErrorAction SilentlyContinue)) {
        [pscustomobject]@{ Path = ($p.BaseName -replace '-[0-9A-F]{8}$', ''); LastRun = Format-Time $p.LastWriteTime; User = 'prefetch'; Exists = $null }
    }
}

# =====================================================================
# Stage 2: find, hash and rank files
# =====================================================================
function Get-Sha256 {
    param([string]$Path)
    $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLowerInvariant() }
    finally { $stream.Dispose(); $sha.Dispose() }
}

function Test-ProgramHeader {
    # Every Windows program starts with the letters MZ, whatever the file is called.
    param([string]$Path)
    try {
        $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
        try { return ($stream.ReadByte() -eq 0x4D -and $stream.ReadByte() -eq 0x5A) } finally { $stream.Dispose() }
    } catch { return $false }
}

function Find-ProgramFiles {
    # Walks the folders malware can write to without admin rights. $Flat is a folder whose own files count, but not its folders.
    param([string[]]$Roots, [string]$Flat, [string[]]$Skip, [int]$Minutes)
    $want = @{}; $skipped = @{}; $closed = @()
    foreach ($e in ($script:PeExtensions + $script:ScriptExtensions)) { $want[$e] = $true }
    foreach ($s in $Skip) { if ($s) { $skipped[$s.TrimEnd('\')] = $true } }
    # Kinds of files that are never programs. Others in busy places are checked by their first bytes.
    $plain = @{}
    foreach ($e in '.txt .log .json .xml .html .htm .css .js .map .ts .md .png .jpg .jpeg .gif .svg .ico .webp .bmp .pdf .doc .docx .xls .xlsx .ppt .pptx .csv .ini .cfg .conf .yml .yaml .toml .lock .db .db-wal .db-shm .sqlite .ldb .py .pyc .pyi .h .c .cpp .cs .java .class .jar .go .rs .rb .php .lnk .url .mp3 .mp4 .mkv .avi .wav .ttf .otf .woff .woff2 .zip .7z .rar .gz .cab .etl .evtx .pak .nupkg .xaml .resx .mum .cat .manifest .pdb .lib .po .mo .pri .bak .old .gitignore .automaticdestinations-ms'.Split(' ')) { $plain[$e] = $true }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $dirs = 0; $online = 0; $peeked = 0
    $stack = New-Object System.Collections.Stack
    foreach ($r in $Roots) { if ($r -and [System.IO.Directory]::Exists($r)) { $stack.Push($r) } }
    if ($Flat) { $stack.Push($Flat) }
    while ($stack.Count -gt 0) {
        if ($sw.Elapsed.TotalMinutes -ge $Minutes) {
            Add-Partial "stopped after $Minutes minutes with folders left; raise -MaxWalkMinutes"
            break
        }
        $dir = $stack.Pop(); $dirs++
        $busy = $dir -match '(?i)\\(temp|tmp|public|downloads|desktop|roaming|perflogs|programdata\\[^\\]+|local\\[^\\]+)$'
        try {
            $info = New-Object System.IO.DirectoryInfo($dir)
            foreach ($f in $info.GetFiles()) {
                $ext = $f.Extension.ToLowerInvariant()
                $program = $want.ContainsKey($ext)
                if (-not $program -and (-not $busy -or $f.Length -lt 2048 -or $plain.ContainsKey($ext))) { continue }
                $marks = [int]$f.Attributes
                # OneDrive files that are only online: reading one would download it.
                if ($marks -band 0x441000) { if ($program) { $online++ }; continue }
                # Store apps leave empty placeholders behind that point at the real program.
                if ($f.Length -eq 0 -or ($marks -band 0x400 -and $f.Length -lt 64)) { continue }
                # Windows keeps copies of the memory there, huge and closed to everyone.
                if ($f.Name -match '^(pagefile|hiberfil|swapfile)\.sys$' -and -not (Test-ProgramHeader $f.FullName)) { continue }
                if ($program) { $f.FullName }
                elseif ($peeked -lt 30000) { $peeked++; if (Test-ProgramHeader $f.FullName) { $f.FullName } }
            }
            if ($dir -eq $Flat) { continue }
            foreach ($d in $info.GetDirectories()) {
                # Skip links and junctions, which would loop or double count.
                if (-not ($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -and -not $skipped.ContainsKey($d.FullName)) { $stack.Push($d.FullName) }
            }
        } catch { $closed += $dir }
    }
    if ($online) { Write-Log "$online programs are only in the cloud, so they were not checked" 'WARN' }
    # Windows and its antivirus keep these closed to everyone, administrators included.
    $usual = @($closed | Where-Object { $_ -match $script:ClosedFolders })
    if ($usual.Count) { Write-Log "$($usual.Count) folders are closed to everyone except Windows itself: $(@($usual | Select-Object -First 5) -join ', ')" }
    $closed = @($closed | Where-Object { $_ -notmatch $script:ClosedFolders })
    if ($closed.Count) {
        Add-Partial "$($closed.Count) of $dirs folders could not be read, e.g. $(@($closed | Select-Object -First 3) -join ', ')"
        Write-Log "folders that could not be read:`n    $(@($closed | Select-Object -First 100) -join "`n    ")" 'WARN'
    }
}

function Find-ListedName {
    # Files anywhere below a folder whose name is on your list. Nothing but the names is read.
    param([string]$Root, [string[]]$Skip, [int]$Minutes)
    $names = $script:Indicators.name; $link = [System.IO.FileAttributes]::ReparsePoint; $skipped = @{}; $closed = @()
    foreach ($s in $Skip) { if ($s) { $skipped[$s.TrimEnd('\')] = $true } }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $stack = New-Object System.Collections.Stack
    if ($script:WinDir -like "$Root*") { $stack.Push($script:WinDir); $skipped[$script:WinDir] = $true }   # The Windows folder comes last.
    $stack.Push($Root)
    while ($stack.Count -gt 0) {
        if ($sw.Elapsed.TotalMinutes -ge $Minutes) {
            Add-Partial "stopped after $Minutes minutes with folders left; raise -MaxWalkMinutes"
            break
        }
        $dir = $stack.Pop()
        try {
            foreach ($e in (New-Object System.IO.DirectoryInfo($dir)).GetFileSystemInfos()) {
                if ($e -is [System.IO.FileInfo]) { if ($names.ContainsKey($e.Name)) { $e.FullName } }
                elseif (-not ($e.Attributes -band $link) -and -not $skipped.ContainsKey($e.FullName)) { $stack.Push($e.FullName) }
            }
        } catch { if ($dir -notmatch $script:ClosedFolders) { $closed += $dir } }
    }
    if ($closed.Count) { Add-Partial "$($closed.Count) folders could not be read, e.g. $(@($closed | Select-Object -First 3) -join ', ')" }
}

function Get-ForeignSystemFiles {
    # Files in the Windows program folders that Windows itself did not put there. Its own files belong to TrustedInstaller.
    $owner = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    $sections = [System.Security.AccessControl.AccessControlSections]::Owner
    $bad = 0
    foreach ($dir in 'System32', 'SysWOW64', 'System32\drivers', 'System32\wbem', 'System32\spool\prtprocs\x64', '') {
        $info = New-Object System.IO.DirectoryInfo("$($script:WinDir)\$dir".TrimEnd('\'))
        if (-not $info.Exists) { continue }
        foreach ($f in $info.GetFiles()) {
            if ($f.Extension -notmatch '(?i)^\.(exe|dll|sys|scr|cpl|ocx|com|ps1|vbs|bat|cmd)$') { continue }
            try {
                $acl = if ($PSVersionTable.PSVersion.Major -ge 6) { [System.IO.FileSystemAclExtensions]::GetAccessControl($f, $sections) } else { $f.GetAccessControl($sections) }
                $sid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            } catch { $bad++; continue }
            if ($sid -ne $owner) { $f.FullName }
        }
    }
    if ($bad) { Add-Partial "the owner of $bad Windows files could not be read" }
}

function Get-FileScore {
    # Pure function: facts in, score and reasons out.
    param($File)
    $score = 0; $why = @()
    $path = [string]$File.Path
    $name = (Get-LeafName $path).ToLowerInvariant()
    $ext = Get-Ext $path
    $known = $script:PeExtensions -contains $ext -or $script:RarePeExtensions -contains $ext
    $isPe = $known -or $File.Program
    $inWindows = $path.StartsWith($script:WinDir + '\', [StringComparison]::OrdinalIgnoreCase)

    switch ($File.Signature) {
        'Valid' { }
        'Shortcut' { }
        'HashMismatch' { $score += 60; $why += 'file was changed after it was signed' }
        'HiddenData' { $score += 60; $why += 'data was hidden inside its signature, where Windows does not look' }
        'NotTrusted' { $score += 40; $why += 'signer is not trusted' }
        'Expired' { $score += 25; $why += 'its certificate ran out, and nothing proves that it was signed before' }
        'NotSigned' { if ($isPe) { $score += 20; $why += 'not signed' } else { $score += 5; $why += 'unsigned script' } }
        default { if ($isPe) { $score += 20; $why += "signature problem ($($File.Signature))" } else { $score += 5; $why += 'unsigned script' } }
    }
    if ($script:SystemNames -contains $name -and $path -notmatch '(?i)^[a-z]:\\Windows\\((System32|SysWOW64|WinSxS|servicing|SystemApps|UUS|SoftwareDistribution)\\|explorer\.exe$)') {
        $score += 60; $why += 'uses a Windows system file name outside its usual folder'
    }
    if ($name.IndexOf([char]0x202E) -ge 0) { $score += 70; $why += 'its name is partly written backwards to hide the real type' }
    if ($name -match '\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|zip)\s*\.(exe|scr|com|pif|bat|cmd|vbs|hta|ps1|js|lnk)$') {
        $score += 50; $why += 'double extension that hides the real type'
    }
    # Windows Installer keeps the icons of shortcuts inside small programs. Only administrators can write there.
    if ($isPe -and -not $known -and $path -notmatch '(?i)^[a-z]:\\Windows\\Installer\\\{[\w-]+\}\\[^\\]+\.ico$') {
        if ($ext) { $score += 25; $why += 'a program with the name of another kind of file' } else { $score += 10; $why += 'a program without .exe in its name' }
    }
    # A signed Windows tool under another name still does what it always did.
    if ($File.Signature -eq 'Valid' -and $File.OriginalName -and -not $inWindows) {
        $real = ([string]$File.OriginalName -replace '(?i)\.mui$', '').ToLowerInvariant()
        if ($script:ScriptHosts -contains $real -and $name -ne $real) { $score += 60; $why += "is really $real under another name" }
    }
    if ($File.WindowsTwin -and $File.Signature -ne 'Valid') {
        if ($ext -eq '.dll') { $score += 40; $why += 'has the name of a Windows library, which can trick a trusted program into loading it' }
        else { $score += 10; $why += 'has the name of a Windows program' }   # Unix-like tool sets bring many of these.
    }

    # A valid signature earns trust, so context only adds up for the rest.
    if ($score -gt 0) {
        if ($path -match '(?i)\\(temp|tmp|public|downloads|\$recycle\.bin|perflogs)\\') { $score += 15; $why += 'in a temporary or shared folder' }
        elseif ($path -match '(?i)\\(appdata|programdata)\\') { $score += 5; $why += 'in a user-writable folder' }
        elseif ($File.Origins -contains 'system') { $score += 15; $why += 'in a Windows folder, but not put there by Windows' }
        $persist = @($File.Origins | Where-Object { $script:Persistent -contains $_ })
        # Only an administrator can put files into Program Files, so an unsigned one there means less.
        if ($persist.Count -gt 0) { $score += $(if ($path -match '(?i)^[a-z]:\\Program Files') { 15 } else { 30 }); $why += "starts automatically ($($persist -join ', '))" }
        elseif ($File.Origins -contains 'add-on') { $score += $(if ($path -match '(?i)^[a-z]:\\Program Files') { 5 } else { 25 }); $why += 'loaded by Windows or Office as an add-on' }
        if ($File.Origins -contains 'running') { $score += 15; $why += 'running now' }
        elseif ($File.Origins -contains 'loaded') { $score += 10; $why += 'loaded into a running program' }
        if ($File.Origins -contains 'network') { $score += 10; $why += 'connected to the internet' }
        elseif ($File.Origins -contains 'listening') { $score += 5; $why += 'accepts connections from the network' }
        if ($File.Recent) { $score += 10; $why += "new or changed in the last $RecentDays days" }
        if ($File.Hidden) { $score += 10; $why += 'hidden file' }
        if ($File.Commands) { $score += $File.Commands.Score; $why += "contains a command that $($File.Commands.Reason)" }
    }
    return [pscustomobject]@{ Score = [math]::Min(100, $score); Reasons = $why }
}

function Get-FileFacts {
    # Hash and signature of many files. Several files at a time, because this is the slowest part of a run.
    param([string[]]$Paths, [int]$Minutes)
    $work = {
        param([string[]]$Paths, [datetime]$Until, [string[]]$Kinds)
        $buffer = New-Object byte[] 1048576
        foreach ($p in $Paths) {
            if ([datetime]::UtcNow -gt $Until) { break }
            $hash = @{}; $status = 'Unknown'; $signer = ''; $problem = ''; $hidden = 0
            try {
                $stream = New-Object System.IO.FileStream($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
                $counters = @{}
                foreach ($k in $Kinds) { $counters[$k] = [System.Security.Cryptography.HashAlgorithm]::Create($k) }
                try {
                    while (($n = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) { foreach ($c in $counters.Values) { [void]$c.TransformBlock($buffer, 0, $n, $null, 0) } }
                    foreach ($k in $Kinds) { [void]$counters[$k].TransformFinalBlock($buffer, 0, 0); $hash[$k] = ([BitConverter]::ToString($counters[$k].Hash) -replace '-', '').ToLowerInvariant() }
                    # Windows does not check what else is in the part of a program that holds its signature, so malware hides there.
                    $stream.Position = 0; $n = $stream.Read($buffer, 0, 4096)
                    $pe = if ($n -ge 512 -and $buffer[0] -eq 77 -and $buffer[1] -eq 90) { [BitConverter]::ToInt32($buffer, 60) } else { 0 }
                    if ($pe -ge 64 -and $pe -lt $n - 200 -and [BitConverter]::ToInt32($buffer, $pe) -eq 0x4550) {
                        $table = $pe + $(if ($buffer[$pe + 25] -eq 2) { 168 } else { 152 })
                        $start = [long][BitConverter]::ToUInt32($buffer, $table); $size = [long][BitConverter]::ToUInt32($buffer, $table + 4)
                        if ($start -and $size -gt 4096 -and $start + $size -le $stream.Length) {
                            $stream.Position = $start; [void]$stream.Read($buffer, 0, 16)
                            $end = switch ($buffer[9]) { 0x82 { 12 + 256 * $buffer[10] + $buffer[11] } 0x83 { 13 + 65536 * $buffer[10] + 256 * $buffer[11] + $buffer[12] } default { $size } }
                            if ($size - $end -gt 4096) {   # Some installers keep a short note there.
                                $stream.Position = $start + $end; $n = $stream.Read($buffer, 0, [math]::Min($size - $end, 65536))
                                $hidden = @($buffer[0..($n - 1)] -ne 0).Count
                            }
                        }
                    }
                } finally { $stream.Dispose(); foreach ($c in $counters.Values) { $c.Dispose() } }
                $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
                $status = [string]$sig.Status
                if ($sig.SignerCertificate) {
                    $signer = $sig.SignerCertificate.Subject
                    if ($status -eq 'UnknownError') {   # What Windows says about any certificate that it does not accept.
                        $status = 'NotTrusted'; $lastDay = $sig.SignerCertificate.NotAfter
                        if ($lastDay -lt [datetime]::Now) {   # Was it at least fine before it ran out?
                            $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
                            $chain.ChainPolicy.RevocationMode = 'NoCheck'; $chain.ChainPolicy.VerificationTime = $lastDay.AddMinutes(-1)
                            $chain.ChainPolicy.UrlRetrievalTimeout = [timespan]::FromSeconds(5)
                            [void]$chain.Build($sig.SignerCertificate)
                            if (-not @($chain.ChainStatus | Where-Object { $_.Status -in 'UntrustedRoot', 'PartialChain' }).Count) { $status = 'Expired' }
                        }
                    }
                }
            } catch { $problem = $_.Exception.Message }
            if ($hidden -gt 4096) { $status = 'HiddenData' }
            [pscustomobject]@{ Path = $p; Hash = [string]$hash['SHA256']; Others = $hash; Status = $status; Signer = $signer; Problem = $problem }
        }
    }
    $kinds = @('SHA256') + @('MD5', 'SHA1' | Where-Object { $script:Indicators -and $script:Indicators.Kinds[$_] })
    $facts = @{}; $jobs = @(); $done = 0; $until = [datetime]::UtcNow.AddMinutes($Minutes)
    $pool = [runspacefactory]::CreateRunspacePool(1, [math]::Min(6, [math]::Max(2, [Environment]::ProcessorCount)))
    $pool.Open()
    try {
        for ($i = 0; $i -lt $Paths.Count; $i += 25) {
            $shell = [powershell]::Create()
            $shell.RunspacePool = $pool
            [void]$shell.AddScript($work.ToString()).AddArgument([string[]]$Paths[$i..([math]::Min($i + 24, $Paths.Count - 1))]).AddArgument($until).AddArgument([string[]]$kinds)
            $jobs += [pscustomobject]@{ Shell = $shell; Wait = $shell.BeginInvoke() }
        }
        foreach ($j in $jobs) {
            foreach ($r in $j.Shell.EndInvoke($j.Wait)) { $facts[$r.Path] = $r; $done++ }
            $j.Shell.Dispose()
            if ($done -and $done % 1000 -eq 0) { Write-Log "hashed $done of $($Paths.Count) files" }
        }
    } finally { $pool.Dispose() }
    return $facts
}

function Get-DownloadSource {
    # Browsers note on a file where it came from.
    param([string]$Path)
    $zone = @(Get-Content -LiteralPath $Path -Stream Zone.Identifier -ErrorAction SilentlyContinue) -join "`n"
    if ($zone -match '(?m)^HostUrl=(\S+)') { return $Matches[1] }
    if ($zone -match '(?m)^ReferrerUrl=(\S+)') { return $Matches[1] }
    if ($zone -match '(?m)^ZoneId=[34]') { return 'the internet' }
    return ''
}

function Get-FileEvidence {
    if ((Get-CheckStatus 'Program search') -ne 'OK') { Add-Partial 'the file list is incomplete, see Program search' }
    $cut = (Get-Date).AddDays(-$RecentDays)
    $missing = 0
    $items = foreach ($c in $script:Candidates.Values) {
        try {
            $i = New-Object System.IO.FileInfo($c.Path)
            if (-not $i.Exists -or ([int]$i.Attributes -band 0x441000)) { $missing++; continue }
            $ext = Get-Ext $c.Path
            $listed = $script:PeExtensions -contains $ext -or $script:ScriptExtensions -contains $ext -or $script:RarePeExtensions -contains $ext
            $program = -not $listed -and (Test-ProgramHeader $c.Path)
            # Data files that a command line mentions are not ranked.
            if (-not $listed -and -not $program -and $ext -notin '.js', '.py', '.pyw', '.psm1', '.a3x', '.au3', '.ahk', '.jar', '.lnk', '.msc') { continue }
            $newest = if ($i.CreationTime -gt $i.LastWriteTime) { $i.CreationTime } else { $i.LastWriteTime }
            $origins = @($c.Origins.Keys | Sort-Object)
            [pscustomobject]@{
                Path = $c.Path; Origins = $origins; Info = $i; Newest = $newest; Program = $program
                Referenced = [int](@($origins | Where-Object { $_ -notin 'found', 'loaded' }).Count -gt 0)
            }
        } catch { $missing++ }
    }
    if ($missing -gt 0) { Write-Log "$missing referenced files no longer exist or could not be opened" }

    # Anything running or starting by itself goes first, then the newest files.
    $sorted = @($items | Sort-Object -Property @{ Expression = 'Referenced'; Descending = $true }, @{ Expression = 'Newest'; Descending = $true })
    if ($sorted.Count -gt $MaxFiles) {
        Add-Partial "checked $MaxFiles of $($sorted.Count) files, newest first; raise -MaxFiles"
        $sorted = @($sorted | Select-Object -First $MaxFiles)
    }
    $unreadable = 0; $late = 0
    $facts = Get-FileFacts @($sorted | ForEach-Object { $_.Path }) $MaxHashMinutes
    foreach ($s in $sorted) {
        $fact = $facts[$s.Path]
        if (-not $fact) { $late++; continue }
        $hash = $fact.Hash; $status = $fact.Status; $signer = $fact.Signer; $original = ''; $commands = $null
        $ext = Get-Ext $s.Path
        try {
            if ($fact.Problem) { throw $fact.Problem }
            if ($ext -eq '.ps1' -and $s.Info.Length -gt 20KB -and $s.Info.Length -lt 2MB -and (Test-OwnText (Read-TextAuto $s.Path))) { continue }
            if ($status -eq 'Valid' -and $signer -match 'O=Microsoft' -and ($s.Program -or $ext -in '.exe', '.com', '.scr') -and $s.Path -notmatch '(?i)^[a-z]:\\(Windows|Program Files( \(x86\))?)\\') { $original = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($s.Path).OriginalFilename }
            # Read scripts that start by themselves or lie where downloads and malware do.
            if ($status -ne 'Valid' -and $ext -in '.ps1', '.bat', '.cmd', '.vbs', '.js', '.hta', '.wsf', '.lnk' -and $s.Info.Length -lt 2MB -and
                (@($s.Origins | Where-Object { $_ -ne 'found' }).Count -or $s.Path -match '(?i)\\(temp|public|downloads|desktop|startup)\\')) {
                $body = if ($ext -eq '.lnk') { Get-ShortcutTarget $s.Path } else { Read-TextAuto $s.Path }
                $hits = @(Get-CommandLineFlags $body | Sort-Object Score -Descending)
                if ($hits.Count) { $commands = [pscustomobject]@{ Score = [int]($hits[0].Score / 2); Reason = (@($hits | ForEach-Object { $_.Reason } | Select-Object -Unique) -join ', ') } }
            }
        } catch { $unreadable++; if (-not $hash) { $status = 'Unreadable' } }
        if ($ext -eq '.lnk') { $status = 'Shortcut' }   # A shortcut has no signature. What counts is what it starts.
        $leaf = Get-LeafName $s.Path
        $f = [pscustomobject]@{
            Path = $s.Path; Sha256 = $hash; Size = $s.Info.Length
            Created = Format-Time $s.Info.CreationTime; Modified = Format-Time $s.Info.LastWriteTime
            Signature = $status; Signer = $signer; OriginalName = $original; Origins = $s.Origins; Program = $s.Program; Commands = $commands
            WindowsTwin = ($ext -in '.dll', '.exe' -and $status -ne 'Valid' -and $s.Path -notlike "$($script:WinDir)\*" -and $script:SharedLibraries -notcontains $leaf -and
                $script:SystemNames -notcontains $leaf -and [System.IO.File]::Exists("$($script:WinDir)\System32\$leaf"))
            Recent = ($s.Newest -gt $cut)
            Hidden = [bool]($s.Info.Attributes -band [System.IO.FileAttributes]::Hidden)
            Microsoft = ($status -eq 'Valid' -and $signer -match 'O=Microsoft Corporation(,|$)')
            Source = ''; Score = 0; Reasons = @(); VT = ''; VTLink = ''
        }
        $r = Get-FileScore $f
        $f.Score = $r.Score; $f.Reasons = @($r.Reasons)
        if ($f.Score -ge 30) {
            $f.Source = Get-DownloadSource $f.Path
            if ($f.Source) { $f.Reasons += "came from $($f.Source)" }
            if ($f.Score -ge 50) { Add-Event $s.Newest 'suspicious file new or changed' "$($f.Path) (score $($f.Score))" }
        }
        if ($script:Indicators) {
            foreach ($kind in 'MD5', 'SHA1') { if ($fact.Others[$kind]) { Add-Member -InputObject $f -NotePropertyName $kind -NotePropertyValue $fact.Others[$kind] } }
        }
        $f
    }
    if ($unreadable -gt 0) { Add-Partial "$unreadable files could not be fully read" }
    if ($late -gt 0) { Add-Partial "checked $($sorted.Count - $late) of $($sorted.Count) files in $MaxHashMinutes minutes, newest first; raise -MaxHashMinutes" }
}

# =====================================================================
# Your own indicators
# =====================================================================
function ConvertTo-Indicator {
    # @(kind, clean value) for one indicator, or nothing.
    param([string]$Text)
    $v = $Text.Trim().Trim('"', "'").ToLowerInvariant().Replace('[.]', '.').Replace('(.)', '.').Replace('[:]', ':').Replace('hxxp', 'http')
    if ($v -match '^([0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})$') { return 'hash', $v }
    if ($v -match '^name:\s*(.+)$') { return 'name', (Get-LeafName $Matches[1].Trim()) }
    $v = $v -replace '^(\d+(\.\d+){3}):\d+$', '$1'   # Leave out the port.
    if ($v -match '^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$') {
        $a = $null
        if ([int]$Matches[2] -ge 8 -and [int]$Matches[2] -le 32 -and [System.Net.IPAddress]::TryParse($Matches[1], [ref]$a)) { return 'net', $v }
        return
    }
    $address = $null
    if ($v -match '^[\d.]+$|:.*:' -and $v -notmatch '/' -and [System.Net.IPAddress]::TryParse($v, [ref]$address)) {
        if ([System.Net.IPAddress]::IsLoopback($address) -or $v -in '0.0.0.0', '::') { return }
        return 'ip', $address.ToString()
    }
    if ($v -match '^\w+://([^/:?#\s]+)(\S*)$') {
        if ($Matches[2].Length -gt 1) { return 'url', ($Matches[1] + $Matches[2]) }
        $v = $Matches[1]
    }
    if ($v -match '^([a-z0-9_]([a-z0-9_\-]*[a-z0-9])?\.)+[a-z][a-z0-9\-]+$') { return 'domain', $v }
}

function Import-Indicators {
    param([string]$Path)
    $set = @{ hash = @{}; ip = @{}; net = @{}; domain = @{}; url = @{}; name = @{}; Kinds = @{}; Skipped = 0; Total = 0 }
    $files = @(if (Test-Path -LiteralPath $Path -PathType Container) { Get-ChildItem -LiteralPath $Path -File -Recurse | ForEach-Object { $_.FullName } } else { $Path })
    foreach ($file in $files) {
        foreach ($line in [System.IO.File]::ReadLines($file)) {
            $line = $line.Trim()
            if (-not $line -or $line.StartsWith('#') -or $line.StartsWith('//')) { continue }
            $cells = @($line -split '[;,\t]' | ForEach-Object { $_.Trim().Trim('"') })
            $found = $false
            for ($i = 0; $i -lt $cells.Count; $i++) {
                $kind, $value = ConvertTo-Indicator $cells[$i]
                if (-not $kind) { continue }
                $note = @(for ($j = 0; $j -lt $cells.Count; $j++) { if ($j -ne $i -and $cells[$j]) { $cells[$j] } }) -join '; '
                $set[$kind][$value] = $(if ($note) { $note } else { Get-LeafName $file })
                if ($kind -eq 'hash' -and $value.Length -eq 32) { $set.Kinds['MD5'] = $true }
                if ($kind -eq 'hash' -and $value.Length -eq 40) { $set.Kinds['SHA1'] = $true }
                $set.Total++; $found = $true
                break
            }
            if (-not $found) { $set.Skipped++ }
        }
    }
    $set.Phrases = @($set.name.Keys | Where-Object { $_ -match '[\s"''=|&()<>]' })   # Not one word in a command.
    return $set
}

function Test-InNetwork {
    param([string]$Address, [string]$Network)
    $base, $bits = $Network -split '/'
    $a = [System.Net.IPAddress]::Parse($Address).GetAddressBytes(); $b = [System.Net.IPAddress]::Parse($base).GetAddressBytes()
    if ($a.Length -ne $b.Length) { return $false }
    $left = [int]$bits
    for ($i = 0; $i -lt 4 -and $left -gt 0; $i++) {
        $mask = if ($left -ge 8) { 255 } else { 256 - [math]::Pow(2, 8 - $left) }
        if (($a[$i] -band [int]$mask) -ne ($b[$i] -band [int]$mask)) { return $false }
        $left -= 8
    }
    return $true
}

function Find-Indicator {
    # Which of your indicators appear in a piece of text.
    param([string]$Text)
    $set = $script:Indicators
    if (-not $set -or -not $Text) { return @() }
    $t = $Text.ToLowerInvariant(); $hits = @{}
    foreach ($m in [regex]::Matches($t, '(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])|(?<![\w:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![\w:])')) {
        $a = $null
        if (-not [System.Net.IPAddress]::TryParse($m.Value, [ref]$a)) { continue }
        if ($set.ip[$a.ToString()]) { $hits[$m.Value] = $set.ip[$a.ToString()] }
        foreach ($n in $set.net.Keys) { if (Test-InNetwork $a.ToString() $n) { $hits[$m.Value] = $set.net[$n] } }
    }
    if ($set.domain.Count) {
        foreach ($m in [regex]::Matches($t, '(?<![\w\-])(?:[\w\-]{1,63}\.){1,127}[a-z][\w\-]{1,62}')) {
            $parts = $m.Value -split '\.'
            for ($i = 0; $i -lt $parts.Count - 1; $i++) {
                $name = $parts[$i..($parts.Count - 1)] -join '.'
                if ($set.domain[$name]) { $hits[$name] = $set.domain[$name] }
            }
        }
    }
    if ($set.hash.Count) { foreach ($m in [regex]::Matches($t, '\b(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})\b')) { if ($set.hash[$m.Value]) { $hits[$m.Value] = $set.hash[$m.Value] } } }
    if ($set.name.Count) { foreach ($m in [regex]::Matches($t, '[^\s\\/"''=;|&()<>]+')) { if ($set.name[$m.Value]) { $hits[$m.Value] = $set.name[$m.Value] } } }
    foreach ($n in $set.Phrases) { if ($t.Contains($n) -and $t -match ('(^|[\\/\s"''=])' + [regex]::Escape($n) + '(?![\w.\-])')) { $hits[$n] = $set.name[$n] } }
    foreach ($u in $set.url.Keys) { if ($t.Contains($u)) { $hits[$u] = $set.url[$u] } }
    return @($hits.Keys | Sort-Object | ForEach-Object { "$_ ($($hits[$_]))" })
}

function Compare-Indicators {
    # Compares everything that was collected with your own list.
    if (-not $Iocs) { throw 'NONE: add -Iocs FILE to use your own list' }
    if ($script:Indicators.Total -eq 0) { throw "no indicators recognised in $Iocs" }
    if ($script:Indicators.Skipped) { Add-Partial "$($script:Indicators.Skipped) lines of your list were not understood" }
    Write-Log "comparing with $($script:Indicators.Total) indicators"
    $ranked = @{}; $told = @{}
    foreach ($f in @($script:Evidence['File ranking'])) { if ($f) { $ranked[$f.Path] = $true } }
    foreach ($name in @($script:Evidence.Keys)) {
        if ($name -eq 'Command history') { continue }   # Done while it was read.
        foreach ($item in @($script:Evidence[$name])) {
            if (-not $item -or ($item -is [string] -and $ranked[$item])) { continue }   # Plain file lists repeat what was ranked.
            $values = @(if ($item -is [string]) { $item } else { $item.PSObject.Properties | ForEach-Object { [string]$_.Value } })
            $hits = @(Find-Indicator ($values -join " `n"))
            if ($hits.Count -eq 0) { continue }
            $target = @($item.Path, $item.CommandLine, $item.Command, $item.Message, $item.Name, $values[0] | Where-Object { $_ })[0]
            if ($name -eq 'Network connections') { $target = "$($item.Remote):$($item.RemotePort) | $($item.Process) $($item.Path)" }
            if ($told["$target`n$hits"]) { continue }   # Another check saw the same file.
            $told["$target`n$hits"] = $true
            Add-Finding 95 'Your indicators' "On your indicator list ($($name.ToLowerInvariant()))" $target ($hits -join '; ')
            [pscustomobject]@{ Check = $name; Target = $target; Indicators = $hits }
        }
    }
}

# =====================================================================
# Stage 3: VirusTotal, by hash only
# =====================================================================
function Get-VTReport {
    param([string]$Sha256, [string]$Key)
    try {
        $r = Invoke-RestMethod -Uri "https://www.virustotal.com/api/v3/files/$Sha256" -Headers @{ 'x-apikey' = $Key } -Method Get -TimeoutSec 30 -ErrorAction Stop
        $s = $r.data.attributes.last_analysis_stats
        if ($null -eq $s) { return @{ State = 'ERROR'; Message = 'unexpected answer' } }
        return @{
            State = 'FOUND'; Malicious = [int]$s.malicious; Suspicious = [int]$s.suspicious
            Total = [int]$s.malicious + [int]$s.suspicious + [int]$s.undetected + [int]$s.harmless
        }
    } catch {
        $code = 0
        if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        switch ($code) {
            404 { return @{ State = 'NOT_FOUND' } }
            429 { return @{ State = 'LIMIT' } }
            { $_ -in 401, 403 } { return @{ State = 'BAD_KEY' } }
        }
        return @{ State = 'ERROR'; Message = $_.Exception.Message }
    }
}

function Set-VTResult {
    param($Files, $Result)
    foreach ($f in $Files) {
        if ($Result.State -eq 'NOT_FOUND') {
            $f.VT = 'not known'
            if ($f.Score -gt 0) { $f.Score = [math]::Min(100, $f.Score + 5); $f.Reasons += 'VirusTotal has never seen it' }
            continue
        }
        $f.VT = '{0}/{1}' -f $Result.Malicious, $Result.Total
        $f.VTLink = "https://www.virustotal.com/gui/file/$($f.Sha256)"
        if ($Result.Malicious -ge 5) { $f.Score = [math]::Max(95, $f.Score); $f.Reasons += "VirusTotal: $($Result.Malicious) engines say malicious" }
        elseif ($Result.Malicious -ge 1) { $f.Score = [math]::Min(100, $f.Score + 25); $f.Reasons += "VirusTotal: $($Result.Malicious) engines say malicious (a few can be false alarms)" }
    }
}

function Invoke-VirusTotal {
    if ($SkipVirusTotal -or $MaxVTLookups -eq 0) { throw 'NONE: turned off' }
    if (-not $env:VT_API_KEY) { throw 'SKIP: VT_API_KEY is not set, see the help at the top of the script' }
    $files = @($script:Evidence['File ranking'] | Where-Object { $_ -and $_.Sha256 -and -not $_.Microsoft -and
            # Signed programs that run or start by themselves are checked too, last.
            ($_.Score -ge 20 -or @($_.Origins | Where-Object { $_ -ne 'found' }).Count -gt 0) })
    if ($files.Count -eq 0) {
        if ((Get-CheckStatus 'File ranking') -eq 'FAILED') { throw 'no ranked files to look up' }
        return
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $cachePath = Join-Path $OutputRoot 'vt-cache.json'
    $cache = @{}; $today = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd'); $used = 0
    if (Test-Path -LiteralPath $cachePath) {
        try {
            $saved = [System.IO.File]::ReadAllText($cachePath) | ConvertFrom-Json
            if ($saved.Day -eq $today) { $used = [int]$saved.Used }
            foreach ($e in @($saved.Entries)) { if ($e) { $cache[$e.Sha256] = $e } }
        } catch { Add-Partial 'the VirusTotal cache was damaged and was rebuilt' }
    }
    $oldest = (Get-Date).ToUniversalTime().AddDays(-7).ToString('yyyy-MM-dd')
    $groups = @($files | Group-Object Sha256 | Sort-Object { ($_.Group | Measure-Object Score -Maximum).Maximum } -Descending)
    $asked = 0; $errors = 0; $left = 0; $stop = $null; $last = $null
    $gap = 60.0 / $VTPerMinute + 0.5
    try {
        foreach ($g in $groups) {
            $hash = $g.Name
            $hit = $cache[$hash]
            if ($hit -and $hit.Day -ge $oldest) {
                Set-VTResult $g.Group $hit
                [pscustomobject]@{ Sha256 = $hash; State = $hit.State; Malicious = $hit.Malicious; Total = $hit.Total; Source = 'cache' }
                continue
            }
            if (-not $stop -and $asked -ge $MaxVTLookups) { $stop = "reached -MaxVTLookups ($MaxVTLookups)" }
            if (-not $stop -and $used -ge $VTPerDay) { $stop = "daily limit of $VTPerDay reached" }
            if ($stop) { $left++; continue }
            if ($last) {
                $wait = $gap - ((Get-Date) - $last).TotalSeconds
                if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]($wait * 1000)) }
            }
            $last = Get-Date
            $r = Get-VTReport -Sha256 $hash -Key $env:VT_API_KEY
            $asked++; $used++
            if ($asked % 10 -eq 0) { Write-Log "VirusTotal: $asked lookups done" }
            switch ($r.State) {
                'BAD_KEY' { $stop = 'VirusTotal rejected the API key'; $left++ }
                'LIMIT' { $stop = 'VirusTotal rate limit reached'; $left++ }
                'ERROR' { $errors++; $left++; if ($errors -ge 5) { $stop = "too many errors, last: $($r.Message)" } }
                default {
                    $entry = [pscustomobject]@{ Sha256 = $hash; State = $r.State; Malicious = [int]$r.Malicious; Total = [int]$r.Total; Day = $today }
                    $cache[$hash] = $entry
                    Set-VTResult $g.Group $entry
                    [pscustomobject]@{ Sha256 = $hash; State = $r.State; Malicious = $entry.Malicious; Total = $entry.Total; Source = 'live' }
                }
            }
        }
    } finally {
        Save-Json -Path $cachePath -Data @{ Day = $today; Used = $used; Entries = @($cache.Values | Where-Object { $_.Day -ge $oldest }) }
    }
    if ($left -gt 0) {
        $msg = "$left of $($groups.Count) hashes were NOT looked up"
        if ($stop) { $msg += ": $stop" } elseif ($errors) { $msg += ": $errors errors" }
        if ($left -eq $groups.Count) { throw $msg }
        Add-Partial $msg
    }
}

function Add-DriverFindings {
    # Drivers that are properly signed but have a hole that lets any program control Windows.
    foreach ($d in @($script:Evidence['Drivers'])) {
        if ($d -and (Get-LeafName $d.Path) -match "(?i)^($($script:WeakDrivers))\.sys$") {
            Add-Finding $(if ($d.Path -match '(?i)\\(temp|public|appdata|downloads|programdata)\\') { 85 } else { 50 }) 'Service' "Driver with a known hole: $(Get-LeafName $d.Path)" $d.Path `
                'Attackers use it to switch off security programs. Some fan, lighting and overclocking tools install it' 'T1068'
        }
    }
}

function Add-FileFindings {
    foreach ($f in @($script:Evidence['File ranking'])) {
        if (-not $f -or $f.Score -lt 30) { continue }
        $attack = if ($f.Reasons -match 'under another name|system file name') { 'T1036' } elseif ($f.WindowsTwin) { 'T1574.001' } else { '' }
        Add-Finding $f.Score 'File' (Get-LeafName $f.Path) $f.Path ($f.Reasons -join '; ') $attack $f.Sha256
    }
}

# =====================================================================
# Stage 4: baseline and reviewed findings
# =====================================================================
function Get-Snapshot {
    # Each section names the check it depends on, so that a failed check is
    # never mistaken for "everything was removed".
    $e = $script:Evidence
    $sections = @(
        @('Autoruns', 'Autoruns', 50, { '{0} | {1} | {2}' -f $_.Location, $_.Entry, $_.Command }),
        @('Registry autostart places', 'Registry autostart places', 60, { '{0} | {1} | {2}' -f $_.Place, $_.Name, $_.Value }),
        @('PowerShell profiles', 'PowerShell profiles', 60, { '{0} | {1}' -f $_.File, $_.Sha256 }),
        @('Services', 'Services', 50, { '{0} | {1} | {2}' -f ($_.Name -replace '_[0-9a-f]{4,8}$', ''), $_.Command, $_.ServiceDll }),
        @('Drivers', 'Drivers', 50, { '{0} | {1}' -f $_.Name, $_.Path }),
        @('Scheduled tasks', 'Scheduled tasks', 50, { '{0} | {1}' -f $_.Task, $_.Commands }),
        @('WMI subscriptions', 'WMI subscriptions', 80, { '{0} | {1} | {2}' -f $_.Type, $_.Name, $_.Detail }),
        @('Accounts', 'Accounts', 80, { '{0} | {1} | enabled={2}' -f $_.Type, $_.Name, $_.Enabled }),
        @('Security settings', 'Security settings', 50, { '{0} | {1}' -f $_.Setting, $_.Value }),
        @('Defender exclusions', 'Defender', 80, { if ($_.Type -like 'Exclusion*') { '{0} | {1}' -f $_.Type, $_.Value } }),
        @('Root certificates', 'Root certificates', 35, { '{0} | {1}' -f $_.Thumbprint, $_.Subject }),
        @('Hosts file', 'Hosts file', 50, { $_.Entry }),
        @('Browser extensions', 'Browser extensions', 40, { '{0} | {1} | {2}' -f $_.User, $_.Id, $_.Name }),
        @('Programs and firewall rules', 'Installed programs', 30, { '{0} | {1} | {2}' -f $_.Kind, $_.Name, $_.Where }),
        @('Listening ports', 'Network connections', 30, { if ($_.State -eq 'Listen' -and $_.LocalPort -lt 49152) { '{0} {1} | {2}' -f $_.Protocol, $_.LocalPort, $_.Process } }),
        @('EFI files', 'Boot', 60, { '{0} | {1}' -f ($_.Path -replace '^\\\\\?\\Volume\{[^}]+\}', ''), $_.Sha256 }),
        @('Auto-starting files (not Microsoft)', 'File ranking', 35, { if (-not $_.Microsoft -and @($_.Origins | Where-Object { $script:Persistent -contains $_ }).Count) { '{0} | {1}' -f $_.Path, $_.Sha256 } })
    )
    foreach ($s in $sections) {
        $check = @($script:Coverage | Where-Object { $_.Check -eq $s[1] })[0]
        $status = if (-not $check) { 'MISSING' } elseif ($check.Status -eq 'SKIPPED' -and -not $check.Gap) { 'OK' } else { $check.Status }
        # Programs such as Defender and browsers move to a new folder with every update. Only the version in its name differs.
        [pscustomobject]@{ Name = $s[0]; Score = $s[2]; Status = $status; Keys = @(@($e[$s[1]]) | Where-Object { $_ } | ForEach-Object $s[3] | Where-Object { $_ } |
                    ForEach-Object { $_ -replace '\\v?\d+(?>(?:\.\d+){2,}[\w.\-]*)(?=\\)', '\(version)' } | Sort-Object -Unique) }
    }
}

function Compare-Snapshot {
    # Pure function: returns one row per added or removed item, and one row per
    # section that could not be compared.
    param($Old, $New)
    $usable = @('OK', 'PARTIAL')
    foreach ($n in $New) {
        $o = @($Old | Where-Object { $_.Name -eq $n.Name })[0]
        if (-not $o) { [pscustomobject]@{ Section = $n.Name; Change = 'Not compared'; Item = 'not in the baseline'; Score = 0 }; continue }
        if ($usable -notcontains $o.Status -or $usable -notcontains $n.Status) {
            [pscustomobject]@{ Section = $n.Name; Change = 'Not compared'; Item = "check was $($o.Status) in the baseline and $($n.Status) now"; Score = 0 }
            continue
        }
        $oldSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($k in @($o.Keys)) { if ($k) { [void]$oldSet.Add([string]$k) } }
        $newSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($k in @($n.Keys)) { if ($k) { [void]$newSet.Add([string]$k) } }
        foreach ($k in $newSet) {
            if (-not $oldSet.Contains($k)) { [pscustomobject]@{ Section = $n.Name; Change = 'Added'; Item = $k; Score = $n.Score } }
        }
        # A partial run can miss items, so only a full one can prove a removal.
        if ($n.Status -eq 'OK') {
            foreach ($k in $oldSet) {
                if (-not $newSet.Contains($k)) { [pscustomobject]@{ Section = $n.Name; Change = 'Removed'; Item = $k; Score = 0 } }
            }
        }
    }
}

function Get-StorePath {
    # One file per computer, so the same USB stick can serve several.
    param([string]$Kind)
    return (Join-Path $OutputRoot ('{0}-{1}.json' -f $Kind, $env:COMPUTERNAME))
}

function Invoke-Baseline {
    $path = Get-StorePath 'baseline'
    $now = @(Get-Snapshot)
    $record = [pscustomobject]@{ Version = 2; Computer = $env:COMPUTERNAME; Created = Format-Time (Get-Date); Sections = $now }
    Save-Json -Path (Join-Path $script:RunDir 'snapshot.json') -Data $record
    $old = $null
    $earlier = Join-Path $OutputRoot 'baseline.json'   # Where version 1 kept it.
    foreach ($p in $path, $earlier) {
        if ($old -or -not (Test-Path -LiteralPath $p)) { continue }
        $old = [System.IO.File]::ReadAllText($p) | ConvertFrom-Json
        if ($old.Computer -ne $env:COMPUTERNAME) { $old = $null }
    }
    if (-not $old) {
        Save-Json -Path $path -Data $record
        $script:BaselineNote = 'This run was saved as the first baseline. It is only as trustworthy as the machine was today.'
        return
    }
    $script:BaselineNote = "Compared with the baseline from $($old.Created)."
    if (-not $old.Version) { $script:BaselineNote += ' An older version made it, so areas it did not cover are not compared. Run -AcceptLastRun to renew it.' }
    $changes = @(Compare-Snapshot -Old $old.Sections -New $now)
    foreach ($c in $changes) {
        if ($c.Change -eq 'Not compared' -and ($old.Version -or $c.Item -ne 'not in the baseline')) { Add-Partial "$($c.Section) not compared" }
    }
    foreach ($g in @($changes | Where-Object { $_.Change -eq 'Added' } | Group-Object Section)) {
        # One finding per section, so an update does not flood the report.
        $sample = @($g.Group | Select-Object -First 5 | ForEach-Object { $_.Item }) -join "`n"
        Add-Finding ([int]$g.Group[0].Score) 'Changed since baseline' "$($g.Count) new: $($g.Name)" $sample 'Full list under Changes. Expected after installs and updates'
    }
    if ($UpdateBaseline) {
        if (Test-Path -LiteralPath $path) { Copy-Item -LiteralPath $path -Destination (Join-Path $script:RunDir 'previous-baseline.json') }
        Save-Json -Path $path -Data $record
        $script:BaselineNote += ' The baseline was then replaced with this run.'
    }
    $changes
}

function Set-FindingId {
    # The same finding keeps its ID from run to run, unless the file behind it changes.
    param($Finding)
    $title = $Finding.Title -replace ' ?\(PID \d+\)', '' -replace '^\d+ (?=failed|SSH)', '' -replace ' \((ran|created|installed)? ?\d{4}-[^)]*\)', ''
    $target = $Finding.Target -replace '\d{4}-\d\d-\d\d \d\d:\d\d:\d\d', ''
    $bytes = [System.Text.Encoding]::UTF8.GetBytes((@($Finding.Category, $title, $target, $Finding.Sha256) -join "`0"))
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $Finding.Id = ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').Substring(0, 24).ToLowerInvariant() } finally { $sha.Dispose() }
}

function Read-Reviewed {
    $known = @{}
    $path = Get-StorePath 'reviewed'
    if (Test-Path -LiteralPath $path) {
        foreach ($f in @(([System.IO.File]::ReadAllText($path) | ConvertFrom-Json).Findings)) { if ($f) { $known[$f.Id] = $f } }
    }
    return $known
}

function Set-ReviewedAside {
    # Findings you accepted earlier are still listed, but no longer counted. One that got worse comes back.
    foreach ($f in $script:Findings) { Set-FindingId $f }
    try { $known = Read-Reviewed } catch { Write-Log "the list of reviewed findings could not be read: $($_.Exception.Message)" 'WARN'; return }
    $keep = New-Object System.Collections.ArrayList
    $script:Reviewed = @(foreach ($f in $script:Findings) {
            $seen = $known[$f.Id]
            if ($seen -and $f.Score -le $seen.Score + 4 -and $f.Category -ne 'Changed since baseline') { $f | Select-Object *, @{ n = 'Accepted'; e = { $seen.When } } } else { [void]$keep.Add($f) }
        })
    $script:Findings = $keep
}

function Invoke-Accept {
    # Marks everything in the newest report as reviewed, and makes that run the baseline.
    $run = @(Get-ChildItem -Path (Join-Path $OutputRoot 'run-*\report.json') -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending |
            Where-Object { ([System.IO.File]::ReadAllText($_.FullName) | ConvertFrom-Json).Computer -eq $env:COMPUTERNAME })[0]
    if (-not $run) { Write-Log "there is no finished run for this computer in $OutputRoot" 'ERROR'; return 3 }
    $result = [System.IO.File]::ReadAllText($run.FullName) | ConvertFrom-Json
    try { $known = Read-Reviewed } catch { $known = @{} }
    $count = 0
    foreach ($f in @($result.Findings)) {
        if (-not $f -or -not $f.Id -or $f.Category -eq 'Changed since baseline') { continue }
        $known[$f.Id] = [pscustomobject]@{ Id = $f.Id; Title = $f.Title; Score = $f.Score; When = Format-Time (Get-Date) }
        $count++
    }
    Save-Json -Path (Get-StorePath 'reviewed') -Data ([pscustomobject]@{ Findings = @($known.Values) })
    $snapshot = Join-Path $run.DirectoryName 'snapshot.json'
    if (Test-Path -LiteralPath $snapshot) { Copy-Item -LiteralPath $snapshot -Destination (Get-StorePath 'baseline') -Force }
    Write-Log "Accepted $count findings and the baseline from $($result.Finished)." 'OK'
    Write-Log "Later runs only count what is new or has got worse. To undo this, delete $(Get-StorePath 'reviewed')"
    return 0
}

# =====================================================================
# Reports
# =====================================================================
function ConvertTo-Html5Text { param($Text) return [System.Net.WebUtility]::HtmlEncode([string]$Text) }

function Protect-CsvCell {
    # Stops Excel from running a file name or command line as a formula.
    param($Value)
    $s = [string]$Value
    if ($s -match '^[=+\-@\t\r]') { return "'" + $s }
    return $s
}

function Get-Verdict {
    $high = @($script:Findings | Where-Object { $_.Severity -eq 'High' }).Count
    $medium = @($script:Findings | Where-Object { $_.Severity -eq 'Medium' }).Count
    $gaps = @($script:Coverage | Where-Object { $_.Gap }).Count
    $text = if ($high -eq 1) { '1 high-severity finding needs review' }
    elseif ($high) { "$high high-severity findings need review" }
    elseif ($medium) { "No high-severity findings, $medium medium to review" }
    else { 'Nothing above low severity in the checks that completed' }
    $aside = @($script:Reviewed).Count
    if ($aside -eq 1) { $text += '. 1 accepted earlier is not counted' } elseif ($aside) { $text += ". $aside accepted earlier are not counted" }
    $cover = if ($gaps -eq 1) { '1 check was incomplete, so problems could have been missed.' }
    elseif ($gaps) { "$gaps checks were incomplete, so problems could have been missed." }
    else { 'All requested checks completed. That does not prove the machine is clean.' }
    $code = if ($high) { 1 } elseif ($gaps) { 2 } else { 0 }
    return [pscustomobject]@{ Text = $text; Coverage = $cover; High = $high; Medium = $medium; Gaps = $gaps; ExitCode = $code }
}

function New-HtmlTable {
    # Each row is a list of cells. A cell that starts with a style name in {braces} gets that style.
    param([string[]]$Headers, [object[]]$Rows, [int]$Limit = 300)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<div class="scroll"><table><tr>')
    foreach ($h in $Headers) { [void]$sb.Append("<th>$(ConvertTo-Html5Text $h)</th>") }
    [void]$sb.Append('</tr>')
    foreach ($row in @($Rows | Select-Object -First $Limit)) {
        [void]$sb.Append('<tr>')
        foreach ($cell in $row.Cells) {
            $text = [string]$cell; $class = ''
            if ($text -match '^\{(p|OK|PARTIAL|FAILED|SKIPPED|mut)\}') { $class = " class=""$($Matches[1])"""; $text = $text.Substring($Matches[0].Length) }
            $text = ConvertTo-Html5Text $text
            if ($class -notmatch '"p"') { $text = $text -replace '([\\/])(?=\w)', '$1<wbr>' }  # Long paths may wrap there, or they push the other columns away.
            [void]$sb.Append("<td$class>$text</td>")
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</table></div>')
    if ($Rows.Count -gt $Limit) { [void]$sb.Append("<p class=""mut"">Showing $Limit of $($Rows.Count). The rest are in the files next to this report.</p>") }
    return $sb.ToString()
}

function Join-ByFolder {
    # Low findings about files with the same score and reason become one line per folder. Otherwise one
    # unpacked program with hundreds of files buries everything else.
    param($Findings)
    $groups = [ordered]@{}; $n = 0
    foreach ($f in $Findings) {
        $n++
        $parts = ([string]$f.Target) -split '\\'
        $folder = $parts[0..([math]::Min($parts.Count - 1, $(if ($parts[1] -ieq 'Users') { 6 } else { 3 })) - 1)] -join '\'
        $key = if ($f.Category -eq 'File') { "$folder|$($f.Score)|$($f.Reason)" } else { "one $n" }
        if (-not $groups.Contains($key)) { $groups[$key] = [pscustomobject]@{ Folder = $folder; Files = New-Object System.Collections.ArrayList } }
        [void]$groups[$key].Files.Add($f)
    }
    foreach ($g in $groups.Values) {
        if ($g.Files.Count -lt 4) { $g.Files; continue }
        $shown = @($g.Files | Select-Object -First 8 | ForEach-Object { $_.Target })
        if ($g.Files.Count -gt 8) { $shown += "and $($g.Files.Count - 8) more, listed in findings.csv" }
        $f = $g.Files[0]
        [pscustomobject]@{ Score = $f.Score; Category = 'File'; Title = "$($g.Files.Count) files in $($g.Folder)"; Target = $shown -join "`n"; Sha256 = ''; Reason = $f.Reason; Attack = $f.Attack }
    }
}

function New-Row { return [pscustomobject]@{ Cells = $args } }

function New-HtmlReport {
    param($Verdict, $Findings, $Changes, $Timeline)
    $sb = New-Object System.Text.StringBuilder
    $sys = @($script:Evidence['System'])[0]
    [void]$sb.Append(@'
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Windows triage report</title>
<style>
:root{color-scheme:light dark;--bg:#fff;--fg:#1c2024;--mut:#5b6570;--line:#d9dee3;--high:#b42318;--med:#8a5a00;--low:#2c5f9e;--ok:#1f7a3d}
@media(prefers-color-scheme:dark){:root{--bg:#15181b;--fg:#e6e9ec;--mut:#9aa5b0;--line:#30363c;--high:#ff8a7a;--med:#f0b849;--low:#8fbcf0;--ok:#6fcf8e}}
body{background:var(--bg);color:var(--fg);font:15px/1.5 "Segoe UI",system-ui,sans-serif;max-width:1200px;margin:0 auto;padding:24px}
h1{font-size:24px;margin:0}h2{font-size:18px;margin:32px 0 8px}p{margin:4px 0}.mut{color:var(--mut)}
.verdict{border:1px solid var(--line);border-radius:8px;padding:16px;margin:16px 0}.verdict strong{font-size:18px}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:6px 10px;border-bottom:1px solid var(--line)}
th{color:var(--mut);font-weight:600}td.p{font-family:Consolas,monospace;font-size:13px;word-break:break-all;white-space:pre-wrap;min-width:260px}
.High,.FAILED{color:var(--high);font-weight:600}.Medium,.PARTIAL,.SKIPPED{color:var(--med);font-weight:600}.Low{color:var(--low);font-weight:600}.OK{color:var(--ok);font-weight:600}
summary{cursor:pointer;margin:8px 0}
</style></head><body>
'@)
    [void]$sb.Append("<h1>Windows triage report: $(ConvertTo-Html5Text $env:COMPUTERNAME)</h1>")
    [void]$sb.Append('<p class="mut">' + (ConvertTo-Html5Text ('{0}  |  {1} build {2}  |  Secure Boot {3}' -f (Format-Time (Get-Date)), $sys.OS, $sys.Build, $sys.SecureBoot)) + '</p>')
    $cls = if ($Verdict.High) { 'High' } elseif ($Verdict.Medium -or $Verdict.Gaps) { 'Medium' } else { 'OK' }
    [void]$sb.Append("<div class=""verdict""><p><strong class=""$cls"">$(ConvertTo-Html5Text $Verdict.Text)</strong></p><p>$(ConvertTo-Html5Text $Verdict.Coverage)</p></div>")

    [void]$sb.Append('<h2>Findings</h2>')
    if (@($Findings).Count -eq 0) { [void]$sb.Append('<p>None from the checks that completed.</p>') }
    foreach ($sev in 'High', 'Medium', 'Low') {
        $these = @($Findings | Where-Object { $_.Severity -eq $sev })
        if ($these.Count -eq 0) { continue }
        $rows = @($(if ($sev -eq 'Low') { Join-ByFolder $these } else { $these }) | ForEach-Object {
                New-Row $_.Score $_.Category $_.Title ('{p}' + $_.Target + $(if ($_.Sha256) { "`nSHA256 $($_.Sha256)" })) $_.Reason $_.Attack })
        $open = if ($sev -eq 'Low') { '' } else { ' open' }
        [void]$sb.Append("<details$open><summary><span class=""$sev"">$sev</span> ($($these.Count))</summary>$(New-HtmlTable @('Score', 'Type', 'Finding', 'Where', 'Why', 'ATT&CK') $rows)</details>")
    }
    if (@($script:Reviewed).Count) {
        $rows = @($script:Reviewed | ForEach-Object { New-Row $_.Score $_.Category $_.Title ('{p}' + $_.Target) $_.Accepted })
        [void]$sb.Append("<details><summary>Accepted earlier, not counted ($($rows.Count))</summary>$(New-HtmlTable @('Score', 'Type', 'Finding', 'Where', 'Accepted') $rows)</details>")
    }
    $loud = @($Findings | Where-Object { $_.Severity -ne 'Low' } | ForEach-Object { $_.Category } | Select-Object -Unique)
    $rows = @($script:Advice.Keys | Where-Object { $loud -contains $_ } | ForEach-Object { New-Row $_ $script:Advice[$_] })
    if ($rows.Count) { [void]$sb.Append("<h2>What to do next</h2><p>Keep this folder and copy it to another computer before you change anything.</p>$(New-HtmlTable @('Type', 'Next step') $rows)") }

    [void]$sb.Append("<h2>Changes</h2><p>$(ConvertTo-Html5Text $script:BaselineNote)</p>")
    if (@($Changes).Count) {
        $rows = @($Changes | ForEach-Object { New-Row $_.Section $_.Change ('{p}' + (Protect-Secret $_.Item)) })
        [void]$sb.Append("<details><summary>Show changes ($($rows.Count))</summary>$(New-HtmlTable @('Area', 'Change', 'Item') $rows 1000)</details>")
    }
    if (@($Timeline).Count) {
        $rows = @($Timeline | Sort-Object Time -Descending | ForEach-Object { New-Row $_.Time $_.What ('{p}' + $_.Detail) })
        [void]$sb.Append("<h2>Timeline</h2><p>The last $TimelineDays days, newest first.</p><details><summary>Show timeline ($($rows.Count))</summary>$(New-HtmlTable @('Time', 'What', 'Detail') $rows 500)</details>")
    }
    $rows = @($script:Evidence['File ranking'] | Where-Object { $_ -and $_.VT } | Sort-Object Score -Descending | ForEach-Object { New-Row $_.VT ('{p}' + $_.Path) ('{p}' + $_.VTLink) })
    if ($rows.Count) { [void]$sb.Append("<h2>VirusTotal</h2><details><summary>Show results ($($rows.Count))</summary>$(New-HtmlTable @('Engines', 'File', 'Link') $rows)</details>") }

    $order = @{ FAILED = 0; PARTIAL = 1; SKIPPED = 2; OK = 3 }
    $rows = @($script:Coverage | Sort-Object @{ Expression = { -not $_.Gap } }, @{ Expression = { $order[$_.Status] } } | ForEach-Object {
            New-Row $_.Check ("{$(if ($_.Gap -or $_.Status -eq 'OK') { $_.Status } else { 'mut' })}$($_.Status)") $_.Items $_.Seconds $_.Detail })
    [void]$sb.Append("<h2>What was checked</h2>$(New-HtmlTable @('Check', 'Result', 'Items', 'Seconds', 'Notes') $rows)")
    [void]$sb.Append('<h2>Limits</h2><p>A compromised Windows can hide things from any program that runs on it. If you suspect a rootkit, start a Linux from a USB stick and check this disk from there with linux-triage.py --disk. ' +
        'This folder can contain secrets from command lines and logs.</p></body></html>')
    return $sb.ToString()
}

function Protect-OutputFolder {
    # Evidence is sensitive, so limit it to administrators, SYSTEM and this user.
    param([string]$Path)
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $out = & icacls.exe $Path /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "*${me}:(OI)(CI)F" 2>&1
    if ($LASTEXITCODE -ne 0) { Write-Log "could not restrict access to $Path (normal on FAT/exFAT drives): $($out -join ' ')" 'WARN' }
}

function Test-Admin {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

# =====================================================================
# Main
# =====================================================================
function Invoke-Main {
    # $IsWindows does not exist in Windows PowerShell 5.1, which only runs on Windows.
    if ($PSVersionTable.PSVersion.Major -ge 6 -and -not $IsWindows) {
        Write-Log 'This script checks Windows PCs. On Linux, run: sudo python3 -I linux-triage.py' 'ERROR'
        return 3
    }
    if (-not (Test-Admin)) {
        Write-Log 'Run this from an elevated PowerShell window (Run as administrator).' 'ERROR'
        return 3
    }
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        Write-Log 'Use 64-bit PowerShell. The 32-bit version cannot see all system files.' 'ERROR'
        return 3
    }
    if ($AcceptLastRun) { return (Invoke-Accept) }
    if ($Iocs) {
        try { $script:Indicators = Import-Indicators $Iocs }
        catch { Write-Log "cannot read your indicators: $($_.Exception.Message)" 'ERROR'; return 3 }
    }
    $script:RunDir = Join-Path $OutputRoot ('run-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $script:EvidenceDir = Join-Path $script:RunDir 'evidence'
    try {
        $newRoot = -not (Test-Path -LiteralPath $OutputRoot)
        [void](New-Item -ItemType Directory -Path $script:EvidenceDir -Force -ErrorAction Stop)
        Protect-OutputFolder $(if ($newRoot) { $OutputRoot } else { $script:RunDir })
    } catch {
        Write-Log "cannot write to ${OutputRoot}: $($_.Exception.Message)" 'ERROR'
        return 3
    }
    $script:LogFile = Join-Path $script:RunDir 'triage.log'
    $script:BaselineNote = 'The baseline comparison did not run.'
    Write-Log "Triage $($script:ToolVersion) on $env:COMPUTERNAME, output: $($script:RunDir)"

    # Short-lived evidence first, because it disappears.
    Invoke-Check 'Processes' { Get-ProcessEvidence }
    Invoke-Check 'Network connections' { Get-NetworkEvidence }
    Invoke-Check 'Named pipes' { Get-PipeEvidence }
    Invoke-Check 'DNS cache' { Get-DnsEvidence }
    Invoke-Check 'Loaded libraries' { Get-LoadedLibraries }
    Invoke-Check 'System' { Get-SystemFacts }
    Invoke-Check 'Services' { Get-ServiceEvidence }
    Invoke-Check 'Drivers' { Get-DriverEvidence }
    Invoke-Check 'Scheduled tasks' { Get-TaskEvidence }
    Invoke-Check 'WMI subscriptions' { Get-WmiEvidence }
    Invoke-Check 'Registry autostart places' { Get-RegistryAutostarts }
    Invoke-Check 'Shortcuts' { Get-ShortcutEvidence }
    Invoke-Check 'PowerShell profiles' { Get-ProfileEvidence }
    Invoke-Check 'Command history' { Get-CommandHistory }
    Invoke-Check 'Accounts' { Get-AccountEvidence }
    Invoke-Check 'Defender' { Get-DefenderEvidence }
    Invoke-Check 'Security settings' { Get-SettingEvidence }
    Invoke-Check 'Root certificates' { Get-RootCertEvidence }
    Invoke-Check 'Hosts file' { Get-HostsEvidence }
    Invoke-Check 'Boot' { Get-BootEvidence }
    Invoke-Check 'Browser extensions' { Get-BrowserEvidence }
    Invoke-Check 'Installed programs' { Get-SoftwareEvidence }
    Invoke-Check 'Event log export' { Export-EventLogs }
    Invoke-Check 'Event log review' { Get-EventEvidence }
    Invoke-Check 'Program history' { Get-ExecutionEvidence }
    Invoke-Check 'Autoruns' { Get-AutorunEvidence }
    Invoke-Check 'Windows folder' { foreach ($p in @(Get-ForeignSystemFiles)) { Add-Candidate $p 'system'; $p } }

    # Containers and Windows Sandbox keep whole Windows systems of their own there.
    $images = @("$env:ProgramData\Docker\windowsfilter", "$env:ProgramData\containerd\root", "$env:ProgramData\Microsoft\Windows\Containers" | Where-Object { [System.IO.Directory]::Exists($_) })
    Invoke-Check 'Program search' {
        $d = $script:SysDrive; $w = $script:WinDir
        # The last ones are searched first. Other folders at the top of the drive wait until the usual places are done.
        $usual = "$d\Users", "$d\ProgramData", "$d\PerfLogs", "$d\`$Recycle.Bin"
        $rest = @(Get-ChildItem -LiteralPath "$d\" -Directory -Force -ErrorAction SilentlyContinue |
                Where-Object { -not ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) } | ForEach-Object { $_.FullName } |
                Where-Object { $usual -notcontains $_ -and $_ -notmatch '(?i)^.:\\(Windows|Program Files|Program Files \(x86\)|Recovery|System Volume Information|Windows\.old|\$WinREAgent|\$SysReset|Config\.Msi)$' })
        $roots = $rest + $usual + @("$w\Temp", "$w\Tasks", "$w\tracing", "$w\System32\spool\drivers\color", "$w\Fonts", "$w\debug")
        foreach ($i in $images) { Write-Log "not searched: $i (container images)" }
        foreach ($p in @(Find-ProgramFiles -Roots $roots -Flat "$d\" -Skip (@($OutputRoot) + $images) -Minutes $MaxWalkMinutes)) { Add-Candidate $p 'found'; $p }
    }
    if ($script:Indicators -and $script:Indicators.name.Count) {
        Invoke-Check 'File names' { Find-ListedName -Root "$($script:SysDrive)\" -Skip (@($OutputRoot) + $images) -Minutes $MaxWalkMinutes }
    }
    Invoke-Check 'File ranking' { Get-FileEvidence }
    Invoke-Check 'Your indicators' { Compare-Indicators }
    Invoke-Check 'VirusTotal' { Invoke-VirusTotal }
    Add-FileFindings
    Add-DriverFindings
    Invoke-Check 'Baseline' { Invoke-Baseline }

    # VirusTotal changed some scores after the evidence file was first saved.
    if ((Get-CheckStatus 'File ranking') -in @('OK', 'PARTIAL')) {
        Save-Json -Path (Join-Path $script:EvidenceDir 'file-ranking.json') -Data @($script:Evidence['File ranking'])
    }

    Set-ReviewedAside
    $sorted = @($script:Findings | Sort-Object -Property @{ Expression = 'Score'; Descending = $true }, Category, Title)
    $changes = @($script:Evidence['Baseline'])
    $since = (Get-Date).AddDays(-$TimelineDays)
    $timeline = @($script:Events | Where-Object { $_.Time -ge $since } | Sort-Object Time | ForEach-Object {
            [pscustomobject]@{ Time = Format-Time $_.Time; What = $_.What; Detail = $_.Detail } } | Sort-Object Time, What, Detail -Unique)
    $verdict = Get-Verdict
    $html = Join-Path $script:RunDir 'report.html'
    Write-TextFile -Path $html -Text (New-HtmlReport -Verdict $verdict -Findings $sorted -Changes $changes -Timeline $timeline)
    Save-Json -Path (Join-Path $script:RunDir 'report.json') -Data ([pscustomobject]@{
            Tool = "Invoke-ThorTriage $($script:ToolVersion)"; Computer = $env:COMPUTERNAME; Finished = Format-Time (Get-Date)
            Verdict = $verdict; Coverage = @($script:Coverage); Findings = $sorted; Accepted = @($script:Reviewed)
        })
    @($sorted | Select-Object Severity, Score, Attack,
        @{ n = 'Category'; e = { Protect-CsvCell $_.Category } }, @{ n = 'Title'; e = { Protect-CsvCell $_.Title } },
        @{ n = 'Target'; e = { Protect-CsvCell $_.Target } }, @{ n = 'Reason'; e = { Protect-CsvCell $_.Reason } }) |
        Export-Csv -LiteralPath (Join-Path $script:RunDir 'findings.csv') -NoTypeInformation -Encoding UTF8
    @($timeline | Select-Object Time, What, @{ n = 'Detail'; e = { Protect-CsvCell $_.Detail } }) |
        Export-Csv -LiteralPath (Join-Path $script:RunDir 'timeline.csv') -NoTypeInformation -Encoding UTF8

    foreach ($f in @($sorted | Where-Object { $_.Severity -ne 'Low' } | Select-Object -First 15)) {
        $where = ([string]$f.Target -split "`n")[0]
        Write-Log "$($f.Severity) ($($f.Score)) $($f.Title): $($where.Substring(0, [math]::Min(160, $where.Length)))" $(if ($f.Severity -eq 'High') { 'ERROR' } else { 'WARN' })
    }
    Write-Log $verdict.Text $(if ($verdict.High) { 'ERROR' } elseif ($verdict.Medium) { 'WARN' } else { 'OK' })
    Write-Log $verdict.Coverage $(if ($verdict.Gaps) { 'WARN' } else { 'OK' })
    Write-Log "Report: $html"

    # Hash the evidence last, so later changes to it can be noticed.
    $script:LogFile = $null
    $base = $script:RunDir.Length + 1
    $manifest = Join-Path $script:RunDir 'manifest-sha256.csv'
    @(Get-ChildItem -LiteralPath $script:RunDir -Recurse -File | ForEach-Object {
            [pscustomobject]@{ File = $_.FullName.Substring($base); Bytes = $_.Length; Sha256 = Get-Sha256 $_.FullName }
        }) | Export-Csv -LiteralPath $manifest -NoTypeInformation -Encoding UTF8
    Write-Log "Manifest SHA256 (note it down somewhere else): $(Get-Sha256 $manifest)"

    if (-not $NoOpen -and [Environment]::UserInteractive) {
        # Explorer opens the report without passing on admin rights.
        try { Start-Process -FilePath "$($script:WinDir)\explorer.exe" -ArgumentList "`"$html`"" } catch { Write-Log 'open the report by hand' 'WARN' }
    }
    return $verdict.ExitCode
}

if (-not $OutputRoot) { $OutputRoot = Join-Path $PSScriptRoot 'triage' }
$OutputRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)

# Dot-sourcing loads the functions without running anything, for testing.
if ($MyInvocation.InvocationName -ne '.') {
    $exitCode = @(Invoke-Main)[-1]
    exit $exitCode
}
