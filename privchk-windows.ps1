#Requires -Version 2
<#
.SYNOPSIS
  privchk-windows.ps1 - Windows privilege-escalation ENUMERATION checker (report only, no exploitation).

.DESCRIPTION
  Enumerates local misconfigurations / likely privesc vectors and reports them, prioritised
  (CRIT > HIGH > MED > LOW > INFO). It never modifies the system, never runs an exploit, never
  attempts privilege escalation itself - it only reads, lists, and flags. No external modules
  required (pure .NET / WMI / registry / native cmdlets), works on PowerShell 2.0+ and
  Windows PowerShell or pwsh.

  Inspired by: winPEAS, PowerUp (PowerSploit), Seatbelt, PrivescCheck, Sherlock, windows-exploit-suggester.
  See README.md for details and known gaps.

.PARAMETER Deep
  Also recursively grep common web/config/script directories for password-like strings (slower).

.PARAMETER Full
  Do not truncate long lists in the detail section.

.PARAMETER Verbose2
  Also print the full per-section detail (raw enumeration), not just the findings table.
  (Named Verbose2 because -Verbose is a reserved common parameter under [CmdletBinding()];
  use -v as the short form.)

.PARAMETER NoColor
  Disable coloured output (default: colour on). Use when piping to a file or a log.

.PARAMETER OutFile
  Also save a plain-text copy of the report to this path.

.PARAMETER Json
  Emit ONE JSON document (the shared privchk/imhasin finding schema, schema_version "1.0") on
  stdout instead of the human table. Every check still runs - this only changes the output
  format. Short form: -j. Wins over -Report if both are given. Needs PowerShell 3.0+
  (ConvertTo-Json itself isn't available on 2.0) - every other flag, including -Report, still
  works on PowerShell 2.0.

.PARAMETER Report
  Emit a Markdown findings report on stdout (SysReptor/Obsidian-paste friendly) instead of the
  human table. Short form: -r.

.EXAMPLE
  powershell -ep bypass -f .\privchk-windows.ps1
.EXAMPLE
  powershell -ep bypass -f .\privchk-windows.ps1 -v -Deep -OutFile report.txt
.EXAMPLE
  powershell -ep bypass -f .\privchk-windows.ps1 -Json -OutFile findings.json

.NOTES
  Default output is FLAGGED-ONLY (the priority summary table). Pass -v / -Verbose2 for the
  full per-section detail too. Every check always runs regardless - this only changes what
  is printed.

  NOISE / VISIBILITY (this all runs locally in the current PowerShell session - "noise" here
  means host-based logging/EDR, not network IDS): most checks are quiet (plain reads of normal
  files/registry keys). More likely to show up in host logs/EDR/AMSI: `whoami /priv` and
  `whoami /groups` (common in attacker tooling signatures), any `sc.exe sdshow`/ACL enumeration
  across every service (section 3), reading LSA/WDigest/SAM-adjacent registry keys and the live
  hive ACL check (section 5 - looks like credential-access tooling), `netsh wlan show profile
  ... key=clear` (reveals a Wi-Fi key - very signature-able), and the `-Deep` recursive content
  scan of Users/inetpub/ProgramData/ProgramFiles (section 5 - many file-open events in a short
  time). Everything else is a handful of normal-looking reads.
#>
[CmdletBinding()]
param(
  [switch]$Deep,
  [switch]$Full,
  [Alias('v')][switch]$Verbose2,
  [switch]$NoColor,
  [string]$OutFile,
  [Alias('j')][switch]$Json,
  [Alias('r')][switch]$Report
)
$SummaryOnly = -not $Verbose2

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$Script:Version = '2.2.0'
$Script:MaxOut = if ($Full) { [int]::MaxValue } else { 150 }
$Script:Findings = New-Object System.Collections.ArrayList
$Script:Body = New-Object System.Text.StringBuilder
$Script:Section = ''
$Script:IsAdmin = $false
$Script:UseColor = -not $NoColor

# ---------------------------------------------------------------- helpers
function Test-IsAdmin {
  try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
  } catch { return $false }
}
$Script:IsAdmin = Test-IsAdmin

function Write-Section {
  param([string]$Title)
  $Script:Section = $Title
  Write-Host "[*] $Title" -ForegroundColor Cyan
  [void]$Script:Body.AppendLine()
  [void]$Script:Body.AppendLine(('-' * 68))
  [void]$Script:Body.AppendLine(" $Title")
}
function Add-Note {
  param([string]$Text)
  [void]$Script:Body.AppendLine("  $Text")
}
# severity order for sorting
$Script:SevOrder = @{ CRIT = 0; HIGH = 1; MED = 2; LOW = 3; INFO = 4 }
# auto-derive a search/reference link when none was given explicitly: CVE ids -> NVD
function Get-AutoLink {
  param([string]$Title, [string]$Hint)
  $m = [regex]::Match("$Title $Hint", 'CVE-\d{4}-\d+')
  if ($m.Success) { return "https://nvd.nist.gov/vuln/detail/$($m.Value)" }
  return ''
}
# -------------------------------------------- shared finding schema helpers (-Json/-Report)
# ISO-8601 UTC timestamp for generated_at/timestamp fields
function Get-IsoTimestamp { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
# CRIT/HIGH/MED/LOW/INFO -> the shared schema's lowercase severity tiers
function Convert-Severity {
  param([string]$Sev)
  switch ($Sev) {
    'CRIT' { return 'critical' }
    'HIGH' { return 'high' }
    'MED'  { return 'medium' }
    'LOW'  { return 'low' }
    default { return 'info' }
  }
}
# ConvertTo-Slug "text" -> lowercase, hyphen-separated, ASCII-only, <=60 chars, never empty - the
# generic fallback for Get-FindingType below when no more specific check-category pattern matches.
function ConvertTo-Slug {
  param([string]$Text)
  if (-not $Text) { return 'finding' }
  $s = $Text.ToLowerInvariant()
  $s = [regex]::Replace($s, '[^a-z0-9]+', '-')
  $s = $s.Trim('-')
  if ($s.Length -gt 60) { $s = $s.Substring(0, 60).TrimEnd('-') }
  if (-not $s) { return 'finding' }
  return $s
}
# Get-FindingType "title" -> a stable slug naming the kind of check that fired (the shared
# schema's "finding_type"). Matches the generic template a title was built from (there are only a
# few: "<X> is writable", "<X> is listable", ...) using a keyword from its static part, falling
# back to ConvertTo-Slug of the whole title when nothing more specific matches, so every finding
# still gets a reasonable, non-empty type.
function Get-FindingType {
  param([string]$Title)
  if (-not $Title) { return 'finding' }
  switch -Wildcard ($Title) {
    'Not running as admin*'                                 { return 'not-admin' }
    'Already running elevated*'                             { return 'running-as-admin' }
    'UAC is disabled*'                                       { return 'uac-disabled' }
    'UAC ConsentPromptBehaviorAdmin*'                         { return 'uac-auto-elevate' }
    '*is a member of local Administrators*'                  { return 'user-is-local-admin' }
    '*UAC-filtered / split token*'                            { return 'split-token-admin' }
    'OS install date*'                                        { return 'stale-hotfix-list' }
    'Secret-like environment variable*'                       { return 'env-secret-like' }
    'Privilege *present but Disabled'                         { return 'privilege-disabled' }
    'Privilege enabled:*'                                     { return 'privilege-enabled-dangerous' }
    'Unquoted service path with space*'                       { return 'unquoted-service-path' }
    'Unquoted service path prefix directory is writable*'     { return 'unquoted-service-path-writable-prefix' }
    'Service binary is WRITABLE*'                             { return 'writable-service-binary' }
    'Service binary directory is writable*'                   { return 'writable-service-directory' }
    'Service registry key is writable*'                       { return 'service-registry-key-writable' }
    'Service DACL grants*'                                    { return 'service-dacl-broad-write' }
    'SCM-wide DACL grants*'                                    { return 'scm-dacl-broad-write' }
    'Writable directory in system PATH*'                      { return 'path-hijack-writable' }
    'Scheduled task runs a WRITABLE binary*'                   { return 'scheduled-task-writable-binary' }
    'Scheduled task binary directory writable*'                { return 'scheduled-task-dir-writable' }
    'Autorun registry key is writable*'                        { return 'autorun-key-writable' }
    "Autorun entry *points at a WRITABLE binary*"              { return 'autorun-entry-writable-binary' }
    'Startup folder is writable*'                              { return 'startup-folder-writable' }
    'AlwaysInstallElevated is set*'                            { return 'always-install-elevated' }
    'AlwaysInstallElevated partially set*'                     { return 'always-install-elevated-partial' }
    'Unattended-install file present*'                         { return 'unattended-install-password' }
    'Hive backup directory writable*'                          { return 'hive-backup-dir-writable' }
    'Live hive file has a broad-read ACL anomaly*'             { return 'hivenightmare-acl-anomaly' }
    'DPAPI master key*'                                        { return 'dpapi-masterkey-present' }
    'PuTTY saved sessions*'                                    { return 'putty-sessions-present' }
    'Saved RDP connection targets*'                             { return 'rdp-saved-targets' }
    "Saved *.rdp file*"                                         { return 'rdp-file-username' }
    'Wi-Fi profile*'                                            { return 'wifi-key-recoverable' }
    'Third-party credential/config file present*'               { return 'third-party-credential-file' }
    'Windows Credential Manager*'                               { return 'credential-manager-targets' }
    "Windows Vault has stored*"                                 { return 'windows-vault-entries' }
    'Group Policy Preferences cpassword*'                       { return 'gpp-cpassword' }
    'Config file with connection-string*'                       { return 'config-file-credential-content' }
    'PowerShell history has credential*'                        { return 'powershell-history-credentials' }
    'AutoAdminLogon password*'                                  { return 'autologon-plaintext-password' }
    'Top-level privileged directory is writable*'              { return 'writable-privileged-directory' }
    'Writable application directory*'                           { return 'writable-application-directory' }
    "Another user's profile directory is writable*"            { return 'other-user-profile-writable' }
    "Another user's*is listable*"                               { return 'other-user-dir-listable' }
    'Writable PATH directory*'                                  { return 'path-hijack-writable' }
    'Registry key writable*'                                    { return 'registry-key-writable' }
    'WDigest UseLogonCredential*'                               { return 'wdigest-plaintext-creds' }
    'Services bound to loopback*'                               { return 'loopback-only-service' }
    'Running driver file is writable*'                          { return 'writable-driver-file' }
    'Third-party agent/tool installed*'                         { return 'risky-third-party-agent' }
    'SCCM (ConfigMgr) client*'                                  { return 'sccm-client-present' }
    "SMB share *backing path is writable*"                      { return 'smb-share-writable' }
    'Clipboard currently contains*'                             { return 'clipboard-credential' }
    'Print Spooler running with permissive*'                    { return 'printnightmare-policy' }
    'Print Spooler service is running*'                         { return 'print-spooler-running' }
    'WebClient (WebDAV*'                                        { return 'webclient-webdav-running' }
    'WSUS configured over plain HTTP*'                          { return 'wsus-http-unsigned' }
    'Defender exclusion path is writable*'                      { return 'defender-exclusion-writable' }
    'No LAPS*'                                                  { return 'no-laps-detected' }
    '*(system drive root) is writable*'                         { return 'system-drive-root-writable' }
    'Scheduled Tasks definition folder is writable*'            { return 'tasks-folder-writable' }
    'AppInit_DLLs is set and enabled*'                          { return 'appinit-dlls-enabled' }
    'Loaded driver matches a known BYOVD*'                      { return 'byovd-driver-loaded' }
    '*writable*'                                                { return 'writable-path' }
    '*WRITABLE*'                                                { return 'writable-path' }
    '*listable*'                                                { return 'listable-path' }
    default                                                     { return (ConvertTo-Slug $Title) }
  }
}
function Add-Finding {
  param(
    [ValidateSet('CRIT','HIGH','MED','LOW','INFO')][string]$Sev,
    [string]$Title,
    [string]$Detail = '',
    [string]$Hint = '',
    [string]$Link = ''
  )
  if (-not $Link) { $Link = Get-AutoLink -Title $Title -Hint $Hint }
  $key = "$Sev|$Script:Section|$Title"
  if (-not ($Script:Findings | Where-Object { $_.Key -eq $key })) {
    # cap the copy of Detail stored for -Json/-Report ("evidence") so a pathological huge blob
    # (e.g. a directory listing with an enormous number of matches) can't blow up JSON/Markdown
    # building - the full, uncapped $Detail is still appended to $Script:Body below for -v
    $detailCapped = $Detail
    if ($detailCapped -and $detailCapped.Length -gt 4000) { $detailCapped = $detailCapped.Substring(0, 4000) }
    [void]$Script:Findings.Add([pscustomobject]@{
      Key = $key; Sev = $Sev; Section = $Script:Section; Title = $Title; Detail = $detailCapped
      Hint = $Hint; Link = $Link; Type = (Get-FindingType $Title)
    })
  }
  $tag = '[' + $Sev.PadRight(4) + ']'
  [void]$Script:Body.AppendLine("  $tag $Title")
  if ($Detail) {
    $lines = $Detail -split "`r?`n" | Select-Object -First $Script:MaxOut
    foreach ($l in $lines) { [void]$Script:Body.AppendLine("        $l") }
  }
  if ($Hint) { [void]$Script:Body.AppendLine("        -> $Hint") }
  if ($Link) { [void]$Script:Body.AppendLine("           search: $Link") }
}
function Show-Block {
  param([string]$Label, $Data)
  if ($null -eq $Data) { return }
  $lines = @()
  if ($Data -is [string]) { $lines = $Data -split "`r?`n" } else { $lines = $Data | ForEach-Object { "$_" } }
  $lines = $lines | Where-Object { $_ -ne '' }
  if (-not $lines -or $lines.Count -eq 0) { return }
  [void]$Script:Body.AppendLine("  $Label")
  $shown = $lines | Select-Object -First $Script:MaxOut
  foreach ($l in $shown) { [void]$Script:Body.AppendLine("    $l") }
  if ($lines.Count -gt $Script:MaxOut) {
    [void]$Script:Body.AppendLine("    ... $($lines.Count - $Script:MaxOut) more lines (rerun with -Full for everything)")
  }
}
function Test-WritableDir {
  param([string]$Path)
  if (-not (Test-Path -LiteralPath $Path)) { return $false }
  try {
    $probe = Join-Path $Path ("._wtest_{0}.tmp" -f [guid]::NewGuid().ToString('N'))
    [IO.File]::WriteAllText($probe, 'x')
    Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
    return $true
  } catch { return $false }
}
function Test-WritableFile {
  param([string]$Path)
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
  try {
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::ReadWrite)
    $fs.Close()
    return $true
  } catch { return $false }
}
# Does $Account (or a group it is a member of) have modify/write rights via the ACL, without opening the file (for paths we don't want to touch, e.g. services still running)
function Test-AclWritable {
  param([string]$Path)
  if (-not (Test-Path -LiteralPath $Path)) { return $false }
  try {
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    $sids = @($me.User.Value) + ($me.Groups | ForEach-Object { $_.Value })
    foreach ($ace in $acl.Access) {
      if ($ace.AccessControlType -ne 'Allow') { continue }
      $sidStr = $null
      try { $sidStr = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { $sidStr = $null }
      $isMe = $false
      if ($sidStr -and ($sids -contains $sidStr)) { $isMe = $true }
      # also match well-known broad groups by name when SID translation fails
      if (-not $isMe) {
        switch -Wildcard ($ace.IdentityReference.Value) {
          '*Everyone*' { $isMe = $true }
          '*Users*' { $isMe = $true }
          '*Authenticated Users*' { $isMe = $true }
        }
      }
      if ($isMe) {
        $rights = $ace.FileSystemRights -as [string]
        # word-boundaried: a bare 'Write' would otherwise also match inside 'WriteAttributes' /
        # 'WriteExtendedAttributes', which are metadata-only grants, not actual content write access
        if ($rights -match '\b(FullControl|GenericAll|GenericWrite|Modify|Write|WriteData|CreateFiles|AppendData|CreateDirectories)\b') { return $true }
      }
    }
  } catch { return $false }
  return $false
}
# Does a broad, well-known principal (Everyone/Users/Authenticated Users) have read rights via the
# ACL, without opening the file. Used for ACL-misconfig bugs (e.g. CVE-2021-36934) where the anomaly
# IS that a broad group can read something it normally can't - unlike Test-AclWritable, this checks
# named broad groups specifically, not just "can the current token do it".
function Test-AclReadable {
  param([string]$Path, [string[]]$Principals = @('Everyone','*Users*','Authenticated Users','BUILTIN\Users'))
  if (-not (Test-Path -LiteralPath $Path)) { return $false }
  try {
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    foreach ($ace in $acl.Access) {
      if ($ace.AccessControlType -ne 'Allow') { continue }
      $idVal = $ace.IdentityReference.Value
      $isBroad = $false
      foreach ($pr in $Principals) { if ($idVal -like $pr -or $idVal -eq $pr) { $isBroad = $true; break } }
      if (-not $isBroad) { continue }
      $rights = $ace.FileSystemRights -as [string]
      # word-boundaried: a bare 'Read' would otherwise also match inside 'ReadAttributes' /
      # 'ReadExtendedAttributes' / 'ReadPermissions', which are metadata-only, not content access
      if ($rights -match '\b(FullControl|GenericAll|GenericRead|Modify|Read|ReadData|ReadAndExecute)\b') { return $true }
    }
  } catch { return $false }
  return $false
}
function Get-RegValue { param($Path, $Name)
  try { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}
# Prefer Get-CimInstance (PS3+) but fall back to Get-WmiObject (PS1+) so this still runs on an
# old target with Windows PowerShell 2.0 (e.g. an unpatched Windows 7 / Server 2008 R2 box) where
# Get-CimInstance doesn't exist at all. Both return the same WMI classes with the same property
# names, so callers don't need to care which path was taken - EXCEPT DateTime properties (e.g.
# InstallDate), which Get-WmiObject returns as a raw DMTF string instead of a .NET DateTime; use
# ConvertFrom-WmiDate below wherever a date field from one of these is compared/subtracted.
function Get-WmiOrCim {
  param([string]$ClassName, [string]$Namespace = 'root\cimv2')
  try { return Get-CimInstance -ClassName $ClassName -Namespace $Namespace -ErrorAction Stop }
  catch {
    try { return Get-WmiObject -Class $ClassName -Namespace $Namespace -ErrorAction Stop }
    catch { return $null }
  }
}
function ConvertFrom-WmiDate {
  param($Value)
  if (-not $Value) { return $null }
  if ($Value -is [DateTime]) { return $Value }
  try { return [System.Management.ManagementDateTimeConverter]::ToDateTime($Value) } catch { return $null }
}

# =================================================================== CHECKS

function Chk-System {
  Write-Section '1. System, identity, OS'
  $cu = whoami 2>$null
  Add-Note "user: $cu   IsAdmin: $Script:IsAdmin"
  $os = Get-WmiOrCim -ClassName Win32_OperatingSystem
  $osInstallDate = $null
  if ($os) {
    $osInstallDate = ConvertFrom-WmiDate $os.InstallDate
    Show-Block "OS" @("$($os.Caption) $($os.Version) build $($os.BuildNumber)", "Arch: $($os.OSArchitecture)", "InstallDate: $osInstallDate")
  }
  $Script:OSBuild = if ($os -and $os.BuildNumber) { [int]$os.BuildNumber } else { 0 }
  Show-Block "whoami /all" (whoami /all 2>$null)

  if (-not $Script:IsAdmin) {
    Add-Finding -Sev INFO -Title 'Not running as admin / elevated' -Hint 'Expected starting point - checks below look for the way up'
  } else {
    Add-Finding -Sev INFO -Title 'Already running elevated (local admin)' -Hint 'Writable-path checks below still apply for SYSTEM-level targets (services, UAC bypass irrelevant once admin)'
  }

  # UAC
  $uacEnabled = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
  $consentPrompt = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin'
  $secureDesktop = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'PromptOnSecureDesktop'
  Add-Note "UAC: EnableLUA=$uacEnabled ConsentPromptBehaviorAdmin=$consentPrompt PromptOnSecureDesktop=$secureDesktop"
  if ($uacEnabled -eq 0) {
    Add-Finding -Sev HIGH -Title 'UAC is disabled (EnableLUA=0)' -Hint 'Any admin-group member runs elevated without a prompt - if you are in Administrators, you are already effectively admin'
  } elseif ($consentPrompt -eq 0) {
    Add-Finding -Sev MED -Title 'UAC ConsentPromptBehaviorAdmin=0 (admins auto-elevate, no prompt)' -Hint 'If you are a member of Administrators but running medium integrity, this removes the prompt - still need an admin-group membership'
  }

  # local admins / groups
  try {
    $admins = Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | Select-Object -ExpandProperty Name
  } catch {
    $admins = (& net localgroup Administrators 2>$null) | Select-Object -Skip 6 | Where-Object { $_ -and $_ -notmatch '^The command' }
  }
  Show-Block 'Local Administrators group members' $admins
  $isAdminMember = $admins -and ($cu -and ($admins -match [regex]::Escape($cu)))
  if ($isAdminMember) {
    Add-Finding -Sev CRIT -Title "Current user ($cu) is a member of local Administrators" -Hint 'You already have admin rights - open an elevated shell (if UAC/token allows) or use this for everything below'
  }

  # Split-token detection: Administrators member but the current process is running at Low/Medium
  # integrity (not High/System) means UAC filtered the token - the normal state for an admin who
  # logged in interactively without right-clicking "Run as administrator". This is exactly the
  # scenario the classic registry/COM auto-elevate bypasses target.
  $groupsRaw = & whoami /groups 2>$null
  $integrity = 'Unknown'
  foreach ($gl in $groupsRaw) {
    if ($gl -match 'Mandatory Label.*\\(Low|Medium|High|System) Mandatory Level') { $integrity = $Matches[1]; break }
  }
  Add-Note "Process integrity level: $integrity"
  if ($isAdminMember -and -not $Script:IsAdmin -and $integrity -match '^(Low|Medium)$') {
    Add-Finding -Sev CRIT -Title "Administrators member but running at $integrity integrity (UAC-filtered / split token)" -Hint 'Auto-elevate bypasses skip the consent prompt by hijacking a registry key a trusted auto-elevating binary reads before it runs: fodhelper.exe / computerdefaults.exe / sdclt.exe / eventvwr.exe each check a predictable HKCU:\Software\Classes\...\shell\open\command key - set it (with DelegateExecute as an empty string) to your payload, then launch the binary; no admin password needed, just this group membership'
  }

  # patch level (hints only, confirm with watson/wes)
  $hotfixes = Get-HotFix -ErrorAction SilentlyContinue | Select-Object -ExpandProperty HotFixID
  Show-Block "Installed hotfixes ($($hotfixes.Count))" $hotfixes
  if ($osInstallDate) {
    $sinceInstall = (Get-Date) - $osInstallDate
    if ($sinceInstall.Days -gt 365) {
      Add-Finding -Sev MED -Title "OS install date is $([int]$sinceInstall.Days) days old; hotfix list above may be stale" -Hint 'Cross-check with Watson / Windows-Exploit-Suggester / WES-NG against systeminfo for missing KBs'
    }
  }
  Add-Note 'Kernel/MSI exploit matching needs a precise build+KB list -> run systeminfo and feed it to WES-NG offline (not done automatically here to avoid false positives)'

  # PowerShell logging / AMSI / exec policy (context, not findings)
  $ep = Get-ExecutionPolicy -ErrorAction SilentlyContinue
  Add-Note "PowerShell ExecutionPolicy: $ep ; PSVersion: $($PSVersionTable.PSVersion)"

  # env vars with secrets
  $envHits = Get-ChildItem Env: | Where-Object { $_.Name -match 'pass|pwd|secret|token|key|credential' }
  if ($envHits) {
    Add-Finding -Sev MED -Title 'Secret-like environment variable names present' -Detail (($envHits | ForEach-Object { "$($_.Name)=<hidden, see env>" }) -join "`n") -Hint 'Try env values as credentials'
  }
  Add-Note "Next: feed a full 'systeminfo' export to WES-NG/Watson offline for a precise missing-KB match; accesschk.exe to confirm any ACL finding above"
}

function Chk-Privileges {
  Write-Section '2. Token privileges'
  $raw = & whoami /priv 2>$null
  Show-Block 'whoami /priv' $raw
  $dangerous = @{
    'SeImpersonatePrivilege'    = 'CRIT|"Potato" family (PrintSpoofer/GodPotato/RoguePotato/JuicyPotatoNG) abuses this to coerce a SYSTEM token via a COM/RPC/named-pipe impersonation'
    'SeAssignPrimaryTokenPrivilege' = 'CRIT|Same impersonation-token abuse path as SeImpersonate (potato-family tools)'
    'SeBackupPrivilege'         = 'HIGH|Read any file bypassing ACLs - dump SAM/SYSTEM hives (reg save) or any admin-only file, then crack offline'
    'SeRestorePrivilege'        = 'HIGH|Write/overwrite any file bypassing ACLs, including services and DLLs a SYSTEM process loads'
    'SeTakeOwnershipPrivilege'  = 'HIGH|Take ownership of any object, then grant yourself full control (e.g. on a SYSTEM service binary or key)'
    'SeDebugPrivilege'          = 'HIGH|Open/inject into any process including SYSTEM ones (token duplication, LSASS dumping)'
    'SeLoadDriverPrivilege'     = 'HIGH|Load a (possibly vulnerable, signed) kernel driver - kernel-mode code execution'
    'SeCreateTokenPrivilege'    = 'HIGH|Craft an arbitrary token in theory - rare and hard to use, but notable'
    'SeTcbPrivilege'            = 'HIGH|"Act as part of the OS" - can impersonate essentially anything'
    'SeManageVolumePrivilege'   = 'MED|Raw volume access can bypass some file ACL checks'
    'SeRelabelPrivilege'        = 'MED|Change mandatory integrity labels on objects'
  }
  foreach ($line in ($raw | Where-Object { $_ -match 'Se\w+Privilege' })) {
    foreach ($name in $dangerous.Keys) {
      if ($line -match [regex]::Escape($name)) {
        if ($line -match 'Disabled') {
          Add-Finding -Sev LOW -Title "Privilege $name present but Disabled" -Hint 'Can often be enabled in-process (EnableThePrivilege) without admin rights; still worth noting'
        } else {
          $parts = $dangerous[$name] -split '\|', 2
          Add-Finding -Sev $parts[0] -Title "Privilege enabled: $name" -Detail $line -Hint $parts[1]
          if ($name -eq 'SeImpersonatePrivilege' -or $name -eq 'SeAssignPrimaryTokenPrivilege') {
            if ($Script:OSBuild -ge 17763) {
              Add-Note "OS build $($Script:OSBuild) (1809/Server 2019+): classic JuicyPotato is patched (RPC server hardening) - use PrintSpoofer, GodPotato or RoguePotato instead"
            } elseif ($Script:OSBuild -gt 0) {
              Add-Note "OS build $($Script:OSBuild) (pre-1809): JuicyPotato works here too, alongside PrintSpoofer/GodPotato/RoguePotato"
            }
          }
        }
      }
    }
  }
  Add-Note "Next: download and run the matching tool for whichever privilege above is enabled (PrintSpoofer/GodPotato/RoguePotato for SeImpersonate, reg save + secretsdump.py for SeBackup, etc.)"
}

function Chk-Services {
  Write-Section '3. Services (binary perms, config perms, unquoted paths)'
  $svcs = Get-WmiOrCim -ClassName Win32_Service
  if (-not $svcs) { Add-Note 'Could not enumerate services (Win32_Service unavailable)'; return }
  Show-Block "Services ($($svcs.Count) total)" ($svcs | ForEach-Object { "{0,-30} state={1,-8} start={2,-10} account={3}" -f $_.Name, $_.State, $_.StartMode, $_.StartName })

  foreach ($s in $svcs) {
    $path = $s.PathName
    if (-not $path) { continue }
    $runsPriv = ($s.StartName -match 'LocalSystem|NetworkService|LocalService') -or ([string]::IsNullOrEmpty($s.StartName))
    if (-not $runsPriv) { continue }  # focus on services that run with a privileged account

    # unquoted path with spaces
    $trimmed = $path.Trim()
    if ($trimmed -notmatch '^"') {
      $exePart = $trimmed
      if ($exePart -match ' ' -and $exePart -notmatch '^[^ ]+\.(exe|com|bat|cmd)$') {
        # does it actually contain an unquoted space before .exe ?
        if ($exePart -match '^[A-Za-z]:\\[^"]* [^"]*\.exe') {
          Add-Finding -Sev HIGH -Title "Unquoted service path with space: $($s.Name)" -Detail $path -Hint 'Windows tries each space-delimited prefix as a binary - if you can write to one of those prefix paths (e.g. C:\Program.exe or C:\Program Files\Vendor\Sub.exe), drop a binary there and restart/reboot'
          # try to find a writable prefix
          $segs = $exePart -split '(?<=\\)'
          $acc = ''
          foreach ($seg in $segs) {
            $acc += $seg
            if ($acc -match '\\$') { continue }
            $candDir = Split-Path $acc -Parent -ErrorAction SilentlyContinue
            if ($candDir -and (Test-Path $candDir) -and (Test-AclWritable $candDir)) {
              Add-Finding -Sev CRIT -Title "Unquoted service path prefix directory is writable: $candDir ($($s.Name))" -Hint "Drop an executable matching the prefix in $candDir"
            }
          }
        }
      }
    }

    # binary/script file itself writable
    $exe = $trimmed -replace '^"([^"]+)".*$', '$1'
    if ($exe -notmatch '^[A-Za-z]:\\' -and $exe -match '^([A-Za-z]:\\[^ ]+\.exe)') { $exe = $Matches[1] }
    $exeOnly = ($exe -split ' ')[0].Trim('"')
    if ($exeOnly -and (Test-Path $exeOnly -PathType Leaf)) {
      if ((Test-AclWritable $exeOnly) -or (Test-WritableFile $exeOnly)) {
        Add-Finding -Sev CRIT -Title "Service binary is WRITABLE: $($s.Name) -> $exeOnly" -Hint 'Replace the binary, restart the service (or wait for reboot)'
      }
      $exeDir = Split-Path $exeOnly -Parent -ErrorAction SilentlyContinue
      if ($exeDir -and (Test-AclWritable $exeDir)) {
        Add-Finding -Sev HIGH -Title "Service binary directory is writable: $($s.Name) -> $exeDir" -Hint 'DLL-sideload or replace-on-update'
      }
    }

    # service object ACL (can this user reconfigure the service itself via sc / registry)?
    $svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)"
    if (Test-Path $svcKey) {
      if (Test-AclWritable $svcKey) {
        Add-Finding -Sev CRIT -Title "Service registry key is writable: $($s.Name) ($svcKey)" -Hint 'Change ImagePath directly in the registry, then restart the service (or reboot)'
      }
    }
    try {
      $sddl = (& sc.exe sdshow $s.Name) 2>$null
      if ($sddl -match '\(A;;(?:[^;]*(?:WD|WP|GA|GW)[^;]*);;;(WD|AU|BU|S-1-1-0)\)') {
        Add-Finding -Sev CRIT -Title "Service DACL grants write/config rights to a broad principal: $($s.Name)" -Detail "$sddl" -Hint 'sc config can retarget the binary path for this service without admin rights (decode the SDDL / use PowerUp Get-ServiceDetail-style parsing to confirm)'
      }
    } catch {}
  }

  # SCM-wide DACL (not a single service): if the Service Control Manager itself grants a broad
  # principal GENERIC_WRITE/GENERIC_ALL, any authenticated user can reconfigure the SCM - most
  # notably creating a brand new SYSTEM service outright. Only the GENERIC letters are pattern-
  # matched here (those are unambiguous in SDDL regardless of object type); the raw string is
  # always shown too so a service-specific bit this misses can still be decoded manually.
  try {
    $scmSddl = (& sc.exe sdshow scmanager) 2>$null
    if ($scmSddl) {
      Add-Note "SCM-wide DACL (sc sdshow scmanager): $scmSddl"
      if ($scmSddl -match '\(A;;(?:[^;]*(?:GA|GW)[^;]*);;;(WD|AU|BU|S-1-1-0)\)') {
        Add-Finding -Sev CRIT -Title 'SCM-wide DACL grants GENERIC_WRITE/GENERIC_ALL to a broad principal' -Detail "$scmSddl" -Hint 'Likely means any authenticated user can create a new service: sc create evilsvc binPath= "cmd /c <payload>" start= auto ; sc start evilsvc - runs as LocalSystem by default. Confirm the exact right from the raw SDDL above (MS-SCMR access-mask bits) before relying on it'
      }
    }
  } catch {}

  # PATH hijack opportunities for services that rely on %PATH% (rare, still check for writable dirs early in PATH)
  $pathDirs = $env:PATH -split ';' | Where-Object { $_ }
  foreach ($d in $pathDirs) {
    if ((Test-Path $d) -and (Test-AclWritable $d)) {
      Add-Finding -Sev MED -Title "Writable directory in system PATH: $d" -Hint 'If a privileged process resolves an unqualified command through PATH, plant a same-named binary here'
    }
  }
  Add-Note "Next: accesschk.exe -ucqv <service> for an authoritative ACL read on anything flagged above; sc qc <name> to confirm the current binary path before changing it"
}

function Chk-Scheduled {
  Write-Section '4. Scheduled tasks, startup, AlwaysInstallElevated'
  $tasks = @()
  try { $tasks = Get-ScheduledTask -ErrorAction Stop } catch {
    $raw = & schtasks /query /fo LIST /v 2>$null
    Add-Note 'Get-ScheduledTask unavailable, used schtasks /query fallback'
  }
  if ($tasks) {
    Show-Block "Scheduled tasks ($($tasks.Count))" ($tasks | ForEach-Object { "$($_.TaskName) [$($_.State)] by $($_.Principal.UserId)" })
    foreach ($t in $tasks) {
      $acct = $t.Principal.UserId
      $runsPriv = $acct -match 'SYSTEM|Administrators|TrustedInstaller' -or $t.Principal.RunLevel -eq 'Highest'
      if (-not $runsPriv) { continue }
      $actions = $t.Actions | Where-Object { $_.Execute }
      foreach ($a in $actions) {
        $exe = $a.Execute.Trim('"')
        if (-not (Test-Path $exe -PathType Leaf)) { continue }
        if ((Test-AclWritable $exe) -or (Test-WritableFile $exe)) {
          Add-Finding -Sev CRIT -Title "Scheduled task runs a WRITABLE binary: $($t.TaskName) -> $exe (as $acct)" -Hint 'Replace it, then wait for / trigger the task'
        }
        $dir = Split-Path $exe -Parent -ErrorAction SilentlyContinue
        if ($dir -and (Test-AclWritable $dir)) {
          Add-Finding -Sev HIGH -Title "Scheduled task binary directory writable: $($t.TaskName) -> $dir" -Hint 'DLL sideload or drop a replacement on next update'
        }
      }
    }
  }

  # Startup items (registry Run keys + Startup folders) - abused if an admin logs in interactively
  $runKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
  )
  foreach ($rk in $runKeys) {
    if (-not (Test-Path $rk)) { continue }
    if (Test-AclWritable $rk) {
      Add-Finding -Sev CRIT -Title "Autorun registry key is writable: $rk" -Hint 'Add a value pointing at your payload - runs at next logon of whoever logs in'
    }
    $props = Get-ItemProperty -Path $rk -ErrorAction SilentlyContinue
    if ($props) {
      foreach ($p in $props.PSObject.Properties) {
        if ($p.Name -match '^PS') { continue }
        $cmd = "$($p.Value)".Trim('"')
        $exe = ($cmd -split ' ')[0].Trim('"')
        if ($exe -and (Test-Path $exe -PathType Leaf) -and ((Test-AclWritable $exe) -or (Test-WritableFile $exe))) {
          Add-Finding -Sev CRIT -Title "Autorun entry '$($p.Name)' points at a WRITABLE binary: $exe" -Hint 'Replace it - runs at next interactive logon'
        }
      }
    }
  }
  $startupDirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp", "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup")
  foreach ($sd in $startupDirs) {
    if ((Test-Path $sd) -and (Test-AclWritable $sd)) {
      Add-Finding -Sev HIGH -Title "Startup folder is writable: $sd" -Hint 'Drop a shortcut/script - runs for whoever logs in interactively (admin logging in = your code as admin)'
    }
  }

  # AlwaysInstallElevated
  $aieHklm = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
  $aieHkcu = Get-RegValue 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
  if ($aieHklm -eq 1 -and $aieHkcu -eq 1) {
    Add-Finding -Sev CRIT -Title 'AlwaysInstallElevated is set (HKLM and HKCU = 1)' -Hint 'Any .msi you build (msiexec /i) installs as SYSTEM regardless of who runs it'
  } elseif ($aieHklm -eq 1 -or $aieHkcu -eq 1) {
    Add-Finding -Sev MED -Title "AlwaysInstallElevated partially set (HKLM=$aieHklm HKCU=$aieHkcu)" -Hint 'Needs BOTH HKLM and HKCU = 1 to be exploitable; check again after confirming the other hive'
  }
  Add-Note "Next: schtasks /query /fo LIST /v <name> for full task detail; build and test a throwaway .msi (msiexec /i) to confirm AlwaysInstallElevated before relying on it"
}

function Chk-Creds {
  Write-Section '5. Stored credentials & secrets'

  # Unattended / sysprep install files
  $unattendPaths = @(
    "$env:SystemDrive\unattend.xml","$env:SystemDrive\Windows\Panther\Unattend.xml","$env:SystemDrive\Windows\Panther\Unattend\Unattend.xml",
    "$env:SystemDrive\Windows\System32\Sysprep\Sysprep.xml","$env:SystemDrive\Windows\System32\Sysprep\Panther\Unattend.xml",
    "$env:SystemDrive\Windows\Panther\setupact.log"
  )
  foreach ($p in $unattendPaths) {
    if (Test-Path $p) {
      $content = Get-Content $p -Raw -ErrorAction SilentlyContinue
      if ($content -match 'Password|<Value>') {
        Add-Finding -Sev HIGH -Title "Unattended-install file present and may contain a password: $p" -Hint 'Base64 string inside <Value> tags is often a plaintext/obfuscated local admin password'
      } else {
        Add-Note "present, no obvious password field: $p"
      }
    }
  }

  # SAM/SYSTEM/SECURITY hive backups
  $hivePaths = @("$env:SystemDrive\Windows\repair\SAM", "$env:SystemDrive\Windows\System32\config\RegBack\SAM", "$env:SystemDrive\Windows\repair\SYSTEM", "$env:SystemDrive\Windows\System32\config\RegBack\SYSTEM")
  foreach ($hp in $hivePaths) {
    if ((Test-Path $hp) -and (Test-AclWritable (Split-Path $hp -Parent))) {
      Add-Finding -Sev MED -Title "Hive backup directory writable, hive present: $hp" -Hint 'If also readable: secretsdump.py -sam SAM -system SYSTEM LOCAL to extract local hashes'
    }
    if (Test-Path $hp) { Add-Note "Hive backup present: $hp (confirm read access separately)" }
  }

  # HiveNightmare / SeriousSAM (CVE-2021-36934): a VSS-related ACL bug grants BUILTIN\Users /
  # Authenticated Users read access to the LIVE registry hive files, not just backups. Checked
  # directly via the file's ACL (not a build-number guess) since the ACL itself is the anomaly.
  $liveHives = @("$env:SystemRoot\System32\config\SAM", "$env:SystemRoot\System32\config\SYSTEM", "$env:SystemRoot\System32\config\SECURITY")
  foreach ($lh in $liveHives) {
    if (Test-AclReadable $lh) {
      Add-Finding -Sev CRIT -Title "Live hive file has a broad-read ACL anomaly: $lh" -Hint "Everyone/Users/Authenticated Users can read a file that normally requires SYSTEM - reg.exe save won't work while it's mounted, but a shadow copy will: vssadmin list shadows (or create one), then copy from \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\Windows\System32\config\SAM and run secretsdump.py -sam SAM -system SYSTEM -security SECURITY LOCAL" -Link 'https://nvd.nist.gov/vuln/detail/CVE-2021-36934'
    }
  }

  # DPAPI master keys - presence only, no decryption (report-only by design, same as everywhere
  # else in this script). Each is named by a GUID and protected by the owning user's logon
  # password (or the domain backup key); if a plaintext password turns up some other way, these
  # are what unlocks saved browser / Credential Manager / Wi-Fi secrets offline.
  $dpapiRoots = @("$env:APPDATA\Microsoft\Protect", "$env:SystemRoot\System32\Microsoft\Protect")
  foreach ($dr in $dpapiRoots) {
    if (-not (Test-Path $dr)) { continue }
    $mkFiles = Get-ChildItem -Path $dr -Recurse -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and $_.Name -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' } | Select-Object -First 20
    if ($mkFiles) {
      Add-Finding -Sev LOW -Title "DPAPI master key file(s) present under $dr" -Detail (($mkFiles | ForEach-Object { $_.FullName }) -join "`n") -Hint "Decrypt with the owning user's plaintext password (dpapi.py masterkey / mimikatz dpapi::masterkey) once you have it, or the domain DPAPI backup key if domain-joined and you later reach DA - recovers saved browser/Credential Manager/Wi-Fi secrets"
    }
  }

  # saved RDP/VNC creds, PuTTY sessions
  $puttyKey = 'HKCU:\Software\SimonTatham\PuTTY\Sessions'
  if (Test-Path $puttyKey) { Add-Finding -Sev LOW -Title 'PuTTY saved sessions present' -Hint 'Check for saved private-key paths / proxy creds under each session subkey' }

  # Saved RDP connection targets (mstsc MRU) and any .rdp files with a stored username
  $rdpMru = 'HKCU:\Software\Microsoft\Terminal Server Client\Servers'
  if (Test-Path $rdpMru) {
    $rdpTargets = Get-ChildItem $rdpMru -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName }
    if ($rdpTargets) { Add-Finding -Sev LOW -Title "Saved RDP connection targets: $($rdpTargets -join ', ')" -Hint 'Each target subkey may carry a saved UsernameHint; cross-check for reused creds on those hosts' }
  }
  $rdpFiles = @("$env:USERPROFILE\Documents", "$env:USERPROFILE\Desktop") | Where-Object { Test-Path $_ } |
    ForEach-Object { Get-ChildItem -Path $_ -Filter '*.rdp' -ErrorAction SilentlyContinue }
  foreach ($rf in $rdpFiles) {
    $rc = Get-Content $rf.FullName -Raw -ErrorAction SilentlyContinue
    if ($rc -match '(?i)username:s:(.+)') {
      Add-Finding -Sev LOW -Title "Saved .rdp file with a username set: $($rf.FullName)" -Hint "Username hint: $($Matches[1].Trim()) - if a password hash is also embedded (older mstsc), it's reversible; otherwise just a reused-identity clue"
    }
  }

  # Named pipes currently open - cheap to list (no admin needed), useful to spot app-specific
  # pipes worth testing for weak DACLs/impersonation (e.g. anything naming a backup/AV/management agent)
  $pipes = Get-ChildItem '\\.\pipe\' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name -ErrorAction SilentlyContinue
  if ($pipes) {
    $interesting = $pipes | Where-Object { $_ -notmatch '^(lsass|epmapper|InitShutdown|ntsvcs|scerpc|plugplay|eventlog|wkssvc|srvsvc|spoolss|netlogon|samr|lsarpc|atsvc)$' }
    if ($interesting) { Add-Note "Named pipes present (non-core, worth a manual ACL check with accesschk.exe -w \\.\pipe\<name>): $(($interesting | Select-Object -First 25) -join ', ')" }
  }

  # Wi-Fi profiles with a recoverable stored key (netsh can reveal the cleartext key as the current user)
  $wlanProfiles = $null
  try { $wlanProfiles = (& netsh wlan show profiles 2>$null) | Select-String 'All User Profile\s*:\s*(.+)' | ForEach-Object { $_.Matches[0].Groups[1].Value.Trim() } } catch {}
  if ($wlanProfiles) {
    $wlanHits = foreach ($wp in $wlanProfiles) {
      $detail = & netsh wlan show profile name="$wp" key=clear 2>$null
      if ($detail -match 'Key Content\s*:\s*(.+)') { "$wp -> key recoverable (netsh wlan show profile name=`"$wp`" key=clear)" }
    }
    if ($wlanHits) { Add-Finding -Sev LOW -Title "Wi-Fi profile(s) with a recoverable stored key" -Detail ($wlanHits -join "`n") -Hint 'Same key is frequently reused for other local services/VPN - low value on an isolated/lab host, higher on a real network' }
  }

  # Broader 3rd-party credential/config file sweep (common on CTF/lab-style boxes: admin tools
  # left behind with saved sessions or connection strings)
  $credFileTargets = @(
    @{ Path = "$env:APPDATA\mRemoteNG\confCons.xml"; Note = 'mRemoteNG connections file (passwords are AES-encrypted with a known/derivable key unless a custom one was set)' },
    @{ Path = "$env:APPDATA\FileZilla\sitemanager.xml"; Note = 'FileZilla saved sites (passwords stored base64, some older versions plaintext)' },
    @{ Path = "$env:APPDATA\FileZilla\recentservers.xml"; Note = 'FileZilla recent servers file' },
    @{ Path = "$env:APPDATA\KeePass\KeePass.config.xml"; Note = 'KeePass config - look for a configured key file / remembered database path nearby' },
    @{ Path = "$env:APPDATA\.purple\accounts.xml"; Note = 'Pidgin saved IM account credentials (plaintext)' },
    @{ Path = "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Login Data"; Note = 'Chrome saved logins (SQLite; AES key lives in ..\Local State, itself DPAPI-protected per-user) - presence only, no decrypt' },
    @{ Path = "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Login Data"; Note = 'Edge saved logins (same Chromium DPAPI scheme as Chrome) - presence only, no decrypt' },
    @{ Path = "$env:APPDATA\Mozilla\Firefox\Profiles"; Note = 'Firefox profile(s) present - logins.json + key4.db (NSS-protected, often no master password set) - presence only, no decrypt' }
  )
  foreach ($t in $credFileTargets) {
    if (Test-Path $t.Path) { Add-Finding -Sev MED -Title "Third-party credential/config file present: $($t.Path)" -Hint $t.Note }
  }

  # Credential Manager (names only - cmdkey does not reveal secrets but shows targets)
  $credman = & cmdkey /list 2>$null
  if ($credman -match 'Target:') {
    Add-Finding -Sev MED -Title 'Windows Credential Manager has stored targets' -Detail ($credman -join "`n") -Hint 'runas /savecred abuse, or Mimikatz-style vault decrypt if you later get SYSTEM (only decrypt if authorized to)'
  }

  # Windows Vault - a separate store from the cmdkey-listed Credential Manager targets above
  # (mainly IE/Edge "Web Credentials" and some Store-app tokens). Target/resource names only.
  foreach ($vaultType in 'Windows Credentials','Web Credentials') {
    $vaultOut = & vaultcmd /listcreds:"$vaultType" 2>$null
    if ($vaultOut -match 'Resource:|Credential:|Identity:') {
      Add-Finding -Sev MED -Title "Windows Vault has stored '$vaultType' entries" -Detail ($vaultOut -join "`n") -Hint "vaultcmd /listcreds:`"$vaultType`" for the full list - these decrypt automatically under your own logon session (DPAPI), separate from the Credential Manager list above"
    }
  }

  # McAfee SiteList / Group Policy Preferences cpassword (historic but still seen on older ADMX-managed hosts)
  # SysVol is only checked when the box is actually domain-joined (USERDNSDOMAIN set) - most
  # standalone targets aren't, and a Test-Path on a malformed/unreachable UNC path can stall for
  # a long time waiting on a name-resolution/network timeout instead of failing fast.
  $gppPaths = @("$env:SystemDrive\ProgramData\Microsoft\Group Policy\History")
  if ($env:USERDNSDOMAIN) { $gppPaths += "\\$env:USERDNSDOMAIN\SysVol" }
  foreach ($gp in $gppPaths) {
    if (Test-Path $gp) {
      $xmls = Get-ChildItem -Path $gp -Recurse -Filter '*.xml' -ErrorAction SilentlyContinue | Select-Object -First 500
      foreach ($x in $xmls) {
        $c = Get-Content $x.FullName -Raw -ErrorAction SilentlyContinue
        if ($c -match 'cpassword="([^"]+)"' -and $Matches[1]) {
          Add-Finding -Sev CRIT -Title "Group Policy Preferences cpassword found: $($x.FullName)" -Hint 'gpp-decrypt (fixed AES key, MS14-025) decrypts it directly to the plaintext password'
        }
      }
    }
  }

  # web.config / app config connection strings on this box
  $cfgRoots = @("$env:SystemDrive\inetpub", "$env:ProgramFiles", "${env:ProgramFiles(x86)}")
  # -File on Get-ChildItem is PS3+; use the PSIsContainer filter instead so this still works on PS2
  $cfgFiles = foreach ($r in $cfgRoots) { if (Test-Path $r) { Get-ChildItem -Path $r -Recurse -Include 'web.config','appsettings*.json','*.config' -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | Select-Object -First 200 } }
  foreach ($f in $cfgFiles) {
    $c = Get-Content $f.FullName -Raw -ErrorAction SilentlyContinue
    if ($c -and ($c -match '(?i)(password|pwd|connectionstring)\s*[=:]\s*"?[^"\s]{3,}')) {
      Add-Finding -Sev MED -Title "Config file with connection-string/password content: $($f.FullName)" -Hint 'Password reuse across local/service/DB accounts'
    }
  }

  # PowerShell history
  $psHist = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
  if (Test-Path $psHist) {
    $hist = Get-Content $psHist -ErrorAction SilentlyContinue
    $hits = $hist | Where-Object { $_ -match 'pass|pwd|secret|-AsPlainText|ConvertTo-SecureString|net user|runas' }
    if ($hits) {
      Add-Finding -Sev MED -Title "PowerShell history has credential-looking commands" -Detail (($hits | Select-Object -First 15) -join "`n") -Hint 'Typed passwords / ConvertTo-SecureString plaintext often sit right here'
    }
  }

  # registry autologon
  $autoUser = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'DefaultUserName'
  $autoPass = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'DefaultPassword'
  $autoOn = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon'
  if ($autoOn -eq '1' -and $autoPass) {
    Add-Finding -Sev CRIT -Title "AutoAdminLogon password stored in plaintext in registry for user $autoUser" -Hint 'HKLM:\...\Winlogon\DefaultPassword - usable directly'
  }

  if ($Deep) {
    Add-Note 'Deep mode: scanning C:\Users, inetpub, ProgramData for password-like strings (slow)'
    $roots = @("$env:SystemDrive\Users", "$env:SystemDrive\inetpub", "$env:ProgramData", "$env:ProgramFiles", "${env:ProgramFiles(x86)}")
    $hits = foreach ($r in $roots) {
      if (Test-Path $r) {
        Get-ChildItem -Path $r -Recurse -Include '*.txt','*.xml','*.config','*.ini','*.ps1','*.bat','*.cmd','*.json','*.yml','*.yaml' -ErrorAction SilentlyContinue |
          Where-Object { -not $_.PSIsContainer } |
          Select-Object -First 1000 |
          Select-String -Pattern '(?i)(password|pwd|secret|api[_-]?key)\s*[=:]\s*"?[^"\s]{3,}' -ErrorAction SilentlyContinue |
          Select-Object -First 100
      }
    }
    if ($hits) { Show-Block 'Deep scan: password-like strings in files' ($hits | ForEach-Object { "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }) }
  } else {
    Add-Note 'Tip: -Deep adds a recursive content scan of Users/inetpub/ProgramData/ProgramFiles for password-like strings'
  }
  Add-Note "Next: gpp-decrypt on any cpassword found; dpapi.py/mimikatz dpapi:: on any DPAPI master key once you have the owning user's password; LaZagne for a broader local credential sweep"
}

function Chk-FilePerms {
  Write-Section '6. Filesystem & registry permission weaknesses'
  $progDirs = @("$env:ProgramFiles", "${env:ProgramFiles(x86)}", "$env:SystemDrive\ProgramData", "$env:SystemRoot")
  foreach ($d in $progDirs) {
    if ((Test-Path $d) -and (Test-AclWritable $d)) {
      Add-Finding -Sev CRIT -Title "Top-level privileged directory is writable: $d" -Hint 'Extremely broad - almost certainly a misconfiguration; plant/replace a binary any service there loads'
    }
  }
  if (Test-Path "$env:ProgramFiles") {
    $subs = Get-ChildItem -Path "$env:ProgramFiles" -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer } | Select-Object -First 300
    foreach ($s in $subs) {
      if (Test-AclWritable $s.FullName) {
        Add-Finding -Sev HIGH -Title "Writable application directory: $($s.FullName)" -Hint 'Check if any service/scheduled task/startup item runs an exe from here - DLL sideload / binary replace'
      }
    }
  }

  # Other local users' profile directories - a writable one lets you plant a payload for them (or
  # an admin) to run; a listable Desktop/Documents/Downloads often holds reused creds or scripts.
  $userProfiles = Get-ChildItem "$env:SystemDrive\Users" -ErrorAction SilentlyContinue |
    Where-Object { $_.PSIsContainer -and $_.Name -notin @($env:USERNAME,'Public','Default','Default User','All Users') }
  foreach ($up in $userProfiles) {
    if (Test-AclWritable $up.FullName) {
      Add-Finding -Sev HIGH -Title "Another user's profile directory is writable: $($up.FullName)" -Hint "Plant a PowerShell profile.ps1 / startup shortcut / payload they (or an admin, if that account is one) might run"
      continue
    }
    foreach ($sub in 'Desktop','Documents','Downloads') {
      $subPath = Join-Path $up.FullName $sub
      $listed = Get-ChildItem $subPath -ErrorAction SilentlyContinue | Select-Object -First 1
      if ($listed) {
        Add-Finding -Sev LOW -Title "Another user's $sub is listable: $subPath" -Hint 'Look for saved scripts, notes, or files with reused credentials'
        break
      }
    }
  }

  # PATH entries writable (duplicate check framed for general exe hijack, not just services)
  $pathDirs = $env:PATH -split ';' | Where-Object { $_ } | Select-Object -Unique
  foreach ($d in $pathDirs) {
    if ((Test-Path $d) -and (Test-AclWritable $d)) {
      Add-Finding -Sev MED -Title "Writable PATH directory: $d" -Hint 'DLL/EXE search-order or PATH hijack if any privileged process resolves a bare command name'
    }
  }

  # Registry: HKLM subtrees writable by current user beyond the service keys already checked
  $regRoots = @('HKLM:\SOFTWARE', 'HKLM:\SYSTEM\CurrentControlSet\Control')
  foreach ($r in $regRoots) {
    if ((Test-Path $r) -and (Test-AclWritable $r)) {
      Add-Finding -Sev HIGH -Title "Registry key writable: $r" -Hint 'Broad write access to a privileged hive branch - review what reads from it'
    }
  }

  # LSA protections / WDigest (credential-exposure hardening, context only)
  $wdigest = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
  if ($wdigest -eq 1) {
    Add-Finding -Sev MED -Title 'WDigest UseLogonCredential=1 (plaintext creds cached in LSASS)' -Hint 'If you reach SYSTEM/LSASS access later, plaintext passwords may be recoverable from memory'
  }
  $lsaProtect = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
  Add-Note "LSA Protection (RunAsPPL) = $lsaProtect ; WDigest UseLogonCredential = $wdigest"

  # Named pipes with weak DACLs (quick heuristic, not exhaustive)
  Add-Note 'Named pipe DACL enumeration needs native APIs beyond base PowerShell - cross-check manually with accesschk.exe (Sysinternals) if available: accesschk.exe -w \\.\pipe\* '
  Add-Note "Next: accesschk.exe -w for an authoritative cross-check on anything flagged above; icacls <path> for a quick manual look at a single file/dir"
}

function Chk-Network {
  Write-Section '7. Network & local services'
  # Get-NetIPAddress/-NetTCPConnection/-NetFirewallProfile are Win8/Server2012+ (NetTCPIP /
  # NetSecurity modules). On an older target (Windows 7 / Server 2008 R2, or any PS2/3 host)
  # the cmdlet itself doesn't exist, which throws a terminating "not recognized" error that
  # -ErrorAction SilentlyContinue alone does NOT suppress - it has to be wrapped in try/catch
  # or the whole script stops here. Fall back to the classic tools on every one of these.
  $ipconfig = $null
  try { $ipconfig = Get-NetIPAddress -ErrorAction Stop | Where-Object { $_.AddressFamily -eq 'IPv4' } | ForEach-Object { "$($_.InterfaceAlias): $($_.IPAddress)/$($_.PrefixLength)" } } catch {}
  if (-not $ipconfig) { $ipconfig = ipconfig /all 2>$null }
  Show-Block 'IP configuration' $ipconfig

  $listeners = $null
  try { $listeners = Get-NetTCPConnection -State Listen -ErrorAction Stop } catch {}
  if (-not $listeners) {
    $raw = & netstat -ano 2>$null
    Show-Block 'Listening ports (netstat -ano fallback)' $raw
  } else {
    Show-Block 'Listening TCP ports' ($listeners | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) pid=$($_.OwningProcess)" })
    $loopback = $listeners | Where-Object { $_.LocalAddress -eq '127.0.0.1' -or $_.LocalAddress -eq '::1' }
    if ($loopback) {
      $ports = ($loopback | Select-Object -ExpandProperty LocalPort -Unique) -join ', '
      Add-Finding -Sev MED -Title "Services bound to loopback only: $ports" -Hint 'Not visible to a remote scan - use a port-forward/tunnel from your foothold (ssh -L, chisel, netsh portproxy) and check creds/versions'
    }
  }
  $fw = $null
  try { $fw = Get-NetFirewallProfile -ErrorAction Stop } catch {}
  if ($fw) { Show-Block 'Firewall profiles' ($fw | ForEach-Object { "$($_.Name): Enabled=$($_.Enabled)" }) }
  elseif (Get-Command netsh -ErrorAction SilentlyContinue) { Show-Block 'Firewall profiles (netsh fallback)' (& netsh advfirewall show allprofiles state 2>$null) }
  Add-Note "Next: netsh interface portproxy, or chisel/ligolo-ng, to reach a loopback-only service from outside"
}

function Chk-Software {
  Write-Section '8. Installed software & drivers worth a version check'
  # Deliberately NOT using Win32_Product here: enumerating it triggers an MSI consistency/repair
  # check on every installed package as a side effect, which is well known to take anywhere from
  # several seconds to several minutes - a real stall risk when this needs to run fast. The
  # uninstall registry keys give the same DisplayName/DisplayVersion data near-instantly, which
  # is what winPEAS/PowerUp use for this too.
  $sw = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName } | Select-Object DisplayName, DisplayVersion
  Show-Block "Installed software ($(@($sw).Count))" ($sw | ForEach-Object { "$($_.DisplayName) $($_.DisplayVersion)" })
  Add-Note 'Cross-reference versions against searchsploit / vendor advisories for local privesc CVEs (notably backup/AV/management agents, which often run as SYSTEM and expose named pipes or local services)'

  $drivers = (Get-WmiOrCim -ClassName Win32_SystemDriver) | Where-Object { $_.State -eq 'Running' }
  Show-Block "Running drivers ($(@($drivers).Count))" ($drivers | ForEach-Object { "$($_.Name) $($_.PathName)" })
  foreach ($drv in $drivers) {
    if ($drv.PathName -and (Test-Path $drv.PathName -PathType Leaf) -and (Test-AclWritable $drv.PathName)) {
      Add-Finding -Sev HIGH -Title "Running driver file is writable: $($drv.Name) -> $($drv.PathName)" -Hint 'Kernel-mode code execution on next load - very high impact, verify carefully'
    }
  }

  # Small curated list of third-party agents/tools with a documented history of local-privesc
  # CVEs, matched only by display name (version is shown for the operator to confirm against
  # the advisory themselves - deliberately not hardcoding "vulnerable if < X" version logic here).
  $riskyVendors = 'Druva inSync|Veeam|Lansweeper|Checkmk Agent|Docker Desktop|PDF24|Zoom|TeamViewer|Ivanti|SolarWinds|ManageEngine|Nessus Agent|BigFix|Tanium'
  $riskySw = $sw | Where-Object { $_.DisplayName -match $riskyVendors }
  foreach ($rs in $riskySw) {
    Add-Finding -Sev MED -Title "Third-party agent/tool installed, often runs as SYSTEM and has had local-privesc CVEs: $($rs.DisplayName) $($rs.DisplayVersion)" -Hint "Search '$($rs.DisplayName) $($rs.DisplayVersion) privilege escalation CVE'"
  }

  # SCCM (ConfigMgr) client - if this host is managed by SCCM, an "Available" (not "Required")
  # deployment in Software Center can often be triggered by a standard user and runs as SYSTEM or
  # a configured run-as account; cached Network Access Account creds are also sometimes pullable
  # from the client's local WMI namespace.
  if ((Test-Path "$env:SystemRoot\CCM\SCClient.exe") -or (Get-Service -Name ccmexec -ErrorAction SilentlyContinue)) {
    Add-Finding -Sev MED -Title 'SCCM (ConfigMgr) client is installed on this host' -Hint 'Open Software Center for an "Available" deployment you can run yourself (executes as SYSTEM/run-as account); SharpSCCM or PowerSCCM can enumerate deployments and pull cached Network Access Account credentials from root\ccm\policy WMI'
  }
}

function Chk-Misc {
  Write-Section '9. Misc: AV/EDR, WSL, clipboard, shares'
  $av = Get-WmiOrCim -ClassName AntiVirusProduct -Namespace 'root\SecurityCenter2'
  if ($av) { Show-Block 'AV/EDR products registered' ($av | ForEach-Object { $_.displayName }) } else { Add-Note 'No AntiVirusProduct entries found via SecurityCenter2 (may be a server SKU, or none registered)' }

  $shares = $null
  try { $shares = Get-SmbShare -ErrorAction Stop } catch { $shares = Get-WmiOrCim -ClassName Win32_Share }  # SmbShare module is Win8/2012+; Win32_Share works back to very old Windows
  if ($shares) {
    Show-Block 'SMB shares' ($shares | ForEach-Object { "$($_.Name) -> $($_.Path)" })
    foreach ($sh in $shares) {
      if ($sh.Path -and (Test-Path $sh.Path) -and (Test-AclWritable $sh.Path)) {
        Add-Finding -Sev MED -Title "SMB share '$($sh.Name)' backing path is writable: $($sh.Path)" -Hint 'If other hosts/users execute content from this share, plant a payload'
      }
    }
  }
  if ((Test-Path "$env:SystemRoot\System32\wsl.exe") -or (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    Add-Note 'WSL is present - a WSL distro filesystem (lxss) sometimes has weaker/default perms; check \\wsl$ share and distro rootfs ACLs manually'
  }
  $clip = $null
  try { $clip = Get-Clipboard -ErrorAction SilentlyContinue } catch {}
  if ($clip -and ($clip -match 'pass|secret|token')) {
    Add-Finding -Sev LOW -Title 'Clipboard currently contains a credential-looking string' -Hint 'Ephemeral - note it now if relevant'
  }
  Add-Note 'Next: wsl.exe -d <distro> cat /etc/passwd (or browse \\wsl$\<distro>\) if WSL was noted above; a manual look at any share with a writable backing path'
}

function Chk-EdgeCases {
  Write-Section '10. Advanced / edge-case checks (spooler, WSUS, Defender, root ACLs)'

  # Print Spooler (PrintNightmare family: CVE-2021-34527 / CVE-2021-1675)
  $spooler = Get-Service -Name Spooler -ErrorAction SilentlyContinue
  if ($spooler -and $spooler.Status -eq 'Running') {
    $noWarn = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'NoWarningNoElevationOnInstall'
    $updatePromptHKLM = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Print' 'RestrictDriverInstallationToAdministrators'
    Add-Note "Spooler running; PointAndPrint NoWarningNoElevationOnInstall=$noWarn ; RestrictDriverInstallationToAdministrators=$updatePromptHKLM"
    if ($noWarn -eq 1 -or $updatePromptHKLM -eq 0) {
      Add-Finding -Sev HIGH -Title 'Print Spooler running with permissive driver-install policy (PrintNightmare class, CVE-2021-34527)' -Hint 'AddPrinterDriver / point-and-print install can load a driver DLL as SYSTEM if policy does not restrict it to admins'
    } else {
      Add-Finding -Sev LOW -Title 'Print Spooler service is running' -Hint 'Worth a PrintNightmare check even with defaults if the OS build predates the 2021 patches (CVE-2021-34527 / CVE-2021-1675)'
    }
  }

  # WebClient (WebDAV) service - commonly abused for UNC/WebDAV coercion and local listener tricks
  $webclient = Get-Service -Name WebClient -ErrorAction SilentlyContinue
  if ($webclient -and $webclient.Status -eq 'Running') {
    Add-Finding -Sev LOW -Title 'WebClient (WebDAV Mini-Redirector) service is running' -Hint 'Enables \\host\DavWWWRoot UNC coercion tricks used in some local-NTLM-relay / listener setups'
  }

  # WSUS over plain HTTP: a local admin (or sometimes a lower-priv user that can MITM the LAN) can
  # trojan the next pushed update (see WSUSpendu / PyWSUS style attacks)
  $wuServer = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'WUServer'
  $wuUseWU = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'UseWUServer'
  if ($wuServer -and $wuServer -match '^http://') {
    Add-Finding -Sev HIGH -Title "WSUS configured over plain HTTP: $wuServer (UseWUServer=$wuUseWU)" -Hint 'If you can intercept this host''s traffic (ARP spoof / rogue DHCP / already on-path), a fake WSUS response can push a malicious "update" that runs as SYSTEM (WSUSpendu / PyWSUS)'
  }

  # Windows Defender exclusion paths that are themselves writable - plant unscanned payloads there
  try {
    $exclKey = Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths' -ErrorAction Stop
    $excl = $exclKey.GetValueNames()
    if ($excl) {
      Show-Block 'Windows Defender path exclusions' $excl
      foreach ($p in $excl) {
        if ((Test-Path $p) -and (Test-AclWritable $p)) {
          Add-Finding -Sev HIGH -Title "Defender exclusion path is writable: $p" -Hint 'Drop a payload here - it is explicitly unscanned; combine with any writable-autorun/service finding above'
        }
      }
    }
  } catch {}

  # Cached domain credentials count (useful to know for hash-dump value if you later reach SYSTEM)
  $cachedLogons = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount'
  if ($cachedLogons) { Add-Note "CachedLogonsCount = $cachedLogons (domain-joined hosts cache this many logons for offline auth - relevant if you reach SYSTEM/registry hives later)" }

  # LAPS presence (local admin password rotation - context: if absent, local admin password reuse across hosts is more likely)
  $lapsLegacy = Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd'
  $lapsNew = Get-Command Get-LapsADPassword -ErrorAction SilentlyContinue
  if (-not $lapsLegacy -and -not $lapsNew) {
    Add-Finding -Sev LOW -Title 'No LAPS (legacy or Windows LAPS) detected on this host' -Hint 'Local admin password is more likely reused across hosts on this network - worth testing after any local admin compromise'
  }

  # Root of the system drive writable by a non-admin - extremely broad, rare, but devastating
  if (Test-AclWritable "$env:SystemDrive\") {
    Add-Finding -Sev CRIT -Title "$env:SystemDrive\ (system drive root) is writable" -Hint 'About as broad as a misconfiguration gets - check what runs from drive-root-relative paths'
  }

  # Scheduled Tasks folder itself (not just individual task files) - writable means you can plant a new task definition directly
  $tasksDir = "$env:SystemRoot\System32\Tasks"
  if ((Test-Path $tasksDir) -and (Test-AclWritable $tasksDir)) {
    Add-Finding -Sev CRIT -Title "Scheduled Tasks definition folder is writable: $tasksDir" -Hint 'Drop a raw task XML directly (no Get-ScheduledTask/schtasks needed) - picked up by the Task Scheduler service'
  }

  # Unquoted/writable AppInit_DLLs and other global DLL injection points (legacy but still checked by PowerUp/Seatbelt)
  $appInit = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' 'AppInit_DLLs'
  $appInitLoad = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' 'LoadAppInit_DLLs'
  if ($appInit -and $appInitLoad -eq 1) {
    Add-Finding -Sev HIGH -Title "AppInit_DLLs is set and enabled: $appInit" -Hint 'Every user-mode process loading user32.dll loads this DLL too - if the DLL path is writable, that is code execution in many processes'
  }

  # Known vulnerable/BYOVD-style driver names seen loaded (heuristic name list; always confirm the actual CVE/version)
  $byovdNames = 'RTCore64|GDRV|ATSZIO64|AsIO|AsUpIO|MsIo64|WinRing0x64|Dbutil|iqvw64e|cpuz141|Procexp'
  $allDrivers = (Get-WmiOrCim -ClassName Win32_SystemDriver) | Where-Object { $_.State -eq 'Running' -and $_.Name -match $byovdNames }
  if ($allDrivers) {
    foreach ($d in $allDrivers) {
      Add-Finding -Sev HIGH -Title "Loaded driver matches a known BYOVD-abused name: $($d.Name) ($($d.PathName))" -Hint 'Historically vulnerable vendor drivers (arbitrary R/W from user mode) - confirm exact version against loldrivers.io before relying on this'
    }
  }
  Add-Note "Next: confirm the current patch level against the PrintNightmare/driver-install policy above; loldrivers.io for any BYOVD name match; accesschk.exe for a final ACL cross-check on anything else flagged in this section"
}

# =================================================================== RUN
$Script:StartTime = Get-Date
Write-Host ("privchk-windows v{0}  |  report-only enumeration  |  user={1}  admin={2}  |  {3}" -f $Script:Version, (whoami), $Script:IsAdmin, (Get-Date)) -ForegroundColor White

Chk-System
Chk-Privileges
Chk-Services
Chk-Scheduled
Chk-Creds
Chk-FilePerms
Chk-Network
Chk-Software
Chk-Misc
Chk-EdgeCases

# =================================================================== REPORT
function Get-SevTag { param([string]$Sev) '[' + $Sev.PadRight(4) + ']' }
$bar = ('-' * 68)
$ordered = $Script:Findings | Sort-Object { $Script:SevOrder[$_.Sev] }
$counts = @{}
foreach ($s in 'CRIT','HIGH','MED','LOW','INFO') { $counts[$s] = @($Script:Findings | Where-Object { $_.Sev -eq $s }).Count }

$reportLines = New-Object System.Collections.ArrayList
[void]$reportLines.Add($bar)
[void]$reportLines.Add("  privchk-windows v$($Script:Version)  -  $(whoami)  -  $(Get-Date)")
[void]$reportLines.Add($bar)
[void]$reportLines.Add("Report-only: nothing was modified or exploited. Severity = how directly usable the finding is.")
[void]$reportLines.Add("Legend: [CRIT] near-certain  [HIGH] strong lead  [MED ] worth a look  [LOW ] context  [INFO] fact  (search lines) link to copy out")
[void]$reportLines.Add('')
[void]$reportLines.Add(" PRIORITY SUMMARY   CRIT $($counts.CRIT) | HIGH $($counts.HIGH) | MED $($counts.MED) | LOW $($counts.LOW) | INFO $($counts.INFO)")
[void]$reportLines.Add($bar)
foreach ($f in $ordered) {
  [void]$reportLines.Add("$(Get-SevTag $f.Sev) $($f.Section): $($f.Title)")
  if ($f.Hint) { [void]$reportLines.Add("        -> $($f.Hint)") }
  if ($f.Link) { [void]$reportLines.Add("           search: $($f.Link)") }
}
if ($counts.CRIT -eq 0 -and $counts.HIGH -eq 0) {
  if ($SummaryOnly) {
    [void]$reportLines.Add('  (no CRIT/HIGH findings - read the MED/LOW items above, or rerun with -v for full detail)')
  } else {
    [void]$reportLines.Add('  (no CRIT/HIGH findings - read the MED/LOW items and the detail sections below)')
  }
}
if (-not $SummaryOnly) {
  [void]$reportLines.Add('')
  [void]$reportLines.Add(' FULL DETAIL (everything enumerated, by section)')
  [void]$reportLines.Add($bar)
  # add line-by-line (not as one multi-line blob) so the colour pass below can match each line
  foreach ($bl in ($Script:Body.ToString() -split "`r?`n")) { [void]$reportLines.Add($bl) }
} else {
  [void]$reportLines.Add('')
  [void]$reportLines.Add('(run with -v to also print the full per-section detail / raw enumeration)')
}
[void]$reportLines.Add($bar)
$elapsedSec = [int]((Get-Date) - $Script:StartTime).TotalSeconds
[void]$reportLines.Add("Done (${elapsedSec}s). Manual follow-ups: winPEAS/Seatbelt/PowerUp cross-check, accesschk.exe for ACL confirmation, WES-NG for kernel-level CVEs.")

if ($Json) {
  # -Json: one JSON document on stdout matching the shared imhasin finding schema (schema_version
  # "1.0") - see README.md. ConvertTo-Json (built-in, no extra module) handles all string
  # escaping, including control characters and multi-byte/surrogate-pair text, correctly.
  $genTs = Get-IsoTimestamp
  $target = "$env:COMPUTERNAME"
  # @(pipeline) - not @($variable) - is the safe idiom here: it yields a proper JSON array via
  # ConvertTo-Json whether $ordered has zero, one, or many findings (capturing a loop's output
  # into a variable first and wrapping that would collapse an empty result to @($null), and a
  # single result sometimes serializes as a bare object instead of a one-element array).
  $findingsOut = @($ordered | ForEach-Object {
    $evidence = if ($_.Detail) { $_.Detail } else { $_.Title }
    [ordered]@{
      target         = $target
      finding_type   = $_.Type
      severity       = (Convert-Severity $_.Sev)
      evidence       = $evidence
      timestamp      = $genTs
      description    = $_.Title
      recommendation = $_.Hint
      metadata       = [ordered]@{ section = $_.Section; reference = $_.Link }
    }
  })
  $doc = [ordered]@{
    schema_version = '1.0'
    tool           = 'privchk-windows'
    tool_version   = $Script:Version
    target         = $target
    generated_at   = $genTs
    findings       = $findingsOut
  }
  # NOT $json: PowerShell variables are case-insensitive, so that would assign into the [switch]$Json
  # parameter and the document would collapse to the string "True".
  $jsonText = ConvertTo-Json -InputObject $doc -Depth 8
  Write-Output $jsonText
  if ($OutFile) {
    # BOM-free UTF-8: Windows PowerShell 5.1's "Out-File -Encoding UTF8" prepends a BOM, which
    # strict JSON parsers (Python's json, jq) reject. Resolve the path against the PowerShell
    # location, not .NET's process cwd, which can differ.
    $outPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
    [System.IO.File]::WriteAllText($outPath, $jsonText, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "[*] saved to $OutFile" -ForegroundColor DarkGray
  }
}
elseif ($Report) {
  # -Report: Markdown findings, grouped by severity - paste-in friendly for SysReptor/Obsidian.
  $genTs = Get-IsoTimestamp
  $target = "$env:COMPUTERNAME"
  $md = New-Object System.Collections.ArrayList
  [void]$md.Add("# privchk-windows findings - $target")
  [void]$md.Add('')
  [void]$md.Add("_Report-only enumeration. Generated $genTs by privchk-windows v$($Script:Version) as $(whoami) (admin=$Script:IsAdmin). Severity reflects exploitability, not just 'unusual'._")
  [void]$md.Add('')
  [void]$md.Add("**Summary:** CRIT $($counts.CRIT) | HIGH $($counts.HIGH) | MED $($counts.MED) | LOW $($counts.LOW) | INFO $($counts.INFO)")
  [void]$md.Add('')
  foreach ($s in 'CRIT', 'HIGH', 'MED', 'LOW', 'INFO') {
    $group = @($ordered | Where-Object { $_.Sev -eq $s })
    if ($group.Count -eq 0) { continue }
    [void]$md.Add("## $s ($($group.Count))")
    [void]$md.Add('')
    foreach ($f in $group) {
      [void]$md.Add("### $($f.Title)")
      [void]$md.Add('')
      [void]$md.Add("- **Target:** $target")
      [void]$md.Add("- **Section:** $($f.Section)")
      [void]$md.Add("- **Severity:** $($f.Sev)")
      [void]$md.Add("- **Type:** $($f.Type)")
      if ($f.Detail) { [void]$md.Add("- **Evidence:** $($f.Detail -replace '\r?\n', ' ')") }
      if ($f.Hint) { [void]$md.Add("- **Recommendation:** $($f.Hint)") }
      if ($f.Link) { [void]$md.Add("- **Reference:** $($f.Link)") }
      [void]$md.Add('')
    }
  }
  # same control-character scrub as the human report below - Detail/Title/Hint are built from
  # attacker-influenced data (file names, registry values, ...)
  $md = @($md | ForEach-Object { $_ -replace '[\x00-\x08\x0B-\x1F\x7F-\x9F]', '' })
  foreach ($line in $md) { Write-Output $line }
  if ($OutFile) {
    $md -join "`r`n" | Out-File -LiteralPath $OutFile -Encoding UTF8
    Write-Host "[*] saved to $OutFile" -ForegroundColor DarkGray
  }
}
else {
  # Strip control characters (ESC, BEL, CR...) from every output line: file names, history lines,
  # registry values etc. are attacker-influenced and must not inject VT escape sequences into the
  # console (Windows Terminal / VT-enabled conhost honour them) or the saved report.
  $reportLines = @($reportLines | ForEach-Object { $_ -replace '[\x00-\x08\x0B-\x1F\x7F-\x9F]', '' })
  foreach ($line in $reportLines) {
    $color = 'Gray'; $bg = $null
    if ($line -match '^\s*\[CRIT\]') { $color = 'White'; $bg = 'DarkRed' }
    elseif ($line -match '^\s*\[HIGH\]') { $color = 'Red' }
    elseif ($line -match '^\s*\[MED \]') { $color = 'Yellow' }
    elseif ($line -match '^\s*\[LOW \]') { $color = 'Cyan' }
    elseif ($line -match '^\s*\[INFO\]') { $color = 'Green' }
    elseif ($line -match '^\s+search:') { $color = 'DarkCyan' }
    elseif ($line -match '^\s+->') { $color = 'DarkGray' }
    elseif ($line -match '^ PRIORITY SUMMARY|^ FULL DETAIL') { $color = 'White'; $bg = 'DarkBlue' }
    elseif ($line -match '^  privchk-windows') { $color = 'White'; $bg = 'DarkBlue' }
    elseif ($line -match '^-{10,}$') { $color = 'DarkGray' }
    elseif ($line -match '^Report-only:|^Legend:|^Done ') { $color = 'DarkGray' }
    if ($Script:UseColor) {
      if ($bg) { Write-Host $line -ForegroundColor $color -BackgroundColor $bg } else { Write-Host $line -ForegroundColor $color }
    } else { Write-Output $line }
  }
  if ($OutFile) {
    $reportLines -join "`r`n" | Out-File -LiteralPath $OutFile -Encoding UTF8
    Write-Host "[*] saved to $OutFile" -ForegroundColor DarkGray
  }
}
