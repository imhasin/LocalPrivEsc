<#
End-to-end test for privchk-windows.ps1 on a throwaway Windows host (the CI runner).
Plants known privesc vectors, runs the checker with -Json, validates the document against
the shared schema and asserts every planted vector is reported. Then removes what it planted.

  powershell -ep bypass -f tests\windows\run_integration.ps1 [-Shell powershell|pwsh]

DESTRUCTIVE TO THE HOST'S SECURITY POSTURE while it runs (AlwaysInstallElevated, WDigest,
an AutoAdminLogon password, an unquoted-path service). Only run it on a disposable VM/runner.
It refuses to run unless PRIVCHK_LAB_HOST=1 is set.
#>
param([string]$Shell = 'powershell')
$ErrorActionPreference = 'Stop'
if ($env:PRIVCHK_LAB_HOST -ne '1') { throw 'refusing: set PRIVCHK_LAB_HOST=1 on a disposable host only' }

$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Out = Join-Path $env:RUNNER_TEMP "privchk-$Shell.json"
if (-not $env:RUNNER_TEMP) { $Out = Join-Path $env:TEMP "privchk-$Shell.json" }
$Lab = 'C:\PrivchkLab'
$fail = 0

function Set-Reg($path, $name, $value, $type = 'DWord') {
  if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
  New-ItemProperty -Path $path -Name $name -Value $value -PropertyType $type -Force | Out-Null
}

Write-Host '[*] planting vectors'
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 1
Set-Reg 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 1
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$wlBackup = @{}
foreach ($n in 'AutoAdminLogon', 'DefaultUserName', 'DefaultPassword') {
  $wlBackup[$n] = (Get-ItemProperty -Path $wl -Name $n -ErrorAction SilentlyContinue).$n
}
Set-Reg $wl 'AutoAdminLogon' '1' 'String'
Set-Reg $wl 'DefaultUserName' 'labuser' 'String'
Set-Reg $wl 'DefaultPassword' 'LabOnly-NotARealPassword-1' 'String'  # throwaway CI value

New-Item -ItemType Directory -Force -Path "$Lab\sub dir", "$Lab\bin" | Out-Null
Copy-Item "$env:SystemRoot\System32\whoami.exe" "$Lab\bin\labsvc.exe" -Force
icacls "$Lab\bin\labsvc.exe" /grant 'Everyone:(F)' | Out-Null
sc.exe create PrivchkLabUnquoted binPath= "$Lab\sub dir\lab svc.exe" start= demand | Out-Null
sc.exe create PrivchkLabWritable binPath= "`"$Lab\bin\labsvc.exe`"" start= demand | Out-Null

$panther = "$env:SystemDrive\Windows\Panther"
New-Item -ItemType Directory -Force -Path $panther | Out-Null
$unattend = Join-Path $panther 'Unattend.xml'
$hadUnattend = Test-Path $unattend
# Hosted runner images can ship their own Panther\Unattend.xml (without a password
# field), which the check reports as a note, not a finding. Back it up and plant ours.
$unattendBackup = $null
if ($hadUnattend) {
  $unattendBackup = Join-Path ([System.IO.Path]::GetTempPath()) ("privchk-unattend-" + [guid]::NewGuid() + ".bak")
  Copy-Item -Force $unattend $unattendBackup
}
Set-Content -Path $unattend -Value '<unattend><UserAccounts><AdministratorPassword><Value>TGFiT25seQ==</Value></AdministratorPassword></UserAccounts></unattend>'

$hist = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
New-Item -ItemType Directory -Force -Path (Split-Path $hist) | Out-Null
Add-Content -Path $hist -Value '$p = ConvertTo-SecureString "LabOnly-1" -AsPlainText -Force'

try {
  Write-Host "[*] running privchk-windows.ps1 -Json under $Shell"
  $stdout = & $Shell -NoProfile -ExecutionPolicy Bypass -File "$Root\privchk-windows.ps1" -Json -OutFile $Out
  if (-not (Test-Path $Out)) { throw "no JSON written to $Out" }
  $head = (Get-Content -Raw $Out)
  if ($head.Length -gt 400) { $head = $head.Substring(0, 400) }
  Write-Host "  -OutFile starts with: $head"
  $so = ($stdout | Out-String)
  if ($so.Length -gt 400) { $so = $so.Substring(0, 400) }
  Write-Host "  stdout starts with: $so"

  python "$Root\tests\validate_schema.py" $Out privchk-windows
  if ($LASTEXITCODE -ne 0) { Write-Host '  FAIL schema'; $fail = 1 } else { Write-Host '  ok   schema-valid' }

  $doc = Get-Content -Raw $Out | ConvertFrom-Json
  $types = @($doc.findings | ForEach-Object { $_.finding_type })
  $expect = [ordered]@{
    'always-install-elevated'      = 'AlwaysInstallElevated HKLM+HKCU'
    'wdigest-plaintext-creds'      = 'WDigest UseLogonCredential=1'
    'autologon-plaintext-password' = 'AutoAdminLogon DefaultPassword'
    'unquoted-service-path'        = 'unquoted service path'
    'writable-service-binary'      = 'service binary writable by Everyone'
    'unattended-install-password'  = 'Panther\Unattend.xml'
    'powershell-history-credentials' = 'PSReadLine history with -AsPlainText'
  }
  foreach ($k in $expect.Keys) {
    if ($types -contains $k) { Write-Host "  ok   present: $($expect[$k])" }
    else { Write-Host "  FAIL missing: $($expect[$k]) ($k)"; $fail = 1 }
  }
  if ($fail) {
    Write-Host '  finding titles in the report:'
    $doc.findings | ForEach-Object { Write-Host "    - [$($_.finding_type)] $($_.description)" }
  }
} finally {
  Write-Host '[*] removing planted vectors'
  sc.exe delete PrivchkLabUnquoted | Out-Null
  sc.exe delete PrivchkLabWritable | Out-Null
  Remove-Item -Recurse -Force $Lab -ErrorAction SilentlyContinue
  if ($unattendBackup) { Move-Item -Force $unattendBackup $unattend }
  else { Remove-Item -Force $unattend -ErrorAction SilentlyContinue }
  Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' -ErrorAction SilentlyContinue
  Remove-ItemProperty 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' -ErrorAction SilentlyContinue
  Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0
  foreach ($n in $wlBackup.Keys) {
    if ($null -eq $wlBackup[$n]) { Remove-ItemProperty -Path $wl -Name $n -ErrorAction SilentlyContinue }
    else { Set-Reg $wl $n $wlBackup[$n] 'String' }
  }
  Remove-Item -Force $Out -ErrorAction SilentlyContinue
}

if ($fail) { Write-Host 'FAILED'; exit 1 }
Write-Host 'PASSED'
